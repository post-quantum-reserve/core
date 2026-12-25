//! How much memory the whole process holds when peers fill the budget for large frames (G5). The
//! only test of this file, because it counts what all threads hold.

work_harness::count_all_threads!();

use core_types::codec::{block_id, BlockHeader, Reader, Wire};
use core_types::Hash32;
use node::crc32c::crc32c;
use node::p2p::connection::{Closed, Wanted};
use node::p2p::frame::{encode, magic, HEADER_BYTES as FRAME_HEADER};
use node::p2p::message::*;
use node::p2p::network::*;
use node::p2p::peers::{InboundPeer, PeerId};
use node::p2p::session::Received;
use sha3::{Digest, Sha3_256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;
use work_harness::{held_by_all, most_held_by_all};

const GENESIS: Hash32 = [7; 32];
const MIB: i64 = 1 << 20;
const BLOCK: usize = 2_097_152;

fn hash(tag: u8, data: &[u8]) -> Hash32 {
    let hasher = Sha3_256::new().chain_update([tag]).chain_update(data);
    hasher.finalize().into()
}

struct Counter(Mutex<mpsc::Sender<PeerId>>);

impl Handler for Counter {
    fn height(&self) -> u64 {
        0
    }
    fn connected(&self, peer: Peer<'_>) {
        self.0.lock().unwrap().send(peer.id).unwrap();
    }
    fn message(&self, peer: PeerId, message: Message, _: Received) -> Verdict {
        assert!(matches!(message, Message::Block(_)));
        self.0.lock().unwrap().send(peer).unwrap();
        Verdict::Keep
    }
    fn addresses(&self, _: PeerId, _: Vec<AddrEntry>, _: usize) {}
    fn answer(&self, _: PeerId, _: &Wanted) -> Answer {
        Answer::Missing
    }
    fn closed(&self, _: PeerId, _: &Closed) {}
    fn evict(&self, _: &InboundPeer, _: &[InboundPeer]) -> Option<PeerId> {
        None
    }
}

/// A full block made of transactions with many burns, which takes the most memory to decode of
/// all that `p2p_memory.rs` tries.
fn worst_block() -> Vec<u8> {
    let mut tx = vec![1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    tx.extend([0; 40]);
    tx.extend([0xfd, 1, 2]);
    (0..513).for_each(|_| tx.extend([1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 7]));
    tx.extend([1, 0, 1]);
    tx.extend([0; 32 + 7_856]);
    let mut block = vec![6; 128];
    block.extend(1_800_000_000u64.to_le_bytes());
    block.extend(0x2010_0000u32.to_le_bytes());
    block.extend([1, 0, 0, 0]);
    let count = (BLOCK - 145) / tx.len();
    block.push(count as u8);
    (0..count).for_each(|_| block.extend(&tx));
    block
}

/// 30 peers each send a full block except for its last byte. The node holds as many as G5 allows,
/// and its memory stays within the budget to the end.
#[test]
fn large_frames_stay_within_their_budget() {
    let (tell, told) = mpsc::channel();
    let config = Config {
        genesis_id: GENESIS,
        services: 0,
        agent: String::new(),
        wants_transactions: false,
    };
    let clock = Clock::Manual(Arc::default());
    let network = Network::new(config, Counter(Mutex::new(tell)), hash, clock).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = network.listen(listener).unwrap();

    let block = worst_block();
    let header = BlockHeader::read(&mut Reader::new(&block)).unwrap();
    let id = block_id(&hash, &header);
    let mut head = Kind::Block.code().to_le_bytes().to_vec();
    head.extend((block.len() as u32).to_le_bytes());
    let sum = crc32c(&[&head, &block]).to_le_bytes();
    let frame = Arc::new([&GENESIS[..4], &head, &sum, &block].concat());

    let soon = Duration::from_secs(60);
    let hello = Message::Hello(Hello {
        max_version: 1,
        min_version: 1,
        genesis_id: GENESIS,
        services: 0,
        nonce: 1,
        height: 0,
        flags: 0,
        agent: String::new(),
    });
    let mut peers = Vec::new();
    let mut last = PeerId(0);
    for _ in 0..30 {
        let mut socket = TcpStream::connect(address).unwrap();
        socket.set_read_timeout(Some(soon)).unwrap();
        for m in [&hello, &Message::Ready] {
            let frame = encode(m, magic(&GENESIS)).unwrap();
            socket.write_all(&frame).unwrap();
        }
        // `hello` without an agent has 62 bytes, `ready` none, and `getblock` 34.
        last = told.recv_timeout(soon).unwrap();
        let ask = Message::GetBlock(GetBlock::Full(vec![id]));
        network.send(last, &ask).unwrap();
        let mut answers = [0; 3 * FRAME_HEADER + 62 + 34];
        socket.read_exact(&mut answers).unwrap();
        peers.push(socket);
    }

    let base = held_by_all();
    let per_block = block.len();
    let free = |want: usize| {
        for _ in 0..3_000 {
            if network.free_memory()[1] == want {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("{:?}", network.free_memory());
    };
    // Each peer keeps its last byte until `finish` is dropped.
    let (finish, finished) = mpsc::channel::<()>();
    let finished = Arc::new(Mutex::new(finished));
    let start = |sockets: &[TcpStream]| {
        for socket in sockets {
            let (mut socket, frame) = (socket.try_clone().unwrap(), frame.clone());
            let finished = finished.clone();
            std::thread::spawn(move || {
                let (almost, last) = frame.split_at(frame.len() - 1);
                // It fails for the peer that is closed.
                if socket.write_all(almost).is_err() {
                    return;
                }
                assert!(finished.lock().unwrap().recv().is_err());
                let _ = socket.write_all(last);
            });
        }
    };
    // 21 fit into 42 MiB. The others wait, and may not touch the reserve.
    start(&peers[..23]);
    free(48 * MIB as usize - 21 * per_block);
    std::thread::sleep(Duration::from_millis(200));
    free(48 * MIB as usize - 21 * per_block);
    // At the tip, three more fit into the reserve.
    network.set_at_tip(true);
    start(&peers[23..29]);
    free(48 * MIB as usize - 24 * per_block);
    start(&peers[29..]);
    std::thread::sleep(Duration::from_millis(200));
    free(48 * MIB as usize - 24 * per_block);

    // One that waits for memory can still be closed.
    network.disconnect(last);
    for _ in 0..3_000 {
        if network.connections() == 29 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(network.connections(), 29);

    // All others finish, as each one that is done makes room.
    drop(finish);
    for _ in 0..29 {
        told.recv_timeout(soon).unwrap();
    }
    free(48 * MIB as usize);
    let most = most_held_by_all() - base;
    println!("{:.1} MiB at most", most as f64 / MIB as f64);
    // It did hold 24 blocks and one that was decoded.
    assert!(most > 24 * per_block as i64 + 8 * MIB, "{most}");
    // The 64 MiB of G5, and 1 MiB for the threads of this test.
    assert!(most <= 65 * MIB, "{most}");
}
