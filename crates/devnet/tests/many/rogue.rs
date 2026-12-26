//! Peers that break the rules, or keep them only in part. They write their messages by hand.

use super::wire::{agent, dial, spawn, Id, Wires};
use super::Random;
use core_types::codec::{
    block_id, tx_merkle_root, txid, witness_commitment_root, wtxid, Amount, BaseTx, Block,
    BlockHeader, BoundedVec, Coinbase, NBits, Spendable, Timestamp, Transaction, TxOut, Wire,
};
use core_types::Hash32;
use devnet::genesis::GENESIS_ID;
use node::p2p::frame::{encode, magic, FrameHeader, HEADER_BYTES};
use node::p2p::message::*;
use node::rules::sha3;
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Shows blocks with real proof of work that are invalid, have the wrong body or never come.
    Forger,
    /// Sends broken frames, or stops in the middle of one.
    Garbler,
    /// Opens connections without end, and asks and says far too much.
    Flooder,
}

/// Ways to break a frame. A garbler takes them in turn.
pub const BROKEN_FRAMES: usize = 6;

/// A block on `parent` that pays `atoms`, with proof of work for the easiest target.
pub fn forge(
    parent: Hash32,
    height: u64,
    timestamp: u64,
    atoms: u64,
    payments: Vec<Transaction>,
) -> Block {
    let reward = TxOut::Spendable(Spendable {
        amount: Amount::new(atoms).unwrap(),
        locking_digest: [0xbb; 32],
    });
    let outputs = BoundedVec::new(vec![reward]).unwrap();
    let coinbase = Coinbase::new(height, BoundedVec::new(vec![]).unwrap(), outputs).unwrap();
    let no_witness = BoundedVec::new(vec![]).unwrap();
    let mut txs = vec![Transaction::new(BaseTx::Coinbase(coinbase), no_witness).unwrap()];
    txs.extend(payments);
    let txids: Vec<_> = txs.iter().map(|tx| txid(&sha3, tx.base())).collect();
    let wtxids: Vec<_> = txs.iter().map(|tx| wtxid(&sha3, tx)).collect();
    let header = BlockHeader {
        nonce: [0; 32],
        prev_hash: parent,
        tx_merkle_root: tx_merkle_root(&sha3, &txids).unwrap(),
        witness_commitment_root: witness_commitment_root(&sha3, &wtxids).unwrap(),
        timestamp: Timestamp::new(timestamp).unwrap(),
        n_bits: NBits::new(0x2010_0000).unwrap(),
    };
    let mut bytes = header.encode();
    let target = core_types::asert::expand(0x2010_0000).unwrap();
    assert!(node_rpc::mining::solve(&mut bytes, &target, 10_000));
    Block {
        header: BlockHeader::decode(&bytes).unwrap(),
        txs: BoundedVec::new(txs).unwrap(),
    }
}

/// The blocks it shows, from the oldest. One without a body never comes.
type Shelf = Vec<(Hash32, BlockHeader, Option<Block>)>;

pub struct Rogue {
    pub id: Id,
    pub kind: Kind,
    pub address: SocketAddr,
    /// Where it really listens.
    listens: SocketAddr,
    shelf: Mutex<Shelf>,
    peers: Mutex<Vec<TcpStream>>,
    stopped: AtomicBool,
    /// Connections on which it said nothing or sent a broken frame, and how many of these the nodes
    /// have ended.
    pub offences: AtomicUsize,
    pub thrown_out: AtomicUsize,
    /// The blocks with a body that it has sent.
    pub sent: Mutex<HashSet<Hash32>>,
}

fn hello(id: Id, nonce: u64) -> Message {
    Message::Hello(Hello {
        max_version: 1,
        min_version: 1,
        genesis_id: GENESIS_ID,
        services: FULL_HISTORY,
        nonce,
        height: 1_000_000,
        flags: WANTS_TRANSACTIONS,
        agent: agent(id),
    })
}

fn send(mut to: &TcpStream, message: &Message) -> bool {
    let frame = encode(message, magic(&GENESIS_ID)).unwrap();
    to.write_all(&frame).is_ok()
}

fn next(mut from: &TcpStream) -> Option<Message> {
    let mut head = [0; HEADER_BYTES];
    from.read_exact(&mut head).ok()?;
    let head = FrameHeader::parse(&head, magic(&GENESIS_ID)).unwrap();
    let mut payload = vec![0; head.length as usize];
    from.read_exact(&mut payload).ok()?;
    Some(Message::decode(head.kind().unwrap(), &payload, &sha3).unwrap())
}

impl Rogue {
    pub fn new(id: Id, kind: Kind, address: SocketAddr, wires: &Wires) -> Arc<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let listens = listener.local_addr().unwrap();
        let rogue = Arc::new(Rogue {
            id,
            kind,
            address,
            listens,
            shelf: Mutex::default(),
            peers: Mutex::default(),
            stopped: AtomicBool::new(false),
            offences: AtomicUsize::new(0),
            thrown_out: AtomicUsize::new(0),
            sent: Mutex::default(),
        });
        wires.is_on(id, Some(listens));
        let it = rogue.clone();
        spawn(move || {
            for (n, socket) in (0..).zip(listener.incoming()) {
                if it.stopped.load(Ordering::SeqCst) {
                    return;
                }
                let it = it.clone();
                if let Ok(socket) = socket {
                    spawn(move || it.talk(socket, n));
                }
            }
        });
        rogue
    }

    /// Ends all connections and opens no more.
    pub fn stop(&self, wires: &Wires) {
        self.stopped.store(true, Ordering::SeqCst);
        wires.is_on(self.id, None);
        for peer in self.peers.lock().unwrap().drain(..) {
            let _ = peer.shutdown(std::net::Shutdown::Both);
        }
        // Wakes the thread that waits for somebody to connect.
        drop(TcpStream::connect(self.listens));
    }

    /// Connects to a node straight away: an attacker is on every side of a cut.
    pub fn attack(self: &Arc<Self>, node: SocketAddr, random: &mut Random) {
        let Ok(socket) = dial(self.id, node) else {
            return;
        };
        let _ = socket.set_write_timeout(Some(Duration::from_secs(1)));
        let nonce = random.next();
        if self.kind == Kind::Flooder && random.below(2) == 0 {
            // It never says a word, but keeps the place.
            if let Ok(copy) = socket.try_clone() {
                self.keep(copy);
                let it = self.clone();
                spawn(move || it.offend(&socket));
            }
            return;
        }
        let it = self.clone();
        spawn(move || it.talk(socket, nonce));
    }

    /// Says nothing more, and waits until the node ends the connection.
    fn offend(&self, mut socket: &TcpStream) {
        self.offences.fetch_add(1, Ordering::SeqCst);
        while matches!(socket.read(&mut [0; 4_096]), Ok(1..)) {}
        self.thrown_out.fetch_add(1, Ordering::SeqCst);
    }

    fn keep(&self, socket: TcpStream) {
        let mut peers = self.peers.lock().unwrap();
        if self.stopped.load(Ordering::SeqCst) {
            let _ = socket.shutdown(std::net::Shutdown::Both);
        }
        peers.push(socket);
        if peers.len() > 200 {
            let old = peers.remove(0);
            let _ = old.shutdown(std::net::Shutdown::Both);
        }
    }

    /// Shows a chain of new blocks to everybody.
    pub fn show(&self, blocks: Vec<(BlockHeader, Option<Block>)>) {
        let headers: Vec<_> = blocks.iter().map(|(header, _)| header.clone()).collect();
        let new = blocks.into_iter().map(|(header, body)| {
            let id = block_id(&sha3, &header);
            (id, header, body)
        });
        let mut shelf = self.shelf.lock().unwrap();
        shelf.extend(new);
        let old = shelf.len().saturating_sub(500);
        shelf.drain(..old);
        drop(shelf);
        // Whoever misses the ones before asks for them.
        let first = headers.len().saturating_sub(MAX_ANNOUNCED_HEADERS);
        let message = Message::Headers(Headers {
            request_id: 0,
            headers: headers[first..].to_vec(),
        });
        let mut peers = self.peers.lock().unwrap();
        peers.retain(|peer| send(peer, &message));
    }

    fn talk(&self, socket: TcpStream, nonce: u64) {
        let Ok(copy) = socket.try_clone() else {
            return;
        };
        send(&socket, &hello(self.id, sha3_number(self.id, nonce)));
        send(&socket, &Message::Ready);
        self.keep(copy);
        let mut handled = 0;
        while let Some(message) = next(&socket) {
            handled += 1;
            let is_ready = message == Message::Ready;
            if !self.answer(&socket, message, handled + nonce) {
                break;
            }
            if is_ready && self.kind == Kind::Garbler {
                self.offend(&socket);
                break;
            }
        }
        let _ = socket.shutdown(std::net::Shutdown::Both);
    }

    /// Returns whether the connection is still good.
    fn answer(&self, mut to: &TcpStream, message: Message, n: u64) -> bool {
        match message {
            Message::Ready if self.kind == Kind::Garbler => {
                let ping = encode(&Message::Ping(n), magic(&GENESIS_ID)).unwrap();
                let mut frame = ping.clone();
                match self.offences.load(Ordering::SeqCst) % BROKEN_FRAMES {
                    // Magic, length, checksum and payload are wrong in turn.
                    0 => frame[0] ^= 1,
                    1 => frame[9] = 0xff,
                    2 => frame[12] ^= 1,
                    3 => *frame.last_mut().unwrap() ^= 1,
                    4 => frame.truncate(HEADER_BYTES + 3),
                    _ => frame = (0..=255).cycle().take(100_000).collect(),
                }
                to.write_all(&frame).is_ok()
            }
            Message::Ready if self.kind == Kind::Flooder => {
                let request = |id| {
                    Message::GetHeaders(GetHeaders {
                        request_id: id,
                        locator: vec![GENESIS_ID],
                        stop_id: [0; 32],
                    })
                };
                (1..200).all(|id| send(to, &Message::Ping(9)) && send(to, &request(id)))
            }
            Message::Ping(nonce) => send(to, &Message::Pong(nonce)),
            // None of these addresses answers.
            Message::GetAddr => {
                let entry = |port| AddrEntry {
                    last_seen: super::host::START,
                    services: FULL_HISTORY,
                    ip: Ipv4Addr::new(127, 200, self.id as u8, port as u8).into(),
                    port,
                };
                send(to, &Message::Addr((1..=1_000).map(entry).collect()))
            }
            Message::GetHeaders(request) => {
                let shelf = self.shelf.lock().unwrap();
                let from = shelf
                    .iter()
                    .rposition(|(_, h, _)| request.locator.contains(&h.prev_hash));
                let mut headers: Vec<BlockHeader> = Vec::new();
                for (_, header, _) in from.map_or(&[][..], |from| &shelf[from..]) {
                    let last = headers.last().map(|h| block_id(&sha3, h));
                    if last.is_none_or(|id| id == header.prev_hash) {
                        headers.push(header.clone());
                    }
                }
                let answer = Headers {
                    request_id: request.request_id,
                    headers,
                };
                send(to, &Message::Headers(answer))
            }
            Message::GetBlock(request) => {
                let ids = match request {
                    GetBlock::Full(ids) => ids,
                    GetBlock::Compact(id) => vec![id],
                };
                ids.iter().all(|id| {
                    let shelf = self.shelf.lock().unwrap();
                    let block = shelf.iter().find(|(known, ..)| known == id);
                    match block.map(|(.., block)| block.clone()) {
                        Some(Some(block)) => {
                            self.sent.lock().unwrap().insert(*id);
                            send(to, &Message::Block(block))
                        }
                        Some(None) => true,
                        None => send(to, &Message::NotFound(NotFound::Blocks(vec![*id]))),
                    }
                })
            }
            _ => true,
        }
    }
}

fn sha3_number(id: Id, n: u64) -> u64 {
    let hash = sha3(0xfd, &[(id as u64).to_le_bytes(), n.to_le_bytes()].concat());
    u64::from_le_bytes(hash[..8].try_into().unwrap())
}
