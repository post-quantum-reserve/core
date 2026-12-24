//! The connections of `node::p2p::network` over real sockets on loopback, with a clock the test
//! sets. The limits themselves are in `p2p_limits.rs`. This file checks that they reach the
//! socket, and the limits that all peers share.

use core_types::codec::*;
use core_types::Hash32;
use node::p2p::connection::{Closed, Wanted};
use node::p2p::frame::{encode, magic, FrameHeader, HEADER_BYTES as FRAME_HEADER};
use node::p2p::message::*;
use node::p2p::network::*;
use node::p2p::peers::{InboundPeer, Outbound, PeerId};
use node::p2p::session::{CannotSend, Received};
use sha3::{Digest, Sha3_256};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

const GENESIS: Hash32 = [7; 32];
const NS: u64 = 1;
const S: u64 = 1_000_000_000;
/// Longest wait for something that has to happen.
const SOON: Duration = Duration::from_secs(20);
/// Wait for something that must not happen.
const A_WHILE: Duration = Duration::from_millis(100);

fn hash(tag: u8, data: &[u8]) -> Hash32 {
    let hasher = Sha3_256::new().chain_update([tag]).chain_update(data);
    hasher.finalize().into()
}

/// What a handler was told.
#[derive(Debug, PartialEq)]
enum Told {
    Connected(PeerId, Option<Outbound>, Hello),
    Message(PeerId, Message, Received),
    Addresses(PeerId, usize, usize),
    Closed(PeerId, String),
}

/// A block of zeros after its header, read in parts. Counts the bytes read.
struct Zeros(Vec<u8>, Arc<AtomicUsize>);

impl Source for Zeros {
    fn read_at(&mut self, offset: u64, part: &mut [u8]) -> io::Result<()> {
        assert!(part.len() <= PART_BYTES);
        let from = offset as usize;
        part.copy_from_slice(&self.0[from..from + part.len()]);
        self.1.fetch_add(part.len(), Ordering::SeqCst);
        Ok(())
    }
}

struct TestHandler {
    tell: Mutex<mpsc::Sender<Told>>,
    /// The payload of every block it serves.
    block: Vec<u8>,
    read: Arc<AtomicUsize>,
    evict: fn(&[InboundPeer]) -> Option<PeerId>,
}

impl TestHandler {
    fn tell(&self, told: Told) {
        // The test may be over.
        let _ = self.tell.lock().unwrap().send(told);
    }
}

impl Handler for TestHandler {
    fn height(&self) -> u64 {
        5
    }

    fn connected(&self, peer: Peer<'_>) {
        self.tell(Told::Connected(peer.id, peer.outbound, peer.hello.clone()));
    }

    fn message(&self, peer: PeerId, message: Message, received: Received) -> Verdict {
        let verdict = match message {
            Message::FeeFilter(666) => Verdict::Disconnect,
            Message::FeeFilter(777) => panic!("the handler has a bug"),
            _ => Verdict::Keep,
        };
        self.tell(Told::Message(peer, message, received));
        verdict
    }

    fn addresses(&self, peer: PeerId, entries: Vec<AddrEntry>, received: usize) {
        self.tell(Told::Addresses(peer, entries.len(), received));
    }

    fn answer(&self, _: PeerId, wanted: &Wanted) -> Answer {
        match wanted {
            Wanted::Block(id) if id[0] != 0xee => Answer::Stored {
                kind: Kind::Block,
                length: self.block.len() as u32,
                source: Box::new(Zeros(self.block.clone(), self.read.clone())),
            },
            Wanted::Addresses => Answer::Message(Message::Addr(Vec::new())),
            // As many headers as the request ID says.
            Wanted::Headers(g) => {
                let header = BlockHeader::read(&mut Reader::new(&small_block().1)).unwrap();
                Answer::Message(Message::Headers(Headers {
                    request_id: g.request_id,
                    headers: vec![header; g.request_id as usize],
                }))
            }
            _ => Answer::Missing,
        }
    }

    fn closed(&self, peer: PeerId, why: &Closed) {
        let why = match why {
            Closed::Io(_) => "Io".into(),
            other => format!("{other:?}"),
        };
        self.tell(Told::Closed(peer, why));
    }

    fn evict(&self, peers: &[InboundPeer]) -> Option<PeerId> {
        (self.evict)(peers)
    }
}

struct Node {
    network: Network<TestHandler>,
    address: SocketAddr,
    told: mpsc::Receiver<Told>,
    time: Arc<AtomicU64>,
    read: Arc<AtomicUsize>,
}

impl Node {
    fn new(evict: fn(&[InboundPeer]) -> Option<PeerId>, block: Vec<u8>) -> Self {
        let (tell, told) = mpsc::channel();
        let read = Arc::new(AtomicUsize::new(0));
        let handler = TestHandler {
            tell: Mutex::new(tell),
            block,
            read: read.clone(),
            evict,
        };
        let config = Config {
            genesis_id: GENESIS,
            services: FULL_HISTORY,
            agent: "/test/".into(),
            wants_transactions: true,
        };
        let time = Arc::new(AtomicU64::new(0));
        let clock = Clock::Manual(time.clone());
        let network = Network::new(config, handler, hash, clock).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = network.listen(listener).unwrap();
        Node {
            network,
            address,
            told,
            time,
            read,
        }
    }

    fn plain() -> Self {
        Node::new(|_| None, Vec::new())
    }

    /// Waits until this many frames are arriving and leaving.
    fn moving(&self, frames: (usize, usize)) {
        for _ in 0..2_000 {
            if self.network.moving() == frames {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("{:?}", self.network.moving());
    }

    /// Moves the clock and checks the time limits. The threads must have settled, or a jump of
    /// the clock would fall into the middle of a frame.
    fn at(&self, time: u64) {
        self.time.store(time, Ordering::SeqCst);
        self.network.tick();
    }

    fn next(&self) -> Told {
        self.told.recv_timeout(SOON).unwrap()
    }

    fn quiet(&self) {
        let told = self.told.recv_timeout(A_WHILE);
        assert!(told.is_err(), "{told:?}");
    }

    fn connected(&self) -> PeerId {
        match self.next() {
            Told::Connected(id, _, _) => id,
            other => panic!("{other:?}"),
        }
    }

    /// Waits until this many connections are left.
    fn left(&self, n: usize) {
        for _ in 0..2_000 {
            if self.network.connections() == n {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("{} connections", self.network.connections());
    }
}

/// A peer that writes its bytes by hand.
struct Raw(TcpStream);

impl Raw {
    fn open(address: SocketAddr) -> Self {
        let socket = TcpStream::connect(address).unwrap();
        socket.set_read_timeout(Some(SOON)).unwrap();
        Raw(socket)
    }

    fn send(&mut self, message: &Message) {
        let frame = encode(message, magic(&GENESIS)).unwrap();
        self.0.write_all(&frame).unwrap();
    }

    fn head(&mut self) -> FrameHeader {
        let mut head = [0; FRAME_HEADER];
        self.0.read_exact(&mut head).unwrap();
        FrameHeader::parse(&head, magic(&GENESIS)).unwrap()
    }

    fn next(&mut self) -> Message {
        let header = self.head();
        let mut payload = vec![0; header.length as usize];
        self.0.read_exact(&mut payload).unwrap();
        header.verify(&payload).unwrap();
        Message::decode(header.kind().unwrap(), &payload, &hash).unwrap()
    }

    fn shake(address: SocketAddr) -> Self {
        let mut raw = Raw::open(address);
        raw.send(&Message::Hello(hello()));
        raw.send(&Message::Ready);
        assert!(matches!(raw.next(), Message::Hello(_)));
        assert_eq!(raw.next(), Message::Ready);
        raw
    }

    /// Whether the other side has closed the connection, after anything it still sent.
    fn is_closed(&mut self) -> bool {
        self.0.set_read_timeout(Some(A_WHILE)).unwrap();
        let mut buffer = [0; 4_096];
        loop {
            match self.0.read(&mut buffer) {
                Ok(0) => return true,
                Ok(_) => {}
                Err(e) => return e.kind() == io::ErrorKind::ConnectionReset,
            }
        }
    }
}

fn hello() -> Hello {
    Hello {
        max_version: 1,
        min_version: 1,
        genesis_id: GENESIS,
        services: 0,
        nonce: 1,
        height: 0,
        flags: 0,
        agent: String::new(),
    }
}

/// A block of one coinbase, and its ID.
fn small_block() -> (Hash32, Vec<u8>) {
    let mut raw = vec![6; 128];
    raw.extend(1_800_000_000u64.to_le_bytes());
    raw.extend(0x2010_0000u32.to_le_bytes());
    raw.extend([1, 0, 0, 0, 1]);
    raw.extend([0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let header = BlockHeader::read(&mut Reader::new(&raw)).unwrap();
    (block_id(&hash, &header), raw)
}

fn ask(id: Hash32) -> Message {
    Message::GetBlock(GetBlock::Full(vec![id]))
}

#[test]
fn two_nodes() {
    let (id, block) = small_block();
    let a = Node::plain();
    let b = Node::new(|_| None, block.clone());
    let at_a = a.network.connect(b.address, Outbound::Full).unwrap();
    let Told::Connected(got, Some(Outbound::Full), h) = a.next() else {
        panic!()
    };
    assert_eq!((got, h.height, h.services), (at_a, 5, FULL_HISTORY));
    assert_eq!((h.agent.as_str(), h.flags), ("/test/", WANTS_TRANSACTIONS));
    let Told::Connected(at_b, None, _) = b.next() else {
        panic!()
    };

    // A stored answer, one that is missing, and an announcement.
    a.network.send(at_a, &ask(id)).unwrap();
    a.network.send(at_a, &ask([0xee; 32])).unwrap();
    a.network.send(at_a, &Message::GetAddr).unwrap();
    let block = Message::decode(Kind::Block, &block, &hash).unwrap();
    assert_eq!(a.next(), Told::Message(at_a, block, Received::Answer));
    let missing = Message::NotFound(NotFound::Blocks(vec![[0xee; 32]]));
    assert_eq!(a.next(), Told::Message(at_a, missing, Received::Answer));
    assert_eq!(a.next(), Told::Addresses(at_a, 0, 0));
    b.network.send(at_b, &Message::FeeFilter(3)).unwrap();
    let fee = Told::Message(at_a, Message::FeeFilter(3), Received::Unasked);
    assert_eq!(a.next(), fee);

    a.network.disconnect(at_a);
    assert_eq!(a.next(), Told::Closed(at_a, "Here".into()));
    assert_eq!(b.next(), Told::Closed(at_b, "Io".into()));
    let gone = a.network.send(at_a, &Message::GetAddr);
    assert_eq!(gone, Err(CannotSend::Gone));
    a.left(0);
    b.left(0);
    a.quiet();
    b.quiet();
    assert_eq!(a.network.free_memory(), [8 << 20, 48 << 20, 16 << 20]);
}

/// Every length around 144 bytes, of a block and of something else.
#[test]
fn short_blocks_and_long_lists() {
    let a = Node::plain();
    let mut raw = Raw::shake(a.address);
    let id = a.connected();
    let list = Message::TxInv((0..10).map(|n| [n; 32]).collect());
    raw.send(&list);
    assert_eq!(a.next(), Told::Message(id, list, Received::Unasked));
    a.network.send(id, &ask([1; 32])).unwrap();
    raw.next();
    let head = [&Kind::Block.code().to_le_bytes()[..], &3u32.to_le_bytes()].concat();
    let sum = node::crc32c::crc32c(&[&head, &[0; 3]]).to_le_bytes();
    let frame = [&GENESIS[..4], &head, &sum, &[0; 3]].concat();
    raw.0.write_all(&frame).unwrap();
    let Told::Closed(_, why) = a.next() else {
        panic!()
    };
    assert!(why.starts_with("Violation(Malformed("), "{why}");
}

/// A stored answer whose last part is shorter than the others.
#[test]
fn an_answer_in_parts() {
    let block: Vec<u8> = (0..200_000u32).map(|n| (n % 251) as u8).collect();
    let a = Node::new(|_| None, block.clone());
    let mut raw = Raw::shake(a.address);
    raw.send(&ask([1; 32]));
    let header = raw.head();
    assert_eq!((header.kind(), header.length), (Some(Kind::Block), 200_000));
    let mut payload = vec![0; 200_000];
    raw.0.read_exact(&mut payload).unwrap();
    header.verify(&payload).unwrap();
    assert_eq!(payload, block);
}

/// An answer above the limit of C19 has to come as a stored one: 1,820 headers have 262,086
/// bytes, and 1,821 have 262,230.
#[test]
fn an_answer_too_large_for_memory() {
    let a = Node::plain();
    let get = |request_id| {
        Message::GetHeaders(GetHeaders {
            request_id,
            locator: vec![GENESIS],
            stop_id: [0; 32],
        })
    };
    let mut raw = Raw::shake(a.address);
    let id = a.connected();
    raw.send(&get(1_820));
    let length = raw.head().length;
    assert_eq!(length, 262_086);
    raw.0.read_exact(&mut vec![0; length as usize]).unwrap();
    raw.send(&get(1_821));
    assert_eq!(a.next(), Told::Closed(id, "Failure".into()));
}

#[test]
fn block_only_peers_are_asked_for_no_transactions() {
    let (a, b) = (Node::plain(), Node::plain());
    a.network.connect(b.address, Outbound::BlockOnly).unwrap();
    let Told::Connected(_, _, h) = b.next() else {
        panic!()
    };
    assert_eq!(h.flags, 0);
}

#[test]
fn a_node_that_connects_to_itself() {
    let a = Node::plain();
    let id = a.network.connect(a.address, Outbound::Full).unwrap();
    // The side that accepted sees it first. It has no name for the handler yet.
    assert!(matches!(a.next(), Told::Closed(closed, _) if closed == id));
    a.left(0);
    a.quiet();
}

#[test]
fn an_attempt_that_fails() {
    let a = Node::plain();
    let unused = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = unused.local_addr().unwrap();
    drop(unused);
    let id = a.network.connect(address, Outbound::Full).unwrap();
    assert_eq!(a.next(), Told::Closed(id, "Io".into()));
    a.left(0);
}

/// Every reason to end a connection reaches the socket.
#[test]
fn a_peer_that_breaks_a_rule() {
    let a = Node::plain();
    let (_, block) = small_block();
    let block = Message::decode(Kind::Block, &block, &hash).unwrap();
    for (message, why) in [
        (block, "Violation(Unasked)"),
        (Message::Ready, "Violation(Unexpected)"),
        (Message::FeeFilter(666), "Here"),
        (Message::FeeFilter(777), "Failure"),
    ] {
        let mut raw = Raw::shake(a.address);
        let id = a.connected();
        raw.send(&message);
        let told = match a.next() {
            Told::Message(..) => a.next(),
            other => other,
        };
        assert_eq!(told, Told::Closed(id, why.into()));
        assert!(raw.is_closed());
    }
    // The network goes on.
    a.left(0);
    Raw::shake(a.address);
    a.connected();
}

/// A wrong block is refused after its header, before the other 2 MB arrive.
#[test]
fn a_wrong_block_is_refused_early() {
    let a = Node::plain();
    let mut raw = Raw::shake(a.address);
    let id = a.connected();
    a.network.send(id, &ask([1; 32])).unwrap();
    assert_eq!(raw.next(), ask([1; 32]));
    let mut frame = GENESIS[..4].to_vec();
    frame.extend(Kind::Block.code().to_le_bytes());
    frame.extend(2_097_152u32.to_le_bytes());
    frame.extend([0; 4]);
    frame.extend(&small_block().1[..144]);
    raw.0.write_all(&frame).unwrap();
    let told = Told::Closed(id, "Violation(Unasked)".into());
    assert_eq!(a.next(), told);
}

#[test]
fn late_peers_lose_their_connection() {
    let a = Node::plain();
    // C4: silent from the start.
    let mut silent = Raw::open(a.address);
    a.left(1);
    a.at(30 * S);
    assert!(!silent.is_closed());
    a.at(30 * S + NS);
    assert!(silent.is_closed());
    a.left(0);

    // C3: a frame that stops after its first bytes.
    let mut slow = Raw::shake(a.address);
    let id = a.connected();
    a.moving((0, 0));
    slow.0.write_all(&GENESIS[..3]).unwrap();
    a.moving((1, 0));
    a.at(60 * S + NS);
    assert!(!slow.is_closed());
    a.at(60 * S + 2 * NS);
    assert_eq!(a.next(), Told::Closed(id, "ReceiveTime".into()));
    assert!(slow.is_closed());

    // C13, and a `ping` before it.
    let mut lazy = Raw::shake(a.address);
    let id = a.connected();
    a.moving((0, 0));
    let start = 60 * S + 2 * NS;
    a.at(start + 120 * S);
    assert!(matches!(lazy.next(), Message::Ping(_)));
    a.moving((0, 0));
    a.at(start + 180 * S);
    a.quiet();
    a.at(start + 180 * S + NS);
    assert_eq!(a.next(), Told::Closed(id, "AnswerTime".into()));
}

#[test]
fn a_ping_gets_its_pong() {
    let a = Node::plain();
    let mut raw = Raw::shake(a.address);
    a.connected();
    raw.send(&Message::Ping(77));
    assert_eq!(raw.next(), Message::Pong(77));
}

/// C6 and C7 stop the reading, and time starts it again.
#[test]
fn too_much_that_nobody_asked_for() {
    let a = Node::plain();
    let mut raw = Raw::shake(a.address);
    a.connected();
    // `hello` and `ready` count too.
    for n in 0..1_000 {
        raw.send(&Message::FeeFilter(n + 1_000));
    }
    for _ in 0..998 {
        assert!(matches!(a.next(), Told::Message(..)));
    }
    a.quiet();
    a.at(20 * 1_000_000 - NS);
    a.quiet();
    a.at(20 * 1_000_000);
    assert!(matches!(a.next(), Told::Message(..)));
    a.quiet();

    // A second connection from the same address gets nothing on top.
    let mut second = Raw::open(a.address);
    second.send(&Message::Hello(hello()));
    a.quiet();
    a.at(S);
    assert!(matches!(second.next(), Message::Hello(_)));
}

/// C19 and C3: a peer asks for 32 MiB and does not read them.
#[test]
fn a_peer_that_does_not_read() {
    let (id, mut block) = small_block();
    // It never arrives as a whole, so nobody notices that this is no block.
    block.resize(2_097_152, 0);
    let a = Node::new(|_| None, block);
    let mut raw = Raw::shake(a.address);
    let peer = a.connected();
    (0..16).for_each(|_| raw.send(&ask(id)));
    // It reads until the buffers of the operating system are full, then stops.
    let mut before = usize::MAX;
    loop {
        std::thread::sleep(Duration::from_millis(300));
        let now = a.read.load(Ordering::SeqCst);
        if now == before {
            break;
        }
        before = now;
    }
    assert!(before > 0);
    // Each block is read twice. All 16 would be 64 MiB.
    assert!(before < 48 << 20, "{before}");
    a.at(94 * S);
    a.quiet();
    a.at(94 * S + NS);
    assert_eq!(a.next(), Told::Closed(peer, "SendTime".into()));
    a.left(0);
}

#[test]
fn outbound_places() {
    let (a, b) = (Node::plain(), Node::plain());
    for (kind, most) in [
        (Outbound::Full, 8),
        (Outbound::BlockOnly, 2),
        (Outbound::Temporary, 1),
    ] {
        let ids: Vec<_> = (0..most)
            .map(|_| a.network.connect(b.address, kind).unwrap())
            .collect();
        assert_eq!(a.network.connect(b.address, kind), None);
        for _ in &ids {
            a.connected();
        }
        a.network.disconnect(ids[0]);
        assert_eq!(a.next(), Told::Closed(ids[0], "Here".into()));
        a.network.connect(b.address, kind).unwrap();
        a.connected();
    }
}

fn oldest(peers: &[InboundPeer]) -> Option<PeerId> {
    assert_eq!(peers.len(), 112);
    peers.iter().map(|p| p.id).min()
}

#[test]
fn inbound_places() {
    for evict in [|_: &[InboundPeer]| None, oldest] {
        let a = Node::new(evict, Vec::new());
        let mut first = Raw::shake(a.address);
        let first_id = a.connected();
        let _others: Vec<_> = (1..112)
            .map(|_| {
                let raw = Raw::shake(a.address);
                a.connected();
                raw
            })
            .collect();
        assert!(!first.is_closed());
        // If it is refused, that may come before the answer to its `hello`.
        let mut last = Raw::open(a.address);
        last.send(&Message::Hello(hello()));
        last.send(&Message::Ready);
        if evict(
            &[InboundPeer {
                id: PeerId(0),
                group: node::p2p::peers::Group::V4([0; 2]),
                connected: Duration::ZERO,
                lowest_ping: None,
                last_block: None,
                last_tx: None,
            }; 112],
        )
        .is_none()
        {
            // Refused without a word to the handler.
            assert!(last.is_closed());
            assert!(!first.is_closed());
            a.quiet();
        } else {
            let told = [a.next(), a.next()];
            let closed = Told::Closed(first_id, "NoRoom".into());
            assert!(told.contains(&closed), "{told:?}");
            assert!(first.is_closed());
            assert!(!last.is_closed());
        }
        a.left(112);
    }
}

/// What the choice of whom to drop is told: one peer sent a block, one a transaction, and one
/// answered a `ping`.
#[test]
fn what_is_known_about_inbound_peers() {
    static SEEN: Mutex<Vec<InboundPeer>> = Mutex::new(Vec::new());
    let a = Node::new(
        |peers| {
            *SEEN.lock().unwrap() = peers.to_vec();
            None
        },
        Vec::new(),
    );
    let (mut peers, mut ids) = (Vec::new(), Vec::new());
    for _ in 0..112 {
        peers.push(Raw::shake(a.address));
        ids.push(a.connected());
    }
    a.moving((0, 0));
    a.at(120 * S);
    let Message::Ping(nonce) = peers[2].next() else {
        panic!()
    };
    a.moving((0, 0));
    a.at(123 * S);
    a.network.was_useful(ids[0], true);
    a.network.was_useful(ids[1], false);
    peers[2].send(&Message::Pong(nonce));
    peers[2].send(&Message::FeeFilter(1));
    // Once the second message is there, the first has been handled.
    assert!(matches!(a.next(), Told::Message(..)));
    let mut last = Raw::open(a.address);
    last.send(&Message::Hello(hello()));
    last.send(&Message::Ready);
    assert!(last.is_closed());
    let seen = SEEN.lock().unwrap();
    assert_eq!(seen.len(), 112);
    let at = |s| Some(Duration::from_secs(s));
    for (peer, id) in seen.iter().zip(&ids) {
        assert_eq!((peer.id, peer.connected), (*id, Duration::ZERO));
        assert_eq!(peer.last_block, at(123).filter(|_| *id == ids[0]));
        assert_eq!(peer.last_tx, at(123).filter(|_| *id == ids[1]));
        assert_eq!(peer.lowest_ping, at(3).filter(|_| *id == ids[2]));
    }
}

/// G3, all from one address: the oldest goes. `network.rs` has the case with several groups.
#[test]
fn unfinished_handshakes() {
    let a = Node::plain();
    let mut waiting: Vec<_> = (0..16)
        .map(|n| {
            let raw = Raw::open(a.address);
            a.left(n + 1);
            raw
        })
        .collect();
    assert!(!waiting[0].is_closed());
    let mut next = Raw::open(a.address);
    assert!(waiting[0].is_closed());
    assert!(!waiting[1].is_closed());
    assert!(!next.is_closed());
    a.left(16);
}

/// Dropping the network ends every connection and stops listening.
#[test]
fn the_end() {
    let a = Node::plain();
    let mut raw = Raw::shake(a.address);
    let id = a.connected();
    let (address, told) = (a.address, a.told);
    drop(a.network);
    assert_eq!(
        told.recv_timeout(SOON).unwrap(),
        Told::Closed(id, "Here".into())
    );
    assert!(raw.is_closed());
    // The channel closes when the last thread has let go of the handler.
    assert!(told.recv_timeout(SOON).is_err());
    assert!(TcpStream::connect(address).is_err());
}

/// With the real clock, nothing has to call `tick`. Slow by nature, so only the shortest wait.
#[test]
fn real_time() {
    let handler = TestHandler {
        tell: Mutex::new(mpsc::channel().0),
        block: Vec::new(),
        read: Arc::default(),
        evict: |_| None,
    };
    let config = Config {
        genesis_id: GENESIS,
        services: 0,
        agent: String::new(),
        wants_transactions: false,
    };
    let network = Network::new(config, handler, hash, Clock::system()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut raw = Raw::shake(network.listen(listener).unwrap());
    // 1,100 frames that need no answer, then a `ping`: 1,000 at once, the rest at 50 per second.
    let start = std::time::Instant::now();
    (0..1_100).for_each(|n| raw.send(&Message::FeeFilter(n + 1_000)));
    raw.send(&Message::Ping(1));
    assert_eq!(raw.next(), Message::Pong(1));
    let time = start.elapsed();
    assert!(time > Duration::from_millis(1_900), "{time:?}");
}
