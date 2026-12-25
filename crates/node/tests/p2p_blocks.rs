//! Nodes that give each other blocks over real sockets on loopback, with a block store on a
//! simulated disk (`docs/p2p-wire.md` §8). Which blocks a node requests from whom is in
//! `p2p_download.rs`. All nodes of a test share one clock, which the test sets.

mod block_chain;
mod common;
mod header_chain;

use block_chain::{Blocks, Disk, Store};
use common::{open_headers, Fault};
use core_types::codec::{Block, BlockHeader};
use core_types::Hash32;
use header_chain::{TestRules, START};
use node::chain::Added;
use node::p2p::finder::{self, Finder, Now, Seed};
use node::p2p::frame::{encode, magic, FrameHeader, HEADER_BYTES};
use node::p2p::headers::HeaderTree;
use node::p2p::message::*;
use node::p2p::network::{Clock, Config};
use node::p2p::service;
use node::p2p::storage::{load_headers, Bodies};
use node::p2p::sync::HeaderSync;
use node::rules::sha3;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Longest wait for something that has to happen.
const SOON: Duration = Duration::from_secs(20);

type Service = service::Service<TestRules>;

fn genesis_id() -> Hash32 {
    Blocks::new().tip()
}

/// The clock of all nodes in a test.
#[derive(Clone)]
struct Time(Arc<AtomicU64>);

impl Time {
    /// A day after genesis, so no block of a test is from the future.
    fn new() -> Self {
        Time(Arc::new(AtomicU64::new((START + 86_400) * 1_000_000_000)))
    }

    fn clock(&self) -> Clock {
        Clock::Manual(self.0.clone())
    }

    fn pass(&self, seconds: u64) {
        self.0.fetch_add(seconds * 1_000_000_000, Ordering::SeqCst);
    }
}

fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

struct Node {
    service: Service,
    store: Arc<Mutex<Store>>,
    disk: Disk,
    address: SocketAddr,
}

impl Node {
    fn new(time: &Time, seeds: &[SocketAddr]) -> Self {
        Node::start(time, seeds, Disk::new())
    }

    /// Starts a node with what is on its disk.
    fn start(time: &Time, seeds: &[SocketAddr], disk: Disk) -> Self {
        let (socket, address) = listener();
        let seed = |addr: &SocketAddr| Seed {
            addr: *addr,
            operator: None,
        };
        let config = finder::Config {
            seeds: seeds.iter().map(seed).collect(),
            own: None,
            private: true,
        };
        let now = Now::read(&time.clock());
        let random = sha3(0, address.to_string().as_bytes());
        let finder = Finder::new(config, sha3, random, now);
        let config = Config {
            genesis_id: genesis_id(),
            services: FULL_HISTORY,
            agent: String::new(),
            wants_transactions: false,
        };
        let rules = TestRules { min_work: 0 };
        // Without a cache, so that every read can fail.
        let tree = open_headers(&disk.headers, 0).unwrap();
        let tree = HeaderTree::open(tree, header_chain::genesis(), sha3).unwrap();
        let mut headers = HeaderSync::new(tree, rules, sha3, now);
        let store = disk.open();
        {
            let store = store.lock().unwrap();
            load_headers(&mut headers, &store).unwrap();
        }
        let storage = Some(disk.storage(store.clone()));
        let service = Service::start(config, finder, headers, storage, sha3, time.clock()).unwrap();
        service.listen(socket).unwrap();
        Node {
            service,
            store,
            disk,
            address,
        }
    }

    /// A node that has made these blocks itself, and does not sync first.
    fn with(time: &Time, chain: &Blocks) -> Self {
        let node = Node::new(time, &[]);
        node.service.first_sync_done();
        (1..=chain.height()).for_each(|h| node.make(chain, h));
        node
    }

    fn make(&self, chain: &Blocks, height: usize) {
        let outcome = self.service.add_block(&chain.bytes(height)).unwrap();
        let outcome = outcome.unwrap();
        assert_eq!(
            (outcome.added, outcome.tip),
            (Added::Active, chain.ids[height])
        );
    }

    fn tip(&self) -> Hash32 {
        self.service.with_headers(|h| h.tree().active())
    }

    fn is_invalid(&self, id: &Hash32) -> bool {
        self.service.with_headers(|h| h.is_invalid(id))
    }
}

/// Lets time pass, a second at a time, until this is true.
fn until(time: &Time, nodes: &[&Node], what: impl Fn() -> bool) {
    for _ in 0..200 {
        for _ in 0..10 {
            if what() {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        time.pass(1);
        nodes.iter().for_each(|n| n.service.network().tick());
    }
    panic!("it never happens");
}

/// A peer that writes its messages by hand.
struct Raw(TcpStream);

impl Raw {
    fn new(socket: TcpStream) -> Self {
        socket.set_read_timeout(Some(SOON)).unwrap();
        let mut raw = Raw(socket);
        raw.send(&Message::Hello(Hello {
            max_version: 1,
            min_version: 1,
            genesis_id: genesis_id(),
            services: 0,
            nonce: u64::from(raw.0.local_addr().unwrap().port()),
            height: 0,
            flags: 0,
            agent: String::new(),
        }));
        raw.send(&Message::Ready);
        raw
    }

    fn connect(node: &Node) -> Self {
        Raw::new(TcpStream::connect(node.address).unwrap())
    }

    /// Waits until a node has dialled this address.
    fn accept(listener: &TcpListener, time: &Time, node: &Node) -> Self {
        listener.set_nonblocking(true).unwrap();
        let mut socket = None;
        for _ in 0..1_000 {
            if let Ok((new, _)) = listener.accept() {
                socket = Some(new);
                break;
            }
            time.pass(1);
            node.service.network().tick();
            std::thread::sleep(Duration::from_millis(5));
        }
        let socket = socket.expect("nobody dials");
        socket.set_nonblocking(false).unwrap();
        Raw::new(socket)
    }

    fn send(&mut self, message: &Message) {
        let frame = encode(message, magic(&genesis_id())).unwrap();
        self.0.write_all(&frame).unwrap();
    }

    /// `None` once the node has closed the connection.
    fn next(&mut self) -> Option<Message> {
        let mut head = [0; HEADER_BYTES];
        if let Err(e) = self.0.read_exact(&mut head) {
            assert!(e.kind() != std::io::ErrorKind::WouldBlock, "nothing comes");
            return None;
        }
        let header = FrameHeader::parse(&head, magic(&genesis_id())).unwrap();
        let mut payload = vec![0; header.length as usize];
        self.0.read_exact(&mut payload).unwrap();
        header.verify(&payload).unwrap();
        Some(Message::decode(header.kind().unwrap(), &payload, &sha3).unwrap())
    }

    /// Answers each `getheaders` with the rest of this chain, until something else comes that asks
    /// for blocks or ends the connection.
    fn serve_headers(&mut self, chain: &Blocks) -> Option<Vec<Hash32>> {
        loop {
            match self.next()? {
                Message::GetHeaders(request) => self.answer_headers(chain, &request),
                Message::GetBlock(GetBlock::Full(ids)) => return Some(ids),
                Message::Ping(nonce) => self.send(&Message::Pong(nonce)),
                _ => {}
            }
        }
    }

    /// Answers one `getheaders` with the rest of this chain.
    fn serve_one(&mut self, chain: &Blocks) {
        loop {
            if let Message::GetHeaders(request) = self.next().unwrap() {
                return self.answer_headers(chain, &request);
            }
        }
    }

    fn answer_headers(&mut self, chain: &Blocks, request: &GetHeaders) {
        let place = |id| chain.ids.iter().position(|i| i == id);
        let from = request.locator.iter().find_map(place).unwrap() + 1;
        let headers = chain.blocks[from..].iter().map(|b| b.header.clone());
        self.send(&Message::Headers(Headers {
            request_id: request.request_id,
            headers: headers.collect(),
        }));
    }

    fn ask(&mut self, request: GetBlock) -> Message {
        self.send(&Message::GetBlock(request));
        loop {
            match self.next().unwrap() {
                Message::Block(block) => return Message::Block(block),
                Message::NotFound(ids) => return Message::NotFound(ids),
                Message::GetHeaders(request) => self.send(&Message::Headers(Headers {
                    request_id: request.request_id,
                    headers: Vec::new(),
                })),
                _ => {}
            }
        }
    }

    fn is_closed(&mut self, chain: &Blocks) -> bool {
        self.serve_headers(chain).is_none()
    }
}

/// A new node gets a chain from another one, and a third gets it from the second. New blocks pass
/// through as well, and a better branch.
#[test]
fn blocks_reach_every_node() {
    let time = Time::new();
    let chain = Blocks::new().grow(40, b"a");
    let first = Node::with(&time, &chain);
    let second = Node::new(&time, &[first.address]);
    until(&time, &[&first, &second], || second.tip() == chain.tip());
    let third = Node::new(&time, &[second.address]);
    let all = [&first, &second, &third];
    until(&time, &all, || third.tip() == chain.tip());
    for node in [&second, &third] {
        until(&time, &all, || node.service.is_synced());
        until(&time, &all, || node.disk.bodies.files() == 0);
        assert!(!node.service.with_headers(|h| h.is_first_sync()));
        assert_eq!(node.service.last_failure(), None);
        let store = node.store.lock().unwrap();
        let block = store.block(&chain.ids[17]).unwrap();
        assert_eq!(block, Some(chain.bytes(17)));
    }

    let chain = chain.grow(1, b"b");
    first.make(&chain, 41);
    until(&time, &all, || third.tip() == chain.tip());

    // The first node learns of a branch that leaves the chain five blocks ago.
    let branch = chain.clone().cut(36).grow(6, b"c");
    for height in 37..=42 {
        first.service.add_block(&branch.bytes(height)).unwrap();
    }
    assert_eq!(first.tip(), branch.tip());
    until(&time, &all, || third.tip() == branch.tip());
}

/// What a node gives: only blocks of its validated chain, in the order of the request, and a whole
/// block where a compact one is asked for.
#[test]
fn which_blocks_are_served() {
    let time = Time::new();
    let chain = Blocks::new().grow(12, b"a");
    let node = Node::with(&time, &chain);
    let side = chain.clone().cut(11).grow(1, b"b");
    let outcome = node.service.add_block(&side.bytes(12)).unwrap().unwrap();
    assert_eq!(
        (outcome.added, outcome.tip),
        (Added::SideBranch, chain.tip())
    );
    let mut raw = Raw::connect(&node);
    for id in [[7; 32], side.tip()] {
        let missing = Message::NotFound(NotFound::Blocks(vec![id]));
        assert_eq!(raw.ask(GetBlock::Full(vec![id])), missing);
        assert_eq!(raw.ask(GetBlock::Compact(id)), missing);
    }
    for height in [0, 1, 12] {
        let id = chain.ids[height];
        let block = Message::Block(chain.blocks[height].clone());
        assert_eq!(raw.ask(GetBlock::Full(vec![id])), block);
        assert_eq!(raw.ask(GetBlock::Compact(id)), block);
    }
    let several = GetBlock::Full(vec![chain.ids[5], [7; 32], chain.ids[3]]);
    assert_eq!(raw.ask(several), Message::Block(chain.blocks[5].clone()));
    assert_eq!(
        raw.next(),
        Some(Message::NotFound(NotFound::Blocks(vec![[7; 32]])))
    );
    assert_eq!(raw.next(), Some(Message::Block(chain.blocks[3].clone())));
}

/// A node that is connected to a hand-written peer with this chain, and what it asks first.
fn asked_by_hand(chain: &Blocks) -> (Time, Node, Raw, TcpListener, Vec<Hash32>) {
    let time = Time::new();
    let (socket, address) = listener();
    let node = Node::new(&time, &[address]);
    let mut raw = Raw::accept(&socket, &time, &node);
    let ids = raw.serve_headers(chain).unwrap();
    (time, node, raw, socket, ids)
}

/// A body that does not belong to its header says nothing about the block. The peer goes, and
/// another one is asked.
#[test]
fn a_wrong_body() {
    let chain = Blocks::new().grow(3, b"a");
    let (time, node, mut raw, _socket, ids) = asked_by_hand(&chain);
    assert_eq!(ids, chain.ids[1..]);
    let wrong = Block {
        header: chain.blocks[1].header.clone(),
        txs: chain.blocks[2].txs.clone(),
    };
    raw.send(&Message::Block(wrong));
    assert!(raw.is_closed(&chain));
    assert!(!node.is_invalid(&chain.ids[1]));
    assert_eq!(node.disk.bodies.files(), 0);
    an_inbound_peer_has_it(&time, &node, &chain);
}

/// Another peer comes, and gives the node the whole chain.
fn an_inbound_peer_has_it(time: &Time, node: &Node, chain: &Blocks) {
    let mut other = Raw::connect(node);
    other.send(&Message::Headers(Headers {
        request_id: 0,
        headers: chain.blocks[1..].iter().map(|b| b.header.clone()).collect(),
    }));
    let ids = other.serve_headers(chain).unwrap();
    assert_eq!(ids, chain.ids[1..]);
    for id in ids {
        other.send(&Message::Block(chain.find(&id).unwrap()));
    }
    until(time, &[node], || node.tip() == chain.tip());
}

/// A block that breaks a rule goes with its header, and so does its sender.
#[test]
fn an_invalid_block() {
    let chain = Blocks::new().grow(2, b"a").grow_invalid().grow(2, b"a");
    let (time, node, mut raw, _socket, ids) = asked_by_hand(&chain);
    assert_eq!(ids, chain.ids[1..]);
    for id in ids {
        raw.send(&Message::Block(chain.find(&id).unwrap()));
    }
    assert!(raw.is_closed(&chain));
    until(&time, &[&node], || node.disk.bodies.files() == 0);
    assert_eq!(node.tip(), chain.ids[2]);
    assert!(node.is_invalid(&chain.ids[3]));
    let known = |id: &Hash32| node.service.with_headers(|h| h.tree().contains(id));
    assert_eq!([3, 4, 5].map(|h| known(&chain.ids[h])), [false; 3]);
    // Another peer that sends the header is disconnected too.
    let mut other = Raw::connect(&node);
    let header: BlockHeader = chain.blocks[3].header.clone();
    other.send(&Message::Headers(Headers {
        request_id: 0,
        headers: vec![header],
    }));
    assert!(other.is_closed(&chain));
}

/// A peer without the block loses nothing, and the next one is asked.
#[test]
fn a_block_that_is_not_there() {
    let chain = Blocks::new().grow(3, b"a");
    let (time, node, mut raw, _socket, ids) = asked_by_hand(&chain);
    ids.iter()
        .for_each(|id| raw.send(&Message::NotFound(NotFound::Blocks(vec![*id]))));
    raw.send(&Message::Ping(2));
    while raw.next().unwrap() != Message::Pong(2) {}
    an_inbound_peer_has_it(&time, &node, &chain);
    raw.send(&Message::Ping(3));
    while raw.next().unwrap() != Message::Pong(3) {}
}

/// A seed that shows nothing, or a short chain, does not end the first sync, and the node still
/// dials the others. Otherwise that seed could choose all other peers.
#[test]
fn one_seed_does_not_end_the_first_sync() {
    for blocks in [0, 3] {
        let time = Time::new();
        let chain = Blocks::new().grow(blocks, b"a");
        let seeds: Vec<_> = (0..3).map(|_| listener()).collect();
        let addresses: Vec<_> = seeds.iter().map(|(_, a)| *a).collect();
        let node = Node::new(&time, &addresses);
        let is_first = || node.service.with_headers(|h| h.is_first_sync());
        let mut open = Vec::new();
        for (n, (socket, _)) in seeds.iter().enumerate() {
            // The places of the others are kept, however many blocks the first ones gave.
            let mut raw = Raw::accept(socket, &time, &node);
            if n == 0 && blocks > 0 {
                for id in raw.serve_headers(&chain).unwrap() {
                    raw.send(&Message::Block(chain.find(&id).unwrap()));
                }
                until(&time, &[], || node.tip() == chain.tip());
            } else {
                raw.serve_one(&chain);
            }
            open.push(raw);
            if n < 2 {
                raw_is_done(open.last_mut().unwrap());
                node.service.network().tick();
                assert!(is_first(), "{blocks} blocks, {n}");
            }
        }
        until(&time, &[], || {
            node.service.network().tick();
            !is_first()
        });
        assert!(node.service.is_synced());
    }
}

/// The node has handled all that this peer has sent.
fn raw_is_done(raw: &mut Raw) {
    raw.send(&Message::Ping(9));
    while raw.next().unwrap() != Message::Pong(9) {}
}

/// A peer that sends a header it was asked for in vain has the block by now.
#[test]
fn a_block_that_comes_later() {
    let chain = Blocks::new().grow(3, b"a");
    let (_time, _node, mut raw, _socket, ids) = asked_by_hand(&chain);
    ids.iter()
        .for_each(|id| raw.send(&Message::NotFound(NotFound::Blocks(vec![*id]))));
    raw.send(&Message::Headers(Headers {
        request_id: 0,
        headers: vec![chain.blocks[3].header.clone()],
    }));
    assert_eq!(raw.serve_headers(&chain), Some(ids));
}

/// If a waiting block cannot be written, it is requested again after a while.
#[test]
fn a_directory_that_is_gone_for_a_while() {
    let chain = Blocks::new().grow(1, b"a");
    let (time, node, mut raw, _socket, ids) = asked_by_hand(&chain);
    let dir = &node.disk.bodies.0;
    std::fs::remove_dir_all(dir).unwrap();
    raw.send(&Message::Block(chain.blocks[1].clone()));
    raw_is_done(&mut raw);
    assert!(node.service.last_failure().is_some());
    std::fs::create_dir(dir).unwrap();
    time.pass(10);
    node.service.network().tick();
    assert_eq!(raw.serve_headers(&chain), Some(ids));
    raw.send(&Message::Block(chain.blocks[1].clone()));
    until(&time, &[&node], || node.tip() == chain.tip());
}

/// If this node's disk fails, the block is tried again after a while. No peer is to blame.
#[test]
fn a_disk_that_fails_once() {
    let chain = Blocks::new().grow(40, b"a");
    let time = Time::new();
    let source = Node::with(&time, &chain);
    // The first operation after the store was opened.
    let mut disk = Disk::new();
    drop(disk.open());
    disk.blocks = disk.blocks.after_kill(Fault::Never);
    drop(disk.open());
    let before = disk.blocks.changes_made();
    disk.blocks = disk.blocks.after_kill(Fault::Once(before));
    let node = Node::start(&time, &[source.address], disk);
    until(&time, &[&source, &node], || {
        node.service.last_failure().is_some()
    });
    assert_eq!(node.tip(), genesis_id());
    assert!(!node.is_invalid(&chain.ids[1]));
    assert_eq!(node.service.network().connections(), 1);
    // The header disk does not get another chance, so its failure goes first.
    let before = node.service.last_failure();
    let of_headers = |h: &mut HeaderSync<_>| {
        node.disk.headers.fail_next_read("headers.redb");
        h.tree().height(&chain.ids[1]);
        h.failure().map(|e| e.to_string())
    };
    let failure = node.service.with_headers(of_headers);
    assert!(failure.is_some());
    assert_ne!(failure, before);
    assert_eq!(node.service.last_failure(), failure);
}

/// Blocks that wait for their parent are gone after a restart, and are requested again. What is in
/// the store stays.
#[test]
fn a_restart_in_the_middle() {
    let chain = Blocks::new().grow(8, b"a");
    let (time, node, mut raw, socket, ids) = asked_by_hand(&chain);
    assert_eq!(ids, chain.ids[1..]);
    for id in &ids[..3] {
        raw.send(&Message::Block(chain.find(id).unwrap()));
    }
    until(&time, &[], || node.tip() == chain.ids[3]);
    drop(node.service);
    let disk = Disk {
        blocks: node.disk.blocks.after_kill(Fault::Never),
        ..node.disk
    };
    std::fs::write(disk.bodies.0.join("5.body"), b"an old one").unwrap();
    let node = Node::start(&time, &[socket.local_addr().unwrap()], disk);
    assert_eq!(node.tip(), chain.ids[3]);
    assert_eq!(node.disk.bodies.files(), 0);
    let mut raw = Raw::accept(&socket, &time, &node);
    let ids = raw.serve_headers(&chain).unwrap();
    assert_eq!(ids, chain.ids[4..]);
    for id in ids {
        raw.send(&Message::Block(chain.find(&id).unwrap()));
    }
    until(&time, &[&node], || node.tip() == chain.tip());
}

/// Dropping a node waits for the block that the store is checking, and for nothing else.
#[test]
fn a_node_stops_while_it_checks_a_block() {
    let chain = Blocks::new().grow(8, b"a");
    let (time, node, mut raw, _socket, ids) = asked_by_hand(&chain);
    let gate = node.disk.gate.clone();
    let closed = gate.lock().unwrap();
    for id in ids {
        raw.send(&Message::Block(chain.find(&id).unwrap()));
    }
    // The first one is being checked, and all are on disk until it is done.
    until(&time, &[], || node.disk.bodies.files() == 8);
    // Its headers still work meanwhile.
    raw.send(&Message::Ping(1));
    assert!(matches!(raw.next(), Some(Message::Pong(1))));
    let Node { service, store, .. } = node;
    let stop = std::thread::spawn(move || drop(service));
    std::thread::sleep(Duration::from_millis(50));
    assert!(!stop.is_finished());
    drop(closed);
    stop.join().unwrap();
    assert_eq!(store.lock().unwrap().height(), 1);
    assert_eq!(raw.next(), None);
}

/// A node whose header disk fails is not in sync, and tells its operator.
#[test]
fn the_header_disk_fails() {
    let chain = Blocks::new().grow(30, b"a");
    let (time, node, mut raw, _socket, ids) = asked_by_hand(&chain);
    raw.send(&Message::Block(chain.find(&ids[0]).unwrap()));
    until(&time, &[&node], || node.tip() == chain.ids[1]);
    assert_eq!(node.service.last_failure(), None);
    node.disk.headers.fail_next_read("headers.redb");
    for _ in 0..3 {
        time.pass(1);
        node.service.network().tick();
    }
    assert!(node.service.last_failure().is_some());
    assert!(!node.service.is_synced(), "it has 1 of 30 blocks");
}

/// The directory for waiting blocks: only its own files go, and damage is a local failure.
#[test]
fn waiting_blocks_on_disk() {
    let dir = block_chain::Dir::new();
    let bodies = Bodies::open(&dir.0).unwrap();
    let (one, two) = (
        bodies.write(b"one").unwrap(),
        bodies.write(b"other").unwrap(),
    );
    assert_eq!((one.length, two.length), (3, 5));
    assert_eq!(bodies.read(&one).unwrap(), b"one");
    assert_eq!(bodies.read(&two).unwrap(), b"other");
    assert_eq!(dir.files(), 2);
    bodies.remove(&one);
    assert!(bodies.read(&one).is_err());
    let path = dir.0.join("1.body");
    for damaged in [&b"othes"[..], b"othe", b"other!", b""] {
        std::fs::write(&path, damaged).unwrap();
        assert!(bodies.read(&two).is_err());
    }
    for name in ["notes.txt", "x.body", ".body"] {
        std::fs::write(dir.0.join(name), b"").unwrap();
    }
    Bodies::open(&dir.0).unwrap();
    assert_eq!(dir.files(), 3);
    // A directory whose parent is missing is a mistake of the operator.
    assert!(Bodies::open(dir.0.join("no/where")).is_err());
}
