//! Nodes that give each other blocks over real sockets on loopback, with a block store on a
//! simulated disk (`docs/p2p-wire.md` §8). Which blocks a node requests from whom is in
//! `p2p_download.rs`. All nodes of a test share one clock, which the test sets.

mod block_chain;
mod common;
mod header_chain;

use block_chain::{spend, Blocks, Disk, Store, TestPool};
use common::{open_headers, Fault};
use core_types::codec::{Block, BlockHeader, Transaction};
use core_types::Hash32;
use header_chain::{TestRules, START};
use node::chain::Added;
use node::p2p::compact::{Recent, RECENT_BLOCKS};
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
        self.answer()
    }

    /// The transactions of a block, or `None` if the node does not have them.
    fn ask_txs(&mut self, block_id: Hash32, indexes: &[u16]) -> Option<Vec<Transaction>> {
        self.send(&Message::GetBlockTxn(GetBlockTxn {
            block_id,
            indexes: indexes.to_vec(),
        }));
        match self.answer() {
            Message::BlockTxn(answer) if answer.block_id == block_id => Some(answer.txs),
            Message::NotFound(NotFound::BlockTxn(id)) if id == block_id => None,
            other => panic!("{other:?}"),
        }
    }

    /// The next message that is about blocks and no announcement.
    fn answer(&mut self) -> Message {
        loop {
            match self.next().unwrap() {
                answer @ (Message::Block(_)
                | Message::CmpctBlock(_)
                | Message::BlockTxn(_)
                | Message::NotFound(_)) => return answer,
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

/// What a node gives: only blocks of its validated chain, in the order of the request, and the last
/// ten in compact form if a peer asks for that.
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
    for height in [0, 1, 2, 3, 12] {
        let id = chain.ids[height];
        let block = Message::Block(chain.blocks[height].clone());
        assert_eq!(raw.ask(GetBlock::Full(vec![id])), block);
        match raw.ask(GetBlock::Compact(id)) {
            Message::CmpctBlock(compact) => {
                assert!(height > 2);
                assert_eq!(compact.header, chain.blocks[height].header);
            }
            full => assert!(full == block && height <= 2),
        }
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
        let longer = chain.clone().grow(1, b"b");
        let seeds: Vec<_> = (0..3).map(|_| listener()).collect();
        let addresses: Vec<_> = seeds.iter().map(|(_, a)| *a).collect();
        let node = Node::new(&time, &addresses);
        let is_first = || node.service.with_headers(|h| h.is_first_sync());
        let mut open = Vec::new();
        for (n, (socket, _)) in seeds.iter().enumerate() {
            if n == 2 {
                // The node makes a block. Nobody hears of it yet.
                node.make(&longer, blocks + 1);
            }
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
        // Now the first seed does.
        let news = Message::Headers(Headers {
            request_id: 0,
            headers: vec![longer.blocks[blocks + 1].header.clone()],
        });
        while open[0].next().unwrap() != news {}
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

// ------------------------------------------------------------ compact blocks

/// Waits until this is true, while the clock stands still.
fn soon(what: impl Fn() -> bool) {
    for _ in 0..4_000 {
        if what() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("it never happens");
}

fn compact(chain: &Blocks, height: usize, nonce: u64) -> CmpctBlock {
    let recent = Recent::new(sha3, chain.ids[height], chain.bytes(height), nonce);
    recent.unwrap().compact().clone()
}

fn spends(from: u32, n: u32) -> Vec<Transaction> {
    (from..from + n).map(|i| spend(i, i as usize)).collect()
}

impl Raw {
    /// Waits for a message of this node that `is` accepts, and answers questions for headers.
    fn until(&mut self, chain: &Blocks, is: impl Fn(&Message) -> bool) -> Message {
        loop {
            let message = self.next().unwrap();
            if is(&message) {
                return message;
            }
            match message {
                Message::GetHeaders(request) => {
                    let place = |id| chain.ids.iter().position(|i| i == id);
                    let from = request.locator.iter().find_map(place).unwrap() + 1;
                    let headers = chain.blocks[from..].iter().map(|b| b.header.clone());
                    self.send(&Message::Headers(Headers {
                        request_id: request.request_id,
                        headers: headers.collect(),
                    }));
                }
                Message::Ping(nonce) => self.send(&Message::Pong(nonce)),
                Message::Hello(_) | Message::Ready | Message::GetAddr => {}
                Message::Headers(_) | Message::SetRelay(_) => {}
                other => panic!("{other:?}"),
            }
        }
    }

    fn announce(&mut self, chain: &Blocks, height: usize) {
        self.send(&Message::Headers(Headers {
            request_id: 0,
            headers: vec![chain.blocks[height].header.clone()],
        }));
    }
}

/// Nodes with a mempool relay full blocks of transactions that they know, and those they lack.
#[test]
fn compact_blocks_reach_every_node() {
    let time = Time::new();
    let mut chain = Blocks::new().grow(20, b"a");
    let first = Node::with(&time, &chain);
    let pools: [Arc<TestPool>; 2] = Default::default();
    let with_pool = |pool: &Arc<TestPool>, seed: &Node| {
        let mut disk = Disk::new();
        disk.pool = Some(pool.clone());
        Node::start(&time, &[seed.address], disk)
    };
    let second = with_pool(&pools[0], &first);
    until(&time, &[&first, &second], || second.service.is_synced());
    let third = with_pool(&pools[1], &second);
    let all = [&first, &second, &third];
    until(&time, &all, || third.service.is_synced());
    let received = || third.service.network().received().load(Ordering::Relaxed);
    let mut used = Vec::new();
    for n in 0..4 {
        let txs = spends(100 * n, 50);
        for (i, tx) in txs.iter().enumerate() {
            // The third node lacks two of each block, and the second one others.
            (i % 25 != 3).then(|| pools[0].add(tx));
            (i % 25 != 4).then(|| pools[1].add(tx));
        }
        chain = chain.grow_with(b"b", txs);
        let before = received();
        first.make(&chain, 21 + n as usize);
        soon(|| third.tip() == chain.tip());
        used.push(received() - before);
    }
    // Two transactions of about 8,000 bytes and little else, where the block has 50.
    println!("{used:?} bytes");
    assert!(
        used.iter().all(|bytes| (16_000..25_000).contains(bytes)),
        "{used:?}"
    );
    let store = third.store.lock().unwrap();
    assert_eq!(store.block(&chain.tip()).unwrap(), Some(chain.bytes(24)));
}

/// What a node gives to a peer that asks for single transactions: those of its last ten blocks.
#[test]
fn which_transactions_are_served() {
    let time = Time::new();
    let chain = Blocks::new().grow_with(b"a", spends(0, 3));
    let chain = chain.grow_with(b"a", spends(9, 5));
    let chain = chain.grow(RECENT_BLOCKS - 1, b"a");
    let node = Node::with(&time, &chain);
    let mut raw = Raw::connect(&node);
    let txs = chain.blocks[2].txs.as_slice();
    let some = [0, 2, 5].map(|i: u16| txs[usize::from(i)].clone());
    assert_eq!(raw.ask_txs(chain.ids[2], &[0, 2, 5]).unwrap(), some);
    assert_eq!(raw.ask_txs(chain.ids[1], &[0]), None);
    assert_eq!(raw.ask_txs([7; 32], &[0]), None);
    raw.send(&Message::GetBlockTxn(GetBlockTxn {
        block_id: chain.ids[2],
        indexes: vec![1, 6],
    }));
    assert!(raw.is_closed(&chain), "the block has six");
}

/// A peer that asks for pushes gets them before this node has checked the block, and no
/// announcement. The others hear of it once it is checked.
#[test]
fn a_push_does_not_wait_for_the_check() {
    let chain = Blocks::new().grow(3, b"a").grow_with(b"a", spends(0, 2));
    let old = chain.clone().cut(3);
    let (time, node, mut raw, _socket, ids) = asked_by_hand(&old);
    for id in ids {
        raw.send(&Message::Block(chain.find(&id).unwrap()));
    }
    until(&time, &[&node], || node.service.is_synced());
    let (mut pushed_to, mut told) = (Raw::connect(&node), Raw::connect(&node));
    pushed_to.send(&Message::SetRelay(true));
    for peer in [&mut pushed_to, &mut told] {
        peer.send(&Message::Ping(1));
        peer.until(&old, |m| *m == Message::Pong(1));
    }
    let gate = node.disk.gate.clone();
    let closed = gate.lock().unwrap();
    raw.announce(&chain, 4);
    raw.until(&chain, |m| {
        matches!(m, Message::GetBlock(GetBlock::Full(_)))
    });
    raw.send(&Message::Block(chain.blocks[4].clone()));
    let push = pushed_to.until(&old, |m| matches!(m, Message::CmpctBlock(_)));
    let Message::CmpctBlock(push) = push else {
        panic!()
    };
    assert_eq!(push, compact(&chain, 4, push.nonce));
    // It can be rebuilt too, although the node has not checked the block.
    let txs = pushed_to.ask_txs(chain.ids[4], &[1, 2]).unwrap();
    assert_eq!(txs, chain.blocks[4].txs.as_slice()[1..]);
    let missing = Message::NotFound(NotFound::Blocks(vec![chain.ids[4]]));
    assert_eq!(pushed_to.ask(GetBlock::Full(vec![chain.ids[4]])), missing);
    assert_eq!(node.tip(), chain.ids[3]);
    drop(closed);
    let header = chain.blocks[4].header.clone();
    let is_told = |m: &Message| matches!(m, Message::Headers(h) if h.headers == [header.clone()]);
    told.until(&old, is_told);
    // Nothing more comes to the first one.
    pushed_to.send(&Message::Ping(2));
    assert_eq!(pushed_to.next(), Some(Message::Pong(2)));

    // A block of the node's own is pushed as well, until the peer has enough.
    let chain = chain.grow(2, b"c");
    node.make(&chain, 5);
    pushed_to.until(
        &chain,
        |m| matches!(m, Message::CmpctBlock(c) if c.header == chain.blocks[5].header),
    );
    pushed_to.send(&Message::SetRelay(false));
    pushed_to.send(&Message::Ping(3));
    assert_eq!(pushed_to.next(), Some(Message::Pong(3)));
    node.make(&chain, 6);
    assert!(matches!(pushed_to.next(), Some(Message::Headers(_))));
}

/// A block is not pushed before its parent is validated (§8.1).
#[test]
fn no_push_before_the_parent_is_checked() {
    let chain = Blocks::new().grow(5, b"a");
    let old = chain.clone().cut(3);
    let (time, node, mut raw, _socket, ids) = asked_by_hand(&old);
    for id in ids {
        raw.send(&Message::Block(chain.find(&id).unwrap()));
    }
    until(&time, &[&node], || node.service.is_synced());
    let mut pushed_to = Raw::connect(&node);
    pushed_to.send(&Message::SetRelay(true));
    pushed_to.send(&Message::Ping(1));
    pushed_to.until(&old, |m| *m == Message::Pong(1));
    let gate = node.disk.gate.clone();
    let closed = gate.lock().unwrap();
    for height in [4, 5] {
        raw.announce(&chain, height);
        raw.until(&chain, |m| {
            matches!(m, Message::GetBlock(GetBlock::Full(_)))
        });
        raw.send(&Message::Block(chain.blocks[height].clone()));
    }
    // The node has handled both by the time it answers.
    raw.send(&Message::Ping(2));
    raw.until(&chain, |m| *m == Message::Pong(2));
    pushed_to.send(&Message::Ping(2));
    let is_4 =
        |m: &Message| matches!(m, Message::CmpctBlock(c) if c.header == chain.blocks[4].header);
    pushed_to.until(&old, is_4);
    assert_eq!(pushed_to.next(), Some(Message::Pong(2)));
    drop(closed);
    // Now it is validated itself.
    let is_5 =
        |m: &Message| matches!(m, Message::CmpctBlock(c) if c.header == chain.blocks[5].header);
    pushed_to.until(&old, is_5);
}

/// A node with a mempool, whose only peer is written by hand and shall push blocks now.
fn pushed_by_hand(chain: &Blocks, synced: usize, pool: &Arc<TestPool>) -> (Time, Node, Raw) {
    let time = Time::new();
    let (socket, address) = listener();
    let mut disk = Disk::new();
    disk.pool = Some(pool.clone());
    let node = Node::start(&time, &[address], disk);
    let mut raw = Raw::accept(&socket, &time, &node);
    let ids = raw.serve_headers(&chain.clone().cut(synced)).unwrap();
    for id in ids {
        raw.send(&Message::Block(chain.find(&id).unwrap()));
    }
    until(&time, &[&node], || node.service.is_synced());
    // The first new block is requested, and selects the peer.
    raw.announce(chain, synced + 1);
    let asked = raw.until(chain, |m| matches!(m, Message::GetBlock(_)));
    let id = chain.ids[synced + 1];
    assert_eq!(asked, Message::GetBlock(GetBlock::Compact(id)));
    raw.send(&Message::CmpctBlock(compact(chain, synced + 1, 3)));
    raw.until(chain, |m| *m == Message::SetRelay(true));
    assert_eq!(node.tip(), id);
    (time, node, raw)
}

#[test]
fn pushes_by_hand() {
    let pool = Arc::new(TestPool::default());
    let known = spends(0, 6);
    known.iter().for_each(|tx| pool.add(tx));
    let new = spends(50, 2);
    let mixed = vec![
        known[0].clone(),
        new[0].clone(),
        known[1].clone(),
        new[1].clone(),
    ];
    let chain = Blocks::new().grow(4, b"a");
    let chain = chain.grow_with(b"a", known[2..4].to_vec());
    let chain = chain.grow_with(b"a", mixed).grow_with(b"a", spends(80, 2));
    let chain = chain.grow_with(b"a", spends(90, 1)).grow(1, b"a");
    let (time, node, mut raw) = pushed_by_hand(&chain, 3, &pool);
    // Everything is known.
    raw.send(&Message::CmpctBlock(compact(&chain, 5, 1)));
    soon(|| node.tip() == chain.ids[5]);
    let is_for_txs = |m: &Message| matches!(m, Message::GetBlockTxn(_));
    let asks = |height: usize, indexes: &[u16]| {
        Message::GetBlockTxn(GetBlockTxn {
            block_id: chain.ids[height],
            indexes: indexes.to_vec(),
        })
    };
    let gives = |height: usize, txs: &[Transaction]| {
        Message::BlockTxn(BlockTxn {
            block_id: chain.ids[height],
            txs: txs.to_vec(),
        })
    };
    // Two are not.
    raw.send(&Message::CmpctBlock(compact(&chain, 6, 1)));
    assert_eq!(raw.until(&chain, is_for_txs), asks(6, &[2, 4]));
    raw.send(&gives(6, &new));
    soon(|| node.tip() == chain.ids[6]);
    // Wrong ones cost the peer its place, but not the connection.
    raw.send(&Message::CmpctBlock(compact(&chain, 7, 1)));
    assert_eq!(raw.until(&chain, is_for_txs), asks(7, &[1, 2]));
    raw.send(&gives(7, &new));
    let mut got = [raw.next().unwrap(), raw.next().unwrap()];
    got.sort_by_key(|m| matches!(m, Message::SetRelay(_)));
    let full = |height: usize| Message::GetBlock(GetBlock::Full(vec![chain.ids[height]]));
    assert_eq!(got, [full(7), Message::SetRelay(false)]);
    raw.send(&Message::Block(chain.blocks[7].clone()));
    soon(|| node.tip() == chain.ids[7]);
    // One that crossed with the message is still used. The peer may lack the transactions.
    raw.send(&Message::CmpctBlock(compact(&chain, 8, 1)));
    assert_eq!(raw.until(&chain, is_for_txs), asks(8, &[1]));
    raw.send(&Message::NotFound(NotFound::BlockTxn(chain.ids[8])));
    assert_eq!(
        raw.until(&chain, |m| matches!(m, Message::GetBlock(_))),
        full(8)
    );
    raw.send(&Message::Block(chain.blocks[8].clone()));
    soon(|| node.tip() == chain.ids[8]);
    // After a minute it breaks a rule.
    time.pass(61);
    raw.send(&Message::CmpctBlock(compact(&chain, 9, 1)));
    assert!(raw.is_closed(&chain));
    assert_eq!(node.disk.bodies.files(), 0);
}

/// An invalid block costs the peer that pushed it nothing. One that was asked for it goes.
#[test]
fn an_invalid_compact_block() {
    let pool = Arc::new(TestPool::default());
    let chain = Blocks::new().grow(4, b"a").grow_invalid();
    let (_time, node, mut raw) = pushed_by_hand(&chain, 3, &pool);
    raw.send(&Message::CmpctBlock(compact(&chain, 5, 1)));
    soon(|| node.is_invalid(&chain.ids[5]));
    raw.send(&Message::Ping(1));
    raw.until(&chain, |m| *m == Message::Pong(1));
    // Another peer can push it later without having checked it either, which is not a rule broken.
    raw.send(&Message::CmpctBlock(compact(&chain, 5, 1)));
    raw.send(&Message::Ping(2));
    raw.until(&chain, |m| *m == Message::Pong(2));

    let chain = Blocks::new().grow(3, b"a").grow_invalid();
    let time = Time::new();
    let (socket, address) = listener();
    let mut disk = Disk::new();
    disk.pool = Some(pool);
    let node = Node::start(&time, &[address], disk);
    let mut raw = Raw::accept(&socket, &time, &node);
    for id in raw.serve_headers(&chain.clone().cut(3)).unwrap() {
        raw.send(&Message::Block(chain.find(&id).unwrap()));
    }
    until(&time, &[&node], || node.service.is_synced());
    raw.announce(&chain, 4);
    raw.until(&chain, |m| {
        matches!(m, Message::GetBlock(GetBlock::Compact(_)))
    });
    raw.send(&Message::CmpctBlock(compact(&chain, 4, 1)));
    assert!(raw.is_closed(&chain));
    assert!(node.is_invalid(&chain.ids[4]));
}
