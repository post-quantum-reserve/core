//! `node::p2p::service` over real sockets on loopback: whether the connections and the choice of
//! peers and header sync are joined as `docs/p2p-wire.md` §§7, 10 and 12 want. All nodes of a test
//! share one clock, which the test sets. What the finder decides is in `p2p_finder.rs`, and what
//! header sync decides in `p2p_sync.rs`.

mod block_chain;
mod common;
mod header_chain;

use block_chain::Disk;
use core_types::codec::{block_id, BlockHeader};
use core_types::Hash32;
use header_chain::{genesis, header, tree, Chain, TestRules, EASY, EASY_WORK, START};
use node::p2p::finder::{self, Finder, Now, Seed};
use node::p2p::frame::{encode, magic, FrameHeader, HEADER_BYTES};
use node::p2p::message::*;
use node::p2p::network::{Clock, Config, MAX_INBOUND};
use node::p2p::peers::{Outbound, PeerId};
use node::p2p::service;
use node::p2p::storage::Storage;
use node::p2p::sync::HeaderSync;
use sha3::{Digest, Sha3_256};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

const MINUTE: u64 = 60;
/// Longest wait for something that has to happen.
const SOON: Duration = Duration::from_secs(20);
/// Wait for something that must not happen.
const A_WHILE: Duration = Duration::from_millis(100);

fn hash(tag: u8, data: &[u8]) -> Hash32 {
    let hasher = Sha3_256::new().chain_update([tag]).chain_update(data);
    hasher.finalize().into()
}

type Service = service::Service<TestRules>;

fn genesis_id() -> Hash32 {
    block_id(&hash, &genesis())
}

/// The clock of all nodes in a test, in Unix seconds.
#[derive(Clone)]
struct Time(Arc<AtomicU64>);

impl Time {
    fn new() -> Self {
        Time(Arc::new(AtomicU64::new(START * 1_000_000_000)))
    }

    fn clock(&self) -> Clock {
        Clock::Manual(self.0.clone())
    }

    fn pass(&self, seconds: u64) {
        self.0.fetch_add(seconds * 1_000_000_000, Ordering::SeqCst);
    }
}

/// A bound socket, so that a test knows the address of a node before it starts.
fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

/// An address that refuses every connection. The tests listen only on 127.0.0.1, so no other test
/// can get this port.
fn dead(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 2], port))
}

fn finder(time: &Time, seeds: &[SocketAddr], own: Option<SocketAddr>) -> Finder {
    let seed = |addr: &SocketAddr| Seed {
        addr: *addr,
        operator: None,
    };
    let config = finder::Config {
        seeds: seeds.iter().map(seed).collect(),
        own: own.map(|addr| (addr, 0)),
        private: true,
    };
    // Any port differs between two nodes of a test, so their random numbers do too.
    let random = hash(0, format!("{own:?}").as_bytes());
    Finder::new(config, hash, random, Now::read(&time.clock()))
}

fn service(time: &Time, finder: Finder) -> Service {
    syncing_service(time, finder, 0, None)
}

/// With this many blocks as `MIN_CHAIN_WORK`.
fn syncing_service(
    time: &Time,
    finder: Finder,
    min_blocks: u64,
    storage: Option<Storage>,
) -> Service {
    let config = Config {
        genesis_id: genesis_id(),
        services: 0,
        agent: String::new(),
        wants_transactions: true,
    };
    let min_work = min_blocks * EASY_WORK;
    let now = Now::read(&time.clock());
    let headers = HeaderSync::new(tree(hash), TestRules { min_work }, hash, now);
    Service::start(config, finder, headers, storage, hash, time.clock()).unwrap()
}

/// Gives a node the headers of this chain, as if it had validated the blocks.
fn give(node: &Service, chain: &Chain) {
    node.with_headers(|h| {
        assert!(h.add_own_chain(chain.headers.clone()));
    });
    assert!(node.new_block(chain.tip()));
}

fn best(node: &Service) -> Hash32 {
    node.with_headers(|h| h.tree().best())
}

/// Waits until no frame is on its way in any node. A frame between two sockets shows in neither,
/// so this has to hold for a moment.
fn settle(nodes: &[&Service]) {
    let mut calm = 0;
    for _ in 0..2_000 {
        let still = nodes.iter().all(|n| n.network().moving() == (0, 0));
        calm = if still { calm + 1 } else { 0 };
        if calm == 5 {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("the nodes never settle");
}

/// One second passes in each node.
fn step(time: &Time, nodes: &[&Service]) {
    time.pass(1);
    nodes.iter().for_each(|n| n.network().tick());
    settle(nodes);
}

fn wait(what: impl Fn() -> bool) {
    for _ in 0..2_000 {
        if what() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("it never happens");
}

/// A peer that writes its messages by hand.
struct Raw(TcpStream);

impl Raw {
    fn new(socket: TcpStream) -> Self {
        socket.set_read_timeout(Some(SOON)).unwrap();
        Raw(socket)
    }

    fn accept(listener: &TcpListener) -> Self {
        Raw::new(listener.accept().unwrap().0)
    }

    fn send(&mut self, message: &Message) {
        let frame = encode(message, magic(&genesis_id())).unwrap();
        self.0.write_all(&frame).unwrap();
    }

    fn next(&mut self) -> Message {
        self.next_or_end().unwrap()
    }

    /// `None` once the node has closed the connection.
    fn next_or_end(&mut self) -> Option<Message> {
        let mut head = [0; HEADER_BYTES];
        if let Err(e) = self.0.read_exact(&mut head) {
            assert!(!is_timeout(&e), "nothing comes");
            return None;
        }
        let header = FrameHeader::parse(&head, magic(&genesis_id())).unwrap();
        let mut payload = vec![0; header.length as usize];
        self.0.read_exact(&mut payload).unwrap();
        header.verify(&payload).unwrap();
        Some(Message::decode(header.kind().unwrap(), &payload, &hash).unwrap())
    }

    /// Shakes hands with a node, whichever side opened the connection.
    fn shake(&mut self, nonce: u64) -> Hello {
        self.send(&hello(nonce));
        self.send(&Message::Ready);
        let Message::Hello(hello) = self.next() else {
            panic!()
        };
        assert_eq!(self.next(), Message::Ready);
        hello
    }

    fn connect(address: SocketAddr, nonce: u64) -> Self {
        let mut raw = Raw::new(TcpStream::connect(address).unwrap());
        raw.shake(nonce);
        raw
    }

    /// Waits for a `getheaders` and has nothing new.
    fn answer_getheaders(&mut self) {
        loop {
            if let Message::GetHeaders(request) = self.next() {
                self.send(&no_headers(request.request_id));
                return;
            }
        }
    }

    /// Has nothing new for a node that asks, and returns once the node has handled all that was sent.
    fn catch_up(&mut self) {
        self.what_else_comes();
    }

    /// Like [`Raw::catch_up`]. Gives back the messages that need no answer.
    fn what_else_comes(&mut self) -> Vec<Message> {
        let mut others = Vec::new();
        let mut asked = true;
        while asked {
            asked = false;
            self.send(&Message::Ping(1));
            loop {
                match self.next() {
                    Message::Pong(1) => break,
                    Message::GetHeaders(request) => {
                        asked = true;
                        self.send(&no_headers(request.request_id));
                    }
                    Message::Ping(nonce) => {
                        asked = true;
                        self.send(&Message::Pong(nonce));
                    }
                    other => others.push(other),
                }
            }
        }
        others
    }

    /// Returns once the node has handled all that was sent, or has closed the connection.
    fn until_handled(&mut self) {
        let ping = encode(&Message::Ping(9), magic(&genesis_id())).unwrap();
        // This fails if it is closed already.
        let _ = self.0.write_all(&ping);
        while self.next_or_end().is_some_and(|m| m != Message::Pong(9)) {}
    }

    /// Announces a header with an unknown parent, so the node asks what lies beyond its best header.
    /// Returns the number of that request and the best header.
    fn best_header(&mut self) -> (u32, Hash32) {
        let mut unknown = genesis();
        unknown.prev_hash = [0xee; 32];
        self.send(&Message::Headers(Headers {
            request_id: 0,
            headers: vec![unknown],
        }));
        let Message::GetHeaders(request) = self.next() else {
            panic!()
        };
        self.send(&no_headers(request.request_id));
        (request.request_id, request.locator[0])
    }

    /// Whether the node closes the connection soon. That no byte comes is not enough.
    fn is_closed(&mut self) -> bool {
        match self.0.read(&mut [0]) {
            Ok(bytes) => bytes == 0,
            Err(e) => !is_timeout(&e),
        }
    }

    fn is_silent(&mut self) {
        self.0.set_read_timeout(Some(A_WHILE)).unwrap();
        assert!(self.0.read(&mut [0]).is_err());
        self.0.set_read_timeout(Some(SOON)).unwrap();
    }
}

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

fn no_headers(request_id: u32) -> Message {
    let headers = Vec::new();
    Message::Headers(Headers {
        request_id,
        headers,
    })
}

fn hello(nonce: u64) -> Message {
    Message::Hello(Hello {
        max_version: 1,
        min_version: 1,
        genesis_id: genesis_id(),
        services: 0,
        nonce,
        height: 0,
        flags: WANTS_TRANSACTIONS,
        agent: String::new(),
    })
}

fn claim(addr: SocketAddr) -> AddrEntry {
    AddrEntry {
        last_seen: START,
        services: 0,
        ip: addr.ip(),
        port: addr.port(),
    }
}

fn was_dialled(listener: &TcpListener) -> bool {
    listener.set_nonblocking(true).unwrap();
    let dialled = listener.accept().is_ok();
    listener.set_nonblocking(false).unwrap();
    dialled
}

/// Two nodes that know only the same seed find each other through it.
#[test]
fn nodes_find_each_other() {
    let time = Time::new();
    let (seed_socket, seed_address) = listener();
    let seed = service(&time, finder(&time, &[], Some(seed_address)));
    seed.listen(seed_socket).unwrap();
    let nodes: Vec<_> = (0..2)
        .map(|_| {
            let (socket, address) = listener();
            let node = service(&time, finder(&time, &[seed_address], Some(address)));
            node.listen(socket).unwrap();
            node
        })
        .collect();
    let all = [&seed, &nodes[0], &nodes[1]];
    // Each of the three has a connection with each other one, in at least one direction.
    let mut steps = 0;
    while all.iter().any(|n| n.network().connections() < 2) {
        step(&time, &all);
        steps += 1;
        assert!(steps < 30);
    }
}

/// What an outbound peer sees: `getaddr`, `getheaders`, this node's own address once, and its
/// height.
#[test]
fn messages_to_an_outbound_peer() {
    let time = Time::new();
    let (peer, address) = listener();
    let own: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let node = service(&time, finder(&time, &[address], Some(own)));
    let chain = Chain::new(hash).grow(3, EASY, 1);
    give(&node, &chain);
    node.network().tick();
    let mut raw = Raw::accept(&peer);
    assert_eq!(raw.shake(1).height, 3);
    assert_eq!(raw.next(), Message::GetAddr);
    let Message::GetHeaders(request) = raw.next() else {
        panic!()
    };
    let locator: Vec<_> = chain.ids.iter().rev().copied().collect();
    assert_eq!((request.locator, request.stop_id), (locator, [0; 32]));
    // The node may still be about to note that the `getaddr` has left.
    settle(&[&node]);
    time.pass(1);
    node.network().tick();
    let entry = AddrEntry {
        last_seen: START + 1,
        ..claim(own)
    };
    assert_eq!(raw.next(), Message::Addr(vec![entry]));
    step(&time, &[&node]);
    raw.is_silent();
}

/// The two peers for blocks only get neither a `getaddr` nor an address, but are asked for headers.
#[test]
fn messages_to_a_block_only_peer() {
    let time = Time::new();
    let sockets: Vec<_> = (0..10).map(|_| listener()).collect();
    let addresses: Vec<_> = sockets.iter().map(|(_, address)| *address).collect();
    let own = "127.0.0.1:9".parse().unwrap();
    let node = service(&time, finder(&time, &addresses, Some(own)));
    node.first_sync_done();
    let peers = sockets.into_iter().map(|(socket, _)| {
        std::thread::spawn(move || {
            let mut raw = Raw::accept(&socket);
            let hello = raw.shake(1);
            let everything = hello.flags & WANTS_TRANSACTIONS != 0;
            if everything {
                assert_eq!(raw.next(), Message::GetAddr);
            }
            raw.answer_getheaders();
            (raw, everything)
        })
    });
    let peers: Vec<_> = peers.collect();
    (0..12).for_each(|_| step(&time, &[&node]));
    let mut quiet = 0;
    for (mut raw, everything) in peers.into_iter().map(|p| p.join().unwrap()) {
        if everything {
            assert!(matches!(raw.next(), Message::Addr(_)));
        } else {
            quiet += 1;
        }
        raw.is_silent();
    }
    assert_eq!(quiet, 2);
}

/// The table answers `getaddr`, a short `addr` is passed on in one message, and a node in its first
/// sync answers `getheaders` with nothing.
#[test]
fn addresses_and_answers() {
    let time = Time::new();
    let node = service(&time, finder(&time, &[], None));
    let (socket, address) = listener();
    node.listen(socket).unwrap();
    let mut from = Raw::connect(address, 1);
    let mut to = Raw::connect(address, 2);
    // Its answer shows that the node knows this peer.
    let ask = Message::GetHeaders(GetHeaders {
        request_id: 9,
        locator: vec![genesis_id()],
        stop_id: [0; 32],
    });
    to.send(&ask);
    assert_eq!(to.next(), no_headers(9));

    let entries: Vec<_> = (1..=3)
        .map(|n| claim(SocketAddr::from(([10, 0, 0, n], 5))))
        .collect();
    from.send(&Message::Addr(entries.clone()));
    assert_eq!(to.next(), Message::Addr(entries.clone()));
    from.is_silent();

    to.send(&Message::GetAddr);
    let Message::Addr(mut answer) = to.next() else {
        panic!()
    };
    answer.sort_by_key(|e| e.ip);
    assert_eq!(answer, entries);
    // It has no blocks.
    to.send(&Message::GetBlock(GetBlock::Full(vec![[3; 32]])));
    let missing = Message::NotFound(NotFound::Blocks(vec![[3; 32]]));
    assert_eq!(to.next(), missing);
}

/// Of a long `addr`, C8 can leave a few entries. They are not passed on, because the message was
/// long. An announcement that the node cannot use yet does not end the connection.
#[test]
fn what_is_not_passed_on() {
    let time = Time::new();
    let node = service(&time, finder(&time, &[], None));
    let (socket, address) = listener();
    node.listen(socket).unwrap();
    let mut from = Raw::connect(address, 1);
    let mut to = Raw::connect(address, 2);
    let ping = |raw: &mut Raw| {
        raw.send(&Message::Ping(1));
        assert_eq!(raw.next(), Message::Pong(1));
    };
    to.send(&Message::TxInv(vec![[1; 32]]));
    ping(&mut to);
    let some = |from: u16, count| {
        let ports = from..from + count;
        let entries = ports.map(|port| claim(SocketAddr::from(([10, 0, 0, 1], port))));
        Message::Addr(entries.collect())
    };
    from.send(&some(1, 995));
    from.send(&some(1_001, 11));
    ping(&mut from);
    to.is_silent();
}

/// A node that heard of its own address dials it once and never again.
#[test]
fn own_address_is_dialled_once() {
    let time = Time::new();
    let node = service(&time, finder(&time, &[], None));
    let (socket, address) = listener();
    node.listen(socket).unwrap();
    let mut raw = Raw::connect(address, 1);
    raw.send(&Message::Addr(vec![claim(address)]));
    raw.send(&Message::GetAddr);
    assert_eq!(raw.next(), Message::Addr(vec![claim(address)]));
    settle(&[&node]);
    time.pass(1);
    node.network().tick();
    // It is out of the table, which `save` shows, and is not kept as a failed attempt either.
    let empty = service(&time, finder(&time, &[], None));
    wait(|| node.save() == empty.save());
    wait(|| node.network().connections() == 1);
    raw.send(&Message::Addr(vec![claim(address)]));
    for _ in 0..3 {
        // Longer than the wait after a failed attempt.
        settle(&[&node]);
        time.pass(11 * MINUTE);
        raw.catch_up();
        node.network().tick();
        raw.catch_up();
        assert_eq!(node.network().connections(), 1);
    }
}

/// A new node gets a chain of three answers from another one, in two passes, and hears of new blocks.
#[test]
fn headers_reach_a_new_node() {
    let chain = Chain::new(hash).grow(4_500, EASY, 1);
    let time = Time::new();
    time.pass(4_500 * 120);
    let (socket, address) = listener();
    let old = service(&time, finder(&time, &[], Some(address)));
    old.listen(socket).unwrap();
    give(&old, &chain);
    old.first_sync_done();
    let new = syncing_service(&time, finder(&time, &[address], None), 4_100, None);
    step(&time, &[&old, &new]);
    wait(|| new.with_headers(|h| h.is_ready()));
    assert_eq!(best(&new), chain.tip());
    // It has not checked the blocks yet, so it tells nobody.
    new.with_headers(|h| assert_eq!(h.tree().active_height(), 0));
    settle(&[&old, &new]);

    let chain = chain.grow(1, EASY, 1);
    give(&old, &chain);
    wait(|| best(&new) == chain.tip());
    // Now the other way round.
    give(&new, &chain);
    new.first_sync_done();
    let chain = chain.grow(1, EASY, 1);
    give(&new, &chain);
    wait(|| best(&old) == chain.tip());
}

/// A full answer is longer than what C19 lets one peer keep in memory. It arrives whole.
#[test]
fn the_longest_answer() {
    let chain = Chain::new(hash).grow(2_500, EASY, 1);
    let time = Time::new();
    let node = service(&time, finder(&time, &[], None));
    let (socket, address) = listener();
    node.listen(socket).unwrap();
    give(&node, &chain);
    node.first_sync_done();
    let mut raw = Raw::connect(address, 1);
    let mut ask = |locator: Hash32| {
        raw.send(&Message::GetHeaders(GetHeaders {
            request_id: 9,
            locator: vec![locator],
            stop_id: [0; 32],
        }));
    };
    ask(chain.ids[100]);
    ask(chain.ids[2_100]);
    for part in [&chain.headers[101..2_101], &chain.headers[2_101..]] {
        let expected = Headers {
            request_id: 9,
            headers: part.to_vec(),
        };
        assert!(raw.next() == Message::Headers(expected));
    }
    // Whoever does not even know genesis is on another chain.
    raw.send(&Message::GetHeaders(GetHeaders {
        request_id: 10,
        locator: vec![[9; 32]],
        stop_id: [0; 32],
    }));
    assert!(raw.is_closed());
}

/// Headers that the node has already are charged (C6), so it stops reading after 1 MiB of them.
#[test]
fn known_headers_are_charged() {
    let chain = Chain::new(hash).grow(1_990, EASY, 1);
    let time = Time::new();
    time.pass(1_990 * 120);
    let node = service(&time, finder(&time, &[], None));
    let (socket, address) = listener();
    node.listen(socket).unwrap();
    give(&node, &chain);
    node.first_sync_done();
    let mut raw = Raw::connect(address, 1);
    // An answer has 6 + 1,990 × 144 = 286,566 bytes, so four are 97,688 bytes more than C6 allows.
    for _ in 0..4 {
        let unknown = header([5; 32], START, EASY, 1);
        raw.send(&Message::Headers(Headers {
            request_id: 0,
            headers: vec![unknown],
        }));
        let Message::GetHeaders(request) = raw.next() else {
            panic!()
        };
        raw.send(&Message::Headers(Headers {
            request_id: request.request_id,
            headers: chain.headers[1..].to_vec(),
        }));
    }
    raw.send(&Message::Ping(1));
    raw.is_silent();
    // 16 KiB per second.
    time.pass(7);
    node.network().tick();
    assert_eq!(raw.next(), Message::Pong(1));
}

/// An answer that does not follow the locator is charged too, also for the next connection.
#[test]
fn answers_beside_the_locator_are_charged() {
    let chain = Chain::new(hash).grow(1, EASY, 1);
    let other = header([6; 32], START, EASY, 1);
    let mut wrong = Chain {
        hash,
        ids: vec![block_id(&hash, &other)],
        headers: vec![other],
    };
    wrong = wrong.grow(1_989, EASY, 1);
    let time = Time::new();
    let node = service(&time, finder(&time, &[], None));
    let (socket, address) = listener();
    node.listen(socket).unwrap();
    give(&node, &chain);
    node.first_sync_done();
    for n in 0..4 {
        let mut raw = Raw::connect(address, n);
        raw.send(&Message::Headers(Headers {
            request_id: 0,
            headers: vec![header([5; 32], START, EASY, 1)],
        }));
        let Message::GetHeaders(request) = raw.next() else {
            panic!()
        };
        raw.send(&Message::Headers(Headers {
            request_id: request.request_id,
            headers: wrong.headers.clone(),
        }));
        assert!(raw.is_closed());
        wait(|| node.network().connections() == 0);
    }
    // Nothing is left for a handshake.
    let mut raw = Raw::new(TcpStream::connect(address).unwrap());
    raw.send(&hello(9));
    raw.is_silent();
}

/// Header sync hears of time and of ended connections, and a node that starts with a chain says so.
#[test]
fn header_sync_hears_of_everything() {
    let time = Time::new();
    let node = service(&time, finder(&time, &[], None));
    let (socket, address) = listener();
    node.listen(socket).unwrap();
    let mut first = Raw::connect(address, 1);
    let mut second = Raw::connect(address, 2);
    first.catch_up();
    second.catch_up();
    settle(&[&node]);
    // Without an outbound peer for 10 minutes, it asks an inbound one.
    for _ in 0..10 {
        time.pass(MINUTE);
        node.network().tick();
        settle(&[&node]);
        if node.with_headers(|h| h.syncs()) == 1 {
            break;
        }
        first.catch_up();
        second.catch_up();
        settle(&[&node]);
    }
    while !matches!(first.next(), Message::GetHeaders(_)) {}
    // It leaves without an answer, which ends the sync.
    drop(first);
    wait(|| node.with_headers(|h| h.syncs()) == 0);

    // Another genesis block than the headers have.
    let start = |genesis_id, blocks| {
        let config = Config {
            genesis_id,
            services: 0,
            agent: String::new(),
            wants_transactions: true,
        };
        let now = Now::read(&time.clock());
        let mut headers = HeaderSync::new(tree(hash), TestRules { min_work: 0 }, hash, now);
        let chain = Chain::new(hash).grow(blocks, EASY, 1);
        assert!(headers.add_own_chain(chain.headers.clone()));
        headers.activate(chain.tip()).unwrap();
        let finder = finder(&time, &[], None);
        Service::start(config, finder, headers, None, hash, time.clock())
    };
    assert!(start([1; 32], 3).is_err());
    let node = start(genesis_id(), 3).unwrap();
    let (socket, address) = listener();
    node.listen(socket).unwrap();
    let mut raw = Raw::new(TcpStream::connect(address).unwrap());
    assert_eq!(raw.shake(1).height, 3);
}

/// A peer whose headers break a rule is disconnected.
#[test]
fn false_headers_disconnect() {
    let time = Time::new();
    let node = service(&time, finder(&time, &[], None));
    let (socket, address) = listener();
    node.listen(socket).unwrap();
    let mut raw = Raw::connect(address, 1);
    // The test rules take this nonce for a failed proof of work.
    let chain = Chain::new(hash).grow(1, EASY, 0xff);
    raw.send(&Message::Headers(Headers {
        request_id: 0,
        headers: chain.headers[1..].to_vec(),
    }));
    assert!(raw.is_closed());
    assert_eq!(best(&node), genesis_id());
}

/// Only a nonce that comes back during the handshake makes a node take an address for its own. A
/// peer that breaks a rule is dialled again, and one that sends the nonce back later is kept.
#[test]
fn who_is_not_this_node() {
    let time = Time::new();
    let node = service(&time, finder(&time, &[], None));
    let (socket, address) = listener();
    node.listen(socket).unwrap();
    let (peer, peer_address) = listener();
    let mut raw = Raw::connect(address, 1);
    raw.send(&Message::Addr(vec![claim(peer_address)]));
    raw.send(&Message::Ping(1));
    assert_eq!(raw.next(), Message::Pong(1));
    settle(&[&node]);
    let mut chain = Chain::new(hash);
    let mut dial = || {
        // Without outbound peers, the node asks this one for headers.
        raw.catch_up();
        settle(&[&node]);
        // The longest wait after a failed attempt.
        time.pass(32 * MINUTE);
        // It has been silent for so long that the node would close the connection.
        raw.catch_up();
        // Without a new block for so long, the node would only ask who comes next for headers.
        chain.add(START, EASY, 1);
        let block = chain.headers.last().unwrap().clone();
        assert!(node.with_headers(|h| h.add_own(block)));
        assert!(node.new_block(chain.tip()));
        node.network().tick();
        peer.set_nonblocking(true).unwrap();
        let accepted = (0..2_000).find_map(|_| {
            std::thread::sleep(Duration::from_millis(10));
            peer.accept().ok()
        });
        let (socket, _) = accepted.expect("it is not dialled");
        socket.set_nonblocking(false).unwrap();
        Raw::new(socket)
    };

    dial().send(&Message::Ready);
    wait(|| node.network().connections() == 1);
    let mut dialled = dial();
    let nonce = dialled.shake(2).nonce;
    assert_eq!(dialled.next(), Message::GetAddr);
    let mut echo = Raw::new(TcpStream::connect(address).unwrap());
    echo.send(&hello(nonce));
    assert!(echo.is_closed());
    dialled.answer_getheaders();
    dialled.send(&Message::Ping(3));
    assert_eq!(dialled.next(), Message::Pong(3));
}

/// The finder hears of attempts that fail at once, even before `connect` has returned, and of
/// connections that end. Otherwise their places would stay taken.
#[test]
fn places_become_free() {
    let time = Time::new();
    let (peer, address) = listener();
    let addresses: Vec<_> = (1..20).map(dead).chain([address]).collect();
    let node = service(&time, finder(&time, &addresses, None));
    node.first_sync_done();
    // 20 addresses for 10 places: the last is reached only if failures free theirs.
    let reached = std::thread::spawn(move || {
        let mut raw = Raw::accept(&peer);
        raw.shake(1);
        (raw, peer)
    });
    for _ in 0..60 {
        if reached.is_finished() {
            break;
        }
        time.pass(1);
        node.network().tick();
        // The connection to the last one has to be ready before more time passes.
        wait(|| node.network().connections() == 0 || reached.is_finished());
    }
    assert!(reached.is_finished());
    let (raw, peer) = reached.join().unwrap();
    settle(&[&node]);
    drop(raw);
    wait(|| node.network().connections() == 0);
    // It has answered, so it is tried again, but not before 16 minutes have passed.
    time.pass(15 * MINUTE);
    step(&time, &[&node]);
    assert!(!was_dialled(&peer), "{address} was dialled too early");
    let again = std::thread::spawn(move || Raw::accept(&peer).shake(2));
    for _ in 0..200 {
        if again.is_finished() {
            return;
        }
        time.pass(MINUTE);
        node.network().tick();
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("it is not dialled again");
}

/// A node that starts before its network does tries its seeds again after a minute.
#[test]
fn a_node_that_starts_before_its_network() {
    let time = Time::new();
    // No other test listens there, so the port stays free until this one takes it again.
    let address = {
        let unused = TcpListener::bind("127.0.0.3:0").unwrap();
        unused.local_addr().unwrap()
    };
    let node = service(&time, finder(&time, &[address], None));
    node.network().tick();
    wait(|| node.network().connections() == 0);
    let socket = TcpListener::bind(address).unwrap();
    time.pass(MINUTE - 1);
    step(&time, &[&node]);
    wait(|| {
        node.network().tick();
        node.network().connections() == 1
    });
    // Now somebody answers and drops the node, as a busy seed does. Then it waits for longer.
    drop(Raw::accept(&socket));
    wait(|| node.network().connections() == 0);
    time.pass(15 * MINUTE);
    step(&time, &[&node]);
    assert!(!was_dialled(&socket));
}

/// Places for seeds that cannot be reached stay free until the first sync ends.
#[test]
fn seeds_keep_their_places() {
    let time = Time::new();
    let node = service(&time, finder(&time, &[1, 2, 3].map(dead), None));
    let (socket, address) = listener();
    node.listen(socket).unwrap();
    // More than there are places, because two addresses can fall into one slot of the table.
    let others: Vec<_> = (0..20).map(|_| listener()).collect();
    let mut raw = Raw::connect(address, 1);
    let known = others.iter().map(|(_, address)| claim(*address)).collect();
    raw.send(&Message::Addr(known));
    raw.send(&Message::Ping(1));
    assert_eq!(raw.next(), Message::Pong(1));
    // Short of the 30 s that a handshake may take, because the others never answer.
    let dial = |places| {
        for _ in 0..12 {
            time.pass(1);
            node.network().tick();
            std::thread::sleep(Duration::from_millis(10));
        }
        wait(|| {
            node.network().tick();
            node.network().connections() == places
        });
        node.network().tick();
        assert_eq!(node.network().connections(), places);
    };
    // The test's own, five full ones and two for blocks only.
    dial(1 + 5 + 2);
    node.first_sync_done();
    dial(1 + 8 + 2);
}

/// Seconds without a block after which a node with these seeds opens its extra connection. Its
/// random numbers are always the same.
fn no_block_for(seeds: &[SocketAddr]) -> u64 {
    let time = Time::new();
    let mut finder = finder(&time, seeds, None);
    let now = Now::read(&time.clock());
    // It makes no check without a lasting peer.
    let mut dialled = None;
    finder.dial(now, |addr, kind| {
        dialled = Some((addr, kind));
        Some(PeerId(0))
    });
    let (addr, kind) = dialled.unwrap();
    let Message::Hello(hello) = hello(1) else {
        panic!()
    };
    finder.connected(PeerId(0), addr, Some(kind), &hello, now);
    time.pass(30 * MINUTE);
    let is_due = |_: &u64| {
        let mut is_due = false;
        finder.dial(Now::read(&time.clock()), |_, kind| {
            is_due = kind == Outbound::Temporary;
            None
        });
        time.pass(1);
        is_due
    };
    30 * MINUTE + (0..120).find(is_due).unwrap()
}

/// Without a new block for 30 to 32 minutes the node opens its extra connection, and a block puts
/// that off.
#[test]
fn a_new_block_puts_off_the_check() {
    let time = Time::new();
    // Eleven seeds: eight full places, two for blocks only, and one that is left.
    let sockets: Vec<_> = (0..11).map(|_| listener()).collect();
    let addresses: Vec<_> = sockets.iter().map(|(_, address)| *address).collect();
    // Its first sync goes on, so the arrival of a block counts and not its age.
    let node = service(&time, finder(&time, &addresses, None));
    let (tell, ready) = mpsc::channel();
    for (socket, _) in sockets {
        let tell = tell.clone();
        std::thread::spawn(move || {
            let mut raw = Raw::accept(&socket);
            raw.shake(1);
            // The node has ended the handshake too then, and has its answer, so that no deadline is
            // near when the clock jumps.
            raw.answer_getheaders();
            raw.catch_up();
            let _ = tell.send(());
            raw.0.set_read_timeout(None).unwrap();
            let _ = std::io::copy(&mut raw.0, &mut std::io::sink());
        });
    }
    let connections = || node.network().connections();
    for n in 1..=10 {
        step(&time, &[&node]);
        assert_eq!(connections(), n);
        ready.recv_timeout(SOON).unwrap();
    }
    settle(&[&node]);
    // No tick on the way: the first one sends a `ping` to each peer, and 60 s later it is not late yet.
    time.pass(29 * MINUTE);
    give(&node, &Chain::new(hash).grow(1, EASY, 1));
    time.pass(no_block_for(&addresses) - 1);
    node.network().tick();
    assert_eq!(connections(), 10);
    settle(&[&node]);
    time.pass(1);
    node.network().tick();
    assert_eq!(connections(), 11);
}

/// Peers that shake hands with every node that connects to them, and then arrive through the channel.
fn peers(count: usize) -> (Vec<SocketAddr>, mpsc::Receiver<Raw>) {
    let sockets: Vec<_> = (0..count).map(|_| listener()).collect();
    let addresses = sockets.iter().map(|(_, address)| *address).collect();
    let (tell, reached) = mpsc::channel();
    for (socket, _) in sockets {
        let tell = tell.clone();
        std::thread::spawn(move || loop {
            let mut raw = Raw::accept(&socket);
            raw.shake(1);
            if tell.send(raw).is_err() {
                return;
            }
        });
    }
    (addresses, reached)
}

/// A node after its first sync, with ten lasting peers that have nothing new, and an eleventh address
/// that nobody has dialled. Every peer that the node connects to arrives through the channel.
struct Crowded {
    node: Service,
    peers: Vec<Raw>,
    reached: mpsc::Receiver<Raw>,
}

impl Crowded {
    fn new(time: &Time) -> Self {
        time.pass(60 * MINUTE);
        let (addresses, reached) = peers(11);
        let node = service(time, finder(time, &addresses, None));
        node.first_sync_done();
        let peers = Vec::new();
        let mut crowded = Crowded {
            node,
            peers,
            reached,
        };
        for n in 1..=10 {
            time.pass(1);
            let mut raw = crowded.dialled(n);
            raw.catch_up();
            crowded.peers.push(raw);
        }
        crowded
    }

    fn connections(&self) -> usize {
        self.node.network().connections()
    }

    /// The node opens a connection now, without any more time, and has this many then.
    fn dialled(&self, count: usize) -> Raw {
        wait(|| {
            self.node.network().tick();
            self.connections() == count
        });
        self.reached.recv_timeout(SOON).unwrap()
    }

    /// Gives the node an old block, which is no news, so it asks somebody else. That peer shows this
    /// many more blocks. Returns it, and the chain with them.
    fn check(&self, time: &Time, blocks: usize) -> (Raw, Chain) {
        let now = time.clock().unix();
        let mut chain = Chain::new(hash);
        chain.add(now - 40 * MINUTE, EASY, 1);
        give(&self.node, &chain);
        let mut peer = self.dialled(11);
        let Message::GetHeaders(request) = peer.next() else {
            panic!()
        };
        assert_eq!(request.locator[0], chain.tip());
        (0..blocks).for_each(|_| chain.add(now, EASY, 1));
        peer.send(&Message::Headers(Headers {
            request_id: request.request_id,
            headers: chain.headers[2..].to_vec(),
        }));
        peer.catch_up();
        // The node has announced its own block to all of them, and that has to arrive before the
        // clock moves.
        settle(&[&self.node]);
        (peer, chain)
    }
}

/// The node finds out that its peers hide blocks. The seed that shows them stays, a full peer
/// leaves, and there is room for the next check.
#[test]
fn hidden_blocks_change_a_peer() {
    let time = Time::new();
    let mut crowded = Crowded::new(&time);
    let (mut honest, chain) = crowded.check(&time, 2);
    // The others have 2 minutes and 5 seconds for each of the two blocks.
    time.pass(129);
    crowded.node.network().tick();
    honest.catch_up();
    crowded.peers.iter_mut().for_each(Raw::catch_up);
    settle(&[&crowded.node]);
    assert_eq!(crowded.connections(), 11);
    time.pass(1);
    crowded.node.network().tick();
    assert_eq!(honest.next(), Message::GetAddr);
    // Now it is asked like the others, whose requests start at the best header.
    let Message::GetHeaders(request) = honest.next() else {
        panic!()
    };
    assert_eq!(request.locator[0], chain.ids[1]);
    honest.send(&no_headers(request.request_id));
    wait(|| crowded.connections() == 10);
    settle(&[&crowded.node]);

    // The other one no longer takes the temporary place, or there would be no room for this one. It
    // is the peer that left, and by now it may be tried again.
    time.pass(32 * MINUTE);
    let mut next = crowded.dialled(11);
    next.answer_getheaders();
    assert!(next.is_closed());
}

/// Once the node has the block that a temporary peer has shown, that peer leaves, and nobody has
/// hidden anything.
#[test]
fn a_block_that_arrives_ends_the_check() {
    let time = Time::new();
    let mut crowded = Crowded::new(&time);
    let (_peer, chain) = crowded.check(&time, 1);
    give(&crowded.node, &chain);
    crowded.node.network().tick();
    wait(|| crowded.connections() == 10);
    settle(&[&crowded.node]);
    time.pass(125);
    crowded.node.network().tick();
    settle(&[&crowded.node]);
    crowded.peers.iter_mut().for_each(Raw::catch_up);
    assert_eq!(crowded.connections(), 10);
}

/// A node with a lasting peer, a stranger that has connected to it, and a temporary peer, which it has
/// just asked for its chain. That one has shown a block that the node lacks. The lasting peer is only
/// there to stay connected.
fn check_with_a_stranger(storage: Option<Storage>) -> (Time, Service, Raw, Raw, Raw) {
    let time = Time::new();
    let (addresses, reached) = peers(2);
    let node = syncing_service(&time, finder(&time, &addresses, None), 0, storage);
    let own = node.listen(listener().0).unwrap();
    node.first_sync_done();
    node.network().tick();
    let mut lasting = reached.recv_timeout(SOON).unwrap();
    lasting.catch_up();
    let mut stranger = Raw::connect(own, 7);
    stranger.catch_up();
    assert_eq!(stranger.best_header(), (1, genesis_id()));
    stranger.catch_up();
    settle(&[&node]);
    time.pass(32 * MINUTE);
    node.network().tick();
    let mut seed = reached.recv_timeout(SOON).unwrap();
    let Message::GetHeaders(request) = seed.next() else {
        panic!()
    };
    stranger.catch_up();
    assert_eq!(stranger.best_header(), (2, genesis_id()));
    seed.send(&Message::Headers(Headers {
        request_id: request.request_id,
        headers: hidden().headers[1..].to_vec(),
    }));
    seed.catch_up();
    assert_eq!(node.network().connections(), 3);
    (time, node, seed, stranger, lasting)
}

fn hidden() -> Chain {
    Chain::new(hash).grow(3, EASY, 1)
}

/// The peers that hide blocks must not notice a check, or they would pass the blocks on just in time.
/// So whatever the temporary peer sends, a stranger gets the same from the node as without it. This
/// holds for each type of message, also one that the node does not use yet, and for a node that
/// downloads blocks: it must request none that only the temporary peer has shown.
#[test]
fn a_stranger_does_not_notice_a_check() {
    // At least one message of each type, as `p2p.rs` checks. Most of them end the connection.
    let frames = include_str!("fixtures/p2p_frames.txt").lines();
    let mut messages: Vec<_> = frames.map(message_of_frame).collect();
    let mut chain = hidden();
    messages.push(announcement(&chain.headers[1..]));
    chain.add(START, EASY, 1);
    messages.push(announcement(&chain.headers[4..]));
    // The seed's own address, or one that a stranger gave to the seed.
    messages.push(Message::Addr(vec![claim(dead(1))]));
    messages.push(Message::Addr((1..=20).map(|n| claim(dead(n))).collect()));
    let try_out = |message: &Message, storage: Option<Storage>| {
        let (time, node, mut seed, mut stranger, _lasting) = check_with_a_stranger(storage);
        seed.send(message);
        seed.until_handled();
        time.pass(1);
        node.network().tick();
        settle(&[&node]);
        assert_eq!(stranger.what_else_comes(), [], "{message:?}");
        let best = stranger.best_header();
        assert_eq!(best, (3, genesis_id()), "{message:?}");
        stranger.send(&Message::GetAddr);
        let known = stranger.what_else_comes();
        assert_eq!(known, [Message::Addr(Vec::new())], "{message:?}");
    };
    std::thread::scope(|scope| {
        for part in messages.chunks(messages.len().div_ceil(4)) {
            scope.spawn(move || {
                for message in part {
                    try_out(message, None);
                    let disk = Disk::new();
                    try_out(message, Some(disk.storage(disk.open())));
                }
            });
        }
    });
}

fn announcement(headers: &[BlockHeader]) -> Message {
    Message::Headers(Headers {
        request_id: 0,
        headers: headers.to_vec(),
    })
}

/// Reads a line of the file: a name and the frame in hex.
fn message_of_frame(line: &str) -> Message {
    let hex = line.split_once(' ').unwrap().1;
    let byte = |at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
    let frame: Vec<_> = (0..hex.len()).step_by(2).map(byte).collect();
    let (head, payload) = frame.split_at(HEADER_BYTES);
    let code = u16::from_le_bytes([head[4], head[5]]);
    Message::decode(Kind::from_code(code).unwrap(), payload, &hash).unwrap()
}

/// G1: the inbound peer that makes room is chosen as §10.1 says, and not refused.
#[test]
fn a_full_node_makes_room() {
    let time = Time::new();
    let node = service(&time, finder(&time, &[], None));
    let (socket, address) = listener();
    node.listen(socket).unwrap();
    let mut peers: Vec<_> = (0..=MAX_INBOUND as u64)
        .map(|n| {
            if n == MAX_INBOUND as u64 {
                // Nobody else is new any more.
                time.pass(60);
            }
            let raw = Raw::connect(address, n);
            settle(&[&node]);
            time.pass(1);
            raw
        })
        .collect();
    wait(|| node.network().connections() == MAX_INBOUND);
    // The newest one that was there.
    let mut out = peers.remove(MAX_INBOUND - 1);
    assert!(out.is_closed());
    for raw in [0, 50, MAX_INBOUND - 1].map(|n| peers[n].0.try_clone().unwrap()) {
        let mut raw = Raw::new(raw);
        raw.send(&Message::Ping(5));
        assert_eq!(raw.next(), Message::Pong(5));
    }
}

/// With the system clock, a node connects without any call. Dropped, it closes everything, although
/// the network and its handler refer to each other.
#[test]
fn start_and_stop() {
    let (peer, address) = listener();
    let clock = Clock::system();
    let config = finder::Config {
        seeds: vec![Seed {
            addr: address,
            operator: None,
        }],
        own: None,
        private: true,
    };
    let finder = Finder::new(config, hash, [1; 32], Now::read(&clock));
    let config = Config {
        genesis_id: genesis_id(),
        services: 0,
        agent: String::new(),
        wants_transactions: false,
    };
    let rules = TestRules { min_work: 0 };
    let headers = HeaderSync::new(tree(hash), rules, hash, Now::read(&clock));
    let node = Service::start(config, finder, headers, None, hash, clock).unwrap();
    let mut raw = Raw::accept(&peer);
    raw.shake(1);
    assert_eq!(raw.next(), Message::GetAddr);
    assert!(matches!(raw.next(), Message::GetHeaders(_)));
    drop(node);
    assert!(raw.is_closed());
}
