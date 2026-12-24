//! `node::p2p::service` over real sockets on loopback: whether the connections and the choice of
//! peers are joined as `docs/p2p-wire.md` §§10 and 12 want. All nodes of a test share one clock,
//! which the test sets. What the finder decides is in `p2p_finder.rs`.

use core_types::Hash32;
use node::p2p::finder::{self, Finder, Now, Seed};
use node::p2p::frame::{encode, magic, FrameHeader, HEADER_BYTES};
use node::p2p::message::*;
use node::p2p::network::{Clock, Config, MAX_INBOUND};
use node::p2p::service::Service;
use sha3::{Digest, Sha3_256};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

const GENESIS: Hash32 = [7; 32];
const START: u64 = 1_800_000_000;
const MINUTE: u64 = 60;
/// Longest wait for something that has to happen.
const SOON: Duration = Duration::from_secs(20);
/// Wait for something that must not happen.
const A_WHILE: Duration = Duration::from_millis(100);

fn hash(tag: u8, data: &[u8]) -> Hash32 {
    let hasher = Sha3_256::new().chain_update([tag]).chain_update(data);
    hasher.finalize().into()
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
    let config = Config {
        genesis_id: GENESIS,
        services: 0,
        agent: String::new(),
        wants_transactions: true,
    };
    Service::start(config, finder, hash, time.clock()).unwrap()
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
        let frame = encode(message, magic(&GENESIS)).unwrap();
        self.0.write_all(&frame).unwrap();
    }

    fn next(&mut self) -> Message {
        let mut head = [0; HEADER_BYTES];
        self.0.read_exact(&mut head).unwrap();
        let header = FrameHeader::parse(&head, magic(&GENESIS)).unwrap();
        let mut payload = vec![0; header.length as usize];
        self.0.read_exact(&mut payload).unwrap();
        header.verify(&payload).unwrap();
        Message::decode(header.kind().unwrap(), &payload, &hash).unwrap()
    }

    /// Shakes hands with a node, whichever side opened the connection.
    fn shake(&mut self, nonce: u64) -> Hello {
        self.send(&Message::Hello(Hello {
            max_version: 1,
            min_version: 1,
            genesis_id: GENESIS,
            services: 0,
            nonce,
            height: 0,
            flags: WANTS_TRANSACTIONS,
            agent: String::new(),
        }));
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

    fn is_silent(&mut self) {
        self.0.set_read_timeout(Some(A_WHILE)).unwrap();
        assert!(self.0.read(&mut [0]).is_err());
        self.0.set_read_timeout(Some(SOON)).unwrap();
    }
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

/// What an outbound peer sees: `getaddr`, this node's own address once, and its height.
#[test]
fn messages_to_an_outbound_peer() {
    let time = Time::new();
    let (peer, address) = listener();
    let own: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let node = service(&time, finder(&time, &[address], Some(own)));
    node.new_block(77);
    node.network().tick();
    let mut raw = Raw::accept(&peer);
    assert_eq!(raw.shake(1).height, 77);
    assert_eq!(raw.next(), Message::GetAddr);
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

/// The table answers `getaddr`, a short `addr` is passed on in one message, and a node without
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
        locator: vec![GENESIS],
        stop_id: [0; 32],
    });
    to.send(&ask);
    let empty = Headers {
        request_id: 9,
        headers: Vec::new(),
    };
    assert_eq!(to.next(), Message::Headers(empty));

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
        raw.send(&Message::Ping(1));
        while raw.next() != Message::Pong(1) {}
        node.network().tick();
        assert_eq!(node.network().connections(), 1);
    }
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
        wait(|| node.network().connections() <= 1);
    }
    assert!(reached.is_finished());
    let (raw, peer) = reached.join().unwrap();
    settle(&[&node]);
    drop(raw);
    wait(|| node.network().connections() == 0);
    // It is tried again, but not before 10 minutes have passed.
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

/// Without a new block for 30 minutes the node opens its extra connection, and a block puts that
/// off.
#[test]
fn a_new_block_puts_off_the_check() {
    let time = Time::new();
    // Eleven seeds: eight full places, two for blocks only, and one that is left.
    let sockets: Vec<_> = (0..11).map(|_| listener()).collect();
    let addresses: Vec<_> = sockets.iter().map(|(_, address)| *address).collect();
    let node = service(&time, finder(&time, &addresses, None));
    node.first_sync_done();
    let (tell, ready) = mpsc::channel();
    for (socket, _) in sockets {
        let tell = tell.clone();
        std::thread::spawn(move || {
            let mut raw = Raw::accept(&socket);
            raw.shake(1);
            // The `pong` shows that the node has ended the handshake too, so that its deadline is
            // over before the clock jumps.
            raw.send(&Message::Ping(1));
            while raw.next() != Message::Pong(1) {}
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
    node.new_block(1);
    time.pass(29 * MINUTE);
    node.network().tick();
    assert_eq!(connections(), 10);
    settle(&[&node]);
    time.pass(MINUTE);
    node.network().tick();
    assert_eq!(connections(), 11);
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
            let raw = Raw::connect(address, n);
            settle(&[&node]);
            time.pass(1);
            raw
        })
        .collect();
    wait(|| node.network().connections() == MAX_INBOUND);
    // The newest one that was there.
    let mut out = peers.remove(MAX_INBOUND - 1);
    assert_eq!(out.0.read(&mut [0]).unwrap_or(0), 0);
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
        genesis_id: GENESIS,
        services: 0,
        agent: String::new(),
        wants_transactions: false,
    };
    let node = Service::start(config, finder, hash, clock).unwrap();
    let mut raw = Raw::accept(&peer);
    raw.shake(1);
    assert_eq!(raw.next(), Message::GetAddr);
    drop(node);
    assert_eq!(raw.0.read(&mut [0]).unwrap_or(0), 0);
}
