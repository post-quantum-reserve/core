//! Third review of #602 (bdbd69e): what else shows hostile peers that a check is going on.
//!
//! A temporary peer may send `addr`, and the node passes such an address on to two of its gossip
//! peers. If all of those are hostile, an address that none of them has sent can only come from the
//! temporary peer. A stranger can have the seed send one, because seeds pass addresses on too.

mod header_chain;

use core_types::codec::block_id;
use core_types::Hash32;
use header_chain::{genesis, Chain, TestRules, EASY, START};
use node::p2p::finder::{self, Finder, Now, Seed};
use node::p2p::frame::{encode, magic, FrameHeader, HEADER_BYTES};
use node::p2p::message::*;
use node::p2p::network::{Clock, Config};
use node::p2p::peers::PeerId;
use node::p2p::service;
use node::p2p::sync::HeaderSync;
use sha3::{Digest, Sha3_256};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MINUTE: u64 = 60;

fn hash(tag: u8, data: &[u8]) -> Hash32 {
    let hasher = Sha3_256::new().chain_update([tag]).chain_update(data);
    hasher.finalize().into()
}

type Service = service::Service<TestRules>;

fn genesis_id() -> Hash32 {
    block_id(&hash, &genesis())
}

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

fn listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    (listener, address)
}

fn service(time: &Time, seeds: &[SocketAddr], own: Option<SocketAddr>) -> Service {
    let seed = |addr: &SocketAddr| Seed {
        addr: *addr,
        operator: None,
    };
    let config = finder::Config {
        seeds: seeds.iter().map(seed).collect(),
        own: own.map(|addr| (addr, 0)),
        private: true,
    };
    let now = Now::read(&time.clock());
    let random = hash(0, format!("{seeds:?} {own:?}").as_bytes());
    let finder = Finder::new(config, hash, random, now);
    let config = Config {
        genesis_id: genesis_id(),
        services: 0,
        agent: String::new(),
        wants_transactions: true,
    };
    let headers = HeaderSync::new(genesis(), TestRules { min_work: 0 }, hash, now);
    let node = Service::start(config, finder, headers, hash, time.clock()).unwrap();
    node.first_sync_done();
    node
}

fn give(node: &Service, chain: &Chain) {
    node.with_headers(|h| {
        for header in &chain.headers {
            assert!(h.add_own(header.clone()));
        }
    });
    assert!(node.new_block(chain.tip()));
}

fn settle(nodes: &[&Service]) {
    let mut calm = 0;
    while calm < 8 {
        let still = nodes.iter().all(|n| n.network().moving() == (0, 0));
        calm = if still { calm + 1 } else { 0 };
        std::thread::sleep(Duration::from_millis(5));
    }
}

struct Raw(TcpStream);

impl Raw {
    fn new(socket: TcpStream) -> Self {
        socket.set_nodelay(true).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        Raw(socket)
    }

    fn send(&mut self, message: &Message) {
        let frame = encode(message, magic(&genesis_id())).unwrap();
        self.0.write_all(&frame).unwrap();
    }

    fn next(&mut self) -> Option<Message> {
        let mut head = [0; HEADER_BYTES];
        self.0.read_exact(&mut head).ok()?;
        let header = FrameHeader::parse(&head, magic(&genesis_id())).unwrap();
        let mut payload = vec![0; header.length as usize];
        self.0.read_exact(&mut payload).unwrap();
        Some(Message::decode(header.kind().unwrap(), &payload, &hash).unwrap())
    }

    fn shake(&mut self, nonce: u64) {
        self.send(&Message::Hello(Hello {
            max_version: 1,
            min_version: 1,
            genesis_id: genesis_id(),
            services: 0,
            nonce,
            height: 0,
            flags: WANTS_TRANSACTIONS,
            agent: String::new(),
        }));
        self.send(&Message::Ready);
        assert!(matches!(self.next(), Some(Message::Hello(_))));
        assert_eq!(self.next(), Some(Message::Ready));
    }

    fn connect(address: SocketAddr, nonce: u64) -> Self {
        let mut raw = Raw::new(TcpStream::connect(address).unwrap());
        raw.shake(nonce);
        raw
    }

    /// Everything that arrives until nothing has for half a second. Answers what has to be answered.
    fn all(&mut self) -> Vec<Message> {
        let mut all = Vec::new();
        while let Some(message) = self.next() {
            match &message {
                Message::Ping(nonce) => self.send(&Message::Pong(*nonce)),
                Message::GetHeaders(request) => self.send(&Message::Headers(Headers {
                    request_id: request.request_id,
                    headers: Vec::new(),
                })),
                _ => {}
            }
            all.push(message);
        }
        all
    }
}

fn entry(addr: SocketAddr, last_seen: u64) -> AddrEntry {
    AddrEntry {
        last_seen,
        services: 0,
        ip: addr.ip(),
        port: addr.port(),
    }
}

fn addresses(messages: &[Message]) -> Vec<SocketAddr> {
    let entries = messages.iter().filter_map(|m| match m {
        Message::Addr(entries) => Some(entries.clone()),
        _ => None,
    });
    let entries = entries.flatten();
    entries.map(|e| SocketAddr::new(e.ip, e.port)).collect()
}

/// Real node, real seed, two hostile strangers. One stranger gives the seed an address that nobody
/// knows. The other one gets it from the node as soon as the node is connected to the seed, and only
/// then.
#[test]
fn a_mark_comes_back_during_a_check() {
    let time = Time::new();
    let (seed_socket, seed_address) = listener();
    let seed = service(&time, &[], Some(seed_address));
    seed.listen(seed_socket).unwrap();
    let node = service(&time, &[seed_address], None);
    let node_address = node.listen(listener().0).unwrap();
    time.pass(33 * MINUTE);
    // The seed has a block that the node lacks, so the check goes on.
    let mut chain = Chain::new(hash);
    chain.add(START + 31 * MINUTE, EASY, 1);
    give(&seed, &chain);
    let mut at_seed = Raw::connect(seed_address, 1);
    let mut at_node = Raw::connect(node_address, 2);
    let mark = |n: u64| SocketAddr::from(([9, 9, 9, n as u8], 9));

    // Without a check.
    at_seed.all();
    at_node.all();
    at_seed.send(&Message::Addr(vec![entry(mark(1), START + 33 * MINUTE)]));
    settle(&[&seed, &node]);
    let before = addresses(&at_node.all());
    println!("no check open: the stranger at the node sees {before:?}");
    assert!(before.is_empty());

    // The node opens its temporary connection to the seed.
    node.network().tick();
    settle(&[&seed, &node]);
    let connections = node.network().connections();
    println!("connections of the node: {connections}");
    assert_eq!(connections, 2);
    at_seed.send(&Message::Addr(vec![entry(mark(2), START + 33 * MINUTE)]));
    settle(&[&seed, &node]);
    let during = addresses(&at_node.all());
    println!("check open: the stranger at the node sees {during:?}, the mark is {}", mark(2));
    assert!(!during.contains(&mark(2)), "the mark came back through the check");
}

/// Without anybody's help: an honest seed sends its own address one tick after the handshake.
#[test]
fn the_seed_announces_itself_through_the_node() {
    let time = Time::new();
    let (seed_socket, seed_address) = listener();
    let seed = service(&time, &[], Some(seed_address));
    seed.listen(seed_socket).unwrap();
    // The seed has a block that the node lacks, so the check goes on.
    let mut chain = Chain::new(hash);
    chain.add(START + 31 * MINUTE, EASY, 1);
    time.pass(32 * MINUTE);
    give(&seed, &chain);
    let node = service(&time, &[seed_address], None);
    let node_address = node.listen(listener().0).unwrap();
    let mut at_node = Raw::connect(node_address, 2);
    at_node.all();
    time.pass(33 * MINUTE);
    at_node.all();
    node.network().tick();
    settle(&[&seed, &node]);
    time.pass(1);
    seed.network().tick();
    settle(&[&seed, &node]);
    let seen = addresses(&at_node.all());
    println!("1 s after the check has opened, the stranger sees {seen:?}, the seed is {seed_address}");
    assert!(seen.is_empty(), "the check shows");
}

/// How long it takes until a crowded seed passes one of the marks on to one given peer. The seed
/// runs the real finder. The marks come from this many addresses, each at the rate that C8 allows.
#[test]
fn time_until_a_mark_arrives() {
    for senders in [20u64, 50] {
        let at = |s: u64| Now {
            unix: START + s,
            mono: Duration::from_secs(s),
        };
        let mut times = Vec::new();
        for run in 0..40u8 {
            let mut seed = Finder::new(finder::Config::default(), hash, [run; 32], at(0));
            let hello = Hello {
                max_version: 1,
                min_version: 1,
                genesis_id: genesis_id(),
                services: 0,
                nonce: 0,
                height: 0,
                flags: WANTS_TRANSACTIONS,
                agent: String::new(),
            };
            // 112 inbound peers and 8 that the seed has chosen.
            for n in 0..120u64 {
                let addr = SocketAddr::from(([20 + n as u8, 1, 1, 1], 1));
                let kind = (n < 8).then_some(node::p2p::peers::Outbound::Full);
                seed.connected(PeerId(n), addr, kind, &hello, at(0));
            }
            let victim = PeerId(60);
            let mut n = 0u32;
            let arrives = (0..3_600u64).find(|s| {
                let due = (0..senders).filter(|k| (s + k) % 10 == 0);
                due.fold(false, |found, k| {
                    n += 1;
                    let [_, a, b, c] = (n + (u32::from(run) << 16)).to_be_bytes();
                    let mark = SocketAddr::from(([60 + (n % 60) as u8, a, b, c], 9));
                    let from = PeerId(90 + k % 22);
                    let claim = entry(mark, START + s);
                    let out = seed.addresses(from, &[claim], 1, at(*s));
                    found | out.iter().any(|(to, _)| *to == victim)
                })
            });
            times.push(arrives.unwrap());
        }
        times.sort();
        println!(
            "{senders} senders: median {} s, 36 of 40 within {} s, longest {} s",
            times[20], times[35], times[39]
        );
    }
}

/// A block that the node validates during a check is announced to the temporary peer.
#[test]
fn own_blocks_go_to_the_temporary_peer() {
    let time = Time::new();
    let (socket, address) = listener();
    let node = service(&time, &[address], None);
    time.pass(33 * MINUTE);
    node.network().tick();
    let mut seed = Raw::new(socket.accept().unwrap().0);
    seed.shake(1);
    let Some(Message::GetHeaders(request)) = seed.next() else {
        panic!()
    };
    // Two blocks that the node lacks.
    let mut real = Chain::new(hash);
    (0..2).for_each(|_| real.add(START + 32 * MINUTE, EASY, 1));
    seed.send(&Message::Headers(Headers {
        request_id: request.request_id,
        headers: real.headers[1..].to_vec(),
    }));
    seed.all();
    let mut chain = Chain::new(hash);
    chain.add(START + 33 * MINUTE, EASY, 7);
    give(&node, &chain);
    let sent = seed.all();
    println!("the temporary peer gets {sent:?}");
    let announced = sent.iter().any(|m| matches!(m, Message::Headers(_)));
    assert!(!announced, "a hostile block reaches the seed");
}

/// A stranger at the seed finds out whether the seed knows a certain block: it announces a header on
/// top of it that is not even valid. The seed asks for more if the parent is unknown, and closes the
/// connection if it is known. The node has announced the attacker's own block there during a check.
#[test]
fn a_stranger_at_the_seed_sees_a_hostile_block() {
    let time = Time::new();
    let (seed_socket, seed_address) = listener();
    let seed = service(&time, &[], None);
    seed.listen(seed_socket).unwrap();
    let node = service(&time, &[seed_address], None);
    time.pass(33 * MINUTE);
    let mut real = Chain::new(hash);
    (0..2).for_each(|_| real.add(START + 32 * MINUTE, EASY, 1));
    give(&seed, &real);
    let mut own = Chain::new(hash);
    own.add(START + 33 * MINUTE, EASY, 7);
    let mut junk = own.clone();
    junk.add(START + 33 * MINUTE, EASY, 0xff);
    let child = Message::Headers(Headers {
        request_id: 0,
        headers: junk.headers[2..].to_vec(),
    });
    let mut stranger = Raw::connect(seed_address, 1);
    stranger.all();
    stranger.send(&child);
    let before = stranger.all();
    node.network().tick();
    settle(&[&seed, &node]);
    assert_eq!(node.network().connections(), 1);
    stranger.send(&child);
    let during = stranger.all();
    give(&node, &own);
    settle(&[&seed, &node]);
    stranger.send(&child);
    let after = stranger.all();
    println!("before: {before:?}\nduring: {during:?}\nafter the hostile block: {after:?}, connections {}", seed.network().connections());
    assert!(!after.is_empty(), "the seed knows the hostile block");
}
