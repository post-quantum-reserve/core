//! Fourth review of #602 (3056cf7): two nodes that are the same in everything, random numbers
//! included. One has a check going on, the other has none. The same hostile peers send both the same
//! random messages, and everything the nodes send to them must be the same.

mod header_chain;

use core_types::codec::BlockHeader;
use core_types::Hash32;
use header_chain::{genesis, quick, Chain, TestRules, EASY, START};
use node::p2p::finder::{Config, Finder, Now, Seed};
use node::p2p::message::*;
use node::p2p::peers::{Check, Outbound, PeerId};
use node::p2p::sync::{HeaderSync, Out};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

const T0: u64 = START + 1_000 * 120;
const SEED: PeerId = PeerId(1_000);

fn at(time: u64) -> Now {
    Now {
        unix: T0 + time,
        mono: Duration::from_secs(time),
    }
}

struct Random(u64);

impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) % n
    }
}

fn hello(flags: u8) -> Hello {
    Hello {
        max_version: 1,
        min_version: 1,
        genesis_id: [0; 32],
        services: 3,
        nonce: 1,
        height: 0,
        flags,
        agent: String::new(),
    }
}

fn seed_addr(n: u64) -> SocketAddr {
    SocketAddr::from(([11, n as u8, 0, 1], 8_000))
}

fn some_addr(r: &mut Random) -> SocketAddr {
    match r.below(4) {
        0 => seed_addr(r.below(5)),
        1 => SocketAddr::from(([11, r.below(5) as u8, 0, r.below(9) as u8 + 1], 8_000)),
        _ => SocketAddr::from(([20 + r.below(60) as u8, r.below(9) as u8, 1, 1], 9)),
    }
}

/// What one node has sent to everybody but the seed.
#[derive(Debug, PartialEq, Clone)]
enum Sent {
    Message(PeerId, Message),
    Address(PeerId, AddrEntry),
    Verdict(String),
    Ids(Option<Vec<Hash32>>),
    Known(Vec<AddrEntry>),
}

struct Node {
    finder: Finder,
    headers: HeaderSync<TestRules>,
    /// The requests that wait for an answer.
    asked: BTreeMap<PeerId, GetHeaders>,
    sent: Vec<Sent>,
    temporary: bool,
}

impl Node {
    fn new(run: u64, main: &Chain) -> Self {
        let seeds = (0..5).map(|n| Seed {
            addr: seed_addr(n),
            operator: Some(n.to_string()),
        });
        let config = Config {
            seeds: seeds.collect(),
            own: Some((SocketAddr::from(([99, 1, 1, 1], 1)), 1)),
            private: false,
        };
        let mut key = [0; 32];
        key[..8].copy_from_slice(&run.to_le_bytes());
        let mut finder = Finder::new(config, quick, key, at(0));
        let mut headers = HeaderSync::new(genesis(), TestRules { min_work: 0 }, quick, at(0));
        for header in &main.headers {
            assert!(headers.add_own(header.clone()));
        }
        headers.activate(main.tip()).unwrap();
        finder.first_sync_done();
        headers.first_sync_done();
        Node {
            finder,
            headers,
            asked: BTreeMap::new(),
            sent: Vec::new(),
            temporary: false,
        }
    }

    fn out(&mut self, out: Out) {
        for (id, message) in out {
            if let Message::GetHeaders(request) = &message {
                self.asked.insert(id, request.clone());
            }
            if id == SEED && self.temporary {
                assert!(matches!(message, Message::GetHeaders(_)), "{message:?}");
            } else {
                self.sent.push(Sent::Message(id, message));
            }
        }
    }

    fn open(&mut self, id: PeerId, addr: SocketAddr, kind: Option<Outbound>, flags: u8, now: Now) {
        self.finder.connected(id, addr, kind, &hello(flags), now);
        let out = self.headers.connected(id, kind, addr.ip(), now);
        self.out(out);
    }

    fn close(&mut self, id: PeerId, now: Now) {
        let out = self.headers.closed(id, now);
        self.out(out);
        self.finder.closed(id, now);
        self.asked.remove(&id);
    }

    fn headers(&mut self, id: PeerId, request_id: u32, headers: Vec<BlockHeader>, now: Now) {
        let message = Headers {
            request_id,
            headers,
        };
        let (verdict, out) = self.headers.headers(id, message, now);
        if id != SEED {
            self.sent.push(Sent::Verdict(format!("{verdict:?}")));
        }
        self.out(out);
        // As the network does.
        if format!("{verdict:?}") == "Disconnect" && id == SEED {
            self.close(SEED, now);
            self.temporary = false;
        }
    }

    fn answer(&mut self, id: PeerId, headers: Vec<BlockHeader>, now: Now) {
        if let Some(request) = self.asked.remove(&id) {
            self.headers(id, request.request_id, headers, now);
        }
    }

    fn addresses(&mut self, id: PeerId, entries: &[AddrEntry], now: Now) {
        for (to, entry) in self.finder.addresses(id, entries, entries.len(), now) {
            self.sent.push(Sent::Address(to, entry));
        }
    }

    fn tick(&mut self, now: Now) {
        for (to, entry) in self.finder.announcements(now) {
            self.sent.push(Sent::Address(to, entry));
        }
        let out = self.headers.tick(now);
        self.out(out);
    }
}

/// Everything that peers of the node can send, from random hostile ones and, in one of the two
/// nodes, from the seed too. The node is on `main`, and `hidden` is the real chain.
fn run(run: u64, what: &mut BTreeMap<&'static str, u64>) {
    let mut r = Random((run + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let main = Chain::new(quick).grow(990, EASY, 1);
    let hidden = main.clone().grow(1 + r.below(5) as usize, EASY, 2);
    let own = main.clone().grow(3, EASY, 3);
    let hostile: Vec<_> = (0..14).map(PeerId).collect();
    let mut nodes = [Node::new(run, &main), Node::new(run, &main)];
    let mut time = 1;
    for node in &mut nodes {
        for id in &hostile {
            let kind = match id.0 {
                0..=7 => Some(Outbound::Full),
                8 | 9 => Some(Outbound::BlockOnly),
                _ => None,
            };
            let addr = SocketAddr::from(([150 + id.0 as u8, 1, 1, 1], 1));
            node.open(*id, addr, kind, 1, at(1));
        }
        for id in &hostile {
            node.answer(*id, Vec::new(), at(1));
        }
    }
    // Usually the nodes have been connected to each seed before. With FIRST=1 they have not. The seed
    // then moves in the table of one node, and an address that would share its old slot can get in.
    if std::env::var("FIRST").is_err() {
        for node in &mut nodes {
            for n in 0..5 {
                let id = PeerId(100 + n);
                node.open(id, seed_addr(n), Some(Outbound::Full), 1, at(1));
                node.answer(id, Vec::new(), at(1));
                node.close(id, at(1));
            }
        }
    }
    let seed = seed_addr(r.below(5));
    let mut given = 0;
    for step in 0..400 {
        time += r.below(4) * r.below(20);
        let now = at(time);
        let id = hostile[r.below(14) as usize];
        let begins = step == 100;
        // The check ends later, by itself or because the seed leaves.
        let ends = step == 300;
        if begins {
            let node = &mut nodes[0];
            node.temporary = true;
            node.open(SEED, seed, Some(Outbound::Temporary), 1, now);
            assert!(node.asked.contains_key(&SEED));
        }
        if nodes[0].temporary && r.below(3) == 0 {
            let entries: Vec<_> = (0..1 + r.below(12)).map(|_| entry(some_addr(&mut r), now.unix, &mut r)).collect();
            let headers = some_headers(&mut r, &main, &hidden, &own, time);
            let node = &mut nodes[0];
            match r.below(6) {
                0 | 1 => node.answer(SEED, hidden.headers[991..].to_vec(), now),
                2 => node.headers(SEED, 0, headers, now),
                3 | 4 => node.addresses(SEED, &entries, now),
                _ => {
                    let request = GetHeaders {
                        request_id: 1,
                        locator: vec![hidden.tip(), main.tip()],
                        stop_id: [0; 32],
                    };
                    node.headers.answer(SEED, &request);
                }
            }
            if node.temporary && matches!(node.headers.compare(SEED), Check::Ahead(..)) {
                *what.entry("steps with a hidden block shown").or_default() += 1;
            }
        }
        if ends && nodes[0].temporary {
            nodes[0].close(SEED, now);
            nodes[0].temporary = false;
        }
        let action = r.below(12);
        let entries: Vec<_> = (0..1 + r.below(12)).map(|_| entry(some_addr(&mut r), now.unix, &mut r)).collect();
        let headers = some_headers(&mut r, &main, &hidden, &own, time);
        let gives = r.below(8) == 0 && given < 3;
        given += usize::from(gives);
        let flags = r.below(2) as u8;
        for node in &mut nodes {
            match action {
                0..=2 => node.addresses(id, &entries, now),
                3..=5 => node.headers(id, 0, headers.clone(), now),
                6 | 7 => node.answer(id, headers.clone(), now),
                8 => {
                    let request = GetHeaders {
                        request_id: 1,
                        locator: vec![headers[0].prev_hash, hidden.tip(), own.tip(), main.ids[500]],
                        stop_id: [0; 32],
                    };
                    let ids = node.headers.answer(id, &request);
                    node.sent.push(Sent::Ids(ids));
                }
                9 => {
                    // The random order may differ, because an address that has worked moves in the
                    // table.
                    let mut known = node.finder.getaddr_answer(now);
                    known.sort_by_key(|e| (e.ip, e.port));
                    node.sent.push(Sent::Known(known));
                }
                // An inbound peer comes back.
                10 if id.0 >= 10 => {
                    node.close(id, now);
                    let addr = SocketAddr::from(([150 + id.0 as u8, 1, 1, 1], 1));
                    node.open(id, addr, None, flags, now);
                }
                // The node validates an own block of the attacker.
                11 if gives => {
                    let next = &own.headers[990 + given];
                    let id = own.ids[990 + given];
                    if node.headers.add_own(next.clone()) {
                        let (_, out) = node.headers.activate(id).unwrap();
                        node.out(out);
                    }
                }
                _ => {}
            }
            node.tick(now);
        }
        let [a, b] = &mut nodes;
        for (x, y) in a.sent.iter().zip(&b.sent) {
            assert_eq!(x, y, "run {run}, step {step}");
        }
        assert_eq!(a.sent.len(), b.sent.len());
        for sent in a.sent.drain(..) {
            let name = match sent {
                Sent::Message(_, Message::GetHeaders(_)) => "getheaders",
                Sent::Message(..) => "announcements",
                Sent::Address(..) => "addresses passed on",
                Sent::Verdict(_) => "verdicts",
                Sent::Ids(_) => "answers to getheaders",
                Sent::Known(_) => "answers to getaddr",
            };
            *what.entry(name).or_default() += 1;
        }
        b.sent.clear();
        let count = |node: &Node| {
            let all = node.headers.tree().count();
            (all, node.headers.deferred(), node.headers.syncs())
        };
        assert_eq!(count(a), count(b));
    }
    // A day later, also what `getaddr` says then.
    let late = at(time + 25 * 3_600);
    let [a, b] = nodes.each_mut().map(|node| {
        let mut known = node.finder.getaddr_answer(late);
        known.sort_by_key(|e| (e.ip, e.port));
        known
    });
    assert_eq!(a, b, "run {run}, a day later");
}

fn entry(addr: SocketAddr, now: u64, r: &mut Random) -> AddrEntry {
    AddrEntry {
        last_seen: now + 100 - r.below(40 * 24 * 3_600),
        services: r.below(4),
        ip: addr.ip(),
        port: addr.port(),
    }
}

fn some_headers(r: &mut Random, main: &Chain, hidden: &Chain, own: &Chain, time: u64) -> Vec<BlockHeader> {
    let mut unknown = genesis();
    unknown.prev_hash = [0xee; 32];
    let on = |chain: &Chain, salt| {
        let mut chain = chain.clone();
        chain.add(T0 + time, EASY, salt);
        chain.headers.last().cloned().into_iter().collect()
    };
    match r.below(9) {
        // A made-up child of a hidden block, and the hidden blocks themselves.
        0 => on(hidden, 0xff),
        1 if r.below(20) == 0 => hidden.headers[991..].to_vec(),
        2 => own.headers[991..].to_vec(),
        3 => on(own, 0xff),
        4 => on(main, 4 + r.below(3) as u8),
        // One from the future.
        5 => {
            let mut chain = main.clone();
            chain.add(T0 + time + 950, EASY, 9);
            chain.headers.last().cloned().into_iter().collect()
        }
        6 => main.headers[980..].to_vec(),
        _ => vec![unknown],
    }
}

#[test]
fn nobody_can_tell_the_two_nodes_apart() {
    let runs = std::env::var("RUNS").map_or(300, |v| v.parse().unwrap());
    let mut what = BTreeMap::<_, u64>::new();
    let mut differ = Vec::new();
    for n in 0..runs {
        let result = std::panic::catch_unwind(|| {
            let mut what = BTreeMap::new();
            run(n, &mut what);
            what
        });
        match result {
            Ok(more) => more.into_iter().for_each(|(k, v)| *what.entry(k).or_default() += v),
            Err(_) => differ.push(n),
        }
    }
    assert!(differ.is_empty(), "{} of {runs} runs differ: {differ:?}", differ.len());
    println!("{runs} runs, compared: {what:#?}");
    assert!(what["steps with a hidden block shown"] > runs);
}
