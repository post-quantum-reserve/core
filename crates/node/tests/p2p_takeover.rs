//! A model of an attacker who takes over the outbound connections of a node (issue #585,
//! `docs/p2p-wire.md` §10.1). His peers never leave, honest ones do, and most addresses that the
//! node hears of are his. Once all its lasting peers are his, he hides blocks from it.
//!
//! The model runs the real [`Finder`] and [`HeaderSync`]. Messages take no time, every attempt to
//! connect succeeds, and a block counts as validated once a peer that has it gives it away.

mod header_chain;

use core_types::codec::BlockHeader;
use header_chain::{genesis, quick, Chain, TestRules, EASY, START};
use node::p2p::finder::{Config, Finder, Now, Seed};
use node::p2p::message::{AddrEntry, GetHeaders, Headers, Hello, Message};
use node::p2p::peers::{Check, Group, Outbound, PeerId, MAX_BLOCK_ONLY, MAX_FULL};
use node::p2p::sync::{HeaderSync, Out};
use node::p2p::table::Table;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

const MINUTE: u64 = 60;
const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
/// Blocks that exist when the model starts.
const BLOCKS: usize = 1_000;
const T0: u64 = START + BLOCKS as u64 * 120;
const HONEST: u32 = 500;
const SEEDS: u32 = 5;

fn at(time: u64) -> Now {
    Now {
        unix: T0 + time,
        mono: Duration::from_secs(time),
    }
}

/// Honest nodes, one in each address group. The first ones are the seeds.
fn honest(group: u32) -> SocketAddr {
    let [_, _, a, b] = group.to_be_bytes();
    SocketAddr::from(([11 + a, b, 0, 1], 8_000))
}

/// The attacker's nodes: many ports on one address in each group he has.
fn hostile(group: u32, port: u16) -> SocketAddr {
    let [_, a, b, c] = group.to_be_bytes();
    let ip = [0x24, a, b, c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    SocketAddr::new(IpAddr::from(ip), port)
}

fn claim(addr: SocketAddr, last_seen: u64) -> AddrEntry {
    AddrEntry {
        last_seen,
        services: 3,
        ip: addr.ip(),
        port: addr.port(),
    }
}

/// How he hides blocks.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Plan {
    /// There is no attacker.
    Honest,
    /// He passes nothing on.
    Silence,
    /// He passes on the next block every 29 minutes.
    Trickle,
    /// He passes on every header, but no block.
    HeadersOnly,
    /// He shows blocks of his own instead, with a tenth of the real hashrate.
    OwnBlocks,
}

#[derive(Clone, Copy)]
struct Setup {
    plan: Plan,
    /// After the node has found hidden blocks, he hides none for this long.
    behaves: u64,
    /// Seeds that are his.
    bad_seeds: u32,
    /// How long a lasting connection to a seed holds on average.
    seed_life: u64,
    days: u64,
}

const USUAL: Setup = Setup {
    plan: Plan::OwnBlocks,
    behaves: 0,
    bad_seeds: 0,
    seed_life: DAY,
    days: 30,
};

struct Random(u64);

impl Random {
    /// Above 0, and at most 1.
    fn part(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 11) as f64 + 1.0) / (1u64 << 53) as f64
    }

    fn below(&mut self, n: u32) -> u32 {
        (self.part() * f64::from(n)) as u32 % n
    }

    /// A time with this mean, for something that happens at a constant rate.
    fn wait(&mut self, mean: u64) -> u64 {
        (-self.part().ln() * mean as f64) as u64 + 1
    }
}

struct Peer {
    kind: Outbound,
    hostile: bool,
    seed: bool,
    leaves: u64,
}

#[derive(Default, Clone)]
struct Outcome {
    /// When all lasting peers were his for the first time.
    taken: Option<u64>,
    /// Longest time for which a better chain was hidden.
    longest: u64,
    /// Time during which one had been hidden for more than 10 minutes.
    hidden: u64,
    /// Temporary connections to seeds.
    checks: u64,
    /// How often one of them became a full peer.
    kept: u64,
}

struct Model {
    setup: Setup,
    time: u64,
    random: Random,
    finder: Finder,
    headers: HeaderSync<TestRules>,
    peers: BTreeMap<PeerId, Peer>,
    next: u64,
    real: Chain,
    /// When each real block was found.
    found: Vec<u64>,
    /// His own chain while he shows one, and when he finds the next block.
    own: Option<(Chain, u64)>,
    passed_on: u64,
    /// When the node last had a chain as good as the real one.
    up_to_date: u64,
    was_hidden: bool,
    behaves_until: u64,
    outcome: Outcome,
}

/// The table of the node at the start: he has flooded it, but ten honest nodes worked before.
fn flooded(attacker: bool) -> Vec<u8> {
    let mut table = Table::new([5; 32], quick);
    let sender = |n: u32| Group::of(honest(n).ip());
    for n in 0..HONEST {
        table.heard(
            honest(n),
            &claim(honest(n), T0),
            sender(30_000 + n % 200),
            T0,
        );
    }
    for n in 10..20 {
        table.worked(honest(n), T0);
    }
    for n in (0..150_000).filter(|_| attacker) {
        let addr = hostile(n % 20, 1_000 + (n / 20) as u16);
        table.heard(addr, &claim(addr, T0), sender(40_000 + n / 5_000), T0);
    }
    table.save(&[])
}

impl Model {
    fn new(setup: Setup, run: u64, table: &[u8]) -> Self {
        let mut random = Random((run + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        (0..10).for_each(|_| _ = random.part());
        let seed = |n| Seed {
            addr: honest(n),
            operator: Some(n.to_string()),
        };
        let config = Config {
            seeds: (0..SEEDS).map(seed).collect(),
            ..Config::default()
        };
        let mut key = [0; 32];
        key[..8].copy_from_slice(&run.to_le_bytes());
        let finder = Finder::restore(config, quick, key, at(0), table);
        let real = Chain::new(quick).grow(BLOCKS, EASY, 1);
        let mut headers = HeaderSync::new(genesis(), TestRules { min_work: 0 }, quick, at(0));
        for header in &real.headers {
            assert!(headers.add_own(header.clone()));
        }
        headers.activate(real.tip()).unwrap();
        headers.first_sync_done();
        Model {
            setup,
            time: 0,
            random,
            finder: finder.unwrap(),
            headers,
            peers: BTreeMap::new(),
            next: 0,
            found: vec![0; real.ids.len()],
            real,
            own: None,
            passed_on: 0,
            up_to_date: 0,
            was_hidden: false,
            behaves_until: 0,
            outcome: Outcome::default(),
        }
    }

    fn run(mut self) -> Outcome {
        let mut next_block = self.random.wait(120);
        while self.time < self.setup.days * DAY {
            while next_block <= self.time {
                self.real.add(T0 + next_block, EASY, 1);
                self.found.push(next_block);
                next_block += self.random.wait(120);
            }
            // Long enough for the three seeds of the first sync.
            if self.time == 30 {
                self.finder.first_sync_done();
            }
            let dialled = self.dial();
            let out = self.headers.tick(at(self.time));
            self.answer(out);
            self.look();
            let gone = self.peers.iter().filter(|(_, p)| p.leaves <= self.time);
            for id in gone.map(|(id, _)| *id).collect::<Vec<_>>() {
                self.close(id);
            }
            self.spread();
            let step = if dialled || self.time < 40 { 1 } else { 5 };
            self.measure(step);
            self.time += step;
        }
        self.outcome
    }

    fn dial(&mut self) -> bool {
        let id = PeerId(self.next);
        let mut dialled = None;
        self.finder.dial(at(self.time), |addr, kind| {
            dialled = Some((addr, kind));
            Some(id)
        });
        let Some((addr, kind)) = dialled else {
            return false;
        };
        self.next += 1;
        let seed = (0..SEEDS).find(|n| honest(*n) == addr);
        let hostile = addr.is_ipv6() || seed.is_some_and(|n| n < self.setup.bad_seeds);
        let peer = Peer {
            kind,
            hostile,
            seed: seed.is_some(),
            leaves: u64::MAX,
        };
        self.outcome.checks += u64::from(peer.seed && kind == Outbound::Temporary);
        self.peers.insert(id, peer);
        if kind != Outbound::Temporary {
            self.lasts(id);
        }
        let hello = Hello {
            max_version: 1,
            min_version: 1,
            genesis_id: [0; 32],
            services: 3,
            nonce: 1,
            height: 0,
            flags: 1,
            agent: String::new(),
        };
        let now = at(self.time);
        self.finder.connected(id, addr, Some(kind), &hello, now);
        self.addresses(id);
        let out = self.headers.connected(id, Some(kind), addr.ip(), now);
        self.answer(out);
        true
    }

    /// Honest peers leave at some time, and his never do.
    fn lasts(&mut self, id: PeerId) {
        let peer = self.peers.get_mut(&id).unwrap();
        if !peer.hostile {
            let mean = if peer.seed { self.setup.seed_life } else { DAY };
            peer.leaves = self.time + self.random.wait(mean);
        }
    }

    /// The answer to a `getaddr`. That of an honest peer is nine tenths his.
    fn addresses(&mut self, id: PeerId) {
        if !self.finder.wants_getaddr(id) {
            return;
        }
        let attacker = self.setup.plan != Plan::Honest;
        let only_his = self.peers[&id].hostile;
        let now = at(self.time);
        let entry = |_| {
            let r = &mut self.random;
            let addr = if attacker && (only_his || r.below(10) > 0) {
                hostile(r.below(20), 1_000 + r.below(60_000) as u16)
            } else {
                honest(r.below(HONEST))
            };
            claim(addr, now.unix)
        };
        let entries: Vec<_> = (0..1_000).map(entry).collect();
        self.finder.addresses(id, &entries, entries.len(), now);
    }

    fn close(&mut self, id: PeerId) {
        self.peers.remove(&id);
        self.finder.closed(id, at(self.time));
        let out = self.headers.closed(id, at(self.time));
        self.answer(out);
    }

    /// Lets the peers answer. His say that they have nothing new.
    fn answer(&mut self, out: Out) {
        for (id, message) in out {
            let (Message::GetHeaders(request), Some(peer)) = (message, self.peers.get(&id)) else {
                continue;
            };
            let headers = if peer.hostile {
                Vec::new()
            } else {
                after(&self.real, &request)
            };
            self.receive(id, request.request_id, headers);
        }
    }

    fn receive(&mut self, id: PeerId, request_id: u32, headers: Vec<BlockHeader>) {
        let message = Headers {
            request_id,
            headers,
        };
        let (_, out) = self.headers.headers(id, message, at(self.time));
        self.answer(out);
        self.look();
        self.validate();
    }

    /// What `service.rs` does with the temporary peer.
    fn look(&mut self) {
        let Some(id) = self.finder.temporary() else {
            return;
        };
        let check = self.headers.compare(id, at(self.time));
        let result = self.finder.checked(id, check, at(self.time));
        if result.keep {
            assert_eq!(check, Check::Hidden);
            self.outcome.kept += 1;
            self.peers.get_mut(&id).unwrap().kind = Outbound::Full;
            self.lasts(id);
            self.addresses(id);
        }
        for id in result.leave {
            self.close(id);
        }
    }

    fn validate(&mut self) {
        let best = self.headers.tree().best();
        let has_it = self.peers.values().any(|p| !p.hostile);
        let withheld = self.setup.plan == Plan::HeadersOnly && self.hides();
        if best != self.headers.tree().active() && (has_it || !withheld) {
            let time = self.headers.tree().header(&best).unwrap().timestamp.get();
            self.headers.activate(best).unwrap();
            self.finder.new_block(time, at(self.time));
        }
    }

    fn is_taken(&self) -> bool {
        let lasting = self
            .peers
            .values()
            .filter(|p| p.kind != Outbound::Temporary);
        lasting.filter(|p| p.hostile).count() == MAX_FULL + MAX_BLOCK_ONLY
    }

    fn hides(&self) -> bool {
        self.setup.plan != Plan::Honest && self.is_taken() && self.time >= self.behaves_until
    }

    /// Who has a new block announces it, unless he hides it.
    fn spread(&mut self) {
        let tip = self.headers.tree().active();
        let known = self.real.ids.iter().rposition(|id| *id == tip);
        let news = known.map_or(&[][..], |at| &self.real.headers[at + 1..]);
        let honest = self.peers.iter().find(|(_, p)| !p.hostile);
        let hides = honest.is_none() && self.hides();
        let Some((id, _)) = honest.or(self.peers.iter().next()) else {
            return;
        };
        let id = *id;
        if !hides {
            self.own = None;
            if known.is_none() {
                // The node is on his chain, so it does not know the parent and asks.
                let last = self.real.headers.last().cloned();
                self.receive(id, 0, last.into_iter().collect());
                return;
            }
        }
        let news = match self.setup.plan {
            _ if !hides => news.to_vec(),
            Plan::HeadersOnly => news.to_vec(),
            Plan::Trickle if self.time >= self.passed_on + 29 * MINUTE => {
                self.passed_on = self.time;
                news.iter().take(1).cloned().collect()
            }
            Plan::OwnBlocks => self.own_block(known).into_iter().collect(),
            _ => Vec::new(),
        };
        for part in news.chunks(8) {
            self.receive(id, 0, part.to_vec());
        }
    }

    fn own_block(&mut self, known: Option<usize>) -> Option<BlockHeader> {
        let time = self.time;
        let (chain, next) = match &mut self.own {
            Some(own) => own,
            None => {
                let start = self.real.clone().cut(known?);
                self.own.insert((start, time + self.random.wait(1_200)))
            }
        };
        if *next > time {
            return None;
        }
        *next = time + self.random.wait(1_200);
        chain.add(T0 + time, EASY, 2);
        chain.headers.last().cloned()
    }

    fn measure(&mut self, step: u64) {
        if self.is_taken() {
            self.outcome.taken.get_or_insert(self.time);
        }
        let tree = self.headers.tree();
        if self.real.height() as u64 <= tree.active_height() {
            self.up_to_date = self.time;
        }
        let active = tree.active();
        let has = |id| tree.is_before(id, &active);
        let missing = self.real.ids.iter().rposition(has).unwrap() + 1;
        let since = self.found.get(missing).copied().unwrap_or(self.time);
        let hidden = self.time - since.max(self.up_to_date);
        if hidden > 10 * MINUTE {
            self.outcome.hidden += step;
            self.was_hidden = true;
        } else if self.was_hidden {
            self.was_hidden = false;
            self.behaves_until = self.time + self.setup.behaves;
        }
        self.outcome.longest = self.outcome.longest.max(hidden);
    }
}

/// The headers of this chain that answer a request.
fn after(chain: &Chain, request: &GetHeaders) -> Vec<BlockHeader> {
    let known = |id| chain.ids.iter().rposition(|i| i == id);
    let from = request.locator.iter().find_map(known).unwrap() + 1;
    chain.headers[from..].iter().take(2_000).cloned().collect()
}

fn run_all(setup: Setup, runs: u64) -> Vec<Outcome> {
    let table = flooded(setup.plan != Plan::Honest);
    let run = |first| {
        let runs = (first..runs).step_by(4);
        runs.map(|n| Model::new(setup, n, &table).run()).collect()
    };
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..4).map(|n| scope.spawn(move || run(n))).collect();
        let done = threads.into_iter().map(|t| t.join().unwrap());
        done.collect::<Vec<Vec<_>>>().concat()
    })
}

const PLANS: [Plan; 4] = [
    Plan::Silence,
    Plan::Trickle,
    Plan::HeadersOnly,
    Plan::OwnBlocks,
];

/// He still gets all lasting connections in time, but it helps him only until the next check: 30
/// minutes after the last block that he passes on, or 110 minutes after the last check if he has
/// blocks of his own to show.
#[test]
fn an_attacker_cannot_hide_blocks_for_long() {
    for plan in PLANS {
        let setup = Setup {
            plan,
            days: 8,
            ..USUAL
        };
        let all = run_all(setup, 4);
        assert!(all.iter().any(|o| o.taken.is_some()), "{plan:?}");
        assert!(all.iter().any(|o| o.kept > 0), "{plan:?}");
        let longest = all.iter().map(|o| o.longest).max().unwrap();
        let limit = if plan == Plan::OwnBlocks { 110 } else { 30 };
        // The model looks at the time every 5 seconds.
        assert!(longest <= limit * MINUTE + 10, "{plan:?}: {longest} s");
    }
}

/// Without an attacker no peer loses its place, and a node asks a seed about 24 times a day.
#[test]
fn honest_peers_keep_their_places() {
    let setup = Setup {
        plan: Plan::Honest,
        days: 10,
        ..USUAL
    };
    let all = run_all(setup, 4);
    let checks = all.iter().map(|o| o.checks).sum::<u64>();
    // The standard error of 960 checks is about 15.
    assert!((900..=1_020).contains(&checks), "{checks} in 40 days");
    assert!(all.iter().all(|o| o.kept == 0 && o.hidden == 0));
}

/// Prints the figures of `docs/p2p-wire.md` §10.1.
#[test]
#[ignore = "takes two minutes in release mode"]
fn figures() {
    let env = |name, usual| std::env::var(name).map_or(usual, |v| v.parse().unwrap());
    let runs = env("RUNS", 100);
    let show = |name: &str, setup: Setup| {
        let all = run_all(setup, runs);
        let median = |f: &dyn Fn(&Outcome) -> u64| {
            let mut values: Vec<_> = all.iter().map(f).collect();
            values.sort();
            values[values.len() / 2]
        };
        let days = (runs * setup.days) as f64;
        let sum = |f: &dyn Fn(&Outcome) -> u64| all.iter().map(f).sum::<u64>() as f64;
        let taken = match median(&|o| o.taken.unwrap_or(u64::MAX)) {
            u64::MAX => "never".to_string(),
            time => format!("after {:.1} d", time as f64 / DAY as f64),
        };
        println!(
            "{name:<44} taken {taken}, longest {:3} min, worst {:3} min, hidden {:.2}%, checks {:.1}, kept {:.2} a day",
            median(&|o| o.longest / MINUTE),
            all.iter().map(|o| o.longest / MINUTE).max().unwrap(),
            100.0 * sum(&|o| o.hidden) / DAY as f64 / days,
            sum(&|o| o.checks) / days,
            sum(&|o| o.kept) / days,
        );
    };
    for plan in [Plan::Honest].into_iter().chain(PLANS) {
        show(&format!("{plan:?}"), Setup { plan, ..USUAL });
    }
    let patient = Setup {
        behaves: 25 * HOUR,
        ..USUAL
    };
    show("OwnBlocks, behaves for 25 h after each time", patient);
    let full = Setup {
        seed_life: MINUTE,
        ..USUAL
    };
    show("OwnBlocks, seeds drop lasting peers", full);
    for bad_seeds in [1, 2, 4] {
        let setup = Setup { bad_seeds, ..USUAL };
        show(&format!("OwnBlocks, {bad_seeds} of 5 seeds are his"), setup);
    }
}
