//! A model of an attacker who takes over the outbound connections of a node (issue #585,
//! `docs/p2p-wire.md` §10.1). Hostile peers never leave, honest ones do, and most addresses that
//! the node hears of are hostile. Once all its lasting peers are, they hide blocks from it.
//!
//! The model runs the real [`Finder`] and [`HeaderSync`]. Messages take no time, every attempt to
//! connect succeeds unless a seed is out of reach, and a block counts as validated once a lasting
//! peer gives it away. The node does not ask a temporary peer for blocks.
//!
//! While hostile peers hide something, a stranger asks the node every 5 seconds which header is its
//! best. If the answer shows that somebody else has told the node something, they pass on
//! everything at once.

//!
//! Third review of #602: MARKS=1 adds a stranger at each seed, who has the seed pass on addresses that
//! nobody knows. MARKS=2 counts only the addresses that seeds pass on without any help. MARKS=3: the
//! stranger at the seed sees when the node has announced one of the attacker's own blocks there.

mod header_chain;

use core_types::codec::{block_id, BlockHeader};
use core_types::Hash32;
use header_chain::{genesis, quick, Chain, TestRules, EASY, START};
use node::p2p::finder::{Config, Finder, Now, Seed};
use node::p2p::message::{AddrEntry, GetHeaders, Headers, Hello, Message};
use node::p2p::network::Verdict;
use node::p2p::peers::{Group, Outbound, PeerId, MAX_BLOCK_ONLY, MAX_FULL};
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
/// An inbound peer that belongs to the attacker.
const STRANGER: PeerId = PeerId(u64::MAX);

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

/// The attacker's nodes: many ports on one address in each of their groups.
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

/// How the attacker hides blocks.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Plan {
    /// There is no attacker.
    Honest,
    /// Pass nothing on.
    Silence,
    /// Pass on the next block every 29 minutes.
    Trickle,
    /// Pass on every header, but no block.
    HeadersOnly,
    /// Pass on every block, this many seconds after it was found.
    Delay(u64),
    /// Show other blocks instead, mined with a tenth of the real hashrate.
    OwnBlocks,
}

#[derive(Clone, Copy)]
struct Setup {
    plan: Plan,
    /// After the node has found hidden blocks, the attacker hides none for this long.
    behaves: u64,
    /// Seeds that are hostile.
    bad_seeds: u32,
    /// Percent of the attempts to reach an honest seed that fail once the node has started.
    refused: u32,
    /// Until this time hostile peers leave after 2 minutes, so that many addresses of theirs count as
    /// ones that worked.
    prepares: u64,
    /// How long a lasting connection to a seed holds on average.
    seed_life: u64,
    days: u64,
}

const USUAL: Setup = Setup {
    plan: Plan::OwnBlocks,
    behaves: 0,
    bad_seeds: 0,
    refused: 0,
    prepares: 0,
    seed_life: DAY,
    days: 30,
};

fn marks() -> u32 {
    static MARKS: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *MARKS.get_or_init(|| std::env::var("MARKS").map_or(1, |v| v.parse().unwrap()))
}

struct Random(u64);

impl Random {
    /// Above 0, and at most 1.
    fn part(&mut self) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        ((self.0 >> 11) as f64 + 1.0) / (1u64 << 53) as f64
    }

    fn poisson(&mut self, mean: f64) -> u32 {
        let (limit, mut left, mut n) = ((-mean).exp(), self.part(), 0);
        while left > limit {
            left *= self.part();
            n += 1;
        }
        n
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

impl Peer {
    fn is_lasting(&self) -> bool {
        self.kind != Outbound::Temporary
    }
}

#[derive(Default, Clone)]
struct Outcome {
    /// When all lasting peers were hostile for the first time.
    taken: Option<u64>,
    /// Longest time for which a better chain was hidden.
    longest: u64,
    /// Time during which one had been hidden for more than 10 minutes.
    hidden: u64,
    /// Time during which all lasting peers were hostile, and the sum over it of how old the first
    /// missing block was.
    held: u64,
    lag: u64,
    /// Temporary connections to seeds.
    checks: u64,
    /// How many full peers lost their place because blocks were hidden.
    replaced: u64,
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
    /// The attacker's chain while the node is shown one, and when its next block is found.
    own: Option<(Chain, u64)>,
    passed_on: u64,
    /// The last block that hostile peers have given away.
    given: Option<Hash32>,
    /// The last header that a peer has sent, apart from temporary ones.
    sent: Option<Hash32>,
    /// The number and the best header of the last request to the stranger.
    asked: Option<(u32, Hash32)>,
    /// The node has announced a hostile block to an honest temporary peer.
    told: bool,
    /// When the node last had a chain as good as the real one.
    up_to_date: u64,
    was_hidden: bool,
    behaves_until: u64,
    outcome: Outcome,
}

/// The table of the node at the start: the attacker has flooded it, but ten honest nodes worked
/// before.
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
        headers.connected(STRANGER, None, hostile(0, 1).ip(), at(0));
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
            given: None,
            sent: None,
            asked: None,
            told: false,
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
            // Both must run, so that the stranger always knows the last number.
            let marked = self.marked();
            if self.hides() && (self.notices() || marked) {
                self.behaves_until = self.time + 1;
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
        let is_honest_seed = seed.is_some_and(|n| n >= self.setup.bad_seeds);
        if is_honest_seed && self.time > 40 && self.random.below(100) < self.setup.refused {
            self.finder.closed(id, at(self.time));
            return true;
        }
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

    /// Honest peers leave at some time, and hostile ones never do, unless they still prepare.
    fn lasts(&mut self, id: PeerId) {
        let peer = self.peers.get_mut(&id).unwrap();
        if peer.hostile {
            if self.time < self.setup.prepares {
                peer.leaves = self.time + 2 * MINUTE;
            }
        } else {
            let mean = if peer.seed { self.setup.seed_life } else { DAY };
            peer.leaves = self.time + self.random.wait(mean);
        }
    }

    /// The answer to a `getaddr`. That of an honest peer is nine tenths hostile.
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

    /// Lets the peers answer. Hostile ones say that they have nothing new while they hide
    /// something.
    fn answer(&mut self, out: Out) {
        for (id, message) in out {
            let (Message::GetHeaders(request), Some(peer)) = (message, self.peers.get(&id)) else {
                continue;
            };
            let headers = if peer.hostile && self.hides() {
                Vec::new()
            } else {
                after(&self.real, &request)
            };
            self.receive(id, request.request_id, headers);
        }
    }

    fn receive(&mut self, id: PeerId, request_id: u32, headers: Vec<BlockHeader>) {
        if self.peers[&id].is_lasting() {
            let last = headers.last().map(|header| block_id(&quick, header));
            self.sent = last.or(self.sent);
        }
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
        let temporary = self.finder.temporary();
        let check = temporary.map(|id| (id, self.headers.compare(id)));
        let missing = self.finder.missing();
        let arrived = missing.filter(|work| !self.headers.lacks(work));
        let result = self.finder.checked(check, arrived, at(self.time));
        if let Some(id) = result.keep {
            self.peers.get_mut(&id).unwrap().kind = Outbound::Full;
            self.lasts(id);
            self.addresses(id);
            let out = self.headers.keep(id, at(self.time));
            self.answer(out);
        }
        for id in result.leave {
            self.outcome.replaced += u64::from(self.peers[&id].kind == Outbound::Full);
            self.close(id);
        }
    }

    /// The node validates what its lasting peers give away.
    fn validate(&mut self) {
        let mut lasting = self.peers.values().filter(|p| p.is_lasting());
        let last = if lasting.any(|p| !p.hostile) {
            Some(self.headers.tree().best())
        } else {
            self.given
        };
        let tree = self.headers.tree();
        let is_better = |id: &Hash32| tree.work(id).is_some_and(|w| self.headers.lacks(&w));
        let Some(last) = last.filter(is_better) else {
            return;
        };
        let time = self.headers.tree().header(&last).unwrap().timestamp.get();
        let (_, out) = self.headers.activate(last).unwrap();
        let temporary = self.finder.temporary().filter(|id| !self.peers[id].hostile);
        let announced = temporary.is_some_and(|id| out.iter().any(|(to, _)| *to == id));
        self.told = announced && !self.real.ids.contains(&last);
        self.finder.new_block(time, at(self.time));
    }

    fn is_taken(&self) -> bool {
        let lasting = self.peers.values().filter(|p| p.is_lasting());
        lasting.filter(|p| p.hostile).count() == MAX_FULL + MAX_BLOCK_ONLY
    }

    fn hides(&self) -> bool {
        self.setup.plan != Plan::Honest && self.is_taken() && self.time >= self.behaves_until
    }

    /// The stranger announces a header with an unknown parent, so the node asks what lies beyond its
    /// best header. An empty answer costs nothing. Returns whether somebody else has been asked since
    /// the last time, or has sent a better header.
    fn notices(&mut self) -> bool {
        let mut unknown = genesis();
        unknown.prev_hash = [0xee; 32];
        let mut say = |request_id, headers| {
            let message = Headers {
                request_id,
                headers,
            };
            let (verdict, out) = self.headers.headers(STRANGER, message, at(self.time));
            assert!(matches!(verdict, Verdict::Keep));
            out
        };
        let out = say(0, vec![unknown]);
        let [(STRANGER, Message::GetHeaders(request))] = out.as_slice() else {
            panic!("{out:?}")
        };
        let (number, best) = (request.request_id, request.locator[0]);
        assert!(say(number, Vec::new()).is_empty());
        let last = self.asked.replace((number, best));
        last.is_some_and(|(n, id)| number != n + 1 || best != id && Some(best) != self.sent)
    }

    /// An honest seed passes on what strangers send it, each address to two of its 120 peers. Returns
    /// whether the node has passed one of those on to a hostile peer.
    fn marked(&mut self) -> bool {
        let temporary = self.finder.temporary();
        let Some(id) = temporary.filter(|id| !self.peers[id].hostile) else {
            return false;
        };
        let every_day = match marks() {
            0 => return false,
            3 => return std::mem::take(&mut self.told),
            // One address per second and seed for ten senders (C8), and here are 20.
            1 => 2 * DAY,
            // Each of 10,000 nodes announces its address once a day.
            _ => 10_000,
        };
        let chance = every_day as f64 / DAY as f64 * 5.0 * 2.0 / 120.0;
        let count = self.random.poisson(chance);
        let mut seen = false;
        for _ in 0..count {
            let r = &mut self.random;
            let addr = SocketAddr::from(([60 + r.below(60) as u8, r.below(250) as u8, r.below(250) as u8, 1], 9));
            let now = at(self.time);
            let out = self.finder.addresses(id, &[claim(addr, now.unix)], 1, now);
            seen |= out.iter().any(|(to, _)| self.peers.get(to).is_some_and(|p| p.hostile));
        }
        seen
    }

    /// Who has a new block announces it, unless it is hidden.
    fn spread(&mut self) {
        let tip = self.headers.tree().active();
        let known = self.real.ids.iter().rposition(|id| *id == tip);
        let news = known.map_or(&[][..], |at| &self.real.headers[at + 1..]);
        let lasting = || self.peers.iter().filter(|(_, p)| p.is_lasting());
        let honest = lasting().find(|(_, p)| !p.hostile);
        let hides = honest.is_none() && self.hides();
        let Some((id, _)) = honest.or(lasting().next()) else {
            return;
        };
        let id = *id;
        if !hides {
            self.own = None;
            if known.is_none() {
                // The node is on the attacker's chain, so it does not know the parent and asks.
                let last = self.real.headers.last().cloned();
                self.given = Some(self.real.tip());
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
            Plan::Delay(time) => {
                let found = self.found[self.found.len() - news.len()..].iter();
                let old = found.take_while(|at| **at + time <= self.time);
                news[..old.count()].to_vec()
            }
            Plan::OwnBlocks => self.own_block(known).into_iter().collect(),
            _ => Vec::new(),
        };
        if !hides || self.setup.plan != Plan::HeadersOnly {
            let last = news.last().map(|header| block_id(&quick, header));
            self.given = last.or(self.given);
        }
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
        if self.is_taken() {
            self.outcome.held += step;
            self.outcome.lag += hidden * step;
        }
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

fn longest(all: &[Outcome]) -> u64 {
    all.iter().map(|o| o.longest).max().unwrap()
}

/// All lasting connections still become hostile in time, but that helps only until the next check:
/// 32 minutes after the last block that is passed on, or 110 minutes after the last check if other
/// blocks are shown. Then 2 minutes are left, and 5 seconds for each missing block. More than 48
/// blocks in 32 minutes or 96 in 110 do not happen in these runs.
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
        assert!(all.iter().any(|o| o.replaced > 0), "{plan:?}");
        let limit = if plan == Plan::OwnBlocks {
            110 + 2 + 8
        } else {
            32 + 2 + 4
        };
        let longest = longest(&all);
        assert!(longest <= limit * MINUTE, "{plan:?}: {longest} s");
    }
}

/// Nobody can keep the node a few minutes behind for good either.
#[test]
fn an_attacker_who_delays_blocks_is_found() {
    for minutes in [3, 10] {
        let setup = Setup {
            plan: Plan::Delay(minutes * MINUTE),
            days: 8,
            ..USUAL
        };
        let all = run_all(setup, 4);
        assert!(all.iter().any(|o| o.taken.is_some()), "{minutes}");
        assert!(all.iter().any(|o| o.replaced > 0), "{minutes}");
    }
}

/// If no seed can be reached after the first sync, nodes that worked before answer the checks.
#[test]
fn seeds_out_of_reach() {
    let setup = Setup {
        refused: 100,
        days: 8,
        ..USUAL
    };
    let all = run_all(setup, 4);
    assert!(all.iter().any(|o| o.taken.is_some()));
    assert!(all.iter().any(|o| o.replaced > 0));
    let longest = longest(&all);
    assert!(longest <= 4 * HOUR, "{longest} s");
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
    assert!(all.iter().all(|o| o.replaced == 0 && o.hidden == 0));
}

/// Prints the figures of `docs/p2p-wire.md` §10.1.
#[test]
#[ignore = "takes 12 minutes on 4 cores in release mode, or less with RUNS and CASE"]
fn figures() {
    let env = |name, usual| std::env::var(name).map_or(usual, |v| v.parse().unwrap());
    let runs = env("RUNS", 100);
    let case = std::env::var("CASE").unwrap_or_default();
    let show = |name: &str, setup: Setup| {
        if !name.contains(&case) {
            return;
        }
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
            "{name:<34} taken {taken} and {:.1}% of the time, hidden {:3} min (median {:3}), over 10 min {:.1}%, on average {:.1} min while taken, checks {:.0}, replaced {:.2} a day",
            100.0 * sum(&|o| o.held) / DAY as f64 / days,
            longest(&all) / MINUTE,
            median(&|o| o.longest / MINUTE),
            100.0 * sum(&|o| o.hidden) / DAY as f64 / days,
            sum(&|o| o.lag) / sum(&|o| o.held).max(1.0) / 60.0,
            sum(&|o| o.checks) / days,
            sum(&|o| o.replaced) / days,
        );
    };
    for plan in [Plan::Honest].into_iter().chain(PLANS) {
        show(&format!("{plan:?}"), Setup { plan, ..USUAL });
    }
    for time in [2, 3, 5, 10, 20] {
        let plan = Plan::Delay(time * MINUTE);
        show(&format!("Delay by {time} min"), Setup { plan, ..USUAL });
    }
    for plan in [Plan::OwnBlocks, Plan::Delay(10 * MINUTE)] {
        let show = |name: &str, setup| show(&format!("{plan:?}, {name}"), Setup { plan, ..setup });
        let patient = Setup {
            behaves: 25 * HOUR,
            ..USUAL
        };
        show("behaves for 25 h", patient);
        let full = Setup {
            seed_life: MINUTE,
            ..USUAL
        };
        show("full seeds", full);
        for bad_seeds in [1, 2, 4] {
            show(
                &format!("{bad_seeds} bad seeds"),
                Setup { bad_seeds, ..USUAL },
            );
        }
        for refused in [90, 97, 100] {
            show(&format!("{refused}% refused"), Setup { refused, ..USUAL });
        }
        let prepared = Setup {
            refused: 100,
            prepares: 4 * DAY,
            ..USUAL
        };
        show("100% refused, prepared", prepared);
    }
}
