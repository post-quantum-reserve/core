//! Can a flood of connections keep honest nodes away from a seed (issue #604, `docs/p2p-wire.md`
//! §11.3)? A model of a seed with full places, in virtual time. It uses the node's own count of who
//! came lately and its own choice of whom to drop. `network.rs` tests the same with sockets.
//!
//! Each honest visit takes three round trips: one for the handshake, with which the first questions
//! arrive, and two for further ones. The attacker knows the rules and has several plans, with
//! connections that say nothing or that finish the handshake.
//!
//! `cargo test --release -p node --test p2p_flood figures -- --ignored --nocapture` prints the table
//! of the document, in about 40 minutes on four cores. `CASE=Busy` limits it to the cases with this
//! in their name.

use node::p2p::budget::Ledger;
use node::p2p::connection::HANDSHAKE_TIME;
use node::p2p::finder::{evict_inbound, MAX_NEW, NEW_FOR, RETRY_AFTER, RETRY_WITHIN};
use node::p2p::network::{MAX_HANDSHAKES, MAX_INBOUND};
use node::p2p::peers::{most_served, Group, InboundPeer, Newcomer, PeerId};
use std::net::{IpAddr, Ipv4Addr};
use std::ops::Range;
use std::thread;
use std::time::Duration;

const ROUND_TRIP: Duration = Duration::from_millis(300);
const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);
/// After this time, an address that came once is as good as new.
const REST: Duration = Duration::from_secs(16 * 60);

/// Addresses: this many hosts in each of the sites of each of the groups.
#[derive(Debug, Clone, Copy)]
struct Addresses {
    groups: u32,
    sites: u32,
    hosts: u32,
}

impl Addresses {
    const NONE: Self = Self::new(0, 0, 0);

    const fn new(groups: u32, sites: u32, hosts: u32) -> Self {
        Addresses {
            groups,
            sites,
            hosts,
        }
    }

    fn count(self) -> u32 {
        self.groups * self.sites * self.hosts
    }

    /// The nth, from another group each time. The first group starts at `base`.
    fn nth(self, n: u32, base: u32) -> IpAddr {
        let n = n % self.count();
        let (group, rest) = (n % self.groups, n / self.groups);
        let (site, host) = (rest % self.sites, rest / self.sites);
        IpAddr::from((base + (group << 16) + (site << 8) + host).to_be_bytes())
    }
}

/// What the attacker does with their addresses. They always take the one that has rested longest.
#[derive(Debug, Clone, Copy)]
enum Plan {
    Nothing,
    /// Connections at a steady speed.
    Steady(u32),
    /// Uses each address once, at this speed, and then waits until the first one has rested for this
    /// long.
    Waves(u32, Duration),
    /// Holds all places for handshakes and for new peers from one more address. If one of these
    /// connections is closed, an honest node has come. This much later, a connection from each of
    /// as many addresses as there are places, and one more.
    Reacts(Duration),
    /// Holds the places for handshakes with an address each. If one of these connections is closed,
    /// an honest node has come. This much later, the others finish their handshakes.
    Waits(Duration),
}

#[derive(Debug, Clone, Copy)]
struct Attack {
    plan: Plan,
    /// Whether the attacker finishes the handshakes.
    finishes: bool,
    addresses: Addresses,
    /// Addresses in the group of the honest nodes, each used once in ten minutes.
    near: Addresses,
    /// New IPv6 addresses of one /48 a second, to make the node forget the others.
    flush: u32,
}

#[derive(Debug, Clone, Copy)]
struct Honest {
    /// Average time between two visits.
    every: Duration,
    /// Every nth comes from one busy group, and the others from a group of their own.
    busy: u32,
    /// Whether they are the same nodes all the time, which come back as soon as [`Finder`] allows it.
    ///
    /// [`Finder`]: node::p2p::finder::Finder
    again: bool,
}

const QUIET_GROUPS: Honest = Honest {
    every: Duration::from_secs(5),
    busy: u32::MAX,
    again: false,
};

const RARE: Honest = Honest {
    every: Duration::from_secs(100),
    ..QUIET_GROUPS
};

const SAME_NODES: Honest = Honest {
    again: true,
    ..RARE
};

/// All from one group, with this many visits in ten minutes.
fn busy_group(visits: u32) -> Honest {
    Honest {
        every: 10 * MINUTE / visits,
        busy: 1,
        ..QUIET_GROUPS
    }
}

const HOME: u32 = 0xe000 << 16;
const QUIET: u32 = 0xc000 << 16;
const LASTING: u32 = 0xf000 << 16;
/// The address that holds the places, for [`Plan::Reacts`].
const HOLDER: Ipv4Addr = Ipv4Addr::new(0xd0, 0, 0, 1);

struct Seed {
    now: Duration,
    ledger: Ledger,
    handshakes: Vec<(Newcomer, IpAddr)>,
    peers: Vec<(InboundPeer, IpAddr)>,
    next: u64,
    /// Whether the attacker has lost a place since they looked last.
    lost: bool,
}

impl Seed {
    /// All places are taken, by one peer from each of 112 groups.
    fn full() -> Self {
        let mut seed = Seed {
            now: Duration::ZERO,
            ledger: Ledger::default(),
            handshakes: Vec::new(),
            peers: Vec::new(),
            next: 0,
            lost: false,
        };
        for n in 0..MAX_INBOUND as u32 {
            let id = seed.arrives(IpAddr::from((LASTING + (n << 16)).to_be_bytes()));
            seed.finishes(id);
        }
        seed.now += 2 * MINUTE;
        seed
    }

    fn arrives(&mut self, ip: IpAddr) -> PeerId {
        let id = PeerId(self.next);
        self.next += 1;
        self.ledger.connect(ip, self.now);
        let newcomer = Newcomer {
            id,
            crowding: self.ledger.crowding(ip, self.now),
            arrived: self.now,
        };
        self.handshakes.push((newcomer, ip));
        if self.handshakes.len() > MAX_HANDSHAKES {
            let goes = most_served(self.handshakes.iter().map(|h| h.0), self.now);
            self.ends(goes.unwrap());
        }
        id
    }

    /// Whether the peer got a place.
    fn finishes(&mut self, id: PeerId) -> bool {
        let Some(at) = self.handshakes.iter().position(|h| h.0.id == id) else {
            return false;
        };
        let (newcomer, ip) = self.handshakes.remove(at);
        let peer = InboundPeer {
            id,
            group: Group::of(ip),
            crowding: newcomer.crowding,
            arrived: newcomer.arrived,
            connected: self.now,
            lowest_ping: None,
            last_block: None,
            last_tx: None,
        };
        let peers: Vec<_> = self.peers.iter().map(|p| p.0).collect();
        self.peers.push((peer, ip));
        if peers.len() >= MAX_INBOUND {
            let goes = evict_inbound(&peer, &peers).unwrap_or(id);
            self.ends(goes);
        }
        self.has(id)
    }

    fn has(&self, id: PeerId) -> bool {
        self.peers.iter().any(|p| p.0.id == id) || self.handshakes.iter().any(|h| h.0.id == id)
    }

    fn ends(&mut self, id: PeerId) {
        let handshake = self.handshakes.iter().position(|h| h.0.id == id);
        let peer = self.peers.iter().position(|p| p.0.id == id);
        let ip = match (handshake, peer) {
            (Some(at), _) => self.handshakes.swap_remove(at).1,
            (None, Some(at)) => self.peers.swap_remove(at).1,
            (None, None) => return,
        };
        self.lost |= is_hostile(ip);
        self.ledger.disconnect(ip, self.now);
    }

    /// Fills all places for new connections from one address, as [`Plan::Reacts`] says.
    fn hold(&mut self) {
        let is_new = |p: &&(InboundPeer, IpAddr)| self.now < p.0.connected + NEW_FOR;
        let missing = MAX_NEW - self.peers.iter().filter(is_new).count();
        if missing > 0 {
            // It cannot finish a handshake while its others hold all places for that.
            let own = self.handshakes.iter().filter(|h| h.1 == HOLDER);
            let own: Vec<_> = own.map(|h| h.0.id).collect();
            own.into_iter().for_each(|id| self.ends(id));
        }
        for _ in 0..missing {
            let id = self.arrives(HOLDER.into());
            self.finishes(id);
        }
        for _ in self.handshakes.len()..MAX_HANDSHAKES {
            self.arrives(HOLDER.into());
        }
    }
}

fn is_hostile(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(ip) if ip.to_bits() < QUIET || ip == HOLDER)
}

/// The share of honest visits that got what they came for, of those that ended this long after the
/// attack began.
fn visits_that_work(attack: Attack, honest: Honest, ended: Range<Duration>) -> f64 {
    let mut seed = Seed::full();
    let start = seed.now;
    let near_every = (attack.near.count() > 0).then(|| 10 * MINUTE / attack.near.count());
    let (mut attacks, mut nears, mut flushes) = (0u32, 0u32, 0u32);
    // When the next node comes, or each of those that come back, and its number.
    let nodes = if honest.again {
        (RETRY_AFTER + RETRY_WITHIN / 2).as_secs() / honest.every.as_secs()
    } else {
        1
    };
    let mut coming: Vec<_> = (0..nodes as u32)
        .map(|n| (start + honest.every * n, n))
        .collect();
    let mut random = 1u32;
    // What each visit under way still has to do, and when.
    let mut under_way: Vec<(Duration, PeerId, u32)> = Vec::new();
    // When the attacker looks at the places they hold, and when they react.
    let (mut look, mut reaction) = (Duration::MAX, Duration::MAX);
    if let Plan::Reacts(_) | Plan::Waits(_) = attack.plan {
        look = start;
    }
    let (mut worked, mut failed) = (0u32, 0u32);
    let due = |n: u32, every: Option<Duration>| every.map_or(Duration::MAX, |e| start + e * n);
    let flush_every = (attack.flush > 0).then(|| SECOND / attack.flush);
    loop {
        let next_attack = match attack.plan {
            Plan::Nothing | Plan::Reacts(_) | Plan::Waits(_) => Duration::MAX,
            Plan::Steady(speed) => start + SECOND * attacks / speed,
            Plan::Waves(speed, rest) => {
                let size = attack.addresses.count();
                let wave = rest.max(SECOND * size / speed);
                start + wave * (attacks / size) + SECOND * (attacks % size) / speed
            }
        };
        let times = [
            next_attack,
            due(nears, near_every),
            due(flushes, flush_every),
            coming.iter().map(|c| c.0).min().unwrap(),
            look,
            reaction,
            under_way.iter().map(|v| v.0).min().unwrap_or(Duration::MAX),
        ];
        let now = times.into_iter().min().unwrap();
        if now > start + ended.end {
            return f64::from(worked) / f64::from(worked + failed);
        }
        seed.now = now;
        seed.handshakes.retain(|(h, ip)| {
            let keep = now <= h.arrived + HANDSHAKE_TIME;
            if !keep {
                seed.ledger.disconnect(*ip, now);
            }
            keep
        });
        let mut hostile = |seed: &mut Seed, finishes| {
            let id = seed.arrives(attack.addresses.nth(attacks, 1 << 16));
            if finishes {
                seed.finishes(id);
            }
            attacks += 1;
        };
        match times.iter().position(|t| *t == now).unwrap() {
            0 => hostile(&mut seed, attack.finishes),
            1 => {
                // Sites from 128 up, away from the honest ones.
                seed.arrives(attack.near.nth(nears, HOME + (128 << 8)));
                nears += 1;
            }
            2 => {
                let [a, b] = (flushes as u16).to_be_bytes();
                seed.arrives([0x20, 1, 4, 0x70, 0, 1, a, b, 0, 0, 0, 0, 0, 0, 0, 1].into());
                flushes += 1;
            }
            3 => {
                let at = coming.iter().position(|c| c.0 == now).unwrap();
                let (_, node) = coming.swap_remove(at);
                let ip = if node % honest.busy == honest.busy - 1 {
                    HOME + ((node / honest.busy % 128) << 8) + node / 128
                } else {
                    QUIET + ((node % 0x1000) << 16)
                };
                random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let share = (f64::from(random) + 1.0) / f64::from(u32::MAX);
                coming.push(if honest.again {
                    (now + RETRY_AFTER + RETRY_WITHIN.mul_f64(share), node)
                } else {
                    // Independent visits, so the times between them are exponential.
                    let wait = honest.every.mul_f64((-share.ln()).max(0.0));
                    (now + wait, node + 1)
                });
                let id = seed.arrives(IpAddr::from(ip.to_be_bytes()));
                under_way.push((now + ROUND_TRIP, id, 0));
            }
            4 => {
                match attack.plan {
                    Plan::Reacts(_) => seed.hold(),
                    _ => {
                        for _ in seed.handshakes.len()..MAX_HANDSHAKES {
                            hostile(&mut seed, false);
                        }
                    }
                }
                (look, seed.lost) = (now + SECOND / 10, false);
            }
            5 => {
                if let Plan::Reacts(_) = attack.plan {
                    (0..=MAX_NEW).for_each(|_| hostile(&mut seed, attack.finishes));
                } else {
                    let waiting = seed.handshakes.iter().filter(|h| is_hostile(h.1));
                    let waiting: Vec<_> = waiting.map(|h| h.0.id).collect();
                    for id in waiting {
                        seed.finishes(id);
                    }
                }
                (reaction, seed.lost) = (Duration::MAX, false);
            }
            _ => {
                let at = under_way.iter().position(|v| v.0 == now).unwrap();
                let (_, id, step) = under_way.swap_remove(at);
                let goes_on = if step == 0 {
                    seed.finishes(id)
                } else {
                    seed.has(id)
                };
                if goes_on && step < 2 {
                    under_way.push((now + ROUND_TRIP, id, step + 1));
                } else {
                    seed.ends(id);
                    if now > start + ended.start {
                        worked += u32::from(goes_on);
                        failed += u32::from(!goes_on);
                    }
                }
            }
        }
        if let (Plan::Reacts(after) | Plan::Waits(after), true) = (attack.plan, seed.lost) {
            (reaction, seed.lost) = (reaction.min(now + after), false);
        }
    }
}

/// The same with the plan that is best for the attacker, silent or not.
fn at_worst(plans: &[Plan], attack: Attack, honest: Honest, minutes: u32) -> f64 {
    // By then the counts have settled.
    let ended = 16 * MINUTE..(16 + minutes) * MINUTE;
    thread::scope(|scope| {
        let runs: Vec<_> = plans
            .iter()
            .flat_map(|&plan| [(false, plan), (true, plan)])
            .map(|(finishes, plan)| {
                let attack = Attack {
                    finishes,
                    plan,
                    ..attack
                };
                let ended = ended.clone();
                scope.spawn(move || (visits_that_work(attack, honest, ended), finishes, plan))
            })
            .collect();
        let shares = runs.into_iter().map(|r| r.join().unwrap());
        let worst = shares.min_by(|a, b| a.0.total_cmp(&b.0)).unwrap();
        if std::env::var("SHOW").is_ok() {
            print!("[{worst:?}] ");
        }
        worst.0
    })
}

fn from(addresses: Addresses) -> Attack {
    Attack {
        plan: Plan::Nothing,
        finishes: false,
        addresses,
        near: Addresses::NONE,
        flush: 0,
    }
}

/// The flood of the issue, and what an attacker could do about each of the rules.
///
/// An address is as good as new after 16 minutes, and then holds a place against everybody else for
/// a second. So a thousand of them close the 32 places for 31 s of these 16 minutes, or 3.3%. The
/// numbers of visits here are small, so there is some room for chance.
#[test]
fn honest_nodes_get_through() {
    let wait = Duration::from_millis(40);
    let plans = [
        Plan::Steady(5),
        Plan::Steady(20),
        Plan::Steady(60),
        Plan::Waves(33, REST),
        Plan::Reacts(wait),
        Plan::Waits(wait),
    ];
    let one_host = |groups| from(Addresses::new(groups, 1, 1));
    let whole_sites = from(Addresses::new(20, 1, 250));
    let near = Attack {
        near: Addresses::new(1, 100, 1),
        ..one_host(1_000)
    };
    for (attack, honest, least) in [
        (one_host(20), busy_group(100), 1.0),
        (whole_sites, busy_group(100), 1.0),
        (one_host(1_000), QUIET_GROUPS, 0.9),
        (one_host(1_000), RARE, 0.9),
        (one_host(1_000), SAME_NODES, 0.9),
        (one_host(1_000), busy_group(100), 0.9),
        (near, busy_group(20), 0.9),
    ] {
        let share = at_worst(&plans, attack, honest, 32);
        assert!(share >= least, "{share}: {attack:?} against {honest:?}");
    }
}

/// The limits seldom act when everybody is honest. The hardest case of §10.1: no block arrives for
/// half an hour, and 10,000 nodes ask five seeds within 2 minutes. A tenth are in one group.
#[test]
fn honest_nodes_alone() {
    let honest = Honest {
        every: SECOND / 17,
        busy: 10,
        ..QUIET_GROUPS
    };
    let share = visits_that_work(from(Addresses::NONE), honest, Duration::ZERO..2 * MINUTE);
    assert!(share == 1.0, "{share}");
}

#[test]
#[ignore = "prints figures"]
fn figures() {
    let near = |sites, hosts| Addresses::new(1, sites, hosts);
    let cases = [
        ("Alone in its group", QUIET_GROUPS, Addresses::NONE, 0),
        ("Alone, few visits", RARE, Addresses::NONE, 0),
        ("Alone, same nodes", SAME_NODES, Addresses::NONE, 0),
        ("Busy, 30 visits", busy_group(30), Addresses::NONE, 0),
        ("Busy, 100 visits", busy_group(100), Addresses::NONE, 0),
        ("A hostile /24 near", busy_group(10), near(1, 250), 0),
        ("Hostile, 100 sites near", busy_group(10), near(100, 1), 0),
        ("Flush, 1,000/s", QUIET_GROUPS, Addresses::NONE, 1_000),
    ];
    // One address in each of many groups, then many in few.
    let groups = [300, 1_000, 2_000, 5_000, 10_000, 15_000, 30_000];
    let mut sizes = groups.map(|groups| Addresses::new(groups, 1, 1)).to_vec();
    sizes.extend(
        [
            (20, 1, 250),
            (20, 14, 1),
            (20, 250, 1),
            (8, 250, 8),
            (100, 14, 1),
        ]
        .map(|(groups, sites, hosts)| Addresses::new(groups, sites, hosts)),
    );
    let only = std::env::var("CASE").unwrap_or_default();
    for (name, honest, near, flush) in cases.into_iter().filter(|c| c.0.contains(&only)) {
        for size in &sizes {
            let attack = Attack {
                near,
                flush,
                ..from(*size)
            };
            // At least 300 visits, and whole waves.
            let waves = (300 * honest.every).as_secs().div_ceil(REST.as_secs());
            let minutes = 16 * waves.max(3) as u32;
            let share = 100.0 * at_worst(&every_plan(), attack, honest, minutes);
            let (groups, inside) = (size.groups, (size.sites, size.hosts));
            println!("{name:24} {groups:6} groups, {inside:?} in each: {share:3.0}%");
        }
    }
}

fn every_plan() -> Vec<Plan> {
    let speeds = [
        1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 17, 20, 24, 30, 36, 45, 55, 70, 100,
    ];
    let mut plans = speeds.map(Plan::Steady).to_vec();
    for rest in [REST / 4, REST / 2, REST] {
        plans.extend([33, 40, 100].map(|speed| Plan::Waves(speed, rest)));
    }
    for wait in [40, 400, 700, 1_000].map(Duration::from_millis) {
        plans.extend([Plan::Reacts(wait), Plan::Waits(wait)]);
    }
    plans
}
