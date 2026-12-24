//! Can a flood of connections keep honest nodes away from a seed (issue #604, `docs/p2p-wire.md`
//! §11.3)? A model of a seed with full places, in virtual time. It uses the node's own count of who
//! came lately and its own choice of whom to drop. `network.rs` tests the same with sockets.
//!
//! Each honest visit needs what a new node or a check for hidden blocks needs: a handshake, which
//! takes one round trip, and two more for its questions. The attacker knows the rules and tries
//! several speeds, with connections that say nothing or that finish the handshake.
//!
//! `cargo test --release -p node --test p2p_flood figures -- --ignored --nocapture` prints the table
//! of the document. `CASE=Busy` limits it to the cases with this in their name.

use node::p2p::budget::Ledger;
use node::p2p::connection::HANDSHAKE_TIME;
use node::p2p::finder::evict_inbound;
use node::p2p::network::{MAX_HANDSHAKES, MAX_INBOUND};
use node::p2p::peers::{most_served, Group, InboundPeer, Newcomer, PeerId};
use std::net::IpAddr;
use std::ops::Range;
use std::thread;
use std::time::Duration;

const ROUND_TRIP: Duration = Duration::from_millis(300);
const MINUTE: Duration = Duration::from_secs(60);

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

#[derive(Debug, Clone, Copy)]
struct Attack {
    /// Whether the attacker finishes the handshakes.
    finishes: bool,
    addresses: Addresses,
    per_second: u32,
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
}

const QUIET_GROUPS: Honest = Honest {
    every: Duration::from_secs(5),
    busy: u32::MAX,
};

/// All from one group, with this many visits in ten minutes.
fn busy_group(visits: u32) -> Honest {
    Honest {
        every: 10 * MINUTE / visits,
        busy: 1,
    }
}

const HOME: u32 = 0xe000 << 16;
const QUIET: u32 = 0xc000 << 16;
const LASTING: u32 = 0xf000 << 16;

struct Seed {
    now: Duration,
    ledger: Ledger,
    handshakes: Vec<(Newcomer, IpAddr)>,
    peers: Vec<(InboundPeer, IpAddr)>,
    next: u64,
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
            since: self.now,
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
        self.ledger.disconnect(ip, self.now);
    }
}

/// The share of honest visits that got what they came for, of those that ended this long after the
/// attack began.
fn visits_that_work(attack: Attack, honest: Honest, ended: Range<Duration>) -> f64 {
    let mut seed = Seed::full();
    let start = seed.now;
    let every = |n: u32| (n > 0).then(|| Duration::from_secs(1) / n);
    let near_every = (attack.near.count() > 0).then(|| 10 * MINUTE / attack.near.count());
    let (mut attacks, mut nears, mut flushes, mut visits) = (0u32, 0u32, 0u32, 0u32);
    let mut next_visit = start;
    let mut random = 1u32;
    // What each visit under way still has to do, and when.
    let mut under_way: Vec<(Duration, PeerId, u32)> = Vec::new();
    let (mut worked, mut failed) = (0u32, 0u32);
    let due = |n: u32, every: Option<Duration>| every.map_or(Duration::MAX, |e| start + e * n);
    loop {
        let times = [
            due(attacks, every(attack.per_second)),
            due(nears, near_every),
            due(flushes, every(attack.flush)),
            next_visit,
            under_way.iter().map(|v| v.0).min().unwrap_or(Duration::MAX),
        ];
        let now = times.into_iter().min().unwrap();
        if now > start + ended.end {
            return f64::from(worked) / f64::from(worked + failed);
        }
        seed.now = now;
        seed.handshakes.retain(|(h, ip)| {
            let keep = now <= h.since + HANDSHAKE_TIME;
            if !keep {
                seed.ledger.disconnect(*ip, now);
            }
            keep
        });
        match times.iter().position(|t| *t == now).unwrap() {
            0 => {
                let id = seed.arrives(attack.addresses.nth(attacks, 1 << 16));
                if attack.finishes {
                    seed.finishes(id);
                }
                attacks += 1;
            }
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
                let ip = if visits % honest.busy == honest.busy - 1 {
                    HOME + ((visits / honest.busy % 128) << 8) + visits / 128
                } else {
                    QUIET + ((visits % 0x2000) << 16)
                };
                // Independent visits, so the times between them are exponential.
                random = random.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let share = (f64::from(random) + 1.0) / f64::from(u32::MAX);
                next_visit += honest.every.mul_f64((-share.ln()).max(0.0));
                let id = seed.arrives(IpAddr::from(ip.to_be_bytes()));
                under_way.push((now + ROUND_TRIP, id, 0));
                visits += 1;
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
                    continue;
                }
                seed.ends(id);
                if now > start + ended.start {
                    worked += u32::from(goes_on);
                    failed += u32::from(!goes_on);
                }
            }
        }
    }
}

/// The same at the speed that is best for the attacker, silent or not.
fn at_worst(speeds: &[u32], attack: Attack, honest: Honest, minutes: u32) -> f64 {
    // By then the counts have settled.
    let ended = 20 * MINUTE..(20 + minutes) * MINUTE;
    thread::scope(|scope| {
        let runs: Vec<_> = speeds
            .iter()
            .flat_map(|&per_second| [(false, per_second), (true, per_second)])
            .map(|(finishes, per_second)| {
                let attack = Attack {
                    finishes,
                    per_second,
                    ..attack
                };
                let ended = ended.clone();
                scope.spawn(move || visits_that_work(attack, honest, ended))
            })
            .collect();
        let shares = runs.into_iter().map(|r| r.join().unwrap());
        shares.fold(1.0, f64::min)
    })
}

fn from(addresses: Addresses) -> Attack {
    Attack {
        finishes: false,
        addresses,
        per_second: 0,
        near: Addresses::NONE,
        flush: 0,
    }
}

/// The flood of the issue, and what an attacker could do about each of the rules. Honest nodes from
/// a group with 100 others are the hardest to serve.
#[test]
fn honest_nodes_get_through() {
    let near = Addresses::new(1, 100, 1);
    let many_groups = from(Addresses::new(1_000, 1, 1));
    for (attack, honest) in [
        (from(Addresses::new(20, 1, 1)), busy_group(100)),
        (from(Addresses::new(20, 1, 250)), busy_group(100)),
        (many_groups, busy_group(100)),
        (
            Attack {
                near,
                ..many_groups
            },
            busy_group(10),
        ),
    ] {
        let share = at_worst(&[3, 18, 60], attack, honest, 10);
        assert!(share == 1.0, "{share}: {attack:?} against {honest:?}");
    }
}

/// The limits seldom act when everybody is honest. The hardest case of §10.1: no block arrives for
/// half an hour, and 10,000 nodes ask five seeds within 2 minutes. A tenth are in one group.
#[test]
fn honest_nodes_alone() {
    let honest = Honest {
        every: Duration::from_secs(1) / 17,
        busy: 10,
    };
    let nobody = from(Addresses::NONE);
    let share = visits_that_work(nobody, honest, Duration::ZERO..2 * MINUTE);
    assert!(share == 1.0, "{share}");
}

#[test]
#[ignore = "prints figures"]
fn figures() {
    let near = |sites, hosts| Addresses::new(1, sites, hosts);
    let cases = [
        ("Alone in its group", QUIET_GROUPS, Addresses::NONE, 0),
        ("Busy, 30 visits", busy_group(30), Addresses::NONE, 0),
        ("Busy, 100 visits", busy_group(100), Addresses::NONE, 0),
        ("A hostile /24 near", busy_group(10), near(1, 250), 0),
        ("Hostile, 100 sites near", busy_group(10), near(100, 1), 0),
        ("Flush, 1,000/s", QUIET_GROUPS, Addresses::NONE, 1_000),
    ];
    // Many addresses in few groups, then one in each of many.
    let mut sizes = vec![Addresses::new(20, 1, 250)];
    sizes.extend([14, 50, 250].map(|sites| Addresses::new(20, sites, 1)));
    sizes.push(Addresses::new(100, 14, 1));
    let groups = [1_000, 2_000, 3_000, 5_000, 10_000, 15_000, 30_000];
    sizes.extend(groups.map(|groups| Addresses::new(groups, 1, 1)));
    let speeds = [
        1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 17, 20, 24, 30, 36, 45, 55, 70, 100,
    ];
    let only = std::env::var("CASE").unwrap_or_default();
    for (name, honest, near, flush) in cases.into_iter().filter(|c| c.0.contains(&only)) {
        for size in &sizes {
            let attack = Attack {
                near,
                flush,
                ..from(*size)
            };
            let share = 100.0 * at_worst(&speeds, attack, honest, 40);
            let (groups, inside) = (size.groups, (size.sites, size.hosts));
            println!("{name:24} {groups:6} groups, {inside:?} in each: {share:3.0}%");
        }
    }
}
