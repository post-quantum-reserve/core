//! Which peers the node connects to (`docs/p2p-wire.md` §§10 and 10.1): every rule and limit at
//! its edge, a network of honest nodes, and an attacker who floods the address table.

use core_types::chainwork::ChainWork;
use core_types::Hash32;
use node::p2p::finder::*;
use node::p2p::message::{AddrEntry, Hello, MAX_ADDRESSES};
use node::p2p::peers::{Check, Group, InboundPeer, Outbound, PeerId};
use node::p2p::table::*;
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

const SECOND: Duration = Duration::from_secs(1);
const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3_600);
const START: u64 = 1_800_000_000;

fn hash(tag: u8, data: &[u8]) -> Hash32 {
    Sha3_256::new()
        .chain_update([tag])
        .chain_update(data)
        .finalize()
        .into()
}

fn at(mono: Duration) -> Now {
    Now {
        unix: START + mono.as_secs(),
        mono,
    }
}

const T0: Duration = Duration::ZERO;

/// Host `host` of the public IPv4 group number `group`, below 20,000.
fn v4(group: u32, host: u16) -> SocketAddr {
    let [_, _, a, b] = group.to_be_bytes();
    let [c, d] = host.to_be_bytes();
    SocketAddr::from(([11 + a, b, c, d], 8_000))
}

/// Host `host` of the public IPv6 group number `group`, below 2²⁴.
fn v6(group: u32, host: u16) -> SocketAddr {
    let [_, a, b, c] = group.to_be_bytes();
    let mut octets = [0x24, a, b, c, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    octets[14..].copy_from_slice(&host.to_be_bytes());
    SocketAddr::new(IpAddr::from(octets), 8_000)
}

fn claim(addr: SocketAddr, last_seen: u64) -> AddrEntry {
    AddrEntry {
        last_seen,
        services: 1,
        ip: addr.ip(),
        port: addr.port(),
    }
}

fn claims(addrs: impl IntoIterator<Item = SocketAddr>) -> Vec<AddrEntry> {
    addrs.into_iter().map(|a| claim(a, START)).collect()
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

fn sender(n: u32) -> Group {
    Group::of(v6(n, 0).ip())
}

// ---------------------------------------------------------------- addresses and the table

#[test]
fn only_public_addresses_count_as_public() {
    let public = |ip: &str| is_public(ip.parse().unwrap());
    // Both ends of every excluded range, and the addresses next to them.
    for (first, last) in [
        ("0.0.0.0", "0.255.255.255"),
        ("10.0.0.0", "10.255.255.255"),
        ("100.64.0.0", "100.127.255.255"),
        ("127.0.0.0", "127.255.255.255"),
        ("169.254.0.0", "169.254.255.255"),
        ("172.16.0.0", "172.31.255.255"),
        ("192.0.0.0", "192.0.0.255"),
        ("192.0.2.0", "192.0.2.255"),
        ("192.168.0.0", "192.168.255.255"),
        ("198.18.0.0", "198.19.255.255"),
        ("198.51.100.0", "198.51.100.255"),
        ("203.0.113.0", "203.0.113.255"),
        ("224.0.0.0", "255.255.255.255"),
    ] {
        assert!(!public(first) && !public(last), "{first}");
        let number = |ip: &str| u32::from(ip.parse::<std::net::Ipv4Addr>().unwrap());
        let ip = |n: u32| std::net::Ipv4Addr::from(n).to_string();
        if let Some(before) = number(first).checked_sub(1) {
            assert!(public(&ip(before)), "before {first}");
        }
        if let Some(after) = number(last).checked_add(1) {
            assert!(public(&ip(after)), "after {last}");
        }
        assert!(!public(&format!("::ffff:{first}")), "{first} in IPv6");
    }
    for ip in [
        "::",
        "::1",
        "1fff:ffff::1",
        "2001::1",
        "2001:1ff::1",
        "2001:db8::1",
        "2002:808:808::1",
        "3fff::1",
        "3fff:fff::1",
        "4000::1",
        "fc00::1",
        "fd12::1",
        "fe80::1",
        "ff02::1",
        "64:ff9b::808:808",
    ] {
        assert!(!public(ip), "{ip}");
    }
    for ip in [
        "2000::1",
        "2001:200::1",
        "2001:db7::1",
        "2001:db9::1",
        "2003::1",
        "2606:4700::1111",
        "3fff:1000::1",
        "::ffff:8.8.8.8",
    ] {
        assert!(public(ip), "{ip}");
    }
}

/// G20 at its limit and one past it.
#[test]
fn a_full_table_takes_no_more() {
    // Filling every slot takes about two million calls, so the hash is a quick one here.
    fn quick(_: u8, data: &[u8]) -> Hash32 {
        let mix = |h: u64, b: &u8| (h ^ u64::from(*b)).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let h = data.iter().fold(1, |h, b| mix(h, b).rotate_left(29));
        let mut out = [0; 32];
        out[..8].copy_from_slice(&(h ^ (h >> 31)).to_le_bytes());
        out
    }
    let mut table = Table::new([1; 32], quick);
    for n in 0.. {
        table.worked(v6(n, 1), START);
        if n % 4_096 == 0 && table.part(true).count() == MAX_ENTRIES - HEARD_SLOTS {
            break;
        }
    }
    for n in 0.. {
        let addr = v6(n, 2);
        table.heard(addr, &claim(addr, START), sender(n % 5_000), START);
        if n % 65_536 == 0 && table.len() == MAX_ENTRIES {
            break;
        }
    }
    assert_eq!((table.len(), MAX_ENTRIES), (81_920, 81_920));
    let before: Vec<_> = table.entries().copied().collect();
    for n in 0..100 {
        let addr = v4(n, 3);
        table.heard(addr, &claim(addr, START), sender(n), START);
        table.worked(v4(n, 4), START);
    }
    assert!(before.iter().eq(table.entries()));
}

/// One group of senders reaches 64 of the 1,024 buckets with 64 places each, and one address
/// group reaches 8 of the 256 buckets of the second part.
#[test]
fn one_group_fills_only_its_part_of_the_table() {
    let mut table = Table::new([2; 32], hash);
    for n in 0..100_000 {
        let addr = v6(n, 1);
        table.heard(addr, &claim(addr, START), sender(1), START);
    }
    // The bucket for each of the 64 numbers is drawn separately, so a few coincide.
    assert!(
        (50 * 64..=64 * 64).contains(&table.len()),
        "{}",
        table.len()
    );

    // Addresses of one group from one group of senders share a single bucket.
    let mut table = Table::new([2; 32], hash);
    for host in 0..10_000 {
        let addr = v4(7, host);
        table.heard(addr, &claim(addr, START), sender(1), START);
    }
    assert_eq!(table.len(), 64);

    let mut table = Table::new([2; 32], hash);
    for host in 0..20_000 {
        table.worked(v4(7, host), START);
    }
    let worked = table.part(true).count();
    assert!((6 * 64..=8 * 64).contains(&worked), "{worked}");
}

/// The key decides who shares a slot, so nobody outside can aim at one.
#[test]
fn slots_depend_on_the_key() {
    let kept = |key| {
        let mut table = Table::new([key; 32], hash);
        for host in 0..1_000 {
            let addr = v4(7, host);
            table.heard(addr, &claim(addr, START), sender(1), START);
        }
        table.entries().map(|e| e.addr).collect::<HashSet<_>>()
    };
    assert_eq!(kept(1), kept(1));
    assert_ne!(kept(1), kept(2));
}

/// Two addresses with the same slot in the first part.
fn rivals(key: Hash32) -> (SocketAddr, SocketAddr) {
    let mut table = Table::new(key, hash);
    let first = v4(7, 0);
    table.heard(first, &claim(first, 0), sender(1), START);
    for host in 1.. {
        let addr = v4(7, host);
        table.heard(addr, &claim(addr, START), sender(1), START);
        if table.get(&first).is_none() {
            return (first, addr);
        }
        table.remove(&addr);
    }
    unreachable!()
}

#[test]
fn only_an_old_address_gives_way() {
    let (first, second) = rivals([3; 32]);
    let winner = |age: u64, worked: bool| {
        let mut table = Table::new([3; 32], hash);
        table.heard(first, &claim(first, START - age), sender(1), START);
        if worked {
            // Its place in the second part is taken, so it stays in the first.
            let mut host = 0;
            while table.get(&first).unwrap().last_worked == 0
                || table.get(&first).unwrap().part == Part::Worked
            {
                table.remove(&first);
                table.heard(first, &claim(first, START - age), sender(1), START);
                host += 1;
                table.worked(v4(7, 20_000 + host), START);
                table.worked(first, START);
            }
        }
        table.heard(second, &claim(second, START), sender(1), START);
        assert_ne!(table.get(&first).is_some(), table.get(&second).is_some());
        table.get(&first).is_some()
    };
    assert!(winner(30 * 24 * 3_600, false));
    assert!(!winner(30 * 24 * 3_600 + 1, false));
    assert!(winner(30 * 24 * 3_600 + 1, true));
}

#[test]
fn failures_remove_an_address() {
    let addr = v4(1, 1);
    let mut table = Table::new([4; 32], hash);
    table.heard(addr, &claim(addr, START), sender(1), START);
    table.failed(&addr, START);
    table.failed(&addr, START);
    assert_eq!(table.get(&addr).unwrap().failures, 2);
    table.failed(&addr, START);
    assert!(table.is_empty());

    let week = 7 * 24 * 3_600;
    for (later, kept) in [(week, true), (week + 1, false)] {
        table.worked(addr, START);
        assert_eq!(table.get(&addr).unwrap().part, Part::Worked);
        for _ in 0..5 {
            table.failed(&addr, START + later);
        }
        assert_eq!(table.get(&addr).is_some(), kept, "{later}");
    }
    // A success starts the count again.
    table.worked(addr, START);
    table.failed(&addr, START + week + 1);
    table.failed(&addr, START + week + 1);
    table.worked(addr, START + week + 1);
    table.failed(&addr, START + 3 * week);
    assert_eq!(table.get(&addr).unwrap().failures, 1);
}

#[test]
fn claims_about_an_address() {
    let addr = v4(1, 1);
    let mut table = Table::new([5; 32], hash);
    let mut hear = |last_seen, services, now| {
        let claim = AddrEntry {
            services,
            ..claim(addr, last_seen)
        };
        table.heard(addr, &claim, sender(1), now);
        let e = table.get(&addr).unwrap();
        (e.last_seen, e.services)
    };
    // A time in the future counts as now. An older claim changes nothing.
    assert_eq!(hear(u64::MAX, 1, START), (START, 1));
    assert_eq!(hear(START - 1, 2, START), (START, 1));
    assert_eq!(hear(START, 2, START), (START, 1));
    assert_eq!(hear(START + 5, 2, START + 5), (START + 5, 2));
    // The clock was wrong before and is set back.
    assert_eq!(hear(START - 9, 3, START - 10), (START - 10, 2));

    // A handshake changes nothing that is passed on, and later claims count as before it.
    table.worked(addr, START + 50);
    let e = *table.get(&addr).unwrap();
    assert_eq!(
        (e.last_seen, e.services, e.last_worked),
        (START - 10, 2, START + 50)
    );
    table.heard(addr, &claim(addr, START + 60), sender(1), START + 60);
    let e = *table.get(&addr).unwrap();
    assert_eq!((e.last_seen, e.services), (START + 60, 1));
    // The end of the connection brings in what the handshake said.
    table.seen(&addr, 7, START + 70);
    let e = *table.get(&addr).unwrap();
    assert_eq!((e.last_seen, e.services), (START + 70, 7));
    // Nobody has claimed anything about an address that came from elsewhere.
    table.worked(v4(2, 1), START);
    let e = *table.get(&v4(2, 1)).unwrap();
    assert_eq!((e.last_seen, e.services), (0, 0));
}

#[test]
fn a_saved_table_comes_back() {
    let mut table = Table::new([6; 32], hash);
    for n in 0..300 {
        let addr = if n % 2 == 0 { v4(n, 1) } else { v6(n, 1) };
        let from = if n % 3 == 0 {
            sender(n)
        } else {
            Group::of(v4(n, 1).ip())
        };
        table.heard(
            addr,
            &claim(addr, START - u64::from(n)),
            from,
            START - u64::from(n % 7),
        );
        if n % 5 == 0 {
            table.worked(addr, START);
        }
        if n % 7 == 0 {
            table.failed(&addr, START);
        }
    }
    let extra = [v4(1, 2), v6(3, 4)];
    let saved = table.save(&extra);
    let (back, peers) = Table::load(&saved, hash, START).ok().unwrap();
    assert!(table.entries().eq(back.entries()));
    assert_eq!((back.len(), &peers[..]), (table.len(), &extra[..]));
    assert_eq!(back.save(&peers), saved);

    // A clock that was ahead when the table was saved leaves no time in the future.
    let (back, _) = Table::load(&saved, hash, START - 100).ok().unwrap();
    assert!(back
        .entries()
        .all(|e| e.last_seen <= START - 100 && e.last_worked <= START - 100));

    let mut small = Table::new([6; 32], hash);
    small.worked(v4(1, 1), START);
    let saved = small.save(&extra);
    for i in 0..saved.len() {
        assert!(Table::load(&saved[..i], hash, START).is_err(), "cut at {i}");
        let mut damaged = saved.clone();
        damaged[i] ^= 1;
        assert!(Table::load(&damaged, hash, START).is_err(), "byte {i}");
    }
    // With a right checksum, the contents are still checked.
    let mut body = saved[..saved.len() - 4].to_vec();
    let sealed = |body: &[u8]| {
        let sum = node::crc32c::crc32c(&[body]).to_le_bytes();
        Table::load(&[body, &sum[..]].concat(), hash, START).is_ok()
    };
    assert!(sealed(&body));
    assert!(!sealed(&[&body[..], &[0]].concat()));
    let one = body[44..44 + 48].to_vec();
    let mut twice = body.clone();
    twice[40] = 2;
    twice.splice(44..44, one);
    assert!(!sealed(&twice), "the same address twice");
    body[44 + 43] = 5;
    assert!(!sealed(&body), "an unknown kind of group");
}

// ---------------------------------------------------------------- one node

/// A node whose attempts succeed when the test says so.
struct Node {
    finder: Finder,
    next: u64,
    open: BTreeMap<PeerId, (SocketAddr, Outbound)>,
}

impl Node {
    fn new(config: Config) -> Self {
        Node::with(Finder::new(config, hash, [9; 32], at(T0)))
    }

    fn with(finder: Finder) -> Self {
        Node {
            finder,
            next: 0,
            open: BTreeMap::new(),
        }
    }

    fn dial(&mut self, now: Now) -> Option<(PeerId, SocketAddr, Outbound)> {
        let id = PeerId(self.next);
        let mut got = None;
        let dialled = self.finder.dial(now, |addr, kind| {
            got = Some((id, addr, kind));
            Some(id)
        });
        assert_eq!(dialled, got.is_some());
        let (_, addr, kind) = got?;
        self.next += 1;
        self.open.insert(id, (addr, kind));
        got
    }

    /// Dials until nothing is left to do, and completes every handshake.
    fn fill(&mut self, now: Now) -> Vec<(PeerId, SocketAddr, Outbound)> {
        let mut all = Vec::new();
        while let Some((id, addr, kind)) = self.dial(now) {
            self.finder.connected(id, addr, Some(kind), &hello(1), now);
            all.push((id, addr, kind));
        }
        all
    }

    fn close(&mut self, id: PeerId, now: Now) {
        self.open.remove(&id);
        self.finder.closed(id, now);
    }

    fn inbound(&mut self, addr: SocketAddr, flags: u8) -> PeerId {
        let id = PeerId(self.next);
        self.next += 1;
        self.finder.connected(id, addr, None, &hello(flags), at(T0));
        id
    }

    fn shake(&mut self, id: PeerId, now: Now) {
        let (addr, kind) = self.open[&id];
        self.finder.connected(id, addr, Some(kind), &hello(1), now);
    }

    /// The first attempt from this time on, and when it comes.
    fn wait(&mut self, from: Duration) -> (Duration, PeerId, Outbound) {
        let mut times = (0..3 * 3_600).map(|n| from + n * SECOND);
        let found =
            times.find_map(|time| self.dial(at(time)).map(|(id, _, kind)| (time, id, kind)));
        found.expect("no attempt within three hours")
    }

    /// Looks at the temporary peer, and closes the connections that have to go.
    fn check(&mut self, id: PeerId, check: Check, now: Now) -> Checked {
        self.look(Some((id, check)), None, now)
    }

    fn look(
        &mut self,
        temporary: Option<(PeerId, Check)>,
        arrived: Option<ChainWork>,
        now: Now,
    ) -> Checked {
        let result = self.finder.checked(temporary, arrived, now);
        if let Some(id) = result.keep {
            self.open.get_mut(&id).unwrap().1 = Outbound::Full;
        }
        for id in &result.leave {
            self.close(*id, now);
        }
        result
    }

    fn count(&self, kind: Outbound) -> usize {
        self.open.values().filter(|(_, k)| *k == kind).count()
    }

    fn tell(&mut self, id: PeerId, addrs: impl IntoIterator<Item = SocketAddr>) {
        let entries = claims(addrs);
        self.finder.addresses(id, &entries, 1_000, at(T0));
    }
}

/// The node lacks this many blocks of a chain with this work.
fn ahead(blocks: usize, work: u64) -> Check {
    Check::Ahead(blocks, chain_work(work))
}

fn chain_work(work: u64) -> ChainWork {
    ChainWork([work, 0, 0, 0, 0, 0])
}

fn leaves(ids: impl IntoIterator<Item = PeerId>) -> Checked {
    Checked {
        keep: None,
        leave: ids.into_iter().collect(),
    }
}

/// Seeds in the groups 0, 1, 2 and so on, with these operators.
fn seeds(operators: &str) -> Vec<Seed> {
    operators
        .chars()
        .enumerate()
        .map(|(n, name)| Seed {
            addr: v4(n as u32, 1),
            operator: Some(name.to_string()),
        })
        .collect()
}

fn with_seeds(operators: &str) -> Config {
    Config {
        seeds: seeds(operators),
        ..Config::default()
    }
}

/// A node without seeds that knows `n` addresses in different groups, all from one inbound peer.
fn knows(n: u32) -> Node {
    knows_with(9, n)
}

fn knows_with(key: u8, n: u32) -> Node {
    let mut node = Node::with(Finder::new(Config::default(), hash, [key; 32], at(T0)));
    let id = node.inbound(v6(1, 1), 1);
    node.tell(id, (0..n).map(|n| v4(100 + n, 1)));
    node
}

/// G2 at its limits, and one address group for each outbound peer.
#[test]
fn eight_full_two_block_only_one_temporary() {
    let mut node = knows(100);
    let all = node.fill(at(T0));
    assert_eq!(all.len(), 10);
    assert_eq!(node.count(Outbound::Full), 8);
    assert_eq!(node.count(Outbound::BlockOnly), 2);
    let groups: HashSet<_> = all.iter().map(|(_, a, _)| Group::of(a.ip())).collect();
    assert_eq!(groups.len(), 10);

    // 30 to 32 minutes without a block.
    let (start, id, kind) = node.wait(T0);
    assert!((30 * MINUTE..32 * MINUTE).contains(&start), "{start:?}");
    assert_eq!(kind, Outbound::Temporary);
    assert_eq!(node.dial(at(start)), None);

    // After one that answered, the next check waits 10 minutes. A block ends the checks.
    node.shake(id, at(start));
    let now = start + MINUTE;
    assert_eq!(node.check(id, Check::Nothing, at(now)), leaves([id]));
    let now = now + 10 * MINUTE;
    assert_eq!(node.dial(at(now - SECOND)), None);
    let (id, _, kind) = node.dial(at(now)).unwrap();
    assert_eq!(kind, Outbound::Temporary);
    // One that failed is followed by another at once, also after a handshake.
    node.close(id, at(now));
    let (id, ..) = node.dial(at(now)).unwrap();
    node.shake(id, at(now));
    assert_eq!(node.check(id, Check::Waiting, at(now)), Checked::default());
    node.close(id, at(now));
    let (id, ..) = node.dial(at(now)).unwrap();
    node.close(id, at(now));
    node.finder.new_block(at(now).unix, at(now));
    // The random part is the same each time.
    let (next, ..) = node.wait(now);
    assert_eq!(next, now + start);
}

/// Otherwise all of them would ask the seeds in the same second after a block is late.
#[test]
fn nodes_do_not_ask_at_the_same_time() {
    let starts = (0..100).map(|key| {
        let mut node = knows_with(key, 100);
        node.fill(at(T0));
        node.wait(T0).0
    });
    let starts: BTreeSet<_> = starts.collect();
    let (first, last) = (starts.first().unwrap(), starts.last().unwrap());
    let half = MINUTE / 2;
    assert!(
        (30 * MINUTE..30 * MINUTE + half).contains(first),
        "{first:?}"
    );
    assert!((32 * MINUTE - half..32 * MINUTE).contains(last), "{last:?}");
    // 100 even draws from 120 seconds hit 120 * (1 - exp(-100 / 120)) = 68 of them on average.
    assert!(starts.len() > 50, "{}", starts.len());
}

/// A synced node with seeds that has ten other peers and knows 90 addresses more.
fn synced(key: u8, seeds: &str) -> Node {
    let mut node = Node::with(Finder::new(with_seeds(seeds), hash, [key; 32], at(T0)));
    let id = node.inbound(v6(1, 1), 1);
    node.tell(id, (0..100).map(|n| v4(100 + n, 1)));
    // The seeds do not answer now.
    while node.count(Outbound::Full) + node.count(Outbound::BlockOnly) < 10 {
        let (id, addr, _) = node.dial(at(T0)).unwrap_or_else(|| {
            node.finder.first_sync_done();
            node.dial(at(10 * SECOND)).unwrap()
        });
        node.shake(id, at(T0));
        if Group::of(addr.ip()) < Group::of(v4(100, 1).ip()) {
            node.close(id, at(T0));
        }
    }
    node.finder.first_sync_done();
    node
}

/// While blocks arrive, a seed is asked after 10 to 110 minutes, so once an hour on average.
#[test]
fn checks_come_at_random_times() {
    let (mut gaps, mut asked) = (Vec::new(), HashSet::new());
    let seeds: HashSet<_> = (0..5).map(|n| v4(n, 1)).collect();
    for key in 0..20 {
        let mut node = synced(key, "abcde");
        let mut last = None;
        let mut now = 10 * SECOND;
        while gaps.len() < 20 * (usize::from(key) + 1) {
            now += 10 * SECOND;
            assert!(now < 48 * HOUR);
            node.finder.new_block(at(now).unix, at(now));
            let Some((id, addr, kind)) = node.dial(at(now)) else {
                continue;
            };
            assert_eq!(kind, Outbound::Temporary);
            node.shake(id, at(now));
            node.check(id, Check::Nothing, at(now));
            if seeds.contains(&addr) {
                asked.insert(addr);
                gaps.extend(last.map(|last| now - last));
                last = Some(now);
            } else {
                // The node tried all of them at its start.
                assert!(now < 32 * MINUTE && last.is_none(), "{now:?}");
            }
        }
    }
    assert_eq!(asked, seeds);
    let (first, last) = (gaps.iter().min().unwrap(), gaps.iter().max().unwrap());
    assert!((10 * MINUTE..13 * MINUTE).contains(first), "{first:?}");
    assert!((107 * MINUTE..=110 * MINUTE).contains(last), "{last:?}");
    // The standard error of 400 even draws from 100 minutes is 100 / sqrt(12 * 400) = 1.4 minutes.
    let mean = gaps.iter().sum::<Duration>() / 400;
    assert!((54 * MINUTE..66 * MINUTE).contains(&mean), "{mean:?}");

    // Not during the first sync.
    let mut node = knows(100);
    node.fill(at(T0));
    for n in 0..1_000 {
        let now = at(n * MINUTE);
        node.finder.new_block(now.unix, now);
        assert_eq!(node.dial(now), None);
    }
}

/// Peers that pass on old blocks do not put the check off.
#[test]
fn the_age_of_the_newest_block_counts() {
    // A node whose first random check comes late, and when it asks if nothing else happens.
    let found = (0..20).find_map(|key| {
        let time = synced(key, "abcde").wait(10 * SECOND).0;
        (time >= 30 * MINUTE).then_some((key, time))
    });
    let (key, usual) = found.unwrap();
    assert!(usual < 32 * MINUTE, "{usual:?}");
    let begin = || synced(key, "abcde");
    for age in [20 * MINUTE, 25 * MINUTE, usual, 300 * MINUTE] {
        let mut node = begin();
        let now = at(MINUTE);
        node.finder.new_block(now.unix - age.as_secs(), now);
        let due = MINUTE + usual.saturating_sub(age);
        assert_eq!(node.dial(at(due - Duration::from_nanos(1))), None);
        assert_eq!(node.dial(at(due)).unwrap().2, Outbound::Temporary);
    }
    // One from the future is not younger than one from now.
    let mut node = begin();
    node.finder.new_block(at(MINUTE).unix + 900, at(MINUTE));
    assert_eq!(node.wait(MINUTE).0, MINUTE + usual);
    // During the first sync all blocks are old, and only their arrival counts.
    let mut node = knows(100);
    node.fill(at(T0));
    node.finder.new_block(START - 1_000_000, at(MINUTE));
    let (start, ..) = node.wait(MINUTE);
    assert!((31 * MINUTE..33 * MINUTE).contains(&start), "{start:?}");
}

/// A node with this key whose temporary peer has just shown this many missing blocks, and when. The
/// chain has a work of 1.
fn behind(key: u8, blocks: usize) -> (Node, PeerId, Duration) {
    let mut node = synced(key, "abcde");
    let (now, id, kind) = node.wait(32 * MINUTE);
    assert_eq!(kind, Outbound::Temporary);
    assert_eq!(node.finder.temporary(), None);
    node.shake(id, at(now));
    assert_eq!(node.finder.temporary(), Some(id));
    assert_eq!(node.finder.missing(), None);
    let result = node.check(id, ahead(blocks, 1), at(now));
    assert_eq!(result, Checked::default());
    assert_eq!(node.finder.missing(), Some(chain_work(1)));
    (node, id, now)
}

/// The lasting peers have 2 minutes and 5 seconds for each block to pass on what a temporary peer has
/// shown.
#[test]
fn time_to_pass_blocks_on() {
    for (blocks, time) in [(1, 125), (2, 130), (96, 600), (1_000, 5_120)] {
        let due = |now: Duration| now + time * SECOND;
        let nanosecond = Duration::from_nanos(1);
        // It may show more in the meantime, but the first blocks count.
        let (mut node, id, now) = behind(1, blocks);
        for time in [now, due(now).min(now + 10 * MINUTE) - nanosecond] {
            let result = node.check(id, ahead(blocks + 1, 2), at(time));
            assert_eq!(result, Checked::default());
            assert_eq!(node.finder.missing(), Some(chain_work(1)));
        }
        if time <= 600 {
            assert_eq!(node.check(id, ahead(1, 2), at(due(now))).keep, Some(id));
            assert_eq!(node.finder.missing(), None);
        }

        // If they pass it on, the check is over, even if there is another block by now.
        let (mut node, id, now) = behind(1, blocks);
        let time = at(now + MINUTE);
        let look = |node: &mut Node, arrived| node.look(Some((id, ahead(1, 2))), arrived, time);
        assert_eq!(look(&mut node, Some(chain_work(2))), Checked::default());
        assert_eq!(look(&mut node, Some(chain_work(1))), leaves([id]));
        assert_eq!(node.finder.missing(), None);
        let result = node.look(None, None, at(now + 24 * HOUR));
        assert_eq!(result, Checked::default());
    }
}

/// Seeds with many peers may close the connection early, which does not save those who hide blocks.
/// Then one of them leaves, and a seed gets the free place.
#[test]
fn a_temporary_peer_need_not_stay() {
    let (mut node, id, now) = behind(1, 1);
    node.close(id, at(now + SECOND));
    let result = node.look(None, None, at(now + 125 * SECOND - Duration::from_nanos(1)));
    assert_eq!(result, Checked::default());
    let now = at(now + 125 * SECOND);
    let result = node.look(None, None, now);
    assert_eq!(result.keep, None);
    assert_eq!(result.leave.len(), 1);
    assert_eq!(node.count(Outbound::Full), 7);
    let (_, addr, kind) = node.dial(now).unwrap();
    assert_eq!(kind, Outbound::Full);
    assert!((0..5).any(|n| v4(n, 1) == addr));

    // If a place is free already, nobody leaves.
    let (mut node, id, now) = behind(1, 1);
    node.close(id, at(now));
    let full = node.open.iter().find(|(_, (_, k))| *k == Outbound::Full);
    let full = *full.unwrap().0;
    node.close(full, at(now));
    let result = node.look(None, None, at(now + 125 * SECOND));
    assert_eq!(result, Checked::default());

    // A later temporary peer stays only if it has shown better blocks as well.
    for (check, keeps) in [(ahead(3, 2), true), (Check::Waiting, false)] {
        let (mut node, id, start) = behind(1, 1_000);
        node.close(id, at(start + 9 * MINUTE));
        let (now, id, kind) = node.wait(start + 19 * MINUTE);
        assert_eq!(kind, Outbound::Temporary);
        node.shake(id, at(now));
        node.check(id, check, at(now));
        assert_eq!(node.finder.missing(), Some(chain_work(1)));
        let result = node.check(id, check, at(start + 5_120 * SECOND));
        assert_eq!(result.keep, keeps.then_some(id));
        assert_eq!(result.leave.len(), 1);
    }
}

/// A peer that shows hidden blocks takes the place of a random full one. For a day, the node then
/// goes on as if no block arrived.
#[test]
fn a_peer_that_hides_blocks_loses_its_place() {
    let (mut lost, mut random) = (HashSet::new(), 0);
    for key in 0..60 {
        let (mut node, id, start) = behind(key, 1);
        let mut before = node.open.clone();
        before.remove(&id);
        assert!(!node.finder.wants_getaddr(id));
        let start = start + 125 * SECOND;
        let result = node.check(id, ahead(1, 1), at(start));
        assert_eq!(result.keep, Some(id));
        assert_eq!(result.leave.len(), 1);
        assert_eq!(before[&result.leave[0]].1, Outbound::Full);
        let full = before.iter().filter(|(_, (_, k))| *k == Outbound::Full);
        lost.insert(full.map(|(id, _)| *id).position(|id| id == result.leave[0]));
        assert!(node.finder.wants_getaddr(id));
        assert_eq!(node.finder.temporary(), None);
        assert_eq!(node.count(Outbound::Full), 8);
        // A second look changes nothing.
        let again = node.check(id, ahead(1, 1), at(start));
        assert_eq!(again, Checked::default());

        // The next check comes after 10 minutes, although there are new blocks.
        let block = |node: &mut Node, now: Now| node.finder.new_block(now.unix, now);
        block(&mut node, at(start + 9 * MINUTE));
        let next = start + 10 * MINUTE;
        assert_eq!(node.dial(at(next - SECOND)), None);
        let (check, addr, kind) = node.dial(at(next)).unwrap();
        assert_eq!(kind, Outbound::Temporary);
        // A full place that becomes free goes to a seed.
        node.close(id, at(next));
        let (_, other, kind) = node.dial(at(next)).unwrap();
        assert_eq!(kind, Outbound::Full);
        let is_seed = |addr| (0..5).any(|n| v4(n, 1) == addr);
        assert!(is_seed(addr) && is_seed(other));

        // Until a day later.
        let end = 24 * HOUR + start;
        let now = at(end - 11 * MINUTE);
        node.shake(check, now);
        node.check(check, Check::Nothing, now);
        block(&mut node, now);
        if key % 2 == 0 {
            assert!(node.dial(at(end - SECOND)).is_some());
        } else {
            // One time in a hundred, a random check comes this soon after the last one.
            random += u32::from(node.dial(at(end)).is_some());
        }
    }
    assert_eq!(lost, (0..8).map(Some).collect());
    assert!(random <= 3, "{random} of 30");
}

/// If somebody other than a seed answered, it may be one of those who hide blocks. So the next check
/// comes after 10 minutes, until a seed may be tried again.
#[test]
fn only_seeds_put_the_next_check_off() {
    let mut rounds = BTreeSet::new();
    for key in 0..20 {
        let mut node = synced(key, "ab");
        let mut open = node.open.iter();
        let (id, (known, _)) = open.find(|(_, (_, k))| *k == Outbound::Full).unwrap();
        let (id, known) = (*id, *known);
        node.close(id, at(20 * SECOND));
        let (id, ..) = node.dial(at(20 * SECOND)).unwrap();
        node.shake(id, at(20 * SECOND));
        let (now, id, _) = node.wait(32 * MINUTE);
        node.close(id, at(now));
        let (second, ..) = node.dial(at(now)).unwrap();
        node.close(second, at(now));
        // No seed can be reached now. Of the others, one that worked before comes first.
        let (id, addr, kind) = node.dial(at(now)).unwrap();
        assert_eq!(kind, Outbound::Temporary);
        assert_eq!(addr, known);
        let (mut id, mut now) = (id, now);
        for round in 1.. {
            node.shake(id, at(now));
            node.finder.new_block(at(now).unix, at(now));
            node.check(id, Check::Nothing, at(now));
            now += 10 * MINUTE;
            assert_eq!(node.dial(at(now - SECOND)), None);
            let (next, addr, kind) = node.dial(at(now)).unwrap();
            assert_eq!(kind, Outbound::Temporary);
            if [v4(0, 1), v4(1, 1)].contains(&addr) {
                rounds.insert(round);
                break;
            }
            assert!(round < 4);
            id = next;
        }
    }
    // The seeds wait for 16 to 32 minutes, so it is the second check at the earliest.
    assert_eq!(rounds.first(), Some(&2));
}

/// The first sync is behind anyway, so that proves nothing.
#[test]
fn nobody_hides_blocks_during_the_first_sync() {
    let mut node = knows(100);
    node.fill(at(T0));
    let (now, id, _) = node.wait(32 * MINUTE);
    node.shake(id, at(now));
    assert_eq!(node.check(id, ahead(1, 1), at(now)), Checked::default());
    assert_eq!(node.finder.missing(), None);
}

/// Only a full peer that was there when the missing blocks showed can have hidden them.
#[test]
fn new_peers_are_not_suspected() {
    for key in 0..32 {
        let (mut node, id, now) = behind(key, 1);
        // With an even key, one full peer stays while the node loses all others.
        let full = node.open.iter().filter(|(_, (_, k))| *k == Outbound::Full);
        let old = full.map(|(id, _)| *id).nth(usize::from(key / 2) % 8);
        let old = old.filter(|_| key % 2 == 0);
        for other in node.open.keys().copied().collect::<Vec<_>>() {
            if Some(other) != old && other != id {
                node.close(other, at(now));
            }
        }
        let mut time = now;
        while node.count(Outbound::Full) < 8 {
            time += SECOND;
            assert!(time < now + 2 * MINUTE);
            if let Some((id, ..)) = node.dial(at(time)) {
                node.shake(id, at(time));
            }
        }
        let result = node.check(id, ahead(1, 1), at(now + 125 * SECOND));
        match old {
            Some(old) => {
                assert_eq!(result.keep, Some(id));
                assert_eq!(result.leave, [old]);
            }
            // The check is over.
            None => assert_eq!(result, leaves([id])),
        }
        assert_eq!(node.finder.missing(), None);
    }
}

/// No two lasting peers share an address group, also after a temporary one stays.
#[test]
fn a_peer_that_stays_has_its_group_alone() {
    for kind in [Outbound::Full, Outbound::BlockOnly] {
        for private in [false, true] {
            let config = Config {
                private,
                ..with_seeds("a")
            };
            let mut node = Node::with(Finder::new(config, hash, [3; 32], at(T0)));
            node.finder.first_sync_done();
            // One neighbour of the seed, and nine others.
            for n in 0..10u32 {
                let id = PeerId(node.next);
                node.next += 1;
                let (addr, kind) = match (n, kind) {
                    (0, kind) => (v4(0, 2), kind),
                    (1, _) => (v4(101, 1), Outbound::BlockOnly),
                    (2, Outbound::Full) => (v4(102, 1), Outbound::BlockOnly),
                    _ => (v4(100 + n, 1), Outbound::Full),
                };
                node.open.insert(id, (addr, kind));
                node.shake(id, at(T0));
            }
            let (now, id, _) = node.wait(32 * MINUTE);
            assert_eq!(node.open[&id].0, v4(0, 1));
            node.shake(id, at(now));
            node.check(id, ahead(1, 1), at(now));
            let leave = node.check(id, ahead(1, 1), at(now + 3 * MINUTE)).leave;
            let neighbour = leave.contains(&PeerId(0));
            let expected = match (kind, private) {
                (Outbound::BlockOnly, false) => {
                    // Its place is one of the two others, so a full peer has to go as well.
                    assert!(neighbour);
                    2
                }
                (_, false) => {
                    assert!(neighbour);
                    1
                }
                (Outbound::BlockOnly, true) => {
                    assert!(!neighbour);
                    1
                }
                (_, true) => 1,
            };
            assert_eq!(leave.len(), expected);
            assert_eq!(node.count(Outbound::Full), 8);
        }
    }
}

/// How long a temporary connection lasts, from the attempt on.
#[test]
fn temporary_peers_leave() {
    let nanosecond = Duration::from_nanos(1);
    let start = 32 * MINUTE;
    let end = 42 * MINUTE;
    for first_sync in [true, false] {
        let begin = || {
            let mut node = knows(100);
            node.fill(at(T0));
            if !first_sync {
                node.finder.first_sync_done();
            }
            let (id, ..) = node.dial(at(start)).unwrap();
            // Before its handshake there is nothing to look at.
            let early = node.check(id, Check::Nothing, at(end));
            assert_eq!(early, Checked::default());
            node.shake(id, at(start + 5 * SECOND));
            (node, id)
        };
        let (mut node, id) = begin();
        assert_eq!(node.check(id, Check::Nothing, at(start)), leaves([id]));
        for check in [Check::Waiting, Check::Syncing, ahead(1_000, 1)] {
            let (mut node, id) = begin();
            let result = node.check(id, check, at(end - nanosecond));
            assert_eq!(result, Checked::default());
            let result = node.check(id, check, at(end));
            // The first header sync may take longer (C11).
            let stays = first_sync && check == Check::Syncing;
            assert_eq!(result, leaves((!stays).then_some(id)));
        }
        // One that showed a better chain has answered, even if it hangs up. Then the next check
        // comes 10 minutes later.
        let (mut node, id) = begin();
        node.check(id, ahead(1, 1), at(start + MINUTE));
        node.close(id, at(start + 2 * MINUTE));
        assert_eq!(node.dial(at(start + 12 * MINUTE - SECOND)), None);
        assert!(node.dial(at(start + 12 * MINUTE)).is_some());
    }
    // Others are not looked at.
    let mut node = knows(100);
    for (id, ..) in node.fill(at(T0)) {
        let result = node.check(id, Check::Nothing, at(end));
        assert_eq!(result, Checked::default());
    }
}

/// A temporary peer is only asked for headers. Addresses count from it, and go to it, only once it is
/// a full one. Others would notice one that only this peer can have sent.
#[test]
fn a_temporary_peer_exchanges_no_addresses() {
    let config = Config {
        own: Some((v4(50, 1), 1)),
        ..with_seeds("ab")
    };
    let mut node = Node::with(Finder::new(config, hash, [4; 32], at(T0)));
    node.finder.first_sync_done();
    // Of two full peers, one closes, and is asked again later.
    let full = node.fill(at(T0));
    assert_eq!(full.len(), 2);
    node.close(full[0].0, at(T0));
    let now = at(32 * MINUTE);
    let (id, ..) = node.dial(now).unwrap();
    node.shake(id, now);
    let spy = node.inbound(v6(1, 1), 1);
    let told = |out: Vec<(PeerId, AddrEntry)>| out.iter().any(|(to, _)| *to == id);
    let news = |n: u32| claims([v4(200 + n, 1)]);
    assert!(!told(node.finder.announcements(now)));
    assert!(!told(node.finder.addresses(spy, &news(0), 1, at(T0))));
    for received in [1, 11] {
        assert_eq!(node.finder.addresses(id, &news(2), received, now), []);
    }
    assert_eq!(node.finder.table().get(&v4(202, 1)), None);
    node.check(id, ahead(1, 1), now);
    node.check(id, ahead(1, 1), at(35 * MINUTE));
    assert!(told(node.finder.announcements(now)));
    assert!(told(node.finder.addresses(spy, &news(1), 1, at(T0))));
    assert!(!node.finder.addresses(id, &news(2), 1, now).is_empty());
}

#[test]
fn outbound_peers_never_share_a_group() {
    let mut node = Node::new(Config::default());
    let id = node.inbound(v6(1, 1), 1);
    node.tell(id, (0..60).map(|n| v4(100 + n % 3, n as u16)));
    assert_eq!(node.fill(at(T0)).len(), 3);

    // On a private test network they may.
    let mut node = Node::new(Config {
        private: true,
        ..Config::default()
    });
    let id = node.inbound("127.0.0.1:1".parse().unwrap(), 1);
    node.tell(
        id,
        (1..60).map(|p| SocketAddr::from(([127, 0, 0, 1], 9_000 + p))),
    );
    let all = node.fill(at(T0));
    let different: HashSet<_> = all.iter().map(|(_, a, _)| *a).collect();
    assert_eq!((all.len(), different.len()), (10, 10));
}

/// After 16 to 32 minutes, and nobody can tell when from the time before.
#[test]
fn an_address_is_retried_at_a_random_time() {
    let mut waits = Vec::new();
    for key in 0..6 {
        let finder = Finder::new(with_seeds("abcdefghijk"), hash, [key; 32], at(T0));
        let mut node = Node::with(finder);
        let mut last: HashMap<SocketAddr, Duration> = HashMap::new();
        for now in (0..=64 * 6).map(|n| n * 10 * SECOND) {
            while let Some((id, addr, _)) = node.dial(at(now)) {
                node.close(id, at(now));
                waits.extend(last.insert(addr, now).map(|last| now - last));
            }
        }
        assert_eq!(last.len(), 11);
    }
    // Each of the 66 addresses twice, and some a third time.
    assert!((132..198).contains(&waits.len()), "{}", waits.len());
    let (first, last) = (waits.iter().min().unwrap(), waits.iter().max().unwrap());
    assert!((16 * MINUTE..17 * MINUTE).contains(first), "{first:?}");
    assert!((31 * MINUTE..=32 * MINUTE).contains(last), "{last:?}");
    // 132 even draws from 96 steps of 10 seconds hit 96 * (1 - exp(-132 / 96)) = 72 of them on
    // average. The first waits alone hit 48.
    let different: HashSet<_> = waits.iter().collect();
    assert!(different.len() > 60, "{}", different.len());
}

/// If nobody answers and the node has no other outbound peer, its own line may be down. It must have
/// tried again before it gives up on its own peers.
#[test]
fn a_node_that_starts_before_its_line() {
    assert!(RETRY_ALONE < node::p2p::sync::ALONE_FOR);
    let mut node = Node::new(with_seeds("ab"));
    let fail = |node: &mut Node, id, now| {
        node.finder.unreachable(id);
        node.close(id, at(now));
    };
    // An inbound peer or another attempt under way says nothing about the line.
    node.inbound(v6(1, 1), 1);
    let first = node.dial(at(T0)).unwrap();
    let second = node.dial(at(T0)).unwrap();
    fail(&mut node, first.0, T0);
    fail(&mut node, second.0, T0);
    assert_eq!(node.dial(at(MINUTE - SECOND)), None);
    // Connected to one, the other waits as usual.
    let (id, one, kind) = node.dial(at(MINUTE)).unwrap();
    node.finder
        .connected(id, one, Some(kind), &hello(1), at(MINUTE));
    let (id, other, _) = node.dial(at(MINUTE)).unwrap();
    assert_eq!(HashSet::from([one, other]), [first.1, second.1].into());
    fail(&mut node, id, MINUTE);
    assert_eq!(node.dial(at(17 * MINUTE - SECOND)), None);
}

/// The line comes back while an attempt from before is still waiting for an answer. That one fails
/// although another peer is connected by then, and says as little about its address. The same if the
/// line goes down during an attempt.
#[test]
fn an_attempt_while_the_line_changes() {
    for comes_back in [true, false] {
        let mut node = Node::new(with_seeds("ab"));
        let (first, one, _) = node.dial(at(T0)).unwrap();
        if !comes_back {
            node.shake(first, at(T0));
        }
        let (second, other, _) = node.dial(at(T0)).unwrap();
        let (failed, seed) = if comes_back {
            node.shake(second, at(20 * SECOND));
            (first, one)
        } else {
            node.close(first, at(20 * SECOND));
            (second, other)
        };
        node.finder.unreachable(failed);
        node.close(failed, at(30 * SECOND));
        assert_eq!(node.dial(at(MINUTE - SECOND)), None);
        assert_eq!(node.dial(at(MINUTE)).map(|d| d.1), Some(seed));
    }
}

/// A node that has lost its only peer needs a lasting one, not a temporary one that leaves after its
/// first answer. On a private network it does not wait long, because nobody pushes it out there.
#[test]
fn a_node_that_loses_its_only_peer() {
    let usual = 16 * MINUTE..=32 * MINUTE;
    for (private, expected) in [(false, usual), (true, MINUTE..=MINUTE)] {
        let mut node = Node::new(Config {
            private,
            ..with_seeds("a")
        });
        let (id, ..) = node.dial(at(T0)).unwrap();
        node.finder.first_sync_done();
        node.shake(id, at(T0));
        node.close(id, at(3 * SECOND));
        let (time, _, kind) = node.wait(4 * SECOND);
        assert_eq!(kind, Outbound::Full);
        assert!(expected.contains(&time), "{time:?}");
    }

    // With another peer, there is no hurry.
    let mut node = Node::new(Config {
        private: true,
        ..with_seeds("ab")
    });
    let (id, ..) = node.fill(at(T0))[0];
    node.close(id, at(3 * SECOND));
    assert!(node.wait(4 * SECOND).0 >= 16 * MINUTE);
}

/// A check compares the lasting peers with somebody else, so it waits until there is one.
#[test]
fn no_check_without_a_lasting_peer() {
    let mut node = knows(20);
    node.finder.first_sync_done();
    // No block for long, and a random check would be due too.
    let now = at(3 * HOUR);
    let all: Vec<_> = (0..10).map(|_| node.dial(now).unwrap()).collect();
    assert!(all.iter().all(|(_, _, k)| *k != Outbound::Temporary));
    assert_eq!(node.dial(now), None);
    node.shake(all[0].0, now);
    assert_eq!(node.dial(now).unwrap().2, Outbound::Temporary);
}

/// A network that refuses at once gets 11 attempts in 10 seconds, not a busy loop.
#[test]
fn attempts_have_a_rate() {
    let mut node = knows(500);
    let mut attempts = |now| {
        (0..100)
            .filter(|_| match node.dial(now) {
                Some((id, ..)) => {
                    node.close(id, now);
                    true
                }
                None => false,
            })
            .count()
    };
    assert_eq!(attempts(at(T0)), 11);
    assert_eq!(attempts(at(9 * SECOND)), 0);
    assert_eq!(attempts(at(10 * SECOND)), 11);
}

/// A refused start takes no place and does not count as an attempt.
#[test]
fn connect_may_refuse() {
    let mut node = Node::new(with_seeds("a"));
    assert!(!node.finder.dial(at(T0), |_, _| None));
    assert!(node.dial(at(T0)).is_some());
}

#[test]
fn first_sync_holds_places_for_three_operators() {
    let mut node = Node::new(with_seeds("aabbcd"));
    let id = node.inbound(v6(1, 1), 1);
    node.tell(id, (0..100).map(|n| v4(100 + n, 1)));
    let operators = |peers: &[(PeerId, SocketAddr, Outbound)]| {
        let of = |a: &SocketAddr| seeds("aabbcd").into_iter().find(|s| s.addr == *a);
        let named: Vec<_> = peers
            .iter()
            .filter_map(|(_, a, _)| Some(of(a)?.operator))
            .collect();
        named.iter().cloned().collect::<HashSet<_>>().len()
    };
    for round in 0..20 {
        let finder = Finder::new(with_seeds("aabbcd"), hash, [round; 32], at(T0));
        let mut node = Node::with(finder);
        let first: Vec<_> = (0..3).map(|_| node.dial(at(T0)).unwrap()).collect();
        assert_eq!(operators(&first), 3);
    }
    node.fill(at(T0));
    assert_eq!(node.count(Outbound::Full), 8);

    // No seed answers: three places stay free for them until the first sync ends.
    let mut node = Node::new(with_seeds("abc"));
    let id = node.inbound(v6(1, 1), 1);
    node.tell(id, (0..100).map(|n| v4(100 + n, 1)));
    for _ in 0..3 {
        let (id, addr, _) = node.dial(at(T0)).unwrap();
        assert!(seeds("abc").iter().any(|s| s.addr == addr));
        node.close(id, at(T0));
    }
    let later = at(11 * SECOND);
    node.fill(later);
    assert_eq!(node.count(Outbound::Full), 5);
    node.finder.first_sync_done();
    node.fill(at(22 * SECOND));
    assert_eq!(node.count(Outbound::Full), 8);
}

/// One seed must not end the first sync, or it could choose the other peers.
#[test]
fn three_operators_end_the_first_sync() {
    let mut node = Node::new(with_seeds("aabbcd"));
    let id = node.inbound(v6(1, 1), 1);
    node.tell(id, (0..100).map(|n| v4(100 + n, 1)));
    let now = at(SECOND);
    // Nobody has said anything, however long that takes.
    assert!(!node.finder.has_heard_enough(at(100 * SEEDS_WAIT)));
    // An inbound peer does not count.
    node.finder.heard(id, now);
    assert!(!node.finder.has_heard_enough(at(100 * SEEDS_WAIT)));
    node.fill(now);
    let named = seeds("aabbcd");
    let operator = |a: &SocketAddr| named.iter().find(|s| s.addr == *a)?.operator.clone();
    let full = node.open.iter().filter(|(_, (_, k))| *k == Outbound::Full);
    let full: Vec<_> = full.map(|(id, (a, _))| (*id, operator(a))).collect();
    let mut heard = HashSet::new();
    // Those that are no seeds first, and then the seeds twice each.
    let (seeds, others): (Vec<_>, Vec<_>) = full.into_iter().partition(|(_, o)| o.is_some());
    assert!(!others.is_empty());
    for (id, operator) in others.into_iter().chain(seeds) {
        node.finder.heard(id, now);
        node.finder.heard(id, now);
        heard.extend(operator);
        assert_eq!(node.finder.has_heard_enough(now), heard.len() >= 3);
    }
    assert!(heard.len() >= 3);

    // If the others cannot be reached, 33 minutes after the first answer are enough. By then the
    // node has tried them twice.
    assert!(SEEDS_WAIT > RETRY_AFTER + RETRY_WITHIN);
    let mut node = Node::new(with_seeds("abc"));
    let (id, _, _) = node.dial(at(T0)).unwrap();
    node.finder.heard(id, now);
    node.finder.heard(id, at(60 * SECOND));
    let end = SECOND + 33 * MINUTE;
    assert!(!node
        .finder
        .has_heard_enough(at(end - Duration::from_nanos(1))));
    assert!(node.finder.has_heard_enough(at(end)));

    // A list of two operators needs both, and an empty one nobody.
    let mut node = Node::new(with_seeds("ab"));
    let first = node.dial(at(T0)).unwrap().0;
    let second = node.dial(at(T0)).unwrap().0;
    node.finder.heard(first, now);
    assert!(!node.finder.has_heard_enough(now));
    node.finder.heard(second, now);
    assert!(node.finder.has_heard_enough(now));
    assert!(Node::new(with_seeds("")).finder.has_heard_enough(now));
}

/// A seed that is only a block-only peer does not count.
#[test]
fn block_only_seeds_do_not_count_for_the_first_sync() {
    let mut seen = 0;
    for round in 0..40 {
        let finder = Finder::new(with_seeds("abcdefghijkl"), hash, [round; 32], at(T0));
        let mut node = Node::with(finder);
        let id = node.inbound(v6(1, 1), 1);
        node.tell(id, (0..300).map(|n| v4(100 + n, 1)));
        node.fill(at(T0));
        let is_seed = |a: &SocketAddr| (0..12).any(|n| v4(n, 1) == *a);
        let of = |kind| {
            let peers = node.open.iter();
            peers
                .filter(|(_, (a, k))| *k == kind && is_seed(a))
                .map(|(id, _)| *id)
                .collect::<Vec<_>>()
        };
        let (full, block_only) = (of(Outbound::Full), of(Outbound::BlockOnly));
        if block_only.is_empty() {
            continue;
        }
        seen += 1;
        full[2..].iter().for_each(|id| node.close(*id, at(MINUTE)));
        let (_, addr, kind) = node.dial(at(MINUTE)).unwrap();
        assert!(is_seed(&addr) && kind == Outbound::Full);
    }
    assert!(seen > 10, "{seen}");
}

/// The first sync comes before a block-only peer of the last run that sits next to a seed.
#[test]
fn saved_peers_next_to_seeds_wait_too() {
    let restore = |saved: &[SocketAddr]| {
        let saved = Table::new([6; 32], hash).save(saved);
        let finder = Finder::restore(with_seeds("abc"), hash, [8; 32], at(T0), &saved);
        Node::with(finder.ok().unwrap())
    };
    let mut node = restore(&[v4(0, 2), v4(1, 2)]);
    let dialled: Vec<_> = (0..3).filter_map(|_| node.dial(at(T0))).collect();
    let seeds = dialled
        .iter()
        .filter(|(_, a, _)| (0..3).any(|n| v4(n, 1) == *a));
    assert_eq!(seeds.count(), 3);

    // Nor do two of them share a group.
    let mut node = restore(&[v4(100, 1), v4(100, 2)]);
    node.fill(at(T0));
    assert_eq!(node.count(Outbound::BlockOnly), 1);
}

/// A list with fewer operators must not block places for ever, and neither must a list on which
/// this node stands itself.
#[test]
fn short_seed_lists() {
    for (list, own) in [("", None), ("aaa", None), ("abc", Some(0))] {
        let mut node = Node::new(Config {
            seeds: seeds(list),
            own: own.map(|n| (v4(n, 1), 3)),
            ..Config::default()
        });
        let id = node.inbound(v6(1, 1), 1);
        node.tell(id, (0..100).map(|n| v4(100 + n, 1)));
        node.fill(at(T0));
        assert_eq!(node.count(Outbound::Full), 8, "{list}");
    }
    // On a private network, the other nodes may be next to the seeds.
    let mut node = Node::new(Config {
        private: true,
        ..with_seeds("aaa")
    });
    let id = node.inbound(v6(1, 1), 1);
    node.tell(id, (0..100).map(|n| v4(0, 2 + n)));
    assert_eq!(node.fill(at(T0)).len(), 10);

    // Seeds without a named operator count one by one.
    let mut unnamed = seeds("xxxx");
    unnamed.iter_mut().for_each(|s| s.operator = None);
    let mut node = Node::new(Config {
        seeds: unnamed,
        ..Config::default()
    });
    let id = node.inbound(v6(1, 1), 1);
    node.tell(id, (0..100).map(|n| v4(100 + n, 1)));
    for _ in 0..3 {
        let addr = node.dial(at(T0)).unwrap().1;
        assert!((0..4).any(|n| v4(n, 1) == addr));
    }
}

/// Someone who rents addresses next to the seeds must not keep the node away from them.
#[test]
fn neighbours_of_seeds_wait_until_the_first_sync_ends() {
    let mut node = Node::new(with_seeds("abc"));
    let id = node.inbound(v6(1, 1), 1);
    node.tell(id, (0..300).map(|n| v4(n % 3, 2 + n as u16)));
    for _ in 0..3 {
        let (id, ..) = node.dial(at(T0)).unwrap();
        node.close(id, at(T0));
    }
    assert_eq!(node.dial(at(MINUTE)), None);
    node.finder.first_sync_done();
    assert_eq!(node.fill(at(MINUTE)).len(), 3);

    // After that, the 30-minute check still reaches a seed in a group that is taken.
    let (_, addr, kind) = node.dial(at(32 * MINUTE)).unwrap();
    assert_eq!(kind, Outbound::Temporary);
    assert!((0..3).any(|n| v4(n, 1) == addr));
}

#[test]
fn without_blocks_the_seeds_come_first() {
    for round in 0..20u8 {
        let mut node = Node::with(Finder::new(with_seeds("ab"), hash, [round; 32], at(T0)));
        node.finder.first_sync_done();
        let id = node.inbound(v6(1, 1), 1);
        node.tell(id, (0..500).map(|n| v4(100 + n, 1)));
        // One lasting peer that is not a seed. Without any, the node makes no check.
        let seeds = [v4(0, 1), v4(1, 1)];
        while let Some((id, addr, _)) = node.dial(at(T0)) {
            if !seeds.contains(&addr) {
                node.shake(id, at(T0));
                break;
            }
            node.close(id, at(T0));
        }
        let now = at(32 * MINUTE);
        let first: HashSet<_> = (0..2)
            .map(|_| {
                let (id, addr, _) = node.dial(now).unwrap();
                node.close(id, now);
                addr
            })
            .collect();
        assert_eq!(first, HashSet::from(seeds));
        // They also come first for a free place that is not the temporary one.
        let later = at(64 * MINUTE);
        let temporary = node.dial(later).unwrap();
        assert_eq!(temporary.2, Outbound::Temporary);
        let (id, addr, kind) = node.dial(later).unwrap();
        assert_eq!(kind, Outbound::Full);
        assert_eq!(HashSet::from([temporary.1, addr]), first);
        node.close(id, later);
        node.close(temporary.0, later);
        // Then a new address.
        let now = later;
        assert_eq!(node.dial(now).unwrap().2, Outbound::Temporary);
    }
}

/// The list, the table and each chosen peer that sent addresses have the same chance.
#[test]
fn sources_have_equal_chances() {
    let mut from = [0; 4];
    for round in 0..300u32 {
        let mut random = [0; 32];
        random[..4].copy_from_slice(&round.to_le_bytes());
        let mut node = Node::with(Finder::new(with_seeds("abcde"), hash, random, at(T0)));
        node.finder.first_sync_done();
        // Two chosen peers send very different numbers of addresses, and an inbound one floods.
        let peers: Vec<_> = (0..2).map(|_| node.dial(at(T0)).unwrap()).collect();
        for (n, (id, addr, kind)) in peers.iter().enumerate() {
            node.finder
                .connected(*id, *addr, Some(*kind), &hello(1), at(T0));
            let count = [1, 900][n];
            node.tell(*id, (0..count).map(|i| v4(1_000 * (n as u32 + 1) + i, 1)));
        }
        let id = node.inbound(v6(1, 1), 1);
        node.tell(id, (0..1_000).map(|i| v4(5_000 + i, 1)));
        let addr = node.dial(at(T0)).unwrap().1;
        let IpAddr::V4(ip) = addr.ip() else { panic!() };
        let [a, b, ..] = ip.octets();
        let group = u32::from(a - 11) * 256 + u32::from(b);
        from[match group {
            0..=4 => 0,
            1_000..=1_999 => 1,
            2_000..=2_999 => 2,
            _ => 3,
        }] += 1;
    }
    // Four sources with 75 each on average. The table holds the addresses of all three senders,
    // so about half of its picks land in the last class and most others in the one before it.
    assert!((50..=100).contains(&from[0]), "{from:?}");
    assert!((50..=100).contains(&from[1]), "{from:?}");
    assert!((85..=140).contains(&from[2]), "{from:?}");
    assert!((20..=60).contains(&from[3]), "{from:?}");
}

/// Strangers reach an honest outbound peer, and it passes their addresses on to this node.
#[test]
fn relayed_addresses_do_not_replace_an_answer() {
    let mut relayed = 0;
    for round in 0..200u8 {
        let finder = Finder::new(with_seeds("a"), hash, [round; 32], at(T0));
        let mut node = Node::with(finder);
        node.finder.first_sync_done();
        let (id, addr, kind) = node.dial(at(T0)).unwrap();
        node.finder
            .connected(id, addr, Some(kind), &hello(1), at(T0));
        node.tell(id, (0..1_000).map(|n| v4(1_000 + n, 1)));
        for n in 0..1_000 {
            let news = claims([v4(5_000 + n, 1)]);
            node.finder.addresses(id, &news, 10, at(T0));
        }
        let IpAddr::V4(next) = node.dial(at(T0)).unwrap().1.ip() else {
            panic!()
        };
        relayed += u32::from(next.octets()[0] >= 30);
    }
    // The table holds half and half, so half of the picks from it: a quarter of all.
    assert!((25..80).contains(&relayed), "{relayed} of 200");
}

/// The two parts of the table have the same chance, whatever their sizes.
#[test]
fn table_parts_have_equal_chances() {
    let mut worked = 0;
    for round in 0..200u32 {
        let mut random = [1; 32];
        random[..4].copy_from_slice(&round.to_le_bytes());
        let mut node = Node::with(Finder::new(Config::default(), hash, random, at(T0)));
        let id = node.inbound(v6(1, 1), 1);
        node.tell(id, [v4(1, 1)]);
        let now = at(T0);
        let (first, ..) = node.fill(now)[0];
        node.close(first, now);
        node.tell(id, (0..500).map(|n| v4(100 + n, 1)));
        let later = at(32 * MINUTE);
        node.finder.new_block(later.unix, later);
        let addr = node.dial(later).unwrap().1;
        worked += u32::from(addr == v4(1, 1));
    }
    assert!((75..=125).contains(&worked), "{worked}");
}

/// G30 at its limit and one past it.
#[test]
fn a_chosen_peer_is_a_source_of_1000_addresses() {
    for count in [1_000u16, 1_001] {
        let mut node = Node::new(Config {
            seeds: seeds("a"),
            private: true,
            own: None,
        });
        // Another peer in the same group fills the part of the table that the seed could reach,
        // so its addresses are known only from itself.
        let other = node.inbound(v4(0, 2), 1);
        node.tell(other, (0..3_000).map(|n| v4(100, 10_000 + n)));
        let (id, addr, kind) = node.dial(at(T0)).unwrap();
        node.finder
            .connected(id, addr, Some(kind), &hello(1), at(T0));
        let mut all: Vec<_> = (0..count).map(|n| v4(100, n)).collect();
        all.insert(1, all[0]); // A repetition uses up nothing.
        node.tell(id, all);

        let mut dialled = HashSet::new();
        for step in 1..400 {
            let now = at(step * 10 * SECOND);
            node.finder.new_block(now.unix, now);
            while let Some((id, addr, _)) = node.dial(now) {
                dialled.insert(addr);
                node.close(id, now);
            }
        }
        let missing: Vec<_> = (0..count)
            .filter(|n| !dialled.contains(&v4(100, *n)))
            .collect();
        // Only the oldest one is forgotten.
        assert_eq!(missing, if count > 1_000 { vec![0] } else { vec![] });
    }
}

#[test]
fn block_only_peers_come_back_first() {
    let mut node = knows(100);
    let all = node.fill(at(T0));
    let mut chosen: Vec<_> = all
        .iter()
        .filter(|(_, _, k)| *k == Outbound::BlockOnly)
        .map(|(id, a, _)| (*id, *a))
        .collect();
    chosen.sort();

    let id = node.inbound(v6(2, 1), 1);
    let now = at(21 * HOUR);
    assert!(!node.finder.wants_getaddr(chosen[0].0));
    assert!(node.finder.wants_getaddr(all[0].0));
    assert!(!node.finder.wants_getaddr(id));
    // They are not a source of addresses.
    let news = claims([v4(900, 1)]);
    assert_eq!(node.finder.addresses(chosen[0].0, &news, 1, now), []);
    assert!(node.finder.table().get(&v4(900, 1)).is_none());

    let saved = node.finder.save();
    let restore = || {
        let finder = Finder::restore(with_seeds("abc"), hash, [8; 32], at(T0), &saved);
        Node::with(finder.ok().unwrap())
    };
    let mut node = restore();
    let first: Vec<_> = (0..2).map(|_| node.dial(at(T0)).unwrap()).collect();
    assert!(first.iter().all(|(_, _, k)| *k == Outbound::BlockOnly));
    let mut addrs: Vec<_> = first.iter().map(|(_, a, _)| *a).collect();
    addrs.sort();
    let mut wanted: Vec<_> = chosen.iter().map(|(_, a)| *a).collect();
    wanted.sort();
    assert_eq!(addrs, wanted);

    // If the network is not up yet, they are tried again, and saved again.
    node.close(first[0].0, at(T0));
    node.close(first[1].0, at(T0));
    let (_, again) = Table::load(&node.finder.save(), hash, START).ok().unwrap();
    assert_eq!(
        again.iter().collect::<HashSet<_>>(),
        wanted.iter().collect()
    );
    let (_, addr, kind) = node.dial(at(32 * MINUTE)).unwrap();
    assert_eq!(kind, Outbound::BlockOnly);
    assert!(wanted.contains(&addr));

    // By then other addresses may have taken both places. A third is not opened.
    let mut node = restore();
    for _ in 0..2 {
        let (id, ..) = node.dial(at(T0)).unwrap();
        node.close(id, at(T0));
    }
    node.finder.first_sync_done();
    node.fill(at(10 * SECOND));
    assert_eq!(node.count(Outbound::BlockOnly), 2);
    node.fill(at(32 * MINUTE));
    assert_eq!(node.count(Outbound::BlockOnly), 2);

    // If nobody answered, they are tried again after a minute, and their places stay free so long.
    let mut node = restore();
    let fail = |node: &mut Node, now| {
        let (id, addr, _) = node.dial(now).unwrap();
        node.finder.unreachable(id);
        node.close(id, now);
        addr
    };
    fail(&mut node, at(T0));
    fail(&mut node, at(T0));
    node.finder.first_sync_done();
    assert_eq!(node.fill(at(10 * SECOND)).len(), 8);
    node.fill(at(MINUTE - SECOND));
    assert_eq!(node.count(Outbound::BlockOnly), 0);
    // One comes back. The other fails again, and another address gets its place.
    let given_up = fail(&mut node, at(MINUTE));
    let back: Vec<_> = node.fill(at(MINUTE)).iter().map(|c| (c.1, c.2)).collect();
    assert_eq!((back.len(), back[0].1), (2, Outbound::BlockOnly));
    assert!(wanted.contains(&back[0].0) && back[0].0 != given_up);
    assert!(!wanted.contains(&back[1].0) && back[1].1 == Outbound::BlockOnly);

    // The same during a first sync.
    let mut node = restore();
    fail(&mut node, at(T0));
    fail(&mut node, at(T0));
    node.fill(at(MINUTE - SECOND));
    assert_eq!(node.count(Outbound::BlockOnly), 0);
    node.fill(at(MINUTE));
    let back = node.open.values().filter(|c| c.1 == Outbound::BlockOnly);
    assert_eq!(back.filter(|c| wanted.contains(&c.0)).count(), 2);

    // One that may not be tried now keeps no place free, here because it sits next to a seed.
    let saved = node.finder.table().save(&[v4(0, 2), v4(1, 2)]);
    let finder = Finder::restore(with_seeds("abc"), hash, [8; 32], at(T0), &saved);
    let mut node = Node::with(finder.ok().unwrap());
    node.fill(at(T0));
    assert_eq!(node.count(Outbound::BlockOnly), 2);

    // If one hangs up, it has to wait for longer, and only the place of the other stays free.
    let mut node = restore();
    let (id, ..) = node.dial(at(T0)).unwrap();
    node.close(id, at(T0));
    fail(&mut node, at(T0));
    node.finder.first_sync_done();
    node.fill(at(10 * SECOND));
    assert_eq!(node.count(Outbound::BlockOnly), 1);

    // If another peer works, a saved one that fails is given up. But if nobody answered an attempt
    // from before that, the line may not have worked yet, and there is a second one.
    for nobody_answered in [false, true] {
        let mut node = restore();
        let (old, addr, _) = node.dial(at(T0)).unwrap();
        node.dial(at(T0)).unwrap();
        let (seed, ..) = node.dial(at(T0)).unwrap();
        node.shake(seed, at(20 * SECOND));
        let is_saved = |node: &Node| {
            let (_, saved) = Table::load(&node.finder.save(), hash, START).ok().unwrap();
            saved.contains(&addr)
        };
        if nobody_answered {
            node.finder.unreachable(old);
        }
        node.close(old, at(30 * SECOND));
        assert_eq!(is_saved(&node), nobody_answered);
        if nobody_answered {
            let (again, same, kind) = node.dial(at(MINUTE)).unwrap();
            assert_eq!((same, kind), (addr, Outbound::BlockOnly));
            node.finder.unreachable(again);
            node.close(again, at(MINUTE));
            assert!(!is_saved(&node));
        }
    }
}

/// What a stranger sees is the same with and without connections, for every kind of peer.
#[test]
fn connections_do_not_show() {
    // The stranger marks each address with a service that nobody has.
    let marked = |addr, last_seen| AddrEntry {
        services: 1 << 63,
        ..claim(addr, last_seen)
    };
    let all: Vec<_> = (0..100).map(|n| v4(100 + n, 1)).collect();
    let view = |connect: bool| {
        let mut node = Node::new(Config::default());
        let spy = node.inbound(v6(1, 1), 1);
        node.inbound(v6(2, 1), 1);
        let first: Vec<_> = all.iter().map(|a| marked(*a, START)).collect();
        node.finder.addresses(spy, &first, 100, at(T0));
        if connect {
            assert_eq!(node.fill(at(T0)).len(), 10);
        }
        let mut answer = node.finder.getaddr_answer(at(HOUR));
        answer.sort_by_key(|e| e.ip);
        // Each address again after 21 h, also one that only a connection could have brought in.
        let now = at(21 * HOUR);
        let passed: Vec<_> = all
            .iter()
            .map(|a| {
                let again = [marked(*a, now.unix)];
                let to = node.finder.addresses(spy, &again, 1, now);
                (to.len().min(1), to.first().map(|(_, e)| *e))
            })
            .collect();
        let table: BTreeMap<_, _> = node
            .finder
            .table()
            .entries()
            .map(|e| (e.addr, (e.last_seen, e.services)))
            .collect();
        (answer, passed, table)
    };
    let (answer, passed, table) = view(true);
    assert_eq!((answer.len(), passed.len()), (100, 100));
    assert!(passed.iter().all(|(count, _)| *count == 1));
    assert_eq!((answer, passed, table), view(false));

    // A seed that nobody has named to the node yet is news, whatever time the claim gives.
    let mut node = Node::new(with_seeds("a"));
    let spy = node.inbound(v6(1, 1), 1);
    node.fill(at(T0));
    assert_eq!(node.finder.getaddr_answer(at(T0)), []);
    let to = node
        .finder
        .addresses(spy, &[claim(v4(0, 1), START - 1)], 1, at(T0));
    assert_eq!(to.len(), 1);
}

/// Nobody may find out when the node has asked somebody, not even later.
#[test]
fn last_seen_of_a_temporary_peer() {
    let mut node = Node::new(with_seeds("ab"));
    let (lasting, ..) = node.dial(at(T0)).unwrap();
    node.shake(lasting, at(T0));
    let (id, addr, kind) = node.dial(at(32 * MINUTE)).unwrap();
    assert_eq!(kind, Outbound::Temporary);
    let now = at(33 * MINUTE);
    node.finder.connected(id, addr, Some(kind), &hello(1), now);
    node.close(id, now);
    let e = *node.finder.table().get(&addr).unwrap();
    assert_eq!((e.last_seen, e.services), (0, 0));
}

/// `last_seen` of a full peer is set when the connection ends, of a block-only peer never.
#[test]
fn last_seen_of_our_own_peers() {
    let mut node = knows(100);
    let all = node.fill(at(T0));
    let now = at(5 * HOUR);
    for (id, addr, kind) in all {
        assert_eq!(node.finder.table().get(&addr).unwrap().last_seen, START);
        node.close(id, now);
        let expected = match kind {
            Outbound::BlockOnly => START,
            _ => now.unix,
        };
        let e = *node.finder.table().get(&addr).unwrap();
        // The claim named service 1, the handshake services 3.
        let services = if kind == Outbound::BlockOnly { 1 } else { 3 };
        assert_eq!((e.last_seen, e.services), (expected, services));
    }
}

/// While the node's own line is down, no address is held to have failed.
#[test]
fn failures_count_only_with_another_peer() {
    let mut node = knows(1);
    for n in 0..5 {
        let now = at(n * 32 * MINUTE);
        let (id, ..) = node.dial(now).unwrap();
        node.close(id, now);
    }
    let addr = v4(100, 1);
    assert_eq!(node.finder.table().get(&addr).unwrap().failures, 0);

    let mut node = knows(2);
    let now = at(T0);
    let (id, addr, kind) = node.dial(now).unwrap();
    node.finder.connected(id, addr, Some(kind), &hello(1), now);
    for n in 0..3 {
        let now = at(n * 32 * MINUTE);
        let (id, ..) = node.dial(now).unwrap();
        node.close(id, now);
    }
    assert_eq!(node.finder.table().len(), 1);

    // Nobody answered, and the attempt began before the line worked. The next one counts.
    let mut node = knows(2);
    let (old, addr, _) = node.dial(at(T0)).unwrap();
    let (id, ..) = node.dial(at(T0)).unwrap();
    node.shake(id, at(20 * SECOND));
    node.finder.unreachable(old);
    node.close(old, at(30 * SECOND));
    assert_eq!(node.finder.table().get(&addr).unwrap().failures, 0);
    let (again, same, _) = node.dial(at(MINUTE)).unwrap();
    assert_eq!(same, addr);
    node.finder.unreachable(again);
    node.close(again, at(MINUTE));
    assert_eq!(node.finder.table().get(&addr).unwrap().failures, 1);
}

#[test]
fn the_node_does_not_dial_itself() {
    let own = v4(100, 1);
    let mut node = Node::new(Config {
        own: Some((own, 3)),
        ..Config::default()
    });
    let id = node.inbound(v6(1, 1), 1);
    node.tell(id, [own]);
    assert_eq!(node.dial(at(T0)), None);

    // An address it did not know to be its own.
    let mut node = knows(1);
    let (id, ..) = node.dial(at(T0)).unwrap();
    node.finder.connected_to_self(own);
    node.close(id, at(T0));
    let peer = node.inbound(v6(2, 1), 1);
    node.tell(peer, [own]);
    assert!(node.finder.table().is_empty());
    assert_eq!(node.dial(at(HOUR)), None);

    // Whoever controls the line can fake this for a seed, so a seed is tried again.
    let mut node = Node::new(with_seeds("a"));
    let (id, addr, _) = node.dial(at(T0)).unwrap();
    node.finder.connected_to_self(addr);
    node.close(id, at(T0));
    assert!(node.dial(at(32 * MINUTE)).is_some());
}

// ---------------------------------------------------------------- passing addresses on

#[test]
fn what_is_passed_on() {
    let mut node = Node::new(Config::default());
    let ids: Vec<_> = (0..6).map(|n| node.inbound(v6(n, 1), 1)).collect();
    let quiet = node.inbound(v6(50, 1), 0);
    let mut give = |addr: SocketAddr, last_seen, received, now| {
        let to = node
            .finder
            .addresses(ids[0], &[claim(addr, last_seen)], received, now);
        let peers: HashSet<_> = to.iter().map(|(id, _)| *id).collect();
        assert!(!peers.contains(&ids[0]) && !peers.contains(&quiet));
        assert_eq!(peers.len(), to.len());
        (to.len(), to.first().map(|(_, e)| *e))
    };
    let now = at(HOUR);
    // To two peers, with a time that is not in the future.
    let expected = claim(v4(1, 1), now.unix);
    assert_eq!(give(v4(1, 1), u64::MAX, 10, now), (2, Some(expected)));
    // Only from a message of at most 10 entries, however many the budget let through.
    assert_eq!(give(v4(2, 1), START, 11, now), (0, None));
    // Not one that is known already.
    assert_eq!(give(v4(2, 1), START, 1, now), (0, None));
    assert_eq!(give(v4(1, 1), START, 1, now), (0, None));

    // Known with an older time: 20 h make the difference.
    let hours = 20 * 3_600;
    let late = at(30 * HOUR);
    assert_eq!(give(v4(2, 1), START + hours - 1, 1, late), (0, None));
    // The claim before was taken in, so the 20 h now count from it.
    assert_eq!(give(v4(2, 1), START + 2 * hours - 2, 1, at(50 * HOUR)).0, 0);
    let mut node = Node::new(Config::default());
    let ids: Vec<_> = (0..3).map(|n| node.inbound(v6(n, 1), 1)).collect();
    let mut give = |last_seen, now| {
        let entry = [claim(v4(1, 1), last_seen)];
        node.finder.addresses(ids[0], &entry, 1, now).len()
    };
    assert_eq!(give(START, at(T0)), 2);
    // Late enough by `last_seen`, but passed on less than 20 h ago by this node's own clock.
    let almost = Now {
        unix: START + hours,
        mono: 20 * HOUR - Duration::from_nanos(1),
    };
    assert_eq!(give(START + hours, almost), 0);
    assert_eq!(give(START + 2 * hours, at(40 * HOUR)), 2);
    // `last_seen` in the future of the clock cannot get around it.
    assert_eq!(give(u64::MAX, at(59 * HOUR)), 0);
    assert_eq!(give(u64::MAX, at(80 * HOUR)), 2);
}

/// Never back to the sender, to a peer that wants no addresses, or before the handshake is done.
#[test]
fn nobody_to_pass_an_address_on_to() {
    let mut node = knows(100);
    let sender = PeerId(0);
    node.inbound(v6(2, 1), 0);
    let unfinished = node.dial(at(T0)).unwrap();
    let news = claims([v4(900, 1)]);
    assert_eq!(node.finder.addresses(sender, &news, 1, at(T0)), []);

    // An address that went to nobody does not count as passed on.
    let (id, addr, kind) = unfinished;
    let now = at(20 * HOUR);
    node.finder.connected(id, addr, Some(kind), &hello(1), now);
    let later = [claim(v4(900, 1), now.unix)];
    let to = node.finder.addresses(sender, &later, 1, now);
    assert_eq!(to, [(id, later[0])]);
    // After exactly 20 h it may be passed on again.
    let later = [claim(v4(900, 1), START + 40 * 3_600)];
    let to = node.finder.addresses(sender, &later, 1, at(40 * HOUR));
    assert_eq!(to, [(id, later[0])]);
}

/// Of the addresses that turned out to be its own, a node keeps 16, among them the one it was
/// told at the start.
#[test]
fn own_addresses_have_a_limit() {
    let mut node = Node::new(Config {
        own: Some((v4(0, 1), 3)),
        ..Config::default()
    });
    let from = node.inbound(v6(1, 1), 1);
    for n in 1..=16 {
        node.finder.connected_to_self(v4(n, 1));
    }
    node.tell(from, (0..=16).map(|n| v4(n, 1)));
    let known: Vec<_> = node.finder.table().entries().map(|e| e.addr).collect();
    assert_eq!(known, [v4(15, 1)]);
    assert!(!node.finder.table().is_empty());
}

#[test]
fn unusable_addresses_are_dropped() {
    let mut node = Node::new(Config::default());
    let from = node.inbound(v6(1, 1), 1);
    node.inbound(v6(2, 1), 1);
    let bad = [
        "127.0.0.1:80",
        "10.1.2.3:80",
        "[::1]:80",
        "[fe80::1]:80",
        "[::ffff:10.0.0.1]:80",
        "8.8.8.8:0",
    ];
    for addr in bad {
        let entry = [claim(addr.parse().unwrap(), START)];
        assert_eq!(node.finder.addresses(from, &entry, 1, at(T0)), []);
    }
    assert!(node.finder.table().is_empty());
    // An IPv4 address written as IPv6 is the same address.
    let entry = [claim("[::ffff:8.8.8.8]:80".parse().unwrap(), START)];
    let to = node.finder.addresses(from, &entry, 1, at(T0));
    let plain: SocketAddr = "8.8.8.8:80".parse().unwrap();
    assert_eq!(to[0].1, claim(plain, START));
    assert!(node.finder.table().get(&plain).is_some());
    // Nobody who is not connected can send any.
    assert_eq!(node.finder.addresses(PeerId(99), &entry, 1, at(T0)), []);
}

/// What `getaddr` would leave out is not passed on either.
#[test]
fn old_claims_are_not_passed_on() {
    let mut node = Node::new(Config::default());
    let from = node.inbound(v6(1, 1), 1);
    let to = node.inbound(v6(2, 1), 1);
    let limit = START - 30 * 24 * 3_600;
    for (addr, last_seen, passed) in [(v4(5, 1), limit, 1), (v4(5, 2), limit - 1, 0)] {
        let entry = [claim(addr, last_seen)];
        let out = node.finder.addresses(from, &entry, 1, at(T0));
        assert_eq!(out.len(), passed);
        assert!(out.iter().all(|(id, _)| *id == to));
    }
}

/// G27 at both limits and one past them. An address that the table never kept is still passed
/// on only once in 20 h, and again when it has been forgotten.
#[test]
fn passed_on_addresses_are_remembered_up_to_a_limit() {
    let passed = |node: &mut Node, from, addr: SocketAddr| {
        // The claim is late enough each time, so only G27 can stop it.
        let now = Now {
            unix: START + 21 * 3_600 * (1 + node.next),
            mono: SECOND,
        };
        node.next += 1;
        let entry = [claim(addr, now.unix)];
        !node.finder.addresses(from, &entry, 1, now).is_empty()
    };
    let node = || {
        let mut node = Node::new(Config::default());
        let from = node.inbound(v6(1, 1), 1);
        node.inbound(v6(2, 1), 1);
        (node, from)
    };

    let (mut node_a, from) = node();
    for host in 0..1_000 {
        assert!(passed(&mut node_a, from, v4(5, host)));
    }
    assert!(!passed(&mut node_a, from, v4(5, 0)));
    assert!(passed(&mut node_a, from, v4(5, 1_000)));
    assert!(passed(&mut node_a, from, v4(5, 0)), "forgotten");
    assert!(!passed(&mut node_a, from, v4(5, 2)), "still remembered");

    let (mut node_b, from) = node();
    for n in 0..100_000 {
        assert!(passed(&mut node_b, from, v6(n, 9)));
    }
    assert!(!passed(&mut node_b, from, v6(0, 9)));
    assert!(passed(&mut node_b, from, v6(100_000, 9)));
    assert!(!passed(&mut node_b, from, v6(1, 9)), "still remembered");
    assert!(passed(&mut node_b, from, v6(0, 9)), "forgotten");
}

#[test]
fn one_sample_a_day() {
    let mut node = Node::new(Config::default());
    // Asked before it knows anything, it does not answer with nothing for a day.
    assert_eq!(node.finder.getaddr_answer(at(T0)), []);
    let id = node.inbound(v6(1, 1), 1);
    node.tell(id, (0..400).map(|n| v4(100 + n, 1)));
    let old = claim(v4(1, 1), START - 40 * 24 * 3_600);
    node.finder.addresses(id, &[old], 1, at(T0));

    let first = node.finder.getaddr_answer(at(T0));
    let known = node.finder.table().len() - 1;
    assert!(known > 380);
    assert_eq!(first.len(), known, "all but the old one");
    // New addresses join once an hour, and no more than 1,000 are given out in a day.
    node.tell(id, (0..3_000).map(|n| v4(1_000 + n, 1)));
    assert_eq!(node.finder.getaddr_answer(at(HOUR - SECOND)), first);
    let second = node.finder.getaddr_answer(at(HOUR));
    assert_eq!((second.len(), MAX_ADDRESSES), (1_000, 1_000));
    assert!(second.starts_with(&first));
    let ips: HashSet<_> = second.iter().map(|e| e.ip).collect();
    assert_eq!(ips.len(), 1_000);
    assert_eq!(node.finder.getaddr_answer(at(24 * HOUR - SECOND)), second);
    let next = node.finder.getaddr_answer(at(24 * HOUR));
    assert_eq!(next.len(), 1_000);
    let both = next.iter().filter(|e| ips.contains(&e.ip)).count();
    // About 1,000 of the 3,000 to 3,400 known ones again.
    assert!((200..450).contains(&both), "{both}");
}

#[test]
fn the_node_announces_itself_once_a_day() {
    let own = v4(9, 9);
    let mut node = Node::new(Config {
        own: Some((own, 3)),
        ..Config::default()
    });
    let id = node.inbound(v6(1, 1), 1);
    node.inbound(v6(2, 1), 0);
    node.tell(id, (0..100).map(|n| v4(100 + n, 1)));
    let all = node.fill(at(T0));
    let sent = node.finder.announcements(at(T0));
    // The inbound peer and the eight full ones, neither the block-only ones nor the inbound
    // peer that wants no transactions.
    let mut to: Vec<_> = sent.iter().map(|(id, _)| *id).collect();
    let mut wanted = vec![id];
    wanted.extend(
        all.iter()
            .filter(|(_, _, k)| *k == Outbound::Full)
            .map(|(id, ..)| *id),
    );
    to.sort();
    wanted.sort();
    assert_eq!(to, wanted);
    let entry = AddrEntry {
        services: 3,
        ..claim(own, START)
    };
    assert!(sent.iter().all(|(_, e)| *e == entry));
    let almost = at(24 * HOUR - SECOND);
    assert_eq!(node.finder.announcements(almost), []);
    assert_eq!(node.finder.announcements(at(24 * HOUR)).len(), 9);
    // A node that others cannot reach announces nothing.
    assert_eq!(knows(5).finder.announcements(at(T0)), []);
}

// ---------------------------------------------------------------- whom to drop

fn inbound(id: u64, group: u32) -> InboundPeer {
    InboundPeer {
        id: PeerId(id),
        group: Group::of(v4(group, 1).ip()),
        crowding: 1,
        arrived: Duration::from_secs(1_000 + id),
        connected: Duration::from_secs(1_000 + id),
        lowest_ping: None,
        last_block: None,
        last_tx: None,
    }
}

/// One that comes when the others are no longer new.
fn newcomer() -> InboundPeer {
    inbound(1_000, 4)
}

#[test]
fn the_newest_of_the_largest_group_is_dropped() {
    // The four that are connected longest are protected.
    let mut peers: Vec<_> = (0..4).map(|id| inbound(id, 1)).collect();
    assert_eq!(evict_inbound(&newcomer(), &[]), None);
    assert_eq!(evict_inbound(&newcomer(), &peers), None);
    // Then three of group 2, and two newer ones of group 3.
    peers.extend((4..7).map(|id| inbound(id, 2)));
    peers.extend((7..9).map(|id| inbound(id, 3)));
    assert_eq!(evict_inbound(&newcomer(), &peers), Some(PeerId(6)));
    // Protected peers do not count: group 1 has four, none of which can go.
    peers.push(inbound(9, 1));
    assert_eq!(evict_inbound(&newcomer(), &peers), Some(PeerId(6)));
    // Between groups of the same size, the newest peer goes.
    peers.push(inbound(10, 3));
    assert_eq!(evict_inbound(&newcomer(), &peers), Some(PeerId(10)));
}

/// A node keeps 32 peers in their first minute, the newcomer included. One more, and one of them
/// goes instead of a lasting peer.
#[test]
fn new_peers_compete_with_each_other() {
    // Nine lasting peers in one group, of which the newest would go, and new ones a second apart.
    let mut peers: Vec<_> = (0..9).map(|id| inbound(id, 1)).collect();
    let last = 1_000;
    peers.extend((last - 31..last).map(|id| inbound(id, id as u32)));
    let mut newcomer = inbound(last, last as u32);
    assert_eq!(evict_inbound(&newcomer, &peers), Some(PeerId(8)));
    // One more, and the oldest new one goes, in whatever order they are.
    peers.push(inbound(last - 32, 5));
    let goes = |newcomer: &InboundPeer, peers: &[InboundPeer]| {
        let mut turned = peers.to_vec();
        turned.reverse();
        let goes = evict_inbound(newcomer, peers);
        assert_eq!(evict_inbound(newcomer, &turned), goes);
        goes
    };
    assert_eq!(goes(&newcomer, &peers), Some(PeerId(last - 32)));
    // It is in its 33rd second. A crowding of 12 in the third second is more, one of 11 only as much,
    // and of equals the last to come goes.
    let at = |peers: &[InboundPeer], id| peers.iter().position(|p| p.id == PeerId(id)).unwrap();
    let other = at(&peers, last - 2);
    peers[other].crowding = 10;
    assert_eq!(goes(&newcomer, &peers), Some(PeerId(last - 32)));
    peers[other].crowding = 11;
    assert_eq!(goes(&newcomer, &peers), Some(PeerId(last - 2)));
    // The newcomer itself is refused if it has as much.
    newcomer.crowding = 32;
    assert_eq!(goes(&newcomer, &peers), Some(PeerId(last - 2)));
    newcomer.crowding = 33;
    assert_eq!(goes(&newcomer, &peers), None);
    newcomer.crowding = 1;
    // What counts is when it came, not when its handshake ended.
    peers[other].crowding = 1;
    peers[other].arrived -= Duration::from_secs(29);
    assert_eq!(goes(&newcomer, &peers), Some(PeerId(last - 32)));
    peers[other].arrived -= Duration::from_secs(1);
    assert_eq!(goes(&newcomer, &peers), Some(PeerId(last - 2)));
    peers[other].arrived = peers[other].connected;
    // A minute after its handshake a peer is no longer new, and nobody new has to go.
    let oldest = at(&peers, last - 32);
    peers[oldest].connected = newcomer.connected - Duration::from_secs(60);
    assert_eq!(goes(&newcomer, &peers), Some(PeerId(8)));
    peers[oldest].connected += Duration::from_nanos(1);
    assert_eq!(goes(&newcomer, &peers), Some(PeerId(last - 32)));
}

/// Four peers for each reason are protected, and the fifth is not. A peer that never sent a
/// useful block is not protected for blocks, however few there are.
#[test]
fn four_peers_are_protected_for_each_reason() {
    type Mark = fn(&mut InboundPeer, u64);
    // A higher rank is better: a later block, a later transaction, a lower ping.
    let marks: [Mark; 3] = [
        |p, rank| p.last_block = Some(Duration::from_secs(rank)),
        |p, rank| p.last_tx = Some(Duration::from_secs(rank)),
        |p, rank| p.lowest_ping = Some(Duration::from_millis(100 - rank)),
    ];
    for mark in marks {
        // The peers 0 to 3 are protected by age. All are in one group, so the newest goes first.
        let mut peers: Vec<_> = (0..10).map(|id| inbound(id, 1)).collect();
        for (rank, id) in [(5, 9), (4, 8), (3, 7), (2, 6)] {
            mark(&mut peers[id], rank);
        }
        assert_eq!(evict_inbound(&newcomer(), &peers), Some(PeerId(5)));
        mark(&mut peers[5], 1);
        assert_eq!(evict_inbound(&newcomer(), &peers), Some(PeerId(5)));
        mark(&mut peers[5], 6);
        assert_eq!(evict_inbound(&newcomer(), &peers), Some(PeerId(6)));
    }
}

// ---------------------------------------------------------------- many nodes

/// A network in which every node is honest: `n` nodes in different groups, of which the first
/// five are the seeds. Messages take no time, and every attempt succeeds.
struct World {
    nodes: Vec<Finder>,
    index: HashMap<SocketAddr, usize>,
    /// Every connection, with its two ends and their IDs for it.
    links: HashMap<(usize, PeerId), (usize, PeerId)>,
    next: u64,
    messages: usize,
}

impl World {
    fn new(n: u32) -> Self {
        let addr = |i: u32| v4(i, 1);
        let nodes = (0..n)
            .map(|i| {
                let config = Config {
                    own: Some((addr(i), 3)),
                    ..with_seeds("abcde")
                };
                let mut random = [7; 32];
                random[..4].copy_from_slice(&i.to_le_bytes());
                Finder::new(config, hash, random, at(T0))
            })
            .collect();
        World {
            nodes,
            index: (0..n).map(|i| (addr(i), i as usize)).collect(),
            links: HashMap::new(),
            next: 0,
            messages: 0,
        }
    }

    fn step(&mut self, now: Now) {
        for a in 0..self.nodes.len() {
            let mut dialled = None;
            let id = PeerId(self.next);
            self.nodes[a].dial(now, |addr, kind| {
                dialled = Some((addr, kind));
                Some(id)
            });
            if let Some((addr, kind)) = dialled {
                let b = self.index[&addr];
                let there = PeerId(self.next + 1);
                self.next += 2;
                let flags = u8::from(kind != Outbound::BlockOnly);
                self.links.insert((a, id), (b, there));
                self.links.insert((b, there), (a, id));
                self.nodes[a].connected(id, addr, Some(kind), &hello(1), now);
                let from = v4(a as u32, 1);
                self.nodes[b].connected(there, from, None, &hello(flags), now);
                if self.nodes[a].wants_getaddr(id) {
                    let answer = self.nodes[b].getaddr_answer(now);
                    self.deliver(a, id, &answer, now);
                }
            }
            for (to, entry) in self.nodes[a].announcements(now) {
                let (b, there) = self.links[&(a, to)];
                self.deliver(b, there, &[entry], now);
            }
        }
    }

    fn deliver(&mut self, to: usize, id: PeerId, entries: &[AddrEntry], now: Now) {
        let mut waiting = vec![(to, id, entries.to_vec())];
        while let Some((to, id, entries)) = waiting.pop() {
            self.messages += 1;
            for (peer, entry) in self.nodes[to].addresses(id, &entries, entries.len(), now) {
                let (b, there) = self.links[&(to, peer)];
                waiting.push((b, there, vec![entry]));
            }
        }
    }
}

/// Every node of a new network finds ten peers within a minute, nobody has to retry, and an
/// announcement dies out.
#[test]
fn an_honest_network_connects() {
    const NODES: usize = 100;
    let mut world = World::new(NODES as u32);
    for second in 0..60 {
        world.step(at(second * SECOND));
    }
    let mut outbound = vec![HashSet::new(); NODES];
    for (a, id) in world.links.keys() {
        if id.0 % 2 == 0 {
            outbound[*a].insert(world.links[&(*a, *id)].0);
        }
    }
    let fewest = outbound.iter().map(HashSet::len).min();
    assert_eq!(fewest, Some(10));
    // Everyone can reach everyone else.
    let mut reached = HashSet::from([0]);
    let mut waiting = vec![0];
    while let Some(a) = waiting.pop() {
        let next = world.links.iter().filter(|((x, _), _)| *x == a);
        for (_, (b, _)) in next {
            if reached.insert(*b) {
                waiting.push(*b);
            }
        }
    }
    assert_eq!(reached.len(), NODES);

    // Nobody passes one address on more than once in 20 h, to two peers. The other messages are
    // the announcements themselves and the answers to getaddr.
    let connections = world.links.len() / 2;
    let most = NODES * NODES * 2 + 3 * connections;
    assert!(world.messages <= most, "{} of {most}", world.messages);
    let before = world.messages;
    for minute in 1..60 {
        world.step(at(minute * MINUTE));
        for node in &mut world.nodes {
            node.new_block(at(minute * MINUTE).unix, at(minute * MINUTE));
        }
    }
    assert_eq!(world.messages, before, "the network is quiet");
}

/// The first reason protects the best four, and the next one four others.
#[test]
fn the_reasons_apply_in_order() {
    let second = Duration::from_secs(1);
    let best = 4..8;
    // Blocks, then transactions.
    let mut peers: Vec<_> = (0..9).map(|id| inbound(id, 1)).collect();
    for p in &mut peers[best.clone()] {
        (p.last_block, p.last_tx) = (Some(2 * second), Some(second));
    }
    peers[8].last_block = Some(second);
    assert_eq!(evict_inbound(&newcomer(), &peers), Some(PeerId(8)));
    // Transactions, then pings.
    let mut peers: Vec<_> = (0..9).map(|id| inbound(id, 1)).collect();
    for p in &mut peers[best] {
        (p.last_tx, p.lowest_ping) = (Some(2 * second), Some(second));
    }
    peers[8].last_tx = Some(second);
    assert_eq!(evict_inbound(&newcomer(), &peers), Some(PeerId(8)));
    // Pings, then age.
    let mut peers: Vec<_> = (0..10).map(|id| inbound(id, 1)).collect();
    for p in &mut peers[..4] {
        p.lowest_ping = Some(second);
    }
    peers[9].lowest_ping = Some(2 * second);
    assert_eq!(evict_inbound(&newcomer(), &peers), Some(PeerId(9)));
}

/// An attacker sends made-up addresses to one honest node. The others pass them on, and all
/// tables fill up with them. What a node learned from its own peers' answers stays, so that most
/// of its next choices are still honest.
#[test]
fn a_flood_through_honest_nodes() {
    const NODES: usize = 25;
    let mut world = World::new(NODES as u32);
    for second in 0..60 {
        world.step(at(second * SECOND));
    }
    let now = at(MINUTE);
    let spy = PeerId(u64::MAX);
    world.nodes[7].connected(spy, v4(9_000, 1), None, &hello(1), now);
    for n in 0..3_000 {
        world.deliver(7, spy, &claims([v6(n, 1)]), now);
    }
    let (mut made_up, mut all) = (0, 0);
    for node in &mut world.nodes {
        node.first_sync_done();
        let entries = node.table().entries();
        let hostile = entries.filter(|e| e.addr.is_ipv6()).count();
        assert!(hostile > 1_000, "{hostile}");
        // One place is free, and every attempt fails.
        let full = (0..world.next).map(PeerId).find(|id| {
            let there = world.links.keys().any(|(_, i)| i == id);
            there && node.wants_getaddr(*id)
        });
        node.closed(full.unwrap(), now);
        for n in 0..11 {
            let mut got = None;
            let id = PeerId(1 << 40 | n);
            let now = at(MINUTE + 10 * SECOND);
            node.dial(now, |addr, _| {
                got = Some(addr);
                Some(id)
            });
            node.closed(id, now);
            made_up += u32::from(got.is_some_and(|a| a.is_ipv6()));
            all += u32::from(got.is_some());
        }
    }
    assert!(all > 200 && made_up * 3 < all, "{made_up} of {all}");
}

/// An attacker opens 100 inbound connections from 20 address groups and sends 100,000 addresses
/// of his own, in as many groups, to a node that knows 5,000 honest ones from 200 senders.
#[test]
fn a_flood_does_not_take_over_the_table() {
    let mut node = Node::new(Config::default());
    for s in 0..200 {
        let id = node.inbound(v6(s, 1), 1);
        node.tell(id, (0..25).map(|n| v4(s * 25 + n, 1)));
        node.close(id, at(T0));
    }
    let honest = |e: &&Entry| e.addr.is_ipv4();
    let before = node.finder.table().entries().filter(honest).count();
    assert!(before > 4_700, "{before}");
    for c in 0..100 {
        let id = node.inbound(v4(10_000 + c % 20, 1), 1);
        node.tell(id, (0..1_000).map(|n| v6(1_000 + c * 1_000 + n, 1)));
    }
    let table = node.finder.table();
    // No honest address was pushed out, and 20 groups of senders got at most 20 shares of 1/16.
    // Their shares overlap, so they hold less.
    assert_eq!(table.entries().filter(honest).count(), before);
    let hostile = table.len() - before;
    assert!((30_000..=48_000).contains(&hostile), "{hostile}");
}
