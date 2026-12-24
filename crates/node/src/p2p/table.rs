//! The table of addresses of other nodes (`docs/p2p-wire.md` §10.1, limit G20).
//!
//! Anyone can send any number of addresses, so the table limits where they can go. It has a part
//! for addresses this node only heard about and one for addresses that completed a handshake.
//! Every address has one possible slot, which depends on a secret key, on its group and, in the
//! first part, on the group of the peer that sent it. Peers of one group therefore reach at most
//! 1/16 of the first part directly, however many addresses they send. This does not bound what
//! arrives through others: an address that an honest peer passes on counts for that peer's group.
//!
//! An address holds at most one slot. A newcomer never pushes out an address that is still good.

use super::message::AddrEntry;
use super::peers::Group;
use core_types::Hash32;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// `hash(tag, data)` must return `SHA3-256(tag ‖ data)`.
pub type HashFn = fn(u8, &[u8]) -> Hash32;

const BUCKET: usize = 64;
const HEARD_BUCKETS: usize = 1_024;
const WORKED_BUCKETS: usize = 256;
/// Buckets that addresses from one group of senders can reach.
const HEARD_PER_SENDER: u64 = 64;
/// Buckets that the addresses of one group can reach once they worked.
const WORKED_PER_GROUP: u64 = 8;
/// Slots for addresses only heard about. The slots after them are for addresses that worked.
pub const HEARD_SLOTS: usize = HEARD_BUCKETS * BUCKET;
/// Most addresses in the table (G20).
pub const MAX_ENTRIES: usize = HEARD_SLOTS + WORKED_BUCKETS * BUCKET;

/// An address nobody claims to have seen for this long gives way to a new one, and is not passed
/// on.
pub const OLD_AFTER: u64 = 30 * 24 * 3_600;
/// Failed attempts in a row after which an address is forgotten. One that worked before is kept
/// for [`FORGIVEN_FOR`] after the last success.
pub const MAX_FAILURES: u8 = 3;
pub const FORGIVEN_FOR: u64 = 7 * 24 * 3_600;

const MAGIC: [u8; 8] = *b"PQRADDR1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// Only heard about, from a peer in this group.
    Heard(Group),
    /// Completed a handshake with this node.
    Worked,
}

/// What the table knows about an address. Times are Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub addr: SocketAddr,
    /// The latest claim, never later than this node's own clock at that time. 0 if nobody claimed
    /// anything yet.
    pub last_seen: u64,
    pub services: u64,
    /// The end of the last handshake, or 0.
    pub last_worked: u64,
    /// Failed attempts since then.
    pub failures: u8,
    pub part: Part,
}

impl Entry {
    pub fn is_old(&self, now: u64) -> bool {
        now.saturating_sub(self.last_seen) > OLD_AFTER
    }

    pub fn message(&self) -> AddrEntry {
        AddrEntry {
            last_seen: self.last_seen,
            services: self.services,
            ip: self.addr.ip(),
            port: self.addr.port(),
        }
    }
}

/// Why a saved table cannot be used. Start with an empty one instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Damaged;

pub struct Table {
    key: Hash32,
    hash: HashFn,
    slots: Vec<Option<Entry>>,
    /// The slot of every address in the table. A tree, because a hash map of this size would at
    /// times hold two copies of itself.
    index: BTreeMap<SocketAddr, u32>,
}

impl Table {
    /// An empty table. The key must be secret and random: who knows it can choose addresses that
    /// push each other out.
    pub fn new(key: Hash32, hash: HashFn) -> Self {
        Table {
            key,
            hash,
            slots: vec![None; MAX_ENTRIES],
            index: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    pub fn get(&self, addr: &SocketAddr) -> Option<&Entry> {
        self.slots[*self.index.get(addr)? as usize].as_ref()
    }

    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.slots.iter().flatten()
    }

    /// The addresses of one part.
    pub fn part(&self, worked: bool) -> impl Iterator<Item = &Entry> {
        let (heard, rest) = self.slots.split_at(HEARD_SLOTS);
        if worked { rest } else { heard }.iter().flatten()
    }

    /// Takes in what a peer of group `sender` claims about an address.
    pub fn heard(&mut self, addr: SocketAddr, claim: &AddrEntry, sender: Group, now: u64) {
        let last_seen = claim.last_seen.min(now);
        if let Some(entry) = self.get_mut(&addr) {
            // The clock may have been ahead when the entry was made.
            entry.last_seen = entry.last_seen.min(now);
            if last_seen > entry.last_seen {
                entry.last_seen = last_seen;
                // Also for an address that worked. Otherwise a sender could tell which did.
                entry.services = claim.services;
            }
            return;
        }
        self.place(
            Entry {
                addr,
                last_seen,
                services: claim.services,
                last_worked: 0,
                failures: 0,
                part: Part::Heard(sender),
            },
            now,
        );
    }

    /// Records a completed handshake, and moves the address to the second part if its slot there
    /// is free. `last_seen` and `services` stay as others claimed them, or 0, because they are
    /// passed on and would show who this node is connected to.
    pub fn worked(&mut self, addr: SocketAddr, now: u64) {
        let old = self.get(&addr).copied();
        let worked = Entry {
            addr,
            last_seen: old.map_or(0, |e| e.last_seen),
            services: old.map_or(0, |e| e.services),
            last_worked: now,
            failures: 0,
            part: Part::Worked,
        };
        self.remove(&addr);
        if !self.place(worked, now) {
            let sender = match old.map(|e| e.part) {
                Some(Part::Heard(sender)) => sender,
                _ => Group::of(addr.ip()),
            };
            let part = Part::Heard(sender);
            self.place(Entry { part, ..worked }, now);
        }
    }

    /// Records an attempt that did not end in a handshake.
    pub fn failed(&mut self, addr: &SocketAddr, now: u64) {
        let Some(entry) = self.get_mut(addr) else {
            return;
        };
        entry.failures = entry.failures.saturating_add(1);
        let forgiven =
            entry.last_worked != 0 && now.saturating_sub(entry.last_worked) <= FORGIVEN_FOR;
        if entry.failures >= MAX_FAILURES && !forgiven {
            self.remove(addr);
        }
    }

    /// Records that a connection to this address, now closed, worked until `now`, and which
    /// services its handshake named.
    pub fn seen(&mut self, addr: &SocketAddr, services: u64, now: u64) {
        if let Some(entry) = self.get_mut(addr) {
            entry.last_seen = now;
            entry.services = services;
        }
    }

    pub fn remove(&mut self, addr: &SocketAddr) {
        if let Some(slot) = self.index.remove(addr) {
            self.slots[slot as usize] = None;
        }
    }

    fn get_mut(&mut self, addr: &SocketAddr) -> Option<&mut Entry> {
        self.slots[*self.index.get(addr)? as usize].as_mut()
    }

    /// Puts an address that is not in the table into its slot, unless a good one is there.
    fn place(&mut self, entry: Entry, now: u64) -> bool {
        let slot = self.slot(&entry.addr, entry.part);
        if let Some(there) = &self.slots[slot] {
            // One that worked stays until it fails, so that nobody can push it out by waiting.
            if there.last_worked != 0 || !there.is_old(now) {
                return false;
            }
            let there = there.addr;
            self.remove(&there);
        }
        self.index.insert(entry.addr, slot as u32);
        self.slots[slot] = Some(entry);
        true
    }

    fn slot(&self, addr: &SocketAddr, part: Part) -> usize {
        let group = group_bytes(Group::of(addr.ip()));
        let addr = addr_bytes(addr);
        let bucket = match part {
            Part::Heard(sender) => {
                let sender = group_bytes(sender);
                let share = self.number(b"heard share", &[&sender, &group]) % HEARD_PER_SENDER;
                let bucket = self.number(b"heard bucket", &[&sender, &share.to_le_bytes()]);
                bucket as usize % HEARD_BUCKETS
            }
            Part::Worked => {
                let share = self.number(b"worked share", &[&addr]) % WORKED_PER_GROUP;
                let bucket = self.number(b"worked bucket", &[&group, &share.to_le_bytes()]);
                HEARD_BUCKETS + bucket as usize % WORKED_BUCKETS
            }
        };
        let place = self.number(b"place", &[&(bucket as u64).to_le_bytes(), &addr]);
        bucket * BUCKET + place as usize % BUCKET
    }

    fn number(&self, what: &[u8], parts: &[&[u8]]) -> u64 {
        keyed(self.hash, &self.key, what, parts)
    }

    /// The table as bytes for a file, followed by `extra`, which [`Table::load`] gives back.
    pub fn save(&self, extra: &[SocketAddr]) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&(self.len() as u32).to_le_bytes());
        for e in self.entries() {
            out.extend_from_slice(&addr_bytes(&e.addr));
            out.extend_from_slice(&e.last_seen.to_le_bytes());
            out.extend_from_slice(&e.services.to_le_bytes());
            out.extend_from_slice(&e.last_worked.to_le_bytes());
            out.push(e.failures);
            match e.part {
                Part::Worked => out.extend_from_slice(&[0; 5]),
                Part::Heard(sender) => out.extend_from_slice(&group_bytes(sender)),
            }
        }
        out.push(extra.len() as u8);
        extra
            .iter()
            .for_each(|a| out.extend_from_slice(&addr_bytes(a)));
        let sum = crate::crc32c::crc32c(&[&out]);
        out.extend_from_slice(&sum.to_le_bytes());
        out
    }

    /// Reads what [`Table::save`] wrote. The checksum finds damage. It does not protect against
    /// someone who can write the node's files.
    pub fn load(saved: &[u8], hash: HashFn, now: u64) -> Result<(Self, Vec<SocketAddr>), Damaged> {
        let (body, sum) = saved.split_last_chunk::<4>().ok_or(Damaged)?;
        if crate::crc32c::crc32c(&[body]) != u32::from_le_bytes(*sum) {
            return Err(Damaged);
        }
        let mut from = body;
        if take::<8>(&mut from)? != MAGIC {
            return Err(Damaged);
        }
        let mut table = Table::new(take(&mut from)?, hash);
        for _ in 0..u32::from_le_bytes(take(&mut from)?) {
            let addr = take_addr(&mut from)?;
            let last_seen = u64::from_le_bytes(take(&mut from)?).min(now);
            let services = u64::from_le_bytes(take(&mut from)?);
            let last_worked = u64::from_le_bytes(take(&mut from)?).min(now);
            let [failures] = take(&mut from)?;
            let part = match take::<5>(&mut from)? {
                [0, ..] => Part::Worked,
                [4, a, b, ..] => Part::Heard(Group::V4([a, b])),
                [6, a, b, c, d] => Part::Heard(Group::V6([a, b, c, d])),
                _ => return Err(Damaged),
            };
            let entry = Entry {
                addr,
                last_seen,
                services,
                last_worked,
                failures,
                part,
            };
            let slot = table.slot(&addr, part);
            if table.slots[slot].is_some() || table.index.insert(addr, slot as u32).is_some() {
                return Err(Damaged);
            }
            table.slots[slot] = Some(entry);
        }
        let [extra] = take(&mut from)?;
        let extra = (0..extra)
            .map(|_| take_addr(&mut from))
            .collect::<Result<_, _>>()?;
        if from.is_empty() {
            Ok((table, extra))
        } else {
            Err(Damaged)
        }
    }
}

/// The first 8 bytes of `SHA3-256("PQR-P2P-ADDR" ‖ key ‖ |what| ‖ what ‖ parts)`. Every caller
/// passes parts of a fixed length. The value stays inside the node.
pub(super) fn keyed(hash: HashFn, key: &Hash32, what: &[u8], parts: &[&[u8]]) -> u64 {
    let mut data = Vec::with_capacity(96);
    data.extend_from_slice(b"QR-P2P-ADDR");
    data.extend_from_slice(key);
    data.push(what.len() as u8);
    data.extend_from_slice(what);
    parts.iter().for_each(|p| data.extend_from_slice(p));
    let [a, b, c, d, e, f, g, h, ..] = hash(b'P', &data);
    u64::from_le_bytes([a, b, c, d, e, f, g, h])
}

/// One form for each address, so that an IPv4 address written as IPv6 is not a second one.
pub fn canonical(ip: IpAddr, port: u16) -> SocketAddr {
    SocketAddr::new(ip.to_canonical(), port)
}

/// Whether an address can belong to a node on the public internet. The ranges are those that the
/// IANA registries of special-purpose addresses list as not globally reachable, plus multicast.
/// Of IPv6, only 2000::/3 is assigned to networks at all. Its tunnel ranges (2001::/32 Teredo and
/// 2002::/16) are left out too: they wrap IPv4 addresses, and would give each of those a second
/// form in another group.
pub fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    !matches!(
        ip.octets(),
        [0 | 10 | 127 | 224.., ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 168, ..]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    match ip.segments() {
        // 2001::/23 is for protocols, 2001:db8::/32 and 3fff::/20 are for documentation.
        [0x2001, 0..=0x01ff | 0x0db8, ..] | [0x2002, ..] | [0x3fff, 0..=0x0fff, ..] => false,
        [first, ..] => first >> 13 == 1,
    }
}

fn group_bytes(group: Group) -> [u8; 5] {
    match group {
        Group::V4([a, b]) => [4, a, b, 0, 0],
        Group::V6([a, b, c, d]) => [6, a, b, c, d],
    }
}

fn addr_bytes(addr: &SocketAddr) -> [u8; 18] {
    let ip = match addr.ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    let mut bytes = [0; 18];
    let (ip_bytes, port) = bytes.split_at_mut(16);
    ip_bytes.copy_from_slice(&ip.octets());
    port.copy_from_slice(&addr.port().to_le_bytes());
    bytes
}

fn take<const N: usize>(from: &mut &[u8]) -> Result<[u8; N], Damaged> {
    let (bytes, rest) = from.split_first_chunk().ok_or(Damaged)?;
    *from = rest;
    Ok(*bytes)
}

fn take_addr(from: &mut &[u8]) -> Result<SocketAddr, Damaged> {
    let ip = IpAddr::from(take::<16>(from)?);
    Ok(canonical(ip, u16::from_le_bytes(take(from)?)))
}
