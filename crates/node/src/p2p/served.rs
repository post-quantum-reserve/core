//! How much this node gives to its inbound peers in a day (`docs/p2p-wire.md` §11.2, G25).

use super::budget::Payer;
use super::finder::DAY;
use super::peers::{Group, PeerId};
use core_types::Hash32;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;

const GIB: u64 = 1 << 30;
/// Once all groups together have used this much, each may only have [`GROUP_SHARE`].
pub const SHARED_FROM: u64 = 128 * GIB;
pub const GROUP_SHARE: u64 = 32 * GIB;
/// Once they have used this much, each may only have [`GROUP_LEAST`].
pub const DAY_TOTAL: u64 = 256 * GIB;
pub const GROUP_LEAST: u64 = GIB;
/// Address groups that are counted. After that the one that used the least is forgotten.
pub const MAX_GROUPS: usize = 20_000;
/// Pairs of a recent block and an address that has had it.
pub const MAX_PAIRS: usize = 20_000;
/// The blocks whose first copy does not count.
pub const RECENT_BLOCKS: usize = 10;

/// The answers of the current day, which starts with the node and again after each 24 h.
pub struct Served {
    began: Duration,
    peers: HashMap<PeerId, IpAddr>,
    total: u64,
    groups: HashMap<Group, u64>,
    /// The recent blocks, and who has had them.
    recent: HashMap<Hash32, HashSet<Payer>>,
}

impl Served {
    pub fn new(now: Duration) -> Self {
        Served {
            began: now,
            peers: HashMap::new(),
            total: 0,
            groups: HashMap::new(),
            recent: HashMap::new(),
        }
    }

    /// An inbound peer has come. The others are not counted.
    pub fn connected(&mut self, id: PeerId, ip: IpAddr) {
        self.peers.insert(id, ip);
    }

    pub fn closed(&mut self, id: PeerId) {
        self.peers.remove(&id);
    }

    /// The last [`RECENT_BLOCKS`] blocks of the validated chain.
    pub fn set_recent(&mut self, ids: &[Hash32]) {
        self.recent.retain(|id, _| ids.contains(id));
        for id in ids {
            self.recent.entry(*id).or_default();
        }
    }

    /// Whether this peer may have an answer of this length. If so, it is counted. `block` is the ID
    /// if the answer is a block.
    pub fn charge(
        &mut self,
        id: PeerId,
        bytes: u64,
        block: Option<&Hash32>,
        now: Duration,
    ) -> bool {
        let Some(ip) = self.peers.get(&id).copied() else {
            return true;
        };
        if now >= self.began + DAY {
            self.began = now;
            self.total = 0;
            self.groups.clear();
        }
        let pairs: usize = self.recent.values().map(HashSet::len).sum();
        let had = block.and_then(|id| self.recent.get_mut(id));
        if pairs < MAX_PAIRS && had.is_some_and(|had| had.insert(Payer::of(ip))) {
            return true;
        }
        let group = Group::of(ip);
        let used = self.groups.get(&group).copied().unwrap_or(0) + bytes;
        let share = match self.total {
            0..SHARED_FROM => u64::MAX,
            SHARED_FROM..DAY_TOTAL => GROUP_SHARE,
            _ => GROUP_LEAST,
        };
        if used > share {
            return false;
        }
        if self.groups.len() >= MAX_GROUPS && !self.groups.contains_key(&group) {
            let least = self.groups.iter().min_by_key(|(_, used)| **used);
            if let Some(least) = least.map(|(group, _)| *group) {
                self.groups.remove(&least);
            }
        }
        self.groups.insert(group, used);
        self.total += bytes;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const NOW: Duration = Duration::from_secs(5);

    /// Peer `n` of address group `group`.
    fn peer(served: &mut Served, group: u16, n: u8) -> PeerId {
        let id = PeerId(u64::from(group) << 8 | u64::from(n));
        let [a, b] = group.to_be_bytes();
        served.connected(id, Ipv4Addr::new(a, b, 0, n).into());
        id
    }

    fn block(n: u32) -> Hash32 {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&n.to_le_bytes());
        id
    }

    #[test]
    fn a_group_has_no_limit_until_half_is_used() {
        let mut served = Served::new(Duration::ZERO);
        let (one, two) = (peer(&mut served, 1, 1), peer(&mut served, 1, 2));
        assert!(served.charge(one, SHARED_FROM - 1, None, NOW));
        // One byte is left, and that is enough for one more answer.
        assert!(served.charge(two, GIB, None, NOW));
        assert!(!served.charge(one, 1, None, NOW));
        assert!(!served.charge(two, 1, None, NOW));
        // An outbound peer is not counted.
        assert!(served.charge(PeerId(9), DAY_TOTAL, None, NOW));
        // Others still get their share, to the byte.
        let other = peer(&mut served, 2, 1);
        assert!(served.charge(other, 32 * GIB - 5, None, NOW));
        assert!(!served.charge(other, 6, None, NOW));
        assert!(served.charge(other, 5, None, NOW));
        assert!(!served.charge(other, 1, None, NOW));
    }

    #[test]
    fn the_least_share_and_the_next_day() {
        let mut served = Served::new(Duration::ZERO);
        let big = peer(&mut served, 1, 1);
        assert!(served.charge(big, SHARED_FROM, None, NOW));
        for group in 2..6 {
            let id = peer(&mut served, group, 1);
            assert!(served.charge(id, 32 * GIB, None, NOW), "{group}");
        }
        // Now 256 GiB are used.
        let late = peer(&mut served, 6, 1);
        assert!(!served.charge(late, GIB + 1, None, NOW));
        assert!(served.charge(late, GIB, None, NOW));
        assert!(!served.charge(late, 1, None, NOW));
        assert!(!served.charge(late, 1, None, DAY - Duration::from_nanos(1)));
        assert!(served.charge(late, 1, None, DAY));
        assert!(served.charge(big, SHARED_FROM, None, DAY));
    }

    #[test]
    fn the_first_copy_of_a_recent_block_is_free() {
        let mut served = Served::new(Duration::ZERO);
        served.set_recent(&[block(1), block(2)]);
        let (one, same) = (peer(&mut served, 1, 1), PeerId(1 << 40));
        served.connected(same, Ipv4Addr::new(0, 1, 0, 1).into());
        assert!(served.charge(one, SHARED_FROM, None, NOW));
        assert!(!served.charge(one, 1, Some(&block(3)), NOW));
        assert!(served.charge(one, GIB, Some(&block(1)), NOW));
        // The second copy counts, also on another connection of the address.
        assert!(!served.charge(one, GIB, Some(&block(1)), NOW));
        assert!(!served.charge(same, GIB, Some(&block(1)), NOW));
        assert!(served.charge(same, GIB, Some(&block(2)), NOW));
        // A neighbour has its own.
        let next = peer(&mut served, 1, 2);
        assert!(served.charge(next, GIB, Some(&block(1)), NOW));
        served.set_recent(&[block(2), block(3)]);
        assert!(!served.charge(next, GIB, Some(&block(1)), NOW));
        assert!(!served.charge(one, GIB, Some(&block(2)), NOW));
        assert!(served.charge(one, GIB, Some(&block(3)), NOW));
    }

    /// Once the table is full, everything counts.
    #[test]
    fn how_many_copies_are_remembered() {
        let mut served = Served::new(Duration::ZERO);
        served.set_recent(&[block(1), block(2)]);
        let big = peer(&mut served, 1, 1);
        assert!(served.charge(big, SHARED_FROM, None, NOW));
        let half = MAX_PAIRS as u128 / 2;
        for n in 0..half {
            let id = PeerId(1_000_000 + n as u64);
            served.connected(id, Ipv6Addr::from(0x2001 << 112 | n << 64).into());
            for block in [block(1), block(2)] {
                if n == half - 1 {
                    // The last pair that fits.
                    served.connected(id, Ipv4Addr::new(0, 1, 0, 9).into());
                }
                assert!(served.charge(id, SHARED_FROM, Some(&block), NOW), "{n}");
            }
        }
        let one_more = peer(&mut served, 1, 2);
        assert!(!served.charge(one_more, 1, Some(&block(1)), NOW));
        served.set_recent(&[block(2)]);
        assert!(served.charge(one_more, 1, Some(&block(2)), NOW));
    }

    /// The group that used the least is forgotten, so a flood of groups does not free a big one.
    #[test]
    fn how_many_groups_are_counted() {
        let mut served = Served::new(Duration::ZERO);
        let big = peer(&mut served, 0, 1);
        assert!(served.charge(big, SHARED_FROM, None, NOW));
        for group in 1..=MAX_GROUPS as u16 {
            let id = peer(&mut served, group, 1);
            assert!(served.charge(id, 1_000 + u64::from(group), None, NOW));
            assert_eq!(served.groups.len(), MAX_GROUPS.min(usize::from(group) + 1));
        }
        assert!(!served.charge(big, 1, None, NOW));
        let known = |group: u16| {
            let ip = Ipv4Addr::from(u32::from(group) << 16);
            served.groups.contains_key(&Group::of(ip.into()))
        };
        assert_eq!(
            [0, 1, 2, MAX_GROUPS as u16].map(known),
            [true, false, true, true]
        );
    }

    #[test]
    fn a_closed_connection_is_forgotten() {
        let mut served = Served::new(Duration::ZERO);
        let id = peer(&mut served, 1, 1);
        served.closed(id);
        assert!(served.peers.is_empty());
    }
}
