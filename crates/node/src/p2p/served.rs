//! How much this node gives to its inbound peers in a day (`docs/p2p-wire.md` §11.2, G25).

use super::budget::Payer;
use super::finder::DAY;
use super::peers::{Group, PeerId};
use core_types::Hash32;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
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

    /// Counts an answer of this length, or returns `None` if the peer may not have it. `block` is
    /// the ID if the answer is a block. What was not sent has to go to [`Served::give_back`].
    fn charge(
        &mut self,
        id: PeerId,
        bytes: u64,
        block: Option<&Hash32>,
        now: Duration,
    ) -> Option<Counted> {
        let Some(ip) = self.peers.get(&id).copied() else {
            return Some(Counted::Nothing);
        };
        if now >= self.began + DAY {
            self.began = now;
            self.total = 0;
            self.groups.clear();
        }
        let pairs: usize = self.recent.values().map(HashSet::len).sum();
        let payer = Payer::of(ip);
        let recent = block.and_then(|id| Some((id, self.recent.get_mut(id)?)));
        if let Some((id, had)) = recent.filter(|_| pairs < MAX_PAIRS) {
            if had.insert(payer) {
                return Some(Counted::FirstCopy(*id, payer));
            }
        }
        let group = Group::of(ip);
        let used = self.groups.get(&group).copied().unwrap_or(0) + bytes;
        let share = match self.total {
            0..SHARED_FROM => u64::MAX,
            SHARED_FROM..DAY_TOTAL => GROUP_SHARE,
            _ => GROUP_LEAST,
        };
        if used > share {
            return None;
        }
        if self.groups.len() >= MAX_GROUPS && !self.groups.contains_key(&group) {
            let least = self.groups.iter().min_by_key(|(_, used)| **used);
            if let Some(least) = least.map(|(group, _)| *group) {
                self.groups.remove(&least);
            }
        }
        self.groups.insert(group, used);
        self.total += bytes;
        Some(Counted::Bytes {
            group,
            bytes,
            day: self.began,
        })
    }

    /// Only this much of a counted answer was sent.
    fn give_back(&mut self, counted: Counted, sent: u64) {
        match counted {
            Counted::Bytes { group, bytes, day } if day == self.began => {
                let unsent = bytes.saturating_sub(sent);
                self.total = self.total.saturating_sub(unsent);
                if let Some(used) = self.groups.get_mut(&group) {
                    *used = used.saturating_sub(unsent);
                }
            }
            // A part is as good as the whole, or a peer could get all but the end again and again.
            Counted::FirstCopy(id, payer) if sent == 0 => {
                if let Some(had) = self.recent.get_mut(&id) {
                    had.remove(&payer);
                }
            }
            _ => {}
        }
    }
}

/// How an answer was counted.
#[derive(Debug, Clone, Copy)]
enum Counted {
    /// Not at all, because the peer is outbound.
    Nothing,
    /// As the first copy of a recent block for this address.
    FirstCopy(Hash32, Payer),
    Bytes {
        group: Group,
        bytes: u64,
        /// When the day began in which it was counted.
        day: Duration,
    },
}

/// An answer that is counted. When this is dropped, what was not sent is given back. Otherwise peers
/// could use up G25 for everybody by leaving after each request.
pub struct Charge {
    served: Arc<Mutex<Served>>,
    counted: Counted,
    pub sent: u64,
}

impl Charge {
    /// `None` if the peer may not have an answer of this length. `block` is the ID if it is a block.
    pub fn new(
        served: &Arc<Mutex<Served>>,
        id: PeerId,
        bytes: u64,
        block: Option<&Hash32>,
        now: Duration,
    ) -> Option<Self> {
        let mut locked = served.lock().unwrap_or_else(PoisonError::into_inner);
        let counted = locked.charge(id, bytes, block, now)?;
        Some(Charge {
            served: served.clone(),
            counted,
            sent: 0,
        })
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        let mut served = self.served.lock().unwrap_or_else(PoisonError::into_inner);
        served.give_back(self.counted, self.sent);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const NOW: Duration = Duration::from_secs(5);

    impl Served {
        /// Sends the whole answer, if the peer may have it.
        fn may(&mut self, id: PeerId, bytes: u64, block: Option<&Hash32>, now: Duration) -> bool {
            self.charge(id, bytes, block, now).is_some()
        }
    }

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
        assert!(served.may(one, SHARED_FROM - 1, None, NOW));
        // One byte is left, and that is enough for one more answer.
        assert!(served.may(two, GIB, None, NOW));
        assert!(!served.may(one, 1, None, NOW));
        assert!(!served.may(two, 1, None, NOW));
        // An outbound peer is not counted.
        assert!(served.may(PeerId(9), DAY_TOTAL, None, NOW));
        // Others still get their share, to the byte.
        let other = peer(&mut served, 2, 1);
        assert!(served.may(other, 32 * GIB - 5, None, NOW));
        assert!(!served.may(other, 6, None, NOW));
        assert!(served.may(other, 5, None, NOW));
        assert!(!served.may(other, 1, None, NOW));
    }

    #[test]
    fn the_least_share_and_the_next_day() {
        let mut served = Served::new(Duration::ZERO);
        let big = peer(&mut served, 1, 1);
        assert!(served.may(big, SHARED_FROM, None, NOW));
        for group in 2..6 {
            let id = peer(&mut served, group, 1);
            assert!(served.may(id, 32 * GIB, None, NOW), "{group}");
        }
        // Now 256 GiB are used.
        let late = peer(&mut served, 6, 1);
        assert!(!served.may(late, GIB + 1, None, NOW));
        assert!(served.may(late, GIB, None, NOW));
        assert!(!served.may(late, 1, None, NOW));
        assert!(!served.may(late, 1, None, DAY - Duration::from_nanos(1)));
        assert!(served.may(late, 1, None, DAY));
        assert!(served.may(big, SHARED_FROM, None, DAY));
    }

    #[test]
    fn the_first_copy_of_a_recent_block_is_free() {
        let mut served = Served::new(Duration::ZERO);
        served.set_recent(&[block(1), block(2)]);
        let (one, same) = (peer(&mut served, 1, 1), PeerId(1 << 40));
        served.connected(same, Ipv4Addr::new(0, 1, 0, 1).into());
        assert!(served.may(one, SHARED_FROM, None, NOW));
        assert!(!served.may(one, 1, Some(&block(3)), NOW));
        assert!(served.may(one, GIB, Some(&block(1)), NOW));
        // The second copy counts, also on another connection of the address.
        assert!(!served.may(one, GIB, Some(&block(1)), NOW));
        assert!(!served.may(same, GIB, Some(&block(1)), NOW));
        assert!(served.may(same, GIB, Some(&block(2)), NOW));
        // A neighbour has its own.
        let next = peer(&mut served, 1, 2);
        assert!(served.may(next, GIB, Some(&block(1)), NOW));
        served.set_recent(&[block(2), block(3)]);
        assert!(!served.may(next, GIB, Some(&block(1)), NOW));
        assert!(!served.may(one, GIB, Some(&block(2)), NOW));
        assert!(served.may(one, GIB, Some(&block(3)), NOW));
    }

    /// Once the table is full, everything counts.
    #[test]
    fn how_many_copies_are_remembered() {
        let mut served = Served::new(Duration::ZERO);
        served.set_recent(&[block(1), block(2)]);
        let big = peer(&mut served, 1, 1);
        assert!(served.may(big, SHARED_FROM, None, NOW));
        let half = MAX_PAIRS as u128 / 2;
        for n in 0..half {
            let id = PeerId(1_000_000 + n as u64);
            served.connected(id, Ipv6Addr::from(0x2001 << 112 | n << 64).into());
            for block in [block(1), block(2)] {
                if n == half - 1 {
                    // The last pair that fits.
                    served.connected(id, Ipv4Addr::new(0, 1, 0, 9).into());
                }
                assert!(served.may(id, SHARED_FROM, Some(&block), NOW), "{n}");
            }
        }
        let one_more = peer(&mut served, 1, 2);
        assert!(!served.may(one_more, 1, Some(&block(1)), NOW));
        served.set_recent(&[block(2)]);
        assert!(served.may(one_more, 1, Some(&block(2)), NOW));
    }

    /// The group that used the least is forgotten, so a flood of groups does not free a big one.
    #[test]
    fn how_many_groups_are_counted() {
        let mut served = Served::new(Duration::ZERO);
        let big = peer(&mut served, 0, 1);
        assert!(served.may(big, SHARED_FROM, None, NOW));
        for group in 1..=MAX_GROUPS as u16 {
            let id = peer(&mut served, group, 1);
            assert!(served.may(id, 1_000 + u64::from(group), None, NOW));
            assert_eq!(served.groups.len(), MAX_GROUPS.min(usize::from(group) + 1));
        }
        assert!(!served.may(big, 1, None, NOW));
        let known = |group: u16| {
            let ip = Ipv4Addr::from(u32::from(group) << 16);
            served.groups.contains_key(&Group::of(ip.into()))
        };
        assert_eq!(
            [0, 1, 2, MAX_GROUPS as u16].map(known),
            [true, false, true, true]
        );
    }

    /// What a peer did not take is not counted.
    #[test]
    fn answers_that_were_cut_short() {
        let mut served = Served::new(Duration::ZERO);
        let id = peer(&mut served, 1, 1);
        assert!(served.may(id, SHARED_FROM - 120, None, NOW));
        let served = Arc::new(Mutex::new(served));
        let used = || {
            let served = served.lock().unwrap();
            (
                served.total,
                served.groups[&Group::of(Ipv4Addr::new(0, 1, 0, 1).into())],
            )
        };
        // The bytes counted while it is on its way, what is sent, and what stays counted.
        for (during, sent, after) in [(90, 0, 0), (90, 30, 30), (120, 90, 120)] {
            let mut charge = Charge::new(&served, id, 90, None, NOW).unwrap();
            assert_eq!(used(), [SHARED_FROM - 120 + during; 2].into());
            charge.sent = sent;
            drop(charge);
            assert_eq!(used(), [SHARED_FROM - 120 + after; 2].into());
        }
        assert!(Charge::new(&served, id, 1, None, NOW).is_none());
        // The next day has nothing to give back.
        let other = peer(&mut served.lock().unwrap(), 2, 1);
        let old = Charge::new(&served, other, 90, None, NOW).unwrap();
        let mut new = Charge::new(&served, id, 90, None, DAY).unwrap();
        drop(old);
        new.sent = 90;
        drop(new);
        assert_eq!(used(), (90, 90));
    }

    /// The first copy of a recent block stays free if nothing of it was sent.
    #[test]
    fn a_first_copy_that_was_not_sent() {
        let mut served = Served::new(Duration::ZERO);
        served.set_recent(&[block(1)]);
        let id = peer(&mut served, 1, 1);
        assert!(served.may(id, SHARED_FROM, None, NOW));
        let served = Arc::new(Mutex::new(served));
        let charge = || Charge::new(&served, id, GIB, Some(&block(1)), NOW);
        drop(charge().unwrap());
        charge().unwrap().sent = 1;
        assert!(charge().is_none());
    }

    #[test]
    fn a_closed_connection_is_forgotten() {
        let mut served = Served::new(Duration::ZERO);
        let id = peer(&mut served, 1, 1);
        served.closed(id);
        assert!(served.peers.is_empty());
    }
}
