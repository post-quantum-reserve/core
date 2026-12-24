//! What the connections and the choice of peers both need to know about a peer
//! (`docs/p2p-wire.md` §§10.1 and 11). Times are readings of one monotonic clock.

use core_types::chainwork::ChainWork;
use std::net::IpAddr;
use std::time::Duration;

/// One connection of this process. Never used twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub u64);

/// Addresses that one operator probably controls together: an IPv4 /16 or an IPv6 /32.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Group {
    V4([u8; 2]),
    V6([u8; 4]),
}

impl Group {
    pub fn of(ip: IpAddr) -> Self {
        // An IPv4 peer of a socket that listens on both shows up as `::ffff:a.b.c.d`.
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                let [a, b, _, _] = v4.octets();
                Group::V4([a, b])
            }
            IpAddr::V6(v6) => {
                let [a, b, c, d, ..] = v6.octets();
                Group::V6([a, b, c, d])
            }
        }
    }
}

/// Outbound connections of each kind (G2).
pub const MAX_FULL: usize = 8;
pub const MAX_BLOCK_ONLY: usize = 2;
pub const MAX_TEMPORARY: usize = 1;

/// What an outbound connection is for (G2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outbound {
    /// One of eight that carry everything.
    Full,
    /// One of two that carry only blocks.
    BlockOnly,
    /// The extra one, which only finds out whether the others hide something.
    Temporary,
}

/// How the chain of a peer compares with the blocks that this node has validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// The peer has not answered yet.
    Waiting,
    /// It is sending a long chain.
    Syncing,
    /// Its chain does not have more work.
    Nothing,
    /// It has more work, this much. The node lacks this many of its blocks.
    Ahead(usize, ChainWork),
}

impl Outbound {
    /// How many connections of this kind a node may have.
    pub fn places(self) -> usize {
        match self {
            Outbound::Full => MAX_FULL,
            Outbound::BlockOnly => MAX_BLOCK_ONLY,
            Outbound::Temporary => MAX_TEMPORARY,
        }
    }
}

/// An inbound peer that has finished its handshake, for the choice of whom to drop (G1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundPeer {
    pub id: PeerId,
    pub group: Group,
    /// See [`Newcomer::crowding`].
    pub crowding: u64,
    /// When the connection came.
    pub arrived: Duration,
    /// When the handshake ended.
    pub connected: Duration,
    /// Shortest time from a `ping` to its `pong`.
    pub lowest_ping: Option<Duration>,
    /// When it last delivered a block, or a transaction, that this node could use.
    pub last_block: Option<Duration>,
    pub last_tx: Option<Duration>,
}

/// An inbound connection that holds one of the few places for new ones: during its handshake (G3),
/// and in the first minute after it (G1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Newcomer {
    pub id: PeerId,
    /// How many others came lately from where it comes from, when it arrived
    /// ([`super::budget::Ledger::crowding`]).
    pub crowding: u64,
    /// When it came. The end of the handshake changes nothing, else somebody could wait with it
    /// until an honest node comes.
    pub arrived: Duration,
}

/// Which newcomer goes when there is one too many (§11.3): the one with the highest crowding times
/// the seconds since it came, the current one included. Between equals, the last to come.
///
/// Without the time, somebody who has come once from each of a few hundred addresses could hold all
/// places against everyone from a busy network. Without the crowding, nobody could stay longer than
/// a flood takes to fill the places once. If the first of equals went, an attacker could wait until
/// an honest node comes, and push it out with as many new addresses as there are places.
pub fn most_served(newcomers: impl Iterator<Item = Newcomer>, now: Duration) -> Option<PeerId> {
    let served = |n: &Newcomer| {
        let seconds = now.saturating_sub(n.arrived).as_secs() + 1;
        (n.crowding.saturating_mul(seconds), n.arrived, n.id)
    };
    newcomers.max_by_key(served).map(|n| n.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups() {
        let of = |ip: &str| Group::of(ip.parse().unwrap());
        assert_eq!(of("203.0.113.9"), Group::V4([203, 0]));
        assert_eq!(of("::ffff:203.0.113.9"), of("203.0.7.1"));
        assert_ne!(of("203.1.113.9"), of("203.0.113.9"));
        assert_eq!(of("2001:db8:1::1"), Group::V6([0x20, 1, 0x0d, 0xb8]));
        assert_ne!(of("2001:db9::1"), of("2001:db8::1"));
    }

    #[test]
    fn who_has_had_the_most() {
        let goes = |list: &[(u64, u64)]| {
            let list = list
                .iter()
                .enumerate()
                .map(|(id, (crowding, arrived))| Newcomer {
                    id: PeerId(id as u64),
                    crowding: *crowding,
                    arrived: Duration::from_millis(*arrived),
                });
            most_served(list, Duration::from_secs(10)).map(|id| id.0)
        };
        assert_eq!(goes(&[]), None);
        // 10 s ago is the 11th second, and 2 times 6 is more than that.
        assert_eq!(goes(&[(1, 0), (2, 5_000), (3, 7_500)]), Some(1));
        assert_eq!(goes(&[(1, 0), (2, 5_001), (3, 7_500)]), Some(0));
        // 5 times 2 is the same as 1 times 10. The last to come goes, wherever it stands.
        assert_eq!(goes(&[(5, 8_500), (1, 500)]), Some(0));
        assert_eq!(goes(&[(1, 500), (5, 8_500)]), Some(1));
        // One that has just come is not safe.
        assert_eq!(goes(&[(1, 9_001), (1, 10_000)]), Some(1));
        assert_eq!(goes(&[(1, 9_000), (1, 10_000)]), Some(0));
        // They came at the same time, so the higher ID is the later one.
        assert_eq!(goes(&[(1, 9_500), (1, 9_500)]), Some(1));
        assert_eq!(goes(&[(1, 0), (u64::MAX, 0)]), Some(1));
    }
}
