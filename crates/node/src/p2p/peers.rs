//! What the connections and the choice of peers both need to know about a peer
//! (`docs/p2p-wire.md` §§10.1 and 11). Times are readings of one monotonic clock.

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
    /// It has more work, but the missing blocks may still be on their way to this node.
    Ahead,
    /// It has more work, and this node should have had a part of it long ago.
    Hidden,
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
    /// When the handshake ended.
    pub connected: Duration,
    /// Shortest time from a `ping` to its `pong`.
    pub lowest_ping: Option<Duration>,
    /// When it last delivered a block, or a transaction, that this node could use.
    pub last_block: Option<Duration>,
    pub last_tx: Option<Duration>,
}

#[cfg(test)]
mod tests {
    use super::Group;

    #[test]
    fn groups() {
        let of = |ip: &str| Group::of(ip.parse().unwrap());
        assert_eq!(of("203.0.113.9"), Group::V4([203, 0]));
        assert_eq!(of("::ffff:203.0.113.9"), of("203.0.7.1"));
        assert_ne!(of("203.1.113.9"), of("203.0.113.9"));
        assert_eq!(of("2001:db8:1::1"), Group::V6([0x20, 1, 0x0d, 0xb8]));
        assert_ne!(of("2001:db9::1"), of("2001:db8::1"));
    }
}
