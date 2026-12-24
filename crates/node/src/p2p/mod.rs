//! Peer-to-peer protocol, version 1: frames, messages, the handshake and the rule that a peer
//! may only send what was asked for (`docs/p2p-wire.md` §§4 to 10).
//!
//! Status: prototype, and no part of consensus. A [`Violation`] is a reason to disconnect a
//! peer, never a reason to call a block or transaction invalid.
//!
//! [`finder`] and [`table`] choose the peers and keep their addresses.
//!
//! Nothing here opens a socket, reads a clock or keeps a memory budget. The caller:
//!
//! 1. reads [`frame::HEADER_BYTES`] and passes them to [`frame::FrameHeader::parse`];
//! 2. asks [`handshake::Handshake::check_frame`] or [`session::Session::check_frame`] whether
//!    the peer may send that frame now, **before** it reserves memory for the payload;
//! 3. reads the payload within [`frame::deadline`] and calls [`frame::FrameHeader::verify`];
//! 4. decodes it with [`message::Message::decode`], which allocates at most
//!    [`message::decoded_bytes_bound`];
//! 5. passes the message to the handshake or the session.
//!
//! The limits of document §11 that need a clock, a budget or a view of all peers are not here
//! yet: C3, C4, C6 to C8, C11, C13, C15 to C23 and the G table except G2, G20, G27 and G30.

pub mod finder;
pub mod frame;
pub mod handshake;
pub mod message;
pub mod peers;
pub mod session;
pub mod table;

use message::Malformed;
use std::fmt;

/// Why a peer has to be disconnected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Violation {
    /// The frame does not start with this network's magic.
    WrongMagic,
    /// The payload is longer than its type allows in the current state.
    TooLong,
    /// The checksum does not match, so the stream can no longer be trusted.
    Checksum,
    /// The payload does not decode.
    Malformed(Malformed),
    /// A message that is not allowed in this phase of the connection.
    Unexpected,
    /// The peer is on a network with another genesis ID.
    WrongNetwork,
    /// The two nodes have no protocol version in common.
    NoCommonVersion,
    /// The peer is this node itself.
    SelfConnection,
    /// A `feature` ID was sent twice.
    RepeatedFeature,
    /// More than [`handshake::MAX_FEATURES`] `feature` frames.
    TooManyFeatures,
    /// Data that only an answer or a selected peer may carry, and nobody asked for it.
    Unasked,
    /// An answer to a request that is outstanding, but not the oldest one.
    OutOfOrder,
    /// A `headers` answer that does not follow any ID of the locator.
    NotOnLocator,
    /// A `blocktxn` with another number of transactions than requested.
    WrongCount,
}

impl From<Malformed> for Violation {
    fn from(e: Malformed) -> Self {
        Violation::Malformed(e)
    }
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "peer broke the protocol: {self:?}")
    }
}

impl std::error::Error for Violation {}
