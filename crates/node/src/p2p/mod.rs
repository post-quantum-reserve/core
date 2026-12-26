//! Peer-to-peer protocol, version 1: frames, messages, the handshake and the rule that a peer
//! may only send what was asked for (`docs/p2p-wire.md` §§4 to 10).
//!
//! Status: prototype, and no part of consensus. A [`Violation`] is a reason to disconnect a
//! peer, never a reason to call a block or transaction invalid.
//!
//! The parts, from the bytes up:
//!
//! - [`frame`] and [`message`]: the encoding. [`message::Message::decode`] allocates at most
//!   [`message::decoded_bytes_bound`].
//! - [`handshake`] and [`session`]: which messages a peer may send now, and by when it has to
//!   answer. A caller handles the frames of a connection one at a time: it passes a message to
//!   [`session::Session::receive`] before it gives the header of the next frame to
//!   [`session::Session::check_frame`]. Otherwise it would refuse the second of two right answers.
//! - [`budget`] and [`memory`]: what peers share.
//! - [`connection`]: one connection as a state machine, without a socket or a clock.
//! - [`network`]: the sockets and threads. A [`network::Handler`] decides what the messages mean.
//! - [`finder`] and [`table`]: which peers to connect to, and their addresses. They use no socket
//!   and no clock.
//! - [`headers`] and [`sync`]: the stored headers, and how they are fetched. They use no socket and
//!   no clock either. [`header_store`] is the database of the headers.
//! - [`blocks`]: which blocks to request, from whom and when. It uses no socket, file or clock.
//! - [`compact`]: new blocks in compact form, those this node sends and those it rebuilds.
//! - [`storage`]: the block store as the peers see it, and the disk for blocks without a parent.
//! - [`served`]: how much inbound peers get in a day.
//! - [`peers`]: the types that all sides share.
//! - [`service`]: joins the connections with the choice of peers, header sync and block sync.
//!
//! Implemented limits of document §11: C1 to C14, C18 to C20, C22 to C24, G1 to G14, G20,
//! G21 and G24 to G31. The others belong to the relay of transactions.

pub mod blocks;
pub mod budget;
pub mod compact;
pub mod connection;
pub mod finder;
pub mod frame;
pub mod handshake;
pub mod header_store;
pub mod headers;
pub mod memory;
pub mod message;
pub mod network;
pub mod peers;
pub mod relay;
pub mod served;
pub mod service;
pub mod session;
pub mod storage;
pub mod sync;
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
    /// A locator without any ID of this node's chain, not even genesis.
    UnknownLocator,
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
