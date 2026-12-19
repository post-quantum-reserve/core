//! What a chain source must answer, independent of the wire protocol, and the
//! errors a sync can end with.

use alloc::string::String;
use alloc::vec::Vec;

use crate::header::{Header, HeaderError};
use crate::Hash;

/// A history entry: a txid and the height the server claims for it. Height 0
/// or below means unconfirmed (Electrum uses 0 and −1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryItem {
    pub txid: Hash,
    pub height: i64,
}

/// An inclusion proof as the server sent it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleProof {
    pub pos: u32,
    pub branch: Vec<Hash>,
}

/// The queries a sync makes. Nothing a `Source` returns is trusted: headers,
/// transactions and proofs are all checked by the caller.
pub trait Source {
    /// The server's tip height and header.
    fn tip(&mut self) -> Result<(u64, Header), Error>;
    /// Up to `count` consecutive headers from `start`.
    fn headers(&mut self, start: u64, count: u32) -> Result<Vec<Header>, Error>;
    /// Every transaction the server says touches `script`.
    fn history(&mut self, script: &[u8]) -> Result<Vec<HistoryItem>, Error>;
    /// A full transaction by txid.
    fn transaction(&mut self, txid: &Hash) -> Result<Vec<u8>, Error>;
    /// The inclusion proof of `txid` in the block at `height`.
    fn merkle(&mut self, txid: &Hash, height: u64) -> Result<MerkleProof, Error>;
}

/// Evidence that the server's answer is false. Any of these ends the sync with
/// the earlier state kept, so the checker sees its age and HOLDs once it is too old.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// A header at this height broke a rule.
    Header(u64, HeaderError),
    /// The header at the checkpoint height does not have the pinned hash, or a
    /// header below it does not link to it.
    CheckpointMismatch,
    /// The server's chain forks below the checkpoint.
    ReorgBelowCheckpoint,
    /// The server's chain has no more work than the one already held.
    NotMoreWork,
    /// The tip header the server announced is not the last one it served.
    TipMismatch,
    /// A transaction does not hash to the txid it was asked for.
    TxidMismatch(Hash),
    /// A transaction does not parse.
    BadTransaction(Hash),
    /// A 64-byte transaction, which could pose as an inner Merkle node (CVE-2017-12842).
    SuspiciousTransaction(Hash),
    /// A Merkle proof does not lead to the block's root.
    BadMerkleProof(Hash),
    /// A claimed confirmation height above the tip.
    HeightAboveTip(Hash),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The connection failed or closed.
    Transport(String),
    /// A reply the protocol does not allow (bad JSON, wrong id, wrong shape).
    Protocol(String),
    /// The server answered with a JSON-RPC error.
    Server(String),
    /// The server's answer was checked and is false.
    Invalid(Invalid),
    /// A script has more history entries than the configured limit.
    HistoryTooLong,
    /// The server's tip is more than `chain::MAX_NEW_HEADERS` headers ahead
    /// of the held chain (a newer pinned checkpoint fixes an honest gap that
    /// large), or a backfill target is further below the store than that. A
    /// backfill keeps the headers it linked, so retrying goes deeper each time.
    TooManyHeaders,
    /// A transaction above `wallet::MAX_TX_BYTES`, or more than
    /// `Config::max_sync_bytes` of transactions in one sync.
    TooMuchData,
    /// The server's tip is older than the configured limit: it may be behind
    /// or withholding blocks.
    TipTooOld { tip_time: u64 },
    /// The server is on the held chain but behind its tip, so its history
    /// may lack the newest blocks' transactions. Nothing is changed; sync
    /// again later or with another server.
    ServerBehind { server_tip: Hash },
    /// The stored state cannot be decoded.
    Store(String),
}

impl From<Invalid> for Error {
    fn from(i: Invalid) -> Error {
        Error::Invalid(i)
    }
}
