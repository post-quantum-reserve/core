//! Storage errors.

use crate::archive::Position;
use std::fmt;
use std::io;

/// Why a storage call failed.
///
/// Every variant is a local failure and says nothing about whether a block is valid. A block hit
/// by one must stay retryable: it must never be cached as invalid, and no peer may be penalised
/// for it (`rfcs/specs/wave2-tier1-consensus.md` §3.4).
#[derive(Debug)]
pub enum StoreError {
    /// The operating system reported an error.
    Io(io::Error),
    /// Stored data is damaged in a way an interrupted write cannot explain. Nothing was changed.
    Corrupt { at: Position, reason: &'static str },
    /// The archive or index belongs to a network with another genesis ID.
    WrongNetwork { found: [u8; 32] },
    /// The index contradicts itself or the archive. Delete it, and opening rebuilds it.
    IndexCorrupt(&'static str),
    /// The database behind the index failed. Its own error type stays hidden, because nothing
    /// outside the adapter may depend on it.
    Database(Box<dyn std::error::Error + Send + Sync>),
    /// The data was written in a format this version does not read.
    UnsupportedVersion { at: Position, version: u32 },
    /// The block is empty or longer than [`crate::archive::MAX_BLOCK_BYTES`].
    BlockSize { bytes: usize },
    /// An earlier storage operation failed. After a failed write it is unknown what is on disk,
    /// and the database refuses all work after a failed read too. Reopen the store to recover.
    NeedsReopen,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Io(e) => write!(f, "storage I/O error: {e}"),
            StoreError::Corrupt { at, reason } => write!(f, "corrupt storage at {at}: {reason}"),
            StoreError::IndexCorrupt(reason) => write!(f, "corrupt index: {reason}"),
            StoreError::Database(e) => write!(f, "index database error: {e}"),
            StoreError::WrongNetwork { found } => {
                write!(f, "the store belongs to the network with genesis ID ")?;
                found.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
            }
            StoreError::UnsupportedVersion { at, version } => {
                write!(f, "unsupported format version {version} at {at}")
            }
            StoreError::BlockSize { bytes } => write!(f, "cannot store a block of {bytes} bytes"),
            StoreError::NeedsReopen => {
                write!(f, "an earlier storage operation failed; reopen the store")
            }
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            StoreError::Io(e) => Some(e),
            StoreError::Database(e) => Some(e.as_ref()),
            _ => None,
        }
    }
}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        StoreError::Io(e)
    }
}
