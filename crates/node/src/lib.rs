//! Testnet v0 node prototype (#86). So far it holds block storage only: the append-only
//! [`archive`] that is the lasting copy of every block, the disposable [`index`] of unspent
//! outputs, and the [`chain`] store that keeps the two in step.
//!
//! Status: Rust-only prototype. Nothing here decides whether a block or transaction is valid or
//! which chain has the most work: [`chain::ChainRules`] is the interface for that, and no real
//! implementation may be wired in before its rules pass `ARCHITECTURE.md` §8. Blocks are opaque
//! bytes to this crate, because the wire codec is not locked yet.
#![forbid(unsafe_code)]

pub mod archive;
pub mod chain;
pub mod crc32c;
pub mod error;
pub mod fs;
pub mod index;
pub mod redb_index;
