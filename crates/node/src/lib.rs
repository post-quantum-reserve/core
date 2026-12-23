//! Testnet v0 node prototype (#86). So far it holds block storage only: the append-only
//! [`archive`] that is the lasting copy of every block.
//!
//! Status: Rust-only prototype. Nothing here decides whether a block or transaction is valid, and
//! no consensus rule may be wired in before it passes `ARCHITECTURE.md` §8. Blocks are opaque
//! bytes to this crate, because the wire codec is not locked yet.
#![forbid(unsafe_code)]

pub mod archive;
pub mod crc32c;
pub mod error;
pub mod fs;
