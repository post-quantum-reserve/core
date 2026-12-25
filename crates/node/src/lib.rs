//! Testnet v0 node prototype (#86). So far it holds four parts, and the last two are not connected
//! to the others yet:
//!
//! - block storage: the append-only [`archive`] that is the lasting copy of every block, the
//!   disposable [`index`] of unspent outputs, and the [`chain`] store that keeps the two in step;
//! - the block rules that need no coins, in [`rules`]: they answer the store through
//!   [`chain::ChainRules`]. With them, [`template`] checks a block before it is mined;
//! - the peer-to-peer protocol, in [`p2p`]: a node finds and keeps peers and syncs headers, but
//!   no blocks yet;
//! - the order of waiting transactions by what they pay, in [`pool`].
//!
//! Status: Rust-only prototype. No live node may use [`rules`] before its rules pass
//! `ARCHITECTURE.md` §8. The rules about coins and signatures are missing: [`rules::SpendRules`]
//! is the place for them, and only tests fill it. Blocks are opaque bytes to the storage. The
//! messages decode them with [`core_types::codec`], which is also a prototype until it is admitted.
#![forbid(unsafe_code)]

pub mod archive;
pub mod chain;
pub mod crc32c;
pub mod error;
pub mod fs;
pub mod index;
pub mod p2p;
pub mod pool;
pub mod redb_index;
pub mod rules;
pub mod template;
