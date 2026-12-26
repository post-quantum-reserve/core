//! Testnet v0 node prototype (#86). It holds four parts, which `crates/node-cli` joins into a program:
//!
//! - block storage: the append-only [`archive`] that is the lasting copy of every block, the
//!   disposable [`index`] of unspent outputs, and the [`chain`] store that keeps the two in step;
//! - the block rules, in [`rules`] and, for coins and signatures, in [`spending`]: they answer the
//!   store through [`chain::ChainRules`]. With them, [`template`] checks a block before it is mined.
//!   [`genesis`] derives a network's first block and opens its store only if the ID is the expected one;
//! - the peer-to-peer protocol, in [`p2p`]: a node finds and keeps peers, syncs headers and blocks
//!   and passes on transactions. [`header_rules`] answers it which headers are valid;
//! - the transactions that wait for a block: [`pool`] orders them by what they pay, and [`mempool`]
//!   checks them and follows the chain.
//!
//! Status: Rust-only prototype. No live node may use [`rules`] or [`spending`] before their rules
//! pass `ARCHITECTURE.md` §8. Blocks are opaque bytes to the storage. The messages decode them with
//! [`core_types::codec`], which is also a prototype until it is admitted.
#![forbid(unsafe_code)]

pub mod archive;
pub mod chain;
pub mod crc32c;
pub mod error;
pub mod fs;
pub mod genesis;
pub mod header_rules;
pub mod index;
pub mod mempool;
pub mod p2p;
pub mod pool;
pub mod redb_index;
pub mod rules;
pub mod saved;
pub mod spending;
pub mod template;
