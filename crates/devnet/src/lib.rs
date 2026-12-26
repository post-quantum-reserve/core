//! A local test network: one node with trivially easy proof of work, for trying out miners and
//! wallets. `docs/node-rpc.md` §5 says how to run it.
//!
//! **For tests only.** Its rules are the node's own. Coins on this network have no value.
#![forbid(unsafe_code)]

pub mod genesis;
pub mod launch;
pub mod rules;
