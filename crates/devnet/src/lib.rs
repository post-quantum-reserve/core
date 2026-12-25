//! A local test network: one node with trivially easy proof of work, for trying out miners and
//! wallets. `docs/node-rpc.md` §5 says how to run it.
//!
//! **For tests only.** Its spending rules are [`rules::StandInSpending`], because the real ones are
//! not admitted yet (`ARCHITECTURE.md` §8). They follow the same specification, but nobody has
//! proved them or reviewed them for more than this. Coins on this network have no value.
#![forbid(unsafe_code)]

pub mod genesis;
pub mod rules;
