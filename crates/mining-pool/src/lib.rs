//! A mining pool that never holds miners' coins (#95). `docs/mining-pool.md` is its design.
//!
//! | Module | What it does |
//! | --- | --- |
//! | [`share`] | Whose work a nonce is, and how much |
//! | [`book`] | What each miner has earned, and how the reward of a block is split |
//! | [`ledger`] | The public log of all work, checked entry by entry |
//! | [`journal`] | The log's file |
//! | [`job`] | The block to mine: built by the pool, checked by the miner |
//! | [`pool`] | The pool itself, between its miners and its node |
//! | [`miner`] | A small miner for the test network |
//! | [`audit`] | Checks a pool's log against the chain, without trusting the pool |
//!
//! Nothing here is a consensus rule.
//!
//! Status: prototype for the local test network. Miners on other computers cannot reach it yet.
#![forbid(unsafe_code)]

pub mod audit;
pub mod book;
pub mod job;
pub mod journal;
pub mod ledger;
pub mod miner;
pub mod pool;
pub mod share;
