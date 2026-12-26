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
//! | [`sign`] | The pool's key and name, for miners on other computers |
//! | [`wire`] | What a pool and those miners send each other |
//! | [`remote`] | The pool's side of these connections, and its limits |
//! | [`proxy`] | The miner's side: it checks what comes, and looks like a pool on the same computer |
//! | [`audit`] | Checks a pool's log against the chain, without trusting the pool |
//!
//! Nothing here is a consensus rule.
//!
//! Status: prototype for the local test network.
#![forbid(unsafe_code)]

pub mod audit;
pub mod book;
pub mod job;
pub mod journal;
pub mod ledger;
pub mod miner;
pub mod pool;
pub mod proxy;
pub mod remote;
pub mod share;
pub mod sign;
pub mod wire;
