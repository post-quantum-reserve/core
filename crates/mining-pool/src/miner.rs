//! A small miner for the local test network. It checks what the pool asks it to work on.
//!
//! It gives up after a fixed number of hashes, so it is of no use as a real miner (`AGENTS.md` §3
//! item 5).

use crate::job::Work;
use crate::journal::parse;
use crate::ledger::{Entry, HeaderRest};
use crate::pool::Accepted;
use crate::share::{nonce, share_target, tail, Tail};
use core_types::block::pow_hash;
use core_types::codec::{block_id, BlockHeader};
use core_types::u256::U256;
use core_types::Hash32;
use node::rules::{blake3, sha3};
use node_rpc::client::{call, CallError};
use node_rpc::hex::Hex;
use serde::de::IgnoredAny;
use serde_json::json;
use std::collections::BTreeSet;
use std::net::SocketAddr;

/// Hashes for one share. The test network needs 15 for a whole block.
const TRIES: u64 = 100_000;

pub struct Miner {
    pub pool: SocketAddr,
    /// The miner's own node. If it is set, the miner works only on blocks that this node has.
    pub node: Option<SocketAddr>,
    pub payee: Hash32,
    /// The level to work at, if the target allows it. A lower one gives fewer and larger shares.
    pub level: u8,
    /// Different for each machine that works for the same payee.
    pub machine: [u8; 7],
    /// The block that the last job was on.
    pub parent: Hash32,
    /// The last share's block, if it solved one.
    pub solved: Option<Hash32>,
    counter: u64,
    /// What the pool asked for and accepted. [`Miner::check_log`] looks for it.
    jobs: BTreeSet<(u32, HeaderRest)>,
    shares: BTreeSet<(u32, Tail)>,
}

impl Miner {
    pub fn new(pool: SocketAddr, payee: Hash32, level: u8, machine: [u8; 7]) -> Self {
        Miner {
            pool,
            node: None,
            payee,
            level,
            machine,
            parent: [0; 32],
            solved: None,
            counter: 0,
            jobs: BTreeSet::new(),
            shares: BTreeSet::new(),
        }
    }

    /// The latest job, and why this miner should not work on it, if so.
    pub fn work(&self) -> Result<Work, CallError> {
        let params = json!({ "locking_digest": Hex(self.payee) });
        call(self.pool, "getwork", params)
    }

    /// Gets a job, finds one share for it and sends it.
    pub fn step(&mut self) -> Result<Accepted, String> {
        let work = self.work().map_err(|e| e.to_string())?;
        let checked = work
            .check()
            .map_err(|e| format!("the pool's job is wrong: {e}"))?;
        self.parent = checked.header.prev_hash;
        self.solved = None;
        if !self.parent_known()? {
            return Err("the pool's job is on a block that your node does not have".into());
        }
        let found = self.search(&checked.header, &checked.target);
        let nonce = found.ok_or("the target is too hard for this test miner")?;
        let mut header = checked.header;
        header.nonce = nonce;
        let hash = pow_hash(&sha3, &blake3, &header);
        let solves = U256::from_be_bytes(&hash) <= checked.target;
        self.solved = solves.then(|| block_id(&sha3, &header));
        // A pool could give out two jobs under one number, so both are kept.
        self.jobs.insert((work.job, work.header.0));
        let share = json!({
            "job": work.job,
            "locking_digest": Hex(self.payee),
            "nonce": Hex(nonce),
        });
        let accepted = call(self.pool, "submitshare", share).map_err(|e| e.to_string())?;
        self.shares
            .insert((work.job, std::array::from_fn(|i| nonce[16 + i])));
        Ok(accepted)
    }

    /// Whether the job is on a block of the miner's own chain. A pool could otherwise keep a block
    /// back and give out jobs on it. Each refusal would look late, and nobody could check yet what
    /// the jobs pay.
    fn parent_known(&self) -> Result<bool, String> {
        self.in_chain(&self.parent)
    }

    /// Whether a block is in the chain of the miner's own node. Without a node, nobody can say no.
    pub fn in_chain(&self, block: &Hash32) -> Result<bool, String> {
        let Some(node) = self.node else {
            return Ok(true);
        };
        let params = json!({ "block_id": Hex(*block) });
        let work: Option<IgnoredAny> =
            call(node, "getworkabove", params).map_err(|e| e.to_string())?;
        Ok(work.is_some())
    }

    /// Whether the pool's log has every job that this miner worked on, and every share that was
    /// accepted. Only a miner can know this: a pool that hides a job hides what its block pays.
    pub fn check_log(&self, log: &str) -> Result<(), String> {
        if log.is_empty() {
            return Err("the pool's log is empty".into());
        }
        let (mut jobs, mut shares) = (self.jobs.clone(), self.shares.clone());
        let (mut number, mut payees) = (0, Vec::new());
        for line in log.lines() {
            match parse(line).map_err(|e| format!("the pool's log: {e}"))? {
                Entry::Miner(payee) => payees.push(payee.0),
                Entry::Job { header, .. } => {
                    jobs.remove(&(number, header.0));
                    number += 1;
                }
                Entry::Share(job, miner, tail) => {
                    if payees.get(miner as usize) == Some(&self.payee) {
                        shares.remove(&(job, tail.0));
                    }
                }
                Entry::Pool { .. } | Entry::Block { .. } => {}
            }
        }
        if jobs.is_empty() && shares.is_empty() {
            return Ok(());
        }
        let (jobs, shares) = (jobs.len(), shares.len());
        Err(format!(
            "the pool's log lacks {jobs} job(s) and {shares} share(s) of this miner"
        ))
    }

    /// The next nonce that is good enough at this miner's level.
    pub fn search(&mut self, header: &BlockHeader, target: &U256) -> Option<Hash32> {
        let mut levels = (0..=self.level).rev();
        let (level, goal) = levels.find_map(|n| Some((n, share_target(target, n)?)))?;
        let mut header = header.clone();
        for _ in 0..TRIES {
            header.nonce = nonce(&self.payee, &tail(level, self.machine, self.counter));
            self.counter += 1;
            if U256::from_be_bytes(&pow_hash(&sha3, &blake3, &header)) <= goal {
                return Some(header.nonce);
            }
        }
        None
    }
}
