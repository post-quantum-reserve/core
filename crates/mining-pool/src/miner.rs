//! A small miner for the local test network. It checks what the pool asks it to work on.
//!
//! It gives up after a fixed number of hashes, so it is of no use as a real miner (`AGENTS.md` §3
//! item 5).

use crate::job::{Checked, Work};
use crate::journal::parse;
use crate::ledger::{Entry, HeaderRest};
use crate::pool::Accepted;
use crate::share::{nonce, share_target, tail, Tail};
use core_types::block::pow_hash;
use core_types::codec::{block_id, Block, BlockHeader, Wire};
use core_types::u256::U256;
use core_types::Hash32;
use node::rules::{blake3, sha3};
use node_rpc::client::{call, CallError};
use node_rpc::hex::Hex;
use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// How long a miner waits in all for jobs on its own tip: this, and half of the time it has run. On
/// the local network blocks come so fast that an honest pool's jobs are often behind for a moment.
const PATIENCE: Duration = Duration::from_secs(5);

/// Between two questions for a better job.
const PAUSE: Duration = Duration::from_millis(5);

/// How many shares a pool can refuse as too late: this many, and one in five of all. A pool that waits
/// for the next block with its answers, to refuse more, loses its miners.
const LATE: usize = 5;
const LATE_PART: usize = 5;

/// Seconds that a job's time can be ahead of the miner's node. All nodes refuse 900.
const AHEAD: u64 = 60;

/// Hashes for one share. The test network needs 15 for a whole block.
const TRIES: u64 = 100_000;

#[derive(Deserialize)]
struct ChainInfo {
    tip: Hex<Hash32>,
}

#[derive(Deserialize)]
struct Template {
    block: Hex<Vec<u8>>,
}

#[derive(Deserialize)]
struct CheckedBlock {
    valid: bool,
}

#[derive(Deserialize)]
struct Submitted {
    status: String,
}

fn tip(node: SocketAddr) -> Result<Hash32, String> {
    let info: Result<ChainInfo, _> = call(node, "getchaininfo", json!({}));
    info.map(|info| info.tip.0).map_err(|e| e.to_string())
}

fn send(node: SocketAddr, block: &Block) -> Result<(), String> {
    let params = json!({ "block": Hex(block.encode()) });
    let sent: Submitted = call(node, "submitblock", params).map_err(|e| e.to_string())?;
    // Another block can have come first.
    if ["active", "side_branch"].contains(&sent.status.as_str()) {
        return Ok(());
    }
    Err(format!(
        "your node did not take a solved block: {}",
        sent.status
    ))
}

pub struct Miner {
    pub pool: SocketAddr,
    /// The miner's own node. If it is set, the miner works only on blocks that this node would take
    /// next, and sends it each one that it solves. So a pool cannot keep them out of the chain.
    pub node: Option<SocketAddr>,
    pub payee: Hash32,
    /// The level to work at, if the target allows it. A lower one gives fewer and larger shares.
    pub level: u8,
    /// Different for each machine that works for the same payee.
    pub machine: [u8; 7],
    /// The block that the last job was on.
    pub parent: Hash32,
    counter: u64,
    /// The last job that the miner's node accepted.
    good: Option<(HeaderRest, Block)>,
    started: Option<Instant>,
    /// The time without a job on the tip, and all other time that the pool took to answer.
    idle: Duration,
    answers: Duration,
    /// Shares that were sent, and those that the pool called too late.
    pub sent: usize,
    pub late: usize,
    /// Solved blocks whose shares the pool did not accept.
    refused: Vec<(Hash32, (u32, Tail))>,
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
            counter: 0,
            good: None,
            started: None,
            idle: Duration::ZERO,
            answers: Duration::ZERO,
            sent: 0,
            late: 0,
            refused: Vec::new(),
            jobs: BTreeSet::new(),
            shares: BTreeSet::new(),
        }
    }

    /// The pool's latest job.
    pub fn work(&self) -> Result<Work, CallError> {
        let params = json!({ "locking_digest": Hex(self.payee) });
        call(self.pool, "getwork", params)
    }

    /// Gets a job, finds one share for it and sends it. If the share solves the block, the miner's
    /// own node gets the block at the same time, whatever the pool does.
    pub fn step(&mut self) -> Result<Accepted, String> {
        let (work, checked, block) = self.job()?;
        let found = self.search(&checked.header, &checked.target);
        let nonce = found.ok_or("the target is too hard for this test miner")?;
        let mut header = checked.header;
        header.nonce = nonce;
        let hash = pow_hash(&sha3, &blake3, &header);
        let solves = U256::from_be_bytes(&hash) <= checked.target;
        // A pool could give out two jobs under one number, so both are kept.
        self.jobs.insert((work.job, work.header.0));
        let share = json!({
            "job": work.job,
            "locking_digest": Hex(self.payee),
            "nonce": Hex(nonce),
        });
        let own = self.node.zip(block).filter(|_| solves);
        let asked = Instant::now();
        let (sent, accepted) = std::thread::scope(|scope| {
            let sent = own.map(|(node, mut block)| {
                block.header.nonce = nonce;
                scope.spawn(move || send(node, &block))
            });
            let accepted = call(self.pool, "submitshare", share).map_err(|e| e.to_string());
            let failed = |_| Err("your node did not get a solved block".to_owned());
            let sent = sent.map_or(Ok(()), |sent| sent.join().unwrap_or_else(failed));
            (sent, accepted)
        });
        self.answers += asked.elapsed();
        self.sent += 1;
        let share = (work.job, std::array::from_fn(|i| nonce[16 + i]));
        if accepted.is_ok() {
            self.shares.insert(share);
            sent?;
            return accepted;
        }
        if solves {
            self.refused.push((block_id(&sha3, &header), share));
        }
        sent?;
        self.late += usize::from(accepted.as_ref().is_err_and(|e| e.contains("out of date")));
        accepted
    }

    /// Whether the pool refused so many shares as too late that it is no accident.
    pub fn too_many_late(&self) -> bool {
        self.late > LATE + self.sent / LATE_PART
    }

    /// How long this miner has waited for the pool. Not a fault by itself: a real miner goes on
    /// working while an answer is on its way.
    pub fn waited(&self) -> Duration {
        self.idle + self.answers
    }

    /// A job to work on. With a node, it is one whose block this node would take next. The miner asks
    /// again for a while if the pool's jobs are on another block than the tip.
    fn job(&mut self) -> Result<(Work, Checked, Option<Block>), String> {
        self.started.get_or_insert_with(Instant::now);
        loop {
            let (asked, answers) = (Instant::now(), self.answers);
            let work = self.work().map_err(|e| e.to_string())?;
            self.answers += asked.elapsed();
            let checked = work
                .check()
                .map_err(|e| format!("the pool's job is wrong: {e}"))?;
            self.parent = checked.header.prev_hash;
            let Some(node) = self.node else {
                return Ok((work, checked, None));
            };
            if let Some(block) = self.accepted_by(node, &work, checked.header.timestamp.get())? {
                return Ok((work, checked, Some(block)));
            }
            std::thread::sleep(PAUSE);
            // All of it, also the answers.
            self.answers = answers;
            self.idle += asked.elapsed();
            let run = self.started.map_or(Duration::ZERO, |at| at.elapsed());
            if self.idle > PATIENCE + run / 2 {
                return Err("the pool's jobs are too often not on the tip of your node".into());
            }
        }
    }

    /// The job's whole block, if the miner's node would take it next. `None` if it is on another
    /// block than the node's tip, or if the pool has a newer job. The node checks what the header
    /// does not show: the difficulty, the transactions and the reward.
    fn accepted_by(
        &mut self,
        node: SocketAddr,
        work: &Work,
        time: u64,
    ) -> Result<Option<Block>, String> {
        let failed = |e: CallError| e.to_string();
        if tip(node)? != self.parent {
            return Ok(None);
        }
        if let Some((_, block)) = self.good.as_ref().filter(|good| good.0 == work.header.0) {
            return Ok(Some(block.clone()));
        }
        let params = json!({ "job": work.job });
        let asked = Instant::now();
        let whole: Option<Hex<Vec<u8>>> =
            call(self.pool, "getworkblock", params).map_err(failed)?;
        self.answers += asked.elapsed();
        let Some(whole) = whole else {
            return Ok(None);
        };
        if whole.0.get(32..144) != Some(&work.header.0[..]) {
            return Err("the pool's block is not the one of its job".into());
        }
        let block = Block::decode(&whole.0).map_err(|_| "the pool's block does not decode")?;
        let params = json!({ "locking_digest": Hex(self.payee) });
        let own: Template = call(node, "getblocktemplate", params).map_err(failed)?;
        let own = Block::decode(&own.block.0).map_err(|_| "your node's block does not decode")?;
        // The check does not look at the clock, and a block from the future is refused at first.
        if time > own.header.timestamp.get().saturating_add(AHEAD) {
            return Err("the time of the pool's job is ahead of your node's".into());
        }
        let params = json!({ "block": whole });
        let checked: CheckedBlock = call(node, "checktemplate", params).map_err(failed)?;
        if !checked.valid {
            if tip(node)? != self.parent {
                return Ok(None);
            }
            return Err("your node refuses the block of the pool's job".into());
        }
        self.good = Some((work.header.0, block.clone()));
        Ok(Some(block))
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
    /// Gives the solved blocks whose shares are not in the log.
    pub fn check_log(&self, log: &str) -> Result<Vec<Hash32>, String> {
        if log.is_empty() {
            return Err("the pool's log is empty".into());
        }
        let (mut jobs, mut shares) = (self.jobs.clone(), self.shares.clone());
        let mut refused = self.refused.clone();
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
                        refused.retain(|(_, share)| *share != (job, tail.0));
                    }
                }
                Entry::Pool { .. } | Entry::Block { .. } => {}
            }
        }
        if jobs.is_empty() && shares.is_empty() {
            return Ok(refused.into_iter().map(|(block, _)| block).collect());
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
