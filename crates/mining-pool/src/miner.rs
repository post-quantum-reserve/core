//! A small miner for the local test network. It checks what the pool asks it to work on.
//!
//! It gives up after a fixed number of hashes, so it is of no use as a real miner (`AGENTS.md` §3
//! item 5).

use crate::job::{read_coinbase, Checked, Work};
use crate::journal::parse;
use crate::ledger::{Entry, HeaderRest};
use crate::pool::{Accepted, ParentBlock};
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
    height: u64,
    tip: Hex<Hash32>,
}

#[derive(Deserialize)]
struct BlockAt {
    block: Hex<Vec<u8>>,
}

/// Whether a block says that it is a job of this log. Anybody can write that into a block.
fn names(block: &Block, log: &Hash32) -> bool {
    let coinbase = block.txs.as_slice().first();
    let coinbase = coinbase.and_then(|tx| read_coinbase(tx.base()));
    coinbase.is_some_and(|(_, mark)| mark.log == *log)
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

fn info(node: SocketAddr) -> Result<ChainInfo, String> {
    call(node, "getchaininfo", json!({})).map_err(|e| e.to_string())
}

fn tip(node: SocketAddr) -> Result<Hash32, String> {
    info(node).map(|info| info.tip.0)
}

/// What the node says about a block. If it is preferred, it wins a tie.
fn submit(node: SocketAddr, block: &[u8], prefer: bool) -> Result<String, String> {
    let params = json!({ "block": Hex(block), "prefer": prefer });
    let sent: Result<Submitted, _> = call(node, "submitblock", params);
    sent.map(|sent| sent.status).map_err(|e| e.to_string())
}

fn send(node: SocketAddr, block: &Block) -> Result<(), String> {
    let status = submit(node, &block.encode(), false)?;
    // Another block can have come first.
    if ["active", "side_branch"].contains(&status.as_str()) {
        return Ok(());
    }
    Err(format!("your node did not take a solved block: {status}"))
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
    /// The log that the first job names. All others must name the same one.
    log: Option<Hash32>,
    /// A tip that the miner's node keeps, although this other block was the parent of a job.
    kept: Option<(Hash32, Hash32)>,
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
            log: None,
            kept: None,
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
            // The pool writes this into each job, so another one later could make its own blocks look
            // like those of somebody else.
            let log = *self.log.get_or_insert(checked.mark.log);
            if log != checked.mark.log {
                return Err("the pool's job is for another log than the first one".into());
            }
            self.parent = checked.header.prev_hash;
            let Some(node) = self.node else {
                return Ok((work, checked, None));
            };
            if let Some(block) = self.accepted_by(node, &work, &checked)? {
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
        job: &Checked,
    ) -> Result<Option<Block>, String> {
        let failed = |e: CallError| e.to_string();
        if !self.follow(node, work)? {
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
        if job.header.timestamp.get() > own.header.timestamp.get().saturating_add(AHEAD) {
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

    /// Whether the miner's node has the parent of a job as its tip. If it has another block at the same
    /// height, it now takes the pool's choice, because the miners who wait for the end of a tie may be
    /// the only ones who can end it. More work always wins, whatever the pool says.
    ///
    /// Both must also follow the same block. Then they have the same difficulty, and a pool cannot fill
    /// the disk of the miner's node with blocks of little work.
    ///
    /// The miner leaves a block of the pool only for another one of the pool. An operator who also mines
    /// alone could otherwise have the miners work against their own blocks. The pool names the job of
    /// that other block, and [`Miner::check_log`] looks for it.
    fn follow(&mut self, node: SocketAddr, work: &Work) -> Result<bool, String> {
        let info = info(node)?;
        if info.tip.0 == self.parent {
            return Ok(true);
        }
        let tied = (info.tip.0, self.parent);
        if info.height.checked_add(1) != Some(work.height) || self.kept == Some(tied) {
            return Ok(false);
        }
        let failed = |e: CallError| e.to_string();
        let asked = Instant::now();
        let params = json!({ "job": work.job });
        let parent: Option<ParentBlock> =
            call(self.pool, "getparentblock", params).map_err(failed)?;
        self.answers += asked.elapsed();
        let Some(ParentBlock { block: parent, job }) = parent else {
            return Ok(false);
        };
        let block = Block::decode(&parent.0).map_err(|_| "the pool's block does not decode")?;
        if block_id(&sha3, &block.header) != self.parent {
            return Err("the pool's block is not the one before its job".into());
        }
        let params = json!({ "height": info.height });
        let own: Option<BlockAt> = call(node, "getblock", params).map_err(failed)?;
        let own = own.map(|own| Block::decode(&own.block.0)).transpose();
        let own = own.map_err(|_| "your node's block does not decode")?;
        // The node can have moved on in the meantime.
        let own = own.filter(|own| block_id(&sha3, &own.header) == info.tip.0);
        let Some(own) = own else {
            return Ok(false);
        };
        let pools = job.is_none() && self.log.is_none_or(|log| names(&own, &log));
        if own.header.prev_hash != block.header.prev_hash || pools {
            self.kept = Some(tied);
            return Ok(false);
        }
        let status = submit(node, &parent.0, true)?;
        if status == "invalid" {
            return Err("your node refuses the block before the pool's job".into());
        }
        // The clock of the miner's node is behind. It may take the block later.
        if status == "too_early" {
            return Ok(false);
        }
        if tip(node)? != self.parent {
            self.kept = Some(tied);
            return Ok(false);
        }
        let rest = parent.0.get(32..144).and_then(|rest| rest.try_into().ok());
        self.jobs.extend(job.zip(rest));
        Ok(true)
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
