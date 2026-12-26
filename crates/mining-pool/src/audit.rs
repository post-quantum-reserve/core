//! Checks a pool from the outside: its log, against the chain of a node that the auditor trusts.

use crate::book::{split, Rules};
use crate::job::read_coinbase;
use crate::journal::parse;
use crate::ledger::{Entry as LogEntry, Job, Ledger};
use crate::pool::LogPage;
use core_types::asert::expand;
use core_types::block::expected_n_bits;
use core_types::codec::{pow_context, Block, BlockHeader, Wire};
use core_types::emission::subsidy_at_height;
use core_types::u256::U256;
use core_types::Hash32;
use node::rules::sha3;
use node_rpc::client::{call, CallError};
use node_rpc::hex::Hex;
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// What to remember of a log: its number of lines, and the digest after them. A log that goes on
/// has the same digest at that place for ever, so nothing that was shown once can be left out later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seen {
    pub lines: usize,
    pub head: Hex<Hash32>,
}

/// The largest log that [`copy_log`] takes for the programs, and the longest time.
pub const MOST_LOG_BYTES: usize = 1 << 30;
pub const MOST_LOG_TIME: Duration = Duration::from_secs(600);

/// Copies the whole log of a pool that nobody needs to trust. It could send text without an end, so
/// more than `most` bytes are an error, and so are pages that still come after the time `within`.
pub fn copy_log(pool: SocketAddr, most: usize, within: Duration) -> Result<String, String> {
    let start = Instant::now();
    let mut log = String::new();
    loop {
        let from = log.len() as u64;
        let page: LogPage =
            call(pool, "getlog", json!({ "from": from })).map_err(|e| e.to_string())?;
        if page.text.is_empty() {
            return Ok(log);
        }
        if page.text.len() > most - log.len() {
            return Err(format!("the pool's log has more than {most} bytes"));
        }
        if start.elapsed() > within {
            return Err(format!("the pool's log did not end within {within:?}"));
        }
        log.push_str(&page.text);
    }
}

/// What an audit found. The pool kept its promises if `faults` is empty.
#[derive(Debug, Default)]
pub struct Report {
    pub shares: usize,
    /// The work of all shares, 2^32 for each block's worth. So many blocks should have been found, by
    /// chance some more or fewer. A pool that hides solved shares has fewer.
    pub units: u128,
    /// Shares on parents that are not in the auditor's chain. Their difficulty can only be
    /// compared with the chain's at about the same height, and which blocks were to be settled
    /// there is not known.
    pub shares_off_chain: usize,
    pub blocks_found: usize,
    /// Those in the auditor's chain.
    pub blocks_active: usize,
    /// Heights of blocks in the chain that name this log but are not in it. The pool hides them, or
    /// it shows other people another log with the same start, or somebody copied its tag. The miners
    /// who found them know, from their jobs.
    pub not_in_log: Vec<u64>,
    /// Payee, and credit or negative advance, without the zeros.
    pub balances: Vec<(Hash32, i64)>,
    pub faults: Vec<String>,
    /// The height of the last job, and that of the auditor's chain. A pool can show a log that ends
    /// before something that it wants to hide.
    pub log_height: u64,
    pub chain_height: u64,
    /// The digest after each line. Empty if the log does not replay.
    pub heads: Vec<Hash32>,
}

impl Report {
    /// What to remember of this log.
    pub fn seen(&self) -> Option<Seen> {
        let head = Hex(*self.heads.last()?);
        let lines = self.heads.len();
        Some(Seen { lines, head })
    }

    /// Whether this log goes on from an earlier one.
    pub fn continues(&self, earlier: &Seen) -> bool {
        let last = earlier.lines.checked_sub(1);
        last.and_then(|last| self.heads.get(last)) == Some(&earlier.head.0)
    }
}

/// A reorganization can bring a pool to a lower height, but never by this much.
const DEEPEST_STEP: u64 = 100;

#[derive(Deserialize)]
struct ChainInfo {
    height: u64,
}

#[derive(Deserialize)]
struct BlockAt {
    id: Hex<Hash32>,
    block: Hex<Vec<u8>>,
}

/// What the audit needs of a block of the active chain.
#[derive(Clone)]
struct ChainBlock {
    id: Hash32,
    header: BlockHeader,
    /// The pool's log that it names, if any.
    log: Option<Hash32>,
}

/// The auditor's chain. It asks its node once for each block.
struct Chain {
    node: SocketAddr,
    /// The height of its tip when the audit began.
    height: u64,
    known: BTreeMap<u64, Option<ChainBlock>>,
}

impl Chain {
    fn block(&mut self, height: u64) -> Result<Option<&ChainBlock>, CallError> {
        if let Entry::Vacant(place) = self.known.entry(height) {
            let params = json!({ "height": height });
            let block = match call::<Option<BlockAt>>(self.node, "getblock", params)? {
                None => None,
                Some(at) => {
                    let wrong = || CallError::Connection("a block does not decode".into());
                    let block = Block::decode(&at.block.0).map_err(|_| wrong())?;
                    let first = block.txs.as_slice().first().ok_or_else(wrong)?;
                    Some(ChainBlock {
                        id: at.id.0,
                        log: read_coinbase(first.base()).map(|(_, mark)| mark.log),
                        header: block.header,
                    })
                }
            };
            place.insert(block);
        }
        Ok(self.known.get(&height).and_then(Option::as_ref))
    }

    /// Whether a job's parent is in the active chain, but not where the job says.
    fn at_another_height(&mut self, job: &Job) -> Result<bool, CallError> {
        let parent = self.block(job.height - 1)?;
        if parent.is_some_and(|parent| parent.id == job.header.prev_hash) {
            return Ok(false);
        }
        let params = json!({ "block_id": Hex(job.header.prev_hash) });
        let work: Option<IgnoredAny> = call(self.node, "getworkabove", params)?;
        Ok(work.is_some())
    }

    /// The target after the active block below `height`, or after the tip if that is lower. The
    /// chain can be higher now than when the audit began.
    fn target(&mut self, genesis: &BlockHeader, height: u64) -> Result<Option<U256>, CallError> {
        let known = self.block(height - 1)?.is_some();
        let below = if known { height - 1 } else { self.height };
        let parent = self.block(below)?;
        let n_bits = parent.and_then(|parent| {
            expected_n_bits(
                genesis.n_bits.get(),
                genesis.timestamp.get(),
                parent.header.timestamp.get(),
                below + 1,
            )
        });
        Ok(n_bits.and_then(expand))
    }

    /// Whether a job has the right difficulty, and whether its parent is in the active chain. If it
    /// is not, its time is unknown. Block times differ between branches, by up to two hours at the
    /// tip, and make targets differ by 3%. An eighth allows for eight hours.
    fn difficulty(&mut self, genesis: &BlockHeader, job: &Job) -> Result<(bool, bool), CallError> {
        let parent = self.block(job.height - 1)?;
        let active = parent.is_some_and(|parent| parent.id == job.header.prev_hash);
        let expected = self.target(genesis, job.height)?;
        let own = expand(job.header.n_bits.get());
        let right = expected.zip(own).is_some_and(|(expected, own)| {
            let limit = expected.checked_add(&expected.shr(3));
            own == expected || !active && limit.is_some_and(|limit| own <= limit)
        });
        Ok((right, active))
    }
}

/// The height of the node's chain.
pub fn chain_height(node: SocketAddr) -> Result<u64, CallError> {
    let info: ChainInfo = call(node, "getchaininfo", json!({}))?;
    Ok(info.height)
}

/// Audits the log in `lines`. `height` is the [`chain_height`] from before the log was copied: a
/// copy lacks the blocks that came after it. An error means that the node could not be used.
pub fn audit(
    rules: Rules,
    lines: &str,
    node: SocketAddr,
    height: u64,
) -> Result<Report, CallError> {
    let mut report = Report::default();
    let known = BTreeMap::new();
    let mut chain = Chain {
        node,
        height,
        known,
    };
    let genesis = chain.block(0)?.cloned();
    let genesis = genesis.ok_or(CallError::Connection("the node has no genesis".into()))?;
    if !rules.sound() {
        report.faults.push("the rules are out of range".into());
        return Ok(report);
    }
    let mut ledger = Ledger::new(&genesis.id, rules);
    let mut shares_of: BTreeMap<u32, usize> = BTreeMap::new();
    for (number, line) in (1..).zip(lines.lines()) {
        let fault = match parse(line) {
            Ok(entry) => {
                if let LogEntry::Share(job, ..) = &entry {
                    *shares_of.entry(*job).or_default() += 1;
                }
                ledger.apply(&entry).err().map(|e| e.to_string())
            }
            Err(e) => Some(e.to_string()),
        };
        if let Some(fault) = fault {
            // Nothing after this line can be judged.
            report.faults.push(format!("line {number}: {fault}"));
            return Ok(report);
        }
    }
    if ledger.id().is_none() {
        report.faults.push("the log is empty".into());
        return Ok(report);
    }
    let book = ledger.book();
    report.heads = ledger.heads().to_vec();
    report.shares = book.shares();
    report.units = book.units();
    report.log_height = ledger.jobs().last().map_or(0, |job| job.height);
    report.chain_height = chain.height;
    report.blocks_found = book.found().len();

    let mut parents = BTreeSet::new();
    let mut highest = 0;
    for (number, job) in ledger.jobs().iter().enumerate() {
        // The checks below look for a job's block at its height.
        if parents.insert((job.header.prev_hash, job.height)) && chain.at_another_height(job)? {
            let fault = format!("job {number}: its block has another height");
            report.faults.push(fault);
        }
        // Work on an old block can be much easier than work on the tip.
        if job.height.saturating_add(DEEPEST_STEP) < highest {
            let fault = format!("job {number}: it is for an old block");
            report.faults.push(fault);
        }
        highest = highest.max(job.height);
    }

    for (&number, &shares) in &shares_of {
        let job = &ledger.jobs()[number as usize];
        let (right, active) = chain.difficulty(&genesis.header, job)?;
        if !right {
            let fault = format!("job {number}: wrong difficulty");
            report.faults.push(fault);
        }
        if !active {
            report.shares_off_chain += shares;
        }
    }

    // Every block in the chain that solves one of the jobs must be in the log. No other may name it,
    // also where this log has no job. A copy of the log can have jobs below all of these, but not by
    // more than a reorganization. A log without any job is compared with the whole chain: a pool
    // could show only the first line.
    let first = ledger.jobs().iter().map(|job| job.height).min();
    let first = first.unwrap_or(1).saturating_sub(DEEPEST_STEP).max(1);
    for height in first..=height {
        if let Some(block) = chain.block(height)? {
            if book.found().iter().any(|found| found.id == block.id) {
                continue;
            }
            if ledger.job_of(&pow_context(&sha3, &block.header)).is_some() {
                let fault = format!("block {height}: it is missing in the log");
                report.faults.push(fault);
            } else if block.log.as_ref() == ledger.id() {
                report.not_in_log.push(height);
            }
        }
    }

    let mut active = Vec::new();
    for found in book.found() {
        let at = chain.block(found.height)?;
        active.push(at.is_some_and(|block| block.id == found.id));
    }
    report.blocks_active = active.iter().filter(|active| **active).count();
    // Every job, not only those that became blocks. A job that pays something else and wins would
    // not be in the log.
    for (number, job) in ledger.jobs().iter().enumerate() {
        let parent = chain.block(job.height - 1)?;
        let known = parent.is_some_and(|parent| parent.id == job.header.prev_hash);
        if let Err(fault) = payments_right(&ledger, &active, known, job) {
            report.faults.push(format!("job {number}: {fault}"));
        }
    }
    let accounts = book.accounts(|at| active[at]);
    let balances = accounts.into_iter().filter(|(_, a)| a.balance != 0);
    report.balances = balances
        .filter_map(|(miner, a)| Some((*ledger.payee(miner)?, a.balance)))
        .collect();
    Ok(report)
}

/// Whether `job` pays what the log before it says. If its parent is not `known`, only the sum can
/// be checked.
fn payments_right(
    ledger: &Ledger,
    active: &[bool],
    known: bool,
    job: &Job,
) -> Result<(), &'static str> {
    let reward: u64 = job.paid.iter().map(|(_, atoms)| atoms).sum();
    if reward < subsidy_at_height(job.height) {
        return Err("it does not pay the whole subsidy");
    }
    if !known {
        return Ok(());
    }
    // Before the first share there is nobody to pay but the first miner.
    if job.shares == 0 && reward > 0 {
        let right = job.paid == [(0, reward)];
        return right
            .then_some(())
            .ok_or("it does not pay what the log says");
    }
    let book = ledger.book();
    let claims = book.claims(&ledger.rules, job.shares, reward, |earlier| {
        // Only the blocks below this one count.
        active[earlier] && book.found()[earlier].height < job.height
    });
    if split(&ledger.rules, &claims, reward) != job.paid {
        return Err("it does not pay what the log says");
    }
    Ok(())
}
