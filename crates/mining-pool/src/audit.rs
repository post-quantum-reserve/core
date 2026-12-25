//! Checks a pool from the outside: its log, against the chain of a node that the auditor trusts.

use crate::book::{split, Miner, Rules};
use crate::job::read_coinbase;
use crate::journal::parse;
use crate::ledger::{Entry as LogEntry, Job, Ledger};
use core_types::asert::expand;
use core_types::block::expected_n_bits;
use core_types::codec::{pow_context, BaseTx, Block, BlockHeader, Wire};
use core_types::emission::subsidy_at_height;
use core_types::u256::U256;
use core_types::Hash32;
use node::rules::sha3;
use node_rpc::client::{call, CallError};
use node_rpc::hex::Hex;
use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::json;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

/// What an audit found. The pool kept its promises if `faults` is empty.
#[derive(Debug, Default)]
pub struct Report {
    pub shares: usize,
    /// Shares on parents that are not in the auditor's chain. Their difficulty can only be
    /// compared with the chain's at about the same height.
    pub shares_off_chain: usize,
    pub blocks_found: usize,
    /// Those in the auditor's chain.
    pub blocks_active: usize,
    /// Heights of blocks in the chain that name this log but are not in it. Either the pool hides
    /// them, or somebody copied its tag. The miners who found them know, from their jobs.
    pub not_in_log: Vec<u64>,
    /// Payee, and credit or negative advance, without the zeros.
    pub balances: Vec<(Hash32, i64)>,
    pub faults: Vec<String>,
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
    coinbase: BaseTx,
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
                        coinbase: first.base().clone(),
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

    /// The target after the active block below `height`, or after the tip if that is lower.
    fn target(&mut self, genesis: &BlockHeader, height: u64) -> Result<Option<U256>, CallError> {
        let below = self.height.min(height - 1);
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

/// Audits the log in `lines`. An error means that the node could not be used.
pub fn audit(rules: Rules, lines: &str, node: SocketAddr) -> Result<Report, CallError> {
    let mut report = Report::default();
    let known = BTreeMap::new();
    let info: ChainInfo = call(node, "getchaininfo", json!({}))?;
    let mut chain = Chain {
        node,
        height: info.height,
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
    let book = ledger.book();
    report.shares = book.shares();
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

    // Every block in the chain that solves one of the jobs must be in the log.
    let jobs: BTreeMap<Hash32, &Job> = ledger.jobs().iter().map(|j| (j.context, j)).collect();
    let heights: BTreeSet<u64> = ledger.jobs().iter().map(|job| job.height).collect();
    let heads: BTreeSet<&Hash32> = ledger.heads().iter().collect();
    for height in heights {
        if let Some(block) = chain.block(height)? {
            if book.found().iter().any(|found| found.id == block.id) {
                continue;
            }
            if jobs.contains_key(&pow_context(&sha3, &block.header)) {
                let fault = format!("block {height}: it is missing in the log");
                report.faults.push(fault);
            } else if read_coinbase(&block.coinbase).is_some_and(|(_, head)| heads.contains(&head))
            {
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
    for (at, found) in book
        .found()
        .iter()
        .enumerate()
        .filter(|(at, _)| active[*at])
    {
        if let Some(block) = chain.block(found.height)? {
            let job = jobs.get(&pow_context(&sha3, &block.header));
            let right = match job {
                Some(job) => payments_right(&ledger, &active, at, job, &block.coinbase),
                None => Err("no job in the log"),
            };
            if let Err(fault) = right {
                report
                    .faults
                    .push(format!("block {}: {fault}", found.height));
            }
        }
    }
    let accounts = book.accounts(|at| active[at]);
    let balances = accounts.into_iter().filter(|(_, a)| a.balance != 0);
    report.balances = balances
        .filter_map(|(miner, a)| Some((*ledger.payee(miner)?, a.balance)))
        .collect();
    Ok(report)
}

/// Whether the found block at place `at`, which solves `job`, pays what the log before it says.
fn payments_right(
    ledger: &Ledger,
    active: &[bool],
    at: usize,
    job: &Job,
    coinbase: &BaseTx,
) -> Result<(), &'static str> {
    let book = ledger.book();
    let found = &book.found()[at];
    let (paid, head) = read_coinbase(coinbase).ok_or("the coinbase is not a pool's")?;
    if ledger.head(job.shares) != Some(&head) {
        return Err("it commits to another log");
    }
    let named = |payments: &[(Miner, u64)]| -> Option<Vec<(Hash32, u64)>> {
        let named = payments.iter();
        named
            .map(|&(m, atoms)| Some((*ledger.payee(m)?, atoms)))
            .collect()
    };
    if named(&found.paid).as_ref() != Some(&paid) {
        return Err("the log has other payments");
    }
    let reward: u64 = paid.iter().map(|(_, atoms)| atoms).sum();
    if reward < subsidy_at_height(found.height) {
        return Err("it does not pay the whole subsidy");
    }
    // Before the first share there is nobody to pay but the first miner.
    if job.shares == 0 && paid.len() <= 1 {
        return Ok(());
    }
    let claims = book.claims(&ledger.rules, job.shares, reward, |earlier| {
        // Only the blocks below this one count.
        active[earlier] && book.found()[earlier].height < found.height
    });
    let expected = split(&ledger.rules, &claims, reward);
    if named(&expected).as_ref() != Some(&paid) {
        return Err("it does not pay what the log says");
    }
    Ok(())
}
