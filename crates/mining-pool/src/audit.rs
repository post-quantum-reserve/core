//! Checks a pool from the outside: its log, against the chain of a node that the auditor trusts.

use crate::book::{split, Miner, Rules};
use crate::job::read_coinbase;
use crate::journal::parse;
use crate::ledger::{Entry as LogEntry, Job, Ledger};
use core_types::block::expected_n_bits;
use core_types::codec::{pow_context, BaseTx, Block, BlockHeader, Wire};
use core_types::emission::subsidy_at_height;
use core_types::Hash32;
use node::rules::sha3;
use node_rpc::client::{call, CallError};
use node_rpc::hex::Hex;
use serde::Deserialize;
use serde_json::json;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

/// What an audit found. The pool kept its promises if `faults` is empty.
#[derive(Debug, Default)]
pub struct Report {
    pub shares: usize,
    /// Shares on parents that are not in the auditor's chain. Their difficulty cannot be checked.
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

    /// Whether a job has the right difficulty, or `None` if its parent is not in the active chain.
    fn difficulty(&mut self, genesis: &BlockHeader, job: &Job) -> Result<Option<bool>, CallError> {
        let parent = self.block(job.height - 1)?;
        let parent = parent.filter(|parent| parent.id == job.header.prev_hash);
        Ok(parent.map(|parent| {
            let expected = expected_n_bits(
                genesis.n_bits.get(),
                genesis.timestamp.get(),
                parent.header.timestamp.get(),
                job.height,
            );
            expected == Some(job.header.n_bits.get())
        }))
    }
}

/// Audits the log in `lines`. An error means that the node could not be used.
pub fn audit(rules: Rules, lines: &str, node: SocketAddr) -> Result<Report, CallError> {
    let mut report = Report::default();
    let known = BTreeMap::new();
    let mut chain = Chain { node, known };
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

    for (&number, &shares) in &shares_of {
        match chain.difficulty(&genesis.header, &ledger.jobs()[number as usize])? {
            Some(true) => {}
            Some(false) => {
                let fault = format!("job {number}: wrong difficulty");
                report.faults.push(fault);
            }
            None => report.shares_off_chain += shares,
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
