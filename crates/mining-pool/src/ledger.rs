//! The pool's log: every job, share and block, in the order in which they came.
//!
//! The pool writes it, publishes it and starts again from it, and anybody can replay it. Replaying
//! repeats every check, proofs of work included, so a log with invented work does not replay.
//! Each job's block commits to every line before the job ([`Ledger::mark`]). Once somebody works on
//! a job, no line before it can be added, changed, moved or left out.

use crate::book::{Book, Miner, Rules};
use crate::job::pays;
use crate::share::{level, nonce, share_target, units, Tail, TAG_LOG};
use core_types::asert::expand;
use core_types::block::pow_hash;
use core_types::codec::{block_id, pow_context, BlockHeader, Wire, HEADER_BYTES};
use core_types::u256::U256;
use core_types::Hash32;
use node::rules::{blake3, sha3};
use node_rpc::hex::Hex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::fmt;

/// A header without its nonce.
pub type HeaderRest = [u8; HEADER_BYTES - 32];

/// Shares count only for the latest jobs, so this is also how many blocks the pool must remember.
pub const LIVE_JOBS: usize = 16;

/// One line of the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Entry {
    /// The first line, and only that one: the chain, what the pool promises, and random bytes that
    /// give this log an ID of its own.
    Pool {
        genesis_id: Hex<Hash32>,
        rules: Rules,
        random: Hex<[u8; 16]>,
        /// The key that signs jobs for miners on other computers ([`crate::sign`]). Older logs have
        /// none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key: Option<Hex<Hash32>>,
    },
    /// A new miner, by the locking digest that it is paid at. The first one has number 0.
    Miner(Hex<Hash32>),
    /// A block to mine, which pays for the first `shares` shares. The rest is the proof that the
    /// header has these payments: the number of transactions, and the Merkle proof of the first.
    /// Without it, an operator could mine for itself and have the work counted here as well.
    Job {
        shares: usize,
        height: u64,
        header: Hex<HeaderRest>,
        paid: Vec<(Miner, u64)>,
        transactions: u64,
        path: Vec<Hex<Hash32>>,
    },
    /// Job, miner and the second half of the nonce. If the hash is good enough, it is a block too.
    Share(u32, Miner, Hex<Tail>),
    /// A block for a job that is not one of the shares: a miner sent it to the network without
    /// telling the pool.
    Block { job: u32, nonce: Hex<Hash32> },
}

/// Why an entry does not belong into the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The first line names another chain or other rules, or an entry comes before or after it that
    /// must not.
    Name,
    RepeatedMiner,
    UnknownMiner,
    UnknownJob,
    /// The header does not decode, or the job pays for shares that do not exist, or leaves out some
    /// that came before the last job.
    BadJob,
    /// The level is above the pool's limit, or too high for the target.
    Level,
    /// Newer jobs have replaced this one, or one of them has another parent.
    Stale,
    Repeated,
    /// The hash is above the share target.
    TooWeak,
    /// The payments are empty amounts, name a miner twice, or are too many, or the header does not
    /// have them.
    Payments,
    /// It has no form as a line. No entry is like this today.
    Unwritable,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Fault::Name => "the first line must name this chain and these rules",
            Fault::RepeatedMiner => "the miner is already in the log",
            Fault::UnknownMiner => "there is no such miner",
            Fault::UnknownJob => "there is no such job",
            Fault::BadJob => "the job makes no sense",
            Fault::Level => "the level is too high",
            Fault::Stale => "the job is out of date",
            Fault::Repeated => "it was sent before",
            Fault::TooWeak => "the hash is not good enough for its level",
            Fault::Payments => "the payments make no sense",
            Fault::Unwritable => "it cannot be written as a line",
        })
    }
}

impl std::error::Error for Fault {}

/// What a pool's block says of the log that it pays for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    /// The digest of the first line. It names the log. A pool that shows people different logs
    /// after the same start uses one name for all of them, so each finds the others' blocks in the
    /// chain.
    pub log: Hash32,
    /// The digest after all lines before the job.
    pub head: Hash32,
}

pub struct Job {
    pub shares: usize,
    pub height: u64,
    /// With a zero nonce.
    pub header: BlockHeader,
    /// `pow_context` of the header. It is the same for every nonce, so it names the job.
    pub context: Hash32,
    /// What a block for this job pays. The header fixes it.
    pub paid: Vec<(Miner, u64)>,
    target: U256,
    /// The nonces that were counted.
    seen: BTreeSet<Hash32>,
}

pub struct Ledger {
    pub rules: Rules,
    genesis_id: Hash32,
    /// Whether the first line was there.
    named: bool,
    key: Option<Hash32>,
    book: Book,
    miners: Vec<Hash32>,
    numbers: HashMap<Hash32, Miner>,
    jobs: Vec<Job>,
    /// The job of each `pow_context`.
    numbers_of_jobs: HashMap<Hash32, u32>,
    /// The digest after each line.
    heads: Vec<Hash32>,
}

/// The digest after the line with `entry`, which covers all lines so far. `last` is the one before,
/// or zeros. A line is hashed as the pool writes it, without the end of the line.
pub(crate) fn next_head(last: &Hash32, entry: &Entry) -> Result<Hash32, Fault> {
    let line = serde_json::to_vec(entry).map_err(|_| Fault::Unwritable)?;
    Ok(line_head(last, &line))
}

/// The same for the bytes of a line, without its end. An entry can be spelled in many ways, for example
/// with more spaces, and only the pool's own spelling has the digest that its jobs commit to.
pub(crate) fn line_head(last: &Hash32, line: &[u8]) -> Hash32 {
    sha3(TAG_LOG, &[&last[..], line].concat())
}

impl Ledger {
    pub fn new(genesis_id: &Hash32, rules: Rules) -> Self {
        Ledger {
            rules,
            genesis_id: *genesis_id,
            named: false,
            key: None,
            book: Book::default(),
            miners: Vec::new(),
            numbers: HashMap::new(),
            jobs: Vec::new(),
            numbers_of_jobs: HashMap::new(),
            heads: Vec::new(),
        }
    }

    pub fn genesis_id(&self) -> &Hash32 {
        &self.genesis_id
    }

    pub fn book(&self) -> &Book {
        &self.book
    }

    pub fn miners(&self) -> &[Hash32] {
        &self.miners
    }

    pub fn number(&self, payee: &Hash32) -> Option<Miner> {
        self.numbers.get(payee).copied()
    }

    pub fn payee(&self, miner: Miner) -> Option<&Hash32> {
        self.miners.get(miner as usize)
    }

    pub fn jobs(&self) -> &[Job] {
        &self.jobs
    }

    /// The key of the first line.
    pub fn key(&self) -> Option<&Hash32> {
        self.key.as_ref()
    }

    /// The digest of the first line, once it is there.
    pub fn id(&self) -> Option<&Hash32> {
        self.heads.first()
    }

    /// The digest after each line.
    pub fn heads(&self) -> &[Hash32] {
        &self.heads
    }

    /// What the block of a job says that comes next.
    pub fn mark(&self) -> Option<Mark> {
        Some(Mark {
            log: *self.id()?,
            head: *self.heads.last()?,
        })
    }

    /// The number of the job with this `pow_context`.
    pub fn job_of(&self, context: &Hash32) -> Option<u32> {
        self.numbers_of_jobs.get(context).copied()
    }

    /// Whether the log has this share already.
    pub fn has_share(&self, job: u32, nonce: &Hash32) -> bool {
        let job = self.jobs.get(job as usize);
        job.is_some_and(|job| job.seen.contains(nonce))
    }

    /// Checks work for `job` by whoever is paid at `payee`. Returns the header, and whether it is a
    /// block.
    pub fn judge(
        &self,
        job: u32,
        payee: &Hash32,
        tail: &Tail,
    ) -> Result<(BlockHeader, bool), Fault> {
        let found = self.jobs.get(job as usize).ok_or(Fault::UnknownJob)?;
        // A job on another block ends all jobs before it for good, also if a later one is on the old
        // block again. A pool could otherwise keep shares back for many blocks, give out jobs that do
        // not count them, and write them down later.
        let newer = &self.jobs[job as usize + 1..];
        let parent = found.header.prev_hash;
        if newer.len() >= LIVE_JOBS || newer.iter().any(|job| job.header.prev_hash != parent) {
            return Err(Fault::Stale);
        }
        let level = level(tail);
        if level > self.rules.max_level {
            return Err(Fault::Level);
        }
        let target = share_target(&found.target, level).ok_or(Fault::Level)?;
        let header = BlockHeader {
            nonce: nonce(payee, tail),
            ..found.header.clone()
        };
        if found.seen.contains(&header.nonce) {
            return Err(Fault::Repeated);
        }
        let hash = U256::from_be_bytes(&pow_hash(&sha3, &blake3, &header));
        if hash > target {
            return Err(Fault::TooWeak);
        }
        Ok((header, hash <= found.target))
    }

    /// The payees of these payments, if they are known and different miners and get no more than
    /// there can be.
    fn payees(&self, paid: &[(Miner, u64)]) -> Result<Vec<(Hash32, u64)>, Fault> {
        let named = paid
            .iter()
            .map(|&(m, atoms)| Some((*self.payee(m)?, atoms)));
        let named: Option<Vec<_>> = named.collect();
        let named = named.ok_or(Fault::UnknownMiner)?;
        let miners: BTreeSet<_> = paid.iter().map(|(miner, _)| miner).collect();
        let mut atoms = paid.iter().map(|(_, atoms)| *atoms);
        let total = atoms.try_fold(0u64, |sum, atoms| sum.checked_add(atoms));
        let most = core_types::codec::MAX_SUPPLY_ATOMS;
        if miners.len() < paid.len() || total.is_none_or(|total| total > most) {
            return Err(Fault::Payments);
        }
        Ok(named)
    }

    /// Whoever finds a block for the job, it pays what the job says.
    fn add_found(&mut self, job: u32, header: &BlockHeader) -> Result<(), Fault> {
        let job = self.jobs.get(job as usize).ok_or(Fault::UnknownJob)?;
        let id = block_id(&sha3, header);
        if self.book.found().iter().any(|found| found.id == id) {
            return Err(Fault::Repeated);
        }
        let (at, paid) = ((id, job.height), job.paid.clone());
        self.book.add_found(&self.rules, at, job.shares, paid);
        Ok(())
    }

    /// Checks the next entry and adds it. After an error, the ledger is as before.
    pub fn apply(&mut self, entry: &Entry) -> Result<(), Fault> {
        let head = next_head(self.heads.last().unwrap_or(&[0; 32]), entry)?;
        self.add(entry)?;
        self.heads.push(head);
        Ok(())
    }

    fn add(&mut self, entry: &Entry) -> Result<(), Fault> {
        if self.named == matches!(entry, Entry::Pool { .. }) {
            return Err(Fault::Name);
        }
        match entry {
            Entry::Pool {
                genesis_id,
                rules,
                key,
                ..
            } => {
                if (genesis_id.0, rules) != (self.genesis_id, &self.rules) {
                    return Err(Fault::Name);
                }
                self.named = true;
                self.key = key.as_ref().map(|key| key.0);
            }
            Entry::Miner(payee) => {
                if self.numbers.contains_key(&payee.0) {
                    return Err(Fault::RepeatedMiner);
                }
                let number = Miner::try_from(self.miners.len()).map_err(|_| Fault::UnknownMiner)?;
                self.numbers.insert(payee.0, number);
                self.miners.push(payee.0);
            }
            Entry::Job {
                shares,
                height,
                header,
                paid,
                transactions,
                path,
            } => {
                let bytes = [&[0; 32][..], &header.0].concat();
                let header = BlockHeader::decode(&bytes).map_err(|_| Fault::BadJob)?;
                let target = expand(header.n_bits.get()).ok_or(Fault::BadJob)?;
                // Exactly the shares before it. A pool could otherwise leave out the newest ones, and
                // go on paying for old work. It could even take a block as if there were no work.
                if *shares != self.book.shares() || *height == 0 {
                    return Err(Fault::BadJob);
                }
                let context = pow_context(&sha3, &header);
                // With the same header under two numbers, one proof of work would count twice.
                if self.numbers_of_jobs.contains_key(&context) {
                    return Err(Fault::Repeated);
                }
                let payments = self.payees(paid)?;
                let path: Vec<Hash32> = path.iter().map(|sibling| sibling.0).collect();
                let proof = (*transactions, &path[..]);
                let mark = self.mark().ok_or(Fault::BadJob)?;
                if !pays(&header, *height, &mark, &payments, proof) {
                    return Err(Fault::Payments);
                }
                let number = u32::try_from(self.jobs.len()).map_err(|_| Fault::BadJob)?;
                self.numbers_of_jobs.insert(context, number);
                self.jobs.push(Job {
                    context,
                    shares: *shares,
                    height: *height,
                    header,
                    paid: paid.clone(),
                    target,
                    seen: BTreeSet::new(),
                });
                // Shares for this one are refused from now on.
                if let Some(old) = self.jobs.len().checked_sub(LIVE_JOBS + 1) {
                    self.jobs[old].seen = BTreeSet::new();
                }
            }
            Entry::Share(job, miner, Hex(tail)) => {
                let payee = *self.payee(*miner).ok_or(Fault::UnknownMiner)?;
                let (header, solved) = self.judge(*job, &payee, tail)?;
                if solved {
                    // The pool may have found the block in the chain before the share came.
                    let _ = self.add_found(*job, &header);
                }
                self.jobs[*job as usize].seen.insert(header.nonce);
                self.book.add_share(*miner, units(level(tail)));
            }
            Entry::Block { job, nonce } => {
                let found = self.jobs.get(*job as usize).ok_or(Fault::UnknownJob)?;
                let header = BlockHeader {
                    nonce: nonce.0,
                    ..found.header.clone()
                };
                if U256::from_be_bytes(&pow_hash(&sha3, &blake3, &header)) > found.target {
                    return Err(Fault::TooWeak);
                }
                self.add_found(*job, &header)?;
            }
        }
        Ok(())
    }
}
