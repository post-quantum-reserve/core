//! The transactions that wait for a block, kept in step with the chain (`docs/mempool.md` §6).
//!
//! [`Pool`] orders them and knows no chain. [`Mempool`] checks them on top of the active chain and
//! follows it when blocks join or leave. It never looks at a chain by itself: every call takes the
//! store, and the first one after a change of the tip catches up.
//!
//! Status: policy, not consensus, but it asks [`crate::rules`], so the same limits hold: no live
//! node may use it yet.

use crate::chain::ChainStore;
use crate::error::StoreError;
use crate::fs::ArchiveFs;
use crate::index::{CoinChanges, UtxoIndex};
use crate::pool::{Left, Payment, Pool, Refusal, MAX_CLUSTER, MEMORY};
use crate::rules::sha3;
use crate::saved::Saved;
use crate::template::TemplateRules;
use core_types::codec::{txid, BaseTx, Block, OutPoint, Transaction, Wire};
use core_types::Hash32;
use std::collections::HashSet;
use std::fmt;
use std::io;
use std::path::PathBuf;

/// Seconds that a transaction waits at most.
pub const MAX_AGE: u64 = 14 * 24 * 3_600;
/// Blocks that left the active chain, from its old tip down, whose transactions wait again.
pub const MAX_LOST_BLOCKS: usize = 30;
/// Memory for transactions that wait for their parent to be mined again, in bytes.
pub const ASIDE_MEMORY: usize = 16 << 20;

/// How many blocks after the next one a transaction can wait for ([`Refused::Early`]). Wallets write
/// the height of the next block into a payment, and this node may not have the newest one.
pub const EARLY: u64 = 2;

/// Why a transaction does not wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// It cannot be in the next block. It may become valid later.
    Invalid,
    /// It spends an output that the node does not know, or one that a block has spent already.
    Unknown,
    /// It is not valid in the next block, but in one of the [`EARLY`] blocks after that.
    Early,
    /// A signature is wrong, and all else is right.
    Signature,
    /// It is valid, but the node does not keep it.
    Unwanted(Refusal),
    /// It is kept until a transaction that it depends on is in a block again.
    Aside,
}

impl From<Refusal> for Refused {
    fn from(refusal: Refusal) -> Self {
        Refused::Unwanted(refusal)
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::Invalid | Refused::Unknown | Refused::Early | Refused::Signature => {
                f.write_str("it is not valid in the next block")
            }
            Refused::Unwanted(refusal) => refusal.fmt(f),
            Refused::Aside => {
                f.write_str("it waits until the transaction that it spends is in a block again")
            }
        }
    }
}

impl std::error::Error for Refused {}

/// The number of the first transaction kept aside. Numbers in the pool never get this far, and all
/// are below 2^53, so that every JSON reader keeps them.
const FIRST_ASIDE: u64 = 1 << 52;

/// A transaction that waits for another one to be in a block again.
struct Aside {
    /// Its number in the list. It stays until the chain changes.
    at: u64,
    payment: Payment,
    /// When it came.
    since: u64,
}

pub struct Mempool {
    pool: Pool,
    /// The active tip that `pool` follows.
    tip: Hash32,
    /// Transactions that a reorganization has left over the limits for children and clusters, and
    /// the ones to add again. Parents are first.
    aside: Vec<Aside>,
    /// Whether `aside` has to be tried again.
    retry: bool,
    /// The `wtxid` of what the blocks contain that joined last.
    mined: Vec<Hash32>,
    /// The file for a restart, if there is one.
    saved: Option<Saved>,
    /// Whether the file lacks something: transactions are back from lost blocks, or a write failed.
    has_unsaved: bool,
    save_failure: Option<String>,
    /// The latest time that a caller has given. A clock can go back, and this does not.
    now: u64,
}

impl Mempool {
    /// An empty one for the chain with this tip.
    pub fn new(tip: Hash32) -> Mempool {
        Mempool::with_limit(tip, MEMORY)
    }

    /// Like [`Mempool::new`], with another limit on memory in bytes.
    pub fn with_limit(tip: Hash32, limit: usize) -> Mempool {
        Mempool {
            pool: Pool::new(limit),
            tip,
            aside: Vec::new(),
            retry: false,
            mined: Vec::new(),
            saved: None,
            has_unsaved: false,
            save_failure: None,
            now: 0,
        }
    }

    /// Keeps the transactions in this file from now on, and brings back those that are in it. The next
    /// call that takes the store checks them, except for their signatures: this node has done that,
    /// and the file has checksums. They keep the times at which they came, and the relay announces
    /// them with all that waits.
    ///
    /// The file also has transactions that have left since. Each one came after all those before it,
    /// so of two that spend the same coin only the later one can still wait. The rules for a
    /// replacement must not decide this again: the older one may have left for another reason, for
    /// example its age, before the newer one came.
    ///
    /// Call this right after [`Mempool::new`], or what waits already is not in the file.
    pub fn keep_in(&mut self, path: impl Into<PathBuf>) -> io::Result<()> {
        let (saved, txs) = Saved::open(path)?;
        let mut spent = HashSet::new();
        let payments = txs.iter().rev().filter_map(|(tx, since)| {
            let payment = Payment::new(sha3, tx, 0)?;
            let is_last = payment.spends.iter().all(|coin| !spent.contains(coin));
            spent.extend(payment.spends.iter().copied());
            is_last.then_some(Aside {
                at: 0,
                payment,
                since: *since,
            })
        });
        let mut payments: Vec<_> = payments.collect();
        payments.reverse();
        self.aside.extend(payments);
        self.retry = true;
        self.saved = Some(saved);
        Ok(())
    }

    /// Why the file for a restart could not be written. The mempool works without it, and tries again
    /// when the chain changes. `None` once that has worked.
    pub fn save_failure(&self) -> Option<&str> {
        self.save_failure.as_deref()
    }

    /// Adds a transaction to the file. After an error the file lacks it, and has to be written anew.
    fn save(&mut self, payment: &Payment) {
        let added = self.saved.as_mut();
        if let Some(Err(e)) = added.map(|saved| saved.add(&payment.bytes, self.now)) {
            self.save_failure = Some(e.to_string());
            self.has_unsaved = true;
        }
    }

    /// Writes the file anew if it lacks something or has too much that is of no use.
    fn tidy_file(&mut self) {
        let Some(mut saved) = self.saved.take() else {
            return;
        };
        let aside = self.aside.iter().map(|a| (&a.payment, a.since));
        let waiting = self.pool.with_times().into_iter().chain(aside);
        let bytes = waiting.clone().map(|(p, _)| p.bytes.len() as u64).sum();
        if self.has_unsaved || saved.is_wasteful(bytes) {
            match saved.replace(waiting.map(|(p, since)| (&p.bytes[..], since))) {
                Ok(()) => {
                    self.has_unsaved = false;
                    self.save_failure = None;
                }
                Err(e) => self.save_failure = Some(e.to_string()),
            }
        }
        self.saved = Some(saved);
    }

    /// The transactions that can be in the next block, as of the last call that took the store.
    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    /// The `wtxid` of each transaction in the blocks that joined the active chain when it changed
    /// last. None after a reorganization.
    pub fn mined(&self) -> &[Hash32] {
        &self.mined
    }

    /// How many transactions wait, with those kept aside until their parent is mined again.
    pub fn waiting(&self) -> usize {
        self.pool.len() + self.aside.len()
    }

    /// The waiting transactions after the one with the number `after`, or all, each with its number.
    /// Parents come before their children, and those kept aside last. The numbers stay until the
    /// chain changes.
    pub fn arrivals(&self, after: Option<u64>) -> Vec<(u64, &Payment)> {
        let aside = self.aside.iter().map(|aside| (aside.at, &aside.payment));
        let mut arrivals = self.pool.arrivals(after);
        arrivals.extend(aside.filter(|(at, _)| after.is_none_or(|after| *at > after)));
        arrivals
    }

    /// Checks a transaction and keeps it. The signatures come last, because they cost the most.
    ///
    /// An error is a local failure and says nothing about the transaction. Nothing is lost then.
    pub fn add<F: ArchiveFs, I: UtxoIndex, R: TemplateRules>(
        &mut self,
        store: &ChainStore<F, I, R>,
        tx: &Transaction,
        now: u64,
    ) -> Result<Result<Left, Refused>, StoreError> {
        self.follow(store, now)?;
        let id = txid(&sha3, tx.base());
        if self.pool.get(&id).is_some() {
            return Ok(Err(Refusal::Known.into()));
        }
        if self.aside.iter().any(|aside| aside.payment.txid == id) {
            return Ok(Err(Refused::Aside));
        }
        let BaseTx::Spend(spend) = tx.base() else {
            return Ok(Err(Refused::Invalid));
        };
        let spends = spend.inputs.as_slice().iter().map(|input| input.prevout);
        let (fee, before) = match self.fee(store, tx, spends)? {
            Ok(found) => found,
            Err(refused) => return Ok(Err(refused)),
        };
        let Some(payment) = Payment::new(sha3, tx, fee) else {
            return Ok(Err(Refused::Invalid));
        };
        if let Err(refusal) = self.pool.check(&payment, self.now) {
            return Ok(Err(refusal.into()));
        }
        if store.resume_block(before)?.add(tx)?.is_none() {
            return Ok(Err(Refused::Signature));
        }
        let added = self.pool.add(payment.clone(), self.now);
        if let Ok(left) = &added {
            self.forget_aside(&payment, left);
            self.save(&payment);
        }
        Ok(added.map_err(Refused::from))
    }

    /// Takes away what is kept aside and spends a coin of `new`, and all that depends on it or on
    /// what has `left` for it. The sender has chosen `new` since then, so the old one must not come
    /// back and replace it.
    fn forget_aside(&mut self, new: &Payment, left: &Left) {
        let gone = left.replaced.iter().chain(&left.evicted).copied().collect();
        drop_rivals(&mut self.aside, gone, |coin| new.spends.contains(coin));
    }

    /// Takes out a transaction that the full check of a block has refused, and all that depends on
    /// it.
    pub fn remove(&mut self, txid: Hash32) {
        self.pool.remove([txid]);
    }

    /// Catches up with the active chain and lets old transactions go. After an error the next call
    /// goes on where this one stopped.
    pub fn follow<F: ArchiveFs, I: UtxoIndex, R: TemplateRules>(
        &mut self,
        store: &ChainStore<F, I, R>,
        now: u64,
    ) -> Result<(), StoreError> {
        self.now = self.now.max(now);
        if store.tip() != self.tip {
            let joined = store.active_height(&self.tip)?;
            // Many blocks are faster to check against than to read.
            let joined = joined.filter(|height| store.height() - height <= MAX_LOST_BLOCKS as u64);
            self.mined.clear();
            match joined {
                Some(height) => {
                    let mut blocks = Vec::new();
                    for height in height + 1..=store.height() {
                        if let Some(entry) = store.active_block(height)? {
                            blocks.extend(read(store, &entry.id)?);
                        }
                    }
                    for (_, block) in blocks {
                        self.mined.extend(block.iter().map(|p| p.wtxid));
                        let block = block.iter().map(|p| (p.txid, &p.spends[..]));
                        self.pool.confirm(block);
                    }
                }
                None => {
                    self.start_again(lost(store, self.tip)?);
                    self.has_unsaved = true;
                }
            }
            self.tip = store.tip();
            self.retry = true;
        }
        // Before the others come back, so that nothing too old takes their place.
        let oldest = self.now.saturating_sub(MAX_AGE);
        self.pool.expire(oldest);
        self.aside.retain(|aside| aside.since >= oldest);
        if self.retry {
            self.bring_back(store)?;
            self.retry = false;
            self.tidy_file();
        }
        Ok(())
    }

    /// Puts everything aside to be added again: first the transactions of `lost` blocks, then those
    /// that waited. The former count as new, because nobody knows any more when they came.
    fn start_again(&mut self, lost: Vec<Payment>) {
        let limit = self.pool.limit();
        let pool = std::mem::replace(&mut self.pool, Pool::new(limit));
        let (pool, waited) = pool.restart();
        self.pool = pool;
        let new = |(payment, since)| Aside {
            at: 0,
            payment,
            since,
        };
        let lost = lost.into_iter().map(|payment| (payment, self.now));
        let before = std::mem::take(&mut self.aside);
        self.aside = lost.chain(waited).map(new).chain(before).collect();
    }

    /// Adds again what is aside and fits now, and forgets what is not valid any more.
    fn bring_back<F: ArchiveFs, I: UtxoIndex, R: TemplateRules>(
        &mut self,
        store: &ChainStore<F, I, R>,
    ) -> Result<(), StoreError> {
        let mut still = Vec::new();
        let mut waits = HashSet::new();
        let mut left = std::mem::take(&mut self.aside).into_iter();
        while let Some(aside) = left.next() {
            let payment = &aside.payment;
            let waits_too = payment.spends.iter().any(|coin| waits.contains(&coin.txid));
            let keep = match waits_too {
                true => Ok(true),
                false => self.add_back(store, payment, aside.since),
            };
            match keep {
                Ok(false) => {}
                Ok(true) => {
                    waits.insert(payment.txid);
                    still.push(aside);
                }
                Err(e) => {
                    still.push(aside);
                    still.extend(left);
                    self.aside = still;
                    return Err(e);
                }
            }
        }
        self.pool.make_room(self.now);
        // One from a lost block can spend a coin of one that was aside already.
        drop_rivals(&mut still, HashSet::new(), |coin| {
            self.pool.spender(coin).is_some()
        });
        // The oldest go first. What depends on them is not valid at the next try.
        let mut memory: usize = still.iter().map(|aside| aside.payment.memory()).sum();
        still.retain(|Aside { payment, .. }| {
            let fits = memory <= ASIDE_MEMORY;
            if !fits {
                memory -= payment.memory();
            }
            fits
        });
        for (at, aside) in (FIRST_ASIDE..).zip(&mut still) {
            aside.at = at;
        }
        self.aside = still;
        Ok(())
    }

    /// Adds a transaction again whose signatures were checked when it came. Returns whether it has
    /// to wait for a block first.
    fn add_back<F: ArchiveFs, I: UtxoIndex, R: TemplateRules>(
        &mut self,
        store: &ChainStore<F, I, R>,
        payment: &Payment,
        since: u64,
    ) -> Result<bool, StoreError> {
        let tx = decode(payment)?;
        let spends = payment.spends.iter().copied();
        let added = match self.fee(store, &tx, spends)? {
            Ok((fee, _)) => {
                let payment = Payment {
                    fee,
                    ..payment.clone()
                };
                let added = self.pool.add_back(payment, since, self.now);
                added.map(drop).map_err(Refused::from)
            }
            Err(refused) => Err(refused),
        };
        Ok(matches!(
            added,
            Err(Refused::Unwanted(
                Refusal::ChildTooHeavy | Refusal::ClusterFull
            ))
        ))
    }

    /// The fee of a transaction that spends `spends`, by the rules without the signatures, and what
    /// the waiting transactions that it depends on have changed before it.
    fn fee<F: ArchiveFs, I: UtxoIndex, R: TemplateRules>(
        &self,
        store: &ChainStore<F, I, R>,
        tx: &Transaction,
        spends: impl Iterator<Item = OutPoint>,
    ) -> Result<Result<(u64, CoinChanges), Refused>, StoreError> {
        let mut parents = Vec::new();
        for coin in spends {
            if !self.with_ancestors(&coin.txid, &mut parents) {
                return Ok(Err(Refusal::ClusterFull.into()));
            }
        }
        let mut next = store.next_block()?;
        for parent in parents {
            if next.add_unsigned(&decode(parent)?)?.is_none() {
                return Ok(Err(Refused::Invalid));
            }
        }
        let before = next.into_changes();
        let mut next = store.resume_block(before.clone())?;
        if let Some(fee) = next.add_unsigned(tx)? {
            return Ok(Ok((fee, before)));
        }
        if let BaseTx::Spend(spend) = tx.base() {
            for input in spend.inputs.as_slice() {
                if !next.has_coin(&input.prevout)? {
                    return Ok(Err(Refused::Unknown));
                }
            }
        }
        let is_early = next.later(EARLY).add_unsigned(tx)?.is_some();
        Ok(Err(if is_early {
            Refused::Early
        } else {
            Refused::Invalid
        }))
    }

    /// Adds the waiting transaction `txid` to `found`, after all that it depends on. `false` if
    /// these are more than one more transaction can have.
    fn with_ancestors<'a>(&'a self, txid: &Hash32, found: &mut Vec<&'a Payment>) -> bool {
        let Some(payment) = self.pool.get(txid) else {
            return true;
        };
        if found.iter().any(|known| known.txid == *txid) {
            return true;
        }
        let mut parents = payment.spends.iter().map(|coin| &coin.txid);
        if !parents.all(|parent| self.with_ancestors(parent, found)) {
            return false;
        }
        found.push(payment);
        found.len() < MAX_CLUSTER
    }
}

/// Takes out what spends a coin that is `taken` or comes from a transaction that is `gone`, and all
/// that depends on it. Of two in `aside` that spend the same coin the first one stays. Parents are
/// first.
fn drop_rivals(
    aside: &mut Vec<Aside>,
    mut gone: HashSet<Hash32>,
    taken: impl Fn(&OutPoint) -> bool,
) {
    let mut spent = HashSet::new();
    aside.retain(|Aside { payment, .. }| {
        let mut spends = payment.spends.iter();
        let goes =
            spends.any(|coin| gone.contains(&coin.txid) || taken(coin) || spent.contains(coin));
        if goes {
            gone.insert(payment.txid);
        } else {
            spent.extend(payment.spends.iter().copied());
        }
        !goes
    });
}

fn decode(payment: &Payment) -> Result<Transaction, StoreError> {
    Transaction::decode(&payment.bytes)
        .map_err(|_| StoreError::IndexCorrupt("a waiting transaction cannot be decoded"))
}

/// The parent of an archived block, and its transactions but the coinbase. Their fees are left at
/// 0. `None` if there is no such block.
fn read<F: ArchiveFs, I: UtxoIndex, R: TemplateRules>(
    store: &ChainStore<F, I, R>,
    id: &Hash32,
) -> Result<Option<(Hash32, Vec<Payment>)>, StoreError> {
    let Some(block) = store.block(id)? else {
        return Ok(None);
    };
    let block = Block::decode(&block)
        .map_err(|_| StoreError::IndexCorrupt("an archived block cannot be decoded"))?;
    let txs = block.txs.as_slice().iter();
    let payments = txs.filter_map(|tx| Payment::new(sha3, tx, 0));
    Ok(Some((block.header.prev_hash, payments.collect())))
}

/// The transactions of the blocks from `tip` down to the active chain, the oldest first.
fn lost<F: ArchiveFs, I: UtxoIndex, R: TemplateRules>(
    store: &ChainStore<F, I, R>,
    tip: Hash32,
) -> Result<Vec<Payment>, StoreError> {
    let mut blocks = Vec::new();
    let mut id = tip;
    while store.active_height(&id)?.is_none() && blocks.len() < MAX_LOST_BLOCKS {
        let Some((parent, payments)) = read(store, &id)? else {
            break;
        };
        blocks.push(payments);
        id = parent;
    }
    Ok(blocks.into_iter().rev().flatten().collect())
}
