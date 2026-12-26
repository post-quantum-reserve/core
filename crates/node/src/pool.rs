//! The transactions that wait for a block, ordered by what they pay (`docs/mempool.md`).
//!
//! [`Pool`] decides which transactions to keep, which to mine first and which to give up. It knows
//! no chain and checks no rule of the network: its caller does that before [`Pool::add`], and tells
//! it with [`Pool::confirm`] what a new block has spent.
//!
//! Transactions that spend each other's outputs form a *cluster* of at most [`MAX_CLUSTER`]. That is
//! few enough to try every subset, so a cluster's order is the best possible one and not an
//! approximation. The order is a list of *chunks*: transactions that a miner takes together, such as
//! a cheap parent and the child that pays for it.
//!
//! Status: policy, not consensus. [`crate::mempool`] joins it to the chain.

use core_types::codec::{txid, wtxid, BaseTx, OutPoint, SchemeId, Transaction, TxOut, Wire};
use core_types::weight::{self, tx_weight, ExtraSigWeight, TxMeasure, W_MAX};
use core_types::Hash32;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::sync::Arc;

/// Lowest fee, in atoms for 1,000 units of weight. A replacement pays this much more than what it
/// replaces.
pub const MIN_RATE: u64 = 1_000;
/// Heaviest transaction. Room for 33 inputs and two outputs, or for one input and 502 outputs.
pub const MAX_WEIGHT: u64 = 265_000;
/// Heaviest transaction that spends an output of a waiting one. Room for two inputs and two outputs.
pub const MAX_CHILD_WEIGHT: u64 = 20_000;
/// Most transactions in a cluster.
pub const MAX_CLUSTER: usize = 8;
/// Weight of one input: 40 bytes, and 7,890 of witness.
pub const INPUT_WEIGHT: u64 = 7_930;
/// Smallest spendable output in atoms: what it costs to spend it at [`MIN_RATE`].
pub const MIN_OUTPUT: u64 = INPUT_WEIGHT * MIN_RATE / 1_000;
/// Seconds after which a raised floor has halved. A full pool holds about this much of blocks.
pub const FLOOR_HALF_LIFE: u64 = 4 * 3_600;
/// Memory for a pool, in bytes (`docs/p2p-wire.md` G19).
pub const MEMORY: usize = 256 << 20;

/// Weight that a block keeps for its header, its transaction count and a coinbase with one output.
pub const RESERVED_WEIGHT: u64 = 1_000;

/// Any cluster fits into a block, even one child of the heaviest possible parents. A chunk that fits
/// into no block would hold back its cluster for ever.
const _: () = assert!(
    (MAX_CLUSTER as u64 - 1) * MAX_WEIGHT + MAX_CHILD_WEIGHT + RESERVED_WEIGHT <= W_MAX,
    "a cluster may not fit into a block"
);

/// Memory of an entry besides its bytes and inputs: its places in the maps, which can be half empty.
const ENTRY_BYTES: usize = 1_300;
/// Memory for each input.
const SPEND_BYTES: usize = 300;
/// What a payment with one input and two outputs counts for. A pool with less room is full.
const PAYMENT_BYTES: usize = 8_028 + SPEND_BYTES + ENTRY_BYTES;
/// The weight of such a payment.
const PAYMENT_WEIGHT: u64 = 8_970;

/// A transaction whose fee is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payment {
    pub txid: Hash32,
    pub wtxid: Hash32,
    /// The encoded transaction.
    pub bytes: Arc<[u8]>,
    pub spends: Vec<OutPoint>,
    pub fee: u64,
    pub weight: u64,
    /// Atoms of the smallest spendable output.
    pub smallest_output: Option<u64>,
}

impl Payment {
    /// `None` for a coinbase, which cannot wait. `hash` is `SHA3-256(tag ‖ data)`.
    pub fn new(hash: impl Fn(u8, &[u8]) -> Hash32, tx: &Transaction, fee: u64) -> Option<Payment> {
        let BaseTx::Spend(spend) = tx.base() else {
            return None;
        };
        let bytes = tx.encode();
        let amounts = spend.outputs.as_slice().iter().filter_map(|o| match o {
            TxOut::Spendable(o) => Some(o.amount.get()),
            TxOut::BurnData(_) => None,
        });
        let schemes = tx.witness().as_slice().iter().map(|w| match w.scheme {
            SchemeId::Sha2_128s => weight::SchemeId::SlhDsaSha2_128s,
            SchemeId::Shake128s => weight::SchemeId::SlhDsaShake128s,
        });
        let measure = TxMeasure {
            wire_bytes: bytes.len() as u64,
            schemes: schemes.collect(),
            spendables: amounts.clone().count() as u64,
        };
        Some(Payment {
            txid: txid(&hash, tx.base()),
            wtxid: wtxid(&hash, tx),
            spends: spend.inputs.as_slice().iter().map(|i| i.prevout).collect(),
            fee,
            weight: tx_weight(&ExtraSigWeight::TESTNET_V0, &measure)?,
            smallest_output: amounts.min(),
            bytes: bytes.into(),
        })
    }

    /// What it counts for in a pool, in bytes.
    pub fn memory(&self) -> usize {
        self.bytes.len() + self.spends.len() * SPEND_BYTES + ENTRY_BYTES
    }
}

/// The least fee for `weight` at `rate`, in atoms for 1,000 units of weight.
pub fn fee_at(rate: u64, weight: u64) -> u64 {
    let fee = (u128::from(rate) * u128::from(weight)).div_ceil(1_000);
    u64::try_from(fee).unwrap_or(u64::MAX)
}

/// The chunk of a waiting transaction in its cluster without what depends on the transaction.
#[derive(Debug, Clone, Copy)]
pub struct OwnChunk {
    fee: u64,
    weight: u64,
}

impl OwnChunk {
    pub fn reaches(&self, rate: u64) -> bool {
        self.fee >= fee_at(rate, self.weight)
    }
}

/// The next of 1,000, 1,250, 1,563, 1,954 and so on that is not below `rate`. Nodes tell each other
/// their lowest rate in these steps, so that it does not identify them.
pub fn step_from(rate: u64) -> u64 {
    let mut step = MIN_RATE;
    while step < rate {
        step = step.saturating_add(step.div_ceil(4));
    }
    step
}

/// Why a transaction is not kept. None of these makes it invalid, and it can still be mined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// It waits already, perhaps with another signature.
    Known,
    TooHeavy,
    /// It spends an output of a waiting transaction and weighs over [`MAX_CHILD_WEIGHT`].
    ChildTooHeavy,
    /// An output is below [`MIN_OUTPUT`].
    OutputTooSmall,
    /// Its cluster would have more than [`MAX_CLUSTER`] transactions.
    ClusterFull,
    /// It spends a coin that a waiting transaction spends, and an output of that one or of one that
    /// depends on it.
    SpendsReplaced,
    /// The fee is below this. With exactly this fee, no fee is too low, but the transaction can
    /// still be [`Refusal::WorseForMiners`] or find the pool [`Refusal::Full`].
    FeeTooLow {
        needed: u64,
    },
    /// It pays enough in total, but a miner would earn less with it than with what it replaces.
    WorseForMiners,
    /// The pool is full of transactions that pay more.
    Full,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::Known => f.write_str("the transaction is waiting already"),
            Refusal::TooHeavy => write!(f, "it weighs more than {MAX_WEIGHT}"),
            Refusal::ChildTooHeavy => write!(
                f,
                "it spends an output that is in no block yet, and weighs more than {MAX_CHILD_WEIGHT}"
            ),
            Refusal::OutputTooSmall => write!(f, "an output is below {MIN_OUTPUT} atoms"),
            Refusal::ClusterFull => write!(
                f,
                "it would be connected to more than {} waiting transactions",
                MAX_CLUSTER - 1
            ),
            Refusal::SpendsReplaced => f.write_str("it spends an output that it replaces"),
            Refusal::FeeTooLow { needed } => {
                write!(f, "the fee must be at least {needed} atoms")
            }
            Refusal::WorseForMiners => {
                f.write_str("it pays less for its weight than what it replaces")
            }
            Refusal::Full => f.write_str("the waiting list is full of transactions that pay more"),
        }
    }
}

impl std::error::Error for Refusal {}

/// The transactions that left when one was added. They are still valid, unless what replaced them
/// is mined.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Left {
    pub replaced: Vec<Hash32>,
    /// To make room.
    pub evicted: Vec<Hash32>,
}

/// Fee for weight, compared as a fraction. The weight is never 0.
#[derive(Debug, Clone, Copy)]
struct Rate {
    fee: u64,
    weight: u64,
}

impl Rate {
    /// The next rate above this one, in atoms for 1,000 units.
    fn beaten_by(self) -> u64 {
        let rate = u128::from(self.fee) * 1_000 / u128::from(self.weight);
        u64::try_from(rate).unwrap_or(u64::MAX).saturating_add(1)
    }
}

impl Ord for Rate {
    fn cmp(&self, other: &Self) -> Ordering {
        let left = u128::from(self.fee) * u128::from(other.weight);
        left.cmp(&(u128::from(other.fee) * u128::from(self.weight)))
    }
}

impl PartialOrd for Rate {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Rate {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Rate {}

/// Transactions of one cluster that a miner takes together, parents first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chunk {
    pub fee: u64,
    pub weight: u64,
    pub txids: Vec<Hash32>,
}

impl Chunk {
    fn rate(&self) -> Rate {
        Rate {
            fee: self.fee,
            weight: self.weight,
        }
    }
}

/// The place of a chunk among all: the worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Slot {
    rate: Rate,
    /// Position of the chunk in its cluster. Chunks of one cluster can pay the same, and then the
    /// first one still has to be mined first.
    index: usize,
    cluster: u64,
}

impl Ord for Slot {
    fn cmp(&self, other: &Self) -> Ordering {
        let order = self.rate.cmp(&other.rate);
        order
            .then(other.index.cmp(&self.index))
            .then(other.cluster.cmp(&self.cluster))
    }
}

impl PartialOrd for Slot {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

struct Entry {
    payment: Payment,
    /// When it came, in seconds.
    since: u64,
    /// Counts arrivals. A parent always comes before its children.
    arrival: u64,
    cluster: u64,
}

/// What [`Pool::add`] will do.
struct Plan {
    replaced: Vec<Hash32>,
    /// Clusters that `clusters` take the place of.
    old: BTreeSet<u64>,
    clusters: Vec<Vec<Chunk>>,
    evicted: Vec<Hash32>,
    /// The floor after the eviction.
    raised: Option<u64>,
}

/// The waiting transactions. All times are seconds of a clock that never goes back.
pub struct Pool {
    limit: usize,
    memory: usize,
    entries: HashMap<Hash32, Entry>,
    by_wtxid: HashMap<Hash32, Hash32>,
    spent: HashMap<OutPoint, Hash32>,
    /// The chunks of each cluster, the best first.
    clusters: HashMap<u64, Vec<Chunk>>,
    order: BTreeSet<Slot>,
    next_cluster: u64,
    next_arrival: u64,
    /// The floor after the last eviction, and its time.
    raised: (u64, u64),
}

impl Pool {
    /// An empty pool for at most `limit` bytes of memory, normally [`MEMORY`].
    pub fn new(limit: usize) -> Pool {
        Pool {
            limit,
            memory: 0,
            entries: HashMap::new(),
            by_wtxid: HashMap::new(),
            spent: HashMap::new(),
            clusters: HashMap::new(),
            order: BTreeSet::new(),
            next_cluster: 0,
            next_arrival: 0,
            raised: (0, 0),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Bytes of memory that the transactions count for.
    pub fn memory(&self) -> usize {
        self.memory
    }

    pub fn get(&self, txid: &Hash32) -> Option<&Payment> {
        self.entries.get(txid).map(|entry| &entry.payment)
    }

    pub fn by_wtxid(&self, wtxid: &Hash32) -> Option<&Payment> {
        self.get(self.by_wtxid.get(wtxid)?)
    }

    /// All `wtxid`s, in no order.
    pub fn wtxids(&self) -> impl Iterator<Item = &Hash32> {
        self.by_wtxid.keys()
    }

    /// The transactions after the arrival with the number `after`, or all, in the order in which they
    /// came, each with its number. Parents come before their children.
    pub fn arrivals(&self, after: Option<u64>) -> Vec<(u64, &Payment)> {
        let entries = self.entries.values().map(|e| (e.arrival, &e.payment));
        let mut entries: Vec<_> = entries
            .filter(|(arrival, _)| after.is_none_or(|after| *arrival > after))
            .collect();
        entries.sort_by_key(|(arrival, _)| *arrival);
        entries
    }

    /// All transactions with the times at which they came, parents first.
    pub fn with_times(&self) -> Vec<(&Payment, u64)> {
        let mut entries: Vec<_> = self.entries.values().collect();
        entries.sort_by_key(|entry| entry.arrival);
        let entries = entries.into_iter();
        entries.map(|e| (&e.payment, e.since)).collect()
    }

    /// The waiting transaction that spends `coin`.
    pub fn spender(&self, coin: &OutPoint) -> Option<&Payment> {
        self.get(self.spent.get(coin)?)
    }

    /// All chunks, those that pay most for their weight first.
    pub fn chunks(&self) -> impl Iterator<Item = &Chunk> {
        self.order.iter().rev().filter_map(|slot| self.chunk(slot))
    }

    fn chunk(&self, slot: &Slot) -> Option<&Chunk> {
        self.clusters.get(&slot.cluster)?.get(slot.index)
    }

    /// The lowest fee accepted now, in atoms for 1,000 units of weight. An eviction raises it above
    /// what was evicted, and then it falls back.
    pub fn floor(&self, now: u64) -> u64 {
        let (rate, at) = self.raised;
        let age = now.saturating_sub(at);
        let halvings = u32::try_from(age / FLOOR_HALF_LIFE).unwrap_or(u32::MAX);
        let rate = rate.checked_shr(halvings).unwrap_or(0);
        // A straight line between two halvings.
        let part = u128::from(rate / 2) * u128::from(age % FLOOR_HALF_LIFE);
        let fallen = (part / u128::from(FLOOR_HALF_LIFE)) as u64;
        MIN_RATE.max(rate - fallen)
    }

    /// The lowest rate worth asking other nodes for. In a full pool a transaction must pay more than
    /// the worst chunk, which can be far above the [floor](Pool::floor).
    pub fn wanted(&self, now: u64) -> u64 {
        let floor = self.floor(now);
        let full = self.memory + PAYMENT_BYTES > self.limit;
        let worst = self.order.first().filter(|_| full);
        worst.map_or(floor, |slot| floor.max(slot.rate.beaten_by()))
    }

    /// Whether a waiting transaction reaches `rate` without what depends on it. This is how another
    /// node judges it, because the children arrive after it.
    pub fn reaches(&self, txid: &Hash32, rate: u64) -> bool {
        self.own_chunk(txid)
            .is_some_and(|chunk| chunk.reaches(rate))
    }

    /// What [`Pool::reaches`] compares with a rate. It says nothing any more once the mempool changes.
    pub fn own_chunk(&self, txid: &Hash32) -> Option<OwnChunk> {
        let entry = self.entries.get(txid)?;
        let after = self.with_descendants(HashSet::from([*txid]));
        let mut members = self.members(&BTreeSet::from([entry.cluster]));
        members.retain(|member| member.txid == *txid || !after.contains(&member.txid));
        let chunks = best_chunks(&members);
        let chunk = chunks.iter().find(|chunk| chunk.txids.contains(txid))?;
        Some(OwnChunk {
            fee: chunk.fee,
            weight: chunk.weight,
        })
    }

    /// The lowest rate at which a payment is mined within `blocks` blocks, if nothing better comes
    /// and all miners have the same transactions. It is not below the rate that nodes tell each other
    /// ([`step_from`]), or no peer would hear of the payment.
    pub fn rate_within(&self, blocks: u64, now: u64) -> u64 {
        // A block without the payment has no room left for it, so this much is better.
        let mut room = blocks.saturating_mul(W_MAX - RESERVED_WEIGHT - PAYMENT_WEIGHT);
        // The best that would leave no room for the payment has to come after it.
        let in_the_way = self.chunks().find(|chunk| {
            let fits = chunk.weight <= room;
            room = room.saturating_sub(chunk.weight);
            !fits
        });
        let wanted = step_from(self.wanted(now));
        in_the_way.map_or(wanted, |chunk| wanted.max(chunk.rate().beaten_by()))
    }

    /// Whether [`Pool::add`] would keep `payment`. Signatures cost the most to check, so ask this
    /// before.
    pub fn check(&self, payment: &Payment, now: u64) -> Result<(), Refusal> {
        self.plan(payment, now, false).map(|_| ())
    }

    /// Adds a valid transaction, or changes nothing. The caller has checked it on top of the active
    /// chain and the waiting transactions that it depends on.
    pub fn add(&mut self, payment: Payment, now: u64) -> Result<Left, Refusal> {
        let plan = self.plan(&payment, now, false)?;
        Ok(self.apply(payment, plan, now, now))
    }

    /// Like [`Pool::add`], for a transaction that was in a block that left the active chain, or that
    /// waited before this change ([`Pool::restart`]). The rates and the smallest output do not
    /// apply, because a miner or this node has already accepted it. `since` is when it came.
    ///
    /// This can go over the limit on memory. A parent comes back before the child that pays for it,
    /// so call [`Pool::make_room`] only when all are back.
    ///
    /// [`Refusal::ChildTooHeavy`] and [`Refusal::ClusterFull`] can pass with the next block.
    pub fn add_back(&mut self, payment: Payment, since: u64, now: u64) -> Result<Left, Refusal> {
        let plan = self.plan(&payment, now, true)?;
        Ok(self.apply(payment, plan, since, now))
    }

    /// Gives up the worst chunks until the rest fits into memory, and returns them.
    pub fn make_room(&mut self, now: u64) -> Vec<Hash32> {
        let mut memory = self.memory;
        let mut evicted = Vec::new();
        let mut worst = None;
        for slot in &self.order {
            if memory <= self.limit {
                break;
            }
            let txids = self.chunk(slot).map_or(&[][..], |chunk| &chunk.txids);
            let payments = txids.iter().filter_map(|txid| self.get(txid));
            memory -= payments.map(Payment::memory).sum::<usize>();
            evicted.extend(txids);
            worst = Some(slot.rate);
        }
        if let Some(worst) = worst {
            self.raised = (self.above(worst, now), now);
            self.take_out(&evicted.iter().copied().collect());
        }
        evicted
    }

    /// The floor after a chunk with this rate was given up.
    fn above(&self, given_up: Rate, now: u64) -> u64 {
        let rate = (u128::from(given_up.fee) * 1_000).div_ceil(u128::from(given_up.weight));
        let rate = u64::try_from(rate).unwrap_or(u64::MAX);
        rate.saturating_add(MIN_RATE).max(self.floor(now))
    }

    /// An empty pool with the same limit and floor, and all transactions with the times at which
    /// they came, parents first. After blocks have left the active chain, add back the transactions
    /// of these blocks and then these, because a parent must be there before its children.
    pub fn restart(self) -> (Pool, Vec<(Payment, u64)>) {
        let mut pool = Pool::new(self.limit);
        pool.raised = self.raised;
        let mut entries: Vec<_> = self.entries.into_values().collect();
        entries.sort_by_key(|entry| entry.arrival);
        let entries = entries.into_iter().map(|e| (e.payment, e.since));
        (pool, entries.collect())
    }

    fn plan(&self, new: &Payment, now: u64, was_kept: bool) -> Result<Plan, Refusal> {
        if self.entries.contains_key(&new.txid) {
            return Err(Refusal::Known);
        }
        if new.weight > MAX_WEIGHT {
            return Err(Refusal::TooHeavy);
        }
        if !was_kept && new.smallest_output.is_some_and(|atoms| atoms < MIN_OUTPUT) {
            return Err(Refusal::OutputTooSmall);
        }

        let conflicts = new.spends.iter().filter_map(|coin| self.spent.get(coin));
        let replaced = self.with_descendants(conflicts.copied().collect());
        let parents = new.spends.iter().map(|coin| coin.txid);
        let parents: Vec<_> = parents
            .filter(|txid| self.entries.contains_key(txid))
            .collect();
        if parents.iter().any(|parent| replaced.contains(parent)) {
            return Err(Refusal::SpendsReplaced);
        }
        if !parents.is_empty() && new.weight > MAX_CHILD_WEIGHT {
            return Err(Refusal::ChildTooHeavy);
        }

        let old = self.clusters_of(replaced.iter().chain(&parents));
        let mut members = self.members(&old);
        members.retain(|member| !replaced.contains(&member.txid));
        members.push(new);
        let clusters = components(&members);
        if clusters.iter().any(|cluster| cluster.len() > MAX_CLUSTER) {
            return Err(Refusal::ClusterFull);
        }

        // A transaction pays at least for itself, and for all that it replaces. With its parents it
        // reaches the floor.
        let own = fee_at(MIN_RATE, new.weight);
        let mut needed = 0;
        if !was_kept {
            let cluster = clusters
                .iter()
                .find(|c| c.iter().any(|p| p.txid == new.txid));
            let floor = self.floor(now);
            needed = own.max(cluster.map_or(0, |cluster| least_fee(cluster, new, floor)));
        }
        if !replaced.is_empty() {
            let fees = replaced.iter().filter_map(|txid| self.get(txid));
            let fees = fees.fold(0u64, |sum, payment| sum.saturating_add(payment.fee));
            needed = needed.max(fees.saturating_add(own));
        }
        if new.fee < needed {
            return Err(Refusal::FeeTooLow { needed });
        }
        let clusters: Vec<_> = clusters
            .iter()
            .map(|cluster| best_chunks(cluster))
            .collect();
        if !replaced.is_empty() {
            let before = old.iter().filter_map(|id| self.clusters.get(id)).flatten();
            if !better(before.collect(), clusters.iter().flatten().collect()) {
                return Err(Refusal::WorseForMiners);
            }
        }

        let mut plan = Plan {
            replaced: replaced.into_iter().collect(),
            old,
            clusters,
            evicted: Vec::new(),
            raised: None,
        };
        if !was_kept {
            self.plan_eviction(new, now, &mut plan)?;
        }
        Ok(plan)
    }

    /// Chooses the worst chunks until the rest fits into memory.
    fn plan_eviction(&self, new: &Payment, now: u64, plan: &mut Plan) -> Result<(), Refusal> {
        let memory_of = |txid: &Hash32| match self.get(txid) {
            Some(payment) => payment.memory(),
            None => new.memory(),
        };
        let mut memory = self.memory + new.memory();
        memory -= plan.replaced.iter().map(memory_of).sum::<usize>();
        if memory <= self.limit {
            return Ok(());
        }
        let mut changed = BTreeMap::new();
        for (cluster, chunks) in (self.next_cluster..).zip(&plan.clusters) {
            changed.extend(slots(cluster, chunks).zip(chunks));
        }
        let kept = self.order.iter();
        let mut kept = kept
            .filter(|slot| !plan.old.contains(&slot.cluster))
            .filter_map(|slot| Some((*slot, self.chunk(slot)?)))
            .peekable();
        let mut changed = changed.into_iter().peekable();
        let mut worst = Rate { fee: 0, weight: 1 };
        while memory > self.limit {
            let from_changed = match (kept.peek(), changed.peek()) {
                (Some((a, _)), Some((b, _))) => b < a,
                (kept, _) => kept.is_none(),
            };
            let next = if from_changed {
                changed.next()
            } else {
                kept.next()
            };
            let Some((slot, chunk)) = next else {
                return Err(Refusal::Full);
            };
            if chunk.txids.contains(&new.txid) {
                return Err(Refusal::Full);
            }
            memory -= chunk.txids.iter().map(memory_of).sum::<usize>();
            plan.evicted.extend(&chunk.txids);
            worst = slot.rate;
        }
        plan.raised = Some(self.above(worst, now));
        Ok(())
    }

    fn apply(&mut self, payment: Payment, plan: Plan, since: u64, now: u64) -> Left {
        for cluster in &plan.old {
            self.drop_cluster(*cluster);
        }
        for txid in &plan.replaced {
            self.forget(txid);
        }
        self.memory += payment.memory();
        self.by_wtxid.insert(payment.wtxid, payment.txid);
        for coin in &payment.spends {
            self.spent.insert(*coin, payment.txid);
        }
        let entry = Entry {
            since,
            arrival: self.next_arrival,
            cluster: self.next_cluster,
            payment,
        };
        self.next_arrival += 1;
        self.entries.insert(entry.payment.txid, entry);
        for chunks in plan.clusters {
            self.put_cluster(chunks);
        }
        self.take_out(&plan.evicted.iter().copied().collect());
        if let Some(rate) = plan.raised {
            self.raised = (rate, now);
        }
        Left {
            replaced: plan.replaced,
            evicted: plan.evicted,
        }
    }

    /// Takes out what a new block of the active chain contains, and what cannot be mined after it
    /// because it spends the same coins. Returns the latter, with all that depends on it.
    ///
    /// `block` has the `txid` and the inputs of each transaction but the coinbase.
    pub fn confirm<'a>(
        &mut self,
        block: impl IntoIterator<Item = (Hash32, &'a [OutPoint])>,
    ) -> Vec<Hash32> {
        let mut mined = HashSet::new();
        let mut conflicts = HashSet::new();
        for (txid, spends) in block {
            let spenders = spends.iter().filter_map(|coin| self.spent.get(coin));
            conflicts.extend(spenders.filter(|spender| **spender != txid));
            if self.entries.contains_key(&txid) {
                mined.insert(txid);
            }
        }
        let conflicts = self.with_descendants(conflicts);
        mined.extend(&conflicts);
        self.take_out(&mined);
        conflicts.into_iter().collect()
    }

    /// Takes out transactions, such as those of a block that the full check has refused, and all
    /// that depends on them. Returns everything that left.
    pub fn remove(&mut self, txids: impl IntoIterator<Item = Hash32>) -> Vec<Hash32> {
        let mut gone: HashSet<_> = txids.into_iter().collect();
        gone.retain(|txid| self.entries.contains_key(txid));
        let gone = self.with_descendants(gone);
        self.take_out(&gone);
        gone.into_iter().collect()
    }

    /// Takes out what came before `time`, with all that depends on it.
    pub fn expire(&mut self, time: u64) -> Vec<Hash32> {
        let entries = self.entries.iter();
        let old = entries.filter(|(_, entry)| entry.since < time);
        let old: Vec<_> = old.map(|(txid, _)| *txid).collect();
        self.remove(old)
    }

    /// The transactions for a block with room for `weight` and `count` of them, parents first, as
    /// far as possible those that pay most. A chunk that does not fit is left out whole, and so are
    /// the later chunks of its cluster, which may depend on it.
    pub fn select(&self, mut weight: u64, mut count: usize) -> Vec<Hash32> {
        let mut chosen = Vec::new();
        let mut skipped = HashSet::new();
        for slot in self.order.iter().rev() {
            let Some(chunk) = self
                .chunk(slot)
                .filter(|_| !skipped.contains(&slot.cluster))
            else {
                continue;
            };
            if chunk.weight > weight || chunk.txids.len() > count {
                skipped.insert(slot.cluster);
                continue;
            }
            weight -= chunk.weight;
            count -= chunk.txids.len();
            chosen.extend(&chunk.txids);
        }
        chosen
    }

    fn clusters_of<'a>(&self, txids: impl Iterator<Item = &'a Hash32>) -> BTreeSet<u64> {
        txids
            .filter_map(|txid| Some(self.entries.get(txid)?.cluster))
            .collect()
    }

    /// The transactions of `clusters`, parents first.
    fn members(&self, clusters: &BTreeSet<u64>) -> Vec<&Payment> {
        let chunks = clusters.iter().filter_map(|id| self.clusters.get(id));
        let txids = chunks.flatten().flat_map(|chunk| &chunk.txids);
        let mut entries: Vec<_> = txids.filter_map(|txid| self.entries.get(txid)).collect();
        entries.sort_by_key(|entry| entry.arrival);
        entries.into_iter().map(|entry| &entry.payment).collect()
    }

    /// `txids` and all that depends on them.
    fn with_descendants(&self, mut txids: HashSet<Hash32>) -> HashSet<Hash32> {
        for member in self.members(&self.clusters_of(txids.iter())) {
            if member.spends.iter().any(|coin| txids.contains(&coin.txid)) {
                txids.insert(member.txid);
            }
        }
        txids
    }

    /// Takes out `txids`. What depends on them stays.
    fn take_out(&mut self, txids: &HashSet<Hash32>) {
        let old = self.clusters_of(txids.iter());
        let mut members = self.members(&old);
        members.retain(|member| !txids.contains(&member.txid));
        let clusters = components(&members);
        let clusters: Vec<_> = clusters
            .iter()
            .map(|cluster| best_chunks(cluster))
            .collect();
        for cluster in old {
            self.drop_cluster(cluster);
        }
        for txid in txids {
            self.forget(txid);
        }
        for chunks in clusters {
            self.put_cluster(chunks);
        }
    }

    /// Forgets an entry whose cluster is already gone.
    fn forget(&mut self, txid: &Hash32) {
        let Some(Entry { payment, .. }) = self.entries.remove(txid) else {
            return;
        };
        self.memory -= payment.memory();
        self.by_wtxid.remove(&payment.wtxid);
        for coin in &payment.spends {
            self.spent.remove(coin);
        }
    }

    fn drop_cluster(&mut self, cluster: u64) {
        for slot in slots(cluster, &self.clusters.remove(&cluster).unwrap_or_default()) {
            self.order.remove(&slot);
        }
    }

    fn put_cluster(&mut self, chunks: Vec<Chunk>) {
        let cluster = self.next_cluster;
        self.next_cluster += 1;
        for txid in chunks.iter().flat_map(|chunk| &chunk.txids) {
            if let Some(entry) = self.entries.get_mut(txid) {
                entry.cluster = cluster;
            }
        }
        self.order.extend(slots(cluster, &chunks));
        self.clusters.insert(cluster, chunks);
    }
}

fn slots(cluster: u64, chunks: &[Chunk]) -> impl Iterator<Item = Slot> + '_ {
    let chunks = chunks.iter().enumerate();
    chunks.map(move |(index, chunk)| Slot {
        rate: chunk.rate(),
        index,
        cluster,
    })
}

/// Splits `members` into clusters. Both have parents first.
fn components<'a>(members: &[&'a Payment]) -> Vec<Vec<&'a Payment>> {
    let mut clusters: Vec<Vec<&Payment>> = Vec::new();
    let mut place: HashMap<Hash32, usize> = HashMap::new();
    for &member in members {
        let parents = member.spends.iter().filter_map(|c| place.get(&c.txid));
        let joined: BTreeSet<usize> = parents.copied().collect();
        // The clusters of all parents become one, in the place of the first.
        let mut joined = joined.into_iter();
        let into = joined.next().unwrap_or(clusters.len());
        if into == clusters.len() {
            clusters.push(Vec::new());
        }
        for from in joined {
            let moved = std::mem::take(&mut clusters[from]);
            for payment in &moved {
                place.insert(payment.txid, into);
            }
            clusters[into].extend(moved);
        }
        place.insert(member.txid, into);
        clusters[into].push(member);
    }
    clusters.retain(|cluster| !cluster.is_empty());
    clusters
}

/// For each member, the set of its parents: bit `i` stands for `cluster[i]`.
fn parent_masks(cluster: &[&Payment]) -> Vec<u32> {
    let bit = |txid: &Hash32| cluster.iter().position(|p| p.txid == *txid);
    let mask = |payment: &&Payment| {
        let parents = payment.spends.iter().filter_map(|coin| bit(&coin.txid));
        parents.fold(0, |mask, parent| mask | 1 << parent)
    };
    cluster.iter().map(mask).collect()
}

/// The least fee with which `new` is in a chunk that pays at least `rate`, whatever it pays now.
///
/// The surplus of a set is what it pays above `rate`. The chunks that reach `rate` are together the
/// largest set of the highest surplus that contains the parents of its members. So `new` is among
/// them once the best set with it has as much as the best without it, which may be empty.
fn least_fee(cluster: &[&Payment], new: &Payment, rate: u64) -> u64 {
    let parents = parent_masks(cluster);
    // In thousandths of an atom.
    let surplus = |p: &Payment| {
        let fee = if p.txid == new.txid { 0 } else { p.fee };
        i128::from(fee) * 1_000 - i128::from(rate) * i128::from(p.weight)
    };
    let (mut with, mut without) = (i128::MIN, 0);
    for mask in 1u32..1 << cluster.len() {
        let mut members = (0..cluster.len()).filter(|i| mask >> i & 1 == 1);
        if members.clone().any(|i| parents[i] & !mask != 0) {
            continue;
        }
        let sum: i128 = members.clone().map(|i| surplus(cluster[i])).sum();
        let best = if members.any(|i| cluster[i].txid == new.txid) {
            &mut with
        } else {
            &mut without
        };
        *best = sum.max(*best);
    }
    // Below 0 if others pay for it.
    let missing = without.saturating_sub(with).max(0) as u128;
    u64::try_from(missing.div_ceil(1_000)).unwrap_or(u64::MAX)
}

/// The best order of a cluster of at most [`MAX_CLUSTER`] transactions with parents first.
///
/// The first chunk is the set that pays most for its weight among all sets that contain the parents
/// of their members. The next one is the best of the rest, and so on. No other order earns a miner
/// more, however much of it fits into a block.
fn best_chunks(cluster: &[&Payment]) -> Vec<Chunk> {
    let parents = parent_masks(cluster);
    let within = |mask: u32| (0..cluster.len()).filter(move |i| mask >> i & 1 == 1);
    let mut left = (1u32 << cluster.len()) - 1;
    let mut chunks = Vec::new();
    while left != 0 {
        let mut best: Option<(Rate, u32)> = None;
        for mask in 1..=left {
            if mask & !left != 0 || within(mask).any(|i| parents[i] & left & !mask != 0) {
                continue;
            }
            let zero = Rate { fee: 0, weight: 0 };
            let rate = within(mask).fold(zero, |sum, i| Rate {
                fee: sum.fee.saturating_add(cluster[i].fee),
                weight: sum.weight + cluster[i].weight,
            });
            // Of equal sets the smallest, because small chunks fit into more gaps.
            let better = best.is_none_or(|(top, set)| {
                let fewer = set.count_ones().cmp(&mask.count_ones());
                rate.cmp(&top).then(fewer).is_gt()
            });
            if better {
                best = Some((rate, mask));
            }
        }
        // The rest itself is such a set, so there always is one.
        let Some((rate, mask)) = best else {
            break;
        };
        chunks.push(Chunk {
            fee: rate.fee,
            weight: rate.weight,
            txids: within(mask).map(|i| cluster[i].txid).collect(),
        });
        left &= !mask;
    }
    chunks
}

/// Whether a miner earns with `after` at least as much as with `before` in any amount of block
/// space, and more in some. A chunk that fits in part counts in part.
fn better(mut before: Vec<&Chunk>, mut after: Vec<&Chunk>) -> bool {
    before.sort_by_key(|chunk| std::cmp::Reverse(chunk.rate()));
    after.sort_by_key(|chunk| std::cmp::Reverse(chunk.rate()));
    let ends = |chunks: &[&Chunk]| {
        let ends = chunks.iter().scan(0, |end, chunk| {
            *end += chunk.weight;
            Some(*end)
        });
        ends.collect::<Vec<u64>>()
    };
    // Between two of these points both earnings are straight lines.
    let mut points = ends(&before);
    points.extend(ends(&after));
    let compare = points.into_iter().map(|space| {
        let (whole, part, weight) = earned(&after, space);
        let (whole_before, part_before, weight_before) = earned(&before, space);
        let after = (whole * weight + part) * weight_before;
        after.cmp(&((whole_before * weight_before + part_before) * weight))
    });
    let compare: Vec<_> = compare.collect();
    compare.iter().all(|c| c.is_ge()) && compare.iter().any(|c| c.is_gt())
}

/// What `space` earns from sorted chunks: whole atoms, and a part as a fraction. No product here
/// leaves 128 bits: fees are below 2^51, and weights of so few chunks below 2^27.
fn earned(chunks: &[&Chunk], mut space: u64) -> (u128, u128, u128) {
    let mut whole = 0;
    for chunk in chunks {
        if chunk.weight > space {
            let part = u128::from(chunk.fee) * u128::from(space);
            return (whole, part, u128::from(chunk.weight));
        }
        whole += u128::from(chunk.fee);
        space -= chunk.weight;
    }
    (whole, 0, 1)
}
