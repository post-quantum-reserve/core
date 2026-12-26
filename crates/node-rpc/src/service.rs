//! The node behind the interface: the chain, the transactions that wait for a block, and the
//! methods. [`Mempool`] decides which transactions to keep and which to mine first
//! (`docs/mempool.md`).
//!
//! Both are shared with the peer-to-peer side of the node, if it has one. New blocks and
//! transactions then go through that side ([`Peers`]), so that the peers hear of them.
//!
//! Locks: the store before the mempool, and neither while [`Peers`] is called. The mempool is not
//! locked while a template is checked, because the peers' threads look into it.

use crate::chain_spec::ChainSpec;
use crate::hex::Hex;
use crate::jsonrpc::{result, Params, RpcError, Service};
use crate::template::build;
use core_types::asert::expand;
use core_types::chainwork::{block_work, ChainWork};
use core_types::codec::{txid, BlockHeader, CodecError, Reader, Transaction, Wire, MAX_BLOCK_TXS};
use core_types::emission::subsidy_at_height;
use core_types::u256::U256;
use core_types::weight::W_MAX;
use core_types::Hash32;
use node::chain::{Added, ChainStore};
use node::error::StoreError;
use node::fs::ArchiveFs;
use node::index::{BlockEntry, UtxoIndex};
use node::mempool::{Mempool, Refused};
use node::p2p::storage::StoreAndPool;
use node::p2p::sync::MAX_FUTURE;
use node::pool::{Refusal, RESERVED_WEIGHT};
use node::rules::sha3;
use node::template::TemplateRules;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::borrow::Cow;
use std::io::{self, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The part of a node that talks to other nodes.
pub trait Peers: Send + Sync {
    /// Checks a block, stores it, and tells the peers if it is the new tip. If it is preferred, it wins
    /// a tie.
    fn add_block(&self, block: &[u8], prefer: bool) -> Result<Added, StoreError>;

    /// Checks a transaction, keeps it in the mempool that the [`Node`] has too, and tells the peers.
    /// One that waits already counts as refused with [`Refusal::Known`].
    fn add_payment(&self, tx: &Transaction) -> Result<Result<(), Refused>, StoreError>;
}

pub struct Node<F, I, R> {
    network: &'static str,
    genesis_id: Hash32,
    /// Seconds since 1970.
    clock: fn() -> u64,
    chain: Arc<StoreAndPool<ChainStore<F, I, R>>>,
    peers: Option<Box<dyn Peers>>,
    /// Whether the full check has refused the last block with transactions.
    fault: AtomicBool,
    /// What the operator was last told about the file of waiting transactions.
    told: Mutex<Option<String>>,
}

/// The node during one call, with the store locked.
struct State<'a, F, I, R> {
    store: MutexGuard<'a, ChainStore<F, I, R>>,
    mempool: &'a Mutex<Mempool>,
    fault: &'a AtomicBool,
}

impl From<StoreError> for RpcError {
    fn from(e: StoreError) -> Self {
        RpcError::new(RpcError::INTERNAL, e.to_string())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoParams {}

#[derive(Serialize)]
struct ChainInfo {
    genesis_id: Hex<Hash32>,
    height: u64,
    tip: Hex<Hash32>,
    timestamp: u64,
    n_bits: u32,
    /// Expected number of hashes in the whole chain.
    chain_work: Hex<Vec<u8>>,
    pending_transactions: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TemplateParams {
    /// Who gets the subsidy and the fees.
    locking_digest: Hex<Hash32>,
    /// Weight to keep free for a coinbase that the caller will put in place of this one.
    coinbase_weight: Option<u64>,
}

/// The heaviest coinbase: 1,024 outputs that weigh 512 each, and less than 200 bytes around them.
const MAX_COINBASE_WEIGHT: u64 = 1_024 * 512 + 200;

#[derive(Serialize)]
struct Template {
    height: u64,
    parent: Hex<Hash32>,
    /// `pow_hash`, read as a big-endian number, must not be above it.
    target: Hex<Hash32>,
    reward_atoms: u64,
    fee_atoms: u64,
    block: Hex<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckParams {
    block: Hex<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitParams {
    block: Hex<Vec<u8>>,
    /// Whether it wins a tie with the active tip.
    #[serde(default)]
    prefer: bool,
}

#[derive(Serialize)]
struct Checked {
    valid: bool,
}

#[derive(Serialize)]
struct Submitted {
    status: &'static str,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendParams {
    transaction: Hex<Vec<u8>>,
}

#[derive(Serialize)]
struct Sent {
    txid: Hex<Hash32>,
    fee_atoms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingParams {
    after: Option<u64>,
}

/// Bytes of transactions in one answer of `getpending`. The last one can go over it by its own
/// size.
const PENDING_BYTES: usize = 2_000_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WithinParams {
    blocks: u32,
}

#[derive(Serialize)]
struct FeeRate {
    /// Atoms for 1,000 units of weight.
    rate: u64,
}

#[derive(Serialize)]
struct Waiting {
    /// If it changes from one page to the next, the pages do not fit together.
    tip: Hex<Hash32>,
    transactions: Vec<Hex<Vec<u8>>>,
    /// What to pass as `after` for the rest.
    next: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeightParams {
    height: u64,
}

#[derive(Serialize)]
struct BlockAt {
    id: Hex<Hash32>,
    block: Hex<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkParams {
    block_id: Hex<Hash32>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
struct WorkAbove {
    /// The block and the ones after it.
    blocks: u64,
    /// Expected number of hashes in these blocks.
    work: Hex<Hash32>,
    /// `work` divided by the work of one block at the tip's difficulty, rounded down.
    blocks_at_tip_difficulty: u64,
}

impl<F: ArchiveFs, I: UtxoIndex, R: TemplateRules> Node<F, I, R> {
    pub fn new(
        network: &'static str,
        genesis_id: Hash32,
        store: ChainStore<F, I, R>,
        clock: fn() -> u64,
    ) -> Self {
        let mempool = Mutex::new(Mempool::new(store.tip()));
        let store = Arc::new(Mutex::new(store));
        Node::sharing(
            network,
            genesis_id,
            Arc::new(StoreAndPool { store, mempool }),
            clock,
            None,
        )
    }

    /// Like [`Node::new`], with a store and a mempool that `peers` use too.
    pub fn sharing(
        network: &'static str,
        genesis_id: Hash32,
        chain: Arc<StoreAndPool<ChainStore<F, I, R>>>,
        clock: fn() -> u64,
        peers: Option<Box<dyn Peers>>,
    ) -> Self {
        Node {
            network,
            genesis_id,
            clock,
            chain,
            peers,
            fault: AtomicBool::new(false),
            told: Mutex::default(),
        }
    }

    /// Keeps the waiting transactions in this file, so that a restart does not lose them.
    pub fn keep_waiting_in(self, path: impl Into<PathBuf>) -> io::Result<Self> {
        let mempool = self.chain.mempool.lock();
        mempool
            .unwrap_or_else(PoisonError::into_inner)
            .keep_in(path)?;
        Ok(self)
    }

    fn state(&self) -> Result<State<'_, F, I, R>, RpcError> {
        if self.peers.is_none() {
            self.tell()?;
        }
        Ok(State {
            store: lock(&self.chain.store)?,
            mempool: &self.chain.mempool,
            fault: &self.fault,
        })
    }

    /// Tells the operator once if the file of waiting transactions could not be written during an
    /// earlier call. A node with peers changes the mempool between the calls too, so there the
    /// program that owns it has to look.
    fn tell(&self) -> Result<(), RpcError> {
        let failure = lock(&self.chain.mempool)?.save_failure().map(str::to_owned);
        let mut told = lock(&self.told)?;
        if *told != failure {
            if let Some(reason) = &failure {
                // `eprintln!` panics if the output goes to the same full disk.
                let text = "Waiting payments cannot be saved for a restart";
                let _ = writeln!(io::stderr(), "{text}: {reason}");
            }
            *told = failure;
        }
        Ok(())
    }
}

fn lock<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, RpcError> {
    let message = "the node failed earlier and must be restarted";
    mutex
        .lock()
        .map_err(|_| RpcError::new(RpcError::INTERNAL, message))
}

impl<F: ArchiveFs, I: UtxoIndex, R: TemplateRules> State<'_, F, I, R> {
    /// The mempool, in step with the chain. While this is held, only short work may follow.
    fn mempool(&self, clock: u64) -> Result<MutexGuard<'_, Mempool>, RpcError> {
        let mut mempool = lock(self.mempool)?;
        mempool.follow(&self.store, clock)?;
        Ok(mempool)
    }

    /// The next block, which has passed every rule except proof of work.
    ///
    /// If the rules for blocks refuse what the rules for single transactions accepted, one of them
    /// is wrong. The miner then gets a block without transactions at once, because mining must go
    /// on. The next call looks for the transaction that is to blame, and takes it out.
    fn template(
        &self,
        payee: &Hash32,
        coinbase_weight: u64,
        clock: u64,
    ) -> Result<Template, RpcError> {
        let mempool = self.mempool(clock)?;
        // The header and the number of transactions weigh 147 at most.
        let room = W_MAX - RESERVED_WEIGHT.max(147 + coinbase_weight);
        let chosen = mempool.pool().select(room, MAX_BLOCK_TXS - 1);
        let chosen = chosen.iter().filter_map(|id| mempool.pool().get(id));
        let chosen: Result<Vec<_>, _> = chosen
            .map(|payment| {
                Ok((
                    Transaction::decode(&payment.bytes)?,
                    payment.fee,
                    payment.txid,
                ))
            })
            .collect();
        drop(mempool);
        let chosen = chosen.map_err(|_: CodecError| {
            RpcError::new(RpcError::INTERNAL, "a waiting transaction is damaged")
        })?;
        if let Some(template) = self.block_of(&chosen, payee, clock)? {
            self.fault.store(false, Ordering::SeqCst);
            return Ok(template);
        }
        let mut good = self.block_of(&[], payee, clock)?.ok_or_else(|| {
            let message = "this node's rules refuse even an empty block";
            RpcError::new(RpcError::INTERNAL, message)
        })?;
        if !self.fault.swap(true, Ordering::SeqCst) {
            return Ok(good);
        }
        // The first `low` transactions are fine, and the first `high` are not.
        let (mut low, mut high) = (0, chosen.len());
        while high - low > 1 {
            let middle = low + (high - low) / 2;
            match self.block_of(&chosen[..middle], payee, clock)? {
                Some(template) => (low, good) = (middle, template),
                None => high = middle,
            }
        }
        if let Some((_, _, txid)) = chosen.get(low) {
            lock(self.mempool)?.remove(*txid);
        }
        self.fault.store(false, Ordering::SeqCst);
        Ok(good)
    }

    /// The next block with these transactions, or `None` if the rules refuse it.
    fn block_of(
        &self,
        chosen: &[(Transaction, u64, Hash32)],
        payee: &Hash32,
        clock: u64,
    ) -> Result<Option<Template>, RpcError> {
        let txs: Vec<_> = chosen.iter().map(|(tx, ..)| tx.clone()).collect();
        // The inputs of valid transactions hold at most all coins, so the sum fits.
        let fees = chosen.iter().map(|(_, fee, _)| fee).sum();
        let ancestors = self.store.tip_ancestors();
        let Some(block) = build(&ancestors, &txs, fees, payee, clock) else {
            return Ok(None);
        };
        let bytes = block.encode();
        if !self.store.check_template(&bytes)? {
            return Ok(None);
        }
        let height = ancestors.height();
        let target = expand(block.header.n_bits.get()).unwrap_or(U256::ZERO);
        Ok(Some(Template {
            height,
            parent: Hex(block.header.prev_hash),
            target: Hex(target.to_be_bytes()),
            reward_atoms: subsidy_at_height(height) + fees,
            fee_atoms: fees,
            block: Hex(bytes),
        }))
    }

    fn waiting(&self, after: Option<u64>, clock: u64) -> Result<Waiting, RpcError> {
        let mempool = self.mempool(clock)?;
        let arrivals = mempool.arrivals(after);
        let mut bytes = 0;
        let fits = arrivals.iter().take_while(|(_, payment)| {
            let more = bytes < PENDING_BYTES;
            bytes += payment.bytes.len();
            more
        });
        let count = fits.count();
        let (page, rest) = arrivals.split_at(count);
        let transactions = page.iter().map(|(_, p)| Hex(p.bytes.to_vec()));
        Ok(Waiting {
            tip: Hex(self.store.tip()),
            transactions: transactions.collect(),
            next: page.last().map(|(at, _)| *at).filter(|_| !rest.is_empty()),
        })
    }

    fn fee_rate(&self, blocks: u32, clock: u64) -> Result<u64, RpcError> {
        Ok(self
            .mempool(clock)?
            .pool()
            .rate_within(blocks.into(), clock))
    }

    fn info(&self, genesis_id: Hash32, clock: u64) -> Result<ChainInfo, RpcError> {
        let pending_transactions = self.mempool(clock)?.waiting();
        let tip = self.tip()?;
        Ok(ChainInfo {
            genesis_id: Hex(genesis_id),
            height: self.store.height(),
            tip: Hex(tip.id),
            timestamp: tip.timestamp,
            n_bits: tip.n_bits,
            chain_work: Hex(tip
                .work
                .0
                .iter()
                .rev()
                .flat_map(|l| l.to_be_bytes())
                .collect()),
            pending_transactions,
        })
    }

    fn tip(&self) -> Result<BlockEntry, RpcError> {
        let tip = self.store.active_block(self.store.height())?;
        tip.ok_or_else(|| RpcError::new(RpcError::INTERNAL, "the active chain is empty"))
    }

    fn block_at(&self, height: u64) -> Result<Option<BlockAt>, RpcError> {
        let Some(id) = self.store.active_block(height)?.map(|entry| entry.id) else {
            return Ok(None);
        };
        let block = self.store.block(&id)?;
        Ok(block.map(|block| BlockAt {
            id: Hex(id),
            block: Hex(block),
        }))
    }

    fn work_above(&self, id: &Hash32) -> Result<Option<WorkAbove>, RpcError> {
        let Some(height) = self.store.active_height(id)? else {
            return Ok(None);
        };
        let tip = self.tip()?;
        // Genesis has no work, so nothing is missing if there is no block below.
        let below = height
            .checked_sub(1)
            .map(|h| self.store.active_block(h))
            .transpose()?;
        let below = below.flatten().map_or(ChainWork::ZERO, |entry| entry.work);
        let too_much = || RpcError::new(RpcError::INTERNAL, "the work is out of range");
        let work = work_between(&below, &tip.work).ok_or_else(too_much)?;
        let one = expand(tip.n_bits).and_then(|target| block_work(&target));
        let (blocks, _) = one
            .and_then(|one| work.div_rem(&one))
            .ok_or_else(too_much)?;
        Ok(Some(WorkAbove {
            blocks: self.store.height() - height + 1,
            work: Hex(work.to_be_bytes()),
            blocks_at_tip_difficulty: match blocks.0 {
                [blocks, 0, 0, 0] => blocks,
                _ => u64::MAX,
            },
        }))
    }
}

/// `to - from`, or `None` if that is negative or needs more than 256 bits.
fn work_between(from: &ChainWork, to: &ChainWork) -> Option<U256> {
    let mut out = [0; 6];
    let mut borrow = false;
    for (i, out) in out.iter_mut().enumerate() {
        let (limb, first) = to.0[i].overflowing_sub(from.0[i]);
        let (limb, second) = limb.overflowing_sub(u64::from(borrow));
        *out = limb;
        borrow = first || second;
    }
    match out {
        [a, b, c, d, 0, 0] if !borrow => Some(U256([a, b, c, d])),
        _ => None,
    }
}

fn refuse(reason: impl Into<Cow<'static, str>>) -> RpcError {
    RpcError::new(RpcError::TRANSACTION_REFUSED, reason)
}

impl<F, I, R> Service for Node<F, I, R>
where
    F: ArchiveFs + Send,
    I: UtxoIndex + Send,
    R: TemplateRules + Send,
{
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        match method {
            "getchainspec" => {
                let NoParams {} = params.read()?;
                result(&ChainSpec::new(self.network, self.genesis_id))
            }
            "getchaininfo" => {
                let NoParams {} = params.read()?;
                result(&self.state()?.info(self.genesis_id, (self.clock)())?)
            }
            "getblocktemplate" => {
                let params: TemplateParams = params.read()?;
                let weight = params.coinbase_weight.unwrap_or(0);
                if weight > MAX_COINBASE_WEIGHT {
                    let message = format!("coinbase_weight is at most {MAX_COINBASE_WEIGHT}");
                    return Err(RpcError::new(RpcError::INVALID_PARAMS, message));
                }
                let clock = (self.clock)();
                let payee = &params.locking_digest.0;
                result(&self.state()?.template(payee, weight, clock)?)
            }
            "checktemplate" => {
                let params: CheckParams = params.read()?;
                let valid = self.state()?.store.check_template(&params.block.0)?;
                result(&Checked { valid })
            }
            "submitblock" => {
                let params: SubmitParams = params.read()?;
                let status = self.submit(&params.block.0, params.prefer)?;
                result(&Submitted { status })
            }
            "sendtransaction" => {
                let params: SendParams = params.read()?;
                let tx = Transaction::decode(&params.transaction.0)
                    .map_err(|_| refuse("these bytes are not a transaction"))?;
                let id = txid(&sha3, tx.base());
                let fee_atoms = self.send(&tx, &id)?;
                result(&Sent {
                    txid: Hex(id),
                    fee_atoms,
                })
            }
            "getpending" => {
                let params: PendingParams = params.read()?;
                let waiting = self.state()?.waiting(params.after, (self.clock)())?;
                result(&waiting)
            }
            "getfeerate" => {
                let params: WithinParams = params.read()?;
                let rate = self.state()?.fee_rate(params.blocks, (self.clock)())?;
                result(&FeeRate { rate })
            }
            "getblock" => {
                let params: HeightParams = params.read()?;
                result(&self.state()?.block_at(params.height)?)
            }
            "getworkabove" => {
                let params: WorkParams = params.read()?;
                result(&self.state()?.work_above(&params.block_id.0)?)
            }
            _ => Err(RpcError::new(
                RpcError::UNKNOWN_METHOD,
                "there is no such method",
            )),
        }
    }
}

impl<F, I, R> Node<F, I, R>
where
    F: ArchiveFs + Send,
    I: UtxoIndex + Send,
    R: TemplateRules + Send,
{
    /// Adds a transaction to the waiting ones and returns its fee. One that waits already is fine.
    fn send(&self, tx: &Transaction, id: &Hash32) -> Result<u64, RpcError> {
        let clock = (self.clock)();
        let added = match &self.peers {
            Some(peers) => peers.add_payment(tx)?,
            None => {
                let state = self.state()?;
                let added = lock(state.mempool)?.add(&state.store, tx, clock)?;
                added.map(drop)
            }
        };
        match added {
            Ok(()) | Err(Refused::Unwanted(Refusal::Known)) => {}
            Err(refused) => return Err(refuse(refused.to_string())),
        }
        let mempool = lock(&self.chain.mempool)?;
        let payment = mempool.pool().get(id);
        let missing = || {
            let message = "the transaction was accepted, and has left the waiting ones already";
            RpcError::new(RpcError::INTERNAL, message)
        };
        payment.map(|payment| payment.fee).ok_or_else(missing)
    }

    fn submit(&self, block: &[u8], prefer: bool) -> Result<&'static str, RpcError> {
        // Such a block is not invalid, only early, so it is neither stored nor judged
        // (`rfcs/specs/wave2-tier1-consensus.md` §3.4 item 2).
        let header = BlockHeader::read(&mut Reader::new(block));
        if header.is_ok_and(|h| h.timestamp.get() > (self.clock)().saturating_add(MAX_FUTURE)) {
            return Ok("too_early");
        }
        let added = match &self.peers {
            Some(peers) => peers.add_block(block, prefer)?,
            None if prefer => self.state()?.store.prefer_block(block)?,
            None => self.state()?.store.add_block(block)?,
        };
        Ok(match added {
            Added::Active => {
                // Its payments wait again if it leaves the chain, so the list has to see it. The
                // block is stored either way, and after an error the next call goes on.
                drop(self.state()?.mempool((self.clock)()));
                "active"
            }
            Added::SideBranch => "side_branch",
            Added::Invalid => "invalid",
            Added::UnknownParent => "unknown_parent",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn differences_of_chain_work() {
        const ONES: u64 = u64::MAX;
        let work = |to, from| work_between(&ChainWork(from), &ChainWork(to));
        assert_eq!(
            work([5, 0, 0, 0, 0, 0], [3, 0, 0, 0, 0, 0]),
            Some(U256([2, 0, 0, 0]))
        );
        assert_eq!(work([7; 6], [7; 6]), Some(U256::ZERO));
        // 2^64 - 1, and twice 2^256 - 1: the borrow runs through every limb.
        assert_eq!(
            work([0, 1, 0, 0, 0, 0], [1, 0, 0, 0, 0, 0]),
            Some(U256([ONES, 0, 0, 0]))
        );
        assert_eq!(
            work([0, 0, 0, 0, 1, 0], [1, 0, 0, 0, 0, 0]),
            Some(U256([ONES; 4]))
        );
        assert_eq!(
            work([4, 0, 0, 0, 9, 3], [5, 0, 0, 0, 8, 3]),
            Some(U256([ONES; 4]))
        );
        // One more than 256 bits, and negative.
        assert_eq!(work([0, 0, 0, 0, 1, 0], [0; 6]), None);
        assert_eq!(work([0, 0, 0, 0, 0, 1], [0; 6]), None);
        assert_eq!(work([1, 0, 0, 0, 0, 0], [2, 0, 0, 0, 0, 0]), None);
        assert_eq!(work([9, 9, 9, 9, 9, 1], [0, 0, 0, 0, 0, 2]), None);
        assert_eq!(work([0; 6], [1, 0, 0, 0, ONES, ONES]), None);
    }
}
