//! The node behind the interface: the chain, the transactions for its next block, and the methods.
//!
//! Pending transactions are kept as the body of the next block: each is valid on top of the
//! active chain and the ones before it, by the rules that check a block. A new tip checks them
//! again and drops those that are not valid any more. There is no fee market yet: the first come
//! are served, and one block's worth is kept (item T3 of the testnet work list).

use crate::chain_spec::ChainSpec;
use crate::hex::Hex;
use crate::jsonrpc::{result, Params, RpcError, Service};
use crate::template::{build, fits};
use core_types::asert::expand;
use core_types::chainwork::{block_work, ChainWork};
use core_types::codec::{txid, BlockHeader, Reader, Transaction, Wire};
use core_types::emission::subsidy_at_height;
use core_types::u256::U256;
use core_types::Hash32;
use node::chain::{Added, ChainStore};
use node::error::StoreError;
use node::fs::ArchiveFs;
use node::index::{BlockEntry, CoinChanges, UtxoIndex};
use node::p2p::sync::MAX_FUTURE;
use node::rules::sha3;
use node::template::TemplateRules;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::sync::{Mutex, MutexGuard};

pub struct Node<F, I, R> {
    network: &'static str,
    genesis_id: Hash32,
    /// Seconds since 1970.
    clock: fn() -> u64,
    state: Mutex<State<F, I, R>>,
}

struct State<F, I, R> {
    store: ChainStore<F, I, R>,
    pending: Vec<Pending>,
    /// What `pending` changes in the coins, so that a new transaction is checked alone.
    changes: CoinChanges,
    /// The tip on which `pending` was checked.
    checked_on: Hash32,
}

struct Pending {
    txid: Hash32,
    tx: Transaction,
    fee: u64,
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
}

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
struct SubmitParams {
    block: Hex<Vec<u8>>,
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

#[derive(Serialize)]
struct Waiting {
    transactions: Vec<Hex<Vec<u8>>>,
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
        let checked_on = store.tip();
        Node {
            network,
            genesis_id,
            clock,
            state: Mutex::new(State {
                store,
                pending: Vec::new(),
                changes: CoinChanges::new(),
                checked_on,
            }),
        }
    }

    fn state(&self) -> Result<MutexGuard<'_, State<F, I, R>>, RpcError> {
        self.state.lock().map_err(|_| {
            RpcError::new(
                RpcError::INTERNAL,
                "the node failed earlier and must be restarted",
            )
        })
    }
}

impl<F: ArchiveFs, I: UtxoIndex, R: TemplateRules> State<F, I, R> {
    /// Checks the pending transactions again if the tip has changed.
    fn refresh(&mut self) -> Result<(), StoreError> {
        let tip = self.store.tip();
        if self.checked_on == tip {
            return Ok(());
        }
        let mut next = self.store.next_block()?;
        let mut valid = Vec::with_capacity(self.pending.len());
        for (i, pending) in self.pending.iter().enumerate() {
            if let Some(fee) = next.add(&pending.tx)? {
                valid.push((i, fee));
            }
        }
        self.changes = next.into_changes();
        let mut valid = valid.into_iter().peekable();
        let mut i = 0;
        self.pending.retain_mut(|pending| {
            let keep = valid.next_if(|&(at, _)| at == i);
            i += 1;
            keep.map(|(_, fee)| pending.fee = fee).is_some()
        });
        self.checked_on = tip;
        Ok(())
    }

    /// Adds a transaction to the next block and returns its fee.
    fn send(&mut self, id: Hash32, tx: Transaction) -> Result<u64, RpcError> {
        self.refresh()?;
        if let Some(known) = self.pending.iter().find(|pending| pending.txid == id) {
            return Ok(known.fee);
        }
        let mut body: Vec<_> = self.pending.iter().map(|p| p.tx.clone()).collect();
        body.push(tx.clone());
        if !fits(&body) {
            return Err(refused("the next block is full"));
        }
        let mut next = self.store.resume_block(self.changes.clone())?;
        let fee = next.add(&tx)?;
        let fee = fee.ok_or_else(|| refused("it is not valid in the next block"))?;
        self.changes = next.into_changes();
        self.pending.push(Pending { txid: id, tx, fee });
        Ok(fee)
    }

    /// The next block, which has passed every rule except proof of work.
    ///
    /// If the rules for blocks refuse what the rules for single transactions accepted, one of them
    /// is wrong. The miner then gets a block without transactions, because mining must go on.
    fn template(&mut self, payee: &Hash32, clock: u64) -> Result<Template, RpcError> {
        self.refresh()?;
        for with_transactions in [true, false] {
            if !with_transactions {
                self.pending.clear();
                self.changes.clear();
            }
            let txs: Vec<_> = self.pending.iter().map(|p| p.tx.clone()).collect();
            // The inputs of valid transactions hold at most all coins, so the sum fits.
            let fees = self.pending.iter().map(|p| p.fee).sum();
            let ancestors = self.store.tip_ancestors();
            let Some(block) = build(&ancestors, &txs, fees, payee, clock) else {
                continue;
            };
            let bytes = block.encode();
            if !self.store.check_template(&bytes)? {
                continue;
            }
            let height = ancestors.height();
            let target = expand(block.header.n_bits.get()).unwrap_or(U256::ZERO);
            return Ok(Template {
                height,
                parent: Hex(block.header.prev_hash),
                target: Hex(target.to_be_bytes()),
                reward_atoms: subsidy_at_height(height) + fees,
                fee_atoms: fees,
                block: Hex(bytes),
            });
        }
        let message = "this node's rules refuse even an empty block";
        Err(RpcError::new(RpcError::INTERNAL, message))
    }

    fn waiting(&mut self) -> Result<Waiting, RpcError> {
        self.refresh()?;
        let transactions = self.pending.iter().map(|p| Hex(p.tx.encode()));
        Ok(Waiting {
            transactions: transactions.collect(),
        })
    }

    fn info(&mut self, genesis_id: Hash32) -> Result<ChainInfo, RpcError> {
        self.refresh()?;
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
            pending_transactions: self.pending.len(),
        })
    }

    fn tip(&self) -> Result<&BlockEntry, RpcError> {
        let tip = self.store.active_block(self.store.height());
        tip.ok_or_else(|| RpcError::new(RpcError::INTERNAL, "the active chain is empty"))
    }

    fn block_at(&self, height: u64) -> Result<Option<BlockAt>, RpcError> {
        let Some(id) = self.store.active_block(height).map(|entry| entry.id) else {
            return Ok(None);
        };
        let block = self.store.block(&id)?;
        Ok(block.map(|block| BlockAt {
            id: Hex(id),
            block: Hex(block),
        }))
    }

    fn work_above(&self, id: &Hash32) -> Result<Option<WorkAbove>, RpcError> {
        let Some(height) = self.store.active_height(id) else {
            return Ok(None);
        };
        let tip = self.tip()?;
        // Genesis has no work, so nothing is missing if there is no block below.
        let below = height
            .checked_sub(1)
            .and_then(|h| self.store.active_block(h));
        let below = below.map_or(ChainWork::ZERO, |entry| entry.work);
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

fn refused(reason: &'static str) -> RpcError {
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
                result(&self.state()?.info(self.genesis_id)?)
            }
            "getblocktemplate" => {
                let params: TemplateParams = params.read()?;
                let clock = (self.clock)();
                result(&self.state()?.template(&params.locking_digest.0, clock)?)
            }
            "submitblock" => {
                let params: SubmitParams = params.read()?;
                let status = self.submit(&params.block.0)?;
                result(&Submitted { status })
            }
            "sendtransaction" => {
                let params: SendParams = params.read()?;
                let tx = Transaction::decode(&params.transaction.0)
                    .map_err(|_| refused("these bytes are not a transaction"))?;
                let id = txid(&sha3, tx.base());
                let fee_atoms = self.state()?.send(id, tx)?;
                result(&Sent {
                    txid: Hex(id),
                    fee_atoms,
                })
            }
            "getpending" => {
                let NoParams {} = params.read()?;
                let waiting = self.state()?.waiting()?;
                result(&waiting)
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

impl<F: ArchiveFs, I: UtxoIndex, R: TemplateRules> Node<F, I, R> {
    fn submit(&self, block: &[u8]) -> Result<&'static str, RpcError> {
        // Such a block is not invalid, only early, so it is neither stored nor judged
        // (`rfcs/specs/wave2-tier1-consensus.md` §3.4 item 2).
        let header = BlockHeader::read(&mut Reader::new(block));
        if header.is_ok_and(|h| h.timestamp.get() > (self.clock)().saturating_add(MAX_FUTURE)) {
            return Ok("too_early");
        }
        Ok(match self.state()?.store.add_block(block)? {
            Added::Active => "active",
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
