//! The block to mine. The pool puts its payments into the node's template, and a miner checks what
//! it is asked to work on.

use crate::ledger::{HeaderRest, Mark};
use core_types::asert::expand;
use core_types::codec::{
    tag, tx_merkle_root, txid, witness_commitment_root, wtxid, Amount, BaseTx, Block, BlockHeader,
    BoundedVec, CodecError, Coinbase, Spendable, Transaction, TxOut, Wire,
};
use core_types::emission::subsidy_at_height;
use core_types::merkle::{
    domain_merkle_proof, expected_merkle_depth, hash_internal_node, LEAF_DOMAIN_TAG,
};
use core_types::u256::U256;
use core_types::Hash32;
use node::rules::sha3;
use node_rpc::hex::Hex;
use serde::{Deserialize, Serialize};

/// The first bytes of every pool block's `miner_tag`. The log's ID and its head follow.
pub const TAG_PREFIX: &[u8; 11] = b"pqr-pool/1 ";

pub fn miner_tag(mark: &Mark) -> Vec<u8> {
    [&TAG_PREFIX[..], &mark.log, &mark.head].concat()
}

/// Weight of a coinbase with `payees` outputs and a [`miner_tag`], or a little more: kind, height,
/// tag, number of outputs and witness count take 89 bytes, and each output 41 and 471.
pub fn coinbase_weight(payees: usize) -> u64 {
    89 + 512 * payees as u64
}

/// The only coinbase that a pool's block can have with these payments.
fn coinbase(height: u64, mark: &Mark, payments: &[(Hash32, u64)]) -> Result<BaseTx, CodecError> {
    let outputs = payments.iter().map(|(payee, atoms)| {
        Ok(TxOut::Spendable(Spendable {
            amount: Amount::new(*atoms)?,
            locking_digest: *payee,
        }))
    });
    let coinbase = Coinbase::new(
        height,
        BoundedVec::new(miner_tag(mark))?,
        BoundedVec::new(outputs.collect::<Result<_, _>>()?)?,
    )?;
    Ok(BaseTx::Coinbase(coinbase))
}

/// Whether the header contains the coinbase, by the Merkle proof `path`, from the leaf up.
fn contains(header: &BlockHeader, coinbase: &BaseTx, transactions: u64, path: &[Hash32]) -> bool {
    let leaf = sha3(LEAF_DOMAIN_TAG, &txid(&sha3, coinbase));
    // The coinbase is the first transaction, so it is always on the left.
    let root = path.iter().fold(leaf, |node, sibling| {
        hash_internal_node(&sha3, &node, sibling)
    });
    let counted = [&transactions.to_le_bytes()[..], &root].concat();
    expected_merkle_depth(transactions) == Some(path.len())
        && sha3(tag::TX_ROOT, &counted) == header.tx_merkle_root
}

/// Whether a block with this header can pay nothing but `payments`, and has this `mark`.
pub fn pays(
    header: &BlockHeader,
    height: u64,
    mark: &Mark,
    payments: &[(Hash32, u64)],
    (transactions, path): (u64, &[Hash32]),
) -> bool {
    coinbase(height, mark, payments).is_ok_and(|base| contains(header, &base, transactions, path))
}

/// The template's block with another coinbase.
pub fn with_payments(
    mut block: Block,
    height: u64,
    mark: &Mark,
    payments: &[(Hash32, u64)],
) -> Result<Block, CodecError> {
    let coinbase = coinbase(height, mark, payments)?;
    let mut txs = block.txs.as_slice().to_vec();
    let first = txs.first_mut().ok_or(CodecError::CountOutOfRange)?;
    *first = Transaction::new(coinbase, BoundedVec::new(Vec::new())?)?;
    let txids: Vec<_> = txs.iter().map(|tx| txid(&sha3, tx.base())).collect();
    let wtxids: Vec<_> = txs.iter().map(|tx| wtxid(&sha3, tx)).collect();
    block.header.tx_merkle_root = tx_merkle_root(&sha3, &txids)?;
    block.header.witness_commitment_root = witness_commitment_root(&sha3, &wtxids)?;
    block.txs = BoundedVec::new(txs)?;
    Ok(block)
}

/// What a miner gets: the header, and the proof that it contains this coinbase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Work {
    /// The job's number in the log.
    pub job: u32,
    pub height: u64,
    /// The header without its nonce.
    pub header: Hex<HeaderRest>,
    /// The first transaction, without its empty witness.
    pub coinbase: Hex<Vec<u8>>,
    pub transactions: u64,
    /// The Merkle proof of the coinbase, from the leaf up.
    pub path: Vec<Hex<Hash32>>,
}

/// A job that passed [`Work::check`].
pub struct Checked {
    /// With a zero nonce.
    pub header: BlockHeader,
    pub target: U256,
    pub payments: Vec<(Hash32, u64)>,
    /// The state of the pool's log that the block commits to.
    pub mark: Mark,
}

/// Payments and log of a pool's coinbase, or `None` if it is not one.
pub fn read_coinbase(base: &BaseTx) -> Option<(Vec<(Hash32, u64)>, Mark)> {
    let BaseTx::Coinbase(coinbase) = base else {
        return None;
    };
    let mark = coinbase.miner_tag().strip_prefix(TAG_PREFIX)?;
    let (log, head) = mark.split_at_checked(32)?;
    let mark = Mark {
        log: log.try_into().ok()?,
        head: head.try_into().ok()?,
    };
    let payments = coinbase.outputs().iter().filter_map(|output| match output {
        TxOut::Spendable(output) => Some((output.locking_digest, output.amount.get())),
        TxOut::BurnData(_) => None,
    });
    Some((payments.collect(), mark))
}

impl Work {
    pub fn of(job: u32, height: u64, block: &Block) -> Option<Work> {
        let txs = block.txs.as_slice();
        let txids: Vec<_> = txs.iter().map(|tx| txid(&sha3, tx.base())).collect();
        let path = domain_merkle_proof(sha3, &txids, 0)?;
        Some(Work {
            job,
            height,
            header: Hex(block.header.encode()[32..].try_into().ok()?),
            coinbase: Hex(txs.first()?.base().encode()),
            transactions: txs.len() as u64,
            path: path.into_iter().map(Hex).collect(),
        })
    }

    /// Checks everything that a miner without a node can: the header contains this coinbase, which
    /// is a pool's, and which pays at least the whole subsidy.
    pub fn check(&self) -> Result<Checked, &'static str> {
        let bytes = [&[0; 32][..], &self.header.0].concat();
        let header = BlockHeader::decode(&bytes).map_err(|_| "the header does not decode")?;
        let target = expand(header.n_bits.get()).ok_or("the header has no target")?;
        let base = BaseTx::decode(&self.coinbase.0).map_err(|_| "the coinbase does not decode")?;

        if expected_merkle_depth(self.transactions) != Some(self.path.len()) {
            return Err("the Merkle proof has the wrong length");
        }
        let path: Vec<Hash32> = self.path.iter().map(|sibling| sibling.0).collect();
        if !contains(&header, &base, self.transactions, &path) {
            return Err("the header does not contain this coinbase");
        }

        let (payments, mark) = read_coinbase(&base).ok_or("the coinbase is not a pool's")?;
        if !matches!(&base, BaseTx::Coinbase(c) if c.block_height() == self.height) {
            return Err("the coinbase has another height");
        }
        let total: u64 = payments.iter().map(|(_, atoms)| atoms).sum();
        if total < subsidy_at_height(self.height) {
            return Err("the coinbase does not pay the whole subsidy");
        }
        Ok(Checked {
            header,
            target,
            payments,
            mark,
        })
    }
}
