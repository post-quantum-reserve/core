//! Builds the next block without its proof of work.

use core_types::block::expected_n_bits;
use core_types::codec::{
    tx_merkle_root, txid, witness_commitment_root, wtxid, Amount, BaseTx, Block, BlockHeader,
    BoundedVec, CodecError, Coinbase, NBits, Spendable, Timestamp, Transaction, TxOut,
};
use core_types::emission::subsidy_at_height;
use core_types::timestamps::template_timestamp;
use core_types::Hash32;
use node::chain::Ancestors;
use node::rules::sha3;

/// The coinbase that pays `atoms` to `payee`, or nothing if `atoms` is 0.
fn coinbase(height: u64, atoms: u64, payee: &Hash32) -> Result<Transaction, CodecError> {
    let mut outputs = Vec::new();
    if atoms > 0 {
        outputs.push(TxOut::Spendable(Spendable {
            amount: Amount::new(atoms)?,
            locking_digest: *payee,
        }));
    }
    let coinbase = Coinbase::new(
        height,
        BoundedVec::new(Vec::new())?,
        BoundedVec::new(outputs)?,
    )?;
    Transaction::new(BaseTx::Coinbase(coinbase), BoundedVec::new(Vec::new())?)
}

/// The next block on top of `ancestors` with a zero nonce. It contains `txs`, which pay `fees`
/// together, and pays the subsidy and the fees to `payee`.
///
/// `None` means that no block can follow, because the clock or the chain has reached the last
/// timestamp, or that `txs` do not fit into a block. The caller has to check the result with the
/// rules: this function only follows them.
pub fn build(
    ancestors: &Ancestors<'_>,
    txs: &[Transaction],
    fees: u64,
    payee: &Hash32,
    clock: u64,
) -> Option<Block> {
    let recent = ancestors.recent();
    let parent = recent.last()?;
    let genesis = ancestors.genesis();
    let height = ancestors.height();
    let timestamps: Vec<u64> = recent.iter().map(|link| link.timestamp).collect();
    let n_bits = expected_n_bits(genesis.n_bits, genesis.timestamp, parent.timestamp, height)?;

    let reward = subsidy_at_height(height).checked_add(fees)?;
    let mut body = vec![coinbase(height, reward, payee).ok()?];
    body.extend_from_slice(txs);
    let hash = &sha3;
    let txids: Vec<_> = body.iter().map(|tx| txid(hash, tx.base())).collect();
    let wtxids: Vec<_> = body.iter().map(|tx| wtxid(hash, tx)).collect();
    Some(Block {
        header: BlockHeader {
            nonce: [0; 32],
            prev_hash: parent.id,
            tx_merkle_root: tx_merkle_root(hash, &txids).ok()?,
            witness_commitment_root: witness_commitment_root(hash, &wtxids).ok()?,
            timestamp: Timestamp::new(template_timestamp(&timestamps, clock)?).ok()?,
            n_bits: NBits::new(n_bits).ok()?,
        },
        txs: BoundedVec::new(body).ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_types::codec::Wire;
    use node::pool::RESERVED_WEIGHT;

    /// The header, the number of transactions, and a coinbase with 471 for its output (§4.5).
    #[test]
    fn the_reserved_weight_is_enough() {
        let coinbase = coinbase(u64::MAX >> 11, 1 << 50, &[1; 32]).unwrap();
        let weight = 144 + 3 + coinbase.encode().len() as u64 + 471;
        assert!(weight <= RESERVED_WEIGHT, "{weight}");
    }

    #[test]
    fn a_coinbase_without_a_reward_has_no_output() {
        let empty = coinbase(1, 0, &[1; 32]).unwrap();
        assert!(matches!(empty.base(), BaseTx::Coinbase(c) if c.outputs().is_empty()));
    }
}
