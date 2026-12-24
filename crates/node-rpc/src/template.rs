//! Builds the next block without its proof of work.

use core_types::block::{body_weight_valid, expected_n_bits};
use core_types::codec::{
    tx_merkle_root, txid, witness_commitment_root, wtxid, Amount, BaseTx, Block, BlockHeader,
    BoundedVec, CodecError, Coinbase, NBits, Spendable, Timestamp, Transaction, TxOut,
    MAX_BLOCK_TXS,
};
use core_types::emission::subsidy_at_height;
use core_types::timestamps::template_timestamp;
use core_types::weight::ExtraSigWeight;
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

/// Whether `txs` fit into one block with a coinbase that has one output. The coinbase's weight
/// depends on neither its height nor its amount.
pub fn fits(txs: &[Transaction]) -> bool {
    let Ok(coinbase) = coinbase(1, 1, &[0; 32]) else {
        return false;
    };
    let mut body = vec![coinbase];
    body.extend_from_slice(txs);
    body.len() <= MAX_BLOCK_TXS && body_weight_valid(&ExtraSigWeight::TESTNET_V0, &body)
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
    use core_types::codec::{
        Burn, BurnAmount, InputWitness, OutPoint, SchemeId, Spend, TxIn, Wire,
    };

    /// A transaction with one input and a burn of `payload` bytes. Its signature is nonsense,
    /// which does not matter for the weight.
    fn burn(payload: usize) -> Transaction {
        let spend = Spend {
            min_spend_height: 0,
            inputs: BoundedVec::new(vec![TxIn {
                prevout: OutPoint {
                    txid: [0; 32],
                    vout: 0,
                },
                min_input_age_blocks: 0,
            }])
            .unwrap(),
            outputs: BoundedVec::new(vec![TxOut::BurnData(Burn {
                amount: BurnAmount::new(0).unwrap(),
                payload: BoundedVec::new(vec![0; payload]).unwrap(),
            })])
            .unwrap(),
        };
        let witness = InputWitness {
            scheme: SchemeId::Shake128s,
            pubkey: [0; 32],
            signature: Box::new([0; 7856]),
        };
        let witness = BoundedVec::new(vec![witness]).unwrap();
        Transaction::new(BaseTx::Spend(spend), witness).unwrap()
    }

    /// The body can be filled to the last byte, with the place that the coinbase needs left free.
    #[test]
    fn the_fullest_body() {
        let mut txs = vec![burn(0)];
        while fits(&txs) {
            txs.push(burn(0));
        }
        txs.pop();
        for i in 0..txs.len() {
            let sizes: Vec<usize> = (1..=80).collect();
            let room = sizes.partition_point(|&size| {
                txs[i] = burn(size);
                fits(&txs)
            });
            txs[i] = burn(room);
        }
        // The header, the number of transactions, and 471 for the coinbase's output (§4.5).
        let coinbase = coinbase(9, 5, &[1; 32]).unwrap().encode().len();
        let bytes: usize = txs.iter().map(|tx| tx.encode().len()).sum();
        assert_eq!(144 + 3 + coinbase + 471 + bytes, 2_097_152);
    }

    #[test]
    fn a_coinbase_without_a_reward_has_no_output() {
        let empty = coinbase(1, 0, &[1; 32]).unwrap();
        assert!(matches!(empty.base(), BaseTx::Coinbase(c) if c.outputs().is_empty()));
    }
}
