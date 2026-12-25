//! Stand-in spending rules for the local test network.
//!
//! They are written here from `rfcs/specs/wave2-tier1-consensus.md` §§4.2 to 4.4, and give way to
//! the real ones once `SpendSpec` (#426) is admitted. All other rules are the node's own, in
//! [`node::rules`].

use crate::genesis::GENESIS_ID;
use core_types::codec::{
    single_sig_locking_digest, txid, Amount, BaseTx, Reader, SchemeId, SighashPreimage,
    SpendDigests, Spendable, Transaction, TxOut, Wire, MAX_SUPPLY_ATOMS, SIGNATURE_BYTES,
};
use core_types::emission::subsidy_at_height;
use core_types::Hash32;
use node::chain::Coins;
use node::error::StoreError;
use node::index::OutPoint;
use node::rules::{sha3, Rules, SpendRules};

/// Blocks before a coinbase output can be spent (§4.3).
pub const COINBASE_MATURITY: u64 = 720;

/// Checks a signature of a 32-byte message with an empty context.
pub type Verify = fn(SchemeId, &[u8; 32], &Hash32, &[u8; SIGNATURE_BYTES]) -> bool;

/// The stand-in for the spending rules. [`Rules`] has the others.
#[derive(Debug, Clone, Copy)]
pub struct StandInSpending {
    /// [`node::rules::signature_valid`]. Tests with many payments use something faster.
    pub verify: Verify,
}

/// The rules of the local test network.
pub fn regtest(verify: Verify) -> Rules<StandInSpending> {
    Rules {
        genesis_id: GENESIS_ID,
        spending: StandInSpending { verify },
    }
}

/// An unspent output as the index stores it.
struct Coin {
    output: Spendable,
    height: u64,
    is_coinbase: bool,
}

impl Coin {
    fn encode(&self) -> Vec<u8> {
        let mut out = self.output.encode();
        self.height.write(&mut out);
        out.push(u8::from(self.is_coinbase));
        out
    }

    fn decode(bytes: &[u8]) -> Option<Coin> {
        let mut r = Reader::new(bytes);
        let coin = Coin {
            output: Spendable {
                amount: Amount::read(&mut r).ok()?,
                locking_digest: Wire::read(&mut r).ok()?,
            },
            height: Wire::read(&mut r).ok()?,
            is_coinbase: u8::read(&mut r).ok()? == 1,
        };
        r.finish().ok()?;
        Some(coin)
    }
}

fn total(outputs: &[TxOut]) -> u128 {
    let amounts = outputs.iter().map(|output| match output {
        TxOut::Spendable(output) => output.amount.get(),
        TxOut::BurnData(burn) => burn.amount.get(),
    });
    amounts.map(u128::from).sum()
}

/// Adds the outputs of a transaction. Returns whether none of them existed already.
fn create(
    tx: &Transaction,
    outputs: &[TxOut],
    height: u64,
    is_coinbase: bool,
    coins: &mut Coins<'_>,
) -> Result<bool, StoreError> {
    let txid = txid(&sha3, tx.base());
    for (vout, output) in (0..).zip(outputs) {
        if let TxOut::Spendable(output) = output {
            let coin = Coin {
                output: *output,
                height,
                is_coinbase,
            };
            if coins
                .set(OutPoint { txid, vout }, Some(coin.encode()))?
                .is_some()
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

impl SpendRules for StandInSpending {
    fn connect(
        &self,
        genesis_id: &Hash32,
        height: u64,
        txs: &[Transaction],
        coins: &mut Coins<'_>,
    ) -> Result<bool, StoreError> {
        let Some((first, spends)) = txs.split_first() else {
            return Ok(false);
        };
        let BaseTx::Coinbase(coinbase) = first.base() else {
            return Ok(false);
        };
        if coinbase.block_height() != height {
            return Ok(false);
        }
        let mut fees = 0u128;
        for tx in spends {
            match self.spend(genesis_id, height, tx, coins)? {
                Some(fee) => fees += u128::from(fee),
                None => return Ok(false),
            }
        }
        if total(coinbase.outputs()) > u128::from(subsidy_at_height(height)) + fees {
            return Ok(false);
        }
        create(first, coinbase.outputs(), height, true, coins)
    }

    fn spend(
        &self,
        genesis_id: &Hash32,
        height: u64,
        tx: &Transaction,
        coins: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError> {
        let BaseTx::Spend(spend) = tx.base() else {
            return Ok(None);
        };
        let burns = |output: &&TxOut| matches!(output, TxOut::BurnData(_));
        if spend.min_spend_height > height
            || spend.outputs.as_slice().iter().filter(burns).count() > 1
        {
            return Ok(None);
        }

        let mut spent = Vec::new();
        for input in spend.inputs.as_slice() {
            let outpoint = OutPoint {
                txid: input.prevout.txid,
                vout: input.prevout.vout,
            };
            // Removing it also refuses a second input that names it.
            let Some(bytes) = coins.set(outpoint, None)? else {
                return Ok(None);
            };
            let coin =
                Coin::decode(&bytes).ok_or(StoreError::IndexCorrupt("a coin cannot be decoded"))?;
            let age = height.saturating_sub(coin.height);
            if age < u64::from(input.min_input_age_blocks)
                || (coin.is_coinbase && age < COINBASE_MATURITY)
            {
                return Ok(None);
            }
            spent.push(coin.output);
        }

        let total_in: u128 = spent.iter().map(|o| u128::from(o.amount.get())).sum();
        let total_out = total(spend.outputs.as_slice());
        if total_in > u128::from(MAX_SUPPLY_ATOMS) || total_out > total_in {
            return Ok(None);
        }
        let (total_input_atoms, fee_atoms) = (total_in as u64, (total_in - total_out) as u64);
        let Ok(digests) = SpendDigests::compute(&sha3, spend, &spent) else {
            return Ok(None);
        };
        // The decoder has checked that there is one witness for each input.
        let witnesses = tx.witness().as_slice();
        for (input_index, (output, witness)) in (0..).zip(spent.iter().zip(witnesses)) {
            let owner = single_sig_locking_digest(&sha3, witness.scheme, &witness.pubkey);
            let message = SighashPreimage {
                genesis_id: *genesis_id,
                min_spend_height: spend.min_spend_height,
                digests,
                total_input_atoms,
                fee_atoms,
                input_index,
                scheme: witness.scheme,
            }
            .message(&sha3);
            if owner != output.locking_digest
                || !(self.verify)(
                    witness.scheme,
                    &witness.pubkey,
                    &message,
                    &witness.signature,
                )
            {
                return Ok(None);
            }
        }
        let created = create(tx, spend.outputs.as_slice(), height, false, coins)?;
        Ok(created.then_some(fee_atoms))
    }
}
