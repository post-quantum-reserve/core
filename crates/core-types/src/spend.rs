//! Spending rules for one block: value conservation, locks, coinbase maturity and `SingleSig`
//! authorization (`#114`, wave 2 specification §4.2 to §4.4).
//!
//! Status: prototype. It mirrors `lean/consensus-rules/ConsensusRules/SpendSpec.lean` and
//! replays `vectors/spend_vectors.json`, but it is not admitted to consensus code until the
//! `ARCHITECTURE.md` §8(a) steps are complete. Agreement on those rows is not a proof about
//! this code.
//!
//! Header rules, commitments and block weight are not checked here.

use crate::codec::{
    single_sig_locking_digest, txid, BaseTx, InputWitness, OutPoint, SchemeId, SighashPreimage,
    Spend, SpendDigests, Spendable, Transaction, TxOut, MAX_SUPPLY_ATOMS, SIGNATURE_BYTES,
};
use crate::emission::subsidy_at_height;
use crate::{BlockHeight, Hash32};
use std::collections::{HashMap, HashSet};

/// Blocks before a coinbase output can be spent (§4.3).
pub const COINBASE_MATURITY: u64 = 720;

/// `BurnData` outputs that one transaction may carry (§4.2).
pub const MAX_BURN_OUTPUTS: usize = 1;

/// An unspent output, with the height of the block that created it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtxoEntry {
    pub output: Spendable,
    pub create_height: BlockHeight,
    pub is_coinbase: bool,
}

/// The unspent outputs. The map's order is random: sort by `txid`, then by `vout` as
/// a number, before writing or hashing it.
pub type Utxo = HashMap<OutPoint, UtxoEntry>;

/// The network and the two primitives that the rules use.
pub struct Env<H, V> {
    /// `hash(tag, data)` must return `SHA3-256(tag ‖ data)`.
    pub hash: H,
    /// `SLH-DSA.Verify` of a 32-byte message with an empty context.
    pub verify: V,
    pub genesis_id: Hash32,
}

/// Why a block is invalid. A block that breaks several rules may break another one first in the
/// Lean rules, which only say whether a block is valid. The reason is for diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendError {
    /// The block is empty or does not start with a coinbase.
    MissingCoinbase,
    /// A coinbase follows the first transaction.
    ExtraCoinbase,
    /// Height 0 is genesis, which is fixed and never validated here.
    GenesisHeight,
    CoinbaseHeightMismatch,
    /// The coinbase creates more than the subsidy and the fees.
    CoinbaseAboveLimit,
    /// Two inputs of the block name the same output.
    DuplicateInput,
    /// An input names an output that is not in the set.
    MissingInput,
    WitnessCountMismatch,
    /// More than [`MAX_BURN_OUTPUTS`] outputs are `BurnData`.
    TooManyBurns,
    SupplyCapExceeded,
    OutputsExceedInputs,
    /// `min_spend_height` is above the block height.
    AbsoluteLock,
    /// `min_input_age_blocks` has not passed.
    RelativeLock,
    ImmatureCoinbase,
    /// The scheme and public key do not hash to the locking digest.
    KeyMismatch,
    InvalidSignature,
    /// A created output has the `OutPoint` of an unspent one.
    OutPointExists,
}

/// Atoms of the outputs, burns included. No sum of `u64` values in memory can overflow `u128`.
fn total_out(outputs: &[TxOut]) -> u128 {
    outputs
        .iter()
        .map(|o| match o {
            TxOut::Spendable(s) => u128::from(s.amount.get()),
            TxOut::BurnData(b) => u128::from(b.amount.get()),
        })
        .sum()
}

/// Inserts the spendable outputs. The index counts every output, burns included.
fn insert_created(
    utxo: &mut Utxo,
    txid: Hash32,
    outputs: &[TxOut],
    create_height: BlockHeight,
    is_coinbase: bool,
) -> Result<(), SpendError> {
    for (vout, output) in (0u32..).zip(outputs) {
        if let TxOut::Spendable(output) = output {
            let entry = UtxoEntry {
                output: *output,
                create_height,
                is_coinbase,
            };
            if utxo.insert(OutPoint { txid, vout }, entry).is_some() {
                return Err(SpendError::OutPointExists);
            }
        }
    }
    Ok(())
}

/// Validates one spend at `height`, removes what it spends from `utxo`, inserts what it creates
/// and returns its fee. `utxo` is left in an unspecified state on an error.
fn apply_spend<H, V>(
    env: &Env<H, V>,
    height: BlockHeight,
    utxo: &mut Utxo,
    spend: &Spend,
    base_txid: Hash32,
    witness: &[InputWitness],
) -> Result<u64, SpendError>
where
    H: Fn(u8, &[u8]) -> Hash32,
    V: Fn(SchemeId, &[u8; 32], &Hash32, &[u8; SIGNATURE_BYTES]) -> bool,
{
    let inputs = spend.inputs.as_slice();
    if witness.len() != inputs.len() {
        return Err(SpendError::WitnessCountMismatch);
    }
    if spend.min_spend_height > height {
        return Err(SpendError::AbsoluteLock);
    }
    let is_burn = |o: &&TxOut| matches!(o, TxOut::BurnData(_));
    if spend.outputs.as_slice().iter().filter(is_burn).count() > MAX_BURN_OUTPUTS {
        return Err(SpendError::TooManyBurns);
    }

    let mut spent = Vec::with_capacity(inputs.len());
    for input in inputs {
        // Removing the entry also rejects a second input that names it.
        let entry = utxo
            .remove(&input.prevout)
            .ok_or(SpendError::MissingInput)?;
        // An entry from a later height has no age, so it fails like an input that is too young.
        let age = height
            .checked_sub(entry.create_height)
            .ok_or(SpendError::RelativeLock)?;
        if age < u64::from(input.min_input_age_blocks) {
            return Err(SpendError::RelativeLock);
        }
        if entry.is_coinbase && age < COINBASE_MATURITY {
            return Err(SpendError::ImmatureCoinbase);
        }
        spent.push(entry.output);
    }

    let total_in: u128 = spent.iter().map(|o| u128::from(o.amount.get())).sum();
    let total_out = total_out(spend.outputs.as_slice());
    let cap = u128::from(MAX_SUPPLY_ATOMS);
    if total_in > cap || total_out > cap {
        return Err(SpendError::SupplyCapExceeded);
    }
    let fee = total_in
        .checked_sub(total_out)
        .ok_or(SpendError::OutputsExceedInputs)?;
    // Both are at most `MAX_SUPPLY_ATOMS`, so the casts are lossless.
    let (total_input_atoms, fee_atoms) = (total_in as u64, fee as u64);

    // `spent` has one output per input, so this cannot fail.
    let digests =
        SpendDigests::compute(&env.hash, spend, &spent).map_err(|_| SpendError::MissingInput)?;
    for (input_index, (output, w)) in (0u32..).zip(spent.iter().zip(witness)) {
        if single_sig_locking_digest(&env.hash, w.scheme, &w.pubkey) != output.locking_digest {
            return Err(SpendError::KeyMismatch);
        }
        let message = SighashPreimage {
            genesis_id: env.genesis_id,
            min_spend_height: spend.min_spend_height,
            digests,
            total_input_atoms,
            fee_atoms,
            input_index,
            scheme: w.scheme,
        }
        .message(&env.hash);
        if !(env.verify)(w.scheme, &w.pubkey, &message, &w.signature) {
            return Err(SpendError::InvalidSignature);
        }
    }

    insert_created(utxo, base_txid, spend.outputs.as_slice(), height, false)?;
    Ok(fee_atoms)
}

/// Validates the transactions of a block at `height` against the parent's set and returns the
/// next set.
pub fn connect_block<H, V>(
    env: &Env<H, V>,
    height: BlockHeight,
    parent: &Utxo,
    txs: &[Transaction],
) -> Result<Utxo, SpendError>
where
    H: Fn(u8, &[u8]) -> Hash32,
    V: Fn(SchemeId, &[u8; 32], &Hash32, &[u8; SIGNATURE_BYTES]) -> bool,
{
    let (first, rest) = txs.split_first().ok_or(SpendError::MissingCoinbase)?;
    let BaseTx::Coinbase(coinbase) = first.base() else {
        return Err(SpendError::MissingCoinbase);
    };
    if height == 0 {
        return Err(SpendError::GenesisHeight);
    }
    if coinbase.block_height() != height {
        return Err(SpendError::CoinbaseHeightMismatch);
    }

    // Before any signature: every other transaction is a spend and no output is named twice.
    let mut spends = Vec::with_capacity(rest.len());
    let mut named = HashSet::new();
    for tx in rest {
        let BaseTx::Spend(spend) = tx.base() else {
            return Err(SpendError::ExtraCoinbase);
        };
        for input in spend.inputs.as_slice() {
            if !named.insert(input.prevout) {
                return Err(SpendError::DuplicateInput);
            }
        }
        spends.push((tx, spend));
    }

    let mut utxo = parent.clone();
    let mut fees: u128 = 0;
    for (tx, spend) in spends {
        let id = txid(&env.hash, tx.base());
        let witness = tx.witness().as_slice();
        fees += u128::from(apply_spend(env, height, &mut utxo, spend, id, witness)?);
    }

    // The coinbase outputs enter last. No spend of this block could use them before
    // `COINBASE_MATURITY` anyway.
    if total_out(coinbase.outputs()) > u128::from(subsidy_at_height(height)) + fees {
        return Err(SpendError::CoinbaseAboveLimit);
    }
    let id = txid(&env.hash, first.base());
    insert_created(&mut utxo, id, coinbase.outputs(), height, true)?;
    Ok(utxo)
}
