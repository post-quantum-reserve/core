//! Spending rules for one block: value conservation, locks, coinbase maturity and `SingleSig`
//! authorization (`#114`, wave 2 specification §4.2 to §4.4).
//!
//! Status: prototype. It mirrors `lean/consensus-rules/ConsensusRules/SpendSpec.lean` and
//! replays `vectors/spend_vectors.json`, but it is not admitted to consensus code until the
//! `ARCHITECTURE.md` §8(a) steps are complete. Agreement on those rows is not a proof about
//! this code. That proof, for every input, is written but not merged yet (#80).
//!
//! Header rules, commitments and block weight are not checked here.
//!
//! Written so that `verification/rules-aeneas` can translate it to Lean, so without closures,
//! hash maps, `?` and most iterators, and no variable has the name of a module.

#![allow(clippy::explicit_counter_loop, clippy::question_mark)]

use crate::codec::{
    single_sig_locking_digest, txid, BaseTx, InputWitness, OutPoint, SchemeId, SighashPreimage,
    Spend, SpendDigests, Spendable, Transaction, TxIn, TxOut, MAX_SUPPLY_ATOMS, SIGNATURE_BYTES,
};
use crate::emission::subsidy_at_height;
use crate::{BlockHeight, Hash32};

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

/// The unspent outputs. An `Err` is a local failure, such as a disk error, and never a verdict.
///
/// After any error of a function of this module the caller must drop the changes made so far.
pub trait Coins {
    type Error;

    /// Removes the entry at `outpoint` and returns it, or `None` if there is none.
    fn take(&mut self, outpoint: &OutPoint) -> Result<Option<UtxoEntry>, Self::Error>;

    /// Adds an entry. Returns false if there already is one at `outpoint`.
    fn add(&mut self, outpoint: OutPoint, entry: UtxoEntry) -> Result<bool, Self::Error>;
}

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

/// Why there is no new set of coins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure<E> {
    Invalid(SpendError),
    /// [`Coins`] failed, so nothing is known about the block.
    Local(E),
}

/// Atoms of the outputs, burns included. No sum of `u64` values in memory can overflow `u128`.
fn total_out(outputs: &[TxOut]) -> u128 {
    let mut total = 0;
    for output in outputs {
        total += match output {
            TxOut::Spendable(s) => s.amount.get() as u128,
            TxOut::BurnData(b) => b.amount.get() as u128,
        };
    }
    total
}

fn total_in(spent: &[Spendable]) -> u128 {
    let mut total = 0;
    for output in spent {
        total += output.amount.get() as u128;
    }
    total
}

fn burn_count(outputs: &[TxOut]) -> usize {
    let mut count = 0;
    for output in outputs {
        if let TxOut::BurnData(_) = output {
            count += 1;
        }
    }
    count
}

/// Adds the spendable outputs. The index counts every output, burns included.
fn create<C: Coins>(
    coins: &mut C,
    txid: Hash32,
    outputs: &[TxOut],
    create_height: BlockHeight,
    is_coinbase: bool,
) -> Result<(), Failure<C::Error>> {
    let mut vout = 0;
    for output in outputs {
        if let TxOut::Spendable(output) = output {
            let entry = UtxoEntry {
                output: *output,
                create_height,
                is_coinbase,
            };
            match coins.add(OutPoint { txid, vout }, entry) {
                Ok(true) => {}
                Ok(false) => return Err(Failure::Invalid(SpendError::OutPointExists)),
                Err(e) => return Err(Failure::Local(e)),
            }
        }
        vout += 1;
    }
    Ok(())
}

/// Whether `input` may spend `entry` in a block at `height` (§4.3).
fn check_age(height: BlockHeight, input: &TxIn, entry: &UtxoEntry) -> Result<(), SpendError> {
    // An entry from a later height has no age, so it fails like an input that is too young.
    let Some(age) = height.checked_sub(entry.create_height) else {
        return Err(SpendError::RelativeLock);
    };
    if age < input.min_input_age_blocks as u64 {
        return Err(SpendError::RelativeLock);
    }
    if entry.is_coinbase && age < COINBASE_MATURITY {
        return Err(SpendError::ImmatureCoinbase);
    }
    Ok(())
}

/// Removes what `inputs` spend and returns it. Removing an entry also rejects a second input that
/// names it.
fn take_inputs<C: Coins>(
    coins: &mut C,
    height: BlockHeight,
    inputs: &[TxIn],
) -> Result<Vec<Spendable>, Failure<C::Error>> {
    let mut spent = Vec::new();
    for input in inputs {
        let entry = match coins.take(&input.prevout) {
            Ok(Some(entry)) => entry,
            Ok(None) => return Err(Failure::Invalid(SpendError::MissingInput)),
            Err(e) => return Err(Failure::Local(e)),
        };
        if let Err(e) = check_age(height, input, &entry) {
            return Err(Failure::Invalid(e));
        }
        spent.push(entry.output);
    }
    Ok(spent)
}

/// `total_input_atoms` and `fee_atoms` (§4.3).
fn amounts(spent: &[Spendable], outputs: &[TxOut]) -> Result<(u64, u64), SpendError> {
    let total_in = total_in(spent);
    let total_out = total_out(outputs);
    let cap = MAX_SUPPLY_ATOMS as u128;
    if total_in > cap || total_out > cap {
        return Err(SpendError::SupplyCapExceeded);
    }
    let Some(fee) = total_in.checked_sub(total_out) else {
        return Err(SpendError::OutputsExceedInputs);
    };
    // Both are at most `MAX_SUPPLY_ATOMS`, so the casts are lossless.
    Ok((total_in as u64, fee as u64))
}

/// Checks the key and the signature of input number `preimage.input_index` (§4.4).
fn check_witness<H, V>(
    net: &Env<H, V>,
    preimage: &SighashPreimage,
    output: &Spendable,
    witness: &InputWitness,
) -> Result<(), SpendError>
where
    H: Fn(u8, &[u8]) -> Hash32,
    V: Fn(SchemeId, &[u8; 32], &Hash32, &[u8; SIGNATURE_BYTES]) -> bool,
{
    let (scheme, pubkey) = (witness.scheme, &witness.pubkey);
    if single_sig_locking_digest(&net.hash, scheme, pubkey) != output.locking_digest {
        return Err(SpendError::KeyMismatch);
    }
    if !(net.verify)(
        scheme,
        pubkey,
        &preimage.message(&net.hash),
        &witness.signature,
    ) {
        return Err(SpendError::InvalidSignature);
    }
    Ok(())
}

/// Checks the key and the signature of every input.
fn check_witnesses<H, V>(
    net: &Env<H, V>,
    body: &Spend,
    spent: &[Spendable],
    witness: &[InputWitness],
    total_input_atoms: u64,
    fee_atoms: u64,
) -> Result<(), SpendError>
where
    H: Fn(u8, &[u8]) -> Hash32,
    V: Fn(SchemeId, &[u8; 32], &Hash32, &[u8; SIGNATURE_BYTES]) -> bool,
{
    if witness.len() != spent.len() {
        return Err(SpendError::WitnessCountMismatch);
    }
    let digests = match SpendDigests::compute(&net.hash, body, spent) {
        Ok(digests) => digests,
        // `spent` has one output for each input, so this cannot happen.
        Err(_) => return Err(SpendError::MissingInput),
    };
    for i in 0..spent.len() {
        let preimage = SighashPreimage {
            genesis_id: net.genesis_id,
            min_spend_height: body.min_spend_height,
            digests,
            total_input_atoms,
            fee_atoms,
            input_index: i as u32,
            scheme: witness[i].scheme,
        };
        if let Err(e) = check_witness(net, &preimage, &spent[i], &witness[i]) {
            return Err(e);
        }
    }
    Ok(())
}

/// Checks `tx`, a transaction after the coinbase of a block at `height`. Removes what it spends
/// from `coins`, adds what it creates and returns its fee.
pub fn apply_spend<H, V, C>(
    net: &Env<H, V>,
    height: BlockHeight,
    coins: &mut C,
    tx: &Transaction,
) -> Result<u64, Failure<C::Error>>
where
    H: Fn(u8, &[u8]) -> Hash32,
    V: Fn(SchemeId, &[u8; 32], &Hash32, &[u8; SIGNATURE_BYTES]) -> bool,
    C: Coins,
{
    let body = match tx.base() {
        BaseTx::Spend(body) => body,
        BaseTx::Coinbase(_) => return Err(Failure::Invalid(SpendError::ExtraCoinbase)),
    };
    let outputs = body.outputs.as_slice();
    if body.min_spend_height > height {
        return Err(Failure::Invalid(SpendError::AbsoluteLock));
    }
    if burn_count(outputs) > MAX_BURN_OUTPUTS {
        return Err(Failure::Invalid(SpendError::TooManyBurns));
    }
    let spent = match take_inputs(coins, height, body.inputs.as_slice()) {
        Ok(spent) => spent,
        Err(e) => return Err(e),
    };
    let (total_input_atoms, fee_atoms) = match amounts(&spent, outputs) {
        Ok(amounts) => amounts,
        Err(e) => return Err(Failure::Invalid(e)),
    };
    let witness = tx.witness().as_slice();
    if let Err(e) = check_witnesses(net, body, &spent, witness, total_input_atoms, fee_atoms) {
        return Err(Failure::Invalid(e));
    }
    match create(coins, txid(&net.hash, tx.base()), outputs, height, false) {
        Ok(()) => Ok(fee_atoms),
        Err(e) => Err(e),
    }
}

fn is_named(named: &[OutPoint], outpoint: &OutPoint) -> bool {
    for other in named {
        if other == outpoint {
            return true;
        }
    }
    false
}

/// Adds the outputs that `inputs` spend to `named`. Returns false if one is already there.
fn name_inputs(named: &mut Vec<OutPoint>, inputs: &[TxIn]) -> bool {
    for input in inputs {
        if is_named(named, &input.prevout) {
            return false;
        }
        named.push(input.prevout);
    }
    true
}

/// Checks that every transaction after the coinbase is a spend and that no two inputs name the
/// same output (§4.2). The time is quadratic, but no block within the weight limit has more than
/// 264 inputs.
fn check_inputs_differ(rest: &[Transaction]) -> Result<(), SpendError> {
    let mut named = Vec::new();
    for tx in rest {
        match tx.base() {
            BaseTx::Coinbase(_) => return Err(SpendError::ExtraCoinbase),
            BaseTx::Spend(body) => {
                if !name_inputs(&mut named, body.inputs.as_slice()) {
                    return Err(SpendError::DuplicateInput);
                }
            }
        }
    }
    Ok(())
}

/// Checks the transactions after the coinbase in order and returns the sum of their fees. That sum
/// cannot overflow, because no more than `u64::MAX` transactions fit in memory.
fn apply_spends<H, V, C>(
    net: &Env<H, V>,
    height: BlockHeight,
    coins: &mut C,
    rest: &[Transaction],
) -> Result<u128, Failure<C::Error>>
where
    H: Fn(u8, &[u8]) -> Hash32,
    V: Fn(SchemeId, &[u8; 32], &Hash32, &[u8; SIGNATURE_BYTES]) -> bool,
    C: Coins,
{
    let mut fees = 0;
    for tx in rest {
        match apply_spend(net, height, coins, tx) {
            Ok(fee) => fees += fee as u128,
            Err(e) => return Err(e),
        }
    }
    Ok(fees)
}

/// Checks the transactions of a block at `height` against the coins of its parent, and changes
/// `coins` to those after the block. The caller has checked the weight of the block.
pub fn connect_block<H, V, C>(
    net: &Env<H, V>,
    height: BlockHeight,
    coins: &mut C,
    txs: &[Transaction],
) -> Result<(), Failure<C::Error>>
where
    H: Fn(u8, &[u8]) -> Hash32,
    V: Fn(SchemeId, &[u8; 32], &Hash32, &[u8; SIGNATURE_BYTES]) -> bool,
    C: Coins,
{
    if txs.is_empty() {
        return Err(Failure::Invalid(SpendError::MissingCoinbase));
    }
    let first = &txs[0];
    let coinbase = match first.base() {
        BaseTx::Coinbase(coinbase) => coinbase,
        BaseTx::Spend(_) => return Err(Failure::Invalid(SpendError::MissingCoinbase)),
    };
    if height == 0 {
        return Err(Failure::Invalid(SpendError::GenesisHeight));
    }
    if coinbase.block_height() != height {
        return Err(Failure::Invalid(SpendError::CoinbaseHeightMismatch));
    }
    // Before any signature.
    let rest = &txs[1..];
    if let Err(e) = check_inputs_differ(rest) {
        return Err(Failure::Invalid(e));
    }
    let fees = match apply_spends(net, height, coins, rest) {
        Ok(fees) => fees,
        Err(e) => return Err(e),
    };
    // The coinbase outputs enter last. No spend of this block could use them before
    // `COINBASE_MATURITY` anyway.
    let outputs = coinbase.outputs();
    if total_out(outputs) > subsidy_at_height(height) as u128 + fees {
        return Err(Failure::Invalid(SpendError::CoinbaseAboveLimit));
    }
    create(coins, txid(&net.hash, first.base()), outputs, height, true)
}
