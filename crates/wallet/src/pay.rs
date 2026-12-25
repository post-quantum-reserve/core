//! Chooses coins for a payment and writes the signing request.

use crate::file::Wallet;
use crate::keys::Branch;
use crate::request::{ChangeClaim, SigningRequest, Source, MAX_CHANGE_INDEX};
use crate::scan::{Coin, Found};
use crate::text::{coins_text, Address};
use core_types::codec::{Amount, BoundedVec, SchemeId, Spend, Spendable, TxIn, TxOut};
use std::cmp::Reverse;
use std::fmt;

/// Most coins in one payment. With more, its 7,930 bytes for each input add up to more than the
/// 262,144 bytes that nodes pass on to each other (`docs/p2p-wire.md` OPEN-6).
pub const MAX_COINS: usize = 33;

/// Weight of a payment besides its inputs and outputs, of one input, and of one output
/// (`rfcs/specs/wave2-tier1-consensus.md` §4.5).
const BASE_WEIGHT: u64 = 16;
const INPUT_WEIGHT: u64 = 7_930;
const OUTPUT_WEIGHT: u64 = 512;
/// Weight of an output that burns, besides its payload.
const BURN_WEIGHT: u64 = 10;

/// Smallest output that nodes pass on (`docs/mempool.md` §2). Smaller change goes to the fee.
pub const MIN_OUTPUT: u64 = 7_930;

/// The least that nodes pass on, in atoms for 1,000 units of weight (`docs/mempool.md` §2).
pub const MIN_RATE: u64 = 1_000;

/// The fee of a payment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fee {
    /// So many atoms for each 1,000 units of weight, such as [`MIN_RATE`]. A payment instead of an
    /// older one pays at least the older one's rate, and its fee and [`MIN_RATE`]
    /// (`docs/mempool.md` §4).
    Rate(u64),
    /// So many atoms, and what is too small to be change.
    Atoms(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayError {
    WrongNetwork,
    /// The amount is 0 or more than all coins.
    BadAmount,
    /// The amount is below [`MIN_OUTPUT`].
    TooSmall,
    /// The coins that can be spent in the next block hold only this much, which does not cover the
    /// amount and the fee.
    NotEnough {
        spendable_atoms: u64,
    },
    /// The coins are enough, but the [`MAX_COINS`] largest hold only this much.
    TooManyCoins {
        payable_atoms: u64,
    },
    /// The payment to replace spends a coin that cannot be spent now.
    CannotReplace,
    /// All change keys are used, so the wallet needs a new seed.
    NoChangeKey,
}

impl fmt::Display for PayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PayError::WrongNetwork => f.write_str("the address is for another network"),
            PayError::BadAmount => f.write_str("this amount cannot be paid"),
            PayError::TooSmall => write!(
                f,
                "nodes do not pass on payments below {}",
                coins_text(MIN_OUTPUT)
            ),
            PayError::NotEnough { spendable_atoms } => write!(
                f,
                "only {} can be spent now, for the amount and the fee",
                coins_text(*spendable_atoms)
            ),
            PayError::TooManyCoins { payable_atoms } => write!(
                f,
                "one payment can hold {MAX_COINS} coins, which are at most {} here with the fee; \
                 pay yourself first to join them",
                coins_text(*payable_atoms)
            ),
            PayError::CannotReplace => f.write_str(
                "not every coin of the old payment can be spent now, so a new one could pay twice; \
                 submit the old one again, or try this after the next block",
            ),
            PayError::NoChangeKey => f.write_str("all change keys are used; make a new wallet"),
        }
    }
}

impl std::error::Error for PayError {}

/// A request that pays `atoms` to `to` from the largest coins, which needs the fewest signatures.
/// The rest goes to a change key of `scheme` that was never used, or to the fee if it is less than
/// [`MIN_OUTPUT`].
///
/// The transaction is valid from the next block on and not before, so that a miner cannot replace
/// the tip to take its fee.
///
/// `instead_of` is an older payment that must not go through as well. The new one spends all of its
/// coins, because two transactions that spend the same coin cannot both be in the chain. One of the
/// coins would be enough for that, but not after the next replacement: it could take the others, and
/// then this first payment and the last one have no coin in common.
pub fn pay(
    wallet: &Wallet,
    found: &Found,
    to: &Address,
    atoms: u64,
    fee: Fee,
    scheme: SchemeId,
    instead_of: Option<&Spend>,
) -> Result<SigningRequest, PayError> {
    if to.network != wallet.network {
        return Err(PayError::WrongNetwork);
    }
    let payment = Amount::new(atoms).map_err(|_| PayError::BadAmount)?;
    if atoms < MIN_OUTPUT {
        return Err(PayError::TooSmall);
    }
    let next_height = found.height.saturating_add(1);

    let mut coins: Vec<&Coin> = found.coins.iter().collect();
    coins.retain(|coin| coin.spendable_at(next_height));
    let old = instead_of.map_or(&[][..], |old| old.inputs.as_slice());
    let is_old = |coin: &Coin| old.iter().any(|input| input.prevout == coin.at);
    let mut chosen = coins.iter().filter(|coin| is_old(coin)).count();
    if chosen < old.len() {
        return Err(PayError::CannotReplace);
    }
    let value = |coins: &[&Coin]| {
        let atoms = coins.iter().map(|coin| coin.output.amount.get());
        atoms.fold(0, u64::saturating_add)
    };
    // Stable, so of equal coins the oldest go first.
    coins.sort_by_key(|coin| (!is_old(coin), Reverse(coin.output.amount.get())));
    let old_fee = instead_of.map_or(0, |old| {
        value(&coins[..chosen]).saturating_sub(output_atoms(old))
    });
    let weight = |inputs: usize, outputs: u64| {
        BASE_WEIGHT + INPUT_WEIGHT * inputs as u64 + OUTPUT_WEIGHT * outputs
    };
    let old_weight = instead_of.map_or(1, |old| {
        // This wallet burns nothing, but the old payment can come from another program.
        let burns = old
            .outputs
            .as_slice()
            .iter()
            .filter_map(|output| match output {
                TxOut::Spendable(_) => None,
                TxOut::BurnData(burn) => Some(BURN_WEIGHT + burn.payload.as_slice().len() as u64),
            });
        let spendable = old.outputs.as_slice().len() - burns.clone().count();
        weight(old.inputs.as_slice().len(), spendable as u64) + burns.sum::<u64>()
    });
    let needed = |inputs: usize, outputs: u64| {
        let fee = match fee {
            Fee::Atoms(fee) => fee,
            Fee::Rate(rate) => {
                let weight = weight(inputs, outputs);
                let at = |rate: u64| weight.saturating_mul(rate).div_ceil(1_000);
                // Not less for its weight than the old one, or it is worse for miners.
                let old_rate = u128::from(old_fee) * u128::from(weight);
                let old_rate = old_rate.div_ceil(u128::from(old_weight));
                let old_rate = u64::try_from(old_rate).unwrap_or(u64::MAX);
                at(rate)
                    .max(old_rate)
                    .max(old_fee.saturating_add(at(MIN_RATE)))
            }
        };
        atoms.saturating_add(fee)
    };
    while value(&coins[..chosen]) < needed(chosen, 1) {
        if chosen == coins.len() {
            let spendable_atoms = value(&coins);
            return Err(PayError::NotEnough { spendable_atoms });
        }
        chosen += 1;
    }
    if chosen > MAX_COINS {
        let payable_atoms = value(&coins[..MAX_COINS]);
        return Err(PayError::TooManyCoins { payable_atoms });
    }
    let coins = &coins[..chosen];

    let mut outputs = vec![Spendable {
        amount: payment,
        locking_digest: to.locking_digest,
    }];
    let mut change = Vec::new();
    let rest = value(coins).saturating_sub(needed(chosen, 2));
    if rest >= MIN_OUTPUT {
        let amount = Amount::new(rest).map_err(|_| PayError::BadAmount)?;
        let path = found.unused.next(scheme, Branch::Change);
        if path.index > MAX_CHANGE_INDEX {
            return Err(PayError::NoChangeKey);
        }
        let locking_digest = wallet.key(&path).locking_digest();
        // The digests are random, so their order does not say which output is the change.
        let vout = u32::from(to.locking_digest < locking_digest);
        outputs.insert(
            vout as usize,
            Spendable {
                amount,
                locking_digest,
            },
        );
        change.push(ChangeClaim { vout, path });
    }

    let inputs = coins.iter().map(|coin| TxIn {
        prevout: coin.at,
        min_input_age_blocks: 0,
    });
    let sources = coins.iter().map(|coin| Source {
        spent: coin.output,
        path: coin.path,
    });
    // The lists have 1 to `MAX_COINS` inputs and 1 or 2 outputs, so they always fit.
    let bad = |_| PayError::BadAmount;
    Ok(SigningRequest {
        genesis_id: wallet.genesis_id,
        spend: Spend {
            min_spend_height: next_height,
            inputs: BoundedVec::new(inputs.collect()).map_err(bad)?,
            outputs: BoundedVec::new(outputs.into_iter().map(TxOut::Spendable).collect())
                .map_err(bad)?,
        },
        sources: BoundedVec::new(sources.collect()).map_err(bad)?,
        change: BoundedVec::new(change).map_err(bad)?,
    })
}

/// What the outputs of `spend` hold, burns included.
fn output_atoms(spend: &Spend) -> u64 {
    let outputs = spend.outputs.as_slice().iter();
    let atoms = outputs.map(|output| match output {
        TxOut::Spendable(output) => output.amount.get(),
        TxOut::BurnData(burn) => burn.amount.get(),
    });
    atoms.fold(0, u64::saturating_add)
}
