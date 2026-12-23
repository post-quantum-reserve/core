//! Payments created on the phone (`aegis/phone-verifier.md` §3.5): picks the
//! coins, the fee and a fresh change address, and writes an unsigned PSBT.
//!
//! Nothing here is trusted. The result goes through the same checks, summary,
//! Confirm, caps and timed hold as a PSBT scanned from a wallet, so a mistake in
//! this module can waste the owner's time but cannot relax a rule. The builder
//! returns only the PSBT bytes: every amount the owner sees, including coins
//! left behind ([`crate::exposure::coins_left_behind`]), is computed from them.
//!
//! **Which coins.** Outputs of confirmed, Merkle-checked transactions to the
//! account's addresses that no known transaction spends, confirmed or not, and
//! that are worth more than their own input costs at the chosen fee rate.
//! Coinbase outputs need 100 confirmations. Coins that an earlier approval
//! still in force would spend are left alone unless the owner asks for them,
//! because spending them would cancel that payment.
//!
//! **How many.** Every such coin on an address or none, so that none stays
//! behind a key this payment exposes (§4.6):
//!
//! 1. one address that covers the payment, taking the fewest inputs, then one
//!    whose key is already public, then the smallest total;
//! 2. otherwise addresses added from the largest total down;
//! 3. only when the fee cap or the standard transaction size rules both out,
//!    the largest coins that cover the payment, plus as many others on the same
//!    addresses as fit. The summary then shows what stays behind.
//!
//! The search is not exhaustive: close to a limit it can refuse a payment that
//! some other mix of coins would allow. It never exceeds a limit to avoid that.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cmp::Reverse;

use aegis_check::relay::write_psbt_v0;
use aegis_check::rules::{
    bound, dust_limit, owner_keys, script_kind, Account, Amount, Bytes, Chain, OutPoint, Rules,
    ScriptKind, TxOut, Txid,
};
use aegis_check::state::State;
use aegis_check::time::Clocks;
use aegis_check::tx::{write_txout, Tx, TxIn};

use crate::exposure::address_exposures;
use crate::wallet::Snapshot;

/// Confirmations a coinbase output needs before the next block can spend it.
pub const COINBASE_MATURITY: u64 = 100;
/// The largest transaction nodes relay, in weight units (Bitcoin Core
/// `MAX_STANDARD_TX_WEIGHT`).
pub const MAX_WEIGHT: u64 = 400_000;

/// What the owner asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payment {
    /// The payee's output script. The checker decides whether it is enrolled.
    pub script: Bytes,
    pub amount: u64,
    /// Fee rate in satoshis per 1,000 virtual bytes (1 sat/vB is 1,000).
    pub sat_per_kvb: u64,
    /// Also use coins that an earlier approval still in force would spend.
    /// If this payment confirms, that one no longer can.
    pub use_committed: bool,
}

/// Why no payment was built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildError {
    /// The account is neither P2WPKH nor P2TR.
    UnsupportedAccount,
    /// The payee's script is not a standard output type.
    UnsupportedPayee,
    /// The amount is below the dust threshold of the payee's script type.
    AmountBelowDust { minimum: u64 },
    /// A fee rate of zero.
    NoFeeRate,
    /// The fee rate is above the owner's fee-rate cap, in sat/vB.
    FeeRateOverCap { cap: u64 },
    /// All usable coins together are `short_by` satoshis short of the amount
    /// and fee. `committed` is what earlier approvals hold back.
    Insufficient { short_by: Amount, committed: Amount },
    /// The coins cover the payment, but not within the absolute fee cap and the
    /// standard transaction size.
    OverFeeOrSizeLimit,
    /// The remainder is too small for a change output and too large to add to
    /// the fee under the fee caps. A slightly different amount or a lower fee
    /// rate avoids it.
    ChangeTooSmall,
    /// Every address in the change window is used or reserved.
    NoFreshChange,
}

struct Coin<'a> {
    outpoint: OutPoint,
    out: &'a TxOut,
}

/// A running selection: how many inputs, and their total value.
#[derive(Clone, Copy, Default)]
struct Sum {
    count: u64,
    value: Amount,
}

impl Sum {
    fn plus(self, o: Sum) -> Sum {
        Sum {
            count: self.count + o.count,
            value: self.value + o.value,
        }
    }
}

fn sum(coins: &[Coin]) -> Sum {
    Sum {
        count: coins.len() as u64,
        value: coins.iter().map(|c| c.out.value as Amount).sum(),
    }
}

/// Why a selection cannot make this payment.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Misfit {
    Short(Amount),
    OverLimit,
    ChangeTooSmall,
}

/// The numbers a selection is judged by.
struct Terms<'a> {
    kind: ScriptKind,
    payee_len: u64,
    amount: Amount,
    sat_per_kvb: u64,
    rules: &'a Rules,
}

impl Terms<'_> {
    /// Weight of one input, with the nominal witness of §5.2.
    fn input_weight(&self) -> u64 {
        let witness = match self.kind {
            ScriptKind::P2tr => 1 + 1 + 64,
            _ => 1 + 1 + 71 + 1 + 33,
        };
        4 * 41 + witness
    }

    /// The change output has the account's own script type.
    fn change_len(&self) -> u64 {
        match self.kind {
            ScriptKind::P2tr => 34,
            _ => 22,
        }
    }

    /// Weight of the signed transaction, as the checker counts it (§5.2). At
    /// most two outputs, each with a script under 253 bytes.
    fn weight(&self, inputs: u64, change: bool) -> u64 {
        let input_count = match inputs {
            0..=252 => 1,
            253..=0xffff => 3,
            _ => 5,
        };
        let change = if change { 9 + self.change_len() } else { 0 };
        let fixed = 4 + input_count + 1 + (9 + self.payee_len) + change + 4;
        4 * fixed + 2 + inputs * self.input_weight()
    }

    fn fee(&self, inputs: u64, change: bool) -> Amount {
        let vsize = self.weight(inputs, change).div_ceil(4);
        (self.sat_per_kvb as Amount * vsize as Amount).div_ceil(1000)
    }

    /// Within the absolute fee cap, and standard whatever the signer returns:
    /// §5.4 accepts a signature one byte longer than the nominal one (72 bytes
    /// for ECDSA with a high R, 65 for Schnorr with an explicit sighash type).
    fn fits(&self, inputs: u64, change: bool) -> bool {
        self.fee(inputs, change) <= self.rules.fee_cap as Amount
            && self.weight(inputs, change) + inputs <= MAX_WEIGHT
    }

    /// Worth more than its own input costs at the chosen fee rate.
    fn worthwhile(&self, value: u64) -> bool {
        value as Amount * 4000 > self.sat_per_kvb as Amount * self.input_weight() as Amount
    }

    /// The change this selection returns, or `None` when the remainder goes to
    /// the fee.
    fn settle(&self, s: Sum) -> Result<Option<u64>, Misfit> {
        let need = self.amount + self.fee(s.count, false);
        if s.value < need {
            return Err(Misfit::Short(need - s.value));
        }
        if !self.fits(s.count, false) {
            return Err(Misfit::OverLimit);
        }
        let rest = s.value - self.amount;
        if let Some(change) = rest.checked_sub(self.fee(s.count, true)) {
            if change >= dust_limit(self.kind) as Amount {
                return if self.fits(s.count, true) {
                    u64::try_from(change)
                        .map(Some)
                        .map_err(|_| Misfit::OverLimit)
                } else {
                    Err(Misfit::OverLimit)
                };
            }
        }
        // Too little for a change output: all of it is fee, if the caps allow.
        let vsize = self.weight(s.count, false).div_ceil(4);
        let cap =
            (self.rules.fee_rate_cap as Amount * vsize as Amount).min(self.rules.fee_cap as Amount);
        if rest <= cap {
            Ok(None)
        } else {
            Err(Misfit::ChangeTooSmall)
        }
    }
}

/// Every usable coin worth its input costs, and the value of those left out
/// because an earlier approval would spend them.
fn usable<'a>(
    snapshot: &'a Snapshot,
    account: &Account,
    committed: &BTreeSet<OutPoint>,
    terms: &Terms,
) -> (Vec<Coin<'a>>, Amount) {
    let owned = owner_keys(account);
    let spent: BTreeSet<OutPoint> = snapshot
        .txs
        .iter()
        .flat_map(|t| t.tx.inputs.iter().map(|i| i.prevout))
        .collect();
    let mut coins = Vec::new();
    let mut held_back: Amount = 0;
    for t in &snapshot.txs {
        // Unconfirmed: the server's word only (§5.5).
        let Some(height) = t.height else { continue };
        let confirmations = snapshot.tip_height.saturating_add(1).saturating_sub(height);
        let coinbase =
            t.tx.inputs
                .iter()
                .any(|i| i.prevout.txid == [0; 32] && i.prevout.vout == u32::MAX);
        if coinbase && confirmations < COINBASE_MATURITY {
            continue;
        }
        for (vout, out) in (0u32..).zip(&t.tx.outputs) {
            let outpoint = OutPoint { txid: t.txid, vout };
            if !owned.contains_key(out.script.as_slice())
                || spent.contains(&outpoint)
                || !terms.worthwhile(out.value)
            {
                continue;
            }
            if committed.contains(&outpoint) {
                held_back += out.value as Amount;
            } else {
                coins.push(Coin { outpoint, out });
            }
        }
    }
    (coins, held_back)
}

/// The coins to spend and the change they return (see the module notes).
fn select<'a>(
    terms: &Terms,
    mut coins: Vec<Coin<'a>>,
    public: &BTreeSet<&[u8]>,
    committed: Amount,
) -> Result<(Vec<Coin<'a>>, Option<u64>), BuildError> {
    // Every coin here adds more than it costs, so if all of them fall short,
    // no selection can pay.
    if let Err(Misfit::Short(short_by)) = terms.settle(sum(&coins)) {
        return Err(BuildError::Insufficient {
            short_by,
            committed,
        });
    }
    // Largest first; the outpoint makes the order total, so the same wallet
    // always gives the same payment.
    coins.sort_by_key(|c| Reverse((c.out.value, c.outpoint)));

    let mut by_address: BTreeMap<&[u8], Sum> = BTreeMap::new();
    for c in &coins {
        let s = by_address.entry(c.out.script.as_slice()).or_default();
        *s = s.plus(Sum {
            count: 1,
            value: c.out.value as Amount,
        });
    }
    let whole = |chosen: &BTreeSet<&[u8]>, change, coins: Vec<Coin<'a>>| {
        let kept = coins
            .into_iter()
            .filter(|c| chosen.contains(c.out.script.as_slice()))
            .collect();
        Ok((kept, change))
    };

    // 1. One whole address.
    let single = by_address
        .iter()
        .filter_map(|(script, s)| terms.settle(*s).ok().map(|change| (*script, *s, change)))
        .min_by_key(|(script, s, _)| (s.count, !public.contains(script), s.value));
    if let Some((script, _, change)) = single {
        return whole(&BTreeSet::from([script]), change, coins);
    }

    // 2. Whole addresses, largest first, passing over any that would not fit.
    let mut order: Vec<(&[u8], Sum)> = by_address.into_iter().collect();
    order.sort_by_key(|(_, s)| Reverse(s.value));
    let mut chosen: BTreeSet<&[u8]> = BTreeSet::new();
    let mut total = Sum::default();
    for (script, s) in order {
        let next = total.plus(s);
        if !terms.fits(next.count, false) {
            continue;
        }
        total = next;
        chosen.insert(script);
        if let Ok(change) = terms.settle(total) {
            return whole(&chosen, change, coins);
        }
    }

    // 3. The largest coins, then the rest of their addresses while they fit.
    let mut why = BuildError::OverFeeOrSizeLimit;
    let mut total = Sum::default();
    let mut found = None;
    for (n, c) in coins.iter().enumerate() {
        total = total.plus(sum(core::slice::from_ref(c)));
        match terms.settle(total) {
            Ok(change) => {
                found = Some((n + 1, change));
                break;
            }
            Err(Misfit::OverLimit) => break,
            Err(Misfit::ChangeTooSmall) => why = BuildError::ChangeTooSmall,
            Err(Misfit::Short(_)) => {}
        }
    }
    let (n, mut change) = found.ok_or(why)?;
    let rest = coins.split_off(n);
    let touched: BTreeSet<&[u8]> = coins.iter().map(|c| c.out.script.as_slice()).collect();
    for c in rest {
        if !touched.contains(c.out.script.as_slice()) {
            continue;
        }
        let next = total.plus(sum(core::slice::from_ref(&c)));
        if let Ok(ch) = terms.settle(next) {
            (total, change) = (next, ch);
            coins.push(c);
        }
    }
    Ok((coins, change))
}

/// The lowest internal address in the change window that no known transaction
/// pays, no approval in force reserves and no payee entry holds (§5.3).
fn fresh_change(snapshot: &Snapshot, account: &Account, state: &State) -> Option<Bytes> {
    let mut taken: BTreeSet<&[u8]> = snapshot.used.iter().map(|u| u.script.as_slice()).collect();
    for a in state.approvals.iter().filter(|a| a.status.counted()) {
        taken.extend(a.reserved.iter().map(|s| s.as_slice()));
    }
    for p in &state.payees {
        taken.extend(p.addresses.iter().map(|a| a.script.as_slice()));
    }
    account
        .keys
        .iter()
        .filter(|k| k.chain == Chain::Internal && (k.index as u64) < bound(account, k.chain))
        .filter(|k| !taken.contains(k.script.as_slice()))
        .min_by_key(|k| k.index)
        .map(|k| k.script.clone())
}

/// Build the unsigned PSBT for `payment`.
///
/// `account` is [`Snapshot::account`] for the state's windows, `state` the
/// phone's own state and `now` its clock. The owner's fee caps, approvals and
/// payee book are read from `state` as they stand at `now`. The caller then
/// checks the bytes as an intended payment, like any other PSBT.
///
/// The PSBT is version 0 with `WITNESS_UTXO` on every input. It carries no
/// previous transactions: for P2WPKH the checker takes the amounts from the
/// phone's own chain source, so a coin that a reorganization removed is HOLD.
/// The locktime is 0, since any other value needs a tip under an hour old at
/// every later check. Inputs and outputs are in BIP 69 order, which does not
/// show which output is the change.
pub fn build_payment(
    snapshot: &Snapshot,
    account: &Account,
    state: &State,
    now: u64,
    payment: &Payment,
) -> Result<Vec<u8>, BuildError> {
    let state = state.settled(Clocks::new(now, snapshot.mtp));
    let mut account = account.clone();
    account.window = state.window;
    if !matches!(account.kind, ScriptKind::P2wpkh | ScriptKind::P2tr) {
        return Err(BuildError::UnsupportedAccount);
    }
    let payee_kind = script_kind(&payment.script);
    if !payee_kind.standard() {
        return Err(BuildError::UnsupportedPayee);
    }
    let minimum = dust_limit(payee_kind);
    if payment.amount < minimum {
        return Err(BuildError::AmountBelowDust { minimum });
    }
    if payment.sat_per_kvb == 0 {
        return Err(BuildError::NoFeeRate);
    }
    let cap = state.rules.fee_rate_cap;
    if payment.sat_per_kvb as Amount > cap as Amount * 1000 {
        return Err(BuildError::FeeRateOverCap { cap });
    }
    let terms = Terms {
        kind: account.kind,
        payee_len: payment.script.len() as u64,
        amount: payment.amount as Amount,
        sat_per_kvb: payment.sat_per_kvb,
        rules: &state.rules,
    };
    let committed: BTreeSet<OutPoint> = state
        .approvals
        .iter()
        .filter(|a| !payment.use_committed && !a.status.settled())
        .flat_map(|a| a.inputs.iter().copied())
        .collect();
    let (coins, held_back) = usable(snapshot, &account, &committed, &terms);
    let exposures = address_exposures(snapshot);
    let public: BTreeSet<&[u8]> = exposures
        .iter()
        .filter(|a| a.key_is_public)
        .map(|a| a.script.as_slice())
        .collect();
    let (mut coins, change) = select(&terms, coins, &public, held_back)?;

    let mut outputs = alloc::vec![TxOut {
        value: payment.amount,
        script: payment.script.clone(),
    }];
    if let Some(value) = change {
        let script = fresh_change(snapshot, &account, &state).ok_or(BuildError::NoFreshChange)?;
        outputs.push(TxOut { value, script });
    }
    // BIP 69 compares txids as displayed, which is the reverse byte order.
    let displayed = |t: &Txid| {
        let mut t = *t;
        t.reverse();
        t
    };
    coins.sort_by_key(|c| (displayed(&c.outpoint.txid), c.outpoint.vout));
    outputs.sort_by(|a, b| (a.value, &a.script).cmp(&(b.value, &b.script)));
    let sequence = if state.rules.allow_rbf {
        0xffff_fffd
    } else {
        0xffff_fffe
    };
    let tx = Tx {
        version: 2,
        inputs: coins
            .iter()
            .map(|c| TxIn {
                prevout: c.outpoint,
                script_sig: Vec::new(),
                sequence,
                witness: Vec::new(),
            })
            .collect(),
        outputs,
        locktime: 0,
    };
    let input_maps: Vec<_> = coins
        .iter()
        .map(|c| {
            let mut witness_utxo = Vec::new();
            write_txout(&mut witness_utxo, c.out);
            alloc::vec![(alloc::vec![0x01], witness_utxo)]
        })
        .collect();
    let output_maps = alloc::vec![Vec::new(); tx.outputs.len()];
    Ok(write_psbt_v0(&tx, &input_maps, &output_maps))
}
