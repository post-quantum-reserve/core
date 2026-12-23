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
//! because spending them would cancel that payment. An address whose
//! key is not public yet and on which any coin worth spending would stay
//! behind, for whatever reason, comes after the others, and one whose coin
//! would cancel a payment comes last. Either can still go first when a limit
//! stops the others being spent whole. If the key is already public (always so
//! for P2TR), spending from the address exposes nothing new, so a coin that
//! stays behind does not move it back.
//!
//! **How many.** Every such coin on an address or none, so that none stays
//! behind a key this payment exposes (§4.6):
//!
//! 1. one address that covers the payment, taking the fewest inputs, then one
//!    whose key is already public, then the smallest total;
//! 2. otherwise addresses added from the largest total down;
//! 3. only when a limit (the fee cap, the standard transaction size or what the
//!    signer can receive) rules both out, the largest coins that fit and cover
//!    the payment, plus as many others on the same addresses as fit.
//!
//! Coins left on an address by step 3, by an earlier approval or because they
//! cannot be spent yet (unconfirmed or immature) are shown in the summary.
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

use crate::exposure::{address_exposures, coins_remaining};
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
    /// If this payment confirms, that one no longer can. Set it only after a
    /// build without it fails, or it may cancel a payment needlessly.
    pub use_committed: bool,
    /// The most bytes the PSBT shown to the signer may take. For P2WPKH it
    /// carries the whole previous transaction of every input (§3.1), so coins
    /// paid by large transactions can make it too big for a QR.
    pub max_signer_bytes: u64,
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
    /// The coins cover the payment, but not within the absolute fee cap, the
    /// standard transaction size and `max_signer_bytes`.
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
    /// Size of its previous transaction without witnesses, as Relay sends it.
    prev_bytes: u64,
}

/// A running selection: how many inputs, their total value, and the size of
/// their previous transactions.
#[derive(Clone, Copy, Default)]
struct Sum {
    count: u64,
    value: Amount,
    prev_bytes: u64,
}

impl Sum {
    fn plus(self, o: Sum) -> Sum {
        Sum {
            count: self.count + o.count,
            value: self.value + o.value,
            prev_bytes: self.prev_bytes + o.prev_bytes,
        }
    }
}

impl Coin<'_> {
    fn sum(&self) -> Sum {
        Sum {
            count: 1,
            value: self.out.value as Amount,
            prev_bytes: self.prev_bytes,
        }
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
    max_signer_bytes: u64,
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
    fn fits(&self, s: Sum, change: bool) -> bool {
        self.fee(s.count, change) <= self.rules.fee_cap as Amount
            && self.weight(s.count, change) + s.count <= MAX_WEIGHT
            && self.signer_bytes(s) <= self.max_signer_bytes
    }

    /// An upper bound on the PSBT that Relay writes for the signer. Besides the
    /// previous transaction, an input takes at most 184 bytes (P2TR: 41 in the
    /// transaction, 46 of `WITNESS_UTXO`, 96 of key data, a separator), and the
    /// rest of the PSBT, with two outputs, under 300.
    fn signer_bytes(&self, s: Sum) -> u64 {
        let prev = match self.kind {
            ScriptKind::P2tr => 0,
            _ => s.prev_bytes,
        };
        300 + 200 * s.count + prev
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
        if !self.fits(s, false) {
            return Err(Misfit::OverLimit);
        }
        let rest = s.value - self.amount;
        if let Some(change) = rest.checked_sub(self.fee(s.count, true)) {
            if change >= dust_limit(self.kind) as Amount {
                return if self.fits(s, true) {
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

/// What spending an address's usable coins would cost besides the fee, best
/// first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Cost {
    Nothing,
    /// A coin worth spending stays behind the key this exposes.
    LeavesCoin,
    /// An earlier payment can no longer confirm.
    CancelsPayment,
}

/// The coins a payment can draw on.
struct Usable<'a> {
    /// Confirmed, unspent and worth their input costs.
    coins: Vec<Coin<'a>>,
    /// Value left out because an earlier approval would spend it.
    held_back: Amount,
    /// Addresses that cost more than [`Cost::Nothing`].
    costs: BTreeMap<&'a [u8], Cost>,
}

/// `committed` holds the inputs of the approvals in force.
fn usable<'a>(
    snapshot: &'a Snapshot,
    account: &Account,
    committed: &BTreeSet<OutPoint>,
    use_committed: bool,
    terms: &Terms,
) -> Usable<'a> {
    let owned = owner_keys(account);
    let spent: BTreeSet<OutPoint> = snapshot
        .txs
        .iter()
        .flat_map(|t| t.tx.inputs.iter().map(|i| i.prevout))
        .collect();
    let mut found = Usable {
        coins: Vec::new(),
        held_back: 0,
        costs: BTreeMap::new(),
    };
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
        let prev_bytes = t.tx.serialize_no_witness().len() as u64;
        for (vout, out) in (0u32..).zip(&t.tx.outputs) {
            let outpoint = OutPoint { txid: t.txid, vout };
            if !owned.contains_key(out.script.as_slice())
                || spent.contains(&outpoint)
                || !terms.worthwhile(out.value)
            {
                continue;
            }
            if committed.contains(&outpoint) {
                if !use_committed {
                    found.held_back += out.value as Amount;
                    continue;
                }
                found.costs.insert(&out.script, Cost::CancelsPayment);
            }
            found.coins.push(Coin {
                outpoint,
                out,
                prev_bytes,
            });
        }
    }
    // Whatever the reason a coin above was skipped, the leftover warning would
    // show it: rank its address by the same list.
    let taken: BTreeSet<OutPoint> = found.coins.iter().map(|c| c.outpoint).collect();
    for (_, out) in coins_remaining(snapshot, &taken) {
        if terms.worthwhile(out.value) {
            found.costs.entry(&out.script).or_insert(Cost::LeavesCoin);
        }
    }
    found
}

/// The coins to spend and the change they return (see the module notes).
fn select<'a>(
    terms: &Terms,
    usable: Usable<'a>,
    public: &BTreeSet<&[u8]>,
) -> Result<(Vec<Coin<'a>>, Option<u64>), BuildError> {
    let Usable {
        mut coins,
        held_back,
        costs,
    } = usable;
    // Every coin here adds more than it costs, so if all of them fall short,
    // no selection can pay. (Rounding and a longer input count can make that
    // wrong by the fee of 3 vB at most.)
    let all = coins.iter().fold(Sum::default(), |s, c| s.plus(c.sum()));
    if let Err(Misfit::Short(short_by)) = terms.settle(all) {
        return Err(BuildError::Insufficient {
            short_by,
            committed: held_back,
        });
    }
    // Largest first; the outpoint makes the order total, so the same wallet
    // always gives the same payment.
    coins.sort_by_key(|c| Reverse((c.out.value, c.outpoint)));

    let mut by_address: BTreeMap<&[u8], Sum> = BTreeMap::new();
    for c in &coins {
        let s = by_address.entry(c.out.script.as_slice()).or_default();
        *s = s.plus(c.sum());
    }
    let whole = |chosen: &BTreeSet<&[u8]>, change, coins: Vec<Coin<'a>>| {
        let kept = coins
            .into_iter()
            .filter(|c| chosen.contains(c.out.script.as_slice()))
            .collect();
        Ok((kept, change))
    };

    // Steps 1 and 2 with the addresses that cost nothing, then adding those that
    // leave a coin, then those that cancel a payment.
    let mut order: Vec<(&[u8], Sum)> = by_address.into_iter().collect();
    let cost = |script: &[u8]| match costs.get(script) {
        // Spending from it exposes nothing new.
        Some(Cost::LeavesCoin) if public.contains(script) => Cost::Nothing,
        cost => cost.copied().unwrap_or(Cost::Nothing),
    };
    order.sort_by_key(|(script, s)| (cost(script), Reverse(s.value)));
    for most in [Cost::Nothing, Cost::LeavesCoin, Cost::CancelsPayment] {
        let candidates = &order[..order.partition_point(|(script, _)| cost(script) <= most)];
        // 1. One whole address.
        let single = candidates
            .iter()
            .filter_map(|(script, s)| terms.settle(*s).ok().map(|change| (*script, *s, change)))
            .min_by_key(|(script, s, _)| (s.count, !public.contains(script), s.value));
        if let Some((script, _, change)) = single {
            return whole(&BTreeSet::from([script]), change, coins);
        }

        // 2. Whole addresses, largest first, passing over any that would not fit.
        let mut chosen: BTreeSet<&[u8]> = BTreeSet::new();
        let mut total = Sum::default();
        for (script, s) in candidates {
            let next = total.plus(*s);
            if !terms.fits(next, false) {
                continue;
            }
            total = next;
            chosen.insert(script);
            if let Ok(mut change) = terms.settle(total) {
                // Drop addresses that cost something and are not needed after
                // all, the worst first.
                for (script, _) in candidates.iter().rev() {
                    if cost(script) == Cost::Nothing || !chosen.remove(script) {
                        continue;
                    }
                    let kept = candidates.iter().filter(|(s, _)| chosen.contains(s));
                    match terms.settle(kept.fold(Sum::default(), |t, (_, s)| t.plus(*s))) {
                        Ok(settled) => change = settled,
                        Err(_) => _ = chosen.insert(script),
                    }
                }
                return whole(&chosen, change, coins);
            }
        }
    }

    // 3. The largest coins that fit, then the rest of their addresses.
    let mut why = BuildError::OverFeeOrSizeLimit;
    let mut total = Sum::default();
    let mut change = None;
    let mut chosen: Vec<Coin> = Vec::new();
    let mut rest: Vec<Coin> = Vec::new();
    for c in coins {
        let next = total.plus(c.sum());
        if change.is_some() || !terms.fits(next, false) {
            rest.push(c);
            continue;
        }
        total = next;
        chosen.push(c);
        match terms.settle(total) {
            Ok(settled) => change = Some(settled),
            Err(Misfit::ChangeTooSmall) => why = BuildError::ChangeTooSmall,
            Err(_) => {}
        }
    }
    let mut change = change.ok_or(why)?;
    let touched: BTreeSet<&[u8]> = chosen.iter().map(|c| c.out.script.as_slice()).collect();
    for c in rest {
        if !touched.contains(c.out.script.as_slice()) {
            continue;
        }
        let next = total.plus(c.sum());
        if let Ok(settled) = terms.settle(next) {
            (total, change) = (next, settled);
            chosen.push(c);
        }
    }
    Ok((chosen, change))
}

/// The lowest internal address in the change window that no known transaction
/// pays, no approval in force reserves and no payee entry holds (§5.3), and
/// whose key the phone has not `recorded` as public (§4.6): a server can stop
/// listing an address that was used.
fn fresh_change(
    snapshot: &Snapshot,
    account: &Account,
    state: &State,
    recorded: &[Bytes],
) -> Option<Bytes> {
    let mut taken: BTreeSet<&[u8]> = snapshot.used.iter().map(|u| u.script.as_slice()).collect();
    taken.extend(recorded.iter().map(|s| s.as_slice()));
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
/// payee book are read from `state` as they stand at `now`. `recorded` is the
/// phone's stored list of addresses whose key is public (§4.6). The caller then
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
    recorded: &[Bytes],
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
        max_signer_bytes: payment.max_signer_bytes,
        rules: &state.rules,
    };
    let committed: BTreeSet<OutPoint> = state
        .approvals
        .iter()
        .filter(|a| !a.status.settled())
        .flat_map(|a| a.inputs.iter().copied())
        .collect();
    let usable = usable(
        snapshot,
        &account,
        &committed,
        payment.use_committed,
        &terms,
    );
    let exposures = address_exposures(snapshot, recorded);
    let public: BTreeSet<&[u8]> = exposures
        .iter()
        .filter(|a| a.key_is_public)
        .map(|a| a.script.as_slice())
        .collect();
    let (mut coins, change) = select(&terms, usable, &public)?;

    let mut outputs = alloc::vec![TxOut {
        value: payment.amount,
        script: payment.script.clone(),
    }];
    if let Some(value) = change {
        let script = fresh_change(snapshot, &account, &state, recorded)
            .ok_or(BuildError::NoFreshChange)?;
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
