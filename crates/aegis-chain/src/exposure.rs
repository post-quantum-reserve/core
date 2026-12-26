//! Coins behind already-public keys and coins a planned payment leaves on an
//! address it spends from (`aegis/phone-verifier.md` §4.6).
//!
//! A P2WPKH address hides its public key behind `HASH160` until the owner
//! first spends from it. Coins remaining on, or later sent to, such an address
//! sit behind a public key. A P2TR address encodes its tweaked output key in
//! its script from the start, so [`account_exposure`] returns a single account
//! total ([`AccountExposure::P2tr`]) rather than a split.
//!
//! A chain source can omit transactions (inclusion proofs show that a served
//! transaction is real, not that the history is complete), so callers must
//! describe exposed totals as "at least" what this module reports. That covers
//! transactions left out, not a spend the server invented. All
//! calculations here are read-only information over [`Snapshot`] and never
//! alter a payment decision.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use aegis_check::bip32::p2wpkh_script;
use aegis_check::rules::{script_kind, Amount, Bytes, Chain, OutPoint, ScriptKind, TxOut};
use aegis_check::signed::signed_p2wpkh_spend;
use aegis_check::tx::Tx;

use crate::wallet::Snapshot;

/// Verified and unconfirmed coin totals (in satoshis) on an address or across
/// an account.
///
/// Sums use [`Amount`] (`u128`), so server-supplied unconfirmed `u64` output
/// values cannot overflow or panic.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CoinAmounts {
    /// Confirmed coins that no known transaction spends.
    pub confirmed_unspent: Amount,
    /// Coins spent only by an unconfirmed transaction, which remain at risk
    /// until a spend confirms. Includes coins that are themselves unconfirmed,
    /// which are only the server's word.
    pub pending_spend: Amount,
    /// Unconfirmed incoming coins that no known transaction spends (only the
    /// server's word).
    pub unconfirmed_incoming: Amount,
}

impl CoinAmounts {
    fn add_assign(&mut self, other: CoinAmounts) {
        self.confirmed_unspent = self
            .confirmed_unspent
            .saturating_add(other.confirmed_unspent);
        self.pending_spend = self.pending_spend.saturating_add(other.pending_spend);
        self.unconfirmed_incoming = self
            .unconfirmed_incoming
            .saturating_add(other.unconfirmed_incoming);
    }
}

/// Exposure status and coin breakdown for one address in [`Snapshot::used`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressExposure {
    pub chain: Chain,
    pub index: u32,
    pub script: Bytes,
    pub key_is_public: bool,
    pub amounts: CoinAmounts,
}

/// Account-level coin totals, split by key exposure for P2WPKH or unsplit for
/// P2TR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountExposure {
    /// BIP84 P2WPKH account: addresses whose public key is known to be public
    /// versus addresses with no known spend.
    P2wpkh {
        exposed: CoinAmounts,
        unexposed: CoinAmounts,
    },
    /// BIP86 P2TR account: every address carries its key in the script from
    /// the start, so no split exists.
    P2tr(CoinAmounts),
}

/// Known unspent coins (confirmed or unconfirmed) that a planned payment would
/// leave on an address it spends from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeftBehind {
    pub script: Bytes,
    pub amount: Amount,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpendState {
    Unconfirmed,
    Confirmed,
}

/// Compressed 33-byte SEC1 public key (`0x02` or `0x03`) inside a witness item:
/// either as a raw 33-byte stack item (native P2WPKH `[sig, pubkey]`, or custom
/// witness stacks) or inside a witness element. To detect keys revealed in any
/// input witness without false positives on arbitrary data, we inspect every
/// 33-byte witness stack item starting with `0x02` or `0x03`.
fn mark_witness_keys<'a>(
    witness: &[Vec<u8>],
    used_scripts: &BTreeSet<&'a [u8]>,
    public_by_script: &mut BTreeSet<&'a [u8]>,
) {
    for item in witness {
        if item.len() == 33 {
            if let Some(compressed) = item.first_chunk::<33>() {
                if matches!(compressed[0], 0x02 | 0x03) {
                    let derived = p2wpkh_script(compressed);
                    if let Some(&script_key) = used_scripts.get(derived.as_slice()) {
                        public_by_script.insert(script_key);
                    }
                }
            }
        }
    }
}

/// Compute per-address key exposure and coin amounts for every entry in
/// `snapshot.used`, preserving `snapshot.used` order.
///
/// A key counts as public when:
/// * the script is P2TR (`OP_1 <32-byte key>`),
/// * any known transaction (confirmed or not) spends a known output that paid
///   the address, or
/// * any input's witness in `snapshot.txs` holds a 33-byte compressed key
///   (`0x02` or `0x03` prefix) whose `HASH160` P2WPKH script equals the
///   address (catching a spend whose funding transaction the server omitted,
///   when the scan keeps that spend: it must also pay an owner address or
///   spend a known coin), or
/// * the script is in `recorded`, the phone's stored list of addresses whose
///   key it has seen before (see [`keys_to_record`]).
pub fn address_exposures(snapshot: &Snapshot, recorded: &[Bytes]) -> Vec<AddressExposure> {
    let used_scripts: BTreeSet<&[u8]> = snapshot.used.iter().map(|u| u.script.as_slice()).collect();

    // Single pass over snapshot.txs:
    // - collect every output paying a used script,
    // - record every spent outpoint (upgrading Unconfirmed -> Confirmed if any
    //   confirmed spend exists), and
    // - inspect each input's witness for a compressed key hashing to a used
    //   address.
    let mut coins: Vec<(OutPoint, &[u8], u64, bool)> = Vec::new();
    let mut spends: BTreeMap<OutPoint, SpendState> = BTreeMap::new();
    let mut public_by_script: BTreeSet<&[u8]> = recorded.iter().map(Vec::as_slice).collect();

    for wtx in &snapshot.txs {
        let is_confirmed = wtx.height.is_some();
        for (vout, out) in wtx.tx.outputs.iter().enumerate() {
            if let Some(&script_key) = used_scripts.get(out.script.as_slice()) {
                let Some(vout_u32) = u32::try_from(vout).ok() else {
                    continue;
                };
                coins.push((
                    OutPoint {
                        txid: wtx.txid,
                        vout: vout_u32,
                    },
                    script_key,
                    out.value,
                    is_confirmed,
                ));
            }
        }
        for inp in &wtx.tx.inputs {
            match spends.get_mut(&inp.prevout) {
                Some(state) => {
                    if is_confirmed {
                        *state = SpendState::Confirmed;
                    }
                }
                None => {
                    spends.insert(
                        inp.prevout,
                        if is_confirmed {
                            SpendState::Confirmed
                        } else {
                            SpendState::Unconfirmed
                        },
                    );
                }
            }
            mark_witness_keys(&inp.witness, &used_scripts, &mut public_by_script);
        }
    }

    let mut totals: BTreeMap<&[u8], CoinAmounts> = BTreeMap::new();
    for (op, script_key, value, coin_confirmed) in coins {
        let spend = spends.get(&op).copied();
        if spend.is_some() {
            public_by_script.insert(script_key);
        }
        let entry = totals.entry(script_key).or_default();
        let val = value as Amount;
        match (coin_confirmed, spend) {
            (true, None) => {
                entry.confirmed_unspent = entry.confirmed_unspent.saturating_add(val);
            }
            (_, Some(SpendState::Unconfirmed)) => {
                entry.pending_spend = entry.pending_spend.saturating_add(val);
            }
            (_, Some(SpendState::Confirmed)) => {}
            (false, None) => {
                entry.unconfirmed_incoming = entry.unconfirmed_incoming.saturating_add(val);
            }
        }
    }

    snapshot
        .used
        .iter()
        .map(|u| {
            let s = u.script.as_slice();
            let key_is_public = script_kind(s) == ScriptKind::P2tr || public_by_script.contains(s);
            let amounts = totals.get(s).copied().unwrap_or_default();
            AddressExposure {
                chain: u.chain,
                index: u.index,
                script: u.script.clone(),
                key_is_public,
                amounts,
            }
        })
        .collect()
}

/// Signatures of unconfirmed transactions that [`keys_to_record`] verifies at
/// most. Each one hashes its whole transaction, and a server can invent any
/// number. A key missed this way is recorded once its spend confirms.
const MAX_SIGNATURE_CHECKS: usize = 64;

/// The P2WPKH scripts in `snapshot.used` whose key is proven public, for the
/// phone to store for good. In `snapshot.used` order, each script once.
///
/// The proof is a transaction that spends a known coin on the address, and is
/// either confirmed or carries a signature that verifies under the address's
/// key. A key alone, in a witness of any transaction, is no proof: a server
/// that has the account's extended public key can invent an unconfirmed
/// transaction with every key in it, and can put them in the witness of a
/// confirmed one too, since neither the txid nor the inclusion proof covers a
/// witness. Such keys count only while the server shows them
/// ([`address_exposures`], [`addresses_to_avoid`]).
pub fn keys_to_record(snapshot: &Snapshot) -> Vec<Bytes> {
    let mut left: BTreeSet<&[u8]> = snapshot
        .used
        .iter()
        .map(|u| u.script.as_slice())
        .filter(|s| script_kind(s) == ScriptKind::P2wpkh)
        .collect();
    let mut coins: BTreeMap<OutPoint, &TxOut> = BTreeMap::new();
    for wtx in &snapshot.txs {
        for (vout, out) in (0u32..).zip(&wtx.tx.outputs) {
            if left.contains(out.script.as_slice()) {
                let txid = wtx.txid;
                coins.insert(OutPoint { txid, vout }, out);
            }
        }
    }
    let mut public: BTreeSet<&[u8]> = BTreeSet::new();
    let mut checks = MAX_SIGNATURE_CHECKS;
    // The confirmed ones first, which need no signature check.
    let (confirmed, pending): (Vec<_>, Vec<_>) =
        snapshot.txs.iter().partition(|t| t.height.is_some());
    for wtx in confirmed.into_iter().chain(pending) {
        for (n, inp) in wtx.tx.inputs.iter().enumerate() {
            let Some(coin) = coins.get(&inp.prevout) else {
                continue;
            };
            if public.contains(coin.script.as_slice()) {
                continue;
            }
            if wtx.height.is_none() {
                if checks == 0 {
                    continue;
                }
                checks -= 1;
                if !signed_p2wpkh_spend(&wtx.tx, n, coin) {
                    continue;
                }
            }
            public.insert(coin.script.as_slice());
        }
    }
    left.retain(|s| public.contains(s));
    snapshot
        .used
        .iter()
        .filter(|u| left.remove(u.script.as_slice()))
        .map(|u| u.script.clone())
        .collect()
}

/// Whether a witness of `tx` holds the key of an address in `scripts` without
/// spending a known coin on that address. `coins` maps known outpoints to their
/// scripts. Nothing vouches for such a key (see [`keys_to_record`]), so a sync
/// must not keep a stored witness with one: it asks its server again.
pub(crate) fn unproven_key(
    tx: &Tx,
    scripts: &BTreeSet<&[u8]>,
    coins: &BTreeMap<OutPoint, &[u8]>,
) -> bool {
    tx.inputs.iter().any(|i| {
        let mut claimed = BTreeSet::new();
        mark_witness_keys(&i.witness, scripts, &mut claimed);
        let spent = coins.get(&i.prevout);
        claimed.iter().any(|s| Some(s) != spent)
    })
}

/// Every address no new coin should go to, as far as the chain tells: those a
/// known transaction pays, those in `recorded` (see [`keys_to_record`]), and
/// those whose key is in an input of a known transaction, which can be missing
/// from both when the server left the payment to them out. That last part is
/// for P2WPKH only: a Taproot key-path input carries a signature and no key
/// (BIP 341), and a Taproot address shows its key anyway. Change, a move and
/// the Receive screen all use this list, so they cannot disagree. It may hold
/// addresses of other people, and some twice.
pub fn addresses_to_avoid(snapshot: &Snapshot, recorded: &[Bytes]) -> Vec<Bytes> {
    let inputs = snapshot.txs.iter().flat_map(|t| &t.tx.inputs);
    let seen = inputs
        .flat_map(|i| &i.witness)
        .filter_map(|w| w.as_slice().try_into().ok())
        .map(p2wpkh_script);
    let used = snapshot.used.iter().map(|u| u.script.clone());
    used.chain(recorded.iter().cloned()).chain(seen).collect()
}

/// Account-wide coin totals over `snapshot` for an enrolled account of script
/// type `kind`. `recorded` is as for [`address_exposures`].
///
/// Returns `None` if `kind` is neither [`ScriptKind::P2wpkh`] nor
/// [`ScriptKind::P2tr`]. Only entries in `snapshot.used` whose script matches
/// `kind` are counted, and each distinct script is counted at most once.
pub fn account_exposure(
    snapshot: &Snapshot,
    kind: ScriptKind,
    recorded: &[Bytes],
) -> Option<AccountExposure> {
    if !matches!(kind, ScriptKind::P2wpkh | ScriptKind::P2tr) {
        return None;
    }
    let addrs = address_exposures(snapshot, recorded);
    let mut seen: BTreeSet<&[u8]> = BTreeSet::new();
    match kind {
        ScriptKind::P2wpkh => {
            let mut exposed = CoinAmounts::default();
            let mut unexposed = CoinAmounts::default();
            for a in &addrs {
                if script_kind(&a.script) != ScriptKind::P2wpkh {
                    continue;
                }
                if !seen.insert(a.script.as_slice()) {
                    continue;
                }
                if a.key_is_public {
                    exposed.add_assign(a.amounts);
                } else {
                    unexposed.add_assign(a.amounts);
                }
            }
            Some(AccountExposure::P2wpkh { exposed, unexposed })
        }
        ScriptKind::P2tr => {
            let mut total = CoinAmounts::default();
            for a in &addrs {
                if script_kind(&a.script) != ScriptKind::P2tr {
                    continue;
                }
                if !seen.insert(a.script.as_slice()) {
                    continue;
                }
                total.add_assign(a.amounts);
            }
            Some(AccountExposure::P2tr(total))
        }
        _ => None,
    }
}

/// Amount of known unspent coins (confirmed or unconfirmed) left behind on
/// each address that `planned_inputs` spends from.
///
/// Each element of `planned_inputs` is `(outpoint, funding_script)`. Every
/// output in `snapshot.txs` paying one of those funding scripts that is not in
/// `planned_inputs` and is not already gone is summed into that address's
/// leftover total. A coin is gone when a confirmed transaction spends it, or an
/// unconfirmed one that conflicts with no other known transaction. The planned
/// payment counts as known, so a fee bump that drops an input still reports the
/// coin the replaced transaction spent. Outputs of an unconfirmed transaction
/// that conflicts with the planned payment are not counted, since they vanish
/// with it. Only direct conflicts are followed, not payments that spend a
/// replaced transaction's outputs.
///
/// Addresses remain in the first-seen order of `planned_inputs`, and any
/// address with zero satoshis left behind is omitted.
pub fn coins_left_behind<'a, I>(snapshot: &Snapshot, planned_inputs: I) -> Vec<LeftBehind>
where
    I: IntoIterator<Item = (OutPoint, &'a [u8])>,
{
    let mut planned_outpoints: BTreeSet<OutPoint> = BTreeSet::new();
    let mut script_order: Vec<Bytes> = Vec::new();
    let mut remaining_by_script: BTreeMap<Bytes, Amount> = BTreeMap::new();

    for (op, script) in planned_inputs {
        planned_outpoints.insert(op);
        if !remaining_by_script.contains_key(script) {
            let owned = script.to_vec();
            script_order.push(owned.clone());
            remaining_by_script.insert(owned, 0);
        }
    }

    if remaining_by_script.is_empty() {
        return Vec::new();
    }

    for (_, out) in coins_remaining(snapshot, &planned_outpoints) {
        if let Some(sum) = remaining_by_script.get_mut(out.script.as_slice()) {
            *sum = sum.saturating_add(out.value as Amount);
        }
    }

    let mut out = Vec::new();
    for script in script_order {
        if let Some(&amount) = remaining_by_script.get(&script) {
            if amount > 0 {
                out.push(LeftBehind { script, amount });
            }
        }
    }
    out
}

/// Every known coin, the owner's or not, that a payment spending `planned`
/// would leave unspent, by the rules of [`coins_left_behind`]. Coin selection
/// ranks addresses by the same list, so the two cannot disagree about a kind
/// of coin.
pub(crate) fn coins_remaining<'a>(
    snapshot: &'a Snapshot,
    planned: &BTreeSet<OutPoint>,
) -> Vec<(OutPoint, &'a TxOut)> {
    // How many known transactions spend each outpoint, the planned one included.
    let mut spenders: BTreeMap<OutPoint, usize> = planned.iter().map(|op| (*op, 1)).collect();
    for inp in snapshot.txs.iter().flat_map(|t| &t.tx.inputs) {
        *spenders.entry(inp.prevout).or_insert(0) += 1;
    }

    let mut gone: BTreeSet<OutPoint> = BTreeSet::new();
    for wtx in &snapshot.txs {
        let conflicts = || {
            let mut inputs = wtx.tx.inputs.iter();
            inputs.any(|i| spenders.get(&i.prevout).is_some_and(|n| *n > 1))
        };
        if wtx.height.is_some() || !conflicts() {
            gone.extend(wtx.tx.inputs.iter().map(|i| i.prevout));
        }
    }

    let mut remaining = Vec::new();
    for wtx in &snapshot.txs {
        let replaced =
            wtx.height.is_none() && (wtx.tx.inputs.iter()).any(|i| planned.contains(&i.prevout));
        if replaced {
            continue;
        }
        for (vout, out) in (0u32..).zip(&wtx.tx.outputs) {
            let op = OutPoint {
                txid: wtx.txid,
                vout,
            };
            if !planned.contains(&op) && !gone.contains(&op) {
                remaining.push((op, out));
            }
        }
    }
    remaining
}
