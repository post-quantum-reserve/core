//! Mode R · Relay (§3.1): the canonical PSBT version 0 the phone shows the
//! signer after a MATCH and the owner's Confirm.
//!
//! The phone never forwards the wallet's PSBT. It writes a fresh one from
//!
//! * the unsigned transaction the checker matched, byte for byte;
//! * the funding evidence the checker established: each SegWit v0 input carries
//!   its hash-checked previous transaction as `NON_WITNESS_UTXO` in
//!   witness-stripped form (same txid), and every input carries `WITNESS_UTXO`;
//! * the phone's own derivation data: `BIP32_DERIVATION` for P2WPKH, or
//!   `TAP_BIP32_DERIVATION` with no leaf hashes and `TAP_INTERNAL_KEY` for P2TR,
//!   on every input and on change and self outputs only.
//!
//! Nothing else is copied: no `SIGHASH_TYPE` (absent means `SIGHASH_ALL` or
//! `SIGHASH_DEFAULT`), no `GLOBAL_XPUB`, no proprietary or unknown keys, no
//! signatures. Every map is written with its keys in ascending byte order, so
//! the same approved transaction always gives the same bytes.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::psbt::{decode, non_witness_utxos, DecodeResult};
use crate::rules::{
    check, input_funding, output_roles, owner_keys, Context, Decision, DerivedKey, OutPoint,
    OutputRole, Psbt, ScriptKind, TxOut, Txid,
};
use crate::tx::{sha256d, write_compact, write_txout, write_var_bytes, Tx, TxIn};

/// One key-value pair: the whole key (type byte and key data) and the value.
pub type Field = (Vec<u8>, Vec<u8>);

/// Why the phone will not show a Relay PSBT. Every case means no QR (HOLD).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RebuildError {
    /// The checker's decision is not MATCH.
    NotMatched(Decision),
    /// The wallet's bytes do not decode.
    Undecodable,
    /// The account type has no Relay profile yet.
    UnsupportedAccount,
    /// A SegWit v0 input whose previous transaction the phone does not hold.
    MissingPrevTx(OutPoint),
    /// Funding the checker established is missing, or disagrees with the
    /// previous transaction offered. Reachable after MATCH when the funding
    /// came from the chain source alone and a transaction that hashes to the
    /// previous txid carries a different output: the two copies disagree, so
    /// no QR.
    FundingUnavailable(OutPoint),
    /// An input or owner output the phone cannot derive (cannot happen after MATCH).
    NotDerived,
    /// The rebuilt PSBT did not decode back to a MATCH of the same transaction.
    SelfCheck,
}

/// Write a PSBT version 0 (BIP 174): the unsigned transaction, then each input
/// and output map with its fields sorted by key. No global version field is
/// written, since version 0 is the default.
pub fn write_psbt_v0(unsigned: &Tx, inputs: &[Vec<Field>], outputs: &[Vec<Field>]) -> Vec<u8> {
    let mut out = b"psbt\xff".to_vec();
    let mut tx = Vec::new();
    write_var_bytes(&mut tx, &unsigned.serialize_no_witness());
    out.extend_from_slice(&[0x01, 0x00]);
    out.extend_from_slice(&tx);
    out.push(0x00);
    for map in inputs.iter().chain(outputs) {
        let mut m: Vec<&Field> = map.iter().collect();
        m.sort_by(|a, b| a.0.cmp(&b.0));
        for (k, v) in m {
            write_var_bytes(&mut out, k);
            write_var_bytes(&mut out, v);
        }
        out.push(0x00);
    }
    out
}

/// The unsigned transaction the checker matched, rebuilt from the decoded
/// fields with empty scriptSigs. Its txid must equal `p.txid`.
pub fn unsigned_tx(p: &Psbt) -> Tx {
    Tx {
        version: p.tx_version,
        inputs: p
            .inputs
            .iter()
            .map(|i| TxIn {
                prevout: i.prevout,
                script_sig: Vec::new(),
                sequence: i.sequence,
                witness: Vec::new(),
            })
            .collect(),
        outputs: p.outputs.iter().map(|o| o.txout.clone()).collect(),
        locktime: p.locktime,
    }
}

fn key(t: u8, data: &[u8]) -> Vec<u8> {
    let mut k = alloc::vec![t];
    k.extend_from_slice(data);
    k
}

fn origin_value(k: &DerivedKey) -> Vec<u8> {
    let mut v = k.origin.fingerprint.to_vec();
    for step in &k.origin.path {
        v.extend_from_slice(&step.to_le_bytes());
    }
    v
}

/// Derivation fields for an owner script: `(bip32, tap_bip32, tap_internal)` key types.
fn derivation_fields(kind: ScriptKind, k: &DerivedKey, types: (u8, u8, u8)) -> Vec<Field> {
    if kind == ScriptKind::P2tr {
        let mut v = Vec::new();
        write_compact(&mut v, 0); // no leaf hashes: key path only
        v.extend(origin_value(k));
        alloc::vec![
            (key(types.1, &k.origin.key), v),
            (key(types.2, &[]), k.origin.key.clone()),
        ]
    } else {
        alloc::vec![(key(types.0, &k.origin.key), origin_value(k))]
    }
}

/// Build the Relay PSBT for a decoded PSBT the checker matches under `ctx`.
/// `prev_txs` are full previous transactions the phone holds (from the
/// wallet's `NON_WITNESS_UTXO` fields or its own chain source). Each is used
/// only if it hashes to the input's previous txid and its output equals the
/// funding the checker established. The caller shows the result only after
/// the owner's Confirm and the durable reservation (§5.2).
pub fn rebuild(ctx: &Context, p: &Psbt, prev_txs: &[Tx]) -> Result<Vec<u8>, RebuildError> {
    // Checked first: the checker HOLDs such an account, which would hide
    // this more specific reason.
    let kind = ctx.account.kind;
    if kind != ScriptKind::P2wpkh && kind != ScriptKind::P2tr {
        return Err(RebuildError::UnsupportedAccount);
    }
    let d = check(ctx, p);
    if d != Decision::Matched {
        return Err(RebuildError::NotMatched(d));
    }
    let funding = input_funding(ctx, p);
    // Owner keys by script, built once (not a table scan per input).
    let owned = owner_keys(&ctx.account);
    // Each offered transaction is serialized and hashed once, so the work is
    // linear in the PSBT, however many inputs share or list transactions.
    // The first transaction with a given txid wins.
    let mut by_txid: BTreeMap<Txid, (&Tx, Vec<u8>)> = BTreeMap::new();
    if kind == ScriptKind::P2wpkh {
        for t in prev_txs {
            let stripped = t.serialize_no_witness();
            by_txid.entry(sha256d(&stripped)).or_insert((t, stripped));
        }
    }
    let mut inputs = Vec::with_capacity(p.inputs.len());
    for (i, f) in p.inputs.iter().zip(&funding) {
        let f: &TxOut = f
            .as_ref()
            .map(|f| &f.txout)
            .ok_or(RebuildError::FundingUnavailable(i.prevout))?;
        let mut fields = Vec::new();
        if kind == ScriptKind::P2wpkh {
            let (prev, stripped) = by_txid
                .get(&i.prevout.txid)
                .ok_or(RebuildError::MissingPrevTx(i.prevout))?;
            if prev.outputs.get(i.prevout.vout as usize) != Some(f) {
                return Err(RebuildError::FundingUnavailable(i.prevout));
            }
            fields.push((key(0x00, &[]), stripped.clone()));
        }
        let mut wu = Vec::new();
        write_txout(&mut wu, f);
        fields.push((key(0x01, &[]), wu));
        let k = *owned
            .get(f.script.as_slice())
            .ok_or(RebuildError::NotDerived)?;
        fields.extend(derivation_fields(kind, k, (0x06, 0x16, 0x17)));
        inputs.push(fields);
    }
    let mut outputs = Vec::with_capacity(p.outputs.len());
    for role in output_roles(ctx, p) {
        outputs.push(match role {
            OutputRole::Change(k) | OutputRole::SelfOut(k) => {
                derivation_fields(kind, &k, (0x02, 0x07, 0x05))
            }
            OutputRole::Payee(_) => Vec::new(),
            OutputRole::Unknown => return Err(RebuildError::NotDerived),
        });
    }
    let unsigned = unsigned_tx(p);
    let bytes = write_psbt_v0(&unsigned, &inputs, &outputs);
    match decode(&bytes) {
        DecodeResult::Ok(q)
            if q.txid == p.txid
                && unsigned.txid() == p.txid
                && check(ctx, &q) == Decision::Matched =>
        {
            Ok(bytes)
        }
        _ => Err(RebuildError::SelfCheck),
    }
}

/// [`rebuild`] from the wallet's PSBT bytes, offering its own
/// `NON_WITNESS_UTXO` transactions and `chain_txs` from the phone's chain source.
pub fn rebuild_bytes(
    ctx: &Context,
    bytes: &[u8],
    chain_txs: &[Tx],
) -> Result<Vec<u8>, RebuildError> {
    let p = match decode(bytes) {
        DecodeResult::Ok(p) => p,
        _ => return Err(RebuildError::Undecodable),
    };
    let mut pool: Vec<Tx> = non_witness_utxos(bytes)
        .ok_or(RebuildError::Undecodable)?
        .into_iter()
        .flatten()
        .collect();
    pool.extend_from_slice(chain_txs);
    rebuild(ctx, &p, &pool)
}
