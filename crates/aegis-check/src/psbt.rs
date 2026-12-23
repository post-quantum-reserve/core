//! Byte-level PSBT reader: version 0 (BIP 174) and version 2 (BIP 370), with the
//! Taproot fields of BIP 371.
//!
//! The reader owns what `RulesSpec.lean` leaves to "the decoder": byte parsing
//! (§5.1#1) and the txids. It returns [`DecodeResult::Malformed`] for any
//! structural defect (truncation, trailing data, a non-minimal CompactSize,
//! duplicate keys, a known key with the wrong key data or value length, an
//! unsigned transaction with scriptSigs or witnesses, map counts that do not
//! match the transaction, missing required v2 fields) and
//! [`DecodeResult::Unsupported`] for a PSBT version other than 0 or 2.
//! The checker maps them to REJECT and HOLD (`checkDecoded`).
//!
//! It does not judge which keys are acceptable: every key type it finds is
//! listed in `keys`, and the rules' allowlist decides. So a v0 PSBT carrying a
//! v2-only field (which BIP 370 calls invalid) decodes, and the allowlist turns
//! it into HOLD, as `r_v0_unsigned_and_v2_key` in the Lean vectors requires.
//! Public keys are checked for length only, never for being on the curve: the
//! rules compare them byte for byte with the phone's own derivation, so a key
//! that is not a point can never match an owner key.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use crate::rules::{
    self, Context, Decision, Derivation, Finding, GlobalKey, Input, InputKey, KeyOrigin, OutPoint,
    Output, OutputKey, PrevTx, Psbt, TxOut,
};
use crate::tx::{self, ParseError, Reader, Tx};

/// Why the bytes are not a PSBT this reader accepts as well formed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Malformed {
    BadMagic,
    Parse(ParseError),
    DuplicateKey,
    /// A known key type whose key data or value has the wrong shape.
    BadField(Map, u64),
    MissingUnsignedTx,
    /// The unsigned transaction has a scriptSig or a witness.
    UnsignedTxNotEmpty,
    MissingV2Field(Map, u64),
    /// No locktime type is supported by every input that requires one (BIP 370).
    LocktimeConflict,
}

/// Which map a field sits in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Map {
    Global,
    Input,
    Output,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeResult {
    Ok(Psbt),
    Malformed(Malformed),
    /// A PSBT version this reader cannot read.
    Unsupported(u32),
}

impl From<ParseError> for Malformed {
    fn from(e: ParseError) -> Self {
        Malformed::Parse(e)
    }
}

/// `checkDecoded`: run the rules on a decoded PSBT, REJECT a malformed one and
/// HOLD one this reader cannot read.
pub fn check_decoded(ctx: &Context, d: &DecodeResult) -> Decision {
    match d {
        DecodeResult::Ok(p) => rules::check(ctx, p),
        DecodeResult::Malformed(_) => Decision::Reject,
        DecodeResult::Unsupported(_) => Decision::Hold,
    }
}

/// Decode PSBT bytes and run the rules, returning the decision and, for a
/// decoded PSBT, every finding.
pub fn check_bytes(ctx: &Context, bytes: &[u8]) -> (Decision, Vec<Finding>) {
    let d = decode(bytes);
    let fs = match &d {
        DecodeResult::Ok(p) => rules::findings(ctx, p),
        _ => Vec::new(),
    };
    (check_decoded(ctx, &d), fs)
}

pub(crate) struct Record<'a> {
    pub(crate) key_type: u64,
    pub(crate) key_data: &'a [u8],
    pub(crate) value: &'a [u8],
}

/// One key-value map, up to and including its 0x00 separator.
pub(crate) fn read_map<'a>(r: &mut Reader<'a>) -> Result<Vec<Record<'a>>, Malformed> {
    let mut out: Vec<Record<'a>> = Vec::new();
    // A set, not a list: a map of k distinct keys must not cost k² comparisons.
    let mut seen: BTreeSet<&'a [u8]> = BTreeSet::new();
    loop {
        let key = r.var_bytes()?;
        if key.is_empty() {
            return Ok(out);
        }
        if !seen.insert(key) {
            return Err(Malformed::DuplicateKey);
        }
        let mut kr = Reader::new(key);
        let key_type = kr.compact()?;
        let key_data = kr.take(kr.remaining())?;
        let value = r.var_bytes()?;
        out.push(Record {
            key_type,
            key_data,
            value,
        });
    }
}

fn exact<const N: usize>(b: &[u8], m: Map, t: u64) -> Result<[u8; N], Malformed> {
    b.try_into().map_err(|_| Malformed::BadField(m, t))
}

fn le32(b: &[u8], m: Map, t: u64) -> Result<u32, Malformed> {
    Ok(u32::from_le_bytes(exact::<4>(b, m, t)?))
}

fn no_key_data(rec: &Record, m: Map) -> Result<(), Malformed> {
    if rec.key_data.is_empty() {
        Ok(())
    } else {
        Err(Malformed::BadField(m, rec.key_type))
    }
}

/// `<fingerprint> <path element>*`, as in `BIP32_DERIVATION` and after the leaf
/// hashes of `TAP_BIP32_DERIVATION`.
fn key_origin(key: &[u8], v: &[u8], m: Map, t: u64) -> Result<KeyOrigin, Malformed> {
    let bad = Malformed::BadField(m, t);
    let Some((fingerprint, path)) = v.split_first_chunk::<4>() else {
        return Err(bad);
    };
    let (path, []) = path.as_chunks::<4>() else {
        return Err(bad);
    };
    Ok(KeyOrigin {
        key: key.to_vec(),
        fingerprint: *fingerprint,
        path: path.iter().map(|c| u32::from_le_bytes(*c)).collect(),
    })
}

fn bip32_derivation(rec: &Record, m: Map) -> Result<Derivation, Malformed> {
    if rec.key_data.len() != 33 && rec.key_data.len() != 65 {
        return Err(Malformed::BadField(m, rec.key_type));
    }
    Ok(Derivation {
        origin: key_origin(rec.key_data, rec.value, m, rec.key_type)?,
        tap: false,
        leaf_hashes: Vec::new(),
    })
}

fn tap_bip32_derivation(rec: &Record, m: Map) -> Result<Derivation, Malformed> {
    let bad = Malformed::BadField(m, rec.key_type);
    if rec.key_data.len() != 32 {
        return Err(bad);
    }
    let mut r = Reader::new(rec.value);
    let n = r.count(32).map_err(|_| bad)?;
    let mut leaf_hashes = Vec::with_capacity(n);
    for _ in 0..n {
        leaf_hashes.push(r.array32().map_err(|_| bad)?);
    }
    let rest = r.take(r.remaining()).map_err(|_| bad)?;
    Ok(Derivation {
        origin: key_origin(rec.key_data, rest, m, rec.key_type)?,
        tap: true,
        leaf_hashes,
    })
}

fn x_only(rec: &Record, m: Map) -> Result<Vec<u8>, Malformed> {
    no_key_data(rec, m)?;
    Ok(exact::<32>(rec.value, m, rec.key_type)?.to_vec())
}

fn compact_value(rec: &Record, m: Map) -> Result<u64, Malformed> {
    let mut r = Reader::new(rec.value);
    let n = r.compact()?;
    if !r.is_empty() {
        return Err(Malformed::BadField(m, rec.key_type));
    }
    Ok(n)
}

fn single_txout(v: &[u8], m: Map, t: u64) -> Result<TxOut, Malformed> {
    let mut r = Reader::new(v);
    let o = tx::read_txout(&mut r).map_err(|_| Malformed::BadField(m, t))?;
    // The amount is an int64, as for PSBT_OUT_AMOUNT: negative is malformed.
    if !r.is_empty() || (o.value as i64) < 0 {
        return Err(Malformed::BadField(m, t));
    }
    Ok(o)
}

struct Globals {
    keys: Vec<GlobalKey>,
    version: u32,
    unsigned: Option<Tx>,
    tx_version: Option<u32>,
    fallback_locktime: Option<u32>,
    input_count: Option<u64>,
    output_count: Option<u64>,
}

fn globals(map: &[Record]) -> Result<Globals, Malformed> {
    let g = Map::Global;
    let mut seen = BTreeSet::new();
    let mut out = Globals {
        keys: Vec::new(),
        version: 0,
        unsigned: None,
        tx_version: None,
        fallback_locktime: None,
        input_count: None,
        output_count: None,
    };
    for rec in map {
        let t = rec.key_type;
        let key = match t {
            0x00 => {
                no_key_data(rec, g)?;
                let utx = tx::parse_tx(rec.value, false)?;
                if utx.inputs.iter().any(|i| !i.script_sig.is_empty()) {
                    return Err(Malformed::UnsignedTxNotEmpty);
                }
                out.unsigned = Some(utx);
                GlobalKey::UnsignedTx
            }
            0x01 => {
                if rec.key_data.len() != 78 {
                    return Err(Malformed::BadField(g, t));
                }
                key_origin(&[], rec.value, g, t)?;
                GlobalKey::Xpub
            }
            0x02 => {
                no_key_data(rec, g)?;
                out.tx_version = Some(le32(rec.value, g, t)?);
                GlobalKey::TxVersion
            }
            0x03 => {
                no_key_data(rec, g)?;
                out.fallback_locktime = Some(le32(rec.value, g, t)?);
                GlobalKey::FallbackLocktime
            }
            0x04 => {
                no_key_data(rec, g)?;
                out.input_count = Some(compact_value(rec, g)?);
                GlobalKey::InputCount
            }
            0x05 => {
                no_key_data(rec, g)?;
                out.output_count = Some(compact_value(rec, g)?);
                GlobalKey::OutputCount
            }
            0x06 => {
                no_key_data(rec, g)?;
                GlobalKey::TxModifiable(exact::<1>(rec.value, g, t)?[0])
            }
            0xfb => {
                no_key_data(rec, g)?;
                out.version = le32(rec.value, g, t)?;
                GlobalKey::Version
            }
            0xfc => GlobalKey::Proprietary,
            other => GlobalKey::Other(other),
        };
        note(&mut out.keys, &mut seen, key);
    }
    Ok(out)
}

/// Push `k` unless it is already listed: `keys` lists the key types found.
/// Record `k` once, in first-occurrence order. The set keeps this O(log n)
/// per key: a map of n distinct unknown key types must not cost n² compares.
fn note<K: Ord + Copy>(keys: &mut Vec<K>, seen: &mut BTreeSet<K>, k: K) {
    if seen.insert(k) {
        keys.push(k);
    }
}

#[derive(Default)]
struct InputV2 {
    previous_txid: Option<[u8; 32]>,
    output_index: Option<u32>,
    sequence: Option<u32>,
    required_time: Option<u32>,
    required_height: Option<u32>,
}

fn input_map(map: &[Record]) -> Result<(Input, InputV2), Malformed> {
    let m = Map::Input;
    let mut seen = BTreeSet::new();
    let mut i = Input {
        prevout: OutPoint {
            txid: [0; 32],
            vout: 0,
        },
        sequence: 0xffff_ffff,
        keys: Vec::new(),
        non_witness_utxo: None,
        witness_utxo: None,
        sighash: None,
        derivations: Vec::new(),
        tap_internal_key: None,
    };
    let mut v2 = InputV2::default();
    for rec in map {
        let t = rec.key_type;
        let bad = Malformed::BadField(m, t);
        let key = match t {
            0x00 => {
                no_key_data(rec, m)?;
                let prev = tx::parse_tx(rec.value, true).map_err(|_| bad)?;
                i.non_witness_utxo = Some(PrevTx {
                    txid: prev.txid(),
                    outputs: prev.outputs,
                });
                InputKey::NonWitnessUtxo
            }
            0x01 => {
                no_key_data(rec, m)?;
                i.witness_utxo = Some(single_txout(rec.value, m, t)?);
                InputKey::WitnessUtxo
            }
            0x02 => {
                if rec.key_data.len() != 33 && rec.key_data.len() != 65 {
                    return Err(bad);
                }
                InputKey::PartialSig
            }
            0x03 => {
                no_key_data(rec, m)?;
                i.sighash = Some(le32(rec.value, m, t)?);
                InputKey::SighashType
            }
            0x04 | 0x05 | 0x07 | 0x08 => {
                no_key_data(rec, m)?;
                match t {
                    0x04 => InputKey::RedeemScript,
                    0x05 => InputKey::WitnessScript,
                    0x07 => InputKey::FinalScriptSig,
                    _ => InputKey::FinalScriptWitness,
                }
            }
            0x06 => {
                i.derivations.push(bip32_derivation(rec, m)?);
                InputKey::Bip32Derivation
            }
            0x0e => {
                no_key_data(rec, m)?;
                v2.previous_txid = Some(exact::<32>(rec.value, m, t)?);
                InputKey::PreviousTxid
            }
            0x0f => {
                no_key_data(rec, m)?;
                v2.output_index = Some(le32(rec.value, m, t)?);
                InputKey::OutputIndex
            }
            0x10 => {
                no_key_data(rec, m)?;
                v2.sequence = Some(le32(rec.value, m, t)?);
                InputKey::Sequence
            }
            0x11 => {
                no_key_data(rec, m)?;
                let lt = le32(rec.value, m, t)?;
                if lt < 500_000_000 {
                    return Err(bad);
                }
                v2.required_time = Some(lt);
                InputKey::RequiredTimeLocktime
            }
            0x12 => {
                no_key_data(rec, m)?;
                let lt = le32(rec.value, m, t)?;
                if lt == 0 || lt >= 500_000_000 {
                    return Err(bad);
                }
                v2.required_height = Some(lt);
                InputKey::RequiredHeightLocktime
            }
            0x13 => {
                no_key_data(rec, m)?;
                if rec.value.len() != 64 && rec.value.len() != 65 {
                    return Err(bad);
                }
                InputKey::TapKeySig
            }
            0x14 => {
                if rec.key_data.len() != 64 || (rec.value.len() != 64 && rec.value.len() != 65) {
                    return Err(bad);
                }
                InputKey::TapScriptSig
            }
            0x15 => {
                let n = rec.key_data.len();
                // BIP 371: the value is `<script> <leaf version>`, so it
                // holds at least the leaf-version byte.
                if n < 33 || (n - 33) % 32 != 0 || (n - 33) / 32 > 128 || rec.value.is_empty() {
                    return Err(bad);
                }
                InputKey::TapLeafScript
            }
            0x16 => {
                i.derivations.push(tap_bip32_derivation(rec, m)?);
                InputKey::TapBip32Derivation
            }
            0x17 => {
                i.tap_internal_key = Some(x_only(rec, m)?);
                InputKey::TapInternalKey
            }
            0x18 => {
                x_only(rec, m)?;
                InputKey::TapMerkleRoot
            }
            0xfc => InputKey::Proprietary,
            other => InputKey::Other(other),
        };
        note(&mut i.keys, &mut seen, key);
    }
    Ok((i, v2))
}

#[derive(Default)]
struct OutputV2 {
    amount: Option<u64>,
    script: Option<Vec<u8>>,
}

fn output_map(map: &[Record]) -> Result<(Output, OutputV2), Malformed> {
    let m = Map::Output;
    let mut seen = BTreeSet::new();
    let mut o = Output {
        txout: TxOut {
            value: 0,
            script: Vec::new(),
        },
        keys: Vec::new(),
        derivations: Vec::new(),
        tap_internal_key: None,
    };
    let mut v2 = OutputV2::default();
    for rec in map {
        let t = rec.key_type;
        let key = match t {
            0x00 | 0x01 | 0x06 => {
                no_key_data(rec, m)?;
                match t {
                    0x00 => OutputKey::RedeemScript,
                    0x01 => OutputKey::WitnessScript,
                    _ => OutputKey::TapTree,
                }
            }
            0x02 => {
                o.derivations.push(bip32_derivation(rec, m)?);
                OutputKey::Bip32Derivation
            }
            0x03 => {
                no_key_data(rec, m)?;
                // BIP 370: a 64-bit signed integer; a negative amount is malformed.
                let a = i64::from_le_bytes(exact::<8>(rec.value, m, t)?);
                if a < 0 {
                    return Err(Malformed::BadField(m, t));
                }
                v2.amount = Some(a as u64);
                OutputKey::Amount
            }
            0x04 => {
                no_key_data(rec, m)?;
                v2.script = Some(rec.value.to_vec());
                OutputKey::Script
            }
            0x05 => {
                o.tap_internal_key = Some(x_only(rec, m)?);
                OutputKey::TapInternalKey
            }
            0x07 => {
                o.derivations.push(tap_bip32_derivation(rec, m)?);
                OutputKey::TapBip32Derivation
            }
            0xfc => OutputKey::Proprietary,
            other => OutputKey::Other(other),
        };
        note(&mut o.keys, &mut seen, key);
    }
    Ok((o, v2))
}

/// BIP 370 locktime determination. An input with neither required field
/// supports both types; a type is usable only if every input supports it;
/// height wins when both are usable; the locktime is the largest required value
/// of the chosen type.
fn v2_locktime(fallback: Option<u32>, ins: &[InputV2]) -> Result<u32, Malformed> {
    let free = |i: &InputV2| i.required_time.is_none() && i.required_height.is_none();
    if ins.iter().all(free) {
        return Ok(fallback.unwrap_or(0));
    }
    let height_ok = ins.iter().all(|i| free(i) || i.required_height.is_some());
    let time_ok = ins.iter().all(|i| free(i) || i.required_time.is_some());
    if height_ok {
        Ok(ins
            .iter()
            .filter_map(|i| i.required_height)
            .max()
            .unwrap_or(0))
    } else if time_ok {
        Ok(ins
            .iter()
            .filter_map(|i| i.required_time)
            .max()
            .unwrap_or(0))
    } else {
        Err(Malformed::LocktimeConflict)
    }
}

/// `PSBT_GLOBAL_VERSION` when its record is well formed.
fn declared_version(map: &[Record]) -> Option<u32> {
    map.iter()
        .find(|rec| rec.key_type == 0xfb && rec.key_data.is_empty())
        .and_then(|rec| <[u8; 4]>::try_from(rec.value).ok())
        .map(u32::from_le_bytes)
}

fn decode_inner(bytes: &[u8]) -> Result<Result<Psbt, u32>, Malformed> {
    let mut r = Reader::new(bytes);
    if r.take(5).map_err(|_| Malformed::BadMagic)? != b"psbt\xff" {
        return Err(Malformed::BadMagic);
    }
    let map = read_map(&mut r)?;
    // The version decides how every other field is read, so an unknown one is
    // Unsupported before any v0 or v2 field shape is checked. A malformed
    // version record is left to `globals`.
    if let Some(v) = declared_version(&map) {
        if v != 0 && v != 2 {
            return Ok(Err(v));
        }
    }
    let g = globals(&map)?;
    if g.version != 0 && g.version != 2 {
        return Ok(Err(g.version));
    }
    let (n_in, n_out) = if g.version == 0 {
        let utx = g.unsigned.as_ref().ok_or(Malformed::MissingUnsignedTx)?;
        (utx.inputs.len() as u64, utx.outputs.len() as u64)
    } else {
        let gm = Map::Global;
        g.tx_version.ok_or(Malformed::MissingV2Field(gm, 0x02))?;
        (
            g.input_count.ok_or(Malformed::MissingV2Field(gm, 0x04))?,
            g.output_count.ok_or(Malformed::MissingV2Field(gm, 0x05))?,
        )
    };
    // Bound the counts by the bytes left before allocating per map. A v0 map
    // holds at least its separator; a v2 input map also needs PREVIOUS_TXID and
    // OUTPUT_INDEX (35 + 7 + 1 bytes) and a v2 output map AMOUNT and SCRIPT
    // (11 + 3 + 1 bytes), so v2 counts cannot outrun the input 1:1.
    let (min_in, min_out) = if g.version == 0 { (1, 1) } else { (43, 15) };
    if n_in
        .saturating_mul(min_in)
        .saturating_add(n_out.saturating_mul(min_out))
        > r.remaining() as u64
    {
        return Err(Malformed::Parse(ParseError::Truncated));
    }
    let mut inputs = Vec::with_capacity(n_in as usize);
    let mut ins_v2 = Vec::with_capacity(n_in as usize);
    for _ in 0..n_in {
        let (i, v2) = input_map(&read_map(&mut r)?)?;
        inputs.push(i);
        ins_v2.push(v2);
    }
    let mut outputs = Vec::with_capacity(n_out as usize);
    let mut outs_v2 = Vec::with_capacity(n_out as usize);
    for _ in 0..n_out {
        let (o, v2) = output_map(&read_map(&mut r)?)?;
        outputs.push(o);
        outs_v2.push(v2);
    }
    if !r.is_empty() {
        return Err(Malformed::Parse(ParseError::TrailingBytes));
    }

    let unsigned = if g.version == 0 {
        let utx = g.unsigned.ok_or(Malformed::MissingUnsignedTx)?;
        if utx.has_witness() {
            return Err(Malformed::UnsignedTxNotEmpty);
        }
        utx
    } else {
        let mut tx_ins = Vec::with_capacity(inputs.len());
        for v2 in &ins_v2 {
            tx_ins.push(tx::TxIn {
                prevout: OutPoint {
                    txid: v2
                        .previous_txid
                        .ok_or(Malformed::MissingV2Field(Map::Input, 0x0e))?,
                    vout: v2
                        .output_index
                        .ok_or(Malformed::MissingV2Field(Map::Input, 0x0f))?,
                },
                script_sig: Vec::new(),
                sequence: v2.sequence.unwrap_or(0xffff_ffff),
                witness: Vec::new(),
            });
        }
        let mut tx_outs = Vec::with_capacity(outputs.len());
        for v2 in outs_v2 {
            tx_outs.push(TxOut {
                value: v2
                    .amount
                    .ok_or(Malformed::MissingV2Field(Map::Output, 0x03))?,
                script: v2
                    .script
                    .ok_or(Malformed::MissingV2Field(Map::Output, 0x04))?,
            });
        }
        Tx {
            version: g
                .tx_version
                .ok_or(Malformed::MissingV2Field(Map::Global, 0x02))?,
            inputs: tx_ins,
            outputs: tx_outs,
            locktime: v2_locktime(g.fallback_locktime, &ins_v2)?,
        }
    };

    for (i, ti) in inputs.iter_mut().zip(&unsigned.inputs) {
        i.prevout = ti.prevout;
        i.sequence = ti.sequence;
    }
    for (o, to) in outputs.iter_mut().zip(&unsigned.outputs) {
        o.txout = to.clone();
    }
    Ok(Ok(Psbt {
        psbt_version: g.version,
        global_keys: g.keys,
        txid: unsigned.txid(),
        tx_version: unsigned.version,
        locktime: unsigned.locktime,
        inputs,
        outputs,
    }))
}

/// Decode PSBT bytes (not base64).
pub fn decode(bytes: &[u8]) -> DecodeResult {
    match decode_inner(bytes) {
        Ok(Ok(p)) => DecodeResult::Ok(p),
        Ok(Err(v)) => DecodeResult::Unsupported(v),
        Err(e) => DecodeResult::Malformed(e),
    }
}

/// The full `NON_WITNESS_UTXO` transactions of a well-formed PSBT, in input
/// order, for the Relay rebuild (§3.1), which carries them forward witness-stripped.
/// `None` when the bytes do not decode.
pub fn non_witness_utxos(bytes: &[u8]) -> Option<Vec<Option<Tx>>> {
    let n_in = match decode(bytes) {
        DecodeResult::Ok(p) => p.inputs.len(),
        _ => return None,
    };
    let mut r = Reader::new(bytes);
    r.take(5).ok()?;
    read_map(&mut r).ok()?;
    let mut out = Vec::with_capacity(n_in);
    for _ in 0..n_in {
        let map = read_map(&mut r).ok()?;
        let prev = match map.iter().find(|rec| rec.key_type == 0x00) {
            Some(rec) => Some(tx::parse_tx(rec.value, true).ok()?),
            None => None,
        };
        out.push(prev);
    }
    Some(out)
}
