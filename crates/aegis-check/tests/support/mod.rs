//! Test support: reading the Lean vector export, and turning a vector's
//! decoded PSBT back into PSBT bytes.
#![allow(dead_code)]

use std::collections::HashMap;

use aegis_check::rules::*;
use aegis_check::tx::{self, Tx, TxIn};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

pub fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn repo_file(rel: &str) -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

// ------------------------------------------------------------ JSON → rule types

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}
fn u32_(v: &Value) -> u32 {
    u32::try_from(u(v)).expect("fits u32")
}
fn s(v: &Value) -> String {
    v.as_str()
        .unwrap_or_else(|| panic!("not a string: {v}"))
        .to_string()
}
fn bytes(v: &Value) -> Vec<u8> {
    hex(v.as_str().expect("hex string"))
}
fn arr32(v: &Value) -> [u8; 32] {
    bytes(v).try_into().expect("32 bytes")
}
fn arr4(v: &Value) -> [u8; 4] {
    bytes(v).try_into().expect("4 bytes")
}
fn list<T>(v: &Value, f: impl Fn(&Value) -> T) -> Vec<T> {
    v.as_array().expect("array").iter().map(f).collect()
}
fn opt<T>(v: &Value, f: impl Fn(&Value) -> T) -> Option<T> {
    if v.is_null() {
        None
    } else {
        Some(f(v))
    }
}

fn tagged_num(name: &str, prefix: &str) -> Option<u64> {
    name.strip_prefix(prefix)
        .map(|n| n.parse().expect("number"))
}

pub fn global_key(v: &Value) -> GlobalKey {
    let n = s(v);
    if let Some(f) = tagged_num(&n, "tx_modifiable:") {
        return GlobalKey::TxModifiable(u8::try_from(f).expect("flags byte"));
    }
    if let Some(t) = tagged_num(&n, "other:") {
        return GlobalKey::Other(t);
    }
    match n.as_str() {
        "unsigned_tx" => GlobalKey::UnsignedTx,
        "xpub" => GlobalKey::Xpub,
        "tx_version" => GlobalKey::TxVersion,
        "fallback_locktime" => GlobalKey::FallbackLocktime,
        "input_count" => GlobalKey::InputCount,
        "output_count" => GlobalKey::OutputCount,
        "version" => GlobalKey::Version,
        "proprietary" => GlobalKey::Proprietary,
        _ => panic!("global key {n}"),
    }
}

pub fn input_key(v: &Value) -> InputKey {
    use InputKey::*;
    let n = s(v);
    if let Some(t) = tagged_num(&n, "other:") {
        return Other(t);
    }
    match n.as_str() {
        "non_witness_utxo" => NonWitnessUtxo,
        "witness_utxo" => WitnessUtxo,
        "partial_sig" => PartialSig,
        "sighash_type" => SighashType,
        "redeem_script" => RedeemScript,
        "witness_script" => WitnessScript,
        "bip32_derivation" => Bip32Derivation,
        "final_scriptsig" => FinalScriptSig,
        "final_scriptwitness" => FinalScriptWitness,
        "previous_txid" => PreviousTxid,
        "output_index" => OutputIndex,
        "sequence" => Sequence,
        "required_time_locktime" => RequiredTimeLocktime,
        "required_height_locktime" => RequiredHeightLocktime,
        "tap_key_sig" => TapKeySig,
        "tap_script_sig" => TapScriptSig,
        "tap_leaf_script" => TapLeafScript,
        "tap_bip32_derivation" => TapBip32Derivation,
        "tap_internal_key" => TapInternalKey,
        "tap_merkle_root" => TapMerkleRoot,
        "proprietary" => Proprietary,
        _ => panic!("input key {n}"),
    }
}

pub fn output_key(v: &Value) -> OutputKey {
    use OutputKey::*;
    let n = s(v);
    if let Some(t) = tagged_num(&n, "other:") {
        return Other(t);
    }
    match n.as_str() {
        "redeem_script" => RedeemScript,
        "witness_script" => WitnessScript,
        "bip32_derivation" => Bip32Derivation,
        "amount" => Amount,
        "script" => Script,
        "tap_internal_key" => TapInternalKey,
        "tap_tree" => TapTree,
        "tap_bip32_derivation" => TapBip32Derivation,
        "proprietary" => Proprietary,
        _ => panic!("output key {n}"),
    }
}

fn txout(v: &Value) -> TxOut {
    TxOut {
        value: u(&v["value"]),
        script: bytes(&v["script"]),
    }
}
fn outpoint(v: &Value) -> OutPoint {
    OutPoint {
        txid: arr32(&v["txid"]),
        vout: u32_(&v["vout"]),
    }
}
fn key_origin(v: &Value) -> KeyOrigin {
    KeyOrigin {
        key: bytes(&v["key"]),
        fingerprint: arr4(&v["fingerprint"]),
        path: list(&v["path"], u32_),
    }
}
fn derivation(v: &Value) -> Derivation {
    Derivation {
        origin: key_origin(&v["origin"]),
        tap: v["tap"].as_bool().expect("bool"),
        leaf_hashes: list(&v["leaf_hashes"], arr32),
    }
}
fn chain(v: &Value) -> Chain {
    match v.as_str() {
        Some("external") => Chain::External,
        Some("internal") => Chain::Internal,
        _ => panic!("chain {v}"),
    }
}
fn kind(v: &Value) -> ScriptKind {
    match v.as_str().expect("kind") {
        "p2wpkh" => ScriptKind::P2wpkh,
        "p2wsh" => ScriptKind::P2wsh,
        "p2tr" => ScriptKind::P2tr,
        "p2pkh" => ScriptKind::P2pkh,
        "p2sh" => ScriptKind::P2sh,
        "op_return" => ScriptKind::OpReturn,
        _ => ScriptKind::Other,
    }
}

pub fn psbt(v: &Value) -> Psbt {
    Psbt {
        psbt_version: u32_(&v["psbt_version"]),
        global_keys: list(&v["global_keys"], global_key),
        txid: arr32(&v["txid"]),
        tx_version: u32_(&v["tx_version"]),
        locktime: u32_(&v["locktime"]),
        inputs: list(&v["inputs"], |i| Input {
            prevout: outpoint(&i["prevout"]),
            sequence: u32_(&i["sequence"]),
            keys: list(&i["keys"], input_key),
            non_witness_utxo: opt(&i["non_witness_utxo"], |p| PrevTx {
                txid: arr32(&p["txid"]),
                outputs: list(&p["outputs"], txout),
            }),
            witness_utxo: opt(&i["witness_utxo"], txout),
            sighash: opt(&i["sighash"], u32_),
            derivations: list(&i["derivations"], derivation),
            tap_internal_key: opt(&i["tap_internal_key"], bytes),
        }),
        outputs: list(&v["outputs"], |o| Output {
            txout: txout(&o["txout"]),
            keys: list(&o["keys"], output_key),
            derivations: list(&o["derivations"], derivation),
            tap_internal_key: opt(&o["tap_internal_key"], bytes),
        }),
    }
}

pub fn account(v: &Value) -> Account {
    Account {
        kind: kind(&v["kind"]),
        fingerprint: arr4(&v["fingerprint"]),
        keys: list(&v["keys"], |k| DerivedKey {
            chain: chain(&k["chain"]),
            index: u32_(&k["index"]),
            script: bytes(&k["script"]),
            origin: key_origin(&k["origin"]),
        }),
        highest_used: PerChain {
            external: opt(&v["highest_used"]["external"], u32_),
            internal: opt(&v["highest_used"]["internal"], u32_),
        },
        window: PerChain {
            external: u32_(&v["window"]["external"]),
            internal: u32_(&v["window"]["internal"]),
        },
    }
}

pub fn context(v: &Value, accounts: &[Account]) -> Context {
    let c = &v["chain"];
    let r = &v["rules"];
    Context {
        now: u(&v["now"]),
        account: accounts[u(&v["account"]) as usize].clone(),
        payees: list(&v["payees"], |e| Payee {
            name: s(&e["name"]),
            scripts: list(&e["scripts"], bytes),
            enrolled_at: u(&e["enrolled_at"]),
            cooling_off: u(&e["cooling_off"]),
            cap: opt(&e["cap"], u),
            day_cap: opt(&e["day_cap"], u),
            month_cap: opt(&e["month_cap"], u),
        }),
        rules: Rules {
            fee_rate_cap: u(&r["fee_rate_cap"]),
            fee_cap: u(&r["fee_cap"]),
            payment_cap: u(&r["payment_cap"]),
            day_cap: u(&r["day_cap"]),
            month_cap: u(&r["month_cap"]),
            allow_rbf: r["allow_rbf"].as_bool().expect("bool"),
        },
        history: list(&v["history"], |h| Approval {
            txid: arr32(&h["txid"]),
            time: u(&h["time"]),
            debit: u(&h["debit"]),
            voided: h["voided"].as_bool().expect("bool"),
            paid: list(&h["paid"], |q| (s(&q[0]), u(&q[1]))),
        }),
        chain: ChainState {
            tip: u(&c["tip"]),
            synced_at: u(&c["synced_at"]),
            utxos: list(&c["utxos"], |x| {
                (outpoint(&x["outpoint"]), txout(&x["txout"]))
            }),
            used: list(&c["used"], bytes),
            reserved: list(&c["reserved"], |x| (bytes(&x["script"]), arr32(&x["txid"]))),
            confirmations: list(&c["confirmations"], |x| {
                (outpoint(&x["outpoint"]), u(&x["count"]))
            }),
            mtp: u(&c["mtp"]),
        },
        intended: opt(&v["intended"], |q| (s(&q["name"]), u(&q["amount"]))),
        hold: opt(&v["hold"], |h| HoldRecord {
            txid: arr32(&h["txid"]),
            confirmed_at: u(&h["confirmed_at"]),
            tip_at_confirm: u(&h["tip_at_confirm"]),
            caps: list(&h["caps"], cap_kind),
        }),
    }
}

fn cap_kind(v: &Value) -> CapKind {
    let a = &v["args"];
    match v["tag"].as_str().expect("tag") {
        "payee" => CapKind::Payee(s(&a[0])),
        "payee_day" => CapKind::PayeeDay(s(&a[0])),
        "payee_month" => CapKind::PayeeMonth(s(&a[0])),
        "payment" => CapKind::Payment,
        "day" => CapKind::Day,
        "month" => CapKind::Month,
        t => panic!("cap kind {t}"),
    }
}

pub fn finding(v: &Value) -> Finding {
    use Finding::*;
    let a = &v["args"];
    let amt = |x: &Value| u(x) as aegis_check::rules::Amount;
    match v["tag"].as_str().expect("tag") {
        "unsupported_account" => UnsupportedAccount,
        "unsupported_psbt_version" => UnsupportedPsbtVersion,
        "window_too_large" => WindowTooLarge,
        "stale_chain_data" => StaleChainData,
        "stale_tip" => StaleTip,
        "no_inputs" => NoInputs,
        "no_outputs" => NoOutputs,
        "duplicate_input" => DuplicateInput(outpoint(&a[0])),
        "global_key_not_allowed" => GlobalKeyNotAllowed(global_key(&a[0])),
        "input_key_not_allowed" => InputKeyNotAllowed(outpoint(&a[0]), input_key(&a[1])),
        "output_key_not_allowed" => OutputKeyNotAllowed(bytes(&a[0]), output_key(&a[1])),
        "prev_tx_mismatch" => PrevTxMismatch(outpoint(&a[0])),
        "prev_index_missing" => PrevIndexMissing(outpoint(&a[0])),
        "funding_conflict" => FundingConflict(outpoint(&a[0])),
        "funding_missing" => FundingMissing(outpoint(&a[0])),
        "input_not_owned" => InputNotOwned(outpoint(&a[0])),
        "sighash_not_allowed" => SighashNotAllowed(outpoint(&a[0])),
        "input_derivation_mismatch" => InputDerivationMismatch(outpoint(&a[0])),
        "output_derivation_mismatch" => OutputDerivationMismatch(bytes(&a[0])),
        "output_claims_owner" => OutputClaimsOwner(bytes(&a[0])),
        "non_standard_output" => NonStandardOutput(bytes(&a[0])),
        "unknown_output" => UnknownOutput(bytes(&a[0])),
        "self_in_payment" => SelfInPayment(bytes(&a[0])),
        "split_change" => SplitChange,
        "payee_cooling_off" => PayeeCoolingOff(s(&a[0])),
        "amount_out_of_range" => AmountOutOfRange,
        "outputs_exceed_inputs" => OutputsExceedInputs,
        "fee_over_cap" => FeeOverCap {
            fee: amt(&a[0]),
            cap: amt(&a[1]),
        },
        "payee_cap_exceeded" => PayeeCapExceeded(s(&a[0])),
        "payment_cap_exceeded" => PaymentCapExceeded(amt(&a[0])),
        "day_cap_exceeded" => DayCapExceeded(amt(&a[0])),
        "month_cap_exceeded" => MonthCapExceeded(amt(&a[0])),
        "version_not_two" => VersionNotTwo,
        "locktime_not_allowed" => LocktimeNotAllowed,
        "relative_timelock" => RelativeTimelock(outpoint(&a[0])),
        "relative_lock_age" => RelativeLockAge(outpoint(&a[0])),
        "rbf_not_allowed" => RbfNotAllowed,
        "dust_output" => DustOutput(bytes(&a[0])),
        "intended_amount_mismatch" => IntendedAmountMismatch(s(&a[0])),
        "unintended_payee" => UnintendedPayee(bytes(&a[0])),
        "payee_day_cap_exceeded" => PayeeDayCapExceeded(s(&a[0])),
        "payee_month_cap_exceeded" => PayeeMonthCapExceeded(s(&a[0])),
        t => panic!("finding {t}"),
    }
}

pub fn decision(v: &Value) -> Decision {
    match v.as_str() {
        Some("MATCH") => Decision::Matched,
        Some("WAIT") => Decision::Wait,
        Some("HOLD") => Decision::Hold,
        Some("REJECT") => Decision::Reject,
        _ => panic!("decision {v}"),
    }
}

pub struct Vector {
    pub name: String,
    pub expect: Decision,
    pub because: Vec<Finding>,
    pub ctx: Context,
    pub psbt: Psbt,
}

/// Every vector of `vectors/aegis_checker_inputs.json`, P01 first.
pub fn lean_vectors() -> Vec<Vector> {
    let doc: Value =
        serde_json::from_str(&repo_file("vectors/aegis_checker_inputs.json")).expect("json");
    let accounts = list(&doc["accounts"], account);
    let mut out = Vec::new();
    for group in ["p01_vectors", "rule_vectors"] {
        for v in doc[group].as_array().expect("array") {
            out.push(Vector {
                name: s(&v["name"]),
                expect: decision(&v["decision"]),
                because: list(&v["because"], finding),
                ctx: context(&v["context"], &accounts),
                psbt: psbt(&v["psbt"]),
            });
        }
    }
    out
}

// ------------------------------------------------------------ Vector → PSBT bytes

/// The toy-to-real substitution for one vector. The Lean vectors use toy txids
/// (`txid n` = `n` then 31 zero bytes) that no real transaction hashes to, and
/// 33-byte toy keys in Taproot fields that carry 32-byte x-only keys. To write a
/// vector as real PSBT bytes, every toy txid is replaced by a real 32-byte value
/// (the hash of the funding transaction written for it, the hash of the unsigned
/// transaction for the PSBT's own txid, or an unrelated SHA-256 otherwise), and
/// every 33-byte Taproot key by its last 32 bytes. Both maps are injective on
/// each vector, so every equality the rules test is preserved and the decision
/// must not change.
pub struct Materialized {
    pub bytes: Vec<u8>,
    /// The decoded PSBT the bytes must give back.
    pub expect_psbt: Psbt,
    pub ctx: Context,
    pub because: Vec<Finding>,
}

#[derive(Default)]
struct TxidMap {
    map: HashMap<[u8; 32], [u8; 32]>,
}

impl TxidMap {
    fn insert(&mut self, toy: [u8; 32], real: [u8; 32]) {
        if let Some(old) = self.map.insert(toy, real) {
            assert_eq!(
                old,
                real,
                "toy txid {} given two transactions",
                to_hex(&toy)
            );
        }
    }
    fn get(&self, toy: &[u8; 32]) -> [u8; 32] {
        self.map.get(toy).copied().unwrap_or_else(|| {
            let mut h = Sha256::new();
            h.update(b"aegis-check toy txid");
            h.update(toy);
            h.finalize().into()
        })
    }
    fn op(&self, o: &OutPoint) -> OutPoint {
        OutPoint {
            txid: self.get(&o.txid),
            vout: o.vout,
        }
    }
}

fn tap_key(k: &[u8]) -> Vec<u8> {
    if k.len() == 33 {
        k[1..].to_vec()
    } else {
        k.to_vec()
    }
}

fn map_derivations(ds: &[Derivation]) -> Vec<Derivation> {
    ds.iter()
        .map(|d| {
            let mut d = d.clone();
            if d.tap {
                d.origin.key = tap_key(&d.origin.key);
            }
            d
        })
        .collect()
}

/// The key types listed, each once, plus the key of every field the vector
/// sets without listing its key (the Lean vectors set `sighash := some 1`, for
/// example, without adding `.sighashType` to `keys`). A real PSBT cannot carry a
/// value without its key, so the bytes carry both; every such key is one the
/// allowlist accepts or one whose field the rules read anyway, and the test
/// still requires the vector's own decision.
fn input_keys(i: &Input) -> Vec<InputKey> {
    let mut ks = dedup(&i.keys);
    let mut add = |k: InputKey, present: bool| {
        if present && !ks.contains(&k) {
            ks.push(k);
        }
    };
    add(InputKey::NonWitnessUtxo, i.non_witness_utxo.is_some());
    add(InputKey::WitnessUtxo, i.witness_utxo.is_some());
    add(InputKey::SighashType, i.sighash.is_some());
    add(
        InputKey::Bip32Derivation,
        i.derivations.iter().any(|d| !d.tap),
    );
    add(
        InputKey::TapBip32Derivation,
        i.derivations.iter().any(|d| d.tap),
    );
    add(InputKey::TapInternalKey, i.tap_internal_key.is_some());
    ks
}

fn output_keys(o: &Output) -> Vec<OutputKey> {
    let mut ks = dedup(&o.keys);
    let mut add = |k: OutputKey, present: bool| {
        if present && !ks.contains(&k) {
            ks.push(k);
        }
    };
    add(
        OutputKey::Bip32Derivation,
        o.derivations.iter().any(|d| !d.tap),
    );
    add(
        OutputKey::TapBip32Derivation,
        o.derivations.iter().any(|d| d.tap),
    );
    add(OutputKey::TapInternalKey, o.tap_internal_key.is_some());
    ks
}

fn dedup<K: PartialEq + Copy>(ks: &[K]) -> Vec<K> {
    let mut out = Vec::new();
    for k in ks {
        if !out.contains(k) {
            out.push(*k);
        }
    }
    out
}

/// A funding transaction for a toy `NON_WITNESS_UTXO`: one input spending the
/// toy txid itself (so distinct toy txids hash differently) and the toy outputs.
fn prev_tx(p: &PrevTx) -> Tx {
    Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: p.txid,
                vout: 0xffff_ffff,
            },
            script_sig: vec![0x51],
            sequence: 0xffff_ffff,
            witness: vec![],
        }],
        outputs: p.outputs.clone(),
        locktime: 0,
    }
}

fn record(out: &mut Vec<u8>, key_type: u64, key_data: &[u8], value: &[u8]) {
    let mut key = Vec::new();
    tx::write_compact(&mut key, key_type);
    key.extend_from_slice(key_data);
    tx::write_var_bytes(out, &key);
    tx::write_var_bytes(out, value);
}

fn origin_value(o: &KeyOrigin) -> Vec<u8> {
    let mut v = o.fingerprint.to_vec();
    for p in &o.path {
        v.extend_from_slice(&p.to_le_bytes());
    }
    v
}

fn tap_derivation_value(d: &Derivation) -> Vec<u8> {
    let mut v = Vec::new();
    tx::write_compact(&mut v, d.leaf_hashes.len() as u64);
    for h in &d.leaf_hashes {
        v.extend_from_slice(h);
    }
    v.extend(origin_value(&d.origin));
    v
}

const PROPRIETARY_KEY: &[u8] = &[0x04, b'a', b'e', b'g', b's', 0x00];

fn txout_bytes(t: &TxOut) -> Vec<u8> {
    let mut v = Vec::new();
    tx::write_txout(&mut v, t);
    v
}

/// Write `p` (already mapped to real txids and keys) as PSBT bytes, emitting
/// each listed key type once, in the listed order, with the decoded values the
/// fields hold. `prevs[i]` is the funding transaction for input `i`'s `NON_WITNESS_UTXO`.
fn encode(p: &Psbt, unsigned: &Tx, prevs: &[Option<Tx>]) -> Vec<u8> {
    let mut out = b"psbt\xff".to_vec();
    let mut gkeys = dedup(&p.global_keys);
    if p.psbt_version != 0 && !gkeys.contains(&GlobalKey::Version) {
        gkeys.push(GlobalKey::Version);
    }
    for k in gkeys {
        match k {
            GlobalKey::UnsignedTx => record(&mut out, 0x00, &[], &unsigned.serialize_no_witness()),
            GlobalKey::Xpub => {
                let mut x = vec![0x04, 0x35, 0x87, 0xcf];
                x.extend([0u8; 74]);
                record(&mut out, 0x01, &x, &[0xf0, 0x0d, 0xca, 0xfe])
            }
            GlobalKey::TxVersion => record(&mut out, 0x02, &[], &p.tx_version.to_le_bytes()),
            GlobalKey::FallbackLocktime => record(&mut out, 0x03, &[], &p.locktime.to_le_bytes()),
            GlobalKey::InputCount => {
                let mut v = Vec::new();
                tx::write_compact(&mut v, p.inputs.len() as u64);
                record(&mut out, 0x04, &[], &v)
            }
            GlobalKey::OutputCount => {
                let mut v = Vec::new();
                tx::write_compact(&mut v, p.outputs.len() as u64);
                record(&mut out, 0x05, &[], &v)
            }
            GlobalKey::TxModifiable(f) => record(&mut out, 0x06, &[], &[f]),
            GlobalKey::Version => record(&mut out, 0xfb, &[], &p.psbt_version.to_le_bytes()),
            GlobalKey::Proprietary => record(&mut out, 0xfc, PROPRIETARY_KEY, &[0x00]),
            GlobalKey::Other(t) => record(&mut out, t, &[], &[0x00]),
        }
    }
    out.push(0x00);
    for (i, prev) in p.inputs.iter().zip(prevs) {
        for k in dedup(&i.keys) {
            use InputKey::*;
            match k {
                NonWitnessUtxo => {
                    let t = prev
                        .as_ref()
                        .expect("NON_WITNESS_UTXO listed without a value");
                    record(&mut out, 0x00, &[], &t.serialize_no_witness())
                }
                WitnessUtxo => record(
                    &mut out,
                    0x01,
                    &[],
                    &txout_bytes(i.witness_utxo.as_ref().expect("WITNESS_UTXO value")),
                ),
                PartialSig => {
                    let mut key = vec![0x02];
                    key.extend([0x01; 32]);
                    record(&mut out, 0x02, &key, &[0x30; 71])
                }
                SighashType => record(
                    &mut out,
                    0x03,
                    &[],
                    &i.sighash.expect("sighash").to_le_bytes(),
                ),
                RedeemScript => record(&mut out, 0x04, &[], &[0x51]),
                WitnessScript => record(&mut out, 0x05, &[], &[0x51]),
                Bip32Derivation => {
                    for d in i.derivations.iter().filter(|d| !d.tap) {
                        record(&mut out, 0x06, &d.origin.key, &origin_value(&d.origin));
                    }
                }
                FinalScriptSig => record(&mut out, 0x07, &[], &[0x00]),
                FinalScriptWitness => record(&mut out, 0x08, &[], &[0x00]),
                PreviousTxid => record(&mut out, 0x0e, &[], &i.prevout.txid),
                OutputIndex => record(&mut out, 0x0f, &[], &i.prevout.vout.to_le_bytes()),
                Sequence => record(&mut out, 0x10, &[], &i.sequence.to_le_bytes()),
                RequiredTimeLocktime => record(&mut out, 0x11, &[], &p.locktime.to_le_bytes()),
                RequiredHeightLocktime => record(&mut out, 0x12, &[], &p.locktime.to_le_bytes()),
                TapKeySig => record(&mut out, 0x13, &[], &[0x01; 64]),
                TapScriptSig => record(&mut out, 0x14, &[0x02; 64], &[0x01; 64]),
                TapLeafScript => record(&mut out, 0x15, &[0xc0; 33], &[0x51, 0xc0]),
                TapBip32Derivation => {
                    for d in i.derivations.iter().filter(|d| d.tap) {
                        record(&mut out, 0x16, &d.origin.key, &tap_derivation_value(d));
                    }
                }
                TapInternalKey => record(
                    &mut out,
                    0x17,
                    &[],
                    i.tap_internal_key.as_ref().expect("internal key"),
                ),
                TapMerkleRoot => record(&mut out, 0x18, &[], &[0x03; 32]),
                Proprietary => record(&mut out, 0xfc, PROPRIETARY_KEY, &[0x00]),
                Other(t) => record(&mut out, t, &[], &[0x00]),
            }
        }
        out.push(0x00);
    }
    for o in &p.outputs {
        for k in dedup(&o.keys) {
            use OutputKey::*;
            match k {
                RedeemScript => record(&mut out, 0x00, &[], &[0x51]),
                WitnessScript => record(&mut out, 0x01, &[], &[0x51]),
                Bip32Derivation => {
                    for d in o.derivations.iter().filter(|d| !d.tap) {
                        record(&mut out, 0x02, &d.origin.key, &origin_value(&d.origin));
                    }
                }
                Amount => record(&mut out, 0x03, &[], &o.txout.value.to_le_bytes()),
                Script => record(&mut out, 0x04, &[], &o.txout.script),
                TapInternalKey => record(
                    &mut out,
                    0x05,
                    &[],
                    o.tap_internal_key.as_ref().expect("internal key"),
                ),
                TapTree => record(&mut out, 0x06, &[], &[0x00, 0xc0, 0x01, 0x51]),
                TapBip32Derivation => {
                    for d in o.derivations.iter().filter(|d| d.tap) {
                        record(&mut out, 0x07, &d.origin.key, &tap_derivation_value(d));
                    }
                }
                Proprietary => record(&mut out, 0xfc, PROPRIETARY_KEY, &[0x00]),
                Other(t) => record(&mut out, t, &[], &[0x00]),
            }
        }
        out.push(0x00);
    }
    out
}

fn map_finding(f: &Finding, m: &TxidMap) -> Finding {
    use Finding::*;
    match f {
        DuplicateInput(o) => DuplicateInput(m.op(o)),
        InputKeyNotAllowed(o, k) => InputKeyNotAllowed(m.op(o), *k),
        PrevTxMismatch(o) => PrevTxMismatch(m.op(o)),
        PrevIndexMissing(o) => PrevIndexMissing(m.op(o)),
        FundingConflict(o) => FundingConflict(m.op(o)),
        FundingMissing(o) => FundingMissing(m.op(o)),
        InputNotOwned(o) => InputNotOwned(m.op(o)),
        SighashNotAllowed(o) => SighashNotAllowed(m.op(o)),
        InputDerivationMismatch(o) => InputDerivationMismatch(m.op(o)),
        RelativeTimelock(o) => RelativeTimelock(m.op(o)),
        RelativeLockAge(o) => RelativeLockAge(m.op(o)),
        other => other.clone(),
    }
}

/// Write one Lean vector as real PSBT bytes, with its context and expected
/// findings under the same substitution.
pub fn materialize(v: &Vector) -> Materialized {
    let p = &v.psbt;
    let mut m = TxidMap::default();
    // 1. Funding transactions for every NON_WITNESS_UTXO.
    let prevs: Vec<Option<Tx>> = p
        .inputs
        .iter()
        .map(|i| i.non_witness_utxo.as_ref().map(prev_tx))
        .collect();
    for (i, t) in p.inputs.iter().zip(&prevs) {
        if let (Some(n), Some(t)) = (&i.non_witness_utxo, t) {
            m.insert(n.txid, t.txid());
        }
    }
    // 2. The unsigned transaction over the mapped outpoints.
    assert!(
        !m.map.contains_key(&p.txid) && p.inputs.iter().all(|i| i.prevout.txid != p.txid),
        "{}: the PSBT's toy txid is also a funding txid",
        v.name
    );
    let unsigned = Tx {
        version: p.tx_version,
        inputs: p
            .inputs
            .iter()
            .map(|i| TxIn {
                prevout: m.op(&i.prevout),
                script_sig: vec![],
                sequence: i.sequence,
                witness: vec![],
            })
            .collect(),
        outputs: p.outputs.iter().map(|o| o.txout.clone()).collect(),
        locktime: p.locktime,
    };
    m.insert(p.txid, unsigned.txid());

    let tap_account = v.ctx.account.kind == ScriptKind::P2tr;
    let expect_psbt = Psbt {
        psbt_version: p.psbt_version,
        global_keys: dedup(&p.global_keys),
        txid: unsigned.txid(),
        tx_version: p.tx_version,
        locktime: p.locktime,
        inputs: p
            .inputs
            .iter()
            .zip(&prevs)
            .map(|(i, t)| Input {
                prevout: m.op(&i.prevout),
                sequence: i.sequence,
                keys: input_keys(i),
                non_witness_utxo: i.non_witness_utxo.as_ref().map(|n| PrevTx {
                    txid: t.as_ref().expect("prev").txid(),
                    outputs: n.outputs.clone(),
                }),
                witness_utxo: i.witness_utxo.clone(),
                sighash: i.sighash,
                derivations: map_derivations(&i.derivations),
                tap_internal_key: i.tap_internal_key.as_deref().map(tap_key),
            })
            .collect(),
        outputs: p
            .outputs
            .iter()
            .map(|o| Output {
                txout: o.txout.clone(),
                keys: output_keys(o),
                derivations: map_derivations(&o.derivations),
                tap_internal_key: o.tap_internal_key.as_deref().map(tap_key),
            })
            .collect(),
    };
    let bytes = encode(&expect_psbt, &unsigned, &prevs);

    let mut ctx = v.ctx.clone();
    if tap_account {
        for k in ctx.account.keys.iter_mut() {
            k.origin.key = tap_key(&k.origin.key);
        }
    }
    for u in ctx.chain.utxos.iter_mut() {
        u.0 = m.op(&u.0);
    }
    for r in ctx.chain.reserved.iter_mut() {
        r.1 = m.get(&r.1);
    }
    for c in ctx.chain.confirmations.iter_mut() {
        c.0 = m.op(&c.0);
    }
    for h in ctx.history.iter_mut() {
        h.txid = m.get(&h.txid);
    }
    if let Some(h) = ctx.hold.as_mut() {
        h.txid = m.get(&h.txid);
    }
    let because = v.because.iter().map(|f| map_finding(f, &m)).collect();
    Materialized {
        bytes,
        expect_psbt,
        ctx,
        because,
    }
}
