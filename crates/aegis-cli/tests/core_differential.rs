//! Differential tests against Bitcoin Core `decodepsbt` and `analyzepsbt` (`aegis/phone-verifier.md` §11 phase 1 exit & `aegis/roadmap.md`
//! §1 piece 9).
//!
//! Replays recorded Bitcoin Core 29.0 oracle output (from
//! `scripts/gen_core_fixtures.py`, run against a local `bitcoind` v29.0.0
//! whose binary SHA-256 is recorded in the corpus; Core is not re-run here)
//! and compares the PSBT fields `aegis-check` decodes with it across P2WPKH
//! (BIP 84) and P2TR key-path (BIP 86) PSBTs, all 32 P01 byte fixtures, and
//! malformed PSBTs.
//!
//! Core 29.0 cannot read PSBT v2, so a second corpus records Core 32.1, which
//! can. It carries every key type the reader names, in PSBT v0 and v2.
//! For both corpora the lists of keys found are compared as well as the values:
//! the §5.1#7 allowlist reads those lists.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use aegis_check::address::{address, Network};
use aegis_check::psbt::{decode, DecodeResult};
use aegis_check::rules::{
    nominal_vsize, Derivation, GlobalKey, InputKey, OutputKey, Psbt, ScriptKind,
};
use aegis_check::tx;
use aegis_cli::codec::{
    base64_decode, format_display_txid, hex_decode, hex_encode, parse_bip32_path,
};
use serde_json::Value;

fn load_corpus(file: &str) -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join(file);
    let raw = fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()));
    serde_json::from_str(&raw).expect("valid differential JSON")
}

/// Convert a Bitcoin Core JSON BTC amount (`0.0012` or `1.5e-5`) to exact
/// integer satoshis without floating-point arithmetic.
fn btc_val_to_sats(v: &Value) -> u64 {
    let raw = v.to_string();
    let (mantissa, exp10): (&str, i32) = match raw.split_once(['e', 'E']) {
        Some((m, e)) => (m, e.parse().expect("exponent")),
        None => (raw.as_str(), 0),
    };
    assert!(!mantissa.starts_with('-'), "negative BTC amount: {raw}");
    let (whole, frac) = match mantissa.split_once('.') {
        Some((w, f)) => (w, f),
        None => (mantissa, ""),
    };
    let digits = format!("{whole}{frac}");
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        return 0;
    }
    let sig: u128 = trimmed.parse().expect("significand digits");
    let shift = 8i32 + exp10 - (frac.len() as i32);
    let sats: u128 = if shift >= 0 {
        sig.checked_mul(10u128.pow(shift as u32)).expect("overflow")
    } else {
        let div = 10u128.pow((-shift) as u32);
        assert_eq!(sig % div, 0, "sub-satoshi precision in {raw}");
        sig / div
    };
    u64::try_from(sats).expect("sats fit u64")
}

fn sighash_code_from_core(s: &str) -> u32 {
    match s {
        "DEFAULT" => 0x00,
        "ALL" => 0x01,
        "NONE" => 0x02,
        "SINGLE" => 0x03,
        "ALL|ANYONECANPAY" => 0x81,
        "NONE|ANYONECANPAY" => 0x82,
        "SINGLE|ANYONECANPAY" => 0x83,
        other => panic!("unexpected Bitcoin Core sighash label '{other}'"),
    }
}

fn assert_derivations_match_core(
    case_name: &str,
    scope: &str,
    got: &[Derivation],
    core_map: &Value,
) {
    // 1. Standard BIP 32 derivations (`tap == false` <-> Core `bip32_derivs`)
    let got_std: BTreeSet<(String, String, Vec<u32>)> = got
        .iter()
        .filter(|d| !d.tap)
        .map(|d| {
            (
                hex_encode(&d.origin.key),
                hex_encode(&d.origin.fingerprint),
                d.origin.path.clone(),
            )
        })
        .collect();

    let mut core_std: BTreeSet<(String, String, Vec<u32>)> = BTreeSet::new();
    if let Some(arr) = core_map.get("bip32_derivs").and_then(Value::as_array) {
        for item in arr {
            let pk = item["pubkey"].as_str().expect("pubkey").to_string();
            let fp = item["master_fingerprint"]
                .as_str()
                .expect("master_fingerprint")
                .to_string();
            let path_str = item["path"].as_str().expect("path");
            let path = parse_bip32_path(path_str).expect("parse Core BIP32 path");
            core_std.insert((pk, fp, path));
        }
    }
    assert_eq!(
        got_std, core_std,
        "{case_name} ({scope}): BIP32_DERIVATION mismatch with Bitcoin Core"
    );

    // 2. Taproot BIP 371 derivations (`tap == true` <-> Core `taproot_bip32_derivs`)
    let got_tap: BTreeSet<(String, String, Vec<u32>, Vec<String>)> = got
        .iter()
        .filter(|d| d.tap)
        .map(|d| {
            let leaves: Vec<String> = d.leaf_hashes.iter().map(|h| hex_encode(h)).collect();
            (
                hex_encode(&d.origin.key),
                hex_encode(&d.origin.fingerprint),
                d.origin.path.clone(),
                leaves,
            )
        })
        .collect();

    let mut core_tap: BTreeSet<(String, String, Vec<u32>, Vec<String>)> = BTreeSet::new();
    if let Some(arr) = core_map
        .get("taproot_bip32_derivs")
        .and_then(Value::as_array)
    {
        for item in arr {
            let pk = item["pubkey"].as_str().expect("tap pubkey").to_string();
            let fp = item["master_fingerprint"]
                .as_str()
                .expect("tap master_fingerprint")
                .to_string();
            let path_str = item["path"].as_str().expect("tap path");
            let path = parse_bip32_path(path_str).expect("parse Core taproot BIP32 path");
            let leaves: Vec<String> = item["leaf_hashes"]
                .as_array()
                .expect("leaf_hashes")
                .iter()
                .map(|lh| lh.as_str().expect("leaf hash str").to_string())
                .collect();
            core_tap.insert((pk, fp, path, leaves));
        }
    }
    assert_eq!(
        got_tap, core_tap,
        "{case_name} ({scope}): TAP_BIP32_DERIVATION mismatch with Bitcoin Core"
    );
}

fn extract_tap_merkle_roots(raw_psbt: &[u8], n_inputs: usize) -> Vec<Option<[u8; 32]>> {
    let mut r = tx::Reader::new(raw_psbt);
    assert_eq!(r.take(5).expect("magic"), b"psbt\xff");
    loop {
        let key = r.var_bytes().expect("global key");
        if key.is_empty() {
            break;
        }
        let _ = r.var_bytes().expect("global val");
    }
    let mut roots = Vec::with_capacity(n_inputs);
    for _ in 0..n_inputs {
        let mut root = None;
        loop {
            let key = r.var_bytes().expect("in key");
            if key.is_empty() {
                break;
            }
            let val = r.var_bytes().expect("in val");
            if key == [0x18] {
                let arr: [u8; 32] = val.try_into().expect("32-byte TAP_MERKLE_ROOT");
                root = Some(arr);
            }
        }
        roots.push(root);
    }
    roots
}

/// The key type of each entry in a Core `unknown` map: the CompactSize that
/// starts the raw key.
fn unknown_key_types(core_map: &Value) -> Vec<u64> {
    let Some(unknown) = core_map.get("unknown") else {
        return Vec::new();
    };
    unknown
        .as_object()
        .expect("unknown")
        .keys()
        .map(|k| {
            let raw = hex_decode(k).expect("unknown key hex");
            tx::Reader::new(&raw).compact().expect("key type")
        })
        .collect()
}

/// Core always prints its global xpub and proprietary lists, even when empty.
fn is_empty(v: &Value) -> bool {
    v.as_array().is_some_and(Vec::is_empty)
}

/// The global key types behind Core's `decodepsbt` output. A field this
/// function does not know panics, so a new Core field cannot be missed.
fn core_global_keys(dec: &Value) -> BTreeSet<GlobalKey> {
    let mut keys = BTreeSet::new();
    for (field, v) in dec.as_object().expect("decodepsbt") {
        keys.insert(match field.as_str() {
            "tx" => GlobalKey::UnsignedTx,
            "global_xpubs" | "proprietary" if is_empty(v) => continue,
            "global_xpubs" => GlobalKey::Xpub,
            "proprietary" => GlobalKey::Proprietary,
            "tx_version" => GlobalKey::TxVersion,
            "fallback_locktime" => GlobalKey::FallbackLocktime,
            "input_count" => GlobalKey::InputCount,
            "output_count" => GlobalKey::OutputCount,
            "inputs_modifiable" => {
                let bit = |f: &str| u8::from(dec[f].as_bool().expect("modifiable flag"));
                GlobalKey::TxModifiable(
                    bit("inputs_modifiable")
                        | bit("outputs_modifiable") << 1
                        | bit("has_sighash_single") << 2,
                )
            }
            "outputs_modifiable" | "has_sighash_single" => continue,
            // Core prints 0 whether or not a v0 PSBT has the version record.
            "psbt_version" if v.as_u64() == Some(0) => continue,
            "psbt_version" => GlobalKey::Version,
            "unknown" | "inputs" | "outputs" | "fee" => continue,
            other => panic!("Bitcoin Core global field '{other}' is not compared"),
        });
    }
    keys.extend(unknown_key_types(dec).into_iter().map(GlobalKey::Other));
    keys
}

/// As [`core_global_keys`], for one input map.
fn core_input_keys(core_in: &Value) -> BTreeSet<InputKey> {
    let mut keys = BTreeSet::new();
    for field in core_in.as_object().expect("input").keys() {
        keys.insert(match field.as_str() {
            "non_witness_utxo" => InputKey::NonWitnessUtxo,
            "witness_utxo" => InputKey::WitnessUtxo,
            "partial_signatures" => InputKey::PartialSig,
            "sighash" => InputKey::SighashType,
            "redeem_script" => InputKey::RedeemScript,
            "witness_script" => InputKey::WitnessScript,
            "bip32_derivs" => InputKey::Bip32Derivation,
            "final_scriptSig" => InputKey::FinalScriptSig,
            "final_scriptwitness" => InputKey::FinalScriptWitness,
            // BIP 174 types that `aegis-check` does not name.
            "ripemd160_preimages" => InputKey::Other(0x0a),
            "sha256_preimages" => InputKey::Other(0x0b),
            "hash160_preimages" => InputKey::Other(0x0c),
            "hash256_preimages" => InputKey::Other(0x0d),
            "previous_txid" => InputKey::PreviousTxid,
            "previous_vout" => InputKey::OutputIndex,
            "sequence" => InputKey::Sequence,
            "time_locktime" => InputKey::RequiredTimeLocktime,
            "height_locktime" => InputKey::RequiredHeightLocktime,
            "taproot_key_path_sig" => InputKey::TapKeySig,
            "taproot_script_path_sigs" => InputKey::TapScriptSig,
            "taproot_scripts" => InputKey::TapLeafScript,
            "taproot_bip32_derivs" => InputKey::TapBip32Derivation,
            "taproot_internal_key" => InputKey::TapInternalKey,
            "taproot_merkle_root" => InputKey::TapMerkleRoot,
            // BIP 373.
            "musig2_participant_pubkeys" => InputKey::Other(0x1a),
            "musig2_pubnonces" => InputKey::Other(0x1b),
            "musig2_partial_sigs" => InputKey::Other(0x1c),
            "proprietary" => InputKey::Proprietary,
            "unknown" => continue,
            other => panic!("Bitcoin Core input field '{other}' is not compared"),
        });
    }
    keys.extend(unknown_key_types(core_in).into_iter().map(InputKey::Other));
    keys
}

/// As [`core_global_keys`], for one output map.
fn core_output_keys(core_out: &Value) -> BTreeSet<OutputKey> {
    let mut keys = BTreeSet::new();
    for field in core_out.as_object().expect("output").keys() {
        keys.insert(match field.as_str() {
            "redeem_script" => OutputKey::RedeemScript,
            "witness_script" => OutputKey::WitnessScript,
            "bip32_derivs" => OutputKey::Bip32Derivation,
            "amount" => OutputKey::Amount,
            "script" => OutputKey::Script,
            "taproot_internal_key" => OutputKey::TapInternalKey,
            "taproot_tree" => OutputKey::TapTree,
            "taproot_bip32_derivs" => OutputKey::TapBip32Derivation,
            // BIP 373.
            "musig2_participant_pubkeys" => OutputKey::Other(0x08),
            "proprietary" => OutputKey::Proprietary,
            "unknown" => continue,
            other => panic!("Bitcoin Core output field '{other}' is not compared"),
        });
    }
    keys.extend(unknown_key_types(core_out).into_iter().map(OutputKey::Other));
    keys
}

/// The reader lists each key type once. Core's JSON does not keep the order.
fn as_set<K: Ord + Copy>(case_name: &str, keys: &[K]) -> BTreeSet<K> {
    let set: BTreeSet<K> = keys.iter().copied().collect();
    assert_eq!(set.len(), keys.len(), "{case_name}: a key type is listed twice");
    set
}

/// The values `decodepsbt` prints for a v2 PSBT itself. The locktime fields are
/// not here: the reader keeps only the locktime they produce, which is compared
/// with the transaction Core extracted.
fn assert_v2_values_match_core(case_name: &str, p: &Psbt, core_dec: &Value) {
    let count = |n: usize| Some(n as u64);
    assert_eq!(
        Some(p.tx_version as u64),
        core_dec["tx_version"].as_u64(),
        "{case_name}: PSBT v2 tx_version"
    );
    assert_eq!(
        count(p.inputs.len()),
        core_dec["input_count"].as_u64(),
        "{case_name}: PSBT v2 input count"
    );
    assert_eq!(
        count(p.outputs.len()),
        core_dec["output_count"].as_u64(),
        "{case_name}: PSBT v2 output count"
    );
    for (i, inp) in p.inputs.iter().enumerate() {
        let core_in = &core_dec["inputs"][i];
        assert_eq!(
            Some(format_display_txid(&inp.prevout.txid).as_str()),
            core_in["previous_txid"].as_str(),
            "{case_name} (input[{i}]): PSBT v2 previous_txid"
        );
        assert_eq!(
            Some(inp.prevout.vout as u64),
            core_in["previous_vout"].as_u64(),
            "{case_name} (input[{i}]): PSBT v2 previous_vout"
        );
        // BIP 370: an absent sequence means 0xffffffff.
        let core_sequence = core_in
            .get("sequence")
            .map_or(0xffff_ffff, |v| v.as_u64().expect("sequence"));
        assert_eq!(
            inp.sequence as u64, core_sequence,
            "{case_name} (input[{i}]): PSBT v2 sequence"
        );
    }
    for (i, out) in p.outputs.iter().enumerate() {
        let core_out = &core_dec["outputs"][i];
        assert_eq!(
            out.txout.value,
            btc_val_to_sats(&core_out["amount"]),
            "{case_name} (output[{i}]): PSBT v2 amount"
        );
        assert_eq!(
            Some(hex_encode(&out.txout.script).as_str()),
            core_out["script"]["hex"].as_str(),
            "{case_name} (output[{i}]): PSBT v2 script"
        );
    }
}

fn assert_key_lists_match_core(case_name: &str, p: &Psbt, core_dec: &Value) {
    let mut global = as_set(case_name, &p.global_keys);
    if p.psbt_version == 0 {
        global.remove(&GlobalKey::Version);
    }
    assert_eq!(global, core_global_keys(core_dec), "{case_name}: global keys");
    for (i, inp) in p.inputs.iter().enumerate() {
        assert_eq!(
            as_set(case_name, &inp.keys),
            core_input_keys(&core_dec["inputs"][i]),
            "{case_name} (input[{i}]): keys"
        );
    }
    for (i, out) in p.outputs.iter().enumerate() {
        assert_eq!(
            as_set(case_name, &out.keys),
            core_output_keys(&core_dec["outputs"][i]),
            "{case_name} (output[{i}]): keys"
        );
    }
}

/// How many cases had each value that Core gives only for some PSBTs.
#[derive(Debug, Default, PartialEq, Eq)]
struct Compared {
    decode_fee: usize,
    analyze_fee: usize,
    vsize: usize,
}

impl std::ops::AddAssign for Compared {
    fn add_assign(&mut self, o: Self) {
        self.decode_fee += o.decode_fee;
        self.analyze_fee += o.analyze_fee;
        self.vsize += o.vsize;
    }
}

/// `core_tx` is Core's view of the unsigned transaction: `decodepsbt`'s `tx`
/// for PSBT v0, and for PSBT v2, where `decodepsbt` shows none, the transaction
/// Core extracted after signing (`core_unsigned_tx`).
///
/// Returns which of Core's optional values were there to compare, so that
/// callers can assert how many comparisons ran.
fn assert_psbt_agrees_with_core(
    case_name: &str,
    profile: Option<ScriptKind>,
    raw_psbt: &[u8],
    p: &Psbt,
    core_tx: &Value,
    core_dec: &Value,
    core_ana: &Value,
) -> Compared {
    // Global PSBT & unsigned transaction header fields
    assert_eq!(
        Some(p.psbt_version as u64),
        core_dec["psbt_version"].as_u64(),
        "{case_name}: psbt_version"
    );
    assert_key_lists_match_core(case_name, p, core_dec);
    if p.psbt_version == 2 {
        assert_v2_values_match_core(case_name, p, core_dec);
    }
    assert_eq!(
        format_display_txid(&p.txid),
        core_tx["txid"].as_str().expect("tx.txid"),
        "{case_name}: unsigned txid"
    );
    assert_eq!(
        p.tx_version as u64,
        core_tx["version"].as_u64().expect("tx.version"),
        "{case_name}: tx_version"
    );
    assert_eq!(
        p.locktime as u64,
        core_tx["locktime"].as_u64().expect("tx.locktime"),
        "{case_name}: locktime"
    );

    let core_vin = core_tx["vin"].as_array().expect("tx.vin");
    let core_vout = core_tx["vout"].as_array().expect("tx.vout");
    let core_ins = core_dec["inputs"].as_array().expect("inputs");
    let core_outs = core_dec["outputs"].as_array().expect("outputs");

    assert_eq!(p.inputs.len(), core_vin.len(), "{case_name}: vin count");
    assert_eq!(p.inputs.len(), core_ins.len(), "{case_name}: input map count");
    assert_eq!(p.outputs.len(), core_vout.len(), "{case_name}: vout count");
    assert_eq!(p.outputs.len(), core_outs.len(), "{case_name}: output map count");

    let merkle_roots = extract_tap_merkle_roots(raw_psbt, p.inputs.len());
    let mut input_sum_sats: Option<u64> = Some(0);
    let mut funding_conflict = false;

    for (idx, (((inp, cvin), cin), raw_merkle)) in p
        .inputs
        .iter()
        .zip(core_vin.iter())
        .zip(core_ins.iter())
        .zip(merkle_roots.iter())
        .enumerate()
    {
        let scope = format!("input[{idx}]");
        assert_eq!(
            format_display_txid(&inp.prevout.txid),
            cvin["txid"].as_str().expect("vin.txid"),
            "{case_name} ({scope}): prevout.txid"
        );
        assert_eq!(
            inp.prevout.vout as u64,
            cvin["vout"].as_u64().expect("vin.vout"),
            "{case_name} ({scope}): prevout.vout"
        );
        assert_eq!(
            inp.sequence as u64,
            cvin["sequence"].as_u64().expect("vin.sequence"),
            "{case_name} ({scope}): sequence"
        );

        // WITNESS_UTXO
        match (&inp.witness_utxo, cin.get("witness_utxo")) {
            (Some(wu), Some(cwu)) => {
                assert_eq!(
                    wu.value,
                    btc_val_to_sats(&cwu["amount"]),
                    "{case_name} ({scope}): witness_utxo.value"
                );
                let c_spk = &cwu["scriptPubKey"];
                assert_eq!(
                    hex_encode(&wu.script),
                    c_spk["hex"].as_str().expect("spk.hex"),
                    "{case_name} ({scope}): witness_utxo.script"
                );
                assert_eq!(
                    address(Network::Regtest, &wu.script),
                    c_spk.get("address").and_then(Value::as_str).map(str::to_string),
                    "{case_name} ({scope}): witness_utxo regtest address"
                );
            }
            (None, None) => {}
            (a, b) => panic!("{case_name} ({scope}): witness_utxo presence mismatch: {a:?} vs {b:?}"),
        }

        // NON_WITNESS_UTXO
        match (&inp.non_witness_utxo, cin.get("non_witness_utxo")) {
            (Some(nwu), Some(cnwu)) => {
                assert_eq!(
                    format_display_txid(&nwu.txid),
                    cnwu["txid"].as_str().expect("nwu.txid"),
                    "{case_name} ({scope}): non_witness_utxo.txid"
                );
                let cvouts = cnwu["vout"].as_array().expect("nwu.vout");
                assert_eq!(
                    nwu.outputs.len(),
                    cvouts.len(),
                    "{case_name} ({scope}): non_witness_utxo output count"
                );
                for (j, (no, co)) in nwu.outputs.iter().zip(cvouts.iter()).enumerate() {
                    assert_eq!(
                        no.value,
                        btc_val_to_sats(&co["value"]),
                        "{case_name} ({scope}): non_witness_utxo.outputs[{j}].value"
                    );
                    assert_eq!(
                        hex_encode(&no.script),
                        co["scriptPubKey"]["hex"].as_str().expect("hex"),
                        "{case_name} ({scope}): non_witness_utxo.outputs[{j}].script"
                    );
                }
            }
            (None, None) => {}
            (a, b) => {
                panic!("{case_name} ({scope}): non_witness_utxo presence mismatch: {a:?} vs {b:?}")
            }
        }

        // Track input sum when UTXO sources agree
        let nwu_out = inp
            .non_witness_utxo
            .as_ref()
            .and_then(|t| t.outputs.get(inp.prevout.vout as usize));
        if let (Some(n_txo), Some(w_txo)) = (nwu_out, inp.witness_utxo.as_ref()) {
            if n_txo != w_txo {
                funding_conflict = true;
            }
        }
        let in_val = nwu_out
            .map(|o| o.value)
            .or_else(|| inp.witness_utxo.as_ref().map(|o| o.value));
        input_sum_sats = match (input_sum_sats, in_val) {
            (Some(acc), Some(v)) => acc.checked_add(v),
            _ => None,
        };

        // SIGHASH_TYPE
        let core_sh = cin
            .get("sighash")
            .and_then(Value::as_str)
            .map(sighash_code_from_core);
        assert_eq!(
            inp.sighash, core_sh,
            "{case_name} ({scope}): sighash mismatch"
        );

        // TAP_INTERNAL_KEY & TAP_MERKLE_ROOT (both InputKey presence in `aegis-check`
        // and exact 32-byte value preserved on the wire)
        assert_eq!(
            inp.tap_internal_key.as_deref().map(hex_encode),
            cin.get("taproot_internal_key")
                .and_then(Value::as_str)
                .map(str::to_string),
            "{case_name} ({scope}): tap_internal_key"
        );
        assert_eq!(
            inp.keys.contains(&InputKey::TapMerkleRoot),
            cin.get("taproot_merkle_root").is_some(),
            "{case_name} ({scope}): tap_merkle_root presence"
        );
        assert_eq!(
            raw_merkle.as_ref().map(|m| hex_encode(m)),
            cin.get("taproot_merkle_root")
                .and_then(Value::as_str)
                .map(str::to_string),
            "{case_name} ({scope}): tap_merkle_root 32-byte value"
        );

        // BIP32 & Taproot derivations
        assert_derivations_match_core(case_name, &scope, &inp.derivations, cin);
    }

    // Outputs
    let mut output_sum_sats: u64 = 0;
    for (idx, ((out, cvout), cout)) in p
        .outputs
        .iter()
        .zip(core_vout.iter())
        .zip(core_outs.iter())
        .enumerate()
    {
        let scope = format!("output[{idx}]");
        assert_eq!(
            out.txout.value,
            btc_val_to_sats(&cvout["value"]),
            "{case_name} ({scope}): value"
        );
        output_sum_sats = output_sum_sats
            .checked_add(out.txout.value)
            .expect("output sum fits u64");

        let c_spk = &cvout["scriptPubKey"];
        assert_eq!(
            hex_encode(&out.txout.script),
            c_spk["hex"].as_str().expect("spk.hex"),
            "{case_name} ({scope}): script"
        );
        assert_eq!(
            address(Network::Regtest, &out.txout.script),
            c_spk.get("address").and_then(Value::as_str).map(str::to_string),
            "{case_name} ({scope}): regtest address parity"
        );

        assert_eq!(
            out.tap_internal_key.as_deref().map(hex_encode),
            cout.get("taproot_internal_key")
                .and_then(Value::as_str)
                .map(str::to_string),
            "{case_name} ({scope}): tap_internal_key"
        );
        assert_derivations_match_core(case_name, &scope, &out.derivations, cout);
    }

    let mut compared = Compared::default();

    // Fee parity (when funding does not intentionally conflict like p01_23)
    if !funding_conflict {
        if let (Some(in_sats), Some(core_fee_val)) = (input_sum_sats, core_dec.get("fee")) {
            let expected_fee = in_sats.checked_sub(output_sum_sats).expect("fee >= 0");
            assert_eq!(
                expected_fee,
                btc_val_to_sats(core_fee_val),
                "{case_name}: decodepsbt fee"
            );
            compared.decode_fee = 1;
            if let Some(ana_fee) = core_ana.get("fee") {
                assert_eq!(
                    expected_fee,
                    btc_val_to_sats(ana_fee),
                    "{case_name}: analyzepsbt fee"
                );
                compared.analyze_fee = 1;
            }
        }
    }

    // Virtual size parity (`nominal_vsize` vs Core `analyzepsbt.estimated_vsize`):
    // Core's `analyzepsbt` estimates 107 WU per unsigned P2WPKH input and 66 WU per
    // unsigned P2TR key-path input, matching `RulesSpec.lean`'s `nominalVsize`.
    if let (Some(kind), Some(est_vsize)) =
        (profile, core_ana.get("estimated_vsize").and_then(Value::as_u64))
    {
        assert_eq!(
            nominal_vsize(kind, p),
            est_vsize,
            "{case_name}: nominal_vsize vs Bitcoin Core analyzepsbt.estimated_vsize"
        );
        compared.vsize = 1;
    }
    compared
}

#[test]
fn core_29_0_decodepsbt_and_analyzepsbt_agree_on_every_valid_and_p01_case() {
    let corpus = load_corpus("core_29_0_differential.json");
    assert!(
        corpus["provenance"]["bitcoind_version"]
            .as_str()
            .expect("version")
            .contains("v29.0.0")
    );
    // The binaries that produced the corpus (README, Fixtures & Provenance).
    // Regenerating with any other build must update these on purpose.
    assert_eq!(
        corpus["provenance"]["bitcoind_sha256"].as_str(),
        Some("e91640d84f5dbaaa0934831dc21e9e72434cec57359cb83cb75b877a81bf2794")
    );
    assert_eq!(
        corpus["provenance"]["bitcoin_cli_sha256"].as_str(),
        Some("58df490e9c98e802c8165a88e794c0abcd8f9dcc8439a2b46eac62b2875fecbe")
    );

    let mut compared = Compared::default();
    let valid_cases = corpus["valid_cases"].as_array().expect("valid_cases");
    assert_eq!(valid_cases.len(), 9);
    for c in valid_cases {
        let name = c["name"].as_str().expect("name");
        let kind = match c["profile"].as_str().expect("profile") {
            "p2wpkh" => ScriptKind::P2wpkh,
            "p2tr" => ScriptKind::P2tr,
            other => panic!("unknown profile {other}"),
        };
        let raw = base64_decode(c["psbt_base64"].as_str().expect("b64")).expect("decode b64");
        let DecodeResult::Ok(p) = decode(&raw) else {
            panic!("{name}: expected DecodeResult::Ok");
        };
        compared += assert_psbt_agrees_with_core(
            name,
            Some(kind),
            &raw,
            &p,
            &c["core_decodepsbt"]["tx"],
            &c["core_decodepsbt"],
            &c["core_analyzepsbt"],
        );
    }

    let p01_cases = corpus["p01_cases"].as_array().expect("p01_cases");
    assert_eq!(p01_cases.len(), 32);
    let mut accepted_count = 0;
    for c in p01_cases {
        let id = c["id"].as_str().expect("id");
        let raw = base64_decode(c["psbt_base64"].as_str().expect("b64")).expect("decode b64");
        if c["core_accepted"].as_bool() == Some(true) {
            accepted_count += 1;
            let DecodeResult::Ok(p) = decode(&raw) else {
                panic!("{id}: expected DecodeResult::Ok");
            };
            compared += assert_psbt_agrees_with_core(
                id,
                Some(ScriptKind::P2wpkh),
                &raw,
                &p,
                &c["core_decodepsbt"]["tx"],
                &c["core_decodepsbt"],
                &c["core_analyzepsbt"],
            );
        } else {
            // p01_24: forged NON_WITNESS_UTXO whose txid mismatches prevout.txid.
            // Core 29.0 rejects at RPC decodepsbt time; aegis-check hashes the
            // forged transaction itself so rules::check REJECTs with PrevTxMismatch.
            assert_eq!(id, "p01_24");
            let DecodeResult::Ok(p) = decode(&raw) else {
                panic!("p01_24 decodes structurally so rules::check reports PrevTxMismatch");
            };
            let nwu = p.inputs[0].non_witness_utxo.as_ref().expect("forged nwu");
            assert_ne!(nwu.txid, p.inputs[0].prevout.txid);
        }
    }
    assert_eq!(accepted_count, 31);
    // 9 + 31 cases. p01_23's two funding records disagree, so it has no fee.
    assert_eq!(
        compared,
        Compared { decode_fee: 39, analyze_fee: 39, vsize: 40 },
        "values Core gave to compare"
    );
}

#[test]
fn core_29_0_and_aegis_check_both_reject_malformed_psbts() {
    let corpus = load_corpus("core_29_0_differential.json");
    let malformed = corpus["malformed_cases"].as_array().expect("malformed_cases");
    assert_eq!(malformed.len(), 6);

    assert_both_reject(malformed);
}

#[test]
fn core_32_1_agrees_on_every_key_type_in_psbt_v0_and_v2() {
    let corpus = load_corpus("core_32_1_psbt_fields.json");
    let provenance = &corpus["provenance"];
    assert!(provenance["bitcoind_version"]
        .as_str()
        .expect("version")
        .contains("v32.1.0"));
    assert_eq!(
        provenance["bitcoind_sha256"].as_str(),
        Some("424a8da90156996fead9284fc7c0e1e06736693da01c8b32389943564033d7ba")
    );
    assert_eq!(
        provenance["bitcoin_cli_sha256"].as_str(),
        Some("51ffaa65199f760b5838f87fd4a6e814908650d302effc0dd40c563018a9612b")
    );

    let mut compared = Compared::default();
    let cases = corpus["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 31);
    // Every key type seen, by account type and PSBT version.
    type Seen = (BTreeSet<GlobalKey>, BTreeSet<InputKey>, BTreeSet<OutputKey>);
    let mut seen: BTreeMap<(&str, u32), Seen> = BTreeMap::new();
    for c in cases {
        let name = c["name"].as_str().expect("name");
        let profile = c["profile"].as_str().expect("profile");
        let kind = match profile {
            "p2wpkh" => ScriptKind::P2wpkh,
            "p2tr" => ScriptKind::P2tr,
            other => panic!("unknown profile {other}"),
        };
        let raw = base64_decode(c["psbt_base64"].as_str().expect("b64")).expect("decode b64");
        let DecodeResult::Ok(p) = decode(&raw) else {
            panic!("{name}: expected DecodeResult::Ok");
        };
        let core_dec = &c["core_decodepsbt"];
        let core_tx = match p.psbt_version {
            0 => &core_dec["tx"],
            _ => &c["core_unsigned_tx"],
        };
        compared += assert_psbt_agrees_with_core(
            name,
            Some(kind),
            &raw,
            &p,
            core_tx,
            core_dec,
            &c["core_analyzepsbt"],
        );
        let s = seen.entry((profile, p.psbt_version)).or_default();
        s.0.extend(&p.global_keys);
        for i in &p.inputs {
            s.1.extend(&i.keys);
        }
        for o in &p.outputs {
            s.2.extend(&o.keys);
        }
    }

    // Core 32.1 gives no size for the four every-key-type cases, and none for
    // the anyone-can-pay and mixed-sighash cases.
    assert_eq!(
        compared,
        Compared { decode_fee: 31, analyze_fee: 31, vsize: 25 },
        "values Core gave to compare"
    );

    // Independent of Core's output: the corpus really holds every key type.
    for profile in ["p2wpkh", "p2tr"] {
        for version in [0, 2] {
            let (global, input, output) = &seen[&(profile, version)];
            assert_eq!(
                *global,
                every_global_key(version),
                "{profile} v{version}: global key types covered"
            );
            assert_eq!(
                *input,
                every_input_key(version),
                "{profile} v{version}: input key types covered"
            );
            assert_eq!(
                *output,
                every_output_key(version),
                "{profile} v{version}: output key types covered"
            );
        }
    }
}

fn every_global_key(version: u32) -> BTreeSet<GlobalKey> {
    use GlobalKey::*;
    let mut keys = BTreeSet::from([Xpub, Proprietary, Other(0x7c), Other(0x102)]);
    if version == 0 {
        keys.insert(UnsignedTx);
    } else {
        keys.extend([TxVersion, FallbackLocktime, InputCount, OutputCount, Version]);
        keys.extend([0, 1, 2, 4, 7].map(TxModifiable));
    }
    keys
}

fn every_input_key(version: u32) -> BTreeSet<InputKey> {
    use InputKey::*;
    let mut keys = BTreeSet::from([
        NonWitnessUtxo,
        WitnessUtxo,
        PartialSig,
        SighashType,
        RedeemScript,
        WitnessScript,
        Bip32Derivation,
        FinalScriptSig,
        FinalScriptWitness,
        TapKeySig,
        TapScriptSig,
        TapLeafScript,
        TapBip32Derivation,
        TapInternalKey,
        TapMerkleRoot,
        Proprietary,
    ]);
    keys.extend([0x0a, 0x0b, 0x0c, 0x0d, 0x1a, 0x1b, 0x1c, 0x7a, 0x100].map(Other));
    if version == 2 {
        keys.extend([
            PreviousTxid,
            OutputIndex,
            Sequence,
            RequiredTimeLocktime,
            RequiredHeightLocktime,
        ]);
    }
    keys
}

fn every_output_key(version: u32) -> BTreeSet<OutputKey> {
    use OutputKey::*;
    let mut keys = BTreeSet::from([
        RedeemScript,
        WitnessScript,
        Bip32Derivation,
        TapInternalKey,
        TapTree,
        TapBip32Derivation,
        Proprietary,
        Other(0x08),
        Other(0x7b),
        Other(0x101),
    ]);
    if version == 2 {
        keys.extend([Amount, Script]);
    }
    keys
}

#[test]
fn core_32_1_and_aegis_check_both_reject_malformed_psbt_v2() {
    let corpus = load_corpus("core_32_1_psbt_fields.json");
    let malformed = corpus["malformed_cases"].as_array().expect("malformed_cases");
    assert_eq!(malformed.len(), 9);
    assert_both_reject(malformed);
}

fn assert_both_reject(malformed: &[Value]) {
    for c in malformed {
        let name = c["name"].as_str().expect("name");
        let raw = base64_decode(c["psbt_base64"].as_str().expect("b64")).expect("b64");
        assert!(
            c["core_error"]
                .as_str()
                .is_some_and(|e| e.contains("TX decode failed")),
            "{name}: recorded Bitcoin Core decodepsbt must have rejected it"
        );
        match decode(&raw) {
            DecodeResult::Malformed(_) => {}
            other => panic!("{name}: expected DecodeResult::Malformed, got {other:?}"),
        }
    }
}

#[test]
fn hex_roundtrip_sanity() {
    assert_eq!(hex_decode("00ff10").expect("hex"), vec![0x00, 0xff, 0x10]);
}
