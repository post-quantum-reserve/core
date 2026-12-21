//! Differential tests against Bitcoin Core `v29.0.0` `decodepsbt` and
//! `analyzepsbt` (`aegis/phone-verifier.md` §11 phase 1 exit & `aegis/roadmap.md`
//! §1 piece 9).
//!
//! Replays recorded Bitcoin Core 29.0 oracle output (from
//! `scripts/gen_core_fixtures.py`, run against a local `bitcoind` v29.0.0
//! whose binary SHA-256 is recorded in the corpus; Core is not re-run here)
//! and compares the PSBT fields `aegis-check` decodes with it across P2WPKH
//! (BIP 84) and P2TR key-path (BIP 86) PSBTs, all 32 P01 byte fixtures, and
//! malformed PSBTs. The PSBT v2 test is a local v0 -> v2 round trip checked
//! against Core's decoding of the v0 original: Core never sees the v2 bytes.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use aegis_check::address::{address, Network};
use aegis_check::psbt::{decode, DecodeResult};
use aegis_check::rules::{
    nominal_vsize, Derivation, GlobalKey, InputKey, KeyOrigin, OutputKey, Psbt, ScriptKind, TxOut,
};
use aegis_check::tx;
use aegis_cli::codec::{
    base64_decode, format_display_txid, hex_decode, hex_encode, parse_bip32_path,
};
use serde_json::Value;

fn load_corpus() -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join("core_29_0_differential.json");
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
        "{case_name} ({scope}): BIP32_DERIVATION mismatch with Bitcoin Core 29.0"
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
        "{case_name} ({scope}): TAP_BIP32_DERIVATION mismatch with Bitcoin Core 29.0"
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

fn assert_psbt_agrees_with_core(
    case_name: &str,
    profile: Option<ScriptKind>,
    raw_psbt: &[u8],
    p: &Psbt,
    core_dec: &Value,
    core_ana: &Value,
) {
    // Global PSBT & unsigned transaction header fields
    if p.psbt_version == 0 {
        assert_eq!(
            core_dec["psbt_version"].as_u64(),
            Some(0),
            "{case_name}: psbt_version"
        );
    }
    let core_tx = &core_dec["tx"];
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

    // Fee parity (when funding does not intentionally conflict like p01_23)
    if !funding_conflict {
        if let (Some(in_sats), Some(core_fee_val)) = (input_sum_sats, core_dec.get("fee")) {
            let expected_fee = in_sats.checked_sub(output_sum_sats).expect("fee >= 0");
            assert_eq!(
                expected_fee,
                btc_val_to_sats(core_fee_val),
                "{case_name}: decodepsbt fee"
            );
            if let Some(ana_fee) = core_ana.get("fee") {
                assert_eq!(
                    expected_fee,
                    btc_val_to_sats(ana_fee),
                    "{case_name}: analyzepsbt fee"
                );
            }
        }
    }

    // Virtual size parity (`nominal_vsize` vs Core 29.0 `analyzepsbt.estimated_vsize`):
    // Core's `analyzepsbt` estimates 107 WU per unsigned P2WPKH input and 66 WU per
    // unsigned P2TR key-path input, matching `RulesSpec.lean`'s `nominalVsize`.
    if let (Some(kind), Some(est_vsize)) =
        (profile, core_ana.get("estimated_vsize").and_then(Value::as_u64))
    {
        assert_eq!(
            nominal_vsize(kind, p),
            est_vsize,
            "{case_name}: nominal_vsize vs Bitcoin Core 29.0 analyzepsbt.estimated_vsize"
        );
    }
}

#[test]
fn core_29_0_decodepsbt_and_analyzepsbt_agree_on_every_valid_and_p01_case() {
    let corpus = load_corpus();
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
        assert_psbt_agrees_with_core(
            name,
            Some(kind),
            &raw,
            &p,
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
            assert_psbt_agrees_with_core(
                id,
                Some(ScriptKind::P2wpkh),
                &raw,
                &p,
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
}

#[test]
fn core_29_0_and_aegis_check_both_reject_malformed_psbts() {
    let corpus = load_corpus();
    let malformed = corpus["malformed_cases"].as_array().expect("malformed_cases");
    assert_eq!(malformed.len(), 6);

    for c in malformed {
        let name = c["name"].as_str().expect("name");
        let raw = base64_decode(c["psbt_base64"].as_str().expect("b64")).expect("b64");
        assert!(
            c["core_error"]
                .as_str()
                .is_some_and(|e| e.contains("TX decode failed")),
            "{name}: recorded Bitcoin Core 29.0 decodepsbt must have rejected it"
        );
        match decode(&raw) {
            DecodeResult::Malformed(_) => {}
            other => panic!("{name}: expected DecodeResult::Malformed, got {other:?}"),
        }
    }
}

fn write_kv(buf: &mut Vec<u8>, key_type: u64, key_data: &[u8], val: &[u8]) {
    let mut k = Vec::new();
    tx::write_compact(&mut k, key_type);
    k.extend_from_slice(key_data);
    tx::write_var_bytes(buf, &k);
    tx::write_var_bytes(buf, val);
}

fn ser_origin(o: &KeyOrigin) -> Vec<u8> {
    let mut v = o.fingerprint.to_vec();
    for step in &o.path {
        v.extend_from_slice(&step.to_le_bytes());
    }
    v
}

fn ser_tap_deriv(d: &Derivation) -> Vec<u8> {
    let mut v = Vec::new();
    tx::write_compact(&mut v, d.leaf_hashes.len() as u64);
    for lh in &d.leaf_hashes {
        v.extend_from_slice(lh);
    }
    v.extend(ser_origin(&d.origin));
    v
}

fn ser_txout(t: &TxOut) -> Vec<u8> {
    let mut v = Vec::new();
    tx::write_txout(&mut v, t);
    v
}

/// Re-encode a decoded PSBT v0 as a BIP 370 PSBT v2 (carrying the original raw
/// `NON_WITNESS_UTXO` and `TAP_MERKLE_ROOT` bytes where present) so PSBT v2
/// decoding is checked against Bitcoin Core 29.0's v0 oracle on the exact same
/// transactions.
fn encode_as_psbt_v2(p: &Psbt, raw_v0: &[u8]) -> Vec<u8> {
    let nwu_txs = aegis_check::psbt::non_witness_utxos(raw_v0).expect("v0 nwu");
    let merkle_roots = extract_tap_merkle_roots(raw_v0, p.inputs.len());
    let mut out = b"psbt\xff".to_vec();

    // Global v2 fields: TX_VERSION (0x02), FALLBACK_LOCKTIME (0x03),
    // INPUT_COUNT (0x04), OUTPUT_COUNT (0x05), VERSION = 2 (0xfb)
    write_kv(&mut out, 0x02, &[], &p.tx_version.to_le_bytes());
    write_kv(&mut out, 0x03, &[], &p.locktime.to_le_bytes());
    let mut in_cnt = Vec::new();
    tx::write_compact(&mut in_cnt, p.inputs.len() as u64);
    write_kv(&mut out, 0x04, &[], &in_cnt);
    let mut out_cnt = Vec::new();
    tx::write_compact(&mut out_cnt, p.outputs.len() as u64);
    write_kv(&mut out, 0x05, &[], &out_cnt);
    write_kv(&mut out, 0xfb, &[], &2u32.to_le_bytes());
    out.push(0x00);

    for ((inp, maybe_nwu), maybe_merkle) in p
        .inputs
        .iter()
        .zip(nwu_txs.iter())
        .zip(merkle_roots.iter())
    {
        if let Some(prev_tx) = maybe_nwu {
            write_kv(&mut out, 0x00, &[], &prev_tx.serialize());
        }
        if let Some(wu) = &inp.witness_utxo {
            write_kv(&mut out, 0x01, &[], &ser_txout(wu));
        }
        if let Some(sh) = inp.sighash {
            write_kv(&mut out, 0x03, &[], &sh.to_le_bytes());
        }
        for d in inp.derivations.iter().filter(|d| !d.tap) {
            write_kv(&mut out, 0x06, &d.origin.key, &ser_origin(&d.origin));
        }
        // Required BIP 370 input fields: PREVIOUS_TXID (0x0e), OUTPUT_INDEX (0x0f), SEQUENCE (0x10)
        write_kv(&mut out, 0x0e, &[], &inp.prevout.txid);
        write_kv(&mut out, 0x0f, &[], &inp.prevout.vout.to_le_bytes());
        write_kv(&mut out, 0x10, &[], &inp.sequence.to_le_bytes());
        for d in inp.derivations.iter().filter(|d| d.tap) {
            write_kv(&mut out, 0x16, &d.origin.key, &ser_tap_deriv(d));
        }
        if let Some(ik) = &inp.tap_internal_key {
            write_kv(&mut out, 0x17, &[], ik);
        }
        if inp.keys.contains(&InputKey::TapMerkleRoot) {
            let mr = maybe_merkle.as_ref().expect("TAP_MERKLE_ROOT bytes");
            write_kv(&mut out, 0x18, &[], mr);
        }
        out.push(0x00);
    }

    for o in &p.outputs {
        for d in o.derivations.iter().filter(|d| !d.tap) {
            write_kv(&mut out, 0x02, &d.origin.key, &ser_origin(&d.origin));
        }
        // Required BIP 370 output fields: AMOUNT (0x03), SCRIPT (0x04)
        write_kv(&mut out, 0x03, &[], &o.txout.value.to_le_bytes());
        write_kv(&mut out, 0x04, &[], &o.txout.script);
        if let Some(ik) = &o.tap_internal_key {
            write_kv(&mut out, 0x05, &[], ik);
        }
        for d in o.derivations.iter().filter(|d| d.tap) {
            write_kv(&mut out, 0x07, &d.origin.key, &ser_tap_deriv(d));
        }
        out.push(0x00);
    }
    out
}

#[test]
fn psbt_v2_round_trip_of_core_vectors_decodes_to_the_same_fields() {
    let corpus = load_corpus();
    for c in corpus["valid_cases"].as_array().expect("valid_cases") {
        let name = c["name"].as_str().expect("name");
        let kind = match c["profile"].as_str().expect("profile") {
            "p2wpkh" => ScriptKind::P2wpkh,
            "p2tr" => ScriptKind::P2tr,
            other => panic!("unknown profile {other}"),
        };
        let raw_v0 = base64_decode(c["psbt_base64"].as_str().expect("b64")).expect("b64");
        let DecodeResult::Ok(p_v0) = decode(&raw_v0) else {
            panic!("{name}: decode v0");
        };
        let raw_v2 = encode_as_psbt_v2(&p_v0, &raw_v0);
        let DecodeResult::Ok(p_v2) = decode(&raw_v2) else {
            panic!("{name}: decode v2");
        };
        assert_eq!(p_v2.psbt_version, 2);
        assert!(p_v2.global_keys.contains(&GlobalKey::Version));
        assert!(p_v2.outputs[0].keys.contains(&OutputKey::Amount));
        assert!(p_v2.outputs[0].keys.contains(&OutputKey::Script));

        assert_psbt_agrees_with_core(
            &format!("{name}_as_psbt_v2"),
            Some(kind),
            &raw_v2,
            &p_v2,
            &c["core_decodepsbt"],
            &c["core_analyzepsbt"],
        );
    }
}

#[test]
fn hex_roundtrip_sanity() {
    assert_eq!(hex_decode("00ff10").expect("hex"), vec![0x00, 0xff, 0x10]);
}
