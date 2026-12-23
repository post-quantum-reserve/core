//! Boundary and field-arm coverage for the byte-level PSBT and transaction
//! readers (`crates/aegis-check/src/psbt.rs`, `crates/aegis-check/src/tx.rs`).
//!
//! Every expected value below comes from BIPs 141, 144, 174, 370 and 371,
//! Bitcoin Core's transaction serialization rules, or `aegis/phone-verifier.md`,
//! using only published BIP test keys and hand-built wire serializations.

use aegis_check::psbt::{decode, DecodeResult, Malformed, Map};
use aegis_check::rules::{Derivation, GlobalKey, InputKey, KeyOrigin, OutPoint, OutputKey, TxOut};
use aegis_check::tx::{self, ParseError, Reader};

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// BIP 84 test vector (CC0-1.0): the compressed public key at account 0, external 0/0.
/// The fingerprint `73c5da0a` is not in the BIP; it is derived from its test mnemonic.
const BIP84_PUBKEY_0_0_HEX: &str =
    "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c";
const BIP84_FINGERPRINT: [u8; 4] = [0x73, 0xc5, 0xda, 0x0a];

/// Published BIP 371 test vector x-only internal key (32 bytes) and control-block
/// internal key (BIP 371, BSD-2-Clause).
const BIP371_INTERNAL_KEY_HEX: &str =
    "fe349064c98d6e2a853fa3c9b12bd8b304a19c195c60efa7ee2393046d3fa232";
const BIP371_CONTROL_INTERNAL_KEY_HEX: &str =
    "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

/// Published BIP 174 test vector 1 outpoint txid (internal byte order) and P2WPKH
/// scriptPubKey `00147b3a00bfdc14d27795c2b74901d09da6ef133579` (BIP 174, BSD-2-Clause).
const BIP174_PREV_TXID_HEX: &str =
    "9dfc6628c26c5899fe1bd3dc338665bfd55d7ada10f6220973df2d386dec1276";
const BIP174_P2WPKH_SCRIPT_HEX: &str = "00147b3a00bfdc14d27795c2b74901d09da6ef133579";

fn write_record(out: &mut Vec<u8>, key_type: u64, key_data: &[u8], value: &[u8]) {
    let mut key = Vec::new();
    tx::write_compact(&mut key, key_type);
    key.extend_from_slice(key_data);
    tx::write_var_bytes(out, &key);
    tx::write_var_bytes(out, value);
}

/// Build a 1-input, 1-output PSBT v0 by hand from BIP 174 wire rules:
/// magic `70736274ff`, global `PSBT_GLOBAL_UNSIGNED_TX` (0x00) plus `extra_globals`,
/// `0x00`, one input map (`input_records`, `0x00`), and one output map
/// (`output_records`, `0x00`).
fn build_v0_psbt(
    extra_globals: &[(u64, &[u8], &[u8])],
    input_records: &[(u64, &[u8], &[u8])],
    output_records: &[(u64, &[u8], &[u8])],
) -> Vec<u8> {
    let prev_txid: [u8; 32] = hex(BIP174_PREV_TXID_HEX).try_into().unwrap();
    let out_script = hex(BIP174_P2WPKH_SCRIPT_HEX);

    // Unsigned transaction serialization (BIP 174 / Bitcoin Core):
    // version = 2 (4B LE), vin count = 1, prevout (32B + vout 1 as 4B LE),
    // empty scriptSig (0x00), sequence 0xffffffff (4B LE),
    // vout count = 1, value = 500_000_000 sats (8B LE), scriptPubKey, locktime = 0.
    let mut utx = Vec::new();
    utx.extend_from_slice(&2u32.to_le_bytes());
    utx.push(0x01);
    utx.extend_from_slice(&prev_txid);
    utx.extend_from_slice(&1u32.to_le_bytes());
    utx.push(0x00);
    utx.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    utx.push(0x01);
    utx.extend_from_slice(&500_000_000u64.to_le_bytes());
    tx::write_var_bytes(&mut utx, &out_script);
    utx.extend_from_slice(&0u32.to_le_bytes());

    let mut psbt = b"psbt\xff".to_vec();
    write_record(&mut psbt, 0x00, &[], &utx);
    for &(kt, kd, val) in extra_globals {
        write_record(&mut psbt, kt, kd, val);
    }
    psbt.push(0x00);

    for &(kt, kd, val) in input_records {
        write_record(&mut psbt, kt, kd, val);
    }
    psbt.push(0x00);

    for &(kt, kd, val) in output_records {
        write_record(&mut psbt, kt, kd, val);
    }
    psbt.push(0x00);
    psbt
}

/// Build a 1-input, 1-output PSBT v2 by hand from BIP 370 wire rules:
/// global `PSBT_GLOBAL_VERSION` = 2 (0xfb), `PSBT_GLOBAL_TX_VERSION` = 2 (0x02),
/// `PSBT_GLOBAL_INPUT_COUNT` = 1 (0x04), `PSBT_GLOBAL_OUTPUT_COUNT` = 1 (0x05);
/// input `PSBT_IN_PREVIOUS_TXID` (0x0e), `PSBT_IN_OUTPUT_INDEX` = 1 (0x0f), plus
/// `extra_input_records`; output `PSBT_OUT_AMOUNT` = `out_amount_i64` (0x03, 8-byte
/// signed LE int64) and `PSBT_OUT_SCRIPT` (0x04), plus `extra_output_records`.
fn build_v2_psbt(
    extra_input_records: &[(u64, &[u8], &[u8])],
    out_amount_i64: i64,
    extra_output_records: &[(u64, &[u8], &[u8])],
) -> Vec<u8> {
    let prev_txid = hex(BIP174_PREV_TXID_HEX);
    let out_script = hex(BIP174_P2WPKH_SCRIPT_HEX);

    let mut psbt = b"psbt\xff".to_vec();
    write_record(&mut psbt, 0x02, &[], &2u32.to_le_bytes());
    write_record(&mut psbt, 0x04, &[], &[0x01]);
    write_record(&mut psbt, 0x05, &[], &[0x01]);
    write_record(&mut psbt, 0xfb, &[], &2u32.to_le_bytes());
    psbt.push(0x00);

    write_record(&mut psbt, 0x0e, &[], &prev_txid);
    write_record(&mut psbt, 0x0f, &[], &1u32.to_le_bytes());
    for &(kt, kd, val) in extra_input_records {
        write_record(&mut psbt, kt, kd, val);
    }
    psbt.push(0x00);

    write_record(&mut psbt, 0x03, &[], &out_amount_i64.to_le_bytes());
    write_record(&mut psbt, 0x04, &[], &out_script);
    for &(kt, kd, val) in extra_output_records {
        write_record(&mut psbt, kt, kd, val);
    }
    psbt.push(0x00);
    psbt
}

/// BIP 174 / BIP 371 key-origin value format: `<4-byte master fingerprint> <32-bit LE path>*`.
///
/// The value byte length must be at least 4 (the master fingerprint) and a multiple
/// of 4:
/// - 0 bytes (`0 < 4`, `0 % 4 == 0`) MUST be rejected as `BadField` (BIP 174 requires
///   the 4-byte master fingerprint; `0` is a multiple of 4, so checking only `< 4 && !%4`
///   would let 0 through and panic slicing `&v[..4]`).
/// - 3 bytes (`n - 1` around 4) MUST be rejected as `BadField`.
/// - 4 bytes (`n = 4`: master fingerprint alone, master key depth 0, empty path) MUST
///   decode to `path = []`.
/// - 5 bytes (`n + 1` around 4: not a multiple of 4) MUST be rejected as `BadField`.
/// - 8 bytes (`4 + 4`: fingerprint plus one child index) MUST decode to a 1-element path.
#[test]
fn key_origin_length_limits_across_bip32_and_tap_derivations() {
    let pubkey = hex(BIP84_PUBKEY_0_0_HEX);
    let xonly = hex(BIP371_INTERNAL_KEY_HEX);

    // 0 bytes (empty origin value): 0 % 4 == 0, < 4. Must be refused, never panic.
    let psbt_empty = build_v0_psbt(&[], &[(0x06, &pubkey, &[])], &[]);
    assert_eq!(
        decode(&psbt_empty),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x06))
    );

    // Also verify empty origin after CompactSize 0 leaf hashes in TAP_BIP32_DERIVATION (0x16):
    // value = [0x00] leaves `rest = &[]` (len 0).
    let psbt_tap_empty_origin = build_v0_psbt(&[], &[(0x16, &xonly, &[0x00])], &[]);
    assert_eq!(
        decode(&psbt_tap_empty_origin),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x16))
    );

    // 3 bytes (n - 1 around 4): refused.
    let psbt_len3 = build_v0_psbt(&[], &[(0x06, &pubkey, &BIP84_FINGERPRINT[..3])], &[]);
    assert_eq!(
        decode(&psbt_len3),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x06))
    );

    // 4 bytes (n = 4): valid master-key origin (4-byte fingerprint, 0 path steps).
    let psbt_len4 = build_v0_psbt(&[], &[(0x06, &pubkey, &BIP84_FINGERPRINT)], &[]);
    let DecodeResult::Ok(decoded4) = decode(&psbt_len4) else {
        panic!("4-byte master fingerprint origin is valid under BIP 174");
    };
    assert_eq!(
        decoded4.inputs[0].derivations,
        vec![Derivation {
            origin: KeyOrigin {
                key: pubkey.clone(),
                fingerprint: BIP84_FINGERPRINT,
                path: vec![],
            },
            tap: false,
            leaf_hashes: vec![],
        }]
    );

    // 5 bytes (n + 1 around 4, >= 4 but not a multiple of 4): refused.
    let mut five = BIP84_FINGERPRINT.to_vec();
    five.push(0x00);
    let psbt_len5 = build_v0_psbt(&[], &[(0x06, &pubkey, &five)], &[]);
    assert_eq!(
        decode(&psbt_len5),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x06))
    );

    // 7 bytes (8 - 1) and 9 bytes (8 + 1): refused; 8 bytes: accepted with 1 path step.
    let mut eight = BIP84_FINGERPRINT.to_vec();
    eight.extend_from_slice(&(0x8000_0054u32).to_le_bytes()); // 84'
    let psbt_len7 = build_v0_psbt(&[], &[(0x06, &pubkey, &eight[..7])], &[]);
    assert_eq!(
        decode(&psbt_len7),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x06))
    );

    let psbt_len8 = build_v0_psbt(&[], &[(0x06, &pubkey, &eight)], &[]);
    let DecodeResult::Ok(decoded8) = decode(&psbt_len8) else {
        panic!("8-byte origin (fingerprint + 1 index) is valid under BIP 174");
    };
    assert_eq!(
        decoded8.inputs[0].derivations[0].origin.path,
        vec![0x8000_0054]
    );

    let mut nine = eight;
    nine.push(0x01);
    let psbt_len9 = build_v0_psbt(&[], &[(0x06, &pubkey, &nine)], &[]);
    assert_eq!(
        decode(&psbt_len9),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x06))
    );
}

/// BIP 174 `PSBT_IN_WITNESS_UTXO` (0x01) serializes a Bitcoin `CTxOut` whose 8-byte
/// amount is a signed 64-bit integer (`CAmount` in Bitcoin Core: valid non-negative
/// wire amounts start at 0 satoshis, while negative `int64` values `< 0` are invalid).
///
/// Tests `n - 1` (`-1` i64 = `0xffff_ffff_ffff_ffff`), `n` (`0` sats), and `n + 1`
/// (`1` sat), plus trailing bytes after the scriptPubKey.
#[test]
fn witness_utxo_amount_zero_boundary_and_trailing_bytes() {
    let script = hex(BIP174_P2WPKH_SCRIPT_HEX);
    let make_txout_bytes = |amount: i64, trailing: &[u8]| {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(amount as u64).to_le_bytes());
        tx::write_var_bytes(&mut buf, &script);
        buf.extend_from_slice(trailing);
        buf
    };

    // n - 1: -1 satoshi (0xffffffffffffffff) -> Malformed::BadField(Map::Input, 0x01).
    let neg_one = make_txout_bytes(-1, &[]);
    assert_eq!(
        decode(&build_v0_psbt(&[], &[(0x01, &[], &neg_one)], &[])),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x01))
    );

    // i64::MIN (-9_223_372_036_854_775_808 = 0x8000_0000_0000_0000) -> Malformed.
    let min_i64 = make_txout_bytes(i64::MIN, &[]);
    assert_eq!(
        decode(&build_v0_psbt(&[], &[(0x01, &[], &min_i64)], &[])),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x01))
    );

    // n = 0: 0 satoshis is a non-negative int64 -> decodes with value == 0.
    let zero = make_txout_bytes(0, &[]);
    let DecodeResult::Ok(p0) = decode(&build_v0_psbt(&[], &[(0x01, &[], &zero)], &[])) else {
        panic!("0-satoshi WITNESS_UTXO is structurally well-formed under BIP 174");
    };
    assert_eq!(
        p0.inputs[0].witness_utxo,
        Some(TxOut {
            value: 0,
            script: script.clone(),
        })
    );

    // n + 1: 1 satoshi -> decodes with value == 1.
    let one = make_txout_bytes(1, &[]);
    let DecodeResult::Ok(p1) = decode(&build_v0_psbt(&[], &[(0x01, &[], &one)], &[])) else {
        panic!("1-satoshi WITNESS_UTXO must decode");
    };
    assert_eq!(
        p1.inputs[0].witness_utxo,
        Some(TxOut {
            value: 1,
            script: script.clone(),
        })
    );

    // Trailing byte inside WITNESS_UTXO value -> Malformed::BadField(Map::Input, 0x01).
    let trailing = make_txout_bytes(0, &[0x00]);
    assert_eq!(
        decode(&build_v0_psbt(&[], &[(0x01, &[], &trailing)], &[])),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x01))
    );
}

/// BIP 370 `PSBT_OUT_AMOUNT` (0x03 in output map) is a 64-bit signed little-endian
/// integer; negative values are malformed, while 0 (e.g. an `OP_RETURN` output) and
/// positive values are valid wire encodings.
///
/// Tests `n - 1` (`-1`), `n` (`0`), and `n + 1` (`1`), plus wrong byte lengths (7 and 9).
#[test]
fn v2_output_amount_signed_zero_boundary_and_length() {
    let out_script = hex(BIP174_P2WPKH_SCRIPT_HEX);

    // n - 1: -1 -> Malformed::BadField(Map::Output, 0x03).
    assert_eq!(
        decode(&build_v2_psbt(&[], -1, &[])),
        DecodeResult::Malformed(Malformed::BadField(Map::Output, 0x03))
    );

    // i64::MIN -> Malformed::BadField(Map::Output, 0x03).
    assert_eq!(
        decode(&build_v2_psbt(&[], i64::MIN, &[])),
        DecodeResult::Malformed(Malformed::BadField(Map::Output, 0x03))
    );

    // n = 0: 0 satoshis -> decodes to TxOut { value: 0, .. }.
    let DecodeResult::Ok(p0) = decode(&build_v2_psbt(&[], 0, &[])) else {
        panic!("PSBT v2 output with PSBT_OUT_AMOUNT = 0 is valid under BIP 370");
    };
    assert_eq!(
        p0.outputs[0].txout,
        TxOut {
            value: 0,
            script: out_script.clone(),
        }
    );

    // n + 1: 1 satoshi -> decodes to TxOut { value: 1, .. }.
    let DecodeResult::Ok(p1) = decode(&build_v2_psbt(&[], 1, &[])) else {
        panic!("PSBT v2 output with PSBT_OUT_AMOUNT = 1 is valid under BIP 370");
    };
    assert_eq!(
        p1.outputs[0].txout,
        TxOut {
            value: 1,
            script: out_script,
        }
    );

    // Wrong value lengths for PSBT_OUT_AMOUNT (7 bytes = 8 - 1, 9 bytes = 8 + 1) in v0
    // (where output_map still validates known field shapes): both BadField(Output, 0x03).
    assert_eq!(
        decode(&build_v0_psbt(&[], &[], &[(0x03, &[], &[0u8; 7])])),
        DecodeResult::Malformed(Malformed::BadField(Map::Output, 0x03))
    );
    assert_eq!(
        decode(&build_v0_psbt(&[], &[], &[(0x03, &[], &[0u8; 9])])),
        DecodeResult::Malformed(Malformed::BadField(Map::Output, 0x03))
    );
}

/// BIP 174 / BIP 371 input and output script key types must map to their distinct
/// `InputKey` and `OutputKey` variants (and reject non-empty key data):
/// - Input:
///   - `0x04` -> `InputKey::RedeemScript` (`PSBT_IN_REDEEM_SCRIPT`, BIP 174)
///   - `0x05` -> `InputKey::WitnessScript` (`PSBT_IN_WITNESS_SCRIPT`, BIP 174)
///   - `0x07` -> `InputKey::FinalScriptSig` (`PSBT_IN_FINAL_SCRIPTSIG`, BIP 174)
///   - `0x08` -> `InputKey::FinalScriptWitness` (`PSBT_IN_FINAL_SCRIPTWITNESS`, BIP 174)
/// - Output:
///   - `0x00` -> `OutputKey::RedeemScript` (`PSBT_OUT_REDEEM_SCRIPT`, BIP 174)
///   - `0x01` -> `OutputKey::WitnessScript` (`PSBT_OUT_WITNESS_SCRIPT`, BIP 174)
///   - `0x06` -> `OutputKey::TapTree` (`PSBT_OUT_TAP_TREE`, BIP 371)
#[test]
fn input_and_output_script_key_arms_map_to_distinct_variants() {
    let sample_script = hex(BIP174_P2WPKH_SCRIPT_HEX);

    for (raw_type, expected_in_key) in [
        (0x04u64, InputKey::RedeemScript),
        (0x05u64, InputKey::WitnessScript),
        (0x07u64, InputKey::FinalScriptSig),
        (0x08u64, InputKey::FinalScriptWitness),
    ] {
        let psbt = build_v0_psbt(&[], &[(raw_type, &[], &sample_script)], &[]);
        let DecodeResult::Ok(p) = decode(&psbt) else {
            panic!("valid BIP 174 input key 0x{raw_type:02x} must decode");
        };
        assert_eq!(p.inputs[0].keys, vec![expected_in_key]);

        // Non-empty key_data is forbidden by BIP 174 for each of these key types.
        let bad = build_v0_psbt(&[], &[(raw_type, &[0x00], &sample_script)], &[]);
        assert_eq!(
            decode(&bad),
            DecodeResult::Malformed(Malformed::BadField(Map::Input, raw_type))
        );
    }

    for (raw_type, expected_out_key) in [
        (0x00u64, OutputKey::RedeemScript),
        (0x01u64, OutputKey::WitnessScript),
        (0x06u64, OutputKey::TapTree),
    ] {
        let psbt = build_v0_psbt(&[], &[], &[(raw_type, &[], &sample_script)]);
        let DecodeResult::Ok(p) = decode(&psbt) else {
            panic!("valid BIP 174/371 output key 0x{raw_type:02x} must decode");
        };
        assert_eq!(p.outputs[0].keys, vec![expected_out_key]);

        // Non-empty key_data is forbidden by BIP 174 / BIP 371 for each of these key types.
        let bad = build_v0_psbt(&[], &[], &[(raw_type, &[0x00], &sample_script)]);
        assert_eq!(
            decode(&bad),
            DecodeResult::Malformed(Malformed::BadField(Map::Output, raw_type))
        );
    }

    // All four input keys together and all three output keys together preserve order
    // and never collapse onto the wildcard arm (`FinalScriptWitness` / `TapTree`).
    let all = build_v0_psbt(
        &[],
        &[
            (0x04, &[], &sample_script),
            (0x05, &[], &sample_script),
            (0x07, &[], &sample_script),
            (0x08, &[], &sample_script),
        ],
        &[
            (0x00, &[], &sample_script),
            (0x01, &[], &sample_script),
            (0x06, &[], &sample_script),
        ],
    );
    let DecodeResult::Ok(p_all) = decode(&all) else {
        panic!("combined script keys must decode");
    };
    assert_eq!(
        p_all.inputs[0].keys,
        vec![
            InputKey::RedeemScript,
            InputKey::WitnessScript,
            InputKey::FinalScriptSig,
            InputKey::FinalScriptWitness,
        ]
    );
    assert_eq!(
        p_all.outputs[0].keys,
        vec![
            OutputKey::RedeemScript,
            OutputKey::WitnessScript,
            OutputKey::TapTree,
        ]
    );
}

/// BIP 370 locktime threshold `500_000_000`:
/// - `PSBT_IN_REQUIRED_TIME_LOCKTIME` (0x11): 32-bit unsigned LE integer `>= 500_000_000`.
///   - `499_999_999` (`n - 1`) -> `Malformed::BadField(Map::Input, 0x11)`
///   - `500_000_000` (`n`) -> valid, transaction locktime = `500_000_000`
///   - `500_000_001` (`n + 1`) -> valid, transaction locktime = `500_000_001`
/// - `PSBT_IN_REQUIRED_HEIGHT_LOCKTIME` (0x12): 32-bit unsigned LE integer `0 < lt < 500_000_000`.
///   - `0` -> `Malformed::BadField(Map::Input, 0x12)`
///   - `1` -> valid, transaction locktime = `1`
///   - `499_999_999` (`n - 1`) -> valid, transaction locktime = `499_999_999`
///   - `500_000_000` (`n`) -> `Malformed::BadField(Map::Input, 0x12)`
///   - `500_000_001` (`n + 1`) -> `Malformed::BadField(Map::Input, 0x12)`
#[test]
fn v2_required_time_and_height_locktime_exact_boundaries() {
    // PSBT_IN_REQUIRED_TIME_LOCKTIME (0x11) around 500_000_000.
    let time_n_minus_1 = 499_999_999u32.to_le_bytes();
    assert_eq!(
        decode(&build_v2_psbt(&[(0x11, &[], &time_n_minus_1)], 50_000, &[])),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x11))
    );

    for valid_time in [500_000_000u32, 500_000_001u32] {
        let bytes = valid_time.to_le_bytes();
        let DecodeResult::Ok(p) = decode(&build_v2_psbt(&[(0x11, &[], &bytes)], 50_000, &[]))
        else {
            panic!("PSBT_IN_REQUIRED_TIME_LOCKTIME = {valid_time} is valid under BIP 370");
        };
        assert_eq!(p.locktime, valid_time);
        assert!(p.inputs[0].keys.contains(&InputKey::RequiredTimeLocktime));
    }

    // PSBT_IN_REQUIRED_HEIGHT_LOCKTIME (0x12) around 0 and 500_000_000.
    let height_zero = 0u32.to_le_bytes();
    assert_eq!(
        decode(&build_v2_psbt(&[(0x12, &[], &height_zero)], 50_000, &[])),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x12))
    );

    for valid_height in [1u32, 499_999_999u32] {
        let bytes = valid_height.to_le_bytes();
        let DecodeResult::Ok(p) = decode(&build_v2_psbt(&[(0x12, &[], &bytes)], 50_000, &[]))
        else {
            panic!("PSBT_IN_REQUIRED_HEIGHT_LOCKTIME = {valid_height} is valid under BIP 370");
        };
        assert_eq!(p.locktime, valid_height);
        assert!(p.inputs[0].keys.contains(&InputKey::RequiredHeightLocktime));
    }

    for bad_height in [500_000_000u32, 500_000_001u32] {
        let bytes = bad_height.to_le_bytes();
        assert_eq!(
            decode(&build_v2_psbt(&[(0x12, &[], &bytes)], 50_000, &[])),
            DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x12))
        );
    }
}

/// BIP 341 / BIP 371 `PSBT_IN_TAP_LEAF_SCRIPT` (0x15):
/// The key data is a Taproot control block:
///   `<1-byte leaf_version | parity> <32-byte internal key> <32-byte merkle path node>^m`
/// where BIP 341 bounds the Taproot Merkle tree depth `m` to `0 <= m <= 128`, so
/// valid control block byte lengths are `33 + 32 * m` for `m in 0..=128`
/// (`33` bytes minimum, `33 + 32 * 128 = 4129` bytes maximum).
///
/// Hand arithmetic for the boundaries:
/// - `m = 0`: `33 + 32 * 0 = 33` bytes (valid); `32` (`33 - 1`) and `34` (`33 + 1`) invalid.
/// - `m = 127`: `33 + 32 * 127 = 33 + 4064 = 4097` bytes (valid).
///   Note: `(4097 + 33) / 32 = 4130 / 32 = 129 > 128`, so `m = 127` also distinguishes
///   `(n - 33) / 32` from `(n + 33) / 32`.
/// - `m = 128`: `33 + 32 * 128 = 33 + 4096 = 4129` bytes (valid maximum).
///   `4128` (`4129 - 1`) and `4130` (`4129 + 1`) are not `33 + 32 * m` -> invalid.
/// - `m = 129`: `33 + 32 * 129 = 33 + 4128 = 4161` bytes (`> 128` path nodes) -> invalid.
/// - `m = 130`: `33 + 32 * 130 = 33 + 4160 = 4193` bytes (`> 128`, `!= 128`) -> invalid.
/// - `m = 4257`: `33 + 32 * 4257 = 33 + 136224 = 136257` bytes (`(136257 - 33) / 32 = 4257 > 128`)
///   -> invalid.
#[test]
fn tap_leaf_script_control_block_depth_limits() {
    let internal_key: [u8; 32] = hex(BIP371_CONTROL_INTERNAL_KEY_HEX).try_into().unwrap();
    // BIP 371 leaf script value `<script> <leaf_version>`: OP_TRUE (0x51) + Tapscript leaf version 0xc0.
    let leaf_value = [0x51u8, 0xc0u8];

    let make_control_block = |depth: usize| -> Vec<u8> {
        let mut cb = Vec::with_capacity(33 + 32 * depth);
        cb.push(0xc0); // Tapscript leaf version 0xc0, parity 0
        cb.extend_from_slice(&internal_key);
        for step in 0..depth {
            cb.extend_from_slice(&[(step & 0xff) as u8; 32]);
        }
        cb
    };

    // Around minimum length 33 (m = 0): 32 refused, 33 accepted, 34 refused.
    let cb0 = make_control_block(0);
    assert_eq!(cb0.len(), 33);
    assert_eq!(
        decode(&build_v0_psbt(&[], &[(0x15, &cb0[..32], &leaf_value)], &[])),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x15))
    );
    let DecodeResult::Ok(p_m0) = decode(&build_v0_psbt(&[], &[(0x15, &cb0, &leaf_value)], &[]))
    else {
        panic!("33-byte control block (depth 0) is valid under BIP 341 / BIP 371");
    };
    assert_eq!(p_m0.inputs[0].keys, vec![InputKey::TapLeafScript]);

    let mut cb34 = cb0;
    cb34.push(0xaa);
    assert_eq!(
        decode(&build_v0_psbt(&[], &[(0x15, &cb34, &leaf_value)], &[])),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x15))
    );

    // Depth m = 127 (4097 bytes) and maximum depth m = 128 (4129 bytes): both valid.
    for valid_depth in [1usize, 127, 128] {
        let cb = make_control_block(valid_depth);
        assert_eq!(cb.len(), 33 + 32 * valid_depth);
        let DecodeResult::Ok(p) = decode(&build_v0_psbt(&[], &[(0x15, &cb, &leaf_value)], &[]))
        else {
            panic!(
                "control block at depth {valid_depth} ({} bytes) is valid under BIP 341",
                cb.len()
            );
        };
        assert_eq!(p.inputs[0].keys, vec![InputKey::TapLeafScript]);
    }

    // Off-grid around 4129: 4128 (4129 - 1) and 4130 (4129 + 1) -> refused.
    let cb128 = make_control_block(128);
    assert_eq!(cb128.len(), 4129);
    assert_eq!(
        decode(&build_v0_psbt(
            &[],
            &[(0x15, &cb128[..4128], &leaf_value)],
            &[]
        )),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x15))
    );
    let mut cb4130 = cb128;
    cb4130.push(0x00);
    assert_eq!(
        decode(&build_v0_psbt(&[], &[(0x15, &cb4130, &leaf_value)], &[])),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x15))
    );

    // Exceeding maximum Merkle depth 128: m = 129 (4161 bytes), m = 130 (4193 bytes),
    // and m = 4257 (136257 bytes) -> refused.
    for bad_depth in [129usize, 130, 256, 4257] {
        let cb = make_control_block(bad_depth);
        assert_eq!(cb.len(), 33 + 32 * bad_depth);
        assert_eq!(
            decode(&build_v0_psbt(&[], &[(0x15, &cb, &leaf_value)], &[])),
            DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x15)),
            "control block depth {bad_depth} exceeds BIP 341 max depth 128"
        );
    }
}

/// `tx::Reader::count(min_item)` bounds a CompactSize item count by the maximum
/// number of `min_item`-byte items that can physically fit in `remaining()`:
/// `max_count = remaining / max(min_item, 1)`.
///
/// For `min_item = 41` (minimum Bitcoin transaction input wire size: 32-byte txid +
/// 4-byte vout + 1-byte CompactSize 0 + 4-byte sequence = 41 bytes) and `remaining = 81`
/// bytes after reading a 1-byte CompactSize prefix (`81 / 41 == 1` by integer division,
/// since `2 * 41 = 82 > 81`):
/// - `count = 1` (`n`) fits (`41 <= 81`) -> `Ok(1)`
/// - `count = 2` (`n + 1`) requires at least 82 bytes (`82 > 81`) -> `Err(ParseError::Truncated)`
///
/// Likewise for `min_item = 9` (minimum `CTxOut`: 8-byte value + 1-byte CompactSize 0)
/// with `remaining = 17` (`17 / 9 == 1`, `2 * 9 = 18 > 17`), and `min_item = 32`
/// (32-byte Taproot leaf hash) with `remaining = 63` (`63 / 32 == 1`, `2 * 32 = 64 > 63`).
#[test]
fn reader_count_bounds_by_min_item_division() {
    // min_item = 41 (tx input), remaining after 1-byte CompactSize = 81:
    // n - 1 = 0 -> Ok(0); n = 1 -> Ok(1); n + 1 = 2 -> Err(ParseError::Truncated).
    for (declared, expected) in [
        (0u8, Ok(0usize)),
        (1u8, Ok(1usize)),
        (2u8, Err(ParseError::Truncated)),
    ] {
        let mut buf = vec![declared];
        buf.resize(1 + 81, 0u8);
        let mut r = Reader::new(&buf);
        assert_eq!(
            r.count(41),
            expected,
            "declared={declared} with 81 bytes remaining"
        );
    }

    // Exact boundary on remaining bytes for declared = 2, min_item = 41:
    // 81 remaining bytes (82 - 1) -> Err(Truncated);
    // 82 remaining bytes (2 * 41) -> Ok(2);
    // 83 remaining bytes (82 + 1) -> Ok(2).
    for (rem, expected) in [
        (81usize, Err(ParseError::Truncated)),
        (82usize, Ok(2usize)),
        (83usize, Ok(2usize)),
    ] {
        let mut buf = vec![2u8];
        buf.resize(1 + rem, 0u8);
        let mut r = Reader::new(&buf);
        assert_eq!(
            r.count(41),
            expected,
            "remaining={rem} for 2 items of 41 bytes"
        );
    }

    // min_item = 9 (tx output), declared = 2:
    // 17 remaining bytes (18 - 1) -> Err(Truncated); 18 remaining bytes -> Ok(2).
    for (rem, expected) in [(17usize, Err(ParseError::Truncated)), (18usize, Ok(2usize))] {
        let mut buf = vec![2u8];
        buf.resize(1 + rem, 0u8);
        let mut r = Reader::new(&buf);
        assert_eq!(
            r.count(9),
            expected,
            "remaining={rem} for 2 items of 9 bytes"
        );
    }

    // min_item = 32 (Taproot leaf hash), declared = 2:
    // 63 remaining bytes (64 - 1) -> Err(Truncated); 64 remaining bytes -> Ok(2).
    for (rem, expected) in [(63usize, Err(ParseError::Truncated)), (64usize, Ok(2usize))] {
        let mut buf = vec![2u8];
        buf.resize(1 + rem, 0u8);
        let mut r = Reader::new(&buf);
        assert_eq!(
            r.count(32),
            expected,
            "remaining={rem} for 2 items of 32 bytes"
        );
    }

    // min_item = 0 clamps to 1 via min_item.max(1): declared = 5 with 4 remaining -> Truncated,
    // with 5 remaining -> Ok(5).
    for (rem, expected) in [(4usize, Err(ParseError::Truncated)), (5usize, Ok(5usize))] {
        let mut buf = vec![5u8];
        buf.resize(1 + rem, 0u8);
        let mut r = Reader::new(&buf);
        assert_eq!(r.count(0), expected, "remaining={rem} for min_item=0");
    }

    // Forged huge CompactSize count (0xff + u64::MAX) is rejected immediately without allocation.
    let mut forged = vec![0xff];
    forged.extend_from_slice(&u64::MAX.to_le_bytes());
    forged.extend_from_slice(&[0u8; 128]);
    let mut r = Reader::new(&forged);
    assert_eq!(r.count(41), Err(ParseError::Truncated));
}

/// A CompactSize tier boundary: value, canonical wire encoding, non-minimal encoding.
type Tier<'a> = (u64, &'a [u8], Option<&'a [u8]>);

/// Also verify `parse_tx` around Bitcoin's transaction wire rules (BIP 141 / BIP 144):
/// - non-witness marker `0x00` with `allow_witness = false` reads `0` inputs (BIP 174
///   unsigned-tx rule), whereas with `allow_witness = true`, marker `0x00` requires flag
///   `0x01`, at least 1 input, and at least 1 non-empty witness stack across inputs.
/// - CompactSize boundaries `252` (`0xfc`), `253` (`0xfd 0xfd 0x00`), `65535` (`0xfd 0xff 0xff`),
///   `65536` (`0xfe 0x00 0x00 0x01 0x00`), `0xffff_ffff`, `0x1_0000_0000`, and non-minimal
///   forms at `n - 1` (`0xfd 0xfc 0x00`, `0xfe 0xff 0xff 0x00 0x00`,
///   `0xff 0xff 0xff 0xff 0xff 0x00 0x00 0x00 0x00`).
#[test]
fn transaction_compact_size_and_segwit_framing_limits() {
    // CompactSize exact tier boundaries: (value, canonical wire encoding, non-minimal encoding).
    let tiers: &[Tier] = &[
        (0, &[0x00], Some(&[0xfd, 0x00, 0x00])),
        (252, &[0xfc], Some(&[0xfd, 0xfc, 0x00])),
        (
            253,
            &[0xfd, 0xfd, 0x00],
            Some(&[0xfe, 0xfd, 0x00, 0x00, 0x00]),
        ),
        (254, &[0xfd, 0xfe, 0x00], None),
        (
            0xffff,
            &[0xfd, 0xff, 0xff],
            Some(&[0xfe, 0xff, 0xff, 0x00, 0x00]),
        ),
        (
            0x1_0000,
            &[0xfe, 0x00, 0x00, 0x01, 0x00],
            Some(&[0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]),
        ),
        (0x1_0001, &[0xfe, 0x01, 0x00, 0x01, 0x00], None),
        (
            0xffff_ffff,
            &[0xfe, 0xff, 0xff, 0xff, 0xff],
            Some(&[0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00]),
        ),
        (
            0x1_0000_0000,
            &[0xff, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00],
            None,
        ),
        (
            0x1_0000_0001,
            &[0xff, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00],
            None,
        ),
    ];

    for &(val, canonical, non_minimal) in tiers {
        let mut written = Vec::new();
        tx::write_compact(&mut written, val);
        assert_eq!(written, canonical, "write_compact({val:#x})");

        let mut r = Reader::new(canonical);
        assert_eq!(r.compact(), Ok(val));
        assert!(r.is_empty());

        if let Some(bad) = non_minimal {
            let mut rb = Reader::new(bad);
            assert_eq!(rb.compact(), Err(ParseError::NonMinimalCompactSize));
        }
    }

    // BIP 144 witness framing checks:
    let prev_txid: [u8; 32] = hex(BIP174_PREV_TXID_HEX).try_into().unwrap();
    let out_script = hex(BIP174_P2WPKH_SCRIPT_HEX);

    // 1. Marker 0x00, bad flag 0x00 and 0x02 (around 0x01) -> BadWitness.
    for bad_flag in [0x00u8, 0x02u8] {
        let mut raw = Vec::new();
        raw.extend_from_slice(&2u32.to_le_bytes());
        raw.extend_from_slice(&[0x00, bad_flag]);
        raw.push(0x01);
        raw.extend_from_slice(&prev_txid);
        raw.extend_from_slice(&0u32.to_le_bytes());
        raw.push(0x00);
        raw.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
        raw.push(0x01);
        raw.extend_from_slice(&1_000u64.to_le_bytes());
        tx::write_var_bytes(&mut raw, &out_script);
        raw.extend_from_slice(&[0x01, 0x01, 0x51]); // 1 witness item `[0x51]`
        raw.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(tx::parse_tx(&raw, true), Err(ParseError::BadWitness));
    }

    // 2a. SegWit marker+flag 0x00 0x01 followed by n_in = 0, n_out = 1, locktime = 0 -> BadWitness (BIP 144).
    let mut segwit_zero_in = Vec::new();
    segwit_zero_in.extend_from_slice(&2u32.to_le_bytes());
    segwit_zero_in.extend_from_slice(&[0x00, 0x01]); // marker + flag
    segwit_zero_in.push(0x00); // n_in = 0
    segwit_zero_in.push(0x01); // n_out = 1
    segwit_zero_in.extend_from_slice(&1_000u64.to_le_bytes());
    tx::write_var_bytes(&mut segwit_zero_in, &out_script);
    segwit_zero_in.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        tx::parse_tx(&segwit_zero_in, true),
        Err(ParseError::BadWitness)
    );

    // 2b. Non-witness 0-input, 1-output tx (`0x00` input count, `0x01` output count):
    // with `allow_witness = false` (BIP 174 unsigned tx), `0x00` is read as 0 inputs.
    let mut non_wit_zero_in = Vec::new();
    non_wit_zero_in.extend_from_slice(&2u32.to_le_bytes());
    non_wit_zero_in.extend_from_slice(&[0x00, 0x01]); // 0 inputs, 1 output
    non_wit_zero_in.extend_from_slice(&1_000u64.to_le_bytes());
    tx::write_var_bytes(&mut non_wit_zero_in, &out_script);
    non_wit_zero_in.extend_from_slice(&0u32.to_le_bytes());
    let parsed_no_wit =
        tx::parse_tx(&non_wit_zero_in, false).expect("valid 0-input non-witness tx");
    assert_eq!(
        (parsed_no_wit.inputs.len(), parsed_no_wit.outputs.len()),
        (0, 1)
    );
    assert_eq!(parsed_no_wit.inputs, Vec::<tx::TxIn>::new());

    // 3. SegWit marker+flag 0x00 0x01 with 1 input whose witness stack is empty (0x00) -> BadWitness.
    let mut empty_wit = Vec::new();
    empty_wit.extend_from_slice(&2u32.to_le_bytes());
    empty_wit.extend_from_slice(&[0x00, 0x01]);
    empty_wit.push(0x01);
    empty_wit.extend_from_slice(&prev_txid);
    empty_wit.extend_from_slice(&0u32.to_le_bytes());
    empty_wit.push(0x00);
    empty_wit.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    empty_wit.push(0x01);
    empty_wit.extend_from_slice(&1_000u64.to_le_bytes());
    tx::write_var_bytes(&mut empty_wit, &out_script);
    empty_wit.push(0x00); // witness stack item count = 0
    empty_wit.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(tx::parse_tx(&empty_wit, true), Err(ParseError::BadWitness));

    // 4. SegWit marker+flag 0x00 0x01 with 1 input whose witness stack has 1 empty item (`[[]]`) -> valid.
    let mut one_empty_item_wit = Vec::new();
    one_empty_item_wit.extend_from_slice(&2u32.to_le_bytes());
    one_empty_item_wit.extend_from_slice(&[0x00, 0x01]);
    one_empty_item_wit.push(0x01);
    one_empty_item_wit.extend_from_slice(&prev_txid);
    one_empty_item_wit.extend_from_slice(&0u32.to_le_bytes());
    one_empty_item_wit.push(0x00);
    one_empty_item_wit.extend_from_slice(&0xffff_ffffu32.to_le_bytes());
    one_empty_item_wit.push(0x01);
    one_empty_item_wit.extend_from_slice(&1_000u64.to_le_bytes());
    tx::write_var_bytes(&mut one_empty_item_wit, &out_script);
    one_empty_item_wit.extend_from_slice(&[0x01, 0x00]); // 1 witness item of length 0
    one_empty_item_wit.extend_from_slice(&0u32.to_le_bytes());
    let parsed_wit =
        tx::parse_tx(&one_empty_item_wit, true).expect("1 empty witness item is non-empty stack");
    assert!(parsed_wit.has_witness());
    assert_eq!(
        parsed_wit.inputs[0].prevout,
        OutPoint {
            txid: prev_txid,
            vout: 0
        }
    );
    assert_eq!(parsed_wit.inputs[0].witness, vec![Vec::<u8>::new()]);
    assert_eq!(parsed_wit.serialize(), one_empty_item_wit);

    // Confirm global key listing on a valid v0 PSBT remains minimal (`UnsignedTx`).
    let v0 = build_v0_psbt(&[], &[], &[]);
    let DecodeResult::Ok(p_v0) = decode(&v0) else {
        panic!("minimal hand-built v0 PSBT must decode");
    };
    assert_eq!(p_v0.global_keys, vec![GlobalKey::UnsignedTx]);
}

/// The smallest valid items must pass the item sizes `parse_tx` and the
/// `TAP_BIP32_DERIVATION` reader give to `Reader::count`. Each case holds enough
/// minimal items that a size one byte larger would refuse it.
#[test]
fn smallest_items_fit_each_reader_count() {
    // An input is 32 + 4 + 1 + 4 = 41 bytes. After the count: 6 * 41 + 1 + 4 = 251
    // bytes, and 251 / 42 = 5.
    let mut inputs = 2u32.to_le_bytes().to_vec();
    inputs.push(6);
    for vout in 0..6u32 {
        inputs.extend_from_slice(&[0x11; 32]);
        inputs.extend_from_slice(&vout.to_le_bytes());
        inputs.push(0x00);
        inputs.extend_from_slice(&[0xff; 4]);
    }
    inputs.push(0x00);
    inputs.extend_from_slice(&[0; 4]);
    let t = tx::parse_tx(&inputs, true).expect("6 minimal inputs");
    assert_eq!((t.inputs.len(), t.outputs.len()), (6, 0));

    // An output is 8 + 1 = 9 bytes. After the count: 5 * 9 + 4 = 49 bytes, and 49 / 10 = 4.
    let mut outputs = 2u32.to_le_bytes().to_vec();
    outputs.push(1);
    outputs.extend_from_slice(&[0x11; 36]);
    outputs.push(0x00);
    outputs.extend_from_slice(&[0xff; 4]);
    outputs.push(5);
    outputs.extend_from_slice(&[0; 5 * 9]);
    outputs.extend_from_slice(&[0; 4]);
    let t = tx::parse_tx(&outputs, true).expect("5 minimal outputs");
    assert_eq!((t.inputs.len(), t.outputs.len()), (1, 5));

    // An empty witness item is 1 byte. After the count: 5 + 4 = 9 bytes, and 9 / 2 = 4.
    let mut witness = 2u32.to_le_bytes().to_vec();
    witness.extend_from_slice(&[0x00, 0x01, 0x01]);
    witness.extend_from_slice(&[0x11; 36]);
    witness.push(0x00);
    witness.extend_from_slice(&[0xff; 4]);
    witness.push(0x00);
    witness.push(5);
    witness.extend_from_slice(&[0; 5]);
    witness.extend_from_slice(&[0; 4]);
    let t = tx::parse_tx(&witness, true).expect("5 empty witness items");
    assert_eq!(t.inputs[0].witness, vec![Vec::<u8>::new(); 5]);

    // A leaf hash is 32 bytes. After the count: 5 * 32 + 4 = 164 bytes, and 164 / 33 = 4.
    let mut value = vec![5u8];
    value.extend_from_slice(&[0x22; 5 * 32]);
    value.extend_from_slice(&BIP84_FINGERPRINT);
    let xonly = hex(BIP371_INTERNAL_KEY_HEX);
    let DecodeResult::Ok(p) = decode(&build_v0_psbt(&[], &[(0x16, &xonly, &value)], &[])) else {
        panic!("5 leaf hashes and a 4-byte origin are valid under BIP 371");
    };
    assert_eq!(p.inputs[0].derivations[0].leaf_hashes, vec![[0x22; 32]; 5]);
}
