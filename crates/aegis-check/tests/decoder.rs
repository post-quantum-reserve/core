//! Structural defects the reader must refuse, and a robustness sweep: no byte
//! string makes it panic, and no damaged PSBT decodes to a different
//! transaction without the txid changing with it.

mod support;

work_harness::count_allocations!();

use aegis_check::psbt::{decode, DecodeResult, Malformed, Map};
use aegis_check::rules::GlobalKey;
use aegis_check::tx::{self, ParseError};
use support::hex;

/// One input, one output, PSBT v0, no other fields.
fn minimal() -> Vec<u8> {
    let mut utx = Vec::new();
    utx.extend(2u32.to_le_bytes());
    utx.push(1);
    utx.extend([0x11; 32]);
    utx.extend(0u32.to_le_bytes());
    utx.push(0);
    utx.extend(0xffff_ffffu32.to_le_bytes());
    utx.push(1);
    utx.extend(50_000u64.to_le_bytes());
    utx.extend(hex("160014").iter());
    utx.extend([0x55; 20]);
    utx.extend(0u32.to_le_bytes());
    let mut p = b"psbt\xff".to_vec();
    tx::write_var_bytes(&mut p, &[0x00]);
    tx::write_var_bytes(&mut p, &utx);
    p.extend([0x00, 0x00, 0x00]);
    p
}

#[test]
fn minimal_decodes() {
    let DecodeResult::Ok(p) = decode(&minimal()) else {
        panic!()
    };
    assert_eq!((p.inputs.len(), p.outputs.len(), p.tx_version), (1, 1, 2));
}

#[test]
fn structural_defects() {
    let m = minimal();
    let malformed = |b: &[u8]| match decode(b) {
        DecodeResult::Malformed(e) => e,
        other => panic!("expected malformed, got {other:?}"),
    };
    assert_eq!(malformed(&m[..4]), Malformed::BadMagic);
    assert_eq!(malformed(b"psbu\xff\x00"), Malformed::BadMagic);
    // Truncation anywhere.
    for n in 5..m.len() {
        assert!(
            matches!(decode(&m[..n]), DecodeResult::Malformed(_)),
            "prefix {n}"
        );
    }
    // Trailing data after the last map.
    let mut t = m.clone();
    t.push(0);
    assert_eq!(malformed(&t), Malformed::Parse(ParseError::TrailingBytes));
    // Key length written as a non-minimal CompactSize (0xfd 0x01 0x00).
    let mut nm = b"psbt\xff\xfd\x01\x00".to_vec();
    nm.extend_from_slice(&m[6..]);
    assert_eq!(
        malformed(&nm),
        Malformed::Parse(ParseError::NonMinimalCompactSize)
    );
    // The same global key twice.
    let mut dup = m[..m.len() - 3].to_vec();
    dup.extend_from_slice(&m[5..m.len() - 3]);
    dup.extend([0x00, 0x00, 0x00]);
    assert_eq!(malformed(&dup), Malformed::DuplicateKey);
    // Unsigned transaction key with key data.
    let mut kd = b"psbt\xff\x02\x00\x00".to_vec();
    kd.extend_from_slice(&m[7..]);
    assert_eq!(malformed(&kd), Malformed::BadField(Map::Global, 0));
    // No unsigned transaction in a v0 PSBT.
    assert_eq!(malformed(b"psbt\xff\x00"), Malformed::MissingUnsignedTx);
    // A SIGHASH_TYPE value of three bytes.
    let mut sh = m[..m.len() - 2].to_vec();
    sh.extend([0x01, 0x03, 0x03, 0x01, 0x00, 0x00, 0x00, 0x00]);
    assert_eq!(malformed(&sh), Malformed::BadField(Map::Input, 3));
    // A WITNESS_UTXO whose script length overruns its value.
    let mut wu = m[..m.len() - 2].to_vec();
    wu.extend([0x01, 0x01, 0x0a]);
    wu.extend(1000u64.to_le_bytes());
    wu.extend([0x16, 0x00]);
    wu.extend([0x00, 0x00]);
    assert_eq!(malformed(&wu), Malformed::BadField(Map::Input, 1));
}

#[test]
fn unsigned_tx_must_be_empty_of_scripts() {
    let mut m = minimal();
    // scriptSig length byte of the only input: magic 5, key 2, value length 1,
    // version 4, input count 1, outpoint 36.
    let at = 5 + 2 + 1 + 4 + 1 + 36;
    assert_eq!(m[at], 0);
    m[at] = 1;
    m.insert(at + 1, 0x51);
    m[7] += 1; // value length
    assert_eq!(
        decode(&m),
        DecodeResult::Malformed(Malformed::UnsignedTxNotEmpty)
    );
}

#[test]
fn unknown_version_is_unsupported() {
    let mut m = minimal();
    let end = m.len() - 3;
    m.splice(end..end, [0x01, 0xfb, 0x04, 0x03, 0x00, 0x00, 0x00]);
    assert_eq!(decode(&m), DecodeResult::Unsupported(3));
}

/// Deterministic sweep over single-byte changes, insertions and deletions of a
/// real PSBT (the two-input regtest recording): the reader never panics, and
/// whenever damaged bytes still decode, the result is self-consistent: the
/// txid is the hash of the decoded transaction, so no damage can alter what is
/// signed while the txid the rules compare stays the same.
#[test]
fn damaged_psbts_never_panic() {
    let base = {
        let d: serde_json::Value = serde_json::from_str(&support::repo_file(
            "aegis/payments/experiments/regtest/fixture.json",
        ))
        .unwrap();
        let utx = hex(d["approved"].as_str().unwrap());
        let funding = hex(d["funding"].as_str().unwrap());
        let mut p = b"psbt\xff".to_vec();
        tx::write_var_bytes(&mut p, &[0x00]);
        tx::write_var_bytes(&mut p, &utx);
        p.push(0);
        for _ in 0..2 {
            tx::write_var_bytes(&mut p, &[0x00]);
            tx::write_var_bytes(&mut p, &funding);
            p.push(0);
        }
        p.extend([0, 0]);
        p
    };
    assert!(matches!(decode(&base), DecodeResult::Ok(_)));
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut decoded = 0;
    for _ in 0..20_000 {
        let mut b = base.clone();
        let at = (next() % b.len() as u64) as usize;
        match next() % 3 {
            0 => b[at] ^= 1 << (next() % 8),
            1 => b.insert(at, next() as u8),
            _ => {
                b.remove(at);
            }
        }
        if let DecodeResult::Ok(p) = decode(&b) {
            decoded += 1;
            let rebuilt = tx::Tx {
                version: p.tx_version,
                inputs: p
                    .inputs
                    .iter()
                    .map(|i| tx::TxIn {
                        prevout: i.prevout,
                        script_sig: vec![],
                        sequence: i.sequence,
                        witness: vec![],
                    })
                    .collect(),
                outputs: p.outputs.iter().map(|o| o.txout.clone()).collect(),
                locktime: p.locktime,
            };
            assert_eq!(rebuilt.txid(), p.txid);
        }
    }
    assert!(
        decoded > 0,
        "some damage (e.g. inside a value) still decodes"
    );
}

/// A v2 global map announcing `n_in` inputs and no outputs.
fn v2_header(n_in: u64) -> Vec<u8> {
    let mut p = b"psbt\xff".to_vec();
    let rec = |p: &mut Vec<u8>, k: &[u8], v: &[u8]| {
        tx::write_var_bytes(p, k);
        tx::write_var_bytes(p, v);
    };
    rec(&mut p, &[0xfb], &2u32.to_le_bytes());
    rec(&mut p, &[0x02], &2u32.to_le_bytes());
    let mut c = Vec::new();
    tx::write_compact(&mut c, n_in);
    rec(&mut p, &[0x04], &c);
    rec(&mut p, &[0x05], &[0]);
    p.push(0);
    p
}

/// A v2 PSBT whose input count is backed only by one-byte empty maps is
/// refused before any per-input allocation: a v2 input map with its required
/// fields is at least 43 bytes (and an output map 15), so the count bound uses
/// those minimums rather than one byte per map.
#[test]
fn v2_counts_are_bounded_by_required_fields() {
    let mut p = v2_header(10_000);
    p.extend(std::iter::repeat_n(0u8, 10_000));
    assert_eq!(
        decode(&p),
        DecodeResult::Malformed(Malformed::Parse(ParseError::Truncated))
    );
}

/// Duplicate-key detection in one map is not quadratic: 1,500 and 12,000 distinct
/// proprietary keys decode in near-linear work, and a repeat of the first is
/// still caught.
#[test]
fn many_keys_in_one_map_decode_in_near_linear_work() {
    let m = minimal();
    // Insert records into the first input map (just before its separator).
    let sep = m.len() - 2;
    let build = |k: usize| {
        let mut recs = Vec::new();
        for i in 0..k as u32 {
            let mut key = vec![0xfc];
            key.extend(i.to_le_bytes());
            tx::write_var_bytes(&mut recs, &key);
            tx::write_var_bytes(&mut recs, &[]);
        }
        let with = |extra: &[u8]| {
            let mut b = m[..sep].to_vec();
            b.extend(&recs);
            b.extend(extra);
            b.extend(&m[sep..]);
            b
        };
        let mut dup = Vec::new();
        tx::write_var_bytes(&mut dup, &[0xfc, 0, 0, 0, 0]);
        tx::write_var_bytes(&mut dup, &[]);
        (with(&[]), with(&dup))
    };
    work_harness::assert_near_linear("distinct map keys", 1_500, build, |(ok, dup)| {
        assert!(matches!(decode(ok), DecodeResult::Ok(_)));
        assert_eq!(
            decode(dup),
            DecodeResult::Malformed(Malformed::DuplicateKey)
        );
    });
}

/// `WITNESS_UTXO` amounts are `int64` like `PSBT_OUT_AMOUNT`: a negative one
/// is malformed (REJECT), not funding that merely awaits evidence (HOLD).
#[test]
fn negative_witness_utxo_amount_is_malformed() {
    let m = minimal();
    let sep = m.len() - 2;
    let mut txout = Vec::new();
    txout.extend(u64::MAX.to_le_bytes());
    txout.extend(hex("160014"));
    txout.extend([0x55; 20]);
    let mut b = m[..sep].to_vec();
    tx::write_var_bytes(&mut b, &[0x01]);
    tx::write_var_bytes(&mut b, &txout);
    b.extend(&m[sep..]);
    assert_eq!(
        decode(&b),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x01))
    );
}

/// Key-list deduplication is not quadratic either: 1,500 and 12,000 distinct
/// unknown key types in one input map (each its own `Other` key) decode in
/// near-linear work. The types start at 0xfff0, so most need the 5-byte
/// CompactSize form.
#[test]
fn many_unknown_key_types_decode_in_near_linear_work() {
    let m = minimal();
    let sep = m.len() - 2;
    let build = |k: usize| {
        let mut b = m[..sep].to_vec();
        for i in 0..k as u64 {
            let mut key = Vec::new();
            tx::write_compact(&mut key, 0xfff0 + i);
            tx::write_var_bytes(&mut b, &key);
            tx::write_var_bytes(&mut b, &[]);
        }
        b.extend(&m[sep..]);
        (b, k)
    };
    work_harness::assert_near_linear("unknown key types", 1_500, build, |(b, k)| {
        let DecodeResult::Ok(p) = decode(b) else {
            panic!("expected Ok")
        };
        assert_eq!(p.inputs[0].keys.len(), *k);
    });
}

/// Global keys are a set of key types, like input and output keys: two
/// global records of one type (distinct key data) list that type once, so
/// the rules give one `GlobalKeyNotAllowed` for it, as Lean's decoded view.
#[test]
fn repeated_global_key_type_is_listed_once() {
    let m = minimal();
    // The global map ends just before the separator that precedes the input
    // map: insert two proprietary records with distinct key data there.
    let sep = m.len() - 3;
    let mut b = m[..sep].to_vec();
    for i in 0..2u8 {
        tx::write_var_bytes(&mut b, &[0xfc, i]);
        tx::write_var_bytes(&mut b, &[]);
    }
    b.extend(&m[sep..]);
    let DecodeResult::Ok(p) = decode(&b) else {
        panic!("expected Ok, got {:?}", decode(&b));
    };
    assert_eq!(
        p.global_keys,
        vec![GlobalKey::UnsignedTx, GlobalKey::Proprietary]
    );
}

/// The version decides how the other global fields are read, so an unknown
/// version is Unsupported (HOLD) even when a field it carries would be
/// malformed under v0 or v2 rules.
#[test]
fn unknown_version_is_unsupported_before_field_checks() {
    let mut m = minimal();
    let end = m.len() - 3;
    // PSBT_GLOBAL_VERSION = 3, then PSBT_GLOBAL_TX_VERSION with a 1-byte value.
    m.splice(
        end..end,
        [
            0x01, 0xfb, 0x04, 0x03, 0x00, 0x00, 0x00, 0x01, 0x02, 0x01, 0x00,
        ],
    );
    assert_eq!(decode(&m), DecodeResult::Unsupported(3));
}

/// BIP 371: a `PSBT_IN_TAP_LEAF_SCRIPT` value is `<script> <leaf version>`,
/// so it holds at least the leaf-version byte. An empty value is malformed.
#[test]
fn empty_tap_leaf_script_value_is_malformed() {
    let m = minimal();
    let sep = m.len() - 2;
    let build = |value: &[u8]| {
        let mut b = m[..sep].to_vec();
        let mut key = vec![0x15];
        key.extend([0xc0; 33]);
        tx::write_var_bytes(&mut b, &key);
        tx::write_var_bytes(&mut b, value);
        b.extend(&m[sep..]);
        b
    };
    assert!(matches!(decode(&build(&[0x51, 0xc0])), DecodeResult::Ok(_)));
    assert_eq!(
        decode(&build(&[])),
        DecodeResult::Malformed(Malformed::BadField(Map::Input, 0x15))
    );
}
