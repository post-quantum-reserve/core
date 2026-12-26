//! Wycheproof secp256k1 SHA-256 Bitcoin ECDSA verification vectors against
//! `aegis_check::signed::{ecdsa_verify, strict_der}`.
//!
//! Source: `testvectors_v1/ecdsa_secp256k1_sha256_bitcoin_test.json` in
//! <https://github.com/C2SP/wycheproof> at commit
//! `cb2308fa39a7451e03405ef4796d62dc9924d82d` (Apache-2.0; source JSON SHA-256
//! `d3729ce83ff9740c45e74921009a4061eff6c09185b8dd1225ccd06ac57048a4`),
//! converted to `tests/data/wycheproof_ecdsa_secp256k1.txt`.

mod support;

use std::collections::BTreeMap;

use aegis_check::signed::{ecdsa_verify, strict_der};
use sha2::{Digest, Sha256};
use support::{hex, repo_file};

/// SHA-256 of `crates/aegis-check/tests/data/wycheproof_ecdsa_secp256k1.txt`,
/// generated from `ecdsa_secp256k1_sha256_bitcoin_test.json` (source URL,
/// commit, JSON SHA-256 and Apache-2.0 licence recorded in its header).
const WYCHEPROOF_FILE_SHA256: &str =
    "8f99c17db9cdc42e5ee3dd8361526043726c7fe8a67ce963a662bbd787062a57";

struct Case {
    tc_id: u32,
    pub_key: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
    valid: bool,
    flags: Vec<String>,
    comment: String,
}

/// Expand `[0*N]` zero-run abbreviations in long overflow signatures before
/// hex decoding.
fn expand_hex(s: &str) -> Vec<u8> {
    if !s.contains("[0*") {
        return hex(s);
    }
    let mut expanded = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("[0*") {
        expanded.push_str(&rest[..start]);
        let after = &rest[start + 3..];
        let end = after.find(']').expect("closed [0*N] tag");
        let n: usize = after[..end].parse().expect("numeric zero-run count");
        expanded.extend(std::iter::repeat_n('0', n));
        rest = &after[end + 1..];
    }
    expanded.push_str(rest);
    hex(&expanded)
}

fn load_cases() -> Vec<Case> {
    let text = repo_file("crates/aegis-check/tests/data/wycheproof_ecdsa_secp256k1.txt");
    let got: String = Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        got, WYCHEPROOF_FILE_SHA256,
        "wycheproof_ecdsa_secp256k1.txt changed since it was generated"
    );

    let mut cases = Vec::new();
    let mut prev_pub: Option<Vec<u8>> = None;
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [tc_id, pub_key, msg, sig, result, flags, comment] = fields[..] else {
            panic!("malformed vector line: {line}");
        };
        let pub_bytes = if pub_key == "=" {
            prev_pub
                .clone()
                .expect("tcId with '=' must follow an explicit public_key")
        } else {
            let k = hex(pub_key);
            prev_pub = Some(k.clone());
            k
        };
        let valid = match result {
            "valid" => true,
            "invalid" => false,
            other => panic!("tcId {tc_id}: unexpected Wycheproof result {other}"),
        };
        cases.push(Case {
            tc_id: tc_id.parse().expect("numeric tcId"),
            pub_key: pub_bytes,
            msg: hex(msg),
            sig: expand_hex(sig),
            valid,
            flags: flags.split(',').map(str::to_owned).collect(),
            comment: comment.to_owned(),
        });
    }
    cases
}

/// SEC 1 v2.0 §2.3.3 point compression: 65-byte uncompressed `0x04 || X || Y`
/// to 33-byte compressed `(0x02 | (Y_31 & 1)) || X`.
fn compress_sec1(uncompressed: &[u8]) -> [u8; 33] {
    assert_eq!(uncompressed.len(), 65, "expected 65-byte uncompressed key");
    assert_eq!(uncompressed[0], 0x04, "expected 0x04 SEC1 tag");
    let mut out = [0u8; 33];
    out[0] = 0x02 | (uncompressed[64] & 0x01);
    out[1..].copy_from_slice(&uncompressed[1..33]);
    out
}

/// Hand-classified Wycheproof `invalid` test case IDs whose signatures (once
/// the Bitcoin `SIGHASH_ALL = 0x01` byte is appended) satisfy BIP 66 strict DER
/// encoding (`9..=73` bytes, compound tag `0x30`, exact total length, integer
/// tags `0x02`, and non-empty non-negative minimal big-endian `r` and `s`),
/// and must therefore pass `strict_der` while failing `ecdsa_verify` on
/// curve/scalar/low-S rules (BIP 146 / SEC 1 §4.1.4):
///
/// * `1` (`SignatureMalleabilityBitcoin`): valid DER, high `s > n / 2` (BIP 146).
/// * `97, 98, 99, 104, 140, 141, 142, 147` (`ModifiedSignature`): edited or
///   zeroed positive minimal `r`/`s` bytes (all other 41 `ModifiedSignature`
///   cases corrupt ASN.1 tags/lengths, make `r`/`s` negative, or exceed `9..=73`
///   bytes).
/// * `148, 150, 156, 158` (`RangeCheck`): `r + n`, `r + 256n`, `s + n`,
///   `s + 256n` (all positive and `<= 73` bytes with `0x01`; `149` and `157`
///   subtract `n` and become negative in two's-complement DER).
/// * `152` (`ModifiedInteger`): `n - r > 0` (`151, 153, 159, 160` are negative).
/// * `154, 161` (`IntegerOverflow`): `r + 2^256` and `s + 2^256` (33-byte
///   integers, 72 bytes total; `155` and `163` add `2^320` to reach 80 bytes
///   `> 73`, and `162` is negative `s - 2^256`).
/// * `164..=227` except the 15 cases with `r = -1` or `s = -1` (`InvalidSignature`):
///   the 7x7 non-negative grid over `{0, 1, n, n - 1, n + 1, p, p + 1}` (49
///   cases; the 15 cases `166, 174, 180..=187, 190, 198, 206, 214, 222` encode
///   `-1` as `02 01 ff`, which BIP 66 rejects as negative).
/// * `347, 357, 370, 388, 425, 464` (`ArithmeticError` without
///   `PointDuplication`): out-of-range/zero/high-S scalars (`358` encodes a
///   negative 3-byte `S = ed2979` with sign bit set, which BIP 66 rejects).
/// * `386, 424, 438, 439, 440, 441` (`PointDuplication`): valid DER with bad
///   curve points / infinity during verification.
///
/// Every other `invalid` vector (including all 89 `InvalidEncoding`, all 7
/// `BerEncodedSignature`, and all 63 `InvalidTypesInSignature` cases: 225 in
/// total) violates BIP 66 and must be refused by `strict_der`.
fn hand_classified_valid_bip66_on_invalid_case(tc_id: u32) -> bool {
    match tc_id {
        1
        | 97..=99
        | 104
        | 140..=142
        | 147
        | 148
        | 150
        | 152
        | 154
        | 156
        | 158
        | 161
        | 347
        | 357
        | 370
        | 386
        | 388
        | 424
        | 425
        | 438..=441
        | 464 => true,
        164..=227 => !matches!(tc_id, 166 | 174 | 180..=187 | 190 | 198 | 206 | 214 | 222),
        _ => false,
    }
}

/// Direct translation of the reference `IsValidSignatureEncoding` specification
/// in BIP 66 (<https://github.com/bitcoin/bips/blob/master/bip-0066.mediawiki>),
/// used only to cross-check the hand-classified Wycheproof expectation table.
fn bip66_spec_is_valid_encoding(sig: &[u8]) -> bool {
    if sig.len() < 9 || sig.len() > 73 {
        return false;
    }
    if sig[0] != 0x30 {
        return false;
    }
    if sig[1] as usize != sig.len() - 3 {
        return false;
    }
    let len_r = sig[3] as usize;
    if 5 + len_r >= sig.len() {
        return false;
    }
    let len_s = sig[5 + len_r] as usize;
    if len_r + len_s + 7 != sig.len() {
        return false;
    }
    if sig[2] != 0x02 || len_r == 0 || (sig[4] & 0x80) != 0 {
        return false;
    }
    if len_r > 1 && sig[4] == 0x00 && (sig[5] & 0x80) == 0 {
        return false;
    }
    if sig[len_r + 4] != 0x02 || len_s == 0 || (sig[len_r + 6] & 0x80) != 0 {
        return false;
    }
    if len_s > 1 && sig[len_r + 6] == 0x00 && (sig[len_r + 7] & 0x80) == 0 {
        return false;
    }
    true
}

#[test]
fn wycheproof_ecdsa_secp256k1_sha256_bitcoin() {
    let cases = load_cases();
    let mut mismatches: Vec<String> = Vec::new();

    let mut valid_uncompressed = 0usize;
    let mut valid_compressed = 0usize;
    let mut invalid_total = 0usize;
    let mut invalid_encoding_rejected = 0usize;
    let mut invalid_numbers_der_accepted = 0usize;
    let mut flag_counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();

    for c in &cases {
        let digest: [u8; 32] = Sha256::digest(&c.msg).into();

        // 1. Key in the 65-byte uncompressed SEC1 form given by the vector file.
        let got_uncompressed = ecdsa_verify(&c.pub_key, &digest, &c.sig);
        if got_uncompressed != c.valid {
            mismatches.push(format!(
                "tcId {} ({:?}, {}): ecdsa_verify(uncompressed) = {}, expected {}",
                c.tc_id, c.flags, c.comment, got_uncompressed, c.valid
            ));
        }

        // 2. Valid vectors must also verify under the 33-byte compressed SEC1
        //    key used in Bitcoin P2WPKH witnesses (and invalid ones must still fail).
        let compressed = compress_sec1(&c.pub_key);
        let got_compressed = ecdsa_verify(&compressed, &digest, &c.sig);
        if c.valid {
            valid_uncompressed += 1;
            valid_compressed += 1;
            if !got_compressed {
                mismatches.push(format!(
                    "tcId {} ({:?}, {}): ecdsa_verify(compressed) = false, expected true",
                    c.tc_id, c.flags, c.comment
                ));
            }
        } else {
            invalid_total += 1;
            if got_compressed {
                mismatches.push(format!(
                    "tcId {} ({:?}, {}): ecdsa_verify(compressed) = true, expected false",
                    c.tc_id, c.flags, c.comment
                ));
            }
        }

        // 3. `strict_der` on the signature with Bitcoin's `SIGHASH_ALL` (0x01) byte.
        let mut with_hashtype = c.sig.clone();
        with_hashtype.push(0x01);

        let expect_der = if c.valid {
            true
        } else {
            hand_classified_valid_bip66_on_invalid_case(c.tc_id)
        };
        assert_eq!(
            expect_der,
            bip66_spec_is_valid_encoding(&with_hashtype),
            "tcId {}: hand classification disagrees with BIP 66 spec",
            c.tc_id
        );

        let pure_encoding_flag = c.flags.iter().any(|f| {
            matches!(
                f.as_str(),
                "InvalidEncoding" | "BerEncodedSignature" | "InvalidTypesInSignature"
            )
        });
        if pure_encoding_flag {
            assert!(
                !c.valid && !expect_der,
                "tcId {}: pure encoding flag must expect strict_der refusal",
                c.tc_id
            );
        }

        let got_der = strict_der(&with_hashtype);
        if got_der.is_some() != expect_der {
            mismatches.push(format!(
                "tcId {} ({:?}, {}): strict_der(sig || 0x01).is_some() = {}, expected {}",
                c.tc_id,
                c.flags,
                c.comment,
                got_der.is_some(),
                expect_der
            ));
        }

        if !c.valid {
            if expect_der {
                invalid_numbers_der_accepted += 1;
                if got_der.is_none() || got_uncompressed {
                    mismatches.push(format!(
                        "tcId {} ({:?}, {}): valid DER with bad numbers must pass strict_der and fail ecdsa_verify",
                        c.tc_id, c.flags, c.comment
                    ));
                }
            } else {
                invalid_encoding_rejected += 1;
            }
        }

        for flag in &c.flags {
            let entry = flag_counts.entry(flag.clone()).or_insert((0, 0));
            if c.valid {
                entry.0 += 1;
            } else {
                entry.1 += 1;
            }
        }
    }

    if !mismatches.is_empty() {
        for m in &mismatches {
            eprintln!("WYCHEPROOF MISMATCH: {m}");
        }
        panic!(
            "{} mismatch(es) across {} Wycheproof Bitcoin ECDSA vectors",
            mismatches.len(),
            cases.len()
        );
    }

    // Counts from Wycheproof `ecdsa_secp256k1_sha256_bitcoin_test.json`
    // (`"numberOfTests": 464`: 162 valid, 302 invalid = 225 BIP 66 encoding
    // rejections + 77 valid-DER numeric/curve/high-S rejections).
    assert_eq!(cases.len(), 464, "total Wycheproof cases");
    assert_eq!(valid_uncompressed, 162, "valid uncompressed cases");
    assert_eq!(valid_compressed, 162, "valid compressed cases");
    assert_eq!(invalid_total, 302, "invalid cases");
    assert_eq!(
        invalid_encoding_rejected, 225,
        "invalid cases refused by strict_der"
    );
    assert_eq!(
        invalid_numbers_der_accepted, 77,
        "invalid cases accepted by strict_der and refused by ecdsa_verify"
    );

    // Exact (valid, invalid) case counts per flag in the published vector file.
    let expected_flags: &[(&str, (usize, usize))] = &[
        ("ArithmeticError", (83, 8)),
        ("BerEncodedSignature", (0, 7)),
        ("EdgeCasePublicKey", (18, 0)),
        ("EdgeCaseShamirMultiplication", (1, 0)),
        ("IntegerOverflow", (0, 5)),
        ("InvalidEncoding", (0, 89)),
        ("InvalidSignature", (0, 64)),
        ("InvalidTypesInSignature", (0, 63)),
        ("ModifiedInteger", (0, 5)),
        ("ModifiedSignature", (0, 49)),
        ("ModularInverse", (15, 0)),
        ("PointDuplication", (1, 6)),
        ("RangeCheck", (0, 6)),
        ("SignatureMalleabilityBitcoin", (0, 1)),
        ("SmallRandS", (6, 0)),
        ("SpecialCaseHash", (54, 0)),
        ("ValidSignature", (5, 0)),
    ];
    let actual_flags: Vec<(&str, (usize, usize))> =
        flag_counts.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    assert_eq!(
        actual_flags, expected_flags,
        "every Wycheproof flag category and count ran"
    );
}
