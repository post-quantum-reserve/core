//! The signature hashes and verifiers of `sighash.rs` and `signed.rs` against
//! the official test vectors:
//!
//! * BIP 143: the P2WPKH, P2SH-P2WPKH and six-sighash P2SH-P2WSH examples
//!   (`tests/data/bip143_vectors.txt`). Each digest must equal the example's
//!   `sigHash`, and the example's signature must verify under it.
//! * BIP 341: every key-path input of `wallet-test-vectors.json`
//!   (`tests/data/bip341_wallet_test_vectors.json`, file SHA-256
//!   403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f). The
//!   signature message and hash must equal `sigMsg` and `sigHash`, the expected
//!   witness must verify, and it must be the witness in `fullySignedTx`.
//! * BIP 340: every row of `test-vectors.csv` (`tests/data/bip340_test_vectors.csv`,
//!   file SHA-256 34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d).
//!   Verification must give the row's result.
//!
//! All three files come from https://github.com/bitcoin/bips (2-clause BSD),
//! fetched 2026-12-17.

mod support;

use aegis_check::rules::TxOut;
use aegis_check::sighash::{bip143, bip341, bip341_message};
use aegis_check::signed::{ecdsa_verify, schnorr_verify, strict_der};
use aegis_check::tx::parse_tx;
use serde_json::Value;
use sha2::{Digest, Sha256};
use support::{hex, repo_file};

/// SHA-256 of the BIP 143 data file this crate generated (its header names the source).
const BIP143_FILE: &str = "f23aaf19489fc7a16fe810ea1cc0d094a4e120f139fe00c9622600fdb9cd3e2e";

/// A vector file, required to have the SHA-256 recorded when it was copied.
fn data(name: &str) -> String {
    let text = repo_file(&format!("crates/aegis-check/tests/data/{name}"));
    let want = match name {
        // Generated from bip-0143.mediawiki (SHA-256 62bc7135…beec) by script.
        "bip143_vectors.txt" => BIP143_FILE,
        "bip341_wallet_test_vectors.json" => {
            "403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f"
        }
        "bip340_test_vectors.csv" => {
            "34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d"
        }
        _ => panic!("unknown vector file {name}"),
    };
    let got: String = Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(got, want, "{name}: file changed since it was copied");
    text
}

#[test]
fn bip143_examples() {
    let text = data("bip143_vectors.txt");
    let mut n = 0;
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split(' ').collect();
        let [name, utx, index, code, amount, ht, want, key, sig] = f[..] else {
            panic!("bad line: {line}")
        };
        let tx = parse_tx(&hex(utx), false).unwrap();
        let (index, amount, ht): (usize, u64, u32) = (
            index.parse().unwrap(),
            amount.parse().unwrap(),
            ht.parse().unwrap(),
        );
        let digest = bip143(&tx, index, &hex(code), amount, ht).unwrap();
        assert_eq!(digest.to_vec(), hex(want), "{name} type {ht:#x}: sigHash");
        let sig = hex(sig);
        assert_eq!(*sig.last().unwrap() as u32, ht, "{name}: hash type byte");
        assert!(strict_der(&sig).is_some(), "{name}: strict DER");
        assert!(
            ecdsa_verify(&hex(key), &digest, &sig[..sig.len() - 1]),
            "{name} type {ht:#x}: signature"
        );
        // One bit of the digest changed: the signature no longer verifies.
        let mut other = digest;
        other[0] ^= 1;
        assert!(!ecdsa_verify(&hex(key), &other, &sig[..sig.len() - 1]));
        n += 1;
    }
    assert_eq!(n, 8, "every example read");
}

#[test]
fn bip341_key_path_vectors() {
    let v: Value = serde_json::from_str(&data("bip341_wallet_test_vectors.json")).unwrap();
    let kp = &v["keyPathSpending"][0];
    let s = |x: &Value| hex(x.as_str().unwrap());
    let tx = parse_tx(&s(&kp["given"]["rawUnsignedTx"]), false).unwrap();
    let spent: Vec<TxOut> = kp["given"]["utxosSpent"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| TxOut {
            value: u["amountSats"].as_u64().unwrap(),
            script: s(&u["scriptPubKey"]),
        })
        .collect();
    let signed = parse_tx(&s(&kp["auxiliary"]["fullySignedTx"]), true).unwrap();
    // Input 2 is P2PKH: compare with its scriptSig cleared.
    let mut stripped = signed.clone();
    stripped.inputs[2].script_sig.clear();
    assert_eq!(stripped.serialize_no_witness(), tx.serialize_no_witness());
    let cases = kp["inputSpending"].as_array().unwrap();
    for c in cases {
        let i = c["given"]["txinIndex"].as_u64().unwrap() as usize;
        let ht = c["given"]["hashType"].as_u64().unwrap() as u8;
        let msg = bip341_message(&tx, i, &spent, ht, None).unwrap();
        assert_eq!(msg, s(&c["intermediary"]["sigMsg"]), "input {i}: sigMsg");
        let digest = bip341(&tx, i, &spent, ht, None).unwrap();
        assert_eq!(
            digest.to_vec(),
            s(&c["intermediary"]["sigHash"]),
            "input {i}: sigHash"
        );
        let w = s(&c["expected"]["witness"][0]);
        // 64 bytes for SIGHASH_DEFAULT, else the hash type appended.
        assert_eq!(w.len(), if ht == 0 { 64 } else { 65 }, "input {i}");
        assert!(
            schnorr_verify(&spent[i].script[2..34], &digest, &w[..64]),
            "input {i}"
        );
        assert_eq!(
            signed.inputs[i].witness,
            vec![w.clone()],
            "input {i}: in the signed tx"
        );
        let mut other = digest;
        other[31] ^= 1;
        assert!(!schnorr_verify(&spent[i].script[2..34], &other, &w[..64]));
    }
    assert_eq!(cases.len(), 7);
    // Invalid hash types and SIGHASH_SINGLE without a matching output have no message.
    assert!(bip341_message(&tx, 0, &spent, 0x04, None).is_none());
    assert!(bip341_message(&tx, 0, &spent, 0x80, None).is_none());
    assert!(bip341_message(&tx, 2, &spent, 0x03, None).is_none());
    assert!(bip341_message(&tx, 0, &spent[1..], 0x00, None).is_none());
}

#[test]
fn bip340_verification_vectors() {
    let text = data("bip340_test_vectors.csv");
    let mut rows = 0;
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.splitn(8, ',').collect();
        let (index, key, msg, sig, result) = (f[0], f[2], f[4], f[5], f[6]);
        let want = match result {
            "TRUE" => true,
            "FALSE" => false,
            r => panic!("row {index}: result {r}"),
        };
        assert_eq!(
            schnorr_verify(
                &hex(&key.to_lowercase()),
                &hex(&msg.to_lowercase()),
                &hex(&sig.to_lowercase())
            ),
            want,
            "row {index}: {}",
            f[7]
        );
        rows += 1;
    }
    assert_eq!(rows, 19);
}

#[test]
fn strict_der_follows_bip66() {
    // The P2WPKH example's signature, then single defects BIP 66 rejects.
    let good = hex("304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee01");
    assert!(strict_der(&good).is_some());
    let edit = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut s = good.clone();
        f(&mut s);
        s
    };
    let bad = [
        edit(&|s| s[0] = 0x31), // not a compound
        edit(&|s| s[1] += 1),   // wrong total length
        edit(&|s| s[2] = 0x03), // R not an integer
        edit(&|s| {
            s.insert(4, 0);
            s[3] += 1;
            s[1] += 1
        }), // R padded with a needless zero
        edit(&|s| s[4] |= 0x80), // R negative
        edit(&|s| s[36] = 0x03), // S not an integer
        edit(&|s| s[38] |= 0x80), // S negative
        edit(&|s| s.insert(s.len() - 1, 0)), // trailing byte inside
        edit(&|s| s.truncate(8)), // too short
    ];
    for (n, b) in bad.iter().enumerate() {
        assert!(strict_der(b).is_none(), "case {n}");
    }
}
