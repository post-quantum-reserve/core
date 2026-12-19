//! §5.4 on a Taproot key-path spend. No regtest recording spends P2TR, so the
//! key comes from BIP 341's `wallet-test-vectors.json`: key-path input 0
//! (no script tree), whose `tweakedPrivkey` must give the x-only key in its
//! `scriptPubKey`. The spend is signed here with that key. The sighash and the
//! verifier are checked against BIP 341 and BIP 340 in `signature_vectors.rs`.

mod support;

use aegis_check::rules::{Decision, OutPoint, TxOut};
use aegis_check::sighash::bip341;
use aegis_check::signed::{check_signed, Approved, SignedFinding};
use aegis_check::tx::{self, Tx, TxIn};
use serde_json::Value;
use support::{hex, repo_file};

struct Fixture {
    key: k256::schnorr::SigningKey,
    approved: Approved,
}

fn fixture() -> Fixture {
    let v: Value = serde_json::from_str(&repo_file(
        "crates/aegis-check/tests/data/bip341_wallet_test_vectors.json",
    ))
    .unwrap();
    let kp = &v["keyPathSpending"][0];
    let input0 = &kp["inputSpending"][0];
    assert!(input0["given"]["merkleRoot"].is_null());
    let utxo = &kp["given"]["utxosSpent"][0];
    let script = hex(utxo["scriptPubKey"].as_str().unwrap());
    let key = k256::schnorr::SigningKey::from_bytes(&hex(input0["intermediary"]["tweakedPrivkey"]
        .as_str()
        .unwrap()))
    .unwrap();
    assert_eq!(
        key.verifying_key().to_bytes().to_vec(),
        script[2..34],
        "output key"
    );
    let funding = vec![
        TxOut {
            value: utxo["amountSats"].as_u64().unwrap(),
            script: script.clone(),
        },
        TxOut {
            value: 50_000,
            script,
        },
    ];
    let tx = Tx {
        version: 2,
        inputs: (0..2)
            .map(|n| TxIn {
                prevout: OutPoint {
                    txid: [0x11 * (n + 1); 32],
                    vout: n as u32,
                },
                script_sig: vec![],
                sequence: 0xffff_fffd,
                witness: vec![],
            })
            .collect(),
        outputs: vec![
            TxOut {
                value: 400_000_000,
                script: hex("0014666666666666666666666666666666666666666666"),
            },
            TxOut {
                value: 20_040_000,
                script: hex("5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3"),
            },
        ],
        locktime: 0,
    };
    Fixture {
        key,
        approved: Approved::from_parts(tx, funding, 10_000).unwrap(),
    }
}

/// Sign input `n` with `hash_type`, appending the type byte unless it is DEFAULT.
fn sign(f: &Fixture, t: &Tx, n: usize, hash_type: u8) -> Vec<u8> {
    let digest = bip341(t, n, f.approved.funding(), hash_type, None).unwrap();
    let mut sig = f
        .key
        .sign_raw(&digest, &[0u8; 32])
        .unwrap()
        .to_bytes()
        .to_vec();
    if hash_type != 0 {
        sig.push(hash_type);
    }
    sig
}

fn signed(f: &Fixture, types: [u8; 2]) -> Tx {
    let mut t = f.approved.tx().clone();
    for (n, ht) in types.into_iter().enumerate() {
        t.inputs[n].witness = vec![sign(f, f.approved.tx(), n, ht)];
    }
    t
}

fn psbt(f: &Fixture, t: &Tx, key_type: u8) -> Vec<u8> {
    let rec = |out: &mut Vec<u8>, k: &[u8], v: &[u8]| {
        tx::write_var_bytes(out, k);
        tx::write_var_bytes(out, v);
    };
    let mut out = b"psbt\xff".to_vec();
    rec(&mut out, &[0x00], &f.approved.tx().serialize_no_witness());
    out.push(0);
    for i in &t.inputs {
        let mut k = vec![key_type];
        if key_type == 0x02 {
            k.extend_from_slice(&[0x02; 33]);
        }
        rec(&mut out, &k, &i.witness[0]);
        out.push(0);
    }
    out.extend([0, 0]);
    out
}

fn expect(f: &Fixture, bytes: &[u8], what: &str, want: Option<SignedFinding>) {
    let c = check_signed(&f.approved, bytes);
    match want {
        None => {
            assert_eq!(c.decision, Decision::Matched, "{what}: {:?}", c.findings);
            assert!(c.tx.is_some());
        }
        Some(w) => {
            assert_eq!(c.decision, Decision::Reject, "{what}: {:?}", c.findings);
            assert!(c.findings.contains(&w), "{what}: {:?}", c.findings);
        }
    }
}

#[test]
fn key_path_spend_matches_with_default_or_all() {
    let f = fixture();
    for types in [[0, 0], [1, 1], [0, 1]] {
        let t = signed(&f, types);
        expect(&f, &t.serialize(), "raw", None);
        let c = check_signed(&f.approved, &psbt(&f, &t, 0x13));
        assert_eq!(
            c.decision,
            Decision::Matched,
            "TAP_KEY_SIG: {:?}",
            c.findings
        );
        assert_eq!(c.tx, Some(t.serialize()), "finalized from TAP_KEY_SIG");
    }
}

#[test]
fn inconsistent_records_are_refused() {
    use aegis_check::signed::BadRecord;
    let f = fixture();
    let (tx, funding) = (f.approved.tx().clone(), f.approved.funding().to_vec());
    let mut short = funding.clone();
    short[1].value = 0;
    // Outputs worth more than the funding: the fee would be negative.
    assert_eq!(
        Approved::from_parts(tx.clone(), short, 10_000),
        Err(BadRecord::OutputsExceedFunding)
    );
    assert_eq!(
        Approved::from_parts(tx.clone(), funding[..1].to_vec(), 10_000),
        Err(BadRecord::FundingCount)
    );
    let mut witnessed = tx;
    witnessed.inputs[0].witness = vec![vec![1]];
    assert_eq!(
        Approved::from_parts(witnessed, funding, 10_000),
        Err(BadRecord::NotUnsigned)
    );
}

#[test]
fn tampered_key_path_spends_do_not_match() {
    let f = fixture();
    let good = signed(&f, [0, 0]);
    let edit = |g: &dyn Fn(&mut Tx)| {
        let mut t = good.clone();
        g(&mut t);
        t.serialize()
    };
    for ht in [0x02, 0x03, 0x81, 0x82, 0x83] {
        let t = {
            let mut t = good.clone();
            t.inputs[0].witness = vec![sign(&f, f.approved.tx(), 0, ht)];
            t
        };
        expect(
            &f,
            &t.serialize(),
            "other hash type",
            Some(SignedFinding::SighashNotAll(0)),
        );
    }
    // An explicit 0x00 byte is not SIGHASH_DEFAULT (BIP 341).
    expect(
        &f,
        &edit(&|t| t.inputs[0].witness[0].push(0x00)),
        "65th byte 0x00",
        Some(SignedFinding::SighashNotAll(0)),
    );
    // A DEFAULT signature with 0x01 appended commits to the wrong hash type.
    expect(
        &f,
        &edit(&|t| t.inputs[0].witness[0].push(0x01)),
        "type mismatch",
        Some(SignedFinding::BadSignature(0)),
    );
    expect(
        &f,
        &edit(&|t| t.inputs[1].witness[0].truncate(63)),
        "63 bytes",
        Some(SignedFinding::SignatureEncoding(1)),
    );
    expect(
        &f,
        &edit(&|t| t.inputs[1].witness.push(vec![0x50, 1])),
        "annex",
        Some(SignedFinding::WitnessShape(1)),
    );
    expect(
        &f,
        &edit(&|t| t.inputs[1].witness.clear()),
        "no witness",
        Some(SignedFinding::WitnessShape(1)),
    );
    expect(
        &f,
        &edit(&|t| t.inputs[0].witness[0][0] ^= 1),
        "R flipped",
        Some(SignedFinding::BadSignature(0)),
    );
    expect(
        &f,
        &edit(&|t| t.inputs.swap(0, 1)),
        "inputs reordered",
        Some(SignedFinding::NotApproved),
    );
    // BIP 341 commits to every input's amount: a signature made over a
    // claimed amount that is not the approved one does not verify.
    let mut lied = f.approved.funding().to_vec();
    lied[1].value += 1;
    let digest = bip341(f.approved.tx(), 0, &lied, 0, None).unwrap();
    let sig = f
        .key
        .sign_raw(&digest, &[0u8; 32])
        .unwrap()
        .to_bytes()
        .to_vec();
    expect(
        &f,
        &edit(&|t| t.inputs[0].witness[0] = sig.clone()),
        "other amount",
        Some(SignedFinding::BadSignature(0)),
    );
    // An ECDSA-style PARTIAL_SIG cannot finalize a Taproot input.
    expect(
        &f,
        &psbt(&f, &good, 0x02),
        "PARTIAL_SIG on P2TR",
        Some(SignedFinding::NotFinalizable(0)),
    );
}
