//! Boundaries of the signing checks (`signed.rs`, `sighash.rs`, `tx.rs`) that
//! mutation testing showed no other test reached. Expected values are written by
//! hand from BIP 66, BIP 144, BIP 174, BIP 341 and the CompactSize encoding.

use aegis_check::rules::{Decision, OutPoint, TxOut};
use aegis_check::sighash::{bip341, bip341_message};
use aegis_check::signed::{check_signed, strict_der, Approved, SignedFinding};
use aegis_check::tx::{self, parse_tx, Reader, Tx, TxIn};

fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut v = vec![0x30, (4 + r.len() + s.len()) as u8, 2, r.len() as u8];
    v.extend(r);
    v.extend([2, s.len() as u8]);
    v.extend(s);
    v.push(1);
    v
}

#[test]
fn strict_der_boundaries_of_s() {
    // Nine bytes is the shortest signature BIP 66 accepts.
    assert!(strict_der(&der(&[1], &[1])).is_some());
    assert!(strict_der(&der(&[0], &[1])).is_some());
    assert!(strict_der(&der(&[1], &[0])).is_some());
    // A sign byte is needed before 0x80, needless before 0x7f or 0x01.
    assert!(strict_der(&der(&[1], &[0, 0x80])).is_some());
    assert!(strict_der(&der(&[1], &[0, 0x7f])).is_none());
    assert!(strict_der(&der(&[1], &[0, 0x01])).is_none());
    assert!(strict_der(&der(&[1], &[0, 0x02])).is_none());
    assert!(strict_der(&der(&[1, 1], &[])).is_none());
}

#[test]
fn strict_der_boundaries_of_r_and_the_lengths() {
    assert!(strict_der(&der(&[], &[1, 1])).is_none());
    assert!(strict_der(&der(&[0, 0x7f], &[1])).is_none());
    assert!(strict_der(&der(&[0, 0x80], &[1])).is_some());
    // R fills the rest, so the S length would be read past the end.
    assert!(strict_der(&[0x30, 6, 2, 4, 1, 1, 1, 1, 1]).is_none());
    // A spare byte after S, with the outer length corrected for it.
    assert!(strict_der(&[0x30, 7, 2, 1, 1, 2, 1, 1, 0, 1]).is_none());
    // 73 bytes is the longest signature BIP 66 accepts.
    assert!(strict_der(&der(&[1; 33], &[1; 33])).is_some());
    assert!(strict_der(&der(&[1; 33], &[1; 34])).is_none());
}

#[test]
fn eight_byte_compact_size() {
    let mut b = vec![0xff, 0, 0, 0, 0, 1, 0, 0, 0];
    assert_eq!(Reader::new(&b).compact().unwrap(), 1 << 32);
    let mut out = vec![];
    tx::write_compact(&mut out, 1 << 32);
    assert_eq!(out, b);
    b[1..].copy_from_slice(&[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
    assert!(Reader::new(&b).compact().is_err());
}

fn txin(n: u8, sequence: u32) -> TxIn {
    TxIn {
        prevout: OutPoint {
            txid: [n; 32],
            vout: 0,
        },
        script_sig: vec![],
        sequence,
        witness: vec![],
    }
}

#[test]
fn smallest_items_fit() {
    // Sixty 41-byte inputs and one 9-byte output.
    let mut t = Tx {
        version: 2,
        inputs: (0..60).map(|n| txin(n, 0)).collect(),
        outputs: vec![TxOut {
            value: 1,
            script: vec![],
        }],
        locktime: 0,
    };
    assert_eq!(parse_tx(&t.serialize_no_witness(), false).unwrap(), t);
    // Twenty empty witness items, one byte each.
    t.inputs[59].witness = vec![vec![]; 20];
    assert_eq!(parse_tx(&t.serialize(), true).unwrap(), t);
}

#[test]
fn bip341_anyonecanpay_message() {
    let t = Tx {
        version: 2,
        inputs: vec![txin(1, 0x0102_0304)],
        outputs: vec![TxOut {
            value: 1,
            script: vec![],
        }],
        locktime: 0,
    };
    let spent = [TxOut {
        value: 2,
        script: vec![],
    }];
    // SIGHASH_ALL|ANYONECANPAY ends with nSequence, little-endian.
    assert!(bip341_message(&t, 0, &spent, 0x81)
        .unwrap()
        .ends_with(&[4, 3, 2, 1]));
    for bad in [0x04, 0x80, 0x84] {
        assert!(bip341_message(&t, 0, &spent, bad).is_none());
    }
}

struct Spend {
    a: Approved,
    sig: Vec<u8>,
}

fn spend() -> Spend {
    let key = k256::schnorr::SigningKey::from_bytes(&[7; 32]).unwrap();
    let mut script = vec![0x51, 0x20];
    script.extend(key.verifying_key().to_bytes());
    let funding = vec![TxOut {
        value: 50_000,
        script,
    }];
    let t = Tx {
        version: 2,
        inputs: vec![txin(1, 0xffff_fffd)],
        outputs: vec![TxOut {
            value: 49_000,
            script: [&[0, 20][..], &[6; 20]].concat(),
        }],
        locktime: 0,
    };
    let d = bip341(&t, 0, &funding, 0).unwrap();
    let sig = key.sign_raw(&d, &[0; 32]).unwrap().to_bytes().to_vec();
    Spend {
        a: Approved::from_parts(t, funding, 10_000).unwrap(),
        sig,
    }
}

/// A one-input PSBT v0 of the approved transaction, with `recs` in its input map.
fn psbt(s: &Spend, recs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = b"psbt\xff".to_vec();
    tx::write_var_bytes(&mut out, &[0]);
    tx::write_var_bytes(&mut out, &s.a.tx().serialize_no_witness());
    out.push(0);
    for (k, v) in recs {
        tx::write_var_bytes(&mut out, k);
        tx::write_var_bytes(&mut out, v);
    }
    out.extend([0, 0]);
    out
}

#[test]
fn psbt_return_records() {
    let s = spend();
    let wit = [&[1, 64][..], &s.sig].concat();
    let run = |recs: &[(Vec<u8>, Vec<u8>)]| check_signed(&s.a, &psbt(&s, recs));
    let ok = run(&[(vec![8], wit.clone())]);
    assert_eq!(ok.decision, Decision::Matched, "{:?}", ok.findings);
    // A byte after the final witness.
    let c = run(&[(vec![8], [&wit[..], &[0]].concat())]);
    assert_eq!(c.findings, [SignedFinding::MalformedFinalWitness(0)]);
    // A final scriptSig beside a good final witness.
    let c = run(&[(vec![7], vec![0x51]), (vec![8], wit)]);
    assert_eq!(c.findings, [SignedFinding::ScriptSigNotEmpty(0)]);
    // A script-path signature beside the key-path one.
    let key = (vec![0x13], s.sig.clone());
    assert_eq!(run(std::slice::from_ref(&key)).decision, Decision::Matched);
    let c = run(&[
        key.clone(),
        ([&[0x14][..], &[3; 64]].concat(), s.sig.clone()),
    ]);
    assert_eq!(c.findings, [SignedFinding::NotFinalizable(0)]);
    // An ECDSA signature beside the key-path one.
    let c = run(&[([&[2][..], &[2; 33]].concat(), vec![1; 71]), key.clone()]);
    assert_eq!(c.findings, [SignedFinding::NotFinalizable(0)]);
    // A final scriptSig alone still counts as finalized: the key-path
    // signature beside it is not used.
    let c = run(&[(vec![7], vec![0x51]), key]);
    assert_eq!(
        c.findings,
        [
            SignedFinding::ScriptSigNotEmpty(0),
            SignedFinding::WitnessShape(0)
        ]
    );
    // Ten empty items are well formed, but not a key-path witness.
    let c = run(&[(vec![8], [&[10][..], &[0; 10]].concat())]);
    assert_eq!(c.findings, [SignedFinding::WitnessShape(0)]);
}
