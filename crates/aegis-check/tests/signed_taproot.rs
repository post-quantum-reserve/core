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
    let digest = bip341(t, n, f.approved.funding(), hash_type).unwrap();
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
    let mut witnessed = tx.clone();
    witnessed.inputs[0].witness = vec![vec![1]];
    assert_eq!(
        Approved::from_parts(witnessed, funding.clone(), 10_000),
        Err(BadRecord::NotUnsigned)
    );
    // No inputs: the rules REJECT this (NoInputs), so no approval has it.
    let empty = Tx {
        inputs: vec![],
        outputs: vec![],
        ..tx.clone()
    };
    assert_eq!(
        Approved::from_parts(empty, vec![], 0),
        Err(BadRecord::NoInputs)
    );
    // A funding script the check cannot sign for: the rules only MATCH
    // P2WPKH and P2TR funding, so no approval has it.
    let mut p2sh = funding.clone();
    p2sh[0].script = [&[0xa9, 0x14][..], &[7; 20], &[0x87]].concat();
    assert_eq!(
        Approved::from_parts(tx.clone(), p2sh, 10_000),
        Err(BadRecord::UnsupportedScript(0))
    );
    // The same outpoint twice: the rules REJECT this (DuplicateInput).
    let mut twice = tx;
    twice.inputs[1].prevout = twice.inputs[0].prevout;
    assert_eq!(
        Approved::from_parts(twice, funding, 10_000),
        Err(BadRecord::DuplicateInput)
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
    let digest = bip341(f.approved.tx(), 0, &lied, 0).unwrap();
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

// ------------------------------------------------------------ BIP86 account round trip

mod bip86 {
    use super::*;
    use aegis_check::bip32::{Enrollment, Xpub};
    use aegis_check::psbt::{decode, DecodeResult};
    use aegis_check::rules::*;
    use k256::elliptic_curve::PrimeField;
    use sha2::{Digest, Sha256};

    const H: u32 = 0x8000_0000;
    const NOW: u64 = 1_800_000_000;
    const FINGERPRINT: [u8; 4] = [0x73, 0xc5, 0xda, 0x0a];
    /// BIP 86 test vectors (bip-0086.mediawiki, fetched 2026-12-17, SHA-256
    /// d8d01dee331da07c2562615bc1f064c1868ec3fce61184973da76d1196c7f5b0):
    /// account 0 xpub, and the xprv, internal key and output key of
    /// m/86'/0'/0'/0/0, m/86'/0'/0'/0/1 and m/86'/0'/0'/1/0.
    const ACCOUNT: &str = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";
    const KEYS: [(Chain, u32, &str, &str); 3] = [
        (Chain::External, 0, "xprvA449goEeU9okwCzzZaxiy475EQGQzBkc65su82nXEvcwzfSskb2hAt2WymrjyRL6kpbVTGL3cKtp9herYXSjjQ1j4stsXXiRF7kXkCacK3T", "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c"),
        (Chain::External, 1, "xprvA449goEeU9okyiF1LmKiDaTgeXvmh87DVyRd35VPbsSop8n8uALpbtrUhUXByPFKK7C2yuqrB1FrhiDkEMC4RGmA5KTwsE1aB5jRu9zHsuQ", "a82f29944d65b86ae6b5e5cc75e294ead6c59391a1edc5e016e3498c67fc7bbb"),
        (Chain::Internal, 0, "xprvA3Ln3Gt3aphvUgzgEDT8vE2cYqb4PjFfpmbiFKphxLg1FjXQpkAk5M1ZKDY15bmCAHA35jTiawbFuwGtbDZogKF1WfjwxML4gK7WfYW5JRP", "882d74e5d0572d5a816cef0041a96b6c1de832f6f9676d9605c44d5e9a97d3dc"),
    ];

    /// The 32-byte private key in a Base58Check xprv.
    fn xprv_key(s: &str) -> [u8; 32] {
        const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let mut n: Vec<u8> = vec![];
        for c in s.bytes() {
            let mut carry = B58.iter().position(|&b| b == c).unwrap() as u32;
            for d in n.iter_mut().rev() {
                carry += *d as u32 * 58;
                *d = carry as u8;
                carry >>= 8;
            }
            while carry > 0 {
                n.insert(0, carry as u8);
                carry >>= 8;
            }
        }
        assert_eq!(n.len(), 82);
        let check = Sha256::digest(Sha256::digest(&n[..78]));
        assert_eq!(n[78..], check[..4], "checksum");
        assert_eq!(n[45], 0, "private key marker");
        n[46..78].try_into().unwrap()
    }

    fn tagged(tag: &[u8], msg: &[u8]) -> [u8; 32] {
        let t = Sha256::digest(tag);
        Sha256::new()
            .chain_update(t)
            .chain_update(t)
            .chain_update(msg)
            .finalize()
            .into()
    }

    /// BIP 86 key-path signing key: the internal key tweaked by its TapTweak.
    fn output_signer(xprv: &str) -> (Vec<u8>, k256::schnorr::SigningKey) {
        let internal = k256::schnorr::SigningKey::from_bytes(&xprv_key(xprv)).unwrap();
        let x = internal.verifying_key().to_bytes().to_vec();
        let t = k256::Scalar::from_repr(tagged(b"TapTweak", &x).into()).unwrap();
        let d = **internal.as_nonzero_scalar() + t;
        (
            x,
            k256::schnorr::SigningKey::from_bytes(&d.to_repr()).unwrap(),
        )
    }

    fn rec(out: &mut Vec<u8>, key_type: u8, key_data: &[u8], value: &[u8]) {
        let mut k = vec![key_type];
        k.extend_from_slice(key_data);
        tx::write_var_bytes(out, &k);
        tx::write_var_bytes(out, value);
    }

    fn tap_origin(k: &DerivedKey) -> Vec<u8> {
        let mut v = vec![0];
        v.extend_from_slice(&FINGERPRINT);
        for p in &k.origin.path {
            v.extend_from_slice(&p.to_le_bytes());
        }
        v
    }

    #[test]
    fn approved_on_a_bip86_account_then_signed() {
        let enrollment = Enrollment {
            kind: ScriptKind::P2tr,
            xpub: Xpub::parse(ACCOUNT).unwrap(),
            fingerprint: FINGERPRINT,
            account_path: vec![86 + H, H, H],
        };
        let mut signers = vec![];
        let mut derived = vec![];
        for (c, i, xprv, output_key) in KEYS {
            let k = enrollment.derive(c, i).unwrap();
            let (internal, signer) = output_signer(xprv);
            // Independent anchors: the vector's internal and output keys.
            assert_eq!(internal, k.origin.key, "{c:?}/{i}: internal key");
            assert_eq!(
                signer.verifying_key().to_bytes().to_vec(),
                hex(output_key),
                "{c:?}/{i}: output key"
            );
            assert_eq!(k.script[2..], hex(output_key)[..]);
            signers.push(signer);
            derived.push(k);
        }
        let payee = hex(&format!("0014{}", "66".repeat(20)));
        let funding_tx = Tx {
            version: 2,
            inputs: vec![TxIn {
                prevout: OutPoint {
                    txid: [9; 32],
                    vout: 0,
                },
                script_sig: vec![],
                sequence: 0xffff_ffff,
                witness: vec![vec![1; 64]],
            }],
            outputs: vec![
                TxOut {
                    value: 100_000,
                    script: derived[0].script.clone(),
                },
                TxOut {
                    value: 50_000,
                    script: derived[1].script.clone(),
                },
            ],
            locktime: 0,
        };
        let ftxid = funding_tx.txid();
        let unsigned = Tx {
            version: 2,
            inputs: (0..2)
                .map(|v| TxIn {
                    prevout: OutPoint {
                        txid: ftxid,
                        vout: v,
                    },
                    script_sig: vec![],
                    sequence: 0xffff_fffd,
                    witness: vec![],
                })
                .collect(),
            outputs: vec![
                TxOut {
                    value: 120_000,
                    script: payee.clone(),
                },
                TxOut {
                    value: 29_000,
                    script: derived[2].script.clone(),
                },
            ],
            locktime: 0,
        };
        let mut psbt = b"psbt\xff".to_vec();
        rec(&mut psbt, 0x00, &[], &unsigned.serialize_no_witness());
        psbt.push(0);
        for (n, k) in derived[..2].iter().enumerate() {
            let mut wu = vec![];
            tx::write_txout(&mut wu, &funding_tx.outputs[n]);
            rec(&mut psbt, 0x01, &[], &wu);
            rec(&mut psbt, 0x16, &k.origin.key, &tap_origin(k));
            rec(&mut psbt, 0x17, &[], &k.origin.key);
            psbt.push(0);
        }
        psbt.push(0);
        rec(&mut psbt, 0x05, &[], &derived[2].origin.key);
        rec(
            &mut psbt,
            0x07,
            &derived[2].origin.key,
            &tap_origin(&derived[2]),
        );
        psbt.push(0);
        let DecodeResult::Ok(p) = decode(&psbt) else {
            panic!("decode")
        };

        let ctx = Context {
            now: NOW,
            account: enrollment.account(
                PerChain {
                    external: Some(1),
                    internal: None,
                },
                PerChain {
                    external: 20,
                    internal: 20,
                },
            ),
            payees: vec![Payee {
                name: "payee".into(),
                scripts: vec![payee],
                enrolled_at: NOW - 30 * 86400,
                cooling_off: 86400,
                cap: None,
                day_cap: None,
                month_cap: None,
            }],
            rules: Rules {
                fee_rate_cap: 10,
                fee_cap: 10_000,
                payment_cap: 1_000_000,
                day_cap: 10_000_000,
                month_cap: 100_000_000,
                allow_rbf: true,
            },
            history: vec![],
            chain: ChainState {
                tip: 200,
                synced_at: NOW - 60,
                utxos: vec![],
                used: vec![derived[0].script.clone(), derived[1].script.clone()],
                reserved: vec![],
                confirmations: (0..2)
                    .map(|v| {
                        (
                            OutPoint {
                                txid: ftxid,
                                vout: v,
                            },
                            10,
                        )
                    })
                    .collect(),
                mtp: NOW - 3600,
            },
            intended: None,
            hold: None,
        };
        assert_eq!(
            check(&ctx, &p),
            Decision::Matched,
            "{:?}",
            findings(&ctx, &p)
        );
        let a = Approved::new(&ctx, &p).unwrap();
        assert_eq!(a.funding(), &funding_tx.outputs[..]);
        // The §5.2 cap: 10 sat/vB times the nominal vsize of 2 BIP86 inputs.
        // Base 4+1+2*41+1+(8+1+22)+(8+1+34)+4 = 166 bytes; witness 2 + 2*66.
        assert_eq!(a.fee_cap(), 10 * (4 * 166 + 2 + 2 * 66u128).div_ceil(4));

        let mut t = unsigned.clone();
        for (n, s) in signers[..2].iter().enumerate() {
            let digest = bip341(&unsigned, n, a.funding(), 0).unwrap();
            t.inputs[n].witness = vec![s.sign_raw(&digest, &[7; 32]).unwrap().to_bytes().to_vec()];
        }
        // Raw, TAP_KEY_SIG and FINAL_SCRIPTWITNESS returns all broadcast `t`.
        let mut tap_key_sig = b"psbt\xff".to_vec();
        rec(
            &mut tap_key_sig,
            0x00,
            &[],
            &unsigned.serialize_no_witness(),
        );
        tap_key_sig.push(0);
        let mut finalized = tap_key_sig.clone();
        for i in &t.inputs {
            rec(&mut tap_key_sig, 0x13, &[], &i.witness[0]);
            tap_key_sig.push(0);
            let mut w = vec![1];
            tx::write_var_bytes(&mut w, &i.witness[0]);
            rec(&mut finalized, 0x08, &[], &w);
            finalized.push(0);
        }
        tap_key_sig.extend([0, 0]);
        finalized.extend([0, 0]);
        for (form, bytes) in [
            ("raw", t.serialize()),
            ("TAP_KEY_SIG", tap_key_sig),
            ("finalized", finalized.clone()),
        ] {
            let c = check_signed(&a, &bytes);
            assert_eq!(c.decision, Decision::Matched, "{form}: {:?}", c.findings);
            assert_eq!(c.tx, Some(t.serialize()), "{form}");
        }
        // A finalized witness with an annex added: one item too many.
        let mut annexed = t.clone();
        annexed.inputs[1].witness.push(vec![0x50]);
        expect_reject(&a, &annexed.serialize(), SignedFinding::WitnessShape(1));
    }

    fn expect_reject(a: &Approved, b: &[u8], want: SignedFinding) {
        let c = check_signed(a, b);
        assert_eq!(c.decision, Decision::Reject, "{:?}", c.findings);
        assert!(c.findings.contains(&want), "{:?}", c.findings);
    }
}
