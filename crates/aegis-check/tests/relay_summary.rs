//! The Relay PSBT writer (§3.1) and the summary model (§6).
//!
//! Expected values come from outside this crate: the BIP 174 Creator and
//! Updater vectors for the writer's framing and key order, the BIP 84 and
//! BIP 86 test vectors for keys, paths and addresses, the BIP 173 example
//! address for the payee, and hand-worked sizes and amounts. The fixture
//! wallet is the BIP 39 "abandon … about" seed (master fingerprint 73c5da0a),
//! so an independent signer can sign the rebuilt PSBTs (see
//! `tests/cross/embit_relay.py`).

mod support;

use aegis_check::address::{address, Network};
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::psbt::{decode, DecodeResult};
use aegis_check::relay::{rebuild, rebuild_bytes, unsigned_tx, write_psbt_v0, Field, RebuildError};
use aegis_check::rules::*;
use aegis_check::summary::{btc, fee_rate, summarize, Role};
use aegis_check::tx::{self, Reader, Tx, TxIn};
use support::{hex, lean_vectors, materialize, to_hex};

const H: u32 = 0x8000_0000;
const NOW: u64 = 1_800_000_000;
const FP: [u8; 4] = [0x73, 0xc5, 0xda, 0x0a];
/// BIP 173's example P2WPKH address bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4.
const PAYEE: &str = "0014751e76e8199196d454941c45d1b3a323f1433bd6";
const ATTACKER: &str = "00146666666666666666666666666666666666666666";

// ------------------------------------------------------------ BIP 174 framing

fn bip174(name: &str) -> Vec<u8> {
    let text = include_str!("data/bip174_creator_updater.txt");
    let line = text
        .lines()
        .find(|l| l.starts_with(name))
        .unwrap_or_else(|| panic!("{name}"));
    hex(line.split_whitespace().nth(1).unwrap())
}

/// Split PSBT bytes into the global map and one map per input and output,
/// each a list of (key, value) in byte order.
fn maps(bytes: &[u8], n_in: usize, n_out: usize) -> Vec<Vec<Field>> {
    let mut r = Reader::new(bytes);
    assert_eq!(r.take(5).unwrap(), b"psbt\xff");
    let mut out = Vec::new();
    for _ in 0..1 + n_in + n_out {
        let mut m = Vec::new();
        loop {
            let k = r.var_bytes().unwrap();
            if k.is_empty() {
                break;
            }
            m.push((k.to_vec(), r.var_bytes().unwrap().to_vec()));
        }
        out.push(m);
    }
    assert!(r.is_empty());
    out
}

/// The writer reproduces BIP 174's Creator and Updater results byte for byte
/// when given the Updater's fields in a scrambled order.
#[test]
fn writer_matches_bip174_creator_and_updater() {
    let creator = bip174("creator");
    let updater = bip174("updater");
    let m = maps(&creator, 2, 2);
    let unsigned = tx::parse_tx(&m[0][0].1, false).unwrap();
    assert_eq!(
        write_psbt_v0(&unsigned, &[vec![], vec![]], &[vec![], vec![]]),
        creator
    );

    let mut m = maps(&updater, 2, 2);
    for map in m.iter_mut() {
        map.reverse();
    }
    let got = write_psbt_v0(&unsigned, &m[1..3], &m[3..5]);
    assert_eq!(to_hex(&got), to_hex(&updater));
}

// ------------------------------------------------------------ Fixture wallet

fn enrollment(kind: ScriptKind) -> Enrollment {
    let (xpub, purpose) = match kind {
        ScriptKind::P2wpkh => ("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs", 84),
        _ => ("xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ", 86),
    };
    Enrollment {
        kind,
        xpub: Xpub::parse(xpub).unwrap(),
        fingerprint: FP,
        account_path: vec![purpose + H, H, H],
    }
}

/// BIP 84 / BIP 86 account 0 keys: (chain, index, key in PSBT fields, script).
fn vector_key(kind: ScriptKind, c: u32, i: u32) -> (Vec<u8>, Vec<u8>) {
    let (key, script) = match (kind, c, i) {
        (ScriptKind::P2wpkh, 0, 0) => (
            "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c",
            "0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2",
        ),
        (ScriptKind::P2wpkh, 0, 1) => (
            "03e775fd51f0dfb8cd865d9ff1cca2a158cf651fe997fdc9fee9c1d3b5e995ea77",
            "00149c90f934ea51fa0f6504177043e0908da6929983",
        ),
        (ScriptKind::P2wpkh, 1, 0) => (
            "03025324888e429ab8e3dbaf1f7802648b9cd01e9b418485c5fa4c1b9b5700e1a6",
            "00143e34985dca6fddc9fb369940e4c7d8e2873f529c",
        ),
        (ScriptKind::P2tr, 0, 0) => (
            "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115",
            "5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c",
        ),
        (ScriptKind::P2tr, 0, 1) => (
            "83dfe85a3151d2517290da461fe2815591ef69f2b18a2ce63f01697a8b313145",
            "5120a82f29944d65b86ae6b5e5cc75e294ead6c59391a1edc5e016e3498c67fc7bbb",
        ),
        (ScriptKind::P2tr, 1, 0) => (
            "399f1b2f4393f29a18c937859c5dd8a77350103157eb880f02e8c08214277cef",
            "5120882d74e5d0572d5a816cef0041a96b6c1de832f6f9676d9605c44d5e9a97d3dc",
        ),
        _ => unreachable!(),
    };
    (hex(key), hex(script))
}

fn origin_value(purpose: u32, c: u32, i: u32) -> Vec<u8> {
    let mut v = FP.to_vec();
    for s in [purpose + H, H, H, c, i] {
        v.extend_from_slice(&s.to_le_bytes());
    }
    v
}

struct Fixture {
    kind: ScriptKind,
    /// The funding transaction in witness serialization (its input carries a
    /// dummy witness, so stripping is visible).
    funding: Tx,
    unsigned: Tx,
    ctx: Context,
}

const IN_A: u64 = 60_000;
const IN_B: u64 = 40_000;
const PAY: u64 = 50_000;
const FEE: u64 = 2_081;

/// Two owner coins (receive 0/0 and 0/1) pay the BIP 173 address, with change
/// to internal 1/0.
fn fixture(kind: ScriptKind) -> Fixture {
    let funding = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: [7; 32],
                vout: 3,
            },
            script_sig: vec![],
            sequence: 0xffff_fffd,
            witness: vec![vec![0x30; 71], vec![0x02; 33]],
        }],
        outputs: vec![
            TxOut {
                value: 999,
                script: hex(ATTACKER),
            },
            TxOut {
                value: IN_A,
                script: vector_key(kind, 0, 0).1,
            },
            TxOut {
                value: IN_B,
                script: vector_key(kind, 0, 1).1,
            },
        ],
        locktime: 0,
    };
    let ftxid = funding.txid();
    let unsigned = Tx {
        version: 2,
        inputs: [1u32, 2]
            .iter()
            .map(|&vout| TxIn {
                prevout: OutPoint { txid: ftxid, vout },
                script_sig: vec![],
                sequence: 0xffff_fffd,
                witness: vec![],
            })
            .collect(),
        outputs: vec![
            TxOut {
                value: PAY,
                script: hex(PAYEE),
            },
            TxOut {
                value: IN_A + IN_B - PAY - FEE,
                script: vector_key(kind, 1, 0).1,
            },
        ],
        locktime: 150,
    };
    let account = enrollment(kind).account(
        PerChain {
            external: Some(1),
            internal: None,
        },
        PerChain {
            external: 20,
            internal: 20,
        },
    );
    let ctx = Context {
        now: NOW,
        account,
        payees: vec![Payee {
            name: "Alice".into(),
            scripts: vec![hex(PAYEE)],
            enrolled_at: NOW - 30 * 86400,
            cooling_off: 86400,
            cap: None,
            day_cap: None,
            month_cap: None,
        }],
        rules: Rules {
            fee_rate_cap: 20,
            fee_cap: 10_000,
            payment_cap: 1_000_000,
            day_cap: 1_000_000,
            month_cap: 10_000_000,
            allow_rbf: true,
        },
        history: vec![],
        chain: ChainState {
            tip: 200,
            synced_at: NOW - 60,
            utxos: vec![],
            used: vec![vector_key(kind, 0, 0).1, vector_key(kind, 0, 1).1],
            reserved: vec![],
            confirmations: vec![],
            mtp: NOW - 3600,
        },
        intended: None,
        hold: None,
    };
    Fixture {
        kind,
        funding,
        unsigned,
        ctx,
    }
}

fn purpose(kind: ScriptKind) -> u32 {
    if kind == ScriptKind::P2tr {
        86
    } else {
        84
    }
}

/// Owner derivation fields for (chain, index), in the given map's key types.
fn owner_fields(kind: ScriptKind, c: u32, i: u32, types: (u8, u8, u8)) -> Vec<Field> {
    let k = vector_key(kind, c, i).0;
    let ov = origin_value(purpose(kind), c, i);
    let with = |t: u8, d: &[u8]| [&[t][..], d].concat();
    if kind == ScriptKind::P2tr {
        vec![
            (with(types.1, &k), [&[0u8][..], &ov].concat()),
            (vec![types.2], k),
        ]
    } else {
        vec![(with(types.0, &k), ov)]
    }
}

/// A wallet's PSBT for the fixture: fields written in reverse key order, the
/// funding transaction in witness form, an explicit SIGHASH_ALL, and for
/// Taproot a NON_WITNESS_UTXO as well. All of it is allowlisted.
fn wallet_psbt(f: &Fixture, with_nwu: bool) -> Vec<u8> {
    let mut out = b"psbt\xff".to_vec();
    let rec = |out: &mut Vec<u8>, k: &[u8], v: &[u8]| {
        tx::write_var_bytes(out, k);
        tx::write_var_bytes(out, v);
    };
    rec(&mut out, &[0x00], &f.unsigned.serialize_no_witness());
    out.push(0);
    let raw_funding = serialize_with_witness(&f.funding);
    for (n, i) in f.unsigned.inputs.iter().enumerate() {
        let prev = &f.funding.outputs[i.prevout.vout as usize];
        let mut wu = Vec::new();
        tx::write_txout(&mut wu, prev);
        let mut fields = owner_fields(f.kind, 0, n as u32, (0x06, 0x16, 0x17));
        fields.push((vec![0x03], 1u32.to_le_bytes().to_vec()));
        fields.push((vec![0x01], wu));
        if with_nwu {
            fields.push((vec![0x00], raw_funding.clone()));
        }
        fields.sort();
        for (k, v) in fields.iter().rev() {
            rec(&mut out, k, v);
        }
        out.push(0);
    }
    out.push(0); // payee output: no fields
    for (k, v) in owner_fields(f.kind, 1, 0, (0x02, 0x07, 0x05)).iter().rev() {
        rec(&mut out, k, v);
    }
    out.push(0);
    out
}

fn serialize_with_witness(t: &Tx) -> Vec<u8> {
    let mut out = t.version.to_le_bytes().to_vec();
    out.extend_from_slice(&[0x00, 0x01]);
    let base = t.serialize_no_witness();
    // Inputs and outputs sit between the version and the locktime.
    out.extend_from_slice(&base[4..base.len() - 4]);
    for i in &t.inputs {
        tx::write_compact(&mut out, i.witness.len() as u64);
        for w in &i.witness {
            tx::write_var_bytes(&mut out, w);
        }
    }
    out.extend_from_slice(&t.locktime.to_le_bytes());
    out
}

fn decoded(bytes: &[u8]) -> Psbt {
    match decode(bytes) {
        DecodeResult::Ok(p) => p,
        other => panic!("{other:?}"),
    }
}

// ------------------------------------------------------------ Relay rebuild

/// The rebuilt PSBT holds exactly the approved unsigned transaction, the
/// witness-stripped funding transaction (P2WPKH only), WITNESS_UTXO and the
/// BIP 84 / BIP 86 derivations, and nothing else.
#[test]
fn rebuild_writes_only_the_canonical_fields() {
    for kind in [ScriptKind::P2wpkh, ScriptKind::P2tr] {
        let f = fixture(kind);
        let wallet = wallet_psbt(&f, true);
        assert_eq!(
            check(&f.ctx, &decoded(&wallet)),
            Decision::Matched,
            "{kind:?}"
        );
        let out = rebuild_bytes(&f.ctx, &wallet, &[]).unwrap();
        let m = maps(&out, 2, 2);

        assert_eq!(m[0], vec![(vec![0x00], f.unsigned.serialize_no_witness())]);
        let stripped = f.funding.serialize_no_witness();
        assert_eq!(
            tx::parse_tx(&stripped, true).unwrap().txid(),
            f.funding.txid()
        );
        for n in 0..2u32 {
            let prev = &f.funding.outputs[1 + n as usize];
            let mut wu = Vec::new();
            tx::write_txout(&mut wu, prev);
            let mut want: Vec<Field> = vec![(vec![0x01], wu)];
            if kind == ScriptKind::P2wpkh {
                want.push((vec![0x00], stripped.clone()));
            }
            want.extend(owner_fields(kind, 0, n, (0x06, 0x16, 0x17)));
            want.sort();
            assert_eq!(m[1 + n as usize], want, "{kind:?} input {n}");
        }
        assert_eq!(m[3], vec![], "{kind:?}: payee output carries nothing");
        let mut change = owner_fields(kind, 1, 0, (0x02, 0x07, 0x05));
        change.sort();
        assert_eq!(m[4], change, "{kind:?}: change output");

        // Re-decoding gives the same transaction and still MATCHes.
        let q = decoded(&out);
        assert_eq!(q.txid, f.unsigned.txid());
        assert_eq!(check(&f.ctx, &q), Decision::Matched);
        // Idempotent: rebuilding the rebuilt PSBT changes nothing.
        assert_eq!(rebuild_bytes(&f.ctx, &out, &[]).unwrap(), out);
        // For tests/cross/embit_relay.py.
        if let Ok(path) = std::env::var("AEGIS_RELAY_DUMP") {
            use std::io::Write;
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .unwrap();
            writeln!(file, "{kind:?} {}", to_hex(&out)).unwrap();
        }
    }
}

/// Two different wallet encodings of the same approved transaction give the
/// same Relay bytes.
#[test]
fn rebuild_is_canonical() {
    let f = fixture(ScriptKind::P2wpkh);
    let a = rebuild_bytes(&f.ctx, &wallet_psbt(&f, true), &[]).unwrap();
    // Built through the generic writer instead (sorted keys, no SIGHASH_TYPE).
    let p = decoded(&wallet_psbt(&f, true));
    let b = rebuild(&f.ctx, &p, std::slice::from_ref(&f.funding)).unwrap();
    assert_eq!(a, b);
    assert_eq!(
        unsigned_tx(&p).serialize_no_witness(),
        f.unsigned.serialize_no_witness()
    );
}

#[test]
fn rebuild_refuses_anything_but_match() {
    let f = fixture(ScriptKind::P2wpkh);
    let mut bad = f.unsigned.clone();
    bad.outputs[0].script = hex(ATTACKER);
    let g = Fixture {
        unsigned: bad,
        ..fixture(ScriptKind::P2wpkh)
    };
    assert_eq!(
        rebuild_bytes(&f.ctx, &wallet_psbt(&g, true), &[]),
        Err(RebuildError::NotMatched(Decision::Reject))
    );
    let mut ctx = f.ctx.clone();
    ctx.chain.synced_at = NOW - 3 * 86400;
    assert_eq!(
        rebuild_bytes(&ctx, &wallet_psbt(&f, true), &[]),
        Err(RebuildError::NotMatched(Decision::Hold))
    );
    assert_eq!(
        rebuild_bytes(&f.ctx, b"psbt\xff\x00", &[]),
        Err(RebuildError::Undecodable)
    );
    // An account type with no Relay profile is named as such, before the
    // checker runs (the checker would HOLD it with `UnsupportedAccount`).
    let mut ctx = f.ctx.clone();
    ctx.account.kind = ScriptKind::P2wsh;
    assert_eq!(
        rebuild_bytes(&ctx, &wallet_psbt(&f, true), &[]),
        Err(RebuildError::UnsupportedAccount)
    );
}

/// Funding from the chain source alone MATCHes, but a P2WPKH Relay PSBT needs
/// the full previous transaction: without it there is no QR; with it from the
/// chain source the bytes equal those built from the wallet's own copy. A
/// transaction that does not hash to the previous txid is ignored.
#[test]
fn p2wpkh_rebuild_needs_the_previous_transaction() {
    let f = fixture(ScriptKind::P2wpkh);
    let mut ctx = f.ctx.clone();
    let ftxid = f.funding.txid();
    ctx.chain.utxos = (1..3u32)
        .map(|v| {
            (
                OutPoint {
                    txid: ftxid,
                    vout: v,
                },
                f.funding.outputs[v as usize].clone(),
            )
        })
        .collect();
    let wallet = wallet_psbt(&f, false);
    assert_eq!(check(&ctx, &decoded(&wallet)), Decision::Matched);
    let missing = RebuildError::MissingPrevTx(OutPoint {
        txid: ftxid,
        vout: 1,
    });
    assert_eq!(rebuild_bytes(&ctx, &wallet, &[]), Err(missing.clone()));
    let mut other = f.funding.clone();
    other.locktime = 1;
    assert_eq!(rebuild_bytes(&ctx, &wallet, &[other]), Err(missing));
    assert_eq!(
        rebuild_bytes(&ctx, &wallet, std::slice::from_ref(&f.funding)).unwrap(),
        rebuild_bytes(&f.ctx, &wallet_psbt(&f, true), &[]).unwrap()
    );
}

/// Two copies disagree: the checker MATCHes on chain-source funding alone,
/// but the previous transaction the phone holds (which hashes to the previous
/// txid) carries a different output. The rebuild refuses rather than carry
/// either copy.
#[test]
fn p2wpkh_rebuild_refuses_a_chain_source_that_disagrees() {
    let f = fixture(ScriptKind::P2wpkh);
    let ftxid = f.funding.txid();
    let mut ctx = f.ctx.clone();
    ctx.chain.utxos = (1..3u32)
        .map(|v| {
            let mut o = f.funding.outputs[v as usize].clone();
            if v == 1 {
                o.value += 100; // stale or corrupted chain data
            }
            (
                OutPoint {
                    txid: ftxid,
                    vout: v,
                },
                o,
            )
        })
        .collect();
    let mut p = decoded(&wallet_psbt(&f, false));
    for i in p.inputs.iter_mut() {
        i.witness_utxo = None;
        i.keys.retain(|k| *k != InputKey::WitnessUtxo);
    }
    assert_eq!(check(&ctx, &p), Decision::Matched);
    assert_eq!(
        rebuild(&ctx, &p, std::slice::from_ref(&f.funding)),
        Err(RebuildError::FundingUnavailable(OutPoint {
            txid: ftxid,
            vout: 1
        }))
    );
}

/// Every Lean vector, written as PSBT bytes: a MATCH rebuilds to a PSBT that
/// decodes to the same transaction and MATCHes again (or, for P2WPKH funding
/// known only from the chain source, is refused for want of the previous
/// transaction); anything else is refused.
#[test]
fn lean_vectors_rebuild_only_on_match() {
    let (mut rebuilt, mut refused, mut missing, mut undecodable) = (0, 0, 0, 0);
    for v in lean_vectors() {
        let m = materialize(&v);
        match rebuild_bytes(&m.ctx, &m.bytes, &[]) {
            Ok(out) => {
                assert_eq!(v.expect, Decision::Matched, "{}", v.name);
                let q = decoded(&out);
                assert_eq!(q.txid, m.expect_psbt.txid, "{}", v.name);
                assert_eq!(check(&m.ctx, &q), Decision::Matched, "{}", v.name);
                rebuilt += 1;
            }
            Err(RebuildError::NotMatched(d)) => {
                assert_ne!(v.expect, Decision::Matched, "{}", v.name);
                assert_eq!(d, v.expect, "{}", v.name);
                refused += 1;
            }
            // r_unsupported_account: refused before the checker runs.
            Err(RebuildError::UnsupportedAccount) => {
                assert_ne!(v.expect, Decision::Matched, "{}", v.name);
                refused += 1;
            }
            Err(RebuildError::MissingPrevTx(o)) => {
                let i = m
                    .expect_psbt
                    .inputs
                    .iter()
                    .find(|i| i.prevout == o)
                    .unwrap();
                assert!(i.non_witness_utxo.is_none(), "{}", v.name);
                assert_eq!(v.expect, Decision::Matched, "{}", v.name);
                missing += 1;
            }
            // r_psbt_v1 and r_taproot_internal_key_compressed do not decode.
            Err(RebuildError::Undecodable) => {
                // The reader's own verdict on the bytes must be the vector's.
                let d = match decode(&m.bytes) {
                    DecodeResult::Unsupported(_) => Decision::Hold,
                    DecodeResult::Malformed(_) => Decision::Reject,
                    DecodeResult::Ok(_) => panic!("{}: decodes", v.name),
                };
                assert_eq!(d, v.expect, "{}", v.name);
                undecodable += 1;
            }
            Err(e) => panic!("{}: {e:?}", v.name),
        }
    }
    // The counts the crate README states: 46 of the 47 MATCH vectors rebuild,
    // one has chain-source-only P2WPKH funding, and the 131 others are refused
    // (2 of them because their bytes do not decode).
    assert_eq!((rebuilt, missing, refused, undecodable), (46, 1, 129, 2));
}

// ------------------------------------------------------------ Summary

/// Hand-worked: 2 P2WPKH inputs and 2 P2WPKH outputs give a base size of
/// 4 + 1 + 2·41 + 1 + 2·(8 + 1 + 22) + 4 = 154 bytes and a nominal witness of
/// 2 + 2·(1 + 1 + 71 + 1 + 33) = 216 weight units, so the weight is
/// 4·154 + 216 = 832 and the vsize 208. 2,081 sat over 208 vB is 10.0048…,
/// shown rounded up as 10.01.
#[test]
fn summary_of_a_payment() {
    let f = fixture(ScriptKind::P2wpkh);
    let s = summarize(&f.ctx, &decoded(&wallet_psbt(&f, true)), Network::Mainnet);
    assert_eq!(s.decision, Decision::Matched);
    assert!(s.findings.is_empty());
    assert_eq!(s.network, Network::Mainnet);
    assert_eq!(s.txid, f.unsigned.txid());

    let pay = &s.outputs[0];
    assert_eq!(pay.role, Role::Payee("Alice".into()));
    assert_eq!((pay.sats, pay.btc.as_str()), (50_000, "0.00050000"));
    assert_eq!(
        pay.address.as_deref(),
        Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
    );
    assert_eq!(
        pay.address_grouped.as_deref(),
        Some("bc1q w508 d6qe jxtd g4y5 r3za rvar y0c5 xw7k v8f3 t4")
    );
    let change = &s.outputs[1];
    assert_eq!(change.role, Role::Change(0));
    assert_eq!((change.sats, change.btc.as_str()), (47_919, "0.00047919"));
    assert_eq!(
        change.address.as_deref(),
        Some("bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el")
    );

    assert_eq!(s.inputs.len(), 2);
    assert_eq!(s.inputs[0].outpoint.vout, 1);
    assert_eq!(s.inputs[0].sats, Some(IN_A));
    assert_eq!(s.inputs[1].sats, Some(IN_B));
    let mut shown = f.funding.txid();
    shown.reverse();
    assert_eq!(s.inputs[0].txid_display, to_hex(&shown));

    assert_eq!(s.vsize, 208);
    assert_eq!(s.fee, Some(FEE));
    assert_eq!(s.fee_rate.as_deref(), Some("10.01"));
    assert_eq!(s.debit, Some(PAY + FEE));
    assert_eq!(s.release_time, None);
}

#[test]
fn summary_of_a_waiting_payment() {
    let mut f = fixture(ScriptKind::P2tr);
    f.ctx.payees[0].enrolled_at = NOW - 3600;
    let s = summarize(&f.ctx, &decoded(&wallet_psbt(&f, true)), Network::Signet);
    assert_eq!(s.decision, Decision::Wait);
    assert_eq!(s.findings, vec![Finding::PayeeCoolingOff("Alice".into())]);
    assert_eq!(s.release_time, Some((NOW - 3600 + 86400) as u128));
    assert_eq!(s.network, Network::Signet);
    assert!(s.outputs[0].address.as_deref().unwrap().starts_with("tb1q"));
    // BIP 86 internal 1/0 output key, on signet.
    assert_eq!(s.outputs[1].role, Role::Change(0));
    assert_eq!(
        s.outputs[1].address,
        address(Network::Signet, &vector_key(ScriptKind::P2tr, 1, 0).1)
    );
}

/// A cap-only WAIT releases a day after Confirm; with a payee still cooling
/// off as well, the later of the two; with nothing held, none.
#[test]
fn release_time_takes_the_later_end() {
    let mut f = fixture(ScriptKind::P2wpkh);
    let p = decoded(&wallet_psbt(&f, true));
    let cap = Finding::PaymentCapExceeded(1);
    let cooling = Finding::PayeeCoolingOff("Alice".into());
    assert_eq!(
        release_time(&f.ctx, &p, std::slice::from_ref(&cap)),
        Some((NOW + 86400) as u128)
    );
    f.ctx.payees[0].enrolled_at = NOW + 3600;
    assert_eq!(
        release_time(&f.ctx, &p, &[cooling.clone(), cap.clone()]),
        Some((NOW + 3600 + 86400) as u128)
    );
    f.ctx.payees[0].enrolled_at = NOW - 3600;
    assert_eq!(
        release_time(&f.ctx, &p, &[cap.clone(), cooling]),
        Some((NOW + 86400) as u128)
    );
    // A fresh Confirm is dated by the later clock, so with the phone clock
    // behind the chain the cap releases a day after the median time past, as
    // `State::confirm` would record it.
    let mut behind = f.ctx.clone();
    behind.now = behind.chain.mtp - 600;
    assert_eq!(
        release_time(&behind, &p, std::slice::from_ref(&cap)),
        Some((behind.chain.mtp + 86400) as u128)
    );
    // A hold record that covers the cap fixes its release at a day after
    // the recorded Confirm, even while the median time past lags. A record
    // that does not cover it (cooling-off only, here) needs a fresh Confirm,
    // so the release is a day after now, as `waived` would require.
    let limit = f.ctx.rules.payment_cap;
    f.ctx.hold = Some(HoldRecord {
        txid: p.txid,
        confirmed_at: NOW - 86400,
        tip_at_confirm: 200,
        caps: vec![(CapKind::Payment, limit)],
    });
    f.ctx.chain.mtp = NOW - 90_000;
    let over = Finding::PaymentCapExceeded(1);
    assert_eq!(
        release_time(&f.ctx, &p, std::slice::from_ref(&over)),
        Some(NOW as u128)
    );
    assert_eq!(
        release_time(&f.ctx, &p, &[Finding::HoldNotReleased]),
        Some(NOW as u128)
    );
    f.ctx.hold.as_mut().unwrap().caps.clear();
    assert_eq!(
        release_time(&f.ctx, &p, std::slice::from_ref(&over)),
        Some((NOW + 86400) as u128)
    );
    f.ctx.hold = None;
    // With the chain's median time lagging the phone clock, a payee whose
    // cooling-off ended 100 s ago on the phone clock is still WAIT, and the
    // release time is that end, below `now`.
    f.ctx.chain.mtp = NOW - 90_000;
    f.ctx.payees[0].enrolled_at = NOW - 86_500;
    let s = summarize(&f.ctx, &p, Network::Mainnet);
    assert_eq!(s.decision, Decision::Wait);
    assert_eq!(s.release_time, Some((NOW - 100) as u128));
    f.ctx.payees[0].enrolled_at = NOW - 3600;
    f.ctx.chain.mtp = NOW - 3600;
    assert_eq!(release_time(&f.ctx, &p, &[Finding::SplitChange]), None);
    assert_eq!(release_time(&f.ctx, &p, &[]), None);
}

/// Two entries share the name "Alice": an old address long out of cooling
/// off, and the paid address, added an hour ago. The release time is the paid
/// entry's (found by script), never the old entry's past end.
#[test]
fn release_time_uses_the_paid_entry_when_names_repeat() {
    let mut f = fixture(ScriptKind::P2wpkh);
    let old = Payee {
        scripts: vec![hex("00141111111111111111111111111111111111111111")],
        enrolled_at: NOW - 30 * 86400,
        ..f.ctx.payees[0].clone()
    };
    f.ctx.payees[0].enrolled_at = NOW - 3600;
    f.ctx.payees.insert(0, old);
    let s = summarize(&f.ctx, &decoded(&wallet_psbt(&f, true)), Network::Mainnet);
    assert_eq!(s.decision, Decision::Wait);
    assert_eq!(s.findings, vec![Finding::PayeeCoolingOff("Alice".into())]);
    assert_eq!(s.release_time, Some((NOW - 3600 + 86400) as u128));
}

/// Funding a finding disputes is never shown as an amount, and neither is a
/// Taproot WITNESS_UTXO claim in a P2WPKH account. A Taproot account's
/// WITNESS_UTXO-only funding is shown, marked as a claim.
#[test]
fn summary_hides_disputed_and_unverified_funding() {
    // P2TR: a NON_WITNESS_UTXO that does not hash to the previous txid.
    let f = fixture(ScriptKind::P2tr);
    let mut p = decoded(&wallet_psbt(&f, true));
    p.inputs[0].non_witness_utxo.as_mut().unwrap().txid = [0xaa; 32];
    let s = summarize(&f.ctx, &p, Network::Mainnet);
    assert_eq!(s.decision, Decision::Reject);
    assert!(s
        .findings
        .contains(&Finding::PrevTxMismatch(p.inputs[0].prevout)));
    assert_eq!((s.inputs[0].sats, s.inputs[0].source), (None, None));
    assert_eq!(s.inputs[1].sats, Some(IN_B));
    assert_eq!((s.fee, s.debit, s.fee_rate), (None, None, None));

    // P2TR: a WITNESS_UTXO that disagrees with the verified previous output.
    let mut p = decoded(&wallet_psbt(&f, true));
    p.inputs[1].witness_utxo.as_mut().unwrap().value += 1;
    let s = summarize(&f.ctx, &p, Network::Mainnet);
    assert!(s
        .findings
        .contains(&Finding::FundingConflict(p.inputs[1].prevout)));
    assert_eq!(s.inputs[1].sats, None);
    assert_eq!((s.fee, s.debit), (None, None));

    // P2WPKH account, no NON_WITNESS_UTXO, forged Taproot WITNESS_UTXOs.
    let g = fixture(ScriptKind::P2wpkh);
    let mut p = decoded(&wallet_psbt(&g, false));
    for i in p.inputs.iter_mut() {
        i.witness_utxo = Some(TxOut {
            value: 60_000,
            script: vector_key(ScriptKind::P2tr, 0, 0).1,
        });
    }
    let s = summarize(&g.ctx, &p, Network::Mainnet);
    // The claimed P2TR scripts are not in the P2WPKH account, so each input
    // is InputNotOwned (HOLD; no derivation check runs). The inflated claimed
    // total, 120,000 against 97,919 out, makes the fee 22,081, above the
    // 4,160 cap (20 sat/vB x 208 vB), so FeeOverCap makes it REJECT.
    assert!(
        s.findings
            .contains(&Finding::InputNotOwned(p.inputs[0].prevout)),
        "{:?}",
        s.findings
    );
    assert!(
        s.findings.iter().any(|f| matches!(
            f,
            Finding::FeeOverCap {
                fee: 22_081,
                cap: 4_160
            }
        )),
        "{:?}",
        s.findings
    );
    assert_eq!(s.decision, Decision::Reject);
    assert!(s
        .inputs
        .iter()
        .all(|i| i.sats.is_none() && i.source.is_none()));
    assert_eq!((s.fee, s.debit, s.fee_rate), (None, None, None));

    // P2TR account, WITNESS_UTXO only, one claim on a script the owner does
    // not hold: the unverified amount is not shown or summed.
    let mut p = decoded(&wallet_psbt(&f, false));
    let mut foreign = vec![0x51, 0x20];
    foreign.extend([0x66; 32]);
    p.inputs[0].witness_utxo = Some(TxOut {
        value: 1_000_000,
        script: foreign,
    });
    let s = summarize(&f.ctx, &p, Network::Mainnet);
    assert!(s
        .findings
        .contains(&Finding::InputNotOwned(p.inputs[0].prevout)));
    assert_ne!(s.decision, Decision::Matched);
    assert_eq!((s.inputs[0].sats, s.inputs[0].source), (None, None));
    assert_eq!(s.inputs[1].sats, Some(IN_B));
    assert_eq!((s.fee, s.debit, s.fee_rate), (None, None, None));

    // An input spent twice: neither copy's amount is summed.
    let mut p = decoded(&wallet_psbt(&f, true));
    p.inputs[1] = p.inputs[0].clone();
    let s = summarize(&f.ctx, &p, Network::Mainnet);
    assert!(s
        .findings
        .contains(&Finding::DuplicateInput(p.inputs[0].prevout)));
    assert!(s.inputs.iter().all(|i| i.sats.is_none()));
    assert_eq!((s.fee, s.debit, s.fee_rate), (None, None, None));

    // P2TR account, WITNESS_UTXO only: MATCH, amounts shown as claims.
    let s = summarize(&f.ctx, &decoded(&wallet_psbt(&f, false)), Network::Mainnet);
    assert_eq!(s.decision, Decision::Matched);
    assert_eq!(s.inputs[0].sats, Some(IN_A));
    assert!(s
        .inputs
        .iter()
        .all(|i| i.source == Some(FundingSource::TaprootClaim)));
    assert_eq!(s.fee, Some(FEE));
    // With the previous transaction, the same amounts are verified.
    let s = summarize(&f.ctx, &decoded(&wallet_psbt(&f, true)), Network::Mainnet);
    assert!(s
        .inputs
        .iter()
        .all(|i| i.source == Some(FundingSource::Verified)));
}

#[test]
fn summary_shows_unknown_outputs_and_unknown_amounts() {
    let f = fixture(ScriptKind::P2wpkh);
    let mut p = decoded(&wallet_psbt(&f, true));
    p.outputs[0].txout.script = hex(ATTACKER);
    let s = summarize(&f.ctx, &p, Network::Mainnet);
    assert_eq!(s.decision, Decision::Reject);
    assert_eq!(s.outputs[0].role, Role::Unknown);
    assert_eq!(s.outputs[0].script, hex(ATTACKER));
    assert_eq!(
        s.outputs[0].address.as_deref(),
        Some("bc1qvenxvenxvenxvenxvenxvenxvenxvenxggpksv")
    );

    // Without funding evidence for input 1, its amount, the fee and the debit
    // are unknown, never zero.
    let mut p = decoded(&wallet_psbt(&f, true));
    p.inputs[1].non_witness_utxo = None;
    p.inputs[1].witness_utxo = None;
    let s = summarize(&f.ctx, &p, Network::Mainnet);
    assert_eq!(s.decision, Decision::Hold);
    assert_eq!(s.inputs[0].sats, Some(IN_A));
    assert_eq!(s.inputs[1].sats, None);
    assert_eq!((s.fee, s.debit, s.fee_rate), (None, None, None));
    // Still unknown when input 0's amount alone covers every output: a
    // missing amount is never left out of the sum.
    for o in p.outputs.iter_mut() {
        o.txout.value = 1_000;
    }
    let s = summarize(&f.ctx, &p, Network::Mainnet);
    assert_eq!(s.inputs[0].sats, Some(IN_A));
    assert_eq!((s.fee, s.debit, s.fee_rate), (None, None, None));
}

/// `owner_keys` is `locate` as a map, including for scripts past the bound
/// and scripts the account does not hold.
#[test]
fn owner_keys_equals_locate() {
    for kind in [ScriptKind::P2wpkh, ScriptKind::P2tr] {
        let f = fixture(kind);
        let a = &f.ctx.account;
        let m = owner_keys(a);
        let mut scripts: Vec<Vec<u8>> = a.keys.iter().map(|k| k.script.clone()).collect();
        scripts.push(hex(ATTACKER));
        for s in &scripts {
            assert_eq!(m.get(s.as_slice()).copied(), locate(a, s));
        }
    }
}

#[test]
fn summary_depends_on_output_order() {
    let f = fixture(ScriptKind::P2wpkh);
    let mut swapped = f.unsigned.clone();
    swapped.outputs.swap(0, 1);
    let g = Fixture {
        unsigned: swapped,
        ..fixture(ScriptKind::P2wpkh)
    };
    let a = summarize(&f.ctx, &decoded(&wallet_psbt(&f, true)), Network::Mainnet);
    let p = decoded(&wallet_psbt(&g, true));
    let b = summarize(&f.ctx, &p, Network::Mainnet);
    assert_ne!(a, b);
    assert_eq!(b.outputs[0].role, Role::Change(0));
}

#[test]
fn display_helpers() {
    assert_eq!(btc(0), "0.00000000");
    assert_eq!(btc(1), "0.00000001");
    assert_eq!(btc(2_100_000_000_000_000), "21000000.00000000");
    assert_eq!(btc(123_456_789), "1.23456789");
    assert_eq!(fee_rate(1000, 100).as_deref(), Some("10.00"));
    assert_eq!(fee_rate(1001, 100).as_deref(), Some("10.01"));
    assert_eq!(fee_rate(1, 3).as_deref(), Some("0.34"));
    assert_eq!(fee_rate(5, 0), None);
}

/// Parity of `release_time` with the rules over every Lean WAIT vector: if
/// the owner confirms now (keeping the vector's hold record when the rules
/// would waive every exceeded cap with it, otherwise recording a fresh one at
/// the later of `now` and the MTP, as `State::confirm` dates it, that covers them), then with both clocks at the release time and a fresh sync the
/// transaction is no longer WAIT, and one second earlier it still is.
#[test]
fn release_time_is_when_lean_wait_vectors_release() {
    let mut n = 0;
    for v in lean_vectors() {
        if v.expect != Decision::Wait {
            continue;
        }
        let (ctx, p) = (&v.ctx, &v.psbt);
        let fs = findings(ctx, p);
        let r = release_time(ctx, p, &fs).unwrap_or_else(|| panic!("{}: no release", v.name));
        let caps: Vec<CapKind> = fs
            .iter()
            .filter_map(|f| match f {
                Finding::PayeeCapExceeded(x) => Some(CapKind::Payee(x.clone())),
                Finding::PayeeDayCapExceeded(x) => Some(CapKind::PayeeDay(x.clone())),
                Finding::PayeeMonthCapExceeded(x) => Some(CapKind::PayeeMonth(x.clone())),
                Finding::PaymentCapExceeded(_) => Some(CapKind::Payment),
                Finding::DayCapExceeded(_) => Some(CapKind::Day),
                Finding::MonthCapExceeded(_) => Some(CapKind::Month),
                _ => None,
            })
            .collect();
        let mut confirmed = ctx.clone();
        // The vector's hold covers a cap when the rules would waive it once
        // enough time has passed (`waived` with both clocks well past release).
        let kept = ctx.hold.as_ref().filter(|h| {
            let mut later = ctx.clone();
            let t = h.confirmed_at + 10 * 86_400;
            (later.now, later.chain.mtp, later.chain.synced_at) = (t, t, t);
            h.txid == p.txid && caps.iter().all(|c| waived(&later, p, c))
        });
        if kept.is_none() && !caps.is_empty() {
            confirmed.hold = Some(HoldRecord {
                txid: p.txid,
                confirmed_at: ctx.now.max(ctx.chain.mtp),
                tip_at_confirm: ctx.chain.tip,
                caps: caps.iter().map(|c| (c.clone(), 0)).collect(),
            });
        }
        let at = |t: u128| {
            let t = u64::try_from(t).expect("release fits u64");
            let mut c = confirmed.clone();
            c.now = t;
            c.chain.mtp = t;
            c.chain.synced_at = t;
            check(&c, p)
        };
        assert_ne!(
            at(r),
            Decision::Wait,
            "{}: still WAIT at release {r}",
            v.name
        );
        assert_eq!(at(r - 1), Decision::Wait, "{}: released before {r}", v.name);
        n += 1;
    }
    // The count the crate README states.
    assert_eq!(n, 31);
}
