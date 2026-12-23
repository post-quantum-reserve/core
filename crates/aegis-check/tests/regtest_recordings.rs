//! The three regtest recordings of `aegis/payments/experiments/regtest`
//! (Bitcoin Core 29.0 and a Trezor T2T1 2.10.0 emulator, #233), written as the
//! PSBT v0 a wallet would hand the phone, then checked.
//!
//! Independent checks first: the scripts this crate derives from each
//! recording's tpub must be the scripts Core funded, and the txid this crate
//! hashes must be the txid Core reported. Then the honest PSBT must MATCH and
//! each tampered variant must not.

mod support;

use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::psbt::{check_bytes, decode, DecodeResult};
use aegis_check::rules::*;
use aegis_check::tx::{self, Tx};
use serde_json::Value;
use support::{hex, repo_file, to_hex};

const H: u32 = 0x8000_0000;
const NOW: u64 = 1_800_000_000;
const FINGERPRINT: [u8; 4] = [0xa5, 0x0e, 0x91, 0x5c];
const ATTACKER: &str = "0014666666666666666666666666666666666666666666";

struct Recording {
    name: &'static str,
    enrollment: Enrollment,
    funding_raw: Vec<u8>,
    funding: Tx,
    unsigned: Tx,
    /// Path (chain, index) of each input, from the instruction.
    paths: Vec<(u32, u32)>,
    change: (Chain, u32),
    recipient: Vec<u8>,
    amount: u64,
    fee_cap: u64,
    debit_cap: u64,
    txid_display: String,
    confirmations: u64,
}

fn display(txid: &[u8; 32]) -> String {
    let mut r = *txid;
    r.reverse();
    to_hex(&r)
}

fn load(name: &'static str) -> Recording {
    let d: Value = serde_json::from_str(&repo_file(&format!(
        "aegis/payments/experiments/regtest/{name}"
    )))
    .unwrap();
    let ins = &d["instruction"];
    let funding_raw = hex(d["funding"].as_str().unwrap());
    let funding = tx::parse_tx(&funding_raw, true).unwrap();
    let unsigned = tx::parse_tx(&hex(d["approved"].as_str().unwrap()), false).unwrap();
    let paths = ins["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            let p: Vec<u32> = i["path"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x.as_u64().unwrap() as u32)
                .collect();
            assert_eq!(
                &p[..3],
                &[84 + H, 1 + H, H],
                "{name}: BIP84 testnet account 0"
            );
            (p[3], p[4])
        })
        .collect();
    Recording {
        name,
        enrollment: Enrollment {
            kind: ScriptKind::P2wpkh,
            xpub: Xpub::parse(ins["account"].as_str().unwrap()).unwrap(),
            fingerprint: FINGERPRINT,
            account_path: vec![84 + H, 1 + H, H],
        },
        funding_raw,
        funding,
        unsigned,
        paths,
        change: (Chain::Internal, d["change_index"].as_u64().unwrap() as u32),
        recipient: hex(ins["recipient_script"].as_str().unwrap()),
        amount: ins["amount"].as_u64().unwrap(),
        fee_cap: ins["fee_cap"].as_u64().unwrap(),
        debit_cap: ins["debit_cap"].as_u64().unwrap(),
        txid_display: d["txid"].as_str().unwrap().to_string(),
        confirmations: d["confirmations"].as_u64().unwrap(),
    }
}

fn chain_of(n: u32) -> Chain {
    if n == 0 {
        Chain::External
    } else {
        Chain::Internal
    }
}

/// The phone's state for the recording: the payee enrolled a month ago with a
/// cap of the instructed amount, the instruction's fee and debit caps, the
/// funding outputs in chain history and confirmed.
fn context(r: &Recording) -> Context {
    let highest = |c: u32| r.paths.iter().filter(|p| p.0 == c).map(|p| p.1).max();
    let account = r.enrollment.account(
        PerChain {
            external: highest(0),
            internal: highest(1),
        },
        PerChain {
            external: 20,
            internal: 20,
        },
    );
    let ftxid = r.funding.txid();
    let used = r
        .unsigned
        .inputs
        .iter()
        .map(|i| r.funding.outputs[i.prevout.vout as usize].script.clone())
        .collect();
    Context {
        now: NOW,
        account,
        payees: vec![Payee {
            name: "recipient".into(),
            scripts: vec![r.recipient.clone()],
            enrolled_at: NOW - 30 * 86400,
            cooling_off: 86400,
            cap: Some(r.amount),
            day_cap: None,
            month_cap: None,
        }],
        rules: Rules {
            fee_rate_cap: 10,
            fee_cap: r.fee_cap,
            payment_cap: r.debit_cap,
            day_cap: 10 * r.debit_cap,
            month_cap: 100 * r.debit_cap,
            allow_rbf: true,
        },
        history: vec![],
        chain: ChainState {
            tip: 200,
            synced_at: NOW - 60,
            utxos: vec![],
            used,
            reserved: vec![],
            confirmations: r
                .unsigned
                .inputs
                .iter()
                .map(|i| {
                    (
                        OutPoint {
                            txid: ftxid,
                            vout: i.prevout.vout,
                        },
                        r.confirmations,
                    )
                })
                .collect(),
            mtp: NOW - 3600,
        },
        intended: Some(Intended {
            payee: "recipient".into(),
            amount: r.amount,
            script: None,
        }),
        hold: None,
    }
}

fn record(out: &mut Vec<u8>, key_type: u8, key_data: &[u8], value: &[u8]) {
    let mut key = vec![key_type];
    key.extend_from_slice(key_data);
    tx::write_var_bytes(out, &key);
    tx::write_var_bytes(out, value);
}

fn origin_value(path: &[u32]) -> Vec<u8> {
    let mut v = FINGERPRINT.to_vec();
    for p in path {
        v.extend_from_slice(&p.to_le_bytes());
    }
    v
}

/// The PSBT v0 Core's `walletcreatefundedpsbt` would produce for the approved
/// transaction: full funding transaction and witness UTXO on each input, key
/// origins on the inputs and the change output.
fn psbt_bytes(
    r: &Recording,
    unsigned: &Tx,
    funding_raw: &[u8],
    change_path: (u32, u32),
) -> Vec<u8> {
    let mut out = b"psbt\xff".to_vec();
    record(&mut out, 0x00, &[], &unsigned.serialize_no_witness());
    out.push(0);
    for (i, (c, n)) in unsigned.inputs.iter().zip(&r.paths) {
        let k = r.enrollment.derive(chain_of(*c), *n).unwrap();
        record(&mut out, 0x00, &[], funding_raw);
        let mut wu = Vec::new();
        tx::write_txout(&mut wu, &r.funding.outputs[i.prevout.vout as usize]);
        record(&mut out, 0x01, &[], &wu);
        record(&mut out, 0x06, &k.origin.key, &origin_value(&k.origin.path));
        out.push(0);
    }
    let change_script = r.enrollment.derive(r.change.0, r.change.1).unwrap().script;
    for o in &unsigned.outputs {
        if o.script == change_script {
            let k = r
                .enrollment
                .derive(chain_of(change_path.0), change_path.1)
                .unwrap();
            let mut path = r.enrollment.account_path.clone();
            path.extend([change_path.0, change_path.1]);
            record(&mut out, 0x02, &k.origin.key, &origin_value(&path));
        }
        out.push(0);
    }
    out
}

const NAMES: [&str; 3] = ["one.json", "fixture.json", "three.json"];

#[test]
fn derived_scripts_and_txids_agree_with_core() {
    for name in NAMES {
        let r = load(name);
        for (i, (c, n)) in r.unsigned.inputs.iter().zip(&r.paths) {
            assert_eq!(
                i.prevout.txid,
                r.funding.txid(),
                "{name}: spends the funding tx"
            );
            let k = r.enrollment.derive(chain_of(*c), *n).unwrap();
            assert_eq!(
                k.script, r.funding.outputs[i.prevout.vout as usize].script,
                "{name}: {c}/{n}"
            );
        }
        assert_eq!(display(&r.unsigned.txid()), r.txid_display, "{name}: txid");
        let change = r.enrollment.derive(r.change.0, r.change.1).unwrap().script;
        assert!(
            r.unsigned.outputs.iter().any(|o| o.script == change),
            "{name}: change output"
        );
        assert!(r
            .unsigned
            .outputs
            .iter()
            .any(|o| o.script == r.recipient && o.value == r.amount));
    }
}

#[test]
fn honest_recordings_match() {
    for name in NAMES {
        let r = load(name);
        let ctx = context(&r);
        let bytes = psbt_bytes(&r, &r.unsigned, &r.funding_raw, (1, r.change.1));
        let DecodeResult::Ok(p) = decode(&bytes) else {
            panic!("{name}: decode")
        };
        assert_eq!(display(&p.txid), r.txid_display);
        let fs = findings(&ctx, &p);
        assert_eq!(check(&ctx, &p), Decision::Matched, "{name}: {fs:?}");
    }
}

fn expect(
    name: &str,
    what: &str,
    got: (Decision, Vec<Finding>),
    want: Decision,
    has: impl Fn(&Finding) -> bool,
) {
    assert_eq!(got.0, want, "{name} {what}: {:?}", got.1);
    assert!(got.1.iter().any(has), "{name} {what}: {:?}", got.1);
}

#[test]
fn tampered_recordings_do_not_match() {
    for name in NAMES {
        let r = load(name);
        let ctx = context(&r);
        let change = (1, r.change.1);

        // Recipient swapped for an attacker script.
        let mut redirected = r.unsigned.clone();
        for o in redirected.outputs.iter_mut() {
            if o.script == r.recipient {
                o.script = hex(ATTACKER);
            }
        }
        expect(
            name,
            "redirected",
            check_bytes(&ctx, &psbt_bytes(&r, &redirected, &r.funding_raw, change)),
            Decision::Reject,
            |f| matches!(f, Finding::UnknownOutput(_)),
        );

        // Payment raised by 1,000 sats out of the change: the intended amount no longer holds.
        let mut raised = r.unsigned.clone();
        for o in raised.outputs.iter_mut() {
            if o.script == r.recipient {
                o.value += 1000;
            } else {
                o.value -= 1000;
            }
        }
        expect(
            name,
            "raised",
            check_bytes(&ctx, &psbt_bytes(&r, &raised, &r.funding_raw, change)),
            Decision::Reject,
            |f| matches!(f, Finding::IntendedAmountMismatch(_)),
        );

        // Funding transaction altered: its hash no longer matches the outpoint.
        let mut forged = r.funding.clone();
        forged.outputs[1].value += 1;
        let forged_raw = forged.serialize_no_witness();
        expect(
            name,
            "forged funding",
            check_bytes(&ctx, &psbt_bytes(&r, &r.unsigned, &forged_raw, change)),
            Decision::Reject,
            |f| matches!(f, Finding::PrevTxMismatch(_)),
        );

        // Change key origin pointing far outside the window.
        expect(
            name,
            "far change origin",
            check_bytes(
                &ctx,
                &psbt_bytes(&r, &r.unsigned, &r.funding_raw, (1, 999_999)),
            ),
            Decision::Reject,
            |f| matches!(f, Finding::OutputDerivationMismatch(_)),
        );

        // Trailing byte and a duplicated record: malformed bytes are REJECT.
        let mut trailing = psbt_bytes(&r, &r.unsigned, &r.funding_raw, change);
        trailing.push(0);
        assert_eq!(
            check_bytes(&ctx, &trailing).0,
            Decision::Reject,
            "{name}: trailing"
        );
        let honest = psbt_bytes(&r, &r.unsigned, &r.funding_raw, change);
        let mut dup = b"psbt\xff".to_vec();
        record(&mut dup, 0x00, &[], &r.unsigned.serialize_no_witness());
        dup.extend_from_slice(&honest[5..]);
        assert!(
            matches!(decode(&dup), DecodeResult::Malformed(_)),
            "{name}: duplicate key"
        );
        assert_eq!(check_bytes(&ctx, &dup).0, Decision::Reject);
    }
}

#[test]
fn chain_state_changes_the_decision() {
    let r = load("fixture.json");
    let bytes = psbt_bytes(&r, &r.unsigned, &r.funding_raw, (1, r.change.1));

    // Chain data a day and a minute old: HOLD.
    let mut stale = context(&r);
    stale.chain.synced_at = NOW - 86400 - 60;
    expect(
        "fixture",
        "stale",
        check_bytes(&stale, &bytes),
        Decision::Hold,
        |f| *f == Finding::StaleChainData,
    );

    // The change script already seen on chain: not fresh, so unknown.
    let mut reused = context(&r);
    reused
        .chain
        .used
        .push(r.enrollment.derive(r.change.0, r.change.1).unwrap().script);
    expect(
        "fixture",
        "change reused",
        check_bytes(&reused, &bytes),
        Decision::Reject,
        |f| matches!(f, Finding::UnknownOutput(_)),
    );

    // A tighter debit cap than the payment: WAIT (§5.6), then released by a
    // hold record for this exact txid once a day has passed on both clocks.
    let mut tight = context(&r);
    tight.rules.payment_cap = r.amount;
    expect(
        "fixture",
        "debit cap",
        check_bytes(&tight, &bytes),
        Decision::Wait,
        |f| matches!(f, Finding::PaymentCapExceeded(_)),
    );
    let record = |txid, confirmed_at, caps| HoldRecord {
        txid,
        confirmed_at,
        tip_at_confirm: 200,
        caps,
    };
    let txid = r.unsigned.txid();
    let mut released = tight.clone();
    released.hold = Some(record(
        txid,
        NOW - 86400 - 7200,
        vec![(CapKind::Payment, r.amount)],
    ));
    assert_eq!(
        check_bytes(&released, &bytes).0,
        Decision::Matched,
        "released hold"
    );
    // The cap tightened below the limit recorded at Confirm: not covered.
    let mut tightened = released.clone();
    tightened.rules.payment_cap = r.amount - 1;
    assert_eq!(
        check_bytes(&tightened, &bytes).0,
        Decision::Wait,
        "cap tightened"
    );
    // Same record before the median time past has caught up: still WAIT.
    let mut early = released.clone();
    early.chain.mtp = NOW - 86400 - 7200 + 86400 - 1;
    assert_eq!(
        check_bytes(&early, &bytes).0,
        Decision::Wait,
        "MTP not yet past"
    );
    // A record for another transaction, or one listing another cap, releases nothing.
    let mut other = tight.clone();
    other.hold = Some(record(
        [7; 32],
        NOW - 2 * 86400,
        vec![(CapKind::Payment, r.amount)],
    ));
    assert_eq!(check_bytes(&other, &bytes).0, Decision::Wait, "other txid");
    let mut wrong_cap = tight.clone();
    wrong_cap.hold = Some(record(
        txid,
        NOW - 2 * 86400,
        vec![(CapKind::Day, 10 * r.debit_cap)],
    ));
    assert_eq!(
        check_bytes(&wrong_cap, &bytes).0,
        Decision::Wait,
        "other cap"
    );
}

// ------------------------------------------------------------ §5.4 signed return

use aegis_check::signed::{check_signed, Approved, SignedFinding};
use aegis_check::tx::sha256d;
use k256::elliptic_curve::PrimeField;

/// The approval of the honest recording, and the signed transaction the Trezor
/// produced and Core mined.
fn approval(r: &Recording) -> (Approved, Tx, Vec<u8>) {
    let ctx = context(r);
    let bytes = psbt_bytes(r, &r.unsigned, &r.funding_raw, (1, r.change.1));
    let DecodeResult::Ok(p) = decode(&bytes) else {
        panic!("decode")
    };
    let a = Approved::new(&ctx, &p).expect("MATCH");
    let d: Value = serde_json::from_str(&repo_file(&format!(
        "aegis/payments/experiments/regtest/{}",
        r.name
    )))
    .unwrap();
    let raw = hex(d["signed"].as_str().unwrap());
    (a, tx::parse_tx(&raw, true).unwrap(), raw)
}

/// An unfinalized (`finalized = false`) or finalized PSBT v0 return carrying
/// the signed transaction's witnesses.
fn signed_psbt(unsigned: &Tx, signed: &Tx, finalized: bool) -> Vec<u8> {
    let mut out = b"psbt\xff".to_vec();
    record(&mut out, 0x00, &[], &unsigned.serialize_no_witness());
    out.push(0);
    for i in &signed.inputs {
        if finalized {
            let mut w = Vec::new();
            tx::write_compact(&mut w, i.witness.len() as u64);
            for item in &i.witness {
                tx::write_var_bytes(&mut w, item);
            }
            record(&mut out, 0x08, &[], &w);
        } else {
            record(&mut out, 0x02, &i.witness[1], &i.witness[0]);
        }
        out.push(0);
    }
    out.resize(out.len() + unsigned.outputs.len(), 0);
    out
}

fn wtxid_display(raw: &[u8]) -> String {
    display(&sha256d(raw))
}

#[test]
fn signed_recordings_match_in_every_return_form() {
    for name in NAMES {
        let r = load(name);
        let (a, signed, raw) = approval(&r);
        let d: Value = serde_json::from_str(&repo_file(&format!(
            "aegis/payments/experiments/regtest/{name}"
        )))
        .unwrap();
        // Independent anchor: Core's wtxid for the transaction it mined.
        assert_eq!(
            wtxid_display(&raw),
            d["wtxid"].as_str().unwrap(),
            "{name}: wtxid"
        );
        for (form, bytes) in [
            ("raw", raw.clone()),
            ("partial sigs", signed_psbt(&r.unsigned, &signed, false)),
            ("finalized", signed_psbt(&r.unsigned, &signed, true)),
        ] {
            let c = check_signed(&a, &bytes);
            assert_eq!(
                c.decision,
                Decision::Matched,
                "{name} {form}: {:?}",
                c.findings
            );
            assert_eq!(
                c.tx.as_deref(),
                Some(&raw[..]),
                "{name} {form}: broadcast bytes"
            );
        }
    }
}

fn rejects(a: &Approved, bytes: &[u8], what: &str, want: SignedFinding) {
    let c = check_signed(a, bytes);
    assert_eq!(c.decision, want.severity(), "{what}: {:?}", c.findings);
    assert!(c.findings.contains(&want), "{what}: {:?}", c.findings);
    assert_eq!(c.tx, None, "{what}");
}

/// Re-encode an ECDSA signature (with its sighash byte) with S replaced by n − S.
fn high_s(sig: &[u8]) -> Vec<u8> {
    let (r, s) = aegis_check::signed::strict_der(sig).unwrap();
    let mut s32 = [0u8; 32];
    let s = if s.len() == 33 { &s[1..] } else { s };
    s32[32 - s.len()..].copy_from_slice(s);
    let neg = -k256::Scalar::from_repr(s32.into()).unwrap();
    let mut s_new = neg.to_repr().to_vec();
    if s_new[0] & 0x80 != 0 {
        s_new.insert(0, 0);
    }
    let mut out = vec![0x30, 0, 0x02, r.len() as u8];
    out.extend_from_slice(r);
    out.extend([0x02, s_new.len() as u8]);
    out.extend_from_slice(&s_new);
    out[1] = (out.len() - 2) as u8;
    out.push(sig[sig.len() - 1]);
    out
}

#[test]
fn tampered_signed_returns_do_not_match() {
    for name in NAMES {
        let r = load(name);
        let (a, signed, _) = approval(&r);
        let edit = |f: &dyn Fn(&mut Tx)| {
            let mut t = signed.clone();
            f(&mut t);
            t.serialize()
        };
        let last = signed.inputs.len() - 1;

        rejects(
            &a,
            &edit(&|t| t.outputs[0].value -= 1),
            "output changed",
            SignedFinding::NotApproved,
        );
        rejects(
            &a,
            &edit(&|t| t.locktime += 1),
            "locktime changed",
            SignedFinding::NotApproved,
        );
        rejects(
            &a,
            &edit(&|t| t.inputs[0].script_sig = vec![0x00]),
            "scriptSig",
            SignedFinding::ScriptSigNotEmpty(0),
        );
        rejects(
            &a,
            &edit(&|t| t.inputs[0].witness.push(vec![])),
            "extra item",
            SignedFinding::WitnessShape(0),
        );
        rejects(
            &a,
            &edit(&|t| t.inputs[last].witness.clear()),
            "missing witness",
            SignedFinding::WitnessShape(last),
        );
        rejects(
            &a,
            &edit(&|t| *t.inputs[0].witness[0].last_mut().unwrap() = 0x81),
            "ALL|ANYONECANPAY",
            SignedFinding::SighashNotAll(0),
        );
        rejects(
            &a,
            &edit(&|t| *t.inputs[0].witness[0].last_mut().unwrap() = 0x03),
            "SINGLE",
            SignedFinding::SighashNotAll(0),
        );
        rejects(
            &a,
            &edit(&|t| t.inputs[0].witness[0] = high_s(&t.inputs[0].witness[0])),
            "high S",
            SignedFinding::HighS(0),
        );
        rejects(
            &a,
            &edit(&|t| {
                let w = &mut t.inputs[0].witness[0];
                // Pad R with a needless zero byte: not strict DER.
                w.insert(4, 0);
                w[3] += 1;
                w[1] += 1;
            }),
            "padded R",
            SignedFinding::SignatureEncoding(0),
        );
        rejects(
            &a,
            &edit(&|t| t.inputs[0].witness[0][10] ^= 1),
            "R bit flipped",
            SignedFinding::BadSignature(0),
        );
        rejects(
            &a,
            &edit(&|t| {
                // The same point, uncompressed: k256 gives the SEC1 encoding.
                let k = k256::PublicKey::from_sec1_bytes(&t.inputs[0].witness[1]).unwrap();
                use k256::elliptic_curve::sec1::ToEncodedPoint;
                t.inputs[0].witness[1] = k.to_encoded_point(false).as_bytes().to_vec();
            }),
            "uncompressed key",
            SignedFinding::KeyNotCompressed(0),
        );
        rejects(
            &a,
            &edit(&|t| t.inputs[0].witness[1][1] ^= 1),
            "other key",
            SignedFinding::KeyMismatch(0),
        );
        if signed.inputs.len() > 1 {
            // Two inputs' witnesses swapped: each key belongs to another script.
            rejects(
                &a,
                &edit(&|t| {
                    let w = t.inputs[0].witness.clone();
                    t.inputs[0].witness = t.inputs[1].witness.clone();
                    t.inputs[1].witness = w;
                }),
                "witnesses swapped",
                SignedFinding::KeyMismatch(0),
            );
        }
        let mut trailing = signed.serialize();
        trailing.push(0);
        rejects(
            &a,
            &trailing,
            "trailing byte",
            SignedFinding::MalformedTx(tx::ParseError::TrailingBytes),
        );

        // PSBT returns. A second PARTIAL_SIG on input 0, under the generator
        // point as key: the phone will not choose between signatures.
        let global_len = {
            let mut g = Vec::new();
            record(&mut g, 0x00, &[], &r.unsigned.serialize_no_witness());
            g.len() + 1
        };
        let mut b = signed_psbt(&r.unsigned, &signed, false);
        let mut extra = Vec::new();
        let g = hex("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        record(&mut extra, 0x02, &g, &signed.inputs[0].witness[0]);
        b.splice(5 + global_len..5 + global_len, extra);
        rejects(&a, &b, "two partial sigs", SignedFinding::NotFinalizable(0));

        // A Taproot signature field beside the good PARTIAL_SIG.
        for (kind, key) in [(0x13, &[][..]), (0x14, &[3; 64][..])] {
            let mut b = signed_psbt(&r.unsigned, &signed, false);
            let mut extra = Vec::new();
            record(&mut extra, kind, key, &[1u8; 64]);
            b.splice(5 + global_len..5 + global_len, extra);
            rejects(
                &a,
                &b,
                "Taproot signature beside a partial sig",
                SignedFinding::NotFinalizable(0),
            );
        }

        let mut tap = b"psbt\xff".to_vec();
        record(&mut tap, 0x00, &[], &r.unsigned.serialize_no_witness());
        tap.push(0);
        for _ in &signed.inputs {
            record(&mut tap, 0x13, &[], &[1u8; 64]);
            tap.push(0);
        }
        tap.resize(tap.len() + signed.outputs.len(), 0);
        rejects(
            &a,
            &tap,
            "TAP_KEY_SIG on P2WPKH",
            SignedFinding::NotFinalizable(0),
        );

        let mut unsigned_return = b"psbt\xff".to_vec();
        record(
            &mut unsigned_return,
            0x00,
            &[],
            &r.unsigned.serialize_no_witness(),
        );
        unsigned_return.push(0);
        unsigned_return.resize(
            unsigned_return.len() + signed.inputs.len() + signed.outputs.len(),
            0,
        );
        rejects(
            &a,
            &unsigned_return,
            "not signed",
            SignedFinding::NotFinalizable(0),
        );

        if signed.inputs.len() > 1 {
            // Input 0 finalized, the others left with partial sigs.
            let fin = signed_psbt(&r.unsigned, &signed, true);
            let part = signed_psbt(&r.unsigned, &signed, false);
            let map_len = |b: &[u8]| {
                let mut rd = tx::Reader::new(b);
                while !rd.var_bytes().unwrap().is_empty() {
                    rd.var_bytes().unwrap();
                }
                b.len() - rd.remaining()
            };
            let (f0, p0) = (&fin[5 + global_len..], &part[5 + global_len..]);
            let mut mixed = fin[..5 + global_len].to_vec();
            mixed.extend_from_slice(&f0[..map_len(f0)]);
            mixed.extend_from_slice(&p0[map_len(p0)..]);
            rejects(
                &a,
                &mixed,
                "partly finalized",
                SignedFinding::PartlyFinalized,
            );
        }

        let mut v1 = b"psbt\xff".to_vec();
        record(&mut v1, 0xfb, &[], &1u32.to_le_bytes());
        v1.push(0);
        rejects(
            &a,
            &v1,
            "PSBT version 1",
            SignedFinding::UnsupportedPsbtVersion(1),
        );

        // A tighter fee cap at approval: the recheck refuses.
        let tight = Approved::from_parts(a.tx().clone(), a.funding().to_vec(), 0).unwrap();
        let c = check_signed(&tight, &signed.serialize());
        assert_eq!(c.decision, Decision::Reject, "{name}: fee");
        assert!(
            matches!(c.findings[..], [SignedFinding::FeeOverCap { .. }]),
            "{name}: {:?}",
            c.findings
        );
    }
}

#[test]
fn only_a_matched_psbt_can_be_approved() {
    let r = load("fixture.json");
    let bytes = psbt_bytes(&r, &r.unsigned, &r.funding_raw, (1, r.change.1));
    let DecodeResult::Ok(p) = decode(&bytes) else {
        panic!("decode")
    };
    let mut tight = context(&r);
    tight.rules.payment_cap = r.amount;
    assert_eq!(Approved::new(&tight, &p), Err(Decision::Wait));
    let mut stale = context(&r);
    stale.chain.synced_at = NOW - 2 * 86400;
    assert_eq!(Approved::new(&stale, &p), Err(Decision::Hold));
}

/// Single-byte mutations of every return form: the check never panics, and
/// anything that still MATCHes broadcasts exactly the transaction Core mined.
#[test]
fn mutated_signed_returns_never_match_anything_else() {
    let r = load("three.json");
    let (a, signed, raw) = approval(&r);
    let mut seed: u64 = 0x5eed_1234;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut matched = 0;
    for base in [
        raw.clone(),
        signed_psbt(&r.unsigned, &signed, false),
        signed_psbt(&r.unsigned, &signed, true),
    ] {
        for _ in 0..1500 {
            let mut b = base.clone();
            let at = (next() % b.len() as u64) as usize;
            b[at] ^= 1 + (next() % 255) as u8;
            let c = check_signed(&a, &b);
            if c.decision == Decision::Matched {
                matched += 1;
                assert_eq!(c.tx.as_deref(), Some(&raw[..]), "mutation at {at}");
            }
        }
    }
    // Only bytes the signed transaction does not contain (PSBT key data of a
    // finalized return, for example) can change and still MATCH.
    assert!(matched < 500, "{matched}");
}

/// The signed return as PSBT v2 (BIP 370): the transaction in v2 fields, the
/// signatures as `PARTIAL_SIG` or `FINAL_SCRIPTWITNESS`. `extra_global` adds
/// records to the global map.
fn signed_psbt_v2(unsigned: &Tx, signed: &Tx, finalized: bool, extra_global: &[u8]) -> Vec<u8> {
    let sig = if finalized { Sig::Final } else { Sig::Partial };
    psbt_v2_with(unsigned, signed, extra_global, |_| sig, |_| Vec::new())
}

/// Picks each input's signature form by its index.
type SigForm = fn(usize) -> Sig;

/// What a v2 input map carries for its signature.
#[derive(Clone, Copy)]
enum Sig {
    None,
    Partial,
    Final,
}

/// A PSBT v2 return with each input's signature form chosen by `sig`, and
/// extra raw records for each input from `extra_input`.
fn psbt_v2_with(
    unsigned: &Tx,
    signed: &Tx,
    extra_global: &[u8],
    sig: impl Fn(usize) -> Sig,
    extra_input: impl Fn(usize) -> Vec<u8>,
) -> Vec<u8> {
    let mut out = b"psbt\xff".to_vec();
    record(&mut out, 0x02, &[], &unsigned.version.to_le_bytes());
    record(&mut out, 0x03, &[], &unsigned.locktime.to_le_bytes());
    let mut n = Vec::new();
    tx::write_compact(&mut n, unsigned.inputs.len() as u64);
    record(&mut out, 0x04, &[], &n);
    n.clear();
    tx::write_compact(&mut n, unsigned.outputs.len() as u64);
    record(&mut out, 0x05, &[], &n);
    record(&mut out, 0xfb, &[], &2u32.to_le_bytes());
    out.extend_from_slice(extra_global);
    out.push(0);
    for (n, (u, i)) in unsigned.inputs.iter().zip(&signed.inputs).enumerate() {
        record(&mut out, 0x0e, &[], &u.prevout.txid);
        record(&mut out, 0x0f, &[], &u.prevout.vout.to_le_bytes());
        record(&mut out, 0x10, &[], &u.sequence.to_le_bytes());
        out.extend_from_slice(&extra_input(n));
        match sig(n) {
            Sig::None => {}
            Sig::Final => {
                let mut w = Vec::new();
                tx::write_compact(&mut w, i.witness.len() as u64);
                for item in &i.witness {
                    tx::write_var_bytes(&mut w, item);
                }
                record(&mut out, 0x08, &[], &w);
            }
            Sig::Partial => record(&mut out, 0x02, &i.witness[1], &i.witness[0]),
        }
        out.push(0);
    }
    for o in &unsigned.outputs {
        record(&mut out, 0x03, &[], &o.value.to_le_bytes());
        record(&mut out, 0x04, &[], &o.script);
        out.push(0);
    }
    out
}

#[test]
fn psbt_v2_returns_match_and_mixed_versions_do_not() {
    for name in NAMES {
        let r = load(name);
        let (a, signed, raw) = approval(&r);
        for finalized in [false, true] {
            let c = check_signed(&a, &signed_psbt_v2(&r.unsigned, &signed, finalized, &[]));
            assert_eq!(
                c.decision,
                Decision::Matched,
                "{name} v2 {finalized}: {:?}",
                c.findings
            );
            assert_eq!(c.tx.as_deref(), Some(&raw[..]), "{name} v2 {finalized}");
        }

        // A v2 return that also carries UNSIGNED_TX, holding another transaction.
        let mut other = r.unsigned.clone();
        other.outputs[0].script = hex(ATTACKER);
        let mut extra = Vec::new();
        record(&mut extra, 0x00, &[], &other.serialize_no_witness());
        for finalized in [false, true] {
            rejects(
                &a,
                &signed_psbt_v2(&r.unsigned, &signed, finalized, &extra),
                "v2 with UNSIGNED_TX",
                SignedFinding::FieldForOtherVersion,
            );
        }

        // A v0 return with v2 fields: PSBT_OUT_SCRIPT paying the attacker on
        // output 0, then PSBT_GLOBAL_TX_VERSION, then PSBT_IN_SEQUENCE.
        let global_len = {
            let mut g = Vec::new();
            record(&mut g, 0x00, &[], &r.unsigned.serialize_no_witness());
            g.len()
        };
        for finalized in [false, true] {
            let base = signed_psbt(&r.unsigned, &signed, finalized);
            let map_len = |b: &[u8]| {
                let mut rd = tx::Reader::new(b);
                while !rd.var_bytes().unwrap().is_empty() {
                    rd.var_bytes().unwrap();
                }
                b.len() - rd.remaining()
            };
            let mut at = 5 + global_len + 1;
            for _ in &signed.inputs {
                at += map_len(&base[at..]);
            }
            let mut script = Vec::new();
            record(&mut script, 0x04, &[], &hex(ATTACKER));
            let mut out_script = base.clone();
            out_script.splice(at..at, script);
            let mut version = Vec::new();
            record(&mut version, 0x02, &[], &2u32.to_le_bytes());
            let mut tx_version = base.clone();
            tx_version.splice(5 + global_len..5 + global_len, version);
            let mut seq = Vec::new();
            record(&mut seq, 0x10, &[], &0u32.to_le_bytes());
            let mut in_seq = base.clone();
            in_seq.splice(5 + global_len + 1..5 + global_len + 1, seq);
            for (what, b) in [
                ("OUT_SCRIPT", out_script),
                ("TX_VERSION", tx_version),
                ("IN_SEQUENCE", in_seq),
            ] {
                rejects(&a, &b, what, SignedFinding::FieldForOtherVersion);
            }
        }
    }
}

#[test]
fn fee_recheck_is_exact_at_the_cap() {
    for name in NAMES {
        let r = load(name);
        let (a, signed, _) = approval(&r);
        let funded: u64 = a.funding().iter().map(|o| o.value).sum();
        let paid: u64 = r.unsigned.outputs.iter().map(|o| o.value).sum();
        let fee = (funded - paid) as u128;
        assert!(fee <= a.fee_cap(), "{name}: approved fee within its cap");
        let at = |cap| Approved::from_parts(a.tx().clone(), a.funding().to_vec(), cap).unwrap();
        assert_eq!(
            check_signed(&at(fee), &signed.serialize()).decision,
            Decision::Matched,
            "{name}: cap = fee"
        );
        let c = check_signed(&at(fee - 1), &signed.serialize());
        assert_eq!(
            c.findings,
            vec![SignedFinding::FeeOverCap { fee, cap: fee - 1 }],
            "{name}: cap = fee - 1"
        );
    }
}

/// Richard's Gemini pass on #258 (c8103cb): an unfinalized return carrying a
/// changed transaction is `NotApproved` whatever its signature records hold,
/// not `NotFinalizable`.
#[test]
fn a_changed_unsigned_return_is_not_approved_before_finalizing() {
    for name in NAMES {
        let r = load(name);
        let (a, signed, _) = approval(&r);
        let mut changed = a.tx().clone();
        changed.outputs[0].value -= 1;
        // One signature per input, as the signer would return it.
        rejects(
            &a,
            &signed_psbt(&changed, &signed, false),
            &format!("{name}: changed output, signed"),
            SignedFinding::NotApproved,
        );
        // One input finalized, the rest left with their signatures (and, for
        // a single input, a finalized return).
        let mut mixed = b"psbt\xff".to_vec();
        record(&mut mixed, 0x00, &[], &changed.serialize_no_witness());
        mixed.push(0);
        for (n, i) in signed.inputs.iter().enumerate() {
            if n == 0 {
                let mut w = Vec::new();
                tx::write_compact(&mut w, i.witness.len() as u64);
                for item in &i.witness {
                    tx::write_var_bytes(&mut w, item);
                }
                record(&mut mixed, 0x08, &[], &w);
            } else {
                record(&mut mixed, 0x02, &i.witness[1], &i.witness[0]);
            }
            mixed.push(0);
        }
        mixed.resize(mixed.len() + changed.outputs.len(), 0);
        rejects(
            &a,
            &mixed,
            &format!("{name}: changed output, partly finalized"),
            SignedFinding::NotApproved,
        );
        // PSBT v2, where the transaction is rebuilt from per-field records.
        // Each field the rebuild reads is changed in turn: an output amount
        // and script, the fallback locktime, an input's sequence and previous
        // txid and vout, and the transaction version (a required locktime
        // follows below). Every signature form is tried: none, one input finalized
        // and the rest signed, all signed, all finalized. Without the early
        // comparison the first two would fail as NotFinalizable or
        // PartlyFinalized instead.
        let mut late = a.tx().clone();
        late.locktime += 1;
        let mut resequenced = a.tx().clone();
        resequenced.inputs[0].sequence = 0xffff_fffd;
        let mut reversioned = a.tx().clone();
        reversioned.version = 1;
        let mut retxid = a.tx().clone();
        retxid.inputs[0].prevout.txid[0] ^= 1;
        let mut revout = a.tx().clone();
        revout.inputs[0].prevout.vout ^= 1;
        let mut rescript = a.tx().clone();
        let last = rescript.outputs[0].script.len() - 1;
        rescript.outputs[0].script[last] ^= 1;
        let forms: [(&str, SigForm); 4] = [
            ("unsigned", |_| Sig::None),
            ("partly finalized", |n| {
                if n == 0 {
                    Sig::Final
                } else {
                    Sig::Partial
                }
            }),
            ("signed", |_| Sig::Partial),
            ("finalized", |_| Sig::Final),
        ];
        for (what, t) in [
            ("amount", &changed),
            ("locktime", &late),
            ("sequence", &resequenced),
            ("version", &reversioned),
            ("previous txid", &retxid),
            ("previous vout", &revout),
            ("output script", &rescript),
        ] {
            assert_ne!(
                t,
                a.tx(),
                "{name}: changing the {what} changes the transaction"
            );
            for (form, sig) in forms {
                rejects(
                    &a,
                    &psbt_v2_with(t, &signed, &[], sig, |_| Vec::new()),
                    &format!("{name}: v2 changed {what}, {form}"),
                    SignedFinding::NotApproved,
                );
            }
        }
        // A required height locktime on input 0 overrides the unchanged
        // fallback locktime (BIP 370), so the rebuilt transaction differs.
        assert!(a.tx().locktime < 499_999_999, "{name}: height locktime");
        let required = |n: usize| {
            let mut v = Vec::new();
            if n == 0 {
                record(&mut v, 0x12, &[], &(a.tx().locktime + 1).to_le_bytes());
            }
            v
        };
        for (form, sig) in forms {
            rejects(
                &a,
                &psbt_v2_with(a.tx(), &signed, &[], sig, required),
                &format!("{name}: v2 required height locktime, {form}"),
                SignedFinding::NotApproved,
            );
        }
        // No signature records at all.
        let mut bare = b"psbt\xff".to_vec();
        record(&mut bare, 0x00, &[], &changed.serialize_no_witness());
        bare.push(0);
        bare.resize(bare.len() + changed.inputs.len() + changed.outputs.len(), 0);
        rejects(
            &a,
            &bare,
            &format!("{name}: changed output, unsigned"),
            SignedFinding::NotApproved,
        );
    }
}
