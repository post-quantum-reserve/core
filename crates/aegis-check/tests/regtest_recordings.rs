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
    assert!(
        got.1.is_empty() || got.1.iter().any(has),
        "{name} {what}: {:?}",
        got.1
    );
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
