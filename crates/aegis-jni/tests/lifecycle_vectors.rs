//! Replays `vectors/aegis_lifecycle_traces.json`, exported from
//! `lean/aegis-checker/AegisChecker/TraceVectors.lean`, against the app's stored
//! documents:
//!
//! * every state trace, with a store that writes each state as the sealed config
//!   and ledger and reads it back,
//! * every stored-ledger case, against `ledger_decode`,
//! * every owner-authentication case, through a Cancel in `App`.
//!
//! The Lean fixtures use toy txids that no transaction hashes to. The ledger stores
//! real PSBT bytes, so each toy txid is replaced by the hash of a transaction made
//! for it, and nothing else changes.

#[path = "../../aegis-check/tests/support/mod.rs"]
mod support;

use std::collections::BTreeSet;

use aegis_check::rules::{OutPoint, TxOut, Txid};
use aegis_check::signed::Approved;
use aegis_check::state::{ApprovalRecord, State, Status, Store};
use aegis_check::tx::{Tx, TxIn};
use aegis_jni::app::{App, Sink};
use aegis_jni::codec::{
    config_decode, config_encode, hex, ledger_decode, ledger_encode, network_parse, txid_display,
    Config, EnrollRecord, Extra,
};
use serde_json::{json, Value};
use support::lifecycle::{
    array, document, payees, pending, record, replay_state_traces, rules, state, window,
    TraceStore,
};

// ------------------------------------------------------------ Real transactions

fn toy(v: &Value) -> Txid {
    support::hex(v.as_str().expect("txid"))
        .try_into()
        .expect("32 bytes")
}

/// The outputs of the honest payment: 50,000 to the payee and 149,000 change.
fn outputs() -> Vec<TxOut> {
    let wpkh = |b: &[u8]| {
        let mut s = vec![0x00, 0x14];
        s.extend_from_slice(b);
        s
    };
    let mut change = [0u8; 20];
    change[0] = 0xc1;
    vec![
        TxOut { value: 50_000, script: wpkh(&[0x55; 20]) },
        TxOut { value: 149_000, script: wpkh(&change) },
    ]
}

/// The unsigned transaction that stands for toy txid `t`. Its locktime makes the
/// hash differ per toy txid.
fn transaction(t: &Txid) -> Tx {
    assert!(t[1..].iter().all(|b| *b == 0), "a toy txid");
    Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint { txid: [7; 32], vout: 0 },
            script_sig: vec![],
            sequence: 0xffff_fffe,
            witness: vec![],
        }],
        outputs: outputs(),
        locktime: u32::from(t[0]),
    }
}

fn real(t: &Txid) -> Txid {
    transaction(t).txid()
}

/// PSBT version 0 with only the unsigned transaction and empty maps.
fn psbt_bytes(t: &Txid) -> Vec<u8> {
    let tx = transaction(t);
    let raw = tx.serialize_no_witness();
    let mut b = b"psbt\xff\x01\x00".to_vec();
    b.push(u8::try_from(raw.len()).expect("one-byte length"));
    b.extend_from_slice(&raw);
    // End of the global map, then one empty map per input and output.
    b.extend(vec![0u8; 1 + tx.inputs.len() + tx.outputs.len()]);
    b
}

fn approved(t: &Txid) -> Approved {
    let funding = vec![TxOut { value: 200_000, script: outputs()[1].script.clone() }];
    Approved::from_parts(transaction(t), funding, 3_525).expect("an approved record")
}

fn with_real_txid(a: &ApprovalRecord) -> ApprovalRecord {
    let mut a = a.clone();
    a.txid = real(&a.txid);
    if let Some(h) = a.hold.as_mut() {
        h.txid = real(&h.txid);
    }
    a
}

fn extra(a: &ApprovalRecord, exposed: bool) -> Extra {
    Extra {
        txid: real(&a.txid),
        psbt: psbt_bytes(&a.txid),
        cancel_only: false,
        built: exposed,
        relay: exposed.then(|| psbt_bytes(&a.txid)),
        approved: exposed.then(|| approved(&a.txid)),
        brief: vec![],
    }
}

// ------------------------------------------------------------ State traces

/// Writes the state as the app does, reads both documents back and compares.
#[derive(Default)]
struct Sealed {
    failing: bool,
    written: Option<State>,
    /// Toy txids whose QR this trace has shown.
    shown: BTreeSet<Txid>,
}

impl Sealed {
    /// A released or voided payment was shown. A mined one was too if it never had a
    /// hold; one with a hold counts only if the trace released it.
    fn note_shown(&mut self, s: &State) {
        self.shown.extend(
            s.approvals
                .iter()
                .filter(|a| match a.status {
                    Status::Held | Status::OnChain | Status::Cancelled => false,
                    Status::Released | Status::Voided => true,
                    Status::Mined => a.hold.is_none(),
                })
                .map(|a| a.txid),
        );
    }
}

impl Store for Sealed {
    type Error = String;
    fn commit(&mut self, s: &State) -> Result<(), String> {
        if self.failing {
            return Err("disk full".into());
        }
        self.note_shown(s);
        let approvals: Vec<_> = s.approvals.iter().map(with_real_txid).collect();
        let spent: Vec<_> = s.spent.iter().map(real).collect();
        let extras: Vec<_> = s
            .approvals
            .iter()
            .map(|a| extra(a, self.shown.contains(&a.txid)))
            .collect();
        let written = ledger_encode(&approvals, &spent, &s.given_out, &extras, None, &[], &[], 0);
        assert_eq!(ledger_decode(&written)?, (approvals, spent, s.given_out.clone(), extras));
        let config = Config::of(&None, s);
        assert_eq!(config_decode(&config_encode(&config))?, config);
        self.written = Some(s.clone());
        Ok(())
    }
}

impl TraceStore for Sealed {
    fn begin(&mut self, initial: &State) {
        self.shown.clear();
        self.note_shown(initial);
    }
    fn set_failing(&mut self, failing: bool) {
        self.failing = failing;
    }
    fn take_written(&mut self) -> Option<State> {
        self.written.take()
    }
}

#[test]
fn every_state_survives_the_stored_documents() {
    assert!(replay_state_traces(&mut Sealed::default()) > 0);
}

// ------------------------------------------------------------ Ledger decoding

fn stored_approval(a: &Value) -> Value {
    let mut out = json!({
        "txid": txid_display(&real(&toy(&a["txid"]))),
        "confirmed_at": a["confirmed_at"],
        "debit": a["debit"],
        "paid": a["paid"],
        "reserved": a["reserved"],
        "inputs": array(&a["inputs"]).iter().map(|o| json!({
            "txid": txid_display(&toy(&o["txid"])), "vout": o["vout"],
        })).collect::<Vec<_>>(),
        "status": a["status"],
        "hold": null,
        "release_at": a["release_at"],
        "intended": null,
    });
    let h = &a["hold"];
    if !h.is_null() {
        out["hold"] = json!({
            "txid": txid_display(&real(&toy(&h["txid"]))),
            "confirmed_at": h["confirmed_at"],
            "tip_at_confirm": h["tip_at_confirm"],
            "caps": array(&h["caps"]).iter().map(|c| {
                assert_eq!(c["cap"], json!({"tag": "payment", "args": []}));
                json!({"kind": "payment", "payee": null, "limit": c["limit"]})
            }).collect::<Vec<_>>(),
        });
    }
    let i = &a["intended"];
    if i == "unavailable" {
        out["intended"] = json!({"unavailable": true});
    } else if !i.is_null() {
        out["intended"] = json!({
            "payee": i["name"], "amount": i["amount"], "script": i["script"],
        });
    }
    for flag in ["voided", "mined"] {
        if !a[flag].is_null() {
            out[flag] = a[flag].clone();
        }
    }
    out
}

fn stored_extra(x: &Value) -> Value {
    // The case's outputs are the ones the stand-in transactions pay.
    let outs: Vec<_> = outputs()
        .iter()
        .map(|o| json!({"value": o.value, "script": hex(&o.script)}))
        .collect();
    assert_eq!(x["psbt_outputs"], json!(outs));
    let psbt_of = |v: &Value| (!v.is_null()).then(|| hex(&psbt_bytes(&toy(v))));
    json!({
        "txid": txid_display(&real(&toy(&x["txid"]))),
        // "psbt" is the start of the magic and nothing more: unreadable.
        "psbt": psbt_of(&x["psbt_txid"]).unwrap_or_else(|| hex(b"psbt")),
        "relay": psbt_of(&x["relay_txid"]),
        "approved": (!x["approved_txid"].is_null()).then(|| {
            let a = approved(&toy(&x["approved_txid"]));
            json!({
                "tx": hex(&a.tx().serialize_no_witness()),
                "funding": a.funding().iter()
                    .map(|o| json!({"value": o.value, "script": hex(&o.script)}))
                    .collect::<Vec<_>>(),
                "fee_cap": a.fee_cap().to_string(),
            })
        }),
        "brief": [],
    })
}

#[test]
fn every_ledger_decode_case_replays() {
    let doc = document();
    let cases = array(&doc["persistence_traces"]["ledger_decode_cases"]);
    assert_eq!(cases.len(), 58);
    let mut accepted = 0;
    for case in cases {
        let name = &case["name"];
        let mut ledger = json!({
            "v": case["version"],
            "approvals": array(&case["approvals"]).iter().map(stored_approval).collect::<Vec<_>>(),
            "spent": array(&case["spent"]).iter()
                .map(|t| txid_display(&real(&toy(t)))).collect::<Vec<_>>(),
            "extras": array(&case["extras"]).iter().map(stored_extra).collect::<Vec<_>>(),
        });
        if !case["given_out"].is_null() {
            ledger["given_out"] = case["given_out"].clone();
        }
        let got = ledger_decode(ledger.to_string().as_bytes());
        let want = &case["expect"];
        if want.is_null() {
            assert!(got.is_err(), "{name}: accepted");
            continue;
        }
        accepted += 1;
        let (approvals, spent, given_out, extras) = got.unwrap_or_else(|e| panic!("{name}: {e}"));
        let records: Vec<_> =
            array(&want["approvals"]).iter().map(|a| with_real_txid(&record(a))).collect();
        assert_eq!(approvals, records, "{name}: approvals");
        let tombstones: Vec<_> = array(&want["spent"]).iter().map(|t| real(&toy(t))).collect();
        assert_eq!(spent, tombstones, "{name}: spent");
        let given: Vec<_> = given_out.iter().map(|s| hex(s)).collect();
        assert_eq!(json!(given), want["given_out"], "{name}: given_out");
        let shown: Vec<_> = array(&want["extras"])
            .iter()
            .map(|x| (real(&toy(&x["txid"])), x["exposed"] == true, x["cancel_only"] == true))
            .collect();
        let got: Vec<_> = extras
            .iter()
            .map(|x| (x.txid, x.relay.is_some() && x.approved.is_some(), x.cancel_only))
            .collect();
        assert_eq!(got, shown, "{name}: extras");
    }
    assert_eq!(accepted, 17);
}

// ------------------------------------------------------------ Owner authentication

/// Records whether each write says the config changed.
#[derive(Default)]
struct Writes(Vec<bool>);

impl Sink for Writes {
    fn write(&mut self, _: &[u8], config_changed: bool, _: &[u8]) -> Result<(), String> {
        self.0.push(config_changed);
        Ok(())
    }
}

fn enroll(v: &Value) -> Option<EnrollRecord> {
    (!v.is_null()).then(|| EnrollRecord {
        descriptor: v["descriptor"].as_str().expect("descriptor").to_string(),
        network: network_parse(v["network"].as_str().expect("network")).expect("network"),
    })
}

/// A held payment in the case's state is cancelled. Cancel reads no clock, so it
/// writes with the rules' clock at 0, as each case does.
#[test]
fn every_commit_auth_case_replays() {
    let doc = document();
    let cases = array(&doc["persistence_traces"]["commit_auth_cases"]);
    assert_eq!(cases.len(), 15);
    let held = array(&doc["persistence_traces"]["ledger_decode_cases"])
        .iter()
        .find(|c| c["name"] == "v2_every_status")
        .map(|c| record(&c["expect"]["approvals"][0]))
        .expect("a held record");
    assert_eq!(held.status, Status::Held);
    let empty = ledger_encode(&[], &[], &[], &[], None, &[], &[], 0);
    for case in cases {
        let name = &case["name"];
        assert_eq!(case["rule_now"], 0, "{name}");
        let saved = &case["saved"];
        let config = Config {
            enroll: enroll(&saved["enroll"]),
            payees: payees(&saved["payees"]),
            rules: rules(&saved["rules"]),
            window: window(&saved["window"]),
            pending: pending(&saved["pending"]),
        };
        let mut app = App::open(Some(&config_encode(&config)), Some(&empty)).expect("opens");
        app.enroll = enroll(&case["enroll"]);
        app.state = state(&case["state"]);
        app.state.approvals = vec![with_real_txid(&held)];
        app.extras = vec![extra(&held, false)];
        let mut sink = Writes::default();
        let got = app.cancel(&mut sink, &txid_display(&real(&held.txid)), 0);
        assert_eq!(got["result"], "ok", "{name}: {got}");
        assert_eq!(sink.0, [case["unchanged"] != true], "{name}: config changed");
    }
}
