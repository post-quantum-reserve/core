//! Replays the stored-ledger cases of
//! `lean/aegis-checker/AegisChecker/TraceVectors.lean` that the CLI's state file
//! shares with the app's ledger (`shared` in the export): version, status, flags
//! and repeated txids. The rest concern exposure records and instructions, which
//! the CLI's state file does not check.

#[path = "../../aegis-check/tests/support/mod.rs"]
mod support;

use aegis_check::state::State;
use aegis_cli::state_store::{decode_state_json, encode_state_json};
use serde_json::{json, Value};
use support::lifecycle::{array, document, record, rules};

/// Txids are in display order (byte-reversed) in the state file.
fn display(v: &Value) -> Value {
    let mut b = support::hex(v.as_str().expect("txid"));
    b.reverse();
    json!(support::to_hex(&b))
}

/// The state file with this case's approvals and tombstones.
fn state_file(rules_json: &Value, case: &Value) -> String {
    let mut doc = encode_state_json(&State::new(rules(rules_json)));
    doc["schema_version"] = case["version"].clone();
    doc["spent"] = array(&case["spent"]).iter().map(display).collect();
    doc["approvals"] = array(&case["approvals"])
        .iter()
        .map(|a| {
            let mut a = a.clone();
            a["txid"] = display(&a["txid"]);
            for i in a["inputs"].as_array_mut().expect("inputs") {
                i["txid"] = display(&i["txid"]);
            }
            if !a["hold"].is_null() {
                a["hold"]["txid"] = display(&a["hold"]["txid"]);
                for c in a["hold"]["caps"].as_array_mut().expect("caps") {
                    // The only cap in these cases names no payee.
                    assert_eq!(c["cap"], json!({"tag": "payment", "args": []}));
                    c["cap"] = json!({"tag": "payment"});
                }
            }
            assert!(a["intended"].is_null(), "shared cases have no instruction");
            for flag in ["voided", "mined"] {
                if a[flag].is_null() {
                    a.as_object_mut().expect("approval").remove(flag);
                }
            }
            a
        })
        .collect();
    doc.to_string()
}

#[test]
fn shared_ledger_decode_cases_replay() {
    let doc = document();
    let trace_rules = &doc["state_traces"][0]["initial"]["rules"];
    let cases: Vec<&Value> = array(&doc["persistence_traces"]["ledger_decode_cases"])
        .iter()
        .filter(|c| c["shared"] == true)
        .collect();
    assert_eq!(cases.len(), 14);
    let mut accepted = 0;
    for case in cases {
        let name = &case["name"];
        let got = decode_state_json(&state_file(trace_rules, case));
        if case["expect"].is_null() {
            assert!(got.is_err(), "{name}: accepted");
            continue;
        }
        accepted += 1;
        let st = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let want: Vec<_> = array(&case["expect"]["approvals"]).iter().map(record).collect();
        assert_eq!(st.approvals, want, "{name}: approvals");
        let spent: Vec<_> = st.spent.iter().map(|t| json!(support::to_hex(t))).collect();
        assert_eq!(json!(spent), case["expect"]["spent"], "{name}: spent");
    }
    assert_eq!(accepted, 2);
}
