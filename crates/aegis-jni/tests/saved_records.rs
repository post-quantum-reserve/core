//! Records that older versions of the app saved, opened and used by this one
//! (#725). data/saved/README.md says where each set of files comes from.

use aegis_check::address::Network;
use aegis_check::rules::{Chain, OutPoint, PerChain, TxOut};
use aegis_check::state::Method;
use aegis_check::tx::{self, Tx, TxIn};
use aegis_jni::app::{parse_descriptor, parse_intended, parse_setting, App, Sink};
use aegis_chain::wallet::{Snapshot, UsedScript, WalletTx};
use aegis_jni::codec::{account_tag, chain_encode, chain_parse, hex, txid_display, unhex, ChainInput, ChainOrigin};
use serde_json::{json, Value};

#[path = "../../aegis-check/tests/support/ecdsa.rs"]
#[allow(dead_code)]
mod ecdsa;
use ecdsa::{sign, Scalar, BIP84_KEY0};

const NOW: u64 = 1_800_000_000;
const HOUR: u64 = 3_600;
const DAY: u64 = 24 * HOUR;
const UNUSED: PerChain<Option<u32>> = PerChain { external: None, internal: None };
/// BIP 84's test account, its receive keys and scripts 0/0 and 0/1, and the private key of 0/1.
const DESCRIPTOR: &str = "wpkh([73c5da0a/84h/0h/0h]zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs/<0;1>/*)";
const R0: (&str, &str) = ("0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c", "0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2");
const R1: (&str, &str) = ("03e775fd51f0dfb8cd865d9ff1cca2a158cf651fe997fdc9fee9c1d3b5e995ea77", "00149c90f934ea51fa0f6504177043e0908da6929983");
const KEY1: [u8; 32] = [0x2f, 0xd0, 0xaf, 0xfa, 0x51, 0x52, 0x9f, 0x94, 0x0a, 0x35, 0x8e, 0xc0, 0xc5, 0x0d, 0xe8, 0x12, 0x67, 0xd0, 0xbf, 0x51, 0x58, 0xca, 0x61, 0x88, 0x73, 0x47, 0x67, 0x69, 0x46, 0x36, 0x2c, 0x5b];
/// BIP 173's two examples: address and script.
const ALICE: (&str, &str) = ("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "0014751e76e8199196d454941c45d1b3a323f1433bd6");
const BOB: (&str, &str) = ("bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3", "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262");
/// BIP 350's Taproot example, a third payee.
const CAROL: &str = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
/// No payee.
const STRANGER: &str = "00145555555555555555555555555555555555555555";

/// What the phone kept: the sealed file's two documents, the last chain
/// snapshot, and the record of one refused payment.
struct Saved {
    config: Vec<u8>,
    ledger: Vec<u8>,
    chain: String,
    refused: String,
}

#[derive(Default)]
struct Mem(Vec<u8>, Vec<u8>);

impl Sink for Mem {
    fn write(&mut self, c: &[u8], _: bool, l: &[u8]) -> Result<(), String> {
        (self.0, self.1) = (c.to_vec(), l.to_vec());
        Ok(())
    }
}

/// The two coins that payment `n` spends: 60,000 on receive 0/0 and 40,000 on 0/1.
fn funding(n: u8) -> Tx {
    let coin = |value, script| TxOut { value, script: unhex(script).unwrap() };
    let from = TxIn { prevout: OutPoint { txid: [n; 32], vout: 3 }, script_sig: vec![], sequence: 0xffff_fffd, witness: vec![] };
    Tx { version: 2, inputs: vec![from], outputs: vec![coin(60_000, R0.1), coin(40_000, R1.1)], locktime: 0 }
}

/// Payment `n`: `sats` to `script`, a fee of 2,081 and the change on 1/`n`.
fn payment(n: u8, script: &str, sats: u64) -> (Vec<u8>, Tx) {
    let coins = funding(n);
    let change = parse_descriptor(DESCRIPTOR, Network::Mainnet).unwrap().derive(Chain::Internal, n.into()).unwrap();
    let input = |vout| TxIn { prevout: OutPoint { txid: coins.txid(), vout }, script_sig: vec![], sequence: 0xffff_fffd, witness: vec![] };
    let unsigned = Tx {
        version: 2,
        inputs: vec![input(0), input(1)],
        outputs: vec![TxOut { value: sats, script: unhex(script).unwrap() }, TxOut { value: 100_000 - sats - 2_081, script: change.script.clone() }],
        locktime: 0,
    };
    let mut out = b"psbt\xff".to_vec();
    let rec = |out: &mut Vec<u8>, k: &[u8], v: &[u8]| {
        tx::write_var_bytes(out, k);
        tx::write_var_bytes(out, v);
    };
    let path = |chain: u32, index: u32| {
        let mut v = vec![0x73, 0xc5, 0xda, 0x0a];
        [84 + 0x8000_0000u32, 0x8000_0000, 0x8000_0000, chain, index].iter().for_each(|s| v.extend(s.to_le_bytes()));
        v
    };
    rec(&mut out, &[0x00], &unsigned.serialize_no_witness());
    out.push(0);
    for (i, key) in [R0.0, R1.0].iter().enumerate() {
        let mut coin = Vec::new();
        tx::write_txout(&mut coin, &coins.outputs[i]);
        rec(&mut out, &[0x00], &coins.serialize_no_witness());
        rec(&mut out, &[0x01], &coin);
        rec(&mut out, &[&[0x06][..], &unhex(key).unwrap()].concat(), &path(0, i as u32));
        out.push(0);
    }
    out.push(0);
    rec(&mut out, &[&[0x02][..], &change.origin.key[..]].concat(), &path(1, n.into()));
    out.push(0);
    (out, unsigned)
}

/// Payment 4 as the signer returns it.
fn signed_4() -> Vec<u8> {
    let (_, unsigned) = payment(4, ALICE.1, 15_000);
    let mut signed = unsigned.clone();
    for (i, (key, k)) in [(&BIP84_KEY0, 5u32), (&KEY1, 6)].into_iter().enumerate() {
        signed.inputs[i].witness = sign(key, &unsigned, i, &funding(4).outputs[i], Scalar::from(k));
    }
    signed.serialize()
}

/// Chain data synced at `now`. `spends` are payments whose coins a transaction
/// with six confirmations spent: the payment itself, or another one.
fn chain(now: u64, spends: &[(u8, String)]) -> ChainInput {
    let spends: Vec<_> = spends
        .iter()
        .flat_map(|(n, by)| (0..2).map(move |vout| json!({"txid": txid_display(&funding(*n).txid()), "vout": vout, "by": by, "n": 6})))
        .collect();
    chain_parse(
        &json!({
            "tip": 200, "mtp": now - HOUR, "synced_at": now, "highest_used": {"external": 1, "internal": null},
            "used": [R0.1, R1.1], "utxos": [], "confirmations": [], "txs": [], "spends": spends,
        })
        .to_string(),
    )
    .unwrap()
}

/// The life of one phone, in the order of its dates. Every set of files holds this.
fn live() -> Saved {
    let mut app = App::open(None, None).unwrap();
    let mut m = Mem::default();
    let id = |n, script, sats| txid_display(&payment(n, script, sats).1.txid());
    let t = NOW - 30 * DAY;
    assert_eq!(app.enroll(&mut m, DESCRIPTOR, Network::Mainnet, t)["result"], "ok");
    assert_eq!(app.add_payee(&mut m, "Alice", ALICE.0, Method::Scanned, DAY, t, t - HOUR, UNUSED)["result"], "ok");
    let rule = |app: &mut App, m: &mut Mem, s: Value, t: u64| assert_eq!(app.set_rule(m, parse_setting(&s.to_string()).unwrap(), t, t - HOUR)["result"], "ok");
    rule(&mut app, &mut m, json!({"kind": "fee_cap", "value": 40_000}), t);
    rule(&mut app, &mut m, json!({"kind": "payee_month_cap", "payee": "Alice", "value": 900_000}), t);
    let pay = |app: &mut App, m: &mut Mem, n, to: (&str, &str), sats, t, want: &str| {
        let intended = parse_intended(&json!({"payee": if to == BOB { "Bob" } else { "Alice" }, "sats": sats}).to_string()).unwrap();
        let r = app.confirm(m, &payment(n, to.1, sats).0, &chain(t, &[]), t, intended);
        assert_eq!(r["result"], want, "{r}");
    };
    // Three days ago: 1 is confirmed on chain since, and 2 was replaced there.
    pay(&mut app, &mut m, 1, ALICE, 50_000, NOW - 3 * DAY, "show");
    pay(&mut app, &mut m, 2, ALICE, 30_000, NOW - 3 * DAY, "show");
    let spent = [(1, id(1, ALICE.1, 50_000)), (2, "ab".repeat(32))];
    let r = app.observe_chain(&mut m, &chain(NOW - 2 * DAY, &spent), NOW - 2 * DAY);
    assert_eq!(r["result"], "ok", "{r}");
    // Today: 3 is shown to the signer, 4 also comes back signed.
    pay(&mut app, &mut m, 3, ALICE, 20_000, NOW - 5 * HOUR, "show");
    pay(&mut app, &mut m, 4, ALICE, 15_000, NOW - 5 * HOUR, "show");
    let r = app.check_signed(&mut m, &id(4, ALICE.1, 15_000), &signed_4(), None, NOW - 5 * HOUR);
    assert_eq!(r["decision"], "MATCH", "{r}");
    // A new payee, whose payments wait: 5 on hold, 6 cancelled.
    let t = NOW - 2 * HOUR;
    assert_eq!(app.add_payee(&mut m, "Bob", BOB.0, Method::TypedAndConfirmed, DAY, t, t - HOUR, UNUSED)["result"], "ok");
    pay(&mut app, &mut m, 5, BOB, 10_000, t, "held");
    pay(&mut app, &mut m, 6, BOB, 12_000, t, "held");
    assert_eq!(app.cancel(&mut m, &id(6, BOB.1, 12_000), t)["result"], "ok");
    rule(&mut app, &mut m, json!({"kind": "fee_rate_cap", "value": 80}), t);
    let r = app.receive(&mut m, Some(&chain(t, &[])), t);
    assert_eq!(r["result"], "ok", "{r}");
    let r = app.backup_frame(&mut m, DESCRIPTOR, t);
    assert_eq!(r["passed"], true, "{r}");

    // Payment 7 pays someone who is no payee.
    let bad = payment(7, STRANGER, 50_000).0;
    let s = app.check(&bad, &chain_parse(&snapshot(&app)).unwrap(), NOW - HOUR, None);
    assert_eq!((&s["decision"], &s["tampering"]), (&json!("REJECT"), &json!(true)), "{s}");
    // As MainActivity.saveEvidence wrote it, in every version.
    let refused = json!({"time": NOW - HOUR, "why": "tampering", "psbt": hex(&bad), "summary": s}).to_string();
    Saved { config: m.0, ledger: m.1, chain: snapshot(&app), refused }
}

/// The snapshot as the app's sync writes it, an hour ago: the coins of payment
/// 7 arrived at height 190.
fn snapshot(app: &App) -> String {
    let f = funding(7);
    let used = |index, s: &str| UsedScript { chain: Chain::External, index, script: unhex(s).unwrap(), confirmed: true };
    let window = PerChain { external: 20, internal: 20 };
    let s = Snapshot {
        network: aegis_chain::Network::Mainnet,
        tip_height: 200,
        tip_hash: [9; 32],
        mtp: NOW - 2 * HOUR,
        synced_at: NOW - HOUR,
        highest_used: PerChain { external: Some(1), internal: None },
        window,
        used: vec![used(0, R0.1), used(1, R1.1)],
        txs: vec![WalletTx { txid: f.txid(), raw: f.serialize(), tx: f, height: Some(190), proof: None }],
    };
    let origin = ChainOrigin { account: account_tag(app.enroll.as_ref().unwrap()), window };
    chain_encode(&s, &s.chain_state(window, Vec::new()), &s.spends(), &origin, NOW - HOUR, 1 << 20).unwrap()
}

/// The sets of files, oldest first (data/saved/README.md).
const SETS: [&str; 5] = ["1-9b20d26", "2-7e05eee", "3-d755b24", "4-f7ffee3", "5-ab3d09e"];

fn dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/saved")
}

fn set(name: &str) -> Saved {
    let read = |f: &str| std::fs::read_to_string(dir().join(name).join(f)).unwrap();
    Saved { config: read("config.json").into(), ledger: read("ledger.json").into(), chain: read("chain.json"), refused: read("refused.json") }
}

/// Every field of `v` with its kind, whatever the values: `inputs[].sats: number`.
fn shape(v: &Value, at: &str, out: &mut std::collections::BTreeSet<String>) {
    let kind = match v {
        Value::Object(o) => return o.iter().for_each(|(k, v)| shape(v, &format!("{at}.{k}"), out)),
        Value::Array(a) => return a.iter().for_each(|v| shape(v, &format!("{at}[]"), out)),
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
    };
    out.insert(format!("{at}: {kind}"));
}

/// A change to what the phone saves needs a new set, so that the next version
/// is tested with the records of this one.
#[test]
fn the_newest_set_is_what_this_version_saves() {
    let now = live();
    if let Ok(name) = std::env::var("AEGIS_NEW_SET") {
        let d = dir().join(name);
        std::fs::create_dir(&d).expect("a set is never written again");
        for (f, b) in [("config.json", now.config.as_slice()), ("ledger.json", &now.ledger), ("chain.json", now.chain.as_bytes()), ("refused.json", now.refused.as_bytes())] {
            std::fs::write(d.join(f), b).unwrap();
        }
        return;
    }
    let mut found: Vec<_> = std::fs::read_dir(dir()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).filter(|n| n != "README.md").collect();
    found.sort();
    assert_eq!(found, SETS, "every set in tests/data/saved is tested, and none may go");

    let newest = set(SETS[SETS.len() - 1]);
    let same = |a: &[u8], b: &[u8]| serde_json::from_slice::<Value>(a).unwrap() == serde_json::from_slice::<Value>(b).unwrap();
    let fields = |s: &str| {
        let mut out = Default::default();
        shape(&serde_json::from_str(s).unwrap(), "", &mut out);
        out
    };
    const HOW: &str = "The phone now saves something else. Add a set, see crates/aegis-jni/tests/data/saved/README.md";
    assert!(same(&now.config, &newest.config), "{HOW}");
    assert!(same(&now.ledger, &newest.ledger), "{HOW}");
    assert!(same(now.chain.as_bytes(), newest.chain.as_bytes()), "{HOW}");
    // Its sentences may change; its fields may not.
    assert_eq!(fields(&now.refused), fields(&newest.refused), "{HOW}");
}

/// Opens a set, and says how long the phone had been on. For a version without
/// the timer (#706) that is weeks, so that counting them as waited would show.
fn open(s: &Saved) -> (App, Mem, u64) {
    let up = if serde_json::from_slice::<Value>(&s.ledger).unwrap().get("timer").is_some() { 0 } else { 40 * DAY };
    let app = App::open_at(Some(&s.config), Some(&s.ledger), up).unwrap();
    (app, Mem(s.config.clone(), s.ledger.clone()), up)
}

fn ok(name: &str, r: &Value, want: &str) {
    assert_eq!(r["result"], want, "{name}: {r}");
}

/// What `live` did is still there, and every action works on it.
#[test]
fn every_older_versions_records_open_and_every_action_works_on_them() {
    let id = |n, script, sats| txid_display(&payment(n, script, sats).1.txid());
    let ids = [id(1, ALICE.1, 50_000), id(2, ALICE.1, 30_000), id(3, ALICE.1, 20_000), id(4, ALICE.1, 15_000), id(5, BOB.1, 10_000)];
    let [mined, replaced, shown, signed, held] = &ids;
    for name in SETS {
        let s = set(name);
        let (mut app, mut m, up) = open(&s);

        // The records say what they said.
        let v = app.view(NOW, NOW - HOUR);
        let list: Vec<_> = v["approvals"].as_array().unwrap().iter().map(|a| (a["txid"].as_str().unwrap().to_owned(), a["status"].as_str().unwrap())).collect();
        let want: Vec<_> = ids.iter().cloned().zip(["mined", "voided", "released", "released", "held"]).collect();
        assert_eq!(list, want, "{name}");
        assert_eq!((&v["payees"][0]["name"], &v["payees"][1]["name"]), (&json!("Alice"), &json!("Bob")), "{name}");
        assert_eq!((&v["rules"]["fee_cap"], &v["rules"]["fee_rate_cap"]), (&json!(40_000), &json!(50)), "{name}");
        // The backup check came with the second version.
        assert_eq!(v["backup"]["passed"], if name == SETS[0] { Value::Null } else { json!(true) }, "{name}");
        // The old hold lasts a day on the phone's timer, whatever the date says.
        assert_eq!(v["approvals"][4]["left"], DAY, "{name}");
        let t = NOW + DAY;
        let now = chain(t, &[]);
        assert_eq!(app.review(held, &now, t)["decision"], "WAIT", "{name}");
        ok(name, &app.release(&mut m, held, &now, t), "too_early");
        // Cancel works at once, and so does removing a payee with its hold.
        let (mut other, mut o, _) = open(&s);
        ok(name, &other.cancel(&mut o, held, NOW), "ok");
        let (mut other, mut o, _) = open(&s);
        ok(name, &other.remove_payee(&mut o, "Bob", NOW), "ok");
        assert_eq!(other.view(NOW, NOW)["approvals"].as_array().unwrap().len(), 4, "{name}");

        app.tick(up + DAY);
        ok(name, &app.release(&mut m, held, &now, t), "show");
        assert_eq!(app.view(t, t)["rules"]["fee_rate_cap"], 80, "{name}: the loosening of that day");

        // The payments of this month count for the limit: 50,000 + 20,000 +
        // 15,000, and not the replaced 30,000. A new one may take the rest.
        let limit = parse_setting(r#"{"kind": "payee_month_cap", "payee": "Alice", "value": 100000}"#).unwrap();
        ok(name, &app.set_rule(&mut m, limit, t, t - HOUR), "ok");
        assert_eq!(app.check(&payment(8, ALICE.1, 15_001).0, &now, t, None)["decision"], "WAIT", "{name}: over the limit");
        ok(name, &app.confirm(&mut m, &payment(8, ALICE.1, 15_000).0, &now, t, None), "show");

        // The payment shown to the signer can be shown again, also to a Trezor.
        let r = app.redisplay(&mut m, shown, &now, t);
        ok(name, &r, "show");
        let relay = &serde_json::from_slice::<Value>(&s.ledger).unwrap()["extras"][2]["relay"];
        assert_eq!(&r["relay_psbt"], relay, "{name}: the same QR as before");
        assert!(app.trezor_plan(&mut m, shown, &now, t).is_ok(), "{name}");
        // The two that are over cannot.
        for x in [mined, replaced] {
            assert_ne!(app.redisplay(&mut m, x, &now, t)["result"], "show", "{name}");
            assert_ne!(app.cancel(&mut m, x, t)["result"], "ok", "{name}");
        }
        // The wallet's own file of a known payment brings no warning.
        for (n, sats) in [(1, 50_000), (3, 20_000)] {
            let r = app.check(&payment(n, ALICE.1, sats).0, &now, t, None);
            assert_eq!(r["tampering"], false, "{name}: {r}");
        }
        // The signed payment comes back once more.
        let r = app.check_signed(&mut m, signed, &signed_4(), Some(&now), t);
        assert_eq!((&r["decision"], &r["saved"]), (&json!("MATCH"), &json!(true)), "{name}: {r}");

        // The other screens.
        ok(name, &app.add_payee(&mut m, "Carol", CAROL, Method::Scanned, DAY, t, t - HOUR, UNUSED), "ok");
        ok(name, &app.receive(&mut m, Some(&now), t), "ok");
        assert_eq!(app.backup_frame(&mut m, DESCRIPTOR, t)["passed"], true, "{name}");
        for r in [app.recovery_card(), app.pay_request(&format!("bitcoin:{}", ALICE.0))] {
            assert!(r.get("error").is_none_or(Value::is_null), "{name}: {r}");
        }
        assert!(app.sync_plan().is_ok(), "{name}");

        // All of it was saved, and opens again.
        let again = App::open_at(Some(&m.0), Some(&m.1), up + DAY).unwrap();
        assert_eq!(again.view(t, t), app.view(t, t), "{name}");
    }
}

/// The stored snapshot, until the first sync of the new version.
#[test]
fn every_older_versions_snapshot_opens() {
    for name in SETS {
        let s = set(name);
        let (mut app, mut m, up) = open(&s);
        app.tick(up + DAY); // the payees' own wait is not what this is about
        let c = app.chain(&s.chain, NOW).unwrap();
        ok(name, &app.observe_chain(&mut m, &c, NOW), "ok");
        assert_eq!(app.check(&payment(8, ALICE.1, 15_000).0, &c, NOW, None)["decision"], "MATCH", "{name}");
        ok(name, &app.receive(&mut m, app.receive_chain(&s.chain, NOW).unwrap().as_ref(), NOW), "ok");
        // The history came with the third version. Without it nothing is built, and the reason is said.
        let b = json!({"payee": "Alice", "script": ALICE.1, "sats": 20_000, "fee_rate": "2", "use_committed": false, "again": true}).to_string();
        let r = app.build(&b, &c, NOW);
        if name == SETS[0] || name == SETS[1] {
            assert!(r["error"].as_str().unwrap().contains("Sync"), "{name}: {r}");
        } else {
            ok(name, &r, "ok");
        }
        assert!(app.exposure(&c, NOW).is_object(), "{name}");
    }
}
