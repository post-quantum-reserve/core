//! The bridge's Rust layer, driven the way the Android app drives it, with an
//! in-memory sink in place of the sealed file.
//!
//! The wallet is the BIP 39 "abandon … about" seed (master fingerprint
//! 73c5da0a), BIP 84 account 0. Expected scripts and addresses come from the
//! BIP 84 and BIP 173 test vectors; amounts and times are worked by hand from
//! the fixture below and the spec's 24 h constants.

use aegis_check::psbt::{decode, DecodeResult};
use aegis_check::rules::{Chain, OutPoint, PerChain, TxOut};
use aegis_check::state::Method;
use aegis_check::tx::{self, Tx, TxIn};
use aegis_jni::app::{address_script, parse_descriptor, parse_setting, App, Sink};
use aegis_jni::codec::{config_decode, hex, ledger_decode, ledger_timer, network_parse, txid_display, unhex};
use aegis_check::address::Network;
use serde_json::{json, Value};

#[path = "../../aegis-check/tests/support/ecdsa.rs"]
mod ecdsa;

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;
const DESCRIPTOR: &str = "wpkh([73c5da0a/84h/0h/0h]zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs/<0;1>/*)";
/// BIP 173: P2WPKH example.
const ALICE: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
const ALICE_SCRIPT: &str = "0014751e76e8199196d454941c45d1b3a323f1433bd6";
/// BIP 173: P2WSH example.
const BOB: &str = "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3";
const BOB_SCRIPT: &str = "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262";
/// BIP 84 account 0: receive 0/0, 0/1 and change 1/0.
const R0: (&str, &str) = (
    "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c",
    "0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2",
);
const R1: (&str, &str) = (
    "03e775fd51f0dfb8cd865d9ff1cca2a158cf651fe997fdc9fee9c1d3b5e995ea77",
    "00149c90f934ea51fa0f6504177043e0908da6929983",
);
const C0: (&str, &str) = (
    "03025324888e429ab8e3dbaf1f7802648b9cd01e9b418485c5fa4c1b9b5700e1a6",
    "00143e34985dca6fddc9fb369940e4c7d8e2873f529c",
);
/// BIP 84 receive address 0/0.
/// No index used yet on either chain.
const UNUSED: PerChain<Option<u32>> = PerChain { external: None, internal: None };
const RECEIVE0: &str = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";

#[derive(Default)]
struct Mem {
    /// Whether the owner has just authenticated (config writes allowed).
    auth: bool,
    fail: bool,
    writes: Vec<(Vec<u8>, bool, Vec<u8>)>,
}

impl Sink for Mem {
    fn write(&mut self, c: &[u8], changed: bool, l: &[u8]) -> Result<(), String> {
        if self.fail {
            return Err("disk full".into());
        }
        if changed && !self.auth {
            return Err("needs authentication".into());
        }
        self.writes.push((c.to_vec(), changed, l.to_vec()));
        Ok(())
    }
}

impl Mem {
    fn authed() -> Mem {
        Mem { auth: true, ..Mem::default() }
    }
    fn last(&self) -> &(Vec<u8>, bool, Vec<u8>) {
        self.writes.last().unwrap()
    }
}

/// Inspect stored bytes in tests only. Production redisplay must recheck.
fn stored_relay(app: &App, txid: &str) -> Option<Vec<u8>> {
    let id = aegis_jni::codec::txid_parse(txid).ok()?;
    let a = app.state.approval(&id)?;
    if a.status != aegis_check::state::Status::Released || app.state.spent.contains(&id) {
        return None;
    }
    app.extras.iter().find(|e| e.txid == id)?.relay.clone()
}

fn origin(c: u32, i: u32) -> Vec<u8> {
    let mut v = vec![0x73, 0xc5, 0xda, 0x0a];
    for s in [84 + 0x8000_0000u32, 0x8000_0000, 0x8000_0000, c, i] {
        v.extend_from_slice(&s.to_le_bytes());
    }
    v
}

fn bip32(k: &str, c: u32, i: u32) -> (Vec<u8>, Vec<u8>) {
    ([&[0x06u8][..], &unhex(k).unwrap()].concat(), origin(c, i))
}

/// Two owner coins (60,000 and 40,000 at receive 0/0 and 0/1) pay `pay` to
/// `payee`, with change to 1/0 and a fee of 2,081. `locktime` varies the txid.
fn wallet_psbt(payee: &str, pay: u64, locktime: u32) -> (Vec<u8>, Tx) {
    let (p, t, _) = wallet_psbt_with(payee, pay, locktime, true, 0);
    (p, t)
}

/// `full_prev`: put the funding transaction in each input (NON_WITNESS_UTXO).
/// Without it the Relay rebuild needs the funding transaction from the chain.
fn wallet_psbt_with(payee: &str, pay: u64, locktime: u32, full_prev: bool, pad: usize) -> (Vec<u8>, Tx, Tx) {
    wallet_psbt_change(0, payee, pay, locktime, full_prev, pad)
}

/// With the change at index `change`.
fn wallet_psbt_change(change: u32, payee: &str, pay: u64, locktime: u32, full_prev: bool, pad: usize) -> (Vec<u8>, Tx, Tx) {
    let (change_key, change_script) = if change == 0 {
        (C0.0.to_owned(), C0.1.to_owned())
    } else {
        let d = parse_descriptor(DESCRIPTOR, Network::Mainnet).unwrap().derive(aegis_check::rules::Chain::Internal, change).unwrap();
        (hex(&d.origin.key), hex(&d.script))
    };
    let mut funding = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint { txid: [7; 32], vout: 3 },
            script_sig: vec![],
            sequence: 0xffff_fffd,
            witness: vec![],
        }],
        outputs: vec![
            TxOut { value: 60_000, script: unhex(R0.1).unwrap() },
            TxOut { value: 40_000, script: unhex(R1.1).unwrap() },
        ],
        locktime: 0,
    };
    if pad > 0 {
        // Someone else's output in the funding transaction: it makes the
        // previous transaction, and so the Relay PSBT, `pad` bytes larger.
        funding.outputs.push(TxOut { value: 0, script: vec![0x6a; pad] });
    }
    let unsigned = Tx {
        version: 2,
        inputs: (0..2)
            .map(|vout| TxIn {
                prevout: OutPoint { txid: funding.txid(), vout },
                script_sig: vec![],
                sequence: 0xffff_fffd,
                witness: vec![],
            })
            .collect(),
        outputs: vec![
            TxOut { value: pay, script: unhex(payee).unwrap() },
            TxOut { value: 100_000 - pay - 2_081, script: unhex(&change_script).unwrap() },
        ],
        locktime,
    };
    let mut out = b"psbt\xff".to_vec();
    let rec = |out: &mut Vec<u8>, k: &[u8], v: &[u8]| {
        tx::write_var_bytes(out, k);
        tx::write_var_bytes(out, v);
    };
    rec(&mut out, &[0x00], &unsigned.serialize_no_witness());
    out.push(0);
    for (n, key) in [R0.0, R1.0].iter().enumerate() {
        let mut wu = Vec::new();
        tx::write_txout(&mut wu, &funding.outputs[n]);
        if full_prev {
            rec(&mut out, &[0x00], &funding.serialize_no_witness());
        }
        rec(&mut out, &[0x01], &wu);
        let (k, v) = bip32(key, 0, n as u32);
        rec(&mut out, &k, &v);
        out.push(0);
    }
    out.push(0);
    let (k, v) = bip32(&change_key, 1, change);
    rec(&mut out, &[&[0x02u8][..], &k[1..]].concat(), &v);
    out.push(0);
    (out, unsigned, funding)
}

fn chain(now: u64) -> aegis_jni::codec::ChainInput {
    chain_with(now, "[]", "[]", "[]")
}

/// `utxos`, `txs` and `spends` are JSON arrays as the chain file carries them.
fn chain_with(now: u64, utxos: &str, txs: &str, spends: &str) -> aegis_jni::codec::ChainInput {
    aegis_jni::codec::chain_parse(&chain_json(now, utxos, txs, spends)).unwrap()
}

fn chain_json(now: u64, utxos: &str, txs: &str, spends: &str) -> String {
    format!(
        r#"{{"tip": 200, "mtp": {mtp}, "synced_at": {now},
            "highest_used": {{"external": 1, "internal": null}},
            "used": ["{r0}", "{r1}"], "utxos": {utxos}, "confirmations": [], "txs": {txs},
            "spends": {spends}}}"#,
        mtp = now - 3600,
        r0 = R0.1,
        r1 = R1.1,
    )
}

fn enrolled() -> (App, Mem) {
    let mut app = App::open(None, None).unwrap();
    let mut m = Mem::authed();
    assert_eq!(app.enroll(&mut m, DESCRIPTOR, Network::Mainnet, NOW - 40 * DAY)["result"], "ok");
    assert_eq!(
        app.add_payee(&mut m, "Alice", ALICE, Method::Scanned, DAY, NOW - 30 * DAY, NOW - 30 * DAY - 3600, UNUSED)["result"],
        "ok"
    );
    (app, m)
}

fn reopen(m: &Mem) -> App {
    let (c, _, l) = m.last();
    App::open(Some(c), Some(l)).unwrap()
}

#[test]
fn enrollment_and_payee_writes_need_authentication() {
    let mut app = App::open(None, None).unwrap();
    let mut m = Mem::default();
    let r = app.enroll(&mut m, DESCRIPTOR, Network::Mainnet, NOW);
    assert_eq!(r["result"], "error", "{r}");
    assert!(app.enroll.is_none(), "a refused write changes nothing");
    m.auth = true;
    assert_eq!(app.enroll(&mut m, DESCRIPTOR, Network::Mainnet, NOW)["result"], "ok");
    assert!(m.last().1);
    m.auth = false;
    let r = app.add_payee(&mut m, "Alice", ALICE, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED);
    assert_eq!(r["result"], "error", "{r}");
    assert!(app.state.payees.is_empty());
    m.auth = true;
    assert_eq!(app.add_payee(&mut m, "Alice", ALICE, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED)["result"], "ok");
    // The owner's own receive address cannot be a payee (§4.2).
    let r = app.add_payee(&mut m, "Me", RECEIVE0, Method::TypedAndConfirmed, DAY, NOW, NOW - 3600, UNUSED);
    assert_eq!(r["error"], "OwnScript", "{r}");
    // Cooling-off below 24 h is refused.
    let r = app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY - 1, NOW, NOW - 3600, UNUSED);
    assert_eq!(r["error"], "CoolingOffTooShort", "{r}");
    // The config written is the one read back.
    let cfg = config_decode(&m.last().0).unwrap();
    assert_eq!(cfg.payees.len(), 1);
    assert_eq!(hex(&cfg.payees[0].addresses[0].script), ALICE_SCRIPT);
}

#[test]
fn a_match_is_confirmed_without_authentication_and_shows_the_relay_psbt() {
    let (mut app, _) = enrolled();
    let (psbt, unsigned) = wallet_psbt(ALICE_SCRIPT, 50_000, 150);
    let s = app.check(&psbt, &chain(NOW), NOW, None);
    assert_eq!(s["decision"], "MATCH", "{s}");
    assert_eq!(s["outputs"][0]["name"], "Alice");
    assert_eq!(s["outputs"][0]["address"], ALICE);
    assert_eq!(s["outputs"][1]["role"], "change");
    assert_eq!(s["fee"], 2_081);
    assert_eq!(s["debit"], 52_081);
    assert!(s["relay_error"].is_null());

    let mut m = Mem::default(); // not authenticated
    let r = app.confirm(&mut m, &psbt, &chain(NOW), NOW, None);
    assert_eq!(r["result"], "show", "{r}");
    assert!(m.writes.iter().all(|w| !w.1), "confirm never writes the config");
    let relay = unhex(r["relay_psbt"].as_str().unwrap()).unwrap();
    let DecodeResult::Ok(q) = decode(&relay) else { panic!() };
    assert_eq!(q.txid, unsigned.txid());
    let txid = r["txid"].as_str().unwrap();
    assert_eq!(stored_relay(&app, txid), Some(relay.clone()));

    // Read back from what was written: the approval, its Relay PSBT and the
    // signed check are all there.
    let app2 = reopen(&m);
    let v = app2.view(NOW, NOW);
    assert_eq!(v["approvals"][0]["status"], "released");
    assert_eq!(v["approvals"][0]["debit"], 52_081);
    assert_eq!(v["approvals"][0]["signable"], true);
    let txid = v["approvals"][0]["txid"].as_str().unwrap().to_string();
    assert_eq!(stored_relay(&app2, &txid), Some(relay.clone()));
    // An unsigned PSBT back from the signer is not a signed transaction.
    let mut app2 = app2;
    let c = app2.check_signed(&mut m, &txid, &relay, None, NOW);
    assert_ne!(c["decision"], "MATCH", "{c}");
    assert!(c["tx"].is_null());
    assert!(c["advice"].as_str().unwrap().contains("your own addresses"));
}

/// The signer that repeated a nonce must not be used for another payment, also
/// when the return is wrong in another way.
#[test]
fn a_repeated_nonce_brings_no_advice_to_sign_again() {
    use aegis_check::signed::SignedFinding::{BadSignature, RepeatedNonce};
    use aegis_jni::describe::signed_advice;
    assert_eq!(signed_advice(&[RepeatedNonce(0)]), "Do not broadcast it.");
    assert_eq!(signed_advice(&[BadSignature(1), RepeatedNonce(0)]), "Do not broadcast it.");
    assert!(signed_advice(&[BadSignature(1)]).contains("your own addresses"));
}

#[test]
fn a_failed_write_shows_nothing_and_changes_nothing() {
    let (mut app, _) = enrolled();
    let (psbt, _) = wallet_psbt(ALICE_SCRIPT, 50_000, 150);
    let mut m = Mem { fail: true, ..Mem::default() };
    let r = app.confirm(&mut m, &psbt, &chain(NOW), NOW, None);
    assert_eq!(r["result"], "error", "{r}");
    assert!(r.get("relay_psbt").is_none());
    assert!(app.state.approvals.is_empty());
    assert!(app.extras.is_empty());
}

#[test]
fn a_new_payee_waits_a_day_can_be_cancelled_without_unlock_and_is_released_on_both_clocks() {
    let (mut app, mut m) = enrolled();
    assert_eq!(app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED)["result"], "ok");
    let (psbt, _) = wallet_psbt(BOB_SCRIPT, 50_000, 151);
    let s = app.check(&psbt, &chain(NOW), NOW, None);
    assert_eq!(s["decision"], "WAIT", "{s}");
    assert_eq!(s["release_time"], NOW + DAY);

    let mut m = Mem::default();
    let r = app.confirm(&mut m, &psbt, &chain(NOW), NOW, None);
    assert_eq!(r["result"], "held", "{r}");
    assert_eq!(r["release_at"], NOW + DAY);
    let txid = r["txid"].as_str().unwrap().to_string();
    let v = app.view(NOW, NOW);
    assert_eq!(v["approvals"][0]["brief"][0]["name"], "Bob");
    assert_eq!(v["approvals"][0]["brief"][0]["sats"], 50_000);
    assert_eq!(v["approvals"][0]["signable"], false);
    assert!(
        stored_relay(&app, &txid).is_none(),
        "nothing for the signer during a hold"
    );

    // Too early.
    let r = app.release(&mut m, &txid, &chain(NOW + DAY - 1), NOW + DAY - 1);
    assert_eq!(r["result"], "too_early", "{r}");

    // Cancel needs no authentication and releases everything.
    assert_eq!(app.cancel(&mut m, &txid, NOW + 60)["result"], "ok");
    assert!(app.view(NOW + 60, NOW + 60)["approvals"].as_array().unwrap().is_empty());
    assert!(m.writes.iter().all(|w| !w.1));

    // Confirmed again later, it waits from the payee's enrollment, not longer.
    let r = app.confirm(&mut m, &psbt, &chain(NOW + 3600), NOW + 3600, None);
    assert_eq!(r["release_at"], NOW + DAY);
    // After a restart, at the release time on the phone clock, the chain's
    // median time past (an hour behind in this fixture) still holds it.
    let mut app = reopen(&m);
    // State reports this as too early (the rules' clock is min(now, mtp)).
    let r = app.release(&mut m, &txid, &chain(NOW + DAY), NOW + DAY);
    assert_eq!(r["result"], "too_early", "{r}");
    // Once both clocks are past the release time, it is shown.
    let r = app.release(&mut m, &txid, &chain(NOW + DAY + 3600), NOW + DAY + 3600);
    assert_eq!(r["result"], "show", "{r}");
    assert!(stored_relay(&app, &txid).is_some());
}

#[test]
fn a_cap_wait_needs_the_chain_median_time_past_too() {
    let (mut app, mut m) = enrolled();
    // Tightening applies at once (and is an authenticated config write).
    let r = app.set_rule(&mut m, parse_setting(r#"{"kind": "payment_cap", "value": 40000}"#).unwrap(), NOW, NOW - 3600);
    assert_eq!(r["effective_at"], NOW, "{r}");
    let (psbt, _) = wallet_psbt(ALICE_SCRIPT, 50_000, 152);
    let mut m = Mem::default();
    let r = app.confirm(&mut m, &psbt, &chain(NOW), NOW, None);
    assert_eq!(r["result"], "held", "{r}");
    let txid = r["txid"].as_str().unwrap().to_string();
    // The phone clock says a day passed but the chain's MTP lags an hour.
    let mut stale_mtp = chain(NOW + DAY);
    stale_mtp.chain.mtp = NOW + DAY - 1;
    let r = app.release(&mut m, &txid, &stale_mtp, NOW + DAY);
    assert_eq!(r["result"], "too_early", "{r}");
    let r = app.release(&mut m, &txid, &chain(NOW + DAY + 3600), NOW + DAY + 3600);
    assert_eq!(r["result"], "show", "{r}");
}

#[test]
fn a_loosening_waits_a_day_and_settling_it_is_not_an_owner_write() {
    let (mut app, mut m) = enrolled();
    let r = app.set_rule(&mut m, parse_setting(r#"{"kind": "fee_rate_cap", "value": 80}"#).unwrap(), NOW, NOW - 3600);
    assert_eq!(r["effective_at"], NOW + DAY, "{r}");
    assert_eq!(app.view(NOW, NOW)["rules"]["fee_rate_cap"], 50);
    assert_eq!(app.view(NOW + DAY, NOW + DAY)["rules"]["fee_rate_cap"], 80);
    // Two days on, a confirm (no authentication) must still be able to write:
    // the settled loosening is not a config change.
    let (psbt, _) = wallet_psbt(ALICE_SCRIPT, 50_000, 153);
    let mut m = Mem::default();
    let t = NOW + 2 * DAY;
    let r = app.confirm(&mut m, &psbt, &chain(t), t, None);
    assert_eq!(r["result"], "show", "{r}");
    let cfg = config_decode(&m.last().0).unwrap();
    assert_eq!(cfg.pending.len(), 1, "the stored config keeps its unsettled form");
    assert_eq!(reopen(&m).view(t, t)["rules"]["fee_rate_cap"], 80);
}

#[test]
fn removing_a_payee_cancels_its_holds() {
    let (mut app, mut m) = enrolled();
    assert_eq!(app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED)["result"], "ok");
    let (psbt, _) = wallet_psbt(BOB_SCRIPT, 50_000, 154);
    let r = app.confirm(&mut m, &psbt, &chain(NOW), NOW, None);
    let txid = r["txid"].as_str().unwrap().to_string();
    let mut noauth = Mem::default();
    assert_eq!(app.remove_payee(&mut noauth, "Bob", NOW + 1)["result"], "error");
    let r = app.remove_payee(&mut m, "Bob", NOW + 1);
    assert_eq!(r["cancelled"][0], txid.as_str(), "{r}");
    let (_, _, _, l) = ledger_decode(&m.last().2).unwrap();
    assert!(l.is_empty(), "extras of cancelled payments are dropped");
}

#[test]
fn an_unknown_output_is_rejected_and_cannot_be_confirmed() {
    let (mut app, _) = enrolled();
    let (psbt, _) = wallet_psbt(BOB_SCRIPT, 50_000, 155);
    let s = app.check(&psbt, &chain(NOW), NOW, None);
    assert_eq!(s["decision"], "REJECT", "{s}");
    assert_eq!(s["outputs"][0]["role"], "unknown");
    let f = s["findings"][0].as_str().unwrap();
    assert!(f.contains("bc1q rp33"), "{f}");
    let mut m = Mem::default();
    let r = app.confirm(&mut m, &psbt, &chain(NOW), NOW, None);
    assert_eq!(r["result"], "refused", "{r}");
    assert!(m.writes.is_empty());
}

#[test]
fn stale_chain_data_holds() {
    let (app, _) = enrolled();
    let (psbt, _) = wallet_psbt(ALICE_SCRIPT, 50_000, 150);
    let mut c = chain(NOW);
    c.chain.synced_at = NOW - DAY - 1;
    assert_eq!(app.check(&psbt, &c, NOW, None)["decision"], "HOLD");
}

#[test]
fn malformed_bytes_are_rejected() {
    let (app, _) = enrolled();
    let (mut psbt, _) = wallet_psbt(ALICE_SCRIPT, 50_000, 150);
    psbt.push(0);
    assert_eq!(app.check(&psbt, &chain(NOW), NOW, None)["decision"], "REJECT");
}

#[test]
fn documents_are_strict() {
    // Config and ledger are restored together or not at all.
    assert!(App::open(Some(br#"{"v": 2}"#), None).is_err());
    assert!(App::open(None, Some(br#"{"v": 1, "approvals": []}"#)).is_err());
    let (_, m) = enrolled();
    let (c, _, l) = m.last();
    assert!(App::open(Some(c), Some(l)).is_ok());
    // An unknown version of either document is refused, with the other valid.
    // The config is version 1 only; the ledger is read at versions 1 to 3.
    for (which, ver) in [(0, 0), (0, 2), (1, 0), (1, 4)] {
        let mut docs: [Value; 2] = [serde_json::from_slice(c).unwrap(), serde_json::from_slice(l).unwrap()];
        docs[which]["v"] = Value::from(ver);
        let [cv, lv] = docs.map(|d| d.to_string());
        assert!(App::open(Some(cv.as_bytes()), Some(lv.as_bytes())).is_err(), "v{ver} in document {which}");
    }
    let mut v: Value = serde_json::from_slice(c).unwrap();
    v["rules"]["fee_cap"] = Value::from(-1);
    assert!(App::open(Some(v.to_string().as_bytes()), Some(l)).is_err());
}

#[test]
fn descriptors() {
    assert!(parse_descriptor(DESCRIPTOR, Network::Mainnet).is_ok());
    // Checksum from the BIP 380 reference algorithm (Python, run separately).
    assert!(parse_descriptor(&format!("{DESCRIPTOR}#aepek354"), Network::Mainnet).is_ok());
    assert!(parse_descriptor(&format!("{DESCRIPTOR}#aepek355"), Network::Mainnet).is_err());
    assert!(parse_descriptor(&format!("{DESCRIPTOR}#abcdefgh"), Network::Mainnet).is_err());
    // A body that parses on its own, under the full descriptor's checksum.
    let short = DESCRIPTOR.replace("/<0;1>/*", "");
    assert!(parse_descriptor(&short, Network::Mainnet).is_ok());
    assert!(parse_descriptor(&format!("{short}#aepek354"), Network::Mainnet).is_err());
    // A mainnet key on testnet, a wrong purpose, a missing origin.
    assert!(parse_descriptor(DESCRIPTOR, Network::Testnet).is_err());
    assert!(parse_descriptor(&DESCRIPTOR.replace("wpkh(", "tr("), Network::Mainnet).is_err());
    assert!(parse_descriptor(&DESCRIPTOR.replace("[73c5da0a/84h/0h/0h]", ""), Network::Mainnet).is_err());
    assert!(parse_descriptor(&DESCRIPTOR.replace("/0h]", "/1h]"), Network::Mainnet).is_err());
    // Wrong in one way only: the coin type, the key's network (the same key
    // re-encoded as `tpub`), the key's depth (re-encoded as depth 4).
    let refusal = |path: &str, key: &str| {
        parse_descriptor(&format!("wpkh([73c5da0a/{path}]{key})"), Network::Mainnet).unwrap_err()
    };
    let zpub = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
    assert!(refusal("84h/1h/0h", zpub).starts_with("Expected the path 84'/0'/account'"));
    let tpub = "tpubDCxX2sYFS5bDkSe5GKKYHjBW7tgyN1R3UchpLJvdbf54ohxeGRtd8MbDUe1cguVHe4vnK68DsuD5MXjxi9EXx16rb9EnNsaF5KT99CinaJz";
    assert_eq!(refusal("84h/0h/0h", tpub), "The extended key is for another network.");
    let deep = "zpub6t8YykaREUPj31TvWqNTp7oUvvo9xb1Rq7HMvQXvghRqbXsCjot11ipG2b7quAFMc94dqXmBXAJC7Pxnd2yciT7hLsiFZVrBrYKUDP8VDKU";
    assert_eq!(refusal("84h/0h/0h", deep), "The extended key is not the account key at that path.");
}

/// The cases of the shared reader (`aegis-qr/tests/descriptor.rs`), through the
/// app's own enrollment (#686, F-13).
#[test]
fn enrollment_accepts_the_same_accounts_as_the_command_line() {
    let v: Value = serde_json::from_str(include_str!("../../aegis-qr/tests/data/descriptors.json")).unwrap();
    for c in v["cases"].as_array().unwrap() {
        let n = network_parse(c["network"].as_str().unwrap()).unwrap();
        assert_eq!(enrolls_and_opens_again(c["text"].as_str().unwrap(), n), c["accepted"].as_bool().unwrap(), "{}", c["name"]);
    }
    // Separate receive and change lines, and blank lines around one.
    let (r, c) = (DESCRIPTOR.replace("/<0;1>/*", "/0/*"), DESCRIPTOR.replace("/<0;1>/*", "/1/*"));
    for (text, want) in [(format!("{r}\n{c}"), true), (format!("{c}\r\n{r}\r\n"), true), (format!("\n{DESCRIPTOR}\n"), true), (format!("{r}\n{r}"), false)] {
        assert_eq!(enrolls_and_opens_again(&text, Network::Mainnet), want, "{text:?}");
    }
}

/// A scanned description that is refused says why, so the owner knows what to
/// scan instead. Anything else gets no reason, and nothing is repeated.
#[test]
fn a_scanned_half_account_says_what_is_missing() {
    let mut app = App::open(None, None).unwrap();
    let scan = |app: &mut App, text: &str| app.enroll_frame(text)["error"].as_str().unwrap().to_string();
    let e = scan(&mut app, &DESCRIPTOR.replace("/<0;1>/*", "/0/*"));
    assert!(e.starts_with("Aegis could not read an account from this code. This names only the receive addresses"), "{e}");
    let e = scan(&mut app, &DESCRIPTOR.replace("73c5da0a", "00000000"));
    assert!(e.contains("does not know it"), "{e}");
    for other in ["abandon abandon about", ALICE] {
        assert_eq!(scan(&mut app, other), "Aegis could not read an account from this code.");
    }
}

/// Whether the app enrolls `text`. If it does, a restart must open the same
/// account from what was saved.
fn enrolls_and_opens_again(text: &str, n: Network) -> bool {
    let (mut app, mut m) = (App::open(None, None).unwrap(), Mem::authed());
    if app.enroll(&mut m, text, n, NOW)["result"] != "ok" {
        assert!(app.enroll.is_none() && m.writes.is_empty(), "{text:?}");
        return false;
    }
    let (config, _, ledger) = m.last();
    let again = App::open(Some(config), Some(ledger)).unwrap_or_else(|e| panic!("{text:?}: {e}"));
    assert_eq!(again.enroll.as_ref().map(|e| &e.descriptor), app.enroll.as_ref().map(|e| &e.descriptor), "{text:?}");
    true
}

/// An account that an earlier version of the app accepted still opens, with
/// everything recorded for it.
#[test]
fn an_account_saved_by_an_earlier_version_still_opens() {
    let (_, m) = enrolled();
    let (c, _, l) = m.last();
    let mut config: Value = serde_json::from_slice(c).unwrap();
    for old in [
        DESCRIPTOR.replace("/<0;1>/*", "/0/*"),
        DESCRIPTOR.replace("73c5da0a", "00000000"),
        DESCRIPTOR.replace("wpkh(", "tr(").replace("84h", "86h"),
    ] {
        config["enroll"]["descriptor"] = json!(old);
        let app = App::open(Some(config.to_string().as_bytes()), Some(l)).unwrap();
        assert_eq!(app.state.payees.len(), 1, "{old}");
    }
}

#[test]
fn addresses() {
    let n = Network::Mainnet;
    assert_eq!(hex(&address_script(n, ALICE).unwrap()), ALICE_SCRIPT);
    assert_eq!(hex(&address_script(n, &ALICE.to_uppercase()).unwrap()), ALICE_SCRIPT);
    assert_eq!(hex(&address_script(n, &format!("bitcoin:{ALICE}?amount=1")).unwrap()), ALICE_SCRIPT);
    // Bitcoin wiki examples.
    assert_eq!(
        hex(&address_script(n, "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2").unwrap()),
        "76a91477bff20c60e522dfaa3350c39b030a5d004e839a88ac"
    );
    assert_eq!(
        hex(&address_script(n, "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy").unwrap()),
        "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87"
    );
    // A testnet address on mainnet, a bad checksum, mixed case.
    assert!(address_script(n, "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx").is_err());
    assert!(address_script(n, "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3").is_err());
    assert!(address_script(n, "bc1qW508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").is_err());
    assert_eq!(
        hex(&address_script(Network::Testnet, "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx").unwrap()),
        ALICE_SCRIPT
    );
}

#[test]
fn a_hold_is_not_released_when_no_signing_qr_can_be_built() {
    let (mut app, mut m) = enrolled();
    assert_eq!(app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED)["result"], "ok");
    let (psbt, _, funding) = wallet_psbt_with(BOB_SCRIPT, 50_000, 151, false, 0);
    // The chain source knows the coins' amounts (so the check can verify
    // them) but holds no full funding transaction.
    let utxos = format!(
        "[{}]",
        (0..2)
            .map(|n| format!(
                r#"{{"txid": "{}", "vout": {n}, "value": {}, "script": "{}"}}"#,
                txid_display(&funding.txid()),
                funding.outputs[n].value,
                hex(&funding.outputs[n].script),
            ))
            .collect::<Vec<_>>()
            .join(",")
    );
    let at = |t: u64, txs: &str| chain_with(t, &utxos, txs, "[]");
    let mut m = Mem::default();
    let r = app.confirm(&mut m, &psbt, &at(NOW, "[]"), NOW, None);
    assert_eq!(r["result"], "held", "{r}");
    let txid = r["txid"].as_str().unwrap().to_string();

    // Due, but the chain source lacks the funding transaction the Relay
    // rebuild needs: the hold stays, so it can still be cancelled.
    let later = NOW + DAY + 3600;
    let r = app.release(&mut m, &txid, &at(later, "[]"), later);
    assert_eq!(r["result"], "error", "{r}");
    assert_eq!(app.view(later, later)["approvals"][0]["status"], "held");
    assert!(stored_relay(&app, &txid).is_none());

    // With the funding transaction it is released and shown.
    let txs = format!(r#"["{}"]"#, hex(&funding.serialize_no_witness()));
    let r = app.release(&mut m, &txid, &at(later, &txs), later);
    assert_eq!(r["result"], "show", "{r}");
    assert!(stored_relay(&app, &txid).is_some());
}

#[test]
fn a_payment_replaced_on_chain_cannot_be_shown_again() {
    let (mut app, mut m) = enrolled();
    let (psbt, unsigned) = wallet_psbt(ALICE_SCRIPT, 50_000, 151);
    let r = app.confirm(&mut m, &psbt, &chain(NOW), NOW, None);
    assert_eq!(r["result"], "show", "{r}");
    let txid = r["txid"].as_str().unwrap().to_string();

    // Another transaction spent an approved input, with six confirmations.
    let prev = &unsigned.inputs[0].prevout;
    let spends = format!(
        r#"[{{"txid": "{}", "vout": {}, "by": "{}", "n": 6}}]"#,
        txid_display(&prev.txid),
        prev.vout,
        txid_display(&[9; 32]),
    );
    let c = chain_with(NOW + 600, "[]", "[]", &spends);
    let r = app.release(&mut m, &txid, &c, NOW + 600);
    assert_ne!(r["result"], "show", "{r}");
    assert_eq!(app.view(NOW + 600, NOW + 600)["approvals"][0]["status"], "voided");
    assert!(
        stored_relay(&app, &txid).is_none(),
        "no stored QR for a voided approval"
    );
    // Remembered after a restart.
    let mut app = reopen(&m);
    let r = app.confirm(&mut m, &psbt, &chain(NOW + 700), NOW + 700, None);
    assert_ne!(r["result"], "show", "{r}");
}

#[test]
fn a_match_too_large_for_the_qr_transport_is_not_confirmed() {
    let (mut app, mut m) = enrolled();
    // Two inputs each carry the 2.2 MB funding transaction: over 4 MiB.
    let (psbt, _, _) = wallet_psbt_with(ALICE_SCRIPT, 50_000, 151, true, 2_200_000);
    let s = app.check(&psbt, &chain(NOW), NOW, None);
    assert_eq!(s["decision"], "MATCH", "{s}");
    assert!(s["relay_error"].as_str().unwrap().contains("transport limit"), "{s}");
    let before = m.writes.len();
    let r = app.confirm(&mut m, &psbt, &chain(NOW), NOW, None);
    assert_eq!(r["result"], "error", "{r}");
    assert_eq!(m.writes.len(), before, "nothing recorded");
    assert!(app.view(NOW, NOW)["approvals"].as_array().unwrap().is_empty());
}

#[test]
fn held_intent_survives_restart_and_is_rechecked_without_new_input() {
    let (mut app, mut m) = enrolled();
    assert_eq!(app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED)["result"], "ok");
    let (psbt, _) = wallet_psbt(BOB_SCRIPT, 50_000, 151);
    let intent = aegis_jni::app::parse_intended(r#"{"payee":"Bob","sats":50000}"#).unwrap();
    let r = app.confirm(&mut m, &psbt, &chain(NOW), NOW, intent);
    assert_eq!(r["result"], "held", "{r}");
    let id = r["txid"].as_str().unwrap();
    let (cfg, _, ledger) = m.last().clone();
    drop(app);
    let saved: Value = serde_json::from_slice(&ledger).unwrap();
    let record = &saved["approvals"][0];
    assert_eq!(record["intended"]["payee"], "Bob");
    assert_eq!(record["intended"]["amount"], 50_000);
    assert!(record["intended"]["script"].is_null());
    let mut missing = saved.clone();
    missing["approvals"][0].as_object_mut().unwrap().remove("intended");
    let blocked = App::open(Some(&cfg), Some(&serde_json::to_vec(&missing).unwrap())).unwrap();
    assert_eq!(blocked.view(NOW, NOW)["approvals"][0]["cancel_only"], true);

    // A mismatching saved instruction must be checked even though the caller
    // supplies no new intent at release. Test both amount and exact script.
    let t = NOW + DAY + 3600;
    for (key, value) in [("amount", Value::from(49_999)), ("script", Value::from(ALICE_SCRIPT))] {
        let mut altered = saved.clone();
        altered["approvals"][0]["intended"][key] = value;
        let encoded = serde_json::to_vec(&altered).unwrap();
        let mut bad = App::open(Some(&cfg), Some(&encoded)).unwrap();
        let mut sink = Mem::default();
        assert_eq!(bad.release(&mut sink, id, &chain(t), t)["decision"], "HOLD");
        assert!(stored_relay(&bad, id).is_none());
        assert!(sink.writes.is_empty());
    }
    let mut restored = reopen(&m);
    assert!(stored_relay(&restored, id).is_none());
    assert_eq!(restored.release(&mut m, id, &chain(t), t)["result"], "show");
    let again = reopen(&m);
    assert_eq!(
        stored_relay(&again, id).unwrap(),
        stored_relay(&restored, id).unwrap()
    );
    let approvals = ledger_decode(&m.last().2).unwrap().0;
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0].intended.as_ref().unwrap().amount, 50_000);
}

/// Before a release the owner reads the whole summary again (§5.6). It is MATCH
/// exactly when the release goes through, and reading it changes nothing.
#[test]
fn the_summary_before_a_release_is_the_one_from_confirm_checked_again() {
    let (mut app, m, psbt, id) = instructed_hold();
    let (writes, before) = (m.writes.len(), app.state.clone());
    let first = app.review(&id, &chain(NOW), NOW);
    assert_eq!((&first["decision"], &first["release_time"]), (&Value::from("WAIT"), &Value::from(NOW + DAY)), "{first}");
    assert_eq!((&first["outputs"][0]["name"], &first["outputs"][0]["sats"]), (&Value::from("Bob"), &Value::from(50_000)));

    // At the hour the phone clock has passed the release time and the chain has not.
    for (t, decision, result) in [(NOW + DAY, "WAIT", "too_early"), (NOW + DAY + 3600, "MATCH", "show")] {
        let s = app.review(&id, &chain(t), t);
        assert_eq!((&s["decision"], &s["built"]), (&Value::from(decision), &Value::from(false)), "{s}");
        for k in ["network", "txid", "outputs", "inputs", "fee", "vsize", "fee_rate", "debit"] {
            assert_eq!(s[k], first[k], "{k}");
        }
        let mut other = reopen(&m);
        assert_eq!(other.release(&mut Mem::default(), &id, &chain(t), t)["result"], result);
        // Nothing is left to review once it was released.
        assert_eq!(other.review(&id, &chain(t), t)["decision"], if result == "show" { "HOLD" } else { "WAIT" });
    }

    // The change address was used during the hold. The wallet's bytes come back as evidence.
    let t = NOW + DAY + 3600;
    let mut used = chain(t);
    used.chain.used.push(unhex(C0.1).unwrap());
    used.highest_used.internal = Some(0);
    let s = app.review(&id, &used, t);
    assert_eq!((&s["decision"], &s["tampering"], &s["proposal"]), (&Value::from("REJECT"), &Value::from(true), &Value::from(hex(&psbt))), "{s}");
    assert_eq!((m.writes.len(), &app.state), (writes, &before));

    let mut m = Mem::default();
    assert_eq!(app.cancel(&mut m, &id, NOW)["result"], "ok");
    for gone in [id.as_str(), &"00".repeat(32), "x"] {
        assert_eq!(app.review(gone, &chain(t), t)["decision"], "HOLD");
    }
}

/// A cap tightened during a hold for a new payee is not covered by the hold:
/// the summary names no release time, before it and after it.
#[test]
fn the_summary_names_a_release_time_only_if_the_hold_ends_there() {
    let (mut app, _, _, id) = instructed_hold();
    let t = NOW + 7200;
    assert_eq!(app.review(&id, &chain(t), t)["release_at"], NOW + DAY);
    let cap = parse_setting(r#"{"kind": "payment_cap", "value": 40000}"#).unwrap();
    assert_eq!(app.set_rule(&mut Mem::authed(), cap, NOW + 3600, NOW)["result"], "ok");
    for t in [NOW + 7200, NOW + 2 * DAY] {
        let s = app.review(&id, &chain(t), t);
        assert_eq!((&s["decision"], &s["release_at"]), (&Value::from("WAIT"), &Value::Null), "{s}");
        assert_eq!(app.release(&mut Mem::default(), &id, &chain(t), t)["decision"], "WAIT");
    }
}

fn instructed_hold() -> (App, Mem, Vec<u8>, String) {
    let (mut app, mut m) = enrolled();
    assert_eq!(
        app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED)["result"],
        "ok"
    );
    let (psbt, _) = wallet_psbt(BOB_SCRIPT, 50_000, 151);
    let intent = aegis_jni::app::parse_intended(r#"{"payee":"Bob","sats":50000}"#).unwrap();
    let r = app.confirm(&mut m, &psbt, &chain(NOW), NOW, intent);
    assert_eq!(r["result"], "held");
    (app, m, psbt, r["txid"].as_str().unwrap().to_owned())
}

#[test]
fn exposure_is_one_complete_commit_on_confirm_and_release() {
    let (mut app, _) = enrolled();
    let (psbt, _) = wallet_psbt(ALICE_SCRIPT, 50_000, 150);
    let mut writes = Mem::default();
    let r = app.confirm(&mut writes, &psbt, &chain(NOW), NOW, None);
    assert_eq!(r["result"], "show");
    assert_eq!(writes.writes.len(), 1);
    assert_eq!(reopen(&writes).view(NOW, NOW)["approvals"][0]["signable"], true);

    let (_, held, _, id) = instructed_hold();
    let mut app = reopen(&held);
    let t = NOW + DAY + 3600;
    let mut sink = Mem {
        fail: true,
        ..Mem::default()
    };
    assert_eq!(app.release(&mut sink, &id, &chain(t), t)["result"], "error");
    assert_eq!(app.view(t, t)["approvals"][0]["status"], "held");
    assert!(stored_relay(&app, &id).is_none());
    sink.fail = false;
    let result = app.release(&mut sink, &id, &chain(t), t);
    assert_eq!(result["result"], "show");
    assert_eq!(sink.writes.len(), 1);
    let restored = reopen(&sink);
    assert_eq!(restored.view(t, t)["approvals"][0]["signable"], true);
    assert_eq!(restored.state.approvals.len(), 1);
    assert_eq!(
        hex(&stored_relay(&restored, &id).unwrap()),
        result["relay_psbt"]
    );
}

/// Sparrow adds the account's own `GLOBAL_XPUB` to every PSBT. The app drops
/// it before the check and stores the PSBT without it; a foreign one holds.
#[test]
fn the_accounts_own_global_xpub_does_not_stop_a_payment() {
    // The 78-byte payload of DESCRIPTOR's zpub, then its origin.
    let mut key = unhex("0104b24746037ef32bdb800000004a53a0ab21b9dc95869c4e92a161194e03c0ef3ff5014ac692f433c4765490fc02707a62fdacc26ea9b63b1c197906f56ee0180d0bcf1966e1a2da34f5f3a09a9b").unwrap();
    let value = unhex("73c5da0a540000800000008000000080").unwrap();
    let (plain, _) = wallet_psbt(ALICE_SCRIPT, 50_000, 150);
    let with = |key: &[u8]| {
        let mut b = plain[..5].to_vec();
        tx::write_var_bytes(&mut b, key);
        tx::write_var_bytes(&mut b, &value);
        b.extend_from_slice(&plain[5..]);
        b
    };
    let (mut app, _) = enrolled();
    let own = with(&key);
    assert_eq!(app.check(&own, &chain(NOW), NOW, None)["decision"], "MATCH");
    let mut m = Mem::default();
    let r = app.confirm(&mut m, &own, &chain(NOW), NOW, None);
    assert_eq!(r["result"], "show", "{r}");
    assert_eq!(app.extras[0].psbt, plain);
    // Shown again after a restart, and confirmed again from a new scan.
    let mut app = reopen(&m);
    let r = app.redisplay(&mut m, r["txid"].as_str().unwrap(), &chain(NOW), NOW);
    assert_eq!(r["result"], "show", "{r}");
    let r = app.confirm(&mut m, &own, &chain(NOW), NOW, None);
    assert_eq!(r["result"], "show", "{r}");

    key[78] ^= 1;
    let (mut app, _) = enrolled();
    let foreign = with(&key);
    assert_eq!(app.check(&foreign, &chain(NOW), NOW, None)["decision"], "HOLD");
    let r = app.confirm(&mut Mem::default(), &foreign, &chain(NOW), NOW, None);
    assert_eq!(r["result"], "refused", "{r}");
}

#[test]
fn missing_intent_survives_another_write_as_cancel_only() {
    let (_, m, psbt, id) = instructed_hold();
    let (cfg, _, ledger) = m.last();
    let mut doc: Value = serde_json::from_slice(ledger).unwrap();
    doc["approvals"][0]
        .as_object_mut()
        .unwrap()
        .remove("intended");
    let mut app = App::open(Some(cfg), Some(doc.to_string().as_bytes())).unwrap();
    let mut sink = Mem::authed();
    let setting = parse_setting(r#"{"kind":"payment_cap","value":800000}"#).unwrap();
    assert_eq!(
        app.set_rule(&mut sink, setting, NOW, NOW - 3600)["result"],
        "ok"
    );
    let mut app = reopen(&sink);
    let mut sink = Mem::default();
    let t = NOW + DAY + 3600;
    assert_eq!(app.check(&psbt, &chain(t), t, None)["decision"], "HOLD");
    assert_eq!(
        app.confirm(&mut sink, &psbt, &chain(t), t, None)["decision"],
        "HOLD"
    );
    assert_eq!(
        app.release(&mut sink, &id, &chain(t), t)["decision"],
        "HOLD"
    );
    assert_eq!(app.state.approvals[0].debit, 52_081);
    assert!(sink.writes.is_empty());
    assert_eq!(app.cancel(&mut sink, &id, t)["result"], "ok");
    assert!(reopen(&sink).state.approvals.is_empty());
}

#[test]
fn cancel_and_release_have_one_winner_even_after_restart() {
    let (mut app, mut sink, _, id) = instructed_hold();
    let mut other_order = reopen(&sink);
    let t = NOW + DAY + 3600;
    assert_eq!(app.cancel(&mut sink, &id, t)["result"], "ok");
    let mut after_cancel = reopen(&sink);
    let mut next = Mem::default();
    assert_eq!(
        after_cancel.release(&mut next, &id, &chain(t), t)["decision"],
        "HOLD"
    );
    assert!(next.writes.is_empty());
    assert_eq!(
        other_order.release(&mut next, &id, &chain(t), t)["result"],
        "show"
    );
    let mut exposed = reopen(&next);
    let late = exposed.cancel(&mut next, &id, t);
    assert_eq!(late["result"], "already_exposed");
    assert_eq!(exposed.state.approvals.len(), 1);
    assert_eq!(exposed.state.approvals[0].debit, 52_081);
    assert_ne!(
        exposed.release(&mut next, &id, &chain(t), t)["result"],
        "show"
    );
}

#[test]
fn only_section_seven_findings_trigger_tampering() {
    let (mut app, _) = enrolled();
    let (mut psbt, _) = wallet_psbt(ALICE_SCRIPT, 50_000, 150);
    let path = origin(0, 0);
    let start = psbt.windows(path.len()).position(|w| w == path).unwrap();
    psbt[start + 8] ^= 1; // wrong coin type on an owned input
    let wrong = app.check(&psbt, &chain(NOW), NOW, None);
    assert_eq!(wrong["decision"], "REJECT");
    assert_eq!(wrong["tampering"], false);
    app.state.rules.fee_cap = 2_080;
    for (script, warn) in [(ALICE_SCRIPT, false), (BOB_SCRIPT, true)] {
        let (p, _) = wallet_psbt(script, 50_000, 150);
        let s = app.check(&p, &chain(NOW), NOW, None);
        assert_eq!(s["decision"], "REJECT");
        assert_eq!(s["tampering"], warn);
        let r = app.confirm(&mut Mem::default(), &p, &chain(NOW), NOW, None);
        assert_eq!(r["tampering"], warn);
    }
}

#[test]
fn lost_acknowledgement_requires_reopening_the_complete_exposure() {
    // The snapshot reached disk, but the process never saw the acknowledgement.
    struct LostAck(Mem);
    impl Sink for LostAck {
        fn write(&mut self, c: &[u8], changed: bool, l: &[u8]) -> Result<(), String> {
            self.0.write(c, changed, l)?;
            Err("lost acknowledgement".into())
        }
    }
    for release in [false, true] {
        let mut disk = LostAck(Mem::default());
        let t = NOW + DAY + 3600;
        let result = if release {
            let (mut app, _, _, id) = instructed_hold();
            app.release(&mut disk, &id, &chain(t), t)
        } else {
            let (mut app, _) = enrolled();
            let (psbt, _) = wallet_psbt(ALICE_SCRIPT, 50_000, 150);
            app.confirm(&mut disk, &psbt, &chain(t), t, None)
        };
        assert_eq!(result["result"], "error");
        assert!(result.get("relay_psbt").is_none());
        assert_eq!(disk.0.writes.len(), 1);
        let mut restored = reopen(&disk.0);
        let id = txid_display(&restored.state.approvals[0].txid);
        let mut sink = Mem::default();
        let stale = restored.redisplay(&mut sink, &id, &chain(NOW), t);
        assert_eq!(stale["decision"], "HOLD");
        assert!(stale.get("relay_psbt").is_none());
        let again = restored.redisplay(&mut sink, &id, &chain(t), t);
        assert_eq!(again["result"], "show");
        assert_eq!(restored.state.approvals.len(), 1);
        assert!(sink.writes.is_empty());
    }
}

#[test]
fn incomplete_or_duplicated_exposures_are_never_reopened() {
    let (mut app, mut sink, _, id) = instructed_hold();
    let t = NOW + DAY + 3600;
    assert_eq!(app.release(&mut sink, &id, &chain(t), t)["result"], "show");
    let (config, _, ledger) = sink.last();
    let mut doc: Value = serde_json::from_slice(ledger).unwrap();
    let refused = |v: &Value| App::open(Some(config), Some(v.to_string().as_bytes())).is_err();
    for field in ["approved", "relay"] {
        let mut broken = doc.clone();
        broken["extras"][0][field] = Value::Null;
        assert!(refused(&broken));
    }
    let mut broken = doc.clone();
    broken["approvals"][0]
        .as_object_mut()
        .unwrap()
        .remove("intended");
    assert!(refused(&broken));
    for key in ["approvals", "extras"] {
        let records = doc[key].as_array_mut().unwrap();
        records.push(records[0].clone());
    }
    assert!(refused(&doc));
}

// embit 0.8.0 signed the rebuilt two-input PSBT with the public BIP 84
// example wallet. Only the resulting synthetic transaction ships with the test.
fn signed_return() -> Vec<u8> {
    unhex(include_str!("../../../aegis/android/restart-test/signed.hex").trim()).unwrap()
}

#[test]
fn signed_return_stays_bound_after_reopening() {
    let (mut app, mut disk, _, id) = instructed_hold();
    let t = NOW + DAY + 3600;
    let mut tx = signed_return();
    assert_eq!(app.check_signed(&mut disk, &id, &tx, None, NOW)["decision"], "HOLD");
    assert_eq!(app.release(&mut disk, &id, &chain(t), t)["result"], "show");
    let mut restored = reopen(&disk);
    let good = restored.check_signed(&mut disk, &id, &tx, None, NOW);
    assert_eq!(good["decision"], "MATCH", "{good}");
    assert_eq!(good["tx"], hex(&tx));
    assert_eq!(good["tampering"], false);
    *tx.last_mut().unwrap() ^= 1; // different locktime
    let changed = restored.check_signed(&mut disk, &id, &tx, None, NOW);
    assert_eq!(changed["decision"], "REJECT");
    assert_eq!(changed["tampering"], true);
    assert!(changed["tx"].is_null());
}

/// Generate the same synthetic BIP 84 fixture for the standalone Android APK.
#[test]
#[ignore = "the Android restart probe supplies a temporary assets directory"]
fn export_android_restart_fixtures() {
    let dir = std::path::PathBuf::from(std::env::var_os("AEGIS_RESTART_ASSETS").unwrap());
    let (mut app, mut m) = enrolled();
    let result = app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED);
    assert_eq!(result["result"], "ok");
    let (config, _, ledger) = m.last();
    let (psbt, _) = wallet_psbt(BOB_SCRIPT, 50_000, 151);
    std::fs::write(dir.join("config"), config).unwrap();
    std::fs::write(dir.join("ledger"), ledger).unwrap();
    std::fs::write(dir.join("psbt"), psbt).unwrap();
    let (mut app, mut disk, _, id) = instructed_hold();
    let t = NOW + DAY + 3600;
    let r = app.release(&mut disk, &id, &chain(t), t);
    let relay = unhex(r["relay_psbt"].as_str().unwrap()).unwrap();
    std::fs::write(dir.join("relay"), relay).unwrap();
    std::fs::write(dir.join("signed"), signed_return()).unwrap();
}

/// Gemini on c075fd7: check() ignored the chain's spends while confirm()
/// applied them first, so the summary could differ from what Confirm does.
#[test]
fn the_summary_applies_the_chain_spends_that_confirm_applies() {
    let (mut app, mut m) = enrolled();
    app.set_rule(&mut m, parse_setting(r#"{"kind": "day_cap", "value": 55000}"#).unwrap(), NOW, NOW - 3600);
    let (first, unsigned) = wallet_psbt(ALICE_SCRIPT, 50_000, 151);
    assert_eq!(app.confirm(&mut m, &first, &chain(NOW), NOW, None)["result"], "show");
    // A second payment from the same coins, to the change address the first
    // approval reserved, is over the day cap together with the first.
    let (second, _) = wallet_psbt(ALICE_SCRIPT, 5_000, 152);
    let s = app.check(&second, &chain(NOW + 60), NOW + 60, None);
    assert_eq!((&s["decision"], &s["tampering"]), (&Value::from("WAIT"), &Value::from(false)), "{s}");
    // The chain reports the first payment's input spent by another transaction
    // with six confirmations: Confirm voids the first approval before
    // deciding, and the summary must already show that outcome.
    let prev = &unsigned.inputs[0].prevout;
    let spends = format!(
        r#"[{{"txid": "{}", "vout": {}, "by": "{}", "n": 6}}]"#,
        txid_display(&prev.txid),
        prev.vout,
        txid_display(&[9; 32]),
    );
    let c = chain_with(NOW + 60, "[]", "[]", &spends);
    let s = app.check(&second, &c, NOW + 60, None);
    assert_eq!(s["decision"], "MATCH", "{s}");
    assert_eq!(app.view(NOW + 60, NOW + 60)["approvals"][0]["status"], "released", "check changed nothing");
    let r = app.confirm_shown(&mut m, &second, &c, NOW + 60, None, Some("MATCH"));
    assert_eq!(r["result"], "show", "{r}");
}

/// "Confirm and start the hold" (a WAIT summary) never shows a signing QR,
/// and a MATCH summary is never silently held: a different decision at
/// Confirm records nothing and asks for a new check.
#[test]
fn confirm_refuses_a_decision_other_than_the_one_shown() {
    let (mut app, _) = enrolled();
    let (psbt, _) = wallet_psbt(ALICE_SCRIPT, 50_000, 151);
    assert_eq!(app.check(&psbt, &chain(NOW), NOW, None)["decision"], "MATCH");
    let mut m = Mem::default();
    let r = app.confirm_shown(&mut m, &psbt, &chain(NOW), NOW, None, Some("WAIT"));
    assert_eq!(r["result"], "changed", "{r}");
    assert_eq!(r["decision"], "MATCH");
    assert!(m.writes.is_empty(), "nothing recorded");
    assert!(app.view(NOW, NOW)["approvals"].as_array().unwrap().is_empty());
    // The reverse: a new payee waits, but the owner was shown MATCH.
    assert_eq!(
        app.add_payee(&mut Mem::authed(), "Bob", BOB, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED)["result"],
        "ok"
    );
    let (held, _) = wallet_psbt(BOB_SCRIPT, 50_000, 152);
    let r = app.confirm_shown(&mut m, &held, &chain(NOW), NOW, None, Some("MATCH"));
    assert_eq!(r["result"], "changed", "{r}");
    assert_eq!(r["decision"], "WAIT");
    // As shown, each goes through.
    assert_eq!(app.confirm_shown(&mut m, &held, &chain(NOW), NOW, None, Some("WAIT"))["result"], "held");
    // The same holds when an approval already exists: a summary that showed
    // WAIT never turns into a signing QR for an earlier released approval.
    let (mut app, mut m) = enrolled();
    assert_eq!(app.confirm_shown(&mut m, &psbt, &chain(NOW), NOW, None, Some("MATCH"))["result"], "show");
    let again = app.confirm_shown(&mut m, &psbt, &chain(NOW), NOW, None, Some("WAIT"));
    assert_eq!(again["result"], "changed", "{again}");
    assert!(again.get("relay_psbt").is_none());
    assert_eq!(app.confirm_shown(&mut m, &psbt, &chain(NOW), NOW, None, Some("MATCH"))["result"], "show");
}

/// A held payment whose input another transaction spends deeply is dropped
/// (and tombstoned) in the same commit, so the ledger never holds a voided
/// hold and always reopens.
#[test]
fn a_held_payment_voided_on_chain_is_dropped_and_the_ledger_reopens() {
    let (mut app, mut m) = enrolled();
    assert_eq!(
        app.add_payee(&mut Mem::authed(), "Bob", BOB, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED)["result"],
        "ok"
    );
    let (held, unsigned) = wallet_psbt(BOB_SCRIPT, 50_000, 152);
    let h = app.confirm_shown(&mut m, &held, &chain(NOW), NOW, None, Some("WAIT"));
    assert_eq!(h["result"], "held", "{h}");
    let before: Value = serde_json::from_slice(&m.last().2).unwrap();
    assert_eq!(before["approvals"][0]["status"], "held");
    let writes = m.writes.len();
    let prev = &unsigned.inputs[0].prevout;
    let spends = format!(
        r#"[{{"txid": "{}", "vout": {}, "by": "{}", "n": 6}}]"#,
        txid_display(&prev.txid),
        prev.vout,
        txid_display(&[9; 32]),
    );
    let c = chain_with(NOW + 60, "[]", "[]", &spends);
    // Any write observes the spends first and commits them.
    let (other, _) = wallet_psbt(ALICE_SCRIPT, 5_000, 153);
    let _ = app.confirm_shown(&mut m, &other, &c, NOW + 60, None, Some("MATCH"));
    assert!(m.writes.len() > writes, "the spend was committed");
    let (cfg, _, ledger) = m.last().clone();
    let saved: Value = serde_json::from_slice(&ledger).unwrap();
    assert!(
        saved["approvals"].as_array().unwrap().iter().all(|a| a["status"] != "held"),
        "{saved}"
    );
    let reopened = App::open(Some(&cfg), Some(&ledger)).expect("ledger reopens");
    assert!(reopened.view(NOW + 60, NOW + 60)["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .all(|a| a["status"] != "held"));
}

/// Gemini on ef11f91: a ledger write that settled one of two staggered
/// loosenings must not turn a later unauthenticated Cancel into an owner write.
#[test]
fn cancel_needs_no_unlock_after_one_of_two_loosenings_settled() {
    let (mut app, mut m) = enrolled();
    let set = |app: &mut App, m: &mut Mem, s: &str, now: u64| {
        app.set_rule(m, parse_setting(s).unwrap(), now, now - 3600)
    };
    assert_eq!(set(&mut app, &mut m, r#"{"kind": "payment_cap", "value": 40000}"#, NOW)["result"], "ok");
    let r = set(&mut app, &mut m, r#"{"kind": "fee_rate_cap", "value": 80}"#, NOW);
    assert_eq!(r["effective_at"], NOW + DAY, "{r}");
    let t0 = NOW + 43_200;
    let r = set(&mut app, &mut m, r#"{"kind": "fee_cap", "value": 60000}"#, t0);
    assert_eq!(r["effective_at"], t0 + DAY, "{r}");
    // A held payment confirmed once the first loosening is due settles it.
    let mut noauth = Mem::default();
    let t1 = NOW + DAY + 3_600;
    let (psbt, _) = wallet_psbt(ALICE_SCRIPT, 50_000, 156);
    let h = app.confirm(&mut noauth, &psbt, &chain(t1), t1, None);
    assert_eq!(h["result"], "held", "{h}");
    let txid = h["txid"].as_str().unwrap().to_string();
    // Later, after the second loosening is due too, Cancel needs no unlock.
    let t2 = t0 + DAY + 60;
    let c = app.cancel(&mut noauth, &txid, t2);
    assert_eq!(c["result"], "ok", "{c}");
    // And with the clock stepped back between the two due times.
    let (psbt, _) = wallet_psbt(ALICE_SCRIPT, 50_000, 157);
    let h = app.confirm(&mut noauth, &psbt, &chain(t2), t2, None);
    assert_eq!(h["result"], "held", "{h}");
    let txid = h["txid"].as_str().unwrap().to_string();
    let c = app.cancel(&mut noauth, &txid, t1);
    assert_eq!(c["result"], "ok", "{c}");
    // A real config change still needs the unlock.
    assert_eq!(set(&mut app, &mut noauth, r#"{"kind": "payment_cap", "value": 30000}"#, t2)["result"], "error");
}

/// Gemini on ef11f91: a newly typed payee/amount is checked even when an
/// approval for the same transaction already exists.
#[test]
fn a_new_intent_is_checked_against_an_existing_approval() {
    let (mut app, mut m) = enrolled();
    let (psbt, _) = wallet_psbt(ALICE_SCRIPT, 50_000, 158);
    assert_eq!(app.confirm(&mut m, &psbt, &chain(NOW), NOW, None)["result"], "show");
    let typed = |j: &str| aegis_jni::app::parse_intended(j).unwrap();
    let wrong = app.check(&psbt, &chain(NOW), NOW, typed(r#"{"payee": "Alice", "sats": 40000}"#));
    assert_eq!(wrong["decision"], "REJECT", "{wrong}");
    assert_eq!(wrong["tampering"], true, "{wrong}");
    let right = app.check(&psbt, &chain(NOW), NOW, typed(r#"{"payee": "Alice", "sats": 50000}"#));
    assert_eq!(right["decision"], "HOLD", "differs from the recorded (absent) instruction: {right}");
    assert_eq!(app.check(&psbt, &chain(NOW), NOW, None)["decision"], "MATCH");
}

/// DeepSeek on 4ff72d5: the payee book refuses the owner's own addresses up
/// to the chain's highest used index plus the window, not just the window.
#[test]
fn an_owner_address_past_the_window_is_refused_as_a_payee() {
    let (mut app, _) = enrolled();
    let used = PerChain { external: Some(100), internal: None };
    let e = parse_descriptor(DESCRIPTOR, Network::Mainnet).unwrap();
    let acct = e.account(used, PerChain { external: 20, internal: 20 });
    let key = acct
        .keys
        .iter()
        .find(|k| k.chain == Chain::External && k.index == 100)
        .expect("index 100 derived");
    let addr = aegis_check::address::address(Network::Mainnet, &key.script).unwrap();
    let r = app.add_payee(&mut Mem::authed(), "Me", &addr, Method::TypedAndConfirmed, DAY, NOW, NOW - 3600, used);
    assert_eq!(r["error"], "OwnScript", "{r}");
    assert!(app.state.payees.iter().all(|p| p.name != "Me"));
}

/// #559: an own address beyond the window in force is refused too, up to the
/// widest window that can be set (1,000 past the highest used index), on both
/// chains and for a new address of an existing payee.
#[test]
fn an_owner_address_a_later_window_would_reach_is_refused_as_a_payee() {
    let (mut app, _) = enrolled();
    let used = PerChain { external: Some(3), internal: None };
    let e = parse_descriptor(DESCRIPTOR, Network::Mainnet).unwrap();
    let own = |c: Chain, i: u32| aegis_check::address::address(Network::Mainnet, &e.derive(c, i).unwrap().script).unwrap();
    let mut add = |name: &str, addr: &str| app.add_payee(&mut Mem::authed(), name, addr, Method::Scanned, DAY, NOW, NOW - 3600, used);
    for (c, i) in [(Chain::External, 24), (Chain::External, 1003), (Chain::Internal, 20), (Chain::Internal, 999)] {
        for name in ["Me", "Alice"] {
            let r = add(name, &own(c, i));
            assert_eq!(r["error"], "OwnScript", "{c:?} {i}: {r}");
        }
    }
    // The limit §4.2 states: one past it is not recognised.
    assert_eq!(add("Far receive", &own(Chain::External, 1004))["result"], "ok");
    assert_eq!(add("Far change", &own(Chain::Internal, 1000))["result"], "ok");
}

/// #559: a payee that turns out to be the owner's own address (recorded by an
/// older version, or beyond what the phone could check then) stops every
/// check and Confirm until it is removed. It used to MATCH as a payment to
/// somebody else.
#[test]
fn a_payee_that_became_an_owner_address_stops_payments_until_removed() {
    let (mut app, mut m) = enrolled();
    let own = parse_descriptor(DESCRIPTOR, Network::Mainnet).unwrap().derive(Chain::External, 24).unwrap().script;
    let mut me = app.state.payees[0].clone();
    me.name = "Me".into();
    // As the second address: every one counts, not only the first.
    me.addresses[0].script = [&[0x00, 0x14][..], &[9; 20]].concat();
    me.addresses.push(me.addresses[0].clone());
    me.addresses[1].script = own.clone();
    app.state.payees.push(me);
    let (psbt, _) = wallet_psbt(&hex(&own), 50_000, 159);
    let (alice, _) = wallet_psbt(ALICE_SCRIPT, 50_000, 160);
    // Not yet derived: the phone cannot know.
    assert_eq!(app.check(&alice, &chain(NOW), NOW, None)["decision"], "MATCH");
    // A payment to 0/4 moves the bound to 24.
    let mut later = chain(NOW);
    later.highest_used.external = Some(4);
    for p in [&psbt, &alice] {
        let v = app.check(p, &later, NOW, None);
        assert_eq!(v["decision"], "HOLD", "{v}");
        assert!(v["findings"][0].as_str().unwrap().contains("\u{201c}Me\u{201d}"), "{v}");
        let c = app.confirm(&mut m, p, &later, NOW, None);
        assert_ne!(c["result"], "show", "{c}");
        assert!(app.state.approvals.is_empty());
    }
    assert_eq!(app.remove_payee(&mut m, "Me", NOW)["result"], "ok");
    assert_eq!(app.check(&alice, &later, NOW, None)["decision"], "MATCH");
    // With the payee gone it is shown as what it is: a transfer to the owner.
    let v = app.check(&psbt, &later, NOW, None);
    assert_eq!(v["outputs"][0]["role"], "self", "{v}");
}

/// DeepSeek on 4ff72d5: an imported snapshot's spends are committed to the
/// ledger at import, so restoring an older sealed chain copy cannot bring a
/// replaced payment back.
#[test]
fn an_imported_spend_is_committed_before_any_payment_write() {
    let (mut app, mut m) = enrolled();
    assert_eq!(
        app.add_payee(&mut Mem::authed(), "Bob", BOB, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED)["result"],
        "ok"
    );
    let (held, unsigned) = wallet_psbt(BOB_SCRIPT, 50_000, 152);
    let h = app.confirm_shown(&mut m, &held, &chain(NOW), NOW, None, Some("WAIT"));
    assert_eq!(h["result"], "held", "{h}");
    let txid = h["txid"].as_str().unwrap().to_string();
    let prev = &unsigned.inputs[0].prevout;
    let spends = format!(
        r#"[{{"txid": "{}", "vout": {}, "by": "{}", "n": 6}}]"#,
        txid_display(&prev.txid),
        prev.vout,
        txid_display(&[9; 32]),
    );
    let writes = m.writes.len();
    let newer = chain_with(NOW + 60, "[]", "[]", &spends);
    assert_eq!(app.observe_chain(&mut m, &newer, NOW + 60)["result"], "ok");
    assert!(m.writes.len() > writes, "the import's spend was committed");
    // The older snapshot (no spends) is put back: the payment stays voided.
    let r = app.redisplay(&mut m, &txid, &chain(NOW), NOW + 120);
    assert_ne!(r["result"], "ok", "{r}");
    assert!(r.get("qr").is_none(), "{r}");
    let (cfg, _, ledger) = m.last().clone();
    let reopened = App::open(Some(&cfg), Some(&ledger)).expect("ledger reopens");
    assert!(reopened.view(NOW + 120, NOW + 120)["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .all(|a| a["status"] != "held"));
    // Before enrollment there is nothing to record.
    let mut fresh = App::open(None, None).unwrap();
    assert_eq!(fresh.observe_chain(&mut Mem::default(), &newer, NOW)["result"], "ok");
}

// ------------------------------------------------- Integration with #292's four statuses

/// One chain spend of `prev` by `by` (display txid), six confirmations deep.
fn deep_spend(prev: &OutPoint, by: &str) -> String {
    format!(r#"[{{"txid": "{}", "vout": {}, "by": "{by}", "n": 6}}]"#, txid_display(&prev.txid), prev.vout)
}

/// A fresh app with one approval: MATCH to Alice (released, shown) or WAIT
/// to a new payee Bob (held). Returns the app, its writes, the txid and the
/// spent input.
fn one_approval(held: bool) -> (App, Mem, String, OutPoint) {
    let (mut app, mut m) = enrolled();
    let (psbt, unsigned) = if held {
        assert_eq!(
            app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED)["result"],
            "ok"
        );
        wallet_psbt(BOB_SCRIPT, 50_000, 160)
    } else {
        wallet_psbt(ALICE_SCRIPT, 5_000, 161)
    };
    let shown = if held { "WAIT" } else { "MATCH" };
    let r = app.confirm_shown(&mut m, &psbt, &chain(NOW), NOW, None, Some(shown));
    assert_eq!(r["result"], if held { "held" } else { "show" }, "{r}");
    let txid = r["txid"].as_str().unwrap().to_string();
    (app, m, txid, unsigned.inputs[0].prevout)
}

fn observe(app: &mut App, m: &mut Mem, prev: &OutPoint, by: &str, now: u64) {
    let c = chain_with(now, "[]", "[]", &deep_spend(prev, by));
    assert_eq!(app.observe_chain(m, &c, now)["result"], "ok");
}

fn open_docs(c: &Value, l: &Value) -> Result<App, String> {
    App::open(Some(c.to_string().as_bytes()), Some(l.to_string().as_bytes()))
}

#[test]
fn version_1_ledger_flags_become_statuses_and_bad_combinations_fail() {
    let other = txid_display(&[9; 32]);
    for held in [false, true] {
        let (_, m, _, _) = one_approval(held);
        let (c, _, l) = m.last();
        let c: Value = serde_json::from_slice(c).unwrap();
        let mut v2: Value = serde_json::from_slice(l).unwrap();
        assert_eq!(v2["v"], 3, "only version 3 is written");
        // Version 2 is the same but for the addresses given out.
        v2["v"] = Value::from(2);
        assert_eq!(v2.as_object_mut().unwrap().remove("given_out"), Some(serde_json::json!([])));
        assert!(open_docs(&c, &v2).is_ok());
        assert!(v2["approvals"][0].get("voided").is_none() && v2["approvals"][0].get("mined").is_none());
        let base = if held { "held" } else { "released" };
        let v1 = |status: &str, voided: bool, mined: bool| {
            let mut d = v2.clone();
            d["v"] = Value::from(1);
            d["approvals"][0]["status"] = Value::from(status);
            d["approvals"][0]["voided"] = Value::from(voided);
            d["approvals"][0]["mined"] = Value::from(mined);
            d
        };
        let status_after = |d: &Value| open_docs(&c, d).map(|a| a.view(NOW, NOW)["approvals"][0]["status"].clone());
        // The one valid version-1 record per status.
        assert_eq!(status_after(&v1(base, false, false)).unwrap(), base);
        if held {
            assert!(open_docs(&c, &v1("held", true, false)).is_err(), "held and voided");
            assert!(open_docs(&c, &v1("held", false, true)).is_err(), "held and mined");
        } else {
            assert_eq!(status_after(&v1("released", true, false)).unwrap(), "voided");
            assert_eq!(status_after(&v1("released", false, true)).unwrap(), "mined");
        }
        assert!(open_docs(&c, &v1(base, true, true)).is_err(), "voided and mined");
        // Version 2 status names are not version 1, and flags are required there.
        for s in ["voided", "mined"] {
            assert!(open_docs(&c, &v1(s, false, false)).is_err(), "v2 status {s} in v1");
        }
        let mut no_flags = v1(base, false, false);
        no_flags["approvals"][0].as_object_mut().unwrap().remove("mined");
        assert!(open_docs(&c, &no_flags).is_err(), "v1 needs both flags");
        // Version 2 refuses the old flags, even when false.
        for k in ["voided", "mined"] {
            let mut d = v2.clone();
            d["approvals"][0][k] = Value::from(false);
            assert!(open_docs(&c, &d).is_err(), "legacy {k} in v2");
        }
        // A migrated ledger is written back as version 3.
        let mut app = open_docs(&c, &v1(base, false, false)).unwrap();
        let mut w = Mem::default();
        let (_, unsigned) = wallet_psbt(ALICE_SCRIPT, 5_000, if held { 160 } else { 161 });
        observe(&mut app, &mut w, &unsigned.inputs[0].prevout, &other, NOW + 60);
        let back: Value = serde_json::from_slice(&w.last().2).unwrap();
        assert_eq!(back["v"], 3);
    }
}

#[test]
fn a_txid_is_never_both_an_approval_and_spent() {
    let (_, m, txid, _) = one_approval(true);
    let (c, _, l) = m.last();
    let c: Value = serde_json::from_slice(c).unwrap();
    let l: Value = serde_json::from_slice(l).unwrap();
    assert!(open_docs(&c, &l).is_ok());
    let mut both = l.clone();
    both["spent"] = serde_json::json!([txid]);
    assert!(open_docs(&c, &both).is_err(), "approval and tombstone");
    let t = txid_display(&[7; 32]);
    let mut twice = l.clone();
    twice["spent"] = serde_json::json!([t, t]);
    assert!(open_docs(&c, &twice).is_err(), "duplicate tombstone");
    let mut once = l;
    once["spent"] = serde_json::json!([t]);
    assert!(open_docs(&c, &once).is_ok());
}

#[test]
fn exposure_must_match_the_status() {
    // A mined record is either never shown or fully shown, never half.
    let (mut app, mut m, txid, prev) = one_approval(false);
    observe(&mut app, &mut m, &prev, &txid, NOW + 60);
    let (c, _, l) = m.last();
    let c: Value = serde_json::from_slice(c).unwrap();
    let l: Value = serde_json::from_slice(l).unwrap();
    assert_eq!(l["approvals"][0]["status"], "mined");
    assert!(open_docs(&c, &l).is_ok(), "shown, then mined");
    let mut half = l.clone();
    half["extras"][0]["approved"] = Value::Null;
    assert!(open_docs(&c, &half).is_err(), "Relay bytes without the approved tx");
    let mut half = l.clone();
    half["extras"][0]["relay"] = Value::Null;
    assert!(open_docs(&c, &half).is_err(), "approved tx without Relay bytes");
    let mut never = l.clone();
    never["extras"][0]["relay"] = Value::Null;
    never["extras"][0]["approved"] = Value::Null;
    assert!(open_docs(&c, &never).is_ok(), "mined while held, never shown");
    // A voided or released record needs its exposure.
    for s in ["released", "voided"] {
        let mut d = never.clone();
        d["approvals"][0]["status"] = Value::from(s);
        assert!(open_docs(&c, &d).is_err(), "{s} without exposure");
    }
    // An unreadable instruction makes a never-shown record Cancel-only, and
    // refuses a shown one.
    let bad = serde_json::json!({"payee": "Mallory", "amount": 1, "script": null});
    let mut d = never.clone();
    d["approvals"][0]["intended"] = bad.clone();
    let a = open_docs(&c, &d).expect("never shown: Cancel-only");
    assert_eq!(a.view(NOW, NOW)["approvals"][0]["cancel_only"], true);
    let mut d = l.clone();
    d["approvals"][0]["intended"] = bad;
    assert!(open_docs(&c, &d).is_err(), "shown record with a bad instruction");
}

#[test]
fn cancel_says_whether_a_settled_payment_was_ever_shown() {
    let other = txid_display(&[9; 32]);
    // Held, then confirmed on chain: nothing was shown by Aegis.
    let (mut app, mut m, txid, prev) = one_approval(true);
    observe(&mut app, &mut m, &prev, &txid, NOW + 60);
    assert_eq!(app.view(NOW + 60, NOW + 60)["approvals"][0]["status"], "mined");
    assert_eq!(app.view(NOW + 60, NOW + 60)["approvals"][0]["exposed"], false);
    let r = app.cancel(&mut Mem::default(), &txid, NOW + 60);
    assert_eq!(r["result"], "already_confirmed", "{r}");
    // Released, then mined or voided: the QR was shown.
    for by_self in [true, false] {
        let (mut app, mut m, txid, prev) = one_approval(false);
        observe(&mut app, &mut m, &prev, if by_self { &txid } else { &other }, NOW + 60);
        let v = app.view(NOW + 60, NOW + 60);
        assert_eq!(v["approvals"][0]["status"], if by_self { "mined" } else { "voided" });
        assert_eq!(v["approvals"][0]["exposed"], true);
        assert_eq!(v["approvals"][0]["signable"], false);
        let r = app.cancel(&mut Mem::default(), &txid, NOW + 60);
        assert_eq!(r["result"], "already_exposed", "{r}");
    }
    // Held, then its input spent by another transaction: tombstoned.
    let (mut app, mut m, txid, prev) = one_approval(true);
    observe(&mut app, &mut m, &prev, &other, NOW + 60);
    assert!(app.view(NOW + 60, NOW + 60)["approvals"].as_array().unwrap().is_empty());
    let r = app.cancel(&mut Mem::default(), &txid, NOW + 60);
    assert_eq!(r["result"], "already_settled", "{r}");
    // A txid never confirmed is still an ordinary error.
    let r = app.cancel(&mut Mem::default(), &txid_display(&[5; 32]), NOW + 60);
    assert_eq!(r["result"], "error", "{r}");
}

#[test]
fn a_phone_clock_far_ahead_of_the_chain_is_refused() {
    let (mut app, mut m) = enrolled();
    let ahead = NOW + aegis_check::time::MAX_CLOCK_AHEAD + 1;
    let r = app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY, ahead, NOW, UNUSED);
    assert_eq!(r["error"], "ClockAhead", "{r}");
    assert!(app.state.payees.iter().all(|p| p.name != "Bob"));
    let r = app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY, NOW + aegis_check::time::MAX_CLOCK_AHEAD, NOW, UNUSED);
    assert_eq!(r["result"], "ok", "{r}");
}

/// BIP 350's P2TR example, as a second address of Alice.
const ALICE_TOO: &str = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";

/// The records that carry a date, each as the owner would make it with the
/// phone clock at `now` and the synced median time past at `mtp`.
fn date_records(app: &mut App, m: &mut Mem, now: u64, mtp: u64) -> [Value; 4] {
    let mut c = chain(now);
    c.chain.mtp = mtp;
    let loosen = parse_setting(r#"{"kind": "fee_rate_cap", "value": 80}"#).unwrap();
    [
        app.add_payee(m, "Bob", BOB, Method::Scanned, DAY, now, mtp, UNUSED),
        app.add_payee(m, "Alice", ALICE_TOO, Method::Scanned, DAY, now, mtp, UNUSED),
        app.set_rule(m, loosen, now, mtp),
        app.confirm(m, &wallet_psbt(ALICE_SCRIPT, 5_000, 161).0, &c, now, None),
    ]
}

#[test]
fn a_clock_set_back_with_a_server_that_withholds_blocks_dates_nothing() {
    // Two days back: a cooling-off, a hold or a loosening dated then is over now.
    let back = NOW - 2 * DAY;
    // The two agree, so without an earlier sync the phone cannot tell.
    let (mut app, mut m) = enrolled();
    assert_eq!(app.observe_chain(&mut m, &chain(back), back)["result"], "ok");
    for r in date_records(&mut app, &mut m, back, back - 3600) {
        assert!(r["result"] == "ok" || r["result"] == "show", "{r}");
    }

    let (mut app, mut m) = enrolled();
    assert_eq!(app.observe_chain(&mut m, &chain(NOW), NOW)["result"], "ok");
    // The record outlives a restart and the old snapshot's import.
    let mut app = reopen(&m);
    assert_eq!(app.observe_chain(&mut m, &chain(back), back)["result"], "ok");
    let before = app.state.clone();
    let writes = m.writes.len();
    for r in date_records(&mut app, &mut m, back, back - 3600) {
        assert_eq!(r["error"], "ClockBehind", "{r}");
        assert!(r["message"].as_str().unwrap().contains("already 15 January 2027, 07:00 UTC"), "{r}");
    }
    assert_eq!((&app.state, m.writes.len()), (&before, writes), "nothing was recorded");
    // Tightening a rule and removing a payee date nothing and still work.
    let tight = parse_setting(r#"{"kind": "payment_cap", "value": 1000}"#).unwrap();
    assert_eq!(app.set_rule(&mut m, tight, back, back - 3600)["result"], "ok");
    assert_eq!(app.remove_payee(&mut m, "Alice", back)["result"], "ok");
}

/// The app records the snapshot it holds before it stores the next one. That
/// one may never have been recorded: after an update from a version without the
/// record, or after a write that failed.
#[test]
fn a_stored_snapshot_counts_with_the_clock_it_was_synced_with() {
    let (mut app, mut m) = enrolled();
    let back = NOW - 2 * DAY;
    assert_eq!(app.observe_chain(&mut m, &chain(NOW), back)["result"], "ok");
    assert_eq!(app.observe_chain(&mut m, &chain(back), back)["result"], "ok");
    assert_eq!(app.latest_seen, NOW - 3600);
    for r in date_records(&mut app, &mut m, back, back - 3600) {
        assert_eq!(r["error"], "ClockBehind", "{r}");
    }
}

/// The same, read as the app reads it. Two kinds of stored snapshot read as
/// never synced for a check, but they still prove their time.
#[test]
fn a_stored_snapshot_too_old_for_a_check_still_proves_its_time() {
    let back = NOW - 2 * DAY;
    let (app, _) = enrolled();
    let tag = aegis_jni::codec::account_tag(app.enroll.as_ref().unwrap());
    let json = |window: u32, unconfirmed: bool| {
        let mut v = serde_json::json!({
            "tip": 200, "mtp": NOW - 3600, "synced_at": NOW,
            "highest_used": {"external": 1, "internal": null}, "used": [R0.1, R1.1],
            "utxos": [], "confirmations": [], "txs": [], "spends": [],
            "origin": {"account": tag, "window": {"external": window, "internal": window}},
        });
        if unconfirmed {
            v["unconfirmed"] = serde_json::json!([]);
        }
        v.to_string()
    };
    for (what, raw) in [("by an older build", json(20, false)), ("for a narrower window", json(5, true))] {
        let (mut app, mut m) = enrolled();
        let c = app.chain(&raw, back).unwrap();
        assert_eq!(c.chain.synced_at, 0, "{what}: no check may use it");
        assert_eq!(app.observe_chain(&mut m, &c, back)["result"], "ok");
        assert_eq!(app.latest_seen, NOW - 3600, "{what}");
        for r in date_records(&mut app, &mut m, back, back - 3600) {
            assert_eq!(r["error"], "ClockBehind", "{what}: {r}");
        }
    }
}

/// A clock moved ahead after the sync proves nothing: with blocks from the
/// future it would shut the owner out until then.
#[test]
fn a_clock_moved_ahead_after_the_sync_proves_no_later_time() {
    let (mut app, mut m) = enrolled();
    let mut c = chain(NOW);
    c.chain.mtp = NOW + 30 * DAY;
    assert_eq!(app.observe_chain(&mut m, &c, NOW + 20 * DAY)["result"], "ok");
    assert_eq!(app.latest_seen, NOW);
}

/// A payment that has to wait is the one a date in the past would let through.
#[test]
fn a_hold_cannot_start_before_the_latest_time_seen() {
    let (mut app, mut m) = enrolled();
    assert_eq!(app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED)["result"], "ok");
    assert_eq!(app.observe_chain(&mut m, &chain(NOW), NOW)["result"], "ok");
    let (psbt, _) = wallet_psbt(BOB_SCRIPT, 50_000, 162);
    let back = NOW - 2 * DAY;
    let r = app.confirm(&mut m, &psbt, &chain(back), back, None);
    assert_eq!(r["error"], "ClockBehind", "{r}");
    assert!(app.state.approvals.is_empty());
    assert_eq!(app.confirm(&mut m, &psbt, &chain(NOW), NOW, None)["result"], "held");
}

#[test]
fn a_pending_change_cannot_be_replaced_by_a_backdated_one() {
    let (mut app, mut m) = enrolled();
    let then = NOW - 2 * DAY;
    let rate = |v: u32| parse_setting(&format!(r#"{{"kind": "fee_rate_cap", "value": {v}}}"#)).unwrap();
    assert_eq!(app.set_rule(&mut m, rate(80), then, then)["result"], "ok");
    // The clock is right again, and the first change is not yet confirmed due.
    assert_eq!(app.observe_chain(&mut m, &chain(then + 7200), then + 7200)["result"], "ok");
    let r = app.set_rule(&mut m, rate(90), then, then);
    assert_eq!(r["error"], "ClockBehind", "{r}");
    assert!(app.state.pending[0].1 == rate(80));
}

#[test]
fn the_latest_time_seen_outlives_a_change_of_account() {
    let (mut app, mut m) = enrolled();
    assert_eq!(app.observe_chain(&mut m, &chain(NOW), NOW)["result"], "ok");
    assert_eq!(app.remove_payee(&mut m, "Alice", NOW)["result"], "ok");
    let tr = "tr([73c5da0a/86h/0h/0h]xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ/<0;1>/*)";
    assert_eq!(app.enroll(&mut m, tr, Network::Mainnet, NOW)["result"], "ok");
    assert_eq!(reopen(&m).latest_seen, NOW - 3600);
}

#[test]
fn a_record_may_be_dated_at_the_latest_time_seen_but_not_before() {
    let (mut app, mut m) = enrolled();
    assert_eq!(app.observe_chain(&mut m, &chain(NOW), NOW)["result"], "ok");
    let seen = NOW - 3600;
    for r in date_records(&mut app, &mut m, seen - 1, seen - 1) {
        assert_eq!(r["error"], "ClockBehind", "{r}");
    }
    for r in date_records(&mut app, &mut m, seen, seen) {
        assert!(r["result"] == "ok" || r["result"] == "show", "{r}");
    }
}

#[test]
fn records_dated_before_a_later_sync_stop_no_later_change() {
    let (mut app, mut m) = enrolled();
    let then = NOW - 2 * 3600;
    for r in date_records(&mut app, &mut m, then, then) {
        assert!(r["result"] == "ok" || r["result"] == "show", "{r}");
    }
    assert_eq!(app.observe_chain(&mut m, &chain(NOW), NOW)["result"], "ok");
    assert!(app.latest_seen > then && app.state.pending.len() == 1);
    let tight = parse_setting(r#"{"kind": "payment_cap", "value": 1000}"#).unwrap();
    assert_eq!(app.set_rule(&mut m, tight, NOW, NOW - 3600)["result"], "ok");
}

#[test]
fn a_reorganization_that_lowers_the_median_time_stops_nothing() {
    let (mut app, mut m) = enrolled();
    assert_eq!(app.observe_chain(&mut m, &chain(NOW), NOW)["result"], "ok");
    // A minute later the median time past is half an hour lower.
    let (now, mtp) = (NOW + 60, NOW - 5400);
    let mut c = chain(now);
    c.chain.mtp = mtp;
    assert_eq!(app.observe_chain(&mut m, &c, now)["result"], "ok");
    for r in date_records(&mut app, &mut m, now, mtp) {
        assert!(r["result"] == "ok" || r["result"] == "show", "{r}");
    }
}

#[test]
fn a_server_with_blocks_from_the_future_does_not_lock_the_owner_out() {
    let (mut app, mut m) = enrolled();
    let mut c = chain(NOW);
    c.chain.mtp = NOW + 3650 * DAY;
    assert_eq!(app.observe_chain(&mut m, &c, NOW)["result"], "ok");
    let mut app = reopen(&m);
    // Back on an honest server, the clock never having been wrong.
    let now = NOW + 60;
    assert_eq!(app.observe_chain(&mut m, &chain(now), now)["result"], "ok");
    for r in date_records(&mut app, &mut m, now, now - 3600) {
        assert!(r["result"] == "ok" || r["result"] == "show", "{r}");
    }
}

#[test]
fn the_latest_time_seen_is_written_once_and_read_strictly() {
    let (mut app, mut m) = enrolled();
    // A write that fails is not remembered, so the next import tries again.
    m.fail = true;
    assert_eq!(app.observe_chain(&mut m, &chain(NOW), NOW)["result"], "error");
    assert_eq!(app.latest_seen, 0);
    m.fail = false;
    // Nor does it lose the time recorded before it.
    assert_eq!(app.observe_chain(&mut m, &chain(NOW - DAY), NOW - DAY)["result"], "ok");
    m.fail = true;
    assert_eq!(app.observe_chain(&mut m, &chain(NOW), NOW)["result"], "error");
    assert_eq!(app.latest_seen, NOW - DAY - 3600);
    m.fail = false;
    assert_eq!(app.observe_chain(&mut m, &chain(NOW), NOW)["result"], "ok");
    let writes = m.writes.len();
    assert_eq!(app.observe_chain(&mut m, &chain(NOW), NOW)["result"], "ok");
    assert_eq!(app.observe_chain(&mut m, &chain(NOW - DAY), NOW)["result"], "ok");
    assert_eq!(m.writes.len(), writes, "nothing later, nothing written");
    let (c, changed, l) = m.last();
    assert!(!changed, "it needs no unlock");
    let c: Value = serde_json::from_slice(c).unwrap();
    let mut l: Value = serde_json::from_slice(l).unwrap();
    assert_eq!(l["latest_seen"], NOW - 3600);
    for bad in [serde_json::json!(-1), serde_json::json!("1"), Value::Null] {
        l["latest_seen"] = bad;
        assert!(open_docs(&c, &l).is_err(), "{l}");
    }
    // A ledger from before the record.
    l.as_object_mut().unwrap().remove("latest_seen");
    assert_eq!(open_docs(&c, &l).unwrap().latest_seen, 0);
}

#[test]
fn the_view_settles_a_loosening_only_once_both_clocks_pass() {
    let (mut app, mut m) = enrolled();
    let r = app.set_rule(&mut m, parse_setting(r#"{"kind": "fee_rate_cap", "value": 80}"#).unwrap(), NOW, NOW);
    assert_eq!(r["effective_at"], NOW + DAY, "{r}");
    assert_eq!(app.view(NOW + DAY, NOW)["rules"]["fee_rate_cap"], 50, "mtp lags: still pending");
    assert_eq!(app.view(NOW, NOW + DAY)["rules"]["fee_rate_cap"], 50, "phone lags: still pending");
    assert_eq!(app.view(NOW + DAY, NOW + DAY)["rules"]["fee_rate_cap"], 80);
}

#[test]
fn a_rescanned_settled_payment_holds_instead_of_matching() {
    // Opus on #263 at ff69dd1: check showed MATCH and Confirm then failed
    // with a bare "Spent".
    let other = txid_display(&[9; 32]);
    for (held, by_self) in [(false, true), (false, false), (true, false)] {
        let (mut app, mut m, txid, prev) = one_approval(held);
        observe(&mut app, &mut m, &prev, if by_self { &txid } else { &other }, NOW + 60);
        let (psbt, _) = if held { wallet_psbt(BOB_SCRIPT, 50_000, 160) } else { wallet_psbt(ALICE_SCRIPT, 5_000, 161) };
        let r = app.check(&psbt, &chain(NOW + 60), NOW + 60, None);
        assert_eq!(r["decision"], "HOLD", "held={held} by_self={by_self}: {r}");
        assert!(r["findings"][0].as_str().unwrap().contains("already settled"), "{r}");
        let r = app.confirm_shown(&mut m, &psbt, &chain(NOW + 60), NOW + 60, None, Some("MATCH"));
        assert_ne!(r["result"], "show", "{r}");
    }
    // DeepSeek on #340: a differing typed instruction still shows as REJECT
    // and tampering, so the §7 warning and evidence are not lost.
    let (mut app, mut m, txid, prev) = one_approval(false);
    observe(&mut app, &mut m, &prev, &txid, NOW + 60);
    let (psbt, _) = wallet_psbt(ALICE_SCRIPT, 5_000, 161);
    let typed = aegis_jni::app::parse_intended(r#"{"payee":"Alice","sats":40000}"#).unwrap();
    let r = app.check(&psbt, &chain(NOW + 60), NOW + 60, typed);
    assert_eq!(r["decision"], "REJECT", "{r}");
    assert_eq!(r["tampering"], true, "{r}");
}

/// From one to five confirmations a payment is not settled yet, but its own
/// change address is used. That is no sign of a bad computer. An address of a
/// payment that is not on chain keeps the warning, and so does a wrong amount.
#[test]
fn a_mined_payment_scanned_or_shown_again_blames_no_computer() {
    let (mut app, mut m) = enrolled();
    let first = one_coin_to(ALICE_SCRIPT, 0, 0, 0);
    let r = app.confirm(&mut m, &first, &chain(NOW), NOW, None);
    assert_eq!(r["result"], "show", "{r}");
    let id = r["txid"].as_str().unwrap().to_string();
    let DecodeResult::Ok(p) = decode(&first) else { panic!() };
    let t = NOW + 600;
    for by in [&id, &txid_display(&[9; 32])] {
        let coin = p.inputs[0].prevout;
        let mut c = chain_with(t, "[]", "[]", &json!([{"txid": txid_display(&coin.txid), "vout": coin.vout, "by": by, "n": 1}]).to_string());
        c.chain.used.push(p.outputs[1].txout.script.clone());
        let mined = *by == id;
        let s = app.check(&first, &c, t, None);
        let want = if mined { json!("HOLD") } else { json!("REJECT") };
        assert_eq!((&s["decision"], s["tampering"] == true), (&want, !mined), "{s}");
        assert_eq!(s["findings"].to_string().contains("already on chain"), mined, "{s}");
        for r in [app.redisplay(&mut m, &id, &c, t), app.confirm(&mut m, &first, &c, t, None)] {
            assert_eq!((r["result"] == "show", r["tampering"] == true), (false, !mined), "{r}");
            assert_eq!(r.to_string().contains("already on chain"), mined, "{r}");
        }
        let typed = || aegis_jni::app::parse_intended(r#"{"payee":"Alice","sats":40000}"#).unwrap();
        assert_eq!(app.check(&first, &c, t, typed())["tampering"], true);
        let r = app.confirm(&mut m, &first, &c, t, typed());
        assert!(!r.to_string().contains("already on chain"), "{r}");
    }
}

/// The amount recorded at Confirm may be left out later (`External::intended`).
/// A payment never approved here keeps the warning, also when it is on chain.
#[test]
fn a_mined_payment_confirmed_again_without_its_amount_blames_no_computer() {
    let (mut app, mut m) = enrolled();
    let first = one_coin_to(ALICE_SCRIPT, 0, 0, 0);
    let DecodeResult::Ok(p) = decode(&first) else { panic!() };
    let (coin, t) = (p.inputs[0].prevout, NOW + 600);
    let spend = json!([{"txid": txid_display(&coin.txid), "vout": coin.vout, "by": txid_display(&p.txid), "n": 1}]);
    let mut c = chain_with(t, "[]", "[]", &spend.to_string());
    c.chain.used.push(p.outputs[1].txout.script.clone());
    assert_eq!(app.check(&first, &c, t, None)["tampering"], true);
    let typed = aegis_jni::app::parse_intended(r#"{"payee":"Alice","sats":30000}"#).unwrap();
    let r = app.confirm(&mut m, &first, &chain(NOW), NOW, typed);
    assert_eq!(r["result"], "show", "{r}");
    let r = app.confirm(&mut m, &first, &c, t, None);
    assert_eq!((&r["decision"], &r["tampering"]), (&json!("HOLD"), &json!(false)), "{r}");
}

#[test]
fn payee_address_types_and_stored_unusable_entries() {
    // Published vectors: ALICE/BOB (BIP 173 P2WPKH/P2WSH), BIP 350 P2TR, Bitcoin Wiki P2PKH
    // and P2SH; non-standard BIP 350 vectors: v2 (`bc1z`), v16 (`BC1S`), 40-byte v1.
    const P2TR: &str = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
    const P2PKH: &str = "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM";
    const P2SH: &str = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";
    const BC1Z: (&str, &str) = (
        "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
        "5210751e76e8199196d454941c45d1b3a323",
    );
    const V16: (&str, &str) = ("BC1SW50QGDZ25J", "6002751e");
    const V1_40B: (&str, &str) = (
        "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
        "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
    );

    for (addr, script_hex) in [BC1Z, V16, V1_40B] {
        assert_eq!(hex(&address_script(Network::Mainnet, addr).unwrap()), script_hex);
    }

    let (mut app, mut m) = enrolled();
    for (name, addr, method) in [
        ("Bob", BOB, Method::Scanned),
        ("Carol", P2TR, Method::TypedAndConfirmed),
        ("Dave", P2PKH, Method::Scanned),
        ("Erin", P2SH, Method::TypedAndConfirmed),
    ] {
        assert_eq!(app.add_payee(&mut m, name, addr, method, DAY, NOW, NOW - 3600, UNUSED)["result"], "ok");
    }
    let payees = app.view(NOW, NOW)["payees"].as_array().unwrap().clone();
    assert_eq!(payees.len(), 5);
    assert!(payees.iter().all(|p| p["addresses"][0]["usable"] == true));

    let (mut multi, mut mm) = enrolled();
    for addr in [BOB, P2TR, P2PKH, P2SH] {
        assert_eq!(multi.add_payee(&mut mm, "Alice", addr, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED)["result"], "ok");
    }
    let addrs = multi.view(NOW, NOW)["payees"][0]["addresses"].as_array().unwrap().clone();
    assert_eq!(addrs.len(), 5);
    assert!(addrs.iter().all(|a| a["usable"] == true));

    let (before_state, before_writes) = (app.state.clone(), m.writes.len());
    for (bad, _) in [BC1Z, V16, V1_40B] {
        for target in ["UnactivatedNew", "Alice"] {
            let r = app.add_payee(&mut m, target, bad, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED);
            assert_eq!(r["result"], "error");
            assert_eq!(r["error"], "NonStandardScript");
            let msg = r["message"].as_str().expect("owner message");
            assert!(msg.contains("not activated") && msg.contains("anyone could take coins"), "{msg}");
            assert_eq!(app.state, before_state);
            assert_eq!(m.writes.len(), before_writes);
        }
    }

    let (cfg_bytes, _, ledger_bytes) = m.last().clone();
    let mut cfg_doc: Value = serde_json::from_slice(&cfg_bytes).unwrap();
    cfg_doc["payees"].as_array_mut().unwrap().push(serde_json::json!({
        "name": "LegacyZ",
        "cooling_off": DAY,
        "cap": null, "day_cap": null, "month_cap": null,
        "addresses": [{"script": BC1Z.1, "added_at": NOW - 30 * DAY, "method": "scanned"}]
    }));
    let mut loaded = App::open(Some(&serde_json::to_vec(&cfg_doc).unwrap()), Some(&ledger_bytes)).unwrap();
    let v = loaded.view(NOW, NOW);
    let legacy = v["payees"].as_array().unwrap().iter().find(|p| p["name"] == "LegacyZ").unwrap();
    assert_eq!(legacy["addresses"][0]["usable"], false);
    assert_eq!(legacy["addresses"][0]["address"], aegis_check::address::grouped(BC1Z.0));

    let (z_psbt, _) = wallet_psbt(BC1Z.1, 50_000, 175);
    assert_eq!(loaded.check(&z_psbt, &chain(NOW), NOW, None)["decision"], "REJECT");
    let mut sink = Mem::default();
    let c = loaded.confirm(&mut sink, &z_psbt, &chain(NOW), NOW, None);
    assert_eq!((c["result"].as_str(), c["decision"].as_str()), (Some("refused"), Some("REJECT")));
    assert!(sink.writes.is_empty());
}

// ------------------------------------------------------------ Receiving (§4.4)

/// The same wallet's BIP 84 receive addresses 0/2 to 0/4 and BIP 86 0/0, from
/// embit 0.8.0 (an unrelated library) and, for 0/1 and BIP 86, the BIPs' own
/// test vectors.
const RECEIVE: [&str; 5] = [
    RECEIVE0,
    "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g",
    "bc1qp59yckz4ae5c4efgw2s5wfyvrz0ala7rgvuz8z",
    "bc1qgl5vlg0zdl7yvprgxj9fevsc6q6x5dmcyk3cn3",
    "bc1qm97vqzgj934vnaq9s53ynkyf9dgr05rargr04n",
];
const TR_DESCRIPTOR: &str = "tr([73c5da0a/86h/0h/0h]xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ/<0;1>/*)";
const TR_RECEIVE0: &str = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";

#[test]
fn receive_addresses_match_the_vectors_and_survive_a_kill() {
    let (_, m) = enrolled();
    let mut app = reopen(&m);
    let mut m = Mem::default(); // no authentication
    // Never synced: the first address, with a warning.
    let r = app.receive(&mut m, None, NOW);
    assert_eq!(r["result"], "ok", "{r}");
    assert_eq!(r["address"], RECEIVE[0]);
    assert_eq!(r["address_grouped"], "bc1q cr8t e4kr 609g cawu tmrz a0j4 xv80 jy8z 306f yu");
    assert_eq!((&r["index"], &r["path"], &r["network"]), (&Value::from(0), &Value::from("m/84'/0'/0'/0/0"), &Value::from("mainnet")));
    assert_eq!(r["given_before"], false);
    assert!(r["given_before_note"].is_null() && r["synced_at"].is_null());
    assert!(r["sync_note"].as_str().unwrap().contains("not been synced"));
    assert!(r["signer_note"].as_str().unwrap().starts_with("Not checked on the signer."));
    assert!(r["signer_note"].as_str().unwrap().contains("receive address 0 of this account (m/84'/0'/0'/0/0)"));
    assert!(r["copy_note"].as_str().unwrap().contains("the computer can replace it"));
    // Killed as soon as it was shown: only what was written is left.
    let mut app = reopen(&m);
    let r = app.receive(&mut m, None, NOW);
    assert_eq!((&r["address"], &r["index"]), (&Value::from(RECEIVE[1]), &Value::from(1)));
    assert!(m.writes.iter().all(|w| !w.1), "the config is never written");
    // Synced, with 0/0 and 0/1 paid: the next is 0/2, and no warning.
    let r = app.receive(&mut m, Some(&chain(NOW)), NOW);
    assert_eq!((&r["address"], &r["synced_at"]), (&Value::from(RECEIVE[2]), &Value::from(NOW)));
    assert!(r["sync_note"].is_null(), "{r}");
    // An unconfirmed payment to 0/3 (script from the address) skips it.
    let mut c = chain(NOW);
    c.unconfirmed = vec![address_script(Network::Mainnet, RECEIVE[3]).unwrap()];
    assert_eq!(app.receive(&mut m, Some(&c), NOW)["address"], RECEIVE[4]);
    // Not enrolled: no address.
    let r = App::open(None, None).unwrap().receive(&mut Mem::default(), None, NOW);
    assert_eq!(r["result"], "error", "{r}");
}

#[test]
fn an_unsaved_receive_address_is_not_shown() {
    let (mut app, m) = enrolled();
    let r = app.receive(&mut Mem { fail: true, ..Mem::default() }, None, NOW);
    assert_eq!(r["result"], "error", "{r}");
    assert!(!r.to_string().contains(RECEIVE0), "{r}");
    assert_eq!(app.receive(&mut Mem::default(), None, NOW)["address"], RECEIVE0);
    // The same after a restart: the failed write left nothing behind.
    assert_eq!(reopen(&m).receive(&mut Mem::default(), None, NOW)["address"], RECEIVE0);
}

#[test]
fn a_sync_older_than_a_day_or_from_the_future_warns() {
    let (app, m) = enrolled();
    drop(app);
    let note = |synced_at: u64| {
        let mut c = chain(NOW);
        c.chain.synced_at = synced_at;
        reopen(&m).receive(&mut Mem::default(), Some(&c), NOW)["sync_note"].clone()
    };
    assert!(note(NOW).is_null() && note(NOW - DAY).is_null());
    assert!(note(NOW - DAY - 1).as_str().unwrap().contains("more than 24 hours"));
    assert!(note(NOW + 1).as_str().unwrap().contains("later than the phone's clock"));
    // How a snapshot that did not scan the whole window reads (App::chain).
    assert!(note(0).as_str().unwrap().contains("not been synced"));
}

#[test]
fn with_no_new_address_left_the_oldest_unpaid_one_is_shown_and_labelled() {
    let (mut app, mut m) = enrolled();
    assert_eq!(
        app.set_rule(&mut m, parse_setting(r#"{"kind": "window", "chain": "external", "value": 1}"#).unwrap(), NOW, NOW)["result"],
        "ok"
    );
    // Highest paid index 1 plus a window of 1: only 0/2 is new.
    assert_eq!(app.receive(&mut m, Some(&chain(NOW)), NOW)["given_before"], false);
    let writes = m.writes.len();
    let r = app.receive(&mut m, Some(&chain(NOW)), NOW);
    assert_eq!((&r["address"], &r["given_before"]), (&Value::from(RECEIVE[2]), &Value::from(true)));
    assert!(r["given_before_note"].as_str().unwrap().contains("gave out before"));
    assert_eq!(m.writes.len(), writes);
    let mut c = chain(NOW);
    c.unconfirmed = vec![address_script(Network::Mainnet, RECEIVE[2]).unwrap()];
    let r = app.receive(&mut m, Some(&c), NOW);
    assert_eq!(r["error"], "NoReceiveAddress", "{r}");
    assert!(r["message"].is_string() && r.get("address").is_none());
}

#[test]
fn given_out_addresses_outlive_a_change_of_account_and_change_no_check() {
    let mut app = App::open(None, None).unwrap();
    let mut m = Mem::authed();
    app.enroll(&mut m, DESCRIPTOR, Network::Mainnet, NOW);
    assert_eq!(app.receive(&mut m, None, NOW)["address"], RECEIVE0);
    app.enroll(&mut m, TR_DESCRIPTOR, Network::Mainnet, NOW);
    let r = app.receive(&mut m, None, NOW);
    assert_eq!((&r["address"], &r["path"]), (&Value::from(TR_RECEIVE0), &Value::from("m/86'/0'/0'/0/0")));
    app.enroll(&mut m, DESCRIPTOR, Network::Mainnet, NOW);
    assert_eq!(app.receive(&mut m, None, NOW)["address"], RECEIVE[1]);
    // A payment is checked the same with and without the record.
    let (mut app, _) = enrolled();
    let (psbt, _) = wallet_psbt(ALICE_SCRIPT, 50_000, 150);
    let before = app.check(&psbt, &chain(NOW), NOW, None);
    app.receive(&mut Mem::default(), Some(&chain(NOW)), NOW);
    assert_eq!(app.check(&psbt, &chain(NOW), NOW, None), before);
}

#[test]
fn the_given_out_record_is_read_strictly() {
    let (mut app, mut m) = enrolled();
    app.receive(&mut m, None, NOW);
    let (c, _, l) = m.last();
    let c: Value = serde_json::from_slice(c).unwrap();
    let l: Value = serde_json::from_slice(l).unwrap();
    assert_eq!(l["given_out"], serde_json::json!([R0.1]));
    assert_eq!(open_docs(&c, &l).unwrap().state.given_out, app.state.given_out);
    for bad in [serde_json::json!([R0.1, R0.1]), serde_json::json!(["0g"]), serde_json::json!([1]), Value::Null] {
        let mut d = l.clone();
        d["given_out"] = bad;
        assert!(open_docs(&c, &d).is_err(), "{d}");
    }
    let mut missing = l.clone();
    missing.as_object_mut().unwrap().remove("given_out");
    assert!(open_docs(&c, &missing).is_err(), "version 3 needs the record");
    // Dropping it in silence would offer the address again.
    let mut old = l;
    old["v"] = Value::from(2);
    assert!(open_docs(&c, &old).is_err(), "version 2 has none");
}

/// `receive` commits the settled state, so it also decides when a pending
/// loosening takes effect. Without a sync, or with a lagging median time past,
/// the phone clock alone brings none in (§4.3).
#[test]
fn an_unsynced_receive_brings_no_loosening_in_early() {
    let (mut app, mut m) = enrolled();
    let cap = app.state.rules.payment_cap;
    let s = format!(r#"{{"kind": "payment_cap", "value": {}}}"#, cap * 2);
    assert_eq!(app.set_rule(&mut m, parse_setting(&s).unwrap(), NOW, NOW)["result"], "ok");
    for c in [None, Some(chain(NOW))] {
        let r = app.receive(&mut Mem::default(), c.as_ref(), NOW + 365 * DAY);
        assert_eq!(r["result"], "ok", "{r}");
        assert_eq!(app.state.rules.payment_cap, cap);
    }
}

/// With a receive window of 0 there is nothing to offer, and no server to blame.
#[test]
fn a_receive_window_of_zero_blames_no_server() {
    let (mut app, mut m) = enrolled();
    app.state.window.external = 0;
    let r = app.receive(&mut m, None, NOW);
    assert_eq!(r["error"], "NoReceiveAddress");
    assert_eq!(r["message"], "There is no receive address to show, because the receive window is 0.");
}

/// An offline owner can always tighten: what counts as tighter is judged against
/// the loosenings that the last snapshot shows to be in force, not against the
/// rule before them.
#[test]
fn tightening_below_a_settled_loosening_is_not_a_loosening() {
    let (mut app, mut m) = enrolled();
    let cap = |v: u64| parse_setting(&format!(r#"{{"kind": "payment_cap", "value": {v}}}"#)).unwrap();
    app.set_rule(&mut m, cap(100_000), NOW, NOW - 3600);
    let before = app.state.clone();
    assert!(app.loosens(&cap(1_000_000), NOW, NOW - 3600));
    assert!(!app.loosens(&cap(99_999), NOW, NOW - 3600));
    assert_eq!(app.state, before, "asking changes nothing");
    assert_eq!(app.set_rule(&mut m, cap(1_000_000), NOW, NOW - 3600)["effective_at"], NOW + DAY);
    // A snapshot from 26 hours later, read another five hours on: the chain
    // clock is too old to date a loosening, but shows the first one in force.
    let (mtp, now) = (NOW + 26 * 3600, NOW + 31 * 3600);
    assert!(!app.loosens(&cap(500_000), now, mtp));
    assert!(app.loosens(&cap(1_000_001), now, mtp));
    // A phone clock set forward alone does not bring it in early.
    assert!(app.loosens(&cap(500_000), now, NOW));
    assert_eq!(app.set_rule(&mut m, cap(500_000), now, mtp)["result"], "ok");
    assert_eq!(app.view(now, mtp)["rules"]["payment_cap"], 500_000);
}

/// What real signers and Sparrow show when asked for the account (recorded,
/// see the file's `source`). All of them held the same test wallet, so every
/// export must give the key that Coldcard writes out as a plain descriptor.
#[test]
fn accounts_shown_by_real_signers_can_be_enrolled() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../aegis-cli/tests/data/signer_accounts.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let exports = doc["exports"].as_array().unwrap();
    assert_eq!(exports.len(), 16);
    // Coldcard's own text, without the branches and the checksum.
    let written = |script: &str| {
        let e = exports
            .iter()
            .find(|e| e["program"] == "Coldcard Q Edge 6.6.2X" && e["script"] == script && e["form"] == "multipath")
            .unwrap();
        let text = e["frames"][0].as_str().unwrap();
        parse_descriptor(&text.split("/<0;1>").next().map(|t| format!("{t})")).unwrap(), Network::Regtest).unwrap()
    };
    for e in exports {
        let what = format!("{} {} {}", e["program"], e["script"], e["form"]);
        let mut app = App::open(None, None).unwrap();
        let frames = e["frames"].as_array().unwrap();
        let mut last = Value::Null;
        for (i, f) in frames.iter().enumerate() {
            last = app.enroll_frame(f.as_str().unwrap());
            let state = if i + 1 == frames.len() { "complete" } else { "incomplete" };
            assert_eq!(last["state"], state, "{what}, frame {i}: {last}");
        }
        let found = last["descriptors"].as_array().unwrap();
        assert_eq!(found.len(), 1, "{what}");
        let descriptor = found[0].as_str().unwrap();
        let got = parse_descriptor(descriptor, Network::Regtest).unwrap();
        let want = written(e["script"].as_str().unwrap());
        assert_eq!((got.kind, got.fingerprint, &got.account_path), (want.kind, want.fingerprint, &want.account_path), "{what}");
        assert_eq!((got.xpub.key, got.xpub.chain_code), (want.xpub.key, want.xpub.chain_code), "{what}");
        assert_eq!(app.enroll(&mut Mem::authed(), descriptor, Network::Regtest, NOW)["result"], "ok", "{what}");
    }
}

#[test]
fn an_account_scan_changes_nothing_and_refuses_what_it_cannot_enroll() {
    let mut app = App::open(None, None).unwrap();
    // A bare key takes its script type from the purpose in its origin.
    let key = &DESCRIPTOR["wpkh(".len()..DESCRIPTOR.len() - "/<0;1>/*)".len()];
    let r = app.enroll_frame(key);
    assert_eq!(r["descriptors"], serde_json::json!([format!("wpkh({key})")]), "{r}");
    assert!(app.enroll.is_none());
    // Other purposes, no origin, a wrong depth, words and a private key.
    for bad in [
        key.replace("/84h/", "/49h/"),
        key.replace("/84h/", "/44h/"),
        key.replace("/84h/", "/48h/"),
        key.replace("/84h/", "/84/"),
        key.split_once(']').unwrap().1.to_string(),
        "abandon abandon about".into(),
    ] {
        let r = app.enroll_frame(&bad);
        assert_eq!(r["state"], "error", "{bad}: {r}");
        assert!(!r.to_string().contains(&bad), "repeats the scan: {r}");
    }
    // The origin's path must still be the key's own when it is saved.
    let r = app.enroll(&mut Mem::authed(), &key.replace("/84h/0h/0h]", "/84h/0h/1h]"), Network::Mainnet, NOW);
    assert_eq!(r["result"], "error", "{r}");
    // A zpub names P2WPKH, so it is not a Taproot account whatever its path says.
    assert_eq!(app.enroll_frame(&key.replace("/84h/", "/86h/"))["state"], "error");
    // A key that is not at the path beside it: too long a path, another account.
    for path in ["/84h/0h/0h/0h]", "/84h/0h]", "/84h/0h/1h]"] {
        for d in [key.replace("/84h/0h/0h]", path), DESCRIPTOR.replace("/84h/0h/0h]", path)] {
            assert_eq!(app.enroll_frame(&d)["state"], "error", "{d}");
        }
    }
    // Digits only: Rust's number parsers would take a plus sign.
    for (from, to) in [("73c5da0a", "73c5da+a"), ("/84h/", "/+84h/"), ("/0h/0h]", "/+0h/0h]")] {
        assert_eq!(app.enroll_frame(&DESCRIPTOR.replace(from, to))["state"], "error", "{to}");
    }
    // Pasted, a bare key is kept with the script type it was read as.
    assert_eq!(app.enroll(&mut Mem::authed(), key, Network::Mainnet, NOW)["result"], "ok");
    assert_eq!(app.enroll.as_ref().unwrap().descriptor, format!("wpkh({key})"));
}

// ------------------------------------------------------------ Exposed keys (§4.6)

/// A transaction that spends `from` (with `witness`) to `outputs`.
fn moving(from: OutPoint, witness: Vec<Vec<u8>>, outputs: &[(u64, &str)]) -> Tx {
    Tx {
        version: 2,
        inputs: vec![TxIn { prevout: from, script_sig: vec![], sequence: 0xffff_fffd, witness }],
        outputs: outputs.iter().map(|(v, s)| TxOut { value: *v, script: unhex(s).unwrap() }).collect(),
        locktime: 0,
    }
}

/// Chain data with the wallet's history: `confirmed` at height 190.
fn history(now: u64, confirmed: &[&Tx], pending: &[&Tx]) -> aegis_jni::codec::ChainInput {
    let list = |txs: &[&Tx]| txs.iter().map(|t| hex(&t.serialize())).collect::<Vec<_>>();
    let mut c = chain(now);
    let v = serde_json::json!({
        "tip": 200, "mtp": now - 3600, "synced_at": now,
        "highest_used": {"external": 1, "internal": null},
        "used": [R0.1, R1.1], "utxos": [], "confirmations": [], "txs": list(confirmed), "spends": [],
        "wallet": {"paths": [[0, 0], [0, 1]], "heights": vec![190; confirmed.len()], "pending": list(pending)},
    });
    let with = aegis_jni::codec::chain_parse(&v.to_string()).unwrap();
    (c.txs, c.wallet) = (with.txs, with.wallet);
    c
}

/// Both owner coins are spent by the PSBT. A third coin of 25,000 on 0/0 and an
/// unconfirmed one of 4,000 there stay behind: 29,000. One of 9,000 on change
/// 1/0, which the payment does not spend from, does not count.
#[test]
fn the_summary_shows_coins_left_on_a_spent_address_and_decides_the_same() {
    let (app, _) = enrolled();
    let (psbt, _, funding) = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0);
    let other = |n: u8| OutPoint { txid: [n; 32], vout: 0 };
    let third = moving(other(8), vec![], &[(25_000, R0.1), (9_000, C0.1)]);
    let coming = moving(other(9), vec![], &[(4_000, R0.1)]);
    let check = |c| app.check(&psbt, &c, NOW, None);
    let s = check(history(NOW, &[&funding, &third], &[&coming]));
    assert_eq!(s["decision"], "MATCH", "{s}");
    let left = &s["left_behind"];
    assert_eq!(left["sats"], "29000");
    assert_eq!(left["addresses"][0]["address"].as_str().unwrap().replace(' ', ""), RECEIVE0);
    assert_eq!(left["addresses"].as_array().unwrap().len(), 1);
    let none = check(history(NOW, &[&funding], &[]));
    assert!(none["left_behind"].is_null());
    let unknown = check(chain(NOW));
    assert!(unknown["left_behind"]["note"].as_str().unwrap().contains("not known") && unknown["left_behind"].get("sats").is_none());
    // Nothing else in the summary depends on it.
    let rest = |s: &Value| {
        let mut s = s.clone();
        s.as_object_mut().unwrap().remove("left_behind");
        s
    };
    assert_eq!(rest(&s), rest(&none));
    assert_eq!(rest(&s), rest(&unknown));
    // The same with a payment that is refused.
    let (bad, ..) = wallet_psbt_with(BOB_SCRIPT, 50_000, 0, true, 0);
    let s = app.check(&bad, &history(NOW, &[&funding, &third], &[]), NOW, None);
    assert_eq!((&s["decision"], &s["left_behind"]["sats"]), (&Value::from("REJECT"), &Value::from("25000")));
}

/// 0/0 holds 60,000 and 0/1 holds 40,000. A server lists an unconfirmed spend
/// of 0/0, then drops it.
#[test]
fn a_key_is_recorded_as_public_only_on_lasting_evidence() {
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let first = OutPoint { txid: funding.txid(), vout: 0 };
    let spend = |w: &[&str]| moving(first, w.iter().map(|x| unhex(x).unwrap()).collect(), &[(59_000, ALICE_SCRIPT)]);
    let before = history(NOW, &[&funding], &[]);
    let split = |app: &App, c| {
        let v = app.exposure(c, NOW);
        assert_eq!(v["result"], "ok", "{v}");
        let sum = |k: &str| ["confirmed", "leaving", "arriving"].map(|a| v[k][a].as_str().unwrap().parse::<u64>().unwrap()).iter().sum::<u64>();
        (sum("exposed"), sum("hidden"))
    };
    // Invented, with no key: it shows while listed, and leaves no trace.
    let (mut app, mut m) = enrolled();
    // The time of this snapshot is on record already (§3.1).
    assert_eq!(app.observe_chain(&mut m, &before, NOW)["result"], "ok");
    let writes = m.writes.len();
    let invented = history(NOW, &[&funding], &[&spend(&["3000"])]);
    assert_eq!(split(&app, &invented), (60_000, 40_000));
    assert_eq!(app.observe_chain(&mut m, &invented, NOW)["result"], "ok");
    assert_eq!((app.public_keys.len(), m.writes.len()), (0, writes), "nothing to write");
    assert_eq!(split(&app, &before), (0, 100_000));
    // With the address's own key it is still the server's word alone: whoever
    // has the account's extended public key can write that key.
    let keyed = history(NOW, &[&funding], &[&spend(&["3000", R0.0])]);
    assert_eq!(split(&app, &keyed), (60_000, 40_000));
    assert_eq!(app.observe_chain(&mut m, &keyed, NOW)["result"], "ok");
    assert_eq!((app.public_keys.len(), m.writes.len()), (0, writes), "nothing to write");
    // The same spend signed with that key: public for good.
    let mut signed = spend(&[]);
    signed.inputs[0].witness = ecdsa::sign(&ecdsa::BIP84_KEY0, &signed, 0, &funding.outputs[0], ecdsa::Scalar::from(7u64));
    let real = history(NOW, &[&funding], &[&signed]);
    m.fail = true;
    assert_eq!(app.observe_chain(&mut m, &real, NOW)["result"], "error");
    assert!(app.public_keys.is_empty(), "not recorded unless stored");
    m.fail = false;
    m.auth = false;
    assert_eq!(app.observe_chain(&mut m, &real, NOW)["result"], "ok");
    assert_eq!(m.writes.len(), writes + 1);
    let app = &mut reopen(&m);
    assert_eq!(split(app, &before), (60_000, 40_000), "also after the server drops it");
    let v = app.exposure(&before, NOW);
    let a = &v["addresses"][0];
    assert_eq!(a["address"].as_str().unwrap().replace(' ', ""), RECEIVE0);
    assert_eq!((&a["confirmed"], &a["index"], &a["change"]), (&Value::from("60000"), &Value::from(0), &Value::from(false)));
    assert_eq!(v["addresses"].as_array().unwrap().len(), 1);
    // Seen again, there is nothing new to write.
    assert_eq!(app.observe_chain(&mut m, &real, NOW)["result"], "ok");
    assert_eq!(m.writes.len(), writes + 1);
    // A confirmed spend needs no key: the block is the evidence.
    let (mut app, mut m) = enrolled();
    app.observe_chain(&mut m, &history(NOW, &[&funding, &spend(&[])], &[]), NOW);
    assert_eq!(app.public_keys, [unhex(R0.1).unwrap()]);
    // Without the wallet's history there is no view and nothing to record.
    assert!(app.exposure(&chain(NOW), NOW)["error"].as_str().unwrap().contains("Sync the chain"));
}

/// A signed payment that checks out carries its keys, also when no server ever
/// lists it. A record that cannot be saved withholds the payment.
#[test]
fn a_checked_signed_payment_makes_its_keys_public() {
    let (mut app, mut m, _, id) = instructed_hold();
    let t = NOW + DAY + 3600;
    let funding = wallet_psbt_with(BOB_SCRIPT, 50_000, 151, true, 0).2;
    let c = history(t, &[&funding], &[]);
    assert_eq!(app.release(&mut m, &id, &c, t)["result"], "show");
    let mut changed = signed_return();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(app.check_signed(&mut m, &id, &changed, None, NOW)["decision"], "REJECT");
    assert!(app.public_keys.is_empty(), "a refused return proves nothing");
    m.fail = true;
    let r = app.check_signed(&mut m, &id, &signed_return(), None, NOW);
    assert_eq!((&r["decision"], &r["saved"], &r["tampering"]), (&Value::from("HOLD"), &Value::from(false), &Value::from(false)));
    assert!(!r.to_string().contains(&hex(&signed_return())), "{r}");
    assert!(r["findings"].as_array().unwrap().len() == 1 && r["advice"].is_string() && app.public_keys.is_empty(), "{r}");
    m.fail = false;
    let r = app.check_signed(&mut m, &id, &signed_return(), None, NOW);
    assert!(r["decision"] == "MATCH" && r["saved"] == true && r["tx"].is_string(), "{r}");
    let mut app = reopen(&m);
    assert_eq!(app.public_keys, [unhex(R0.1).unwrap(), unhex(R1.1).unwrap()]);
    let v = app.exposure(&c, t);
    assert_eq!((&v["exposed"]["confirmed"], &v["hidden"]["confirmed"]), (&Value::from("100000"), &Value::from("0")));
    let writes = m.writes.len();
    app.check_signed(&mut m, &id, &signed_return(), None, NOW);
    assert_eq!(m.writes.len(), writes, "nothing new to write");
}

/// §5.4 step 6 against the synced history. The earlier payment is signed here
/// with the published key of 0/0, once with the nonce that the signer used for
/// the payment under check and once with another.
#[test]
fn a_nonce_repeated_from_an_earlier_payment_is_withheld() {
    use ecdsa::{nonce, sign, BIP84_KEY0};
    let (mut app, mut m, _, id) = instructed_hold();
    let t = NOW + DAY + 3600;
    assert_eq!(app.release(&mut m, &id, &chain(t), t)["result"], "show");
    let returned = tx::parse_tx(&signed_return(), true).unwrap();
    let k = nonce(&BIP84_KEY0, &returned, 0, &TxOut { value: 60_000, script: unhex(R0.1).unwrap() });

    let funding = moving(OutPoint { txid: [8; 32], vout: 0 }, vec![], &[(25_000, R0.1)]);
    let earlier = |k| {
        let mut p = moving(OutPoint { txid: funding.txid(), vout: 0 }, vec![], &[(24_000, ALICE_SCRIPT)]);
        p.inputs[0].witness = sign(&BIP84_KEY0, &p, 0, &funding.outputs[0], k);
        p
    };
    let mut check = |c: Option<&_>, now| {
        let r = app.check_signed(&mut m, &id, &signed_return(), c, now);
        let note = r["history_note"].as_str().unwrap().to_owned();
        (r, note)
    };

    let same = earlier(k);
    for c in [history(t, &[&funding, &same], &[]), history(t, &[&funding], &[&same]), history(t, &[], &[&funding, &same])] {
        let (r, _) = check(Some(&c), t);
        assert_eq!((&r["decision"], &r["tampering"]), (&Value::from("REJECT"), &Value::from(false)), "{r}");
        assert!(r["tx"].is_null());
        let f = r["findings"].as_array().unwrap();
        assert!(f.len() == 1 && f[0].as_str().unwrap().starts_with("Input 0 repeats a signature nonce."), "{r}");
    }

    let other = earlier(k + k);
    let c = history(t, &[&funding, &other], &[]);
    let (r, note) = check(Some(&c), t);
    assert_eq!((&r["decision"], &r["history_gap"]), (&Value::from("MATCH"), &Value::from(false)), "{r}");
    assert!(note.contains("with 1 earlier signature in") && note.contains("can leave payments out"), "{note}");
    // Old history is still compared, and the owner is told its age. A sync
    // that lies in the future (the clock was set back) has no known age.
    for (at, old) in [(t + 600, false), (t + 601, true), (t + DAY + 1, true), (t - 1, true), (t - 7_200, true)] {
        let (r, note) = check(Some(&c), at);
        assert!(r["decision"] == "MATCH" && r["history_gap"] == old && note.contains("out of date") == old, "{r}");
    }
    let (r, _) = check(Some(&history(t, &[&funding, &same], &[])), t + 9 * DAY);
    assert_eq!(r["decision"], "REJECT");

    // The server changed the witness, which its proof does not cover.
    let mut altered = same;
    altered.inputs[0].witness[0][40] ^= 1;
    let (r, note) = check(Some(&history(t, &[&funding, &altered], &[])), t);
    assert!(r["decision"] == "MATCH" && r["history_gap"] == true, "{r}");
    assert!(note.contains("with 0 earlier signatures") && note.contains("Not compared: 1 earlier spend of"), "{note}");

    // No chain data, or data without the wallet's history.
    for c in [None, Some(&chain(t))] {
        let (r, note) = check(c, t);
        assert!(r["decision"] == "MATCH" && r["history_gap"] == true && note.contains("no synced history"), "{r}");
    }
}

/// The record is about scripts, so another account neither loses nor uses it.
#[test]
fn the_public_key_record_outlives_a_change_of_account() {
    let (mut app, mut m) = enrolled();
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let spent = moving(OutPoint { txid: funding.txid(), vout: 0 }, vec![], &[(59_000, ALICE_SCRIPT)]);
    app.observe_chain(&mut m, &history(NOW, &[&funding, &spent], &[]), NOW);
    app.remove_payee(&mut m, "Alice", NOW);
    let tr = "tr([73c5da0a/86h/0h/0h]xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ/<0;1>/*)";
    for descriptor in [tr, DESCRIPTOR] {
        assert_eq!(app.enroll(&mut m, descriptor, Network::Mainnet, NOW)["result"], "ok");
        app = reopen(&m);
        assert_eq!(app.public_keys, [unhex(R0.1).unwrap()]);
    }
    assert_eq!(app.exposure(&history(NOW, &[&funding], &[]), NOW)["exposed"]["confirmed"], "60000");
}

#[test]
fn the_public_key_record_is_read_strictly() {
    let (_, m) = enrolled();
    let (c, _, l) = m.last();
    let c: Value = serde_json::from_slice(c).unwrap();
    let mut l: Value = serde_json::from_slice(l).unwrap();
    l["proven_keys"] = serde_json::json!([R0.1, R1.1]);
    assert_eq!(open_docs(&c, &l).unwrap().public_keys, [unhex(R0.1).unwrap(), unhex(R1.1).unwrap()]);
    for bad in [serde_json::json!([R0.1, R0.1]), serde_json::json!(["0g"]), Value::Null] {
        l["proven_keys"] = bad;
        assert!(open_docs(&c, &l).is_err(), "{l}");
    }
    // A ledger from before the record.
    l.as_object_mut().unwrap().remove("proven_keys");
    assert!(open_docs(&c, &l).unwrap().public_keys.is_empty());
}

/// F-06 of #686: a server could put any own address on the older record,
/// `public_keys`. It is dropped, and rebuilt from what the chain proves.
#[test]
fn a_record_that_a_server_could_have_filled_is_dropped_and_rebuilt() {
    let (_, m) = enrolled();
    let (c, _, l) = m.last();
    let c: Value = serde_json::from_slice(c).unwrap();
    let mut l: Value = serde_json::from_slice(l).unwrap();
    l.as_object_mut().unwrap().remove("proven_keys");
    let e = parse_descriptor(DESCRIPTOR, Network::Mainnet).unwrap();
    let own: Vec<_> = (0..20).map(|i| e.derive(Chain::External, i).unwrap().script).collect();
    l["public_keys"] = own.iter().map(|s| hex(s)).collect();
    let mut app = open_docs(&c, &l).unwrap();
    // 0/0 was paid and spent from in a block, and 0/1 was paid. The spend is
    // recorded again, and Receive offers 0/2.
    let funding = moving(OutPoint { txid: [8; 32], vout: 0 }, vec![], &[(60_000, R0.1)]);
    let spent = moving(OutPoint { txid: funding.txid(), vout: 0 }, vec![], &[(59_000, ALICE_SCRIPT)]);
    let chain = history(NOW, &[&funding, &spent], &[]);
    let mut m = Mem::default();
    assert_eq!(app.observe_chain(&mut m, &chain, NOW)["result"], "ok");
    let mut app = reopen(&m);
    assert_eq!(app.public_keys, [unhex(R0.1).unwrap()]);
    let r = app.receive(&mut m, Some(&chain), NOW);
    assert_eq!((&r["result"], &r["index"]), (&Value::from("ok"), &Value::from(2)), "{r}");
    let written: Value = serde_json::from_slice(&m.last().2).unwrap();
    assert!(written.get("public_keys").is_none(), "gone for good");
}

#[test]
fn a_history_that_does_not_fit_the_chain_data_is_refused() {
    let good = r#"{"tip": 9, "mtp": 1, "synced_at": 1, "highest_used": {"external": null, "internal": null},
        "used": ["00"], "utxos": [], "confirmations": [], "txs": [], "wallet": WALLET}"#;
    let parse = |w: &str| aegis_jni::codec::chain_parse(&good.replace("WALLET", w));
    assert!(parse(r#"{"paths": [[1, 7]], "heights": [], "pending": []}"#).is_ok());
    for bad in [
        r#"{"paths": [], "heights": [], "pending": []}"#,
        r#"{"paths": [[2, 7]], "heights": [], "pending": []}"#,
        r#"{"paths": [[0, 4294967296]], "heights": [], "pending": []}"#,
        r#"{"paths": [[0]], "heights": [], "pending": []}"#,
        r#"{"paths": [[0, 7]], "heights": [1], "pending": []}"#,
        r#"{"paths": [[0, 7]], "heights": [], "pending": ["00"]}"#,
        "null",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}

/// A payment of 30,000 sats to Alice from one coin of the funding transaction,
/// with change to internal address `ch`.
fn one_coin(vout: u32, change: u32, locktime: u32) -> Vec<u8> {
    one_coin_to(ALICE_SCRIPT, vout, change, locktime)
}

fn one_coin_to(payee: &str, vout: u32, change: u32, locktime: u32) -> Vec<u8> {
    let (_, _, f) = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0);
    // Derived by the checker's own BIP 32 code, which has its own vectors.
    let e = parse_descriptor(DESCRIPTOR, Network::Mainnet).unwrap();
    let ch = e.derive(Chain::Internal, change).unwrap();
    let ch_key = hex(&e.xpub.child(1).unwrap().child(change).unwrap().key);
    let coin = &f.outputs[vout as usize];
    let u = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint { txid: f.txid(), vout },
            script_sig: vec![],
            sequence: 0xffff_fffd,
            witness: vec![],
        }],
        outputs: vec![
            TxOut { value: 30_000, script: unhex(payee).unwrap() },
            TxOut { value: coin.value - 31_500, script: ch.script.clone() },
        ],
        locktime,
    };
    let rec = |out: &mut Vec<u8>, k: &[u8], v: &[u8]| {
        tx::write_var_bytes(out, k);
        tx::write_var_bytes(out, v);
    };
    let mut out = b"psbt\xff".to_vec();
    rec(&mut out, &[0], &u.serialize_no_witness());
    out.push(0);
    rec(&mut out, &[0], &f.serialize_no_witness());
    let mut wu = vec![];
    tx::write_txout(&mut wu, coin);
    rec(&mut out, &[1], &wu);
    let (k, v) = bip32([R0.0, R1.0][vout as usize], 0, vout);
    rec(&mut out, &k, &v);
    out.push(0);
    out.push(0);
    let (k, v) = bip32(&ch_key, 1, change);
    rec(&mut out, &[&[2u8][..], &k[1..]].concat(), &v);
    out.push(0);
    out
}

/// A wallet says the first payment failed and asks for it again from another
/// coin. Both can confirm, so the summary of the second names the first.
#[test]
fn a_repeated_payment_names_the_earlier_one() {
    let (mut app, mut m) = enrolled();
    let (first, second) = (one_coin(0, 0, 150), one_coin(1, 1, 150));
    let s = app.check(&first, &chain(NOW), NOW, None);
    assert_eq!((&s["decision"], &s["earlier"]), (&json!("MATCH"), &json!([])));
    assert_eq!(app.confirm(&mut m, &first, &chain(NOW), NOW, None)["result"], "show");
    // The payment itself, scanned again, is not another one.
    assert_eq!(app.check(&first, &chain(NOW), NOW, None)["earlier"], json!([]));
    let s = app.check(&second, &chain(NOW), NOW, None);
    assert_eq!(s["decision"], "MATCH");
    assert_eq!(s["earlier"], json!([{"name": "Alice", "sats": 30_000, "confirmed_at": NOW}]));
    // Nor is a replacement: it spends the same coin, so only one can confirm.
    let s = app.check(&one_coin(0, 1, 151), &chain(NOW), NOW, None);
    assert_eq!((&s["decision"], &s["earlier"]), (&json!("MATCH"), &json!([])));
}

/// A held payment is named while it waits. It goes out a day after its Confirm,
/// so its day counts from the release time: it is still named once it has
/// confirmed. One that another transaction replaced is not, nor is a payment
/// to someone else.
#[test]
fn a_held_payment_is_named_until_a_day_after_its_release() {
    let (mut app, mut m) = enrolled();
    assert_eq!(app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY, NOW - 9 * DAY, NOW - 9 * DAY, UNUSED)["result"], "ok");
    let cap = parse_setting(r#"{"kind": "payment_cap", "value": 10000}"#).unwrap();
    assert_eq!(app.set_rule(&mut m, cap, NOW, NOW - 3600)["result"], "ok");
    let r = app.confirm(&mut m, &one_coin(0, 0, 150), &chain(NOW), NOW, None);
    assert_eq!(r["result"], "held", "{r}");
    let (id, t) = (r["txid"].as_str().unwrap(), NOW + DAY + 3600);
    let (_, _, f) = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0);
    let named = |app: &App, to: &str, t: u64, by: &str| {
        let spends = json!([{"txid": txid_display(&f.txid()), "vout": 0, "by": by, "n": 6}]).to_string();
        let spends = if by.is_empty() { "[]" } else { &spends };
        app.check(&one_coin_to(to, 1, 1, 150), &chain_with(t, "[]", "[]", spends), t, None)["earlier"].clone()
    };
    let line = json!([{"name": "Alice", "sats": 30_000, "confirmed_at": NOW}]);
    assert_eq!(named(&app, ALICE_SCRIPT, NOW + 60, ""), line);
    assert_eq!(named(&app, BOB_SCRIPT, NOW + 60, ""), json!([]));
    assert_eq!(app.release(&mut m, id, &chain(t), t)["result"], "show");
    assert_eq!(named(&app, ALICE_SCRIPT, t + 3600, id), line);
    assert_eq!(named(&app, ALICE_SCRIPT, t + 3600, &"09".repeat(32)), json!([]));
    assert_eq!(named(&app, ALICE_SCRIPT, NOW + 2 * DAY, id), json!([]));
}

/// The cooling-off belongs to the payee: a longer one typed with a second
/// address is refused, not dropped.
#[test]
fn a_longer_cooling_off_for_a_known_payee_is_refused() {
    let (mut app, mut m) = enrolled();
    let writes = m.writes.len();
    let r = app.add_payee(&mut m, "Alice", BOB, Method::Scanned, 7 * DAY, NOW, NOW - 3600, UNUSED);
    assert_eq!(r["result"], "error");
    assert!(r["error"].as_str().unwrap().contains("24 hours"), "{r}");
    assert_eq!(m.writes.len(), writes);
    let r = app.add_payee(&mut m, "Alice", BOB, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED);
    assert_eq!(r["result"], "ok");
}

/// The private key of R1 (published by BIP 84).
const KEY1: [u8; 32] = [0x2f, 0xd0, 0xaf, 0xfa, 0x51, 0x52, 0x9f, 0x94, 0x0a, 0x35, 0x8e, 0xc0, 0xc5, 0x0d, 0xe8, 0x12, 0x67, 0xd0, 0xbf, 0x51, 0x58, 0xca, 0x61, 0x88, 0x73, 0x47, 0x67, 0x69, 0x46, 0x36, 0x2c, 0x5b];

/// A payment confirmed on the phone and signed with the nonces `k`.
/// `pad` over 0 gives it other coins and change at index 1.
fn pay_and_sign(app: &mut App, m: &mut Mem, c: &aegis_jni::codec::ChainInput, pad: usize, pay: u64, k: [k256::Scalar; 2], now: u64) -> (String, Tx, Tx) {
    use ecdsa::{sign, BIP84_KEY0};
    let (psbt, unsigned, funding) = wallet_psbt_change((pad > 0) as u32, ALICE_SCRIPT, pay, 150, true, pad);
    let r = app.confirm(m, &psbt, c, now, None);
    assert_eq!(r["result"], "show", "{r}");
    let mut s = unsigned.clone();
    s.inputs[0].witness = sign(&BIP84_KEY0, &unsigned, 0, &funding.outputs[0], k[0]);
    s.inputs[1].witness = sign(&KEY1, &unsigned, 1, &funding.outputs[1], k[1]);
    (r["txid"].as_str().unwrap().to_owned(), s, funding)
}

/// Two payments in one sitting, before any sync shows the first.
#[test]
fn a_nonce_repeated_from_a_payment_this_phone_checked_is_withheld() {
    use k256::Scalar;
    let k = |n: u32| Scalar::from(n);
    let (mut app, mut m) = enrolled();
    let c = history(NOW, &[], &[]);
    let (a, sa, _) = pay_and_sign(&mut app, &mut m, &c, 0, 50_000, [k(5), k(6)], NOW);
    let first = sa.serialize();

    // Nothing is recorded when the write fails, and then nothing is passed on.
    m.fail = true;
    let r = app.check_signed(&mut m, &a, &first, Some(&c), NOW);
    m.fail = false;
    assert!(r["decision"] == "HOLD" && r["saved"] == false && r.get("tx").is_none(), "{r}");
    assert!(app.signed_nonces.is_empty());

    for _ in 0..2 {
        let r = app.check_signed(&mut m, &a, &first, Some(&c), NOW);
        assert_eq!((&r["decision"], &r["saved"]), (&Value::from("MATCH"), &Value::from(true)), "a rescan is no repeat: {r}");
        assert_eq!(app.signed_nonces.len(), 2);
    }

    // The record survives a restart, and needs no chain data.
    let mut app = reopen(&m);
    let (b, sb, _) = pay_and_sign(&mut app, &mut m, &c, 10, 40_000, [k(5), k(7)], NOW + 600);
    for h in [Some(&c), None] {
        let r = app.check_signed(&mut m, &b, &sb.serialize(), h, NOW + 700);
        assert_eq!((&r["decision"], &r["tampering"]), (&Value::from("REJECT"), &Value::from(false)), "{r}");
        assert!(r["findings"].as_array().unwrap().len() == 1 && r["findings"][0].as_str().unwrap().starts_with("Input 0 repeats a signature nonce."), "{r}");
        assert_eq!(app.signed_nonces.len(), 2, "a refused return records nothing");
    }
}

/// A later payment from the same addresses brings new nonces but no new key.
#[test]
fn nonces_are_saved_also_when_no_key_is_new() {
    let k = |n: u32| k256::Scalar::from(n);
    let (mut app, mut m) = enrolled();
    let c = history(NOW, &[], &[]);
    for (pad, pay, k, total) in [(0, 50_000, [k(5), k(6)], 2), (10, 40_000, [k(7), k(8)], 4)] {
        let (id, signed, _) = pay_and_sign(&mut app, &mut m, &c, pad, pay, k, NOW);
        assert_eq!(app.check_signed(&mut m, &id, &signed.serialize(), Some(&c), NOW)["decision"], "MATCH");
        let stored = reopen(&m);
        assert_eq!((stored.public_keys.len(), stored.signed_nonces.len()), (2, total));
    }
}

#[test]
fn the_nonce_record_is_read_strictly() {
    let (_, m) = enrolled();
    let (c, _, l) = m.last();
    let c: Value = serde_json::from_slice(c).unwrap();
    let mut l: Value = serde_json::from_slice(l).unwrap();
    let (x, y) = ("11".repeat(32) + &"22".repeat(32), "33".repeat(64));
    l["signed_nonces"] = serde_json::json!([x, y]);
    let got = open_docs(&c, &l).unwrap().signed_nonces;
    assert_eq!((got.len(), got[0].nonce, got[0].digest), (2, [0x11; 32], [0x22; 32]));
    for bad in [serde_json::json!([x, x]), serde_json::json!(["11".repeat(63)]), serde_json::json!(["11".repeat(65)]), serde_json::json!([1]), Value::Null] {
        l["signed_nonces"] = bad;
        assert!(open_docs(&c, &l).is_err(), "{l}");
    }
    // A ledger from before the record.
    l.as_object_mut().unwrap().remove("signed_nonces");
    assert!(open_docs(&c, &l).unwrap().signed_nonces.is_empty());
}

// ------------------------------------------------------------ Payments created on the phone (§3.5)

/// `history` with the coins as funding evidence too, as a sync gives it.
fn synced_wallet(now: u64, funding: &Tx) -> aegis_jni::codec::ChainInput {
    let mut c = history(now, &[funding], &[]);
    for (vout, o) in (0u32..).zip(&funding.outputs) {
        let at = OutPoint { txid: funding.txid(), vout };
        c.chain.utxos.push((at, o.clone()));
        c.chain.confirmations.push((at, 11));
    }
    c
}

fn request(sats: u64, rate: &str, use_committed: bool, again: bool) -> String {
    serde_json::json!({
        "payee": "Alice", "script": ALICE_SCRIPT, "sats": sats, "fee_rate": rate,
        "use_committed": use_committed, "again": again,
    })
    .to_string()
}

/// The coins are 60,000 on 0/0 and 40,000 on 0/1. At 2 sat/vB, by hand:
/// one input and two outputs weigh 4 (4+1+1+31+31+4) + 2 + 164 + 107 = 561,
/// 141 vB, so 282 sats. Without change, 437 weight, 110 vB, 220 sats.
#[test]
fn a_payment_built_on_the_phone_is_checked_like_any_other() {
    let (mut app, mut m) = enrolled();
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let c = synced_wallet(NOW, &funding);
    let b = app.build(&request(50_000, "2", false, false), &c, NOW);
    assert_eq!(b["result"], "ok", "{b}");
    let intended = aegis_jni::app::parse_intended(&b["intended"].to_string()).unwrap();
    let psbt = unhex(b["psbt"].as_str().unwrap()).unwrap();
    let s = app.check(&psbt, &c, NOW, intended.clone());
    assert_eq!(s["decision"], "MATCH", "{s}");
    assert_eq!((&s["fee"], &s["debit"], s["inputs"].as_array().unwrap().len()), (&Value::from(282), &Value::from(50_282), 1));
    assert!(s["left_behind"].is_null() && s["relay_error"].is_null() && s["conflicts"].as_array().unwrap().is_empty());
    let r = app.confirm_shown(&mut m, &psbt, &c, NOW, intended, Some("MATCH"));
    assert_eq!(r["result"], "show", "{r}");
    let first = r["txid"].clone();

    // The same payment again: the phone points to the first one.
    let r = app.build(&request(50_000, "2", false, false), &c, NOW);
    assert_eq!((&r["result"], &r["payments"][0]["txid"], &r["payments"][0]["signable"]), (&Value::from("already"), &first, &Value::from(true)));
    assert_eq!(r["payments"].as_array().unwrap().len(), 1);
    // Another amount is another payment.
    assert_eq!(app.build(&request(30_000, "2", false, false), &c, NOW)["result"], "ok");
    // The owner wants it anyway. The first one keeps its coin: 40,000 are free.
    let r = app.build(&request(50_000, "2", false, true), &c, NOW);
    assert_eq!(r["error"], "The free coins are 10220 sats short of the amount and its fee. 60000 sats more are held back for payments you approved earlier.");
    assert_eq!((r["held_by"].as_array().unwrap().len(), &r["held_by"][0]["txid"]), (1, &first));
    // The first payment's fee is the 282 worked out above.
    let shown = serde_json::json!([{"name": "Alice", "sats": 50_000, "address": "bc1q w508 d6qe jxtd g4y5 r3za rvar y0c5 xw7k v8f3 t4"}]);
    assert_eq!((&r["held_by"][0]["brief"], &r["held_by"][0]["fee"]), (&shown, &Value::from(282)));
    // An amount below the dust limit fails whichever coins are used.
    assert_eq!(app.build(&request(293, "2", false, false), &c, NOW)["held_by"], serde_json::json!([]));
    // With its coin, and the summary names the payment that would cancel.
    let b = app.build(&request(50_000, "2", true, true), &c, NOW);
    assert_eq!(b["result"], "ok", "{b}");
    let psbt = unhex(b["psbt"].as_str().unwrap()).unwrap();
    let s = app.check(&psbt, &c, NOW, aegis_jni::app::parse_intended(&b["intended"].to_string()).unwrap());
    assert_eq!(s["decision"], "MATCH", "{s}");
    assert_eq!((s["conflicts"].as_array().unwrap().len(), &s["conflicts"][0]["txid"]), (1, &first));
}

/// The instruction names the exact address: the same amount to the payee's
/// other address is another payment, at the check and when the phone points to
/// an earlier one.
#[test]
fn a_payment_to_the_payees_other_address_is_another_payment() {
    let (mut app, mut m) = enrolled();
    let r = app.add_payee(&mut m, "Alice", BOB, Method::Scanned, DAY, NOW - 29 * DAY, NOW - 29 * DAY - 3600, UNUSED);
    assert_eq!(r["result"], "ok", "{r}");
    let c = synced_wallet(NOW, &wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2);
    let b = app.build(&request(30_000, "2", false, false), &c, NOW);
    assert_eq!(b["intended"], serde_json::json!({"payee": "Alice", "sats": 30_000, "script": ALICE_SCRIPT, "built": true}));
    let psbt = unhex(b["psbt"].as_str().unwrap()).unwrap();
    let other = b["intended"].to_string().replace(ALICE_SCRIPT, BOB_SCRIPT);
    let s = app.check(&psbt, &c, NOW, aegis_jni::app::parse_intended(&other).unwrap());
    assert_eq!(s["decision"], "REJECT", "{s}");
    let r = app.confirm_shown(&mut m, &psbt, &c, NOW, aegis_jni::app::parse_intended(&b["intended"].to_string()).unwrap(), Some("MATCH"));
    assert_eq!(r["result"], "show", "{r}");
    // BIP 173's addresses, in groups of four.
    let first = serde_json::json!([{"name": "Alice", "sats": 30_000, "address": "bc1q w508 d6qe jxtd g4y5 r3za rvar y0c5 xw7k v8f3 t4"}]);
    let r = app.build(&request(30_000, "2", false, false), &c, NOW);
    assert_eq!((&r["result"], &r["payments"][0]["same"], &r["payments"][0]["brief"]), (&Value::from("already"), &Value::from(true), &first));
    let r = app.build(&request(30_000, "2", false, false).replace(ALICE_SCRIPT, BOB_SCRIPT), &c, NOW);
    assert_eq!((&r["result"], &r["payments"][0]["same"], &r["payments"][0]["brief"]), (&Value::from("already"), &Value::from(false), &first));
}

/// A wallet's PSBT over both coins with these payee outputs, 2,000 of fee and
/// the rest as change to 1/0.
fn wallet_pays(funding: &Tx, pays: &[(u64, &str)]) -> Vec<u8> {
    let out = |(value, script): &(u64, &str)| TxOut { value: *value, script: unhex(script).unwrap() };
    let change = 98_000 - pays.iter().map(|p| p.0).sum::<u64>();
    let mut t = moving(OutPoint { txid: funding.txid(), vout: 0 }, Vec::new(), &[]);
    t.inputs.push(TxIn { prevout: OutPoint { txid: funding.txid(), vout: 1 }, ..t.inputs[0].clone() });
    t.outputs = pays.iter().chain(&[(change, C0.1)]).map(out).collect();
    let mut p = b"psbt\xff".to_vec();
    let rec = |p: &mut Vec<u8>, k: &[u8], v: &[u8]| {
        tx::write_var_bytes(p, k);
        tx::write_var_bytes(p, v);
    };
    rec(&mut p, &[0], &t.serialize_no_witness());
    p.push(0);
    for (n, key) in [R0.0, R1.0].iter().enumerate() {
        let mut coin = Vec::new();
        tx::write_txout(&mut coin, &funding.outputs[n]);
        rec(&mut p, &[1], &coin);
        let (k, v) = bip32(key, 0, n as u32);
        rec(&mut p, &k, &v);
        p.push(0);
    }
    p.extend(pays.iter().map(|_| 0));
    let (k, v) = bip32(C0.0, 1, 0);
    rec(&mut p, &[&[2u8][..], &k[1..]].concat(), &v);
    p.push(0);
    p
}

/// An earlier payment is pointed to when it pays the payee this much in total,
/// or this address this much. It is this payment only if it pays that address
/// that amount, under that name, and nobody else.
#[test]
fn an_earlier_payment_is_this_one_only_if_it_pays_the_same_and_nothing_else() {
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let c = synced_wallet(NOW, &funding);
    for (pays, answer) in [
        (&[(30_000, ALICE_SCRIPT)][..], Some(true)),
        // 30,000 in total, over both of Alice's addresses.
        (&[(10_000, ALICE_SCRIPT), (20_000, BOB_SCRIPT)], Some(false)),
        // 30,000 to this address, and more to her other one.
        (&[(30_000, ALICE_SCRIPT), (5_000, BOB_SCRIPT)], Some(false)),
        (&[(30_000, BOB_SCRIPT)], Some(false)),
        (&[(10_000, ALICE_SCRIPT)], None),
    ] {
        let (mut app, mut m) = enrolled();
        app.add_payee(&mut m, "Alice", BOB, Method::Scanned, DAY, NOW - 29 * DAY, NOW - 29 * DAY - 3600, UNUSED);
        let r = app.confirm_shown(&mut m, &wallet_pays(&funding, pays), &c, NOW, None, Some("MATCH"));
        assert_eq!(r["result"], "show", "{r}");
        let r = app.build(&request(30_000, "2", false, false), &c, NOW);
        assert_eq!(r["payments"][0]["same"].as_bool(), answer, "{pays:?}: {r}");
        assert!(answer.is_none() || r["payments"][0]["fee"] == 2_000, "{r}");
    }
    // The address was enrolled again under another name after it was paid.
    let (mut app, mut m) = enrolled();
    let r = app.confirm_shown(&mut m, &wallet_pays(&funding, &[(30_000, ALICE_SCRIPT)]), &c, NOW, None, Some("MATCH"));
    assert_eq!(r["result"], "show", "{r}");
    app.remove_payee(&mut m, "Alice", NOW);
    app.add_payee(&mut m, "Alice Smith", ALICE, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED);
    let r = app.build(&request(30_000, "2", false, false).replace("Alice", "Alice Smith"), &c, NOW);
    assert_eq!((&r["result"], &r["payments"][0]["same"]), (&Value::from("already"), &Value::from(false)), "{r}");
}

/// Alice was paid 50,000, then removed and added again as `name` with a limit of
/// 60,000 in 30 days. The findings for 5,000 and for 50,000 more, two days later,
/// with the ledger passed through `edit` in between.
fn paid_again_as(name: &str, edit: impl Fn(&mut Value)) -> [Value; 2] {
    let (mut app, mut m) = enrolled();
    let r = app.confirm(&mut m, &wallet_psbt(ALICE_SCRIPT, 50_000, 171).0, &chain(NOW), NOW, None);
    assert_eq!(r["result"], "show", "{r}");
    assert_eq!(app.remove_payee(&mut m, "Alice", NOW)["result"], "ok");
    let r = app.add_payee(&mut m, name, ALICE, Method::Scanned, DAY, NOW, NOW - 3600, UNUSED);
    assert_eq!(r["result"], "ok", "{r}");
    let cap = json!({"kind": "payee_month_cap", "payee": name, "value": 60_000}).to_string();
    let r = app.set_rule(&mut m, parse_setting(&cap).unwrap(), NOW, NOW - 3600);
    assert_eq!(r["result"], "ok", "{r}");
    let (cfg, _, ledger) = m.last().clone();
    let mut doc: Value = serde_json::from_slice(&ledger).unwrap();
    edit(&mut doc);
    let app = App::open(Some(&cfg), Some(doc.to_string().as_bytes())).unwrap();
    let t = NOW + 2 * DAY;
    [5_000, 50_000].map(|sats| app.check(&wallet_psbt(ALICE_SCRIPT, sats, 172).0, &chain(t), t, None)["decision"].clone())
}

/// §5.2: the limits follow the address through a removal, a new name and a
/// restart, also for an approval stored before scripts were kept.
#[test]
fn a_payee_added_again_keeps_its_total_after_a_restart() {
    assert_eq!(paid_again_as("Tea house", |_| {}), ["MATCH", "WAIT"]);
    assert_eq!(paid_again_as("Alice", |_| {}), ["MATCH", "WAIT"]);
    let old = |doc: &mut Value| {
        let paid = &mut doc["approvals"][0]["paid"];
        assert_eq!(*paid, json!([["Alice", ALICE_SCRIPT, 50_000]]));
        *paid = json!([["Alice", 50_000]]);
    };
    assert_eq!(paid_again_as("Alice", old), ["MATCH", "WAIT"]);
    assert_eq!(paid_again_as("Tea house", old), ["MATCH", "WAIT"]);
}

/// A payment approved before scripts were kept goes on after the update: the
/// ledger then held one total per name. Alice is paid at two addresses.
#[test]
fn an_approval_from_before_scripts_were_kept_is_still_usable() {
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let c = synced_wallet(NOW, &funding);
    let psbt = wallet_pays(&funding, &[(20_000, BOB_SCRIPT), (30_000, ALICE_SCRIPT)]);
    for held in [true, false] {
        let (mut app, mut m) = enrolled();
        app.add_payee(&mut m, "Alice", BOB, Method::Scanned, DAY, NOW - 29 * DAY, NOW - 29 * DAY - 3600, UNUSED);
        if held {
            let cap = parse_setting(r#"{"kind": "payment_cap", "value": 10000}"#).unwrap();
            assert_eq!(app.set_rule(&mut m, cap, NOW, NOW - 3600)["result"], "ok");
        }
        let r = app.confirm(&mut m, &psbt, &c, NOW, None);
        assert_eq!(r["result"], if held { "held" } else { "show" }, "{r}");
        let id = r["txid"].as_str().unwrap().to_string();
        let (cfg, _, ledger) = m.last().clone();
        let mut doc: Value = serde_json::from_slice(&ledger).unwrap();
        let now = json!([["Alice", BOB_SCRIPT, 20_000], ["Alice", ALICE_SCRIPT, 30_000]]);
        assert_eq!(doc["approvals"][0]["paid"], now);
        doc["approvals"][0]["paid"] = json!([["Alice", 50_000]]);
        let open = |doc: &Value| App::open(Some(&cfg), Some(doc.to_string().as_bytes())).unwrap();
        let mut app = open(&doc);
        let t = NOW + DAY + 3600;
        let mut later = synced_wallet(t, &funding);
        later.chain.mtp = t - 3600;
        if held {
            let r = app.confirm(&mut m, &psbt, &c, NOW, None);
            assert_eq!(r["result"], "held", "{r}");
            let r = app.release(&mut m, &id, &later, t);
            assert_eq!(r["result"], "show", "{r}");
        } else {
            let r = app.confirm(&mut m, &psbt, &c, NOW, None);
            assert_eq!(r["result"], "show", "{r}");
        }
        // A Trezor payment goes through this too.
        let at = if held { t } else { NOW };
        let r = app.redisplay(&mut m, &id, if held { &later } else { &c }, at);
        assert_eq!(r["result"], "show", "{r}");
        // Totals that differ from the transaction's stay as they were, and are refused.
        doc["approvals"][0]["paid"] = json!([["Alice", 49_999]]);
        let mut bad = open(&doc);
        let r = if held { bad.release(&mut m, &id, &later, t) } else { bad.redisplay(&mut m, &id, &c, NOW) };
        assert_eq!(r["error"], "Changed", "{r}");
    }
}

/// Which address counts, and which earlier payments are in force: only this
/// payee's own address is paid, another payee's payment of the same amount is
/// not this one, a held payment has no QR to show, and a settled one is over.
#[test]
fn an_earlier_payment_counts_only_while_in_force_and_for_its_payee() {
    let (mut app, mut m) = enrolled();
    // Bob is new, so a payment to him is held for a day.
    let r = app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY, NOW - 3600, NOW - 7200, UNUSED);
    assert_eq!(r["result"], "ok", "{r}");
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let mut c = synced_wallet(NOW, &funding);
    let bob = request(30_000, "2", false, false).replace("Alice", "Bob").replace(ALICE_SCRIPT, BOB_SCRIPT);
    // An address enrolled for Bob is not Alice's.
    let r = app.build(&bob.replace("Bob", "Alice"), &c, NOW);
    assert!(r["error"].as_str().unwrap().contains("not in your payee book"), "{r}");

    let b = app.build(&bob, &c, NOW);
    let psbt = unhex(b["psbt"].as_str().unwrap()).unwrap();
    let r = app.confirm_shown(&mut m, &psbt, &c, NOW, None, Some("WAIT"));
    assert_eq!(r["result"], "held", "{r}");
    let r = app.build(&bob, &c, NOW);
    assert_eq!((&r["result"], &r["payments"][0]["status"], &r["payments"][0]["signable"]), (&Value::from("already"), &Value::from("held"), &Value::from(false)));
    // The payment itself is no conflict with itself.
    assert_eq!(app.check(&psbt, &c, NOW, None)["conflicts"], serde_json::json!([]));
    // Bob's 30,000 is not Alice's.
    let b = app.build(&request(30_000, "2", false, false), &c, NOW);
    assert_eq!(b["result"], "ok", "{b}");

    // Alice's payment is released and then mined: paying her again is new.
    let psbt = unhex(b["psbt"].as_str().unwrap()).unwrap();
    let r = app.confirm_shown(&mut m, &psbt, &c, NOW, None, Some("MATCH"));
    assert_eq!(r["result"], "show", "{r}");
    assert_eq!(app.build(&request(30_000, "2", false, false), &c, NOW)["result"], "already");
    let by = aegis_jni::codec::txid_parse(r["txid"].as_str().unwrap()).unwrap();
    c.spends = (0..2).map(|vout| (OutPoint { txid: funding.txid(), vout }, by, 6)).collect();
    assert_eq!(app.observe_chain(&mut m, &c, NOW)["result"], "ok");
    assert_ne!(app.build(&request(30_000, "2", false, false), &c, NOW)["result"], "already");
}

/// A spend the chain shows ends an approval before the ledger is next
/// written, so the approval's other coin is free again.
#[test]
fn a_payment_replaced_on_chain_holds_no_coins_back() {
    let (mut app, mut m) = enrolled();
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let mut c = synced_wallet(NOW, &funding);
    let b = app.build(&request(90_000, "2", false, false), &c, NOW);
    let r = app.confirm_shown(&mut m, &unhex(b["psbt"].as_str().unwrap()).unwrap(), &c, NOW, None, Some("MATCH"));
    assert_eq!(r["result"], "show", "{r}");
    assert_eq!(app.build(&request(30_000, "2", false, false), &c, NOW)["result"], "error");
    let gone = OutPoint { txid: funding.txid(), vout: 0 };
    c.chain.utxos.retain(|(at, _)| *at != gone);
    c.spends = vec![(gone, [9; 32], 6)];
    let r = app.build(&request(30_000, "2", false, false), &c, NOW);
    assert_eq!(r["result"], "ok", "{r}");
}

/// A signer's result that comes after the payment's coins were spent (§5.4):
/// the answer says whether this payment spent them or another did.
#[test]
fn a_late_result_says_what_became_of_the_payment() {
    let (psbt, unsigned) = wallet_psbt(ALICE_SCRIPT, 50_000, 151);
    let prev = unsigned.inputs[0].prevout;
    let own = unsigned.txid();
    for (by, why, advice) in [
        (own, "already confirmed on chain", "Do not send or create it again."),
        ([9; 32], "can no longer confirm", "Do not broadcast it."),
    ] {
        let (mut app, mut m) = enrolled();
        let id = txid_display(&own);
        assert_eq!(app.confirm(&mut m, &psbt, &chain(NOW), NOW, None)["txid"], Value::from(id.as_str()));
        let mut c = chain(NOW + 600);
        c.spends = vec![(prev, by, 6)];
        app.release(&mut m, &id, &c, NOW + 600);
        let r = app.check_signed(&mut m, &id, &[], Some(&c), NOW + 600);
        assert_eq!((&r["decision"], &r["advice"]), (&Value::from("HOLD"), &Value::from(advice)), "{r}");
        assert!(r["findings"][0].as_str().unwrap().contains(why), "{r}");
    }
}

/// The report of a refused payment (§7.1) comes with every refusal of a payment
/// that could be read, for the block of the sync it was checked on.
#[test]
fn a_refused_payment_comes_with_its_report() {
    let block = |c: &mut aegis_jni::codec::ChainInput, time| {
        let mut hash = [7; 32];
        hash[31] = 0;
        c.block = Some((hash, time));
    };
    let forms = |v: &Value| -> Vec<Value> {
        for k in ["default", "full"] {
            let text = v["report"][k].as_str().unwrap_or_else(|| panic!("{v}"));
            assert_eq!(text.contains("Alice") || text.contains("xpub") || text.contains("73c5da0a"), k == "full", "{text}");
        }
        ["default", "full"].map(|k| serde_json::from_str(v["report"][k].as_str().unwrap()).unwrap()).into()
    };
    let (mut app, mut m) = enrolled();
    app.public_keys.push(unhex(R0.1).unwrap());
    let mut c = synced_wallet(NOW, &wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2);
    let b = app.build(&request(30_000, "2", false, false), &c, NOW);
    let psbt = psbt_of(&b);
    let other = r#"{"payee": "Alice", "sats": 30001}"#;

    // Nothing to report on a MATCH or a hold; no block, no report.
    assert!(app.check_as(&psbt, &c, NOW, "")["report"].is_null());
    let v = app.check_as(&psbt, &c, NOW, other);
    assert!(v["decision"] == "REJECT" && v["report"]["error"].as_str().unwrap().contains("Sync the chain"), "{v}");
    block(&mut c, NOW - 300);
    let id = app.confirm_as(&mut m, &psbt, &c, NOW, "", "MATCH")["txid"].as_str().unwrap().to_string();

    // Refused at the check, at Confirm and when shown again.
    let (mut fresh, mut m2) = enrolled();
    let checked = fresh.check_as(&psbt, &c, NOW, other);
    let confirmed = fresh.confirm_as(&mut m2, &psbt, &c, NOW, other, "REJECT");
    assert_eq!((&checked["report"], &confirmed["result"]), (&confirmed["report"], &Value::from("refused")));
    let mut later = change_used(NOW + 600, &wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2);
    block(&mut later, NOW + 300);
    let again = app.redisplay(&mut m, &id, &later, NOW + 600);
    for (v, rule, date) in [(&checked, "intended_amount_mismatch", NOW), (&again, "unknown_output", NOW + 600)] {
        for r in forms(v) {
            assert_eq!((&r["decision"], &r["stage"], &r["txid"], &r["date"]), (&Value::from("REJECT"), &Value::from("pre_sign"), &Value::from(id.as_str()), &Value::from(date)));
            assert!(r["findings"].as_array().unwrap().iter().any(|f| f["rule"] == rule), "{r}");
            assert_eq!(r["chain_tip"], serde_json::json!({"height": 200, "hash": format!("00{}", "07".repeat(31)), "time": date - 300}));
        }
    }

    // A changed signer's return: no signature in either form, and no report
    // without the chain data that places the owner's addresses.
    let (mut app, mut m, _, id) = instructed_hold();
    let (id, t) = (id.as_str(), NOW + DAY + 3600);
    let mut c = chain(t);
    block(&mut c, t);
    assert_eq!(app.release(&mut m, id, &c, t)["result"], "show");
    let mut changed = signed_return();
    let n = changed.len();
    changed[n - 1] ^= 1;
    let v = app.check_signed(&mut m, id, &changed, Some(&c), t);
    assert_eq!(v["decision"], "REJECT", "{v}");
    let tx = aegis_check::tx::parse_tx(&signed_return(), true).unwrap();
    for (r, k) in forms(&v).iter().zip(["default", "full"]) {
        assert_eq!((&r["stage"], &r["txid"]), (&Value::from("signed_return"), &Value::from(id)));
        let text = v["report"][k].as_str().unwrap();
        assert!(tx.inputs.iter().flat_map(|i| &i.witness).all(|w| !text.contains(&hex(w))));
    }
    assert!(app.check_signed(&mut m, id, &changed, None, t)["report"].is_null());
    assert!(app.check_signed(&mut m, id, &signed_return(), Some(&c), t).get("report").is_none());
}

/// The owner reads the whole report before sharing it, so one that is too long
/// to read says so instead.
#[test]
fn a_huge_payment_gets_no_report() {
    let (app, _) = enrolled();
    let mut c = synced_wallet(NOW, &wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2);
    c.block = Some(([7; 32], NOW));
    // Outputs of 9 bytes: 58,255 of them pass half the limit of 1 MiB.
    for (n, short) in [(50_000u32, true), (58_255, false)] {
        let mut tx = unhex("02000000").unwrap();
        tx.extend(unhex("01").unwrap());
        tx.extend([9; 36]);
        tx.extend(unhex("00fdffffff").unwrap());
        tx.push(0xfd);
        tx.extend((n as u16).to_le_bytes());
        tx.extend(vec![0; 9 * n as usize]);
        tx.extend([0; 4]);
        let mut psbt = b"psbt\xff\x01\x00\xfe".to_vec();
        psbt.extend((tx.len() as u32).to_le_bytes());
        psbt.extend(tx);
        psbt.extend(vec![0; 2 + n as usize]);
        let v = app.check(&psbt, &c, NOW, None);
        assert_eq!(v["decision"], "REJECT", "{}", v["findings"][0]);
        assert_eq!(v["report"]["default"].is_string(), short, "{:?}", v["report"]["error"]);
        assert_eq!(v["report"]["error"].is_string(), !short);
    }
}

/// Key entries of an output are only in the longer form, and whoever wrote the
/// file chose them: they do not take the default form away.
#[test]
fn many_key_entries_leave_the_default_report() {
    let (app, _) = enrolled();
    let mut c = chain(NOW);
    c.block = Some(([7; 32], NOW));
    for (n, full) in [(1000u32, true), (5000, false)] {
        let (_, mut tx, f) = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0);
        tx.outputs[1].script = unhex(&format!("0014{}", "aa".repeat(20))).unwrap();
        let rec = |out: &mut Vec<u8>, k: &[u8], v: &[u8]| {
            tx::write_var_bytes(out, k);
            tx::write_var_bytes(out, v);
        };
        let mut psbt = b"psbt\xff".to_vec();
        rec(&mut psbt, &[0], &tx.serialize_no_witness());
        psbt.push(0);
        for _ in 0..2 {
            rec(&mut psbt, &[0], &f.serialize_no_witness());
            psbt.push(0);
        }
        psbt.push(0);
        for i in 0..n {
            let mut key = vec![2, 2];
            key.extend([0x11; 28]);
            key.extend(i.to_be_bytes());
            rec(&mut psbt, &key, &origin(1, 0));
        }
        psbt.push(0);
        let v = app.check(&psbt, &c, NOW, None);
        assert_eq!(v["decision"], "REJECT", "{}", v["findings"][0]);
        assert!(v["report"]["default"].as_str().unwrap().len() < 10_000);
        assert_eq!(v["report"].get("full").is_some(), full);
    }
}

/// The payee's own cap as the app's screen sets it: in force at once, and a
/// removal waits a day on both clocks and is lost when the cap is saved again.
#[test]
fn a_payee_cap_applies_at_once_and_its_removal_waits_a_day() {
    let (mut app, mut m) = enrolled();
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let set = |app: &mut App, m: &mut Mem, v: &str, t: u64| {
        let r = app.set_rule(m, parse_setting(&format!(r#"{{"kind": "payee_cap", "payee": "Alice", "value": {v}}}"#)).unwrap(), t, t);
        assert_eq!(r["result"], "ok", "{r}");
        r["effective_at"].as_u64().unwrap()
    };
    let decision = |app: &App, t: u64| {
        let c = synced_wallet(t, &funding);
        let b = app.build(&request(30_000, "2", false, false), &c, t);
        app.check_as(&unhex(b["psbt"].as_str().unwrap()).unwrap(), &c, t, &b["intended"].to_string())["decision"].clone()
    };
    let first = decision(&app, NOW);
    assert_eq!(set(&mut app, &mut m, "29999", NOW), NOW);
    let capped = decision(&app, NOW);
    assert_eq!((first, capped), (Value::from("MATCH"), Value::from("WAIT")));
    assert_eq!(set(&mut app, &mut m, "null", NOW), NOW + DAY);
    assert_eq!(set(&mut app, &mut m, "29999", NOW), NOW);
    assert_eq!(app.view(NOW, NOW)["pending"], serde_json::json!([]));
    assert_eq!(set(&mut app, &mut m, "null", NOW), NOW + DAY);
    let v = app.view(NOW + DAY - 1, NOW + DAY);
    assert_eq!((&v["payees"][0]["cap"], &v["pending"][0]["setting"]["payee"]), (&Value::from(29_999), &Value::from("Alice")));
    assert!(app.view(NOW + DAY, NOW + DAY)["payees"][0]["cap"].is_null());
}

/// The chain once a transaction paid the change address 1/0 is known.
fn change_used(now: u64, funding: &Tx) -> aegis_jni::codec::ChainInput {
    let mut c = synced_wallet(now, funding);
    c.chain.used.push(unhex(C0.1).unwrap());
    c.highest_used.internal = Some(0);
    c
}

/// A refusal after the build is no sign of a bad computer: the payment's own
/// transaction makes its change address a used one. A wallet's payment still
/// comes back as evidence, also one checked against a scanned request, which
/// names the exact address like a built one.
#[test]
fn a_built_payment_refused_later_gives_no_evidence_against_the_computer() {
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let c = synced_wallet(NOW, &funding);
    for (from, hold) in ["phone", "wallet", "wallet, with a request"].into_iter().flat_map(|f| [(f, false), (f, true)]) {
        let (mut app, mut m) = enrolled();
        let r = app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY, NOW - 3600, NOW - 7200, UNUSED);
        assert_eq!(r["result"], "ok", "{r}");
        let mut ask = request(30_000, "2", false, false);
        if hold {
            ask = ask.replace("Alice", "Bob").replace(ALICE_SCRIPT, BOB_SCRIPT);
        }
        let b = app.build(&ask, &c, NOW);
        let mut instruction = b["intended"].clone();
        if from != "phone" {
            instruction.as_object_mut().unwrap().remove("built");
        }
        let instruction = if from == "wallet" { String::new() } else { instruction.to_string() };
        let r = app.confirm_as(&mut m, &psbt_of(&b), &c, NOW, &instruction, if hold { "WAIT" } else { "MATCH" });
        assert_eq!(r["result"], if hold { "held" } else { "show" }, "{r}");
        let id = r["txid"].as_str().unwrap().to_string();
        let t = if hold { NOW + DAY + 3600 } else { NOW + 600 };
        let after = change_used(t, &funding);
        // What Confirm recorded, as read back from the ledger.
        let mut app = reopen(&m);
        if hold {
            // The page before the release (§5.6) says the same.
            let s = app.review(&id, &after, t);
            assert_eq!((&s["decision"], &s["tampering"]), (&Value::from("REJECT"), &Value::from(true)), "{s}");
            assert_eq!((s["built"] == true, s["proposal"].is_string()), (from == "phone", from != "phone"), "{s}");
        }
        let r = if hold { app.release(&mut m, &id, &after, t) } else { app.redisplay(&mut m, &id, &after, t) };
        assert_eq!((&r["result"], &r["decision"]), (&Value::from("refused"), &Value::from("REJECT")), "{r}");
        assert_eq!((r["built"] == true, r["proposal"].is_string()), (from == "phone", from != "phone"), "{r}");
    }
}

/// A ledger from before `built` was kept: only a payment built on the phone
/// named its address then, and a move had a mark of its own.
#[test]
fn an_older_ledger_shows_which_payments_the_phone_built() {
    let c = synced_wallet(NOW, &wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2);
    for what in ["built", "typed", "move"] {
        let (mut app, mut m) = enrolled();
        app.public_keys.push(unhex(R0.1).unwrap());
        let b = app.build(&if what == "move" { move_request(R0.1, "2", false) } else { request(30_000, "2", false, false) }, &c, NOW);
        let instruction = if what == "typed" { r#"{"payee": "Alice", "sats": 30000}"#.into() } else { b["intended"].to_string() };
        assert_eq!(app.confirm_as(&mut m, &psbt_of(&b), &c, NOW, &instruction, "MATCH")["result"], "show");
        let (config, _, ledger) = m.last();
        let mut v: Value = serde_json::from_slice(ledger).unwrap();
        let x = v["extras"][0].as_object_mut().unwrap();
        assert_eq!(x.remove("built"), Some(Value::from(what != "typed")), "{what}");
        if what == "move" {
            x.insert("move".into(), true.into());
        }
        assert_eq!(App::open(Some(config), Some(v.to_string().as_bytes())).unwrap().extras[0].built, what != "typed", "{what}");
    }
}

/// Confirm records what the chain shows of earlier payments first, whether the
/// new one was built here or is a move.
#[test]
fn confirm_records_a_replaced_payment_first() {
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let mut c = synced_wallet(NOW, &funding);
    let (mut app, mut m) = enrolled();
    app.public_keys.push(unhex(R0.1).unwrap());
    let first = app.build(&request(30_000, "2", false, false), &c, NOW);
    let r = app.confirm_as(&mut m, &psbt_of(&first), &c, NOW, &first["intended"].to_string(), "MATCH");
    let id = aegis_jni::codec::txid_parse(r["txid"].as_str().unwrap()).unwrap();
    let DecodeResult::Ok(p) = decode(&psbt_of(&first)) else { panic!("{first}") };
    // Another transaction with six confirmations spent its one coin.
    assert_eq!(p.inputs.len(), 1);
    c.spends = vec![(p.inputs[0].prevout, [7; 32], 6)];
    let from = if p.inputs[0].prevout.vout == 0 { R1.1 } else { R0.1 };
    app.public_keys.push(unhex(from).unwrap());
    let b = app.build(&move_request(from, "2", false), &c, NOW);
    let r = app.confirm_as(&mut m, &psbt_of(&b), &c, NOW, MOVE, "MATCH");
    assert_eq!(r["result"], "show", "{r}");
    assert_eq!(reopen(&m).state.approval(&id).unwrap().status, aegis_check::state::Status::Voided);
}

/// Nothing is built on a chain that was never synced, or beyond what the
/// signer's QR can carry (4 MiB).
#[test]
fn a_payment_is_not_built_unsynced_or_too_large_for_the_signer() {
    let (app, _) = enrolled();
    let mut c = synced_wallet(NOW, &wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2);
    c.chain.synced_at = 0;
    let r = app.build(&request(50_000, "2", false, false), &c, NOW);
    assert!(r["error"].as_str().unwrap().contains("Sync the chain"), "{r}");
    for (pad, ok) in [(4_000_000, true), (4 << 20, false)] {
        let c = synced_wallet(NOW, &wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, pad).2);
        let r = app.build(&request(50_000, "2", false, false), &c, NOW);
        assert_eq!(r["result"] == "ok", ok, "{pad}: {}", r["error"]);
    }
}

/// A payment the network already has holds nothing back: only the one whose
/// coins would help is named.
#[test]
fn only_payments_whose_coins_would_help_are_named() {
    let (mut app, mut m) = enrolled();
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let mut c = synced_wallet(NOW, &funding);
    let mut ids = Vec::new();
    for sats in [20_000, 45_000] {
        let b = app.build(&request(sats, "2", false, false), &c, NOW);
        let psbt = unhex(b["psbt"].as_str().unwrap()).unwrap();
        let r = app.confirm_shown(&mut m, &psbt, &c, NOW, None, Some("MATCH"));
        assert_eq!(r["result"], "show", "{r}");
        ids.push(r["txid"].clone());
    }
    // The first one, from the 40,000 coin, reached the network.
    c.wallet.as_mut().unwrap().pending.push(moving(OutPoint { txid: funding.txid(), vout: 1 }, vec![], &[(20_000, ALICE_SCRIPT)]));
    let r = app.build(&request(30_000, "2", false, false), &c, NOW);
    let named: Vec<&Value> = r["held_by"].as_array().unwrap().iter().map(|p| &p["txid"]).collect();
    assert_eq!(named, [&ids[1]], "{r}");
}

/// 5,000 on their way to 0/0 would stay behind there, so 0/1 pays, until the
/// ledger's record says that 0/0's key is public anyway (§4.6).
#[test]
fn the_builder_goes_by_the_stored_record_of_public_keys() {
    let (mut app, _) = enrolled();
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let mut c = synced_wallet(NOW, &funding);
    c.wallet.as_mut().unwrap().pending.push(moving(OutPoint { txid: [8; 32], vout: 0 }, vec![], &[(5_000, R0.1)]));
    let spends = |app: &App| {
        let b = app.build(&request(30_000, "2", false, false), &c, NOW);
        let DecodeResult::Ok(p) = decode(&unhex(b["psbt"].as_str().unwrap()).unwrap()) else { panic!("{b}") };
        p.inputs.iter().map(|i| funding.outputs[i.prevout.vout as usize].value).collect::<Vec<_>>()
    };
    assert_eq!(spends(&app), [40_000]);
    app.public_keys.push(unhex(R0.1).unwrap());
    assert_eq!(spends(&app), [60_000]);
}

/// A used address stays used after the server stops listing it: neither change
/// nor a payer is sent there.
#[test]
fn no_new_address_has_a_key_on_the_public_record() {
    let (mut app, mut m) = enrolled();
    let c = synced_wallet(NOW, &wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2);
    let change_is_c0 = |app: &App| {
        let b = app.build(&request(30_000, "2", false, false), &c, NOW);
        let DecodeResult::Ok(p) = decode(&unhex(b["psbt"].as_str().unwrap()).unwrap()) else { panic!("{b}") };
        assert_eq!(p.outputs.len(), 2);
        p.outputs.iter().any(|o| hex(&o.txout.script) == C0.1)
    };
    assert!(change_is_c0(&app));
    app.public_keys = vec![unhex(R0.1).unwrap(), unhex(C0.1).unwrap()];
    assert!(!change_is_c0(&app));
    // Also without a sync, where 0/0 would come first.
    assert_eq!(app.receive(&mut m, None, NOW)["index"], 1);
}

// ------------------------------------------------------------ Moves (§4.6)

const MOVE: &str = r#"{"move": true}"#;

fn move_request(from: &str, rate: &str, use_committed: bool) -> String {
    serde_json::json!({"move": from, "fee_rate": rate, "use_committed": use_committed}).to_string()
}

fn psbt_of(b: &Value) -> Vec<u8> {
    unhex(b["psbt"].as_str().unwrap_or_else(|| panic!("{b}"))).unwrap()
}

/// 60,000 on 0/0, whose key is on record as public, and 40,000 on 0/1. One
/// input and one output are 110 vB, so 220 sats at 2 sat/vB.
#[test]
fn a_move_goes_through_the_usual_check_and_confirm() {
    let (mut app, mut m) = enrolled();
    let c = synced_wallet(NOW, &wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2);
    let ask = move_request(R0.1, "2", false);
    let e = app.build(&ask, &c, NOW);
    assert!(e["error"].as_str().unwrap().contains("does not know this address's key to be public"), "{e}");
    app.public_keys.push(unhex(R0.1).unwrap());
    let before = (app.state.clone(), m.writes.len());
    let b = app.build(&ask, &c, NOW);
    assert_eq!((&b["result"], &b["held_by"]), (&Value::from("ok"), &serde_json::json!([])), "{b}");
    assert_eq!((app.state.clone(), m.writes.len()), before, "building changes nothing");
    let (psbt, how) = (psbt_of(&b), b["intended"].to_string());
    let s = app.check_as(&psbt, &c, NOW, &how);
    assert_eq!((&s["decision"], &s["fee"], &s["relay_error"]), (&Value::from("MATCH"), &Value::from(220), &Value::Null), "{s}");
    let out = &s["outputs"][0];
    assert_eq!((&out["role"], &out["index"], &out["sats"]), (&Value::from("self"), &Value::from(2), &Value::from(59_780)));
    assert_eq!(s["outputs"].as_array().unwrap().len(), 1);
    assert!(s["left_behind"].is_null());
    let r = app.confirm_as(&mut m, &psbt, &c, NOW, &how, "MATCH");
    assert_eq!(r["result"], "show", "{r}");
    // The signing page shows where it goes.
    let a = &app.view(NOW, NOW - 3600)["approvals"][0]["brief"];
    assert_eq!((&a[0]["sats"], a.as_array().unwrap().len()), (&Value::from(59_780), 1));
    assert_eq!(a[0]["address"].as_str().unwrap().replace(' ', ""), RECEIVE[2]);
    // The Receive screen passes over the reserved address.
    assert_eq!(app.receive(&mut m, Some(&c), NOW)["index"], 3);
    // The first move holds the coin; the owner can take it back for another.
    let e = app.build(&ask, &c, NOW);
    assert_eq!(e["error"], "Nothing here can move at this fee rate without coins that are held back: 60000 sats are for payments you approved earlier.");
    assert_eq!((e["held_by"].as_array().unwrap().len(), &e["held_by"][0]["txid"]), (1, &r["txid"]));
    let b = app.build(&move_request(R0.1, "3", true), &c, NOW);
    let s = app.check_as(&psbt_of(&b), &c, NOW, MOVE);
    assert_eq!((&s["decision"], &s["outputs"][0]["index"], &s["conflicts"][0]["txid"]), (&Value::from("MATCH"), &Value::from(4), &r["txid"]), "{s}");
}

#[test]
fn a_move_whose_new_address_was_given_out_meanwhile_is_built_again() {
    let (mut app, mut m) = enrolled();
    let c = synced_wallet(NOW, &wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2);
    app.public_keys.push(unhex(R0.1).unwrap());
    let b = app.build(&move_request(R0.1, "2", false), &c, NOW);
    let psbt = psbt_of(&b);
    assert_eq!(app.check_as(&psbt, &c, NOW, MOVE)["decision"], "MATCH");
    assert_eq!(app.receive(&mut m, Some(&c), NOW)["index"], 2);
    let s = app.check_as(&psbt, &c, NOW, MOVE);
    assert_eq!(s["decision"], "HOLD");
    assert!(s["findings"][0].as_str().unwrap().contains("was given out"), "{s}");
    let r = app.confirm_as(&mut m, &psbt, &c, NOW, MOVE, "MATCH");
    assert_eq!((&r["result"], &r["findings"]), (&Value::from("refused"), &s["findings"]));
    assert!(app.state.approvals.is_empty());
    // A new build takes the next address.
    let b = app.build(&move_request(R0.1, "2", false), &c, NOW);
    let s = app.check_as(&psbt_of(&b), &c, NOW, MOVE);
    assert_eq!((&s["decision"], &s["outputs"][0]["index"]), (&Value::from("MATCH"), &Value::from(3)));
    // Its key turns out to be public.
    let DecodeResult::Ok(p) = decode(&psbt_of(&b)) else { panic!() };
    app.public_keys.push(p.outputs[0].txout.script.clone());
    assert_eq!(app.check_as(&psbt_of(&b), &c, NOW, MOVE)["decision"], "HOLD");
}

/// The move was built to 0/2. A later sync shows an unconfirmed payment to 0/2,
/// or a spend that carries its key while the server lists no payment to it.
#[test]
fn a_move_whose_new_address_a_sync_shows_in_use_is_built_again() {
    let (mut app, mut m) = enrolled();
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let c = synced_wallet(NOW, &funding);
    app.public_keys.push(unhex(R0.1).unwrap());
    let psbt = psbt_of(&app.build(&move_request(R0.1, "2", false), &c, NOW));
    let to = parse_descriptor(DESCRIPTOR, Network::Mainnet).unwrap().derive(Chain::External, 2).unwrap();
    let elsewhere = OutPoint { txid: [9; 32], vout: 0 };
    let (mut paid, mut seen) = (c.clone(), c.clone());
    paid.unconfirmed.push(to.script.clone());
    let w = paid.wallet.as_mut().unwrap();
    w.paths.push((Chain::External, 2));
    w.pending.push(moving(elsewhere, Vec::new(), &[(4_000, &hex(&to.script))]));
    let witness = Vec::from([Vec::from([0x30; 71]), to.origin.key.to_vec()]);
    seen.wallet.as_mut().unwrap().pending.push(moving(elsewhere, witness, &[(4_000, ALICE_SCRIPT)]));
    for later in [paid, seen] {
        assert_eq!(app.observe_chain(&mut m, &later, NOW)["result"], "ok");
        let r = app.confirm_as(&mut m, &psbt, &later, NOW, MOVE, "MATCH");
        assert_eq!((&r["result"], &r["decision"]), (&Value::from("refused"), &Value::from("HOLD")), "{r}");
        assert!(app.state.approvals.is_empty());
        let b = app.build(&move_request(R0.1, "2", false), &later, NOW);
        assert_eq!(app.check_as(&psbt_of(&b), &later, NOW, MOVE)["outputs"][0]["index"], 3);
    }
}

/// Two moves are built to 0/2 before either is confirmed. The first Confirm
/// reserves it, so the second move is refused.
#[test]
fn a_move_to_an_address_another_approval_reserves_is_refused() {
    let (mut app, mut m) = enrolled();
    let c = synced_wallet(NOW, &wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2);
    app.public_keys.extend([R0, R1].map(|r| unhex(r.1).unwrap()));
    let [first, second] = [R0, R1].map(|r| psbt_of(&app.build(&move_request(r.1, "2", false), &c, NOW)));
    for p in [&first, &second] {
        let s = app.check_as(p, &c, NOW, MOVE);
        assert_eq!((&s["decision"], &s["outputs"][0]["index"]), (&Value::from("MATCH"), &Value::from(2)));
    }
    assert_eq!(app.confirm_as(&mut m, &first, &c, NOW, MOVE, "MATCH")["result"], "show");
    assert_eq!(app.check_as(&second, &c, NOW, MOVE)["decision"], "REJECT");
    let r = app.confirm_as(&mut m, &second, &c, NOW, MOVE, "MATCH");
    // The page then blames no computer.
    assert_eq!((&r["result"], &r["decision"], &r["built"]), (&Value::from("refused"), &Value::from("REJECT"), &Value::from(true)), "{r}");
    assert_eq!(app.state.approvals.len(), 1);
}

/// The move was built to 0/2. Then a file without the wallet's history is
/// imported, which cannot show whether 0/2 is still new.
#[test]
fn a_move_is_not_confirmed_without_a_history() {
    let (mut app, mut m) = enrolled();
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let c = synced_wallet(NOW, &funding);
    app.public_keys.push(unhex(R0.1).unwrap());
    let psbt = psbt_of(&app.build(&move_request(R0.1, "2", false), &c, NOW));
    let mut bare = c.clone();
    bare.wallet = None;
    let to = parse_descriptor(DESCRIPTOR, Network::Mainnet).unwrap().derive(Chain::External, 2).unwrap();
    bare.unconfirmed.push(to.script);
    let r = app.confirm_as(&mut m, &psbt, &bare, NOW, MOVE, "MATCH");
    assert_eq!((&r["result"], &r["decision"]), (&Value::from("refused"), &Value::from("HOLD")), "{r}");
    assert!(r["findings"][0].as_str().unwrap().contains("Sync the chain"), "{r}");
    assert!(app.state.approvals.is_empty());
}

/// The wallet used 0/2 since the build, so the output is no longer to a known
/// new address. Confirm reports that as the check does.
#[test]
fn a_refused_move_keeps_the_checks_warning() {
    let (mut app, mut m) = enrolled();
    let c = synced_wallet(NOW, &wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2);
    app.public_keys.push(unhex(R0.1).unwrap());
    let psbt = psbt_of(&app.build(&move_request(R0.1, "2", false), &c, NOW));
    let mut later = c.clone();
    let to = parse_descriptor(DESCRIPTOR, Network::Mainnet).unwrap().derive(Chain::External, 2).unwrap();
    later.chain.used.push(to.script);
    later.wallet.as_mut().unwrap().paths.push((Chain::External, 2));
    let r = app.confirm_as(&mut m, &psbt, &later, NOW, MOVE, "MATCH");
    assert_eq!((&r["result"], &r["decision"], &r["tampering"]), (&Value::from("refused"), &Value::from("REJECT"), &Value::from(true)), "{r}");
}

/// A released move, sent and then seen at 0/2 by a sync, is refused when its QR
/// is shown again, also after a restart. No computer took part, so nothing is
/// kept as evidence. The same transfer scanned from a wallet still is.
#[test]
fn a_released_move_refused_later_gives_no_evidence_against_the_computer() {
    for (how, built) in [(MOVE, true), ("", false)] {
        let (mut app, mut m) = enrolled();
        let c = synced_wallet(NOW, &wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2);
        app.public_keys.push(unhex(R0.1).unwrap());
        let psbt = psbt_of(&app.build(&move_request(R0.1, "2", false), &c, NOW));
        let r = app.confirm_as(&mut m, &psbt, &c, NOW, how, "MATCH");
        assert_eq!(r["result"], "show", "{r}");
        let id = r["txid"].as_str().unwrap().to_string();
        let mut later = c.clone();
        let to = parse_descriptor(DESCRIPTOR, Network::Mainnet).unwrap().derive(Chain::External, 2).unwrap();
        later.chain.used.push(to.script);
        later.wallet.as_mut().unwrap().paths.push((Chain::External, 2));
        for _ in 0..2 {
            let r = app.redisplay(&mut m, &id, &later, NOW);
            assert_eq!((&r["result"], &r["decision"], &r["tampering"]), (&Value::from("refused"), &Value::from("REJECT"), &Value::from(true)), "{r}");
            assert_eq!((r["built"] == true, r["proposal"].is_string()), (built, !built), "{r}");
            app = reopen(&m);
        }
    }
}

#[test]
fn only_a_transfer_to_one_new_address_passes_as_a_move() {
    let (mut app, mut m) = enrolled();
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let c = synced_wallet(NOW, &funding);
    let payment = psbt_of(&app.build(&request(50_000, "2", false, false), &c, NOW));
    // 100,000 to Alice from both coins, less the fee: one output, not the owner's.
    let whole = psbt_of(&app.build(&request(99_500, "2", false, false), &c, NOW));
    for (psbt, outputs) in [(payment, 2), (whole, 1)] {
        let s = app.check(&psbt, &c, NOW, None);
        assert_eq!((&s["decision"], s["outputs"].as_array().unwrap().len()), (&Value::from("MATCH"), outputs));
        let s = app.check_as(&psbt, &c, NOW, MOVE);
        assert_eq!(s["decision"], "HOLD");
        assert!(s["findings"][0].as_str().unwrap().contains("not a move"), "{s}");
        assert_eq!(app.confirm_as(&mut m, &psbt, &c, NOW, MOVE, "MATCH")["result"], "refused");
    }
    assert!(app.state.approvals.is_empty());
}

/// 0/0 holds 60,000 and 30,000. A released payment spends the 60,000 only, so
/// the move takes the other coin and offers that one.
#[test]
fn a_move_offers_only_coins_that_would_move_too() {
    let (mut app, mut m) = enrolled();
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let mut c = synced_wallet(NOW, &funding);
    let psbt = psbt_of(&app.build(&request(50_000, "2", false, false), &c, NOW));
    let first = app.confirm_shown(&mut m, &psbt, &c, NOW, None, Some("MATCH"))["txid"].clone();
    let more = moving(OutPoint { txid: [8; 32], vout: 0 }, vec![], &[(30_000, R0.1)]);
    let h = history(NOW, &[&funding, &more], &[]);
    (c.txs, c.wallet) = (h.txs, h.wallet);
    c.chain.utxos.push((OutPoint { txid: more.txid(), vout: 0 }, more.outputs[0].clone()));
    c.chain.confirmations.push((OutPoint { txid: more.txid(), vout: 0 }, 11));
    app.public_keys.push(unhex(R0.1).unwrap());
    let sats = |b: &Value| app.check_as(&psbt_of(b), &c, NOW, MOVE)["outputs"][0]["sats"].clone();
    let b = app.build(&move_request(R0.1, "2", false), &c, NOW);
    assert_eq!((sats(&b), b["held_by"].as_array().unwrap().len(), &b["held_by"][0]["txid"]), (Value::from(29_780), 1, &first), "{b}");
    // Two inputs are 177 vB: 354 sats.
    let b = app.build(&move_request(R0.1, "2", true), &c, NOW);
    assert_eq!((sats(&b), &b["held_by"]), (Value::from(89_646), &serde_json::json!([])));
    // Once the payment is on the network, there is nothing to take back.
    c.wallet.as_mut().unwrap().pending.push(moving(OutPoint { txid: funding.txid(), vout: 0 }, vec![], &[(50_000, ALICE_SCRIPT)]));
    assert_eq!(app.build(&move_request(R0.1, "2", false), &c, NOW)["held_by"], serde_json::json!([]));
}

#[test]
fn a_move_is_not_built_from_bad_input_or_without_a_history() {
    let (mut app, _) = enrolled();
    let c = synced_wallet(NOW, &wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2);
    app.public_keys.push(unhex(R0.1).unwrap());
    let e = |r: &str, c: &aegis_jni::codec::ChainInput| app.build(r, c, NOW)["error"].as_str().unwrap_or_else(|| panic!("built: {r}")).to_string();
    for rate in ["", "0", "-1", "1e3", "1.2345", "2,5"] {
        assert!(e(&move_request(R0.1, rate, false), &c).contains("fee rate"), "{rate:?}");
    }
    assert_eq!(e(&move_request(R0.1, "50.001", false), &c), "The fee rate is above your cap of 50 sat/vB.");
    assert!(e(&move_request("zz", "2", false), &c).len() > 1);
    assert!(e(r#"{"move": null}"#, &c).len() > 1);
    assert!(e(&move_request(R0.1, "2", false), &chain(NOW)).contains("Sync the chain"));
}

/// The server lists a spend that carries the key of 0/2 but no payment to it.
#[test]
fn receive_skips_an_address_whose_key_is_in_a_known_spend() {
    let (mut app, mut m) = enrolled();
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let key = |i: u32| parse_descriptor(DESCRIPTOR, Network::Mainnet).unwrap().derive(Chain::External, i).unwrap().origin.key.to_vec();
    let spend = moving(OutPoint { txid: funding.txid(), vout: 0 }, vec![vec![0x30; 71], key(2)], &[(59_000, ALICE_SCRIPT)]);
    let c = history(NOW, &[&funding, &spend], &[]);
    assert_eq!(app.receive(&mut m, Some(&c), NOW)["index"], 3);
}

#[test]
fn a_payment_is_not_built_from_bad_input_or_without_a_history() {
    let (app, _) = enrolled();
    let funding = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2;
    let c = synced_wallet(NOW, &funding);
    let e = |r: &str, c: &aegis_jni::codec::ChainInput| app.build(r, c, NOW)["error"].as_str().unwrap_or_else(|| panic!("built: {r}")).to_string();
    for rate in ["", "0", "0.0", "-1", "+1", "1e3", "1.2345", " 2", ".", "2,5"] {
        assert!(e(&request(50_000, rate, false, false), &c).contains("fee rate"), "{rate:?}");
    }
    // 50 sat/vB is the cap; one thousandth more is refused.
    assert_eq!(app.build(&request(50_000, "50", false, false), &c, NOW)["result"], "ok");
    assert_eq!(e(&request(50_000, "50.001", false, false), &c), "The fee rate is above your cap of 50 sat/vB.");
    // BIP 173's P2WPKH script has a 294 sat dust limit.
    assert!(e(&request(293, "2", false, false), &c).contains("294 sats"));
    assert!(e(&request(200_000, "2", false, false), &c).starts_with("The confirmed coins the phone knows are"));
    assert!(app.build(&request(200_000, "2", false, false), &c, NOW)["held_by"].as_array().unwrap().is_empty());
    let other = request(50_000, "2", false, false).replace(ALICE_SCRIPT, BOB_SCRIPT);
    assert!(e(&other, &c).contains("not in your payee book"));
    assert!(e(&request(50_000, "2", false, false), &chain(NOW)).contains("Sync the chain"));
    assert!(e("{}", &c).len() > 1);
}

#[test]
fn payment_requests_find_an_enrolled_payee() {
    let (app, _) = enrolled();
    for (uri, sats) in [
        (ALICE.to_string(), Value::Null),
        (format!("bitcoin:{ALICE}"), Value::Null),
        // BIP 21's own example amounts, 20.3 and 50 BTC.
        (format!("bitcoin:{ALICE}?amount=20.3&label=Luke-Jr"), Value::from(2_030_000_000u64)),
        (format!("BITCOIN:{}?AMOUNT=50", ALICE.to_uppercase()), Value::from(5_000_000_000u64)),
        (format!("bitcoin:{ALICE}?somethingelse=x&amount=0.00000001"), Value::from(1)),
        (format!("bitcoin:{ALICE}?amount=.5"), Value::from(50_000_000)),
    ] {
        let r = app.pay_request(&uri);
        assert_eq!((&r["payee"], &r["script"], &r["sats"]), (&Value::from("Alice"), &Value::from(ALICE_SCRIPT), &sats), "{uri}: {r}");
    }
    for (uri, why) in [
        (format!("bitcoin:{BOB}"), "not in your payee book"),
        (format!("bitcoin:{ALICE}?amount=1&amount=2"), "more than one amount"),
        (format!("bitcoin:{ALICE}?req-somethingyoudontunderstand=50"), "does not support"),
        // The same in percent-encoding, which another wallet may decode.
        (format!("bitcoin:{ALICE}?%72eq-somethingyoudontunderstand=50"), "cannot be read"),
        (format!("bitcoin:{ALICE}?amount=21000000.00000001"), "amount cannot be read"),
        (format!("bitcoin:{ALICE}?amount=0"), "amount cannot be read"),
        (format!("bitcoin:{ALICE}?amount=1,5"), "amount cannot be read"),
        (format!("bitcoin:{ALICE}?amount=0.000000001"), "amount cannot be read"),
        (format!("bitcoin:{ALICE}?amount=999999999999999999999"), "amount cannot be read"),
        (format!("ethereum:{ALICE}"), "not a Bitcoin payment request"),
        ("bitcoin:?lightning=x".into(), "Not a valid address"),
        ("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".into(), "Not a valid address"),
    ] {
        let r = app.pay_request(&uri);
        assert!(r["error"].as_str().unwrap().contains(why), "{uri}: {r}");
        // Only a request that was read, for an unknown address, is a REJECT (§5.2).
        assert_eq!(r["result"] == "not_enrolled", why == "not in your payee book", "{uri}: {r}");
    }
}

/// Two payments may share a change address that is unused on chain (§5.3). Once
/// the second is mined, the first is refused, at Release and when its signing QR
/// is shown again, and that is no sign of a bad computer. A payment that no
/// other approval explains keeps the warning.
#[test]
fn a_payment_whose_change_address_another_approved_payment_used_blames_no_computer() {
    for (held, shared) in [(true, true), (false, true), (true, false), (false, false)] {
        let (mut app, mut m) = enrolled();
        let r = app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY, NOW - 3600, NOW - 7200, UNUSED);
        assert_eq!(r["result"], "ok", "{r}");
        let first = one_coin_to(if held { BOB_SCRIPT } else { ALICE_SCRIPT }, 0, 0, 0);
        let r = app.confirm(&mut m, &first, &chain(NOW), NOW, None);
        assert_eq!(r["result"], if held { "held" } else { "show" }, "{r}");
        let id = r["txid"].as_str().unwrap().to_string();
        let second = one_coin(1, if shared { 0 } else { 1 }, 0);
        let r2 = app.confirm(&mut m, &second, &chain(NOW + 600), NOW + 600, None);
        assert_eq!(r2["result"], "show", "{r2}");
        let t = NOW + DAY + 3600;
        let mut c = chain(t);
        c.chain.used.push(unhex(C0.1).unwrap());
        c.highest_used.internal = Some(0);
        // The sync also shows what spent the second coin.
        let (_, _, f) = wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0);
        let by = r2["txid"].as_str().unwrap();
        c.spends = chain_with(t, "[]", "[]", &json!([{"txid": txid_display(&f.txid()), "vout": 1, "by": by, "n": 6}]).to_string()).spends;
        c.block = Some(([7; 32], t));
        let r = if held { app.release(&mut m, &id, &c, t) } else { app.redisplay(&mut m, &id, &c, t) };
        assert_eq!((&r["result"], &r["decision"]), (&json!("refused"), &json!("REJECT")), "{r}");
        assert_eq!((r["tampering"] == true, r["proposal"].is_string()), (!shared, !shared), "{r}");
        // Its report says the same (§7.1).
        let report: Value = serde_json::from_str(r["report"]["default"].as_str().unwrap()).unwrap();
        assert_eq!(report["findings"].as_array().unwrap().iter().any(|f| f["tampering"] == true), !shared, "{report}");
        if shared {
            assert_eq!(r["findings"], json!([aegis_jni::describe::CHANGE_USED_BY_ANOTHER]), "{r}");
        }
        // The same when the wallet's file is scanned again.
        let s = app.check(&first, &c, t, None);
        assert_eq!((&s["decision"], s["tampering"] == true), (&json!("REJECT"), !shared), "{s}");
        // 30,000 to the payee and a fee of 1,500; the change is not leaving.
        let (role, debit) = if shared { ("used_change", 31_500) } else { ("unknown", 60_000) };
        assert_eq!((&s["outputs"][1]["role"], &s["debit"]), (&json!(role), &json!(debit)), "{s}");
        // A wrong amount in the same file still blames the computer.
        let typed = aegis_check::rules::Intended { payee: if held { "Bob" } else { "Alice" }.into(), amount: 1, script: None };
        let s = app.check(&first, &c, t, Some(typed));
        assert_eq!((&s["decision"], &s["tampering"]), (&json!("REJECT"), &json!(true)), "{s}");
        if shared {
            let f = s["findings"].as_array().unwrap();
            assert_eq!((f.len(), &f[0]), (2, &json!(aegis_jni::describe::CHANGE_USED_BY_ANOTHER)), "{s}");
        }
        // Another payment, never approved, gets no such excuse.
        let s = app.check(&one_coin(1, 0, 1), &c, t, None);
        assert_eq!((&s["decision"], &s["tampering"]), (&json!("REJECT"), &json!(true)), "{s}");
        // Key data for another change address is shown, also when shared.
        let h = hex(&first);
        let (right, wrong) = (hex(&origin(1, 0)), hex(&origin(1, 7)));
        let at = h.rfind(&right).unwrap();
        let altered = unhex(&format!("{}{wrong}{}", &h[..at], &h[at + right.len()..])).unwrap();
        let s = app.check(&altered, &c, t, None);
        assert_eq!((&s["decision"], s["findings"].to_string().contains("does not match your account")), (&json!("REJECT"), shared), "{s}");
        // The shared address does not explain wrong key data (#686, F-09).
        assert_eq!(s["tampering"], true, "{s}");
        let report: Value = serde_json::from_str(s["report"]["default"].as_str().unwrap()).unwrap();
        assert!(report["findings"].as_array().unwrap().iter().any(|f| f["tampering"] == true), "{report}");
        // A cap between the two is not reported as exceeded, one below both is.
        // The second payment, 31,500 with its fee, counts for the day and the month.
        for (kind, text, between, below) in [
            ("payment_cap", "per-payment cap", 40_000, 31_499),
            ("day_cap", "your daily cap", 70_000, 62_999),
            ("month_cap", "your 30-day cap", 70_000, 62_999),
        ] {
            for (cap, over) in [(between, !shared), (below, true)] {
                let set = parse_setting(&format!(r#"{{"kind": "{kind}", "value": {cap}}}"#)).unwrap();
                assert_eq!(app.set_rule(&mut m, set, t, t)["result"], "ok");
                let s = app.check(&first, &c, t, None);
                assert_eq!(s["findings"].to_string().contains(text), over, "{kind} {cap} {s}");
            }
        }
    }
}

/// With a shared change address the page counts the change as the owner's in the
/// caps. The report names the same caps with the same amounts. The payment pays
/// 30,000 and the coin holds 60,000 sats.
#[test]
fn the_report_of_a_shared_change_address_counts_caps_as_the_page_does() {
    for (cap, exceeded) in [(40_000u64, false), (31_000, true)] {
        let (mut app, mut m) = enrolled();
        let first = one_coin_to(ALICE_SCRIPT, 0, 0, 0);
        assert_eq!(app.confirm(&mut m, &first, &chain(NOW), NOW, None)["result"], "show");
        assert_eq!(app.confirm(&mut m, &one_coin(1, 0, 0), &chain(NOW + 600), NOW + 600, None)["result"], "show");
        let t = NOW + 7200;
        let set = parse_setting(&json!({"kind": "payment_cap", "value": cap}).to_string()).unwrap();
        assert_eq!(app.set_rule(&mut m, set, t, t)["result"], "ok");
        let mut c = chain(t);
        c.block = Some(([7; 32], t));
        c.chain.used.push(unhex(C0.1).unwrap());
        c.highest_used.internal = Some(0);
        let v = app.check(&first, &c, t, None);
        assert_eq!((&v["shared_change"], &v["debit"]), (&json!(true), &json!(31_500)), "{v}");
        assert_eq!(v["findings"].as_array().unwrap().len(), 1 + usize::from(exceeded), "{v}");
        let report: Value = serde_json::from_str(v["report"]["default"].as_str().unwrap()).unwrap();
        let caps: Vec<_> = report["findings"].as_array().unwrap().iter().filter(|f| f["rule"] == "payment_cap_exceeded").collect();
        assert_eq!(caps.len(), usize::from(exceeded), "{report}");
        if let [f] = caps[..] {
            assert_eq!((&f["expected"], &f["actual"]), (&json!(cap), &json!(31_500)));
        }
    }
}

/// Sharing explains a refusal only once the address is used on chain. Here the
/// owner turned the change window down, and the address is out of reach.
#[test]
fn a_shared_change_address_that_is_not_used_explains_nothing() {
    let (mut app, mut m) = enrolled();
    let first = one_coin(0, 0, 0);
    let r = app.confirm(&mut m, &first, &chain(NOW), NOW, None);
    assert_eq!(r["result"], "show", "{r}");
    assert_eq!(app.confirm(&mut m, &one_coin(1, 0, 0), &chain(NOW), NOW, None)["result"], "show");
    let window = parse_setting(r#"{"kind": "window", "chain": "internal", "value": 0}"#).unwrap();
    assert_eq!(app.set_rule(&mut m, window, NOW, NOW)["result"], "ok");
    let r = app.redisplay(&mut m, r["txid"].as_str().unwrap(), &chain(NOW), NOW);
    assert_eq!((&r["decision"], &r["shared_change"]), (&json!("REJECT"), &Value::Null), "{r}");
    assert_eq!(r["tampering"], true, "{r}");
}

// ---------------------------------------------- The phone's running timer (#631)

/// When the clock was set back to: the last honest sync, 26 hours before NOW.
const BACK: u64 = NOW - 26 * 3600;

/// [`enrolled`] as the app opens it, 40 days after the phone started.
fn phone() -> (App, Mem) {
    let (_, mut m) = enrolled();
    let mut app = started(&m, 0);
    app.tick(40 * DAY);
    assert_eq!(app.observe_chain(&mut m, &chain(BACK), BACK)["result"], "ok");
    (app, m)
}

/// The app starts again, `uptime` seconds after the phone did.
fn started(m: &Mem, uptime: u64) -> App {
    let (c, _, l) = m.last();
    App::open_at(Some(c), Some(l), uptime, "one").unwrap()
}

fn setting(s: &str) -> aegis_check::state::Setting {
    parse_setting(s).unwrap()
}

/// A waiting payment to Bob, who was added at the same moment.
fn waiting(app: &mut App, m: &mut Mem, at: u64) -> String {
    assert_eq!(app.add_payee(m, "Bob", BOB, Method::Scanned, DAY, at, at - 3600, UNUSED)["result"], "ok");
    let r = app.confirm(m, &wallet_psbt(BOB_SCRIPT, 50_000, 151).0, &chain(at), at, None);
    assert_eq!(r["result"], "held", "{r}");
    r["txid"].as_str().unwrap().to_string()
}

/// The clock set back and a server that hides the newest blocks date a payee
/// and a hold a day in the past. Both still wait a day on the timer.
#[test]
fn a_wait_lasts_a_day_whatever_the_clock_says() {
    let (mut app, mut m) = phone();
    let txid = waiting(&mut app, &mut m, BACK);
    // Ten minutes later the clock and the server are right again.
    let t = NOW + 600;
    app.tick(40 * DAY + 600);
    let s = app.check(&wallet_psbt(BOB_SCRIPT, 40_000, 152).0, &chain(t), t, None);
    assert_eq!(s["decision"], "WAIT", "{s}");
    let r = app.release(&mut m, &txid, &chain(t), t);
    // The timer has 600 s. The chain's median time is an hour behind, which must not show.
    let end = t + DAY - 600;
    assert_eq!((&r["result"], &r["release_at"]), (&json!("too_early"), &json!(end)), "{r}");
    let v = app.view(t, t - 3600);
    let a = &v["approvals"][0];
    assert_eq!((&a["release_at"], &a["waited"], &a["left"]), (&json!(end), &json!(600), &json!(DAY - 600)));
    assert_eq!(v["payees"][1]["addresses"][0]["cooling_until"], end);
    assert_eq!(v["timer"], "wait");
    // The last second.
    let t = NOW + 2 * DAY;
    app.tick(41 * DAY - 1);
    assert_eq!(app.release(&mut m, &txid, &chain(t), t)["result"], "too_early");
    app.tick(41 * DAY);
    let r = app.release(&mut m, &txid, &chain(t), t);
    assert_eq!(r["result"], "show", "{r}");
}

/// The end shown is the real one also when the last sync is old. Switched off
/// for eight hours, the phone has one hour of the hold behind it after nine.
#[test]
fn an_old_sync_does_not_make_the_shown_end_too_early() {
    let (mut app, mut m) = phone();
    let id = waiting(&mut app, &mut m, NOW);
    assert_eq!(app.set_rule(&mut m, setting(r#"{"kind": "fee_cap", "value": 60000}"#), NOW, NOW)["result"], "ok");
    app.tick(40 * DAY + 3600);
    assert_eq!(app.save_timer(&mut m)["result"], "ok");
    let mut app = started(&m, 0);
    let end = NOW + 32 * 3600;
    let synced = NOW - 3600; // the median time past of the sync at Confirm
    for up in [0, 20 * 3600, 23 * 3600 - 1] {
        app.tick(up);
        let now = NOW + 9 * 3600 + up;
        let v = app.view(now, synced);
        assert_eq!(v["approvals"][0]["release_at"], end, "{up}");
        assert_eq!(v["payees"][1]["addresses"][0]["cooling_until"], end, "{up}");
        assert_eq!(v["pending"][0]["at"], end, "{up}");
        // The same in the summaries and answers, right after a sync.
        let c = chain(now);
        assert_eq!(app.check(&wallet_psbt(BOB_SCRIPT, 40_000, 152).0, &c, now, None)["release_time"], end, "{up}");
        assert_eq!(app.review(&id, &c, now)["release_at"], end, "{up}");
        let r = app.release(&mut m, &id, &c, now);
        assert_eq!((&r["result"], &r["release_at"]), (&json!("too_early"), &json!(end)), "{up}");
        let r = app.confirm(&mut m, &wallet_psbt(BOB_SCRIPT, 50_000, 151).0, &c, now, None);
        assert_eq!((&r["result"], &r["release_at"]), (&json!("held"), &json!(end)), "{up}");
    }
    // Over: the stored end stands, and does not move on with the clock.
    app.tick(23 * 3600);
    let v = app.view(end + 5, synced);
    assert_eq!(v["approvals"][0]["release_at"], NOW + DAY);
    // Neither a hold that nobody releases nor a loosening that waits only for
    // the chain needs the count saved every hour.
    assert_eq!(v["pending"].as_array().unwrap().len(), 1);
    assert_eq!((&v["approvals"][0]["status"], &v["timer"]), (&json!("held"), &json!("month")));
}

/// A payment that the trick dates 29 days back, now deep in a block, still
/// counts for the month, and for a day it is named as an earlier payment.
#[test]
fn a_settled_payment_is_neither_forgotten_nor_left_out_early() {
    let (_, mut m) = enrolled();
    let mut app = started(&m, 0);
    app.tick(40 * DAY);
    let old = NOW - 29 * DAY + 3600;
    assert_eq!(app.set_rule(&mut m, setting(r#"{"kind": "month_cap", "value": 55000}"#), old, old)["result"], "ok");
    let r = app.confirm(&mut m, &one_coin(0, 0, 150), &chain(old), old, None);
    assert_eq!(r["result"], "show", "{r}");
    let id = r["txid"].as_str().unwrap();
    let coin = OutPoint { txid: wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).2.txid(), vout: 0 };
    let next = one_coin(1, 1, 150);
    observe(&mut app, &mut m, &coin, id, NOW);
    let line = json!([{"name": "Alice", "sats": 30_000, "confirmed_at": old}]);
    for (up, earlier) in [(41 * DAY - 1, line), (41 * DAY, json!([]))] {
        app.tick(up);
        let s = app.check(&next, &chain(NOW), NOW, None);
        assert_eq!((&s["decision"], &s["earlier"]), (&json!("WAIT"), &earlier), "{s}");
    }
    // By its date the month is over. By the timer two days have passed.
    app.tick(42 * DAY);
    let t = NOW + 2 * DAY;
    observe(&mut app, &mut m, &coin, id, t);
    assert_eq!(app.check(&next, &chain(t), t, None)["decision"], "WAIT");
}

/// The age of a sync runs on the timer too (§5.5). A clock set back, one that
/// was ahead at the sync, or a restart cannot make an old one look new.
#[test]
fn an_old_sync_never_passes_for_a_new_one() {
    let (mut app, mut m) = phone();
    let r = app.confirm(&mut m, &wallet_psbt(ALICE_SCRIPT, 50_000, 0).0, &chain(NOW), NOW, None);
    assert_eq!(r["result"], "show", "{r}");
    let id = r["txid"].as_str().unwrap();
    let began = 40 * DAY;
    let from = |boot: &str, date: u64, began: Option<u64>| {
        let mut v: Value = serde_json::from_str(&chain_json(date, "[]", "[]", "[]")).unwrap();
        if let Some(b) = began {
            v["began"] = json!({"boot": boot, "uptime": b});
        }
        v.to_string()
    };
    let raw = |date, began| from("one", date, began);
    let shows = |app: &mut App, m: &mut Mem, raw: &str, now: u64| {
        let c = app.chain(raw, now).unwrap();
        app.redisplay(m, id, &c, now)["result"] == "show"
    };
    // An honest clock: 24 hours are allowed.
    app.tick(began + DAY);
    assert!(shows(&mut app, &mut m, &raw(NOW, Some(began)), NOW + DAY));
    app.tick(began + DAY + 1);
    // Set back to the sync, and ahead by three hours at the sync.
    assert!(!shows(&mut app, &mut m, &raw(NOW, Some(began)), NOW));
    assert!(!shows(&mut app, &mut m, &raw(NOW + 3 * 3600, Some(began)), NOW + DAY + 1));
    // The phone clock still counts, and a snapshot must say when it began.
    let new = Some(began + DAY + 1);
    assert!(shows(&mut app, &mut m, &raw(NOW, new), NOW + DAY));
    assert!(!shows(&mut app, &mut m, &raw(NOW, new), NOW + DAY + 1));
    assert!(!shows(&mut app, &mut m, &raw(NOW, None), NOW));
    assert!(!shows(&mut app, &mut m, &raw(NOW, Some(began + DAY + 2)), NOW));
    // The process alone starts again, then the phone: for how long it was off is not known.
    let (c, _, l) = m.last();
    let (c, l) = (c.clone(), l.clone());
    let again = |boot: &str| App::open_at(Some(&c), Some(&l), began + DAY + 1, boot).unwrap();
    assert!(shows(&mut again("one"), &mut m, &raw(NOW, new), NOW));
    let mut app = again("two");
    assert!(!shows(&mut app, &mut m, &raw(NOW, new), NOW));
    // Two starts that are not known are not the same one.
    assert!(!shows(&mut again(""), &mut m, &from("", NOW, new), NOW));
    // Data that no check may use gets no date from its age.
    let mut v: Value = serde_json::from_str(&raw(NOW, new)).unwrap();
    let account = aegis_jni::codec::account_tag(app.enroll.as_ref().unwrap());
    v["origin"] = json!({"account": account, "window": {"external": 0, "internal": 0}});
    v["unconfirmed"] = json!([]);
    assert_eq!(again("one").chain(&v.to_string(), NOW).unwrap().chain.synced_at, 0);
    // Its history still serves, and the Receive screen warns without a date.
    let c = app.receive_chain(&raw(NOW, new), NOW).unwrap();
    let r = app.receive(&mut m, c.as_ref(), NOW);
    assert_eq!((&r["synced_at"], &r["sync_note"]), (&Value::Null, &json!(aegis_jni::describe::DAY_OLD_SYNC)), "{r}");
}

/// The timer alone ends no wait either.
#[test]
fn the_clocks_still_decide_after_a_day_on_the_timer() {
    let (mut app, mut m) = phone();
    let txid = waiting(&mut app, &mut m, NOW);
    app.tick(60 * DAY);
    let t = NOW + DAY; // on the phone clock; the chain is an hour behind
    let r = app.release(&mut m, &txid, &chain(t), t);
    assert_eq!((&r["result"], &r["release_at"]), (&json!("too_early"), &json!(NOW + DAY)), "{r}");
}

/// The same trick with the wallet's limits: a payment of ten minutes ago must
/// not count for yesterday or for last month.
#[test]
fn a_limit_counts_a_payment_for_its_whole_period() {
    for (kind, period) in [("day_cap", DAY), ("month_cap", 30 * DAY)] {
        let (mut app, mut m) = phone();
        let cap = setting(&format!(r#"{{"kind": "{kind}", "value": 55000}}"#));
        assert_eq!(app.set_rule(&mut m, cap, BACK, BACK)["result"], "ok");
        let r = app.confirm(&mut m, &wallet_psbt(ALICE_SCRIPT, 50_000, 151).0, &chain(BACK), BACK, None);
        assert_eq!(r["result"], "show", "{r}");
        assert_eq!(app.view(BACK, BACK)["timer"], "wait");
        let next = wallet_psbt(ALICE_SCRIPT, 5_000, 152).0;
        // The clocks passed the period long ago.
        let t = NOW + 40 * DAY;
        app.tick(40 * DAY + period - 1);
        let s = app.check(&next, &chain(t), t, None);
        assert_eq!(s["decision"], "WAIT", "{kind}: {s}");
        app.tick(40 * DAY + period);
        let s = app.check(&next, &chain(t), t, None);
        assert_eq!(s["decision"], "MATCH", "{kind}: {s}");
        let timer = if period == DAY { json!("month") } else { Value::Null };
        assert_eq!(app.view(t, t)["timer"], timer);
    }
}

/// The same trick with a loosened rule. One that has not waited holds back a
/// later one, so what the app has in force is always the stored config with
/// its first loosenings applied, and no unlock is asked for at a Cancel.
#[test]
fn a_loosening_waits_a_day_on_the_timer() {
    let (mut app, mut m) = phone();
    let set = |app: &mut App, m: &mut Mem, s: &str, t: u64| assert_eq!(app.set_rule(m, setting(s), t, t)["result"], "ok");
    set(&mut app, &mut m, r#"{"kind": "payment_cap", "value": 40000}"#, BACK);
    // Due first on the clocks, and asked for last.
    app.tick(40 * DAY + 100);
    set(&mut app, &mut m, r#"{"kind": "fee_rate_cap", "value": 80}"#, BACK);
    app.tick(40 * DAY + 200);
    set(&mut app, &mut m, r#"{"kind": "fee_cap", "value": 60000}"#, BACK + 60);
    let caps = |app: &App, t: u64| {
        let r = &app.view(t, t)["rules"];
        (r["fee_rate_cap"].as_u64().unwrap(), r["fee_cap"].as_u64().unwrap())
    };
    let before = caps(&app, BACK);
    let t = NOW + 600;
    assert_eq!(caps(&app, t), before);
    let v = app.view(t, t);
    assert_eq!(v["pending"][0]["at"], t + DAY - 100);
    assert_eq!(v["pending"][1]["at"], t + DAY);
    app.tick(41 * DAY + 100);
    assert_eq!(caps(&app, t), (80, before.1));
    let mut noauth = Mem::default();
    let t = NOW + DAY;
    let h = app.confirm(&mut noauth, &wallet_psbt(ALICE_SCRIPT, 50_000, 153).0, &chain(t), t, None);
    assert_eq!(h["result"], "held", "{h}");
    app.tick(41 * DAY + 200);
    assert_eq!(caps(&app, t), (80, 60_000));
    let c = app.cancel(&mut noauth, h["txid"].as_str().unwrap(), t);
    assert_eq!(c["result"], "ok", "{c}");
    let app = started(&noauth, 41 * DAY + 300);
    assert_eq!(caps(&app, t), (80, 60_000));
}

/// Two loosenings with their clock dates the other way round: the clocks have
/// passed the first date, but its day on the timer has not passed.
#[test]
fn loosenings_take_effect_in_the_order_of_their_dates() {
    let (mut app, mut m) = phone();
    assert_eq!(app.set_rule(&mut m, setting(r#"{"kind": "fee_rate_cap", "value": 80}"#), BACK + 60, BACK + 60)["result"], "ok");
    app.tick(40 * DAY + 3600);
    assert_eq!(app.set_rule(&mut m, setting(r#"{"kind": "fee_cap", "value": 60000}"#), BACK, BACK)["result"], "ok");
    app.tick(41 * DAY);
    let t = NOW + DAY;
    let v = app.view(t, t);
    assert_eq!(v["rules"]["fee_rate_cap"], 50, "it waits for the one due before it");
    assert!(v["pending"].as_array().unwrap().iter().all(|p| p["at"] == t + 3600), "{v}");
    app.tick(41 * DAY + 3600);
    let v = app.view(t, t);
    assert_eq!((&v["rules"]["fee_rate_cap"], &v["rules"]["fee_cap"]), (&json!(80), &json!(60_000)));
}

/// A restart, time switched off and a save that failed lose time. None adds any.
#[test]
fn a_restart_only_lengthens_a_wait() {
    let (mut app, mut m) = phone();
    let txid = waiting(&mut app, &mut m, NOW);
    app.tick(40 * DAY + 10 * 3600);
    let r = app.save_timer(&mut Mem { fail: true, ..Mem::default() });
    assert_eq!(r["result"], "error", "{r}");
    // Saving it needs no unlock.
    let writes = m.writes.len();
    m.auth = false;
    assert_eq!(app.save_timer(&mut m), json!({"result": "ok", "saved": true}));
    assert_eq!(m.writes.len(), writes + 1);
    // Half an hour that is never saved, then switched off for three days.
    app.tick(40 * DAY + 10 * 3600 + 1800);
    let t = NOW + 4 * DAY;
    let mut app = started(&m, 60);
    let left = DAY - 10 * 3600 - 60;
    assert_eq!(app.view(t, t)["approvals"][0]["left"], left);
    // A reading that jumps back within one run is an error, and adds nothing.
    app.tick(30);
    app.tick(60);
    app.tick(59 + left);
    assert_eq!(app.release(&mut m, &txid, &chain(t), t)["result"], "too_early");
    app.tick(60 + left);
    assert_eq!(app.release(&mut m, &txid, &chain(t), t)["result"], "show");
}

/// Cancel and Confirm again, or remove and add again, start a new wait.
#[test]
fn a_new_record_of_the_same_thing_waits_anew() {
    let (mut app, mut m) = phone();
    app.set_rule(&mut m, setting(r#"{"kind": "payment_cap", "value": 40000}"#), BACK, BACK);
    let psbt = wallet_psbt(ALICE_SCRIPT, 50_000, 151).0;
    let id = app.confirm(&mut m, &psbt, &chain(BACK), BACK, None)["txid"].as_str().unwrap().to_string();
    app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY, BACK, BACK - 3600, UNUSED);
    app.tick(42 * DAY);
    assert_eq!(app.cancel(&mut m, &id, BACK)["result"], "ok");
    assert_eq!(app.remove_payee(&mut m, "Bob", BACK)["result"], "ok");
    assert_eq!(app.confirm(&mut m, &psbt, &chain(BACK), BACK, None)["result"], "held");
    app.add_payee(&mut m, "Bob", BOB, Method::Scanned, DAY, BACK, BACK - 3600, UNUSED);
    let t = NOW + 600;
    assert_eq!(app.release(&mut m, &id, &chain(t), t)["result"], "too_early");
    assert_eq!(app.check(&wallet_psbt(BOB_SCRIPT, 30_000, 152).0, &chain(t), t, None)["decision"], "WAIT");
}

/// A ledger from before the timer: every record waits its length once more,
/// and nothing else changes.
#[test]
fn records_from_before_the_timer_wait_once_more() {
    let (mut app, mut m) = enrolled();
    let txid = waiting(&mut app, &mut m, NOW - 2 * DAY);
    assert_eq!(ledger_timer(&m.last().2).unwrap(), None);
    // The phone has been on for weeks: none of that counts, however long ago it began.
    let mut app = started(&m, 40 * DAY);
    assert_eq!(app.view(NOW, NOW)["approvals"][0]["left"], DAY);
    app.tick(41 * DAY - 1);
    assert_eq!(app.release(&mut m, &txid, &chain(NOW), NOW)["result"], "too_early");
    app.tick(41 * DAY);
    assert_eq!(app.release(&mut m, &txid, &chain(NOW), NOW)["result"], "show");
}

#[test]
fn the_timer_is_stored_whole_and_read_strictly() {
    let (mut app, mut m) = phone();
    waiting(&mut app, &mut m, NOW);
    assert_eq!(app.set_rule(&mut m, setting(r#"{"kind": "fee_cap", "value": 60000}"#), NOW, NOW)["result"], "ok");
    let ledger = &m.last().2;
    let stored = ledger_timer(ledger).unwrap();
    assert_eq!(stored, app.state.timer);
    let timer = stored.unwrap();
    assert_eq!((timer.payees.len(), timer.approvals.len(), timer.loosenings.len()), (2, 1, 1));
    // A mark later than the count would never have waited.
    for (key, value) in [("count", json!(5)), ("uptime", json!(-1)), ("payees", json!([{"script": "00"}])), ("loosenings", Value::Null)] {
        let mut v: Value = serde_json::from_slice(ledger).unwrap();
        v["timer"][key] = value;
        assert!(ledger_timer(v.to_string().as_bytes()).is_err(), "{key}");
        assert!(App::open_at(Some(&m.last().0), Some(v.to_string().as_bytes()), 1, "one").is_err(), "{key}");
    }
}

/// F-15 of #686: an amount that only the wallet claims (a Taproot input with
/// nothing but `WITNESS_UTXO`) is marked, so that the screen can say so.
#[test]
fn an_amount_that_only_the_wallet_claims_is_marked() {
    let verified = |v: &Value| v["inputs"].as_array().unwrap().iter().map(|i| (i["sats"].as_u64(), i["verified"].as_bool())).collect::<Vec<_>>();
    let (app, _) = enrolled();
    let v = app.check(&wallet_psbt_with(ALICE_SCRIPT, 50_000, 0, true, 0).0, &chain(NOW), NOW, None);
    assert_eq!(verified(&v), [(Some(60_000), Some(true)), (Some(40_000), Some(true))], "{v}");

    let mut app = App::open(None, None).unwrap();
    assert_eq!(app.enroll(&mut Mem::authed(), TR_DESCRIPTOR, Network::Mainnet, NOW)["result"], "ok");
    let unsigned = Tx {
        version: 2,
        inputs: vec![TxIn { prevout: OutPoint { txid: [7; 32], vout: 0 }, script_sig: vec![], sequence: 0xffff_fffd, witness: vec![] }],
        outputs: vec![TxOut { value: 90_000, script: unhex(ALICE_SCRIPT).unwrap() }],
        locktime: 0,
    };
    let mut wu = Vec::new();
    tx::write_txout(&mut wu, &TxOut { value: 100_000, script: address_script(Network::Mainnet, TR_RECEIVE0).unwrap() });
    let mut psbt = b"psbt\xff".to_vec();
    for (k, v) in [([0x00], unsigned.serialize_no_witness()), ([0x01], wu)] {
        tx::write_var_bytes(&mut psbt, &k);
        tx::write_var_bytes(&mut psbt, &v);
        psbt.push(0);
    }
    psbt.push(0);
    let v = app.check(&psbt, &chain(NOW), NOW, None);
    assert_eq!(verified(&v), [(Some(100_000), Some(false))], "{v}");
    assert_eq!(v["fee"], 10_000, "{v}");
}
