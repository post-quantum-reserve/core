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
use aegis_jni::codec::{config_decode, hex, ledger_decode, txid_display, unhex};
use aegis_check::address::Network;
use serde_json::Value;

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
    if a.status != aegis_check::state::Status::Released || a.voided || a.mined {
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
            TxOut { value: 100_000 - pay - 2_081, script: unhex(C0.1).unwrap() },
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
    let (k, v) = bip32(C0.0, 1, 0);
    rec(&mut out, &[&[0x02u8][..], &k[1..]].concat(), &v);
    out.push(0);
    (out, unsigned, funding)
}

fn chain(now: u64) -> aegis_jni::codec::ChainInput {
    chain_with(now, "[]", "[]", "[]")
}

/// `utxos`, `txs` and `spends` are JSON arrays as the chain file carries them.
fn chain_with(now: u64, utxos: &str, txs: &str, spends: &str) -> aegis_jni::codec::ChainInput {
    aegis_jni::codec::chain_parse(&format!(
        r#"{{"tip": 200, "mtp": {mtp}, "synced_at": {now},
            "highest_used": {{"external": 1, "internal": null}},
            "used": ["{r0}", "{r1}"], "utxos": {utxos}, "confirmations": [], "txs": {txs},
            "spends": {spends}}}"#,
        mtp = now - 3600,
        r0 = R0.1,
        r1 = R1.1,
    ))
    .unwrap()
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
    let v = app2.view(NOW);
    assert_eq!(v["approvals"][0]["status"], "released");
    assert_eq!(v["approvals"][0]["debit"], 52_081);
    assert_eq!(v["approvals"][0]["signable"], true);
    let txid = v["approvals"][0]["txid"].as_str().unwrap().to_string();
    assert_eq!(stored_relay(&app2, &txid), Some(relay.clone()));
    // An unsigned PSBT back from the signer is not a signed transaction.
    let c = app2.check_signed(&txid, &relay);
    assert_ne!(c["decision"], "MATCH", "{c}");
    assert!(c["tx"].is_null());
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
    let v = app.view(NOW);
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
    assert!(app.view(NOW + 60)["approvals"].as_array().unwrap().is_empty());
    assert!(m.writes.iter().all(|w| !w.1));

    // Confirmed again later, it waits from the payee's enrollment, not longer.
    let r = app.confirm(&mut m, &psbt, &chain(NOW + 3600), NOW + 3600, None);
    assert_eq!(r["release_at"], NOW + DAY);
    // After a restart, at the release time on the phone clock, the chain's
    // median time past (an hour behind in this fixture) still holds it.
    let mut app = reopen(&m);
    let r = app.release(&mut m, &txid, &chain(NOW + DAY), NOW + DAY);
    assert_eq!(r["result"], "refused", "{r}");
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
    assert_eq!(r["result"], "refused", "{r}");
    let r = app.release(&mut m, &txid, &chain(NOW + DAY + 3600), NOW + DAY + 3600);
    assert_eq!(r["result"], "show", "{r}");
}

#[test]
fn a_loosening_waits_a_day_and_settling_it_is_not_an_owner_write() {
    let (mut app, mut m) = enrolled();
    let r = app.set_rule(&mut m, parse_setting(r#"{"kind": "fee_rate_cap", "value": 80}"#).unwrap(), NOW, NOW - 3600);
    assert_eq!(r["effective_at"], NOW + DAY, "{r}");
    assert_eq!(app.view(NOW)["rules"]["fee_rate_cap"], 50);
    assert_eq!(app.view(NOW + DAY)["rules"]["fee_rate_cap"], 80);
    // Two days on, a confirm (no authentication) must still be able to write:
    // the settled loosening is not a config change.
    let (psbt, _) = wallet_psbt(ALICE_SCRIPT, 50_000, 153);
    let mut m = Mem::default();
    let t = NOW + 2 * DAY;
    let r = app.confirm(&mut m, &psbt, &chain(t), t, None);
    assert_eq!(r["result"], "show", "{r}");
    let cfg = config_decode(&m.last().0).unwrap();
    assert_eq!(cfg.pending.len(), 1, "the stored config keeps its unsettled form");
    assert_eq!(reopen(&m).view(t)["rules"]["fee_rate_cap"], 80);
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
    let (_, _, l) = ledger_decode(&m.last().2).unwrap();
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
    for which in [0, 1] {
        let mut docs: [Value; 2] = [serde_json::from_slice(c).unwrap(), serde_json::from_slice(l).unwrap()];
        docs[which]["v"] = Value::from(2);
        let [cv, lv] = docs.map(|d| d.to_string());
        assert!(App::open(Some(cv.as_bytes()), Some(lv.as_bytes())).is_err(), "v2 in document {which}");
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
    assert_eq!(app.view(later)["approvals"][0]["status"], "held");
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
    assert_eq!(app.view(NOW + 600)["approvals"][0]["voided"], true);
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
    assert!(app.view(NOW)["approvals"].as_array().unwrap().is_empty());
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
    assert_eq!(blocked.view(NOW)["approvals"][0]["cancel_only"], true);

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
    assert_eq!(reopen(&writes).view(NOW)["approvals"][0]["signable"], true);

    let (_, held, _, id) = instructed_hold();
    let mut app = reopen(&held);
    let t = NOW + DAY + 3600;
    let mut sink = Mem {
        fail: true,
        ..Mem::default()
    };
    assert_eq!(app.release(&mut sink, &id, &chain(t), t)["result"], "error");
    assert_eq!(app.view(t)["approvals"][0]["status"], "held");
    assert!(stored_relay(&app, &id).is_none());
    sink.fail = false;
    let result = app.release(&mut sink, &id, &chain(t), t);
    assert_eq!(result["result"], "show");
    assert_eq!(sink.writes.len(), 1);
    let restored = reopen(&sink);
    assert_eq!(restored.view(t)["approvals"][0]["signable"], true);
    assert_eq!(restored.state.approvals.len(), 1);
    assert_eq!(
        hex(&stored_relay(&restored, &id).unwrap()),
        result["relay_psbt"]
    );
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
    assert_eq!(app.check_signed(&id, &tx)["decision"], "HOLD");
    assert_eq!(app.release(&mut disk, &id, &chain(t), t)["result"], "show");
    let restored = reopen(&disk);
    let good = restored.check_signed(&id, &tx);
    assert_eq!(good["decision"], "MATCH", "{good}");
    assert_eq!(good["tx"], hex(&tx));
    assert_eq!(good["tampering"], false);
    *tx.last_mut().unwrap() ^= 1; // different locktime
    let changed = restored.check_signed(&id, &tx);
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
    let (first, unsigned) = wallet_psbt(ALICE_SCRIPT, 50_000, 151);
    assert_eq!(app.confirm(&mut m, &first, &chain(NOW), NOW, None)["result"], "show");
    // A second payment from the same coins reuses the change script the
    // first approval reserved: without spends, it is refused.
    let (second, _) = wallet_psbt(ALICE_SCRIPT, 5_000, 152);
    assert_eq!(app.check(&second, &chain(NOW + 60), NOW + 60, None)["decision"], "REJECT");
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
    assert!(app.view(NOW + 60)["approvals"][0]["voided"] == false, "check changed nothing");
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
    assert!(app.view(NOW)["approvals"].as_array().unwrap().is_empty());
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
    assert!(reopened.view(NOW + 60)["approvals"]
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
    assert!(reopened.view(NOW + 120)["approvals"]
        .as_array()
        .unwrap()
        .iter()
        .all(|a| a["status"] != "held"));
    // Before enrollment there is nothing to record.
    let mut fresh = App::open(None, None).unwrap();
    assert_eq!(fresh.observe_chain(&mut Mem::default(), &newer, NOW)["result"], "ok");
}
