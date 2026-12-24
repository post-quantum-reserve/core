//! The app's Trezor sessions through the bridge's Rust layer (§3.4), against
//! device messages written by hand in `aegis-trezor`'s test support.
//!
//! The account is the BIP 39 "abandon … about" seed's first testnet account.
//! Its key and first receive address were worked out from the words with a
//! separate BIP 32 and BIP 173 script, not taken from this
//! code.

#[path = "../../aegis-trezor/tests/support/mod.rs"]
mod support;

use aegis_check::address::Network;
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::rules::ScriptKind;
use aegis_check::address::address;
use aegis_check::psbt::{decode, DecodeResult};
use aegis_check::relay;
use aegis_check::state::Method;
use aegis_check::tx::Tx;
use aegis_jni::app::{App, Sink};
use aegis_jni::codec::{chain_parse, hex as to_hex, txid_display, ChainInput};
use aegis_jni::trezor::Trezor;
use aegis_trezor::Session;
use serde_json::{json, Value};
use support::{encode, fields, healthy, hex, messages, packets, public_key, set, H, V};

const NOW: u64 = 1_800_000_000;
const TPUB: &str = "tpubDC8msFGeGuwnKG9Upg7DM2b4DaRqg3CUZa5g8v2SRQ6K4NSkxUgd7HsL2XVWbVm39yBA4LAxysQAm397zwQSQoQgewGiYZqrA9DsP4zbQ1M";
/// m/84'/1'/0'/0/0 on regtest: witness program d0c4a3ef09e997b6e99e397e518fe3e41a118ca1.
const FIRST: &str = "bcrt1q6rz28mcfaxtmd6v789l9rrlrusdprr9pz3cppk";
const FIRST_GROUPED: &str = "bcrt 1q6r z28m cfax tmd6 v789 l9rr lrus dprr 9pz3 cppk";

#[derive(Default)]
struct Mem {
    auth: bool,
    writes: usize,
}

impl Sink for Mem {
    fn write(&mut self, _: &[u8], changed: bool, _: &[u8]) -> Result<(), String> {
        if changed && !self.auth {
            return Err("needs authentication".into());
        }
        self.writes += 1;
        Ok(())
    }
}

fn account() -> Enrollment {
    Enrollment {
        kind: ScriptKind::P2wpkh,
        xpub: Xpub::parse(TPUB).unwrap(),
        fingerprint: [0x73, 0xc5, 0xda, 0x0a],
        account_path: vec![84 + H, 1 + H, H],
    }
}

/// The message types a step sends, with their bodies.
fn sent(step: &Value) -> Vec<(u16, Vec<u8>)> {
    assert_eq!(step["result"], "ok", "{step}");
    let ps: Vec<[u8; 64]> = step["send"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| hex(p.as_str().unwrap()).try_into().unwrap())
        .collect();
    messages(&ps)
}

fn kinds(step: &Value) -> Vec<&str> {
    step["events"].as_array().unwrap().iter().map(|e| e["type"].as_str().unwrap()).collect()
}

fn give(t: &mut Trezor, kind: u16, body: &[u8]) -> Value {
    packets(kind, body).iter().map(|p| t.receive(p)).last().unwrap()
}

/// Up to the address comparison, on a device with these features.
fn compare(t: &mut Trezor, features: &[(u64, V)]) {
    let s = t.enroll(Network::Regtest, "p2wpkh", 0);
    assert_eq!((sent(&s), &s["limited"]), (vec![(0, vec![])], &Value::Bool(true)));
    let s = give(t, 17, &encode(features));
    assert_eq!((sent(&s)[0].0, kinds(&s), &s["limited"]), (11, vec!["connected"], &Value::Bool(false)));
    let s = give(t, 12, &encode(&public_key(&account())));
    assert_eq!((sent(&s)[0].0, kinds(&s).len()), (29, 0), "asked for the address without showing it");
    let s = give(t, 30, &encode(&[(1, V::B(FIRST.into()))]));
    assert_eq!((sent(&s).len(), kinds(&s)), (0, vec!["compare"]), "nothing is shown before the phone shows it");
    assert_eq!(s["events"][0]["address_grouped"], FIRST_GROUPED);
}

/// Both screens done, up to the question to the owner.
fn asked(t: &mut Trezor) {
    let s = t.address_on_screen();
    assert_eq!(sent(&s)[0].0, 29);
    let s = give(t, 26, &encode(&[(1, V::I(10))]));
    assert_eq!((sent(&s), kinds(&s)), (vec![(27, vec![])], vec!["look"]));
    let s = give(t, 30, &encode(&[(1, V::B(FIRST.into()))]));
    assert_eq!(kinds(&s), ["ask"]);
}

fn last(step: &Value) -> &Value {
    let e = step["events"].as_array().unwrap().last().unwrap();
    assert_eq!(e["type"], "ended", "{step}");
    assert_eq!(step["limited"], false);
    e
}

#[test]
fn enrollment_is_stored_only_after_the_comparison_and_an_unlock() {
    let mut app = App::open(None, None).unwrap();
    let mut owner = Mem { auth: true, writes: 0 };
    let mut t = Trezor::new();
    assert_eq!(t.save(&mut app, &mut owner, NOW)["result"], "error", "before the session");
    compare(&mut t, &healthy());
    assert_eq!(t.save(&mut app, &mut owner, NOW)["result"], "error", "before the comparison");
    asked(&mut t);
    assert_eq!(t.save(&mut app, &mut owner, NOW)["result"], "error", "before the owner's answer");
    let s = t.screens_matched(true);
    assert_eq!(kinds(&s), ["enrolled"]);
    let e = &s["events"][0];
    assert_eq!((&e["path"], &e["fingerprint"], &e["kind"], &e["network"]), (&"m/84'/1'/0'".into(), &"73c5da0a".into(), &"p2wpkh".into(), &"regtest".into()));
    assert!(app.enroll.is_none() && owner.writes == 0, "nothing is stored by the session itself");

    let mut locked = Mem::default();
    assert_eq!(t.save(&mut app, &mut locked, NOW)["result"], "error");
    assert!(app.enroll.is_none());
    assert_eq!(t.save(&mut app, &mut owner, NOW)["result"], "ok", "again after a failed unlock");
    assert_eq!(app.enroll.as_ref().unwrap().descriptor, format!("wpkh([73c5da0a/84h/1h/0h]{TPUB}/<0;1>/*)"));
    assert_eq!(app.view(NOW, NOW)["enroll"]["receive0"], FIRST_GROUPED);
    assert_eq!(t.save(&mut app, &mut owner, NOW)["result"], "error", "once");
}

#[test]
fn a_no_or_another_address_stores_nothing() {
    let mut app = App::open(None, None).unwrap();
    let mut owner = Mem { auth: true, writes: 0 };
    let mut t = Trezor::new();
    compare(&mut t, &healthy());
    asked(&mut t);
    let s = t.screens_matched(false);
    assert_eq!(last(&s)["reason"], "address_differs");
    assert_eq!(t.save(&mut app, &mut owner, NOW)["result"], "error");
    assert_eq!(t.screens_matched(true)["result"], "error", "no second answer");

    let mut t = Trezor::new();
    let _ = t.enroll(Network::Regtest, "p2wpkh", 0);
    let _ = give(&mut t, 17, &encode(&healthy()));
    let _ = give(&mut t, 12, &encode(&public_key(&account())));
    // BIP 173's example, not this account's.
    let other = b"bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".to_vec();
    let s = give(&mut t, 30, &encode(&[(1, V::B(other))]));
    assert_eq!((sent(&s).len(), &last(&s)["reason"]), (0, &"address_differs".into()));
    assert!(app.enroll.is_none() && owner.writes == 0);
}

/// Another model gets nothing but the greeting, and the owner reads which one.
#[test]
fn only_the_safe_3() {
    let named = |name: &[u8]| set(&healthy(), 44, Some(V::B(name.to_vec())));
    for (f, name) in [
        (named(b"T3T1"), "Safe 5"),
        (named(b"T2T1"), "Model T"),
        (support::model_one(), "Model One"),
    ] {
        let mut t = Trezor::new();
        let _ = t.enroll(Network::Regtest, "p2wpkh", 0);
        let s = give(&mut t, 17, &encode(&f));
        let e = last(&s);
        assert!(sent(&s).is_empty() && e["message"].as_str().unwrap().contains(name), "{s}");
        assert_eq!((&e["reason"], &e["signature_may_exist"]), (&"unsupported".into(), &Value::Bool(false)));
        assert_eq!(t.receive(&[0; 64])["result"], "error");
    }
    for name in [b"T2B1", b"T3B1"] {
        compare(&mut Trezor::new(), &named(name));
    }
}

/// When the device owes an answer by itself, and what the owner reads if it
/// never comes.
#[test]
fn time_limits() {
    let mut t = Trezor::new();
    let _ = t.enroll(Network::Regtest, "p2wpkh", 0);
    // Left over from an earlier session: dropped, and the limit still runs.
    assert_eq!(t.receive(&packets(27, &[])[0])["limited"], true);
    let s = t.disconnected();
    assert!(last(&s)["message"].as_str().unwrap().contains("countdown"), "{s}");

    // A locked device does not say whether it uses a passphrase, and is asked
    // again once it is unlocked.
    let mut t = Trezor::new();
    let locked = set(&set(&healthy(), 8, None), 16, Some(V::I(0)));
    compare(&mut t, &locked);
    let _ = t.address_on_screen();
    let s = give(&mut t, 30, &encode(&[(1, V::B(FIRST.into()))]));
    assert_eq!((sent(&s), kinds(&s), &s["limited"]), (vec![(0, vec![])], vec!["waiting"], &Value::Bool(true)));
    let s = give(&mut t, 17, &encode(&healthy()));
    assert_eq!((kinds(&s), &s["limited"]), (vec!["connected", "ask"], &Value::Bool(false)));

    // Cancel waits for the device, and its own end stands if that fails.
    let mut t = Trezor::new();
    compare(&mut t, &healthy());
    let _ = t.address_on_screen();
    let s = t.cancel();
    assert_eq!((sent(&s), kinds(&s), &s["limited"]), (vec![(20, vec![])], vec!["stopping"], &Value::Bool(true)));
    let s = t.disconnected();
    assert_eq!(last(&s)["reason"], "cancelled");
}

/// Brief §5 and §6: the PIN and an address on two pages. The page count is
/// only a hint, and anything else is a plain "look at the Trezor".
#[test]
fn what_the_owner_looks_at() {
    let look = |f: &[(u64, V)]| {
        let mut t = Trezor::new();
        compare(&mut t, &healthy());
        let _ = t.address_on_screen();
        let s = give(&mut t, 26, &encode(f));
        assert_eq!((kinds(&s), &s["limited"]), (vec!["look"], &Value::Bool(false)));
        (s["events"][0]["what"].clone(), s["events"][0]["pages"].clone())
    };
    let address = |pages: Option<u64>| look(&[vec![(1, V::I(10))], pages.map(|n| (2, V::I(n))).into_iter().collect()].concat());
    assert_eq!(address(Some(2)), ("address".into(), 2.into()));
    for n in [None, Some(0), Some(1)] {
        assert_eq!(address(n), ("address".into(), Value::Null));
    }
    assert_eq!(look(&[(1, V::I(8)), (2, V::I(2))]), ("screen".into(), Value::Null));
    assert_eq!(look(&[]).0, "screen");
    // A device that locked itself while connected asks for its PIN when the
    // key is read, and the owner has all the time they need.
    let mut t = Trezor::new();
    let _ = t.enroll(Network::Regtest, "p2wpkh", 0);
    let _ = give(&mut t, 17, &encode(&set(&set(&healthy(), 8, None), 16, Some(V::I(0)))));
    let s = give(&mut t, 26, &encode(&[(1, V::I(20))]));
    assert_eq!((&s["events"][0]["what"], &s["limited"]), (&"pin".into(), &Value::Bool(false)));
    assert_eq!(sent(&give(&mut t, 12, &encode(&public_key(&account()))))[0].0, 29);
}

#[test]
fn endings_say_why() {
    let start = || {
        let mut t = Trezor::new();
        let _ = t.enroll(Network::Regtest, "p2wpkh", 0);
        t
    };
    let ends = |t: &mut Trezor, kind: u16, f: &[(u64, V)]| {
        let s = give(t, kind, &encode(f));
        let e = last(&s);
        (e["reason"].as_str().unwrap().to_string(), e["message"].as_str().unwrap().to_string())
    };
    // Failure codes of brief §5.
    for (code, reason, words) in [(4, "declined", "Declined"), (6, "failed", "PIN entry"), (7, "failed", "PIN was wrong"), (15, "failed", "busy")] {
        let mut t = start();
        let _ = give(&mut t, 17, &encode(&healthy()));
        let (r, m) = ends(&mut t, 3, &[(1, V::I(code))]);
        assert!(r == reason && m.contains(words), "{code}: {r} {m}");
    }
    let mut t = start();
    let _ = give(&mut t, 17, &encode(&healthy()));
    assert!(ends(&mut t, 3, &[(1, V::I(99)), (2, V::B(b"Out of ink".to_vec()))]).1.ends_with("Out of ink"));
    let old = set(&set(&healthy(), 3, Some(V::I(6))), 4, Some(V::I(2)));
    let m = ends(&mut start(), 17, &old).1;
    assert!(m.contains("2.6.2") && m.contains("2.6.3"), "{m}");
    assert!(ends(&mut start(), 17, &set(&healthy(), 12, Some(V::I(0)))).1.contains("no wallet"));
    assert!(ends(&mut start(), 17, &set(&healthy(), 5, Some(V::I(1)))).1.contains("bootloader"));
}

/// Brief §5, "When Features never comes" and the policy on Failure code 19.
#[test]
fn no_features_and_a_busy_trezor() {
    let start = || {
        let mut t = Trezor::new();
        let _ = t.enroll(Network::Regtest, "p2wpkh", 0);
        t
    };
    let message = |s: &Value| last(s)["message"].as_str().unwrap().to_string();
    // The device goes silent, or sends packets without end but never Features.
    let silent = message(&start().disconnected());
    let mut t = start();
    let mut s = Value::Null;
    for _ in 0..=2048 {
        assert_ne!(s["events"][0]["type"], "ended", "ended before the limit");
        s = t.receive(&[0; 64]);
    }
    for m in [silent, message(&s)] {
        let (countdown, unplug) = (m.find("countdown"), m.find("unplug"));
        assert!(countdown.is_some() && countdown < unplug && m.contains("PIN"), "{m}");
    }
    // Unplugging would interrupt a wallet backup, so nothing suggests it.
    let m = message(&give(&mut start(), 3, &encode(&[(1, V::I(19))])));
    assert!(m.contains("Finish what its screen shows, then try again"), "{m}");
    assert!(!m.contains("nplug") && !m.contains("close"), "{m}");
}

#[test]
fn wrong_calls_change_nothing() {
    let mut t = Trezor::new();
    for v in [t.receive(&[0; 64]), t.cancel(), t.disconnected(), t.address_on_screen(), t.screens_matched(true)] {
        assert_eq!(v["result"], "error", "no session yet");
    }
    assert_eq!(t.enroll(Network::Regtest, "p2pkh", 0)["result"], "error");
    assert_eq!(t.enroll(Network::Regtest, "p2wpkh", 1 << 31)["result"], "error");
    compare(&mut t, &healthy());
    assert_eq!(t.enroll(Network::Regtest, "p2wpkh", 0)["result"], "error", "one session, one operation");
    assert_eq!(t.screens_matched(true)["result"], "error", "not asked yet");
    asked(&mut t);
    assert_eq!(kinds(&t.screens_matched(true)), ["enrolled"]);
}

// ---------------------------------------------------------------- Signing

const DAY: u64 = 86_400;

/// A payment by the test support's software wallet, confirmed in the app.
struct Paid {
    app: App,
    wallet: support::Wallet,
    payment: support::Payment,
    psbt: Vec<u8>,
    chain: Value,
    txid: String,
}

fn chain_json(p: &support::Payment, now: u64) -> Value {
    let inputs = &p.unsigned.inputs;
    json!({
        "tip": 200, "mtp": now - 3600, "synced_at": now,
        "highest_used": {"external": 0, "internal": 1},
        "used": p.spent().iter().map(|o| to_hex(&o.script)).collect::<Vec<_>>(),
        "utxos": inputs.iter().zip(p.spent()).map(|(i, o)| json!({
            "txid": txid_display(&i.prevout.txid), "vout": i.prevout.vout, "value": o.value, "script": to_hex(&o.script),
        })).collect::<Vec<_>>(),
        "confirmations": inputs.iter().map(|i| json!({
            "txid": txid_display(&i.prevout.txid), "vout": i.prevout.vout, "n": 6,
        })).collect::<Vec<_>>(),
        "txs": p.funding.iter().map(|t| to_hex(&t.serialize())).collect::<Vec<_>>(),
        "spends": [],
    })
}

fn chain(v: &Value) -> ChainInput {
    chain_parse(&v.to_string()).unwrap()
}

fn descriptor(w: &support::Wallet) -> String {
    let (name, purpose) = if w.enrollment.kind == ScriptKind::P2tr { ("tr", 86) } else { ("wpkh", 84) };
    format!("{name}([a50e915c/{purpose}h/1h/0h]{}/<0;1>/*)", support::xpub_text(&w.enrollment.xpub))
}

/// Two inputs, 50,000 sats to the payee and 59,000 back as change.
fn paid(kind: ScriptKind) -> Paid {
    let wallet = support::wallet(kind);
    let payment = support::payment(&wallet, &[(wallet.script(1, 4), 59_000)]);
    confirmed(wallet, payment)
}

fn confirmed(wallet: support::Wallet, payment: support::Payment) -> Paid {
    let (_, ctx, p) = payment.confirm();
    let psbt = relay::rebuild(&ctx, &p, &payment.funding).unwrap();
    let chain_v = chain_json(&payment, NOW);
    let mut app = App::open(None, None).unwrap();
    let mut owner = Mem { auth: true, writes: 0 };
    assert_eq!(app.enroll(&mut owner, &descriptor(&wallet), Network::Regtest, NOW - 40 * DAY)["result"], "ok");
    let payee = address(Network::Regtest, &support::payee_script()).unwrap();
    let r = app.add_payee(&mut owner, "Alice", &payee, Method::Scanned, DAY, NOW - 10 * DAY, NOW - 10 * DAY, chain(&chain_v).highest_used);
    assert_eq!(r["result"], "ok", "{r}");
    let r = app.confirm(&mut Mem::default(), &psbt, &chain(&chain_v), NOW, None);
    assert_eq!(r["result"], "show", "{r}");
    let txid = r["txid"].as_str().unwrap().to_string();
    Paid { app, wallet, payment, psbt, chain: chain_v, txid }
}

impl Paid {
    fn sign(&mut self, t: &mut Trezor) -> Value {
        t.sign(&mut self.app, &mut Mem::default(), &self.txid, &chain(&self.chain), NOW + 60)
    }

    /// Up to SignTx, which is the first the device hears of the payment.
    fn open(&mut self) -> Trezor {
        let mut t = Trezor::new();
        let s = self.sign(&mut t);
        assert_eq!((sent(&s), &s["limited"]), (vec![(0, vec![])], &Value::Bool(true)));
        assert_eq!(sent(&give(&mut t, 17, &encode(&healthy())))[0].0, 11);
        let s = give(&mut t, 12, &encode(&public_key(&self.wallet.enrollment)));
        assert_eq!((sent(&s)[0].0, kinds(&s).len()), (15, 0));
        t
    }

    /// The bodies of the device's last requests, each with one signature,
    /// from a device that learned the payment only from the host's replies.
    fn replies(&mut self) -> (Vec<Vec<u8>>, Vec<(String, u64)>) {
        let (bodies, shown, _) = self.replies_with(None);
        (bodies, shown)
    }

    /// The same with these witnesses in place of the wallet's, and the whole
    /// transaction that results.
    #[allow(clippy::type_complexity)]
    fn replies_with(&mut self, witnesses: Option<Vec<Vec<Vec<u8>>>>) -> (Vec<Vec<u8>>, Vec<(String, u64)>, Vec<u8>) {
        let id = self.txid.clone();
        let c = chain(&self.chain);
        let plan = self.app.trezor_plan(&mut Mem::default(), &id, &c, NOW + 60).unwrap_or_else(|v| panic!("{v}"));
        let (mut s, _) = Session::sign(plan);
        support::feed(&mut s, 17, &encode(&healthy()));
        let step = support::give(&mut s, 12, &encode(&public_key(&self.wallet.enrollment)));
        let mut fake = support::learn(&mut s, &self.wallet, &fields(&support::one(&step).1), Network::Regtest);
        fake.witnesses = witnesses.unwrap_or(fake.witnesses);
        let mut full = fake.tx.clone();
        for (i, w) in full.inputs.iter_mut().zip(&fake.witnesses) {
            i.witness = w.clone();
        }
        let pieces = fake.pieces();
        let last = pieces.len() - 1;
        let bodies = pieces.iter().enumerate().map(|(n, p)| match n == last {
            true => support::request(3, None, None, &fake.result(n, p)),
            false => support::request(0, Some(0), None, &fake.result(n, p)),
        });
        (bodies.collect(), fake.shown, full.serialize())
    }
}

#[test]
fn a_trezor_signs_the_approved_payment() {
    for kind in [ScriptKind::P2wpkh, ScriptKind::P2tr] {
        let mut p = paid(kind);
        let (bodies, shown) = p.replies();
        let payee = address(Network::Regtest, &support::payee_script()).unwrap();
        assert_eq!(shown, [(payee, 50_000)], "the change is not shown as a payment");
        let mut t = p.open();
        let s = give(&mut t, 26, &encode(&[(1, V::I(8))]));
        assert_eq!(kinds(&s), ["look"]);
        let mut s = Value::Null;
        for b in &bodies {
            s = give(&mut t, 21, b);
        }
        assert_eq!((kinds(&s), &s["limited"]), (vec!["signed"], &Value::Bool(false)));
        let tx = hex(s["events"][0]["tx"].as_str().unwrap());
        let parsed: Tx = aegis_check::tx::parse_tx(&tx, true).unwrap();
        assert_eq!(parsed.txid(), p.payment.unsigned.txid());
        // The app checks it once more, with what it knows about the account.
        let r = p.app.check_signed(&mut Mem::default(), &p.txid, &tx, None, 0);
        assert_eq!((&r["decision"], &r["tx"]), (&"MATCH".into(), &s["events"][0]["tx"]), "{r}");
    }
}

#[test]
fn another_wallet_hears_nothing_of_the_payment() {
    let mut p = paid(ScriptKind::P2wpkh);
    let mut t = Trezor::new();
    let _ = p.sign(&mut t);
    let _ = give(&mut t, 17, &encode(&healthy()));
    // The first test's account, on another seed.
    let s = give(&mut t, 12, &encode(&public_key(&account())));
    let e = last(&s);
    assert!(sent(&s).is_empty());
    assert_eq!((&e["reason"], &e["signature_may_exist"]), (&"wrong_wallet".into(), &Value::Bool(false)));
}

/// Once SignTx is out, no ending says that nothing was signed.
#[test]
fn an_early_end_says_a_signature_may_exist() {
    let mut p = paid(ScriptKind::P2wpkh);
    let s = p.open().disconnected();
    assert_eq!((&last(&s)["reason"], &last(&s)["signature_may_exist"]), (&"disconnected".into(), &Value::Bool(true)));
    let s = give(&mut p.open(), 3, &encode(&[(1, V::I(4))]));
    assert_eq!((&last(&s)["reason"], &last(&s)["signature_may_exist"]), (&"declined".into(), &Value::Bool(true)));
    // The payment stays approved, and can be signed again.
    let _ = p.open();

    // A transaction with a broken signature is never handed over.
    let (mut bodies, _) = p.replies();
    let n = bodies.len() - 1;
    let at = bodies[n].len() - 10;
    let mut t = p.open();
    bodies[n][at] ^= 1;
    let mut s = Value::Null;
    for b in &bodies {
        s = give(&mut t, 21, b);
    }
    assert!(!s.to_string().contains("signed\""));
    assert_eq!((&last(&s)["reason"], &last(&s)["signature_may_exist"]), (&"bad_transaction".into(), &Value::Bool(true)));
}

#[test]
fn only_a_released_payment_that_still_passes_is_signed() {
    let refused = |p: &mut Paid, now: u64| {
        let mut t = Trezor::new();
        let c = chain(&p.chain);
        let id = p.txid.clone();
        let r = t.sign(&mut p.app, &mut Mem::default(), &id, &c, now);
        assert_ne!(r["result"], "ok", "{r}");
        assert_eq!(t.receive(&[0; 64])["result"], "error", "no session was started");
        r
    };
    // Unknown, and never confirmed.
    let mut p = paid(ScriptKind::P2wpkh);
    let id = std::mem::replace(&mut p.txid, "00".repeat(32));
    refused(&mut p, NOW + 60);
    p.txid = id;
    // Chain data over a day old: HOLD, as for the signing QR.
    assert_eq!(refused(&mut p, NOW + 2 * DAY)["decision"], "HOLD");
    // Its coins were spent by another payment, six blocks deep.
    let i = &p.payment.unsigned.inputs[0].prevout;
    p.chain["spends"] = json!([{"txid": txid_display(&i.txid), "vout": i.vout, "by": "11".repeat(32), "n": 6}]);
    refused(&mut p, NOW + 60);
    // No account.
    let mut t = Trezor::new();
    let p = paid(ScriptKind::P2wpkh);
    let r = t.sign(&mut App::open(None, None).unwrap(), &mut Mem::default(), &p.txid, &chain(&p.chain), NOW);
    assert_eq!(r["result"], "error");
}

/// A hold that has not been released reaches no Trezor.
#[test]
fn a_held_payment_is_not_signed() {
    let wallet = support::wallet(ScriptKind::P2wpkh);
    let q = paid(ScriptKind::P2wpkh);
    let mut app = App::open(None, None).unwrap();
    let mut owner = Mem { auth: true, writes: 0 };
    app.enroll(&mut owner, &descriptor(&wallet), Network::Regtest, NOW - 40 * DAY);
    let payee = address(Network::Regtest, &support::payee_script()).unwrap();
    // Added an hour ago: still cooling off.
    app.add_payee(&mut owner, "Alice", &payee, Method::Scanned, DAY, NOW - 3600, NOW - 3600, chain(&q.chain).highest_used);
    let r = app.confirm(&mut Mem::default(), &q.psbt, &chain(&q.chain), NOW, None);
    assert_eq!(r["result"], "held", "{r}");
    let mut t = Trezor::new();
    let r = t.sign(&mut app, &mut Mem::default(), &q.txid, &chain(&q.chain), NOW + 60);
    assert!(r["result"] != "ok" && t.receive(&[0; 64])["result"] == "error", "{r}");
}

/// Phone-verifier §3.4 step 5 and §6: every address the Trezor shows is on the
/// phone too, with its amount, also when the owner pays themselves.
#[test]
fn the_phone_shows_what_the_trezor_shows() {
    let w = support::wallet(ScriptKind::P2wpkh);
    let own = support::move_to_self(&w, 3);
    for (mut p, name) in [(paid(ScriptKind::P2wpkh), "Alice"), (confirmed(w, own), "To yourself, receive address 3")] {
        let (_, shown) = p.replies();
        let view = p.app.view(NOW + 60, NOW);
        let phone: Vec<_> = view["approvals"][0]["brief"].as_array().unwrap().iter().map(|b| {
            assert_eq!(b["name"], name);
            (b["address"].as_str().unwrap().replace(' ', ""), b["sats"].as_u64().unwrap())
        }).collect();
        assert_eq!(phone, shown);
        assert_eq!(shown.len(), 1);
    }
}

/// A signer that uses one nonce for both inputs. The signatures are valid.
fn same_nonce(p: &Paid) -> Vec<Vec<Vec<u8>>> {
    use aegis_check::sighash::{bip143, p2wpkh_script_code};
    use hmac::Mac as _;
    use k256::elliptic_curve::{ops::Reduce, point::AffineCoordinates, sec1::ToEncodedPoint, PrimeField};
    use k256::{ProjectivePoint, Scalar, U256};
    let point = |k: &Scalar| (ProjectivePoint::GENERATOR * k).to_affine().to_encoded_point(true).as_bytes().to_vec();
    let child = |key: Scalar, code: [u8; 32], i: u32| {
        let mut m = hmac::Hmac::<sha2::Sha512>::new_from_slice(&code).unwrap();
        m.update(&point(&key));
        m.update(&i.to_be_bytes());
        let o = m.finalize().into_bytes();
        let il: [u8; 32] = o[..32].try_into().unwrap();
        (key + Scalar::from_repr(il.into()).unwrap(), <[u8; 32]>::try_from(&o[32..]).unwrap())
    };
    let (w, tx, spent) = (&p.wallet, &p.payment.unsigned, p.payment.spent());
    let k = Scalar::from(0xdead_beef_1234u64);
    let r = <Scalar as Reduce<U256>>::reduce_bytes(&(ProjectivePoint::GENERATOR * k).to_affine().x());
    let sign = |n: usize, chain: u32, index: u32| {
        let (a, c) = child(w.key, w.code, chain);
        let (d, _) = child(a, c, index);
        let h = bip143(tx, n, &p2wpkh_script_code(&spent[n].script[2..]), spent[n].value, 1).unwrap();
        let s = k.invert().unwrap() * (<Scalar as Reduce<U256>>::reduce_bytes(&h.into()) + r * d);
        let sig = k256::ecdsa::Signature::from_scalars(r.to_bytes(), s.to_bytes()).unwrap();
        let mut der = sig.normalize_s().unwrap_or(sig).to_der().as_bytes().to_vec();
        der.push(1);
        Vec::from([der, point(&d)])
    };
    Vec::from([sign(0, 0, 0), sign(1, 1, 1)])
}

/// §5.4 step 6: a refused transaction gets the same findings and advice over
/// USB as from the scanner. A repeated nonce means "stop using this signer",
/// never "sign another payment with it".
#[test]
fn a_refused_transaction_gets_the_scanners_advice() {
    let mut p = paid(ScriptKind::P2wpkh);
    let repeated = same_nonce(&p);
    let mut broken = repeated.clone();
    broken[0][0][40] ^= 1;
    for (witnesses, tampering, says, never) in [
        (repeated, false, "new seed on a different signer", "fresh, checked payment"),
        (broken, true, "fresh, checked payment", "different signer"),
    ] {
        let (bodies, _, tx) = p.replies_with(Some(witnesses));
        let mut t = p.open();
        let mut s = Value::Null;
        for b in &bodies {
            s = give(&mut t, 21, b);
        }
        let end = last(&s);
        assert_eq!((&end["reason"], &end["signature_may_exist"]), (&"bad_transaction".into(), &Value::Bool(true)));
        let text = end.to_string();
        assert!(end["report"]["tampering"] == tampering && text.contains(says) && !text.contains(never), "{text}");
        let scanned = p.app.check_signed(&mut Mem::default(), &p.txid, &tx, None, 0);
        for k in ["tampering", "findings", "advice"] {
            assert_eq!(end["report"][k], scanned[k], "{k}");
        }
    }
}

/// The Kotlin tests replay this payment: they have no wallet of their own.
/// `TREZOR_FIXTURE=write` writes the file anew.
#[test]
fn the_kotlin_fixture_is_this_payment() {
    let mut p = paid(ScriptKind::P2wpkh);
    assert!(matches!(decode(&p.psbt), DecodeResult::Ok(_)));
    let (bodies, _) = p.replies();
    let fixture = json!({
        "about": "Written by crates/aegis-jni/tests/trezor.rs: a payment, and what a software Trezor sends to sign it.",
        "now": NOW,
        "descriptor": descriptor(&p.wallet),
        "payee": address(Network::Regtest, &support::payee_script()),
        "psbt": to_hex(&p.psbt),
        "chain": p.chain,
        "txid": p.txid,
        "public_key": to_hex(&encode(&public_key(&p.wallet.enrollment))),
        "signing": bodies.iter().map(|b| to_hex(b)).collect::<Vec<_>>(),
    });
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/trezor_payment.json");
    if std::env::var("TREZOR_FIXTURE").as_deref() == Ok("write") {
        std::fs::write(path, format!("{fixture:#}\n")).unwrap();
    }
    let stored: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(stored, fixture);
}
