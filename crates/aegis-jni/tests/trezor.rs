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
use aegis_jni::app::{App, Sink};
use aegis_jni::trezor::Trezor;
use serde_json::Value;
use support::{encode, healthy, hex, messages, packets, public_key, set, H, V};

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
    assert!(last(&s)["message"].as_str().unwrap().contains("Unplug it"), "{s}");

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
