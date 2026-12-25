//! The cases. Each starts an empty device of its own.
//!
//! Expected addresses and fingerprints were computed with embit 0.8.0 (BIP 39,
//! 32, 84 and 86) from the published test words, not with Aegis code.

use std::path::PathBuf;
use std::time::Duration;

use aegis_check::address::{address, Network};
use aegis_check::bip32::Enrollment;
use aegis_check::rules::ScriptKind::{self, P2tr, P2wpkh};
use aegis_check::rules::{Chain, Decision};
use aegis_check::signed::{check_signed, Approved};
use aegis_check::tx::parse_tx;
use aegis_trezor::{
    After, BackupRefusal, Device, DeviceRefusal, Event, FailureKind, Firmware, Model, Reason,
    Session,
};

use crate::emulator::{Act, Emulator, Outcome, Owner, Screen, ADDRESS};
use crate::support::{b, i, move_to_self, payment, Payment, Wallet};

const REGTEST: Network = Network::Regtest;
const KINDS: [ScriptKind; 2] = [P2wpkh, P2tr];
const PASSPHRASE: &str = "abc";
const PIN: &str = "1234";

// ButtonRequest codes, from trezorlib (see the README).
const OUTPUT: u32 = 3;
const WORD_COUNT: u32 = 12;
const WORDS: u32 = 13;

/// SLIP-0014's test words.
fn all() -> String {
    ["all"; 12].join(" ")
}

/// Receive addresses 0 and 5 of account 0 on regtest.
fn known(kind: ScriptKind, passphrase: bool) -> [&'static str; 2] {
    match (kind, passphrase) {
        (P2wpkh, false) => [
            "bcrt1qkvwu9g3k2pdxewfqr7syz89r3gj557l374sg5v",
            "bcrt1qds6ygc07t7d8prjs60qnx0nv4gexx9hex07wwl",
        ],
        (P2wpkh, true) => [
            "bcrt1q8m3x569ywjcwhexap2rzqrwt5w0c2hkaqwy7ge",
            "bcrt1qqurqrgzgatdve7gwpjamqzlpfcgglyg4hz9njj",
        ],
        (_, false) => [
            "bcrt1pswrqtykue8r89t9u4rprjs0gt4qzkdfuursfnvqaa3f2yql07zmq2fdmpx",
            "bcrt1puyst6yj0x3w5z253k5xt0crk2zjy36g0fzhascd4wknxfwv9h9ls0aaluv",
        ],
        (_, true) => [
            "bcrt1pqlvva89q8mtsgsaha270p66ese53u96535py6qjh0ghvf0l3jz5smr8kqd",
            "bcrt1p0dcrtrq3kzg0l3a36vfejwa6ucn8da39um7l5plhsrravkzh3uasrsmczp",
        ],
    }
}
const FINGERPRINT: [u8; 4] = [0x5c, 0x9e, 0x22, 0x8d];
const FINGERPRINT_ABC: [u8; 4] = [0x54, 0x93, 0xeb, 0x4f];

/// The emulator under test.
pub struct Expected {
    pub exe: PathBuf,
    pub model: Model,
    pub firmware: Firmware,
}

impl Expected {
    fn empty(&self, port: u16) -> Emulator {
        Emulator::start(&self.exe, self.firmware, port)
    }

    /// A device holding the test words, with LoadDevice's other fields.
    fn loaded(&self, port: u16, more: &[Vec<u8>]) -> Emulator {
        let mut e = self.empty(port);
        e.load(&all(), more);
        e
    }

    /// Every device this session saw is the one under test.
    fn connected(&self, o: &Outcome, passphrase: &[Option<bool>]) {
        let seen: Vec<_> = o
            .events
            .iter()
            .filter_map(|e| match e {
                Event::Connected(d) => Some(*d),
                _ => None,
            })
            .collect();
        let want: Vec<_> = passphrase
            .iter()
            .map(|p| Device {
                model: self.model,
                firmware: self.firmware,
                passphrase: *p,
            })
            .collect();
        assert_eq!(seen, want);
    }
}

pub type Case = fn(&Expected, u16);
pub const ALL: &[(&str, Case)] = &[
    ("a device without a seed is refused", no_seed),
    ("enrollment and address checks", accounts),
    ("P2WPKH payments", |x, p| payments(x, p, P2wpkh)),
    ("P2TR payments", |x, p| payments(x, p, P2tr)),
    ("the owner or the phone stops a payment", stopped),
    ("PIN", pin),
    ("passphrase", passphrase),
    ("backup check", backup),
    ("backup check that the phone leaves", backup_left_open),
    ("backup check with one wrong word", backup_wrong_word),
    ("backup check that must not start", backup_refused),
];

/// An owner who refuses, and goes through with it where the device asks again
/// ("Address mismatch?", "Quit").
fn no(s: &Screen) -> Act {
    if s.text.to_lowercase().contains("mismatch") {
        Act::Yes
    } else {
        Act::No
    }
}

fn enroll(e: &mut Emulator, kind: ScriptKind, owner: &mut dyn FnMut(&Screen) -> Act) -> Outcome {
    e.run(Session::enroll(REGTEST, kind, 0).unwrap(), owner)
}

fn enrolled(o: &Outcome) -> Enrollment {
    match o.last() {
        Some(Event::Enrolled(e)) => e.clone(),
        e => panic!("not enrolled: {e:?}"),
    }
}

/// Enroll a device that needs neither PIN nor passphrase.
fn account(e: &mut Emulator, kind: ScriptKind) -> Enrollment {
    enrolled(&enroll(e, kind, &mut |s| Owner::default().act(s)))
}

fn sign(e: &mut Emulator, p: &Payment, owner: &mut dyn FnMut(&Screen) -> Act) -> Outcome {
    e.run(Session::sign(p.plan()), owner)
}

/// The support library builds payments from a wallet. Only its public half is
/// used here: the device has the keys.
fn wallet(e: &Enrollment) -> Wallet {
    Wallet {
        key: k256::Scalar::ONE,
        code: e.xpub.chain_code,
        enrollment: e.clone(),
    }
}

fn with_change(e: &Enrollment) -> Payment {
    let w = wallet(e);
    payment(&w, &[(w.script(1, 3), 58_000)])
}

/// The session ended early for this reason.
#[track_caller]
fn ended(o: &Outcome, reason: &Reason, after: After) {
    let end = o.end().unwrap_or_else(|| panic!("{:?}", o.last()));
    assert_eq!((&end.reason, end.after), (reason, after));
}

/// The device reported this kind of failure.
#[track_caller]
fn failed(o: &Outcome, kind: FailureKind, after: After) {
    let end = o.end().unwrap_or_else(|| panic!("{:?}", o.last()));
    match &end.reason {
        Reason::Device(f) => assert_eq!((f.kind, end.after), (kind, after)),
        r => panic!("{r:?}"),
    }
}

/// The transaction came back complete, it is the approved one, and every signature
/// is good. The library checks that too, but it is what is under test here.
#[track_caller]
fn signed(o: &Outcome, p: &Payment) {
    let Some(Event::Signed(bytes)) = o.last() else {
        panic!("not signed: {:?}", o.last());
    };
    let mut t = parse_tx(bytes, true).unwrap();
    assert!(t.inputs.iter().all(|i| !i.witness.is_empty()));
    t.inputs.iter_mut().for_each(|i| i.witness.clear());
    assert_eq!(t, p.unsigned);
    let (_, ctx, psbt) = p.confirm();
    let approved = Approved::new(&ctx, &psbt).unwrap();
    assert_eq!(check_signed(&approved, bytes).decision, Decision::Matched);
}

fn no_seed(x: &Expected, port: u16) {
    let mut e = x.empty(port);
    let o = enroll(&mut e, P2wpkh, &mut |_| panic!("nothing to confirm"));
    ended(
        &o,
        &Reason::Refused(DeviceRefusal::NotSetUp),
        After::Nothing,
    );
}

fn accounts(x: &Expected, port: u16) {
    let mut e = x.loaded(port, &[]);
    let yes = |s: &Screen| Owner::default().act(s);
    for kind in KINDS {
        let [first, sixth] = known(kind, false);
        let o = enroll(&mut e, kind, &mut { yes });
        x.connected(&o, &[Some(false)]);
        let a = enrolled(&o);
        assert_eq!(a.fingerprint, FINGERPRINT);
        let script = a.derive(Chain::External, 0).unwrap().script;
        assert_eq!(address(REGTEST, &script).unwrap(), first);
        assert!(o.shows(ADDRESS, first), "{:?}", o.screens);
        // The owner finds that the two screens differ: nothing is enrolled.
        let again = Session::enroll(REGTEST, kind, 0).unwrap();
        let o = e.run_comparing(again, &mut { yes }, false);
        ended(&o, &Reason::ScreensDiffer, After::Nothing);

        let check = |n| Session::check_address(&a, REGTEST, n).unwrap();
        let o = e.run(check(5), &mut { yes });
        assert_eq!(o.last(), Some(&Event::AddressMatched));
        assert!(o.shows(ADDRESS, sixth), "{:?}", o.screens);

        // The two screens differ here as well.
        let o = e.run_comparing(check(5), &mut { yes }, false);
        ended(&o, &Reason::ScreensDiffer, After::Nothing);

        let o = e.run(check(5), &mut no);
        failed(&o, FailureKind::Cancelled, After::Nothing);
        let o = e.run(check(5), &mut |_| Act::PhoneCancels);
        ended(&o, &Reason::Cancelled, After::Nothing);
        // The app is killed with the address on screen, then starts again.
        let o = e.run(check(5), &mut |_| Act::Drop);
        assert!(matches!(o.last(), Some(Event::LookAtDevice(_))));
        let o = e.run(check(0), &mut { yes });
        assert_eq!(o.last(), Some(&Event::AddressMatched));
        assert!(o.shows(ADDRESS, first), "{:?}", o.screens);
    }
}

fn payments(x: &Expected, port: u16, kind: ScriptKind) {
    let mut e = x.loaded(port, &[]);
    let yes = |s: &Screen| Owner::default().act(s);
    let a = account(&mut e, kind);
    let w = wallet(&a);
    // The payee is shown in groups of four characters.
    let grouped = |o: &Outcome| {
        let group = |s: &Screen| s.button.code == Some(OUTPUT) && s.has(r#""bcrt""#);
        assert!(o.screens.iter().any(group), "{:?}", o.screens);
    };
    let payee = "bcrt1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5phstwt";

    let p = with_change(&a);
    let o = sign(&mut e, &p, &mut { yes });
    signed(&o, &p);
    grouped(&o);
    let change = address(REGTEST, &w.script(1, 3)).unwrap();
    assert!(o.shows(OUTPUT, payee), "{:?}", o.screens);
    assert!(o.text(OUTPUT).contains("0.0005REGTEST"), "{:?}", o.screens);
    assert!(
        !o.shows(OUTPUT, &change) && !o.all_text().contains(&change),
        "change is not shown"
    );

    let mut p = payment(&w, &[]);
    p.unsigned.outputs[0].value = 108_000;
    let o = sign(&mut e, &p, &mut { yes });
    signed(&o, &p);
    grouped(&o);
    assert!(o.shows(OUTPUT, payee), "{:?}", o.screens);
    assert!(o.text(OUTPUT).contains("0.00108REGTEST"), "{:?}", o.screens);

    // To the owner's own receive address, which the device shows.
    let p = move_to_self(&w, 5);
    let o = sign(&mut e, &p, &mut { yes });
    signed(&o, &p);
    grouped(&o);
    assert!(o.shows(OUTPUT, known(kind, false)[1]), "{:?}", o.screens);
}

fn stopped(x: &Expected, port: u16) {
    let mut e = x.loaded(port, &[]);
    let yes = |s: &Screen| Owner::default().act(s);
    let a = account(&mut e, P2wpkh);
    let p = with_change(&a);
    let o = sign(&mut e, &p, &mut { yes });
    signed(&o, &p);
    let prompts = o
        .events
        .iter()
        .filter(|e| matches!(e, Event::LookAtDevice(_)))
        .count();
    assert!(prompts >= 3, "{prompts}");
    // Stop at each prompt in turn. Refusing an amount goes back to the address
    // first, so the owner keeps refusing.
    for act in [Act::No, Act::PhoneCancels, Act::Drop] {
        for stop in 1..=prompts {
            let mut seen = 0;
            let o = sign(&mut e, &p, &mut |s| {
                seen += usize::from(s.acted == 0);
                if seen >= stop {
                    act.clone()
                } else {
                    yes(s)
                }
            });
            assert!(seen >= stop, "prompt {stop} was reached");
            match act {
                Act::No => failed(&o, FailureKind::Cancelled, After::SignatureMayExist),
                Act::PhoneCancels => ended(&o, &Reason::Cancelled, After::SignatureMayExist),
                _ => assert!(matches!(o.last(), Some(Event::LookAtDevice(_)))),
            }
            // The next payment goes through.
            signed(&sign(&mut e, &p, &mut { yes }), &p);
        }
    }

    // The app died while it was sending. The device takes the next packets as
    // the rest of that message and says nothing (brief §5), until it is
    // plugged in again.
    e.half_a_message();
    let (mut s, first) = Session::sign(p.plan());
    assert!(e.ignores(&first));
    let end = s.disconnected().unwrap();
    assert_eq!(
        (end.reason, end.after),
        (Reason::Disconnected, After::Nothing)
    );
    assert!(e.replug(Duration::from_secs(60)));
    signed(&sign(&mut e, &p, &mut { yes }), &p);
}

fn pin(x: &Expected, port: u16) {
    let mut e = x.loaded(port, &[b(3, PIN.as_bytes())]);
    let owner = Owner {
        pin: PIN.into(),
        ..Owner::default()
    };
    // Unlocked after loading.
    let a = enrolled(&enroll(&mut e, P2wpkh, &mut |s| owner.act(s)));

    // Locked: whether it uses a passphrase is unknown until the PIN is in.
    e.lock();
    let o = enroll(&mut e, P2wpkh, &mut |s| owner.act(s));
    x.connected(&o, &[None, Some(false)]);
    assert_eq!(enrolled(&o), a);

    e.lock();
    let p = with_change(&a);
    let mut tries = 0;
    let o = sign(&mut e, &p, &mut |s| match owner.act(s) {
        Act::Type(_) if tries == 0 => {
            tries += 1;
            Act::Type("99".into())
        }
        act => act,
    });
    signed(&o, &p);
    assert_eq!(tries, 1);

    e.lock();
    let o = sign(&mut e, &p, &mut |_| Act::No);
    failed(&o, FailureKind::PinCancelled, After::Nothing);

    // Plugged in while locked, it is not there until its PIN is entered. That
    // can't be done here: its debug port is closed too.
    assert!(!e.replug(Duration::from_secs(20)));
    assert!(e.is_absent());
}

fn passphrase(x: &Expected, port: u16) {
    let mut e = x.loaded(port, &[i(4, 1)]);
    let owner = |text: &str| Owner {
        passphrase: text.into(),
        ..Owner::default()
    };
    let (right, wrong) = (owner(PASSPHRASE), owner("abd"));
    for kind in KINDS {
        let o = enroll(&mut e, kind, &mut |s| right.act(s));
        x.connected(&o, &[Some(true)]);
        assert!(o.events.contains(&Event::PassphraseOnDevice));
        let a = enrolled(&o);
        assert_eq!(a.fingerprint, FINGERPRINT_ABC);
        assert!(o.shows(ADDRESS, known(kind, true)[0]));

        let p = with_change(&a);
        signed(&sign(&mut e, &p, &mut |s| right.act(s)), &p);
        // Another passphrase is another wallet, caught before SignTx.
        let o = sign(&mut e, &p, &mut |s| wrong.act(s));
        ended(&o, &Reason::AccountChanged, After::Nothing);

        // The passphrase is no part of the backup, but the wallet must match.
        let check = || Session::check_backup(&a, REGTEST).unwrap();
        let o = e.run(check(), &mut enters(&all(), right.clone()));
        assert_eq!(o.last(), Some(&Event::BackupMatches));
        let o = e.run(check(), &mut enters(&all(), wrong.clone()));
        ended(&o, &Reason::AccountChanged, After::Nothing);
    }
}

/// An owner who enters these words in a backup check.
fn enters<'a>(words: &'a str, first: Owner) -> impl FnMut(&Screen) -> Act + 'a {
    let mut words = words.split(' ');
    let count = words.clone().count().to_string();
    move |s| match s.button.code {
        Some(WORD_COUNT) => Act::Type(count.clone()),
        Some(WORDS) => Act::Type(words.next().expect("another word").into()),
        _ => first.act(s),
    }
}

fn backup(x: &Expected, port: u16) {
    let mut e = x.loaded(port, &[b(3, PIN.as_bytes())]);
    let owner = Owner {
        pin: PIN.into(),
        ..Owner::default()
    };
    let a = enrolled(&enroll(&mut e, P2wpkh, &mut |s| owner.act(s)));
    let check = || Session::check_backup(&a, REGTEST).unwrap();

    let o = e.run(check(), &mut enters(&all(), owner.clone()));
    assert_eq!(o.last(), Some(&Event::BackupMatches));
    e.lock();
    let o = e.run(check(), &mut enters(&all(), owner.clone()));
    assert_eq!(o.last(), Some(&Event::BackupMatches));

    // Another valid backup: BIP 39's `ff` test vector.
    let other = format!("{} wrong", ["zoo"; 11].join(" "));
    let o = e.run(check(), &mut enters(&other, owner.clone()));
    let end = o.end().unwrap();
    assert!(
        matches!(end.reason, Reason::BackupNotConfirmed(_)),
        "{end:?}"
    );
    assert_eq!(end.after, After::Nothing);

    let o = e.run(check(), &mut |_| Act::No);
    failed(&o, FailureKind::Cancelled, After::BackupCheckMayBeOpen);
}

/// The phone cancels, or its app dies, half-way through the words. Each on a
/// device of its own: the check stays open and would hide the next one.
fn backup_left_open(x: &Expected, port: u16) {
    for (n, act) in [Act::PhoneCancels, Act::Drop].into_iter().enumerate() {
        let mut e = x.loaded(port + 2 * n as u16, &[]);
        let a = account(&mut e, P2wpkh);
        let check = || Session::check_backup(&a, REGTEST).unwrap();
        let words = all();
        let mut enter = enters(&words, Owner::default());
        let mut left = 0;
        let o = e.run(check(), &mut |s| {
            if s.button.code == Some(WORDS) && s.acted == 3 {
                left += 1;
                act.clone()
            } else {
                enter(s)
            }
        });
        assert_eq!(left, 1, "left once, among the words");
        if act == Act::PhoneCancels {
            ended(&o, &Reason::Cancelled, After::BackupCheckMayBeOpen);
        } else {
            assert!(
                matches!(o.last(), Some(Event::LookAtDevice(b)) if b.code == Some(WORDS)),
                "{:?}",
                o.last()
            );
        }

        // The next session gets through, although the device answers its first
        // Initialize with a Failure where the app died (brief §5).
        let o = e.run(check(), &mut |_| panic!("nothing to confirm"));
        ended(&o, &Reason::Backup(BackupRefusal::Busy), After::Nothing);
        // Payments still work meanwhile.
        let p = with_change(&a);
        let o = sign(&mut e, &p, &mut |s| Owner::default().act(s));
        signed(&o, &p);
        // Unplugging it does not end the check.
        assert!(e.replug(Duration::from_secs(60)));
        let o = e.run(check(), &mut |_| panic!("nothing to confirm"));
        ended(&o, &Reason::Backup(BackupRefusal::Busy), After::Nothing);
    }
}

/// One wrong word: the device sees that no wallet has these words, and asks
/// for all of them again.
fn backup_wrong_word(x: &Expected, port: u16) {
    let mut e = x.loaded(port, &[]);
    let a = account(&mut e, P2wpkh);
    let words = format!("{} zoo", ["all"; 11].join(" "));
    let mut enter = enters(&words, Owner::default());
    let mut entered = 0;
    let o = e.run(Session::check_backup(&a, REGTEST).unwrap(), &mut |s| {
        if s.button.code == Some(WORDS) {
            entered += 1;
        }
        if entered > 12 {
            Act::PhoneCancels
        } else {
            enter(s)
        }
    });
    ended(&o, &Reason::Cancelled, After::BackupCheckMayBeOpen);
    assert!(
        o.all_text().to_lowercase().contains("invalid"),
        "{:?}",
        o.screens
    );
}

fn backup_refused(x: &Expected, port: u16) {
    for (n, (field, why)) in [
        (9, BackupRefusal::NotBackedUp),
        (10, BackupRefusal::NoBackup),
        (11, BackupRefusal::Unfinished),
    ]
    .into_iter()
    .enumerate()
    {
        let mut e = x.loaded(port + 2 * n as u16, &[i(field, 1)]);
        // Older firmware cannot be put in this state by LoadDevice.
        if field == 11 && e.feature(27) != Some(1) {
            assert!(x.firmware < Firmware(2, 13, 2), "the newest must run it");
            println!("    skipped: an unfinished backup");
            continue;
        }
        let a = account(&mut e, P2wpkh);
        let start = Session::check_backup(&a, REGTEST).unwrap();
        let o = e.run(start, &mut |_| panic!("nothing to confirm"));
        ended(&o, &Reason::Backup(why), After::Nothing);
    }
}
