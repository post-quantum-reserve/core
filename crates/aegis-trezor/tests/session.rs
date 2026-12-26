//! Sessions (brief §§5, 6 and 8): identity, enrollment, prompts, cancelling,
//! restarts and the backup check.

mod support;

use aegis_check::address::Network;
use aegis_check::rules::ScriptKind;
use aegis_trezor::*;
use support::*;

const N: Network = Network::Regtest;

fn enroll() -> Session {
    let (s, init) = Session::enroll(N, ScriptKind::P2wpkh, 0).unwrap();
    assert_eq!(sent(&init), [(0, vec![])]);
    s
}

fn text(s: &str) -> Option<V> {
    Some(V::B(s.as_bytes().to_vec()))
}

fn address_of(w: &Wallet, index: u32) -> String {
    aegis_check::address::address(N, &w.script(0, index)).unwrap()
}

/// An enrollment up to the comparison, after the silent address matched.
fn compare(w: &Wallet, features: &[(u64, V)]) -> Session {
    let (mut s, _) = Session::enroll(N, w.enrollment.kind, 0).unwrap();
    feed(&mut s, 17, &encode(features));
    feed(&mut s, 12, &encode(&public_key(&w.enrollment)));
    let step = give(&mut s, 30, &b(1, address_of(w, 0).as_bytes()));
    assert!(matches!(step.events[..], [Event::ReadyToCompare { .. }]));
    assert!(step.send.is_empty(), "nothing is shown yet");
    s
}

// ---------------------------------------------------------------- Identity

#[test]
fn models_and_firmware() {
    use DeviceRefusal::*;
    let answer = |f: &[(u64, V)]| {
        let mut s = enroll();
        let step = give(&mut s, 17, &encode(f));
        match step.events.into_iter().next().unwrap() {
            Event::Connected(d) => Ok(d),
            Event::Ended(e) => Err(e.reason),
            e => panic!("{e:?}"),
        }
    };
    let f = healthy();
    let device = |f: &[(u64, V)]| answer(f).unwrap();
    for (name, model) in [
        ("T2T1", Model::T),
        ("T2B1", Model::Safe3),
        ("T3B1", Model::Safe3),
        ("T3T1", Model::Safe5),
    ] {
        let d = device(&set(&f, 44, text(name)));
        assert_eq!((d.model, d.firmware), (model, Firmware(2, 8, 9)));
        assert!(d.model.groups_addresses());
    }
    assert_eq!(device(&model_one()).model, Model::One);
    assert!(!Model::One.groups_addresses());
    // Older firmware sends only field 21. Field 44 decides when it is there.
    let old = |v| set(&set(&f, 44, None), 21, v);
    assert_eq!(device(&old(text("T"))).model, Model::T);
    let one = set(&model_one(), 44, None);
    assert_eq!(device(&set(&one, 21, text("1"))).model, Model::One);
    let refused = |f: &[(u64, V)]| answer(f).unwrap_err();
    let unknown = Reason::Refused(UnknownModel);
    assert_eq!(refused(&old(text("Safe 3"))), unknown);
    assert_eq!(refused(&old(None)), unknown);
    let newer = set(&set(&f, 44, text("T3W1")), 21, text("T"));
    assert_eq!(refused(&newer), unknown);

    assert_eq!(
        refused(&set(&f, 5, Some(V::I(1)))),
        Reason::Refused(Bootloader)
    );
    assert_eq!(device(&set(&f, 5, Some(V::I(0)))).model, Model::Safe3);
    assert_eq!(
        refused(&set(&f, 12, Some(V::I(0)))),
        Reason::Refused(NotSetUp)
    );
    for n in [2, 3, 4, 12] {
        let want = Reason::Body(17, BodyError::Missing(n as u32));
        assert_eq!(refused(&set(&f, n, None)), want);
    }

    // The oldest version of each, and one below it.
    let version = |f: &[(u64, V)], v: [u64; 3]| {
        let f = set(f, 2, Some(V::I(v[0])));
        let f = set(&f, 3, Some(V::I(v[1])));
        answer(&set(&f, 4, Some(V::I(v[2])))).map(|d| d.model)
    };
    assert_eq!(version(&f, [2, 6, 3]), Ok(Model::Safe3));
    assert_eq!(version(&f, [3, 0, 0]), Ok(Model::Safe3));
    let old = |m, v| Err(Reason::Refused(FirmwareTooOld(m, v)));
    assert_eq!(version(&f, [2, 6, 2]), old(Model::Safe3, Firmware(2, 6, 2)));
    let one = model_one();
    assert_eq!(version(&one, [1, 10, 4]), Ok(Model::One));
    assert_eq!(
        version(&one, [1, 10, 3]),
        old(Model::One, Firmware(1, 10, 3))
    );

    // Unknown is not "no passphrase".
    assert_eq!(device(&f).passphrase, Some(false));
    assert_eq!(device(&set(&f, 8, Some(V::I(1)))).passphrase, Some(true));
    assert_eq!(device(&set(&f, 8, None)).passphrase, None);
}

// ---------------------------------------------------------------- Enrollment

#[test]
fn enrollment_by_hand() {
    let w = wallet(ScriptKind::P2wpkh);
    let mut s = enroll();
    let step = give(&mut s, 17, &encode(&healthy()));
    // 84'/1'/0', "Regtest", type 3, plain xpub.
    let path = "08d480808008 088180808008 088080808008";
    let want = format!("{path} 220752656774657374 2803 3001");
    assert_eq!(sent(&step.send), [(11, hex(&want))]);

    let step = give(&mut s, 12, &encode(&public_key(&w.enrollment)));
    // 84'/1'/0'/0/0, coin, field 3 false, type 3, grouped.
    let silent = format!("{path} 0800 0800 120752656774657374 1800 2803 3801");
    assert_eq!(sent(&step.send), [(29, hex(&silent))]);
    assert!(step.events.is_empty());

    // Nothing may be shown before the app says its own address is on screen.
    assert_eq!(s.screens_matched(true).unwrap_err(), Misuse::NotNow);
    assert_eq!(s.address_on_screen().unwrap_err(), Misuse::NotNow);
    let address = address_of(&w, 0);
    let step = give(&mut s, 30, &b(1, address.as_bytes()));
    assert!(step.send.is_empty());
    let grouped = true;
    let compare = Event::ReadyToCompare {
        address: address.clone(),
        grouped,
    };
    assert_eq!(step.events, [compare]);
    assert_eq!(s.screens_matched(true).unwrap_err(), Misuse::NotNow);

    let step = s.address_on_screen().unwrap();
    let shown = silent.replace("1800", "1801");
    assert_eq!(sent(&step.send), [(29, hex(&shown))]);
    assert_eq!(s.address_on_screen().unwrap_err(), Misuse::NotNow);
    let step = give(
        &mut s,
        26,
        &[i(1, 10), i(2, 1), b(4, b"show_address")].concat(),
    );
    assert_eq!(sent(&step.send), [(27, vec![])]);
    let look = ButtonRequest {
        code: Some(10),
        pages: Some(1),
        screen: "show_address".into(),
    };
    assert_eq!(step.events, [Event::LookAtDevice(look)]);
    assert_eq!(s.screens_matched(true).unwrap_err(), Misuse::NotNow);

    let step = give(&mut s, 30, &b(1, address.as_bytes()));
    assert_eq!(step.events, [Event::AskOwner]);
    let step = s.screens_matched(true).unwrap();
    assert_eq!(step.events, [Event::Enrolled(w.enrollment.clone())]);
    assert_eq!(s.screens_matched(true).unwrap_err(), Misuse::Over);
}

/// The example of brief §5, from BIP 32 test vector 1: the master fingerprint
/// 3442193e arrives as the integer 876,747,070.
#[test]
fn fingerprint_byte_order() {
    let w = wallet(ScriptKind::P2wpkh);
    let mut s = enroll();
    feed(&mut s, 17, &encode(&healthy()));
    let key = set(&public_key(&w.enrollment), 3, None);
    let key = [encode(&key), hex("18 BE B2 88 A2 03")].concat();
    feed(&mut s, 12, &key);
    let reply = b(1, address_of(&w, 0).as_bytes());
    feed(&mut s, 30, &reply);
    let _ = s.address_on_screen().unwrap();
    feed(&mut s, 30, &reply);
    let step = s.screens_matched(true).unwrap();
    let [Event::Enrolled(e)] = &step.events[..] else {
        panic!("{step:?}")
    };
    assert_eq!(e.fingerprint, [0x34, 0x42, 0x19, 0x3e]);
}

#[test]
fn taproot_and_networks() {
    for (n, coin, number) in [
        (Network::Mainnet, "Bitcoin", 0),
        (Network::Testnet, "Testnet", 1),
        (Network::Signet, "Testnet", 1),
        (Network::Regtest, "Regtest", 1),
    ] {
        let (mut s, _) = Session::enroll(n, ScriptKind::P2tr, 2).unwrap();
        let f = fields(&one(&give(&mut s, 17, &encode(&healthy()))).1);
        let step = |v: u32| (1, V::I(u64::from(v + H)));
        assert_eq!(f[..3], [step(86), step(number), step(2)]);
        assert_eq!(bytes(&f, 4), coin.as_bytes());
        assert_eq!(int(&f, 5), 5);
    }
    let bad = |k, a| Session::enroll(N, k, a).err();
    assert_eq!(bad(ScriptKind::P2sh, 0), Some(BadAccount::Kind));
    assert_eq!(bad(ScriptKind::P2tr, H), Some(BadAccount::Path));
}

/// Mainnet keys use `xpub`, and a test network's key is refused there.
#[test]
fn the_account_key_must_agree_with_itself() {
    let w = wallet(ScriptKind::P2wpkh);
    let answer = |n: Network, k: &[(u64, V)]| {
        let (mut s, _) = Session::enroll(n, ScriptKind::P2wpkh, 0).unwrap();
        feed(&mut s, 17, &encode(&healthy()));
        let step = give(&mut s, 12, &encode(k));
        step.events.first().map(|_| ended(&step).reason.clone())
    };
    let good = public_key(&w.enrollment);
    let bad = Some(Reason::BadAccountKey);
    assert_eq!(answer(N, &good), None);
    assert_eq!(answer(Network::Mainnet, &good), bad);
    let mut main = w.enrollment.clone();
    main.xpub.version = [0x04, 0x88, 0xb2, 0x1e];
    assert_eq!(answer(Network::Mainnet, &public_key(&main)), None);

    // Each node field changed under an unchanged text.
    let x = &w.enrollment.xpub;
    let n = node(x);
    let with = |n: &[(u64, V)]| set(&good, 1, Some(V::B(encode(n))));
    for (field, v) in [
        (1, V::I(4)),
        (2, V::I(1)),
        (3, V::I(u64::from(H) + 1)),
        (4, V::B(vec![1; 32])),
        (6, V::B(x.child(0).unwrap().key.to_vec())),
    ] {
        assert_eq!(
            answer(N, &with(&set(&n, field, Some(v)))),
            bad,
            "field {field}"
        );
        let gone = Some(Reason::Body(12, BodyError::Missing(field as u32)));
        assert_eq!(answer(N, &with(&set(&n, field, None))), gone);
    }
    for field in [1, 2, 3] {
        let gone = Some(Reason::Body(12, BodyError::Missing(field as u32)));
        assert_eq!(answer(N, &set(&good, field, None)), gone);
    }
    let range = |f| Some(Reason::Body(12, BodyError::Range(f)));
    assert_eq!(answer(N, &with(&set(&n, 1, Some(V::I(259))))), range(1));
    assert_eq!(
        answer(N, &with(&set(&n, 6, Some(V::B(vec![2; 32]))))),
        range(6)
    );

    // Consistent, but not at the account path: a deeper key, another account.
    for change in [true, false] {
        let mut e = w.enrollment.clone();
        if change {
            e.xpub.depth = 4;
        } else {
            e.xpub.child_number += 1;
        }
        assert_eq!(answer(N, &public_key(&e)), bad);
    }
}

#[test]
fn a_wrong_address_or_a_no_stores_nothing() {
    let w = wallet(ScriptKind::P2wpkh);
    let wrong = b(1, address_of(&w, 1).as_bytes());
    let nothing = |step: &Step, r: Reason| {
        let end = ended(step);
        assert_eq!((&end.reason, end.after), (&r, After::Nothing));
    };

    // The silent answer.
    let mut s = enroll();
    feed(&mut s, 17, &encode(&healthy()));
    feed(&mut s, 12, &encode(&public_key(&w.enrollment)));
    nothing(&give(&mut s, 30, &wrong), Reason::AddressMismatch);
    // The shown one.
    let mut s = compare(&w, &healthy());
    let _ = s.address_on_screen().unwrap();
    nothing(&give(&mut s, 30, &wrong), Reason::AddressMismatch);
    // No address at all.
    let mut s = compare(&w, &healthy());
    let _ = s.address_on_screen().unwrap();
    nothing(
        &give(&mut s, 30, &[]),
        Reason::Body(30, BodyError::Missing(1)),
    );
    // The owner says no.
    let mut s = compare(&w, &healthy());
    let _ = s.address_on_screen().unwrap();
    feed(&mut s, 30, &b(1, address_of(&w, 0).as_bytes()));
    nothing(&s.screens_matched(false).unwrap(), Reason::ScreensDiffer);
    // The owner cancels on the phone while comparing: the device is idle.
    let mut s = compare(&w, &healthy());
    nothing(&s.cancel().unwrap(), Reason::Cancelled);
    // The device sends the shown address before it was asked to show one.
    let mut s = compare(&w, &healthy());
    let step = give(&mut s, 30, &b(1, address_of(&w, 0).as_bytes()));
    nothing(&step, Reason::Unexpected(30));
}

/// A locked device leaves out field 8, so it is read again once unlocked.
#[test]
fn enrollment_reads_an_unknown_passphrase_setting_again() {
    let w = wallet(ScriptKind::P2wpkh);
    let locked = set(&healthy(), 8, None);
    for (then, want) in [
        (set(&healthy(), 8, Some(V::I(1))), Some(true)),
        (locked.clone(), None),
    ] {
        let mut s = compare(&w, &locked);
        let _ = s.address_on_screen().unwrap();
        let step = give(&mut s, 30, &b(1, address_of(&w, 0).as_bytes()));
        assert_eq!(sent(&step.send), [(0, vec![])]);
        assert_eq!(step.events, [Event::WaitingForDevice]);
        let step = give(&mut s, 17, &encode(&then));
        let [Event::Connected(d), Event::AskOwner] = &step.events[..] else {
            panic!("{step:?}")
        };
        assert_eq!(d.passphrase, want);
        let step = s.screens_matched(true).unwrap();
        assert_eq!(step.events, [Event::Enrolled(w.enrollment.clone())]);
    }
    // Another device answers.
    let mut s = compare(&w, &locked);
    let _ = s.address_on_screen().unwrap();
    feed(&mut s, 30, &b(1, address_of(&w, 0).as_bytes()));
    let step = give(&mut s, 17, &encode(&set(&healthy(), 4, Some(V::I(1)))));
    assert_eq!(ended(&step).reason, Reason::Refused(DeviceRefusal::Changed));
}

#[test]
fn a_later_receive_address() {
    for kind in [ScriptKind::P2wpkh, ScriptKind::P2tr] {
        let w = wallet(kind);
        let e = &w.enrollment;
        let (mut s, _) = Session::check_address(e, N, 7).unwrap();
        let step = give(&mut s, 17, &encode(&model_one()));
        let (k, body) = one(&step);
        let f = fields(&body);
        assert_eq!((k, int(&f, 3), &f[4]), (29, 0, &(1, V::I(7))));
        let reply = b(1, address_of(&w, 7).as_bytes());
        let step = give(&mut s, 30, &reply);
        let address = address_of(&w, 7);
        // The Model One shows no groups, and the app is told.
        let grouped = false;
        assert_eq!(step.events, [Event::ReadyToCompare { address, grouped }]);
        let _ = s.address_on_screen().unwrap();
        assert_eq!(give(&mut s, 30, &reply).events, [Event::AskOwner]);
        let step = s.screens_matched(true).unwrap();
        assert_eq!(step.events, [Event::AddressMatched]);
    }
    let mut e = wallet(ScriptKind::P2wpkh).enrollment;
    let bad = |e: &_, n, i| Session::check_address(e, n, i).err();
    assert_eq!(bad(&e, N, H), Some(BadAccount::Index));
    assert_eq!(bad(&e, Network::Mainnet, 0), Some(BadAccount::Path));
    e.account_path[0] = 86 + H;
    assert_eq!(bad(&e, N, 0), Some(BadAccount::Path));
    e.account_path[0] = 84 + H;
    e.xpub.child_number += 1;
    assert_eq!(bad(&e, N, 0), Some(BadAccount::Path));
    e.xpub.child_number -= 1;
    e.kind = ScriptKind::P2pkh;
    assert_eq!(bad(&e, N, 0), Some(BadAccount::Kind));
}

// ---------------------------------------------------------------- Prompts

#[test]
fn pin_on_the_model_one() {
    let start = |f: &[(u64, V)]| {
        let mut s = enroll();
        feed(&mut s, 17, &encode(f));
        s
    };
    let pin = || Pin::new(b"1397").unwrap();
    let mut s = start(&model_one());
    assert_eq!(s.enter_pin(pin()).unwrap_err(), Misuse::NotNow);
    let step = give(&mut s, 18, &i(1, 1));
    assert_eq!(step.events, [Event::PinNeeded]);
    assert!(step.send.is_empty());
    let step = s.enter_pin(pin()).unwrap();
    assert_eq!(sent(&step.send), [(19, hex("0a0431333937"))]);
    assert_eq!(s.enter_pin(pin()).unwrap_err(), Misuse::NotNow);

    // Ten requests are allowed.
    for _ in 1..10 {
        feed(&mut s, 18, &i(1, 1));
        let _ = s.enter_pin(pin()).unwrap();
    }
    let step = give(&mut s, 18, &i(1, 1));
    assert_eq!(stopping(&step).reason, Reason::TooManyPrompts);

    // Another kind, no kind, and a model with its own keypad.
    let reason =
        |f: &[(u64, V)], body: &[u8]| stopping(&give(&mut start(f), 18, body)).reason.clone();
    assert_eq!(reason(&model_one(), &i(1, 2)), Reason::PinRequest);
    let missing = Reason::Body(18, BodyError::Missing(1));
    assert_eq!(reason(&model_one(), &[]), missing);
    assert_eq!(reason(&healthy(), &i(1, 1)), Reason::PinRequest);

    // The device may not speak while it waits for the PIN.
    let mut s = start(&model_one());
    feed(&mut s, 18, &i(1, 1));
    let step = give(&mut s, 26, &[]);
    assert_eq!(stopping(&step).reason, Reason::Unexpected(26));
    // The owner gives up on the phone.
    let mut s = start(&model_one());
    feed(&mut s, 18, &i(1, 1));
    assert_eq!(stopping(&s.cancel().unwrap()).reason, Reason::Cancelled);
    assert_eq!(s.enter_pin(pin()).unwrap_err(), Misuse::NotNow);

    for bad in ["", "0", "12a", "1 2"] {
        assert!(Pin::new(bad.as_bytes()).is_none(), "{bad:?}");
    }
    assert!(Pin::new(&[b'5'; Pin::MAX]).is_some());
    assert!(Pin::new(&[b'5'; Pin::MAX + 1]).is_none());
    assert_eq!(format!("{:?}", pin()), "Pin(..)");
}

#[test]
fn passphrases_stay_on_the_device() {
    let mut s = enroll();
    feed(&mut s, 17, &encode(&healthy()));
    for _ in 0..10 {
        let step = give(&mut s, 41, &[]);
        assert_eq!(sent(&step.send), [(42, hex("1801"))]);
        assert_eq!(step.events, [Event::PassphraseOnDevice]);
    }
    let step = give(&mut s, 41, &[]);
    assert_eq!(stopping(&step).reason, Reason::TooManyPrompts);

    let mut s = enroll();
    feed(&mut s, 17, &encode(&set(&healthy(), 30, None)));
    let step = give(&mut s, 41, &[]);
    assert_eq!(stopping(&step).reason, Reason::PassphraseOnHost);
    // Having some capability is not enough: a Model One lists others.
    let mut s = enroll();
    feed(&mut s, 17, &encode(&model_one()));
    let step = give(&mut s, 41, &[]);
    assert_eq!(stopping(&step).reason, Reason::PassphraseOnHost);

    let mut s = enroll();
    feed(&mut s, 17, &encode(&healthy()));
    let step = give(&mut s, 41, &[0x08]);
    let malformed = Reason::Body(41, BodyError::Truncated);
    assert_eq!(stopping(&step).reason, malformed);
}

#[test]
fn button_requests_are_limited_per_exchange() {
    let w = wallet(ScriptKind::P2wpkh);
    let mut s = enroll();
    feed(&mut s, 17, &encode(&healthy()));
    for _ in 0..200 {
        assert_eq!(one(&give(&mut s, 26, &[])).0, 27);
    }
    // The next request starts a new exchange, with its own count.
    feed(&mut s, 12, &encode(&public_key(&w.enrollment)));
    for _ in 0..200 {
        assert_eq!(one(&give(&mut s, 26, &[])).0, 27);
    }
    let step = give(&mut s, 26, &[]);
    assert_eq!(stopping(&step).reason, Reason::TooManyPrompts);
}

#[test]
fn device_text_is_cleaned_and_cut() {
    let mut s = enroll();
    feed(&mut s, 17, &encode(&healthy()));
    let long = format!("a\u{202e}b\n\u{200b}\u{e9}{}", "x".repeat(500));
    let step = give(&mut s, 3, &[i(1, 7), b(2, long.as_bytes())].concat());
    let Reason::Device(f) = &ended(&step).reason else {
        panic!()
    };
    assert_eq!((f.kind, f.code), (FailureKind::WrongPin, Some(7)));
    assert!(f.text.starts_with("a\u{fffd}b\u{fffd}\u{fffd}\u{e9}xxx"));
    assert_eq!(f.text.chars().count(), 200);

    for (code, kind) in [
        (Some(4), FailureKind::Cancelled),
        (Some(6), FailureKind::PinCancelled),
        (Some(11), FailureKind::NotSetUp),
        (Some(15), FailureKind::Busy),
        (Some(19), FailureKind::Busy),
        (Some(9), FailureKind::General),
        (None, FailureKind::General),
    ] {
        let mut s = enroll();
        feed(&mut s, 17, &encode(&healthy()));
        let body = code.map(|c: u32| i(1, c.into())).unwrap_or_default();
        let step = give(&mut s, 3, &body);
        let text = String::new();
        assert_eq!(
            ended(&step).reason,
            Reason::Device(Failure { kind, code, text })
        );
    }
}

// ---------------------------------------------------------------- Refusals and restarts

#[test]
fn unlisted_and_misplaced_messages_are_refused() {
    // Features, 17, has its own rule: `features_can_arrive_twice`.
    for kind in [0, 2, 21, 22, 30, 45, 47, 100, 9200, 65_535] {
        let mut s = enroll();
        feed(&mut s, 17, &encode(&healthy()));
        let step = give(&mut s, kind, &[]);
        assert_eq!(stopping(&step).reason, Reason::Unexpected(kind));
    }
    // A request for a recovery word has its own reason, also while nothing is
    // asked of the device: before the owner compares, while they answer, and
    // while a Model One waits for its PIN.
    let mut s = enroll();
    feed(&mut s, 17, &encode(&healthy()));
    assert_eq!(
        stopping(&give(&mut s, 46, &[])).reason,
        Reason::AskedForWords
    );
    let w = wallet(ScriptKind::P2wpkh);
    let mut s = compare(&w, &healthy());
    assert_eq!(ended(&give(&mut s, 46, &[])).reason, Reason::AskedForWords);
    let mut s = compare(&w, &healthy());
    let _ = s.address_on_screen().unwrap();
    feed(&mut s, 30, &b(1, address_of(&w, 0).as_bytes()));
    assert_eq!(ended(&give(&mut s, 46, &[])).reason, Reason::AskedForWords);
    let mut s = enroll();
    feed(&mut s, 17, &encode(&model_one()));
    feed(&mut s, 18, &i(1, 1));
    assert_eq!(
        stopping(&give(&mut s, 46, &[])).reason,
        Reason::AskedForWords
    );
}

#[test]
fn broken_packets_end_the_session_at_once() {
    let long = packets(12, &[]).remove(0);
    let mut long2 = long;
    long2[5..9].copy_from_slice(&65_537u32.to_be_bytes());
    for (p, e) in [
        (&long[..63], PacketError::Size),
        (&[long.as_slice(), &[0]].concat()[..], PacketError::Size),
        (&[0x3f; 64][..], PacketError::Marker),
        (&long2[..], PacketError::TooLong),
    ] {
        let mut s = enroll();
        feed(&mut s, 17, &encode(&healthy()));
        assert_eq!(ended(&s.receive(p).unwrap()).reason, Reason::Packet(e));
        assert_eq!(s.receive(&long).unwrap_err(), Misuse::Over);
    }
}

#[test]
fn cancel_waits_for_a_failure() {
    let start = || {
        let mut s = enroll();
        feed(&mut s, 17, &encode(&healthy()));
        assert_eq!(stopping(&s.cancel().unwrap()).reason, Reason::Cancelled);
        assert_eq!(s.cancel().unwrap_err(), Misuse::NotNow);
        s
    };
    // A late reply, even an unlisted or malformed one, then the Failure.
    let mut s = start();
    for (kind, body) in [(12, vec![0xff; 100]), (999, vec![])] {
        let step = give(&mut s, kind, &body);
        assert!(step.send.is_empty() && step.events.is_empty());
    }
    let step = give(&mut s, 3, &i(1, 4));
    assert_eq!(ended(&step).reason, Reason::Cancelled);

    // Sixteen messages and no Failure.
    let mut s = start();
    for _ in 0..15 {
        assert!(give(&mut s, 26, &[]).events.is_empty());
    }
    assert_eq!(ended(&give(&mut s, 26, &[])).reason, Reason::Cancelled);

    // The reason for a refusal stands, whatever comes after it.
    let mut s = enroll();
    feed(&mut s, 17, &encode(&healthy()));
    feed(&mut s, 46, &[]);
    assert_eq!(
        ended(&s.receive(&[0; 64]).unwrap()).reason,
        Reason::AskedForWords
    );

    // Before Features there is nothing to cancel.
    assert_eq!(ended(&enroll().cancel().unwrap()).reason, Reason::Cancelled);
}

#[test]
fn a_session_starts_over_what_the_last_one_left() {
    let features = encode(&healthy());
    // The rest of a half-read message, whole messages, and rubbish.
    let mut stale: Vec<[u8; 64]> = packets(12, &[0x23; 300]).split_off(1);
    stale.extend(packets(21, &[1; 200]));
    // A Failure that broke off has no answer; a whole one has its own tests.
    stale.push(packets(3, &b(2, &[b'x'; 90]))[0]);
    stale.extend(packets(26, &[]));
    stale.push([0; 64]);
    let mut s = enroll();
    for p in &stale {
        let step = s.receive(p).unwrap();
        assert!(step.send.is_empty() && step.events.is_empty());
    }
    let step = give(&mut s, 17, &features);
    assert!(matches!(step.events[..], [Event::Connected(_)]));

    // Features in several packets, after the same leftovers.
    let long = [features.clone(), b(60, &[0x23; 300])].concat();
    let mut s = enroll();
    for p in &stale {
        let _ = s.receive(p).unwrap();
    }
    let step = give(&mut s, 17, &long);
    assert!(matches!(step.events[..], [Event::Connected(_)]));

    // 2,048 are dropped, and no more.
    let mut s = enroll();
    for _ in 0..2_048 {
        assert!(s.receive(&stale[0]).unwrap().events.is_empty());
    }
    let step = give(&mut s, 17, &features);
    assert!(matches!(step.events[..], [Event::Connected(_)]));
    let mut s = enroll();
    for _ in 0..2_048 {
        let _ = s.receive(&stale[0]).unwrap();
    }
    assert_eq!(
        ended(&s.receive(&stale[0]).unwrap()).reason,
        Reason::NoFeatures
    );

    // Features never comes: the app's time limit.
    let end = enroll().disconnected().unwrap();
    assert_eq!(
        (end.reason, end.after),
        (Reason::Disconnected, After::Nothing)
    );
}

/// One that reads Features a second time, before a backup check.
fn waiting_again() -> Session {
    let w = wallet(ScriptKind::P2wpkh);
    let (mut s, _) = Session::check_backup(&w.enrollment, N).unwrap();
    feed(&mut s, 17, &encode(&healthy()));
    let step = give(&mut s, 12, &encode(&public_key(&w.enrollment)));
    assert_eq!(step.events, [Event::WaitingForDevice]);
    s
}

fn quiet(step: &Step) {
    assert!(step.send.is_empty() && step.events.is_empty(), "{step:?}");
}

/// Features was used, and the first request after it is `kind`.
fn greeted(step: &Step, kind: u16) {
    assert!(matches!(step.events[..], [Event::Connected(_)]), "{step:?}");
    assert_eq!(one(step).0, kind);
}

/// Brief §5: a check left open makes the device answer the first Initialize
/// with Failure code 4 and nothing else.
#[test]
fn a_failure_before_features_repeats_initialize_once() {
    let long = [i(1, 4), b(2, &[b'x'; 200])].concat();
    for (start, request) in [(enroll as fn() -> Session, 11), (waiting_again, 45)] {
        // With code 4, with another, with none, and in several packets.
        for body in [&i(1, 4)[..], &i(1, 99), &[], &long] {
            let mut s = start();
            let step = give(&mut s, 3, body);
            assert_eq!(sent(&step.send), [(0, vec![])]);
            assert!(step.events.is_empty());
            // A device that answers every Initialize so gets no third one.
            for _ in 0..20 {
                quiet(&give(&mut s, 3, body));
            }
            greeted(&give(&mut s, 17, &encode(&healthy())), request);
        }
        // Without Features it is the app's time limit that ends the wait.
        let mut s = start();
        for _ in 0..3 {
            feed(&mut s, 3, &i(1, 4));
        }
        let end = s.disconnected().unwrap();
        assert_eq!(
            (end.reason, end.after),
            (Reason::Disconnected, After::Nothing)
        );
    }

    // Each wait has its own second Initialize.
    let w = wallet(ScriptKind::P2wpkh);
    let (mut s, _) = Session::check_backup(&w.enrollment, N).unwrap();
    for request in [11, 45] {
        assert_eq!(one(&give(&mut s, 3, &i(1, 4))).0, 0);
        greeted(&give(&mut s, 17, &encode(&healthy())), request);
        if request == 11 {
            feed(&mut s, 12, &encode(&public_key(&w.enrollment)));
        }
    }

    // The packets of a Failure count towards the limit too.
    let mut s = enroll();
    for _ in 0..2_048 {
        feed(&mut s, 3, &i(1, 4));
    }
    let step = give(&mut s, 3, &i(1, 4));
    assert_eq!(ended(&step).reason, Reason::NoFeatures);
}

/// A Failure cut short by the next message is not a whole one, and takes
/// nothing of that message with it.
#[test]
fn a_half_failure_before_features_is_dropped() {
    let half = packets(3, &[i(1, 4), b(2, &[b'x'; 90])].concat());
    assert_eq!(half.len(), 2);
    let mut s = enroll();
    quiet(&s.receive(&half[0]).unwrap());
    greeted(&give(&mut s, 17, &encode(&healthy())), 11);

    // Another message ends it as well, so its rest completes nothing.
    let mut s = enroll();
    for p in [half[0], packets(26, &[])[0], half[1]] {
        quiet(&s.receive(&p).unwrap());
    }
    // Then a whole Failure still counts.
    assert_eq!(one(&give(&mut s, 3, &i(1, 4))).0, 0);

    // A broken marker, a length over the limit and a malformed body.
    let mut long = half[0];
    long[5..9].copy_from_slice(&65_537u32.to_be_bytes());
    let malformed = packets(3, &[0x08])[0];
    for ps in [&[half[0], [0; 64], half[1]][..], &[long], &[malformed]] {
        let mut s = enroll();
        for p in ps {
            quiet(&s.receive(p).unwrap());
        }
        greeted(&give(&mut s, 17, &encode(&healthy())), 11);
    }
}

/// A device making a wallet backup for another program answers every
/// Initialize with code 19.
#[test]
fn a_backup_for_another_program_ends_the_session() {
    let busy = [i(1, 19), b(2, b"Backup")].concat();
    let check = |step: &Step| {
        // `ended` requires that nothing was sent: no Initialize, no Cancel.
        let end = ended(step);
        assert_eq!(end.after, After::Nothing);
        let (kind, code) = (FailureKind::Busy, Some(19));
        let text = "Backup".into();
        assert_eq!(end.reason, Reason::Device(Failure { kind, code, text }));
    };
    for start in [enroll, waiting_again] {
        let mut s = start();
        check(&give(&mut s, 3, &busy));
        assert_eq!(s.receive(&[0; 64]).unwrap_err(), Misuse::Over);
        // Also behind a late answer to the last session.
        let mut s = start();
        feed(&mut s, 3, &i(1, 4));
        check(&give(&mut s, 3, &busy));
    }
}

/// Two Initialize messages get two Features. The first is used, and the rest
/// may come until the device says anything else.
#[test]
fn features_can_arrive_twice() {
    let w = wallet(ScriptKind::P2wpkh);
    let f = encode(&healthy());
    let other = encode(&set(&healthy(), 8, Some(V::I(1))));
    let key = encode(&public_key(&w.enrollment));
    let refused = |step: &Step| assert_eq!(stopping(step).reason, Reason::Unexpected(17));

    // After a late Failure, and when the last session never read its answer.
    for failure in [true, false] {
        let mut s = enroll();
        if failure {
            assert_eq!(one(&give(&mut s, 3, &i(1, 4))).0, 0);
        }
        greeted(&give(&mut s, 17, &f), 11);
        // Not read: it changes nothing, whatever it says.
        quiet(&give(&mut s, 17, &other));
        assert_eq!(one(&give(&mut s, 12, &key)).0, 29);
        // The PublicKey was another message.
        refused(&give(&mut s, 17, &f));
    }

    // Four at most.
    let mut s = enroll();
    feed(&mut s, 17, &f);
    for _ in 0..4 {
        quiet(&give(&mut s, 17, &f));
    }
    refused(&give(&mut s, 17, &f));

    // A prompt is another message too, though the request is still open.
    let mut s = enroll();
    feed(&mut s, 17, &f);
    quiet(&give(&mut s, 17, &f));
    assert_eq!(one(&give(&mut s, 26, &[])).0, 27);
    refused(&give(&mut s, 17, &f));

    // The same after Features is read again, here before a backup check.
    let mut s = waiting_again();
    greeted(&give(&mut s, 17, &f), 45);
    for _ in 0..4 {
        quiet(&give(&mut s, 17, &f));
    }
    refused(&give(&mut s, 17, &f));

    // Also while the owner compares and no request is open.
    let locked = set(&healthy(), 8, None);
    let mut s = compare(&w, &locked);
    let _ = s.address_on_screen().unwrap();
    feed(&mut s, 30, &b(1, address_of(&w, 0).as_bytes()));
    // Four may come, one of them in several packets.
    let step = give(&mut s, 17, &f);
    assert!(matches!(step.events[..], [_, Event::AskOwner]));
    quiet(&give(&mut s, 17, &[f.clone(), b(60, &[0; 300])].concat()));
    for _ in 0..3 {
        quiet(&give(&mut s, 17, &f));
    }
    let step = give(&mut s, 17, &f);
    assert_eq!(ended(&step).reason, Reason::Unexpected(17));

    // The owner's answer still counts after one.
    let owner = |features: &[(u64, V)]| {
        let mut s = compare(&w, features);
        let _ = s.address_on_screen().unwrap();
        feed(&mut s, 30, &b(1, address_of(&w, 0).as_bytes()));
        s
    };
    let mut s = owner(&locked);
    feed(&mut s, 17, &f);
    quiet(&give(&mut s, 17, &f));
    let step = s.screens_matched(true).unwrap();
    assert_eq!(step.events, [Event::Enrolled(w.enrollment.clone())]);
    // Nothing else is dropped there.
    let mut s = owner(&locked);
    feed(&mut s, 17, &f);
    assert_eq!(ended(&give(&mut s, 26, &[])).reason, Reason::Unexpected(26));
    // Without that second reading the last message was the Address.
    let step = give(&mut owner(&healthy()), 17, &f);
    assert_eq!(ended(&step).reason, Reason::Unexpected(17));
    // Refused at its first packet, so the owner's yes cannot overtake it.
    let long = [f.clone(), b(60, &[0; 300])].concat();
    let step = owner(&healthy()).receive(&packets(17, &long)[0]).unwrap();
    assert_eq!(ended(&step).reason, Reason::Unexpected(17));
}

/// A locked device asks for its PIN when the first request needs the seed.
#[test]
fn a_locked_device_asks_for_its_pin() {
    let w = wallet(ScriptKind::P2wpkh);
    let key = encode(&public_key(&w.enrollment));
    let lock = |f: &[(u64, V)]| encode(&set(&set(f, 16, Some(V::I(0))), 8, None));

    // On its own screen, and once more after a wrong PIN.
    let mut s = enroll();
    greeted(&give(&mut s, 17, &lock(&healthy())), 11);
    for _ in 0..2 {
        let step = give(&mut s, 26, &i(1, 20));
        assert_eq!(sent(&step.send), [(27, vec![])]);
        let [Event::LookAtDevice(b)] = &step.events[..] else {
            panic!("{step:?}")
        };
        assert_eq!(b.code, Some(20));
    }
    assert_eq!(one(&give(&mut s, 12, &key)).0, 29);

    // The Model One asks the phone, and ends the request after a wrong one.
    let mut s = enroll();
    greeted(&give(&mut s, 17, &lock(&model_one())), 11);
    assert_eq!(give(&mut s, 18, &i(1, 1)).events, [Event::PinNeeded]);
    let _ = s.enter_pin(Pin::new(b"1").unwrap()).unwrap();
    let step = give(&mut s, 3, &i(1, 7));
    assert!(matches!(&ended(&step).reason, Reason::Device(f) if f.kind == FailureKind::WrongPin));
}

// ---------------------------------------------------------------- Backup check

/// A backup check up to the second Features, whose fields are given.
fn backup(second: &[(u64, V)]) -> (Session, Step) {
    let w = wallet(ScriptKind::P2wpkh);
    let (mut s, init) = Session::check_backup(&w.enrollment, N).unwrap();
    assert_eq!(sent(&init), [(0, vec![])]);
    let locked = [8, 19, 27, 28, 29]
        .iter()
        .fold(healthy(), |f, n| set(&f, *n, None));
    let locked = set(&locked, 16, Some(V::I(0)));
    assert_eq!(one(&give(&mut s, 17, &encode(&locked))).0, 11);
    let step = give(&mut s, 12, &encode(&public_key(&w.enrollment)));
    assert_eq!(sent(&step.send), [(0, vec![])], "Features is read again");
    assert_eq!(step.events, [Event::WaitingForDevice]);
    let step = give(&mut s, 17, &encode(second));
    (s, step)
}

fn open_backup() -> Session {
    let (s, step) = backup(&healthy());
    // Check only (field 10 = 1), standard words only (field 6 = 1).
    assert_eq!(sent(&step.send), [(45, vec![0x30, 0x01, 0x50, 0x01])]);
    assert!(matches!(step.events[..], [Event::Connected(_)]));
    s
}

#[test]
fn a_backup_check_needs_every_field() {
    use BackupRefusal::*;
    let h = healthy();
    let reason = |f: &[(u64, V)]| {
        let (_, step) = backup(f);
        let end = ended(&step);
        assert_eq!(end.after, After::Nothing);
        end.reason.clone()
    };
    for (field, value, want) in [
        (16, Some(0), Locked),
        (16, None, Locked),
        (19, Some(1), NotBackedUp),
        (19, Some(2), Busy),
        (19, Some(3), Unclear),
        (19, None, Unclear),
        (27, Some(1), Unfinished),
        (27, None, Unclear),
        (28, Some(1), NoBackup),
        (28, None, Unclear),
        (29, Some(1), Busy),
        (29, Some(2), Busy),
        (29, Some(3), Unclear),
        (29, None, Unclear),
    ] {
        let f = set(&h, field, value.map(V::I));
        assert_eq!(reason(&f), Reason::Backup(want), "{field} = {value:?}");
    }
    let refused = Reason::Refused(DeviceRefusal::NotSetUp);
    assert_eq!(reason(&set(&h, 12, Some(V::I(0)))), refused);
    let missing = Reason::Body(17, BodyError::Missing(12));
    assert_eq!(reason(&set(&h, 12, None)), missing);
    for n in [16, 27, 28] {
        let range = Reason::Body(17, BodyError::Range(n as u32));
        assert_eq!(reason(&set(&h, n, Some(V::I(2)))), range);
    }
}

#[test]
fn a_backup_check_refuses_other_devices() {
    let w = wallet(ScriptKind::P2wpkh);
    let (mut s, _) = Session::check_backup(&w.enrollment, N).unwrap();
    let step = give(&mut s, 17, &encode(&model_one()));
    assert_eq!(
        ended(&step).reason,
        Reason::Refused(DeviceRefusal::NoBackupCheck)
    );

    let mut other = w.enrollment.clone();
    other.fingerprint[0] ^= 1;
    let (mut s, _) = Session::check_backup(&w.enrollment, N).unwrap();
    feed(&mut s, 17, &encode(&healthy()));
    let step = give(&mut s, 12, &encode(&public_key(&other)));
    assert_eq!(ended(&step).reason, Reason::AccountChanged);
}

#[test]
fn backup_answers() {
    let failure = |code: Option<u32>| {
        let mut s = open_backup();
        let body = code.map(|c: u32| i(1, c.into())).unwrap_or_default();
        let step = give(&mut s, 3, &body);
        ended(&step).clone()
    };
    // Only Success is a match, whatever the text says.
    let mut s = open_backup();
    let step = give(&mut s, 2, &b(1, b"The seed does NOT match"));
    assert_eq!(step.events, [Event::BackupMatches]);
    let mut s = open_backup();
    let text = [i(1, 9), b(2, b"The seed is valid and matches")].concat();
    let step = give(&mut s, 3, &text);
    assert!(matches!(ended(&step).reason, Reason::BackupNotConfirmed(_)));

    assert_eq!(failure(Some(9)).after, After::Nothing);
    // Cancelled, but not only by the owner: the check may still be open.
    let end = failure(Some(4));
    assert_eq!(end.after, After::BackupCheckMayBeOpen);
    assert!(matches!(end.reason, Reason::Device(f) if f.kind == FailureKind::Cancelled));
    for code in [None, Some(1), Some(6), Some(99)] {
        let end = failure(code);
        assert_eq!(end.after, After::BackupCheckMayBeOpen, "{code:?}");
        assert!(matches!(end.reason, Reason::Device(_)));
    }
    let end = open_backup().disconnected().unwrap();
    assert_eq!(end.after, After::BackupCheckMayBeOpen);

    // A malformed Success is not a match.
    let mut s = open_backup();
    let step = give(&mut s, 2, &[0xff]);
    assert_eq!(ended(&step).after, After::BackupCheckMayBeOpen);
}

#[test]
fn a_backup_check_on_the_device_only() {
    // A request for a word is cancelled, never answered.
    let mut s = open_backup();
    let step = give(&mut s, 46, &i(1, 0));
    let end = stopping(&step);
    assert_eq!(end.reason, Reason::AskedForWords);
    assert_eq!(end.after, After::BackupCheckMayBeOpen);
    // Nor does it take a PIN or a passphrase from the host.
    for (kind, body) in [(18, i(1, 1)), (41, vec![])] {
        let step = give(&mut open_backup(), kind, &body);
        assert_eq!(stopping(&step).after, After::BackupCheckMayBeOpen);
    }
    // 1,000 ButtonRequests, and no more.
    let mut s = open_backup();
    for _ in 0..1_000 {
        assert_eq!(one(&give(&mut s, 26, &[])).0, 27);
    }
    let step = give(&mut s, 26, &[]);
    assert_eq!(stopping(&step).reason, Reason::TooManyPrompts);
}
