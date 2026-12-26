//! The signing exchange (brief §7) against the recordings, a software device
//! that signs, and a hostile one.

mod support;

use aegis_check::address::Network;
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::rules::{OutPoint, ScriptKind, TxOut};
use aegis_check::signed::SignedFinding;
use aegis_check::tx::{parse_tx, Tx};
use aegis_trezor::*;
use serde_json::Value;
use support::*;

const RECORDINGS: [(&str, usize); 3] = [("one.json", 14), ("fixture.json", 25), ("three.json", 38)];

type Recorded = Vec<(bool, (u16, Vec<u8>))>;

/// A recording as a payment and its messages, `true` for the device's.
fn load(name: &str) -> (Payment, Recorded, Vec<u8>) {
    let path = format!(
        "{}/../../aegis/payments/experiments/regtest/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let d: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let text = |v: &Value| v.as_str().unwrap().to_string();
    let p = Payment {
        enrollment: Enrollment {
            kind: ScriptKind::P2wpkh,
            xpub: Xpub::parse(&text(&d["account"])).unwrap(),
            fingerprint: FP,
            account_path: vec![84 + H, 1 + H, H],
        },
        network: Network::Regtest,
        unsigned: parse_tx(&hex(&text(&d["approved"])), false).unwrap(),
        funding: vec![parse_tx(&hex(&text(&d["funding"])), true).unwrap()],
        payee: hex(&text(&d["instruction"]["recipient_script"])),
        fee_cap: d["instruction"]["fee_cap"].as_u64().unwrap(),
    };
    let raw: Vec<(bool, [u8; 64])> = d["packets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x[0] == "device", hex(&text(&x[1])).try_into().unwrap()))
        .collect();
    let mut out = vec![];
    for run in raw.chunk_by(|a, b| a.0 == b.0) {
        for m in messages(run.iter().map(|x| &x.1)) {
            out.push((run[0].0, m));
        }
    }
    (p, out, hex(&text(&d["signed"])))
}

/// `ours` says the same as `theirs`: every field we send is there with the
/// same value, and what they add is an optional field at its default. The
/// defaults were read from the recordings.
fn same_meaning(ours: &[(u64, V)], theirs: &[(u64, V)], defaults: &[(u64, u64)]) {
    let extra: Vec<_> = theirs.iter().filter(|f| !ours.contains(f)).collect();
    assert!(
        ours.iter().all(|f| theirs.contains(f)),
        "{ours:?}\n{theirs:?}"
    );
    for (n, v) in &extra {
        let V::I(v) = v else {
            panic!("extra field {n}")
        };
        assert!(defaults.contains(&(*n, *v)), "extra field {n} = {v}");
    }
    assert_eq!(ours.len() + extra.len(), theirs.len());
}

#[test]
fn recordings_replay_with_the_same_meaning() {
    for (name, requests) in RECORDINGS {
        let (p, all, signed) = load(name);
        let (mut s, sign_tx) = open_signing(&p);
        // Field 15, address grouping, is ours: the recordings predate it.
        let (kind, first) = &all[0].1;
        assert_eq!((all[0].0, *kind), (false, 15), "{name}");
        assert_eq!(sign_tx.last(), Some(&(15, V::I(1))));
        same_meaning(
            &sign_tx[..sign_tx.len() - 1],
            &fields(first),
            &[(11, 0), (12, 0), (13, 1)],
        );

        let (mut seen, mut buttons, mut result) = (0, 0, None);
        for pair in all[1..].chunks(2) {
            assert!(pair[0].0, "{name}: the device speaks");
            let (kind, body) = &pair[0].1;
            let step = give(&mut s, *kind, body);
            if *kind == 26 {
                buttons += 1;
                assert!(matches!(step.events[..], [Event::LookAtDevice(_)]));
                assert_eq!(sent(&step.send), [(27, vec![])]);
                assert_eq!(pair[1], (false, (27, vec![])));
                continue;
            }
            assert_eq!(*kind, 21);
            seen += 1;
            let Some((_, (reply, theirs))) = pair.get(1) else {
                result = Some(step.events);
                continue;
            };
            assert_eq!(*reply, 22);
            let (kind, ours) = one(&step);
            assert_eq!(kind, 22);
            let inner = |b: &[u8]| {
                let f = fields(b);
                assert_eq!(f.len(), 1);
                fields(&bytes(&f, 1))
            };
            let (ours, theirs) = (inner(&ours), inner(theirs));
            match (&ours[..], &theirs[..]) {
                ([(a, V::B(x))], [(b, V::B(y))]) => {
                    assert_eq!(a, b);
                    // A previous input's empty script type and count of keys.
                    same_meaning(&fields(x), &fields(y), &[(15, 0), (20, 0), (1, 0), (6, 0)]);
                }
                _ => same_meaning(&ours, &theirs, &[(9, 0)]),
            }
        }
        assert_eq!((seen, buttons), (requests, 3), "{name}");
        assert_eq!(result, Some(vec![Event::Signed(signed)]), "{name}");
        assert_eq!(s.receive(&[0; 64]).unwrap_err(), Misuse::Over);
    }
}

fn wallets() -> [Wallet; 2] {
    [wallet(ScriptKind::P2wpkh), wallet(ScriptKind::P2tr)]
}

/// Change on the internal chain, none at all, and the owner's own receive
/// address, for both address types. The software device sees only the replies.
#[test]
fn a_device_can_sign_from_the_replies_alone() {
    for w in wallets() {
        for (p, change) in [
            (payment(&w, &[(w.script(1, 4), 59_000)]), 1),
            (payment(&w, &[]), 0),
            (move_to_self(&w, 9), 0),
        ] {
            let (mut s, st) = open_signing(&p);
            let d = learn(&mut s, &w, &st, p.network);
            assert_eq!(d.tx, p.unsigned);
            // Everything but change is shown to the owner on the device.
            assert_eq!(d.shown.len(), p.unsigned.outputs.len() - change);
            assert_eq!(d.shown[0].1, p.unsigned.outputs[0].value);
            let step = d.finish(&mut s, &d.pieces());
            let [Event::Signed(tx)] = &step.events[..] else {
                panic!("{:?}", step.events)
            };
            assert_eq!(*tx, d.pieces().concat());
            assert_eq!(parse_tx(tx, true).unwrap().txid(), p.unsigned.txid());
        }
    }
}

/// The TxAck bodies, written by hand from the table in §7.
#[test]
fn replies_by_hand() {
    let w = wallet(ScriptKind::P2wpkh);
    let p = payment(&w, &[(w.script(1, 4), 59_000)]);
    let (mut s, st) = open_signing(&p);
    assert_eq!(
        encode(&st),
        // 2 outputs, 2 inputs, "Regtest", version 2, locktime 150, grouped.
        hex("0802 1002 1a0752656774657374 2002 289601 7801")
    );
    let mut raw = |r: &[u8]| one(&give(&mut s, 21, r)).1;
    let id = |n: usize| display(&p.funding[n].txid());
    let hx = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let script = |s: &[u8]| hx(s);

    // Input 0: 84'/1'/0'/0/0, a zero index, sequence fffffffd, P2WPKH, 60,000.
    let input = format!(
        "08d480808008088180808008088080808008080008001220{}180028fdffffff0f300340e0d403",
        hx(&id(0))
    );
    let whole = format!(
        "0a{:02x}12{:02x}{input}",
        input.len() / 2 + 2,
        input.len() / 2
    );
    assert_eq!(hx(&raw(&request(0, Some(0), None, &[]))), whole);

    // Payee: address text (BIP 173 of bytes 01..14 on regtest), 50,000, 0.
    let address = b"bcrt1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc57qxqzy";
    let got = raw(&request(1, Some(0), None, &[]));
    assert_eq!(got[..2], [0x0a, 0x36]);
    assert_eq!(got[2..6], [0x2a, 0x34, 0x0a, 0x2c]);
    assert_eq!(got[6..38], address[..32]);
    assert_eq!(hx(&got[50..]), "18d086032000");

    // Change: 84'/1'/0'/1/4, 59,000, type 4.
    assert_eq!(
        raw(&request(1, Some(1), None, &[])),
        hex("0a1e 2a1c 10d480808008 108180808008 108080808008 1001 1004 18f8cc03 2004")
    );

    // Previous transaction 0: version 2, a zero locktime, 1 input, 1 output.
    assert_eq!(
        hx(&raw(&request(2, None, Some(&id(0)), &[]))),
        "0a080802200030013801"
    );
    // Its input: txid 00.., index 3, an empty scriptSig, sequence fffffffe.
    assert_eq!(
        hx(&raw(&request(0, Some(0), Some(&id(0)), &[]))),
        format!("0a2e122c1220{}1803220028feffffff0f", "00".repeat(32))
    );
    assert_eq!(
        hx(&raw(&request(1, Some(0), Some(&id(0)), &[]))),
        format!("0a1e1a1c08e0d4031216{}", script(&w.script(0, 0)))
    );
    // Previous transaction 1: locktime 35, three outputs.
    assert_eq!(
        hx(&raw(&request(2, None, Some(&id(1)), &[]))),
        "0a080802202330013803"
    );

    // Taproot spends with type 5 and marks change with type 6.
    let w = wallet(ScriptKind::P2tr);
    let p = payment(&w, &[(w.script(1, 4), 59_000)]);
    let (mut s, _) = open_signing(&p);
    let f = fields(&bytes(&ask(&mut s, &request(0, Some(1), None, &[])), 2));
    assert_eq!((int(&f, 6), int(&f, 3), int(&f, 8)), (5, 2, 50_000));
    let f = fields(&bytes(&ask(&mut s, &request(1, Some(1), None, &[])), 5));
    assert_eq!(int(&f, 4), 6);
}

#[test]
fn repeated_and_reordered_requests_get_the_same_replies() {
    let w = wallet(ScriptKind::P2wpkh);
    let p = payment(&w, &[(w.script(1, 4), 59_000)]);
    let ids = [0, 1].map(|n| display(&p.funding[n].txid()));
    let mut all = vec![];
    for n in [0, 1] {
        all.push(request(0, Some(n), None, &[]));
        all.push(request(1, Some(n), None, &[]));
        all.push(request(2, None, Some(&ids[n as usize]), &[]));
        all.push(request(0, Some(0), Some(&ids[n as usize]), &[]));
        all.push(request(1, Some(0), Some(&ids[n as usize]), &[]));
    }
    let run = |order: &[usize]| {
        let (mut s, _) = open_signing(&p);
        let mut got = vec![None; all.len()];
        for n in order {
            let r = ask(&mut s, &all[*n]);
            let before = got[*n].replace(r.clone());
            assert!(before.is_none_or(|b| b == r), "request {n} repeated");
        }
        got
    };
    let n = all.len();
    let forward: Vec<_> = (0..n).collect();
    let first = run(&forward);
    assert_eq!(run(&(0..n).rev().collect::<Vec<_>>()), first);
    assert_eq!(
        run(&(0..3 * n).map(|k| k * 7 % n).collect::<Vec<_>>()),
        first
    );
}

// ---------------------------------------------------------------- Hostile

fn refused(p: &Payment, body: &[u8]) -> Reason {
    let (mut s, _) = open_signing(p);
    let step = give(&mut s, 21, body);
    let end = stopping(&step);
    assert_eq!(end.after, After::SignatureMayExist);
    end.reason.clone()
}

#[test]
fn requests_outside_the_plan_are_refused() {
    use RequestError::*;
    let w = wallet(ScriptKind::P2wpkh);
    let p = payment(&w, &[(w.script(1, 4), 59_000)]);
    let id = display(&p.funding[0].txid());
    let request_error = |e| Reason::Request(e);
    for (body, want) in [
        (request(0, Some(2), None, &[]), Index(2)),
        (request(1, Some(2), None, &[]), Index(2)),
        (request(0, Some(0xffff_ffff), None, &[]), Index(u32::MAX)),
        (request(0, Some(1), Some(&id), &[]), Index(1)),
        (request(1, Some(1), Some(&id), &[]), Index(1)),
        // A foreign ID, ours in the wrong byte order, and wrong lengths.
        (request(2, None, Some(&[7; 32]), &[]), ForeignTx),
        (request(2, None, Some(&p.funding[0].txid()), &[]), ForeignTx),
        (request(0, Some(0), Some(&id[..31]), &[]), ForeignTx),
        (request(0, Some(0), Some(&[]), &[]), ForeignTx),
        (request(4, Some(0), None, &[]), Type(4)),
        (request(5, Some(0), Some(&id), &[]), Type(5)),
        (request(6, Some(0), Some(&id), &[]), Type(6)),
        (request(7, Some(0), None, &[]), Type(7)),
        (request(99, None, None, &[]), Type(99)),
    ] {
        assert_eq!(refused(&p, &body), request_error(want));
    }
    let missing = |f| Reason::Body(21, BodyError::Missing(f));
    // No type; types 0 and 1 without an index; type 2 without an ID.
    assert_eq!(refused(&p, &b(2, &i(1, 0))), missing(1));
    assert_eq!(refused(&p, &request(0, None, None, &[])), missing(1));
    assert_eq!(refused(&p, &request(1, None, Some(&id), &[])), missing(1));
    assert_eq!(refused(&p, &request(2, Some(0), None, &[])), missing(2));
    assert_eq!(refused(&p, &i(1, 0)), missing(1));
    // Type 2 never has an index, and type 3 has neither (brief §4).
    let outside = |f| Reason::Body(21, BodyError::Range(f));
    assert_eq!(
        refused(&p, &request(2, Some(0), Some(&id), &[])),
        outside(1)
    );
    for (index, txid) in [(Some(0), None), (None, Some(&id[..]))] {
        assert_eq!(refused(&p, &request(3, index, txid, &[])), outside(2));
    }
    // A field that the brief does not list is skipped there too: with one, the
    // session ends for the same reason as without, that nothing is signed.
    let reason = |body: &[u8]| {
        let (mut s, _) = open_signing(&p);
        ended(&give(&mut s, 21, body)).reason.clone()
    };
    let newer = [i(1, 3), b(2, &i(9, 1))].concat();
    assert_eq!(reason(&newer), reason(&request(3, None, None, &[])));
    // Signature and index come together.
    assert_eq!(
        refused(&p, &request(0, Some(0), None, &i(1, 0))),
        missing(2)
    );
    assert_eq!(
        refused(&p, &request(0, Some(0), None, &b(2, &[1]))),
        missing(1)
    );
}

/// 2 inputs, 2 outputs; previous transactions of 1 in + 1 out and 1 in + 3 out:
/// 16 + 8 × 4 + 4 × (3 + 5) = 80.
#[test]
fn endless_requests_are_refused_at_the_limit() {
    let w = wallet(ScriptKind::P2wpkh);
    let p = payment(&w, &[(w.script(1, 4), 59_000)]);
    let (mut s, _) = open_signing(&p);
    let r = request(0, Some(0), None, &[]);
    for _ in 0..80 {
        ask(&mut s, &r);
    }
    let step = give(&mut s, 21, &r);
    assert_eq!(
        stopping(&step).reason,
        Reason::Request(RequestError::TooMany)
    );

    // Both inputs from one transaction count it twice. Without one (P2TR), it
    // counts nothing: 16 + 8 × 3 = 40.
    let w = wallet(ScriptKind::P2tr);
    let p = payment(&w, &[]);
    let (mut s, _) = Session::sign(p.plan_with(&[]).unwrap());
    feed(&mut s, 17, &encode(&healthy()));
    feed(&mut s, 12, &encode(&public_key(&p.enrollment)));
    for _ in 0..40 {
        ask(&mut s, &r);
    }
    let step = give(&mut s, 21, &r);
    assert_eq!(
        stopping(&step).reason,
        Reason::Request(RequestError::TooMany)
    );
}

#[test]
fn signatures_and_size_are_limited() {
    let w = wallet(ScriptKind::P2wpkh);
    let p = payment(&w, &[(w.script(1, 4), 59_000)]);
    let sig = |n: u64| [i(1, n), b(2, &[1])].concat();
    let r = |results: &[u8]| request(0, Some(0), None, results);
    let bad = |n| Reason::Request(RequestError::Signature(n));

    assert_eq!(refused(&p, &r(&sig(2))), bad(2));
    assert_eq!(refused(&p, &r(&sig(0xffff_ffff))), bad(u32::MAX));
    // No index passes 32 bits: 2^32 is not input 0.
    let range = Reason::Body(21, BodyError::Range(1));
    assert_eq!(refused(&p, &r(&sig(1 << 32))), range);
    assert_eq!(refused(&p, &request(1 << 32, Some(0), None, &[])), range);
    assert_eq!(refused(&p, &request(0, Some(1 << 32), None, &[])), range);
    let (mut s, _) = open_signing(&p);
    ask(&mut s, &r(&sig(1)));
    assert_eq!(stopping(&give(&mut s, 21, &r(&sig(1)))).reason, bad(1));

    let limit = p.unsigned.serialize_no_witness().len() + 2 + 2 * 110;
    let too_long = Reason::Request(RequestError::TxTooLong);
    assert_eq!(refused(&p, &r(&b(3, &vec![0; limit + 1]))), too_long);
    let (mut s, _) = open_signing(&p);
    ask(&mut s, &r(&b(3, &vec![0; limit])));
    assert_eq!(
        stopping(&give(&mut s, 21, &r(&b(3, &[0])))).reason,
        too_long
    );
}

#[test]
fn a_bad_result_is_never_released() {
    let w = wallet(ScriptKind::P2wpkh);
    let p = payment(&w, &[(w.script(1, 4), 59_000)]);
    let finish = |change: &dyn Fn(&mut Fake, &mut Vec<Vec<u8>>)| {
        let (mut s, st) = open_signing(&p);
        let mut d = learn(&mut s, &w, &st, p.network);
        let mut pieces = d.pieces();
        change(&mut d, &mut pieces);
        let step = d.finish(&mut s, &pieces);
        let end = ended(&step).clone();
        assert_eq!(end.after, After::SignatureMayExist);
        end.reason
    };
    // An output amount changed on the wire (after version, marker, two inputs
    // of 41 bytes and two counts).
    let amount = 4 + 2 + 1 + 2 * 41 + 1;
    assert_eq!(
        finish(&|_, p| p[0][amount] ^= 1),
        Reason::BadTransaction(vec![SignedFinding::NotApproved])
    );
    // The last byte of input 1's S value: 4 locktime, 34 key push, 1 sighash.
    assert_eq!(
        finish(&|_, p| {
            let at = p[1].len() - 4 - 34 - 2;
            p[1][at] ^= 1
        }),
        Reason::BadTransaction(vec![SignedFinding::BadSignature(1)])
    );
    assert_eq!(
        finish(&|_, p| {
            p[1].pop();
        }),
        Reason::Request(RequestError::Incomplete)
    );
    assert_eq!(
        finish(&|_, p| p[0].clear()),
        Reason::Request(RequestError::Incomplete)
    );
    // A PSBT is not what a Trezor returns.
    assert_eq!(
        finish(&|_, p| {
            p[0] = b"psbt\xff\x00".to_vec();
            p[1].clear();
        }),
        Reason::Request(RequestError::Incomplete)
    );
    // The unsigned transaction, complete but without witnesses.
    let bare = p.unsigned.serialize_no_witness();
    assert_eq!(
        finish(&|_, p| {
            p[0] = bare.clone();
            p[1].clear();
        }),
        Reason::BadTransaction(vec![
            SignedFinding::WitnessShape(0),
            SignedFinding::WitnessShape(1)
        ])
    );

    // Finished with a good transaction but only one of two signatures reported.
    let (mut s, st) = open_signing(&p);
    let d = learn(&mut s, &w, &st, p.network);
    let last = d.result(1, &d.pieces().concat());
    let step = give(&mut s, 21, &request(3, None, None, &last));
    assert_eq!(ended(&step).reason, Reason::Request(RequestError::Unsigned));
}

#[test]
fn an_early_end_never_says_not_signed() {
    let w = wallet(ScriptKind::P2wpkh);
    let p = payment(&w, &[(w.script(1, 4), 59_000)]);
    let may = After::SignatureMayExist;

    // Unplugged after the first signature.
    let (mut s, st) = open_signing(&p);
    let d = learn(&mut s, &w, &st, p.network);
    ask(
        &mut s,
        &request(0, Some(0), None, &d.result(0, &d.pieces()[0])),
    );
    let end = s.disconnected().unwrap();
    assert_eq!((end.reason, end.after), (Reason::Disconnected, may));
    assert_eq!(s.disconnected(), Err(Misuse::Over));

    // Unplugged just after SignTx, declined on the device, a broken packet.
    let (mut s, _) = open_signing(&p);
    assert_eq!(s.disconnected().unwrap().after, may);
    let (mut s, _) = open_signing(&p);
    let step = give(&mut s, 3, &[i(1, 4), b(2, b"Cancelled")].concat());
    let end = ended(&step);
    assert_eq!(end.after, may);
    let Reason::Device(f) = &end.reason else {
        panic!()
    };
    assert_eq!((f.kind, &f.text[..]), (FailureKind::Cancelled, "Cancelled"));
    let (mut s, _) = open_signing(&p);
    let step = s.receive(&[0; 64]).unwrap();
    assert_eq!(ended(&step).after, may);
    assert_eq!(ended(&step).reason, Reason::Packet(PacketError::Marker));

    // Cancelled on the phone, then unplugged before the device answers.
    let (mut s, _) = open_signing(&p);
    let step = s.cancel().unwrap();
    assert_eq!(stopping(&step).after, may);
    let end = s.disconnected().unwrap();
    assert_eq!((end.reason, end.after), (Reason::Cancelled, may));

    // Before SignTx there is nothing to sign.
    let (mut s, _) = Session::sign(p.plan());
    feed(&mut s, 17, &encode(&healthy()));
    assert_eq!(s.disconnected().unwrap().after, After::Nothing);
}

#[test]
fn a_changed_account_stops_before_sign_tx() {
    let w = wallet(ScriptKind::P2wpkh);
    let p = payment(&w, &[(w.script(1, 4), 59_000)]);
    let answer = |e: &Enrollment| {
        let (mut s, _) = Session::sign(p.plan());
        feed(&mut s, 17, &encode(&healthy()));
        ended(&give(&mut s, 12, &encode(&public_key(e)))).clone()
    };
    let mut other_key = p.enrollment.clone();
    other_key.xpub.key = p.enrollment.xpub.child(0).unwrap().key;
    let mut other_code = p.enrollment.clone();
    other_code.xpub.chain_code[0] ^= 1;
    let mut other_parent = p.enrollment.clone();
    other_parent.xpub.parent_fingerprint[0] ^= 1;
    let mut other_master = p.enrollment.clone();
    other_master.fingerprint[3] ^= 1;
    for e in [other_key, other_code, other_parent, other_master] {
        let end = answer(&e);
        assert_eq!(end.reason, Reason::AccountChanged);
        assert_eq!(end.after, After::Nothing);
    }
}

#[test]
fn plans_need_the_owners_confirm_and_verified_evidence() {
    let w = wallet(ScriptKind::P2wpkh);
    let p = payment(&w, &[(w.script(1, 4), 59_000)]);
    let make = |prev: &[Tx]| p.plan_with(prev).err();
    assert_eq!(make(&p.funding), None);

    // A permit for another payment.
    let other = payment(&w, &[(w.script(1, 5), 59_000)]);
    let (permit, _, _) = other.confirm();
    let (_, ctx, psbt) = p.confirm();
    let plan =
        |permit, ctx: &_, psbt: &_, e: &_, n| Plan::new(permit, ctx, psbt, e, n, &p.funding).err();
    let e = &p.enrollment;
    let reg = Network::Regtest;
    assert_eq!(
        plan(permit, &ctx, &psbt, e, reg),
        Some(PlanError::NotConfirmed)
    );

    // The confirmed txid on a transaction that pays 500 sat more in fees.
    let (permit, ctx, mut psbt) = p.confirm();
    psbt.outputs[1].txout.value -= 500;
    assert_eq!(
        plan(permit, &ctx, &psbt, e, reg),
        Some(PlanError::NotConfirmed)
    );

    // The same transaction, no longer a MATCH.
    let (permit, mut ctx, psbt) = p.confirm();
    ctx.rules.payment_cap = 1;
    assert!(matches!(
        plan(permit, &ctx, &psbt, e, reg),
        Some(PlanError::NotMatched(_))
    ));

    // An account that is not the one the checker used, or on another network.
    let (permit, ctx, psbt) = p.confirm();
    let mut wrong = e.clone();
    wrong.fingerprint[0] ^= 1;
    assert_eq!(
        plan(permit, &ctx, &psbt, &wrong, reg),
        Some(PlanError::NotDerived)
    );
    let (permit, ctx, psbt) = p.confirm();
    assert_eq!(
        plan(permit, &ctx, &psbt, e, Network::Mainnet),
        Some(PlanError::Account(BadAccount::Path))
    );

    // Previous transactions: missing, or a different one offered.
    let at = |n: usize| p.unsigned.inputs[n].prevout;
    assert_eq!(make(&p.funding[..1]), Some(PlanError::MissingPrevTx(at(1))));
    let mut forged = p.funding[0].clone();
    forged.outputs[0].value += 1;
    let forged = [forged, p.funding[1].clone()];
    assert_eq!(make(&forged), Some(PlanError::MissingPrevTx(at(0))));
}

/// The chain source and a previous transaction that disagree about a P2TR
/// input's funding.
#[test]
fn conflicting_funding_is_refused() {
    let w = wallet(ScriptKind::P2tr);
    let p = payment(&w, &[(w.script(1, 4), 59_000)]);
    let (permit, mut ctx, mut psbt) = p.confirm();
    let at: OutPoint = p.unsigned.inputs[0].prevout;
    let said = TxOut {
        value: 61_000,
        script: w.script(0, 0),
    };
    for (n, i) in psbt.inputs.iter_mut().enumerate() {
        i.non_witness_utxo = None;
        i.witness_utxo = Some(if n == 0 {
            said.clone()
        } else {
            p.spent()[1].clone()
        });
    }
    ctx.chain.utxos.push((at, said));
    assert_eq!(
        Plan::new(permit, &ctx, &psbt, &p.enrollment, p.network, &p.funding).err(),
        Some(PlanError::FundingMismatch(at))
    );
}
