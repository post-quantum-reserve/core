//! The approval state and timed hold (`aegis/phone-verifier.md` §4.2, §4.3,
//! §5.2, §5.3, §5.6), driven through [`aegis_check::state::State`].
//!
//! The base is the honest P01 vector `p01_00` from `Vectors.lean`: one 200,000
//! sat input, 50,000 to the payee `payee`, 149,000 change to internal index 0,
//! fee 1,000, so the debit is 51,000. Its rules: payment cap 150,000, 24 h cap
//! 300,000, 30 d cap 1,000,000, payee cap 100,000. Every expected value below is
//! worked by hand from those numbers and the spec.

mod support;

use aegis_check::rules::*;
use aegis_check::state::*;
use aegis_check::time::Clocks;

const NOW: u64 = 1_800_000_000;
const BOB: &str = "00147777777777777777777777777777777777777777";

#[derive(Default)]
struct Mem {
    commits: Vec<State>,
}

impl Store for Mem {
    type Error = ();
    fn commit(&mut self, s: &State) -> Result<(), ()> {
        self.commits.push(s.clone());
        Ok(())
    }
}

struct Broken;

impl Store for Broken {
    type Error = &'static str;
    fn commit(&mut self, _: &State) -> Result<(), &'static str> {
        Err("disk full")
    }
}

struct Base {
    state: State,
    ctx: Context,
    psbt: Psbt,
}

fn base() -> Base {
    let v = support::lean_vectors()
        .into_iter()
        .find(|v| v.name == "p01_00")
        .unwrap();
    assert_eq!(v.ctx.now, NOW);
    let mut state = State::new(v.ctx.rules.clone());
    state.window = v.ctx.account.window;
    state.payees = v
        .ctx
        .payees
        .iter()
        .map(|e| PayeeEntry {
            name: e.name.clone(),
            addresses: e
                .scripts
                .iter()
                .map(|s| PayeeAddress {
                    script: s.clone(),
                    added_at: e.enrolled_at,
                    method: Method::Scanned,
                })
                .collect(),
            cooling_off: e.cooling_off,
            cap: e.cap,
            day_cap: e.day_cap,
            month_cap: e.month_cap,
        })
        .collect();
    Base {
        state,
        ctx: v.ctx,
        psbt: v.psbt,
    }
}

impl Base {
    fn ext(&self, now: u64) -> External {
        let mut chain = self.ctx.chain.clone();
        chain.synced_at = now - 60;
        chain.mtp = now;
        External {
            now,
            account: self.ctx.account.clone(),
            chain,
            intended: None,
        }
    }

    /// The base transaction with another txid, change to internal `change`
    /// and the payee output paid to `payee_script`.
    fn tx(&self, id: u8, change: u32, payee_script: &str) -> Psbt {
        let mut p = self.psbt.clone();
        p.txid = [id; 32];
        let k = self
            .ctx
            .account
            .keys
            .iter()
            .find(|k| k.chain == Chain::Internal && k.index == change)
            .unwrap();
        p.outputs[1].txout.script = k.script.clone();
        p.outputs[1].derivations[0].origin = k.origin.clone();
        p.outputs[0].txout.script = support::hex(payee_script);
        p
    }

    fn payee_script(&self) -> String {
        support::to_hex(&self.ctx.payees[0].scripts[0])
    }

    fn check(&self, now: u64, p: &Psbt) -> (Decision, Vec<Finding>) {
        let ctx = self.state.context(self.ext(now), p);
        let fs = findings(&ctx, p);
        (verdict(&fs), fs)
    }
}

fn shown(r: Result<Confirmed, Error<()>>) -> Txid {
    match r {
        Ok(Confirmed::Show(q)) => q.txid,
        other => panic!("expected the QR, got {other:?}"),
    }
}

#[test]
fn context_round_trips_the_vector() {
    let b = base();
    let mut ext = b.ext(NOW);
    ext.chain = b.ctx.chain.clone();
    assert_eq!(b.state.context(ext, &b.psbt), b.ctx);
    assert_eq!(check(&b.ctx, &b.psbt), Decision::Matched);
}

#[test]
fn match_records_debit_payee_amount_and_change_before_the_qr() {
    let mut b = base();
    let mut store = Mem::default();
    let p = b.psbt.clone();
    assert_eq!(shown(b.state.confirm(&mut store, b.ext(NOW), &p)), p.txid);
    let a = b.state.approval(&p.txid).unwrap();
    assert_eq!(a.debit, 51_000);
    assert_eq!(
        a.paid,
        vec![Paid {
            payee: "payee".into(),
            script: p.outputs[0].txout.script.clone(),
            amount: 50_000,
        }]
    );
    assert_eq!(a.reserved, vec![p.outputs[1].txout.script.clone()]);
    assert_eq!(a.status, Status::Released);
    assert_eq!(a.hold, None);
    assert_eq!(store.commits, vec![b.state.clone()]);
}

#[test]
fn a_failed_write_changes_nothing_and_shows_nothing() {
    let mut b = base();
    let before = b.state.clone();
    let p = b.psbt.clone();
    assert_eq!(
        b.state.confirm(&mut Broken, b.ext(NOW), &p),
        Err(Error::Store("disk full"))
    );
    assert_eq!(b.state, before);
    assert_eq!(b.state.cancel(&mut Broken, &p.txid), Err(Error::NotHeld));
}

#[test]
fn the_same_txid_is_counted_once() {
    let mut b = base();
    let mut store = Mem::default();
    let p = b.psbt.clone();
    shown(b.state.confirm(&mut store, b.ext(NOW), &p));
    shown(b.state.confirm(&mut store, b.ext(NOW + 60), &p));
    assert_eq!(b.state.approvals.len(), 1);
    assert_eq!(store.commits.len(), 1);
    // Its own reservation still counts as unused for it (§5.3).
    assert_eq!(b.check(NOW + 60, &p).0, Decision::Matched);
}

#[test]
fn reserved_change_unused_on_chain_is_change_for_another_transaction() {
    let mut b = base();
    let mut store = Mem::default();
    let p = b.psbt.clone();
    shown(b.state.confirm(&mut store, b.ext(NOW), &p));
    let reuse = b.tx(0xb1, 0, &b.payee_script());
    let change = p.outputs[1].txout.script.clone();
    // Once a payment to it is on chain the address is used, for both (§5.3).
    let mut ext = b.ext(NOW);
    ext.chain.used.push(change.clone());
    assert!(matches!(
        b.state.confirm(&mut store, ext, &reuse),
        Err(Error::NotApprovable(Decision::Reject, fs)) if fs.contains(&Finding::UnknownOutput(change.clone()))
    ));
    assert_eq!(b.check(NOW, &reuse).0, Decision::Matched);
    shown(b.state.confirm(&mut store, b.ext(NOW), &reuse));
    // Each approval holds its own reservation and its own debit.
    for q in [&p, &reuse] {
        let a = b.state.approval(&q.txid).unwrap();
        assert_eq!((a.debit, &a.reserved), (51_000, &vec![change.clone()]));
    }
    let fresh = b.tx(0xb2, 1, &b.payee_script());
    assert_eq!(b.check(NOW, &fresh).0, Decision::Matched);
}

/// Month cap tightened to 100,000 after a 51,000 approval: a second 51,000
/// debit makes 102,000 in 30 days, so WAIT for 24 h from Confirm.
fn held_on_month_cap() -> (Base, Mem, Psbt) {
    let mut b = base();
    let mut store = Mem::default();
    let p = b.psbt.clone();
    shown(b.state.confirm(&mut store, b.ext(NOW), &p));
    assert_eq!(
        b.state.set(
            &mut store,
            Setting::MonthCap(100_000),
            Clocks::new(NOW, NOW)
        ),
        Ok(NOW)
    );
    let t = NOW + 600;
    let q = b.tx(0xc1, 1, &b.payee_script());
    let (d, fs) = b.check(t, &q);
    assert_eq!(d, Decision::Wait);
    assert_eq!(fs, vec![Finding::MonthCapExceeded(102_000)]);
    assert_eq!(
        b.state.confirm(&mut store, b.ext(t), &q),
        Ok(Confirmed::Held {
            txid: q.txid,
            release_at: t + 86_400
        })
    );
    let a = b.state.approval(&q.txid).unwrap();
    assert_eq!(a.status, Status::Held);
    assert_eq!(
        a.hold,
        Some(HoldRecord {
            txid: q.txid,
            confirmed_at: t,
            tip_at_confirm: 200,
            caps: vec![(CapKind::Month, 100_000)],
        })
    );
    // Reserved and counted from Confirm, while still held (§5.2).
    assert_eq!(a.debit, 51_000);
    assert_eq!(a.reserved, vec![q.outputs[1].txout.script.clone()]);
    (b, store, q)
}

#[test]
fn a_held_payment_releases_after_a_day_and_a_recheck() {
    let (mut b, mut store, q) = held_on_month_cap();
    let release = NOW + 600 + 86_400;
    assert_eq!(
        b.state
            .confirm(&mut store, b.ext(NOW + 700), &q)
            .map(|c| matches!(c, Confirmed::Held { .. })),
        Ok(true),
        "confirming again reports the running hold"
    );
    assert_eq!(
        b.state.release(&mut store, b.ext(release - 1), &q),
        Err(Error::TooEarly {
            release_at: release
        })
    );
    // The tip's median time past is still behind: the release time is read
    // on the rules' clock, the earlier of the two, so it is still too early.
    let mut ext = b.ext(release);
    ext.chain.mtp = release - 1;
    assert_eq!(
        b.state.release(&mut store, ext.clone(), &q),
        Err(Error::TooEarly {
            release_at: release
        })
    );
    // And the rules agree: on the same clocks they still say WAIT.
    let ctx = b.state.context(ext, &q);
    assert_eq!(check(&ctx, &q), Decision::Wait);
    assert_eq!(
        b.state
            .release(&mut store, b.ext(release), &q)
            .unwrap()
            .txid,
        q.txid
    );
    assert_eq!(b.state.approval(&q.txid).unwrap().status, Status::Released);
    assert_eq!(
        b.state.cancel(&mut store, &q.txid),
        Err(Error::NotHeld),
        "a payment shown to the signer cannot be cancelled"
    );
}

/// While the median time past still lags the release time, a REJECT, a
/// HOLD or a changed transaction is reported before the timed hold (§5.6:
/// REJECT, then HOLD, then WAIT).
#[test]
fn release_reports_reject_hold_and_changes_before_the_timed_hold() {
    let (mut b, mut store, q) = held_on_month_cap();
    let release = NOW + 600 + 86_400;
    let mut lagging = b.ext(release);
    lagging.chain.mtp = release - 1;
    // Same txid, other funding: changed, not too early.
    assert_eq!(
        b.state.release(&mut store, lagging.clone(), &refunded(&q)),
        Err(Error::Changed)
    );
    // A disallowed sighash is a REJECT.
    let mut bad = q.clone();
    bad.inputs[0].sighash = Some(2);
    assert!(matches!(
        b.state.release(&mut store, lagging, &bad),
        Err(Error::NotApprovable(Decision::Reject, _))
    ));
    // The phone clock jumped two days without a sync: HOLD, as the Lean
    // vector r_hold_clock_jump expects, not too early.
    let mut unsynced = b.ext(NOW + 172_800);
    unsynced.chain.synced_at = NOW - 60;
    unsynced.chain.mtp = NOW;
    assert!(matches!(
        b.state.release(&mut store, unsynced, &q),
        Err(Error::NotApprovable(Decision::Hold, _))
    ));
    assert_eq!(b.state.approval(&q.txid).unwrap().status, Status::Held);
}

/// A loosening due by the release time counts when deciding whether waiting
/// helps: the cap tightened and loosened again in the Confirm's second is
/// back by the release time, so release is only too early, not refused.
#[test]
fn a_loosening_due_by_the_release_time_makes_release_only_too_early() {
    let (mut b, mut store, q) = held_on_month_cap();
    let release = NOW + 600 + 86_400;
    let at = Clocks::new(NOW + 600, NOW + 600);
    assert_eq!(
        b.state.set(&mut store, Setting::MonthCap(90_000), at),
        Ok(NOW + 600)
    );
    assert_eq!(
        b.state.set(&mut store, Setting::MonthCap(5_000_000), at),
        Ok(release)
    );
    assert_eq!(
        b.state.release(&mut store, b.ext(NOW + 2000), &q),
        Err(Error::TooEarly {
            release_at: release
        })
    );
    assert_eq!(
        b.state
            .release(&mut store, b.ext(release), &q)
            .map(|s| s.txid),
        Ok(q.txid)
    );
}

#[test]
fn tightening_applies_to_a_waiting_payment_and_loosening_waits() {
    let (mut b, mut store, q) = held_on_month_cap();
    let release = NOW + 600 + 86_400;
    // Raising the cap is a loosening: it takes effect a day later.
    assert_eq!(
        b.state.set(
            &mut store,
            Setting::MonthCap(5_000_000),
            Clocks::new(NOW + 900, NOW + 900)
        ),
        Ok(NOW + 900 + 86_400)
    );
    assert_eq!(
        b.state
            .settled(Clocks::new(NOW + 900, NOW + 900))
            .rules
            .month_cap,
        100_000
    );
    assert_eq!(
        b.state
            .settled(Clocks::new(NOW + 900 + 86_400, NOW + 900 + 86_400))
            .rules
            .month_cap,
        5_000_000
    );
    // Tightening replaces the pending loosening and applies at once.
    assert_eq!(
        b.state.set(
            &mut store,
            Setting::MonthCap(90_000),
            Clocks::new(NOW + 1000, NOW + 1000)
        ),
        Ok(NOW + 1000)
    );
    assert!(b.state.pending.is_empty());
    assert_eq!(b.state.rules.month_cap, 90_000);
    // The hold recorded a 100,000 limit; the limit is now lower, so not covered.
    // Waiting for the release time would not help, so the cap is reported
    // now rather than as too early.
    assert!(matches!(
        b.state.release(&mut store, b.ext(NOW + 2000), &q),
        Err(Error::NotApprovable(Decision::Wait, ref fs))
            if fs.contains(&Finding::MonthCapExceeded(102_000))
    ));
    assert!(matches!(
        b.state.release(&mut store, b.ext(release), &q),
        Err(Error::NotApprovable(Decision::Wait, ref fs))
            if fs == &vec![Finding::MonthCapExceeded(102_000)]
    ));
    assert_eq!(b.state.approval(&q.txid).unwrap().status, Status::Held);
}

#[test]
fn loosening_any_rule_is_deferred() {
    let mut b = base();
    let mut s = Mem::default();
    let day = NOW + 86_400;
    for (setting, now_or_later) in [
        (Setting::PaymentCap(150_001), day),
        (Setting::PaymentCap(149_999), NOW),
        (Setting::FeeCap(20_001), day),
        (Setting::FeeRateCap(24), NOW),
        (Setting::AllowRbf(false), NOW),
        (Setting::AllowRbf(true), day),
        (Setting::Window(Chain::Internal, 21), day),
        (Setting::Window(Chain::External, 20), NOW),
        (Setting::PayeeCap("payee".into(), None), day),
        (Setting::PayeeDayCap("payee".into(), Some(1)), NOW),
        (Setting::PayeeDayCap("payee".into(), Some(2)), day),
        (Setting::CoolingOff("payee".into(), 2 * 86_400), NOW),
        (Setting::CoolingOff("payee".into(), 86_400), day),
    ] {
        assert_eq!(
            b.state.set(&mut s, setting.clone(), Clocks::new(NOW, NOW)),
            Ok(now_or_later),
            "{setting:?}"
        );
    }
    assert_eq!(
        b.state.set(
            &mut s,
            Setting::Window(Chain::Internal, 1001),
            Clocks::new(NOW, NOW)
        ),
        Err(Error::WindowTooLarge)
    );
    assert_eq!(
        b.state.set(
            &mut s,
            Setting::CoolingOff("payee".into(), 86_399),
            Clocks::new(NOW, NOW)
        ),
        Err(Error::CoolingOffTooShort)
    );
    assert_eq!(
        b.state.set(
            &mut s,
            Setting::PayeeCap("nobody".into(), None),
            Clocks::new(NOW, NOW)
        ),
        Err(Error::UnknownPayee)
    );
}

#[test]
fn cancel_needs_no_unlock_and_frees_the_caps() {
    let (mut b, mut store, q) = held_on_month_cap();
    let reuse = b.tx(0xc2, 1, &b.payee_script());
    // The held payment counts: 51,000 three times.
    assert_eq!(
        b.check(NOW + 700, &reuse).1,
        vec![Finding::MonthCapExceeded(153_000)]
    );
    b.state.cancel(&mut store, &q.txid).unwrap();
    assert_eq!(b.state.approval(&q.txid), None);
    // Nothing was shown, so no tombstone: the same txid can be confirmed
    // again and starts a new hold.
    assert!(b.state.spent.is_empty());
    let again = b
        .state
        .clone()
        .confirm(&mut Mem::default(), b.ext(NOW + 700), &q);
    assert!(
        matches!(again, Ok(Confirmed::Held { txid, .. }) if txid == q.txid),
        "{again:?}"
    );
    // The 30-day total is back to 51,000 + 51,000
    // for the new transaction, still over the 100,000 cap.
    assert_eq!(
        b.check(NOW + 700, &reuse).1,
        vec![Finding::MonthCapExceeded(102_000)]
    );
}

#[test]
fn a_new_payee_waits_out_its_cooling_off() {
    let mut b = base();
    let mut s = Mem::default();
    let account = b.ctx.account.clone();
    let enrolled = NOW - 3600;
    b.state
        .add_payee(
            &mut s,
            &account,
            "bob".into(),
            support::hex(BOB),
            Method::TypedAndConfirmed,
            86_400,
            Clocks::new(enrolled, enrolled),
        )
        .unwrap();
    let q = b.tx(0xd1, 1, BOB);
    assert_eq!(
        b.check(NOW, &q).1,
        vec![Finding::PayeeCoolingOff("bob".into())]
    );
    let release = enrolled + 86_400;
    assert_eq!(
        b.state.confirm(&mut s, b.ext(NOW), &q),
        Ok(Confirmed::Held {
            txid: q.txid,
            release_at: release
        })
    );
    assert_eq!(
        b.state
            .approval(&q.txid)
            .unwrap()
            .hold
            .as_ref()
            .unwrap()
            .caps,
        vec![]
    );
    assert_eq!(
        b.state.release(&mut s, b.ext(release - 1), &q),
        Err(Error::TooEarly {
            release_at: release
        })
    );
    assert_eq!(
        b.state.release(&mut s, b.ext(release), &q).unwrap().txid,
        q.txid
    );
}

#[test]
fn a_new_address_starts_its_own_cooling_off() {
    let mut b = base();
    let mut s = Mem::default();
    let account = b.ctx.account.clone();
    let new = "00148888888888888888888888888888888888888888";
    b.state
        .add_address(
            &mut s,
            &account,
            "payee",
            support::hex(new),
            Method::Scanned,
            Clocks::new(NOW, NOW),
        )
        .unwrap();
    // The old address is long past its cooling-off; the new one is not.
    assert_eq!(b.check(NOW, &b.psbt).0, Decision::Matched);
    let q = b.tx(0xd2, 1, new);
    assert_eq!(
        b.check(NOW, &q).1,
        vec![Finding::PayeeCoolingOff("payee".into())]
    );
}

#[test]
fn enrollment_refuses_owner_scripts_duplicates_and_short_cooling_off() {
    let mut b = base();
    let mut s = Mem::default();
    let account = b.ctx.account.clone();
    let own = account.keys[0].script.clone();
    let taken = b.ctx.payees[0].scripts[0].clone();
    let bob = support::hex(BOB);
    assert_eq!(
        b.state.add_payee(
            &mut s,
            &account,
            "x".into(),
            own,
            Method::Scanned,
            86_400,
            Clocks::new(NOW, NOW)
        ),
        Err(Error::OwnScript)
    );
    assert_eq!(
        b.state.add_payee(
            &mut s,
            &account,
            "x".into(),
            taken,
            Method::Scanned,
            86_400,
            Clocks::new(NOW, NOW)
        ),
        Err(Error::ScriptInUse)
    );
    assert_eq!(
        b.state.add_payee(
            &mut s,
            &account,
            "payee".into(),
            bob.clone(),
            Method::Scanned,
            86_400,
            Clocks::new(NOW, NOW)
        ),
        Err(Error::DuplicateName)
    );
    assert_eq!(
        b.state.add_payee(
            &mut s,
            &account,
            "x".into(),
            bob.clone(),
            Method::Scanned,
            86_399,
            Clocks::new(NOW, NOW)
        ),
        Err(Error::CoolingOffTooShort)
    );
    assert_eq!(
        b.state.add_address(
            &mut s,
            &account,
            "nobody",
            bob,
            Method::Scanned,
            Clocks::new(NOW, NOW)
        ),
        Err(Error::UnknownPayee)
    );
    assert!(s.commits.is_empty());
}

#[test]
fn removing_a_payee_cancels_its_held_payments() {
    let (mut b, mut store, q) = held_on_month_cap();
    assert_eq!(b.state.remove_payee(&mut store, "payee"), Ok(vec![q.txid]));
    assert_eq!(b.state.approval(&q.txid), None);
    assert!(
        b.state.approval(&b.psbt.txid).is_some(),
        "released stays counted"
    );
    assert!(b.state.payees.is_empty());
}

/// §5.2: what was approved to an address counts towards the limits of the payee
/// that has the address now. 50,000 was approved at `NOW`; the payee is removed
/// and its address added again, so 50,000 more makes 100,000 in 30 days.
#[test]
fn a_payee_added_again_keeps_what_was_approved_to_its_address() {
    for name in ["payee", "tea house"] {
        for (cap, over) in [(99_999, true), (100_000, false)] {
            let mut b = base();
            let mut s = Mem::default();
            let (script, account) = (b.payee_script(), b.ctx.account.clone());
            shown(b.state.confirm(&mut s, b.ext(NOW), &b.psbt));
            assert_eq!(b.state.remove_payee(&mut s, "payee"), Ok(vec![]));
            let at = Clocks::new(NOW, NOW);
            let bytes = support::hex(&script);
            b.state
                .add_payee(
                    &mut s,
                    &account,
                    name.into(),
                    bytes,
                    Method::Scanned,
                    DAY,
                    at,
                )
                .unwrap();
            b.state
                .set(&mut s, Setting::PayeeMonthCap(name.into(), Some(cap)), at)
                .unwrap();
            let q = b.tx(0xe1, 1, &script);
            let expect = match over {
                true => vec![Finding::PayeeMonthCapExceeded(name.into())],
                false => vec![],
            };
            assert_eq!(b.check(NOW + DAY, &q).1, expect, "{name} {cap}");
            // The first payment leaves the window 30 days after its approval.
            assert_eq!(b.check(NOW + 30 * DAY, &q).1, vec![], "{name} {cap}");
        }
    }
}

/// The name counts too: a payee removed and added again at another address
/// does not start at zero.
#[test]
fn a_payee_added_again_at_another_address_keeps_its_total() {
    let mut b = base();
    let mut s = Mem::default();
    let account = b.ctx.account.clone();
    shown(b.state.confirm(&mut s, b.ext(NOW), &b.psbt));
    b.state.remove_payee(&mut s, "payee").unwrap();
    let at = Clocks::new(NOW, NOW);
    for name in ["payee", "bob"] {
        let mut b = Base {
            state: b.state.clone(),
            ctx: b.ctx.clone(),
            psbt: b.psbt.clone(),
        };
        b.state
            .add_payee(
                &mut s,
                &account,
                name.into(),
                support::hex(BOB),
                Method::Scanned,
                DAY,
                at,
            )
            .unwrap();
        b.state
            .set(
                &mut s,
                Setting::PayeeMonthCap(name.into(), Some(99_999)),
                at,
            )
            .unwrap();
        // Bob shares neither the name nor the address.
        let expect = match name {
            "payee" => vec![Finding::PayeeMonthCapExceeded(name.into())],
            _ => vec![],
        };
        assert_eq!(b.check(NOW + DAY, &b.tx(0xe2, 1, BOB)).1, expect, "{name}");
    }
}

#[test]
fn six_confirmations_of_a_conflicting_spend_void_an_approval() {
    let (mut b, mut store, q) = held_on_month_cap();
    let p = b.psbt.clone();
    let coin = p.inputs[0].prevout;
    let other = [0xee; 32];
    // Five confirmations, or an unspent coin, change nothing.
    b.state
        .observe_spends(
            &mut store,
            &[(coin, other, 5)],
            Clocks::new(NOW + 700, NOW + 700),
        )
        .unwrap();
    assert_eq!(b.state.approval(&p.txid).unwrap().status, Status::Released);
    b.state
        .observe_spends(
            &mut store,
            &[(coin, other, 6)],
            Clocks::new(NOW + 700, NOW + 700),
        )
        .unwrap();
    // Both spend the same coin: the released one is voided, the held one dropped.
    assert_eq!(b.state.approval(&p.txid).unwrap().status, Status::Voided);
    assert_eq!(b.state.approval(&q.txid), None);
    let ctx = b.state.context(b.ext(NOW + 700), &p);
    assert!(ctx.chain.reserved.is_empty());
    // A third 51,000 debit now counts alone: 51,000 ≤ 100,000.
    let r = b.tx(0xc3, 0, &b.payee_script());
    assert_eq!(b.check(NOW + 700, &r).0, Decision::Matched);
    // Forgotten once its 30-day window has passed.
    b.state
        .observe_spends(
            &mut store,
            &[],
            Clocks::new(NOW + 30 * 86_400, NOW + 30 * 86_400),
        )
        .unwrap();
    assert!(b.state.approvals.is_empty());
}

/// A store that let two records share a txid: a conflicting spend voids
/// both, so neither keeps counting.
#[test]
fn a_conflicting_spend_voids_every_record_with_the_txid() {
    let mut b = base();
    let mut store = Mem::default();
    let p = b.psbt.clone();
    shown(b.state.confirm(&mut store, b.ext(NOW), &p));
    let dup = b.state.approvals[0].clone();
    b.state.approvals.push(dup);
    let coin = p.inputs[0].prevout;
    b.state
        .observe_spends(
            &mut store,
            &[(coin, [0xee; 32], 6)],
            Clocks::new(NOW + 60, NOW + 60),
        )
        .unwrap();
    assert_eq!(b.state.approvals.len(), 2);
    assert!(b.state.approvals.iter().all(|a| a.status == Status::Voided));
}

#[test]
fn its_own_confirmation_keeps_an_approval_counted() {
    let mut b = base();
    let mut store = Mem::default();
    let p = b.psbt.clone();
    shown(b.state.confirm(&mut store, b.ext(NOW), &p));
    let coin = p.inputs[0].prevout;
    b.state
        .observe_spends(
            &mut store,
            &[(coin, p.txid, 6)],
            Clocks::new(NOW + 60, NOW + 60),
        )
        .unwrap();
    let a = b.state.approval(&p.txid).unwrap();
    assert_eq!(a.status, Status::Mined);
    assert_eq!(
        b.state.context(b.ext(NOW + 60), &p).history[0].debit,
        51_000
    );
    b.state
        .observe_spends(
            &mut store,
            &[],
            Clocks::new(NOW + 30 * 86_400 - 1, NOW + 30 * 86_400 - 1),
        )
        .unwrap();
    assert_eq!(b.state.approvals.len(), 1);
    b.state
        .observe_spends(
            &mut store,
            &[],
            Clocks::new(NOW + 30 * 86_400, NOW + 30 * 86_400),
        )
        .unwrap();
    assert!(b.state.approvals.is_empty());
}

#[test]
fn a_voided_or_mined_approval_is_never_shown_again() {
    for (by, n, refused) in [
        ([0xee; 32], 5, false),
        ([0xee; 32], 6, true),
        ([0; 32], 6, true),
    ] {
        let mut b = base();
        let mut store = Mem::default();
        let p = b.psbt.clone();
        let by = if by == [0; 32] { p.txid } else { by };
        shown(b.state.confirm(&mut store, b.ext(NOW), &p));
        b.state
            .observe_spends(
                &mut store,
                &[(p.inputs[0].prevout, by, n)],
                Clocks::new(NOW + 60, NOW + 60),
            )
            .unwrap();
        let commits = store.commits.len();
        let r = b.state.confirm(&mut store, b.ext(NOW + 120), &p);
        if refused {
            assert_eq!(r, Err(Error::Spent), "{n} confirmations");
        } else {
            shown(r);
        }
        assert_eq!(store.commits.len(), commits);
    }
}

#[test]
fn enrolling_does_not_bring_a_pending_loosening_forward() {
    let mut b = base();
    let mut s = Mem::default();
    let account = b.ctx.account.clone();
    b.state
        .set(&mut s, Setting::MonthCap(5_000_000), Clocks::new(NOW, NOW))
        .unwrap();
    b.state
        .add_payee(
            &mut s,
            &account,
            "bob".into(),
            support::hex(BOB),
            Method::Scanned,
            86_400,
            Clocks::new(NOW + 86_399, NOW + 86_399),
        )
        .unwrap();
    assert_eq!(b.state.rules.month_cap, 1_000_000);
    assert_eq!(b.state.pending.len(), 1);
    assert_eq!(b.state.payees[1].addresses[0].added_at, NOW + 86_399);
}

#[test]
fn reservations_come_from_the_state_alone() {
    let b = base();
    let mut ext = b.ext(NOW);
    let change = b.psbt.outputs[1].txout.script.clone();
    ext.chain.reserved.push((change, [0x99; 32]));
    let ctx = b.state.context(ext, &b.psbt);
    assert!(ctx.chain.reserved.is_empty());
    assert_eq!(check(&ctx, &b.psbt), Decision::Matched);
}

#[test]
fn owner_scripts_are_refused_within_the_state_window() {
    let mut b = base();
    let mut s = Mem::default();
    // No internal index is used, so a window of w covers indices 0..w-1. The
    // caller's account says 20, the state 25: internal index 22 is outside the
    // caller's window but the owner's under the state's, so it is refused.
    let mut account = b.ctx.account.clone();
    let k22 = account
        .keys
        .iter()
        .find(|k| k.chain == Chain::Internal && k.index == 22)
        .unwrap()
        .script
        .clone();
    assert_eq!(locate(&account, &k22), None);
    b.state.window.internal = 25;
    account.window.internal = 20;
    assert_eq!(
        b.state.add_payee(
            &mut s,
            &account,
            "x".into(),
            k22,
            Method::Scanned,
            86_400,
            Clocks::new(NOW, NOW)
        ),
        Err(Error::OwnScript)
    );
}

#[test]
fn a_held_payment_that_is_mined_stays_counted() {
    let (mut b, mut store, q) = held_on_month_cap();
    b.state
        .observe_spends(
            &mut store,
            &[(q.inputs[0].prevout, q.txid, 6)],
            Clocks::new(NOW + 700, NOW + 700),
        )
        .unwrap();
    let a = b.state.approval(&q.txid).unwrap();
    assert_eq!(a.status, Status::Mined);
    assert_eq!(b.state.cancel(&mut store, &q.txid), Err(Error::NotHeld));
}

#[test]
fn a_forgotten_spent_txid_is_still_refused() {
    // Held and voided: dropped at once, refused on a new Confirm.
    let (mut b, mut store, q) = held_on_month_cap();
    b.state
        .observe_spends(
            &mut store,
            &[(q.inputs[0].prevout, [0xee; 32], 6)],
            Clocks::new(NOW + 700, NOW + 700),
        )
        .unwrap();
    assert_eq!(b.state.approval(&q.txid), None);
    assert_eq!(
        b.state.confirm(&mut store, b.ext(NOW + 800), &q),
        Err(Error::Spent)
    );
    // Released and mined: forgotten after 30 days, still refused.
    let p = b.psbt.clone();
    b.state
        .observe_spends(
            &mut store,
            &[(p.inputs[0].prevout, p.txid, 6)],
            Clocks::new(NOW + 900, NOW + 900),
        )
        .unwrap();
    let later = NOW + 30 * 86_400;
    b.state
        .observe_spends(&mut store, &[], Clocks::new(later, later))
        .unwrap();
    assert!(b.state.approvals.is_empty());
    assert_eq!(b.state.spent.len(), 2);
    assert_eq!(
        b.state.confirm(&mut store, b.ext(later), &p),
        Err(Error::Spent)
    );
}

#[test]
fn a_voided_approval_gives_no_hold_evidence() {
    let (mut b, mut store, q) = held_on_month_cap();
    let release = NOW + 600 + 86_400;
    b.state.release(&mut store, b.ext(release), &q).unwrap();
    assert!(b.state.context(b.ext(release), &q).hold.is_some());
    b.state
        .observe_spends(
            &mut store,
            &[(q.inputs[0].prevout, [0xee; 32], 6)],
            Clocks::new(release, release),
        )
        .unwrap();
    assert_eq!(b.state.context(b.ext(release), &q).hold, None);
}

#[test]
fn every_transition_writes_before_it_changes_or_releases() {
    let (mut b, _, q) = held_on_month_cap();
    let before = b.state.clone();
    let release = NOW + 600 + 86_400;
    let account = b.ctx.account.clone();
    let disk = |e: Option<Error<&'static str>>| matches!(e, Some(Error::Store("disk full")));
    let t = NOW + 700;
    let ext = b.ext(release);
    let st = &mut b.state;
    assert!(disk(st.release(&mut Broken, ext, &q).err()));
    assert!(disk(st.cancel(&mut Broken, &q.txid).err()));
    assert!(disk(
        st.set(&mut Broken, Setting::DayCap(1), Clocks::new(t, t))
            .err()
    ));
    let bob = support::hex(BOB);
    let r = st.add_payee(
        &mut Broken,
        &account,
        "bob".into(),
        bob.clone(),
        Method::Scanned,
        86_400,
        Clocks::new(t, t),
    );
    assert!(disk(r.err()));
    let r = st.add_address(
        &mut Broken,
        &account,
        "payee",
        bob,
        Method::Scanned,
        Clocks::new(t, t),
    );
    assert!(disk(r.err()));
    assert!(disk(st.remove_payee(&mut Broken, "payee").err()));
    let spend = [(q.inputs[0].prevout, [0xee; 32], 6)];
    assert!(disk(
        st.observe_spends(&mut Broken, &spend, Clocks::new(t, t))
            .err()
    ));
    assert_eq!(b.state, before);
    assert_eq!(b.state.approval(&q.txid).unwrap().status, Status::Held);
}

/// The unsigned txid does not commit to the funding a PSBT claims. The same
/// txid with its funding raised from 200,000 to 202,000 has debit 53,000
/// (fee 3,000, under the nominal-rate cap), not the 51,000 recorded.
fn refunded(q: &Psbt) -> Psbt {
    let mut r = q.clone();
    let i = &mut r.inputs[0];
    i.non_witness_utxo.as_mut().unwrap().outputs[0].value = 202_000;
    i.witness_utxo.as_mut().unwrap().value = 202_000;
    r
}

#[test]
fn an_approval_is_reused_only_for_the_same_funded_amounts() {
    let (mut b, mut store, q) = held_on_month_cap();
    let release = NOW + 600 + 86_400;
    let r = refunded(&q);
    assert_eq!(
        b.check(release, &r).0,
        Decision::Matched,
        "the hold waives the cap"
    );
    assert_eq!(
        b.state.release(&mut store, b.ext(release), &r),
        Err(Error::Changed)
    );
    assert_eq!(b.state.approval(&q.txid).unwrap().status, Status::Held);
    b.state.release(&mut store, b.ext(release), &q).unwrap();
    assert_eq!(
        b.state.confirm(&mut store, b.ext(release), &r),
        Err(Error::Changed)
    );
    shown(b.state.confirm(&mut store, b.ext(release), &q));
}

#[test]
fn a_held_approval_is_reconfirmed_only_for_the_same_funded_amounts() {
    let (mut b, mut store, q) = held_on_month_cap();
    assert_eq!(
        b.state.confirm(&mut store, b.ext(NOW + 700), &refunded(&q)),
        Err(Error::Changed)
    );
    assert_eq!(
        b.state.confirm(&mut store, b.ext(NOW + 700), &q),
        Ok(Confirmed::Held {
            txid: q.txid,
            release_at: NOW + 600 + 86_400
        })
    );
}

#[test]
fn a_cooling_off_loosened_during_the_hold_applies_once_in_effect() {
    let mut b = base();
    let mut s = Mem::default();
    let account = b.ctx.account.clone();
    let month = 30 * 86_400;
    b.state
        .add_payee(
            &mut s,
            &account,
            "bob".into(),
            support::hex(BOB),
            Method::Scanned,
            month,
            Clocks::new(NOW, NOW),
        )
        .unwrap();
    let q = b.tx(0xd7, 1, BOB);
    assert_eq!(
        b.state.confirm(&mut s, b.ext(NOW + 60), &q),
        Ok(Confirmed::Held {
            txid: q.txid,
            release_at: NOW + month
        })
    );
    let due = b
        .state
        .set(
            &mut s,
            Setting::CoolingOff("bob".into(), 86_400),
            Clocks::new(NOW + 60, NOW + 60),
        )
        .unwrap();
    assert_eq!(due, NOW + 60 + 86_400);
    // Before the loosening takes effect the old cooling-off still holds.
    assert_eq!(
        b.state.release(&mut s, b.ext(due - 1), &q),
        Err(Error::TooEarly {
            release_at: NOW + month
        })
    );
    // Once it does, the rules MATCH and release no longer waits a month.
    assert_eq!(
        b.state.release(&mut s, b.ext(due), &q).unwrap().txid,
        q.txid
    );
}

#[test]
fn an_approval_is_never_forgotten_early_at_the_clock_limit() {
    // The rules count an approval while clock < time + 30 d, in u128. A
    // saturating sum near u64::MAX would end the window early.
    let mut b = base();
    let mut store = Mem::default();
    let p = b.psbt.clone();
    shown(b.state.confirm(&mut store, b.ext(NOW), &p));
    b.state.approvals[0].confirmed_at = u64::MAX - 1;
    b.state.approvals[0].status = Status::Mined;
    b.state
        .observe_spends(&mut store, &[], Clocks::new(u64::MAX, u64::MAX))
        .unwrap();
    assert_eq!(b.state.approvals.len(), 1);
    assert!(b.state.spent.is_empty());
}

#[test]
fn its_own_confirmation_wins_over_a_conflicting_report() {
    for order in [false, true] {
        let mut b = base();
        let mut store = Mem::default();
        let p = b.psbt.clone();
        shown(b.state.confirm(&mut store, b.ext(NOW), &p));
        let coin = p.inputs[0].prevout;
        let (mine, other) = ((coin, p.txid, 6), (coin, [0xee; 32], 6));
        let steps = if order { [mine, other] } else { [other, mine] };
        for s in steps {
            b.state
                .observe_spends(&mut store, &[s], Clocks::new(NOW + 60, NOW + 60))
                .unwrap();
        }
        let a = b.state.approval(&p.txid).unwrap();
        assert_eq!(a.status, Status::Mined, "order {order}");
        let ctx = b.state.context(b.ext(NOW + 60), &p);
        assert!(!ctx.history[0].voided);
        assert_eq!(ctx.chain.reserved.len(), 1);
    }
}

#[test]
fn a_phone_clock_behind_the_chain_does_not_shorten_the_hold() {
    let mut b = base();
    let mut store = Mem::default();
    let p = b.psbt.clone();
    shown(b.state.confirm(&mut store, b.ext(NOW), &p));
    b.state
        .set(
            &mut store,
            Setting::MonthCap(100_000),
            Clocks::new(NOW, NOW),
        )
        .unwrap();
    let q = b.tx(0xc1, 1, &b.payee_script());
    // At Confirm the phone says a day earlier than the chain's MTP.
    let chain_time = NOW + 600;
    let mut ext = b.ext(chain_time);
    ext.now = chain_time - 86_400;
    assert_eq!(
        b.state.confirm(&mut store, ext, &q),
        Ok(Confirmed::Held {
            txid: q.txid,
            release_at: chain_time + 86_400
        })
    );
    assert_eq!(b.state.approval(&q.txid).unwrap().confirmed_at, chain_time);
    assert_eq!(
        b.state.release(&mut store, b.ext(chain_time), &q),
        Err(Error::TooEarly {
            release_at: chain_time + 86_400
        })
    );
}

#[test]
fn an_owner_only_transfer_records_no_debit() {
    let mut b = base();
    let mut store = Mem::default();
    // Output 0 goes to fresh external index 5 instead of the payee: every
    // output is the owner's, so §5.2 exempts it from the debit caps.
    let self5 = b
        .ctx
        .account
        .keys
        .iter()
        .find(|k| k.chain == Chain::External && k.index == 5)
        .unwrap()
        .script
        .clone();
    let p = b.tx(0xe1, 0, &support::to_hex(&self5));
    assert_eq!(b.check(NOW, &p).0, Decision::Matched);
    shown(b.state.confirm(&mut store, b.ext(NOW), &p));
    let a = b.state.approval(&p.txid).unwrap();
    assert_eq!(a.debit, 0);
    assert_eq!(a.paid, vec![]);
    assert_eq!(a.reserved.len(), 2);
}

#[test]
fn a_mined_approval_is_forgotten_only_on_both_clocks() {
    let mut b = base();
    let mut store = Mem::default();
    let p = b.psbt.clone();
    shown(b.state.confirm(&mut store, b.ext(NOW), &p));
    let coin = p.inputs[0].prevout;
    b.state
        .observe_spends(
            &mut store,
            &[(coin, p.txid, 6)],
            Clocks::new(NOW + 60, NOW + 60),
        )
        .unwrap();
    let month = NOW + 30 * 86_400;
    // The phone clock is past the window, the tip's MTP one second short.
    b.state
        .observe_spends(&mut store, &[], Clocks::new(month, month - 1))
        .unwrap();
    assert_eq!(b.state.approvals.len(), 1);
    // Still counted by the rules on their clock min(now, mtp).
    let mut ext = b.ext(month);
    ext.chain.mtp = month - 1;
    let q = b.tx(0xf1, 1, &b.payee_script());
    assert_eq!(b.state.context(ext, &q).history[0].debit, 51_000);
    b.state
        .observe_spends(&mut store, &[], Clocks::new(month, month))
        .unwrap();
    assert!(b.state.approvals.is_empty());
}

#[test]
fn a_phone_clock_set_back_cannot_backdate_a_new_payee() {
    let mut b = base();
    let mut s = Mem::default();
    let account = b.ctx.account.clone();
    // The phone says two days ago; the synced tip's MTP says now.
    b.state
        .add_payee(
            &mut s,
            &account,
            "bob".into(),
            support::hex(BOB),
            Method::TypedAndConfirmed,
            86_400,
            Clocks::new(NOW - 2 * 86_400, NOW),
        )
        .unwrap();
    assert_eq!(b.state.payees[1].addresses[0].added_at, NOW);
    let q = b.tx(0xd5, 1, BOB);
    assert_eq!(
        b.check(NOW + 60, &q).1,
        vec![Finding::PayeeCoolingOff("bob".into())]
    );
    assert_eq!(
        b.state.confirm(&mut s, b.ext(NOW + 60), &q),
        Ok(Confirmed::Held {
            txid: q.txid,
            release_at: NOW + 86_400
        })
    );
}

#[test]
fn a_phone_clock_set_forward_cannot_bring_a_loosening_in_early() {
    let (mut b, mut store, q) = held_on_month_cap();
    // A loosening with the phone a day ahead of the chain is refused.
    let loosen = Setting::MonthCap(5_000_000);
    assert_eq!(
        b.state.set(
            &mut store,
            loosen.clone(),
            Clocks::new(NOW + 900 + 86_400, NOW + 900)
        ),
        Err(Error::ClockAhead)
    );
    assert!(b.state.pending.is_empty());
    // Within the bound, the delay counts from the later clock.
    let skew = MAX_CLOCK_AHEAD;
    assert_eq!(
        b.state
            .set(&mut store, loosen, Clocks::new(NOW + 900 + skew, NOW + 900)),
        Ok(NOW + 900 + skew + 86_400)
    );
    // A tightening is never refused, and with the phone ahead but the tip
    // behind it leaves the loosening pending.
    let ahead = NOW + 900 + 2 * 86_400;
    b.state
        .set(
            &mut store,
            Setting::FeeCap(1),
            Clocks::new(ahead, NOW + 1000),
        )
        .unwrap();
    assert_eq!(b.state.rules.month_cap, 100_000);
    assert_eq!(b.state.pending.len(), 1);
    let mut ext = b.ext(ahead);
    ext.chain.mtp = NOW + 1000;
    let ctx = b.state.context(ext, &q);
    assert_eq!(ctx.rules.month_cap, 100_000);
    // Once both clocks pass it, it applies.
    assert_eq!(
        b.state.settled(Clocks::new(ahead, ahead)).rules.month_cap,
        5_000_000
    );
    // With the phone behind the chain, the delay still counts from the tip.
    assert_eq!(
        b.state.set(
            &mut store,
            Setting::PaymentCap(200_000),
            Clocks::new(NOW - 86_400, NOW + 1000)
        ),
        Ok(NOW + 1000 + 86_400)
    );
}

// ---------------------------------------------------------------- Intent (#276)

fn intent(amount: u64) -> Option<Intended> {
    Some(Intended {
        payee: "payee".into(),
        amount,
        script: None,
    })
}

/// `held_on_month_cap`, with the owner having entered "50,000 to payee" before
/// Confirm. Returns the state as last committed, as an app would reload it.
fn held_with_intent() -> (Base, Mem, Psbt) {
    let mut b = base();
    let mut store = Mem::default();
    let p = b.psbt.clone();
    shown(b.state.confirm(&mut store, b.ext(NOW), &p));
    b.state
        .set(
            &mut store,
            Setting::MonthCap(100_000),
            Clocks::new(NOW, NOW),
        )
        .unwrap();
    let t = NOW + 600;
    let q = b.tx(0xc7, 1, &b.payee_script());
    let mut ext = b.ext(t);
    ext.intended = intent(50_000);
    assert_eq!(
        b.state.confirm(&mut store, ext, &q),
        Ok(Confirmed::Held {
            txid: q.txid,
            release_at: t + 86_400
        })
    );
    assert_eq!(b.state.approval(&q.txid).unwrap().intended, intent(50_000));
    b.state = store.commits.last().unwrap().clone();
    (b, store, q)
}

#[test]
fn an_intended_payment_is_frozen_across_the_hold() {
    // I07 and I20: the intent recorded at Confirm is the one checked at
    // release and redisplay, even when the app no longer passes it.
    let (mut b, mut store, q) = held_with_intent();
    let release = NOW + 600 + 86_400;
    assert_eq!(b.state.context(b.ext(release), &q).intended, intent(50_000));
    // A different intent cannot replace it, before or at release.
    let mut other = b.ext(NOW + 700);
    other.intended = intent(49_999);
    assert_eq!(
        b.state.confirm(&mut store, other.clone(), &q),
        Err(Error::Changed)
    );
    other.now = release;
    other.chain.mtp = release;
    other.chain.synced_at = release - 60;
    assert_eq!(b.state.release(&mut store, other, &q), Err(Error::Changed));
    assert_eq!(b.state.approval(&q.txid).unwrap().status, Status::Held);
    // Released with no intent passed: the recorded one is rechecked.
    assert_eq!(
        b.state
            .release(&mut store, b.ext(release), &q)
            .unwrap()
            .txid,
        q.txid
    );
    let a = b.state.approval(&q.txid).unwrap();
    assert_eq!(
        (a.status, a.intended.clone()),
        (Status::Released, intent(50_000))
    );
    // Redisplay after a restart: same txid, counted once, same intent.
    b.state = store.commits.last().unwrap().clone();
    let mut again = b.ext(release + 60);
    again.intended = intent(50_000);
    assert_eq!(shown(b.state.confirm(&mut store, again, &q)), q.txid);
    assert_eq!(b.state.approvals.len(), 2);
    // An intent cannot be added to an approval confirmed without one.
    let mut late = b.ext(release + 60);
    late.intended = intent(51_000);
    assert_eq!(
        b.state.confirm(&mut store, late, &b.psbt.clone()),
        Err(Error::Changed)
    );
}

#[test]
fn a_cancelled_or_missing_hold_never_releases() {
    // I17: cancel, restart, try to release.
    let (mut b, mut store, q) = held_with_intent();
    let release = NOW + 600 + 86_400;
    b.state.cancel(&mut store, &q.txid).unwrap();
    b.state = store.commits.last().unwrap().clone();
    assert_eq!(
        b.state.release(&mut store, b.ext(release), &q),
        Err(Error::NotHeld)
    );
    let ctx = b.state.context(b.ext(release), &q);
    assert!(ctx.chain.reserved.iter().all(|(_, t)| *t != q.txid));
    // I08: a state without the approval (lost or never written) shows no QR.
    let (mut b, mut store, q) = held_with_intent();
    b.state = store.commits[store.commits.len() - 2].clone();
    assert_eq!(
        b.state.release(&mut store, b.ext(release), &q),
        Err(Error::NotHeld)
    );
}

#[test]
fn a_failed_release_commit_shows_no_qr_and_keeps_the_hold() {
    // I18: the write fails, so no QR; a retry reserves once.
    let (mut b, mut store, q) = held_with_intent();
    let release = NOW + 600 + 86_400;
    let before = b.state.clone();
    assert_eq!(
        b.state.release(&mut Broken, b.ext(release), &q),
        Err(Error::Store("disk full"))
    );
    assert_eq!(b.state, before);
    b.state.release(&mut store, b.ext(release), &q).unwrap();
    let ctx = b.state.context(b.ext(release), &q);
    let mine = ctx.chain.reserved.iter().filter(|(_, t)| *t == q.txid);
    assert_eq!(mine.count(), 1);
}

#[test]
fn cancel_and_release_never_both_win() {
    // I21: whichever runs first wins; the other finds nothing held.
    let (b, _, q) = held_with_intent();
    let release = NOW + 600 + 86_400;
    let (mut first_release, mut first_cancel) = (b.state.clone(), b.state.clone());
    let mut s = Mem::default();
    first_release.release(&mut s, b.ext(release), &q).unwrap();
    assert_eq!(first_release.cancel(&mut s, &q.txid), Err(Error::NotHeld));
    assert_eq!(
        first_release.approval(&q.txid).unwrap().status,
        Status::Released
    );
    first_cancel.cancel(&mut s, &q.txid).unwrap();
    assert_eq!(
        first_cancel.release(&mut s, b.ext(release), &q),
        Err(Error::NotHeld)
    );
    assert_eq!(first_cancel.approval(&q.txid), None);
}

#[test]
fn a_phone_clock_far_ahead_of_the_chain_dates_nothing() {
    // Confirm, enrollment and loosening date records by max(now, mtp); with
    // the phone ahead they would stay counted or running for the skew. At the
    // bound they proceed, one second past it they are refused.
    let (ok, late) = (NOW + MAX_CLOCK_AHEAD, NOW + MAX_CLOCK_AHEAD + 1);
    let at = |b: &Base, now: u64| {
        let mut e = b.ext(now);
        e.chain.mtp = NOW;
        e
    };
    let mut b = base();
    let mut s = Mem::default();
    let account = b.ctx.account.clone();
    let p = b.psbt.clone();
    assert_eq!(
        b.state.confirm(&mut s, at(&b, late), &p),
        Err(Error::ClockAhead)
    );
    assert_eq!(
        b.state.add_payee(
            &mut s,
            &account,
            "bob".into(),
            support::hex(BOB),
            Method::Scanned,
            86_400,
            Clocks::new(late, NOW)
        ),
        Err(Error::ClockAhead)
    );
    assert_eq!(
        b.state
            .set(&mut s, Setting::DayCap(400_000), Clocks::new(late, NOW)),
        Err(Error::ClockAhead)
    );
    assert!(s.commits.is_empty());
    assert_eq!(
        b.state
            .set(&mut s, Setting::DayCap(1_000), Clocks::new(late, NOW)),
        Ok(late),
        "a tightening is never refused"
    );
    b.state
        .add_payee(
            &mut s,
            &account,
            "bob".into(),
            support::hex(BOB),
            Method::Scanned,
            86_400,
            Clocks::new(ok, NOW),
        )
        .unwrap();
    let carol = support::hex("00148888888888888888888888888888888888888888");
    assert_eq!(
        b.state.add_address(
            &mut s,
            &account,
            "bob",
            carol.clone(),
            Method::Scanned,
            Clocks::new(late, NOW)
        ),
        Err(Error::ClockAhead)
    );
    // The entry's own errors come first, as for `set`.
    assert_eq!(
        b.state.add_payee(
            &mut s,
            &account,
            "bob".into(),
            carol.clone(),
            Method::Scanned,
            86_400,
            Clocks::new(late, NOW)
        ),
        Err(Error::DuplicateName)
    );
    assert_eq!(
        b.state.add_address(
            &mut s,
            &account,
            "nobody",
            carol.clone(),
            Method::Scanned,
            Clocks::new(late, NOW)
        ),
        Err(Error::UnknownPayee)
    );
    b.state
        .add_address(
            &mut s,
            &account,
            "bob",
            carol,
            Method::Scanned,
            Clocks::new(ok, NOW),
        )
        .unwrap();
    b.state
        .set(&mut s, Setting::DayCap(300_000), Clocks::new(ok, NOW))
        .unwrap();
    assert_eq!(
        b.state.confirm(&mut s, at(&b, ok), &p),
        Ok(Confirmed::Held {
            txid: p.txid,
            release_at: ok + 86_400
        })
    );
    // Reconfirming dates nothing, so it is not refused: a held txid reports
    // its hold and a released one may be shown again.
    assert!(matches!(
        b.state.confirm(&mut s, at(&b, late), &p),
        Ok(Confirmed::Held { .. })
    ));
    // On a clean state a Confirm at the bound is the ordinary MATCH, and a
    // released txid may be shown again one second past it.
    let mut c = base();
    let mut s = Mem::default();
    let q = c.psbt.clone();
    assert_eq!(shown(c.state.confirm(&mut s, at(&c, ok), &q)), q.txid);
    assert_eq!(shown(c.state.confirm(&mut s, at(&c, late), &q)), q.txid);
}

/// Every row of the approval transition table, against the properties the
/// spec asks of it (§5.2, §5.3, §5.6), not against a copy of the table.
#[test]
fn the_transition_table_keeps_the_approval_invariants() {
    use Status::*;
    let all = [Held, Released, Voided, Mined, OnChain, Cancelled];
    let events = [
        Event::Release,
        Event::Cancel,
        Event::SpentByOther,
        Event::SpentBySelf,
        Event::InBlock,
        Event::Expire,
    ];
    for from in all {
        for ev in events {
            let to = step(from, ev);
            // Only a cancelled payment is dropped without a tombstone, and
            // only once it would no longer count: until then it may turn up
            // on chain (promise 3, F-37).
            assert_eq!(
                to == Some(After::Drop),
                (from, ev) == (Cancelled, Event::Expire),
                "{from:?} {ev:?}"
            );
            // In a block, whatever the owner did before: it counts, unless a
            // conflict voided it.
            if ev == Event::InBlock && from != Voided {
                assert!(
                    matches!(to, Some(After::Stay(s)) if s.counted()),
                    "{from:?} {ev:?}"
                );
            }
            if let Some(After::Stay(s)) = to {
                // Only a release turns a hold into something shown.
                if s == Released && from != Released {
                    assert_eq!((from, ev), (Held, Event::Release));
                }
                // Settled stays settled.
                if from.settled() {
                    assert!(s.settled(), "{from:?} {ev:?} -> {s:?}");
                }
            }
            // Mined is never voided or forgotten early: only expiry ends it.
            if from == Mined && ev != Event::Expire {
                assert!(
                    matches!(to, Some(After::Stay(Mined)) | None),
                    "{from:?} {ev:?}"
                );
            }
            // Its own confirmation always ends in Mined, whatever came before.
            if ev == Event::SpentBySelf {
                assert_eq!(to, Some(After::Stay(Mined)), "{from:?}");
            }
            // Expiry forgets what is settled, with a tombstone, and leaves
            // anything still held or counted exactly as it was.
            if ev == Event::Expire {
                let want = if from.settled() {
                    After::Tombstone
                } else if from == Cancelled {
                    After::Drop
                } else {
                    After::Stay(from)
                };
                assert_eq!(to, Some(want), "{from:?} expire");
            }
            // A tombstone only where a txid can never be shown again: a
            // payment never shown that another transaction conflicted, or a
            // settled record expiring.
            assert_eq!(
                to == Some(After::Tombstone),
                (matches!(from, Held | Cancelled | OnChain) && ev == Event::SpentByOther)
                    || (from.settled() && ev == Event::Expire),
                "{from:?} {ev:?}"
            );
            // Release and Cancel apply only to a hold.
            if matches!(ev, Event::Release | Event::Cancel) {
                assert_eq!(to.is_some(), from == Held, "{from:?} {ev:?}");
            }
        }
    }
    // The whole table, row by row, from §5.2, §5.3 and §5.6: a release shows
    // a hold; a cancel keeps its record uncounted; a conflicting spend
    // forgets what was never shown for good and voids a shown payment, but
    // never a mined one; its own confirmation mines anything, and its first
    // block puts what was never shown on chain; expiry forgets what is
    // settled or cancelled. Release and cancel need a hold.
    let stay = |s| Some(After::Stay(s));
    let expected = [
        (
            Held,
            [
                stay(Released),
                stay(Cancelled),
                Some(After::Tombstone),
                stay(Mined),
                stay(OnChain),
                stay(Held),
            ],
        ),
        (
            Released,
            [
                None,
                None,
                stay(Voided),
                stay(Mined),
                stay(Released),
                stay(Released),
            ],
        ),
        (
            Voided,
            [
                None,
                None,
                stay(Voided),
                stay(Mined),
                stay(Voided),
                Some(After::Tombstone),
            ],
        ),
        (
            Mined,
            [
                None,
                None,
                stay(Mined),
                stay(Mined),
                stay(Mined),
                Some(After::Tombstone),
            ],
        ),
        (
            OnChain,
            [
                None,
                None,
                Some(After::Tombstone),
                stay(Mined),
                stay(OnChain),
                Some(After::Tombstone),
            ],
        ),
        (
            Cancelled,
            [
                None,
                None,
                Some(After::Tombstone),
                stay(Mined),
                stay(OnChain),
                Some(After::Drop),
            ],
        ),
    ];
    for (from, row) in expected {
        for (ev, want) in events.into_iter().zip(row) {
            assert_eq!(step(from, ev), want, "{from:?} {ev:?}");
        }
    }
    assert_eq!(initial(Decision::Matched), Some(Released));
    assert_eq!(initial(Decision::Wait), Some(Held));
    assert_eq!(initial(Decision::Hold), None);
    assert_eq!(initial(Decision::Reject), None);
}

/// Random sequences of Confirm, Release, Cancel, chain reports and clock
/// moves on three payments that spend the same input, checked after every
/// step against what the phone may never do (show a QR for a settled or
/// tombstoned txid, lose a shown payment without a tombstone) and against
/// where each record should end, worked out from the spec independently of
/// `state::step`.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Op {
    Confirm,
    Release,
    Cancel,
    /// A chain report: one spend at this depth, or none for 0.
    Spends(u64),
    Clock,
}

/// The status on record, a cancelled one included.
fn status_of(s: &State, txid: &Txid) -> Option<Status> {
    s.approvals
        .iter()
        .find(|a| a.txid == *txid)
        .map(|a| a.status)
}

#[test]
fn random_operation_sequences_keep_the_approval_invariants() {
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move |n: u64| {
        // xorshift64*: deterministic, no dependency.
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        seed.wrapping_mul(0x2545_f491_4f6c_dd1d) % n
    };
    let mut steps = 0;
    let (mut seen, mut tombstones, mut shows) = (Vec::new(), 0, 0);
    for _run in 0..150 {
        let mut b = base();
        // A 30-day cap of 100,000: the second 51,000 debit in a window WAITs.
        b.state.rules.month_cap = 100_000;
        let mut store = Mem::default();
        let txs = [
            b.psbt.clone(),
            b.tx(0xd1, 1, &b.payee_script()),
            b.tx(0xd2, 2, &b.payee_script()),
        ];
        let input = b.psbt.inputs[0].prevout;
        let mut now = NOW;
        let mut shown_ever: Vec<Txid> = Vec::new();
        for _ in 0..40 {
            let before = b.state.clone();
            let t = &txs[next(3) as usize];
            let mut showed = None;
            let mut reported = None;
            let op = match next(6) {
                0 => Op::Confirm,
                1 => Op::Release,
                2 => Op::Cancel,
                3 => Op::Spends(5 + next(2)),
                4 => Op::Clock,
                _ => Op::Spends(0),
            };
            match op {
                Op::Confirm => {
                    if let Ok(Confirmed::Show(q)) = b.state.confirm(&mut store, b.ext(now), t) {
                        showed = Some(q.txid);
                    }
                }
                Op::Release => {
                    if let Ok(q) = b.state.release(&mut store, b.ext(now), t) {
                        showed = Some(q.txid);
                    }
                }
                Op::Cancel => {
                    let _ = b.state.cancel(&mut store, &t.txid);
                }
                Op::Spends(0) => {
                    b.state
                        .observe_spends(&mut store, &[], Clocks::new(now, now))
                        .unwrap();
                }
                Op::Spends(depth) => {
                    reported = Some(t.txid);
                    b.state
                        .observe_spends(
                            &mut store,
                            &[(input, t.txid, depth)],
                            Clocks::new(now, now),
                        )
                        .unwrap();
                }
                Op::Clock => {
                    now += [60, 3_600, 86_401, 31 * 86_400][next(4) as usize];
                }
            }
            steps += 1;
            for a in &b.state.approvals {
                if !seen.contains(&a.status) {
                    seen.push(a.status);
                }
            }
            tombstones += b.state.spent.len().saturating_sub(before.spent.len());
            if let Some(q) = showed {
                shows += 1;
                assert!(!before.spent.contains(&q), "shown after tombstone");
                assert!(
                    before.approval(&q).is_none_or(|a| !a.status.settled()),
                    "shown after settling"
                );
                assert_eq!(
                    b.state.approval(&q).map(|a| a.status),
                    Some(Status::Released)
                );
                if !shown_ever.contains(&q) {
                    shown_ever.push(q);
                }
            }
            // Tombstones are kept for good.
            for t in &before.spent {
                assert!(b.state.spent.contains(t));
            }
            // A shown payment stays recorded until it has a tombstone.
            for q in &shown_ever {
                assert!(
                    b.state.approval(q).is_some() || b.state.spent.contains(q),
                    "a shown payment was dropped without a tombstone"
                );
            }
            // Every existing record ends where the operation says, worked
            // out here from the spec rather than from `step`: `None` is
            // removed, with a tombstone when `true`.
            for a in &before.approvals {
                let (want, tomb): (Option<Status>, bool) = match op {
                    Op::Release if a.txid == t.txid && showed.is_some() => {
                        (Some(Status::Released), false)
                    }
                    Op::Cancel if a.txid == t.txid && a.status == Status::Held => {
                        (Some(Status::Cancelled), false)
                    }
                    // Confirmed anew after a cancel, or still refused.
                    Op::Confirm if a.txid == t.txid && a.status == Status::Cancelled => {
                        let n = status_of(&b.state, &a.txid);
                        assert!(matches!(
                            n,
                            Some(Status::Cancelled | Status::Held | Status::Released)
                        ));
                        (n, false)
                    }
                    Op::Spends(depth) => {
                        let unshown =
                            matches!(a.status, Status::Held | Status::Cancelled | Status::OnChain);
                        let sighted = depth >= 1 && reported == Some(a.txid);
                        let deep = depth >= 6 && a.inputs.contains(&input);
                        let own = deep && reported == Some(a.txid);
                        let other = deep && reported.is_some_and(|r| r != a.txid);
                        let expired = now >= a.confirmed_at + 30 * 86_400;
                        // Own confirmation mines it; a conflicting one forgets
                        // what was never shown for good and voids a shown
                        // payment, never a mined one; a first block puts what
                        // was never shown on chain; then expiry forgets what
                        // is settled, or cancelled.
                        let after = if own {
                            Some(Status::Mined)
                        } else if other {
                            match a.status {
                                _ if unshown => None,
                                Status::Mined => Some(Status::Mined),
                                _ => Some(Status::Voided),
                            }
                        } else if sighted && unshown {
                            Some(Status::OnChain)
                        } else {
                            Some(a.status)
                        };
                        match after {
                            None => (None, true),
                            Some(Status::Cancelled) if expired => (None, false),
                            Some(s) if s.settled() && expired => (None, true),
                            s => (s, false),
                        }
                    }
                    _ => (Some(a.status), false),
                };
                assert_eq!(
                    status_of(&b.state, &a.txid),
                    want,
                    "{op:?} on {:?}",
                    a.status
                );
                assert_eq!(
                    b.state.spent.contains(&a.txid),
                    tomb || before.spent.contains(&a.txid),
                    "{op:?} tombstone for {:?}",
                    a.status
                );
            }
            // A new record starts only as the table's initial status.
            for n in &b.state.approvals {
                if before.approvals.iter().all(|a| a.txid != n.txid) {
                    assert!(matches!(n.status, Status::Held | Status::Released));
                }
            }
        }
    }
    assert_eq!(steps, 150 * 40);
    // Not vacuous: every status, tombstones and QRs all occur.
    assert_eq!(seen.len(), 6, "statuses seen: {seen:?}");
    assert!(
        tombstones > 0 && shows > 0,
        "{tombstones} tombstones, {shows} shows"
    );
}
