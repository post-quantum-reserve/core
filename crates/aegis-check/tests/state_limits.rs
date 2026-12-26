//! Boundary, mutation and malformed-input checks for [`aegis_check::state`]
//! (`aegis/phone-verifier.md` §4.2, §4.3, §5.1–§5.6).
//!
//! Base fixture: `p01_00` from `lean/aegis-checker/AegisChecker/Vectors.lean`
//! (`vectors/aegis_checker_inputs.json`):
//! - `NOW = 1_800_000_000`, `DAY = 86_400`, `MONTH = 30 * 86_400 = 2_592_000`,
//!   `MAX_CLOCK_AHEAD = 7_200`, `RELEASE_CONFIRMATIONS = 6`, `MAX_WINDOW = 1_000`.
//! - Input 0: `200_000` sat on external index `0` (`highest_used.external = Some(3)`,
//!   `highest_used.internal = None`).
//! - Output 0: `50_000` sat to `"payee"` (`enrolled_at = 1_797_408_000`,
//!   `cooling_off = 86_400`, `cap = Some(100_000)`, `day_cap = None`, `month_cap = None`).
//! - Output 1: `149_000` sat change to internal index `0`; fee `1_000` sat;
//!   wallet-wide debit `200_000 - 149_000 = 51_000` sat.
//! - Rules: `fee_rate_cap = 25`, `fee_cap = 20_000`, `payment_cap = 150_000`,
//!   `day_cap = 300_000`, `month_cap = 1_000_000`, `allow_rbf = true`.
//!
//! Every expected amount, index and timestamp below is worked out by hand from
//! those values and the specification rules.

mod support;

use aegis_check::psbt::Malformed;
use aegis_check::rules::*;
use aegis_check::state::*;
use aegis_check::time::Clocks;
use aegis_check::tx::ParseError;
use aegis_check::{decode, DecodeResult};

const NOW: u64 = 1_800_000_000;
const BOB_SCRIPT: &str = "00147777777777777777777777777777777777777777";
const CAROL_SCRIPT: &str = "00148888888888888888888888888888888888888888";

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

struct Base {
    state: State,
    ctx: Context,
    psbt: Psbt,
}

fn base() -> Base {
    let v = support::lean_vectors()
        .into_iter()
        .find(|v| v.name == "p01_00")
        .expect("p01_00 vector");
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

    fn key(&self, chain: Chain, index: u32) -> DerivedKey {
        self.ctx
            .account
            .keys
            .iter()
            .find(|k| k.chain == chain && k.index == index)
            .expect("derived key in p01_00 table")
            .clone()
    }

    /// Payment of `payee_sats` to `payee_script` with `1_000` sat fee and the
    /// remaining `199_000 - payee_sats` returned as change to internal `change`.
    fn payment(&self, id: u8, change: u32, payee_script: &[u8], payee_sats: u64) -> Psbt {
        let mut p = self.psbt.clone();
        p.txid = [id; 32];
        p.outputs[0].txout.script = payee_script.to_vec();
        p.outputs[0].txout.value = payee_sats;
        let k = self.key(Chain::Internal, change);
        p.outputs[1].txout.script = k.script;
        p.outputs[1].txout.value = 199_000 - payee_sats;
        p.outputs[1].derivations[0].origin = k.origin;
        p
    }

    fn payee_script(&self) -> Bytes {
        self.ctx.payees[0].scripts[0].clone()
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

/// §4.3: setting any wallet-wide cap to `n - 1` (tighter) or `n` (unchanged)
/// takes effect at once (`NOW`, leaving `pending` empty), whereas `n + 1`
/// (looser) waits `LOOSEN_DELAY = 86_400` s (`NOW + 86_400`). Likewise for
/// `AllowRbf`, only `false -> true` is a loosening; `true -> true`,
/// `true -> false` and `false -> false` all apply at once.
#[test]
fn wallet_rule_boundaries_apply_at_n_minus_1_and_n_and_defer_only_at_n_plus_1() {
    let t = Clocks::new(NOW, NOW);
    // Hand-worked triples `(n - 1, n, n + 1)` from `p01_00` defaults:
    // fee_rate_cap = 25, fee_cap = 20_000, payment_cap = 150_000,
    // day_cap = 300_000, month_cap = 1_000_000; NOW + DAY = 1_800_086_400.
    type RuleCase = (fn(u64) -> Setting, u64, fn(&Rules) -> u64);
    let cases: &[RuleCase] = &[
        (Setting::FeeRateCap, 25, |r| r.fee_rate_cap),
        (Setting::FeeCap, 20_000, |r| r.fee_cap),
        (Setting::PaymentCap, 150_000, |r| r.payment_cap),
        (Setting::DayCap, 300_000, |r| r.day_cap),
        (Setting::MonthCap, 1_000_000, |r| r.month_cap),
    ];

    for &(make, n, read) in cases {
        // At `n` (unchanged): not looser, so immediate (`NOW`) and nothing queued.
        let mut b = base();
        let mut store = Mem::default();
        assert_eq!(b.state.set(&mut store, make(n), t), Ok(NOW));
        assert!(b.state.pending.is_empty());
        assert_eq!(read(&b.state.rules), n);

        // At `n + 1` (looser): queued until `NOW + 86_400 = 1_800_086_400`.
        assert_eq!(b.state.set(&mut store, make(n + 1), t), Ok(1_800_086_400));
        assert_eq!(b.state.pending, vec![(1_800_086_400, make(n + 1))]);
        assert_eq!(read(&b.state.rules), n);

        // Setting back to `n` replaces the pending `n + 1` loosening immediately.
        let t_re = Clocks::new(NOW + 10, NOW + 10);
        assert_eq!(b.state.set(&mut store, make(n), t_re), Ok(NOW + 10));
        assert!(b.state.pending.is_empty());
        assert_eq!(read(&b.state.rules), n);

        // At `n - 1` (tighter): immediate (`NOW + 20`) and nothing queued.
        let t_tight = Clocks::new(NOW + 20, NOW + 20);
        assert_eq!(b.state.set(&mut store, make(n - 1), t_tight), Ok(NOW + 20));
        assert!(b.state.pending.is_empty());
        assert_eq!(read(&b.state.rules), n - 1);
    }

    // All four `(current, target)` transitions for `AllowRbf` (`p01_00` starts `true`).
    let mut b = base();
    let mut store = Mem::default();
    assert!(b.state.rules.allow_rbf);
    // (true, true): unchanged -> immediate, no pending loosening.
    assert_eq!(b.state.set(&mut store, Setting::AllowRbf(true), t), Ok(NOW));
    assert!(b.state.pending.is_empty() && b.state.rules.allow_rbf);
    // (true, false): tightening -> immediate.
    assert_eq!(
        b.state.set(&mut store, Setting::AllowRbf(false), t),
        Ok(NOW)
    );
    assert!(b.state.pending.is_empty() && !b.state.rules.allow_rbf);
    // (false, false): unchanged -> immediate, no pending loosening.
    assert_eq!(
        b.state.set(&mut store, Setting::AllowRbf(false), t),
        Ok(NOW)
    );
    assert!(b.state.pending.is_empty() && !b.state.rules.allow_rbf);
    // (false, true): loosening -> deferred until `NOW + 86_400 = 1_800_086_400`.
    assert_eq!(
        b.state.set(&mut store, Setting::AllowRbf(true), t),
        Ok(1_800_086_400)
    );
    assert_eq!(
        b.state.pending,
        vec![(1_800_086_400, Setting::AllowRbf(true))]
    );
    assert!(!b.state.rules.allow_rbf);
}

/// §4.3: per-payee caps (`PayeeCap`, `PayeeDayCap`, `PayeeMonthCap`) and
/// `CoolingOff` treat `n` (equal to the active rule) as non-loosening, defer
/// only genuine loosenings (`n + 1` or `None` for caps, `n - 1` for cooling-off),
/// keep pending changes isolated by payee name, and drop only the removed
/// payee's pending changes on `remove_payee`.
#[test]
fn per_payee_rule_boundaries_target_isolation_and_removal_cleanup() {
    let mut b = base();
    let mut store = Mem::default();
    let t = Clocks::new(NOW, NOW);
    let account = b.ctx.account.clone();
    b.state
        .add_payee(
            &mut store,
            &account,
            "bob".into(),
            support::hex(BOB_SCRIPT),
            Method::TypedAndConfirmed,
            2 * DAY,
            t,
        )
        .unwrap();

    // Seed `"payee"` with `cap = 100_000`, `day_cap = 200_000`, `month_cap = 600_000`,
    // `cooling_off = 172_800` (2 days) — all tightenings from `p01_00`, immediate.
    assert_eq!(
        b.state.set(
            &mut store,
            Setting::PayeeDayCap("payee".into(), Some(200_000)),
            t
        ),
        Ok(NOW)
    );
    assert_eq!(
        b.state.set(
            &mut store,
            Setting::PayeeMonthCap("payee".into(), Some(600_000)),
            t
        ),
        Ok(NOW)
    );
    assert_eq!(
        b.state
            .set(&mut store, Setting::CoolingOff("payee".into(), 172_800), t),
        Ok(NOW)
    );
    assert!(b.state.pending.is_empty());

    // `opt_looser` boundaries at `n - 1`, `n`, `n + 1` and `None` on all three per-payee caps.
    type CapCtor = fn(String, Option<u64>) -> Setting;
    type PayeeCapCase = (CapCtor, u64, fn(&PayeeEntry) -> Option<u64>);
    let cap_kinds: &[PayeeCapCase] = &[
        (Setting::PayeeCap, 100_000, |e| e.cap),
        (Setting::PayeeDayCap, 200_000, |e| e.day_cap),
        (Setting::PayeeMonthCap, 600_000, |e| e.month_cap),
    ];
    for &(ctor, n, read) in cap_kinds {
        // Equal (`Some(n)`): immediate, `pending` stays empty.
        assert_eq!(
            b.state.set(&mut store, ctor("payee".into(), Some(n)), t),
            Ok(NOW)
        );
        assert!(b.state.pending.is_empty());
        assert_eq!(read(&b.state.payees[0]), Some(n));

        // Looser (`Some(n + 1)`): deferred to `NOW + 86_400`.
        assert_eq!(
            b.state
                .set(&mut store, ctor("payee".into(), Some(n + 1)), t),
            Ok(NOW + 86_400)
        );
        assert_eq!(b.state.pending.len(), 1);

        // Same-payee replacement back to `Some(n - 1)` clears `"payee"`'s pending item.
        assert_eq!(
            b.state
                .set(&mut store, ctor("payee".into(), Some(n - 1)), t),
            Ok(NOW)
        );
        assert!(b.state.pending.is_empty());
        assert_eq!(read(&b.state.payees[0]), Some(n - 1));

        // Removing the cap (`None`) from `Some(n - 1)` is looser -> deferred.
        assert_eq!(
            b.state.set(&mut store, ctor("payee".into(), None), t),
            Ok(NOW + 86_400)
        );
        assert_eq!(b.state.pending.len(), 1);
        // Reset back to `Some(n - 1)` immediately.
        assert_eq!(
            b.state
                .set(&mut store, ctor("payee".into(), Some(n - 1)), t),
            Ok(NOW)
        );
        assert!(b.state.pending.is_empty());
    }

    // `CoolingOff` boundaries around active `172_800` (2 days) and minimum `DAY = 86_400`:
    // `n + 1 = 172_801` (longer = tighter -> immediate), `n = 172_800` (equal -> immediate),
    // `n - 1 = 172_799` (shorter = looser -> deferred); and `86_399` refused, `86_400` accepted.
    assert_eq!(
        b.state
            .set(&mut store, Setting::CoolingOff("payee".into(), 172_800), t),
        Ok(NOW)
    );
    assert!(b.state.pending.is_empty());
    assert_eq!(
        b.state
            .set(&mut store, Setting::CoolingOff("payee".into(), 172_801), t),
        Ok(NOW)
    );
    assert_eq!(b.state.payees[0].cooling_off, 172_801);
    assert_eq!(
        b.state
            .set(&mut store, Setting::CoolingOff("payee".into(), 172_801), t),
        Ok(NOW)
    );
    assert!(b.state.pending.is_empty());
    assert_eq!(
        b.state
            .set(&mut store, Setting::CoolingOff("payee".into(), 172_800), t),
        Ok(NOW + 86_400)
    );
    assert_eq!(
        b.state.pending,
        vec![(NOW + 86_400, Setting::CoolingOff("payee".into(), 172_800))]
    );
    assert_eq!(
        b.state
            .set(&mut store, Setting::CoolingOff("payee".into(), 86_399), t),
        Err(Error::CoolingOffTooShort)
    );
    assert_eq!(
        b.state
            .set(&mut store, Setting::CoolingOff("payee".into(), 86_400), t),
        Ok(NOW + 86_400)
    );
    assert_eq!(
        b.state
            .set(&mut store, Setting::CoolingOff("payee".into(), 86_401), t),
        Ok(NOW + 86_400)
    );
    // Same-target replacement left exactly one `CoolingOff("payee", ...)` pending.
    assert_eq!(
        b.state.pending,
        vec![(NOW + 86_400, Setting::CoolingOff("payee".into(), 86_401))]
    );

    // Queue all four per-payee settings on `"payee"`, plus a global loosening, then
    // modify every one of those four setting kinds on `"bob"`. `"payee"`'s four
    // pending loosenings and the global loosening must all remain intact.
    assert_eq!(
        b.state
            .set(&mut store, Setting::PayeeCap("payee".into(), None), t),
        Ok(NOW + 86_400)
    );
    assert_eq!(
        b.state
            .set(&mut store, Setting::PayeeDayCap("payee".into(), None), t),
        Ok(NOW + 86_400)
    );
    assert_eq!(
        b.state
            .set(&mut store, Setting::PayeeMonthCap("payee".into(), None), t),
        Ok(NOW + 86_400)
    );
    assert_eq!(
        b.state.set(&mut store, Setting::MonthCap(2_000_000), t),
        Ok(NOW + 86_400)
    );
    assert_eq!(b.state.pending.len(), 5);

    // Tightening `"bob"` on all three caps, then loosening `"bob"` on `PayeeCap` and `CoolingOff`,
    // must never touch `"payee"`'s pending entries.
    assert_eq!(
        b.state
            .set(&mut store, Setting::PayeeCap("bob".into(), Some(50_000)), t),
        Ok(NOW)
    );
    assert_eq!(
        b.state.set(
            &mut store,
            Setting::PayeeDayCap("bob".into(), Some(80_000)),
            t
        ),
        Ok(NOW)
    );
    assert_eq!(
        b.state.set(
            &mut store,
            Setting::PayeeMonthCap("bob".into(), Some(120_000)),
            t
        ),
        Ok(NOW)
    );
    assert_eq!(
        b.state
            .set(&mut store, Setting::PayeeCap("bob".into(), Some(60_000)), t),
        Ok(NOW + 86_400)
    );
    assert_eq!(
        b.state
            .set(&mut store, Setting::CoolingOff("bob".into(), 86_400), t),
        Ok(NOW + 86_400)
    );
    assert_eq!(b.state.pending.len(), 7);

    // Removing `"payee"` drops only `"payee"`'s four pending changes and keeps
    // `"bob"`'s two pending changes plus the wallet-wide `MonthCap(2_000_000)`.
    assert_eq!(b.state.remove_payee(&mut store, "payee"), Ok(vec![]));
    assert_eq!(
        b.state.pending,
        vec![
            (NOW + 86_400, Setting::MonthCap(2_000_000)),
            (NOW + 86_400, Setting::PayeeCap("bob".into(), Some(60_000))),
            (NOW + 86_400, Setting::CoolingOff("bob".into(), 86_400)),
        ]
    );
    let settled = b.state.settled(Clocks::new(NOW + 86_400, NOW + 86_400));
    assert!(settled.pending.is_empty());
    assert_eq!(settled.rules.month_cap, 2_000_000);
    assert_eq!(settled.payees[0].name, "bob");
    assert_eq!(settled.payees[0].cap, Some(60_000));
    assert_eq!(settled.payees[0].cooling_off, 86_400);
}

/// §5.2, §5.6: per-payee single-payment cap (`PayeeCapExceeded`) and per-payee
/// rolling 30-day cap (`PayeeMonthCapExceeded`) pass at `n - 1` and `n`, enter a
/// 24-hour timed hold with the exact `CapKind` recorded in `HoldRecord.caps` at
/// `n + 1`, release once `24 h` pass on both clocks, and stop counting in the
/// 30-day per-payee window at `confirmed_at + 30 * 86_400`.
#[test]
fn per_payee_payment_and_month_cap_holds_record_and_waive_exact_boundaries() {
    let payee = base().payee_script();

    // 1. Per-payee per-payment cap set to `50_000` (wallet caps remain 150k / 300k / 1M).
    let mut b = base();
    let mut store = Mem::default();
    b.state
        .set(
            &mut store,
            Setting::PayeeCap("payee".into(), Some(50_000)),
            Clocks::new(NOW, NOW),
        )
        .unwrap();

    // `n - 1 = 49_999` and `n = 50_000` both MATCH immediately.
    for (id, change, sats) in [(0x11, 0, 49_999), (0x12, 1, 50_000)] {
        let p = b.payment(id, change, &payee, sats);
        assert_eq!(b.check(NOW, &p), (Decision::Matched, vec![]));
        assert_eq!(shown(b.state.confirm(&mut store, b.ext(NOW), &p)), p.txid);
    }

    // `n + 1 = 50_001`: WAIT on `PayeeCapExceeded("payee")` alone, held 24 h (`NOW + 86_400`).
    let over_single = b.payment(0x13, 2, &payee, 50_001);
    assert_eq!(
        b.check(NOW, &over_single),
        (
            Decision::Wait,
            vec![Finding::PayeeCapExceeded("payee".into())]
        )
    );
    let release_single = NOW + 86_400;
    assert_eq!(
        b.state.confirm(&mut store, b.ext(NOW), &over_single),
        Ok(Confirmed::Held {
            txid: over_single.txid,
            release_at: release_single,
        })
    );
    assert_eq!(
        b.state.approval(&over_single.txid).unwrap().hold,
        Some(HoldRecord {
            txid: over_single.txid,
            confirmed_at: NOW,
            tip_at_confirm: 200,
            caps: vec![(CapKind::Payee("payee".into()), 50_000)],
        })
    );
    assert_eq!(
        b.state
            .release(&mut store, b.ext(release_single - 1), &over_single),
        Err(Error::TooEarly {
            release_at: release_single,
        })
    );
    assert_eq!(
        b.state
            .release(&mut store, b.ext(release_single), &over_single)
            .map(|q| q.txid),
        Ok(over_single.txid)
    );

    // 2. Per-payee 30-day rolling cap set to `100_000` (single-payment cap `100_000`).
    // Confirm `50_000` at `NOW`, then advance 2 days (`t2 = NOW + 172_800`) so the 24 h
    // window is empty while the 30-day window (`2_592_000` s) still counts `50_000`
    // from `Context.history[0].paid`.
    let mut b = base();
    let mut store = Mem::default();
    b.state
        .set(
            &mut store,
            Setting::PayeeMonthCap("payee".into(), Some(100_000)),
            Clocks::new(NOW, NOW),
        )
        .unwrap();
    let first = b.payment(0x21, 0, &payee, 50_000);
    assert_eq!(
        shown(b.state.confirm(&mut store, b.ext(NOW), &first)),
        first.txid
    );

    let t2 = NOW + 2 * DAY;
    // `50_000 + 49_999 = 99_999` (`n - 1`) and `50_000 + 50_000 = 100_000` (`n`) MATCH.
    assert_eq!(
        b.check(t2, &b.payment(0x22, 1, &payee, 49_999)),
        (Decision::Matched, vec![])
    );
    assert_eq!(
        b.check(t2, &b.payment(0x23, 1, &payee, 50_000)),
        (Decision::Matched, vec![])
    );

    // At the 30-day window boundary of `first` (`NOW + 2_592_000`):
    // one second before (`NOW + 2_591_999`), `50_000 + 50_001 = 100_001` WAITs;
    // at `NOW + 2_592_000` and `NOW + 2_592_001`, `first` has aged out so `50_001` MATCHes.
    let probe = b.payment(0x24, 1, &payee, 50_001);
    assert_eq!(
        b.check(NOW + MONTH - 1, &probe),
        (
            Decision::Wait,
            vec![Finding::PayeeMonthCapExceeded("payee".into())]
        )
    );
    assert_eq!(b.check(NOW + MONTH, &probe), (Decision::Matched, vec![]));
    assert_eq!(
        b.check(NOW + MONTH + 1, &probe),
        (Decision::Matched, vec![])
    );

    // Confirm `50_001` at `t2` (`50_000 + 50_001 = 100_001 = n + 1`): records
    // `CapKind::PayeeMonth("payee")` with limit `100_000` and releases at `t2 + 86_400`.
    let release_month = t2 + DAY;
    assert_eq!(
        b.state.confirm(&mut store, b.ext(t2), &probe),
        Ok(Confirmed::Held {
            txid: probe.txid,
            release_at: release_month,
        })
    );
    assert_eq!(
        b.state.approval(&probe.txid).unwrap().hold,
        Some(HoldRecord {
            txid: probe.txid,
            confirmed_at: t2,
            tip_at_confirm: 200,
            caps: vec![(CapKind::PayeeMonth("payee".into()), 100_000)],
        })
    );
    assert_eq!(
        b.state
            .release(&mut store, b.ext(release_month - 1), &probe),
        Err(Error::TooEarly {
            release_at: release_month,
        })
    );
    assert_eq!(
        b.state
            .release(&mut store, b.ext(release_month), &probe)
            .map(|q| q.txid),
        Ok(probe.txid)
    );
}

/// §5.3: `State::new` starts with `window = 20` on both chains, and
/// `State::context` overwrites `External.account.window` with `state.window`.
/// In `p01_00`, `highest_used.internal = None` (so internal bound is `0 + 20 = 20`:
/// index `19` is in-window, `20` and `21` are out-of-window) and
/// `highest_used.external = Some(3)` (so external bound is `4 + 20 = 24`:
/// unused index `23` is in-window, `24` and `25` are out-of-window).
#[test]
fn default_windows_are_twenty_and_context_overwrites_caller_account_windows() {
    let b = base();
    let mut fresh = State::new(b.ctx.rules.clone());
    assert_eq!(
        fresh.window,
        PerChain {
            external: 20,
            internal: 20,
        }
    );
    fresh.payees = b.state.payees.clone();

    // Caller supplies a wider `account.window` (26) than `State::new` (20):
    // `State::context` must enforce `fresh.window` (20), not `26`.
    let mut ext = b.ext(NOW);
    ext.account.window = PerChain {
        external: 26,
        internal: 26,
    };

    // Internal change indices around bound `20`: `19` MATCHes, `20` and `21` REJECT.
    let payee = b.payee_script();
    let change_19 = b.payment(0x31, 19, &payee, 50_000);
    assert_eq!(
        check(&fresh.context(ext.clone(), &change_19), &change_19),
        Decision::Matched
    );
    for (id, idx) in [(0x32, 20), (0x33, 21)] {
        let out_of_window = b.payment(id, idx, &payee, 50_000);
        let ctx = fresh.context(ext.clone(), &out_of_window);
        let fs = findings(&ctx, &out_of_window);
        assert_eq!(verdict(&fs), Decision::Reject);
        assert!(fs.contains(&Finding::UnknownOutput(b.key(Chain::Internal, idx).script)));
    }

    // Self-only transfer to external indices around bound `4 + 20 = 24`:
    // `23` MATCHes, `24` and `25` REJECT.
    let self_tx = |id: u8, ext_idx: u32| {
        let mut p = b.psbt.clone();
        p.txid = [id; 32];
        let k = b.key(Chain::External, ext_idx);
        p.outputs.truncate(1);
        p.outputs[0].txout = TxOut {
            value: 199_000,
            script: k.script,
        };
        p.outputs[0].keys = vec![OutputKey::Bip32Derivation];
        p.outputs[0].derivations = vec![Derivation {
            origin: k.origin,
            tap: false,
            leaf_hashes: vec![],
        }];
        p
    };
    let self_23 = self_tx(0x34, 23);
    assert_eq!(
        check(&fresh.context(ext.clone(), &self_23), &self_23),
        Decision::Matched
    );
    for (id, idx) in [(0x35, 24), (0x36, 25)] {
        let out_of_window = self_tx(id, idx);
        let ctx = fresh.context(ext.clone(), &out_of_window);
        let fs = findings(&ctx, &out_of_window);
        assert_eq!(verdict(&fs), Decision::Reject);
        assert!(fs.contains(&Finding::UnknownOutput(b.key(Chain::External, idx).script)));
    }

    // `State::set` around default `20` on both chains: `19` and `20` apply at `NOW`;
    // `21` defers to `NOW + 86_400`.
    let t = Clocks::new(NOW, NOW);
    for chain in [Chain::External, Chain::Internal] {
        let mut st = State::new(b.ctx.rules.clone());
        let mut store = Mem::default();
        assert_eq!(st.set(&mut store, Setting::Window(chain, 20), t), Ok(NOW));
        assert!(st.pending.is_empty());
        assert_eq!(
            st.set(&mut store, Setting::Window(chain, 21), t),
            Ok(NOW + DAY)
        );
        assert_eq!(st.pending, vec![(NOW + DAY, Setting::Window(chain, 21))]);
        assert_eq!(st.set(&mut store, Setting::Window(chain, 19), t), Ok(NOW));
        assert!(st.pending.is_empty());
        assert_eq!(st.window.get(chain), 19);
    }
}

/// §4.2: `add_payee` and `add_address` record the exact enrollment `Method`,
/// `add_address` dates by `Clocks::date` (refusing `phone > mtp + 7_200` and
/// clamping a backdated phone clock up to `mtp`), and `PayeeEntry::for_tx`
/// dates a payment that touches both an old and a new address of one payee from
/// the newest paid address, falls back to the earliest address when unpaid,
/// defaults an address-less stored entry to `0`, and floors any stored
/// `cooling_off < 86_400` to `86_400`.
#[test]
fn payee_address_methods_dating_multi_address_cooling_and_stored_floors() {
    let mut b = base();
    let mut store = Mem::default();
    let account = b.ctx.account.clone();
    let bob = support::hex(BOB_SCRIPT);
    let carol = support::hex(CAROL_SCRIPT);

    // 1. Exact `Method` preservation on `add_payee` and `add_address`, plus
    // `add_address` clock-ahead boundary (`7_200` ok; `7_201` refused) and
    // backdated phone clock defence (`Clocks::new(mtp - 2 * DAY, mtp)` -> `added_at = mtp`).
    b.state
        .add_payee(
            &mut store,
            &account,
            "bob".into(),
            bob.clone(),
            Method::TypedAndConfirmed,
            DAY,
            Clocks::new(NOW - 10 * DAY, NOW - 10 * DAY),
        )
        .unwrap();
    assert_eq!(
        b.state.payees[1].addresses[0],
        PayeeAddress {
            script: bob.clone(),
            added_at: NOW - 10 * DAY,
            method: Method::TypedAndConfirmed,
        }
    );

    assert_eq!(
        b.state.add_address(
            &mut store,
            &account,
            "bob",
            carol.clone(),
            Method::Scanned,
            Clocks::new(NOW + MAX_CLOCK_AHEAD + 1, NOW),
        ),
        Err(Error::ClockAhead)
    );
    // Phone clock set 2 days behind `mtp = NOW - 3_600`: `added_at` must be `NOW - 3_600`.
    let mtp_add = NOW - 3_600;
    b.state
        .add_address(
            &mut store,
            &account,
            "bob",
            carol.clone(),
            Method::Scanned,
            Clocks::new(mtp_add - 2 * DAY, mtp_add),
        )
        .unwrap();
    assert_eq!(
        b.state.payees[1].addresses[1],
        PayeeAddress {
            script: carol.clone(),
            added_at: mtp_add,
            method: Method::Scanned,
        }
    );
    // Also verify `add_address` at `mtp + MAX_CLOCK_AHEAD` (`n`) with `TypedAndConfirmed`.
    let dave = support::hex("00149999999999999999999999999999999999999999");
    b.state
        .add_address(
            &mut store,
            &account,
            "bob",
            dave.clone(),
            Method::TypedAndConfirmed,
            Clocks::new(NOW + MAX_CLOCK_AHEAD, NOW),
        )
        .unwrap();
    assert_eq!(
        b.state.payees[1].addresses[2],
        PayeeAddress {
            script: dave,
            added_at: NOW + MAX_CLOCK_AHEAD,
            method: Method::TypedAndConfirmed,
        }
    );

    // 2. When a transaction does NOT pay `"bob"`, `PayeeEntry::for_tx` falls back
    // to the earliest address (`NOW - 10 * DAY`), not `0` and not the newest address.
    let ctx_unpaid = b.state.context(b.ext(NOW), &b.psbt);
    let bob_view = ctx_unpaid
        .payees
        .iter()
        .find(|p| p.name == "bob")
        .expect("bob in context");
    assert_eq!(bob_view.enrolled_at, NOW - 10 * DAY);

    // 3. When a single transaction pays BOTH `"bob"`'s old cooled address (`NOW - 10 * DAY`)
    // and `"bob"`'s newly added address `carol` (`NOW - 3_600`), `for_tx` takes the
    // newest paid address (`NOW - 3_600`), so cooling-off ends at `NOW - 3_600 + 86_400`,
    // and each of the two `"bob"` outputs emits `PayeeCoolingOff("bob")`.
    let mut both = b.payment(0x41, 1, &bob, 25_000);
    both.outputs[1].txout.value = 149_000;
    both.outputs.push(Output {
        txout: TxOut {
            value: 25_000,
            script: carol,
        },
        keys: vec![],
        derivations: vec![],
        tap_internal_key: None,
    });
    let want_release = mtp_add + DAY;
    assert_eq!(
        b.check(NOW, &both),
        (
            Decision::Wait,
            vec![
                Finding::PayeeCoolingOff("bob".into()),
                Finding::PayeeCoolingOff("bob".into()),
            ]
        )
    );
    assert_eq!(
        b.state.confirm(&mut store, b.ext(NOW), &both),
        Ok(Confirmed::Held {
            txid: both.txid,
            release_at: want_release,
        })
    );
    assert_eq!(
        b.state.release(&mut store, b.ext(want_release - 1), &both),
        Err(Error::TooEarly {
            release_at: want_release,
        })
    );
    assert_eq!(
        b.state
            .release(&mut store, b.ext(want_release), &both)
            .map(|q| q.txid),
        Ok(both.txid)
    );

    // 4. Deserialized `PayeeEntry` edge cases: empty `addresses` yields `enrolled_at = 0`,
    // and a stored `cooling_off = DAY - 1` (`86_399`) still floors `release_at` to `added_at + DAY`.
    let mut b2 = base();
    let mut store2 = Mem::default();
    let eve_script = support::hex("00146666666666666666666666666666666666666666");
    b2.state.payees.push(PayeeEntry {
        name: "empty".into(),
        addresses: vec![],
        cooling_off: DAY,
        cap: None,
        day_cap: None,
        month_cap: None,
    });
    b2.state.payees.push(PayeeEntry {
        name: "subday".into(),
        addresses: vec![PayeeAddress {
            script: eve_script.clone(),
            added_at: NOW - 3_600,
            method: Method::Scanned,
        }],
        cooling_off: DAY - 1,
        cap: None,
        day_cap: None,
        month_cap: None,
    });
    let ctx2 = b2.state.context(b2.ext(NOW), &b2.psbt);
    assert_eq!(
        ctx2.payees
            .iter()
            .find(|p| p.name == "empty")
            .unwrap()
            .enrolled_at,
        0
    );
    let q_sub = b2.payment(0x42, 1, &eve_script, 50_000);
    let sub_release = (NOW - 3_600) + DAY;
    assert_eq!(
        b2.state.confirm(&mut store2, b2.ext(NOW), &q_sub),
        Ok(Confirmed::Held {
            txid: q_sub.txid,
            release_at: sub_release,
        })
    );
    assert_eq!(
        b2.state
            .release(&mut store2, b2.ext(sub_release - 1), &q_sub),
        Err(Error::TooEarly {
            release_at: sub_release,
        })
    );
    assert_eq!(
        b2.state
            .release(&mut store2, b2.ext(sub_release), &q_sub)
            .map(|q| q.txid),
        Ok(q_sub.txid)
    );
}

/// §5.2, §5.3, §5.6:
/// - Reconfirming (`State::confirm`) and early-releasing (`State::release`) a
///   held cooling-off payment after a loosened `CoolingOff` has taken effect
///   report the recomputed `release_at`, not the stale `ApprovalRecord.release_at`.
/// - Confirming a cap hold with the phone clock behind `mtp` dates
///   `HoldRecord.confirmed_at` at `mtp`, so `Context` never waives the cap at
///   `mtp + DAY - 1`.
/// - Confirming a multi-input transaction records every input outpoint, so a
///   conflicting spend of input #1 voids it at `6` confirmations (`5` does not).
/// - If storage holds `[Released, Held]` with one `txid`, `cancel` steps past
///   the non-cancellable record (`step -> None`) and drops the held duplicate.
#[test]
fn hold_recompute_hold_clock_dating_second_input_spend_and_duplicate_cancel() {
    // 1. Cooling-off loosened from `30 * DAY` to `3 * DAY` during a hold:
    // enrolled at `NOW`, confirmed at `NOW + 60` (initial `release_at = NOW + 30 * DAY`),
    // loosened to `3 * DAY` at `NOW + 60` (takes effect at `NOW + 60 + DAY`).
    // At `NOW + 2 * DAY`, the new `release_at` is `NOW + 3 * DAY`, not `NOW + 30 * DAY`.
    let mut b = base();
    let mut store = Mem::default();
    let account = b.ctx.account.clone();
    let bob = support::hex(BOB_SCRIPT);
    b.state
        .add_payee(
            &mut store,
            &account,
            "bob".into(),
            bob.clone(),
            Method::Scanned,
            30 * DAY,
            Clocks::new(NOW, NOW),
        )
        .unwrap();
    let q = b.payment(0x51, 1, &bob, 50_000);
    assert_eq!(
        b.state.confirm(&mut store, b.ext(NOW + 60), &q),
        Ok(Confirmed::Held {
            txid: q.txid,
            release_at: NOW + 30 * DAY,
        })
    );
    assert_eq!(
        b.state.set(
            &mut store,
            Setting::CoolingOff("bob".into(), 3 * DAY),
            Clocks::new(NOW + 60, NOW + 60),
        ),
        Ok(NOW + 60 + DAY)
    );
    let shortened = NOW + 3 * DAY;
    assert_eq!(
        b.state.confirm(&mut store, b.ext(NOW + 2 * DAY), &q),
        Ok(Confirmed::Held {
            txid: q.txid,
            release_at: shortened,
        })
    );
    assert_eq!(
        b.state.release(&mut store, b.ext(shortened - 1), &q),
        Err(Error::TooEarly {
            release_at: shortened,
        })
    );
    assert_eq!(
        b.state
            .release(&mut store, b.ext(shortened), &q)
            .map(|r| r.txid),
        Ok(q.txid)
    );

    // 2. Phone clock behind `mtp` at Confirm: `HoldRecord.confirmed_at` must equal
    // `chain_time` (`mtp`), so `findings(&state.context(...), &over)` still reports
    // `HoldNotReleased` and `PaymentCapExceeded` at `chain_time + DAY - 1`.
    let mut b2 = base();
    let mut store2 = Mem::default();
    let over = b2.payment(0x52, 1, &b2.payee_script(), 150_001);
    let chain_time = NOW + 600;
    let mut lagging_phone = b2.ext(chain_time);
    lagging_phone.now = chain_time - DAY;
    assert_eq!(
        b2.state.confirm(&mut store2, lagging_phone, &over),
        Ok(Confirmed::Held {
            txid: over.txid,
            release_at: chain_time + DAY,
        })
    );
    assert_eq!(
        b2.state
            .approval(&over.txid)
            .unwrap()
            .hold
            .as_ref()
            .unwrap()
            .confirmed_at,
        chain_time
    );
    // Debit = `150_001 + 1_000 = 151_001` > `150_000` payment cap.
    // At `chain_time + DAY - 1`, `HoldRecord` has NOT completed 24 h yet.
    let (d_before, fs_before) = b2.check(chain_time + DAY - 1, &over);
    assert_eq!(d_before, Decision::Wait);
    assert!(fs_before.contains(&Finding::HoldNotReleased));
    assert!(fs_before.contains(&Finding::PaymentCapExceeded(151_001)));
    assert_eq!(
        b2.check(chain_time + DAY, &over),
        (Decision::Matched, vec![])
    );

    // 3. Multi-input PSBT: spending input #1 (the second input) by another tx
    // leaves the approval `Released` at 5 confirmations and voids it at 6.
    let mut b3 = base();
    let mut store3 = Mem::default();
    let mut two_in = b3.psbt.clone();
    two_in.txid = [0x53; 32];
    let k_ext1 = b3.key(Chain::External, 1);
    let second_prevout = OutPoint {
        txid: [0x02; 32],
        vout: 0,
    };
    let second_txout = TxOut {
        value: 100_000,
        script: k_ext1.script,
    };
    two_in.inputs.push(Input {
        prevout: second_prevout,
        sequence: 0xffff_ffff,
        keys: vec![
            InputKey::NonWitnessUtxo,
            InputKey::WitnessUtxo,
            InputKey::Bip32Derivation,
        ],
        non_witness_utxo: Some(PrevTx {
            txid: second_prevout.txid,
            outputs: vec![second_txout.clone()],
        }),
        witness_utxo: Some(second_txout),
        sighash: None,
        derivations: vec![Derivation {
            origin: k_ext1.origin,
            tap: false,
            leaf_hashes: vec![],
        }],
        tap_internal_key: None,
    });
    // Total inputs = `200_000 + 100_000 = 300_000`; payee `50_000`, change `249_000`, fee `1_000`.
    two_in.outputs[1].txout.value = 249_000;
    assert_eq!(
        shown(b3.state.confirm(&mut store3, b3.ext(NOW), &two_in)),
        two_in.txid
    );
    assert_eq!(
        b3.state.approval(&two_in.txid).unwrap().inputs,
        vec![two_in.inputs[0].prevout, second_prevout]
    );
    let other_tx = [0xee; 32];
    b3.state
        .observe_spends(
            &mut store3,
            &[(second_prevout, other_tx, 5)],
            Clocks::new(NOW + 60, NOW + 60),
        )
        .unwrap();
    assert_eq!(
        b3.state.approval(&two_in.txid).unwrap().status,
        Status::Released
    );
    b3.state
        .observe_spends(
            &mut store3,
            &[(second_prevout, other_tx, 6)],
            Clocks::new(NOW + 60, NOW + 60),
        )
        .unwrap();
    assert_eq!(
        b3.state.approval(&two_in.txid).unwrap().status,
        Status::Voided
    );

    // 4. Duplicate `txid` records `[Released, Held]` in storage: `cancel` advances
    // past `Released` (`step(Released, Cancel) == None`) and cancels the `Held` record.
    let mut held_dup = b3.state.approvals[0].clone();
    b3.state.approvals[0].status = Status::Released;
    held_dup.status = Status::Held;
    b3.state.approvals.push(held_dup);
    assert_eq!(b3.state.cancel(&mut store3, &two_in.txid), Ok(()));
    assert_eq!(b3.state.approvals.len(), 2);
    assert_eq!(b3.state.approvals[0].status, Status::Released);
    assert_eq!(b3.state.approvals[1].status, Status::Cancelled);
}

/// §4.2, §5.1: malformed raw PSBT bytes, structurally invalid decoded PSBTs
/// (empty inputs or outputs, outputs exceeding inputs, amounts past `MAX_MONEY`,
/// sub-dust outputs at `293` vs `294` sats, missing funding) and malformed payee
/// scripts (P2WPKH length `21` and `23` around `22`, empty script, `OP_RETURN`)
/// are refused without altering [`State`] or committing to [`Store`].
#[test]
fn malformed_bytes_scripts_and_non_approvable_psbts_are_refused_without_writes() {
    let v = support::lean_vectors()
        .into_iter()
        .find(|v| v.name == "p01_00")
        .expect("p01_00");
    let mat = support::materialize(&v);
    assert!(matches!(decode(&mat.bytes), DecodeResult::Ok(_)));

    let mut trailing = mat.bytes.clone();
    trailing.push(0x00);
    assert_eq!(decode(b""), DecodeResult::Malformed(Malformed::BadMagic));
    assert_eq!(
        decode(b"psbt\x00"),
        DecodeResult::Malformed(Malformed::BadMagic)
    );
    assert_eq!(
        decode(&mat.bytes[..mat.bytes.len() - 1]),
        DecodeResult::Malformed(Malformed::Parse(ParseError::Truncated))
    );
    assert_eq!(
        decode(&trailing),
        DecodeResult::Malformed(Malformed::Parse(ParseError::TrailingBytes))
    );

    let mut b = base();
    let mut store = Mem::default();
    let account = b.ctx.account.clone();
    let before = b.state.clone();
    let t = Clocks::new(NOW, NOW);

    // P2WPKH script length boundary (`n - 1 = 21`, `n = 22`, `n + 1 = 23`) + empty + OP_RETURN.
    let mut len21 = vec![0x00, 0x14];
    len21.extend_from_slice(&[0x44; 19]);
    let mut len23 = vec![0x00, 0x14];
    len23.extend_from_slice(&[0x44; 21]);
    for bad_script in [vec![], len21, len23, vec![0x6a, 0x01, 0xff]] {
        assert_eq!(
            b.state.add_payee(
                &mut store,
                &account,
                "bad".into(),
                bad_script.clone(),
                Method::Scanned,
                DAY,
                t,
            ),
            Err(Error::NonStandardScript)
        );
        assert_eq!(
            b.state.add_address(
                &mut store,
                &account,
                "payee",
                bad_script,
                Method::Scanned,
                t
            ),
            Err(Error::NonStandardScript)
        );
    }

    // Structural and amount refusals in `State::confirm`:
    // 1) No inputs
    let mut no_in = b.psbt.clone();
    no_in.inputs.clear();
    assert!(matches!(
        b.state.confirm(&mut store, b.ext(NOW), &no_in),
        Err(Error::NotApprovable(Decision::Reject, fs)) if fs.contains(&Finding::NoInputs)
    ));
    // 2) No outputs
    let mut no_out = b.psbt.clone();
    no_out.outputs.clear();
    assert!(matches!(
        b.state.confirm(&mut store, b.ext(NOW), &no_out),
        Err(Error::NotApprovable(Decision::Reject, fs)) if fs.contains(&Finding::NoOutputs)
    ));
    // 3) Outputs exceed inputs (`50_000 + 150_001 = 200_001 > 200_000`)
    let mut over_in = b.psbt.clone();
    over_in.outputs[1].txout.value = 150_001;
    assert!(matches!(
        b.state.confirm(&mut store, b.ext(NOW), &over_in),
        Err(Error::NotApprovable(Decision::Reject, fs)) if fs.contains(&Finding::OutputsExceedInputs)
    ));
    // 4) Output past `MAX_MONEY` (`2_100_000_000_000_001`)
    let mut over_max = b.psbt.clone();
    over_max.outputs[0].txout.value = (MAX_MONEY as u64) + 1;
    assert!(matches!(
        b.state.confirm(&mut store, b.ext(NOW), &over_max),
        Err(Error::NotApprovable(Decision::Reject, fs)) if fs.contains(&Finding::AmountOutOfRange)
    ));
    // 5) P2WPKH dust threshold (`294` sat): `293` (`n - 1`) is refused with `DustOutput`.
    let dust_293 = b.payment(0x61, 0, &b.payee_script(), 293);
    assert!(matches!(
        b.state.confirm(&mut store, b.ext(NOW), &dust_293),
        Err(Error::NotApprovable(Decision::Reject, fs))
            if fs.contains(&Finding::DustOutput(b.payee_script()))
    ));
    // 6) Missing funding evidence -> `Decision::Hold` refused.
    let mut unverified = b.psbt.clone();
    unverified.inputs[0].non_witness_utxo = None;
    unverified.inputs[0].witness_utxo = None;
    assert!(matches!(
        b.state.confirm(&mut store, b.ext(NOW), &unverified),
        Err(Error::NotApprovable(Decision::Hold, fs))
            if fs.contains(&Finding::FundingMissing(unverified.inputs[0].prevout))
    ));

    assert_eq!(b.state, before);
    assert!(store.commits.is_empty());

    // `294` (`n`) and `295` (`n + 1`) at the P2WPKH dust threshold succeed.
    for (id, change, sats) in [(0x62, 0, 294), (0x63, 1, 295)] {
        let ok = b.payment(id, change, &b.payee_script(), sats);
        assert_eq!(shown(b.state.confirm(&mut store, b.ext(NOW), &ok)), ok.txid);
    }
}
