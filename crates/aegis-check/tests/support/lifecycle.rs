//! Reads `vectors/aegis_lifecycle_traces.json` (written by
//! `lake exe export-lifecycle-traces` from
//! `lean/aegis-checker/AegisChecker/TraceVectors.lean`) and replays its state
//! traces against `State`. `aegis-jni` and `aegis-cli` include this module too.
//!
//! The expected outcomes and states are the hand-written ones in
//! `TraceVectors.lean`; nothing here is regenerated from Rust output.

use std::collections::BTreeSet;

use aegis_check::rules::*;
use aegis_check::state::*;
use aegis_check::time::Clocks;
use serde_json::Value;

use super::{
    account, arr32, bytes, cap_kind, chain, decision, finding, list, opt, outpoint, paid, psbt,
    repo_file, s, txout, u, u32_,
};

/// `Vectors.now` in Lean.
pub const NOW: u64 = 1_800_000_000;

pub fn document() -> Value {
    serde_json::from_str(&repo_file("vectors/aegis_lifecycle_traces.json")).expect("json")
}

pub fn array(v: &Value) -> &Vec<Value> {
    v.as_array().unwrap_or_else(|| panic!("not an array: {v}"))
}

/// `{"tag": …, "args": […]}`.
fn tagged(v: &Value) -> (&str, &Vec<Value>) {
    (v["tag"].as_str().expect("tag"), array(&v["args"]))
}

// ------------------------------------------------------------ JSON → state types

pub fn status(v: &Value) -> Status {
    match v.as_str() {
        Some("held") => Status::Held,
        Some("released") => Status::Released,
        Some("voided") => Status::Voided,
        Some("mined") => Status::Mined,
        Some("on_chain") => Status::OnChain,
        Some("cancelled") => Status::Cancelled,
        _ => panic!("status {v}"),
    }
}

fn method(v: &Value) -> Method {
    match v.as_str() {
        Some("scanned") => Method::Scanned,
        Some("typed_and_confirmed") => Method::TypedAndConfirmed,
        _ => panic!("method {v}"),
    }
}

pub fn payees(v: &Value) -> Vec<PayeeEntry> {
    list(v, |e| PayeeEntry {
        name: s(&e["name"]),
        addresses: list(&e["addresses"], |a| PayeeAddress {
            script: bytes(&a["script"]),
            added_at: u(&a["added_at"]),
            method: method(&a["method"]),
        }),
        cooling_off: u(&e["cooling_off"]),
        cap: opt(&e["cap"], u),
        day_cap: opt(&e["day_cap"], u),
        month_cap: opt(&e["month_cap"], u),
    })
}

pub fn setting(v: &Value) -> Setting {
    let (tag, a) = tagged(v);
    match tag {
        "fee_rate_cap" => Setting::FeeRateCap(u(&a[0])),
        "fee_cap" => Setting::FeeCap(u(&a[0])),
        "payment_cap" => Setting::PaymentCap(u(&a[0])),
        "day_cap" => Setting::DayCap(u(&a[0])),
        "month_cap" => Setting::MonthCap(u(&a[0])),
        "allow_rbf" => Setting::AllowRbf(a[0].as_bool().expect("bool")),
        "window" => Setting::Window(chain(&a[0]), u32_(&a[1])),
        "payee_cap" => Setting::PayeeCap(s(&a[0]), opt(&a[1], u)),
        "payee_day_cap" => Setting::PayeeDayCap(s(&a[0]), opt(&a[1], u)),
        "payee_month_cap" => Setting::PayeeMonthCap(s(&a[0]), opt(&a[1], u)),
        "cooling_off" => Setting::CoolingOff(s(&a[0]), u(&a[1])),
        t => panic!("setting {t}"),
    }
}

pub fn rules(r: &Value) -> Rules {
    Rules {
        fee_rate_cap: u(&r["fee_rate_cap"]),
        fee_cap: u(&r["fee_cap"]),
        payment_cap: u(&r["payment_cap"]),
        day_cap: u(&r["day_cap"]),
        month_cap: u(&r["month_cap"]),
        allow_rbf: r["allow_rbf"].as_bool().expect("bool"),
    }
}

pub fn window(w: &Value) -> PerChain<u32> {
    PerChain {
        external: u32_(&w["external"]),
        internal: u32_(&w["internal"]),
    }
}

pub fn pending(v: &Value) -> Vec<(u64, Setting)> {
    list(v, |p| (u(&p["effective_at"]), setting(&p["setting"])))
}

pub fn hold_record(h: &Value) -> HoldRecord {
    HoldRecord {
        txid: arr32(&h["txid"]),
        confirmed_at: u(&h["confirmed_at"]),
        tip_at_confirm: u(&h["tip_at_confirm"]),
        caps: list(&h["caps"], |r| (cap_kind(&r["cap"]), u(&r["limit"]))),
    }
}

pub fn intended(q: &Value) -> Intended {
    Intended {
        payee: s(&q["name"]),
        amount: u(&q["amount"]),
        script: opt(&q["script"], bytes),
    }
}

pub fn record(a: &Value) -> ApprovalRecord {
    ApprovalRecord {
        txid: arr32(&a["txid"]),
        confirmed_at: u(&a["confirmed_at"]),
        debit: u(&a["debit"]),
        paid: list(&a["paid"], paid),
        reserved: list(&a["reserved"], bytes),
        inputs: list(&a["inputs"], outpoint),
        status: status(&a["status"]),
        hold: opt(&a["hold"], hold_record),
        release_at: u(&a["release_at"]),
        intended: opt(&a["intended"], intended),
    }
}

pub fn state(v: &Value) -> State {
    let mut st = State::new(rules(&v["rules"]));
    st.payees = payees(&v["payees"]);
    st.window = window(&v["window"]);
    st.pending = pending(&v["pending"]);
    st.approvals = list(&v["approvals"], record);
    st.spent = list(&v["spent"], arr32);
    // Not in the model. Two scripts in every state show that no operation touches them.
    st.given_out = vec![vec![0, 20, 1], vec![0, 20, 0]];
    st
}

fn chain_state(c: &Value) -> ChainState {
    ChainState {
        tip: u(&c["tip"]),
        synced_at: u(&c["synced_at"]),
        utxos: list(&c["utxos"], |x| {
            (outpoint(&x["outpoint"]), txout(&x["txout"]))
        }),
        used: list(&c["used"], bytes),
        reserved: reserved(&c["reserved"]),
        confirmations: list(&c["confirmations"], |x| {
            (outpoint(&x["outpoint"]), u(&x["count"]))
        }),
        mtp: u(&c["mtp"]),
    }
}

fn reserved(v: &Value) -> Vec<(Bytes, Txid)> {
    list(v, |x| (bytes(&x["script"]), arr32(&x["txid"])))
}

fn clocks(v: &Value) -> Clocks {
    Clocks::new(u(&v["phone"]), u(&v["mtp"]))
}

// ------------------------------------------------------------ Outcomes

/// What an operation answered, with the store's own error left out.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    ShowQr(Txid),
    Held(Txid, u64),
    Ok,
    Cancelled(Vec<Txid>),
    EffectiveAt(u64),
    Err(Error<()>),
}

fn outcome(v: &Value) -> Outcome {
    let (tag, a) = tagged(v);
    match tag {
        "show_qr" => Outcome::ShowQr(arr32(&a[0])),
        "held" => Outcome::Held(arr32(&a[0]), u(&a[1])),
        "ok" => Outcome::Ok,
        "cancelled" => Outcome::Cancelled(list(&a[0], arr32)),
        "effective_at" => Outcome::EffectiveAt(u(&a[0])),
        "error" => {
            let (tag, a) = tagged(&a[0]);
            Outcome::Err(match tag {
                "store" => Error::Store(()),
                "not_approvable" => Error::NotApprovable(decision(&a[0]), list(&a[1], finding)),
                "not_held" => Error::NotHeld,
                "spent" => Error::Spent,
                "changed" => Error::Changed,
                "too_early" => Error::TooEarly {
                    release_at: u(&a[0]),
                },
                "unknown_payee" => Error::UnknownPayee,
                "duplicate_name" => Error::DuplicateName,
                "script_in_use" => Error::ScriptInUse,
                "own_script" => Error::OwnScript,
                "non_standard_script" => Error::NonStandardScript,
                "cooling_off_too_short" => Error::CoolingOffTooShort,
                "window_too_large" => Error::WindowTooLarge,
                "clock_ahead" => Error::ClockAhead,
                t => panic!("error {t}"),
            })
        }
        t => panic!("outcome {t}"),
    }
}

fn failed<E>(e: Error<E>) -> Outcome {
    Outcome::Err(match e {
        Error::Store(_) => Error::Store(()),
        Error::NotApprovable(d, fs) => Error::NotApprovable(d, fs),
        Error::NotHeld => Error::NotHeld,
        Error::Spent => Error::Spent,
        Error::Changed => Error::Changed,
        Error::TooEarly { release_at } => Error::TooEarly { release_at },
        Error::UnknownPayee => Error::UnknownPayee,
        Error::DuplicateName => Error::DuplicateName,
        Error::ScriptInUse => Error::ScriptInUse,
        Error::OwnScript => Error::OwnScript,
        Error::NonStandardScript => Error::NonStandardScript,
        Error::NoReceiveAddress => unreachable!("only give_out, not in the model, returns it"),
        Error::CoolingOffTooShort => Error::CoolingOffTooShort,
        Error::WindowTooLarge => Error::WindowTooLarge,
        Error::ClockAhead => Error::ClockAhead,
    })
}

// ------------------------------------------------------------ Replay

/// Operations, and the accounts and PSBTs they name by index.
struct Tables {
    accounts: Vec<Account>,
    psbts: Vec<Psbt>,
}

impl Tables {
    fn external(&self, op: &Value) -> External {
        External {
            now: u(&op["now"]),
            account: self.accounts[u(&op["account"]) as usize].clone(),
            chain: chain_state(&op["chain"]),
            intended: opt(&op["intended"], intended),
        }
    }

    fn psbt(&self, op: &Value) -> &Psbt {
        &self.psbts[u(&op["psbt"]) as usize]
    }

    fn apply<S: Store>(&self, st: &mut State, store: &mut S, op: &Value) -> Outcome {
        match op["op"].as_str().expect("op") {
            "confirm" => match st.confirm(store, self.external(op), self.psbt(op)) {
                Ok(Confirmed::Show(q)) => Outcome::ShowQr(q.txid),
                Ok(Confirmed::Held { txid, release_at }) => Outcome::Held(txid, release_at),
                Err(e) => failed(e),
            },
            "release" => match st.release(store, self.external(op), self.psbt(op)) {
                Ok(q) => Outcome::ShowQr(q.txid),
                Err(e) => failed(e),
            },
            "cancel" => done(st.cancel(store, &arr32(&op["txid"]))),
            "observe_spends" => {
                let spends = list(&op["spends"], |x| {
                    (
                        outpoint(&x["outpoint"]),
                        arr32(&x["by"]),
                        u(&x["confirmations"]),
                    )
                });
                done(st.observe_spends(store, &spends, clocks(&op["clocks"])))
            }
            "set_rule" => match st.set(store, setting(&op["setting"]), clocks(&op["clocks"])) {
                Ok(at) => Outcome::EffectiveAt(at),
                Err(e) => failed(e),
            },
            "add_payee" => done(st.add_payee(
                store,
                &self.accounts[u(&op["account"]) as usize],
                s(&op["name"]),
                bytes(&op["script"]),
                method(&op["method"]),
                u(&op["cooling_off"]),
                clocks(&op["clocks"]),
            )),
            "add_address" => done(st.add_address(
                store,
                &self.accounts[u(&op["account"]) as usize],
                &s(&op["name"]),
                bytes(&op["script"]),
                method(&op["method"]),
                clocks(&op["clocks"]),
            )),
            "remove_payee" => match st.remove_payee(store, &s(&op["name"])) {
                Ok(l) => Outcome::Cancelled(l),
                Err(e) => failed(e),
            },
            o => panic!("op {o}"),
        }
    }
}

fn done<E>(r: Result<(), Error<E>>) -> Outcome {
    match r {
        Ok(()) => Outcome::Ok,
        Err(e) => failed(e),
    }
}

/// A store the replay can break, and ask for the last state it wrote.
pub trait TraceStore: Store {
    /// Called with the initial state of each trace.
    fn begin(&mut self, _initial: &State) {}
    fn set_failing(&mut self, failing: bool);
    /// The state written since the last call, if any.
    fn take_written(&mut self) -> Option<State>;
}

/// Replays every state trace, step by step, and checks the outcome, the whole
/// state, what was written and the reservations a check would see. Returns the
/// number of writes.
pub fn replay_state_traces<S: TraceStore>(store: &mut S) -> usize {
    let doc = document();
    let t = Tables {
        accounts: list(&doc["accounts"], account),
        psbts: list(&doc["psbts"], psbt),
    };
    let traces = array(&doc["state_traces"]);
    assert_eq!(traces.len(), 50, "traces in the export");
    let mut writes = 0;
    let mut seen = BTreeSet::new();
    for trace in traces {
        let mut st = state(&trace["initial"]);
        store.begin(&st);
        for (i, step) in array(&trace["steps"]).iter().enumerate() {
            let at = format!("{} step {i}", s(&trace["name"]));
            let op = &step["op"];
            let want = outcome(&step["outcome"]);
            let after = state(&step["state"]);
            store.set_failing(match step["store"].as_str() {
                Some("commit_ok") => false,
                Some("commit_err") => true,
                v => panic!("store {v:?}"),
            });
            let before = st.clone();
            let got = t.apply(&mut st, store, op);
            assert_eq!(got, want, "{at}: outcome");
            assert_eq!(st, after, "{at}: state");
            match store.take_written() {
                Some(w) => {
                    writes += 1;
                    assert_eq!(w, after, "{at}: written state");
                }
                None => assert_eq!(st, before, "{at}: changed without a write"),
            }
            check_rules(&t, op, &before, &st, &got, &at);
            check_reservations(&t, &st, step, &at);
            seen.insert(tagged(&step["outcome"]).0.to_string());
            if let Outcome::Err(_) = want {
                seen.insert(tagged(&tagged(&step["outcome"]).1[0]).0.to_string());
            }
        }
    }
    // Every outcome and every error of the modelled operations occurs in some trace.
    let all = "cancelled changed clock_ahead cooling_off_too_short duplicate_name \
               effective_at error held non_standard_script not_approvable not_held ok own_script script_in_use \
               show_qr spent store too_early unknown_payee window_too_large";
    assert_eq!(
        seen.iter().map(String::as_str).collect::<Vec<_>>(),
        all.split_whitespace().collect::<Vec<_>>()
    );
    writes
}

/// A shown QR means MATCH under the rules, and a record holds the tally of the
/// transaction it approves.
fn check_rules(t: &Tables, op: &Value, before: &State, after: &State, got: &Outcome, at: &str) {
    let (Outcome::ShowQr(txid) | Outcome::Held(txid, _)) = got else {
        return;
    };
    let p = t.psbt(op);
    let ctx = before.context(t.external(op), p);
    let d = check(&ctx, p);
    match got {
        Outcome::ShowQr(_) => assert_eq!(d, Decision::Matched, "{at}: decision"),
        _ => assert_eq!(d, Decision::Wait, "{at}: decision"),
    }
    let a = after.approval(txid).expect("a live approval");
    let sum = tally(&ctx, p).expect("a tally");
    assert_eq!(
        (a.debit, &a.paid, &a.reserved),
        (sum.debit, &sum.paid, &sum.owner_scripts),
        "{at}: tally"
    );
}

fn check_reservations(t: &Tables, st: &State, step: &Value, at: &str) {
    let ext = External {
        now: NOW,
        account: t.accounts[0].clone(),
        chain: ChainState {
            tip: 200,
            synced_at: NOW - 600,
            utxos: vec![],
            used: vec![],
            reserved: vec![],
            confirmations: vec![],
            mtp: NOW,
        },
        intended: None,
    };
    assert_eq!(
        st.context(ext, &t.psbts[0]).chain.reserved,
        reserved(&step["reserved"]),
        "{at}: reservations"
    );
}
