//! The phone's approval state and timed hold (`aegis/phone-verifier.md` §4.2,
//! §4.3, §5.2 last paragraph, §5.3 and §5.6).
//!
//! [`State`] is everything the phone keeps between checks: the payee book, the
//! rules with their pending loosenings, and the approvals it has counted. It
//! supplies the parts of [`Context`] that come from the phone's own history;
//! the caller supplies the clock, the account keys and the synced chain state
//! ([`External`]).
//!
//! Every change goes through a [`Store`], and the in-memory state changes only
//! after the store confirms the write. The values that let the app show a
//! signing QR ([`ShowQr`]) or start a timed hold ([`Confirmed::Held`]) are only
//! ever returned after that confirmation, so a crash cannot lose a reservation
//! (§5.2). The module does no I/O: encryption and the device-unlock check are
//! the app's job (§4.2).
//!
//! An approval's life is one [`Status`]; after Confirm it changes only through
//! [`step`], the transition table, so no method edits it by hand.
//!
//! Nothing here decides a payment. Every path that records an approval or
//! returns a [`ShowQr`] re-runs [`rules::findings`]
//! on the exact PSBT and acts only on its decision.
//!
//! [`rules::findings`]: crate::rules::findings

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::rules::{
    cap_limit, findings, locate, script_kind, tally, verdict, Account, Approval, Bytes, CapKind,
    Chain, ChainState, Context, Decision, Finding, HoldRecord, Intended, OutPoint, Paid, Payee,
    PerChain, Psbt, Rules, Txid, DAY,
};
use crate::time::{ClockAhead, Clocks, RuleTime};
use crate::timer::Timer;

/// A loosened rule waits this long before it takes effect (§4.3).
pub const LOOSEN_DELAY: u64 = DAY;
/// An approval counts in the rolling caps for this long (§5.2).
pub const MONTH: u64 = 30 * DAY;
/// Confirmations of a conflicting spend that release an approval (§5.2, §5.3).
pub const RELEASE_CONFIRMATIONS: u64 = 6;
/// The largest receive gap limit or change window the owner may set (§5.3).
pub const MAX_WINDOW: u32 = 1000;
pub use crate::time::MAX_CLOCK_AHEAD;

/// How a payee address reached the phone (§4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// Scanned with the phone camera.
    Scanned,
    /// Typed on the phone and confirmed out of band with the payee.
    TypedAndConfirmed,
}

/// One address of a payee entry, with when and how it was added. Each address
/// starts its own cooling-off period (§4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayeeAddress {
    pub script: Bytes,
    pub added_at: u64,
    pub method: Method,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayeeEntry {
    pub name: String,
    pub addresses: Vec<PayeeAddress>,
    /// Cooling-off length in seconds, at least [`DAY`].
    pub cooling_off: u64,
    pub cap: Option<u64>,
    pub day_cap: Option<u64>,
    pub month_cap: Option<u64>,
}

impl PayeeEntry {
    /// The entry as the rules read it for `p`: its cooling-off starts when the
    /// newest address this transaction pays was added, so adding an address
    /// never shortens a wait and never delays payments to the older ones.
    /// `from` gives the date each address counts from ([`State::address_from`]).
    fn for_tx(&self, p: &Psbt, from: impl Fn(&PayeeAddress) -> u64) -> Payee {
        let paid = self
            .addresses
            .iter()
            .filter(|a| p.outputs.iter().any(|o| o.txout.script == a.script))
            .map(&from)
            .max();
        let first = self.addresses.iter().map(&from).min();
        Payee {
            name: self.name.clone(),
            scripts: self.addresses.iter().map(|a| a.script.clone()).collect(),
            enrolled_at: paid.or(first).unwrap_or(0),
            cooling_off: self.cooling_off,
            cap: self.cap,
            day_cap: self.day_cap,
            month_cap: self.month_cap,
        }
    }
}

/// One rule the owner can change (§4.3). Per-payee caps of `None` mean no cap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Setting {
    FeeRateCap(u64),
    FeeCap(u64),
    PaymentCap(u64),
    DayCap(u64),
    MonthCap(u64),
    AllowRbf(bool),
    Window(Chain, u32),
    PayeeCap(String, Option<u64>),
    PayeeDayCap(String, Option<u64>),
    PayeeMonthCap(String, Option<u64>),
    CoolingOff(String, u64),
}

impl Setting {
    fn same_target(&self, o: &Setting) -> bool {
        use Setting::*;
        match (self, o) {
            (Window(a, _), Window(b, _)) => a == b,
            (PayeeCap(a, _), PayeeCap(b, _))
            | (PayeeDayCap(a, _), PayeeDayCap(b, _))
            | (PayeeMonthCap(a, _), PayeeMonthCap(b, _))
            | (CoolingOff(a, _), CoolingOff(b, _)) => a == b,
            _ => core::mem::discriminant(self) == core::mem::discriminant(o),
        }
    }

    fn payee(&self) -> Option<&str> {
        use Setting::*;
        match self {
            PayeeCap(n, _) | PayeeDayCap(n, _) | PayeeMonthCap(n, _) | CoolingOff(n, _) => Some(n),
            _ => None,
        }
    }
}

/// `new` is looser than `old` for a per-payee cap, where `None` is no cap.
fn opt_looser(old: Option<u64>, new: Option<u64>) -> bool {
    match (old, new) {
        (Some(_), None) => true,
        (Some(o), Some(n)) => n > o,
        (None, _) => false,
    }
}

/// Where an approval is in its life (§5.2, §5.3, §5.6). One enum, so a record
/// cannot be both held and mined, or voided and shown; every change goes
/// through [`step`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// In its timed hold: nothing has been shown to the signer.
    Held,
    /// The signing QR has been shown, so the signer's result may be broadcast.
    Released,
    /// Released, then an input was spent by a different transaction with at
    /// least [`RELEASE_CONFIRMATIONS`]: no longer counted, reservations
    /// released, never shown again.
    Voided,
    /// This transaction itself has at least [`RELEASE_CONFIRMATIONS`]: counted
    /// for the full window, never cancelled or shown again.
    Mined,
}

impl Status {
    /// Counted in the rolling caps and holding its reservations.
    pub fn counted(self) -> bool {
        self != Status::Voided
    }

    /// Settled on chain one way or the other: never confirmed, released or
    /// shown again.
    pub fn settled(self) -> bool {
        matches!(self, Status::Voided | Status::Mined)
    }
}

/// Something that happens to an approval after Confirm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// The owner released a timed hold and the rules MATCHed.
    Release,
    /// The owner cancelled a timed hold.
    Cancel,
    /// An input was spent by a different transaction, deep enough.
    SpentByOther,
    /// This transaction confirmed, deep enough.
    SpentBySelf,
    /// The 30-day window has passed on the rules' clock.
    Expire,
}

/// What an [`Event`] does to an approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum After {
    Stay(Status),
    /// Removed; its txid may be confirmed again (nothing was shown).
    Drop,
    /// Removed; its txid is kept in [`State::spent`] so it can never be
    /// confirmed again.
    Tombstone,
}

/// The status an approval starts in at Confirm: MATCH shows the QR, WAIT
/// starts the timed hold. Nothing else can be confirmed.
pub fn initial(d: Decision) -> Option<Status> {
    match d {
        Decision::Matched => Some(Status::Released),
        Decision::Wait => Some(Status::Held),
        Decision::Hold | Decision::Reject => None,
    }
}

/// The one transition table for approvals; `None` refuses the event. Its own
/// confirmation wins over a conflicting report in either order, a held
/// payment whose input another transaction spent is gone for good, and only
/// a release turns a hold into something shown.
pub fn step(from: Status, ev: Event) -> Option<After> {
    use After::*;
    use Event::*;
    use Status::*;
    Some(match (from, ev) {
        (Held, Release) => Stay(Released),
        (Held, Cancel) => Drop,
        (_, SpentBySelf) => Stay(Mined),
        (Held, SpentByOther) => Tombstone,
        (Released | Voided, SpentByOther) => Stay(Voided),
        (Mined, SpentByOther) => Stay(Mined),
        (Voided | Mined, Expire) => Tombstone,
        (Held | Released, Expire) => Stay(from),
        (Released | Voided | Mined, Release | Cancel) => return None,
    })
}

/// An approval the owner confirmed, keyed by its unsigned txid (§5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRecord {
    pub txid: Txid,
    pub confirmed_at: u64,
    pub debit: u64,
    /// Every output that paid a payee, with its script, so the payee's limits
    /// keep counting it after the payee is removed or added again.
    pub paid: Vec<Paid>,
    /// Change and self scripts reserved against this txid (§5.3).
    pub reserved: Vec<Bytes>,
    pub inputs: Vec<OutPoint>,
    pub status: Status,
    /// The record the rules read at release (§5.6), present when it was a WAIT.
    pub hold: Option<HoldRecord>,
    /// Earliest release as computed at Confirm: 24 h after Confirm when a cap
    /// was exceeded, and the end of every paid payee's cooling-off period.
    /// Release recomputes the cooling-off part under the rules then in force.
    pub release_at: u64,
    /// The payment the owner entered on the phone before Confirm (§5.2),
    /// frozen with the approval and checked again at release and redisplay.
    pub intended: Option<Intended>,
}

impl ApprovalRecord {
    /// What this approval paid to `e`, as its rolling caps count it: to one of
    /// its addresses under any name, or under its name at any address.
    pub fn paid_to(&self, e: &PayeeEntry) -> u64 {
        self.paid
            .iter()
            .filter(|q| q.payee == e.name || e.addresses.iter().any(|a| a.script == q.script))
            .fold(0, |sum, q| sum.saturating_add(q.amount))
    }

    /// Complete a record from before scripts were kept, which has one total
    /// per name: `outputs` are the outputs of the same transaction that paid a
    /// payee, in order. They are taken only if they add up to the same totals.
    pub fn restore_scripts(&mut self, outputs: Vec<Paid>) {
        fn totals(paid: &[Paid]) -> BTreeMap<&str, u128> {
            let mut t = BTreeMap::new();
            for q in paid {
                *t.entry(q.payee.as_str()).or_default() += q.amount as u128;
            }
            t
        }
        if self.paid.iter().all(|q| q.script.is_empty()) && totals(&self.paid) == totals(&outputs) {
            self.paid = outputs;
        }
    }
}

/// The phone's persistent state. Fields are public so the app can encode it;
/// change it only through the methods, which keep the write ordering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub payees: Vec<PayeeEntry>,
    pub rules: Rules,
    pub window: PerChain<u32>,
    /// Loosened settings with the time they take effect.
    pub pending: Vec<(u64, Setting)>,
    pub approvals: Vec<ApprovalRecord>,
    /// Txids of forgotten approvals that were voided or mined, kept for good
    /// (32 bytes each) so they can never be confirmed again.
    pub spent: Vec<Txid>,
    /// Scripts the Receive screen has given out, oldest first (§4.4), kept for
    /// good so none is offered to a second payer as new. Scripts, not indices,
    /// so the record stays right when another account is enrolled. No rule
    /// reads it.
    pub given_out: Vec<Bytes>,
    /// The phone's running timer, which every wait must also pass
    /// ([`crate::timer`]). `None` where there is no such timer, as in the
    /// command-line tool: then only the two clocks decide, and a clock set
    /// back together with a server that hides blocks can end a wait early.
    pub timer: Option<Timer>,
}

/// Durable storage for [`State`]. `commit` must return `Ok` only once the
/// whole state is durably written (fsync or the platform's equivalent).
pub trait Store {
    type Error;
    fn commit(&mut self, state: &State) -> Result<(), Self::Error>;
}

/// What the caller supplies for a check: the clock, the account keys with the
/// used indices it last synced, the chain state, and an amount the owner
/// entered on the phone. The account's windows and the chain's reservations
/// are overwritten from [`State`]. For a txid that already has an approval,
/// the intended payment recorded at Confirm is used; `intended` may then be
/// `None` or the same value, and anything else is [`Error::Changed`].
#[derive(Clone, Debug)]
pub struct External {
    pub now: u64,
    pub account: Account,
    pub chain: ChainState,
    pub intended: Option<Intended>,
}

impl External {
    /// The phone clock and the synced tip's median time past.
    pub fn clocks(&self) -> Clocks {
        Clocks::new(self.now, self.chain.mtp)
    }
}

/// Permission to show the signing QR. Only [`State::confirm`] and
/// [`State::release`] make one, after the store confirmed the write.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ShowQr {
    pub txid: Txid,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Confirmed {
    Show(ShowQr),
    /// The timed hold has started (or was already running for this txid).
    Held {
        txid: Txid,
        release_at: u64,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error<E> {
    Store(E),
    /// The rules' decision now; only MATCH and WAIT can be confirmed or released.
    NotApprovable(Decision, Vec<Finding>),
    NotHeld,
    /// An input of this approval was spent with at least
    /// [`RELEASE_CONFIRMATIONS`], by another transaction or by this one.
    Spent,
    /// Same unsigned txid, but the PSBT's funded amounts, payee amounts or
    /// owner scripts, or the intended payment passed in, differ from those
    /// recorded at Confirm.
    Changed,
    TooEarly {
        release_at: u64,
    },
    UnknownPayee,
    DuplicateName,
    /// The script is already in the payee book.
    ScriptInUse,
    /// The script is derived from the owner's own account (§4.2).
    OwnScript,
    /// The script is not a standard output type [`crate::rules::ScriptKind::standard`]
    /// allows in a payment (§4.2, §5.2).
    NonStandardScript,
    CoolingOffTooShort,
    WindowTooLarge,
    /// Every receive address within the limits is paid or reserved (§4.4).
    NoReceiveAddress,
    /// The phone clock is more than [`MAX_CLOCK_AHEAD`] ahead of the synced
    /// tip's median time past; fix the clock or sync, then try again.
    ClockAhead,
}

impl<E> From<ClockAhead> for Error<E> {
    fn from(_: ClockAhead) -> Self {
        Error::ClockAhead
    }
}

/// The cap a WAIT finding reports, if it is one.
fn cap_kind(f: &Finding) -> Option<CapKind> {
    Some(match f {
        Finding::PayeeCapExceeded(n) => CapKind::Payee(n.clone()),
        Finding::PayeeDayCapExceeded(n) => CapKind::PayeeDay(n.clone()),
        Finding::PayeeMonthCapExceeded(n) => CapKind::PayeeMonth(n.clone()),
        Finding::PaymentCapExceeded(_) => CapKind::Payment,
        Finding::DayCapExceeded(_) => CapKind::Day,
        Finding::MonthCapExceeded(_) => CapKind::Month,
        _ => return None,
    })
}

impl State {
    pub fn new(rules: Rules) -> State {
        State {
            payees: Vec::new(),
            rules,
            window: PerChain {
                external: 20,
                internal: 20,
            },
            pending: Vec::new(),
            approvals: Vec::new(),
            spent: Vec::new(),
            given_out: Vec::new(),
            timer: None,
        }
    }

    /// Seconds the timer has measured since the approval was made.
    /// `u64::MAX`, which limits nothing, without a timer; so do the next two.
    fn waited(&self, txid: &Txid) -> u64 {
        self.timer.as_ref().map_or(u64::MAX, |t| t.approval(txid))
    }

    fn address_waited(&self, a: &PayeeAddress) -> u64 {
        self.timer.as_ref().map_or(u64::MAX, |t| t.payee(&a.script))
    }

    fn loosening_waited(&self, p: &(u64, Setting)) -> u64 {
        self.timer.as_ref().map_or(u64::MAX, |t| t.loosening(p))
    }

    /// The date from which the rules count the approval ([`RuleTime::since`]).
    fn approval_from(&self, a: &ApprovalRecord, clock: RuleTime) -> u64 {
        clock.since(a.confirmed_at, self.waited(&a.txid))
    }

    /// The date from which the rules count the payee address.
    fn address_from(&self, a: &PayeeAddress, clocks: Clocks) -> u64 {
        clocks.rule().since(a.added_at, self.address_waited(a))
    }

    /// The pending loosenings, each with the earliest time it can take effect
    /// now. One waits for those due before it, see [`State::settled`].
    pub fn pending_from(&self, clocks: Clocks) -> Vec<(u64, &Setting)> {
        let own = |p: &(u64, Setting)| {
            let left = LOOSEN_DELAY.saturating_sub(self.loosening_waited(p));
            p.0.max(clocks.shown_after(left))
        };
        self.pending
            .iter()
            .map(|p| {
                let before = self.pending.iter().filter(|q| q.0 <= p.0);
                (before.map(own).max().unwrap_or(p.0), &p.1)
            })
            .collect()
    }

    /// Whether the timer has shown the approval's whole day, so that it is no
    /// recent payment. Always without a timer.
    pub fn waited_a_day(&self, txid: &Txid) -> bool {
        self.waited(txid) >= DAY
    }

    /// Whether the timer still has a payee's cooling-off, a loosening or a day
    /// of the daily limits to count, which covers every hold. A restart then
    /// costs what the timer has counted since the last save.
    pub fn waiting(&self) -> bool {
        self.pending
            .iter()
            .any(|p| self.loosening_waited(p) < LOOSEN_DELAY)
            || self.approvals.iter().any(|a| self.counts_within(a, DAY))
            || self.payees.iter().any(|e| {
                e.addresses
                    .iter()
                    .any(|a| self.address_waited(a) < e.cooling_off.max(DAY))
            })
    }

    /// Whether a payment counts for the monthly limits on the timer.
    pub fn counting(&self) -> bool {
        self.approvals.iter().any(|a| self.counts_within(a, MONTH))
    }

    fn counts_within(&self, a: &ApprovalRecord, period: u64) -> bool {
        a.status.counted() && self.waited(&a.txid) < period
    }

    /// The hold of `p` on the timer alone: the seconds since Confirm, and those
    /// left. For reminders, which the phone clock must not move. `None` if
    /// there is no such hold or no timer.
    pub fn hold_timer(&self, p: &Psbt) -> Option<(u64, u64)> {
        self.timer.as_ref()?;
        let a = self
            .approval(&p.txid)
            .filter(|a| a.status == Status::Held)?;
        let waited = self.waited(&a.txid);
        let capped = a.hold.as_ref().is_some_and(|h| !h.caps.is_empty());
        let cap = if capped {
            DAY.saturating_sub(waited)
        } else {
            0
        };
        Some((waited, cap.max(self.cooling_left(p))))
    }

    /// The seconds of cooling-off left on the timer for the payees `p` pays.
    fn cooling_left(&self, p: &Psbt) -> u64 {
        self.payees
            .iter()
            .flat_map(|e| e.addresses.iter().map(move |x| (e, x)))
            .filter(|(_, x)| p.outputs.iter().any(|o| o.txout.script == x.script))
            .map(|(e, x)| self.address_left(e, x))
            .max()
            .unwrap_or(0)
    }

    fn address_left(&self, e: &PayeeEntry, a: &PayeeAddress) -> u64 {
        e.cooling_off
            .max(DAY)
            .saturating_sub(self.address_waited(a))
    }

    /// When the wait of `p`, on hold or not confirmed yet, can end at the
    /// earliest, for the screens: `end`, which the rules gave, or later if the
    /// timer has longer to run ([`Clocks::shown_after`]). The rules do not read
    /// it.
    pub fn wait_end(&self, p: &Psbt, end: u64, clocks: Clocks) -> u64 {
        let left = self
            .hold_timer(p)
            .map_or_else(|| self.cooling_left(p), |(_, left)| left);
        end.max(clocks.shown_after(left))
    }

    /// When the cooling-off of `a`, an address of `e`, can end at the earliest,
    /// for the screens.
    pub fn cooling_until(&self, e: &PayeeEntry, a: &PayeeAddress, clocks: Clocks) -> u64 {
        a.added_at
            .saturating_add(e.cooling_off.max(DAY))
            .max(clocks.shown_after(self.address_left(e, a)))
    }

    pub(crate) fn commit<S: Store>(
        &mut self,
        store: &mut S,
        mut next: State,
    ) -> Result<(), Error<S::Error>> {
        if let Some(mut t) = next.timer.take() {
            t.note(self, &next);
            next.timer = Some(t);
        }
        store.commit(&next).map_err(Error::Store)?;
        *self = next;
        Ok(())
    }

    pub fn approval(&self, txid: &Txid) -> Option<&ApprovalRecord> {
        self.approvals.iter().find(|a| a.txid == *txid)
    }

    /// Apply `ev` to the approval for `txid` through [`step`]. `false`, with
    /// nothing changed, when there is no such approval or the table refuses.
    fn apply_event(&mut self, txid: &Txid, ev: Event) -> bool {
        // Every record with this txid moves, so a duplicate (from a store
        // that allowed one) cannot keep counting after the event.
        let (mut applied, mut tomb, mut i) = (false, false, 0);
        while let Some(a) = self.approvals.get_mut(i) {
            if a.txid != *txid {
                i += 1;
                continue;
            }
            match step(a.status, ev) {
                None => i += 1,
                Some(After::Stay(s)) => {
                    a.status = s;
                    applied = true;
                    i += 1;
                }
                Some(After::Drop) => {
                    self.approvals.remove(i);
                    applied = true;
                }
                Some(After::Tombstone) => {
                    self.approvals.remove(i);
                    applied = true;
                    tomb = true;
                }
            }
        }
        if tomb && !self.spent.contains(txid) {
            self.spent.push(*txid);
        }
        applied
    }

    fn entry_mut(&mut self, name: &str) -> Option<&mut PayeeEntry> {
        self.payees.iter_mut().find(|e| e.name == name)
    }

    // ------------------------------------------------------------ Rules (§4.3)

    fn looser(&self, s: &Setting) -> bool {
        let r = &self.rules;
        let e = s
            .payee()
            .and_then(|n| self.payees.iter().find(|e| e.name == n));
        match s {
            Setting::FeeRateCap(v) => *v > r.fee_rate_cap,
            Setting::FeeCap(v) => *v > r.fee_cap,
            Setting::PaymentCap(v) => *v > r.payment_cap,
            Setting::DayCap(v) => *v > r.day_cap,
            Setting::MonthCap(v) => *v > r.month_cap,
            Setting::AllowRbf(v) => *v && !r.allow_rbf,
            Setting::Window(c, v) => *v > self.window.get(*c),
            Setting::PayeeCap(_, v) => e.is_some_and(|e| opt_looser(e.cap, *v)),
            Setting::PayeeDayCap(_, v) => e.is_some_and(|e| opt_looser(e.day_cap, *v)),
            Setting::PayeeMonthCap(_, v) => e.is_some_and(|e| opt_looser(e.month_cap, *v)),
            Setting::CoolingOff(_, v) => e.is_some_and(|e| *v < e.cooling_off),
        }
    }

    fn apply(&mut self, s: &Setting) {
        match s {
            Setting::FeeRateCap(v) => self.rules.fee_rate_cap = *v,
            Setting::FeeCap(v) => self.rules.fee_cap = *v,
            Setting::PaymentCap(v) => self.rules.payment_cap = *v,
            Setting::DayCap(v) => self.rules.day_cap = *v,
            Setting::MonthCap(v) => self.rules.month_cap = *v,
            Setting::AllowRbf(v) => self.rules.allow_rbf = *v,
            Setting::Window(Chain::External, v) => self.window.external = *v,
            Setting::Window(Chain::Internal, v) => self.window.internal = *v,
            Setting::PayeeCap(n, v) => self.entry_mut(n).into_iter().for_each(|e| e.cap = *v),
            Setting::PayeeDayCap(n, v) => {
                self.entry_mut(n).into_iter().for_each(|e| e.day_cap = *v)
            }
            Setting::PayeeMonthCap(n, v) => {
                self.entry_mut(n).into_iter().for_each(|e| e.month_cap = *v)
            }
            Setting::CoolingOff(n, v) => self
                .entry_mut(n)
                .into_iter()
                .for_each(|e| e.cooling_off = *v),
        }
    }

    /// The state with every loosening due on the rules' clock applied: the
    /// earlier of the phone clock and the synced tip's median time past, so
    /// moving either clock forward alone cannot bring a loosening in early.
    /// Each must also have waited [`LOOSEN_DELAY`] on the timer. One that has
    /// not holds back those due after it: loosenings take effect in the order
    /// of their times, which is how the app recognises a stored config that
    /// needs no unlock.
    pub fn settled(&self, clocks: Clocks) -> State {
        let clock = clocks.rule();
        let mut st = self.clone();
        let blocked = self
            .pending
            .iter()
            .filter(|p| self.loosening_waited(p) < LOOSEN_DELAY)
            .map(|(t, _)| *t)
            .min();
        let (due, later): (Vec<_>, Vec<_>) = st
            .pending
            .drain(..)
            .partition(|(t, _)| clock.reached(u128::from(*t)) && blocked.is_none_or(|b| *t < b));
        st.pending = later;
        for (_, s) in &due {
            st.apply(s);
        }
        st
    }

    /// Change a rule. A tightening applies at once, whatever the clocks say,
    /// including to payments already waiting; a loosening takes effect
    /// [`LOOSEN_DELAY`] later, with no waiver. Either replaces a pending change
    /// to the same rule. Returns when the change takes effect: the phone clock
    /// for a tightening. A loosening's delay counts from the later clock and
    /// ends only once both clocks have passed it ([`Clocks::date`]); it is
    /// refused with [`Error::ClockAhead`] while the phone clock runs ahead of
    /// the synced tip's median time past.
    pub fn set<S: Store>(
        &mut self,
        store: &mut S,
        s: Setting,
        clocks: Clocks,
    ) -> Result<u64, Error<S::Error>> {
        if let Some(n) = s.payee() {
            if !self.payees.iter().any(|e| e.name == n) {
                return Err(Error::UnknownPayee);
            }
        }
        match s {
            Setting::Window(_, v) if v > MAX_WINDOW => return Err(Error::WindowTooLarge),
            Setting::CoolingOff(_, v) if v < DAY => return Err(Error::CoolingOffTooShort),
            _ => {}
        }
        let mut next = self.settled(clocks);
        next.pending.retain(|(_, p)| !p.same_target(&s));
        let at = if next.looser(&s) {
            let at = clocks.date()?.after(LOOSEN_DELAY);
            next.pending.push((at, s));
            at
        } else {
            next.apply(&s);
            clocks.phone()
        };
        self.commit(store, next)?;
        Ok(at)
    }

    // ------------------------------------------------------------ Payee book (§4.2)

    /// The first payee with an address that is one of `account`'s keys. The
    /// rules read such an address as the payee's, so a caller must not check a
    /// payment while there is one (§4.2).
    pub fn own_payee(&self, account: &Account) -> Option<&str> {
        self.payees
            .iter()
            .find(|e| {
                e.addresses
                    .iter()
                    .any(|a| account.keys.iter().any(|k| k.script == a.script))
            })
            .map(|e| e.name.as_str())
    }

    /// Checked against `self`'s windows in force, as [`State::context`] uses.
    /// The caller also asks [`crate::bip32::Enrollment::owns`], which reaches
    /// past them.
    fn check_new_script<E>(&self, account: &Account, script: &[u8]) -> Result<(), Error<E>> {
        if !script_kind(script).standard() {
            return Err(Error::NonStandardScript);
        }
        let mut account = account.clone();
        account.window = self.window;
        if locate(&account, script).is_some() {
            return Err(Error::OwnScript);
        }
        if self
            .payees
            .iter()
            .any(|e| e.addresses.iter().any(|a| a.script == script))
        {
            return Err(Error::ScriptInUse);
        }
        Ok(())
    }

    /// Enroll a payee with one address. The app must have checked the device
    /// unlock and shown the **new payee** warning. Caps start unset; setting
    /// them later is a tightening and applies at once. The address is dated
    /// by [`Clocks::date`], so a phone clock set back cannot backdate it past
    /// its cooling-off, and one set far ahead is refused.
    #[allow(clippy::too_many_arguments)]
    pub fn add_payee<S: Store>(
        &mut self,
        store: &mut S,
        account: &Account,
        name: String,
        script: Bytes,
        method: Method,
        cooling_off: u64,
        clocks: Clocks,
    ) -> Result<(), Error<S::Error>> {
        if cooling_off < DAY {
            return Err(Error::CoolingOffTooShort);
        }
        if self.payees.iter().any(|e| e.name == name) {
            return Err(Error::DuplicateName);
        }
        let mut next = self.settled(clocks);
        next.check_new_script(account, &script)?;
        // Dated last, as `set` is: the entry's own errors come first.
        let added_at = clocks.date()?.get();
        next.payees.push(PayeeEntry {
            name,
            addresses: alloc::vec![PayeeAddress {
                script,
                added_at,
                method,
            }],
            cooling_off,
            cap: None,
            day_cap: None,
            month_cap: None,
        });
        self.commit(store, next)
    }

    /// Add an address to an existing payee, dated like [`State::add_payee`];
    /// it starts its own cooling-off.
    #[allow(clippy::too_many_arguments)]
    pub fn add_address<S: Store>(
        &mut self,
        store: &mut S,
        account: &Account,
        name: &str,
        script: Bytes,
        method: Method,
        clocks: Clocks,
    ) -> Result<(), Error<S::Error>> {
        let mut next = self.settled(clocks);
        next.check_new_script(account, &script)?;
        let entry = next.entry_mut(name).ok_or(Error::UnknownPayee)?;
        let added_at = clocks.date()?.get();
        entry.addresses.push(PayeeAddress {
            script,
            added_at,
            method,
        });
        self.commit(store, next)
    }

    /// Remove a payee at once, with its pending rule changes, and cancel every
    /// held payment to it. Returns the cancelled txids.
    pub fn remove_payee<S: Store>(
        &mut self,
        store: &mut S,
        name: &str,
    ) -> Result<Vec<Txid>, Error<S::Error>> {
        let mut next = self.clone();
        let before = next.payees.len();
        next.payees.retain(|e| e.name != name);
        if next.payees.len() == before {
            return Err(Error::UnknownPayee);
        }
        next.pending.retain(|(_, s)| s.payee() != Some(name));
        let cancelled: Vec<Txid> = next
            .approvals
            .iter()
            .filter(|a| {
                step(a.status, Event::Cancel).is_some() && a.paid.iter().any(|q| q.payee == name)
            })
            .map(|a| a.txid)
            .collect();
        for t in &cancelled {
            next.apply_event(t, Event::Cancel);
        }
        self.commit(store, next)?;
        Ok(cancelled)
    }

    // ------------------------------------------------------------ Checks

    /// The checker context for `p`: the caller's clock, account and chain, with
    /// this state's payees, rules in force, windows, approvals, reservations
    /// and the hold record for `p`'s txid. The dates in it are those from which
    /// the rules count ([`RuleTime::since`]), so the rules need no timer of
    /// their own: they are later than the stored ones while the timer is behind.
    pub fn context(&self, ext: External, p: &Psbt) -> Context {
        let (clocks, clock) = (ext.clocks(), ext.clocks().rule());
        let st = self.settled(clocks);
        let mut account = ext.account;
        account.window = st.window;
        let mut chain = ext.chain;
        chain.reserved.clear();
        for a in st.approvals.iter().filter(|a| a.status.counted()) {
            chain
                .reserved
                .extend(a.reserved.iter().map(|s| (s.clone(), a.txid)));
        }
        Context {
            now: ext.now,
            account,
            payees: st
                .payees
                .iter()
                .map(|e| e.for_tx(p, |a| st.address_from(a, clocks)))
                .collect(),
            rules: st.rules.clone(),
            history: st
                .approvals
                .iter()
                .map(|a| Approval {
                    txid: a.txid,
                    time: st.approval_from(a, clock),
                    debit: a.debit,
                    voided: !a.status.counted(),
                    paid: a.paid.clone(),
                })
                .collect(),
            chain,
            intended: match st.approval(&p.txid) {
                Some(a) => a.intended.clone(),
                None => ext.intended,
            },
            hold: st
                .approval(&p.txid)
                .filter(|a| !a.status.settled())
                .and_then(|a| {
                    let confirmed_at = st.approval_from(a, clock);
                    a.hold.clone().map(|h| HoldRecord { confirmed_at, ..h })
                }),
        }
    }

    /// When a held approval may be released: its cap delay, fixed at Confirm,
    /// and the end of each paid payee's cooling-off under the rules in force,
    /// so a cooling-off loosened during the hold applies once it takes effect.
    fn release_time(&self, ctx: &Context, txid: &Txid) -> u64 {
        self.approval(txid).map_or(0, |a| {
            let hold = ctx.hold.as_ref().filter(|h| !h.caps.is_empty());
            let cap = hold.map_or(0, |h| h.confirmed_at.saturating_add(DAY));
            core::cmp::max(cap, cooling_end(ctx, &a.paid))
        })
    }

    /// An intended payment is frozen at Confirm: a later call may leave it out
    /// but not replace it or add one.
    fn same_intent<E>(&self, txid: &Txid, intended: &Option<Intended>) -> Result<(), Error<E>> {
        match self.approval(txid) {
            Some(a) if intended.is_some() && *intended != a.intended => Err(Error::Changed),
            _ => Ok(()),
        }
    }

    /// The unsigned txid does not commit to the funding amounts a PSBT claims,
    /// so an approval is reused only for a PSBT whose debit, payee amounts and
    /// owner scripts equal what was recorded at Confirm.
    fn same_tally<E>(&self, ctx: &Context, p: &Psbt) -> Result<(), Error<E>> {
        let a = self.approval(&p.txid).ok_or(Error::NotHeld)?;
        match tally(ctx, p) {
            Some(t) if t.debit == a.debit && t.paid == a.paid && t.owner_scripts == a.reserved => {
                Ok(())
            }
            _ => Err(Error::Changed),
        }
    }

    /// The owner confirmed the summary of `p`. On MATCH the approval is
    /// recorded and the QR may be shown; on WAIT the timed hold starts. Either
    /// way the reservations are written first. Confirming a txid again counts
    /// it once: a held one reports its hold, a released one may be shown again
    /// if it still MATCHes.
    pub fn confirm<S: Store>(
        &mut self,
        store: &mut S,
        ext: External,
        p: &Psbt,
    ) -> Result<Confirmed, Error<S::Error>> {
        let (clocks, tip) = (ext.clocks(), ext.chain.tip);
        let existing = self.approval(&p.txid).map(|a| (a.status, a.release_at));
        if self.spent.contains(&p.txid)
            || self.approval(&p.txid).is_some_and(|a| a.status.settled())
        {
            return Err(Error::Spent);
        }
        self.same_intent(&p.txid, &ext.intended)?;
        let intended = ext.intended.clone();
        let ctx = self.context(ext, p);
        if let Some((Status::Held, _)) = existing {
            self.same_tally(&ctx, p)?;
            return Ok(Confirmed::Held {
                txid: p.txid,
                release_at: self.release_time(&ctx, &p.txid),
            });
        }
        let fs = findings(&ctx, p);
        let d = verdict(&fs);
        if existing.is_some() {
            if d != Decision::Matched {
                return Err(Error::NotApprovable(d, fs));
            }
            self.same_tally(&ctx, p)?;
            return Ok(Confirmed::Show(ShowQr { txid: p.txid }));
        }
        let Some(status) = initial(d) else {
            return Err(Error::NotApprovable(d, fs));
        };
        // Only a new approval is dated; reconfirming an existing one is not.
        // The hold and the rolling windows start at the later clock, so a
        // phone clock behind the chain cannot shorten the 24 h on either.
        let start = clocks.date()?;
        let t = tally(&ctx, p).ok_or(Error::NotApprovable(Decision::Hold, Vec::new()))?;
        let caps: Vec<(CapKind, u64)> = fs
            .iter()
            .filter_map(cap_kind)
            .filter_map(|k| cap_limit(&ctx, &k).map(|l| (k, l)))
            .collect();
        let cap_release = if caps.is_empty() { 0 } else { start.after(DAY) };
        let held = status == Status::Held;
        let release_at = core::cmp::max(cap_release, cooling_end(&ctx, &t.paid));
        let mut next = self.settled(clocks);
        next.approvals.push(ApprovalRecord {
            txid: p.txid,
            confirmed_at: start.get(),
            debit: t.debit,
            paid: t.paid,
            reserved: t.owner_scripts,
            inputs: p.inputs.iter().map(|i| i.prevout).collect(),
            status,
            hold: held.then_some(HoldRecord {
                txid: p.txid,
                confirmed_at: start.get(),
                tip_at_confirm: tip,
                caps,
            }),
            release_at,
            intended,
        });
        self.commit(store, next)?;
        Ok(if held {
            Confirmed::Held {
                txid: p.txid,
                release_at,
            }
        } else {
            Confirmed::Show(ShowQr { txid: p.txid })
        })
    }

    /// Release a timed hold: the owner opened the payment after its release
    /// time, unlocked the phone and synced the chain. Every check runs again on
    /// the same bytes with the hold record as evidence; anything but MATCH is
    /// returned as the new decision and the hold stays.
    pub fn release<S: Store>(
        &mut self,
        store: &mut S,
        ext: External,
        p: &Psbt,
    ) -> Result<ShowQr, Error<S::Error>> {
        let clocks = ext.clocks();
        let a = self.approval(&p.txid).ok_or(Error::NotHeld)?;
        if step(a.status, Event::Release).is_none() {
            return Err(Error::NotHeld);
        }
        self.same_intent(&p.txid, &ext.intended)?;
        let later = ext.clone();
        let ctx = self.context(ext, p);
        let release_at = self.release_time(&ctx, &p.txid);
        let fs = findings(&ctx, p);
        let d = verdict(&fs);
        // REJECT and HOLD, and a changed transaction, take precedence over
        // the timed hold (§5.6), so they are reported before it.
        if matches!(d, Decision::Reject | Decision::Hold) {
            return Err(Error::NotApprovable(d, fs));
        }
        self.same_tally(&ctx, p)?;
        // On the rules' clock: a release time passed on the phone clock alone
        // is still too early.
        if !clocks.rule().reached(u128::from(release_at)) {
            // Too early only if waiting helps: the rules, read from the state
            // as it will be at the release time (loosenings due by then
            // applied) with both clocks and the timer there and a sync then,
            // must pass. A cap tightened during the hold, which the hold record
            // does not cover, is reported now rather than at the release time.
            let mut st = self.clone();
            if let Some(t) = &mut st.timer {
                t.count = t.count.saturating_add(clocks.rule().until(release_at));
            }
            let mut later = later;
            later.now = later.now.max(release_at);
            later.chain.mtp = later.chain.mtp.max(release_at);
            later.chain.synced_at = later.chain.synced_at.max(later.now);
            let then = st.context(later, p);
            if d == Decision::Matched || verdict(&findings(&then, p)) == Decision::Matched {
                return Err(Error::TooEarly { release_at });
            }
            // Here `d` is WAIT: never a refusal paired with MATCH.
            return Err(Error::NotApprovable(d, fs));
        }
        if d != Decision::Matched {
            return Err(Error::NotApprovable(d, fs));
        }
        let mut next = self.settled(clocks);
        if !next.apply_event(&p.txid, Event::Release) {
            return Err(Error::NotHeld);
        }
        self.commit(store, next)?;
        Ok(ShowQr { txid: p.txid })
    }

    /// Cancel a held payment and release its reservations. It needs no
    /// authentication, since it only makes things safer (§5.6).
    pub fn cancel<S: Store>(&mut self, store: &mut S, txid: &Txid) -> Result<(), Error<S::Error>> {
        let mut next = self.clone();
        if !next.apply_event(txid, Event::Cancel) {
            return Err(Error::NotHeld);
        }
        self.commit(store, next)
    }

    /// What to tell the owner when the approved payment `txid` is itself in a
    /// block, by `spends` as in [`State::observe_spends`]. Its own change then
    /// counts as used and the rules would read it as an unknown output,
    /// although nothing is wrong; it is settled only at
    /// [`RELEASE_CONFIRMATIONS`]. `None` when another instruction than the
    /// recorded one is `typed` now: the rules must refuse that. Not in Lean: it
    /// only replaces a decision by a HOLD.
    pub fn already_on_chain(
        &self,
        spends: &[(OutPoint, Txid, u64)],
        txid: &Txid,
        typed: Option<&Intended>,
    ) -> Option<&'static str> {
        let a = self.approval(txid)?;
        if typed.is_some_and(|t| a.intended.as_ref() != Some(t))
            || !spends.iter().any(|(_, by, _)| by == txid)
        {
            return None;
        }
        Some(if a.status == Status::Held {
            "This payment is already on chain, although it is still on hold here. Aegis never showed it to your signer, so it was signed another way."
        } else {
            "This payment is already on chain. There is nothing left to sign or confirm."
        })
    }

    /// Record spends of approved inputs from the chain source: `(outpoint,
    /// spending txid, confirmations)`. A spend by a different transaction with
    /// at least [`RELEASE_CONFIRMATIONS`] voids the approval and releases its
    /// reservations; a held one is dropped. Seeing inputs unspent proves
    /// nothing and changes nothing. Approvals past the 30-day window on both
    /// clocks that are voided or mined are forgotten, leaving their txid in
    /// [`State::spent`].
    pub fn observe_spends<S: Store>(
        &mut self,
        store: &mut S,
        spends: &[(OutPoint, Txid, u64)],
        clocks: Clocks,
    ) -> Result<(), Error<S::Error>> {
        // Forgetting reads the rules' clock, so an approval is never forgotten
        // while the rules would still count it.
        let clock = clocks.rule();
        let mut next = self.settled(clocks);
        let mut events: Vec<(Txid, Event)> = Vec::new();
        for a in &next.approvals {
            let deep = |o: &OutPoint, n: u64| n >= RELEASE_CONFIRMATIONS && a.inputs.contains(o);
            let own = spends.iter().any(|(o, by, n)| deep(o, *n) && *by == a.txid);
            let other = spends.iter().any(|(o, by, n)| deep(o, *n) && *by != a.txid);
            // Its own confirmation wins over any conflicting report, in any
            // order (the table keeps Mined on SpentByOther).
            if own {
                events.push((a.txid, Event::SpentBySelf));
            } else if other {
                events.push((a.txid, Event::SpentByOther));
            }
            if clock.reached(u128::from(next.approval_from(a, clock)) + u128::from(MONTH)) {
                events.push((a.txid, Event::Expire));
            }
        }
        for (t, ev) in events {
            next.apply_event(&t, ev);
        }
        if next == *self {
            return Ok(());
        }
        self.commit(store, next)
    }
}

/// The latest end of cooling-off among the payees `paid` names, as the rules
/// in `ctx` see them (newest paid address, at least a day).
fn cooling_end(ctx: &Context, paid: &[Paid]) -> u64 {
    ctx.payees
        .iter()
        .filter(|e| paid.iter().any(|q| q.payee == e.name))
        .map(|e| {
            e.enrolled_at
                .saturating_add(core::cmp::max(e.cooling_off, DAY))
        })
        .max()
        .unwrap_or(0)
}
