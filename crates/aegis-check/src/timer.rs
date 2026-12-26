//! Waiting time counted by the phone's running timer (promise 2 of
//! `aegis/promises.md`, `aegis/phone-verifier.md` §3.1).
//!
//! The phone clock can be set, and a server can hide the newest blocks to agree
//! with it, so together they can date a record in the past. This timer has no
//! date: it is the time since the phone started, sleep included, which nobody
//! can set. A wait therefore ends only once it has also run for its full
//! length on the timer ([`crate::state::State::settled`] and
//! [`crate::state::State::context`]).
//!
//! The timer starts from zero when the phone restarts, so [`Timer`] adds up
//! what it has seen. Time while the phone is off, or between the last save and
//! a restart, is lost: the count can only be behind the real time.

use alloc::vec::Vec;

use crate::rules::{Bytes, Txid};
use crate::state::{Setting, State};

/// Seconds counted so far, and the count at which each record was made.
/// A record without a mark reads as made at 0, so one from before the timer
/// existed waits its full length once more.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Timer {
    pub count: u64,
    /// The time since the phone started, when `count` was last brought up to date.
    pub uptime: u64,
    /// By payee script.
    pub payees: Vec<(Bytes, u64)>,
    pub approvals: Vec<(Txid, u64)>,
    /// By the entry of [`State::pending`].
    pub loosenings: Vec<((u64, Setting), u64)>,
}

fn mark<K: PartialEq>(marks: &[(K, u64)], k: &K) -> u64 {
    marks.iter().find(|(m, _)| m == k).map_or(0, |(_, at)| *at)
}

/// The marks of the records `now`: kept for one that was there `before`, and
/// `count` for a new one.
fn marked<K: PartialEq + Clone>(
    marks: &[(K, u64)],
    before: &[K],
    now: Vec<K>,
    count: u64,
) -> Vec<(K, u64)> {
    now.into_iter()
        .map(|k| {
            let at = if before.contains(&k) {
                mark(marks, &k)
            } else {
                count
            };
            (k, at)
        })
        .collect()
}

fn scripts(s: &State) -> Vec<Bytes> {
    s.payees
        .iter()
        .flat_map(|e| e.addresses.iter().map(|a| a.script.clone()))
        .collect()
}

fn txids(s: &State) -> Vec<Txid> {
    s.approvals.iter().map(|a| a.txid).collect()
}

impl Timer {
    /// The first timer of this phone, or of a ledger from before it was kept.
    /// Nothing counts yet: the phone may have been on for weeks, and it is not
    /// known when the records there are were made.
    pub fn new(uptime: u64) -> Timer {
        Timer {
            uptime,
            ..Timer::default()
        }
    }

    /// Count up to `uptime`, the seconds since the phone started. A reading
    /// below the last one means that the phone restarted in between, and then
    /// `uptime` is all that has surely passed. A restart that a higher reading
    /// hides costs time, and never adds any.
    pub fn advance(&mut self, uptime: u64) {
        let passed = uptime.checked_sub(self.uptime).unwrap_or(uptime);
        self.count = self.count.saturating_add(passed);
        self.uptime = uptime;
    }

    pub(crate) fn payee(&self, script: &Bytes) -> u64 {
        self.count.saturating_sub(mark(&self.payees, script))
    }

    pub(crate) fn approval(&self, txid: &Txid) -> u64 {
        self.count.saturating_sub(mark(&self.approvals, txid))
    }

    pub(crate) fn loosening(&self, p: &(u64, Setting)) -> u64 {
        self.count.saturating_sub(mark(&self.loosenings, p))
    }

    /// Mark what is new in `after`. [`State::commit`] calls this for every
    /// change, so no way of making a record can skip it.
    pub(crate) fn note(&mut self, before: &State, after: &State) {
        let n = self.count;
        self.payees = marked(&self.payees, &scripts(before), scripts(after), n);
        self.approvals = marked(&self.approvals, &txids(before), txids(after), n);
        self.loosenings = marked(&self.loosenings, &before.pending, after.pending.clone(), n);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restarts_and_lost_saves_only_lose_time() {
        let mut t = Timer::new(4_000);
        t.advance(4_000);
        assert_eq!(t.count, 0);
        t.advance(9_060);
        assert_eq!((t.count, t.uptime), (5_060, 9_060));
        // Restarted, 100 seconds ago.
        t.advance(100);
        assert_eq!(t.count, 5_160);
        // Restarted again unseen and running for 250 seconds: 150 are counted.
        t.advance(250);
        assert_eq!(t.count, 5_310);
        t.advance(u64::MAX);
        assert_eq!(t.count, u64::MAX);
    }
}
