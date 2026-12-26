//! The two clocks the phone has, and the only two ways the rules and the
//! state combine them (`aegis/phone-verifier.md` §3.1, §4.3, §5.2, §5.6).
//!
//! The phone clock can be set to anything by whoever holds the phone; the
//! median time past (MTP) of the synced tip is bounded by proof of work but
//! lags real time. Every time rule needs one of exactly two combinations:
//!
//! * **Has a deadline passed?** Read [`RuleTime`], the *earlier* clock, so
//!   moving either clock forward alone shortens no wait ([`Clocks::rule`]).
//! * **When does a new record start?** Read [`Dated`], the *later* clock, so a
//!   phone clock set back cannot backdate a payee, an approval or a loosening
//!   before the synced tip ([`Clocks::date`]). That tip may itself be old, and
//!   nothing here can tell, because a clock set back to the time of the sync
//!   agrees with it. The caller must pass a tip synced recently by a clock
//!   nobody can set, as the app's `Aegis.datedChain` does. A wrong date still
//!   ends no wait early where the state has a [`crate::timer::Timer`]:
//!   [`RuleTime::since`] then counts from the later date. Dating is
//!   refused while the phone clock runs more than [`MAX_CLOCK_AHEAD`] ahead of
//!   the MTP, since a record dated into the future would stay counted, or keep
//!   a delay running, for the whole skew.
//!
//! Review of #241, #250, #257 and #285 found the same mistake repeatedly: a
//! call site that picked the wrong clock, or dated a record without the
//! clock-ahead check. `RuleTime` and `Dated` have private fields and are made
//! only from a [`Clocks`], which takes both readings, and the single clocks are
//! readable only inside this crate. So code outside it that goes through
//! `State`'s methods cannot compare a deadline with one clock or date a record
//! without the check. The guarantee covers that API only: the stored dates
//! (`PayeeAddress::added_at`, `ApprovalRecord::confirmed_at`, `State::pending`),
//! `External::now`, `ChainState::mtp` and the rules' `Context` stay public
//! `u64` fields, for serialisation and for building a check, and are trusted
//! not to be edited by hand. Nor can the types see a caller passing the same
//! reading twice (`Clocks::new(now, now)`), which drops the chain clock from
//! every check: pass the phone clock and the synced tip's median time past, as
//! `state::External::clocks` does. Inside the crate the single-clock readers
//! serve only the phone-time sync comparison, the summary's release preview
//! and the time a tightening takes effect (`State::set`).

/// How far the phone clock may run ahead of the synced tip's median time past
/// when an approval, an address or a loosening is dated. MTP normally trails
/// real time by about an hour; a clock further ahead would date a record into
/// the future, keeping a payment counted or a delay running for the skew.
pub const MAX_CLOCK_AHEAD: u64 = 2 * 3600;

/// The phone clock and the synced tip's median time past, both Unix seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clocks {
    phone: u64,
    mtp: u64,
}

/// The time the deadline rules read: the earlier of the two clocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RuleTime(u64);

/// The time a new record is dated: the later of the two clocks, obtainable
/// only once the phone clock has been checked against [`MAX_CLOCK_AHEAD`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Dated(u64);

/// The phone clock is more than [`MAX_CLOCK_AHEAD`] past the median time past.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockAhead;

impl Clocks {
    pub const fn new(phone: u64, mtp: u64) -> Clocks {
        Clocks { phone, mtp }
    }

    /// The phone clock alone. Use it only against other phone-clock readings,
    /// such as when the chain was last synced; never for a deadline.
    pub(crate) const fn phone(self) -> u64 {
        self.phone
    }

    /// The earlier clock, for deciding whether a deadline has passed.
    pub const fn rule(self) -> RuleTime {
        RuleTime(if self.phone < self.mtp {
            self.phone
        } else {
            self.mtp
        })
    }

    /// The later clock, for dating a new record; refused while the phone clock
    /// runs more than [`MAX_CLOCK_AHEAD`] ahead of the median time past.
    pub const fn date(self) -> Result<Dated, ClockAhead> {
        if self.phone > self.mtp.saturating_add(MAX_CLOCK_AHEAD) {
            return Err(ClockAhead);
        }
        Ok(Dated(if self.phone > self.mtp {
            self.phone
        } else {
            self.mtp
        }))
    }

    /// The later clock without the clock-ahead check, for a *preview* of when
    /// a record would be dated: the release time the summary shows for a WAIT
    /// the rules allow. While the phone clock is past [`MAX_CLOCK_AHEAD`],
    /// `State::confirm` refuses that Confirm (`Error::ClockAhead`) whatever
    /// the preview says. Nothing may be stored with it; storing goes through
    /// [`Clocks::date`].
    pub(crate) const fn preview(self) -> u64 {
        if self.phone > self.mtp {
            self.phone
        } else {
            self.mtp
        }
    }

    /// When a wait with `left` seconds on the timer ([`crate::timer`]) ends, for
    /// the screens; 0 if none are left. On the phone clock, which the owner
    /// reads: the median time past is as old as the last sync, and would show
    /// an end hours too early. No rule may read it. A phone clock before 1970
    /// arrives as a number past `i64::MAX` and tells nothing, so the rules'
    /// clock stands in for it.
    pub(crate) fn shown_after(self, left: u64) -> u64 {
        let from = if i64::try_from(self.phone).is_ok() {
            self.phone
        } else {
            self.rule().0
        };
        if left == 0 {
            0
        } else {
            from.saturating_add(left)
        }
    }

    /// The phone clock is within `secs` of `synced_at`, the phone-clock time
    /// of the last sync (§5.5). Both readings are phone time, so comparing
    /// them is sound.
    pub(crate) fn synced_within(self, synced_at: u64, secs: u64) -> bool {
        u128::from(self.phone) <= u128::from(synced_at) + u128::from(secs)
    }
}

impl RuleTime {
    /// Tests only: outside them, compare through [`RuleTime::reached`], whose
    /// exact sums cannot wrap.
    #[cfg(test)]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// `deadline` has passed on both clocks. Deadlines are exact `u128` sums,
    /// as the rules compute them, so nothing wraps near `u64::MAX`.
    pub const fn reached(self, deadline: u128) -> bool {
        self.0 as u128 >= deadline
    }

    /// The date from which a record made at `date` counts when the phone's
    /// timer has measured `waited` seconds since ([`crate::timer`]): never
    /// before `date`, and never longer ago than it has waited. A deadline
    /// `n` seconds after this one is reached only if both have passed `n`.
    pub(crate) fn since(self, date: u64, waited: u64) -> u64 {
        date.max(self.0.saturating_sub(waited))
    }

    /// How far `deadline` is away on this clock.
    pub(crate) const fn until(self, deadline: u64) -> u64 {
        deadline.saturating_sub(self.0)
    }
}

impl Dated {
    /// For storing the date only; inside the crate, so outside code cannot
    /// compare a deadline with the later clock.
    pub(crate) const fn get(self) -> u64 {
        self.0
    }

    /// `secs` after this date, saturating as stored `u64` times do.
    pub(crate) const fn after(self, secs: u64) -> u64 {
        self.0.saturating_add(secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_is_the_earlier_clock_and_date_the_later() {
        assert_eq!(Clocks::new(10, 20).rule().get(), 10);
        assert_eq!(Clocks::new(20, 10).rule().get(), 10);
        assert_eq!(Clocks::new(10, 20).date(), Ok(Dated(20)));
        assert_eq!(Clocks::new(20, 10).date(), Ok(Dated(20)));
    }

    #[test]
    fn a_shown_end_counts_from_the_phone_clock_unless_it_is_before_1970() {
        assert_eq!(Clocks::new(1_000, 300).shown_after(50), 1_050);
        assert_eq!(Clocks::new(1_000, 300).shown_after(0), 0);
        assert_eq!(Clocks::new(-5_i64 as u64, 300).shown_after(50), 350);
    }

    #[test]
    fn dating_is_refused_one_second_past_the_ahead_bound() {
        let mtp = 1_000_000;
        assert_eq!(
            Clocks::new(mtp + MAX_CLOCK_AHEAD, mtp).date(),
            Ok(Dated(mtp + MAX_CLOCK_AHEAD))
        );
        assert_eq!(
            Clocks::new(mtp + MAX_CLOCK_AHEAD + 1, mtp).date(),
            Err(ClockAhead)
        );
        // A phone clock behind the chain is never refused.
        assert_eq!(Clocks::new(0, mtp).date(), Ok(Dated(mtp)));
        assert_eq!(Clocks::new(u64::MAX, u64::MAX).date(), Ok(Dated(u64::MAX)));
    }

    #[test]
    fn reached_is_inclusive_and_exact() {
        let t = Clocks::new(100, 100).rule();
        assert!(t.reached(100));
        assert!(!t.reached(101));
        assert!(Clocks::new(u64::MAX, u64::MAX)
            .rule()
            .reached(u64::MAX as u128));
        assert!(!Clocks::new(u64::MAX, u64::MAX)
            .rule()
            .reached(u64::MAX as u128 + 1));
    }

    #[test]
    fn synced_within_is_inclusive() {
        let c = Clocks::new(3600, 0);
        assert!(c.synced_within(0, 3600));
        assert!(!c.synced_within(0, 3599));
        assert!(Clocks::new(u64::MAX, 0).synced_within(u64::MAX, 0));
    }
}
