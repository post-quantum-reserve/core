//! Times that arrive from Java.
//!
//! Java has no unsigned numbers. A phone clock before 1970 arrives as a
//! negative `long`, and `as u64` would turn it into the far future, where every
//! hold is over and every loosened limit in force (#686, F-23). The number is
//! private here, so an export can only read it through [`JavaTime::seconds`].

use jni::sys::jlong;

/// A `long` of seconds: a Unix time or a duration.
///
/// `repr(transparent)`, so an export takes it exactly where Java passes a
/// `long`. `scripts/repo_lint.py` (L012) refuses an export that takes a plain
/// number instead.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct JavaTime(jlong);

impl JavaTime {
    /// `None` if it is negative.
    pub fn seconds(self) -> Option<u64> {
        u64::try_from(self.0).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::JavaTime;

    #[test]
    fn a_time_before_1970_is_no_time() {
        assert_eq!(JavaTime(-1).seconds(), None);
        assert_eq!(JavaTime(i64::MIN).seconds(), None);
        assert_eq!(JavaTime(0).seconds(), Some(0));
        assert_eq!(JavaTime(i64::MAX).seconds(), Some(9_223_372_036_854_775_807));
    }
}
