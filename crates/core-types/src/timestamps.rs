//! Stateless block timestamp rules and miner template timestamp (#86,
//! `rfcs/specs/wave2-tier1-consensus.md` §3.2,
//! `lean/consensus-rules/ConsensusRules/AsertSpec.lean`).
//!
//! Throughout this module, `ancestors` holds the header timestamps of blocks `0` through `h - 1`,
//! oldest first (genesis at index `0`, parent at index `h - 1`).
//!
//! Status: `mtp11` and `timestamp_valid` are admitted under `ARCHITECTURE.md` section 8(a)
//! (`lean/consensus-registry.yaml`). `AsertSpec.lean` specifies a Lean model of them; CI compares
//! the two on test vectors. `template_timestamp` is miner policy, not a consensus rule.

/// Maximum consensus block timestamp (`2^40 = 1_099_511_627_776`, spec §3.2 rule 3).
pub const MAX_CONSENSUS_TIMESTAMP: u64 = 1 << 40;

/// Spec §3.2 `O(1)` median-time-past index lookup `ancestors[h - k + floor(k / 2)]` with
/// `k = min(h, 11)` and `h = ancestors.len()`.
///
/// Returns `None` when `ancestors` is empty.
///
/// Does not sort `ancestors`: this index lookup equals the median of the last `k` timestamps only
/// when `ancestors` is non-decreasing, which §3.2 rule 1 guarantees by induction on a valid chain.
pub fn mtp11(ancestors: &[u64]) -> Option<u64> {
    let h = ancestors.len();
    let k = h.min(11);
    ancestors.get(h - k + k / 2).copied()
}

/// Stateless candidate timestamp check at height `h = ancestors.len() >= 1` (spec §3.2):
///
/// 1. `candidate >= parent` (`ancestors[h - 1]`),
/// 2. `candidate > mtp11(ancestors)`,
/// 3. `candidate <= MAX_CONSENSUS_TIMESTAMP`.
///
/// Returns `false` when `ancestors` is empty.
pub fn timestamp_valid(ancestors: &[u64], candidate: u64) -> bool {
    let (Some(&parent), Some(median)) = (ancestors.last(), mtp11(ancestors)) else {
        return false;
    };
    candidate >= parent && candidate > median && candidate <= MAX_CONSENSUS_TIMESTAMP
}

/// Miner template timestamp `max(local_clock, parent, mtp11 + 1)` (spec §3.4 item 4).
///
/// Returns `None` when `ancestors` is empty or when the resulting timestamp would be above
/// [`MAX_CONSENSUS_TIMESTAMP`] (including when `mtp11 + 1` would overflow `u64`).
pub fn template_timestamp(ancestors: &[u64], local_clock: u64) -> Option<u64> {
    let &parent = ancestors.last()?;
    let median_plus_one = mtp11(ancestors)?.checked_add(1)?;
    let candidate = local_clock.max(parent).max(median_plus_one);
    if candidate <= MAX_CONSENSUS_TIMESTAMP {
        Some(candidate)
    } else {
        None
    }
}

/// Kani harnesses (Gate G3b).
///
/// Bounded: chains of at most 64 ancestors, or 12 for the median. The timestamps themselves are
/// any `u64`, in any order unless a harness says otherwise.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_len(max: usize) -> usize {
        let len: usize = kani::any();
        kani::assume(len <= max);
        len
    }

    /// Spec §3.2 rules 1 to 3, with the median position given per chain length.
    #[kani::proof]
    fn timestamp_valid_is_the_three_rules() {
        let times: [u64; 64] = kani::any();
        let h = any_len(64);
        let ancestors = &times[..h];
        let candidate: u64 = kani::any();
        // Fewer than 11 ancestors: the middle of all of them. Otherwise the sixth from the end.
        let median = if h == 0 {
            None
        } else if h < 11 {
            Some(times[h / 2])
        } else {
            Some(times[h - 6])
        };
        assert_eq!(mtp11(ancestors), median);
        let valid = match median {
            None => false,
            Some(m) => times[h - 1] <= candidate && m < candidate && candidate <= 1 << 40,
        };
        assert_eq!(timestamp_valid(ancestors, candidate), valid);
    }

    /// For non-decreasing ancestors, `mtp11` is the median of the last `min(h, 11)` of them.
    #[kani::proof]
    #[kani::unwind(13)]
    fn mtp11_is_the_median_of_sorted_ancestors() {
        let times: [u64; 12] = kani::any();
        let h = any_len(12);
        kani::assume(h > 0);
        for i in 1..h {
            kani::assume(times[i - 1] <= times[i]);
        }
        let median = mtp11(&times[..h]);
        assert!(median.is_some());
        let median = median.unwrap_or(0);
        let k = h.min(11);
        let (mut below, mut at_most) = (0, 0);
        for &t in &times[h - k..h] {
            below += (t < median) as usize;
            at_most += (t <= median) as usize;
        }
        assert!(below <= k / 2 && k / 2 < at_most);
    }

    /// The template time is the earliest valid time at or after the local clock, and there is
    /// none exactly when the function returns `None`.
    #[kani::proof]
    fn template_timestamp_is_the_earliest_valid_time() {
        let times: [u64; 64] = kani::any();
        let ancestors = &times[..any_len(64)];
        let clock: u64 = kani::any();
        let template = template_timestamp(ancestors, clock);
        if let Some(t) = template {
            assert!(t >= clock);
            assert!(timestamp_valid(ancestors, t));
        }
        let other: u64 = kani::any();
        if other >= clock && timestamp_valid(ancestors, other) {
            assert!(matches!(template, Some(t) if t <= other));
        }
    }
}

/// Expected values below are worked out by hand from `rfcs/specs/wave2-tier1-consensus.md` §3.2
/// and `lean/consensus-rules/ConsensusRules/AsertSpec.lean` (`mtp11`, `timestampValid`,
/// `templateTimestamp`).
#[cfg(test)]
mod tests {
    use super::*;

    // 2^40 = 1024^4 = 1_099_511_627_776 (spec §3.2 rule 3).
    const TWO_POW_40: u64 = 1_099_511_627_776;

    #[test]
    fn max_consensus_timestamp_matches_spec_2_pow_40() {
        assert_eq!(MAX_CONSENSUS_TIMESTAMP, TWO_POW_40);
    }

    #[test]
    fn mtp11_window_boundaries_and_no_sorting() {
        // Spec §3.2: index = h - k + floor(k / 2) with k = min(h, 11); empty -> None.
        assert_eq!(mtp11(&[]), None);

        // h = 1: k = 1, index = 1 - 1 + 0 = 0 -> ts[0] = 100.
        assert_eq!(mtp11(&[100]), Some(100));

        // h = 2: k = 2, index = 2 - 2 + 1 = 1 -> ts[1] = 200.
        assert_eq!(mtp11(&[100, 200]), Some(200));

        // h = 10: k = 10, index = 10 - 10 + 5 = 5 -> ts[5] = 60.
        let ten = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100];
        assert_eq!(mtp11(&ten), Some(60));

        // h = 11: k = 11, index = 11 - 11 + 5 = 5 -> ts[5] = 60.
        let eleven = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110];
        assert_eq!(mtp11(&eleven), Some(60));

        // h = 12: k = 11, index = 12 - 11 + 5 = 6 -> ts[6] = 70 (ts[0] = 10 leaves the window).
        let twelve = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120];
        assert_eq!(mtp11(&twelve), Some(70));

        // Unsorted input (violates rule 1): spec index lookup does NOT sort.
        // h = 3, k = 3, index = 3 - 3 + 1 = 1 -> ts[1] = 10 (sorted median would be 50).
        assert_eq!(mtp11(&[100, 10, 50]), Some(10));
        // h = 12, k = 11, index = 6 -> ts[6] = 77 (sorted median of last 11 would be 60).
        assert_eq!(
            mtp11(&[999, 120, 110, 100, 90, 80, 77, 60, 50, 40, 30, 20]),
            Some(77)
        );
    }

    #[test]
    fn timestamp_valid_empty_parent_mtp11_and_ceiling_boundaries() {
        // Empty ancestors: always false (spec §3.2 applies to h >= 1).
        for candidate in [0, 1, TWO_POW_40] {
            assert!(!timestamp_valid(&[], candidate));
        }

        // h = 1 ([500]): parent = 500, mtp11 = 500 (spec §3.2 rules 1 & 2).
        // 499 < parent and < mtp11 -> false; 500 == parent == mtp11 -> false (rule 2 is strict);
        // 501 > mtp11 and >= parent -> true.
        assert!(!timestamp_valid(&[500], 499));
        assert!(!timestamp_valid(&[500], 500));
        assert!(timestamp_valid(&[500], 501));

        // h = 2 ([100, 200]): parent = 200, mtp11 = ts[1] = 200.
        assert!(!timestamp_valid(&[100, 200], 199));
        assert!(!timestamp_valid(&[100, 200], 200));
        assert!(timestamp_valid(&[100, 200], 201));

        // Parent boundary when parent > mtp11: ancestors = [100, 200, 300], parent = 300, mtp11 = 200.
        // Candidate on each side of mtp11 (199, 200, 201) and on each side of parent (299, 300, 301).
        let three = [100, 200, 300];
        assert!(!timestamp_valid(&three, 199));
        assert!(!timestamp_valid(&three, 200));
        assert!(!timestamp_valid(&three, 201));
        assert!(!timestamp_valid(&three, 299));
        assert!(timestamp_valid(&three, 300));
        assert!(timestamp_valid(&three, 301));

        // h = 10 ([10..=100]): parent = 100, mtp11 = 60.
        let ten = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100];
        assert!(!timestamp_valid(&ten, 60));
        assert!(!timestamp_valid(&ten, 61));
        assert!(!timestamp_valid(&ten, 99));
        assert!(timestamp_valid(&ten, 100));
        assert!(timestamp_valid(&ten, 101));

        // Spec §3.2 rule 2 ("Up to 6 consecutive blocks may share one second"):
        // h = 11 with six 100s then five 200s -> mtp11 = ts[5] = 100, parent = 200.
        // A 6th block at 200 satisfies 200 >= 200 and 200 > 100 -> true.
        let eleven_five_200s = [100, 100, 100, 100, 100, 100, 200, 200, 200, 200, 200];
        assert!(!timestamp_valid(&eleven_five_200s, 199));
        assert!(timestamp_valid(&eleven_five_200s, 200));
        assert!(timestamp_valid(&eleven_five_200s, 201));

        // h = 12 after appending that 6th 200 -> k = 11, index = 6 -> mtp11 = ts[6] = 200, parent = 200.
        // Candidate 199 (< mtp11), 200 (== mtp11, 7th equal second -> false), 201 (mtp11 + 1 -> true).
        let twelve_six_200s = [100, 100, 100, 100, 100, 100, 200, 200, 200, 200, 200, 200];
        assert!(!timestamp_valid(&twelve_six_200s, 199));
        assert!(!timestamp_valid(&twelve_six_200s, 200));
        assert!(timestamp_valid(&twelve_six_200s, 201));

        // Ceiling rule 3: candidate <= 2^40 (1_099_511_627_776).
        assert!(timestamp_valid(&three, TWO_POW_40 - 1));
        assert!(timestamp_valid(&three, TWO_POW_40));
        assert!(!timestamp_valid(&three, TWO_POW_40 + 1));
        assert!(!timestamp_valid(&three, u64::MAX));

        // Parent right at 2^40 with mtp11 = 2^40 - 1: candidate = 2^40 is valid, 2^40 - 1 and 2^40 + 1 fail.
        let at_ceiling = [100, TWO_POW_40 - 1, TWO_POW_40];
        assert!(!timestamp_valid(&at_ceiling, TWO_POW_40 - 1));
        assert!(timestamp_valid(&at_ceiling, TWO_POW_40));
        assert!(!timestamp_valid(&at_ceiling, TWO_POW_40 + 1));
    }

    #[test]
    fn template_timestamp_three_branches_boundaries_and_validity() {
        // Empty ancestors -> None.
        assert_eq!(template_timestamp(&[], 0), None);
        assert_eq!(template_timestamp(&[], 500), None);

        // Spec §3.4 item 4: max(local_clock, parent, mtp11 + 1), capped at 2^40.
        // Hand-worked cases covering each of the three inputs being strictly the largest,
        // ancestor lengths 1, 2, 10, 11, 12, and ceiling 2^40 vs 2^40 + 1.
        let valid_cases: &[(&[u64], u64, u64)] = &[
            // 1. local_clock strictly largest: parent = 300, mtp11 + 1 = 201, local_clock = 500 -> 500.
            (&[100, 200, 300], 500, 500),
            (&[100, 200, 300], 301, 301),
            // 2. parent strictly largest: parent = 300, mtp11 + 1 = 201, local_clock = 150 -> 300.
            (&[100, 200, 300], 150, 300),
            (&[100, 200, 300], 299, 300),
            // 3. mtp11 + 1 strictly largest across h = 1, 2, 12:
            // h = 1: parent = 300, mtp11 = 300 -> mtp11 + 1 = 301 > parent > local_clock = 250.
            (&[300], 250, 301),
            // h = 2: parent = 200, mtp11 = 200 -> mtp11 + 1 = 201 > local_clock = 200.
            (&[100, 200], 200, 201),
            // h = 10: parent = 100, mtp11 = 60 -> parent wins at local_clock = 50 -> 100.
            (&[10, 20, 30, 40, 50, 60, 70, 80, 90, 100], 50, 100),
            // h = 11: six 100s + five 200s -> parent = 200, mtp11 + 1 = 101, local_clock = 0 -> 200 (6th equal block).
            (
                &[100, 100, 100, 100, 100, 100, 200, 200, 200, 200, 200],
                0,
                200,
            ),
            // h = 12: six 100s + six 200s -> parent = 200, mtp11 = 200 -> mtp11 + 1 = 201 > parent > local_clock = 150.
            (
                &[100, 100, 100, 100, 100, 100, 200, 200, 200, 200, 200, 200],
                150,
                201,
            ),
            // Ceiling boundary = 2^40 reached via local_clock, via parent, and via mtp11 + 1:
            (&[100, 200, 300], TWO_POW_40, TWO_POW_40),
            (&[100, 200, TWO_POW_40], 0, TWO_POW_40),
            (&[TWO_POW_40 - 1], 0, TWO_POW_40),
        ];

        for &(ancestors, local_clock, expected) in valid_cases {
            let actual = template_timestamp(ancestors, local_clock);
            assert_eq!(
                actual,
                Some(expected),
                "ancestors={ancestors:?}, local_clock={local_clock}"
            );
            // Every Some(ts) produced by template_timestamp must pass timestamp_valid
            // (mirrors AsertSpec.lean::TemplateTimestampValidStmt).
            assert!(
                timestamp_valid(ancestors, expected),
                "template result {expected} failed timestamp_valid for {ancestors:?}"
            );
        }

        // Above ceiling (2^40 + 1) via each of the three inputs, plus u64::MAX overflow guard:
        // - local_clock = 2^40 + 1
        assert_eq!(template_timestamp(&[100, 200, 300], TWO_POW_40 + 1), None);
        assert_eq!(template_timestamp(&[100, 200, 300], u64::MAX), None);
        // - parent = 2^40 + 1 (with mtp11 + 1 = 201 and local_clock = 0)
        assert_eq!(template_timestamp(&[100, 200, TWO_POW_40 + 1], 0), None);
        // - mtp11 + 1 = 2^40 + 1 (mtp11 = 2^40)
        assert_eq!(template_timestamp(&[TWO_POW_40], 0), None);
        assert_eq!(
            template_timestamp(&[TWO_POW_40, TWO_POW_40, TWO_POW_40], 0),
            None
        );
        // - mtp11 = u64::MAX (must not panic or wrap u64::MAX + 1 to 0 in debug or release,
        //   even when parent = 0 and local_clock = 0 on an arbitrary slice)
        assert_eq!(template_timestamp(&[u64::MAX], 0), None);
        assert_eq!(template_timestamp(&[u64::MAX, u64::MAX, 0], 0), None);
    }
}
