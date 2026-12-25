//! Expected work per block and the cumulative chainwork accumulator (#86 section 3,
//! `rfcs/specs/wave2-tier1-consensus.md` W2-B(1)).
//!
//! This is the arithmetic only: no difficulty adjustment, `n_bits` handling or fork-choice rule.
//!
//! Status: prototype. The Lean model is `lean/consensus-rules/ConsensusRules/ChainSpec.lean`, and
//! `tests/chain_vectors.rs` replays its vectors (samples, not a proof about this code). It must
//! not be called from consensus code before its §8(a) admission (see `ARCHITECTURE.md`).

use crate::u256::{checked_add_limbs, cmp_limbs, U256};
use core::cmp::Ordering;

/// Work of one block, `W(T) = floor(2^256 / (T + 1))`.
///
/// Returns `None` for `T = 0`, which is below the consensus target range `[1, 2^252]` and whose
/// work, `2^256`, does not fit.
///
/// `2^256` itself needs 257 bits, so with `d = T + 1` this uses
///
/// ```text
/// 2^256 = (2^256 - 1 - T) + (T + 1) = (MAX - T) + d
/// floor(2^256 / d) = floor((MAX - T) / d) + 1
/// ```
pub fn block_work(target: &U256) -> Option<U256> {
    let Some(d) = target.checked_add(&U256::ONE) else {
        // T = 2^256 - 1, so d = 2^256 and the quotient is exactly 1.
        return Some(U256::ONE);
    };
    let (quotient, _) = U256::MAX.checked_sub(target)?.div_rem(&d)?;
    // Overflows only for T = 0, where the quotient is MAX.
    quotient.checked_add(&U256::ONE)
}

/// Cumulative chainwork: a 384-bit unsigned integer with little-endian limbs, like [`U256`].
///
/// The spec requires at least 320 bits. A block adds at most `W(1) = 2^255`, so overflowing this
/// accumulator would take at least `2^129` blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ChainWork(pub [u64; 6]);

impl ChainWork {
    /// `chain_work(0)`: the genesis block contributes no work.
    pub const ZERO: ChainWork = ChainWork([0; 6]);

    /// `self + work`, or `None` if it is `2^384` or more.
    pub fn checked_add(&self, work: &U256) -> Option<ChainWork> {
        let [a, b, c, d] = work.0;
        checked_add_limbs(&self.0, &[a, b, c, d, 0, 0]).map(ChainWork)
    }
}

impl Ord for ChainWork {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_limbs(&self.0, &other.0)
    }
}

impl PartialOrd for ChainWork {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Kani harnesses (Gate G3b). A harness is for every input unless its comment says "Bounded".
#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    /// `(high, middle, low)` 128-bit parts, so the checks use the compiler's 128-bit arithmetic.
    fn parts(x: &[u64; 6]) -> (u128, u128, u128) {
        let wide = |i: usize| (x[i + 1] as u128) << 64 | x[i] as u128;
        (wide(4), wide(2), wide(0))
    }

    #[kani::proof]
    fn checked_add_is_exact() {
        let total = ChainWork(kani::any());
        let work = U256(kani::any());
        let [a, b, c, d] = work.0;
        let (high, middle, low) = parts(&total.0);
        let (_, work_middle, work_low) = parts(&[a, b, c, d, 0, 0]);
        let (low, carry) = low.overflowing_add(work_low);
        let (middle, carry_1) = middle.overflowing_add(work_middle);
        let (middle, carry_2) = middle.overflowing_add(carry as u128);
        let expected = high
            .checked_add((carry_1 || carry_2) as u128)
            .map(|high| (high, middle, low));
        assert_eq!(total.checked_add(&work).map(|w| parts(&w.0)), expected);
    }

    #[kani::proof]
    fn order_is_numeric() {
        let (a, b) = (ChainWork(kani::any()), ChainWork(kani::any()));
        assert_eq!(a.cmp(&b), parts(&a.0).cmp(&parts(&b.0)));
        assert_eq!(a.partial_cmp(&b), Some(a.cmp(&b)));
    }

    /// No panic for any target, and `None` only for zero.
    ///
    /// Bounded: this checks the value only for `T >= 2^255`, where it is 1, and as "at least 15"
    /// up to the easiest consensus target. For the exact value, see
    /// `block_work_is_exact_if_the_division_is`.
    #[kani::proof]
    #[kani::unwind(257)]
    #[kani::solver(kissat)]
    fn block_work_never_panics_and_is_bounded() {
        let target = U256(kani::any());
        // One assertion, because Kani writes a full trace for each one that follows a division,
        // and that takes longer than the proof.
        assert!(match block_work(&target) {
            None => target == U256::ZERO,
            Some(work) =>
                target != U256::ZERO
                    && (work == U256::ONE) == (target >= U256([0, 0, 0, 1 << 63]))
                    && (target > U256([0, 0, 0, 1 << 60]) || work >= U256([15, 0, 0, 0])),
        });
    }

    /// What the stub below was asked to divide (`n`, then `d`), and the quotient it gave.
    static DIVISION: [AtomicU64; 12] = [const { AtomicU64::new(0) }; 12];

    fn seen(i: usize) -> u64 {
        DIVISION[i].load(Relaxed)
    }

    /// Stands in for `div_rem`: any answer, except for what is true of every exact quotient of
    /// `n / d`: it is `n` when `d` is 1, and never above `n`.
    fn any_division(n: &U256, d: &U256) -> Option<(U256, U256)> {
        if *d == U256::ZERO {
            return None;
        }
        let q = U256(kani::any());
        kani::assume(q <= *n && (*d != U256::ONE || q == *n));
        for i in 0..4 {
            DIVISION[i].store(n.0[i], Relaxed);
            DIVISION[4 + i].store(d.0[i], Relaxed);
            DIVISION[8 + i].store(q.0[i], Relaxed);
        }
        Some((q, U256(kani::any())))
    }

    /// `block_work` is exact for every target, given that `div_rem` is.
    ///
    /// Proved here: for `T` from 1 to `2^256 - 2` it divides `n = 2^256 - d` by `d = T + 1` once
    /// and returns the quotient plus one, which is `floor((n + d) / d) = floor(2^256 / (T + 1))`.
    #[kani::proof]
    #[kani::unwind(33)]
    #[kani::stub(U256::div_rem, any_division)]
    fn block_work_is_exact_if_the_division_is() {
        let target = U256(kani::any());
        let work = block_work(&target);
        let n = U256([seen(0), seen(1), seen(2), seen(3)]);
        let d = U256([seen(4), seen(5), seen(6), seen(7)]);
        let q = U256([seen(8), seen(9), seen(10), seen(11)]);
        if target == U256::ZERO {
            assert!(work.is_none());
        } else if target == U256::MAX {
            assert!(work == Some(U256::ONE));
        } else {
            assert!(target.checked_add(&U256::ONE) == Some(d));
            // n + d = 2^256: `d - 1` more than `n` is the largest value, 2^256 - 1.
            assert!(n.checked_add(&target) == Some(U256::MAX));
            assert!(work.is_some() && work == q.checked_add(&U256::ONE));
        }
    }
}

/// Expected values below are worked by hand from the formula in the spec.
#[cfg(test)]
mod tests {
    use super::*;

    const M: u64 = u64::MAX;

    #[test]
    fn block_work_hand_worked() {
        let small = |v| U256([v, 0, 0, 0]);
        let cases = [
            // 2^256 / 2 = 2^255
            (small(1), U256([0, 0, 0, 1 << 63])),
            // 2^256 = 3·0x5555... + 1
            (small(2), U256([0x5555_5555_5555_5555; 4])),
            // 2^256 / 4 = 2^254
            (small(3), U256([0, 0, 0, 1 << 62])),
            // 2^256 / 2^64 = 2^192
            (small(M), U256([0, 0, 0, 1])),
            // Easiest consensus target: 16·(2^252 + 1) = 2^256 + 16 is too large, so 15.
            (U256([0, 0, 0, 1 << 60]), small(15)),
            // One below it: 2^256 / 2^252 = 16
            (U256([M, M, M, (1 << 60) - 1]), small(16)),
            // d = 2^255 divides exactly twice; d = 2^255 + 1 goes in once.
            (U256([M, M, M, (1 << 63) - 1]), small(2)),
            (U256([0, 0, 0, 1 << 63]), small(1)),
            // d = 2^256 - 1, then d = 2^256
            (U256([M - 1, M, M, M]), small(1)),
            (U256::MAX, small(1)),
        ];
        for (target, work) in cases {
            assert_eq!(block_work(&target), Some(work), "target {target:?}");
        }
    }

    #[test]
    fn block_work_of_zero_target_is_none() {
        assert_eq!(block_work(&U256::ZERO), None);
    }

    #[test]
    fn accumulator_starts_at_zero_and_passes_2_pow_256() {
        let half = block_work(&U256::ONE).unwrap(); // 2^255
        let once = ChainWork::ZERO.checked_add(&half).unwrap();
        assert_eq!(once, ChainWork([0, 0, 0, 1 << 63, 0, 0]));
        let twice = once.checked_add(&half).unwrap();
        assert_eq!(twice, ChainWork([0, 0, 0, 0, 1, 0]));
        let max = ChainWork::ZERO.checked_add(&U256::MAX).unwrap();
        assert_eq!(max, ChainWork([M, M, M, M, 0, 0]));
        assert_eq!(max.checked_add(&U256::ONE), Some(twice));
        assert_eq!(ChainWork::default(), ChainWork::ZERO);
    }

    #[test]
    fn accumulator_limits() {
        // (2^320 - 1) + 1 = 2^320
        let below = ChainWork([M, M, M, M, M, 0]);
        let expected = ChainWork([0, 0, 0, 0, 0, 1]);
        assert_eq!(below.checked_add(&U256::ONE), Some(expected));
        // 2^384 - 1 is the last value.
        let last = ChainWork([M; 6]);
        let one_less = ChainWork([M - 1, M, M, M, M, M]);
        assert_eq!(one_less.checked_add(&U256::ONE), Some(last));
        assert_eq!(last.checked_add(&U256::ZERO), Some(last));
        assert_eq!(last.checked_add(&U256::ONE), None);
    }

    #[test]
    fn accumulator_order_is_numeric() {
        let ascending = [
            ChainWork::ZERO,
            ChainWork([1, 0, 0, 0, 0, 0]),
            ChainWork([M, M, M, M, 0, 0]),
            ChainWork([0, 0, 0, 0, 1, 0]),
            // Equal non-zero high limb: limbs 0 to 3 decide, most significant first.
            ChainWork([1, 0, 0, 0, 1, 0]),
            ChainWork([0, 1, 0, 0, 1, 0]),
            ChainWork([M, 1, 0, 0, 1, 0]),
            ChainWork([0, 0, 1, 0, 1, 0]),
            ChainWork([0, 0, 0, 1, 1, 0]),
            ChainWork([M, M, M, M, M, 0]),
            ChainWork([0, 0, 0, 0, 0, 1]),
        ];
        for (i, a) in ascending.iter().enumerate() {
            for (j, b) in ascending.iter().enumerate() {
                assert_eq!(a.cmp(b), i.cmp(&j), "{a:?} vs {b:?}");
                assert_eq!(a.partial_cmp(b), Some(i.cmp(&j)));
            }
        }
    }
}
