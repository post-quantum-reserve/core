//! Parent-anchored ASERT-2d difficulty adjustment and canonical compact `n_bits` conversion
//! (#86 section 3, `rfcs/specs/wave2-tier1-consensus.md` §§3.3, 3.3.1).
//!
//! All arithmetic is total, integer-only and identical in debug and release builds.
//!
//! Status: admitted under `ARCHITECTURE.md` section 8(a) (`lean/consensus-registry.yaml`).
//! `AsertSpec.lean` specifies a Lean model of these functions; CI compares the two on test vectors.

use crate::u256::U256;

/// Hardest consensus target: `1`.
pub const MIN_TARGET: U256 = U256::ONE;

/// Easiest consensus target: `2^252`.
pub const MAX_TARGET: U256 = U256([0, 0, 0, 1 << 60]);

/// Target block spacing `T = 120 s` (spec §3.3.1).
pub const TARGET_SPACING_SECS: i128 = 120;

/// ASERT half-life `H = 172,800 s` (2 days, spec §3.3.1).
pub const ASERT_HALF_LIFE_SECS: i128 = 172_800;

/// Fixed-point radix `2^16` of the ASERT cubic polynomial (spec §3.3.1).
const ASERT_RADIX: u128 = 65_536;

/// Expands a compact `n_bits` word into its 256-bit target when `n_bits` satisfies
/// `canonicalNBits` (spec §3.3), or returns `None` otherwise.
///
/// By `CompressCanonicalStmt` in `AsertSpec.lean`, `compress(t)` is canonical for every
/// `t` in `[MIN_TARGET, MAX_TARGET]`. Shifting `(n_bits & 0x007f_ffff) * 2^232` right by
/// `8 * (32 - exp)` for `exp <= 32` reproduces `AsertSpec.lean::expand`, and requiring
/// `target in [MIN_TARGET, MAX_TARGET]` together with `compress(&target) == n_bits` enforces
/// `1 <= exp <= 32`, non-zero 23-bit mantissa, clear sign bit, round-trip canonicity and the
/// `2^252` cap.
pub fn expand(n_bits: u32) -> Option<U256> {
    let exp = n_bits >> 24;
    if exp > 32 {
        return None;
    }
    let shift = 8 * (32 - exp);
    let mant = u64::from(n_bits & 0x007f_ffff) << 40;
    let target = U256([0, 0, 0, mant]).shr(shift);
    if target >= MIN_TARGET && target <= MAX_TARGET && compress(&target) == n_bits {
        Some(target)
    } else {
        None
    }
}

/// Compresses a 256-bit unsigned integer into its canonical compact `n_bits` word, matching
/// `AsertSpec.lean::compress` for every [`U256`] (`compress(&U256::ZERO) == 0`).
pub fn compress(target: &U256) -> u32 {
    let mut padded = [0u8; 34];
    padded[..32].copy_from_slice(&target.to_be_bytes());
    // Index of the first non-zero byte, or 32.
    let mut i = 32;
    for j in (0..32).rev() {
        if padded[j] != 0 {
            i = j;
        }
    }
    if i == 32 {
        return 0;
    }
    let s = (32 - i) as u8;
    let [b0, b1, b2] = [padded[i], padded[i + 1], padded[i + 2]];
    if b0 < 0x80 {
        u32::from_be_bytes([s, b0, b1, b2])
    } else {
        u32::from_be_bytes([s + 1, 0, b0, b1])
    }
}

/// Computes `asert_next_target_u256` from `rfcs/specs/wave2-tier1-consensus.md` §3.3.1
/// steps 1 to 7, returning `None` when `anchor` is outside `[MIN_TARGET, MAX_TARGET]`.
pub fn asert_next_target(anchor: &U256, height_delta: u64, time_delta: i64) -> Option<U256> {
    if *anchor < MIN_TARGET || *anchor > MAX_TARGET {
        return None;
    }

    // Step 1: drift = time_delta - T * height_delta in signed >= 128-bit arithmetic.
    let drift = i128::from(time_delta) - TARGET_SPACING_SECS * i128::from(height_delta);

    // Step 2: Euclidean division by H = 172,800 so 0 <= r < H even when drift < 0.
    let q = drift.div_euclid(ASERT_HALF_LIFE_SECS);
    let r = drift.rem_euclid(ASERT_HALF_LIFE_SECS) as u128;

    // Step 3: frac = floor(r * 2^16 / H) in [0, 65,535].
    let frac = (r * ASERT_RADIX) / (ASERT_HALF_LIFE_SECS as u128);

    // Step 4: aserti3-2d cubic polynomial in [65,536, 131,071].
    let poly = ASERT_RADIX
        + ((195_766_423_245_049 * frac
            + 971_821_376 * frac * frac
            + 5_127 * frac * frac * frac
            + (1u128 << 47))
            >> 48);

    // Step 5: scaled = floor(anchor * poly / 2^16). Since anchor <= 2^252 and poly < 2^17,
    // anchor * poly < 2^269, so high < 2^13 and scaled < 2^253 fits in U256.
    let (high, low) = anchor.mul_wide(&U256([poly as u64, 0, 0, 0]));
    let mut scaled = low.shr(16);
    scaled.0[3] += high.0[0] << 48;

    // Steps 6 and 7: shift by q (saturating at MAX_TARGET before U256 can lose high bits)
    // and clamp into [MIN_TARGET, MAX_TARGET].
    let shifted = match u128::try_from(q) {
        Ok(pos_q) => match u8::try_from(pos_q) {
            Ok(shift) => {
                let (hi, lo) = scaled.mul_wide(&U256::ONE.shl(u32::from(shift)));
                if hi != U256::ZERO {
                    MAX_TARGET
                } else {
                    lo
                }
            }
            Err(_) => MAX_TARGET,
        },
        Err(_) => {
            let shift = u32::try_from(-q).unwrap_or(u32::MAX);
            scaled.shr(shift)
        }
    };
    Some(shifted.clamp(MIN_TARGET, MAX_TARGET))
}

/// Kani harnesses (Gate G3b). A harness is for every input unless its comment says "Bounded".
#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    /// Spec §3.3 `canonicalNBits`, written out per exponent instead of as a round trip.
    #[kani::proof]
    #[kani::unwind(36)]
    fn expand_accepts_exactly_canonical_n_bits() {
        let n_bits: u32 = kani::any();
        let exp = n_bits >> 24;
        let mant = n_bits & 0x00ff_ffff;
        let lost_bits = match exp {
            1 => 0xffff,
            2 => 0xff,
            _ => 0,
        };
        // Below 0x8000 a smaller exponent fits; from 0x80_0000 the sign bit is set.
        let canonical = (1..=32).contains(&exp)
            && (0x8000..0x80_0000).contains(&mant)
            && mant & lost_bits == 0
            && (exp < 32 || mant <= 0x10_0000);
        let target = expand(n_bits);
        assert_eq!(target.is_some(), canonical);
        if let Some(t) = target {
            // The target is `mant * 256^(exp - 3)`: byte `i` (0 = lowest) is mantissa byte
            // `i + 3 - exp`.
            let i: u32 = kani::any();
            kani::assume(i < 32);
            let byte = if i + 3 >= exp && i < exp {
                (mant >> (8 * (i + 3 - exp))) as u8
            } else {
                0
            };
            assert_eq!(t.to_be_bytes()[31 - i as usize], byte);
            assert_eq!(compress(&t), n_bits);
        }
    }

    #[kani::proof]
    #[kani::unwind(36)]
    fn compress_never_panics() {
        let _ = compress(&U256(kani::any()));
    }

    /// `CompressCanonicalStmt` of `AsertSpec.lean`: in range, `compress` gives the greatest
    /// canonical target that is not above its input. `expand` calls `compress`, so this also needs
    /// `expand_accepts_exactly_canonical_n_bits`.
    #[kani::proof]
    #[kani::unwind(36)]
    fn compress_is_the_greatest_canonical_target_not_above() {
        let target = U256(kani::any());
        kani::assume(target >= MIN_TARGET && target <= MAX_TARGET);
        let other: u32 = kani::any();
        assert!(match (expand(compress(&target)), expand(other)) {
            (Some(best), Some(other)) => best <= target && (other > target || other <= best),
            (Some(best), None) => best <= target,
            (None, _) => false,
        });
    }

    /// No panic or overflow for any anchor, height and time, and the result is always in range.
    #[kani::proof]
    #[kani::unwind(33)]
    fn asert_never_panics_and_stays_in_range() {
        let in_range = |t: &U256| *t >= MIN_TARGET && *t <= MAX_TARGET;
        let anchor = U256(kani::any());
        let next = asert_next_target(&anchor, kani::any(), kani::any());
        assert_eq!(next.is_some(), in_range(&anchor));
        if let Some(target) = next {
            assert!(in_range(&target));
        }
    }

    /// A parent exactly on schedule keeps the anchor. Bounded: heights below 2^32.
    #[kani::proof]
    #[kani::unwind(33)]
    fn asert_on_schedule_keeps_the_target() {
        let anchor = U256(kani::any());
        kani::assume(anchor >= MIN_TARGET && anchor <= MAX_TARGET);
        let height: u32 = kani::any();
        let next = asert_next_target(&anchor, u64::from(height), 120 * i64::from(height));
        assert_eq!(next, Some(anchor));
    }

    /// `n` half-lives late multiply the target by `2^n` and `n` early divide it, before clamping.
    ///
    /// Bounded: any anchor, but only the listed whole half-lives, where the cubic is exactly 1.
    /// For times in between, see `asert_between_half_lives_scales_and_rounds_down`.
    #[kani::proof]
    #[kani::unwind(33)]
    fn asert_whole_half_lives_are_shifts() {
        let anchor = U256(kani::any());
        kani::assume(anchor >= MIN_TARGET && anchor <= MAX_TARGET);
        for n in [1u32, 64, 251, 252, 255, 256, 1_000] {
            let late = if n >= 256 || anchor.shr(256 - n) != U256::ZERO {
                MAX_TARGET
            } else {
                anchor.shl(n).min(MAX_TARGET)
            };
            let next = asert_next_target(&anchor, 0, 172_800 * i64::from(n));
            assert_eq!(next, Some(late));
            let early = anchor.shr(n).max(MIN_TARGET);
            let next = asert_next_target(&anchor, 1_440 * u64::from(n), 0);
            assert_eq!(next, Some(early));
        }
    }

    /// The anchor and the factor that the next product must have (factor 0: it must be the shift),
    /// and the product that `any_product` gave, low limb first.
    static ANCHOR: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
    static FACTOR: AtomicU64 = AtomicU64::new(0);
    static PRODUCT: [AtomicU64; 5] = [const { AtomicU64::new(0) }; 5];

    /// Stands in for `mul_wide`, whose exact product is too hard for the solver here.
    ///
    /// The first call must be `anchor * factor`, and the answer is any number below `2^269`, so
    /// also the true product. The second must be a product by a power of two, which is a shift.
    /// `u256.rs` proves both kinds of product for `mul_wide` itself.
    fn any_product(x: &U256, y: &U256) -> (U256, U256) {
        let factor = FACTOR.swap(0, Relaxed);
        if factor != 0 {
            for i in 0..4 {
                assert!(x.0[i] == ANCHOR[i].load(Relaxed));
                assert!(y.0[i] == if i == 0 { factor } else { 0 });
            }
            let product: [u64; 5] = kani::any();
            kani::assume(product[4] < 1 << 13);
            for i in 0..5 {
                PRODUCT[i].store(product[i], Relaxed);
            }
            let [a, b, c, d, e] = product;
            return (U256([e, 0, 0, 0]), U256([a, b, c, d]));
        }
        let mut n = 0;
        for i in 0..4 {
            if y.0[i] != 0 {
                n = 64 * i as u32 + y.0[i].trailing_zeros();
            }
        }
        assert!(*y == U256::ONE.shl(n));
        (x.shr(256 - n), x.shl(n))
    }

    /// Between half-lives the target is `floor(floor(anchor * factor / 2^16) * 2^q)`, then clamped,
    /// where the drift is `q` half-lives and `r` seconds, and `r >= 0`.
    ///
    /// Bounded: any anchor, but only the listed drifts, because the cubic is too hard for the
    /// solver when the drift is free. The test `every_second_of_four_half_lives` runs it on every
    /// `r` instead. The factors were computed from spec §3.3.1 with Python integers. The positive
    /// `q` are shifts that `mul_wide_by_power_of_two_is_a_shift` covers.
    #[kani::proof]
    #[kani::unwind(33)]
    #[kani::stub(U256::mul_wide, any_product)]
    fn asert_between_half_lives_scales_and_rounds_down() {
        let anchor = U256(kani::any());
        kani::assume(anchor >= MIN_TARGET && anchor <= MAX_TARGET);
        for i in 0..4 {
            ANCHOR[i].store(anchor.0[i], Relaxed);
        }
        for (q, r, factor) in [
            (0, 3, 65_537),
            (0, 86_400, 92_674),
            (0, 172_799, 131_071),
            (-1, 172_799, 131_071), // one second early
            (-1, 57_600, 82_567),
            (-3, 115_200, 104_032),
            (-252, 12_345, 68_869),
            (1, 43_200, 77_938),
            (101, 115_200, 104_032),
            (229, 100_000, 97_872),
        ] {
            FACTOR.store(factor, Relaxed);
            // Late rows are 2^33 blocks after the anchor. Early rows have a time before the anchor.
            let height = if q < 0 { 0 } else { 1 << 33 };
            let time = 120 * height as i64 + q * 172_800 + r;
            let next = asert_next_target(&anchor, height, time);
            assert!(FACTOR.load(Relaxed) == 0, "the anchor was never scaled");
            let part =
                |i: usize| PRODUCT[i].load(Relaxed) >> 16 | PRODUCT[i + 1].load(Relaxed) << 48;
            let scaled = U256([part(0), part(1), part(2), part(3)]);
            let expected = if q < 0 {
                scaled.shr(-q as u32)
            } else if scaled.shr(256 - q as u32) == U256::ZERO {
                scaled.shl(q as u32)
            } else {
                MAX_TARGET
            };
            assert!(next == Some(expected.min(MAX_TARGET).max(MIN_TARGET)));
        }
    }
}

/// Expected values below are worked by hand from `rfcs/specs/wave2-tier1-consensus.md`
/// §§3.3 and 3.3.1 or taken from `AsertSpec.lean` / `vectors/asert_vectors.json` (each source
/// noted inline).
#[cfg(test)]
mod tests {
    use super::*;

    const M: u64 = u64::MAX;

    /// `2^n` constructed directly in limbs without calling `shl`.
    fn pow2(n: usize) -> U256 {
        let mut limbs = [0u64; 4];
        limbs[n / 64] = 1u64 << (n % 64);
        U256(limbs)
    }

    #[test]
    fn constants_match_spec() {
        // Source: spec §3.3 — MIN_TARGET = 1, MAX_TARGET = 2^252 (top byte 0x10).
        assert_eq!(MIN_TARGET, U256([1, 0, 0, 0]));
        assert_eq!(MAX_TARGET, pow2(252));
        let mut expected_be = [0u8; 32];
        expected_be[0] = 0x10;
        assert_eq!(MAX_TARGET.to_be_bytes(), expected_be);
    }

    #[test]
    fn compress_zero_and_above_max_target_match_lean_compress() {
        // Source: hand-worked from AsertSpec.lean `compress`:
        // - t = 0: s = 0, c = 0 < 2^23 -> 0 + 0 * 2^24 = 0.
        assert_eq!(compress(&U256::ZERO), 0);

        // - t = 2^252 + 1: s = 32, top 3 bytes = 0x10_0000 < 2^23 -> 0x2010_0000.
        assert_eq!(compress(&U256([1, 0, 0, 1 << 60])), 0x2010_0000);

        // - t = 2^252 + 2^232: s = 32, top 3 bytes = 0x10_0001 < 2^23 -> 0x2010_0001.
        assert_eq!(
            compress(&U256([0, 0, 0, (1 << 60) + (1 << 40)])),
            0x2010_0001
        );

        // - t = 2^255 - 1: s = 32, top 3 bytes = 0x7f_ffff < 2^23 -> 0x207f_ffff.
        assert_eq!(compress(&U256([M, M, M, (1 << 63) - 1])), 0x207f_ffff);

        // - t = 2^255: s = 32, c = 0x80_0000 >= 2^23 -> 0x8000 + 33 * 2^24 = 0x2100_8000.
        assert_eq!(compress(&pow2(255)), 0x2100_8000);

        // - t = 2^256 - 1 (U256::MAX): s = 32, c = 0xff_ffff >= 2^23 -> 0xffff + 33 * 2^24 = 0x2100_ffff.
        assert_eq!(compress(&U256::MAX), 0x2100_ffff);
    }

    #[test]
    fn nbits_exponents_1_to_4_and_32_boundaries() {
        // Source: hand-worked from spec §3.3 `expand` / `canonicalNBits` and AsertSpec.lean.

        // Exponent 0 (below minimum exponent 1): always rejected.
        assert_eq!(expand(0x0000_0000), None);
        assert_eq!(expand(0x0001_0000), None);
        assert_eq!(expand(0x007f_ffff), None);

        // Exponent 1: mant >> 16; canonical iff mant = 0xbb_0000 with 0x01 <= bb <= 0x7f.
        assert_eq!(expand(0x0100_0000), None); // mant == 0
        assert_eq!(expand(0x0100_ffff), None); // shifts down to 0 < MIN_TARGET
        assert_eq!(expand(0x0101_0000), Some(MIN_TARGET)); // MIN_NBITS = 0x0101_0000 <-> 1
        assert_eq!(compress(&MIN_TARGET), 0x0101_0000);
        assert_eq!(expand(0x0101_0001), None); // non-zero low bit lost on right shift
        assert_eq!(expand(0x0101_2345), None); // spec §3.3 explicit round-trip rejection example
        assert_eq!(expand(0x017f_0000), Some(U256([0x7f, 0, 0, 0])));
        assert_eq!(compress(&U256([0x7f, 0, 0, 0])), 0x017f_0000);
        assert_eq!(expand(0x017f_0001), None);
        assert_eq!(expand(0x0180_0000), None); // sign bit set (mant == 0x80_0000)
        assert_eq!(expand(0x0181_0000), None); // sign bit set with non-zero 23-bit part

        // Exponent 2: mant >> 8; canonical for targets in [0x80, 0x7fff] with low byte 0.
        assert_eq!(expand(0x0200_0000), None);
        assert_eq!(expand(0x0200_7f00), None); // non-minimal: 0x7f belongs in exp = 1
        assert_eq!(expand(0x0200_8000), Some(U256([0x80, 0, 0, 0]))); // sign-bit carry from 0x80
        assert_eq!(compress(&U256([0x80, 0, 0, 0])), 0x0200_8000);
        assert_eq!(expand(0x0200_8001), None); // lost low byte
        assert_eq!(expand(0x0200_ff00), Some(U256([0xff, 0, 0, 0])));
        assert_eq!(compress(&U256([0xff, 0, 0, 0])), 0x0200_ff00);
        assert_eq!(expand(0x0201_0000), Some(U256([0x0100, 0, 0, 0])));
        assert_eq!(compress(&U256([0x0100, 0, 0, 0])), 0x0201_0000);
        assert_eq!(expand(0x027f_ff00), Some(U256([0x7fff, 0, 0, 0])));
        assert_eq!(compress(&U256([0x7fff, 0, 0, 0])), 0x027f_ff00);
        assert_eq!(expand(0x027f_ff01), None);
        assert_eq!(expand(0x0280_0000), None); // sign bit set

        // Exponent 3: shift 0; canonical for targets in [0x8000, 0x7f_ffff].
        assert_eq!(expand(0x0300_0000), None);
        assert_eq!(expand(0x0300_7fff), None); // non-minimal: 0x7fff belongs in exp = 2
        assert_eq!(expand(0x0300_8000), Some(U256([0x8000, 0, 0, 0])));
        assert_eq!(compress(&U256([0x8000, 0, 0, 0])), 0x0300_8000);
        assert_eq!(expand(0x0312_3456), Some(U256([0x12_3456, 0, 0, 0]))); // 3 distinct mantissa bytes
        assert_eq!(compress(&U256([0x12_3456, 0, 0, 0])), 0x0312_3456);
        assert_eq!(expand(0x037f_ffff), Some(U256([0x7f_ffff, 0, 0, 0])));
        assert_eq!(compress(&U256([0x7f_ffff, 0, 0, 0])), 0x037f_ffff);
        assert_eq!(expand(0x0380_0000), None); // sign bit set

        // Exponent 4: mant << 8; canonical for [0x00_8000, 0x7f_ffff] << 8 = [0x80_0000, 0x7fff_ff00].
        assert_eq!(expand(0x0400_0000), None);
        assert_eq!(expand(0x0400_7fff), None); // non-minimal: 0x7f_ff00 belongs in exp = 3
        assert_eq!(expand(0x0400_8000), Some(U256([0x80_0000, 0, 0, 0])));
        assert_eq!(compress(&U256([0x80_0000, 0, 0, 0])), 0x0400_8000);
        // Truncation at s = 3 with b0 >= 0x80 drops the low byte (greatest canonical target <= t).
        assert_eq!(compress(&U256([0x80_00ff, 0, 0, 0])), 0x0400_8000);
        assert_eq!(compress(&U256([0xff_ffff, 0, 0, 0])), 0x0400_ffff);
        assert_eq!(expand(0x0400_ffff), Some(U256([0xff_ff00, 0, 0, 0])));
        assert_eq!(expand(0x0401_0000), Some(U256([0x0100_0000, 0, 0, 0])));
        assert_eq!(compress(&U256([0x1234_5678, 0, 0, 0])), 0x0412_3456);
        assert_eq!(expand(0x0412_3456), Some(U256([0x1234_5600, 0, 0, 0])));
        assert_eq!(expand(0x047f_ffff), Some(U256([0x7fff_ff00, 0, 0, 0])));
        assert_eq!(compress(&U256([0x7fff_ffff, 0, 0, 0])), 0x047f_ffff);
        assert_eq!(expand(0x0480_0000), None);
        // Next byte boundary enters exponent 5: 0x8000_0000 -> s = 4, b0 = 0x80 -> 0x0500_8000.
        assert_eq!(compress(&U256([0x8000_0000, 0, 0, 0])), 0x0500_8000);

        // Exponent 31 -> 32 transition and MAX_TARGET = 2^252 cap (spec §3.3).
        // 0x1f7f_ffff = (2^23 - 1) * 2^224 = 0x007f_ffff_0000_0000 * 2^192.
        assert_eq!(
            expand(0x1f7f_ffff),
            Some(U256([0, 0, 0, 0x007f_ffff_0000_0000]))
        );
        assert_eq!(expand(0x2000_0000), None);
        assert_eq!(expand(0x2000_7fff), None); // non-minimal: belongs in exp = 31
                                               // 2^247: s = 31, b0 = 0x80 -> exp = 32, mant = 0x00_8000.
        assert_eq!(compress(&pow2(247)), 0x2000_8000);
        assert_eq!(expand(0x2000_8000), Some(pow2(247)));
        // One step below MAX_NBITS: 0x200f_ffff -> 2^252 - 2^232; MAX_TARGET - 1 compresses to it.
        let max_below_cap = U256([0, 0, 0, 0x0fff_ff00_0000_0000]);
        assert_eq!(expand(0x200f_ffff), Some(max_below_cap));
        assert_eq!(compress(&U256([M, M, M, (1 << 60) - 1])), 0x200f_ffff);
        // Exact MAX_NBITS = 0x2010_0000 <-> MAX_TARGET = 2^252.
        assert_eq!(expand(0x2010_0000), Some(MAX_TARGET));
        assert_eq!(compress(&MAX_TARGET), 0x2010_0000);
        // Above MAX_TARGET at exp = 32 (spec §3.3 explicit rejected examples).
        assert_eq!(expand(0x2010_0001), None);
        assert_eq!(expand(0x207f_ffff), None);
        assert_eq!(expand(0x2080_0000), None);
        assert_eq!(expand(0x2090_0000), None);

        // Exponent >= 33: rejected even when mantissa is canonical-shaped.
        assert_eq!(expand(0x2100_8000), None);
        assert_eq!(expand(0x2101_0000), None);
        assert_eq!(expand(0xff01_0000), None);
        assert_eq!(expand(u32::MAX), None);
    }

    #[test]
    fn asert_rejects_out_of_range_anchors_and_accepts_bounds() {
        // Source: hand-worked from spec §3.3.1 input domain anchor in [1, 2^252].
        assert_eq!(asert_next_target(&U256::ZERO, 0, 0), None);
        assert_eq!(asert_next_target(&MIN_TARGET, 0, 0), Some(MIN_TARGET));
        assert_eq!(asert_next_target(&MAX_TARGET, 0, 0), Some(MAX_TARGET));
        assert_eq!(asert_next_target(&U256([1, 0, 0, 1 << 60]), 0, 0), None);
        assert_eq!(asert_next_target(&pow2(253), 0, 0), None);
        assert_eq!(asert_next_target(&U256::MAX, 0, 0), None);
    }

    #[test]
    fn asert_spec_hand_check_anchors_and_exact_half_lives() {
        // Source: spec §3.3.1 explicit hand-check anchors:
        // (2^200, height_delta = 5, time_delta = 600 +- 3H) -> 2^203 / 2^197,
        // on schedule (height_delta = 5, time_delta = 600) -> 2^200,
        // and (2^252, 0, H) -> 2^252 (clamped).
        let anchor = pow2(200);
        assert_eq!(asert_next_target(&anchor, 5, 600), Some(pow2(200)));
        assert_eq!(
            asert_next_target(&anchor, 5, 600 + 3 * 172_800),
            Some(pow2(203))
        );
        assert_eq!(
            asert_next_target(&anchor, 5, 600 - 3 * 172_800),
            Some(pow2(197))
        );
        assert_eq!(asert_next_target(&MAX_TARGET, 0, 172_800), Some(MAX_TARGET));
    }

    #[test]
    fn asert_polynomial_rounding_and_negative_drift_boundaries() {
        // Source: hand-worked from spec §3.3.1 steps 1..6 with anchor = 2^64 so scaled = 2^48 * poly.
        let anchor = pow2(64);

        // r = 2 (drift = +2 at height_delta = 1, time_delta = 122):
        // frac = floor(2 * 65536 / 172800) = 0 -> poly(0) = 65536 -> 2^64.
        assert_eq!(asert_next_target(&anchor, 1, 122), Some(anchor));

        // r = 3 (drift = +3 at height_delta = 1, time_delta = 123):
        // frac = floor(3 * 65536 / 172800) = 1.
        // num = 195_766_423_245_049 + 971_821_376 + 5_127 + 2^47 = 336_504_883_426_880.
        // floor(num / 2^48) = 1 (needs the +2^47 rounding bias!) -> poly(1) = 65537.
        // scaled = 2^64 + 2^48.
        assert_eq!(
            asert_next_target(&anchor, 1, 123),
            Some(U256([1 << 48, 1, 0, 0]))
        );

        // Midpoint r = 86_400 = H / 2 -> frac = 32_768 = 2^15.
        // num = 195_766_423_245_049*2^15 + 971_821_376*2^30 + 5_127*2^45 + 2^47
        //     = 7_638_890_544_753_878_528 = 27_138 * 2^48 + 222_626_750_096_896.
        // poly(32_768) = 65_536 + 27_138 = 92_674 (0x16a02) -> 2^64 + 27_138 * 2^48.
        assert_eq!(
            asert_next_target(&anchor, 0, 86_400),
            Some(U256([27_138 << 48, 1, 0, 0]))
        );

        // r = 172_799 = H - 1 -> frac = 65_535 -> poly(65_535) = 131_071 (spec §3.3.1) = 2^17 - 1.
        // scaled = 2^65 - 2^48.
        assert_eq!(
            asert_next_target(&anchor, 0, 172_799),
            Some(U256([0xffff_0000_0000_0000, 1, 0, 0]))
        );
        // Exact +H: q = 1, r = 0 -> 2^65.
        assert_eq!(
            asert_next_target(&anchor, 0, 172_800),
            Some(U256([0, 2, 0, 0]))
        );
        // +H + 3: q = 1, r = 3, frac = 1, poly = 65_537 -> (2^64 + 2^48) * 2 = 2^65 + 2^49.
        assert_eq!(
            asert_next_target(&anchor, 0, 172_803),
            Some(U256([1 << 49, 2, 0, 0]))
        );

        // Negative drift = -1 (height_delta = 1, time_delta = 119):
        // Euclidean: q = -1, r = 172_799, frac = 65_535, poly = 131_071.
        // scaled = 2^65 - 2^48, shifted = (2^65 - 2^48) >> 1 = 2^64 - 2^47.
        assert_eq!(
            asert_next_target(&anchor, 1, 119),
            Some(U256([0xffff_8000_0000_0000, 0, 0, 0]))
        );
        // Negative drift = -172_797 = -H + 3: q = -1, r = 3, poly = 65_537 -> (2^64 + 2^48) >> 1 = 2^63 + 2^47.
        assert_eq!(
            asert_next_target(&anchor, 0, -172_797),
            Some(U256([(1 << 63) + (1 << 47), 0, 0, 0]))
        );
        // Exact -H: q = -1, r = 0 -> 2^63.
        assert_eq!(
            asert_next_target(&anchor, 0, -172_800),
            Some(U256([1 << 63, 0, 0, 0]))
        );
        // -H - 1: q = -2, r = 172_799, poly = 131_071 -> (2^65 - 2^48) >> 2 = 2^63 - 2^46.
        assert_eq!(
            asert_next_target(&anchor, 0, -172_801),
            Some(U256([(1 << 63) - (1 << 46), 0, 0, 0]))
        );
    }

    #[test]
    fn asert_floors_before_positive_shift_and_uses_wide_multiply() {
        // Source: hand-worked from spec §3.3.1 steps 5 and 6.
        // 1. Floor-before-shift order: anchor = 1, q = 4, r = 86_400 (time_delta = 4*172_800 + 86_400 = 777_600).
        // poly(32_768) = 92_674. Step 5 gives scaled = floor(1 * 92_674 / 65_536) = 1, then step 6
        // shifts left by 4 -> 16. Shifting before flooring would give floor(92_674 / 4096) = 22.
        assert_eq!(
            asert_next_target(&MIN_TARGET, 0, 777_600),
            Some(U256([16, 0, 0, 0]))
        );

        // 2. Wide 269-bit product: anchor = MAX_TARGET = 2^252, drift = -1 (q = -1, r = 172_799, poly = 131_071).
        // anchor * poly = 2^252 * (2^17 - 1) = 2^269 - 2^252 (overflows 256 bits).
        // scaled = 2^253 - 2^236 (> MAX_TARGET before shift!), then q = -1 shifts right by 1
        // to 2^252 - 2^235 = (2^60 - 2^43) * 2^192 = 0x0fff_f800_0000_0000 in limb 3.
        // Also matches Lean vector {"anchor":"0x1000...","height_delta":1440,"time_delta":172799}.
        assert_eq!(
            asert_next_target(&MAX_TARGET, 0, -1),
            Some(U256([0, 0, 0, 0x0fff_f800_0000_0000]))
        );
    }

    #[test]
    fn asert_clamps_saturation_and_wide_q_traps() {
        // Source: hand-worked from spec §3.3.1 steps 1, 6 and 7.

        // Lower clamp [MIN_TARGET = 1] on each side:
        // - shifted = 2 (unclamped): anchor = 4, q = -1 -> 2.
        assert_eq!(
            asert_next_target(&U256([4, 0, 0, 0]), 0, -172_800),
            Some(U256([2, 0, 0, 0]))
        );
        // - MAX_TARGET >> 251 = 2 (unclamped); MAX_TARGET >> 252 = 1 (exact MIN_TARGET);
        //   MAX_TARGET >> 253 = 0 -> clamped to 1.
        assert_eq!(
            asert_next_target(&MAX_TARGET, 0, -251 * 172_800),
            Some(U256([2, 0, 0, 0]))
        );
        assert_eq!(
            asert_next_target(&MAX_TARGET, 0, -252 * 172_800),
            Some(MIN_TARGET)
        );
        assert_eq!(
            asert_next_target(&MAX_TARGET, 0, -253 * 172_800),
            Some(MIN_TARGET)
        );
        assert_eq!(
            asert_next_target(&MIN_TARGET, 0, -172_800),
            Some(MIN_TARGET)
        );

        // Upper clamp [MAX_TARGET = 2^252] and left-shift saturation on each side:
        // - 1 << 251 = 2^251 (unclamped); 1 << 252 = 2^252 (exact MAX_TARGET);
        //   1 << 253 = 2^253 (< 2^256, clamped to MAX_TARGET);
        //   1 << 255 = 2^255 (< 2^256, clamped to MAX_TARGET);
        //   1 << 256 = 2^256 (U256::shl would wrap to 0; must saturate to MAX_TARGET).
        assert_eq!(
            asert_next_target(&MIN_TARGET, 0, 251 * 172_800),
            Some(pow2(251))
        );
        assert_eq!(
            asert_next_target(&MIN_TARGET, 0, 252 * 172_800),
            Some(MAX_TARGET)
        );
        assert_eq!(
            asert_next_target(&MIN_TARGET, 0, 253 * 172_800),
            Some(MAX_TARGET)
        );
        assert_eq!(
            asert_next_target(&MIN_TARGET, 0, 255 * 172_800),
            Some(MAX_TARGET)
        );
        assert_eq!(
            asert_next_target(&MIN_TARGET, 0, 256 * 172_800),
            Some(MAX_TARGET)
        );
        // q = 0 with scaled > MAX_TARGET: anchor = MAX_TARGET, r = 3 -> scaled = 2^252 + 2^236 -> clamped.
        assert_eq!(asert_next_target(&MAX_TARGET, 0, 3), Some(MAX_TARGET));
        // 0 < q < 256 where scaled * 2^q = 2^256 (low 256 bits are all zero!):
        // anchor = MAX_TARGET = 2^252, q = 4 -> 2^256 -> must saturate to MAX_TARGET, not wrap to 0 -> 1.
        assert_eq!(
            asert_next_target(&MAX_TARGET, 0, 4 * 172_800),
            Some(MAX_TARGET)
        );

        // Non-truncation of q past u32:
        // - q = +2^32 (time_delta = 172_800 * 2^32 = 742_170_348_748_800): (q as u32) == 0 would
        //   falsely return anchor = 1 instead of MAX_TARGET.
        assert_eq!(
            asert_next_target(&MIN_TARGET, 0, 172_800 * (1i64 << 32)),
            Some(MAX_TARGET)
        );
        // - q = -2^32 (height_delta = 1_440 * 2^32 = 6_184_752_906_240, time_delta = 0, since
        //   120 * 1_440 = 172_800): ((-q) as u32) == 0 would falsely return MAX_TARGET instead of 1.
        assert_eq!(
            asert_next_target(&MAX_TARGET, 1_440 * (1u64 << 32), 0),
            Some(MIN_TARGET)
        );

        // i64 multiplication overflow trap (spec §3.3.1 step 1: height_delta = floor(i64::MAX / 120) + 1):
        // 120 * 76_861_433_640_456_466 = 9_223_372_036_854_775_920 > i64::MAX; 64-bit signed multiply
        // would wrap negative and invert drift positive.
        assert_eq!(
            asert_next_target(&MAX_TARGET, 76_861_433_640_456_466, 0),
            Some(MIN_TARGET)
        );

        // Full-domain extremes must never panic or overflow in debug or release.
        assert_eq!(
            asert_next_target(&MIN_TARGET, 0, i64::MAX),
            Some(MAX_TARGET)
        );
        assert_eq!(
            asert_next_target(&MAX_TARGET, u64::MAX, i64::MIN),
            Some(MIN_TARGET)
        );
    }

    /// Every drift from two half-lives early up to two late, second by second.
    ///
    /// The factor depends only on the seconds into the half-life, so this runs the cubic on every
    /// input it can get. With the anchor `2^64`, no bit of the factor is shifted out.
    #[test]
    fn every_second_of_four_half_lives() {
        let anchor = pow2(64);
        for q in -2i64..2 {
            for r in 0..172_800i64 {
                // The cubic of spec §3.3.1 in u64, in Horner form: its largest sum is below 2^64.
                let f = r as u64 * 65_536 / 172_800;
                let sum = ((5_127 * f + 971_821_376) * f + 195_766_423_245_049) * f + (1 << 47);
                let factor = 65_536 + (sum >> 48);
                let expected = U256([factor << (48 + q), factor >> (16 - q), 0, 0]);
                // Two half-lives early is 2,880 blocks ahead of the clock.
                let next = asert_next_target(&anchor, 2_880, (q + 2) * 172_800 + r);
                assert_eq!(next, Some(expected), "q = {q}, r = {r}");
                // The cubic stands for 2^(r / H). The two differ by less than 0.02%.
                let ideal = 65_536.0 * (r as f64 / 172_800.0).exp2();
                assert!((factor as f64 / ideal - 1.0).abs() < 2e-4, "r = {r}");
            }
        }
    }
}
