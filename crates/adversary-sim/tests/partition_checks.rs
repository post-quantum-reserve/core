//! Independent exact-integer and `fractions.Fraction` arithmetic checks for the
//! A2 network-split and single-side hashrate-drop model
//! (`crates/adversary-sim/src/a2_partition.rs`) cited by `ARCHITECTURE.md` §2
//! and `crates/adversary-sim/README.md`.
//!
//! Every expected value in this file was derived independently outside Rust from
//! the prose specifications in `rfcs/specs/wave2-tier1-consensus.md` §3.3 /
//! §3.3.1 and the documented model rules in `a2_partition.rs`, using exact
//! Python integers and `fractions.Fraction` (never the crate's own output):
//!
//! ```python
//! # Short independent reference model (exact int + fractions.Fraction):
//! from fractions import Fraction
//! T, H, RADIX, U256_MAX = 120, 172_800, 65_536, (1 << 256) - 1
//!
//! def poly_q16(f: int) -> int:
//!     t = 195_766_423_245_049*f + 971_821_376*f*f + 5_127*f*f*f + (1 << 47)
//!     return RADIX + (t >> 48)
//!
//! def next_target(anchor: int, hd: int, td: int, lo: int, hi: int) -> int:
//!     q, rem = divmod(td - T * hd, H)          # Euclidean: 0 <= rem < H
//!     p = poly_q16((rem * RADIX) // H)
//!     scaled = U256_MAX if ((anchor * p) >> 272) else ((anchor * p) >> 16)
//!     sh = ((0 if scaled == 0 else U256_MAX) if q >= 256 else min(U256_MAX, scaled << q)) \
//!          if q >= 0 else (0 if -q >= 256 else (scaled >> -q))
//!     return min(hi, max(lo, sh))
//!
//! def round_ties_away(x: Fraction) -> int:
//!     q, r = divmod(abs(x).numerator, abs(x).denominator)
//!     v = q + (1 if 2 * r >= abs(x).denominator else 0)
//!     return v if x >= 0 else -v
//!
//! def asert_fork(frac: Fraction, dur: Fraction):
//!     anc, lo, hi, t, h, tgt, w, rec = 1<<224, 1<<64, 1<<252, Fraction(0), 0, 1<<224, Fraction(0), None
//!     for _ in range(50_000):
//!         dr = Fraction(anc, tgt)
//!         dt = Fraction(T) * dr / frac
//!         if t + dt > dur: break
//!         if rec is None and dt <= 132: rec = t / 3600
//!         t += dt; h += 1; w += dr
//!         tgt = next_target(anc, h, round_ties_away(t), lo, hi)
//!     return h, w, rec
//! ```
//!
//! ### Exact Window-Boundary Rounding Case (Rule 2)
//!
//! Where a block lands exact-to-the-second on the end of the 7-day (`604,800 s`)
//! window, IEEE-754 `f64` rounding of non-dyadic block intervals can decide
//! whether `sim_time <= 604_800.0` counts that final block:
//! - Named example: `simulate_epoch_2016_liveness(_, 2_016, 10)` (`10%` drop,
//!   `remaining_frac = 9/10`, `k = 2,016`). In exact rational arithmetic, each
//!   block in epoch 1 takes `120 / (9/10) = 400/3 s`, taking `2,016 * 400/3 =
//!   268,800 s`; the retarget factor is `241,920 / 268,800 = 9/10`, so epoch-2
//!   blocks take `120 s` each, and block `2,016 + (604,800 - 268,800)/120 =
//!   4,816` lands at exact `sim_time = 604,800 s`. Because `400.0 / 3.0` rounds
//!   up by `+1/3 * 2^-45 s` in binary64, the 2,016-step running sum drifts
//!   slightly above `268,800.0`, pushing block `4,816` past `604,800.0` so
//!   `f64` counts `4,815` instead of `4,816` (the same happens at `drop_pct = 30,
//!   k = 2,016`, where `dt = 1,200/7 s` lands block `4,176` at exact `604,800 s`
//!   while `f64` counts `4,175`).
//! - Extra off-matrix test cases (`(k = 500, drop = 25%)`, `(k = 1_649, drop = 50%)`,
//!   `(k = 1_650, drop = 50%)`, `(k = 1_800, drop = 50%)`, and
//!   `(k = 2_016, drop = 84%)`) are chosen strictly away from the `604,800 s`
//!   window boundary so block counts do not depend on boundary rounding.
//! - Ten pinned rows do land exactly on `604,800 s`, because the job asks for them:
//!   the four `drop = 0%` rows and `k = 1,008` and `2,016` at 40, 50 and 60%. Nine sum
//!   to exactly `604_800.0` in binary64. `(k = 1,008, drop = 60%)` sums to `1.27e-8 s`
//!   less, so it still counts block `2,772`; an error of the other sign would drop it.

#![forbid(unsafe_code)]

use core::cmp::Ordering;

use adversary_sim::a2_partition::{
    asert_next_target_u256, asert_poly_q16, run_a2_liveness_matrix, run_a2_rejoin_matrix,
    simulate_asert_liveness, simulate_epoch_2016_liveness, simulate_two_sided_partition_rejoin,
    PartitionRejoinRow, SingleSideLivenessRow, ASERT_HALF_LIFE_SECS, TARGET_SPACING_SECS, U256,
};

/// Stated relative tolerance for all finite floating-point checks (`<= 1e-9`).
const REL_TOL: f64 = 1e-12;

const EXPECTED_ASERT_LABEL: &str = "ASERT-2d (256-bit, T=120s, H=48h)";

#[derive(Clone, Copy)]
struct ExpectedRejoinCase {
    maj_pct: u32,
    min_pct: u32,
    hours: u32,
    maj_blocks: usize,
    min_blocks: usize,
    maj_work: f64,
    min_work: f64,
    reorg_depth: usize,
    maj_wins: bool,
}

fn assert_rel_close(actual: f64, expected: f64, ctx: &str) {
    assert!(
        expected.is_finite(),
        "{ctx}: expected value must be finite in assert_rel_close, got {expected}"
    );
    assert!(
        actual.is_finite(),
        "{ctx}: expected finite {expected:.17e}, got {actual}"
    );
    if expected == 0.0 {
        assert!(
            actual == 0.0 && !actual.is_sign_negative(),
            "{ctx}: expected +0.0, got {actual:.17e}"
        );
    } else {
        let rel_err = (actual - expected).abs() / expected.abs();
        assert!(
            rel_err <= REL_TOL,
            "{ctx}: actual={actual:.17e}, expected={expected:.17e}, rel_err={rel_err:.3e} > {REL_TOL:.1e}"
        );
    }
}

fn assert_pos_inf(actual: f64, ctx: &str) {
    assert!(
        actual.is_infinite() && actual.is_sign_positive(),
        "{ctx}: expected +inf, got {actual}"
    );
}

fn assert_liveness_row(
    row: &SingleSideLivenessRow,
    ctx: &str,
    expected_alg: &str,
    expected_drop_pct: u32,
    expected_initial_stall_secs: f64,
    expected_blocks_7d: usize,
    expected_recovery_hours: f64,
) {
    assert_eq!(row.algorithm, expected_alg, "{ctx}: algorithm");
    assert_eq!(row.drop_pct, expected_drop_pct, "{ctx}: drop_pct");
    if expected_initial_stall_secs.is_infinite() {
        assert_pos_inf(
            row.initial_stall_block_secs,
            &format!("{ctx}: initial_stall_block_secs"),
        );
    } else {
        assert_rel_close(
            row.initial_stall_block_secs,
            expected_initial_stall_secs,
            &format!("{ctx}: initial_stall_block_secs"),
        );
    }
    assert_eq!(
        row.blocks_produced_in_7_days, expected_blocks_7d,
        "{ctx}: blocks_produced_in_7_days"
    );
    if expected_recovery_hours.is_infinite() {
        assert_pos_inf(
            row.hours_to_within_10pct_of_target,
            &format!("{ctx}: hours_to_within_10pct_of_target"),
        );
    } else {
        assert_rel_close(
            row.hours_to_within_10pct_of_target,
            expected_recovery_hours,
            &format!("{ctx}: hours_to_within_10pct_of_target"),
        );
    }
}

fn assert_rejoin_row(row: &PartitionRejoinRow, ctx: &str, exp: ExpectedRejoinCase) {
    assert_eq!(row.majority_pct, exp.maj_pct, "{ctx}: majority_pct");
    assert_eq!(row.minority_pct, exp.min_pct, "{ctx}: minority_pct");
    assert_eq!(row.partition_hours, exp.hours, "{ctx}: partition_hours");
    assert_eq!(
        row.majority_blocks, exp.maj_blocks,
        "{ctx}: majority_blocks"
    );
    assert_eq!(
        row.minority_blocks, exp.min_blocks,
        "{ctx}: minority_blocks"
    );
    assert_rel_close(
        row.majority_work_units,
        exp.maj_work,
        &format!("{ctx}: majority_work_units"),
    );
    assert_rel_close(
        row.minority_work_units,
        exp.min_work,
        &format!("{ctx}: minority_work_units"),
    );
    assert_eq!(
        row.minority_reorg_depth, exp.reorg_depth,
        "{ctx}: minority_reorg_depth"
    );
    assert_eq!(
        row.majority_wins_heaviest_work, exp.maj_wins,
        "{ctx}: majority_wins_heaviest_work"
    );
}

#[test]
fn constants_and_u256_pow2_and_cmp_single_limb_edges() {
    // Spec constants from wave2-tier1-consensus.md §3.3.1: T = 120 s, H = 172,800 s (2 days).
    assert_eq!(TARGET_SPACING_SECS, 120);
    assert_eq!(ASERT_HALF_LIFE_SECS, 172_800);
    assert_eq!(U256::ZERO, U256([0, 0, 0, 0]));
    assert_eq!(U256::MAX, U256([u64::MAX, u64::MAX, u64::MAX, u64::MAX]));

    // Hand arithmetic for 2^exp across every 64-bit little-endian limb boundary.
    assert_eq!(U256::pow2(0), U256([1, 0, 0, 0]));
    assert_eq!(U256::pow2(1), U256([2, 0, 0, 0]));
    assert_eq!(U256::pow2(63), U256([1u64 << 63, 0, 0, 0]));
    assert_eq!(U256::pow2(64), U256([0, 1, 0, 0]));
    assert_eq!(U256::pow2(65), U256([0, 2, 0, 0]));
    assert_eq!(U256::pow2(127), U256([0, 1u64 << 63, 0, 0]));
    assert_eq!(U256::pow2(128), U256([0, 0, 1, 0]));
    assert_eq!(U256::pow2(129), U256([0, 0, 2, 0]));
    assert_eq!(U256::pow2(191), U256([0, 0, 1u64 << 63, 0]));
    assert_eq!(U256::pow2(192), U256([0, 0, 0, 1]));
    assert_eq!(U256::pow2(193), U256([0, 0, 0, 2]));
    assert_eq!(U256::pow2(255), U256([0, 0, 0, 1u64 << 63]));

    // Equal comparisons.
    let base = U256([10, 20, 30, 40]);
    assert_eq!(U256::ZERO.cmp_val(&U256::ZERO), Ordering::Equal);
    assert_eq!(U256::MAX.cmp_val(&U256::MAX), Ordering::Equal);
    assert_eq!(base.cmp_val(&base), Ordering::Equal);

    // Comparison when only one limb differs (limbs 0, 1, 2, and 3 individually).
    let diff_l0 = U256([11, 20, 30, 40]);
    let diff_l1 = U256([10, 21, 30, 40]);
    let diff_l2 = U256([10, 20, 31, 40]);
    let diff_l3 = U256([10, 20, 30, 41]);
    for higher in [diff_l0, diff_l1, diff_l2, diff_l3] {
        assert_eq!(base.cmp_val(&higher), Ordering::Less);
        assert_eq!(higher.cmp_val(&base), Ordering::Greater);
    }

    // Higher-significance limb must dominate opposite differences in all lower limbs.
    assert_eq!(
        U256([u64::MAX, u64::MAX, u64::MAX, 0]).cmp_val(&U256([0, 0, 0, 1])),
        Ordering::Less
    );
    assert_eq!(
        U256([u64::MAX, u64::MAX, 0, 7]).cmp_val(&U256([0, 0, 1, 7])),
        Ordering::Less
    );
    assert_eq!(
        U256([u64::MAX, 0, 9, 7]).cmp_val(&U256([0, 1, 9, 7])),
        Ordering::Less
    );
}

#[test]
fn u256_shift_helpers_at_limb_edges_and_saturation() {
    // Source: hand / Python exact integer bit shifts on 256-bit unsigned integers.
    let one = U256([1, 0, 0, 0]);

    // Zero stays zero for every shift width, including >= 256.
    for bits in [0, 1, 63, 64, 65, 128, 192, 255, 256, 257, u32::MAX] {
        assert_eq!(U256::ZERO.saturating_shl(bits), U256::ZERO, "0 << {bits}");
        assert_eq!(U256::ZERO.shr_bits(bits), U256::ZERO, "0 >> {bits}");
    }

    // Powers-of-two shifts of `1` across 0, 1, 63, 64, 65, 255, and saturation at 256.
    for bits in [0u32, 1, 63, 64, 65, 127, 128, 129, 191, 192, 193, 255] {
        assert_eq!(one.saturating_shl(bits), U256::pow2(bits), "1 << {bits}");
        assert_eq!(U256::pow2(bits).shr_bits(bits), one, "2^{bits} >> {bits}");
        assert_eq!(
            U256::pow2(bits).shr_bits(bits + 1),
            U256::ZERO,
            "2^{bits} >> {}",
            bits + 1
        );
    }
    assert_eq!(one.saturating_shl(256), U256::MAX);
    assert_eq!(one.saturating_shl(257), U256::MAX);
    assert_eq!(one.saturating_shl(u32::MAX), U256::MAX);
    assert_eq!(U256::MAX.shr_bits(255), one);
    assert_eq!(
        U256([u64::MAX, u64::MAX, u64::MAX, (1u64 << 63) - 1]).shr_bits(255),
        U256::ZERO
    );
    assert_eq!(U256::MAX.shr_bits(256), U256::ZERO);
    assert_eq!(U256::MAX.shr_bits(257), U256::ZERO);
    assert_eq!(U256::MAX.shr_bits(u32::MAX), U256::ZERO);

    // Multi-limb distinct pattern carrying bits across every limb boundary:
    // sample = 0x0001_0203_0405_0607_1357_9bdf_2468_ace0_fedc_ba98_7654_3210_0123_4567_89ab_cdef
    let sample = U256([
        0x0123_4567_89ab_cdef,
        0xfedc_ba98_7654_3210,
        0x1357_9bdf_2468_ace0,
        0x0001_0203_0405_0607,
    ]);
    assert_eq!(sample.saturating_shl(0), sample);
    assert_eq!(
        sample.saturating_shl(1),
        U256([
            0x0246_8acf_1357_9bde,
            0xfdb9_7530_eca8_6420,
            0x26af_37be_48d1_59c1,
            0x0002_0406_080a_0c0e,
        ])
    );
    assert_eq!(
        sample.saturating_shl(15),
        U256([
            0xa2b3_c4d5_e6f7_8000,
            0x5d4c_3b2a_1908_0091,
            0xcdef_9234_5670_7f6e,
            0x8101_8202_8303_89ab,
        ])
    );
    // At shift 16, top bit of sample (bit 240) moves to bit 256 -> saturates to MAX;
    // clearing bit 48 of limb 3 (leaving 0x0000_0203_0405_0607) makes shift 16 just fit.
    assert_eq!(sample.saturating_shl(16), U256::MAX);
    assert_eq!(
        U256([sample.0[0], sample.0[1], sample.0[2], 0x0000_0203_0405_0607,]).saturating_shl(16),
        U256([
            0x4567_89ab_cdef_0000,
            0xba98_7654_3210_0123,
            0x9bdf_2468_ace0_fedc,
            0x0203_0405_0607_1357,
        ])
    );

    // Right shifts of `sample` across 0, 1, 63, 64, 65, 128, 192, 255, 256.
    assert_eq!(sample.shr_bits(0), sample);
    assert_eq!(
        sample.shr_bits(1),
        U256([
            0x0091_a2b3_c4d5_e6f7,
            0x7f6e_5d4c_3b2a_1908,
            0x89ab_cdef_9234_5670,
            0x0000_8101_8202_8303,
        ])
    );
    assert_eq!(
        sample.shr_bits(63),
        U256([
            0xfdb9_7530_eca8_6420,
            0x26af_37be_48d1_59c1,
            0x0002_0406_080a_0c0e,
            0,
        ])
    );
    assert_eq!(
        sample.shr_bits(64),
        U256([
            0xfedc_ba98_7654_3210,
            0x1357_9bdf_2468_ace0,
            0x0001_0203_0405_0607,
            0,
        ])
    );
    assert_eq!(
        sample.shr_bits(65),
        U256([
            0x7f6e_5d4c_3b2a_1908,
            0x89ab_cdef_9234_5670,
            0x0000_8101_8202_8303,
            0,
        ])
    );
    assert_eq!(
        sample.shr_bits(128),
        U256([0x1357_9bdf_2468_ace0, 0x0001_0203_0405_0607, 0, 0])
    );
    assert_eq!(sample.shr_bits(192), U256([0x0001_0203_0405_0607, 0, 0, 0]));
    assert_eq!(sample.shr_bits(255), U256::ZERO);
    assert_eq!(sample.shr_bits(256), U256::ZERO);

    // Non-saturating cross-limb left shifts at 63, 64, 65, 129, 191, 192, 193, 199
    // and exact saturation at 200 on low1 = 0x0123_4567_89ab_cdef (top set bit at index 56).
    let low2 = U256([0x0123_4567_89ab_cdef, 0x7edc_ba98_7654_3210, 0, 0]);
    assert_eq!(
        low2.saturating_shl(63),
        U256([
            0x8000_0000_0000_0000,
            0x0091_a2b3_c4d5_e6f7,
            0x3f6e_5d4c_3b2a_1908,
            0,
        ])
    );
    assert_eq!(
        low2.saturating_shl(64),
        U256([0, 0x0123_4567_89ab_cdef, 0x7edc_ba98_7654_3210, 0])
    );
    assert_eq!(
        low2.saturating_shl(65),
        U256([0, 0x0246_8acf_1357_9bde, 0xfdb9_7530_eca8_6420, 0])
    );
    assert_eq!(
        low2.saturating_shl(129),
        U256([0, 0, 0x0246_8acf_1357_9bde, 0xfdb9_7530_eca8_6420])
    );
    assert_eq!(low2.saturating_shl(130), U256::MAX);

    let low1 = U256([0x0123_4567_89ab_cdef, 0, 0, 0]);
    assert_eq!(
        low1.saturating_shl(191),
        U256([0, 0, 0x8000_0000_0000_0000, 0x0091_a2b3_c4d5_e6f7])
    );
    assert_eq!(
        low1.saturating_shl(192),
        U256([0, 0, 0, 0x0123_4567_89ab_cdef])
    );
    assert_eq!(
        low1.saturating_shl(193),
        U256([0, 0, 0, 0x0246_8acf_1357_9bde])
    );
    assert_eq!(
        low1.saturating_shl(199),
        U256([0, 0, 0, 0x91a2_b3c4_d5e6_f780])
    );
    assert_eq!(low1.saturating_shl(200), U256::MAX);

    // Exact saturation boundaries for word_shift >= 0 and bit_shift >= 0:
    // (2^255 - 1) << 1 = 2^256 - 2 fits; 2^255 << 1 = 2^256 saturates.
    assert_eq!(
        U256([u64::MAX, u64::MAX, u64::MAX, (1u64 << 63) - 1]).saturating_shl(1),
        U256([u64::MAX - 1, u64::MAX, u64::MAX, u64::MAX])
    );
    assert_eq!(U256([0, 0, 0, 1u64 << 63]).saturating_shl(1), U256::MAX);
    // (2^193 - 1) << 63 = 2^256 - 2^63 fits; 2^193 << 63 = 2^256 saturates.
    assert_eq!(
        U256([u64::MAX, u64::MAX, u64::MAX, 1]).saturating_shl(63),
        U256([1u64 << 63, u64::MAX, u64::MAX, u64::MAX])
    );
    assert_eq!(U256([0, 0, 0, 2]).saturating_shl(63), U256::MAX);
    // Word-aligned 64-bit shift: top limb 0 fits, top limb 1 saturates.
    assert_eq!(
        U256([u64::MAX, u64::MAX, u64::MAX, 0]).saturating_shl(64),
        U256([0, u64::MAX, u64::MAX, u64::MAX])
    );
    assert_eq!(U256([0, 0, 0, 1]).saturating_shl(64), U256::MAX);
    // Shift 65: limb 2 < 2^63 with limb 3 == 0 fits; limb 2 == 2^63 saturates.
    assert_eq!(
        U256([u64::MAX, u64::MAX, (1u64 << 63) - 1, 0]).saturating_shl(65),
        U256([0, u64::MAX - 1, u64::MAX, u64::MAX])
    );
    assert_eq!(U256([0, 0, 1u64 << 63, 0]).saturating_shl(65), U256::MAX);
}

#[test]
fn u256_mul_u64_shr16_sat_and_to_f64_edges() {
    // Source: hand arithmetic on floor((x * rhs) / 2^16) with saturation at 2^256 - 1
    // (i.e. fit iff x * rhs < 2^272).
    assert_eq!(U256::MAX.mul_u64_shr16_sat(0), U256::ZERO);
    // Low-16-bit truncation: 65,535 * 1 >> 16 == 0; 65,536 * 1 >> 16 == 1.
    assert_eq!(U256([65_535, 0, 0, 0]).mul_u64_shr16_sat(1), U256::ZERO);
    assert_eq!(
        U256([65_536, 0, 0, 0]).mul_u64_shr16_sat(1),
        U256([1, 0, 0, 0])
    );
    // Identity scale rhs = 2^16 = 65,536: even U256::MAX * 2^16 = 2^272 - 2^16 < 2^272 fits!
    assert_eq!(U256::MAX.mul_u64_shr16_sat(65_536), U256::MAX);
    let below_max = U256([u64::MAX - 5, u64::MAX, u64::MAX, u64::MAX - 1]);
    assert_eq!(below_max.mul_u64_shr16_sat(65_536), below_max);

    // Exact power-of-two boundary around 2^272 with non-MAX fitting result:
    // 2^240 * (2^32 - 1) = 2^272 - 2^240 < 2^272 -> (2^272 - 2^240) >> 16 = 2^256 - 2^224.
    // 2^240 * 2^32       = 2^272                 -> saturates to U256::MAX (wrapping would give 0).
    let two_240 = U256::pow2(240);
    assert_eq!(
        two_240.mul_u64_shr16_sat((1u64 << 32) - 1),
        U256([0, 0, 0, 0xffff_ffff_0000_0000])
    );
    assert_eq!(two_240.mul_u64_shr16_sat(1u64 << 32), U256::MAX);

    // Tightest adjacent-integer boundary for rhs = 65,537 = 2^16 + 1:
    // Since 2^272 - 1 = (2^16 + 1) * q_fit + 65,535 with
    // q_fit = 0xffff_0000_ffff_0000_ffff_0000_ffff_0000_ffff_0000_ffff_0000_ffff_0000_ffff_0000:
    // - (q_fit - 1) * 65,537 = 2^272 - 131,073 -> >> 16 == 2^256 - 3 (prod[4] = 0xffff, fits, < MAX)
    // - q_fit       * 65,537 = 2^272 - 65,536  -> >> 16 == 2^256 - 1 (prod[4] = 0xffff, just fits)
    // - (q_fit + 1) * 65,537 = 2^272 + 1       -> prod[4] = 0x1_0000, just overflows -> saturates to MAX
    //   (without saturation, ((2^272 + 1) >> 16) mod 2^256 would wrap to 0!).
    let q_fit_minus_1 = U256([
        0xffff_0000_fffe_ffff,
        0xffff_0000_ffff_0000,
        0xffff_0000_ffff_0000,
        0xffff_0000_ffff_0000,
    ]);
    let q_fit = U256([
        0xffff_0000_ffff_0000,
        0xffff_0000_ffff_0000,
        0xffff_0000_ffff_0000,
        0xffff_0000_ffff_0000,
    ]);
    let q_fit_plus_1 = U256([
        0xffff_0000_ffff_0001,
        0xffff_0000_ffff_0000,
        0xffff_0000_ffff_0000,
        0xffff_0000_ffff_0000,
    ]);
    assert_eq!(
        q_fit_minus_1.mul_u64_shr16_sat(65_537),
        U256([u64::MAX - 2, u64::MAX, u64::MAX, u64::MAX])
    );
    assert_eq!(q_fit.mul_u64_shr16_sat(65_537), U256::MAX);
    assert_eq!(q_fit_plus_1.mul_u64_shr16_sat(65_537), U256::MAX);

    // Multi-limb carry propagation across all 5 product words (Python exact integer check).
    let sample = U256([
        0x0123_4567_89ab_cdef,
        0xfedc_ba98_7654_3210,
        0x1357_9bdf_2468_ace0,
        0x0001_0203_0405_0607,
    ]);
    assert_eq!(
        sample.mul_u64_shr16_sat(0x1_3579),
        U256([
            0xfaf0_1c71_c71c_71c5,
            0x49f8_e38e_38e3_8e38,
            0x63b0_e38d_036a_8e25,
            0x0001_37e7_9746_f6a6,
        ])
    );

    // U256::to_f64 checks each limb's weight (1, 2^64, 2^128, 2^192) and cross-limb addition.
    assert_rel_close(U256::ZERO.to_f64(), 0.0, "to_f64(0)");
    assert_rel_close(U256([7, 0, 0, 0]).to_f64(), 7.0, "to_f64(limb0)");
    assert_rel_close(
        U256([1u64 << 63, 1, 0, 0]).to_f64(),
        1.5 * 18446744073709551616.0,
        "to_f64(limb0+limb1)",
    );
    assert_rel_close(
        U256([0, 1u64 << 63, 1, 0]).to_f64(),
        1.5 * 340282366920938463463374607431768211456.0,
        "to_f64(limb1+limb2)",
    );
    assert_rel_close(
        U256([0, 0, 1u64 << 63, 1]).to_f64(),
        1.5 * 6277101735386680763835789423207666416102355444464034512896.0,
        "to_f64(limb2+limb3)",
    );
}

#[test]
fn asert_poly_and_next_target_clamps_half_lives_and_extreme_drifts() {
    // Polynomial endpoints and interior values from wave2-tier1-consensus.md §3.3.1 step 4:
    // poly(frac) = 65,536 + floor((195,766,423,245,049*f + 971,821,376*f^2 + 5,127*f^3 + 2^47) / 2^48).
    assert_eq!(asert_poly_q16(0), 65_536);
    // At frac = 1, raw cubic sum / 2^48 = 0.6955 >= 0.5, so +2^47 rounds up to 65,537.
    assert_eq!(asert_poly_q16(1), 65_537);
    // At frac = 2, raw cubic sum / 2^48 = 1.3910 < 1.5, so +2^47 rounds down to 65,537.
    assert_eq!(asert_poly_q16(2), 65_537);
    assert_eq!(asert_poly_q16(16_384), 77_938);
    assert_eq!(asert_poly_q16(32_768), 92_674);
    assert_eq!(asert_poly_q16(49_152), 110_225);
    assert_eq!(asert_poly_q16(65_534), 131_069);
    assert_eq!(asert_poly_q16(65_535), 131_071);

    // Spec hand-check anchors from wave2-tier1-consensus.md §3.3.1:
    // (2^200, height_delta = 5, time_delta = 600 ± 3*H) -> 2^203 / 2^197;
    // (2^252, 0, H) -> 2^252 (clamped).
    let one = U256([1, 0, 0, 0]);
    let min_64 = U256::pow2(64);
    let max_252 = U256::pow2(252);
    assert_eq!(
        asert_next_target_u256(
            U256::pow2(200),
            5,
            600 + 3 * ASERT_HALF_LIFE_SECS,
            one,
            max_252
        ),
        U256::pow2(203)
    );
    assert_eq!(
        asert_next_target_u256(
            U256::pow2(200),
            5,
            600 - 3 * ASERT_HALF_LIFE_SECS,
            one,
            max_252
        ),
        U256::pow2(197)
    );
    assert_eq!(
        asert_next_target_u256(max_252, 0, ASERT_HALF_LIFE_SECS, one, max_252),
        max_252
    );

    // Both sides of whole half-lives (q = -1, 0, +1) around anchor = 2^200 with height_delta = 5
    // (expected = 600 s). Because frac = floor(r * 65,536 / 172,800) = floor(256 * r / 675):
    // - drift = k*H - 1 => q = k - 1, r = 172,799, frac = 65,535, poly = 131,071
    //   => scaled = 2^200 * 131,071 / 65,536 = 2^201 - 2^184, shifted by k - 1.
    // - drift = k*H     => q = k,     r = 0,       frac = 0,      poly = 65,536 => 2^(200 + k).
    // - drift = k*H + 1 => q = k,     r = 1,       frac = 0,      poly = 65,536 => 2^(200 + k).
    // - drift = k*H + 3 => q = k,     r = 3,       frac = 1,      poly = 65,537
    //   => scaled = 2^200 * 65,537 / 65,536 = 2^200 + 2^184, shifted by k.
    let a200 = U256::pow2(200);
    // Around +1 half-life (drift = +H):
    assert_eq!(
        asert_next_target_u256(a200, 5, 600 + ASERT_HALF_LIFE_SECS - 1, one, max_252),
        U256([0, 0, 0xff00_0000_0000_0000, 0x0000_0000_0000_01ff])
    );
    assert_eq!(
        asert_next_target_u256(a200, 5, 600 + ASERT_HALF_LIFE_SECS, one, max_252),
        U256::pow2(201)
    );
    assert_eq!(
        asert_next_target_u256(a200, 5, 600 + ASERT_HALF_LIFE_SECS + 1, one, max_252),
        U256::pow2(201)
    );
    assert_eq!(
        asert_next_target_u256(a200, 5, 600 + ASERT_HALF_LIFE_SECS + 3, one, max_252),
        U256([0, 0, 0x0200_0000_0000_0000, 0x0000_0000_0000_0200])
    );
    // Around 0 half-lives (drift = 0):
    assert_eq!(
        asert_next_target_u256(a200, 5, 599, one, max_252),
        U256([0, 0, 0xff80_0000_0000_0000, 0x0000_0000_0000_00ff])
    );
    assert_eq!(asert_next_target_u256(a200, 5, 600, one, max_252), a200);
    assert_eq!(asert_next_target_u256(a200, 5, 601, one, max_252), a200);
    assert_eq!(
        asert_next_target_u256(a200, 5, 603, one, max_252),
        U256([0, 0, 0x0100_0000_0000_0000, 0x0000_0000_0000_0100])
    );
    // Around -1 half-life (drift = -H):
    assert_eq!(
        asert_next_target_u256(a200, 5, 600 - ASERT_HALF_LIFE_SECS - 1, one, max_252),
        U256([0, 0, 0xffc0_0000_0000_0000, 0x0000_0000_0000_007f])
    );
    assert_eq!(
        asert_next_target_u256(a200, 5, 600 - ASERT_HALF_LIFE_SECS, one, max_252),
        U256::pow2(199)
    );
    assert_eq!(
        asert_next_target_u256(a200, 5, 600 - ASERT_HALF_LIFE_SECS + 1, one, max_252),
        U256::pow2(199)
    );
    assert_eq!(
        asert_next_target_u256(a200, 5, 600 - ASERT_HALF_LIFE_SECS + 3, one, max_252),
        U256([0, 0, 0x0080_0000_0000_0000, 0x0000_0000_0000_0080])
    );

    // Lower clamp (min_target = 2^64 and min_target = 1) — just above, exact on clamp, and below:
    let a65 = U256::pow2(65);
    assert_eq!(
        asert_next_target_u256(a65, 0, -ASERT_HALF_LIFE_SECS + 3, min_64, max_252),
        U256([0x0001_0000_0000_0000, 1, 0, 0])
    );
    assert_eq!(
        asert_next_target_u256(a65, 0, -ASERT_HALF_LIFE_SECS, min_64, max_252),
        min_64
    );
    assert_eq!(
        asert_next_target_u256(a65, 0, -ASERT_HALF_LIFE_SECS - 1, min_64, max_252),
        min_64
    );
    assert_eq!(
        asert_next_target_u256(a65, 0, -ASERT_HALF_LIFE_SECS - 1, one, max_252),
        U256([0xffff_8000_0000_0000, 0, 0, 0])
    );
    assert_eq!(
        asert_next_target_u256(U256([2, 0, 0, 0]), 0, -ASERT_HALF_LIFE_SECS, one, max_252),
        one
    );
    assert_eq!(
        asert_next_target_u256(
            U256([2, 0, 0, 0]),
            0,
            -2 * ASERT_HALF_LIFE_SECS,
            one,
            max_252
        ),
        one
    );

    // Upper clamp (max_target = 2^252) — just below, exact on clamp, and just above:
    let a251 = U256::pow2(251);
    assert_eq!(
        asert_next_target_u256(a251, 0, ASERT_HALF_LIFE_SECS - 1, one, max_252),
        U256([0, 0, 0, 0x0fff_f800_0000_0000])
    );
    assert_eq!(
        asert_next_target_u256(a251, 0, ASERT_HALF_LIFE_SECS, one, max_252),
        max_252
    );
    assert_eq!(
        asert_next_target_u256(a251, 0, ASERT_HALF_LIFE_SECS + 3, one, max_252),
        max_252
    );
    assert_eq!(
        asert_next_target_u256(a251, 0, ASERT_HALF_LIFE_SECS + 3, one, U256::pow2(253)),
        U256([0, 0, 0, 0x1000_1000_0000_0000])
    );

    // Far past ±1 half-life (shifts = ±255, ±256, ±257, ±2^32 where `as u32` wraps to 0 without
    // the `> 256` clamp, and i64-overflowing 120 * height_delta):
    let two_32_half_lives = (1i64 << 32) * ASERT_HALF_LIFE_SECS;
    assert_eq!(
        asert_next_target_u256(one, 0, 255 * ASERT_HALF_LIFE_SECS, one, U256::MAX),
        U256::pow2(255)
    );
    assert_eq!(
        asert_next_target_u256(one, 0, 256 * ASERT_HALF_LIFE_SECS, one, U256::MAX),
        U256::MAX
    );
    assert_eq!(
        asert_next_target_u256(one, 0, 257 * ASERT_HALF_LIFE_SECS, one, max_252),
        max_252
    );
    assert_eq!(
        asert_next_target_u256(one, 0, two_32_half_lives, one, max_252),
        max_252
    );
    assert_eq!(
        asert_next_target_u256(one, 0, i64::MAX, one, max_252),
        max_252
    );

    let a255 = U256::pow2(255);
    assert_eq!(
        asert_next_target_u256(a255, 0, -255 * ASERT_HALF_LIFE_SECS, U256::ZERO, U256::MAX),
        one
    );
    assert_eq!(
        asert_next_target_u256(a255, 0, -256 * ASERT_HALF_LIFE_SECS, U256::ZERO, U256::MAX),
        U256::ZERO
    );
    assert_eq!(
        asert_next_target_u256(a255, 0, -257 * ASERT_HALF_LIFE_SECS, one, max_252),
        one
    );
    assert_eq!(
        asert_next_target_u256(a200, 0, -two_32_half_lives, one, max_252),
        one
    );
    // `height_delta > i64::MAX / 120` must widen to `i128` before multiplying (wave2 §3.3.1 step 1).
    let huge_height = (i64::MAX / TARGET_SPACING_SECS) + 1_000;
    assert_eq!(
        asert_next_target_u256(a255, huge_height, 0, min_64, max_252),
        min_64
    );
}

#[test]
fn simulate_asert_liveness_matches_independent_rational_arithmetic() {
    // Source: independent Python exact-int + fractions.Fraction simulation of `simulate_asert_fork`
    // over 7 days (604,800 s) with 30-day (2,592,000 s) recovery fallback:
    // - 0% drop: remaining = 1, dt = 120 s (<= 132 s from block 1, which starts at 0 h),
    //   604,800 / 120 = 5,040 blocks.
    // - 25% drop (off-boundary): stall = 160 s, 4,502 blocks, recovers in 83.38915195483546 h.
    // - 40% drop: stall = 200 s, 4,097 blocks, recovers in 131.34364968893195 h (within 7d).
    // - 50% drop: stall = 240 s, 3,775 blocks, recovers in 159.39556080540075 h (within 7d).
    // - 60% drop: stall = 300 s, 3,395 blocks, recovers in 187.48125064544078 h (> 168 h -> 30d fallback).
    // - 98% drop: stall = 6,000 s, 388 blocks, recovers in 428.9123218476625 h (30d fallback).
    // - 100% drop: remaining = 0 -> stall = +inf, 0 blocks, recovery = +inf (30d fallback returns None).
    let cases: &[(u32, f64, usize, f64)] = &[
        (0, 120.0, 5_040, 0.0),
        (25, 160.0, 4_502, 8.338_915_195_483_546e1),
        (40, 200.0, 4_097, 1.313_436_496_889_319_5e2),
        (50, 240.0, 3_775, 1.593_955_608_054_007_5e2),
        (60, 300.0, 3_395, 1.874_812_506_454_407_8e2),
        (98, 6_000.0, 388, 4.289_123_218_476_625e2),
        (100, f64::INFINITY, 0, f64::INFINITY),
    ];

    for &(drop_pct, stall, blocks_7d, rec_hours) in cases {
        let row = simulate_asert_liveness(drop_pct);
        assert_liveness_row(
            &row,
            &format!("asert drop={drop_pct}%"),
            EXPECTED_ASERT_LABEL,
            drop_pct,
            stall,
            blocks_7d,
            rec_hours,
        );
    }
}

#[test]
fn simulate_epoch_2016_liveness_matches_independent_rational_arithmetic() {
    // Source: independent hand / fractions.Fraction arithmetic from the prose rule in
    // `simulate_epoch_2016_liveness`:
    //   2016 - k blocks already mined at T = 120 s; post-drop dt_0 = 120 / ((100 - drop)/100);
    //   at each 2,016-block boundary, diff *= clamp(241,920 / window_elapsed, 0.25, 4.0).
    //
    // Closed-form derivations:
    // - drop = 0%, any k: dt_0 = 120 s <= 132 s at sim_time = 0 (0 h), 604,800 / 120 = 5,040 blocks.
    // - k = 2,016 (worst phase: full epoch at dt_0 = 120 / f):
    //   Epoch 1 takes 2,016 * 120 / f = 241,920 / f seconds (= 67.2 / f hours), then factor = f,
    //   so Epoch 2 has dt_1 = 120 s <= 132 s immediately at 67.2 / f hours:
    //   * f = 3/5 (40% drop): rec = 67.2 / 0.6 = 112 h, + (604,800 - 403,200)/120 = 1,680 -> 3,696 blks.
    //   * f = 1/2 (50% drop): rec = 67.2 / 0.5 = 134.4 h, + (604,800 - 483,840)/120 = 1,008 -> 3,024 blks.
    //   * f = 2/5 (60% drop): rec = 67.2 / 0.4 = 168 h, + 0 -> 2,016 blks.
    // - k = 1,008 (half-epoch: 1,008 pre-drop blocks = 120,960 s + 1,008 * dt_0):
    //   * 40% drop: boundary 1 at 201,600 s (dt_1 = 150 s > 132 s), boundary 2 at 504,000 s = 140 h,
    //     + (604,800 - 504,000)/120 = 840 -> 3,864 blks.
    //   * 50% drop: boundary 1 at 241,920 s (dt_1 = 160 s > 132 s), boundary 2 at 564,480 s = 784/5 h,
    //     + (604,800 - 564,480)/120 = 336 -> 3,360 blks.
    //   * 60% drop: boundary 1 at 302,400 s (dt_1 = 1,200/7 s > 132 s), + floor(302,400 / (1200/7)) = 1,764
    //     -> 2,772 blks; boundary 2 at 648,000 s = 180 h.
    // - k = 1 (1 block before boundary: 2,015 * 120 = 241,800 s + dt_0):
    //   * 40% drop: rec = 6,099,409 / 54,450 h, 3,696 blks.
    //   * 50% drop: rec = 4,066,273 / 30,255 h, 3,024 blks.
    //   * 60% drop: rec = 2,710,849 / 16,140 h (< 168 h), + 1 post-recovery block -> 2,018 blks.
    // - Off-boundary extra cases (strictly away from 604,800 s, per Rule 2):
    //   * (k = 500, drop = 25%): stall = 160 s, 4,406 blks, rec = 7,733,384 / 73,665 h.
    //   * (k = 1_649, drop = 50%) vs (k = 1_650, drop = 50%) and (k = 1_800, drop = 50%):
    //     straddle the `dt <= 1.10 * T = 132 s` threshold right after boundary 1:
    //     - k = 1_649: dt_1 = 241,920 / (0.5*367 + 1,649) = 96,768/733 = 132.01637 s > 132 s
    //       (waits for boundary 2 at 10,107,841 / 54,975 h; 3,232 blks, 58.08 s clear of 7d).
    //     - k = 1_650: dt_1 = 241,920 / (0.5*366 + 1,650) = 80,640/611 = 131.98036 s <= 132 s
    //       (recovers at boundary 1 = 1,650 * 240 / 3,600 = 110.0 h; 3,232 blks, 7.07 s clear of 7d).
    //     - k = 1_800: dt_1 = 241,920 / 1,908 = 6,720/53 = 126.79245 s (between 121.1 s and 132 s;
    //       recovers at boundary 1 = 120.0 h; 3,162 blks, 18.11 s clear of 7d).
    //   * (k = 2,016, drop = 84%): exercises the 0.25 lower retarget clamp (806 blks, rec = 525.0 h).
    //   * (k = 2,016, drop = 100%): stall = +inf, 0 blks, rec = +inf.
    let cases: &[(&str, usize, u32, f64, usize, f64)] = &[
        ("2016-Epoch (k=1 blk left)", 1, 0, 120.0, 5_040, 0.0),
        ("2016-Epoch (k=1008 blks left)", 1_008, 0, 120.0, 5_040, 0.0),
        ("2016-Epoch (k=2016 blks left)", 2_016, 0, 120.0, 5_040, 0.0),
        // k = 0: the boundary has just been crossed, so a full epoch follows, as for k = 2,016.
        ("boundary-k0-d40", 0, 40, 200.0, 3_696, 112.0),
        ("boundary-k0-d60", 0, 60, 300.0, 2_016, 168.0),
        (
            "2016-Epoch (k=1 blk left)",
            1,
            40,
            200.0,
            3_696,
            6_099_409.0 / 54_450.0,
        ),
        (
            "2016-Epoch (k=1008 blks left)",
            1_008,
            40,
            200.0,
            3_864,
            140.0,
        ),
        (
            "2016-Epoch (k=2016 blks left)",
            2_016,
            40,
            200.0,
            3_696,
            112.0,
        ),
        (
            "2016-Epoch (k=1 blk left)",
            1,
            50,
            240.0,
            3_024,
            4_066_273.0 / 30_255.0,
        ),
        (
            "2016-Epoch (k=1008 blks left)",
            1_008,
            50,
            240.0,
            3_360,
            784.0 / 5.0,
        ),
        (
            "2016-Epoch (k=2016 blks left)",
            2_016,
            50,
            240.0,
            3_024,
            672.0 / 5.0,
        ),
        (
            "2016-Epoch (k=1 blk left)",
            1,
            60,
            300.0,
            2_018,
            2_710_849.0 / 16_140.0,
        ),
        (
            "2016-Epoch (k=1008 blks left)",
            1_008,
            60,
            300.0,
            2_772,
            180.0,
        ),
        (
            "2016-Epoch (k=2016 blks left)",
            2_016,
            60,
            300.0,
            2_016,
            168.0,
        ),
        (
            "custom-k500-d25",
            500,
            25,
            160.0,
            4_406,
            7_733_384.0 / 73_665.0,
        ),
        (
            "threshold-above-1.1x-k1649-d50",
            1_649,
            50,
            240.0,
            3_232,
            10_107_841.0 / 54_975.0,
        ),
        (
            "threshold-below-1.1x-k1650-d50",
            1_650,
            50,
            240.0,
            3_232,
            110.0,
        ),
        ("midband-1.1x-k1800-d50", 1_800, 50, 240.0, 3_162, 120.0),
        ("clamp-0.25-k2016-d84", 2_016, 84, 750.0, 806, 525.0),
        (
            "stalled-100pct",
            2_016,
            100,
            f64::INFINITY,
            0,
            f64::INFINITY,
        ),
    ];

    for &(label, k, drop_pct, stall, blocks_7d, rec_hours) in cases {
        let row = simulate_epoch_2016_liveness(label, k, drop_pct);
        assert_liveness_row(
            &row,
            &format!("epoch k={k} drop={drop_pct}%"),
            label,
            drop_pct,
            stall,
            blocks_7d,
            rec_hours,
        );
    }

    // Check `run_a2_liveness_matrix()` ordering and exact parity across all 12 default rows.
    let matrix = run_a2_liveness_matrix();
    assert_eq!(matrix.len(), 12);
    for (idx, &drop_pct) in [40u32, 50, 60].iter().enumerate() {
        let base = idx * 4;
        let exp_asert = simulate_asert_liveness(drop_pct);
        assert_liveness_row(
            &matrix[base],
            &format!("matrix[{base}]"),
            exp_asert.algorithm,
            exp_asert.drop_pct,
            exp_asert.initial_stall_block_secs,
            exp_asert.blocks_produced_in_7_days,
            exp_asert.hours_to_within_10pct_of_target,
        );
        for (offset, (label, k)) in [
            ("2016-Epoch (k=1 blk left)", 1usize),
            ("2016-Epoch (k=1008 blks left)", 1_008),
            ("2016-Epoch (k=2016 blks left)", 2_016),
        ]
        .into_iter()
        .enumerate()
        {
            let exp_ep = simulate_epoch_2016_liveness(label, k, drop_pct);
            assert_liveness_row(
                &matrix[base + 1 + offset],
                &format!("matrix[{}]", base + 1 + offset),
                label,
                drop_pct,
                exp_ep.initial_stall_block_secs,
                exp_ep.blocks_produced_in_7_days,
                exp_ep.hours_to_within_10pct_of_target,
            );
        }
    }
}

#[test]
fn simulate_two_sided_partition_rejoin_and_readme_figures() {
    // Source: independent Python exact-int + fractions.Fraction evaluations of
    // `simulate_asert_fork(pct / 100, hours * 3600)` for both forks:
    // - 60/40 (24h & 72h) and 55/45 (24h & 72h): default matrix rows (`maj_work > min_work`).
    // - 50/50 (24h & 72h): symmetric tie (`maj_work == min_work`), so `maj_work > min_work` is `false`.
    // - 40/60 (24h & 72h): inverted call (`majority_pct = 40 < minority_pct = 60`), exercising
    //   `majority_wins == false` when `maj_blocks != min_blocks` (`minority_reorg_depth = maj_blocks`).
    let cases: &[ExpectedRejoinCase] = &[
        ExpectedRejoinCase {
            maj_pct: 60,
            min_pct: 40,
            hours: 24,
            maj_blocks: 461,
            min_blocks: 318,
            maj_work: 4.319_049_402_578_174_3e2,
            min_work: 2.876_481_428_125_843_5e2,
            reorg_depth: 318,
            maj_wins: true,
        },
        ExpectedRejoinCase {
            maj_pct: 60,
            min_pct: 40,
            hours: 72,
            maj_blocks: 1_538,
            min_blocks: 1_140,
            maj_work: 1.295_748_483_679_308_3e3,
            min_work: 8.639_026_101_518_555e2,
            reorg_depth: 1_140,
            maj_wins: true,
        },
        ExpectedRejoinCase {
            maj_pct: 55,
            min_pct: 45,
            hours: 24,
            maj_blocks: 426,
            min_blocks: 355,
            maj_work: 3.956_995_726_256_968e2,
            min_work: 3.239_779_338_443_246e2,
            reorg_depth: 355,
            maj_wins: true,
        },
        ExpectedRejoinCase {
            maj_pct: 55,
            min_pct: 45,
            hours: 72,
            maj_blocks: 1_445,
            min_blocks: 1_247,
            maj_work: 1.187_501_287_820_348_6e3,
            min_work: 9.719_546_749_319_552e2,
            reorg_depth: 1_247,
            maj_wins: true,
        },
        ExpectedRejoinCase {
            maj_pct: 50,
            min_pct: 50,
            hours: 24,
            maj_blocks: 390,
            min_blocks: 390,
            maj_work: 3.591_528_934_097_079e2,
            min_work: 3.591_528_934_097_079e2,
            reorg_depth: 390,
            maj_wins: false,
        },
        ExpectedRejoinCase {
            maj_pct: 50,
            min_pct: 50,
            hours: 72,
            maj_blocks: 1_348,
            min_blocks: 1_348,
            maj_work: 1.079_489_081_648_801_9e3,
            min_work: 1.079_489_081_648_801_9e3,
            reorg_depth: 1_348,
            maj_wins: false,
        },
        ExpectedRejoinCase {
            maj_pct: 40,
            min_pct: 60,
            hours: 24,
            maj_blocks: 318,
            min_blocks: 461,
            maj_work: 2.876_481_428_125_843_5e2,
            min_work: 4.319_049_402_578_174_3e2,
            reorg_depth: 318,
            maj_wins: false,
        },
        ExpectedRejoinCase {
            maj_pct: 40,
            min_pct: 60,
            hours: 72,
            maj_blocks: 1_140,
            min_blocks: 1_538,
            maj_work: 8.639_026_101_518_555e2,
            min_work: 1.295_748_483_679_308_3e3,
            reorg_depth: 1_140,
            maj_wins: false,
        },
    ];

    for &exp in cases {
        let row = simulate_two_sided_partition_rejoin(exp.maj_pct, exp.hours);
        assert_rejoin_row(
            &row,
            &format!("rejoin {}/{} {}h", exp.maj_pct, exp.min_pct, exp.hours),
            exp,
        );
    }

    // Check `run_a2_rejoin_matrix()` and verify the `318–1,247 blocks` minority-fork reorg
    // range cited in `crates/adversary-sim/README.md`.
    let rejoin_matrix = run_a2_rejoin_matrix();
    assert_eq!(rejoin_matrix.len(), 4);
    for (idx, &exp) in cases[..4].iter().enumerate() {
        assert_rejoin_row(&rejoin_matrix[idx], &format!("rejoin_matrix[{idx}]"), exp);
    }
    let min_reorg = rejoin_matrix
        .iter()
        .map(|r| r.minority_reorg_depth)
        .min()
        .expect("non-empty rejoin matrix");
    let max_reorg = rejoin_matrix
        .iter()
        .map(|r| r.minority_reorg_depth)
        .max()
        .expect("non-empty rejoin matrix");
    assert_eq!(min_reorg, 318);
    assert_eq!(max_reorg, 1_247);
}
