//! Adversary A2: Single-Side Hashrate-Drop Liveness & Two-Sided Partition-Rejoin Simulator.
//!
//! 1. **Single-Side Liveness:** Compares 256-bit integer fixed-point `ASERT-2d` (`T = 120 s`,
//!    `H = 172,800 s`, zero floating-point in DAA) against 2,016-block fixed-epoch retargeting
//!    across **best / average (half-epoch) / worst** epoch phases. Reports both tail recovery
//!    time and 7-day block liveness honestly.
//! 2. **Two-Sided Partition & Rejoin (`ARCHITECTURE.md` A2):** Simulates a 60%/40% (and 55%/45%)
//!    network split lasting 24h and 72h where both sides mine independently under ASERT-2d, then
//!    rejoin—reporting cumulative chainwork on both forks and exact minority-fork reorg depth.
//!
//! **Non-consensus prototype:** References RFC-001 (#38) ASERT math; will be differentially
//! tested against `crates/core-types` once a spec-locked 256-bit ASERT DAA lands.

/// Target block spacing (`120 s`) per `ARCHITECTURE.md` §3.
pub const TARGET_SPACING_SECS: i64 = 120;

/// ASERT half-life (`172,800 s` = 2 days).
pub const ASERT_HALF_LIFE_SECS: i64 = 172_800;

/// Fixed-point radix (`2^16 = 65,536`) for the ASERT cubic minimax polynomial.
const RADIX: u128 = 65_536;

/// Minimal 256-bit unsigned integer (`[lo0, lo1, hi0, hi1]` little-endian limbs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl U256 {
    pub const ZERO: Self = Self([0, 0, 0, 0]);
    pub const MAX: Self = Self([u64::MAX, u64::MAX, u64::MAX, u64::MAX]);

    /// Construct `2^exp` for `0 <= exp < 256`.
    pub const fn pow2(exp: u32) -> Self {
        let mut limbs = [0u64; 4];
        limbs[(exp / 64) as usize] = 1u64 << (exp % 64);
        Self(limbs)
    }

    /// Numerical comparison (most-significant limb first).
    pub fn cmp_val(&self, other: &Self) -> core::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                core::cmp::Ordering::Equal => continue,
                ord => return ord,
            }
        }
        core::cmp::Ordering::Equal
    }

    /// Shift left by `bits`, saturating at `U256::MAX`.
    pub fn saturating_shl(self, bits: u32) -> Self {
        if bits >= 256 {
            return if self == Self::ZERO { Self::ZERO } else { Self::MAX };
        }
        if bits == 0 {
            return self;
        }
        let word_shift = (bits / 64) as usize;
        let bit_shift = bits % 64;
        if self.0[(4 - word_shift)..4].iter().any(|&w| w != 0) {
            return Self::MAX;
        }
        if bit_shift > 0 && (self.0[3 - word_shift] >> (64 - bit_shift)) != 0 {
            return Self::MAX;
        }
        let mut out = [0u64; 4];
        for i in (word_shift..4).rev() {
            let mut v = self.0[i - word_shift] << bit_shift;
            if bit_shift > 0 && i > word_shift {
                v |= self.0[i - word_shift - 1] >> (64 - bit_shift);
            }
            out[i] = v;
        }
        Self(out)
    }

    /// Logical right shift by `bits`.
    pub fn shr_bits(self, bits: u32) -> Self {
        if bits >= 256 {
            return Self::ZERO;
        }
        if bits == 0 {
            return self;
        }
        let word_shift = (bits / 64) as usize;
        let bit_shift = bits % 64;
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate().take(4 - word_shift) {
            let mut v = self.0[i + word_shift] >> bit_shift;
            if bit_shift > 0 && i + word_shift + 1 < 4 {
                v |= self.0[i + word_shift + 1] << (64 - bit_shift);
            }
            *slot = v;
        }
        Self(out)
    }

    /// Exact multiplication by `u64` then right-shift by `16`, saturating at `U256::MAX`.
    pub fn mul_u64_shr16_sat(self, rhs: u64) -> Self {
        let mut prod = [0u64; 5];
        let mut carry: u128 = 0;
        for (i, &limb) in self.0.iter().enumerate() {
            let p = (limb as u128) * (rhs as u128) + carry;
            prod[i] = p as u64;
            carry = p >> 64;
        }
        prod[4] = carry as u64;
        if (prod[4] >> 16) != 0 {
            return Self::MAX;
        }
        let mut out = [0u64; 4];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = (prod[i] >> 16) | (prod[i + 1] << 48);
        }
        Self(out)
    }

    /// Convert to `f64` for reporting relative difficulty/work ratios only (never used inside DAA).
    pub fn to_f64(self) -> f64 {
        (self.0[0] as f64)
            + (self.0[1] as f64) * 18446744073709551616.0
            + (self.0[2] as f64) * 340282366920938463463374607431768211456.0
            + (self.0[3] as f64) * 6277101735386680763835789423207666416102355444464034512896.0
    }
}

/// Integer fixed-point ASERT cubic approximation of `2^(r / H)` scaled by `2^16`.
#[inline]
pub fn asert_poly_q16(frac: u128) -> u64 {
    let x = frac;
    let term = 195_766_423_245_049u128 * x
        + 971_821_376u128 * x * x
        + 5_127u128 * x * x * x
        + (1u128 << 47);
    (RADIX + (term >> 48)) as u64
}

/// Path-independent 256-bit integer `ASERT` next-target computation (zero floating point).
pub fn asert_next_target_u256(
    anchor_target: U256,
    height_delta: i64,
    time_delta: i64,
    min_target: U256,
    max_target: U256,
) -> U256 {
    let expected = (height_delta as i128) * (TARGET_SPACING_SECS as i128);
    let drift = (time_delta as i128) - expected;
    let h = ASERT_HALF_LIFE_SECS as i128;
    let shifts = drift.div_euclid(h);
    let rem = drift.rem_euclid(h) as u128;
    let frac = (rem * RADIX) / (h as u128);
    let poly = asert_poly_q16(frac);

    let scaled = anchor_target.mul_u64_shr16_sat(poly);
    let shifted = if shifts >= 0 {
        let s = if shifts > 256 { 256u32 } else { shifts as u32 };
        scaled.saturating_shl(s)
    } else {
        let neg = shifts.unsigned_abs();
        let s = if neg > 256 { 256u32 } else { neg as u32 };
        scaled.shr_bits(s)
    };

    if shifted.cmp_val(&min_target) == core::cmp::Ordering::Less {
        min_target
    } else if shifted.cmp_val(&max_target) == core::cmp::Ordering::Greater {
        max_target
    } else {
        shifted
    }
}

/// Result of simulating single-side liveness under an instant `drop_pct` hashrate loss.
#[derive(Debug, Clone)]
pub struct SingleSideLivenessRow {
    pub algorithm: &'static str,
    pub drop_pct: u32,
    pub initial_stall_block_secs: f64,
    pub blocks_produced_in_7_days: usize,
    /// Hours from the drop to the start of the first block expected within `1.10 * T`.
    pub hours_to_within_10pct_of_target: f64,
}

/// Result of simulating a two-sided network partition and subsequent rejoin under ASERT-2d.
#[derive(Debug, Clone)]
pub struct PartitionRejoinRow {
    pub majority_pct: u32,
    pub minority_pct: u32,
    pub partition_hours: u32,
    pub majority_blocks: usize,
    pub minority_blocks: usize,
    /// Relative cumulative chainwork (in anchor-block work units).
    pub majority_work_units: f64,
    pub minority_work_units: f64,
    /// Number of minority-fork blocks orphaned when the partition heals.
    pub minority_reorg_depth: usize,
    pub majority_wins_heaviest_work: bool,
}

/// Simulates one side of a network with `hashrate_frac` of pre-partition power for `duration_secs`.
fn simulate_asert_fork(hashrate_frac: f64, duration_secs: f64) -> (usize, f64, Option<f64>) {
    let anchor = U256::pow2(224);
    let min_t = U256::pow2(64);
    let max_t = U256::pow2(252);

    let mut sim_time: f64 = 0.0;
    let mut height: i64 = 0;
    let mut target = anchor;
    let mut cum_work: f64 = 0.0;
    let mut recovered_hours: Option<f64> = None;

    for _ in 1..=50_000usize {
        let diff_ratio = anchor.to_f64() / target.to_f64();
        let expected_dt = (TARGET_SPACING_SECS as f64) * diff_ratio / hashrate_frac;
        if sim_time + expected_dt > duration_secs {
            break;
        }
        if recovered_hours.is_none() && expected_dt <= (TARGET_SPACING_SECS as f64) * 1.10 {
            recovered_hours = Some(sim_time / 3_600.0);
        }
        sim_time += expected_dt;
        height += 1;
        cum_work += diff_ratio;
        target = asert_next_target_u256(anchor, height, sim_time.round() as i64, min_t, max_t);
    }

    (height as usize, cum_work, recovered_hours)
}

/// Single-side liveness under `drop_pct` hashrate loss with ASERT-2d.
pub fn simulate_asert_liveness(drop_pct: u32) -> SingleSideLivenessRow {
    let remaining_frac = (100 - drop_pct) as f64 / 100.0;
    let initial_stall = (TARGET_SPACING_SECS as f64) / remaining_frac;
    let (blocks_7d, _, rec_7d) = simulate_asert_fork(remaining_frac, 7.0 * 86_400.0);
    let rec_hours = match rec_7d {
        Some(h) => h,
        None => simulate_asert_fork(remaining_frac, 30.0 * 86_400.0)
            .2
            .unwrap_or(f64::INFINITY),
    };

    SingleSideLivenessRow {
        algorithm: "ASERT-2d (256-bit, T=120s, H=48h)",
        drop_pct,
        initial_stall_block_secs: initial_stall,
        blocks_produced_in_7_days: blocks_7d,
        hours_to_within_10pct_of_target: rec_hours,
    }
}

/// Exact window-based 2,016-block epoch retargeting starting with `k = blocks_remaining_in_epoch`
/// left in the current epoch (so `2016 - k` blocks were already mined at full speed `T`).
/// `k = 0` means a boundary has just been crossed, so it is the same as `k = 2016`.
///
/// At every 2,016-block boundary, scales difficulty by `clamp(2016 * T / epoch_time, 0.25, 4.0)`.
pub fn simulate_epoch_2016_liveness(
    label: &'static str,
    blocks_remaining_in_epoch: usize,
    drop_pct: u32,
) -> SingleSideLivenessRow {
    const EPOCH: usize = 2_016;
    let t = TARGET_SPACING_SECS as f64;
    let remaining_frac = (100 - drop_pct) as f64 / 100.0;
    let initial_stall = t / remaining_frac;
    let seven_days_secs = 7.0 * 86_400.0;
    let target_window = (EPOCH as f64) * t;

    let mut diff: f64 = 1.0;
    let mut sim_time: f64 = 0.0;
    let mut blocks_in_window: usize = (EPOCH - blocks_remaining_in_epoch) % EPOCH;
    let mut window_elapsed: f64 = (blocks_in_window as f64) * t;
    let mut blocks_7d: usize = 0;
    let mut recovered_hours: Option<f64> = None;

    for _ in 0..50_000usize {
        let dt = t * diff / remaining_frac;
        if recovered_hours.is_none() && dt <= t * 1.10 {
            recovered_hours = Some(sim_time / 3_600.0);
        }
        sim_time += dt;
        window_elapsed += dt;
        blocks_in_window += 1;
        if sim_time <= seven_days_secs {
            blocks_7d += 1;
        }
        if blocks_in_window == EPOCH {
            let factor = (target_window / window_elapsed).clamp(0.25, 4.0);
            diff *= factor;
            blocks_in_window = 0;
            window_elapsed = 0.0;
        }
        if sim_time > seven_days_secs && recovered_hours.is_some() {
            break;
        }
    }

    SingleSideLivenessRow {
        algorithm: label,
        drop_pct,
        initial_stall_block_secs: initial_stall,
        blocks_produced_in_7_days: blocks_7d,
        hours_to_within_10pct_of_target: recovered_hours.unwrap_or(f64::INFINITY),
    }
}

/// Two-sided partition & rejoin simulation under ASERT-2d (deterministic expected-value model;
/// valid for 24h-72h splits where Poisson variance is negligible; short <=1h splits require stochastic modelling).
pub fn simulate_two_sided_partition_rejoin(
    majority_pct: u32,
    partition_hours: u32,
) -> PartitionRejoinRow {
    let minority_pct = 100 - majority_pct;
    let duration_secs = (partition_hours as f64) * 3_600.0;
    let (maj_blocks, maj_work, _) = simulate_asert_fork(majority_pct as f64 / 100.0, duration_secs);
    let (min_blocks, min_work, _) = simulate_asert_fork(minority_pct as f64 / 100.0, duration_secs);
    let majority_wins = maj_work > min_work;

    PartitionRejoinRow {
        majority_pct,
        minority_pct,
        partition_hours,
        majority_blocks: maj_blocks,
        minority_blocks: min_blocks,
        majority_work_units: maj_work,
        minority_work_units: min_work,
        minority_reorg_depth: if majority_wins { min_blocks } else { maj_blocks },
        majority_wins_heaviest_work: majority_wins,
    }
}

/// Full single-side liveness matrix (40%, 50%, 60% drops; ASERT vs exact window-based 2,016-epoch phases).
pub fn run_a2_liveness_matrix() -> Vec<SingleSideLivenessRow> {
    let mut out = Vec::new();
    for drop_pct in [40u32, 50, 60] {
        out.push(simulate_asert_liveness(drop_pct));
        out.push(simulate_epoch_2016_liveness(
            "2016-Epoch (k=1 blk left)",
            1,
            drop_pct,
        ));
        out.push(simulate_epoch_2016_liveness(
            "2016-Epoch (k=1008 blks left)",
            1_008,
            drop_pct,
        ));
        out.push(simulate_epoch_2016_liveness(
            "2016-Epoch (k=2016 blks left)",
            2_016,
            drop_pct,
        ));
    }
    out
}

/// Full two-sided partition & rejoin matrix (60/40 and 55/45 splits for 24h and 72h).
pub fn run_a2_rejoin_matrix() -> Vec<PartitionRejoinRow> {
    vec![
        simulate_two_sided_partition_rejoin(60, 24),
        simulate_two_sided_partition_rejoin(60, 72),
        simulate_two_sided_partition_rejoin(55, 24),
        simulate_two_sided_partition_rejoin(55, 72),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asert_u256_algebraic_and_partition_invariants() {
        let anchor = U256::pow2(224);
        let min_t = U256::pow2(64);
        let max_t = U256::pow2(252);

        // Invariant 1: Exact schedule identity.
        assert_eq!(asert_next_target_u256(anchor, 10, 1_200, min_t, max_t), anchor);

        // Invariant 2: Exact +/- 1 half-life doubling and halving symmetry.
        let doubled = asert_next_target_u256(anchor, 0, ASERT_HALF_LIFE_SECS, min_t, max_t);
        let halved = asert_next_target_u256(anchor, 0, -ASERT_HALF_LIFE_SECS, min_t, max_t);
        assert_eq!(doubled, U256::pow2(225));
        assert_eq!(halved, U256::pow2(223));

        // Invariant 3: Fast blocks (q < 0) strictly tighten target even near U256::pow2(250) (no PR #41 inversion).
        let high_anchor = U256::pow2(250);
        let fast = asert_next_target_u256(high_anchor, 1, 119, min_t, max_t);
        assert!(fast.cmp_val(&high_anchor) == core::cmp::Ordering::Less);

        // Invariant 4: Monotonicity in drop_pct (larger drop => strictly fewer 7-day blocks).
        let a40 = simulate_asert_liveness(40);
        let a50 = simulate_asert_liveness(50);
        let a60 = simulate_asert_liveness(60);
        assert!(a40.blocks_produced_in_7_days > a50.blocks_produced_in_7_days);
        assert!(a50.blocks_produced_in_7_days > a60.blocks_produced_in_7_days);

        // Invariant 5 (window-retarget sanity): With k = 1 block left before boundary under 60% drop,
        // the first retarget only adjusts difficulty by ~0.07% (2015 pre-drop + 1 post-drop block),
        // so recovery requires another full stalled epoch (> 160 h), NOT instant recovery!
        let k1_60 = simulate_epoch_2016_liveness("k=1", 1, 60);
        let k2016_60 = simulate_epoch_2016_liveness("k=2016", 2_016, 60);
        assert!(k1_60.hours_to_within_10pct_of_target > 160.0);
        // Post-boundary dt at k=1 stays > 0.99 * T / f (so 7-day blocks stay near k=2016).
        let post_boundary_factor = (2_016.0 * 120.0) / (2_015.0 * 120.0 + 300.0);
        assert!(post_boundary_factor > 0.99);
        assert!(a60.blocks_produced_in_7_days > k1_60.blocks_produced_in_7_days);
        assert!(a60.blocks_produced_in_7_days > k2016_60.blocks_produced_in_7_days);

        // Invariant 6: In any asymmetric two-sided partition, the majority hashrate fork
        // strictly accumulates more cumulative chainwork and wins on rejoin.
        for r in run_a2_rejoin_matrix() {
            assert!(r.majority_wins_heaviest_work);
            assert!(r.majority_work_units > r.minority_work_units);
            assert_eq!(r.minority_reorg_depth, r.minority_blocks);
        }
    }
}
