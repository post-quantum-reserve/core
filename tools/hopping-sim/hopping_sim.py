#!/usr/bin/env python3
"""Simulate profit-switching ("coin-hopping") miners under Wave 2 ASERT-2d difficulty.

Models steady miners alongside a profit-switching group (1x, 3x, and 10x steady hash rate)
that joins when mining here pays more than elsewhere by a set margin and leaves when it pays
less, after a reaction delay (10 min, 1 h, or 6 h). Also models one-time price jumps (+50%
and -50%), a one-day visitor group that never returns, alternative ASERT half-lives (1 h,
12 h, and 4 d vs. the spec's 2 d), and hand-worked baseline cases (steady-only 120 s blocks
and a permanent 10x hash-rate step).

Consensus target, n_bits compression/expansion, MTP-11 timestamp floor, and Expanding Frontier
block subsidies are implemented directly from rfcs/specs/wave2-tier1-consensus.md sections
3.2, 3.3, 3.3.1, and 5 using exact integer arithmetic and Python 3 standard library modules
only. No hashing is performed and no network connection is ever opened.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from fractions import Fraction
import json
import math
import os
from pathlib import Path
import random
import stat
import sys
from typing import Any, Sequence


# --- Wave 2 Tier-1 Consensus Constants (rfcs/specs/wave2-tier1-consensus.md) ---

TARGET_SPACING_SECS = 120  # [spec: wave2 section 3.3.1] T = 120 s
SPEC_HALF_LIFE_SECS = 172_800  # [spec: wave2 section 3.3.1] H = 172,800 s (2 days)
MIN_TARGET = 1  # [spec: wave2 section 3.3]
MAX_TARGET = 1 << 252  # [spec: wave2 section 3.3]
MIN_NBITS = 0x0101_0000  # [spec: wave2 section 3.3]
MAX_NBITS = 0x2010_0000  # [spec: wave2 section 3.3]
MAX_CONSENSUS_TIMESTAMP = 1 << 40  # [spec: wave2 section 3.2]
SLOW_BLOCK_THRESHOLD_SECS = 600.0  # 10 minutes (issue #481 item 2)

MAX_SUPPLY_CAP_ATOMS = 2_100_000_000_000_000  # [spec: wave2 section 5] 21,000,000 * 10^8
FRONTIER_PERIOD_BLOCKS = 2_629_800  # [spec: wave2 section 5] K = 10 nominal Julian years
ATOMS_PER_COIN = 100_000_000  # 10^8 atoms per PQR

# --- Default Model Assumptions (every simulation input is labelled as an assumption) ---

DEFAULT_HORIZON_DAYS = 90
DEFAULT_RUNS = 5
DEFAULT_SEED = 20_261_223
DEFAULT_ANCHOR_TARGET = 1 << 200  # [assumption] matches wave2 section 6.2 anchor (0x1a010000)
DEFAULT_PARITY_DIFFICULTY = Fraction(3, 2)  # [assumption] outside option equals D = 1.5x steady
DEFAULT_JOIN_MARGIN = Fraction(5, 100)  # [assumption] +5% payout margin required to join
DEFAULT_PRICE_JUMP_DAY = 30  # [assumption] one-time price step occurs at day 30
DEFAULT_VISITOR_START_DAY = 10  # [assumption] one-day visitor joins at day 10, leaves day 11
DEFAULT_VISITOR_DURATION_SECS = 86_400  # [assumption] 1 day = 86,400 s

GROUP_SIZES: tuple[int, ...] = (1, 3, 10)
REACTION_DELAYS_SECS: tuple[int, ...] = (600, 3_600, 21_600)
COMPARISON_HALF_LIVES_SECS: tuple[int, ...] = (3_600, 43_200, 345_600)
# [assumption] Other values of D_parity: steady miners supply 1/2, 1/3, 1/5 and 1/8 of parity.
SENSITIVITY_PARITIES: tuple[Fraction, ...] = (Fraction(2), Fraction(3), Fraction(5), Fraction(8))

MAX_CONFIG_BYTES = 1_048_576  # 1 MiB cap on untrusted --config JSON input
MAX_CONFIG_INT_DIGITS = 80  # 2^252 has 76 digits; far below Python's 4,300-digit int() limit
MAX_HORIZON_DAYS = 3_650
MAX_RUNS = 100


class SimInputError(ValueError):
    """Raised when CLI arguments or untrusted configuration files are invalid."""


# --- Consensus Integer Rules (rfcs/specs/wave2-tier1-consensus.md sections 3 & 5) ---


def _require_exact_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SimInputError(f"{name} must be an integer, got {type(value).__name__}")
    return value


def asert_next_target_u256(
    anchor: int,
    height_delta: int,
    time_delta: int,
    *,
    half_life_secs: int = SPEC_HALF_LIFE_SECS,
) -> int:
    """Compute exact integer parent-anchored ASERT target per wave2 section 3.3.1.

    Steps follow rfcs/specs/wave2-tier1-consensus.md section 3.3.1 verbatim:
      1. drift = time_delta - 120 * height_delta
      2. Euclidean q = floor(drift / H), r = drift - q * H with 0 <= r < H
      3. frac = floor(r * 2^16 / H)
      4. poly = 2^16 + floor((195766423245049*frac + 971821376*frac^2 + 5127*frac^3 + 2^47) / 2^48)
      5. scaled = floor(anchor * poly / 2^16)  (floored BEFORE shift)
      6. shifted = scaled * 2^q (q >= 0, saturating above MAX_TARGET) else floor(scaled / 2^(-q))
      7. clamp to [MIN_TARGET, MAX_TARGET] = [1, 2^252].
    """
    _require_exact_int(anchor, "anchor")
    _require_exact_int(height_delta, "height_delta")
    _require_exact_int(time_delta, "time_delta")
    _require_exact_int(half_life_secs, "half_life_secs")

    if not (MIN_TARGET <= anchor <= MAX_TARGET):
        raise SimInputError(f"anchor must be in [1, 2^252], got {anchor}")
    if height_delta < 0:
        raise SimInputError(f"height_delta must be >= 0, got {height_delta}")
    if half_life_secs <= 0:
        raise SimInputError(f"half_life_secs must be > 0, got {half_life_secs}")

    drift = time_delta - TARGET_SPACING_SECS * height_delta
    q, r = divmod(drift, half_life_secs)
    frac = (r << 16) // half_life_secs
    poly = (1 << 16) + (
        (
            195_766_423_245_049 * frac
            + 971_821_376 * frac * frac
            + 5_127 * frac * frac * frac
            + (1 << 47)
        )
        >> 48
    )
    scaled = (anchor * poly) >> 16
    if q >= 0:
        if scaled == 0:
            shifted = 0
        elif scaled.bit_length() + q > 253:
            shifted = MAX_TARGET
        else:
            shifted = scaled << q
    else:
        neg_q = -q
        if neg_q >= scaled.bit_length():
            shifted = 0
        else:
            shifted = scaled >> neg_q

    if shifted < MIN_TARGET:
        return MIN_TARGET
    if shifted > MAX_TARGET:
        return MAX_TARGET
    return shifted


def expand_nbits(n_bits: int) -> int:
    """Expand 32-bit compact n_bits into a positive target integer (wave2 section 3.3)."""
    _require_exact_int(n_bits, "n_bits")
    if n_bits < 0 or n_bits > 0xFFFF_FFFF:
        raise SimInputError(f"n_bits must fit in u32, got {n_bits}")
    exp = (n_bits >> 24) & 0xFF
    mant = n_bits & 0x00FF_FFFF
    if exp == 0 or mant == 0 or (mant & 0x0080_0000) != 0:
        return 0
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def compress_target(target: int) -> int:
    """Compress target in [1, 2^252] to canonical 23-bit-mantissa n_bits (wave2 section 3.3)."""
    _require_exact_int(target, "target")
    if not (MIN_TARGET <= target <= MAX_TARGET):
        raise SimInputError(f"target must be in [1, 2^252], got {target}")
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        mant = target << (8 * (3 - size))
    else:
        mant = target >> (8 * (size - 3))
    if mant & 0x0080_0000:
        mant >>= 8
        size += 1
    return (size << 24) | mant


def canonical_nbits(n_bits: int) -> bool:
    """Check canonicalNBits predicate from wave2 section 3.3."""
    _require_exact_int(n_bits, "n_bits")
    if not (0 <= n_bits <= 0xFFFF_FFFF):
        return False
    exp = n_bits >> 24
    mant = n_bits & 0x00FF_FFFF
    if not (1 <= exp <= 32) or mant == 0 or (mant & 0x0080_0000) != 0:
        return False
    expanded = expand_nbits(n_bits)
    if not (MIN_TARGET <= expanded <= MAX_TARGET):
        return False
    return compress_target(expanded) == n_bits


def mtp11(ancestor_timestamps: Sequence[int]) -> int:
    """Compute O(1) median-time-past over up to 11 non-decreasing ancestors (wave2 section 3.2)."""
    n = len(ancestor_timestamps)
    if n == 0:
        return 0
    k = min(n, 11)
    return ancestor_timestamps[n - k + (k // 2)]


def valid_timestamp(ancestor_timestamps: Sequence[int], candidate: int) -> bool:
    """Check stateless consensus timestamp rules from wave2 section 3.2."""
    _require_exact_int(candidate, "candidate")
    if not ancestor_timestamps:
        return False
    parent_ts = ancestor_timestamps[-1]
    med = mtp11(ancestor_timestamps)
    return candidate >= parent_ts and candidate > med and candidate <= MAX_CONSENSUS_TIMESTAMP


def scheduled_supply_after(height: int) -> int:
    """Compute scheduledSupplyAfter(h) = floor(C * h / (h + K)) in atoms (wave2 section 5)."""
    _require_exact_int(height, "height")
    if height < 0:
        raise SimInputError(f"height must be >= 0, got {height}")
    return (MAX_SUPPLY_CAP_ATOMS * height) // (height + FRONTIER_PERIOD_BLOCKS)


def subsidy_at_height(height: int) -> int:
    """Compute subsidyAtHeight(h) in atoms (wave2 section 5)."""
    _require_exact_int(height, "height")
    if height < 0:
        raise SimInputError(f"height must be >= 0, got {height}")
    if height == 0:
        return 0
    return scheduled_supply_after(height) - scheduled_supply_after(height - 1)


def format_atoms_as_pqr(atoms: int) -> str:
    """Format an exact atom count as a decimal PQR string without float rounding."""
    sign = "-" if atoms < 0 else ""
    whole, rem = divmod(abs(atoms), ATOMS_PER_COIN)
    return f"{sign}{whole}.{rem:08d}"


# --- Analytical Hand-Check Formulas (for README & unit test verification) ---


def analytical_asert_step_difficulty(
    initial_difficulty: float,
    active_hashrate_mult: float,
    elapsed_secs: float,
    half_life_secs: int = SPEC_HALF_LIFE_SECS,
) -> float:
    """Continuous-expectation ASERT trajectory D(t) = M - (M - D_0) * 2^(-t / H).

    Proof: Under parent-anchored ASERT, D(t) = D_0 * 2^(-(t - T * h(t)) / H), so
    (1 / D) dD/dt = -(ln 2 / H) * (1 - T * dh/dt). With expected block arrival rate
    dh/dt = M / (T * D), multiplying by D cancels D in the denominator and yields the
    exact linear first-order ODE dD/dt = (ln 2 / H) * (M - D).
    """
    if half_life_secs <= 0:
        raise SimInputError("half_life_secs must be positive")
    if elapsed_secs < 0:
        raise SimInputError("elapsed_secs must be non-negative")
    return active_hashrate_mult - (active_hashrate_mult - initial_difficulty) * (
        2.0 ** (-elapsed_secs / float(half_life_secs))
    )


def analytical_poisson_slow_time_share(
    mean_spacing_secs: float,
    threshold_secs: float = SLOW_BLOCK_THRESHOLD_SECS,
) -> float:
    """Fraction of wall time spent inside inter-block waits > threshold_secs for Exp(1/mean).

    By the Renewal Reward Theorem for tau ~ Exp(lambda) with lambda = 1 / mean_spacing_secs:
      E[tau * 1_{tau > c}] / E[tau] = (1 + lambda * c) * exp(-lambda * c).
    At mean_spacing_secs = 120 s and threshold_secs = 600 s (lambda * c = 5), this equals
    6 * exp(-5) = 0.040427681994512805 (4.0428%).
    """
    if mean_spacing_secs <= 0 or threshold_secs < 0:
        raise SimInputError("mean_spacing_secs must be > 0 and threshold_secs >= 0")
    x = threshold_secs / mean_spacing_secs
    return (1.0 + x) * math.exp(-x)


def analytical_hover_slow_time_share(parity: float, group_size: float) -> float:
    """Share of wall time in waits > 600 s while a group holds difficulty at D_parity.

    The group joins and leaves around D = parity, so the average hash rate is parity and the
    group is present for a share f = (parity - 1) / group_size of the time (needs f <= 1).
    Blocks then average 120 * parity s without it and 120 * parity / (1 + group_size) s with it.
    """
    present = (parity - 1.0) / group_size
    if not 0.0 <= present <= 1.0:
        raise SimInputError("the group cannot hold difficulty at this parity")
    away_mean = TARGET_SPACING_SECS * parity
    return (1.0 - present) * analytical_poisson_slow_time_share(
        away_mean
    ) + present * analytical_poisson_slow_time_share(away_mean / (1.0 + group_size))


# --- Simulation Data Structures & Engine ---


@dataclass(frozen=True)
class ScenarioSpec:
    """Complete deterministic specification of one coin-hopping or baseline scenario."""

    key: str
    label: str
    horizon_days: int
    half_life_secs: int
    steady_anchor_target: int
    initial_difficulty_mult: Fraction
    parity_difficulty_mult: Fraction
    steady_hashrate_mult: Fraction
    switching_size_mult: Fraction
    join_margin: Fraction
    reaction_delay_secs: int
    price_jump_at_secs: int | None = None
    price_after_jump: Fraction = Fraction(1, 1)
    visitor_size_mult: Fraction = Fraction(0, 1)
    visitor_start_secs: int | None = None
    visitor_end_secs: int | None = None
    checkpoints_secs: tuple[int, ...] = ()


@dataclass(frozen=True)
class SingleRunMetrics:
    """Metrics recorded from a single seeded trajectory."""

    seed: int
    blocks_mined: int
    switches: int
    avg_wait_secs: float
    max_wait_secs: float
    slow_time_share_pct: float
    min_difficulty: float
    max_difficulty: float
    difficulty_swing_ratio: float
    actual_issued_atoms: int
    planned_issued_atoms: int
    issued_delta_pqr: float
    issued_delta_pct: float
    steady_work_units: float
    other_work_units: float
    steady_atoms: int
    other_atoms: int
    steady_vs_other_per_work: float | None
    post_20d_avg_wait_secs: float | None
    checkpoint_difficulties: dict[int, float]


@dataclass(frozen=True)
class MetricSpread:
    """Mean and min..max range across N seeded runs."""

    mean: float
    minimum: float
    maximum: float

    def to_dict(self, digits: int = 4) -> dict[str, float]:
        return {
            "mean": round(self.mean, digits),
            "min": round(self.minimum, digits),
            "max": round(self.maximum, digits),
        }


@dataclass(frozen=True)
class ScenarioSummary:
    """Aggregated statistics across N independent deterministic seeds."""

    spec: ScenarioSpec
    runs: tuple[SingleRunMetrics, ...]
    blocks_mined: MetricSpread
    switches: MetricSpread
    avg_wait_secs: MetricSpread
    max_wait_secs: MetricSpread
    slow_time_share_pct: MetricSpread
    min_difficulty: MetricSpread
    max_difficulty: MetricSpread
    difficulty_swing_ratio: MetricSpread
    issued_delta_pqr: MetricSpread
    issued_delta_pct: MetricSpread
    steady_vs_other_per_work: MetricSpread | None
    post_20d_avg_wait_secs: MetricSpread | None
    checkpoint_difficulties: dict[int, MetricSpread]


def _spread(values: Sequence[float]) -> MetricSpread:
    return MetricSpread(
        mean=sum(values) / len(values),
        minimum=min(values),
        maximum=max(values),
    )


def _genesis_target_for_difficulty(steady_anchor_target: int, diff_mult: Fraction) -> int:
    """Compute canonical genesis target T_0 = expand(compress(clamp(floor((T_steady+1)/D)-1)))."""
    if diff_mult <= 0:
        raise SimInputError("initial_difficulty_mult must be > 0")
    raw = ((steady_anchor_target + 1) * diff_mult.denominator) // diff_mult.numerator - 1
    clamped = min(MAX_TARGET, max(MIN_TARGET, raw))
    return expand_nbits(compress_target(clamped))


def simulate_single_run(spec: ScenarioSpec, seed: int) -> SingleRunMetrics:
    """Simulate one continuous-time Poisson block-arrival trajectory under Wave 2 rules."""
    horizon_secs = spec.horizon_days * 86_400
    planned_blocks = horizon_secs // TARGET_SPACING_SECS
    planned_atoms = scheduled_supply_after(planned_blocks)

    rng = random.Random(seed)
    steady_target = spec.steady_anchor_target
    steady_denom_int = steady_target + 1
    steady_denom_float = float(steady_denom_int)

    genesis_target = _genesis_target_for_difficulty(steady_target, spec.initial_difficulty_mult)
    half_life_secs = spec.half_life_secs

    steady_mult_float = float(spec.steady_hashrate_mult)
    switch_mult_float = float(spec.switching_size_mult)
    has_switcher = spec.switching_size_mult > 0
    visitor_mult_float = float(spec.visitor_size_mult)
    has_visitor = (
        spec.visitor_size_mult > 0
        and spec.visitor_start_secs is not None
        and spec.visitor_end_secs is not None
        and spec.visitor_end_secs > spec.visitor_start_secs
    )

    p_parity_num = spec.parity_difficulty_mult.numerator
    p_parity_den = spec.parity_difficulty_mult.denominator
    m_num = spec.join_margin.numerator
    m_den = spec.join_margin.denominator
    join_rhs_factor = m_den + m_num
    delay_secs = float(spec.reaction_delay_secs)

    sub_1 = subsidy_at_height(1)

    price_jump_t = float(spec.price_jump_at_secs) if spec.price_jump_at_secs is not None else None
    price_num = 1
    price_den = 1
    price_jumped = False

    visitor_start_t = float(spec.visitor_start_secs) if has_visitor else None
    visitor_end_t = float(spec.visitor_end_secs) if has_visitor else None

    recent_ts: list[int] = [0]
    t = 0.0
    height = 0
    prev_supply_atoms = 0

    hopper_active = False
    pending_hopper_state: bool | None = None
    pending_switch_t: float | None = None
    switches = 0

    total_wait_secs = 0.0
    max_wait_secs = 0.0
    slow_time_secs = 0.0
    post_20d_wait_sum = 0.0
    post_20d_wait_count = 0
    twenty_days_secs = 20.0 * 86_400.0

    min_difficulty = float("inf")
    max_difficulty = 0.0

    steady_work = 0.0
    other_work = 0.0
    steady_atoms = 0
    other_atoms = 0

    checkpoints_sorted = sorted(spec.checkpoints_secs)
    next_cp_idx = 0
    checkpoint_diffs: dict[int, float] = {}

    def update_reaction_timer(now_t: float, cand_sub: int, cand_target: int) -> None:
        nonlocal pending_hopper_state, pending_switch_t
        if not has_switcher:
            return
        lhs_base = price_num * cand_sub * (cand_target + 1) * p_parity_num
        rhs_base = price_den * sub_1 * steady_denom_int * p_parity_den
        if not hopper_active:
            wants_join = (lhs_base * m_den) > (rhs_base * join_rhs_factor)
            if wants_join:
                if pending_hopper_state is not True:
                    pending_hopper_state = True
                    pending_switch_t = now_t + delay_secs
            else:
                pending_hopper_state = None
                pending_switch_t = None
        else:
            wants_leave = lhs_base < rhs_base
            if wants_leave:
                if pending_hopper_state is not False:
                    pending_hopper_state = False
                    pending_switch_t = now_t + delay_secs
            else:
                pending_hopper_state = None
                pending_switch_t = None

    while t < horizon_secs:
        cand_height = height + 1
        parent_ts = recent_ts[-1]
        expected_t256 = asert_next_target_u256(
            genesis_target,
            height,
            parent_ts,
            half_life_secs=half_life_secs,
        )
        cand_target = expand_nbits(compress_target(expected_t256))
        cand_diff = steady_denom_float / float(cand_target + 1)
        if cand_diff < min_difficulty:
            min_difficulty = cand_diff
        if cand_diff > max_difficulty:
            max_difficulty = cand_diff

        cand_supply = (MAX_SUPPLY_CAP_ATOMS * cand_height) // (
            cand_height + FRONTIER_PERIOD_BLOCKS
        )
        cand_sub = cand_supply - prev_supply_atoms

        update_reaction_timer(t, cand_sub, cand_target)

        block_wait_start = t
        inv_cand_diff_120 = float(cand_target + 1) / (120.0 * steady_denom_float)

        while True:
            while (
                next_cp_idx < len(checkpoints_sorted)
                and checkpoints_sorted[next_cp_idx] <= t
            ):
                checkpoint_diffs[checkpoints_sorted[next_cp_idx]] = cand_diff
                next_cp_idx += 1

            visitor_on = (
                has_visitor
                and visitor_start_t is not None
                and visitor_end_t is not None
                and (visitor_start_t <= t < visitor_end_t)
            )
            other_mult = (switch_mult_float if hopper_active else 0.0) + (
                visitor_mult_float if visitor_on else 0.0
            )
            active_mult = steady_mult_float + other_mult
            arrival_rate = active_mult * inv_cand_diff_120

            next_boundary = float(horizon_secs)
            boundary_kind = "horizon"

            if pending_switch_t is not None and pending_switch_t < next_boundary:
                next_boundary = pending_switch_t
                boundary_kind = "switch"

            if (
                not price_jumped
                and price_jump_t is not None
                and t < price_jump_t < next_boundary
            ):
                next_boundary = price_jump_t
                boundary_kind = "price"

            if has_visitor and visitor_start_t is not None and t < visitor_start_t < next_boundary:
                next_boundary = visitor_start_t
                boundary_kind = "visitor_start"

            if has_visitor and visitor_end_t is not None and t < visitor_end_t < next_boundary:
                next_boundary = visitor_end_t
                boundary_kind = "visitor_end"

            if (
                next_cp_idx < len(checkpoints_sorted)
                and t < float(checkpoints_sorted[next_cp_idx]) < next_boundary
            ):
                next_boundary = float(checkpoints_sorted[next_cp_idx])
                boundary_kind = "checkpoint"

            dt_block = rng.expovariate(arrival_rate)
            if t + dt_block <= next_boundary:
                steady_work += steady_mult_float * dt_block
                other_work += other_mult * dt_block
                t += dt_block

                while (
                    next_cp_idx < len(checkpoints_sorted)
                    and checkpoints_sorted[next_cp_idx] <= t
                ):
                    checkpoint_diffs[checkpoints_sorted[next_cp_idx]] = cand_diff
                    next_cp_idx += 1

                wait_secs = t - block_wait_start
                total_wait_secs += wait_secs
                if wait_secs > max_wait_secs:
                    max_wait_secs = wait_secs
                if wait_secs > SLOW_BLOCK_THRESHOLD_SECS:
                    slow_time_secs += wait_secs
                if t >= twenty_days_secs:
                    post_20d_wait_sum += wait_secs
                    post_20d_wait_count += 1

                height = cand_height
                prev_supply_atoms = cand_supply

                n_anc = len(recent_ts)
                k_anc = n_anc if n_anc < 11 else 11
                med_ts = recent_ts[n_anc - k_anc + (k_anc >> 1)]
                wall_ts = int(t)
                blk_ts = wall_ts if wall_ts >= parent_ts else parent_ts
                if med_ts + 1 > blk_ts:
                    blk_ts = med_ts + 1
                if n_anc >= 11:
                    recent_ts = recent_ts[1:] + [blk_ts]
                else:
                    recent_ts.append(blk_ts)

                if other_mult > 0.0 and (rng.random() * active_mult) < other_mult:
                    other_atoms += cand_sub
                else:
                    steady_atoms += cand_sub
                break

            dt_step = next_boundary - t
            steady_work += steady_mult_float * dt_step
            other_work += other_mult * dt_step
            t = next_boundary

            if boundary_kind == "checkpoint":
                checkpoint_diffs[checkpoints_sorted[next_cp_idx]] = cand_diff
                next_cp_idx += 1
            elif boundary_kind == "switch":
                assert pending_hopper_state is not None
                hopper_active = pending_hopper_state
                pending_hopper_state = None
                pending_switch_t = None
                switches += 1
                update_reaction_timer(t, cand_sub, cand_target)
            elif boundary_kind == "price":
                price_jumped = True
                price_num = spec.price_after_jump.numerator
                price_den = spec.price_after_jump.denominator
                update_reaction_timer(t, cand_sub, cand_target)
            elif boundary_kind in ("visitor_start", "visitor_end"):
                pass
            elif boundary_kind == "horizon":
                trailing_wait = t - block_wait_start
                if trailing_wait > max_wait_secs:
                    max_wait_secs = trailing_wait
                if trailing_wait > SLOW_BLOCK_THRESHOLD_SECS:
                    slow_time_secs += trailing_wait
                while next_cp_idx < len(checkpoints_sorted):
                    checkpoint_diffs[checkpoints_sorted[next_cp_idx]] = cand_diff
                    next_cp_idx += 1
                break

    avg_wait = (total_wait_secs / height) if height > 0 else float(horizon_secs)
    slow_share_pct = 100.0 * slow_time_secs / float(horizon_secs)
    swing_ratio = (max_difficulty / min_difficulty) if min_difficulty > 0 else 1.0

    delta_atoms = prev_supply_atoms - planned_atoms
    delta_pqr = delta_atoms / float(ATOMS_PER_COIN)
    delta_pct = (100.0 * delta_atoms / float(planned_atoms)) if planned_atoms > 0 else 0.0

    steady_vs_other: float | None = None
    if other_work > 0.0 and other_atoms > 0 and steady_work > 0.0:
        steady_per_work = steady_atoms / steady_work
        other_per_work = other_atoms / other_work
        steady_vs_other = steady_per_work / other_per_work

    post_20d_avg = (
        (post_20d_wait_sum / post_20d_wait_count) if post_20d_wait_count > 0 else None
    )

    return SingleRunMetrics(
        seed=seed,
        blocks_mined=height,
        switches=switches,
        avg_wait_secs=avg_wait,
        max_wait_secs=max_wait_secs,
        slow_time_share_pct=slow_share_pct,
        min_difficulty=min_difficulty,
        max_difficulty=max_difficulty,
        difficulty_swing_ratio=swing_ratio,
        actual_issued_atoms=prev_supply_atoms,
        planned_issued_atoms=planned_atoms,
        issued_delta_pqr=delta_pqr,
        issued_delta_pct=delta_pct,
        steady_work_units=steady_work,
        other_work_units=other_work,
        steady_atoms=steady_atoms,
        other_atoms=other_atoms,
        steady_vs_other_per_work=steady_vs_other,
        post_20d_avg_wait_secs=post_20d_avg,
        checkpoint_difficulties=checkpoint_diffs,
    )


def run_scenario(spec: ScenarioSpec, base_seed: int, num_runs: int) -> ScenarioSummary:
    """Execute num_runs deterministic seeds for spec and compute means and min..max spreads."""
    _require_exact_int(base_seed, "base_seed")
    _require_exact_int(num_runs, "num_runs")
    if not (1 <= num_runs <= MAX_RUNS):
        raise SimInputError(f"num_runs must be in [1, {MAX_RUNS}], got {num_runs}")
    if not (1 <= spec.horizon_days <= MAX_HORIZON_DAYS):
        raise SimInputError(
            f"horizon_days must be in [1, {MAX_HORIZON_DAYS}], got {spec.horizon_days}"
        )

    runs = tuple(simulate_single_run(spec, base_seed + i) for i in range(num_runs))
    ratios = [
        r.steady_vs_other_per_work
        for r in runs
        if r.steady_vs_other_per_work is not None
    ]
    post_20d = [
        r.post_20d_avg_wait_secs
        for r in runs
        if r.post_20d_avg_wait_secs is not None
    ]
    cp_spreads: dict[int, MetricSpread] = {}
    for cp in spec.checkpoints_secs:
        cp_vals = [r.checkpoint_difficulties[cp] for r in runs if cp in r.checkpoint_difficulties]
        if cp_vals:
            cp_spreads[cp] = _spread(cp_vals)

    return ScenarioSummary(
        spec=spec,
        runs=runs,
        blocks_mined=_spread([float(r.blocks_mined) for r in runs]),
        switches=_spread([float(r.switches) for r in runs]),
        avg_wait_secs=_spread([r.avg_wait_secs for r in runs]),
        max_wait_secs=_spread([r.max_wait_secs for r in runs]),
        slow_time_share_pct=_spread([r.slow_time_share_pct for r in runs]),
        min_difficulty=_spread([r.min_difficulty for r in runs]),
        max_difficulty=_spread([r.max_difficulty for r in runs]),
        difficulty_swing_ratio=_spread([r.difficulty_swing_ratio for r in runs]),
        issued_delta_pqr=_spread([r.issued_delta_pqr for r in runs]),
        issued_delta_pct=_spread([r.issued_delta_pct for r in runs]),
        steady_vs_other_per_work=_spread(ratios) if len(ratios) == len(runs) else None,
        post_20d_avg_wait_secs=_spread(post_20d) if len(post_20d) == len(runs) else None,
        checkpoint_difficulties=cp_spreads,
    )


# --- Suite Construction ---


def _delay_label(delay_secs: int) -> str:
    if delay_secs % 3600 == 0:
        return f"{delay_secs // 3600} h"
    if delay_secs % 60 == 0:
        return f"{delay_secs // 60} min"
    return f"{delay_secs} s"


def _half_life_label(half_life_secs: int) -> str:
    if half_life_secs % 86_400 == 0:
        days = half_life_secs // 86_400
        return f"{days} day" if days == 1 else f"{days} days"
    if half_life_secs % 3_600 == 0:
        hours = half_life_secs // 3_600
        return f"{hours} hour" if hours == 1 else f"{hours} hours"
    return f"{half_life_secs} s"


def build_main_grid(
    *,
    horizon_days: int,
    half_life_secs: int,
    anchor_target: int,
    parity_difficulty: Fraction,
    join_margin: Fraction,
    prefix: str,
) -> list[ScenarioSpec]:
    specs: list[ScenarioSpec] = []
    for size in GROUP_SIZES:
        for delay in REACTION_DELAYS_SECS:
            specs.append(
                ScenarioSpec(
                    key=f"{prefix}_s{size}_d{delay}",
                    label=f"{size}x switcher, {_delay_label(delay)} delay",
                    horizon_days=horizon_days,
                    half_life_secs=half_life_secs,
                    steady_anchor_target=anchor_target,
                    initial_difficulty_mult=parity_difficulty,
                    parity_difficulty_mult=parity_difficulty,
                    steady_hashrate_mult=Fraction(1, 1),
                    switching_size_mult=Fraction(size, 1),
                    join_margin=join_margin,
                    reaction_delay_secs=delay,
                )
            )
    return specs


def build_full_suite(
    *,
    horizon_days: int = DEFAULT_HORIZON_DAYS,
    anchor_target: int = DEFAULT_ANCHOR_TARGET,
    parity_difficulty: Fraction = DEFAULT_PARITY_DIFFICULTY,
    join_margin: Fraction = DEFAULT_JOIN_MARGIN,
) -> dict[str, list[ScenarioSpec]]:
    """Build all scenario groups required by issue #481 items 1 through 5."""
    step_checkpoints = tuple(
        cp
        for cp in (
            172_800,
            345_600,
            547_763,
            691_200,
            1_121_792,
            1_728_000,
            horizon_days * 86_400,
        )
        if cp <= horizon_days * 86_400
    )

    hand_checks = [
        ScenarioSpec(
            key="steady_only_1x",
            label="No switching group (1x steady miners, D_0 = 1.0)",
            horizon_days=horizon_days,
            half_life_secs=SPEC_HALF_LIFE_SECS,
            steady_anchor_target=anchor_target,
            initial_difficulty_mult=Fraction(1, 1),
            parity_difficulty_mult=Fraction(1, 1),
            steady_hashrate_mult=Fraction(1, 1),
            switching_size_mult=Fraction(0, 1),
            join_margin=join_margin,
            reaction_delay_secs=600,
        ),
        ScenarioSpec(
            key="permanent_10x_step",
            label="Permanent 10x hash-rate increase at t = 0 (D_0 = 1.0 -> 10.0)",
            horizon_days=horizon_days,
            half_life_secs=SPEC_HALF_LIFE_SECS,
            steady_anchor_target=anchor_target,
            initial_difficulty_mult=Fraction(1, 1),
            parity_difficulty_mult=Fraction(1, 1),
            steady_hashrate_mult=Fraction(10, 1),
            switching_size_mult=Fraction(0, 1),
            join_margin=join_margin,
            reaction_delay_secs=600,
            checkpoints_secs=step_checkpoints,
        ),
        ScenarioSpec(
            key="parity_1x_dip_hunter",
            label="Steady-parity baseline (D_parity = 1.0, 10x switcher, 10 min delay)",
            horizon_days=horizon_days,
            half_life_secs=SPEC_HALF_LIFE_SECS,
            steady_anchor_target=anchor_target,
            initial_difficulty_mult=Fraction(1, 1),
            parity_difficulty_mult=Fraction(1, 1),
            steady_hashrate_mult=Fraction(1, 1),
            switching_size_mult=Fraction(10, 1),
            join_margin=join_margin,
            reaction_delay_secs=600,
        ),
    ]

    main_2d = build_main_grid(
        horizon_days=horizon_days,
        half_life_secs=SPEC_HALF_LIFE_SECS,
        anchor_target=anchor_target,
        parity_difficulty=parity_difficulty,
        join_margin=join_margin,
        prefix="h2d",
    )

    jump_at = min(DEFAULT_PRICE_JUMP_DAY, max(1, horizon_days // 3)) * 86_400
    vis_start = min(DEFAULT_VISITOR_START_DAY, max(1, horizon_days // 6)) * 86_400
    vis_end = min(horizon_days * 86_400, vis_start + DEFAULT_VISITOR_DURATION_SECS)

    shocks: list[ScenarioSpec] = []
    for size in GROUP_SIZES:
        shocks.append(
            ScenarioSpec(
                key=f"price_up_half_s{size}",
                label=f"Price +50% once (day {jump_at // 86400}), {size}x switcher, 1 h delay",
                horizon_days=horizon_days,
                half_life_secs=SPEC_HALF_LIFE_SECS,
                steady_anchor_target=anchor_target,
                initial_difficulty_mult=parity_difficulty,
                parity_difficulty_mult=parity_difficulty,
                steady_hashrate_mult=Fraction(1, 1),
                switching_size_mult=Fraction(size, 1),
                join_margin=join_margin,
                reaction_delay_secs=3_600,
                price_jump_at_secs=jump_at,
                price_after_jump=Fraction(3, 2),
            )
        )
    for size in GROUP_SIZES:
        shocks.append(
            ScenarioSpec(
                key=f"price_down_half_s{size}",
                label=f"Price -50% once (day {jump_at // 86400}), {size}x switcher, 1 h delay",
                horizon_days=horizon_days,
                half_life_secs=SPEC_HALF_LIFE_SECS,
                steady_anchor_target=anchor_target,
                initial_difficulty_mult=parity_difficulty,
                parity_difficulty_mult=parity_difficulty,
                steady_hashrate_mult=Fraction(1, 1),
                switching_size_mult=Fraction(size, 1),
                join_margin=join_margin,
                reaction_delay_secs=3_600,
                price_jump_at_secs=jump_at,
                price_after_jump=Fraction(1, 2),
            )
        )
    for size in GROUP_SIZES:
        shocks.append(
            ScenarioSpec(
                key=f"one_day_visitor_s{size}",
                label=f"1-day {size}x visitor (day {vis_start // 86400}..{vis_end // 86400}), never returns",
                horizon_days=horizon_days,
                half_life_secs=SPEC_HALF_LIFE_SECS,
                steady_anchor_target=anchor_target,
                initial_difficulty_mult=Fraction(1, 1),
                parity_difficulty_mult=Fraction(1, 1),
                steady_hashrate_mult=Fraction(1, 1),
                switching_size_mult=Fraction(0, 1),
                join_margin=join_margin,
                reaction_delay_secs=600,
                visitor_size_mult=Fraction(size, 1),
                visitor_start_secs=vis_start,
                visitor_end_secs=vis_end,
            )
        )

    parity_rows = [
        ScenarioSpec(
            key=f"parity_{parity}_s{size}",
            label=f"D_parity = {parity}, {size}x switcher, 1 h delay",
            horizon_days=horizon_days,
            half_life_secs=SPEC_HALF_LIFE_SECS,
            steady_anchor_target=anchor_target,
            initial_difficulty_mult=parity,
            parity_difficulty_mult=parity,
            steady_hashrate_mult=Fraction(1, 1),
            switching_size_mult=Fraction(size, 1),
            join_margin=join_margin,
            reaction_delay_secs=3_600,
        )
        for parity in SENSITIVITY_PARITIES
        for size in GROUP_SIZES
    ]

    out: dict[str, list[ScenarioSpec]] = {
        "hand_checks": hand_checks,
        "main_2d": main_2d,
        "shocks_2d": shocks,
        "parity_2d": parity_rows,
    }
    for hl in COMPARISON_HALF_LIVES_SECS:
        out[f"half_life_{hl}"] = build_main_grid(
            horizon_days=horizon_days,
            half_life_secs=hl,
            anchor_target=anchor_target,
            parity_difficulty=parity_difficulty,
            join_margin=join_margin,
            prefix=f"hl_{hl}",
        )
    return out


# --- Untrusted Config & CLI Parsing ---


def _parse_positive_fraction(raw: Any, name: str, *, allow_zero: bool = False) -> Fraction:
    if isinstance(raw, bool):
        raise SimInputError(f"{name} must be a number or string, not boolean")
    if isinstance(raw, int):
        frac = Fraction(raw, 1)
    elif isinstance(raw, float):
        if not math.isfinite(raw):
            raise SimInputError(f"{name} must be finite")
        frac = Fraction(str(raw))
    elif isinstance(raw, str):
        text = raw.strip()
        if not text or len(text) > 64:
            raise SimInputError(f"{name} string is empty or too long")
        if "e" in text.lower():
            # Fraction("1e999999999") would build a number with a billion digits.
            raise SimInputError(f"write {name} as a decimal or a fraction, without an exponent")
        try:
            frac = Fraction(text)
        except (ValueError, ZeroDivisionError) as exc:
            raise SimInputError(f"invalid {name} {raw!r}: {exc}") from exc
    else:
        raise SimInputError(f"invalid type for {name}: {type(raw).__name__}")

    if allow_zero:
        if frac < 0:
            raise SimInputError(f"{name} must be >= 0, got {raw!r}")
    else:
        if frac <= 0:
            raise SimInputError(f"{name} must be > 0, got {raw!r}")
    return frac


def _parse_anchor_target(raw: Any) -> int:
    if isinstance(raw, bool):
        raise SimInputError("anchor_target must not be boolean")
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        text = raw.strip()
        if not text or len(text) > 80:
            raise SimInputError("anchor_target string is empty or too long")
        try:
            val = int(text, 16) if text.lower().startswith("0x") else int(text, 10)
        except ValueError as exc:
            raise SimInputError(f"invalid anchor_target {raw!r}") from exc
    else:
        raise SimInputError(f"anchor_target must be int or hex/decimal string, got {type(raw).__name__}")

    if not (MIN_TARGET <= val <= MAX_TARGET):
        raise SimInputError(f"anchor_target must be in [1, 2^252], got {val}")
    return val


def _no_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise SimInputError(f"duplicate JSON key in config: {key!r}")
        out[key] = val
    return out


def _bounded_json_int(text: str) -> int:
    if len(text) > MAX_CONFIG_INT_DIGITS:
        raise SimInputError(f"config contains an integer longer than {MAX_CONFIG_INT_DIGITS} digits")
    return int(text)


def _forbid_json_constant(constant: str) -> Any:
    raise SimInputError(f"non-finite JSON constant {constant!r} is forbidden")


def load_untrusted_config(path: Path) -> dict[str, Any]:
    """Read and validate an untrusted JSON configuration file with strict size/type bounds."""
    try:
        st = os.stat(path)
    except OSError as exc:
        raise SimInputError(f"cannot read config file '{path}': {exc}") from exc

    if not stat.S_ISREG(st.st_mode):
        raise SimInputError(f"config path '{path}' must be a regular file")
    if st.st_size > MAX_CONFIG_BYTES:
        raise SimInputError(
            f"config file '{path}' exceeds {MAX_CONFIG_BYTES} bytes ({st.st_size} bytes)"
        )

    try:
        with path.open("rb") as fh:
            raw_bytes = fh.read(MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise SimInputError(f"cannot read config file '{path}': {exc}") from exc

    if len(raw_bytes) > MAX_CONFIG_BYTES:
        raise SimInputError(f"config file '{path}' exceeds {MAX_CONFIG_BYTES} bytes")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SimInputError(f"config file '{path}' is not valid UTF-8: {exc}") from exc

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_duplicate_json_keys,
            parse_constant=_forbid_json_constant,
            parse_int=_bounded_json_int,
        )
    except json.JSONDecodeError as exc:
        raise SimInputError(f"invalid JSON in '{path}': {exc}") from exc
    except RecursionError as exc:
        raise SimInputError(f"config file '{path}' is nested too deeply") from exc

    if not isinstance(parsed, dict):
        raise SimInputError(f"config root in '{path}' must be a JSON object")

    allowed_keys = {
        "days",
        "runs",
        "seed",
        "parity_difficulty",
        "join_margin",
        "anchor_target",
    }
    unknown = sorted(set(parsed.keys()) - allowed_keys)
    if unknown:
        raise SimInputError(f"unknown config field(s) in '{path}': {', '.join(unknown)}")
    return parsed


# --- Formatting Helpers ---


def _fmt_spread(sp: MetricSpread, fmt: str = ".1f", suffix: str = "") -> str:
    return f"{format(sp.mean, fmt)}{suffix} ({format(sp.minimum, fmt)}..{format(sp.maximum, fmt)})"


def render_markdown_table(summaries: Sequence[ScenarioSummary]) -> str:
    """Format a Markdown report table showing mean and (min..max) spread across runs."""
    lines = [
        "| Scenario | Switches | Avg wait (s) | Max wait (s) | Time in >10m blocks | Difficulty swing (max/min) | Coins vs. plan (PQR / %) | Steady / other per work |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for s in summaries:
        if s.steady_vs_other_per_work is not None:
            earn_col = _fmt_spread(s.steady_vs_other_per_work, ".3f", "x")
        else:
            earn_col = "n/a"
        coins_col = (
            f"{s.issued_delta_pqr.mean:+,.0f} PQR / {s.issued_delta_pct.mean:+.2f}% "
            f"({s.issued_delta_pct.minimum:+.2f}..{s.issued_delta_pct.maximum:+.2f}%)"
        )
        lines.append(
            f"| {s.spec.label} "
            f"| {_fmt_spread(s.switches, '.1f')} "
            f"| {_fmt_spread(s.avg_wait_secs, '.1f')} "
            f"| {_fmt_spread(s.max_wait_secs, '.0f')} "
            f"| {_fmt_spread(s.slow_time_share_pct, '.2f', '%')} "
            f"| {_fmt_spread(s.difficulty_swing_ratio, '.2f', 'x')} "
            f"| {coins_col} "
            f"| {earn_col} |"
        )
    return "\n".join(lines)


def render_step_checkpoints_table(step_summary: ScenarioSummary) -> str:
    """Compare simulated permanent 10x step difficulty against the analytical half-life ODE."""
    lines = [
        "| Elapsed time | Half-lives (t / H) | Hand ODE D(t) = 10 - 9 * 2^(-t/H) | Simulated D(t) mean (min..max) | Hand expected wait 120*D/10 |",
        "| --- | --- | --- | --- | --- |",
    ]
    hl = step_summary.spec.half_life_secs
    for cp_secs, sp in sorted(step_summary.checkpoint_difficulties.items()):
        days = cp_secs / 86_400.0
        n_hl = cp_secs / float(hl)
        hand_d = analytical_asert_step_difficulty(1.0, 10.0, float(cp_secs), hl)
        hand_wait = 120.0 * hand_d / 10.0
        lines.append(
            f"| {days:.2f} d ({cp_secs:,} s) "
            f"| {n_hl:.2f} "
            f"| {hand_d:.4f}x "
            f"| {_fmt_spread(sp, '.4f', 'x')} "
            f"| {hand_wait:.2f} s |"
        )
    return "\n".join(lines)


def summary_to_dict(s: ScenarioSummary) -> dict[str, Any]:
    return {
        "key": s.spec.key,
        "label": s.spec.label,
        "half_life_secs": s.spec.half_life_secs,
        "horizon_days": s.spec.horizon_days,
        "runs_count": len(s.runs),
        "seeds": [r.seed for r in s.runs],
        "blocks_mined": s.blocks_mined.to_dict(1),
        "switches": s.switches.to_dict(1),
        "avg_wait_secs": s.avg_wait_secs.to_dict(3),
        "max_wait_secs": s.max_wait_secs.to_dict(1),
        "slow_time_share_pct": s.slow_time_share_pct.to_dict(3),
        "min_difficulty": s.min_difficulty.to_dict(4),
        "max_difficulty": s.max_difficulty.to_dict(4),
        "difficulty_swing_ratio": s.difficulty_swing_ratio.to_dict(4),
        "issued_delta_pqr": s.issued_delta_pqr.to_dict(2),
        "issued_delta_pct": s.issued_delta_pct.to_dict(4),
        "steady_vs_other_per_work": (
            s.steady_vs_other_per_work.to_dict(4)
            if s.steady_vs_other_per_work is not None
            else None
        ),
        "post_20d_avg_wait_secs": (
            s.post_20d_avg_wait_secs.to_dict(3)
            if s.post_20d_avg_wait_secs is not None
            else None
        ),
        "checkpoint_difficulties": {
            str(cp): sp.to_dict(4) for cp, sp in sorted(s.checkpoint_difficulties.items())
        },
    }


def build_assumptions_manifest(
    *,
    horizon_days: int,
    num_runs: int,
    base_seed: int,
    anchor_target: int,
    parity_difficulty: Fraction,
    join_margin: Fraction,
) -> dict[str, Any]:
    planned_blocks = (horizon_days * 86_400) // TARGET_SPACING_SECS
    planned_atoms = scheduled_supply_after(planned_blocks)
    return {
        "consensus_rules_from_spec": {
            "source": "rfcs/specs/wave2-tier1-consensus.md sections 3.2, 3.3, 3.3.1, 5",
            "target_spacing_secs": TARGET_SPACING_SECS,
            "spec_half_life_secs": SPEC_HALF_LIFE_SECS,
            "min_target": hex(MIN_TARGET),
            "max_target": hex(MAX_TARGET),
            "max_supply_cap_atoms": MAX_SUPPLY_CAP_ATOMS,
            "frontier_period_blocks": FRONTIER_PERIOD_BLOCKS,
        },
        "assumptions": {
            "horizon_days": {
                "value": horizon_days,
                "planned_blocks": planned_blocks,
                "planned_issuance_atoms": planned_atoms,
                "planned_issuance_pqr_exact": format_atoms_as_pqr(planned_atoms),
                "tag": "assumption",
            },
            "runs_and_seeds": {
                "num_runs": num_runs,
                "base_seed": base_seed,
                "seeds": [base_seed + i for i in range(num_runs)],
                "tag": "assumption",
            },
            "steady_anchor_target": {
                "value_hex": hex(anchor_target),
                "nbits_hex": f"{compress_target(anchor_target):#010x}",
                "steady_hashrate_units": 1.0,
                "note": "Calibrates steady-miner-only equilibrium difficulty D = 1.0 away from [1, 2^252] clamps.",
                "tag": "assumption",
            },
            "parity_difficulty_mult": {
                "value": float(parity_difficulty),
                "fraction": f"{parity_difficulty.numerator}/{parity_difficulty.denominator}",
                "steady_share_of_parity": f"{parity_difficulty.denominator}/{parity_difficulty.numerator}",
                "note": (
                    "At initial price 1.0 and height-1 subsidy, mining elsewhere pays the same per hash as "
                    "mining here at D = parity_difficulty_mult * D_steady (so steady miners supply "
                    f"{parity_difficulty.denominator}/{parity_difficulty.numerator} of parity hash rate)."
                ),
                "tag": "assumption",
            },
            "join_margin_and_leave_rule": {
                "join_margin_pct": round(100.0 * float(join_margin), 4),
                "leave_margin_pct": 0.0,
                "note": "Group decides to join when pay_here > (1 + margin) * pay_elsewhere and leave when pay_here < pay_elsewhere.",
                "tag": "assumption",
            },
            "sensitivity_parities": {
                "values": [float(p) for p in SENSITIVITY_PARITIES],
                "note": "Section 5 repeats the 1 h rows with steady miners at 1/D_parity of parity hash rate.",
                "tag": "assumption",
            },
            "switching_group_sizes_mult": {
                "values": list(GROUP_SIZES),
                "tag": "assumption",
            },
            "reaction_delays_secs": {
                "values": list(REACTION_DELAYS_SECS),
                "tag": "assumption",
            },
            "one_time_shocks": {
                "price_jump_day": min(DEFAULT_PRICE_JUMP_DAY, max(1, horizon_days // 3)),
                "price_up_multiplier": 1.5,
                "price_down_multiplier": 0.5,
                "one_day_visitor_start_day": min(DEFAULT_VISITOR_START_DAY, max(1, horizon_days // 6)),
                "one_day_visitor_duration_secs": DEFAULT_VISITOR_DURATION_SECS,
                "tag": "assumption",
            },
            "fees_and_propagation": {
                "tx_fees_atoms": 0,
                "orphan_delay_secs": 0,
                "note": "Block reward is subsidyAtHeight(h) only; zero propagation delay isolates DAA dynamics.",
                "tag": "assumption",
            },
        },
    }


def render_full_markdown_report(
    manifest: dict[str, Any],
    results: dict[str, list[ScenarioSummary]],
) -> str:
    assump = manifest["assumptions"]
    horizon_days = assump["horizon_days"]["value"]
    planned_blocks = assump["horizon_days"]["planned_blocks"]
    planned_atoms = assump["horizon_days"]["planned_issuance_atoms"]
    planned_pqr = planned_atoms / float(ATOMS_PER_COIN)
    num_runs = assump["runs_and_seeds"]["num_runs"]
    seeds = assump["runs_and_seeds"]["seeds"]
    anchor_hex = assump["steady_anchor_target"]["value_hex"]
    anchor_nbits_hex = assump["steady_anchor_target"]["nbits_hex"]
    parity_val = assump["parity_difficulty_mult"]["value"]
    parity_str = assump["parity_difficulty_mult"]["fraction"]
    steady_share_str = assump["parity_difficulty_mult"]["steady_share_of_parity"]
    margin_pct = assump["join_margin_and_leave_rule"]["join_margin_pct"]
    delays_str = ", ".join(_delay_label(d) for d in assump["reaction_delays_secs"]["values"])

    sections: list[str] = [
        "# Coin-Hopping Miner Simulation (`wave2-tier1-consensus.md` Section 3.3 ASERT-2d)",
        "",
        "## Inputs and Labelled Assumptions",
        "",
        f"- **Consensus rules `[spec]`:** `T = {TARGET_SPACING_SECS} s`, `H = {SPEC_HALF_LIFE_SECS:,} s` (`{_half_life_label(SPEC_HALF_LIFE_SECS)}`), parent-anchored 256-bit `asert_next_target_u256` + canonical 23-bit `n_bits` (`[1, 2^252]`), `MTP-11` honest timestamp floor (`wave2` sections 3.2–3.3.1), and Expanding Frontier `subsidyAtHeight(h)` (`C = {MAX_SUPPLY_CAP_ATOMS // ATOMS_PER_COIN:,} PQR`, `K = {FRONTIER_PERIOD_BLOCKS:,}` blocks, `wave2` section 5).",
        f"- **Horizon & schedule `[assumption]`:** `{horizon_days} days` (`{horizon_days * 86_400:,} s`), `{planned_blocks:,}` planned blocks, `{planned_pqr:,.2f} PQR` (`{planned_atoms:,}` atoms) scheduled emission from height `1..={planned_blocks}`.",
        f"- **Deterministic Monte Carlo runs `[assumption]`:** `{num_runs}` independent Poisson runs per row (seeds `{seeds[0]}..{seeds[-1]}`). Every cell reports **`mean (min..max)`** across all `{num_runs}` runs.",
        f"- **Steady miners & anchor `[assumption]`:** Steady hash rate `= 1.0` unit calibrated to `T_steady = {anchor_hex}` (`n_bits = {anchor_nbits_hex}`); zero transaction fees and zero propagation delay.",
        f"- **Outside payout & hysteresis `[assumption]`:** Mining elsewhere pays the same per hash as mining height 1 at difficulty `D_parity = {parity_str} x D_steady` (`{parity_val:.2f}x`, so steady miners supply `{steady_share_str}` of parity hash rate and switching miners compete for the rest). Genesis starts at `D_0 = D_parity`. Switching group joins when `pay_here > (1 + {margin_pct:.1f}%) * pay_elsewhere` and leaves when `pay_here < pay_elsewhere`, after its reaction delay (`{delays_str}`).",
        "",
        "## 1. Hand-Checkable Baseline Cases (Spec Half-Life = 2 Days)",
        "",
        render_markdown_table(results["hand_checks"]),
    ]

    step_summary = next(
        (s for s in results["hand_checks"] if s.spec.key == "permanent_10x_step"),
        None,
    )
    if step_summary is not None and step_summary.checkpoint_difficulties:
        step_hl = step_summary.spec.half_life_secs
        blocks_per_hl = step_hl // TARGET_SPACING_SECS
        hand_excess_blocks = (step_hl / float(TARGET_SPACING_SECS)) * math.log2(10.0)
        hand_excess_atoms = (
            scheduled_supply_after(planned_blocks + round(hand_excess_blocks)) - planned_atoms
        )
        hand_excess_pqr = hand_excess_atoms / float(ATOMS_PER_COIN)
        post20 = (
            _fmt_spread(step_summary.post_20d_avg_wait_secs, ".2f", " s")
            if step_summary.post_20d_avg_wait_secs is not None
            else "n/a"
        )
        sections.extend(
            [
                "",
                "### Permanent 10x Hash-Rate Step: Half-Life Settling Checkpoints",
                "",
                render_step_checkpoints_table(step_summary),
                "",
                f"- **Post-settling block spacing (days 20..{horizon_days}):** `{post20}` vs. `{float(TARGET_SPACING_SECS):.2f} s` hand target.",
                f"- **Cumulative excess blocks over {horizon_days} days:** `{step_summary.blocks_mined.mean - planned_blocks:+,.1f}` simulated vs. `+{blocks_per_hl:,} * log2(10) = +{hand_excess_blocks:,.1f}` blocks hand formula (`+{hand_excess_pqr:,.0f} PQR`).",
            ]
        )

    sections.extend(
        [
            "",
            "## 2. Main Coin-Hopping Table (Spec Half-Life = 2 Days / 172,800 s)",
            "",
            render_markdown_table(results["main_2d"]),
            "",
            "## 3. One-Time Price Jumps (+50% / -50%) and 1-Day Visitor Group (Spec Half-Life = 2 Days)",
            "",
            render_markdown_table(results["shocks_2d"]),
        ]
    )

    for hl in COMPARISON_HALF_LIVES_SECS:
        hl_label = _half_life_label(hl)
        sections.extend(
            [
                "",
                f"## 4. Half-Life Comparison: H = {hl_label} ({hl:,} s) — Comparison Only (Spec Stays 2 Days)",
                "",
                render_markdown_table(results[f"half_life_{hl}"]),
            ]
        )

    sections.extend(
        [
            "",
            "## 5. How the Result Depends on the Steady Miners' Share (Spec Half-Life = 2 Days)",
            "",
            render_markdown_table(results["parity_2d"]),
        ]
    )

    return "\n".join(sections)


def _parse_cli_int(raw: str, name: str, minimum: int, maximum: int) -> int:
    text = raw.strip()
    if not text or len(text) > 32:
        raise SimInputError(f"{name} is empty or too long")
    try:
        val = int(text, 10)
    except ValueError as exc:
        raise SimInputError(f"{name} must be a base-10 integer, got {raw!r}") from exc
    if not (minimum <= val <= maximum):
        raise SimInputError(f"{name} must be in [{minimum}, {maximum}], got {val}")
    return val


def parse_args(argv: Sequence[str]) -> dict[str, Any]:
    parser = argparse.ArgumentParser(
        prog="hopping_sim.py",
        description="Model profit-switching miners under Wave 2 ASERT-2d difficulty.",
        add_help=True,
    )
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help="Optional JSON file overriding simulation assumptions (read as untrusted data).",
    )
    parser.add_argument(
        "--days",
        type=str,
        default=None,
        help=f"Simulation horizon in days (1..{MAX_HORIZON_DAYS}, default {DEFAULT_HORIZON_DAYS}).",
    )
    parser.add_argument(
        "--runs",
        type=str,
        default=None,
        help=f"Deterministic seeded runs per scenario (1..{MAX_RUNS}, default {DEFAULT_RUNS}).",
    )
    parser.add_argument(
        "--seed",
        type=str,
        default=None,
        help=f"Base integer PRNG seed (default {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--parity-difficulty",
        type=str,
        default=None,
        help="Outside-option parity difficulty multiple relative to steady miners (default 1.5).",
    )
    parser.add_argument(
        "--join-margin",
        type=str,
        default=None,
        help="Fractional payout margin above outside option required to join (default 0.05).",
    )
    parser.add_argument(
        "--anchor",
        type=str,
        default=None,
        help="Steady-miner anchor target in hex or decimal (default 0x100...0 = 2^200).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON instead of Markdown tables.",
    )

    try:
        ns = parser.parse_args(list(argv))
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        raise SystemExit(code) from exc

    cfg: dict[str, Any] = {}
    if ns.config is not None:
        cfg = load_untrusted_config(Path(ns.config))

    if "days" in cfg:
        days = _require_exact_int(cfg["days"], "days")
        if not (1 <= days <= MAX_HORIZON_DAYS):
            raise SimInputError(f"days must be in [1, {MAX_HORIZON_DAYS}], got {days}")
    else:
        days = DEFAULT_HORIZON_DAYS
    if ns.days is not None:
        days = _parse_cli_int(ns.days, "--days", 1, MAX_HORIZON_DAYS)

    if "runs" in cfg:
        runs = _require_exact_int(cfg["runs"], "runs")
        if not (1 <= runs <= MAX_RUNS):
            raise SimInputError(f"runs must be in [1, {MAX_RUNS}], got {runs}")
    else:
        runs = DEFAULT_RUNS
    if ns.runs is not None:
        runs = _parse_cli_int(ns.runs, "--runs", 1, MAX_RUNS)

    if "seed" in cfg:
        seed = _require_exact_int(cfg["seed"], "seed")
        if not (0 <= seed <= (1 << 63) - 1):
            raise SimInputError(f"seed must be in [0, 2^63 - 1], got {seed}")
    else:
        seed = DEFAULT_SEED
    if ns.seed is not None:
        seed = _parse_cli_int(ns.seed, "--seed", 0, (1 << 63) - 1)

    if "parity_difficulty" in cfg:
        parity = _parse_positive_fraction(cfg["parity_difficulty"], "parity_difficulty")
    else:
        parity = DEFAULT_PARITY_DIFFICULTY
    if ns.parity_difficulty is not None:
        parity = _parse_positive_fraction(ns.parity_difficulty, "--parity-difficulty")
    if not (Fraction(1, 10) <= parity <= Fraction(1_000, 1)):
        raise SimInputError("parity_difficulty must be in [0.1, 1000]")

    if "join_margin" in cfg:
        margin = _parse_positive_fraction(cfg["join_margin"], "join_margin", allow_zero=True)
    else:
        margin = DEFAULT_JOIN_MARGIN
    if ns.join_margin is not None:
        margin = _parse_positive_fraction(ns.join_margin, "--join-margin", allow_zero=True)
    if margin > Fraction(10, 1):
        raise SimInputError("join_margin must be <= 10.0")

    if "anchor_target" in cfg:
        anchor = _parse_anchor_target(cfg["anchor_target"])
    else:
        anchor = DEFAULT_ANCHOR_TARGET
    if ns.anchor is not None:
        anchor = _parse_anchor_target(ns.anchor)

    return {
        "days": days,
        "runs": runs,
        "seed": seed,
        "parity_difficulty": parity,
        "join_margin": margin,
        "anchor_target": anchor,
        "as_json": bool(ns.json),
    }


def main(argv: Sequence[str] | None = None) -> int:
    args_list = sys.argv[1:] if argv is None else list(argv)
    try:
        params = parse_args(args_list)
        suite = build_full_suite(
            horizon_days=params["days"],
            anchor_target=params["anchor_target"],
            parity_difficulty=params["parity_difficulty"],
            join_margin=params["join_margin"],
        )
        results: dict[str, list[ScenarioSummary]] = {}
        for group_name, specs in suite.items():
            results[group_name] = [
                run_scenario(sp, params["seed"], params["runs"]) for sp in specs
            ]
        manifest = build_assumptions_manifest(
            horizon_days=params["days"],
            num_runs=params["runs"],
            base_seed=params["seed"],
            anchor_target=params["anchor_target"],
            parity_difficulty=params["parity_difficulty"],
            join_margin=params["join_margin"],
        )
        if params["as_json"]:
            payload = {
                "schema": "hopping_sim/v1",
                **manifest,
                "results": {
                    group: [summary_to_dict(s) for s in summaries]
                    for group, summaries in results.items()
                },
            }
            print(json.dumps(payload, indent=2))
        else:
            print(render_full_markdown_report(manifest, results))
        return 0
    except SimInputError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
