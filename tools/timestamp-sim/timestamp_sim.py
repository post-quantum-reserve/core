#!/usr/bin/env python3
"""Model how false block timestamps affect ASERT-2d difficulty and PQR issuance.

Implements Wave 2 Tier-1 consensus timestamp, n_bits, ASERT-2d, and Expanding
Frontier emission rules directly from rfcs/specs/wave2-tier1-consensus.md
sections 3.2-3.4 and 5 using exact integers (Python 3 standard library only,
no network access, no PoW hashing).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import math
from pathlib import Path
import random
import stat
import sys
from typing import Any, Sequence


# Consensus constants from rfcs/specs/wave2-tier1-consensus.md §§3.2-3.4, §5.
TARGET_SPACING_SECS = 120
HALF_LIFE_SECS = 172_800  # 2 days (1,440 nominal blocks)
MAX_FUTURE_DRIFT_SECS = 900  # 15 minutes (§3.4 item 2 honest-node deferral)
MAX_CONSENSUS_TIMESTAMP = 1 << 40  # 1,099,511,627,776 (§3.2 item 3)
MIN_TARGET = 1
MAX_TARGET = 1 << 252
MIN_NBITS = 0x0101_0000
MAX_NBITS = 0x2010_0000

ATOMS_PER_COIN = 100_000_000
MAX_SUPPLY_CAP_ATOMS = 2_100_000_000_000_000  # 21,000,000 * 10^8 (§5)
FRONTIER_PERIOD_BLOCKS = 2_629_800  # 10 nominal Julian years at 120 s (§5)

# Safety limits for untrusted CLI / JSON config inputs.
MAX_CONFIG_BYTES = 1_048_576  # 1 MiB
MAX_SIM_DAYS = 3_650  # 10 years
MAX_SIM_RUNS = 500
MAX_SEED_VALUE = (1 << 63) - 1

DEFAULT_ANCHOR_NBITS = 0x1A01_0000  # expand(0x1a010000) == 2^200
DEFAULT_MINORITY_SHARES = (0.10, 0.25, 0.40, 0.49)
DEFAULT_HORIZON_DAYS = 90
DEFAULT_MAJORITY_SHARE = 0.60
DEFAULT_MAJORITY_DAYS = 30
DEFAULT_RUNS = 20
DEFAULT_BASE_SEED = 20261223
DEFAULT_GENESIS_TIMESTAMP = 0
SWITCHING_ENDGAME_HALF_LIVES = 3  # final 6 days stay on latest to harvest

MINORITY_PLANS = ("latest", "earliest", "switching")


class SimInputError(ValueError):
    """Raised when CLI arguments or untrusted configuration files are invalid."""


@dataclass(frozen=True)
class SimConfig:
    """Explicitly labelled model assumptions."""

    minority_shares: tuple[float, ...] = DEFAULT_MINORITY_SHARES
    horizon_days: int = DEFAULT_HORIZON_DAYS
    majority_share: float = DEFAULT_MAJORITY_SHARE
    majority_days: int = DEFAULT_MAJORITY_DAYS
    runs: int = DEFAULT_RUNS
    base_seed: int = DEFAULT_BASE_SEED
    genesis_timestamp: int = DEFAULT_GENESIS_TIMESTAMP
    anchor_nbits: int = DEFAULT_ANCHOR_NBITS


# ---------------------------------------------------------------------------
# Consensus rules from rfcs/specs/wave2-tier1-consensus.md §§3.2-3.4 and §5
# ---------------------------------------------------------------------------


def expand_nbits(n_bits: int) -> int:
    """Expand a 32-bit compact n_bits word into an exact integer target (§3.3)."""
    if isinstance(n_bits, bool) or not isinstance(n_bits, int):
        raise SimInputError("n_bits must be an integer")
    if not (0 <= n_bits <= 0xFFFF_FFFF):
        return 0
    exp = (n_bits >> 24) & 0xFF
    mant = n_bits & 0x00FF_FFFF
    if exp == 0 or mant == 0 or (mant & 0x0080_0000) != 0:
        return 0
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def compress_target(target: int) -> int:
    """Encode positive integer target into greatest canonical 23-bit-mantissa n_bits <= target (§3.3)."""
    if isinstance(target, bool) or not isinstance(target, int) or target <= 0:
        raise SimInputError("target must be a positive integer")
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        mant = target << (8 * (3 - size))
    else:
        mant = target >> (8 * (size - 3))
    if mant & 0x0080_0000:
        mant >>= 8
        size += 1
    return (size << 24) | (mant & 0x007F_FFFF)


def is_canonical_nbits(n_bits: int) -> bool:
    """Check canonicalNBits(n_bits) per §3.3 (including the 2^252 cap)."""
    if isinstance(n_bits, bool) or not isinstance(n_bits, int):
        return False
    if not (0 <= n_bits <= 0xFFFF_FFFF):
        return False
    exp = (n_bits >> 24) & 0xFF
    mant = n_bits & 0x00FF_FFFF
    if not (1 <= exp <= 32):
        return False
    if mant == 0 or (mant & 0x0080_0000) != 0:
        return False
    expanded = expand_nbits(n_bits)
    if expanded < MIN_TARGET or expanded > MAX_TARGET:
        return False
    return compress_target(expanded) == n_bits


def asert_next_target_u256(anchor: int, height_delta: int, time_delta: int) -> int:
    """Compute exact integer ASERT-2d target per §3.3.1 (aserti3-2d polynomial)."""
    if (
        isinstance(anchor, bool)
        or isinstance(height_delta, bool)
        or isinstance(time_delta, bool)
        or not isinstance(anchor, int)
        or not isinstance(height_delta, int)
        or not isinstance(time_delta, int)
    ):
        raise SimInputError("ASERT inputs must be integers")
    if not (MIN_TARGET <= anchor <= MAX_TARGET):
        raise SimInputError("anchor out of [1, 2^252] range")
    if height_delta < 0:
        raise SimInputError("height_delta must be non-negative")

    # Step 1: exact signed drift (unbounded Python int exceeds 128-bit requirement).
    drift = time_delta - TARGET_SPACING_SECS * height_delta

    # Step 2: Euclidean division by H = 172,800 so 0 <= r < H for negative drift too.
    q = drift // HALF_LIFE_SECS
    r = drift - q * HALF_LIFE_SECS

    # Step 3: 16-bit fractional shift.
    frac = (r << 16) // HALF_LIFE_SECS

    # Step 4: cubic polynomial approximation of 2^16 * 2^(frac / 2^16).
    poly = (1 << 16) + (
        (
            195_766_423_245_049 * frac
            + 971_821_376 * frac * frac
            + 5_127 * frac * frac * frac
            + (1 << 47)
        )
        >> 48
    )

    # Step 5: floor before shift (unbounded Python int exceeds 269-bit requirement).
    scaled = (anchor * poly) >> 16

    # Step 6: shift by q, saturating left shifts above MAX_TARGET.
    if q >= 0:
        if q >= 253:
            shifted = MAX_TARGET
        else:
            shifted = scaled << q
    else:
        right_shift = -q
        if right_shift >= scaled.bit_length():
            shifted = 0
        else:
            shifted = scaled >> right_shift

    # Step 7: clamp to [MIN_TARGET, MAX_TARGET].
    if shifted < MIN_TARGET:
        return MIN_TARGET
    if shifted > MAX_TARGET:
        return MAX_TARGET
    return shifted


def header_expanded_target(
    anchor: int, height: int, parent_timestamp: int, genesis_timestamp: int = 0
) -> int:
    """Return expand(compress(asert_next_target_u256(...))) for block height >= 1 (§3.3)."""
    raw_target = asert_next_target_u256(
        anchor=anchor,
        height_delta=height - 1,
        time_delta=parent_timestamp - genesis_timestamp,
    )
    return expand_nbits(compress_target(raw_target))


def mtp11(ancestors: Sequence[int]) -> int:
    """Compute O(1) median-time-past over up to 11 non-decreasing ancestor timestamps (§3.2)."""
    h = len(ancestors)
    if h == 0:
        return 0
    k = 11 if h >= 11 else h
    return ancestors[h - k + (k // 2)]


def is_valid_timestamp(ancestors: Sequence[int], candidate: int) -> bool:
    """Stateless consensus timestamp validity for h >= 1 (§3.2)."""
    if isinstance(candidate, bool) or not isinstance(candidate, int):
        return False
    if not ancestors:
        return False
    for i in range(1, len(ancestors)):
        if ancestors[i] < ancestors[i - 1]:
            raise SimInputError("ancestor timestamps must be non-decreasing")
    if candidate < ancestors[-1]:
        return False
    if candidate <= mtp11(ancestors):
        return False
    if candidate > MAX_CONSENSUS_TIMESTAMP:
        return False
    return True


def blocks_at_ceiling(ancestors: Sequence[int]) -> int:
    """Count the blocks at 2^40 that can follow `ancestors` before no timestamp is valid (§3.2)."""
    chain = list(ancestors)
    while is_valid_timestamp(chain, MAX_CONSENSUS_TIMESTAMP):
        chain.append(MAX_CONSENSUS_TIMESTAMP)
    return len(chain) - len(ancestors)


def scheduled_supply_after(height: int) -> int:
    """Exact integer cumulative supply in atoms after height h >= 0 (§5)."""
    if isinstance(height, bool) or not isinstance(height, int) or height < 0:
        raise SimInputError("height must be a non-negative integer")
    return (MAX_SUPPLY_CAP_ATOMS * height) // (height + FRONTIER_PERIOD_BLOCKS)


def subsidy_at_height(height: int) -> int:
    """Exact integer block subsidy in atoms at height h >= 0 (§5)."""
    if isinstance(height, bool) or not isinstance(height, int) or height < 0:
        raise SimInputError("height must be a non-negative integer")
    if height == 0:
        return 0
    return scheduled_supply_after(height) - scheduled_supply_after(height - 1)


# ---------------------------------------------------------------------------
# Hand-bound calculator (Item 3)
# ---------------------------------------------------------------------------


def constant_offset_bounds(
    anchor_nbits: int = DEFAULT_ANCHOR_NBITS,
    offset_secs: int = MAX_FUTURE_DRIFT_SECS,
) -> dict[str, Any]:
    """Compute exact continuous and discrete §3.3.1 bounds for a constant +-offset_secs shift."""
    if not is_canonical_nbits(anchor_nbits):
        raise SimInputError("anchor_nbits must be canonical")
    if isinstance(offset_secs, bool) or not isinstance(offset_secs, int) or offset_secs < 0:
        raise SimInputError("offset_secs must be a non-negative integer")

    anchor = expand_nbits(anchor_nbits)
    t_zero = header_expanded_target(anchor, 1, 0, 0)
    t_plus_at_zero = header_expanded_target(anchor, 1, offset_secs, 0)
    t_minus_at_zero = header_expanded_target(anchor, 1, -offset_secs, 0)

    # Scan all H = 172,800 residues r in [0, H - 1] to get exact worst-case discrete step ratio.
    max_discrete_plus_ratio = 1.0
    min_discrete_minus_ratio = 1.0
    polys = [0] * 65536
    for f in range(65536):
        polys[f] = (1 << 16) + (
            (
                195_766_423_245_049 * f
                + 971_821_376 * f * f
                + 5_127 * f * f * f
                + (1 << 47)
            )
            >> 48
        )
    for r in range(HALF_LIFE_SECS):
        f0 = (r << 16) // HALF_LIFE_SECS
        p0 = polys[f0]

        q_p = (r + offset_secs) // HALF_LIFE_SECS
        r_p = (r + offset_secs) - q_p * HALF_LIFE_SECS
        p_plus = polys[(r_p << 16) // HALF_LIFE_SECS] * (2.0 ** q_p)
        ratio_plus = p_plus / p0
        if ratio_plus > max_discrete_plus_ratio:
            max_discrete_plus_ratio = ratio_plus

        q_m = (r - offset_secs) // HALF_LIFE_SECS
        r_m = (r - offset_secs) - q_m * HALF_LIFE_SECS
        p_minus = polys[(r_m << 16) // HALF_LIFE_SECS] * (2.0 ** q_m)
        ratio_minus = p_minus / p0
        if ratio_minus < min_discrete_minus_ratio:
            min_discrete_minus_ratio = ratio_minus

    cont_plus_ratio = 2.0 ** (offset_secs / HALF_LIFE_SECS)
    cont_minus_ratio = 2.0 ** (-offset_secs / HALF_LIFE_SECS)

    return {
        "offset_secs": offset_secs,
        "half_life_secs": HALF_LIFE_SECS,
        "continuous_plus_target_ratio": cont_plus_ratio,
        "continuous_plus_target_pct": (cont_plus_ratio - 1.0) * 100.0,
        "continuous_plus_diff_pct": (1.0 / cont_plus_ratio - 1.0) * 100.0,
        "continuous_minus_target_ratio": cont_minus_ratio,
        "continuous_minus_target_pct": (cont_minus_ratio - 1.0) * 100.0,
        "continuous_minus_diff_pct": (1.0 / cont_minus_ratio - 1.0) * 100.0,
        "discrete_zero_plus_target_ratio": (t_plus_at_zero + 1) / (t_zero + 1),
        "discrete_zero_plus_target_pct": ((t_plus_at_zero + 1) / (t_zero + 1) - 1.0) * 100.0,
        "discrete_zero_minus_target_ratio": (t_minus_at_zero + 1) / (t_zero + 1),
        "discrete_zero_minus_target_pct": ((t_minus_at_zero + 1) / (t_zero + 1) - 1.0) * 100.0,
        "discrete_max_plus_target_ratio": max_discrete_plus_ratio,
        "discrete_max_plus_target_pct": (max_discrete_plus_ratio - 1.0) * 100.0,
        "discrete_min_plus_diff_pct": (1.0 / max_discrete_plus_ratio - 1.0) * 100.0,
        "discrete_min_minus_target_ratio": min_discrete_minus_ratio,
        "discrete_min_minus_target_pct": (min_discrete_minus_ratio - 1.0) * 100.0,
        "discrete_max_minus_diff_pct": (1.0 / min_discrete_minus_ratio - 1.0) * 100.0,
        "steady_state_extra_blocks_limit": offset_secs / TARGET_SPACING_SECS,
    }


def simulate_deterministic_constant_offset(
    offset_secs: int,
    days: int = DEFAULT_HORIZON_DAYS,
    anchor_nbits: int = DEFAULT_ANCHOR_NBITS,
    genesis_timestamp: int = DEFAULT_GENESIS_TIMESTAMP,
) -> dict[str, Any]:
    """Deterministic expected-arrival-time run where every block reports floor(t_wall) + offset_secs."""
    if not is_canonical_nbits(anchor_nbits):
        raise SimInputError("anchor_nbits must be canonical")
    if abs(offset_secs) > MAX_FUTURE_DRIFT_SECS:
        raise SimInputError("constant offset exceeds +-900 s honest-acceptance bound")
    anchor = expand_nbits(anchor_nbits)
    anchor_p1 = anchor + 1
    horizon = days * 86_400

    t_wall = 0.0
    ts_ring = [genesis_timestamp]
    h = 0
    max_target_ratio = 1.0
    min_target_ratio = 1.0

    while True:
        target = header_expanded_target(anchor, h + 1, ts_ring[-1], genesis_timestamp)
        ratio = (target + 1) / anchor_p1
        if ratio > max_target_ratio:
            max_target_ratio = ratio
        if ratio < min_target_ratio:
            min_target_ratio = ratio
        dt = TARGET_SPACING_SECS / ratio
        if t_wall + dt > horizon:
            break
        t_wall += dt
        h += 1
        mtp = ts_ring[len(ts_ring) // 2]
        min_ts = ts_ring[-1] if ts_ring[-1] >= mtp + 1 else mtp + 1
        desired = genesis_timestamp + int(t_wall) + offset_secs
        ts_val = desired if desired >= min_ts else min_ts
        ts_ring.append(ts_val)
        if len(ts_ring) > 11:
            ts_ring.pop(0)

    return {
        "offset_secs": offset_secs,
        "days": days,
        "blocks": h,
        "nominal_blocks": horizon // TARGET_SPACING_SECS,
        "extra_blocks": h - (horizon // TARGET_SPACING_SECS),
        "max_target_pct": (max_target_ratio - 1.0) * 100.0,
        "min_target_pct": (min_target_ratio - 1.0) * 100.0,
        "final_target_pct": ((header_expanded_target(anchor, h + 1, ts_ring[-1], genesis_timestamp) + 1) / anchor_p1 - 1.0) * 100.0,
    }


# ---------------------------------------------------------------------------
# Summary statistics helper
# ---------------------------------------------------------------------------


def _summarize(values: Sequence[float]) -> dict[str, float]:
    n = len(values)
    if n == 0:
        raise SimInputError("cannot summarize empty sequence")
    mean = sum(values) / n
    if n > 1:
        var = sum((x - mean) ** 2 for x in values) / (n - 1)
        sd = math.sqrt(var)
    else:
        sd = 0.0
    return {
        "mean": mean,
        "sd": sd,
        "min": min(values),
        "max": max(values),
    }


# ---------------------------------------------------------------------------
# Minority honest-acceptance simulations (Items 1-3)
# ---------------------------------------------------------------------------


def _precompute_subsidies(max_height: int) -> list[int]:
    """Precompute exact per-block subsidies in atoms up to max_height."""
    subs = [0] * (max_height + 1)
    prev = 0
    for h in range(1, max_height + 1):
        cur = (MAX_SUPPLY_CAP_ATOMS * h) // (h + FRONTIER_PERIOD_BLOCKS)
        subs[h] = cur - prev
        prev = cur
    return subs


def run_minority_suite(config: SimConfig) -> dict[str, Any]:
    """Run coupled 90-day simulations for all minority shares and timestamp plans."""
    anchor = expand_nbits(config.anchor_nbits)
    anchor_p1 = anchor + 1
    horizon_secs = float(config.horizon_days * 86_400)
    g_ts = config.genesis_timestamp
    endgame_secs = float(SWITCHING_ENDGAME_HALF_LIVES * HALF_LIFE_SECS)

    nominal_blocks = (config.horizon_days * 86_400) // TARGET_SPACING_SECS
    subsidies = _precompute_subsidies(nominal_blocks + 2_000)

    # 1. Generate coupled honest baseline runs (one per seed).
    honest_baselines: list[dict[str, Any]] = []
    for run_idx in range(config.runs):
        seed = config.base_seed + run_idx
        rng = random.Random(seed)
        e_draws: list[float] = []
        u_draws: list[float] = []
        targ_hon: list[int] = []

        t_hon = 0.0
        ts_ring = [g_ts]
        h = 0
        hon_blocks = 0
        hon_end_t = 0.0

        # Buffer +7,200 s beyond horizon so faster manipulated chains share coupled draws.
        while t_hon <= horizon_secs + 7_200.0:
            h += 1
            ed = rng.expovariate(1.0)
            ud = rng.random()
            e_draws.append(ed)
            u_draws.append(ud)

            th = header_expanded_target(anchor, h, ts_ring[-1], g_ts)
            targ_hon.append(th)
            dt = TARGET_SPACING_SECS * ed * (anchor_p1 / (th + 1))
            t_hon += dt

            mtp = ts_ring[len(ts_ring) // 2]
            min_ts = ts_ring[-1] if ts_ring[-1] >= mtp + 1 else mtp + 1
            clk = g_ts + int(t_hon)
            if min_ts > clk + MAX_FUTURE_DRIFT_SECS:
                # Honest nodes defer until local_clock >= ts - 900 (§3.4 item 2).
                t_hon = float((min_ts - MAX_FUTURE_DRIFT_SECS) - g_ts)
                clk = g_ts + int(t_hon)
            ts_h = clk if clk >= min_ts else min_ts
            if ts_h > MAX_CONSENSUS_TIMESTAMP:
                raise SimInputError("timestamp exceeded MAX_CONSENSUS_TIMESTAMP")
            ts_ring.append(ts_h)
            if len(ts_ring) > 11:
                ts_ring.pop(0)

            if t_hon <= horizon_secs:
                hon_blocks = h
                hon_end_t = t_hon

        if hon_blocks + 50 >= len(subsidies):
            subsidies = _precompute_subsidies(hon_blocks + 2_000)

        honest_baselines.append(
            {
                "seed": seed,
                "e_draws": e_draws,
                "u_draws": u_draws,
                "targ_hon": targ_hon,
                "hon_blocks": hon_blocks,
                "hon_end_t": hon_end_t,
                "hon_supply_atoms": scheduled_supply_after(hon_blocks),
                "hon_avg_block_time_s": hon_end_t / hon_blocks if hon_blocks else 0.0,
            }
        )

    honest_summary = {
        "blocks": _summarize([float(b["hon_blocks"]) for b in honest_baselines]),
        "avg_block_time_s": _summarize([b["hon_avg_block_time_s"] for b in honest_baselines]),
        "coins_pqr": _summarize([b["hon_supply_atoms"] / ATOMS_PER_COIN for b in honest_baselines]),
    }

    # 2. Run each (share, plan) against the coupled honest baselines.
    rows: list[dict[str, Any]] = []
    for alpha in config.minority_shares:
        hon_miner_atoms_per_run: list[int] = []
        for base in honest_baselines:
            u_draws = base["u_draws"]
            hb = base["hon_blocks"]
            tot_m = 0
            for hh in range(1, hb + 1):
                if u_draws[hh - 1] < alpha:
                    tot_m += subsidies[hh]
            hon_miner_atoms_per_run.append(tot_m)

        for plan in MINORITY_PLANS:
            avg_bt_vals: list[float] = []
            delta_bt_vals: list[float] = []
            min_diff_pct_vals: list[float] = []
            max_diff_pct_vals: list[float] = []
            signed_extreme_diff_pct_vals: list[float] = []
            max_target_pct_vals: list[float] = []
            extra_coins_vals: list[float] = []
            extra_blocks_vals: list[float] = []
            miner_coin_gain_vals: list[float] = []
            block_share_pct_vals: list[float] = []
            share_diff_pp_vals: list[float] = []

            for run_idx, base in enumerate(honest_baselines):
                e_draws = base["e_draws"]
                u_draws = base["u_draws"]
                targ_hon = base["targ_hon"]
                hon_blocks = base["hon_blocks"]

                t_m = 0.0
                ts_ring = [g_ts]
                h = 0
                m_blocks = 0
                m_end_t = 0.0
                dishonest_count = 0
                dishonest_atoms = 0

                lo_diff_pct = 0.0
                hi_diff_pct = 0.0
                hi_targ_pct = 0.0

                while True:
                    if h >= len(e_draws):
                        ext_rng = random.Random((base["seed"] << 16) ^ h)
                        e_draws.append(ext_rng.expovariate(1.0))
                        u_draws.append(ext_rng.random())

                    ed = e_draws[h]
                    ud = u_draws[h]
                    tm = header_expanded_target(anchor, h + 1, ts_ring[-1], g_ts)

                    if h < hon_blocks:
                        th = targ_hon[h]
                        diff_pct = ((th + 1) / (tm + 1) - 1.0) * 100.0
                        targ_pct = ((tm + 1) / (th + 1) - 1.0) * 100.0
                        if diff_pct < lo_diff_pct:
                            lo_diff_pct = diff_pct
                        if diff_pct > hi_diff_pct:
                            hi_diff_pct = diff_pct
                        if targ_pct > hi_targ_pct:
                            hi_targ_pct = targ_pct

                    dt = TARGET_SPACING_SECS * ed * (anchor_p1 / (tm + 1))
                    if t_m + dt > horizon_secs:
                        break
                    t_m += dt
                    h += 1

                    mtp = ts_ring[len(ts_ring) // 2]
                    min_ts = ts_ring[-1] if ts_ring[-1] >= mtp + 1 else mtp + 1
                    clk = g_ts + int(t_m)
                    if min_ts > clk + MAX_FUTURE_DRIFT_SECS:
                        t_m = float((min_ts - MAX_FUTURE_DRIFT_SECS) - g_ts)
                        if t_m > horizon_secs:
                            h -= 1
                            break
                        clk = g_ts + int(t_m)

                    if ud >= alpha:
                        ts_val = clk if clk >= min_ts else min_ts
                    else:
                        if plan == "latest":
                            lat = clk + MAX_FUTURE_DRIFT_SECS
                            ts_val = lat if lat >= min_ts else min_ts
                        elif plan == "earliest":
                            ts_val = min_ts
                        elif plan == "switching":
                            phase = int(t_m // HALF_LIFE_SECS)
                            if (horizon_secs - t_m) <= endgame_secs or (phase % 2 == 1):
                                lat = clk + MAX_FUTURE_DRIFT_SECS
                                ts_val = lat if lat >= min_ts else min_ts
                            else:
                                ts_val = min_ts
                        else:
                            raise SimInputError(f"unknown plan: {plan}")

                    if ts_val > MAX_CONSENSUS_TIMESTAMP:
                        raise SimInputError("timestamp exceeded MAX_CONSENSUS_TIMESTAMP")

                    ts_ring.append(ts_val)
                    if len(ts_ring) > 11:
                        ts_ring.pop(0)

                    m_blocks = h
                    m_end_t = t_m
                    if ud < alpha:
                        dishonest_count += 1
                        sub = (
                            subsidies[h]
                            if h < len(subsidies)
                            else subsidy_at_height(h)
                        )
                        dishonest_atoms += sub

                m_avg_bt = m_end_t / m_blocks if m_blocks else 0.0
                avg_bt_vals.append(m_avg_bt)
                delta_bt_vals.append(m_avg_bt - base["hon_avg_block_time_s"])

                min_diff_pct_vals.append(lo_diff_pct)
                max_diff_pct_vals.append(hi_diff_pct)
                extreme = lo_diff_pct if abs(lo_diff_pct) >= abs(hi_diff_pct) else hi_diff_pct
                signed_extreme_diff_pct_vals.append(extreme)
                max_target_pct_vals.append(hi_targ_pct)

                m_supply_atoms = scheduled_supply_after(m_blocks)
                extra_coins_vals.append((m_supply_atoms - base["hon_supply_atoms"]) / ATOMS_PER_COIN)
                extra_blocks_vals.append(float(m_blocks - hon_blocks))
                miner_coin_gain_vals.append(
                    (dishonest_atoms - hon_miner_atoms_per_run[run_idx]) / ATOMS_PER_COIN
                )

                b_share_pct = (dishonest_count / m_blocks) * 100.0 if m_blocks else 0.0
                block_share_pct_vals.append(b_share_pct)
                share_diff_pp_vals.append(b_share_pct - alpha * 100.0)

            worst_drop = min(min_diff_pct_vals)
            worst_rise = max(max_diff_pct_vals)
            overall_largest_signed = (
                worst_drop if abs(worst_drop) >= abs(worst_rise) else worst_rise
            )

            rows.append(
                {
                    "dishonest_share": alpha,
                    "dishonest_share_pct": alpha * 100.0,
                    "plan": plan,
                    "avg_block_time_s": _summarize(avg_bt_vals),
                    "delta_block_time_s": _summarize(delta_bt_vals),
                    "min_diff_change_pct": _summarize(min_diff_pct_vals),
                    "max_diff_change_pct": _summarize(max_diff_pct_vals),
                    "largest_signed_diff_change_pct": _summarize(signed_extreme_diff_pct_vals),
                    "overall_min_diff_pct": worst_drop,
                    "overall_max_diff_pct": worst_rise,
                    "overall_largest_diff_pct": overall_largest_signed,
                    "overall_max_target_pct": max(max_target_pct_vals),
                    "extra_blocks": _summarize(extra_blocks_vals),
                    "extra_coins_pqr": _summarize(extra_coins_vals),
                    "dishonest_miner_extra_coins_pqr": _summarize(miner_coin_gain_vals),
                    "dishonest_block_share_pct": _summarize(block_share_pct_vals),
                    "dishonest_share_diff_pp": _summarize(share_diff_pp_vals),
                }
            )

    return {
        "honest_baseline": honest_summary,
        "rows": rows,
    }


# ---------------------------------------------------------------------------
# 60% Majority simulations without honest acceptance (Item 4)
# ---------------------------------------------------------------------------


def run_majority_suite(config: SimConfig) -> dict[str, Any]:
    """Model 60% dishonest majority over 30 days without honest-node local_clock + 900 gate."""
    anchor = expand_nbits(config.anchor_nbits)
    anchor_p1 = anchor + 1
    horizon_secs = float(config.majority_days * 86_400)
    nominal_30d_blocks = (config.majority_days * 86_400) // TARGET_SPACING_SECS
    nominal_30d_coins = scheduled_supply_after(nominal_30d_blocks) / ATOMS_PER_COIN
    g_ts = config.genesis_timestamp
    share = config.majority_share

    freeze_blocks: list[float] = []
    freeze_avg_bt: list[float] = []
    freeze_final_ts_advance: list[float] = []
    freeze_final_lag_days: list[float] = []
    freeze_max_diff_mult: list[float] = []
    freeze_extra_coins: list[float] = []

    predate_jump_offset = int(horizon_secs) + MAX_FUTURE_DRIFT_SECS - 6_000
    predate_blocks: list[float] = []
    predate_avg_bt: list[float] = []
    predate_min_diff_mult: list[float] = []
    predate_end_diff_mult: list[float] = []
    predate_final_ts_advance: list[float] = []
    predate_extra_coins: list[float] = []

    for run_idx in range(config.runs):
        rng = random.Random(config.base_seed + 100_000 + run_idx)

        # --- Case A: Backward timestamp freeze ---
        t_wall = 0.0
        ts_ring = [g_ts]
        h = 0
        max_diff_mult = 1.0
        while True:
            tm = header_expanded_target(anchor, h + 1, ts_ring[-1], g_ts)
            diff_mult = anchor_p1 / (tm + 1)
            if diff_mult > max_diff_mult:
                max_diff_mult = diff_mult
            rate = (share / TARGET_SPACING_SECS) / diff_mult
            dt = rng.expovariate(rate)
            if t_wall + dt > horizon_secs:
                break
            t_wall += dt
            h += 1
            mtp = ts_ring[len(ts_ring) // 2]
            ts_val = ts_ring[-1] if ts_ring[-1] >= mtp + 1 else mtp + 1
            ts_ring.append(ts_val)
            if len(ts_ring) > 11:
                ts_ring.pop(0)

        freeze_blocks.append(float(h))
        freeze_avg_bt.append(t_wall / h if h else horizon_secs)
        ts_adv = float(ts_ring[-1] - g_ts)
        freeze_final_ts_advance.append(ts_adv)
        freeze_final_lag_days.append((horizon_secs - ts_adv) / 86_400.0)
        freeze_max_diff_mult.append(max_diff_mult)
        freeze_extra_coins.append(
            scheduled_supply_after(h) / ATOMS_PER_COIN - nominal_30d_coins
        )

        # --- Case B: 30-day pre-dated forward jump ---
        rng_b = random.Random(config.base_seed + 200_000 + run_idx)
        t_wall_b = 0.0
        ts_ring_b = [g_ts]
        h_b = 0
        min_diff_mult_b = 1.0
        end_diff_mult_b = 1.0
        while True:
            tm_b = header_expanded_target(anchor, h_b + 1, ts_ring_b[-1], g_ts)
            diff_mult_b = anchor_p1 / (tm_b + 1)
            if diff_mult_b < min_diff_mult_b:
                min_diff_mult_b = diff_mult_b
            end_diff_mult_b = diff_mult_b
            rate_b = (share / TARGET_SPACING_SECS) / diff_mult_b
            dt_b = rng_b.expovariate(rate_b)
            if t_wall_b + dt_b > horizon_secs:
                break
            t_wall_b += dt_b
            h_b += 1
            mtp_b = ts_ring_b[len(ts_ring_b) // 2]
            min_ts_b = ts_ring_b[-1] if ts_ring_b[-1] >= mtp_b + 1 else mtp_b + 1
            if h_b == 1:
                desired_b = g_ts + predate_jump_offset
                ts_val_b = desired_b if desired_b >= min_ts_b else min_ts_b
            else:
                ts_val_b = min_ts_b
            ts_ring_b.append(ts_val_b)
            if len(ts_ring_b) > 11:
                ts_ring_b.pop(0)

        predate_blocks.append(float(h_b))
        predate_avg_bt.append(t_wall_b / h_b if h_b else horizon_secs)
        predate_min_diff_mult.append(min_diff_mult_b)
        predate_end_diff_mult.append(end_diff_mult_b)
        predate_final_ts_advance.append(float(ts_ring_b[-1] - g_ts))
        predate_extra_coins.append(
            scheduled_supply_after(h_b) / ATOMS_PER_COIN - nominal_30d_coins
        )

    # Case C: Exact stateless §3.2 / §3.3 consensus boundary (never seeking honest clock parity).
    # At block height = 2, height_delta = 1, so drift = time_delta - 120 * 1.
    # Adding +120 s on top of ceil(log2(MAX_TARGET / anchor)) * H achieves drift >= k * H,
    # clamping block 2's target directly to MAX_TARGET = 2^252.
    half_lives_to_max_target = max(
        0, math.ceil(math.log2(MAX_TARGET / anchor))
    )
    secs_to_max_target = (
        half_lives_to_max_target * HALF_LIFE_SECS + TARGET_SPACING_SECS
    )
    target_after_clamp_jump = header_expanded_target(
        anchor, 2, g_ts + secs_to_max_target, g_ts
    )
    min_possible_diff_mult = anchor_p1 / (target_after_clamp_jump + 1)

    # Every further block must pass mtp11, so blocks at the ceiling soon leave no valid time.
    mature_chain = [g_ts + TARGET_SPACING_SECS * i for i in range(11)]

    return {
        "majority_share": share,
        "majority_share_pct": share * 100.0,
        "horizon_days": config.majority_days,
        "nominal_honest_blocks": nominal_30d_blocks,
        "nominal_honest_coins_pqr": nominal_30d_coins,
        "backward_freeze": {
            "blocks": _summarize(freeze_blocks),
            "avg_block_time_s": _summarize(freeze_avg_bt),
            "reported_time_advance_s": _summarize(freeze_final_ts_advance),
            "clock_lag_days": _summarize(freeze_final_lag_days),
            "peak_difficulty_multiplier": _summarize(freeze_max_diff_mult),
            "peak_difficulty_change_pct": _summarize(
                [(m - 1.0) * 100.0 for m in freeze_max_diff_mult]
            ),
            "extra_coins_vs_nominal_pqr": _summarize(freeze_extra_coins),
        },
        "forward_predated_30d": {
            "initial_jump_secs": predate_jump_offset,
            "blocks": _summarize(predate_blocks),
            "avg_block_time_s": _summarize(predate_avg_bt),
            "reported_time_advance_s": _summarize(predate_final_ts_advance),
            "min_difficulty_multiplier": _summarize(predate_min_diff_mult),
            "min_difficulty_change_pct": _summarize(
                [(m - 1.0) * 100.0 for m in predate_min_diff_mult]
            ),
            "end_difficulty_multiplier": _summarize(predate_end_diff_mult),
            "end_difficulty_change_pct": _summarize(
                [(m - 1.0) * 100.0 for m in predate_end_diff_mult]
            ),
            "extra_coins_vs_nominal_pqr": _summarize(predate_extra_coins),
        },
        "stateless_consensus_limits": {
            "half_lives_to_max_target": half_lives_to_max_target,
            "jump_secs_to_max_target": secs_to_max_target,
            "clamped_target_hex": hex(target_after_clamp_jump),
            "min_difficulty_multiplier": min_possible_diff_mult,
            "max_consensus_timestamp": MAX_CONSENSUS_TIMESTAMP,
            "blocks_at_ceiling_from_genesis": blocks_at_ceiling([g_ts]),
            "blocks_at_ceiling_after_10_blocks": blocks_at_ceiling(mature_chain),
        },
    }


# ---------------------------------------------------------------------------
# Untrusted JSON config & CLI input parsing / validation
# ---------------------------------------------------------------------------


def _no_duplicate_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise SimInputError(f"duplicate JSON key: {key!r}")
        out[key] = val
    return out


def _require_int(name: str, val: Any, lo: int, hi: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise SimInputError(f"{name} must be an integer (got {type(val).__name__})")
    if not (lo <= val <= hi):
        raise SimInputError(f"{name} must be between {lo} and {hi} (got {val})")
    return val


def _require_share(name: str, val: Any, lo_exclusive: float, hi_exclusive: float) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise SimInputError(f"{name} must be a number")
    try:
        fval = float(val)
    except OverflowError as exc:
        raise SimInputError(f"{name} is too large") from exc
    if not math.isfinite(fval) or not (lo_exclusive < fval < hi_exclusive):
        raise SimInputError(
            f"{name} must be finite and strictly within ({lo_exclusive}, {hi_exclusive}), got {val}"
        )
    return fval


def _parse_nbits_value(val: Any) -> int:
    if isinstance(val, bool):
        raise SimInputError("anchor_nbits must not be a boolean")
    if isinstance(val, int):
        nb = val
    elif isinstance(val, str):
        s = val.strip()
        if not s or len(s) > 32:
            raise SimInputError("anchor_nbits string is empty or too long")
        try:
            nb = int(s, 16) if s.lower().startswith("0x") else int(s, 10)
        except ValueError as exc:
            raise SimInputError(f"invalid anchor_nbits {val!r}") from exc
    else:
        raise SimInputError("anchor_nbits must be an integer or hex string")
    if not is_canonical_nbits(nb):
        raise SimInputError(f"anchor_nbits {hex(nb)} is not canonical under §3.3")
    return nb


def load_config_file(path_str: str) -> dict[str, Any]:
    """Read and strictly validate an untrusted JSON configuration file."""
    path = Path(path_str)
    try:
        st = path.stat()
    except OSError as exc:
        raise SimInputError(f"cannot read config file {path_str!r}: {exc.strerror}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise SimInputError(f"config path {path_str!r} is not a regular file")
    if st.st_size > MAX_CONFIG_BYTES:
        raise SimInputError(
            f"config file {path_str!r} exceeds {MAX_CONFIG_BYTES} byte limit ({st.st_size} bytes)"
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise SimInputError(f"failed reading {path_str!r}: {exc.strerror}") from exc
    if len(raw_bytes) > MAX_CONFIG_BYTES:
        raise SimInputError(f"config file {path_str!r} exceeds {MAX_CONFIG_BYTES} byte limit")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SimInputError(f"config file {path_str!r} is not valid UTF-8") from exc
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_duplicate_object_pairs,
            parse_constant=lambda c: (_ for _ in ()).throw(
                SimInputError(f"non-finite JSON constant {c!r} is not allowed")
            ),
        )
    except json.JSONDecodeError as exc:
        raise SimInputError(f"invalid JSON in {path_str!r}: {exc.msg} (line {exc.lineno})") from exc
    except SimInputError:
        raise
    except ValueError as exc:  # an integer past Python's 4,300-digit limit
        raise SimInputError(f"a number in {path_str!r} is too long") from exc
    except RecursionError as exc:
        raise SimInputError(f"{path_str!r} is nested too deeply") from exc
    if not isinstance(parsed, dict):
        raise SimInputError("config JSON root must be an object")

    allowed_keys = {
        "minority_shares",
        "horizon_days",
        "majority_share",
        "majority_days",
        "runs",
        "base_seed",
        "genesis_timestamp",
        "anchor_nbits",
    }
    unknown = sorted(set(parsed.keys()) - allowed_keys)
    if unknown:
        raise SimInputError(f"unknown config keys: {', '.join(unknown)}")
    return parsed


def build_config(raw: dict[str, Any]) -> SimConfig:
    """Validate merged raw dictionary into an immutable SimConfig."""
    shares_raw = raw.get("minority_shares", list(DEFAULT_MINORITY_SHARES))
    if not isinstance(shares_raw, (list, tuple)) or not (1 <= len(shares_raw) <= 16):
        raise SimInputError("minority_shares must be a list of 1..16 numbers")
    shares = tuple(
        _require_share(f"minority_shares[{i}]", v, 0.0, 0.5)
        for i, v in enumerate(shares_raw)
    )

    horizon_days = _require_int(
        "horizon_days", raw.get("horizon_days", DEFAULT_HORIZON_DAYS), 90, MAX_SIM_DAYS
    )
    majority_share = _require_share(
        "majority_share", raw.get("majority_share", DEFAULT_MAJORITY_SHARE), 0.5, 1.0000001
    )
    if majority_share > 1.0:
        raise SimInputError("majority_share must be <= 1.0")
    majority_days = _require_int(
        "majority_days", raw.get("majority_days", DEFAULT_MAJORITY_DAYS), 1, MAX_SIM_DAYS
    )
    runs = _require_int("runs", raw.get("runs", DEFAULT_RUNS), 1, MAX_SIM_RUNS)
    base_seed = _require_int(
        "base_seed", raw.get("base_seed", DEFAULT_BASE_SEED), 0, MAX_SEED_VALUE
    )
    genesis_timestamp = _require_int(
        "genesis_timestamp",
        raw.get("genesis_timestamp", DEFAULT_GENESIS_TIMESTAMP),
        0,
        MAX_CONSENSUS_TIMESTAMP // 2,
    )
    anchor_nbits = _parse_nbits_value(raw.get("anchor_nbits", DEFAULT_ANCHOR_NBITS))

    return SimConfig(
        minority_shares=shares,
        horizon_days=horizon_days,
        majority_share=majority_share,
        majority_days=majority_days,
        runs=runs,
        base_seed=base_seed,
        genesis_timestamp=genesis_timestamp,
        anchor_nbits=anchor_nbits,
    )


# ---------------------------------------------------------------------------
# Report assembly & Markdown table rendering
# ---------------------------------------------------------------------------


def run_all(config: SimConfig) -> dict[str, Any]:
    """Execute hand-bound check, minority 90-day suite, and 60% majority 30-day suite."""
    bounds = constant_offset_bounds(config.anchor_nbits, MAX_FUTURE_DRIFT_SECS)
    det_plus = simulate_deterministic_constant_offset(
        MAX_FUTURE_DRIFT_SECS, config.horizon_days, config.anchor_nbits, config.genesis_timestamp
    )
    det_minus = simulate_deterministic_constant_offset(
        -MAX_FUTURE_DRIFT_SECS, config.horizon_days, config.anchor_nbits, config.genesis_timestamp
    )
    minority = run_minority_suite(config)
    majority = run_majority_suite(config)

    assumptions = {
        "dishonest_minority_shares_assumption": list(config.minority_shares),
        "minority_horizon_days_assumption": config.horizon_days,
        "majority_dishonest_share_assumption": config.majority_share,
        "majority_horizon_days_assumption": config.majority_days,
        "monte_carlo_runs_assumption": config.runs,
        "fixed_base_seed_assumption": config.base_seed,
        "genesis_timestamp_assumption": config.genesis_timestamp,
        "genesis_anchor_nbits_assumption": hex(config.anchor_nbits),
        "genesis_anchor_target_assumption": hex(expand_nbits(config.anchor_nbits)),
        "hashrate_and_network_assumption": (
            "Constant total hash rate calibrated to 120 s nominal spacing at genesis anchor; "
            "instant block propagation (0 s relay delay); memoryless Poisson arrivals coupled "
            "across plans via Common Random Numbers per seed; zero transaction fees (subsidy only)."
        ),
        "switching_plan_assumption": (
            "Dishonest miner alternates 2-day (1 half-life) phases between earliest allowed "
            "timestamp and latest immediately accepted timestamp (+900 s), staying on latest "
            "for the final 3 half-lives (6 days) to harvest coins before the horizon ends."
        ),
    }

    return {
        "spec": "rfcs/specs/wave2-tier1-consensus.md v5.7 sections 3.2-3.4 and 5",
        "assumptions": assumptions,
        "hand_bound_900s": bounds,
        "deterministic_constant_offset_check": {
            "plus_900s": det_plus,
            "minus_900s": det_minus,
        },
        "minority_90d": minority,
        "majority_60pct_30d": majority,
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    """Format simulation results as deterministic Markdown tables."""
    assump = report["assumptions"]
    bounds = report["hand_bound_900s"]
    det = report["deterministic_constant_offset_check"]
    hon = report["minority_90d"]["honest_baseline"]
    rows = report["minority_90d"]["rows"]
    maj = report["majority_60pct_30d"]
    runs = assump["monte_carlo_runs_assumption"]
    days = assump["minority_horizon_days_assumption"]

    target = int(assump["genesis_anchor_target_assumption"], 16)
    anchor = f"2^{target.bit_length() - 1}" if target & (target - 1) == 0 else hex(target)
    maj_days = maj["horizon_days"]
    maj_pct = f"{maj['majority_share_pct']:g}%"

    lines: list[str] = []
    lines.append("# False Block-Timestamp Simulation Report (`wave2-tier1-consensus.md` §§3.2–3.4, §5)")
    lines.append("")
    lines.append("## Model Assumptions")
    lines.append(
        f"- **Horizon & Monte Carlo runs [assumption]:** `{days}` days (`{days * 86400:,} s`), "
        f"`{runs}` deterministic runs (`seeds {assump['fixed_base_seed_assumption']}.."
        f"{assump['fixed_base_seed_assumption'] + runs - 1}`), coupled per seed against an "
        f"all-honest baseline via Common Random Numbers."
    )
    lines.append(
        f"- **Hash-rate & relay model [assumption]:** Constant total network hash rate calibrated to "
        f"`120 s` spacing at `G.n_bits = {assump['genesis_anchor_nbits_assumption']}` (`anchor = {anchor}`), "
        f"`G.timestamp = {assump['genesis_timestamp_assumption']}`, instant propagation (`0 s` delay), "
        f"subsidy-only coin issuance (§5 Expanding Frontier)."
    )
    lines.append(
        f"- **Honest baseline ({days} days, {runs} runs) [estimate]:** "
        f"mean `{hon['blocks']['mean']:.1f}` blocks (spread `{hon['blocks']['min']:.0f}..{hon['blocks']['max']:.0f}`, "
        f"sd `{hon['blocks']['sd']:.1f}`), mean block time `{hon['avg_block_time_s']['mean']:.3f} s` "
        f"(spread `{hon['avg_block_time_s']['min']:.3f}..{hon['avg_block_time_s']['max']:.3f} s`), "
        f"mean supply `{hon['coins_pqr']['mean']:,.2f} PQR` "
        f"(spread `{hon['coins_pqr']['min']:,.2f}..{hon['coins_pqr']['max']:,.2f} PQR`)."
    )
    lines.append(
        f"- **Constant `±900 s` target bound (§3.3.1, `H = 172,800 s`) [computed]:** "
        f"continuous `2^(±900/172800) = 2^(±1/192)` gives `+{bounds['continuous_plus_target_pct']:.4f}%` / "
        f"`{bounds['continuous_minus_target_pct']:.4f}%` target (`{bounds['continuous_plus_diff_pct']:.4f}%` / "
        f"`+{bounds['continuous_minus_diff_pct']:.4f}%` difficulty); exact discrete `aserti3-2d` step bound across all "
        f"residues is `≤ +{bounds['discrete_max_plus_target_pct']:.4f}%` target (`≥ {bounds['discrete_min_plus_diff_pct']:.4f}%` "
        f"difficulty). Deterministic `+900 s` / `-900 s` runs peak at `+{det['plus_900s']['max_target_pct']:.4f}%` / "
        f"`{det['minus_900s']['min_target_pct']:.4f}%` target and settle at `{det['plus_900s']['extra_blocks']:+d}` / "
        f"`{det['minus_900s']['extra_blocks']:+d}` blocks (asymptotic limit `±900 / 120 = ±7.5` blocks)."
    )
    lines.append("")
    lines.append(f"## 1. Minority Dishonest Hash Rate ({days} Days, {runs} Coupled Runs per Row)")
    lines.append("")
    lines.append(
        "Each cell gives the **mean** across runs and the **`[min .. max]` spread** (or worst range across all blocks and runs for difficulty change vs. the coupled honest chain)."
    )
    lines.append("")
    lines.append(
        "| Share | Plan | Avg block time (Δ vs honest) | Difficulty Δ vs honest `[worst drop .. worst rise]` | Extra / missing chain coins (PQR) | Dishonest miner coin Δ (PQR) | Dishonest block share (Δ vs hash share) |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")

    for r in rows:
        bt = r["avg_block_time_s"]
        dbt = r["delta_block_time_s"]
        ec = r["extra_coins_pqr"]
        mc = r["dishonest_miner_extra_coins_pqr"]
        bs = r["dishonest_block_share_pct"]
        ds = r["dishonest_share_diff_pp"]
        lines.append(
            f"| `{r['dishonest_share_pct']:.0f}%` | `{r['plan']}` | "
            f"`{bt['mean']:.3f} s` (`{dbt['mean']:+.3f} s`, `[{dbt['min']:+.3f}..{dbt['max']:+.3f}]`) | "
            f"`[{r['overall_min_diff_pct']:+.4f}% .. {r['overall_max_diff_pct']:+.4f}%]` (peak `{r['overall_largest_diff_pct']:+.4f}%`) | "
            f"`{ec['mean']:+.2f}` (`[{ec['min']:+.2f}..{ec['max']:+.2f}]`, sd `{ec['sd']:.2f}`) | "
            f"`{mc['mean']:+.2f}` (`[{mc['min']:+.2f}..{mc['max']:+.2f}]`) | "
            f"`{bs['mean']:.3f}%` (`{ds['mean']:+.3f} pp`, `[{ds['min']:+.3f}..{ds['max']:+.3f}]`) |"
        )

    lines.append("")
    lines.append(
        f"## 2. {maj_pct} Dishonest Majority Without Honest Acceptance ({maj_days} Days, {runs} Runs)"
    )
    lines.append("")
    lines.append(
        f"> **Majority-power warning:** A {maj_pct} hash-rate majority can do far worse things than manipulate timestamps: "
        "it can censor all transactions, execute arbitrarily deep reorganizations and double-spends, and orphan 100% of "
        "honest blocks to take every block reward on a consensus-valid chain."
    )
    lines.append("")
    bf = maj["backward_freeze"]
    fp = maj["forward_predated_30d"]
    sc = maj["stateless_consensus_limits"]
    lines.append(
        f"| {maj_pct} Majority Scenario (no `local_clock + 900` check) | Blocks in {maj_days} d (`{maj['nominal_honest_blocks']:,}` nominal) | Avg block time | Reported time after {maj_days} d | Difficulty range vs genesis | Coins vs {maj_days} d nominal (PQR) |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- |")
    lines.append(
        f"| **Backward freeze** (`ts_earliest`, majority-only chain) | "
        f"`{bf['blocks']['mean']:,.1f}` (`[{bf['blocks']['min']:,.0f}..{bf['blocks']['max']:,.0f}]`) | "
        f"`{bf['avg_block_time_s']['mean']:.1f} s` (`[{bf['avg_block_time_s']['min']:.1f}..{bf['avg_block_time_s']['max']:.1f}]`) | "
        f"`+{bf['reported_time_advance_s']['mean']:.0f} s` (lags clock by `{bf['clock_lag_days']['mean']:.2f} d`) | "
        f"up to `{bf['peak_difficulty_multiplier']['mean']:.2f}×` (`+{bf['peak_difficulty_change_pct']['mean']:.1f}%`, max `{bf['peak_difficulty_multiplier']['max']:.2f}×`) | "
        f"`{bf['extra_coins_vs_nominal_pqr']['mean']:+,.1f}` (`[{bf['extra_coins_vs_nominal_pqr']['min']:+,.1f}..{bf['extra_coins_vs_nominal_pqr']['max']:+,.1f}]`) |"
    )
    lines.append(
        f"| **Forward {maj_days} d pre-date** (jump `+{fp['initial_jump_secs']:,} s`, valid on clock at day {maj_days}) | "
        f"`{fp['blocks']['mean']:,.1f}` (`[{fp['blocks']['min']:,.0f}..{fp['blocks']['max']:,.0f}]`) | "
        f"`{fp['avg_block_time_s']['mean']:.1f} s` (`[{fp['avg_block_time_s']['min']:.1f}..{fp['avg_block_time_s']['max']:.1f}]`) | "
        f"`+{fp['reported_time_advance_s']['mean']:,.0f} s` (`≤ {maj_days} d + 900 s`) | "
        f"`{fp['min_difficulty_multiplier']['mean']:.6f}×` (`{fp['min_difficulty_change_pct']['mean']:.4f}%`) → `{fp['end_difficulty_multiplier']['mean']:.2f}×` (`+{fp['end_difficulty_change_pct']['mean']:.1f}%`) | "
        f"`{fp['extra_coins_vs_nominal_pqr']['mean']:+,.1f}` (`[{fp['extra_coins_vs_nominal_pqr']['min']:+,.1f}..{fp['extra_coins_vs_nominal_pqr']['max']:+,.1f}]`) |"
    )
    lines.append(
        f"| **Unbounded §3.2 forward ceiling** (never seeking honest clock parity) | "
        f"clamps at block 2 (`MAX_TARGET`), or halts after `{sc['blocks_at_ceiling_from_genesis']}` block at `2^40` "
        f"(`{sc['blocks_at_ceiling_after_10_blocks']}` once 10 blocks have normal times) | "
        f"hardware-rate limited at `MAX_TARGET = 2^252` | "
        f"`+{sc['jump_secs_to_max_target']:,} s` (`{sc['half_lives_to_max_target']} H + 120 s`) to clamp; `2^40` (`{sc['max_consensus_timestamp']:,}`) max | "
        f"down to `{sc['min_difficulty_multiplier']:.2e}×` (`n_bits = 0x20100000`) from `{anchor}` | "
        f"unbounded up to supply curve until `mtp11 = 2^40` freezes chain |"
    )

    return "\n".join(lines)


class _CleanArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise SimInputError(message)


def parse_cli_args(argv: Sequence[str] | None = None) -> tuple[SimConfig, bool]:
    """Parse and validate CLI arguments without tracebacks on bad input."""
    parser = _CleanArgumentParser(
        prog="timestamp_sim.py",
        description="Simulate false block-timestamp strategies under Wave 2 ASERT-2d rules.",
    )
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help="Optional path to a JSON configuration file overriding model assumptions.",
    )
    parser.add_argument(
        "--days",
        type=int,
        default=None,
        help=f"Minority simulation horizon in days (>= 90, default {DEFAULT_HORIZON_DAYS}).",
    )
    parser.add_argument(
        "--majority-days",
        type=int,
        default=None,
        help=f"60%% majority simulation horizon in days (default {DEFAULT_MAJORITY_DAYS}).",
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=None,
        help=f"Number of deterministic seeded runs per scenario (default {DEFAULT_RUNS}).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help=f"Base PRNG seed (default {DEFAULT_BASE_SEED}).",
    )
    parser.add_argument(
        "--anchor-nbits",
        type=str,
        default=None,
        help="Canonical genesis n_bits in hex or decimal (default 0x1a010000 -> 2^200).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit full structured report as JSON instead of Markdown tables.",
    )

    try:
        ns = parser.parse_args(argv)
    except ValueError as exc:
        raise SimInputError(str(exc)) from exc

    raw: dict[str, Any] = {}
    if ns.config is not None:
        raw.update(load_config_file(ns.config))
    if ns.days is not None:
        raw["horizon_days"] = ns.days
    if ns.majority_days is not None:
        raw["majority_days"] = ns.majority_days
    if ns.runs is not None:
        raw["runs"] = ns.runs
    if ns.seed is not None:
        raw["base_seed"] = ns.seed
    if ns.anchor_nbits is not None:
        raw["anchor_nbits"] = ns.anchor_nbits

    return build_config(raw), bool(ns.json)


def main(argv: Sequence[str] | None = None) -> int:
    try:
        config, as_json = parse_cli_args(argv)
        report = run_all(config)
        if as_json:
            sys.stdout.write(json.dumps(report, indent=2, sort_keys=False) + "\n")
        else:
            sys.stdout.write(render_markdown_report(report) + "\n")
        return 0
    except SimInputError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
