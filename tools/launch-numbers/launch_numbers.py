#!/usr/bin/env python3
"""Recompute the launch estimates in rfcs/specs/wave2-tier1-consensus.md section 6.

Pure Python 3 standard library implementation with zero external dependencies and
zero network connections. Targets, compact n_bits encodings, heights, timestamps,
and coin amounts in atoms use exact integers; rounded coin/time display figures
and expected-block-time ASERT trajectories use fractions.Fraction and
decimal.Decimal; floating point is used only for Poisson/normal probabilities
and statistical dispersion metrics.
"""

from __future__ import annotations

import argparse
import csv
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP, localcontext
from fractions import Fraction
import io
import json
import math
from pathlib import Path
import sys
from typing import Any, Sequence


# Section 3.2, 3.3, 3.3.1 consensus constants
TARGET_SPACING_SECS = 120
ASERT_HALF_LIFE_SECS = 172_800  # 2 days
ASERT_RADIX = 1 << 16
MIN_TARGET = 1
MAX_TARGET = 1 << 252
MIN_NBITS = 0x0101_0000
MAX_NBITS = 0x2010_0000
MAX_CONSENSUS_TIMESTAMP = 1 << 40
DEFAULT_COLD_START_ANCHOR = 1 << 200

# Section 5 emission constants
ATOMS_PER_COIN = 100_000_000
MAX_SUPPLY_CAP_ATOMS = 2_100_000_000_000_000  # 21,000,000 * 10^8
FRONTIER_PERIOD_BLOCKS = 2_629_800  # 10 nominal Julian years at T = 120 s

# Section 6.1 & 6.2 launch constants
BTC_TARGET_SPACING_SECS = 600
BTC_DIFFICULTY_PERIOD_BLOCKS = 2_016
BTC_HEADER_FUTURE_SLACK_SECS = 7_200  # ~2 h Bitcoin node future-timestamp limit
SPEC_TARGET_LEAD_SECS = 12 * 3_600  # 12 h expected lead for H_btc
MAX_BTC_LEAD_SECS = 86_400  # 24 h earliest disclosure window bound
MAX_BEACON_WAIT_SECS = 3_600  # 1 h outage deadline after GENESIS_TIMESTAMP
K_BTC_CONFIRMATIONS = 6
ALT_MTP_LEAD_SECS = 4 * 3_600  # alternative rule: BIP 113 MTP >= G - 4 h
BIP113_WINDOW_BLOCKS = 11
BIP113_MEDIAN_RANK = 6  # 6th of 11 timestamps >= threshold
DEFAULT_FREEZE_LEAD_DAYS = 7
EXTENDED_FREEZE_LEAD_DAYS = 14
DEFAULT_HORIZON_DAYS = 14
DEFAULT_HASHRATE_HPS = 1_000_000_000  # 1 GH/s illustrative reference input for GENESIS_NBITS
DEFAULT_SAFETY_FACTOR = 10

DRIFT_FRACTIONS: tuple[Fraction, ...] = (
    Fraction(-20, 100),
    Fraction(-10, 100),
    Fraction(-5, 100),
    Fraction(-2, 100),
    Fraction(-1, 100),
    Fraction(0, 100),
    Fraction(1, 100),
    Fraction(2, 100),
    Fraction(5, 100),
    Fraction(10, 100),
    Fraction(20, 100),
)

MAX_SIMULATED_HEIGHT = 200_000  # about 278 days of 120 s blocks
MAX_INPUT_DIGITS = 100  # far above any real input, far below Python's 4,300-digit int limit
MAX_CSV_BYTES = 10 * 1024 * 1024  # 10 MiB guard for untrusted CSV files
DEFAULT_CSV_PATH = Path(__file__).resolve().parent / "bitcoin_periods_2026.csv"


class InputValidationError(ValueError):
    """Raised when CLI arguments or untrusted input files fail validation."""


def _require_exact_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise InputValidationError(f"{name} must be an exact integer, got {type(value).__name__}")
    return value


def _parse_strict_decimal_int(raw: str, name: str) -> int:
    if not isinstance(raw, str):
        raise InputValidationError(f"{name} must be a string")
    text = raw.strip()
    if not text:
        raise InputValidationError(f"{name} is empty")
    sign = 1
    digits = text
    if digits[0] in ("+", "-"):
        if digits[0] == "-":
            sign = -1
        digits = digits[1:]
    if not digits or not digits.isascii() or not digits.isdigit():
        raise InputValidationError(f"{name} must be a base-10 integer, got {raw!r}")
    if len(digits) > MAX_INPUT_DIGITS:
        raise InputValidationError(f"{name} has more than {MAX_INPUT_DIGITS} digits")
    return sign * int(digits, 10)


def _parse_positive_rational(raw: str, name: str) -> Fraction:
    text = raw.strip()
    if not text:
        raise InputValidationError(f"{name} must not be empty")
    if len(text) > MAX_INPUT_DIGITS:
        raise InputValidationError(f"{name} has more than {MAX_INPUT_DIGITS} characters")
    if "/" in text:
        parts = text.split("/")
        if len(parts) != 2:
            raise InputValidationError(f"{name} rational must have form p/q, got {raw!r}")
        num = _parse_strict_decimal_int(parts[0], f"{name} numerator")
        den = _parse_strict_decimal_int(parts[1], f"{name} denominator")
        if den <= 0 or num <= 0:
            raise InputValidationError(f"{name} must be > 0, got {raw!r}")
        return Fraction(num, den)
    try:
        dec = Decimal(text)
    except InvalidOperation as exc:
        raise InputValidationError(f"{name} must be a positive integer, rational, or decimal, got {raw!r}") from exc
    if not dec.is_finite() or dec <= 0:
        raise InputValidationError(f"{name} must be finite and > 0, got {raw!r}")
    return Fraction(dec)


def _parse_target_int(raw: str, name: str) -> int:
    text = raw.strip()
    if text.startswith(("0x", "0X")):
        hex_digits = text[2:]
        if len(hex_digits) > 64:
            raise InputValidationError(f"{name} has more than 64 hex digits")
        if not hex_digits or any(ch not in "0123456789abcdefABCDEF" for ch in hex_digits):
            raise InputValidationError(f"{name} invalid hex integer: {raw!r}")
        val = int(hex_digits, 16)
    else:
        val = _parse_strict_decimal_int(text, name)
    if not (MIN_TARGET <= val <= MAX_TARGET):
        raise InputValidationError(f"{name} must lie in [1, 2^252], got {raw!r}")
    return val


# ---------------------------------------------------------------------------
# Section 3.2: Stateless timestamp validity and MTP-11
# ---------------------------------------------------------------------------


def mtp11(ancestors: Sequence[int]) -> int:
    """Compute section 3.2 O(1) median-time-past over non-decreasing ancestor timestamps."""
    if not ancestors:
        return 0
    for idx, ts in enumerate(ancestors):
        _require_exact_int(ts, f"ancestors[{idx}]")
    h = len(ancestors)
    k = min(h, 11)
    return ancestors[h - k + (k // 2)]


def is_timestamp_valid(ancestors: Sequence[int], candidate: int) -> bool:
    """Check section 3.2 stateless timestamp validity for height h = len(ancestors) >= 1."""
    _require_exact_int(candidate, "candidate")
    if not ancestors:
        return False
    for idx, ts in enumerate(ancestors):
        _require_exact_int(ts, f"ancestors[{idx}]")
        if idx > 0 and ts < ancestors[idx - 1]:
            return False
    parent_ts = ancestors[-1]
    med = mtp11(ancestors)
    return candidate >= parent_ts and candidate > med and candidate <= MAX_CONSENSUS_TIMESTAMP


# ---------------------------------------------------------------------------
# Section 3.3 & 3.3.1: Canonical n_bits and parent-anchored ASERT-2d
# ---------------------------------------------------------------------------


def expand_nbits(n_bits: int) -> int:
    """Expand compact 32-bit n_bits to an exact unsigned integer target (section 3.3)."""
    _require_exact_int(n_bits, "n_bits")
    if not (0 <= n_bits <= 0xFFFF_FFFF):
        raise InputValidationError(f"n_bits out of u32 range: {n_bits}")
    exp = (n_bits >> 24) & 0xFF
    mant = n_bits & 0x00FF_FFFF
    if exp == 0 or mant == 0 or (mant & 0x0080_0000) != 0:
        return 0
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def compress_target(target: int) -> int:
    """Encode target in [1, 2^252] into the greatest canonical 23-bit-mantissa n_bits <= target."""
    _require_exact_int(target, "target")
    if not (MIN_TARGET <= target <= MAX_TARGET):
        raise InputValidationError(f"target {target} outside [{MIN_TARGET}, 2^252]")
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
    """Check canonicalNBits(n_bits) per section 3.3."""
    _require_exact_int(n_bits, "n_bits")
    if not (0 <= n_bits <= 0xFFFF_FFFF):
        return False
    exp = (n_bits >> 24) & 0xFF
    mant = n_bits & 0x00FF_FFFF
    if not (1 <= exp <= 32) or mant == 0 or (mant & 0x0080_0000) != 0:
        return False
    expanded = expand_nbits(n_bits)
    if not (MIN_TARGET <= expanded <= MAX_TARGET):
        return False
    return compress_target(expanded) == n_bits


def asert_next_target_u256(
    anchor: int,
    height_delta: int,
    time_delta: int,
    min_target: int = MIN_TARGET,
    max_target: int = MAX_TARGET,
) -> int:
    """Compute section 3.3.1 asert_next_target_u256 using exact arbitrary-width integer arithmetic."""
    _require_exact_int(anchor, "anchor")
    _require_exact_int(height_delta, "height_delta")
    _require_exact_int(time_delta, "time_delta")
    _require_exact_int(min_target, "min_target")
    _require_exact_int(max_target, "max_target")
    if not (MIN_TARGET <= anchor <= MAX_TARGET):
        raise InputValidationError(f"anchor {anchor} outside [1, 2^252]")
    if height_delta < 0:
        raise InputValidationError(f"height_delta must be >= 0, got {height_delta}")
    if min_target < 1 or max_target < min_target:
        raise InputValidationError("invalid target clamp bounds")

    drift = time_delta - TARGET_SPACING_SECS * height_delta
    q, r = divmod(drift, ASERT_HALF_LIFE_SECS)
    frac = (r * ASERT_RADIX) // ASERT_HALF_LIFE_SECS
    poly_num = (
        195_766_423_245_049 * frac
        + 971_821_376 * (frac * frac)
        + 5_127 * (frac * frac * frac)
        + (1 << 47)
    )
    poly = ASERT_RADIX + (poly_num >> 48)
    scaled = (anchor * poly) >> 16
    if q >= 0:
        if scaled == 0:
            shifted = 0
        elif q >= max_target.bit_length() + 1:
            shifted = max_target
        else:
            shifted = scaled << q
    else:
        right_shift = -q
        if right_shift >= scaled.bit_length() + 1:
            shifted = 0
        else:
            shifted = scaled >> right_shift
    return min(max_target, max(min_target, shifted))


# ---------------------------------------------------------------------------
# Section 5: Direct u128 Expanding Frontier emission
# ---------------------------------------------------------------------------


def scheduled_supply_after(h: int) -> int:
    """Compute section 5 scheduledSupplyAfter(h) = floor((C * h) / (h + K)) in atoms."""
    _require_exact_int(h, "h")
    if h < 0:
        raise InputValidationError(f"height h must be >= 0, got {h}")
    return (MAX_SUPPLY_CAP_ATOMS * h) // (h + FRONTIER_PERIOD_BLOCKS)


def subsidy_at_height(h: int) -> int:
    """Compute section 5 subsidyAtHeight(h) in atoms."""
    _require_exact_int(h, "h")
    if h < 0:
        raise InputValidationError(f"height h must be >= 0, got {h}")
    if h == 0:
        return 0
    return scheduled_supply_after(h) - scheduled_supply_after(h - 1)


def atoms_to_coins_decimal(atoms: int) -> Decimal:
    """Convert exact integer atoms to exact Decimal coins (1 PQR = 10^8 atoms)."""
    _require_exact_int(atoms, "atoms")
    with localcontext() as ctx:
        ctx.prec = 50
        return Decimal(atoms) / Decimal(ATOMS_PER_COIN)


# ---------------------------------------------------------------------------
# Section 6.1: Launch beacon standard deviation, abort odds, and lead times
# ---------------------------------------------------------------------------


def height_rule_block_delta(
    freeze_lead_secs: int,
    target_lead_secs: int = SPEC_TARGET_LEAD_SECS,
    btc_spacing_secs: int = BTC_TARGET_SPACING_SECS,
) -> int:
    """Compute H_btc - H_tip = floor((GENESIS_TIMESTAMP - 12 h - T_freeze) / 600 s) (section 6.1 step 1)."""
    _require_exact_int(freeze_lead_secs, "freeze_lead_secs")
    _require_exact_int(target_lead_secs, "target_lead_secs")
    _require_exact_int(btc_spacing_secs, "btc_spacing_secs")
    if btc_spacing_secs <= 0:
        raise InputValidationError("btc_spacing_secs must be > 0")
    if freeze_lead_secs <= target_lead_secs:
        raise InputValidationError("freeze_lead_secs must exceed target_lead_secs")
    return (freeze_lead_secs - target_lead_secs) // btc_spacing_secs


def poisson_pmf(k: int, lam: float) -> float:
    """Exact log-gamma Poisson PMF P(N = k) for mean lam >= 0."""
    if k < 0:
        return 0.0
    if lam == 0.0:
        return 1.0 if k == 0 else 0.0
    return math.exp(-lam + k * math.log(lam) - math.lgamma(k + 1))


def poisson_cdf(k_max: int, lam: float) -> float:
    """Exact sum P(N <= k_max) for N ~ Poisson(lam) using math.fsum."""
    if k_max < 0:
        return 0.0
    if lam == 0.0:
        return 1.0
    return min(1.0, math.fsum(poisson_pmf(j, lam) for j in range(k_max + 1)))


def poisson_sf(k_min: int, lam: float) -> float:
    """Upper tail P(N >= k_min) for N ~ Poisson(lam), summed directly in the upper tail when k_min > lam."""
    if k_min <= 0:
        return 1.0
    if lam == 0.0:
        return 0.0
    if k_min > lam:
        terms: list[float] = []
        running = 0.0
        j = k_min
        while True:
            term = poisson_pmf(j, lam)
            terms.append(term)
            running += term
            if j > lam + 16 and term <= 1e-18 * running:
                break
            j += 1
        return min(1.0, math.fsum(terms))
    return max(0.0, 1.0 - poisson_cdf(k_min - 1, lam))


def normal_cdf(z: float) -> float:
    """Standard normal CDF Phi(z) via erfc."""
    return 0.5 * math.erfc(-z / math.sqrt(2.0))


def height_rule_abort_poisson(
    rate_per_sec: Fraction | float,
    freeze_lead_secs: int = DEFAULT_FREEZE_LEAD_DAYS * 86_400,
    k_btc: int = K_BTC_CONFIRMATIONS,
    max_btc_lead_secs: int = MAX_BTC_LEAD_SECS,
    max_beacon_wait_secs: int = MAX_BEACON_WAIT_SECS,
    block_delta_override: int | None = None,
) -> dict[str, Any]:
    """Exact Poisson arrival-time abort breakdown for the section 6.1 fixed-height rule."""
    lam = float(rate_per_sec)
    if lam <= 0.0:
        raise InputValidationError("rate_per_sec must be > 0")
    dh = (
        _require_exact_int(block_delta_override, "block_delta_override")
        if block_delta_override is not None
        else height_rule_block_delta(freeze_lead_secs)
    )
    if dh <= 0 or k_btc < 1:
        raise InputValidationError("block_delta and k_btc must be >= 1")

    t_open = freeze_lead_secs - max_btc_lead_secs
    t_close = freeze_lead_secs + max_beacon_wait_secs
    if t_open < 0 or t_close <= t_open:
        raise InputValidationError("invalid disclosure window bounds")

    mu_open = lam * t_open
    mu_close = lam * t_close
    mu_window = lam * (t_close - t_open)

    p_early = poisson_sf(dh, mu_open)
    p_unmined = poisson_cdf(dh - 1, mu_close)
    p_few_confs = math.fsum(poisson_pmf(dh + j, mu_close) for j in range(k_btc - 1))
    p_late_total = poisson_cdf(dh + k_btc - 2, mu_close)
    overlap = math.fsum(
        poisson_pmf(dh + j, mu_open) * poisson_cdf(k_btc - 2 - j, mu_window)
        for j in range(k_btc - 1)
    )
    total_abort = min(1.0, max(0.0, p_early + p_late_total - overlap))
    sigma_secs = math.sqrt(dh) / lam

    return {
        "block_delta": dh,
        "confirm_block_delta": dh + k_btc - 1,
        "sigma_secs": sigma_secs,
        "sigma_hours": sigma_secs / 3_600.0,
        "too_early": p_early,
        "unmined_at_deadline": p_unmined,
        "mined_few_confirmations": p_few_confs,
        "too_late_or_few_confirmations": p_late_total,
        "overlap": overlap,
        "total_abort": total_abort,
    }


def height_rule_abort_normal(
    rate_per_sec: Fraction | float,
    freeze_lead_secs: int = DEFAULT_FREEZE_LEAD_DAYS * 86_400,
    k_btc: int = K_BTC_CONFIRMATIONS,
    max_btc_lead_secs: int = MAX_BTC_LEAD_SECS,
    max_beacon_wait_secs: int = MAX_BEACON_WAIT_SECS,
    block_delta_override: int | None = None,
) -> dict[str, Any]:
    """Normal approximation to the arrival times T_{dh} and T_{dh + k_btc - 1}."""
    lam = float(rate_per_sec)
    if lam <= 0.0:
        raise InputValidationError("rate_per_sec must be > 0")
    dh = (
        _require_exact_int(block_delta_override, "block_delta_override")
        if block_delta_override is not None
        else height_rule_block_delta(freeze_lead_secs)
    )
    t_open = freeze_lead_secs - max_btc_lead_secs
    t_close = freeze_lead_secs + max_beacon_wait_secs

    mean_h = dh / lam
    sd_h = math.sqrt(dh) / lam
    p_early = normal_cdf((t_open - mean_h) / sd_h)
    p_unmined = 1.0 - normal_cdf((t_close - mean_h) / sd_h)

    dh_conf = dh + k_btc - 1
    mean_c = dh_conf / lam
    sd_c = math.sqrt(dh_conf) / lam
    p_late_total = 1.0 - normal_cdf((t_close - mean_c) / sd_c)
    p_few_confs = max(0.0, p_late_total - p_unmined)
    total_abort = min(1.0, p_early + p_late_total)

    return {
        "block_delta": dh,
        "confirm_block_delta": dh_conf,
        "sigma_secs": sd_h,
        "sigma_hours": sd_h / 3_600.0,
        "too_early": p_early,
        "unmined_at_deadline": p_unmined,
        "mined_few_confirmations": p_few_confs,
        "too_late_or_few_confirmations": p_late_total,
        "total_abort": total_abort,
    }


def mtp_rule_abort_poisson(
    rate_per_sec: Fraction | float,
    mtp_lead_secs: int = ALT_MTP_LEAD_SECS,
    k_btc: int = K_BTC_CONFIRMATIONS,
    max_beacon_wait_secs: int = MAX_BEACON_WAIT_SECS,
) -> dict[str, Any]:
    """Exact Poisson abort breakdown for the alternative BIP 113 median-time rule."""
    lam = float(rate_per_sec)
    if lam <= 0.0:
        raise InputValidationError("rate_per_sec must be > 0")
    if k_btc < 1 or mtp_lead_secs <= 0 or max_beacon_wait_secs < 0:
        raise InputValidationError("invalid MTP rule parameters")

    window_secs = mtp_lead_secs + max_beacon_wait_secs  # 18,000 s (5 h)
    blocks_to_choose = BIP113_MEDIAN_RANK  # 6 blocks >= G - 4 h
    blocks_to_confirm = blocks_to_choose + (k_btc - 1)  # 11 blocks total
    mu = lam * window_secs

    p_unchosen = poisson_cdf(blocks_to_choose - 1, mu)
    p_few_confs = math.fsum(
        poisson_pmf(blocks_to_choose + j, mu) for j in range(k_btc - 1)
    )
    p_late_total = poisson_cdf(blocks_to_confirm - 1, mu)
    sigma_secs = math.sqrt(blocks_to_choose) / lam

    return {
        "window_secs": window_secs,
        "blocks_to_choose": blocks_to_choose,
        "blocks_to_confirm": blocks_to_confirm,
        "expected_blocks_in_window": mu,
        "sigma_secs": sigma_secs,
        "sigma_hours": sigma_secs / 3_600.0,
        "too_early": 0.0,
        "too_early_possible": False,
        "unchosen_at_deadline": p_unchosen,
        "chosen_few_confirmations": p_few_confs,
        "too_late_or_few_confirmations": p_late_total,
        "total_abort": p_late_total,
    }


def mtp_rule_abort_normal(
    rate_per_sec: Fraction | float,
    mtp_lead_secs: int = ALT_MTP_LEAD_SECS,
    k_btc: int = K_BTC_CONFIRMATIONS,
    max_beacon_wait_secs: int = MAX_BEACON_WAIT_SECS,
) -> dict[str, Any]:
    """Normal approximation to the 11-block Erlang arrival time for the BIP 113 MTP rule."""
    lam = float(rate_per_sec)
    window_secs = mtp_lead_secs + max_beacon_wait_secs
    blocks_to_choose = BIP113_MEDIAN_RANK
    blocks_to_confirm = blocks_to_choose + (k_btc - 1)

    mean_choose = blocks_to_choose / lam
    sd_choose = math.sqrt(blocks_to_choose) / lam
    p_unchosen = 1.0 - normal_cdf((window_secs - mean_choose) / sd_choose)

    mean_conf = blocks_to_confirm / lam
    sd_conf = math.sqrt(blocks_to_confirm) / lam
    p_late_total = 1.0 - normal_cdf((window_secs - mean_conf) / sd_conf)
    return {
        "blocks_to_choose": blocks_to_choose,
        "blocks_to_confirm": blocks_to_confirm,
        "too_early": 0.0,
        "unchosen_at_deadline": p_unchosen,
        "chosen_few_confirmations": max(0.0, p_late_total - p_unchosen),
        "too_late_or_few_confirmations": p_late_total,
        "total_abort": p_late_total,
    }


def erlang_median_secs(k: int, rate_per_sec: float) -> float:
    """Bisection median of Erlang(k, rate_per_sec) where P(T_k <= m) = 0.5."""
    lo = 0.0
    hi = max(1.0, (k + 10.0 * math.sqrt(k) + 10.0) / rate_per_sec)
    for _ in range(80):
        mid = 0.5 * (lo + hi)
        if poisson_sf(k, rate_per_sec * mid) >= 0.5:
            hi = mid
        else:
            lo = mid
    return 0.5 * (lo + hi)


def beacon_disclosure_lead_times(
    freeze_lead_secs: int = DEFAULT_FREEZE_LEAD_DAYS * 86_400,
) -> dict[str, Any]:
    """Compute typical and worst-case time before GENESIS_TIMESTAMP that the Bitcoin hash is known."""
    nominal_rate = 1.0 / BTC_TARGET_SPACING_SECS
    dh = height_rule_block_delta(freeze_lead_secs)
    height_mean_elapsed = dh * BTC_TARGET_SPACING_SECS
    height_median_elapsed = erlang_median_secs(dh, nominal_rate)
    height_typical_mean_lead_secs = freeze_lead_secs - height_mean_elapsed  # 43,200 s = 12.0 h
    height_typical_median_lead_secs = freeze_lead_secs - height_median_elapsed
    height_typical_confirmed_lead_secs = (
        height_typical_mean_lead_secs - (K_BTC_CONFIRMATIONS - 1) * BTC_TARGET_SPACING_SECS
    )

    mtp_mean_after_threshold = BIP113_MEDIAN_RANK * BTC_TARGET_SPACING_SECS  # 6 * 600 = 3,600 s
    mtp_median_after_threshold = erlang_median_secs(BIP113_MEDIAN_RANK, nominal_rate)
    mtp_typical_mean_lead_secs = ALT_MTP_LEAD_SECS - mtp_mean_after_threshold  # 10,800 s = 3.0 h
    mtp_typical_median_lead_secs = ALT_MTP_LEAD_SECS - mtp_median_after_threshold
    mtp_typical_confirmed_lead_secs = (
        mtp_typical_mean_lead_secs - (K_BTC_CONFIRMATIONS - 1) * BTC_TARGET_SPACING_SECS
    )

    return {
        "height_rule": {
            "typical_mined_mean_hours": height_typical_mean_lead_secs / 3_600.0,
            "typical_mined_median_hours": height_typical_median_lead_secs / 3_600.0,
            "typical_6conf_mean_hours": height_typical_confirmed_lead_secs / 3_600.0,
            "worst_case_honest_clock_hours": MAX_BTC_LEAD_SECS / 3_600.0,
            "worst_case_with_btc_timestamp_slack_hours": (
                MAX_BTC_LEAD_SECS + BTC_HEADER_FUTURE_SLACK_SECS
            )
            / 3_600.0,
        },
        "mtp_rule": {
            "typical_mined_mean_hours": mtp_typical_mean_lead_secs / 3_600.0,
            "typical_mined_median_hours": mtp_typical_median_lead_secs / 3_600.0,
            "typical_6conf_mean_hours": mtp_typical_confirmed_lead_secs / 3_600.0,
            "worst_case_honest_clock_hours": ALT_MTP_LEAD_SECS / 3_600.0,
            "worst_case_with_btc_timestamp_slack_hours": (
                ALT_MTP_LEAD_SECS + BTC_HEADER_FUTURE_SLACK_SECS
            )
            / 3_600.0,
        },
    }


# ---------------------------------------------------------------------------
# Untrusted CSV loading & 2026 Bitcoin difficulty period analysis
# ---------------------------------------------------------------------------


def load_bitcoin_periods_csv(path: Path) -> list[dict[str, Any]]:
    """Read and strictly validate a Bitcoin difficulty periods CSV as untrusted data."""
    try:
        st = path.stat()
    except OSError as exc:
        raise InputValidationError(f"cannot read periods CSV {path}: {exc}") from exc
    if not path.is_file():
        raise InputValidationError(f"periods CSV {path} is not a regular file")
    if st.st_size > MAX_CSV_BYTES:
        raise InputValidationError(f"periods CSV {path} exceeds {MAX_CSV_BYTES} byte limit")

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise InputValidationError(f"failed reading {path}: {exc}") from exc
    if b"\x00" in raw_bytes:
        raise InputValidationError(f"periods CSV {path} contains NUL byte")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputValidationError(f"periods CSV {path} is not valid UTF-8: {exc}") from exc

    reader = csv.DictReader(io.StringIO(text))
    try:
        fieldnames = reader.fieldnames
    except csv.Error as exc:
        raise InputValidationError(f"malformed CSV header in {path}: {exc}") from exc
    if not fieldnames:
        raise InputValidationError(f"periods CSV {path} has no header row")
    if len(set(fieldnames)) != len(fieldnames):
        raise InputValidationError(f"periods CSV {path} has duplicate column names")

    required = {"start_height", "start_timestamp", "end_height", "end_timestamp", "source"}
    missing = sorted(required - set(fieldnames))
    if missing:
        raise InputValidationError(
            f"periods CSV {path} missing required column(s): {', '.join(missing)}"
        )

    periods: list[dict[str, Any]] = []
    try:
        for line_no, row in enumerate(reader, start=2):
            if None in row or any(v is None for v in row.values()):
                raise InputValidationError(
                    f"periods CSV {path}:{line_no} has wrong number of fields"
                )
            start_h = _parse_strict_decimal_int(row["start_height"], f"line {line_no} start_height")
            start_ts = _parse_strict_decimal_int(
                row["start_timestamp"], f"line {line_no} start_timestamp"
            )
            end_h = _parse_strict_decimal_int(row["end_height"], f"line {line_no} end_height")
            end_ts = _parse_strict_decimal_int(row["end_timestamp"], f"line {line_no} end_timestamp")
            source = row["source"].strip()
            if not source:
                raise InputValidationError(f"periods CSV {path}:{line_no} source must not be empty")
            if start_h < 0 or start_ts < 0:
                raise InputValidationError(
                    f"periods CSV {path}:{line_no} heights and timestamps must be non-negative"
                )
            if end_h <= start_h:
                raise InputValidationError(
                    f"periods CSV {path}:{line_no} end_height ({end_h}) must exceed start_height ({start_h})"
                )
            if end_ts <= start_ts:
                raise InputValidationError(
                    f"periods CSV {path}:{line_no} end_timestamp ({end_ts}) must exceed start_timestamp ({start_ts})"
                )

            entry: dict[str, Any] = {
                "start_height": start_h,
                "start_timestamp": start_ts,
                "end_height": end_h,
                "end_timestamp": end_ts,
                "blocks": end_h - start_h,
                "elapsed_secs": end_ts - start_ts,
                "rate_per_sec": Fraction(end_h - start_h, end_ts - start_ts),
                "mean_block_secs": Fraction(end_ts - start_ts, end_h - start_h),
                "source": source,
            }
            if "first_block_height" in row and row["first_block_height"].strip():
                fb_h = _parse_strict_decimal_int(
                    row["first_block_height"], f"line {line_no} first_block_height"
                )
                fb_ts = _parse_strict_decimal_int(
                    row["first_block_timestamp"], f"line {line_no} first_block_timestamp"
                )
                if not (start_h < fb_h < end_h) or not (start_ts <= fb_ts < end_ts):
                    raise InputValidationError(
                        f"periods CSV {path}:{line_no} invalid first_block_height/timestamp"
                    )
                entry["first_block_height"] = fb_h
                entry["first_block_timestamp"] = fb_ts
            periods.append(entry)
    except csv.Error as exc:
        raise InputValidationError(f"malformed CSV row in {path}: {exc}") from exc

    if not periods:
        raise InputValidationError(f"periods CSV {path} contains zero data rows")
    return periods


def _expected_blocks_between(periods: Sequence[dict[str, Any]], a: int, b: int) -> float:
    """Expected Bitcoin blocks in [a, b), each period's own speed applying inside it."""
    total = 0.0
    for p in periods:
        lo = max(a, p["start_timestamp"])
        hi = min(b, p["end_timestamp"])
        if hi > lo:
            total += float(p["rate_per_sec"]) * (hi - lo)
    return total


def height_rule_abort_retargets(
    periods: Sequence[dict[str, Any]],
    freeze_lead_secs: int,
    step_secs: int = 3 * 3_600,
    k_btc: int = K_BTC_CONFIRMATIONS,
) -> dict[str, Any]:
    """Mean fixed-height abort share when the speed changes at each retarget in the freeze.

    The freeze starts every `step_secs` from the first period's start, while the whole
    window up to G + 1 h still lies inside the CSV. The Poisson model is the one of
    `height_rule_abort_poisson`, with the expected block count of each interval summed
    over the periods it crosses (independent increments keep the overlap term exact).
    """
    if not periods:
        raise InputValidationError("periods list must not be empty")
    dh = height_rule_block_delta(freeze_lead_secs)
    t_open = freeze_lead_secs - MAX_BTC_LEAD_SECS
    t_close = freeze_lead_secs + MAX_BEACON_WAIT_SECS
    first = periods[0]["start_timestamp"]
    last = periods[-1]["end_timestamp"]
    early: list[float] = []
    late: list[float] = []
    totals: list[float] = []
    t = first
    while t + t_close <= last:
        mu_open = _expected_blocks_between(periods, t, t + t_open)
        mu_close = _expected_blocks_between(periods, t, t + t_close)
        mu_window = mu_close - mu_open
        p_early = poisson_sf(dh, mu_open)
        p_late = poisson_cdf(dh + k_btc - 2, mu_close)
        overlap = math.fsum(
            poisson_pmf(dh + j, mu_open) * poisson_cdf(k_btc - 2 - j, mu_window)
            for j in range(k_btc - 1)
        )
        early.append(p_early)
        late.append(p_late)
        totals.append(min(1.0, max(0.0, p_early + p_late - overlap)))
        t += step_secs
    if not totals:
        raise InputValidationError("the periods CSV is shorter than one freeze window")
    n = len(totals)
    return {
        "freeze_starts": n,
        "mean_early": math.fsum(early) / n,
        "mean_late": math.fsum(late) / n,
        "mean_abort": math.fsum(totals) / n,
    }


def analyze_bitcoin_periods(
    periods: Sequence[dict[str, Any]],
    primary_lead_days: int = DEFAULT_FREEZE_LEAD_DAYS,
    extended_lead_days: int = EXTENDED_FREEZE_LEAD_DAYS,
) -> dict[str, Any]:
    """Compute per-period and mean abort shares plus Poisson chance vs observed spread."""
    if not periods:
        raise InputValidationError("periods list must not be empty")

    n = len(periods)
    per_period_rows: list[dict[str, Any]] = []
    mean_spacings: list[float] = []
    h7_totals: list[float] = []
    h7_early: list[float] = []
    h7_unmined: list[float] = []
    h7_few_confs: list[float] = []
    h7_late: list[float] = []
    h14_totals: list[float] = []
    h14_early: list[float] = []
    h14_unmined: list[float] = []
    h14_few_confs: list[float] = []
    h14_late: list[float] = []
    mtp_totals: list[float] = []
    mtp_unchosen: list[float] = []
    mtp_few_confs: list[float] = []

    for idx, p in enumerate(periods, start=1):
        rate = p["rate_per_sec"]
        h7 = height_rule_abort_poisson(rate, freeze_lead_secs=primary_lead_days * 86_400)
        h14 = height_rule_abort_poisson(rate, freeze_lead_secs=extended_lead_days * 86_400)
        mtp = mtp_rule_abort_poisson(rate)
        spacing_f = float(p["mean_block_secs"])
        mean_spacings.append(spacing_f)

        h7_totals.append(h7["total_abort"])
        h7_early.append(h7["too_early"])
        h7_unmined.append(h7["unmined_at_deadline"])
        h7_few_confs.append(h7["mined_few_confirmations"])
        h7_late.append(h7["too_late_or_few_confirmations"])

        h14_totals.append(h14["total_abort"])
        h14_early.append(h14["too_early"])
        h14_unmined.append(h14["unmined_at_deadline"])
        h14_few_confs.append(h14["mined_few_confirmations"])
        h14_late.append(h14["too_late_or_few_confirmations"])

        mtp_totals.append(mtp["total_abort"])
        mtp_unchosen.append(mtp["unchosen_at_deadline"])
        mtp_few_confs.append(mtp["chosen_few_confirmations"])

        per_period_rows.append(
            {
                "index": idx,
                "start_height": p["start_height"],
                "end_height": p["end_height"],
                "blocks": p["blocks"],
                "elapsed_secs": p["elapsed_secs"],
                "mean_block_secs": spacing_f,
                "speed_drift_pct": (float(rate) * BTC_TARGET_SPACING_SECS - 1.0) * 100.0,
                "height_7d_early": h7["too_early"],
                "height_7d_unmined": h7["unmined_at_deadline"],
                "height_7d_few_confs": h7["mined_few_confirmations"],
                "height_7d_late": h7["too_late_or_few_confirmations"],
                "height_7d_total": h7["total_abort"],
                "height_14d_early": h14["too_early"],
                "height_14d_unmined": h14["unmined_at_deadline"],
                "height_14d_few_confs": h14["mined_few_confirmations"],
                "height_14d_late": h14["too_late_or_few_confirmations"],
                "height_14d_total": h14["total_abort"],
                "mtp_unchosen": mtp["unchosen_at_deadline"],
                "mtp_few_confs": mtp["chosen_few_confirmations"],
                "mtp_total": mtp["total_abort"],
            }
        )

    mean_spacing = math.fsum(mean_spacings) / n
    if n > 1:
        sample_var = math.fsum((x - mean_spacing) ** 2 for x in mean_spacings) / (n - 1)
    else:
        sample_var = 0.0
    sample_sd = math.sqrt(sample_var)

    avg_blocks = math.fsum(p["blocks"] for p in periods) / n
    # A period's difficulty is set from the previous period's measured time, so the
    # previous period's luck carries over: at constant hashrate a period's mean spacing
    # has variance 2 * 600^2 / 2,016, not 600^2 / 2,016 (one period's own luck, plus the
    # last period's luck copied into its difficulty).
    chance_var_at_600 = 2 * (BTC_TARGET_SPACING_SECS**2) / avg_blocks
    chance_sd_at_600 = math.sqrt(chance_var_at_600)
    chance_var_at_mean = 2 * (mean_spacing**2) / avg_blocks
    chance_sd_at_mean = math.sqrt(chance_var_at_mean)

    var_share_600 = (chance_var_at_600 / sample_var) if sample_var > 0 else 1.0
    sd_share_600 = (chance_sd_at_600 / sample_sd) if sample_sd > 0 else 1.0
    var_share_mean = (chance_var_at_mean / sample_var) if sample_var > 0 else 1.0
    sd_share_mean = (chance_sd_at_mean / sample_sd) if sample_sd > 0 else 1.0

    return {
        "period_count": n,
        "mean_block_secs": mean_spacing,
        "min_block_secs": min(mean_spacings),
        "max_block_secs": max(mean_spacings),
        "observed_sample_sd_secs": sample_sd,
        "observed_sample_var_secs2": sample_var,
        "poisson_chance_sd_at_600_secs": chance_sd_at_600,
        "poisson_chance_var_at_600_secs2": chance_var_at_600,
        "poisson_chance_sd_at_mean_secs": chance_sd_at_mean,
        "poisson_chance_var_at_mean_secs2": chance_var_at_mean,
        "chance_share_of_variance_at_600": min(1.0, var_share_600),
        "chance_share_of_sd_at_600": min(1.0, sd_share_600),
        "chance_share_of_variance_at_mean": min(1.0, var_share_mean),
        "chance_share_of_sd_at_mean": min(1.0, sd_share_mean),
        "height_7d_mean_early": math.fsum(h7_early) / n,
        "height_7d_mean_unmined": math.fsum(h7_unmined) / n,
        "height_7d_mean_few_confs": math.fsum(h7_few_confs) / n,
        "height_7d_mean_late": math.fsum(h7_late) / n,
        "height_7d_mean_abort": math.fsum(h7_totals) / n,
        "height_7d_min_abort": min(h7_totals),
        "height_7d_max_abort": max(h7_totals),
        "height_14d_mean_early": math.fsum(h14_early) / n,
        "height_14d_mean_unmined": math.fsum(h14_unmined) / n,
        "height_14d_mean_few_confs": math.fsum(h14_few_confs) / n,
        "height_14d_mean_late": math.fsum(h14_late) / n,
        "height_14d_mean_abort": math.fsum(h14_totals) / n,
        "height_14d_min_abort": min(h14_totals),
        "height_14d_max_abort": max(h14_totals),
        "height_7d_retarget_mean_abort": height_rule_abort_retargets(
            periods, primary_lead_days * 86_400
        )["mean_abort"],
        "height_14d_retarget_mean_abort": height_rule_abort_retargets(
            periods, extended_lead_days * 86_400
        )["mean_abort"],
        "mtp_mean_unchosen": math.fsum(mtp_unchosen) / n,
        "mtp_mean_few_confs": math.fsum(mtp_few_confs) / n,
        "mtp_mean_abort": math.fsum(mtp_totals) / n,
        "mtp_min_abort": min(mtp_totals),
        "mtp_max_abort": max(mtp_totals),
        "periods": per_period_rows,
    }


# ---------------------------------------------------------------------------
# Section 6.2: GENESIS_NBITS, underestimated hashrate excess, and ASERT curve
# ---------------------------------------------------------------------------


def genesis_nbits(
    h_expected: int | Fraction,
    f_safety: int | Fraction = DEFAULT_SAFETY_FACTOR,
) -> dict[str, Any]:
    """Compute section 6.2 GENESIS_NBITS = compress(clamp(floor(2^256 / (H_expected * F_safety * 120)) - 1, 1, 2^252))."""
    if isinstance(h_expected, bool) or isinstance(f_safety, bool):
        raise InputValidationError("booleans are not valid numeric inputs")
    h_frac = Fraction(h_expected) if isinstance(h_expected, (int, Fraction)) else None
    f_frac = Fraction(f_safety) if isinstance(f_safety, (int, Fraction)) else None
    if h_frac is None or f_frac is None or h_frac <= 0 or f_frac <= 0:
        raise InputValidationError("h_expected and f_safety must be positive integers or Fractions")

    denom = h_frac * f_frac * TARGET_SPACING_SECS
    quotient = ((1 << 256) * denom.denominator) // denom.numerator
    unclamped = quotient - 1
    clamped = min(MAX_TARGET, max(MIN_TARGET, unclamped))
    n_bits = compress_target(clamped)
    expanded = expand_nbits(n_bits)

    return {
        "h_expected": str(h_frac),
        "f_safety": str(f_frac),
        "unclamped_target_hex": hex(unclamped),
        "clamped_target_hex": hex(clamped),
        "genesis_nbits": n_bits,
        "genesis_nbits_hex": f"0x{n_bits:08x}",
        "expanded_target": expanded,
        "expanded_target_hex": hex(expanded),
    }


def ceil_fast_blocks(underestimate_factor: int | Fraction) -> int:
    """Compute exact integer ceil(1440 * log2(F)) for F > 1 using pure integer exponentiation."""
    if isinstance(underestimate_factor, bool) or not isinstance(
        underestimate_factor, (int, Fraction)
    ):
        raise InputValidationError("underestimate_factor must be an int or Fraction")
    f = Fraction(underestimate_factor)
    if f <= 1:
        raise InputValidationError(f"underestimate_factor must be > 1, got {f}")

    blocks_per_half_life = ASERT_HALF_LIFE_SECS // TARGET_SPACING_SECS  # 1,440
    p_pow = f.numerator**blocks_per_half_life
    q_pow = f.denominator**blocks_per_half_life
    m = max(1, p_pow.bit_length() - q_pow.bit_length())
    while (q_pow << m) < p_pow:
        m += 1
    while m > 1 and (q_pow << (m - 1)) >= p_pow:
        m -= 1
    return m


def underestimated_hashrate_excess(
    underestimate_factor: int | Fraction,
    anchor: int = DEFAULT_COLD_START_ANCHOR,
) -> dict[str, Any]:
    """Compute section 6.2 excess coins and share of supply when hashrate is underestimated by F."""
    fast_blocks = ceil_fast_blocks(underestimate_factor)
    asymptotic_atoms = scheduled_supply_after(fast_blocks)
    with localcontext() as ctx:
        ctx.prec = 50
        coins_dec = Decimal(asymptotic_atoms) / Decimal(ATOMS_PER_COIN)
        coins_k_dec = coins_dec / Decimal(1_000)
        pct_dec = (Decimal(asymptotic_atoms) * Decimal(100)) / Decimal(MAX_SUPPLY_CAP_ATOMS)

    sim_3d = simulate_cold_start(
        Fraction(1, 1) / Fraction(underestimate_factor),
        anchor=anchor,
        horizon_secs=3 * 86_400,
    )
    sim_14d = simulate_cold_start(
        Fraction(1, 1) / Fraction(underestimate_factor),
        anchor=anchor,
        horizon_secs=14 * 86_400,
    )

    return {
        "factor": str(Fraction(underestimate_factor)),
        "fast_blocks_ceil": fast_blocks,
        "scheduled_supply_at_fast_blocks_atoms": asymptotic_atoms,
        "scheduled_supply_at_fast_blocks_coins": str(
            coins_dec.quantize(Decimal("0.00000001"), rounding=ROUND_HALF_UP)
        ),
        "scheduled_supply_at_fast_blocks_k_coins": str(
            coins_k_dec.quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
        ),
        "share_of_max_supply_pct": str(
            pct_dec.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
        ),
        "share_of_max_supply_pct_2dp": str(
            pct_dec.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        ),
        "simulated_3d_excess_blocks": sim_3d["horizon_block_delta"],
        "simulated_3d_excess_coins": sim_3d["horizon_net_delta_coins"],
        "simulated_3d_total_height": sim_3d["horizon_completed_height"],
        "simulated_14d_excess_blocks": sim_14d["horizon_block_delta"],
        "simulated_14d_excess_coins": sim_14d["horizon_net_delta_coins"],
    }


def simulate_cold_start(
    initial_wait_factor: int | Fraction,
    anchor: int = DEFAULT_COLD_START_ANCHOR,
    horizon_secs: int = DEFAULT_HORIZON_DAYS * 86_400,
) -> dict[str, Any]:
    """Deterministically simulate expected block arrival times under section 3.2, 3.3, and 5."""
    _require_exact_int(anchor, "anchor")
    _require_exact_int(horizon_secs, "horizon_secs")
    if not (MIN_TARGET <= anchor <= MAX_TARGET):
        raise InputValidationError("anchor outside [1, 2^252]")
    if horizon_secs <= 0:
        raise InputValidationError("horizon_secs must be > 0")
    if isinstance(initial_wait_factor, bool) or not isinstance(
        initial_wait_factor, (int, Fraction)
    ):
        raise InputValidationError("initial_wait_factor must be an int or Fraction")
    factor = Fraction(initial_wait_factor)
    if factor <= 0:
        raise InputValidationError("initial_wait_factor must be > 0")

    with localcontext() as ctx:
        ctx.prec = 80
        timestamps: list[int] = [0]
        cum_secs = Decimal(0)
        first_wait_secs: Decimal | None = None
        within_10pct: tuple[int, Decimal, Decimal, Decimal] | None = None
        completed_height_at_horizon: int | None = None
        completed_time_at_horizon = Decimal(0)
        next_block_time_after_horizon = Decimal(0)

        low_10pct = Decimal(108)
        high_10pct = Decimal(132)
        horizon_dec = Decimal(horizon_secs)
        num_const = Decimal(TARGET_SPACING_SECS * factor.numerator * (anchor + 1))
        den_mult = Decimal(factor.denominator)

        h = 0
        while True:
            h += 1
            if h > MAX_SIMULATED_HEIGHT:
                raise InputValidationError(
                    f"cold-start simulation passed height {MAX_SIMULATED_HEIGHT:,} without its block "
                    "time coming within 10 % of 120 s; the anchor is too far from the hashrate"
                )
            parent_ts = timestamps[-1]
            expected_t = asert_next_target_u256(anchor, h - 1, parent_ts)
            header_nbits = compress_target(expected_t)
            header_target = expand_nbits(header_nbits)
            wait = num_const / (den_mult * Decimal(header_target + 1))

            if h == 1:
                first_wait_secs = wait
            if within_10pct is None and low_10pct <= wait <= high_10pct:
                within_10pct = (h, cum_secs, cum_secs + wait, wait)

            next_cum = cum_secs + wait
            if completed_height_at_horizon is None and next_cum > horizon_dec:
                completed_height_at_horizon = h - 1
                completed_time_at_horizon = cum_secs
                next_block_time_after_horizon = next_cum

            cum_secs = next_cum
            if completed_height_at_horizon is not None and within_10pct is not None:
                break

            k = min(h, 11)
            med = timestamps[h - k + (k // 2)]
            cand_ts = max(int(cum_secs), parent_ts, med + 1)
            timestamps.append(cand_ts)

        assert first_wait_secs is not None
        assert within_10pct is not None
        assert completed_height_at_horizon is not None

        nominal_height = horizon_secs // TARGET_SPACING_SECS
        block_delta = completed_height_at_horizon - nominal_height
        issued_atoms = scheduled_supply_after(completed_height_at_horizon)
        nominal_atoms = scheduled_supply_after(nominal_height)
        net_delta_atoms = issued_atoms - nominal_atoms
        excess_atoms = max(0, net_delta_atoms)

        w_h, w_start, w_end, w_wait = within_10pct
        day_secs = Decimal(86_400)
        q2 = Decimal("0.01")
        q8 = Decimal("0.00000001")

        return {
            "initial_wait_factor": str(factor),
            "anchor_hex": hex(anchor),
            "horizon_secs": horizon_secs,
            "first_block_wait_secs": str(first_wait_secs.quantize(q2, rounding=ROUND_HALF_UP)),
            "first_block_wait_mins": str(
                (first_wait_secs / Decimal(60)).quantize(Decimal("0.1"), rounding=ROUND_HALF_UP)
            ),
            "within_10pct_height": w_h,
            "within_10pct_start_days": str((w_start / day_secs).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)),
            "within_10pct_end_days": str((w_end / day_secs).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)),
            "within_10pct_days_2dp": str((w_start / day_secs).quantize(q2, rounding=ROUND_HALF_UP)),
            "within_10pct_spacing_secs": str(w_wait.quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)),
            "horizon_completed_height": completed_height_at_horizon,
            "horizon_nominal_height": nominal_height,
            "horizon_block_delta": block_delta,
            "horizon_last_block_secs": str(completed_time_at_horizon.quantize(q2, rounding=ROUND_HALF_UP)),
            "horizon_next_block_secs": str(next_block_time_after_horizon.quantize(q2, rounding=ROUND_HALF_UP)),
            "horizon_issued_atoms": issued_atoms,
            "horizon_nominal_atoms": nominal_atoms,
            "horizon_net_delta_atoms": net_delta_atoms,
            "horizon_excess_atoms": excess_atoms,
            "horizon_net_delta_coins": str(
                (Decimal(net_delta_atoms) / Decimal(ATOMS_PER_COIN)).quantize(q8, rounding=ROUND_HALF_UP)
            ),
            "horizon_net_delta_k_coins": str(
                (Decimal(net_delta_atoms) / Decimal(ATOMS_PER_COIN * 1_000)).quantize(
                    Decimal("0.1"), rounding=ROUND_HALF_UP
                )
            ),
            "horizon_excess_coins": str(
                (Decimal(excess_atoms) / Decimal(ATOMS_PER_COIN)).quantize(q8, rounding=ROUND_HALF_UP)
            ),
        }


# ---------------------------------------------------------------------------
# Full report assembly, table rendering, and CLI
# ---------------------------------------------------------------------------


def build_report(
    periods_csv: Path = DEFAULT_CSV_PATH,
    hashrate_hps: Fraction = Fraction(DEFAULT_HASHRATE_HPS, 1),
    safety_factor: Fraction = Fraction(DEFAULT_SAFETY_FACTOR, 1),
    anchor: int = DEFAULT_COLD_START_ANCHOR,
    lead_days: int = DEFAULT_FREEZE_LEAD_DAYS,
    horizon_days: int = DEFAULT_HORIZON_DAYS,
) -> dict[str, Any]:
    """Build the complete recomputed report for section 6.1 and section 6.2."""
    periods = load_bitcoin_periods_csv(periods_csv)
    nominal_rate = Fraction(1, BTC_TARGET_SPACING_SECS)

    lead_secs = lead_days * 86_400
    no_drift_poisson = height_rule_abort_poisson(nominal_rate, freeze_lead_secs=lead_secs)
    no_drift_normal = height_rule_abort_normal(nominal_rate, freeze_lead_secs=lead_secs)
    # Explaining benchmark: 1,008 blocks between T_freeze and H_btc (i.e. T_freeze = G - 7.5 d)
    lead_1008_secs = 1_008 * BTC_TARGET_SPACING_SECS + SPEC_TARGET_LEAD_SECS
    no_drift_1008_poisson = height_rule_abort_poisson(
        nominal_rate, freeze_lead_secs=lead_1008_secs, block_delta_override=1_008
    )
    no_drift_1008_normal = height_rule_abort_normal(
        nominal_rate, freeze_lead_secs=lead_1008_secs, block_delta_override=1_008
    )
    mtp_no_drift_poisson = mtp_rule_abort_poisson(nominal_rate)
    mtp_no_drift_normal = mtp_rule_abort_normal(nominal_rate)

    drift_rows: list[dict[str, Any]] = []
    for d in DRIFT_FRACTIONS:
        rate = (Fraction(1, 1) + d) * nominal_rate
        h7 = height_rule_abort_poisson(rate, freeze_lead_secs=lead_days * 86_400)
        h14 = height_rule_abort_poisson(
            rate, freeze_lead_secs=EXTENDED_FREEZE_LEAD_DAYS * 86_400
        )
        mtp = mtp_rule_abort_poisson(rate)
        drift_rows.append(
            {
                "drift_pct": float(d * 100),
                "mean_block_secs": float(Fraction(1, 1) / rate),
                "height_7d": h7,
                "height_14d": h14,
                "mtp": mtp,
            }
        )

    periods_summary = analyze_bitcoin_periods(
        periods,
        primary_lead_days=lead_days,
        extended_lead_days=EXTENDED_FREEZE_LEAD_DAYS,
    )
    disclosure_leads = beacon_disclosure_lead_times(freeze_lead_secs=lead_secs)

    gen_nbits = genesis_nbits(hashrate_hps, safety_factor)
    excess_10x = underestimated_hashrate_excess(10, anchor=anchor)
    excess_1000x = underestimated_hashrate_excess(1_000, anchor=anchor)
    cold_hard_10x = simulate_cold_start(
        Fraction(10, 1), anchor=anchor, horizon_secs=horizon_days * 86_400
    )
    cold_easy_10x = simulate_cold_start(
        Fraction(1, 10), anchor=anchor, horizon_secs=horizon_days * 86_400
    )

    schedule_lag_10x_days = (ASERT_HALF_LIFE_SECS * math.log2(10.0)) / 86_400.0

    spec_comparison: list[dict[str, Any]] = [
        {
            "figure": f"H_btc block lead ({lead_days}d freeze)",
            "spec_location": "§6.1 step 1",
            "spec_value": "≈ 1,008 blocks",
            "recomputed_value": f"{no_drift_poisson['block_delta']} blocks",
            "agrees": no_drift_poisson["block_delta"] == 1_008,
            "explaining_assumption": (
                "7 d / 600 s = 1,008 omits the −12 h target lead in "
                "floor((G − 12 h − T_freeze) / 600 s) = 936 (or assumes a 7.5 d freeze)."
            ),
        },
        {
            "figure": f"H_btc arrival sigma ({lead_days}d freeze, 600 s/block)",
            "spec_location": "§6.1 step 1",
            "spec_value": "≈ 5.3 h",
            "recomputed_value": f"{no_drift_poisson['sigma_hours']:.2f} h ({no_drift_poisson['sigma_secs']:.1f} s)",
            "agrees": round(no_drift_poisson["sigma_hours"], 1) == 5.3,
            "explaining_assumption": (
                f"936 blocks give sqrt(936)*600 s = 5.10 h (5.1 h); "
                f"using 1,008 blocks gives {no_drift_1008_poisson['sigma_hours']:.2f} h ≈ 5.3 h."
            ),
        },
        {
            "figure": f"Launch abort share ({lead_days}d freeze, no drift)",
            "spec_location": "§6.1 step 1",
            "spec_value": "≈ 2.3 %",
            "recomputed_value": (
                f"{no_drift_poisson['total_abort'] * 100:.2f} % Poisson "
                f"(early {no_drift_poisson['too_early'] * 100:.2f} %, "
                f"unmined {no_drift_poisson['unmined_at_deadline'] * 100:.2f} %, "
                f"1..5 conf {no_drift_poisson['mined_few_confirmations'] * 100:.2f} %); "
                f"{no_drift_normal['total_abort'] * 100:.2f} % normal"
            ),
            "agrees": round(no_drift_poisson["total_abort"] * 100, 1) == 2.3,
            "explaining_assumption": (
                f"Using 1,008 blocks centered at G − 12 h gives {no_drift_1008_poisson['total_abort'] * 100:.2f} % "
                f"({no_drift_1008_normal['total_abort'] * 100:.2f} % normal) ≈ 2.3 %, or 2.33 % for symmetric ±12 h."
            ),
        },
        {
            "figure": "Launch abort share with 2026 BTC period speeds",
            "spec_location": "§6.1 step 1 (drift note)",
            "spec_value": "\"drift adds to this\" (unquantified)",
            "recomputed_value": (
                f"{periods_summary['height_7d_mean_abort'] * 100:.2f} % ({lead_days}d height), "
                f"{periods_summary['height_14d_mean_abort'] * 100:.2f} % (14d height) if each period's speed lasts "
                f"for the whole freeze; {periods_summary['height_7d_retarget_mean_abort'] * 100:.1f} % and "
                f"{periods_summary['height_14d_retarget_mean_abort'] * 100:.1f} % if the speed changes at each retarget; "
                f"{periods_summary['mtp_mean_abort'] * 100:.4f} % (BIP 113 MTP)"
            ),
            "agrees": True,
            "explaining_assumption": (
                f"Mean over {periods_summary['period_count']} completed 2026 periods; "
                f"Poisson chance explains {periods_summary['chance_share_of_variance_at_600'] * 100:.1f} % of variance "
                f"({periods_summary['chance_share_of_sd_at_600'] * 100:.1f} % of SD)."
            ),
        },
        {
            "figure": "H_btc hash known before launch (height vs MTP)",
            "spec_location": "§6.1 steps 1 & 7",
            "spec_value": "12 h typical; ≤ 24 h (≈ 26 h w/ 2 h slack)",
            "recomputed_value": (
                f"Height: {disclosure_leads['height_rule']['typical_mined_mean_hours']:.1f} h mean / "
                f"{disclosure_leads['height_rule']['worst_case_with_btc_timestamp_slack_hours']:.0f} h worst; "
                f"MTP: {disclosure_leads['mtp_rule']['typical_mined_mean_hours']:.1f} h mean / "
                f"{disclosure_leads['mtp_rule']['worst_case_with_btc_timestamp_slack_hours']:.0f} h worst"
            ),
            "agrees": True,
            "explaining_assumption": (
                "Height rule matches 12 h mean (12.06 h median; 11.17 h at 6 confs) and 24 h / 26 h worst; "
                "MTP rule is 3.0 h mean (3.05 h median; 2.17 h at 6 confs) and 4 h / 6 h worst."
            ),
        },
        {
            "figure": "GENESIS_NBITS exact integer formula",
            "spec_location": "§6.2 bullet 1",
            "spec_value": "compress(clamp(floor(2^256/(H*F*120))−1, 1, 2^252))",
            "recomputed_value": (
                f"{gen_nbits['genesis_nbits']} ({gen_nbits['genesis_nbits_hex']}) "
                f"at H={gen_nbits['h_expected']} H/s, F={gen_nbits['f_safety']}"
            ),
            "agrees": True,
            "explaining_assumption": "Exact integer floor and canonical 23-bit-mantissa compression.",
        },
        {
            "figure": "10x underestimated hashrate: fast blocks & excess coins",
            "spec_location": "§6.2 bullet 2",
            "spec_value": "S(4,784) ≈ 38.1 k coins (0.18 %), < 3 d",
            "recomputed_value": (
                f"S({excess_10x['fast_blocks_ceil']}) = {excess_10x['scheduled_supply_at_fast_blocks_k_coins']} k PQR "
                f"({excess_10x['share_of_max_supply_pct_2dp']} %, {excess_10x['scheduled_supply_at_fast_blocks_coins']} PQR)"
            ),
            "agrees": (
                excess_10x["fast_blocks_ceil"] == 4_784
                # The spec also says "in under 3 days"; the simulation must agree on that too.
                and excess_10x["simulated_3d_excess_blocks"] >= excess_10x["fast_blocks_ceil"]
                and excess_10x["scheduled_supply_at_fast_blocks_k_coins"] == "38.1"
                and excess_10x["share_of_max_supply_pct_2dp"] == "0.18"
            ),
            "explaining_assumption": (
                f"The coins agree, but not \"in under 3 days\": by t=3 d ASERT emits +{excess_10x['simulated_3d_excess_blocks']} "
                f"excess blocks (83.4 % of asymptote; total height {excess_10x['simulated_3d_total_height']} passes 4,784 at 1.66 d)."
            ),
        },
        {
            "figure": "1,000x underestimated hashrate: fast blocks & excess coins",
            "spec_location": "§6.2 bullet 2",
            "spec_value": "S(14,351) ≈ 114.0 k coins (0.54 %), < 3 d",
            "recomputed_value": (
                f"S({excess_1000x['fast_blocks_ceil']}) = {excess_1000x['scheduled_supply_at_fast_blocks_k_coins']} k PQR "
                f"({excess_1000x['share_of_max_supply_pct_2dp']} %, {excess_1000x['scheduled_supply_at_fast_blocks_coins']} PQR)"
            ),
            "agrees": (
                excess_1000x["fast_blocks_ceil"] == 14_351
                and excess_1000x["simulated_3d_excess_blocks"] >= excess_1000x["fast_blocks_ceil"]
                and excess_1000x["scheduled_supply_at_fast_blocks_k_coins"] == "114.0"
                and excess_1000x["share_of_max_supply_pct_2dp"] == "0.54"
            ),
            "explaining_assumption": (
                f"The coins agree, but not \"in under 3 days\": by t=3 d ASERT emits +{excess_1000x['simulated_3d_excess_blocks']} "
                f"excess blocks (93.7 % of asymptote; total height {excess_1000x['simulated_3d_total_height']} passes 14,351 at 2.26 d)."
            ),
        },
        {
            "figure": "Schedule lag H * log2(10) at 10x",
            "spec_location": "§6.2 bullet 3",
            "spec_value": "≈ 6.64 d",
            "recomputed_value": f"{schedule_lag_10x_days:.2f} d ({schedule_lag_10x_days:.4f} d)",
            "agrees": round(schedule_lag_10x_days, 2) == 6.64,
            "explaining_assumption": "2 d * log2(10) = 6.6439 d.",
        },
        {
            "figure": "First-block expected wait (10x hard / 10x easy)",
            "spec_location": "§6.2 item 1",
            "spec_value": "20.0 min at 10x hard (10x easy unstated)",
            "recomputed_value": (
                f"10x hard: {cold_hard_10x['first_block_wait_mins']} min ({cold_hard_10x['first_block_wait_secs']} s); "
                f"10x easy: {cold_easy_10x['first_block_wait_mins']} min ({cold_easy_10x['first_block_wait_secs']} s)"
            ),
            "agrees": cold_hard_10x["first_block_wait_mins"] == "20.0",
            "explaining_assumption": "120 s * 10 = 1,200 s (20.0 min) hard; 120 s / 10 = 12 s (0.2 min) easy.",
        },
        {
            "figure": "Wall time & height to within 10% of 120 s (10x hard)",
            "spec_location": "§6.2 item 2",
            "spec_value": "≈ 12.98 d / height 4,762",
            "recomputed_value": (
                f"{cold_hard_10x['within_10pct_days_2dp']} d "
                f"({cold_hard_10x['within_10pct_start_days']} d) / height {cold_hard_10x['within_10pct_height']}"
            ),
            "agrees": (
                cold_hard_10x["within_10pct_days_2dp"] == "12.98"
                and cold_hard_10x["within_10pct_height"] == 4_762
            ),
            "explaining_assumption": (
                f"Block 4,762 expected wait is {cold_hard_10x['within_10pct_spacing_secs']} s (<= 132 s), "
                "starting at 12.9812 d and finishing at 12.9828 d."
            ),
        },
        {
            "figure": "Wall time & height to within 10% of 120 s (10x easy)",
            "spec_location": "§6.2 item 2",
            "spec_value": "(unstated in spec)",
            "recomputed_value": (
                f"{cold_easy_10x['within_10pct_days_2dp']} d "
                f"({cold_easy_10x['within_10pct_start_days']} d) / height {cold_easy_10x['within_10pct_height']}"
            ),
            "agrees": True,
            "explaining_assumption": (
                f"Block 9,131 expected wait is {cold_easy_10x['within_10pct_spacing_secs']} s (>= 108 s), "
                "starting at 6.3403 d and finishing at 6.3416 d."
            ),
        },
        {
            "figure": f"Issuance vs nominal plan at t = {horizon_days} d (10x hard)",
            "spec_location": "§6.2 item 3",
            "spec_value": "−4,642 blocks, 0 excess coins",
            "recomputed_value": (
                f"{cold_hard_10x['horizon_block_delta']:+,d} blocks, "
                f"0 excess coins (net vs plan {cold_hard_10x['horizon_net_delta_k_coins']} k PQR = "
                f"{cold_hard_10x['horizon_net_delta_coins']} PQR)"
            ),
            "agrees": cold_hard_10x["horizon_block_delta"] == -4_642,
            "explaining_assumption": (
                "At t = 1,209,600 s, 5,437 blocks have completed (−4,643 vs 10,080); block 5,438 (−4,642) "
                "is 55 % mined and finishes 57.8 s later (continuous ODE −4,642.41 rounds to −4,642). Excess coins = 0 agrees."
            ),
        },
        {
            "figure": f"Issuance vs nominal plan at t = {horizon_days} d (10x easy)",
            "spec_location": "§6.2 item 3",
            "spec_value": "+4,784 blocks (≈ +37.8 k coins)",
            "recomputed_value": (
                f"{cold_easy_10x['horizon_block_delta']:+,d} blocks "
                f"(+{cold_easy_10x['horizon_net_delta_k_coins']} k PQR = +{cold_easy_10x['horizon_net_delta_coins']} PQR)"
            ),
            "agrees": (
                cold_easy_10x["horizon_block_delta"] == 4_784
                and cold_easy_10x["horizon_net_delta_k_coins"] == "37.8"
            ),
            "explaining_assumption": (
                "Spec uses asymptotic t -> inf block surplus ceil(1440*log2(10)) = +4,784 and "
                "S(10,080+4,784) − S(10,080) = +37,842.38 PQR (≈ +37.8 k); at finite t = 14 d, "
                "+4,769 blocks (+37,723.95 PQR ≈ +37.7 k, 99.7 % of asymptote) have completed."
            ),
        },
    ]

    return {
        "spec_version": "rfcs/specs/wave2-tier1-consensus.md v5.4",
        "inputs": {
            "periods_csv": str(periods_csv),
            "lead_days": lead_days,
            "extended_lead_days": EXTENDED_FREEZE_LEAD_DAYS,
            "horizon_days": horizon_days,
            "hashrate_hps": str(hashrate_hps),
            "safety_factor": str(safety_factor),
            "cold_start_anchor_hex": hex(anchor),
        },
        "spec_comparison": spec_comparison,
        "section_6_1": {
            "no_drift_poisson": no_drift_poisson,
            "no_drift_normal": no_drift_normal,
            "no_drift_1008_blocks_poisson": no_drift_1008_poisson,
            "no_drift_1008_blocks_normal": no_drift_1008_normal,
            "mtp_no_drift_poisson": mtp_no_drift_poisson,
            "mtp_no_drift_normal": mtp_no_drift_normal,
            "drift_sweep": drift_rows,
            "bitcoin_2026_periods": periods_summary,
            "disclosure_lead_times": disclosure_leads,
            "difficulty_adjustment_note": (
                "A 7-day freeze spans 936 blocks (936/2016 = 46.4 % chance of crossing a 2,016-block Bitcoin "
                "retarget boundary under uniform epoch phase), while a 14-day freeze spans 1,944 blocks "
                "(1944/2016 = 96.4 % chance). Crossing a retarget mid-window recalibrates difficulty toward "
                "600 s/block if hashrate drifted earlier in the epoch (damping abort odds), but amplifies abort "
                "odds if a temporary pre-freeze spike or drop reverses right after the retarget."
            ),
        },
        "section_6_2": {
            "genesis_nbits": gen_nbits,
            "underestimated_10x": excess_10x,
            "underestimated_1000x": excess_1000x,
            "cold_start_10x_too_hard": cold_hard_10x,
            "cold_start_10x_too_easy": cold_easy_10x,
        },
    }


def _render_markdown_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            widths[idx] = max(widths[idx], len(cell))
    header_line = "| " + " | ".join(h.ljust(widths[i]) for i, h in enumerate(headers)) + " |"
    sep_line = "| " + " | ".join("-" * widths[i] for i in range(len(headers))) + " |"
    body_lines = [
        "| " + " | ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)) + " |"
        for row in rows
    ]
    return "\n".join([header_line, sep_line, *body_lines])


def format_report_text(report: dict[str, Any]) -> str:
    """Format the recomputed estimates and comparison tables as plain text / Markdown."""
    lead_days = report["inputs"]["lead_days"]
    lines: list[str] = []
    lines.append("# Wave 2 Section 6 Launch Estimates Recomputation")
    lines.append("")
    lines.append("## 1. Spec Comparison Table")
    lines.append("")

    comp_headers = (
        "Figure",
        "Spec section",
        "Spec value",
        "Recomputed value",
        "Agrees?",
        "Assumption / note",
    )
    comp_rows = [
        (
            row["figure"],
            row["spec_location"],
            row["spec_value"],
            row["recomputed_value"],
            "Yes" if row["agrees"] else "No",
            row["explaining_assumption"],
        )
        for row in report["spec_comparison"]
    ]
    lines.append(_render_markdown_table(comp_headers, comp_rows))
    lines.append("")

    lines.append("## 2. Abort Shares by Condition, Hashrate Drift & 2026 Bitcoin Speeds")
    lines.append("")
    p26 = report["section_6_1"]["bitcoin_2026_periods"]

    lines.append(f"### 2a. Fixed-Height Rule ({lead_days}-day freeze, ΔH = {report['section_6_1']['no_drift_poisson']['block_delta']} blocks) & 14-day Freeze (ΔH = 1,944 blocks)")
    lines.append("")
    h_headers = (
        "Scenario (speed vs 1/600 s)",
        "Mean spacing",
        f"{lead_days}d early (<G−24h)",
        f"{lead_days}d unmined (>G+1h)",
        f"{lead_days}d 1..5 conf",
        f"{lead_days}d total abort",
        "14d early (<G−24h)",
        "14d unmined (>G+1h)",
        "14d 1..5 conf",
        "14d total abort",
    )
    h_rows: list[tuple[str, ...]] = []
    for row in report["section_6_1"]["drift_sweep"]:
        dp = row["drift_pct"]
        label = "No drift (0 %)" if dp == 0.0 else f"{dp:+.0f} % ({'faster' if dp > 0 else 'slower'})"
        h7 = row["height_7d"]
        h14 = row["height_14d"]
        h_rows.append(
            (
                label,
                f"{row['mean_block_secs']:.2f} s",
                f"{h7['too_early'] * 100:.3f} %",
                f"{h7['unmined_at_deadline'] * 100:.3f} %",
                f"{h7['mined_few_confirmations'] * 100:.3f} %",
                f"{h7['total_abort'] * 100:.3f} %",
                f"{h14['too_early'] * 100:.3f} %",
                f"{h14['unmined_at_deadline'] * 100:.3f} %",
                f"{h14['mined_few_confirmations'] * 100:.3f} %",
                f"{h14['total_abort'] * 100:.3f} %",
            )
        )
    h_rows.append(
        (
            f"2026 BTC periods mean (n={p26['period_count']})",
            f"{p26['mean_block_secs']:.2f} s",
            f"{p26['height_7d_mean_early'] * 100:.3f} %",
            f"{p26['height_7d_mean_unmined'] * 100:.3f} %",
            f"{p26['height_7d_mean_few_confs'] * 100:.3f} %",
            f"{p26['height_7d_mean_abort'] * 100:.3f} %",
            f"{p26['height_14d_mean_early'] * 100:.3f} %",
            f"{p26['height_14d_mean_unmined'] * 100:.3f} %",
            f"{p26['height_14d_mean_few_confs'] * 100:.3f} %",
            f"{p26['height_14d_mean_abort'] * 100:.3f} %",
        )
    )
    lines.append(_render_markdown_table(h_headers, h_rows))
    lines.append("")
    lines.append(
        "The 2026 row holds each period's speed for the whole freeze, an upper-end figure: "
        f"about {p26['height_7d_retarget_mean_abort'] * 100:.1f} % ({lead_days}d) and "
        f"{p26['height_14d_retarget_mean_abort'] * 100:.1f} % (14d) when the speed changes at each "
        "retarget inside the freeze (freeze starts every 3 h across the same CSV)."
    )
    lines.append("")

    lines.append("### 2b. Alternative Rule: First Block with BIP 113 Median Time >= GENESIS_TIMESTAMP − 4 h")
    lines.append("")
    m_headers = (
        "Scenario (speed vs 1/600 s)",
        "Mean spacing",
        "Early (<G−24h)",
        "Unchosen at G+1h (<6 blks)",
        "Chosen w/ 1..5 conf (6..10 blks)",
        "Total abort (<11 blks in 5 h)",
    )
    m_rows: list[tuple[str, ...]] = []
    for row in report["section_6_1"]["drift_sweep"]:
        dp = row["drift_pct"]
        label = "No drift (0 %)" if dp == 0.0 else f"{dp:+.0f} % ({'faster' if dp > 0 else 'slower'})"
        mtp = row["mtp"]
        m_rows.append(
            (
                label,
                f"{row['mean_block_secs']:.2f} s",
                "0.00000 % (impossible)",
                f"{mtp['unchosen_at_deadline'] * 100:.5f} %",
                f"{mtp['chosen_few_confirmations'] * 100:.5f} %",
                f"{mtp['total_abort'] * 100:.5f} %",
            )
        )
    m_rows.append(
        (
            f"2026 BTC periods mean (n={p26['period_count']})",
            f"{p26['mean_block_secs']:.2f} s",
            "0.00000 % (impossible)",
            f"{p26['mtp_mean_unchosen'] * 100:.5f} %",
            f"{p26['mtp_mean_few_confs'] * 100:.5f} %",
            f"{p26['mtp_mean_abort'] * 100:.5f} %",
        )
    )
    lines.append(_render_markdown_table(m_headers, m_rows))
    lines.append("")

    lines.append("## 3. Additional Section 6.1 Findings")
    lines.append("")
    lines.append(
        f"- **2026 Bitcoin period spread vs Poisson chance:** Across {p26['period_count']} completed 2026 "
        f"difficulty periods (mean {p26['mean_block_secs']:.2f} s, min {p26['min_block_secs']:.2f} s, "
        f"max {p26['max_block_secs']:.2f} s), observed sample SD is {p26['observed_sample_sd_secs']:.2f} s "
        f"(variance {p26['observed_sample_var_secs2']:.2f} s^2). Poisson arrival chance at 600 s/block "
        f"over 2,016 blocks, counting the previous period's luck that the retarget copies into "
        f"the difficulty, gives SD {p26['poisson_chance_sd_at_600_secs']:.2f} s "
        f"(variance {p26['poisson_chance_var_at_600_secs2']:.2f} s^2), explaining "
        f"{p26['chance_share_of_variance_at_600'] * 100:.1f} % of the variance "
        f"({p26['chance_share_of_sd_at_600'] * 100:.1f} % of the SD); ~"
        f"{(1.0 - p26['chance_share_of_variance_at_600']) * 100:.1f} % of the variance is hashrate drift between periods."
    )
    lines.append(f"- **Bitcoin 2,016-block retarget effect:** {report['section_6_1']['difficulty_adjustment_note']}")
    lines.append(
        "- **BIP 113 MTP 'too early' abort:** Cannot happen (probability 0). For any timestamp sequence, "
        "the first block h* (>= 11) with MTP_11(h*) >= G - 4 h has parent MTP_11(h* - 1) < G - 4 h, "
        "so at least 5 of {t_{h*-10}..t_{h*-1}} are < G - 4 h; thus t_{h*} >= G - 4 h > G - 24 h unconditionally."
    )
    leads = report["section_6_1"]["disclosure_lead_times"]
    lines.append(
        f"- **How long before launch the Bitcoin hash is known:** "
        f"Fixed-height rule: typically {leads['height_rule']['typical_mined_mean_hours']:.2f} h mean "
        f"({leads['height_rule']['typical_mined_median_hours']:.2f} h median; "
        f"{leads['height_rule']['typical_6conf_mean_hours']:.2f} h at 6 confirmations), "
        f"at worst {leads['height_rule']['worst_case_honest_clock_hours']:.1f} h with honest clocks or "
        f"{leads['height_rule']['worst_case_with_btc_timestamp_slack_hours']:.1f} h with Bitcoin's +2 h timestamp slack. "
        f"BIP 113 MTP rule: typically {leads['mtp_rule']['typical_mined_mean_hours']:.2f} h mean "
        f"({leads['mtp_rule']['typical_mined_median_hours']:.2f} h median; "
        f"{leads['mtp_rule']['typical_6conf_mean_hours']:.2f} h at 6 confirmations), "
        f"at worst {leads['mtp_rule']['worst_case_honest_clock_hours']:.1f} h with honest clocks or "
        f"{leads['mtp_rule']['worst_case_with_btc_timestamp_slack_hours']:.1f} h with Bitcoin's +2 h timestamp slack."
    )
    return "\n".join(lines)


class _CleanArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise InputValidationError(message)


def parse_cli_args(argv: Sequence[str]) -> argparse.Namespace:
    parser = _CleanArgumentParser(
        prog="launch_numbers.py",
        description="Recompute Wave 2 section 6 launch and GENESIS_NBITS estimates.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON output instead of Markdown tables.",
    )
    parser.add_argument(
        "--periods-csv",
        default=str(DEFAULT_CSV_PATH),
        help="Path to CSV of Bitcoin difficulty periods (default: bitcoin_periods_2026.csv).",
    )
    parser.add_argument(
        "--lead-days",
        default=str(DEFAULT_FREEZE_LEAD_DAYS),
        help="Freeze lead time in integer days (>= 1, default: 7).",
    )
    parser.add_argument(
        "--horizon-days",
        default=str(DEFAULT_HORIZON_DAYS),
        help="Cold-start issuance comparison horizon in integer days (>= 1, default: 14).",
    )
    parser.add_argument(
        "--hashrate",
        default=str(DEFAULT_HASHRATE_HPS),
        help="Expected launch hashrate H_expected in H/s (integer, rational p/q, or decimal > 0).",
    )
    parser.add_argument(
        "--safety-factor",
        default=str(DEFAULT_SAFETY_FACTOR),
        help="Hard-side safety factor F_safety (integer, rational p/q, or decimal > 0; default: 10).",
    )
    parser.add_argument(
        "--anchor",
        default=hex(DEFAULT_COLD_START_ANCHOR),
        help="Genesis anchor target for cold-start ASERT simulation (decimal or 0x hex in [1, 2^252]).",
    )
    return parser.parse_args(list(argv))


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else argv
    try:
        args = parse_cli_args(raw_argv)
        lead_days = _parse_strict_decimal_int(args.lead_days, "--lead-days")
        if lead_days < 1:
            raise InputValidationError(f"--lead-days must be >= 1, got {lead_days}")
        horizon_days = _parse_strict_decimal_int(args.horizon_days, "--horizon-days")
        if horizon_days < 1:
            raise InputValidationError(f"--horizon-days must be >= 1, got {horizon_days}")
        hashrate = _parse_positive_rational(args.hashrate, "--hashrate")
        safety_factor = _parse_positive_rational(args.safety_factor, "--safety-factor")
        anchor = _parse_target_int(args.anchor, "--anchor")
        periods_csv = Path(args.periods_csv)

        report = build_report(
            periods_csv=periods_csv,
            hashrate_hps=hashrate,
            safety_factor=safety_factor,
            anchor=anchor,
            lead_days=lead_days,
            horizon_days=horizon_days,
        )
        if args.json:
            print(json.dumps(report, indent=2, allow_nan=False))
        else:
            print(format_report_text(report))
        return 0
    except InputValidationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
