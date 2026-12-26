#!/usr/bin/env python3
"""Off-node genesis launch calculator and Bitcoin + drand beacon verifier.

Implements the launch-manifest planning, the dual-beacon readiness checks and the
genesis block ID specified in `rfcs/specs/wave2-tier1-consensus.md` Section 6.1
(Steps 1-6) using only the Python 3 standard library and `tools/genesis-beacon/drand.py`:

- `launch.py plan --genesis-time G --genesis-n-bits N --freeze-time T`
- `launch.py plan --manifest m.json`
- `launch.py check --manifest m.json --node a.json --node b.json --node c.json [--drand round.json] --now N`

Offline and deterministic: opens no network connections, uses exact integer
arithmetic only, and rejects malformed inputs cleanly without tracebacks.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, NoReturn

sys.path.insert(0, str(Path(__file__).resolve().parent))

import drand  # noqa: E402


class LaunchError(ValueError):
    """Raised when CLI arguments, untrusted JSON files, headers, or beacon checks fail."""


# ---------------------------------------------------------------------------
# Protocol constants from `rfcs/specs/wave2-tier1-consensus.md` §§3.1, 3.2, 6.1
# ---------------------------------------------------------------------------

BTC_LEAD_SECS = 21_600  # §6.1 Step 1: BTC_THRESHOLD = GENESIS_TIMESTAMP - 21,600 (6 h)
K_BTC = 6  # §6.1 Steps 1 & 3: required Bitcoin confirmations
MIN_FREEZE_LEAD_SECS = 604_800  # §6.1 Step 1: T_freeze >= 7 days (604,800 s) before launch
MAX_BEACON_WAIT_SECS = 3_600  # §6.1 Step 5: outage_deadline = GENESIS_TIMESTAMP + 3,600
MAX_CONSENSUS_TIMESTAMP = 1 << 40  # §§3.1-3.2: height-0 header timestamp <= 2^40
MAX_UINT64 = (1 << 64) - 1
MAX_BTC_HEIGHT = (1 << 32) - 1  # 32-bit Bitcoin block height bound

MINER_TAG_PREFIX = b"PQR-MAINNET-V1:"  # §6.1 Step 2: 15-byte ASCII prefix
MINER_TAG_LEN = 79  # §6.1 Step 2: 15 + 32 + 32 = 79 bytes

MAX_TARGET = 1 << 252  # §3.3: the easiest target that `canonicalNBits` allows

# Resource limits for untrusted caller-supplied files
MAX_HEADERS_PER_FILE = 2_016  # 1 Bitcoin difficulty period (2,016 x 80-byte headers)
MIN_HEADERS_FOR_MTP = 11  # 11 headers needed for median time past at start_height + 10
MAX_FILE_BYTES = 1_048_576  # 1 MiB ceiling per JSON input file
MAX_INT_DIGITS = 20  # 2^64 - 1 has 20 digits; also keeps int() below Python's 4,300-digit limit

MAX_JSON_DEPTH = 8

MANIFEST_FIELDS: tuple[str, ...] = (
    "genesis_time",
    "genesis_n_bits",
    "freeze_time",
    "btc_threshold",
    "k_btc",
    "r_launch",
    "outage_deadline",
    "chain_hash",
)
NODE_FIELDS: tuple[str, ...] = ("start_height", "tip_height", "headers")
DRAND_FIELDS: tuple[str, ...] = ("round", "signature", "randomness")

_STRICT_INT_RE = re.compile(r"^-?[0-9]+$")
_STRICT_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


# ---------------------------------------------------------------------------
# Strict integer, hex, and untrusted JSON helpers (no floats, booleans, dupes)
# ---------------------------------------------------------------------------


def _parse_cli_nonneg_int(raw: str, name: str, max_value: int) -> int:
    """Parse a strict base-10 non-negative integer CLI argument within `[0, max_value]`."""
    if not isinstance(raw, str) or not _STRICT_INT_RE.fullmatch(raw):
        raise LaunchError(f"{name} must be a base-10 integer, got {raw!r}")
    if raw.startswith("-"):
        raise LaunchError(f"{name} must not be negative, got {raw}")
    if len(raw) > 1 and raw.startswith("0"):
        raise LaunchError(f"{name} must not have leading zeros, got {raw!r}")
    max_digits = len(str(max_value)) + 2
    if len(raw) > max_digits:
        raise LaunchError(f"{name} exceeds maximum allowed value {max_value}")
    value = int(raw, 10)
    if value > max_value:
        raise LaunchError(f"{name} ({value}) exceeds maximum allowed value {max_value}")
    return value


def _require_json_int(obj: dict[str, Any], field: str, source: str) -> int:
    """Extract a strict JSON integer field (rejecting booleans, strings, nulls)."""
    val = obj[field]
    if isinstance(val, bool) or not isinstance(val, int):
        raise LaunchError(
            f"{source}: field {field!r} must be an integer, got {type(val).__name__}"
        )
    return val


def _require_json_str(obj: dict[str, Any], field: str, source: str) -> str:
    """Extract a strict JSON string field."""
    val = obj[field]
    if not isinstance(val, str):
        raise LaunchError(
            f"{source}: field {field!r} must be a string, got {type(val).__name__}"
        )
    return val


def _load_strict_json_object(
    path_str: str,
    expected_fields: tuple[str, ...],
    label: str,
    max_bytes: int = MAX_FILE_BYTES,
) -> dict[str, Any]:
    """Read an untrusted JSON object file with size, duplicate-key, and no-float checks."""
    path = Path(path_str)
    try:
        with path.open("rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError as exc:
        raise LaunchError(f"cannot read {label} {path_str!r}: {exc}") from exc

    if len(raw) > max_bytes:
        raise LaunchError(
            f"{label} {path_str!r} exceeds maximum file size of {max_bytes} bytes"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LaunchError(f"{label} {path_str!r} is not valid UTF-8") from exc

    # Python's own limit differs between versions, and none of these files nests deeper than 2.
    # Brackets inside text are skipped: a "]" there would hide a level.
    depth = 0
    in_text = False
    chars = iter(text)
    for char in chars:
        if in_text:
            if char == "\\":
                next(chars, None)
            elif char == '"':
                in_text = False
        elif char == '"':
            in_text = True
        elif char in "[{":
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise LaunchError(f"{label} {path_str!r} is nested too deeply")
        elif char in "]}":
            depth -= 1

    def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, val in pairs:
            if key in result:
                raise LaunchError(f"{label} {path_str!r} contains duplicate JSON key {key!r}")
            result[key] = val
        return result

    def _reject_float(token: str) -> NoReturn:
        raise LaunchError(
            f"{label} {path_str!r} contains floating-point number {token!r}; integers only"
        )

    def _reject_constant(token: str) -> NoReturn:
        raise LaunchError(
            f"{label} {path_str!r} contains non-standard JSON constant {token!r}"
        )

    def _bounded_int(token: str) -> int:
        if len(token.lstrip("-")) > MAX_INT_DIGITS:
            raise LaunchError(
                f"{label} {path_str!r} contains an integer longer than {MAX_INT_DIGITS} digits"
            )
        return int(token, 10)

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_int=_bounded_int,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise LaunchError(
            f"{label} {path_str!r} is not valid JSON: {exc.msg} (line {exc.lineno}, column {exc.colno})"
        ) from exc

    if not isinstance(parsed, dict):
        raise LaunchError(
            f"{label} {path_str!r} must contain a JSON object at top level, got {type(parsed).__name__}"
        )

    expected_set = set(expected_fields)
    actual_set = set(parsed.keys())
    missing = [f for f in expected_fields if f not in actual_set]
    unknown = sorted(actual_set - expected_set)
    problems: list[str] = []
    if missing:
        problems.append("missing field(s): " + ", ".join(missing))
    if unknown:
        problems.append("unknown field(s): " + ", ".join(unknown))
    if problems:
        raise LaunchError(f"{label} {path_str!r} schema error — " + "; ".join(problems))

    return parsed


# ---------------------------------------------------------------------------
# Step 1 & Step 2: Launch manifest calculation and verification
# ---------------------------------------------------------------------------


def _verified_quicknet_chain_hash() -> str:
    """Return pinned quicknet chain_hash after checking Info.Hash() integrity via drand.py."""
    recomputed = drand.compute_drand_chain_hash(
        period_secs=drand.QUICKNET_PERIOD_SECS,
        genesis_time=drand.QUICKNET_GENESIS_TIME,
        public_key_bytes=bytes.fromhex(drand.QUICKNET_PUBLIC_KEY_HEX),
        group_hash_bytes=bytes.fromhex(drand.QUICKNET_GROUP_HASH_HEX),
        beacon_id=drand.QUICKNET_BEACON_ID,
    )
    if recomputed != drand.QUICKNET_CHAIN_HASH_HEX:
        raise LaunchError("internal error: drand quicknet chain_hash mismatch")
    return drand.QUICKNET_CHAIN_HASH_HEX


def derive_from_genesis_time(genesis_time: int) -> dict[str, int | str]:
    """Derive all Section 6.1 beacon fields from `genesis_time` (`G`).

    Section 6.1 formulas:
      - `G = 1692803367 + 3 * (R_launch - 1)` with `R_launch >= 1` and `G <= 2^40`
      - `btc_threshold = G - 21,600`
      - `k_btc = 6`
      - `outage_deadline = G + 3,600`
      - `chain_hash = QUICKNET_CHAIN_HASH_HEX`
    """
    if isinstance(genesis_time, bool) or not isinstance(genesis_time, int):
        raise LaunchError("genesis_time must be an integer")
    if genesis_time < 0:
        raise LaunchError(f"genesis_time must not be negative, got {genesis_time}")
    if genesis_time > MAX_CONSENSUS_TIMESTAMP:
        raise LaunchError(
            f"genesis_time {genesis_time} exceeds consensus timestamp ceiling {MAX_CONSENSUS_TIMESTAMP} (2^40)"
        )
    if genesis_time < drand.QUICKNET_GENESIS_TIME:
        raise LaunchError(
            f"genesis_time {genesis_time} is before drand quicknet genesis ({drand.QUICKNET_GENESIS_TIME}); "
            "no quicknet round matches"
        )
    delta = genesis_time - drand.QUICKNET_GENESIS_TIME
    if delta % drand.QUICKNET_PERIOD_SECS != 0:
        raise LaunchError(
            f"genesis_time {genesis_time} does not match any drand quicknet round exactly "
            f"(({genesis_time} - {drand.QUICKNET_GENESIS_TIME}) mod {drand.QUICKNET_PERIOD_SECS} == "
            f"{delta % drand.QUICKNET_PERIOD_SECS})"
        )
    r_launch = delta // drand.QUICKNET_PERIOD_SECS + 1
    if not (1 <= r_launch <= MAX_UINT64):
        raise LaunchError(f"derived r_launch {r_launch} is outside 64-bit round range")

    return {
        "btc_threshold": genesis_time - BTC_LEAD_SECS,
        "k_btc": K_BTC,
        "r_launch": r_launch,
        "outage_deadline": genesis_time + MAX_BEACON_WAIT_SECS,
        "chain_hash": _verified_quicknet_chain_hash(),
    }


def _check_freeze_time(genesis_time: int, freeze_time: int) -> None:
    """Require `0 <= freeze_time` and `genesis_time - freeze_time >= 604,800` (7 days)."""
    if isinstance(freeze_time, bool) or not isinstance(freeze_time, int):
        raise LaunchError("freeze_time must be an integer")
    if freeze_time < 0:
        raise LaunchError(f"freeze_time must not be negative, got {freeze_time}")
    lead = genesis_time - freeze_time
    if lead < MIN_FREEZE_LEAD_SECS:
        raise LaunchError(
            f"freeze_time {freeze_time} must be at least {MIN_FREEZE_LEAD_SECS} seconds (7 days) "
            f"before genesis_time {genesis_time} (got lead of {lead} seconds)"
        )


def _check_genesis_n_bits(n_bits: int) -> None:
    """Require `canonicalNBits(n_bits)` (`wave2` §3.3), as every node does for the genesis header.

    The tool cannot check that the difficulty is the right one (§6.2), only that it is one.
    """
    size, mantissa = n_bits >> 24, n_bits & 0x00FF_FFFF
    canonical = 1 <= size <= 32 and 0 < mantissa < 0x0080_0000
    if canonical:
        target = (mantissa << (8 * size)) >> 24
        # The shortest form: no byte of the mantissa is cut off, and it has no needless zero byte.
        canonical = (
            (target << 24) >> (8 * size) == mantissa
            and mantissa >= 0x8000
            and target <= MAX_TARGET
        )
    if not canonical:
        raise LaunchError(
            f"genesis_n_bits {n_bits} (0x{n_bits:x}) is not the canonical form of a target "
            "from 1 to 2^252"
        )


def build_plan(genesis_time: int, genesis_n_bits: int, freeze_time: int) -> dict[str, int | str]:
    """Build a launch manifest from `genesis_time`, `genesis_n_bits` and `freeze_time`."""
    derived = derive_from_genesis_time(genesis_time)
    _check_genesis_n_bits(genesis_n_bits)
    _check_freeze_time(genesis_time, freeze_time)
    return {
        "genesis_time": genesis_time,
        "genesis_n_bits": genesis_n_bits,
        "freeze_time": freeze_time,
        "btc_threshold": derived["btc_threshold"],
        "k_btc": derived["k_btc"],
        "r_launch": derived["r_launch"],
        "outage_deadline": derived["outage_deadline"],
        "chain_hash": derived["chain_hash"],
    }


def load_and_verify_manifest(manifest_path: str) -> dict[str, int | str]:
    """Load `m.json`, re-derive every field from `genesis_time`, and name all mismatches."""
    src = f"manifest {manifest_path!r}"
    raw = _load_strict_json_object(manifest_path, MANIFEST_FIELDS, "manifest")

    genesis_time = _require_json_int(raw, "genesis_time", src)
    genesis_n_bits = _require_json_int(raw, "genesis_n_bits", src)
    freeze_time = _require_json_int(raw, "freeze_time", src)
    btc_threshold = _require_json_int(raw, "btc_threshold", src)
    k_btc = _require_json_int(raw, "k_btc", src)
    r_launch = _require_json_int(raw, "r_launch", src)
    outage_deadline = _require_json_int(raw, "outage_deadline", src)
    chain_hash = _require_json_str(raw, "chain_hash", src)

    derived = derive_from_genesis_time(genesis_time)

    # Collect every field that differs or violates its rule so the operator sees all faults at once.
    mismatches: list[str] = []
    try:
        _check_genesis_n_bits(genesis_n_bits)
    except LaunchError as exc:
        mismatches.append(str(exc))
    if freeze_time < 0 or (genesis_time - freeze_time) < MIN_FREEZE_LEAD_SECS:
        mismatches.append(
            f"freeze_time (got {freeze_time}, must be in [0, {genesis_time - MIN_FREEZE_LEAD_SECS}] "
            f"for >= {MIN_FREEZE_LEAD_SECS}s lead)"
        )
    actual_derived: dict[str, int | str] = {
        "btc_threshold": btc_threshold,
        "k_btc": k_btc,
        "r_launch": r_launch,
        "outage_deadline": outage_deadline,
        "chain_hash": chain_hash,
    }
    for field in ("btc_threshold", "k_btc", "r_launch", "outage_deadline", "chain_hash"):
        if actual_derived[field] != derived[field]:
            mismatches.append(
                f"{field} (manifest has {actual_derived[field]!r}, expected {derived[field]!r})"
            )

    if mismatches:
        raise LaunchError(
            f"manifest {manifest_path!r} failed verification; differing/invalid field(s): "
            + "; ".join(mismatches)
        )

    return {
        "genesis_time": genesis_time,
        "genesis_n_bits": genesis_n_bits,
        "freeze_time": freeze_time,
        "btc_threshold": btc_threshold,
        "k_btc": k_btc,
        "r_launch": r_launch,
        "outage_deadline": outage_deadline,
        "chain_hash": chain_hash,
    }


# ---------------------------------------------------------------------------
# Step 3: Bitcoin 80-byte header verification, MTP-11, and H_btc selection
# ---------------------------------------------------------------------------


def decode_bitcoin_nbits(nbits: int) -> int:
    """Decode Bitcoin's 32-bit compact `nBits` field into an exact 256-bit PoW target.

    Follows Bitcoin Core `arith_uint256::SetCompact` + `CheckProofOfWork`:
    rejects negative targets (`sign bit 0x00800000` set with non-zero mantissa),
    zero targets, and targets overflowing 256 bits (`>= 2^256`).
    """
    if not (0 <= nbits <= 0xFFFFFFFF):
        raise LaunchError(f"nBits 0x{nbits:x} outside uint32 range")
    n_size = (nbits >> 24) & 0xFF
    n_word = nbits & 0x007FFFFF
    is_negative = (n_word != 0) and ((nbits & 0x00800000) != 0)
    if is_negative:
        raise LaunchError(f"invalid negative Bitcoin nBits 0x{nbits:08x}")

    if n_size <= 3:
        target = n_word >> (8 * (3 - n_size))
    else:
        target = n_word << (8 * (n_size - 3))

    if target == 0:
        raise LaunchError(f"invalid zero target in Bitcoin nBits 0x{nbits:08x}")
    if target >= (1 << 256):
        raise LaunchError(f"Bitcoin nBits 0x{nbits:08x} overflows 256-bit target")
    return target


@dataclass(frozen=True)
class NodeCheckResult:
    """Verified summary of one Bitcoin node's header slice."""

    source: str
    start_height: int
    tip_height: int
    h_btc: int | None
    btc_hash_be: str | None
    h_btc_mtp: int | None
    confirmations: int
    block_hashes: tuple[str, ...]  # one per height from `start_height - 1` to `tip_height`


def verify_bitcoin_node_file(
    node_path: str,
    btc_threshold: int,
    k_btc: int,
) -> NodeCheckResult:
    """Verify one `--node` JSON file against Section 6.1 Bitcoin header rules."""
    src = f"node file {node_path!r}"
    raw = _load_strict_json_object(node_path, NODE_FIELDS, "node file")

    start_height = _require_json_int(raw, "start_height", src)
    tip_height = _require_json_int(raw, "tip_height", src)
    headers_raw = raw["headers"]

    if start_height < 0:
        raise LaunchError(f"{src}: start_height must not be negative, got {start_height}")
    if tip_height < 0:
        raise LaunchError(f"{src}: tip_height must not be negative, got {tip_height}")
    if start_height > MAX_BTC_HEIGHT or tip_height > MAX_BTC_HEIGHT:
        raise LaunchError(
            f"{src}: block heights must not exceed {MAX_BTC_HEIGHT}, got {start_height}..{tip_height}"
        )
    if tip_height < start_height:
        raise LaunchError(
            f"{src}: tip_height ({tip_height}) is below start_height ({start_height})"
        )

    expected_count = tip_height - start_height + 1
    if expected_count > MAX_HEADERS_PER_FILE:
        raise LaunchError(
            f"{src}: header range {start_height}..{tip_height} ({expected_count} headers) "
            f"exceeds limit of {MAX_HEADERS_PER_FILE} headers per file"
        )
    if not isinstance(headers_raw, list):
        raise LaunchError(
            f"{src}: field 'headers' must be a JSON list, got {type(headers_raw).__name__}"
        )
    if len(headers_raw) != expected_count:
        raise LaunchError(
            f"{src}: expected {expected_count} headers for heights {start_height}..{tip_height}, "
            f"got {len(headers_raw)}"
        )
    if expected_count < MIN_HEADERS_FOR_MTP:
        raise LaunchError(
            f"{src}: need at least {MIN_HEADERS_FOR_MTP} headers to compute median time past "
            f"at start_height + 10 ({start_height + 10}), got {expected_count}"
        )

    timestamps: list[int] = []
    display_hashes: list[str] = []
    prev_dbl_sha_internal: bytes | None = None
    first_parent = ""

    for idx, hdr_hex in enumerate(headers_raw):
        height = start_height + idx
        if not isinstance(hdr_hex, str):
            raise LaunchError(
                f"{src}: header at height {height} must be a hex string, got {type(hdr_hex).__name__}"
            )
        if len(hdr_hex) != 160 or not _STRICT_HEX_RE.fullmatch(hdr_hex):
            raise LaunchError(
                f"{src}: header at height {height} must be exactly 160 hex characters (80 bytes)"
            )

        hdr_bytes = bytes.fromhex(hdr_hex)
        prev_hash_field = hdr_bytes[4:36]
        # Little-endian uint32 header timestamp and compact nBits (Bitcoin wire format).
        ts_le = int.from_bytes(hdr_bytes[68:72], "little")
        nbits_le = int.from_bytes(hdr_bytes[72:76], "little")

        target = decode_bitcoin_nbits(nbits_le)
        dbl_sha_internal = hashlib.sha256(hashlib.sha256(hdr_bytes).digest()).digest()
        pow_int = int.from_bytes(dbl_sha_internal, "little")
        if pow_int > target:
            raise LaunchError(
                f"{src}: header at height {height} misses its nBits (0x{nbits_le:08x}) PoW target"
            )

        if prev_dbl_sha_internal is None:
            first_parent = prev_hash_field[::-1].hex()
        elif prev_hash_field != prev_dbl_sha_internal:
            raise LaunchError(
                f"{src}: broken parent link at height {height} "
                f"(prev_hash {prev_hash_field[::-1].hex()} != parent hash {prev_dbl_sha_internal[::-1].hex()})"
            )

        # Bitcoin requires each timestamp to exceed the parent's median time past, so the median
        # never decreases and `H_btc` is unique (§6.1 Step 1). The median is the sixth largest of
        # the parent's 11 timestamps. Where the file holds only 6 to 10 of them, the sixth largest
        # of those is a lower bound for it.
        parent_window = sorted(timestamps[-11:])
        if len(parent_window) >= 6 and ts_le <= parent_window[-6]:
            raise LaunchError(
                f"{src}: header at height {height} has timestamp {ts_le}, which does not exceed "
                f"the median time past of its parent (at least {parent_window[-6]})"
            )

        prev_dbl_sha_internal = dbl_sha_internal
        timestamps.append(ts_le)
        display_hashes.append(dbl_sha_internal[::-1].hex())

    # Compute 11-block median time past from index 10 (`start_height + 10`) to `tip_height`.
    h_btc: int | None = None
    btc_hash_be: str | None = None
    h_btc_mtp: int | None = None

    for idx in range(10, expected_count):
        height = start_height + idx
        window_11 = sorted(timestamps[idx - 10 : idx + 1])
        mtp = window_11[5]

        if idx == 10 and mtp >= btc_threshold:
            raise LaunchError(
                f"{src}: headers start too late — median time past at height {height} "
                f"(start_height + 10) is {mtp}, which is already >= btc_threshold ({btc_threshold})"
            )

        if h_btc is None and mtp >= btc_threshold:
            h_btc = height
            btc_hash_be = display_hashes[idx]
            h_btc_mtp = mtp

    confirmations = (tip_height - h_btc + 1) if h_btc is not None else 0
    _ = k_btc  # confirmation sufficiency is evaluated across all nodes in `check_launch`
    return NodeCheckResult(
        source=node_path,
        start_height=start_height,
        tip_height=tip_height,
        h_btc=h_btc,
        btc_hash_be=btc_hash_be,
        h_btc_mtp=h_btc_mtp,
        confirmations=confirmations,
        block_hashes=(first_parent, *display_hashes),
    )


# ---------------------------------------------------------------------------
# Step 4: drand round file verification via `tools/genesis-beacon/drand.py`
# ---------------------------------------------------------------------------


def verify_drand_file(drand_path: str, expected_r_launch: int) -> dict[str, int | str]:
    """Verify `--drand round.json` against `r_launch` and `drand.verify_quicknet_round`."""
    src = f"drand file {drand_path!r}"
    raw = _load_strict_json_object(drand_path, DRAND_FIELDS, "drand file")

    round_num = _require_json_int(raw, "round", src)
    signature_hex = _require_json_str(raw, "signature", src)
    randomness_hex = _require_json_str(raw, "randomness", src)

    if round_num < 1 or round_num > MAX_UINT64:
        raise LaunchError(
            f"{src}: round {round_num} out of range (must be in 1..{MAX_UINT64})"
        )
    if round_num != expected_r_launch:
        raise LaunchError(
            f"{src}: wrong drand round {round_num}, expected manifest r_launch {expected_r_launch}"
        )

    if len(randomness_hex) != 64 or not _STRICT_HEX_RE.fullmatch(randomness_hex):
        raise LaunchError(
            f"{src}: randomness must be 64 hexadecimal characters (32 bytes)"
        )

    try:
        verified = drand.verify_quicknet_round(round_num, signature_hex)
    except drand.DrandVerificationError as exc:
        raise LaunchError(f"{src}: {exc}") from exc

    verified_randomness = verified["randomness"]
    if not isinstance(verified_randomness, str):
        raise LaunchError("internal error: verify_quicknet_round returned non-string randomness")
    if randomness_hex.lower() != verified_randomness.lower():
        raise LaunchError(
            f"{src}: randomness {randomness_hex.lower()} does not match "
            f"SHA-256(signature) {verified_randomness.lower()}"
        )

    return {
        "round": round_num,
        "randomness": verified_randomness.lower(),
    }


# ---------------------------------------------------------------------------
# Step 5: Combine node checks, drand check, and outage deadline rule
# ---------------------------------------------------------------------------


def build_miner_tag_hex(btc_hash_be_hex: str, drand_randomness_hex: str) -> str:
    """Build the 79-byte `Coinbase.miner_tag` hex (`wave2` §6.1 Steps 2-4)."""
    btc_bytes = bytes.fromhex(btc_hash_be_hex)
    drand_bytes = bytes.fromhex(drand_randomness_hex)
    if len(btc_bytes) != 32 or len(drand_bytes) != 32:
        raise LaunchError("internal error: beacon digests must be 32 bytes each")
    tag = MINER_TAG_PREFIX + btc_bytes + drand_bytes
    if len(tag) != MINER_TAG_LEN:
        raise LaunchError("internal error: miner_tag length is not 79 bytes")
    return tag.hex()


def _sha3(tag: int, data: bytes) -> bytes:
    """`SHA3-256(tag || data)`, the only hash of the block encoding (`wave2` §2.3)."""
    return hashlib.sha3_256(bytes([tag]) + data).digest()


def build_genesis_block(genesis_time: int, genesis_n_bits: int, miner_tag: bytes) -> bytes:
    """Encode the genesis block (`wave2` §§2.1, 3.1, 4.2): a header and one coinbase.

    Written from the specification. `crates/node/src/genesis.rs` derives the same block with the
    node's own encoder, and the two are tested against each other (`node_vectors.py`).
    """
    if len(miner_tag) > 100:
        raise LaunchError("internal error: miner_tag is longer than 100 bytes")
    # Type 0, block height 0 (u64), the tag after its length (one byte below 253), no outputs.
    coinbase = bytes(9) + bytes([len(miner_tag)]) + miner_tag + b"\x00"
    witness = b"\x00"  # no signatures
    txid = _sha3(0x10, coinbase)
    wtxid = _sha3(0x12, txid + _sha3(0x11, witness))
    # Each tree has one leaf, so its root is the leaf's hash. Both counts are 1.
    count = (1).to_bytes(8, "little")
    header = (
        bytes(32)  # nonce
        + bytes(32)  # prev_hash
        + _sha3(0x03, count + _sha3(0x00, txid))
        + _sha3(0x04, count + _sha3(0x00, wtxid))
        + genesis_time.to_bytes(8, "little")
        + genesis_n_bits.to_bytes(4, "little")
        + (1).to_bytes(4, "little")  # version
    )
    return header + b"\x01" + coinbase + witness


def expected_genesis_id(genesis_block: bytes) -> str:
    """`block_id` of the genesis block in hex (`wave2` §2.2, §6.1 Step 6)."""
    return _sha3(0x06, genesis_block[:144]).hex()


def check_launch(
    manifest_path: str,
    node_paths: list[str],
    drand_path: str | None,
    now: int,
) -> dict[str, Any]:
    """Run all Section 6.1 beacon checks and return one JSON verdict (`ready`, `wait`, `abort`)."""
    if len(node_paths) < 3:
        raise LaunchError(
            f"at least 3 --node files are required, got {len(node_paths)}"
        )
    if len({os.path.realpath(path) for path in node_paths}) != len(node_paths):
        raise LaunchError("the same --node file is given more than once")
    if isinstance(now, bool) or not isinstance(now, int) or now < 0 or now > MAX_UINT64:
        raise LaunchError(f"--now must be an integer in [0, {MAX_UINT64}], got {now!r}")

    manifest = load_and_verify_manifest(manifest_path)
    btc_threshold = int(manifest["btc_threshold"])
    k_btc = int(manifest["k_btc"])
    r_launch = int(manifest["r_launch"])
    outage_deadline = int(manifest["outage_deadline"])

    node_results = [
        verify_bitcoin_node_file(path, btc_threshold, k_btc) for path in node_paths
    ]

    # Check multi-node agreement on H_btc and its block hash.
    found_nodes = [res for res in node_results if res.h_btc is not None]
    agreed_h_btc: int | None = None
    agreed_btc_hash: str | None = None

    if found_nodes:
        first = found_nodes[0]
        assert first.h_btc is not None and first.btc_hash_be is not None
        agreed_h_btc = first.h_btc
        agreed_btc_hash = first.btc_hash_be

        for other in found_nodes[1:]:
            if other.h_btc != agreed_h_btc or other.btc_hash_be != agreed_btc_hash:
                raise LaunchError(
                    f"Bitcoin nodes disagree on H_btc: {first.source!r} selected height "
                    f"{agreed_h_btc} ({agreed_btc_hash}), whereas {other.source!r} selected "
                    f"height {other.h_btc} ({other.btc_hash_be})"
                )

        for uncrossed in node_results:
            if uncrossed.h_btc is None and uncrossed.tip_height >= agreed_h_btc:
                raise LaunchError(
                    f"Bitcoin nodes disagree: {first.source!r} crossed btc_threshold at "
                    f"height {agreed_h_btc}, whereas {uncrossed.source!r} reached tip_height "
                    f"{uncrossed.tip_height} without crossing btc_threshold"
                )

    # Once one file shows 6 confirmations, the Bitcoin input is fixed (§6.1 Step 3). A file with
    # fewer must then be behind on the same chain, not on another one. Hashes link, so its tip is
    # enough. Files with 6 confirmations may differ above H_btc, so one that has this tip will do.
    # The first header names its parent, so a file also shows the block below `start_height`.
    confirmed = [res for res in found_nodes if res.confirmations >= k_btc]
    for behind in node_results:
        if behind.confirmations < k_btc:
            tip = behind.tip_height
            shown = [
                (res.source, res.block_hashes[tip - res.start_height + 1])
                for res in confirmed
                if tip >= res.start_height - 1
            ]
            if shown and all(block != behind.block_hashes[-1] for _, block in shown):
                raise LaunchError(
                    f"Bitcoin nodes disagree: {shown[0][0]!r} has block {shown[0][1]} at "
                    f"height {tip}, whereas {behind.source!r} has {behind.block_hashes[-1]}"
                )

    drand_verified_info: dict[str, int | str] | None = None
    if drand_path is not None:
        drand_verified_info = verify_drand_file(drand_path, r_launch)

    missing_reasons: list[str] = []
    if agreed_h_btc is None:
        max_tip = max(res.tip_height for res in node_results)
        missing_reasons.append(
            f"no Bitcoin block has reached median time past >= {btc_threshold} yet "
            f"(highest tip_height across {len(node_results)} nodes is {max_tip})"
        )
    else:
        for res in node_results:
            if res.h_btc is None:
                missing_reasons.append(
                    f"node {res.source!r} (tip_height {res.tip_height}) has not reached H_btc {agreed_h_btc} yet"
                )
            elif res.confirmations < k_btc:
                missing_reasons.append(
                    f"node {res.source!r} has {res.confirmations} confirmation(s) for H_btc {agreed_h_btc}, "
                    f"need {k_btc} (tip_height {res.tip_height} < {agreed_h_btc + k_btc - 1})"
                )

    if drand_verified_info is None:
        missing_reasons.append(
            f"drand quicknet round {r_launch} is missing (--drand file not provided)"
        )

    min_confirmations = (
        min(res.confirmations for res in node_results) if agreed_h_btc is not None else 0
    )
    all_nodes_found_h_btc = agreed_h_btc is not None and all(
        res.h_btc == agreed_h_btc for res in node_results
    )

    if not missing_reasons:
        assert agreed_h_btc is not None and agreed_btc_hash is not None
        assert drand_verified_info is not None
        drand_randomness = str(drand_verified_info["randomness"])
        miner_tag_hex = build_miner_tag_hex(agreed_btc_hash, drand_randomness)
        genesis_time = int(manifest["genesis_time"])
        genesis_n_bits = int(manifest["genesis_n_bits"])
        genesis_block = build_genesis_block(
            genesis_time, genesis_n_bits, bytes.fromhex(miner_tag_hex)
        )
        return {
            "status": "ready",
            "now": now,
            "outage_deadline": outage_deadline,
            "h_btc": agreed_h_btc,
            "btc_hash": agreed_btc_hash,
            "min_confirmations": min_confirmations,
            "r_launch": r_launch,
            "drand_randomness": drand_randomness,
            "drand_verified": True,
            "miner_tag": miner_tag_hex,
            # All that a node needs to derive the same block. It refuses to start on another ID.
            "genesis": {
                "genesis_time": genesis_time,
                "genesis_n_bits": genesis_n_bits,
                "btc_hash": agreed_btc_hash,
                "drand_randomness": drand_randomness,
                "expected_genesis_id": expected_genesis_id(genesis_block),
            },
            "reasons": [
                f"all {len(node_results)} Bitcoin node files verified and agree on H_btc={agreed_h_btc} "
                f"({agreed_btc_hash}) with >= {k_btc} confirmations (min {min_confirmations})",
                f"drand quicknet round {r_launch} BLS12-381 signature and randomness verified",
            ],
        }

    # Deadline rule (§6.1 Step 5): `now < outage_deadline` waits; `now >= outage_deadline`
    # treats the deadline second itself as passed and aborts.
    if now < outage_deadline:
        status = "wait"
        reasons = missing_reasons
    else:
        status = "abort"
        reasons = [
            *missing_reasons,
            f"now ({now}) has reached or passed outage_deadline ({outage_deadline})",
        ]

    return {
        "status": status,
        "now": now,
        "outage_deadline": outage_deadline,
        "h_btc": agreed_h_btc if all_nodes_found_h_btc else None,
        "btc_hash": agreed_btc_hash if all_nodes_found_h_btc else None,
        "min_confirmations": min_confirmations,
        "r_launch": r_launch,
        "drand_verified": drand_verified_info is not None,
        "reasons": reasons,
    }


# ---------------------------------------------------------------------------
# CLI Argument Parsing
# ---------------------------------------------------------------------------


class _CleanArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises LaunchError instead of printing usage and exiting 2."""

    def error(self, message: str) -> NoReturn:
        raise LaunchError(message)


def _build_parser() -> _CleanArgumentParser:
    parser = _CleanArgumentParser(
        prog="launch.py",
        description="Calculate and verify Continuon Mainnet genesis beacon inputs offline (stdlib only).",
    )
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    plan_parser = subparsers.add_parser(
        "plan",
        help="Derive a launch manifest from its three inputs or verify --manifest",
    )
    plan_parser.add_argument(
        "--genesis-time",
        dest="genesis_time_str",
        metavar="G",
        default=None,
        help="Target GENESIS_TIMESTAMP in Unix seconds matching a drand quicknet round",
    )
    plan_parser.add_argument(
        "--genesis-n-bits",
        dest="genesis_n_bits_str",
        metavar="N",
        default=None,
        help="GENESIS_NBITS as a base-10 integer (wave 2 Section 6.2)",
    )
    plan_parser.add_argument(
        "--freeze-time",
        dest="freeze_time_str",
        metavar="T",
        default=None,
        help="Release manifest T_freeze in Unix seconds (>= 604,800 s before G)",
    )
    plan_parser.add_argument(
        "--manifest",
        dest="manifest_path",
        metavar="FILE",
        default=None,
        help="Existing manifest JSON file to re-derive and verify",
    )

    check_parser = subparsers.add_parser(
        "check",
        help="Check >= 3 Bitcoin node header files and drand round file against a manifest",
    )
    check_parser.add_argument(
        "--manifest",
        required=True,
        dest="manifest_path",
        metavar="FILE",
        help="Verified launch manifest JSON file",
    )
    check_parser.add_argument(
        "--node",
        dest="node_paths",
        action="append",
        default=[],
        metavar="FILE",
        help="Bitcoin node header slice JSON file (pass at least 3 times)",
    )
    check_parser.add_argument(
        "--drand",
        dest="drand_path",
        default=None,
        metavar="FILE",
        help="drand quicknet round JSON file (omit if round is not yet available)",
    )
    check_parser.add_argument(
        "--now",
        required=True,
        dest="now_str",
        metavar="N",
        help="Current Unix timestamp in seconds for outage-deadline evaluation",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for `launch.py`."""
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
        if args.subcommand == "plan":
            has_manifest = args.manifest_path is not None
            has_g = args.genesis_time_str is not None
            has_n = args.genesis_n_bits_str is not None
            has_t = args.freeze_time_str is not None

            if has_manifest:
                if has_g or has_n or has_t:
                    raise LaunchError(
                        "plan --manifest cannot be combined with --genesis-time, "
                        "--genesis-n-bits or --freeze-time"
                    )
                result: dict[str, Any] = load_and_verify_manifest(args.manifest_path)
            else:
                if not (has_g and has_n and has_t):
                    raise LaunchError(
                        "plan requires either --manifest FILE or all of --genesis-time G, "
                        "--genesis-n-bits N and --freeze-time T"
                    )
                g_val = _parse_cli_nonneg_int(
                    args.genesis_time_str, "--genesis-time", MAX_CONSENSUS_TIMESTAMP
                )
                n_val = _parse_cli_nonneg_int(
                    args.genesis_n_bits_str, "--genesis-n-bits", 0xFFFF_FFFF
                )
                t_val = _parse_cli_nonneg_int(
                    args.freeze_time_str, "--freeze-time", MAX_CONSENSUS_TIMESTAMP
                )
                result = build_plan(g_val, n_val, t_val)
        elif args.subcommand == "check":
            now_val = _parse_cli_nonneg_int(args.now_str, "--now", MAX_UINT64)
            result = check_launch(
                manifest_path=args.manifest_path,
                node_paths=list(args.node_paths),
                drand_path=args.drand_path,
                now=now_val,
            )
        else:
            raise LaunchError(f"unknown subcommand {args.subcommand!r}")
    except LaunchError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
