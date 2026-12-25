#!/usr/bin/env python3
"""Estimate full-node disk, P2P traffic, and first-sync time after 1, 5, and 10 years.

Sources:
- rfcs/specs/wave2-tier1-consensus.md (v5.7), sections 2, 3, 4, 5, and 8
- crates/node/src/{archive.rs,index.rs,redb_index.rs,chain.rs,spending.rs}
- crates/node/examples/storage_bench.rs (measured on 300 full payment blocks)
- crates/crypto-diff/examples/block_verify.rs (measured real SLH-DSA-SHA2-128s on 1 core)

All byte counts and object counts use exact integer arithmetic with zero external
dependencies and zero network access. Every parameter and output carries an
explicit provenance tag: [computed], [measured], or [assumed].
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from fractions import Fraction
import json
from pathlib import Path
import stat
import sys
from typing import Any


# ---------------------------------------------------------------------------
# Consensus & wire constants [computed: rfcs/specs/wave2-tier1-consensus.md]
# ---------------------------------------------------------------------------

BLOCK_INTERVAL_SECS = 120  # wave2 §3.3.1: T = 120 s
SECONDS_PER_DAY = 86_400
BLOCKS_PER_DAY = SECONDS_PER_DAY // BLOCK_INTERVAL_SECS  # 720 blocks/day (§4.3)
# wave2 §5: K = 2,629,800 blocks = 10 nominal Julian years (365.25 d = 31,557,600 s)
JULIAN_YEAR_SECONDS = 365 * SECONDS_PER_DAY + (SECONDS_PER_DAY // 4)
BLOCKS_PER_YEAR = JULIAN_YEAR_SECONDS // BLOCK_INTERVAL_SECS  # 262,980 blocks/year
BLOCKS_PER_MONTH = BLOCKS_PER_YEAR // 12  # 21,915 blocks/month (exact 1/12 Julian year)

HEADER_BYTES = 144  # wave2 §2.1
W_MAX = 2_097_152  # wave2 §4.5
B_MAX = 2_097_152  # wave2 §4.5
S_OUT_WEIGHT = 471  # wave2 §4.5 (+471 surcharge per Spendable output)

SPENDABLE_OUT_BYTES = 41  # wave2 §4.1: 1B tag + 8B u64le amount + 32B locking_digest
SPENDABLE_OUT_WEIGHT = SPENDABLE_OUT_BYTES + S_OUT_WEIGHT  # 512 weight units
BURN_MIN_BYTES = 10  # wave2 §4.1: 1B tag + 8B u64le amount + 1B compactSize(0)
MAX_BURN_PAYLOAD = 80  # wave2 §4.1
MAX_MINER_TAG = 100  # wave2 §4.2
MAX_TX_INPUTS = 1_024  # wave2 §4.2
MAX_TX_OUTPUTS = 1_024  # wave2 §4.2
MAX_BLOCK_TXS = 4_096  # wave2 §4.2

TXIN_BYTES = 40  # wave2 §4.2: 32B prev_txid + 4B prev_vout + 4B min_input_age_blocks
PUBKEY_BYTES = 32  # wave2 §4.2
SIGNATURE_BYTES = 7_856  # wave2 §4.2 (FIPS 205 SLH-DSA-128s)
# wave2 §4.2: 1B template_tag (0x00) + 1B scheme_id + 32B pubkey + 7,856B sig
SINGLESIG_WITNESS_BYTES = 1 + 1 + PUBKEY_BYTES + SIGNATURE_BYTES  # 7,890 B
EXTRA_SIG_WEIGHT = 0  # wave2 §4.5 Testnet v0 profile

# ---------------------------------------------------------------------------
# Node storage constants [computed: crates/node/src/{archive.rs,redb_index.rs}]
# ---------------------------------------------------------------------------

ARCHIVE_SEGMENT_HEADER_BYTES = 60  # archive.rs: SEGMENT_HEADER = 60
ARCHIVE_RECORD_HEADER_BYTES = 16  # archive.rs: RECORD_HEADER = 16
ARCHIVE_RECORD_CHECKSUM_BYTES = 4  # archive.rs: CHECKSUM = 4
ARCHIVE_RECORD_OVERHEAD_BYTES = ARCHIVE_RECORD_HEADER_BYTES + ARCHIVE_RECORD_CHECKSUM_BYTES  # 20 B
DEFAULT_SEGMENT_BYTES = 128 * 1024 * 1024  # archive.rs: 134,217,728 B (128 MiB)
MAX_SEGMENT_U32_BYTES = (1 << 32) - 1  # archive.rs: u32 length cap in next segment header

REDB_OUTPOINT_BYTES = 36  # redb_index.rs: 32B txid + 4B vout
REDB_POSITION_KEY_BYTES = 12  # redb_index.rs: (u32 segment, u64 offset)
REDB_STATE_ROW_BYTES = 92  # redb_index.rs: STATE_BYTES = 92
REDB_BLOCK_VALUE_BYTES = 152  # redb_index.rs: BLOCK_BYTES = 152 (index format 4)
# One row per block in each of three tables: BLOCKS (u64 number -> value), NUMBERS (32B block ID ->
# u64 number) and ACTIVE (u64 height -> u64 number).
REDB_BLOCK_ROW_BYTES = (8 + REDB_BLOCK_VALUE_BYTES) + (32 + 8) + (8 + 8)  # 216 B
# redb_index.rs encode_changes:
# - Newly created coin (before == None): 36B outpoint + 1B tag(0) = 37 B
# - Spent pre-existing coin (before == Some(coin)): 36B outpoint + 1B tag(1) + 8B u64le len + len(coin)
REDB_UNDO_CREATED_BYTES = REDB_OUTPOINT_BYTES + 1  # 37 B
REDB_UNDO_SPENT_FIXED_BYTES = REDB_OUTPOINT_BYTES + 1 + 8  # 45 B (+ coin_bytes)
# spending.rs encode_coin: 8B amount + 32B locking_digest + 8B create_height + 1B coinbase flag
DEFAULT_COIN_BYTES = 8 + 32 + 8 + 1  # 49 B

# ---------------------------------------------------------------------------
# Machine benchmarks [measured]
# ---------------------------------------------------------------------------

# Measured with:
#   cargo run --release --locked -p node --example storage_bench -- <dir> 300
# Result on Intel(R) Xeon(R) 6985P-C (x86_64, rustc 1.100.1, commit b28ba69):
#   130.7 MB raw record data -> 285.2 MB file uncompacted (2.18x),
#   201.3 MB file after redb::Database::compact (1.54x), rebuild 52 MB/s.
DEFAULT_REDB_COMPACTED_FACTOR_STR = "1.54"
DEFAULT_REDB_UNCOMPACTED_FACTOR_STR = "2.18"
MEASURED_REBUILD_MB_PER_SEC = 52
STORAGE_BENCH_MACHINE = (
    "cargo run --release --locked -p node --example storage_bench (300 blocks on "
    "Intel Xeon 6985P-C x86_64, rustc 1.100.1, commit b28ba69)"
)

# Measured with:
#   cargo run --release --locked -p crypto-diff --example block_verify
# (crates/pq-bench runs a reduced-height h=12 toy hypertree, not FIPS 205 SLH-DSA-128s;
# crates/crypto-diff runs the real FIPS 205 SLH-DSA-SHA2-128s verifiers.)
# Result on Intel(R) Xeon(R) 6985P-C (x86_64, sha_ni present, 1 thread, 264 random sigs):
#   slh-dsa 0.2.0 one_thread median = 37.813 ms for 264 checks -> 6,981.73 checks/s (~6,982/s)
#   (fips205 0.5.0 one_thread median = 61.345 ms -> 4,304/s;
#    SLH-DSA-SHAKE-128s slh-dsa one_thread median = 187.676 ms -> 1,407/s).
DEFAULT_CHECKS_PER_SEC = 6_982
BLOCK_VERIFY_MACHINE = (
    "cargo run --release --locked -p crypto-diff --example block_verify "
    "(SLH-DSA-SHA2-128s, slh-dsa 0.2.0, 1 thread: 264 sigs in 37.813 ms median = 6,982 checks/s "
    "on Intel Xeon 6985P-C x86_64 with sha_ni, rustc 1.100.1, commit b28ba69)"
)

# ---------------------------------------------------------------------------
# P2P relay model defaults [assumed]
# ---------------------------------------------------------------------------

DEFAULT_FULLNESS_PCTS = (10, 50, 100)
DEFAULT_YEARS = (1, 5, 10)
DEFAULT_BANDWIDTHS_MBPS = (20, 100, 1_000)
DEFAULT_PEERS = (8, 32)
DEFAULT_COINBASE_TAG_BYTES = 0
DEFAULT_GENESIS_TAG_BYTES = 0
DEFAULT_MEMPOOL_OVERLAP_PCT = 98  # Matches crates/adversary-sim/src/a3_starlink.rs baseline
DEFAULT_OUTBOUND_DEGREE = 8  # Standard outbound peer count (flow conservation = 1x at 8 peers)

# Explicit P2P wire framing assumptions [assumed]:
P2P_MSG_HEADER_BYTES = 24  # Command/length/checksum or AEAD transport framing per message
P2P_INV_ITEM_BYTES = 36  # 4B inventory type + 32B wtxid or block_id
P2P_SINGLE_INV_MSG_BYTES = P2P_MSG_HEADER_BYTES + 1 + P2P_INV_ITEM_BYTES  # 61 B (inv or getdata)
P2P_HEADER_ANNOUNCE_MSG_BYTES = P2P_MSG_HEADER_BYTES + 1 + HEADER_BYTES  # 169 B (1-header message)
P2P_CMPCT_NONCE_BYTES = 8  # 64-bit SipHash short-id key nonce (BIP-152 style)
P2P_CMPCT_SHORT_ID_BYTES = 6  # 48-bit short wtxid per non-coinbase tx (BIP-152 style)
P2P_CMPCT_PREFILLED_INDEX_BYTES = 2  # Prefilled index varint/u16 for coinbase at index 0
P2P_PING_PONG_MSG_BYTES = P2P_MSG_HEADER_BYTES + 8  # 32 B per ping or pong (8B nonce)

# Untrusted input safety bounds
MAX_CONFIG_FILE_BYTES = 1_048_576  # 1 MiB max untrusted config file
MAX_NUMERIC_TOKEN_LEN = 32
MAX_DECIMAL_EXPONENT = 18


class InputError(ValueError):
    """Raised on any invalid CLI argument or untrusted file content."""


# ---------------------------------------------------------------------------
# Strict untrusted input parsing
# ---------------------------------------------------------------------------

def parse_strict_int(raw: Any, name: str, *, minimum: int = 0, maximum: int | None = None) -> int:
    """Parse an exact integer while rejecting booleans, floats, and huge digit strings."""
    if isinstance(raw, bool):
        raise InputError(f"{name} must be an integer, got boolean")
    if isinstance(raw, int):
        value = raw
        if len(str(abs(value))) > MAX_NUMERIC_TOKEN_LEN:
            raise InputError(f"{name} exceeds allowed magnitude")
    elif isinstance(raw, str):
        text = raw.strip()
        if not text:
            raise InputError(f"{name} must not be empty")
        if len(text) > MAX_NUMERIC_TOKEN_LEN:
            raise InputError(f"{name} is too long ({len(text)} chars, max {MAX_NUMERIC_TOKEN_LEN})")
        digits = text[1:] if text[0] in "+-" else text
        if not (digits.isascii() and digits.isdigit()):
            raise InputError(f"{name} must be a base-10 integer, got {raw!r}")
        value = int(text, 10)
    else:
        raise InputError(f"{name} must be an integer, got {type(raw).__name__}")

    if value < minimum:
        raise InputError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise InputError(f"{name} must be <= {maximum}, got {value}")
    return value


def parse_positive_rational(
    raw: Any,
    name: str,
    *,
    min_value: Fraction = Fraction(1, 1_000_000),
    max_value: Fraction = Fraction(10**12, 1),
) -> tuple[Fraction, str]:
    """Parse a positive integer or decimal into an exact Fraction without exponent bombs."""
    if isinstance(raw, bool):
        raise InputError(f"{name} must be a number, got boolean")
    if isinstance(raw, float):
        raise InputError(f"{name} must be given as an integer or decimal string, not binary float")
    if isinstance(raw, int):
        if len(str(abs(raw))) > MAX_NUMERIC_TOKEN_LEN:
            raise InputError(f"{name} exceeds allowed magnitude")
        text = str(raw)
    elif isinstance(raw, str):
        text = raw.strip()
    else:
        raise InputError(f"{name} must be an integer or decimal string, got {type(raw).__name__}")

    if not text:
        raise InputError(f"{name} must not be empty")
    if len(text) > MAX_NUMERIC_TOKEN_LEN:
        raise InputError(f"{name} is too long ({len(text)} chars, max {MAX_NUMERIC_TOKEN_LEN})")

    # Guard against huge exponents (e.g. 1e5000) before converting Decimal to Fraction.
    lower = text.lower()
    if "e" in lower:
        _, _, exp_part = lower.partition("e")
        exp_digits = exp_part[1:] if exp_part[:1] in "+-" else exp_part
        if not (exp_digits.isascii() and exp_digits.isdigit()) or len(exp_digits) > 4:
            raise InputError(f"{name} has an invalid or out-of-range exponent: {raw!r}")
        if abs(int(exp_part, 10)) > MAX_DECIMAL_EXPONENT:
            raise InputError(f"{name} exponent must be within +/-{MAX_DECIMAL_EXPONENT}: {raw!r}")

    try:
        dec = Decimal(text)
    except InvalidOperation as exc:
        raise InputError(f"{name} is not a valid decimal number: {raw!r}") from exc

    if not dec.is_finite():
        raise InputError(f"{name} must be finite, got {raw!r}")
    if dec <= 0:
        raise InputError(f"{name} must be > 0, got {raw!r}")
    if dec.adjusted() > MAX_DECIMAL_EXPONENT or dec.adjusted() < -MAX_DECIMAL_EXPONENT:
        raise InputError(f"{name} magnitude is out of range: {raw!r}")

    sign, digits, exponent = dec.as_tuple()
    if sign != 0:
        raise InputError(f"{name} must be > 0, got {raw!r}")
    int_digits = 0
    for d in digits:
        int_digits = int_digits * 10 + d
    if not isinstance(exponent, int):
        raise InputError(f"{name} must be finite")
    if exponent >= 0:
        frac = Fraction(int_digits * (10**exponent), 1)
    else:
        frac = Fraction(int_digits, 10 ** (-exponent))

    if frac < min_value or frac > max_value:
        raise InputError(f"{name} must be between {min_value} and {max_value}, got {text}")
    return frac, text


def parse_int_list(
    raw_items: Any,
    name: str,
    *,
    minimum: int,
    maximum: int,
    max_items: int = 32,
) -> tuple[int, ...]:
    if not isinstance(raw_items, (list, tuple)):
        raise InputError(f"{name} must be a list of integers")
    if not raw_items:
        raise InputError(f"{name} must contain at least one value")
    if len(raw_items) > max_items:
        raise InputError(f"{name} may contain at most {max_items} values")
    parsed = tuple(
        parse_strict_int(item, name, minimum=minimum, maximum=maximum) for item in raw_items
    )
    return parsed


def split_csv_token(token: str, flag: str) -> list[str]:
    parts = token.split(",")
    if any(p == "" for p in parts):
        raise InputError(f"{flag} contains an empty value in {token!r}")
    return parts


def is_option_like(token: str) -> bool:
    """Return True if token is a CLI flag rather than a negative number literal."""
    if not token.startswith("-") or token == "-":
        return False
    if len(token) >= 2 and (token[1].isdigit() or token[1] == "."):
        return False
    return True


def refuse_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise InputError("config file repeats a key")
    return out


def read_untrusted_json_file(path_str: str) -> dict[str, Any]:
    """Safely read and validate an untrusted JSON file without tracebacks or hangs."""
    if not path_str or "\x00" in path_str:
        raise InputError("config path is invalid")
    path = Path(path_str)
    try:
        st = path.lstat()
    except OSError as exc:
        raise InputError(f"cannot access config file {path_str!r}: {exc.strerror or exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        try:
            st = path.stat()
        except OSError as exc:
            raise InputError(
                f"cannot resolve symlink {path_str!r}: {exc.strerror or exc}"
            ) from exc

    if not stat.S_ISREG(st.st_mode):
        raise InputError(f"config path {path_str!r} must be a regular file")
    if st.st_size > MAX_CONFIG_FILE_BYTES:
        raise InputError(
            f"config file {path_str!r} exceeds {MAX_CONFIG_FILE_BYTES} bytes ({st.st_size} bytes)"
        )

    try:
        with path.open("rb") as handle:
            raw_bytes = handle.read(MAX_CONFIG_FILE_BYTES + 1)
    except OSError as exc:
        raise InputError(f"cannot read config file {path_str!r}: {exc.strerror or exc}") from exc

    if len(raw_bytes) > MAX_CONFIG_FILE_BYTES:
        raise InputError(f"config file {path_str!r} exceeds {MAX_CONFIG_FILE_BYTES} bytes")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"config file {path_str!r} is not valid UTF-8") from exc

    try:
        data = json.loads(text, object_pairs_hook=refuse_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise InputError(
            f"config file {path_str!r} contains invalid JSON at line {exc.lineno}, col {exc.colno}"
        ) from exc
    except InputError:
        raise
    except (ValueError, RecursionError) as exc:
        # Python refuses integers of more than 4,300 digits and very deep nesting (#547).
        raise InputError(f"config file {path_str!r} has a number or nesting beyond any use") from exc

    if not isinstance(data, dict):
        raise InputError(f"config file {path_str!r} must contain a JSON object at top level")
    return data


# ---------------------------------------------------------------------------
# Exact integer formatting helpers (zero floating-point operations)
# ---------------------------------------------------------------------------

def ceil_mul_fraction(count: int, ratio: Fraction) -> int:
    """Return ceil(count * ratio) in exact integer arithmetic."""
    num = count * ratio.numerator
    den = ratio.denominator
    return (num + den - 1) // den


def format_fraction_fixed(value: Fraction, decimals: int = 2) -> str:
    """Round non-negative Fraction half-up to `decimals` decimal places using exact ints."""
    if value < 0:
        return "-" + format_fraction_fixed(-value, decimals)
    scale = 10**decimals
    q, rem = divmod(value.numerator * scale, value.denominator)
    if 2 * rem >= value.denominator:
        q += 1
    whole, frac = divmod(q, scale)
    if decimals == 0:
        return f"{whole:,}"
    return f"{whole:,}.{frac:0{decimals}d}"


def format_bytes_human(num_bytes: int) -> str:
    """Format an exact byte count with SI (MB/GB/TB) and IEC (MiB/GiB/TiB) units."""
    if num_bytes < 1_000_000:
        return f"{num_bytes:,} B"
    if num_bytes < 1_000_000_000:
        mb = format_fraction_fixed(Fraction(num_bytes, 1_000_000), 2)
        mib = format_fraction_fixed(Fraction(num_bytes, 1 << 20), 2)
        return f"{mb} MB ({mib} MiB)"
    if num_bytes < 1_000_000_000_000:
        gb = format_fraction_fixed(Fraction(num_bytes, 1_000_000_000), 2)
        gib = format_fraction_fixed(Fraction(num_bytes, 1 << 30), 2)
        return f"{gb} GB ({gib} GiB)"
    tb = format_fraction_fixed(Fraction(num_bytes, 1_000_000_000_000), 2)
    tib = format_fraction_fixed(Fraction(num_bytes, 1 << 40), 2)
    return f"{tb} TB ({tib} TiB)"


def format_bytes_compact_gb(num_bytes: int) -> str:
    """Compact human byte label for dense Markdown/ASCII table columns."""
    if num_bytes < 1_000_000:
        return f"{num_bytes:,} B"
    if num_bytes < 1_000_000_000:
        return f"{format_fraction_fixed(Fraction(num_bytes, 1_000_000), 1)} MB"
    if num_bytes < 1_000_000_000_000:
        return f"{format_fraction_fixed(Fraction(num_bytes, 1_000_000_000), 2)} GB"
    return f"{format_fraction_fixed(Fraction(num_bytes, 1_000_000_000_000), 2)} TB"


def format_duration_exact(seconds: Fraction) -> str:
    """Format a non-negative duration in exact rational seconds cleanly."""
    if seconds == 0:
        return "0 s"
    if seconds < Fraction(60, 1):
        return f"{format_fraction_fixed(seconds, 1)} s"
    if seconds < Fraction(3_600, 1):
        return f"{format_fraction_fixed(seconds / 60, 1)} min"
    if seconds < Fraction(86_400, 1):
        return f"{format_fraction_fixed(seconds / 3_600, 2)} h"
    return f"{format_fraction_fixed(seconds / 86_400, 2)} d"


# ---------------------------------------------------------------------------
# Consensus wire & weight formulas [computed: wave2-tier1-consensus.md §4]
# ---------------------------------------------------------------------------

def compact_size_len(n: int) -> int:
    """Wire byte length of minimal compactSize(n) (wave2 §4.2 / CodecSpec)."""
    if n < 0 or n >= (1 << 64):
        raise InputError(f"compactSize out of u64 range: {n}")
    if n <= 0xFC:
        return 1
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFF_FFFF:
        return 5
    return 9


def coinbase_wire_and_weight(spendable_outputs: int, miner_tag_bytes: int = 0) -> tuple[int, int]:
    """Exact (wire_bytes, tx_weight) of a Coinbase transaction (wave2 §4.2 & §4.5)."""
    if not (0 <= miner_tag_bytes <= MAX_MINER_TAG):
        raise InputError(f"miner_tag_bytes must be in 0..={MAX_MINER_TAG}, got {miner_tag_bytes}")
    if not (0 <= spendable_outputs <= MAX_TX_OUTPUTS):
        raise InputError(f"coinbase outputs must be in 0..={MAX_TX_OUTPUTS}, got {spendable_outputs}")
    base_bytes = (
        1  # BaseTx tag 0x00 (Coinbase)
        + 8  # block_height: u64le
        + compact_size_len(miner_tag_bytes)
        + miner_tag_bytes
        + compact_size_len(spendable_outputs)
        + SPENDABLE_OUT_BYTES * spendable_outputs
    )
    witness_bytes = 1  # Coinbase TxWitness is empty -> compactSize(0) = [0x00]
    wire_bytes = base_bytes + witness_bytes
    weight = wire_bytes + S_OUT_WEIGHT * spendable_outputs
    return wire_bytes, weight


def spend_wire_and_weight(
    inputs_count: int,
    spendable_outputs: int,
    burn_payload_lengths: tuple[int, ...] = (),
) -> tuple[int, int]:
    """Exact (wire_bytes, tx_weight) of a SingleSig Spend transaction (wave2 §4.2 & §4.5)."""
    if not (1 <= inputs_count <= MAX_TX_INPUTS):
        raise InputError(f"spend inputs must be in 1..={MAX_TX_INPUTS}, got {inputs_count}")
    total_outputs = spendable_outputs + len(burn_payload_lengths)
    if spendable_outputs < 0 or not (1 <= total_outputs <= MAX_TX_OUTPUTS):
        raise InputError(f"spend total outputs must be in 1..={MAX_TX_OUTPUTS}, got {total_outputs}")
    burn_bytes = 0
    for payload_len in burn_payload_lengths:
        if not (0 <= payload_len <= MAX_BURN_PAYLOAD):
            raise InputError(f"burn payload must be in 0..={MAX_BURN_PAYLOAD}, got {payload_len}")
        burn_bytes += 1 + 8 + compact_size_len(payload_len) + payload_len

    base_bytes = (
        1  # BaseTx tag 0x01 (Spend)
        + 4  # tx_version: u32le (== 1)
        + 8  # min_spend_height: u64le
        + compact_size_len(inputs_count)
        + TXIN_BYTES * inputs_count
        + compact_size_len(total_outputs)
        + SPENDABLE_OUT_BYTES * spendable_outputs
        + burn_bytes
    )
    witness_bytes = compact_size_len(inputs_count) + SINGLESIG_WITNESS_BYTES * inputs_count
    wire_bytes = base_bytes + witness_bytes
    weight = (
        wire_bytes
        + EXTRA_SIG_WEIGHT * inputs_count
        + S_OUT_WEIGHT * spendable_outputs
    )
    return wire_bytes, weight


def block_wire_and_weight(txs: list[tuple[int, int]]) -> tuple[int, int]:
    """Exact (wire_bytes, block_weight) of a Block given [(tx_wire_bytes, tx_weight), ...]."""
    tx_count = len(txs)
    if not (1 <= tx_count <= MAX_BLOCK_TXS):
        raise InputError(f"block tx_count must be in 1..={MAX_BLOCK_TXS}, got {tx_count}")
    framing = HEADER_BYTES + compact_size_len(tx_count)
    wire_bytes = framing + sum(w for w, _ in txs)
    weight = framing + sum(wt for _, wt in txs)
    return wire_bytes, weight


# ---------------------------------------------------------------------------
# Step 1: Block shapes and block/day/year packing
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BlockShapeMetrics:
    shape_id: str
    shape_label: str
    fullness_pct: int
    weight_budget: int
    spend_payments: int
    tx_count: int
    coinbase_outputs: int
    spend_outputs_breakdown: tuple[int, ...]
    signatures: int
    block_wire_bytes: int
    block_weight: int
    coins_created: int
    coins_spent: int
    net_new_coins: int


def pack_one_in_two_out_block(fullness_pct: int, miner_tag_bytes: int = 0) -> BlockShapeMetrics:
    """Pack a 1-output Coinbase + as many 1-in/2-Spendable-out Spends as fit in weight_budget."""
    weight_budget = (fullness_pct * W_MAX) // 100
    cb_wire, cb_weight = coinbase_wire_and_weight(1, miner_tag_bytes)
    sp_wire, sp_weight = spend_wire_and_weight(1, 2)

    if HEADER_BYTES + 1 + cb_weight > weight_budget:
        raise InputError(
            f"fullness {fullness_pct}% ({weight_budget} weight) cannot fit a 1-output coinbase"
        )

    # Upper bound ignoring compactSize growth, then refine down with exact compactSize(tx_count).
    approx_max = min(MAX_BLOCK_TXS - 1, (weight_budget - HEADER_BYTES - 1 - cb_weight) // sp_weight)
    best_p = 0
    for candidate in range(approx_max, -1, -1):
        tx_count = 1 + candidate
        total_weight = HEADER_BYTES + compact_size_len(tx_count) + cb_weight + candidate * sp_weight
        if total_weight <= weight_budget:
            best_p = candidate
            break

    tx_count = 1 + best_p
    framing = HEADER_BYTES + compact_size_len(tx_count)
    wire_bytes = framing + cb_wire + best_p * sp_wire
    weight = framing + cb_weight + best_p * sp_weight
    coins_created = 1 + 2 * best_p
    coins_spent = best_p
    return BlockShapeMetrics(
        shape_id="one_in_two_out",
        shape_label="1-in / 2-out standard payment (+ 1-out coinbase)",
        fullness_pct=fullness_pct,
        weight_budget=weight_budget,
        spend_payments=best_p,
        tx_count=tx_count,
        coinbase_outputs=1,
        spend_outputs_breakdown=(2,) * best_p,
        signatures=best_p,
        block_wire_bytes=wire_bytes,
        block_weight=weight,
        coins_created=coins_created,
        coins_spent=coins_spent,
        net_new_coins=coins_created - coins_spent,
    )


def pack_max_new_coins_block(
    fullness_pct: int,
    miner_tag_bytes: int = 0,
    *,
    coinbase_fanout: bool = True,
) -> BlockShapeMetrics:
    """Pack the block shape that creates the most Spendable outputs (wave2 §4.5 W-3 at 100%).

    When `coinbase_fanout=True` (the §4.5 W-3 rule), Coinbase itself may carry up to 1,024
    Spendable outputs with zero input signature cost, followed by 1-input Spend transactions
    each carrying up to 1,024 Spendable outputs. Setting `coinbase_fanout=False` keeps a
    1-output Coinbase and fans out strictly via 1-input Spend transactions.
    """
    weight_budget = (fullness_pct * W_MAX) // 100
    max_cb_outs = MAX_TX_OUTPUTS if coinbase_fanout else 1
    min_spend_wire, min_spend_weight = spend_wire_and_weight(1, 1)
    full_spend_wire, full_spend_weight = spend_wire_and_weight(1, MAX_TX_OUTPUTS)

    best: BlockShapeMetrics | None = None

    # Case A: 0 Spend transactions (Coinbase only).
    lo, hi = 0, max_cb_outs
    best_cb_only = -1
    while lo <= hi:
        mid = (lo + hi) // 2
        _, cb_wt = coinbase_wire_and_weight(mid, miner_tag_bytes)
        if HEADER_BYTES + 1 + cb_wt <= weight_budget:
            best_cb_only = mid
            lo = mid + 1
        else:
            hi = mid - 1

    if best_cb_only >= 0:
        cb_wire, cb_wt = coinbase_wire_and_weight(best_cb_only, miner_tag_bytes)
        best = BlockShapeMetrics(
            shape_id="max_new_coins" if coinbase_fanout else "spend_only_fanout",
            shape_label=(
                "Max new coins (W-3 fan-out: <=1,024 outs/tx)"
                if coinbase_fanout
                else "Spend-only fan-out (1-out coinbase + 1-in/<=1,024-out spends)"
            ),
            fullness_pct=fullness_pct,
            weight_budget=weight_budget,
            spend_payments=0,
            tx_count=1,
            coinbase_outputs=best_cb_only,
            spend_outputs_breakdown=(),
            signatures=0,
            block_wire_bytes=HEADER_BYTES + 1 + cb_wire,
            block_weight=HEADER_BYTES + 1 + cb_wt,
            coins_created=best_cb_only,
            coins_spent=0,
            net_new_coins=best_cb_only,
        )

    # Case B: s >= 1 Spend transactions (Coinbase maxed at max_cb_outs, s-1 full Spends, 1 tail Spend).
    cb_full_wire, cb_full_wt = coinbase_wire_and_weight(max_cb_outs, miner_tag_bytes)
    max_possible_spends = min(
        MAX_BLOCK_TXS - 1,
        max(0, (weight_budget - HEADER_BYTES - 1 - cb_full_wt) // min_spend_weight),
    )
    for s in range(1, max_possible_spends + 1):
        tx_count = 1 + s
        framing = HEADER_BYTES + compact_size_len(tx_count)
        prefix_weight = framing + cb_full_wt + (s - 1) * full_spend_weight
        remaining = weight_budget - prefix_weight
        if remaining < min_spend_weight:
            break

        # Binary search exact output count in 1..=1024 for the s-th 1-input Spend.
        lo, hi = 1, MAX_TX_OUTPUTS
        tail_outs = 0
        while lo <= hi:
            mid = (lo + hi) // 2
            _, sp_wt = spend_wire_and_weight(1, mid)
            if sp_wt <= remaining:
                tail_outs = mid
                lo = mid + 1
            else:
                hi = mid - 1

        if tail_outs >= 1:
            tail_wire, tail_wt = spend_wire_and_weight(1, tail_outs)
            wire_bytes = framing + cb_full_wire + (s - 1) * full_spend_wire + tail_wire
            weight = prefix_weight + tail_wt
            created = max_cb_outs + (s - 1) * MAX_TX_OUTPUTS + tail_outs
            spent = s
            net_new = created - spent
            candidate = BlockShapeMetrics(
                shape_id="max_new_coins" if coinbase_fanout else "spend_only_fanout",
                shape_label=(
                    "Max new coins (W-3 fan-out: <=1,024 outs/tx)"
                    if coinbase_fanout
                    else "Spend-only fan-out (1-out coinbase + 1-in/<=1,024-out spends)"
                ),
                fullness_pct=fullness_pct,
                weight_budget=weight_budget,
                spend_payments=s,
                tx_count=tx_count,
                coinbase_outputs=max_cb_outs,
                spend_outputs_breakdown=(MAX_TX_OUTPUTS,) * (s - 1) + (tail_outs,),
                signatures=s,
                block_wire_bytes=wire_bytes,
                block_weight=weight,
                coins_created=created,
                coins_spent=spent,
                net_new_coins=net_new,
            )
            if best is None or (candidate.net_new_coins, candidate.coins_created) > (
                best.net_new_coins,
                best.coins_created,
            ):
                best = candidate

    if best is None:
        raise InputError(f"fullness {fullness_pct}% ({weight_budget} weight) cannot fit any block")
    return best


def compute_rate_row(block: BlockShapeMetrics) -> dict[str, Any]:
    """Scale per-block exact counts to per-day (720 blocks) and per-year (262,980 blocks)."""
    return {
        "shape_id": block.shape_id,
        "shape_label": block.shape_label,
        "fullness_pct": block.fullness_pct,
        "fullness_source": "assumed",
        "weight_budget": block.weight_budget,
        "per_block": {
            "source": "computed",
            "spend_payments": block.spend_payments,
            "tx_count": block.tx_count,
            "coinbase_outputs": block.coinbase_outputs,
            "spend_outputs_breakdown": list(block.spend_outputs_breakdown),
            "signatures": block.signatures,
            "block_wire_bytes": block.block_wire_bytes,
            "block_weight": block.block_weight,
            "coins_created": block.coins_created,
            "coins_spent": block.coins_spent,
            "net_new_coins": block.net_new_coins,
        },
        "per_day": {
            "source": "computed",
            "blocks": BLOCKS_PER_DAY,
            "spend_payments": BLOCKS_PER_DAY * block.spend_payments,
            "tx_count": BLOCKS_PER_DAY * block.tx_count,
            "signatures": BLOCKS_PER_DAY * block.signatures,
            "block_wire_bytes": BLOCKS_PER_DAY * block.block_wire_bytes,
            "coins_created": BLOCKS_PER_DAY * block.coins_created,
            "coins_spent": BLOCKS_PER_DAY * block.coins_spent,
            "net_new_coins": BLOCKS_PER_DAY * block.net_new_coins,
        },
        "per_year": {
            "source": "computed",
            "blocks": BLOCKS_PER_YEAR,
            "spend_payments": BLOCKS_PER_YEAR * block.spend_payments,
            "tx_count": BLOCKS_PER_YEAR * block.tx_count,
            "signatures": BLOCKS_PER_YEAR * block.signatures,
            "block_wire_bytes": BLOCKS_PER_YEAR * block.block_wire_bytes,
            "coins_created": BLOCKS_PER_YEAR * block.coins_created,
            "coins_spent": BLOCKS_PER_YEAR * block.coins_spent,
            "net_new_coins": BLOCKS_PER_YEAR * block.net_new_coins,
        },
    }


# ---------------------------------------------------------------------------
# Step 2: Archive, Coin Index, and Undo Data after 1, 5, and 10 years
# ---------------------------------------------------------------------------

def compute_archive_segments_and_bytes(
    post_genesis_blocks: int,
    block_wire_bytes: int,
    *,
    genesis_wire_bytes: int = 157,
    segment_limit_bytes: int = DEFAULT_SEGMENT_BYTES,
) -> tuple[int, int]:
    """Exact (segment_count, total_archive_file_bytes) matching crates/node/src/archive.rs."""
    if post_genesis_blocks < 0:
        raise InputError("post_genesis_blocks must be >= 0")
    if block_wire_bytes < 1 or block_wire_bytes > B_MAX:
        raise InputError(f"block_wire_bytes out of 1..={B_MAX}: {block_wire_bytes}")
    if genesis_wire_bytes < 1 or genesis_wire_bytes > B_MAX:
        raise InputError(f"genesis_wire_bytes out of 1..={B_MAX}: {genesis_wire_bytes}")

    limit = min(segment_limit_bytes, MAX_SEGMENT_U32_BYTES)
    if limit <= ARCHIVE_SEGMENT_HEADER_BYTES:
        raise InputError(f"segment_limit_bytes must exceed {ARCHIVE_SEGMENT_HEADER_BYTES}")

    genesis_record = genesis_wire_bytes + ARCHIVE_RECORD_OVERHEAD_BYTES
    record_bytes = block_wire_bytes + ARCHIVE_RECORD_OVERHEAD_BYTES

    if post_genesis_blocks == 0:
        segments = 1
    else:
        offset_after_genesis = ARCHIVE_SEGMENT_HEADER_BYTES + genesis_record
        if offset_after_genesis + record_bytes <= limit:
            seg0_extra = (limit - offset_after_genesis) // record_bytes
        else:
            seg0_extra = 0

        if post_genesis_blocks <= seg0_extra:
            segments = 1
        else:
            remaining = post_genesis_blocks - seg0_extra
            # archive.rs line 221: `is_first` allows at least 1 record per fresh segment.
            per_fresh_seg = max(1, (limit - ARCHIVE_SEGMENT_HEADER_BYTES) // record_bytes)
            segments = 1 + (remaining + per_fresh_seg - 1) // per_fresh_seg

    total_bytes = (
        segments * ARCHIVE_SEGMENT_HEADER_BYTES
        + genesis_record
        + post_genesis_blocks * record_bytes
    )
    return segments, total_bytes


def compute_storage_horizon(
    block: BlockShapeMetrics,
    years: int,
    *,
    coin_bytes: int,
    coin_bytes_source: str,
    genesis_tag_bytes: int,
    redb_compacted_factor: Fraction,
    redb_uncompacted_factor: Fraction,
    redb_factor_source: str,
) -> dict[str, Any]:
    """Exact storage breakdown after `years` nominal Julian years (h = 0..=N)."""
    post_genesis_blocks = years * BLOCKS_PER_YEAR
    archived_blocks_total = 1 + post_genesis_blocks  # includes genesis at h = 0
    genesis_wire_bytes, _ = coinbase_wire_and_weight(0, genesis_tag_bytes)
    genesis_block_wire = HEADER_BYTES + 1 + genesis_wire_bytes

    raw_block_wire_bytes = genesis_block_wire + post_genesis_blocks * block.block_wire_bytes
    segments, archive_file_bytes = compute_archive_segments_and_bytes(
        post_genesis_blocks,
        block.block_wire_bytes,
        genesis_wire_bytes=genesis_block_wire,
    )

    # Live UTXO set (COINS table): genesis has 0 outputs (wave2 §3.1).
    unspent_coins = post_genesis_blocks * block.net_new_coins
    per_coin_record_bytes = REDB_OUTPOINT_BYTES + coin_bytes  # 36 + 41 = 77 B default
    coin_index_raw_bytes = unspent_coins * per_coin_record_bytes

    # Active-chain rollback log (UNDO table, assuming 0 intra-block spends):
    # Genesis h=0 has 0 changed coins (0B value + 12B key).
    undo_value_per_block = (
        REDB_UNDO_CREATED_BYTES * block.coins_created
        + (REDB_UNDO_SPENT_FIXED_BYTES + coin_bytes) * block.coins_spent
    )
    undo_value_raw_bytes = post_genesis_blocks * undo_value_per_block
    undo_keys_raw_bytes = archived_blocks_total * REDB_POSITION_KEY_BYTES
    undo_total_raw_bytes = undo_value_raw_bytes + undo_keys_raw_bytes

    # BLOCKS, NUMBERS, ACTIVE and STATE tables in index.redb:
    blocks_table_raw_bytes = archived_blocks_total * REDB_BLOCK_ROW_BYTES
    state_table_raw_bytes = REDB_STATE_ROW_BYTES

    # storage_bench.rs `data` definition (coins + undo values + blocks) and full logical total:
    storage_bench_raw_data_bytes = (
        coin_index_raw_bytes + undo_value_raw_bytes + blocks_table_raw_bytes
    )
    index_total_raw_bytes = (
        coin_index_raw_bytes + undo_total_raw_bytes + blocks_table_raw_bytes + state_table_raw_bytes
    )

    # Estimated on-disk redb bytes applying storage_bench.rs B-tree amplification factors:
    coin_index_redb_compacted_bytes = ceil_mul_fraction(coin_index_raw_bytes, redb_compacted_factor)
    coin_index_redb_uncompacted_bytes = ceil_mul_fraction(
        coin_index_raw_bytes, redb_uncompacted_factor
    )
    undo_redb_compacted_bytes = ceil_mul_fraction(undo_total_raw_bytes, redb_compacted_factor)
    undo_redb_uncompacted_bytes = ceil_mul_fraction(undo_total_raw_bytes, redb_uncompacted_factor)
    index_redb_compacted_bytes = ceil_mul_fraction(index_total_raw_bytes, redb_compacted_factor)
    index_redb_uncompacted_bytes = ceil_mul_fraction(index_total_raw_bytes, redb_uncompacted_factor)

    return {
        "shape_id": block.shape_id,
        "fullness_pct": block.fullness_pct,
        "years": years,
        "post_genesis_blocks": post_genesis_blocks,
        "total_blocks_with_genesis": archived_blocks_total,
        "block_files": {
            "raw_wire_bytes": raw_block_wire_bytes,
            "raw_wire_source": "computed",
            "archive_file_bytes": archive_file_bytes,
            "archive_framing_bytes": archive_file_bytes - raw_block_wire_bytes,
            "segment_files_128mib": segments,
            "archive_source": "computed",
        },
        "coin_index": {
            "unspent_coins": unspent_coins,
            "bytes_per_coin_record": per_coin_record_bytes,
            "coin_value_bytes": coin_bytes,
            "coin_value_bytes_source": coin_bytes_source,
            "raw_record_bytes": coin_index_raw_bytes,
            "raw_source": "computed",
            "redb_compacted_est_bytes": coin_index_redb_compacted_bytes,
            "redb_uncompacted_est_bytes": coin_index_redb_uncompacted_bytes,
            "redb_est_source": redb_factor_source,
        },
        "undo_data": {
            "assumption": "active-chain undo retained from genesis (crates/node/src/chain.rs), 0 intra-block spends",
            "undo_value_bytes_per_block": undo_value_per_block,
            "raw_value_bytes": undo_value_raw_bytes,
            "raw_key_bytes": undo_keys_raw_bytes,
            "raw_total_bytes": undo_total_raw_bytes,
            "raw_source": "computed",
            "redb_compacted_est_bytes": undo_redb_compacted_bytes,
            "redb_uncompacted_est_bytes": undo_redb_uncompacted_bytes,
            "redb_est_source": redb_factor_source,
        },
        "other_index_tables": {
            "blocks_table_raw_bytes": blocks_table_raw_bytes,
            "state_table_raw_bytes": state_table_raw_bytes,
            "source": "computed",
        },
        "index_redb_total": {
            "storage_bench_data_raw_bytes": storage_bench_raw_data_bytes,
            "raw_total_bytes": index_total_raw_bytes,
            "raw_source": "computed",
            "redb_compacted_est_bytes": index_redb_compacted_bytes,
            "redb_uncompacted_est_bytes": index_redb_uncompacted_bytes,
            "redb_est_source": redb_factor_source,
        },
        "total_node_disk": {
            "compacted_est_bytes": archive_file_bytes + index_redb_compacted_bytes,
            "uncompacted_est_bytes": archive_file_bytes + index_redb_uncompacted_bytes,
            "source": redb_factor_source,
        },
    }


# ---------------------------------------------------------------------------
# Step 3: Initial sync download time & signature verification time
# ---------------------------------------------------------------------------

def compute_sync_horizon(
    block: BlockShapeMetrics,
    years: int,
    *,
    bandwidths_mbps: tuple[int, ...],
    checks_per_sec: Fraction,
    checks_per_sec_label: str,
    checks_per_sec_source: str,
    genesis_tag_bytes: int,
) -> dict[str, Any]:
    """Exact download times at given Mbit/s goodputs and signature check time."""
    post_genesis_blocks = years * BLOCKS_PER_YEAR
    genesis_wire_bytes, _ = coinbase_wire_and_weight(0, genesis_tag_bytes)
    genesis_block_wire = HEADER_BYTES + 1 + genesis_wire_bytes

    sync_wire_bytes = genesis_block_wire + post_genesis_blocks * block.block_wire_bytes
    headers_first_bytes = (1 + post_genesis_blocks) * HEADER_BYTES
    total_bits = sync_wire_bytes * 8

    downloads: list[dict[str, Any]] = []
    for mbps in bandwidths_mbps:
        bps = mbps * 1_000_000
        secs = Fraction(total_bits, bps)
        downloads.append(
            {
                "bandwidth_mbps": mbps,
                "bandwidth_source": "assumed",
                "seconds_exact_num": secs.numerator,
                "seconds_exact_den": secs.denominator,
                "seconds": format_fraction_fixed(secs, 2),
                "human": format_duration_exact(secs),
            }
        )

    total_signatures = post_genesis_blocks * block.signatures
    sig_secs = Fraction(total_signatures, 1) / checks_per_sec

    return {
        "shape_id": block.shape_id,
        "fullness_pct": block.fullness_pct,
        "years": years,
        "post_genesis_blocks": post_genesis_blocks,
        "sync_wire_bytes": sync_wire_bytes,
        "headers_first_precheck_bytes": headers_first_bytes,
        "sync_bytes_source": "computed",
        "downloads": downloads,
        "signature_verification": {
            "total_signatures": total_signatures,
            "total_signatures_source": "computed",
            "checks_per_sec": checks_per_sec_label,
            "checks_per_sec_source": checks_per_sec_source,
            "seconds_exact_num": sig_secs.numerator,
            "seconds_exact_den": sig_secs.denominator,
            "seconds": format_fraction_fixed(sig_secs, 2),
            "human": format_duration_exact(sig_secs),
        },
    }


# ---------------------------------------------------------------------------
# Step 4: Monthly P2P traffic with 8 and 32 peers
# ---------------------------------------------------------------------------

def compact_block_sketch_bytes(block: BlockShapeMetrics, miner_tag_bytes: int = 0) -> int:
    """Exact byte length of a BIP-152-style wtxid compact-block message for `block`."""
    cb_wire, _ = coinbase_wire_and_weight(block.coinbase_outputs, miner_tag_bytes)
    prefilled_bytes = compact_size_len(1) + P2P_CMPCT_PREFILLED_INDEX_BYTES + cb_wire
    short_ids_bytes = (
        compact_size_len(block.spend_payments)
        + block.spend_payments * P2P_CMPCT_SHORT_ID_BYTES
    )
    payload = HEADER_BYTES + P2P_CMPCT_NONCE_BYTES + prefilled_bytes + short_ids_bytes
    return P2P_MSG_HEADER_BYTES + payload


def compute_monthly_traffic(
    block: BlockShapeMetrics,
    peers: int,
    *,
    miner_tag_bytes: int = 0,
    mempool_overlap_pct: int = DEFAULT_MEMPOOL_OVERLAP_PCT,
    outbound_degree: int = DEFAULT_OUTBOUND_DEGREE,
) -> dict[str, Any]:
    """Compute exact integer monthly download, upload, and total bytes for `peers` connections.

    Relay assumptions (all [assumed] and explicitly reported):
    1. Month length: 1/12 nominal Julian year = 21,915 blocks (30.4375 days).
    2. Mempool transaction gossip (wtxid-keyed inv/getdata/tx):
       - Every confirmed Spend transaction in the month is relayed across the mempool once.
       - On each of the `peers` connections, one 61 B `inv(wtxid)` is exchanged per Spend tx:
         1 inbound from the first announcing peer, floor((peers - 1) / 2) inbound from peers
         whose announcement crosses in flight, and ceil((peers - 1) / 2) outbound from us.
       - Our node downloads each Spend tx once (`61 B` getdata sent + `24 B + tx_bytes` received).
       - Flow conservation: in a network with outbound degree `D` (default 8), each bidirectional
         peer link requests full txs from us with probability `1 / D`, so across `peers` links we
         serve `ceil(monthly_spends * peers / D)` full tx uploads (`61 B` getdata rx + `24 B + tx_bytes` tx).
         At `peers = 8, D = 8` this is exactly 1x upload/download symmetry; at `peers = 32, D = 8`
         (8 outbound + 24 inbound) this is 4x upload.
    3. Block relay (wtxid compact blocks, BIP-152 style, mempool overlap = `mempool_overlap_pct`%):
       - When a block is found, 1 peer delivers the compact block sketch to us (144 B header +
         8 B SipHash nonce + prefilled coinbase + 6 B short wtxid per Spend + 24 B P2P header),
         and the remaining `peers - 1` peers exchange 169 B header announcements (split half rx / half tx).
       - `100 - mempool_overlap_pct`% of Spend transactions miss the compact-block cache (due to
         mempool churn/propagation skew) and are fetched via `getblocktxn` / `blocktxn`.
       - Likewise, `ceil(BLOCKS_PER_MONTH * peers / D)` compact-block sketches (and corresponding
         `blocktxn` miss responses) are served by us to peers.
    4. Keepalive: 1 `ping` (32 B) + 1 `pong` (32 B) each way per block interval (120 s) on every peer link.
    5. Steady-state peer gossip only: excludes serving multi-terabyte historical archives to new IBD peers.
    """
    if peers < 1:
        raise InputError(f"peers must be >= 1, got {peers}")
    if not (0 <= mempool_overlap_pct <= 100):
        raise InputError(f"mempool_overlap_pct must be in 0..=100, got {mempool_overlap_pct}")
    if outbound_degree < 1:
        raise InputError(f"outbound_degree must be >= 1, got {outbound_degree}")

    cb_wire, _ = coinbase_wire_and_weight(block.coinbase_outputs, miner_tag_bytes)
    framing = HEADER_BYTES + compact_size_len(block.tx_count)
    total_spend_wire_per_block = block.block_wire_bytes - framing - cb_wire

    monthly_blocks = BLOCKS_PER_MONTH
    monthly_spends = monthly_blocks * block.spend_payments
    monthly_spend_wire_bytes = monthly_blocks * total_spend_wire_per_block

    # Mempool inv distribution across `peers` links per Spend transaction:
    other_peers = peers - 1
    in_flight_rx_peers = other_peers // 2
    announce_tx_peers = other_peers - in_flight_rx_peers  # ceil((peers - 1) / 2)

    mempool_inv_rx_bytes = monthly_spends * (1 + in_flight_rx_peers) * P2P_SINGLE_INV_MSG_BYTES
    mempool_inv_tx_bytes = monthly_spends * announce_tx_peers * P2P_SINGLE_INV_MSG_BYTES

    # Full transaction downloads (1 copy per Spend tx):
    mempool_getdata_tx_bytes = monthly_spends * P2P_SINGLE_INV_MSG_BYTES
    mempool_tx_rx_bytes = monthly_spends * P2P_MSG_HEADER_BYTES + monthly_spend_wire_bytes

    # Full transaction uploads served to peers (peers / outbound_degree flow share):
    served_tx_copies_num = peers
    served_tx_copies_den = outbound_degree
    served_spends = (monthly_spends * served_tx_copies_num + served_tx_copies_den - 1) // served_tx_copies_den
    served_spend_wire_bytes = (
        monthly_spend_wire_bytes * served_tx_copies_num + served_tx_copies_den - 1
    ) // served_tx_copies_den
    mempool_getdata_rx_bytes = served_spends * P2P_SINGLE_INV_MSG_BYTES
    mempool_tx_tx_bytes = served_spends * P2P_MSG_HEADER_BYTES + served_spend_wire_bytes

    # Compact block sketches & header announcements:
    sketch_msg_bytes = compact_block_sketch_bytes(block, miner_tag_bytes)
    cmpct_rx_bytes = monthly_blocks * sketch_msg_bytes
    hdr_rx_bytes = monthly_blocks * in_flight_rx_peers * P2P_HEADER_ANNOUNCE_MSG_BYTES
    hdr_tx_bytes = monthly_blocks * announce_tx_peers * P2P_HEADER_ANNOUNCE_MSG_BYTES

    served_sketches = (monthly_blocks * served_tx_copies_num + served_tx_copies_den - 1) // served_tx_copies_den
    cmpct_tx_bytes = served_sketches * sketch_msg_bytes

    # Compact-block missing transactions (`100 - mempool_overlap_pct`%):
    miss_pct = 100 - mempool_overlap_pct
    missed_spends_rx = (monthly_spends * miss_pct + 99) // 100
    missed_wire_rx = (monthly_spend_wire_bytes * miss_pct + 99) // 100
    blocks_with_misses_rx = monthly_blocks if missed_spends_rx >= monthly_blocks else missed_spends_rx
    getblocktxn_tx_bytes = blocks_with_misses_rx * (P2P_MSG_HEADER_BYTES + 32 + 3) + missed_spends_rx * 2
    blocktxn_rx_bytes = blocks_with_misses_rx * (P2P_MSG_HEADER_BYTES + 32 + 3) + missed_wire_rx

    missed_spends_tx = (served_spends * miss_pct + 99) // 100
    missed_wire_tx = (served_spend_wire_bytes * miss_pct + 99) // 100
    blocks_with_misses_tx = served_sketches if missed_spends_tx >= served_sketches else missed_spends_tx
    getblocktxn_rx_bytes = blocks_with_misses_tx * (P2P_MSG_HEADER_BYTES + 32 + 3) + missed_spends_tx * 2
    blocktxn_tx_bytes = blocks_with_misses_tx * (P2P_MSG_HEADER_BYTES + 32 + 3) + missed_wire_tx

    # Ping/pong keepalive (1 ping + 1 pong initiated each way per 120s block interval per peer):
    keepalive_rx_bytes = monthly_blocks * peers * (2 * P2P_PING_PONG_MSG_BYTES)
    keepalive_tx_bytes = monthly_blocks * peers * (2 * P2P_PING_PONG_MSG_BYTES)

    download_bytes = (
        mempool_inv_rx_bytes
        + mempool_tx_rx_bytes
        + mempool_getdata_rx_bytes
        + cmpct_rx_bytes
        + hdr_rx_bytes
        + blocktxn_rx_bytes
        + getblocktxn_rx_bytes
        + keepalive_rx_bytes
    )
    upload_bytes = (
        mempool_inv_tx_bytes
        + mempool_getdata_tx_bytes
        + mempool_tx_tx_bytes
        + cmpct_tx_bytes
        + hdr_tx_bytes
        + getblocktxn_tx_bytes
        + blocktxn_tx_bytes
        + keepalive_tx_bytes
    )
    total_bytes = download_bytes + upload_bytes
    month_seconds = monthly_blocks * BLOCK_INTERVAL_SECS
    avg_kbps = Fraction(total_bytes * 8, month_seconds * 1_000)

    return {
        "shape_id": block.shape_id,
        "fullness_pct": block.fullness_pct,
        "peers": peers,
        "peers_source": "assumed",
        "monthly_blocks": monthly_blocks,
        "compact_sketch_bytes": sketch_msg_bytes,
        "mempool_overlap_pct": mempool_overlap_pct,
        "outbound_degree": outbound_degree,
        "download_bytes": download_bytes,
        "upload_bytes": upload_bytes,
        "total_bytes": total_bytes,
        "average_total_kbps": format_fraction_fixed(avg_kbps, 1),
        "breakdown_bytes": {
            "mempool_tx_download": mempool_tx_rx_bytes,
            "mempool_tx_upload": mempool_tx_tx_bytes,
            "mempool_inv_getdata_download": mempool_inv_rx_bytes + mempool_getdata_rx_bytes,
            "mempool_inv_getdata_upload": mempool_inv_tx_bytes + mempool_getdata_tx_bytes,
            "compact_block_and_headers_download": cmpct_rx_bytes + hdr_rx_bytes,
            "compact_block_and_headers_upload": cmpct_tx_bytes + hdr_tx_bytes,
            "compact_miss_recovery_download": blocktxn_rx_bytes + getblocktxn_rx_bytes,
            "compact_miss_recovery_upload": blocktxn_tx_bytes + getblocktxn_tx_bytes,
            "keepalive_download": keepalive_rx_bytes,
            "keepalive_upload": keepalive_tx_bytes,
        },
        "source": "computed_from_assumptions",
    }


# ---------------------------------------------------------------------------
# Configuration & full report assembly
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CalcConfig:
    fullness_pcts: tuple[int, ...] = DEFAULT_FULLNESS_PCTS
    years: tuple[int, ...] = DEFAULT_YEARS
    bandwidths_mbps: tuple[int, ...] = DEFAULT_BANDWIDTHS_MBPS
    peers: tuple[int, ...] = DEFAULT_PEERS
    checks_per_sec: Fraction = Fraction(DEFAULT_CHECKS_PER_SEC, 1)
    checks_per_sec_label: str = str(DEFAULT_CHECKS_PER_SEC)
    checks_per_sec_is_default: bool = True
    coin_bytes: int = DEFAULT_COIN_BYTES
    coin_bytes_is_default: bool = True
    coinbase_tag_bytes: int = DEFAULT_COINBASE_TAG_BYTES
    genesis_tag_bytes: int = DEFAULT_GENESIS_TAG_BYTES
    redb_compacted_factor: Fraction = Fraction(DEFAULT_REDB_COMPACTED_FACTOR_STR)
    redb_compacted_label: str = DEFAULT_REDB_COMPACTED_FACTOR_STR
    redb_uncompacted_factor: Fraction = Fraction(DEFAULT_REDB_UNCOMPACTED_FACTOR_STR)
    redb_uncompacted_label: str = DEFAULT_REDB_UNCOMPACTED_FACTOR_STR
    redb_factors_are_default: bool = True
    mempool_overlap_pct: int = DEFAULT_MEMPOOL_OVERLAP_PCT
    outbound_degree: int = DEFAULT_OUTBOUND_DEGREE
    json_output: bool = False


ALLOWED_CONFIG_KEYS = frozenset(
    {
        "fullness_pcts",
        "years",
        "bandwidths_mbps",
        "peers",
        "checks_per_sec",
        "coin_bytes",
        "coinbase_tag_bytes",
        "genesis_tag_bytes",
        "redb_compacted_factor",
        "redb_uncompacted_factor",
        "mempool_overlap_pct",
        "outbound_degree",
    }
)


def parse_cli_and_config(argv: list[str]) -> CalcConfig | None:
    """Parse CLI arguments and optional untrusted JSON config file. Returns None on --help."""
    fullness_pcts = DEFAULT_FULLNESS_PCTS
    years = DEFAULT_YEARS
    bandwidths_mbps = DEFAULT_BANDWIDTHS_MBPS
    peers = DEFAULT_PEERS
    checks_per_sec = Fraction(DEFAULT_CHECKS_PER_SEC, 1)
    checks_per_sec_label = str(DEFAULT_CHECKS_PER_SEC)
    checks_per_sec_is_default = True
    coin_bytes = DEFAULT_COIN_BYTES
    coin_bytes_is_default = True
    coinbase_tag_bytes = DEFAULT_COINBASE_TAG_BYTES
    genesis_tag_bytes = DEFAULT_GENESIS_TAG_BYTES
    redb_compacted_factor = Fraction(DEFAULT_REDB_COMPACTED_FACTOR_STR)
    redb_compacted_label = DEFAULT_REDB_COMPACTED_FACTOR_STR
    redb_uncompacted_factor = Fraction(DEFAULT_REDB_UNCOMPACTED_FACTOR_STR)
    redb_uncompacted_label = DEFAULT_REDB_UNCOMPACTED_FACTOR_STR
    redb_factors_are_default = True
    mempool_overlap_pct = DEFAULT_MEMPOOL_OVERLAP_PCT
    outbound_degree = DEFAULT_OUTBOUND_DEGREE
    json_output = False

    # First pass: check --help or --config so CLI flags override --config values cleanly.
    i = 0
    config_path: str | None = None
    while i < len(argv):
        arg = argv[i]
        if arg in ("-h", "--help"):
            print_usage()
            return None
        if arg == "--config":
            if config_path is not None:
                raise InputError("--config may only be specified once")
            if i + 1 >= len(argv):
                raise InputError("--config requires a file path")
            config_path = argv[i + 1]
            i += 2
            continue
        if arg.startswith("--config="):
            if config_path is not None:
                raise InputError("--config may only be specified once")
            config_path = arg.split("=", 1)[1]
            i += 1
            continue
        i += 1

    if config_path is not None:
        cfg = read_untrusted_json_file(config_path)
        unknown = sorted(set(cfg.keys()) - ALLOWED_CONFIG_KEYS)
        if unknown:
            raise InputError(f"unknown key(s) in config file: {', '.join(unknown)}")
        if "fullness_pcts" in cfg:
            fullness_pcts = parse_int_list(cfg["fullness_pcts"], "fullness_pcts", minimum=1, maximum=100)
        if "years" in cfg:
            years = parse_int_list(cfg["years"], "years", minimum=1, maximum=1_000)
        if "bandwidths_mbps" in cfg:
            bandwidths_mbps = parse_int_list(
                cfg["bandwidths_mbps"], "bandwidths_mbps", minimum=1, maximum=10_000_000
            )
        if "peers" in cfg:
            peers = parse_int_list(cfg["peers"], "peers", minimum=1, maximum=10_000)
        if "checks_per_sec" in cfg:
            checks_per_sec, checks_per_sec_label = parse_positive_rational(
                cfg["checks_per_sec"], "checks_per_sec"
            )
            checks_per_sec_is_default = False
        if "coin_bytes" in cfg:
            coin_bytes = parse_strict_int(cfg["coin_bytes"], "coin_bytes", minimum=1, maximum=1_024)
            coin_bytes_is_default = (coin_bytes == DEFAULT_COIN_BYTES)
        if "coinbase_tag_bytes" in cfg:
            coinbase_tag_bytes = parse_strict_int(
                cfg["coinbase_tag_bytes"], "coinbase_tag_bytes", minimum=0, maximum=MAX_MINER_TAG
            )
        if "genesis_tag_bytes" in cfg:
            genesis_tag_bytes = parse_strict_int(
                cfg["genesis_tag_bytes"], "genesis_tag_bytes", minimum=0, maximum=MAX_MINER_TAG
            )
        if "redb_compacted_factor" in cfg:
            redb_compacted_factor, redb_compacted_label = parse_positive_rational(
                cfg["redb_compacted_factor"],
                "redb_compacted_factor",
                min_value=Fraction(1, 1),
                max_value=Fraction(100, 1),
            )
            redb_factors_are_default = False
        if "redb_uncompacted_factor" in cfg:
            redb_uncompacted_factor, redb_uncompacted_label = parse_positive_rational(
                cfg["redb_uncompacted_factor"],
                "redb_uncompacted_factor",
                min_value=Fraction(1, 1),
                max_value=Fraction(100, 1),
            )
            redb_factors_are_default = False
        if "mempool_overlap_pct" in cfg:
            mempool_overlap_pct = parse_strict_int(
                cfg["mempool_overlap_pct"], "mempool_overlap_pct", minimum=0, maximum=100
            )
        if "outbound_degree" in cfg:
            outbound_degree = parse_strict_int(
                cfg["outbound_degree"], "outbound_degree", minimum=1, maximum=1_000
            )

    def consume_multi_values(start_idx: int, flag: str) -> tuple[list[str], int]:
        vals: list[str] = []
        j = start_idx
        while j < len(argv) and not is_option_like(argv[j]):
            vals.extend(split_csv_token(argv[j], flag))
            j += 1
        if not vals:
            raise InputError(f"{flag} requires at least one integer value")
        return vals, j

    def consume_single_value(idx: int, flag: str) -> tuple[str, int]:
        if "=" in flag:
            _, val = flag.split("=", 1)
            return val, idx + 1
        if idx + 1 >= len(argv):
            raise InputError(f"{flag} requires a value")
        return argv[idx + 1], idx + 2

    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--json":
            json_output = True
            i += 1
        elif arg == "--config":
            i += 2
        elif arg.startswith("--config="):
            i += 1
        elif arg == "--fullness":
            vals, i = consume_multi_values(i + 1, "--fullness")
            fullness_pcts = parse_int_list(vals, "--fullness", minimum=1, maximum=100)
        elif arg.startswith("--fullness="):
            vals = split_csv_token(arg.split("=", 1)[1], "--fullness")
            fullness_pcts = parse_int_list(vals, "--fullness", minimum=1, maximum=100)
            i += 1
        elif arg == "--years":
            vals, i = consume_multi_values(i + 1, "--years")
            years = parse_int_list(vals, "--years", minimum=1, maximum=1_000)
        elif arg.startswith("--years="):
            vals = split_csv_token(arg.split("=", 1)[1], "--years")
            years = parse_int_list(vals, "--years", minimum=1, maximum=1_000)
            i += 1
        elif arg == "--bandwidths":
            vals, i = consume_multi_values(i + 1, "--bandwidths")
            bandwidths_mbps = parse_int_list(vals, "--bandwidths", minimum=1, maximum=10_000_000)
        elif arg.startswith("--bandwidths="):
            vals = split_csv_token(arg.split("=", 1)[1], "--bandwidths")
            bandwidths_mbps = parse_int_list(vals, "--bandwidths", minimum=1, maximum=10_000_000)
            i += 1
        elif arg == "--peers":
            vals, i = consume_multi_values(i + 1, "--peers")
            peers = parse_int_list(vals, "--peers", minimum=1, maximum=10_000)
        elif arg.startswith("--peers="):
            vals = split_csv_token(arg.split("=", 1)[1], "--peers")
            peers = parse_int_list(vals, "--peers", minimum=1, maximum=10_000)
            i += 1
        elif arg == "--checks-per-sec" or arg.startswith("--checks-per-sec="):
            val, i = consume_single_value(i, arg)
            checks_per_sec, checks_per_sec_label = parse_positive_rational(val, "--checks-per-sec")
            checks_per_sec_is_default = False
        elif arg == "--coin-bytes" or arg.startswith("--coin-bytes="):
            val, i = consume_single_value(i, arg)
            coin_bytes = parse_strict_int(val, "--coin-bytes", minimum=1, maximum=1_024)
            coin_bytes_is_default = (coin_bytes == DEFAULT_COIN_BYTES)
        elif arg == "--coinbase-tag-bytes" or arg.startswith("--coinbase-tag-bytes="):
            val, i = consume_single_value(i, arg)
            coinbase_tag_bytes = parse_strict_int(
                val, "--coinbase-tag-bytes", minimum=0, maximum=MAX_MINER_TAG
            )
        elif arg == "--genesis-tag-bytes" or arg.startswith("--genesis-tag-bytes="):
            val, i = consume_single_value(i, arg)
            genesis_tag_bytes = parse_strict_int(
                val, "--genesis-tag-bytes", minimum=0, maximum=MAX_MINER_TAG
            )
        elif arg == "--redb-compacted-factor" or arg.startswith("--redb-compacted-factor="):
            val, i = consume_single_value(i, arg)
            redb_compacted_factor, redb_compacted_label = parse_positive_rational(
                val,
                "--redb-compacted-factor",
                min_value=Fraction(1, 1),
                max_value=Fraction(100, 1),
            )
            redb_factors_are_default = False
        elif arg == "--redb-uncompacted-factor" or arg.startswith("--redb-uncompacted-factor="):
            val, i = consume_single_value(i, arg)
            redb_uncompacted_factor, redb_uncompacted_label = parse_positive_rational(
                val,
                "--redb-uncompacted-factor",
                min_value=Fraction(1, 1),
                max_value=Fraction(100, 1),
            )
            redb_factors_are_default = False
        elif arg == "--mempool-overlap-pct" or arg.startswith("--mempool-overlap-pct="):
            val, i = consume_single_value(i, arg)
            mempool_overlap_pct = parse_strict_int(
                val, "--mempool-overlap-pct", minimum=0, maximum=100
            )
        elif arg == "--outbound-degree" or arg.startswith("--outbound-degree="):
            val, i = consume_single_value(i, arg)
            outbound_degree = parse_strict_int(
                val, "--outbound-degree", minimum=1, maximum=1_000
            )
        else:
            raise InputError(f"unrecognized argument: {arg}")

    if redb_compacted_factor > redb_uncompacted_factor:
        raise InputError(
            f"redb_compacted_factor ({redb_compacted_label}) cannot exceed "
            f"redb_uncompacted_factor ({redb_uncompacted_label})"
        )

    return CalcConfig(
        fullness_pcts=fullness_pcts,
        years=years,
        bandwidths_mbps=bandwidths_mbps,
        peers=peers,
        checks_per_sec=checks_per_sec,
        checks_per_sec_label=checks_per_sec_label,
        checks_per_sec_is_default=checks_per_sec_is_default,
        coin_bytes=coin_bytes,
        coin_bytes_is_default=coin_bytes_is_default,
        coinbase_tag_bytes=coinbase_tag_bytes,
        genesis_tag_bytes=genesis_tag_bytes,
        redb_compacted_factor=redb_compacted_factor,
        redb_compacted_label=redb_compacted_label,
        redb_uncompacted_factor=redb_uncompacted_factor,
        redb_uncompacted_label=redb_uncompacted_label,
        redb_factors_are_default=redb_factors_are_default,
        mempool_overlap_pct=mempool_overlap_pct,
        outbound_degree=outbound_degree,
        json_output=json_output,
    )


def print_usage() -> None:
    print(
        "Usage: python3 tools/node-costs/node_costs.py [options]\n"
        "\n"
        "Options:\n"
        "  --json                        Print full structured report as JSON\n"
        "  --config PATH                 Load parameters from a JSON file\n"
        "  --fullness PCT [PCT ...]      Block fullness % (default: 10 50 100)\n"
        "  --years Y [Y ...]             Horizons in Julian years (default: 1 5 10)\n"
        "  --bandwidths MBPS [MBPS ...]  Sync goodput in Mbit/s (default: 20 100 1000)\n"
        "  --checks-per-sec RATE         SLH-DSA signature checks/s (default: 6982 [measured])\n"
        "  --peers N [N ...]             Connected peer counts (default: 8 32)\n"
        "  --coin-bytes N                Stored coin value bytes in UtxoIndex (default: 49)\n"
        "  --coinbase-tag-bytes N        Coinbase miner_tag length 0..100 (default: 0)\n"
        "  --genesis-tag-bytes N         Genesis miner_tag length 0..100 (default: 0)\n"
        "  --redb-compacted-factor R     redb compacted file/data ratio (default: 1.54 [measured])\n"
        "  --redb-uncompacted-factor R   redb uncompacted file/data ratio (default: 2.18 [measured])\n"
        "  --mempool-overlap-pct PCT     Compact-block mempool hit rate % (default: 98)\n"
        "  --outbound-degree D           Network outbound peer degree (default: 8)\n"
        "  -h, --help                    Show this help message"
    )


def build_report(cfg: CalcConfig) -> dict[str, Any]:
    """Build the complete structured report with exact integers and provenance tags."""
    checks_source = "measured" if cfg.checks_per_sec_is_default else "assumed"
    coin_source = "computed" if cfg.coin_bytes_is_default else "assumed"
    redb_source = (
        "computed_from_measured" if cfg.redb_factors_are_default else "computed_from_assumptions"
    )

    shapes: list[BlockShapeMetrics] = []
    for pct in cfg.fullness_pcts:
        shapes.append(pack_one_in_two_out_block(pct, cfg.coinbase_tag_bytes))
    for pct in cfg.fullness_pcts:
        shapes.append(pack_max_new_coins_block(pct, cfg.coinbase_tag_bytes, coinbase_fanout=True))

    rates = [compute_rate_row(b) for b in shapes]

    storage_rows: list[dict[str, Any]] = []
    for b in shapes:
        for y in cfg.years:
            storage_rows.append(
                compute_storage_horizon(
                    b,
                    y,
                    coin_bytes=cfg.coin_bytes,
                    coin_bytes_source=coin_source,
                    genesis_tag_bytes=cfg.genesis_tag_bytes,
                    redb_compacted_factor=cfg.redb_compacted_factor,
                    redb_uncompacted_factor=cfg.redb_uncompacted_factor,
                    redb_factor_source=redb_source,
                )
            )

    sync_rows: list[dict[str, Any]] = []
    for b in shapes:
        for y in cfg.years:
            sync_rows.append(
                compute_sync_horizon(
                    b,
                    y,
                    bandwidths_mbps=cfg.bandwidths_mbps,
                    checks_per_sec=cfg.checks_per_sec,
                    checks_per_sec_label=cfg.checks_per_sec_label,
                    checks_per_sec_source=checks_source,
                    genesis_tag_bytes=cfg.genesis_tag_bytes,
                )
            )

    traffic_rows: list[dict[str, Any]] = []
    for b in shapes:
        for p in cfg.peers:
            traffic_rows.append(
                compute_monthly_traffic(
                    b,
                    p,
                    miner_tag_bytes=cfg.coinbase_tag_bytes,
                    mempool_overlap_pct=cfg.mempool_overlap_pct,
                    outbound_degree=cfg.outbound_degree,
                )
            )

    return {
        "parameters": {
            "spec_constants": {
                "source": "computed",
                "reference": "rfcs/specs/wave2-tier1-consensus.md §§2-5 and crates/node/src",
                "block_interval_secs": BLOCK_INTERVAL_SECS,
                "blocks_per_day": BLOCKS_PER_DAY,
                "blocks_per_month": BLOCKS_PER_MONTH,
                "blocks_per_julian_year": BLOCKS_PER_YEAR,
                "header_bytes": HEADER_BYTES,
                "w_max": W_MAX,
                "b_max": B_MAX,
                "s_out_weight": S_OUT_WEIGHT,
                "spendable_out_bytes": SPENDABLE_OUT_BYTES,
                "spendable_out_weight": SPENDABLE_OUT_WEIGHT,
                "txin_bytes": TXIN_BYTES,
                "singlesig_witness_bytes": SINGLESIG_WITNESS_BYTES,
                "archive_segment_header_bytes": ARCHIVE_SEGMENT_HEADER_BYTES,
                "archive_record_overhead_bytes": ARCHIVE_RECORD_OVERHEAD_BYTES,
                "archive_segment_limit_bytes": DEFAULT_SEGMENT_BYTES,
                "redb_outpoint_bytes": REDB_OUTPOINT_BYTES,
                "redb_block_row_bytes": REDB_BLOCK_ROW_BYTES,
                "redb_state_row_bytes": REDB_STATE_ROW_BYTES,
                "redb_undo_created_bytes": REDB_UNDO_CREATED_BYTES,
                "redb_undo_spent_fixed_bytes": REDB_UNDO_SPENT_FIXED_BYTES,
                "redb_undo_key_bytes_per_block": REDB_POSITION_KEY_BYTES,
            },
            "measurements": {
                "checks_per_sec": {
                    "value": cfg.checks_per_sec_label,
                    "source": checks_source,
                    "detail": (
                        BLOCK_VERIFY_MACHINE
                        if cfg.checks_per_sec_is_default
                        else "caller-supplied override"
                    ),
                },
                "redb_space_amplification": {
                    "compacted_factor": cfg.redb_compacted_label,
                    "uncompacted_factor": cfg.redb_uncompacted_label,
                    "source": "measured" if cfg.redb_factors_are_default else "assumed",
                    "rebuild_mb_per_sec_reference": MEASURED_REBUILD_MB_PER_SEC,
                    "detail": (
                        STORAGE_BENCH_MACHINE
                        if cfg.redb_factors_are_default
                        else "caller-supplied override"
                    ),
                },
            },
            "assumptions": {
                "source": "assumed",
                "fullness_pcts": list(cfg.fullness_pcts),
                "years": list(cfg.years),
                "bandwidths_mbps_goodput": list(cfg.bandwidths_mbps),
                "peers": list(cfg.peers),
                "coin_value_bytes": {
                    "value": cfg.coin_bytes,
                    "source": coin_source,
                    "note": (
                        "crates/node/src/spending.rs encode_coin: 8 B amount + 32 B locking_digest "
                        "+ 8 B create_height + 1 B coinbase flag (storage_bench.rs writes 41 B coins)"
                    ),
                },
                "coinbase_tag_bytes": cfg.coinbase_tag_bytes,
                "genesis_tag_bytes": cfg.genesis_tag_bytes,
                "mempool_overlap_pct": cfg.mempool_overlap_pct,
                "outbound_degree": cfg.outbound_degree,
                "p2p_framing": {
                    "msg_header_bytes": P2P_MSG_HEADER_BYTES,
                    "single_inv_or_getdata_bytes": P2P_SINGLE_INV_MSG_BYTES,
                    "header_announce_msg_bytes": P2P_HEADER_ANNOUNCE_MSG_BYTES,
                    "cmpct_nonce_bytes": P2P_CMPCT_NONCE_BYTES,
                    "cmpct_short_id_bytes": P2P_CMPCT_SHORT_ID_BYTES,
                    "ping_pong_msg_bytes": P2P_PING_PONG_MSG_BYTES,
                    "intra_block_spends": 0,
                    "historical_ibd_serving_included": False,
                },
            },
        },
        "rates": rates,
        "storage": storage_rows,
        "initial_sync": sync_rows,
        "monthly_traffic": traffic_rows,
    }


# ---------------------------------------------------------------------------
# Markdown / plain-text table rendering
# ---------------------------------------------------------------------------

def render_markdown_table(headers: list[str], rows: list[list[str]]) -> str:
    widths = [len(h) for h in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            if len(cell) > widths[idx]:
                widths[idx] = len(cell)
    header_line = "| " + " | ".join(h.ljust(widths[idx]) for idx, h in enumerate(headers)) + " |"
    sep_line = "| " + " | ".join("-" * widths[idx] for idx in range(len(headers))) + " |"
    body_lines = [
        "| " + " | ".join(cell.ljust(widths[idx]) for idx, cell in enumerate(row)) + " |"
        for row in rows
    ]
    return "\n".join([header_line, sep_line, *body_lines])


def short_shape_name(shape_id: str) -> str:
    if shape_id == "one_in_two_out":
        return "1-in / 2-out"
    if shape_id == "max_new_coins":
        return "Max coins (W-3)"
    return shape_id


def render_text_report(report: dict[str, Any]) -> str:
    params = report["parameters"]
    meas = params["measurements"]
    assump = params["assumptions"]

    checks_val = meas["checks_per_sec"]["value"]
    checks_tag = meas["checks_per_sec"]["source"]
    redb_comp = meas["redb_space_amplification"]["compacted_factor"]
    redb_raw = meas["redb_space_amplification"]["uncompacted_factor"]
    redb_tag = meas["redb_space_amplification"]["source"]
    coin_val = assump["coin_value_bytes"]["value"]
    coin_tag = assump["coin_value_bytes"]["source"]

    lines: list[str] = []
    lines.append("# Full-Node Resource Calculator (`post-quantum-reserve/core`)")
    lines.append("")
    lines.append("Provenance tags: `[computed]` from `wave2-tier1-consensus.md` / `crates/node/src`,")
    lines.append("`[measured]` on local machine benchmarks, `[assumed]` scenario / P2P inputs.")
    lines.append("")
    lines.append("## Inputs & Provenance")
    lines.append(
        f"- Block cadence `[computed]`: `T = {BLOCK_INTERVAL_SECS} s` -> "
        f"`{BLOCKS_PER_DAY}` blocks/day, `{BLOCKS_PER_MONTH:,}` blocks/month, "
        f"`{BLOCKS_PER_YEAR:,}` blocks/Julian year (`W_MAX = B_MAX = {W_MAX:,} B`)."
    )
    lines.append(
        f"- Archive & index record widths `[computed]`: `BlockArchive` = `+20 B`/record + "
        f"`60 B` per `128 MiB` segment; `RedbIndex` = `36 B` outpoint + `{coin_val} B` coin "
        f"(`[{coin_tag}]`, `{36 + coin_val} B`/UTXO), `UNDO` = `37 B`/created + "
        f"`{45 + coin_val} B`/spent + `12 B`/block key, `BLOCKS`, `NUMBERS` and `ACTIVE` = `{REDB_BLOCK_ROW_BYTES} B`/block, `STATE` = `92 B`."
    )
    lines.append(
        f"- `redb` B-tree file amplification `[{redb_tag}]`: `{redb_comp}x` compacted, "
        f"`{redb_raw}x` uncompacted ({meas['redb_space_amplification']['detail']})."
    )
    lines.append(
        f"- Single-core `SLH-DSA-SHA2-128s` verification rate `[{checks_tag}]`: "
        f"`{checks_val}` checks/s ({meas['checks_per_sec']['detail']})."
    )
    lines.append(
        f"- P2P relay model `[assumed]`: `wtxid` `inv`/`getdata` mempool gossip (`61 B` inv, "
        f"`24 B` frame) + BIP-152-style compact blocks (`{assump['mempool_overlap_pct']}%` "
        f"mempool hit rate, outbound degree `{assump['outbound_degree']}` so `P` peers "
        f"serve `P/{assump['outbound_degree']}` copies on average, `32 B` ping/pong per `120 s`)."
    )
    lines.append("")

    # Table 1: Per block, day, and year
    lines.append("## 1. Payments, Block Bytes, and New Coins per Block, Day, and Year")
    lines.append(
        "Fullness `[assumed]`; all counts and byte figures `[computed]` exact integers "
        "(`net new coins = created - spent`)."
    )
    lines.append("")
    t1_headers = [
        "Shape [assumed]",
        "Full [assumed]",
        "Spends / blk (txs)",
        "Bytes / blk",
        "Net coins / blk (created)",
        "Spends / day",
        "Bytes / day",
        "Net coins / day",
        "Spends / yr",
        "Bytes / yr",
        "Net coins / yr",
    ]
    t1_rows: list[list[str]] = []
    for r in report["rates"]:
        pb = r["per_block"]
        pd = r["per_day"]
        py = r["per_year"]
        t1_rows.append(
            [
                short_shape_name(r["shape_id"]),
                f"{r['fullness_pct']}%",
                f"{pb['spend_payments']:,} ({pb['tx_count']:,})",
                f"{pb['block_wire_bytes']:,} B",
                f"{pb['net_new_coins']:,} ({pb['coins_created']:,})",
                f"{pd['spend_payments']:,}",
                format_bytes_compact_gb(pd["block_wire_bytes"]),
                f"{pd['net_new_coins']:,}",
                f"{py['spend_payments']:,}",
                format_bytes_compact_gb(py["block_wire_bytes"]),
                f"{py['net_new_coins']:,}",
            ]
        )
    lines.append(render_markdown_table(t1_headers, t1_rows))
    lines.append("")

    # Table 2: Storage after 1, 5, and 10 years
    lines.append("## 2. Cumulative Disk Footprint (Block Files, Coin Index, Undo Data)")
    lines.append(
        f"`Block files` and `Raw` columns `[computed]` exact integers (including genesis `h = 0`); "
        f"`redb` columns apply `{redb_comp}x` compacted / `{redb_raw}x` uncompacted `[{redb_tag}]`. "
        "The node never compacts its index, so plan with the uncompacted (second) figure."
    )
    lines.append("")
    t2_headers = [
        "Shape",
        "Full",
        "Yr",
        "Block files (segs) [computed]",
        "Unspent coins [computed]",
        "Coins raw (compacted)",
        "Undo raw (compacted)",
        "index.redb (comp / raw-db)",
        "Total disk (comp / raw-db)",
    ]
    t2_rows: list[list[str]] = []
    for s in report["storage"]:
        bf = s["block_files"]
        ci = s["coin_index"]
        ud = s["undo_data"]
        ix = s["index_redb_total"]
        td = s["total_node_disk"]
        t2_rows.append(
            [
                short_shape_name(s["shape_id"]),
                f"{s['fullness_pct']}%",
                str(s["years"]),
                f"{format_bytes_compact_gb(bf['archive_file_bytes'])} ({bf['segment_files_128mib']:,})",
                f"{ci['unspent_coins']:,}",
                (
                    f"{format_bytes_compact_gb(ci['raw_record_bytes'])} "
                    f"({format_bytes_compact_gb(ci['redb_compacted_est_bytes'])})"
                ),
                (
                    f"{format_bytes_compact_gb(ud['raw_total_bytes'])} "
                    f"({format_bytes_compact_gb(ud['redb_compacted_est_bytes'])})"
                ),
                (
                    f"{format_bytes_compact_gb(ix['redb_compacted_est_bytes'])} / "
                    f"{format_bytes_compact_gb(ix['redb_uncompacted_est_bytes'])}"
                ),
                (
                    f"{format_bytes_compact_gb(td['compacted_est_bytes'])} / "
                    f"{format_bytes_compact_gb(td['uncompacted_est_bytes'])}"
                ),
            ]
        )
    lines.append(render_markdown_table(t2_headers, t2_rows))
    lines.append("")

    # Table 3: Initial sync download time & signature verification time
    bw_headers = [f"Sync @ {bw:,} Mbit/s" for bw in assump["bandwidths_mbps_goodput"]]
    lines.append("## 3. First-Sync Download Time and Signature Verification Time")
    lines.append(
        f"Wire bytes & signature counts `[computed]`; link goodputs `[assumed]` (`1 Mbit/s = 10^6 bit/s`); "
        f"1-core verify speed = `{checks_val}` checks/s `[{checks_tag}]`."
    )
    lines.append(
        "The link is the only limit here. Ten peers that each send at most 2 MiB/s (docs/p2p-wire.md, C23) "
        "give 168 Mbit/s, so a faster link does not shorten the first sync."
    )
    lines.append("")
    t3_headers = [
        "Shape",
        "Full",
        "Yr",
        "Wire bytes [computed]",
        *bw_headers,
        "Signatures [computed]",
        f"1-core sig check @ {checks_val}/s [{checks_tag}]",
    ]
    t3_rows: list[list[str]] = []
    for sy in report["initial_sync"]:
        dl_cells = [d["human"] for d in sy["downloads"]]
        sv = sy["signature_verification"]
        t3_rows.append(
            [
                short_shape_name(sy["shape_id"]),
                f"{sy['fullness_pct']}%",
                str(sy["years"]),
                format_bytes_compact_gb(sy["sync_wire_bytes"]),
                *dl_cells,
                f"{sv['total_signatures']:,}",
                sv["human"],
            ]
        )
    lines.append(render_markdown_table(t3_headers, t3_rows))
    lines.append("")

    # Table 4: Monthly P2P traffic
    lines.append("## 4. Steady-State Monthly P2P Traffic (21,915 Blocks / Month)")
    lines.append(
        f"Compact-block + `wtxid` mempool relay `[assumed]` (`{assump['mempool_overlap_pct']}%` "
        f"mempool hit rate, outbound degree `{assump['outbound_degree']}`); byte totals are exact integers."
    )
    lines.append("")
    t4_headers = [
        "Shape",
        "Full",
        "Peers [assumed]",
        "Compact sketch",
        "Download / mo",
        "Upload / mo",
        "Total / mo",
        "Exact total bytes",
        "Avg rate",
    ]
    t4_rows: list[list[str]] = []
    for tr in report["monthly_traffic"]:
        t4_rows.append(
            [
                short_shape_name(tr["shape_id"]),
                f"{tr['fullness_pct']}%",
                str(tr["peers"]),
                f"{tr['compact_sketch_bytes']:,} B",
                format_bytes_compact_gb(tr["download_bytes"]),
                format_bytes_compact_gb(tr["upload_bytes"]),
                format_bytes_compact_gb(tr["total_bytes"]),
                f"{tr['total_bytes']:,} B",
                f"{tr['average_total_kbps']} kbit/s",
            ]
        )
    lines.append(render_markdown_table(t4_headers, t4_rows))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    try:
        cfg = parse_cli_and_config(args)
        if cfg is None:
            return 0
        report = build_report(cfg)
        if cfg.json_output:
            print(json.dumps(report, indent=2))
        else:
            print(render_text_report(report))
        return 0
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
