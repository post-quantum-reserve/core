#!/usr/bin/env python3
"""Recompute the 500-year hash security bounds of the Continuon / PQR Layer 1.

Sources (generic costs and published proofs only):
- rfcs/specs/wave2-tier1-consensus.md (v5.4): sections 2.1-2.3, 3.1-3.3, 4.1-4.5, 5, 8
- ARCHITECTURE.md: sections 2 (A4), 3, 4.1-4.4
- lean/consensus-rules/ConsensusRules/{AsertSpec,ChainSpec}.lean
- lean/domain-merkle/DomainMerkle/DomainMerkleSpec.lean
- NIST FIPS PUB 202 (SHA-3 Standard, 2015), section 4 & Table 4
- NIST FIPS PUB 205 (SLH-DSA Standard, 2024), sections 1.3 & 11.1
- O'Connor, Aumasson, Neves, Wilcox-O'Hearn, "BLAKE3: one function, fast everywhere"
  (2020), sections 2.1-2.5 and Tables 1-3
- Bennett, Bernstein, Brassard, Vazirani, SIAM J. Comput. 26(5):1510-1523 (1997)
- Boyer, Brassard, Hoyer, Tapp, Fortschr. Phys. 46(4-5):493-505 (1998), sections 2 & 4
- Brassard, Hoyer, Tapp, LATIN 1998, LNCS 1380, pp. 163-169 (1998)
- Zalka, Phys. Rev. A 60(4):2746-2751 (1999), sections II & IV
- Biham, Information Processing Letters 84(3):117-124 (2002)
- Zhandry, Quantum Inf. Comput. 15(7-8):557-567 (2015)
- NIST Post-Quantum Cryptography Evaluation Criteria (2016), section 4.A.5 (MAXDEPTH)
- Banegas & Bernstein, SAC 2017, LNCS 10719, pp. 325-335 / ePrint 2017/789, section 7
- anthropics/crypto-notes Note 000094 ("sponge-quantum-indifferentiable"):
  Theorem 1.1, Theorem 10.4, Corollary 10.5, Corollary 10.7, Table 1, section 10.4
- anthropics/crypto-notes Note 000095 ("quantum-collisions-need-memory"):
  Theorem 3.3, Corollary 3.4, Proposition 6.18, Theorems 10.1 & 10.3, Tables 2 & 3

All counts, sizes, and algebraic bounds use exact integers and fractions.Fraction.
Logarithms and transcendental checks use arbitrary-precision decimal.Decimal (100 digits),
with zero IEEE-754 binary floating-point arithmetic and zero network calls.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, ROUND_FLOOR, ROUND_HALF_UP, localcontext
from fractions import Fraction
import json
from pathlib import Path
import sys
from typing import Any


DECIMAL_PREC = 100
CRYPTO_NOTES_COMMIT = "a9d52cd52f439085d5bcb306a8c318cd258878e9"
NOTE_95_SCOPE = (
    "These floors hold for a black-box random function only. Note 000095 (after its Table 2) "
    "says they are not proved for SHA3-256 or BLAKE3 as built, even with an ideal permutation or "
    "block cipher, because indifferentiability does not preserve memory bounds, so they cannot be "
    "combined with section 3."
)
MAX_CONFIG_BYTES = 1_048_576  # 1 MiB safety cap on untrusted JSON config files

# Protocol constants from rfcs/specs/wave2-tier1-consensus.md (v5.4)
HASH_OUTPUT_BITS = 256
DEFAULT_BLOCK_TIME_SECS = 120  # wave2 section 3.3.1, AsertSpec.lean TARGET_SPACING_SECS
JULIAN_YEAR_SECS = 31_557_600  # wave2 section 5: 365.25 * 86,400 s (K = 2,629,800 = 10 y)
DEFAULT_YEARS = 500
DEFAULT_TARGET_BOUND_BITS = 50  # Safe round upper bound M = 2^50 on all digests ever made
DEFAULT_MAXDEPTH_BITS = 64  # Sequential quantum step cap D = 2^64

HEADER_BYTES = 144  # wave2 section 2.1
BLOCK_MAX_WEIGHT = 2_097_152  # wave2 section 4.5: W_MAX = B_MAX = 2,097,152
MAX_WIRE_BLOCK_TXS = 4_096  # wave2 section 4.2: 1 <= tx_count <= 4,096
MAX_TX_INPUTS = 1_024  # wave2 section 4.2: VecBoundedNonEmpty<1024, TxIn>
MAX_TX_OUTPUTS = 1_024  # wave2 section 4.2: VecBounded<1024, TxOut>
SPENDABLE_OUT_BYTES = 41  # wave2 section 4.1
SPENDABLE_OUT_WEIGHT_SURCHARGE = 471  # wave2 section 4.5: S_OUT_WEIGHT = 471
SPENDABLE_OUT_WEIGHT = SPENDABLE_OUT_BYTES + SPENDABLE_OUT_WEIGHT_SURCHARGE  # 512
MIN_BURNDATA_OUT_BYTES = 10  # wave2 section 4.1: tag(1) + amount(8) + len(1) + empty
TXIN_BYTES = 40  # wave2 section 4.2
SINGLESIG_WITNESS_BYTES = 7_890  # wave2 section 4.2: tag(1) + scheme(1) + pk(32) + sig(7856)
MIN_COINBASE_BYTES = 12  # wave2 section 4.2: BaseTx(11 B) + TxWitness([0x00], 1 B)
# Minimal Spend: BaseTx(1+4+8+1+40+1+10 = 65 B) + TxWitness(1+7890 = 7891 B) = 7,956 B/weight
MIN_SPEND_BYTES = 7_956
LOOSE_MAX_SPENDABLE_OUTS_PER_BLOCK = (BLOCK_MAX_WEIGHT - (HEADER_BYTES + 1 + MIN_COINBASE_BYTES)) // SPENDABLE_OUT_WEIGHT  # 4,095
SLH_DSA_SHA2_COMPRESSIONS_PER_SIG = 3_893  # wave2 section 4.5
SLH_DSA_SHAKE_PERMUTATIONS_PER_SIG = 3_854  # wave2 section 4.5

# BLAKE3 specification constants (sections 2.1, 2.2, 2.4 and Table 3)
BLAKE3_CHUNK_BYTES = 1_024
BLAKE3_BLOCK_BYTES = 64
BLAKE3_FLAG_CHUNK_START = 1 << 0  # 1
BLAKE3_FLAG_CHUNK_END = 1 << 1  # 2
BLAKE3_FLAG_PARENT = 1 << 2  # 4
BLAKE3_FLAG_ROOT = 1 << 3  # 8

# SHA3-256 constants (FIPS 202 Table 4)
SHA3_256_RATE_BITS = 1_088
SHA3_256_RATE_BYTES = SHA3_256_RATE_BITS // 8  # 136
SHA3_256_CAPACITY_BITS = 512
SHAKE256_CAPACITY_BITS = 512
SHAKE128_CAPACITY_BITS = 256


class InputError(Exception):
    """Raised on any invalid CLI flag or untrusted input data."""


@dataclass(frozen=True)
class Config:
    years: int = DEFAULT_YEARS
    block_time_secs: int = DEFAULT_BLOCK_TIME_SECS
    target_bound_bits: int = DEFAULT_TARGET_BOUND_BITS
    maxdepth_bits: int = DEFAULT_MAXDEPTH_BITS


@dataclass(frozen=True)
class SummaryRow:
    section: str
    metric: str
    value: str
    log2_value: str
    classification: str
    citation: str


def _dec_pi() -> Decimal:
    """Compute pi in the active Decimal context via Machin's exact rational formula.

    pi / 4 = 4 * arctan(1/5) - arctan(1/239).
    """
    def arctan_inv(q: int) -> Decimal:
        q_dec = Decimal(q)
        q_sq = Decimal(q * q)
        term = Decimal(1) / q_dec
        total = term
        k = 1
        while True:
            term = -term / q_sq
            contrib = term / Decimal(2 * k + 1)
            if contrib == 0:
                break
            total += contrib
            k += 1
        return total

    return Decimal(4) * (Decimal(4) * arctan_inv(5) - arctan_inv(239))


def log2_decimal(value: int | Fraction | Decimal) -> Decimal:
    """Return log2(value) with 100-digit Decimal precision (no binary float)."""
    with localcontext() as ctx:
        ctx.prec = DECIMAL_PREC + 20
        if isinstance(value, int):
            if value <= 0:
                raise ValueError("log2 requires a positive value")
            num_ln = Decimal(value).ln()
            den_ln = Decimal(0)
        elif isinstance(value, Fraction):
            if value <= 0:
                raise ValueError("log2 requires a positive value")
            num_ln = Decimal(value.numerator).ln()
            den_ln = Decimal(value.denominator).ln()
        elif isinstance(value, Decimal):
            if value <= 0:
                raise ValueError("log2 requires a positive value")
            num_ln = value.ln()
            den_ln = Decimal(0)
        else:
            raise TypeError(f"unsupported numeric type {type(value).__name__}")
        ln2 = Decimal(2).ln()
        res = (num_ln - den_ln) / ln2
        ctx.prec = DECIMAL_PREC
        return +res


def format_1dp(val: Decimal, *, floor: bool = False) -> str:
    """Format a Decimal to one decimal place (nearest half-up, or conservative floor)."""
    rounding = ROUND_FLOOR if floor else ROUND_HALF_UP
    return str(val.quantize(Decimal("0.1"), rounding=rounding))


def compact_size_len(n: int) -> int:
    """Canonical compactSize byte width (wave2 section 4.2)."""
    if n < 0:
        raise ValueError("compactSize requires non-negative integer")
    if n < 253:
        return 1
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFF_FFFF:
        return 5
    return 9


def merkle_depth(leaf_count: int) -> int:
    """Tree depth ceil(log2(leaf_count)) from DomainMerkleSpec.lean (`depth`)."""
    if leaf_count <= 1:
        return 0
    return (leaf_count - 1).bit_length()


def unique_merkle_digests_per_tree(leaf_count: int) -> int:
    """Count input-dependent SHA3-256 calls in `domain_merkle_root` for `leaf_count` leaves.

    In DomainMerkleSpec.lean:
    - Level 0 hashes `leaf_count` leaves under tag `0x00` (padded slots reuse the single
      constant sentinel `SHA3-256([0x02])`).
    - At each of the `d = ceil(log2(leaf_count))` internal levels, exactly `ceil(curr / 2)`
      internal `0x01` nodes cover at least one real leaf; pure-padding subtrees are global
      constants independent of block contents.
    """
    if leaf_count < 1:
        raise ValueError("leaf_count must be >= 1")
    total = leaf_count
    curr = leaf_count
    for _ in range(merkle_depth(leaf_count)):
        curr = (curr + 1) // 2
        total += curr
    return total


def raw_merkle_evals_per_tree(leaf_count: int) -> int:
    """Count unmemoized tree nodes (`0x00` leaves + `0x01` internal nodes + 1 `0x02` sentinel if padded)."""
    if leaf_count < 1:
        raise ValueError("leaf_count must be >= 1")
    d = merkle_depth(leaf_count)
    width = 1 << d
    return leaf_count + (width - 1) + (1 if width > leaf_count else 0)


def max_consensus_txs_per_block() -> tuple[int, int]:
    """Compute the largest transaction count in a consensus-valid block (wave2 sections 4.2, 4.5).

    Returns `(max_tx_count, block_weight_at_max)`.
    """
    best_tx_count = 1
    best_weight = HEADER_BYTES + 1 + MIN_COINBASE_BYTES
    for tx_count in range(1, MAX_WIRE_BLOCK_TXS + 1):
        spend_count = tx_count - 1
        weight = (
            HEADER_BYTES
            + compact_size_len(tx_count)
            + MIN_COINBASE_BYTES
            + spend_count * MIN_SPEND_BYTES
        )
        if weight <= BLOCK_MAX_WEIGHT:
            best_tx_count = tx_count
            best_weight = weight
        else:
            break
    return best_tx_count, best_weight


def max_consensus_inputs_per_block() -> tuple[int, int]:
    """Compute the largest SingleSig input count in a consensus-valid block (wave2 section 4.5).

    One Spend minimizes per-tx framing overhead:
    header(144) + cs(2)=1 + coinbase(12) + Spend(1+4+8 + cs(n_in) + 40*n_in + 1 + 10 + cs(n_in) + 7890*n_in).
    Returns `(max_inputs, block_weight_at_max)`.
    """
    best_inputs = 0
    best_weight = HEADER_BYTES + 1 + MIN_COINBASE_BYTES
    for n_in in range(1, MAX_TX_INPUTS + 1):
        cs_in = compact_size_len(n_in)
        spend_weight = (
            1 + 4 + 8 + cs_in + n_in * TXIN_BYTES + 1 + MIN_BURNDATA_OUT_BYTES + cs_in + n_in * SINGLESIG_WITNESS_BYTES
        )
        weight = HEADER_BYTES + 1 + MIN_COINBASE_BYTES + spend_weight
        if weight <= BLOCK_MAX_WEIGHT:
            best_inputs = n_in
            best_weight = weight
        else:
            break
    return best_inputs, best_weight


def block_l1_digest_counts(
    tx_count: int,
    input_count: int,
    spendable_output_count: int,
    *,
    is_genesis: bool = False,
) -> tuple[int, int]:
    """Count L1 256-bit hash outputs (SHA3-256 + BLAKE3) for a block shape.

    Returns `(distinct_block_digests, total_hash_evaluations)`:
    - `distinct_block_digests`: unique input-dependent 256-bit digests created by this block
      (excluding global padding constants and re-computation of already-committed prevout
      `0x30` `locking_digest`s during spend checks).
    - `total_hash_evaluations`: total 256-bit L1 hash calls when evaluating the block without
      deduplicating padding internal nodes and counting `0x30` `locking_digest` spend checks.
    """
    if is_genesis:
        # wave2 sections 3.1 & 8: height 0 has no PoW (no BLAKE3, no 0x08 or 0x07 pow_hash stage),
        # 1 zero-output Coinbase (txid 0x10, witness_hash 0x11, wtxid 0x12),
        # 2 single-leaf Merkle trees (2 * 0x00 leaves, 0 internal nodes, 0x03 & 0x04 wrappers),
        # and 1 block_id (0x06) = 8 SHA3-256 digests.
        return 8, 8

    spend_count = tx_count - 1
    # block_id (0x06) + BLAKE3(header) + pow_hash context SHA3-256 (0x08) + outer SHA3-256 (0x07)
    header_and_pow = 4
    merkle_wrappers = 2  # tx_merkle_root (0x03) + witness_commitment_root (0x04)
    tx_ids = 3 * tx_count  # txid (0x10) + witness_hash (0x11) + wtxid (0x12)
    sighash_subdigests = 5 * spend_count  # 0x21..0x25 once per Spend (wave2 section 4.4.1)
    sighash_messages = input_count  # 0x20 SighashPreimage once per input (wave2 section 4.4)
    created_locking_digests = spendable_output_count  # 0x30 once per new Spendable output

    distinct_digests = (
        header_and_pow
        + merkle_wrappers
        + 2 * unique_merkle_digests_per_tree(tx_count)
        + tx_ids
        + sighash_subdigests
        + sighash_messages
        + created_locking_digests
    )
    total_evals = (
        header_and_pow
        + merkle_wrappers
        + 2 * raw_merkle_evals_per_tree(tx_count)
        + tx_ids
        + sighash_subdigests
        + sighash_messages
        + created_locking_digests
        + input_count  # 0x30 locking_digest match check per spent input (wave2 section 4.4(1))
    )
    return distinct_digests, total_evals


def max_consensus_l1_digests_per_block() -> dict[str, Any]:
    """Exhaustively find the consensus-valid block shapes maximizing L1 256-bit digests and evaluations."""
    max_txs, _ = max_consensus_txs_per_block()
    best_distinct = (0, {})
    best_evals = (0, {})

    # Note: an extra SingleSig input costs 7,930 weight and adds only 1 new digest (2 evals),
    # whereas 15 Spendable outputs fit in 7,680 < 7,930 weight and add 15 new digests (15 evals).
    # Hence 1 input per Spend (`input_count = spend_count`) is strictly optimal for maximizing
    # per-block L1 hash digests and evaluations.
    for spend_count in range(0, max_txs):
        tx_count = 1 + spend_count
        input_count = spend_count
        # Fixed weight before outputs & output compactSize:
        # header(144) + cs(tx_count) + coinbase_no_out(1+8+1 + witness 1 = 11)
        # + spend_count * (BaseTx_no_out(1+4+8+1+40 = 54) + TxWitness(1+7890 = 7891))
        fixed_weight = HEADER_BYTES + compact_size_len(tx_count) + 11 + spend_count * 7_945
        upper_sp = min(MAX_TX_OUTPUTS * tx_count, (BLOCK_MAX_WEIGHT - fixed_weight) // SPENDABLE_OUT_WEIGHT + 1)

        for n_sp in range(upper_sp, -1, -1):
            if n_sp >= spend_count:
                # Pack Spendable outputs greedily up to 1,024 per tx to minimize 3-byte compactSize counts.
                rem = n_sp - spend_count
                caps = [MAX_TX_OUTPUTS - 1] * spend_count + [MAX_TX_OUTPUTS]
                counts = [1] * spend_count + [0]
                for idx in range(len(counts)):
                    take = min(caps[idx], rem)
                    counts[idx] += take
                    rem -= take
                if rem > 0:
                    continue
                out_weight = sum(compact_size_len(c) + SPENDABLE_OUT_WEIGHT * c for c in counts)
            else:
                # n_sp Spends carry 1 Spendable output; remaining (spend_count - n_sp) carry 1 empty BurnData (10 B).
                out_weight = (
                    1  # Coinbase 0 outputs compactSize
                    + n_sp * (1 + SPENDABLE_OUT_WEIGHT)
                    + (spend_count - n_sp) * (1 + MIN_BURNDATA_OUT_BYTES)
                )

            total_weight = fixed_weight + out_weight
            if total_weight <= BLOCK_MAX_WEIGHT:
                distinct_cnt, eval_cnt = block_l1_digest_counts(tx_count, input_count, n_sp)
                shape = {
                    "tx_count": tx_count,
                    "spend_count": spend_count,
                    "input_count": input_count,
                    "spendable_outputs": n_sp,
                    "block_weight": total_weight,
                }
                if distinct_cnt > best_distinct[0]:
                    best_distinct = (distinct_cnt, shape)
                if eval_cnt > best_evals[0]:
                    best_evals = (eval_cnt, shape)
                break

    return {
        "max_distinct_per_block": best_distinct[0],
        "max_distinct_shape": best_distinct[1],
        "max_evals_per_block": best_evals[0],
        "max_evals_shape": best_evals[1],
    }


def compute_lifetime_targets(cfg: Config) -> dict[str, Any]:
    """Question 1: 500-year blocks, transactions, hash outputs, and safe round upper bound."""
    total_seconds = cfg.years * JULIAN_YEAR_SECS
    if total_seconds % cfg.block_time_secs != 0:
        mined_blocks = total_seconds // cfg.block_time_secs
    else:
        mined_blocks = total_seconds // cfg.block_time_secs
    blocks_per_year = Fraction(JULIAN_YEAR_SECS, cfg.block_time_secs)
    total_blocks_with_genesis = mined_blocks + 1

    max_valid_txs_blk, max_valid_txs_weight = max_consensus_txs_per_block()
    max_valid_ins_blk, max_valid_ins_weight = max_consensus_inputs_per_block()
    per_blk_hashes = max_consensus_l1_digests_per_block()
    genesis_distinct, genesis_evals = block_l1_digest_counts(1, 0, 0, is_genesis=True)
    # Global padding constants in DomainMerkle: 1 `0x02` sentinel + up to 11 all-padding `0x01` subtrees (depth <= 12)
    global_padding_constants = 12

    txs_consensus_mined = mined_blocks * max_valid_txs_blk
    txs_consensus_total = txs_consensus_mined + 1
    txs_wire_mined = mined_blocks * MAX_WIRE_BLOCK_TXS
    txs_wire_total = txs_wire_mined + 1

    l1_distinct_500y = (
        mined_blocks * per_blk_hashes["max_distinct_per_block"]
        + genesis_distinct
        + global_padding_constants
    )
    l1_evals_500y = mined_blocks * per_blk_hashes["max_evals_per_block"] + genesis_evals

    # Loose wire-framing ceiling (4,096 txs/block) combined with 2 MiB weight bounds on inputs (264) & outputs (4,095)
    wire_tx_distinct_blk, wire_tx_evals_blk = block_l1_digest_counts(
        MAX_WIRE_BLOCK_TXS,
        max_valid_ins_blk,
        LOOSE_MAX_SPENDABLE_OUTS_PER_BLOCK,
    )
    l1_wire_ceiling_distinct_500y = mined_blocks * wire_tx_distinct_blk + genesis_distinct
    l1_wire_ceiling_evals_500y = mined_blocks * wire_tx_evals_blk + genesis_evals

    # Including internal FIPS 205 SLH-DSA-128s primitive compressions/permutations (wave2 section 4.5)
    slh_plus_l1_per_block = (
        max_valid_ins_blk * SLH_DSA_SHA2_COMPRESSIONS_PER_SIG
        + per_blk_hashes["max_evals_per_block"]
    )
    slh_plus_l1_500y = mined_blocks * slh_plus_l1_per_block + genesis_evals

    chosen_bound = 1 << cfg.target_bound_bits
    if chosen_bound <= l1_wire_ceiling_evals_500y:
        raise InputError(
            f"target_bound_bits={cfg.target_bound_bits} (2^{cfg.target_bound_bits}={chosen_bound}) "
            f"is not strictly above the wire-ceiling L1 hash output count ({l1_wire_ceiling_evals_500y})."
        )

    headroom_vs_consensus = Fraction(chosen_bound, l1_distinct_500y)
    headroom_vs_wire = Fraction(chosen_bound, l1_wire_ceiling_distinct_500y)
    headroom_vs_slh = Fraction(chosen_bound, slh_plus_l1_500y)

    return {
        "years": cfg.years,
        "block_time_secs": cfg.block_time_secs,
        "blocks_per_julian_year": blocks_per_year,
        "mined_blocks": mined_blocks,
        "total_blocks_with_genesis": total_blocks_with_genesis,
        "max_consensus_txs_per_block": max_valid_txs_blk,
        "max_consensus_txs_block_weight": max_valid_txs_weight,
        "max_wire_txs_per_block": MAX_WIRE_BLOCK_TXS,
        "max_consensus_inputs_per_block": max_valid_ins_blk,
        "max_consensus_inputs_block_weight": max_valid_ins_weight,
        "txs_consensus_mined": txs_consensus_mined,
        "txs_consensus_total": txs_consensus_total,
        "txs_wire_mined": txs_wire_mined,
        "txs_wire_total": txs_wire_total,
        "per_block_l1_hashes": per_blk_hashes,
        "wire_ceiling_l1_distinct_per_block": wire_tx_distinct_blk,
        "wire_ceiling_l1_evals_per_block": wire_tx_evals_blk,
        "l1_distinct_digests_total": l1_distinct_500y,
        "l1_hash_evaluations_total": l1_evals_500y,
        "l1_wire_ceiling_distinct_total": l1_wire_ceiling_distinct_500y,
        "l1_wire_ceiling_evals_total": l1_wire_ceiling_evals_500y,
        "l1_plus_slh_internal_total": slh_plus_l1_500y,
        "safe_upper_bound_bits": cfg.target_bound_bits,
        "safe_upper_bound": chosen_bound,
        "headroom_over_consensus_distinct": headroom_vs_consensus,
        "headroom_over_wire_ceiling": headroom_vs_wire,
        "headroom_over_slh_internal": headroom_vs_slh,
    }


def compute_multitarget_costs(target_bound_bits: int, maxdepth_bits: int) -> dict[str, Any]:
    """Question 2: Generic 256-bit multi-target second-preimage costs (classical, Grover, MAXDEPTH)."""
    if not (0 <= target_bound_bits < HASH_OUTPUT_BITS):
        raise InputError(f"target_bound_bits must lie in 0..{HASH_OUTPUT_BITS - 1}")
    if not (0 <= maxdepth_bits <= HASH_OUTPUT_BITS):
        raise InputError(f"maxdepth_bits must lie in 0..{HASH_OUTPUT_BITS}")

    n_space = 1 << HASH_OUTPUT_BITS
    m_targets = 1 << target_bound_bits
    d_max = 1 << maxdepth_bits

    # 1. Classical generic multi-target second preimage: expected queries = N / M (Biham 2002; FIPS 205 section 1.3)
    classical_expected = Fraction(n_space, m_targets)
    classical_exp_bits = HASH_OUTPUT_BITS - target_bound_bits

    with localcontext() as ctx:
        ctx.prec = DECIMAL_PREC + 20
        pi = _dec_pi()
        ln2 = Decimal(2).ln()
        classical_p50_log2 = Decimal(classical_exp_bits) + (ln2.ln() / ln2)

        # 2. Unbounded-depth Grover search over N/M unmarked-to-marked ratio (Boyer et al. 1998 sections 2 & 4; Zalka 1999)
        grover_scale_log2 = Decimal(HASH_OUTPUT_BITS - target_bound_bits) / Decimal(2)
        grover_pi4_log2 = grover_scale_log2 + ((pi / Decimal(4)).ln() / ln2)
        grover_zalka_p50_lb_log2 = grover_scale_log2 + ((pi / Decimal(8)).ln() / ln2)

        # 3. Depth-limited quantum search (sequential step limit D = 2^maxdepth_bits, Zalka 1999 section IV):
        # If D >= sqrt(N/M), the sequential depth cap does not bind; otherwise parallel partitioning uses
        # P = Theta(N / (M * D^2)) parallel runs of depth D, for Q_total = P * D = Theta(N / (M * D)) queries.
        if Decimal(maxdepth_bits) >= grover_scale_log2:
            depth_query_scale = None
            depth_query_scale_log2 = grover_scale_log2
            depth_partition_expected_log2 = grover_pi4_log2
            parallel_processors_log2 = Decimal(0)
            cap_binds = False
        else:
            depth_query_scale = Fraction(n_space, m_targets * d_max)
            depth_query_scale_log2 = log2_decimal(depth_query_scale)
            # Partitioned Grover expected-1-hit constant: (pi^2 / 16) * N / (M * D)
            pi_sq_over_16 = (pi * pi) / Decimal(16)
            depth_partition_expected_log2 = depth_query_scale_log2 + (pi_sq_over_16.ln() / ln2)
            parallel_processors_log2 = log2_decimal(Fraction(n_space, m_targets * d_max * d_max))
            cap_binds = True

        # Single-target / NIST section 4.A.5 floor when D counts total circuit/step depth without free M-lookup
        single_target_depth_queries = Fraction(n_space, d_max)
        single_target_depth_log2 = log2_decimal(single_target_depth_queries)

    return {
        "output_bits": HASH_OUTPUT_BITS,
        "target_bound_bits": target_bound_bits,
        "targets": m_targets,
        "maxdepth_bits": maxdepth_bits,
        "maxdepth": d_max,
        "classical_expected_queries": classical_expected,
        "classical_expected_bits": classical_exp_bits,
        "classical_p50_log2": classical_p50_log2,
        "grover_scale_log2": grover_scale_log2,
        "grover_optimal_rotation_log2": grover_pi4_log2,
        "grover_zalka_p50_lb_log2": grover_zalka_p50_lb_log2,
        "maxdepth_binds": cap_binds,
        "maxdepth_query_model_queries": depth_query_scale,
        "maxdepth_query_model_log2": depth_query_scale_log2,
        "maxdepth_partition_expected_log2": depth_partition_expected_log2,
        "maxdepth_parallel_instances_log2": parallel_processors_log2,
        "maxdepth_single_target_floor_queries": single_target_depth_queries,
        "maxdepth_single_target_floor_log2": single_target_depth_log2,
    }


def solve_note_000094_max_queries(capacity_bits: int, advantage: Fraction = Fraction(1, 2)) -> dict[str, Any]:
    """Question 3: Solve Note 000094 Theorem 1.1 / 10.4 / Corollary 10.7 bound with exact integer arithmetic.

    Note 000094 proves that for a family of sponge-compliant SHA-3 / SHAKE / cSHAKE functions
    sharing a random permutation, with smallest capacity `c`, any quantum distinguisher of cost
    at most `q >= 1` (counting real-world evaluations of the permutation and its inverse) has
    advantage at most:
        15 * q * sqrt((q + 4) / 2^c).

    Requiring `15 * q * sqrt((q + 4) / 2^c) <= eps_num / eps_den` is equivalent over positive integers to:
        225 * eps_den^2 * q^2 * (q + 4) <= eps_num^2 * 2^c.
    """
    if capacity_bits < 1:
        raise InputError("capacity_bits must be >= 1")
    if advantage <= 0 or advantage > 1:
        raise InputError("advantage must lie in (0, 1]")

    eps_num = advantage.numerator
    eps_den = advantage.denominator
    rhs = (eps_num * eps_num) * (1 << capacity_bits)
    lhs_coeff = 225 * (eps_den * eps_den)

    lo = 0
    hi = 1 << ((capacity_bits // 3) + 2)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if lhs_coeff * mid * mid * (mid + 4) <= rhs:
            lo = mid
        else:
            hi = mid - 1

    q_max = lo
    q_log2 = log2_decimal(q_max)
    inner_collision_log2 = Decimal(capacity_bits) / Decimal(3)

    return {
        "capacity_bits": capacity_bits,
        "advantage_limit": advantage,
        "max_queries_int": q_max,
        "log2_exact": q_log2,
        "log2_floor_1dp": format_1dp(q_log2, floor=True),
        "log2_nearest_1dp": format_1dp(q_log2, floor=False),
        "inner_collision_attack_log2_1dp": format_1dp(inner_collision_log2, floor=False),
    }


def verify_note_000095_explicit_bounds() -> dict[str, Any]:
    """Question 4: Evaluate Note 000095's published collision-memory theorems in 100-digit Decimal.

    Evaluates:
    - Cube-root unlimited-memory figure `2^(256/3)` (Brassard-Hoyer-Tapp 1998; Zhandry 2015).
    - Theorem 10.1 one-level closed formula:
          p_col <= 54 * (Lambda(T)^2 * S * T^8)^(1/3) / N,  Lambda(d) = (4/3)*lg(d/S) + 15.
    - Theorem 10.3 multi-level recursion (equation 10.1 of Note 000095 `explicit.tex`, Table 3 rows
      for n = 256 at S = 2^20 and S = 2^40, plus Proposition 6.18 large-domain term
      `27 * (2*T + 2)^3 / N^2` lifting `M <= N^2` to arbitrary domain size `M`).
    """
    n_bits = 256
    with localcontext() as ctx:
        ctx.prec = DECIMAL_PREC + 20
        ln2 = Decimal(2).ln()
        n_val = Decimal(1 << n_bits)
        cube_root_log2 = Decimal(n_bits) / Decimal(3)

        def lambda_cap(d_val: Decimal, s_val: Decimal) -> Decimal:
            lg_ratio = (d_val / s_val).ln() / ln2
            return (Decimal(4) / Decimal(3)) * lg_ratio + Decimal(15)

        def thm_10_1_max_log2(s_bits: int, target_prob: Decimal = Decimal("0.49")) -> Decimal:
            s_val = Decimal(1 << s_bits)
            lo = Decimal(80)
            hi = Decimal(105)
            for _ in range(160):
                mid = (lo + hi) / Decimal(2)
                t_val = (mid * ln2).exp()
                lam = lambda_cap(t_val, s_val)
                radicand = lam * lam * s_val * (t_val ** 8)
                cube_rt = (radicand.ln() / Decimal(3)).exp()
                bound = Decimal(54) * cube_rt / n_val
                if bound <= target_prob:
                    lo = mid
                else:
                    hi = mid
            return lo

        def thm_10_1_prob(s_bits: int, lg_t: Decimal) -> Decimal:
            s_val = Decimal(1 << s_bits)
            t_val = (lg_t * ln2).exp()
            lam = lambda_cap(t_val, s_val)
            cube_rt = ((lam * lam * s_val * (t_val ** 8)).ln() / Decimal(3)).exp()
            return Decimal(54) * cube_rt / n_val

        def thm_10_3_collision_prob_upper(
            s_bits: int,
            lg_t_str: str,
            ks: list[int],
            lg_inv_b1_str: str,
            qs_str: list[str],
        ) -> tuple[Decimal, Decimal]:
            s_int = 1 << s_bits
            s_val = Decimal(s_int)
            lg_t = Decimal(lg_t_str)
            t_int = int(((lg_t * ln2).exp()).to_integral_value(rounding=ROUND_FLOOR))

            prod_k = 1
            for k_val in ks:
                prod_k *= k_val
            t0_int = (t_int + prod_k - 1) // prod_k
            if t0_int < max(s_int, 40_000):
                raise ValueError("Theorem 10.3 precondition t0 >= max(S, 40000) violated")

            b1 = (-Decimal(lg_inv_b1_str) * ln2).exp()
            if b1 > Decimal("1e-4") / (Decimal(2 * t0_int).sqrt()):
                raise ValueError("Theorem 10.3 precondition b1 <= 1e-4 / sqrt(2*t0) violated")

            kappa = Decimal("0.36") * s_val + Decimal(11)

            def small_lambda(b_val: Decimal) -> Decimal:
                # lambda(b) = 17 + ln(max(M, b^-2)^(5/2) * N^(5/4) * b^2), with M = N^2 = 2^(2n)
                lg_b = b_val.ln() / ln2
                lg_max = max(Decimal(2 * n_bits), Decimal(-2) * lg_b)
                ln_inner = (
                    (Decimal(5) / Decimal(2)) * lg_max
                    + (Decimal(5) / Decimal(4)) * Decimal(n_bits)
                    + Decimal(2) * lg_b
                ) * ln2
                return Decimal(17) + ln_inner

            t_prev = Decimal(t0_int)
            a_prev = Decimal(0)
            e_prev = Decimal(0)
            sqrt2 = Decimal(2).sqrt()

            for idx, k_int in enumerate(ks):
                k_dec = Decimal(k_int)
                t_curr = k_dec * t_prev
                if idx == 0:
                    b_curr = b1
                    x_curr = (lambda_cap(t_curr, s_val) * Decimal(k_int + 1) * t_prev * b_curr) ** 2
                    r_val = Decimal(2500) * ((t_prev * b_curr) ** 2)
                    m_curr = (
                        max(Decimal("2.01") * t_prev * t_prev.sqrt() * b_curr, x_curr / Decimal(2) + Decimal(2) * r_val)
                        + r_val
                        + x_curr / Decimal(12)
                    )
                else:
                    q_curr = Decimal(qs_str[idx - 1])
                    b_curr = q_curr * (-q_curr).exp() / (sqrt2 * e_prev)
                    x_curr = (lambda_cap(t_curr, s_val) * Decimal(k_int + 1) * t_prev * b_curr) ** 2
                    m_curr = (
                        q_curr * a_prev / e_prev
                        - (Decimal(1) - q_curr).ln()
                        + x_curr / Decimal(6)
                    )

                a_curr = Decimal("1.14") * k_dec * (kappa + m_curr) / b_curr
                e_curr = Decimal("2.28") * k_dec * small_lambda(b_curr) / b_curr
                t_prev, a_prev, e_prev = t_curr, a_curr, e_curr

            p_col_m_le_n2 = ((Decimal(3) + Decimal("2.9") * a_prev) ** 2) / n_val
            # Proposition 6.18 (`LargeDomains`) extends `M <= N^2` to every domain size `M`
            large_domain_add = Decimal(27) * ((Decimal(2 * t_int + 2)) ** 3) / (n_val * n_val)
            return p_col_m_le_n2, p_col_m_le_n2 + large_domain_add

        # Table 3 parameters in Note 000095 `explicit.tex` lines 43 & 45:
        # Row (n=256, lg S=20): lg T = 91.1, K = (1200, 17*10^4), lg(1/b1) = 63.1, 100*q2 = 17
        # Row (n=256, lg S=40): lg T = 87.3, K = (22, 3300),      lg(1/b1) = 54.6, 100*q2 = 17
        p20_n2, p20_any = thm_10_3_collision_prob_upper(20, "91.1", [1_200, 170_000], "63.1", ["0.17"])
        p40_n2, p40_any = thm_10_3_collision_prob_upper(40, "87.3", [22, 3_300], "54.6", ["0.17"])
        thm_10_1_s20 = thm_10_1_max_log2(20, Decimal("0.49"))
        thm_10_1_s40 = thm_10_1_max_log2(40, Decimal("0.49"))
        thm_10_1_s53 = thm_10_1_max_log2(53, Decimal("0.50"))
        thm_10_1_p20 = thm_10_1_prob(20, Decimal(format_1dp(thm_10_1_s20, floor=True)))

        if not (p20_any < Decimal("0.5") and p40_any < Decimal("0.5")):
            raise AssertionError("Note 000095 Theorem 10.3 check failed p_col < 1/2")

    return {
        "output_bits": n_bits,
        "cube_root_log2_exact": str(Fraction(n_bits, 3)),
        "cube_root_log2_1dp": format_1dp(cube_root_log2, floor=False),
        "cube_root_required_memory_log2_1dp": format_1dp(cube_root_log2, floor=False),
        "s_2_20": {
            "memory_bits_log2": 20,
            "proved_queries_log2_1dp": "91.1",
            "thm_10_1_closed_log2_1dp": format_1dp(thm_10_1_s20, floor=True),
            "bht_curve_sqrt_n_over_s_log2_1dp": "118.0",
            "gain_over_cube_root_bits_1dp": format_1dp(Decimal("91.1") - cube_root_log2, floor=False),
            "verified_p_col_any_domain_upper": str(p20_any.quantize(Decimal("0.000001"))),
            "thm_10_1_p_at_closed_log2": str(thm_10_1_p20.quantize(Decimal("0.001"))),
        },
        "s_2_40": {
            "memory_bits_log2": 40,
            "proved_queries_log2_1dp": "87.3",
            "thm_10_1_closed_log2_1dp": format_1dp(thm_10_1_s40, floor=True),
            "bht_curve_sqrt_n_over_s_log2_1dp": "108.0",
            "gain_over_cube_root_bits_1dp": format_1dp(Decimal("87.3") - cube_root_log2, floor=False),
            "verified_p_col_any_domain_upper": str(p40_any.quantize(Decimal("0.000001"))),
        },
        "above_cube_root_up_to_memory_bits_log2": 53,
        "s_2_53_thm_10_1_log2": str(thm_10_1_s53.quantize(Decimal("0.0001"), rounding=ROUND_FLOOR)),
    }


def analyze_two_parent_pow() -> dict[str, Any]:
    """Question 5: Header -> BLAKE3 block mapping and single-PoW conditions across two parents."""
    # Exact 144-byte header layout (wave2 section 2.1) mapped onto BLAKE3 chunk 0 (sections 2.1, 2.4):
    header_fields = [
        ("nonce", 0, 32),
        ("prev_hash", 32, 64),
        ("tx_merkle_root", 64, 96),
        ("witness_commitment_root", 96, 128),
        ("timestamp_u64le", 128, 136),
        ("n_bits_u32le", 136, 140),
        ("version_u32le", 140, 144),
    ]
    blake3_blocks = []
    num_blocks = (HEADER_BYTES + BLAKE3_BLOCK_BYTES - 1) // BLAKE3_BLOCK_BYTES
    for blk_idx in range(num_blocks):
        blk_start = blk_idx * BLAKE3_BLOCK_BYTES
        blk_end = min(HEADER_BYTES, (blk_idx + 1) * BLAKE3_BLOCK_BYTES)
        flags = 0
        flag_names = []
        if blk_idx == 0:
            flags |= BLAKE3_FLAG_CHUNK_START
            flag_names.append("CHUNK_START")
        if blk_idx == num_blocks - 1:
            flags |= BLAKE3_FLAG_CHUNK_END | BLAKE3_FLAG_ROOT
            flag_names.extend(["CHUNK_END", "ROOT"])
        fields_in_blk = [
            {
                "name": name,
                "header_byte_range": [f_start, f_end],
                "block_byte_range": [f_start - blk_start, f_end - blk_start],
                "byte_len": f_end - f_start,
            }
            for name, f_start, f_end in header_fields
            if f_start < blk_end and f_end > blk_start
        ]
        blake3_blocks.append(
            {
                "block_index": blk_idx,
                "chunk_counter_t": 0,
                "header_byte_range": [blk_start, blk_end],
                "block_len_b": blk_end - blk_start,
                "zero_pad_bytes": BLAKE3_BLOCK_BYTES - (blk_end - blk_start),
                "domain_flags_int": flags,
                "domain_flags": " | ".join(flag_names) if flag_names else "0",
                "fields": fields_in_blk,
            }
        )

    failure_paths = [
        {
            "id": "path_2a_outer_sha3_filtered_collision",
            "mechanism": (
                "Find headers H_1 != H_2 (e.g. on parents P_1 != P_2) whose 97-byte outer inputs "
                "0x07 || BLAKE3(H_i) || nonce_i || SHA3-256(0x08 || H_i[32..144]) differ but share one "
                "SHA3-256 digest that meets min(T_1, T_2). Equal outer inputs would need equal nonces, "
                "equal BLAKE3 digests and a SHA3-256 collision on the 0x08 inputs, which costs "
                "2^256 * sqrt(W_max) with a generic BLAKE3. No BLAKE3 collision or claw alone shares a "
                "proof of work (wave2 v5.7, PowBindsStmt). The 2^128 * sqrt(W_max) figure assumes a "
                "generic BLAKE3: if BLAKE3 gave no protection at all (a constant function), one 0x08 "
                "collision on header[32..144], between headers on any two parents, makes the outer inputs "
                "equal for every shared nonce, so SHA3-256 alone gives the floor 2^128 + W_max"
            ),
            "failing_function_and_property": (
                "SHA3-256 collision resistance on 97-byte 0x07-tagged inputs, filtered by the target"
            ),
            "required_consensus_conditions": [
                "Each header H_i carries its own parent's required n_bits_i (section 3.3), valid timestamp_i (section 3.2), and height-h_i transactions (section 4.2)",
                "Shared digest satisfies pow_hash <= min(expand(n_bits_1), expand(n_bits_2)) (work W_max = 2^256 / (min(T_1, T_2) + 1))",
            ],
            "generic_cost": {
                "classical": "2^128 * sqrt(W_max) = 2^256 / sqrt(min(T_1, T_2) + 1) filtered birthday evaluations (>= 2^128)",
                "classical_if_blake3_constant": "2^128 + W_max (a 0x08 birthday collision on header[32..144] between headers on any two parents, then one shared nonce grind against min(T_1, T_2); the SHA3-256-only floor; no equal n_bits or heights needed)",
                "quantum_if_blake3_constant": "2^85.3 + (pi/4) * sqrt(W_max) queries (BHT for the 0x08 collision with 2^85.3 memory, then Grover; an attack cost, not a lower bound)",
                "quantum_bht_unlimited_mem": "~2^86.3 * W_max^(1/6) queries (an upper bound from BHT with a Grover-filtered table of 2^85.3 * W_max^(-1/3) entries; not a lower bound; the 2^20 and 2^40 memory floors of Note 000095 are not proved for SHA3-256 as built)",
            },
        },
        {
            "id": "path_2b_second_preimage_on_mined_block",
            "mechanism": (
                "Given an already-mined valid header H_1 on P_1, find H_2 on P_2 != P_1 whose outer "
                "0x07 input differs from H_1's but gives SHA3-256(0x07 || ...) == pow_hash(H_1). "
                "A BLAKE3 second preimage gives nothing, because the outer input also fixes the "
                "nonce and the 0x08 digest of the rest of the header"
            ),
            "failing_function_and_property": (
                "Second-preimage resistance of outer 0x07-tagged SHA3-256"
            ),
            "required_consensus_conditions": [
                "Existing digest pow_hash(H_1) (already <= expand(n_bits_1)) must also satisfy pow_hash(H_1) <= expand(n_bits_2) (automatic if T_1 <= T_2; conditional probability (T_2 + 1)/(T_1 + 1) if T_1 > T_2)",
                "H_2 carries P_2's required n_bits_2 (section 3.3), valid timestamp_2 (section 3.2), and valid body at height h_2",
            ],
            "generic_cost": {
                "classical": "2^256 evaluations (strictly costlier than honest mining W_2 = 2^256 / (T_2 + 1) <= 2^255 since MIN_TARGET = 1)",
                "quantum_serial_grover": "(pi/4) * 2^128 ~= 2^127.7 queries (2^128 scale)",
                "quantum_maxdepth_2_64": "2^192 total queries across 2^128 parallel runs (Zalka 1999 / NIST 4.A.5)",
            },
        },
        {
            "id": "path_1_parent_block_id_collision",
            "mechanism": (
                "Two distinct parents P_1 != P_2 have identical block_id = SHA3-256(0x06 || P_i), "
                "so literally the same 144-byte child header H_1 == H_2 names both via prev_hash"
            ),
            "failing_function_and_property": (
                "SHA3-256 collision resistance (attacker mines both P_1, P_2) or second-preimage "
                "resistance (P_1 honest) at domain tag 0x06"
            ),
            "required_consensus_conditions": [
                "Both P_1 and P_2 must themselves be valid blocks passing their own PoW (work W_P each)",
                "P_1 and P_2 must require the same child n_bits (section 3.3), allow H's timestamp (section 3.2), and share height h_1 == h_2 for Coinbase.block_height (section 4.2)",
            ],
            "generic_cost": {
                "classical_joint_parents": "2^128 * W_P parent PoW trials (2^128 valid parents needed for a 0x06 birthday collision)",
                "classical_honest_parent": "2^256 * W_{P_2} trials (2^256 for 0x06 second preimage alone)",
                "quantum_unfiltered_0x06": ">= 2^85.3 (unlimited mem, ideal-permutation model via Note 000094) for 0x06 collision alone before parent PoW; the 2^20 and 2^40 memory floors of Note 000095 are not proved for SHA3-256 as built",
            },
        },
    ]

    return {
        "can_single_pow_validate_two_different_parents": True,
        "iff_summary": (
            "Yes in principle, ONLY if a 256-bit collision or second-preimage property of SHA3-256 "
            "fails: two different headers with one pow_hash give a SHA3-256 collision on their 0x07 "
            "or 0x08 inputs whatever BLAKE3 does (wave2 v5.7, CodecSpec PowBindsStmt). Independent "
            "accidental satisfaction costs W_1 * W_2. The cheapest generic path, a target-filtered "
            "0x07 collision, costs 2^128 * sqrt(W) classically, more than mining two separate blocks "
            "(W_1 + W_2) whenever W < 2^254; the BHT attack (~2^86.3 * W^(1/6)) costs more than two "
            "Grover mining runs for every W <= 2^255 (an attack cost, not a proved lower bound). "
            "Those two figures assume a generic BLAKE3. If BLAKE3 gave no protection at all, SHA3-256 "
            "alone still costs 2^128 + W_max (a 0x08 collision between headers on any two parents, then "
            "one shared nonce grind), more than mining two blocks whenever W < 2^128."
        ),
        "header_bytes": HEADER_BYTES,
        "blake3_chunks": 1,
        "blake3_compression_blocks": blake3_blocks,
        "outer_sha3_256_input_bytes": 1 + 32 + 32 + 32,
        "outer_sha3_256_rate_bytes": SHA3_256_RATE_BYTES,
        "outer_sha3_256_permutations": 1,
        "context_sha3_256_input_bytes": 1 + HEADER_BYTES - 32,
        "context_sha3_256_permutations": 1,
        "block_id_sha3_256_input_bytes": 1 + HEADER_BYTES,
        "block_id_sha3_256_permutations": 2,
        "failure_paths": failure_paths,
    }


def build_report(cfg: Config) -> dict[str, Any]:
    """Build the complete five-part security-margin report and flat summary table."""
    q1 = compute_lifetime_targets(cfg)
    q2 = compute_multitarget_costs(cfg.target_bound_bits, cfg.maxdepth_bits)
    q3_512 = solve_note_000094_max_queries(512, Fraction(1, 2))
    q3_256 = solve_note_000094_max_queries(256, Fraction(1, 2))
    q4 = verify_note_000095_explicit_bounds()
    q5 = analyze_two_parent_pow()

    rows = [
        SummaryRow(
            section="1. Lifetime",
            metric=f"Mined blocks in {cfg.years} Julian years (T = {cfg.block_time_secs} s)",
            value=f"{q1['mined_blocks']:,}",
            log2_value=format_1dp(log2_decimal(q1["mined_blocks"])),
            classification="computed (spec)",
            citation="wave2 section 3.3.1 & section 5",
        ),
        SummaryRow(
            section="1. Lifetime",
            metric=f"Max transactions in {cfg.years} y (consensus weight <= 264/block)",
            value=f"{q1['txs_consensus_total']:,}",
            log2_value=format_1dp(log2_decimal(q1["txs_consensus_total"])),
            classification="computed (spec)",
            citation="wave2 sections 4.2 & 4.5",
        ),
        SummaryRow(
            section="1. Lifetime",
            metric=f"Max transactions in {cfg.years} y (wire framing <= 4,096/block)",
            value=f"{q1['txs_wire_total']:,}",
            log2_value=format_1dp(log2_decimal(q1["txs_wire_total"])),
            classification="computed (spec)",
            citation="wave2 section 4.2",
        ),
        SummaryRow(
            section="1. Lifetime",
            metric=f"Max distinct 256-bit L1 digests in {cfg.years} y (<= 4,100/block)",
            value=f"{q1['l1_distinct_digests_total']:,}",
            log2_value=format_1dp(log2_decimal(q1["l1_distinct_digests_total"])),
            classification="computed (spec)",
            citation="wave2 sections 2.1-2.3, 4.1-4.5; DomainMerkleSpec.lean",
        ),
        SummaryRow(
            section="1. Lifetime",
            metric=f"Max L1 256-bit hash evaluations in {cfg.years} y (<= 4,227/block)",
            value=f"{q1['l1_hash_evaluations_total']:,}",
            log2_value=format_1dp(log2_decimal(q1["l1_hash_evaluations_total"])),
            classification="computed (spec)",
            citation="wave2 sections 2.1-2.3, 4.4-4.5; DomainMerkleSpec.lean",
        ),
        SummaryRow(
            section="1. Lifetime",
            metric=f"Wire-ceiling L1 256-bit digests in {cfg.years} y (4,096 txs/block)",
            value=f"{q1['l1_wire_ceiling_distinct_total']:,}",
            log2_value=format_1dp(log2_decimal(q1["l1_wire_ceiling_distinct_total"])),
            classification="computed (spec)",
            citation="wave2 sections 4.2 & 4.5",
        ),
        SummaryRow(
            section="1. Lifetime",
            metric="Safe round upper bound M on all digests ever made",
            value=f"2^{cfg.target_bound_bits} ({q1['safe_upper_bound']:,})",
            log2_value=f"{cfg.target_bound_bits}.0",
            classification=(
                "assumed (conservative upper bound, "
                f">{int(q1['headroom_over_consensus_distinct']):,}x consensus max)"
            ),
            citation="Section 1 choice (bounds forks, mempool, wire & SLH-DSA calls)",
        ),
        SummaryRow(
            section="2. Multi-target",
            metric=f"Classical 2nd preimage vs M = 2^{cfg.target_bound_bits} targets (expected)",
            value=f"2^{q2['classical_expected_bits']} queries",
            log2_value=f"{q2['classical_expected_bits']}.0",
            classification="generic (classical random-oracle query model)",
            citation="Biham 2002; HRS16 section 2; FIPS 205 section 1.3",
        ),
        SummaryRow(
            section="2. Multi-target",
            metric=f"Grover 2nd preimage vs M = 2^{cfg.target_bound_bits} (unbounded depth, sqrt(N/M))",
            value=(
                f"2^{format_1dp(q2['grover_scale_log2'])} scale "
                f"((pi/4)*sqrt(N/M) ~= 2^{format_1dp(q2['grover_optimal_rotation_log2'])})"
            ),
            log2_value=format_1dp(q2["grover_scale_log2"]),
            classification="generic (quantum query model, free M-membership oracle)",
            citation="BBBV97; BBHT98 sections 2 & 4; Zalka 1999 section II",
        ),
        SummaryRow(
            section="2. Multi-target",
            metric=(
                f"Quantum 2nd preimage vs M = 2^{cfg.target_bound_bits}, "
                f"MAXDEPTH = 2^{cfg.maxdepth_bits} (query ceiling N/(M*D))"
            ),
            value=(
                f"2^{format_1dp(q2['maxdepth_query_model_log2'])} scale "
                f"((pi^2/16)*N/(M*D) ~= 2^{format_1dp(q2['maxdepth_partition_expected_log2'])})"
            ),
            log2_value=format_1dp(q2["maxdepth_query_model_log2"]),
            classification="generic (parallel quantum query model, free M-lookup)",
            citation="Zalka 1999 section IV; JMdW17; NIST PQC 4.A.5",
        ),
        SummaryRow(
            section="2. Multi-target",
            metric=f"Single-target parallel Grover floor at MAXDEPTH = 2^{cfg.maxdepth_bits} (N/D)",
            value=f"2^{format_1dp(q2['maxdepth_single_target_floor_log2'])} queries",
            log2_value=format_1dp(q2["maxdepth_single_target_floor_log2"]),
            classification="generic (parallel query model without free M-lookup)",
            citation="NIST PQC 4.A.5; Banegas-Bernstein 2017 section 7",
        ),
        SummaryRow(
            section="3. SHA-3 joint",
            metric="Joint quantum RO bound, min capacity c = 512 b (adv <= 1/2, floor / nearest)",
            value=f"2^{q3_512['log2_floor_1dp']} (exact root 2^{q3_512['log2_nearest_1dp']})",
            log2_value=q3_512["log2_floor_1dp"],
            classification="proved (quantum ideal-permutation indifferentiability, no advice)",
            citation="crypto-notes 000094 Thm 1.1, Thm 10.4, Cor 10.7, Table 1",
        ),
        SummaryRow(
            section="3. SHA-3 joint",
            metric="Joint quantum RO bound, min capacity c = 256 b (adv <= 1/2, floor / nearest)",
            value=f"2^{q3_256['log2_floor_1dp']} (exact root 2^{q3_256['log2_nearest_1dp']})",
            log2_value=q3_256["log2_floor_1dp"],
            classification="proved (quantum ideal-permutation indifferentiability, no advice)",
            citation="crypto-notes 000094 Thm 1.1, Thm 10.4, Cor 10.7, Table 1",
        ),
        SummaryRow(
            section="4. Q-collisions",
            metric="256-bit quantum collision cube-root figure N^(1/3) (needs ~2^85.3 mem)",
            value=f"2^{q4['cube_root_log2_1dp']} queries",
            log2_value=q4["cube_root_log2_1dp"],
            classification="generic / proved (quantum RO model, unlimited memory)",
            citation="Brassard-Hoyer-Tapp 1998; Zhandry 2015",
        ),
        SummaryRow(
            section="4. Q-collisions",
            metric="256-bit quantum collision with S = 2^20 bits of memory (p >= 1/2)",
            value=f"> 2^{q4['s_2_20']['proved_queries_log2_1dp']} queries (+5.8 b vs N^(1/3))",
            log2_value=q4["s_2_20"]["proved_queries_log2_1dp"],
            classification="proved (quantum RO query model, qubits + classical bits <= 2^20)",
            citation="crypto-notes 000095 Thm 10.3, Prop 6.18, Tables 2 & 3",
        ),
        SummaryRow(
            section="4. Q-collisions",
            metric="256-bit quantum collision with S = 2^40 bits of memory (p >= 1/2)",
            value=f"> 2^{q4['s_2_40']['proved_queries_log2_1dp']} queries (+2.0 b vs N^(1/3))",
            log2_value=q4["s_2_40"]["proved_queries_log2_1dp"],
            classification="proved (quantum RO query model, qubits + classical bits <= 2^40)",
            citation="crypto-notes 000095 Thm 10.3, Prop 6.18, Tables 2 & 3",
        ),
        SummaryRow(
            section="5. Shared PoW",
            metric="Cheapest generic shared-PoW path: target-filtered outer 0x07-SHA3 collision (generic BLAKE3)",
            value="2^128 * sqrt(W_max) classical (>= 2^128) / ~2^86.3 * W_max^(1/6) BHT",
            log2_value=">=128.0",
            classification="generic (random-oracle filtered birthday bound)",
            citation="wave2 sections 2.1-2.3 (v5.7), 3.3; CodecSpec PowBindsStmt; FIPS 202",
        ),
        SummaryRow(
            section="5. Shared PoW",
            metric="SHA3-256-only floor if BLAKE3 gave no protection (constant): 0x08 collision + one shared nonce grind (any two parents)",
            value="2^128 + W_max classical / 2^85.3 + (pi/4)*sqrt(W_max) BHT",
            log2_value="128.0",
            classification="generic (random-oracle birthday collision + PoW)",
            citation="wave2 sections 2.2-2.3 (v5.7), 3.3; CodecSpec PowBindsStmt and pow_needs_collision",
        ),
        SummaryRow(
            section="5. Shared PoW",
            metric="2nd preimage against an already-mined valid block (0x07-SHA3)",
            value="2^256 classical / 2^128 Grover / 2^192 at MAXDEPTH 2^64",
            log2_value="256.0",
            classification="generic (random-oracle single-target 2nd preimage)",
            citation="wave2 section 2.2 (v5.7); BBBV97; Zalka 1999; NIST PQC 4.A.5",
        ),
    ]

    return {
        "parameters": {
            "years": cfg.years,
            "block_time_secs": cfg.block_time_secs,
            "target_bound_bits": cfg.target_bound_bits,
            "maxdepth_bits": cfg.maxdepth_bits,
        },
        "section_1_lifetime_targets": {
            "blocks_per_julian_year": str(q1["blocks_per_julian_year"]),
            "mined_blocks": str(q1["mined_blocks"]),
            "total_blocks_with_genesis": str(q1["total_blocks_with_genesis"]),
            "max_consensus_txs_per_block": q1["max_consensus_txs_per_block"],
            "max_wire_txs_per_block": q1["max_wire_txs_per_block"],
            "txs_consensus_total": str(q1["txs_consensus_total"]),
            "txs_wire_total": str(q1["txs_wire_total"]),
            "per_block_l1_hashes": q1["per_block_l1_hashes"],
            "l1_distinct_digests_total": str(q1["l1_distinct_digests_total"]),
            "l1_hash_evaluations_total": str(q1["l1_hash_evaluations_total"]),
            "l1_wire_ceiling_distinct_total": str(q1["l1_wire_ceiling_distinct_total"]),
            "l1_plus_slh_internal_total": str(q1["l1_plus_slh_internal_total"]),
            "safe_upper_bound_bits": q1["safe_upper_bound_bits"],
            "safe_upper_bound": str(q1["safe_upper_bound"]),
            "headroom_over_consensus_distinct_ratio": str(q1["headroom_over_consensus_distinct"]),
            "headroom_over_wire_ceiling_ratio": str(q1["headroom_over_wire_ceiling"]),
            "headroom_over_slh_internal_ratio": str(q1["headroom_over_slh_internal"]),
            "status": {
                "counts_from_spec": "computed_from_spec",
                "safe_upper_bound": "assumed",
            },
        },
        "section_2_multitarget_second_preimage": {
            "output_bits": q2["output_bits"],
            "target_bound_bits": q2["target_bound_bits"],
            "maxdepth_bits": q2["maxdepth_bits"],
            "classical_expected_queries": str(q2["classical_expected_queries"]),
            "classical_expected_log2_1dp": f"{q2['classical_expected_bits']}.0",
            "classical_p50_log2_1dp": format_1dp(q2["classical_p50_log2"]),
            "grover_scale_log2_1dp": format_1dp(q2["grover_scale_log2"]),
            "grover_optimal_rotation_log2_1dp": format_1dp(q2["grover_optimal_rotation_log2"]),
            "grover_zalka_p50_lb_log2_1dp": format_1dp(q2["grover_zalka_p50_lb_log2"]),
            "maxdepth_binds": q2["maxdepth_binds"],
            "maxdepth_query_model_queries": (
                str(q2["maxdepth_query_model_queries"])
                if q2["maxdepth_query_model_queries"] is not None
                else None
            ),
            "maxdepth_query_model_log2_1dp": format_1dp(q2["maxdepth_query_model_log2"]),
            "maxdepth_partition_expected_log2_1dp": format_1dp(q2["maxdepth_partition_expected_log2"]),
            "maxdepth_parallel_instances_log2_1dp": format_1dp(q2["maxdepth_parallel_instances_log2"]),
            "maxdepth_single_target_floor_log2_1dp": format_1dp(q2["maxdepth_single_target_floor_log2"]),
            "status": "generic",
        },
        "section_3_sha3_joint_quantum_bound": {
            "theorem": "15 * q * sqrt((q + 4) / 2^c) <= 1/2",
            "model": (
                "Quantum indifferentiability in the quantum ideal-permutation model "
                "(superposition queries to random 1600-bit permutation phi, phi^-1 and sponge "
                "oracles; single stateful adversary without permutation-dependent advice; cost q "
                "counts total real-world phi and phi^-1 evaluations; Note 000094 Thm 1.1 / Cor 10.7)"
            ),
            "l1_sha3_members_in_use": [
                "SHA3-256 (r = 1088, c = 512; FIPS 202 Table 4)",
                "SHAKE256 inside SLH-DSA-SHAKE-128s (r = 1088, c = 512; FIPS 205 section 11.1)",
            ],
            "capacity_512": {
                "max_queries_int": str(q3_512["max_queries_int"]),
                "log2_floor_1dp": q3_512["log2_floor_1dp"],
                "log2_nearest_1dp": q3_512["log2_nearest_1dp"],
                "inner_collision_attack_log2_1dp": q3_512["inner_collision_attack_log2_1dp"],
                "status": "proved",
            },
            "capacity_256": {
                "max_queries_int": str(q3_256["max_queries_int"]),
                "log2_floor_1dp": q3_256["log2_floor_1dp"],
                "log2_nearest_1dp": q3_256["log2_nearest_1dp"],
                "inner_collision_attack_log2_1dp": q3_256["inner_collision_attack_log2_1dp"],
                "status": "proved",
            },
        },
        "section_4_quantum_collisions_and_memory": {
            **q4,
            "model": (
                "Quantum random-oracle (black-box uniform random function f : [M] -> [2^256]) "
                "query model for arbitrary M and collision probability >= 1/2, counting qubits "
                "and classical bits together as working memory S (Note 000095 section 3, Thm 10.3, Prop 6.18)"
            ),
            "status": "proved",
        },
        "section_5_one_pow_for_two_blocks": q5,
        "summary_table": [
            {
                "section": r.section,
                "metric": r.metric,
                "value": r.value,
                "log2": r.log2_value,
                "classification": r.classification,
                "citation": r.citation,
            }
            for r in rows
        ],
        "_raw": {
            "q1": q1,
            "q2": q2,
            "q3_512": q3_512,
            "q3_256": q3_256,
            "q4": q4,
            "q5": q5,
            "rows": rows,
        },
    }


def format_markdown_report(report: dict[str, Any]) -> str:
    """Render the human-readable security bounds report and Markdown summary table."""
    raw = report["_raw"]
    q1 = raw["q1"]
    q2 = raw["q2"]
    q3_512 = raw["q3_512"]
    q3_256 = raw["q3_256"]
    q4 = raw["q4"]
    q5 = raw["q5"]
    rows: list[SummaryRow] = raw["rows"]

    headroom_cons_dec = (
        Decimal(q1["headroom_over_consensus_distinct"].numerator)
        / Decimal(q1["headroom_over_consensus_distinct"].denominator)
    )
    headroom_wire_dec = (
        Decimal(q1["headroom_over_wire_ceiling"].numerator)
        / Decimal(q1["headroom_over_wire_ceiling"].denominator)
    )
    headroom_slh_dec = (
        Decimal(q1["headroom_over_slh_internal"].numerator)
        / Decimal(q1["headroom_over_slh_internal"].denominator)
    )

    lines: list[str] = []
    lines.append(f"Continuon / PQR Layer-1 Hash Security Bounds ({q1['years']}-Year Horizon)")
    lines.append("===============================================================")
    lines.append("")
    lines.append("Summary Table (every figure marked as generic, proved + model, computed, or assumed)")
    lines.append("------------------------------------------------------------------------------------")
    lines.append("| Section | Metric | Value | log2 | Status & Model | Source |")
    lines.append("| --- | --- | --- | ---: | --- | --- |")
    for r in rows:
        lines.append(
            f"| {r.section} | {r.metric} | `{r.value}` | `{r.log2_value}` | {r.classification} | {r.citation} |"
        )

    lines.append("")
    lines.append(f"1. Targets Over the Chain's Life ({q1['years']} Nominal Julian Years)")
    lines.append("-----------------------------------------------------------")
    lines.append(
        f"- Block spacing T = {q1['block_time_secs']} s (wave2 section 3.3.1), 1 Julian year = "
        f"31,557,600 s = {int(q1['blocks_per_julian_year']):,} blocks (wave2 section 5): "
        f"{q1['mined_blocks']:,} mined blocks (+1 unmined genesis = {q1['total_blocks_with_genesis']:,} blocks, "
        f"2^{format_1dp(log2_decimal(q1['mined_blocks']))}) [computed (spec)]."
    )
    lines.append(
        f"- Transactions in {q1['years']} years: up to {q1['txs_consensus_total']:,} "
        f"(2^{format_1dp(log2_decimal(q1['txs_consensus_total']))}) at the consensus weight-valid ceiling "
        f"of {q1['max_consensus_txs_per_block']} txs/block (1 Coinbase + 263 1-in/1-BurnData Spends = "
        f"{q1['max_consensus_txs_block_weight']:,} <= 2,097,152 weight, wave2 sections 4.2 & 4.5), or "
        f"{q1['txs_wire_total']:,} (2^{format_1dp(log2_decimal(q1['txs_wire_total']))}) at the wire framing "
        f"limit MAX_BLOCK_TXS = {q1['max_wire_txs_per_block']:,} [computed (spec)]."
    )
    d_shape = q1["per_block_l1_hashes"]["max_distinct_shape"]
    e_shape = q1["per_block_l1_hashes"]["max_evals_shape"]
    lines.append(
        f"- L1 256-bit hash outputs (SHA3-256 + BLAKE3): at most "
        f"{q1['per_block_l1_hashes']['max_distinct_per_block']:,} distinct new digests/block "
        f"(reached at {d_shape['tx_count']} txs, {d_shape['spendable_outputs']:,} Spendable outputs, "
        f"weight {d_shape['block_weight']:,}) => {q1['l1_distinct_digests_total']:,} "
        f"(2^{format_1dp(log2_decimal(q1['l1_distinct_digests_total']))}) in {q1['years']} years; "
        f"or {q1['per_block_l1_hashes']['max_evals_per_block']:,} evaluations/block "
        f"(at {e_shape['tx_count']} txs, {e_shape['spendable_outputs']} Spendable outputs, counting "
        f"unmemoized Merkle padding nodes and 0x30 spend checks) => {q1['l1_hash_evaluations_total']:,} "
        f"(2^{format_1dp(log2_decimal(q1['l1_hash_evaluations_total']))}) [computed (spec)]."
    )
    lines.append(
        f"- Chosen safe round upper bound: M = 2^{q1['safe_upper_bound_bits']} "
        f"({q1['safe_upper_bound']:,}) [assumed]. Why: clean even power of two giving "
        f"{format_1dp(headroom_cons_dec)}x headroom over the {q1['years']}-year consensus-valid L1 digest max "
        f"(covering orphaned forks, mempool relay, off-consensus 0x40..0x4F transcripts, and "
        f"multi-millennium life), {format_1dp(headroom_wire_dec)}x over the 4,096-tx wire ceiling "
        f"({q1['l1_wire_ceiling_distinct_total']:,}), and {format_1dp(headroom_slh_dec)}x even when "
        f"adding all <= 1,027,752 internal FIPS 205 SLH-DSA compressions/block "
        f"({q1['l1_plus_slh_internal_total']:,}). Treating all M digests as one target set is also "
        f"strictly conservative because wave2 section 2.3 prefixes every L1 SHA3-256 call with a "
        f"unique 1-byte domain tag."
    )

    lines.append("")
    lines.append(f"2. Multi-Target Second-Preimage Costs (256-bit Output, M = 2^{q2['target_bound_bits']} Targets)")
    lines.append("------------------------------------------------------------------------------")
    lines.append(
        f"- Classical generic cost: N / M = 2^256 / 2^{q2['target_bound_bits']} = "
        f"2^{q2['classical_expected_bits']}.0 expected queries "
        f"(50% success at (ln 2)*N/M ~= 2^{format_1dp(q2['classical_p50_log2'])}) "
        f"[generic, classical random-oracle model; Biham 2002, FIPS 205 section 1.3]."
    )
    lines.append(
        f"- Unbounded-depth Grover cost: sqrt(N / M) = 2^{format_1dp(q2['grover_scale_log2'])} query scale "
        f"(single-run optimal rotation floor((pi/4)*sqrt(N/M)) ~= 2^{format_1dp(q2['grover_optimal_rotation_log2'])}; "
        f"Zalka 1999 Thm 2.2 p = 1/2 lower bound ~= 2^{format_1dp(q2['grover_zalka_p50_lb_log2'])}) "
        f"[generic, quantum query model with uncharged M-target membership check; BBBV97, BBHT98 sections 2 & 4]."
    )
    lines.append(
        f"- Depth-limited quantum cost (MAXDEPTH = D = 2^{q2['maxdepth_bits']} sequential steps): "
        f"in the pure parallel quantum query model (Zalka 1999 section IV; JMdW17), each depth-D run "
        f"searches O(D^2) candidates with hit probability O(D^2 * M / N), requiring "
        f"P ~= 2^{format_1dp(q2['maxdepth_parallel_instances_log2'])} parallel runs and "
        f"Q_total = P * D = N / (M * D) = 2^{format_1dp(q2['maxdepth_query_model_log2'])} total queries "
        f"((pi^2/16)*N/(M*D) ~= 2^{format_1dp(q2['maxdepth_partition_expected_log2'])}) [generic, parallel "
        f"quantum query ceiling]. Without uncharged coherent lookup across 2^{q2['target_bound_bits']} targets, "
        f"single-target parallel Grover costs N / D = 2^{format_1dp(q2['maxdepth_single_target_floor_log2'])} "
        f"queries (NIST PQC section 4.A.5; Banegas-Bernstein 2017 section 7 lies strictly between "
        f"2^{format_1dp(q2['maxdepth_query_model_log2'])} and 2^{format_1dp(q2['maxdepth_single_target_floor_log2'])})."
    )

    lines.append("")
    lines.append("3. Joint Quantum Indifferentiability Bound of the SHA-3 Family (Note 000094)")
    lines.append("----------------------------------------------------------------------------")
    lines.append(
        "- Statement (crypto-notes Note 000094, Theorem 1.1 / Theorem 10.4 & Corollary 10.7 / section 10.4): "
        "distinct SHA-3, SHAKE, and cSHAKE functions sharing one random 1600-bit permutation phi are jointly "
        "indifferentiable from independent random oracles; one simulator (<= 3 RO queries per call) bounds "
        "every cost-q distinguisher's advantage by 15 * q * sqrt((q + 4) / 2^c), where c is the smallest "
        "capacity in use."
    )
    lines.append(
        "- Model: proved in the quantum ideal-permutation model (superposition forward/inverse queries to a "
        "uniform random permutation phi, phi^-1 and superposition sponge hash queries, single-stage game with "
        "one stateful quantum adversary and no permutation-dependent advice; q counts total real-world phi and "
        "phi^-1 calls; simulator gate overhead is O~(T^2 (r + c)) when composing with computational assumptions)."
    )
    lines.append(
        f"- Smallest capacity c = 512 bits (PQR L1 today: SHA3-256 has c = 512 in FIPS 202 Table 4, and "
        f"SLH-DSA-SHAKE-128s uses SHAKE256 with c = 512 in FIPS 205 section 11.1): for advantage <= 1/2, "
        f"log2(q) = {q3_512['log2_floor_1dp']} rounded down (Note 000094 Table 1) / {q3_512['log2_nearest_1dp']} "
        f"to nearest tenth (matching inner-collision attack c/3 = {q3_512['inner_collision_attack_log2_1dp']}) [proved]."
    )
    lines.append(
        f"- Smallest capacity c = 256 bits (if SHAKE128 / cSHAKE128 with c = 256 were ever added alongside "
        f"SHA3-256 / SHAKE256): for advantage <= 1/2, log2(q) = {q3_256['log2_floor_1dp']} rounded down "
        f"(Note 000094 Table 1) / {q3_256['log2_nearest_1dp']} to nearest tenth (inner-collision attack "
        f"c/3 = {q3_256['inner_collision_attack_log2_1dp']}) [proved]."
    )

    lines.append("")
    lines.append("4. Quantum Collisions and Memory for 256-bit Outputs (Note 000095)")
    lines.append("------------------------------------------------------------------")
    lines.append(
        f"- Often-quoted cube-root figure: N^(1/3) = 2^(256/3) ~= 2^{q4['cube_root_log2_1dp']} queries "
        f"(Brassard-Hoyer-Tapp 1998; Zhandry 2015), which requires storing a table of ~2^{q4['cube_root_log2_1dp']} "
        f"hash values (Corollary 10.2 proves O(N^(1/3)) queries require Omega(N^(1/3)) memory)."
    )
    lines.append(
        f"- Proved lower bounds for p_col >= 1/2 (Note 000095 Theorem 10.3, Proposition 6.18, Tables 2 & 3; "
        f"quantum random-oracle black-box query model, counting qubits + classical bits as memory S). "
        f"{NOTE_95_SCOPE}"
    )
    lines.append(
        f"  * S = 2^20 bits (~1 Mibit): T > 2^{q4['s_2_20']['proved_queries_log2_1dp']} queries "
        f"(+{q4['s_2_20']['gain_over_cube_root_bits_1dp']} bits / ~54.4x above 2^85.3; 1-level Thm 10.1 gives "
        f"> 2^{q4['s_2_20']['thm_10_1_closed_log2_1dp']}; BHT T^2*S = N curve is 2^{q4['s_2_20']['bht_curve_sqrt_n_over_s_log2_1dp']}; "
        f"independently verified p_col <= {q4['s_2_20']['verified_p_col_any_domain_upper']} < 1/2) [proved]."
    )
    lines.append(
        f"  * S = 2^40 bits (1 Tibit):  T > 2^{q4['s_2_40']['proved_queries_log2_1dp']} queries "
        f"(+{q4['s_2_40']['gain_over_cube_root_bits_1dp']} bits / ~3.9x above 2^85.3; 1-level Thm 10.1 gives "
        f"> 2^{q4['s_2_40']['thm_10_1_closed_log2_1dp']}; BHT T^2*S = N curve is 2^{q4['s_2_40']['bht_curve_sqrt_n_over_s_log2_1dp']}; "
        f"independently verified p_col <= {q4['s_2_40']['verified_p_col_any_domain_upper']} < 1/2) [proved]."
    )

    lines.append("")
    lines.append("5. One Proof of Work for Two Headers with Different Parents")
    lines.append("-----------------------------------------------------------")
    lines.append(f"- Answer: {q5['iff_summary']}")
    lines.append(
        "- BLAKE3 input-block layout of header_144B (144 B <= 1,024 B => single chunk t = 0, 3 x 64 B blocks, "
        "BLAKE3 sections 2.1-2.4 & Table 3; wave2 sections 2.1-2.2):"
    )
    for blk in q5["blake3_compression_blocks"]:
        field_desc = ", ".join(
            f"{f['name']}[{f['header_byte_range'][0]}..{f['header_byte_range'][1]}] ({f['byte_len']} B)"
            for f in blk["fields"]
        )
        lines.append(
            f"  * Block {blk['block_index']} (bytes {blk['header_byte_range'][0]}..{blk['header_byte_range'][1]}, "
            f"b = {blk['block_len_b']}, zero-pad = {blk['zero_pad_bytes']} B, flags = {blk['domain_flags']} = "
            f"{blk['domain_flags_int']}): {field_desc}."
        )
    lines.append(
        "- SHA3-256 stages: pow_hash(header) = SHA3-256(0x07 || BLAKE3(header_144B) || header[0..32] || context) "
        "with context = SHA3-256(0x08 || header[32..144]) (97 B and 113 B < 136 B rate => 1 Keccak-f[1600] "
        "permutation each; the context is computed once per template and timestamp); "
        "block_id(header) = SHA3-256(0x06 || header_144B) (145 B => 2 permutations)."
    )
    for fp in q5["failure_paths"]:
        lines.append(f"- [{fp['id']}] {fp['mechanism']}:")
        lines.append(f"  * Property failing: {fp['failing_function_and_property']}.")
        lines.append(f"  * Must also hold: {'; '.join(fp['required_consensus_conditions'])}.")
        cost_parts = ", ".join(f"{k}: {v}" for k, v in fp["generic_cost"].items())
        lines.append(f"  * Generic cost: {cost_parts}.")

    return "\n".join(lines)


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise InputError(f"duplicate JSON key {key!r} in config file")
        out[key] = val
    return out


def _require_strict_positive_int(obj: dict[str, Any], key: str, *, max_val: int) -> int:
    raw = obj[key]
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise InputError(f"config field {key!r} must be an exact integer, got {type(raw).__name__}")
    if raw < 1 or raw > max_val:
        raise InputError(f"config field {key!r} must be in 1..={max_val}, got {raw}")
    return raw


def load_untrusted_config(path_str: str) -> Config:
    """Read and validate an untrusted JSON configuration file cleanly without tracebacks."""
    path = Path(path_str)
    try:
        if not path.exists():
            raise InputError(f"config file does not exist: {path_str}")
        if path.is_dir():
            raise InputError(f"config path is a directory, expected a regular JSON file: {path_str}")
        size = path.stat().st_size
        if size > MAX_CONFIG_BYTES:
            raise InputError(f"config file exceeds {MAX_CONFIG_BYTES} bytes ({size} bytes): {path_str}")
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise InputError(f"cannot read config file {path_str}: {exc}") from None

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"config file {path_str} is not valid UTF-8: {exc}") from None

    def reject_float(num_str: str) -> Any:
        raise InputError(f"floating-point value {num_str!r} is not allowed; use exact integers")

    def reject_constant(const_str: str) -> Any:
        raise InputError(f"non-finite JSON constant {const_str!r} is not allowed")

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_float=reject_float,
            parse_constant=reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid JSON in {path_str}: {exc.msg} (line {exc.lineno}, column {exc.colno})") from None

    if not isinstance(parsed, dict):
        raise InputError(f"top-level JSON value in {path_str} must be an object, got {type(parsed).__name__}")

    allowed_keys = {"years", "block_time_secs", "target_bound_bits", "maxdepth_bits"}
    unknown = sorted(set(parsed.keys()) - allowed_keys)
    if unknown:
        raise InputError(f"unknown config field(s) in {path_str}: {', '.join(unknown)}")

    years = _require_strict_positive_int(parsed, "years", max_val=1_000_000) if "years" in parsed else DEFAULT_YEARS
    block_time = (
        _require_strict_positive_int(parsed, "block_time_secs", max_val=86_400)
        if "block_time_secs" in parsed
        else DEFAULT_BLOCK_TIME_SECS
    )
    target_bits = (
        _require_strict_positive_int(parsed, "target_bound_bits", max_val=HASH_OUTPUT_BITS - 1)
        if "target_bound_bits" in parsed
        else DEFAULT_TARGET_BOUND_BITS
    )
    maxdepth_bits = (
        _require_strict_positive_int(parsed, "maxdepth_bits", max_val=HASH_OUTPUT_BITS)
        if "maxdepth_bits" in parsed
        else DEFAULT_MAXDEPTH_BITS
    )
    return Config(
        years=years,
        block_time_secs=block_time,
        target_bound_bits=target_bits,
        maxdepth_bits=maxdepth_bits,
    )


def parse_cli_args(argv: list[str]) -> tuple[Config, bool, bool]:
    """Parse CLI arguments strictly without emitting Python tracebacks."""
    as_json = False
    config_path: str | None = None
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("-h", "--help"):
            return Config(), False, True
        if arg == "--json":
            as_json = True
            i += 1
        elif arg == "--config":
            if i + 1 >= len(argv):
                raise InputError("--config requires a path to a JSON file")
            config_path = argv[i + 1]
            i += 2
        elif arg.startswith("--config="):
            config_path = arg.split("=", 1)[1]
            if not config_path:
                raise InputError("--config requires a non-empty path")
            i += 1
        else:
            raise InputError(f"unknown argument {arg!r} (expected --json, --config <file>, or --help)")

    cfg = load_untrusted_config(config_path) if config_path is not None else Config()
    return cfg, as_json, False


def main(argv: list[str] | None = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    try:
        cfg, as_json, show_help = parse_cli_args(raw_args)
        if show_help:
            print("usage: hash_margins.py [--json] [--config <path.json>]")
            return 0
        report = build_report(cfg)
        if as_json:
            serializable = {k: v for k, v in report.items() if k != "_raw"}
            print(json.dumps(serializable, indent=2, sort_keys=False))
        else:
            print(format_markdown_report(report))
        return 0
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0
    except Exception as exc:  # pragma: no cover - defensive fail-closed guard
        print(f"error: internal failure ({exc})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
