#!/usr/bin/env python3
"""Independent recomputation of Testnet v0 block, input, output and data limits.

Sources:
- rfcs/specs/wave2-tier1-consensus.md (v5.4 on main), sections 4.1-4.5 and 8
- lean/wire-codec/WireCodec/CodecSpec.lean on PR #427 (v5.5 wire format spec)

All calculations use exact integer and rational (fractions.Fraction) arithmetic
with zero floating-point operations and zero external dependencies.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, NoReturn


# ---------------------------------------------------------------------------
# Consensus & wire constants (CodecSpec.lean and wave2-tier1-consensus.md §4)
# ---------------------------------------------------------------------------

MAX_U32 = (1 << 32) - 1
MAX_U64 = (1 << 64) - 1

MAX_CONSENSUS_TIMESTAMP = 1 << 40
MAX_SUPPLY_ATOMS = 2_100_000_000_000_000
MAX_BURN_PAYLOAD = 80
MAX_MINER_TAG = 100
MAX_TX_INPUTS = 1024
MAX_TX_OUTPUTS = 1024
# The most signed inputs --check-json builds: one more than fits a block (264), so an
# over-weight block is still reported as such rather than refused.
MAX_FILE_INPUTS = 265
MAX_BLOCK_TXS = 4096
PUBKEY_BYTES = 32
SIGNATURE_BYTES = 7856
HEADER_BYTES = 144

MAX_TARGET = 1 << 252
MIN_NBITS = 0x0101_0000
MAX_NBITS = 0x2010_0000

# §4.5 Block weight constants
W_MAX = 2_097_152
B_MAX = 2_097_152
S_OUT_WEIGHT = 471

SCHEME_SHA2_128S = 0x01
SCHEME_SHAKE_128S = 0x02
VALID_SCHEME_IDS = (SCHEME_SHA2_128S, SCHEME_SHAKE_128S)

# SighashPreimage byte length:
# - wave2-tier1-consensus.md v5.4 (on main): 227 B
# - CodecSpec.lean on PR #427 (v5.5, adds trailing witness_form = 0x00): 228 B
SIGHASH_PREIMAGE_BYTES_LEAN = 228
SIGHASH_PREIMAGE_BYTES_WAVE2_V54 = 227

MAX_UNTRUSTED_FILE_BYTES = 16 * 1024 * 1024


class CodecError(ValueError):
    """Raised when wire encoding, decoding, or untrusted input validation fails."""


def _require_exact_int(value: Any, name: str) -> int:
    """Accept Python int only; reject bool (which subclasses int) and float."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise CodecError(f"{name} must be an integer, got {type(value).__name__}")
    return value


def _require_bytes_len(data: Any, expected_len: int, name: str) -> bytes:
    if not isinstance(data, (bytes, bytearray)):
        raise CodecError(f"{name} must be bytes")
    raw = bytes(data)
    if len(raw) != expected_len:
        raise CodecError(f"{name} must be {expected_len} bytes, got {len(raw)}")
    return raw


def format_percent_exact(ratio: Fraction, decimals: int = 6) -> str:
    """Format 100 * ratio to `decimals` places using exact integer rounding."""
    if decimals < 0:
        raise ValueError("decimals must be non-negative")
    scale = 10 ** decimals
    # Round half to nearest (half up for non-negative ratios) in exact integers:
    scaled_num = ratio.numerator * 100 * scale
    den = ratio.denominator
    quotient, remainder = divmod(scaled_num, den)
    if 2 * remainder >= den:
        quotient += 1
    whole, frac = divmod(quotient, scale)
    if decimals == 0:
        return f"{whole}%"
    return f"{whole}.{frac:0{decimals}d}%"


def format_ratio_exact(ratio: Fraction, decimals: int = 8) -> str:
    """Format ratio to `decimals` places using exact integer rounding."""
    scale = 10 ** decimals
    quotient, remainder = divmod(ratio.numerator * scale, ratio.denominator)
    if 2 * remainder >= ratio.denominator:
        quotient += 1
    whole, frac = divmod(quotient, scale)
    return f"{whole}.{frac:0{decimals}d}"


# ---------------------------------------------------------------------------
# Primitives: little-endian integers, compactSize, canonicalNBits, SHA3-256
# ---------------------------------------------------------------------------

def encode_u32le(n: int) -> bytes:
    n = _require_exact_int(n, "u32")
    if not (0 <= n <= MAX_U32):
        raise CodecError(f"u32 out of range: {n}")
    return n.to_bytes(4, "little")


def decode_u32le(buf: bytes, offset: int = 0) -> tuple[int, int]:
    if offset + 4 > len(buf):
        raise CodecError("unexpected EOF reading u32le")
    return int.from_bytes(buf[offset : offset + 4], "little"), offset + 4


def encode_u64le(n: int) -> bytes:
    n = _require_exact_int(n, "u64")
    if not (0 <= n <= MAX_U64):
        raise CodecError(f"u64 out of range: {n}")
    return n.to_bytes(8, "little")


def decode_u64le(buf: bytes, offset: int = 0) -> tuple[int, int]:
    if offset + 8 > len(buf):
        raise CodecError("unexpected EOF reading u64le")
    return int.from_bytes(buf[offset : offset + 8], "little"), offset + 8


def compact_size_len(n: int) -> int:
    """Wire length of compactSize(n) per CodecSpec.lean `compactSizeLength`."""
    n = _require_exact_int(n, "compactSize")
    if not (0 <= n <= MAX_U64):
        raise CodecError(f"compactSize out of u64 range: {n}")
    if n < 0xFD:
        return 1
    if n < (1 << 16):
        return 3
    if n < (1 << 32):
        return 5
    return 9


def encode_compact_size(n: int) -> bytes:
    """Encode compactSize(n) in shortest canonical form (CodecSpec.lean)."""
    n = _require_exact_int(n, "compactSize")
    if not (0 <= n <= MAX_U64):
        raise CodecError(f"compactSize out of u64 range: {n}")
    if n < 0xFD:
        return bytes([n])
    if n < (1 << 16):
        return b"\xfd" + n.to_bytes(2, "little")
    if n < (1 << 32):
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def decode_compact_size(buf: bytes, offset: int = 0) -> tuple[int, int]:
    """Decode compactSize, rejecting non-shortest forms (CodecSpec.lean)."""
    if offset >= len(buf):
        raise CodecError("unexpected EOF reading compactSize")
    first = buf[offset]
    offset += 1
    if first < 0xFD:
        return first, offset
    if first == 0xFD:
        if offset + 2 > len(buf):
            raise CodecError("unexpected EOF in 2-byte compactSize")
        val = int.from_bytes(buf[offset : offset + 2], "little")
        if val < 0xFD:
            raise CodecError(f"non-canonical compactSize 0xfd for {val}")
        return val, offset + 2
    if first == 0xFE:
        if offset + 4 > len(buf):
            raise CodecError("unexpected EOF in 4-byte compactSize")
        val = int.from_bytes(buf[offset : offset + 4], "little")
        if val < (1 << 16):
            raise CodecError(f"non-canonical compactSize 0xfe for {val}")
        return val, offset + 4
    if offset + 8 > len(buf):
        raise CodecError("unexpected EOF in 8-byte compactSize")
    val = int.from_bytes(buf[offset : offset + 8], "little")
    if val < (1 << 32):
        raise CodecError(f"non-canonical compactSize 0xff for {val}")
    return val, offset + 8


def nbits_expand(n: int) -> int:
    """CodecSpec.lean `expand`: mant * 256^(exp - 3) with 23-bit mantissa."""
    n = _require_exact_int(n, "n_bits")
    exp = n >> 24
    mant = (n & 0x00FF_FFFF) % (1 << 23)
    if exp <= 3:
        return mant // (256 ** (3 - exp))
    return mant * (256 ** (exp - 3))


def _byte_len(t: int) -> int:
    if t <= 0:
        return 0
    length = 0
    cur = t
    while cur > 0:
        length += 1
        cur //= 256
    return length


def nbits_compress(t: int) -> int:
    """CodecSpec.lean `compress`."""
    t = _require_exact_int(t, "target")
    if t < 0:
        raise CodecError("target must be non-negative")
    s = _byte_len(t)
    if s <= 3:
        c = t * (256 ** (3 - s))
    else:
        c = t // (256 ** (s - 3))
    if c < (1 << 23):
        return c + s * (1 << 24)
    return (c // 256) + (s + 1) * (1 << 24)


def is_canonical_nbits(n: int) -> bool:
    """CodecSpec.lean `canonicalNBits` (§3.3)."""
    n = _require_exact_int(n, "n_bits")
    if not (0 <= n <= MAX_U32):
        return False
    exp = n >> 24
    mant = n & 0x00FF_FFFF
    if not (1 <= exp <= 32):
        return False
    if mant == 0 or mant >= (1 << 23):
        return False
    expanded = nbits_expand(n)
    return nbits_compress(expanded) == n and expanded <= MAX_TARGET


def sha3_256(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def domain_merkle_root(leaves: list[bytes]) -> bytes:
    """§2.1 / DomainMerkleSpec: leaf tag 0x00, node tag 0x01, padding [0x02]."""
    if not leaves:
        raise CodecError("domain_merkle_root requires at least 1 leaf")
    level = [sha3_256(b"\x00" + _require_bytes_len(leaf, 32, "leaf")) for leaf in leaves]
    padding = sha3_256(b"\x02")
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(padding)
        next_level = []
        for i in range(0, len(level), 2):
            next_level.append(sha3_256(b"\x01" + level[i] + level[i + 1]))
        level = next_level
    return level[0]


# ---------------------------------------------------------------------------
# Wire data types & bijective codecs (CodecSpec.lean)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BlockHeader:
    nonce: bytes
    prev_hash: bytes
    tx_merkle_root: bytes
    witness_commitment_root: bytes
    timestamp: int
    n_bits: int

    def validate(self) -> None:
        _require_bytes_len(self.nonce, 32, "nonce")
        _require_bytes_len(self.prev_hash, 32, "prev_hash")
        _require_bytes_len(self.tx_merkle_root, 32, "tx_merkle_root")
        _require_bytes_len(self.witness_commitment_root, 32, "witness_commitment_root")
        ts = _require_exact_int(self.timestamp, "timestamp")
        if not (0 <= ts <= MAX_CONSENSUS_TIMESTAMP):
            raise CodecError(f"timestamp out of range: {ts}")
        nb = _require_exact_int(self.n_bits, "n_bits")
        if not is_canonical_nbits(nb):
            raise CodecError(f"non-canonical n_bits: {nb:#010x}")


@dataclass(frozen=True)
class SpendableOut:
    amount: int
    locking_digest: bytes

    def validate(self) -> None:
        amt = _require_exact_int(self.amount, "Spendable.amount")
        if not (1 <= amt <= MAX_SUPPLY_ATOMS):
            raise CodecError(f"Spendable amount out of range 1..=MAX_SUPPLY_ATOMS: {amt}")
        _require_bytes_len(self.locking_digest, 32, "locking_digest")


@dataclass(frozen=True)
class BurnDataOut:
    burn_amount: int
    payload: bytes

    def validate(self) -> None:
        amt = _require_exact_int(self.burn_amount, "BurnData.burn_amount")
        if not (0 <= amt <= MAX_SUPPLY_ATOMS):
            raise CodecError(f"BurnData amount out of range 0..=MAX_SUPPLY_ATOMS: {amt}")
        if not isinstance(self.payload, (bytes, bytearray)):
            raise CodecError("BurnData.payload must be bytes")
        if len(self.payload) > MAX_BURN_PAYLOAD:
            raise CodecError(f"BurnData payload exceeds {MAX_BURN_PAYLOAD} B: {len(self.payload)}")


TxOut = SpendableOut | BurnDataOut


@dataclass(frozen=True)
class TxIn:
    prev_txid: bytes
    prev_vout: int
    min_input_age_blocks: int

    def validate(self) -> None:
        _require_bytes_len(self.prev_txid, 32, "prev_txid")
        vout = _require_exact_int(self.prev_vout, "prev_vout")
        if not (0 <= vout <= MAX_U32):
            raise CodecError(f"prev_vout out of range: {vout}")
        age = _require_exact_int(self.min_input_age_blocks, "min_input_age_blocks")
        if not (0 <= age <= MAX_U32):
            raise CodecError(f"min_input_age_blocks out of range: {age}")


@dataclass(frozen=True)
class CoinbaseTx:
    block_height: int
    miner_tag: bytes
    outputs: tuple[TxOut, ...]

    def validate(self) -> None:
        h = _require_exact_int(self.block_height, "block_height")
        if not (0 <= h <= MAX_U64):
            raise CodecError(f"block_height out of range: {h}")
        if not isinstance(self.miner_tag, (bytes, bytearray)):
            raise CodecError("miner_tag must be bytes")
        if len(self.miner_tag) > MAX_MINER_TAG:
            raise CodecError(f"miner_tag exceeds {MAX_MINER_TAG} B: {len(self.miner_tag)}")
        if len(self.outputs) > MAX_TX_OUTPUTS:
            raise CodecError(f"Coinbase outputs exceed {MAX_TX_OUTPUTS}: {len(self.outputs)}")
        for out in self.outputs:
            if not isinstance(out, SpendableOut):
                raise CodecError("Coinbase outputs must all be Spendable")
            out.validate()
        if h == 0 and len(self.outputs) != 0:
            raise CodecError("height-0 Coinbase must have 0 outputs")


@dataclass(frozen=True)
class SpendTx:
    min_spend_height: int
    inputs: tuple[TxIn, ...]
    outputs: tuple[TxOut, ...]

    def validate(self) -> None:
        h = _require_exact_int(self.min_spend_height, "min_spend_height")
        if not (0 <= h <= MAX_U64):
            raise CodecError(f"min_spend_height out of range: {h}")
        if not (1 <= len(self.inputs) <= MAX_TX_INPUTS):
            raise CodecError(f"Spend inputs count must be in 1..={MAX_TX_INPUTS}, got {len(self.inputs)}")
        if not (1 <= len(self.outputs) <= MAX_TX_OUTPUTS):
            raise CodecError(f"Spend outputs count must be in 1..={MAX_TX_OUTPUTS}, got {len(self.outputs)}")
        for tx_in in self.inputs:
            tx_in.validate()
        for tx_out in self.outputs:
            tx_out.validate()


BaseTx = CoinbaseTx | SpendTx


@dataclass(frozen=True)
class InputWitness:
    scheme_id: int
    pubkey: bytes
    signature: bytes

    def validate(self) -> None:
        sid = _require_exact_int(self.scheme_id, "scheme_id")
        if sid not in VALID_SCHEME_IDS:
            raise CodecError(f"unknown scheme_id: {sid:#x}")
        _require_bytes_len(self.pubkey, PUBKEY_BYTES, "pubkey")
        _require_bytes_len(self.signature, SIGNATURE_BYTES, "signature")


@dataclass(frozen=True)
class Transaction:
    base: BaseTx
    witness: tuple[InputWitness, ...]

    def validate(self) -> None:
        self.base.validate()
        if len(self.witness) > MAX_TX_INPUTS:
            raise CodecError(f"TxWitness exceeds {MAX_TX_INPUTS}")
        for w in self.witness:
            w.validate()
        if isinstance(self.base, CoinbaseTx):
            if len(self.witness) != 0:
                raise CodecError("Coinbase transaction must have 0 witnesses")
        elif isinstance(self.base, SpendTx):
            if len(self.witness) != len(self.base.inputs):
                raise CodecError("Spend witness count must equal inputs count")
        else:
            raise CodecError("unknown BaseTx variant")


@dataclass(frozen=True)
class Block:
    header: BlockHeader
    txs: tuple[Transaction, ...]

    def validate_wire(self) -> None:
        """CodecSpec.lean wire rules only."""
        self.header.validate()
        if not (1 <= len(self.txs) <= MAX_BLOCK_TXS):
            raise CodecError(f"Block txs count must be in 1..={MAX_BLOCK_TXS}, got {len(self.txs)}")
        for tx in self.txs:
            tx.validate()

    def validate_consensus_framing(self) -> None:
        """wave2-tier1-consensus.md §4.2 transaction structure rules."""
        self.validate_wire()
        if not isinstance(self.txs[0].base, CoinbaseTx):
            raise CodecError("txs[0] must be a Coinbase transaction")
        for idx, tx in enumerate(self.txs[1:], start=1):
            if not isinstance(tx.base, SpendTx):
                raise CodecError(f"txs[{idx}] must be a Spend transaction")


@dataclass(frozen=True)
class SighashPreimage:
    genesis_id: bytes
    min_spend_height: int
    prevouts_digest: bytes
    amounts_digest: bytes
    locking_digests_digest: bytes
    input_ages_digest: bytes
    outputs_digest: bytes
    total_input_atoms: int
    fee_atoms: int
    input_index: int
    scheme_id: int

    def validate(self) -> None:
        _require_bytes_len(self.genesis_id, 32, "genesis_id")
        if not (0 <= _require_exact_int(self.min_spend_height, "min_spend_height") <= MAX_U64):
            raise CodecError("min_spend_height out of range")
        _require_bytes_len(self.prevouts_digest, 32, "prevouts_digest")
        _require_bytes_len(self.amounts_digest, 32, "amounts_digest")
        _require_bytes_len(self.locking_digests_digest, 32, "locking_digests_digest")
        _require_bytes_len(self.input_ages_digest, 32, "input_ages_digest")
        _require_bytes_len(self.outputs_digest, 32, "outputs_digest")
        if not (0 <= _require_exact_int(self.total_input_atoms, "total_input_atoms") <= MAX_U64):
            raise CodecError("total_input_atoms out of range")
        if not (0 <= _require_exact_int(self.fee_atoms, "fee_atoms") <= MAX_U64):
            raise CodecError("fee_atoms out of range")
        if not (0 <= _require_exact_int(self.input_index, "input_index") <= MAX_U32):
            raise CodecError("input_index out of range")
        if _require_exact_int(self.scheme_id, "scheme_id") not in VALID_SCHEME_IDS:
            raise CodecError("invalid scheme_id")


def encode_header(header: BlockHeader) -> bytes:
    header.validate()
    return (
        bytes(header.nonce)
        + bytes(header.prev_hash)
        + bytes(header.tx_merkle_root)
        + bytes(header.witness_commitment_root)
        + encode_u64le(header.timestamp)
        + encode_u32le(header.n_bits)
        + encode_u32le(1)
    )


def decode_header(buf: bytes, offset: int = 0) -> tuple[BlockHeader, int]:
    if offset + HEADER_BYTES > len(buf):
        raise CodecError("unexpected EOF reading BlockHeader")
    nonce = buf[offset : offset + 32]
    prev_hash = buf[offset + 32 : offset + 64]
    tx_root = buf[offset + 64 : offset + 96]
    wit_root = buf[offset + 96 : offset + 128]
    timestamp, _ = decode_u64le(buf, offset + 128)
    n_bits, _ = decode_u32le(buf, offset + 136)
    version, next_off = decode_u32le(buf, offset + 140)
    if version != 1:
        raise CodecError(f"invalid header version: {version}")
    hdr = BlockHeader(nonce, prev_hash, tx_root, wit_root, timestamp, n_bits)
    hdr.validate()
    return hdr, next_off


def encode_tx_out(out: TxOut) -> bytes:
    out.validate()
    if isinstance(out, SpendableOut):
        return b"\x00" + encode_u64le(out.amount) + bytes(out.locking_digest)
    if isinstance(out, BurnDataOut):
        payload = bytes(out.payload)
        return b"\x01" + encode_u64le(out.burn_amount) + encode_compact_size(len(payload)) + payload
    raise CodecError("unknown TxOut variant")


def decode_tx_out(buf: bytes, offset: int = 0) -> tuple[TxOut, int]:
    if offset >= len(buf):
        raise CodecError("unexpected EOF reading TxOut tag")
    tag = buf[offset]
    offset += 1
    if tag == 0x00:
        amount, offset = decode_u64le(buf, offset)
        if offset + 32 > len(buf):
            raise CodecError("unexpected EOF reading Spendable locking_digest")
        digest = buf[offset : offset + 32]
        out = SpendableOut(amount, digest)
        out.validate()
        return out, offset + 32
    if tag == 0x01:
        burn_amount, offset = decode_u64le(buf, offset)
        plen, offset = decode_compact_size(buf, offset)
        if plen > MAX_BURN_PAYLOAD:
            raise CodecError(f"BurnData payload length {plen} exceeds {MAX_BURN_PAYLOAD}")
        if offset + plen > len(buf):
            raise CodecError("unexpected EOF reading BurnData payload")
        out_b = BurnDataOut(burn_amount, buf[offset : offset + plen])
        out_b.validate()
        return out_b, offset + plen
    raise CodecError(f"unknown TxOut tag: {tag:#x}")


def encode_tx_in(tx_in: TxIn) -> bytes:
    tx_in.validate()
    return (
        bytes(tx_in.prev_txid)
        + encode_u32le(tx_in.prev_vout)
        + encode_u32le(tx_in.min_input_age_blocks)
    )


def decode_tx_in(buf: bytes, offset: int = 0) -> tuple[TxIn, int]:
    if offset + 40 > len(buf):
        raise CodecError("unexpected EOF reading TxIn")
    prev_txid = buf[offset : offset + 32]
    prev_vout, _ = decode_u32le(buf, offset + 32)
    min_age, next_off = decode_u32le(buf, offset + 36)
    tx_in = TxIn(prev_txid, prev_vout, min_age)
    tx_in.validate()
    return tx_in, next_off


def encode_base_tx(base: BaseTx) -> bytes:
    base.validate()
    if isinstance(base, CoinbaseTx):
        tag_bytes = bytes(base.miner_tag)
        return (
            b"\x00"
            + encode_u64le(base.block_height)
            + encode_compact_size(len(tag_bytes))
            + tag_bytes
            + encode_compact_size(len(base.outputs))
            + b"".join(encode_tx_out(o) for o in base.outputs)
        )
    if isinstance(base, SpendTx):
        return (
            b"\x01"
            + encode_u32le(1)
            + encode_u64le(base.min_spend_height)
            + encode_compact_size(len(base.inputs))
            + b"".join(encode_tx_in(i) for i in base.inputs)
            + encode_compact_size(len(base.outputs))
            + b"".join(encode_tx_out(o) for o in base.outputs)
        )
    raise CodecError("unknown BaseTx variant")


def decode_base_tx(buf: bytes, offset: int = 0) -> tuple[BaseTx, int]:
    if offset >= len(buf):
        raise CodecError("unexpected EOF reading BaseTx tag")
    tag = buf[offset]
    offset += 1
    if tag == 0x00:
        height, offset = decode_u64le(buf, offset)
        tlen, offset = decode_compact_size(buf, offset)
        if tlen > MAX_MINER_TAG:
            raise CodecError(f"miner_tag length {tlen} exceeds {MAX_MINER_TAG}")
        if offset + tlen > len(buf):
            raise CodecError("unexpected EOF reading miner_tag")
        miner_tag = buf[offset : offset + tlen]
        offset += tlen
        out_count, offset = decode_compact_size(buf, offset)
        if out_count > MAX_TX_OUTPUTS:
            raise CodecError(f"Coinbase output count {out_count} exceeds {MAX_TX_OUTPUTS}")
        outs: list[TxOut] = []
        for _ in range(out_count):
            o, offset = decode_tx_out(buf, offset)
            outs.append(o)
        cb = CoinbaseTx(height, miner_tag, tuple(outs))
        cb.validate()
        return cb, offset
    if tag == 0x01:
        tx_ver, offset = decode_u32le(buf, offset)
        if tx_ver != 1:
            raise CodecError(f"invalid Spend tx_version: {tx_ver}")
        min_height, offset = decode_u64le(buf, offset)
        in_count, offset = decode_compact_size(buf, offset)
        if not (1 <= in_count <= MAX_TX_INPUTS):
            raise CodecError(f"Spend input count {in_count} outside 1..={MAX_TX_INPUTS}")
        ins: list[TxIn] = []
        for _ in range(in_count):
            tx_in, offset = decode_tx_in(buf, offset)
            ins.append(tx_in)
        out_count, offset = decode_compact_size(buf, offset)
        if not (1 <= out_count <= MAX_TX_OUTPUTS):
            raise CodecError(f"Spend output count {out_count} outside 1..={MAX_TX_OUTPUTS}")
        outs_s: list[TxOut] = []
        for _ in range(out_count):
            o, offset = decode_tx_out(buf, offset)
            outs_s.append(o)
        sp = SpendTx(min_height, tuple(ins), tuple(outs_s))
        sp.validate()
        return sp, offset
    raise CodecError(f"unknown BaseTx tag: {tag:#x}")


def encode_input_witness(wit: InputWitness) -> bytes:
    wit.validate()
    return b"\x00" + bytes([wit.scheme_id]) + bytes(wit.pubkey) + bytes(wit.signature)


def decode_input_witness(buf: bytes, offset: int = 0) -> tuple[InputWitness, int]:
    if offset + 2 + PUBKEY_BYTES + SIGNATURE_BYTES > len(buf):
        raise CodecError("unexpected EOF reading InputWitness")
    template_tag = buf[offset]
    if template_tag != 0x00:
        raise CodecError(f"unknown template_tag: {template_tag:#x}")
    scheme_id = buf[offset + 1]
    pubkey = buf[offset + 2 : offset + 34]
    sig = buf[offset + 34 : offset + 34 + SIGNATURE_BYTES]
    wit = InputWitness(scheme_id, pubkey, sig)
    wit.validate()
    return wit, offset + 34 + SIGNATURE_BYTES


def encode_tx_witness(witness: tuple[InputWitness, ...]) -> bytes:
    if len(witness) > MAX_TX_INPUTS:
        raise CodecError(f"TxWitness length {len(witness)} exceeds {MAX_TX_INPUTS}")
    return encode_compact_size(len(witness)) + b"".join(encode_input_witness(w) for w in witness)


def decode_tx_witness(buf: bytes, offset: int = 0) -> tuple[tuple[InputWitness, ...], int]:
    count, offset = decode_compact_size(buf, offset)
    if count > MAX_TX_INPUTS:
        raise CodecError(f"TxWitness count {count} exceeds {MAX_TX_INPUTS}")
    wits: list[InputWitness] = []
    for _ in range(count):
        w, offset = decode_input_witness(buf, offset)
        wits.append(w)
    return tuple(wits), offset


def encode_transaction(tx: Transaction) -> bytes:
    tx.validate()
    return encode_base_tx(tx.base) + encode_tx_witness(tx.witness)


def decode_transaction(buf: bytes, offset: int = 0) -> tuple[Transaction, int]:
    base, offset = decode_base_tx(buf, offset)
    wit, offset = decode_tx_witness(buf, offset)
    tx = Transaction(base, wit)
    tx.validate()
    return tx, offset


def encode_block(block: Block) -> bytes:
    block.validate_wire()
    return (
        encode_header(block.header)
        + encode_compact_size(len(block.txs))
        + b"".join(encode_transaction(tx) for tx in block.txs)
    )


def decode_block_all(buf: bytes) -> Block:
    hdr, offset = decode_header(buf, 0)
    tx_count, offset = decode_compact_size(buf, offset)
    if not (1 <= tx_count <= MAX_BLOCK_TXS):
        raise CodecError(f"Block tx_count {tx_count} outside 1..={MAX_BLOCK_TXS}")
    txs: list[Transaction] = []
    for _ in range(tx_count):
        tx, offset = decode_transaction(buf, offset)
        txs.append(tx)
    if offset != len(buf):
        raise CodecError(f"trailing bytes after Block: {len(buf) - offset}")
    blk = Block(hdr, tuple(txs))
    blk.validate_wire()
    return blk


def encode_sighash_preimage_lean(p: SighashPreimage) -> bytes:
    """228 B SighashPreimage per CodecSpec.lean on PR #427 (includes witness_form = 0x00)."""
    p.validate()
    return (
        b"\x20"
        + bytes(p.genesis_id)
        + encode_u32le(1)
        + encode_u64le(p.min_spend_height)
        + bytes(p.prevouts_digest)
        + bytes(p.amounts_digest)
        + bytes(p.locking_digests_digest)
        + bytes(p.input_ages_digest)
        + bytes(p.outputs_digest)
        + encode_u64le(p.total_input_atoms)
        + encode_u64le(p.fee_atoms)
        + encode_u32le(p.input_index)
        + bytes([p.scheme_id, 0x00, 0x00])
    )


def encode_sighash_preimage_wave2_v54(p: SighashPreimage) -> bytes:
    """227 B SighashPreimage per wave2-tier1-consensus.md v5.4 on main (no witness_form byte)."""
    return encode_sighash_preimage_lean(p)[:-1]


# ---------------------------------------------------------------------------
# Commitments, identifiers, and §4.5 weight metering
# ---------------------------------------------------------------------------

def compute_txid(base: BaseTx) -> bytes:
    return sha3_256(b"\x10" + encode_base_tx(base))


def compute_witness_hash(witness: tuple[InputWitness, ...]) -> bytes:
    return sha3_256(b"\x11" + encode_tx_witness(witness))


def compute_wtxid(tx: Transaction) -> bytes:
    return sha3_256(b"\x12" + compute_txid(tx.base) + compute_witness_hash(tx.witness))


def compute_tx_merkle_root(txs: tuple[Transaction, ...]) -> bytes:
    txids = [compute_txid(tx.base) for tx in txs]
    return sha3_256(b"\x03" + encode_u64le(len(txs)) + domain_merkle_root(txids))


def compute_witness_commitment_root(txs: tuple[Transaction, ...]) -> bytes:
    wtxids = [compute_wtxid(tx) for tx in txs]
    return sha3_256(b"\x04" + encode_u64le(len(txs)) + domain_merkle_root(wtxids))


def compute_block_id(header: BlockHeader) -> bytes:
    return sha3_256(b"\x06" + encode_header(header))


def extra_sig_weight(scheme_id: int) -> int:
    """§4.5 Testnet v0 profile: extra_sig_weight(0x01) = extra_sig_weight(0x02) = 0."""
    if scheme_id not in VALID_SCHEME_IDS:
        raise CodecError(f"unknown scheme_id: {scheme_id:#x}")
    return 0


def count_spendable_outputs(tx: Transaction) -> int:
    return sum(1 for o in tx.base.outputs if isinstance(o, SpendableOut))


def tx_wire_bytes(tx: Transaction) -> int:
    return len(encode_transaction(tx))


def tx_witness_wire_bytes(tx: Transaction) -> int:
    """Bytes of encode(tx.witness) (`TxWitness`, including its compactSize prefix)."""
    return len(encode_tx_witness(tx.witness))


def tx_input_witness_items_bytes(tx: Transaction) -> int:
    """Bytes of the InputWitness elements alone (7,890 B each, without compactSize prefix)."""
    return sum(len(encode_input_witness(w)) for w in tx.witness)


def tx_weight(tx: Transaction) -> int:
    """§4.5: tx_weight(tx) = wire_bytes(tx) + sum(extra_sig_weight) + 471 * count_spendable(tx)."""
    sig_extra = sum(extra_sig_weight(w.scheme_id) for w in tx.witness)
    return tx_wire_bytes(tx) + sig_extra + S_OUT_WEIGHT * count_spendable_outputs(tx)


def block_wire_bytes(block: Block) -> int:
    return len(encode_block(block))


def block_witness_wire_bytes(block: Block) -> int:
    """Total encoded `TxWitness` bytes across all transactions in `block`."""
    return sum(tx_witness_wire_bytes(tx) for tx in block.txs)


def block_non_witness_wire_bytes(block: Block) -> int:
    """Block bytes outside `TxWitness` (header + compactSize(tx_count) + all `BaseTx`s)."""
    return block_wire_bytes(block) - block_witness_wire_bytes(block)


def block_weight(block: Block) -> int:
    """§4.5: header_144B + compactSize(tx_count) + sum_i tx_weight(txs[i]), including txs[0]."""
    return HEADER_BYTES + compact_size_len(len(block.txs)) + sum(tx_weight(tx) for tx in block.txs)


# ---------------------------------------------------------------------------
# Deterministic constructors for concrete transactions and blocks
# ---------------------------------------------------------------------------

ZERO32 = b"\x00" * 32
DUMMY_DIGEST = b"\xaa" * 32
DUMMY_PUBKEY = b"\x11" * PUBKEY_BYTES
DUMMY_SIGNATURE = b"\x22" * SIGNATURE_BYTES


def make_dummy_witness(scheme_id: int = SCHEME_SHA2_128S) -> InputWitness:
    return InputWitness(scheme_id=scheme_id, pubkey=DUMMY_PUBKEY, signature=DUMMY_SIGNATURE)


def make_coinbase_tx(
    block_height: int,
    spendable_count: int,
    miner_tag: bytes = b"",
    amount_each: int = 1,
) -> Transaction:
    outputs = tuple(SpendableOut(amount=amount_each, locking_digest=DUMMY_DIGEST) for _ in range(spendable_count))
    return Transaction(
        base=CoinbaseTx(block_height=block_height, miner_tag=miner_tag, outputs=outputs),
        witness=(),
    )


def make_spend_tx(
    input_count: int,
    spendable_outputs: int = 0,
    burn_payload_lengths: tuple[int, ...] = (),
    tx_seed: int = 1,
    min_spend_height: int = 0,
) -> Transaction:
    # Distinct OutPoints across transactions/inputs (tx_seed + input index)
    prev_txid = tx_seed.to_bytes(32, "little")
    inputs = tuple(
        TxIn(prev_txid=prev_txid, prev_vout=idx, min_input_age_blocks=0)
        for idx in range(input_count)
    )
    outs: list[TxOut] = [
        SpendableOut(amount=1, locking_digest=DUMMY_DIGEST) for _ in range(spendable_outputs)
    ]
    for plen in burn_payload_lengths:
        outs.append(BurnDataOut(burn_amount=0, payload=b"B" * plen))
    witness = tuple(make_dummy_witness(SCHEME_SHA2_128S) for _ in range(input_count))
    return Transaction(
        base=SpendTx(min_spend_height=min_spend_height, inputs=inputs, outputs=tuple(outs)),
        witness=witness,
    )


def make_block_with_roots(
    txs: tuple[Transaction, ...],
    timestamp: int = 0,
    n_bits: int = MAX_NBITS,
    compute_merkle: bool = False,
) -> Block:
    """Build a valid Block object; computes real Merkle roots when requested."""
    if compute_merkle:
        tx_root = compute_tx_merkle_root(txs)
        wit_root = compute_witness_commitment_root(txs)
    else:
        tx_root = ZERO32
        wit_root = ZERO32
    hdr = BlockHeader(
        nonce=ZERO32,
        prev_hash=ZERO32,
        tx_merkle_root=tx_root,
        witness_commitment_root=wit_root,
        timestamp=timestamp,
        n_bits=n_bits,
    )
    blk = Block(header=hdr, txs=txs)
    blk.validate_consensus_framing()
    return blk


# ---------------------------------------------------------------------------
# Algebraic length/weight formulas derived from CodecSpec.lean `LengthsStmt`
# (used by the exact integer optimizers, then cross-checked on concrete Blocks)
# ---------------------------------------------------------------------------

INPUT_BYTES = 40
INPUT_WITNESS_BYTES = 1 + 1 + PUBKEY_BYTES + SIGNATURE_BYTES  # 7,890 B
SIGNED_INPUT_MARGINAL_BYTES = INPUT_BYTES + INPUT_WITNESS_BYTES  # 7,930 B
SIGNED_INPUT_MARGINAL_WEIGHT = SIGNED_INPUT_MARGINAL_BYTES  # 7,930 (extra_sig_weight = 0)

SPENDABLE_OUT_BYTES = 41
SPENDABLE_OUT_MARGINAL_WEIGHT = SPENDABLE_OUT_BYTES + S_OUT_WEIGHT  # 512

BURN_OUT_MIN_BYTES = 10  # 0x01 + u64le(burn_amount) + compactSize(0)
BURN_OUT_MAX_BYTES = 10 + MAX_BURN_PAYLOAD  # 90


def coinbase_tx_bytes_weight(num_outputs: int, miner_tag_len: int = 0) -> tuple[int, int]:
    # BaseTx: 10 + miner_tag_len + cs(num_outputs) + 41 * num_outputs; TxWitness: 1 ([0x00])
    wire = 11 + miner_tag_len + compact_size_len(num_outputs) + SPENDABLE_OUT_BYTES * num_outputs
    weight = wire + S_OUT_WEIGHT * num_outputs
    return wire, weight


def spend_tx_fixed_1in_overhead() -> int:
    # BaseTx fixed (13) + cs(1) (1) + 1*TxIn (40) + TxWitness cs(1) (1) + 1*InputWitness (7890)
    # Excluding cs(outputs.len()) and encoded outputs:
    return 13 + 1 + INPUT_BYTES + 1 + INPUT_WITNESS_BYTES  # 7,945


# ---------------------------------------------------------------------------
# Computations for Questions 1 through 6
# ---------------------------------------------------------------------------

def solve_question_1() -> dict[str, Any]:
    """Q1: Smallest valid transactions & block, empty-in/out spends, < 1 signed input."""
    min_cb = make_coinbase_tx(block_height=0, spendable_count=0, miner_tag=b"")
    min_cb_1out = make_coinbase_tx(block_height=1, spendable_count=1, miner_tag=b"")
    min_spend = make_spend_tx(input_count=1, spendable_outputs=0, burn_payload_lengths=(0,))
    min_spend_spendable = make_spend_tx(input_count=1, spendable_outputs=1)
    min_block = make_block_with_roots((min_cb,), compute_merkle=True)

    # Verify round-trip wire encoding/decoding on the concrete block
    raw_min_block = encode_block(min_block)
    assert decode_block_all(raw_min_block) == min_block

    return {
        "smallest_coinbase_tx": {
            "description": "0-output Coinbase with empty miner_tag and empty TxWitness ([0x00])",
            "bytes": tx_wire_bytes(min_cb),
            "weight": tx_weight(min_cb),
            "base_tx_bytes": len(encode_base_tx(min_cb.base)),
            "witness_bytes": tx_witness_wire_bytes(min_cb),
            "rule": (
                "CodecSpec.lean `coinbaseOutputsOk` & wave2 §4.2: "
                "`0x00 => Coinbase { block_height: u64le, miner_tag: VecBounded<100, u8>, "
                "outputs: VecBounded<1024, TxOut> }` with `(block_height == 0) -> outputs.isEmpty`, "
                "`A coinbase at h >= 1 with 0 outputs is a valid underclaim`, and "
                "`Coinbase => witness.len() == 0 (encoded [0x00])`."
            ),
        },
        "smallest_coinbase_with_output_tx": {
            "description": "1-Spendable-output Coinbase at h >= 1 with empty miner_tag",
            "bytes": tx_wire_bytes(min_cb_1out),
            "weight": tx_weight(min_cb_1out),
        },
        "smallest_spend_tx": {
            "description": "1-input Spend with 1 empty-payload BurnData output (10 B, 0 UTXO surcharge) and 1 SingleSig InputWitness",
            "bytes": tx_wire_bytes(min_spend),
            "weight": tx_weight(min_spend),
            "base_tx_bytes": len(encode_base_tx(min_spend.base)),
            "witness_bytes": tx_witness_wire_bytes(min_spend),
            "rule": (
                "CodecSpec.lean `Spend` (`inputs : Vec TxIn 1 1024`, `outputs : Vec TxOut 1 1024`) "
                "& wave2 §§4.1-4.2: `outputs: VecBoundedNonEmpty<1024, TxOut>` admits `0x01 => BurnData` "
                "with 0-byte payload (`10 B`, `count_spendable = 0`), plus 1 `TxIn` (`40 B`) and "
                "1 `SingleSig` `InputWitness` (`7,890 B`)."
            ),
        },
        "smallest_spend_with_spendable_output_tx": {
            "description": "1-input Spend with 1 Spendable output (41 B + 471 S_OUT_WEIGHT) and 1 SingleSig InputWitness",
            "bytes": tx_wire_bytes(min_spend_spendable),
            "weight": tx_weight(min_spend_spendable),
        },
        "smallest_block": {
            "description": "144 B BlockHeader + compactSize(1) + 1 smallest 0-output empty-tag Coinbase (e.g. §8 Vector G-0 at h = 0, or valid 0-output underclaim block at h >= 1)",
            "bytes": len(raw_min_block),
            "weight": block_weight(min_block),
            "block_id_g0_hex": compute_block_id(min_block.header).hex(),
            "rule": (
                "CodecSpec.lean `Block` (`header : BlockHeader`, `txs : Vec Transaction 1 4096`) "
                "& wave2 §3.1 / §4.2 / §4.5: `Block = header_144B || compactSize(tx_count) || Transaction_0 ...` "
                "with `1 <= tx_count <= 4,096` and `txs[0]` a `Coinbase`."
            ),
        },
        "can_spend_have_no_inputs": {
            "answer": False,
            "rule_wave2": "wave2 §4.2: `0x01 => Spend { tx_version: u32le (== 1), min_spend_height: u64le, inputs: VecBoundedNonEmpty<1024, TxIn>, outputs: VecBoundedNonEmpty<1024, TxOut> }`",
            "rule_lean": "CodecSpec.lean: `inputs : Vec TxIn 1 MAX_TX_INPUTS` (`vecCodec 1 MAX_TX_INPUTS txInCodec`, requiring `1 <= inputs.length <= 1024`).",
        },
        "can_spend_have_no_outputs": {
            "answer": False,
            "rule_wave2": "wave2 §4.2: `outputs: VecBoundedNonEmpty<1024, TxOut>` (and §4.4.1: `` `count` is always `>= 1` (`Spend` has non-empty inputs and outputs) and `<= 1,024` ``).",
            "rule_lean": "CodecSpec.lean: `outputs : Vec TxOut 1 MAX_TX_OUTPUTS` (`vecCodec 1 MAX_TX_OUTPUTS txOutCodec`, requiring `1 <= outputs.length <= 1024`).",
        },
        "can_valid_tx_weigh_less_than_one_signed_input": {
            "answer_any_transaction": True,
            "answer_spend_transaction": False,
            "one_signed_input_bytes": SIGNED_INPUT_MARGINAL_BYTES,
            "one_signed_input_weight": SIGNED_INPUT_MARGINAL_WEIGHT,
            "input_witness_only_bytes_and_weight": INPUT_WITNESS_BYTES,
            "smallest_valid_transaction_weight": tx_weight(min_cb),
            "max_coinbase_outputs_under_one_signed_input": 15,
            "smallest_valid_spend_weight": tx_weight(min_spend),
            "rule": (
                "Yes for `Transaction` (`BaseTx::Coinbase`), No for `BaseTx::Spend`. "
                "CodecSpec.lean `Transaction` & wave2 §4.2 define `Transaction = (BaseTx, TxWitness)` "
                "covering both `Coinbase` and `Spend`, with `Coinbase => witness.len() == 0 (encoded [0x00])`, "
                "and §4.5 applies `tx_weight` to every transaction in `txs` including `txs[0]`: a 0-output "
                "empty-tag `Coinbase` weighs `12` (`< 7,890 < 7,930`, and any `Coinbase` with `0..=15` "
                "`Spendable` outputs weighs at most `12 + 100 + 15 * 512 = 7,792 < 7,890`). "
                "No valid `Spend` can weigh less than one signed input because `inputs : Vec TxIn 1 1024`, "
                "`outputs : Vec TxOut 1 1024`, and `Spend => witness.len() == inputs.len()` force every "
                "`Spend` to weigh at least `7,956 > 7,930`."
            ),
        },
    }


def solve_question_2() -> dict[str, Any]:
    """Q2: Most transactions, inputs, outputs, and new coins (Spendable outputs) in one block."""
    min_spend_w = 13 + 1 + INPUT_BYTES + 1 + BURN_OUT_MIN_BYTES + 1 + INPUT_WITNESS_BYTES  # 7,956
    _, min_cb_w = coinbase_tx_bytes_weight(0, 0)  # 12

    # 2a: Max transactions in a consensus-valid block (txs[0] = Coinbase, txs[1..=k] = Spends)
    max_spends_for_tx_count = 0
    for k in range(0, MAX_BLOCK_TXS):
        total_w = HEADER_BYTES + compact_size_len(1 + k) + min_cb_w + k * min_spend_w
        if total_w <= W_MAX:
            max_spends_for_tx_count = k
        else:
            break
    cb0 = make_coinbase_tx(block_height=1, spendable_count=0, miner_tag=b"")
    spends_max_tx = tuple(
        make_spend_tx(input_count=1, spendable_outputs=0, burn_payload_lengths=(0,), tx_seed=i + 1)
        for i in range(max_spends_for_tx_count)
    )
    blk_max_tx = make_block_with_roots((cb0,) + spends_max_tx)
    raw_blk_max_tx = encode_block(blk_max_tx)
    assert decode_block_all(raw_blk_max_tx) == blk_max_tx

    # 2b: Max inputs in one block.
    # Splitting N inputs across k >= 2 Spends adds >= 26*k >= 52 B overhead vs 30 B for k = 1 (N >= 253).
    max_inputs = 0
    for n in range(1, MAX_TX_INPUTS + 1):
        sp_w = (
            13
            + 2 * compact_size_len(n)
            + SIGNED_INPUT_MARGINAL_WEIGHT * n
            + 1
            + BURN_OUT_MIN_BYTES
        )
        total_w = HEADER_BYTES + compact_size_len(2) + min_cb_w + sp_w
        if total_w <= W_MAX:
            max_inputs = n
        else:
            break
    spend_max_in = make_spend_tx(
        input_count=max_inputs,
        spendable_outputs=0,
        burn_payload_lengths=(0,),
        tx_seed=1,
    )
    blk_max_in = make_block_with_roots((cb0, spend_max_in))
    raw_blk_max_in = encode_block(blk_max_in)
    assert decode_block_all(raw_blk_max_in) == blk_max_in

    # 2c: Max total outputs (TxOut of any kind: Spendable + BurnData) in one block.
    # Exhaustive search over k Spends (0..=264), Coinbase Spendable count c (0..=1024),
    # and `a` Spends having <= 252 outputs (cs=1) vs `k - a` Spends having 253..=1024 outputs (cs=3).
    fixed_1in = spend_tx_fixed_1in_overhead()  # 7,945
    best_total_outputs = -1
    best_out_plan: tuple[int, int, int, int] = (0, 0, 0, 0)  # (c, k, a, M_burn)
    for k in range(0, max_spends_for_tx_count + 1):
        hdr_w = HEADER_BYTES + compact_size_len(1 + k)
        for c in range(0, MAX_TX_OUTPUTS + 1):
            _, cb_w = coinbase_tx_bytes_weight(c, 0)
            rem = W_MAX - hdr_w - cb_w
            if rem < 0:
                break
            if k == 0:
                if c > best_total_outputs:
                    best_total_outputs = c
                    best_out_plan = (c, 0, 0, 0)
                continue
            if rem < k * min_spend_w:
                continue
            for a in range(0, k + 1):
                cs_sum = a * 1 + (k - a) * 3
                min_m = a * 1 + (k - a) * 253
                max_m = a * 252 + (k - a) * MAX_TX_OUTPUTS
                avail = rem - k * fixed_1in - cs_sum
                if avail < BURN_OUT_MIN_BYTES * min_m:
                    continue
                m_burn = min(max_m, avail // BURN_OUT_MIN_BYTES)
                if m_burn >= min_m:
                    tot = c + m_burn
                    if tot > best_total_outputs:
                        best_total_outputs = tot
                        best_out_plan = (c, k, a, m_burn)

    c_opt, k_opt, a_opt, m_burn_opt = best_out_plan
    assert a_opt == 0 and m_burn_opt == k_opt * MAX_TX_OUTPUTS
    cb_max_out = make_coinbase_tx(block_height=1, spendable_count=c_opt, miner_tag=b"")
    spends_max_out = tuple(
        make_spend_tx(
            input_count=1,
            spendable_outputs=0,
            burn_payload_lengths=(0,) * MAX_TX_OUTPUTS,
            tx_seed=i + 1,
        )
        for i in range(k_opt)
    )
    blk_max_out = make_block_with_roots((cb_max_out,) + spends_max_out)
    raw_blk_max_out = encode_block(blk_max_out)
    assert sum(len(tx.base.outputs) for tx in blk_max_out.txs) == best_total_outputs
    assert block_weight(blk_max_out) <= W_MAX

    # 2d: Max new coins (Spendable outputs) in one block.
    best_spendable = -1
    best_sp_plan: tuple[int, int, int, int] = (0, 0, 0, 0)  # (c, k, a, S_spends)
    for k in range(0, 20):
        hdr_w = HEADER_BYTES + compact_size_len(1 + k)
        for c in range(MAX_TX_OUTPUTS, -1, -1):
            # Putting 1024 in Coinbase first matches §4.5 Vector W-3 canonical ordering
            _, cb_w = coinbase_tx_bytes_weight(c, 0)
            rem = W_MAX - hdr_w - cb_w
            if rem < 0:
                continue
            if k == 0:
                if c > best_spendable:
                    best_spendable = c
                    best_sp_plan = (c, 0, 0, 0)
                continue
            for a in range(0, k + 1):
                cs_sum = a * 1 + (k - a) * 3
                min_s = a * 1 + (k - a) * 253
                max_s = a * 252 + (k - a) * MAX_TX_OUTPUTS
                avail = rem - k * fixed_1in - cs_sum
                if avail < SPENDABLE_OUT_MARGINAL_WEIGHT * min_s:
                    continue
                s_spends = min(max_s, avail // SPENDABLE_OUT_MARGINAL_WEIGHT)
                if s_spends >= min_s:
                    tot = c + s_spends
                    if tot > best_spendable:
                        best_spendable = tot
                        best_sp_plan = (c, k, a, s_spends)

    c_sp, k_sp, a_sp, s_sp = best_sp_plan
    # Distribute s_sp across k_sp Spends (1024, 1024, 977 -> W-3)
    per_spend_counts: list[int] = []
    rem_s = s_sp
    for _ in range(k_sp):
        take = min(MAX_TX_OUTPUTS, rem_s)
        per_spend_counts.append(take)
        rem_s -= take
    assert rem_s == 0
    blk_max_coins = make_block_with_roots(
        (make_coinbase_tx(block_height=1, spendable_count=c_sp, miner_tag=b""),)
        + tuple(
            make_spend_tx(input_count=1, spendable_outputs=cnt, tx_seed=idx + 1)
            for idx, cnt in enumerate(per_spend_counts)
        )
    )
    raw_blk_max_coins = encode_block(blk_max_coins)
    assert decode_block_all(raw_blk_max_coins) == blk_max_coins

    return {
        "max_transactions": {
            "count": 1 + max_spends_for_tx_count,
            "coinbase_count": 1,
            "spend_count": max_spends_for_tx_count,
            "wire_only_cap_without_consensus_framing": MAX_BLOCK_TXS,
            "description": (
                f"1 0-output empty-tag Coinbase (12 B, 12 weight) + "
                f"{max_spends_for_tx_count} 1-input / 1-empty-BurnData Spends (7,956 B, 7,956 weight each)"
            ),
            "bytes": len(raw_blk_max_tx),
            "weight": block_weight(blk_max_tx),
            "spare_weight": W_MAX - block_weight(blk_max_tx),
            "rule": (
                "wave2 §4.2 (`txs[0]` is `Coinbase`, `txs[1..]` are `Spend`s, `1 <= tx_count <= 4,096`) "
                "& §4.5 (`block_weight <= 2,097,152`): `144 + 3 + 12 + 263 * 7,956 = 2,092,587 <= 2,097,152`, "
                "whereas `265` txs (`264` Spends) need `2,100,543 > 2,097,152`. "
                "(CodecSpec.lean wire decode alone permits up to `MAX_BLOCK_TXS = 4,096` txs, e.g. 4,096 "
                "12 B Coinbases = `49,299 B`, before §4.2/§3.4 consensus transaction-structure rejection.)"
            ),
        },
        "max_inputs": {
            "count": max_inputs,
            "description": (
                f"1 0-output empty-tag Coinbase (12 B) + 1 Spend with {max_inputs} inputs "
                f"and 1 empty-payload BurnData output"
            ),
            "bytes": len(raw_blk_max_in),
            "weight": block_weight(blk_max_in),
            "spare_weight": W_MAX - block_weight(blk_max_in),
            "rule": (
                "wave2 §4.2 & §4.5: each `SingleSig` input adds `40 B` (`TxIn`) + `7,890 B` (`InputWitness`) "
                "= `7,930` bytes and weight (`extra_sig_weight = 0`). One Spend minimizes framing overhead: "
                "`144 + 1 + 12 + (13 + 3 + 264*40 + 1 + 10 + 3 + 264*7,890) = 2,093,707 <= 2,097,152`; "
                "`265` inputs alone cost `265 * 7,930 = 2,101,450 > 2,097,152`."
            ),
        },
        "max_outputs_any_kind": {
            "count": best_total_outputs,
            "coinbase_spendable_outputs": c_opt,
            "spend_burn_outputs": m_burn_opt,
            "spend_tx_count": k_opt,
            "burn_only_with_0out_coinbase": m_burn_opt,
            "description": (
                f"1 empty-tag Coinbase with {c_opt} Spendable outputs (422 B, 5,132 weight) + "
                f"{k_opt} 1-input Spends each with 1,024 empty-payload BurnData outputs "
                f"(18,188 B and weight each; tx_count = {1 + k_opt})"
            ),
            "bytes": len(raw_blk_max_out),
            "weight": block_weight(blk_max_out),
            "spare_weight": W_MAX - block_weight(blk_max_out),
            "rule": (
                "CodecSpec.lean & wave2 §§4.1-4.2, §4.5: `BurnData` outputs carry `0` UTXO surcharge "
                "(`10 B` and `10` weight for empty payload, up to `1,024` per `Spend`), whereas `Coinbase` "
                "outputs must be `Spendable` (`512` weight each). `115` full `1`-in/`1,024`-BurnData Spends "
                "yield `117,760` outputs in `2,091,620` weight, leaving `5,387` weight after the `145 B` "
                "header+count (`< 7,956` for a 116th Spend, while 116 Spends cap total outputs at `117,502`), "
                "which fits `10` `Coinbase` `Spendable` outputs (`12 + 10*512 = 5,132 <= 5,387`) for `117,770`."
            ),
        },
        "max_new_coins_spendable_outputs": {
            "count": best_spendable,
            "loose_structure_free_bound": (W_MAX - 157) // SPENDABLE_OUT_MARGINAL_WEIGHT,
            "per_tx_spendable_counts": [c_sp] + per_spend_counts,
            "description": (
                "1 empty-tag Coinbase with 1,024 Spendable outputs + 3 1-input Spends with "
                "1,024, 1,024, and 977 Spendable outputs (tx_count = 4, §4.5 Vector W-3)"
            ),
            "bytes": len(raw_blk_max_coins),
            "weight": block_weight(blk_max_coins),
            "spare_weight": W_MAX - block_weight(blk_max_coins),
            "min_weight_for_one_more": block_weight(blk_max_coins) + SPENDABLE_OUT_MARGINAL_WEIGHT,
            "rule": (
                "CodecSpec.lean `MAX_TX_OUTPUTS = 1024` (`Vec TxOut 0/1 1024`) & wave2 §4.1, §4.2, §4.5: "
                "each `41 B` `Spendable` costs `41 + 471 = 512` weight. Reaching `>= 4,050` outputs requires "
                "`>= 4` transactions (`1` Coinbase + `>= 3` 1-input Spends), and with 4 transactions every "
                "output count is `>= 978 >= 253` (`compactSize = 3 B`), requiring at least "
                "`144 + 1 + 11 + 3*7,945 + 4*3 + 4,050*512 = 2,097,603 > 2,097,152`."
            ),
        },
    }


def solve_question_3() -> dict[str, Any]:
    """Q3: Most bytes of BurnData payload in one block & share of non-witness bytes."""
    _, min_cb_w = coinbase_tx_bytes_weight(0, 0)  # 12
    fixed_1in = spend_tx_fixed_1in_overhead()  # 7,945
    min_spend_w = fixed_1in + 1 + BURN_OUT_MIN_BYTES  # 7,956

    # Part A: Unrestricted BurnData outputs per Spend (1..=1024; Coinbase allows 0 BurnData)
    best_p = -1
    best_3a: tuple[int, int, int] = (0, 0, 0)  # (k, a, M)
    for k in range(1, MAX_BLOCK_TXS):
        hdr_cb = HEADER_BYTES + compact_size_len(1 + k) + min_cb_w
        rem = W_MAX - hdr_cb
        if rem < k * min_spend_w:
            break
        for a in range(0, k + 1):
            cs_sum = a * 1 + (k - a) * 3
            min_m = a * 1 + (k - a) * 253
            max_m = a * 252 + (k - a) * MAX_TX_OUTPUTS
            avail = rem - k * fixed_1in - cs_sum
            if avail < BURN_OUT_MIN_BYTES * min_m:
                continue
            m0 = avail // BURN_OUT_MAX_BYTES
            cands = {min_m, max_m}
            for delta in range(-2, 3):
                if min_m <= m0 + delta <= max_m:
                    cands.add(m0 + delta)
            for m in sorted(cands):
                if BURN_OUT_MIN_BYTES * m > avail:
                    continue
                payload = min(MAX_BURN_PAYLOAD * m, avail - BURN_OUT_MIN_BYTES * m)
                if payload > best_p:
                    best_p = payload
                    best_3a = (k, a, m)

    k3a, a3a, m3a = best_3a
    full_80_count, rem_payload = divmod(best_p, MAX_BURN_PAYLOAD)
    assert full_80_count == m3a - 1 and rem_payload == 27

    # Construct concrete Block for 3a: 20 Spends of 1,024 x 80B + 1 Spend of (965 x 80B + 1 x 27B)
    cb0 = make_coinbase_tx(block_height=1, spendable_count=0, miner_tag=b"")
    spends_3a_list: list[Transaction] = []
    for idx in range(k3a - 1):
        spends_3a_list.append(
            make_spend_tx(
                input_count=1,
                burn_payload_lengths=(MAX_BURN_PAYLOAD,) * MAX_TX_OUTPUTS,
                tx_seed=idx + 1,
            )
        )
    last_count = m3a - (k3a - 1) * MAX_TX_OUTPUTS  # 966
    spends_3a_list.append(
        make_spend_tx(
            input_count=1,
            burn_payload_lengths=(MAX_BURN_PAYLOAD,) * (last_count - 1) + (rem_payload,),
            tx_seed=k3a,
        )
    )
    blk_3a = make_block_with_roots((cb0,) + tuple(spends_3a_list))
    raw_3a = encode_block(blk_3a)
    assert decode_block_all(raw_3a) == blk_3a
    actual_p_3a = sum(
        len(o.payload)
        for tx in blk_3a.txs
        for o in tx.base.outputs
        if isinstance(o, BurnDataOut)
    )
    assert actual_p_3a == best_p
    non_wit_3a = block_non_witness_wire_bytes(blk_3a)
    wit_3a = block_witness_wire_bytes(blk_3a)
    share_3a = Fraction(actual_p_3a, non_wit_3a)
    non_input_wit_3a = len(raw_3a) - sum(tx_input_witness_items_bytes(tx) for tx in blk_3a.txs)
    share_3a_excl_items_only = Fraction(actual_p_3a, non_input_wit_3a)

    # Part B: At most 1 BurnData output per transaction (0 in Coinbase, <= 1 in each Spend)
    best_p_1 = -1
    best_k_1 = 0
    for k in range(1, MAX_BLOCK_TXS):
        hdr_cb = HEADER_BYTES + compact_size_len(1 + k) + min_cb_w
        rem = W_MAX - hdr_cb
        if rem < k * min_spend_w:
            break
        payload = min(MAX_BURN_PAYLOAD * k, rem - k * min_spend_w)
        if payload > best_p_1:
            best_p_1 = payload
            best_k_1 = k

    spends_3b = tuple(
        make_spend_tx(
            input_count=1,
            burn_payload_lengths=(MAX_BURN_PAYLOAD,),
            tx_seed=idx + 1,
        )
        for idx in range(best_k_1)
    )
    blk_3b = make_block_with_roots((cb0,) + spends_3b)
    raw_3b = encode_block(blk_3b)
    assert decode_block_all(raw_3b) == blk_3b
    actual_p_3b = sum(
        len(o.payload)
        for tx in blk_3b.txs
        for o in tx.base.outputs
        if isinstance(o, BurnDataOut)
    )
    assert actual_p_3b == best_p_1
    non_wit_3b = block_non_witness_wire_bytes(blk_3b)
    wit_3b = block_witness_wire_bytes(blk_3b)
    share_3b = Fraction(actual_p_3b, non_wit_3b)
    non_input_wit_3b = len(raw_3b) - sum(tx_input_witness_items_bytes(tx) for tx in blk_3b.txs)
    share_3b_excl_items_only = Fraction(actual_p_3b, non_input_wit_3b)

    return {
        "unrestricted": {
            "payload_bytes": actual_p_3a,
            "burn_output_count": m3a,
            "spend_tx_count": k3a,
            "tx_count": 1 + k3a,
            "description": (
                "1 0-output empty-tag Coinbase + 21 1-input Spends holding 21,446 BurnData outputs "
                "(20 Spends with 1,024 x 80 B payloads + 1 Spend with 965 x 80 B payloads and 1 x 27 B payload)"
            ),
            "bytes": len(raw_3a),
            "weight": block_weight(blk_3a),
            "spare_weight": W_MAX - block_weight(blk_3a),
            "witness_bytes": wit_3a,
            "non_witness_bytes": non_wit_3a,
            "payload_share_of_non_witness": {
                "numerator": share_3a.numerator,
                "denominator": share_3a.denominator,
                "percent": format_percent_exact(share_3a, 6),
            },
            "payload_share_excluding_input_witness_items_only": {
                "numerator": share_3a_excl_items_only.numerator,
                "denominator": share_3a_excl_items_only.denominator,
                "percent": format_percent_exact(share_3a_excl_items_only, 6),
            },
            "rule": (
                "CodecSpec.lean `coinbaseOutputsOk` forbids `BurnData` in `Coinbase`, while each `Spend` "
                "allows `1..=1,024` `BurnData` outputs (`10 + payload_len` B, `0 <= payload_len <= 80`, "
                "`0` UTXO weight surcharge). `20` Spends cap at `20 * 1,024 * 80 = 1,638,400 B`, whereas "
                "`21` Spends (`21,504` output slots) saturate `W_MAX = B_MAX = 2,097,152` exactly with "
                "`21,445 * 80 + 27 = 1,715,627 B`."
            ),
        },
        "at_most_one_burn_per_tx": {
            "payload_bytes": actual_p_3b,
            "burn_output_count": best_k_1,
            "spend_tx_count": best_k_1,
            "tx_count": 1 + best_k_1,
            "description": (
                "1 0-output empty-tag Coinbase + 260 1-input Spends each with 1 80 B-payload BurnData output "
                "(8,036 B and weight per Spend; tx_count = 261)"
            ),
            "bytes": len(raw_3b),
            "weight": block_weight(blk_3b),
            "spare_weight": W_MAX - block_weight(blk_3b),
            "witness_bytes": wit_3b,
            "non_witness_bytes": non_wit_3b,
            "payload_share_of_non_witness": {
                "numerator": share_3b.numerator,
                "denominator": share_3b.denominator,
                "percent": format_percent_exact(share_3b, 6),
            },
            "payload_share_excluding_input_witness_items_only": {
                "numerator": share_3b_excl_items_only.numerator,
                "denominator": share_3b_excl_items_only.denominator,
                "percent": format_percent_exact(share_3b_excl_items_only, 6),
            },
            "rule": (
                "With `0` `BurnData` allowed in `Coinbase` and at most `1` `BurnData` (`<= 80 B` payload) "
                "per `Spend`, each `80 B`-payload `Spend` weighs `7,956 + 80 = 8,036`. `260` Spends give "
                "`260 * 80 = 20,800 B` payload in `144 + 3 + 12 + 260 * 8,036 = 2,089,519` bytes/weight; "
                "`261` Spends leave only `2,097,152 - (159 + 261 * 7,956) = 20,477 < 20,800` bytes for payload."
            ),
        },
    }


def solve_question_4() -> dict[str, Any]:
    """Q4: Block filled by ordinary payments (1 input, 2 Spendable outputs)."""
    sample_pay = make_spend_tx(input_count=1, spendable_outputs=2, tx_seed=1)
    pay_bytes = tx_wire_bytes(sample_pay)    # 8,028
    pay_weight = tx_weight(sample_pay)       # 8,970

    # Primary block: 1-Spendable-output empty-tag Coinbase (matching §4.5 W-1 convention)
    cb1 = make_coinbase_tx(block_height=1, spendable_count=1, miner_tag=b"")
    max_payments = 0
    for k in range(1, MAX_BLOCK_TXS):
        w = HEADER_BYTES + compact_size_len(1 + k) + tx_weight(cb1) + k * pay_weight
        if w <= W_MAX:
            max_payments = k
        else:
            break

    payments = tuple(
        make_spend_tx(input_count=1, spendable_outputs=2, tx_seed=idx + 1)
        for idx in range(max_payments)
    )
    blk_1out_cb = make_block_with_roots((cb1,) + payments)
    raw_1out = encode_block(blk_1out_cb)
    assert decode_block_all(raw_1out) == blk_1out_cb
    wit_1out = block_witness_wire_bytes(blk_1out_cb)
    share_1out = Fraction(wit_1out, len(raw_1out))
    input_wit_only = sum(tx_input_witness_items_bytes(tx) for tx in blk_1out_cb.txs)
    share_1out_items = Fraction(input_wit_only, len(raw_1out))

    # Variant A: 0-output empty-tag Coinbase (still fits max_payments = 233)
    cb0 = make_coinbase_tx(block_height=1, spendable_count=0, miner_tag=b"")
    blk_0out_cb = make_block_with_roots((cb0,) + payments)
    raw_0out = encode_block(blk_0out_cb)
    assert HEADER_BYTES + compact_size_len(2 + max_payments) + tx_weight(cb0) + (max_payments + 1) * pay_weight > W_MAX
    share_0out = Fraction(block_witness_wire_bytes(blk_0out_cb), len(raw_0out))

    # Variant B: 1-output 79B-tag Coinbase (§6.1 Mainnet miner_tag width; still fits 233)
    cb79 = make_coinbase_tx(block_height=1, spendable_count=1, miner_tag=b"M" * 79)
    blk_79_cb = make_block_with_roots((cb79,) + payments)
    raw_79 = encode_block(blk_79_cb)
    share_79 = Fraction(block_witness_wire_bytes(blk_79_cb), len(raw_79))

    return {
        "payment_tx_bytes": pay_bytes,
        "payment_tx_weight": pay_weight,
        "payments_fit": max_payments,
        "tx_count": 1 + max_payments,
        "with_1out_empty_tag_coinbase": {
            "description": "1-Spendable-output empty-tag Coinbase (53 B, 524 weight, as in §4.5 W-1) + 233 1-in/2-Spendable-out Spends",
            "bytes": len(raw_1out),
            "weight": block_weight(blk_1out_cb),
            "spare_weight": W_MAX - block_weight(blk_1out_cb),
            "next_payment_weight": block_weight(blk_1out_cb) + pay_weight,
            "tx_witness_bytes": wit_1out,
            "non_witness_bytes": block_non_witness_wire_bytes(blk_1out_cb),
            "witness_share_tx_witness": {
                "numerator": share_1out.numerator,
                "denominator": share_1out.denominator,
                "percent": format_percent_exact(share_1out, 6),
            },
            "witness_share_input_witness_items_only": {
                "bytes": input_wit_only,
                "numerator": share_1out_items.numerator,
                "denominator": share_1out_items.denominator,
                "percent": format_percent_exact(share_1out_items, 6),
            },
        },
        "with_0out_empty_tag_coinbase": {
            "bytes": len(raw_0out),
            "weight": block_weight(blk_0out_cb),
            "tx_witness_bytes": block_witness_wire_bytes(blk_0out_cb),
            "witness_share_percent": format_percent_exact(share_0out, 6),
        },
        "with_1out_79b_tag_coinbase": {
            "bytes": len(raw_79),
            "weight": block_weight(blk_79_cb),
            "tx_witness_bytes": block_witness_wire_bytes(blk_79_cb),
            "witness_share_percent": format_percent_exact(share_79, 6),
        },
        "rule": (
            "wave2 §4.1, §4.2 & §4.5: each `1`-in/`2`-`Spendable`-out `Spend` has `137 B` `BaseTx` + "
            "`7,891 B` `TxWitness` = `8,028 B` and `8,028 + 2*471 = 8,970` weight. `233` payments fit "
            "regardless of whether `Coinbase` has `0` or `1` output or a `0..=100 B` `miner_tag` "
            "(`234 * 8,970 = 2,098,980 > 2,097,152` even before header and coinbase)."
        ),
    }


def solve_question_5() -> dict[str, Any]:
    """Q5: Weight of spending one coin compared with creating one."""
    cb_1out = make_coinbase_tx(block_height=1, spendable_count=1, miner_tag=b"")
    cb_2out = make_coinbase_tx(block_height=1, spendable_count=2, miner_tag=b"")
    sp_1in_burn = make_spend_tx(input_count=1, spendable_outputs=0, burn_payload_lengths=(0,))
    sp_2in_burn = make_spend_tx(input_count=2, spendable_outputs=0, burn_payload_lengths=(0,))
    sp_1in_1out = make_spend_tx(input_count=1, spendable_outputs=1)

    create_marginal_bytes = tx_wire_bytes(cb_2out) - tx_wire_bytes(cb_1out)
    create_marginal_weight = tx_weight(cb_2out) - tx_weight(cb_1out)
    spend_marginal_bytes = tx_wire_bytes(sp_2in_burn) - tx_wire_bytes(sp_1in_burn)
    spend_marginal_weight = tx_weight(sp_2in_burn) - tx_weight(sp_1in_burn)

    assert create_marginal_bytes == SPENDABLE_OUT_BYTES == 41
    assert create_marginal_weight == SPENDABLE_OUT_MARGINAL_WEIGHT == 512
    assert spend_marginal_bytes == SIGNED_INPUT_MARGINAL_BYTES == 7930
    assert spend_marginal_weight == SIGNED_INPUT_MARGINAL_WEIGHT == 7930

    weight_ratio = Fraction(spend_marginal_weight, create_marginal_weight)
    wire_ratio = Fraction(spend_marginal_bytes, create_marginal_bytes)

    return {
        "spending_one_coin": {
            "txin_bytes": INPUT_BYTES,
            "input_witness_bytes": INPUT_WITNESS_BYTES,
            "extra_sig_weight": 0,
            "marginal_bytes": spend_marginal_bytes,
            "marginal_weight": spend_marginal_weight,
            "compact_size_252_to_253_boundary_extra": 4,
            "minimal_spending_tx_description": "1-input, 1-empty-BurnData Spend (spends 1 coin, creates 0 coins)",
            "minimal_spending_tx_bytes": tx_wire_bytes(sp_1in_burn),
            "minimal_spending_tx_weight": tx_weight(sp_1in_burn),
        },
        "creating_one_coin": {
            "spendable_out_bytes": SPENDABLE_OUT_BYTES,
            "s_out_weight_surcharge": S_OUT_WEIGHT,
            "marginal_bytes": create_marginal_bytes,
            "marginal_weight": create_marginal_weight,
            "compact_size_252_to_253_boundary_extra": 2,
            "minimal_creating_tx_description": "1-Spendable-output empty-tag Coinbase (spends 0 coins, creates 1 coin)",
            "minimal_creating_tx_bytes": tx_wire_bytes(cb_1out),
            "minimal_creating_tx_weight": tx_weight(cb_1out),
        },
        "one_in_one_out_spend": {
            "bytes": tx_wire_bytes(sp_1in_1out),
            "weight": tx_weight(sp_1in_1out),
        },
        "comparison": {
            "weight_difference": spend_marginal_weight - create_marginal_weight,
            "bytes_difference": spend_marginal_bytes - create_marginal_bytes,
            "weight_ratio": {
                "numerator": weight_ratio.numerator,
                "denominator": weight_ratio.denominator,
                "decimal": format_ratio_exact(weight_ratio, 8),
            },
            "wire_bytes_ratio": {
                "numerator": wire_ratio.numerator,
                "denominator": wire_ratio.denominator,
                "decimal": format_ratio_exact(wire_ratio, 6),
            },
            "rule": (
                "wave2 §§4.1-4.2 & §4.5: spending one coin adds `TxIn` (`40 B`) + `InputWitness` "
                "(`7,890 B`) + `extra_sig_weight` (`0`) = `7,930` bytes and `7,930` weight; creating "
                "one `Spendable` coin adds `41 B` + `S_OUT_WEIGHT` (`471`) = `512` weight (`41 B`). "
                "Spending weighs `7,930 / 512 = 3,965 / 256 = 15.48828125x` creating (`+7,418` weight), "
                "whereas in raw wire bytes it is `7,930 / 41 ≈ 193.414634x` (`+7,889 B`)."
            ),
        },
    }


def build_section_4_5_examples() -> dict[str, Block]:
    """Construct W-1, W-2, W-3 (plus the 4,050-output boundary block) as concrete Block data."""
    cb_1out = make_coinbase_tx(block_height=1, spendable_count=1, miner_tag=b"")
    w1_spends = tuple(
        make_spend_tx(input_count=1, spendable_outputs=1, tx_seed=i + 1)
        for i in range(247)
    )
    w2_spends = w1_spends + (make_spend_tx(input_count=1, spendable_outputs=1, tx_seed=248),)

    cb_1024 = make_coinbase_tx(block_height=1, spendable_count=1024, miner_tag=b"")
    w3_spends = (
        make_spend_tx(input_count=1, spendable_outputs=1024, tx_seed=1),
        make_spend_tx(input_count=1, spendable_outputs=1024, tx_seed=2),
        make_spend_tx(input_count=1, spendable_outputs=977, tx_seed=3),
    )
    w3_plus_one_spends = (
        make_spend_tx(input_count=1, spendable_outputs=1024, tx_seed=1),
        make_spend_tx(input_count=1, spendable_outputs=1024, tx_seed=2),
        make_spend_tx(input_count=1, spendable_outputs=978, tx_seed=3),
    )

    return {
        "W-1": make_block_with_roots((cb_1out,) + w1_spends, compute_merkle=True),
        "W-2": make_block_with_roots((cb_1out,) + w2_spends, compute_merkle=True),
        "W-3": make_block_with_roots((cb_1024,) + w3_spends, compute_merkle=True),
        "W-3+1 (4,050 outputs)": make_block_with_roots((cb_1024,) + w3_plus_one_spends, compute_merkle=True),
    }


def solve_question_6() -> list[dict[str, Any]]:
    """Q6: Serialize and decode W-1, W-2, W-3 concrete Block data and check §4.5 table."""
    spec_expectations = {
        "W-1": {"spec_bytes": 1_972_987, "spec_weight": 2_089_795, "spec_valid": True},
        "W-2": {"spec_bytes": 1_980_974, "spec_weight": 2_098_253, "spec_valid": False},
        "W-3": {"spec_bytes": 190_012, "spec_weight": 2_097_091, "spec_valid": True},
        "W-3+1 (4,050 outputs)": {"spec_bytes": None, "spec_weight": 2_097_603, "spec_valid": False},
    }
    blocks = build_section_4_5_examples()
    rows: list[dict[str, Any]] = []
    for name, blk in blocks.items():
        raw = encode_block(blk)
        decoded = decode_block_all(raw)
        if decoded != blk:
            raise CodecError(f"round-trip decode mismatch on {name}")
        actual_bytes = len(raw)
        actual_weight = block_weight(blk)
        actual_valid = actual_bytes <= B_MAX and actual_weight <= W_MAX
        exp = spec_expectations[name]
        matches = (
            (exp["spec_bytes"] is None or actual_bytes == exp["spec_bytes"])
            and actual_weight == exp["spec_weight"]
            and actual_valid == exp["spec_valid"]
        )
        rows.append(
            {
                "vector": name,
                "tx_count": len(blk.txs),
                "spendable_outputs": sum(count_spendable_outputs(tx) for tx in blk.txs),
                "bytes": actual_bytes,
                "spec_bytes": exp["spec_bytes"],
                "weight": actual_weight,
                "spec_weight": exp["spec_weight"],
                "valid": actual_valid,
                "spec_valid": exp["spec_valid"],
                "spare_or_excess_weight": W_MAX - actual_weight,
                "matches_spec": matches,
            }
        )
    return rows


def compute_source_differences() -> dict[str, Any]:
    """Compare wave2-tier1-consensus.md (v5.4 on main) against CodecSpec.lean (PR #427)."""
    # Compute G-0 genesis block_id for Vector S-1 check
    g0_cb = make_coinbase_tx(block_height=0, spendable_count=0, miner_tag=b"")
    g0_blk = make_block_with_roots((g0_cb,), timestamp=0, n_bits=MAX_NBITS, compute_merkle=True)
    g0_id = compute_block_id(g0_blk.header)

    # Vector S-1 (§4.4.1)
    prevouts_d = sha3_256(
        b"\x21" + encode_u32le(2) + (b"\x11" * 32 + encode_u32le(0)) + (b"\x22" * 32 + encode_u32le(3))
    )
    amounts_d = sha3_256(b"\x22" + encode_u32le(2) + encode_u64le(5000) + encode_u64le(7000))
    locks_d = sha3_256(b"\x23" + encode_u32le(2) + (b"\xaa" * 32) + (b"\xbb" * 32))
    ages_d = sha3_256(b"\x24" + encode_u32le(2) + encode_u32le(0) + encode_u32le(720))
    out0 = encode_tx_out(SpendableOut(amount=9000, locking_digest=b"\xcc" * 32))
    out1 = encode_tx_out(BurnDataOut(burn_amount=1000, payload=b"pqr"))
    outs_d = sha3_256(b"\x25" + encode_u32le(2) + out0 + out1)

    preimage = SighashPreimage(
        genesis_id=g0_id,
        min_spend_height=0,
        prevouts_digest=prevouts_d,
        amounts_digest=amounts_d,
        locking_digests_digest=locks_d,
        input_ages_digest=ages_d,
        outputs_digest=outs_d,
        total_input_atoms=12_000,
        fee_atoms=2_000,
        input_index=1,
        scheme_id=SCHEME_SHA2_128S,
    )
    lean_bytes = encode_sighash_preimage_lean(preimage)
    v54_bytes = encode_sighash_preimage_wave2_v54(preimage)

    return {
        "sighash_preimage_bytes_lean_pr427": len(lean_bytes),
        "sighash_preimage_bytes_wave2_v54_main": len(v54_bytes),
        "s1_message_lean_228b_hex": sha3_256(lean_bytes).hex(),
        "s1_message_wave2_v54_227b_hex": sha3_256(v54_bytes).hex(),
        "affects_wire_tx_or_block_sizes": False,
        "notes": [
            (
                "CodecSpec.lean on PR #427 (targeting wave2 v5.5) defines `SighashPreimage` as 228 B "
                "by appending `witness_form = 0x00` after `spend_branch_tag = 0x00`, whereas "
                "`rfcs/specs/wave2-tier1-consensus.md` v5.4 on main (and `ARCHITECTURE.md`) states 227 B. "
                "Using `CodecSpec.lean`, `SighashPreimage` is 228 B; wire transaction and block byte "
                "lengths and weights are unaffected because `SighashPreimage` is hashed off-wire."
            ),
            (
                "CodecSpec.lean enforces wire encoding/decoding rules only (`Block` decodes any 1..=4,096 "
                "valid `Transaction`s, regardless of whether `txs[0]` is a `Coinbase` or `block_weight <= W_MAX`), "
                "explicitly delegating coinbase position (`txs[0]` Coinbase, `txs[1..]` Spends per §4.2 / §3.4) "
                "and block weight (`<= 2,097,152` per §4.5 `WeightSpec`) to contextual consensus validation."
            ),
        ],
    }


def compute_all_results() -> dict[str, Any]:
    return {
        "source_comparison": compute_source_differences(),
        "question_1": solve_question_1(),
        "question_2": solve_question_2(),
        "question_3": solve_question_3(),
        "question_4": solve_question_4(),
        "question_5": solve_question_5(),
        "question_6": solve_question_6(),
    }


# ---------------------------------------------------------------------------
# Strict untrusted file inspection (--check-block-hex / --check-json)
# ---------------------------------------------------------------------------

def _no_duplicate_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise CodecError(f"duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _reject_float_constant(token: str) -> NoReturn:
    raise CodecError(f"floating-point JSON value is not allowed: {token}")


def read_untrusted_text_file(path_str: str) -> str:
    path = Path(path_str)
    try:
        st = path.stat()
    except OSError as exc:
        raise CodecError(f"cannot stat {path_str!r}: {exc.strerror or exc}") from None
    if not path.is_file():
        raise CodecError(f"not a regular file: {path_str!r}")
    if st.st_size > MAX_UNTRUSTED_FILE_BYTES:
        raise CodecError(
            f"file {path_str!r} is {st.st_size} bytes, exceeding {MAX_UNTRUSTED_FILE_BYTES}-byte limit"
        )
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise CodecError(f"cannot read {path_str!r}: {exc.strerror or exc}") from None
    if len(raw) > MAX_UNTRUSTED_FILE_BYTES:
        raise CodecError(f"file {path_str!r} exceeds {MAX_UNTRUSTED_FILE_BYTES}-byte limit")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CodecError(f"file {path_str!r} is not valid UTF-8: {exc.reason}") from None


def check_untrusted_block_hex_file(path_str: str) -> dict[str, Any]:
    text = read_untrusted_text_file(path_str).strip()
    if not text:
        raise CodecError("hex file is empty")
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise CodecError(f"invalid hex in {path_str!r}: {exc}") from None
    blk = decode_block_all(raw)
    framing_ok = True
    framing_error = None
    try:
        blk.validate_consensus_framing()
    except CodecError as exc:
        framing_ok = False
        framing_error = str(exc)
    w = block_weight(blk)
    b = len(raw)
    wit = block_witness_wire_bytes(blk)
    non_wit = b - wit
    return {
        "file": path_str,
        "block_id": compute_block_id(blk.header).hex(),
        "tx_count": len(blk.txs),
        "wire_bytes": b,
        "witness_bytes": wit,
        "non_witness_bytes": non_wit,
        "block_weight": w,
        "consensus_framing_ok": framing_ok,
        "consensus_framing_error": framing_error,
        "within_weight_limit": b <= B_MAX and w <= W_MAX,
    }


def check_untrusted_json_spec_file(path_str: str) -> dict[str, Any]:
    """Read an untrusted JSON block-shape description and compute exact bytes & weight."""
    text = read_untrusted_text_file(path_str)
    try:
        data = json.loads(
            text,
            object_pairs_hook=_no_duplicate_object_pairs,
            parse_float=_reject_float_constant,
            parse_constant=_reject_float_constant,
        )
    except json.JSONDecodeError as exc:
        raise CodecError(f"invalid JSON in {path_str!r}: {exc.msg} at line {exc.lineno}") from None
    if not isinstance(data, dict):
        raise CodecError("top-level JSON value must be an object")
    allowed_top = {"coinbase_outputs", "coinbase_tag_bytes", "spends"}
    unknown = set(data.keys()) - allowed_top
    if unknown:
        raise CodecError(f"unknown JSON fields: {sorted(unknown)}")
    cb_outs = _require_exact_int(data.get("coinbase_outputs", 0), "coinbase_outputs")
    cb_tag = _require_exact_int(data.get("coinbase_tag_bytes", 0), "coinbase_tag_bytes")
    if not (0 <= cb_outs <= MAX_TX_OUTPUTS):
        raise CodecError(f"coinbase_outputs must be in 0..={MAX_TX_OUTPUTS}")
    if not (0 <= cb_tag <= MAX_MINER_TAG):
        raise CodecError(f"coinbase_tag_bytes must be in 0..={MAX_MINER_TAG}")
    spends_raw = data.get("spends", [])
    if not isinstance(spends_raw, list):
        raise CodecError("spends must be a list")
    if 1 + len(spends_raw) > MAX_BLOCK_TXS:
        raise CodecError(f"total transactions exceed {MAX_BLOCK_TXS}")
    # Check every count before building anything, so a hostile file can't use up memory.
    # wave2 4.1-4.2: inputs 1..=1024, outputs 1..=1024, BurnData payload 0..=80 B.
    # The block can hold at most 264 signed inputs (W_MAX / 7,930), so a file asking for
    # more inputs than MAX_FILE_INPUTS in total is refused before any block is built.
    total_inputs = 0
    for idx, item in enumerate(spends_raw):
        if not isinstance(item, dict):
            raise CodecError(f"spends[{idx}] must be an object")
        n_in = _require_exact_int(item.get("inputs"), f"spends[{idx}].inputs")
        n_sp = _require_exact_int(item.get("spendable_outputs", 0), f"spends[{idx}].spendable_outputs")
        burns_raw = item.get("burn_payloads", [])
        if not isinstance(burns_raw, list):
            raise CodecError(f"spends[{idx}].burn_payloads must be a list")
        if not (1 <= n_in <= MAX_TX_INPUTS):
            raise CodecError(f"spends[{idx}].inputs must be in 1..={MAX_TX_INPUTS}")
        if not (0 <= n_sp <= MAX_TX_OUTPUTS) or n_sp + len(burns_raw) > MAX_TX_OUTPUTS:
            raise CodecError(f"spends[{idx}] outputs must number at most {MAX_TX_OUTPUTS}")
        if n_sp + len(burns_raw) < 1:
            raise CodecError(f"spends[{idx}] needs at least one output")
        for j, p in enumerate(burns_raw):
            pl = _require_exact_int(p, f"spends[{idx}].burn_payloads[{j}]")
            if not (0 <= pl <= MAX_BURN_PAYLOAD):
                raise CodecError(f"spends[{idx}].burn_payloads[{j}] must be in 0..={MAX_BURN_PAYLOAD}")
        total_inputs += n_in
        if total_inputs > MAX_FILE_INPUTS:
            raise CodecError(
                f"more than {MAX_FILE_INPUTS} inputs in total; no valid block holds that many"
            )

    txs: list[Transaction] = [
        make_coinbase_tx(block_height=1, spendable_count=cb_outs, miner_tag=b"T" * cb_tag)
    ]
    for idx, item in enumerate(spends_raw):
        if not isinstance(item, dict):
            raise CodecError(f"spends[{idx}] must be an object")
        allowed_sp = {"inputs", "spendable_outputs", "burn_payloads"}
        unk_sp = set(item.keys()) - allowed_sp
        if unk_sp:
            raise CodecError(f"unknown fields in spends[{idx}]: {sorted(unk_sp)}")
        n_in = _require_exact_int(item.get("inputs"), f"spends[{idx}].inputs")
        n_sp = _require_exact_int(item.get("spendable_outputs", 0), f"spends[{idx}].spendable_outputs")
        burns_raw = item.get("burn_payloads", [])
        if not isinstance(burns_raw, list):
            raise CodecError(f"spends[{idx}].burn_payloads must be a list")
        burns = tuple(
            _require_exact_int(p, f"spends[{idx}].burn_payloads[{j}]")
            for j, p in enumerate(burns_raw)
        )
        txs.append(
            make_spend_tx(
                input_count=n_in,
                spendable_outputs=n_sp,
                burn_payload_lengths=burns,
                tx_seed=idx + 1,
            )
        )
    blk = make_block_with_roots(tuple(txs))
    b = block_wire_bytes(blk)
    w = block_weight(blk)
    wit = block_witness_wire_bytes(blk)
    return {
        "file": path_str,
        "tx_count": len(blk.txs),
        "wire_bytes": b,
        "witness_bytes": wit,
        "non_witness_bytes": b - wit,
        "block_weight": w,
        "within_weight_limit": b <= B_MAX and w <= W_MAX,
    }


# ---------------------------------------------------------------------------
# Human-readable report formatting
# ---------------------------------------------------------------------------

def format_report(res: dict[str, Any]) -> str:
    sc = res["source_comparison"]
    q1 = res["question_1"]
    q2 = res["question_2"]
    q3 = res["question_3"]
    q4 = res["question_4"]
    q5 = res["question_5"]
    q6 = res["question_6"]

    lines: list[str] = []
    lines.append("Testnet v0 Block Space, Input, Output & Data Limits")
    lines.append("===================================================")
    lines.append("")
    lines.append("Source Comparison (wave2-tier1-consensus.md v5.4 vs PR #427 CodecSpec.lean)")
    lines.append("---------------------------------------------------------------------------")
    lines.append(
        f"- SighashPreimage size: CodecSpec.lean = {sc['sighash_preimage_bytes_lean_pr427']} B "
        f"(appends trailing `witness_form = 0x00`), wave2 v5.4 on main = "
        f"{sc['sighash_preimage_bytes_wave2_v54_main']} B."
    )
    lines.append(f"  * Vector S-1 SHA3-256 (228 B, CodecSpec.lean): {sc['s1_message_lean_228b_hex']}")
    lines.append(f"  * Vector S-1 SHA3-256 (227 B, wave2 v5.4):     {sc['s1_message_wave2_v54_227b_hex']}")
    lines.append(
        "  * Wire transaction/block byte counts and weights: identical in both sources "
        "(SighashPreimage is hashed off-wire)."
    )
    lines.append(
        "- Wire vs contextual scope: CodecSpec.lean encodes/decodes wire syntax only (`Block` accepts "
        "1..=4,096 valid `Transaction`s), delegating `txs[0] = Coinbase`, `txs[1..] = Spend` (§4.2/§3.4), "
        "and `block_weight <= 2,097,152` (§4.5) to consensus validation."
    )
    lines.append("")

    lines.append("1. Smallest Valid Transactions & Block, Empty Spends, and < 1 Signed Input")
    lines.append("--------------------------------------------------------------------------")
    cb = q1["smallest_coinbase_tx"]
    cb1 = q1["smallest_coinbase_with_output_tx"]
    sp = q1["smallest_spend_tx"]
    sp1 = q1["smallest_spend_with_spendable_output_tx"]
    mb = q1["smallest_block"]
    lt = q1["can_valid_tx_weigh_less_than_one_signed_input"]
    lines.append(
        f"- Smallest valid Coinbase tx: {cb['bytes']:,} B, {cb['weight']:,} weight "
        f"({cb['description']}; {cb['base_tx_bytes']} B BaseTx + {cb['witness_bytes']} B TxWitness)."
    )
    lines.append(
        f"  (Smallest coin-creating 1-Spendable-output Coinbase: {cb1['bytes']:,} B, {cb1['weight']:,} weight.)"
    )
    lines.append(f"  Rule: {cb['rule']}")
    lines.append(
        f"- Smallest valid Spend tx: {sp['bytes']:,} B, {sp['weight']:,} weight "
        f"({sp['description']}; {sp['base_tx_bytes']} B BaseTx + {sp['witness_bytes']:,} B TxWitness)."
    )
    lines.append(
        f"  (Smallest Spend creating a Spendable output: {sp1['bytes']:,} B, {sp1['weight']:,} weight.)"
    )
    lines.append(f"  Rule: {sp['rule']}")
    lines.append(
        f"- Smallest possible valid Block: {mb['bytes']:,} B, {mb['weight']:,} weight "
        f"({mb['description']}; Genesis G-0 block_id = {mb['block_id_g0_hex']})."
    )
    lines.append(f"  Rule: {mb['rule']}")
    lines.append(
        f"- Can a Spend have no inputs?  No. ({q1['can_spend_have_no_inputs']['rule_wave2']}; "
        f"{q1['can_spend_have_no_inputs']['rule_lean']})"
    )
    lines.append(
        f"- Can a Spend have no outputs? No. ({q1['can_spend_have_no_outputs']['rule_wave2']}; "
        f"{q1['can_spend_have_no_outputs']['rule_lean']})"
    )
    lines.append(
        f"- Can any valid transaction weigh less than one signed input ({lt['one_signed_input_weight']:,} weight "
        f"for TxIn + InputWitness, or {lt['input_witness_only_bytes_and_weight']:,} for InputWitness alone)?"
    )
    lines.append(f"  {lt['rule']}")
    lines.append("")

    lines.append("2. Maximum Transactions, Inputs, Outputs, and New Coins in One Block")
    lines.append("--------------------------------------------------------------------")
    mt = q2["max_transactions"]
    mi = q2["max_inputs"]
    mo = q2["max_outputs_any_kind"]
    mc = q2["max_new_coins_spendable_outputs"]
    lines.append(
        f"- Most transactions: {mt['count']:,} ({mt['description']}) -> "
        f"{mt['bytes']:,} B, {mt['weight']:,} weight ({mt['spare_weight']:,} spare)."
    )
    lines.append(f"  Rule: {mt['rule']}")
    lines.append(
        f"- Most inputs: {mi['count']:,} ({mi['description']}) -> "
        f"{mi['bytes']:,} B, {mi['weight']:,} weight ({mi['spare_weight']:,} spare)."
    )
    lines.append(f"  Rule: {mi['rule']}")
    lines.append(
        f"- Most outputs (all TxOut kinds): {mo['count']:,} ({mo['coinbase_spendable_outputs']} Spendable + "
        f"{mo['spend_burn_outputs']:,} BurnData; {mo['description']}) -> "
        f"{mo['bytes']:,} B, {mo['weight']:,} weight ({mo['spare_weight']:,} spare)."
    )
    lines.append(f"  Rule: {mo['rule']}")
    lines.append(
        f"- Most new coins (Spendable outputs): {mc['count']:,} ({mc['description']}; "
        f"loose structure-free bound = {mc['loose_structure_free_bound']:,}) -> "
        f"{mc['bytes']:,} B, {mc['weight']:,} weight ({mc['spare_weight']:,} spare; "
        f"4,050 requires >= {mc['min_weight_for_one_more']:,})."
    )
    lines.append(f"  Rule: {mc['rule']}")
    lines.append("")

    lines.append("3. Maximum BurnData Payload Bytes in One Block & Non-Witness Byte Share")
    lines.append("-----------------------------------------------------------------------")
    b_un = q3["unrestricted"]
    b_1 = q3["at_most_one_burn_per_tx"]
    s_un = b_un["payload_share_of_non_witness"]
    s_un_it = b_un["payload_share_excluding_input_witness_items_only"]
    s_1 = b_1["payload_share_of_non_witness"]
    s_1_it = b_1["payload_share_excluding_input_witness_items_only"]
    lines.append(
        f"- Unrestricted (up to 1,024 BurnData outputs per Spend): {b_un['payload_bytes']:,} B payload"
    )
    lines.append(f"  * Reaching block: {b_un['description']}")
    lines.append(
        f"  * Block bytes / weight: {b_un['bytes']:,} B / {b_un['weight']:,} weight "
        f"({b_un['spare_weight']} spare; {b_un['witness_bytes']:,} B TxWitness, "
        f"{b_un['non_witness_bytes']:,} B outside TxWitness)."
    )
    lines.append(
        f"  * Payload share of non-witness bytes (outside TxWitness): "
        f"{s_un['numerator']:,} / {s_un['denominator']:,} = {s_un['percent']} "
        f"(excluding InputWitness items only: {s_un_it['numerator']:,} / {s_un_it['denominator']:,} = {s_un_it['percent']})."
    )
    lines.append(f"  * Rule: {b_un['rule']}")
    lines.append(
        f"- At most 1 BurnData output per transaction: {b_1['payload_bytes']:,} B payload"
    )
    lines.append(f"  * Reaching block: {b_1['description']}")
    lines.append(
        f"  * Block bytes / weight: {b_1['bytes']:,} B / {b_1['weight']:,} weight "
        f"({b_1['spare_weight']:,} spare; {b_1['witness_bytes']:,} B TxWitness, "
        f"{b_1['non_witness_bytes']:,} B outside TxWitness)."
    )
    lines.append(
        f"  * Payload share of non-witness bytes (outside TxWitness): "
        f"{s_1['numerator']:,} / {s_1['denominator']:,} = {s_1['percent']} "
        f"(20,800 / 37,858; excluding InputWitness items only: "
        f"{s_1_it['numerator']:,} / {s_1_it['denominator']:,} = {s_1_it['percent']})."
    )
    lines.append(f"  * Rule: {b_1['rule']}")
    lines.append("")

    lines.append("4. Ordinary Payments Block (1 Input, 2 Spendable Outputs)")
    lines.append("---------------------------------------------------------")
    p1 = q4["with_1out_empty_tag_coinbase"]
    ws = p1["witness_share_tx_witness"]
    wsi = p1["witness_share_input_witness_items_only"]
    lines.append(
        f"- Single 1-in/2-Spendable-out payment: {q4['payment_tx_bytes']:,} B, "
        f"{q4['payment_tx_weight']:,} weight."
    )
    lines.append(
        f"- Payments that fit in one block: {q4['payments_fit']:,} payments "
        f"(tx_count = {q4['tx_count']:,})."
    )
    lines.append(
        f"- Reaching block (with 1-output empty-tag Coinbase, matching §4.5 W-1): "
        f"{p1['bytes']:,} B, {p1['weight']:,} weight ({p1['spare_weight']:,} spare; "
        f"234 payments would weigh {p1['next_payment_weight']:,} > {W_MAX:,})."
    )
    lines.append(
        f"- Witness share of block bytes (`TxWitness` = {p1['tx_witness_bytes']:,} B): "
        f"{ws['numerator']:,} / {ws['denominator']:,} = {ws['percent']} "
        f"(1,838,604 / 1,870,722; `InputWitness` items only = {wsi['bytes']:,} B -> {wsi['percent']})."
    )
    lines.append(
        f"  (With 0-output empty-tag Coinbase: {q4['with_0out_empty_tag_coinbase']['bytes']:,} B, "
        f"{q4['with_0out_empty_tag_coinbase']['weight']:,} weight, TxWitness share "
        f"{q4['with_0out_empty_tag_coinbase']['witness_share_percent']}; "
        f"with 1-output 79 B-tag Coinbase: {q4['with_1out_79b_tag_coinbase']['bytes']:,} B, "
        f"{q4['with_1out_79b_tag_coinbase']['weight']:,} weight, TxWitness share "
        f"{q4['with_1out_79b_tag_coinbase']['witness_share_percent']}.)"
    )
    lines.append(f"- Rule: {q4['rule']}")
    lines.append("")

    lines.append("5. Weight of Spending One Coin Compared with Creating One")
    lines.append("---------------------------------------------------------")
    sp_c = q5["spending_one_coin"]
    cr_c = q5["creating_one_coin"]
    cmp_c = q5["comparison"]
    wr = cmp_c["weight_ratio"]
    br = cmp_c["wire_bytes_ratio"]
    lines.append(
        f"- Spending one coin (TxIn 40 B + InputWitness 7,890 B + extra_sig_weight 0): "
        f"{sp_c['marginal_bytes']:,} B, {sp_c['marginal_weight']:,} weight "
        f"(minimal spending tx: {sp_c['minimal_spending_tx_bytes']:,} B, {sp_c['minimal_spending_tx_weight']:,} weight)."
    )
    lines.append(
        f"- Creating one coin (SpendableOut 41 B + S_OUT_WEIGHT 471): "
        f"{cr_c['marginal_bytes']:,} B, {cr_c['marginal_weight']:,} weight "
        f"(minimal creating tx: {cr_c['minimal_creating_tx_bytes']:,} B, {cr_c['minimal_creating_tx_weight']:,} weight; "
        f"1-in/1-Spendable-out Spend: {q5['one_in_one_out_spend']['bytes']:,} B, "
        f"{q5['one_in_one_out_spend']['weight']:,} weight)."
    )
    lines.append(
        f"- Comparison: +{cmp_c['weight_difference']:,} weight (+{cmp_c['bytes_difference']:,} B); "
        f"exact weight ratio = {wr['numerator']:,} / {wr['denominator']:,} = {wr['decimal']}x "
        f"(raw wire-byte ratio = {br['numerator']:,} / {br['denominator']:,} = {br['decimal']}x)."
    )
    lines.append(f"- Rule: {cmp_c['rule']}")
    lines.append("")

    lines.append("6. Section 4.5 Block Examples (Serialized Concrete Block Data Check)")
    lines.append("--------------------------------------------------------------------")
    for row in q6:
        verdict = "valid" if row["valid"] else "invalid"
        spec_verdict = "valid" if row["spec_valid"] else "invalid"
        match_str = "MATCH" if row["matches_spec"] else "MISMATCH"
        lines.append(
            f"- {row['vector']}: txs={row['tx_count']}, spendable_outs={row['spendable_outputs']:,} | "
            f"bytes={row['bytes']:,} (spec {'not given' if row['spec_bytes'] is None else format(row['spec_bytes'], ',')}) | "
            f"weight={row['weight']:,} (spec {row['spec_weight']:,}) | "
            f"{verdict} (spec {spec_verdict}) -> {match_str}"
        )

    return "\n".join(lines)


class _SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        sys.stderr.write(f"error: {message}\n")
        raise SystemExit(2)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = _SafeArgumentParser(
        prog="block_space.py",
        description="Recompute block, input, output and data limits from wave2 §4 and CodecSpec.lean.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print all computed answers and checks as JSON.",
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--check-block-hex",
        metavar="FILE",
        help="Decode and meter a hex-encoded wire Block from an untrusted file.",
    )
    group.add_argument(
        "--check-json",
        metavar="FILE",
        help="Validate and meter a JSON block-shape specification from an untrusted file.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        parser = build_arg_parser()
        args = parser.parse_args(argv)

        if args.check_block_hex is not None:
            result = check_untrusted_block_hex_file(args.check_block_hex)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0

        if args.check_json is not None:
            result = check_untrusted_json_spec_file(args.check_json)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0

        results = compute_all_results()
        if any(not row["matches_spec"] for row in results["question_6"]):
            sys.stderr.write("error: section 4.5 block example check failed\n")
            return 1

        if args.json:
            print(json.dumps(results, indent=2))
        else:
            print(format_report(results))
        return 0
    except CodecError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1
    except OSError as exc:
        sys.stderr.write(f"error: {exc.strerror or exc}\n")
        return 1
    except Exception as exc:  # Defensive catch-all: never emit a Python traceback
        sys.stderr.write(f"error: unexpected failure: {type(exc).__name__}: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
