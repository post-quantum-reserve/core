#!/usr/bin/env python3
"""Independent wire-format encoder, strict decoder, and vector verifier (#87).

Written strictly from rfcs/specs/wave2-tier1-consensus.md (sections 2–4 and 8)
prior to reading any Lean files or crates/core-types/src/codec.rs. The `v5.7` `pow_hash`
rule (§2.2) was added later, from the text, by a reviewer who had already seen both.

Uses Python 3 standard library only and performs no network I/O.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any


# ---------------------------------------------------------------------------
# Protocol constants (rfcs/specs/wave2-tier1-consensus.md §§2–5)
# ---------------------------------------------------------------------------

MAX_SUPPLY_ATOMS = 2_100_000_000_000_000  # §5: C = 21,000,000 * 10^8
MAX_CONSENSUS_TIMESTAMP = 1 << 40  # §3.2: 2^40 = 1_099_511_627_776
MIN_TARGET = 1  # §3.3
MAX_TARGET = 1 << 252  # §3.3: 2^252
MIN_NBITS = 0x0101_0000  # §3.3
MAX_NBITS = 0x2010_0000  # §3.3

U32_MAX = (1 << 32) - 1
U64_MAX = (1 << 64) - 1

HEADER_LEN = 144  # §2.1
NONCE_LEN = 32  # §2.2: the nonce is header[0..32]
HEADER_VERSION = 1  # §2.1
TX_VERSION = 1  # §4.2
MAX_BURN_PAYLOAD = 80  # §4.1: VecBounded<80, u8>
MAX_MINER_TAG = 100  # §4.2: VecBounded<100, u8>
MAX_TX_IO = 1024  # §4.2: VecBounded<1024, ...>
MAX_BLOCK_TXS = 4096  # §4.2: 1 <= tx_count <= 4096

PUBKEY_LEN = 32  # §4.2: BytesFixed<32>
SIGNATURE_LEN = 7856  # §4.2: BytesFixed<7856>
SIGHASH_PREIMAGE_LEN = 228  # §4.4: 228 B

# Global SHA3-256 domain-tag registry (§2.3)
TAG_MERKLE_LEAF = 0x00
TAG_MERKLE_NODE = 0x01
TAG_MERKLE_PAD = 0x02
TAG_TX_MERKLE_ROOT = 0x03
TAG_WITNESS_COMMITMENT_ROOT = 0x04
TAG_BLOCK_ID = 0x06
TAG_POW_OUTER = 0x07
TAG_POW_CONTEXT = 0x08
TAG_TXID = 0x10
TAG_WITNESS_HASH = 0x11
TAG_WTXID = 0x12
TAG_SIGHASH_PREIMAGE = 0x20
TAG_SUB_PREVOUTS = 0x21
TAG_SUB_AMOUNTS = 0x22
TAG_SUB_LOCKING_DIGESTS = 0x23
TAG_SUB_INPUT_AGES = 0x24
TAG_SUB_OUTPUTS = 0x25
TAG_LOCKING_DIGEST = 0x30

# Weight metering constants (§4.5)
W_MAX = 2_097_152
S_OUT_WEIGHT = 471

# Safe file reading limit for untrusted JSON input
MAX_VECTOR_FILE_BYTES = 16 * 1024 * 1024
# Longest byte string one shorthand value may expand to (twice the 2 MiB block limit)
MAX_EXPANDED_BYTES = 4 * 1024 * 1024
MAX_DEC_DIGITS = 20  # 2^64 - 1 has 20 digits


class CodecError(ValueError):
    """Raised when wire bytes or structured fields violate canonical codec rules."""


class InputError(ValueError):
    """Raised when an untrusted CLI argument or JSON vector file is malformed."""


# ---------------------------------------------------------------------------
# Minimal clean-room BLAKE3 unkeyed 32-byte hash (from the BLAKE3 specification)
# ---------------------------------------------------------------------------

_BLAKE3_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)

_BLAKE3_MSG_PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)

_B3_CHUNK_START = 1 << 0
_B3_CHUNK_END = 1 << 1
_B3_PARENT = 1 << 2
_B3_ROOT = 1 << 3


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def _b3_g(state: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _b3_round(state: list[int], m: tuple[int, ...]) -> None:
    _b3_g(state, 0, 4, 8, 12, m[0], m[1])
    _b3_g(state, 1, 5, 9, 13, m[2], m[3])
    _b3_g(state, 2, 6, 10, 14, m[4], m[5])
    _b3_g(state, 3, 7, 11, 15, m[6], m[7])
    _b3_g(state, 0, 5, 10, 15, m[8], m[9])
    _b3_g(state, 1, 6, 11, 12, m[10], m[11])
    _b3_g(state, 2, 7, 8, 13, m[12], m[13])
    _b3_g(state, 3, 4, 9, 14, m[14], m[15])


def _b3_compress(
    cv: tuple[int, ...],
    block_words: tuple[int, ...],
    counter: int,
    block_len: int,
    flags: int,
) -> tuple[int, ...]:
    state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        _BLAKE3_IV[0],
        _BLAKE3_IV[1],
        _BLAKE3_IV[2],
        _BLAKE3_IV[3],
        counter & 0xFFFFFFFF,
        (counter >> 32) & 0xFFFFFFFF,
        block_len & 0xFFFFFFFF,
        flags & 0xFFFFFFFF,
    ]
    m = block_words
    for r in range(7):
        _b3_round(state, m)
        if r < 6:
            m = tuple(m[i] for i in _BLAKE3_MSG_PERMUTATION)
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
    return tuple(state)


def _b3_words_from_block(block: bytes) -> tuple[int, ...]:
    padded = block + b"\x00" * (64 - len(block))
    return tuple(
        int.from_bytes(padded[4 * i : 4 * (i + 1)], "little") for i in range(16)
    )


def _b3_chunk_output(
    chunk_bytes: bytes, chunk_counter: int
) -> tuple[tuple[int, ...], tuple[int, ...], int, int, int]:
    """Return (cv, last_block_words, counter, last_block_len, last_flags) for a <=1024 B chunk."""
    cv: tuple[int, ...] = _BLAKE3_IV
    if not chunk_bytes:
        words = (0,) * 16
        return (cv, words, chunk_counter, 0, _B3_CHUNK_START | _B3_CHUNK_END)

    total = len(chunk_bytes)
    num_blocks = (total + 63) // 64
    for b_idx in range(num_blocks):
        start = b_idx * 64
        blk = chunk_bytes[start : start + 64]
        flags = 0
        if b_idx == 0:
            flags |= _B3_CHUNK_START
        if b_idx == num_blocks - 1:
            flags |= _B3_CHUNK_END
        words = _b3_words_from_block(blk)
        if b_idx == num_blocks - 1:
            return (cv, words, chunk_counter, len(blk), flags)
        cv = _b3_compress(cv, words, chunk_counter, len(blk), flags)[:8]
    raise AssertionError("unreachable")


def blake3_hash32(data: bytes) -> bytes:
    """Compute the unkeyed 32-byte BLAKE3 digest of `data`."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("blake3_hash32 expects bytes-like input")
    buf = bytes(data)

    if len(buf) <= 1024:
        cv, words, counter, blk_len, flags = _b3_chunk_output(buf, 0)
        out_words = _b3_compress(cv, words, counter, blk_len, flags | _B3_ROOT)[:8]
        return b"".join(w.to_bytes(4, "little") for w in out_words)

    cv_stack: list[tuple[int, ...]] = []
    num_chunks = (len(buf) + 1023) // 1024
    for chunk_counter in range(num_chunks):
        chunk = buf[chunk_counter * 1024 : (chunk_counter + 1) * 1024]
        cv_in, words, counter, blk_len, flags = _b3_chunk_output(chunk, chunk_counter)
        new_cv = _b3_compress(cv_in, words, counter, blk_len, flags)[:8]
        total_chunks = chunk_counter + 1
        if chunk_counter < num_chunks - 1:
            while (total_chunks & 1) == 0:
                left_cv = cv_stack.pop()
                parent_words = left_cv + new_cv
                new_cv = _b3_compress(_BLAKE3_IV, parent_words, 0, 64, _B3_PARENT)[:8]
                total_chunks >>= 1
            cv_stack.append(new_cv)
        else:
            cv_stack.append(new_cv)

    while len(cv_stack) > 2:
        right_cv = cv_stack.pop()
        left_cv = cv_stack.pop()
        parent_words = left_cv + right_cv
        cv_stack.append(_b3_compress(_BLAKE3_IV, parent_words, 0, 64, _B3_PARENT)[:8])

    right_cv = cv_stack.pop()
    left_cv = cv_stack.pop()
    root_words = _b3_compress(
        _BLAKE3_IV, left_cv + right_cv, 0, 64, _B3_PARENT | _B3_ROOT
    )[:8]
    return b"".join(w.to_bytes(4, "little") for w in root_words)


def sha3_256(data: bytes) -> bytes:
    """Compute FIPS 202 SHA3-256 digest."""
    return hashlib.sha3_256(data).digest()


# ---------------------------------------------------------------------------
# Low-level integer and CompactSize codecs
# ---------------------------------------------------------------------------


class ByteReader:
    """Strict cursor over immutable byte buffer."""

    def __init__(self, data: bytes) -> None:
        self.data = data
        self.pos = 0

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def read_bytes(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise CodecError(
                f"unexpected end of input at offset {self.pos} (need {n} B, have {self.remaining()} B)"
            )
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def read_u8(self) -> int:
        return self.read_bytes(1)[0]

    def read_u16le(self) -> int:
        return int.from_bytes(self.read_bytes(2), "little")

    def read_u32le(self) -> int:
        return int.from_bytes(self.read_bytes(4), "little")

    def read_u64le(self) -> int:
        return int.from_bytes(self.read_bytes(8), "little")

    def finish(self) -> None:
        if self.pos != len(self.data):
            raise CodecError(
                f"trailing bytes left over: {len(self.data) - self.pos} B at offset {self.pos}"
            )


def _check_uint(val: int, lo: int, hi: int, name: str) -> None:
    if isinstance(val, bool) or not isinstance(val, int):
        raise CodecError(f"{name} must be an integer")
    if val < lo or val > hi:
        raise CodecError(f"{name} out of range [{lo}, {hi}]: {val}")


def _check_bytes_fixed(val: bytes, length: int, name: str) -> None:
    if not isinstance(val, bytes) or len(val) != length:
        raise CodecError(f"{name} must be exactly {length} bytes")


def _check_bytes_bounded(val: bytes, max_len: int, name: str) -> None:
    if not isinstance(val, bytes) or len(val) > max_len:
        raise CodecError(f"{name} must be bytes of length <= {max_len}")


def encode_u8(v: int, name: str = "u8") -> bytes:
    _check_uint(v, 0, 0xFF, name)
    return bytes([v])


def encode_u32le(v: int, name: str = "u32") -> bytes:
    _check_uint(v, 0, U32_MAX, name)
    return v.to_bytes(4, "little")


def encode_u64le(v: int, name: str = "u64") -> bytes:
    _check_uint(v, 0, U64_MAX, name)
    return v.to_bytes(8, "little")


def encode_compact_size(n: int) -> bytes:
    """Encode an unsigned 64-bit integer in canonical shortest-form CompactSize."""
    _check_uint(n, 0, U64_MAX, "compact_size")
    if n <= 0xFC:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def read_compact_size(r: ByteReader) -> int:
    """Read a strict shortest-form CompactSize from `r`."""
    tag = r.read_u8()
    if tag <= 0xFC:
        return tag
    if tag == 0xFD:
        val = r.read_u16le()
        if val < 0xFD:
            raise CodecError(f"non-canonical 3-byte compactSize for {val}")
        return val
    if tag == 0xFE:
        val = r.read_u32le()
        if val <= 0xFFFF:
            raise CodecError(f"non-canonical 5-byte compactSize for {val}")
        return val
    val = r.read_u64le()
    if val <= 0xFFFFFFFF:
        raise CodecError(f"non-canonical 9-byte compactSize for {val}")
    return val


def decode_compact_size(data: bytes) -> int:
    r = ByteReader(data)
    val = read_compact_size(r)
    r.finish()
    return val


# ---------------------------------------------------------------------------
# Canonical n_bits expansion, compression, and validation (§3.3)
# ---------------------------------------------------------------------------


def expand_nbits(n_bits: int) -> int:
    """Expand 32-bit compact `n_bits` to an integer target."""
    _check_uint(n_bits, 0, U32_MAX, "n_bits")
    exp = (n_bits >> 24) & 0xFF
    mant = n_bits & 0x00FF_FFFF
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def compress_target(target: int) -> int:
    """Encode positive target in [1, 2^252] into canonical signed-clean 23-bit mantissa `n_bits`."""
    if isinstance(target, bool) or not isinstance(target, int) or target <= 0:
        raise CodecError(f"target must be positive integer, got {target!r}")
    # Number of bytes needed to represent target in big-endian unsigned form
    size = (target.bit_length() + 7) // 8
    if size <= 3:
        mant = target << (8 * (3 - size))
    else:
        mant = target >> (8 * (size - 3))
    if mant & 0x0080_0000:
        mant >>= 8
        size += 1
    if size > 32:
        raise CodecError(f"target {target} exceeds 32-byte compact exponent")
    return (size << 24) | (mant & 0x007F_FFFF)


def is_canonical_nbits(n_bits: int) -> bool:
    """Check `canonicalNBits(n_bits)` from §3.3."""
    if isinstance(n_bits, bool) or not isinstance(n_bits, int):
        return False
    if n_bits < 0 or n_bits > U32_MAX:
        return False
    exp = n_bits >> 24
    mant = n_bits & 0x00FF_FFFF
    if not (1 <= exp <= 32):
        return False
    if mant == 0:
        return False
    if (mant & 0x0080_0000) != 0:
        return False
    expanded = expand_nbits(n_bits)
    if expanded <= 0 or expanded > MAX_TARGET:
        return False
    return compress_target(expanded) == n_bits


# ---------------------------------------------------------------------------
# Protocol data structures (§2.1, §4.1, §4.2, §4.4)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BlockHeader:
    nonce: bytes
    prev_hash: bytes
    tx_merkle_root: bytes
    witness_commitment_root: bytes
    timestamp: int
    n_bits: int
    version: int = HEADER_VERSION


@dataclass(frozen=True)
class SpendableOut:
    amount: int
    locking_digest: bytes


@dataclass(frozen=True)
class BurnDataOut:
    burn_amount: int
    payload: bytes


TxOut = SpendableOut | BurnDataOut


@dataclass(frozen=True)
class TxIn:
    prev_txid: bytes
    prev_vout: int
    min_input_age_blocks: int


@dataclass(frozen=True)
class CoinbaseTx:
    block_height: int
    miner_tag: bytes
    outputs: tuple[SpendableOut, ...]


@dataclass(frozen=True)
class SpendTx:
    min_spend_height: int
    inputs: tuple[TxIn, ...]
    outputs: tuple[TxOut, ...]
    tx_version: int = TX_VERSION


BaseTx = CoinbaseTx | SpendTx


@dataclass(frozen=True)
class SingleSigWitness:
    scheme_id: int
    pubkey: bytes
    signature: bytes
    template_tag: int = 0x00


InputWitness = SingleSigWitness


@dataclass(frozen=True)
class Transaction:
    base: BaseTx
    witness: tuple[InputWitness, ...]


@dataclass(frozen=True)
class Block:
    header: BlockHeader
    txs: tuple[Transaction, ...]


@dataclass(frozen=True)
class SighashPreimage:
    genesis_id: bytes
    tx_version: int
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
    spend_branch_tag: int = 0x00
    witness_form: int = 0x00


# ---------------------------------------------------------------------------
# Encoders and strict decoders (§2.1, §3.3, §4.1, §4.2, §4.4)
# ---------------------------------------------------------------------------


def validate_header(h: BlockHeader) -> None:
    _check_bytes_fixed(h.nonce, 32, "header.nonce")
    _check_bytes_fixed(h.prev_hash, 32, "header.prev_hash")
    _check_bytes_fixed(h.tx_merkle_root, 32, "header.tx_merkle_root")
    _check_bytes_fixed(h.witness_commitment_root, 32, "header.witness_commitment_root")
    _check_uint(h.timestamp, 0, MAX_CONSENSUS_TIMESTAMP, "header.timestamp")
    _check_uint(h.n_bits, 0, U32_MAX, "header.n_bits")
    if not is_canonical_nbits(h.n_bits):
        raise CodecError(f"non-canonical header.n_bits: 0x{h.n_bits:08x}")
    _check_uint(h.version, 0, U32_MAX, "header.version")
    if h.version != HEADER_VERSION:
        raise CodecError(f"unsupported header.version: {h.version}")


def encode_header(h: BlockHeader) -> bytes:
    validate_header(h)
    return (
        h.nonce
        + h.prev_hash
        + h.tx_merkle_root
        + h.witness_commitment_root
        + encode_u64le(h.timestamp, "header.timestamp")
        + encode_u32le(h.n_bits, "header.n_bits")
        + encode_u32le(h.version, "header.version")
    )


def read_header(r: ByteReader) -> BlockHeader:
    nonce = r.read_bytes(32)
    prev_hash = r.read_bytes(32)
    tx_merkle_root = r.read_bytes(32)
    witness_commitment_root = r.read_bytes(32)
    timestamp = r.read_u64le()
    n_bits = r.read_u32le()
    version = r.read_u32le()
    h = BlockHeader(
        nonce=nonce,
        prev_hash=prev_hash,
        tx_merkle_root=tx_merkle_root,
        witness_commitment_root=witness_commitment_root,
        timestamp=timestamp,
        n_bits=n_bits,
        version=version,
    )
    validate_header(h)
    return h


def decode_header(data: bytes) -> BlockHeader:
    r = ByteReader(data)
    h = read_header(r)
    r.finish()
    return h


def validate_tx_out(out: TxOut) -> None:
    if isinstance(out, SpendableOut):
        _check_uint(out.amount, 1, MAX_SUPPLY_ATOMS, "spendable.amount")
        _check_bytes_fixed(out.locking_digest, 32, "spendable.locking_digest")
    elif isinstance(out, BurnDataOut):
        _check_uint(out.burn_amount, 0, MAX_SUPPLY_ATOMS, "burn_data.burn_amount")
        _check_bytes_bounded(out.payload, MAX_BURN_PAYLOAD, "burn_data.payload")
    else:
        raise CodecError(f"unknown TxOut variant: {type(out)!r}")


def encode_tx_out(out: TxOut) -> bytes:
    validate_tx_out(out)
    if isinstance(out, SpendableOut):
        return (
            b"\x00"
            + encode_u64le(out.amount, "spendable.amount")
            + out.locking_digest
        )
    if isinstance(out, BurnDataOut):
        return (
            b"\x01"
            + encode_u64le(out.burn_amount, "burn_data.burn_amount")
            + encode_compact_size(len(out.payload))
            + out.payload
        )
    raise AssertionError("unreachable")


def read_tx_out(r: ByteReader) -> TxOut:
    tag = r.read_u8()
    if tag == 0x00:
        amount = r.read_u64le()
        locking_digest = r.read_bytes(32)
        out: TxOut = SpendableOut(amount=amount, locking_digest=locking_digest)
        validate_tx_out(out)
        return out
    if tag == 0x01:
        burn_amount = r.read_u64le()
        payload_len = read_compact_size(r)
        if payload_len > MAX_BURN_PAYLOAD:
            raise CodecError(f"burn_data.payload length {payload_len} > {MAX_BURN_PAYLOAD}")
        payload = r.read_bytes(payload_len)
        out = BurnDataOut(burn_amount=burn_amount, payload=payload)
        validate_tx_out(out)
        return out
    raise CodecError(f"unknown TxOut tag: 0x{tag:02x}")


def decode_tx_out(data: bytes) -> TxOut:
    r = ByteReader(data)
    out = read_tx_out(r)
    r.finish()
    return out


def validate_tx_in(tx_in: TxIn) -> None:
    _check_bytes_fixed(tx_in.prev_txid, 32, "tx_in.prev_txid")
    _check_uint(tx_in.prev_vout, 0, U32_MAX, "tx_in.prev_vout")
    _check_uint(tx_in.min_input_age_blocks, 0, U32_MAX, "tx_in.min_input_age_blocks")


def encode_tx_in(tx_in: TxIn) -> bytes:
    validate_tx_in(tx_in)
    return (
        tx_in.prev_txid
        + encode_u32le(tx_in.prev_vout, "tx_in.prev_vout")
        + encode_u32le(tx_in.min_input_age_blocks, "tx_in.min_input_age_blocks")
    )


def read_tx_in(r: ByteReader) -> TxIn:
    prev_txid = r.read_bytes(32)
    prev_vout = r.read_u32le()
    min_input_age_blocks = r.read_u32le()
    tx_in = TxIn(
        prev_txid=prev_txid,
        prev_vout=prev_vout,
        min_input_age_blocks=min_input_age_blocks,
    )
    validate_tx_in(tx_in)
    return tx_in


def decode_tx_in(data: bytes) -> TxIn:
    r = ByteReader(data)
    tx_in = read_tx_in(r)
    r.finish()
    return tx_in


def validate_base_tx(tx: BaseTx) -> None:
    if isinstance(tx, CoinbaseTx):
        _check_uint(tx.block_height, 0, U64_MAX, "coinbase.block_height")
        _check_bytes_bounded(tx.miner_tag, MAX_MINER_TAG, "coinbase.miner_tag")
        if len(tx.outputs) > MAX_TX_IO:
            raise CodecError(f"coinbase.outputs count {len(tx.outputs)} > {MAX_TX_IO}")
        if tx.block_height == 0 and len(tx.outputs) != 0:
            raise CodecError("height-0 coinbase must have 0 outputs")
        for out in tx.outputs:
            if not isinstance(out, SpendableOut):
                raise CodecError("coinbase outputs must all be Spendable")
            validate_tx_out(out)
    elif isinstance(tx, SpendTx):
        _check_uint(tx.tx_version, 0, U32_MAX, "spend.tx_version")
        if tx.tx_version != TX_VERSION:
            raise CodecError(f"unsupported spend.tx_version: {tx.tx_version}")
        _check_uint(tx.min_spend_height, 0, U64_MAX, "spend.min_spend_height")
        if not (1 <= len(tx.inputs) <= MAX_TX_IO):
            raise CodecError(f"spend.inputs count {len(tx.inputs)} not in 1..={MAX_TX_IO}")
        if not (1 <= len(tx.outputs) <= MAX_TX_IO):
            raise CodecError(f"spend.outputs count {len(tx.outputs)} not in 1..={MAX_TX_IO}")
        for tx_in in tx.inputs:
            validate_tx_in(tx_in)
        for out in tx.outputs:
            validate_tx_out(out)
    else:
        raise CodecError(f"unknown BaseTx variant: {type(tx)!r}")


def encode_base_tx(tx: BaseTx) -> bytes:
    validate_base_tx(tx)
    if isinstance(tx, CoinbaseTx):
        return (
            b"\x00"
            + encode_u64le(tx.block_height, "coinbase.block_height")
            + encode_compact_size(len(tx.miner_tag))
            + tx.miner_tag
            + encode_compact_size(len(tx.outputs))
            + b"".join(encode_tx_out(o) for o in tx.outputs)
        )
    if isinstance(tx, SpendTx):
        return (
            b"\x01"
            + encode_u32le(tx.tx_version, "spend.tx_version")
            + encode_u64le(tx.min_spend_height, "spend.min_spend_height")
            + encode_compact_size(len(tx.inputs))
            + b"".join(encode_tx_in(i) for i in tx.inputs)
            + encode_compact_size(len(tx.outputs))
            + b"".join(encode_tx_out(o) for o in tx.outputs)
        )
    raise AssertionError("unreachable")


def read_base_tx(r: ByteReader) -> BaseTx:
    tag = r.read_u8()
    if tag == 0x00:
        block_height = r.read_u64le()
        tag_len = read_compact_size(r)
        if tag_len > MAX_MINER_TAG:
            raise CodecError(f"coinbase.miner_tag length {tag_len} > {MAX_MINER_TAG}")
        miner_tag = r.read_bytes(tag_len)
        out_count = read_compact_size(r)
        if out_count > MAX_TX_IO:
            raise CodecError(f"coinbase.outputs count {out_count} > {MAX_TX_IO}")
        outputs: list[SpendableOut] = []
        for _ in range(out_count):
            out = read_tx_out(r)
            if not isinstance(out, SpendableOut):
                raise CodecError("coinbase output is not Spendable")
            outputs.append(out)
        cb = CoinbaseTx(
            block_height=block_height,
            miner_tag=miner_tag,
            outputs=tuple(outputs),
        )
        validate_base_tx(cb)
        return cb
    if tag == 0x01:
        tx_version = r.read_u32le()
        min_spend_height = r.read_u64le()
        in_count = read_compact_size(r)
        if not (1 <= in_count <= MAX_TX_IO):
            raise CodecError(f"spend.inputs count {in_count} not in 1..={MAX_TX_IO}")
        inputs = tuple(read_tx_in(r) for _ in range(in_count))
        out_count = read_compact_size(r)
        if not (1 <= out_count <= MAX_TX_IO):
            raise CodecError(f"spend.outputs count {out_count} not in 1..={MAX_TX_IO}")
        sp_outputs = tuple(read_tx_out(r) for _ in range(out_count))
        sp = SpendTx(
            min_spend_height=min_spend_height,
            inputs=inputs,
            outputs=sp_outputs,
            tx_version=tx_version,
        )
        validate_base_tx(sp)
        return sp
    raise CodecError(f"unknown BaseTx tag: 0x{tag:02x}")


def decode_base_tx(data: bytes) -> BaseTx:
    r = ByteReader(data)
    tx = read_base_tx(r)
    r.finish()
    return tx


def validate_input_witness(w: InputWitness) -> None:
    if not isinstance(w, SingleSigWitness):
        raise CodecError(f"unknown InputWitness variant: {type(w)!r}")
    if w.template_tag != 0x00:
        raise CodecError(f"unsupported template_tag: 0x{w.template_tag:02x}")
    if w.scheme_id not in (0x01, 0x02):
        raise CodecError(f"unsupported scheme_id: {w.scheme_id}")
    _check_bytes_fixed(w.pubkey, PUBKEY_LEN, "witness.pubkey")
    _check_bytes_fixed(w.signature, SIGNATURE_LEN, "witness.signature")


def encode_input_witness(w: InputWitness) -> bytes:
    validate_input_witness(w)
    return (
        encode_u8(w.template_tag, "witness.template_tag")
        + encode_u8(w.scheme_id, "witness.scheme_id")
        + w.pubkey
        + w.signature
    )


def read_input_witness(r: ByteReader) -> InputWitness:
    template_tag = r.read_u8()
    if template_tag != 0x00:
        raise CodecError(f"unknown witness template_tag: 0x{template_tag:02x}")
    scheme_id = r.read_u8()
    if scheme_id not in (0x01, 0x02):
        raise CodecError(f"unknown witness scheme_id: 0x{scheme_id:02x}")
    pubkey = r.read_bytes(PUBKEY_LEN)
    signature = r.read_bytes(SIGNATURE_LEN)
    w = SingleSigWitness(
        scheme_id=scheme_id,
        pubkey=pubkey,
        signature=signature,
        template_tag=template_tag,
    )
    validate_input_witness(w)
    return w


def decode_input_witness(data: bytes) -> InputWitness:
    r = ByteReader(data)
    w = read_input_witness(r)
    r.finish()
    return w


def validate_tx_witness(witness: tuple[InputWitness, ...]) -> None:
    if len(witness) > MAX_TX_IO:
        raise CodecError(f"TxWitness count {len(witness)} > {MAX_TX_IO}")
    for w in witness:
        validate_input_witness(w)


def encode_tx_witness(witness: tuple[InputWitness, ...]) -> bytes:
    validate_tx_witness(witness)
    return encode_compact_size(len(witness)) + b"".join(
        encode_input_witness(w) for w in witness
    )


def read_tx_witness(r: ByteReader) -> tuple[InputWitness, ...]:
    count = read_compact_size(r)
    if count > MAX_TX_IO:
        raise CodecError(f"TxWitness count {count} > {MAX_TX_IO}")
    return tuple(read_input_witness(r) for _ in range(count))


def decode_tx_witness(data: bytes) -> tuple[InputWitness, ...]:
    r = ByteReader(data)
    w = read_tx_witness(r)
    r.finish()
    return w


def validate_transaction(tx: Transaction) -> None:
    validate_base_tx(tx.base)
    validate_tx_witness(tx.witness)
    if isinstance(tx.base, CoinbaseTx):
        if len(tx.witness) != 0:
            raise CodecError("Coinbase transaction must have empty TxWitness")
    elif isinstance(tx.base, SpendTx):
        if len(tx.witness) != len(tx.base.inputs):
            raise CodecError(
                f"Spend witness count {len(tx.witness)} != input count {len(tx.base.inputs)}"
            )


def encode_transaction(tx: Transaction) -> bytes:
    validate_transaction(tx)
    return encode_base_tx(tx.base) + encode_tx_witness(tx.witness)


def read_transaction(r: ByteReader) -> Transaction:
    base = read_base_tx(r)
    witness = read_tx_witness(r)
    tx = Transaction(base=base, witness=witness)
    validate_transaction(tx)
    return tx


def decode_transaction(data: bytes) -> Transaction:
    r = ByteReader(data)
    tx = read_transaction(r)
    r.finish()
    return tx


def validate_block(block: Block) -> None:
    """Validate wire-format constraints of `Block` (§4.2).

    Note: `vectors/codec_vectors.json` boundary row `"4096 transactions"` repeats
    a coinbase 4,096 times and uses a sample header without matching roots,
    confirming that wire-level `Block` decoding checks `1 <= tx_count <= 4,096`
    and element validity, while `txs[0]` coinbase / `txs[1..]` spend / root matching
    are checked separately at contextual block validation.
    """
    validate_header(block.header)
    if not (1 <= len(block.txs) <= MAX_BLOCK_TXS):
        raise CodecError(
            f"block transaction count {len(block.txs)} not in 1..={MAX_BLOCK_TXS}"
        )
    for tx in block.txs:
        validate_transaction(tx)


def encode_block(block: Block) -> bytes:
    validate_block(block)
    return (
        encode_header(block.header)
        + encode_compact_size(len(block.txs))
        + b"".join(encode_transaction(tx) for tx in block.txs)
    )


def read_block(r: ByteReader) -> Block:
    header = read_header(r)
    tx_count = read_compact_size(r)
    if not (1 <= tx_count <= MAX_BLOCK_TXS):
        raise CodecError(f"block tx_count {tx_count} not in 1..={MAX_BLOCK_TXS}")
    txs = tuple(read_transaction(r) for _ in range(tx_count))
    blk = Block(header=header, txs=txs)
    validate_block(blk)
    return blk


def decode_block(data: bytes) -> Block:
    r = ByteReader(data)
    blk = read_block(r)
    r.finish()
    return blk


# ---------------------------------------------------------------------------
# Sighash preimage codec, sub-digests, locking digest, and signature message (§4.4)
# ---------------------------------------------------------------------------


def validate_sighash_preimage(p: SighashPreimage) -> None:
    _check_bytes_fixed(p.genesis_id, 32, "sighash.genesis_id")
    _check_uint(p.tx_version, 0, U32_MAX, "sighash.tx_version")
    if p.tx_version != TX_VERSION:
        raise CodecError(f"unsupported sighash.tx_version: {p.tx_version}")
    _check_uint(p.min_spend_height, 0, U64_MAX, "sighash.min_spend_height")
    _check_bytes_fixed(p.prevouts_digest, 32, "sighash.prevouts_digest")
    _check_bytes_fixed(p.amounts_digest, 32, "sighash.amounts_digest")
    _check_bytes_fixed(p.locking_digests_digest, 32, "sighash.locking_digests_digest")
    _check_bytes_fixed(p.input_ages_digest, 32, "sighash.input_ages_digest")
    _check_bytes_fixed(p.outputs_digest, 32, "sighash.outputs_digest")
    _check_uint(p.total_input_atoms, 0, U64_MAX, "sighash.total_input_atoms")
    _check_uint(p.fee_atoms, 0, U64_MAX, "sighash.fee_atoms")
    _check_uint(p.input_index, 0, U32_MAX, "sighash.input_index")
    if p.scheme_id not in (0x01, 0x02):
        raise CodecError(f"unsupported sighash.scheme_id: {p.scheme_id}")
    if p.spend_branch_tag != 0x00:
        raise CodecError(f"unsupported sighash.spend_branch_tag: {p.spend_branch_tag}")
    if p.witness_form != 0x00:
        raise CodecError(f"unsupported sighash.witness_form: {p.witness_form}")


def encode_sighash_preimage(p: SighashPreimage) -> bytes:
    validate_sighash_preimage(p)
    out = (
        bytes([TAG_SIGHASH_PREIMAGE])
        + p.genesis_id
        + encode_u32le(p.tx_version, "sighash.tx_version")
        + encode_u64le(p.min_spend_height, "sighash.min_spend_height")
        + p.prevouts_digest
        + p.amounts_digest
        + p.locking_digests_digest
        + p.input_ages_digest
        + p.outputs_digest
        + encode_u64le(p.total_input_atoms, "sighash.total_input_atoms")
        + encode_u64le(p.fee_atoms, "sighash.fee_atoms")
        + encode_u32le(p.input_index, "sighash.input_index")
        + encode_u8(p.scheme_id, "sighash.scheme_id")
        + encode_u8(p.spend_branch_tag, "sighash.spend_branch_tag")
        + encode_u8(p.witness_form, "sighash.witness_form")
    )
    assert len(out) == SIGHASH_PREIMAGE_LEN
    return out


def decode_sighash_preimage(data: bytes) -> SighashPreimage:
    r = ByteReader(data)
    tag = r.read_u8()
    if tag != TAG_SIGHASH_PREIMAGE:
        raise CodecError(f"wrong sighash preimage tag: 0x{tag:02x}")
    genesis_id = r.read_bytes(32)
    tx_version = r.read_u32le()
    min_spend_height = r.read_u64le()
    prevouts_digest = r.read_bytes(32)
    amounts_digest = r.read_bytes(32)
    locking_digests_digest = r.read_bytes(32)
    input_ages_digest = r.read_bytes(32)
    outputs_digest = r.read_bytes(32)
    total_input_atoms = r.read_u64le()
    fee_atoms = r.read_u64le()
    input_index = r.read_u32le()
    scheme_id = r.read_u8()
    spend_branch_tag = r.read_u8()
    witness_form = r.read_u8()
    r.finish()
    p = SighashPreimage(
        genesis_id=genesis_id,
        tx_version=tx_version,
        min_spend_height=min_spend_height,
        prevouts_digest=prevouts_digest,
        amounts_digest=amounts_digest,
        locking_digests_digest=locking_digests_digest,
        input_ages_digest=input_ages_digest,
        outputs_digest=outputs_digest,
        total_input_atoms=total_input_atoms,
        fee_atoms=fee_atoms,
        input_index=input_index,
        scheme_id=scheme_id,
        spend_branch_tag=spend_branch_tag,
        witness_form=witness_form,
    )
    validate_sighash_preimage(p)
    return p


def compute_prevouts_digest(inputs: tuple[TxIn, ...]) -> bytes:
    if not (1 <= len(inputs) <= MAX_TX_IO):
        raise CodecError(f"inputs count {len(inputs)} not in 1..={MAX_TX_IO}")
    for inp in inputs:
        validate_tx_in(inp)
    body = b"".join(
        inp.prev_txid + encode_u32le(inp.prev_vout, "prev_vout") for inp in inputs
    )
    return sha3_256(bytes([TAG_SUB_PREVOUTS]) + encode_u32le(len(inputs)) + body)


def compute_amounts_digest(spent_prevouts: tuple[SpendableOut, ...]) -> bytes:
    if not (1 <= len(spent_prevouts) <= MAX_TX_IO):
        raise CodecError(
            f"spent_prevouts count {len(spent_prevouts)} not in 1..={MAX_TX_IO}"
        )
    for p in spent_prevouts:
        validate_tx_out(p)
    body = b"".join(encode_u64le(p.amount, "prevout.amount") for p in spent_prevouts)
    return sha3_256(
        bytes([TAG_SUB_AMOUNTS]) + encode_u32le(len(spent_prevouts)) + body
    )


def compute_locking_digests_digest(spent_prevouts: tuple[SpendableOut, ...]) -> bytes:
    if not (1 <= len(spent_prevouts) <= MAX_TX_IO):
        raise CodecError(
            f"spent_prevouts count {len(spent_prevouts)} not in 1..={MAX_TX_IO}"
        )
    for p in spent_prevouts:
        validate_tx_out(p)
    body = b"".join(p.locking_digest for p in spent_prevouts)
    return sha3_256(
        bytes([TAG_SUB_LOCKING_DIGESTS]) + encode_u32le(len(spent_prevouts)) + body
    )


def compute_input_ages_digest(inputs: tuple[TxIn, ...]) -> bytes:
    if not (1 <= len(inputs) <= MAX_TX_IO):
        raise CodecError(f"inputs count {len(inputs)} not in 1..={MAX_TX_IO}")
    for inp in inputs:
        validate_tx_in(inp)
    body = b"".join(
        encode_u32le(inp.min_input_age_blocks, "min_input_age_blocks")
        for inp in inputs
    )
    return sha3_256(bytes([TAG_SUB_INPUT_AGES]) + encode_u32le(len(inputs)) + body)


def compute_outputs_digest(outputs: tuple[TxOut, ...]) -> bytes:
    if not (1 <= len(outputs) <= MAX_TX_IO):
        raise CodecError(f"outputs count {len(outputs)} not in 1..={MAX_TX_IO}")
    body = b"".join(encode_tx_out(o) for o in outputs)
    return sha3_256(bytes([TAG_SUB_OUTPUTS]) + encode_u32le(len(outputs)) + body)


def build_sighash_preimage(
    genesis_id: bytes,
    spend: SpendTx,
    spent_prevouts: tuple[SpendableOut, ...],
    total_input_atoms: int,
    fee_atoms: int,
    input_index: int,
    scheme_id: int,
    spend_branch_tag: int = 0x00,
    witness_form: int = 0x00,
) -> SighashPreimage:
    validate_base_tx(spend)
    if len(spent_prevouts) != len(spend.inputs):
        raise CodecError("spent_prevouts length must equal spend.inputs length")
    p = SighashPreimage(
        genesis_id=genesis_id,
        tx_version=spend.tx_version,
        min_spend_height=spend.min_spend_height,
        prevouts_digest=compute_prevouts_digest(spend.inputs),
        amounts_digest=compute_amounts_digest(spent_prevouts),
        locking_digests_digest=compute_locking_digests_digest(spent_prevouts),
        input_ages_digest=compute_input_ages_digest(spend.inputs),
        outputs_digest=compute_outputs_digest(spend.outputs),
        total_input_atoms=total_input_atoms,
        fee_atoms=fee_atoms,
        input_index=input_index,
        scheme_id=scheme_id,
        spend_branch_tag=spend_branch_tag,
        witness_form=witness_form,
    )
    validate_sighash_preimage(p)
    return p


def signature_message(preimage: SighashPreimage) -> bytes:
    """Compute M = SHA3-256(SighashPreimage_228B) (§4.4)."""
    return sha3_256(encode_sighash_preimage(preimage))


def locking_digest_singlesig(scheme_id: int, pubkey: bytes) -> bytes:
    """Compute SHA3-256(0x30 || 0x00 || scheme_id || pubkey) (§4.4)."""
    if scheme_id not in (0x01, 0x02):
        raise CodecError(f"unsupported scheme_id: {scheme_id}")
    _check_bytes_fixed(pubkey, PUBKEY_LEN, "pubkey")
    return sha3_256(bytes([TAG_LOCKING_DIGEST, 0x00, scheme_id]) + pubkey)


# ---------------------------------------------------------------------------
# Identity, PoW, Merkle roots, and block weight (§2.1, §2.2, §4.5)
# ---------------------------------------------------------------------------


def compute_txid(base: BaseTx) -> bytes:
    return sha3_256(bytes([TAG_TXID]) + encode_base_tx(base))


def compute_witness_hash(witness: tuple[InputWitness, ...]) -> bytes:
    return sha3_256(bytes([TAG_WITNESS_HASH]) + encode_tx_witness(witness))


def compute_wtxid(tx: Transaction) -> bytes:
    validate_transaction(tx)
    t_id = compute_txid(tx.base)
    w_hash = compute_witness_hash(tx.witness)
    return sha3_256(bytes([TAG_WTXID]) + t_id + w_hash)


def compute_block_id(header: BlockHeader) -> bytes:
    return sha3_256(bytes([TAG_BLOCK_ID]) + encode_header(header))


def compute_pow_context(header: BlockHeader) -> bytes:
    """`context = SHA3-256(0x08 || header[32..144])` (§2.2): every field but the nonce."""
    return sha3_256(bytes([TAG_POW_CONTEXT]) + encode_header(header)[NONCE_LEN:])


def compute_pow_outer(blake3_inner: bytes, nonce: bytes, context: bytes) -> bytes:
    """`SHA3-256(0x07 || BLAKE3(header_144B) || nonce || context)` (§2.2), a 97 B input."""
    _check_bytes_fixed(blake3_inner, 32, "blake3_inner")
    _check_bytes_fixed(nonce, NONCE_LEN, "nonce")
    _check_bytes_fixed(context, 32, "pow_context")
    return sha3_256(bytes([TAG_POW_OUTER]) + blake3_inner + nonce + context)


def compute_pow_hash(header: BlockHeader) -> bytes:
    inner = blake3_hash32(encode_header(header))
    return compute_pow_outer(inner, header.nonce, compute_pow_context(header))


def domain_merkle_root(leaves: list[bytes] | tuple[bytes, ...]) -> bytes:
    """Compute domain-separated, sentinel-padded binary Merkle root (§2.1, §2.3).

    - Leaf digest: SHA3-256(0x00 || leaf_32B)
    - Padding digest (to next power of 2, for count >= 2): SHA3-256(0x02)
    - Internal node digest: SHA3-256(0x01 || left_32B || right_32B)
    """
    if not leaves:
        raise CodecError("domain_merkle_root requires at least 1 leaf")
    level: list[bytes] = []
    for idx, leaf in enumerate(leaves):
        _check_bytes_fixed(leaf, 32, f"merkle_leaf[{idx}]")
        level.append(sha3_256(bytes([TAG_MERKLE_LEAF]) + leaf))

    target_width = 1
    while target_width < len(level):
        target_width <<= 1

    if len(level) < target_width:
        pad_digest = sha3_256(bytes([TAG_MERKLE_PAD]))
        level.extend([pad_digest] * (target_width - len(level)))

    while len(level) > 1:
        next_level: list[bytes] = []
        for i in range(0, len(level), 2):
            next_level.append(
                sha3_256(bytes([TAG_MERKLE_NODE]) + level[i] + level[i + 1])
            )
        level = next_level

    return level[0]


def compute_tx_merkle_root(txids: list[bytes] | tuple[bytes, ...]) -> bytes:
    if not (1 <= len(txids) <= MAX_BLOCK_TXS):
        raise CodecError(f"tx_merkle_root requires 1..={MAX_BLOCK_TXS} txids, got {len(txids)}")
    root = domain_merkle_root(txids)
    return sha3_256(
        bytes([TAG_TX_MERKLE_ROOT]) + encode_u64le(len(txids), "tx_count") + root
    )


def compute_witness_commitment_root(wtxids: list[bytes] | tuple[bytes, ...]) -> bytes:
    if not (1 <= len(wtxids) <= MAX_BLOCK_TXS):
        raise CodecError(
            f"witness_commitment_root requires 1..={MAX_BLOCK_TXS} wtxids, got {len(wtxids)}"
        )
    root = domain_merkle_root(wtxids)
    return sha3_256(
        bytes([TAG_WITNESS_COMMITMENT_ROOT])
        + encode_u64le(len(wtxids), "tx_count")
        + root
    )


def extra_sig_weight(scheme_id: int) -> int:
    """Testnet v0 extra signature weight (§4.5)."""
    if scheme_id in (0x01, 0x02):
        return 0
    raise CodecError(f"unknown scheme_id: {scheme_id}")


def count_spendable_outputs(base: BaseTx) -> int:
    if isinstance(base, CoinbaseTx):
        return len(base.outputs)
    if isinstance(base, SpendTx):
        return sum(1 for o in base.outputs if isinstance(o, SpendableOut))
    raise CodecError(f"unknown BaseTx: {type(base)!r}")


def tx_weight(tx: Transaction) -> int:
    """Compute tx_weight(tx) from §4.5."""
    raw = encode_transaction(tx)
    sig_extra = sum(extra_sig_weight(w.scheme_id) for w in tx.witness)
    spendable_count = count_spendable_outputs(tx.base)
    return len(raw) + sig_extra + S_OUT_WEIGHT * spendable_count


def block_weight(block: Block) -> int:
    """Compute block_weight(block) from §4.5."""
    validate_block(block)
    return (
        HEADER_LEN
        + len(encode_compact_size(len(block.txs)))
        + sum(tx_weight(tx) for tx in block.txs)
    )


# ---------------------------------------------------------------------------
# Strict JSON and shorthand-hex loader for vectors/codec_vectors.json
# ---------------------------------------------------------------------------

_HEX_RE = re.compile(r"^[0-9a-f]*$")
_DEC_RE = re.compile(r"^(0|[1-9][0-9]*)$")


def parse_shorthand_hex(spec: str) -> bytes:
    """Expand dot-separated hex shorthand with `<hex>*<count>` repetitions."""
    if not isinstance(spec, str):
        raise InputError(f"expected hex string, got {type(spec).__name__}")
    if spec == "":
        return b""
    out = bytearray()
    for part in spec.split("."):
        if not part:
            raise InputError(f"empty segment in shorthand hex {spec!r}")
        if "*" in part:
            pieces = part.split("*")
            if len(pieces) != 2:
                raise InputError(f"malformed repeat segment {part!r} in {spec!r}")
            hex_chunk, count_str = pieces
            count = parse_dec_uint(count_str, "repeat count")
        else:
            hex_chunk = part
            count = 1
        if len(hex_chunk) % 2 != 0 or not _HEX_RE.fullmatch(hex_chunk):
            raise InputError(f"invalid lowercase hex chunk {hex_chunk!r} in {spec!r}")
        if len(out) + len(hex_chunk) // 2 * count > MAX_EXPANDED_BYTES:
            raise InputError(f"shorthand hex expands past {MAX_EXPANDED_BYTES} B")
        out.extend(bytes.fromhex(hex_chunk) * count)
    return bytes(out)


def parse_dec_uint(val: Any, name: str = "integer") -> int:
    if not isinstance(val, str) or not _DEC_RE.fullmatch(val):
        raise InputError(f"{name} must be canonical non-negative decimal string, got {val!r}")
    if len(val) > MAX_DEC_DIGITS:
        raise InputError(f"{name} has {len(val)} digits, more than any u64")
    return int(val)


def _no_dup_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise InputError(f"duplicate JSON key: {k!r}")
        obj[k] = v
    return obj


def _reject_json_number(val: str) -> Any:
    raise InputError(f"bare JSON number forbidden, write it as a string: {val[:40]!r}")


def load_strict_json(path: Path) -> Any:
    try:
        st = path.stat()
    except OSError as exc:
        raise InputError(f"cannot stat {path}: {exc}") from exc
    if not path.is_file():
        raise InputError(f"not a regular file: {path}")
    if st.st_size > MAX_VECTOR_FILE_BYTES:
        raise InputError(
            f"file {path} is too large ({st.st_size} B > {MAX_VECTOR_FILE_BYTES} B)"
        )
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise InputError(f"cannot read UTF-8 JSON from {path}: {exc}") from exc
    try:
        return json.loads(
            raw,
            object_pairs_hook=_no_dup_object_pairs,
            parse_float=_reject_json_number,
            parse_int=_reject_json_number,
            parse_constant=_reject_json_number,
        )
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid JSON in {path}: {exc}") from exc
    except RecursionError as exc:
        raise InputError(f"JSON in {path} is nested too deeply") from exc


# ---------------------------------------------------------------------------
# Structured JSON value converters for `valid` rows in codec_vectors.json
# ---------------------------------------------------------------------------


def _require_exact_keys(obj: Any, expected: set[str], ctx: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise InputError(f"{ctx}: expected JSON object, got {type(obj).__name__}")
    actual = set(obj.keys())
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        raise InputError(f"{ctx}: key mismatch (missing={missing}, extra={extra})")
    return obj


def _header_from_json(obj: Any) -> BlockHeader:
    d = _require_exact_keys(
        obj,
        {
            "nonce",
            "prev_hash",
            "tx_merkle_root",
            "witness_commitment_root",
            "timestamp",
            "n_bits",
        },
        "header",
    )
    return BlockHeader(
        nonce=parse_shorthand_hex(d["nonce"]),
        prev_hash=parse_shorthand_hex(d["prev_hash"]),
        tx_merkle_root=parse_shorthand_hex(d["tx_merkle_root"]),
        witness_commitment_root=parse_shorthand_hex(d["witness_commitment_root"]),
        timestamp=parse_dec_uint(d["timestamp"], "header.timestamp"),
        n_bits=parse_dec_uint(d["n_bits"], "header.n_bits"),
        version=HEADER_VERSION,
    )


def _tx_out_from_json(obj: Any) -> TxOut:
    if not isinstance(obj, dict) or len(obj) != 1:
        raise InputError(f"tx_out: expected single-variant object, got {obj!r}")
    if "spendable" in obj:
        d = _require_exact_keys(
            obj["spendable"], {"amount", "locking_digest"}, "tx_out.spendable"
        )
        return SpendableOut(
            amount=parse_dec_uint(d["amount"], "spendable.amount"),
            locking_digest=parse_shorthand_hex(d["locking_digest"]),
        )
    if "burn_data" in obj:
        d = _require_exact_keys(
            obj["burn_data"], {"amount", "payload"}, "tx_out.burn_data"
        )
        return BurnDataOut(
            burn_amount=parse_dec_uint(d["amount"], "burn_data.amount"),
            payload=parse_shorthand_hex(d["payload"]),
        )
    raise InputError(f"tx_out: unknown variant key in {list(obj.keys())!r}")


def _tx_in_from_json(obj: Any) -> TxIn:
    d = _require_exact_keys(
        obj, {"prev_txid", "prev_vout", "min_input_age_blocks"}, "tx_in"
    )
    return TxIn(
        prev_txid=parse_shorthand_hex(d["prev_txid"]),
        prev_vout=parse_dec_uint(d["prev_vout"], "tx_in.prev_vout"),
        min_input_age_blocks=parse_dec_uint(
            d["min_input_age_blocks"], "tx_in.min_input_age_blocks"
        ),
    )


def _base_tx_from_json(obj: Any) -> BaseTx:
    if not isinstance(obj, dict) or len(obj) != 1:
        raise InputError(f"base_tx: expected single-variant object, got {obj!r}")
    if "coinbase" in obj:
        d = _require_exact_keys(
            obj["coinbase"],
            {"block_height", "miner_tag", "outputs"},
            "base_tx.coinbase",
        )
        if not isinstance(d["outputs"], list):
            raise InputError("coinbase.outputs must be a JSON list")
        outs: list[SpendableOut] = []
        for item in d["outputs"]:
            parsed = _tx_out_from_json(item)
            if not isinstance(parsed, SpendableOut):
                raise CodecError("coinbase output in JSON is not spendable")
            outs.append(parsed)
        return CoinbaseTx(
            block_height=parse_dec_uint(d["block_height"], "coinbase.block_height"),
            miner_tag=parse_shorthand_hex(d["miner_tag"]),
            outputs=tuple(outs),
        )
    if "spend" in obj:
        d = _require_exact_keys(
            obj["spend"],
            {"min_spend_height", "inputs", "outputs"},
            "base_tx.spend",
        )
        if not isinstance(d["inputs"], list) or not isinstance(d["outputs"], list):
            raise InputError("spend.inputs and spend.outputs must be JSON lists")
        return SpendTx(
            min_spend_height=parse_dec_uint(
                d["min_spend_height"], "spend.min_spend_height"
            ),
            inputs=tuple(_tx_in_from_json(x) for x in d["inputs"]),
            outputs=tuple(_tx_out_from_json(x) for x in d["outputs"]),
            tx_version=TX_VERSION,
        )
    raise InputError(f"base_tx: unknown variant key in {list(obj.keys())!r}")


def _tx_witness_from_json(obj: Any) -> tuple[InputWitness, ...]:
    if not isinstance(obj, list):
        raise InputError("tx_witness: expected JSON list")
    items: list[InputWitness] = []
    for entry in obj:
        d = _require_exact_keys(
            entry, {"scheme_id", "pubkey", "signature"}, "input_witness"
        )
        items.append(
            SingleSigWitness(
                scheme_id=parse_dec_uint(d["scheme_id"], "witness.scheme_id"),
                pubkey=parse_shorthand_hex(d["pubkey"]),
                signature=parse_shorthand_hex(d["signature"]),
                template_tag=0x00,
            )
        )
    return tuple(items)


def _transaction_from_json(obj: Any) -> Transaction:
    d = _require_exact_keys(obj, {"base", "witness"}, "transaction")
    return Transaction(
        base=_base_tx_from_json(d["base"]),
        witness=_tx_witness_from_json(d["witness"]),
    )


def _block_from_json(obj: Any) -> Block:
    d = _require_exact_keys(obj, {"header", "txs"}, "block")
    if not isinstance(d["txs"], list):
        raise InputError("block.txs must be a JSON list")
    return Block(
        header=_header_from_json(d["header"]),
        txs=tuple(_transaction_from_json(x) for x in d["txs"]),
    )


def _sighash_from_json(obj: Any) -> SighashPreimage:
    d = _require_exact_keys(
        obj,
        {
            "genesis_id",
            "min_spend_height",
            "prevouts",
            "amounts",
            "locking_digests",
            "input_ages",
            "outputs",
            "total_input_atoms",
            "fee_atoms",
            "input_index",
            "scheme_id",
        },
        "sighash",
    )
    return SighashPreimage(
        genesis_id=parse_shorthand_hex(d["genesis_id"]),
        tx_version=TX_VERSION,
        min_spend_height=parse_dec_uint(
            d["min_spend_height"], "sighash.min_spend_height"
        ),
        prevouts_digest=parse_shorthand_hex(d["prevouts"]),
        amounts_digest=parse_shorthand_hex(d["amounts"]),
        locking_digests_digest=parse_shorthand_hex(d["locking_digests"]),
        input_ages_digest=parse_shorthand_hex(d["input_ages"]),
        outputs_digest=parse_shorthand_hex(d["outputs"]),
        total_input_atoms=parse_dec_uint(
            d["total_input_atoms"], "sighash.total_input_atoms"
        ),
        fee_atoms=parse_dec_uint(d["fee_atoms"], "sighash.fee_atoms"),
        input_index=parse_dec_uint(d["input_index"], "sighash.input_index"),
        scheme_id=parse_dec_uint(d["scheme_id"], "sighash.scheme_id"),
        spend_branch_tag=0x00,
        witness_form=0x00,
    )


def encode_by_kind(kind: str, value_json: Any) -> tuple[Any, bytes]:
    if kind == "header":
        v = _header_from_json(value_json)
        return v, encode_header(v)
    if kind == "tx_out":
        v2 = _tx_out_from_json(value_json)
        return v2, encode_tx_out(v2)
    if kind == "tx_in":
        v3 = _tx_in_from_json(value_json)
        return v3, encode_tx_in(v3)
    if kind == "base_tx":
        v4 = _base_tx_from_json(value_json)
        return v4, encode_base_tx(v4)
    if kind == "tx_witness":
        v5 = _tx_witness_from_json(value_json)
        return v5, encode_tx_witness(v5)
    if kind == "transaction":
        v6 = _transaction_from_json(value_json)
        return v6, encode_transaction(v6)
    if kind == "block":
        v7 = _block_from_json(value_json)
        return v7, encode_block(v7)
    if kind == "sighash":
        v8 = _sighash_from_json(value_json)
        return v8, encode_sighash_preimage(v8)
    raise InputError(f"unknown valid vector kind: {kind!r}")


def decode_and_reencode_by_kind(kind: str, raw: bytes) -> tuple[Any, bytes]:
    if kind == "compact_size":
        v = decode_compact_size(raw)
        return v, encode_compact_size(v)
    if kind == "header":
        v2 = decode_header(raw)
        return v2, encode_header(v2)
    if kind == "tx_out":
        v3 = decode_tx_out(raw)
        return v3, encode_tx_out(v3)
    if kind == "tx_in":
        v4 = decode_tx_in(raw)
        return v4, encode_tx_in(v4)
    if kind == "base_tx":
        v5 = decode_base_tx(raw)
        return v5, encode_base_tx(v5)
    if kind == "input_witness":
        vw = decode_input_witness(raw)
        return vw, encode_input_witness(vw)
    if kind == "tx_witness":
        v6 = decode_tx_witness(raw)
        return v6, encode_tx_witness(v6)
    if kind == "transaction":
        v7 = decode_transaction(raw)
        return v7, encode_transaction(v7)
    if kind == "block":
        v8 = decode_block(raw)
        return v8, encode_block(v8)
    if kind == "sighash":
        v9 = decode_sighash_preimage(raw)
        return v9, encode_sighash_preimage(v9)
    raise InputError(f"unknown vector kind: {kind!r}")


# ---------------------------------------------------------------------------
# Verification of vectors/codec_vectors.json and spec §§4 & 8 `[computed]` values
# ---------------------------------------------------------------------------


def _record_result(
    lines: list[str],
    failures: list[str],
    label: str,
    ok: bool,
    detail: str,
) -> None:
    status = "PASS" if ok else "FAIL"
    line = f"[{status}] {label}: {detail}"
    lines.append(line)
    if not ok:
        failures.append(line)


def verify_codec_vectors_dict(data: Any) -> tuple[list[str], list[str]]:
    """Verify every row across all 10 sections of `vectors/codec_vectors.json`."""
    expected_sections = {
        "compact_size",
        "valid",
        "boundary",
        "byte_sweep",
        "blocks",
        "roots",
        "signed",
        "locks",
        "pow",
        "hashes",
    }
    root = _require_exact_keys(data, expected_sections, "codec_vectors root")
    for sec_name in expected_sections:
        if not isinstance(root[sec_name], list) or not root[sec_name]:
            raise InputError(f"section {sec_name!r} must be a non-empty list")

    lines: list[str] = []
    failures: list[str] = []

    # 1. compact_size
    for idx, row in enumerate(root["compact_size"]):
        d = _require_exact_keys(row, {"value", "bytes"}, f"compact_size[{idx}]")
        val = parse_dec_uint(d["value"], f"compact_size[{idx}].value")
        expected_bytes = parse_shorthand_hex(d["bytes"])
        label = f"vectors.compact_size[{idx}] ({val})"
        try:
            enc = encode_compact_size(val)
            dec = decode_compact_size(expected_bytes)
            reenc = encode_compact_size(dec)
            ok = (enc == expected_bytes) and (dec == val) and (reenc == expected_bytes)
            detail = (
                f"bytes={expected_bytes.hex()}"
                if ok
                else f"expected={expected_bytes.hex()} enc={enc.hex()} dec={dec}"
            )
        except CodecError as exc:
            ok = False
            detail = f"unexpected CodecError: {exc}"
        _record_result(lines, failures, label, ok, detail)

    # Index valid byte strings by (kind, name) for byte_sweep lookup
    valid_bytes_by_key: dict[tuple[str, str], bytes] = {}

    # 2. valid
    for idx, row in enumerate(root["valid"]):
        d = _require_exact_keys(
            row, {"name", "kind", "value", "bytes"}, f"valid[{idx}]"
        )
        name = d["name"]
        kind = d["kind"]
        if not isinstance(name, str) or not isinstance(kind, str):
            raise InputError(f"valid[{idx}] name/kind must be strings")
        expected_bytes = parse_shorthand_hex(d["bytes"])
        valid_bytes_by_key[(kind, name)] = expected_bytes
        label = f"vectors.valid[{idx}] {kind}:{name}"
        try:
            typed_val, enc = encode_by_kind(kind, d["value"])
            dec_val, reenc = decode_and_reencode_by_kind(kind, expected_bytes)
            # Check trailing-byte refusal and prefix-free truncation refusal
            trailing_rejected = False
            try:
                decode_and_reencode_by_kind(kind, expected_bytes + b"\x00")
            except CodecError:
                trailing_rejected = True
            trunc_ok = True
            for n in range(len(expected_bytes)):
                if n < 400 or (len(expected_bytes) - n) < 400 or n % 97 == 0:
                    try:
                        decode_and_reencode_by_kind(kind, expected_bytes[:n])
                        trunc_ok = False
                        break
                    except CodecError:
                        pass
            ok = (
                (enc == expected_bytes)
                and (dec_val == typed_val)
                and (reenc == expected_bytes)
                and trailing_rejected
                and trunc_ok
            )
            detail = (
                f"{len(expected_bytes)} B round-trip + prefix/trailing checks ok"
                if ok
                else (
                    f"mismatch (enc={enc == expected_bytes}, val={dec_val == typed_val}, "
                    f"reenc={reenc == expected_bytes}, trailing_rej={trailing_rejected}, trunc_rej={trunc_ok})"
                )
            )
        except CodecError as exc:
            ok = False
            detail = f"unexpected CodecError: {exc}"
        _record_result(lines, failures, label, ok, detail)

    # 3. boundary
    for idx, row in enumerate(root["boundary"]):
        d = _require_exact_keys(
            row, {"name", "kind", "bytes", "accept"}, f"boundary[{idx}]"
        )
        name = d["name"]
        kind = d["kind"]
        accept = d["accept"]
        if not isinstance(name, str) or not isinstance(kind, str) or not isinstance(accept, bool):
            raise InputError(f"boundary[{idx}] invalid field types")
        raw = parse_shorthand_hex(d["bytes"])
        label = f"vectors.boundary[{idx}] {kind}:{name} (expect accept={accept})"
        try:
            _, reenc = decode_and_reencode_by_kind(kind, raw)
            if accept:
                ok = reenc == raw
                detail = (
                    f"accepted and re-encoded ({len(raw)} B)"
                    if ok
                    else "accepted but re-encoding differed"
                )
            else:
                ok = False
                detail = "decoder unexpectedly accepted invalid bytes"
        except CodecError as exc:
            if not accept:
                ok = True
                detail = f"rejected ({exc})"
            else:
                ok = False
                detail = f"decoder unexpectedly rejected valid bytes: {exc}"
        _record_result(lines, failures, label, ok, detail)

    # 4. byte_sweep
    # For each byte offset in [first..=last] of the named valid fixture, try all
    # 256 byte values `b` (0..=255); bit `b & 7` of `accepts[b >> 3]` (little-endian
    # bitmask over 256 values = 32 bytes) gives whether strict decode must accept
    # (and round-trip back to the mutated bytes).
    for idx, row in enumerate(root["byte_sweep"]):
        d = _require_exact_keys(
            row, {"name", "kind", "first", "last", "accepts"}, f"byte_sweep[{idx}]"
        )
        name = d["name"]
        kind = d["kind"]
        if not isinstance(name, str) or not isinstance(kind, str):
            raise InputError(f"byte_sweep[{idx}] name/kind must be strings")
        first = parse_dec_uint(d["first"], f"byte_sweep[{idx}].first")
        last = parse_dec_uint(d["last"], f"byte_sweep[{idx}].last")
        mask = parse_shorthand_hex(d["accepts"])
        if len(mask) != 32:
            raise InputError(f"byte_sweep[{idx}] accepts mask must be 32 bytes")
        if (kind, name) not in valid_bytes_by_key:
            raise InputError(f"byte_sweep[{idx}] references unknown valid fixture {(kind, name)!r}")
        base_raw = valid_bytes_by_key[(kind, name)]
        if first > last or last >= len(base_raw):
            raise InputError(
                f"byte_sweep[{idx}] range {first}..={last} invalid for {len(base_raw)} B fixture"
            )
        label = f"vectors.byte_sweep[{idx}] {kind}:{name}[{first}..={last}]"
        mismatches: list[str] = []
        buf = bytearray(base_raw)
        for pos in range(first, last + 1):
            orig = buf[pos]
            for b_val in range(256):
                buf[pos] = b_val
                candidate = bytes(buf)
                expect_ok = bool((mask[b_val >> 3] >> (b_val & 7)) & 1)
                try:
                    _, reenc = decode_and_reencode_by_kind(kind, candidate)
                    got_ok = reenc == candidate
                except CodecError:
                    got_ok = False
                if got_ok != expect_ok:
                    mismatches.append(
                        f"pos={pos} byte=0x{b_val:02x} expected={expect_ok} got={got_ok}"
                    )
                    if len(mismatches) >= 5:
                        break
            buf[pos] = orig
            if mismatches:
                break
        ok = len(mismatches) == 0
        checked = (last - first + 1) * 256
        detail = (
            f"{checked} single-byte trials matched bitmask"
            if ok
            else f"mismatch: {'; '.join(mismatches)}"
        )
        _record_result(lines, failures, label, ok, detail)

    # 5. blocks
    for idx, row in enumerate(root["blocks"]):
        d = _require_exact_keys(
            row,
            {"name", "block", "block_id", "txids", "witness_hashes", "wtxids", "roots_match"},
            f"blocks[{idx}]",
        )
        name = d["name"]
        raw_blk = parse_shorthand_hex(d["block"])
        exp_block_id = parse_shorthand_hex(d["block_id"])
        if not isinstance(d["txids"], list) or not isinstance(d["witness_hashes"], list) or not isinstance(d["wtxids"], list):
            raise InputError(f"blocks[{idx}] id lists must be JSON lists")
        exp_txids = [parse_shorthand_hex(x) for x in d["txids"]]
        exp_whashes = [parse_shorthand_hex(x) for x in d["witness_hashes"]]
        exp_wtxids = [parse_shorthand_hex(x) for x in d["wtxids"]]
        exp_roots_match = d["roots_match"]
        if not isinstance(name, str) or not isinstance(exp_roots_match, bool):
            raise InputError(f"blocks[{idx}] invalid types")
        label = f"vectors.blocks[{idx}] {name}"
        try:
            blk = decode_block(raw_blk)
            reenc = encode_block(blk)
            got_block_id = compute_block_id(blk.header)
            got_txids = [compute_txid(tx.base) for tx in blk.txs]
            got_whashes = [compute_witness_hash(tx.witness) for tx in blk.txs]
            got_wtxids = [compute_wtxid(tx) for tx in blk.txs]
            got_tx_root = compute_tx_merkle_root(got_txids)
            got_wit_root = compute_witness_commitment_root(got_wtxids)
            got_roots_match = (
                got_tx_root == blk.header.tx_merkle_root
                and got_wit_root == blk.header.witness_commitment_root
            )
            ok = (
                reenc == raw_blk
                and got_block_id == exp_block_id
                and got_txids == exp_txids
                and got_whashes == exp_whashes
                and got_wtxids == exp_wtxids
                and got_roots_match == exp_roots_match
            )
            detail = (
                f"block_id={got_block_id.hex()} txs={len(blk.txs)} roots_match={got_roots_match}"
                if ok
                else (
                    f"mismatch (reenc={reenc == raw_blk}, block_id={got_block_id == exp_block_id}, "
                    f"txids={got_txids == exp_txids}, whashes={got_whashes == exp_whashes}, "
                    f"wtxids={got_wtxids == exp_wtxids}, roots_match={got_roots_match} vs {exp_roots_match})"
                )
            )
        except CodecError as exc:
            ok = False
            detail = f"unexpected CodecError: {exc}"
        _record_result(lines, failures, label, ok, detail)

    # 6. roots
    for idx, row in enumerate(root["roots"]):
        d = _require_exact_keys(
            row, {"ids", "tx_merkle_root", "witness_commitment_root"}, f"roots[{idx}]"
        )
        if not isinstance(d["ids"], list):
            raise InputError(f"roots[{idx}].ids must be a list")
        ids = [parse_shorthand_hex(x) for x in d["ids"]]
        exp_tx_root = parse_shorthand_hex(d["tx_merkle_root"])
        exp_wit_root = parse_shorthand_hex(d["witness_commitment_root"])
        label = f"vectors.roots[{idx}] (count={len(ids)})"
        try:
            got_tx_root = compute_tx_merkle_root(ids)
            got_wit_root = compute_witness_commitment_root(ids)
            ok = (got_tx_root == exp_tx_root) and (got_wit_root == exp_wit_root)
            detail = (
                f"tx_root={got_tx_root.hex()}"
                if ok
                else f"tx_root={got_tx_root.hex()} (exp {exp_tx_root.hex()}), wit_root={got_wit_root.hex()} (exp {exp_wit_root.hex()})"
            )
        except CodecError as exc:
            ok = False
            detail = f"unexpected CodecError: {exc}"
        _record_result(lines, failures, label, ok, detail)

    # 7. signed
    for idx, row in enumerate(root["signed"]):
        d = _require_exact_keys(
            row,
            {
                "name",
                "genesis_id",
                "spend",
                "spent",
                "total_input_atoms",
                "fee_atoms",
                "input_index",
                "scheme_id",
                "preimage",
                "message",
            },
            f"signed[{idx}]",
        )
        name = d["name"]
        genesis_id = parse_shorthand_hex(d["genesis_id"])
        raw_spend = parse_shorthand_hex(d["spend"])
        if not isinstance(d["spent"], list):
            raise InputError(f"signed[{idx}].spent must be a list")
        spent_list: list[SpendableOut] = []
        for s_idx, s_item in enumerate(d["spent"]):
            sd = _require_exact_keys(
                s_item, {"amount", "locking_digest"}, f"signed[{idx}].spent[{s_idx}]"
            )
            spent_list.append(
                SpendableOut(
                    amount=parse_dec_uint(sd["amount"], "spent.amount"),
                    locking_digest=parse_shorthand_hex(sd["locking_digest"]),
                )
            )
        total_in = parse_dec_uint(d["total_input_atoms"], "total_input_atoms")
        fee = parse_dec_uint(d["fee_atoms"], "fee_atoms")
        in_idx = parse_dec_uint(d["input_index"], "input_index")
        scheme_id = parse_dec_uint(d["scheme_id"], "scheme_id")
        exp_preimage = parse_shorthand_hex(d["preimage"])
        exp_message = parse_shorthand_hex(d["message"])
        label = f"vectors.signed[{idx}] {name}"
        try:
            decoded_base = decode_base_tx(raw_spend)
            if not isinstance(decoded_base, SpendTx):
                raise CodecError("signed.spend did not decode to SpendTx")
            reenc_spend = encode_base_tx(decoded_base)
            built = build_sighash_preimage(
                genesis_id=genesis_id,
                spend=decoded_base,
                spent_prevouts=tuple(spent_list),
                total_input_atoms=total_in,
                fee_atoms=fee,
                input_index=in_idx,
                scheme_id=scheme_id,
            )
            got_preimage = encode_sighash_preimage(built)
            dec_preimage = decode_sighash_preimage(exp_preimage)
            got_message = signature_message(built)
            ok = (
                reenc_spend == raw_spend
                and got_preimage == exp_preimage
                and dec_preimage == built
                and got_message == exp_message
            )
            detail = (
                f"message={got_message.hex()}"
                if ok
                else f"mismatch (preimage={got_preimage == exp_preimage}, msg={got_message.hex()} vs {exp_message.hex()})"
            )
        except CodecError as exc:
            ok = False
            detail = f"unexpected CodecError: {exc}"
        _record_result(lines, failures, label, ok, detail)

    # 8. locks
    for idx, row in enumerate(root["locks"]):
        d = _require_exact_keys(
            row, {"scheme_id", "pubkey", "locking_digest"}, f"locks[{idx}]"
        )
        scheme_id = parse_dec_uint(d["scheme_id"], f"locks[{idx}].scheme_id")
        pubkey = parse_shorthand_hex(d["pubkey"])
        exp_digest = parse_shorthand_hex(d["locking_digest"])
        label = f"vectors.locks[{idx}] (scheme_id={scheme_id})"
        try:
            got_digest = locking_digest_singlesig(scheme_id, pubkey)
            ok = got_digest == exp_digest
            detail = (
                f"locking_digest={got_digest.hex()}"
                if ok
                else f"got={got_digest.hex()} exp={exp_digest.hex()}"
            )
        except CodecError as exc:
            ok = False
            detail = f"unexpected CodecError: {exc}"
        _record_result(lines, failures, label, ok, detail)

    # 9. pow
    # `inner` is a made-up value in these rows, not the BLAKE3 digest of `header`, so they
    # check the 0x08 context and the 0x07 outer stage. blake3_official.rs checks BLAKE3.
    for idx, row in enumerate(root["pow"]):
        d = _require_exact_keys(row, {"header", "inner", "context", "digest"}, f"pow[{idx}]")
        hdr = _header_from_json(d["header"])
        inner = parse_shorthand_hex(d["inner"])
        exp_context = parse_shorthand_hex(d["context"])
        exp_digest = parse_shorthand_hex(d["digest"])
        label = f"vectors.pow[{idx}]"
        try:
            got_context = compute_pow_context(hdr)
            got_digest = compute_pow_outer(inner, hdr.nonce, got_context)
            ok = got_context == exp_context and got_digest == exp_digest
            detail = (
                f"context={got_context.hex()} digest={got_digest.hex()}"
                if ok
                else (
                    f"context={got_context.hex()} (exp {exp_context.hex()}), "
                    f"digest={got_digest.hex()} (exp {exp_digest.hex()})"
                )
            )
        except CodecError as exc:
            ok = False
            detail = f"unexpected CodecError: {exc}"
        _record_result(lines, failures, label, ok, detail)

    # 10. hashes
    for idx, row in enumerate(root["hashes"]):
        d = _require_exact_keys(row, {"input", "digest"}, f"hashes[{idx}]")
        raw_in = parse_shorthand_hex(d["input"])
        exp_digest = parse_shorthand_hex(d["digest"])
        tag_hex = f"0x{raw_in[0]:02x}" if raw_in else "empty"
        label = f"vectors.hashes[{idx}] (tag={tag_hex}, len={len(raw_in)})"
        got_digest = sha3_256(raw_in)
        ok = got_digest == exp_digest
        detail = (
            f"digest={got_digest.hex()}"
            if ok
            else f"got={got_digest.hex()} exp={exp_digest.hex()}"
        )
        _record_result(lines, failures, label, ok, detail)

    return lines, failures


def _build_genesis_block(miner_tag: bytes) -> Block:
    """Build a height-0 genesis block per §8."""
    cb = CoinbaseTx(block_height=0, miner_tag=miner_tag, outputs=())
    tx = Transaction(base=cb, witness=())
    t_id = compute_txid(cb)
    w_id = compute_wtxid(tx)
    tx_root = compute_tx_merkle_root([t_id])
    wit_root = compute_witness_commitment_root([w_id])
    hdr = BlockHeader(
        nonce=b"\x00" * 32,
        prev_hash=b"\x00" * 32,
        tx_merkle_root=tx_root,
        witness_commitment_root=wit_root,
        timestamp=0,
        n_bits=0x2010_0000,
        version=1,
    )
    return Block(header=hdr, txs=(tx,))


def _build_dummy_singlesig_spend(num_outputs: int) -> Transaction:
    """Build a valid 1-input SingleSig Spend with `num_outputs` Spendable outputs for §4.5 weight checks."""
    inp = TxIn(prev_txid=b"\x11" * 32, prev_vout=0, min_input_age_blocks=0)
    outs = tuple(
        SpendableOut(amount=1, locking_digest=b"\x22" * 32)
        for _ in range(num_outputs)
    )
    base = SpendTx(min_spend_height=0, inputs=(inp,), outputs=outs, tx_version=1)
    wit = (
        SingleSigWitness(
            scheme_id=0x01,
            pubkey=b"\x33" * 32,
            signature=b"\x44" * 7856,
        ),
    )
    return Transaction(base=base, witness=wit)


def _build_dummy_block_for_weight(
    coinbase_outputs: int, spend_output_counts: list[int]
) -> Block:
    cb_outs = tuple(
        SpendableOut(amount=1, locking_digest=b"\xaa" * 32)
        for _ in range(coinbase_outputs)
    )
    cb = Transaction(
        base=CoinbaseTx(block_height=1, miner_tag=b"", outputs=cb_outs),
        witness=(),
    )
    txs = [cb] + [_build_dummy_singlesig_spend(c) for c in spend_output_counts]
    txids = [compute_txid(t.base) for t in txs]
    wtxids = [compute_wtxid(t) for t in txs]
    hdr = BlockHeader(
        nonce=b"\x00" * 32,
        prev_hash=b"\x00" * 32,
        tx_merkle_root=compute_tx_merkle_root(txids),
        witness_commitment_root=compute_witness_commitment_root(wtxids),
        timestamp=0,
        n_bits=0x2010_0000,
        version=1,
    )
    return Block(header=hdr, txs=tuple(txs))


def verify_spec_computed_values() -> tuple[list[str], list[str]]:
    """Independently compute and check every value marked `[computed]` in §§4 and 8 of wave2-tier1-consensus.md."""
    lines: list[str] = []
    failures: list[str] = []

    # --- Section 8: Genesis fixtures G-0, G-1, G-2, and byte-order sensitivity ---
    g0 = _build_genesis_block(b"")
    g0_cb_bytes = encode_base_tx(g0.txs[0].base)
    g0_wit_bytes = encode_tx_witness(g0.txs[0].witness)
    g0_txid = compute_txid(g0.txs[0].base)
    g0_whash = compute_witness_hash(g0.txs[0].witness)
    g0_wtxid = compute_wtxid(g0.txs[0])
    g0_block_id = compute_block_id(g0.header)

    _record_result(
        lines,
        failures,
        "spec.s8.G-0.coinbase_bytes",
        g0_cb_bytes == b"\x00" * 11 and g0_wit_bytes == b"\x00",
        f"coinbase={g0_cb_bytes.hex()} ({len(g0_cb_bytes)} B), witness={g0_wit_bytes.hex()}",
    )
    _record_result(
        lines,
        failures,
        "spec.s8.G-0.txid",
        g0_txid.hex()
        == "04c201f85150b3b9c157fb4cc47738bee9c8703cbe1446bb4640344ab0c84d9c",
        g0_txid.hex(),
    )
    _record_result(
        lines,
        failures,
        "spec.s8.G-0.witness_hash",
        g0_whash.hex()
        == "fc7db002e53e3950727d62e261d9b6ad0eb6c39071b82f43c94b699f29b91b81",
        g0_whash.hex(),
    )
    _record_result(
        lines,
        failures,
        "spec.s8.G-0.wtxid",
        g0_wtxid.hex()
        == "4528fd00b40545848e92ca7a9e9ae482239cce618b6d5f878f2865643c7ce0db",
        g0_wtxid.hex(),
    )
    _record_result(
        lines,
        failures,
        "spec.s8.G-0.block_id",
        g0_block_id.hex()
        == "1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3",
        g0_block_id.hex(),
    )

    g1 = _build_genesis_block(b"alt")
    g1_block_id = compute_block_id(g1.header)
    _record_result(
        lines,
        failures,
        "spec.s8.G-1.block_id",
        g1_block_id.hex()
        == "e897aaa604754099809389f76229a130cdbd810e49a79e90b172481b39abf3b0",
        g1_block_id.hex(),
    )
    _record_result(
        lines,
        failures,
        "spec.s8.G-1_rejected_under_G-0",
        g1_block_id != g0_block_id,
        f"G-1 ({g1_block_id.hex()[:16]}...) != expected G-0 ({g0_block_id.hex()[:16]}...)",
    )

    g2_tag = b"PQR-MAINNET-V1:" + bytes(range(0x00, 0x20)) + bytes(range(0xA0, 0xC0))
    g2 = _build_genesis_block(g2_tag)
    g2_txid = compute_txid(g2.txs[0].base)
    g2_wtxid = compute_wtxid(g2.txs[0])
    g2_block_id = compute_block_id(g2.header)

    _record_result(
        lines,
        failures,
        "spec.s8.G-2.miner_tag_len",
        len(g2_tag) == 79,
        f"{len(g2_tag)} B",
    )
    _record_result(
        lines,
        failures,
        "spec.s8.G-2.txid",
        g2_txid.hex()
        == "886d01e6051c83db1d26a95d126a72d7b315b862aaefb725991aa5bcf83a91c4",
        g2_txid.hex(),
    )
    _record_result(
        lines,
        failures,
        "spec.s8.G-2.wtxid",
        g2_wtxid.hex()
        == "e1a09d5adc9f3b8623b137550a583e19edc6b28a0fc949abd4549d12e74c0dd6",
        g2_wtxid.hex(),
    )
    _record_result(
        lines,
        failures,
        "spec.s8.G-2.tx_merkle_root",
        g2.header.tx_merkle_root.hex()
        == "0eafd6a945c3ca107586df861ffd3423d6963e27a39af26cd70f00c3409e7449",
        g2.header.tx_merkle_root.hex(),
    )
    _record_result(
        lines,
        failures,
        "spec.s8.G-2.witness_commitment_root",
        g2.header.witness_commitment_root.hex()
        == "1ecbd7b226f61316060f9cf2748f441ee76fc325970fba3c763743e366b9bf64",
        g2.header.witness_commitment_root.hex(),
    )
    _record_result(
        lines,
        failures,
        "spec.s8.G-2.block_id",
        g2_block_id.hex()
        == "93db1391ff63342dc7c33da01df3e90c1eef2e74300713542fa6b9cd075f0200",
        g2_block_id.hex(),
    )

    btc_asc = bytes(range(0x00, 0x20))
    btc_rev = bytes(reversed(btc_asc))
    g_asc = _build_genesis_block(b"PQR-MAINNET-V1:" + btc_asc + b"\x00" * 32)
    g_rev = _build_genesis_block(b"PQR-MAINNET-V1:" + btc_rev + b"\x00" * 32)
    id_asc = compute_block_id(g_asc.header).hex()
    id_rev = compute_block_id(g_rev.header).hex()

    _record_result(
        lines,
        failures,
        "spec.s8.byte_order_ascending_prefix",
        id_asc.startswith("7c3c2c6b"),
        id_asc,
    )
    _record_result(
        lines,
        failures,
        "spec.s8.byte_order_reversed_prefix",
        id_rev.startswith("45689bad"),
        id_rev,
    )

    # --- Section 4.4.1: Sighash Vector S-1 `[computed]` ---
    s1_spend = SpendTx(
        tx_version=1,
        min_spend_height=0,
        inputs=(
            TxIn(prev_txid=b"\x11" * 32, prev_vout=0, min_input_age_blocks=0),
            TxIn(prev_txid=b"\x22" * 32, prev_vout=3, min_input_age_blocks=720),
        ),
        outputs=(
            SpendableOut(amount=9_000, locking_digest=b"\xcc" * 32),
            BurnDataOut(burn_amount=1_000, payload=b"pqr"),
        ),
    )
    s1_spent = (
        SpendableOut(amount=5_000, locking_digest=b"\xaa" * 32),
        SpendableOut(amount=7_000, locking_digest=b"\xbb" * 32),
    )
    s1_burn_bytes = encode_tx_out(s1_spend.outputs[1])
    _record_result(
        lines,
        failures,
        "spec.s4_4_1.S-1.burn_output_encoding",
        len(s1_burn_bytes) == 13
        and s1_burn_bytes.hex() == "01e80300000000000003707172",
        f"{s1_burn_bytes.hex()} ({len(s1_burn_bytes)} B)",
    )

    s1_total_in = sum(p.amount for p in s1_spent)
    s1_total_out = 9_000 + 1_000
    s1_fee = s1_total_in - s1_total_out
    _record_result(
        lines,
        failures,
        "spec.s4_4_1.S-1.totals",
        s1_total_in == 12_000 and s1_fee == 2_000,
        f"total_input_atoms={s1_total_in}, fee_atoms={s1_fee}",
    )

    s1_pre = build_sighash_preimage(
        genesis_id=g0_block_id,
        spend=s1_spend,
        spent_prevouts=s1_spent,
        total_input_atoms=s1_total_in,
        fee_atoms=s1_fee,
        input_index=1,
        scheme_id=0x01,
        spend_branch_tag=0x00,
        witness_form=0x00,
    )
    _record_result(
        lines,
        failures,
        "spec.s4_4_1.S-1.prevouts_digest",
        s1_pre.prevouts_digest.hex()
        == "bf696494ea2da8b66705380c73e684aecb2ba744a2868e7addc614f16367d53c",
        s1_pre.prevouts_digest.hex(),
    )
    _record_result(
        lines,
        failures,
        "spec.s4_4_1.S-1.amounts_digest",
        s1_pre.amounts_digest.hex()
        == "1732e98c027c1ab3bbc4065a319cd7c309c33916aa9f48eefae1d1503c9f2b9c",
        s1_pre.amounts_digest.hex(),
    )
    _record_result(
        lines,
        failures,
        "spec.s4_4_1.S-1.locking_digests_digest",
        s1_pre.locking_digests_digest.hex()
        == "8faa6342bb8b5962bcac62bf1b8d89df95a7fa14be5037551355ed4e6c6ebc6a",
        s1_pre.locking_digests_digest.hex(),
    )
    _record_result(
        lines,
        failures,
        "spec.s4_4_1.S-1.input_ages_digest",
        s1_pre.input_ages_digest.hex()
        == "0701f2173be5948b201798c3f2c0cb3ed7ea2f0a5027b92607f561d6c191eec8",
        s1_pre.input_ages_digest.hex(),
    )
    _record_result(
        lines,
        failures,
        "spec.s4_4_1.S-1.outputs_digest",
        s1_pre.outputs_digest.hex()
        == "aad76dd42281c5f9352a12b0e4d0bc0d1db93caea70dd527d468078a00b62ce8",
        s1_pre.outputs_digest.hex(),
    )
    s1_msg = signature_message(s1_pre)
    _record_result(
        lines,
        failures,
        "spec.s4_4_1.S-1.message",
        s1_msg.hex()
        == "359b5ea82230ca8e58be341f4ef1255059bf0ba8c139824c90cb27c2bb549ae0",
        s1_msg.hex(),
    )

    # --- Section 4.5: Block weight boundary vectors W-1, W-2, W-3 `[computed]` ---
    w1_blk = _build_dummy_block_for_weight(1, [1] * 247)
    w1_bytes = len(encode_block(w1_blk))
    w1_weight = block_weight(w1_blk)
    _record_result(
        lines,
        failures,
        "spec.s4_5.W-1",
        w1_bytes == 1_972_987 and w1_weight == 2_089_795 and w1_weight <= W_MAX,
        f"wire_bytes={w1_bytes}, weight={w1_weight}, valid={w1_weight <= W_MAX}",
    )

    w2_blk = _build_dummy_block_for_weight(1, [1] * 248)
    w2_bytes = len(encode_block(w2_blk))
    w2_weight = block_weight(w2_blk)
    _record_result(
        lines,
        failures,
        "spec.s4_5.W-2",
        w2_bytes == 1_980_974 and w2_weight == 2_098_253 and w2_weight > W_MAX,
        f"wire_bytes={w2_bytes}, weight={w2_weight}, valid={w2_weight <= W_MAX}",
    )

    w3_blk = _build_dummy_block_for_weight(1024, [1024, 1024, 977])
    w3_bytes = len(encode_block(w3_blk))
    w3_weight = block_weight(w3_blk)
    _record_result(
        lines,
        failures,
        "spec.s4_5.W-3",
        w3_bytes == 190_012
        and w3_weight == 2_097_091
        and (W_MAX - w3_weight) == 61
        and w3_weight <= W_MAX,
        f"wire_bytes={w3_bytes}, weight={w3_weight}, spare={W_MAX - w3_weight}",
    )

    w3_plus_1_blk = _build_dummy_block_for_weight(1024, [1024, 1024, 978])
    w3_plus_1_weight = block_weight(w3_plus_1_blk)
    _record_result(
        lines,
        failures,
        "spec.s4_5.W-3_4050_outputs_min_weight",
        w3_plus_1_weight == 2_097_603 and w3_plus_1_weight > W_MAX,
        f"weight={w3_plus_1_weight} (> {W_MAX})",
    )

    max_264_in_blk = _build_dummy_block_for_weight(0, [1] * 264)
    burn_min_out = (BurnDataOut(burn_amount=0, payload=b""),)
    single_tx_264 = Transaction(
        base=SpendTx(
            min_spend_height=0,
            inputs=tuple(
                TxIn(prev_txid=b"\x11" * 32, prev_vout=i, min_input_age_blocks=0)
                for i in range(264)
            ),
            outputs=burn_min_out,
            tx_version=1,
        ),
        witness=tuple(
            SingleSigWitness(
                scheme_id=0x01, pubkey=b"\x33" * 32, signature=b"\x44" * 7856
            )
            for _ in range(264)
        ),
    )
    cb0 = Transaction(
        base=CoinbaseTx(block_height=1, miner_tag=b"", outputs=()),
        witness=(),
    )
    blk_264 = Block(
        header=max_264_in_blk.header,
        txs=(cb0, single_tx_264),
    )
    blk_264_bytes = len(encode_block(blk_264))
    blk_264_weight = block_weight(blk_264)
    _record_result(
        lines,
        failures,
        "spec.s4_5.max_264_singlesig_inputs",
        blk_264_bytes == 2_093_707 and blk_264_weight == 2_093_707 and blk_264_weight <= W_MAX,
        f"wire_bytes={blk_264_bytes}, weight={blk_264_weight}",
    )

    return lines, failures


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


def _default_vectors_path() -> Path:
    return Path(__file__).resolve().parents[2] / "vectors" / "codec_vectors.json"


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="codec_check.py",
        description=(
            "Independent wire-format encoder, strict decoder, and vector verifier "
            "for rfcs/specs/wave2-tier1-consensus.md sections 4 and 8."
        ),
    )
    parser.add_argument(
        "--vectors",
        type=Path,
        default=_default_vectors_path(),
        help="Path to codec_vectors.json (default: repo vectors/codec_vectors.json)",
    )
    try:
        args = parser.parse_args(argv)
        data = load_strict_json(args.vectors)
        vec_lines, vec_failures = verify_codec_vectors_dict(data)
        spec_lines, spec_failures = verify_spec_computed_values()
    except (InputError, CodecError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    all_lines = vec_lines + spec_lines
    all_failures = vec_failures + spec_failures
    for line in all_lines:
        print(line)

    if all_failures:
        print(
            f"FAILED: {len(all_failures)} of {len(all_lines)} checks differed",
            file=sys.stderr,
        )
        return 1
    print(f"SUMMARY: all {len(all_lines)} checks passed")
    return 0


def main() -> None:
    sys.exit(run_cli())


if __name__ == "__main__":
    main()
