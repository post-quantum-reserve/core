#!/usr/bin/env python3
"""Reference model of the draft coin types in rfcs/proposals/003-coin-types.md.

It is not consensus code and nothing imports it. It exists so that every byte
layout, digest, weight and limit in that RFC can be recomputed:

    python3 scripts/coin_types.py

Signature checks are abstract: a "signature" here is only its 7,856 bytes, and
`unlock` returns the keys whose signatures a node would still have to verify.
"""

from __future__ import annotations

import hashlib
import math
from typing import NamedTuple

SIG = 7856
MAX_KEYS = 8
MAX_BRANCHES = 16
U32, U64 = 2**32 - 1, 2**64 - 1
W_MAX = 2_097_152
SPENDABLE = 41 + 471  # wire bytes plus surcharge of one Spendable output


class Invalid(ValueError):
    """The bytes, or the spend, must be rejected."""


class Reader:
    def __init__(self, data: bytes):
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise Invalid("truncated")
        self.pos += n
        return self.data[self.pos - n : self.pos]

    def uint(self, n: int) -> int:
        return int.from_bytes(self.take(n), "little")

    def end(self) -> None:
        if self.pos != len(self.data):
            raise Invalid("trailing bytes")


def sha3(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


def need(ok: bool, why: str) -> None:
    if not ok:
        raise Invalid(why)


def check_key(key: bytes) -> bytes:
    """`scheme_id || pk`, 33 bytes."""
    need(len(key) == 33 and key[0] in (1, 2), "scheme_id")
    return key


# --- 0x01 shared custody -----------------------------------------------------


class Branch(NamedTuple):
    mask: int  # bit i: key i may sign
    threshold: int
    wait: int  # blocks since the coin was created


class Custody(NamedTuple):
    salt: bytes
    keys: tuple[bytes, ...]
    branches: tuple[Branch, ...]

    def check(self) -> Custody:
        need(len(self.salt) == 32, "salt")
        need(1 <= len(self.keys) <= MAX_KEYS, "number of keys")
        for key in self.keys:
            check_key(key)
        need(all(a < b for a, b in zip(self.keys, self.keys[1:])), "key order")
        need(1 <= len(self.branches) <= MAX_BRANCHES, "number of branches")
        for b in self.branches:
            need(0 < b.mask < 1 << len(self.keys), "key mask")
            need(1 <= b.threshold <= b.mask.bit_count(), "threshold")
            need(0 <= b.wait <= U32, "wait")
        order = [(b.mask, b.threshold) for b in self.branches]
        need(all(a < b for a, b in zip(order, order[1:])), "branch order")
        return self

    def params(self) -> bytes:
        self.check()
        out = self.salt + bytes([len(self.keys)]) + b"".join(self.keys)
        out += bytes([len(self.branches)])
        for b in self.branches:
            out += bytes([b.mask, b.threshold]) + b.wait.to_bytes(4, "little")
        return out

    def digest(self) -> bytes:
        return sha3(b"\x30\x01" + self.params())


class CustodyWitness(NamedTuple):
    policy: Custody
    branch: int
    signer_mask: int
    signatures: tuple[bytes, ...]

    def check(self) -> CustodyWitness:
        self.policy.check()
        need(0 <= self.branch < len(self.policy.branches), "branch index")
        b = self.policy.branches[self.branch]
        need(self.signer_mask & ~b.mask == 0, "signer outside the branch")
        need(self.signer_mask.bit_count() == b.threshold, "number of signers")
        need(len(self.signatures) == b.threshold, "number of signatures")
        return self

    def encode(self) -> bytes:
        self.check()
        head = b"\x01" + self.policy.params() + bytes([self.branch, self.signer_mask])
        return head + b"".join(self.signatures)

    def unlock(self, height: int, created: int) -> tuple[int, list[bytes]]:
        """`(spend_branch_tag, keys that must have signed)`."""
        self.check()
        need(created + self.policy.branches[self.branch].wait <= height, "wait")
        keys = self.policy.keys
        return self.branch, [k for i, k in enumerate(keys) if self.signer_mask >> i & 1]


def decode_custody(r: Reader) -> CustodyWitness:
    salt = r.take(32)
    n = r.uint(1)
    need(1 <= n <= MAX_KEYS, "number of keys")
    keys = tuple(r.take(33) for _ in range(n))
    m = r.uint(1)
    need(1 <= m <= MAX_BRANCHES, "number of branches")
    branches = tuple(Branch(r.uint(1), r.uint(1), r.uint(4)) for _ in range(m))
    policy = Custody(salt, keys, branches).check()
    branch, signer_mask = r.uint(1), r.uint(1)
    need(branch < m, "branch index")
    signatures = tuple(r.take(SIG) for _ in range(branches[branch].threshold))
    return CustodyWitness(policy, branch, signer_mask, signatures).check()


def useless_branches(branches: tuple[Branch, ...], keys: int) -> list[int]:
    """Branches a signing device refuses. Nodes do not check this.

    A branch is useless if every group of keys that can use it can also use
    some other branch with an equal or shorter wait.
    """
    groups = range(1, 1 << keys)

    def usable(b: Branch, group: int) -> bool:
        return (group & b.mask).bit_count() >= b.threshold

    return [
        i
        for i, b in enumerate(branches)
        if all(
            any(usable(o, g) and o.wait <= b.wait for j, o in enumerate(branches) if j != i)
            for g in groups
            if usable(b, g)
        )
    ]


# --- 0x03 swap ---------------------------------------------------------------

CLAIM, REFUND, JOINT = 0, 1, 2


class Swap(NamedTuple):
    hash_lock: bytes
    claim_key: bytes
    refund_key: bytes
    refund_height: int

    def params(self) -> bytes:
        need(len(self.hash_lock) == 32, "hash lock")
        check_key(self.claim_key)
        check_key(self.refund_key)
        need(self.claim_key != self.refund_key, "equal keys")
        need(0 <= self.refund_height <= U64, "refund height")
        return (
            self.hash_lock
            + self.claim_key
            + self.refund_key
            + self.refund_height.to_bytes(8, "little")
        )

    def digest(self) -> bytes:
        return sha3(b"\x30\x03" + self.params())


class SwapWitness(NamedTuple):
    terms: Swap
    path: int
    secret: bytes  # 32 bytes for CLAIM, empty otherwise
    signatures: tuple[bytes, ...]

    def encode(self) -> bytes:
        need(self.path in (CLAIM, REFUND, JOINT), "path")
        need(len(self.secret) == (32 if self.path == CLAIM else 0), "secret length")
        need(len(self.signatures) == (2 if self.path == JOINT else 1), "signatures")
        head = b"\x03" + self.terms.params() + bytes([self.path])
        return head + self.secret + b"".join(self.signatures)

    def unlock(self, height: int) -> tuple[int, list[bytes]]:
        t = self.terms
        if self.path == CLAIM:
            need(len(self.secret) == 32, "secret length")
            need(hashlib.sha256(self.secret).digest() == t.hash_lock, "secret")
            return CLAIM, [t.claim_key]
        if self.path == REFUND:
            need(t.refund_height <= height, "refund height")
            return REFUND, [t.refund_key]
        need(self.path == JOINT, "path")
        return JOINT, [t.claim_key, t.refund_key]


def decode_swap(r: Reader) -> SwapWitness:
    terms = Swap(r.take(32), r.take(33), r.take(33), r.uint(8))
    terms.params()
    path = r.uint(1)
    need(path in (CLAIM, REFUND, JOINT), "path")
    secret = r.take(32) if path == CLAIM else b""
    count = 2 if path == JOINT else 1
    return SwapWitness(terms, path, secret, tuple(r.take(SIG) for _ in range(count)))


# --- 0x04 payout list (trial) ------------------------------------------------

UNFOLD, OPEN, SWEEP = 0, 1, 2


def outputs_digest(outputs: list[bytes]) -> bytes:
    """The `0x25` sighash sub-digest (wave 2 §4.4.1) of encoded outputs."""
    return sha3(b"\x25" + len(outputs).to_bytes(4, "little") + b"".join(outputs))


class Payout(NamedTuple):
    outputs: bytes  # an outputs_digest
    sweep_key: bytes
    sweep_height: int

    def digest(self) -> bytes:
        check_key(self.sweep_key)
        need(len(self.outputs) == 32 and 0 <= self.sweep_height <= U64, "payout fields")
        tail = self.sweep_key + self.sweep_height.to_bytes(8, "little")
        return sha3(b"\x30\x04" + self.outputs + tail)


def payout_unlock(
    lock: bytes,
    path: int,
    sweep_key: bytes,
    sweep_height: int,
    height: int,
    *,
    swept_outputs: bytes = b"",
    tx_outputs: list[bytes],
    inputs: int = 1,
    min_spend_height: int = 0,
    min_age: int = 0,
) -> list[bytes]:
    """Keys that must have signed. The witness carries a digest only for SWEEP."""
    if path == UNFOLD:
        need(inputs == 1 and min_spend_height == 0 and min_age == 0, "unfold shape")
        committed = outputs_digest(tx_outputs)
    elif path == OPEN:
        committed = outputs_digest([])
    else:
        need(path == SWEEP, "path")
        need(sweep_height <= height, "sweep height")
        committed = swept_outputs
    need(Payout(committed, sweep_key, sweep_height).digest() == lock, "locking digest")
    return [sweep_key] if path == SWEEP else []


# --- sizes and limits --------------------------------------------------------


def custody_witness_len(keys: int, branches: int, signatures: int) -> int:
    return 37 + 33 * keys + 6 * branches + SIG * signatures


SINGLE_WITNESS = 7890
CLAIM_WITNESS = 1 + 106 + 1 + 32 + SIG
REFUND_WITNESS = 1 + 106 + 1 + SIG
JOINT_WITNESS = 1 + 106 + 1 + 2 * SIG
UNFOLD_WITNESS = 1 + 1 + 33 + 8  # template, path, sweep key, sweep height
SWEEP_WITNESS = UNFOLD_WITNESS + 32 + SIG


def compact(n: int) -> int:
    return 1 if n < 253 else 3


def spend_weight(witnesses: list[int], outputs: int = 1) -> int:
    n = len(witnesses)
    base = 1 + 4 + 8 + compact(n) + 40 * n + compact(outputs)
    return base + SPENDABLE * outputs + compact(n) + sum(witnesses)


def max_signatures_per_block() -> int:
    """Most signature checks in one valid block, over every mix of 0x00, 0x01 and 0x03.

    One Spend with one empty BurnData output beside a coinbase without outputs.
    A single Spend is the cheapest frame, because every further one adds bytes.
    """
    room = W_MAX - 144 - 1 - 12 - (13 + 1 + 1 + 10 + 1)
    kinds = [(40 + SINGLE_WITNESS, 1), (40 + JOINT_WITNESS, 2)]
    kinds += [(40 + custody_witness_len(k, 1, k), k) for k in range(1, MAX_KEYS + 1)]
    best = [0]
    while best[-1] <= room:
        s = len(best)
        best.append(min(best[s - k] + w for w, k in kinds if k <= s))
    return len(best) - 2


def max_open_inputs_per_block() -> int:
    """Most 0x04 open inputs in one valid block: Spends of up to 1,024 inputs,
    each with one empty BurnData output."""

    def weight(n: int) -> int:
        return 13 + compact(n) + 1 + 10 + compact(n) + n * (40 + UNFOLD_WITNESS)

    room = W_MAX - 144 - 1 - 12
    full, rest = divmod(room, weight(1024))
    return full * 1024 + max(n for n in range(1024) if n == 0 or weight(n) <= rest)


def refund_floor(speed: float) -> int:
    """Blocks an attacker mines alone in two days with `speed` times the
    hashrate the difficulty was set for (continuous ASERT, two-day half-life)."""
    return math.ceil(1440 * math.log2(speed + 1))


def days_for_blocks(blocks: int, speed: float) -> float:
    """Wall time for `blocks` after hashrate changes to `speed` times normal."""
    lo, hi = 0.0, 1e7
    for _ in range(200):
        t = (lo + hi) / 2
        y = speed + (1 - speed) * 2 ** (-t / 1440)
        lo, hi = (t, hi) if t + 1440 * math.log2(y) < blocks else (lo, t)
    return lo / 720


# --- worked examples of the RFC ----------------------------------------------


def key(scheme: int, byte: int) -> bytes:
    return bytes([scheme]) + bytes([byte]) * 32


EX_CUSTODY = Custody(
    salt=b"\x5a" * 32,
    keys=(key(1, 0xA1), key(1, 0xA2), key(2, 0xB1), key(2, 0xB2)),
    # A1+B1, A2+B1, A1+B2 at once; any 1 of A2, B2 after 262,980 blocks.
    branches=(
        Branch(0b0101, 2, 0),
        Branch(0b0110, 2, 0),
        Branch(0b1001, 2, 0),
        Branch(0b1010, 1, 262_980),
    ),
)
EX_SECRET = b"\x07" * 32
EX_SWAP = Swap(hashlib.sha256(EX_SECRET).digest(), key(1, 0xC1), key(2, 0xD1), 100_000)
EX_OUTPUT = b"\x00" + (9_000).to_bytes(8, "little") + b"\xcc" * 32
EX_PAYOUT = Payout(outputs_digest([EX_OUTPUT]), key(1, 0xE1), 200_000)


def figures() -> dict[str, str]:
    """Every computed value that the RFC quotes."""
    n = "{:,}".format
    three = custody_witness_len(4, 3, 2)
    return {
        "C-1 locking_digest": EX_CUSTODY.digest().hex(),
        "X-1 hash_lock": EX_SWAP.hash_lock.hex(),
        "X-1 locking_digest": EX_SWAP.digest().hex(),
        "L-1 outputs_digest": EX_PAYOUT.outputs.hex(),
        "L-1 locking_digest": EX_PAYOUT.digest().hex(),
        "open outputs_digest": outputs_digest([]).hex(),
        "custody preimage, largest": n(2 + 32 + 2 + 33 * MAX_KEYS + 6 * MAX_BRANCHES),
        "custody witness, three devices": n(three),
        "custody weight, three devices": n(spend_weight([three])),
        "custody weight, 2 of 3": n(spend_weight([custody_witness_len(3, 1, 2)])),
        "custody weight, 3 of 5": n(spend_weight([custody_witness_len(5, 1, 3)])),
        "custody weight, one key": n(spend_weight([custody_witness_len(1, 1, 1)])),
        "single-key weight": n(spend_weight([SINGLE_WITNESS])),
        "claim witness": n(CLAIM_WITNESS),
        "claim weight": n(spend_weight([CLAIM_WITNESS])),
        "refund witness": n(REFUND_WITNESS),
        "refund weight": n(spend_weight([REFUND_WITNESS])),
        "joint witness": n(JOINT_WITNESS),
        "joint weight": n(spend_weight([JOINT_WITNESS])),
        "sweep weight": n(spend_weight([SWEEP_WITNESS])),
        "open input weight": n(40 + UNFOLD_WITNESS),
        "signature checks per block": n(max_signatures_per_block()),
        "open inputs per block": n(max_open_inputs_per_block()),
        "refund floor, equal hashrate": n(refund_floor(1)),
        "refund floor, 3 times": n(refund_floor(3)),
        "refund floor, 10 times": n(refund_floor(10)),
        "days for the floor at 40 % hashrate": f"{days_for_blocks(refund_floor(3), 0.4):.1f}",
    }


if __name__ == "__main__":
    for name, value in figures().items():
        print(f"{name:40} {value}")
