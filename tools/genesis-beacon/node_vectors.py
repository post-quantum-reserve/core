#!/usr/bin/env python3
"""Writes crates/node/tests/fixtures/genesis_launch.txt: genesis blocks for the node to derive.

The blocks and IDs come from `launch.py`, which encodes them from the specification and shares no
code with the Rust. The first line is fixture `G-2` of `rfcs/specs/wave2-tier1-consensus.md` §8,
whose ID the specification publishes. The other inputs are pseudorandom and always the same.
`test_launch.py` checks that the file is what this program writes. Run it with no arguments; the
output goes to standard output.

Lines of the output:
  genesis <time> <n_bits> <Bitcoin hash> <drand randomness> <genesis ID> <genesis block>
  n_bits <number> <yes or no>     whether a genesis block may have this difficulty
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

import launch  # noqa: E402


def _random(what: str, number: int) -> bytes:
    return hashlib.sha256(f"{what} {number}".encode()).digest()


def _cases() -> list[tuple[int, int, bytes, bytes]]:
    cases = [(0, 0x2010_0000, bytes(range(32)), bytes(range(0xA0, 0xC0)))]
    for number in range(24):
        time = int.from_bytes(_random("time", number)[:5], "big")
        bits = _random("n_bits", number)
        # Always canonical: at least three bytes, and the first digit is from 1 to 7.
        size, first = 3 + bits[0] % 29, 1 + bits[1] % 0x7F
        n_bits = int.from_bytes(bytes([size, first, bits[2], bits[3]]), "big")
        cases.append((time, n_bits, _random("btc", number), _random("drand", number)))
    return cases


def _is_canonical(n_bits: int) -> bool:
    try:
        launch._check_genesis_n_bits(n_bits)
    except launch.LaunchError:
        return False
    return True


def _difficulties() -> list[int]:
    """Every size with the mantissas at the edges of the rule, and pseudorandom numbers."""
    edges = [0, 1, 0x7FFF, 0x8000, 0x8001, 0xFFFF, 0x01_0000, 0x01_0001, 0x01_0100, 0x0F_FFFF]
    edges += [0x10_0000, 0x10_0001, 0x7F_0000, 0x7F_FFFF, 0x80_0000, 0x81_0000, 0xFF_FFFF]
    sizes = [0, 1, 2, 3, 4, 31, 32, 33, 255]
    randoms = [int.from_bytes(_random("any", number)[:4], "big") >> 2 for number in range(100)]
    return [size << 24 | mantissa for size in sizes for mantissa in edges] + randoms


def lines() -> list[str]:
    out = []
    for time, n_bits, btc_hash, randomness in _cases():
        tag = bytes.fromhex(launch.build_miner_tag_hex(btc_hash.hex(), randomness.hex()))
        block = launch.build_genesis_block(time, n_bits, tag)
        genesis_id = launch.expected_genesis_id(block)
        out.append(
            f"genesis {time} {n_bits} {btc_hash.hex()} {randomness.hex()} {genesis_id} {block.hex()}"
        )
    for n_bits in _difficulties():
        out.append(f"n_bits {n_bits} {'yes' if _is_canonical(n_bits) else 'no'}")
    return out


if __name__ == "__main__":
    print("\n".join(lines()))
