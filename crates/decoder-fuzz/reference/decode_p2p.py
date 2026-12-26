"""Compares the Rust decoder of peer-to-peer messages with a second decoder.

The decoder was first written for the review of PR #580, from docs/p2p-wire.md and the wave 2
specification alone, and is tidied up here. It shares no code with crates/node. Standard library
only.

    python3 decode_p2p.py <cases>

Each line of the file is `<object> <hex> <answer>`, as `decoder-fuzz cases` prints them. The
answer is the payload this version would write for the message, or `refused`. Lines of consensus
objects are skipped, because Decode.lean checks them.
"""
import hashlib
import sys

MAX_SUPPLY_ATOMS = 2_100_000_000_000_000

# Longest payload of each message type (section 5).
MAX_PAYLOAD = {
    0x01: 1_024,
    0x02: 66,
    0x03: 0,
    0x04: 8,
    0x05: 8,
    0x10: 0,
    0x11: 52_002,
    0x20: 2_085,
    0x21: 288_006,
    0x22: 514,
    0x23: 2_097_152,
    0x24: 262_144,
    0x25: 8_224,
    0x26: 2_097_152,
    0x27: 1,
    0x30: 32_002,
    0x31: 3_201,
    0x32: 262_144,
    0x33: 8,
    0x3F: 3_202,
}


class Refused(Exception):
    pass


def need(condition):
    if not condition:
        raise Refused


class Reader:
    def __init__(self, data):
        self.data = data
        self.at = 0

    def take(self, n):
        need(self.at + n <= len(self.data))
        self.at += n
        return self.data[self.at - n : self.at]

    def uint(self, n):
        return int.from_bytes(self.take(n), "little")


def compact_size(r):
    first = r.uint(1)
    if first < 0xFD:
        return first
    width, least = {0xFD: (2, 0xFD), 0xFE: (4, 1 << 16), 0xFF: (8, 1 << 32)}[first]
    value = r.uint(width)
    need(value >= least)
    return value


def canonical_n_bits(n_bits):
    exponent, mantissa = n_bits >> 24, n_bits & 0xFFFFFF
    if not 1 <= exponent <= 32 or mantissa == 0 or mantissa & 0x800000:
        return False
    shift = 8 * (exponent - 3)
    target = mantissa << shift if shift >= 0 else mantissa >> -shift
    if not 1 <= target <= 1 << 252:
        return False
    size = (target.bit_length() + 7) // 8
    shift = 8 * (size - 3)
    short = target >> shift if shift >= 0 else target << -shift
    if short & 0x800000:
        short >>= 8
        size += 1
    return size << 24 | short == n_bits


def header(r):
    raw = r.take(144)
    need(int.from_bytes(raw[128:136], "little") <= 1 << 40)
    need(canonical_n_bits(int.from_bytes(raw[136:140], "little")))
    need(raw[140:] == b"\x01\x00\x00\x00")
    return raw


def output(r):
    """Returns the tag."""
    tag = r.uint(1)
    need(tag in (0, 1))
    if tag == 0:
        need(1 <= r.uint(8) <= MAX_SUPPLY_ATOMS)
        r.take(32)
    else:
        need(r.uint(8) <= MAX_SUPPLY_ATOMS)
        length = compact_size(r)
        need(length <= 80)
        r.take(length)
    return tag


def transaction(r):
    tag = r.uint(1)
    need(tag in (0, 1))
    if tag == 0:
        height = r.uint(8)
        length = compact_size(r)
        need(length <= 100)
        r.take(length)
        count = compact_size(r)
        need(count <= 1_024)
        need(all([output(r) == 0 for _ in range(count)]))
        need(height != 0 or count == 0)
        signatures = 0
    else:
        need(r.uint(4) == 1)
        r.take(8)
        signatures = compact_size(r)
        need(1 <= signatures <= 1_024)
        r.take(40 * signatures)
        count = compact_size(r)
        need(1 <= count <= 1_024)
        for _ in range(count):
            output(r)
    need(compact_size(r) == signatures)
    for _ in range(signatures):
        need(r.uint(1) == 0)
        need(r.uint(1) in (1, 2))
        r.take(32 + 7_856)


def ids(r, count, most):
    need(1 <= count <= most)
    need(len({r.take(32) for _ in range(count)}) == count)


def decode(code, data):
    """The payload this version would write for the message. Raises Refused."""
    need(len(data) <= MAX_PAYLOAD[code])
    r = Reader(data)
    out = data
    if code == 0x01:
        highest, lowest = r.uint(2), r.uint(2)
        need(1 <= lowest <= highest)
        r.take(32 + 8 + 8 + 8 + 1)
        length = r.uint(1)
        need(length <= 64)
        need(all(0x20 <= c <= 0x7E for c in r.take(length)))
        # A later version may append fields.
        return data[: r.at]
    if code == 0x02:
        r.take(2)
        r.take(len(data) - 2)
    elif code in (0x04, 0x05, 0x33):
        r.take(8)
    elif code == 0x11:
        count = r.uint(2)
        need(count <= 1_000)
        kept = []
        for _ in range(count):
            start = r.at
            r.take(16)
            net, length = r.uint(1), r.uint(1)
            need(1 <= length <= 32)
            need({1: 4, 2: 16}.get(net, length) == length)
            r.take(length + 2)
            if net in (1, 2):
                kept.append(data[start : r.at])
        out = len(kept).to_bytes(2, "little") + b"".join(kept)
    elif code == 0x20:
        need(r.uint(4) != 0)
        ids(r, r.uint(1), 64)
        r.take(32)
    elif code == 0x21:
        request, count = r.uint(4), r.uint(2)
        need(count <= 2_000 if request else 1 <= count <= 8)
        need(len(data) == 6 + 144 * count)
        previous = None
        for _ in range(count):
            raw = header(r)
            need(previous in (None, raw[32:64]))
            previous = hashlib.sha3_256(b"\x06" + raw).digest()
    elif code == 0x22:
        form, count = r.uint(1), r.uint(1)
        need(form == 0 or (form, count) == (1, 1))
        ids(r, count, 16)
    elif code == 0x23:
        header(r)
        count = compact_size(r)
        need(1 <= count <= 4_096)
        for _ in range(count):
            transaction(r)
    elif code == 0x24:
        header(r)
        r.take(8)
        count, full = r.uint(2), r.uint(2)
        need(1 <= full <= count <= 4_096)
        last = -1
        for i in range(full):
            index = r.uint(2)
            need(last < index < count and (i > 0 or index == 0))
            last = index
            transaction(r)
        r.take(6 * (count - full))
    elif code == 0x25:
        r.take(32)
        count = r.uint(2)
        need(1 <= count <= 4_095)
        last = -1
        for _ in range(count):
            index = r.uint(2)
            need(last < index < 4_096)
            last = index
    elif code == 0x26:
        r.take(32)
        count = r.uint(2)
        need(1 <= count <= 4_095)
        for _ in range(count):
            transaction(r)
    elif code == 0x27:
        need(r.uint(1) <= 1)
    elif code == 0x30:
        ids(r, r.uint(2), 1_000)
    elif code == 0x31:
        ids(r, r.uint(1), 100)
    elif code == 0x32:
        transaction(r)
    elif code == 0x3F:
        form, count = r.uint(1), r.uint(1)
        need(form in (0, 1) or (form, count) == (2, 1))
        ids(r, count, 100)
    # Ready (0x03) and getaddr (0x10) are empty.
    need(r.at == len(data))
    return out


def unhex(word):
    return b"" if word == "-" else bytes.fromhex(word)


def main(path):
    accepted, refused = set(), set()
    counts = {True: 0, False: 0}
    wrong = 0
    with open(path, encoding="ascii") as lines:
        for line in lines:
            name, data, want = line.split()
            if not name.startswith("m"):
                continue
            code = int(name[1:], 16)
            rust = None if want == "refused" else unhex(want)
            try:
                here = decode(code, unhex(data))
            except Refused:
                here = None
            counts[here is not None] += 1
            (refused if here is None else accepted).add(code)
            if here != rust:
                wrong += 1
                if wrong <= 10:
                    says = "refuses" if here is None else "accepts"
                    print(f"Python {says}, Rust says {want[:80]}: {name} {data}", file=sys.stderr)
    print(f"Python: {counts[True]} accepted, {counts[False]} refused, {wrong} different")
    # Cases that leave out a type, or one of its two answers, do not compare it.
    whole = accepted == refused == set(MAX_PAYLOAD)
    if not whole:
        print("some message types were not accepted or not refused", file=sys.stderr)
    return 0 if wrong == 0 and whole else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
