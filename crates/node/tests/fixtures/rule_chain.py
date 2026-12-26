"""Writes rule_chain.txt: blocks offered to a node one after another, with the answer each must get.

The encoding, hashes, difficulty and weight are written here again from
rfcs/specs/wave2-tier1-consensus.md (sections 2, 3 and 4) and the BLAKE3 paper. They share no code
with the Rust. The answers are given for each case by hand. Standard library only.
Run it with no arguments; the output goes to standard output. It takes about a second. Most blocks
have real proof of work of about 128 hashes.

Lines of the output:
  genesis <id> <block>            the genesis block of the network
  refused-genesis <id> <block>    the block has this ID, but no network may start with it
  <answer> <what> <id> <chain work or -> <ID of the tip afterwards> <block>
Answers: active, side, unknown (parent), refused (not stored), invalid (stored, then refused).
A block is hex parts joined by dots, and <hex>*<n> repeats a part n times.
"""
import hashlib
import re
import struct

W_MAX = 2_097_152
MAX_TARGET = 1 << 252


def u32(v):
    return struct.pack("<I", v)


def u64(v):
    return struct.pack("<Q", v)


def compact_size(n):
    return bytes([n]) if n < 0xFD else b"\xfd" + struct.pack("<H", n)


def sha3(data):
    return hashlib.sha3_256(data).digest()


# BLAKE3 for inputs of at most one 1,024-byte chunk.
IV = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
]
PERMUTATION = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
CHUNK_START, CHUNK_END, ROOT = 1, 2, 8


def compress_block(cv, block, flags):
    v = cv + IV[:4] + [0, 0, len(block), flags]
    m = list(struct.unpack("<16I", block.ljust(64, b"\0")))

    def g(a, b, c, d, x, y):
        for word, r1, r2 in ((x, 16, 12), (y, 8, 7)):
            v[a] = (v[a] + v[b] + word) & 0xFFFFFFFF
            t = v[d] ^ v[a]
            v[d] = (t >> r1 | t << (32 - r1)) & 0xFFFFFFFF
            v[c] = (v[c] + v[d]) & 0xFFFFFFFF
            t = v[b] ^ v[c]
            v[b] = (t >> r2 | t << (32 - r2)) & 0xFFFFFFFF

    for _ in range(7):
        g(0, 4, 8, 12, m[0], m[1])
        g(1, 5, 9, 13, m[2], m[3])
        g(2, 6, 10, 14, m[4], m[5])
        g(3, 7, 11, 15, m[6], m[7])
        g(0, 5, 10, 15, m[8], m[9])
        g(1, 6, 11, 12, m[10], m[11])
        g(2, 7, 8, 13, m[12], m[13])
        g(3, 4, 9, 14, m[14], m[15])
        m = [m[i] for i in PERMUTATION]
    return [v[i] ^ v[i + 8] for i in range(8)]


def blake3(data):
    assert len(data) <= 1024
    blocks = [data[i : i + 64] for i in range(0, len(data), 64)] or [b""]
    cv = IV
    for i, block in enumerate(blocks):
        flags = (CHUNK_START if i == 0 else 0) | (CHUNK_END | ROOT if i == len(blocks) - 1 else 0)
        cv = compress_block(cv, block, flags)
    return struct.pack("<8I", *cv)


# The designers' vector for no input.
assert blake3(b"").hex() == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"


# Section 3.3.
def compress(target):
    size = (target.bit_length() + 7) // 8
    mantissa = target << 8 * (3 - size) if size <= 3 else target >> 8 * (size - 3)
    if mantissa & 0x800000:
        mantissa, size = mantissa >> 8, size + 1
    return size << 24 | mantissa


def expand(n_bits):
    size, mantissa = n_bits >> 24, n_bits & 0x7FFFFF
    return mantissa >> 8 * (3 - size) if size <= 3 else mantissa << 8 * (size - 3)


def asert(anchor, height_delta, time_delta):
    q, r = divmod(time_delta - 120 * height_delta, 172_800)
    frac = r * 65_536 // 172_800
    poly = 65_536 + (
        (195_766_423_245_049 * frac + 971_821_376 * frac**2 + 5_127 * frac**3 + 2**47) >> 48
    )
    scaled = anchor * poly >> 16
    return max(1, min(MAX_TARGET, scaled << q if q >= 0 else scaled >> -q))


# Sections 2 and 4.
def merkle_root(ids):
    level = [sha3(b"\x00" + i) for i in ids]
    while len(level) & (len(level) - 1):
        level.append(sha3(b"\x02"))
    while len(level) > 1:
        level = [sha3(b"\x01" + a + b) for a, b in zip(level[::2], level[1::2])]
    return level[0]


OUTPUT = b"\x00" + u64(1) + b"\x11" * 32


def coinbase(height, tag=b"", outputs=1):
    base = b"\x00" + u64(height) + compact_size(len(tag)) + tag
    return base + compact_size(outputs) + OUTPUT * outputs, b"\x00"


def spend(number, scheme=1, outputs=1, signature=b"\x22" * 7856):
    """One input. No rule tested here looks at what it spends or at its signature."""
    prevout = bytes([number]) * 32 + u32(0)
    base = b"\x01" + u32(1) + u64(0) + b"\x01" + prevout + u32(0)
    witness = b"\x01\x00" + bytes([scheme]) + b"\x33" * 32 + signature
    return base + compact_size(outputs) + OUTPUT * outputs, witness


def roots(txs):
    txids = [sha3(b"\x10" + base) for base, _ in txs]
    wtxids = [sha3(b"\x12" + i + sha3(b"\x11" + w)) for i, (_, w) in zip(txids, txs)]
    count = u64(len(txs))
    return sha3(b"\x03" + count + merkle_root(txids)), sha3(b"\x04" + count + merkle_root(wtxids))


def body(txs):
    return compact_size(len(txs)) + b"".join(base + witness for base, witness in txs)


def block_id(header):
    return sha3(b"\x06" + header)


def pow_hash(header):
    """wave2 v5.7 section 2.2: the nonce and a 0x08 digest of the other fields join BLAKE3's."""
    return sha3(b"\x07" + blake3(header) + header[:32] + sha3(b"\x08" + header[32:]))


def header(nonce, prev, txs, timestamp, n_bits, version=1):
    tx_root, witness_root = roots(txs)
    return nonce + prev + tx_root + witness_root + u64(timestamp) + u32(n_bits) + u32(version)


class Block:
    """A mined block on `parent`. Everything but `timestamp` can be made wrong."""

    def __init__(self, parent, timestamp, txs=None, n_bits=None, version=1, proof=None):
        self.parent, self.timestamp = parent, timestamp
        self.height = parent.height + 1
        self.n_bits = parent.next_n_bits() if n_bits is None else n_bits
        self.txs = txs or [coinbase(self.height)]
        target = expand(self.n_bits)
        proof = proof or (lambda digest: int.from_bytes(digest, "big") <= target)
        start = header(bytes(32), parent.id, self.txs, timestamp, self.n_bits, version)
        nonce = 0
        while True:
            self.header = nonce.to_bytes(32, "little") + start[32:]
            if proof(pow_hash(self.header)):
                break
            nonce += 1
        self.id = block_id(self.header)
        self.work = parent.work + 2**256 // (target + 1)
        self.bytes = self.header + body(self.txs)

    def next_n_bits(self, height_delta=None, timestamp=None):
        height_delta = self.height if height_delta is None else height_delta
        timestamp = self.timestamp if timestamp is None else timestamp
        return compress(asert(expand(GENESIS.n_bits), height_delta, timestamp - GENESIS.timestamp))


class Genesis(Block):
    def __init__(self, timestamp, n_bits, txs, nonce=bytes(32), prev=bytes(32)):
        self.height, self.work, self.timestamp, self.n_bits = 0, 0, timestamp, n_bits
        self.header = header(nonce, prev, txs, timestamp, n_bits)
        self.id = block_id(self.header)
        self.bytes = self.header + body(txs)


def shorten(data):
    """Runs of one byte or of one output become `<hex>*<n>`."""
    parts = []
    pattern = re.compile(rb"((?:" + re.escape(OUTPUT) + rb"){2,})|((.)\3{15,})", re.DOTALL)
    end = 0
    for run in pattern.finditer(data):
        parts.append(data[end : run.start()].hex())
        unit = OUTPUT if run[1] else run[3]
        parts.append(f"{unit.hex()}*{len(run[0]) // len(unit)}")
        end = run.end()
    parts.append(data[end:].hex())
    return ".".join(p for p in parts if p)


GENESIS = Genesis(1_800_000_000, 0x2002_0000, [coinbase(0, b"rules", 0)])
tip = GENESIS


def offer(answer, what, block, data=None):
    """Prints a block and what the node must say. `data` replaces the block's bytes."""
    global tip
    if answer == "active":
        assert block.work > tip.work, what
        tip = block
    if answer == "side":
        assert block.work <= tip.work, what
    work = f"{block.work:x}" if answer in ("active", "side") else "-"
    data = block.bytes if data is None else data
    print(answer, what.replace(" ", "-"), block.id.hex(), work, tip.id.hex(), shorten(data))


print("genesis", GENESIS.id.hex(), shorten(GENESIS.bytes))
for wrong in (
    Genesis(0, 0x2010_0000, [coinbase(0, b"", 0)], nonce=bytes(31) + b"\x01"),
    Genesis(0, 0x2010_0000, [coinbase(0, b"", 0)], prev=b"\x01" + bytes(31)),
    Genesis(0, 0x2010_0000, [coinbase(1, b"", 0)]),
    Genesis(0, 0x2010_0000, [coinbase(1, b"", 1)]),
    Genesis(0, 0x2010_0000, [coinbase(0, b"", 0), coinbase(0, b"", 0)]),
    Genesis(0, 0x2010_0000, [spend(1)]),
):
    print("refused-genesis", wrong.id.hex(), shorten(wrong.bytes))

# The first blocks. Those before the eleventh have a shorter median window.
offer("refused", "timestamp of genesis", Block(GENESIS, GENESIS.timestamp))
offer("active", "first block", Block(GENESIS, GENESIS.timestamp + 1))
# The median of two timestamps is the later one.
offer("refused", "timestamp of the parent", Block(tip, tip.timestamp))
other = Genesis(0, 0x2010_0000, [coinbase(0, b"", 0)])
# This is fixture G-0 of section 8.
assert other.id.hex() == "1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3"
offer("unknown", "another genesis", other)
for step in (1, 50, 0, 119, 3, 400, 0, 7, 0, 60, 200):
    offer("active", "short chain", Block(tip, tip.timestamp + step))
assert tip.height == 12

# Timestamps: six blocks may share a second.
for _ in range(5):
    offer("active", "same second", Block(tip, tip.timestamp))
offer("refused", "seventh block of a second", Block(tip, tip.timestamp))
offer("refused", "earlier than the parent", Block(tip, tip.timestamp - 1))
offer("active", "next second", Block(tip, tip.timestamp + 1))
offer("active", "a minute later", Block(tip, tip.timestamp + 60))

# Difficulty. Each wrong `n_bits` has the proof of work that it asks for.
parent = tip
right = parent.next_n_bits()
now = parent.timestamp + 90
for what, n_bits in (
    ("n_bits of the parent", parent.n_bits),
    ("n_bits of genesis", GENESIS.n_bits),
    ("n_bits one step harder", right - 1),
    ("n_bits one step easier", right + 1),
    ("easiest n_bits", 0x2010_0000),
    ("n_bits for one height more", parent.next_n_bits(height_delta=parent.height + 1)),
    ("n_bits for one height less", parent.next_n_bits(height_delta=parent.height - 1)),
    ("n_bits from its own timestamp", parent.next_n_bits(timestamp=now)),
):
    assert n_bits != right, what
    offer("refused", what, Block(parent, now, n_bits=n_bits))

# Proof of work.
def reads(digest):
    """Whether the digest is low enough as a big-endian and as a little-endian number."""
    return tuple(int.from_bytes(digest, order) <= expand(right) for order in ("big", "little"))


for answer, what, wanted in (
    ("refused", "no proof of work", (False, False)),
    ("refused", "enough only as little endian", (False, True)),
    ("active", "enough only as big endian", (True, False)),
):
    offer(answer, what, Block(parent, now, proof=lambda digest: reads(digest) == wanted))
offer("refused", "version 2", Block(tip, tip.timestamp + 1, version=2))

# Bodies that do not match. The right one is accepted afterwards.
first = coinbase(tip.height + 1, b"abc", 2)
other_tag = coinbase(tip.height + 1, b"abd", 2)
second, third = spend(1), spend(2, scheme=2)
other_scheme = spend(2, scheme=1)
other_signature = spend(2, scheme=2, signature=b"\x22" * 7855 + b"\x23")
block = Block(tip, tip.timestamp + 130, [first, second, third])
for what, txs in (
    ("transactions swapped", [first, third, second]),
    ("last transaction missing", [first, second]),
    ("last transaction twice", [first, second, third, third]),
    ("another miner tag", [other_tag, second, third]),
    ("another scheme", [first, second, other_scheme]),
    ("another signature", [first, second, other_signature]),
):
    offer("refused", what, block, block.header + body(txs))
offer("refused", "a byte too many", block, block.bytes + b"\x00")
offer("refused", "a byte too few", block, block.bytes[:-1])
offer("active", "the real body", block)

# Until here the difficulty rose. After a block 10 days late it is the lowest possible.
offer("active", "ten days later", Block(tip, tip.timestamp + 864_000))
for _ in range(3):
    offer("active", "easiest target", Block(tip, tip.timestamp + 1))
assert tip.n_bits == 0x2010_0000

# A tie keeps the first block. One more block on the other branch wins.
fork = tip
one, two = (Block(fork, fork.timestamp + step) for step in (20, 21))
offer("active", "first at its height", one)
offer("side", "second at its height", two)
child = Block(two, two.timestamp + 5)
grandchild = Block(child, child.timestamp + 5)
offer("unknown", "parent not seen yet", grandchild)
offer("active", "the other branch wins", child)
offer("active", "parent seen now", grandchild)
offer("side", "the first branch stays behind", Block(one, one.timestamp + 1))

# Weight. 4,049 new outputs fit in a block and 4,050 do not (section 4.5).
def outputs(height, last):
    return [coinbase(height, b"", 1024), spend(1, 1, 1024), spend(2, 1, 1024), spend(3, 2, last)]


def weight(txs):
    return 144 + len(body(txs)) + 471 * sum(base.count(OUTPUT) for base, _ in txs)


heavy = Block(tip, tip.timestamp + 9, outputs(tip.height + 1, 978))
full = Block(tip, tip.timestamp + 9, outputs(tip.height + 1, 977))
assert weight(full.txs) <= W_MAX < weight(heavy.txs)
offer("invalid", "too heavy", heavy)
offer("refused", "child of a block that is too heavy", Block(heavy, heavy.timestamp + 9))
offer("active", "as heavy as possible", full)

# A branch that would win if its second block were not too heavy.
side = Block(full.parent, full.timestamp + 1)
offer("side", "branch before a heavy block", side)
heavy = Block(side, side.timestamp + 9, outputs(side.height + 1, 978))
offer("invalid", "heavy block on a branch", heavy)
offer("active", "another block on that branch", Block(side, side.timestamp + 10))

# The end of time. Only the local clock, which is not a rule for a block, would hold these back.
offer("active", "largest timestamp", Block(tip, 1 << 40))
offer("refused", "timestamp out of range", Block(tip, (1 << 40) + 1))
offer("active", "largest timestamp again", Block(tip, 1 << 40))
