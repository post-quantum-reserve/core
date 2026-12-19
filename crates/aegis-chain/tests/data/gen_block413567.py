#!/usr/bin/env python3
"""Extract a mainnet header and Merkle proofs from Bitcoin Core's bench block.

Input: Bitcoin Core src/bench/data/block413567.raw (MIT), not committed here.
Output: block413567_proofs.json with the 80-byte header, and four transactions
(first, second, middle, last) with Electrum-style branches computed by this
script. The header's own Merkle root, set by its miner, is the independent
expected value. Run: python3 -I gen_block413567.py block413567.raw > block413567_proofs.json
"""
import hashlib, json, struct, sys

def sha256d(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()

def cs(b, o):
    n = b[o]
    if n < 0xfd: return n, o + 1
    if n == 0xfd: return struct.unpack_from('<H', b, o + 1)[0], o + 3
    if n == 0xfe: return struct.unpack_from('<I', b, o + 1)[0], o + 5
    return struct.unpack_from('<Q', b, o + 1)[0], o + 9

def tx_end(b, o):
    start = o; o += 4
    assert b[o] != 0, 'pre-segwit block expected'
    n, o = cs(b, o)
    for _ in range(n):
        o += 36; l, o = cs(b, o); o += l + 4
    n, o = cs(b, o)
    for _ in range(n):
        o += 8; l, o = cs(b, o); o += l
    return o + 4

blk = open(sys.argv[1], 'rb').read()
header = blk[:80]
n, o = cs(blk, 80)
txs = []
for _ in range(n):
    e = tx_end(blk, o); txs.append(blk[o:e]); o = e
assert o == len(blk)
ids = [sha256d(t) for t in txs]

def branch(pos):
    out, level = [], ids
    while len(level) > 1:
        if len(level) % 2: level = level + [level[-1]]
        out.append(level[pos ^ 1]); pos >>= 1
        level = [sha256d(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return out

picks = sorted({0, 1, n // 2, n - 1})
print(json.dumps({
    'note': 'From Bitcoin Core src/bench/data/block413567.raw by gen_block413567.py',
    'height': 413567,
    'header': header.hex(),
    'tx_count': n,
    'proofs': [{'pos': p, 'tx': txs[p].hex(), 'txid': ids[p][::-1].hex(),
                'merkle': [h[::-1].hex() for h in branch(p)]} for p in picks],
}, indent=1))
