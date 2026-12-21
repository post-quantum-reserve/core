#!/usr/bin/env python3
"""Independent model of a regtest chain and an Electrum server for aegis-chain tests.

Writes regtest_server.json: three server states (A, a heavier fork B, a lighter
fork C) built from the real regtest genesis block, and the snapshot a correct
client must derive from A and from B. Uses only the Python standard library and
shares no code with the Rust crate: its own secp256k1/BIP32, transaction
serialization, Merkle trees, mining and median time past.

Run: python3 -I gen_regtest.py > regtest_server.json
"""
import hashlib, hmac, json, struct

# ---------------------------------------------------------------- secp256k1 / BIP32
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def padd(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0: return None
    if a == b:
        l = 3 * a[0] * a[0] * pow(2 * a[1], P - 2, P) % P
    else:
        l = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (l * l - a[0] - b[0]) % P
    return (x, (l * (a[0] - x) - a[1]) % P)

def pmul(k, pt=G):
    r = None
    while k:
        if k & 1: r = padd(r, pt)
        pt = padd(pt, pt); k >>= 1
    return r

def ser(pt): return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, 'big')

def unser(b):
    x = int.from_bytes(b[1:], 'big'); y = pow((x**3 + 7) % P, (P + 1) // 4, P)
    if y & 1 != b[0] & 1: y = P - y
    return (x, y)

B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
def b58dec(s):
    n = 0
    for c in s: n = n * 58 + B58.index(c)
    b = n.to_bytes(82, 'big')
    assert hashlib.sha256(hashlib.sha256(b[:-4]).digest()).digest()[:4] == b[-4:]
    return b[:-4]

def ckd_pub(key, chain, i):
    I = hmac.new(chain, key + struct.pack('>I', i), hashlib.sha512).digest()
    return ser(padd(pmul(int.from_bytes(I[:32], 'big')), unser(key))), I[32:]

def hash160(b): return hashlib.new('ripemd160', hashlib.sha256(b).digest()).digest()

XPUB = 'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs'
raw = b58dec(XPUB); ACC_CHAIN, ACC_KEY = raw[13:45], raw[45:78]
import functools
@functools.lru_cache(maxsize=None)
def owner_script(c, i):
    k, ch = ckd_pub(ACC_KEY, ACC_CHAIN, c)
    k, _ = ckd_pub(k, ch, i)
    return b'\x00\x14' + hash160(k)
# BIP84 vector: m/84'/0'/0'/0/0 = bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu
assert owner_script(0, 0).hex() == '0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2'

# ---------------------------------------------------------------- transactions
def sha256d(b): return hashlib.sha256(hashlib.sha256(b).digest()).digest()
def cs(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b'\xfd' + struct.pack('<H', n)
    return b'\xfe' + struct.pack('<I', n)

def tx_bytes(ins, outs, witness):
    """ins: [(txid, vout, script_sig)], outs: [(value, script)]. Returns (full, stripped)."""
    body_in = cs(len(ins)) + b''.join(t + struct.pack('<I', v) + cs(len(s)) + s + b'\xfd\xff\xff\xff' for t, v, s in ins)
    body_out = cs(len(outs)) + b''.join(struct.pack('<q', v) + cs(len(s)) + s for v, s in outs)
    ver, lock = struct.pack('<I', 2), struct.pack('<I', 0)
    stripped = ver + body_in + body_out + lock
    if not witness: return stripped, stripped
    wit = b''.join(cs(2) + cs(71) + b'\x30' * 71 + cs(33) + b'\x02' * 33 for _ in ins)
    return ver + b'\x00\x01' + body_in + body_out + wit + lock, stripped

FOREIGN = b'\x00\x14' + b'\x11' * 20

def coinbase(height, tag):
    push = height.to_bytes((height.bit_length() + 8) // 8, 'little')
    sig = bytes([len(push)]) + push + tag
    return tx_bytes([(b'\x00' * 32, 0xffffffff, sig)], [(50_0000_0000, FOREIGN)], False)

# ---------------------------------------------------------------- blocks
def merkle_tree(txids):
    levels = [txids]
    while len(levels[-1]) > 1:
        l = levels[-1]
        if len(l) % 2: l = l + [l[-1]]
        levels.append([sha256d(l[i] + l[i + 1]) for i in range(0, len(l), 2)])
    return levels

def merkle_branch(txids, pos):
    br = []
    for l in merkle_tree(txids)[:-1]:
        if len(l) % 2: l = l + [l[-1]]
        br.append(l[pos ^ 1]); pos >>= 1
    return br

REGTEST_BITS = 0x207fffff
TARGET = 0x7fffff << (8 * (0x20 - 3))
GENESIS = struct.pack('<I', 1) + b'\x00' * 32 + bytes.fromhex('4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b')[::-1] \
    + struct.pack('<III', 1296688602, REGTEST_BITS, 2)
assert sha256d(GENESIS)[::-1].hex() == '0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206'

def mine(prev, root, t):
    for nonce in range(1 << 32):
        h = struct.pack('<I', 0x20000000) + prev + root + struct.pack('<III', t, REGTEST_BITS, nonce)
        if int.from_bytes(sha256d(h), 'little') <= TARGET: return h
    raise RuntimeError

T0 = 1_765_000_000

def build(blocks_txs, base=None, fork_at=0, tag=b'A'):
    """blocks_txs[h] for h = fork_at+1.. is the list of (full, stripped) wallet txs."""
    headers = list(base[:fork_at + 1]) if base else [GENESIS]
    blocks = dict()
    for h in range(fork_at + 1, fork_at + 1 + len(blocks_txs)):
        txs = [coinbase(h, tag)] + blocks_txs[h - fork_at - 1]
        txids = [sha256d(s) for _, s in txs]
        hdr = mine(sha256d(headers[-1]), merkle_tree(txids)[-1][0], T0 + 600 * h + (7 if tag != b'A' else 0))
        headers.append(hdr); blocks[h] = txids
    return headers, blocks

# Wallet payments (window 5 on both chains):
#   ext 0 confirmed h3; ext 2 confirmed h5; ext 6 confirmed h8 (reachable: 2+1+5 = 8 > 6);
#   ext 11 unconfirmed (reachable: 6+1+5 = 12 > 11; does not move H);
#   ext 13 confirmed h9 (beyond the bound 12: never queried, not used).
#   spend of ext0's coin at h9 pays FOREIGN and change to int 0; int 1 unconfirmed.
#   ext 3 confirmed at h12 in A only (reorged out by B, where it is unconfirmed);
#   B also confirms a payment to ext 4 at its h13.
def pay(script, value, salt):
    return tx_bytes([(sha256d(salt), 0, b'')], [(value, script), (1000, FOREIGN)], True)

t_e0 = pay(owner_script(0, 0), 100_000, b'e0')
t_e2 = pay(owner_script(0, 2), 200_000, b'e2')
t_e6 = pay(owner_script(0, 6), 300_000, b'e6')
t_e11 = pay(owner_script(0, 11), 400_000, b'e11')
t_e13 = pay(owner_script(0, 13), 500_000, b'e13')
t_spend = tx_bytes([(sha256d(t_e0[1]), 0, b'')], [(60_000, FOREIGN), (39_000, owner_script(1, 0))], True)
t_i1 = pay(owner_script(1, 1), 700_000, b'i1')
t_e3 = pay(owner_script(0, 3), 800_000, b'e3')
t_e4 = pay(owner_script(0, 4), 900_000, b'e4')

a_blocks = [[], [], [t_e0], [], [t_e2], [], [], [t_e6], [t_spend, t_e13], [], [], [t_e3]]   # heights 1..12
A, A_blocks = build(a_blocks)
B, B_blocks = build([[], [], [t_e4]], base=A, fork_at=10, tag=b'B')                            # 11', 12', 13'
C, C_blocks = build([[]], base=A, fork_at=10, tag=b'C')                                         # 11''

# The scripts each transaction touches (pays, or spends from), as an Electrum
# server indexes them.
TOUCHES = {}
for t, ci in [(t_e0, [(0, 0)]), (t_e2, [(0, 2)]), (t_e6, [(0, 6)]), (t_e11, [(0, 11)]), (t_e13, [(0, 13)]),
              (t_spend, [(0, 0), (1, 0)]), (t_i1, [(1, 1)]), (t_e3, [(0, 3)]), (t_e4, [(0, 4)])]:
    TOUCHES[sha256d(t[1])] = ci

def server(headers, blocks, confirmed, mempool):
    """blocks: height -> txids; confirmed: txs in blocks; mempool: unconfirmed txs."""
    where = {txid: (h, i) for h, ids in blocks.items() for i, txid in enumerate(ids)}
    hist, txs, merkle = {}, {}, {}
    for (full, stripped), conf in [(t, True) for t in confirmed] + [(t, False) for t in mempool]:
        txid = sha256d(stripped)
        txs[txid[::-1].hex()] = full.hex()
        height = where[txid][0] if conf else 0
        if conf:
            h, pos = where[txid]
            merkle[txid[::-1].hex()] = {'block_height': h, 'pos': pos,
                                        'merkle': [x[::-1].hex() for x in merkle_branch(blocks[h], pos)]}
        for c, i in TOUCHES[txid]:
            sh = hashlib.sha256(owner_script(c, i)).digest()[::-1].hex()
            hist.setdefault(sh, []).append({'height': height, 'tx_hash': txid[::-1].hex()})
    for v in hist.values(): v.sort(key=lambda e: (e['height'] <= 0, e['height']))
    return {'headers': [h.hex() for h in headers], 'history': hist, 'txs': txs, 'merkle': merkle}

conf_a = [t_e0, t_e2, t_e6, t_spend, t_e13, t_e3]
srv_a = server(A, A_blocks, conf_a, [t_e11, t_i1])
B_all = {h: ids for h, ids in A_blocks.items() if h <= 10}; B_all.update(B_blocks)
srv_b = server(B, B_all, [t_e0, t_e2, t_e6, t_spend, t_e13, t_e4], [t_e11, t_i1, t_e3])
C_all = {h: ids for h, ids in A_blocks.items() if h <= 10}; C_all.update(C_blocks)
srv_c = server(C, C_all, [t_e0, t_e2, t_e6, t_spend, t_e13], [t_e11, t_i1, t_e3])

def mtp(headers):
    ts = sorted(struct.unpack('<I', h[68:72])[0] for h in headers[-11:])
    return ts[len(ts) // 2]

def expected(headers, used, conf_txs, unconf_txs):
    """used: [(chain, index, confirmed)] in walk order; funding from every tx paying an owner script."""
    tip = len(headers) - 1
    owner = {owner_script(c, i) for c, i, _ in used}
    heights = {}
    for h, ids in (B_all if headers is B else A_blocks).items():
        for t in ids: heights[t] = h
    funding = []
    for full, stripped in conf_txs + unconf_txs:
        txid = sha256d(stripped)
        # outputs: parse from our own construction
        n_in = stripped[4]; off = 5
        for _ in range(n_in):
            off += 36; l = stripped[off]; off += 1 + l + 4
        n_out = stripped[off]; off += 1
        for vout in range(n_out):
            val = struct.unpack('<q', stripped[off:off + 8])[0]; l = stripped[off + 8]
            spk = stripped[off + 9:off + 9 + l]; off += 9 + l
            if spk in owner:
                conf = tip - heights[txid] + 1 if (full, stripped) in conf_txs else 0
                funding.append({'txid': txid[::-1].hex(), 'vout': vout, 'value': val, 'confirmations': conf})
    funding.sort(key=lambda f: (f['txid'], f['vout']))
    return {'tip': tip, 'tip_hash': sha256d(headers[-1])[::-1].hex(), 'mtp': mtp(headers),
            'highest_used': {'external': max([i for c, i, k in used if c == 0 and k], default=None),
                             'internal': max([i for c, i, k in used if c == 1 and k], default=None)},
            'used': [[c, i, k] for c, i, k in used], 'funding': funding}

exp_a = expected(A, [(0, 0, True), (0, 2, True), (0, 3, True), (0, 6, True), (0, 11, False), (1, 0, True), (1, 1, False)],
                 [t_e0, t_e2, t_e6, t_spend, t_e3], [t_e11, t_i1])
exp_b = expected(B, [(0, 0, True), (0, 2, True), (0, 3, False), (0, 4, True), (0, 6, True), (0, 11, False), (1, 0, True), (1, 1, False)],
                 [t_e0, t_e2, t_e6, t_spend, t_e4], [t_e11, t_i1, t_e3])

print(json.dumps({
    'note': 'Generated by gen_regtest.py (independent Python model); do not edit by hand.',
    'network': 'regtest', 'xpub': XPUB, 'fingerprint': '73c5da0a', 'window': 5,
    'now_a': T0 + 600 * 12 + 60, 'now_b': T0 + 600 * 13 + 60,
    'servers': {'A': srv_a, 'B': srv_b, 'C': srv_c},
    'expected': {'A': exp_a, 'B': exp_b},
}, indent=1, sort_keys=True))
