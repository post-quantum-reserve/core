#!/usr/bin/env python3
"""Second implementation of docs/wallet-format.md, for tests only.

It is written from the document, FIPS 205 and BIP-350, uses only Python's standard library and
shares no code with the Rust wallet. It prints the test vectors that the Rust tests read:

    python3 crates/wallet/scripts/wallet_reference.py > crates/wallet/tests/fixtures/wallet_vectors.txt

This takes about 15 seconds. Never use it with a real seed: Python cannot wipe secrets from memory.
"""

import hashlib
import hmac
import struct

# FIPS 205, table 2: SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s.
N, H, D, HP, A, K = 16, 63, 7, 9, 12, 14
W, LEN1, LEN2 = 16, 32, 3
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


class Sha2:
    """FIPS 205, section 11.2.1."""

    scheme = 0x01

    @staticmethod
    def f(pk_seed, layer, tree, kind, words, data):
        adrs = struct.pack(">BQB3I", layer, tree, kind, *words)
        return hashlib.sha256(pk_seed + bytes(48) + adrs + data).digest()[:N]

    @staticmethod
    def prf_msg(sk_prf, opt_rand, message):
        return hmac.new(sk_prf, opt_rand + message, hashlib.sha256).digest()[:N]

    @staticmethod
    def h_msg(r, pk_seed, pk_root, message):
        seed = r + pk_seed + hashlib.sha256(r + pk_seed + pk_root + message).digest()
        # MGF1 with one block, because 30 bytes are fewer than 32.
        return hashlib.sha256(seed + bytes(4)).digest()[:30]


class Shake:
    """FIPS 205, section 11.1."""

    scheme = 0x02

    @staticmethod
    def f(pk_seed, layer, tree, kind, words, data):
        adrs = struct.pack(">IIQI3I", layer, 0, tree, kind, *words)
        return hashlib.shake_256(pk_seed + adrs + data).digest(N)

    @staticmethod
    def prf_msg(sk_prf, opt_rand, message):
        return hashlib.shake_256(sk_prf + opt_rand + message).digest(N)

    @staticmethod
    def h_msg(r, pk_seed, pk_root, message):
        return hashlib.shake_256(r + pk_seed + pk_root + message).digest(30)


def digits(data, bits, count):
    """base_2b: `count` numbers of `bits` bits, most significant first."""
    number = int.from_bytes(data, "big")
    total = 8 * len(data)
    return [number >> (total - bits * (i + 1)) & ((1 << bits) - 1) for i in range(count)]


class SlhDsa:
    def __init__(self, suite, seeds):
        self.suite = suite
        self.sk_seed, self.sk_prf, self.pk_seed = seeds[:16], seeds[16:32], seeds[32:]
        self.trees = {}
        self.pk_root = self.tree(D - 1, 0)[HP][0]
        self.public = self.pk_seed + self.pk_root

    def f(self, *args):
        return self.suite.f(self.pk_seed, *args)

    def chain(self, layer, tree, leaf, i, value, start, steps):
        for step in range(start, start + steps):
            value = self.f(layer, tree, WOTS_HASH, (leaf, i, step), value)
        return value

    def wots_secret(self, layer, tree, leaf, i):
        return self.f(layer, tree, WOTS_PRF, (leaf, i, 0), self.sk_seed)

    def wots_public(self, layer, tree, leaf):
        ends = [
            self.chain(layer, tree, leaf, i, self.wots_secret(layer, tree, leaf, i), 0, W - 1)
            for i in range(LEN1 + LEN2)
        ]
        return self.f(layer, tree, WOTS_PK, (leaf, 0, 0), b"".join(ends))

    def tree(self, layer, tree):
        """All levels of one XMSS tree, leaves first."""
        if (layer, tree) not in self.trees:
            levels = [[self.wots_public(layer, tree, leaf) for leaf in range(1 << HP)]]
            for z in range(1, HP + 1):
                below = levels[-1]
                levels.append([
                    self.f(layer, tree, TREE, (0, z, i), below[2 * i] + below[2 * i + 1])
                    for i in range(len(below) // 2)
                ])
            self.trees[layer, tree] = levels
        return self.trees[layer, tree]

    def xmss_sign(self, layer, tree, leaf, message):
        parts = digits(message, 4, LEN1)
        checksum = sum(W - 1 - part for part in parts) << 4
        parts += digits(checksum.to_bytes(2, "big"), 4, LEN2)
        out = [
            self.chain(layer, tree, leaf, i, self.wots_secret(layer, tree, leaf, i), 0, part)
            for i, part in enumerate(parts)
        ]
        levels = self.tree(layer, tree)
        out += [levels[z][(leaf >> z) ^ 1] for z in range(HP)]
        return b"".join(out)

    def fors_sign(self, tree, leaf, digest):
        out, roots = [], []
        for i, index in enumerate(digits(digest, A, K)):
            base = i << A
            secrets = [
                self.f(0, tree, FORS_PRF, (leaf, 0, base + j), self.sk_seed) for j in range(1 << A)
            ]
            out.append(secrets[index])
            level = [
                self.f(0, tree, FORS_TREE, (leaf, 0, base + j), secret)
                for j, secret in enumerate(secrets)
            ]
            for z in range(1, A + 1):
                out.append(level[(index >> (z - 1)) ^ 1])
                level = [
                    self.f(0, tree, FORS_TREE, (leaf, z, (base >> z) + j), level[2 * j] + level[2 * j + 1])
                    for j in range(len(level) // 2)
                ]
            roots.append(level[0])
        return b"".join(out), self.f(0, tree, FORS_ROOTS, (leaf, 0, 0), b"".join(roots))

    def sign(self, message):
        """Pure signing with an empty context, deterministic: `opt_rand` is `PK.seed`."""
        message = b"\0\0" + message
        r = self.suite.prf_msg(self.sk_prf, self.pk_seed, message)
        digest = self.suite.h_msg(r, self.pk_seed, self.pk_root, message)
        tree = int.from_bytes(digest[21:28], "big") % (1 << (H - HP))
        leaf = int.from_bytes(digest[28:30], "big") % (1 << HP)
        fors, root = self.fors_sign(tree, leaf, digest[:21])
        out = [r, fors]
        for layer in range(D):
            out.append(self.xmss_sign(layer, tree, leaf, root))
            root = self.tree(layer, tree)[HP][0]
            tree, leaf = tree >> HP, tree % (1 << HP)
        assert root == self.pk_root
        return b"".join(out)


# docs/wallet-format.md §2: keys.
SUITES = {suite.scheme: suite for suite in (Sha2, Shake)}
NETWORKS = {"testnet": (0x01, "tpqr"), "regtest": (0x02, "rpqr")}


def sha3(tag, data):
    return hashlib.sha3_256(bytes([tag]) + data).digest()


def path_bytes(scheme, branch, index):
    return struct.pack("<BBI", scheme, branch, index)


def key_seeds(seed, network, path):
    data = b"PQR-WALLET-KEY-V1" + seed + bytes([NETWORKS[network][0]]) + path_bytes(*path)
    return hashlib.shake_256(data).digest(48)


def key(seed, network, path):
    return SlhDsa(SUITES[path[0]], key_seeds(seed, network, path))


def locking_digest(key):
    return sha3(0x30, bytes([0x00, key.suite.scheme]) + key.public)


# docs/wallet-format.md §3: Bech32m (BIP-350).
ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def polymod(values):
    state = 1
    for value in values:
        top = state >> 25
        state = (state & 0x1FFFFFF) << 5 ^ value
        for i, generator in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            state ^= generator if top >> i & 1 else 0
    return state


def bech32m(prefix, data):
    # 264 bits and one zero bit make 53 characters.
    values = digits(data + bytes(5), 5, (8 * len(data) + 4) // 5)
    expanded = [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix]
    checksum = polymod(expanded + values + [0] * 6) ^ 0x2BC830A3
    values += [checksum >> 5 * (5 - i) & 31 for i in range(6)]
    return prefix + "1" + "".join(ALPHABET[value] for value in values)


def address(network, digest):
    return bech32m(NETWORKS[network][1], b"\0" + digest)


def seed_text(network, seed):
    return bech32m(NETWORKS[network][1] + "seed", b"\0" + seed)


# docs/wallet-format.md §4: a signing request, and the transaction that comes from it.
def compact(n):
    return bytes([n]) if n < 0xFD else b"\xfd" + struct.pack("<H", n)


def listed(items):
    return compact(len(items)) + b"".join(items)


def counted(tag, items):
    return sha3(tag, struct.pack("<I", len(items)) + b"".join(items))


def request_and_transaction(seed, network, genesis, min_height, inputs, outputs, change):
    """`inputs` are (txid, vout, age, amount, path); `outputs` are encoded already."""
    keys = [key(seed, network, path) for *_, path in inputs]
    prevouts = [txid + struct.pack("<I", vout) for txid, vout, *_ in inputs]
    ages = [struct.pack("<I", age) for _, _, age, _, _ in inputs]
    amounts = [struct.pack("<Q", amount) for *_, amount, _ in inputs]
    locks = [locking_digest(k) for k in keys]
    base = (
        b"\x01"
        + struct.pack("<IQ", 1, min_height)
        + listed([p + a for p, a in zip(prevouts, ages)])
        + listed([encoded for encoded, _ in outputs])
    )
    sources = [a + d + path_bytes(*i[-1]) for a, d, i in zip(amounts, locks, inputs)]
    claims = [struct.pack("<I", vout) + path_bytes(*path) for vout, path in change]
    request = b"PQRSIGN1" + genesis + base + listed(sources) + listed(claims)

    total = sum(amount for *_, amount, _ in inputs)
    fee = total - sum(amount for _, amount in outputs)
    shared = (
        genesis
        + struct.pack("<IQ", 1, min_height)
        + counted(0x21, prevouts)
        + counted(0x22, amounts)
        + counted(0x23, locks)
        + counted(0x24, ages)
        + counted(0x25, [encoded for encoded, _ in outputs])
        + struct.pack("<QQ", total, fee)
    )
    witnesses = []
    for i, k in enumerate(keys):
        message = sha3(0x20, shared + struct.pack("<IBBB", i, k.suite.scheme, 0, 0))
        witnesses.append(bytes([0, k.suite.scheme]) + k.public + k.sign(message))
    return request, base + listed(witnesses)


def spendable(amount, digest):
    return b"\0" + struct.pack("<Q", amount) + digest, amount


def burn(amount, payload):
    return b"\x01" + struct.pack("<Q", amount) + listed([bytes([b]) for b in payload]), amount


def main():
    def line(name, *values):
        print(name, *(v.hex() if isinstance(v, bytes) else v for v in values))

    print("# Written by crates/wallet/scripts/wallet_reference.py. Do not edit.")
    # Test seeds. Anyone can read them, so never send coins to their addresses.
    seed, other = bytes(range(32)), b"\xff" * 32
    for network in NETWORKS:
        for s in (seed, other):
            line("seed", network, s, seed_text(network, s))

    print("# key <network> <seed> <path> <SK.seed, SK.prf, PK.seed> <public key> <address>")
    last = 2**32 - 1
    for network, s, path in (
        ("testnet", seed, (2, 0, 0)),
        ("testnet", seed, (2, 0, 1)),
        ("testnet", seed, (2, 1, 0)),
        ("testnet", seed, (1, 0, 0)),
        ("testnet", other, (2, 0, 0)),
        ("regtest", seed, (2, 0, 0)),
        ("regtest", seed, (1, 1, last)),
    ):
        k = key(s, network, path)
        seeds = key_seeds(s, network, path)
        text = address(network, locking_digest(k))
        line("key", network, s, path_bytes(*path), seeds, k.public, text)

    # Two inputs with different schemes, a payment, change and a burn.
    genesis = sha3(0x06, b"wallet test genesis")
    change = (2, 1, 0)
    request, transaction = request_and_transaction(
        seed,
        "testnet",
        genesis,
        1000,
        [
            (b"\x11" * 32, 0, 0, 5_000_000_000, (2, 0, 0)),
            (b"\x22" * 32, 7, 720, 250_000_001, (1, 0, 0)),
        ],
        [
            spendable(3_000_000_000, b"\x33" * 32),
            spendable(2_249_000_000, locking_digest(key(seed, "testnet", change))),
            burn(1, b"hi"),
        ],
        [(1, change)],
    )
    line("genesis", genesis)
    line("request", request)
    line("transaction_sha3", hashlib.sha3_256(transaction).digest())


if __name__ == "__main__":
    main()
