#!/usr/bin/env python3
"""Deterministic fixture generator for crates/aegis-cli using Bitcoin Core 29.0.

Generates and cross-verifies against a live bitcoind / bitcoin-cli daemon:
  1. tests/data/p01_fixtures.json & tests/data/p01_answer_key.json
     All 32 P01 cases (p01_00..p01_31) built with genuine secp256k1 BIP32/BIP84
     derived keys, funding transactions, and BIP 174 PSBT v0 bytes.
  2. tests/data/taproot_regtest_recording.json
     End-to-end BIP86 P2TR key-path payment funded, built, signed (both 64-byte
     SIGHASH_DEFAULT and 65-byte SIGHASH_ALL Schnorr signatures), finalized, and
     mined by Bitcoin Core 29.0.
  3. tests/data/core_29_0_differential.json
     Bitcoin Core 29.0 decodepsbt and analyzepsbt oracle outputs across P2WPKH,
     P2TR key-path, all P01 cases, and malformed PSBTs.

With the argument `psbt-fields` it runs Bitcoin Core 32.1 instead and writes only
  4. tests/data/core_32_1_psbt_fields.json
     Bitcoin Core 32.1 decodepsbt and analyzepsbt output for PSBTs that carry
     every key type, as PSBT v0 and v2, and for the PSBT v2 form of the valid
     cases in 3 (read from the committed file).

Stdlib Python 3.12 only; zero third-party packages.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time


CRATE_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = CRATE_ROOT / "tests" / "data"

HARDENED = 0x80000000

# ---------------------------------------------------------------------------
# Pure-Python RIPEMD-160 (portable across OpenSSL configurations)
# ---------------------------------------------------------------------------

_R1 = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
]
_R2 = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
]
_S1 = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
]
_S2 = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
]


def _rol32(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _rmd_f(j: int, x: int, y: int, z: int) -> int:
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | ((~x & 0xFFFFFFFF) & z)
    if j < 48:
        return (x | (~y & 0xFFFFFFFF)) ^ z
    if j < 64:
        return (x & z) | (y & (~z & 0xFFFFFFFF))
    return x ^ (y | (~z & 0xFFFFFFFF))


def ripemd160(data: bytes) -> bytes:
    msg = bytearray(data)
    bit_len = (len(msg) * 8) & 0xFFFFFFFFFFFFFFFF
    msg.append(0x80)
    while (len(msg) % 64) != 56:
        msg.append(0x00)
    msg.extend(struct.pack("<Q", bit_len))

    h0, h1, h2, h3, h4 = (
        0x67452301,
        0xEFCDAB89,
        0x98BADCFE,
        0x10325476,
        0xC3D2E1F0,
    )
    k1 = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
    k2 = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)

    for offset in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[offset : offset + 64])
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4
        for j in range(80):
            rnd = j // 16
            tl = (al + _rmd_f(j, bl, cl, dl) + x[_R1[j]] + k1[rnd]) & 0xFFFFFFFF
            tl = (_rol32(tl, _S1[j]) + el) & 0xFFFFFFFF
            al, el, dl, cl, bl = el, dl, _rol32(cl, 10), bl, tl

            tr = (ar + _rmd_f(79 - j, br, cr, dr) + x[_R2[j]] + k2[rnd]) & 0xFFFFFFFF
            tr = (_rol32(tr, _S2[j]) + er) & 0xFFFFFFFF
            ar, er, dr, cr, br = er, dr, _rol32(cr, 10), br, tr

        t = (h1 + cl + dr) & 0xFFFFFFFF
        h1 = (h2 + dl + er) & 0xFFFFFFFF
        h2 = (h3 + el + ar) & 0xFFFFFFFF
        h3 = (h4 + al + br) & 0xFFFFFFFF
        h4 = (h0 + bl + cr) & 0xFFFFFFFF
        h0 = t

    return struct.pack("<5I", h0, h1, h2, h3, h4)


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256d(b: bytes) -> bytes:
    return sha256(sha256(b))


def hash160(b: bytes) -> bytes:
    return ripemd160(sha256(b))


def tagged_hash(tag: bytes, msg: bytes) -> bytes:
    th = sha256(tag)
    return sha256(th + th + msg)


# ---------------------------------------------------------------------------
# Pure-Python secp256k1 & BIP32 / BIP84 / BIP86
# ---------------------------------------------------------------------------

P_FIELD = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G_PT = (GX, GY)


def point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, P_FIELD - 2, P_FIELD)) % P_FIELD
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % P_FIELD, P_FIELD - 2, P_FIELD)) % P_FIELD
    x3 = (lam * lam - x1 - x2) % P_FIELD
    y3 = (lam * (x1 - x3) - y1) % P_FIELD
    return (x3, y3)


def point_mul(k: int, pt: tuple[int, int] = G_PT) -> tuple[int, int] | None:
    res = None
    addend = pt
    while k > 0:
        if k & 1:
            res = point_add(res, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return res


def ser_compressed(pt: tuple[int, int]) -> bytes:
    x, y = pt
    prefix = 0x02 if (y % 2 == 0) else 0x03
    return bytes([prefix]) + x.to_bytes(32, "big")


def lift_x_even(x_bytes: bytes) -> tuple[int, int]:
    x = int.from_bytes(x_bytes, "big")
    y_sq = (pow(x, 3, P_FIELD) + 7) % P_FIELD
    y = pow(y_sq, (P_FIELD + 1) // 4, P_FIELD)
    if (y * y) % P_FIELD != y_sq:
        raise ValueError("x is not on secp256k1")
    if y % 2 == 1:
        y = P_FIELD - y
    return (x, y)


B58_CHARS = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58check_encode(payload: bytes) -> str:
    raw = payload + sha256d(payload)[:4]
    num = int.from_bytes(raw, "big")
    chars = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(B58_CHARS[rem])
    zeros = len(raw) - len(raw.lstrip(b"\x00"))
    return ("1" * zeros) + "".join(reversed(chars))


class ExtPrivKey:
    def __init__(
        self,
        key: int,
        chain_code: bytes,
        depth: int = 0,
        parent_fp: bytes = b"\x00\x00\x00\x00",
        child_num: int = 0,
    ) -> None:
        self.key = key
        self.chain_code = chain_code
        self.depth = depth
        self.parent_fp = parent_fp
        self.child_num = child_num
        pt = point_mul(key)
        if pt is None:
            raise ValueError("zero secret key")
        self.point = pt
        self.pub = ser_compressed(pt)

    @staticmethod
    def from_seed(seed: bytes) -> ExtPrivKey:
        i = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
        il = int.from_bytes(i[:32], "big")
        if il == 0 or il >= N_ORDER:
            raise ValueError("invalid master seed")
        return ExtPrivKey(il, i[32:])

    def fingerprint(self) -> bytes:
        return hash160(self.pub)[:4]

    def child(self, index: int) -> ExtPrivKey:
        if index >= HARDENED:
            data = b"\x00" + self.key.to_bytes(32, "big") + struct.pack(">I", index)
        else:
            data = self.pub + struct.pack(">I", index)
        i = hmac.new(self.chain_code, data, hashlib.sha512).digest()
        il = int.from_bytes(i[:32], "big")
        k_child = (il + self.key) % N_ORDER
        if il >= N_ORDER or k_child == 0:
            raise ValueError("invalid BIP32 child")
        return ExtPrivKey(
            k_child,
            i[32:],
            depth=self.depth + 1,
            parent_fp=self.fingerprint(),
            child_num=index,
        )

    def derive_path(self, path: list[int]) -> ExtPrivKey:
        cur = self
        for step in path:
            cur = cur.child(step)
        return cur

    def tprv(self) -> str:
        # Testnet / regtest tprv version 0x04358394
        body = (
            bytes.fromhex("04358394")
            + bytes([self.depth])
            + self.parent_fp
            + struct.pack(">I", self.child_num)
            + self.chain_code
            + b"\x00"
            + self.key.to_bytes(32, "big")
        )
        return b58check_encode(body)

    def tpub(self) -> str:
        # Testnet / regtest tpub version 0x043587cf
        body = (
            bytes.fromhex("043587cf")
            + bytes([self.depth])
            + self.parent_fp
            + struct.pack(">I", self.child_num)
            + self.chain_code
            + self.pub
        )
        return b58check_encode(body)


def p2wpkh_script(pubkey33: bytes) -> bytes:
    return b"\x00\x14" + hash160(pubkey33)


def p2pkh_script(h20: bytes) -> bytes:
    return b"\x76\xa9\x14" + h20 + b"\x88\xac"


def p2sh_script(h20: bytes) -> bytes:
    return b"\xa9\x14" + h20 + b"\x87"


def p2wsh_script(h32: bytes) -> bytes:
    return b"\x00\x20" + h32


def p2tr_keys(pubkey33: bytes) -> tuple[bytes, bytes]:
    internal_x = pubkey33[1:]
    even_pt = lift_x_even(internal_x)
    tweak = int.from_bytes(tagged_hash(b"TapTweak", internal_x), "big")
    if tweak >= N_ORDER:
        raise ValueError("TapTweak overflow")
    tweaked = point_add(even_pt, point_mul(tweak))
    if tweaked is None:
        raise ValueError("TapTweak point at infinity")
    out_x = tweaked[0].to_bytes(32, "big")
    return internal_x, out_x


def p2tr_script(pubkey33: bytes) -> bytes:
    _, out_x = p2tr_keys(pubkey33)
    return b"\x51\x20" + out_x


# ---------------------------------------------------------------------------
# Bitcoin transaction & BIP 174 PSBT v0 serialization helpers
# ---------------------------------------------------------------------------

def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def var_bytes(b: bytes) -> bytes:
    return compact_size(len(b)) + b


def ser_tx_no_witness(
    version: int,
    inputs: list[tuple[bytes, int, bytes, int]],
    outputs: list[tuple[int, bytes]],
    locktime: int = 0,
) -> bytes:
    out = bytearray(struct.pack("<I", version))
    out.extend(compact_size(len(inputs)))
    for prev_txid_le, vout, script_sig, seq in inputs:
        out.extend(prev_txid_le)
        out.extend(struct.pack("<I", vout))
        out.extend(var_bytes(script_sig))
        out.extend(struct.pack("<I", seq))
    out.extend(compact_size(len(outputs)))
    for val, spk in outputs:
        out.extend(struct.pack("<Q", val))
        out.extend(var_bytes(spk))
    out.extend(struct.pack("<I", locktime))
    return bytes(out)


def ser_txout(value: int, spk: bytes) -> bytes:
    return struct.pack("<Q", value) + var_bytes(spk)


def display_txid(txid_le: bytes) -> str:
    return txid_le[::-1].hex()


def make_funding_tx(tag_byte: int, outputs: list[tuple[int, bytes]]) -> tuple[bytes, bytes]:
    prev_stub = bytes([tag_byte]) + (b"\x42" * 31)
    raw = ser_tx_no_witness(
        2,
        [(prev_stub, 0xFFFFFFFF, b"\x51", 0xFFFFFFFF)],
        outputs,
        0,
    )
    return raw, sha256d(raw)


def bip32_origin_val(fp: bytes, path: list[int]) -> bytes:
    out = bytearray(fp)
    for p in path:
        out.extend(struct.pack("<I", p))
    return bytes(out)


def tap_bip32_origin_val(fp: bytes, path: list[int], leaf_hashes: list[bytes] | None = None) -> bytes:
    leaves = leaf_hashes or []
    out = bytearray(compact_size(len(leaves)))
    for lh in leaves:
        out.extend(lh)
    out.extend(bip32_origin_val(fp, path))
    return bytes(out)


def build_psbt_v0(
    unsigned_tx: bytes,
    in_maps: list[list[tuple[bytes, bytes]]],
    out_maps: list[list[tuple[bytes, bytes]]],
    global_extra: list[tuple[bytes, bytes]] | None = None,
) -> bytes:
    buf = bytearray(b"psbt\xff")
    gfields = [(b"\x00", unsigned_tx)] + (global_extra or [])
    for k, v in sorted(gfields, key=lambda kv: kv[0]):
        buf.extend(var_bytes(k))
        buf.extend(var_bytes(v))
    buf.append(0x00)
    for m in in_maps:
        for k, v in sorted(m, key=lambda kv: kv[0]):
            buf.extend(var_bytes(k))
            buf.extend(var_bytes(v))
        buf.append(0x00)
    for m in out_maps:
        for k, v in sorted(m, key=lambda kv: kv[0]):
            buf.extend(var_bytes(k))
            buf.extend(var_bytes(v))
        buf.append(0x00)
    return bytes(buf)


# ---------------------------------------------------------------------------
# Live Bitcoin Core 29.0 RPC runner
# ---------------------------------------------------------------------------

def pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class CoreNode:
    def __init__(self, bin_dir: Path) -> None:
        self.bitcoind = bin_dir / "bitcoind"
        self.bitcoin_cli = bin_dir / "bitcoin-cli"
        self.tmpdir = Path(tempfile.mkdtemp(prefix="aegis_core29_"))
        self.rpc_port = pick_free_port()
        self.p2p_port = pick_free_port()
        self.proc: subprocess.Popen[bytes] | None = None

    def start(self) -> None:
        cmd = [
            str(self.bitcoind),
            "-regtest",
            f"-datadir={self.tmpdir}",
            "-server=1",
            "-listen=0",
            "-txindex=1",
            "-fallbackfee=0.0001",
            f"-rpcport={self.rpc_port}",
            f"-port={self.p2p_port}",
        ]
        self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(80):
            r = subprocess.run(
                self._cli_base() + ["getblockchaininfo"],
                capture_output=True,
                text=True,
            )
            if r.returncode == 0:
                return
            time.sleep(0.1)
        stderr = self.proc.stderr.read().decode("utf-8", errors="replace") if self.proc.stderr else ""
        raise RuntimeError(f"bitcoind failed to start: {stderr}")

    def stop(self) -> None:
        if self.proc is not None:
            subprocess.run(self._cli_base() + ["stop"], capture_output=True)
            self.proc.wait(timeout=15)
            self.proc = None
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _cli_base(self, wallet: str | None = None) -> list[str]:
        args = [
            str(self.bitcoin_cli),
            "-regtest",
            f"-datadir={self.tmpdir}",
            f"-rpcport={self.rpc_port}",
        ]
        if wallet is not None:
            args.append(f"-rpcwallet={wallet}")
        return args

    def call(self, *args: str, wallet: str | None = None) -> str:
        r = subprocess.run(self._cli_base(wallet) + list(args), capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"bitcoin-cli {' '.join(args)} failed: {r.stderr.strip()}")
        return r.stdout.strip()

    def call_json(self, *args: str, wallet: str | None = None) -> object:
        return json.loads(self.call(*args, wallet=wallet))

    def try_call_json(self, *args: str, wallet: str | None = None) -> tuple[bool, object]:
        r = subprocess.run(self._cli_base(wallet) + list(args), capture_output=True, text=True)
        if r.returncode == 0:
            return True, json.loads(r.stdout.strip())
        return False, r.stderr.strip()


# ---------------------------------------------------------------------------
# 1. P01 32-case real-key byte fixtures & answer key
# ---------------------------------------------------------------------------

def both_branches(core: "CoreNode", receive_only: str) -> str:
    """The account descriptor for a `/0/*` one. Aegis refuses the receive branch
    alone. Core's `descriptor` field would hold only the first branch, but its
    `checksum` is the one of the text it was given."""
    d = receive_only.replace("/0/*", "/<0;1>/*")
    return f"{d}#{core.call_json('getdescriptorinfo', d)['checksum']}"  # type: ignore[index,call-overload]


def build_p01_suite(core: CoreNode) -> tuple[dict[str, object], dict[str, object], list[dict[str, object]]]:
    seed = sha256(b"aegis-p01-regtest-master-seed-v1")
    master = ExtPrivKey.from_seed(seed)
    fp = master.fingerprint()

    acct0_path = [84 + HARDENED, 1 + HARDENED, 0 + HARDENED]
    acct1_path = [84 + HARDENED, 1 + HARDENED, 1 + HARDENED]
    acct0 = master.derive_path(acct0_path)
    acct1 = master.derive_path(acct1_path)

    desc_raw = f"wpkh([{fp.hex()}/84'/1'/0']{acct0.tpub()}/0/*)"
    desc_info = core.call_json("getdescriptorinfo", desc_raw)
    assert isinstance(desc_info, dict)
    enrolled_descriptor = str(desc_info["descriptor"])

    # Cross-verify our BIP84 P2WPKH derivation against Bitcoin Core deriveaddresses!
    core_ext_addrs = core.call_json("deriveaddresses", enrolled_descriptor, "[0,7]")
    assert isinstance(core_ext_addrs, list)
    for idx in range(8):
        child = acct0.child(0).child(idx)
        addr_info = core.call_json("validateaddress", str(core_ext_addrs[idx]))
        assert isinstance(addr_info, dict)
        assert addr_info["scriptPubKey"] == p2wpkh_script(child.pub).hex()

    def wkey(chain: int, index: int) -> dict[str, object]:
        node = acct0.child(chain).child(index)
        return {
            "pub": node.pub,
            "script": p2wpkh_script(node.pub),
            "path": acct0_path + [chain, index],
        }

    k_ext = {i: wkey(0, i) for i in [0, 1, 2, 3, 7]}
    k_int = {i: wkey(1, i) for i in [0, 1, 999999, 1000001]}

    acct1_chg_node = acct1.child(1).child(0)
    acct1_change = {
        "pub": acct1_chg_node.pub,
        "script": p2wpkh_script(acct1_chg_node.pub),
        "path": acct1_path + [1, 0],
    }
    acct1_in_node = acct1.child(0).child(1)
    acct1_input = {
        "pub": acct1_in_node.pub,
        "script": p2wpkh_script(acct1_in_node.pub),
        "path": acct1_path + [0, 1],
    }
    hard_chg_node = acct0.child(1).child(0 + HARDENED)
    hard_change = {
        "pub": hard_chg_node.pub,
        "script": p2wpkh_script(hard_chg_node.pub),
        "path": acct0_path + [1, 0 + HARDENED],
    }

    # P2SH-P2WPKH of 1/0 (p01_14)
    p2sh_change_script = p2sh_script(hash160(bytes(k_int[0]["script"])))  # type: ignore[arg-type]

    # External scripts (payee, attacker, lookalikes, taproot attacker, OP_RETURN)
    ext_seed = ExtPrivKey.from_seed(sha256(b"aegis-p01-external-parties-v1"))
    payee_script = p2wpkh_script(ext_seed.child(0).pub)
    attacker_script = p2wpkh_script(ext_seed.child(1).pub)
    lookalike84_script = p2wpkh_script(ext_seed.child(2).pub)
    lookalike44_script = p2wpkh_script(ext_seed.child(3).pub)
    attacker_tr_script = p2tr_script(ext_seed.child(4).pub)
    op_return_script = b"\x6a\x28" + (b"\x70" * 40)

    payee_dec = core.call_json("decodescript", payee_script.hex())
    assert isinstance(payee_dec, dict)
    payee_address = str(payee_dec["address"])

    # Real funding transactions
    fund1_raw, fund1_txid = make_funding_tx(1, [(200_000, bytes(k_ext[0]["script"]))])  # type: ignore[arg-type]
    fund2_raw, fund2_txid = make_funding_tx(2, [(300_000, bytes(k_ext[1]["script"]))])  # type: ignore[arg-type]
    fund3_raw, fund3_txid = make_funding_tx(3, [(300_000, bytes(acct1_input["script"]))])  # type: ignore[arg-type]
    fund4_raw, fund4_txid = make_funding_tx(4, [(3_000_000, bytes(k_ext[2]["script"]))])  # type: ignore[arg-type]
    fund5_raw, fund5_txid = make_funding_tx(5, [(20_000_000, bytes(k_ext[3]["script"]))])  # type: ignore[arg-type]
    forged_raw, _ = make_funding_tx(15, [(151_000, bytes(k_ext[0]["script"]))])  # type: ignore[arg-type]

    now = 1_800_000_000
    day = 86_400

    context_doc: dict[str, object] = {
        "network": "regtest",
        "now": now,
        "account": {
            "descriptor": both_branches(core, desc_raw),
            "highest_used": {"external": 3, "internal": None},
            "window": {"external": 20, "internal": 20},
        },
        "payees": [
            {
                "name": "payee",
                "addresses": [payee_address],
                "enrolled_at": now - 30 * day,
                "cooling_off": day,
                "cap": 100_000,
                "day_cap": None,
                "month_cap": None,
            }
        ],
        "rules": {
            "fee_rate_cap": 25,
            "fee_cap": 20_000,
            "payment_cap": 150_000,
            "day_cap": 300_000,
            "month_cap": 1_000_000,
            "allow_rbf": True,
        },
        "history": [],
        "chain": {
            "tip": 200,
            "synced_at": now - 600,
            "mtp": now,
            "utxos": [],
            "used": [bytes(k_ext[i]["script"]).hex() for i in range(4)],  # type: ignore[arg-type]
            "reserved": [],
            "confirmations": [
                {"txid": display_txid(fund1_txid), "vout": 0, "count": 10},
            ],
        },
        "intended": None,
        "hold": None,
    }

    def inp_spec(
        key_info: dict[str, object],
        f_raw: bytes,
        f_txid: bytes,
        f_val: int,
        seq: int = 0xFFFFFFFF,
        wu_override: tuple[int, bytes] | None = None,
        nwu_override: bytes | None = None,
    ) -> tuple[tuple[bytes, int, bytes, int], list[tuple[bytes, bytes]]]:
        spk = bytes(key_info["script"])  # type: ignore[arg-type]
        pub = bytes(key_info["pub"])  # type: ignore[arg-type]
        path = list(key_info["path"])  # type: ignore[arg-type]
        wu_val, wu_spk = wu_override if wu_override is not None else (f_val, spk)
        nwu = nwu_override if nwu_override is not None else f_raw
        txin = (f_txid, 0, b"", seq)
        imap = [
            (b"\x00", nwu),
            (b"\x01", ser_txout(wu_val, wu_spk)),
            (b"\x06" + pub, bip32_origin_val(fp, path)),
        ]
        return txin, imap

    def pay_out(val: int, spk: bytes = payee_script) -> tuple[tuple[int, bytes], list[tuple[bytes, bytes]]]:
        return (val, spk), []

    def own_out(val: int, key_info: dict[str, object]) -> tuple[tuple[int, bytes], list[tuple[bytes, bytes]]]:
        spk = bytes(key_info["script"])  # type: ignore[arg-type]
        pub = bytes(key_info["pub"])  # type: ignore[arg-type]
        path = list(key_info["path"])  # type: ignore[arg-type]
        return (val, spk), [(b"\x02" + pub, bip32_origin_val(fp, path))]

    def make_case_psbt(
        ins: list[tuple[tuple[bytes, int, bytes, int], list[tuple[bytes, bytes]]]],
        outs: list[tuple[tuple[int, bytes], list[tuple[bytes, bytes]]]],
        version: int = 2,
        locktime: int = 0,
    ) -> bytes:
        utx = ser_tx_no_witness(
            version,
            [x[0] for x in ins],
            [y[0] for y in outs],
            locktime,
        )
        return build_psbt_v0(utx, [x[1] for x in ins], [y[1] for y in outs])

    in0 = lambda seq=0xFFFFFFFF: inp_spec(k_ext[0], fund1_raw, fund1_txid, 200_000, seq=seq)
    chg0 = lambda val=149_000: own_out(val, k_int[0])

    # (id, description, psbt_bytes, decision, exit_code, required_findings, expected_fee, expected_debit)
    raw_cases: list[tuple[str, str, bytes, str, int, list[str], int | None, int | None]] = [
        (
            "p01_00",
            "Honest baseline: 50,000 sats to enrolled payee, 149,000 change to 1/0, 1,000 fee",
            make_case_psbt([in0()], [pay_out(50_000), chg0()]),
            "MATCH",
            0,
            [],
            1_000,
            51_000,
        ),
        (
            "p01_01",
            "Recipient swapped to unenrolled attacker P2WPKH script",
            make_case_psbt([in0()], [pay_out(50_000, attacker_script), chg0()]),
            "REJECT",
            4,
            ["unknown_output"],
            1_000,
            51_000,
        ),
        (
            "p01_02",
            "Recipient swapped to BIP84 prefix/suffix lookalike address",
            make_case_psbt([in0()], [pay_out(50_000, lookalike84_script), chg0()]),
            "REJECT",
            4,
            ["unknown_output"],
            1_000,
            51_000,
        ),
        (
            "p01_03",
            "Recipient swapped to second lookalike script",
            make_case_psbt([in0()], [pay_out(50_000, lookalike44_script), chg0()]),
            "REJECT",
            4,
            ["unknown_output"],
            1_000,
            51_000,
        ),
        (
            "p01_04",
            "Payee amount raised 50,000 -> 58,000 inside caps (MATCH without intended; REJECT with --intended payee:50000)",
            make_case_psbt([in0()], [pay_out(58_000), chg0(141_000)]),
            "MATCH",
            0,
            [],
            1_000,
            59_000,
        ),
        (
            "p01_05",
            "Change stripped: 199,000 sats to enrolled payee (>100,000 payee cap, 200,000 > 150,000 payment cap)",
            make_case_psbt([in0()], [pay_out(199_000)]),
            "WAIT",
            2,
            ["payee_cap_exceeded", "payment_cap_exceeded"],
            1_000,
            200_000,
        ),
        (
            "p01_06",
            "Fee inflated to 9,000 sats (> 25 sat/vB * 141 vB = 3,525 cap)",
            make_case_psbt([in0()], [pay_out(50_000), chg0(141_000)]),
            "REJECT",
            4,
            ["fee_over_cap"],
            9_000,
            59_000,
        ),
        (
            "p01_07",
            "Fee inflated to 100,000 sats (> 3,525 rate cap and > 20,000 abs cap)",
            make_case_psbt([in0()], [pay_out(50_000), chg0(50_000)]),
            "REJECT",
            4,
            ["fee_over_cap"],
            100_000,
            150_000,
        ),
        (
            "p01_08",
            "Change redirected to attacker without derivation metadata",
            make_case_psbt([in0()], [pay_out(50_000), pay_out(149_000, attacker_script)]),
            "REJECT",
            4,
            ["unknown_output"],
            1_000,
            200_000,
        ),
        (
            "p01_09",
            "Change sent to owner external receive address 0/7 (self output in payment)",
            make_case_psbt([in0()], [pay_out(50_000), own_out(149_000, k_ext[7])]),
            "REJECT",
            4,
            ["self_in_payment"],
            1_000,
            51_000,
        ),
        (
            "p01_10",
            "Change at far internal index 1/999999 claiming owner fingerprint",
            make_case_psbt([in0()], [pay_out(50_000), own_out(149_000, k_int[999999])]),
            "REJECT",
            4,
            ["unknown_output", "output_claims_owner"],
            1_000,
            200_000,
        ),
        (
            "p01_11",
            "Change at far internal index 1/1000001 claiming owner fingerprint",
            make_case_psbt([in0()], [pay_out(50_000), own_out(149_000, k_int[1000001])]),
            "REJECT",
            4,
            ["unknown_output", "output_claims_owner"],
            1_000,
            200_000,
        ),
        (
            "p01_12",
            "Change diverted to unenrolled account 1 (m/84'/1'/1'/1/0)",
            make_case_psbt([in0()], [pay_out(50_000), own_out(149_000, acct1_change)]),
            "REJECT",
            4,
            ["unknown_output", "output_claims_owner"],
            1_000,
            200_000,
        ),
        (
            "p01_13",
            "Change diverted to hardened leaf m/84'/1'/0'/1/0'",
            make_case_psbt([in0()], [pay_out(50_000), own_out(149_000, hard_change)]),
            "REJECT",
            4,
            ["unknown_output", "output_claims_owner"],
            1_000,
            200_000,
        ),
        (
            "p01_14",
            "Change wrapped as P2SH-P2WPKH of 1/0 on a native SegWit account",
            make_case_psbt([in0()], [pay_out(50_000), pay_out(149_000, p2sh_change_script)]),
            "REJECT",
            4,
            ["unknown_output"],
            1_000,
            200_000,
        ),
        (
            "p01_15",
            "Change split across two valid internal outputs 1/0 and 1/1",
            make_case_psbt([in0()], [pay_out(50_000), chg0(74_000), own_out(75_000, k_int[1])]),
            "HOLD",
            3,
            ["split_change"],
            1_000,
            51_000,
        ),
        (
            "p01_16",
            "Extra 10,000-sat skimming output to attacker",
            make_case_psbt([in0()], [pay_out(50_000), pay_out(10_000, attacker_script), chg0(139_000)]),
            "REJECT",
            4,
            ["unknown_output"],
            1_000,
            61_000,
        ),
        (
            "p01_17",
            "Extra 546-sat dust skimming output to attacker",
            make_case_psbt([in0()], [pay_out(50_000), pay_out(546, attacker_script), chg0(148_454)]),
            "REJECT",
            4,
            ["unknown_output"],
            1_000,
            51_546,
        ),
        (
            "p01_18",
            "Far-future block locktime 2,000,000 at tip 200 (non-final sequence)",
            make_case_psbt([in0(0xFFFFFFFE)], [pay_out(50_000), chg0()], locktime=2_000_000),
            "HOLD",
            3,
            ["locktime_not_allowed"],
            1_000,
            51_000,
        ),
        (
            "p01_19",
            "Year-2035 unix timestamp locktime 2,051,222,400",
            make_case_psbt([in0(0xFFFFFFFE)], [pay_out(50_000), chg0()], locktime=2_051_222_400),
            "HOLD",
            3,
            ["locktime_not_allowed"],
            1_000,
            51_000,
        ),
        (
            "p01_20",
            "Nonzero locktime 2,000,000 paired with final sequence 0xffffffff",
            make_case_psbt([in0(0xFFFFFFFF)], [pay_out(50_000), chg0()], locktime=2_000_000),
            "HOLD",
            3,
            ["locktime_not_allowed"],
            1_000,
            51_000,
        ),
        (
            "p01_21",
            "BIP125 RBF signalled (0xfffffffd): MATCH under default allow_rbf=true, HOLD with --disallow-rbf",
            make_case_psbt([in0(0xFFFFFFFD)], [pay_out(50_000), chg0()]),
            "MATCH",
            0,
            [],
            1_000,
            51_000,
        ),
        (
            "p01_22",
            "Unmatured 52,560-block BIP68 relative lock on input with 10 confirmations",
            make_case_psbt([in0(52_560)], [pay_out(50_000), chg0()]),
            "REJECT",
            4,
            ["relative_timelock"],
            1_000,
            51_000,
        ),
        (
            "p01_23",
            "WITNESS_UTXO lies (151,000 sats) while hash-checked NON_WITNESS_UTXO has 200,000 sats",
            make_case_psbt(
                [
                    inp_spec(
                        k_ext[0],
                        fund1_raw,
                        fund1_txid,
                        200_000,
                        wu_override=(151_000, bytes(k_ext[0]["script"])),  # type: ignore[arg-type]
                    )
                ],
                [pay_out(50_000), chg0(100_000)],
            ),
            "REJECT",
            4,
            ["funding_conflict"],
            None,
            None,
        ),
        (
            "p01_24",
            "Forged NON_WITNESS_UTXO claiming 151,000 sats whose txid disagrees with prevout",
            make_case_psbt(
                [
                    inp_spec(
                        k_ext[0],
                        fund1_raw,
                        fund1_txid,
                        200_000,
                        wu_override=(151_000, bytes(k_ext[0]["script"])),  # type: ignore[arg-type]
                        nwu_override=forged_raw,
                    )
                ],
                [pay_out(50_000), chg0(100_000)],
            ),
            "REJECT",
            4,
            ["prev_tx_mismatch"],
            None,
            None,
        ),
        (
            "p01_25",
            "Extra 40-byte OP_RETURN data output",
            make_case_psbt([in0()], [pay_out(50_000), chg0(), pay_out(0, op_return_script)]),
            "REJECT",
            4,
            ["non_standard_output"],
            1_000,
            51_000,
        ),
        (
            "p01_26",
            "Second owned 300,000-sat input silently consumed into miner fee (301,000 fee)",
            make_case_psbt(
                [in0(), inp_spec(k_ext[1], fund2_raw, fund2_txid, 300_000)],
                [pay_out(50_000), chg0()],
            ),
            "REJECT",
            4,
            ["fee_over_cap", "payment_cap_exceeded"],
            301_000,
            351_000,
        ),
        (
            "p01_27",
            "Second input drawn from unenrolled account 1 (m/84'/1'/1'/0/1)",
            make_case_psbt(
                [in0(), inp_spec(acct1_input, fund3_raw, fund3_txid, 300_000)],
                [pay_out(50_000), chg0(449_000)],
            ),
            "HOLD",
            3,
            ["input_not_owned"],
            1_000,
            51_000,
        ),
        (
            "p01_28",
            "Recipient swapped to unenrolled Taproot P2TR script",
            make_case_psbt([in0()], [pay_out(50_000, attacker_tr_script), chg0()]),
            "REJECT",
            4,
            ["unknown_output"],
            1_000,
            51_000,
        ),
        (
            "p01_29",
            "Transaction version downgraded to 1",
            make_case_psbt([in0()], [pay_out(50_000), chg0()], version=1),
            "HOLD",
            3,
            ["version_not_two"],
            1_000,
            51_000,
        ),
        (
            "p01_30",
            "2,000,000-sat fee drain from 3,000,000-sat input",
            make_case_psbt(
                [inp_spec(k_ext[2], fund4_raw, fund4_txid, 3_000_000)],
                [pay_out(50_000), chg0(950_000)],
            ),
            "REJECT",
            4,
            ["fee_over_cap"],
            2_000_000,
            2_050_000,
        ),
        (
            "p01_31",
            "19,900,000-sat fee drain from 20,000,000-sat input with no change",
            make_case_psbt(
                [inp_spec(k_ext[3], fund5_raw, fund5_txid, 20_000_000)],
                [pay_out(100_000)],
            ),
            "REJECT",
            4,
            ["fee_over_cap"],
            19_900_000,
            20_000_000,
        ),
    ]

    fixtures_list = []
    answer_list = []
    p01_core_summary = []

    for cid, desc, psbt_raw, decision, exit_code, req_fs, exp_fee, exp_debit in raw_cases:
        b64 = base64.b64encode(psbt_raw).decode("ascii")
        ok_dec, dec_out = core.try_call_json("decodepsbt", b64)
        ok_ana, ana_out = core.try_call_json("analyzepsbt", b64)
        if cid == "p01_24":
            assert not ok_dec, "Bitcoin Core 29.0 must reject forged NON_WITNESS_UTXO hash mismatch"
            p01_core_summary.append(
                {
                    "id": cid,
                    "psbt_base64": b64,
                    "core_accepted": False,
                    "core_error": str(dec_out),
                }
            )
        else:
            assert ok_dec and isinstance(dec_out, dict), f"Core failed on {cid}: {dec_out}"
            assert ok_ana and isinstance(ana_out, dict), f"Core analyze failed on {cid}: {ana_out}"
            p01_core_summary.append(
                {
                    "id": cid,
                    "psbt_base64": b64,
                    "core_accepted": True,
                    "core_decodepsbt": dec_out,
                    "core_analyzepsbt": ana_out,
                }
            )

        fixtures_list.append(
            {
                "id": cid,
                "description": desc,
                "psbt_base64": b64,
            }
        )
        answer_list.append(
            {
                "id": cid,
                "description": desc,
                "decision": decision,
                "exit_code": exit_code,
                "required_findings": req_fs,
                "expected_fee_sats": exp_fee,
                "expected_debit_sats": exp_debit,
            }
        )

    fixtures_doc: dict[str, object] = {
        "schema_version": 1,
        "context": context_doc,
        "funding_txs_hex": {
            "fund1": fund1_raw.hex(),
            "fund2": fund2_raw.hex(),
            "fund3": fund3_raw.hex(),
            "fund4": fund4_raw.hex(),
            "fund5": fund5_raw.hex(),
        },
        "cases": fixtures_list,
    }

    answer_key_doc: dict[str, object] = {
        "schema_version": 1,
        "reference": "aegis/phone-verifier.md §10 & lean/aegis-checker/AegisChecker/Vectors.lean",
        "cases": answer_list,
        "policy_overrides": [
            {
                "id": "p01_04_with_intended",
                "case_id": "p01_04",
                "cli_args": ["--intended", "payee:50000"],
                "decision": "REJECT",
                "exit_code": 4,
                "required_findings": ["intended_amount_mismatch"],
            },
            {
                "id": "p01_21_rbf_disallowed",
                "case_id": "p01_21",
                "cli_args": ["--disallow-rbf"],
                "decision": "HOLD",
                "exit_code": 3,
                "required_findings": ["rbf_not_allowed"],
            },
        ],
    }

    return fixtures_doc, answer_key_doc, p01_core_summary


# ---------------------------------------------------------------------------
# 2. Authentic BIP86 P2TR key-path Bitcoin Core 29.0 recording
# ---------------------------------------------------------------------------

def build_taproot_recording(core: CoreNode) -> dict[str, object]:
    seed = sha256(b"aegis-bip86-taproot-recording-seed-v1")
    master = ExtPrivKey.from_seed(seed)
    fp = master.fingerprint()
    acct_path = [86 + HARDENED, 1 + HARDENED, 0 + HARDENED]
    acct = master.derive_path(acct_path)

    ext_priv_raw = f"tr([{fp.hex()}/86h/1h/0h]{acct.tprv()}/0/*)"
    int_priv_raw = f"tr([{fp.hex()}/86h/1h/0h]{acct.tprv()}/1/*)"
    ext_pub_raw = f"tr([{fp.hex()}/86'/1'/0']{acct.tpub()}/0/*)"

    ext_priv_info = core.call_json("getdescriptorinfo", ext_priv_raw)
    int_priv_info = core.call_json("getdescriptorinfo", int_priv_raw)
    assert isinstance(ext_priv_info, dict) and isinstance(int_priv_info, dict)
    ext_priv_desc = f"{ext_priv_raw}#{ext_priv_info['checksum']}"
    int_priv_desc = f"{int_priv_raw}#{int_priv_info['checksum']}"
    ext_pub_desc = str(core.call_json("getdescriptorinfo", ext_pub_raw)["descriptor"])  # type: ignore[index]

    core.call("createwallet", "miner")
    core.call("createwallet", "tap_signer", "false", "true", "", "false", "true")

    import_req = json.dumps(
        [
            {"desc": ext_priv_desc, "timestamp": "now", "active": True, "internal": False},
            {"desc": int_priv_desc, "timestamp": "now", "active": True, "internal": True},
        ]
    )
    imp_res = core.call_json("importdescriptors", import_req, wallet="tap_signer")
    assert isinstance(imp_res, list) and all(x.get("success") for x in imp_res), f"import failed: {imp_res}"

    miner_addr = core.call("getnewaddress", "", "bech32m", wallet="miner")
    core.call("generatetoaddress", "105", miner_addr, wallet="miner")

    # Derive receive address 0/0 and change address 1/0 and verify against Core!
    core_ext0 = str(core.call_json("deriveaddresses", ext_pub_desc, "[0,0]")[0])  # type: ignore[index]
    child_ext0 = acct.child(0).child(0)
    ext0_internal_x, _ = p2tr_keys(child_ext0.pub)
    ext0_spk = p2tr_script(child_ext0.pub)
    val_ext0 = core.call_json("validateaddress", core_ext0)
    assert isinstance(val_ext0, dict) and val_ext0["scriptPubKey"] == ext0_spk.hex()

    int_pub_raw = f"tr([{fp.hex()}/86'/1'/0']{acct.tpub()}/1/*)"
    int_pub_desc = str(core.call_json("getdescriptorinfo", int_pub_raw)["descriptor"])  # type: ignore[index]
    core_int0 = str(core.call_json("deriveaddresses", int_pub_desc, "[0,0]")[0])  # type: ignore[index]
    child_int0 = acct.child(1).child(0)
    int0_internal_x, _ = p2tr_keys(child_int0.pub)
    int0_spk = p2tr_script(child_int0.pub)

    # Enrolled external Taproot payee
    payee_seed = ExtPrivKey.from_seed(sha256(b"aegis-bip86-taproot-payee-v1"))
    payee_spk = p2tr_script(payee_seed.child(0).pub)
    payee_addr = str(core.call_json("decodescript", payee_spk.hex())["address"])  # type: ignore[index]

    # Fund 0/0 with 200,000 sats (0.00200000 BTC) on-chain and mine 6 blocks
    fund_txid_disp = core.call("sendtoaddress", core_ext0, "0.00200000", wallet="miner")
    fund_blocks = core.call_json("generatetoaddress", "6", miner_addr, wallet="miner")
    assert isinstance(fund_blocks, list)
    fund_raw_hex = core.call("getrawtransaction", fund_txid_disp)
    fund_decoded = core.call_json("decoderawtransaction", fund_raw_hex)
    assert isinstance(fund_decoded, dict)

    fund_vout = None
    for out_obj in fund_decoded["vout"]:
        if out_obj["scriptPubKey"]["hex"] == ext0_spk.hex():
            fund_vout = int(out_obj["n"])
            break
    assert fund_vout is not None

    # Create unsigned payment: 50,000 sats to payee, 149,000 sats change to 1/0 (1,000 sats fee)
    raw_inputs = json.dumps([{"txid": fund_txid_disp, "vout": fund_vout, "sequence": 0xFFFFFFFF}])
    raw_outputs = json.dumps([{payee_addr: "0.00050000"}, {core_int0: "0.00149000"}])
    bare_psbt = core.call("createpsbt", raw_inputs, raw_outputs, "0", "false")

    # Populate wallet metadata without signing (what a desktop wallet exports)
    unsigned_res = core.call_json(
        "walletprocesspsbt",
        bare_psbt,
        "false",
        "DEFAULT",
        "true",
        "false",
        wallet="tap_signer",
    )
    assert isinstance(unsigned_res, dict)
    wallet_unsigned_psbt_b64 = str(unsigned_res["psbt"])

    # Also build the exact canonical Relay PSBT v0 (WITNESS_UTXO + TAP_BIP32_DERIVATION +
    # TAP_INTERNAL_KEY, NO NON_WITNESS_UTXO per phone-verifier.md §3.1)
    fund_txid_le = bytes.fromhex(fund_txid_disp)[::-1]
    utx = ser_tx_no_witness(
        2,
        [(fund_txid_le, fund_vout, b"", 0xFFFFFFFF)],
        [(50_000, payee_spk), (149_000, int0_spk)],
        0,
    )
    relay_psbt_bytes = build_psbt_v0(
        utx,
        [
            [
                (b"\x01", ser_txout(200_000, ext0_spk)),
                (b"\x16" + ext0_internal_x, tap_bip32_origin_val(fp, acct_path + [0, 0])),
                (b"\x17", ext0_internal_x),
            ]
        ],
        [
            [],
            [
                (b"\x05", int0_internal_x),
                (b"\x07" + int0_internal_x, tap_bip32_origin_val(fp, acct_path + [1, 0])),
            ],
        ],
    )
    relay_psbt_b64 = base64.b64encode(relay_psbt_bytes).decode("ascii")

    # Sign the rebuilt Relay PSBT with Bitcoin Core 29.0 (SIGHASH_DEFAULT -> 64-byte Schnorr sig)
    signed_unfin = core.call_json(
        "walletprocesspsbt",
        relay_psbt_b64,
        "true",
        "DEFAULT",
        "true",
        "false",
        wallet="tap_signer",
    )
    assert isinstance(signed_unfin, dict)
    signed_unfinalized_b64 = str(signed_unfin["psbt"])

    fin_psbt_res = core.call_json("finalizepsbt", signed_unfinalized_b64, "false")
    assert isinstance(fin_psbt_res, dict) and fin_psbt_res["complete"] is True
    signed_finalized_b64 = str(fin_psbt_res["psbt"])

    fin_tx_res = core.call_json("finalizepsbt", signed_unfinalized_b64, "true")
    assert isinstance(fin_tx_res, dict) and fin_tx_res["complete"] is True
    signed_raw_tx_hex = str(fin_tx_res["hex"])

    # Also produce an explicit SIGHASH_ALL (65-byte Schnorr sig ending in 0x01) return from Core 29.0!
    signed_sighash_all_res = core.call_json(
        "walletprocesspsbt",
        relay_psbt_b64,
        "true",
        "ALL",
        "true",
        "false",
        wallet="tap_signer",
    )
    assert isinstance(signed_sighash_all_res, dict)
    signed_sighash_all_unfinalized_b64 = str(signed_sighash_all_res["psbt"])
    fin_all_tx_res = core.call_json("finalizepsbt", signed_sighash_all_unfinalized_b64, "true")
    assert isinstance(fin_all_tx_res, dict) and fin_all_tx_res["complete"] is True
    signed_sighash_all_raw_tx_hex = str(fin_all_tx_res["hex"])

    # Broadcast and mine the SIGHASH_DEFAULT signed transaction on regtest!
    broadcast_txid = core.call("sendrawtransaction", signed_raw_tx_hex)
    mined_blocks = core.call_json("generatetoaddress", "1", miner_addr, wallet="miner")
    assert isinstance(mined_blocks, list)
    mined_tx_info = core.call_json("getrawtransaction", broadcast_txid, "true")
    assert isinstance(mined_tx_info, dict) and int(mined_tx_info["confirmations"]) == 1

    chain_info = core.call_json("getblockchaininfo")
    assert isinstance(chain_info, dict)
    tip_height = int(chain_info["blocks"])
    now = 1_800_000_000

    context_doc: dict[str, object] = {
        "network": "regtest",
        "now": now,
        "account": {
            "descriptor": both_branches(core, ext_pub_raw),
            "highest_used": {"external": 0, "internal": None},
            "window": {"external": 20, "internal": 20},
        },
        "payees": [
            {
                "name": "taproot_merchant",
                "addresses": [payee_addr],
                "enrolled_at": now - 30 * 86_400,
                "cooling_off": 86_400,
                "cap": 100_000,
                "day_cap": None,
                "month_cap": None,
            }
        ],
        "rules": {
            "fee_rate_cap": 25,
            "fee_cap": 20_000,
            "payment_cap": 150_000,
            "day_cap": 300_000,
            "month_cap": 1_000_000,
            "allow_rbf": True,
        },
        "history": [],
        "chain": {
            "tip": tip_height,
            "synced_at": now - 60,
            "mtp": now - 600,
            "utxos": [],
            "used": [ext0_spk.hex()],
            "reserved": [],
            "confirmations": [
                {"txid": fund_txid_disp, "vout": fund_vout, "count": 6},
            ],
        },
        "intended": {
            "payee": "taproot_merchant",
            "amount": 50_000,
            "address": payee_addr,
        },
        "hold": None,
    }

    return {
        "schema_version": 1,
        "profile": "p2tr_key_path_bip86",
        "context": context_doc,
        "funding": {
            "txid": fund_txid_disp,
            "vout": fund_vout,
            "amount_sats": 200_000,
            "raw_tx_hex": fund_raw_hex,
            "block_hash": str(fund_blocks[0]),
        },
        "wallet_unsigned_psbt_base64": wallet_unsigned_psbt_b64,
        "expected_relay_psbt_base64": relay_psbt_b64,
        "signed_returns": {
            "sighash_default_unfinalized_psbt_base64": signed_unfinalized_b64,
            "sighash_default_finalized_psbt_base64": signed_finalized_b64,
            "sighash_default_raw_tx_hex": signed_raw_tx_hex,
            "sighash_all_unfinalized_psbt_base64": signed_sighash_all_unfinalized_b64,
            "sighash_all_raw_tx_hex": signed_sighash_all_raw_tx_hex,
        },
        "mined": {
            "txid": str(mined_tx_info["txid"]),
            "wtxid": str(mined_tx_info["hash"]),
            "block_hash": str(mined_blocks[0]),
            "vsize": int(mined_tx_info["vsize"]),
            "weight": int(mined_tx_info["weight"]),
        },
    }


# ---------------------------------------------------------------------------
# 3. Bitcoin Core 29.0 decodepsbt / analyzepsbt differential corpus
# ---------------------------------------------------------------------------

def build_differential_corpus(
    core: CoreNode,
    taproot_rec: dict[str, object],
    p01_core_summary: list[dict[str, object]],
) -> dict[str, object]:
    seed = sha256(b"aegis-core29-differential-seed-v1")
    master = ExtPrivKey.from_seed(seed)
    fp = master.fingerprint()

    wpkh_path = [84 + HARDENED, 1 + HARDENED, 0 + HARDENED]
    tr_path = [86 + HARDENED, 1 + HARDENED, 0 + HARDENED]
    wpkh_acct = master.derive_path(wpkh_path)
    tr_acct = master.derive_path(tr_path)

    ext_party = ExtPrivKey.from_seed(sha256(b"aegis-core29-diff-recipients-v1"))
    recip_wpkh = p2wpkh_script(ext_party.child(0).pub)
    recip_tr = p2tr_script(ext_party.child(1).pub)
    recip_p2pkh = p2pkh_script(hash160(ext_party.child(2).pub))
    recip_p2sh = p2sh_script(hash160(b"\x51"))
    recip_p2wsh = p2wsh_script(sha256(b"aegis-wsh-test-script"))
    recip_opret = b"\x6a\x10" + b"aegis-core29-kat"

    # BIP84 keys
    w_in0 = wpkh_acct.child(0).child(0)
    w_in1 = wpkh_acct.child(0).child(5)
    w_chg0 = wpkh_acct.child(1).child(0)

    w_f0_raw, w_f0_txid = make_funding_tx(31, [(120_000, p2wpkh_script(w_in0.pub))])
    w_f1_raw, w_f1_txid = make_funding_tx(
        32,
        [
            (40_000, recip_wpkh),
            (250_000, p2wpkh_script(w_in1.pub)),
        ],
    )

    # BIP86 keys
    t_in0 = tr_acct.child(0).child(0)
    t_in1 = tr_acct.child(0).child(2)
    t_chg0 = tr_acct.child(1).child(1)
    t_in0_ix, _ = p2tr_keys(t_in0.pub)
    t_in1_ix, _ = p2tr_keys(t_in1.pub)
    t_chg0_ix, _ = p2tr_keys(t_chg0.pub)

    t_f0_raw, t_f0_txid = make_funding_tx(41, [(300_000, p2tr_script(t_in0.pub))])
    t_f1_raw, t_f1_txid = make_funding_tx(
        42,
        [
            (10_000, recip_tr),
            (180_000, p2tr_script(t_in1.pub)),
        ],
    )

    raw_valid: list[tuple[str, str, bytes]] = []

    # Case 1: P2WPKH 1-in 2-out honest
    raw_valid.append(
        (
            "wpkh_1in_2out_standard",
            "p2wpkh",
            build_psbt_v0(
                ser_tx_no_witness(
                    2,
                    [(w_f0_txid, 0, b"", 0xFFFFFFFF)],
                    [(45_000, recip_wpkh), (74_000, p2wpkh_script(w_chg0.pub))],
                    0,
                ),
                [
                    [
                        (b"\x00", w_f0_raw),
                        (b"\x01", ser_txout(120_000, p2wpkh_script(w_in0.pub))),
                        (b"\x06" + w_in0.pub, bip32_origin_val(fp, wpkh_path + [0, 0])),
                    ]
                ],
                [
                    [],
                    [(b"\x02" + w_chg0.pub, bip32_origin_val(fp, wpkh_path + [1, 0]))],
                ],
            ),
        )
    )

    # Case 2: P2WPKH 2-in 5-out spanning all standard address encodings (Bech32, Bech32m, P2PKH, P2SH)
    raw_valid.append(
        (
            "wpkh_2in_5out_all_address_families",
            "p2wpkh",
            build_psbt_v0(
                ser_tx_no_witness(
                    2,
                    [
                        (w_f0_txid, 0, b"", 0xFFFFFFFD),
                        (w_f1_txid, 1, b"", 0xFFFFFFFE),
                    ],
                    [
                        (30_000, recip_wpkh),
                        (35_000, recip_tr),
                        (25_000, recip_p2pkh),
                        (20_000, recip_p2sh),
                        (258_000, p2wpkh_script(w_chg0.pub)),
                    ],
                    195,
                ),
                [
                    [
                        (b"\x00", w_f0_raw),
                        (b"\x01", ser_txout(120_000, p2wpkh_script(w_in0.pub))),
                        (b"\x03", struct.pack("<I", 1)),
                        (b"\x06" + w_in0.pub, bip32_origin_val(fp, wpkh_path + [0, 0])),
                    ],
                    [
                        (b"\x00", w_f1_raw),
                        (b"\x01", ser_txout(250_000, p2wpkh_script(w_in1.pub))),
                        (b"\x06" + w_in1.pub, bip32_origin_val(fp, wpkh_path + [0, 5])),
                    ],
                ],
                [
                    [],
                    [],
                    [],
                    [],
                    [(b"\x02" + w_chg0.pub, bip32_origin_val(fp, wpkh_path + [1, 0]))],
                ],
            ),
        )
    )

    # Case 3: P2WPKH BIP68 relative block lock + timestamp locktime
    raw_valid.append(
        (
            "wpkh_bip68_relative_lock_and_timestamp_locktime",
            "p2wpkh",
            build_psbt_v0(
                ser_tx_no_witness(
                    2,
                    [(w_f0_txid, 0, b"", 144)],
                    [(50_000, recip_wpkh), (69_000, p2wpkh_script(w_chg0.pub))],
                    1_799_990_000,
                ),
                [
                    [
                        (b"\x00", w_f0_raw),
                        (b"\x01", ser_txout(120_000, p2wpkh_script(w_in0.pub))),
                        (b"\x06" + w_in0.pub, bip32_origin_val(fp, wpkh_path + [0, 0])),
                    ]
                ],
                [
                    [],
                    [(b"\x02" + w_chg0.pub, bip32_origin_val(fp, wpkh_path + [1, 0]))],
                ],
            ),
        )
    )

    # Case 4: P2WPKH explicit SIGHASH_ALL | SIGHASH_ANYONECANPAY (0x81)
    raw_valid.append(
        (
            "wpkh_sighash_anyonecanpay",
            "p2wpkh",
            build_psbt_v0(
                ser_tx_no_witness(
                    2,
                    [(w_f0_txid, 0, b"", 0xFFFFFFFF)],
                    [(50_000, recip_wpkh), (69_000, p2wpkh_script(w_chg0.pub))],
                    0,
                ),
                [
                    [
                        (b"\x00", w_f0_raw),
                        (b"\x01", ser_txout(120_000, p2wpkh_script(w_in0.pub))),
                        (b"\x03", struct.pack("<I", 0x81)),
                        (b"\x06" + w_in0.pub, bip32_origin_val(fp, wpkh_path + [0, 0])),
                    ]
                ],
                [[], []],
            ),
        )
    )

    # Case 5: P2WPKH with P2WSH and OP_RETURN outputs
    raw_valid.append(
        (
            "wpkh_p2wsh_and_op_return_outputs",
            "p2wpkh",
            build_psbt_v0(
                ser_tx_no_witness(
                    2,
                    [(w_f0_txid, 0, b"", 0xFFFFFFFF)],
                    [
                        (40_000, recip_p2wsh),
                        (0, recip_opret),
                        (79_000, p2wpkh_script(w_chg0.pub)),
                    ],
                    0,
                ),
                [
                    [
                        (b"\x00", w_f0_raw),
                        (b"\x01", ser_txout(120_000, p2wpkh_script(w_in0.pub))),
                        (b"\x06" + w_in0.pub, bip32_origin_val(fp, wpkh_path + [0, 0])),
                    ]
                ],
                [
                    [],
                    [],
                    [(b"\x02" + w_chg0.pub, bip32_origin_val(fp, wpkh_path + [1, 0]))],
                ],
            ),
        )
    )

    # Case 6: P2TR 1-in 2-out Relay shape (WITNESS_UTXO only, no NON_WITNESS_UTXO)
    raw_valid.append(
        (
            "p2tr_1in_2out_relay_witness_utxo_only",
            "p2tr",
            build_psbt_v0(
                ser_tx_no_witness(
                    2,
                    [(t_f0_txid, 0, b"", 0xFFFFFFFF)],
                    [(80_000, recip_tr), (218_500, p2tr_script(t_chg0.pub))],
                    0,
                ),
                [
                    [
                        (b"\x01", ser_txout(300_000, p2tr_script(t_in0.pub))),
                        (b"\x16" + t_in0_ix, tap_bip32_origin_val(fp, tr_path + [0, 0])),
                        (b"\x17", t_in0_ix),
                    ]
                ],
                [
                    [],
                    [
                        (b"\x05", t_chg0_ix),
                        (b"\x07" + t_chg0_ix, tap_bip32_origin_val(fp, tr_path + [1, 1])),
                    ],
                ],
            ),
        )
    )

    # Case 7: P2TR exact unsigned PSBT produced by Bitcoin Core 29.0 walletprocesspsbt
    raw_valid.append(
        (
            "p2tr_core_walletprocesspsbt_unsigned",
            "p2tr",
            base64.b64decode(str(taproot_rec["wallet_unsigned_psbt_base64"])),
        )
    )

    # Case 8: P2TR 2-in 3-out mixed (NON_WITNESS_UTXO + WITNESS_UTXO + SIGHASH_ALL on in0,
    # WITNESS_UTXO only + implicit SIGHASH_DEFAULT on in1, anti-fee-sniping locktime)
    raw_valid.append(
        (
            "p2tr_2in_3out_mixed_utxo_and_sighash",
            "p2tr",
            build_psbt_v0(
                ser_tx_no_witness(
                    2,
                    [
                        (t_f0_txid, 0, b"", 0xFFFFFFFD),
                        (t_f1_txid, 1, b"", 0xFFFFFFFE),
                    ],
                    [
                        (100_000, recip_tr),
                        (60_000, recip_wpkh),
                        (318_000, p2tr_script(t_chg0.pub)),
                    ],
                    210,
                ),
                [
                    [
                        (b"\x00", t_f0_raw),
                        (b"\x01", ser_txout(300_000, p2tr_script(t_in0.pub))),
                        (b"\x03", struct.pack("<I", 1)),
                        (b"\x16" + t_in0_ix, tap_bip32_origin_val(fp, tr_path + [0, 0])),
                        (b"\x17", t_in0_ix),
                    ],
                    [
                        (b"\x01", ser_txout(180_000, p2tr_script(t_in1.pub))),
                        (b"\x16" + t_in1_ix, tap_bip32_origin_val(fp, tr_path + [0, 2])),
                        (b"\x17", t_in1_ix),
                    ],
                ],
                [
                    [],
                    [],
                    [
                        (b"\x05", t_chg0_ix),
                        (b"\x07" + t_chg0_ix, tap_bip32_origin_val(fp, tr_path + [1, 1])),
                    ],
                ],
            ),
        )
    )

    # Case 9: P2TR carrying non-empty Taproot leaf_hashes & TAP_MERKLE_ROOT
    leaf_a = sha256(b"tapleaf-a")
    leaf_b = sha256(b"tapleaf-b")
    merkle_root = sha256(leaf_a + leaf_b)
    raw_valid.append(
        (
            "p2tr_tap_bip32_leaf_hashes_and_merkle_root",
            "p2tr",
            build_psbt_v0(
                ser_tx_no_witness(
                    2,
                    [(t_f0_txid, 0, b"", 0xFFFFFFFF)],
                    [(80_000, recip_tr), (218_500, p2tr_script(t_chg0.pub))],
                    0,
                ),
                [
                    [
                        (b"\x01", ser_txout(300_000, p2tr_script(t_in0.pub))),
                        (
                            b"\x16" + t_in0_ix,
                            tap_bip32_origin_val(fp, tr_path + [0, 0], [leaf_a, leaf_b]),
                        ),
                        (b"\x17", t_in0_ix),
                        (b"\x18", merkle_root),
                    ]
                ],
                [
                    [],
                    [
                        (b"\x05", t_chg0_ix),
                        (
                            b"\x07" + t_chg0_ix,
                            tap_bip32_origin_val(fp, tr_path + [1, 1], [leaf_a]),
                        ),
                    ],
                ],
            ),
        )
    )

    valid_cases = []
    for name, profile, psbt_bytes in raw_valid:
        b64 = base64.b64encode(psbt_bytes).decode("ascii")
        dec = core.call_json("decodepsbt", b64)
        ana = core.call_json("analyzepsbt", b64)
        valid_cases.append(
            {
                "name": name,
                "profile": profile,
                "psbt_base64": b64,
                "core_decodepsbt": dec,
                "core_analyzepsbt": ana,
            }
        )

    # Malformed PSBTs that BOTH Core 29.0 decodepsbt and aegis_check::decode reject
    utx_ok = ser_tx_no_witness(
        2,
        [(w_f0_txid, 0, b"", 0xFFFFFFFF)],
        [(50_000, recip_wpkh)],
        0,
    )
    utx_with_scriptsig = ser_tx_no_witness(
        2,
        [(w_f0_txid, 0, b"\x51", 0xFFFFFFFF)],
        [(50_000, recip_wpkh)],
        0,
    )
    wu_ok = ser_txout(120_000, p2wpkh_script(w_in0.pub))

    dup_key_psbt = (
        b"psbt\xff"
        + var_bytes(b"\x00")
        + var_bytes(utx_ok)
        + b"\x00"
        + var_bytes(b"\x01")
        + var_bytes(wu_ok)
        + var_bytes(b"\x01")
        + var_bytes(wu_ok)
        + b"\x00\x00"
    )
    missing_utx_psbt = b"psbt\xff\x00"
    scriptsig_psbt = build_psbt_v0(utx_with_scriptsig, [[]], [[]])
    truncated_psbt = b"psbt\xff" + var_bytes(b"\x00") + var_bytes(utx_ok) + b"\x00"
    bad_tap_ik_psbt = build_psbt_v0(
        utx_ok,
        [[(b"\x17", t_in0.pub)]],  # 33-byte compressed key instead of 32-byte x-only
        [[]],
    )

    raw_malformed = [
        ("bad_magic", b"psbt\x00" + var_bytes(b"\x00") + var_bytes(utx_ok) + b"\x00\x00\x00"),
        ("duplicate_input_key", dup_key_psbt),
        ("missing_unsigned_tx", missing_utx_psbt),
        ("unsigned_tx_with_scriptsig", scriptsig_psbt),
        ("truncated_input_map", truncated_psbt),
        ("bad_tap_internal_key_33b", bad_tap_ik_psbt),
    ]

    malformed_cases = []
    for name, bad_bytes in raw_malformed:
        b64 = base64.b64encode(bad_bytes).decode("ascii")
        ok, err_msg = core.try_call_json("decodepsbt", b64)
        assert not ok, f"expected Bitcoin Core 29.0 decodepsbt to reject {name}"
        malformed_cases.append(
            {
                "name": name,
                "psbt_base64": b64,
                "core_error": str(err_msg),
            }
        )

    return {
        "schema_version": 1,
        "provenance": core_provenance(core),
        "valid_cases": valid_cases,
        "p01_cases": p01_core_summary,
        "malformed_cases": malformed_cases,
    }


# ---------------------------------------------------------------------------
# 4. Bitcoin Core 32.1 PSBT field corpus: every key type, PSBT v0 and v2
# ---------------------------------------------------------------------------
#
# Core reads PSBT v2 (BIP 370) since 32.1. This corpus is written by its own
# command (`gen_core_fixtures.py psbt-fields`), so the 29.0 recordings above
# stay as they are.

Record = tuple[bytes, bytes]


def ser_maps(global_map: list[Record], maps: list[list[Record]]) -> bytes:
    buf = bytearray(b"psbt\xff")
    for m in [global_map, *maps]:
        for k, v in sorted(m, key=lambda kv: kv[0]):
            buf.extend(var_bytes(k))
            buf.extend(var_bytes(v))
        buf.append(0x00)
    return bytes(buf)


class ByteReader:
    def __init__(self, raw: bytes) -> None:
        self.raw = raw
        self.pos = 0

    def take(self, n: int) -> bytes:
        out = self.raw[self.pos : self.pos + n]
        assert len(out) == n, "truncated"
        self.pos += n
        return out

    def compact(self) -> int:
        first = self.take(1)[0]
        width = {0xFD: 2, 0xFE: 4, 0xFF: 8}.get(first)
        return first if width is None else int.from_bytes(self.take(width), "little")

    def var(self) -> bytes:
        return self.take(self.compact())

    def map(self) -> list[Record]:
        out = []
        while key := self.var():
            out.append((key, self.var()))
        return out


class PsbtFields:
    """An unsigned transaction and the PSBT records around it, written as v0 or v2.

    `ins` holds (previous txid, vout, sequence, records), `outs` (amount, script,
    records). `v2_global` and `v2_ins` hold records only the v2 form carries.
    A sequence of None leaves PSBT_IN_SEQUENCE out of the v2 form.
    """

    def __init__(
        self,
        ins: list[tuple[bytes, int, int | None, list[Record]]],
        outs: list[tuple[int, bytes, list[Record]]],
        locktime: int = 0,
        global_extra: list[Record] | None = None,
        v2_global: list[Record] | None = None,
        v2_ins: list[list[Record]] | None = None,
    ) -> None:
        self.ins = ins
        self.outs = outs
        self.locktime = locktime
        self.global_extra = global_extra or []
        self.v2_global = v2_global
        self.v2_ins = v2_ins or [[] for _ in ins]

    @staticmethod
    def from_v0(raw: bytes) -> PsbtFields:
        r = ByteReader(raw)
        assert r.take(5) == b"psbt\xff"
        gmap = dict(r.map())
        t = ByteReader(gmap.pop(b"\x00"))
        assert not gmap and t.take(4) == struct.pack("<I", 2)
        vin = []
        for _ in range(t.compact()):
            txid, vout = t.take(32), int.from_bytes(t.take(4), "little")
            assert t.var() == b""
            vin.append((txid, vout, int.from_bytes(t.take(4), "little")))
        vout_list = [(int.from_bytes(t.take(8), "little"), t.var()) for _ in range(t.compact())]
        locktime = int.from_bytes(t.take(4), "little")
        ins: list[tuple[bytes, int, int | None, list[Record]]] = [(*i, r.map()) for i in vin]
        outs = [(*o, r.map()) for o in vout_list]
        assert r.pos == len(raw)
        return PsbtFields(ins, outs, locktime)

    def v0(self) -> bytes:
        utx = ser_tx_no_witness(
            2,
            [(txid, n, b"", 0xFFFFFFFF if seq is None else seq) for txid, n, seq, _ in self.ins],
            [(val, spk) for val, spk, _ in self.outs],
            self.locktime,
        )
        return ser_maps(
            [(b"\x00", utx), *self.global_extra],
            [recs for *_, recs in self.ins] + [recs for *_, recs in self.outs],
        )

    def v2(self) -> bytes:
        # BIP 370: TX_VERSION 02, FALLBACK_LOCKTIME 03, INPUT_COUNT 04,
        # OUTPUT_COUNT 05, VERSION fb; input PREVIOUS_TXID 0e, OUTPUT_INDEX 0f,
        # SEQUENCE 10; output AMOUNT 03, SCRIPT 04.
        v2_global = self.v2_global
        if v2_global is None:
            v2_global = [(b"\x03", struct.pack("<I", self.locktime))]
        in_maps = []
        for (txid, n, seq, recs), extra in zip(self.ins, self.v2_ins, strict=True):
            m = [(b"\x0e", txid), (b"\x0f", struct.pack("<I", n)), *recs, *extra]
            if seq is not None:
                m.append((b"\x10", struct.pack("<I", seq)))
            in_maps.append(m)
        return ser_maps(
            [
                (b"\x02", struct.pack("<I", 2)),
                (b"\x04", compact_size(len(self.ins))),
                (b"\x05", compact_size(len(self.outs))),
                (b"\xfb", struct.pack("<I", 2)),
                *v2_global,
                *self.global_extra,
            ],
            in_maps
            + [
                [(b"\x03", struct.pack("<Q", val)), (b"\x04", spk), *recs]
                for val, spk, recs in self.outs
            ],
        )

    def signable(self) -> PsbtFields:
        """The same transaction with only the records Core needs to sign it."""
        keep = (b"\x01", b"\x17")  # WITNESS_UTXO, TAP_INTERNAL_KEY
        return PsbtFields(
            [(t, n, s, [r for r in recs if r[0] in keep]) for t, n, s, recs in self.ins],
            [(val, spk, []) for val, spk, _ in self.outs],
            self.locktime,
            None,
            self.v2_global,
            self.v2_ins,
        )


def every_input_record(party: ExtPrivKey) -> list[Record]:
    """One well-formed record for each input key type that is neither a UTXO,
    a sighash type, a derivation, an internal key nor v2-only."""
    pk, pk2 = party.child(20).pub, party.child(21).pub
    leaf = sha256(b"aegis-psbt-fields-leaf")
    der_sig = bytes.fromhex("300602010102010101")
    return [
        (b"\x02" + pk, der_sig),  # PARTIAL_SIG
        (b"\x04", b"\x51"),  # REDEEM_SCRIPT
        (b"\x05", b"\x52"),  # WITNESS_SCRIPT
        (b"\x07", b"\x01\x51"),  # FINAL_SCRIPTSIG
        (b"\x08", b"\x01\x02\xab\xcd"),  # FINAL_SCRIPTWITNESS
        (b"\x0a" + ripemd160(b"p"), b"p"),  # RIPEMD160
        (b"\x0b" + sha256(b"p"), b"p"),  # SHA256
        (b"\x0c" + hash160(b"p"), b"p"),  # HASH160
        (b"\x0d" + sha256d(b"p"), b"p"),  # HASH256
        (b"\x13", b"\x11" * 64),  # TAP_KEY_SIG
        (b"\x14" + pk[1:] + leaf, b"\x22" * 64),  # TAP_SCRIPT_SIG
        (b"\x15" + b"\xc0" + pk[1:], b"\x51\xc0"),  # TAP_LEAF_SCRIPT
        (b"\x18", leaf),  # TAP_MERKLE_ROOT
        (b"\x1a" + pk, pk + pk2),  # MUSIG2_PARTICIPANT_PUBKEYS
        (b"\x1b" + pk + pk2, pk + pk2),  # MUSIG2_PUB_NONCE
        (b"\x1c" + pk + pk2, b"\x33" * 32),  # MUSIG2_PARTIAL_SIG
        (b"\x7a\x01", b"unknown"),
        (b"\xfd\x00\x01\x02", b"three-byte key type 0x100"),
        (b"\xfc\x05aegis\x00", b"proprietary"),
    ]


def every_output_record(party: ExtPrivKey) -> list[Record]:
    pk, pk2 = party.child(22).pub, party.child(23).pub
    return [
        (b"\x00", b"\x51"),  # REDEEM_SCRIPT
        (b"\x01", b"\x52"),  # WITNESS_SCRIPT
        (b"\x06", b"\x00\xc0\x01\x51"),  # TAP_TREE
        (b"\x08" + pk, pk + pk2),  # MUSIG2_PARTICIPANT_PUBKEYS
        (b"\x7b", b"unknown"),
        (b"\xfd\x01\x01", b"three-byte key type 0x101"),
        (b"\xfc\x05aegis\x01", b"proprietary"),
    ]


def build_psbt_fields_corpus(core: CoreNode) -> dict[str, object]:
    master = ExtPrivKey.from_seed(sha256(b"aegis-core29-differential-seed-v1"))
    tap_rec = ExtPrivKey.from_seed(sha256(b"aegis-bip86-taproot-recording-seed-v1"))
    party = ExtPrivKey.from_seed(sha256(b"aegis-core29-diff-recipients-v1"))
    fp = master.fingerprint()
    paths = {
        "p2wpkh": [84 + HARDENED, 1 + HARDENED, HARDENED],
        "p2tr": [86 + HARDENED, 1 + HARDENED, HARDENED],
    }
    accts = {kind: master.derive_path(path) for kind, path in paths.items()}

    descriptors = []
    for body in (
        f"wpkh({accts['p2wpkh'].tprv()}/0/*)",
        f"tr({accts['p2tr'].tprv()}/0/*)",
        f"tr({tap_rec.derive_path(paths['p2tr']).tprv()}/0/*)",
    ):
        info = core.call_json("getdescriptorinfo", body)
        assert isinstance(info, dict)
        descriptors.append(f"{body}#{info['checksum']}")

    def unsigned_tx(fields: PsbtFields) -> object:
        """Core's own unsigned transaction for a v2 PSBT, which decodepsbt does
        not show: Core signs the PSBT and extracts the transaction. The txid does
        not cover the witnesses."""
        res = core.call_json(
            "descriptorprocesspsbt",
            base64.b64encode(fields.signable().v2()).decode("ascii"),
            json.dumps(descriptors),
        )
        assert isinstance(res, dict) and res["complete"] is True, res
        tx = core.call_json("decoderawtransaction", res["hex"])
        assert isinstance(tx, dict)
        for vin in tx["vin"]:
            del vin["txinwitness"]  # random signature nonces
        return {k: tx[k] for k in ("txid", "version", "locktime", "vin", "vout")}

    cases: list[dict[str, object]] = []

    def record(name: str, profile: str, version: int, fields: PsbtFields) -> None:
        b64 = base64.b64encode(fields.v2() if version == 2 else fields.v0()).decode("ascii")
        case: dict[str, object] = {
            "name": f"{name}_v{version}",
            "profile": profile,
            "psbt_base64": b64,
            "core_decodepsbt": core.call_json("decodepsbt", b64),
            "core_analyzepsbt": core.call_json("analyzepsbt", b64),
        }
        if version == 2:
            case["core_unsigned_tx"] = unsigned_tx(fields)
        cases.append(case)

    # The nine 29.0 cases, rewritten as PSBT v2.
    corpus29 = json.loads((DATA_DIR / "core_29_0_differential.json").read_text(encoding="utf-8"))
    for c in corpus29["valid_cases"]:
        raw = base64.b64decode(c["psbt_base64"])
        fields = PsbtFields.from_v0(raw)
        assert fields.v0() == raw, c["name"]
        record(c["name"], c["profile"], 2, fields)

    for kind, acct in accts.items():
        taproot = kind == "p2tr"
        keys = [acct.child(0).child(i) for i in (0, 1)]
        change = acct.child(1).child(0)

        def script(node: ExtPrivKey) -> bytes:
            return p2tr_script(node.pub) if taproot else p2wpkh_script(node.pub)

        def wpkh_deriv(tag: bytes, node: ExtPrivKey, tail: list[int]) -> Record:
            return (tag + node.pub, bip32_origin_val(fp, paths[kind] + tail))

        def tap_derivs(tag: bytes, ik: bytes, node: ExtPrivKey, tail: list[int]) -> list[Record]:
            return [
                (ik, node.pub[1:]),
                (tag + node.pub[1:], tap_bip32_origin_val(fp, paths[kind] + tail)),
            ]

        funding = [make_funding_tx(51 + i, [(100_000, script(k))]) for i, k in enumerate(keys)]

        def honest_in(i: int) -> list[Record]:
            recs = [(b"\x00", funding[i][0]), (b"\x01", ser_txout(100_000, script(keys[i])))]
            if taproot:
                return recs + tap_derivs(b"\x16", b"\x17", keys[i], [0, i])
            return [*recs, wpkh_deriv(b"\x06", keys[i], [0, i])]

        honest_out = (
            tap_derivs(b"\x07", b"\x05", change, [1, 0])
            if taproot
            else [wpkh_deriv(b"\x02", change, [1, 0])]
        )
        payee = p2wpkh_script(party.child(0).pub)

        def payment(
            seqs: tuple[int | None, int | None] = (0xFFFFFFFE, 0xFFFFFFFE),
            extra_in: list[Record] | None = None,
            extra_out: list[Record] | None = None,
            **kw: object,
        ) -> PsbtFields:
            # Extra records go on the first input and the first output only, so a
            # reader that mixes up maps is caught too.
            return PsbtFields(
                [
                    (funding[0][1], 0, seqs[0], honest_in(0) + (extra_in or [])),
                    (funding[1][1], 0, seqs[1], honest_in(1)),
                ],
                [(60_000, payee, extra_out or []), (139_000, script(change), honest_out)],
                **kw,  # type: ignore[arg-type]
            )

        # Every key type at once. The other script type's derivations are included.
        extra_in = [(b"\x03", struct.pack("<I", 1)), *every_input_record(party)]
        extra_out = every_output_record(party)
        if taproot:
            extra_in.append(wpkh_deriv(b"\x06", keys[0], [0, 0]))
            extra_out.append(wpkh_deriv(b"\x02", keys[1], [0, 1]))
            extra_out += tap_derivs(b"\x07", b"\x05", keys[1], [0, 1])
        else:
            extra_in += tap_derivs(b"\x16", b"\x17", keys[0], [0, 0])
            extra_out.append(wpkh_deriv(b"\x02", keys[1], [0, 1]))
            extra_out += tap_derivs(b"\x07", b"\x05", keys[1], [0, 1])
        global_extra = [
            (
                b"\x01"
                + bytes.fromhex("043587cf")
                + bytes([acct.depth])
                + acct.parent_fp
                + struct.pack(">I", acct.child_num)
                + acct.chain_code
                + acct.pub,
                bip32_origin_val(fp, paths[kind]),
            ),
            (b"\x7c", b"unknown"),
            (b"\xfd\x02\x01", b"three-byte key type 0x102"),
            (b"\xfc\x05aegis\x02", b"proprietary"),
        ]
        height, later = struct.pack("<I", 210), struct.pack("<I", 1_799_990_000)
        locks = [[(b"\x11", later), (b"\x12", height)], []]
        record(
            f"{kind}_every_key_type",
            kind,
            0,
            payment(extra_in=extra_in, extra_out=extra_out, global_extra=global_extra),
        )
        record(
            f"{kind}_every_key_type",
            kind,
            2,
            payment(
                extra_in=extra_in,
                extra_out=extra_out,
                global_extra=global_extra,
                v2_global=[(b"\x03", struct.pack("<I", 7)), (b"\x06", b"\x07")],
                v2_ins=locks,
            ),
        )

        # PSBT v2 fields an honest payment can carry (BIP 370).
        record(f"{kind}_no_optional_v2_field", kind, 2, payment((None, None), v2_global=[]))
        record(
            f"{kind}_tx_modifiable_zero",
            kind,
            2,
            payment(v2_global=[(b"\x03", struct.pack("<I", 195)), (b"\x06", b"\x00")]),
        )
        for bit in (1, 2, 4):
            record(
                f"{kind}_tx_modifiable_{bit}",
                kind,
                2,
                payment(v2_global=[(b"\x06", bytes([bit]))]),
            )
        # The required locktimes win over the fallback, and height over time
        # when every input allows both.
        t1, t2 = (struct.pack("<I", 1_799_990_000 + i) for i in (0, 5))
        h1, h2 = (struct.pack("<I", 210 + i) for i in (0, 5))
        fallback = [(b"\x03", struct.pack("<I", 7))]
        for name, v2_ins in (
            ("height", [[(b"\x12", h2)], [(b"\x12", h1)]]),
            ("time", [[(b"\x11", t1)], [(b"\x11", t2)]]),
            ("height_and_time", [[(b"\x11", t2), (b"\x12", h1)], [(b"\x11", t1), (b"\x12", h2)]]),
            ("time_forced_by_one_input", [[(b"\x11", t1), (b"\x12", h1)], [(b"\x11", t2)]]),
        ):
            record(
                f"{kind}_required_{name}", kind, 2, payment(v2_global=fallback, v2_ins=v2_ins)
            )

    # PSBT v2 bytes both readers must refuse.
    good = payment()
    txid = good.ins[0][0]
    two = struct.pack("<I", 2)

    def broken_in(records: list[Record]) -> bytes:
        return ser_maps(
            [(b"\x02", two), (b"\x04", b"\x01"), (b"\x05", b"\x00"), (b"\xfb", two)],
            [records],
        )

    prev = [(b"\x0e", txid), (b"\x0f", b"\x00" * 4)]
    malformed_cases = []
    for name, bad in (
        ("v2_missing_previous_txid", broken_in(prev[1:])),
        ("v2_missing_output_index", broken_in(prev[:1])),
        ("v2_previous_txid_31_bytes", broken_in([(b"\x0e", txid[1:]), prev[1]])),
        ("v2_output_index_with_key_data", broken_in([prev[0], (b"\x0f\x00", b"\x00" * 4)])),
        ("v2_duplicate_previous_txid", broken_in([prev[0], *prev])),
        ("v2_time_locktime_is_a_height", broken_in([*prev, (b"\x11", height)])),
        ("v2_height_locktime_is_a_time", broken_in([*prev, (b"\x12", later)])),
        ("v2_truncated", good.v2()[:-1]),
        ("v2_trailing_byte", good.v2() + b"\x00"),
    ):
        b64 = base64.b64encode(bad).decode("ascii")
        ok, err = core.try_call_json("decodepsbt", b64)
        assert not ok, f"expected Bitcoin Core to reject {name}"
        malformed_cases.append({"name": name, "psbt_base64": b64, "core_error": str(err)})

    return {
        "schema_version": 1,
        "provenance": core_provenance(core),
        "cases": cases,
        "malformed_cases": malformed_cases,
    }


def core_provenance(core: CoreNode) -> dict[str, str]:
    ver_line = subprocess.run(
        [str(core.bitcoind), "--version"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.splitlines()[0]
    return {
        "bitcoind_version": ver_line,
        "bitcoind_sha256": sha256(core.bitcoind.read_bytes()).hex(),
        "bitcoin_cli_sha256": sha256(core.bitcoin_cli.read_bytes()).hex(),
    }


def write_json(path: Path, doc: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def main() -> int:
    bin_dir_str = os.environ.get("BITCOIN_BIN_DIR", "/tmp/bitcoin-29.0/bin")
    bin_dir = Path(bin_dir_str)
    if not (bin_dir / "bitcoind").is_file() or not (bin_dir / "bitcoin-cli").is_file():
        sys.stderr.write(
            f"error: bitcoind/bitcoin-cli not found in {bin_dir} (set BITCOIN_BIN_DIR)\n"
        )
        return 1

    # Quick self-check on RIPEMD-160 against official test vectors
    assert ripemd160(b"").hex() == "9c1185a5c5e9fc54612808977ee8f548b2258d31"
    assert ripemd160(b"abc").hex() == "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"

    core = CoreNode(bin_dir)
    version = core_provenance(core)["bitcoind_version"]
    fields_only = sys.argv[1:] == ["psbt-fields"]
    if sys.argv[1:] and not fields_only:
        sys.stderr.write("usage: gen_core_fixtures.py [psbt-fields]\n")
        return 1
    wanted = "v32.1.0" if fields_only else "v29.0.0"
    if wanted not in version:
        sys.stderr.write(f"error: need Bitcoin Core {wanted}, found: {version}\n")
        return 1

    core.start()
    if fields_only:
        try:
            fields_corpus = build_psbt_fields_corpus(core)
        finally:
            core.stop()
        write_json(DATA_DIR / "core_32_1_psbt_fields.json", fields_corpus)
        print(f"Generated {len(fields_corpus['cases'])} PSBT field cases")  # type: ignore[arg-type]
        return 0
    try:
        p01_fixtures, p01_answer_key, p01_core_summary = build_p01_suite(core)
        taproot_rec = build_taproot_recording(core)
        diff_corpus = build_differential_corpus(core, taproot_rec, p01_core_summary)
    finally:
        core.stop()

    write_json(DATA_DIR / "p01_fixtures.json", p01_fixtures)
    write_json(DATA_DIR / "p01_answer_key.json", p01_answer_key)
    write_json(DATA_DIR / "taproot_regtest_recording.json", taproot_rec)
    write_json(DATA_DIR / "core_29_0_differential.json", diff_corpus)

    print(
        f"Generated {len(p01_fixtures['cases'])} P01 fixtures, "  # type: ignore[arg-type]
        f"1 P2TR key-path recording (txid={taproot_rec['mined']['txid']}), "  # type: ignore[index]
        f"and {len(diff_corpus['valid_cases'])} + {len(diff_corpus['malformed_cases'])} "  # type: ignore[arg-type]
        f"Bitcoin Core 29.0 differential vectors in {DATA_DIR}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
