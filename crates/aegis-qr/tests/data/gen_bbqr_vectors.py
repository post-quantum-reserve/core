#!/usr/bin/env python3
"""Generate the BBQr vectors in bbqr_vectors.txt with Python's standard library.

This is an independent reference for the Rust decoder: it follows Coinkite's
public-domain reference (python/bbqr/utils.py and split.py in
github.com/coinkite/BBQr), using zlib with wbits=-10 (raw deflate, 1 KiB
window) and RFC 4648 Base32 without padding. The input is the largest valid
BIP 371 PSBT in crates/aegis-check's BIP vector file (1,398 bytes).

Run: python3 gen_bbqr_vectors.py <psbt hex> > bbqr_vectors.txt
"""
import sys
import zlib
from base64 import b32encode


def b36(n):
    d = lambda x: chr(48 + x) if x < 10 else chr(55 + x)
    return d(n // 36) + d(n % 36)


def frames(raw, enc, per, ftype="P"):
    if enc == "H":
        data, mod = raw.hex().upper(), 2
    else:
        if enc == "Z":
            z = zlib.compressobj(9, zlib.DEFLATED, -10)
            raw = z.compress(raw) + z.flush()
        data, mod = b32encode(raw).decode().rstrip("="), 8
    per -= per % mod
    chunks = [data[i:i + per] for i in range(0, len(data), per)]
    return [f"B${enc}{ftype}{b36(len(chunks))}{b36(i)}{c}" for i, c in enumerate(chunks)]


def main():
    raw = bytes.fromhex(sys.argv[1])
    print("# expected " + raw.hex())
    for enc, per in (("H", 400), ("2", 400), ("Z", 200), ("H", 4000)):
        print(f"# series {enc} {per}")
        for f in frames(raw, enc, per):
            print(f)


main()
