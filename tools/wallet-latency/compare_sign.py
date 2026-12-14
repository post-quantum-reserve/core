"""Synthetic message comparison only. No transaction format for the fast variants."""

import argparse
import csv
from hashlib import sha3_256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from wallet_latency import openssl


def compare(samples):
    print(openssl("version").decode().strip(), file=sys.stderr)
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["algorithm", "trial", "signature_bytes", "sign_ms", "verify_ms"])
    with TemporaryDirectory() as tmp:
        key, pub, msg, sig = (Path(tmp) / name for name in ("key", "pub", "msg", "sig"))
        for family in ("SHA2", "SHAKE"):
            for variant, size in (("s", 7856), ("f", 17088)):
                algorithm = f"SLH-DSA-{family}-128{variant}"
                openssl("genpkey", "-algorithm", algorithm, "-out", key)
                openssl("pkey", "-in", key, "-pubout", "-out", pub)
                for n in range(samples + 1):
                    msg.write_bytes(sha3_256(f"synthetic-{n}".encode()).digest())
                    start = perf_counter_ns()
                    openssl("pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", msg, "-out", sig)
                    signed = perf_counter_ns()
                    openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", pub,
                            "-in", msg, "-sigfile", sig)
                    checked = perf_counter_ns()
                    if sig.stat().st_size != size:
                        raise ValueError("unexpected signature size")
                    if n:
                        writer.writerow([algorithm, n, size, f"{(signed-start)/1e6:.3f}",
                                         f"{(checked-signed)/1e6:.3f}"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=3)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error("provide a positive sample count")
    compare(args.samples)
