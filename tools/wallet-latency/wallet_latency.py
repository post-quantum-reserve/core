"""Two synthetic wallets, actual SLH-DSA, modeled delivery. No Continuon node or network."""

import argparse
import csv
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from hashlib import sha3_256
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns

GENESIS = bytes.fromhex("1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3")
ALGORITHMS = {1: "SLH-DSA-SHA2-128s", 2: "SLH-DSA-SHAKE-128s"}
SIG_BYTES = 7856
WITNESS_BYTES = 34 + SIG_BYTES


def u32(n):
    return n.to_bytes(4, "little")


def u64(n):
    return n.to_bytes(8, "little")


def digest(tag, data):
    return sha3_256(bytes([tag]) + data).digest()


def sub(tag, items):
    return digest(tag, u32(len(items)) + b"".join(items))


def short(items):
    if len(items) >= 253:
        raise ValueError("fixture only supports single-byte counts")
    return bytes([len(items)]) + b"".join(items)


def owner(scheme, public):
    return digest(0x30, bytes([0, scheme]) + public)


def output(value, lock):
    return b"\x00" + u64(value) + lock


@dataclass(frozen=True)
class Coin:
    outpoint: bytes
    amount: int
    lock: bytes
    age: int = 0

    def __post_init__(self):
        if len(self.outpoint) != 36 or len(self.lock) != 32:
            raise ValueError("unexpected outpoint or lock width")


@dataclass(frozen=True)
class Payment:
    coins: tuple
    outputs: tuple

    def base(self):
        inputs = [c.outpoint + u32(c.age) for c in self.coins]
        return b"\x01" + u32(1) + u64(0) + short(inputs) + short(self.outputs)

    def message(self, index, scheme):
        total = sum(c.amount for c in self.coins)
        fee = total - sum(int.from_bytes(out[1:9], "little") for out in self.outputs)
        data = (GENESIS + u32(1) + u64(0)
                + sub(0x21, [c.outpoint for c in self.coins])
                + sub(0x22, [u64(c.amount) for c in self.coins])
                + sub(0x23, [c.lock for c in self.coins])
                + sub(0x24, [u32(c.age) for c in self.coins])
                + sub(0x25, self.outputs) + u64(total) + u64(fee)
                + u32(index) + bytes([scheme, 0]))
        if len(data) != 226:
            raise ValueError("unexpected preimage size")
        return digest(0x20, data)


def openssl(*args):
    return run(["openssl", *args], check=True, capture_output=True, timeout=90).stdout


def der_header(scheme):
    # SubjectPublicKeyInfo for a 32-byte SLH-DSA public key.
    return (bytes.fromhex("3030300b06096086480165030403")
            + bytes([{1: 20, 2: 26}[scheme]]) + bytes.fromhex("032100"))


def make_key(path, scheme):
    openssl("genpkey", "-algorithm", ALGORITHMS[scheme], "-out", path)
    der = openssl("pkey", "-in", path, "-pubout", "-outform", "DER")
    if len(der) != 50 or not der.startswith(der_header(scheme)):
        raise ValueError("unexpected public key format")
    return der[18:]


def send(payment, keys, pool):
    def sign(i):
        path, scheme, public = keys[i]
        # Parallel inputs and simultaneous payments can share a signing key.
        with TemporaryDirectory(dir=path.parent) as work:
            msg = Path(work) / "input.msg"
            msg.write_bytes(payment.message(i, scheme))
            signature = openssl("pkeyutl", "-sign", "-rawin", "-inkey", path, "-in", msg)
        if len(signature) != SIG_BYTES:
            raise ValueError("unexpected signature size")
        return bytes([0, scheme]) + public + signature

    witnesses = list(pool.map(sign, range(len(payment.coins))))
    return payment.base() + short(witnesses)


def receive(expected, wire, directory):
    """The recipient pre-knows this exact fixture, including the synthetic UTXOs."""
    base = expected.base()
    count = len(expected.coins)
    if len(wire) != len(base) + 1 + count * WITNESS_BYTES:
        raise ValueError("unexpected length")
    if not wire.startswith(base + bytes([count])):
        raise ValueError("payment mismatch")
    for i, coin in enumerate(expected.coins):
        start = len(base) + 1 + i * WITNESS_BYTES
        w = wire[start:start + WITNESS_BYTES]
        scheme, public = w[1], w[2:34]
        if w[0] != 0 or scheme not in ALGORITHMS or owner(scheme, public) != coin.lock:
            raise ValueError("unexpected signer")
        (directory / "public").write_bytes(der_header(scheme) + public)
        (directory / "message").write_bytes(expected.message(i, scheme))
        (directory / "signature").write_bytes(w[34:])
        openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                "-inkey", directory / "public", "-in", directory / "message",
                "-sigfile", directory / "signature")
    return "pending"


def trial(keys, destination, seq, receiver, pool):
    coins = tuple(Coin(digest(0x10, u64(seq) + u32(i)) + u32(0), 10000, owner(s, pk))
                  for i, (_, s, pk) in enumerate(keys))
    payment = Payment(coins, (output(6000, destination),
                              output(10000 * len(keys) - 6100, coins[0].lock)))
    start = perf_counter_ns()
    wire = send(payment, keys, pool)
    signed = perf_counter_ns()
    if len(wire) != 98 + 7930 * len(keys):
        raise ValueError("unexpected two-output fixture size")
    state = receive(payment, wire, receiver)
    checked = perf_counter_ns()
    if state != "pending":
        raise RuntimeError("unexpected receipt state")
    return len(wire), (signed - start) / 1e6, (checked - signed) / 1e6


def measure(samples, profiles):
    print(openssl("version").decode().strip(), file=sys.stderr)
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["schemes", "workers", "trial", "wire_bytes", "sender_ms", "receiver_ms"])
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        receiver = root / "receiver"
        receiver.mkdir()
        destination = owner(1, make_key(receiver / "recipient.pem", 1))
        # One ephemeral key per input position and scheme, reused across trials.
        keys = {}
        for i in range(max(map(len, profiles))):
            for scheme in ALGORITHMS:
                path = root / f"sender-{scheme}-{i}.pem"
                keys[i, scheme] = (path, scheme, make_key(path, scheme))
        seq = 0
        for profile in profiles:
            selected = [keys[i, int(s)] for i, s in enumerate(profile)]
            for workers in sorted({1, len(profile)}):
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    for n in range(samples + 1):
                        seq += 1
                        size, sender, recipient = trial(selected, destination, seq, receiver, pool)
                        if n:  # Exclude one warm-up per configuration.
                            writer.writerow([profile, workers, n, size,
                                             f"{sender:.3f}", f"{recipient:.3f}"])
                            sys.stdout.flush()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=int, default=3)
    parser.add_argument("--profiles", nargs="+", default=["1", "2", "11", "12", "22"],
                        choices=["1", "2", "11", "12", "22", "1111", "1122", "2222"])
    args = parser.parse_args()
    if args.samples < 1 or len(set(args.profiles)) != len(args.profiles):
        parser.error("use positive samples and distinct profiles")
    measure(args.samples, args.profiles)
