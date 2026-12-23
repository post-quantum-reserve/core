#!/usr/bin/env python3
"""Write the SLH-DSA cases of tests/slh_dsa.rs as vector files for the FIPS 205
runner of anthropics/crypto-notes note 000014 (the third reference, #373).

    python3 scripts/slh_dsa_lean_vectors.py OUT_DIR

Reads tests/fixtures/slh_dsa_acvp.rs and writes OUT_DIR/acvp.vec (every keyGen,
sigGen and sigVer case of the trimmed NIST ACVP subset, pure and pre-hash) and
OUT_DIR/adversarial.vec (the deterministic adversarial cases of
tests/slh_dsa.rs that need no new signature: bit flips, a changed public key or
message, a signature one byte short or long, the other parameter set). Each line
expects the verdict that tests/slh_dsa.rs requires of both Rust crates, so a run
that passes means all three implementations agree. tests/fixtures/
slh_dsa_one_check.vec is already in the runner's format and is run as it is.

The runner's line format: OP ARG... => RESULT..., where a value is x followed by
hex bytes, a decimal integer, or fail. Lines starting with # are comments.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE = os.path.join(HERE, "..", "tests", "fixtures", "slh_dsa_acvp.rs")
SET = {"1": "SLH-DSA-SHA2-128s", "2": "SLH-DSA-SHAKE-128s"}
OTHER = {"1": "2", "2": "1"}
# The runner names a pre-hash function by the last number of its OID
# (2.16.840.1.101.3.4.2.N); FIPS 205 section 10.2.2.
PRE_HASH = {
    "SHA2-256": 1, "SHA2-384": 2, "SHA2-512": 3, "SHA2-224": 4, "SHA2-512/224": 5,
    "SHA2-512/256": 6, "SHA3-224": 7, "SHA3-256": 8, "SHA3-384": 9, "SHA3-512": 10,
    "SHAKE-128": 11, "SHAKE-256": 12,
}
# The offsets that adversarial_bit_flips_rejected_identically flips.
FLIPS = [0, 8, 15, 16, 100, 1000, 4000, 7855]
SIG_LEN = 7856


def table(src, name, fields):
    start = src.index(f"pub const {name}")
    body = src[start:src.index("];", start)]
    pattern = r"\(" + r",\s*".join(fields) + r"\)"
    return re.findall(pattern, body)


def main(out):
    src = open(FIXTURE).read()
    num, hx, flag = r"(\d+)", r'"([0-9A-Fa-f]*)"', r"(true|false)"
    alg = r'"([^"]*)"'
    keygen = table(src, "ACVP_KEYGEN", [num, num, num, hx, hx, hx, hx, hx])
    siggen = table(src, "ACVP_SIGGEN", [num, num, num, alg, hx, hx, hx, hx])
    sigver = table(src, "ACVP_SIGVER", [num, num, num, alg, hx, hx, hx, hx, flag])
    assert (len(keygen), len(siggen), len(sigver)) == (4, 8, 12), "fixture changed: update this script"

    acvp = ["# NIST ACVP FIPS 205 demo vectors, from tests/fixtures/slh_dsa_acvp.rs."]
    for sid, tg, tc, sk_seed, sk_prf, pk_seed, sk, pk in keygen:
        acvp.append(f"# keyGen tg{tg} tc{tc}")
        acvp.append(f"{SET[sid]}.slh_keygen_internal x{sk_seed} x{sk_prf} x{pk_seed} => x{sk} x{pk}")
    for sid, tg, tc, hash_alg, sk, msg, ctx, sig in siggen:
        acvp.append(f"# sigGen tg{tg} tc{tc} {hash_alg or 'pure'} (deterministic: empty addrnd)")
        if hash_alg:
            acvp.append(f"{SET[sid]}.hash_slh_sign x{msg} x{ctx} {PRE_HASH[hash_alg]} x{sk} x => x{sig}")
        else:
            acvp.append(f"{SET[sid]}.slh_sign x{msg} x{ctx} x{sk} x => x{sig}")
    for sid, tg, tc, hash_alg, pk, msg, ctx, sig, passed in sigver:
        want = "1" if passed == "true" else "fail"
        acvp.append(f"# sigVer tg{tg} tc{tc} {hash_alg or 'pure'}")
        if hash_alg:
            acvp.append(f"{SET[sid]}.hash_slh_verify x{msg} x{sig} x{ctx} {PRE_HASH[hash_alg]} x{pk} => {want}")
        else:
            acvp.append(f"{SET[sid]}.slh_verify x{msg} x{sig} x{ctx} x{pk} => {want}")

    adv = ["# Adversarial cases of tests/slh_dsa.rs on the first valid pure sigVer case of each set."]
    for sid in ("1", "2"):
        sid_, tg, tc, _, pk, msg, ctx, sig, _ = next(c for c in sigver if c[0] == sid and not c[3] and c[8] == "true")
        op = f"{SET[sid]}.slh_verify"
        sig_b = bytes.fromhex(sig)
        assert len(sig_b) == SIG_LEN
        adv.append(f"# {SET[sid]} control: sigVer tg{tg} tc{tc} unchanged")
        adv.append(f"{op} x{msg} x{sig} x{ctx} x{pk} => 1")
        for off in FLIPS:
            bad = bytearray(sig_b)
            bad[off] ^= 0x01
            adv.append(f"# {SET[sid]} signature bit 0 of byte {off} flipped")
            adv.append(f"{op} x{msg} x{bad.hex()} x{ctx} x{pk} => fail")
        bad_pk = bytearray(bytes.fromhex(pk))
        bad_pk[-1] ^= 0x80
        adv.append(f"# {SET[sid]} top bit of the last byte of PK.root flipped")
        adv.append(f"{op} x{msg} x{sig} x{ctx} x{bad_pk.hex()} => fail")
        bad_msg = bytearray(bytes.fromhex(msg))
        bad_msg[0] ^= 0x01
        adv.append(f"# {SET[sid]} bit 0 of the message's first byte flipped")
        adv.append(f"{op} x{bad_msg.hex()} x{sig} x{ctx} x{pk} => fail")
        adv.append(f"# {SET[sid]} signature one byte short")
        adv.append(f"{op} x{msg} x{sig_b[:-1].hex()} x{ctx} x{pk} => fail")
        adv.append(f"# {SET[sid]} signature one byte long")
        long_sig = (sig_b + bytes(1)).hex()
        adv.append(f"{op} x{msg} x{long_sig} x{ctx} x{pk} => fail")
        adv.append(f"# {SET[sid]} signature verified under the other parameter set")
        adv.append(f"{SET[OTHER[sid]]}.slh_verify x{msg} x{sig} x{ctx} x{pk} => fail")

    os.makedirs(out, exist_ok=True)
    for name, lines in (("acvp.vec", acvp), ("adversarial.vec", adv)):
        with open(os.path.join(out, name), "w") as f:
            f.write("\n".join(lines) + "\n")
    print(f"{out}/acvp.vec: {sum(1 for l in acvp if not l.startswith('#'))} cases")
    print(f"{out}/adversarial.vec: {sum(1 for l in adv if not l.startswith('#'))} cases")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
