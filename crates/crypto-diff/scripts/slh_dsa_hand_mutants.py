#!/usr/bin/env python3
"""Apply each hand-written mutant of slh_dsa_hand_mutants.toml in turn and report
which test runs kill it. Usage: slh_dsa_hand_mutants.py WORKSPACE TOML slh,fips"""
import subprocess, sys, tomllib, pathlib
ws = pathlib.Path(sys.argv[1]); cfg = tomllib.load(open(sys.argv[2],"rb"))
def run(cmd):
    return subprocess.run(cmd, shell=True, cwd=ws, capture_output=True, text=True).returncode == 0
base = "cargo test --offline --release -p crypto-diff --test slh_dsa -- acvp_sigver adversarial_bit malformed"
new = "cargo test --offline --release -p crypto-diff --test slh_dsa_one_check -- vectors_get_the_same_verdict_everywhere"
full = "cargo test --offline --release -p crypto-diff --test slh_dsa"
for crate in sys.argv[3].split(","):
    for name,(path,old,newt) in cfg[crate]["hand"].items():
        p = ws/path; src = p.read_text()
        assert src.count(old)>=1, name
        i = src.rfind(old)  # last occurrence: verify follows sign in slh.rs
        p.write_text(src[:i]+newt+src[i+len(old):])
        try:
            if not run("cargo test --offline --release -p crypto-diff --no-run --test slh_dsa --test slh_dsa_one_check"):
                print(crate, name, "BUILD-FAIL", flush=True); continue
            r = ["survived" if run(c) else "killed" for c in (base, full, new)]
            print(crate, name, "| base:", r[0], "| full slh_dsa:", r[1], "| one-check:", r[2], flush=True)
        finally:
            p.write_text(src)
