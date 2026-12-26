"""Hold the case counts in crates/crypto-diff/README.md to the files they count (#582).

The figures of BENCHMARKS.md in the same crate are checked by its Rust test
tests/slh_dsa_work.rs, which computes them. Results of recorded runs (the Lean
run, mutation testing) are not checked: they describe the files of that day.
"""
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest

CRATE = Path(__file__).resolve().parents[1] / "crates" / "crypto-diff"
README = " ".join((CRATE / "README.md").read_text(encoding="utf-8").split())
SETS = ("SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s")
WORDS = {8: "eight", 10: "ten", 15: "Fifteen"}


def read(path):
    return (CRATE / path).read_text(encoding="utf-8")


def cases(text):
    """(comment, case line) pairs of a file in the Lean runner's format."""
    out, comment = [], None
    for line in text.splitlines():
        if line.startswith("#"):
            comment = line
        elif line:
            out.append((comment, line))
    return out


def one_check_vectors():
    """(set, name, accepted) of each vector of the one-check fixture."""
    return [(*comment.split()[1:3], line.endswith("=> 1"))
            for comment, line in cases(read("tests/fixtures/slh_dsa_one_check.vec"))]


class CryptoDiffReadmeTest(unittest.TestCase):
    def says(self, phrase):
        self.assertTrue(phrase in README, f"crates/crypto-diff/README.md should say: {phrase}")

    @classmethod
    def setUpClass(cls):
        script = CRATE / "scripts" / "slh_dsa_lean_vectors.py"
        with tempfile.TemporaryDirectory() as out:
            subprocess.run([sys.executable, str(script), out], check=True, stdout=subprocess.DEVNULL)
            cls.acvp = cases((Path(out) / "acvp.vec").read_text(encoding="utf-8"))
            cls.adversarial = cases((Path(out) / "adversarial.vec").read_text(encoding="utf-8"))

    def test_acvp_counts(self):
        counts = json.loads(read("tests/fixtures/slh_dsa_acvp.manifest.json"))["counts"]
        keygen, siggen, sigver = (counts[k] for k in ("keygen", "siggen", "sigver"))
        kinds = Counter(comment.split()[1] for comment, _ in self.acvp)
        self.assertEqual(kinds, {"keyGen": keygen, "sigGen": siggen, "sigVer": sigver})
        self.says(f"({keygen} keyGen / {siggen} sigGen / {sigver} sigVer)")
        self.says(f"all {len(self.acvp)} cases of the trimmed ACVP subset: {keygen} keyGen, "
                  f"{siggen} sigGen (the Lean code signs them and must reproduce the bytes) "
                  f"and {sigver} sigVer")

    def test_adversarial_cases(self):
        flips = 8
        # Each kind of case the README lists, as the script's comment names it.
        listed = {"control": 1, "signature bit 0 of byte": flips, "PK.root flipped": 1,
                  "message's first byte flipped": 1, "one byte short": 1, "one byte long": 1,
                  "under the other parameter set": 1}
        for name in SETS:
            found = Counter()
            for comment, _ in self.adversarial:
                if comment.startswith(f"# {name} "):
                    kinds = [kind for kind in listed if kind in comment]
                    self.assertEqual(len(kinds), 1, f"the README lists no such case: {comment}")
                    found[kinds[0]] += 1
            self.assertEqual(found, listed)
        per_set = sum(listed.values())
        self.assertEqual(len(self.adversarial), 2 * per_set)
        self.says(f"{2 * per_set} adversarial cases from `tests/slh_dsa.rs` that need no new "
                  f"signature, {per_set} per set: the unchanged signature as a control, the "
                  f"{WORDS[flips]} bit flips, a changed `PK.root` and message, a signature one byte "
                  "short and one byte long, and each set's signature checked under the other set;")

    def test_the_script_flips_the_bytes_the_rust_test_flips(self):
        offsets = re.search(r"for offset in \[([^\]]*)\]", read("tests/slh_dsa.rs"))[1]
        offsets = [n.strip() for n in offsets.replace("0usize", "0").replace("SIG_LEN - 1", "7855").split(",")]
        flipped = re.findall(r"signature bit 0 of byte (\d+) flipped",
                             "\n".join(comment for comment, _ in self.adversarial))
        self.assertEqual(flipped, offsets * len(SETS))

    def test_one_check_vectors(self):
        vectors = one_check_vectors()
        per_set = [[v[1:] for v in vectors if v[0] == name] for name in SETS]
        self.assertEqual(len(vectors), sum(map(len, per_set)))
        self.assertEqual(per_set[0], per_set[1])
        self.says(f"`tests/slh_dsa_one_check.rs` adds {len(vectors)} vectors, "
                  f"{WORDS[len(per_set[0])]} per parameter set")
        self.says(f"the {len(vectors)} vectors of `tests/fixtures/slh_dsa_one_check.vec`")
        # The table lists each vector once, in the fixture's order, with its verdict.
        table = read("README.md").split("| Vector | Verdict |", 1)[1].split("\n\n", 1)[0]
        rows = [line.split("|")[1:3] for line in table.splitlines()[2:]]
        listed = [(name, verdict.strip() == "accept") for cell, verdict in rows
                  for name in re.findall(r"`((?:in)?valid-[a-z0-9-]+)`", cell)]
        self.assertEqual(listed, per_set[0])

    def test_hand_mutants(self):
        mutants = tomllib.loads(read("scripts/slh_dsa_hand_mutants.toml"))
        count = sum(len(crate["hand"]) for crate in mutants.values())
        self.says(f"{WORDS[count]} hand-written mutants")

    def test_blake3_vectors(self):
        rows = re.search(r"BLAKE3_OFFICIAL\.len\(\), (\d+),", read("tests/blake3_official.rs"))[1]
        self.says(f"all {rows} cases in `test_vectors/test_vectors.json`")

    def test_u256_pairs(self):
        source = read("tests/u256_oracle.rs")
        random = int(re.search(r"const RANDOM_PAIRS: usize = ([\d_]+);", source)[1].replace("_", ""))
        # Two 256-bit values of four limbs, each limb one of the edge values.
        self.assertIn("const EDGES: [u64; 3] = [0, 1, u64::MAX];", source)
        pairs = 3 ** (2 * 4)
        loops = re.search(r"for i in 0\.\.(\d+) \{\s*for j in 0\.\.(\d+) \{", source)
        self.assertEqual(int(loops[1]) * int(loops[2]), pairs)
        self.says(f"all {pairs:,} pairs of values whose limbs are 0, 1 or `u64::MAX`, "
                  f"then {random:,} fixed-seed pairs")


if __name__ == "__main__":
    unittest.main()
