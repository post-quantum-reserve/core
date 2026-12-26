"""Check the fault lists in lean/faults and what scripts/spec_faults.py says about a fault."""
import json
from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spec_faults  # noqa: E402

ROOT = spec_faults.ROOT
# The specs of the block rules (wave 2 §6.1). Each needs a list.
RULE_SPECS = {"AsertSpec", "ChainSpec", "CodecSpec", "DomainMerkleSpec", "EmissionSpec", "SpendSpec",
              "ValidBlockSpec", "WeightSpec"}


class SpecFaultTests(unittest.TestCase):
    def test_every_list_fits_its_spec(self) -> None:
        # An edited spec must bring its list along, or the list would silently test old text.
        names = {path.stem for path in spec_faults.LISTS.glob("*.json")}
        self.assertLessEqual(RULE_SPECS, names)
        for name in sorted(names):
            with self.subTest(spec=name):
                data = spec_faults.load(spec_faults.LISTS / f"{name}.json")
                self.assertTrue(data["faults"])
                for path in data["vectors"].values():
                    self.assertTrue((ROOT / path).is_file(), path)

    def test_a_list_that_does_not_fit_is_refused(self) -> None:
        good = json.loads((spec_faults.LISTS / "EmissionSpec.json").read_text(encoding="utf-8"))
        first = good["faults"][0]
        cases = {
            "occurs 0 times": {"name": "x", "edits": [["no such text", ""]]},
            "changes nothing": {"name": "x", "edits": [[first["edits"][0][0]] * 2]},
            "repeats another fault": {"name": "x", "edits": first["edits"]},
            "missing or repeated name": {"name": first["name"], "edits": [["a", "b"]]},
            "same_rule needs a reason": {"name": "x", "edits": [["a", "b"]], "same_rule": " "},
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "EmissionSpec.json"
            for message, fault in cases.items():
                with self.subTest(message):
                    path.write_text(json.dumps({**good, "faults": [first, fault]}), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, message):
                        spec_faults.load(path)

    def test_verdicts(self) -> None:
        # A stand-in for lake: this needs no Lean, and it shows each verdict once.
        spec = "limit := 5\nrow := 7\nother := 9\nspare := 1\n"
        stub = f"""#!{sys.executable}
import sys
text = open("Toy/ToySpec.lean").read()
target = sys.argv[2] if len(sys.argv) > 2 else ""
if sys.argv[1] == "exe":
    print("row 7" if "row := 7" in text else "row 8")
elif target == "Toy.ToySpec" and "broken" in text:
    sys.exit("error: Toy/ToySpec.lean:1:0: unexpected token")
elif target == "Toy.ToyProofs" and "limit := 5" not in text:
    sys.exit("error: Toy/ToyProofs.lean:3:2: unsolved goals")
elif target == "Toy" and "other := 9" not in text:
    sys.exit("error: Toy/OtherProofs.lean:2:2: unsolved goals")
"""
        with tempfile.TemporaryDirectory() as tmp:
            package, vectors = Path(tmp) / "lean/toy", Path(tmp) / "toy.json"
            (package / "Toy").mkdir(parents=True)
            vectors.write_text("row 7\n", encoding="utf-8")
            (Path(tmp) / "lake").write_text(stub, encoding="utf-8")
            (Path(tmp) / "lake").chmod(0o755)
            (package / "Toy/ToySpec.lean").write_text(spec, encoding="utf-8")
            (package / "Toy/ToyProofs.lean").write_text(
                "theorem first : True := by\n  trivial\nprivate theorem limit_is_five : x := by\n", encoding="utf-8")
            (package / "Toy/OtherProofs.lean").write_text("theorem later : x := by\n  simp\n", encoding="utf-8")
            data = {"spec": "lean/toy/Toy/ToySpec.lean", "proofs": ["Toy.ToyProofs"],
                    "vectors": {"export": str(vectors)}}
            for old, new, expected in (
                ("limit := 5", "limit := 6", ("caught", "proofs: limit_is_five")),
                ("row := 7", "row := 8", ("caught", f"vectors: {vectors}")),
                ("other := 9", "other := 8", ("caught", "other proofs: later")),
                ("spare := 1", "spare := 2", ("survives", "")),
            ):
                with self.subTest(new), mock.patch.dict(os.environ, PATH=f"{tmp}{os.pathsep}{os.environ['PATH']}"):
                    fault = {"name": "x", "edits": [[old, new]]}
                    self.assertEqual(spec_faults.verdict(package.parent, data, fault), expected)
                    self.assertEqual((package / "Toy/ToySpec.lean").read_text(encoding="utf-8"), spec)
            with mock.patch.dict(os.environ, PATH=f"{tmp}{os.pathsep}{os.environ['PATH']}"):
                broken = {"name": "x", "edits": [["spare := 1", "broken"]]}
                self.assertEqual(spec_faults.verdict(package.parent, data, broken)[0], "does not compile")
                # With stale vectors every fault would look caught, so nothing may run.
                spec_faults.require_clean(package, data)
                vectors.write_text("old row\n", encoding="utf-8")
                with self.assertRaisesRegex(SystemExit, "update the vectors first"):
                    spec_faults.require_clean(package, data)


if __name__ == "__main__":
    unittest.main()
