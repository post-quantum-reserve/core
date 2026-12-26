"""Check the fault lists in lean/faults and what scripts/spec_faults.py says about a fault."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spec_faults  # noqa: E402

ROOT = spec_faults.ROOT
# The specs of the block rules (wave 2 §6.1). Each needs a list.
RULE_SPECS = {"AsertSpec", "ChainSpec", "CodecSpec", "DomainMerkleSpec", "EmissionSpec", "SpendSpec",
              "ValidBlockSpec", "WeightSpec"}

TOY = "limit := 5\nrow := 7\ncol := 3\nother := 9\nspare := 1\n"
STAND_IN = """#!{python}
import os, subprocess, sys
text = open("Toy/ToySpec.lean").read()
verb, target = sys.argv[1], (sys.argv + [""])[2]
if "spare := 2" in text:
    {planted}
if verb == "exe":
    if "row := 0" in text:
        sys.exit("a check of the exporter fails")
    row, line = ("row 7", "row := 7") if target == "export-row" else ("col 3", "col := 3")
    print(row if line in text else "changed")
elif target == "export-row" and "other := 8" in text:
    sys.exit("error: Toy/OtherProofs.lean:2:2: this exporter imports a broken proof")
elif target == "Toy.ToySpec" and "broken" in text:
    sys.exit("error: Toy/ToySpec.lean:1:0: unexpected token")
elif target in ("Toy.ToyProofs", "") and "limit := 5" not in text:
    sys.exit("error: Toy/ToyProofs.lean:3:2: unsolved goals")
elif target == "Toy" and "other := 9" not in text:
    sys.exit("error: Toy/OtherProofs.lean:2:2: unsolved goals")
"""


def fault_of(old: str, new: str) -> dict:
    return {"name": "x", "edits": [[old, new]]}


LIMIT = fault_of("limit := 5", "limit := 6")
ROW = fault_of("row := 7", "row := 8")
UNNOTICED = fault_of("spare := 1", "spare := 2")
BROKEN = fault_of("spare := 1", "broken")


class ListTests(unittest.TestCase):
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
            "unknown key": {"name": "x", "edits": first["edits"], "why": "x"},
            "occurs 2 times": {"name": "x", "edits": [[first["edits"][0][0], "twice twice"], ["twice", "a"]]},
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


class RunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        """A package with a stand-in for lake, so this needs no Lean."""
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.tmp = Path(folder.name)
        self.package = self.tmp / "lean/toy"
        (self.package / "Toy").mkdir(parents=True)
        (self.package / "Toy/ToySpec.lean").write_text(TOY, encoding="utf-8")
        (self.package / "Toy/NextSpec.lean").write_text("next := 1\n", encoding="utf-8")
        (self.package / "Toy/ToyProofs.lean").write_text(
            "theorem first : True := by\n  trivial\nprivate theorem limit_is_five : x := by\n", encoding="utf-8")
        (self.package / "Toy/OtherProofs.lean").write_text("theorem later : x := by\n  simp\n", encoding="utf-8")
        self.vectors = [self.tmp / "row.json", self.tmp / "col.json"]
        self.vectors[0].write_text("row 7\n", encoding="utf-8")
        self.vectors[1].write_text("col 3\n", encoding="utf-8")
        self.data = {"spec": "lean/toy/Toy/ToySpec.lean", "proofs": ["Toy.ToyProofs"],
                     "vectors": {"export-row": str(self.vectors[0]), "export-col": str(self.vectors[1])}}
        self.lake()
        for patch in (mock.patch.dict(os.environ, PATH=f"{self.tmp}{os.pathsep}{os.environ['PATH']}"),
                      mock.patch.object(spec_faults, "ROOT", self.tmp)):
            patch.start()
            self.addCleanup(patch.stop)

    def lake(self, planted: str = "") -> None:
        """Write the stand-in. `planted` runs only while the fault UNNOTICED is in the spec."""
        script = STAND_IN.format(python=sys.executable, planted=planted or "pass")
        (self.tmp / "lake").write_text(script, encoding="utf-8")
        (self.tmp / "lake").chmod(0o755)

    def run_quietly(self, *faults: dict) -> int:
        with contextlib.redirect_stdout(io.StringIO()):
            return spec_faults.run(self.data, list(faults), 1)

    def test_verdicts(self) -> None:
        for fault, expected in (
            (LIMIT, ("only proofs broke", "limit_is_five")),
            (ROW, ("caught", f"vectors: {self.vectors[0]}")),
            (fault_of("row := 7", "row := 0"), ("caught", f"vectors: {self.vectors[0]}")),
            (fault_of("col := 3", "col := 4"), ("caught", f"vectors: {self.vectors[1]}")),
            (fault_of("other := 9", "other := 8"), ("only proofs broke", "later")),
            (UNNOTICED, ("survives", "")),
            (BROKEN, ("does not compile", "Toy/ToySpec.lean:1:0: unexpected token")),
        ):
            with self.subTest(fault["edits"]):
                self.assertEqual(spec_faults.verdict(self.package.parent, self.data, fault), expected)
                self.assertEqual((self.package / "Toy/ToySpec.lean").read_text(encoding="utf-8"), TOY)

    def test_a_dead_process_is_never_caught(self) -> None:
        for cause, code in {
            # `lake exe` reports a killed exporter as 128 + the signal, not as a signal.
            "exit code 137": "if verb == 'exe': sys.exit(137)",
            "exit code -9": "if target == 'Toy.ToyProofs': os.kill(os.getpid(), 9)",
            "exited with code 137": "if target == 'Toy.ToyProofs': "
                                    "sys.exit('error: Toy/ToyProofs.lean:3:2: x\\nerror: Lean exited with code 137')",
            "no space": "if target == 'Toy.ToyProofs': sys.exit('error: no space left on device')",
        }.items():
            with self.subTest(cause):
                self.lake(code)
                result, detail = spec_faults.verdict(self.package.parent, self.data, UNNOTICED)
                self.assertEqual(result, "unclear")
                self.assertIn(cause, detail)
                # Whatever the list says, nothing is known about this fault.
                self.assertEqual(self.run_quietly(UNNOTICED), 1)
                self.assertEqual(self.run_quietly({**UNNOTICED, "same_rule": "unused"}), 1)

    def test_a_timeout_stops_what_lake_started(self) -> None:
        # The child would write `late` into a folder that holds the next fault by then.
        late = self.tmp / "late"
        self.lake(f"if target == 'Toy.ToyProofs': subprocess.run(['sh', '-c', 'sleep 3; touch {late}'])")
        with mock.patch.object(spec_faults, "TIMEOUT", 1):
            result, detail = spec_faults.verdict(self.package.parent, self.data, UNNOTICED)
        self.assertEqual(result, "unclear")
        self.assertIn("took over 1 s", detail)
        time.sleep(3)
        self.assertFalse(late.exists())

    def test_gaps(self) -> None:
        self.assertEqual(self.run_quietly(UNNOTICED, BROKEN, ROW, LIMIT), 2)
        for fault, gaps in ((UNNOTICED, 0), (LIMIT, 0), (ROW, 1), (BROKEN, 1)):
            with self.subTest(fault["edits"]):
                self.assertEqual(self.run_quietly({**fault, "same_rule": "a reason"}), gaps)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            spec_faults.run(self.data, [ROW, LIMIT, UNNOTICED], 1)
        self.assertEqual([line[:4] for line in output.getvalue().splitlines()[:3]], ["ok  ", "?   ", "GAP "])
        # With stale vectors every fault would look caught, so nothing may run.
        self.vectors[1].write_text("col 4\n", encoding="utf-8")
        with self.assertRaisesRegex(SystemExit, "update the vectors first"):
            self.run_quietly(ROW)
        self.vectors[1].write_text("col 3\n", encoding="utf-8")
        for tree, message in ((TOY.replace("limit := 5", "limit := 6"), "does not build"),
                              (TOY.replace("spare := 1", "spare := 2"), "no space")):
            with self.subTest(message), self.assertRaisesRegex(SystemExit, message):
                self.lake("sys.exit('error: no space left on device')")
                (self.package / "Toy/ToySpec.lean").write_text(tree, encoding="utf-8")
                self.run_quietly(fault_of("other := 9", "other := 8"))

    def test_exit_code(self) -> None:
        lists = self.tmp / "faults"
        lists.mkdir()
        following = {**fault_of("next := 1", "next := 2"), "same_rule": "unused"}
        for name, fault in (("ToySpec", UNNOTICED), ("NextSpec", following)):
            data = {**self.data, "spec": f"lean/toy/Toy/{name}.lean", "faults": [fault]}
            (lists / f"{name}.json").write_text(json.dumps(data), encoding="utf-8")
        for arguments, code in ((["ToySpec", "NextSpec"], 1), (["NextSpec"], 0), ([], 1), (["--check"], 0),
                                (["ToySpec", "-k", "no such name"], 0), (["NoSpec"], 2)):
            with self.subTest(arguments), mock.patch.object(spec_faults, "LISTS", lists), \
                    mock.patch.object(sys, "argv", ["spec_faults.py", *arguments]), \
                    contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(spec_faults.main(), code)


if __name__ == "__main__":
    unittest.main()
