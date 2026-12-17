"""Run python3 -m unittest discover -s scripts -p test_lean_check.py."""
import tempfile
import unittest
from pathlib import Path

import lean_check as m


def touch(root: Path, *paths: str) -> None:
    for p in paths:
        (root / p).parent.mkdir(parents=True, exist_ok=True)
        (root / p).write_text("")


LAKEFILE = """
@[default_target]
lean_lib Pkg where
  roots := #[`Pkg]

@[default_target]
lean_exe axioms where
  root := `Axioms
  supportInterpreter := true

lean_exe «export-vectors» where
  root := `ExportVectors
"""


class CoverageTests(unittest.TestCase):
    def test_all_modules_built(self):
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "AxiomCheck.lean", "Axioms.lean", "ExportVectors.lean", "Pkg.lean",
                  "Pkg/Spec.lean", ".lake/packages/Dep/Dep.lean",
                  ".lake/build/lib/lean/Pkg.olean", ".lake/build/lib/lean/Pkg/Spec.olean")
            (pkg / "lakefile.lean").write_text(LAKEFILE)
            self.assertEqual(m.uncovered(pkg), [])
            self.assertEqual(set(m.modules(pkg)), {Path("Pkg.lean"), Path("Pkg/Spec.lean")})

    def test_exe_roots_lean_and_toml(self):
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            (pkg / "lakefile.lean").write_text(LAKEFILE)
            self.assertEqual(m.exe_roots(pkg), {"Axioms", "ExportVectors"})
            (pkg / "lakefile.lean").unlink()
            (pkg / "lakefile.toml").write_text('[[lean_exe]]\nname = "axioms"\nroot = "Axioms"\n')
            self.assertEqual(m.exe_roots(pkg), {"Axioms"})

    def test_exe_roots_follow_lake_syntax(self):
        cases = {
            "lakefile.lean": [
                ("/-\n  root := `Pkg.Orphan\n-/\n-- root := `Pkg.Other\n", set()),
                ("lean_exe Axioms\n", {"Axioms"}),
                ("lean_exe «export-vectors» where root := `«ExportVectors»\n", {"ExportVectors"}),
                ('lean_exe tool where\n  moreLeanArgs := #["--x"]\n  root := `Tool\n', {"Tool"}),
            ],
            "lakefile.toml": [
                ("[[lean_exe]]\nname = 'axioms'\nroot = 'Axioms'\n", {"Axioms"}),
                ('[[lean_exe]]\nname = "Axioms"\n', {"Axioms"}),
                ('[[lean_lib]]\nname = "Pkg"\nroot = "Pkg.Orphan"\n', set()),
            ],
        }
        for cfg, pairs in cases.items():
            for text, roots in pairs:
                with self.subTest(cfg=cfg, text=text), tempfile.TemporaryDirectory() as d:
                    (Path(d) / cfg).write_text(text)
                    self.assertEqual(m.exe_roots(Path(d)), roots)

    def test_commented_root_does_not_hide_a_module(self):
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "Pkg.lean", "Pkg/Orphan.lean", ".lake/build/lib/lean/Pkg.olean")
            (pkg / "lakefile.lean").write_text("/-\n  root := `Pkg.Orphan\n-/\n")
            self.assertEqual(m.uncovered(pkg), ["Pkg/Orphan.lean"])

    def test_fails_closed_without_modules(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(m.main([d]), 1)
            self.assertEqual(m.main([str(Path(d) / "missing")]), 1)

    def test_module_outside_default_targets(self):
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "Pkg.lean", "Pkg/Spec.lean", "Pkg/Orphan.lean",
                  ".lake/build/lib/lean/Pkg.olean", ".lake/build/lib/lean/Pkg/Spec.olean")
            self.assertEqual(m.uncovered(pkg), ["Pkg/Orphan.lean"])

    def test_nested_text_manifest_name_is_still_checked(self):
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "Pkg/AxiomCheck.lean")
            self.assertEqual(m.uncovered(pkg), ["Pkg/AxiomCheck.lean"])


if __name__ == "__main__":
    unittest.main()
