"""Plant a false proof and check that every Axioms.lean refuses it (L-261216-7tvl).

An `unsafe def` can "prove" anything by calling itself. Lean reports no unusual axioms for it, and
an export for the external checkers leaves it out. So an audit that reads only the axioms accepts
it: each Axioms.lean must also require a theorem.

    python3 -I scripts/test_axiom_audits.py

The tests need Lean. Without it they are skipped, or fail if LEAN_CHECK_REQUIRE_LAKE=1.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def theorem(name: str, claim: str = "True") -> str:
    return f"theorem {name} : {claim} := trivial\n"


def false_proof(name: str, claim: str = "False") -> str:
    return f"set_option linter.defProp false in\nunsafe def {name} : {claim} := {name}\n"


def audited_module(audit: Path) -> str:
    """The module that an Axioms.lean loads and checks."""
    found = re.findall(r"importModules #\[\{ module := `(\w+) \}\]", audit.read_text(encoding="utf-8"))
    if len(found) != 1:
        raise AssertionError(f"{audit}: expected one importModules call, found {found}")
    return found[0]


def audited_theorems(audit: Path) -> dict[str, str | None]:
    """The theorems that a verification/*/Axioms.lean names, each with its statement if it has one."""
    text, name = audit.read_text(encoding="utf-8"), rf"`({audited_module(audit)}\.\w+)"
    # `thm, `stmt in a list of claims, or two definitions `thm` and `stmt`
    names: dict[str, str | None] = dict(re.findall(rf"{name}(?:,|\ndef stmt : Name :=)\s*{name[:-1]}Stmt)", text))
    if required := re.search(r"def required : List Name := \[(.*?)\]", text, re.DOTALL):
        names |= dict.fromkeys(re.findall(name, required[1]))
    return names


class AxiomAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        if not (shutil.which("lake") and shutil.which("lean")):
            if os.environ.get("LEAN_CHECK_REQUIRE_LAKE") == "1":
                self.fail("LEAN_CHECK_REQUIRE_LAKE=1 but Lean is not on PATH")
            self.skipTest("Lean not on PATH")

    def command(self, *args: str, cwd: Path, **env: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(args, cwd=cwd, env=os.environ | env, capture_output=True, text=True, check=False)

    def lake(self, package: Path, *args: str) -> str:
        done = self.command("lake", *args, cwd=package)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        return done.stdout.strip()

    def audit(self, audit: Path, source: str, manifest: str = "",
              lean_path: str = "") -> subprocess.CompletedProcess[str]:
        """Compile `source` as the module that `audit` loads, then run the audit on it."""
        module = audited_module(audit)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            if lean_path:
                # Lean looks for all modules under a root in the first folder that has the root.
                (path / module).symlink_to(audit.parent / ".lake/build/lib/lean" / module)
            shutil.copy(audit.with_name("lean-toolchain"), path)  # elan reads it
            (path / "AxiomCheck.lean").write_text(manifest, encoding="utf-8")
            (path / f"{module}.lean").write_text(source, encoding="utf-8")
            env = {"LEAN_PATH": f"{tmp}{os.pathsep}{lean_path}" if lean_path else tmp}
            built = self.command("lean", "-o", f"{module}.olean", f"{module}.lean", cwd=path, **env)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            return self.command("lean", "--run", str(audit), cwd=path, **env)

    def test_lean_packages(self) -> None:
        """Audit each package as it is, with one more theorem in its root module and AxiomCheck.lean."""
        manifests = sorted(ROOT.glob("lean/*/AxiomCheck.lean"))
        self.assertTrue(manifests)
        for manifest in manifests:
            with self.subTest(package=manifest.parent.name):
                package, audit = manifest.parent, manifest.with_name("Axioms.lean")
                self.lake(package, "build")
                lean_path = self.lake(package, "env", "printenv", "LEAN_PATH")
                root = (package / f"{audited_module(audit)}.lean").read_text(encoding="utf-8") + "\n"
                listed = manifest.read_text(encoding="utf-8") + "\n#print axioms Planted.claim\n"

                done = self.audit(audit, root + theorem("Planted.claim"), listed, lean_path)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIn("'Planted.claim' depends on axioms: []", done.stdout)

                done = self.audit(audit, root + false_proof("Planted.claim"), listed, lean_path)
                self.assertEqual(done.returncode, 1, "accepted a false proof")
                self.assertIn("Planted.claim: not a theorem", done.stderr)

    def test_verification_packages(self) -> None:
        """These need Mathlib, so audit a stand-in that has only the theorems and their statements."""
        audits = sorted(ROOT.glob("verification/*/Axioms.lean"))
        self.assertTrue(audits)
        for audit in audits:
            with self.subTest(package=audit.parent.name):
                names = audited_theorems(audit)
                self.assertTrue(names)
                for claim, proof in (("True", theorem), ("False", false_proof)):
                    done = self.audit(audit, "".join(
                        f"def {stmt} : Prop := {claim}\n{proof(name, stmt)}" if stmt else proof(name)
                        for name, stmt in names.items()))
                    self.assertEqual(done.returncode, 1)  # The stand-in lacks what the statements are about.
                    for name in names:
                        self.assertEqual(f"{name} is not a theorem" in done.stderr, proof is false_proof, done.stderr)


if __name__ == "__main__":
    unittest.main()
