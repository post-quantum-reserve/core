"""Plant false proofs and check that every Axioms.lean refuses them (L-261216-7tvl).

An `unsafe def` can "prove" anything by calling itself. Lean reports no unusual axioms for it, and
an export for the external checkers leaves it out. So an audit that reads only the axioms accepts
it: each Axioms.lean must also require a theorem. And a theorem can rest on an unproved one, over the
axiom `sorryAx`, also in another package. So each must check the axioms of every theorem it names.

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


def unproved(name: str) -> str:
    """A theorem that rests on `sorry` and on a new axiom."""
    return f"axiom Planted.new : False\ntheorem {name} : False := (⟨Planted.new, sorry⟩ : False ∧ False).1\n"


def audited_module(audit: Path) -> str:
    """The module that an Axioms.lean loads and checks."""
    found = re.findall(r"importModules #\[\{ module := `(\w+) \}\]", audit.read_text(encoding="utf-8"))
    if len(found) != 1:
        raise AssertionError(f"{audit}: expected one importModules call, found {found}")
    return found[0]


def audited_theorems(audit: Path) -> dict[str, str | None]:
    """The theorems that a verification/*/Axioms.lean names, each with its statement if it has one."""
    text, name = audit.read_text(encoding="utf-8"), rf"`({audited_module(audit)}(?:\.\w+)+)"
    # `thm, `stmt in a list of claims, or two definitions `thm` and `stmt`
    names: dict[str, str | None] = dict(re.findall(rf"{name}(?:,|\ndef stmt : Name :=)\s*{name[:-1]}Stmt)", text))
    # Every other name that is not a module of the package must be a theorem without a statement.
    return names | {other: None for other in re.findall(name, text) if other not in {*names, *names.values()}
                    and not (audit.parent / f"{other.replace('.', '/')}.lean").exists()}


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
              lean_path: str = "", other: str = "") -> subprocess.CompletedProcess[str]:
        """Compile `other` as a module outside the package and `source` as the module that `audit`
        loads, then run the audit on it."""
        module = audited_module(audit)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            if lean_path:
                # Lean looks for all modules under a root in the first folder that has the root.
                (path / module).symlink_to(audit.parent / ".lake/build/lib/lean" / module)
            shutil.copy(audit.with_name("lean-toolchain"), path)  # elan reads it
            (path / "AxiomCheck.lean").write_text(manifest, encoding="utf-8")
            env = {"LEAN_PATH": f"{tmp}{os.pathsep}{lean_path}" if lean_path else tmp}
            for name, text in (("Other", other), (module, source)):
                (path / f"{name}.lean").write_text(text, encoding="utf-8")
                built = self.command("lean", "-o", f"{name}.olean", f"{name}.lean", cwd=path, **env)
                self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            return self.command("lean", "--run", str(audit), cwd=path, **env)

    def test_lean_packages(self) -> None:
        """Audit each package as it is, with one more theorem in its root module and AxiomCheck.lean."""
        # open-challenges has statements only
        packages = sorted({path.parent for path in ROOT.glob("lean/*/lakefile.*")} - {ROOT / "lean/open-challenges"})
        self.assertTrue(packages)
        for package in packages:
            with self.subTest(package=package.name):
                manifest, audit = package / "AxiomCheck.lean", package / "Axioms.lean"
                self.lake(package, "build")
                lean_path = self.lake(package, "env", "printenv", "LEAN_PATH")
                root = (package / f"{audited_module(audit)}.lean").read_text(encoding="utf-8") + "\n"
                listed = manifest.read_text(encoding="utf-8") + "\n#print axioms Planted.claim\n"

                done = self.audit(audit, root + theorem("Planted.claim"), listed, lean_path)
                self.assertEqual(done.returncode, 0, done.stderr)
                self.assertIn("'Planted.claim' depends on axioms: []", done.stdout)

                for proof, errors in ((false_proof, ["not a theorem"]), (unproved, ["sorryAx", "Planted.new"])):
                    done = self.audit(audit, root + proof("Planted.claim"), listed, lean_path)
                    self.assertEqual(done.returncode, 1, f"accepted a false proof: {errors}")
                    for error in errors:
                        self.assertRegex(done.stderr, rf"Planted\.claim: .*\b{re.escape(error)}\b")

    def stand_in(self, audit: Path, proofs: dict[str, str], other: str = "") -> str:
        """What the audit says about a module that has only the theorems and their statements. Each
        theorem proves `True`, except those in `proofs`."""
        source = "import Other\n"
        for name, stmt in audited_theorems(audit).items():
            source += f"def {stmt} : Prop := {name not in proofs}\n" if stmt else ""
            source += proofs.get(name, theorem(name, stmt or "True"))
        done = self.audit(audit, source, other=other)
        self.assertEqual(done.returncode, 1)  # The stand-in lacks what the statements are about.
        return done.stderr

    def test_verification_packages(self) -> None:
        """These need Mathlib, so audit a stand-in."""
        # Axioms.lean of rules-aeneas reads no proof. test_rules_aeneas_check.py plants one for its check.sh.
        packages = sorted({path.parent for path in ROOT.glob("verification/*/lakefile.*")}
                          - {ROOT / "verification/rules-aeneas"})
        self.assertTrue(packages)
        for package in packages:
            with self.subTest(package=package.name):
                audit = package / "Axioms.lean"
                claims = {name: stmt or "False" for name, stmt in audited_theorems(audit).items()}
                self.assertTrue(claims)
                errors = self.stand_in(audit, {})
                self.assertNotIn("not a theorem", errors)
                self.assertNotIn("sorryAx", errors)

                errors = self.stand_in(audit, {name: false_proof(name, claim) for name, claim in claims.items()})
                for name, claim in claims.items():
                    self.assertIn(f"{name} is not a theorem", errors)
                    # One at a time, because an audit may name only the axiom.
                    proof = f"theorem {name} : {claim} := Other.claim\n"
                    found = self.stand_in(audit, {name: proof}, unproved("Other.claim"))
                    self.assertIn("sorryAx", found, name)
                    self.assertIn("Planted.new", found, name)


if __name__ == "__main__":
    unittest.main()
