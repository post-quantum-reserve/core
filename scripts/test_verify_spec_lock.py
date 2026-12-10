#!/usr/bin/env python3
"""Unit tests for scripts/verify_spec_lock.py (Python stdlib only)."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_spec_lock as vsl  # noqa: E402


REPO_ROOT = Path(__file__).resolve().parent.parent


def init_temp_git_repo(root: Path) -> None:
    subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)


class VerifySpecLockTests(unittest.TestCase):
    def test_current_repo_passes_anti_cheat(self) -> None:
        ok, msgs = vsl.check_anti_cheat(REPO_ROOT)
        self.assertTrue(ok, msg=f"Unexpected anti-cheat failures: {msgs}")

    def test_comment_and_string_stripper_handles_nested_comments(self) -> None:
        src = (
            "-- sorry axiom native_decide\n"
            "/- outer comment /- nested sorry axiom -/ still in outer admit -/\n"
            '/-- doc comment mentioning sorry and implemented_by -/\n'
            'def msg := "sorryAx unsafe extern"\n'
            "theorem real_ok : True := by trivial\n"
        )
        stripped = vsl.strip_lean_comments_and_strings(src)
        self.assertIsNone(vsl.FORBIDDEN_TOKEN_RE.search(stripped))

        bad_src = (
            "/- comment -/\n"
            "theorem sneaky : False := sorry\n"
        )
        bad_stripped = vsl.strip_lean_comments_and_strings(bad_src)
        match = vsl.FORBIDDEN_TOKEN_RE.search(bad_stripped)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), "sorry")

    def test_anti_cheat_rejects_escape_hatches_and_proof_instances(self) -> None:
        forbidden_snippets = [
            ("sorry", "theorem bad : False := by sorry\n"),
            ("axiom", "axiom cheat : False\n"),
            ("unsafe", "unsafe def bad : Nat := 0\n"),
            ("implemented_by", "@[implemented_by foo] def bad : Nat := 0\n"),
            ("native_decide", "theorem bad : 1 = 1 := by native_decide\n"),
            ("instance", "instance : Inhabited Nat := ⟨0⟩\n"),
            ("instance_attr", "@[instance] def fakeInst : Inhabited Nat := ⟨0⟩\n"),
        ]
        for label, snippet in forbidden_snippets:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                tmp_root = Path(tmp)
                shutil.copytree(REPO_ROOT / "lean", tmp_root / "lean")
                proof_file = (
                    tmp_root
                    / "lean"
                    / "monetary-invariants"
                    / "MonetaryInvariants"
                    / "MonetaryProofs.lean"
                )
                proof_file.write_text(proof_file.read_text(encoding="utf-8") + "\n" + snippet, encoding="utf-8")
                ok, msgs = vsl.check_anti_cheat(tmp_root)
                self.assertFalse(ok, msg=f"Expected failure for {label}, got pass")
                self.assertTrue(any("MonetaryProofs.lean" in m for m in msgs), msg=msgs)

    def test_parity_check_rejects_missing_pin_or_print_axioms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            shutil.copytree(REPO_ROOT / "lean", tmp_root / "lean")
            axiom_check = tmp_root / "lean" / "monetary-invariants" / "AxiomCheck.lean"
            original = axiom_check.read_text(encoding="utf-8")

            # Removing statement-type pin must fail.
            missing_pin = "\n".join(
                line for line in original.splitlines() if "ConservationOfValueStmt" not in line
            )
            axiom_check.write_text(missing_pin + "\n", encoding="utf-8")
            ok, msgs = vsl.check_anti_cheat(tmp_root)
            self.assertFalse(ok)
            self.assertTrue(any("ConservationOfValueStmt" in m for m in msgs), msg=msgs)

            # Removing #print axioms must fail.
            missing_print = "\n".join(
                line for line in original.splitlines() if "#print axioms MonetaryInvariants.conservation_of_value" not in line
            )
            axiom_check.write_text(missing_print + "\n", encoding="utf-8")
            ok2, msgs2 = vsl.check_anti_cheat(tmp_root)
            self.assertFalse(ok2)
            self.assertTrue(any("#print axioms MonetaryInvariants.conservation_of_value" in m for m in msgs2), msg=msgs2)

    def test_g1_path_matcher_and_rename_detection(self) -> None:
        locked_cases = [
            "CONSTITUTION.md",
            "deny.toml",
            "LEDGER.json",
            "INCENTIVES.md",
            "lean/formalization.yaml",
            "scripts/generate_leaderboard.py",
            "scripts/verify_spec_lock.py",
            "scripts/test_verify_spec_lock.py",
            ".github/workflows/ci-gates.yml",
            "vectors/verified_vectors.json",
            "vectors/mersenne31_vectors.json",
            "lean/monetary-invariants/MonetaryInvariants/MonetarySpec.lean",
            "lean/monetary-invariants/Axioms.lean",
            "lean/monetary-invariants/AxiomCheck.lean",
            "lean/monetary-invariants/ExportVectors.lean",
            "lean/monetary-invariants/lakefile.lean",
            "lean/monetary-invariants/lean-toolchain",
            "lean/open-challenges/lakefile.lean",
            "lean/open-challenges/lean-toolchain",
        ]
        for path in locked_cases:
            with self.subTest(locked=path):
                self.assertTrue(vsl.is_locked_path(path))

        unlocked_cases = [
            "lean/monetary-invariants/MonetaryInvariants/MonetaryProofs.lean",
            "lean/mersenne31/Mersenne31/Mersenne31Proofs.lean",
            "lean/CoreLemmas/CoreLemmas/SumLemmas.lean",
            "lean/open-challenges/OpenChallenges/Challenge01_DifficultyClamp.lean",
            "crates/core-types/src/lib.rs",
            "README.md",
        ]
        for path in unlocked_cases:
            with self.subTest(unlocked=path):
                self.assertFalse(vsl.is_locked_path(path))

        # Rename of a locked file to a non-locked path must still be caught by check_g1.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            init_temp_git_repo(repo)
            spec_dir = repo / "lean" / "pkg"
            spec_dir.mkdir(parents=True)
            (spec_dir / "FooSpec.lean").write_text("def X : Prop := True\n", encoding="utf-8")
            (spec_dir / "FooProofs.lean").write_text("theorem t : True := trivial\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True)
            base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            # Non-locked edit only passes G1.
            (spec_dir / "FooProofs.lean").write_text("theorem t : True := by trivial\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "proof edit"], check=True)
            proof_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            ok_proof, _ = vsl.check_g1(repo, base_sha, proof_sha, "")
            self.assertTrue(ok_proof)

            # Renaming FooSpec.lean -> Hacked.lean must fail G1 without spec-lock-approved.
            subprocess.run(
                ["git", "-C", str(repo), "mv", "lean/pkg/FooSpec.lean", "lean/pkg/Hacked.lean"],
                check=True,
            )
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "rename locked spec"], check=True)
            rename_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            ok_rename, msgs = vsl.check_g1(repo, base_sha, rename_sha, "")
            self.assertFalse(ok_rename)
            self.assertIn("lean/pkg/FooSpec.lean", msgs)

            ok_override, _ = vsl.check_g1(repo, base_sha, rename_sha, "needs-review,spec-lock-approved")
            self.assertTrue(ok_override)

    def test_prepare_clean_overlay_preserves_locked_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            repo.mkdir()
            init_temp_git_repo(repo)
            spec_dir = repo / "lean" / "pkg"
            spec_dir.mkdir(parents=True)
            base_spec = "def LockedProp : Prop := 1 = 1\n"
            base_proof = "theorem ok : LockedProp := rfl\n"
            (spec_dir / "PkgSpec.lean").write_text(base_spec, encoding="utf-8")
            (spec_dir / "PkgProofs.lean").write_text(base_proof, encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True)
            base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            # Mutate both a locked file (attempt to weaken spec) and an editable proof file.
            (spec_dir / "PkgSpec.lean").write_text("def LockedProp : Prop := True\n", encoding="utf-8")
            new_proof = "theorem ok : LockedProp := by rfl\n"
            (spec_dir / "PkgProofs.lean").write_text(new_proof, encoding="utf-8")

            overlay = tmp_path / "overlay"
            ok, msgs = vsl.prepare_clean_overlay(repo, base_sha, overlay)
            self.assertTrue(ok, msg=msgs)
            self.assertEqual((overlay / "lean" / "pkg" / "PkgSpec.lean").read_text(encoding="utf-8"), base_spec)
            self.assertEqual((overlay / "lean" / "pkg" / "PkgProofs.lean").read_text(encoding="utf-8"), new_proof)


if __name__ == "__main__":
    unittest.main()
