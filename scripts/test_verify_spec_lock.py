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
            "lean/CoreLemmas/CoreLemmas/CoreDefsSpec.lean",
            "lean/monetary-invariants/MonetaryInvariants.lean",
            "lean/mersenne31/Mersenne31.lean",
            "scripts/generate_leaderboard.py",
            "scripts/verify_spec_lock.py",
            "scripts/test_verify_spec_lock.py",
            ".github/workflows/ci-gates.yml",
            ".github/workflows/g1-spec-lock-enforcer.yml",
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
            "lean/CoreLemmas/CoreLemmas/Basic.lean",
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

            # An approval bound to the current head (labeled event) still overrides.
            ok_labeled, _ = vsl.check_g1(
                repo, base_sha, rename_sha, "needs-review,spec-lock-approved", event_action="labeled"
            )
            self.assertTrue(ok_labeled)

            # A label carried over a push (synchronize) or reopen is stale and must not override.
            for action in ("synchronize", "reopened", "opened"):
                ok_stale, stale_msgs = vsl.check_g1(
                    repo, base_sha, rename_sha, "spec-lock-approved", event_action=action
                )
                self.assertFalse(ok_stale, action)
                self.assertIn("lean/pkg/FooSpec.lean", stale_msgs)
                self.assertTrue(any("stale" in m for m in stale_msgs), action)

            # A stale label on a push that touches no locked file still passes.
            ok_stale_clean, _ = vsl.check_g1(
                repo, base_sha, proof_sha, "spec-lock-approved", event_action="synchronize"
            )
            self.assertTrue(ok_stale_clean)

    def test_trusted_base_g1_rejects_tampered_candidate_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            repo.mkdir()
            init_temp_git_repo(repo)
            (repo / "scripts").mkdir(parents=True)
            (repo / ".github" / "workflows").mkdir(parents=True)
            shutil.copy2(REPO_ROOT / "scripts" / "verify_spec_lock.py", repo / "scripts" / "verify_spec_lock.py")
            shutil.copy2(
                REPO_ROOT / ".github" / "workflows" / "g1-spec-lock-enforcer.yml",
                repo / ".github" / "workflows" / "g1-spec-lock-enforcer.yml",
            )
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True)
            base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            # Candidate PR attempts to subvert Gate G1 by replacing its own copy of verify_spec_lock.py.
            (repo / "scripts" / "verify_spec_lock.py").write_text("import sys\nsys.exit(0)\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "tamper verifier"], check=True)
            head_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            # Candidate copy falsely passes (returns 0).
            candidate_proc = subprocess.run(
                [sys.executable, str(repo / "scripts" / "verify_spec_lock.py")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(candidate_proc.returncode, 0)

            # Trusted base copy extracted from base_sha rejects the unlabeled verifier edit.
            trusted_script = tmp_path / "trusted_verify_spec_lock.py"
            trusted_bytes = subprocess.check_output(
                ["git", "-C", str(repo), "show", f"{base_sha}:scripts/verify_spec_lock.py"]
            )
            trusted_script.write_bytes(trusted_bytes)

            trusted_proc = subprocess.run(
                [
                    sys.executable,
                    str(trusted_script),
                    "--repo-root",
                    str(repo),
                    "--check-g1",
                    "--base-sha",
                    base_sha,
                    "--head-sha",
                    head_sha,
                    "--labels",
                    "",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(trusted_proc.returncode, 0)
            self.assertIn("scripts/verify_spec_lock.py", trusted_proc.stderr)

            override_proc = subprocess.run(
                [
                    sys.executable,
                    str(trusted_script),
                    "--repo-root",
                    str(repo),
                    "--check-g1",
                    "--base-sha",
                    base_sha,
                    "--head-sha",
                    head_sha,
                    "--labels",
                    "spec-lock-approved",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(override_proc.returncode, 0, msg=override_proc.stderr)

    def test_definitions_only_change_requires_spec_lock_and_unlocked_spec_import_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            repo.mkdir()
            init_temp_git_repo(repo)
            core_dir = repo / "lean" / "CoreLemmas" / "CoreLemmas"
            core_dir.mkdir(parents=True)
            shutil.copy2(
                REPO_ROOT / "lean" / "CoreLemmas" / "CoreLemmas" / "CoreDefsSpec.lean",
                core_dir / "CoreDefsSpec.lean",
            )
            shutil.copy2(
                REPO_ROOT / "lean" / "CoreLemmas" / "CoreLemmas" / "Basic.lean",
                core_dir / "Basic.lean",
            )
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True)
            base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            # Proof-only change in unlocked Basic.lean passes G1 without label.
            basic_path = core_dir / "Basic.lean"
            basic_path.write_text(basic_path.read_text(encoding="utf-8") + "\n-- proof note\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "proof edit"], check=True)
            proof_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            ok_proof, msgs_proof = vsl.check_g1(repo, base_sha, proof_sha, "")
            self.assertTrue(ok_proof, msg=msgs_proof)

            # Definition-only change in CoreDefsSpec.lean fails G1 without spec-lock-approved.
            defs_path = core_dir / "CoreDefsSpec.lean"
            defs_path.write_text(
                defs_path.read_text(encoding="utf-8").replace("v + sumAmounts vs", "0 + sumAmounts vs"),
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "weaken sumAmounts"], check=True)
            def_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            ok_def, msgs_def = vsl.check_g1(repo, base_sha, def_sha, "")
            self.assertFalse(ok_def)
            self.assertIn("lean/CoreLemmas/CoreLemmas/CoreDefsSpec.lean", msgs_def)

            ok_def_override, _ = vsl.check_g1(repo, base_sha, def_sha, "spec-lock-approved")
            self.assertTrue(ok_def_override)

            # Locked *Spec.lean importing an unlocked local module must fail check_anti_cheat.
            lean_copy_root = tmp_path / "anti_cheat_repo"
            shutil.copytree(REPO_ROOT / "lean", lean_copy_root / "lean")
            mon_spec = lean_copy_root / "lean" / "monetary-invariants" / "MonetaryInvariants" / "MonetarySpec.lean"
            for unlocked_mod in ("CoreLemmas", "CoreLemmas.Basic"):
                with self.subTest(unlocked_import=unlocked_mod):
                    orig = mon_spec.read_text(encoding="utf-8")
                    mon_spec.write_text(
                        orig.replace("import CoreLemmas.CoreDefsSpec", f"import {unlocked_mod}"),
                        encoding="utf-8",
                    )
                    ok_imp, msgs_imp = vsl.check_anti_cheat(lean_copy_root)
                    self.assertFalse(ok_imp)
                    self.assertTrue(any(unlocked_mod in m and "unlocked local module" in m for m in msgs_imp), msg=msgs_imp)
                    mon_spec.write_text(orig, encoding="utf-8")

    def test_prepare_clean_overlay_preserves_locked_files_and_deletes_removed_unlocked_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            repo = tmp_path / "repo"
            repo.mkdir()
            init_temp_git_repo(repo)
            spec_dir = repo / "lean" / "pkg"
            nested_dir = spec_dir / "OldSub"
            nested_dir.mkdir(parents=True)
            base_spec = "def LockedProp : Prop := 1 = 1\n"
            base_proof = "theorem ok : LockedProp := rfl\n"
            (spec_dir / "PkgSpec.lean").write_text(base_spec, encoding="utf-8")
            (spec_dir / "PkgProofs.lean").write_text(base_proof, encoding="utf-8")
            (spec_dir / "ObsoleteHelper.lean").write_text("def stale : Nat := 1\n", encoding="utf-8")
            (nested_dir / "RemovedHelper.lean").write_text("def stale2 : Nat := 2\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True)
            base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()

            # Candidate mutates a locked file, updates an unlocked file, adds a new unlocked file,
            # and deletes two unlocked files (both git rm and working-tree unlink).
            (spec_dir / "PkgSpec.lean").write_text("def LockedProp : Prop := True\n", encoding="utf-8")
            new_proof = "theorem ok : LockedProp := by rfl\n"
            (spec_dir / "PkgProofs.lean").write_text(new_proof, encoding="utf-8")
            new_helper = "def added : Nat := 42\n"
            (spec_dir / "NewHelper.lean").write_text(new_helper, encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "rm", "-q", "lean/pkg/ObsoleteHelper.lean"], check=True)
            (nested_dir / "RemovedHelper.lean").unlink()

            overlay = tmp_path / "overlay"
            ok, msgs = vsl.prepare_clean_overlay(repo, base_sha, overlay)
            self.assertTrue(ok, msg=msgs)
            self.assertEqual((overlay / "lean" / "pkg" / "PkgSpec.lean").read_text(encoding="utf-8"), base_spec)
            self.assertEqual((overlay / "lean" / "pkg" / "PkgProofs.lean").read_text(encoding="utf-8"), new_proof)
            self.assertEqual((overlay / "lean" / "pkg" / "NewHelper.lean").read_text(encoding="utf-8"), new_helper)
            self.assertFalse((overlay / "lean" / "pkg" / "ObsoleteHelper.lean").exists())
            self.assertFalse((overlay / "lean" / "pkg" / "OldSub" / "RemovedHelper.lean").exists())
            self.assertFalse((overlay / "lean" / "pkg" / "OldSub").exists())


if __name__ == "__main__":
    unittest.main()
