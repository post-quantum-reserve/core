"""Unit tests for the pqr-formal-bench manifest and benchmark runner."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent
sys.path.insert(0, str(BENCH_DIR))

import run_benchmark as rb  # noqa: E402


class TestPqrFormalBench(unittest.TestCase):
    def test_manifest_is_valid(self) -> None:
        manifest = rb.load_manifest()
        errors = rb.validate_manifest(manifest, repo_root=REPO_ROOT)
        self.assertEqual(errors, [], f"Unexpected manifest errors: {errors}")
        self.assertGreaterEqual(len(manifest["tasks"]), 20)

    def test_strip_comments_and_strings_handles_nested_blocks(self) -> None:
        sample = (
            "-- sorry in line comment\n"
            "/- outer /- inner axiom sorry -/ native_decide -/\n"
            'def s : String := "sorry unsafe axiom"\n'
            "theorem real_ok : True := trivial\n"
        )
        cleaned = rb.strip_lean_comments_and_strings(sample)
        self.assertIsNone(rb.FORBIDDEN_TOKEN_RE.search(cleaned))
        self.assertIn("theorem real_ok", cleaned)

        char_lit_sample = "def q : Char := '\"'\ntheorem hidden : False := by sorry\n"
        cleaned_char = rb.strip_lean_comments_and_strings(char_lit_sample)
        self.assertIsNotNone(rb.FORBIDDEN_TOKEN_RE.search(cleaned_char))

    def test_anti_cheat_catches_forbidden_tokens(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = root / "BadProof.lean"
            bad.write_text(
                "theorem cheat : False := by\n  sorry\n",
                encoding="utf-8",
            )
            res = rb.scan_lean_anti_cheat([bad], repo_root=root)
            self.assertEqual(res["status"], "fail")
            self.assertEqual(res["findings"][0]["token"], "sorry")
            self.assertEqual(res["findings"][0]["line"], 2)

    def test_anti_cheat_preserves_token_boundaries_across_block_comments(self) -> None:
        cases = [
            ("theorem unfinished : True := by/- pending proof -/sorry\n", "sorry", 1),
            ("theorem reverse_order : True := sorry/- ok -/trivial\n", "sorry", 1),
            ("theorem nested : True := by/- outer /- inner -/ comment -/sorry\n", "sorry", 1),
            ("theorem multiline : True := by/-\n  line1\n-/sorry\n", "sorry", 3),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for idx, (source, expected_token, expected_line) in enumerate(cases):
                path = root / f"Boundary{idx}.lean"
                path.write_text(source, encoding="utf-8")
                res = rb.scan_lean_anti_cheat([path], repo_root=root)
                self.assertEqual(res["status"], "fail", source)
                self.assertEqual(res["findings"][0]["token"], expected_token, source)
                self.assertEqual(res["findings"][0]["line"], expected_line, source)

    def test_all_repo_proof_files_pass_anti_cheat(self) -> None:
        manifest = rb.load_manifest()
        proof_files = sorted(
            {
                REPO_ROOT / rel
                for task in manifest["tasks"]
                for rel in task["editable_proof_files"]
            }
        )
        res = rb.scan_lean_anti_cheat(proof_files, repo_root=REPO_ROOT)
        self.assertEqual(res["status"], "pass", f"Anti-cheat findings: {res['findings']}")

    def test_missing_lake_never_fakes_pass(self) -> None:
        manifest = rb.load_manifest()
        task = manifest["tasks"][0]
        with mock.patch("shutil.which", return_value=None):
            res_soft = rb.evaluate_task(task, repo_root=REPO_ROOT, require_all_tools=False, skip_rust=True)
            self.assertEqual(res_soft["status"], "incomplete")
            self.assertEqual(res_soft["reward"], 0)
            self.assertEqual(res_soft["checks"]["lean_build"]["status"], "skipped_missing_tool")

            res_strict = rb.evaluate_task(task, repo_root=REPO_ROOT, require_all_tools=True, skip_rust=True)
            self.assertEqual(res_strict["status"], "fail")
            self.assertEqual(res_strict["reward"], 0)
            self.assertEqual(res_strict["checks"]["lean_build"]["status"], "fail")

    def test_cli_validate_and_list(self) -> None:
        val_proc = subprocess.run(
            [sys.executable, str(BENCH_DIR / "run_benchmark.py"), "--validate-manifest"],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(val_proc.returncode, 0, val_proc.stderr)
        self.assertIn("Manifest valid:", val_proc.stdout)

        list_proc = subprocess.run(
            [sys.executable, str(BENCH_DIR / "run_benchmark.py"), "--list"],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(list_proc.returncode, 0, list_proc.stderr)
        self.assertIn("monetary.supply_cap_bound", list_proc.stdout)

    def test_cli_jsonl_output_is_valid_json(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                str(BENCH_DIR / "run_benchmark.py"),
                "--task",
                "starter.difficulty_clamp_bounds",
                "--skip-rust",
                "--jsonl",
            ],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        line = proc.stdout.strip().splitlines()[0]
        parsed = json.loads(line)
        self.assertEqual(parsed["task_id"], "starter.difficulty_clamp_bounds")
        self.assertIn(parsed["reward"], (0, 1))
        self.assertEqual(parsed["checks"]["anti_cheat"]["status"], "pass")

    def test_skip_rust_on_rust_backed_task_is_incomplete_and_non_scoring(self) -> None:
        manifest = rb.load_manifest()
        task = next(t for t in manifest["tasks"] if t["id"] == "monetary.supply_cap_bound")
        vectors_text = (REPO_ROOT / task["verified_vectors_file"]).read_text(encoding="utf-8")
        ok_proc = subprocess.CompletedProcess(
            args=["lake"], returncode=0, stdout=vectors_text, stderr=""
        )

        with (
            mock.patch("shutil.which", return_value="/usr/bin/fake"),
            mock.patch.object(rb, "_run_cmd", return_value=ok_proc),
        ):
            for strict in (False, True):
                res = rb.evaluate_task(
                    task,
                    repo_root=REPO_ROOT,
                    require_all_tools=strict,
                    skip_rust=True,
                )
                self.assertEqual(res["status"], "incomplete")
                self.assertEqual(res["reward"], 0)
                self.assertFalse(res["scoring_complete"])
                self.assertTrue(res["partial_run"])
                self.assertEqual(res["checks"]["anti_cheat"]["status"], "pass")
                self.assertEqual(res["checks"]["lean_build"]["status"], "pass")
                self.assertEqual(res["checks"]["lean_axioms"]["status"], "pass")
                self.assertEqual(res["checks"]["vector_diff"]["status"], "pass")
                self.assertEqual(res["checks"]["rust_tests"]["status"], "skipped_by_flag")

            jsonl_buf = io.StringIO()
            with contextlib.redirect_stdout(jsonl_buf):
                rc_strict = rb.main(
                    ["--task", "monetary.supply_cap_bound", "--skip-rust", "--require-all-tools", "--jsonl"]
                )
            self.assertEqual(rc_strict, 1)
            strict_row = json.loads(jsonl_buf.getvalue().strip())
            self.assertEqual(strict_row["status"], "incomplete")
            self.assertEqual(strict_row["reward"], 0)
            self.assertTrue(strict_row["partial_run"])
            self.assertFalse(strict_row["scoring_complete"])

            json_buf = io.StringIO()
            with contextlib.redirect_stdout(json_buf):
                rc_soft = rb.main(["--task", "monetary.supply_cap_bound", "--skip-rust", "--json"])
            self.assertEqual(rc_soft, 0)
            summary = json.loads(json_buf.getvalue())
            self.assertEqual(summary["passed_tasks"], 0)
            self.assertEqual(summary["incomplete_tasks"], 1)
            self.assertEqual(summary["failed_tasks"], 0)
            self.assertTrue(summary["partial_run"])
            self.assertFalse(summary["scoring_complete"])


if __name__ == "__main__":
    unittest.main()
