"""Unit tests for the zero-human-trust self-verification bootstrap tool."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TOOL_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOL_DIR.parent.parent
sys.path.insert(0, str(TOOL_DIR))

import verify_protocol as vp  # noqa: E402


class TestSelfVerifyProtocol(unittest.TestCase):
    def test_fingerprint_is_deterministic_and_complete(self) -> None:
        fp1 = vp.compute_protocol_fingerprint(REPO_ROOT)
        fp2 = vp.compute_protocol_fingerprint(REPO_ROOT)
        self.assertEqual(fp1["status"], "pass")
        self.assertEqual(fp1["missing_files"], [])
        self.assertEqual(fp1["protocol_artifact_digest"], fp2["protocol_artifact_digest"])
        self.assertIn("CONSTITUTION.md", fp1["files"])
        self.assertIn("deny.toml", fp1["files"])
        self.assertIn("vectors/verified_vectors.json", fp1["files"])
        self.assertIn("vectors/mersenne31_vectors.json", fp1["files"])

    def test_fingerprint_detects_single_byte_spec_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "CONSTITUTION.md").write_text("# Constitution\n", encoding="utf-8")
            (root / "deny.toml").write_text('allow = ["MIT"]\n', encoding="utf-8")
            (root / "Cargo.lock").write_text("# lock\n", encoding="utf-8")
            spec_dir = root / "lean" / "demo"
            spec_dir.mkdir(parents=True)
            spec_file = spec_dir / "DemoSpec.lean"
            spec_file.write_text("def Cap := 21000000\n", encoding="utf-8")
            vec_dir = root / "vectors"
            vec_dir.mkdir()
            (vec_dir / "demo.json").write_text("{}\n", encoding="utf-8")

            before = vp.compute_protocol_fingerprint(root)
            spec_file.write_text("def Cap := 21000001\n", encoding="utf-8")
            after = vp.compute_protocol_fingerprint(root)

            self.assertNotEqual(before["specs_digest"], after["specs_digest"])
            self.assertNotEqual(
                before["protocol_artifact_digest"], after["protocol_artifact_digest"]
            )
            self.assertEqual(before["vectors_digest"], after["vectors_digest"])

    def test_missing_tools_never_claim_verified(self) -> None:
        with mock.patch("shutil.which", return_value=None):
            soft = vp.run_self_verification(REPO_ROOT, require_all_tools=False)
            self.assertFalse(soft["verified"])
            self.assertFalse(soft["has_failure"])
            self.assertEqual(soft["gates"]["g2_lean4_axioms"]["status"], "skipped_missing_tool")

            strict = vp.run_self_verification(REPO_ROOT, require_all_tools=True)
            self.assertFalse(strict["verified"])
            self.assertTrue(strict["has_failure"])
            self.assertEqual(strict["gates"]["g2_lean4_axioms"]["status"], "fail")

    def test_discover_lean_packages_places_core_lemmas_first(self) -> None:
        pkgs = vp.discover_lean_packages(REPO_ROOT)
        self.assertGreaterEqual(len(pkgs), 3)
        self.assertEqual(pkgs[0], "lean/CoreLemmas")
        self.assertIn("lean/monetary-invariants", pkgs)
        self.assertIn("lean/mersenne31", pkgs)

    def test_cli_fingerprint_only_json(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(TOOL_DIR / "verify_protocol.py"), "--fingerprint-only", "--json"],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["tool"], "pqr-self-verify")
        self.assertTrue(parsed["verified"])
        self.assertEqual(len(parsed["fingerprint"]["protocol_artifact_digest"]), 64)


if __name__ == "__main__":
    unittest.main()
