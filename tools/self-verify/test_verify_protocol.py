"""Unit tests for the zero-human-trust self-verification bootstrap tool."""

from __future__ import annotations

import contextlib
import io
import json
import os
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
        self.assertEqual(fp1["label"], "local_artifact_fingerprint")
        self.assertEqual(fp1["status"], "pass")
        self.assertEqual(fp1["missing_files"], [])
        self.assertEqual(fp1["symlink_or_escape_errors"], [])
        self.assertEqual(fp1["protocol_artifact_digest"], fp2["protocol_artifact_digest"])
        self.assertEqual(fp1, fp2)
        self.assertIn("CONSTITUTION.md", fp1["files"])
        self.assertIn("deny.toml", fp1["files"])
        self.assertIn("vectors/verified_vectors.json", fp1["files"])
        self.assertIn("vectors/mersenne31_vectors.json", fp1["files"])

    def test_fingerprint_detects_single_byte_spec_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "CONSTITUTION.md").write_text("# Constitution\n", encoding="utf-8")
            (root / "deny.toml").write_text('[licenses]\nallow = ["MIT"]\n', encoding="utf-8")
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

    def test_fingerprint_rejects_symlinks_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as outside, tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside_file = Path(outside) / "EvilSpec.lean"
            outside_file.write_text("def Cap := 1\n", encoding="utf-8")
            (root / "CONSTITUTION.md").write_text("# Constitution\n", encoding="utf-8")
            (root / "deny.toml").write_text('[licenses]\nallow = ["MIT"]\n', encoding="utf-8")
            (root / "Cargo.lock").write_text("# lock\n", encoding="utf-8")
            spec_dir = root / "lean" / "demo"
            spec_dir.mkdir(parents=True)
            os.symlink(outside_file, spec_dir / "EvilSpec.lean")
            (root / "vectors").mkdir()

            fp = vp.compute_protocol_fingerprint(root)
            self.assertEqual(fp["status"], "fail")
            self.assertTrue(fp["symlink_or_escape_errors"])
            self.assertNotIn("lean/demo/EvilSpec.lean", fp["files"])

    def test_missing_tools_never_claim_verified(self) -> None:
        with mock.patch("shutil.which", return_value=None):
            soft = vp.run_self_verification(REPO_ROOT, require_all_tools=False)
            self.assertFalse(soft["verified"])
            self.assertEqual(soft["verification_status"], "incomplete")
            self.assertFalse(soft["has_failure"])
            self.assertEqual(soft["gates"]["g2_lean4_axioms"]["status"], "skipped_missing_tool")

            strict = vp.run_self_verification(REPO_ROOT, require_all_tools=True)
            self.assertFalse(strict["verified"])
            self.assertEqual(strict["verification_status"], "fail")
            self.assertTrue(strict["has_failure"])
            self.assertEqual(strict["gates"]["g2_lean4_axioms"]["status"], "fail")

    def test_skip_flags_never_claim_verified_and_fail_in_strict_mode(self) -> None:
        pass_gate = {"status": "pass"}
        with (
            mock.patch.object(vp, "verify_g0_licenses", return_value=pass_gate),
            mock.patch.object(vp, "verify_g2_lean", return_value=pass_gate),
            mock.patch.object(vp, "verify_g3_rust", return_value=pass_gate),
        ):
            skip_rust_rep = vp.run_self_verification(REPO_ROOT, skip_rust=True)
            self.assertEqual(skip_rust_rep["mode"], "partial")
            self.assertFalse(skip_rust_rep["verified"])
            self.assertEqual(skip_rust_rep["verification_status"], "incomplete")
            self.assertFalse(skip_rust_rep["has_failure"])
            self.assertEqual(skip_rust_rep["gates"]["g3_rust_tests"]["status"], "skipped_by_flag")

            skip_lean_rep = vp.run_self_verification(REPO_ROOT, skip_lean=True)
            self.assertEqual(skip_lean_rep["mode"], "partial")
            self.assertFalse(skip_lean_rep["verified"])
            self.assertEqual(skip_lean_rep["verification_status"], "incomplete")
            self.assertEqual(skip_lean_rep["gates"]["g2_lean4_axioms"]["status"], "skipped_by_flag")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_strict = vp.main(["--skip-rust", "--require-all-tools", "--json"])
            self.assertEqual(rc_strict, 1)
            strict_out = json.loads(buf.getvalue())
            self.assertFalse(strict_out["verified"])

    def test_g0_uses_tomllib_and_rejects_malformed_or_non_allowlisted_deny_toml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text('[workspace.package]\nlicense = "MIT OR Apache-2.0"\n', encoding="utf-8")
            (root / "deny.toml").write_text(
                '[licenses]\nversion = 2\n# comment mentioning "GPL-3.0" must be ignored\nallow = ["MIT", "Apache-2.0"]\n',
                encoding="utf-8",
            )
            with mock.patch("shutil.which", return_value=None):
                ok_res = vp.verify_g0_licenses(root, require_all_tools=False)
                self.assertEqual(ok_res["static_check"], "pass")

                (root / "deny.toml").write_text('[licenses]\nallow = ["MIT", "GPL-3.0"]\n', encoding="utf-8")
                bad_spdx = vp.verify_g0_licenses(root, require_all_tools=False)
                self.assertEqual(bad_spdx["status"], "fail")

                (root / "deny.toml").write_text('[licenses\nallow = ["MIT"]\n', encoding="utf-8")
                bad_toml = vp.verify_g0_licenses(root, require_all_tools=False)
                self.assertEqual(bad_toml["status"], "fail")

    def test_discover_lean_packages_places_core_lemmas_first(self) -> None:
        pkgs = vp.discover_lean_packages(REPO_ROOT)
        self.assertGreaterEqual(len(pkgs), 3)
        self.assertEqual(pkgs[0], "lean/CoreLemmas")
        self.assertIn("lean/monetary-invariants", pkgs)
        self.assertIn("lean/mersenne31", pkgs)
        self.assertIn("lean/domain-merkle", pkgs)

    def run_g2_with_exports(self, root: Path, table: str, committed: bytes = b"{}\n") -> dict:
        """G2 on a small tree, with a `lake` whose programs print "{}" and a line feed."""
        (root / "scripts").mkdir()
        (root / "scripts" / "lean_check.py").write_text(table, encoding="utf-8")
        (root / "lean" / "demo").mkdir(parents=True)
        (root / "lean" / "demo" / "lakefile.lean").write_text("lean_exe axioms\n", encoding="utf-8")
        (root / "vectors").mkdir()
        for name in ("listed.json", "other.json"):
            (root / "vectors" / name).write_bytes(committed)

        def run(cmd, cwd):
            return subprocess.CompletedProcess(cmd, 0, "{}\n", "")

        with mock.patch("shutil.which", return_value="lake"), mock.patch.object(
            vp, "_run_cmd", side_effect=run
        ):
            return vp.verify_g2_lean(root)

    def test_g2_compares_every_vector_file(self) -> None:
        ran = []

        def run(cmd, cwd):
            ran.append((cwd.name, cmd[-1]))
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch("shutil.which", return_value="lake"), mock.patch.object(
            vp, "_run_cmd", side_effect=run
        ):
            result = vp.verify_g2_lean(REPO_ROOT)
        committed = {f"vectors/{f.name}" for f in (REPO_ROOT / "vectors").glob("*.json")}
        self.assertEqual(set(result["vectors"]), committed)
        self.assertEqual({v["status"] for v in result["vectors"].values()}, {"fail"})
        self.assertIn(("wire-codec", "export-vectors"), ran)

    def test_g2_fails_for_a_vector_file_that_no_program_prints(self) -> None:
        both = 'VECTORS = {"demo": {"a": "listed.json", "b": "other.json"}}\n'
        one = 'VECTORS = {"demo": {"a": "listed.json"}}\n'
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_g2_with_exports(Path(tmp), both)["status"], "pass")
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_g2_with_exports(Path(tmp), one)
        self.assertEqual(result["status"], "fail")
        self.assertEqual(result["vectors"]["vectors/listed.json"]["status"], "pass")
        self.assertEqual(result["vectors"]["vectors/other.json"]["status"], "fail")

    def test_g2_compares_line_endings_too(self) -> None:
        table = 'VECTORS = {"demo": {"a": "listed.json", "b": "other.json"}}\n'
        for committed in (b"{}\r\n", b"{}\r"):
            with self.subTest(committed=committed), tempfile.TemporaryDirectory() as tmp:
                result = self.run_g2_with_exports(Path(tmp), table, committed)
                self.assertEqual({v["status"] for v in result["vectors"].values()}, {"fail"})

    def test_g2_fails_when_the_list_of_programs_cannot_be_read(self) -> None:
        for table in ("", "VECTORS = {}\n", "VECTORS = load()\n", "VECTORS = {\n", "VECTORS = [1]\n",
                      'VECTORS = {"demo": {"a": 1}}\n', "VECTORS = {}\n" * 2):
            with self.subTest(table=table), tempfile.TemporaryDirectory() as tmp:
                self.assertEqual(self.run_g2_with_exports(Path(tmp), table)["status"], "fail")

    def test_domain_merkle_export_mismatch_fails_g2(self) -> None:
        target = "vectors/domain_merkle_vectors.json"

        def run(cmd, cwd):
            output = ""
            exports = {(pkg, exe): vec for pkg, exe, vec in vp.read_vector_exports(REPO_ROOT)}
            path = exports.get((cwd.relative_to(REPO_ROOT).as_posix(), cmd[-1]))
            if path:
                output = (REPO_ROOT / path).read_text(encoding="utf-8")
                if path == target:
                    output += " "
            return subprocess.CompletedProcess(cmd, 0, output, "")

        with mock.patch("shutil.which", return_value="lake"), mock.patch.object(
            vp, "_run_cmd", side_effect=run
        ):
            result = vp.verify_g2_lean(REPO_ROOT)
        self.assertEqual(result["status"], "fail")
        self.assertIn("differs", result["vectors"][target]["detail"])
        for path, entry in result["vectors"].items():
            if path != target:
                self.assertEqual(entry["status"], "pass")

    def test_cli_fingerprint_only_json_is_fail_closed_and_separates_provenance_and_timings(self) -> None:
        proc1 = subprocess.run(
            [sys.executable, str(TOOL_DIR / "verify_protocol.py"), "--fingerprint-only", "--json"],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc1.returncode, 0, proc1.stderr)
        parsed1 = json.loads(proc1.stdout)
        self.assertEqual(parsed1["schema_version"], "2.0.0")
        self.assertEqual(parsed1["tool"], "pqr-self-verify")
        self.assertEqual(parsed1["mode"], "fingerprint-only")
        self.assertTrue(parsed1["fingerprint_computed"])
        self.assertFalse(parsed1["verified"])
        self.assertEqual(parsed1["verification_status"], "fingerprint_only")
        self.assertFalse(parsed1["has_failure"])
        self.assertEqual(parsed1["gates"], {})
        self.assertEqual(len(parsed1["fingerprint"]["protocol_artifact_digest"]), 64)
        self.assertEqual(parsed1["provenance"]["digest_kind"], "local_artifact_fingerprint")
        self.assertFalse(parsed1["provenance"]["is_rfc005_protocol_identity"])
        self.assertFalse(parsed1["provenance"]["independent_attestation"])
        self.assertEqual(parsed1["scope_and_limits"]["g1_spec_lock_checked"], False)
        self.assertEqual(
            parsed1["scope_and_limits"]["emission_target_alignment"],
            "testnet_v0_schedule",
        )
        self.assertIn("total_ms", parsed1["timings_ms"])
        self.assertIn("python_version", parsed1["environment"])

        proc2 = subprocess.run(
            [sys.executable, str(TOOL_DIR / "verify_protocol.py"), "--fingerprint-only", "--json"],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc2.returncode, 0, proc2.stderr)
        parsed2 = json.loads(proc2.stdout)
        self.assertEqual(parsed1["fingerprint"], parsed2["fingerprint"])

        strict_fp = subprocess.run(
            [
                sys.executable,
                str(TOOL_DIR / "verify_protocol.py"),
                "--fingerprint-only",
                "--require-all-tools",
                "--json",
            ],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(strict_fp.returncode, 1)
        strict_parsed = json.loads(strict_fp.stdout)
        self.assertFalse(strict_parsed["verified"])


if __name__ == "__main__":
    unittest.main()
