#!/usr/bin/env python3
"""Runs the G3b step from ci-gates.yml that decides whether to skip Kani, in throwaway repos."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci-gates.yml"


def g3b_job() -> str:
    text = WORKFLOW.read_text(encoding="utf-8")
    return text.split("\n  g3b-kani:\n", 1)[1].split("\n  g3c-mutants:\n", 1)[0]


def skip_script() -> str:
    body = g3b_job().split("        run: |\n", 1)[1].split("\n      - name:", 1)[0]
    return textwrap.dedent(body) + "\n"


@unittest.skipUnless(shutil.which("git") and shutil.which("bash"), "needs git and bash")
class G3bKaniSkipStep(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.output = self.tmp / "output"
        self.env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.tmp),
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.invalid",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GITHUB_OUTPUT": str(self.output),
        }
        self.git("init", "-q", "-b", "main")
        self.base = self.commit({"README.md": "base", "crates/core-types/src/u256.rs": "base"})

    def git(self, *args: str) -> str:
        result = subprocess.run(
            ["git", *args], cwd=self.repo, env=self.env, check=True, capture_output=True, text=True
        )
        return result.stdout.strip()

    def commit(self, files: dict[str, str | None]) -> str:
        for name, content in files.items():
            path = self.repo / name
            if content is None:
                path.unlink()
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "c")
        return self.git("rev-parse", "HEAD")

    def runs_kani(self, base: str | None = None) -> bool:
        self.output.write_text("", encoding="utf-8")
        subprocess.run(
            ["bash", "-c", skip_script()],
            cwd=self.repo,
            env={**self.env, "BASE_SHA": self.base if base is None else base},
            check=True,
            capture_output=True,
        )
        return self.output.read_text(encoding="utf-8") == "run=true\n"

    def test_unrelated_change_skips(self) -> None:
        self.commit({"README.md": "new", "crates/node/src/lib.rs": "new"})
        self.assertFalse(self.runs_kani())

    def test_every_input_runs_the_proofs(self) -> None:
        for name in (
            "crates/core-types/src/u256.rs",
            "crates/core-types/Cargo.toml",
            "Cargo.toml",
            "Cargo.lock",
            "rust-toolchain.toml",
            ".cargo/config.toml",
            ".github/workflows/ci-gates.yml",
        ):
            with self.subTest(name):
                self.git("checkout", "-q", "-B", "pr", self.base)
                self.commit({name: "new"})
                self.assertTrue(self.runs_kani())

    def test_deleting_or_moving_a_source_file_runs_the_proofs(self) -> None:
        self.commit({"crates/core-types/src/u256.rs": None, "docs/u256.rs": "base"})
        self.assertTrue(self.runs_kani())

    def test_a_change_made_only_on_main_does_not_count(self) -> None:
        self.git("checkout", "-q", "-b", "pr")
        self.commit({"README.md": "new"})
        self.git("checkout", "-q", "main")
        new_base = self.commit({"crates/core-types/src/u256.rs": "main"})
        self.git("checkout", "-q", "pr")
        self.assertFalse(self.runs_kani(new_base))

    def test_an_unknown_or_empty_base_fails_instead_of_skipping(self) -> None:
        for base in ("0" * 40, ""):
            with self.subTest(base), self.assertRaises(subprocess.CalledProcessError):
                self.runs_kani(base)

    def test_the_kani_step_uses_the_decision_and_a_fixed_version(self) -> None:
        kani = g3b_job().split("- name: Run Kani proof harnesses\n", 1)[1]
        self.assertIn("if: steps.inputs.outputs.run == 'true'\n", kani)
        self.assertRegex(kani, r'kani-version: "\d+\.\d+\.\d+"\n')
        self.assertIn("id: inputs\n", g3b_job())

    def test_core_types_has_no_source_outside_the_crate(self) -> None:
        # The step would miss a change to such a file. `include_str!` is allowed: only the unit
        # tests use it, and Kani does not compile them.
        sources = list((REPO_ROOT / "crates" / "core-types" / "src").rglob("*"))
        self.assertTrue(sources)
        for path in sources:
            with self.subTest(path.name):
                self.assertFalse(path.is_symlink())
                if path.suffix == ".rs":
                    text = path.read_text(encoding="utf-8")
                    self.assertIsNone(re.search(r"\bpath\s*=|\binclude!\s*\(", text))


if __name__ == "__main__":
    unittest.main()
