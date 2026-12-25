#!/usr/bin/env python3
"""Tests for the two steps that let a pull request skip CI jobs it cannot affect.

scripts/aegis_inputs.py decides for the Aegis workflows, and the "list Lake packages" step of
ci-gates.yml decides how much of the Lean replay runs. Both run here against throwaway repos.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
WORKFLOWS = HERE.parent / ".github" / "workflows"
CALLERS = ("aegis-android", "aegis-android-restart", "aegis-release-gate", "aegis-trezor-emulator")
sys.path.insert(0, str(HERE))
import aegis_inputs  # noqa: E402

TOML = """\
[workspace]
members = ["crates/aegis-jni", "crates/shared"]
resolver = "2"
[workspace.package]
edition = "2021"
[profile.release]
lto = true
[profile.dev.package.sha2]
opt-level = 3
"""
LOCK = """\
version = 4
[[package]]
name = "aegis-jni"
version = "0.1.0"
dependencies = ["shared", "sha2 0.10.0"]
[[package]]
name = "shared"
version = "0.1.0"
[[package]]
name = "sha2"
version = "0.10.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aa"
dependencies = ["digest"]
[[package]]
name = "digest"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bb"
"""
NODE = """\
[[package]]
name = "node"
version = "0.1.0"
dependencies = ["redb", "sha2 0.10.0"]
[[package]]
name = "redb"
version = "5.0.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cc"
"""


def step(workflow: str, marker: str) -> str:
    """The `run:` script that follows a line of a workflow."""
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
    body = text.split(marker, 1)[1].split("run: |\n", 1)[1]
    indent = re.match(r" +", body)[0]
    lines = []
    for line in body.splitlines():
        if line.strip() and not line.startswith(indent):
            break
        lines.append(line)
    return textwrap.dedent("\n".join(lines)) + "\n"


class Repo(unittest.TestCase):
    files: dict[str, str] = {}

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.env = {"PATH": os.environ["PATH"], "HOME": str(self.tmp), "RUNNER_TEMP": str(self.tmp),
                    "GITHUB_OUTPUT": str(self.tmp / "out"), "GITHUB_EVENT_NAME": "pull_request"}
        for who in ("AUTHOR", "COMMITTER"):
            self.env |= {f"GIT_{who}_NAME": "t", f"GIT_{who}_EMAIL": "t@example.invalid"}
        self.git("init", "-q", "-b", "main")
        self.commit(self.files)

    def git(self, *args: str) -> None:
        subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True, capture_output=True)

    def commit(self, files: dict[str, str | None]) -> None:
        for name, text in files.items():
            path = self.repo / name
            if text is None:
                path.unlink()
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "c")

    def run_step(self, script: str, **env: str) -> subprocess.CompletedProcess:
        (self.tmp / "out").write_text("")
        return subprocess.run(["bash", "-e", "-c", script], cwd=self.repo, env=self.env | env,
                              capture_output=True, text=True)

    def output(self) -> str:
        return (self.tmp / "out").read_text().strip()


class AegisInputs(Repo):
    files = {"Cargo.toml": TOML, "Cargo.lock": LOCK, "crates/shared/src/lib.rs": "", "crates/node/src/lib.rs": "",
             "crates/aegis-jni/src/lib.rs": "", "scripts/aegis_inputs.py": (HERE / "aegis_inputs.py").read_text(),
             "aegis/android/build.sh": "x"}

    def answer(self, files: dict[str, str | None], **env: str) -> str:
        self.commit(files)
        done = self.run_step(step("aegis-inputs.yml", "id: decide"), **env)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.reason = done.stderr
        return self.output()

    def test_another_crate_joins_the_workspace(self) -> None:
        toml = TOML.replace('"crates/shared"]', '"crates/shared", "crates/node"]')
        toml += "[profile.dev.package.redb]\nopt-level = 3\n"
        self.assertEqual(self.answer({"Cargo.toml": toml, "Cargo.lock": LOCK + NODE,
                                      "crates/node/src/lib.rs": "pub fn f() {}"}), "run=false")

    def test_a_change_that_reaches_an_aegis_crate_runs(self) -> None:
        cases = {
            "an Aegis source file": {"crates/aegis-jni/src/lib.rs": "// x"},
            "a deleted Aegis file": {"aegis/android/build.sh": None},
            "a crate that an Aegis crate uses": {"crates/shared/src/lib.rs": "// x"},
            "a toolchain file": {"rust-toolchain.toml": "x"},
            "a cargo setting": {".cargo/config.toml": "x"},
            "an indirect dependency": {"Cargo.lock": LOCK.replace('"bb"', '"b2"')},
            "a second version of a dependency": {"Cargo.lock": LOCK + NODE + LOCK.split("[[package]]\n")[-1].join(
                ["[[package]]\n", ""]).replace("1.0.0", "2.0.0")},
            "a new Aegis crate": {"Cargo.lock": LOCK + '[[package]]\nname = "aegis-new"\nversion = "0.1.0"\n'},
            "the release profile": {"Cargo.toml": TOML.replace("lto = true", "lto = false")},
            "the profile of a dependency": {"Cargo.toml": TOML.replace("opt-level = 3", "opt-level = 1")},
            "the profile of every crate": {"Cargo.toml": TOML + '[profile.dev.package."*"]\nopt-level = 1\n'},
            "the edition": {"Cargo.toml": TOML.replace("2021", "2024")},
            "a patched dependency": {"Cargo.toml": TOML + '[patch.crates-io]\nsha2 = { path = "x" }\n'},
            "an unreadable lock file": {"Cargo.lock": "<<<<<<<"},
            "a deleted lock file": {"Cargo.lock": None},
        }
        for name, files in cases.items():
            with self.subTest(name):
                self.assertEqual(self.answer(files), "run=true")
                self.git("reset", "-q", "--hard", "HEAD^")

    def test_the_pull_request_cannot_change_its_own_answer(self) -> None:
        # The planted copy always says run=false, and only main's copy is run.
        self.assertEqual(self.answer({"scripts/aegis_inputs.py": 'print("run=false")'}), "run=true")

    def test_it_runs_when_main_has_no_script_and_on_other_events(self) -> None:
        self.assertEqual(self.answer({}, GITHUB_EVENT_NAME="schedule"), "run=true")
        self.commit({"scripts/aegis_inputs.py": None})
        self.assertEqual(self.answer({"docs/x": "x"}), "run=true")

    def test_a_strange_answer_fails_the_job(self) -> None:
        self.commit({"scripts/aegis_inputs.py": "print()"})
        self.commit({})
        done = self.run_step(step("aegis-inputs.yml", "id: decide"))
        self.assertNotEqual(done.returncode, 0)
        self.assertEqual(self.output(), "")

    def test_every_path_that_starts_an_aegis_workflow_is_covered(self) -> None:
        for name in CALLERS:
            text = (WORKFLOWS / f"{name}.yml").read_text(encoding="utf-8")
            paths = re.findall(r"(?m)^      - '([^']+)'$", text.split("\njobs:", 1)[0])
            self.assertIn("Cargo.lock", paths)
            self.assertIn(".github/workflows/aegis-inputs.yml", paths)
            for path in set(paths) - aegis_inputs.MANIFESTS:
                self.assertRegex(path, aegis_inputs.AEGIS, name)

    def test_every_job_waits_for_the_answer(self) -> None:
        for name in CALLERS:
            jobs = (WORKFLOWS / f"{name}.yml").read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
            self.assertIn("  inputs:\n    name: Inputs\n    uses: ./.github/workflows/aegis-inputs.yml\n", jobs)
            for job in re.split(r"(?m)^(?=  [\w-]+:$)", jobs)[1:]:
                self.assertRegex(job, r"\n    needs: |uses: \./\.github/workflows/aegis-inputs\.yml", name)


class LeanReplay(Repo):
    files = {f"lean/{p}/lakefile.lean": "" for p in ("A", "CoreLemmas")} | {"crates/node/src/lib.rs": ""}
    ALL, ONE = 'pkgs=["lean/A","lean/CoreLemmas"]', 'pkgs=["lean/CoreLemmas"]'

    def packages(self, files: dict[str, str | None], **env: str) -> str:
        self.commit(files)
        done = self.run_step(step("ci-gates.yml", "- id: find"), **env)
        self.assertEqual(done.returncode, 0, done.stderr)
        return self.output()

    def test_a_pull_request_without_lean_changes_replays_one_package(self) -> None:
        self.assertEqual(self.packages({"crates/node/src/lib.rs": "// x", "docs/x.md": "x"}), self.ONE)

    def test_a_lean_input_replays_every_package(self) -> None:
        for path in ("lean/A/P.lean", "scripts/lean_check.py", ".github/workflows/ci-gates.yml", "x/.gitattributes"):
            with self.subTest(path):
                self.assertEqual(self.packages({path: "x"}), self.ALL)

    def test_the_merge_queue_replays_every_package(self) -> None:
        self.assertEqual(self.packages({"docs/x.md": "x"}, GITHUB_EVENT_NAME="merge_group"), self.ALL)

    def test_a_missing_base_fails(self) -> None:
        self.git("checkout", "-q", "--orphan", "alone")
        self.git("commit", "-q", "--allow-empty", "-m", "c")
        self.assertNotEqual(self.run_step(step("ci-gates.yml", "- id: find")).returncode, 0)


class Cancelling(unittest.TestCase):
    def test_only_a_pull_request_run_is_cancelled(self) -> None:
        # A cancelled merge queue run would throw the pull request out of the queue.
        head = (WORKFLOWS / "ci-gates.yml").read_text(encoding="utf-8").split("\njobs:", 1)[0]
        self.assertIn("  group: ci-gates-${{ github.event.pull_request.number || github.run_id }}\n"
                      "  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\n", head)


if __name__ == "__main__":
    unittest.main()
