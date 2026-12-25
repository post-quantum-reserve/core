#!/usr/bin/env python3
"""Runs the Gate G1 spec-lock step from ci-gates.yml against throwaway repos.

The step is taken from the workflow file as written, so reverting the
three-dot range (#342) or the NUL-separated read (#376, #387) fails here.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci-gates.yml"


def g1_script() -> str:
    """The `run:` block of the g1-spec-lock step that checks locked paths."""
    lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
    start = lines.index("  g1-spec-lock:")
    for i in range(start + 1, len(lines)):
        line = lines[i]
        if line.startswith("  ") and not line.startswith("   ") and line.strip():
            break  # next job
        if line.strip() == "run: |":
            indent = len(line) - len(line.lstrip()) + 2
            body = []
            for raw in lines[i + 1 :]:
                if raw.strip() and len(raw) - len(raw.lstrip()) < indent:
                    break
                body.append(raw[indent:])
            script = "\n".join(body) + "\n"
            if "violations" in script:
                return script
    raise AssertionError("G1 spec-lock step not found in ci-gates.yml")


@unittest.skipUnless(shutil.which("git") and shutil.which("bash"), "needs git and bash")
class G1SpecLockStep(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        self.script = self.tmp / "g1.sh"
        self.script.write_text(g1_script(), encoding="utf-8")
        # A stub `gh` for the merge_group label lookup: the queued PR has no labels.
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        gh = bin_dir / "gh"
        gh.write_text("#!/bin/sh\necho ''\n", encoding="utf-8")
        gh.chmod(0o755)
        self.env = {
            "PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}",
            "HOME": str(self.tmp),
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.invalid",
            "GIT_CONFIG_NOSYSTEM": "1",
            "RUNNER_TEMP": str(self.tmp),
            "GITHUB_REPOSITORY": "o/r",
            "LC_ALL": "C.UTF-8",
        }
        self.git("init", "-q", "-b", "main")
        self.write("README.md", "base\n")
        self.write("CONSTITUTION.md", "rules\n")
        self.write("src/x.lean", "def x := 1\n")
        self.base = self.commit("base")

    # -- helpers

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=self.repo, env=self.env, check=True, capture_output=True
        ).stdout.decode("utf-8", "surrogateescape").strip()

    def write(self, rel: str | bytes, text: str) -> None:
        path = os.path.join(os.fsencode(self.repo), os.fsencode(rel))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def commit(self, msg: str) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", msg)
        return self.git("rev-parse", "HEAD")

    def run_g1(self, base: str, head: str, *, event: str = "pull_request",
               labels: str = "", queue_ref: str = "") -> subprocess.CompletedProcess:
        env = dict(self.env, GITHUB_EVENT_NAME=event, BASE_SHA=base, HEAD_SHA=head,
                   PR_LABELS=labels, QUEUE_REF=queue_ref)
        return subprocess.run(["bash", str(self.script)], cwd=self.repo, env=env,
                              capture_output=True, text=True, errors="replace")

    def assert_blocked(self, r: subprocess.CompletedProcess, path: str) -> None:
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(f"  - {path}", r.stdout)

    def assert_passed(self, r: subprocess.CompletedProcess) -> None:
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    # -- cases

    def test_direct_edit_of_locked_file_is_blocked(self) -> None:
        self.git("checkout", "-q", "-b", "pr")
        self.write("CONSTITUTION.md", "weaker rules\n")
        self.assert_blocked(self.run_g1(self.base, self.commit("pr")), "CONSTITUTION.md")

    def test_files_that_decide_what_the_specs_mean_are_blocked(self) -> None:
        # #266: each of these could weaken a locked spec, or its check, without touching the spec.
        for index, path in enumerate((
                "lean/monetary-invariants/Axioms.lean", "lean/monetary-invariants/lakefile.lean",
                "lean/monetary-invariants/src/MonetaryInvariants/EmissionSpec.lean",
                "lean/CoreLemmas/lakefile.toml", "lean/new-package/lean-toolchain",
                "lean/consensus-rules/lake-manifest.json", "scripts/lean_check.py",
                "verification/rules-aeneas/check.sh", "SPEC-MANIFEST.sha256",
                ".gitattributes", "lean/monetary-invariants/.gitattributes")):
            with self.subTest(path=path):
                self.git("checkout", "-q", "-b", f"pr{index}", "main")
                self.write(path, "changed\n")
                self.assert_blocked(self.run_g1(self.base, self.commit("pr")), path)

    def test_proof_files_are_not_locked(self) -> None:
        self.git("checkout", "-q", "-b", "pr")
        for path in ("lean/monetary-invariants/AxiomCheck.lean", "lean/consensus-rules/ConsensusRules/AsertProofs.lean",
                     "verification/rules-aeneas/RulesAeneas/Generated.lean"):
            self.write(path, "changed\n")
        self.assert_passed(self.run_g1(self.base, self.commit("pr")))

    def test_label_skips_the_lock(self) -> None:
        self.git("checkout", "-q", "-b", "pr")
        self.write("CONSTITUTION.md", "weaker rules\n")
        head = self.commit("pr")
        self.assert_passed(self.run_g1(self.base, head, labels="x,spec-lock-approved"))

    def test_branch_behind_main_is_not_blamed_for_main_changes(self) -> None:
        # #342: main changed a locked file after the branch was cut.
        self.git("checkout", "-q", "-b", "pr")
        self.write("README.md", "pr\n")
        head = self.commit("pr")
        self.git("checkout", "-q", "main")
        self.write(".github/workflows/ci.yml", "on: push\n")
        main_tip = self.commit("main moves")
        self.assert_passed(self.run_g1(main_tip, head))

    def test_quoted_path_is_checked(self) -> None:
        # Without -z, git quotes a non-ASCII name and no pattern matches it.
        self.git("checkout", "-q", "-b", "pr")
        self.write(".github/workflows/\u00e9.yml", "on: push\n")
        self.assert_blocked(self.run_g1(self.base, self.commit("pr")),
                            ".github/workflows/\u00e9.yml")

    def test_invalid_utf8_name_does_not_hide_the_next_path(self) -> None:
        # #387: in a UTF-8 locale, bash 5.2's `read -d ''` swallows the path after a
        # name ending in an incomplete UTF-8 sequence.
        self.git("checkout", "-q", "-b", "pr")
        self.write(b"CONSTITUTION.mc\xc3", "decoy\n")
        self.write("CONSTITUTION.md", "weaker rules\n")
        self.assert_blocked(self.run_g1(self.base, self.commit("pr")), "CONSTITUTION.md")

    def test_rename_on_main_is_caught_by_the_queue_run(self) -> None:
        # The PR-time list is the PR's own diff; the merge_group run diffs the real
        # squashed entry and is the final check.
        self.git("checkout", "-q", "-b", "pr")
        self.write("src/x.lean", "def x := 2\n")
        head = self.commit("pr")
        self.git("checkout", "-q", "main")
        (self.repo / "lean" / "consensus-rules").mkdir(parents=True)
        self.git("mv", "src/x.lean", "lean/consensus-rules/XSpec.lean")
        main_tip = self.commit("main renames into a locked path")
        self.assert_passed(self.run_g1(main_tip, head))
        # The queue squashes the PR onto main as one commit.
        self.write("lean/consensus-rules/XSpec.lean", "def x := 2\n")
        entry = self.commit("squashed PR")
        ref = f"refs/heads/gh-readonly-queue/main/pr-7-{main_tip}"
        r = self.run_g1(main_tip, entry, event="merge_group", queue_ref=ref)
        self.assert_blocked(r, "lean/consensus-rules/XSpec.lean")

    def test_missing_merge_base_stops_the_step(self) -> None:
        self.git("checkout", "-q", "--orphan", "other")
        self.write("README.md", "unrelated\n")
        head = self.commit("unrelated")
        r = self.run_g1(self.base, head)
        self.assertNotEqual(r.returncode, 0)
        self.assertNotIn("check passed", r.stdout)


if __name__ == "__main__":
    unittest.main()
