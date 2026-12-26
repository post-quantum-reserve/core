"""Tests for the one G2 check that main requires (the g2-required job in ci-gates.yml) and for the
steps that run the proof replay and the manifest generator.

The scripts are taken from the workflow as written. PyYAML is not installed in CI, so the jobs are
read as text.
"""

from __future__ import annotations

import json
from pathlib import Path
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "ci-gates.yml"


def jobs() -> dict[str, str]:
    """Each job's text by its ID."""
    body = WORKFLOW.read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
    parts = re.split(r"(?m)^  ([\w-]+):\n", body)
    return dict(zip(parts[1::2], parts[2::2]))


def step(job: str, name: str) -> str:
    """The script of one step."""
    found = re.findall(rf"(?m)^      - name: {re.escape(name)}\n((?:(?!      - ).*\n)*)", job)
    if len(found) != 1:
        raise AssertionError(f"{len(found)} steps named {name!r}")
    keys, run, script = found[0].partition("        run: ")
    if not run or re.search(r"(?m)^        (if|shell|working-directory):", keys):
        raise AssertionError(f"step {name!r} is not a plain script")
    return textwrap.dedent(script[2:]) if script.startswith("|\n") else script


class G2RequiredTests(unittest.TestCase):
    def setUp(self) -> None:
        self.jobs = jobs()
        self.gate = self.jobs["g2-required"]

    def test_the_gate_waits_for_every_part_of_g2_and_is_never_skipped(self) -> None:
        parts = {name for name, text in self.jobs.items() if re.search(r'(?m)^    name: "G2\b', text)}
        needs = re.search(r"(?m)^    needs: \[(.*)\]$", self.gate)
        self.assertIsNotNone(needs)
        self.assertEqual(set(needs[1].split(", ")), parts - {"g2-required"})
        self.assertIn("\n    if: ${{ !cancelled() }}\n", self.gate)
        # The name that main's ruleset requires.
        self.assertIn('    name: "G2: Lean 4 Build & Standard Axioms"\n', self.gate)
        for name in parts:
            with self.subTest(job=name):
                self.assertNotIn("continue-on-error", self.jobs[name])
                if name != "g2-required":  # A skipped part would fail the gate in the merge queue.
                    self.assertIsNone(re.search(r"(?m)^    if:", self.jobs[name]))

    @unittest.skipUnless(shutil.which("bash") and shutil.which("jq"), "needs bash and jq")
    def test_the_gate_passes_only_if_every_part_succeeded(self) -> None:
        script = textwrap.dedent(self.gate.split("        run: |\n", 1)[1])

        def run(results: dict[str, str]) -> int:
            needs = {name: {"result": result, "outputs": {}} for name, result in results.items()}
            return subprocess.run(["bash", "-c", script], env={"PATH": "/usr/bin:/bin", "NEEDS": json.dumps(needs)},
                                  capture_output=True, check=False).returncode

        self.assertEqual(run({"a": "success", "b": "success"}), 0)
        for bad in ("failure", "cancelled", "skipped", ""):
            with self.subTest(result=bad):
                self.assertNotEqual(run({"a": "success", "b": bad}), 0)
        self.assertNotEqual(run({}), 0)


@unittest.skipUnless(shutil.which("bash"), "needs bash")
class G2StepTests(unittest.TestCase):
    """Run the steps as GitHub does (`bash -e`), with stand-ins that record how they are called."""

    def setUp(self) -> None:
        self.jobs = jobs()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        for pkg in ("a", "b"):
            (self.dir / "lean" / pkg / ".lake" / "config").mkdir(parents=True)
            (self.dir / "lean" / pkg / "Planted.olean").touch()

    def calls(self, script: str, code: int) -> tuple[int, list[list[str]]]:
        """The step's exit code and the commands it ran, when each of them exits with `code`."""
        log = self.dir / "calls"
        log.write_text("")
        (self.dir / "bin").mkdir(exist_ok=True)
        for tool in ("python3", "bwrap", "lake", "lean"):
            stub = self.dir / "bin" / tool
            stub.write_text(f'#!/bin/bash\necho "{tool}$(printf "\\t%s" "$@")" >> "{log}"\n'
                            f"mkdir -p lean/a/.lake/config\nexit {code}\n")
            stub.chmod(0o755)
        done = subprocess.run(["bash", "-e", "-c", script], cwd=self.dir, capture_output=True, check=False,
                              env={"PATH": f"{self.dir / 'bin'}:/usr/bin:/bin", "PKG": "lean/a",
                                   "GITHUB_STEP_SUMMARY": str(self.dir / "summary")})
        return done.returncode, [line.split("\t") for line in log.read_text().splitlines()]

    def test_a_failing_checker_fails_its_step(self) -> None:
        for job, name, command in [
                ("g2-lake-check", "Check default-target coverage, run lake check --paranoid, compare vectors",
                 ["python3", "-I", "scripts/lean_check.py", "lean/a", "--paranoid"]),
                ("spec-manifest", "Generate or verify the manifest of this commit",
                 ["python3", "-I", "scripts/spec_manifest.py", "check", "--commit", "HEAD"])]:
            for code in (0, 1):
                with self.subTest(step=name, code=code):
                    self.assertEqual(self.calls(step(self.jobs[job], name), code), (code, [command]))

    def test_the_replay_builds_only_in_the_sandbox(self) -> None:
        script = step(self.jobs["g2-lake-check"], "Build in a sandbox")
        code, calls = self.calls(script, 0)
        writable = [word for pkg in ("a", "b") for word in ["--bind"] + [f"{self.dir}/lean/{pkg}/.lake"] * 2]
        self.assertEqual((code, calls), (0, [[
            "bwrap", "--unshare-all", "--die-with-parent", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib64", "/lib64", "--ro-bind", str(self.dir), str(self.dir),  # the stand-in Lean
            "--ro-bind", str(self.dir), str(self.dir), *writable, "--chdir", f"{self.dir}/lean/a",
            "lake", "build"]]))
        # Nothing built before counts, and no compiled lakefile is left for the next step.
        self.assertEqual(list(self.dir.glob("lean/*/*.olean")), [])
        self.assertEqual(list(self.dir.glob("lean/*/.lake/*")), [])
        self.assertNotEqual(self.calls(script, 1)[0], 0)

    def test_no_step_but_the_sandboxed_build_calls_lake_or_lean(self) -> None:
        """Until #641 a second job built every package without a sandbox and compared the vectors
        there. The scripts of "G2 tests" still build without one, so only they rely on that job."""
        g2 = "".join(text for text in self.jobs.values() if '    name: "G2' in text)
        commands = [line.strip() for line in g2.splitlines()
                    if re.search(r"\b(lake (build|exe|env|query|check)|lean (--|-o))", line)
                    and not re.search(r"^ *#|name: |echo ", line)]
        self.assertEqual(commands, ['--chdir "$PWD/$PKG" lake build'])

    def test_the_unlocked_audits_are_tested_before_any_build(self) -> None:
        """The proofs' code runs when "G2 tests" builds them, and could repair a gutted
        verification/*/Axioms.lean before its test (Gemini review of #690)."""
        ran = re.findall(r"python3 (.*)", self.jobs["g2-audit-tests"])
        self.assertEqual(ran[0], "-I scripts/test_axiom_audits.py -v AxiomAuditTests.test_verification_packages")

    def test_no_unlocked_file_in_scripts_runs(self) -> None:
        """`python3 -I` leaves scripts/ off the path. A script that put it back ran a pull request's
        own scripts/hashlib.py, which could end the check with success (Gemini review of #598)."""
        ran = sorted(set(re.findall(r"python3 -I scripts/(\w+)\.py", "".join(
            text for text in self.jobs.values() if '    name: "G2' in text))))
        self.assertGreaterEqual(len(ran), 5)
        for part in ("lean", ".github"):  # The scripts read these when they start.
            shutil.copytree(ROOT / part, self.dir / part, dirs_exist_ok=True,
                            ignore=shutil.ignore_patterns(".lake"))
        scripts, planted = self.dir / "scripts", self.dir / "planted-ran"
        shutil.copytree(ROOT / "scripts", scripts, ignore=shutil.ignore_patterns("__pycache__"))
        plant = f"import os\nopen({str(planted)!r}, 'w').close()\nos._exit(0)\n"
        siblings = list(scripts.glob("*.py"))
        for name in {*sys.stdlib_module_names, "__init__"} - {"__main__"}:
            (scripts / f"{name}.py").write_text(plant)
        for path in siblings:
            path.with_suffix("").mkdir()  # a package is found ahead of a module
            (path.with_suffix("") / "__init__.py").write_text(plant)
            # A compiled file which says that it need not be compared with its source.
            source = path.read_bytes()
            path.write_text(plant)
            py_compile.compile(str(path), doraise=True,
                               invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
            path.write_bytes(source)

        def start(*args: str) -> subprocess.CompletedProcess[str]:
            planted.unlink(missing_ok=True)
            return subprocess.run([sys.executable, *args, "--help"], cwd=self.dir, capture_output=True,
                                  text=True, check=False)

        start(f"scripts/{ran[0]}.py")
        self.assertTrue(planted.exists(), "the planted files must run without -I")
        for name in ran:
            with self.subTest(script=name):
                done = start("-I", f"scripts/{name}.py")
                self.assertEqual((done.returncode, planted.exists()), (0, False), done.stderr)
                self.assertIn("usage: ", done.stdout)


if __name__ == "__main__":
    unittest.main()
