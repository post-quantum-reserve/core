"""Tests for the one G2 check that main requires (the g2-required job in ci-gates.yml).

The script is taken from the workflow as written. PyYAML is not installed in CI, so the job is
read as text.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess
import textwrap
import unittest

WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "ci-gates.yml"


def jobs() -> dict[str, str]:
    """Each job's text by its ID."""
    body = WORKFLOW.read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
    parts = re.split(r"(?m)^  ([\w-]+):\n", body)
    return dict(zip(parts[1::2], parts[2::2]))


class G2RequiredTests(unittest.TestCase):
    def setUp(self) -> None:
        self.jobs = jobs()
        self.gate = self.jobs["g2-required"]

    def test_the_gate_waits_for_every_part_of_g2_and_is_never_skipped(self) -> None:
        parts = {name for name, text in self.jobs.items() if re.search(r'(?m)^    name: "G2\b', text)}
        needs = re.search(r"(?m)^    needs: \[(.*)\]$", self.gate)
        self.assertIsNotNone(needs)
        self.assertEqual(set(needs[1].split(", ")), parts - {"g2-required"})
        self.assertIn("\n    if: ${{ always() }}\n", self.gate)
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


if __name__ == "__main__":
    unittest.main()
