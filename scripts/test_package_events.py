"""Check the automatic and manual package routes without a GitHub connection."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest


WORKFLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"
WRITER = (WORKFLOWS / "review-package.yml").read_text()
HEAD = "a" * 40
OTHER = "b" * 40


class PackageEventTests(unittest.TestCase):
    def test_event_route(self):
        self.assertNotIn("pull_request_target", WRITER)
        relay = (WORKFLOWS / "package-event.yml").read_text()
        self.assertIn("  pull_request:", relay)
        self.assertIn("types: [opened, synchronize, reopened, ready_for_review]", relay)
        self.assertIn("permissions: {}", relay)
        self.assertNotIn("uses:", relay)
        self.assertNotIn("github.token", relay)
        self.assertIn('workflows: ["AI package event"]', WRITER)
        self.assertIn("github.event.workflow_run.path == '.github/workflows/package-event.yml'", WRITER)
        self.assertIn("github.event.workflow_run.event == 'pull_request'", WRITER)
        self.assertIn("github.event.workflow_run.head_sha", WRITER)
        self.assertIn("github.ref == 'refs/heads/main'", WRITER)
        self.assertIn("git rev-parse FETCH_HEAD", WRITER)
        self.assertNotIn("download-artifact", WRITER)
        self.assertEqual(WRITER.count("statuses: write"), 1)

    def resolve(self, event="workflow_run", head=HEAD, pr="", duplicate=False, error=False):
        step = textwrap.dedent(WRITER.split("        run: |\n", 1)[1].split("\n  package:", 1)[0])
        pages = [[{"number": 12, "head": {"sha": OTHER}}],
                 [{"number": 88, "head": {"sha": HEAD}}]]
        if duplicate:
            pages[0].append({"number": 20, "head": {"sha": HEAD}})
        stub = r"""
        gh() {
          [[ "$*" == 'api --paginate repos/org/repo/pulls?state=open&base=main&per_page=100' ]] || return 1
          printf '%s\n' "$PAGES"
        }
        """
        with tempfile.TemporaryDirectory() as d:
            output = Path(d) / "out"
            env = dict(os.environ, GITHUB_EVENT_NAME=event, PR=pr, HEAD_SHA=head,
                       GITHUB_REPOSITORY="org/repo", GITHUB_OUTPUT=str(output),
                       PAGES="\n".join(map(json.dumps, pages)))
            result = subprocess.run(["bash", "-c", stub + step], env=env, text=True, capture_output=True)
            if error:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(output.exists())
                return
            self.assertEqual(result.returncode, 0, result.stderr)
            return dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}

    def test_automatic_fork_stale_and_ambiguous(self):
        self.assertEqual(self.resolve(), {"pr": "88", "sha": HEAD})
        self.assertEqual(self.resolve(head="c" * 40), {})
        self.assertEqual(self.resolve(duplicate=True), {})
        self.resolve(head="", error=True)

    def test_manual(self):
        self.assertEqual(self.resolve("workflow_dispatch", head="", pr="12"), {"pr": "12", "sha": OTHER})
        for pr in ("123", "bad"):
            self.resolve("workflow_dispatch", head="", pr=pr, error=True)
