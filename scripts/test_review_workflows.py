"""Regression tests for the §1.7 event relay and trusted status writer."""

from pathlib import Path
import json
import os
import subprocess
import tempfile
import textwrap
import unittest


OLD, NEW = "1" * 40, "2" * 40
WORKFLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"
RELAY = (WORKFLOWS / "review-event.yml").read_text(encoding="utf-8")
WRITER = (WORKFLOWS / "review-passes.yml").read_text(encoding="utf-8")


class ReviewWorkflowTests(unittest.TestCase):
    def test_public_repo_event_route(self):
        # GitHub blocked the old trigger before any jobs ran (run 49115634417).
        for workflow in (RELAY, WRITER):
            self.assertNotRegex(workflow, r"(?m)^\s*pull_request_target\s*:")
        self.assertIn("  pull_request:\n    branches: [main]", RELAY)
        self.assertIn("types: [opened, synchronize, reopened, edited, labeled, unlabeled, ready_for_review, closed]", RELAY)
        self.assertIn("  pull_request_review:\n    types: [submitted, edited, dismissed]", RELAY)
        self.assertIn('workflows: ["AGENTS 1.7 Review Event"]', WRITER)
        self.assertIn("  issue_comment:\n    types: [created, edited, deleted]", WRITER)

    def test_only_default_branch_counts(self):
        self.assertIn("permissions: {}", RELAY)
        self.assertNotIn("uses:", RELAY)
        self.assertNotIn("github.token", RELAY)
        self.assertNotRegex(WRITER, r"(?m)^\s*pull_request(_review)?:")
        self.assertIn("ref: ${{ github.event.repository.default_branch }}", WRITER)
        self.assertIn("persist-credentials: false", WRITER)
        self.assertNotIn("download-artifact", WRITER)

    def test_recount_when_only_the_checker_changes_on_main(self):
        # A script-only update can change the verdict without moving any PR.
        push = WRITER.split("\n  push:\n", 1)[1].split("\n  workflow_dispatch:", 1)[0]
        self.assertIn("    branches: [main]", push)
        paths = push.split("    paths:\n", 1)[1].splitlines()
        for path in (".github/workflows/review-event.yml", ".github/workflows/review-passes.yml",
                     "scripts/check_review_passes.py"):
            self.assertIn(f"      - {path}", paths)

    def test_review_title_uses_number_available_on_both_events(self):
        # pull_request_review only exposes the number on the nested PR.
        self.assertIn('run-name: "Review PR #${{ github.event.pull_request.number }} previous=', RELAY)

    def test_relay_resolution(self):
        self.assertIn("github.event.workflow_run.head_sha", WRITER)
        self.assertIn("github.event.before", RELAY)
        self.assertIn("github.event.action == 'closed'", RELAY)
        self.assertIn("  push:\n    branches: [main]", WRITER)
        self.assertIn("  workflow_dispatch:", WRITER)
        self.assertIn("github.event.workflow_run.display_title", WRITER)
        self.assertIn('group: review-passes-${{ matrix.head }}', WRITER)
        self.assertIn('--head-sha "$HEAD_SHA" --post-status', WRITER)

    def resolve(self, event, head="", title="", pr="", *, error=False):
        # Run the actual resolver with two pages of live PR data from a fake gh.
        step = textwrap.dedent(WRITER.split("        run: |\n", 1)[1].split("\n  count-passes:", 1)[0])
        stub = """
        gh() {
          [[ "$*" == 'api --paginate repos/org/repo/pulls?state=open&base=main&per_page=100' ]] || return 1
          printf '%s\\n' "$PAGES"
        }
        """
        pages = [[{"number": 7, "head": {"sha": OLD}}],
                 [{"number": 9, "head": {"sha": NEW}}, {"number": 10, "head": {"sha": NEW}}]]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            env = dict(os.environ, GITHUB_EVENT_NAME=event, HEAD_SHA=head, RUN_TITLE=title,
                       PR_NUMBER=pr, REPO="org/repo", GITHUB_OUTPUT=str(output),
                       PAGES="\n".join(map(json.dumps, pages)))
            result = subprocess.run(["bash", "-c", stub + step], env=env, text=True, capture_output=True)
            if error:
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(output.exists())
                return
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(output.read_text().removeprefix("heads="))

    def test_fork_stale_and_shared_heads(self):
        self.assertEqual(self.resolve("workflow_run", NEW), [NEW])
        self.assertEqual(self.resolve("workflow_run", "3" * 40), [])
        self.assertEqual(self.resolve("workflow_run", "3" * 40, f"Review PR #8 previous={OLD}"), [OLD])
        self.assertEqual(self.resolve("workflow_run", NEW, f"Review PR #9 previous={OLD}"), [OLD, NEW])
        self.assertEqual(self.resolve("workflow_run", NEW, f"previous={OLD}\nheads=x"), [NEW])

    def test_recount_and_backfill(self):
        self.assertEqual(self.resolve("issue_comment", pr="7"), [OLD])
        self.assertEqual(self.resolve("issue_comment", pr="42"), [])
        self.assertEqual(self.resolve("workflow_dispatch", pr="9"), [NEW])
        self.resolve("workflow_dispatch", pr="bad", error=True)
        self.assertEqual(self.resolve("push"), [OLD, NEW])
