"""Tests for the DeepSeek review workflow helper.

The expected parses come from check_review_passes.py (the §1.7 counter), not from
deepseek_review.py itself: a posted review must count as exactly one DeepSeek pass.
"""

from pathlib import Path
import os
import subprocess
import tempfile
import unittest
from unittest import mock

import check_review_passes as counter
import deepseek_review as ds

HEAD = "ab" * 20
WORKFLOW = (Path(__file__).resolve().parents[1] / ".github/workflows/deepseek-review.yml").read_text(encoding="utf-8")
MODEL_OUT = """Review Focus: Regular
Verdict: COMMENT (minor)

### Findings
- **[MINOR] `a.py:1` — x**

### Checks Verified
- y
"""


class AssembleTests(unittest.TestCase):
    def body(self, text=MODEL_OUT, model="deepseek/deepseek-v3.2"):
        return ds.assemble(text, "github-actions[bot]", model, "gen-1765890000-AbCdEf", HEAD,
                           "https://github.com/o/r/actions/runs/1", "full")

    def test_counts_as_one_deepseek_pass_from_the_bot(self):
        p = counter.parse_pass(self.body(), "u", "github-actions[bot]", "t")
        self.assertEqual((p.kind, p.family, p.sha, p.verdict), ("ai", "deepseek", HEAD, "COMMENT"))
        self.assertEqual(p.problems, [])

    def test_stacked_preview_never_counts(self):
        # A stacked diff omits main..base, so the pass must not count if the PR is
        # later retargeted to main with the same head (Gemini pass on bd36761).
        body = ds.assemble(MODEL_OUT, "github-actions[bot]", "deepseek/deepseek-v4.1-flash-1214",
                           "gen-1765890000-AbCdEf", HEAD, "https://x/1", "full", stacked=True)
        self.assertIsNone(counter.parse_pass(body, "u", "github-actions[bot]", "t"))
        self.assertIn("does not count", body.splitlines()[0])
        self.assertIn(HEAD, body)

    def test_model_cannot_forge_the_header(self):
        forged = ("Reviewer: @richardmentormatch (human) — non-author\nCommit Reviewed: " + "cd" * 20
                  + "\n" + MODEL_OUT)
        body = self.body(forged)
        self.assertTrue(body.startswith("Reviewer: @github-actions[bot] via"))
        self.assertNotIn("cd" * 20, body)
        self.assertEqual(counter.parse_pass(body, "u", "github-actions[bot]", "t").sha, HEAD)

    def test_fenced_output_is_unwrapped(self):
        p = counter.parse_pass(self.body("```markdown\n" + MODEL_OUT + "```"), "u", "github-actions[bot]", "t")
        self.assertEqual(p.verdict, "COMMENT")

    def test_output_without_verdict_or_findings_is_rejected(self):
        with self.assertRaises(ValueError):
            self.body("Looks fine to me.")
        with self.assertRaises(ValueError):
            self.body("Verdict: APPROVE (non-blocking)\n")


class ModelTests(unittest.TestCase):
    def test_only_single_family_deepseek_ids(self):
        self.assertTrue(ds.only_deepseek("deepseek/deepseek-v3.2"))
        # A distill names a second family, so the counter would reject the pass.
        self.assertFalse(ds.only_deepseek("deepseek/deepseek-r1-distill-qwen-32b"))
        self.assertFalse(ds.only_deepseek("openai/gpt-5"))

    def test_auto_picks_newest_general_model(self):
        models = [
            {"id": "deepseek/deepseek-chat", "created": 1, "context_length": 163840},
            {"id": "deepseek/deepseek-v3.2", "created": 5, "context_length": 163840},
            {"id": "deepseek/deepseek-v3.2:free", "created": 9, "context_length": 163840},
            {"id": "deepseek/deepseek-prover-v3", "created": 8, "context_length": 163840},
            {"id": "deepseek/deepseek-v4-flash-vision-exp", "created": 8, "context_length": 1048576},
            {"id": "deepseek/deepseek-r1-distill-qwen-32b", "created": 7, "context_length": 131072},
            {"id": "deepseek/deepseek-tiny", "created": 6, "context_length": 32768},
            {"id": "qwen/qwen3", "created": 10, "context_length": 262144},
        ]
        self.assertEqual(ds.pick_auto_model(models), "deepseek/deepseek-v3.2")


class ReasoningTests(unittest.TestCase):
    def test_effort_maps_to_openrouter_reasoning(self):
        self.assertEqual(ds.reasoning_param("xhigh"), {"effort": "xhigh"})
        self.assertEqual(ds.reasoning_param(""), {"effort": "high"})
        self.assertEqual(ds.reasoning_param("off"), {"enabled": False})
        with self.assertRaises(SystemExit):
            ds.reasoning_param("medium")
        self.assertEqual(ds.reasoning_param("max"), {"effort": "max"})

    def test_default_model_is_a_single_family_deepseek_id(self):
        self.assertEqual(ds.resolve_model(""), "deepseek/deepseek-v4.1-flash-1214")
        self.assertIn("default: deepseek/deepseek-v4.1-flash-1214", WORKFLOW)
        self.assertIn("default: high", WORKFLOW)


class PrepareTests(unittest.TestCase):
    """review_package.py refuses some PRs for safety, not size; those must not fall back."""

    def repo(self, change):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        old = os.getcwd()
        os.chdir(tmp.name)
        self.addCleanup(os.chdir, old)
        run = lambda *a: subprocess.run(["git", *a], check=True, capture_output=True)  # noqa: E731
        run("init", "-q")
        run("config", "user.email", "t@example.com")
        run("config", "user.name", "t")
        for name in (*ds.review_package.RULES, "rfcs/specs/wave2-tier1-consensus.md", "Cargo.toml", "deny.toml"):
            Path(name).parent.mkdir(parents=True, exist_ok=True)
            Path(name).write_text("rules\n")
        run("add", "-A")
        run("commit", "-qm", "base")
        base = subprocess.check_output(["git", "rev-parse", "HEAD"]).decode().strip()
        change()
        run("add", "-A")
        run("commit", "-qm", "head", "--allow-empty")
        head = subprocess.check_output(["git", "rev-parse", "HEAD"]).decode().strip()
        return base, head, Path(tmp.name) / "out"

    def test_binary_file_is_refused_not_reduced(self):
        base, head, out = self.repo(lambda: Path("blob.bin").write_bytes(b"\0\1\2"))
        with self.assertRaises(SystemExit):
            ds.prepare("1", base, head, str(out))
        self.assertFalse((out / "input.md").exists())

    def test_empty_comparison_is_refused(self):
        base, head, out = self.repo(lambda: None)
        with self.assertRaises(SystemExit):
            ds.prepare("1", base, head, str(out))

    def test_binary_file_is_refused_after_a_size_refusal_too(self):
        old = ds.review_package.LIMIT
        ds.review_package.LIMIT = 10
        self.addCleanup(setattr, ds.review_package, "LIMIT", old)

        def change():
            Path("a.py").write_text("x = 1\n" * 10)
            Path("blob.bin").write_bytes(b"\0\1\2")
        base, head, out = self.repo(change)
        with self.assertRaises(SystemExit):
            ds.prepare("1", base, head, str(out))

    def test_stacked_pr_diffs_against_its_own_base(self):
        run = lambda *a: subprocess.check_output(["git", *a]).decode().strip()  # noqa: E731

        def change():
            # The stacked base branch adds lower.py; the PR on top adds upper.py.
            Path("lower.py").write_text("lower = 1\n")
            run("add", "-A")
            run("commit", "-qm", "lower PR")
            self.lower = run("rev-parse", "HEAD")
            Path("upper.py").write_text("upper = 2\n")
        base, head, out = self.repo(change)
        ds.prepare("2", base, head, str(out), self.lower)
        text = (out / "input.md").read_text()
        self.assertIn("upper.py", text)
        self.assertNotIn("lower.py", text)
        self.assertIn("Stacked PR", text)
        self.assertIn('"stacked": true', (out / "meta.json").read_text())

    def test_size_refusal_falls_back_to_rules_and_diff(self):
        old = ds.review_package.LIMIT
        ds.review_package.LIMIT = 10
        self.addCleanup(setattr, ds.review_package, "LIMIT", old)
        base, head, out = self.repo(lambda: Path("a.py").write_text("x = 1\n"))
        ds.prepare("1", base, head, str(out))
        self.assertIn('"mode": "reduced"', (out / "meta.json").read_text())


class RunawayTests(unittest.TestCase):
    """Dec 16: 4 of 9 runs reasoned until the 200k cap with no answer; others finished."""

    def run_review(self, finishes):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = self.out = Path(tmp.name)
        (out / "meta.json").write_text('{"pr": "1", "head": "%s", "mode": "full"}' % HEAD)
        (out / "input.md").write_text("package")
        replies = [{"id": f"gen-1765890000-{i:06d}", "model": "deepseek/deepseek-v4.1-flash-1214",
                    "usage": {}, "choices": [{"finish_reason": f,
                                              "message": {"content": "" if f == "length" else MODEL_OUT}}]}
                   for i, f in enumerate(finishes)]
        with mock.patch.dict(os.environ, {"OPENROUTER_API_KEY": "k"}), \
                mock.patch.object(ds, "api", side_effect=replies) as api:
            self.api = api
            ds.review(str(out), "", "high", "github-actions[bot]", "https://x/1")
        return api, (out / "review.md").read_text()

    def test_runaway_is_retried_and_the_finished_attempt_is_posted(self):
        api, body = self.run_review(["length", "stop"])
        self.assertEqual(api.call_count, 2)
        self.assertIn("gen-1765890000-000001", body.splitlines()[0])
        self.assertNotIn("temperature", api.call_args.args[2])

    def test_gives_up_after_every_attempt_runs_away(self):
        with self.assertRaises(SystemExit):
            self.run_review(["length"] * ds.ATTEMPTS)
        self.assertEqual(self.api.call_count, ds.ATTEMPTS)
        self.assertFalse((self.out / "review.md").exists())


class DisclosureTests(unittest.TestCase):
    def test_deepseek_authored_pr_is_refused(self):
        self.assertIn("DeepSeek", ds.check_disclosures("Assisted-by: DeepSeek V3.2"))

    def test_harness_only_disclosure_is_refused(self):
        self.assertIn("names no model", ds.check_disclosures("Assisted-by: Antigravity"))

    def test_other_families_are_fine(self):
        self.assertIsNone(ds.check_disclosures("Assisted-by: Claude Opus 5.5\nCo-Authored-By: GPT-6 <x@y>"))


class WorkflowTests(unittest.TestCase):
    def test_never_runs_pr_code_and_model_step_has_no_github_token(self):
        self.assertNotRegex(WORKFLOW, r"(?m)^\s*pull_request_target\s*:")
        self.assertIn("ref: refs/heads/main", WORKFLOW)
        self.assertIn("persist-credentials: false", WORKFLOW)
        model_step = WORKFLOW.split("- name: Ask DeepSeek through OpenRouter", 1)[1].split("- name:", 1)[0]
        self.assertIn("OPENROUTER_API_KEY", model_step)
        self.assertNotIn("token", model_step.replace("OPENROUTER", ""))

    def test_stacked_posts_skip_the_recount_and_recheck_the_base(self):
        post = WORKFLOW.split("- name: Post the review on the PR head it covers", 1)[1]
        self.assertIn("BASE_SHA: ${{ steps.resolve.outputs.base_sha }}", post)
        self.assertIn('if [[ -z "$BASE_SHA" ]]; then', post)
        self.assertIn(".base.sha", post)

    def test_comment_trigger_is_limited_to_trusted_associations(self):
        self.assertIn('fromJSON(\'["OWNER","MEMBER","COLLABORATOR"]\')', WORKFLOW)
        self.assertIn("permissions: {}", WORKFLOW)


if __name__ == "__main__":
    unittest.main()
