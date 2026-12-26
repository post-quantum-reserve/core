"""Tests for the OpenRouter (DeepSeek, Muse) review workflow helper.

The expected parses come from check_review_passes.py (the §1.7 counter), not from
openrouter_review.py itself: a posted review must count as exactly one pass of
the family that gave it.
"""

from pathlib import Path
import urllib.error
import http.client
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

import check_review_passes as counter
import openrouter_review as ds

HEAD = "ab" * 20
WORKFLOW = (Path(__file__).resolve().parents[1] / ".github/workflows/openrouter-review.yml").read_text(encoding="utf-8")
MODEL_OUT = """Review Focus: Regular
Verdict: COMMENT (minor)

### Findings
- **[MINOR] `a.py:1` — x**

### Learning assessment
- z

### Checks Verified
- y
"""


class AssembleTests(unittest.TestCase):
    def body(self, text=MODEL_OUT, model="deepseek/deepseek-v3.2"):
        return ds.assemble(text, "github-actions[bot]", model, "gen-1765890000-AbCdEf", HEAD,
                           "https://github.com/o/r/actions/runs/1", "rules and diff")

    def test_counts_as_one_deepseek_pass_from_the_bot(self):
        p = counter.parse_pass(self.body(), "u", "github-actions[bot]", "t")
        self.assertEqual((p.kind, p.family, p.sha, p.verdict), ("ai", "deepseek", HEAD, "COMMENT"))
        self.assertEqual(p.problems, [])

    def test_muse_counts_as_one_meta_pass_from_the_bot(self):
        for model in ("meta/muse-ember-1.1:free", "meta/muse-ember-1.1"):
            body = ds.assemble(MODEL_OUT, "github-actions[bot]", model, "gen-1765890000-AbCdEf", HEAD,
                               "https://x/1", "rules and diff", "high", family="meta")
            p = counter.parse_pass(body, "u", "github-actions[bot]", "t")
            self.assertEqual((p.kind, p.family, p.sha, p.verdict), ("ai", "meta", HEAD, "COMMENT"))
            self.assertEqual(p.problems, [])
            self.assertIn("Automated Muse (Meta) pass", body)

    def test_stacked_preview_never_counts(self):
        # A stacked diff omits main..base, so the pass must not count if the PR is
        # later retargeted to main with the same head (Gemini pass on bd36761).
        body = ds.assemble(MODEL_OUT, "github-actions[bot]", "deepseek/deepseek-v4.1-flash-1214",
                           "gen-1765890000-AbCdEf", HEAD, "https://x/1", "rules and diff", stacked=True)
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
        # REVIEW.md §4E: every review carries a learning assessment.
        with self.assertRaises(ValueError):
            self.body(MODEL_OUT.replace("### Learning assessment\n- z\n", ""))

    def test_a_second_verdict_line_is_rejected(self):
        # The counter takes the first match, so a quoted template verdict could
        # flip REQUEST CHANGES to APPROVE (DeepSeek pass on 97aa43c).
        with self.assertRaises(ValueError):
            self.body("The required shape uses:\nVerdict: APPROVE (non-blocking)\n\n" + MODEL_OUT)

    def test_heading_variants_are_accepted(self):
        for heading in ("### Learning Assessment", "###  learning assessment", "## **Learning assessment**"):
            body = self.body(MODEL_OUT.replace("### Learning assessment", heading))
            self.assertEqual(counter.parse_pass(body, "u", "github-actions[bot]", "t").verdict, "COMMENT")

    def test_prompt_asks_for_the_learning_assessment(self):
        self.assertIn("### Learning assessment", ds.SYSTEM_PROMPT)
        self.assertIn("LESSONS.md", ds.SYSTEM_PROMPT)


class ModelTests(unittest.TestCase):
    def test_only_single_family_deepseek_ids(self):
        self.assertTrue(ds.only_family("deepseek/deepseek-v3.2", "deepseek"))
        # A distill names a second family, so the counter would reject the pass.
        self.assertFalse(ds.only_family("deepseek/deepseek-r1-distill-qwen-32b", "deepseek"))
        self.assertFalse(ds.only_family("openai/gpt-5", "deepseek"))

    def test_muse_ids_are_meta_only(self):
        self.assertEqual(ds.resolve_model("", "meta"), "meta/muse-ember-1.1")
        self.assertEqual(ds.resolve_model("meta/muse-ember-1.1", "meta"), "meta/muse-ember-1.1")
        for bad in ("meta/llama-4-maverick", "deepseek/deepseek-v3.2", "meta/muse-ember-1.1:extended"):
            with self.assertRaises(SystemExit):
                ds.resolve_model(bad, "meta")
        with self.assertRaises(SystemExit):
            ds.resolve_model("meta/muse-ember-1.1", "deepseek")
        with self.assertRaises(SystemExit):
            ds.resolve_model("", "llama")

    def test_auto_skips_free_listings(self):
        models = [{"id": "meta/muse-ember-1.1", "created": 5, "context_length": 1048576},
                  {"id": "meta/muse-ember-1.1:free", "created": 9, "context_length": 1048576},
                  {"id": "meta/llama-4", "created": 10, "context_length": 1048576}]
        self.assertEqual(ds.pick_auto_model(models, "meta"), "meta/muse-ember-1.1")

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

    def test_muse_efforts_have_no_off(self):
        # Ember 1.1 thinks always; disabling reasoning is an API error.
        self.assertEqual(ds.reasoning_param("medium", "meta"), {"effort": "medium"})
        self.assertEqual(ds.reasoning_param("", "meta"), {"effort": "high"})
        for bad in ("off", "xhigh"):
            with self.assertRaises(SystemExit):
                ds.reasoning_param(bad, "meta")

    def test_default_model_is_a_single_family_deepseek_id(self):
        self.assertEqual(ds.resolve_model(""), "deepseek/deepseek-v4.1-flash-1214")
        self.assertIn('model="${model:-deepseek/deepseek-v4.1-flash-1214}"', WORKFLOW)
        self.assertIn("vars.MUSE_REVIEW_MODEL || 'meta/muse-ember-1.1'", WORKFLOW)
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
        self.assertNotIn("lower = 1", text.split("## Every file", 1)[0])
        self.assertIn("Stacked PR", text)
        self.assertIn('"stacked": true', (out / "meta.json").read_text())

    def test_an_oversized_file_does_not_push_out_the_others(self):
        # PR #609 (Dec 25): one large vectors file, and the model lost every changed file.
        small, big = "small.py", "vectors/big.json"

        def change():
            for name, line in ((small, "kept = 1\n"), (big, "[1, 2, 3]\n")):
                Path(name).parent.mkdir(exist_ok=True)
                Path(name).write_text(line * 400)
            subprocess.run(["git", "add", "-A"], check=True)
            subprocess.run(["git", "commit", "-qm", "main"], check=True)
            self.main = subprocess.check_output(["git", "rev-parse", "HEAD"]).decode().strip()
            for name in (small, big):
                with open(name, "a") as f:
                    f.write("changed\n")
        _, head, out = self.repo(change)
        with mock.patch.object(ds, "MAX_INPUT_CHARS", 10_000):
            ds.prepare("1", self.main, head, str(out))
        text = (out / "input.md").read_text()
        self.assertLessEqual(len(text), 10_000)
        self.assertIn(f'M "{small}": in full below', text)
        self.assertEqual(text.count("kept = 1"), 400 + 4)  # the file, plus the diff's context
        self.assertIn(f'M "{big}": NOT shown in full (no room), diff only', text)
        self.assertIn("(1 changed files only as a diff", json.loads((out / "meta.json").read_text())["scope"])
        with mock.patch.object(ds, "SMALL_DATA_CHARS", 10):
            ds.prepare("1", self.main, head, str(out))
        self.assertIn(f'M "{big}": in full below', (out / "input.md").read_text())

    def test_rules_and_diff_over_the_limit_are_refused(self):
        base, head, out = self.repo(lambda: Path("a.py").write_text("x = 1\n" * 3000))
        with mock.patch.object(ds, "MAX_INPUT_CHARS", 10_000), self.assertRaises(SystemExit):
            ds.prepare("1", base, head, str(out))
        self.assertFalse((out / "input.md").exists())

    def crowded(self, path, limit, **patches):
        """One edited file, a locked spec and two related files (the callee ranks first)."""
        pad = "// edit\n" * 300
        def change():
            for name, body in {path: "fn edited() {}\n" + pad, "lean/p/P/BigSpec.lean": "-- locked spec\n" * 200,
                               "src/callee.rs": "fn first_choice() {}\n" + "// callee\n" * 300,
                               "src/mention.rs": "fn go() { first_choice() }\n" + "// mention\n" * 300,
                               **{f"f/{i}.rs": "\n" for i in range(30)}}.items():
                Path(name).parent.mkdir(parents=True, exist_ok=True)
                Path(name).write_text(body)
            subprocess.run(["git", "add", "-A"], check=True)
            subprocess.run(["git", "commit", "-qm", "main"], check=True)
            self.main = subprocess.check_output(["git", "rev-parse", "HEAD"]).decode().strip()
            Path(path).write_text("fn edited() { first_choice() }\n" + pad)
        _, head, out = self.repo(change)
        with mock.patch.multiple(ds, MAX_INPUT_CHARS=limit, **patches):
            ds.prepare("1", self.main, head, str(out))
        text = (out / "input.md").read_text()
        self.assertLessEqual(len(text), limit)
        return text, json.loads((out / "meta.json").read_text())["scope"]

    def test_related_files_stop_at_their_cap_best_first(self):
        text, scope = self.crowded("src/edit.rs", 100_000, MAX_RELATED_CHARS=4_000)
        self.assertIn('Related file "src/callee.rs"', text)
        self.assertNotIn('Related file "src/mention.rs"', text)
        self.assertIn("1 related files", scope)

    def test_a_locked_spec_without_room_is_named(self):
        # Opus review of 89adc4d: 13 of 58 past PRs lost locked specs without a word.
        spec, left_out = "## Base main / lean/p/P/BigSpec.lean", 'main\'s "lean/p/P/BigSpec.lean": NOT shown (no room)'
        text, scope = self.crowded("src/edit.rs", 15_500)
        self.assertNotIn(spec, text)
        self.assertIn(left_out, text)
        self.assertIn("1 of main's specs and registries left out", scope)
        # With room it is there, and nothing is reported.
        text, scope = self.crowded("src/edit.rs", 100_000)
        self.assertIn(spec, text)
        self.assertIn('Related file "src/mention.rs"', text)
        self.assertNotIn("NOT shown", text)
        self.assertNotIn("left out", scope)
        # A change to the rules is judged against the specs, so they come first.
        text, _ = self.crowded("crates/core-types/src/edit.rs", 15_500)
        self.assertIn(spec, text)
        self.assertNotIn('Related file "src/mention.rs"', text)

    def test_other_root_documents_keep_related_files_first(self):
        # #614 touches AGENTS.md only there, and lost all 12 of its related files.
        self.assertTrue(ds.RULE_CHANGE.search("ARCHITECTURE.md"))
        self.assertTrue(ds.RULE_CHANGE.search("lean/p/P/BigSpec.lean"))
        for path in ("AGENTS.md", "docs/ARCHITECTURE.md", "crates/node/src/lib.rs"):
            self.assertIsNone(ds.RULE_CHANGE.search(path), path)

    def test_a_missing_file_list_is_named(self):
        text, _ = self.crowded("src/edit.rs", 4_400)
        self.assertNotIn("## Every file", text)
        self.assertIn("The list of every file at the PR head: NOT shown", text)

    def test_a_small_changed_data_file_comes_before_related_files(self):
        # #614: a changed 2.3 KB AndroidManifest.xml was cut while unchanged files went in.
        text, _ = self.crowded("app/Manifest.xml", 9_500)
        self.assertIn('M "app/Manifest.xml": in full below', text)

    def test_a_package_over_the_limit_is_refused(self):
        with mock.patch.object(ds, "package", return_value=("x" * 11, "")), \
                mock.patch.object(ds, "MAX_INPUT_CHARS", 10), tempfile.TemporaryDirectory() as d:
            with self.assertRaises(SystemExit):
                ds.prepare("1", "a", "b", d)
            self.assertFalse((Path(d) / "input.md").exists())

    def related_package(self):
        """main holds a library, its caller, its test and unrelated code; the PR edits one user of it."""
        files = {
            "crates/q/src/fountain.rs": "pub struct FountainDecoder;\nimpl FountainDecoder { fn check_len() {} }\n",
            "crates/q/src/limits.rs": "pub fn within_budget(n: usize) -> bool { n < 9 }\n",
            "crates/q/src/caller.rs": "fn go() { within_budget(1); }\n",
            "crates/q/tests/replay.rs": "// replays vectors/m.json\n#[test] fn t() { within_budget(2); }\n",
            "crates/q/src/unrelated.rs": "fn nothing_here() {}\n",
            "vectors/m.json": "[]\n",
            **{f"crates/q/src/filler{i}.rs": f"fn filler_{i}() {{}}\n" for i in range(30)},
        }

        def change():
            for name, body in files.items():
                Path(name).parent.mkdir(parents=True, exist_ok=True)
                Path(name).write_text(body)
            subprocess.run(["git", "add", "-A"], check=True)
            subprocess.run(["git", "commit", "-qm", "main"], check=True)
            self.main = subprocess.check_output(["git", "rev-parse", "HEAD"]).decode().strip()
            Path("crates/q/src/limits.rs").write_text(
                "pub fn within_budget(n: usize) -> bool { FountainDecoder::check_len(); n < 10 }\n")
        _, head, out = self.repo(change)
        ds.prepare("1", self.main, head, str(out))
        return (out / "input.md").read_text()

    def test_callees_callers_and_tests_of_the_change_are_included(self):
        # #371 and #339 (Dec 22): findings were wrong because fountain.rs and the
        # vector replay test were not in the package.
        text = self.related_package()
        for path in ("src/fountain.rs", "src/caller.rs", "tests/replay.rs"):
            self.assertIn(f'## Related file "crates/q/{path}" (head, not changed by this PR)', text)
        self.assertNotIn('Related file "crates/q/src/unrelated.rs"', text)
        self.assertNotIn('Related file "crates/q/src/limits.rs"', text)

    def test_every_head_file_is_listed(self):
        text = self.related_package()
        self.assertIn('"crates/q/src/unrelated.rs"', text)
        self.assertIn("If it does not, do not report a", ds.SYSTEM_PROMPT)

    def test_new_files_appear_once(self):
        base, head, out = self.repo(lambda: Path("a.py").write_text("only_in_the_diff = 1\n"))
        ds.prepare("1", base, head, str(out))
        text = (out / "input.md").read_text()
        self.assertEqual(text.count("only_in_the_diff"), 1)
        self.assertIn('A "a.py": new, complete in the diff', text)

    def test_definitions_in_each_language(self):
        source = ("pub(crate) const fn div_rem() {}\npub const LIMIT: u8 = 1;\nenum Verdict {}\ntheorem Codec.round_trip : True\n"
                  "MAX_TRIES = 3\nLIMIT_BYTES: int = 4\nfun MainActivity.render() {}\nrun_all() {\n")
        self.assertEqual(ds.definitions(source), {"div_rem", "LIMIT", "Verdict", "round_trip", "MAX_TRIES", "LIMIT_BYTES",
                                                  "render", "run_all"})


class RunawayTests(unittest.TestCase):
    """Dec 16: 4 of 9 runs reasoned until the 200k cap with no answer; others finished."""

    def setUp(self):
        budget = mock.patch.object(ds, "lookup_budget", return_value=0.1)
        budget.start()
        self.addCleanup(budget.stop)

    def run_review(self, finishes, family="deepseek", model="deepseek/deepseek-v4.1-flash-1214"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = self.out = Path(tmp.name)
        (out / "meta.json").write_text('{"pr": "1", "head": "%s", "scope": "rules and diff"}' % HEAD)
        (out / "input.md").write_text("package")
        replies = [{"id": f"gen-1765890000-{i:06d}", "model": model,
                    "usage": {}, "choices": [{"finish_reason": "stop" if f == "empty" else f,
                                              "message": {"content": MODEL_OUT if f == "stop" else ""}}]}
                   for i, f in enumerate(finishes)]
        with mock.patch.dict(os.environ, {"OPENROUTER_API_KEY": "k"}), \
                mock.patch.object(ds, "api", side_effect=replies) as api:
            self.api = api
            ds.review(family, str(out), "", "high", "github-actions[bot]", "https://x/1")
        return api, (out / "review.md").read_text()

    def test_runaway_is_retried_and_the_finished_attempt_is_posted(self):
        api, body = self.run_review(["length", "stop"])
        self.assertEqual(api.call_count, 2)
        self.assertIn("gen-1765890000-000001", body.splitlines()[0])
        self.assertNotIn("temperature", api.call_args.args[2])

    def test_an_answer_with_no_text_is_retried(self):
        # #647, Dec 25: two runs stopped normally with 34k and 48k tokens, all of them reasoning.
        api, body = self.run_review(["empty", "stop"])
        self.assertEqual(api.call_count, 2)
        self.assertIn("gen-1765890000-000001", body.splitlines()[0])

    def test_muse_uses_the_paid_listing_and_counts_as_meta(self):
        # The :free listing had no endpoints on Dec 16 (Gemini pass on 3203f78).
        api, body = self.run_review(["stop"], "meta", "meta/muse-ember-1.1")
        self.assertEqual(api.call_args.args[2]["model"], "meta/muse-ember-1.1")
        self.assertNotIn("temperature", api.call_args.args[2])
        self.assertEqual(counter.parse_pass(body, "u", "github-actions[bot]", "t").family, "meta")

    def test_a_cut_off_reply_is_retried(self):
        good = {"id": "gen-1765890000-000009", "model": "deepseek/deepseek-v4.1-flash-1214", "usage": {},
                "choices": [{"finish_reason": "stop", "message": {"content": MODEL_OUT}}]}
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = Path(tmp.name)
        (out / "meta.json").write_text('{"pr": "1", "head": "%s", "scope": "rules and diff"}' % HEAD)
        (out / "input.md").write_text("package")
        cut = json.JSONDecodeError("Expecting value", "\n" * 70, 70)
        with mock.patch.dict(os.environ, {"OPENROUTER_API_KEY": "k"}), \
                mock.patch.object(ds, "api", side_effect=[cut, OSError("reset"), good]) as api:
            ds.review("deepseek", str(out), "", "high", "github-actions[bot]", "https://x/1")
        self.assertEqual(api.call_count, 3)
        self.assertIn("gen-1765890000-000009", (out / "review.md").read_text())

    def review_with(self, *effects):
        good = {"id": "gen-1765890000-000009", "model": "deepseek/deepseek-v4.1-flash-1214", "usage": {},
                "choices": [{"finish_reason": "stop", "message": {"content": MODEL_OUT}}]}
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = self.out = Path(tmp.name)
        (out / "meta.json").write_text('{"pr": "1", "head": "%s", "scope": "rules and diff"}' % HEAD)
        (out / "input.md").write_text("package")
        with mock.patch.dict(os.environ, {"OPENROUTER_API_KEY": "k"}), \
                mock.patch.object(ds, "api", side_effect=[*effects, good]) as api:
            self.api = api
            ds.review("deepseek", str(out), "", "high", "github-actions[bot]", "https://x/1")

    @staticmethod
    def http_error(code):
        body = io.BytesIO(b'{"error":{"message":"maximum context length is 163840 tokens","code":%d}}' % code)
        return urllib.error.HTTPError("https://openrouter.ai/api/v1/chat/completions", code, "err", {}, body)

    def test_a_mid_body_cut_off_is_retried(self):
        # Gemini pass on 5745a39: IncompleteRead and a cut UTF-8 sequence are not OSError.
        self.review_with(http.client.IncompleteRead(b"  ", 157), UnicodeDecodeError("utf-8", b"\xe2", 0, 1, "cut"))
        self.assertEqual(self.api.call_count, 3)

    def test_transient_http_errors_are_retried(self):
        self.review_with(self.http_error(502), self.http_error(429))
        self.assertEqual(self.api.call_count, 3)

    def test_permanent_http_errors_fail_at_once_with_the_reason(self):
        for code in (400, 401, 402, 403):
            with self.subTest(code=code), self.assertRaises(SystemExit), \
                    mock.patch("sys.stderr", new_callable=io.StringIO) as err:
                self.review_with(self.http_error(code))
            self.assertEqual(self.api.call_count, 1)
            self.assertIn("maximum context length", err.getvalue())

    def test_gives_up_after_every_attempt_runs_away(self):
        with self.assertRaises(SystemExit):
            self.run_review(["length"] * ds.ATTEMPTS)
        self.assertEqual(self.api.call_count, ds.ATTEMPTS)
        self.assertFalse((self.out / "review.md").exists())


class LookupTests(unittest.TestCase):
    """The model reads and searches the PR head between rounds, within fixed limits."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        for args in (["init", "-q"], ["config", "user.email", "t@example.com"], ["config", "user.name", "t"]):
            subprocess.run(["git", *args], check=True)
        Path("src").mkdir()
        Path("src/a.rs").write_text("one\ntwo needle\nthree\n")
        Path("src/b.rs").write_text("-needle\n")
        Path("other.md").write_text("needle\n")
        Path("blob.bin").write_bytes(b"\0needle")
        Path("link").symlink_to("/etc/passwd")
        subprocess.run(["git", "add", "-A"], check=True)
        subprocess.run(["git", "commit", "-qm", "head"], check=True)
        self.head = subprocess.check_output(["git", "rev-parse", "HEAD"]).decode().strip()
        # Lookups must read the commit, not the working tree.
        Path("src/a.rs").write_text("working tree\n")
        Path("secret").write_text("needle\n")
        self.out = Path(tmp.name) / "out"
        self.out.mkdir()
        (self.out / "meta.json").write_text(json.dumps({"pr": "1", "head": self.head, "scope": "rules and diff"}))
        (self.out / "input.md").write_text("package")

    def call(self, name, **args):
        return ds.look_up(self.head, {"function": {"name": name, "arguments": json.dumps(args)}})

    def test_read_file(self):
        self.assertEqual(self.call("read_file", path="src/a.rs"), "1: one\n2: two needle\n3: three\n")
        self.assertEqual(self.call("read_file", path="src/a.rs", start_line=2, end_line=2), "2: two needle\n")
        self.assertIn("has 3", self.call("read_file", path="src/a.rs", start_line=9))
        self.assertIn('Same name: ["src/a.rs"]', self.call("read_file", path="lib/a.rs"))
        self.assertIn("Binary", self.call("read_file", path="blob.bin"))

    def test_read_file_says_where_it_was_cut(self):
        with mock.patch.object(ds, "MAX_RESULT_CHARS", 20):
            self.assertEqual(self.call("read_file", path="src/a.rs"),
                             "1: one\n[cut here; 3 lines in all, go on with start_line 2]\n")

    def test_nothing_outside_the_commit_can_be_read(self):
        for path in ("secret", "link", "/etc/passwd", "../out/meta.json", "HEAD:src/a.rs", "-h", ".git/config"):
            self.assertIn("No file", self.call("read_file", path=path), path)

    def test_search(self):
        self.assertEqual(self.call("search", text="needle"), "other.md:1:needle\nsrc/a.rs:2:two needle\nsrc/b.rs:1:-needle")
        self.assertEqual(self.call("search", text="needle", path="src"), "src/a.rs:2:two needle\nsrc/b.rs:1:-needle")
        # Fixed strings and literal paths, never options or patterns.
        self.assertEqual(self.call("search", text="-needle"), "src/b.rs:1:-needle")
        self.assertEqual(self.call("search", text="n.*e"), "No matches at the PR head.")
        # A path that names nothing is not evidence that the text is absent.
        for path in (":(exclude)src", "src/*.rs", "*.rs", "source", "src/a", "../src", "/etc", "\ud83d"):
            self.assertIn("Not searched", self.call("search", text="needle", path=path), path)
        self.assertEqual(self.call("search", text="needle", path="src/"), self.call("search", text="needle", path="src"))
        self.assertIn("one non-empty line", self.call("search", text="a\nb"))
        with mock.patch.object(ds, "MAX_MATCHES", 1):
            self.assertEqual(self.call("search", text="needle"), "other.md:1:needle\n[3 matches, first 1 shown]")

    def test_a_file_named_like_a_pattern_matches_only_itself(self):
        # Such a name passes the path check, so only --literal-pathspecs stops the pattern.
        Path("*.rs").write_text("needle\n")
        subprocess.run(["git", "--literal-pathspecs", "add", "*.rs"], check=True)
        subprocess.run(["git", "commit", "-qm", "pattern"], check=True)
        head = subprocess.check_output(["git", "rev-parse", "HEAD"]).decode().strip()
        self.assertEqual(ds.search(head, "needle", "*.rs"), "*.rs:1:needle")

    def test_search_says_where_a_line_was_cut(self):
        with mock.patch.object(ds, "head_files", return_value={}), mock.patch.object(ds.subprocess, "run") as run:
            run.return_value = mock.Mock(returncode=0, stdout=(f"{self.head}:a:1:" + "x" * 300 + "needle\n").encode())
            self.assertRegex(self.call("search", text="needle"), r"^a:1:x+ \[line cut")

    def test_arguments_git_or_json_cannot_take_are_answered(self):
        # DeepSeek and Opus passes on 4db380b: each of these ended the run without a review.
        for args in ({"text": "a" * 200_000}, {"text": "a", "path": "b" * 200_000}):
            self.assertIn("too long", self.call("search", **args))
        with mock.patch.object(ds, "MAX_ARGUMENT_CHARS", 10**6):
            self.assertEqual(self.call("search", text="a" * 131_072), "Lookup failed: OSError.")
        self.assertEqual(self.call("search", text="\ud83d"), "Lookup failed: UnicodeEncodeError.")
        for raw in ('{"path": "src/a.rs", "start_line": ' + "1" * 5000 + "}", "[" * 200_000):
            self.assertIn("not valid JSON", ds.look_up(self.head, {"function": {"name": "read_file", "arguments": raw}}))

    def test_bad_calls_are_answered(self):
        for function in ({"name": "run", "arguments": "{}"}, {"name": "read_file", "arguments": "{"},
                         {"name": "read_file", "arguments": "[]"}, {"name": "read_file", "arguments": "{}"},
                         {"name": "read_file", "arguments": '{"path": 1}'}, {"name": "search", "arguments": '{"text": "a", "x": 1}'},
                         {"name": "read_file", "arguments": '{"path": "src/a.rs", "start_line": "2"}'}):
            self.assertRegex(ds.look_up(self.head, {"function": function}), "No such tool|JSON|Wrong arguments")
        self.assertIn("No such tool", ds.look_up(self.head, {}))

    def run_review(self, *replies, key=None):
        """Run review() against canned replies; returns each chat request as it was sent."""
        queue, sent = list(replies), []

        def api(method, path, body=None, timeout=60):
            if path == "/key":
                return {"data": {"limit_remaining": key}}
            sent.append(json.loads(json.dumps(body)))
            reply = queue.pop(0)
            if isinstance(reply, Exception):
                raise reply
            return {"id": f"gen-1765890000-{len(sent):06d}", "model": "deepseek/deepseek-v4.1-flash-1214", **reply}
        with mock.patch.dict(os.environ, {"OPENROUTER_API_KEY": "k"}), mock.patch.object(ds, "api", api):
            try:
                ds.review("deepseek", str(self.out), "", "high", "github-actions[bot]", "https://x/1")
            finally:
                self.sent = sent
        self.assertEqual(queue, [])
        return sent

    @staticmethod
    def asks(*texts, cost=0.01):
        return {"usage": {"cost": cost}, "choices": [{"finish_reason": "tool_calls", "message": {
            "content": None, "reasoning": "r", "reasoning_details": [{"type": "reasoning.text", "text": "r"}],
            "tool_calls": [{"id": f"c{i}", "type": "function",
                            "function": {"name": "search", "arguments": json.dumps({"text": t})}}
                           for i, t in enumerate(texts)]}}]}

    ANSWER = {"usage": {"cost": 0.01}, "choices": [{"finish_reason": "stop", "message": {"content": MODEL_OUT}}]}

    def test_results_go_back_to_the_model_and_the_last_reply_is_posted(self):
        first, second = self.run_review(self.asks("two", "nowhere"), self.ANSWER)
        self.assertEqual(first["tool_choice"], "auto")
        turn, *results = second["messages"][2:]
        self.assertEqual(turn["reasoning_details"], [{"type": "reasoning.text", "text": "r"}])
        self.assertEqual([(r["tool_call_id"], r["content"]) for r in results],
                         [("c0", "src/a.rs:2:two needle"), ("c1", "No matches at the PR head.")])
        body = (self.out / "review.md").read_text()
        self.assertIn("gen-1765890000-000002", body.splitlines()[0])
        self.assertIn("plus 2 lookups at the PR head", body)
        self.assertEqual(counter.parse_pass(body, "u", "github-actions[bot]", "t").problems, [])

    def assert_lookups_end(self, sent):
        self.assertEqual([r["tool_choice"] for r in sent], ["auto", "none"])
        self.assertIn("No more lookups", sent[-1]["messages"][-1]["content"])

    def test_each_limit_ends_the_lookups(self):
        for name, value in (("MAX_LOOKUP_ROUNDS", 1), ("MAX_LOOKUP_COST", 0.01), ("MAX_LOOKUP_CHARS", 1),
                            ("MAX_LOOKUP_SECONDS", 0)):
            with self.subTest(name), mock.patch.object(ds, name, value):
                self.assert_lookups_end(self.run_review(self.asks("two"), self.ANSWER))
        big = self.asks("two")
        big["usage"]["prompt_tokens"] = ds.MAX_LOOKUP_PROMPT_TOKENS
        self.assert_lookups_end(self.run_review(big, self.ANSWER))

    def test_cost_and_size_add_up_over_rounds(self):
        with mock.patch.object(ds, "MAX_LOOKUP_COST", 0.1):
            sent = self.run_review(self.asks("two", cost=0.06), self.asks("two", cost=0.06), self.ANSWER)
        self.assertEqual([r["tool_choice"] for r in sent], ["auto", "auto", "none"])
        with mock.patch.object(ds, "MAX_LOOKUP_CHARS", 30):  # each result has 21 characters
            sent = self.run_review(self.asks("two"), self.asks("two", "two"), self.ANSWER)
        self.assertEqual([r["tool_choice"] for r in sent], ["auto", "auto", "none"])
        self.assertIn("limit is reached", sent[2]["messages"][-2]["content"])

    def test_a_nearly_used_up_key_lowers_the_cost_limit(self):
        # $3 a day for the key: with 2 cents left, one cent may go to lookups.
        self.assert_lookups_end(self.run_review(self.asks("two"), self.ANSWER, key=0.02))
        self.assertEqual(self.run_review(self.asks("two"), self.ANSWER, key=2.0)[1]["tool_choice"], "auto")

    def test_an_unreadable_key_limit_keeps_the_default(self):
        for effect in (OSError("down"), [{}], [{"data": None}]):
            with mock.patch.object(ds, "api", side_effect=effect):
                self.assertEqual(ds.lookup_budget(), ds.MAX_LOOKUP_COST)

    def test_too_many_calls_at_once_are_still_each_answered(self):
        with mock.patch.object(ds, "MAX_CALLS_PER_ROUND", 1):
            sent = self.run_review(self.asks("two", "one"), self.ANSWER)
        self.assertIn("at most 1", sent[1]["messages"][-1]["content"])

    def test_asking_on_after_the_limit_gives_up(self):
        with mock.patch.object(ds, "MAX_LOOKUP_ROUNDS", 1), self.assertRaises(SystemExit):
            self.run_review(*[self.asks("two")] * (1 + ds.ATTEMPTS))
        self.assertEqual(len(self.sent), 1 + ds.ATTEMPTS)
        self.assertFalse((self.out / "review.md").exists())

    def test_replies_without_text_end_the_run_after_three(self):
        # Three in all, also with lookups in between: one that went uncounted would loop at our cost.
        def empty(text=None):
            return {"usage": {"cost": 0.01}, "choices": [{"finish_reason": "stop", "message": {
                "content": text, "reasoning": MODEL_OUT}}]}
        for replies in ([empty(" \n"), empty(""), empty()],
                        [self.asks("two"), empty(), self.asks("two"), empty(), self.asks("two"), empty()]):
            with self.subTest(calls=len(replies)):
                with self.assertRaises(SystemExit):
                    self.run_review(*replies, self.ANSWER)
                self.assertEqual(len(self.sent), len(replies))
                self.assertFalse((self.out / "review.md").exists())

    def test_a_reply_cut_off_by_the_provider_is_not_posted(self):
        # OpenRouter returns the text written before the failure, here cut in the last section.
        for finish in ("error", "content_filter"):
            cut = {"usage": {}, "choices": [{"finish_reason": finish, "message": {"content": MODEL_OUT[:-4]}}]}
            with self.subTest(finish):
                self.assertEqual(len(self.run_review(cut, self.ANSWER)), 2)
                self.assertIn("gen-1765890000-000002", (self.out / "review.md").read_text())

    def test_text_beside_a_lookup_request_is_not_the_answer(self):
        ask = self.asks("two")
        ask["choices"][0]["message"]["content"] = "Let me check."
        self.assertEqual(len(self.run_review(ask, self.ANSWER)), 2)

    def test_a_failed_round_is_retried_without_repeating_lookups(self):
        sent = self.run_review(self.asks("two"), OSError("reset"), self.ANSWER)
        self.assertEqual(sent[1], sent[2])

    def test_a_model_without_tools_still_reviews(self):
        error = urllib.error.HTTPError("https://x", 404, "err", {}, io.BytesIO(b"No endpoints support tool use"))
        sent = self.run_review(error, self.ANSWER)
        self.assertNotIn("tools", sent[1])
        self.assertNotIn("read_file", sent[1]["messages"][0]["content"])
        self.assertNotIn("lookups", (self.out / "review.md").read_text())


class DisclosureTests(unittest.TestCase):
    def test_deepseek_authored_pr_is_refused(self):
        self.assertIn("DeepSeek", ds.check_disclosures("Assisted-by: DeepSeek V3.2"))

    def test_harness_only_disclosure_is_refused(self):
        self.assertIn("names no model", ds.check_disclosures("Assisted-by: Antigravity"))

    def test_other_families_are_fine(self):
        self.assertIsNone(ds.check_disclosures("Assisted-by: Claude Opus 5.5\nCo-Authored-By: GPT-6 <x@y>"))

    def test_refusal_exits_with_the_cannot_count_status(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "b").write_text("Assisted-by: Llama 4")
            Path(d, "c").write_text("")
            r = subprocess.run([sys.executable, "-I", str(Path(ds.__file__)), "disclosures", "meta",
                                str(Path(d, "b")), str(Path(d, "c"))], capture_output=True, text=True)
        self.assertEqual(r.returncode, ds.CANNOT_COUNT_EXIT)

    def test_meta_authored_pr_is_refused_for_muse_only(self):
        text = "Assisted-by: Muse Ember 1.1"
        self.assertIn("Muse (Meta) models helped write", ds.check_disclosures(text, "meta"))
        self.assertIsNone(ds.check_disclosures(text, "deepseek"))
        self.assertIsNotNone(ds.check_disclosures("Assisted-by: Llama 4", "meta"))


class WorkflowTests(unittest.TestCase):
    def test_never_runs_pr_code_and_model_step_has_no_github_token(self):
        self.assertNotRegex(WORKFLOW, r"(?m)^\s*pull_request_target\s*:")
        self.assertIn("ref: refs/heads/main", WORKFLOW)
        self.assertIn("persist-credentials: false", WORKFLOW)
        model_step = WORKFLOW.split("- name: Ask the model through OpenRouter", 1)[1].split("- name:", 1)[0]
        self.assertIn("OPENROUTER_API_KEY", model_step)
        self.assertNotIn("token", model_step.replace("OPENROUTER", ""))

    def test_stacked_posts_skip_the_recount_and_recheck_the_base(self):
        post = WORKFLOW.split("- name: Post the review on the PR head it covers", 1)[1]
        self.assertIn("BASE_SHA: ${{ steps.resolve.outputs.base_sha }}", post)
        self.assertIn('if [[ -z "$BASE_SHA" ]]; then', post)
        self.assertIn(".base.sha", post)

    def test_no_automatic_runs(self):
        # Reviews run only on request, once a fix session's head settles (review
        # budget adopted 2026-12-21). Allowlist the triggers (Gemini pass on 67c8341).
        triggers = WORKFLOW.split("\non:\n", 1)[1].split("\npermissions:", 1)[0]
        self.assertEqual(re.findall(r"(?m)^  ([^\s:#]+):", triggers), ["workflow_dispatch", "issue_comment"])
        self.assertNotIn("skip", WORKFLOW)
        self.assertNotIn("continue-on-error", WORKFLOW)

    def test_a_pass_that_cannot_count_fails_the_run(self):
        step = WORKFLOW.split("- name: Check the PR's AI disclosures", 1)[1].split("      - name:", 1)[0]
        self.assertNotIn("if:", step)
        self.assertNotIn("continue-on-error", step)
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as d:
            Path(d, "pr-body.txt").write_text("Assisted-by: Muse Ember 1.1")
            Path(d, "pr-commits.txt").write_text("")
            cmd = step.split("run: ", 1)[1].strip()
            r = subprocess.run(["bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-c", cmd], cwd=root,
                               env=dict(os.environ, RUNNER_TEMP=d, FAMILY="meta"), capture_output=True, text=True)
        self.assertEqual(r.returncode, ds.CANNOT_COUNT_EXIT)
        self.assertIn("::error::", r.stderr)

    def test_comment_trigger_is_limited_to_trusted_associations(self):
        self.assertIn('fromJSON(\'["OWNER","MEMBER","COLLABORATOR"]\')', WORKFLOW)
        self.assertIn("permissions: {}", WORKFLOW)


if __name__ == "__main__":
    unittest.main()
