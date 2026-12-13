#!/usr/bin/env python3
"""Unit tests for scripts/check_review_passes.py §1.7 path classification and AGENTS.md parity."""

from __future__ import annotations

from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_review_passes


REPO_ROOT = Path(__file__).resolve().parent.parent
HEAD_SHA = "a" * 40


class _FakeGitHub:
    """Minimal offline GitHub API stub for check_review_passes.evaluate()."""

    def __init__(self, files: list[str], labels: list[str] | None = None) -> None:
        self._files = files
        self._labels = labels or []

    def request(self, method: str, path: str, body: dict | None = None):
        if method == "GET" and path.endswith("/pulls/1"):
            return {
                "head": {"sha": HEAD_SHA},
                "labels": [{"name": name} for name in self._labels],
                "user": {"login": "alice"},
                "body": "Learning: none | Classification fixture.\nAssisted-by: Antigravity (Gemini 3 Pro)",
            }
        if method == "GET" and "/collaborators/" in path:
            return {"role_name": "read"}
        raise AssertionError(f"Unexpected request: {method} {path}")

    def pages(self, path: str) -> list:
        if path.endswith("/pulls/1/files"):
            return [{"filename": f} for f in self._files]
        if path.endswith("/pulls/1/commits"):
            return [
                {
                    "author": {"login": "alice"},
                    "committer": {"login": "alice"},
                    "commit": {"message": "chore: test\n\nAssisted-by: Antigravity (Gemini 3 Pro)"},
                }
            ]
        if path.endswith("/pulls/1/reviews") or path.endswith("/issues/1/comments"):
            return []
        raise AssertionError(f"Unexpected paginated request: {path}")


class LearningTests(unittest.TestCase):
    def test_lock_parity(self):
        workflow = (REPO_ROOT / ".github/workflows/ci-gates.yml").read_text()
        patterns = workflow.split('case "$file" in', 1)[1].strip().split(")", 1)[0]
        self.assertCountEqual(patterns.split("|"), check_review_passes.G1_GLOBS)

    def test_examples_and_multiple_files(self):
        examples = "<!--\nLearning: none | hidden\n-->\n````md\n```\nLearning: none | sample\n````\n~~~\nLearning: none | sample\n~~~\n"
        files = [{"filename": "a"}, {"filename": "b", "status": "modified"}]
        check = check_review_passes.learning_error
        self.assertTrue(check(examples, files))
        body = examples + "Learning: prevented a b | Regression with test."
        self.assertFalse(check(body, files))
        files[1]["status"] = "removed"
        self.assertTrue(check(body, files))

    def test_renamed_entry(self):
        changes = [{"filename": "lessons/entries/L123.json", "status": "renamed"}]
        self.assertTrue(check_review_passes.learning_error("Learning: none | rename", changes))
        self.assertFalse(check_review_passes.learning_error("Learning: new L123 | rename", changes))

    def test_decisions(self):
        files = [{"filename": "src/lib.rs", "status": "modified"}]
        for decision in ("none", "deferred #149", "existing L001 L002", "prevented src/lib.rs"):
            with self.subTest(decision=decision):
                self.assertEqual(check_review_passes.learning_error(
                    f"Attribution\r\nLearning: {decision} | Specific rationale.\r\n\r\nSummary", files), "")

    def test_invalid(self):
        for body in ("", "Learning: <decision and references> | <specific reason>", "Learning:   | reason",
                     "Learning: none | ...", "Learning: none | reason\nLearning: none | reason",
                     "Learning: deferred #0 | reason", "Learning: existing L999 | reason",
                     "Learning: new L001 | reason", "Learning: later | reason",
                     "Learning: prevented absent | reason", "Learning: prevented old | reason"):
            with self.subTest(body=body):
                self.assertTrue(check_review_passes.learning_error(
                    body, [{"filename": "old", "status": "removed"}]))

    def test_added_set(self):
        files = [{"filename": f"lessons/entries/{name}.json", "status": "added"}
                 for name in ("L-261212-fsk9", "L-261211-p4y5")]
        for decision in ("none", "existing L001", "new L-261212-fsk9", "new L001 L002"):
            self.assertTrue(check_review_passes.learning_error(f"Learning: {decision} | reason", files))
        self.assertFalse(check_review_passes.learning_error(
            "Learning: new L-261211-p4y5 L-261212-fsk9 | Two classes.", files))

    def test_body_edit_rechecks_non_category_pr(self):
        class Edited(_FakeGitHub):
            body = ""

            def request(self, *args, **kwargs):
                data = super().request(*args, **kwargs)
                if "head" in data:
                    data["body"] = self.body
                return data

        result = check_review_passes.evaluate(Edited(["CONSTITUTION.md"]), "org/repo", 1)
        self.assertIn("0/2", result["description"])
        self.assertIn("Learning:", result["description"])
        self.assertLessEqual(len(result["description"]), 140)
        gh = Edited(["README.md"])
        for body, expected in [("", "failure"), ("Learning: none | Spelling only.", "success"),
                               ("Learning: deferred | Missing issue.", "failure")]:
            gh.body = body
            result = check_review_passes.evaluate(gh, "post-quantum-reserve/core", 1)
            self.assertEqual(result["state"], expected)
            self.assertEqual(bool(result["learning_error"]), expected == "failure")

    def test_inline_code_does_not_hide_a_decision(self):
        valid = "Learning: none | Corrected a typo."
        for example in ("```Learning: none | example```", "Write `<!--` here.",
                        "Use ``a`<!--`` here. <!-- hidden\nLearning: none | example\n-->",
                        "<!-- `-->`", "~~~md\nLearning: none | example\n~~~"):
            with self.subTest(example=example):
                self.assertEqual(list(check_review_passes.decision_lines(example + "\n" + valid)), [valid])
        for prefix in ("```md", "Unclosed ` then <!--", "Use `<!--` then <!--"):
            self.assertEqual(list(check_review_passes.decision_lines(prefix + "\n" + valid)), [])

    def test_learning_failure_preserves_review_outcome(self):
        class Reviewed(_FakeGitHub):
            def request(self, method, path, body=None):
                pr = super().request(method, path, body)
                pr["body"] = ""
                return pr

            def pages(self, path):
                if path.endswith("/issues/1/comments"):
                    return [{"user": {"login": login}, "html_url": "https://example.org/" + login,
                             "created_at": "2026-12-13T00:00:00Z",
                             "body": (f"Reviewer: @{login} (human) — non-author\n"
                                      f"Commit Reviewed: {HEAD_SHA}\nVerdict: {verdict}")}
                            for login, verdict in (("bob", first), ("carol", "APPROVE"))]
                return super().pages(path)

        for first, summary in (("APPROVE", "2 independent passes on head"),
                               ("REQUEST CHANGES", "1 pass(es) on head request changes")):
            with self.subTest(verdict=first):
                result = check_review_passes.evaluate(Reviewed(["AGENTS.md"]), "org/repo", 1)
                self.assertEqual(result["state"], "failure")
                self.assertIn(summary, result["description"])
                self.assertIn("Learning:", result["description"])


class CheckReviewPassesCategoryTests(unittest.TestCase):
    def test_domain_merkle_spec_requires_g1_maintainer_review(self) -> None:
        spec = "lean/domain-merkle/DomainMerkle/DomainMerkleSpec.lean"
        for path, locked in ((spec, True), (spec.replace("Spec.", "Proofs."), False)):
            with self.subTest(path=path):
                result = check_review_passes.evaluate(_FakeGitHub([path]), "post-quantum-reserve/core", 1)
                self.assertEqual(result["touches_g1"], locked)

    def test_newly_covered_skill_lesson_and_lint_paths_require_two_passes_without_label(self) -> None:
        newly_covered_cases = {
            "claude_bridge": "CLAUDE.md",
            "lessons_doc": "LESSONS.md",
            "agents_skill": ".agents/skills/cross-model-review/SKILL.md",
            "claude_skill_mirror": ".claude/skills/cross-model-review",
            "lesson_entry": "lessons/entries/L001.json",
            "lesson_replay": "lessons/replay/L001.mersenne31.rs",
            "repo_lint_script": "scripts/repo_lint.py",
            "lesson_id_script": "scripts/lesson_id.py",
            "review_passes_script": "scripts/check_review_passes.py",
        }
        for label, changed_path in newly_covered_cases.items():
            with self.subTest(family=label, path=changed_path):
                gh = _FakeGitHub([changed_path])
                result = check_review_passes.evaluate(gh, "post-quantum-reserve/core", 1)
                self.assertTrue(
                    result["in_category"],
                    f"Expected unlabeled PR touching '{changed_path}' to be classified in §1.7 category",
                )
                self.assertEqual(result["state"], "failure")
                self.assertIn("0/2", result["description"])

    def test_non_category_paths_remain_outside_without_label(self) -> None:
        for non_cat_path in ("LEDGER.json", "crates/pq-bench/README.md"):
            with self.subTest(path=non_cat_path):
                gh = _FakeGitHub([non_cat_path])
                result = check_review_passes.evaluate(gh, "post-quantum-reserve/core", 1)
                self.assertFalse(result["in_category"])
                self.assertEqual(result["state"], "success")

    def test_agents_md_section_1_7_category_paths_match_checker_globs(self) -> None:
        agents_text = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
        m = re.search(
            r"7\.\s+\*\*Multi-Pass Review[^*]*\*\*[^\n]*?The category covers ([^\n]+?) and consensus-rule changes in `crates/`",
            agents_text,
        )
        self.assertIsNotNone(m, "Could not locate §1.7 'The category covers ...' sentence in AGENTS.md")
        listed_tokens = re.findall(r"`([^`]+)`", m.group(1))
        normalized_from_doc = [tok + "*" if tok.endswith("/") else tok for tok in listed_tokens]
        self.assertEqual(
            sorted(normalized_from_doc),
            sorted(check_review_passes.CATEGORY_GLOBS),
            "AGENTS.md §1.7 path list and check_review_passes.CATEGORY_GLOBS must stay synchronized",
        )


if __name__ == "__main__":
    unittest.main()
