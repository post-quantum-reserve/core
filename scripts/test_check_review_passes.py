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
                "body": "Assisted-by: Antigravity (Gemini 3 Pro)",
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


class CheckReviewPassesCategoryTests(unittest.TestCase):
    def test_domain_merkle_spec_requires_g1_maintainer_review(self) -> None:
        spec = "lean/domain-merkle/DomainMerkle/DomainMerkleSpec.lean"
        for path, locked in ((spec, True), (spec.replace("Spec.", "Proofs."), False)):
            with self.subTest(path=path):
                result = check_review_passes.evaluate(_FakeGitHub([path]), "post-quantum-reserve/core", 1)
                self.assertEqual(result["touches_g1"], locked)

    def test_wire_codec_spec_requires_g1_maintainer_review(self) -> None:
        for name, locked in (("CodecSpec.lean", True), ("CodecProofs.lean", False)):
            with self.subTest(name=name):
                path = f"lean/wire-codec/WireCodec/{name}"
                result = check_review_passes.evaluate(_FakeGitHub([path]), "post-quantum-reserve/core", 1)
                self.assertEqual(result["touches_g1"], locked)

    def test_workflow_and_review_checker_lock_the_same_paths(self) -> None:
        workflow = (REPO_ROOT / ".github/workflows/ci-gates.yml").read_text(encoding="utf-8")
        g1 = workflow.split("  g1-spec-lock:", 1)[1]
        patterns = re.search(r'case "\$file" in\s+([^)]+)\)', g1)
        self.assertIsNotNone(patterns, "Could not locate the G1 shell case patterns")
        self.assertCountEqual(patterns[1].split("|"), check_review_passes.G1_GLOBS)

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
