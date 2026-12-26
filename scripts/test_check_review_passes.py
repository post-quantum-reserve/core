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
    def test_examples_and_multiple_files(self):
        examples = "<!--\nLearning: none | hidden\n-->\n````md\n```\nLearning: none | sample\n````\n~~~\nLearning: none | sample\n~~~\n"
        files = [{"filename": "a"}, {"filename": "b", "status": "modified"}]
        check = check_review_passes.learning_error
        self.assertTrue(check(examples, files))
        body = examples + "Learning: prevented a b | Regression with test."
        self.assertFalse(check(body, files))
        files[1]["status"] = "removed"
        self.assertTrue(check(body, files))

    def test_indented_fences_and_examples(self):
        decisions = check_review_passes.decision_lines
        # An indented delimiter inside a fence neither closes it nor reopens one later.
        body = "```md\n    ```\nLearning: none | still inside fence\n```\nLearning: none | Real."
        self.assertEqual(list(decisions(body)), ["Learning: none | Real."])
        # Indented code blocks and list-nested examples are not decisions.
        body = ("Learning: none | Real.\n\n    Learning: none | example\n"
                "- item:\n    ```\n    Learning: none | nested\n    ```\n\tLearning: none | tab")
        self.assertEqual(list(decisions(body)), ["Learning: none | Real."])
        self.assertEqual(list(decisions("   Learning: none | Three spaces.")),
                         ["Learning: none | Three spaces."])

    def test_indented_comment_opener(self):
        decisions = check_review_passes.decision_lines
        # An indented example <!-- must not hide the real decision line...
        body = "    <!-- example\nLearning: none | Real."
        self.assertEqual(list(decisions(body)), ["Learning: none | Real."])
        # ...nor hide a duplicate from the exactly-one check.
        body = "Learning: none | One.\n\t<!--\nLearning: none | Two."
        self.assertEqual(len(list(decisions(body))), 2)
        self.assertTrue(check_review_passes.learning_error(body, []))
        # An indented --> still closes a real comment.
        body = "<!--\n    -->\nLearning: none | After."
        self.assertEqual(list(decisions(body)), ["Learning: none | After."])

    def test_renamed_entry(self):
        for status in ("renamed", "copied"):
            changes = [{"filename": "lessons/entries/L123.json", "status": status}]
            with self.subTest(status=status):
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
            result = check_review_passes.evaluate(gh, "continuon-org/core", 1)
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
        # Alice's change is Gemini-assisted, so the pass from Codex is the one §1.7 requires.
        class Reviewed(_FakeGitHub):
            def request(self, method, path, body=None):
                pr = super().request(method, path, body)
                pr["body"] = ""
                return pr

            def pages(self, path):
                if path.endswith("/issues/1/comments"):
                    return [{"user": {"login": login}, "html_url": "https://example.org/" + login,
                             "created_at": "2026-12-13T00:00:00Z",
                             "body": (f"Reviewer: @{login} {who} — non-author\n"
                                      f"Commit Reviewed: {HEAD_SHA}\nVerdict: {verdict}")}
                            for login, who, verdict in (
                                ("bob", "(human)", first),
                                ("carol", "via Codex CLI (GPT-6), session codex-0a1b2c3d", "APPROVE"))]
                return super().pages(path)

        for first, summary in (("APPROVE", "2 independent passes on head"),
                               ("REQUEST CHANGES", "1 pass(es) on head request changes")):
            with self.subTest(verdict=first):
                result = check_review_passes.evaluate(Reviewed(["AGENTS.md"]), "org/repo", 1)
                self.assertEqual(result["state"], "failure")
                self.assertIn(summary, result["description"])
                self.assertIn("Learning:", result["description"])


class RequiredFamilyTests(unittest.TestCase):
    """Richard, 2026-12-25: one of the two passes must be Codex or Gemini/Antigravity."""

    MODELS = {
        "codex": "via Codex CLI (GPT-6), session codex-0a1b2c3d",
        "gemini": "via Gemini app (Gemini 4 Carbon), session gemini-app-0a1b2c3d",
        "antigravity": "via Antigravity (Gemini 3.1 Pro), session agy-0a1b2c3d",
        "antigravity-claude": "via Antigravity (Claude Opus 5.6), session agy-4e5f6a7b",
        "deepseek": "via OpenRouter (deepseek/deepseek-v4.1-flash), session gen-0a1b2c3d",
        "muse": "via OpenRouter (meta/muse-ember-1.1), session gen-4e5f6a7b",
        "human": "(human)",
        "human2": "(human)",
        "maintainer": "via Gemini app (Gemini 4 Carbon), session gemini-app-4e5f6a7b",
        "gemma": "via OpenRouter (google/gemma-3-27b-it), session gen-8c9d0e1f",
        "gpt-oss": "via Antigravity (GPT-OSS 120B), session agy-8c9d0e1f",
        "gpt-neox": "via OpenRouter (EleutherAI/gpt-neox-20b), session gen-2a3b4c5d",
        "maintainer-deepseek": "via OpenRouter (deepseek/deepseek-v4.1-flash), session gen-9a8b7c6d",
        "maintainer-gemma": "via Antigravity (Gemma 3 27B), session agy-9a8b7c6d",
        "maintainer-gpt-oss": "via Antigravity (GPT-OSS 120B), session agy-5e4f3a2b",
        "gpt4all": "via OpenRouter (GPT4All Falcon), session gen-6b7c8d9e",
        "glm": "via Codex CLI (GLM-5 in Codex CLI), session codex-8c9d0e1f",
        "falcon": "via Codex CLI (Falcon 3 in Codex CLI), session codex-6b7c8d9e",
        "codex-cli-glm": "via Codex CLI (Codex CLI running GLM-5), session codex-3b4c5d6e",
        "gemini-api-gemma": "via Gemini API (Gemini API: Gemma 3 27B), session gem-3b4c5d6e",
        "gpt-2-7b": "via OpenRouter (GPT-2.7B), session gen-3b4c5d6e",
        "codex-in-gemini-session": "via Codex CLI (GPT-6), session gemini-app-0a1b2c3d",
        "gemini-operator": "(human)",
    }
    # Reviewers that post from another one's account.
    ACCOUNTS = {"gemini-operator": "gemini"}

    def count(self, assisted_by, reviewers, files=("AGENTS.md",), codex_app=False, sha=HEAD_SHA, verdict="APPROVE"):
        """sha and verdict are those of the last reviewer."""
        models = self.MODELS
        account = {name: "r-" + self.ACCOUNTS.get(name, name) for name in reviewers}

        class Reviewed(_FakeGitHub):
            def request(self, method, path, body=None):
                if "/collaborators/r-maintainer" in path:
                    return {"role_name": "maintain"}
                data = super().request(method, path, body)
                if "head" in data:
                    data["body"] = "Learning: none | Fixture.\n" + assisted_by
                return data

            def pages(self, path):
                if path.endswith("/pulls/1/commits"):
                    return [{"author": {"login": "alice"}, "committer": {"login": "alice"},
                             "commit": {"message": "chore: test"}}]
                if path.endswith("/issues/1/comments"):
                    out = [{"user": {"login": account[name]}, "html_url": "https://example.org/" + name,
                            "created_at": "2026-12-25T00:00:00Z",
                            "body": (f"Reviewer: @{account[name]} {models[name]} — non-author\n"
                                     f"Commit Reviewed: {sha if name == reviewers[-1] else HEAD_SHA}\n"
                                     f"Verdict: {verdict if name == reviewers[-1] else 'APPROVE'}")}
                           for name in reviewers]
                    if codex_app:
                        state = ('{"code_review":{"commit_sha":"%s","status":"completed",'
                                 '"has_unresolved_findings":false}}' % HEAD_SHA)
                        out.append({"user": {"login": check_review_passes.CODEX_BOT, "type": "Bot"},
                                    "html_url": "https://example.org/codex", "created_at": "2026-12-25T00:00:00Z",
                                    "body": f"<!-- codex-review-state:v1 {state} -->"})
                    return out
                return super().pages(path)

        return check_review_passes.evaluate(Reviewed(list(files)), "org/repo", 1)

    CLAUDE = "Assisted-by: Claude Code (Claude Opus 5.6)"
    GEMINI = "Assisted-by: Gemini app (Gemini 4 Carbon)"
    GPT = "Assisted-by: Codex (GPT-6)"

    def test_a_codex_or_gemini_pass_is_enough_beside_any_other(self) -> None:
        for author, reviewers in ((self.CLAUDE, ("deepseek", "codex")), (self.CLAUDE, ("deepseek", "gemini")),
                                  (self.CLAUDE, ("muse", "antigravity")), (self.CLAUDE, ("gemini", "codex")),
                                  (self.CLAUDE, ("human", "gemini")), (self.GEMINI, ("deepseek", "codex")),
                                  (self.GPT, ("deepseek", "gemini"))):
            with self.subTest(author=author, reviewers=reviewers):
                result = self.count(author, reviewers)
                self.assertEqual((result["state"], len(result["counted"])), ("success", 2))
        self.assertEqual(self.count(self.CLAUDE, ("deepseek",), codex_app=True)["state"], "success")

    def test_other_families_and_humans_do_not_replace_it(self) -> None:
        for author, reviewers in ((self.CLAUDE, ("deepseek", "muse")), (self.CLAUDE, ("human", "human2")),
                                  (self.CLAUDE, ("deepseek", "muse", "human")),
                                  # Antigravity counts by its model: this is an Anthropic pass.
                                  (self.GPT, ("deepseek", "antigravity-claude")),
                                  # A family that helped write the change does not count for it.
                                  (self.GEMINI, ("deepseek", "muse", "gemini"))):
            with self.subTest(author=author, reviewers=reviewers):
                result = self.count(author, reviewers)
                self.assertGreaterEqual(len(result["counted"]), 2)
                self.assertEqual((result["state"], result["description"]),
                                 ("failure", f"No counted Codex or Gemini pass on head {HEAD_SHA[:7]}"))

    def test_a_gemini_pass_must_itself_count(self) -> None:
        stale = self.count(self.CLAUDE, ("deepseek", "muse", "gemini"), sha="b" * 40)
        self.assertEqual((stale["state"], stale["description"]),
                         ("failure", f"No counted Codex or Gemini pass on head {HEAD_SHA[:7]}"))
        blocked = self.count(self.CLAUDE, ("deepseek", "muse", "gemini"), verdict="REQUEST CHANGES")
        self.assertEqual((blocked["state"], blocked["description"]), ("failure", "1 pass(es) on head request changes"))

    def test_other_models_of_the_two_families_do_not_replace_it(self) -> None:
        for name in ("gemma", "gpt-oss", "gpt-neox", "gpt4all", "glm", "falcon", "codex-cli-glm",
                     "gemini-api-gemma", "gpt-2-7b"):
            with self.subTest(name=name):
                result = self.count(self.CLAUDE, ("deepseek", name))
                self.assertEqual(len(result["counted"]), 2)
                self.assertEqual((result["state"], result["description"]),
                                 ("failure", f"No counted Codex or Gemini pass on head {HEAD_SHA[:7]}"))
        # An earlier Gemma pass does not take the place of the Gemini one.
        self.assertEqual(self.count(self.CLAUDE, ("gemma", "deepseek", "gemini"))["state"], "success")

    def test_names_that_codex_and_gemini_passes_use(self) -> None:
        for name in ("GPT-6", "GPT-6.2 Sol", "gpt-6-codex", "openai/gpt-6", "GPT, version not shown", "ChatGPT 6 Pro",
                     "Codex", "Codex GitHub App", "Gemini 4 Carbon", "Gemini, version not shown",
                     "google/gemini-3.1-pro-preview", "Google Gemini 3 Pro", "`gpt-6.2-sol`, `high` reasoning effort",
                     "**Gemini 3 Pro**", "OpenAI: GPT-6", "GPT\u20116", "GPT-4o",
                     "_Gemini 3 Pro_", "__GPT-6__", "`GPT`, version not shown",
                     "gpt-4o-mini", "models/gemini-2.5-pro", "vertex_ai/gemini-3.1-pro", "openrouter/openai/gpt-6"):
            with self.subTest(name=name):
                self.MODELS = {**self.MODELS, "named": f"via Some CLI ({name}), session some-0a1b2c3d"}
                result = self.count(self.CLAUDE, ("deepseek", "named"))
                self.assertEqual(result["state"], "success", result["description"])

    def test_a_family_that_wrote_the_change_cannot_hide_behind_marks(self) -> None:
        """GPT on #684: "_Gemini 3 Pro_ in Codex CLI" was filed as OpenAI, yet met the rule as Gemini."""
        for name in ("_Gemini 3 Pro_ in Codex CLI", "__Gemini 3 Pro__ in Codex CLI", "*Gemini 3 Pro* in Codex CLI",
                     "Gemini_3_Pro in Codex CLI", "Gem\u0131ni 3 Pro in Codex CLI"):  # (?i) lets a dotless i match
            with self.subTest(name=name):
                self.MODELS = {**self.MODELS, "mixed": f"via Codex CLI ({name}), session review-8c9d0e1f"}
                self.assertEqual(self.count(self.GEMINI, ("deepseek", "mixed"))["state"], "failure")
        # The same marks in a disclosure do not hide who helped write the change.
        self.assertEqual(self.count("Assisted-by: Codex CLI (_Gemini 3 Pro_)", ("deepseek", "gemini"))["state"], "failure")

    def test_a_maintainers_open_model_pass_does_not_hide_the_required_one(self) -> None:
        """Gemini and DeepSeek on #678: a choice of passes that meets every rule must be found."""
        gate = ("scripts/public_api.py",)
        for reviewers, codex_app in ((("maintainer-deepseek", "maintainer-gemma", "gemini"), False),
                                     (("maintainer-deepseek", "maintainer-gpt-oss"), True),
                                     # One of the last two must stand for its family, a maintainer's pass for the other.
                                     (("maintainer-gpt-oss", "maintainer-gemma", "gemini", "codex"), False)):
            with self.subTest(reviewers=reviewers):
                result = self.count(self.CLAUDE, reviewers, files=gate, codex_app=codex_app)
                self.assertEqual(result["state"], "success", result["description"])
        # No valid choice: the maintainer's only pass and the only Gemini pass are of one family.
        result = self.count(self.CLAUDE, ("maintainer-gemma", "gemini", "deepseek"), files=gate)
        self.assertEqual((result["state"], result["description"]),
                         ("failure", f"No counted Codex or Gemini pass on head {HEAD_SHA[:7]}"))

    def test_the_maintainers_pass_stands_for_its_family(self) -> None:
        """On a gate file, the maintainer's Gemini pass counts, whichever of two came first."""
        for reviewers in (("gemini", "maintainer", "deepseek"), ("maintainer", "gemini", "deepseek")):
            with self.subTest(reviewers=reviewers):
                result = self.count(self.CLAUDE, reviewers, files=("scripts/public_api.py",))
                self.assertEqual(result["state"], "success", result["description"])

    def test_one_session_or_one_account_is_one_pass(self) -> None:
        for reviewers in (("gemini", "codex-in-gemini-session"), ("gemini", "gemini-operator")):
            with self.subTest(reviewers=reviewers):
                result = self.count(self.CLAUDE, reviewers)
                self.assertEqual((result["state"], result["description"]),
                                 ("failure", f"1/2 independent passes on head {HEAD_SHA[:7]}"))

    def test_the_same_session_note_is_put_only_on_a_pass_left_out(self) -> None:
        """Gemini on #684: a choice that was tried and dropped must leave no note on a counted pass."""
        self.MODELS = {**self.MODELS,
                       "maintainer-shared": "via OpenRouter (deepseek/deepseek-v4.1-flash), session shared-0a1b2c3d",
                       "gemini-shared": "via Gemini app (Gemini 4 Carbon), session shared-0a1b2c3d",
                       "maintainer-muse": "via OpenRouter (meta/muse-ember-1.1), session gen-5d6e7f8a"}
        result = self.count(self.CLAUDE, ("maintainer-shared", "gemini-shared", "maintainer-muse"),
                            files=("scripts/public_api.py",))
        self.assertEqual(result["state"], "success", result["description"])
        self.assertEqual([p["problems"] for p in result["counted"]], [[], []])
        self.assertEqual([(p["handle"], p["problems"]) for p in result["not_counted"]],
                         [("r-maintainer-shared", ["same session as another counted pass"])])

    def test_no_exemption_when_both_families_helped_write_it(self) -> None:
        result = self.count(self.GEMINI + "\n" + self.GPT, ("deepseek", "muse", "gemini", "codex"))
        self.assertEqual(len(result["counted"]), 2)
        self.assertEqual((result["state"], result["description"]),
                         ("failure", "OpenAI and Google models both helped write this; the owner decides"))

    def test_other_prs_need_no_pass(self) -> None:
        self.assertEqual(self.count(self.CLAUDE, (), files=("README.md",))["state"], "success")


class CheckReviewPassesCategoryTests(unittest.TestCase):
    def test_domain_merkle_spec_requires_g1_maintainer_review(self) -> None:
        spec = "lean/domain-merkle/DomainMerkle/DomainMerkleSpec.lean"
        for path, locked in ((spec, True), (spec.replace("Spec.", "Proofs."), False)):
            with self.subTest(path=path):
                result = check_review_passes.evaluate(_FakeGitHub([path]), "continuon-org/core", 1)
                self.assertEqual(result["touches_g1"], locked)

    def test_wire_codec_spec_requires_g1_maintainer_review(self) -> None:
        for name, locked in (
            ("WireCodec/CodecSpec.lean", True),
            ("WireCodec/CodecProofs.lean", False),
            ("src/WireCodec/CodecSpec.lean", True),
            ("ExportVectors.lean", False),
            ("lakefile.lean", True),
            ("Axioms.lean", True),
            ("AxiomCheck.lean", False),
        ):
            with self.subTest(name=name):
                path = f"lean/wire-codec/{name}"
                result = check_review_passes.evaluate(_FakeGitHub([path]), "continuon-org/core", 1)
                self.assertEqual(result["touches_g1"], locked)

    def test_public_api_checker_requires_maintainer_pass(self) -> None:
        for path, needed in (("scripts/public_api.py", True), ("scripts/test_public_api.py", False)):
            with self.subTest(path=path):
                result = check_review_passes.evaluate(_FakeGitHub([path]), "continuon-org/core", 1)
                self.assertFalse(result["touches_g1"])
                self.assertEqual(result["needs_maintainer"], needed)

    def test_the_script_that_skips_aegis_jobs_requires_maintainer_pass(self) -> None:
        result = check_review_passes.evaluate(_FakeGitHub(["scripts/aegis_inputs.py"]), "continuon-org/core", 1)
        self.assertFalse(result["touches_g1"])
        self.assertTrue(result["in_category"])
        self.assertTrue(result["needs_maintainer"])
        rules = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
        self.assertEqual(rules.count("`scripts/aegis_inputs.py`"), 3)

    def test_gradle_licence_gate_requires_maintainer_pass(self) -> None:
        # Richard, 2026-12-22: the gate and its exception table need his pass.
        for path, needed in (("scripts/check_gradle_licences.py", True),
                             ("aegis/android/gradle-licences.json", True),
                             ("scripts/test_check_gradle_licences.py", False),
                             ("aegis/android/README.md", False)):
            with self.subTest(path=path):
                result = check_review_passes.evaluate(_FakeGitHub([path]), "continuon-org/core", 1)
                self.assertFalse(result["touches_g1"])
                self.assertEqual(result["in_category"], needed)
                self.assertEqual(result["needs_maintainer"], needed)

        # Gemini on #338: two counted passes, neither a maintainer's, still fail.
        class TwoPasses(_FakeGitHub):
            def pages(self, path):
                if path.endswith("/issues/1/comments"):
                    return [{"user": {"login": login}, "html_url": "https://example.org/" + login,
                             "created_at": "2026-12-22T00:00:00Z",
                             "body": (f"Reviewer: @{login} (human) — non-author\n"
                                      f"Commit Reviewed: {HEAD_SHA}\nVerdict: APPROVE")}
                            for login in ("bob", "carol")]
                return super().pages(path)

        result = check_review_passes.evaluate(TwoPasses(["aegis/android/gradle-licences.json"]), "org/repo", 1)
        self.assertEqual(result["state"], "failure")
        self.assertIn("maintainer-reviewed gate files: no counted pass from a maintainer", result["description"])

    def test_aegis_release_gate_requires_maintainer_pass(self) -> None:
        for path, needed in (("scripts/aegis_release_gate.py", True), ("aegis/android/security-review.json", True),
                             ("aegis/android/network-test/drive.py", True), ("scripts/test_aegis_release_gate.py", False),
                             ("aegis/android/README.md", False)):
            with self.subTest(path=path):
                result = check_review_passes.evaluate(_FakeGitHub([path]), "continuon-org/core", 1)
                self.assertFalse(result["touches_g1"])
                self.assertEqual((result["in_category"], result["needs_maintainer"]), (needed, needed))
        # Every script and list that the workflow's own steps name is covered, and none is stale.
        workflow = (REPO_ROOT / ".github/workflows/aegis-release-gate.yml").read_text(encoding="utf-8").split("\njobs:", 1)[1]
        used = set(re.findall(r"\b(?:scripts|aegis/android)/[\w./-]+\.(?:py|sh)\b", workflow)) - {"aegis/android/gradle.sh"}
        self.assertGreaterEqual(len(used), 6)
        for path in used:
            self.assertTrue(check_review_passes.matches(path, check_review_passes.AEGIS_GATE_GLOBS), path)
        rules = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8").split("Multi-Pass Review", 1)[1].split("\n8. ", 1)[0]
        for glob in check_review_passes.AEGIS_GATE_GLOBS:
            self.assertIn(f"`{glob.removesuffix('*')}`", rules)
            self.assertTrue(list(REPO_ROOT.glob(glob)), glob)

    @staticmethod
    def _licence_gate() -> tuple[str, str, str]:
        workflow = (REPO_ROOT / ".github/workflows/aegis-android.yml").read_text(encoding="utf-8")
        head, jobs = workflow.split("\njobs:", 1)
        build, gate = jobs.split("\n  licence-gate:\n", 1)
        return head, build, gate

    def test_android_workflow_runs_the_base_licence_checker(self) -> None:
        head, build, gate = self._licence_gate()
        for path in ("scripts/check_gradle_licences.py", "deny.toml"):
            self.assertIn(f"- '{path}'", head)
        # Gemini on #338: a label-only run would replace a failed gate with a
        # skipped one, so there are no label events; the gate reads live labels.
        self.assertIn("types: [opened, synchronize, reopened]\n", head)
        self.assertNotIn("github.event.pull_request.labels", gate)
        self.assertIn('gh api "repos/$GITHUB_REPOSITORY/pulls/$PR" --jq \'[.labels[].name] | join(",")\'', gate)
        self.assertIn("pull-requests: read", gate)
        self.assertIn("cancel-in-progress: true", head)
        # The build may be skipped only when scripts/aegis_inputs.py says the whole pull request
        # cannot reach an Aegis crate. That compares it with main, so it holds for every push.
        job = build.split("\n  apk:\n", 1)[1].split("\n    steps:", 1)[0]
        self.assertEqual(re.findall(r"\n    if: (.*)", job), ["needs.inputs.outputs.run == 'true'"])
        # The gate is its own job, so no PR build script runs beside it.
        self.assertIn("needs: apk", gate)
        self.assertNotIn("aegis/android/", gate.replace("table=aegis/android/gradle-licences.json", ""))
        self.assertNotIn("check_gradle_licences", build.replace("aegis/android/build.sh", ""))
        # What the gate trusts is exactly what needs a maintainer pass.
        inputs = set(re.findall(r"^\s*(?:checker|table)=(\S+)$", gate, re.M))
        self.assertEqual(inputs, {"scripts/check_gradle_licences.py", "aegis/android/gradle-licences.json"})
        self.assertLessEqual(inputs, set(check_review_passes.MAINTAINER_PASS_GLOBS))
        # Both shipped lists reach the gate and are checked.
        self.assertIn("shipped_app: ${{ steps.lists.outputs.app }}", build)
        self.assertIn("shipped_jni_smoke: ${{ steps.lists.outputs.jni_smoke }}", build)
        self.assertIn("SHIPPED_APP: ${{ needs.apk.outputs.shipped_app }}", gate)
        self.assertIn("SHIPPED_JNI_SMOKE: ${{ needs.apk.outputs.shipped_jni_smoke }}", gate)
        self.assertIn("for name in APP JNI_SMOKE; do", gate)
        self.assertIn('python3 -I "$PWD/scripts/check_gradle_licences.py"\n', gate)
        self.assertIn('python3 -I "$PWD/scripts/check_gradle_licences.py" --shipped "$list"\n', gate)
        agents = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
        rules = agents.split("Multi-Pass Review", 1)[1].split("\n8. ", 1)[0]
        # The maintainer-pass sentence itself, not the category list.
        self.assertIn("So does a PR that changes the Android Gradle licence gate "
                      "`scripts/check_gradle_licences.py` or its table `aegis/android/gradle-licences.json`", rules)
        self.assertIn("unless a maintainer adds `gradle-licence-checker-approved` and re-runs the gate job", rules)

    def test_licence_gate_choose_step_fails_closed(self) -> None:
        # DeepSeek and Gemini on #338: run the step, not only match its text.
        import os, shutil, subprocess, tempfile
        if not (shutil.which("bash") and shutil.which("git") and shutil.which("realpath")):
            self.skipTest("needs bash, git and realpath")
        _, _, gate = self._licence_gate()
        step = gate.split("- name: Use main's licence checker and table\n", 1)[1]
        body = step.split("        run: |\n", 1)[1].split("\n\n", 1)[0]
        script = "\n".join(line[10:] for line in body.splitlines())
        checker, table = "scripts/check_gradle_licences.py", "aegis/android/gradle-licences.json"

        def git(cwd, *args):
            subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args],
                           cwd=cwd, check=True, capture_output=True)

        def run(mutate=None, labels="", event="pull_request", ref="refs/pull/1/merge", earlier=None, main_after=None):
            with tempfile.TemporaryDirectory() as tmp:
                ws = Path(tmp, "ws")
                for rel, text in ((checker, "print('base')\n"), (table, "{}\n"), ("deny.toml", "x\n")):
                    Path(ws, rel).parent.mkdir(parents=True, exist_ok=True)
                    Path(ws, rel).write_text(text)
                git(ws, "init", "-q")
                git(ws, "add", ".")
                git(ws, "commit", "-qm", "base")
                git(ws, "branch", "-M", "main")
                git(tmp, "clone", "-q", "--bare", str(ws), "origin.git")
                git(ws, "remote", "add", "origin", str(Path(tmp, "origin.git")))
                git(ws, "checkout", "-qb", "pr")
                if earlier:  # a change in an earlier commit of the branch
                    earlier(ws)
                    git(ws, "commit", "-qam", "earlier")
                if main_after:  # main moves on after the branch was made
                    side = Path(tmp, "side")
                    git(tmp, "clone", "-q", str(Path(tmp, "origin.git")), "side")
                    main_after(side)
                    git(side, "commit", "-qam", "main moves")
                    git(side, "push", "-q", "origin", "main")
                if mutate:
                    mutate(ws)
                git(ws, "add", "-A")
                git(ws, "commit", "-qm", "pr", "--allow-empty")
                # What GitHub checks out: a merge commit whose first parent is
                # main as it was when the ref was made.
                git(ws, "checkout", "-q", "main")
                git(ws, "merge", "-q", "--no-ff", "-m", "merge", "pr")
                env = dict(os.environ, GITHUB_EVENT_NAME=event, GITHUB_REF=ref, PR_LABELS=labels,
                           DEFAULT_BRANCH="main", RUNNER_TEMP=tmp, GH_TOKEN="")
                return subprocess.run(["bash", "-c", script], cwd=ws, env=env, capture_output=True).returncode

        def edit(rel):
            return lambda ws: Path(ws, rel).write_text("changed\n")

        def link_dir(ws):
            # Gemini on #338: scripts/ as a link to a tree with its own deny.toml.
            alt = Path(ws, "alt")
            shutil.copytree(Path(ws, "scripts"), alt / "scripts")
            Path(alt, "deny.toml").write_text("permissive\n")
            shutil.rmtree(Path(ws, "scripts"))
            os.symlink("alt/scripts", Path(ws, "scripts"))

        def link_file(rel):
            def mutate(ws):
                Path(ws, rel).unlink()
                os.symlink("/dev/null" if rel != table else "../../deny.toml", Path(ws, rel))
            return mutate

        approved = "spec-lock-approved,gradle-licence-checker-approved"
        cases = [("unchanged", None, "", 0), ("checker changed", edit(checker), "", 1),
                 ("table changed", edit(table), "", 1), ("table changed, other label", edit(table), "spec-lock-approved", 1),
                 ("table changed, approved", edit(table), approved, 0),
                 ("checker changed, approved", edit(checker), approved, 0),
                 ("linked scripts dir", link_dir, approved, 1), ("linked table", link_file(table), approved, 1),
                 ("linked deny.toml", link_file("deny.toml"), approved, 1),
                 ("table removed", lambda ws: Path(ws, table).unlink(), approved, 1)]
        for name, mutate, labels, expected in cases:
            with self.subTest(case=name):
                self.assertEqual(run(mutate, labels), expected)
        # A change in any commit of the branch counts. #345: the copies are compared
        # with main as fetched now, not HEAD^1: only the main_after cases tell them apart.
        self.assertEqual(run(edit(table), earlier=edit(checker)), 1)
        self.assertEqual(run(earlier=edit(checker)), 1)
        self.assertEqual(run(main_after=edit(checker)), 1)
        self.assertEqual(run(main_after=edit(checker), labels=approved), 0)
        # A dispatch on main runs its own copies; a label never helps outside a PR.
        self.assertEqual(run(edit(table), event="workflow_dispatch", ref="refs/heads/main"), 0)
        self.assertEqual(run(event="workflow_dispatch", ref="refs/heads/other"), 0)
        self.assertEqual(run(edit(table), approved, event="workflow_dispatch", ref="refs/heads/other"), 1)
        self.assertEqual(run(edit(checker), event="workflow_dispatch", ref="refs/heads/other"), 1)

    def test_g3d_trusts_the_checker_that_needs_a_maintainer_pass(self) -> None:
        # DeepSeek on 447831a: a rename in the workflow alone would drop the maintainer pass.
        workflow = (REPO_ROOT / ".github/workflows/ci-gates.yml").read_text(encoding="utf-8")
        g3d = workflow.split("  g3d-public-api:", 1)[1].split("\n  g", 1)[0]
        checkers = set(re.findall(r"\b(?:base|pr)/(scripts/\S+?\.py)\b", g3d))
        self.assertEqual(checkers, {"scripts/public_api.py"})
        self.assertLessEqual(checkers, set(check_review_passes.MAINTAINER_PASS_GLOBS))
        # #345: and the other way round, every maintainer-pass path is one that
        # a workflow gate trusts, so a typo or stale path cannot sit there.
        _, _, gate = self._licence_gate()
        gate_inputs = set(re.findall(r"^\s*(?:checker|table)=(\S+)$", gate, re.M))
        inputs = (REPO_ROOT / ".github/workflows/aegis-inputs.yml").read_text(encoding="utf-8")
        skips = set(re.findall(r"git show HEAD\^1:(\S+)", inputs))
        self.assertEqual(set(check_review_passes.MAINTAINER_PASS_GLOBS),
                         checkers | gate_inputs | skips | set(check_review_passes.AEGIS_GATE_GLOBS))
        self.assertIn("public-api-checker-approved", g3d)
        agents = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
        section = agents.split("Gate G3d", 1)[1].split("\n---", 1)[0]
        self.assertIn("public-api-checker-approved", section)
        for path in checkers:
            self.assertIn(path, section)
        rules = agents.split("Multi-Pass Review", 1)[1].split("\n8. ", 1)[0]
        for path in checkers:  # §1.7 states the maintainer-pass rule too
            self.assertIn(f"`{path}` lacks a maintainer pass", rules)
            self.assertIn(f"`{path}` also needs a counted maintainer pass", rules)

    def test_every_lean_package_is_locked_without_a_line_of_its_own(self) -> None:
        # #266: the 21M cap's package had its specs locked, but not the file that binds each
        # theorem to its statement, nor the files that choose the source root and the Lean release.
        packages = sorted(path.parent.relative_to(REPO_ROOT).as_posix()
                          for path in REPO_ROOT.glob("lean/*/lakefile.lean"))
        self.assertIn("lean/monetary-invariants", packages)
        for package in (*packages, "lean/a-new-package"):
            for name, locked in (("Lib/NewSpec.lean", True), ("Axioms.lean", True), ("lakefile.lean", True),
                                 ("lakefile.toml", True), ("lake-manifest.json", True), ("lean-toolchain", True),
                                 ("AxiomCheck.lean", False), ("Lib/NewProofs.lean", False)):
                with self.subTest(package=package, name=name):
                    self.assertEqual(
                        check_review_passes.matches(f"{package}/{name}", check_review_passes.G1_GLOBS), locked)
        # MonetarySpec imports these two (Opus review of #598); new lemma files stay open.
        for name, locked in (("CoreLemmas.lean", True), ("CoreLemmas/Basic.lean", True),
                             ("CoreLemmas/NewLemmas.lean", False)):
            with self.subTest(name=name):
                self.assertEqual(
                    check_review_passes.matches(f"lean/CoreLemmas/{name}", check_review_passes.G1_GLOBS), locked)

    def test_g2_runs_only_locked_scripts(self) -> None:
        # G2 runs the PR's own copy, so each script that judges the PR must be G1-locked (L009).
        workflow = (REPO_ROOT / ".github/workflows/ci-gates.yml").read_text(encoding="utf-8")
        g2 = workflow.split("  g2-audit-tests:", 1)[1].split("  g1-spec-lock:", 1)[0]
        ran = set(re.findall(r"(?m)^[^#\n]*?\b(scripts/\w+\.\w+)", g2))
        self.assertEqual(ran, {"scripts/install_lean.sh", "scripts/lean_check.py", "scripts/spec_manifest.py",
                               "scripts/test_axiom_audits.py", "scripts/test_g2_stmt_binding.py",
                               "scripts/test_lean_check.py", "scripts/test_proof_inventory.py",
                               "scripts/test_spec_manifest.py"})
        # The other jobs have no Lean, so they skip the tests that need it (#665).
        need_lean = {f"scripts/{path.name}" for path in (REPO_ROOT / "scripts").glob("test_*.py")
                     if "LEAN_CHECK_REQUIRE_LAKE" in path.read_text(encoding="utf-8")}
        self.assertLessEqual(need_lean - {"scripts/test_check_review_passes.py"}, ran)
        # `unittest discover` and a plain `python3` would also run unlocked files of scripts/. What each
        # of these imports is tested in test_g2_required.py.
        for command in re.findall(r"(?m)^[^#\n]*?\b(python.*)", g2):
            self.assertRegex(command, r"^python3 -I scripts/\w+\.py\b")
        for path in (*ran, "scripts/lean_export.lean"):  # lean_check.py runs the last one
            self.assertIn(path, check_review_passes.G1_GLOBS)

    def test_aegis_checker_spec_requires_g1_maintainer_review(self) -> None:
        for name, locked in (
            ("AegisChecker/RulesSpec.lean", True),
            ("AegisChecker/RulesProofs.lean", False),
            ("AegisChecker/Vectors.lean", False),
            # A copy under a new source root, or a srcDir change, must not escape G1.
            ("src/AegisChecker/RulesSpec.lean", True),
            ("lakefile.lean", True),
            ("Axioms.lean", True),
            ("AxiomCheck.lean", False),
        ):
            with self.subTest(name=name):
                path = f"lean/aegis-checker/{name}"
                result = check_review_passes.evaluate(_FakeGitHub([path]), "continuon-org/core", 1)
                self.assertEqual(result["touches_g1"], locked)
                if locked:
                    self.assertTrue(result["in_category"])
                    self.assertEqual(result["state"], "failure")

    def test_consensus_rules_spec_requires_g1_maintainer_review(self) -> None:
        for name, locked in (
            ("ConsensusRules/AsertSpec.lean", True),
            ("ConsensusRules/AsertProofs.lean", False),
            ("ExportVectors.lean", False),
            ("src/ConsensusRules/AsertSpec.lean", True),
            ("lakefile.lean", True),
            ("Axioms.lean", True),
            ("AxiomCheck.lean", False),
        ):
            with self.subTest(name=name):
                path = f"lean/consensus-rules/{name}"
                result = check_review_passes.evaluate(_FakeGitHub([path]), "continuon-org/core", 1)
                self.assertEqual(result["touches_g1"], locked)

    def test_workflow_and_review_checker_lock_the_same_paths(self) -> None:
        workflow = (REPO_ROOT / ".github/workflows/ci-gates.yml").read_text(encoding="utf-8")
        g1 = workflow.split("  g1-spec-lock:", 1)[1]
        patterns = re.search(r'case "\$file" in\s+([^)]+)\)', g1)
        self.assertIsNotNone(patterns, "Could not locate the G1 shell case patterns")
        self.assertCountEqual(patterns[1].split("|"), check_review_passes.G1_GLOBS)
        for glob_pat in check_review_passes.G1_GLOBS:
            if glob_pat == "LEDGER.json":
                continue
            sample = glob_pat.replace("*", "Sample")
            with self.subTest(g1_glob=glob_pat, sample=sample):
                self.assertTrue(
                    check_review_passes.matches(sample, check_review_passes.CATEGORY_GLOBS),
                    f"G1 glob '{glob_pat}' (sample '{sample}') must also enter CATEGORY_GLOBS",
                )

    def test_prose_g1_lists_match_the_checker(self) -> None:
        # #191 added a G1 path to five hand-kept lists; prose lists had no parity check (Muse on f0e336c).
        # The prose names each governance path and points to G1_GLOBS for the rest.
        expected = {"G1_GLOBS", "scripts/check_review_passes.py"} | {
            g for g in check_review_passes.G1_GLOBS
            if not g.startswith(("lean/*", "lean/CoreLemmas/", "verification/", "scripts/"))}
        sources = {
            "AGENTS.md": r"touch `G1`-locked paths \(([^)]*)\)",
            "REVIEW.md": r"touching `G1`-locked files \(([^)]*)\)",
            "INCENTIVES.md": r"must \*\*never\*\* modify (.*?) without maintainer",
        }
        for name, pattern in sources.items():
            with self.subTest(file=name):
                text = (REPO_ROOT / name).read_text(encoding="utf-8")
                m = re.search(pattern, text)
                self.assertIsNotNone(m, f"Could not locate the G1 path list in {name}")
                listed = re.findall(r"`([^`]+)`", m.group(1))
                self.assertIn("the Lean files and G2 scripts listed as `G1_GLOBS` in `scripts/check_review_passes.py`", m.group(1))
                self.assertEqual(sorted(listed), sorted(expected), f"{name} G1 list differs from G1_GLOBS")

    def test_newly_covered_skill_lesson_and_lint_paths_require_two_passes_without_label(self) -> None:
        newly_covered_cases = {
            "claude_bridge": "CLAUDE.md",
            "lessons_doc": "LESSONS.md",
            "security_policy": "SECURITY.md",
            "mining_pledge": "docs/mining-fairness.md",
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
                result = check_review_passes.evaluate(gh, "continuon-org/core", 1)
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
                result = check_review_passes.evaluate(gh, "continuon-org/core", 1)
                self.assertFalse(result["in_category"])
                self.assertEqual(result["state"], "success")

    def test_agents_md_section_1_7_category_paths_match_checker_globs(self) -> None:
        agents_text = (REPO_ROOT / "AGENTS.md").read_text(encoding="utf-8")
        m = re.search(
            r"7\.\s+\*\*Multi-Pass Review[^*]*\*\*[^\n]*?The category covers ([^\n]+?) and consensus-rule changes in `crates/`",
            agents_text,
        )
        self.assertIsNotNone(m, "Could not locate §1.7 'The category covers ...' sentence in AGENTS.md")
        locked, listed = m.group(1).split(", ", 1)
        self.assertEqual(locked, "every `G1`-locked path except the ledger (listed below)")
        g1 = [g for g in check_review_passes.G1_GLOBS if g != "LEDGER.json"]
        listed_tokens = re.findall(r"`([^`]+)`", listed)
        normalized_from_doc = [tok + "*" if tok.endswith("/") else tok for tok in listed_tokens]
        self.assertEqual(
            sorted(normalized_from_doc + g1),
            sorted(check_review_passes.CATEGORY_GLOBS),
            "AGENTS.md §1.7 path list and check_review_passes.CATEGORY_GLOBS must stay synchronized",
        )

    def test_explicit_category_paths_exist(self) -> None:
        # A renamed file silently left §1.7 when only the list was compared (Gemini pass on #245).
        for path in check_review_passes.CATEGORY_GLOBS:
            # The manifest is committed at the candidate freeze (#253).
            if not any(ch in path for ch in "*?[") and path != "SPEC-MANIFEST.sha256":
                with self.subTest(path=path):
                    self.assertTrue((REPO_ROOT / path).exists(), f"{path} is in CATEGORY_GLOBS but missing")


class DisclosureTests(unittest.TestCase):
    def ambiguous(self, text: str) -> list[str]:
        return check_review_passes.scan_disclosures(text)[1]

    def test_harness_only_disclosure_lines_block_in_any_markdown_form(self) -> None:
        for line in (
            "Assisted-by: Antigravity",
            "- Assisted-by: Cursor",
            "## Assisted-by: Antigravity",
            "1. **Assisted-by:** Antigravity",
            "- [x] Assisted-by: Antigravity",
            "> Assisted-by: Antigravity",
        ):
            with self.subTest(line=line):
                self.assertTrue(self.ambiguous(line))

    def test_quoted_prose_none_and_named_models_do_not_block(self) -> None:
        for line in (
            "`Assisted-by: Antigravity` hides the family",
            "- `Assisted-by: Antigravity` hides the family",
            "- **Harness-only** (Gemini): `Assisted-by: Antigravity` hid the family",
            "matching Assisted-by / Co-Authored-By anywhere on a line",
            "Assisted-by: None",
            "- **Assisted-by (Required AI Disclosure):** `None` or `<Tool> (<exact model>)`",
            "- **Assisted-by (Required AI Disclosure):** Claude Code (Claude Opus 5.5)",
            "Assisted-by: Antigravity (Gemini 3 Pro)",
        ):
            with self.subTest(line=line):
                self.assertEqual(self.ambiguous(line), [])

    def test_families_are_read_from_disclosures(self) -> None:
        families, _ = check_review_passes.scan_disclosures(
            "Assisted-by: Claude Code (Claude Opus 5.5)\nCo-Authored-By: Codex <noreply@openai.com>")
        self.assertEqual(families, {"anthropic", "openai"})

    def test_tool_and_model_form_maps_to_the_models_family(self) -> None:
        # AGENTS.md §1.5 form. Antigravity runs several vendors' models, so only the
        # model decides its family.
        for credit, family in (
            ("Gemini app (Gemini 4 Carbon)", "google"),
            ("Gemini app (Gemini, version not shown)", "google"),
            ("Antigravity (Gemini 3.1 Pro)", "google"),
            ("Antigravity (Claude Opus 5.6)", "anthropic"),
            ("Antigravity (GPT-OSS 120B)", "openai"),
            ("Codex (GPT-6.2 Sol)", "openai"),
            ("Claude Code (Claude Opus 5.6)", "anthropic"),
        ):
            for prefix in ("Assisted-by: ", "- **Assisted-by (Required AI Disclosure):** "):
                with self.subTest(line=prefix + credit):
                    self.assertEqual(check_review_passes.scan_disclosures(prefix + credit), ({family}, []))

    def test_antigravity_with_an_unrecognized_model_blocks(self) -> None:
        self.assertTrue(self.ambiguous("Assisted-by: Antigravity (Carbon)"))

    def test_commit_reviewed_sha_is_compared_lowercase(self) -> None:
        body = ("Reviewer: @bob (human) — non-author\n"
                f"Commit Reviewed: {HEAD_SHA.upper()}\nVerdict: APPROVE")
        p = check_review_passes.parse_pass(body, "u", "bob", "t")
        self.assertIsNotNone(p)
        self.assertEqual(p.sha, HEAD_SHA)


class _OpenPRs:
    """Open PR heads that change as evaluate() runs, for count_on_commit()."""

    def __init__(self, heads: dict[int, str]) -> None:
        self.heads = heads

    def pages(self, path: str) -> list:
        assert "pulls?state=open" in path
        return [{"number": n, "head": {"sha": s}} for n, s in self.heads.items()]


class CountOnCommitTests(unittest.TestCase):
    OLD, NEW = "1" * 40, "2" * 40

    def run_count(self, heads: dict[int, str], on_evaluate=None, **kw):
        gh = _OpenPRs(heads)
        evaluated: list[int] = []

        def fake_evaluate(_gh, _repo, number):
            evaluated.append(number)
            if on_evaluate:
                on_evaluate(gh.heads, number)
            return {"pr": number, "head": gh.heads.get(number, self.OLD),
                    "state": "success", "description": f"counted #{number}"}

        original = check_review_passes.evaluate
        check_review_passes.evaluate = fake_evaluate
        try:
            return check_review_passes.count_on_commit(gh, "o/r", kw.get("pr"), kw.get("head_sha")), evaluated
        finally:
            check_review_passes.evaluate = original

    def test_single_pr_posts_its_own_result(self) -> None:
        result, _ = self.run_count({1: self.OLD}, pr=1)
        self.assertEqual((result["state"], result["head"]), ("success", self.OLD))

    def test_shared_head_fails_closed(self) -> None:
        result, _ = self.run_count({1: self.OLD, 2: self.OLD}, pr=1)
        self.assertEqual(result["state"], "failure")
        self.assertIn("#1, #2", result["description"])

    def test_head_sha_recount_never_follows_a_pr_to_its_new_head(self) -> None:
        # #1 and #2 are left on OLD; #1 pushes NEW while it is being counted.
        def move(heads, number):
            if number == 1:
                heads[1] = self.NEW
        result, evaluated = self.run_count({1: self.OLD, 2: self.OLD}, move, head_sha=self.OLD)
        self.assertEqual(evaluated, [1, 2])
        self.assertEqual((result["pr"], result["head"], result["state"]), (2, self.OLD, "success"))

    def test_closed_during_count_switches_to_the_pr_still_on_the_commit(self) -> None:
        def close(heads, number):
            if number == 1:
                del heads[1]
        result, evaluated = self.run_count({1: self.OLD, 2: self.OLD}, close, head_sha=self.OLD)
        self.assertEqual(evaluated, [1, 2])
        self.assertEqual((result["pr"], result["head"]), (2, self.OLD))

    def test_nothing_posted_when_no_open_pr_is_left(self) -> None:
        def close(heads, number):
            heads.clear()
        result, _ = self.run_count({1: self.OLD}, close, head_sha=self.OLD)
        self.assertIsNone(result)
        result, _ = self.run_count({}, head_sha=self.OLD)
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
