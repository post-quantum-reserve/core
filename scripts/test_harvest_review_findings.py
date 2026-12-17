"""Offline tests for the read-only review-findings harvester."""
import unittest

import harvest_review_findings as harvest

REVIEW = """Reviewer: @someone via Codex CLI (GPT-6), session abc — non-author
Verdict: REQUEST CHANGES (blocking)

No `[BLOCKING]` or `[MAJOR]` findings remain from the earlier pass.

### Findings
1. **[BLOCKING] `spec.md:151` — maximum vsize inverts the fee-rate bound**
2. **[MINOR] `a.py:3` — closing balance is derived by subtraction**

| Finding | Status |
| --- | --- |
| `[BLOCKING]` inverted bound | Resolved |

- [MAJOR] Earlier drift: Resolved.

```text
- [MAJOR] example inside a fence is not a finding
```

Lesson: L-261216-abcd
Lesson: none — one-off typo
"""

CODEX = "**<sub><sub>![P1 Badge](https://img.shields.io/badge/P1-orange)</sub></sub>  Verify the signature first**"


class FindingTests(unittest.TestCase):
    def test_tags_badges_and_lessons(self):
        rows = list(harvest.findings(REVIEW))
        self.assertEqual([s for s, _ in rows], ["BLOCKING", "MINOR", "LESSON"])
        self.assertIn("inverts the fee-rate bound", rows[0][1])
        self.assertEqual(rows[2][1], "L-261216-abcd")
        self.assertEqual(list(harvest.findings(CODEX)), [("P1", "Verify the signature first")])

    def test_reviewer_reproducers(self):
        f = lambda body: list(harvest.findings(body))  # noqa: E731
        # A status word that does not end the clause is part of the finding.
        self.assertEqual(f("- **[BLOCKING] `merkle.rs:42`: fixed-length sibling check skipped**")[0][0], "BLOCKING")
        badge = "**<sub><sub>![P1 Badge](https://img.shields.io/badge/P1-orange)</sub></sub>  "
        self.assertEqual(f(badge + "Security: Resolved symlink path escapes repository root**"),
                         [("P1", "Security: Resolved symlink path escapes repository root")])
        self.assertEqual(f(badge + "256-byte context narrowing wraps to 0**"),
                         [("P1", "256-byte context narrowing wraps to 0")])
        # Issue numbers in Lesson footers and comparisons or generics in text survive.
        self.assertEqual(f("Lesson: #149"), [("LESSON", "#149")])
        self.assertEqual(f("Lesson: #149 — bounds in wrong direction"), [("LESSON", "#149 — bounds in wrong direction")])
        self.assertIn("`c < i` and `p > debit` co-drift",
                      f("1. **[MAJOR] `Payment.lean:9` — `c < i` and `p > debit` co-drift**")[0][1])
        self.assertIn("Vec<Option<u8>>", f("- [MINOR] `Vec<Option<u8>>` is unbounded")[0][1])
        # Fences: a longer outer fence hides an inner example, and the real finding after it counts.
        body = "````md\n```text\n- [BLOCKING] sample\n```\n````\n- **[BLOCKING] `a.rs:1` — real blocker**"
        self.assertEqual(f(body), [("BLOCKING", "[BLOCKING] `a.rs:1` — real blocker")])
        self.assertEqual(f("~~~\n```\n- [MAJOR] sample\n~~~\n- [MAJOR] real"), [("MAJOR", "[MAJOR] real")])
        self.assertEqual(f("```x``` span\n- [MAJOR] real"), [("MAJOR", "[MAJOR] real")])
        # Negated prose is not a finding; headed findings are.
        self.assertEqual(f("None ([BLOCKING] or [MAJOR]) remain.\n0 [BLOCKING] findings."), [])
        self.assertEqual(f("### Finding 1 — [BLOCKING] inverted bound")[0][0], "BLOCKING")
        # A tag alone on its line takes the next line as its text, so two such comments stay distinct.
        self.assertEqual(f("**[MAJOR]**\n\nWindow excludes the empty chain."),
                         [("MAJOR", "[MAJOR] Window excludes the empty chain.")])

    def test_deepseek_reproducers(self):
        f = lambda body: list(harvest.findings(body))  # noqa: E731
        # "fixed in" starts a finding unless a commit, PR or issue reference follows.
        self.assertEqual(f("- **[BLOCKING] `x.rs:1` — fixed in release builds only**")[0][0], "BLOCKING")
        self.assertEqual(f("Lesson: #149 — fixed in release builds"), [("LESSON", "#149 — fixed in release builds")])
        self.assertEqual(f("- [MAJOR] FAQ proof claim: fixed in `e8fe858`."), [])
        self.assertEqual(f("- [MAJOR] Drift: fixed in 1a2b3c4d."), [])
        # Terminal control sequences from review text never reach the output.
        self.assertEqual(f("- \x1b[2J[BLOCKING] x"), [("BLOCKING", "[BLOCKING] x")])
        # Findings reported in a table count; status rows of a resolution table do not.
        self.assertEqual(f("| [BLOCKING] | `x.rs:1` | bug |")[0][0], "BLOCKING")
        self.assertEqual(f("| `[MAJOR]` drift | Resolved | abc |"), [])

    def test_gemini_reproducers(self):
        f = lambda body: list(harvest.findings(body))  # noqa: E731
        # An unterminated OSC sequence does not swallow later lines.
        self.assertEqual(f("- \x1b]0;pwned\n- **[BLOCKING] `a.rs:1` — real blocker**"),
                         [("BLOCKING", "[BLOCKING] `a.rs:1` — real blocker")])
        # Table cells that merely start with a status word are findings.
        for row in ("| [BLOCKING] | `merkle.rs:42` | fixed-length sibling check skipped |",
                    "| [BLOCKING] | `x.rs:1` | fixed in release builds only |",
                    "| [MAJOR] | `a.py:9` | resolved symlink path escapes root |"):
            with self.subTest(row=row):
                self.assertEqual(len(f(row)), 1)
        for row in ("| `[MAJOR]` drift | Resolved | abc |", "| [MAJOR] drift | Fixed (TEST-FIRST) | x |",
                    "| [MAJOR] drift | fixed in `e8fe858` |", "| [MAJOR] drift | **Resolved**"):
            with self.subTest(row=row):
                self.assertEqual(f(row), [])

    def test_deepseek_reproducers_b90ae56(self):
        f = lambda body: list(harvest.findings(body))  # noqa: E731
        # "PR" or "commit" without a number does not close a status.
        for line in ("- **[MAJOR] `x.py:1` — fixed in PR validation is missing**",
                     "- [MAJOR] `x.py:1` — fixed in commit ordering",
                     "| [MAJOR] | `x.py:1` | fixed in PR validation is missing |"):
            with self.subTest(line=line):
                self.assertEqual(len(f(line)), 1)
        for line in ("- [MAJOR] Drift: fixed in PR 241.", "- [MAJOR] Drift: fixed in commit 1a2b3c4.",
                     "- [MAJOR] Drift: fixed by #239", "| [MAJOR] drift | fixed in PR #241 |"):
            with self.subTest(line=line):
                self.assertEqual(f(line), [])

    def test_long_findings_with_a_shared_prefix_stay_distinct(self):
        head = "- [MAJOR] `x.py:1` — " + "a" * 230
        body = f"{head} one\n{head} two"

        class Fixture:
            def request(self, method, path):
                return {"title": "t", "merged_at": None}

            def pages(self, path):
                return [{"body": body, "html_url": "u", "user": {"login": "r"}}] if path.endswith("/reviews") else []

        rows = list(harvest.harvest(Fixture(), "o/r", [5]))
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(len(r["finding"]) == 240 for r in rows))

    def test_deepseek_reproducers_33600c8(self):
        f = lambda body: list(harvest.findings(body))  # noqa: E731
        self.assertEqual(f("- **[MAJOR] `x.py:1` — fixed in `e8fe858`**"), [])
        # A status that ends only a clause leaves the rest of the line a finding.
        line = "- **[BLOCKING] `x.rs:1` — fixed in `e8fe858`; still accepts trailing bytes**"
        self.assertEqual(f(line)[0][0], "BLOCKING")
        self.assertEqual(f("- [MAJOR] Drift: resolved (see `abc1234`)."), [])
        self.assertEqual(f("Lesson: #149 — fixed by #239"), [("LESSON", "#149 — fixed by #239")])

    def test_deepseek_reproducers_3f6d366(self):
        f = lambda body: list(harvest.findings(body))
        # A tag in a numbered table column or after "Finding #1 —" is a finding.
        self.assertEqual(f("| 1 | [BLOCKING] | `x.rs:1` | bug |")[0][0], "BLOCKING")
        self.assertEqual(f("Finding #1 — [BLOCKING] x")[0][0], "BLOCKING")
        # A badge quoted in prose or code is not a Codex finding.
        self.assertEqual(f("- The marker is ![P1 Badge](https://x/y) in prose."), [])
        self.assertEqual(f("- `![P1 Badge]` is the regex"), [])
        self.assertEqual(f(CODEX)[0][0], "P1")
        # Indented code and fences inside blockquotes are examples, not findings.
        self.assertEqual(f("    [BLOCKING] example"), [])
        self.assertEqual(f("Intro.\n\n    [BLOCKING] example\n\n- [MAJOR] real"), [("MAJOR", "[MAJOR] real")])
        self.assertEqual(f("> ```\n> - [BLOCKING] sample\n> ```\n- [MINOR] real"), [("MINOR", "[MINOR] real")])
        # Four-space list continuations, even after a blank line, are still read.
        body = "- [MAJOR] parent\n    - [MINOR] nested\n\n    - [NIT] after blank"
        self.assertEqual([s for s, _ in f(body)], ["MAJOR", "MINOR", "NIT"])
        # A paragraph's indented continuation line is not code.
        self.assertEqual(f("Some text\n    [MINOR] wrapped")[0][0], "MINOR")

    def test_merged_since_dates(self):
        self.assertEqual(harvest.utc("2026-12-09"), "2026-12-09T00:00:00Z")
        self.assertEqual(harvest.utc("2026-12-16T08:00:00+08:00"), "2026-12-16T00:00:00Z")
        for bad in ("2026/12/09", "2026-12-09T08:00:00", "2026-12-09t08:00:00", "yesterday"):
            with self.assertRaises(ValueError):
                harvest.utc(bad)

    def test_empty_body(self):
        self.assertEqual(list(harvest.findings(None)), [])


class HarvestTests(unittest.TestCase):
    def test_merged_only_and_dedup_across_heads(self):
        class Fixture:
            def request(self, method, path):
                assert method == "GET"
                if path.startswith("/repos/o/r/pulls?state=closed"):
                    # Sorted by updated_at, newest first; paging stops at the first older PR.
                    assert path.endswith("&page=1"), path
                    return [{"number": 1, "merged_at": "2026-12-10T00:00:00Z", "updated_at": "2026-12-11T00:00:00Z"},
                            {"number": 2, "merged_at": None, "updated_at": "2026-12-10T00:00:00Z"},
                            {"number": 3, "merged_at": "2026-12-01T00:00:00Z", "updated_at": "2026-12-09T05:00:00Z"},
                            {"number": 4, "merged_at": "2026-12-01T00:00:00Z", "updated_at": "2026-12-01T00:00:00Z"}
                            ] + [{"number": 9, "merged_at": "2026-12-12T00:00:00Z", "updated_at": "2026-11-01T00:00:00Z"}] * 96
                return {"title": "t", "merged_at": "2026-12-10T00:00:00Z"}

            def pages(self, path):
                if path == "/repos/o/r/pulls/1/reviews":
                    # The same finding re-posted on a later head is listed once.
                    return [{"body": REVIEW, "html_url": "u1", "user": {"login": "a"}},
                            {"body": REVIEW, "html_url": "u2", "user": {"login": "a"}}]
                if path in ("/repos/o/r/pulls/1/comments", "/repos/o/r/issues/1/comments"):
                    return []
                raise AssertionError(path)

        gh = Fixture()
        self.assertEqual(list(harvest.merged_since(gh, "o/r", harvest.utc("2026-12-09"))), [1])
        rows = list(harvest.harvest(gh, "o/r", [1]))
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(r["url"] == "u1" and r["merged"] for r in rows))


if __name__ == "__main__":
    unittest.main()
