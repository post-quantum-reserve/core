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

    def test_empty_body(self):
        self.assertEqual(list(harvest.findings(None)), [])


class HarvestTests(unittest.TestCase):
    def test_merged_only_and_dedup_across_heads(self):
        class Fixture:
            def request(self, method, path):
                assert method == "GET"
                return {"title": "t", "merged_at": "2026-12-10T00:00:00Z"}

            def pages(self, path):
                if path.startswith("/repos/o/r/pulls?state=closed"):
                    return [{"number": 1, "merged_at": "2026-12-10T00:00:00Z"},
                            {"number": 2, "merged_at": None},
                            {"number": 3, "merged_at": "2026-12-01T00:00:00Z"}]
                if path == "/repos/o/r/pulls/1/reviews":
                    # The same finding re-posted on a later head is listed once.
                    return [{"body": REVIEW, "html_url": "u1", "user": {"login": "a"}},
                            {"body": REVIEW, "html_url": "u2", "user": {"login": "a"}}]
                if path in ("/repos/o/r/pulls/1/comments", "/repos/o/r/issues/1/comments"):
                    return []
                raise AssertionError(path)

        gh = Fixture()
        self.assertEqual(list(harvest.merged_since(gh, "o/r", "2026-12-09")), [1])
        rows = list(harvest.harvest(gh, "o/r", [1]))
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(r["url"] == "u1" and r["merged"] for r in rows))


if __name__ == "__main__":
    unittest.main()
