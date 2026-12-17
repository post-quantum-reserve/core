"""Offline exercise of the read-only rollout report."""
import unittest

import check_learning_rollout as rollout


class RolloutTests(unittest.TestCase):
    def test_only_open_main_prs_and_only_file_checks_when_needed(self):
        class Fixture:
            def pages(self, path):
                if path == "/repos/org/repo/pulls?state=open&base=main":
                    bodies = [None, "Learning: prevented test.py | Caught in tests.",
                              "Learning: none | Text edits."]
                    return [{"number": n, "head": {"sha": str(n) * 40}, "body": body}
                            for n, body in enumerate(bodies, 1)]
                if path == "/repos/org/repo/pulls/2/files":
                    return [{"filename": "test.py", "status": "modified"}]
                if path == "/repos/org/repo/pulls/3/files":
                    return [{"filename": "lessons/entries/L123.json", "status": "added"}]
                raise AssertionError(path)

        rows = list(rollout.report(Fixture(), "org/repo"))
        self.assertEqual([n for n, sha, error in rows], [1, 2, 3])
        self.assertIn("exactly one", rows[0][2])
        self.assertEqual(rows[1][2], "")
        self.assertIn("Learning: new", rows[2][2])
