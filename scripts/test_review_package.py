import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import review_package as rp


class PackageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(temp.name)
        rp.git("init", "-q")
        rp.git("config", "user.email", "test@example.org")
        rp.git("config", "user.name", "Fixture")
        for path in (*rp.RULES, "rfcs/specs/wave2-tier1-consensus.md", "Cargo.toml",
                     "deny.toml", "old.txt", "lean/A/AExampleSpec.lean"):
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text("Trusted " + path + "\n")
        self.base = self.commit()

    def commit(self):
        rp.git("add", "-A")
        rp.git("commit", "-qm", "fixture")
        return rp.git("rev-parse", "HEAD").decode().strip()

    def test_coverage_and_base_rules(self):
        Path("old.txt").unlink()
        Path("AGENTS.md").write_text("Proposed rule")
        Path("a\nb").write_text("````\nEnd of file")
        head = self.commit()
        data = rp.build("88", self.base, head)
        self.assertEqual(data, rp.build("88", self.base, head))
        self.assertLess(data.index(b"Trusted AGENTS.md"), data.index(b"Proposed rule"))
        self.assertIn(b'Trusted lean/A/AExampleSpec.lean', data)
        self.assertIn(b'D "old.txt" (removed)', data)
        self.assertIn(b'A "a\\nb" (head)', data)
        self.assertIn(b'End of file\n`````', data)
        self.assertTrue(data.endswith(f"END PR 88 {head} (3 paths)\n".encode()))

    def test_diverged_main(self):
        Path("feature").write_text("Feature")
        head = self.commit()
        rp.git("checkout", "-q", "--detach", self.base)
        Path("REVIEW.md").write_text("Updated rubric")
        base = self.commit()
        data = rp.build("1", base, head)
        self.assertIn(b"Updated rubric", data)
        self.assertNotIn(b"diff --git a/REVIEW.md", data)

    def test_invalid_or_missing_content(self):
        for content in (b"abc\x00", b"\xff", b"version https://git-lfs.github.com/spec/v1\n"):
            Path("file").write_bytes(content)
            head = self.commit()
            with self.assertRaises(ValueError):
                rp.build("2", self.base, head)
        Path("file").unlink()
        with self.assertRaises(ValueError):
            rp.build("2", head, self.commit())

    def test_size_and_inputs(self):
        Path("new").write_text("a" * 200)
        head = self.commit()
        with patch.object(rp, "LIMIT", 100), self.assertRaises(ValueError):
            rp.build("1", self.base, head)
        for args in (("0", self.base, head), ("2", "main", head), ("1", head, head)):
            with self.assertRaises(ValueError):
                rp.build(*args)
