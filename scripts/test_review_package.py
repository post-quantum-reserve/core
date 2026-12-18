import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import review_package as rp


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/review-package.yml"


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
                     "deny.toml", "old.txt", "lean/A/AExampleSpec.lean",
                     "lessons/entries/L001.json"):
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
        self.assertIn(b'Trusted LESSONS.md', data)
        self.assertIn(b'Base main / lessons/entries/L001.json', data)
        self.assertIn(b'D "old.txt" (removed)', data)
        self.assertIn(b'A "a\\nb" (head)', data)
        self.assertIn(b'End of file\n`````', data)
        self.assertTrue(data.endswith(f"END PR 88 {head} (3 paths)\n".encode()))

    def test_registry_inputs_are_base_context_when_present(self):
        inputs = ("lean/consensus-registry.yaml", "lean/formalization.yaml",
                  ".github/workflows/ci-gates.yml", "lean/A/lakefile.toml",
                  "lean/A/lean-toolchain", "lean/A/lake-manifest.json")
        Path("AGENTS.md").write_text("Proposed rule")
        head = self.commit()
        data = rp.build("88", self.base, head)
        for path in inputs:
            self.assertNotIn(f"Base main / {path}".encode(), data)
        rp.git("checkout", "-q", self.base)
        for path in inputs:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            Path(path).write_text("Trusted " + path + "\n")
        base = self.commit()
        Path("AGENTS.md").write_text("Proposed rule")
        head = self.commit()
        data = rp.build("88", base, head)
        for path in inputs:
            self.assertIn(f"Base main / {path}".encode(), data)
            self.assertIn(f"Trusted {path}".encode(), data)

    def test_workflow_uses_checked_out_main(self):
        # A PR's recorded base can predate the generator itself.
        workflow = WORKFLOW.read_text()
        self.assertNotIn(".base.sha", workflow)
        self.assertIn("ref: refs/heads/main", workflow)
        self.assertIn("BASE=$(git rev-parse HEAD)", workflow)
        self.assertIn('scripts/review_package.py "$PR" "$BASE" "$SHA"', workflow)

    def test_diverged_main(self):
        Path("feature").write_text("Feature")
        head = self.commit()
        rp.git("checkout", "-q", "--detach", self.base)
        Path("REVIEW.md").write_text("Updated rubric")
        base = self.commit()
        data = rp.build("1", base, head)
        self.assertIn(f"Base main {base}\nComparison starts at merge base {self.base}".encode(), data)
        self.assertIn(b"Updated rubric", data)
        self.assertNotIn(b"diff --git a/REVIEW.md", data)

    def test_rename_and_modification(self):
        Path("other.txt").write_text("before\n")
        base = self.commit()
        Path("old.txt").rename("renamed.txt")
        Path("other.txt").write_text("after\n")
        data = rp.build("88", base, self.commit()).decode()
        for title, body in [('D "old.txt" (removed)', "Trusted old.txt"),
                            ('A "renamed.txt" (head)', "Trusted old.txt"),
                            ('M "other.txt" (head)', "after")]:
            self.assertEqual(data.count(title), 2)  # manifest and snapshot
            self.assertIn(f"## {title}\n\n```\n{body}\n```", data)
        self.assertIn("-before\n+after\n", data)

    def test_symlink_contains_only_link_text(self):
        Path("link").symlink_to("missing-target")
        data = rp.build("88", self.base, self.commit())
        self.assertIn(b'## A "link" (head)\n\n```\nmissing-target\n```', data)

    def test_submodule_names_path(self):
        rp.git("update-index", "--add", "--cacheinfo", "160000", self.base, "vendor/tool")
        rp.git("commit", "-qm", "gitlink")
        head = rp.git("rev-parse", "HEAD").decode().strip()
        with self.assertRaisesRegex(ValueError, 'Submodule.*"vendor/tool"'):
            rp.build("88", self.base, head)

    def test_invalid_or_missing_content(self):
        name = 'bad\n"file'
        for content in (b"abc\x00", b"\xff", b"version https://git-lfs.github.com/spec/v1\n"):
            Path(name).write_bytes(content)
            head = self.commit()
            with self.assertRaises(ValueError) as error:
                rp.build("2", self.base, head)
            self.assertIn(json.dumps(name), str(error.exception))
        Path(name).unlink()
        with self.assertRaises(ValueError):
            rp.build("2", head, self.commit())

    def test_serialized_size_limit(self):
        # Inputs fit, but the patch and head snapshot both contain this text.
        Path("large").write_text("x" * 1500)
        head = self.commit()
        with patch.object(rp, "LIMIT", 2048), self.assertRaisesRegex(ValueError, "Serialized.*2048"):
            rp.build("1", self.base, head)

    def test_size_and_inputs(self):
        Path("new").write_text("a" * 200)
        head = self.commit()
        with patch.object(rp, "LIMIT", 100), self.assertRaisesRegex(ValueError, 'Source.*100.*"new"'):
            rp.build("1", self.base, head)
        for args in (("0", self.base, head), ("2", "main", head), ("1", head, head)):
            with self.assertRaises(ValueError):
                rp.build(*args)
