"""Tests of the TEXT rule in scripts/repo_lint.py: no character that two programs read differently (#733)."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import repo_lint

REPO_ROOT = Path(__file__).resolve().parent.parent
BIP340 = "crates/aegis-check/tests/data/bip340_test_vectors.csv"


class TextCharacters(unittest.TestCase):
    def lint(self, files: dict[str, bytes], git: bool = True) -> list[tuple[str, int]]:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            for name, data in files.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_bytes(data)
            if git:
                subprocess.run(["git", "init", "-q", str(root)], check=True)
                subprocess.run(["git", "-C", str(root), "add", "-f", "."], check=True)
            return [(f.path, f.line) for f in repo_lint.check_text_characters(root)]

    def test_the_repository_passes(self) -> None:
        self.assertEqual(repo_lint.check_text_characters(REPO_ROOT), [])

    def test_the_rule_is_part_of_the_lint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "a").write_bytes(b"\r")
            self.assertIn("TEXT", {f.rule for f in repo_lint.run_lints(Path(td), skip_leaderboard=True)})
            command = [sys.executable, "-I", repo_lint.__file__, "--files", td]
            run = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(run.returncode, 1)
            self.assertIn("U+000D", run.stderr)

    def test_unsafe_code_behind_a_lone_carriage_return(self) -> None:
        """The case of #733: a comment for Rust, the attribute for a check that uses read_text()."""
        name = "crates/core-types/src/lib.rs"
        real = (REPO_ROOT / name).read_bytes()
        forbid = b"#![forbid(unsafe_code)]\n"
        self.assertEqual(real.count(forbid), 1)
        line = real[: real.index(forbid)].count(b"\n") + 1
        self.assertEqual(self.lint({name: real.replace(forbid, b"// text\r" + forbid)}), [(name, line)])

    def test_the_file_that_the_release_script_runs(self) -> None:
        """Python sees a value and a comment. For bash the '#' is inside a word, so it runs the command."""
        name = "aegis/android/release-toolchain.env"
        real = (REPO_ROOT / name).read_bytes()
        self.assertEqual(self.lint({name: real}), [])
        planted = real + b"JDK_MAJOR=17\r# text; echo planted\n"
        self.assertEqual(self.lint({name: planted}), [(name, real.count(b"\n") + 1)])

    def test_every_refused_character(self) -> None:
        codes = [*range(0x00, 0x09), *range(0x0B, 0x20), *range(0x7F, 0xA1), 0xAD, 0x061C, 0x1680, 0x180E]
        codes += [*range(0x2000, 0x2010), *range(0x2028, 0x2030), *range(0x205F, 0x2065), *range(0x2066, 0x2070)]
        codes += [0x3000, 0xFEFF, 0xE0001, 0xE0041]
        # These count as letters, marks or symbols, but show nothing.
        codes += [0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, *range(0x180B, 0x1810), 0x2800, 0x3164, 0xFFA0]
        codes += [*range(0xFE00, 0xFE10), 0xE0100, 0xE01EF]
        for code in codes:
            with self.subTest(hex(code)):
                self.assertEqual(self.lint({"a": f"one\ntwo {chr(code)}\n".encode()}, git=False), [("a", 2)])

    def test_ordinary_text_passes(self) -> None:
        text = "\ttab, space, é, ∀ x ≤ 2⁶⁴, “quotes”, –, …, 漢字, ✅, ⚠️, ↔️, 1️⃣\n"
        self.assertEqual(self.lint({"a.md": text.encode(), "empty": b""}), [])

    def test_an_emoji_sign_only_where_it_makes_an_emoji(self) -> None:
        for text in ("a\ufe0f", "\u00e9\ufe0f", "1\ufe0f", "+\ufe0f", "\u26a0\ufe0f\ufe0f", "\u26a0\ufe0e", "\u2800\ufe0f", "\ufe0f"):
            with self.subTest(ascii(text)):
                self.assertEqual(self.lint({"a.md": text.encode()}, git=False), [("a.md", 1)])

    def test_file_names(self) -> None:
        for name in ("a\u3164", "a\u202e/b", "a\nb", "a\tb", "a\u00a0b"):
            with self.subTest(ascii(name)):
                self.assertEqual(self.lint({name: b""}), [(ascii(name), 0)])
        self.assertEqual(self.lint({"é ⚠️.md": b""}), [])

    def test_a_python_file_in_another_encoding(self) -> None:
        """Python runs the exec. A check that reads UTF-8 sees a comment."""
        planted = b"# coding: raw_unicode_escape\n# text \\u000aexec('')\n"
        for name, text in (
            ("a.py", planted),
            ("a.py", b"#!/usr/bin/env python3\n" + planted),
            ("a.py", b"\n  # vim: set fileencoding=utf-7 :\n"),
            ("tool", b"#!/usr/bin/env python3\n# -*- coding: utf-7 -*-\n"),
        ):
            with self.subTest(name=name, text=text):
                self.assertEqual(self.lint({name: text}), [(name, 1)])
        self.assertEqual(self.lint({"a.py": b"import x\n\n# coding: text\n", "a.md": b"# Address coding: text\n"}), [])

    def test_a_submodule_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            subprocess.run(["git", "init", "-q", td], check=True)
            (Path(td) / "sub").mkdir()
            entry = f"160000,{'1' * 40},sub"
            subprocess.run(["git", "-C", td, "update-index", "--add", "--cacheinfo", entry], check=True)
            self.assertEqual([f.path for f in repo_lint.check_text_characters(Path(td))], ["sub"])

    def test_every_tracked_file_is_read_whatever_its_name(self) -> None:
        names = ["Makefile", ".env", ".github/x.yml", "target/a.rs", ".lake/b.lean", "node_modules/c.js", "é.txt", "d.png"]
        self.assertEqual(sorted(self.lint({name: b"\r" for name in names})), sorted((name, 1) for name in names))

    def test_untracked_files_and_links_are_left_out(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            subprocess.run(["git", "init", "-q", td], check=True)
            (root / "link").symlink_to("/dev/null")
            subprocess.run(["git", "-C", td, "add", "link"], check=True)
            (root / "scratch").write_bytes(b"\r")
            self.assertEqual(repo_lint.check_text_characters(root), [])

    def test_without_a_git_checkout_only_build_output_is_left_out(self) -> None:
        files = {name: b"\r" for name in ("a.rs", ".env", "target/b.rs", "x/.lake/c.lean")}
        self.assertEqual(self.lint(files, git=False), [(".env", 1), ("a.rs", 1)])

    def test_a_broken_checkout_fails(self) -> None:
        self.assertEqual(self.lint({".git": b"no repository", "a": b""}, git=False), [(".", 0)])

    def test_bytes_that_are_not_utf8(self) -> None:
        png = b"\x89PNG\r\n\x1a\n\x00"
        self.assertEqual(self.lint({"a.png": png, "a.rs": b"\n// \xff\n", "b": png}), [("a.rs", 2), ("b", 1)])

    def test_the_published_csv_keeps_only_its_crlf(self) -> None:
        self.assertEqual(self.lint({BIP340: b"a\r\nb\r\n"}), [])
        self.assertEqual(self.lint({BIP340: b"a\r\nb\rc\r\n"}), [(BIP340, 2)])
        self.assertEqual(self.lint({"other.csv": b"a\r\n"}), [("other.csv", 1)])


if __name__ == "__main__":
    unittest.main()
