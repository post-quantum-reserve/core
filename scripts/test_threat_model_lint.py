"""Tests of the rule that every program has a row in docs/threat-model.md (repo_lint.py, THREATS)."""

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import repo_lint  # noqa: E402

HEADER = "# Model\n\n| **A1** | Someone |\n\n### Every program, and where it is covered\n\n| Directory | What | Threats |\n| --- | --- | --- |\n"
ROWS = (
    "| `crates/a`, `crates/b` | Two crates | Covered: section 4 (A1) |\n"
    "| `tools/t` | A tool | Out of scope: run by hand |\n"
    "| `docs`, `.github` | Text and CI | Covered: section 5 (A1) |\n"
)
FILES = ("crates/a/Cargo.toml", "crates/b/src/lib.rs", "tools/t/t.py", ".github/workflows/ci.yml")


class ThreatModelLintTests(unittest.TestCase):
    def lint(self, text: str | None, *extra_files: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in FILES + extra_files:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("x\n", encoding="utf-8")
            (root / "docs").mkdir(exist_ok=True)
            if text is not None:
                (root / "docs" / "threat-model.md").write_text(text, encoding="utf-8")
            return [f.message for f in repo_lint.check_threat_model(root)]

    def assert_one(self, messages: list[str], part: str) -> None:
        self.assertEqual(len(messages), 1, messages)
        self.assertIn(part, messages[0])

    def test_complete_table_passes(self) -> None:
        self.assertEqual(self.lint(HEADER + ROWS + "\n### Next\n\n| `nowhere` | x |\n"), [])

    def test_new_programs_need_a_row(self) -> None:
        for name, path in (
            ("crates/new/src/main.rs", "crates/new"),
            ("tools/new/run.py", "tools/new"),
            ("hardware/new/top.v", "hardware/new"),
            ("aegis/ios/App.swift", "aegis/ios"),
            ("server/main.py", "server"),
        ):
            with self.subTest(path):
                self.assert_one(self.lint(HEADER + ROWS, name), f"'{path}' has no row")

    def test_a_mention_elsewhere_is_not_a_row(self) -> None:
        text = HEADER + ROWS + "\n### Next\n\n| `crates/new` | x | Covered: here, as A1 |\n"
        self.assert_one(self.lint(text, "crates/new/Cargo.toml"), "'crates/new' has no row")

    def test_files_and_untracked_leftovers_need_no_row(self) -> None:
        extra = ("README.md", "crates/README.md", "crates/old/target/debug/x", "target/x", ".claude/x", "tools/__pycache__/x")
        self.assertEqual(self.lint(HEADER + ROWS, *extra), [])

    def test_a_row_for_a_missing_directory_fails(self) -> None:
        for path in ("crates/gone", "crates", "crates/a/src", "../x"):
            with self.subTest(path):
                self.assert_one(self.lint(HEADER + ROWS + f"| `{path}` | x | Covered: A1 |\n"), f"'{path}' is not a directory")

    def test_a_directory_listed_twice_fails(self) -> None:
        self.assert_one(self.lint(HEADER + ROWS + "| `tools/t` | x | Covered: A1 |\n"), "already listed in line 10")

    def test_a_row_must_say_where_or_why(self) -> None:
        for status in (
            "", "-", "Covered", "Covered:", "Out of scope:", "Out of scope", "Not Covered: A1",
            "Covered: x", "Covered: section 4", "Out of scope: -", "Out of scope: no reason", "Out of scope: a - b",
            "Covered: the Aegis model",
            "Out of scope: <!-- why is that so -->",
        ):
            with self.subTest(status):
                rows = ROWS.replace("Out of scope: run by hand", status)
                self.assert_one(self.lint(HEADER + rows), "The last cell must say")

    def test_a_row_names_an_attacker_of_the_page(self) -> None:
        rows = ROWS.replace("Out of scope: run by hand", "Covered: A1 and P42")
        self.assert_one(self.lint(HEADER + rows), "'P42' is not an attacker")

    def test_an_attacker_needs_a_visible_row_with_text(self) -> None:
        for row in ("| **P1** | | | |", "<!--\n| **P1** | Someone |\n-->", "Text about **P1**"):
            with self.subTest(row):
                text = row + "\n\n" + HEADER + ROWS.replace("Out of scope: run by hand", "Covered: P1")
                self.assert_one(self.lint(text), "'P1' is not an attacker")

    def test_correct_statuses_pass(self) -> None:
        for status in (
            "Out of scope: only `cargo test` runs it", "Out of scope: tests — never shipped to anybody",
            "Out of scope: **no program** depends on it", "Out of scope: benchmarks on an A100 GPU",
        ):
            with self.subTest(status):
                self.assertEqual(self.lint(HEADER + ROWS.replace("Out of scope: run by hand", status)), [])
        row = "| `aegis/app` | The app | Covered: the Aegis model |\n"
        self.assertEqual(self.lint(HEADER + ROWS + row, "aegis/app/x"), [])

    def test_an_unfinished_row_fails(self) -> None:
        for old, new in (
            ("Out of scope: run by hand", "Covered: TODO (A1)"),
            ("Out of scope: run by hand", "Out of scope: tbd: say why later"),
            ("A tool", "TODO"),
        ):
            with self.subTest(new):
                self.assert_one(self.lint(HEADER + ROWS.replace(old, new)), "not finished")

    def test_a_row_must_say_what_it_is(self) -> None:
        self.assert_one(self.lint(HEADER + ROWS.replace("A tool", "")), "second cell")

    def test_a_row_in_a_comment_does_not_count(self) -> None:
        text = HEADER + ROWS + "<!--\n| `crates/new` | x | Covered: A1 |\n-->\n"
        self.assert_one(self.lint(text, "crates/new/Cargo.toml"), "'crates/new' has no row")

    def test_a_comment_that_is_never_closed_hides_the_rest(self) -> None:
        text = HEADER + ROWS + "<!--\n| `crates/new` | x | Covered: A1 |\n"
        self.assert_one(self.lint(text, "crates/new/Cargo.toml"), "'crates/new' has no row")

    def test_a_malformed_row_fails(self) -> None:
        for row in ("| new | x | Covered: A1 |", "| `docs` | Covered: A1 |"):
            with self.subTest(row):
                self.assert_one(self.lint(HEADER + ROWS + row + "\n"), "A row needs three cells")

    def test_missing_page_or_heading_fails(self) -> None:
        self.assert_one(self.lint(None), "Missing required threat model")
        self.assert_one(self.lint("# Model\n"), "exactly once")
        self.assert_one(self.lint(HEADER + ROWS + "\n" + HEADER + ROWS), "exactly once")

    def test_a_broken_link_fails(self) -> None:
        self.assert_one(self.lint(HEADER + ROWS + "\n[gone](./gone.md)\n"), "Broken relative link")


if __name__ == "__main__":
    unittest.main()
