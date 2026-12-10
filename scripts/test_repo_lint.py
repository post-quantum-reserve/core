#!/usr/bin/env python3
"""Unit tests proving scripts/repo_lint.py catches past failure classes and passes clean fixtures."""

from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import repo_lint


REPO_ROOT = Path(__file__).resolve().parent.parent


def _scaffold_valid_repo(root: Path) -> None:
    """Create a minimal clean repository layout passing all repo_lint rules."""
    (root / "AGENTS.md").write_text("# AGENTS.md\n", encoding="utf-8")
    (root / "CLAUDE.md").write_text("@AGENTS.md\n", encoding="utf-8")
    (root / "LESSONS.md").write_text(
        "# LESSONS.md\n\n"
        "| ID | Origin | Failure Mode | Enforcement Layer | Enforcing Artifact |\n"
        "| --- | --- | --- | --- | --- |\n"
        "| `L-001` | PR #53 | `debug_assert!` in release | Lint | [`AGENTS.md`](./AGENTS.md) |\n",
        encoding="utf-8",
    )

    skill_dir = root / ".agents" / "skills" / "demo-skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\n"
        "name: demo-skill\n"
        "description: Use for testing clean skill structure.\n"
        "license: MIT OR Apache-2.0\n"
        "metadata:\n"
        '  version: "1.0"\n'
        "---\n\n"
        "# Demo Skill\n\n"
        "Read [`AGENTS.md`](../../../AGENTS.md).\n",
        encoding="utf-8",
    )
    claude_skills = root / ".claude" / "skills"
    claude_skills.mkdir(parents=True)
    os.symlink("../../.agents/skills/demo-skill", claude_skills / "demo-skill")

    rust_src = root / "crates" / "core-types" / "src"
    rust_src.mkdir(parents=True)
    (rust_src / "lib.rs").write_text(
        "pub fn add_checked(a: u64, b: u64) -> Option<u64> {\n"
        "    a.checked_add(b)\n"
        "}\n\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    #[test]\n"
        "    fn ok() {\n"
        "        assert_eq!(super::add_checked(1, 2).unwrap(), 3);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    lean_pkg = root / "lean" / "verified-pkg"
    lean_pkg.mkdir(parents=True)
    (lean_pkg / "lean-toolchain").write_text("leanprover/lean4:v4.14.0\n", encoding="utf-8")
    (lean_pkg / "lakefile.lean").write_text(
        "import Lake\nopen Lake DSL\npackage «verified»\nlean_exe axioms where\n  root := `Axioms\n",
        encoding="utf-8",
    )
    (lean_pkg / "Spec.lean").write_text("theorem ok : True := trivial\n", encoding="utf-8")


class RepoLintTests(unittest.TestCase):
    def test_real_repo_passes_all_lints(self) -> None:
        findings = repo_lint.run_lints(REPO_ROOT, skip_leaderboard=False)
        self.assertEqual(findings, [], "\n".join(f.format() for f in findings))

    def test_l001_catches_debug_assert_and_allows_tests_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            lib_rs = root / "crates" / "core-types" / "src" / "lib.rs"
            lib_rs.write_text(
                "// debug_assert!(false) inside comment must be ignored\n"
                'pub const MSG: &str = "debug_assert!(false) inside string";\n'
                "pub fn bad(x: u32) -> u32 {\n"
                "    debug_assert!(x < 10);\n"
                "    x\n"
                "}\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn helper() { debug_assert_eq!(1, 1); }\n"
                "}\n",
                encoding="utf-8",
            )
            findings = repo_lint.run_lints(root, skip_leaderboard=True)
            l001 = [f for f in findings if f.rule == "L001"]
            self.assertEqual(len(l001), 1)
            self.assertEqual(l001[0].line, 4)

    def test_l002_catches_panics_and_blocks_cfg_test_decoy_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            lib_rs = root / "crates" / "core-types" / "src" / "lib.rs"
            lib_rs.write_text(
                "pub fn with_lifetimes<'a, 'b>(x: &'a str, _y: &'b str) -> &'a str {\n"
                "    let _quote_char = '\\'';\n"
                "    let _brace_char = '{';\n"
                "    x\n"
                "}\n\n"
                "#[cfg(test)]\n"
                "mod decoy {\n"
                "    fn allowed_in_test() { let _ = Some(1).unwrap(); }\n"
                "}\n\n"
                "pub fn bad_prod_after_decoy() -> u8 {\n"
                "    None::<u8>.unwrap()\n"
                "}\n\n"
                "pub fn bad_expect_with_array_sig() -> [u8; 2] {\n"
                "    Some([1, 2]).expect(\"boom\")\n"
                "}\n",
                encoding="utf-8",
            )
            findings = repo_lint.run_lints(root, skip_leaderboard=True)
            l002 = [f for f in findings if f.rule == "L002"]
            self.assertEqual([f.line for f in l002], [13, 17])

    def test_l003_catches_floats_in_consensus_prod(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            lib_rs = root / "crates" / "core-types" / "src" / "daa.rs"
            lib_rs.write_text(
                "pub fn bad_ratio(a: u64, b: u64) -> f64 {\n"
                "    (a as f64) / (b as f64)\n"
                "}\n",
                encoding="utf-8",
            )
            findings = repo_lint.run_lints(root, skip_leaderboard=True)
            l003 = [f for f in findings if f.rule == "L003"]
            self.assertEqual(len(l003), 3)

    def test_l005_catches_sorry_custom_axiom_unsafe_allows_strings_comments_and_open_challenges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)

            # Strings and comments inside verified pkg must NOT trigger
            (root / "lean" / "verified-pkg" / "Axioms.lean").write_text(
                '-- sorry admit axiom unsafe in line comment\n'
                '/- nested /- sorry -/ block comment -/\n'
                'def msg : String := "sorryAx"\n',
                encoding="utf-8",
            )
            # Open-challenges statements with sorry must be exempt
            oc = root / "lean" / "open-challenges"
            oc.mkdir(parents=True)
            (oc / "lean-toolchain").write_text("leanprover/lean4:v4.14.0\n", encoding="utf-8")
            (oc / "lakefile.lean").write_text("import Lake\nopen Lake DSL\npackage «open»\n", encoding="utf-8")
            (oc / "Open.lean").write_text("theorem challenge : False := by sorry\n", encoding="utf-8")
            self.assertEqual(repo_lint.run_lints(root, skip_leaderboard=True), [])

            # Now inject real forbidden constructs into verified-pkg
            (root / "lean" / "verified-pkg" / "Bad.lean").write_text(
                "axiom custom_ax : False\n"
                "unsafe def badImpl : Nat := 0\n"
                "theorem hole : True := by sorry\n",
                encoding="utf-8",
            )
            findings = repo_lint.run_lints(root, skip_leaderboard=True)
            l005 = [f for f in findings if f.rule == "L005"]
            self.assertEqual(len(l005), 3)

    def test_l006_validates_frontmatter_portability_limits_links_symlinks_and_claude_md(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            skill_md = root / ".agents" / "skills" / "demo-skill" / "SKILL.md"
            good_skill = skill_md.read_text(encoding="utf-8")

            with self.subTest("vendor_only_key"):
                skill_md.write_text(
                    "---\nname: demo-skill\ndescription: Valid.\ncontext: fork\n---\n# Hi\n",
                    encoding="utf-8",
                )
                self.assertTrue(any(f.rule == "L006" and "context" in f.message for f in repo_lint.run_lints(root, True)))

            with self.subTest("mismatched_name"):
                skill_md.write_text(
                    "---\nname: other-name\ndescription: Valid.\n---\n# Hi\n",
                    encoding="utf-8",
                )
                self.assertTrue(any(f.rule == "L006" and "does not match folder name" in f.message for f in repo_lint.run_lints(root, True)))

            with self.subTest("description_over_500_chars"):
                skill_md.write_text(
                    f"---\nname: demo-skill\ndescription: {'a' * 501}\n---\n# Hi\n",
                    encoding="utf-8",
                )
                self.assertTrue(any(f.rule == "L006" and "exceeds 500 chars" in f.message for f in repo_lint.run_lints(root, True)))

            with self.subTest("body_over_200_lines"):
                skill_md.write_text(good_skill + ("\nline" * 200), encoding="utf-8")
                self.assertTrue(any(f.rule == "L006" and "limit 200" in f.message for f in repo_lint.run_lints(root, True)))

            with self.subTest("broken_relative_link"):
                skill_md.write_text(good_skill + "\nSee [missing](../../../NO_SUCH_FILE.md).\n", encoding="utf-8")
                self.assertTrue(any(f.rule == "L006" and "Broken relative link" in f.message for f in repo_lint.run_lints(root, True)))

            skill_md.write_text(good_skill, encoding="utf-8")

            with self.subTest("wrong_symlink_target"):
                mirror = root / ".claude" / "skills" / "demo-skill"
                mirror.unlink()
                os.symlink(".agents/skills/demo-skill", mirror)
                self.assertTrue(any(f.rule == "L006" and "Symlink target" in f.message for f in repo_lint.run_lints(root, True)))
                mirror.unlink()

            with self.subTest("missing_symlink"):
                self.assertTrue(any(f.rule == "L006" and "Missing symlink" in f.message for f in repo_lint.run_lints(root, True)))
                os.symlink("../../.agents/skills/demo-skill", root / ".claude" / "skills" / "demo-skill")

            with self.subTest("orphan_claude_skill"):
                orphan = root / ".claude" / "skills" / "ghost"
                orphan.mkdir()
                self.assertTrue(any(f.rule == "L006" and "Orphan entry" in f.message for f in repo_lint.run_lints(root, True)))
                orphan.rmdir()

            with self.subTest("diverged_claude_md"):
                (root / "CLAUDE.md").write_text("# Custom divergent file\n", encoding="utf-8")
                self.assertTrue(any(f.rule == "L006" and "@AGENTS.md" in f.message for f in repo_lint.run_lints(root, True)))

    def test_l007_catches_missing_axioms_exe_and_toolchain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            pkg = root / "lean" / "new-pkg"
            pkg.mkdir(parents=True)
            (pkg / "lakefile.lean").write_text("import Lake\nopen Lake DSL\npackage «new»\n", encoding="utf-8")
            findings = repo_lint.run_lints(root, skip_leaderboard=True)
            l007 = [f for f in findings if f.rule == "L007"]
            self.assertEqual(len(l007), 2)

    def test_l011_catches_broken_link_in_lessons(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            (root / "LESSONS.md").write_text(
                "# LESSONS.md\n\n"
                "| ID | Origin | Failure Mode | Enforcement Layer | Enforcing Artifact |\n"
                "| --- | --- | --- | --- | --- |\n"
                "| `L-001` | PR #53 | bad | Lint | [`missing.rs`](./missing.rs) |\n",
                encoding="utf-8",
            )
            findings = repo_lint.run_lints(root, skip_leaderboard=True)
            l011 = [f for f in findings if f.rule == "L011"]
            self.assertEqual(len(l011), 1)
            self.assertIn("Broken relative link", l011[0].message)


if __name__ == "__main__":
    unittest.main()
