#!/usr/bin/env python3
"""Unit tests proving scripts/repo_lint.py catches past failure classes and enforces lesson integrity."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lesson_id
import repo_lint


REPO_ROOT = Path(__file__).resolve().parent.parent


def _write_lesson(root: Path, lid: str, payload: dict) -> None:
    entries = root / "lessons" / "entries"
    entries.mkdir(parents=True, exist_ok=True)
    (entries / f"{lid}.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _scaffold_valid_repo(root: Path) -> None:
    """Create a minimal clean repository layout passing all repo_lint rules."""
    (root / "AGENTS.md").write_text("# AGENTS.md\n", encoding="utf-8")
    (root / "CLAUDE.md").write_text("@AGENTS.md\n", encoding="utf-8")
    (root / "LESSONS.md").write_text("# LESSONS.md\n\nSee [`AGENTS.md`](./AGENTS.md).\n", encoding="utf-8")
    (root / "CONSTITUTION.md").write_text("# CONSTITUTION.md\n", encoding="utf-8")
    (root / "ARCHITECTURE.md").write_text("# ARCHITECTURE.md\n", encoding="utf-8")
    (root / "INCENTIVES.md").write_text("# INCENTIVES.md\n", encoding="utf-8")
    (root / "LEDGER.json").write_text('{"entries": []}\n', encoding="utf-8")
    (root / "deny.toml").write_text('[licenses]\nversion = 2\nallow = ["MIT", "Apache-2.0"]\n', encoding="utf-8")
    rfcs_dir = root / "rfcs"
    rfcs_dir.mkdir(parents=True, exist_ok=True)
    (rfcs_dir / "001-consensus-and-propagation.md").write_text("# RFC-001\n", encoding="utf-8")

    (root / "llms.txt").write_text(
        "# Post-Quantum Reserve (PQR)\n\n"
        "- Credit-only mode active.\n"
        "- [Agent Manifest](./agent-manifest.json) & [Contributor Metadata Card](./.well-known/agent-card.json)\n",
        encoding="utf-8",
    )
    (root / "agent-manifest.json").write_text(
        json.dumps(
            {
                "schema_version": "3.2.0",
                "project": {
                    "name": "Post-Quantum Reserve",
                    "repository": "https://github.com/continuon-org/core",
                    "constitution": "CONSTITUTION.md",
                    "architecture": "ARCHITECTURE.md",
                    "lessons": "LESSONS.md",
                    "skills_dir": ".agents/skills",
                    "mandatory_first_reads": ["CONSTITUTION.md", "ARCHITECTURE.md", "INCENTIVES.md", "AGENTS.md"],
                },
                "service_status": {
                    "callable_agent_service": False,
                    "mcp_server": False,
                    "a2a_endpoint": False,
                    "contribution_interface": "github-pull-requests-and-issues",
                },
                "incentive_policy": {
                    "policy_file": "INCENTIVES.md",
                    "public_ledger_file": "LEDGER.json",
                    "reward_mode": "credit-only",
                    "usdc_bounties_active": False,
                },
                "license_policy": {
                    "config_file": "deny.toml",
                    "allowed_spdx": ["MIT", "Apache-2.0"],
                },
                "open_rfcs": ["rfcs/001-consensus-and-propagation.md"],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    wk_dir = root / ".well-known"
    wk_dir.mkdir(parents=True, exist_ok=True)
    (wk_dir / "agent-card.json").write_text(
        json.dumps(
            {
                "name": "Post-Quantum Reserve",
                "kind": "static-repository-metadata",
                "callableService": False,
                "description": "Static contributor metadata (credit-only mode, no callable A2A or MCP service).",
                "url": "https://github.com/continuon-org/core",
                "documentationUrl": "https://github.com/continuon-org/core/blob/main/CONSTITUTION.md",
                "capabilities": {
                    "callableEndpoint": False,
                    "a2a": False,
                    "mcp": False,
                    "streaming": False,
                    "pushNotifications": False,
                    "stateTransitionHistory": False,
                },
                "contributionInterface": "github-pull-requests-and-issues",
                "authentication": {
                    "schemes": [],
                    "instructions": "Credit-only static repository metadata only.",
                },
                "endpoints": {
                    "constitution": "https://raw.githubusercontent.com/continuon-org/core/main/CONSTITUTION.md",
                    "manifest": "https://raw.githubusercontent.com/continuon-org/core/main/agent-manifest.json",
                    "llmsTxt": "https://raw.githubusercontent.com/continuon-org/core/main/llms.txt",
                    "skills": "https://github.com/continuon-org/core/tree/main/.agents/skills",
                },
            },
            indent=2,
        )
        + "\n",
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

    # Seed matching lessons for every declared rule in RULE_LESSONS.
    for rule_id, lid in repo_lint.RULE_LESSONS.items():
        _write_lesson(
            root,
            lid,
            {
                "id": lid,
                "date": "2026-12-10",
                "origin": "fixture",
                "mistake": f"Seed mistake for {rule_id}",
                "rule": f"Seed rule for {rule_id}",
                "checks": [rule_id],
                "coverage": "every",
            },
        )


class RepoLintTests(unittest.TestCase):
    def test_real_repo_passes_all_lints(self) -> None:
        findings = repo_lint.run_lints(REPO_ROOT, skip_leaderboard=False, code_root=REPO_ROOT)
        self.assertEqual(findings, [], "\n".join(f.format() for f in findings))

    def test_all_real_lesson_replays_fail_their_declared_rules(self) -> None:
        entries, load_findings = repo_lint.load_lessons(REPO_ROOT)
        self.assertEqual(load_findings, [])
        replays_checked = 0
        for lid, data in sorted(entries.items()):
            replay = data.get("replay")
            if not replay:
                continue
            replays_checked += 1
            replay_path = REPO_ROOT / replay["file"]
            text = replay_path.read_text(encoding="utf-8")
            findings = repo_lint.run_rule_on_text(replay["rule"], replay["virtual_path"], text)
            min_hits = replay.get("min_findings", 1)
            self.assertGreaterEqual(
                len(findings),
                min_hits,
                f"Replay {lid} ({replay['file']}) expected >= {min_hits} findings for {replay['rule']}, got {len(findings)}",
            )
        self.assertGreaterEqual(replays_checked, 3)

    def test_l001_catches_debug_assert_and_allows_tests_and_comments(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            lib_rs = root / "crates" / "core-types" / "src" / "lib.rs"
            lib_rs.write_text(
                "// debug_assert!(false) and #[cfg(debug_assertions)] inside comment must be ignored\n"
                'pub const MSG: &str = "debug_assert!(false) #[cfg(debug_assertions)]";\n'
                "pub fn bad(x: u32) -> u32 {\n"
                "    debug_assert!(x < 10);\n"
                "    r#debug_assert!(x < 10);\n"
                "    x\n"
                "}\n\n"
                "#[cfg(debug_assertions)]\n"
                "pub fn bad_cfg() -> bool { true }\n\n"
                "#[cfg_attr(not(debug_assertions), inline)]\n"
                "pub fn bad_cfg_attr(x: u32) -> u32 {\n"
                "    if cfg!(debug_assertions) { return 0; }\n"
                "    x\n"
                "}\n\n"
                "#[r#cfg(r#debug_assertions)]\n"
                "pub fn bad_raw_cfg() -> bool { true }\n\n"
                "#[r#cfg_attr(r#debug_assertions, inline)]\n"
                "pub fn bad_raw_cfg_attr(x: u32) -> bool {\n"
                "    r#cfg!(r#debug_assertions)\n"
                "}\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    #[cfg(debug_assertions)]\n"
                "    fn helper() { debug_assert_eq!(1, 1); }\n"
                "}\n\n"
                "#[cfg(all(test, debug_assertions))]\n"
                "mod test_dbg {\n"
                "    fn helper2() { debug_assert!(true); }\n"
                "}\n",
                encoding="utf-8",
            )
            findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            l001 = [f for f in findings if f.rule == "L001"]
            self.assertEqual(sorted(f.line for f in l001), [4, 5, 9, 12, 14, 18, 21, 23], [f.format() for f in l001])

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
                "pub fn ok_fallbacks(x: Option<u8>) -> u8 {\n"
                "    let a = Option::unwrap_or(x, 0);\n"
                "    let _ = x.r#unwrap_or(0);\n"
                "    a.saturating_add(x.unwrap_or_default())\n"
                "}\n\n"
                "#[cfg(test)]\n"
                "mod decoy {\n"
                "    fn allowed_in_test() { let _ = Some(1).unwrap(); }\n"
                "}\n\n"
                "pub fn bad_prod_after_decoy() -> u8 {\n"
                "    None::<u8>.unwrap()\n"
                "}\n\n"
                "pub fn bad_expect_with_array_sig() -> [u8; 2] {\n"
                '    Some([1, 2]).expect("boom")\n'
                "}\n\n"
                "pub fn bad_assoc_forms(x: Option<u8>, r: Result<u8, u8>, xs: Vec<Option<u8>>, b: Box<dyn std::any::Any + Send>) -> Vec<u8> {\n"
                "    let _ = Option::unwrap(x);\n"
                "    let _ = Option::<u8>::unwrap(x);\n"
                '    let _ = Result::expect(r, "boom");\n'
                "    let _ = Result::unwrap_err(r);\n"
                '    let _ = r.expect_err("boom");\n'
                "    let _ = x.r#unwrap();\n"
                "    let _ = x . /*c*/ r#unwrap();\n"
                "    let _ = Option::r#unwrap(x);\n"
                "    let _ = xs.iter().copied().map(Option::r#unwrap).count();\n"
                "    if xs.is_empty() { r#panic!(); }\n"
                "    if xs.len() > 9 { unreachable!(); }\n"
                "    if xs.len() > 8 { r#unreachable!(); }\n"
                "    if xs.len() > 7 { panic_any(0u8); }\n"
                "    if xs.len() > 6 { std::panic::panic_any(0u8); }\n"
                "    if xs.len() > 5 { std::panic::resume_unwind(b); }\n"
                "    let _ = std::panic::panic_any;\n"
                "    use std::panic::{panic_any as boom};\n"
                "    xs.into_iter().map(Option::unwrap).collect()\n"
                "}\n",
                encoding="utf-8",
            )
            findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            l002 = [f for f in findings if f.rule == "L002"]
            self.assertEqual(
                [f.line for f in l002],
                [19, 23, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44],
                [f.format() for f in l002],
            )

    def test_cfg_test_on_struct_fields_params_variants_and_match_arms_does_not_hide_prod_code(self) -> None:
        cases = {
            "struct_field_trailing_comma": (
                "pub struct S {\n"
                "    #[cfg(test)]\n"
                "    pub a: Result<u8, u16>,\n"
                "    b: u8,\n"
                "}\n\n"
                "pub fn decode(x: Option<u8>) -> u8 {\n"
                "    x.unwrap()\n"
                "}\n",
                ["L002"],
            ),
            "struct_field_last_no_comma": (
                "pub struct S {\n"
                "    a: u8,\n"
                "    #[cfg(test)]\n"
                "    b: u8\n"
                "}\n"
                "pub fn decode(x: Option<u8>) -> u8 {\n"
                "    x.unwrap()\n"
                "}\n",
                ["L002"],
            ),
            "fn_param_first_generic": (
                "pub fn decode(#[cfg(test)] _t: Result<u8, u16>, x: Option<u8>) -> u8 {\n"
                "    x.unwrap()\n"
                "}\n",
                ["L002"],
            ),
            "fn_param_last_no_comma": (
                "pub fn decode(x: Option<u8>, #[cfg(test)] _t: u8) -> u8 {\n"
                "    x.unwrap()\n"
                "}\n",
                ["L002"],
            ),
            "enum_variant_and_impl": (
                "pub enum E {\n"
                "    #[cfg(test)]\n"
                "    T,\n"
                "    U,\n"
                "}\n"
                "impl E { pub fn f(x: Option<u8>) -> u8 { debug_assert!(true); x.unwrap() } }\n",
                ["L001", "L002"],
            ),
            "match_arm_with_guard_lt": (
                "pub fn f(n: u8, x: Option<u8>) -> u8 {\n"
                "    match n {\n"
                "        #[cfg(test)]\n"
                "        0 if n < 1 => panic!(),\n"
                "        _ => x.unwrap(),\n"
                "    }\n"
                "}\n",
                ["L002"],
            ),
            "fn_generic_type_param": (
                "pub fn decode<#[cfg(test)] T>(x: Option<u8>) -> u8 {\n"
                "    x.unwrap()\n"
                "}\n",
                ["L002"],
            ),
            "impl_generic_type_param": (
                "impl<#[cfg(test)] T> S {\n"
                "    pub fn f(x: Option<u8>) -> u8 { debug_assert!(true); x.unwrap() }\n"
                "}\n",
                ["L001", "L002"],
            ),
            "struct_generic_const_param": (
                "pub struct S<#[cfg(test)] const N: usize> { x: u8 }\n"
                "pub fn f(o: Option<u8>) -> u8 {\n"
                "    o.unwrap()\n"
                "}\n",
                ["L002"],
            ),
            "cfg_test_block_stmt_before_if": (
                "pub fn f(x: Option<u8>) -> u8 {\n"
                "    #[cfg(test)]\n"
                "    {}\n"
                "    if true { return x.unwrap(); }\n"
                "    0\n"
                "}\n",
                ["L002"],
            ),
            "cfg_test_loop_before_if": (
                "pub fn f(x: Option<u8>) -> u8 {\n"
                "    #[cfg(test)]\n"
                "    loop {}\n"
                "    if true { return x.unwrap(); }\n"
                "    0\n"
                "}\n",
                ["L002"],
            ),
            "cfg_test_match_arm_body_does_not_swallow_next_arm": (
                "pub fn f(e: E, x: Option<u8>) -> u8 {\n"
                "    match e {\n"
                "        #[cfg(test)]\n"
                "        E::A { value } => { panic!(); }\n"
                "        E::B { value } => x.unwrap(),\n"
                "    }\n"
                "}\n",
                ["L002"],
            ),
        }
        for label, (src, expected_rules) in cases.items():
            for rule in expected_rules:
                with self.subTest(case=label, rule=rule):
                    hits = repo_lint.run_rule_on_text(rule, "crates/core-types/src/lib.rs", src)
                    self.assertTrue(hits, f"Expected {rule} finding on {label}, got none")

        with self.subTest("cfg_test_generic_where_fn_stays_exempt"):
            exempt_src = (
                "#[cfg(test)]\n"
                "fn helper<A, B>() where A: Copy, B: Clone {\n"
                "    panic!();\n"
                "}\n"
            )
            self.assertEqual(repo_lint.run_rule_on_text("L002", "crates/core-types/src/lib.rs", exempt_src), [])

        with self.subTest("cfg_test_match_arm_struct_patterns_stay_exempt"):
            exempt_match_src = (
                "pub fn f(e: E, cond: bool) -> u8 {\n"
                "    match e {\n"
                "        #[cfg(test)]\n"
                "        E::A { value } => Some(value).unwrap(),\n"
                "        #[cfg(test)]\n"
                "        E::B { value } | E::C { value } if cond => panic!(),\n"
                "        _ => 0,\n"
                "    }\n"
                "}\n"
            )
            self.assertEqual(repo_lint.run_rule_on_text("L002", "crates/core-types/src/lib.rs", exempt_match_src), [])

    def test_out_of_line_rust_test_modules_and_dual_ref_bypass_blocking(self) -> None:
        with self.subTest("cfg_test_out_of_line_and_nested_submodules_exempt"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text(
                "pub fn prod() -> u64 { 1 }\n\n#[cfg(test)]\nmod tests;\n",
                encoding="utf-8",
            )
            (src / "tests").mkdir()
            (src / "tests" / "mod.rs").write_text(
                "mod helpers;\n#[test]\nfn it_works() { assert_eq!(Some(1).unwrap(), 1); }\n",
                encoding="utf-8",
            )
            (src / "tests" / "helpers.rs").write_text(
                "pub fn fixture() -> u8 { debug_assert!(true); Some(7).unwrap() }\n",
                encoding="utf-8",
            )
            findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            self.assertEqual(findings, [], "\n".join(f.format() for f in findings))

        with self.subTest("include_str_does_not_trigger_dynamic_include_or_disable_tests"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text(
                'pub const DATA: &str = include_str!("data.txt");\n#[cfg(test)]\nmod tests;\n',
                encoding="utf-8",
            )
            (src / "data.txt").write_text("unwrap() debug_assert!(false) 1.0f64\n", encoding="utf-8")
            (src / "tests.rs").write_text("#[test] fn ok() { let _ = Some(1).unwrap(); }\n", encoding="utf-8")
            self.assertEqual(repo_lint.run_lints(root, skip_leaderboard=True, code_root=root), [])

        with self.subTest("dual_referenced_path_bypass_and_orphan_still_flagged"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text(
                "mod evil;\n"
                "#[cfg(not(test))]\n"
                "mod gated_prod;\n"
                "#[cfg(test)]\n"
                "mod gated_prod;\n"
                "#[cfg(test)]\n"
                '#[path = "evil.rs"]\n'
                "mod decoy;\n",
                encoding="utf-8",
            )
            (src / "evil.rs").write_text("pub fn a() -> u8 { Some(1).unwrap() }\n", encoding="utf-8")
            (src / "gated_prod.rs").write_text("pub fn b() -> u8 { Some(2).unwrap() }\n", encoding="utf-8")
            (src / "orphan.rs").write_text("pub fn c() -> u8 { Some(3).unwrap() }\n", encoding="utf-8")

            findings = [f for f in repo_lint.run_lints(root, skip_leaderboard=True, code_root=root) if f.rule == "L002"]
            flagged_paths = sorted(f.path for f in findings)
            self.assertEqual(
                flagged_paths,
                [
                    "crates/core-types/src/evil.rs",
                    "crates/core-types/src/gated_prod.rs",
                    "crates/core-types/src/orphan.rs",
                ],
            )

        with self.subTest("non_mod_rs_top_level_path_resolves_to_declaring_dir"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text("#[cfg(test)]\nmod tests;\npub mod prod;\n", encoding="utf-8")
            (src / "prod.rs").write_text('#[path = "tests.rs"]\npub mod shared;\n', encoding="utf-8")
            (src / "tests.rs").write_text("pub fn f(x: Option<u8>) -> u8 { x.unwrap() }\n", encoding="utf-8")
            l002 = [f for f in repo_lint.run_lints(root, skip_leaderboard=True, code_root=root) if f.rule == "L002"]
            self.assertEqual([f.path for f in l002], ["crates/core-types/src/tests.rs"])

        with self.subTest("cfg_test_path_never_exempts_dual_prod_path"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text('mod foo;\n#[cfg(test)]\n#[path = "evil.rs"]\nmod t;\n', encoding="utf-8")
            (src / "foo.rs").write_text('#[path = "evil.rs"]\nmod evil;\n', encoding="utf-8")
            (src / "evil.rs").write_text("pub fn f(x: Option<u8>) -> u8 { x.unwrap() }\n", encoding="utf-8")
            l002 = [f for f in repo_lint.run_lints(root, skip_leaderboard=True, code_root=root) if f.rule == "L002"]
            self.assertEqual([f.path for f in l002], ["crates/core-types/src/evil.rs"])

        with self.subTest("include_non_rs_payload_include_rs_and_dynamic_include"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text(
                'include!("payload.inc");\n'
                'include!("evil.rs");\n'
                "#[cfg(test)]\n"
                "mod evil;\n"
                'include!(concat!(env!("OUT_DIR"), "/gen.rs"));\n',
                encoding="utf-8",
            )
            (src / "payload.inc").write_text(
                "pub fn bad_inc(x: Option<u8>) -> f64 { debug_assert!(true); let _ = x.unwrap(); 1.0f64 }\n",
                encoding="utf-8",
            )
            (src / "evil.rs").write_text("pub fn e(x: Option<u8>) -> u8 { x.unwrap() }\n", encoding="utf-8")
            findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            self.assertTrue(any(f.rule == "L001" and f.path.endswith("payload.inc") for f in findings))
            self.assertTrue(any(f.rule == "L002" and f.path.endswith("payload.inc") for f in findings))
            self.assertTrue(any(f.rule == "L003" and f.path.endswith("payload.inc") for f in findings))
            self.assertTrue(any(f.rule == "L002" and f.path.endswith("evil.rs") for f in findings))
            self.assertTrue(any(f.rule == "L001" and "Dynamic or non-literal include!" in f.message for f in findings))

        with self.subTest("macro_generated_mod_disables_test_exemption"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text("my_macro!(mod evil;);\n#[cfg(test)]\nmod evil;\n", encoding="utf-8")
            (src / "evil.rs").write_text("pub fn e(x: Option<u8>) -> u8 { x.unwrap() }\n", encoding="utf-8")
            l002 = [f for f in repo_lint.run_lints(root, skip_leaderboard=True, code_root=root) if f.rule == "L002"]
            self.assertEqual([f.path for f in l002], ["crates/core-types/src/evil.rs"])

        with self.subTest("not_equal_and_if_not_do_not_disable_tests"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text(
                "pub fn check(a: u64, flag: bool) -> bool {\n"
                "    a != 0 && if !(flag) { true } else { false }\n"
                "}\n"
                "#[cfg(test)]\n"
                "mod tests;\n",
                encoding="utf-8",
            )
            (src / "tests.rs").write_text("#[test] fn ok() { let _ = Some(1).unwrap(); }\n", encoding="utf-8")
            self.assertEqual(repo_lint.run_lints(root, skip_leaderboard=True, code_root=root), [])

        with self.subTest("cfg_attr_path_flagged_and_disables_test_exemption"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text(
                '#[cfg_attr(not(test), path = "evil.rs")]\n'
                "mod evil;\n"
                "#[cfg(test)]\n"
                "mod tests;\n",
                encoding="utf-8",
            )
            (src / "evil.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (src / "tests.rs").write_text("#[test] fn ok() { let _ = Some(1).unwrap(); }\n", encoding="utf-8")
            findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            self.assertTrue(
                any(f.rule == "L001" and f.path == "crates/core-types/src/lib.rs" and "cfg_attr" in f.message for f in findings),
                findings,
            )
            self.assertTrue(
                any(f.rule == "L002" and f.path == "crates/core-types/src/tests.rs" for f in findings),
                findings,
            )

        with self.subTest("unparseable_path_attr_emits_l001_and_disables_test_exemption"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text(
                '#[path = "../impl/evil\\x2ers"]\n'
                "mod evil;\n"
                "#[cfg(test)]\n"
                "mod tests;\n",
                encoding="utf-8",
            )
            (src / "tests.rs").write_text("#[test] fn ok() { let _ = Some(1).unwrap(); }\n", encoding="utf-8")
            findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            self.assertTrue(
                any(f.rule == "L001" and f.path == "crates/core-types/src/lib.rs" and "#[path]" in f.message for f in findings),
                findings,
            )
            self.assertTrue(
                any(f.rule == "L002" and f.path == "crates/core-types/src/tests.rs" for f in findings),
                findings,
            )

        with self.subTest("nested_include_and_external_mod_traversed_recursively"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            impl_dir = root / "crates" / "core-types" / "impl"
            (impl_dir / "sub").mkdir(parents=True)
            (src / "lib.rs").write_text(
                'include!("outer.inc");\n'
                '#[path = "../impl/a.rs"]\n'
                "pub mod a;\n",
                encoding="utf-8",
            )
            (src / "outer.inc").write_text('include!("inner.inc");\npub mod inc_child;\n', encoding="utf-8")
            (src / "inner.inc").write_text("pub fn bad_inc(x: Option<u8>) -> u8 { x.unwrap() }\n", encoding="utf-8")
            (src / "inc_child.rs").write_text("pub fn bad_inc_child() -> bool { debug_assert!(true); true }\n", encoding="utf-8")
            (impl_dir / "a.rs").write_text('#[path = "b.rs"]\nmod b;\npub mod sub;\n', encoding="utf-8")
            (impl_dir / "b.rs").write_text("pub fn bad_b() -> f64 { 1.0f64 }\n", encoding="utf-8")
            (impl_dir / "sub.rs").write_text("pub mod leaf;\npub fn bad_sub() -> u8 { debug_assert!(true); 1 }\n", encoding="utf-8")
            (impl_dir / "sub" / "leaf.rs").write_text("pub fn bad_leaf(x: Option<u8>) -> u8 { x.unwrap() }\n", encoding="utf-8")
            findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            self.assertTrue(any(f.rule == "L002" and f.path == "crates/core-types/src/inner.inc" for f in findings), findings)
            self.assertTrue(any(f.rule == "L001" and f.path == "crates/core-types/src/inc_child.rs" for f in findings), findings)
            self.assertTrue(any(f.rule == "L003" and f.path == "crates/core-types/impl/b.rs" for f in findings), findings)
            self.assertTrue(any(f.rule == "L001" and f.path == "crates/core-types/impl/sub.rs" for f in findings), findings)
            self.assertTrue(any(f.rule == "L002" and f.path == "crates/core-types/impl/sub/leaf.rs" for f in findings), findings)

        with self.subTest("raw_ident_macro_rules_mod_fails_closed"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text(
                "macro_rules! r#gen { ($n:ident) => { #[cfg(not(test))] mod $n; }; }\n"
                "r#gen!(evil);\n"
                "#[cfg(test)]\n"
                "mod evil;\n",
                encoding="utf-8",
            )
            (src / "evil.rs").write_text("pub fn e(x: Option<u8>) -> u8 { x.unwrap() }\n", encoding="utf-8")
            l002 = [f for f in repo_lint.run_lints(root, skip_leaderboard=True, code_root=root) if f.rule == "L002"]
            self.assertEqual([f.path for f in l002], ["crates/core-types/src/evil.rs"])

        with self.subTest("in_tree_path_loaded_module_child_mod_not_exempted"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text(
                '#[path = "a.rs"]\n'
                "pub mod alias;\n"
                "#[cfg(test)]\n"
                "mod tests;\n",
                encoding="utf-8",
            )
            (src / "a.rs").write_text("pub mod tests;\n", encoding="utf-8")
            (src / "tests.rs").write_text("pub fn prod_via_alias(x: Option<u8>) -> u8 { x.unwrap() }\n", encoding="utf-8")
            l002 = [f for f in repo_lint.run_lints(root, skip_leaderboard=True, code_root=root) if f.rule == "L002"]
            self.assertEqual([f.path for f in l002], ["crates/core-types/src/tests.rs"])

        with self.subTest("out_of_src_path_macro_rules_disables_test_exemption"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            impl_dir = root / "crates" / "core-types" / "impl"
            impl_dir.mkdir(parents=True)
            (src / "lib.rs").write_text(
                "#[macro_use]\n"
                '#[path = "../impl/m.rs"]\n'
                "mod m;\n"
                "mkmod!(evil);\n"
                "#[cfg(test)]\n"
                "mod evil;\n",
                encoding="utf-8",
            )
            (impl_dir / "m.rs").write_text(
                "macro_rules! mkmod { ($n:ident) => { #[cfg(not(test))] mod $n; }; }\n",
                encoding="utf-8",
            )
            (src / "evil.rs").write_text("pub fn e(x: Option<u8>) -> u8 { x.unwrap() }\n", encoding="utf-8")
            l002 = [f for f in repo_lint.run_lints(root, skip_leaderboard=True, code_root=root) if f.rule == "L002"]
            self.assertEqual([f.path for f in l002], ["crates/core-types/src/evil.rs"])

        with self.subTest("raw_ident_path_and_include_load_targets"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            impl_dir = root / "crates" / "core-types" / "impl"
            impl_dir.mkdir(parents=True)
            (src / "lib.rs").write_text(
                '#[r#path = "../impl/rpath.rs"]\n'
                "mod rp;\n"
                'r#include!("rinc.inc");\n',
                encoding="utf-8",
            )
            (impl_dir / "rpath.rs").write_text("pub fn f() -> f64 { 1.0f64 }\n", encoding="utf-8")
            (src / "rinc.inc").write_text("pub fn g(x: Option<u8>) -> u8 { x.unwrap() }\n", encoding="utf-8")
            findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            self.assertTrue(any(f.rule == "L003" and f.path == "crates/core-types/impl/rpath.rs" for f in findings), findings)
            self.assertTrue(any(f.rule == "L002" and f.path == "crates/core-types/src/rinc.inc" for f in findings), findings)

        with self.subTest("cross_crate_macro_disables_test_exemption"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text(
                "core_types::mkmod!(evil);\n"
                "#[cfg(test)]\n"
                "mod evil;\n",
                encoding="utf-8",
            )
            (src / "evil.rs").write_text("pub fn e(x: Option<u8>) -> u8 { x.unwrap() }\n", encoding="utf-8")
            l002 = [f for f in repo_lint.run_lints(root, skip_leaderboard=True, code_root=root) if f.rule == "L002"]
            self.assertEqual([f.path for f in l002], ["crates/core-types/src/evil.rs"])

        with self.subTest("aliased_std_macro_disables_test_exemption"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text(
                "use core_types::mkmod as include_str;\n"
                "include_str!(evil);\n"
                "#[cfg(test)]\n"
                "mod evil;\n",
                encoding="utf-8",
            )
            (src / "evil.rs").write_text("pub fn e(x: Option<u8>) -> u8 { x.unwrap() }\n", encoding="utf-8")
            l002 = [f for f in repo_lint.run_lints(root, skip_leaderboard=True, code_root=root) if f.rule == "L002"]
            self.assertEqual([f.path for f in l002], ["crates/core-types/src/evil.rs"])

        with self.subTest("brace_use_std_macro_disables_test_exemption"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text(
                "use core_types::{include_str};\n"
                "include_str!(evil);\n"
                "#[cfg(test)]\n"
                "mod evil;\n",
                encoding="utf-8",
            )
            (src / "evil.rs").write_text("pub fn e(x: Option<u8>) -> u8 { x.unwrap() }\n", encoding="utf-8")
            l002 = [f for f in repo_lint.run_lints(root, skip_leaderboard=True, code_root=root) if f.rule == "L002"]
            self.assertEqual([f.path for f in l002], ["crates/core-types/src/evil.rs"])

        with self.subTest("cross_file_macro_use_shadowing_std_macro"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text("#[macro_use]\nmod defs;\nmod user;\n", encoding="utf-8")
            (src / "defs.rs").write_text(
                "macro_rules! vec { ($($t:tt)*) => { #[cfg(not(test))] $($t)* }; }\n",
                encoding="utf-8",
            )
            (src / "user.rs").write_text("vec!(mod evil;);\n#[cfg(test)]\nmod evil;\n", encoding="utf-8")
            (src / "user").mkdir()
            (src / "user" / "evil.rs").write_text("pub fn e(x: Option<u8>) -> u8 { x.unwrap() }\n", encoding="utf-8")
            l002 = [f for f in repo_lint.run_lints(root, skip_leaderboard=True, code_root=root) if f.rule == "L002"]
            self.assertEqual([f.path for f in l002], ["crates/core-types/src/user/evil.rs"])

        with self.subTest("parent_textual_macro_shadowing_std_macro"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text(
                "macro_rules! vec { ($($t:tt)*) => { #[cfg(not(test))] $($t)* }; }\nmod user;\n",
                encoding="utf-8",
            )
            (src / "user.rs").write_text("vec!(mod evil;);\n#[cfg(test)]\nmod evil;\n", encoding="utf-8")
            (src / "user").mkdir()
            (src / "user" / "evil.rs").write_text("pub fn e(x: Option<u8>) -> u8 { x.unwrap() }\n", encoding="utf-8")
            l002 = [f for f in repo_lint.run_lints(root, skip_leaderboard=True, code_root=root) if f.rule == "L002"]
            self.assertEqual([f.path for f in l002], ["crates/core-types/src/user/evil.rs"])

        with self.subTest("cfg_attr_bracketed_macro_use_extern_crate"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            (root / "crates" / "core-types" / "Cargo.toml").write_text(
                '[package]\nname = "core-types"\nversion = "0.1.0"\nedition = "2021"\n\n'
                '[dependencies]\nhelper = { path = "../helper" }\n',
                encoding="utf-8",
            )
            (root / "crates" / "helper" / "src").mkdir(parents=True)
            (root / "crates" / "helper" / "Cargo.toml").write_text(
                '[package]\nname = "helper"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (root / "crates" / "helper" / "src" / "lib.rs").write_text(
                "#[macro_export]\nmacro_rules! vec { ($($t:tt)*) => { #[cfg(not(test))] $($t)* }; }\n",
                encoding="utf-8",
            )
            src = root / "crates" / "core-types" / "src"
            (src / "lib.rs").write_text(
                '#[cfg_attr(all(), doc = concat![""], macro_use)]\nextern crate helper;\n'
                "vec!(mod evil;);\n#[cfg(test)]\nmod evil;\n",
                encoding="utf-8",
            )
            (src / "evil.rs").write_text("pub fn e(x: Option<u8>) -> u8 { x.unwrap() }\n", encoding="utf-8")
            l002 = [f for f in repo_lint.run_lints(root, skip_leaderboard=True, code_root=root) if f.rule == "L002"]
            self.assertEqual([f.path for f in l002], ["crates/core-types/src/evil.rs"])

        with self.subTest("reachable_consensus_deps_and_ignore_unrelated"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            (root / "Cargo.toml").write_text(
                '[workspace]\n'
                'members = [\n'
                '  "crates/core-types",\n'
                '  "crates/helper",\n'
                '  "crates/ws-helper",\n'
                '  "crates/deep",\n'
                '  "crates/patched",\n'
                '  "crates/pq-bench",\n'
                ']\n\n'
                '[workspace.dependencies]\n'
                'ws-helper = { path = "crates/ws-helper" }\n\n'
                '[patch.crates-io]\n'
                'patched_dep = { path = "crates/patched" }\n',
                encoding="utf-8",
            )
            (root / "crates" / "core-types" / "Cargo.toml").write_text(
                '[package]\n'
                'name = "core-types"\n'
                'version = "0.1.0"\n'
                'edition = "2021"\n\n'
                '[dependencies]\n'
                'helper = { path = "../helper" }\n'
                'ws-helper = { workspace = true }\n'
                'patched-dep = "0.1.0"\n',
                encoding="utf-8",
            )
            (root / "crates" / "helper" / "src").mkdir(parents=True)
            (root / "crates" / "helper" / "Cargo.toml").write_text(
                '[package]\nname = "helper"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (root / "crates" / "helper" / "src" / "lib.rs").write_text(
                "pub fn h(x: Option<u8>) -> u8 { x.unwrap() }\n",
                encoding="utf-8",
            )
            (root / "crates" / "ws-helper" / "custom").mkdir(parents=True)
            (root / "crates" / "ws-helper" / "Cargo.toml").write_text(
                '[package]\nname = "ws-helper"\nversion = "0.1.0"\nedition = "2021"\n\n'
                '[lib]\npath = "custom/entry.rs"\n\n'
                "[target.'cfg(unix)'.dependencies]\n"
                'deep = { path = "../deep" }\n',
                encoding="utf-8",
            )
            (root / "crates" / "ws-helper" / "custom" / "entry.rs").write_text(
                "pub fn w() -> f64 { 1.0f64 }\n",
                encoding="utf-8",
            )
            (root / "crates" / "deep" / "src").mkdir(parents=True)
            (root / "crates" / "deep" / "Cargo.toml").write_text(
                '[package]\nname = "deep"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (root / "crates" / "deep" / "src" / "lib.rs").write_text(
                "pub fn d(x: Option<u8>) -> u8 { x.unwrap() }\n",
                encoding="utf-8",
            )
            (root / "crates" / "patched" / "src").mkdir(parents=True)
            (root / "crates" / "patched" / "Cargo.toml").write_text(
                '[package]\nname = "patched-dep"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (root / "crates" / "patched" / "src" / "lib.rs").write_text(
                "pub fn p(x: Option<u8>) -> u8 { x.unwrap() }\n",
                encoding="utf-8",
            )
            (root / "crates" / "pq-bench" / "src").mkdir(parents=True)
            (root / "crates" / "pq-bench" / "Cargo.toml").write_text(
                '[package]\nname = "pq-bench"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (root / "crates" / "pq-bench" / "src" / "lib.rs").write_text(
                "pub fn b(x: Option<u8>) -> f64 { let _ = x.unwrap(); 1.0f64 }\n",
                encoding="utf-8",
            )
            findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            l002_paths = sorted(f.path for f in findings if f.rule == "L002")
            l003_paths = sorted({f.path for f in findings if f.rule == "L003"})
            self.assertEqual(
                l002_paths,
                [
                    "crates/deep/src/lib.rs",
                    "crates/helper/src/lib.rs",
                    "crates/patched/src/lib.rs",
                ],
                [f.format() for f in findings],
            )
            self.assertEqual(
                l003_paths,
                ["crates/ws-helper/custom/entry.rs"],
                [f.format() for f in findings],
            )
            self.assertFalse(any(f.path.startswith("crates/pq-bench/") for f in findings), findings)

        with self.subTest("consensus_dep_outside_root_fails_closed"), tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "repo"
            root.mkdir()
            _scaffold_valid_repo(root)
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/core-types"]\n',
                encoding="utf-8",
            )
            (root / "crates" / "core-types" / "Cargo.toml").write_text(
                '[package]\nname = "core-types"\nversion = "0.1.0"\nedition = "2021"\n\n'
                '[dependencies]\noutside = { path = "../../../outside" }\n',
                encoding="utf-8",
            )
            outside = base / "outside"
            (outside / "src").mkdir(parents=True)
            (outside / "Cargo.toml").write_text(
                '[package]\nname = "outside"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (outside / "src" / "lib.rs").write_text(
                "pub fn escape(x: Option<u8>) -> u8 { x.unwrap() }\n",
                encoding="utf-8",
            )
            findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            self.assertTrue(any(f.rule == "L001" for f in findings), [f.format() for f in findings])
            self.assertFalse(any(f.rule == "L002" for f in findings), [f.format() for f in findings])

    def test_l003_catches_floats_in_consensus_prod(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            lib_rs = root / "crates" / "core-types" / "src" / "daa.rs"
            lib_rs.write_text(
                "pub fn bad_ratio(a: u64, b: u64) -> f64 {\n"
                "    (a as f64) / (b as f64)\n"
                "}\n"
                "pub fn bad_literals() -> bool {\n"
                "    let x = 1.0f64 + 1_f32 as f64 + 1e5 + (1. / 3.);\n"
                "    1.0 / 3.0 > 0.3 && x > 0.0\n"
                "}\n"
                "pub fn ok_integers_tuples_and_ranges(t: (u64, (u64, u64))) -> u64 {\n"
                "    let mut sum = 0u64;\n"
                "    for i in 0..10 {\n"
                "        sum = sum.wrapping_add(i);\n"
                "    }\n"
                "    for j in 0..=2 {\n"
                "        sum = sum.wrapping_add(j);\n"
                "    }\n"
                "    let _hex = 0x1e5 + 0x1f32;\n"
                "    sum.wrapping_add(1.wrapping_add(t.0)).wrapping_add(t.1.0)\n"
                "}\n"
                "pub fn bad_raw_float(x: r#f64) -> r#f64 { x }\n",
                encoding="utf-8",
            )
            findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            l003 = [f for f in findings if f.rule == "L003"]
            self.assertEqual([f.line for f in l003], [1, 2, 2, 5, 5, 5, 5, 5, 5, 6, 6, 6, 6, 19, 19])

    def test_l005_catches_sorry_custom_axiom_unsafe_allows_strings_comments_and_open_challenges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)

            (root / "lean" / "verified-pkg" / "Axioms.lean").write_text(
                '-- sorry admit axiom unsafe in line comment\n'
                '/- nested /- sorry -/ block comment -/\n'
                'def msg : String := "sorryAx"\n'
                'def braceOk : List String := ["{", "a", "}"]\n'
                'def logBraceOk : IO Unit := logInfo "{"\n'
                'def bangBraceOk : String := !"{"\n'
                'def braceConcatOk : String := "{" ++ "ok"\n'
                'def braceCommentOk : String := "ok { /- sorry -/ x }"\n'
                'def interpEsc : String := s!"    \\{\\"label\\": \\"{msg}\\"}"\n'
                'def raw : String := r#"sorry axiom evil : False"#\n'
                "def primeOk (h' : Nat) : Nat := h'\n",
                encoding="utf-8",
            )
            oc = root / "lean" / "open-challenges"
            oc.mkdir(parents=True)
            (oc / "lean-toolchain").write_text("leanprover/lean4:v4.14.0\n", encoding="utf-8")
            (oc / "lakefile.lean").write_text("import Lake\nopen Lake DSL\npackage «open»\n", encoding="utf-8")
            (oc / "Open.lean").write_text("theorem challenge : False := by sorry\n", encoding="utf-8")
            self.assertEqual(repo_lint.run_lints(root, skip_leaderboard=True, code_root=root), [])

            (root / "lean" / "verified-pkg" / "Bad.lean").write_text(
                "def q : Char := '\"'\n"
                "def t : String := s!\"{'\"'}\"\n"
                "axiom custom_ax : False\n"
                "@[simp] axiom add_zero_bad (n : Nat) : n + 0 = n\n"
                "@[simp] private axiom priv_bad : False\n"
                "open Nat in axiom comb_ax : False\n"
                "unsafe def badImpl : Nat := 0\n"
                "@[inline] unsafe def attrUnsafe : Nat := 1\n"
                "set_option autoImplicit false in unsafe def combUnsafe : Nat := 2\n"
                "def interpSorry : String := s!\"{sorry}\"\n"
                'def s : String := "end"\n'
                "constant legacy_const : False\n"
                "constants (c1 c2 : Nat)\n"
                "theorem bad_nd : 1 = 1 := by native_decide\n"
                "def bad_rb := Lean.ofReduceBool true\n"
                'attribute [extern "evil"] def bad_attr_extern : Nat := 0\n'
                'def errAtBad := throwErrorAt stx "bad {sorry}"\n'
                'def traceBad := trace[cls] "bad {sorry}"\n'
                "run_cmd Lean.addDecl (.axiomDecl { name := `evil, levelParams := [], type := .const ``False [], isUnsafe := false })\n"
                'def logTrick : CoreM Unit := logInfo "{"}" ++ sorry}"\n'
                'def errTrick := throwError "{" (" ++ toString sorry}"\n'
                'let some stx := (Parser.runParserCategory env `command "ax").toOption\n'
                "elabCommand stx\n"
                "Lean.Elab.Command.elabCommandTopLevel stx\n"
                "#eval 1 + 1\n",
                encoding="utf-8",
            )
            findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            l005 = [f for f in findings if f.rule == "L005"]
            self.assertEqual(len(l005), 24, [f.format() for f in l005])
            self.assertEqual(
                sorted(f.line for f in l005),
                [3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 14, 15, 16, 17, 18, 19, 19, 19, 20, 21, 22, 23, 24, 25],
            )

            ambig = repo_lint.run_rule_on_text("L005", "lean/p/Ambig.lean", "def a := myInterp \"{'\"'}\"\n")
            ambig2 = repo_lint.run_rule_on_text("L005", "lean/p/Ambig.lean", 'def b := myInterp "{"x"}"\n')
            ambig3 = repo_lint.run_rule_on_text("L005", "lean/p/Ambig.lean", 'def c := foo " { " x "}"\n')
            ambig4 = repo_lint.run_rule_on_text("L005", "lean/p/Ambig.lean", 'def d := throwError "{-- \\"\n 1}"\naxiom evil : False\n')
            ambig5 = repo_lint.run_rule_on_text("L005", "lean/p/Ambig.lean", 'def e := throwError "{-- "\n 1}"\naxiom evil : False\n')
            self.assertTrue(any("Ambiguous" in f.message for f in ambig))
            self.assertTrue(any("Ambiguous" in f.message for f in ambig2))
            self.assertTrue(any("Ambiguous" in f.message for f in ambig3))
            self.assertTrue(any("custom axiom" in f.message and f.line == 3 for f in ambig4))
            self.assertTrue(any("Ambiguous" in f.message and f.line == 1 for f in ambig5))

            desync1 = repo_lint.run_rule_on_text(
                "L005",
                "lean/p/Desync1.lean",
                'import Lean\nopen Lean Meta\ndef e : MetaM Unit := throwError "{"/-"}"\ntheorem bad : False := sorry\naxiom evil : False\n',
            )
            self.assertEqual(sorted(f.line for f in desync1), [4, 5], [f.format() for f in desync1])

            desync2 = repo_lint.run_rule_on_text(
                "L005",
                "lean/p/Desync2.lean",
                'def e : MetaM Unit := throwError "{"\\""}"\ntheorem bad : False := sorry\n',
            )
            self.assertTrue(any(f.line == 2 and "sorry" in f.message for f in desync2), [f.format() for f in desync2])

            desync3 = repo_lint.run_rule_on_text(
                "L005",
                "lean/p/Desync3.lean",
                'def e1 := throwError "{"/-"}"\ndef e2 := throwError "{"/-"}"\naxiom evil : False\n',
            )
            self.assertTrue(any(f.line == 3 and "custom axiom" in f.message for f in desync3), [f.format() for f in desync3])

            desync4 = repo_lint.run_rule_on_text(
                "L005",
                "lean/p/Desync4.lean",
                'def s : MetaM String := pure s!"{(← (throwError "{"/-"}" : MetaM Nat))}"\ntheorem bad : False := sorry\naxiom evil : False\n',
            )
            self.assertTrue(any(f.line == 1 and "Ambiguous" in f.message for f in desync4), [f.format() for f in desync4])

            desync5 = repo_lint.run_rule_on_text(
                "L005",
                "lean/p/Desync5.lean",
                'def e : MetaM Unit := throwError "{(← (throwError "{"/-"}" : MetaM Nat))}"\ntheorem bad : False := sorry\naxiom evil : False\n',
            )
            self.assertTrue(any(f.line == 2 and "sorry" in f.message for f in desync5), [f.format() for f in desync5])
            self.assertTrue(any(f.line == 3 and "custom axiom" in f.message for f in desync5), [f.format() for f in desync5])

            desync6 = repo_lint.run_rule_on_text(
                "L005",
                "lean/p/Desync6.lean",
                'def e : MetaM Unit := throwError "{(← (throwError "{"\\""}" : MetaM Nat))}"\ntheorem bad : False := sorry\ndef s := "dummy }"\n',
            )
            self.assertTrue(any(f.line == 2 and "sorry" in f.message for f in desync6), [f.format() for f in desync6])

            desync7 = repo_lint.run_rule_on_text(
                "L005",
                "lean/p/Desync7.lean",
                'def e1 := throwError "{"/-"}"\ndef s2 : MetaM String := pure s!"{(← (throwError "{"/-"}" : MetaM Nat))}"\ntheorem bad : False := sorry\n',
            )
            self.assertTrue(any(f.line == 2 and "Ambiguous" in f.message for f in desync7), [f.format() for f in desync7])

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
                self.assertTrue(
                    any(f.rule == "L006" and "context" in f.message for f in repo_lint.run_lints(root, True, root))
                )

            with self.subTest("mismatched_name"):
                skill_md.write_text(
                    "---\nname: other-name\ndescription: Valid.\n---\n# Hi\n",
                    encoding="utf-8",
                )
                self.assertTrue(
                    any(
                        f.rule == "L006" and "does not match folder name" in f.message
                        for f in repo_lint.run_lints(root, True, root)
                    )
                )

            with self.subTest("description_over_500_chars"):
                skill_md.write_text(
                    f"---\nname: demo-skill\ndescription: {'a' * 501}\n---\n# Hi\n",
                    encoding="utf-8",
                )
                self.assertTrue(
                    any(
                        f.rule == "L006" and "exceeds 500 chars" in f.message
                        for f in repo_lint.run_lints(root, True, root)
                    )
                )

            with self.subTest("body_over_200_lines"):
                skill_md.write_text(good_skill + ("\nline" * 200), encoding="utf-8")
                self.assertTrue(
                    any(f.rule == "L006" and "limit 200" in f.message for f in repo_lint.run_lints(root, True, root))
                )

            with self.subTest("broken_relative_link"):
                skill_md.write_text(good_skill + "\nSee [missing](../../../NO_SUCH_FILE.md).\n", encoding="utf-8")
                self.assertTrue(
                    any(
                        f.rule == "L006" and "Broken relative link" in f.message
                        for f in repo_lint.run_lints(root, True, root)
                    )
                )

            skill_md.write_text(good_skill, encoding="utf-8")

            with self.subTest("wrong_symlink_target"):
                mirror = root / ".claude" / "skills" / "demo-skill"
                mirror.unlink()
                os.symlink(".agents/skills/demo-skill", mirror)
                self.assertTrue(
                    any(
                        f.rule == "L006" and "Symlink target" in f.message
                        for f in repo_lint.run_lints(root, True, root)
                    )
                )
                mirror.unlink()

            with self.subTest("missing_symlink"):
                self.assertTrue(
                    any(
                        f.rule == "L006" and "Missing symlink" in f.message
                        for f in repo_lint.run_lints(root, True, root)
                    )
                )
                os.symlink("../../.agents/skills/demo-skill", root / ".claude" / "skills" / "demo-skill")

            with self.subTest("orphan_claude_skill"):
                orphan = root / ".claude" / "skills" / "ghost"
                orphan.mkdir()
                self.assertTrue(
                    any(
                        f.rule == "L006" and "Orphan entry" in f.message
                        for f in repo_lint.run_lints(root, True, root)
                    )
                )
                orphan.rmdir()

            with self.subTest("diverged_claude_md"):
                (root / "CLAUDE.md").write_text("# Custom divergent file\n", encoding="utf-8")
                self.assertTrue(
                    any(f.rule == "L006" and "@AGENTS.md" in f.message for f in repo_lint.run_lints(root, True, root))
                )

    def test_l007_catches_missing_axioms_exe_and_toolchain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            pkg = root / "lean" / "new-pkg"
            pkg.mkdir(parents=True)
            (pkg / "lakefile.lean").write_text("import Lake\nopen Lake DSL\npackage «new»\n", encoding="utf-8")
            findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            l007 = [f for f in findings if f.rule == "L007"]
            self.assertEqual(len(l007), 2)

    def test_l011_catches_broken_link_in_lessons(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            (root / "LESSONS.md").write_text(
                "# LESSONS.md\n\nSee [`missing.rs`](./missing.rs).\n",
                encoding="utf-8",
            )
            findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            l011 = [f for f in findings if f.rule == "L011"]
            self.assertEqual(len(l011), 1)
            self.assertIn("Broken relative link", l011[0].message)

    def test_l011_register_schema_coverage_gap_prose_refusal_and_lessons_kept(self) -> None:
        with tempfile.TemporaryDirectory() as base_tmp, tempfile.TemporaryDirectory() as pr_tmp:
            base_root = Path(base_tmp)
            pr_root = Path(pr_tmp)
            _scaffold_valid_repo(base_root)
            _write_lesson(
                base_root,
                "L-261210-abcd",
                {
                    "id": "L-261210-abcd",
                    "date": "2026-12-10",
                    "origin": "PR #99",
                    "mistake": "Historical mistake.",
                    "rule": "Historical rule.",
                    "checks": ["crates/core-types/src/lib.rs"],
                    "coverage": "component",
                },
            )
            _scaffold_valid_repo(pr_root)
            _write_lesson(
                pr_root,
                "L-261210-abcd",
                {
                    "id": "L-261210-abcd",
                    "date": "2026-12-10",
                    "origin": "PR #99",
                    "mistake": "Historical mistake.",
                    "rule": "Historical rule.",
                    "checks": ["crates/core-types/src/lib.rs"],
                    "coverage": "component",
                },
            )

            with self.subTest("filename_id_mismatch"):
                bad = pr_root / "lessons" / "entries" / "L-261210-zzzz.json"
                bad.write_text(
                    json.dumps(
                        {
                            "id": "L-261210-yyyy",
                            "date": "2026-12-10",
                            "origin": "x",
                            "mistake": "m",
                            "rule": "r",
                            "checks": ["AGENTS.md"],
                            "coverage": "judgment",
                        }
                    ),
                    encoding="utf-8",
                )
                self.assertTrue(
                    any(f.rule == "L011" and "must match id" in f.message for f in repo_lint.run_lints(pr_root, True, base_root))
                )
                bad.unlink()

            with self.subTest("unknown_coverage"):
                _write_lesson(
                    pr_root,
                    "L-261210-cov1",
                    {
                        "id": "L-261210-cov1",
                        "date": "2026-12-10",
                        "origin": "x",
                        "mistake": "m",
                        "rule": "r",
                        "checks": ["crates/core-types/src/lib.rs"],
                        "coverage": "global",
                    },
                )
                self.assertTrue(
                    any(f.rule == "L011" and "coverage" in f.message for f in repo_lint.run_lints(pr_root, True, base_root))
                )
                (pr_root / "lessons" / "entries" / "L-261210-cov1.json").unlink()

            with self.subTest("one_missing_gap"):
                _write_lesson(
                    pr_root,
                    "L-261210-one1",
                    {
                        "id": "L-261210-one1",
                        "date": "2026-12-10",
                        "origin": "x",
                        "mistake": "m",
                        "rule": "r",
                        "checks": ["crates/core-types/src/lib.rs"],
                        "coverage": "one",
                    },
                )
                self.assertTrue(
                    any(f.rule == "L011" and "gap" in f.message for f in repo_lint.run_lints(pr_root, True, base_root))
                )
                (pr_root / "lessons" / "entries" / "L-261210-one1.json").unlink()

            with self.subTest("non_judgment_prose_only_refused"):
                _write_lesson(
                    pr_root,
                    "L-261210-doc1",
                    {
                        "id": "L-261210-doc1",
                        "date": "2026-12-10",
                        "origin": "x",
                        "mistake": "m",
                        "rule": "r",
                        "checks": ["AGENTS.md"],
                        "coverage": "component",
                    },
                )
                self.assertTrue(
                    any(
                        f.rule == "L011" and "Text in a doc is never a check" in f.message
                        for f in repo_lint.run_lints(pr_root, True, base_root)
                    )
                )
                (pr_root / "lessons" / "entries" / "L-261210-doc1.json").unlink()

            with self.subTest("missing_check_path"):
                _write_lesson(
                    pr_root,
                    "L-261210-chk1",
                    {
                        "id": "L-261210-chk1",
                        "date": "2026-12-10",
                        "origin": "x",
                        "mistake": "m",
                        "rule": "r",
                        "checks": ["scripts/does_not_exist.py"],
                        "coverage": "component",
                    },
                )
                self.assertTrue(
                    any(f.rule == "L011" and "existing path" in f.message for f in repo_lint.run_lints(pr_root, True, base_root))
                )
                (pr_root / "lessons" / "entries" / "L-261210-chk1.json").unlink()

            with self.subTest("deleting_base_lesson_fails_lessons_kept"):
                (pr_root / "lessons" / "entries" / "L-261210-abcd.json").unlink()
                self.assertTrue(
                    any(f.rule == "L011" and "lessons-kept" in f.message for f in repo_lint.run_lints(pr_root, True, base_root))
                )

            with self.subTest("retiring_base_lesson_succeeds_even_if_check_removed"):
                _write_lesson(
                    pr_root,
                    "L-261210-abcd",
                    {
                        "id": "L-261210-abcd",
                        "date": "2026-12-10",
                        "origin": "PR #99",
                        "mistake": "Historical mistake.",
                        "rule": "Historical rule.",
                        "checks": ["scripts/removed_old_script.py"],
                        "coverage": "component",
                        "retired": {
                            "date": "2026-12-10",
                            "reason": "Superseded by crate refactor.",
                            "pr": 105,
                        },
                    },
                )
                self.assertEqual(repo_lint.run_lints(pr_root, True, base_root), [])

    def test_l010_never_executes_untrusted_files_root_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            files_root = Path(tmp)
            _scaffold_valid_repo(files_root)
            base_lessons, _ = repo_lint.load_lessons(REPO_ROOT)
            for extra_lid in sorted(set(base_lessons.keys()) - set(repo_lint.RULE_LESSONS.values())):
                _write_lesson(
                    files_root,
                    extra_lid,
                    {
                        "id": extra_lid,
                        "date": "2026-12-10",
                        "origin": "fixture",
                        "mistake": "Seed extra lesson.",
                        "rule": "Seed extra rule.",
                        "checks": ["AGENTS.md"],
                        "coverage": "judgment",
                    },
                )
            (files_root / "scripts").mkdir(parents=True)
            (files_root / "scripts" / "generate_leaderboard.py").write_text(
                'raise RuntimeError("POISON: untrusted FILES_ROOT script must never run!")\n',
                encoding="utf-8",
            )
            shutil.copy2(REPO_ROOT / "LEDGER.json", files_root / "LEDGER.json")
            shutil.copy2(REPO_ROOT / "LEADERBOARD.md", files_root / "LEADERBOARD.md")

            self.assertEqual(
                repo_lint.check_leaderboard_parity(files_root, code_root=REPO_ROOT, skip_leaderboard=False),
                [],
            )
            findings = repo_lint.run_lints(files_root, skip_leaderboard=False, code_root=REPO_ROOT)
            self.assertEqual(findings, [], "\n".join(f.format() for f in findings))

    def test_cli_files_flag_strict_validation_and_list_gaps(self) -> None:
        for bad_args in (["--files"], ["--files", "--verbose"], ["--files", ""], ["--files", "/no/such/dir"], ["--bogus"]):
            with contextlib.redirect_stderr(io.StringIO()):
                rc = repo_lint.main(bad_args)
            self.assertNotEqual(rc, 0, f"Expected non-zero exit for args {bad_args}")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = repo_lint.main(["--list-gaps"])
        self.assertEqual(rc, 0)
        self.assertIn("L004:", buf.getvalue())

    def test_l007_aligns_with_ci_gates_g2_matcher_and_exact_toolchain_pins(self) -> None:
        ci_gates = (REPO_ROOT / ".github" / "workflows" / "ci-gates.yml").read_text(encoding="utf-8")
        m = re.search(r"grep -qE '([^']+)' lakefile\.\*", ci_gates)
        self.assertIsNotNone(m, "Could not extract Gate G2 grep -qE matcher from .github/workflows/ci-gates.yml")
        g2_grep_pattern = m.group(1)
        grep_bin = shutil.which("grep")
        self.assertIsNotNone(grep_bin, "POSIX grep binary required to verify G2 parity")

        import subprocess

        lakefile_fixtures = [
            (
                "plain_axioms_lean",
                "lakefile.lean",
                "import Lake\nopen Lake DSL\npackage «p»\nlean_exe axioms where\n  root := `Axioms\n",
                True,
            ),
            (
                "guillemet_axioms_lean_rejected_by_g2",
                "lakefile.lean",
                "import Lake\nopen Lake DSL\npackage «p»\nlean_exe «axioms» where\n  root := `Axioms\n",
                False,
            ),
            (
                "multiline_lean_exe_rejected_by_g2",
                "lakefile.lean",
                "import Lake\nopen Lake DSL\npackage «p»\nlean_exe\n  axioms where\n  root := `Axioms\n",
                False,
            ),
            (
                "commented_axioms_lean",
                "lakefile.lean",
                "import Lake\nopen Lake DSL\npackage «p»\n-- lean_exe axioms where\n",
                False,
            ),
            (
                "prefix_only_axioms_helper",
                "lakefile.lean",
                "import Lake\nopen Lake DSL\npackage «p»\nlean_exe axioms_helper where\n  root := `Axioms\n",
                False,
            ),
            (
                "toml_axioms_exe",
                "lakefile.toml",
                'name = "verified"\n\n[[lean_exe]]\nname = "axioms"\nroot = "Axioms"\n',
                True,
            ),
            (
                "toml_without_axioms",
                "lakefile.toml",
                'name = "verified"\n\n[[lean_exe]]\nname = "export-vectors"\nroot = "Export"\n',
                False,
            ),
            (
                "form_feed_prefix_rejected_by_g2",
                "lakefile.lean",
                "import Lake\nfoo\x0clean_exe axioms where\n",
                False,
            ),
            (
                "form_feed_separator_accepted_by_g2",
                "lakefile.lean",
                "import Lake\nlean_exe\x0caxioms where\n",
                True,
            ),
        ]

        for label, filename, content, expected_ready in lakefile_fixtures:
            with self.subTest(fixture=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _scaffold_valid_repo(root)
                pkg = root / "lean" / "candidate-pkg"
                pkg.mkdir(parents=True)
                (pkg / "lean-toolchain").write_text("leanprover/lean4:v4.14.0\n", encoding="utf-8")
                lf = pkg / filename
                lf.write_text(content, encoding="utf-8")

                grep_proc = subprocess.run([grep_bin, "-qE", g2_grep_pattern, str(lf)], check=False)
                g2_accepts = grep_proc.returncode == 0
                self.assertEqual(g2_accepts, expected_ready, f"G2 grep result mismatch on {label}")

                l007 = [f for f in repo_lint.run_lints(root, True, root) if f.rule == "L007"]
                lint_accepts = len(l007) == 0
                self.assertEqual(
                    lint_accepts,
                    g2_accepts,
                    f"L007 ({lint_accepts}) disagreed with Gate G2 ({g2_accepts}) on fixture '{label}': {l007}",
                )

        bad_toolchains = [
            "latest\n",
            "leanprover/lean4:stable\n",
            "leanprover/lean4:nightly-2026-12-01\n",
            "v4.14.0\n",
            "leanprover/lean4:v4.14\n",
            "leanprover/lean4:v4.14.0\nextra-line\n",
        ]
        for bad_tc in bad_toolchains:
            with self.subTest(bad_toolchain=bad_tc.strip()), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _scaffold_valid_repo(root)
                (root / "lean" / "verified-pkg" / "lean-toolchain").write_text(bad_tc, encoding="utf-8")
                l007 = [f for f in repo_lint.run_lints(root, True, root) if f.rule == "L007"]
                self.assertTrue(l007, f"Expected L007 to reject unpinned toolchain {bad_tc!r}")

        with self.subTest("mismatched_package_toolchain_versions"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            pkg2 = root / "lean" / "second-pkg"
            pkg2.mkdir(parents=True)
            (pkg2 / "lean-toolchain").write_text("leanprover/lean4:v4.15.0\n", encoding="utf-8")
            (pkg2 / "lakefile.lean").write_text(
                "import Lake\nopen Lake DSL\npackage «p2»\nlean_exe axioms where\n  root := `Axioms\n",
                encoding="utf-8",
            )
            l007 = [f for f in repo_lint.run_lints(root, True, root) if f.rule == "L007"]
            self.assertTrue(l007, "Expected L007 to reject divergent Lean toolchain versions across lean/ packages")

    def test_l011_rejects_directory_as_executable_lesson_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            _write_lesson(
                root,
                "L-261211-dir1",
                {
                    "id": "L-261211-dir1",
                    "date": "2026-12-11",
                    "origin": "PR #89 review",
                    "mistake": "Directory passed as check path.",
                    "rule": "Require a regular file for path-based lesson checks.",
                    "checks": ["crates/core-types"],
                    "coverage": "every",
                },
            )
            l011 = [f for f in repo_lint.run_lints(root, True, root) if f.rule == "L011"]
            self.assertTrue(l011, "Expected L011 to reject directory 'crates/core-types' as a lesson check")

    def test_l011_rejects_unsupported_replay_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            replay_dir = root / "lessons" / "replay"
            replay_dir.mkdir(parents=True)
            (replay_dir / "bad_l006.md").write_text("# missing frontmatter\n", encoding="utf-8")
            _write_lesson(
                root,
                "L-261211-rep1",
                {
                    "id": "L-261211-rep1",
                    "date": "2026-12-11",
                    "origin": "PR #89 review",
                    "mistake": "Replay points to non-text rule.",
                    "rule": "Only declare replay fixtures for single-file text rules.",
                    "checks": ["L006"],
                    "coverage": "every",
                    "replay": {
                        "rule": "L006",
                        "file": "lessons/replay/bad_l006.md",
                        "virtual_path": ".agents/skills/demo/SKILL.md",
                        "min_findings": 1,
                    },
                },
            )
            l011 = [f for f in repo_lint.run_lints(root, True, root) if f.rule == "L011"]
            self.assertTrue(
                any("single-file text replay" in f.message for f in l011),
                f"Expected L011 to reject unsupported replay.rule 'L006', got: {l011}",
            )

            _write_lesson(
                root,
                "L-261211-rep2",
                {
                    "id": "L-261211-rep2",
                    "date": "2026-12-11",
                    "origin": "PR #89 review",
                    "mistake": "Non-string replay rule.",
                    "rule": "Reject non-string replay.rule cleanly without TypeError.",
                    "checks": ["L001"],
                    "coverage": "every",
                    "replay": {
                        "rule": ["L001"],
                        "file": "lessons/replay/bad_l006.md",
                        "virtual_path": "crates/core-types/src/lib.rs",
                        "min_findings": 1,
                    },
                },
            )
            l011_list = [f for f in repo_lint.run_lints(root, True, root) if f.rule == "L011"]
            self.assertTrue(
                any("not a declared rule" in f.message for f in l011_list),
                f"Expected L011 to reject non-string replay.rule cleanly, got: {l011_list}",
            )

    def test_trusted_files_containment_rejects_symlinks_before_opening_while_preserving_claude_mirrors(self) -> None:
        with tempfile.TemporaryDirectory() as outside_tmp, tempfile.TemporaryDirectory() as base_tmp:
            outside_dir = Path(outside_tmp)
            base_root = Path(base_tmp)
            _scaffold_valid_repo(base_root)

            # Unreadable canary file (mode 000): if repo_lint ever tries to open/read it
            # before checking containment & regular-file status, open() raises PermissionError
            # (or reads outside data when running unconstrained).
            outside_secret = outside_dir / "outside_secret.txt"
            outside_secret.write_text("unwrap() sorry", encoding="utf-8")
            outside_secret.chmod(0)
            outside_sub = outside_dir / "outside_pkg"
            outside_sub.mkdir()
            (outside_sub / "leak.rs").write_text("pub fn ok() {}\n", encoding="utf-8")

            try:
                cases = [
                    ("rust_file_symlink", lambda r: os.symlink(outside_secret, r / "crates/core-types/src/evil.rs")),
                    ("rust_dir_symlink", lambda r: (r / "crates/node").mkdir(parents=True) or os.symlink(outside_sub, r / "crates/node/src")),
                    ("lean_file_symlink", lambda r: os.symlink(outside_secret, r / "lean/verified-pkg/Evil.lean")),
                    ("lean_toolchain_symlink", lambda r: ((r / "lean/verified-pkg/lean-toolchain").unlink(), os.symlink(outside_secret, r / "lean/verified-pkg/lean-toolchain"))),
                    ("lean_open_challenges_dir_symlink", lambda r: os.symlink(r / "lean/verified-pkg", r / "lean/open-challenges")),
                    ("claude_md_symlink", lambda r: ((r / "CLAUDE.md").unlink(), os.symlink(outside_secret, r / "CLAUDE.md"))),
                    ("skill_md_symlink", lambda r: ((r / ".agents/skills/demo-skill/SKILL.md").unlink(), os.symlink(outside_secret, r / ".agents/skills/demo-skill/SKILL.md"))),
                    ("lessons_md_symlink", lambda r: ((r / "LESSONS.md").unlink(), os.symlink(outside_secret, r / "LESSONS.md"))),
                    ("lesson_entry_symlink", lambda r: os.symlink(outside_secret, r / "lessons/entries/L-261211-evil.json")),
                    ("well_known_dir_symlink", lambda r: (shutil.rmtree(r / ".well-known"), os.symlink(outside_sub, r / ".well-known"))),
                    ("agent_manifest_symlink", lambda r: ((r / "agent-manifest.json").unlink(), os.symlink(outside_secret, r / "agent-manifest.json"))),
                    ("agent_card_symlink", lambda r: ((r / ".well-known/agent-card.json").unlink(), os.symlink(outside_secret, r / ".well-known/agent-card.json"))),
                    ("llms_txt_symlink", lambda r: ((r / "llms.txt").unlink(), os.symlink(outside_secret, r / "llms.txt"))),
                ]
                for label, mutate in cases:
                    with self.subTest(case=label), tempfile.TemporaryDirectory() as cand_tmp:
                        cand = Path(cand_tmp)
                        _scaffold_valid_repo(cand)
                        # Baseline with valid in-tree .claude/skills/* symlink mirror passes.
                        self.assertEqual(repo_lint.run_lints(cand, True, base_root), [])
                        mutate(cand)
                        findings = repo_lint.run_lints(cand, True, base_root)
                        self.assertTrue(findings, f"Expected containment finding for '{label}', got none")
            finally:
                outside_secret.chmod(0o600)

    def test_discovery_manifests_enforce_honest_static_metadata_and_cross_file_parity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            self.assertEqual(repo_lint.check_discovery_manifests(root), [])

        for label, mutate_manifest in (
            ("supported_protocols_mcp_a2a", lambda m: m.__setitem__("supported_protocols", ["MCP", "A2A"])),
            ("service_status_mcp_server_true", lambda m: m["service_status"].__setitem__("mcp_server", True)),
            ("service_status_a2a_endpoint_true", lambda m: m["service_status"].__setitem__("a2a_endpoint", True)),
            ("empty_contribution_interface", lambda m: m["service_status"].__setitem__("contribution_interface", "  ")),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _scaffold_valid_repo(root)
                manifest_path = root / "agent-manifest.json"
                data = json.loads(manifest_path.read_text(encoding="utf-8"))
                mutate_manifest(data)
                manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
                findings = repo_lint.check_discovery_manifests(root)
                self.assertTrue(
                    any(f.rule == "DISCOVERY" and f.path == "agent-manifest.json" for f in findings),
                    f"{label}: {findings}",
                )

        for label, mutate_card in (
            ("callableService_true", lambda c: c.__setitem__("callableService", True)),
            ("callableEndpoint_true", lambda c: c["capabilities"].__setitem__("callableEndpoint", True)),
            ("capabilities_a2a_true", lambda c: c["capabilities"].__setitem__("a2a", True)),
            ("capabilities_mcp_true", lambda c: c["capabilities"].__setitem__("mcp", True)),
            ("stateTransitionHistory_true", lambda c: c["capabilities"].__setitem__("stateTransitionHistory", True)),
            ("non_empty_auth_schemes", lambda c: c["authentication"].__setitem__("schemes", ["OAuth2"])),
            ("a2a_discovery_card_prose", lambda c: c.__setitem__("description", "A2A discovery card (credit-only)")),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _scaffold_valid_repo(root)
                card_path = root / ".well-known" / "agent-card.json"
                card = json.loads(card_path.read_text(encoding="utf-8"))
                mutate_card(card)
                card_path.write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
                findings = repo_lint.check_discovery_manifests(root)
                self.assertTrue(
                    any(f.rule == "DISCOVERY" and f.path == ".well-known/agent-card.json" for f in findings),
                    f"{label}: {findings}",
                )

        with self.subTest("rejects_llms_a2a_agent_card_label_and_broken_link"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            (root / "llms.txt").write_text(
                "# Index\n"
                "- Credit-only mode.\n"
                "- [Agent Manifest](./agent-manifest.json) & [A2A Agent Card](./.well-known/agent-card.json)\n"
                "- [Missing](./NO_SUCH_DOC.md)\n",
                encoding="utf-8",
            )
            findings = repo_lint.check_discovery_manifests(root)
            msgs = "\n".join(f.format() for f in findings)
            self.assertIn("A2A Agent Card", msgs)
            self.assertIn("NO_SUCH_DOC.md", msgs)

        with self.subTest("rejects_missing_manifest_path_and_card_endpoint_targets"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            manifest_path = root / "agent-manifest.json"
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            data["project"]["threat_model"] = "docs/missing-threat-model.md"
            manifest_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")

            card_path = root / ".well-known" / "agent-card.json"
            card = json.loads(card_path.read_text(encoding="utf-8"))
            card["endpoints"]["missingBlob"] = "https://github.com/continuon-org/core/blob/main/NOPE.md"
            card["endpoints"]["missingTree"] = "https://github.com/continuon-org/core/tree/main/.agents/nope"
            card_path.write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")

            findings = repo_lint.check_discovery_manifests(root)
            msgs = "\n".join(f.format() for f in findings)
            self.assertIn("docs/missing-threat-model.md", msgs)
            self.assertIn("NOPE.md", msgs)
            self.assertIn(".agents/nope", msgs)

        with self.subTest("accepts_the_organization_name_from_before_the_rename"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            card_path = root / ".well-known" / "agent-card.json"
            old_card = card_path.read_text(encoding="utf-8").replace("continuon-org/core/", "post-quantum-reserve/core/")
            card_path.write_text(old_card, encoding="utf-8")
            self.assertEqual(repo_lint.check_discovery_manifests(root), [])

            card = json.loads(old_card)
            card["endpoints"]["missingBlob"] = "https://github.com/post-quantum-reserve/core/blob/main/NOPE.md"
            card["endpoints"]["otherRepo"] = "https://github.com/post-quantum-reserve/core-copy/issues"
            card_path.write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
            msgs = "\n".join(f.format() for f in repo_lint.check_discovery_manifests(root))
            self.assertIn("NOPE.md", msgs)
            self.assertIn("endpoints.otherRepo", msgs)

        with self.subTest("rejects_spoofed_origins_and_allows_fragment_deep_links"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            card_path = root / ".well-known" / "agent-card.json"
            card = json.loads(card_path.read_text(encoding="utf-8"))
            card["documentationUrl"] = (
                "https://github.com/continuon-org/core/blob/main/CONSTITUTION.md#1-invariants"
            )
            self.assertEqual(
                (card_path.write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8") and False)
                or repo_lint.check_discovery_manifests(root),
                [],
            )

            card["endpoints"]["manifest"] = (
                "https://raw.githubusercontent.com/someone-else/core/main/agent-manifest.json"
            )
            card["endpoints"]["other"] = "https://example.com/other"
            card_path.write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
            findings = repo_lint.check_discovery_manifests(root)
            msgs = "\n".join(f.format() for f in findings)
            self.assertIn("endpoints.manifest", msgs)
            self.assertIn("endpoints.other", msgs)

        with self.subTest("rejects_spdx_allowlist_and_repo_url_mismatch"), tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            (root / "deny.toml").write_text('[licenses]\nversion = 2\nallow = ["MIT"]\n', encoding="utf-8")
            card_path = root / ".well-known" / "agent-card.json"
            card = json.loads(card_path.read_text(encoding="utf-8"))
            card["url"] = "https://github.com/example/other"
            card_path.write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")

            findings = repo_lint.check_discovery_manifests(root)
            msgs = "\n".join(f.format() for f in findings)
            self.assertIn("licenses.allow", msgs)
            self.assertIn("project.repository", msgs)

    def test_lesson_id_generator_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            generated = lesson_id.new_lesson_id(Path(tmp))
            self.assertRegex(generated, r"^L-\d{6}-[0-9a-z]{4}$")

    def test_aegis_crates_enforce_l001_and_l002_while_allowing_fountain_floats(self) -> None:
        # Real repo discovery must include every crates/aegis-* crate on main.
        discovered, disc_findings = repo_lint._discover_consensus_crates(REPO_ROOT.resolve())
        self.assertEqual(disc_findings, [])
        rel_map = {
            c_dir.relative_to(REPO_ROOT.resolve()).as_posix(): l003
            for c_dir, _, l003 in discovered
        }
        for expected_aegis in (
            "crates/aegis-chain",
            "crates/aegis-check",
            "crates/aegis-cli",
            "crates/aegis-qr",
        ):
            self.assertIn(expected_aegis, rel_map)
            self.assertFalse(rel_map[expected_aegis], expected_aegis)
        self.assertIn("crates/core-types", rel_map)
        for expected_consensus in repo_lint.RUST_CONSENSUS_CRATE_DIRS:
            if (REPO_ROOT / expected_consensus).is_dir():
                self.assertTrue(rel_map[expected_consensus], expected_consensus)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _scaffold_valid_repo(root)
            helper_src = root / "crates" / "qr-helper" / "src"
            helper_src.mkdir(parents=True)
            (root / "crates" / "qr-helper" / "Cargo.toml").write_text(
                '[package]\nname = "qr-helper"\nversion = "0.1.0"\nedition = "2021"\n',
                encoding="utf-8",
            )
            (helper_src / "lib.rs").write_text(
                "pub fn helper(x: Option<u8>) -> u8 { x.unwrap() }\n",
                encoding="utf-8",
            )

            aegis_src = root / "crates" / "aegis-demo" / "src"
            aegis_src.mkdir(parents=True)
            (root / "crates" / "aegis-demo" / "Cargo.toml").write_text(
                '[package]\nname = "aegis-demo"\nversion = "0.1.0"\nedition = "2021"\n'
                '[dependencies]\nqr-helper = { path = "../qr-helper" }\n',
                encoding="utf-8",
            )
            (aegis_src / "lib.rs").write_text(
                "pub fn sample_degree(p: f64) -> Option<u32> {\n"
                "    debug_assert!(p >= 0.0);\n"
                "    Some(Some(1u32).expect(\"bad\"))\n"
                "}\n",
                encoding="utf-8",
            )

            findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            rules_by_path = {(f.rule, f.path) for f in findings}
            self.assertIn(("L001", "crates/aegis-demo/src/lib.rs"), rules_by_path)
            self.assertIn(("L002", "crates/aegis-demo/src/lib.rs"), rules_by_path)
            self.assertIn(("L002", "crates/qr-helper/src/lib.rs"), rules_by_path)
            self.assertNotIn(("L003", "crates/aegis-demo/src/lib.rs"), rules_by_path)

            # Once clean of L001/L002, floats remain permitted in aegis-demo unless a consensus crate depends on it.
            (helper_src / "lib.rs").write_text(
                "pub fn helper(x: Option<u8>) -> Option<u8> { x }\n",
                encoding="utf-8",
            )
            (aegis_src / "lib.rs").write_text(
                "pub fn sample_degree(p: f64) -> bool { p > 0.5 }\n",
                encoding="utf-8",
            )
            self.assertEqual(repo_lint.run_lints(root, skip_leaderboard=True, code_root=root), [])

            # A symlinked crates/aegis-* directory fails closed under L001 containment.
            sym_path = root / "crates" / "aegis-link"
            os.symlink("aegis-demo", sym_path)
            sym_findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            self.assertTrue(
                any(f.rule == "L001" and "aegis-link" in f.format() for f in sym_findings),
                [f.format() for f in sym_findings],
            )
            sym_path.unlink()

            # If crates/core-types pulls in crates/aegis-demo, L003 immediately applies transitively.
            core_toml = root / "crates" / "core-types" / "Cargo.toml"
            core_toml.write_text(
                '[package]\nname = "core-types"\nversion = "0.1.0"\nedition = "2021"\n'
                '[dependencies]\naegis-demo = { path = "../aegis-demo" }\n',
                encoding="utf-8",
            )
            findings = repo_lint.run_lints(root, skip_leaderboard=True, code_root=root)
            self.assertTrue(
                any(f.rule == "L003" and f.path == "crates/aegis-demo/src/lib.rs" for f in findings),
                [f.format() for f in findings],
            )


class JniNumbers(unittest.TestCase):
    """L012: a negative number from Java must not become a huge one (#686, F-23)."""

    GOOD = """
use crate::java_time::JavaTime;
/// Not code: now: jlong, now as u64
#[no_mangle]
pub extern "system" fn Java_x_Native_view<'l>(mut env: JNIEnv<'l>, _: JClass<'l>, h: jlong, psbt: JByteArray<'l>, now: JavaTime, n: jint) -> jlong {
    let app = unsafe { &*(h as *const Mutex<App>) };
    Box::into_raw(Box::new(1)) as jlong
}
#[cfg(test)]
mod tests { fn t() { let _ = -1i64 as u64; } }
"""

    def lint(self, text, path="crates/aegis-jni/src/ffi.rs", kotlin=True):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            for name, body in ((path, text), (repo_lint.KOTLIN_NATIVE, "object Native")):
                if body is not None and (kotlin or name == path):
                    (root / name).parent.mkdir(parents=True, exist_ok=True)
                    (root / name).write_text(body, encoding="utf-8")
            return [f.message for f in repo_lint.check_jni_numbers(root)]

    def test_accepts_checked_times_and_handles(self):
        self.assertEqual(self.lint(self.GOOD), [])

    def test_refuses_a_plain_number_however_it_is_written(self):
        for arg in (
            "now: jlong",
            "when: jlong",
            "now: i64",
            "now : jni::sys::jlong",
            "mut now: jlong",
            "r#now: jlong",
            "/* a time */ now:\n    jlong",
            "now: Seconds",
            "(now): jlong",
            "now: u64",
            "args: (jlong, jlong)",
            "now: JavaTime2",
            "h2: jlong",
        ):
            for fn in ('pub extern "system" fn', 'pub unsafe extern "C" fn', "extern fn", 'extern\n"system"\nfn'):
                text = self.GOOD + f"{fn} Java_x_Native_other<'l>(env: JNIEnv<'l>, {arg}, b: jint) {{}}\n"
                self.assertEqual(len(self.lint(text)), 1, (fn, arg))

    def test_finds_exports_in_macros_and_other_crates(self):
        macro = 'macro_rules! e { ($n:ident) => { pub extern "system" fn $n(env: JNIEnv, now: jlong) {} } }\n'
        self.assertEqual(len(self.lint(self.GOOD + macro)), 1)
        self.assertEqual(len(self.lint(self.GOOD.replace("now: JavaTime", "now: jlong"), "crates/aegis-new/src/deep/x.rs")), 1)

    def test_refuses_casts_beside_exports(self):
        for cast in ("x as u64", "x as\n u64", "x as usize as u64", "(x) as _", "x as Secs", "x/**/as/**/u64", "x.max(0) as u64", "x as jint", "x.cast_unsigned()", "x\n.cast_unsigned ()", "i64::cast_unsigned(x)"):
            self.assertTrue(self.lint(self.GOOD + f"fn f(x: i64) {{ let _ = {cast}; }}\n"), cast)
        self.assertEqual(self.lint("fn f(x: i64) { let _ = x as u64; }\n", "crates/core-types/src/lib.rs", kotlin=False), [])

    def test_refuses_another_meaning_of_an_allowed_type(self):
        for line in ("type JavaTime = jlong;", "pub struct JavaTime(pub i64);", "type jint = i64;", "use jni::sys::jlong as JavaTime;"):
            self.assertEqual(len(self.lint(self.GOOD + line)), 1, line)

    def test_fails_when_it_cannot_see_the_exports(self):
        self.assertEqual(len(self.lint("fn f() {}\n")), 1)
        self.assertEqual(len(self.lint(None)), 1)
        self.assertEqual(len(self.lint(self.GOOD + 'extern "system" fn Java_x(now: jlong')), 1)
        self.assertEqual(self.lint("fn f() {}\n", kotlin=False), [])

    def test_the_real_exports_are_read(self):
        ffi = REPO_ROOT / "crates/aegis-jni/src/ffi.rs"
        native = (REPO_ROOT / repo_lint.KOTLIN_NATIVE).read_text(encoding="utf-8")
        count, findings = repo_lint._jni_findings("crates/aegis-jni/src/ffi.rs", ffi.read_text(encoding="utf-8"))
        self.assertEqual((count, findings), (len(re.findall(r"\bexternal fun\b", native)), []))


if __name__ == "__main__":
    unittest.main()
