---
name: lessons-to-lints
description: Use after recurring PR review findings, merged bug fixes, or CI failures to convert mistake classes into deterministic types, automated lints in scripts/repo_lint.py, conflict-free lessons/entries/<id>.json records, replay fixtures, and regression tests.
license: MIT OR Apache-2.0
metadata:
  repository: post-quantum-reserve/core
  version: "1.0"
---

# Lessons to Lints (Encode Failures in Structure)

**Text in a doc is never a check.** Every recurring mistake is eliminated structurally rather than turned into prompt prose.

## Inverse Pyramid of Enforcement

1. **Architecture & Types:** Make invalid states unrepresentable (`from_canonical`, single-source `LEDGER.json` -> `LEADERBOARD.md`, per-file `lessons/entries/`).
2. **Automated Lint / CI Gate:** Fail fast in [`scripts/repo_lint.py`](../../../scripts/repo_lint.py) or CI gates (`G0`–`G3`) with actionable diagnostics naming the fix.
3. **Regression & Property Tests:** Deterministic Rust (`--release`), Lean (`lake exe axioms`), or Python (`unittest`) checks.
4. **Skills & Docs (Last Resort):** Only for judgment calls (`coverage: "judgment"`) automation cannot check.

## Workflow

1. **Mine Real Failures Only:** Extract recurring mistake classes from merged PRs, review findings, [`ARCHITECTURE.md`](../../../ARCHITECTURE.md) §7, or CI breaks. Do not invent speculative rules.
2. **Pick Highest Enforcement & Coverage (`LESSONS.md`):**
   - Prefer types/refactoring or a lint rule in [`scripts/repo_lint.py`](../../../scripts/repo_lint.py) registered in `RULE_LESSONS`.
   - Set `coverage` strictly: `"every"` (repo-wide), `"component"` (one tool/crate), `"one"` (partial — MUST include `"gap"` explaining the repo-wide check), or `"judgment"`.
3. **Freeze a Replay & Prove It Fires:**
   - Capture the offending pre-fix snippet (`<= 50 KiB`) in `lessons/replay/` and add a `replay` block plus bad/good tests in [`scripts/test_repo_lint.py`](../../../scripts/test_repo_lint.py).
   - Run `python3 -m unittest discover -s scripts -p 'test_*.py' -v` and `python3 scripts/repo_lint.py --verbose`.
4. **Add Conflict-Free Lesson Entry (Append-Only):**
   - Mint a dated ID with `python3 scripts/lesson_id.py` (see [`lesson_id.py`](../../../scripts/lesson_id.py)) and write `lessons/entries/<id>.json` per [`LESSONS.md`](../../../LESSONS.md).
   - Never delete an old lesson file (`lessons-kept`); retire superseded entries with `"retired": {"date", "reason", "pr"}`.
5. **Prune Superseded Prose:** Delete redundant prose rules once deterministic code, lints, or tests enforce them.
