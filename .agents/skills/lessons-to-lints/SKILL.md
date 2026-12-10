---
name: lessons-to-lints
description: Use after recurring PR review findings, merged bug fixes, or CI failures to convert mistake classes into deterministic types, automated lints in scripts/repo_lint.py, regression tests, and concise entries in LESSONS.md while pruning superseded prose.
license: MIT OR Apache-2.0
metadata:
  repository: post-quantum-reserve/core
  version: "1.0"
---

# Lessons to Lints (Encode Failures in Structure)

Every repeated mistake should be eliminated mechanically rather than turned into longer prompt prose.

## Inverse Pyramid of Enforcement

Apply the highest layer that prevents the failure class:
1. **Architecture & Types:** Make invalid states unrepresentable (e.g., `from_canonical` decoders, single source of truth like `LEDGER.json` -> `LEADERBOARD.md`, no duplicate instruction files).
2. **Automated Lint / CI Gate:** Fail fast in [`scripts/repo_lint.py`](../../../scripts/repo_lint.py) or CI gates (`G0`–`G3`) with diagnostics that name the exact replacement.
3. **Regression & Property Tests:** Deterministic Rust (`cargo test --release`), Lean (`lake exe axioms`), or Python (`unittest`) checks.
4. **Skills & Docs (Last Resort):** Concise guidance only for judgment calls that deterministic checks cannot express.

## Workflow

1. **Mine Real Failures Only:** Extract recurring mistake classes from merged PRs, review comments, [`ARCHITECTURE.md`](../../../ARCHITECTURE.md) §7, or CI breaks. Do not invent speculative lints for problems that have not occurred or lack clear invariant backing.
2. **Choose the Highest Layer:**
   - Can a newtype, module boundary, or single source of truth eliminate the bug? Prefer refactoring over linting.
   - Can a static pattern or manifest check catch it reliably with zero false positives on `main`? Add a rule to [`scripts/repo_lint.py`](../../../scripts/repo_lint.py).
3. **Implement With Actionable Diagnostics:**
   - Every lint rule in [`scripts/repo_lint.py`](../../../scripts/repo_lint.py) must report `[RULE_ID] path:line — clear defect & exact replacement`.
   - Never introduce blanket `#[allow(...)]` suppressions in consensus code to silence a lint.
4. **Prove the Check Fails on the Past Mistake:**
   - Add a deterministic fixture test in [`scripts/test_repo_lint.py`](../../../scripts/test_repo_lint.py) reproducing the exact bad pattern and confirming the rule catches it while clean `main` passes.
   - Run `python3 -m unittest discover -s scripts -p 'test_*.py' -v` and `python3 scripts/repo_lint.py --verbose`.
5. **Update [`LESSONS.md`](../../../LESSONS.md):**
   - Record the new `L-NNN` entry pairing origin PR/source, failure mode, enforcement layer, and a valid relative link to the enforcing code, lint, or test.
6. **Prune Superseded Prose:**
   - Remove redundant prose rules from [`AGENTS.md`](../../../AGENTS.md), [`REVIEW.md`](../../../REVIEW.md), or skills once deterministic code or lints enforce them.
