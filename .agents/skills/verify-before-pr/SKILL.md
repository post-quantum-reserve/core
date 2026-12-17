---
name: verify-before-pr
description: Use before committing, pushing, opening a PR, or claiming any fix, test, or CI gate passes. Verifies live repo/PR state, independent expected values, fresh local gates G0-G3 and repo_lint.py, provenance honesty, and PR hygiene.
license: MIT OR Apache-2.0
metadata:
  repository: post-quantum-reserve/core
  version: "1.0"
---

# Verify Before PR

**Iron Law:** Never claim "fixed", "tests pass", or "CI green" without fresh command execution output observed after your final edit.

## 1. Live State, Scope & Governance

1. **Live state is checked, not assumed:** Verify open PRs, `/claim` labels, and CI status via `gh` rather than relying on stale docs or memory.
2. Confirm pre-accepted scope ([`AGENTS.md`](../../../AGENTS.md) §1.2), branch naming (§1.3), Conventional Commit prefix (§1.4), and `Assisted-by:` disclosure (§1.5).
3. Inspect `git diff --name-only main`: confirm zero unintended edits to `G1`-locked files (`CONSTITUTION.md`, `deny.toml`, `LEDGER.json`, `INCENTIVES.md`, `.github/workflows/*`, `*Spec.lean`), no deleted `lessons/entries/*.json`, and zero secrets.

## 2. Provenance & Independent Expected Values (`L008`)

- Never claim a required toolchain (e.g., Charon/Aeneas, NIST ACVP KATs) ran if a hand-written approximation was used instead.
- Match [`ARCHITECTURE.md`](../../../ARCHITECTURE.md) evidence tags accurately (`[proved]`, `[tested]`, `[measured]`, `[estimate]`), and derive test expectations from independent specs or Lean exports rather than blindly regenerating `vectors/*.json` to silence a diff.

## 3. Fresh Verification Matrix

Run every check applicable to touched files after your last edit:
- **Always (Repo Policy, Lessons & Skills Lint):**
  ```bash
  python3 scripts/repo_lint.py --verbose
  ```
- **When `scripts/` or `lessons/` changed:**
  ```bash
  python3 -m unittest discover -s scripts -p 'test_*.py' -v
  ```
- **Gate G0 — License Audit (when `Cargo.toml`/`Cargo.lock` changed):**
  `cargo deny check licenses`
- **Gate G3 — Rust Debug + Release + Clippy (when `crates/` changed):**
  `cargo test --workspace --locked`, `cargo test --workspace --locked --release`, and `cargo clippy -p <touched-crate> --all-targets --locked -- -D warnings` *(zero new clippy warnings in touched crates)*.
- **Gate G2 — Lean 4 Kernel, Axioms & Vectors (when `lean/` or `vectors/` changed):**
  `(cd lean/<pkg> && lake build && lake exe axioms)` and `lake exe export-vectors | diff -u ../../vectors/<file>.json -`.

## 4. Check lessons before requesting review

Review the original failure, review comments and CI failures against `LESSONS.md`. For each recurring defect or review blocker, identify the executable check, reproduce the failure and show that the correction passes. Reuse an existing lesson where it covers the same invariant. Otherwise mint an entry with `scripts/lesson_id.py` and follow the lessons-to-lints workflow. Give the lesson ID and check in the PR, or explain why no lesson applies.

Verify discovery with the actual CI command. Identify any component tests that still require a separate replay. Passing the lesson schema lint establishes that recorded entries are valid. It cannot detect a missing entry.

## 5. PR Hygiene

Fill [`PULL_REQUEST_TEMPLATE.md`](../../../.github/PULL_REQUEST_TEMPLATE.md) with fresh verification outputs, reproducer confirmation for bug fixes (`../repro-first-bugfix/SKILL.md`), and [`AGENTS.md`](../../../AGENTS.md) §1.7 multi-pass review eligibility.

Before opening or updating a PR, check the [learning decision](../../../LESSONS.md) against the final diff and review findings. Include the completed line in the actual PR body.
