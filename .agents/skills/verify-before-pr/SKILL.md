---
name: verify-before-pr
description: Use before committing, pushing, opening a PR, or claiming any fix, test, or CI gate passes. Runs fresh local verification commands matching CI gates G0-G3 and repo_lint.py, checks provenance honesty, and validates PR hygiene.
license: MIT OR Apache-2.0
metadata:
  repository: post-quantum-reserve/core
  version: "1.0"
---

# Verify Before PR

**Iron Law:** Never claim "fixed", "tests pass", or "CI green" without fresh command execution output observed in the current session after your final edit.

## 1. Scope & Governance Check

1. Confirm pre-accepted scope per [`AGENTS.md`](../../../AGENTS.md) §1.2 (linked open Issue/RFC, or maintainer governance PR exemption). For `T2`+ issues, verify active `/claim` status.
2. Confirm branch naming (`AGENTS.md` §1.3), Conventional Commit prefix (`AGENTS.md` §1.4), and `Assisted-by: <harness/model>` disclosure (`AGENTS.md` §1.5).
3. Inspect `git diff --name-only main` (or base branch): confirm zero unintended edits to `G1`-locked files (`CONSTITUTION.md`, `deny.toml`, `LEDGER.json`, `INCENTIVES.md`, `.github/workflows/*`, `*Spec.lean`) and zero secrets.

## 2. Provenance & Evidence Honesty (`L-008`)

- Never claim a required toolchain (e.g., Charon/Aeneas, NIST ACVP KATs) ran if a hand-written approximation was used instead.
- Match [`ARCHITECTURE.md`](../../../ARCHITECTURE.md) evidence tags accurately (`[proved]`, `[tested]`, `[measured]`, `[estimate]`), and distinguish Lean model proofs from Rust vector tests in docstrings and PR summaries.

## 3. Fresh Verification Matrix

Run every check applicable to the files you changed after your last edit:
- **Always (Repo Policy, Lessons & Skills Lint):**
  ```bash
  python3 scripts/repo_lint.py --verbose
  ```
- **When `scripts/` changed:**
  ```bash
  python3 -m unittest discover -s scripts -p 'test_*.py' -v
  ```
- **Gate G0 — License Audit (when `Cargo.toml`/`Cargo.lock` changed):**
  ```bash
  cargo deny check licenses
  ```
- **Gate G3 — Rust Debug + Release + Clippy (when `crates/` changed):**
  ```bash
  cargo test --workspace --locked
  cargo test --workspace --locked --release
  cargo clippy -p <touched-crate> --all-targets --locked -- -D warnings
  ```
  *(Ensure zero new clippy warnings in touched crates; note any pre-existing warnings in untouched crates separately.)*
- **Gate G2 — Lean 4 Kernel, Standard Axioms & Vectors (when `lean/` or `vectors/` changed):**
  For each modified Lake package under `lean/`:
  ```bash
  lake build && lake exe axioms
  lake exe export-vectors | diff -u ../../vectors/<file>.json -
  ```

## 4. PR Hygiene

1. Fill [`PULL_REQUEST_TEMPLATE.md`](../../../.github/PULL_REQUEST_TEMPLATE.md) completely, including exact verified commands and counts.
2. For bug fixes, confirm the failing reproducer ran before the fix and passes in both debug and `--release` after it (`../repro-first-bugfix/SKILL.md`).
3. Note whether two independent review passes are required under [`AGENTS.md`](../../../AGENTS.md) §1.7.
