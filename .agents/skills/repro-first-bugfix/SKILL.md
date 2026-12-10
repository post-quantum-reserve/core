---
name: repro-first-bugfix
description: Use before fixing any bug, consensus edge case, release/debug mismatch, or Red-Team finding. Captures a deterministic failing reproducer first, traces the root cause, applies the minimal fix, and retains the reproducer as a permanent regression test.
license: MIT OR Apache-2.0
metadata:
  repository: post-quantum-reserve/core
  version: "1.0"
---

# Repro-First Bugfix

**Iron Law:** Never write a production fix before observing a deterministic failing reproducer for the exact bug.

## 1. Isolate & Anchor Against Invariants

1. Read the failure symptom, exact input, and relevant code paths.
2. Check governing constraints in [`CONSTITUTION.md`](../../../CONSTITUTION.md), [`ARCHITECTURE.md`](../../../ARCHITECTURE.md), and [`LESSONS.md`](../../../LESSONS.md).
3. Classify the defect: Rust consensus/crypto bug, release-vs-debug divergence (`L-001`), Lean spec gap, or CI/script failure.

## 2. Capture a Failing Reproducer First

Before modifying any production logic, write the smallest deterministic test that reproduces the defect:
- **Rust crates:** Add a unit test, property test, or Red-Team test under `crates/<crate>/tests/` (using `tests/redteam_*.rs` for Tier `T4` breaks per [`SECURITY.md`](../../../SECURITY.md)).
- **Release/debug parity:** Run the reproducer in **both** debug (`cargo test -p <crate> --locked`) and release (`cargo test -p <crate> --locked --release`) so `debug_assert!` or overflow differences are caught immediately.
- **Lean 4 packages:** Write a failing `#check`, counterexample lemma, or failing proof check in `*Proofs.lean` or a scratch check (never weaken `*Spec.lean`).
- **Python tooling:** Add a failing `unittest` case in [`scripts/test_repo_lint.py`](../../../scripts/test_repo_lint.py) or the script's test suite.

Run the reproducer and confirm it **fails for the expected root reason** before writing any fix.

## 3. Root-Cause Trace (No Band-Aids)

1. Trace backwards to the first place an invariant or encoding boundary breaks (e.g., missing `from_canonical`, domain-tag collision, unchecked arithmetic).
2. **Forbidden shortcuts:**
   - Do not mask failures with `debug_assert!` (`L-001`), `.unwrap()`/`.expect()` (`L-002`), or `#[allow(...)]` suppressions.
   - Do not weaken `*Spec.lean`, [`CONSTITUTION.md`](../../../CONSTITUTION.md), or [`deny.toml`](../../../deny.toml).
   - Do not wrap bad state in silent fallback guards when the caller invariant itself is violated.
3. **Rule of Two:** If two consecutive fixes sharing the same assumption fail the reproducer, stop editing, state the assumption explicitly, and test it directly.

## 4. Minimal Fix & Verification

1. Apply the smallest structural fix at the root cause.
2. Re-run the reproducer in **both** debug and release modes and confirm it now passes.
3. Run `python3 scripts/repo_lint.py` (see [`repo_lint.py`](../../../scripts/repo_lint.py)) and the full test suite (`verify-before-pr` in [`../verify-before-pr/SKILL.md`](../verify-before-pr/SKILL.md)).

## 5. Retain & Promote to Lint

1. Keep the reproducer permanently as a regression test.
2. If the bug represents a recurring mistake class (e.g., missing canonical check, unsafe macro, stale manifest), invoke [`lessons-to-lints`](../lessons-to-lints/SKILL.md) to encode a mechanical check and update [`LESSONS.md`](../../../LESSONS.md).
