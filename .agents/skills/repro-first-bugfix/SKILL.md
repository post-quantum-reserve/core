---
name: repro-first-bugfix
description: Use before fixing any bug, consensus edge case, release/debug mismatch, or Red-Team finding. Captures a deterministic failing reproducer first using independent expected values, traces the root cause, applies the minimal fix, and retains the regression test.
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
3. Classify the defect: Rust consensus/crypto bug, release-vs-debug divergence (`L001`), Lean spec gap, or CI/script failure.

## 2. Capture a Failing Reproducer With Independent Expected Values

Before modifying production logic, write the smallest deterministic test that reproduces the defect:
- **Independent expected values:** Derive expected values from a Lean theorem, NIST KAT, hand-worked example, or RFC spec — never from the implementation's own formula or blindly regenerated `vectors/*.json`.
- **Rust crates:** Add a unit test, property test, or Red-Team test under `crates/<crate>/tests/` (`tests/redteam_*.rs` for Tier `T4` per [`SECURITY.md`](../../../SECURITY.md)). Run in **both** debug and `--release` (`cargo test -p <crate> --locked` and `--release`).
- **Lean 4 packages:** Write a failing `#check`, counterexample lemma, or failing proof check in `*Proofs.lean` (never weaken `*Spec.lean`).
- **Python tooling:** Add a failing `unittest` case in [`scripts/test_repo_lint.py`](../../../scripts/test_repo_lint.py).

Observe the reproducer **fail for the expected root reason** before editing production code.

## 3. Root-Cause Trace (No Band-Aids)

1. Trace backwards to the first point an invariant or encoding boundary breaks (e.g., missing `from_canonical`, domain-tag collision, unchecked arithmetic).
2. **Forbidden shortcuts:** Do not mask failures with `debug_assert!` (`L001`), `.unwrap()`/`.expect()` (`L002`), `#[allow(...)]`, silent guards over invalid caller state, or weakened `*Spec.lean`.
3. **Rule of Two:** If two consecutive fixes sharing the same assumption fail the reproducer, stop editing, state the assumption explicitly, and test it directly.

## 4. Minimal Fix, Verify & Promote to Lesson

1. Apply the smallest structural fix at the root cause; re-run the reproducer in **both** debug and `--release`, plus `python3 scripts/repo_lint.py --verbose` and [`verify-before-pr`](../verify-before-pr/SKILL.md).
2. Retain the reproducer permanently as a regression test. If the failure represents a recurring class, run [`lessons-to-lints`](../lessons-to-lints/SKILL.md) to record a `lessons/entries/<id>.json` lesson and deterministic check.
