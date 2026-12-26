---
name: lean-rust-formal-parity
description: Use when writing, editing, or auditing Lean 4 specs, proofs, exported vectors, or Rust consensus crates tied to Lean formalization. Enforces ARCHITECTURE.md section 8 admission rules, G1 Spec-Lock separation, G2 standard-axiom checks, and independent vector parity.
license: MIT OR Apache-2.0
metadata:
  repository: continuon-org/core
  version: "1.0"
---

# Lean 4 & Rust Formal Parity

Enforces [`CONSTITUTION.md`](../../../CONSTITUTION.md) §3.2–§3.3 and [`ARCHITECTURE.md`](../../../ARCHITECTURE.md) §8 across Lean packages (`lean/`) and consensus Rust (`crates/`).

## 1. Consensus Admission Gate (`ARCHITECTURE.md` §8)

Before admitting code into consensus or fork-choice paths (`crates/core-types`, future `crates/node`):
- **Protocol-specific consensus logic (`§8(a)`):** Requires (1) a merged, `G1`-locked `*Spec.lean`, (2) `G2`-passing proofs with standard axioms only, and (3) CI-checked Rust ↔ Lean differential vectors. Until all three land, keep it clearly marked as a **Rust-only prototype** (`L008`).
- **Standardized primitives (`§8(b)`):** Require `G0`-compliant pinned code, official KATs (NIST CAVP/ACVP or designer vectors), and CI differential testing on **valid and malformed inputs** against an independent reference.
- **Decoding boundaries (`A5`):** Consensus decoders must enforce canonical encodings (e.g., `from_canonical`) in release builds (`L001`, `L002`).

## 2. Spec-Lock Separation (Gate G1)

- Never weaken, edit, or delete theorem statements in locked `*Spec.lean` files without explicit `spec-lock-approved` maintainer review.
- Place proofs in `*Proofs.lean` and reusable pure-Lean lemmas in `lean/CoreLemmas/`.
- Check new specs for non-vacuity, exact bit-width/overflow alignment with Rust types (`u64` vs unbounded `Nat` — `L008`), and register theorems in [`lean/formalization.yaml`](../../../lean/formalization.yaml).
- Prove non-vacuity of each locked statement, not only of the executable checker (`L-261216-qzii`). In `*Proofs.lean`, add (a) a witness that the statement's hypotheses hold and its non-trivial branch is reached, and (b) a refutation that fits the statement's shape: `¬ BrokenStmt` for a deliberately false candidate `BrokenStmt : Prop` (for example the locked statement with one hypothesis or precondition dropped, which makes it stronger: for `∀ x, P x → Q x`, prove `¬ ∀ x, Q x` with an `x₀` where `Q x₀` fails; dropping a conclusion conjunct gives a weaker statement that the locked proof already implies, so it cannot be refuted), or, for a statement parameterised by a checker, a counterexample showing that a permissive candidate such as `fun _ => true` does not satisfy it. Accept and reject examples of `verify` alone did not catch #91, #233 or #241.

## 3. Zero-Sorry & Standard Axioms (Gate G2)

- Every verified Lake package under `lean/` must pin `lean-toolchain` and expose `lean_exe axioms` (`L007`).
- Never use `sorry`, `sorryAx`, `admit`, custom `axiom`, `unsafe`, `implemented_by`, or `@[extern]` (`L005` in [`scripts/repo_lint.py`](../../../scripts/repo_lint.py)).
- Verify standard axioms (`{propext, Classical.choice, Quot.sound}`): `(cd lean/<pkg> && lake build && lake exe axioms)`.

## 4. Independent Vectors & Honest Documentation

1. Export deterministic boundary and malformed-case JSON vectors via `lake exe export-vectors` and verify byte-for-byte match against `vectors/*.json` *(never regenerate `vectors/*.json` blindly just to make a failing Rust test pass — verify both sides independently)*. G2 runs each such program from clean sources: list it in `VECTORS` in [`scripts/lean_check.py`](../../../scripts/lean_check.py), and let it import only locked files and files named `*Vectors.lean` or `Export*.lean`.
2. Add Rust tests parsing `vectors/*.json` in both debug and `--release`, and document explicitly what is `[proved]` in Lean vs `[tested]` in Rust (`L008`).
