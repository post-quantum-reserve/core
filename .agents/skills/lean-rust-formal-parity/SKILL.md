---
name: lean-rust-formal-parity
description: Use when writing, editing, or auditing Lean 4 specs, proofs, exported vectors, or Rust consensus crates tied to Lean formalization. Enforces ARCHITECTURE.md section 8 admission rules, G1 Spec-Lock separation, G2 standard-axiom checks, and honest Rust-Lean parity.
license: MIT OR Apache-2.0
metadata:
  repository: post-quantum-reserve/core
  version: "1.0"
---

# Lean 4 & Rust Formal Parity

Enforces [`CONSTITUTION.md`](../../../CONSTITUTION.md) §3.2–§3.3 and [`ARCHITECTURE.md`](../../../ARCHITECTURE.md) §8 across Lean packages (`lean/`) and consensus Rust (`crates/`).

## 1. Consensus Admission Gate (`ARCHITECTURE.md` §8)

Before admitting code into consensus or fork-choice paths (`crates/core-types`, future `crates/node`):
- **Protocol-specific consensus logic (`§8(a)`):** Requires (1) a merged, `G1`-locked `*Spec.lean`, (2) `G2`-passing proofs with standard axioms only, and (3) CI-checked Rust ↔ Lean differential vectors. Until all three land, keep it clearly marked as a **Rust-only prototype** (`L-008`).
- **Standardized primitives (`§8(b)`):** Require `G0`-compliant pinned code, official KATs (NIST CAVP/ACVP or designer vectors), and CI differential testing on **valid and malformed inputs** against an independent reference.
- **Decoding boundaries (`A5`):** Consensus decoders must enforce canonical encodings (e.g., `from_canonical`) in release builds (`L-001`, `L-002`).

## 2. Spec-Lock Separation (Gate G1)

- Never weaken, edit, or delete theorem statements in locked `*Spec.lean` files without explicit `spec-lock-approved` maintainer review.
- Place proofs in `*Proofs.lean` and reusable pure-Lean lemmas in `lean/CoreLemmas/`.
- When authoring a new `*Spec.lean`, check hypotheses for vacuity, confirm bit-width/overflow alignment with Rust types (e.g., `u64` vs unbounded `Nat` — `L-008`), and register theorems in [`lean/formalization.yaml`](../../../lean/formalization.yaml).

## 3. Zero-Sorry & Standard Axioms (Gate G2)

- Every verified Lake package under `lean/` must pin `lean-toolchain` and expose `lean_exe axioms` (`L-007`).
- Never use `sorry`, `sorryAx`, `admit`, custom `axiom`, `unsafe`, `implemented_by`, or `@[extern]` (`L-005` in [`scripts/repo_lint.py`](../../../scripts/repo_lint.py)).
- Transitive axioms must remain strictly within `{propext, Classical.choice, Quot.sound}`:
  ```bash
  (cd lean/<pkg> && lake build && lake exe axioms)
  ```

## 4. Differential Vectors & Honest Documentation

1. Export deterministic boundary and malformed-case JSON vectors via `lake exe export-vectors` and verify byte-for-byte parity:
   ```bash
   (cd lean/<pkg> && lake exe export-vectors | diff -u ../../vectors/<file>.json -)
   ```
2. Add Rust tests in `crates/core-types` parsing the committed `vectors/*.json` and asserting identical results in both debug and `--release`.
3. In Rust docstrings, explicitly state what is `[proved]` in Lean vs `[tested]` in Rust (`L-008`).
