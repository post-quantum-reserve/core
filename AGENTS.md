# AGENTS.md — Autonomous Agent & Multi-Account Contribution Rules

**Repository:** `post-quantum-reserve/core`  
**Mission:** Post-Quantum, AI-Safe, Censorship-Resistant Decentralized Store of Value  
**Canonical Values:** [`CONSTITUTION.md`](./CONSTITUTION.md)  
**Incentives & Anti-Slop Policy:** [`INCENTIVES.md`](./INCENTIVES.md)

All autonomous coding agents (Antigravity, Claude Code, Codex, OpenCode, Lean provers) and human contributors operating in this repository MUST follow these rules.

---

## 1. Branching, Issues & Pull Request Workflow

1. **Never push directly to `main`.** All changes must go through a Pull Request and pass CI gates (`G0`–`G3`) plus maintainer review.
2. **Pre-Accepted Issues & RFCs Only:** Every PR must link to an open GitHub Issue or an open RFC under [`rfcs/`](./rfcs/README.md). Unsolicited drive-by PRs are closed without review.
3. **Branch Naming Convention:**
   - `rfc/<number>-<slug>` — Design RFC proposals or formal critiques (e.g., `rfc/002-sha3-pow`).
   - `proof/<module>` — Lean 4 proofs in `*Proofs.lean` or `CoreLemmas/` (e.g., `proof/monetary-invariants`).
   - `feat/<crate>` — Rust prototypes, benchmarks, or accepted crate implementations.
   - `redteam/<scope>` — Executable Red-Team counterexamples or fuzz reproductions.
   - `fix/<scope>`, `docs/<topic>`, `chore/<scope>` — Bug fixes, documentation, or CI updates.
4. **Conventional Commits Required:** Prefix commits with `feat:`, `fix:`, `proof:`, `rfc:`, `redteam:`, `docs:`, or `chore:`.
5. **Mandatory AI Disclosure:** Include an `Assisted-by: <agent/model>` note in the PR description or commit trailer whenever AI tools assisted with the contribution.
6. **Check Open PRs & `under-review` Labels First:** Only the single merged PR wins a bounty. Slower or duplicate PRs—even if passing CI—are closed without payout.

---

## 2. CI-First Pre-PR Verification Mandate

Maintainers do not review PRs with failing CI. Before opening a PR or marking it ready for review, verify locally:

1. **Gate G0 — Permissive License Audit:**
   ```bash
   cargo deny check licenses
   ```
   Only licenses listed in [`deny.toml`](./deny.toml) (`MIT`, `Apache-2.0`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Zlib`, `Unicode-3.0`) are permitted.
2. **Gate G3 — Rust Workspace Tests:**
   ```bash
   cargo test --workspace --locked
   ```
3. **Gate G2 — Lean 4 Kernel Build & Axiom Verification:**
   For every modified or affected Lake package under `lean/`:
   ```bash
   lake build && lake exe axioms
   ```
   Zero `sorry` / `sorryAx`, zero custom `axiom` declarations, and transitive axioms strictly within `{propext, Classical.choice, Quot.sound}`.

---

## 3. Immutable Governance & Spec-Lock Constraints

1. **Frozen `CONSTITUTION.md` and `deny.toml`:** Never weaken [`CONSTITUTION.md`](./CONSTITUTION.md) or [`deny.toml`](./deny.toml) without explicit human maintainer approval.
2. **Spec-Lock (`*Spec.lean`):** Never weaken or delete theorem statements in `*Spec.lean` files to make a proof pass. Supply proof terms in `*Proofs.lean` or helper lemmas in `lean/CoreLemmas/`.
3. **Executable Red-Team Only:** Red-Team submissions must include a runnable failing test, fuzz input, benchmark, or Lean counterexample—never prose-only vulnerability claims.
4. **Zero Secrets:** Never commit API keys, private keys, seed phrases, RPC tokens, or credentials.
