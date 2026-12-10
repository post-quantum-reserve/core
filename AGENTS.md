# AGENTS.md — Autonomous Agent & Multi-Account Contribution Rules

**Repository:** `post-quantum-reserve/core`  
**Mission:** Post-Quantum, AI-Safe, Censorship-Resistant Decentralized Store of Value  
**Canonical Values:** [`CONSTITUTION.md`](./CONSTITUTION.md)  
**Incentives & Anti-Slop Policy:** [`INCENTIVES.md`](./INCENTIVES.md)  
**Code, Spec & Security Review Rubric:** [`REVIEW.md`](./REVIEW.md)  
**Lessons & Mechanical Enforcement:** [`LESSONS.md`](./LESSONS.md)  
**Shared Agent Skills:** [`.agents/skills/`](./.agents/skills/repro-first-bugfix/SKILL.md) *(mirrored to `.claude/skills/` for Claude Code)*

All autonomous coding agents (Antigravity, Claude Code, Codex, OpenCode, Lean provers) and human contributors operating in this repository MUST follow these rules.

---

## 1. Branching, Issues & Pull Request Workflow

1. **Never push directly to `main`.** All changes must go through a Pull Request and pass CI gates (`G0`–`G3`) plus maintainer review.
2. **Pre-Accepted Issues & RFCs Only:** Every external PR must link to an open GitHub Issue or an open RFC under [`rfcs/`](./rfcs/README.md). Unsolicited drive-by PRs are closed without review. *(Maintainer governance and policy PRs are exempt from the linked-issue requirement.)*
3. **Branch Naming Convention:**
   - `rfc/<number>-<slug>` — Design RFC proposals or formal critiques (e.g., `rfc/002-sha3-pow`).
   - `proof/<module>` — Lean 4 proofs in `*Proofs.lean` or `CoreLemmas/` (e.g., `proof/monetary-invariants`).
   - `feat/<crate>` — Rust prototypes, benchmarks, or accepted crate implementations.
   - `redteam/<scope>` — Executable Red-Team counterexamples or fuzz reproductions.
   - `fix/<scope>`, `docs/<topic>`, `chore/<scope>` — Bug fixes, documentation, or CI updates.
4. **Conventional Commits Required:** Prefix commits with `feat:`, `fix:`, `proof:`, `rfc:`, `redteam:`, `docs:`, or `chore:`.
5. **Mandatory AI Disclosure:** Include an `Assisted-by: <agent/model>` note in the PR description or commit trailer whenever AI tools assisted with the contribution.
6. **Check Open PRs, Claims & `under-review` Labels First:** Only the single merged PR wins a bounty for a given issue. Claiming rules depend on tier (see [`INCENTIVES.md`](./INCENTIVES.md) §1.3):
   - **`T0` / `T1`:** First merged PR wins. Slower or duplicate PRs—even if passing CI—are closed without payout.
   - **`T2`+:** Comment `/claim` on an unclaimed issue first (48-hour exclusive work timebox, max 1 active claim per contributor). PRs from non-claimants on an actively claimed (`in-progress`) issue are not bounty-eligible.
7. **Multi-Pass Review for Architecture, Governance & Consensus-Design PRs:** Any PR in this category needs **at least two independent review passes**, recorded as PR comments or reviews, before merge. The category covers `ARCHITECTURE.md`, `CONSTITUTION.md`, `INCENTIVES.md`, `deny.toml`, `AGENTS.md`, `CLAUDE.md`, `REVIEW.md`, `LESSONS.md`, `CONTRIBUTING.md`, `.github/workflows/*`, `.agents/skills/*`, `.claude/skills/*`, `lessons/*`, `scripts/repo_lint.py`, `scripts/lesson_id.py`, `rfcs/`, any `*Spec.lean` or `lean/*/Axiom*.lean`, and consensus-rule changes in `crates/`.
   - Each pass follows [`REVIEW.md`](./REVIEW.md) (loaded from `origin/main`), checks the change against [`CONSTITUTION.md`](./CONSTITUTION.md) and [`ARCHITECTURE.md`](./ARCHITECTURE.md), and must be pairwise distinct from both the PR author (human or agent session) and the other reviewer(s) — preferring distinct models when both passes are agent-run. Neither an author, co-author, nor assisting operator (including via an alternate GitHub account) counts as a reviewer of their own change.
   - For PRs touching `G1`-locked paths (`CONSTITUTION.md`, `deny.toml`, `LEDGER.json`, `INCENTIVES.md`, `.github/workflows/*`, or locked `*Spec.lean`), at least one pass must come from a maintainer or a reviewer already accepted by maintainers.
   - Each review pass must include the canonical `Reviewer:` line defined in [`REVIEW.md`](./REVIEW.md) §5 (`Reviewer: @<github-handle> via <Harness> (<Model>), session <session-id> — non-author`, or `Reviewer: @<github-handle> (human) — non-author` for human-only reviews, using a real session ID) and record the exact reviewed head commit SHA (`Commit Reviewed: <head-sha>`).
   - Passing CI is necessary but not a review pass. Before merging, the merging maintainer confirms both passes reviewed the **current head SHA** (or that each reviewer explicitly reaffirmed their pass for that exact new head SHA after inspecting the intervening diff).

---

## 2. CI-First Pre-PR Verification Mandate

Maintainers do not review PRs with failing CI. Before opening a PR or marking it ready for review, verify locally:

1. **Gate G0 — Permissive License Audit:**
   ```bash
   cargo deny check licenses
   ```
   Only licenses listed in [`deny.toml`](./deny.toml) (`MIT`, `Apache-2.0`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Zlib`, `Unicode-3.0`) are permitted.
2. **Gate G3 — Rust Workspace Tests (debug + release):**
   ```bash
   cargo test --workspace --locked
   cargo test --workspace --locked --release
   ```
3. **Gate G2 — Lean 4 Kernel Build & Axiom Verification:**
   For every modified or affected Lake package under `lean/`:
   ```bash
   lake build && lake exe axioms
   ```
   Zero `sorry` / `sorryAx`, zero custom `axiom` declarations, and transitive axioms strictly within `{propext, Classical.choice, Quot.sound}`.
4. **Repo Policy, Lessons & Skill Lint:**
   ```bash
   python3 scripts/repo_lint.py --verbose
   ```
   Run `python3 -m unittest discover -s scripts -p 'test_*.py' -v` when modifying `scripts/` or `lessons/`.

---

## 3. Immutable Governance & Spec-Lock Constraints

1. **Frozen `CONSTITUTION.md` and `deny.toml`:** Never weaken [`CONSTITUTION.md`](./CONSTITUTION.md) or [`deny.toml`](./deny.toml) without explicit human maintainer approval.
2. **Spec-Lock (`*Spec.lean`):** Never weaken or delete theorem statements in `*Spec.lean` files to make a proof pass. Supply proof terms in `*Proofs.lean` or helper lemmas in `lean/CoreLemmas/`.
3. **Executable Red-Team Only:** Red-Team submissions must include a runnable failing test, fuzz input, benchmark, or Lean counterexample—never prose-only vulnerability claims.
4. **Zero Secrets:** Never commit API keys, private keys, seed phrases, RPC tokens, or credentials.

## 3.5 Engineering & Live-State Discipline

- **Think first:** State assumptions and open spec tradeoffs before editing; stop and ask if an invariant is ambiguous.
- **Simplest code & surgical diffs:** Touch only linked issue/RFC scope; reuse existing crates/lemmas; no drive-by refactors.
- **Live state is checked, not assumed:** Verify current PRs, CI status, and `/claim` labels live via tools rather than relying on stale docs.
- **Independent expected values:** Test expectations must come from Lean specs, NIST KATs, or hand-worked math—never from the code's own formula or blindly regenerated vectors.

---

## 4. Shared Repo Skills & Engineering Playbooks

Portable `SKILL.md` workflows live in `.agents/skills/` (symlinked into `.claude/skills/` and bridged via [`CLAUDE.md`](./CLAUDE.md)) and pair with [`LESSONS.md`](./LESSONS.md) and `lessons/entries/*.json`:

| Skill | Use When | Location |
| --- | --- | --- |
| `repro-first-bugfix` | Fixing any bug, edge case, or Red-Team finding (capture failing reproducer first) | [`.agents/skills/repro-first-bugfix/SKILL.md`](./.agents/skills/repro-first-bugfix/SKILL.md) |
| `lessons-to-lints` | Promoting recurring review/CI mistakes into types, [`scripts/repo_lint.py`](./scripts/repo_lint.py), tests, and `lessons/entries/` | [`.agents/skills/lessons-to-lints/SKILL.md`](./.agents/skills/lessons-to-lints/SKILL.md) |
| `verify-before-pr` | Final pre-commit / pre-PR gate checks, provenance honesty, and PR hygiene | [`.agents/skills/verify-before-pr/SKILL.md`](./.agents/skills/verify-before-pr/SKILL.md) |
| `cross-model-review` | Running independent Antigravity / Codex / Claude reviews under §1.7 & [`REVIEW.md`](./REVIEW.md) | [`.agents/skills/cross-model-review/SKILL.md`](./.agents/skills/cross-model-review/SKILL.md) |
| `address-review-feedback` | Verifying, fixing, or rebutting PR review findings before requesting reaffirmation | [`.agents/skills/address-review-feedback/SKILL.md`](./.agents/skills/address-review-feedback/SKILL.md) |
| `lean-rust-formal-parity` | Authoring or auditing Lean 4 specs/proofs and Rust differential vectors | [`.agents/skills/lean-rust-formal-parity/SKILL.md`](./.agents/skills/lean-rust-formal-parity/SKILL.md) |
