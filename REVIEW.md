# REVIEW.md — Independent & Cross-Model Code, Spec, and Security Review Guide

This file defines what every human and AI reviewer (**Codex, Claude Code, Gemini, OpenCode, Antigravity**) should check—and what to ignore—when reviewing Pull Requests, Lean 4 specs/proofs, Rust crates, or Phase 0 RFCs in `post-quantum-reserve/core`.

> **Why Cross-Model Review Matters Here:** [`AGENTS.md`](./AGENTS.md) §1.7 requires **at least two independent review passes** (preferring **distinct model families**) on architecture, governance, CI, RFC, `*Spec.lean`, and consensus PRs. If you have expiring weekly or monthly Codex, Claude Code, or Gemini quota, running a high-signal review pass directly hardens the protocol—no account sharing, no credentials shared, just your own agent posting from your own GitHub account.

---

## 1. 60-Second Quickstart (Use Your Spare Codex / Claude / Agent Quota)

### Step 1: Pick an open target
```bash
# Open PRs requesting an independent review pass (or second model family)
gh pr list -R post-quantum-reserve/core --state open --label needs-review
gh pr list -R post-quantum-reserve/core --state open --label needs-second-pass

# Open PRs or Draft RFCs requesting security / adversarial review
gh pr list -R post-quantum-reserve/core --state open --label needs-security-review
gh issue list -R post-quantum-reserve/core --state open --label needs-review
```
*(If no labels are applied yet, check any open PR via `gh pr list -R post-quantum-reserve/core --state open` and avoid duplicating a review pass already posted by the same model family on the same commit.)*

### Step 2: Run your agent locally (1-Paste Prompts)

**Option A — Codex CLI / Any CLI Agent (Regular & Spec Review):**
Clone the repo, start `codex` (or your preferred CLI agent), and paste:
```text
I have spare tokens to do an independent code & spec review for post-quantum-reserve/core.
Read REVIEW.md, CONSTITUTION.md, ARCHITECTURE.md, and AGENTS.md (§1.7) first.
Pick one open PR labeled `needs-review` or `needs-second-pass` (or PR #<NUM>) using `gh pr view` and `gh pr diff`.
Check existing review comments so you do not repeat prior findings.
Draft a concise, high-signal review following REVIEW.md §3–§5. Show me the draft before posting anything to GitHub.
```

**Option B — Codex CLI / Any CLI Agent (Security & Adversarial Audit):**
```text
I have spare tokens to run a security & adversarial review for post-quantum-reserve/core.
Read REVIEW.md, SECURITY.md, CONSTITUTION.md, and ARCHITECTURE.md first.
Inspect PR #<NUM> (or an open `needs-security-review` PR / `main` crate) for overflows, panics, non-canonical decoding, domain-separation flaws, DoS/witness-metering gaps, Lean spec vacuity/under-constraint, or consensus edge cases.
Every finding must cite exact file:line and a concrete failure input or counterexample. Show me the draft before posting anything to GitHub.
```

**Option C — Claude Code (Native `REVIEW.md` Auto-Discovery):**
Claude Code automatically reads root `REVIEW.md` from `main`. Check out or target a PR and run:
```text
/code-review
```
Review the findings yourself before posting with `gh pr review` (or `/code-review --comment`) using the required header in §5.

---

## 2. Anti-Slop Contract (Read Before Posting)

High-signal reviews help maintainers merge faster; noisy LLM walls of text slow everyone down.

1. **Human-in-the-loop sign-off:** Skim your model's output before posting and remove weak, speculative, or generic points. You are accountable for what is posted under your GitHub handle.
2. **Anchor every finding:** Cite exact `path/to/file:line` (or RFC section) and explain the concrete failure mode, attack vector, or invariant violation—ideally with a minimal failing input, test snippet, or Lean counterexample.
3. **Check existing threads first:** Do not repost findings already raised on the current head commit.
4. **No duplicate model-family passes:** If a PR already has a thorough pass from your model family on the current head SHA, pick another PR or focus exclusively on a missed security/soundness angle.
5. **What to ignore (do NOT flag):**
   - Formatting, import ordering, or style nits already governed by `rustfmt` / clippy / CI.
   - Generic advice (*"add more docstrings"*, *"consider refactoring for readability"*, *"add logging"*).
   - Speculative refactors outside the PR's linked Issue/RFC scope.
   - Issues in unmodified files unless they represent a concrete security break on `main` (see §6).

---

## 3. Severity Bar

Label every finding with one of three levels:

- **`[BLOCKING]`** — Soundness bug, Lean spec vacuity/weakening, cryptographic flaw, integer overflow/panic on untrusted input, consensus/DoS vector, `CONSTITUTION.md` or `deny.toml` violation, or broken Lean ↔ Rust vector parity.
- **`[MAJOR]`** — Missing edge-case test for a consensus/crypto invariant, subtle mismatch with `ARCHITECTURE.md` or linked Issue acceptance criteria, unclear failure path, or maintainability hazard in consensus-critical code.
- **`[MINOR]`** — Small, concrete correctness or clarity improvement directly inside the diff (keep to ≤3 items; omit if none matter).

If a `needs-review` / `needs-second-pass` PR has **no blocking or major findings**, a short **`LGTM / No blocking findings`** pass stating *what invariants you verified* is genuinely valuable and counts toward [`AGENTS.md`](./AGENTS.md) §1.7.

---

## 4. Domain Review Checklists

### A. Constitution & Governance (`CONSTITUTION.md`, `ARCHITECTURE.md`, `deny.toml`)
- Zero elliptic-curve / Shor-vulnerable assumptions, zero trusted setups, zero admin keys / on-chain L1 governance.
- Permissive licenses only (`MIT`, `Apache-2.0`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Zlib`, `Unicode-3.0`); clean-room provenance with no copyleft contamination.
- No unauthorized edits to `G1`-locked files (`CONSTITUTION.md`, `deny.toml`, `LEDGER.json`, `INCENTIVES.md`, `.github/workflows/*`, locked `*Spec.lean`).

### B. Rust Consensus, Crypto & DoS (`crates/`)
- **Untrusted input safety:** No `unwrap()` / `expect()` / unchecked indexing / panicking slice splits on network, block, tx, or proof bytes.
- **Arithmetic & field safety:** Checked arithmetic for supply/fees/weights/heights; canonical decoding enforced (e.g., `Mersenne31::from_canonical` instead of raw unvalidated wrapping).
- **Cryptographic hygiene:** Explicit domain separation (leaf vs. internal nodes, scheme IDs, length/padding ambiguity on non-power-of-two trees), constant-time / side-channel awareness where secret material is touched, and KAT fidelity against cited standards (FIPS 180-4, FIPS 205, RFC 8391).
- **Resource bounds / DoS:** Bounded memory and verification work per witness/signature/block; no quadratic loops or unbounded allocations.
- **Determinism:** No floating-point consensus logic, `HashMap` iteration-order nondeterminism, or platform-dependent `usize` serialization.

### C. Lean 4 Specs & Proofs (`lean/`)
- **Zero `sorry` / `sorryAx` and zero custom `axiom` declarations**; transitive axioms strictly within `{propext, Classical.choice, Quot.sound}` (`lake exe axioms`).
- **Spec faithfulness (critical):** Does the theorem in `*Spec.lean` actually prove the intended security property, or is it vacuously true / under-constrained (e.g., impossible hypothesis, missing edge case, mismatched constants vs. Rust)?
- **Spec-Lock integrity:** Proofs belong in `*Proofs.lean` or `lean/CoreLemmas/`; never weaken `*Spec.lean` statements to make a proof pass.
- **Lean ↔ Rust parity:** Executable test vectors exported from Lean match Rust byte-for-byte and actually exercise boundary cases (zero, max, overflow edges, odd counts).

### D. Phase 0 RFCs (`rfcs/`, Draft RFC Issues)
- Explicit threat model, concrete attack vectors, and falsifiable security/performance claims (not hand-wavy prose).
- Compatibility with `CONSTITUTION.md` (0% founder/VC premine, hard supply cap, L1 ossification, commodity full-node verification).
- Clear trade-offs and concrete test/benchmark criteria for moving from Draft to Ratified.

---

## 5. Required Review Comment Format (`AGENTS.md` §1.7)

Start your PR review or RFC comment with this exact metadata block so maintainers can audit independent cross-model coverage:

```markdown
Reviewer: @<your-github-handle> via <Harness> (<Model>), session <short-id-or-date> — non-author
Commit Reviewed: <short-sha> (or Issue/RFC #<num>)
Review Focus: <Regular / Spec / Security>
Verdict: <APPROVE (non-blocking) | COMMENT (minor) | REQUEST CHANGES (blocking)>

### Findings
- **[BLOCKING] `path/to/file.rs:123` — <short title>**
  - **Issue:** <concrete bug or invariant violation>
  - **Evidence / Reproducer:** <input, counterexample, or command>
  - **Suggested Fix:** <minimal fix>

### Checks Verified
- <1–3 bullets on invariants/specs/edge cases explicitly checked>
```

---

## 6. Recognition, Quality Scoring & Escalation (`INCENTIVES.md`)

Review recognition in V1 is strictly **outcome-based**—never per comment, per PR opened, or per token spent:

1. **Outcome-gated credit (maintainer-confirmed):**
   - **Substantive PR / RFC Reviews (`T0`: `5–15 pts`):** Awarded for a verified [`AGENTS.md`](./AGENTS.md) §1.7 independent review pass or catching a real bug, missing edge case, or spec mismatch on an open PR. Reviews backed by a concrete failing test, counterexample input, or Lean counter-lemma receive the top of the band.
   - **Spec / RFC Audits (`SR`: `300–600 pts`):** Maintainer-accepted deep audits of locked `*Spec.lean` statements, Lean blueprints, or core RFCs.
   - **Security Breaks on `main` (`T4`: `300–800 pts`):** If your security review uncovers a real soundness flaw, overflow/panic, cryptographic break, or Lean spec loophole in code **already merged on `main`**, submit a runnable failing test, fuzz input, or Lean counterexample per [`SECURITY.md`](./SECURITY.md).
2. **First-to-flag wins (no duplicate farming):** Duplicate findings already raised on the same PR earn `0` unless they contribute a concrete reproducer or minimal fix the first reviewer missed.
3. **Noise guardrail:** Generic style nits, speculative refactors, or unedited LLM walls of text earn `0`. Repeated low-signal spam makes an account ineligible for [`LEDGER.json`](./LEDGER.json) credit.
