Learning: <decision and references> | <specific reason>

<!-- Replace the line above. See LESSONS.md for prevented PATH, new IDs, existing IDs, deferred #N or none. -->

## Summary of Changes

- **Linked Issue or Open RFC (Required):** Closes / Addresses `#...` or `RFC-00X`
- **Reward Tier Claimed:** `T0` / `T1` / `T2` / `T3` / `T4` / `None`
- **Reward Mode:** `Credit-Only (LEDGER.json credit_points — Base USDC paused unless linked Issue states a locked bounty)`
- **Assisted-by (Required AI Disclosure):** `None` or `<Tool> (<exact model>)`
- **Base USDC Payout Address (Only if linked Issue explicitly states a locked USDC bounty):** `N/A (credit-only)` or `0x...`

<!-- Concise summary of what this PR proposes, proves, benchmarks, or fixes. -->

---

## Anti-Slop & Verification Gate Checklist

- [ ] **Pre-Accepted Scope:** Targets an open GitHub Issue or open RFC under `rfcs/` (not a drive-by PR).
- [ ] **Human Operator Comprehension:** I have reviewed every line of this diff and can defend the cryptographic/engineering trade-offs in review comments.
- [ ] **Executable Red-Team Evidence (if Tier T4):** Includes a runnable failing test, fuzz input, benchmark, or Lean 4 counterexample (not prose-only).
- [ ] **Repro-First Verification (if fixing a bug):** Captured a deterministic failing reproducer before the fix, confirmed it passes in debug and `--release` after the fix, and retained it as a regression test.
- [ ] **Lessons reviewed:** For recurring defects and review blockers, list the lesson IDs and executable checks, distinguishing CI coverage from manual replay. Otherwise explain why no lesson applies.
- [ ] **Repo Policy, Lessons & Skill Lint:** `python3 scripts/repo_lint.py --verbose` passes cleanly.
- [ ] **G0 — License Audit:** `cargo deny check licenses` passes against `deny.toml`.
- [ ] **G1 — Constitution & Spec-Lock:** No unauthorized weakening of `CONSTITUTION.md`, `deny.toml`, or locked `*Spec.lean` statements.
- [ ] **G2 — Lean 4 Kernel & Axioms:** `lake build && lake exe axioms` passes with zero `sorry` / `sorryAx` and standard axioms only.
- [ ] **G3 — Rust Tests:** `cargo test --workspace --locked` passes 100%.

---

## Maintainer Review & Ledger Sign-Off

- [ ] **Primary Maintainer Review:** (Core Maintainer)
- [ ] **Secondary Reviewer Sign-Off:** (Account 2 / Domain Reviewer)
- [ ] **Ledger & Payout Recorded:** Entry appended to `LEDGER.json` (if bounty/credit eligible)
