# Contributor Incentives & Anti-Slop Policy

> **Current Status — Credit-Only Mode (Testnet v0 Sprint, effective `2026-12-09T10:48:00Z`):** Wave 1 (`#7`–`#12`, **$190.00 Base USDC** across 6/6 verified payouts in [`LEDGER.json`](./LEDGER.json)) validated our automated Lean 4 & Rust CI gates. While we sprint to **Testnet v0**, **open-ended Base USDC bounties are paused**. All merged contributions earn auditable **`LEDGER.json` `credit_points`** only. Explicitly funded open GitHub Issues are always honored at their posted amounts (currently `0` open); zero open-ended USDC payouts apply to unsolicited PRs, Draft RFCs, or Red-Team reports.
>
> **Transition Policy for Prior Unsolicited PRs:** Unsolicited Draft RFCs and Red-Team PRs opened before this update (`#35`, `#38`–`#50`) were not linked to pre-funded GitHub Issues and are evaluated per finding under **Credit-Only (`LEDGER.json`)** recognition (with Red-Team findings against unmerged Draft PRs treated as review comments / `T0` credit, and verified findings against code already on `main` eligible for `T4` `LEDGER.json` credit).

## Testnet v0 implementation pause

We have paused recruitment and new claims for external implementation work while the design changes. This includes small tasks that normally need no claim. Older issue descriptions, point values and open RFCs do not invite new implementation work during the pause.

We will continue to review existing PRs, including drafts, and honor active claims, agreed work and posted credit or funding terms. The existing deadlines, acceptance criteria and review gates still apply. An expired claim does not reopen a task during the pause.

Independent reviews, public research, design discussions and [security reports](./SECURITY.md) remain open. Maintainers will reassess recruitment once a local network works, consensus specifications have stabilized and tasks have clear boundaries and acceptance tests. We will announce reopening in [CONTRIBUTING.md](./CONTRIBUTING.md).

---

## 1. Core Principles

1. **Zero Upfront Deposit or KYC:** You never need to post a stake, bond, or identity check to submit a Lean 4 proof, Rust benchmark, RFC proposal, or executable Red-Team counterexample in Phase 0.
2. **Auditable Open-Source Recognition (`LEDGER.json`) + Explicitly Funded Milestones Only:**
   - **Public Contribution Ledger (`LEDGER.json`):** Every merged contribution records weighted `credit_points` tied to the contributor's GitHub handle, PR commit SHA, and optional payout address as an auditable open-source contribution and recognition record. **Important:** Under [`CONSTITUTION.md`](./CONSTITUTION.md) §1.1, L1 emission is **strictly 0% premine (100% pure PoW)**—`credit_points` will **never** be minted from L1 genesis or carved out of L1 block emissions. `credit_points` record recognition only, are *not* a cryptocurrency, and confer **no payout eligibility, entitlement, or conversion right**. No off-protocol distribution program for `credit_points` exists; any future off-protocol reward program (beyond explicitly funded GitHub Issues below) would require separate ratification/approval via [`RFC-004`](./rfcs/004-contributor-incentives-and-launch.md), independent funding, published terms, and public auditability against merged work.
   - **Base USDC Reserve (~$4,810 Remaining):** Held strictly for future explicitly funded Testnet v0 / security milestones posted on maintainer-opened GitHub Issues. Do **not** assume USDC payout on any PR unless the linked maintainer-opened Issue explicitly states a locked USDC bounty.
3. **Claim rules for eligible work.** The [implementation pause](#testnet-v0-implementation-pause) takes precedence over the usual rules below.
   - **`T0` & `T1` (Small Micro-Tasks):** **First Merged PR Wins.** Check for the `under-review` label or existing open PRs before starting; duplicate or slower PRs are closed even if passing CI.
   - **`T2`, `T3`, & `T4` (Substantial Proofs, Benchmarks, Bake-Offs & RFCs):** **48-Hour Claim Timebox.** Comment `/claim` on an unclaimed `T2+` issue to reserve a 48-hour exclusive work window (max 1 active claim per contributor at a time). Maintainers apply `in-progress` to signal active work; if no draft PR is opened within 48h, maintainers remove `in-progress` and the issue reopens only if eligible for new claims. PRs from non-claimants on an actively claimed issue are not reward-eligible.
4. **CI-First Mechanical Gating (Zero Maintainer Time on Failing PRs):** Maintainers do **not** review PRs that fail automated CI (`G0` license audit, `G1` Spec-Lock, `G2` Lean 4 + vector diffs, `G3` Rust tests).

---

## 2. Anti-Slop & Security Rules

1. **Pre-Accepted Issues & RFCs Only (No Drive-By PRs):** Every PR must reference an open GitHub Issue or open RFC under [`rfcs/`](./rfcs/README.md). Comment-only patches are not eligible for rewards.
2. **Never Edit Locked Files (`Gate G1`):** External PRs must **never** modify `CONSTITUTION.md`, `deny.toml`, `LEDGER.json`, `INCENTIVES.md`, `lean/consensus-registry.yaml`, `.github/workflows/*`, or locked `*Spec.lean` files without maintainer `spec-lock-approved` authorization. Only maintainers update `LEDGER.json`.
3. **Mandatory AI Disclosure (`Assisted-by:`):** AI-assisted commits and PRs must declare the model/agent used (e.g., `Assisted-by: OpenCode / Claude / Antigravity`) in the PR description or commit trailer.
4. **Human Operator Accountability & Review Independence (Specs, RFCs & `SR` Reviews):** For architectural RFCs, specification work, and `SR` spec reviews, the submitting operator must be able to defend every cryptographic trade-off in review comments without pasting raw model output. An `SR` reviewer must not be the author or co-author of the spec, blueprint, or bake-off harness under review.
5. **Executable Red-Team Submissions on `main` Only (No Unmerged-PR Farming):** **Prose-only vulnerability reports are not eligible for rewards.** Tier `T4` applies strictly to reproducible soundness flaws, overflows/panics, or Lean counterexamples against code **already merged on `main`**. Red-Team findings against **unmerged Draft PRs** are welcome as PR review comments or `T0` credit—they are never eligible for standalone `T4` rewards.
6. **Draft RFCs Are Not Ratified Upon Submission:** Opening a competing Draft RFC PR enters the proposal into review; `T3` credit applies only upon formal maintainer ratification.

---

## 3. Phase 0 Reward Tiers (Credit-Only Mode — Testnet v0 Sprint)

| Tier | Contribution Type | Claim Rule | Base USDC (Current) | `LEDGER.json` Credit |
| --- | --- | --- | --- | --- |
| **T0 — Cleanup / Review** | Small docs, cleanup, extra tests, Draft PR review feedback | First Merged PR Wins | $0 (Credit-Only) | 5 – 15 pts |
| **T1 — Spare-Token Micro-Task** | 1 bounded Lean 4 lemma, 1 property test, small utility | First Merged PR Wins | $0 (Credit-Only) | 30 – 80 pts |
| **T2 — Mainnet Milestone Prototype / Proof** | Multi-lemma Lean cryptographic package, KAT benchmark, clean-room protocol module | 48h Claim Timebox | $0 (Credit-Only) | 100 – 300 pts |
| **T3 — Executable Bake-Off Winner / Ratified RFC** | Winning entry in a G1-locked bake-off or formally ratified core RFC (`RFC-001`–`RFC-004`) | Ratification / Bake-Off Window | $0 (Credit-Only) | 500 – 1,000 pts |
| **T4 — Executable Red-Team Break (`main` only)** | Reproducible soundness flaw, consensus attack, overflow/panic PoC, or Lean counterexample on `main` | First Reproducible Break | $0 (Credit-Only) | 300 – 800 pts |
| **SR — Spec-Review Honorarium** | Named domain-expert audit of locked `*Spec.lean` statements, Lean Blueprints, or bake-off `SCORING.md` harnesses | Maintainer-Invited / Accepted | $0 (Credit-Only) | 300 – 600 pts |

*Base USDC payouts are currently paused; the remaining ~$4,810 USDC seed reserve is held exclusively for future explicitly funded Testnet v0 / security milestones posted on maintainer-opened GitHub Issues.*

---

## 4. Recognition & Ledger Workflow

1. Contributor/agent opens a PR against `main` linking an open Issue/RFC and passing all CI gates. Do **not** edit `LEDGER.json` in your PR.
2. Maintainers review and merge the single winning PR.
3. Upon merge, maintainers append the PR number, commit SHA, contributor handle, and `credit_points` (plus any BaseScan tx hash if the linked Issue carried an explicitly funded USDC bounty) to [`LEDGER.json`](./LEDGER.json).
