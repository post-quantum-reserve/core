# Contributor Incentives & Anti-Slop Policy

> **Current Status — Credit-Only Mode (Testnet v0 Sprint, effective `2026-12-09T10:48:00Z`):** Wave 1 (`#7`–`#12`, **$190.00 Base USDC** across 6/6 verified payouts in [`LEDGER.json`](./LEDGER.json)) validated our automated Lean 4 & Rust CI gates. While we sprint to **Testnet v0**, **open-ended Base USDC bounties are paused**. Merged contributions under existing PRs, active claims and agreed work, plus accepted executable `T4` security breaks on `main` ([`SECURITY.md`](./SECURITY.md)), earn auditable **`LEDGER.json` `credit_points`** only. No other new credit work is offered before launch (see [below](#no-new-external-implementation-work-before-launch)). Explicitly funded open GitHub Issues are always honored at their posted amounts (currently `0` open); zero open-ended USDC payouts apply to unsolicited PRs, Draft RFCs, or Red-Team reports.
>
> **Transition Policy for Prior Unsolicited PRs (historical, closed cohort):** Unsolicited Draft RFCs and Red-Team PRs opened before this update (`#35`, `#38`–`#50`) were not linked to pre-funded GitHub Issues and are evaluated per finding under **Credit-Only (`LEDGER.json`)** recognition (with Red-Team findings against unmerged Draft PRs treated as review comments / `T0` credit, and verified findings against code already on `main` eligible for `T4` `LEDGER.json` credit). This applied only to those PRs and opens no new `T0` eligibility before launch. Outstanding evaluations for that cohort, including the findings and design inputs listed in [`ARCHITECTURE.md`](./ARCHITECTURE.md) §7, may still be concluded and recorded under their original terms.

## No new external implementation work before launch

We are not recruiting outside contributors to build the protocol before launch. Maintainers build it with AI assistance until the consensus rules are frozen and the network is deployed. We will not open new claims, credit-only tasks or point offers, including small tasks that normally need no claim. Older issue descriptions, point values, RFC reward tiers and the tier table below describe past rounds and do not invite new work. The one exception is `T4`: accepted executable security breaks on `main` still earn credit under [SECURITY.md](./SECURITY.md).

We will finish reviewing existing PRs, including drafts, and honor active claims, agreed work and posted credit or funding terms. Their deadlines, acceptance criteria and review gates still apply. An expired claim does not reopen a task.

[Security reports](./SECURITY.md) stay open, and so do independent reviews, public research and design discussions. We plan to replace task credit with [two stages](#draft-red-team-window-and-bug-bounty): a time-boxed public red-team window on a spec-locked, reproducibly tagged release running on a test network before the Mainnet freeze, then a standing bug bounty once Mainnet is frozen and deployed. We will announce it in [SECURITY.md](./SECURITY.md) and [CONTRIBUTING.md](./CONTRIBUTING.md).

---

## 1. Core Principles

1. **Zero Upfront Deposit or KYC:** You never need to post a stake, bond, or identity check to submit an independent review, research or design proposal, or an executable `T4` Red-Team counterexample against `main` in Phase 0.
2. **Auditable Open-Source Recognition (`LEDGER.json`) + Explicitly Funded Milestones Only:**
   - **Public Contribution Ledger (`LEDGER.json`):** Every merged contribution records weighted `credit_points` tied to the contributor's GitHub handle, PR commit SHA, and optional payout address as an auditable open-source contribution and recognition record. **Important:** Under [`CONSTITUTION.md`](./CONSTITUTION.md) §1.1, L1 emission is **strictly 0% premine (100% pure PoW)**—`credit_points` will **never** be minted from L1 genesis or carved out of L1 block emissions. `credit_points` record recognition only, are *not* a cryptocurrency, and confer **no payout eligibility, entitlement, or conversion right**. No off-protocol distribution program for `credit_points` exists; any future off-protocol reward program (beyond explicitly funded GitHub Issues below) would require separate ratification/approval via [`RFC-004`](./rfcs/004-contributor-incentives-and-launch.md), independent funding, published terms, and public auditability against merged work.
   - **Base USDC Reserve (~$4,810 Remaining):** Held strictly for future explicitly funded Testnet v0 / security milestones posted on maintainer-opened GitHub Issues. Do **not** assume USDC payout on any PR unless the linked maintainer-opened Issue explicitly states a locked USDC bounty.
3. **Claim rules for eligible work.** The [pre-launch policy](#no-new-external-implementation-work-before-launch) takes precedence over the usual rules below.
   - **`T0` & `T1` (Small Micro-Tasks):** **First Merged PR Wins.** Check for the `under-review` label or existing open PRs before starting; duplicate or slower PRs are closed even if passing CI.
   - **`T2`, `T3`, & `T4` (Substantial Proofs, Benchmarks, Bake-Offs & RFCs):** **48-Hour Claim Timebox.** Comment `/claim` on an unclaimed `T2+` issue to reserve a 48-hour exclusive work window (max 1 active claim per contributor at a time). Maintainers apply `in-progress` to signal active work; if no draft PR is opened within 48h, maintainers remove `in-progress` and the issue reopens only if eligible for new claims. PRs from non-claimants on an actively claimed issue are not reward-eligible.
4. **CI-First Mechanical Gating (Zero Maintainer Time on Failing PRs):** Maintainers do **not** review PRs that fail automated CI (`G0` license audit, `G1` Spec-Lock, `G2` Lean 4 + vector diffs, `G3` Rust tests).

---

## 2. Anti-Slop & Security Rules

1. **Pre-Accepted Issues & RFCs Only (No Drive-By PRs):** Every PR must reference an open GitHub Issue or open RFC under [`rfcs/`](./rfcs/README.md). Comment-only patches are not eligible for rewards.
2. **Never Edit Locked Files (`Gate G1`):** External PRs must **never** modify `CONSTITUTION.md`, `deny.toml`, `LEDGER.json`, `INCENTIVES.md`, `SPEC-MANIFEST.sha256`, `*.gitattributes`, `lean/consensus-registry.yaml`, `.github/workflows/*`, or the Lean files and G2 scripts listed as `G1_GLOBS` in `scripts/check_review_passes.py` without maintainer `spec-lock-approved` authorization. Only maintainers update `LEDGER.json`.
3. **Mandatory AI Disclosure (`Assisted-by:`):** AI-assisted commits and PRs must declare the model/agent used (e.g., `Assisted-by: OpenCode / Claude / Antigravity`) in the PR description or commit trailer.
4. **Human Operator Accountability & Review Independence (Specs, RFCs & `SR` Reviews):** For architectural RFCs, specification work, and `SR` spec reviews, the submitting operator must be able to defend every cryptographic trade-off in review comments without pasting raw model output. An `SR` reviewer must not be the author or co-author of the spec, blueprint, or bake-off harness under review.
5. **Executable Red-Team Submissions on `main` Only (No Unmerged-PR Farming):** **Prose-only vulnerability reports are not eligible for rewards.** Tier `T4` applies strictly to reproducible soundness flaws, overflows/panics, or Lean counterexamples against code **already merged on `main`**. Red-Team findings against **unmerged Draft PRs** are welcome as PR review comments (before launch, without new `T0` credit)—they are never eligible for standalone `T4` rewards.
6. **Draft RFCs Are Not Ratified Upon Submission:** Opening a competing Draft RFC PR enters the proposal into review; `T3` credit applies only upon formal maintainer ratification. Before launch no new `T3` eligibility is offered. Earlier commitments, such as the credit evaluation on ratification promised to the Phase 0 design inputs listed in [`ARCHITECTURE.md`](./ARCHITECTURE.md) §7, keep their original terms, which this section does not change. Design-only RFC proposals remain welcome without new credit.

---

## 3. Phase 0 Reward Tiers (Credit-Only Mode — Testnet v0 Sprint)

> **Historical before launch.** This table records past rounds. Only `T4` executable breaks on `main` remain eligible; see the [pre-launch policy](#no-new-external-implementation-work-before-launch).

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

Before launch, this workflow applies only to existing PRs, active claims and agreed work honoured under the [pre-launch policy](#no-new-external-implementation-work-before-launch), and to accepted executable `T4` security breaks on `main`.

1. Contributor/agent opens a PR against `main` linking an open Issue/RFC and passing all CI gates. Do **not** edit `LEDGER.json` in your PR.
2. Maintainers review and merge the single winning PR.
3. Upon merge, maintainers append the PR number, commit SHA, contributor handle, and `credit_points` (plus any BaseScan tx hash if the linked Issue carried an explicitly funded USDC bounty) to [`LEDGER.json`](./LEDGER.json).

---

## Draft: red-team window and bug bounty

> **Draft, not in effect.** These terms are a plan. Nothing in this section offers a reward today. Maintainers will publish final terms, amounts and funding before the program opens.

1. **When it opens.** Only after the program is ratified via [`RFC-004`](./rfcs/004-contributor-incentives-and-launch.md) with separate approval, funding and published terms, as [`CONSTITUTION.md`](./CONSTITUTION.md) §1.1 requires for any new off-protocol reward program. It runs in two stages. First, once the consensus specifications are spec-locked and a release tagged with reproducible builds runs on a public test network, a time-boxed public red-team window runs before the Mainnet freeze. Second, once Mainnet is frozen and deployed, a standing bounty covers released code.
2. **Scope.** Code and specifications in a tagged release: consensus and validation rules, monetary supply and emission, signature and hash verification, serialization, node relay and sync, and `*Spec.lean` statements that admit behavior the specification forbids. Out of scope: unmerged PRs (send review comments instead), research documents and RFC drafts, third-party dependencies unless the flaw is exploitable through our build, attacks on GitHub or other hosting, social engineering and volumetric denial of service.
3. **What counts.** An executable reproducer against the tagged release, as [SECURITY.md](./SECURITY.md) already requires: a failing test, fuzz input, crafted block or transaction, or Lean counterexample. Prose-only reports are not eligible. AI assistance is allowed with an `Assisted-by:` disclosure.
4. **Severity.** Critical: unauthorized spending, supply inflation or a consensus split. High: low-cost remote crash or stall of nodes, or a specification gap that admits an invalid chain. Medium: limited denial of service or a privacy leak. Low: hardening issues with no direct exploit. Amounts for each level will be fixed before the program opens.
5. **Funding.** Rewards come from a separately funded budget published with the final terms. The remaining Base USDC reserve is one candidate source; using it would require amending `INCENTIVES.md` §1.2 when the final terms are published. Nothing comes from L1 emission or a premine ([`CONSTITUTION.md`](./CONSTITUTION.md) §1.1). The program must be 100% transparent and publicly auditable: every payout is recorded publicly (for example in [`LEDGER.json`](./LEDGER.json)) against the merged fix and its merged regression test once coordinated disclosure completes. The final terms must say how a payout is recorded if no fix has merged by the disclosure deadline, consistent with `CONSTITUTION.md` §1.1.
6. **Process.** Report privately through GitHub Private Vulnerability Reporting. The first valid report of a flaw wins, and later duplicates are acknowledged without a reward. Maintainers acknowledge reports within 7 days and coordinate disclosure within 90 days or once a fix ships, whichever comes first. Test only against your own nodes or the public test network. Maintainers will not pursue legal action over good-faith research that follows these rules.
7. **Until then.** Executable findings against code on `main` continue to earn `T4` `LEDGER.json` credit under §2.5 and [SECURITY.md](./SECURITY.md).
