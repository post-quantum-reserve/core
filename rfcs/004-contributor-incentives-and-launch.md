# RFC-004: Strictly 0%-Premine Fair Launch, Emission Curve & Off-Protocol Contributor Recognition

- **Status:** Open for Proposals (Model A Locked as Constitutional Baseline)
- **Reward Eligibility:** Tier T2 (Mechanism Analysis), Tier T3 (Ratified RFC), Tier T4 (Game-Theoretic Attack / Red-Team)

---

## Problem Statement

We want top cryptographers, protocol engineers, and their autonomous agent swarms to build and formally verify this Layer 1 **before mainnet exists**, using a lean initial USDC budget (~$4,810 remaining) plus auditable long-term recognition—**while maintaining an immaculate, 100% pure Proof-of-Work Layer 1 monetary emission**.

## Settled Constitutional Baseline (Locked)

Under [`CONSTITUTION.md` §1.1](../CONSTITUTION.md), **Model A (Strictly 0% Premine / 100% Pure PoW L1 Emission)** is locked:

- **`supply(0) = 0`, 100% Pure PoW Emission:** Zero genesis allocation and zero streamed or protocol-level L1 coin allocation to founders, VCs, insiders, foundations, or pre-mainnet contributors. Every coin on Layer 1 is emitted exclusively via Proof of Work.
- **`Model B` / `Model B+` Retired:** Genesis Merkle allocations and streamed L1 work pools (including prior drafts `#40`, `#47`, and `#64` proposing a `<= 2.5%` L1 allocation) are permanently retired.
- **Off-Protocol Contributor Ledger Preserved (Recognition Only):** [`LEDGER.json`](../LEDGER.json) and `credit_points` remain active as a permanent, auditable open-source recognition record only. `credit_points` are *not* a cryptocurrency, never convert into an L1 premine or protocol allocation, and confer **no payout eligibility, entitlement, or conversion right**. No off-protocol distribution program currently exists; any new off-protocol contributor reward program (beyond existing explicitly funded GitHub Issue bounties governed by [`INCENTIVES.md`](../INCENTIVES.md)) must remain strictly outside L1 emissions and requires separate ratification/approval via `RFC-004`, independent funding, published terms, and public auditability against merged work.

## Core Design Questions to Resolve

1. **[`LEDGER.json`](../LEDGER.json) Recognition Governance & Optional Off-Protocol Program Criteria:**
   - How should [`LEDGER.json`](../LEDGER.json) `credit_points` weights, Sybil-resistance, and anti-slop rules be governed during Phase 0–1 so agents cannot farm recognition via trivial PRs, and what formal ratification, funding, published-terms, and merged-work audit criteria must any separately proposed off-protocol reward program satisfy (without altering existing explicitly funded GitHub Issue bounty rules under [`INCENTIVES.md`](../INCENTIVES.md))?
2. **Fair-Launch Mechanics at Block 0:**
   - Specify the exact fair-launch protocol: advance publication of genesis parameters and launch timestamp (preventing insider mining head starts), whether to use a slow-start subsidy ramp vs. immediate full subsidy, and how launch parameters interact with `ASERT` cold-start security (`A1`).
3. **100% Pure-PoW Emission Curve, Hard Cap & Long-Term Fee Security Budget:**
   - Recommend the exact full-cap pure-PoW constants (e.g., rescaling `HALVING_INTERVAL = 1,050,000` and `INITIAL_SUBSIDY = 10` coins for the 21 M cap at `T = 120 s`), compare step halvings vs. smooth per-block exponential decay (`(budget - issued) >> k`), and analyze the long-term fee security budget once block subsidies decay.

## Acceptance Criteria for Competing Proposals

- Strict compliance with [`CONSTITUTION.md` §1.1](../CONSTITUTION.md) (`0%` premine, `100%` pure PoW L1 supply, zero genesis or streamed contributor L1 allocations; `credit_points` recognition-only with no implied payout entitlement).
- Clear game-theoretic analysis covering Sybil resistance, miner adoption at Block 0, Store-of-Value market credibility, and cold-start attack resistance.
- Concrete, reproducible verification specs: Lean 4 `EmissionSpec` constants/bounds for the chosen 100% PoW schedule, deterministic `LEDGER.json` audit rules, and—for any proposed off-protocol reward program (beyond existing explicitly funded GitHub Issue bounties under [`INCENTIVES.md`](../INCENTIVES.md))—explicit formal ratification/approval requirements, separate funding and published-terms prerequisites, and public auditability tying every qualifying payout to merged work.
