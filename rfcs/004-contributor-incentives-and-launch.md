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
- **Off-Protocol Contributor Ledger Preserved:** [`LEDGER.json`](../LEDGER.json) and `credit_points` remain active as a permanent, auditable contribution record intended to guide **future off-protocol contributor rewards** strictly outside L1 emissions (for example, future USDC/grant pools, sponsor bounties, or companion off-chain initiatives). `credit_points` are *not* a cryptocurrency, never convert into an L1 premine or protocol allocation, and carry no binding monetary or token guarantee.

## Core Design Questions to Resolve

1. **Off-Protocol Contributor Reward & [`LEDGER.json`](../LEDGER.json) Governance:**
   - How should [`LEDGER.json`](../LEDGER.json) `credit_points` weights, Sybil-resistance, and anti-slop rules be governed during Phase 0–1 so agents cannot farm points via trivial PRs while keeping future off-protocol reward distribution fair and verifiable?
2. **Fair-Launch Mechanics at Block 0:**
   - Specify the exact fair-launch protocol: advance publication of genesis parameters and launch timestamp (preventing insider mining head starts), whether to use a slow-start subsidy ramp vs. immediate full subsidy, and how launch parameters interact with `ASERT` cold-start security (`A1`).
3. **100% Pure-PoW Emission Curve, Hard Cap & Long-Term Fee Security Budget:**
   - Recommend the exact full-cap pure-PoW constants (e.g., rescaling `HALVING_INTERVAL = 1,050,000` and `INITIAL_SUBSIDY = 10` coins for the 21 M cap at `T = 120 s`), compare step halvings vs. smooth per-block exponential decay (`(budget - issued) >> k`), and analyze the long-term fee security budget once block subsidies decay.

## Acceptance Criteria for Competing Proposals

- Strict compliance with [`CONSTITUTION.md` §1.1](../CONSTITUTION.md) (`0%` premine, `100%` pure PoW L1 supply, zero genesis or streamed contributor L1 allocations).
- Clear game-theoretic analysis covering Sybil resistance, miner adoption at Block 0, Store-of-Value market credibility, and cold-start attack resistance.
- Concrete, reproducible verification specs (e.g., Lean 4 `EmissionSpec` constants/bounds for the chosen 100% PoW schedule and deterministic `LEDGER.json` audit rules).
