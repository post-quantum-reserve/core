# RFC-004: Strictly 0%-Premine Fair Launch, Emission Curve & Off-Protocol Contributor Recognition

- **Status:** Open for Proposals (Model A Locked as Constitutional Baseline)
- **Reward Eligibility:** Tier T2 (Mechanism Analysis), Tier T3 (Ratified RFC), Tier T4 (Game-Theoretic Attack / Red-Team)

---

## Problem Statement

We want top cryptographers, protocol engineers, and their autonomous agent swarms to build and formally verify this Layer 1 **before mainnet exists**, using a lean initial USDC budget (~$4,810 remaining) plus auditable long-term recognition—**while maintaining an immaculate, 100% pure Proof-of-Work Layer 1 monetary emission**.

## Settled Constitutional Baseline (Locked)

Under [`CONSTITUTION.md` §§1.1–1.2](../CONSTITUTION.md), **Model A (Strictly 0% Premine / 100% Pure PoW L1 Emission under a Genesis-Fixed Hard Cap)** is locked:

- **`supply(0) = 0`, 100% Pure PoW Emission:** Zero genesis allocation and zero streamed or protocol-level L1 coin allocation to founders, VCs, insiders, foundations, or pre-mainnet contributors. Every coin on Layer 1 is emitted exclusively via Proof of Work.
- **Genesis Boundary (Defined):** `supply(h)` is the total L1 coin supply after the block at height `h` is connected. The genesis block (height `0`) carries **no subsidy** and creates no spendable output, so `supply(0) = 0`. The **first subsidy-bearing height is `1`**. Writing `S(i)` for the 0-indexed emission schedule (today `block_subsidy(i)` in [`emission.rs`](../crates/core-types/src/emission.rs)), the block at height `h ≥ 1` may claim at most `S(h − 1)`, so `supply(h) ≤ S(0) + … + S(h − 1)` (exactly the existing `cumulative_block_supply(h)`). This shift keeps the whole schedule paid by PoW blocks instead of silently dropping `S(0)` at genesis.
- **Hard Cap ≠ Maximum Scheduled Issuance:** [`CONSTITUTION.md` §1.2](../CONSTITUTION.md) locks the requirement for a deterministic, genesis-fixed hard supply cap (`MAX_SUPPLY_CAP`, set to `21,000,000` coins in the current [`emission.rs`](../crates/core-types/src/emission.rs) / `EmissionSpec.lean` prototype baseline; finalizing the exact schedule constants and `MAX_SUPPLY_CAP` for Mainnet remains open under Question 3 below). `MAX_SUPPLY_CAP` is a consensus **upper bound** (`supply(h) ≤ MAX_SUPPLY_CAP` for every `h`), not a promise that `MAX_SUPPLY_CAP` coins will exist. **Maximum scheduled terminal issuance** is `S(0) + S(1) + …`, which integer halving truncates below the cap: today's Bitcoin prototype constants give 20,999,999.9769 coins (2,099,999,997,690,000 base units), and the `1,050,000`-block / `10`-coin rescaling example gives **20,999,999.8635 coins** (2,099,999,986,350,000 base units). Actual issued supply is bounded above by this scheduled total and is lower whenever a miner claims less than the permitted block subsidy.
- **`Model B` / `Model B+` Retired:** Genesis Merkle allocations and streamed L1 work pools (including prior drafts `#40`, `#47`, and `#64` proposing a `<= 2.5%` L1 allocation) are permanently retired.
- **Off-Protocol Contributor Ledger Preserved (Recognition Only):** [`LEDGER.json`](../LEDGER.json) and `credit_points` remain active as a permanent, auditable open-source recognition record only. `credit_points` are *not* a cryptocurrency, never convert into an L1 premine or protocol allocation, and confer **no payout eligibility, entitlement, or conversion right**. No off-protocol distribution program currently exists; any new off-protocol contributor reward program (beyond existing explicitly funded GitHub Issue bounties governed by [`INCENTIVES.md`](../INCENTIVES.md)) must remain strictly outside L1 emissions and requires separate ratification/approval via `RFC-004`, independent funding, published terms, and public auditability against merged work.

## Core Design Questions to Resolve

1. **[`LEDGER.json`](../LEDGER.json) Recognition Governance & Optional Off-Protocol Program Criteria:**
   - How should [`LEDGER.json`](../LEDGER.json) `credit_points` weights, Sybil-resistance, and anti-slop rules be governed during Phase 0–1 so agents cannot farm recognition via trivial PRs, and what formal ratification, funding, published-terms, and merged-work audit criteria must any separately proposed off-protocol reward program satisfy (without altering existing explicitly funded GitHub Issue bounty rules under [`INCENTIVES.md`](../INCENTIVES.md))?
2. **Fair-Launch Mechanics at Block 0:**
   - Specify the exact fair-launch protocol: advance publication of genesis parameters and launch timestamp (preventing insider mining head starts), whether to use a slow-start subsidy ramp vs. immediate full subsidy, and how launch parameters interact with `ASERT` cold-start security (`A1`).
3. **100% Pure-PoW Emission Curve, Hard Cap & Long-Term Fee Security Budget:**
   - Recommend the exact pure-PoW schedule constants and genesis-fixed `MAX_SUPPLY_CAP` (e.g., retaining the 21 M baseline cap while rescaling `HALVING_INTERVAL = 1,050,000` and `INITIAL_SUBSIDY = 10` coins at `T = 120 s`, giving maximum scheduled terminal issuance of 20,999,999.8635 coins), compare step halvings vs. smooth per-block exponential decay (`(budget - scheduled) >> k`, where `scheduled` is cumulative scheduled subsidy prior to that height, independent of actual miner claims), and analyze the long-term fee security budget once block subsidies decay.

## Acceptance Criteria for Competing Proposals

- Strict compliance with [`CONSTITUTION.md` §§1.1–1.2](../CONSTITUTION.md) (`0%` premine, `100%` pure PoW L1 supply, zero genesis or streamed contributor L1 allocations, genesis-fixed hard supply cap; `credit_points` recognition-only with no implied payout entitlement).
- Clear game-theoretic analysis covering Sybil resistance, miner adoption at Block 0, Store-of-Value market credibility, and cold-start attack resistance.
- Exact maximum scheduled terminal issuance for the chosen schedule, stated in base units and defined separately from `MAX_SUPPLY_CAP` (the genesis-fixed cap is an upper bound that the scheduled sum must satisfy via `≤ MAX_SUPPLY_CAP`; equality is permitted if a proposal sets its cap to the exact scheduled sum, but never assumed).
- Concrete, reproducible verification specs: Lean 4 `EmissionSpec` constants/bounds for the chosen 100% PoW schedule, including a genesis-boundary theorem (e.g. a height-indexed `subsidyAt` with `subsidyAt 0 = 0` and `subsidyAt (h + 1) = blockSubsidy h`, so cumulative **scheduled** subsidy through height `h` equals `cumulativeBlockSupply h`, bounding actual issued supply `supply(h) ≤ cumulativeBlockSupply h` when miners underclaim) and a maximum-scheduled-issuance equality with its `≤ maxSupplyCap` bound; matching Rust tests and `vectors/verified_vectors.json` entries for heights `0`, `1`, and the last subsidy-bearing height; deterministic `LEDGER.json` audit rules, and—for any proposed off-protocol reward program (beyond existing explicitly funded GitHub Issue bounties under [`INCENTIVES.md`](../INCENTIVES.md))—explicit formal ratification/approval requirements, separate funding and published-terms prerequisites, and public auditability tying every qualifying payout to merged work.
