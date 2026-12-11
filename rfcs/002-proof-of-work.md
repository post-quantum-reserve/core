# RFC-002: Proof of Work & "AI-Safe" Hardware Security

- **Status:** Open for Proposals
- **Reward Eligibility:** Tier T2 (Benchmarks/Models), Tier T3 (Ratified RFC), Tier T4 (Executable Red-Team Breaks)

---

## Problem Statement

For a decentralized Store of Value in an era of massive AI datacenters, Proof of Work must anchor consensus to unforgeable physical energy cost while minimizing the risk of 51% censorship attacks.

## Core Design Questions to Resolve

1. **Dedicated-ASIC Hash PoW vs. Memory-Hard / GPU PoW:**
   - **The Hyperscaler Attack Problem:** If PoW targets general-purpose HBM GPUs, AI hyperscalers own vast fleets of idle GPU capacity that could 51%-attack the chain with zero capital loss (they simply return to serving inference afterward).
   - **The Dedicated-ASIC Trade-Off:** Pure hash PoW (e.g., SHA-3 / BLAKE3 / double-hash) encourages single-purpose ASICs where attackers have massive capital skin-in-the-game, and provides O(1) microsecond header verification on commodity devices—at the cost of initial ASIC manufacturing centralization.
   - Which direction (or hybrid/asymmetric construction) is strictly safer for a 50-year Store of Value?
2. **Quantum Resistance of PoW:**
   - Account for Grover's algorithm quadratic speedup on hash preimages and confirm appropriate target bit-strength / difficulty scaling.
3. **Light-Client & Commodity Node Verification:**
   - Every header PoW check must be fast and low-memory for verifying full nodes and light clients (if any memory-hard PoW is proposed, it MUST specify an asymmetric light-verification proof).

## Open Problem: Elastic HBM GPU Participation Without Existential Integrity Risk

> **Scope note:** This section states an open design problem only and **intentionally proposes no solutions**. Four zero-consensus-change baselines ("Easy Wins" A–D), empirical lessons from 2024–2026 GPU/HBM launches, and one consensus candidate construction — all for discussion only — follow in separate sections below.

### Motivation & Opportunity

Modern AI infrastructure — hyperscalers, neoclouds, sovereign clusters, and independent datacenter operators — operates vast, globally distributed fleets of HBM-equipped GPUs whose utilization fluctuates significantly across time-of-day, training schedules, and inference demand cycles.

Leaving this entire hardware class permanently outside the protocol may be a missed opportunity:
- **Elastic Compute Floor:** Whenever mining yield temporarily exceeds training or inference yield, idle or under-utilized HBM GPUs have a natural economic incentive to point at the network — analogous to how specialized ASICs absorb curtailed electricity.
- **Day-0 Hardware Breadth & Distribution:** Modern HBM GPUs are already manufactured and deployed at scale worldwide, offering immediate participation without waiting for a single-purpose ASIC supply chain to mature.

### The Core Security & Economic Tension

Any design that allows general-purpose HBM GPUs to mine profitably during idle windows operates in a structurally hostile regime:

1. **Massive External Overhang (`H_external ≫ H_honest`):** Because AI training and inference usually outbid mining, only a small fraction of global HBM GPUs will mine at steady state. The idle or divertible external HBM fleet remains orders of magnitude larger than the honest mining fleet.
2. **Zero Hardware Capex Loss on Attack:** Unlike single-purpose ASICs — whose hardware value collapses if the underlying chain is destroyed — HBM GPUs retain full resale and AI-workload value after an attack. An adversary who diverts a small slice of global HBM capacity to execute a deep double-spend reorg or censorship campaign suffers virtually zero hardware depreciation.
3. **Extreme Hashrate Volatility & Liveness Coupling:** Elastic GPU fleets enter and exit abruptly as inference/training pricing shifts. Rapid swings must not destabilize block cadence, fee markets, or chain liveness if nearly all elastic GPUs depart simultaneously during an AI demand spike.

### Problem Statement

> **Can a consensus and Proof-of-Work design incentivize modern HBM GPUs (including hyperscalers and neoclouds) to opportunistically mine whenever mining yield exceeds training/inference yield, while ensuring that even an adversary controlling an overwhelming share of global HBM GPU capacity poses no existential risk to blockchain integrity, reorg resistance, or liveness?**

Equivalently, if no construction can satisfy this simultaneously with the constraints below, can we establish a tight **impossibility result or quantitative trade-off bound** showing why excluding HBM GPUs is strictly safer?

This reopens alternatives that [`ARCHITECTURE.md` §6](../ARCHITECTURE.md#6-rejected-alternatives) rejected (*Hybrid GPU/HBM PoW + bonded finality*, *Pure GPU / memory-hard PoW without finality*, *"Useful work" PoW*) and touches the cold-start window in §5 Q1 and adversary A1. A positive answer must explain why the precedents behind those rejections (ETC, BTG and VTC rented-hashpower attacks) do not apply to it.

### Non-Negotiable Constraints ([`CONSTITUTION.md`](../CONSTITUTION.md) and [`ARCHITECTURE.md`](../ARCHITECTURE.md))

Any answer to this problem — whether a positive construction or an impossibility bound — must operate strictly within the following constraints:

1. **No Staking, Validator Sets, or Weak Subjectivity (implied by Constitution `§1.3`, `§2.2`):** Must not rely on bonded stake, validator committees, slashing, rolling checkpoints, or social finality. Synchronization from genesis must remain purely objective and permissionless.
2. **Permanent L1 Ossification (`§1.3`):** Must be safe to freeze permanently at mainnet with zero admin keys, zero on-chain governance, and zero algorithm-switching hard forks — including across multi-decade hardware evolution (future HBM generations and specialized silicon).
3. **Commodity `O(1)` Verification & Quantum Safety (`§1.4`, `§2.1`, `§2.3`):** Block and header verification must remain fast and low-memory on commodity full nodes and light clients, using only post-quantum-safe primitives and zero trusted setup.
4. **Honest Security-Budget Accounting (ARCHITECTURE `§4.3`):** Any mechanism that directs issuance or fees toward elastic HBM hardware must account for whether doing so dilutes the steady-state security budget against non-HBM adversaries, and must preserve liveness if 100% of elastic HBM capacity exits abruptly.
5. **No Subsidized-Attack Paradox (ARCHITECTURE `§6`):** Any claim involving "useful" AI work must address bit-exact determinism, `O(1)` verification, and the fact that an attacker forging a competing chain receives the same useful-work subsidy as honest miners.

### Quantitative Target (makes the Problem Statement falsifiable)

To be checkable under Constitution §2.2, a positive construction or an impossibility bound must be stated against these parameters:

| Symbol | Meaning |
| --- | --- |
| `α_H` | Adversary's fraction of the HBM capacity that could mine the HBM puzzle (up to `1.0`: "overwhelming share") |
| `α_A` | Adversary's fraction of dedicated (ASIC / SHA3) hashrate |
| `t` | Hours of rented or diverted capacity |
| `k`, `ε` | A `k`-deep reorg must succeed with probability `≤ ε` |
| `C` | Adversary's cost, including forgone AI revenue for `t` hours (ARCHITECTURE A1: no hardware capex is lost) |
| `δ` | Fraction of elastic HBM capacity that exits within one ASERT half-life |

**Integrity target:** for every `α_H ∈ [0, 1]`, the reorg probability for given `(α_A, k)` is no greater than it would be if no HBM capacity existed. **Liveness target:** at `δ = 1`, block cadence and validity are unaffected.

---

## Zero-Consensus-Change Baselines ("Easy Wins" A–D)

Before adding any permanent L1 consensus rules, second DAAs, or subsidy splits, four **100% off-consensus** paths put modern GPUs — and specifically high-capacity, multi-`TB/s` HBM GPUs in **C** and **D** — to high-value work with zero added consensus soundness or reorg risk. Competing proposals should treat **Easy Wins A–D** as the baseline to beat:

1. **Easy Win A — Off-Consensus Per-Block STARK Witness Compression for Sync & Constrained Relay ([Draft PR #103](https://github.com/post-quantum-reserve/core/pull/103) Stage 1, `RFC-003`):**
   - **How it works:** Consensus signatures remain raw `SLH-DSA` (`ARCHITECTURE.md` §3–§4.1), while GPUs generate `Mersenne31` Circle-STARK proofs **off-consensus** aggregating `7,856 B` signatures for fast initial block download (IBD), light clients, and constrained-link (`A3` / LEO satellite) block relay (~4–7× smaller payloads).
   - **Why it is an easy win:** Zero consensus soundness risk, zero PoW security-budget dilution, zero new `*Spec.lean` blockers for Testnet v0, and zero Mainnet ossification lock-in — while directly leveraging [`lean/mersenne31`](../lean/mersenne31) and producing real benchmarks to decide later whether consensus-level aggregation (PR #103 Stage 2) is worth its `ARCHITECTURE.md` §8 Lean proof bar.
   - **Hardware profile & scope limit:** Small batches fit in `16–24 GB` GDDR VRAM (currently compute-bound: `B200` HBM3e measured ~1.3× `RTX 5090` GDDR7 in RISC Zero), absorbing tens to low hundreds of GPUs rather than gigawatt-scale hyperscaler fleets.

2. **Easy Win B — Official Day-0 Open-Source GPU Kernel for the Cold-Start Window ([Issue #95](https://github.com/post-quantum-reserve/core/issues/95)):**
   - **How it works:** Under a fresh two-family hash PoW (`SHA3-256(BLAKE3(header))`), zero dedicated ASICs exist at launch. Shipping a fast, permissively licensed (`MIT OR Apache-2.0`) CUDA/ROCm reference miner in `#95` lets idle datacenter/HBM GPUs mine the chain directly during the 6–18 month cold-start window — collapsing any private stealth-kernel discount — and naturally hands off to sunk-cost ASICs as value-at-stake grows.
   - **Why it is an easy win:** Zero extra consensus rules, zero second DAA, zero subsidy split, and zero permanent L1 complexity.
   - **Hardware profile & scope limit:** Temporary cold-start participation (ending once dedicated ASICs dominate); `A1` cold-start rental exposure still applies to the baseline PoW during that window.

3. **Easy Win C — HBM-Resident Recursive "Genesis-to-Tip" Chain Proofs Replacing Trusted `AssumeUTXO` ([Issue #96](https://github.com/post-quantum-reserve/core/issues/96) & [`RFC-003`](./003-pq-cryptography-and-privacy.md)):**
   - **How it works:** Instead of Bitcoin-style developer-hardcoded `AssumeUTXO` snapshot hashes (which introduce human trust), off-peak HBM nodes incrementally fold a **whole-chain recursive Circle-STARK** (`Block 0 → Tip H`: header chain, 256-bit ASERT cumulative work, UTXO commitment transitions, value conservation, and historical `SLH-DSA` witnesses) so any fresh node, mobile cold vault, Starlink terminal, or ephemeral AI agent (`#96`) can verify mathematical Block-0 finality + the live UTXO root in ~15 ms (`< 500 KB` proof).
   - **Why HBM specifically dominates:** Unlike small mempool batches (Easy Win A), whole-epoch / whole-chain recursive folding + large UTXO Merkle commitment sweeps require **`40–150+ GB` active trace working sets** and multi-`TB/s` memory bandwidth. Consumer `16–24 GB` GPUs spill over `~64 GB/s` PCIe and stall, whereas `80–192 GB` HBM3e/HBM4 GPUs (`3.35–7.7 TB/s`) keep the entire recursive trace resident in HBM.
   - **Why it is an easy win:** 100% off-consensus; archival nodes still validate raw blocks from genesis, zero new L1 attack surface, funded naturally by wallet/exchange/agent-RPC operators during off-peak GPU windows.

4. **Easy Win D — HBM-Bandwidth Private Information Retrieval (PIR) for Zero-Leakage Wallet & Agent UTXO Queries ([`RFC-003`](./003-pq-cryptography-and-privacy.md)):**
   - **How it works:** Transparent UTXOs preserve trivial supply auditability (`sum(UTXOs) ≤ 21M`, zero ZK-inflation risk), but light wallets and AI agents normally leak their IP-to-address net worth when querying RPC/Electrum servers. Post-quantum **PIR** servers pin the entire multi-gigabyte authenticated UTXO + domain-Merkle-proof table inside HBM and stream a full-database linear scan per query batch so clients retrieve balances and spendable UTXOs with **zero metadata leakage**.
   - **Why HBM specifically dominates:** Answering PIR queries is almost purely **memory-capacity + linear memory-bandwidth (`TB/s`) bound**: an `80–192 GB` HBM GPU (`4.8–7.7 TB/s` on H200/B200) scans a `50 GB` authenticated UTXO table in `~7–10 ms` (~30–50× faster than DDR5 CPUs, and impossible in-VRAM on `16–24 GB` consumer cards).
   - **Why it is an easy win:** 100% off-consensus and **trustless** — every PIR response carries a domain-separated Merkle proof against the header commitment, so an untrusted HBM operator cannot spoof balances or censor invisibly, while earning off-chain query fees/micropayments.

*(Off-chain development corollary — [`#94` `pqr-formal-bench`](https://github.com/post-quantum-reserve/core/issues/94): packaging a 1-command container for idle HBM clusters running open-weight formal-prover LLMs also converts off-peak HBM inference directly into Lean-kernel-verified `*Proofs.lean` and executable `T4` counterexamples, with zero runtime consensus coupling.)*

> **Decision bar for consensus-level GPU mechanisms:** Any proposal that adds permanent L1 consensus rules for GPUs (such as the *Reward-Only HBM Shares* candidate below, or PR #103 Stage 2) should show clear net value **above** shipping **Easy Wins A–D** alone, after pricing in fixed-budget `A1` security dilution and `ARCHITECTURE.md` §8 formal-verification surface.

---

## Empirical Lessons from Recent GPU & HBM Blockchain Launches (2024–2026)

Recent launches targeting GPUs, ZK provers, and AI accelerators provide concrete empirical bounds on what survives contact with hardware markets:

| Launch / Benchmark | Mechanism Tried | Observed Outcome (2024–2026) | Lesson / Reusable Idea for PQR |
| --- | --- | --- | --- |
| **Aleo** (Mainnet Sept 2024 → 2026) | PoS validators + GPU zkSNARK "Coinbase Puzzle" (`PoSW`); >100k GPUs at launch | Dedicated zkSNARK ASICs (`Goldshell AE Box`/`AE Max`, `IceRiver AE0`/`AE3`) arrived by early 2025 (~6 months), 5×'ing hashrate and pricing GPUs below electricity. `ARC-46` (Aug 2025) then required escalating staked `ALEO` per solution, centralizing mining into capital-gated pools; a March 2026 puzzle update idled ASICs awaiting vendor firmware. | **Warning:** Fixed algebraic puzzles (`MSM`/`NTT`) get ASIC'd rapidly; bolting staking onto PoW (`ARC-46`) or tweaking puzzles post-launch breaks permissionlessness and ossification. |
| **Pearl Research** (2026) & **Nockchain** (May 2025 `ZK-PoW` + Aug 2026 `30% AI-PoW`) | **Pearl** (`ePrint 2025/685` variant) uses `FP8 (E4M3)` matrix multiplication; **Nockchain** mines STARK proofs + a 30% matmul `AI-PoW` lane | Cryptographic review (Oct 2026) noted `FP8` tensor rounding is bit-exact only on whitelisted NVIDIA silicon (breaking vendor neutrality). Nockchain's `AI-PoW` hit the **"usefulness gap"** (verifies *a* matrix was multiplied, not paid customer demand, so miners grind arbitrary matrices like nonces) alongside Year-1 emission/consensus churn. | **Validates `ARCHITECTURE.md` §6:** Floating-point / matmul PoW fails cross-vendor determinism, `O(1)` verification, and permanent L1 ossification. |
| **Quantus (`QTC`)** (Mainnet Sept 2026) | PQ PoW L1 (`ML-DSA` lattice sigs, 21M cap) mined on GPUs via `Poseidon2-Goldilocks` | Strong initial GPU participation, **but** 27% insider genesis premine, reliance on a young algebraic hash (`Poseidon2`), and >50% single-address block share observed in Oct 2026. | **Reusable idea:** Smooth per-block emission decay `(cap − supply) / K` without halving cliffs (aligned with `#92`), and evaluating strictly minimal time-delayed cold-vault spend rules under `RFC-003`. |
| **Quai Network** (Mainnet Feb 2025; Dec 2025 `SOAP` + `Workshares`) | Multi-algo `KawPoW` (GPU) + `SHA-256`/`Scrypt` sub-block workshares | Required repeated hard forks (`SOAP`, `Singularity`, `Polaris` through Oct 2026) to retune monetary policy and workshare caps — incompatible as a whole with Day-1 ossification. | **Two high-value primitives to study:** (1) **PoEM** (*Proof-of-Entropy-Minima*: fixed-point `−log₂(hash)` intrinsic block weight eliminating fork ties and cutting selfish-mining edges, relevant to `RFC-001`); (2) **Proportional Reward Splitting (PRS, AFT 2026)** for withholding-resistant sub-block workshare payouts. |
| **Monero `RandomX` & Memory-Hard Survey** (Logos July 2026) | CPU/memory-latency PoW (`RandomX`, 2019) vs. DRAM-bandwidth PoW (`Ethash` / `Cuckatoo`) | Commercial `RandomX` ASICs (`Antminer X5`/`X9`, `Pinecone R1X`) shipped in 2024–2026 (~5× J/H, ~35× throughput/box), ending a ~5-year moat. | **Hardware law:** Compute-clever "ASIC resistance" is temporary; the only physical axis where custom silicon cannot beat GPUs by 10–100× is **large off-chip HBM capacity + `TB/s` bandwidth**, where an ASIC pays the same HBM stack BOM as an AI GPU. |

---

## Candidate Construction for Discussion: Reward-Only HBM Shares

> **Status:** A proposal for discussion. It is not a decision, it changes no consensus code, and it does not ratify anything. It exists so the Open Problem above has one concrete consensus construction to attack alongside the zero-consensus baselines above.

### Relation to ARCHITECTURE.md §6

[`ARCHITECTURE.md` §6](../ARCHITECTURE.md#6-rejected-alternatives) rejects three nearby designs. This candidate has to say why each rejection does not apply:

| §6 rejection | Why this candidate differs |
| --- | --- |
| **Hybrid GPU/HBM PoW + bonded (staked) finality** | No stake, no validator set, no slashing, no checkpoints. HBM work earns issuance and has **no role in fork choice**, so there is nothing to finalize and no weak subjectivity. |
| **Pure GPU / memory-hard PoW without finality** (ETC, BTG, VTC rented-hashpower attacks) | Those attacks worked because rented GPU work *was* the chain weight. Here HBM work carries **zero** chain weight, so renting any `α_H` buys no reorg capability. |
| **"Useful work" PoW** | The HBM puzzle is an ordinary deterministic memory-hard PoW, not AI work. A forger who includes HBM shares on a competing chain gains reward on that chain but no weight. |

It does **not** address §5 Q1 (cold-start of the SHA3 side): Keccak still runs on GPUs before ASICs exist, and A1 still applies to the ASIC side during that window.

### Mechanism

1. **Chain weight stays ASIC-only.** Blocks are found with the baseline hash PoW (§3 of ARCHITECTURE: `SHA3-256` or `SHA3-256(BLAKE3(·))`). Fork choice is heaviest cumulative *block* work, exactly as today.
2. **HBM shares.** A separate memory-hard puzzle with cheap asymmetric verification (for example a Cuckatoo-style cycle proof; the choice is open) yields *shares*. Each share commits to a recent block hash (within the last `w` blocks, so it cannot be precomputed and A3 participants are not penalized for latency) and to a payout script. *(Stateless simplification to evaluate: fixing `w = 1` — committing strictly to `header.prev_hash` with canonical intra-block ordering and no duplicates — eliminates all cross-block accepted-share state and reorg rollback accounting at the cost of higher stale-share rate.)*
3. **Inclusion.** A block may include up to `N_max` shares. Shares add nothing to the block's work or the chain's weight.
4. **Issuance split.** A fixed fraction `s` of each block's subsidy is paid to included shares, the rest `(1 − s)` plus all fees go to the block producer. Starting range for discussion: `s = 0.20–0.30`.
5. **Share difficulty & empty-window rule.** A second difficulty target adjusts so that roughly `N_target` shares are produced per block, with an explicit bounded, deterministic decay rule across consecutive zero-share windows (`δ = 1`). Subsidy reserved for shares that are not included is **not minted** (treating `EmissionSpec.cumulativeBlockSupply` as a hard deterministic ceiling rather than exact minted supply, unless an explicit unclaimed-reward disposition is specified under `RFC-004`), so `coinbase ≤ subsidy + fees` holds per block and the cap is never exceeded.
6. **Optional sunset.** `s` may decay to `0` on a fixed schedule committed at genesis (for example after the first one or two halvings). This makes the HBM side a distribution mechanism for the early era, and removes it from the long-run, fee-only security budget (ARCHITECTURE §4.3).

### Why this targets the HBM threat

- **Rental attacks (A1, zero capex loss).** With HBM at zero weight, the success probability of a `k`-deep reorg at fixed `α_A` depends only on `α_A`: `P_reorg(k; α_A, α_H) = P_reorg(k; α_A, 0)`. An adversary holding `α_H = 1.0` for any `t` can capture at most the share fraction `s` of subsidy for that period (that is honest mining, not an attack), and cannot reorg or censor blocks.
- **Vendor concentration.** HBM supply comes from three vendors. If that supply chain fails or is captured, only the share reward is affected. Chain security does not depend on HBM at all.
- **Volatility and liveness (`δ = 1`).** If every GPU leaves during an AI demand spike, blocks keep coming at the ASIC rate. The share difficulty decays deterministically and the unclaimed share subsidy is simply not minted.

So the construction aims for the integrity and liveness targets above **by giving up** on HBM contributing to security. HBM participation buys distribution and an elastic participation floor, not hashrate security.

### Variants considered and not recommended

- **Dual-weight fork choice** (a reorg must out-work the honest chain on *both* ASIC and HBM work). This is what "a majority of both" suggests, but it fails the liveness target: if HBM exits (`δ = 1`) or an HBM-majority adversary withholds shares, honest blocks stop accumulating HBM weight and the chain stalls or becomes attackable on the HBM axis. It also adds a second fork-choice dimension to prove.
- **Multi-algorithm chain weight** (blocks found by either algorithm, as in DigiByte or Myriad). An HBM adversary then contributes directly to chain weight, which reopens the §6 rented-hashpower rejection. Verge (2018) was attacked through its multi-algorithm difficulty and timestamp handling.

### Costs and open risks

1. **Security-budget dilution (at fixed real-world attack budget).** During the subsidy era the ASIC side earns `(1 − s)` of subsidy. Even though `P_reorg` is unchanged at fixed `α_A`, if honest baseline-PoW expenditure scales with `(1 − s)` revenue, the **same external rental/attack budget `$B` for duration `t` buys a larger share `α_A`** than in an `s = 0` baseline (including during cold start when HBM-capable GPUs can also run the baseline hash PoW). Constraint 4 requires comparing at equal real-world budget, not only fixed `α_A`.
2. **Consensus complexity.** New rules: share format, share validity, canonical share identity and deduplication (branch-local state + reorg rollback if `w > 1`, or stateless intra-block uniqueness if `w = 1`), a second difficulty target with empty-window rules, the subsidy split, and the non-minting ceiling rule. Each is a new place for an A5 implementation bug.
3. **Lean proof surface.** At minimum: (a) fork-choice weight is independent of the included share set; (b) exactly-once share payout (plus reorg rollback if `w > 1`) and the per-block coinbase bound with the split and non-minting rule; (c) actual minted supply is bounded by `EmissionSpec.cumulativeBlockSupply` under the split, consecutive empty windows, and sunset; (d) the share difficulty adjuster is bounded and monotone across non-empty and empty windows; (e) share encoding round-trip and canonicity. All would need statements in `lean/` before this could be considered for Testnet.
4. **Ossification of the parameters.** `s`, `N_target`, `N_max`, `w`, the sunset schedule and the HBM puzzle itself all freeze at Mainnet. A memory-hard puzzle chosen for today's HBM GPUs may be dominated by custom silicon with integrated HBM within a decade (as happened to Equihash and Cuckatoo). That does not harm integrity here, but it erodes the distribution goal, and `s` cannot be retuned. A short sunset limits this risk.
5. **Producer incentives over shares.** A block producer controls which shares are included and could exclude others' shares to steer the share difficulty or favor its own. Possible mitigations (a small per-share inclusion bonus to the producer, a fixed per-share reward rather than a pro-rata pool, or Proportional Reward Splitting as analyzed in Quai's AFT 2026 workshare model) need analysis.
6. **Capture of the share reward.** A hyperscaler with large idle fleets could win most of the `s` fraction. That is not an integrity failure, but it can undercut the fair-distribution goal that motivates the design. The distribution claim therefore needs its own model.
7. **Header and bandwidth cost.** `N_max` shares per block add a few KB at most for compact cycle proofs. This needs measuring against A3.

### Evidence needed before this goes further

- A `crates/adversary-sim` scenario verifying: (a) fork-choice invariance as `α_H` varies from `0` to `1` at fixed `α_A`, **and** (b) an equal-dollar `A1` attack-cost comparison holding external attack budget and duration `t` fixed while honest baseline-PoW capacity responds to the `(1 − s)` split (including cold-start overlap where HBM GPUs can run the baseline puzzle), plus block cadence and share issuance at `δ = 1` across consecutive empty windows.
- An attack-cost and participation table comparing this consensus candidate against the **Zero-Consensus-Change Baselines (Easy Wins A–D)** with sourced rental and ASIC `$/hash` figures.
- A verification benchmark for the chosen share puzzle on a commodity CPU, compared with the §3 `≈ 4.7 µs` header check.

---

## Acceptance Criteria for Competing Proposals

- Exact hash/PoW construction, header format, and verification cost on commodity CPUs.
- Quantitative analysis of 51% attack cost under both hyperscaler-GPU and ASIC-farm threat models.
- Treatment of the **Elastic HBM GPU Open Problem** above, scoped by what the proposal does:
  - Proposals that **admit HBM GPUs** (in chain weight or in issuance) must meet the Quantitative Target with an executable adversary cost model, and must address every ARCHITECTURE §6 rejection they touch.
  - Proposals that **exclude HBM GPUs** need only give an attack-cost comparison under A1 (rented HBM vs. their chosen hardware class). No impossibility proof is required.
- Bonus (T2/T3): Clean-room Rust verification benchmark passing `cargo deny` and `cargo test`.
