# RFC Proposal Record: Elastic HBM GPU Participation (Not Adopted)

- **Target Open RFC:** `RFC-002`
- **Author(s):** `@richardmentormatch`
- **Assisted-by:** `Antigravity (Gemini); Claude Code (Anthropic); ChatGPT Work Mode (Codex) review`
- **Status:** Not adopted. Kept as a record of the open problem and the decision.
- **Recognition Mode:** `Credit-Only (LEDGER.json credit_points; Base USDC paused during Testnet v0 sprint)`
- **Origin:** [PR #100](https://github.com/post-quantum-reserve/core/pull/100)

---

## 0. Decision and Why

[`wave2-tier1-consensus.md`](../specs/wave2-tier1-consensus.md) `v5.3` (gate W2-C(1)) and [`RFC-002`](../002-proof-of-work.md) settle the question for Testnet v0:

- HBM GPUs get **no L1 role**: no chain weight, and an L1 HBM subsidy split of `s = 0`.
- HBM work stays on the 100 % off-consensus coprocessor plane (the Easy Wins in §2, tracked in `#104`).
- `#103` Stage 2 (an L1 STARK verifier) is rejected permanently.

Two lines of evidence led there:

1. **Security.** Any design that gives rented HBM chain weight reopens the rented-hashpower attacks behind [`ARCHITECTURE.md` §6](../../ARCHITECTURE.md#6-rejected-alternatives). The best candidate found (§4) avoids that only by giving HBM zero weight. Even then it dilutes the ASIC security budget by `(1 − s)` and adds share rules, a second difficulty target, and new Lean obligations, all of which would freeze at Mainnet.
2. **Market (December 2026).** The motivating premise, that HBM sits idle when AI demand dips, does not hold today. Samsung and Micron have contracted most or all of their 2027 HBM, and SK hynix calls DRAM and HBM effectively sold out through 2029. TrendForce forecasts HBM prices up about 122 % in 2027. H100 rents run about \$3.5–4.5 per hour, with spot around \$2.2. A reward-only HBM share would have to beat roughly \$2 per GPU-hour, so expected participation is near zero rather than cyclical. (Sources and discussion: [PR #100 comment](https://github.com/post-quantum-reserve/core/pull/100#issuecomment-7642774858).)

The problem statement (§1) stays open as research. If the market changes, a new proposal can start from §1 and §4 and must clear the bar in §5.

---

## 1. Open Problem: Elastic HBM GPU Participation Without Existential Integrity Risk

> **Scope note:** This section states the open design problem. The zero-consensus baselines, the 2024–2026 survey and the one consensus candidate (not adopted) follow in later sections.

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

This reopens alternatives that [`ARCHITECTURE.md` §6](../../ARCHITECTURE.md#6-rejected-alternatives) rejected (*Hybrid GPU/HBM PoW + bonded finality*, *Pure GPU / memory-hard PoW without finality*, *"Useful work" PoW*) and touches the cold-start window (ARCHITECTURE §5 item 2) and adversary A1. A positive answer must explain why the precedents behind those rejections (ETC, BTG and VTC rented-hashpower attacks) do not apply to it.

### Non-Negotiable Constraints ([`CONSTITUTION.md`](../../CONSTITUTION.md) and [`ARCHITECTURE.md`](../../ARCHITECTURE.md))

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

**Integrity target:** stated at equal real-world attack cost, not at fixed `α_A`. For an adversary spending `C` over `t` hours, and for every `α_H ∈ [0, 1]`, `P_reorg(k; C, t, α_H)` under the proposal must be no greater than `P_reorg(k; C, t)` under the `s = 0` baseline, and `≤ ε`. The comparison must let honest baseline-PoW capacity respond to the proposal's revenue split; holding `α_A` fixed would let any split, even `s = 0.99`, pass trivially. **Liveness target:** at `δ = 1`, block cadence and validity are unaffected.

---

## 2. Zero-Consensus-Change Baselines ("Easy Wins" A–E)

Before adding any permanent L1 consensus rules, second DAAs, or subsidy splits, five **100% off-consensus** paths offload `NP`-verifiable heavy lifting to modern GPUs — and specifically high-capacity, multi-`TB/s` HBM GPUs in **C**, **D**, and **E** — while commodity CPUs verify outputs in `O(1)` (`< 15 ms`) and fall back cleanly if every GPU server disappears. Competing proposals should treat **Easy Wins A–E** as the baseline to beat:

1. **Easy Win A — Off-Consensus Per-Block Witness Compression for Sync & Constrained Relay ([Draft PR #103](https://github.com/post-quantum-reserve/core/pull/103) Stage 1, `RFC-003`):**
   - **How it works:** Consensus signatures remain raw `SLH-DSA` (`ARCHITECTURE.md` §3–§4.1), while GPUs generate succinct hash-based proofs **off-consensus** aggregating `7,856 B` signatures for fast initial block download (IBD), light clients, and constrained-link (`A3` / LEO satellite) block relay (~4–7× smaller payloads).
   - **Why it is an easy win:** Zero consensus soundness risk, zero PoW security-budget dilution, zero new `*Spec.lean` blockers for Testnet v0, and **zero premature proof-system ossification** — allowing head-to-head benchmarking of [`lean/mersenne31`](../../lean/mersenne31) Circle-STARKs against newer Boolean hash SNARKs (such as `Flock`, July 2026, below) off-consensus. (Consensus-level aggregation, PR #103 Stage 2, is permanently rejected by `wave2` `v5.3` W2-C(1).)
   - **Hardware profile & scope limit:** Small batches fit in `16–24 GB` GDDR VRAM (currently compute-bound: `B200` HBM3e measured ~1.3× `RTX 5090` GDDR7 in RISC Zero), absorbing tens to low hundreds of GPUs rather than gigawatt-scale hyperscaler fleets.

2. **Easy Win B — Official Day-0 Open-Source GPU Kernel for the Cold-Start Window ([Issue #95](https://github.com/post-quantum-reserve/core/issues/95)):**
   - **How it works:** Under the ratified two-family hash PoW (`pow_hash`, `BLAKE3` inside `SHA3-256`, `wave2` §2.2), zero dedicated ASICs exist at launch. Shipping a fast, permissively licensed (`MIT OR Apache-2.0`) CUDA/ROCm reference miner in `#95` lets idle datacenter/HBM GPUs mine the chain directly during the 6–18 month cold-start window — collapsing any private stealth-kernel discount — and naturally hands off to sunk-cost ASICs as value-at-stake grows.
   - **Why it is an easy win:** Zero extra consensus rules, zero second DAA, zero subsidy split, and zero permanent L1 complexity (paired off-consensus with `Stratum V2` local template selection / `Braidpool`-style P2P workshare accounting so cold-start GPU pools cannot censor transactions).
   - **Hardware profile & scope limit:** Temporary cold-start participation (ending once dedicated ASICs dominate); `A1` cold-start rental exposure still applies to the baseline PoW during that window.

3. **Easy Win C — HBM-Resident Recursive "Genesis-to-Tip" & Stateless-Block Proofs Replacing Trusted `AssumeUTXO` ([Issue #96](https://github.com/post-quantum-reserve/core/issues/96) & [`RFC-003`](../003-pq-cryptography-and-privacy.md)):**
   - **How it works:** Instead of Bitcoin-style developer-hardcoded `AssumeUTXO` snapshot hashes (which introduce human trust), off-peak HBM nodes incrementally fold a **whole-chain recursive proof** (`Block 0 → Tip H`: header chain, 256-bit ASERT cumulative work, UTXO-set transitions, value conservation, and historical `SLH-DSA` witnesses), so any fresh node, mobile cold vault, Starlink terminal, or ephemeral AI agent (`#96`) can check a claimed chain tip and UTXO set in ~15 ms (`< 500 KB` proof). Because the ratified header carries no UTXO root (see the note at the end of §2), that UTXO set is proved against the header chain by the recursive proof, not checked against a consensus commitment.
   - **Why HBM specifically dominates:** Unlike small mempool batches (Easy Win A), whole-epoch recursive folding + large UTXO Merkle commitment sweeps require **`40–150+ GB` active trace working sets** and multi-`TB/s` memory bandwidth. Consumer `16–24 GB` GPUs spill over `~64 GB/s` PCIe and stall, whereas `80–192 GB` HBM3e/HBM4 GPUs (`3.35–7.7 TB/s`) keep the entire recursive trace resident in HBM.
   - **Why it is an easy win:** 100% off-consensus; archival nodes still validate raw blocks from genesis, zero new L1 proof-verifier surface, funded naturally by wallet/exchange/agent-RPC operators during off-peak GPU windows.

4. **Easy Win D — HBM-Bandwidth Server-Stateless Private Information Retrieval (PIR) for Zero-Leakage Wallet & Agent UTXO Queries ([`RFC-003`](../003-pq-cryptography-and-privacy.md)):**
   - **How it works:** Transparent UTXOs preserve trivial supply auditability (`sum(UTXOs) ≤ 21M`, zero ZK-inflation risk), but light wallets and AI agents normally leak their IP-to-address net worth when querying RPC/Electrum servers. Post-quantum **server-stateless PIR** servers (`YPIR` / `HintlessPIR` / `GPIR` over an immutable epoch snapshot + hot delta UTXO slice, avoiding per-client FHE evaluation keys that create cross-session linkability) pin the entire multi-gigabyte authenticated UTXO + domain-Merkle-proof table inside HBM and stream a full-database linear scan per query batch so clients retrieve balances and spendable UTXOs with **zero metadata leakage**.
   - **Why HBM specifically dominates:** Doubly-stateless lattice PIR is a pure **memory-capacity + linear memory-bandwidth (`TB/s`) scan**: an `80–192 GB` HBM GPU (`4.8–7.7 TB/s` on H200/B200) scans a `50 GB` authenticated UTXO table in `~7–10 ms` (~30–50× faster than DDR5 CPUs, and impossible in-VRAM on `16–24 GB` consumer cards).
   - **Why it is an easy win:** 100% off-consensus. PIR responses can carry Merkle **inclusion** proofs against `tx_merkle_root`, so an untrusted HBM operator cannot invent outputs. Proving that an output is still **unspent** is not possible against the ratified header (see the note at the end of §2), so balance completeness needs another source. Operators earn off-chain query micropayments.

5. **Easy Win E — Containerized HBM Formal-Prover, Differential-Fuzz & Canary-Attack Swarms ([Issue #94 `pqr-formal-bench`](https://github.com/post-quantum-reserve/core/issues/94), [`#84`](https://github.com/post-quantum-reserve/core/issues/84), [`#72`](https://github.com/post-quantum-reserve/core/issues/72)):**
   - **How it works:** Package a 1-command, credential-free worker container (`pqr-hbm-worker`) that pulls open `*Spec.lean` theorem obligations (`#94`), `Charon`/`Aeneas` Rust-to-Lean equivalence obligations (`#80`), mutation/differential-fuzz campaigns (`#79`/`#84`/`#85`), and reduced-round hash/signature NUMS canary targets (`#72`), running open-weight formal-prover LLMs and parallel GPU search during off-peak datacenter idle windows.
   - **Why HBM specifically dominates:** Frontier open-weight theorem-proving and reasoning models (`80–192+ GB` weights + high-beam-width `KV-cache` tree search across Lean 4 tactic states) are **directly gated by HBM capacity and `TB/s` memory bandwidth** — the exact workload idle AI clusters already run natively with zero hardware reconfiguration.
   - **Why it is an easy win:** Zero runtime consensus coupling and zero artificial token inflation — candidate Lean proofs and `T4` counterexamples are `NP`-verified in seconds by `lake build && lake exe axioms` or deterministic Rust tests, converting off-peak HBM cycles directly into permanent mathematical L1 assurance (and `LEDGER.json` credit / bounties for solved tasks).

> **Superseded: consensus UTXO root.** This PR originally proposed a `32 B` canonical UTXO tree or `Utreexo` root in blocks, so that HBM-served stateless witnesses (`Easy Win C`) and PIR balance responses (`Easy Win D`) could prove an output is **currently unspent** without trusting the server. `wave2-tier1-consensus.md` `v5.3` (W2-A) and [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §6 permanently reject a consensus UTXO root. Under the ratified `144 B` header, C and D can authenticate **inclusion** against `tx_merkle_root` (and the optional `#72` `chain_mmr_root` if admitted), but not **unspentness**. Their "trustless" and "cannot spoof balances" claims above therefore hold only for inclusion. Unspentness needs either a trusted or multi-server source, or a future off-consensus authentication scheme. That is an open question.
>
> **Decision bar for consensus-level GPU mechanisms:** Any proposal that adds permanent L1 consensus PoW/proving rules for GPUs (such as the *Reward-Only HBM Shares* candidate below; PR #103 Stage 2 is already permanently rejected) should show clear net value **above** shipping **Easy Wins A–E** alone, after pricing in fixed-budget `A1` security dilution and `ARCHITECTURE.md` §8 formal-verification surface.

---

## 3. Empirical Lessons from Blockchain, Prover & PIR Releases (2024–2026)

A broader canvas of 2024–2026 launches, prover networks, and stateless/privacy architectures establishes clear boundaries on what to adopt vs. avoid:

| System / Release (2024–2026) | Mechanism / Innovation | Observed Outcome | Lesson / High-Value Takeaway for Continuon |
| --- | --- | --- | --- |
| **RISC Zero `Boundless` (`PoVW`)** (2025 → Nov 5, 2026 pause) | Decentralized ZK prover marketplace minting token rewards by proof volume (*Proof of Verifiable Work*, backed by `ZKC` staking) | Prover supply quickly drove unit cycle prices toward ~0 Wei; without matching organic fee demand, Boundless announced pausing its ZK proving protocol on Nov 5, 2026 to redirect staker rewards toward AI credits. | **Economic law:** Never pay mandatory L1 coinbase inflation for proving/compute without organic demand. Off-consensus fee/utility-driven markets (`Easy Wins A, C, D`) scale with real usage and cannot suffer an inflation death spiral. |
| **Aleo** (Mainnet Sept 2024 → 2026) | PoS validators + GPU zkSNARK "Coinbase Puzzle" (`PoSW`); >100k GPUs at launch | Dedicated zkSNARK ASICs (`Goldshell AE Box`/`AE Max`, `IceRiver AE0`/`AE3`) arrived within ~6 months (early 2025), 5×'ing hashrate and pricing GPUs below electricity. `ARC-46` (Aug 2025) added escalating per-solution staking, centralizing mining into staked pools; a March 2026 puzzle update idled ASICs awaiting vendor firmware. | **Warning:** Fixed algebraic puzzles (`MSM`/`NTT`) get ASIC'd rapidly; bolting staking onto PoW (`ARC-46`) or patching puzzles post-launch breaks permissionlessness and ossification. |
| **Pearl Research** (2026) & **Nockchain** (May 2025 `ZK-PoW` + Aug 2026 `30% AI-PoW`) | **Pearl** (`ePrint 2025/685` variant) uses `FP8 (E4M3)` matrix multiplication; **Nockchain** mines STARK proofs + a 30% matmul `AI-PoW` lane | Cryptographic review (Oct 2026) noted `FP8` tensor rounding is bit-exact only on whitelisted NVIDIA silicon. Nockchain's `AI-PoW` hit the **"usefulness gap"** (verifies *a* matrix was multiplied, not paid customer demand, so miners grind arbitrary matrices like nonces) alongside Year-1 emission/consensus churn. | **Validates `ARCHITECTURE.md` §6:** Floating-point / matmul PoW fails cross-vendor determinism, `O(1)` verification, and permanent L1 ossification. |
| **Boolean Hash SNARKs (`Flock`, July 2026 `arXiv:2607.27491`; `Binius64`) & `SP1 Hypercube` (Lean 4, late 2025)** | `Flock` proves batched Boolean `SHA-256`, `Keccak-f`, and `BLAKE3` (`F_2` → `F_{2^{128}}` ring-switching + Ligerito PCS); `SP1 Hypercube` verified 62 RISC-V opcodes in Lean 4 | `Flock` proved `SHA-256` ~9× faster and `BLAKE3` ~14× faster than `Binius64`/`Plonky3` (~5,000 SHA-256 PQ sig hashes in <3 s, `<450 KB` proof, ms verify). | **Validates Stage-1-first (`Easy Win A`):** Proving systems for standard hashes improved ~10–40× in 2026 alone; keeping proving off-consensus first avoids freezing an inferior verifier at genesis, PR #103 Stage 2 (an L1 verifier) is now permanently rejected, so this applies to off-consensus proving only. |
| **`Utreexo` (`BIP-181–183`, Aug 2025) & Ethereum `EIP-7864` (2026)** | `Utreexo` compresses Bitcoin's 11+ GB UTXO set to `~456 B` of Merkle forest roots (`Floresta` validates in `512 MB` RAM); `EIP-7864` replaced elliptic-curve Verkle trees with quantum-safe binary hash trees + `<25 KB` STARK witnesses | Raw `Utreexo` proofs add ~70% block relay bandwidth; pairing a binary hash tree commitment with GPU/HBM-generated STARK multiproofs (`EIP-7864`) collapses stateless witnesses under `25 KB` using hash-only PQ assumptions. | **Superseded L1 hook:** a `32 B` canonical UTXO / `Utreexo` root was considered so HBM GPUs could serve unspentness-verified witnesses and PIR (`Easy Wins C, D`); `wave2` `v5.3` W2-A permanently rejects it (see the note at the end of §2). |
| **Stateless GPU PIR (`GPIR` / `YPIR` / `HintlessPIR`, March 2026) & Zcash `Tachyon` (2025–2026)** | Ethereum sharded-PIR design (`ethresear.ch` Mar 2026) + `GPIR` GPU linear-scan acceleration; Zcash `Tachyon` pairs recursive proofs with PIR for private wallet sync | Server-stateful PIR (`SealPIR`) leaks cross-session client linkability via cached FHE keys; **server-stateless PIR** (`YPIR` / `HintlessPIR` / `InsPIRe`) over immutable epoch snapshots + a small hot delta slice eliminates per-client state and reduces PIR to an HBM-bandwidth linear scan. | **Blueprint for `Easy Win D`:** Use server-stateless PQ PIR (`YPIR`/`HintlessPIR`) accelerated on HBM (`GPIR`) with snapshot + hot-delta sharding and Merkle-authenticated responses. |
| **Quai Network** (`PoEM` + `SOAP` Workshares, 2025–2026) & **`Stratum V2` / `Braidpool`** | Quai multi-algo PoW + AFT 2026 **Proportional Reward Splitting (PRS)**; Bitcoin `Stratum V2` Job Declaration + `Braidpool` P2P workshare DAG | Quai required multiple monetary/workshare hard forks (`SOAP`, `Singularity`, `Polaris`), whereas `Braidpool` + `Stratum V2` keep local template selection and sub-block workshare DAG accounting **off-consensus**. | **Reusable off-consensus lessons:** (1) **PRS (AFT 2026)** withholding-free share math; (2) **`Braidpool` / `Stratum V2`** off-consensus workshare pools. (`PoEM` fork choice is permanently rejected by `RFC-001`, `wave2` `v5.3` W2-B(1) and ARCHITECTURE §6.) |
| **Quantus (`QTC`, Sept 2026)** & **Monero `RandomX` Survey (Logos July 2026)** | Quantus `Poseidon2` GPU PoW + `(21M − supply)/50M` smooth decay; commercial `RandomX` ASICs (`Antminer X5`/`X9`, `Pinecone R1X`, 2024–2026) | Quantus showed 27% premine + >50% single-address mining on an algebraic hash; `RandomX` ASICs achieved ~5× J/H and ~35× box throughput after ~5 years. | **Hardware law + emission lesson:** Smooth per-block emission decay (`#92`) works cleanly; compute-clever "ASIC resistance" always erodes — only large off-chip HBM capacity + `TB/s` bandwidth shares BOM parity with AI GPUs. |

---

## 4. Candidate Construction (Not Adopted): Reward-Only HBM Shares

> **Status: not adopted.** `wave2-tier1-consensus.md` `v5.3` (W2-C(1)) fixes the L1 HBM subsidy split at `s = 0`. The construction is kept below as written so a future proposal can start from it and from the reasons it was set aside (§0).

### Relation to ARCHITECTURE.md §6

[`ARCHITECTURE.md` §6](../../ARCHITECTURE.md#6-rejected-alternatives) rejects three nearby designs. This candidate has to say why each rejection does not apply:

| §6 rejection | Why this candidate differs |
| --- | --- |
| **Hybrid GPU/HBM PoW + bonded (staked) finality** | No stake, no validator set, no slashing, no checkpoints. HBM work earns issuance and has **no role in fork choice**, so there is nothing to finalize and no weak subjectivity. |
| **Pure GPU / memory-hard PoW without finality** (ETC, BTG, VTC rented-hashpower attacks) | Those attacks worked because rented GPU work *was* the chain weight. Here HBM work carries **zero** chain weight, so renting any `α_H` buys no reorg capability. |
| **"Useful work" PoW** | The HBM puzzle is an ordinary deterministic memory-hard PoW, not AI work. A forger who includes HBM shares on a competing chain gains reward on that chain but no weight. |

It does **not** address the cold start of the SHA3 side (ARCHITECTURE §5 item 2): Keccak still runs on GPUs before ASICs exist, and A1 still applies to the ASIC side during that window.

### Mechanism

1. **Chain weight stays ASIC-only.** Blocks are found with the baseline hash PoW (ratified as `pow_hash`, `wave2` §2.2). Fork choice is heaviest cumulative *block* work, exactly as today.
2. **HBM shares.** A separate memory-hard puzzle with cheap asymmetric verification (for example a Cuckatoo-style cycle proof; the choice is open) yields *shares*. Each share commits to a recent block hash (within the last `w` blocks, so it cannot be precomputed and A3 participants are not penalized for latency) and to a payout script. *(Stateless simplification to evaluate: fixing `w = 1` — committing strictly to `header.prev_hash` with canonical intra-block ordering and no duplicates — eliminates all cross-block accepted-share state and reorg rollback accounting at the cost of higher stale-share rate.)*
3. **Inclusion.** A block may include up to `N_max` shares. Shares add nothing to the block's work or the chain's weight.
4. **Issuance split.** A fixed fraction `s` of each block's subsidy is paid to included shares, the rest `(1 − s)` plus all fees go to the block producer. Starting range for discussion: `s = 0.20–0.30`.
5. **Share difficulty & empty-window rule.** A second difficulty target adjusts so that roughly `N_target` shares are produced per block, with an explicit bounded, deterministic decay rule across consecutive zero-share windows (`δ = 1`). Subsidy reserved for shares that are not included is **not minted** (treating `scheduledSupplyAfter(h)` (`wave2` `v5.3` §5) as a hard deterministic ceiling rather than exact minted supply, unless an explicit unclaimed-reward disposition is specified under `RFC-004`), so `coinbase ≤ subsidy + fees` holds per block and the cap is never exceeded.
6. **Optional sunset.** `s` may decay to `0` on a fixed schedule committed at genesis (for example within the first nominal decade, `K = 10` years under `wave2` `v5.3` §5). This makes the HBM side a distribution mechanism for the early era, and removes it from the long-run, fee-only security budget (ARCHITECTURE §4.3).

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
3. **Lean proof surface.** At minimum: (a) fork-choice weight is independent of the included share set; (b) exactly-once share payout (plus reorg rollback if `w > 1`) and the per-block coinbase bound with the split and non-minting rule; (c) actual minted supply is bounded by `scheduledSupplyAfter(h)` under the split, consecutive empty windows, and sunset; (d) the share difficulty adjuster is bounded and monotone across non-empty and empty windows; (e) share encoding round-trip and canonicity. All would need statements in `lean/` before this could be considered for Testnet.
4. **Ossification of the parameters.** `s`, `N_target`, `N_max`, `w`, the sunset schedule and the HBM puzzle itself all freeze at Mainnet. A memory-hard puzzle chosen for today's HBM GPUs may be dominated by custom silicon with integrated HBM within a decade (as happened to Equihash and Cuckatoo). That does not harm integrity here, but it erodes the distribution goal, and `s` cannot be retuned. A short sunset limits this risk.
5. **Producer incentives over shares.** A block producer controls which shares are included and could exclude others' shares to steer the share difficulty or favor its own. Possible mitigations (a small per-share inclusion bonus to the producer, a fixed per-share reward rather than a pro-rata pool, or Proportional Reward Splitting as analyzed in Quai's AFT 2026 workshare model) need analysis.
6. **Capture of the share reward.** A hyperscaler with large idle fleets could win most of the `s` fraction. That is not an integrity failure, but it can undercut the fair-distribution goal that motivates the design. The distribution claim therefore needs its own model.
7. **Header and bandwidth cost.** `N_max` shares per block add a few KB at most for compact cycle proofs. This needs measuring against A3.

### Evidence needed before this goes further

- A `crates/adversary-sim` scenario verifying: (a) fork-choice invariance as `α_H` varies from `0` to `1` at fixed `α_A`, **and** (b) an equal-dollar `A1` attack-cost comparison holding external attack budget and duration `t` fixed while honest baseline-PoW capacity responds to the `(1 − s)` split (including cold-start overlap where HBM GPUs can run the baseline puzzle), plus block cadence and share issuance at `δ = 1` across consecutive empty windows.
- An attack-cost and participation table comparing this consensus candidate against the **Zero-Consensus-Change Baselines (Easy Wins A–E)** with sourced rental and ASIC `$/hash` figures.
- A verification benchmark for the chosen share puzzle on a commodity CPU, compared with the header check in `ARCHITECTURE.md` §8 (`crates/node/examples/pow_check.rs`).

---

## 5. Acceptance Bar for Any Future HBM Proposal

Any later proposal to put HBM GPUs into L1 chain weight or issuance must, in addition to the RFC-002 baseline requirements:

- Meet the Quantitative Target in §1 with an executable adversary cost model, and address every ARCHITECTURE §6 rejection it touches.
- Show net value above the off-consensus baselines in §2, after pricing `A1` security dilution and the `ARCHITECTURE.md` §8 proof surface.
- Answer the market evidence in §0 with current HBM supply and GPU rental data.

Proposals that keep HBM GPUs out of L1 need none of this; the RFC-002 baseline already covers them.
