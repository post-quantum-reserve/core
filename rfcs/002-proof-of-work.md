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

> **Scope note:** This section states an open design problem only and **intentionally proposes no solutions**.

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

### Non-Negotiable Constraints ([`CONSTITUTION.md`](../CONSTITUTION.md))

Any answer to this problem — whether a positive construction or an impossibility bound — must operate strictly within the following constraints:

1. **No Staking, Validator Sets, or Weak Subjectivity (`§1.3`, `§2.2`):** Must not rely on bonded stake, validator committees, slashing, rolling checkpoints, or social finality. Synchronization from genesis must remain purely objective and permissionless.
2. **Permanent L1 Ossification (`§1.3`):** Must be safe to freeze permanently at mainnet with zero admin keys, zero on-chain governance, and zero algorithm-switching hard forks — including across multi-decade hardware evolution (future HBM generations and specialized silicon).
3. **Commodity `O(1)` Verification & Quantum Safety (`§1.4`, `§2.1`, `§2.3`):** Block and header verification must remain fast and low-memory on commodity full nodes and light clients, using only post-quantum-safe primitives and zero trusted setup.
4. **Honest Security-Budget Accounting:** Any mechanism that directs issuance or fees toward elastic HBM hardware must account for whether doing so dilutes the steady-state security budget against non-HBM adversaries, and must preserve liveness if 100% of elastic HBM capacity exits abruptly.
5. **No Subsidized-Attack Paradox:** Any claim involving "useful" AI work must address bit-exact determinism, `O(1)` verification, and the fact that an attacker forging a competing chain receives the same useful-work subsidy as honest miners.

---

## Acceptance Criteria for Competing Proposals

- Exact hash/PoW construction, header format, and verification cost on commodity CPUs.
- Quantitative analysis of 51% attack cost under both hyperscaler-GPU and ASIC-farm threat models.
- Explicit treatment of the **Elastic HBM GPU Open Problem** above — either a concrete mechanism satisfying all constitutional constraints with an executable adversary cost model, or a rigorous quantitative/formal argument demonstrating why elastic HBM participation cannot safely coexist with permanent L1 ossification.
- Bonus (T2/T3): Clean-room Rust verification benchmark passing `cargo deny` and `cargo test`.
