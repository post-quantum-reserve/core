# RFC-002: Proof of Work & "AI-Safe" Hardware Security

- **Status:** Open for Proposals
- **Reward Eligibility:** Tier T2 (Benchmarks/Models), Tier T3 (Ratified RFC), Tier T4 (Executable Red-Team Breaks)
- **Working Baseline:** See [`ARCHITECTURE.md`](../ARCHITECTURE.md) (§2 A1, §3, §5 Q1, §6) for the current non-binding Testnet v0 baseline and rejected alternatives; this RFC remains open to ratify or replace it.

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

## Acceptance Criteria for Competing Proposals

- Exact hash/PoW construction, header format, and verification cost on commodity CPUs.
- Quantitative analysis of 51% attack cost under both hyperscaler-GPU and ASIC-farm threat models.
- Bonus (T2/T3): Clean-room Rust verification benchmark passing `cargo deny` and `cargo test`.
