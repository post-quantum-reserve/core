# RFC-001: Consensus Topology & Block Propagation

- **Status:** Open for Proposals
- **Reward Eligibility:** Tier T2 (Benchmarks/Models), Tier T3 (Ratified RFC), Tier T4 (Executable Red-Team Breaks)
- **Working Baseline:** See [`ARCHITECTURE.md`](../ARCHITECTURE.md) (§3, §5, §6) for the current non-binding Testnet v0 baseline and rejected alternatives; this RFC remains open to ratify or replace it.

---

## Problem Statement

An ossified Store of Value L1 cannot rely on post-launch hard forks to fix consensus bugs. We must choose the simplest, most censorship-resistant consensus topology and block-propagation architecture that allows commodity hardware to verify the chain independently.

## Core Design Questions to Resolve

1. **Linear Nakamoto Longest-Chain vs. BlockDAG (e.g., GHOSTDAG):**
   - Does a Store of Value need sub-second/multi-BPS throughput on L1, or does linear Nakamoto consensus (e.g., 60s–600s blocks) offer strictly superior formal-verification tractability, partition resilience, and ossification safety?
2. **Difficulty Adjustment & Timestamp Manipulation:**
   - What difficulty adjustment algorithm (DAA) best resists hash-rate oscillation, selfish mining, and timestamp manipulation without introducing fragile complexity?
3. **Network Propagation & Censorship Resistance:**
   - Standard TCP/QUIC compact-block gossip vs. erasure-coded UDP propagation: what is the minimum viable propagation layer that maximizes resistance to eclipse attacks and state-level filtering?
4. **Formal Verification Surface:**
   - Which consensus safety/liveness invariants can be cleanly specified and checked in Lean 4?

## Acceptance Criteria for Competing Proposals

- Concrete parameter recommendations (block interval, max block weight, reorg/finality assumptions, DAA formula).
- Explicit comparison of attack surfaces and state-growth bounds over 10+ years.
- Bonus (T2/T3): Accompanying Rust simulation or Lean 4 DAA/chain-selection model passing CI.
