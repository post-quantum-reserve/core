# RFC-003: Post-Quantum Cryptography, Supply Auditability & Privacy

- **Status:** Open for Proposals
- **Reward Eligibility:** Tier T2 (Benchmarks/Models), Tier T3 (Ratified RFC), Tier T4 (Executable Red-Team Breaks)

---

## Problem Statement

Elliptic-curve signatures (ECDSA, Schnorr) are vulnerable to Shor's algorithm. However, post-quantum signatures are significantly larger than ECDSA, and adding default shielded privacy introduces a direct tension with trivial, trustless auditability of the hard supply cap.

## Core Design Questions to Resolve

1. **Signature Scheme Selection (Hash-Only vs. Lattice):**
   - Conservative hash-based signatures (e.g., SPHINCS+ / XMSS / WOTS+ variants) rely solely on hash-function security with zero algebraic structure, but have larger signature sizes (kilobytes).
   - Can **per-block hash-based STARK signature aggregation** (e.g., over Mersenne31 / BabyBear / Goldilocks) compress thousands of hash-based PQ signatures into one compact, `< 50ms`-verifiable proof while keeping UTXO amounts transparent?
2. **Transparent Supply vs. Default Shielded Privacy:**
   - **Transparent UTXOs + PQ Signatures:** Guarantees 100% elementary supply auditability (`sum(UTXOs) <= supply_cap`) without relying on zero-knowledge circuit soundness against undetectable inflation.
   - **Default Shielded STARK UTXOs:** Maximizes fungibility and censorship resistance, but makes the STARK AIR constraint system a single point of monetary failure requiring end-to-end Lean 4 verification.
   - **Off-Consensus HBM-Accelerated Privacy & Instant Sync Over Transparent UTXOs ([`RFC-002` Easy Wins C & D](./002-proof-of-work.md)):** Can transparent UTXOs be paired with (a) **off-consensus HBM-bandwidth Private Information Retrieval (PIR)** over the authenticated UTXO + domain-Merkle-proof table (giving wallets and AI agents zero-metadata-leakage balance queries verified against header commitments, with zero inflation risk) and (b) **off-consensus HBM-resident recursive Genesis-to-Tip Circle-STARK proofs** (replacing developer-trusted `AssumeUTXO` snapshots for instant zero-trust sync in `#96`)?
   - Which model (or staged separation) best serves a clean-slate Store of Value?
3. **Minimal L1 Script / Covenant Surface:**
   - Should L1 support only simple PQ spend conditions (P2PKH-equivalent + basic timelocks/hashlocks, or strictly minimal time-delayed/cancelable cold-vault rules, so future L2s can be built *later* without changing L1), keeping smart contracts strictly off L1?

## Acceptance Criteria for Competing Proposals

- Concrete cryptographic primitives, signature/proof sizes, signing times, and verification times on commodity CPUs.
- Explicit analysis of supply-inflation failure modes and Lean 4 formal-verification scope.
- Bonus (T2/T3): Permissive-licensed Rust prototype/benchmark or Lean 4 specification.
