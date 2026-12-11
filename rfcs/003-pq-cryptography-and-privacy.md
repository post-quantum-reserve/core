# RFC-003: Post-Quantum Cryptography, Supply Auditability & Privacy

- **Status:** Open for Proposals
- **Reward Eligibility:** Tier T2 (Benchmarks/Models), Tier T3 (Ratified RFC), Tier T4 (Executable Red-Team Breaks)

---

## Problem Statement

Elliptic-curve signatures (ECDSA, Schnorr) are vulnerable to Shor's algorithm. However, post-quantum signatures are significantly larger than ECDSA, and adding default shielded privacy introduces a direct tension with trivial, trustless auditability of the hard supply cap.

## Core Design Questions to Resolve

1. **Signature Scheme Selection (Hash-Only vs. Lattice):**
   - Conservative hash-based signatures (e.g., SPHINCS+ / XMSS / WOTS+ variants) rely solely on hash-function security with zero algebraic structure, but have larger signature sizes (kilobytes).
   - Can **per-block hash-based succinct signature aggregation** (comparing prime-field `Mersenne31` Circle-STARKs against Boolean/binary-field hash SNARKs such as `Flock` / `Binius64`) compress thousands of hash-based PQ signatures into one compact, `< 50ms`-verifiable proof while keeping UTXO amounts transparent?
2. **Transparent Supply vs. Default Shielded Privacy:**
   - **Transparent UTXOs + PQ Signatures:** Guarantees 100% elementary supply auditability (`sum(UTXOs) <= supply_cap`) without relying on zero-knowledge circuit soundness against undetectable inflation.
   - **Default Shielded STARK UTXOs:** Maximizes fungibility and censorship resistance, but makes the STARK AIR constraint system a single point of monetary failure requiring end-to-end Lean 4 verification.
   - **Off-Consensus HBM-Accelerated Privacy & Instant Sync Over Transparent UTXOs ([`RFC-002` Easy Wins C & D](./002-proof-of-work.md)):** If blocks commit a deterministic **32-byte canonical binary UTXO tree or `Utreexo` accumulator root** (`BIP-181–183` / `EIP-7864` pattern), can transparent UTXOs be paired with (a) **off-consensus HBM-bandwidth server-stateless PIR (`YPIR` / `HintlessPIR` / `GPIR`)** returning unspentness-authenticated Merkle proofs (giving wallets and AI agents zero-metadata-leakage balance queries with zero inflation risk) and (b) **off-consensus HBM-resident recursive Genesis-to-Tip & `< 25 KB` stateless-block proofs** (replacing developer-trusted `AssumeUTXO` snapshots for `#96`)?
   - Which model (or staged separation) best serves a clean-slate Store of Value?
3. **Minimal L1 Script / Covenant Surface:**
   - Should L1 support only simple PQ spend conditions (P2PKH-equivalent + basic timelocks/hashlocks, or strictly minimal time-delayed/cancelable cold-vault rules, so future L2s can be built *later* without changing L1), keeping smart contracts strictly off L1?

## Acceptance Criteria for Competing Proposals

- Concrete cryptographic primitives, signature/proof sizes, signing times, and verification times on commodity CPUs.
- Explicit analysis of supply-inflation failure modes and Lean 4 formal-verification scope.
- Bonus (T2/T3): Permissive-licensed Rust prototype/benchmark or Lean 4 specification.
