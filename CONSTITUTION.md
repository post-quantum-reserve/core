# Constitution — Non-Negotiable Values & Constraints

**Status:** Active (Phase 0 — Architecture Open via RFCs)  
**Purpose:** Build a clean-slate, **post-quantum, AI-safe, censorship-resistant decentralized Store of Value**.

Everything outside this document (consensus topology, PoW algorithm, signature scheme, privacy model, serialization format, and pre-mainnet launch mechanics) is intentionally **open for cryptographers and their agent swarms to design and Red-Team** through [`rfcs/`](./rfcs/README.md).

---

## 1. Non-Negotiable Monetary & Governance Invariants

1. **Strictly 0% Premine (100% Pure PoW Emission):** Zero genesis allocation and zero streamed/protocol-level L1 coin allocation to founders, VCs, insiders, foundations, or pre-mainnet contributors (`supply(0) = 0`: the genesis block at height 0 pays no subsidy and the first subsidy-bearing block is height 1; 100% of L1 supply is emitted purely via Proof of Work). [`LEDGER.json`](./LEDGER.json) records open-source contributor recognition only and confers no payout eligibility, entitlement, or conversion right. Existing explicitly funded GitHub Issue bounties remain governed by [`INCENTIVES.md`](./INCENTIVES.md); any new off-protocol contributor reward program must remain strictly off-protocol (never carved out of L1 emissions), 100% transparent, publicly auditable against merged work, and ratified via [`RFC-004`](./rfcs/004-contributor-incentives-and-launch.md) with separate approval, funding, and published terms.
2. **Hard, Auditable Supply Cap:** Monetary supply follows a deterministic, immutable emission schedule with a hard cap fixed at genesis. Supply integrity must be verifiable by commodity hardware without trusted setups.
3. **Permanent L1 Ossification:** Once mainnet launches, Layer 1 has **zero admin keys, zero on-chain governance, and zero general-purpose smart contracts**. Simplicity is a security requirement—we do not ship L2 complexity or unnecessary L1 features at genesis.
4. **Censorship Resistance First:** Any commodity user must be able to run a full verifying node, validate the chain independently, and transact without permission or gatekeepers.

---

## 2. Cryptographic & Security Invariants

1. **Quantum-Safe Foundations:** Zero elliptic curves or discrete-log assumptions vulnerable to Shor's algorithm. All consensus, signature, and proof primitives must be post-quantum secure (strongly preferring conservative, hash-based or minimal-assumption constructions).
2. **AI-Safe Security Model:**
   - Consensus security must resist both **AI-hyperscaler hardware dominance** (evaluating miner skin-in-the-game under [`RFC-002`](./rfcs/002-proof-of-work.md)) and **AI-driven governance/Sybil capture** (eliminated via L1 ossification and PoW).
   - Security claims must be backed by **machine-checked formal proofs** or **executable fuzz/property tests**, never prose assurances.
3. **Zero Trusted Setup:** No toxic waste, no multi-party ceremony trust assumptions.

---

## 3. Engineering & Verification Invariants

1. **Permissive Licenses Only (Gate G0):** All code and dependencies must comply with [`deny.toml`](./deny.toml) (`MIT`, `Apache-2.0`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Zlib`, `Unicode-3.0`). Any pattern inspired by copyleft work must be clean-room re-implemented from behavioral specs.
2. **Formal Verification in Lean 4 (Gate G2):** Core monetary and consensus invariants are formalized in isolated Lean 4 packages under `lean/`. Every verified theorem must compile with **zero `sorry` / `sorryAx`**, **zero custom `axiom` declarations**, and transitive axioms strictly within `{propext, Classical.choice, Quot.sound}`.
3. **Spec-Lock Separation (Gate G1):** Theorem statements (`*Spec.lean`) are reviewed and locked by human domain experts; agents and contributors supply proofs in `*Proofs.lean` without weakening specifications.
