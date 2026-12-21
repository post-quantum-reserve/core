# Constitution — Non-Negotiable Values & Constraints

**Status:** Active (Phase 0 — Architecture Open via RFCs)  
**Purpose:** Build a clean-slate, **post-quantum, AI-safe, censorship-resistant decentralized Store of Value**. Each generation should be able to verify the money it inherits and choose whom, if anyone, to trust with it.

Everything outside this document (consensus topology, PoW algorithm, signature scheme, privacy model, serialization format, and pre-mainnet launch mechanics) is intentionally **open for cryptographers and their agent swarms to design and Red-Team** through [`rfcs/`](./rfcs/README.md).

---

## 1. Non-Negotiable Monetary & Governance Invariants

1. **Strictly 0% Premine (100% Pure PoW Emission):** Zero genesis allocation and zero streamed/protocol-level L1 coin allocation to founders, VCs, insiders, foundations, or pre-mainnet contributors (`supply(0) = 0`: the genesis block at height 0 pays no subsidy and the first subsidy-bearing block is height 1; 100% of L1 supply is emitted purely via Proof of Work). [`LEDGER.json`](./LEDGER.json) records open-source contributor recognition only and confers no payout eligibility, entitlement, or conversion right. Existing explicitly funded GitHub Issue bounties remain governed by [`INCENTIVES.md`](./INCENTIVES.md); any new off-protocol contributor reward program must remain strictly off-protocol (never carved out of L1 emissions), 100% transparent, publicly auditable against merged work, and ratified via [`RFC-004`](./rfcs/004-contributor-incentives-and-launch.md) with separate approval, funding, and published terms.
2. **Hard, Auditable Supply Cap:** Monetary supply follows a deterministic, immutable emission schedule with a hard cap fixed at genesis. Supply integrity must be verifiable by commodity hardware without trusted setups.
3. **Permanent L1 Ossification:** Once mainnet launches, Layer 1 has **zero admin keys, zero on-chain governance, and zero general-purpose smart contracts**. Simplicity is a security requirement—we do not ship L2 complexity or unnecessary L1 features at genesis.
4. **Censorship Resistance First:** Any commodity user must be able to run a full verifying node, validate the chain independently, and transact without permission or gatekeepers.
5. **Independent custody.** Layer 1 must offer self-custody that requires no monitoring or periodic renewal. With the public rules, chain history and their own records and keys, holders must be able to verify those savings and authorize a spend without a designated wallet, AI service, identity check or custodian. Layer 1 must never charge rent on unspent funds or reduce, freeze or reassign them for inactivity. This prohibition binds Layer 1 rules: a time-dependent condition committed in an output's own spending conditions does not violate it.
6. **Spending authority.** A transaction must satisfy the original spending conditions of every output it spends. No person, agent or institution may override those conditions. Given the same transaction and chain context, validity must be independent of who prepared or relayed it.
7. **Voluntary succession.** Mainnet consensus rules are those defined by the public specification frozen at Mainnet launch: the specification documents, locked Lean statements with the Lean modules and build configuration needed to check them, and canonical differential vectors listed by path and hash in a manifest published with the launch commit. Nothing outside that manifest is part of the specification, and adding, removing or changing a listed artifact is a rule change. A change to those rules defines a separate protocol. A release that solely restores conformance to an unambiguous requirement of those rules preserves protocol identity only when it publishes a replayable test, derived from the listed artifacts without new interpretation, that the prior release fails and it passes, and it does not freeze, reassign or invalidate an output that the listed artifacts treat as valid. Resolving an ambiguity or omission in the frozen specification is a rule change. No endorsement gives a successor authority over funds under the original rules. The project must never treat a holder’s silence as consent to migrate.

---

## 2. Cryptographic & Security Invariants

1. **Quantum-Safe Foundations:** Zero elliptic curves or discrete-log assumptions vulnerable to Shor's algorithm. All consensus, signature, and proof primitives must be post-quantum secure (strongly preferring conservative, hash-based or minimal-assumption constructions).
2. **AI-Safe Security Model:**
   - Consensus security must resist both **AI-hyperscaler hardware dominance** (evaluating miner skin-in-the-game under [`RFC-002`](./rfcs/002-proof-of-work.md)) and **AI-driven governance/Sybil capture**. No Layer 1 consensus rule may depend on, or create, a governance or identity-eligibility oracle.
   - Security claims must be backed by **machine-checked formal proofs** or **executable fuzz/property tests**, never prose assurances. Each claim made or revised after this requirement was adopted (the commit that added it to this file) must identify its assumptions, the property checked and the version of the specification or implementation covered. Tests must not be presented as proofs. A proof about a model extends to an implementation only where the relevant correspondence has also been proved.
3. **Zero Trusted Setup:** No toxic waste, no multi-party ceremony trust assumptions.

---

## 3. Engineering & Verification Invariants

1. **Permissive Licenses Only (Gate G0):** All code and dependencies must comply with [`deny.toml`](./deny.toml) (`MIT`, `Apache-2.0`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Zlib`, `Unicode-3.0`). Any pattern inspired by copyleft work must be clean-room re-implemented from behavioral specs.
2. **Formal Verification in Lean 4 (Gate G2):** Core monetary and consensus invariants are formalized in isolated Lean 4 packages under `lean/`. Every verified theorem must compile with **zero `sorry` / `sorryAx`**, **zero custom `axiom` declarations**, and transitive axioms strictly within `{propext, Classical.choice, Quot.sound}`.
3. **Spec-Lock Separation (Gate G1):** Theorem statements (`*Spec.lean`) are reviewed and locked by human domain experts; agents and contributors supply proofs in `*Proofs.lean` without weakening specifications.
