# Continuum

[![CI Verification Gates](https://github.com/post-quantum-reserve/core/actions/workflows/ci-gates.yml/badge.svg)](https://github.com/post-quantum-reserve/core/actions/workflows/ci-gates.yml)
[![Lean 4](https://img.shields.io/badge/Lean_4-v4.14.0_(0_sorry)-5319E7.svg)](./lean/formalization.yaml)
[![License](https://img.shields.io/badge/License-MIT_OR_Apache--2.0-0E8A16.svg)](./deny.toml)
[![Open in GitHub Codespaces](https://img.shields.io/badge/Codespaces-Rust_%2B_Lean_4_Ready-1D76DB?logo=github)](https://codespaces.new/post-quantum-reserve/core)

> **A proof-of-work coin built to stay sound through quantum computing and the AI era: 21 million maximum, no premine, hash-based signatures, and core rules machine-checked in Lean 4.**

> [!NOTE]
> **Pre-launch. No coin exists yet.** There is no token, sale, airdrop or presale, and there never will be one. The first units of continuum will be mined after Mainnet launches. The design is still open and changes through public [RFCs](./rfcs/README.md). Anyone offering continuum today is not us.

## What It Is

Continuum is an open-source project building digital money for long-term saving. Its proposed currency, **continuum**, works like early Bitcoin, with a few changes: signatures use only hash functions (NIST FIPS 205 SLH-DSA), so a quantum computer that breaks elliptic curves can't steal coins; core rules are machine-checked in Lean 4 and tested byte-for-byte against the Rust code; and after launch the base layer is frozen, with no admin keys, no on-chain governance and no smart contracts.

| | |
| --- | --- |
| **Supply** | 21,000,000 continuum maximum, never exceeded. 1 continuum = 10⁸ atoms. |
| **Issuance** | 100% to proof-of-work miners. No premine, founder, foundation or treasury allocation. Block 0 pays nothing. |
| **Schedule** | Half in the first decade, half of what remains in twice the time (75% by year 30, 87.5% by year 70, 93.75% by year 150). [Details](./docs/monetary-policy.md). |
| **Signatures** | Hash-based `SLH-DSA-128s` across two hash families (SHA-2 and Keccak). No elliptic curves anywhere in consensus. |
| **Blocks** | One block every 2 minutes, 2 MiB weight limit, ≈2 transactions/s `[estimate]`. The base layer is for settlement, not payments at scale. |
| **Mining** | `SHA3-256` over `BLAKE3` of the block header ([`RFC-002`](./rfcs/002-proof-of-work.md)). |
| **Verification** | Supply cap, value conservation and no-double-spend proved in Lean 4 (`0 sorry`, standard axioms only) and checked against the Rust code in CI. Proofs for the Testnet v0 emission schedule are pending ([#126](https://github.com/post-quantum-reserve/core/issues/126)). |
| **After launch** | Frozen base layer: no admin keys, no governance, no upgrades by vote. |

## What It Is Not

- Not a smart-contract platform, and not fast or cheap for everyday payments on the base layer.
- Not private: amounts and addresses are public, like Bitcoin, so anyone can audit supply.
- Not a company, foundation or DAO token. Contributor credits ([`LEDGER.json`](./LEDGER.json)) are recognition only and never become coins.
- Not finished. Every design choice below the [Constitution](./CONSTITUTION.md) is still open to challenge.

## Why It Exists

1. **Quantum computers threaten today's savings coins.** Bitcoin and most other coins secure ownership with elliptic-curve signatures, which a large quantum computer could break. Moving existing coins to safe signatures needs coordinated upgrades that may take years. Continuum uses hash-based signatures from block 1, so there is nothing to migrate.
2. **AI changes who can attack and who can review.** AI speeds up both finding weaknesses and writing code faster than people can check it. Continuum answers by keeping the base layer small, proving its rules mechanically, and freezing it after launch so that nobody, human or AI, can capture governance.
3. **Fair from the first block.** Nobody gets coins without mining them. The schedule pays early miners less than Bitcoin did at the same age (9.1% of the 21 million maximum in year 1, versus 12.5% for Bitcoin) and leaves real issuance for people who arrive decades later.

Older documents call the project Post-Quantum Reserve (PQR). The repository address and existing protocol identifiers retain the original name for compatibility.

## How Decisions Are Made

Only the [Constitution](./CONSTITUTION.md) is fixed. Everything else is proposed in [RFCs](./rfcs/README.md), backed by proofs, benchmarks or runnable red-team tests, and reviewed by at least two independent passes ([`AGENTS.md`](./AGENTS.md) §1.7). [`ARCHITECTURE.md`](./ARCHITECTURE.md) is the current working baseline.

## Start Here — Canonical Docs (Read First)

| Document | What It Covers |
| --- | --- |
| [`CONSTITUTION.md`](./CONSTITUTION.md) | Non-negotiable invariants: strictly 0% premine (100% pure PoW L1 emission), hard supply cap, permanent L1 ossification, hash-only post-quantum foundations, permissive licenses (`G0`), Lean 4 formal verification (`G2`). |
| [`ARCHITECTURE.md`](./ARCHITECTURE.md) | Non-binding Testnet v0 working baseline, adversary model (`A1`–`A5`), **rejected alternatives** (e.g., no custom STARK VM at genesis, no lattices/BlockDAG), permanent Mainnet decisions, and Lean proof bar. |
| [`docs/monetary-policy.md`](./docs/monetary-policy.md) | The emission schedule in plain language: milestones, fairness, dilution versus Bitcoin, and what is still open. |
| [`INCENTIVES.md`](./INCENTIVES.md) | Phase 0 Credit-Only Mode (`LEDGER.json` recognition-only `credit_points`), contribution tiers (`T0`–`T4`, `SR`), claim rules, and executable-only Red-Team policy. |
| [`AGENTS.md`](./AGENTS.md) | PR workflow, CI gates (`G0`–`G3`), `Assisted-by:` disclosure, and multi-pass review rules ([`REVIEW.md`](./REVIEW.md)). |

---

## Already Verified on `main` (Live Lean 4 ↔ Rust Core)

Every pull request runs 5 automated CI gates ([`.github/workflows/ci-gates.yml`](./.github/workflows/ci-gates.yml)): `G0` (`cargo-deny` license audit), `G1` (Spec-Lock integrity), `G2` (Lean 4 build, standard-axiom audit & byte-for-byte Lean → Rust vector diffs), and `G3` (`cargo test --workspace --locked`).

| Verified Package / Crate | What Is Verified on `main` (`0 sorry`, Standard Axioms Only) | Rust / Benchmark Correspondence |
| --- | --- | --- |
| [`lean/monetary-invariants`](./lean/monetary-invariants) | **9 theorems:** supply-cap convergence for the **legacy** Bitcoin-style halving prototype (`≤ 21,000,000 × 10^8` for all `h : Nat`; Testnet v0 now specifies the [emission schedule](./docs/monetary-policy.md) in [Wave 2 v5.3 §5](./rfcs/specs/wave2-tier1-consensus.md), re-lock pending, #126), Merkle completeness & binding (under an injective-hash idealization), value conservation, supply-cap bound, no-double-spend | [`crates/core-types`](./crates/core-types/src/lib.rs) verified against [`vectors/verified_vectors.json`](./vectors/verified_vectors.json) (CI `diff -u` enforced; legacy emission vectors) |
| [`lean/mersenne31`](./lean/mersenne31) | **8 theorem suites:** Mersenne31 (`p = 2^31 - 1`) 62-bit division-free bit-shift reduction (`fastReduce x = x % P` for all `x < 2^62`), closure, commutativity, associativity, distributivity, identities & additive inverse | [`crates/core-types/src/mersenne31.rs`](./crates/core-types/src/mersenne31.rs) verified against [`vectors/mersenne31_vectors.json`](./vectors/mersenne31_vectors.json) (CI `diff -u` enforced) |
| [`crates/pq-bench`](./crates/pq-bench/README.md) | Zero-dependency clean-room FIPS 180-4 SHA-256 (NIST CAVP KATs) + RFC 8391-inspired WOTS+-style (`w=16`, `w=256`), XMSS-style (`h=10`), and a reduced-height non-standard toy hypertree (none KAT-conformant to RFC 8391 or NIST FIPS 205 yet) | `cargo run --release -p pq-bench` outputs reproducible latency, size & `PeakAlloc` heap metrics |
| [`lean/open-challenges`](./lean/open-challenges/README.md) | **Wave 1 Complete (4/4 solved):** `difficulty_clamp_bounds`, `cumulative_block_supply_mono`, `valid_batch_conservation_append`, `extract_proof_length_eq_path` | Verified under `leanprover/lean4:v4.14.0` |


---

## Contributing

Pick an open issue, pass CI and open a PR, with no deposit or KYC. Spare AI quota is especially useful for independent reviews. See [`CONTRIBUTING.md`](./CONTRIBUTING.md) for the credit-only rules, the agent quickstart, the review prompt and the public payout ledger.

---

## Open Architecture RFCs (Phase 0)

Protocol design decisions are intentionally open to cryptographers and Red-Teamers ([`rfcs/README.md`](./rfcs/README.md)):

- [`RFC-001`](./rfcs/001-consensus-and-propagation.md) — Consensus Topology, Difficulty Adjustment & Block Propagation
- [`RFC-002`](./rfcs/002-proof-of-work.md) — Proof of Work & "AI-Safe" Hardware Security
- [`RFC-003`](./rfcs/003-pq-cryptography-and-privacy.md) — Post-Quantum Signatures, Supply Auditability & Privacy
- [`RFC-004`](./rfcs/004-contributor-incentives-and-launch.md) — Fair Launch, Emission Schedule & Contributor Recognition

---

## Local Verification Commands

```bash
# Gate G0 — Permissive license audit
cargo deny check licenses

# Gate G3 — Rust workspace tests (including Lean 4 vector verification & NIST CAVP SHA-256 KATs)
cargo test --workspace --locked

# Run reproducible post-quantum signature benchmarks
cargo run --release -p pq-bench

# Gate G2 — Lean 4 kernel builds, standard-axiom audits & Lean -> Rust vector diffs
(cd lean/CoreLemmas && lake build && lake exe axioms)
(cd lean/monetary-invariants && lake build && lake exe axioms && lake exe export-vectors | diff -u ../../vectors/verified_vectors.json -)
(cd lean/mersenne31 && lake build && lake exe axioms && lake exe export-vectors | diff -u ../../vectors/mersenne31_vectors.json -)
(cd lean/open-challenges && lake build)
```

---

## Governance, Security & License

- **Values:** [`CONSTITUTION.md`](./CONSTITUTION.md) · **Architecture:** [`ARCHITECTURE.md`](./ARCHITECTURE.md) · **Incentives:** [`INCENTIVES.md`](./INCENTIVES.md) · **Payout Ledger:** [`LEDGER.json`](./LEDGER.json)
- **Contributing:** [`CONTRIBUTING.md`](./CONTRIBUTING.md) · **Security & Executable Red-Team Policy:** [`SECURITY.md`](./SECURITY.md)
- **License:** Dual-licensed under [`MIT`](./LICENSE-MIT) OR [`Apache-2.0`](./LICENSE-APACHE), enforced strictly via [`deny.toml`](./deny.toml).
