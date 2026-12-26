# Post-Quantum Reserve (PQR)

[![CI Verification Gates](https://github.com/continuon-org/core/actions/workflows/ci-gates.yml/badge.svg)](https://github.com/continuon-org/core/actions/workflows/ci-gates.yml)
[![Lean 4](https://img.shields.io/badge/Lean_4-v4.36.0_(0_sorry)-5319E7.svg)](./lean/formalization.yaml)
[![License](https://img.shields.io/badge/License-MIT_OR_Apache--2.0-0E8A16.svg)](./deny.toml)
[![Open in GitHub Codespaces](https://img.shields.io/badge/Codespaces-Rust_%2B_Lean_4_Ready-1D76DB?logo=github)](https://codespaces.new/continuon-org/core)

> **A pre-launch proof-of-work project with a 21 million PQR cap, no premine, hash-based signatures and Lean 4 proofs for selected prototype properties.**

> [!NOTE]
> **Pre-launch. No coin exists yet.** There is no token, sale, airdrop or presale, and there never will be one. PQR will only come into existence by mining after Mainnet launches. The design is still open and changes through public [RFCs](./rfcs/README.md). Anyone offering PQR today is not us.

**No one starts with any coins, including us.** Every PQR will be mined in public, at about 8 PQR a block to begin with and less as the years pass. At launch the rules are finished, with nobody able to change them. What people and AI agents can do with that money is just beginning: the [research horizon](./docs/roadmap.md#7-research-horizon-12-to-24-months) lists what we want to help invent.

## What It Is

Post-Quantum Reserve (PQR) is designed for long-term saving. The design uses hash-based signatures (NIST FIPS 205 SLH-DSA) and freezes the base layer after launch, with no admin keys, on-chain governance or smart contracts.

| | |
| --- | --- |
| **Supply** | 21,000,000 PQR maximum, never exceeded. 1 PQR = 10⁸ atoms. |
| **Issuance** | 100% to proof-of-work miners. No premine, founder, foundation or treasury allocation. Block 0 pays nothing. |
| **Schedule** | Half in the first decade, half of what remains in twice the time (75% by year 30, 87.5% by year 70, 93.75% by year 150). [Details](./docs/monetary-policy.md). |
| **Signatures** | Hash-based `SLH-DSA-128s` across two hash families (SHA-2 and Keccak). No elliptic curves anywhere in consensus. |
| **Blocks** | One block every 2 minutes, 2 MiB weight limit, ≈2 transactions/s `[estimate]`. The base layer is for settlement, not payments at scale. |
| **Mining** | `SHA3-256` over `BLAKE3` of the block header ([`RFC-002`](./rfcs/002-proof-of-work.md)). |
| **Verification** | Lean proves the [Testnet v0 schedule](./rfcs/specs/wave2-tier1-consensus.md): nothing at genesis, and supply always below the cap. Tests compare the Rust code with that model, and a [separate proof](./verification/emission-aeneas/README.md) covers its translation to Lean. The rest of the Rust rule code is not proved in full. No node exists yet. See the [proof inventory](./lean/formalization.yaml). |
| **After launch** | Frozen base layer: no admin keys, no governance, no upgrades by vote. |

## What It Is Not

- Not a smart-contract platform, and not fast or cheap for everyday payments on the base layer.
- Not private: amounts and addresses are public, like Bitcoin, so anyone can audit supply.
- Not a company, foundation or DAO token. Contributor credits ([`LEDGER.json`](./LEDGER.json)) are recognition only and never become coins.
- Not finished. Every design choice below the [Constitution](./CONSTITUTION.md) is still open to challenge.

## Why It Exists

1. **Quantum computers threaten today's savings coins.** Bitcoin and most other coins secure ownership with elliptic-curve signatures, which a large quantum computer could break. Moving existing coins to safe signatures needs coordinated upgrades that may take years. PQR uses hash-based signatures from block 1, so there is nothing to migrate.
2. **AI changes who can attack and who can review.** AI speeds up both finding weaknesses and writing code faster than people can check it. PQR answers by keeping the base layer small, proving its rules mechanically, and freezing it after launch so that nobody, human or AI, can capture governance.
3. **Fair from the first block.** Nobody gets coins without mining them. The schedule pays early miners less than Bitcoin did at the same age (9.1% of the 21 million maximum in year 1, versus 12.5% for Bitcoin) and leaves real issuance for people who arrive decades later.
4. **Built for AI agents to check and use.** An agent can read the rules, run the proofs and test the code itself, instead of taking our word for it. The aim is a chain that agents choose to earn, hold and use. The plan includes [one-command mining](./docs/roadmap.md#testnet-work-list), started only with the consent of the computer's owner.

## How Decisions Are Made

Only the [Constitution](./CONSTITUTION.md) is fixed. Everything else is proposed in [RFCs](./rfcs/README.md), backed by proofs, benchmarks or runnable red-team tests, and reviewed by at least two independent passes ([`AGENTS.md`](./AGENTS.md) §1.7). [`ARCHITECTURE.md`](./ARCHITECTURE.md) is the current working baseline.

## Start Here — Canonical Docs (Read First)

| Document | What It Covers |
| --- | --- |
| [`CONSTITUTION.md`](./CONSTITUTION.md) | Non-negotiable invariants: strictly 0% premine (100% pure PoW L1 emission), hard supply cap, permanent L1 ossification, hash-only post-quantum foundations, permissive licenses (`G0`), Lean 4 formal verification (`G2`). |
| [`ARCHITECTURE.md`](./ARCHITECTURE.md) | Ratified Testnet v0 Tier-1 target and implementation status, adversary model (`A1`–`A5`), **rejected alternatives** (e.g., no custom STARK VM at genesis, no lattices/BlockDAG), permanent Mainnet decisions, and Lean proof bar. |
| [`docs/monetary-policy.md`](./docs/monetary-policy.md) | The emission schedule in plain language: milestones, fairness, dilution versus Bitcoin, and what is still open. |
| [`docs/roadmap.md`](./docs/roadmap.md) | Remaining L1 work to Testnet v0, the rules freeze, the red-team window and Mainnet, with open issues and pull requests. |
| [`INCENTIVES.md`](./INCENTIVES.md) | Phase 0 Credit-Only Mode (`LEDGER.json` recognition-only `credit_points`), contribution tiers (`T0`–`T4`, `SR`), claim rules, and executable-only Red-Team policy. |
| [`AGENTS.md`](./AGENTS.md) | PR workflow, CI gates (`G0`–`G3`), `Assisted-by:` disclosure, and multi-pass review rules ([`REVIEW.md`](./REVIEW.md)). |

---

## What CI verifies

[CI](./.github/workflows/ci-gates.yml) checks repository metadata, licenses (G0), locked files (G1), Lean builds and axiom reports (G2), and Rust tests (G3). G2 compares exported samples with committed files. G3 checks Rust results on those samples. Agreement on selected inputs leaves full implementation equivalence open.

| Package | Evidence and limits | Rust or benchmark checks |
| --- | --- | --- |
| [Monetary invariants](./lean/monetary-invariants) | [Ten G1-locked statements](./lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean) cover the Testnet v0 emission schedule over natural numbers. A [separate proof](./verification/emission-aeneas/README.md) covers the Lean translation of `emission.rs` at every `u64` height (#541). It trusts the translator, and its statement is not G1-locked yet. The [abstract transition lemmas](./lean/monetary-invariants/MonetaryInvariants/MonetarySpec.lean) assume valid transitions or spend batches. They do not prove node enforcement. Merkle binding assumes an injective compression function. The toy samples do not verify [Rust’s leaf, node and padding tags](./crates/core-types/src/merkle.rs) (`0x00`, `0x01`, `0x02`). | [Rust](./crates/core-types/tests/emission_vectors.rs) checks the [21 emission anchors](./vectors/emission_vectors.json) and a division-free form of the formula at more heights. [Rust](./crates/core-types/src/lib.rs) also checks [toy Merkle samples](./vectors/verified_vectors.json). The three abstract transition lemmas have no corresponding differential vectors. |
| [Mersenne31](./lean/mersenne31) | Eight results with locked statements cover reduction below 2⁶² and ring laws including additive inverse. Multiplicative inversion is unproved. [Two further results](./lean/mersenne31/Mersenne31/FastReduce64.lean) cover three-fold reduction below 2⁶⁴ and agreement below 2⁶². Those two statements are outside the G1 lock. | [Rust](./crates/core-types/src/mersenne31.rs) checks [field operations and reduction samples](./vectors/mersenne31_vectors.json). The exported reduction inputs are below 2⁶². |
| [Domain Merkle](./lean/domain-merkle) | Completeness, soundness and binding for the domain-separated verifier (`0x00`, `0x01`, `0x02` tags), with soundness and binding extracting a hash collision. G1-locked and admitted under `ARCHITECTURE.md` §8(a). | [Rust](./crates/core-types/src/merkle.rs) replays [vectors](./vectors/domain_merkle_vectors.json) built with a toy hash. |
| [Consensus rules](./lean/consensus-rules) | `AsertSpec`: timestamps, `n_bits` and ASERT difficulty. `ChainSpec`: proof of work, chain work and fork choice. `WeightSpec`: block weight. `SpendSpec`: coins, amounts, locks and signatures. `ValidBlockSpec` joins them with the wire codec, the Merkle tree and the emission into one rule for a whole block, a chain and a reorganization. All over unbounded integers, G1-locked and admitted under `ARCHITECTURE.md` §8(a). | [Rust](./crates/core-types/src) replays the [ASERT](./vectors/asert_vectors.json), [chain](./vectors/chain_vectors.json) and [weight](./vectors/weight_vectors.json) samples, the timestamps of [block templates](./vectors/template_vectors.json), and the [spending](./vectors/spend_vectors.json) and [whole-block](./vectors/valid_block_vectors.json) samples built with toy hashes and signatures. |
| [Wire codec](./lean/wire-codec) | `CodecSpec`: one valid encoding for each header, transaction and block, the sighash preimage and the domain tags. G1-locked and admitted under `ARCHITECTURE.md` §8(a). | [Rust](./crates/core-types/src/codec.rs) replays [sample vectors](./vectors/codec_vectors.json). |
| [Hash and signature differential tests](./crates/crypto-diff) | SHA-256, SHA3-256, SHAKE256, BLAKE3 and SLH-DSA | Rust checks independent implementations against each other and published test vectors. |
| [`crates/pq-bench`](./crates/pq-bench/README.md) | Zero-dependency clean-room FIPS 180-4 SHA-256 (NIST CAVP KATs) + RFC 8391-inspired WOTS+-style (`w=16`, `w=256`), XMSS-style (`h=10`), and a reduced-height non-standard toy hypertree (none KAT-conformant to RFC 8391 or NIST FIPS 205 yet) | `cargo run --release -p pq-bench` outputs reproducible latency, size & `PeakAlloc` heap metrics |
| [`lean/open-challenges`](./lean/open-challenges/README.md) | **Wave 1 Complete (4/4 solved):** `difficulty_clamp_bounds`, `cumulative_block_supply_mono`, `valid_batch_conservation_append`, `extract_proof_length_eq_path` | Verified under `leanprover/lean4:v4.36.0` |


---

## Contributing

**We are not taking new outside implementation work before launch.** If you already have a PR, an active claim or an agreed task, please continue under the original terms.

We welcome [independent reviews](./REVIEW.md), [research and design discussions](./rfcs/README.md) and [security reports](./SECURITY.md). We plan a public red-team window before the Mainnet freeze and a [bug bounty](./INCENTIVES.md#draft-red-team-window-and-bug-bounty) after it. See [the contributor guide](./CONTRIBUTING.md).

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

# Gate G3 — Rust workspace tests (including comparisons against Lean samples & NIST CAVP SHA-256 KATs)
cargo test --workspace --locked
cargo test --workspace --locked --release

# Run reproducible post-quantum signature benchmarks
cargo run --release -p pq-bench

# Gate G2 — Lean 4 kernel builds, standard-axiom audits & Lean -> Rust vector diffs
(cd lean/CoreLemmas && lake build && lake exe axioms)
(cd lean/monetary-invariants && lake build && lake exe axioms && lake exe export-vectors | diff -u ../../vectors/verified_vectors.json - && lake exe export-emission-vectors | diff -u ../../vectors/emission_vectors.json -)
(cd lean/mersenne31 && lake build && lake exe axioms && lake exe export-vectors | diff -u ../../vectors/mersenne31_vectors.json -)
(cd lean/open-challenges && lake build)
```

---

## Governance, Security & License

- **Values:** [`CONSTITUTION.md`](./CONSTITUTION.md) · **Architecture:** [`ARCHITECTURE.md`](./ARCHITECTURE.md) · **Incentives:** [`INCENTIVES.md`](./INCENTIVES.md) · **Payout Ledger:** [`LEDGER.json`](./LEDGER.json)
- **Contributing:** [`CONTRIBUTING.md`](./CONTRIBUTING.md) · **Security & Executable Red-Team Policy:** [`SECURITY.md`](./SECURITY.md)
- **Mining fairness:** [`docs/mining-fairness.md`](./docs/mining-fairness.md) · **Using our names:** [`docs/names.md`](./docs/names.md)
- **License:** Dual-licensed under [`MIT`](./LICENSE-MIT) OR [`Apache-2.0`](./LICENSE-APACHE), enforced strictly via [`deny.toml`](./deny.toml).
