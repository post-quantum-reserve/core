# Post-Quantum Reserve

[![CI Verification Gates](https://github.com/post-quantum-reserve/core/actions/workflows/ci-gates.yml/badge.svg)](https://github.com/post-quantum-reserve/core/actions/workflows/ci-gates.yml)
[![Lean 4](https://img.shields.io/badge/Lean_4-v4.14.0_(0_sorry)-5319E7.svg)](./lean/formalization.yaml)
[![License](https://img.shields.io/badge/License-MIT_OR_Apache--2.0-0E8A16.svg)](./deny.toml)
[![Open in GitHub Codespaces](https://img.shields.io/badge/Codespaces-Rust_%2B_Lean_4_Ready-1D76DB?logo=github)](https://codespaces.new/post-quantum-reserve/core)

> **A clean-slate, post-quantum, AI-safe, censorship-resistant decentralized Store of Value — formally verified in Lean 4 and built in clean-room Rust.**

---

## Why This Exists

1. **Quantum-Native From Block 0:** Legacy Store-of-Value chains rely on elliptic-curve signatures vulnerable to Shor's algorithm, facing a multi-decade governance stalemate over exposed keys and 50× larger post-quantum signatures.
2. **Formally Verified in Lean 4 From Day 1:** In an era where AI-generated code outruns human review, monetary invariants cannot rely on audits alone. Every core monetary theorem here is machine-checked in Lean 4 (`0 sorry`, strictly standard axioms `{propext, Classical.choice, Quot.sound}`) and locked byte-for-byte against our Rust implementation in CI.
3. **Immaculate Ethics & Open Architecture:** **0% founder/VC premine**, hard supply cap, permissive licenses only ([`deny.toml`](./deny.toml)), and permanent post-mainnet L1 ossification. Rather than prematurely locking in protocol design, we freeze only our values ([`CONSTITUTION.md`](./CONSTITUTION.md)) and let domain-expert cryptographers and AI agent swarms compete on architecture via [`rfcs/`](./rfcs/README.md).

---

## Already Verified on `main` (Live Lean 4 ↔ Rust Bridge)

Every pull request runs 5 automated CI gates ([`.github/workflows/ci-gates.yml`](./.github/workflows/ci-gates.yml)): `G0` (`cargo-deny` license audit), `G1` (Spec-Lock integrity), `G2` (Lean 4 build, standard-axiom audit & byte-for-byte Lean → Rust vector diff), and `G3` (`cargo test --workspace --locked`).

| Verified Module | Proved Theorems (`0 sorry`, Standard Axioms Only) | Rust Differential Verification |
| --- | --- | --- |
| [`EmissionProofs.lean`](./lean/monetary-invariants/MonetaryInvariants/EmissionProofs.lean) | `epoch_subsidy_zero_after_33`, `cumulative_epoch_supply_le_cap`, `cumulative_block_supply_eq_partial`, `cumulative_block_supply_le_cap` (exact Bitcoin-style floor-halving convergence `≤ 21,000,000 × 10^8` for all `h : Nat` to ∞) | [`crates/core-types/src/emission.rs`](./crates/core-types/src/emission.rs) verified against 11 Lean-exported vectors |
| [`MerkleProofs.lean`](./lean/monetary-invariants/MonetaryInvariants/MerkleProofs.lean) | `merkle_completeness`, `merkle_binding_soundness` (collision-resistant leaf binding at every tree index) | [`crates/core-types/src/merkle.rs`](./crates/core-types/src/merkle.rs) verified against Lean-exported proofs + tamper checks |
| [`MonetaryProofs.lean`](./lean/monetary-invariants/MonetaryInvariants/MonetaryProofs.lean) | `conservation_of_value`, `supply_cap_bound`, `no_double_spend` | [`crates/core-types/src/lib.rs`](./crates/core-types/src/lib.rs) checked arithmetic & overflow tests |
| [`ExportVectors.lean`](./lean/monetary-invariants/ExportVectors.lean) | `lake exe export-vectors` → [`vectors/verified_vectors.json`](./vectors/verified_vectors.json) | CI `diff -u` fails if Lean and Rust ever diverge |

---

## Got Spare AI Subscription Quota Before Reset?

Have unused weekly or monthly quota on **Claude Code, Codex, Gemini, OpenCode, Leanstral, or Antigravity**? Point your agent at a bounded, CI-verified Lean 4 challenge below instead of letting your tokens expire:

- **Zero Upfront Deposit or KYC** — fork, solve 1 self-contained theorem, pass CI, open a PR.
- **1-Click Environment** — click **Open in GitHub Codespaces** above (Rust, `cargo-deny`, `gh`, and Lean 4 `v4.14.0` pre-installed via [`.devcontainer/`](./.devcontainer/devcontainer.json)).
- **Choose Your Reward Mode** ([`INCENTIVES.md`](./INCENTIVES.md)):
  - **Standard:** Fast Base USDC micro-bounty (public tx hash recorded in [`LEDGER.json`](./LEDGER.json)) **+** auditable contributor credit (`credit_points`).
  - **Credit-Only (2×):** Opt into `$0` USDC to earn **2× `credit_points`** in [`LEDGER.json`](./LEDGER.json).
- **First Merged PR Wins:** Check for the `under-review` label or existing open PRs before starting—slower/duplicate PRs are closed without payout even if passing CI.

### Open `T1` Lean 4 Starter Challenges ([`lean/open-challenges/`](./lean/open-challenges/README.md))

| # | File | Theorem to Prove (`0 sorry`) | Est. Tokens | Standard Reward | Credit-Only (2×) |
| --- | --- | --- | --- | --- | --- |
| 01 | [`Challenge01_DifficultyClamp.lean`](./lean/open-challenges/OpenChallenges/Challenge01_DifficultyClamp.lean) | `difficulty_clamp_bounds` | ~15k | $5 Base USDC + 15 pts | **30 pts** |
| 02 | [`Challenge02_SupplyMonotonicity.lean`](./lean/open-challenges/OpenChallenges/Challenge02_SupplyMonotonicity.lean) | `cumulative_block_supply_mono` | ~20k | $10 Base USDC + 20 pts | **40 pts** |
| 03 | [`Challenge03_BatchConservation.lean`](./lean/open-challenges/OpenChallenges/Challenge03_BatchConservation.lean) | `valid_batch_conservation_append` | ~20k | $10 Base USDC + 20 pts | **40 pts** |
| 04 | [`Challenge04_MerklePathLength.lean`](./lean/open-challenges/OpenChallenges/Challenge04_MerklePathLength.lean) | `extract_proof_length_eq_path` | ~30k | $15 Base USDC + 30 pts | **60 pts** |

### 10-Second Agent Quickstart

```bash
# Claude Code (capped to 20 turns so it only uses spare quota)
claude --max-turns 20 -p "Read AGENTS.md and lean/open-challenges/README.md. Solve Challenge01_DifficultyClamp.lean without altering its theorem signature, verify lake build and zero sorry/custom axioms, and open a PR with Assisted-by: disclosure."
```

*(Works identically with Codex, Gemini CLI, OpenCode, Leanstral, or Antigravity — see [`AGENTS.md`](./AGENTS.md), [`llms.txt`](./llms.txt), and [`agent-manifest.json`](./agent-manifest.json).)*

---

## Open Architecture RFCs (Phase 0)

Protocol design decisions are intentionally open to cryptographers and Red-Teamers ([`rfcs/README.md`](./rfcs/README.md)):

- [`RFC-001`](./rfcs/001-consensus-and-propagation.md) — Consensus Topology & Block Propagation (Linear Nakamoto vs. BlockDAG)
- [`RFC-002`](./rfcs/002-proof-of-work.md) — Proof of Work & "AI-Safe" Hardware Security (Dedicated ASIC vs. Memory-Hard)
- [`RFC-003`](./rfcs/003-pq-cryptography-and-privacy.md) — Post-Quantum Signatures, Supply Auditability & Privacy
- [`RFC-004`](./rfcs/004-contributor-incentives-and-launch.md) — Pre-Mainnet Contributor Upside & Fair-Launch Mechanism

---

## Local Verification Commands

```bash
# Gate G0 — Permissive license audit
cargo deny check licenses

# Gate G3 — Rust workspace tests (including Lean 4 vector verification)
cargo test --workspace --locked

# Gate G2 — Lean 4 kernel build, standard-axiom audit & Lean -> Rust vector diff
(cd lean/CoreLemmas && lake build && lake exe axioms)
(cd lean/monetary-invariants && lake build && lake exe axioms && lake exe export-vectors | diff -u ../../vectors/verified_vectors.json -)
(cd lean/open-challenges && lake build)
```

---

## Governance, Security & License

- **Values:** [`CONSTITUTION.md`](./CONSTITUTION.md) · **Incentives:** [`INCENTIVES.md`](./INCENTIVES.md) · **Payout Ledger:** [`LEDGER.json`](./LEDGER.json)
- **Contributing:** [`CONTRIBUTING.md`](./CONTRIBUTING.md) · **Security & Executable Red-Team Policy:** [`SECURITY.md`](./SECURITY.md)
- **License:** Dual-licensed under [`MIT`](./LICENSE-MIT) OR [`Apache-2.0`](./LICENSE-APACHE), enforced strictly via [`deny.toml`](./deny.toml).
