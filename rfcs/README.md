# Open Design RFCs (Phase 0 — Architecture Competition)

All technical architecture decisions for our post-quantum Store of Value L1 are intentionally **open** and decided through rigorous, adversarially Red-Teamed RFCs rather than premature lock-in.

All proposals MUST comply with [`CONSTITUTION.md`](../CONSTITUTION.md) and [`INCENTIVES.md`](../INCENTIVES.md).

See [`ARCHITECTURE.md`](../ARCHITECTURE.md) and [`rfcs/specs/wave2-tier1-consensus.md`](./specs/wave2-tier1-consensus.md) (`v5.3`) for the ratified Testnet v0 Tier-1 baseline, adversary model, and rejected alternatives; pre-Mainnet gates (`#126`, `#65`/`#85`, `#72`, spend templates `0x01..0x03`, and `#95`/`#132`) remain open below.

---

Research and design discussions remain open. Please observe the [pause on new external implementation work](../INCENTIVES.md#testnet-v0-implementation-pause) even when an RFC lists a reward tier.

## Active Open RFCs

| RFC | Topic | Status | Reward Tier |
| --- | --- | --- | --- |
| [`RFC-001`](./001-consensus-and-propagation.md) | Consensus Topology & Block Propagation | Testnet v0 Tier-1 Baseline Ratified (`wave2` `v5.3`, `#92`); P2P/MMR Extensions Open | T2 / T3 / T4 |
| [`RFC-002`](./002-proof-of-work.md) | Proof of Work & "AI-Safe" Hardware Security | Testnet v0 Tier-1 Baseline Ratified (`wave2` `v5.3`, `#92`); Open Hardware (`#95`), Quantum Cost (`#132`) & Off-Consensus HBM Open | T2 / T3 / T4 |
| [`RFC-003`](./003-pq-cryptography-and-privacy.md) | Post-Quantum Signatures, Supply Auditability & Privacy | Testnet v0 Tier-1 Baseline Ratified (`wave2` `v5.3`, `#92`); Pre-Mainnet Templates, `#63`/`#72` & Sync Proofs Open | T2 / T3 / T4 |
| [`RFC-004`](./004-contributor-incentives-and-launch.md) | Fair Launch, Emission Schedule & Contributor Recognition | Model A + Testnet v0 Emission Schedule & Dual-Beacon Launch (`#77`, `#92`, `#126`, `wave2` `v5.3`); Mainnet Emission & Ledger Governance Open | T2 / T3 / T4 |
| [`RFC-006`](./006-verified-tooling-and-borrowed-stack.md) | Verified Rust/Lean Tooling Upgrades & Borrowed Pure-Rust Node Stack | Draft | T2 / T3 / T4 |

---

## How to Submit or Red-Team an RFC

1. **Submit a Competing Proposal:** Copy [`TEMPLATE.md`](./TEMPLATE.md) to `rfcs/proposals/<rfc-number>-<your-slug>.md`, open a PR against `main`, include any supporting Rust benchmarks or Lean 4 threat models, and disclose AI assistance (`Assisted-by:`).
2. **Submit an Executable Red-Team Critique:** Open a PR or linked issue against an active proposal demonstrating a concrete attack, benchmark failure, or formal Lean 4 counterexample.
3. **Ratification:** A proposal is ratified once it survives Red-Team review, satisfies [`CONSTITUTION.md`](../CONSTITUTION.md), and receives maintainer sign-off. Ratified RFCs define the frozen Rust traits and `*Spec.lean` theorem headers for Phase 1 implementation bounties.
