# Open Design RFCs (Phase 0 — Architecture Competition)

All technical architecture decisions for our post-quantum Store of Value L1 are intentionally **open** and decided through rigorous, adversarially Red-Teamed RFCs rather than premature lock-in.

All proposals MUST comply with [`CONSTITUTION.md`](../CONSTITUTION.md) and [`INCENTIVES.md`](../INCENTIVES.md).

See [`ARCHITECTURE.md`](../ARCHITECTURE.md) and [`rfcs/specs/wave2-tier1-consensus.md`](./specs/wave2-tier1-consensus.md) for the ratified Testnet v0 Tier-1 baseline, adversary model, and rejected alternatives; pre-Mainnet gates (`#126`, `#65`/`#85`, spend templates `0x01` and `0x03`, and `#95`/`#132`) remain open below.

RFCs explain the design and record its reasons. They are not the specification: the rules are in the wave 2 file and the locked Lean statements, and no RFC is in the specification manifest (wave 2 §6.1).

---

Research and design discussions remain open, but the reward tiers listed below are historical and no longer active offers (except `T4` security breaks on `main`, see [SECURITY.md](../SECURITY.md)). New external implementation work is [closed until launch](../INCENTIVES.md#no-new-external-implementation-work-before-launch).

## Active Open RFCs

| RFC | Topic | Status | Reward Tier (see note above) |
| --- | --- | --- | --- |
| [`RFC-001`](./001-consensus-and-propagation.md) | Consensus Topology & Block Propagation | Testnet v0 Tier-1 Baseline Ratified (`wave2`, `#92`); P2P Extensions Open | Historical: T2 / T3 (no active reward) |
| [`RFC-002`](./002-proof-of-work.md) | Proof of Work & "AI-Safe" Hardware Security | Testnet v0 Tier-1 Baseline Ratified (`wave2`, `#92`); Open Hardware (`#95`), Quantum Cost (`#132`) & Off-Consensus HBM Open | Historical: T2 / T3 (no active reward) |
| [`RFC-003`](./003-pq-cryptography-and-privacy.md) | Post-Quantum Signatures, Supply Auditability & Privacy | Testnet v0 Tier-1 Baseline Ratified (`wave2`, `#92`); Pre-Mainnet Templates, `#63` & Sync Proofs Open | Historical: T2 / T3 (no active reward) |
| [`RFC-004`](./004-contributor-incentives-and-launch.md) | Fair Launch, Emission Schedule & Contributor Recognition | Model A + Testnet v0 Emission Schedule & Dual-Beacon Launch (`#77`, `#92`, `#126`, `wave2`); Mainnet Emission & Ledger Governance Open | Historical: T2 / T3 (no active reward) |

---

## How to Submit or Red-Team an RFC

1. **Submit a Competing Proposal:** Copy [`TEMPLATE.md`](./TEMPLATE.md) to `rfcs/proposals/<rfc-number>-<your-slug>.md`, open a PR against `main`, include any supporting Rust benchmarks or Lean 4 threat models, and disclose AI assistance (`Assisted-by:`).
2. **Submit an Executable Red-Team Critique:** Open a PR or linked issue against an active proposal demonstrating a concrete attack, benchmark failure, or formal Lean 4 counterexample.
3. **Ratification:** A proposal is ratified once it survives Red-Team review, satisfies [`CONSTITUTION.md`](../CONSTITUTION.md), and receives maintainer sign-off. Ratification records the accepted design. The rules themselves are in the wave 2 specification and in the locked `*Spec.lean` files that `ARCHITECTURE.md` §8(a) admits.
