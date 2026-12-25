# RFC-002: Proof of Work & "AI-Safe" Hardware Security

- **Status:** Testnet v0 Tier-1 PoW & Header Baseline Ratified ([`wave2-tier1-consensus.md`](./specs/wave2-tier1-consensus.md), [`#92`](https://github.com/post-quantum-reserve/core/issues/92)); Day-0 Open Hardware (`#95`), Quantum Mining Cost (`#132`) & Off-Consensus HBM Research Open
- **Reward Eligibility:** Tier T2 (Benchmarks/Hardware PPA), Tier T3 (Ratified Extensions), Tier T4 (Executable Red-Team Breaks)
- **Baseline Anchor:** See [`ARCHITECTURE.md`](../ARCHITECTURE.md) (§2 A1, §3, §5, §6) and [`wave2-tier1-consensus.md`](./specs/wave2-tier1-consensus.md) (§2, §6.2) for the ratified Testnet v0 PoW baseline and rejected alternatives.

> **Explanation, not specification.** This RFC records the problem, the reasons and the open questions. The rules are in the [wave 2 specification](./specs/wave2-tier1-consensus.md) and the locked Lean statements it names. Where this text differs from them, this text is wrong. It is not in the specification manifest (wave 2 §6.1).

---

## Problem Statement

For a decentralized Store of Value in an era of massive AI datacenters, Proof of Work must anchor consensus to unforgeable physical energy cost while minimizing the risk of 51% censorship attacks.

## Ratified Testnet v0 Tier-1 Proof-of-Work Baseline (`wave2` / `#92` — Admission Subject to [`ARCHITECTURE.md` §8](../ARCHITECTURE.md))

1. **Native Two-Family PoW (`0x07`-Tagged Outer `SHA3-256` Over `BLAKE3`) & `SHA3-256`-Only `block_id`:**
   - **Header layout (`144 B` fixed baseline):** `nonce[0..32] · prev_hash[32..64] · tx_merkle_root[64..96] · witness_commitment_root[96..128] · timestamp_u64le[128..136] · n_bits_u32le[136..140] · version_u32le[140..144]` (`version == 1`). Placing `nonce[0..32]` first defeats first-block midstate shortcuts (#43); since `wave2` `v5.7` new timestamps are also no cheaper than new nonces while a Keccak-f[1600] permutation costs more than two `BLAKE3` compressions (`wave2` §2.2) and absorbs cleanly in `3 × 64 B` `BLAKE3` compression blocks.
   - **PoW evaluation (`h ≥ 1`):** `pow_hash(header) = SHA3-256(0x07 ‖ BLAKE3(header_144B) ‖ nonce ‖ context)` with `context = SHA3-256(0x08 ‖ header[32..144])`, computed once per template and timestamp (`97 B < 136 B` `Keccak-f[1600]` rate → `1` Keccak permutation per nonce), compared as an unsigned big-endian `U256` via `pow_hash(header) ≤ expand(header.n_bits)`. Height `0` is unmined (`nonce == [0u8; 32]`, `chain_work(0) = 0`, accepted iff `block_id(header) == network.expected_genesis_id`).
   - **Canonical block identity:** `block_id(header) = SHA3-256(0x06 ‖ header_144B)` is used for `expected_genesis_id`, `prev_hash`, `SighashPreimage.genesis_hash`, P2P inventory, and SPV chain linkage so block identity does not rest on `BLAKE3` collision resistance. Neither does binding one proof of work to one header: two headers with one `pow_hash` give a `SHA3-256` collision (`PowBindsStmt`, `wave2` §2.2).
   - **Rejected PoW designs:** Bitcoin `AuxPoW` / shared `SHA-256d` (zero-stranded-CAPEX pool overhang and legacy Bitcoin coinbase parser coupling), pure memory-hard / HBM GPU PoW without finality (rentable hyperscaler fleets), "useful work" AI PoW (non-deterministic, subsidizes competing-chain forgery), and L1 HBM subsidy splits (`s = 0`).
2. **100 % Off-Consensus Cold-Start (`A1`) Defense:**
   - Publish permissive (`MIT OR Apache-2.0`) open-source GPU kernels, FPGA synthesis flows, and ASIC RTL for `pow_hash` prior to Mainnet Block 0 ([#95](https://github.com/post-quantum-reserve/core/issues/95)), collapsing private-bitstream efficiency asymmetries in [`crates/adversary-sim/src/a1_rental.rs`](../crates/adversary-sim/src/a1_rental.rs).
   - Calibrate `GENESIS_NBITS` conservatively on the hard side (`F_safety ≥ 10×` over `#95` reference throughput × estimated launch fleet; see [`RFC-004`](./004-contributor-incentives-and-launch.md)) and expose work-cost confirmation thresholds in `crates/node` RPC ([#86](https://github.com/post-quantum-reserve/core/issues/86)).

## Remaining Open Design & Measurement Questions

1. **Day-0 Open Hardware Suite & Sourced `A1` PPA Telemetry (`#95`):**
   - Deliver `Verilator` + `cocotb` KAT-verified RTL, FPGA synthesis scripts, OpenROAD PPA estimates, and GPU reference kernels, plus the three-metric integer `ASERT-2d` cold-start calibration report (first-block wait, wall time to `≤ 132 s` `+10 %` spacing, and fixed-horizon issuance delta).
2. **Quantum Mining & Grover Speedup Audit (`ARCHITECTURE.md` §2 `A4`, [`#132`](https://github.com/post-quantum-reserve/core/issues/132)):**
   - Using `#95` classical calibration, publish cost-per-accepted-block comparisons for `pow_hash` across classical ASICs vs. quantum error-corrected fleets (`60 / 120 / 180 / 300 s` interval comparison and sequential/parallel Grover depth bounds) prior to Mainnet freeze.
3. **Strictly Off-Consensus HBM Coprocessor Acceleration (`#100`, `#104`):**
   - Evaluate optional, zero-L1-TCB HBM acceleration (stateless sync receipts, PIR light-wallet queries, batch screening) that never alters consensus validity or block rewards.
   - The consensus-level alternative (a reward-only HBM share of issuance) and the open problem behind it are recorded, not adopted, in [`proposals/002-elastic-hbm-participation.md`](./proposals/002-elastic-hbm-participation.md).
