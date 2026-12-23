# `adversary-sim` — Executable Adversary Harnesses (`A1`, `A2`, `A3`)

Clean-room, zero-dependency Rust simulation crate (`#![forbid(unsafe_code)]`) providing reproducible quantitative models for [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §2 and §5:

- **`A1` (`src/a1_rental.rs`):** Hashrate-matched 51% attack cost model separating **Cold-Start** (honest = GPU) and **Mature** (honest = dedicated ASIC) regimes, with spot-market liquidity caps (`INFEASIBLE` when exceeded) and an **algorithm-sharing** borrowed-hashrate scenario.
- **`A2` (`src/a2_partition.rs`):** Single-side liveness under 40%–60% hashrate drops (256-bit `ASERT-2d` vs. exact window-based 2,016-block epoch phases `k=1, 1008, 2016`) **plus** a two-sided partition-and-rejoin simulation showing minority-fork reorg depths of **318–1,247 blocks** across 24h–72h splits (relevant for exchange confirmation & finality policy; deterministic expected-value model valid for long splits, whereas short `<=1h` splits require stochastic Poisson modelling).
- **`A3` (`src/a3_starlink.rs`):** Analytical **differential orphan-rate** model for an uplink-constrained Starlink LEO (`15 Mbps` up / `50 Mbps` down) or orbital (`5 Mbps` up / `10 Mbps` down) miner publishing proportional `B_max` PQ blocks (`T = 15s..300s`) against a 1% fiber baseline, including a **mempool overlap sensitivity sweep (`90%–99.5%`)**. Assumes warm, persistent TCP/QUIC peer connections and models publishing delay only (cold-start slow-start and stale-tip receive lag are noted limitations).

> **Status (`ARCHITECTURE.md` §8):** Non-consensus analysis/simulation crate; hardware and link inputs are tagged `[estimate]` pending sourced telemetry. Its internal `asert_next_target_u256` mirrors RFC-001 (#38) and is a prototype, not consensus code. The consensus mirror of the spec-locked `AsertSpec.lean` is `core_types::asert` (#86), admitted under §8(a).

## Running

```bash
# Run invariant unit tests in debug and release modes
cargo test -p adversary-sim --locked
cargo test -p adversary-sim --locked --release

# Generate all A1/A2/A3 Markdown tables
cargo run --release --locked -p adversary-sim
```
