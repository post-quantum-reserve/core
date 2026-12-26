# `adversary-sim` — Executable Adversary Harnesses (`A1`, `A2`, `A3`)

Clean-room, zero-dependency Rust simulation crate (`#![forbid(unsafe_code)]`) providing reproducible quantitative models for [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §2 and §5:

- **`A1` (`src/a1_rental.rs`):** Hashrate-matched 51% attack cost model separating **Cold-Start** (honest = GPU) and **Mature** (honest = dedicated ASIC) regimes, with spot-market liquidity caps (`INFEASIBLE` when exceeded), a **combined rental** check of one attacker renting GPUs, H100s and FPGAs together, and an **algorithm-sharing** borrowed-hashrate scenario. The dedicated-ASIC input is derived from vendor figures for SHA3 and BLAKE3 miners of other coins; the method and links are in `reference_profiles`.
- **`A2` (`src/a2_partition.rs`):** Single-side liveness under 40%–60% hashrate drops (256-bit `ASERT-2d` vs. exact window-based 2,016-block epoch phases `k=1, 1008, 2016`) **plus** a two-sided partition-and-rejoin simulation showing minority-fork reorg depths of **318–1,247 blocks** across 24h–72h splits (relevant for exchange confirmation & finality policy; deterministic expected-value model valid for long splits, whereas short `<=1h` splits require stochastic Poisson modelling).
- **`A3` (`src/a3_starlink.rs`):** Analytical **differential orphan-rate** model for an uplink-constrained Starlink LEO (`15 Mbps` up / `50 Mbps` down) or orbital (`5 Mbps` up / `10 Mbps` down) miner publishing proportional `B_max` PQ blocks (`T = 15s..300s`) against a 1% fiber baseline, including a **mempool overlap sensitivity sweep (`90%–99.5%`)**. Assumes warm, persistent TCP/QUIC peer connections and models publishing delay only (cold-start slow-start and stale-tip receive lag are noted limitations).

> **Status (`ARCHITECTURE.md` §8):** Non-consensus analysis/simulation crate; hardware and link inputs are tagged `[estimate]` pending sourced telemetry. Its internal `asert_next_target_u256` mirrors RFC-001 (#38) and is a prototype, not consensus code. The consensus mirror of the spec-locked `AsertSpec.lean` is `core_types::asert` (#86), admitted under §8(a).

## Running

```bash
# Run invariant unit tests in debug and release modes
cargo test -p adversary-sim --locked
cargo test -p adversary-sim --locked --release

# Generate all A1/A2/A3 Markdown tables (default inputs)
cargo run --release --locked -p adversary-sim

# Emit all tables and [estimate]-tagged inputs as a single JSON document
cargo run --release --locked -p adversary-sim -- --json

# Re-run A1/A1b/A1c with input overrides
cargo run --release --locked -p adversary-sim -- \
  --json \
  --block-time-secs 90 \
  --usd-per-kwh 0.08 \
  --gpu-usd-per-hr rtx4090=0.50 \
  --gpu-usd-per-hr h100=2.50 \
  --fpga-usd-per-hr vu13p=1.75
```

## Command-Line Flags

With no arguments, `adversary-sim` prints the Markdown tables using the built-in `[estimate]` parameters (`T = 120 s`, `$0.05/kWh`, and the reference 2026 hardware and link profiles).

- `--json` — Print a single RFC 8259 JSON document containing `"schema": 1`, `"evidence_status"`, `"inputs"` (every parameter explicitly tagged `"status": "estimate"`), and one array per table (`a1_attack_cost`, `a1b_algorithm_sharing`, `a1c_combined_rental`, `a2a_single_side_liveness`, `a2b_partition_rejoin`, `a3a_differential_orphan`, `a3b_mempool_overlap_sweep`). Non-finite numbers (such as the `0 MW` peer ratios in `A1b` and the costs in `A1c` when rentals are too small) are serialized as `null`, never `Infinity` or `NaN`.
- `--block-time-secs <SECS>` (or `--block-time-secs=<SECS>`) — Override the block interval in seconds passed to the `A1`, `A1b` and `A1c` 6-block cost calculations. (`A2` uses `a2_partition::TARGET_SPACING_SECS = 120` internally, and `A3` sweeps fixed proportional `(T, B_max)` envelopes.)
- `--usd-per-kwh <USD>` (or `--usd-per-kwh=<USD>`) — Override the industrial electricity price in USD/kWh passed to `A1` (owned-ASIC OPEX) and `A1b` (`2x` electricity hashprice proxy).
- `--gpu-usd-per-hr <PROFILE>=<USD>` (also `<PROFILE> <USD>` or `<USD>`) — Override the hourly spot-rental price in USD/hour for a named GPU profile in `A1` and `A1c`:
  - `rtx4090` (or `consumer-gpu`, or `"Consumer GPU (RTX 4090 spot) [est]"` — default when `<PROFILE>` is omitted)
  - `h100` (or `datacenter-gpu`, or `"AI Datacenter GPU (H100/B200 spot) [est]"`)
  May be passed more than once to override both GPU profiles.
- `--fpga-usd-per-hr <PROFILE>=<USD>` (also `<PROFILE> <USD>` or `<USD>`) — Override the hourly spot-rental price in USD/hour for the named FPGA profile in `A1` and `A1c`:
  - `vu13p` (or `fpga`, or `"FPGA (VU13P-class spot) [est]"` — default when `<PROFILE>` is omitted)

All numeric overrides must be finite numbers strictly greater than `0`. Zero, negative, `NaN`, infinite, or unparsable values—as well as unknown profile names or unknown flags—are rejected with an error message on `stderr` and exit code `1`.
