# SLH-DSA 264-Signature Block Verification Benchmark

This document describes the full-block SLH-DSA signature verification benchmark (`crates/crypto-diff/examples/block_verify.rs`) for `ARCHITECTURE.md` §5 gate 3 (issue #65).

Mainnet signature weights remain unfrozen until worst-case 264-signature block verification is measured on real machines against the **500 ms** limit. The gate rows of the results table are still empty. Two runs on a cloud VM are recorded under [Sandbox runs](#sandbox-runs-not-the-gate); they are not the gate.

## What Is Measured

A full block holds at most **264** single-signature inputs. For both candidate FIPS 205 parameter sets and both independent implementations wrapped in `crates/crypto-diff/src/slh_dsa.rs`, `block_verify` measures the wall-clock time to verify all 264 signatures:

- **Parameter sets:**
  - `SLH-DSA-SHA2-128s` (`scheme_id = 0x01`)
  - `SLH-DSA-SHAKE-128s` (`scheme_id = 0x02`)
- **Implementations:**
  - RustCrypto `slh-dsa` (`=0.2.0`) via `verify_slh`
  - `integritychain/fips205` (`=0.5.0`) via `verify_fips`
- **Inputs:** 264 distinct `(public_key, message, signature)` triples per scheme (`32`-byte public key, `32`-byte message, `7,856`-byte signature), derived deterministically from fixed `SplitMix64` seeds in **pure FIPS 205 mode** with an **empty context** (`ctx = b""`). Pairwise distinctness of all 264 public keys, messages, and signatures is asserted before timing starts.
- **Timed boundary:** Key generation and signing are parallelized across all available cores and run **outside** the timed section. The `one_thread` time covers only the 264 verification calls. The `all_cores` time also includes the threads meeting at the start and end barriers, so it can read slightly high but never low. In both modes every run asserts that all 264 verification results are `true`.
- **Adversarial block check:** Outside the timed runs, a 264-signature block whose final (264th) signature has a flipped bit is verified in both one-thread and all-cores modes for every `(scheme, implementation)` pair and asserted to be rejected.
- **Concurrency modes:**
  - `one_thread`: sequential verification on `1` thread.
  - `all_cores`: parallel verification across all logical cores returned by `std::thread::available_parallelism()`, synchronized with `std::sync::Barrier` and lock-free atomic index claiming (`std::thread` only) so thread spawning is excluded from the timed window and hybrid P/E-core CPUs balance work dynamically.
- **Sampling:** `1` untimed warm-up run (asserted valid) followed by `10` measured runs per configuration, reporting **median**, **minimum**, and **maximum** verification times in milliseconds.

## How to Run

Always run benchmarks with `--release` on an otherwise idle machine, and verify that the environment header prints `debug_assertions disabled`.

### Default human-readable text output (264 signatures)

```bash
cargo run --release -p crypto-diff --example block_verify
```

### Machine-readable JSON output (264 signatures)

```bash
cargo run --release -p crypto-diff --example block_verify -- --json
```

### Fast smoke test (`--quick`, 8 signatures)

`--quick` checks end-to-end fixture generation, parallel execution, output formatting, and invalid-last-signature rejection with 8 signatures instead of 264. Do **not** use `--quick` output for gate 3 evaluation:

```bash
cargo run --release -p crypto-diff --example block_verify -- --quick
```

### Hardware SHA-256 Caveat (`+sha` / `-sha` and `+sha2` / `-sha2`)

`block_verify` reports whether the **host CPU** exposes SHA-256 instructions (`std::arch::is_x86_feature_detected!("sha")` on `x86`/`x86_64`, `std::arch::is_aarch64_feature_detected!("sha2")` on `aarch64`), alongside the `target_feature` cfg seen by the `block_verify` binary itself. It intentionally prints `unknown` for actual build/dependency SHA-256 instruction usage because a Rust binary cannot prove in-process whether underlying crates (`slh-dsa` / `sha2` or `fips205`) executed hardware SHA-256 instructions via runtime `CPUID`/`hwcap` dispatch or ran portable software code.

In particular:

1. **With SHA hardware support:** Run on a physical CPU that supports SHA-256 instructions (`CPU has SHA-256 instructions: yes`) with `+sha` (`x86_64`) or `+sha2` (`ARM64`) enabled in `RUSTFLAGS`.
2. **Without SHA hardware support:** Passing `-C target-feature=-sha` or `-C target-feature=-sha2` alone on a SHA-capable CPU is **not** sufficient if a dependency dispatches on runtime `CPUID`/`hwcap`. Run on hardware without SHA-256 extensions (or a hardware-virtualized KVM/hypervisor guest with the SHA CPU feature masked off at the vCPU level—never software binary translation such as user-mode QEMU, which distorts timings) and confirm the banner prints `CPU has SHA-256 instructions: no`.

## Random Signatures Are Not the Worst Case

`block_verify` verifies random signatures. Verification is almost all hashing,
and most of it is the WOTS+ chains: each of the 35 chains in each of the 7
layers runs `15 - digit` steps, so the cost depends on the digits the signature
happens to sign. A layer takes at most 510 steps and 267.12 on average.
`tests/slh_dsa_work.rs` derives these figures, and the counts below, from the
parameters, and checks the average against the chain steps of real signatures
from both crates:

| | Worst case | Random signature (mean) | Ratio |
| --- | --- | --- | --- |
| `SLH-DSA-SHA2-128s`, SHA-256 compressions | 3,893 | 2,193 | 1.775 |
| `SLH-DSA-SHAKE-128s`, Keccak-f permutations | 3,854 | 2,154 | 1.789 |

A signer cannot choose its digits, but one who grinds keys and randomizers can
push them toward the worst case, so a block of such signatures is the bound to
plan for. To estimate it, multiply a measured time by the ratio. That slightly
overstates it, because the part of verification that is not hashing does not
grow. The 264 signatures in a run hold 1,848 layers (64,680 chains), so the average holds
closely for any one run.

## How to Read Results Against the 500 ms Limit

`ARCHITECTURE.md` §5 gate 3 requires verifying a worst-case 264-signature block in **under 500 ms** on ordinary CPUs before Mainnet signature weights can be frozen:

1. **Check environment validity first:** Confirm `signature_count` is `264` (full mode, not `--quick`), `debug_assertions` is disabled, `Invalid-Last-Sig` is `rejected` on every row, and `CPU has SHA-256 instructions` matches the intended row (`yes` for hardware-SHA rows, `no` for non-SHA rows).
2. **Compare `Median (ms)` and `Max (ms)` against `500.000 ms`:**
   - `Median (ms)` measures steady-state 264-signature block verification latency across the 10 measured runs.
   - `Max (ms)` captures worst-case observed latency across the 10 runs (scheduler jitter, frequency transitions, thermal throttling). If `Median (ms)` is under `500.000 ms` while `Max (ms)` exceeds `500.000 ms`, treat the headroom as marginal and investigate variance before relying on the configuration.
3. **Evaluate `one_thread` vs. `all_cores`:**
   - `one_thread` (`Threads = 1`) shows whether single-core sequential block validation meets the 500 ms budget without parallel block verification.
   - `all_cores` (`Threads = N`) shows the wall-clock block verification latency when signature checks are parallelized across all logical cores on that CPU; always read `all_cores` alongside the machine's reported `Core count`.
4. **Evaluate both schemes and both implementations:**
   - `SLH-DSA-SHA2-128s` benefits from SHA-256 hardware extensions where utilized, whereas `SLH-DSA-SHAKE-128s` is governed by Keccak (`SHAKE256`) throughput and is unaffected by SHA-256 instructions. Both schemes must be checked against the 500 ms budget because blocks can carry inputs from either admitted scheme.
   - Compare `slh-dsa` and `fips205` rows side by side to determine whether meeting the 500 ms budget requires selecting the faster verifier implementation or parallelizing block verification.

## Results Table

Every row below is unpopulated until `block_verify` is executed on the corresponding target hardware.

| Architecture | SHA Hardware Support | Exact Command | Host CPU / Cores / OS / Commit | `SLH-DSA-SHA2-128s` (`slh-dsa` 1T / All) | `SLH-DSA-SHA2-128s` (`fips205` 1T / All) | `SLH-DSA-SHAKE-128s` (`slh-dsa` 1T / All) | `SLH-DSA-SHAKE-128s` (`fips205` 1T / All) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `x86_64` | With SHA (`+sha`) | `RUSTFLAGS="-C target-feature=+sha" cargo run --release -p crypto-diff --example block_verify` | not yet run | not yet run | not yet run | not yet run | not yet run |
| `x86_64` | Without SHA (`-sha`, host `CPU has SHA-256 instructions: no`) | `RUSTFLAGS="-C target-feature=-sha" cargo run --release -p crypto-diff --example block_verify` | not yet run | not yet run | not yet run | not yet run | not yet run |
| `ARM64` (`aarch64`) | With SHA (`+sha2`) | `RUSTFLAGS="-C target-feature=+sha2" cargo run --release -p crypto-diff --example block_verify` | not yet run | not yet run | not yet run | not yet run | not yet run |
| `ARM64` (`aarch64`) | Without SHA (`-sha2`, host `CPU has SHA-256 instructions: no`) | `RUSTFLAGS="-C target-feature=-sha2" cargo run --release -p crypto-diff --example block_verify` | not yet run | not yet run | not yet run | not yet run | not yet run |

## Sandbox Runs (Not the Gate)

Two runs of `cargo run --release -p crypto-diff --example block_verify` on
2026-12-23, at commit `b57f7ef` (#434), on a shared cloud VM: `Intel(R) Xeon(R)
Processor @ 2.30GHz`, 4 vCPUs, `sha_ni` present, Ubuntu 24.04, rustc 1.97.0,
default `RUSTFLAGS`. A VM shares its host, so its timings vary between runs; the
two runs below were a few minutes apart on an otherwise idle guest. They are not
the `x86_64` and `ARM64` gate rows above, which need machines we control.

Median of 10 runs, in ms, for 264 random signatures, and that median times the
ratio above as an estimate of a worst-case block:

| Scheme / implementation | Threads | Run 1 | Run 2 | Worst-case estimate (run 1 / run 2) |
| --- | --- | --- | --- | --- |
| SHA2-128s / slh-dsa | 1 | 45.9 | 39.8 | 81 / 71 |
| SHA2-128s / slh-dsa | 4 | 12.2 | 10.8 | 22 / 19 |
| SHA2-128s / fips205 | 1 | 82.0 | 63.5 | 146 / 113 |
| SHA2-128s / fips205 | 4 | 19.9 | 17.1 | 35 / 30 |
| SHAKE-128s / slh-dsa | 1 | 196.7 | 194.3 | 352 / 348 |
| SHAKE-128s / slh-dsa | 4 | 48.5 | 55.4 | 87 / 99 |
| SHAKE-128s / fips205 | 1 | 415.0 (max 630.3) | 355.0 | 742 / 635 |
| SHAKE-128s / fips205 | 4 | 140.8 | 91.0 | 252 / 163 |

On this VM every configuration verifies a block of random signatures in under
500 ms, but a worst-case block of SHAKE-128s signatures checked with fips205 on
one thread would not: about 635 to 742 ms. slh-dsa stays under 500 ms on one
thread for both schemes (at most about 352 ms), and every configuration does on
four threads. The invalid last signature was rejected in every row of both runs.

