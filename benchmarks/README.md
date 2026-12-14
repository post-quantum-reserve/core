# Continuum Formal Verification Benchmark (`pqr-formal-bench`)

A permissively licensed (`MIT OR Apache-2.0`), machine-gradable **Lean 4 + Rust consensus & cryptographic verification benchmark** extracted directly from `post-quantum-reserve/core`.

## Why This Exists

1. **Zero-Copyleft Training & Evaluation Corpus (`CONSTITUTION.md` §3.1):** Every file in this repository and all Rust dependencies comply with [`deny.toml`](../deny.toml) (`MIT`, `Apache-2.0`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Zlib`, `Unicode-3.0`). Researchers, open-source teams, and frontier AI labs can run reproducible evaluations and RL training loops directly on these formal verification tasks without copyleft contamination.
2. **Binary Local Reward Signal (`{0, 1}`) — Phase A Evaluation Runner:** Each task is graded mechanically against checked Lean 4 theorem statements (`*Spec.lean`), standard-axiom verification (`{propext, Classical.choice, Quot.sound}` only—zero `sorry`, `admit`, `axiom`, `unsafe`, or `native_decide`), Lean→Rust differential vector parity, and Rust `--release` workspace tests. *Note:* Phase A operates as a local evaluation runner; tamper-resistant ("ungameable") reward grading against untrusted candidate patches awaits **Phase B** clean-overlay spec pinning (`#94` / PR `#81`).
3. **100% Off-Consensus Tooling:** This directory touches zero L1 consensus rules and zero `G1`-locked files. It complements CI Gate `G1`/`G2` Spec-Lock enforcement and will compose with trusted clean-overlay grading once Phase B lands.

## Benchmark Suites

Tasks in [`pqr-formal-bench.json`](./pqr-formal-bench.json) are organized into three suites:

| Suite | Scope | Tasks | Verification Layers |
| --- | --- | --- | --- |
| `starter-challenges` | Self-contained `T1` Lean 4 protocol lemmas (`lean/open-challenges`) | 4 | Lean 4 build + static anti-cheat scan |
| `monetary-invariants` | Core UTXO conservation, 21M supply cap, halving emission, Merkle binding (`lean/monetary-invariants`; currently covers the legacy Bitcoin-style halving prototype pending Wave 2 `v5.3` re-lock tracked in `#126` / `#142`) | 9 | Lean 4 build + `lake exe axioms` + `vectors/verified_vectors.json` diff + Rust debug/release tests |
| `mersenne31` | Field arithmetic laws and 62-bit / 64-bit `fastReduce` exactness (`lean/mersenne31`) | 10 | Lean 4 build + `lake exe axioms` + `vectors/mersenne31_vectors.json` diff + Rust debug/release tests |

## Quick Start

All commands use Python 3's standard library only (zero pip dependencies):

```bash
# 1. Validate manifest integrity, file paths, theorem symbols, and permissive licenses
python3 benchmarks/run_benchmark.py --validate-manifest

# 2. List all benchmark tasks
python3 benchmarks/run_benchmark.py --list

# 3. Grade a single task or suite (human-readable or JSONL reward output)
python3 benchmarks/run_benchmark.py --task monetary.supply_cap_bound --jsonl
python3 benchmarks/run_benchmark.py --suite monetary-invariants --json

# 4. Run full benchmark (strict fail-closed if lake/cargo is missing or any layer is skipped)
python3 benchmarks/run_benchmark.py --all --require-all-tools --json

# 5. Run benchmark harness self-tests
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s benchmarks -p 'test_*.py' -v
```

## JSONL Reward Output Schema

Each task emits a deterministic record suitable for RL/evaluation pipelines:

```json
{
  "schema_version": "1.0.0",
  "task_id": "monetary.supply_cap_bound",
  "suite": "monetary-invariants",
  "status": "pass",
  "reward": 1,
  "partial_run": false,
  "scoring_complete": true,
  "duration_ms": 1420,
  "checks": {
    "anti_cheat": {"status": "pass"},
    "lean_build": {"status": "pass"},
    "lean_axioms": {"status": "pass"},
    "vector_diff": {"status": "pass"},
    "rust_tests": {"status": "pass"}
  }
}
```

- **`reward: 1` (`scoring_complete: true`)** is emitted **only** when every applicable verification layer executes and passes (`status == "pass"`).
- Using `--skip-rust` on a Rust-backed task records `"rust_tests": {"status": "skipped_by_flag", ...}`, sets `"partial_run": true`, `"scoring_complete": false`, `"status": "incomplete"`, and keeps `"reward": 0` (and exits `1` under `--require-all-tools`).
- If `lake` or `cargo` is unavailable in the local environment, the affected check is reported transparently as `"skipped_missing_tool"`, `"partial_run"` is `true`, and `"reward"` stays `0` (never fabricated). Passing `--require-all-tools` turns any missing or skipped required check into an explicit non-zero failure.

## Evaluating a Candidate Proof (RL Loop Pattern)

To benchmark a model or prover from scratch:
1. Snapshot the target editable proof file(s) (`editable_proof_files` in `pqr-formal-bench.json`), leaving `locked_spec_files` immutable.
2. Replace target proof bodies with `sorry` in an isolated working copy.
3. Ask the candidate agent/prover to complete the proof without editing `locked_spec_files`.
4. Run `python3 benchmarks/run_benchmark.py --task <task_id> --require-all-tools --jsonl` (and, in Phase B once PR `#81` lands, execute grading inside a clean trusted overlay `scripts/verify_spec_lock.py --prepare-clean-overlay` so untrusted candidate patches cannot alter the grader or spec definitions).
