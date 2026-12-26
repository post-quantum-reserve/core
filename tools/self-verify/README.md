# Self-Verification Bootstrap (`tools/self-verify`)

A single-command, zero-dependency Python 3 verification runner and local artifact fingerprint tool for `continuon-org/core`.

## What It Checks

1. **Deterministic Local Artifact Fingerprint (`protocol_artifact_digest`):**
   - Computes a canonical, domain-separated SHA-256 **local artifact fingerprint** over `CONSTITUTION.md`, `deny.toml`, `Cargo.lock`, non-symlinked `*Spec.lean` specifications under `lean/`, and differential vector files under `vectors/*.json`.
   - Emits sub-digests (`constitution_digest`, `specs_digest`, `vectors_digest`) separated from elapsed `timings_ms`.
   - **Important:** As declared in the output `provenance` block (`is_rfc005_protocol_identity: false`, `independent_attestation: false`), this digest is strictly a local artifact fingerprint — it is neither the RFC-005 protocol identity nor an independent attestation that an untrusted fork satisfies CI or `G1`.
2. **Gate `G0` — Permissive License Compliance:**
   - Parses `deny.toml` structurally with `tomllib` against the constitutional SPDX allowlist (`MIT`, `Apache-2.0`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Zlib`, `Unicode-3.0`) and verifies `Cargo.toml` declares `MIT OR Apache-2.0`.
   - Runs `cargo deny check licenses` when `cargo-deny` is installed.
3. **Gate `G2` — Lean 4 Kernel Proofs, Standard Axioms & Vector Export Parity:**
   - Auto-discovers `lean/<pkg>/` Lake packages (matching `.github/workflows/ci-gates.yml`), runs `lake build`, `lake exe axioms`, and checks byte-for-byte parity between the Lean exporters and every file in `vectors/*.json`. It reads which program prints which file from `VECTORS` in `scripts/lean_check.py`, the list that CI uses, and fails for a vector file that is not on it.
4. **Gate `G3` — Rust Workspace Verification (Debug + Release):**
   - Runs `cargo test --workspace --locked` in both debug and `--release` profiles, verifying Rust↔Lean differential test vectors and release-mode consensus bounds (`ARCHITECTURE.md` A5).
5. **Scope, Target Alignment & Descriptive Environment (`scope_and_limits`, `timings_ms`, `environment`):**
   - Keeps gate execution separate from formal target alignment (`g1_spec_lock_checked: false`, `emission_target_alignment: "testnet_v0_schedule"` when both the Lean spec and `emission.rs` declare the wave 2 §5 period and no legacy halving, `rust_lean_equivalence: "sample_vector_parity_only"`, and `lean/formalization.yaml` digest) plus descriptive per-gate `timings_ms` and tool paths (zero performance gates).

## Usage

```bash
# 1. Fast informative local artifact fingerprint only (JSON; emits verified=false)
python3 tools/self-verify/verify_protocol.py --fingerprint-only --json

# 2. Full local self-verification (human summary)
python3 tools/self-verify/verify_protocol.py

# 3. Strict fail-closed JSON mode for automated agents
#    (returns non-zero unless fingerprint and all required G0, G2, G3 gates execute and pass)
python3 tools/self-verify/verify_protocol.py --require-all-tools --json

# 4. Run bootstrap self-tests
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tools/self-verify -p 'test_*.py' -v
```

## Fail-Closed Contract & Self-Attestation Boundary

- `"verified": true` (`verification_status: "pass"`) is emitted **only** in full mode when the local artifact fingerprint succeeds and **all three** required gates (`g0_licenses`, `g2_lean4_axioms`, `g3_rust_tests`) execute and pass.
- In `--fingerprint-only` mode, `fingerprint_computed` can be `true` and exit status `0` for informative local hashing, while `"verified"` remains strictly `false` (`verification_status: "fingerprint_only"`) and `--fingerprint-only --require-all-tools` exits `1`.
- `--skip-lean` or `--skip-rust` records explicit `"skipped_by_flag"` entries, sets `"verified": false` (`mode: "partial"`, `verification_status: "incomplete"`), and exits `1` under `--require-all-tools`.
- If a required binary (`lake`, `cargo-deny`, or `cargo`) is absent on `PATH`, that gate is reported as `"skipped_missing_tool"` (`"fail"` under `--require-all-tools`) and `"verified"` remains `false`.
- **Untrusted-checkout provenance limit:** Running `verify_protocol.py` from inside a candidate fork cannot prove its own trustworthiness; independent auditors should execute verification from a trusted ref (`origin/main`) or clean credential-free sandbox.
- **100% Off-Consensus:** This tool lives strictly outside L1 consensus crates (`crates/core-types`, future `crates/node`) and touches zero `G1`-locked files.
