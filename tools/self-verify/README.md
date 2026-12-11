# Zero-Human-Trust Self-Verification Bootstrap (`tools/self-verify`)

A single-command, zero-dependency Python 3 verification bootstrap that allows any **autonomous AI agent** or **human auditor** to mechanically verify `post-quantum-reserve/core` from source without trusting prose claims, READMEs, or social consensus.

## What It Verifies

1. **Deterministic Protocol Artifact Fingerprint (`protocol_artifact_digest`):**
   - Computes a canonical, domain-separated SHA-256 digest over `CONSTITUTION.md`, `deny.toml`, `Cargo.lock`, every locked `*Spec.lean` specification under `lean/`, and every canonical differential vector file under `vectors/*.json`.
   - Emits sub-digests (`constitution_digest`, `specs_digest`, `vectors_digest`) aligned with off-chain verification bundles (`RFC-005` / PR `#78`).
2. **Gate `G0` — Permissive License Compliance:**
   - Validates `deny.toml` strictly against the constitutional SPDX allowlist (`MIT`, `Apache-2.0`, `ISC`, `BSD-2-Clause`, `BSD-3-Clause`, `Zlib`, `Unicode-3.0`) and verifies `Cargo.toml` declares `MIT OR Apache-2.0`.
   - Runs `cargo deny check licenses` when `cargo-deny` is installed.
3. **Gate `G2` — Lean 4 Kernel Proofs, Standard Axioms & Vector Export Parity:**
   - Auto-discovers `lean/<pkg>/` Lake packages (matching `.github/workflows/ci-gates.yml`), runs `lake build`, `lake exe axioms`, and checks byte-for-byte parity between `lake exe export-vectors` and `vectors/*.json`.
4. **Gate `G3` — Rust Workspace Verification (Debug + Release):**
   - Runs `cargo test --workspace --locked` in both debug and `--release` profiles, verifying Rust↔Lean differential test vectors and release-mode consensus bounds (`ARCHITECTURE.md` A5).

## Usage

```bash
# 1. Fast deterministic artifact fingerprint only (JSON)
python3 tools/self-verify/verify_protocol.py --fingerprint-only --json

# 2. Full local self-verification (human summary)
python3 tools/self-verify/verify_protocol.py

# 3. Strict fail-closed JSON attestation for autonomous agents
#    (returns non-zero unless cargo, cargo-deny, and lake all pass)
python3 tools/self-verify/verify_protocol.py --require-all-tools --json

# 4. Run bootstrap self-tests
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tools/self-verify -p 'test_*.py' -v
```

## Honesty / Fail-Closed Contract

- `"verified": true` is emitted **only** when every verification gate (`G0`, `G2`, `G3`) executes and passes.
- If a required binary (`lake`, `cargo-deny`, or `cargo`) is absent on `PATH`, that gate is reported explicitly as `"skipped_missing_tool"` and `"verified"` is set to `false` (never fabricated). Passing `--require-all-tools` exits non-zero if any gate cannot execute.
- **100% Off-Consensus:** This tool lives strictly outside L1 consensus crates (`crates/core-types`, future `crates/node`) and touches zero `G1`-locked files.
