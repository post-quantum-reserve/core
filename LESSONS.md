# LESSONS.md — Engineering Lessons & Mechanical Enforcement Registry

Every recurring defect, review blocker, or CI failure in `post-quantum-reserve/core` is pushed up the **Inverse Pyramid of Enforcement**:

1. **Architecture & Types** — Make invalid states unrepresentable.
2. **Automated Lint / CI** — Catch mistake classes deterministically in [`scripts/repo_lint.py`](./scripts/repo_lint.py) or CI gates (`G0`–`G3`).
3. **Regression & Property Tests** — Lock behavior in debug and `--release` Rust tests or Lean 4 theorems.
4. **Skills & Docs (Last Resort)** — Concise playbooks under [`.agents/skills/`](./.agents/skills/repro-first-bugfix/SKILL.md) only for judgment calls automation cannot decide.

## Registered Lessons

| ID | Origin | Failure Mode | Enforcement Layer | Enforcing Artifact |
| --- | --- | --- | --- | --- |
| `L-001` | PR #46 / #53 (`mersenne31.rs`) | Consensus bounds placed inside `debug_assert!` are silently skipped in release builds, creating debug/release divergence. | Lint `L001` + `--release` Gate `G3` + Regression Tests | [`scripts/repo_lint.py`](./scripts/repo_lint.py) & [`crates/core-types/tests/redteam_t4_core_types.rs`](./crates/core-types/tests/redteam_t4_core_types.rs) |
| `L-002` | [`REVIEW.md`](./REVIEW.md) §4B & [`ARCHITECTURE.md`](./ARCHITECTURE.md) A5 | `.unwrap()`, `.expect()`, or `panic!`/`todo!`/`unimplemented!` in consensus production code turns malformed peer input into a node crash DoS. | Lint `L002` + Review Gate | [`scripts/repo_lint.py`](./scripts/repo_lint.py) & [`REVIEW.md`](./REVIEW.md) |
| `L-003` | [`ARCHITECTURE.md`](./ARCHITECTURE.md) §3 & PR #38 / #41 | Floating-point (`f32`/`f64`) arithmetic in consensus or DAA rules risks cross-platform nondeterminism and monotonicity bugs. | Lint `L003` + Integer Fixed-Point Types | [`scripts/repo_lint.py`](./scripts/repo_lint.py) & [`ARCHITECTURE.md`](./ARCHITECTURE.md) |
| `L-004` | PR #46 / #53 (`merkle.rs`) | Unseparated Merkle hashing and duplicate-last-leaf odd padding allow second-preimage and CVE-2012-2459 tree forgeries. | Type/Protocol Boundary + Regression Tests | [`crates/core-types/src/merkle.rs`](./crates/core-types/src/merkle.rs) & [`crates/core-types/tests/redteam_t4_core_types.rs`](./crates/core-types/tests/redteam_t4_core_types.rs) |
| `L-005` | [`CONSTITUTION.md`](./CONSTITUTION.md) §3.2 | `sorry`, `admit`, custom `axiom`, `unsafe`, `implemented_by`, or `@[extern]` undermines machine-checked Lean 4 soundness. | Lint `L005` + Gate `G2` (`lake exe axioms`) | [`scripts/repo_lint.py`](./scripts/repo_lint.py) & [`lean/formalization.yaml`](./lean/formalization.yaml) |
| `L-006` | Cross-Harness Drift (`Antigravity` / `Codex` / `Claude Code`) | Separate instruction files, vendor-only skill frontmatter, broken relative links, or bloated prompts cause agent harness divergence. | Lint `L006` + Single-Source Bridge & Symlinks | [`CLAUDE.md`](./CLAUDE.md), [`scripts/repo_lint.py`](./scripts/repo_lint.py), & [`.agents/skills/`](./.agents/skills/repro-first-bugfix/SKILL.md) |
| `L-007` | PR #53 (Fail-Closed Gate `G2`) | New Lean packages added without a `lean-toolchain` pin or `axioms` executable can bypass Gate `G2` axiom auditing. | Lint `L007` + Fail-Closed CI Gate `G2` | [`scripts/repo_lint.py`](./scripts/repo_lint.py) & [`.github/workflows/ci-gates.yml`](./.github/workflows/ci-gates.yml) |
| `L-008` | PR #37, #66/#74, #73 (`pq-bench`, `mersenne31`, `aeneas`) | Overstating proof coverage (`[proved]` vs `[tested]`), toy vs FIPS KAT status, or substituting hand-written code for pinned translator output. | Review Rubric + Verification & Parity Skills | [`verify-before-pr`](./.agents/skills/verify-before-pr/SKILL.md) & [`lean-rust-formal-parity`](./.agents/skills/lean-rust-formal-parity/SKILL.md) |
| `L-009` | PR #75 & #81 (`REVIEW.md`, Spec-Lock CI) | Unpinned diffs, stale commit SHAs, checking out untrusted PR code in the agent tree, or trusting a PR's own verifier script breaks review integrity. | Isolation Guardrails + Cross-Model Review Skill | [`REVIEW.md`](./REVIEW.md), [`AGENTS.md`](./AGENTS.md), & [`cross-model-review`](./.agents/skills/cross-model-review/SKILL.md) |
| `L-010` | PR #60 & #74 (`LEDGER.json`, `LEADERBOARD.md`) | Manual edits or stale leaderboard snapshots cause `LEDGER.json` total mismatches and CI `docs-and-manifests` failures. | Single Source of Truth + Lint `L010` | [`scripts/generate_leaderboard.py`](./scripts/generate_leaderboard.py) & [`scripts/repo_lint.py`](./scripts/repo_lint.py) |
| `L-011` | Doc / Registry Decay | Broken relative links or incomplete entries in `LESSONS.md` silently misdirect agents during debugging and review. | Lint `L011` (Self-Verifying Registry) | [`scripts/repo_lint.py`](./scripts/repo_lint.py) & [`scripts/test_repo_lint.py`](./scripts/test_repo_lint.py) |

## Adding a New Lesson

Follow [`.agents/skills/lessons-to-lints/SKILL.md`](./.agents/skills/lessons-to-lints/SKILL.md):
1. Encode the fix at the highest deterministic layer (type, [`scripts/repo_lint.py`](./scripts/repo_lint.py), or regression test) before adding prose.
2. Add a failing-then-passing regression case in [`scripts/test_repo_lint.py`](./scripts/test_repo_lint.py) proving the check catches the past mistake.
3. Append a row to the table above with a valid relative link to the enforcing artifact, then run `python3 scripts/repo_lint.py --verbose`.
