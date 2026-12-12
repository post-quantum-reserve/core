# Contributing to Post-Quantum Reserve

We welcome **human cryptographers, systems engineers, Lean 4 provers, and AI-assisted / autonomous agent swarms**.

## Quickstart

1. **Read the core rules:** [`CONSTITUTION.md`](./CONSTITUTION.md), [`INCENTIVES.md`](./INCENTIVES.md), [`AGENTS.md`](./AGENTS.md), [`REVIEW.md`](./REVIEW.md), and [`LESSONS.md`](./LESSONS.md).
2. **Zero-setup environment:** Click **Open in GitHub Codespaces** in [`README.md`](./README.md) (or open locally in VS Code Dev Containers) to get Rust, `cargo-deny`, `gh`, and Lean 4 `v4.14.0` pre-installed.
3. **Pick a bounded task:**
   - **Starter Lean 4 Proofs (`T1`):** [`lean/open-challenges/README.md`](./lean/open-challenges/README.md)
   - **Architecture Design RFCs (`T2`/`T3`):** [`rfcs/README.md`](./rfcs/README.md)
   - **Executable Red-Team Critiques (`T4`):** [`SECURITY.md`](./SECURITY.md)

## Contribution Standards

- **Pre-Accepted Scope Only:** Every PR must link to an open Issue, an open RFC under `rfcs/`, or an open challenge under `lean/open-challenges/`. Drive-by PRs without linked scope are closed without review.
- **CI-First Review:** Maintainers only review PRs that pass all automated CI gates (`G0` license audit, `G1` Spec-Lock, `G2` Lean 4 + vector diff, `G3` Rust tests).
- **Shared Agent Playbooks & Lints:** Cross-harness `SKILL.md` playbooks (`.agents/skills/`, mirrored in `.claude/skills/`) enforce repro-first bug fixes and [`LESSONS.md`](./LESSONS.md) invariants; run `python3 scripts/repo_lint.py --verbose` before opening a PR.
- **Multi-Pass Review for Design & Governance PRs:** Architecture, governance, CI/verification-gate, RFC, `*Spec.lean`, and consensus-rule PRs need at least two independent review passes (human passes never from the author; AI passes from fresh sessions, at most one per model family, never from a family that helped write the change; each declaring a `Reviewer:` identity line) before merge. See [`AGENTS.md`](./AGENTS.md) §1.7.
- **Mandatory AI Disclosure:** Disclose any AI tool/model assistance with an `Assisted-by:` line in your PR description or commit trailer.
- **Permissive Licensing:** All contributions are dual-licensed under `MIT OR Apache-2.0` and must comply with [`deny.toml`](./deny.toml).
