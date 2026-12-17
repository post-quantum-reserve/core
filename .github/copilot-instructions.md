# GitHub Copilot Instructions — `post-quantum-reserve/core`

Before answering architecture questions, reviewing pull requests, or writing code in this repository, read these canonical files in full:

1. [`CONSTITUTION.md`](../CONSTITUTION.md) — non-negotiable monetary, governance, cryptographic, and formal-verification invariants.
2. [`ARCHITECTURE.md`](../ARCHITECTURE.md) — current non-binding Testnet v0 working baseline, adversary model (`A1`–`A5`), rejected alternatives (including no custom STARK VM at genesis), and Lean proof bar.
3. [`INCENTIVES.md`](../INCENTIVES.md) — Phase 0 Credit-Only Mode, contribution tiers, and executable-only Red-Team rules.
4. [`AGENTS.md`](../AGENTS.md) — authoritative workflow, CI verification gates (`G0`–`G3`), `Assisted-by:` disclosure, and multi-pass review rules ([`REVIEW.md`](../REVIEW.md)).
5. [`LESSONS.md`](../LESSONS.md), [`.agents/skills/`](../.agents/skills/repro-first-bugfix/SKILL.md), [`docs/threat-model.md`](../docs/threat-model.md), and [`rfcs/specs/wave2-tier1-consensus.md`](../rfcs/specs/wave2-tier1-consensus.md) — mechanical lessons register, portable agent playbooks, repository threat model, and ratified Wave 2 Tier-1 consensus baseline.

Follow [`AGENTS.md`](../AGENTS.md) as the single source of truth for all contribution and verification requirements, and run `python3 scripts/repo_lint.py --verbose` (plus `python3 -m unittest discover -s scripts -p 'test_*.py' -v` when editing `scripts/` or `lessons/`) alongside `G0`–`G3`, as enforced by CI.

At task start, verify that trusted main’s AGENTS.md was loaded. Read it directly if imports are unavailable. Follow §1.8 before completing work, including delegated reviews. Report any unavailable instructions.
