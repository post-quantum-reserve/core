---
name: address-review-feedback
description: Use when responding to PR review comments, requested changes, or multi-model findings before re-review. Verifies bug claims TEST-FIRST before editing, defers out-of-scope low nits, prevents unnecessary branch churn, and prepares clean reaffirmation diffs.
license: MIT OR Apache-2.0
metadata:
  repository: post-quantum-reserve/core
  version: "1.0"
---

# Address Review Feedback

Handle review feedback empirically without sycophancy, defensive bloat, or unnecessary churn.

## 1. Inventory All Feedback

Collect every unresolved comment and review thread grouped by severity (`[BLOCKING]`, `[MAJOR]`, `[MINOR]`) and its `Commit Reviewed` SHA.

## 2. TEST-FIRST Triage Before Editing

Never change production code for a reviewer claim until verified against the PR head:
- **Behavioural bug claim (`TEST FIRST`):** Write a test or reproducer against the PR head first. If it fails on the current head, fix via [`repro-first-bugfix`](../repro-first-bugfix/SKILL.md) and retain the test. If you cannot make it fail, make **no code changes** — reply on the thread explaining what you ran.
- **Confirmed spec, governance, or provenance gap:** Fix cleanly against [`CONSTITUTION.md`](../../../CONSTITUTION.md), [`ARCHITECTURE.md`](../../../ARCHITECTURE.md), or [`AGENTS.md`](../../../AGENTS.md).
- **Low-finding deferral:** Do not churn commits for purely cosmetic `[MINOR]` naming/wording nits or out-of-scope latent issues; defer them to a follow-up issue while fixing correctness, security, spec parity, and missing tests on the PR.
- **Recurring bug class:** When fixing a real bug or recurring gap, record a `lessons/entries/<id>.json` lesson + lint/test (`../lessons-to-lints/SKILL.md`) and cite `Lesson: <L-id>` in the resolution summary.

## 3. Minimal Churn & Forbidden Shortcuts

- Keep **one PR owner** pushing clean incremental commits; merge `main` only if there is an actual conflict, CI breakage from `main`, or newly landed dependency (avoid noisy `main` merges mid-review).
- Never weaken `*Spec.lean`, [`CONSTITUTION.md`](../../../CONSTITUTION.md), [`deny.toml`](../../../deny.toml), [`scripts/repo_lint.py`](../../../scripts/repo_lint.py), or delete `lessons/entries/*.json` (`lessons-kept`).

## 4. Verify & Request Reaffirmation

Revisit the PR’s `Learning:` decision after material findings and before merge. Check AGENTS.md §1.8 and LESSONS.md on trusted main, update the rationale and cite the prevention or follow-up.

Run [`verify-before-pr`](../verify-before-pr/SKILL.md) fresh after the final commit, push, and post a resolution table (`Finding | Status | Fix Commit / Evidence`) with `Lesson: <L-id | none — reason>` and the exact new **Head SHA** so reviewers can diff `<old-sha>..<new-sha>` and reaffirm under [`AGENTS.md`](../../../AGENTS.md) §1.7.
