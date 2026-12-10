---
name: address-review-feedback
description: Use when responding to PR review comments, requested changes, or multi-model findings before re-review. Verifies each claim empirically against the code and specs, applies repro-first fixes for valid issues, rebuts false positives with evidence, and prepares clean reaffirmation diffs.
license: MIT OR Apache-2.0
metadata:
  repository: post-quantum-reserve/core
  version: "1.0"
---

# Address Review Feedback

Handle review feedback rigorously without sycophancy or defensive bloat.

## 1. Inventory All Feedback

1. Collect every unresolved comment/review thread on the PR, grouped by severity (`[BLOCKING]`, `[MAJOR]`, `[MINOR]`) and the `Commit Reviewed` SHA it targeted.
2. Distinguish **blocking invariants** ([`CONSTITUTION.md`](../../../CONSTITUTION.md), [`ARCHITECTURE.md`](../../../ARCHITECTURE.md) §8, [`LESSONS.md`](../../../LESSONS.md), CI gates) from non-blocking suggestions.

## 2. Verify Empirically Before Editing

Never blindly implement a reviewer suggestion until you verify it against the codebase:
- **Confirmed code or spec bug:** Invoke [`repro-first-bugfix`](../repro-first-bugfix/SKILL.md) — capture a failing reproducer first, fix the root cause, and retain the regression test.
- **Confirmed governance, doc, or provenance gap:** Fix cleanly without adding redundant prose (`L-008`).
- **False positive or stale comment:** Rebut concisely with exact `path/to/file:line`, spec citation, or fresh command output. Do **not** add dead defensive guards or extra prose just to appease a mistaken review comment.
- **Out-of-scope refactor:** Acknowledge and track as a follow-up issue rather than expanding PR scope.

## 3. Forbidden Shortcuts

- Never weaken `*Spec.lean`, [`CONSTITUTION.md`](../../../CONSTITUTION.md), [`deny.toml`](../../../deny.toml), or [`scripts/repo_lint.py`](../../../scripts/repo_lint.py) to make a review finding disappear.
- Never silently rewrite history with destructive force-pushes mid-review unless requested; small incremental commits make `<old-sha>..<new-sha>` re-reviews easy to audit.

## 4. Verify & Request Reaffirmation

1. Run [`verify-before-pr`](../verify-before-pr/SKILL.md) fresh after the final fix commit (including `python3 scripts/repo_lint.py --verbose` and all affected Rust/Lean gates).
2. Push the verified commits and post a concise summary comment linking each finding to its resolution (`Fixed in <sha>` or `Verified non-issue: <evidence>`) and stating the exact new **Head SHA** so reviewers can inspect `<old-sha>..<new-sha>` and reaffirm under [`AGENTS.md`](../../../AGENTS.md) §1.7.
