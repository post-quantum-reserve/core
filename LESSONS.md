# LESSONS.md — Engineering Lessons & Mechanical Enforcement

Every recurring defect, review blocker, or CI failure is pushed up the **Inverse Pyramid of Enforcement**:

1. **Architecture & Types** — Make invalid states unrepresentable.
2. **Automated Lint / CI** — Catch mistake classes deterministically in [`scripts/repo_lint.py`](./scripts/repo_lint.py) or CI gates (`G0`–`G3`).
3. **Regression & Property Tests** — Lock behavior in debug and `--release` Rust tests, Lean 4 theorems, or Python tests.
4. **Skills & Docs (Last Resort)** — Concise playbooks under [`.agents/skills/`](./.agents/skills/repro-first-bugfix/SKILL.md) only for judgment calls automation cannot decide.

## Completion decision (AGENTS.md §1.8)

Put exactly one standalone line beginning with `Learning: ` in the PR description. Use one of these examples with your own references and rationale. Keep the spaces around ` | `. Explain additional findings below the line.

```text
Learning: prevented scripts/check_review_passes.py | The checker now rejects an omitted decision.
Learning: new L-261212-fsk9 | The manifest lint detects unsupported service claims.
Learning: existing L001 | The current release-mode regression covers this case unchanged.
Learning: deferred #149 | Cross-harness evidence still needs fresh sessions.
Learning: none | Only spelling changed in the README.
```

- Prefer structural prevention. Cite one or more changed, retained files separated by spaces and point reviewers to the enforcing type, invariant or test. For a recurring defect without an entry, add one even when a structural fix lands.
- If adding entries, use `new` with all added or renamed destination IDs separated by spaces. Record enforcement paths in each entry’s `checks`. Otherwise use `existing` for applicable lessons on main and state whether coverage improved. Use `deferred` with one repository issue number, owner and remaining work in the explanation. Use `none` only with a specific reason.
- The trusted review checker reads raw PR text on each recount, including body edits. It validates the decision, nonempty rationale, added IDs, existing record paths, changed file or issue-number syntax as applicable. The repository lint separately checks lesson records. Reviewers verify the explanation, issue relevance, actual coverage and replay evidence. HTML comments, fenced code examples and lines indented by four spaces or a tab are ignored, so start the decision line at the left margin.
- The rule includes automation and ledger updates. Supply a decision in the generating template. On rollout, update open descriptions before their next recount. Previously posted statuses remain until refreshed. For work without a PR, use a short prose assessment. Never create a speculative rule to fill a field.

### Rollout check

Before enabling the rule, run `python3 scripts/check_learning_rollout.py --repo post-quantum-reserve/core` from a reviewed copy of the candidate in a clean environment. Public reads need no token. The report uses the local lesson register, so refresh it against main first. It checks open PRs targeting main, including drafts, and exits 1 if any decisions need attention. It never edits descriptions or posts statuses.

Have each PR owner supply the rationale and verify any cited files. Rerun the report before rollout, then recount open PRs from trusted main after merge. A clean report only confirms decision syntax and references. Reviewers still assess the reasoning.

## Conflict-Free Lesson Register (`lessons/entries/`)

Lessons live one JSON file per lesson under `lessons/entries/<id>.json` (never one shared markdown table), so parallel agent PRs never merge-conflict or collide on IDs. Mint new dated IDs (`L-<yymmdd>-<4chars>`) with [`scripts/lesson_id.py`](./scripts/lesson_id.py).

### Required Schema

Each `lessons/entries/<id>.json` contains:
- `id`: Matches filename stem (`L###` for initial seeds or `L-<yymmdd>-<4chars>`).
- `date`: `YYYY-MM-DD`.
- `origin`: Concrete PR, commit, or spec reference.
- `mistake`: One-sentence description of what failed.
- `rule`: One-sentence invariant that prevents recurrence.
- `checks`: Non-empty list of lint rule IDs (declared in [`scripts/repo_lint.py`](./scripts/repo_lint.py)) and/or repo-relative test/file paths. **Text in a doc is never a check:** every lesson with `coverage != "judgment"` MUST name at least one executable lint rule ID or non-`.md` check file.
- `coverage`:
  - `every`: Enforced everywhere the rule applies (repo-wide lint or workspace test).
  - `component`: Scoped to one specific crate, script, or tool.
  - `one`: Covers only the initial instance; MUST set a non-empty `gap` describing the repo-wide check needed to reach `every`.
  - `judgment`: Design or review judgment call that no deterministic check can decide automatically.
- `replay` *(optional, strongly recommended for single-file text rules `L001`, `L002`, `L003`, `L005`)*: `{"rule": "<RULE_ID>", "file": "lessons/replay/<name>", "virtual_path": "<target-path>", "min_findings": <int>}` pointing to a frozen failure fixture (`<= 50 KiB`) verified by [`scripts/test_repo_lint.py`](./scripts/test_repo_lint.py). Repo-structure rules (`L006`, `L007`, `L010`, `L011`) are tested directly in [`scripts/test_repo_lint.py`](./scripts/test_repo_lint.py).

### Append-Only History (`lessons-kept`)

Never delete an existing `lessons/entries/<id>.json` file. If a rule is superseded, keep the file and add `"retired": {"date": "YYYY-MM-DD", "reason": "...", "pr": <number>}`. Running `repo_lint.py --files <candidate>` against a trusted `main` checkout fails if any base lesson was removed.

## Commands

```bash
# Run all lints, lesson schema checks, and coverage summary
python3 scripts/repo_lint.py --verbose

# List open coverage="one" gaps waiting for repo-wide checks
python3 scripts/repo_lint.py --list-gaps

# Judge an untrusted tree using origin/main's lint rules and base lessons
python3 _base/scripts/repo_lint.py --files .

# Mint a collision-free ID for a new lesson
python3 scripts/lesson_id.py
```

*(CI enforcement: `.github/workflows/ci-gates.yml` runs both the trusted base commit's `scripts/repo_lint.py --files` against the PR tree and the PR's own `scripts/repo_lint.py` + `scripts/test_*.py` inside the required `Validate Core Docs, RFCs & Agent Manifests` gate. When adding a brand-new lint rule ID alongside its first lesson in a single PR, cite `"scripts/repo_lint.py"` / `"scripts/test_repo_lint.py"` in `checks` or land the lint rule first so trusted-base `L011` validation passes.)*

Follow [`.agents/skills/lessons-to-lints/SKILL.md`](./.agents/skills/lessons-to-lints/SKILL.md) when turning a bug or review finding into a new lesson.
