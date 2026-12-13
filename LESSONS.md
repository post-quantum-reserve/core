# LESSONS.md — Engineering Lessons & Mechanical Enforcement

Every recurring defect, review blocker, or CI failure is pushed up the **Inverse Pyramid of Enforcement**:

1. **Architecture & Types** — Make invalid states unrepresentable.
2. **Automated Lint / CI** — Catch mistake classes deterministically in [`scripts/repo_lint.py`](./scripts/repo_lint.py) or CI gates (`G0`–`G3`).
3. **Regression & Property Tests** — Lock behavior in debug and `--release` Rust tests, Lean 4 theorems, or Python tests.
4. **Skills & Docs (Last Resort)** — Concise playbooks under [`.agents/skills/`](./.agents/skills/repro-first-bugfix/SKILL.md) only for judgment calls automation cannot decide.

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
