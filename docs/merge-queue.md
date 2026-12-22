# Merging through the queue

Every PR to `main` merges through a GitHub merge queue. The queue tests a PR on top of `main` and the PRs ahead of it, so two PRs that pass separately but break each other do not both reach `main`.

## Merge a PR

1. Get the PR ready: the required checks pass, and any review passes in [AGENTS.md §1.7](../AGENTS.md) are in place. The queue does not enforce the review-pass status, so check it yourself.
2. Click **Merge when ready**. With the API, use `PUT /repos/{owner}/{repo}/pulls/{number}/merge-async` and set `sha` to the reviewed head. The older `/merge` endpoint does not work with a queue.
3. Wait for the five required checks to run again on the queued commit. If they pass, GitHub squashes and merges the PR. If one fails, GitHub removes the PR from the queue and says why on the PR.

The queue writes the squash message from the PR's commits. Put `Assisted-by:` lines in the commits if they should appear on `main`.

## Settings that must not change

The `main: merge queue` ruleset uses the squash method and requires every entry to pass its own checks. G1 depends on both:

- G1 accepts only a squashed entry, so one PR's `spec-lock-approved` label cannot cover another PR.
- If failing entries could merge behind a passing one, a PR that fails G1 could reach `main`.

G1 reads the label once, when it runs in the queue. To stop a PR after that, remove it from the queue.
