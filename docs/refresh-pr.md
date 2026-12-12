# Refresh a PR branch before independent review

Use this when an open, non-draft PR in this repository targets `main` and has fallen behind. A refresh merges the latest `main` into the PR branch. **The resulting commit needs fresh [review passes](../AGENTS.md#1-branching-issues--pull-request-workflow).** Finish branch updates before asking reviewers for their final verdicts.

## Request one update

1. A repository admin or maintainer posts a new PR comment containing only `/refresh-branch` to preview eligibility. Look in **Actions → Refresh PR branch** for the result and full commit SHA.
2. To apply, post a new comment containing only `/refresh-branch <full-head-sha>`. Replace the placeholder with the current 40-character lowercase SHA. You can skip the preview if you already have it. Edits and workflow reruns do nothing.
3. Check the PR for the new commit. An [accepted update request](https://docs.github.com/en/rest/pulls/pulls#update-a-pull-request-branch) can still fail asynchronously. If GitHub shows **Approve workflows to run**, review the change and approve the CI run when appropriate. Confirm checks and qualifying reviews on the new commit.

The command checks the comment author's current GitHub role (`admin` or `maintain`). It ignores issues, bots and other roles. Forks, missing branches, conflicts, unknown mergeability, stale requests and branches with no changes on either side are skipped. Use review suggestions for external contributions. Fork workflow approvals stay manual.

## Optional updates after a push to main

In **Settings → Secrets and variables → Actions → Variables**, set the repository variable `PQR_REFRESH_PRS` to one or more space-separated `number@full-head-sha` entries. Leave it unset to disable push updates. Use each PR number once. An invalid list stops the whole batch before requests are sent.

Each push to `main` checks the listed heads. A successful update or a contributor's new commit makes that entry stale. Remove entries when review begins, including any skipped entries that could still match on a later push. To stop all refreshes, disable **Refresh PR branch** in Actions.

## Scope and limitations

The workflow checks out the helper from the triggering `main` commit. It never runs PR code. Its only write is GitHub's branch update endpoint with `expected_head_sha`. It cannot pin the base commit through that endpoint. Avoid retargeting the PR during an update. There is no force push, merge into main, label change or workflow approval.

The built-in [GitHub Actions token](https://docs.github.com/en/actions/concepts/security/github_token#when-github_token-triggers-workflow-runs) needs contents and pull request write permissions for this job. No additional secret is required. GitHub can hold PR checks for approval and suppress follow-on events. If the review count is missing, a new PR comment triggers the existing review counter. Inspect failures before issuing a fresh command.
