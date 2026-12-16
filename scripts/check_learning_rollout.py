"""Report open PRs targeting main that would fail the learning decision check."""
import argparse
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_review_passes as checker  # noqa: E402


def report(gh, repo):
    for pr in gh.pages(f"/repos/{repo}/pulls?state=open&base=main"):
        number = pr["number"]
        body = pr.get("body") or ""
        # Missing and duplicate decisions fail without any file metadata.
        changes = (gh.pages(f"/repos/{repo}/pulls/{number}/files")
                   if len(list(checker.decision_lines(body))) == 1 else [])
        yield number, pr["head"]["sha"], checker.learning_error(body, changes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True)
    args = parser.parse_args()
    gh = checker.GitHub(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
    rows = list(report(gh, args.repo))
    failed = 0
    for number, sha, problem in rows:
        if problem:
            print(f"#{number} {sha[:12]}  {problem}")
            failed += 1
    print(f"{failed} of {len(rows)} open PRs need a learning decision update.")
    return int(bool(failed))


if __name__ == "__main__":
    raise SystemExit(main())
