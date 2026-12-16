"""List review findings on merged or chosen PRs as a backlog for lesson mining.

Read-only. It reads PR reviews, inline review comments and issue comments
through the public REST API and prints one row per finding: the PR, its
severity, the reviewer, the first line of the finding and its URL. It never
posts, edits or judges anything. Grouping rows into recurring classes, and
turning a class into a lesson, stays with a person or agent following
.agents/skills/lessons-to-lints/SKILL.md.

    python3 scripts/harvest_review_findings.py --repo OWNER/NAME --merged-since 2026-12-09
    python3 scripts/harvest_review_findings.py --repo OWNER/NAME --prs 221 233 --json
"""
import argparse
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_review_passes import GitHub  # noqa: E402

# REVIEW.md §5 severities, as plain, bold or code-wrapped tags.
TAG = re.compile(r"\[(BLOCKING|MAJOR|MINOR|NIT)\]", re.I)
# Codex GitHub App inline comments carry a priority badge image.
BADGE = re.compile(r"!\[(P[0-3]) Badge\]")
# REVIEW.md "Lesson:" footers that name a class or a tracking issue.
LESSON = re.compile(r"^\W*Lesson:\s*(.+)$", re.I)
RESOLVED = re.compile(r":\s*(?:mostly\s+)?(?:resolved|fixed)\b", re.I)


def _clean(line: str) -> str:
    line = re.sub(r"<[^>]+>|!\[[^\]]*\]\([^)]*\)", "", line)
    line = re.sub(r"^[\s>*\-0-9.)#]+", "", line).replace("**", "")
    return " ".join(line.split())[:240]


def findings(body: str):
    """Yield (severity, first line) for each tagged finding in one comment."""
    in_fence = False
    for line in (body or "").splitlines():
        if line.lstrip().startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        # Resolution tables and "X: Resolved." lines restate a finding; keep the original.
        if line.lstrip().startswith("|") or RESOLVED.search(line):
            continue
        badge = BADGE.search(line)
        if badge:
            yield badge[1].upper(), _clean(line)
            continue
        tag = TAG.search(line)
        # A tag in prose ("no [BLOCKING] findings") is not a finding: require it
        # near the start of a list item, heading or bold label.
        if tag and tag.start() <= 12 and not re.search(r"\bno\b|\bzero\b", line[:tag.start()], re.I):
            yield tag[1].upper(), _clean(line[tag.start():])
            continue
        lesson = LESSON.match(line)
        if lesson and not re.match(r"none\b", lesson[1].strip("`* "), re.I):
            yield "LESSON", _clean(lesson[1])


def harvest(gh, repo, numbers):
    for number in numbers:
        pr = gh.request("GET", f"/repos/{repo}/pulls/{number}")
        sources = (
            [(r, r.get("html_url")) for r in gh.pages(f"/repos/{repo}/pulls/{number}/reviews")]
            + [(c, c.get("html_url")) for c in gh.pages(f"/repos/{repo}/pulls/{number}/comments")]
            + [(c, c.get("html_url")) for c in gh.pages(f"/repos/{repo}/issues/{number}/comments")]
        )
        seen = set()
        for item, url in sources:
            for severity, text in findings(item.get("body")):
                key = (severity, text)
                if key in seen:  # The same finding is often re-posted on each head.
                    continue
                seen.add(key)
                yield {"pr": number, "title": pr["title"], "merged": bool(pr.get("merged_at")),
                       "severity": severity, "reviewer": (item.get("user") or {}).get("login", ""),
                       "finding": text, "url": url}


def merged_since(gh, repo, since):
    for pr in gh.pages(f"/repos/{repo}/pulls?state=closed&base=main&sort=updated&direction=desc"):
        if pr.get("merged_at") and pr["merged_at"] >= since:
            yield pr["number"]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", required=True)
    parser.add_argument("--merged-since", help="ISO date; include PRs merged into main on or after it")
    parser.add_argument("--prs", nargs="*", type=int, default=[], help="extra PR numbers, open or closed")
    parser.add_argument("--json", action="store_true", help="print JSON lines instead of a table")
    args = parser.parse_args()
    if not args.merged_since and not args.prs:
        parser.error("give --merged-since, --prs or both")
    gh = GitHub(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
    numbers = sorted(set(args.prs) | set(merged_since(gh, args.repo, args.merged_since)
                                         if args.merged_since else set()))
    rows = list(harvest(gh, args.repo, numbers))
    for row in rows:
        if args.json:
            print(json.dumps(row, ensure_ascii=False))
        else:
            print(f"#{row['pr']}\t{row['severity']}\t{row['reviewer']}\t{row['finding']}\t{row['url']}")
    print(f"{len(rows)} findings across {len(numbers)} PRs.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
