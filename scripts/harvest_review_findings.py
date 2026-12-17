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
from datetime import datetime, timezone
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
# "Label: Resolved." / ": fixed in `abc`" restate an earlier finding. Only a status
# that ends the clause counts, so ": fixed-length check" or "Security: Resolved
# symlink escapes" stay findings.
# A commit, PR or issue reference that closes a status, such as "in `e8fe858`",
# "by #239" or "in PR 241". A bare "PR" or "commit" is ordinary text.
REF = (r"\s+(?:in|by|at|on|via)\s+(?:`[^`|]+`|#\d+|[0-9a-f]{7,40}|PR\s*#?\d+"
       r"|commit\s+`?[0-9a-f]{7,40}`?)")
RESOLVED = re.compile(r"(?:—|--|:)\s*\**\s*(?:mostly\s+)?(?:resolved|fixed)\**"
                      rf"(?:{REF})?\**(?=[\s.*|]*(?:\([^)]*\)[\s.*|]*)?$)", re.I)
# A table row that reports a status restates a finding; other rows may be findings.
# Only a cell that holds the status alone, or the status plus a parenthetical or a
# commit, PR or issue reference, marks a resolution row.
STATUS_ROW = re.compile(r"\|\s*[*`]*\s*(?:mostly\s+)?(?:resolved|fixed|addressed|intentionally\s+retained)[*`]*"
                        rf"(?:\s*\([^|)]*\))?(?:{REF})?"
                        r"[*`.\s]*(?:\||$)", re.I)
# ANSI escape sequences first, then any remaining C0/C1 control character.
CONTROL = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b\r\n]*(?:\x07|\x1b\\)?|[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# Markdown structure before the text: blockquote, list marker or heading.
PREFIX = re.compile(r"^\s*(?:>\s*)*(?:[-*+]\s+|\d+[.)]\s+|#{1,6}\s+)?")
# Only real HTML tags; generics like Vec<u8> and comparisons like c < i survive.
HTML = re.compile(r"</?(?:sub|sup|br|b|i|em|strong|code|p|span|div|details|summary|a|img|relative-time)"
                  r"(?:\s[^<>]*)?/?>", re.I)
# Text a reviewer puts before a tag in a heading, such as "Finding 1 —".
# A numbered table column ("| 1 | [MAJOR] |") or "Finding #1 —" is a label too.
LABEL = re.compile(r"^(?:finding|issue|item)?\s*#?\d*\s*[—–:.|-]?\s*$", re.I)
NEGATED = re.compile(r"\b(?:no|none|zero|neither|without)\b|(?:^|\s)0\s*$", re.I)
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
QUOTE = re.compile(r"^ {0,3}(?:> ?)+")
LIST_ITEM = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s")


def _clean(text: str) -> str:
    text = HTML.sub("", re.sub(r"!\[[^\]]*\]\([^)]*\)", "", CONTROL.sub("", text)))
    text = PREFIX.sub("", text).replace("**", "")
    return " ".join(text.split())


def _lines(body: str):
    """Yield (line, next nonblank line) outside CommonMark code blocks."""
    # Review text is untrusted: drop terminal control sequences line by line, so an
    # unterminated sequence cannot swallow the lines after it.
    lines = [CONTROL.sub("", line) for line in (body or "").splitlines()]
    fence = ""
    code = False  # Inside an indented code block.
    in_list = False  # The last nonblank text belongs to a list item.
    blank = True
    for i, line in enumerate(lines):
        # Fences inside a blockquote open and close after the "> " markers.
        bare = QUOTE.sub("", line)
        if fence:
            if re.fullmatch(rf" {{0,3}}{re.escape(fence[0])}{{{len(fence)},}}[ \t]*", bare):
                fence = ""
            continue
        opening = FENCE.match(bare)
        # A backtick fence's info string cannot hold backticks (```x``` is a span).
        if opening and not (opening[1][0] == "`" and "`" in opening[2]):
            fence = opening[1]
            continue
        if not line.strip():
            blank = True
            continue
        indented = line.startswith(("    ", "\t"))
        # Four spaces or a tab after a blank line start an indented code block,
        # unless they continue a list item; a paragraph line cannot start one.
        code = indented and (code or (blank and not in_list))
        blank = False
        if code:
            continue
        if LIST_ITEM.match(line):
            in_list = True
        elif not indented:
            in_list = False
        following = next((n for n in lines[i + 1:] if n.strip()), "")
        yield line, following


def findings(body: str):
    """Yield (severity, finding text) for each tagged finding in one comment."""
    for line, following in _lines(body):
        # A Lesson: footer is harvested whatever status words it carries.
        lesson = LESSON.match(line)
        if lesson:
            if not re.match(r"none\b", lesson[1].strip("`* "), re.I):
                yield "LESSON", _clean(lesson[1])
            continue
        # Resolution tables and "X: Resolved." lines restate a finding; keep the original.
        if (line.lstrip().startswith("|") and STATUS_ROW.search(line)) or RESOLVED.search(line):
            continue
        badge = BADGE.search(line)
        # A Codex badge leads its comment; one quoted in prose or code is not a finding.
        if badge and not PREFIX.sub("", HTML.sub("", line[:badge.start()])).strip("* "):
            yield badge[1].upper(), _clean(line) or _clean(following)
            continue
        tag = TAG.search(line)
        if tag:
            before = PREFIX.sub("", line[:tag.start()].lstrip().lstrip("|")).replace("*", "").replace("`", "")
            # A tag in prose ("No [BLOCKING] findings", "0 [MAJOR]") is not a finding.
            if LABEL.match(before) and not NEGATED.search(before):
                text = _clean(line[tag.start():])
                if not _clean(TAG.sub("", text).strip("`* ")):
                    # "**[MAJOR]**" alone on its line: the finding is on the next one.
                    text = f"{text} {_clean(following)}"
                yield tag[1].upper(), text
            continue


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
                key = (severity, text)  # Full text: long findings can share a prefix.
                if key in seen:  # The same finding is often re-posted on each head.
                    continue
                seen.add(key)
                yield {"pr": number, "title": pr["title"], "merged": bool(pr.get("merged_at")),
                       "severity": severity, "reviewer": (item.get("user") or {}).get("login", ""),
                       "finding": text[:240], "url": url}


def utc(value: str) -> str:
    """Normalise an ISO-8601 date or timestamp to GitHub's UTC form."""
    stamp = datetime.fromisoformat(value.strip())
    if stamp.tzinfo is None:
        if "T" in value.upper() or " " in value.strip():
            raise ValueError("timestamp needs a time zone, such as Z or +08:00")
        stamp = stamp.replace(tzinfo=timezone.utc)  # A bare date means UTC midnight.
    return stamp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def merged_since(gh, repo, since):
    """PRs merged into main at or after since (UTC, as from utc())."""
    page = 1
    while True:
        batch = gh.request("GET", f"/repos/{repo}/pulls?state=closed&base=main&sort=updated"
                                  f"&direction=desc&per_page=100&page={page}")
        for pr in batch:
            # updated_at >= merged_at, so nothing older can have merged after since.
            if (pr.get("updated_at") or "") < since:
                return
            if pr.get("merged_at") and pr["merged_at"] >= since:
                yield pr["number"]
        if len(batch) < 100:
            return
        page += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", required=True)
    parser.add_argument("--merged-since", help="ISO date; include PRs merged into main on or after it")
    parser.add_argument("--prs", nargs="*", type=int, default=[], help="extra PR numbers, open or closed")
    parser.add_argument("--json", action="store_true", help="print JSON lines instead of a table")
    args = parser.parse_args()
    if not args.merged_since and not args.prs:
        parser.error("give --merged-since, --prs or both")
    if args.merged_since:
        try:
            args.merged_since = utc(args.merged_since)
        except ValueError as err:
            parser.error(f"--merged-since: {err}")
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
