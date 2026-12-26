#!/usr/bin/env python3
"""Count AGENTS.md §1.7 review passes on a pull request (stdlib only).

Reads the PR, its files, commits, reviews and issue comments from the GitHub REST
API, applies the counting rules in AGENTS.md §1.7, prints a report, and can post
the result as a commit status on the PR head.

  GITHUB_TOKEN=... python3 scripts/check_review_passes.py --repo OWNER/NAME --pr 123
  ... --post-status   # also set the "AGENTS 1.7 Review Passes" commit status

All PR content (bodies, comments, reviews) is untrusted: it is only parsed with
regular expressions here, never executed.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import fnmatch
import html
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.request

STATUS_CONTEXT = "AGENTS 1.7: Review Passes"
API = os.environ.get("GITHUB_API_URL", "https://api.github.com")

# G1-locked paths (must match the G1 job in .github/workflows/ci-gates.yml).
G1_GLOBS = [
    "CONSTITUTION.md", "deny.toml", "LEDGER.json", "INCENTIVES.md", ".github/workflows/*",
    # Once this is committed, no file of the frozen specification can change without a G1 change.
    "SPEC-MANIFEST.sha256", "lean/consensus-registry.yaml",
    # Git rewrites files at checkout as these say, for example with working-tree-encoding=ASCII//TRANSLIT.
    # So CI could run and compile another text than the diff of a locked file shows (Claude review of #598).
    "*.gitattributes",
    # Every Lean package under lean/, present or future. Axioms.lean binds each locked theorem to its
    # *Stmt, so unlocked it could be weakened together with a proof file. The other three decide which
    # file supplies a module and which Lean checks it: a srcDir change could swap in an unlocked copy
    # of a spec. AxiomCheck.lean stays editable, because Axioms.lean requires every locked theorem in it.
    "lean/*Spec.lean", "lean/*/Axioms.lean", "lean/*/lakefile.*", "lean/*/lake-manifest.json",
    "lean/*/lean-toolchain",
    # MonetarySpec imports these, and a definition or instance here can change what its 21M cap
    # statements say. scripts/lean_check.py fails if a locked module imports an unlocked one.
    "lean/CoreLemmas/CoreLemmas.lean", "lean/CoreLemmas/CoreLemmas/Basic.lean",
    # The proofs about the Rust rule code (#528), with the scripts that compare the translation and
    # pin its tools.
    "verification/rules-aeneas/*Spec.lean", "verification/rules-aeneas/Axioms.lean",
    "verification/rules-aeneas/lakefile.*", "verification/rules-aeneas/lake-manifest.json",
    "verification/rules-aeneas/lean-toolchain", "verification/rules-aeneas/check.sh",
    "verification/rules-aeneas/install.sh",
    # What G2 runs to judge a PR. It runs the PR's own copy, which a PR without the label cannot change.
    "scripts/install_lean.sh", "scripts/lean_check.py", "scripts/lean_export.lean",
    "scripts/spec_manifest.py", "scripts/test_axiom_audits.py", "scripts/test_g2_stmt_binding.py",
    "scripts/test_lean_check.py", "scripts/test_proof_inventory.py", "scripts/test_spec_manifest.py",
]

# What the Aegis release gate trusts: its checks, and the lists that say what a
# person has reviewed (aegis/android/README.md, "Safety gate").
AEGIS_GATE_GLOBS = [
    "scripts/aegis_apk_surface.py", "scripts/aegis_release_gate.py", "scripts/verify_aegis_apk.py",
    "aegis/android/apk-surface.txt", "aegis/android/accepted-findings.json", "aegis/android/security-review.json",
    "aegis/android/make-candidate.sh", "aegis/android/mobsf.sh", "aegis/android/shipped-crates.sh",
    "aegis/android/network-test/*",
]

# Paths that put a PR in the §1.7 multi-pass category, besides every G1-locked path except the ledger.
# Consensus-rule changes in crates/ cannot be detected from paths; maintainers add the
# `multi-pass-review` label.
CATEGORY_GLOBS = [
    *AEGIS_GATE_GLOBS,
    "ARCHITECTURE.md", "AGENTS.md", "CLAUDE.md", "REVIEW.md", "LESSONS.md", "CONTRIBUTING.md",
    "SECURITY.md", "docs/mining-fairness.md",
    ".agents/skills/*", ".claude/skills/*", "lessons/*", "scripts/repo_lint.py",
    "scripts/lesson_id.py", "scripts/check_review_passes.py", "scripts/check_learning_rollout.py",
    "scripts/review_package.py", "scripts/openrouter_review.py", "scripts/public_api.py",
    "scripts/aegis_inputs.py",
    "scripts/check_gradle_licences.py", "aegis/android/gradle-licences.json", "rfcs/*",
    "*Spec.lean", "lean/*/Axiom*.lean",
    *(glob for glob in G1_GLOBS if glob != "LEDGER.json"),
]
CATEGORY_LABEL = "multi-pass-review"

# Not G1-locked, but a PR that touches these needs a counted maintainer pass on its
# head too: CI runs main's copy of the public-API checker and of the Android Gradle
# licence checker, and the maintainer labels that run a PR's own copy are not bound
# to a commit (AGENTS.md §2 G3d for the first, §1.7 for the second). The Gradle licence table is where build-only
# licence exceptions are granted, so the maintainer reviews every change to it.
# The Aegis release gate runs the PR's own copies, so for it this pass is the only check.
# scripts/aegis_inputs.py decides whether the Aegis gates run at all; CI runs main's copy.
MAINTAINER_PASS_GLOBS = [
    *AEGIS_GATE_GLOBS,
    "scripts/public_api.py", "scripts/check_gradle_licences.py", "aegis/android/gradle-licences.json",
    "scripts/aegis_inputs.py",
]

# Model family is decided by the model, never by the harness: Antigravity, OpenCode
# and Cursor can all run models from several vendors.
FAMILY_PATTERNS = [
    ("anthropic", r"\b(claude|opus|sonnet|haiku|fable)\b"),
    ("openai", r"\b(gpt[-\w.]*|chatgpt|codex|o[1-9](-mini|-pro)?)\b"),
    ("google", r"\b(gemini|gemma)\b"),
    ("xai", r"\bgrok\b"),
    ("deepseek", r"\bdeepseek\b"),
    ("moonshot", r"\bkimi\b"),
    ("alibaba", r"\bqwen\b"),
    ("meta", r"\b(llama|muse)\b"),
    ("mistral", r"\b(mistral|devstral|codestral)\b"),
]

# One counted pass must come from one of these families: Codex, or Gemini in any
# harness (AGENTS.md §1.7). When both helped write a change no pass can meet this,
# and the count stays red: an exemption would let a stray disclosure line lift the rule.
REQUIRED_FAMILIES = {"openai", "google"}
# FAMILY_PATTERNS match broadly, which is safe for disclosures but not here: Gemma, GPT-OSS
# (which Antigravity also offers), GPT-NeoX or "GLM-5 in Codex CLI" are neither Codex nor Gemini.
# The name must come first, but vendor or API prefixes and a non-breaking hyphen are fine.
# A harness before another model ("Codex CLI running GLM-5", "Gemini API: Gemma 3") does not count.
REQUIRED_MODEL = re.compile(
    r"(?i)(?!.*(?:\bgemma|\bgpt[- ]?oss|\bglm|\bminimax))"
    r"(?:(?:openai|google|models|vertex ai|google-vertex|azure|github-copilot|openrouter)[/: ]+)*"
    r"(?:gemini\b|codex\b|chatgpt\b|gpt(?:[-\u2011 ]?\d+(?:\.\d+)*o?(?!\.?\w)|(?=,|$)))")

AI_LINE = re.compile(
    r"^Reviewer:\s*@(?P<handle>[A-Za-z0-9][A-Za-z0-9-]*(?:\[bot\])?)\s+via\s+(?P<harness>.+?)\s+"
    r"\((?P<model>[^()]+)\),\s*session\s+(?P<session>\S+?)\s+[—–-]+\s+(?P<tail>.+)$"
)
HUMAN_LINE = re.compile(
    r"^Reviewer:\s*@(?P<handle>[A-Za-z0-9][A-Za-z0-9-]*)\s+\(human\)\s+[—–-]+\s+(?P<tail>.+)$"
)
SHA_LINE = re.compile(r"(?im)^Commit Reviewed:\s*`?([0-9a-f]{40})`?\s*$")
VERDICT_LINE = re.compile(r"(?im)^Verdict:\s*\**\s*(APPROVE|COMMENT|REQUEST CHANGES)")
# Disclosure lines match anywhere on a line, in any Markdown form (list, heading,
# quote, table). Over-matching prose only excludes more families, which is the
# safe direction; anchoring kept missing valid forms.
DISCLOSURE = re.compile(r"(?im)(assisted-by|co-authored-by)[^:\n]*:\**\s*(.+)$")
NO_DISCLOSURE = re.compile(r"(?i)^[`*\s]*(none|n/a|null)\b")
# A harness-only line blocks AI passes only where it is the line's own field (after
# list, quote, heading, table or emphasis markup; never inside backticks), so prose
# that quotes one, such as "`Assisted-by: Antigravity` hides the family", does not
# block a PR.
DISCLOSURE_FIELD = re.compile(r"(?i)^[\s>*#+\-|_\[\]xX\d.)]*(assisted-by|co-authored-by)")
CO_AUTHOR = re.compile(r"(?im)^\s*co-authored-by:\s*(.+)$")
NOREPLY_LOGIN = re.compile(r"(?i)<(?:\d+\+)?([A-Za-z0-9][A-Za-z0-9-]*)@users\.noreply\.github\.com>")
# GitHub App reviewers whose identity GitHub itself vouches for ("[bot]" logins
# cannot be taken by user accounts). Their passes need no Reviewer: header.
CODEX_BOT = "chatgpt-codex-connector[bot]"
CODEX_STATE = re.compile(r"<!--\s*codex-review-state:v1\s+(.+?)\s*-->", re.S)
NON_AUTHOR_ACCOUNTS = {"web-flow", "github-actions[bot]"}


def plain(text: str) -> str:
    """text without Markdown marks. "_" is a word character, so "_Gemini_" would hide a family from \\b."""
    return re.sub(r"\s+(?=[\s,]|$)", "", re.sub(r"[`*_]", " ", text)).strip()


def families_in(text: str) -> set[str]:
    lower = plain(text).lower()
    return {fam for fam, pat in FAMILY_PATTERNS if re.search(pat, lower)}


def matches(path: str, globs: list[str]) -> bool:
    # fnmatch's "*" also matches "/", so "rfcs/*" and "*Spec.lean" cover nested paths.
    return any(fnmatch.fnmatch(path, g) for g in globs)


@dataclass
class Pass:
    url: str
    poster: str
    at: str
    kind: str  # "ai" | "human"
    handle: str
    model: str = ""
    family: str = ""
    session: str = ""
    sha: str = ""
    verdict: str = ""
    dismissed: bool = False
    problems: list[str] = field(default_factory=list)


class GitHub:
    def __init__(self, token: str | None):
        self.token = token

    def request(self, method: str, path: str, body: dict | None = None):
        req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body else None)
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.load(resp)

    def pages(self, path: str) -> list:
        out, page = [], 1
        sep = "&" if "?" in path else "?"
        while True:
            batch = self.request("GET", f"{path}{sep}per_page=100&page={page}")
            out.extend(batch)
            if len(batch) < 100:
                return out
            page += 1


def scan_disclosures(text: str) -> tuple[set[str], list[str]]:
    """Return the model families disclosed in text, and its harness-only Assisted-by lines."""
    families: set[str] = set()
    ambiguous: list[str] = []
    for m in DISCLOSURE.finditer(text):
        fams = families_in(m.group(2))
        families |= fams
        # An Assisted-by line that names only a harness (Antigravity, Cursor, ...)
        # hides which family wrote the change: no AI pass can be checked against it.
        line = text[text.rfind("\n", 0, m.start()) + 1:m.end()]
        if (m.group(1).lower() == "assisted-by" and not fams
                and DISCLOSURE_FIELD.match(line) and not NO_DISCLOSURE.match(m.group(2))):
            ambiguous.append(m.group(2).strip())
    return families, ambiguous


def parse_pass(body: str, url: str, poster: str, at: str) -> Pass | None:
    lines = [ln.strip() for ln in (body or "").splitlines() if ln.strip()]
    if not lines or not lines[0].startswith("Reviewer:"):
        return None
    first = lines[0]
    m = AI_LINE.match(first)
    if m:
        p = Pass(url, poster, at, "ai", m["handle"], model=plain(m["model"]), session=m["session"])
        fams = families_in(p.model)
        if len(fams) == 1:
            p.family = fams.pop()
        else:
            p.problems.append(f"model '{p.model}' does not name exactly one known model family")
        if len(p.session) < 8 or re.fullmatch(r"[\d-]+", p.session):
            p.problems.append("session id is missing or looks like a date")
    else:
        m = HUMAN_LINE.match(first)
        if not m:
            p = Pass(url, poster, at, "?", "")
            p.problems.append("Reviewer: line is not in a canonical REVIEW.md §5 form")
            return p
        p = Pass(url, poster, at, "human", m["handle"])
    sha = SHA_LINE.search(body)
    p.sha = sha.group(1).lower() if sha else ""
    verdict = VERDICT_LINE.search(body)
    p.verdict = verdict.group(1).upper() if verdict else ""
    if p.handle.lower() != poster.lower():
        p.problems.append(f"handle @{p.handle} is not the posting account @{poster}")
    return p


def parse_codex_state(body: str, url: str, at: str) -> tuple[Pass | None, str | None]:
    """Turn the Codex App's review-summary comment into a pass on the commit it covers.

    The summary carries a machine-readable state block that Codex edits in place:
    code_review / security_review, each with commit_sha, status and
    has_unresolved_findings. A completed code review is an OpenAI-family pass on
    that commit; unresolved findings from either review on that commit make it
    REQUEST CHANGES until they are resolved. Also returns the commit of a completed
    security review with unresolved findings, which blocks that commit on its own,
    with or without a matching code review.
    """
    m = CODEX_STATE.search(body or "")
    if not m:
        return None, None
    try:
        state = json.loads(html.unescape(m.group(1)))
    except ValueError:
        return None, None
    sec = state.get("security_review") or {}
    sec_block = sec.get("commit_sha") if (sec.get("status") == "completed"
                                          and sec.get("has_unresolved_findings")) else None
    code = state.get("code_review") or {}
    if code.get("status") != "completed" or not code.get("commit_sha"):
        return None, sec_block
    sha = code["commit_sha"]
    unresolved = bool(code.get("has_unresolved_findings")) or sec_block == sha
    return Pass(url, CODEX_BOT, at, "ai", CODEX_BOT, model="Codex GitHub App", family="openai",
                session=f"codex-app:{sha}", sha=sha,
                verdict="REQUEST CHANGES" if unresolved else "APPROVE"), sec_block


LESSON_ID = re.compile(r"L(?:[0-9]{3,}|-[0-9]{6}-[a-z0-9]{4})")


def decision_lines(body: str):
    """Ignore template comments and fenced examples in the PR description."""
    fence = ""
    comment = False
    for line in body.splitlines():
        if fence:
            # CommonMark closing fence: at most three spaces of indent, at least
            # as long as the opener, and nothing after it but blanks.
            if re.fullmatch(rf" {{0,3}}{re.escape(fence[0])}{{{len(fence)},}}[ \t]*", line):
                fence = ""
            continue
        if not comment:
            opening = re.match(r"^ {0,3}(?:(`{3,})[^`]*$|(~{3,}))", line)
            if opening:
                fence = opening[1] or opening[2]
                continue
        # Four spaces or a tab make an indented code block or nested example.
        # Skip it before scanning, so an example <!-- cannot hide later lines.
        if not comment and line.startswith(("    ", "\t")):
            continue
        # Only paired, equal-width backtick runs form a same-line code span.
        # A literal <!-- inside one must not hide the rest of the description.
        tokens = list(re.finditer(r"`+|<!--|-->", line))
        last = {m[0]: m.start() for m in tokens if m[0].startswith("`")}
        visible = []
        start = 0
        span = ""
        for match in tokens:
            token = match[0]
            if comment:
                if token == "-->":
                    comment = False
                    start = match.end()
            elif span:
                if token == span:
                    span = ""
            elif token == "<!--":
                visible.append(line[start:match.start()])
                comment = True
            elif last.get(token, -1) > match.start():
                span = token
        if not comment:
            visible.append(line[start:])
        text = "".join(visible)
        # Text left after a comment closes on this line follows the same rule.
        if text.startswith(("    ", "\t")):
            continue
        text = text.strip()
        if text.startswith("Learning:"):
            yield text


def learning_error(body: str, changes: list[dict]) -> str:
    """Validate the PR's decision against file metadata and the trusted checkout."""
    lines = list(decision_lines(body))
    if len(lines) != 1:
        return "Include exactly one Learning: line in PR body (LESSONS.md)"
    field, sep, reason = lines[0].partition(" | ")
    parts = field.split()
    if len(parts) < 2 or parts[0] != "Learning:" or not sep or not re.search(r"\w", reason):
        return "Use Learning: <decision> | <reason> (LESSONS.md)"
    kind, *refs = parts[1:]
    added = {f["filename"] for f in changes if f.get("status") in ("added", "renamed", "copied")
             and re.fullmatch(r"lessons/entries/[^/]+\.json", f["filename"])}
    if kind == "new" or added:
        if (kind != "new" or not refs or not all(LESSON_ID.fullmatch(r) for r in refs)
                or added != {f"lessons/entries/{r}.json" for r in refs}):
            return "Use Learning: new with all and only the added lesson IDs"
    elif kind == "existing":
        root = Path(__file__).resolve().parents[1] / "lessons" / "entries"
        if not refs or not all(len(r) <= 240 and LESSON_ID.fullmatch(r) and (root / f"{r}.json").is_file()
                               for r in refs):
            return "Cite existing lesson IDs from main"
    elif kind == "prevented":
        retained = {f["filename"] for f in changes if f.get("status") != "removed"}
        if not refs or not set(refs) <= retained:
            return "Cite changed, retained files for structural prevention"
    elif kind == "deferred":
        if len(refs) != 1 or not re.fullmatch(r"#[1-9][0-9]*", refs[0]):
            return "Cite a tracking issue number for deferred learning"
    elif kind != "none" or refs:
        return "Unknown learning decision or unexpected references (LESSONS.md)"
    return ""


def evaluate(gh: GitHub, repo: str, number: int) -> dict:
    pr = gh.request("GET", f"/repos/{repo}/pulls/{number}")
    head = pr["head"]["sha"]
    labels = {lab["name"] for lab in pr.get("labels", [])}
    # A rename counts as touching both its old and its new path.
    changes = list(gh.pages(f"/repos/{repo}/pulls/{number}/files"))
    files = [path for f in changes
             for path in (f["filename"], f.get("previous_filename")) if path]
    commits = gh.pages(f"/repos/{repo}/pulls/{number}/commits")

    in_category = CATEGORY_LABEL in labels or any(matches(f, CATEGORY_GLOBS) for f in files)
    touches_g1 = any(matches(f, G1_GLOBS) for f in files)
    needs_maintainer = touches_g1 or any(matches(f, MAINTAINER_PASS_GLOBS) for f in files)

    authors = {pr["user"]["login"].lower()}
    authoring_text = pr.get("body") or ""
    for c in commits:
        for role in ("author", "committer"):
            if c.get(role) and c[role].get("login"):
                authors.add(c[role]["login"].lower())
        authoring_text += "\n" + c["commit"]["message"]
    # Human co-authors: GitHub noreply addresses name the login; otherwise the
    # whole trailer is kept so a handle appearing in it is excluded too.
    co_author_lines = [m.group(1).lower() for m in CO_AUTHOR.finditer(authoring_text)]
    for line in co_author_lines:
        login = NOREPLY_LOGIN.search(line)
        if login:
            authors.add(login.group(1).lower())
    authors -= NON_AUTHOR_ACCOUNTS
    authoring_families, ambiguous_disclosures = scan_disclosures(authoring_text)

    raw = []
    for r in gh.pages(f"/repos/{repo}/pulls/{number}/reviews"):
        if r.get("user"):
            raw.append((r.get("body") or "", r["html_url"], r["user"]["login"], r.get("submitted_at") or "",
                        r.get("state") == "DISMISSED"))
    bot_passes = []
    codex_security_blocks: set[str] = set()
    for c in gh.pages(f"/repos/{repo}/issues/{number}/comments"):
        if not c.get("user"):
            continue
        if c["user"]["login"] == CODEX_BOT and c["user"].get("type") == "Bot":
            bp, sec_block = parse_codex_state(c.get("body") or "", c["html_url"],
                                              c.get("updated_at") or c.get("created_at") or "")
            if sec_block:
                codex_security_blocks.add(sec_block)
            if bp:
                bot_passes.append(bp)
            continue
        raw.append((c.get("body") or "", c["html_url"], c["user"]["login"], c.get("created_at") or "", False))

    passes = []
    for body, url, poster, at, dismissed in raw:
        p = parse_pass(body, url, poster, at)
        if p:
            p.dismissed = dismissed
            passes.append(p)
    passes += bot_passes

    perm_cache: dict[str, bool] = {}

    def is_maintainer(login: str) -> bool:
        if login not in perm_cache:
            try:
                perm = gh.request("GET", f"/repos/{repo}/collaborators/{login}/permission")
                perm_cache[login] = perm.get("role_name") in ("admin", "maintain")
            except urllib.error.HTTPError:
                perm_cache[login] = False
        return perm_cache[login]

    for p in passes:
        if p.sha != head:
            p.problems.append("Commit Reviewed is not the current head" if p.sha else "no Commit Reviewed SHA")
        if not p.verdict:
            p.problems.append("no Verdict line")
        if p.kind == "human" and (p.handle.lower() in authors or any(
                re.search(rf"(?<![\w-]){re.escape(p.handle.lower())}(?![\w-])", ln) for ln in co_author_lines)):
            p.problems.append("a PR author cannot give a human pass on their own change")
        if p.kind == "ai":
            if ambiguous_disclosures:
                p.problems.append(f"Assisted-by names no model family ({ambiguous_disclosures[0][:60]!r}); "
                                  "name the model so AI passes can be checked")
            if p.family and p.family in authoring_families:
                p.problems.append(f"{p.family} models helped write this change (Assisted-by / Co-Authored-By)")
            if p.session and p.session in authoring_text:
                p.problems.append("session id appears in the PR body or commits, so it is an authoring session")
            if p.poster.lower() in authors and not is_maintainer(p.poster):
                p.problems.append("only maintainers may post AI passes on their own PRs")

    # A poster's later pass supersedes only that poster's earlier pass for the same
    # family (or their own human pass); nobody can overwrite someone else's verdict.
    latest: dict[str, Pass] = {}
    for p in sorted((p for p in passes if not p.problems), key=lambda p: p.at):
        key = f"ai:{p.family}:{p.poster.lower()}" if p.kind == "ai" else f"human:{p.handle.lower()}"
        latest[key] = p
    standing = sorted(latest.values(), key=lambda p: p.at)

    # Every standing blocking verdict holds, whichever family or account gave it.
    # A dismissed GitHub review still blocks; it never counts as a positive pass.
    blocking = [p for p in standing if p.verdict == "REQUEST CHANGES"]
    if (head in codex_security_blocks and "openai" not in authoring_families
            and not any(p.poster == CODEX_BOT for p in blocking)):
        blocking.append(Pass("", CODEX_BOT, "", "ai", CODEX_BOT, model="Codex security review",
                             family="openai", sha=head, verdict="REQUEST CHANGES"))
    for p in standing:
        if p.dismissed and p.verdict != "REQUEST CHANGES":
            p.problems.append("GitHub review was dismissed")
    standing = [p for p in standing if not p.dismissed]

    def names_required_model(p: Pass) -> bool:
        # The name found must be of the family that the authoring check used (GPT review of #684).
        m = REQUIRED_MODEL.match(p.model)
        return bool(m) and p.family in REQUIRED_FAMILIES and families_in(m[0]) == {p.family}

    # Counting: one pass per model family and one per review session (AI), one per
    # account (human); a human pass does not add to an AI pass from the same account.
    # A maintainer's pass is preferred as its family's representative.
    def select(first: Pass | None) -> tuple[list[Pass], list[Pass]]:
        chosen: list[Pass] = []
        same_session: list[Pass] = []
        for p in sorted(standing, key=lambda p: (p is not first, needs_maintainer and not is_maintainer(p.poster),
                                                 not names_required_model(p), p.at)):
            if p.kind != "ai" or p.family in {c.family for c in chosen}:
                continue
            if p.session in {c.session for c in chosen}:
                same_session.append(p)
                continue
            chosen.append(p)
        ai_handles = {p.handle.lower() for p in chosen}
        chosen += [p for p in standing if p.kind == "human" and p.handle.lower() not in ai_handles]
        return chosen, same_session

    def meets_all(chosen: list[Pass]) -> bool:
        return (len(chosen) >= 2 and any(map(names_required_model, chosen))
                and (not needs_maintainer or any(is_maintainer(p.poster) for p in chosen)))

    # A maintainer's Gemma pass must not hide the Codex or Gemini pass that the rule asks for, so
    # try each such pass as its family's representative: any valid choice is found (review of #678).
    options = [select(first) for first in (None, *filter(names_required_model, standing))]
    counted, same_session = next((o for o in options if meets_all(o[0])), options[0])
    for p in same_session:
        p.problems.append("same session as another counted pass")

    maintainers = {p.poster for p in counted if needs_maintainer and is_maintainer(p.poster)}

    if not in_category:
        state, desc = "success", "Not a §1.7 multi-pass PR"
    elif blocking:
        state, desc = "failure", f"{len(blocking)} pass(es) on head request changes"
    elif len(counted) < 2:
        state, desc = "failure", f"{len(counted)}/2 independent passes on head {head[:7]}"
    elif needs_maintainer and not maintainers:
        where = "G1-locked paths" if touches_g1 else "maintainer-reviewed gate files"
        state, desc = "failure", f"{where}: no counted pass from a maintainer"
    elif not any(map(names_required_model, counted)):
        state = "failure"
        if REQUIRED_FAMILIES <= authoring_families:
            desc = "OpenAI and Google models both helped write this; the owner decides"
        else:
            desc = f"No counted Codex or Gemini pass on head {head[:7]}"
    else:
        state, desc = "success", f"{len(counted)} independent passes on head {head[:7]}"

    problem = learning_error(pr.get("body") or "", changes)
    if problem:
        state = "failure"
        desc = f"{desc}; {problem}"[:140] if in_category else problem

    return {
        "learning_error": problem,
        "pr": number, "head": head, "in_category": in_category, "touches_g1": touches_g1, "needs_maintainer": needs_maintainer,
        "authors": sorted(authors), "authoring_families": sorted(authoring_families),
        "counted": [p.__dict__ for p in counted],
        "not_counted": [p.__dict__ for p in passes if p.problems],
        "state": state, "description": desc,
    }


def open_prs_on(gh, repo: str, sha: str) -> list[int]:
    return sorted(p["number"] for p in gh.pages(f"/repos/{repo}/pulls?state=open")
                  if p["head"]["sha"].lower() == sha)


def count_on_commit(gh, repo: str, pr: int | None, head_sha: str | None) -> dict | None:
    """Count the one open PR on a commit, pinned to that commit.

    The status lives on the commit, not the PR, so a result is returned only for
    the one open PR still on the target commit after its count: a PR can close or
    move while it runs. With --pr the target is that PR's head when first read;
    with --head-sha it is that commit, and a PR that moves off it is never followed
    to its new head. Another open PR on the same commit fails it closed, since one
    PR's result would overwrite the other's. None means no open PR is left on it.
    """
    target = head_sha
    number = pr
    if number is None:
        on = open_prs_on(gh, repo, target)
        if not on:
            print(f"No open PR has head {target}; nothing to do.")
            return None
        number = on[0]
    for _ in range(3):
        result = evaluate(gh, repo, number)
        if target is None:
            target = result["head"]
        sharing = open_prs_on(gh, repo, target)
        if result["head"] == target and sharing == [number]:
            return result
        if len(sharing) > 1:
            result["head"] = target
            result["state"] = "failure"
            result["description"] = (f"Head shared by PRs {', '.join(f'#{n}' for n in sharing)}; "
                                     "close the duplicate to get a status")
            return result
        if not sharing:
            print(f"No open PR has head {target} any more; nothing to post.")
            return None
        number = sharing[0]  # the counted PR left the commit; count the one still on it
    result["head"] = target
    result["state"] = "failure"
    result["description"] = "PRs on this head kept changing during the count; push or re-run to recount"
    return result


def status_matches(gh, repo: str, result: dict) -> bool:
    """Avoid exhausting GitHub's per-commit status limit on periodic recounts."""
    path = f"/repos/{repo}/commits/{result['head']}/status?per_page=100"
    return any(s["context"] == STATUS_CONTEXT and s["state"] == result["state"]
               and s.get("description") == result["description"][:140]
               for s in gh.request("GET", path)["statuses"])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", required=True)
    target = ap.add_mutually_exclusive_group(required=True)
    target.add_argument("--pr", type=int)
    target.add_argument("--head-sha", help="find the open PR whose head is this commit")
    ap.add_argument("--post-status", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    gh = GitHub(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
    result = count_on_commit(gh, args.repo, args.pr, args.head_sha.lower() if args.head_sha else None)
    if result is None:
        return 0

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"PR #{result['pr']} head {result['head']}: {result['state'].upper()}: {result['description']}")
        print(f"  authors: {', '.join(result['authors'])}; authoring families: "
              f"{', '.join(result['authoring_families']) or 'none disclosed'}")
        for p in result["counted"]:
            who = f"{p['family']} ({p['model']})" if p["kind"] == "ai" else "human"
            print(f"  counted: @{p['handle']} {who} {p['verdict']} {p['url']}")
        for p in result["not_counted"]:
            print(f"  not counted: @{p['poster']} {p['url']}: {'; '.join(p['problems'])}")

    if args.post_status:
        # Always evaluate live metadata first, even if the head hasn't changed.
        if os.environ.get("GITHUB_EVENT_NAME") == "schedule" and status_matches(gh, args.repo, result):
            print("Current review status is unchanged.")
            return 0
        try:
            gh.request("POST", f"/repos/{args.repo}/statuses/{result['head']}", {
                "state": result["state"], "context": STATUS_CONTEXT,
                "description": result["description"][:140],
            })
            return 0
        except urllib.error.HTTPError as e:  # e.g. read-only token on a fork PR review event
            if os.environ.get("GITHUB_EVENT_NAME") == "schedule":
                raise
            print(f"::warning::could not post commit status ({e.code}); using the job result instead")
    return 0 if result["state"] == "success" else 1


if __name__ == "__main__":
    sys.exit(main())
