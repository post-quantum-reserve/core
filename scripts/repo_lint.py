#!/usr/bin/env python3
"""Deterministic repository lint and policy checks for post-quantum-reserve/core (stdlib only)."""

from __future__ import annotations

from dataclasses import dataclass
import importlib.util
import json
import os
from pathlib import Path
import re
import sys


CODE_ROOT = Path(__file__).resolve().parent.parent

ALLOWED_SKILL_FRONTMATTER_KEYS = {
    "name",
    "description",
    "license",
    "compatibility",
    "metadata",
    "allowed-tools",
}
SKILL_NAME_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")
RUST_CONSENSUS_SRC_DIRS = ("crates/core-types/src", "crates/node/src")

LESSON_ID_RE = re.compile(r"^L(\d{3,}|-\d{6}-[0-9a-z]{4})$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
VALID_COVERAGES = ("every", "component", "one", "judgment")
MAX_REPLAY_BYTES = 50 * 1024

RULE_LESSONS = {
    "L001": "L001",
    "L002": "L002",
    "L003": "L003",
    "L005": "L005",
    "L006": "L006",
    "L007": "L007",
    "L010": "L010",
    "L011": "L011",
}

L001_RE = re.compile(r"\bdebug_assert(?:_eq|_ne)?\s*!")
L002_RE = re.compile(r"\.unwrap\s*\(|\.expect\s*\(|\b(?:panic|todo|unimplemented)\s*!")
L003_RE = re.compile(r"\b(?:f32|f64)\b")

L005_PATTERNS = [
    ("sorry", re.compile(r"\bsorry\b")),
    ("sorryAx", re.compile(r"\bsorryAx\b")),
    ("admit", re.compile(r"\badmit\b")),
    ("custom axiom", re.compile(r"^\s*(?:(?:private|protected)\s+)*axiom\b", re.MULTILINE)),
    (
        "unsafe declaration",
        re.compile(r"^\s*(?:(?:private|protected|partial|noncomputable)\s+)*unsafe\b", re.MULTILINE),
    ),
    ("implemented_by", re.compile(r"\bimplemented_by\b")),
    ("@[extern]", re.compile(r"@\[[^\]]*\bextern\b")),
]

MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")


@dataclass(frozen=True)
class LintFinding:
    rule: str
    path: str
    line: int
    message: str

    def format(self) -> str:
        loc = f"{self.path}:{self.line}" if self.line > 0 else self.path
        return f"[{self.rule}] {loc} — {self.message}"


def _line_number_at(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _append_blank_preserving_newlines(out: list[str], segment: str) -> None:
    for ch in segment:
        out.append("\n" if ch == "\n" else " ")


def _strip_rust_comments_and_literals(text: str) -> str:
    """Strip Rust comments, string literals, raw strings, and char literals while preserving newlines."""
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        ch = text[i]

        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            if j == -1:
                j = n
            _append_blank_preserving_newlines(out, text[i:j])
            i = j
            continue

        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if text[j] == "/" and j + 1 < n and text[j + 1] == "*":
                    depth += 1
                    j += 2
                elif text[j] == "*" and j + 1 < n and text[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            _append_blank_preserving_newlines(out, text[i:j])
            i = j
            continue

        raw_prefix = ""
        for p in ("br", "cr", "r"):
            if text.startswith(p, i) and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
                k = i + len(p)
                hashes = 0
                while k < n and text[k] == "#":
                    hashes += 1
                    k += 1
                if k < n and text[k] == '"':
                    raw_prefix = p
                    close_seq = '"' + ("#" * hashes)
                    end = text.find(close_seq, k + 1)
                    j = n if end == -1 else end + len(close_seq)
                    _append_blank_preserving_newlines(out, text[i:j])
                    i = j
                    break
        if raw_prefix:
            continue

        if ch in ("b", "c") and i + 1 < n and text[i + 1] == '"' and (
            i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")
        ):
            j = i + 2
            while j < n:
                if text[j] == "\\":
                    j += 2
                elif text[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            _append_blank_preserving_newlines(out, text[i:j])
            i = j
            continue

        if ch == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                elif text[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            _append_blank_preserving_newlines(out, text[i:j])
            i = j
            continue

        if ch == "b" and i + 1 < n and text[i + 1] == "'" and (
            i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")
        ):
            char_end = _match_rust_char_literal(text, i + 1)
            if char_end != -1:
                _append_blank_preserving_newlines(out, text[i:char_end])
                i = char_end
                continue

        if ch == "'":
            char_end = _match_rust_char_literal(text, i)
            if char_end != -1:
                _append_blank_preserving_newlines(out, text[i:char_end])
                i = char_end
                continue

        out.append(ch)
        i += 1
    return "".join(out)


def _match_rust_char_literal(text: str, quote_idx: int) -> int:
    """Return end index after closing quote if quote_idx starts a Rust char literal, else -1."""
    n = len(text)
    if quote_idx + 2 >= n or text[quote_idx] != "'":
        return -1
    nxt = text[quote_idx + 1]
    if nxt in ("\n", "'"):
        return -1
    if nxt == "\\":
        j = quote_idx + 2
        if j >= n or text[j] == "\n":
            return -1
        if text[j] == "x":
            if j + 3 < n and all(c in "0123456789abcdefABCDEF" for c in text[j + 1 : j + 3]) and text[j + 3] == "'":
                return j + 4
            return -1
        if text[j] == "u" and j + 1 < n and text[j + 1] == "{":
            close = text.find("}", j + 2)
            if close != -1 and close + 1 < n and text[close + 1] == "'" and "\n" not in text[j + 2 : close]:
                return close + 2
            return -1
        if j + 1 < n and text[j + 1] == "'":
            return j + 2
        return -1
    if text[quote_idx + 2] == "'":
        return quote_idx + 3
    return -1


def _split_top_level_args(expr: str) -> list[str]:
    args: list[str] = []
    depth = 0
    cur: list[str] = []
    for ch in expr:
        if ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        args.append(tail)
    return args


def _is_cfg_test_attr(attr_body: str) -> bool:
    """Return True iff an outer attribute body (inside #[...]) gates strictly on test."""
    m = re.match(r"^\s*cfg\s*\((.*)\)\s*$", attr_body, re.DOTALL)
    if not m:
        return False
    inner = m.group(1).strip()
    if inner == "test":
        return True
    m_all = re.match(r"^all\s*\((.*)\)\s*$", inner, re.DOTALL)
    if m_all:
        return any(arg == "test" for arg in _split_top_level_args(m_all.group(1)))
    return False


def _scan_bracketed_attr(text: str, hash_idx: int) -> int:
    """Assuming text[hash_idx:hash_idx+2] == '#[', return index just past matching ']'."""
    n = len(text)
    depth = 0
    j = hash_idx + 1
    while j < n:
        if text[j] == "[":
            depth += 1
        elif text[j] == "]":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return n


def extract_rust_prod_code(text: str) -> str:
    """Return Rust source with comments, literals, and #[cfg(test)]-gated items blanked (newlines kept)."""
    clean = _strip_rust_comments_and_literals(text)
    n = len(clean)
    out = list(clean)
    i = 0
    while i < n:
        if clean[i] == "#" and i + 1 < n and clean[i + 1] == "[":
            attr_end = _scan_bracketed_attr(clean, i)
            attr_body = clean[i + 2 : attr_end - 1]
            if _is_cfg_test_attr(attr_body):
                j = attr_end
                while j < n:
                    if clean[j].isspace():
                        j += 1
                    elif clean[j] == "#" and j + 1 < n and clean[j + 1] == "[":
                        j = _scan_bracketed_attr(clean, j)
                    else:
                        break
                brace_depth = 0
                paren_depth = 0
                bracket_depth = 0
                saw_brace = False
                while j < n:
                    ch = clean[j]
                    if ch == "(":
                        paren_depth += 1
                    elif ch == ")":
                        paren_depth = max(0, paren_depth - 1)
                    elif ch == "[":
                        bracket_depth += 1
                    elif ch == "]":
                        bracket_depth = max(0, bracket_depth - 1)
                    elif ch == "{":
                        brace_depth += 1
                        saw_brace = True
                    elif ch == "}":
                        if brace_depth > 0:
                            brace_depth -= 1
                            if saw_brace and brace_depth == 0:
                                j += 1
                                break
                    elif ch == ";" and brace_depth == 0 and paren_depth == 0 and bracket_depth == 0:
                        j += 1
                        break
                    j += 1
                for k in range(i, j):
                    if out[k] != "\n":
                        out[k] = " "
                i = j
                continue
            i = attr_end
            continue
        i += 1
    return "".join(out)


def _strip_lean_comments_and_strings(text: str) -> str:
    """Strip Lean line comments (--), nested block comments (/- ... -/), and string literals."""
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        ch = text[i]
        if ch == "-" and i + 1 < n and text[i + 1] == "-":
            j = text.find("\n", i)
            if j == -1:
                j = n
            _append_blank_preserving_newlines(out, text[i:j])
            i = j
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "-":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if text[j] == "/" and j + 1 < n and text[j + 1] == "-":
                    depth += 1
                    j += 2
                elif text[j] == "-" and j + 1 < n and text[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            _append_blank_preserving_newlines(out, text[i:j])
            i = j
            continue
        if ch == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                elif text[j] == '"':
                    j += 1
                    break
                else:
                    j += 1
            _append_blank_preserving_newlines(out, text[i:j])
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_markdown_code(text: str) -> str:
    """Blank out fenced code blocks and inline code spans while preserving newlines."""
    lines = text.splitlines(keepends=True)
    out_lines: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in lines:
        stripped = line.lstrip()
        m_fence = re.match(r"^(`{3,}|~{3,})(.*)$", stripped)
        if not in_fence and m_fence:
            in_fence = True
            fence_char = m_fence.group(1)[0]
            fence_len = len(m_fence.group(1))
            out_lines.append("\n" if line.endswith("\n") else "")
            continue
        if in_fence:
            if stripped.startswith(fence_char * fence_len) and stripped.strip(fence_char + " \t\r\n") == "":
                in_fence = False
            out_lines.append("\n" if line.endswith("\n") else "")
            continue
        out_lines.append(re.sub(r"`[^`\n]+`", " ", line))
    return "".join(out_lines)


def _validate_markdown_links(root: Path, md_path: Path, rule: str) -> list[LintFinding]:
    findings: list[LintFinding] = []
    rel_md = md_path.relative_to(root).as_posix()
    text = md_path.read_text(encoding="utf-8")
    stripped = _strip_markdown_code(text)
    root_resolved = root.resolve()

    for m in MD_LINK_RE.finditer(stripped):
        raw_target = m.group(1).strip()
        if not raw_target:
            continue
        if raw_target.startswith("<") and raw_target.endswith(">"):
            raw_target = raw_target[1:-1].strip()
        target_part = raw_target.split()[0]
        if target_part.startswith(("http://", "https://", "mailto:", "#")):
            continue
        path_only = target_part.split("#", 1)[0].split("?", 1)[0]
        if not path_only:
            continue
        line_no = _line_number_at(stripped, m.start())
        resolved = (md_path.parent / path_only).resolve()
        if not resolved.is_relative_to(root_resolved):
            findings.append(
                LintFinding(
                    rule,
                    rel_md,
                    line_no,
                    f"Relative link '{target_part}' escapes repository root.",
                )
            )
        elif not resolved.exists():
            findings.append(
                LintFinding(
                    rule,
                    rel_md,
                    line_no,
                    f"Broken relative link '{target_part}' (resolved path does not exist).",
                )
            )
    return findings


def _unquote_yaml_scalar(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        inner = val[1:-1]
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    return val


def parse_skill_frontmatter(text: str) -> tuple[dict[str, object] | None, str | None]:
    """Parse minimal YAML frontmatter from SKILL.md using stdlib Python."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return None, "SKILL.md must start with YAML frontmatter '---' on line 1."
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return None, "SKILL.md frontmatter is missing closing '---'."

    fm_lines = lines[1:end_idx]
    data: dict[str, object] = {}
    i = 0
    while i < len(fm_lines):
        raw = fm_lines[i]
        if not raw.strip() or raw.lstrip().startswith("#"):
            i += 1
            continue
        if raw[0].isspace():
            return None, f"Unexpected indentation in frontmatter line {i + 2}: {raw!r}"
        if ":" not in raw:
            return None, f"Invalid frontmatter line {i + 2} (expected 'key: value'): {raw!r}"
        key, rest = raw.split(":", 1)
        key = key.strip()
        val_raw = rest.strip()

        if val_raw in (">", ">-", "|", "|-"):
            fold = val_raw.startswith(">")
            block: list[str] = []
            i += 1
            while i < len(fm_lines) and (not fm_lines[i].strip() or fm_lines[i][0].isspace()):
                if fm_lines[i].strip():
                    block.append(fm_lines[i].strip() if fold else fm_lines[i].lstrip())
                elif not fold:
                    block.append("")
                i += 1
            data[key] = (" ".join(block) if fold else "\n".join(block)).strip()
            continue

        if val_raw == "":
            nested: dict[str, str] = {}
            i += 1
            while i < len(fm_lines):
                sub = fm_lines[i]
                if not sub.strip() or sub.lstrip().startswith("#"):
                    i += 1
                    continue
                if not sub[0].isspace():
                    break
                if ":" not in sub:
                    return None, f"Invalid nested frontmatter line {i + 2}: {sub!r}"
                sk, sv = sub.strip().split(":", 1)
                nested[sk.strip()] = _unquote_yaml_scalar(sv)
                i += 1
            data[key] = nested
            continue

        data[key] = _unquote_yaml_scalar(val_raw)
        i += 1
    return data, None


def run_rule_on_text(rule_id: str, virtual_path: str, text: str) -> list[LintFinding]:
    """Run a single text-based lint rule against an in-memory file (used by replay tests and walkers)."""
    findings: list[LintFinding] = []
    if rule_id in ("L001", "L002", "L003"):
        prod = extract_rust_prod_code(text)
        if rule_id == "L001":
            for m in L001_RE.finditer(prod):
                findings.append(
                    LintFinding(
                        "L001",
                        virtual_path,
                        _line_number_at(prod, m.start()),
                        "debug_assert! is forbidden in consensus production code; use runtime checks returning Result or explicit error.",
                    )
                )
        elif rule_id == "L002":
            for m in L002_RE.finditer(prod):
                findings.append(
                    LintFinding(
                        "L002",
                        virtual_path,
                        _line_number_at(prod, m.start()),
                        "Panicking call (.unwrap()/.expect()/panic!/todo!/unimplemented!) forbidden in consensus production code; return Result<_, ProtocolError>.",
                    )
                )
        elif rule_id == "L003":
            for m in L003_RE.finditer(prod):
                findings.append(
                    LintFinding(
                        "L003",
                        virtual_path,
                        _line_number_at(prod, m.start()),
                        "Floating-point type (f32/f64) forbidden in consensus production code; use checked integer/fixed-point arithmetic.",
                    )
                )
    elif rule_id == "L005":
        stripped = _strip_lean_comments_and_strings(text)
        for label, pat in L005_PATTERNS:
            for m in pat.finditer(stripped):
                findings.append(
                    LintFinding(
                        "L005",
                        virtual_path,
                        _line_number_at(stripped, m.start()),
                        f"Forbidden Lean construct '{label}' in verified Lean package; prove with standard axioms {{propext, Classical.choice, Quot.sound}}.",
                    )
                )
    else:
        raise ValueError(f"Rule '{rule_id}' does not support single-file text evaluation.")
    return findings


def check_rust_consensus_rules(files_root: Path) -> list[LintFinding]:
    findings: list[LintFinding] = []
    for rel_dir in RUST_CONSENSUS_SRC_DIRS:
        base = files_root / rel_dir
        if not base.is_dir():
            continue
        for rs_path in sorted(base.rglob("*.rs")):
            rel = rs_path.relative_to(files_root).as_posix()
            raw = rs_path.read_text(encoding="utf-8")
            findings.extend(run_rule_on_text("L001", rel, raw))
            findings.extend(run_rule_on_text("L002", rel, raw))
            findings.extend(run_rule_on_text("L003", rel, raw))
    return findings


def check_lean_rules(files_root: Path) -> list[LintFinding]:
    findings: list[LintFinding] = []
    lean_root = files_root / "lean"
    if not lean_root.is_dir():
        return findings

    exempt_dir = (lean_root / "open-challenges").resolve()
    for lean_file in sorted(lean_root.rglob("*.lean")):
        resolved = lean_file.resolve()
        if resolved.is_relative_to(exempt_dir):
            continue
        if ".lake" in lean_file.relative_to(lean_root).parts:
            continue
        rel = lean_file.relative_to(files_root).as_posix()
        findings.extend(run_rule_on_text("L005", rel, lean_file.read_text(encoding="utf-8")))

    lake_files = sorted(
        list(lean_root.glob("*/lakefile.lean")) + list(lean_root.glob("*/lakefile.toml"))
    )
    seen_pkgs: set[Path] = set()
    for lf in lake_files:
        pkg_dir = lf.parent
        if pkg_dir in seen_pkgs:
            continue
        seen_pkgs.add(pkg_dir)
        rel_pkg = pkg_dir.relative_to(files_root).as_posix()
        tc = pkg_dir / "lean-toolchain"
        if not tc.is_file() or not tc.read_text(encoding="utf-8").strip():
            findings.append(
                LintFinding(
                    "L007",
                    f"{rel_pkg}/lean-toolchain",
                    0,
                    "Every Lean package under lean/ must pin a non-empty lean-toolchain file.",
                )
            )
        if pkg_dir.name != "open-challenges":
            lake_text = lf.read_text(encoding="utf-8")
            has_axioms = re.search(
                r'^\s*lean_exe\s+(?:«axioms»|axioms)(?:\s|$)|^\s*name\s*=\s*"axioms"',
                lake_text,
                re.MULTILINE,
            )
            if not has_axioms:
                findings.append(
                    LintFinding(
                        "L007",
                        lf.relative_to(files_root).as_posix(),
                        0,
                        "Non-exempt Lean package must declare 'lean_exe axioms' for Gate G2 audit.",
                    )
                )
    return findings


def check_skills_and_bridge(files_root: Path) -> list[LintFinding]:
    findings: list[LintFinding] = []
    root_resolved = files_root.resolve()

    claude_md = files_root / "CLAUDE.md"
    if not claude_md.is_file():
        findings.append(
            LintFinding(
                "L006",
                "CLAUDE.md",
                0,
                "Missing CLAUDE.md bridge; create CLAUDE.md containing strictly '@AGENTS.md'.",
            )
        )
    elif claude_md.read_text(encoding="utf-8").strip() != "@AGENTS.md":
        findings.append(
            LintFinding(
                "L006",
                "CLAUDE.md",
                1,
                "CLAUDE.md must contain strictly '@AGENTS.md' to preserve a single source of truth.",
            )
        )

    skills_dir = files_root / ".agents" / "skills"
    if not skills_dir.is_dir():
        findings.append(
            LintFinding(
                "L006",
                ".agents/skills",
                0,
                "Missing canonical .agents/skills/ directory.",
            )
        )
        return findings

    discovered_names: list[str] = []
    for entry in sorted(skills_dir.iterdir()):
        if entry.name.startswith("."):
            continue
        if not entry.is_dir():
            findings.append(
                LintFinding(
                    "L006",
                    entry.relative_to(files_root).as_posix(),
                    0,
                    "Unexpected file directly in .agents/skills/; each skill must live in <name>/SKILL.md.",
                )
            )
            continue

        skill_md = entry / "SKILL.md"
        rel_skill = skill_md.relative_to(files_root).as_posix()
        if not skill_md.is_file():
            findings.append(
                LintFinding(
                    "L006",
                    entry.relative_to(files_root).as_posix(),
                    0,
                    "Skill folder is missing SKILL.md.",
                )
            )
            continue

        discovered_names.append(entry.name)
        text = skill_md.read_text(encoding="utf-8")
        lines = text.splitlines()
        if len(lines) > 200:
            findings.append(
                LintFinding(
                    "L006",
                    rel_skill,
                    len(lines),
                    f"SKILL.md has {len(lines)} lines (limit 200); keep instructions concise or move bulk to references/.",
                )
            )

        fm, err = parse_skill_frontmatter(text)
        if err is not None or fm is None:
            findings.append(LintFinding("L006", rel_skill, 1, err or "Invalid YAML frontmatter."))
        else:
            extra_keys = sorted(set(fm.keys()) - ALLOWED_SKILL_FRONTMATTER_KEYS)
            if extra_keys:
                findings.append(
                    LintFinding(
                        "L006",
                        rel_skill,
                        1,
                        f"Non-portable frontmatter keys {extra_keys}; use only agentskills.io keys {sorted(ALLOWED_SKILL_FRONTMATTER_KEYS)}.",
                    )
                )
            name_val = fm.get("name")
            if not isinstance(name_val, str) or not (1 <= len(name_val) <= 64) or not SKILL_NAME_RE.match(name_val):
                findings.append(
                    LintFinding(
                        "L006",
                        rel_skill,
                        1,
                        f"Invalid frontmatter 'name': {name_val!r} (must be 1-64 lowercase alphanumeric/hyphen chars).",
                    )
                )
            elif name_val != entry.name:
                findings.append(
                    LintFinding(
                        "L006",
                        rel_skill,
                        1,
                        f"Frontmatter 'name' ({name_val!r}) does not match folder name ({entry.name!r}).",
                    )
                )

            desc_val = fm.get("description")
            if not isinstance(desc_val, str) or not desc_val.strip():
                findings.append(
                    LintFinding("L006", rel_skill, 1, "Frontmatter 'description' must be a non-empty string.")
                )
            elif len(desc_val) > 500:
                findings.append(
                    LintFinding(
                        "L006",
                        rel_skill,
                        1,
                        f"Frontmatter 'description' length {len(desc_val)} exceeds 500 chars.",
                    )
                )

        findings.extend(_validate_markdown_links(files_root, skill_md, "L006"))

    if not discovered_names:
        findings.append(
            LintFinding("L006", ".agents/skills", 0, "No skills found under .agents/skills/<name>/SKILL.md.")
        )

    claude_skills_dir = files_root / ".claude" / "skills"
    if not claude_skills_dir.is_dir():
        findings.append(
            LintFinding(
                "L006",
                ".claude/skills",
                0,
                "Missing .claude/skills/ directory for Claude Code discovery symlinks.",
            )
        )
        return findings

    for name in discovered_names:
        mirror = claude_skills_dir / name
        rel_mirror = mirror.relative_to(files_root).as_posix()
        expected_target = f"../../.agents/skills/{name}"
        if not mirror.is_symlink():
            findings.append(
                LintFinding(
                    "L006",
                    rel_mirror,
                    0,
                    f"Missing symlink for '{name}'; create symlink {rel_mirror} -> {expected_target}.",
                )
            )
            continue
        actual_target = os.readlink(mirror)
        if actual_target != expected_target:
            findings.append(
                LintFinding(
                    "L006",
                    rel_mirror,
                    0,
                    f"Symlink target '{actual_target}' != expected '{expected_target}'.",
                )
            )
        resolved = mirror.resolve()
        if not resolved.is_relative_to(root_resolved) or not (mirror / "SKILL.md").is_file():
            findings.append(
                LintFinding(
                    "L006",
                    rel_mirror,
                    0,
                    "Symlink target is broken or escapes repository root.",
                )
            )

    for entry in sorted(claude_skills_dir.iterdir()):
        if entry.name.startswith("."):
            continue
        if entry.name not in discovered_names:
            findings.append(
                LintFinding(
                    "L006",
                    entry.relative_to(files_root).as_posix(),
                    0,
                    "Orphan entry in .claude/skills/ with no matching folder in .agents/skills/.",
                )
            )

    return findings


def _load_trusted_leaderboard_module(code_root: Path):
    """Load generate_leaderboard.py strictly from CODE_ROOT (never from untrusted FILES_ROOT)."""
    gen_path = code_root / "scripts" / "generate_leaderboard.py"
    spec = importlib.util.spec_from_file_location("_trusted_generate_leaderboard", gen_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load trusted module from {gen_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check_leaderboard_parity(
    files_root: Path,
    code_root: Path = CODE_ROOT,
    skip_leaderboard: bool = False,
) -> list[LintFinding]:
    if skip_leaderboard:
        return []
    ledger_path = files_root / "LEDGER.json"
    if not ledger_path.is_file():
        return []
    gen_path = code_root / "scripts" / "generate_leaderboard.py"
    if not gen_path.is_file():
        return []

    mod = _load_trusted_leaderboard_module(code_root)
    try:
        ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return [LintFinding("L010", "LEDGER.json", 0, f"Invalid LEDGER.json: {exc}")]

    errors = mod.verify_ledger_integrity(ledger)
    if errors:
        return [LintFinding("L010", "LEDGER.json", 0, f"LEDGER.json integrity error: {err}") for err in errors]

    rendered_bytes = mod.render_leaderboard(ledger).encode("utf-8")
    out_path = files_root / "LEADERBOARD.md"
    if not out_path.is_file() or out_path.read_bytes() != rendered_bytes:
        return [
            LintFinding(
                "L010",
                "LEADERBOARD.md",
                0,
                "LEADERBOARD.md is out of date. Run: python3 scripts/generate_leaderboard.py",
            )
        ]
    return []


def load_lessons(root: Path) -> tuple[dict[str, dict], list[LintFinding]]:
    """Load per-file lesson JSON entries under root/lessons/entries/."""
    entries_dir = root / "lessons" / "entries"
    findings: list[LintFinding] = []
    entries: dict[str, dict] = {}
    if not entries_dir.is_dir():
        return entries, findings

    for entry_file in sorted(entries_dir.glob("*.json")):
        rel = entry_file.relative_to(root).as_posix()
        try:
            data = json.loads(entry_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            findings.append(LintFinding("L011", rel, 0, f"Invalid JSON in lesson entry: {exc}"))
            continue
        if not isinstance(data, dict):
            findings.append(LintFinding("L011", rel, 0, "Lesson entry JSON must be an object."))
            continue
        lid = data.get("id")
        if not isinstance(lid, str) or not LESSON_ID_RE.match(lid):
            findings.append(
                LintFinding(
                    "L011",
                    rel,
                    0,
                    f"Lesson 'id' {lid!r} must match ^L(\\d{{3,}}|-\\d{{6}}-[0-9a-z]{{4}})$.",
                )
            )
            continue
        if entry_file.stem != lid:
            findings.append(
                LintFinding(
                    "L011",
                    rel,
                    0,
                    f"Lesson filename '{entry_file.name}' must match id '{lid}.json'.",
                )
            )
            continue
        if lid in entries:
            findings.append(LintFinding("L011", rel, 0, f"Duplicate lesson id '{lid}'."))
            continue
        entries[lid] = data
    return entries, findings


def check_lessons_register(files_root: Path, code_root: Path = CODE_ROOT) -> list[LintFinding]:
    findings: list[LintFinding] = []
    root_resolved = files_root.resolve()

    lessons_path = files_root / "LESSONS.md"
    if not lessons_path.is_file():
        findings.append(LintFinding("L011", "LESSONS.md", 0, "Missing LESSONS.md guide."))
    else:
        lines = lessons_path.read_text(encoding="utf-8").splitlines()
        if not lines or not lines[0].startswith("# "):
            findings.append(
                LintFinding("L011", "LESSONS.md", 1, "LESSONS.md must begin with a top-level H1 '# ' heading.")
            )
        findings.extend(_validate_markdown_links(files_root, lessons_path, "L011"))

    entries_dir = files_root / "lessons" / "entries"
    if not entries_dir.is_dir():
        findings.append(LintFinding("L011", "lessons/entries", 0, "Missing lessons/entries/ directory."))
        return findings

    for stray in sorted(entries_dir.iterdir()):
        if not stray.name.endswith(".json"):
            findings.append(
                LintFinding(
                    "L011",
                    stray.relative_to(files_root).as_posix(),
                    0,
                    "Unexpected non-JSON file in lessons/entries/; store only <id>.json entries.",
                )
            )

    entries, load_findings = load_lessons(files_root)
    findings.extend(load_findings)
    if not entries and not load_findings:
        findings.append(LintFinding("L011", "lessons/entries", 0, "lessons/entries/ must contain at least one lesson."))

    for lid, data in sorted(entries.items()):
        rel = f"lessons/entries/{lid}.json"
        date_val = data.get("date")
        if not isinstance(date_val, str) or not DATE_RE.match(date_val):
            findings.append(LintFinding("L011", rel, 0, f"Field 'date' ({date_val!r}) must match YYYY-MM-DD."))

        for field in ("origin", "mistake", "rule"):
            val = data.get(field)
            if not isinstance(val, str) or not val.strip():
                findings.append(LintFinding("L011", rel, 0, f"Required string field '{field}' is missing or empty."))

        cov = data.get("coverage")
        if cov not in VALID_COVERAGES:
            findings.append(
                LintFinding(
                    "L011",
                    rel,
                    0,
                    f"Field 'coverage' ({cov!r}) must be one of {list(VALID_COVERAGES)}.",
                )
            )
        if cov == "one":
            gap = data.get("gap")
            if not isinstance(gap, str) or not gap.strip():
                findings.append(
                    LintFinding(
                        "L011",
                        rel,
                        0,
                        "Lessons with coverage='one' must declare a non-empty 'gap' explaining the missing repo-wide check.",
                    )
                )
        elif "gap" in data and data["gap"] is not None:
            findings.append(
                LintFinding(
                    "L011",
                    rel,
                    0,
                    f"Remove stale 'gap' field when coverage='{cov}' (only allowed for coverage='one').",
                )
            )

        retired = data.get("retired")
        is_retired = retired is not None
        if is_retired:
            if not isinstance(retired, dict):
                findings.append(LintFinding("L011", rel, 0, "Field 'retired' must be an object {date, reason, pr}."))
            else:
                r_date = retired.get("date")
                r_reason = retired.get("reason")
                r_pr = retired.get("pr")
                if not isinstance(r_date, str) or not DATE_RE.match(r_date):
                    findings.append(LintFinding("L011", rel, 0, "retired.date must match YYYY-MM-DD."))
                if not isinstance(r_reason, str) or not r_reason.strip():
                    findings.append(LintFinding("L011", rel, 0, "retired.reason must be a non-empty string."))
                if isinstance(r_pr, bool) or not isinstance(r_pr, int) or r_pr <= 0:
                    findings.append(LintFinding("L011", rel, 0, "retired.pr must be a positive integer."))

        checks = data.get("checks")
        if not is_retired:
            if not isinstance(checks, list) or not checks or not all(isinstance(c, str) and c.strip() for c in checks):
                findings.append(
                    LintFinding("L011", rel, 0, "Active lesson must define a non-empty list of 'checks'.")
                )
            else:
                has_executable = False
                for chk in checks:
                    if chk in RULE_LESSONS:
                        has_executable = True
                        continue
                    resolved = (files_root / chk).resolve()
                    if not resolved.is_relative_to(root_resolved) or not resolved.exists():
                        findings.append(
                            LintFinding(
                                "L011",
                                rel,
                                0,
                                f"Check '{chk}' is neither a declared lint rule nor an existing path under repo root.",
                            )
                        )
                        continue
                    if not chk.endswith(".md"):
                        has_executable = True
                if cov in VALID_COVERAGES and cov != "judgment" and not has_executable:
                    findings.append(
                        LintFinding(
                            "L011",
                            rel,
                            0,
                            "Text in a doc is never a check: non-judgment lessons require at least one lint rule ID or non-.md check file.",
                        )
                    )

        replay = data.get("replay")
        if replay is not None:
            if not isinstance(replay, dict):
                findings.append(LintFinding("L011", rel, 0, "Field 'replay' must be an object."))
            else:
                r_rule = replay.get("rule")
                r_file = replay.get("file")
                r_vpath = replay.get("virtual_path")
                r_min = replay.get("min_findings", 1)
                if r_rule not in RULE_LESSONS:
                    findings.append(LintFinding("L011", rel, 0, f"replay.rule {r_rule!r} is not a declared rule."))
                if not isinstance(r_file, str) or not r_file.startswith("lessons/replay/"):
                    findings.append(LintFinding("L011", rel, 0, "replay.file must live under 'lessons/replay/'."))
                else:
                    replay_dir = (files_root / "lessons" / "replay").resolve()
                    resolved_replay = (files_root / r_file).resolve()
                    if not resolved_replay.is_relative_to(replay_dir) or not resolved_replay.is_file():
                        findings.append(
                            LintFinding("L011", rel, 0, f"replay.file '{r_file}' does not exist under lessons/replay/.")
                        )
                    elif resolved_replay.stat().st_size > MAX_REPLAY_BYTES:
                        findings.append(
                            LintFinding(
                                "L011",
                                rel,
                                0,
                                f"replay.file '{r_file}' exceeds 50 KiB cap ({resolved_replay.stat().st_size} bytes).",
                            )
                        )
                if not isinstance(r_vpath, str) or not r_vpath.strip():
                    findings.append(LintFinding("L011", rel, 0, "replay.virtual_path must be a non-empty string."))
                if isinstance(r_min, bool) or not isinstance(r_min, int) or r_min < 1:
                    findings.append(LintFinding("L011", rel, 0, "replay.min_findings must be an integer >= 1."))

    for rule_id, target_lid in sorted(RULE_LESSONS.items()):
        entry = entries.get(target_lid)
        if entry is None:
            findings.append(
                LintFinding(
                    "L011",
                    f"lessons/entries/{target_lid}.json",
                    0,
                    f"Declared lint rule '{rule_id}' cites missing lesson '{target_lid}'.",
                )
            )
            continue
        if entry.get("retired") is not None:
            findings.append(
                LintFinding(
                    "L011",
                    f"lessons/entries/{target_lid}.json",
                    0,
                    f"Active lint rule '{rule_id}' cannot cite retired lesson '{target_lid}'.",
                )
            )
            continue
        checks = entry.get("checks")
        if not isinstance(checks, list) or rule_id not in checks:
            findings.append(
                LintFinding(
                    "L011",
                    f"lessons/entries/{target_lid}.json",
                    0,
                    f"Lesson '{target_lid}' must include '{rule_id}' in its 'checks' list.",
                )
            )

    # lessons-kept: every lesson present in trusted CODE_ROOT must remain in FILES_ROOT (retirable, never deleted).
    base_entries_dir = code_root / "lessons" / "entries"
    if base_entries_dir.is_dir() and files_root.resolve() != code_root.resolve():
        base_entries, _ = load_lessons(code_root)
        for base_lid in sorted(base_entries.keys()):
            if base_lid not in entries:
                findings.append(
                    LintFinding(
                        "L011",
                        f"lessons/entries/{base_lid}.json",
                        0,
                        f"lessons-kept violation: base lesson '{base_lid}' was deleted; retire with 'retired' metadata instead.",
                    )
                )

    return findings


def coverage_summary(entries: dict[str, dict]) -> str:
    counts = {k: 0 for k in VALID_COVERAGES}
    retired = 0
    for data in entries.values():
        if data.get("retired") is not None:
            retired += 1
            continue
        cov = data.get("coverage")
        if cov in counts:
            counts[cov] += 1
    active = sum(counts.values())
    parts = ", ".join(f"{k}={counts[k]}" for k in VALID_COVERAGES)
    return f"lessons: {active} active ({parts}), {retired} retired; {len(RULE_LESSONS)} lint rules"


def run_lints(
    files_root: Path,
    skip_leaderboard: bool = False,
    code_root: Path = CODE_ROOT,
) -> list[LintFinding]:
    findings: list[LintFinding] = []
    findings.extend(check_rust_consensus_rules(files_root))
    findings.extend(check_lean_rules(files_root))
    findings.extend(check_skills_and_bridge(files_root))
    findings.extend(check_leaderboard_parity(files_root, code_root=code_root, skip_leaderboard=skip_leaderboard))
    findings.extend(check_lessons_register(files_root, code_root=code_root))
    return findings


def parse_args(argv: list[str] | None = None) -> tuple[Path, bool, bool, bool] | None:
    """Strictly parse CLI flags so typos or missing --files args never fall back to CODE_ROOT."""
    raw = list(sys.argv[1:] if argv is None else argv)
    files_root: Path | None = None
    skip_leaderboard = False
    verbose = False
    list_gaps = False

    i = 0
    while i < len(raw):
        arg = raw[i]
        if arg == "--files":
            if i + 1 >= len(raw):
                print("error: --files requires a directory path.", file=sys.stderr)
                return None
            val = raw[i + 1]
            if not val or val.startswith("-"):
                print(f"error: invalid --files path {val!r}.", file=sys.stderr)
                return None
            candidate = Path(val)
            if not candidate.is_dir():
                print(f"error: --files directory does not exist: {val}", file=sys.stderr)
                return None
            files_root = candidate.resolve()
            i += 2
        elif arg == "--skip-leaderboard":
            skip_leaderboard = True
            i += 1
        elif arg == "--verbose":
            verbose = True
            i += 1
        elif arg == "--list-gaps":
            list_gaps = True
            i += 1
        elif arg in ("-h", "--help"):
            print(
                "usage: repo_lint.py [--files <dir>] [--skip-leaderboard] [--verbose] [--list-gaps]"
            )
            return Path(), False, False, True  # sentinel handled below? Wait: keep clean separate exit.
        else:
            print(f"error: unknown argument {arg!r}.", file=sys.stderr)
            return None

    return (files_root if files_root is not None else CODE_ROOT), skip_leaderboard, verbose, list_gaps


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if any(a in ("-h", "--help") for a in raw):
        print(
            "usage: repo_lint.py [--files <dir>] [--skip-leaderboard] [--verbose] [--list-gaps]"
        )
        return 0

    parsed = parse_args(raw)
    if parsed is None:
        return 1
    files_root, skip_leaderboard, verbose, list_gaps = parsed

    if list_gaps:
        entries, load_findings = load_lessons(files_root)
        if load_findings:
            for f in load_findings:
                print(f.format(), file=sys.stderr)
            return 1
        gaps = [
            (lid, data.get("gap", ""))
            for lid, data in sorted(entries.items())
            if data.get("retired") is None and data.get("coverage") == "one"
        ]
        if not gaps:
            print("(no open coverage='one' gaps)")
        else:
            for lid, gap in gaps:
                print(f"{lid}: {gap}")
        return 0

    groups = [
        ("L001-L003 (Rust consensus bounds, panics & float ban)", check_rust_consensus_rules(files_root)),
        ("L005,L007 (Lean safety & Gate G2 package completeness)", check_lean_rules(files_root)),
        ("L006 (Skills portability, symlinks & CLAUDE.md bridge)", check_skills_and_bridge(files_root)),
        (
            "L010 (LEDGER.json & LEADERBOARD.md parity)",
            check_leaderboard_parity(files_root, code_root=CODE_ROOT, skip_leaderboard=skip_leaderboard),
        ),
        ("L011 (LESSONS.md, entries schema & lessons-kept)", check_lessons_register(files_root, code_root=CODE_ROOT)),
    ]

    all_findings: list[LintFinding] = []
    for label, group_findings in groups:
        all_findings.extend(group_findings)
        if verbose and not group_findings:
            print(f"PASS: {label}")

    if all_findings:
        for f in all_findings:
            print(f.format(), file=sys.stderr)
        print(f"repo_lint: FAILED with {len(all_findings)} finding(s).", file=sys.stderr)
        return 1

    entries, _ = load_lessons(files_root)
    print(coverage_summary(entries))
    print("repo_lint: ALL CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
