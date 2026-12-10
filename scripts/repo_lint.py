#!/usr/bin/env python3
"""Deterministic repository lint and policy checks for post-quantum-reserve/core (stdlib only)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import re
import subprocess
import sys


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

        # Line comment: // ...
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            if j == -1:
                j = n
            _append_blank_preserving_newlines(out, text[i:j])
            i = j
            continue

        # Block comment (supports Rust nesting): /* ... */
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

        # Raw strings: r"...", r#"..."#, br"...", cr#"..."#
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

        # Normal / byte / C string literal: "...", b"...", c"..."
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

        # Byte char literal b'...' or char literal '...' (must NOT match lifetimes like 'a or 'static)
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
                # Skip whitespace and stacked subsequent outer attributes #[...]
                while j < n:
                    if clean[j].isspace():
                        j += 1
                    elif clean[j] == "#" and j + 1 < n and clean[j + 1] == "[":
                        j = _scan_bracketed_attr(clean, j)
                    else:
                        break
                # Consume the single Rust item terminated by balanced {...} or top-level ';'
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
        # Remove inline `...` code spans on non-fenced lines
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
        # Strip optional markdown link title: path "title"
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


def check_rust_consensus_rules(root: Path) -> list[LintFinding]:
    findings: list[LintFinding] = []
    for rel_dir in RUST_CONSENSUS_SRC_DIRS:
        base = root / rel_dir
        if not base.is_dir():
            continue
        for rs_path in sorted(base.rglob("*.rs")):
            rel = rs_path.relative_to(root).as_posix()
            raw = rs_path.read_text(encoding="utf-8")
            prod = extract_rust_prod_code(raw)

            for m in L001_RE.finditer(prod):
                findings.append(
                    LintFinding(
                        "L001",
                        rel,
                        _line_number_at(prod, m.start()),
                        "debug_assert! is forbidden in consensus production code; use runtime checks returning Result or explicit error.",
                    )
                )
            for m in L002_RE.finditer(prod):
                findings.append(
                    LintFinding(
                        "L002",
                        rel,
                        _line_number_at(prod, m.start()),
                        "Panicking call (.unwrap()/.expect()/panic!/todo!/unimplemented!) forbidden in consensus production code; return Result<_, ProtocolError>.",
                    )
                )
            for m in L003_RE.finditer(prod):
                findings.append(
                    LintFinding(
                        "L003",
                        rel,
                        _line_number_at(prod, m.start()),
                        "Floating-point type (f32/f64) forbidden in consensus production code; use checked integer/fixed-point arithmetic.",
                    )
                )
    return findings


def check_lean_rules(root: Path) -> list[LintFinding]:
    findings: list[LintFinding] = []
    lean_root = root / "lean"
    if not lean_root.is_dir():
        return findings

    exempt_dir = (lean_root / "open-challenges").resolve()
    for lean_file in sorted(lean_root.rglob("*.lean")):
        resolved = lean_file.resolve()
        if resolved.is_relative_to(exempt_dir):
            continue
        # Ignore Lake build artifacts if any exist under .lake
        if ".lake" in lean_file.relative_to(lean_root).parts:
            continue
        rel = lean_file.relative_to(root).as_posix()
        stripped = _strip_lean_comments_and_strings(lean_file.read_text(encoding="utf-8"))
        for label, pat in L005_PATTERNS:
            for m in pat.finditer(stripped):
                findings.append(
                    LintFinding(
                        "L005",
                        rel,
                        _line_number_at(stripped, m.start()),
                        f"Forbidden Lean construct '{label}' in verified Lean package; prove with standard axioms {{propext, Classical.choice, Quot.sound}}.",
                    )
                )

    # L007: Every direct child Lean package under lean/<pkg>/ must pin lean-toolchain and expose axioms exe (unless open-challenges).
    lake_files = sorted(
        list(lean_root.glob("*/lakefile.lean")) + list(lean_root.glob("*/lakefile.toml"))
    )
    seen_pkgs: set[Path] = set()
    for lf in lake_files:
        pkg_dir = lf.parent
        if pkg_dir in seen_pkgs:
            continue
        seen_pkgs.add(pkg_dir)
        rel_pkg = pkg_dir.relative_to(root).as_posix()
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
                        lf.relative_to(root).as_posix(),
                        0,
                        "Non-exempt Lean package must declare 'lean_exe axioms' for Gate G2 audit.",
                    )
                )
    return findings


def check_skills_and_bridge(root: Path) -> list[LintFinding]:
    findings: list[LintFinding] = []
    root_resolved = root.resolve()

    claude_md = root / "CLAUDE.md"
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

    skills_dir = root / ".agents" / "skills"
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
                    entry.relative_to(root).as_posix(),
                    0,
                    "Unexpected file directly in .agents/skills/; each skill must live in <name>/SKILL.md.",
                )
            )
            continue

        skill_md = entry / "SKILL.md"
        rel_skill = skill_md.relative_to(root).as_posix()
        if not skill_md.is_file():
            findings.append(
                LintFinding(
                    "L006",
                    entry.relative_to(root).as_posix(),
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

        findings.extend(_validate_markdown_links(root, skill_md, "L006"))

    if not discovered_names:
        findings.append(
            LintFinding("L006", ".agents/skills", 0, "No skills found under .agents/skills/<name>/SKILL.md.")
        )

    claude_skills_dir = root / ".claude" / "skills"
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
        rel_mirror = mirror.relative_to(root).as_posix()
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
                    entry.relative_to(root).as_posix(),
                    0,
                    "Orphan entry in .claude/skills/ with no matching folder in .agents/skills/.",
                )
            )

    return findings


def check_leaderboard_parity(root: Path, skip_leaderboard: bool) -> list[LintFinding]:
    if skip_leaderboard:
        return []
    gen = root / "scripts" / "generate_leaderboard.py"
    ledger = root / "LEDGER.json"
    if not gen.is_file() or not ledger.is_file():
        return []
    proc = subprocess.run(
        [sys.executable, str(gen), "--check"],
        cwd=root,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().replace("\n", " | ")
        return [
            LintFinding(
                "L010",
                "LEDGER.json",
                0,
                f"generate_leaderboard.py --check failed: {detail}",
            )
        ]
    return []


def check_lessons_registry(root: Path) -> list[LintFinding]:
    findings: list[LintFinding] = []
    lessons_path = root / "LESSONS.md"
    if not lessons_path.is_file():
        return [LintFinding("L011", "LESSONS.md", 0, "Missing LESSONS.md enforcement registry.")]

    text = lessons_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    if not lines or not lines[0].startswith("# "):
        findings.append(
            LintFinding("L011", "LESSONS.md", 1, "LESSONS.md must begin with a top-level H1 '# ' heading.")
        )

    lesson_rows = 0
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if re.match(r"^\|\s*`?L-\d+`?\s*\|", stripped):
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if len(cells) != 5 or any(not c for c in cells):
                findings.append(
                    LintFinding(
                        "L011",
                        "LESSONS.md",
                        idx,
                        "Lesson row must have 5 non-empty columns: ID | Origin | Failure Mode | Enforcement Layer | Enforcing Artifact.",
                    )
                )
            else:
                lesson_rows += 1

    if lesson_rows == 0:
        findings.append(
            LintFinding("L011", "LESSONS.md", 0, "LESSONS.md must contain at least one registered 'L-NNN' row.")
        )

    findings.extend(_validate_markdown_links(root, lessons_path, "L011"))
    return findings


def run_lints(root: Path, skip_leaderboard: bool = False) -> list[LintFinding]:
    findings: list[LintFinding] = []
    findings.extend(check_rust_consensus_rules(root))
    findings.extend(check_lean_rules(root))
    findings.extend(check_skills_and_bridge(root))
    findings.extend(check_leaderboard_parity(root, skip_leaderboard=skip_leaderboard))
    findings.extend(check_lessons_registry(root))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory (defaults to parent of scripts/).",
    )
    parser.add_argument(
        "--skip-leaderboard",
        action="store_true",
        help="Skip running scripts/generate_leaderboard.py --check (for isolated fixture tests).",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="Print per-category PASS lines on success.",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()

    groups = [
        ("L001-L003 (Rust consensus bounds, panics & float ban)", check_rust_consensus_rules(root)),
        ("L005,L007 (Lean safety & Gate G2 package completeness)", check_lean_rules(root)),
        ("L006 (Skills portability, symlinks & CLAUDE.md bridge)", check_skills_and_bridge(root)),
        ("L010 (LEDGER.json & LEADERBOARD.md parity)", check_leaderboard_parity(root, args.skip_leaderboard)),
        ("L011 (LESSONS.md integrity & link validity)", check_lessons_registry(root)),
    ]

    all_findings: list[LintFinding] = []
    for label, group_findings in groups:
        all_findings.extend(group_findings)
        if args.verbose and not group_findings:
            print(f"PASS: {label}")

    if all_findings:
        for f in all_findings:
            print(f.format(), file=sys.stderr)
        print(f"repo_lint: FAILED with {len(all_findings)} finding(s).", file=sys.stderr)
        return 1

    print("repo_lint: ALL CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
