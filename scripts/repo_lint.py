#!/usr/bin/env python3
"""Deterministic repository lint and policy checks for continuon-org/core (stdlib only)."""

from __future__ import annotations

from dataclasses import dataclass
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import tomllib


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
RUST_CONSENSUS_CRATE_DIRS = ("crates/core-types", "crates/node")
RUST_CONSENSUS_SRC_DIRS = ("crates/core-types/src", "crates/node/src")

LEAN_TOOLCHAIN_PIN_RE = re.compile(r"^leanprover/lean4:v\d+\.\d+\.\d+$")
G2_AXIOMS_EXE_LINE_RE = re.compile(
    r'^[ \t\r\f\v]*lean_exe[ \t\r\f\v]+axioms(?:[ \t\r\f\v]|$)|^[ \t\r\f\v]*name[ \t\r\f\v]*=[ \t\r\f\v]*"axioms"'
)

LESSON_ID_RE = re.compile(r"^L(\d{3,}|-\d{6}-[0-9a-z]{4})$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
VALID_COVERAGES = ("every", "component", "one", "judgment")
MAX_REPLAY_BYTES = 50 * 1024

TEXT_REPLAY_RULES = frozenset({"L001", "L002", "L003", "L005"})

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
L002_RE = re.compile(
    r"\.\s*(?:unwrap|expect|unwrap_err|expect_err)\s*\("
    r"|::\s*(?:unwrap|expect|unwrap_err|expect_err)\b"
    r"|\b(?:panic_any|resume_unwind)\b"
    r"|\b(?:panic|todo|unimplemented|unreachable)\s*!"
)
L003_RE = re.compile(
    r"\b(?:f32|f64)\b"
    r"|(?<![\w.])\d[\d_]*(?:"
    r"\.\d[\d_]*(?:[eE][+-]?\d[\d_]*)?(?:_?f(?:32|64))?\b"
    r"|\.(?![.\w])"
    r"|[eE][+-]?\d[\d_]*(?:_?f(?:32|64))?\b"
    r"|_?f(?:32|64)\b"
    r")"
)

RUST_KEYWORDS = frozenset(
    {
        "as", "async", "await", "break", "const", "continue", "crate", "dyn",
        "else", "enum", "extern", "false", "fn", "for", "gen", "if", "impl",
        "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref",
        "return", "self", "Self", "static", "struct", "super", "trait", "true",
        "type", "unsafe", "use", "where", "while",
        "abstract", "become", "box", "do", "final", "macro", "override",
        "priv", "try", "typeof", "unsized", "virtual", "yield",
    }
)
RUST_RAW_IDENT_RE = re.compile(r"(?<![A-Za-z0-9_])r#([A-Za-z_][A-Za-z0-9_]*)")

RUST_NON_MACRO_KEYWORDS = frozenset(
    {
        "if",
        "while",
        "match",
        "return",
        "in",
        "else",
        "loop",
        "break",
        "yield",
        "let",
        "as",
        "ref",
        "mut",
        "move",
        "const",
        "where",
    }
)

SAFE_STD_PROD_MACROS = frozenset(
    {
        "assert", "assert_eq", "assert_ne",
        "vec", "format", "format_args", "write", "writeln",
        "print", "println", "eprint", "eprintln", "dbg",
        "concat", "stringify", "line", "column", "file", "module_path",
        "env", "option_env", "include_str", "include_bytes",
        "cfg", "compile_error", "matches",
        "panic", "todo", "unimplemented", "unreachable",
        "debug_assert", "debug_assert_eq", "debug_assert_ne",
    }
)

L005_PATTERNS = [
    ("sorry", re.compile(r"\bsorry\b")),
    ("sorryAx", re.compile(r"\bsorryAx\b")),
    ("admit", re.compile(r"\badmit\b")),
    ("custom axiom", re.compile(r"(?<![\w.'«`])\b(?:axiom|constants?)\b")),
    ("unsafe declaration", re.compile(r"(?<![\w.'«`])\bunsafe\b")),
    ("implemented_by", re.compile(r"\bimplemented_by\b")),
    ("native_decide", re.compile(r"\bnative_decide\b")),
    ("ofReduceBool/ofReduceNat", re.compile(r"\bofReduce(?:Bool|Nat)\b")),
    ("extern attribute", re.compile(r"(?:@|\battribute\s*)\[[^\]]*\bextern\b")),
    (
        "metaprogrammed declaration",
        re.compile(
            r"\b(?:axiomDecl|addDecl(?:Core|WithoutCancel)?|addAndCompile"
            r"|run_cmd|run_elab|run_meta|elabCommand\w*|runParserCategory)\b"
            r"|#\s*eval\b"
        ),
    ),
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
    return _normalize_rust_non_keyword_raw_idents("".join(out))


def _normalize_rust_non_keyword_raw_idents(clean: str) -> str:
    """Replace non-keyword `r#<ident>` with `  <ident>` (preserving offsets and line numbers)."""
    return RUST_RAW_IDENT_RE.sub(
        lambda m: m.group(0) if m.group(1) in RUST_KEYWORDS else ("  " + m.group(1)),
        clean,
    )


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


RUST_ITEM_KEYWORDS = frozenset(
    {
        "fn",
        "struct",
        "enum",
        "union",
        "trait",
        "impl",
        "mod",
        "type",
        "static",
        "const",
        "use",
        "extern",
        "async",
        "unsafe",
        "macro_rules",
    }
)


def _starts_rust_item(clean: str, idx: int) -> bool:
    """Return True if non-whitespace tokens at idx start a top-level/mod/impl Rust item."""
    n = len(clean)
    p = idx
    while p < n and clean[p].isspace():
        p += 1
    if p < n and clean[p:].startswith("pub") and (p + 3 == n or not (clean[p + 3].isalnum() or clean[p + 3] == "_")):
        p += 3
        while p < n and clean[p].isspace():
            p += 1
        if p < n and clean[p] == "(":
            depth = 0
            while p < n:
                if clean[p] == "(":
                    depth += 1
                elif clean[p] == ")":
                    depth -= 1
                    if depth == 0:
                        p += 1
                        break
                p += 1
            while p < n and clean[p].isspace():
                p += 1
    if p >= n or not (clean[p].isalpha() or clean[p] == "_"):
        return False
    end = p + 1
    while end < n and (clean[end].isalnum() or clean[end] == "_"):
        end += 1
    tok = clean[p:end]
    if tok == "default":
        p = end
        while p < n and clean[p].isspace():
            p += 1
        if p >= n or not (clean[p].isalpha() or clean[p] == "_"):
            return False
        end = p + 1
        while end < n and (clean[end].isalnum() or clean[end] == "_"):
            end += 1
        tok = clean[p:end]
    return tok in RUST_ITEM_KEYWORDS


def _inside_angle_generics(clean: str, attr_start: int) -> bool:
    """Return True if an attribute at attr_start sits inside an open `<...>` generic param list."""
    paren = 0
    bracket = 0
    brace = 0
    angle = 0
    k = attr_start - 1
    while k >= 0:
        ch = clean[k]
        if ch.isspace():
            k -= 1
            continue
        if ch == ")":
            paren += 1
        elif ch == "(":
            if paren > 0:
                paren -= 1
            else:
                return False
        elif ch == "]":
            bracket += 1
        elif ch == "[":
            if bracket > 0:
                bracket -= 1
            else:
                return False
        elif ch == "}":
            brace += 1
        elif ch == "{":
            if brace > 0:
                brace -= 1
            else:
                return False
        elif paren == 0 and bracket == 0 and brace == 0:
            if ch == ";":
                return False
            if ch == ">" and not (k > 0 and clean[k - 1] in "-="):
                angle += 1
            elif ch == "<":
                if angle > 0:
                    angle -= 1
                else:
                    return True
        k -= 1
    return False


def _has_top_level_fat_arrow_before_sep(clean: str, start: int) -> bool:
    """Return True iff a depth-0 `=>` appears from `start` before depth-0 `;`, `,`, or an unmatched closer."""
    n = len(clean)
    paren = bracket = brace = 0
    q = start
    while q < n:
        ch = clean[q]
        if ch == "(":
            paren += 1
        elif ch == ")":
            if paren > 0:
                paren -= 1
            else:
                return False
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            if bracket > 0:
                bracket -= 1
            else:
                return False
        elif ch == "{":
            brace += 1
        elif ch == "}":
            if brace > 0:
                brace -= 1
            else:
                return False
        elif paren == 0 and bracket == 0 and brace == 0:
            if clean[q : q + 2] == "=>":
                return True
            if ch in (";", ","):
                return False
        q += 1
    return False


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
                in_angle_list = _inside_angle_generics(clean, i)
                j = attr_end
                while j < n:
                    if clean[j].isspace():
                        j += 1
                    elif clean[j] == "#" and j + 1 < n and clean[j + 1] == "[":
                        j = _scan_bracketed_attr(clean, j)
                    else:
                        break
                is_item = False if in_angle_list else _starts_rust_item(clean, j)
                brace_depth = 0
                paren_depth = 0
                bracket_depth = 0
                angle_depth = 0
                saw_brace = False
                in_expr = False
                while j < n:
                    ch = clean[j]
                    if ch == "(":
                        paren_depth += 1
                    elif ch == ")":
                        if paren_depth > 0:
                            paren_depth -= 1
                        else:
                            break
                    elif ch == "[":
                        bracket_depth += 1
                    elif ch == "]":
                        if bracket_depth > 0:
                            bracket_depth -= 1
                        else:
                            break
                    elif ch == "{":
                        brace_depth += 1
                        saw_brace = True
                    elif ch == "}":
                        if brace_depth > 0:
                            brace_depth -= 1
                            if saw_brace and brace_depth == 0:
                                if not is_item and not in_expr:
                                    p = j + 1
                                    while p < n and clean[p].isspace():
                                        p += 1
                                    if (
                                        (
                                            clean[p : p + 2] == "=>"
                                            or (p < n and clean[p] == "|")
                                            or (
                                                clean[p : p + 2] == "if"
                                                and (p + 2 >= n or not (clean[p + 2].isalnum() or clean[p + 2] == "_"))
                                            )
                                        )
                                        and _has_top_level_fat_arrow_before_sep(clean, p)
                                    ):
                                        saw_brace = False
                                        j += 1
                                        continue
                                j += 1
                                break
                        else:
                            break
                    elif ch == ";" and brace_depth == 0 and paren_depth == 0 and bracket_depth == 0:
                        j += 1
                        break
                    elif not is_item and brace_depth == 0 and paren_depth == 0 and bracket_depth == 0:
                        if clean[j : j + 2] == "=>":
                            angle_depth = 0
                            in_expr = True
                            j += 2
                            continue
                        if clean[j : j + 2] == "->":
                            j += 2
                            continue
                        if (
                            ch == "="
                            and not (j > 0 and clean[j - 1] in "=!<>")
                            and not (j + 1 < n and clean[j + 1] in "=>")
                        ):
                            angle_depth = 0
                            if not in_angle_list:
                                in_expr = True
                        elif ch == "<" and (not in_expr or (j >= 2 and clean[j - 2 : j] == "::")):
                            angle_depth += 1
                        elif ch == ">":
                            if angle_depth > 0:
                                angle_depth -= 1
                            elif in_angle_list:
                                break
                        elif ch == "," and angle_depth == 0:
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


def _match_lean_char_literal(text: str, quote_idx: int) -> int:
    """Return end index after closing quote if quote_idx starts a Lean char literal, else -1."""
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
        if text[j] == "u":
            if j + 5 < n and all(c in "0123456789abcdefABCDEF" for c in text[j + 1 : j + 5]) and text[j + 5] == "'":
                return j + 6
            return -1
        if j + 1 < n and text[j + 1] == "'":
            return j + 2
        return -1
    if text[quote_idx + 2] == "'":
        return quote_idx + 3
    return -1


def _is_lean_interp_quote(text: str, quote_idx: int) -> bool:
    """Return True if `"` at quote_idx opens an explicit `<ident>!"` interpolated string (`s!"`, `m!"`, `f!"`)."""
    return (
        quote_idx >= 2
        and text[quote_idx - 1] == "!"
        and (text[quote_idx - 2].isalnum() or text[quote_idx - 2] in "_'")
    )


def _lex_lean_interp_string(
    text: str,
    quote_idx: int,
    n: int,
    out: list[str],
    ambiguous_lines: list[int] | None,
    alt_interp_spans: list[tuple[str, int]] | None,
    alt_depth: int,
    saw_divergent_inner: list[bool] | None = None,
) -> tuple[int, bool]:
    """Lex `text[quote_idx]` as an interpolated Lean string (`{...}` code preserved in `out`).

    Returns `(next_index, closed_cleanly)`. Fails closed (`closed_cleanly=False`) if any `{...}`
    interpolation or the string literal reaches EOF unclosed.
    """
    _append_blank_preserving_newlines(out, text[quote_idx : quote_idx + 1])
    j = quote_idx + 1
    while j < n:
        if text[j] == "\\":
            end_esc = min(n, j + 2)
            _append_blank_preserving_newlines(out, text[j:end_esc])
            j = end_esc
        elif text[j] == "{":
            out.append(" ")
            j, closed_brace = _lex_lean_segment(
                text,
                j + 1,
                n,
                out,
                ambiguous_lines,
                alt_interp_spans,
                alt_depth,
                stop_at_rbrace=True,
                saw_divergent_inner=saw_divergent_inner,
            )
            if not closed_brace:
                return j, False
        elif text[j] == '"':
            out.append(" ")
            return j + 1, True
        else:
            out.append("\n" if text[j] == "\n" else " ")
            j += 1
    return j, False


def _lex_lean_segment(
    text: str,
    start: int,
    n: int,
    out: list[str],
    ambiguous_lines: list[int] | None,
    alt_interp_spans: list[tuple[str, int]] | None = None,
    alt_depth: int = 0,
    *,
    stop_at_rbrace: bool = False,
    visited_top_positions: set[int] | None = None,
    pending_rem_starts: list[int] | None = None,
    saw_divergent_inner: list[bool] | None = None,
) -> tuple[int, bool]:
    """Lex Lean code, stripping comments/char/strings while preserving interpolated `{...}` code and dual-lex spans."""
    i = start
    brace_depth = 1 if stop_at_rbrace else 0
    while i < n:
        if not stop_at_rbrace and visited_top_positions is not None:
            if i in visited_top_positions:
                break
            visited_top_positions.add(i)
        ch = text[i]
        if stop_at_rbrace:
            if ch == "{":
                brace_depth += 1
            elif ch == "}":
                brace_depth -= 1
                if brace_depth == 0:
                    out.append(" ")
                    return i + 1, True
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
        if ch == "r" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in "_'!?")):
            k = i + 1
            hashes = 0
            while k < n and text[k] == "#":
                hashes += 1
                k += 1
            if k < n and text[k] == '"':
                close_seq = '"' + ("#" * hashes)
                end = text.find(close_seq, k + 1)
                j = n if end == -1 else end + len(close_seq)
                _append_blank_preserving_newlines(out, text[i:j])
                i = j
                continue
        if ch == "'" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in "_'!?")):
            char_end = _match_lean_char_literal(text, i)
            if char_end != -1:
                _append_blank_preserving_newlines(out, text[i:char_end])
                i = char_end
                continue
        if ch == '"':
            if _is_lean_interp_quote(text, i):
                quote_start = i
                local_div = saw_divergent_inner if saw_divergent_inner is not None else [False]
                i, closed_ok = _lex_lean_interp_string(
                    text,
                    i,
                    n,
                    out,
                    ambiguous_lines,
                    alt_interp_spans,
                    alt_depth,
                    saw_divergent_inner=local_div,
                )
                if not closed_ok and saw_divergent_inner is not None:
                    saw_divergent_inner[0] = True
                if (not closed_ok or local_div[0]) and ambiguous_lines is not None:
                    ambiguous_lines.append(_line_number_at(text, quote_start))
                continue

            j = i + 1
            str_brace_depth = 0
            saw_open_brace = False
            saw_ambiguous_in_brace = False
            saw_ambiguous = False
            while j < n:
                if text[j] == "\\":
                    j = min(n, j + 2)
                elif text[j] == "{":
                    saw_open_brace = True
                    str_brace_depth += 1
                    j += 1
                elif text[j] == "}":
                    if str_brace_depth > 0:
                        str_brace_depth -= 1
                    j += 1
                elif str_brace_depth > 0 and text[j] == "'":
                    saw_ambiguous_in_brace = True
                    j += 1
                elif str_brace_depth > 0 and (
                    (text[j] == "-" and j + 1 < n and text[j + 1] == "-")
                    or (text[j] == "/" and j + 1 < n and text[j + 1] == "-")
                ):
                    saw_ambiguous_in_brace = True
                    j += 2
                elif (
                    str_brace_depth > 0
                    and text[j] == "r"
                    and (j == i + 1 or not (text[j - 1].isalnum() or text[j - 1] in "_'!?"))
                ):
                    rk = j + 1
                    while rk < n and text[rk] == "#":
                        rk += 1
                    if rk < n and text[rk] == '"':
                        saw_ambiguous_in_brace = True
                    j += 1
                elif text[j] == '"':
                    if str_brace_depth > 0:
                        if saw_ambiguous_in_brace:
                            saw_ambiguous = True
                        else:
                            k = j + 1
                            while k < n and text[k] in (" ", "\t"):
                                k += 1
                            if k < n and (text[k].isalnum() or text[k] in "_'\""):
                                saw_ambiguous = True
                    j += 1
                    break
                else:
                    j += 1
            if saw_ambiguous:
                if ambiguous_lines is not None:
                    ambiguous_lines.append(_line_number_at(text, i))
                elif saw_divergent_inner is not None:
                    saw_divergent_inner[0] = True
            if saw_open_brace and alt_interp_spans is not None:
                if alt_depth >= 4:
                    if saw_divergent_inner is not None:
                        saw_divergent_inner[0] = True
                    elif ambiguous_lines is not None:
                        ambiguous_lines.append(_line_number_at(text, i))
                else:
                    local_div = saw_divergent_inner if saw_divergent_inner is not None else [False]
                    alt_out: list[str] = []
                    alt_end, closed_ok = _lex_lean_interp_string(
                        text,
                        i,
                        n,
                        alt_out,
                        None,
                        alt_interp_spans,
                        alt_depth + 1,
                        saw_divergent_inner=local_div,
                    )
                    if closed_ok:
                        alt_code = "".join(alt_out)
                        if alt_code.strip():
                            alt_interp_spans.append((alt_code, _line_number_at(text, i)))
                        if alt_end != j:
                            if stop_at_rbrace:
                                if saw_divergent_inner is not None:
                                    saw_divergent_inner[0] = True
                                elif ambiguous_lines is not None:
                                    ambiguous_lines.append(_line_number_at(text, i))
                            elif pending_rem_starts is not None and alt_end < n:
                                pending_rem_starts.append(alt_end)
                    if local_div[0] and saw_divergent_inner is None and ambiguous_lines is not None:
                        ambiguous_lines.append(_line_number_at(text, i))
            _append_blank_preserving_newlines(out, text[i:j])
            i = j
            continue
        out.append(ch)
        i += 1
    return i, not stop_at_rbrace


def _strip_lean_comments_and_strings_checked(text: str) -> tuple[str, list[int], list[tuple[str, int]]]:
    """Strip Lean comments/literals while returning ambiguous quote lines and alternate `{...}` spans."""
    n = len(text)
    out: list[str] = []
    ambiguous_lines: list[int] = []
    alt_interp_spans: list[tuple[str, int]] = []
    visited_top_positions: set[int] = set()
    pending_rem_starts: list[int] = []
    _lex_lean_segment(
        text,
        0,
        n,
        out,
        ambiguous_lines,
        alt_interp_spans,
        stop_at_rbrace=False,
        visited_top_positions=visited_top_positions,
        pending_rem_starts=pending_rem_starts,
    )
    r_idx = 0
    while r_idx < len(pending_rem_starts):
        rem_start = pending_rem_starts[r_idx]
        r_idx += 1
        if rem_start >= n or rem_start in visited_top_positions:
            continue
        rem_out: list[str] = []
        _lex_lean_segment(
            text,
            rem_start,
            n,
            rem_out,
            ambiguous_lines,
            alt_interp_spans,
            alt_depth=0,
            stop_at_rbrace=False,
            visited_top_positions=visited_top_positions,
            pending_rem_starts=pending_rem_starts,
        )
        rem_code = "".join(rem_out)
        if rem_code.strip():
            alt_interp_spans.append((rem_code, _line_number_at(text, rem_start)))
    return "".join(out), ambiguous_lines, alt_interp_spans


def _strip_lean_comments_and_strings(text: str) -> str:
    """Strip Lean line comments (--), nested block comments (/- ... -/), char literals, and strings."""
    stripped, _, _ = _strip_lean_comments_and_strings_checked(text)
    return stripped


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


def _has_symlink_component(files_root: Path, candidate: Path) -> Path | None:
    """Return the first symlink component from resolved files_root down to candidate, or None."""
    cur = files_root
    for part in candidate.relative_to(files_root).parts:
        cur = cur / part
        if cur.is_symlink():
            return cur
    return None


def _validate_contained_dir(files_root: Path, candidate_dir: Path, rule: str) -> tuple[bool, list[LintFinding]]:
    """Verify candidate_dir is a real, non-symlinked directory contained inside resolved files_root."""
    sym = _has_symlink_component(files_root, candidate_dir)
    if sym is not None:
        sym_rel = sym.relative_to(files_root).as_posix()
        return False, [
            LintFinding(
                rule,
                sym_rel,
                0,
                f"Unexpected symlink '{sym_rel}' in candidate tree; expected a contained directory.",
            )
        ]
    if not os.path.lexists(candidate_dir):
        return False, []
    rel = candidate_dir.relative_to(files_root).as_posix()
    try:
        st = os.lstat(candidate_dir)
    except OSError as exc:
        return False, [LintFinding(rule, rel, 0, f"Unable to stat candidate directory '{rel}': {exc}")]
    if not stat.S_ISDIR(st.st_mode):
        return False, [LintFinding(rule, rel, 0, f"Expected directory at '{rel}'.")]
    if not candidate_dir.resolve().is_relative_to(files_root):
        return False, [LintFinding(rule, rel, 0, f"Directory '{rel}' resolves outside repository root.")]
    return True, []


def _read_contained_regular_bytes(
    files_root: Path, candidate: Path, rule: str
) -> tuple[bytes | None, LintFinding | None]:
    """Read candidate file bytes only after verifying containment and regular-file status (no symlinks)."""
    rel = candidate.relative_to(files_root).as_posix()
    sym = _has_symlink_component(files_root, candidate)
    if sym is not None:
        sym_rel = sym.relative_to(files_root).as_posix()
        return None, LintFinding(
            rule,
            rel,
            0,
            f"Symlink '{sym_rel}' is not allowed for candidate input '{rel}' (expected contained regular file).",
        )
    if not os.path.lexists(candidate):
        return None, None
    try:
        st = os.lstat(candidate)
    except OSError as exc:
        return None, LintFinding(rule, rel, 0, f"Unable to stat candidate file '{rel}': {exc}")
    if not stat.S_ISREG(st.st_mode):
        return None, LintFinding(rule, rel, 0, f"Candidate input '{rel}' must be a regular file.")
    if not candidate.resolve().is_relative_to(files_root):
        return None, LintFinding(rule, rel, 0, f"Candidate input '{rel}' resolves outside repository root.")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(candidate, flags)
    except OSError as exc:
        return None, LintFinding(rule, rel, 0, f"Unable to open regular file '{rel}': {exc}")
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, LintFinding(rule, rel, 0, f"Candidate input '{rel}' must be a regular file.")
        chunks: list[bytes] = []
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            chunks.append(buf)
        return b"".join(chunks), None
    except OSError as exc:
        return None, LintFinding(rule, rel, 0, f"Unable to read regular file '{rel}': {exc}")
    finally:
        os.close(fd)


def _read_contained_regular_text(
    files_root: Path, candidate: Path, rule: str
) -> tuple[str | None, LintFinding | None]:
    """Read UTF-8 text from candidate only after containment and regular-file checks succeed."""
    raw_bytes, finding = _read_contained_regular_bytes(files_root, candidate, rule)
    if finding is not None or raw_bytes is None:
        return None, finding
    rel = candidate.relative_to(files_root).as_posix()
    try:
        return raw_bytes.decode("utf-8"), None
    except UnicodeDecodeError as exc:
        return None, LintFinding(rule, rel, 0, f"Candidate file '{rel}' is not valid UTF-8: {exc}")


def _walk_contained_files(
    files_root: Path,
    base_dir: Path,
    rule: str,
    *,
    suffix: str | None = None,
    prune_dirs: set[str] | None = None,
) -> tuple[list[Path], list[LintFinding]]:
    """Walk base_dir without following symlinks, flagging unexpected symlinked dirs or files."""
    ok, findings = _validate_contained_dir(files_root, base_dir, rule)
    if not ok:
        return [], findings

    discovered: list[Path] = []
    pruned = prune_dirs or set()
    for dirpath, dirnames, filenames in os.walk(base_dir, topdown=True, followlinks=False):
        dirnames.sort()
        kept_dirs: list[str] = []
        cur_dir = Path(dirpath)
        for d in dirnames:
            if d in pruned:
                continue
            d_path = cur_dir / d
            if d_path.is_symlink():
                rel_d = d_path.relative_to(files_root).as_posix()
                findings.append(
                    LintFinding(
                        rule,
                        rel_d,
                        0,
                        f"Unexpected symlinked directory '{rel_d}' in candidate source tree.",
                    )
                )
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            f_path = cur_dir / fname
            if f_path.is_symlink():
                rel_f = f_path.relative_to(files_root).as_posix()
                findings.append(
                    LintFinding(
                        rule,
                        rel_f,
                        0,
                        f"Unexpected symlink '{rel_f}' in candidate source tree (expected regular file).",
                    )
                )
                continue
            if suffix is None or fname.endswith(suffix):
                discovered.append(f_path)

    return sorted(discovered), findings


def _is_contained_regular_file(files_root: Path, rel_path_str: str) -> tuple[bool, Path | None]:
    """Return (True, resolved_path) iff rel_path_str is a contained, non-symlinked regular file under files_root."""
    rel_obj = Path(rel_path_str)
    if rel_obj.is_absolute() or ".." in rel_obj.parts:
        return False, None
    candidate = files_root / rel_obj
    if _has_symlink_component(files_root, candidate) is not None:
        return False, None
    if not os.path.lexists(candidate):
        return False, None
    try:
        st = os.lstat(candidate)
    except OSError:
        return False, None
    if not stat.S_ISREG(st.st_mode):
        return False, None
    resolved = candidate.resolve()
    if not resolved.is_relative_to(files_root):
        return False, None
    return True, resolved


def _is_contained_dir(files_root: Path, rel_path_str: str) -> bool:
    """Return True iff rel_path_str is a contained, non-symlinked directory under resolved files_root."""
    if not rel_path_str:
        return False
    rel_obj = Path(rel_path_str)
    if rel_obj.is_absolute() or ".." in rel_obj.parts:
        return False
    candidate = files_root / rel_obj
    if _has_symlink_component(files_root, candidate) is not None:
        return False
    if not os.path.lexists(candidate):
        return False
    try:
        st = os.lstat(candidate)
    except OSError:
        return False
    if not stat.S_ISDIR(st.st_mode):
        return False
    return candidate.resolve().is_relative_to(files_root)


DISCOVERY_REPO_ORIGIN_PREFIX = "https://github.com/continuon-org/core/"
DISCOVERY_RAW_MAIN_PREFIX = "https://raw.githubusercontent.com/continuon-org/core/main/"
DISCOVERY_BLOB_MAIN_PREFIX = "https://github.com/continuon-org/core/blob/main/"
DISCOVERY_TREE_MAIN_PREFIX = "https://github.com/continuon-org/core/tree/main/"


def has_g2_axioms_exe(lake_text: str) -> bool:
    """Whether a lakefile declares the `axioms` executable that AGENTS.md §2 requires, on one line."""
    return any(G2_AXIOMS_EXE_LINE_RE.search(line) is not None for line in lake_text.split("\n"))


def _validate_markdown_links(
    root: Path, md_path: Path, rule: str, *, preloaded_text: str | None = None
) -> list[LintFinding]:
    root_resolved = root.resolve()
    findings: list[LintFinding] = []
    rel_md = md_path.relative_to(root_resolved).as_posix()
    if preloaded_text is None:
        text, read_finding = _read_contained_regular_text(root_resolved, md_path, rule)
        if read_finding is not None:
            return [read_finding]
        if text is None:
            return []
    else:
        text = preloaded_text
    stripped = _strip_markdown_code(text)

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


def _find_prod_debug_assertions_lines(prod: str) -> list[int]:
    """Return line numbers of cfg/cfg_attr/cfg! constructs referencing debug_assertions in prod code."""
    lines: list[int] = []
    for m in re.finditer(r"\b(?:cfg_attr|cfg)\s*(?:!\s*)?\(", prod):
        open_idx = m.end() - 1
        end_idx = _scan_delimited_span(prod, open_idx)
        inner = prod[open_idx + 1 : (end_idx - 1 if end_idx != -1 else len(prod))]
        if re.search(r"\bdebug_assertions\b", inner):
            lines.append(_line_number_at(prod, m.start()))
    return lines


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
            for ln in _find_prod_debug_assertions_lines(prod):
                findings.append(
                    LintFinding(
                        "L001",
                        virtual_path,
                        ln,
                        "cfg(debug_assertions) / cfg_attr(..., debug_assertions) / cfg!(debug_assertions) is forbidden in consensus production code; debug and release builds must enforce identical consensus rules.",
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
                        "Floating-point type or literal forbidden in consensus production code; use checked integer/fixed-point arithmetic.",
                    )
                )
    elif rule_id == "L005":
        stripped, ambiguous_lines, alt_interp_spans = _strip_lean_comments_and_strings_checked(text)
        for amb_line in ambiguous_lines:
            findings.append(
                LintFinding(
                    "L005",
                    virtual_path,
                    amb_line,
                    "Ambiguous interpolated-like string literal containing quotes inside {...}; use explicit s!/m!/f! or escape braces.",
                )
            )
        seen_l005: set[tuple[str, int]] = set()
        for label, pat in L005_PATTERNS:
            for m in pat.finditer(stripped):
                ln = _line_number_at(stripped, m.start())
                seen_l005.add((label, ln))
                findings.append(
                    LintFinding(
                        "L005",
                        virtual_path,
                        ln,
                        f"Forbidden Lean construct '{label}' in verified Lean package; prove with standard axioms {{propext, Classical.choice, Quot.sound}}.",
                    )
                )
        for alt_code, alt_line in alt_interp_spans:
            for label, pat in L005_PATTERNS:
                for m in pat.finditer(alt_code):
                    ln = alt_line + _line_number_at(alt_code, m.start()) - 1
                    if (label, ln) in seen_l005:
                        continue
                    seen_l005.add((label, ln))
                    findings.append(
                        LintFinding(
                            "L005",
                            virtual_path,
                            ln,
                            f"Forbidden Lean construct '{label}' in verified Lean package; prove with standard axioms {{propext, Classical.choice, Quot.sound}}.",
                        )
                    )
    else:
        raise ValueError(f"Rule '{rule_id}' does not support single-file text evaluation.")
    return findings


def _scan_delimited_span(clean: str, open_idx: int) -> int:
    """Assuming clean[open_idx] is '(', '[' or '{', return index past matching closer or -1."""
    n = len(clean)
    if open_idx >= n or clean[open_idx] not in "([{":
        return -1
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = [pairs[clean[open_idx]]]
    j = open_idx + 1
    while j < n:
        ch = clean[j]
        if ch in pairs:
            stack.append(pairs[ch])
        elif ch in (")", "]", "}"):
            if not stack or ch != stack[-1]:
                return -1
            stack.pop()
            if not stack:
                return j + 1
        j += 1
    return -1


def _skip_rust_ws_and_comments(text: str, idx: int) -> int:
    """Advance idx past whitespace and Rust line/block comments."""
    n = len(text)
    i = idx
    while i < n:
        if text[i].isspace():
            i += 1
            continue
        if text[i] == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        if text[i] == "/" and i + 1 < n and text[i + 1] == "*":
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
            i = j
            continue
        break
    return i


def _extract_single_rust_string_literal(raw_slice: str) -> str | None:
    """Parse a single plain or raw Rust string literal (with optional surrounding comments/ws), else None."""
    n = len(raw_slice)
    i = _skip_rust_ws_and_comments(raw_slice, 0)
    if i >= n:
        return None
    val: str | None = None
    end_idx = -1
    if raw_slice[i] == "r":
        k = i + 1
        hashes = 0
        while k < n and raw_slice[k] == "#":
            hashes += 1
            k += 1
        if k < n and raw_slice[k] == '"':
            close_seq = '"' + ("#" * hashes)
            end = raw_slice.find(close_seq, k + 1)
            if end != -1:
                val = raw_slice[k + 1 : end]
                end_idx = end + len(close_seq)
    elif raw_slice[i] == '"':
        chars: list[str] = []
        j = i + 1
        ok = False
        while j < n:
            c = raw_slice[j]
            if c == "\\":
                if j + 1 >= n:
                    break
                esc = raw_slice[j + 1]
                if esc == "\\":
                    chars.append("\\")
                elif esc == '"':
                    chars.append('"')
                elif esc == "'":
                    chars.append("'")
                elif esc == "n":
                    chars.append("\n")
                elif esc == "r":
                    chars.append("\r")
                elif esc == "t":
                    chars.append("\t")
                elif esc == "0":
                    chars.append("\0")
                else:
                    chars = []
                    break
                j += 2
            elif c == '"':
                ok = True
                end_idx = j + 1
                break
            else:
                chars.append(c)
                j += 1
        if ok:
            val = "".join(chars)
    if val is None or end_idx == -1:
        return None
    tail = _skip_rust_ws_and_comments(raw_slice, end_idx)
    if tail != n:
        return None
    return val


def _extract_prod_includes(raw: str) -> tuple[list[tuple[str, int]], list[int]]:
    """Return (literal_includes: [(path, line)], dynamic_include_lines: [line]) in production Rust code."""
    prod = extract_rust_prod_code(raw)
    n = len(prod)
    literal_includes: list[tuple[str, int]] = []
    dynamic_lines: list[int] = []
    for m in re.finditer(r"(?<!\.)\binclude\s*!", prod):
        ln = _line_number_at(raw, m.start())
        k = m.end()
        while k < n and prod[k].isspace():
            k += 1
        if k >= n or prod[k] not in "([{":
            dynamic_lines.append(ln)
            continue
        end_idx = _scan_delimited_span(prod, k)
        if end_idx == -1:
            dynamic_lines.append(ln)
            continue
        inner_prod = prod[k + 1 : end_idx - 1]
        if inner_prod.strip():
            dynamic_lines.append(ln)
            continue
        lit = _extract_single_rust_string_literal(raw[k + 1 : end_idx - 1])
        if lit is None or not lit.strip():
            dynamic_lines.append(ln)
        else:
            literal_includes.append((lit, ln))
    return literal_includes, dynamic_lines


def _has_prod_macro_with_mod_or_include(raw: str) -> bool:
    """Return True if prod code defines mod/include macro_rules! or invokes non-std/external macros."""
    prod = extract_rust_prod_code(raw)
    n = len(prod)
    has_glob_use = bool(re.search(r"\buse\b[^;]*::\s*\*", prod))
    if re.search(r"\bmacro_use\b", prod):
        return True
    for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*!(?!=)", prod):
        name = m.group(1)
        if name in RUST_NON_MACRO_KEYWORDS:
            continue
        k = m.end()
        while k < n and prod[k].isspace():
            k += 1
        if name == "macro_rules":
            if prod[k : k + 2] == "r#":
                k += 2
            name_start = k
            while k < n and (prod[k].isalnum() or prod[k] == "_"):
                k += 1
            if k == name_start:
                return True
            if prod[name_start:k] in SAFE_STD_PROD_MACROS:
                return True
            while k < n and prod[k].isspace():
                k += 1
            if k >= n or prod[k] not in "([{":
                return True
            end_idx = _scan_delimited_span(prod, k)
            if end_idx == -1:
                return True
            body = prod[k + 1 : end_idx - 1]
            if re.search(r"\b(?:mod|include)\b", body):
                return True
            continue

        if k >= n or prod[k] not in "([{":
            continue
        if name not in SAFE_STD_PROD_MACROS:
            return True
        if has_glob_use:
            return True
        if re.search(rf"\bas\s+{re.escape(name)}\b", prod) or re.search(
            rf"\bmacro_rules\s*!\s*(?:r#)?{re.escape(name)}\b", prod
        ):
            return True
        for use_m in re.finditer(r"\buse\b[^;]*;", prod):
            stmt = use_m.group(0).strip()
            if re.search(rf"\b{re.escape(name)}\b", stmt) and not re.fullmatch(
                rf"use\s+(?:::\s*)?(?:std|core|alloc)\s*::\s*{re.escape(name)}\s*;",
                stmt,
            ):
                return True
        allowed_qnames = {
            f"std::{name}",
            f"::std::{name}",
            f"core::{name}",
            f"::core::{name}",
            f"alloc::{name}",
            f"::alloc::{name}",
        }
        qpat = rf"(?<![A-Za-z0-9_])((?:(?:::\s*)?[A-Za-z_][A-Za-z0-9_]*\s*::\s*)+|::\s*){re.escape(name)}\b"
        for um in re.finditer(qpat, prod):
            if re.sub(r"\s+", "", um.group(0)) not in allowed_qnames:
                return True
        if _scan_delimited_span(prod, k) == -1:
            return True
    return False


def _extract_rust_mod_refs(
    src_file: Path,
    raw: str,
    file_texts: dict[Path, str],
    *,
    use_parent_as_default_dir: bool | None = None,
) -> tuple[
    list[tuple[Path, bool, bool]],
    list[tuple[Path, Path, str, int]],
    list[tuple[Path, Path, str, int]],
    list[tuple[int, str]],
]:
    """Extract module edges, extra #[path] targets, default mod targets, and bad path attrs.

    Follows Rust Reference `#[path]` rules:
    - Top-level `#[path]` in a file resolves relative to `src_file.parent`.
    - Top-level `mod foo;` in `lib.rs`, `main.rs`, `mod.rs`, or a `#[path]`/`include!`-loaded module
      (`use_parent_as_default_dir=True`) resolves in `src_file.parent`; otherwise in `src_file.parent / src_file.stem`.
    - Inside an inline `mod bar { ... }`, both resolve relative to `bar`'s directory.
    """
    clean = _strip_rust_comments_and_literals(raw)
    prod = extract_rust_prod_code(raw)
    n = len(clean)
    if use_parent_as_default_dir is None:
        use_parent_as_default_dir = src_file.name in ("lib.rs", "main.rs", "mod.rs")
    top_default_dir = src_file.parent if use_parent_as_default_dir else (src_file.parent / src_file.stem)
    top_path_dir = src_file.parent

    # Each entry: (default_dir_inside, path_attr_dir_inside, is_test_scope)
    scope_stack: list[tuple[Path, Path, bool]] = []
    pending_attr_bodies: list[str] = []
    pending_path: str | None = None
    bad_path_attrs: list[tuple[int, str]] = []
    edges: list[tuple[Path, bool, bool]] = []
    extra_prod_targets: list[tuple[Path, Path, str, int]] = []
    default_mod_targets: list[tuple[Path, Path, str, int]] = []

    def cur_dirs() -> tuple[Path, Path]:
        if scope_stack:
            return scope_stack[-1][0], scope_stack[-1][1]
        return top_default_dir, top_path_dir

    def scope_is_test() -> bool:
        return bool(scope_stack and scope_stack[-1][2])

    paren_depth = 0
    bracket_depth = 0
    i = 0
    while i < n:
        if paren_depth == 0 and bracket_depth == 0 and clean[i] == "#" and i + 1 < n and clean[i + 1] == "[":
            attr_end = _scan_bracketed_attr(clean, i)
            attr_clean = clean[i + 2 : attr_end - 1]
            attr_raw = raw[i + 2 : attr_end - 1]
            pending_attr_bodies.append(attr_clean)
            in_prod = (not scope_is_test()) and len(prod) == n and prod[i : i + 2] == "#["
            if re.search(r"\bpath\b", attr_clean):
                if re.match(r"^\s*path(?:\s|=|\(|$)", attr_clean):
                    m_eq = re.match(r"^\s*path\s*=", attr_clean)
                    parsed = _extract_single_rust_string_literal(attr_raw[m_eq.end() :]) if m_eq else None
                    if parsed is None or not parsed.strip():
                        if in_prod:
                            bad_path_attrs.append((_line_number_at(raw, i), attr_clean.strip()))
                    else:
                        pending_path = parsed
                elif in_prod:
                    bad_path_attrs.append((_line_number_at(raw, i), attr_clean.strip()))
            i = attr_end
            continue

        ch = clean[i]
        if ch.isspace():
            i += 1
            continue

        if paren_depth > 0 or bracket_depth > 0:
            if ch == "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth -= 1
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth -= 1
            i += 1
            continue

        if ch == "{":
            d_dir, p_dir = cur_dirs()
            scope_stack.append((d_dir, p_dir, scope_is_test()))
            pending_attr_bodies.clear()
            pending_path = None
            i += 1
            continue
        if ch == "}":
            if scope_stack:
                scope_stack.pop()
            pending_attr_bodies.clear()
            pending_path = None
            i += 1
            continue
        if ch in (";", ","):
            pending_attr_bodies.clear()
            pending_path = None
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            pending_attr_bodies.clear()
            pending_path = None
            i += 1
            continue
        if ch == "[":
            bracket_depth += 1
            pending_attr_bodies.clear()
            pending_path = None
            i += 1
            continue

        if (ch.isalpha() or ch == "_") and not (i >= 2 and clean[i - 2 : i] == "r#"):
            end = i + 1
            while end < n and (clean[end].isalnum() or clean[end] == "_"):
                end += 1
            tok = clean[i:end]
            if tok == "pub":
                j = end
                while j < n and clean[j].isspace():
                    j += 1
                if j < n and clean[j] == "(":
                    depth = 0
                    while j < n:
                        if clean[j] == "(":
                            depth += 1
                        elif clean[j] == ")":
                            depth -= 1
                            if depth == 0:
                                j += 1
                                break
                        j += 1
                i = j
                continue
            if tok == "mod":
                mod_line = _line_number_at(raw, i)
                j = end
                while j < n and clean[j].isspace():
                    j += 1
                if j + 2 < n and clean[j : j + 2] == "r#" and (clean[j + 2].isalpha() or clean[j + 2] == "_"):
                    j += 2
                if j < n and (clean[j].isalpha() or clean[j] == "_"):
                    name_end = j + 1
                    while name_end < n and (clean[name_end].isalnum() or clean[name_end] == "_"):
                        name_end += 1
                    mod_name = clean[j:name_end]
                    k = name_end
                    while k < n and clean[k].isspace():
                        k += 1
                    is_test_attr = scope_is_test() or any(_is_cfg_test_attr(b) for b in pending_attr_bodies)
                    d_dir, p_dir = cur_dirs()
                    if k < n and clean[k] == ";":
                        if pending_path is not None:
                            if Path(pending_path).is_absolute():
                                extra_prod_targets.append((src_file, p_dir, pending_path, mod_line))
                            else:
                                cand = (p_dir / pending_path).resolve()
                                if cand in file_texts:
                                    edges.append((cand, is_test_attr, True))
                                elif not is_test_attr:
                                    extra_prod_targets.append((src_file, p_dir, pending_path, mod_line))
                        else:
                            matched_cand = False
                            for cand in (
                                (d_dir / f"{mod_name}.rs").resolve(),
                                (d_dir / mod_name / "mod.rs").resolve(),
                            ):
                                if cand in file_texts:
                                    edges.append((cand, is_test_attr, False))
                                    matched_cand = True
                            if not matched_cand and not is_test_attr:
                                default_mod_targets.append((src_file, d_dir, mod_name, mod_line))
                        pending_attr_bodies.clear()
                        pending_path = None
                        i = k + 1
                        continue
                    if k < n and clean[k] == "{":
                        if pending_path is not None:
                            next_dir = p_dir / pending_path
                        else:
                            next_dir = d_dir / mod_name
                        scope_stack.append((next_dir, next_dir, is_test_attr))
                        pending_attr_bodies.clear()
                        pending_path = None
                        i = k + 1
                        continue
            pending_attr_bodies.clear()
            pending_path = None
            i = end
            continue

        i += 1

    return edges, extra_prod_targets, default_mod_targets, bad_path_attrs


def _analyze_rust_modules(
    base: Path,
    file_texts: dict[Path, str],
    extra_roots: set[Path] | None = None,
) -> tuple[set[Path], list[tuple[Path, Path, str, int]]]:
    """Return (proven_test_only_files, extra_prod_path_targets) fail-closed."""
    base_resolved = base.resolve()
    roots = {
        p
        for p in file_texts
        if p == (base_resolved / "lib.rs").resolve() or p == (base_resolved / "main.rs").resolve()
    }
    if extra_roots:
        roots |= extra_roots
    edges: list[tuple[Path, Path, bool, bool]] = []
    all_adj: dict[Path, list[Path]] = {p: [] for p in file_texts}
    prod_adj: dict[Path, list[Path]] = {p: [] for p in file_texts}
    extra_prod_targets: list[tuple[Path, Path, str, int]] = []
    disable_test_exemption = False

    for src_file, raw in file_texts.items():
        lit_includes, dyn_includes = _extract_prod_includes(raw)
        if lit_includes or dyn_includes or _has_prod_macro_with_mod_or_include(raw):
            disable_test_exemption = True

    mod_queue: list[tuple[Path, bool]] = [
        (p, (p in roots) or (p.name in ("lib.rs", "main.rs", "mod.rs"))) for p in file_texts
    ]
    seen_ctx: set[tuple[Path, bool]] = set()
    mq_idx = 0
    while mq_idx < len(mod_queue):
        src_file, use_parent_dir = mod_queue[mq_idx]
        mq_idx += 1
        if (src_file, use_parent_dir) in seen_ctx:
            continue
        seen_ctx.add((src_file, use_parent_dir))
        raw = file_texts[src_file]
        file_edges, file_extra_paths, _, bad_path_attrs = _extract_rust_mod_refs(
            src_file, raw, file_texts, use_parent_as_default_dir=use_parent_dir
        )
        if bad_path_attrs:
            disable_test_exemption = True
        extra_prod_targets.extend(file_extra_paths)
        for dst, is_test, via_path in file_edges:
            edges.append((src_file, dst, is_test, via_path))
            all_adj[src_file].append(dst)
            if not is_test:
                prod_adj[src_file].append(dst)
            if via_path and not is_test and dst in file_texts and (dst, True) not in seen_ctx:
                mod_queue.append((dst, True))

    if disable_test_exemption or extra_prod_targets:
        return set(), extra_prod_targets

    # Never grant test-only exemption via a `#[path]` edge.
    test_reachable: set[Path] = set()
    q = [dst for _, dst, is_test, via_path in edges if is_test and not via_path and dst not in roots]
    idx = 0
    while idx < len(q):
        node = q[idx]
        idx += 1
        if node in test_reachable or node in roots:
            continue
        test_reachable.add(node)
        for nxt in all_adj.get(node, ()):
            if nxt not in test_reachable and nxt not in roots:
                q.append(nxt)

    non_test_reachable: set[Path] = set(roots) | (set(file_texts.keys()) - test_reachable)
    nq = sorted(non_test_reachable)
    nidx = 0
    while nidx < len(nq):
        node = nq[nidx]
        nidx += 1
        for nxt in prod_adj.get(node, ()):
            if nxt not in non_test_reachable:
                non_test_reachable.add(nxt)
                nq.append(nxt)

    return test_reachable - non_test_reachable, extra_prod_targets


def _load_contained_target(
    root_resolved: Path,
    src_rel: str,
    src_line: int,
    base_dir: Path,
    rel_target: str,
) -> tuple[Path | None, str | None, LintFinding | None]:
    """Resolve and read a contained include!/#[path] target relative to base_dir, failing closed."""
    target_obj = Path(rel_target)
    if target_obj.is_absolute():
        return (
            None,
            None,
            LintFinding("L001", src_rel, src_line, f"Absolute target '{rel_target}' is outside repository root."),
        )
    cand_unres = base_dir / target_obj
    resolved = cand_unres.resolve()
    if not resolved.is_relative_to(root_resolved):
        return (
            None,
            None,
            LintFinding("L001", src_rel, src_line, f"Target '{rel_target}' resolves outside repository root."),
        )
    try:
        cand_unres.relative_to(root_resolved)
    except ValueError:
        return (
            None,
            None,
            LintFinding("L001", src_rel, src_line, f"Target '{rel_target}' escapes repository root."),
        )
    sym = _has_symlink_component(root_resolved, cand_unres)
    if sym is not None:
        sym_rel = sym.relative_to(root_resolved).as_posix()
        return (
            None,
            None,
            LintFinding("L001", src_rel, src_line, f"Unexpected symlink '{sym_rel}' referenced by '{rel_target}'."),
        )
    raw, read_finding = _read_contained_regular_text(root_resolved, resolved, "L001")
    if read_finding is not None:
        return None, None, read_finding
    if raw is None:
        return (
            None,
            None,
            LintFinding(
                "L001",
                src_rel,
                src_line,
                f"Referenced file '{rel_target}' does not exist as a regular file under repository root.",
            ),
        )
    return resolved, raw, None


def _resolve_contained_dir(
    root_resolved: Path,
    src_rel: str,
    base_dir: Path,
    rel_path: str,
) -> tuple[Path | None, LintFinding | None]:
    """Resolve and verify a contained non-symlink directory relative to base_dir."""
    if not rel_path.strip():
        return None, LintFinding("L001", src_rel, 1, "Empty directory path in Cargo.toml cannot be verified.")
    target_obj = Path(rel_path)
    if target_obj.is_absolute():
        return (
            None,
            LintFinding("L001", src_rel, 1, f"Absolute dependency path '{rel_path}' is outside repository root."),
        )
    cand_unres = base_dir / target_obj
    try:
        rel_parts = cand_unres.relative_to(root_resolved).parts
    except ValueError:
        return (
            None,
            LintFinding("L001", src_rel, 1, f"Dependency path '{rel_path}' escapes repository root."),
        )
    cur = root_resolved
    depth = 0
    for part in rel_parts:
        if part in ("", "."):
            continue
        if part == "..":
            depth -= 1
            if depth < 0:
                return (
                    None,
                    LintFinding("L001", src_rel, 1, f"Dependency path '{rel_path}' escapes repository root."),
                )
            cur = cur.parent
            continue
        depth += 1
        cur = cur / part
        if cur.is_symlink():
            sym_rel = cur.relative_to(root_resolved).as_posix()
            return (
                None,
                LintFinding(
                    "L001",
                    src_rel,
                    1,
                    f"Unexpected symlink '{sym_rel}' referenced by dependency path '{rel_path}'.",
                ),
            )
    if not os.path.lexists(cur):
        return (
            None,
            LintFinding("L001", src_rel, 1, f"Dependency path '{rel_path}' does not exist under repository root."),
        )
    try:
        st = os.lstat(cur)
    except OSError as exc:
        return (
            None,
            LintFinding("L001", src_rel, 1, f"Unable to stat dependency path '{rel_path}': {exc}"),
        )
    if not stat.S_ISDIR(st.st_mode):
        return (
            None,
            LintFinding("L001", src_rel, 1, f"Expected directory for dependency path '{rel_path}'."),
        )
    resolved = cur.resolve()
    if not resolved.is_relative_to(root_resolved) or resolved != cur:
        return (
            None,
            LintFinding("L001", src_rel, 1, f"Dependency path '{rel_path}' resolves outside repository root."),
        )
    return resolved, None


def _load_contained_toml(root_resolved: Path, toml_path: Path) -> tuple[dict | None, list[LintFinding]]:
    """Read and parse a contained Cargo.toml if it exists; return (None, []) when absent."""
    raw, read_finding = _read_contained_regular_text(root_resolved, toml_path, "L001")
    if read_finding is not None:
        return None, [read_finding]
    if raw is None:
        return None, []
    rel = toml_path.relative_to(root_resolved).as_posix()
    try:
        parsed = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        return None, [LintFinding("L001", rel, 1, f"Malformed Cargo.toml in consensus graph: {exc}")]
    if not isinstance(parsed, dict):
        return None, [LintFinding("L001", rel, 1, "Malformed Cargo.toml root table in consensus graph.")]
    return parsed, []


def _collect_cargo_patches(base_dir: Path, toml_data: dict) -> dict[str, list[tuple[Path, str]]]:
    """Collect `{crate_name: [(base_dir, rel_path), ...]}` from `[patch.*]` and `[replace]` tables."""
    patches: dict[str, list[tuple[Path, str]]] = {}
    patch_tbl = toml_data.get("patch")
    if isinstance(patch_tbl, dict):
        for reg_val in patch_tbl.values():
            if isinstance(reg_val, dict):
                for dep_name, spec in reg_val.items():
                    if isinstance(spec, dict) and isinstance(spec.get("path"), str):
                        dep_norm = dep_name.replace("-", "_")
                        patches.setdefault(dep_norm, []).append((base_dir, spec["path"]))
                        pkg_name = spec.get("package")
                        if isinstance(pkg_name, str) and pkg_name.replace("-", "_") != dep_norm:
                            patches.setdefault(pkg_name.replace("-", "_"), []).append((base_dir, spec["path"]))
    replace_tbl = toml_data.get("replace")
    if isinstance(replace_tbl, dict):
        for spec_key, spec in replace_tbl.items():
            if isinstance(spec, dict) and isinstance(spec.get("path"), str):
                pkg_name = spec_key.split(":", 1)[0].replace("-", "_")
                patches.setdefault(pkg_name, []).append((base_dir, spec["path"]))
    return patches


def _discover_consensus_crates(
    root_resolved: Path,
) -> tuple[list[tuple[Path, list[tuple[Path, str]], bool]], list[LintFinding]]:
    """Discover reachable in-repo consensus and Aegis crates via Cargo.toml BFS.

    Returns `(crate_dir, extra_root_files, enforce_l003)` triples. Consensus
    crates (`crates/core-types`, `crates/node`, and their transitive workspace
    dependencies) enforce L001, L002, and L003; `crates/aegis*` crates (and any
    non-consensus transitive workspace dependencies) enforce L001 and L002 while
    permitting IEEE-754 fountain degree arithmetic (`aegis-qr`) outside L003.
    """
    findings: list[LintFinding] = []
    root_toml, root_toml_findings = _load_contained_toml(root_resolved, root_resolved / "Cargo.toml")
    findings.extend(root_toml_findings)

    workspace_deps: dict = {}
    workspace_patches: dict[str, list[tuple[Path, str]]] = {}
    if isinstance(root_toml, dict):
        ws_tbl = root_toml.get("workspace")
        if isinstance(ws_tbl, dict) and isinstance(ws_tbl.get("dependencies"), dict):
            workspace_deps = ws_tbl["dependencies"]
        workspace_patches = _collect_cargo_patches(root_resolved, root_toml)

    # Seed consensus crates first so any shared dependency inherits enforce_l003=True.
    crate_queue: list[tuple[Path, bool]] = []
    for rel_dir in RUST_CONSENSUS_CRATE_DIRS:
        cand = root_resolved / rel_dir
        ok, dir_findings = _validate_contained_dir(root_resolved, cand, "L001")
        findings.extend(dir_findings)
        if ok:
            crate_queue.append((cand.resolve(), True))

    aegis_seeds: list[Path] = []
    crates_root = root_resolved / "crates"
    if os.path.lexists(crates_root):
        ok_crates, crates_findings = _validate_contained_dir(root_resolved, crates_root, "L001")
        findings.extend(crates_findings)
        if ok_crates:
            for name in sorted(os.listdir(crates_root)):
                if name == "aegis" or name.startswith(("aegis-", "aegis_")):
                    cand = crates_root / name
                    ok, dir_findings = _validate_contained_dir(root_resolved, cand, "L001")
                    findings.extend(dir_findings)
                    if ok:
                        aegis_seeds.append(cand.resolve())

    seen_crates: set[Path] = set()
    discovered: list[tuple[Path, list[tuple[Path, str]], bool]] = []

    def drain_queue() -> None:
        c_idx = 0
        while c_idx < len(crate_queue):
            crate_dir, enforce_l003 = crate_queue[c_idx]
            crate_dir = crate_dir.resolve()
            c_idx += 1
            if crate_dir in seen_crates:
                continue
            seen_crates.add(crate_dir)

            toml_path = crate_dir / "Cargo.toml"
            toml_rel = toml_path.relative_to(root_resolved).as_posix()
            toml_data, toml_findings = _load_contained_toml(root_resolved, toml_path)
            findings.extend(toml_findings)

            extra_root_files: list[tuple[Path, str]] = []
            if isinstance(toml_data, dict):
                target_specs: list[str] = []
                lib_tbl = toml_data.get("lib")
                if isinstance(lib_tbl, dict) and isinstance(lib_tbl.get("path"), str):
                    target_specs.append(lib_tbl["path"])
                bin_list = toml_data.get("bin")
                if isinstance(bin_list, list):
                    for b_entry in bin_list:
                        if isinstance(b_entry, dict) and isinstance(b_entry.get("path"), str):
                            target_specs.append(b_entry["path"])
                for target_rel in target_specs:
                    t_path, t_raw, t_finding = _load_contained_target(
                        root_resolved, toml_rel, 1, crate_dir, target_rel
                    )
                    if t_finding is not None:
                        findings.append(t_finding)
                    elif t_path is not None and t_raw is not None:
                        extra_root_files.append((t_path, t_raw))

                local_patches = _collect_cargo_patches(crate_dir, toml_data)
                dep_tables: list[dict] = []
                if isinstance(toml_data.get("dependencies"), dict):
                    dep_tables.append(toml_data["dependencies"])
                target_tbl = toml_data.get("target")
                if isinstance(target_tbl, dict):
                    for target_val in target_tbl.values():
                        if isinstance(target_val, dict) and isinstance(target_val.get("dependencies"), dict):
                            dep_tables.append(target_val["dependencies"])

                for dep_tbl in dep_tables:
                    for dep_key, spec in dep_tbl.items():
                        dep_paths: list[tuple[Path, str]] = []
                        pkg_names: set[str] = {dep_key}
                        if isinstance(spec, dict):
                            if isinstance(spec.get("package"), str):
                                pkg_names.add(spec["package"])
                            if isinstance(spec.get("path"), str):
                                dep_paths.append((crate_dir, spec["path"]))
                            if spec.get("workspace") is True:
                                ws_spec = workspace_deps.get(dep_key)
                                if isinstance(ws_spec, dict):
                                    if isinstance(ws_spec.get("package"), str):
                                        pkg_names.add(ws_spec["package"])
                                    if isinstance(ws_spec.get("path"), str):
                                        dep_paths.append((root_resolved, ws_spec["path"]))
                        for pname in sorted({p.replace("-", "_") for p in pkg_names}):
                            for patch_base, patch_rel in workspace_patches.get(pname, ()):
                                dep_paths.append((patch_base, patch_rel))
                            for patch_base, patch_rel in local_patches.get(pname, ()):
                                dep_paths.append((patch_base, patch_rel))
                        for p_base, p_rel in dep_paths:
                            dep_dir, dep_finding = _resolve_contained_dir(root_resolved, toml_rel, p_base, p_rel)
                            if dep_finding is not None:
                                findings.append(dep_finding)
                            elif dep_dir is not None and dep_dir not in seen_crates:
                                crate_queue.append((dep_dir, enforce_l003))

            discovered.append((crate_dir, extra_root_files, enforce_l003))

    drain_queue()
    crate_queue.clear()
    for aegis_dir in aegis_seeds:
        if aegis_dir not in seen_crates:
            crate_queue.append((aegis_dir, False))
    drain_queue()

    return discovered, findings


def check_rust_consensus_rules(files_root: Path) -> list[LintFinding]:
    root_resolved = files_root.resolve()
    findings: list[LintFinding] = []
    discovered_crates, disc_findings = _discover_consensus_crates(root_resolved)
    findings.extend(disc_findings)
    for crate_dir, extra_root_files, enforce_l003 in discovered_crates:
        base = crate_dir / "src"
        rs_files, walk_findings = _walk_contained_files(root_resolved, base, "L001", suffix=".rs")
        findings.extend(walk_findings)
        file_texts: dict[Path, str] = {}
        for rs_path in rs_files:
            raw, read_finding = _read_contained_regular_text(root_resolved, rs_path, "L001")
            if read_finding is not None:
                findings.append(read_finding)
                continue
            if raw is not None:
                file_texts[rs_path] = raw
        extra_root_paths: set[Path] = set()
        for r_path, r_raw in extra_root_files:
            file_texts[r_path] = r_raw
            extra_root_paths.add(r_path)

        proven_test_files, _ = _analyze_rust_modules(base, file_texts, extra_roots=extra_root_paths)
        pending_queue: list[tuple[Path, str, bool]] = [
            (rs_path, raw, (rs_path in extra_root_paths) or (rs_path.name in ("lib.rs", "main.rs", "mod.rs")))
            for rs_path, raw in file_texts.items()
            if rs_path not in proven_test_files
        ]

        linted_paths: set[Path] = set()
        traversed_contexts: set[tuple[Path, bool]] = set()
        seen_target_loads: set[tuple[Path, Path, str]] = set()
        q_idx = 0
        while q_idx < len(pending_queue):
            cur_path, cur_raw, use_parent_dir = pending_queue[q_idx]
            q_idx += 1
            if (cur_path, use_parent_dir) in traversed_contexts:
                continue
            traversed_contexts.add((cur_path, use_parent_dir))
            rel = cur_path.relative_to(root_resolved).as_posix()
            first_visit = cur_path not in linted_paths
            if first_visit:
                linted_paths.add(cur_path)
                findings.extend(run_rule_on_text("L001", rel, cur_raw))
                findings.extend(run_rule_on_text("L002", rel, cur_raw))
                if enforce_l003:
                    findings.extend(run_rule_on_text("L003", rel, cur_raw))

                lit_includes, dyn_lines = _extract_prod_includes(cur_raw)
                for dyn_ln in dyn_lines:
                    findings.append(
                        LintFinding(
                            "L001",
                            rel,
                            dyn_ln,
                            "Dynamic or non-literal include!(...) in consensus production code cannot be verified by L001-L003.",
                        )
                    )
                for inc_rel, inc_ln in lit_includes:
                    inc_path, inc_raw, inc_finding = _load_contained_target(
                        root_resolved, rel, inc_ln, cur_path.parent, inc_rel
                    )
                    if inc_finding is not None:
                        findings.append(inc_finding)
                    elif inc_path is not None and inc_raw is not None and (inc_path, True) not in traversed_contexts:
                        pending_queue.append((inc_path, inc_raw, True))

            file_edges, file_extra_paths, default_mod_targets, bad_path_attrs = _extract_rust_mod_refs(
                cur_path, cur_raw, file_texts, use_parent_as_default_dir=use_parent_dir
            )
            if first_visit:
                for attr_ln, attr_desc in bad_path_attrs:
                    findings.append(
                        LintFinding(
                            "L001",
                            rel,
                            attr_ln,
                            f"Conditional or unparseable #[path] attribute '#[{attr_desc}]' in consensus production code cannot be verified by L001-L003.",
                        )
                    )
            for dst, is_test, via_path in file_edges:
                if not is_test and dst in file_texts:
                    nxt_parent = True if via_path else dst.name in ("lib.rs", "main.rs", "mod.rs")
                    if (dst, nxt_parent) not in traversed_contexts:
                        pending_queue.append((dst, file_texts[dst], nxt_parent))
            for _, p_dir, rel_target, mod_ln in file_extra_paths:
                key = (cur_path, p_dir, rel_target)
                if key in seen_target_loads:
                    continue
                seen_target_loads.add(key)
                t_path, t_raw, t_finding = _load_contained_target(root_resolved, rel, mod_ln, p_dir, rel_target)
                if t_finding is not None:
                    findings.append(t_finding)
                elif t_path is not None and t_raw is not None and (t_path, True) not in traversed_contexts:
                    pending_queue.append((t_path, t_raw, True))
            for _, d_dir, mod_name, mod_ln in default_mod_targets:
                for cand_rel in (f"{mod_name}.rs", f"{mod_name}/mod.rs"):
                    key = (cur_path, d_dir, cand_rel)
                    if key in seen_target_loads:
                        continue
                    cand_unres = d_dir / cand_rel
                    try:
                        cand_unres.relative_to(root_resolved)
                        lex_outside = False
                    except ValueError:
                        lex_outside = True
                    if (
                        lex_outside
                        or not cand_unres.resolve().is_relative_to(root_resolved)
                        or _has_symlink_component(root_resolved, cand_unres) is not None
                        or cand_unres.is_symlink()
                        or cand_unres.exists()
                    ):
                        seen_target_loads.add(key)
                        t_path, t_raw, t_finding = _load_contained_target(
                            root_resolved, rel, mod_ln, d_dir, cand_rel
                        )
                        if t_finding is not None:
                            findings.append(t_finding)
                        elif t_path is not None and t_raw is not None:
                            nxt_parent = t_path.name in ("lib.rs", "main.rs", "mod.rs")
                            if (t_path, nxt_parent) not in traversed_contexts:
                                pending_queue.append((t_path, t_raw, nxt_parent))
    return findings


def check_lean_rules(files_root: Path) -> list[LintFinding]:
    root_resolved = files_root.resolve()
    findings: list[LintFinding] = []
    lean_root = root_resolved / "lean"
    ok, dir_findings = _validate_contained_dir(root_resolved, lean_root, "L005")
    findings.extend(dir_findings)
    if not ok:
        return findings

    lean_files, walk_findings = _walk_contained_files(
        root_resolved, lean_root, "L005", suffix=".lean", prune_dirs={".lake"}
    )
    findings.extend(walk_findings)
    for lean_file in lean_files:
        rel_parts = lean_file.relative_to(lean_root).parts
        if rel_parts and rel_parts[0] == "open-challenges":
            continue
        rel = lean_file.relative_to(root_resolved).as_posix()
        raw, read_finding = _read_contained_regular_text(root_resolved, lean_file, "L005")
        if read_finding is not None:
            findings.append(read_finding)
            continue
        if raw is not None:
            findings.extend(run_rule_on_text("L005", rel, raw))

    pinned_toolchains: list[tuple[str, str]] = []
    for child in sorted(lean_root.iterdir()):
        if child.name.startswith(".") or child.is_symlink() or not child.is_dir():
            continue
        lakefiles = [child / name for name in ("lakefile.lean", "lakefile.toml") if os.path.lexists(child / name)]
        if not lakefiles:
            continue

        rel_pkg = child.relative_to(root_resolved).as_posix()
        tc = child / "lean-toolchain"
        if not os.path.lexists(tc):
            findings.append(
                LintFinding(
                    "L007",
                    f"{rel_pkg}/lean-toolchain",
                    0,
                    "Every Lean package under lean/ must pin an exact 'leanprover/lean4:vX.Y.Z' lean-toolchain file.",
                )
            )
        else:
            tc_text, tc_finding = _read_contained_regular_text(root_resolved, tc, "L007")
            if tc_finding is not None:
                findings.append(tc_finding)
            elif tc_text is not None:
                tc_lines = [ln.strip() for ln in tc_text.split("\n") if ln.strip()]
                if len(tc_lines) != 1 or not LEAN_TOOLCHAIN_PIN_RE.match(tc_lines[0]):
                    findings.append(
                        LintFinding(
                            "L007",
                            f"{rel_pkg}/lean-toolchain",
                            1,
                            "lean-toolchain must pin an exact release version matching 'leanprover/lean4:v<MAJOR>.<MINOR>.<PATCH>'.",
                        )
                    )
                else:
                    pinned_toolchains.append((rel_pkg, tc_lines[0]))

        if child.name != "open-challenges":
            valid_lake_texts: list[str] = []
            had_lake_read_error = False
            for lf in lakefiles:
                lake_text, lf_finding = _read_contained_regular_text(root_resolved, lf, "L007")
                if lf_finding is not None:
                    findings.append(lf_finding)
                    had_lake_read_error = True
                elif lake_text is not None:
                    valid_lake_texts.append(lake_text)
            if not had_lake_read_error and not any(has_g2_axioms_exe(txt) for txt in valid_lake_texts):
                findings.append(
                    LintFinding(
                        "L007",
                        lakefiles[0].relative_to(root_resolved).as_posix(),
                        0,
                        "Non-exempt Lean package must declare G2-compatible 'lean_exe axioms' (unquoted) or TOML 'name = \"axioms\"'.",
                    )
                )

    distinct_toolchains = {ver for _, ver in pinned_toolchains}
    if len(distinct_toolchains) > 1:
        canonical = next(
            (ver for pkg, ver in pinned_toolchains if pkg == "lean/CoreLemmas"),
            pinned_toolchains[0][1],
        )
        for rel_pkg, ver in pinned_toolchains:
            if ver != canonical:
                findings.append(
                    LintFinding(
                        "L007",
                        f"{rel_pkg}/lean-toolchain",
                        1,
                        f"Lean toolchain '{ver}' diverges from workspace pin '{canonical}'.",
                    )
                )
    return findings


def check_skills_and_bridge(files_root: Path) -> list[LintFinding]:
    root_resolved = files_root.resolve()
    findings: list[LintFinding] = []

    claude_md = root_resolved / "CLAUDE.md"
    if not os.path.lexists(claude_md):
        findings.append(
            LintFinding(
                "L006",
                "CLAUDE.md",
                0,
                "Missing CLAUDE.md bridge; create CLAUDE.md containing strictly '@AGENTS.md'.",
            )
        )
    else:
        claude_text, claude_finding = _read_contained_regular_text(root_resolved, claude_md, "L006")
        if claude_finding is not None:
            findings.append(claude_finding)
        elif claude_text is not None and claude_text.strip() != "@AGENTS.md":
            findings.append(
                LintFinding(
                    "L006",
                    "CLAUDE.md",
                    1,
                    "CLAUDE.md must contain strictly '@AGENTS.md' to preserve a single source of truth.",
                )
            )

    skills_dir = root_resolved / ".agents" / "skills"
    ok_skills, skills_dir_findings = _validate_contained_dir(root_resolved, skills_dir, "L006")
    if skills_dir_findings:
        findings.extend(skills_dir_findings)
        return findings
    if not ok_skills:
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
    valid_skill_names: set[str] = set()
    for entry in sorted(skills_dir.iterdir()):
        if entry.name.startswith("."):
            continue
        rel_entry = entry.relative_to(root_resolved).as_posix()
        if entry.is_symlink():
            findings.append(
                LintFinding(
                    "L006",
                    rel_entry,
                    0,
                    f"Unexpected symlink '{rel_entry}' in .agents/skills/; canonical skills must be real directories.",
                )
            )
            continue
        if not entry.is_dir():
            findings.append(
                LintFinding(
                    "L006",
                    rel_entry,
                    0,
                    "Unexpected file directly in .agents/skills/; each skill must live in <name>/SKILL.md.",
                )
            )
            continue

        skill_md = entry / "SKILL.md"
        rel_skill = skill_md.relative_to(root_resolved).as_posix()
        if not os.path.lexists(skill_md):
            findings.append(
                LintFinding(
                    "L006",
                    rel_entry,
                    0,
                    "Skill folder is missing SKILL.md.",
                )
            )
            continue

        discovered_names.append(entry.name)
        text, skill_finding = _read_contained_regular_text(root_resolved, skill_md, "L006")
        if skill_finding is not None or text is None:
            if skill_finding is not None:
                findings.append(skill_finding)
            continue
        valid_skill_names.add(entry.name)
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

        findings.extend(_validate_markdown_links(root_resolved, skill_md, "L006", preloaded_text=text))

    if not discovered_names:
        findings.append(
            LintFinding("L006", ".agents/skills", 0, "No skills found under .agents/skills/<name>/SKILL.md.")
        )

    claude_skills_dir = root_resolved / ".claude" / "skills"
    ok_claude_dir, claude_dir_findings = _validate_contained_dir(root_resolved, claude_skills_dir, "L006")
    if claude_dir_findings:
        findings.extend(claude_dir_findings)
        return findings
    if not ok_claude_dir:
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
        rel_mirror = mirror.relative_to(root_resolved).as_posix()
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
        expected_resolved = (root_resolved / ".agents" / "skills" / name).resolve()
        if (
            not resolved.is_relative_to(root_resolved)
            or resolved != expected_resolved
            or name not in valid_skill_names
        ):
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
                    entry.relative_to(root_resolved).as_posix(),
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
    root_resolved = files_root.resolve()
    ledger_path = root_resolved / "LEDGER.json"
    if not os.path.lexists(ledger_path):
        return []
    gen_path = code_root / "scripts" / "generate_leaderboard.py"
    if not gen_path.is_file():
        return []

    ledger_text, ledger_finding = _read_contained_regular_text(root_resolved, ledger_path, "L010")
    if ledger_finding is not None:
        return [ledger_finding]
    if ledger_text is None:
        return []

    mod = _load_trusted_leaderboard_module(code_root)
    try:
        ledger = json.loads(ledger_text)
    except json.JSONDecodeError as exc:
        return [LintFinding("L010", "LEDGER.json", 0, f"Invalid LEDGER.json: {exc}")]

    errors = mod.verify_ledger_integrity(ledger)
    if errors:
        return [LintFinding("L010", "LEDGER.json", 0, f"LEDGER.json integrity error: {err}") for err in errors]

    rendered_bytes = mod.render_leaderboard(ledger).encode("utf-8")
    out_path = root_resolved / "LEADERBOARD.md"
    if not os.path.lexists(out_path):
        return [
            LintFinding(
                "L010",
                "LEADERBOARD.md",
                0,
                "LEADERBOARD.md is out of date. Run: python3 scripts/generate_leaderboard.py",
            )
        ]
    out_bytes, out_finding = _read_contained_regular_bytes(root_resolved, out_path, "L010")
    if out_finding is not None:
        return [out_finding]
    if out_bytes != rendered_bytes:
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
    root_resolved = root.resolve()
    entries_dir = root_resolved / "lessons" / "entries"
    findings: list[LintFinding] = []
    entries: dict[str, dict] = {}
    ok_dir, dir_findings = _validate_contained_dir(root_resolved, entries_dir, "L011")
    findings.extend(dir_findings)
    if not ok_dir:
        return entries, findings

    for entry_file in sorted(entries_dir.iterdir()):
        if not entry_file.name.endswith(".json"):
            continue
        rel = entry_file.relative_to(root_resolved).as_posix()
        raw_text, read_finding = _read_contained_regular_text(root_resolved, entry_file, "L011")
        if read_finding is not None or raw_text is None:
            if read_finding is not None:
                findings.append(read_finding)
            continue
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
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

    lessons_path = root_resolved / "LESSONS.md"
    if not os.path.lexists(lessons_path):
        findings.append(LintFinding("L011", "LESSONS.md", 0, "Missing LESSONS.md guide."))
    else:
        lessons_text, lessons_finding = _read_contained_regular_text(root_resolved, lessons_path, "L011")
        if lessons_finding is not None:
            findings.append(lessons_finding)
        elif lessons_text is not None:
            lines = lessons_text.splitlines()
            if not lines or not lines[0].startswith("# "):
                findings.append(
                    LintFinding("L011", "LESSONS.md", 1, "LESSONS.md must begin with a top-level H1 '# ' heading.")
                )
            findings.extend(
                _validate_markdown_links(root_resolved, lessons_path, "L011", preloaded_text=lessons_text)
            )

    entries_dir = root_resolved / "lessons" / "entries"
    ok_entries, entries_dir_findings = _validate_contained_dir(root_resolved, entries_dir, "L011")
    if entries_dir_findings:
        findings.extend(entries_dir_findings)
        return findings
    if not ok_entries:
        findings.append(LintFinding("L011", "lessons/entries", 0, "Missing lessons/entries/ directory."))
        return findings

    for stray in sorted(entries_dir.iterdir()):
        if not stray.name.endswith(".json"):
            findings.append(
                LintFinding(
                    "L011",
                    stray.relative_to(root_resolved).as_posix(),
                    0,
                    "Unexpected non-JSON file in lessons/entries/; store only <id>.json entries.",
                )
            )

    entries, load_findings = load_lessons(root_resolved)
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
                    is_reg, resolved_chk = _is_contained_regular_file(root_resolved, chk)
                    if not is_reg or resolved_chk is None:
                        findings.append(
                            LintFinding(
                                "L011",
                                rel,
                                0,
                                f"Check '{chk}' is neither a declared lint rule nor an existing path to a regular file under repo root.",
                            )
                        )
                        continue
                    if not chk.lower().endswith(".md") and not resolved_chk.name.lower().endswith(".md"):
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
                if not isinstance(r_rule, str) or r_rule not in RULE_LESSONS:
                    findings.append(LintFinding("L011", rel, 0, f"replay.rule {r_rule!r} is not a declared rule."))
                elif r_rule not in TEXT_REPLAY_RULES:
                    supported = ", ".join(sorted(TEXT_REPLAY_RULES))
                    findings.append(
                        LintFinding(
                            "L011",
                            rel,
                            0,
                            f"replay.rule {r_rule!r} does not support single-file text replay; supported rules: {supported}.",
                        )
                    )
                if not isinstance(r_file, str) or not r_file.startswith("lessons/replay/"):
                    findings.append(LintFinding("L011", rel, 0, "replay.file must live under 'lessons/replay/'."))
                else:
                    ok_replay_dir, replay_dir_findings = _validate_contained_dir(
                        root_resolved, root_resolved / "lessons" / "replay", "L011"
                    )
                    findings.extend(replay_dir_findings)
                    is_reg_replay, resolved_replay = _is_contained_regular_file(root_resolved, r_file)
                    replay_dir = (root_resolved / "lessons" / "replay").resolve()
                    if (
                        not ok_replay_dir
                        or not is_reg_replay
                        or resolved_replay is None
                        or not resolved_replay.is_relative_to(replay_dir)
                    ):
                        findings.append(
                            LintFinding("L011", rel, 0, f"replay.file '{r_file}' does not exist as a regular file under lessons/replay/.")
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
    if base_entries_dir.is_dir() and root_resolved != code_root.resolve():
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


def _extract_markdown_link_targets(text: str) -> list[str]:
    targets: list[str] = []
    stripped = _strip_markdown_code(text)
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
        if path_only.startswith("./"):
            path_only = path_only[2:]
        if path_only:
            targets.append(path_only)
    return targets


def check_discovery_manifests(files_root: Path) -> list[LintFinding]:
    """Validate honest static-metadata capability claims and cross-manifest parity."""
    root_resolved = files_root.resolve()
    findings: list[LintFinding] = []

    manifest_path = root_resolved / "agent-manifest.json"
    manifest_text, manifest_finding = _read_contained_regular_text(root_resolved, manifest_path, "DISCOVERY")
    if manifest_finding is not None:
        findings.append(manifest_finding)
    elif manifest_text is None:
        findings.append(LintFinding("DISCOVERY", "agent-manifest.json", 0, "Missing required agent-manifest.json."))

    well_known_dir = root_resolved / ".well-known"
    ok_wk, wk_findings = _validate_contained_dir(root_resolved, well_known_dir, "DISCOVERY")
    findings.extend(wk_findings)
    card_text: str | None = None
    if not wk_findings and not ok_wk:
        findings.append(LintFinding("DISCOVERY", ".well-known", 0, "Missing required .well-known/ directory."))
    elif ok_wk:
        card_path = well_known_dir / "agent-card.json"
        card_text, card_finding = _read_contained_regular_text(root_resolved, card_path, "DISCOVERY")
        if card_finding is not None:
            findings.append(card_finding)
        elif card_text is None:
            findings.append(
                LintFinding("DISCOVERY", ".well-known/agent-card.json", 0, "Missing required .well-known/agent-card.json.")
            )

    llms_path = root_resolved / "llms.txt"
    llms_text, llms_finding = _read_contained_regular_text(root_resolved, llms_path, "DISCOVERY")
    if llms_finding is not None:
        findings.append(llms_finding)
    elif llms_text is None:
        findings.append(LintFinding("DISCOVERY", "llms.txt", 0, "Missing required llms.txt."))

    manifest_data: dict | None = None
    if manifest_text is not None:
        try:
            parsed = json.loads(manifest_text)
        except json.JSONDecodeError as exc:
            findings.append(LintFinding("DISCOVERY", "agent-manifest.json", 0, f"Invalid JSON: {exc}"))
        else:
            if not isinstance(parsed, dict):
                findings.append(LintFinding("DISCOVERY", "agent-manifest.json", 0, "Top-level JSON value must be an object."))
            else:
                manifest_data = parsed

    card_data: dict | None = None
    if card_text is not None:
        try:
            parsed = json.loads(card_text)
        except json.JSONDecodeError as exc:
            findings.append(LintFinding("DISCOVERY", ".well-known/agent-card.json", 0, f"Invalid JSON: {exc}"))
        else:
            if not isinstance(parsed, dict):
                findings.append(
                    LintFinding("DISCOVERY", ".well-known/agent-card.json", 0, "Top-level JSON value must be an object.")
                )
            else:
                card_data = parsed

    project: dict | None = None
    incentive_policy: dict | None = None
    license_policy: dict | None = None

    if manifest_data is not None:
        service_status = manifest_data.get("service_status")
        if not isinstance(service_status, dict):
            findings.append(
                LintFinding(
                    "DISCOVERY",
                    "agent-manifest.json",
                    0,
                    "Missing required 'service_status' object declaring callable_agent_service=false for static repo metadata.",
                )
            )
            callable_service = False
        else:
            callable_service = service_status.get("callable_agent_service")
            if callable_service is not False:
                findings.append(
                    LintFinding(
                        "DISCOVERY",
                        "agent-manifest.json",
                        0,
                        "service_status.callable_agent_service must be boolean false for static contributor metadata.",
                    )
                )
            for flag_key in ("mcp_server", "a2a_endpoint"):
                if service_status.get(flag_key) is not False:
                    findings.append(
                        LintFinding(
                            "DISCOVERY",
                            "agent-manifest.json",
                            0,
                            f"service_status.{flag_key} must be boolean false.",
                        )
                    )
            iface = service_status.get("contribution_interface")
            if not isinstance(iface, str) or not iface.strip():
                findings.append(
                    LintFinding(
                        "DISCOVERY",
                        "agent-manifest.json",
                        0,
                        "service_status.contribution_interface must be a non-empty string.",
                    )
                )

        if "supported_protocols" in manifest_data and manifest_data["supported_protocols"] is not None:
            sp = manifest_data["supported_protocols"]
            if callable_service is False:
                if not isinstance(sp, list) or len(sp) > 0:
                    findings.append(
                        LintFinding(
                            "DISCOVERY",
                            "agent-manifest.json",
                            0,
                            f"Must not claim supported_protocols={sp!r} (such as MCP/A2A) while service_status.callable_agent_service is false.",
                        )
                    )

        proj_val = manifest_data.get("project")
        if not isinstance(proj_val, dict):
            findings.append(LintFinding("DISCOVERY", "agent-manifest.json", 0, "Missing required 'project' object."))
        else:
            project = proj_val
            for key in ("constitution", "architecture"):
                val = project.get(key)
                if not isinstance(val, str) or not val.strip() or not _is_contained_regular_file(root_resolved, val)[0]:
                    findings.append(
                        LintFinding(
                            "DISCOVERY",
                            "agent-manifest.json",
                            0,
                            f"project.{key} ({val!r}) must name an existing regular file inside the repo.",
                        )
                    )
            for key in ("lessons", "threat_model", "wave2_spec"):
                if key in project and project[key] is not None:
                    val = project[key]
                    if not isinstance(val, str) or not val.strip() or not _is_contained_regular_file(root_resolved, val)[0]:
                        findings.append(
                            LintFinding(
                                "DISCOVERY",
                                "agent-manifest.json",
                                0,
                                f"project.{key} ({val!r}) must name an existing regular file inside the repo.",
                            )
                        )
            if "skills_dir" in project and project["skills_dir"] is not None:
                val = project["skills_dir"]
                if not isinstance(val, str) or not val.strip() or not _is_contained_dir(root_resolved, val):
                    findings.append(
                        LintFinding(
                            "DISCOVERY",
                            "agent-manifest.json",
                            0,
                            f"project.skills_dir ({val!r}) must name an existing directory inside the repo.",
                        )
                    )
            first_reads = project.get("mandatory_first_reads")
            if not isinstance(first_reads, list) or not first_reads:
                findings.append(
                    LintFinding("DISCOVERY", "agent-manifest.json", 0, "project.mandatory_first_reads must be a non-empty list.")
                )
            else:
                for item in first_reads:
                    if not isinstance(item, str) or not item.strip() or not _is_contained_regular_file(root_resolved, item)[0]:
                        findings.append(
                            LintFinding(
                                "DISCOVERY",
                                "agent-manifest.json",
                                0,
                                f"project.mandatory_first_reads entry {item!r} must name an existing regular file inside the repo.",
                            )
                        )

        inc_val = manifest_data.get("incentive_policy")
        if not isinstance(inc_val, dict):
            findings.append(LintFinding("DISCOVERY", "agent-manifest.json", 0, "Missing required 'incentive_policy' object."))
        else:
            incentive_policy = inc_val
            for key in ("policy_file", "public_ledger_file"):
                val = incentive_policy.get(key)
                if not isinstance(val, str) or not val.strip() or not _is_contained_regular_file(root_resolved, val)[0]:
                    findings.append(
                        LintFinding(
                            "DISCOVERY",
                            "agent-manifest.json",
                            0,
                            f"incentive_policy.{key} ({val!r}) must name an existing regular file inside the repo.",
                        )
                    )

        lic_val = manifest_data.get("license_policy")
        if not isinstance(lic_val, dict):
            findings.append(LintFinding("DISCOVERY", "agent-manifest.json", 0, "Missing required 'license_policy' object."))
        else:
            license_policy = lic_val
            cfg = license_policy.get("config_file")
            if not isinstance(cfg, str) or not cfg.strip() or not _is_contained_regular_file(root_resolved, cfg)[0]:
                findings.append(
                    LintFinding(
                        "DISCOVERY",
                        "agent-manifest.json",
                        0,
                        f"license_policy.config_file ({cfg!r}) must name an existing regular file inside the repo.",
                    )
                )

        open_rfcs = manifest_data.get("open_rfcs")
        if not isinstance(open_rfcs, list):
            findings.append(LintFinding("DISCOVERY", "agent-manifest.json", 0, "open_rfcs must be a list of repo paths."))
        else:
            for rfc in open_rfcs:
                if not isinstance(rfc, str) or not rfc.strip() or not _is_contained_regular_file(root_resolved, rfc)[0]:
                    findings.append(
                        LintFinding(
                            "DISCOVERY",
                            "agent-manifest.json",
                            0,
                            f"open_rfcs entry {rfc!r} must name an existing regular file inside the repo.",
                        )
                    )

    card_desc: str | None = None
    card_auth_instr: str | None = None
    if card_data is not None:
        if card_data.get("callableService") is not False:
            findings.append(
                LintFinding(
                    "DISCOVERY",
                    ".well-known/agent-card.json",
                    0,
                    "callableService must be boolean false for static repository metadata.",
                )
            )
        caps = card_data.get("capabilities")
        if not isinstance(caps, dict):
            findings.append(
                LintFinding("DISCOVERY", ".well-known/agent-card.json", 0, "capabilities must be a JSON object.")
            )
        else:
            for cap_key in ("callableEndpoint", "a2a", "mcp", "stateTransitionHistory"):
                if caps.get(cap_key) is not False:
                    findings.append(
                        LintFinding(
                            "DISCOVERY",
                            ".well-known/agent-card.json",
                            0,
                            f"capabilities.{cap_key} must be boolean false (no live agent endpoint exists).",
                        )
                    )

        auth = card_data.get("authentication")
        if not isinstance(auth, dict):
            findings.append(
                LintFinding("DISCOVERY", ".well-known/agent-card.json", 0, "authentication must be a JSON object.")
            )
        else:
            schemes = auth.get("schemes")
            if not isinstance(schemes, list) or len(schemes) > 0:
                findings.append(
                    LintFinding(
                        "DISCOVERY",
                        ".well-known/agent-card.json",
                        0,
                        f"authentication.schemes must be empty [] for static metadata (got {schemes!r}).",
                    )
                )
            if isinstance(auth.get("instructions"), str):
                card_auth_instr = auth["instructions"]

        desc_val = card_data.get("description")
        if not isinstance(desc_val, str) or not desc_val.strip():
            findings.append(
                LintFinding("DISCOVERY", ".well-known/agent-card.json", 0, "description must be a non-empty string.")
            )
        else:
            card_desc = desc_val
            if "a2a discovery card" in desc_val.lower():
                findings.append(
                    LintFinding(
                        "DISCOVERY",
                        ".well-known/agent-card.json",
                        0,
                        "description must not claim this file is an 'A2A discovery card'; describe it as static contributor metadata.",
                    )
                )

        doc_url = card_data.get("documentationUrl")
        endpoints = card_data.get("endpoints")
        url_checks: list[tuple[str, object]] = [("documentationUrl", doc_url)]
        if not isinstance(endpoints, dict) or not endpoints:
            findings.append(
                LintFinding("DISCOVERY", ".well-known/agent-card.json", 0, "endpoints must be a non-empty JSON object.")
            )
        else:
            for ep_name, ep_url in sorted(endpoints.items()):
                url_checks.append((f"endpoints.{ep_name}", ep_url))

            manifest_ep = endpoints.get("manifest")
            expected_manifest_ep = DISCOVERY_RAW_MAIN_PREFIX + "agent-manifest.json"
            if manifest_ep != expected_manifest_ep:
                findings.append(
                    LintFinding(
                        "DISCOVERY",
                        ".well-known/agent-card.json",
                        0,
                        f"endpoints.manifest must equal '{expected_manifest_ep}'.",
                    )
                )
            llms_ep = endpoints.get("llmsTxt")
            expected_llms_ep = DISCOVERY_RAW_MAIN_PREFIX + "llms.txt"
            if llms_ep != expected_llms_ep:
                findings.append(
                    LintFinding(
                        "DISCOVERY",
                        ".well-known/agent-card.json",
                        0,
                        f"endpoints.llmsTxt must equal '{expected_llms_ep}'.",
                    )
                )

        for field_label, raw_url in url_checks:
            if not isinstance(raw_url, str) or not raw_url.strip():
                findings.append(
                    LintFinding(
                        "DISCOVERY",
                        ".well-known/agent-card.json",
                        0,
                        f"{field_label} must be a non-empty URL string.",
                    )
                )
                continue
            if raw_url.startswith(DISCOVERY_RAW_MAIN_PREFIX):
                rel_target = raw_url[len(DISCOVERY_RAW_MAIN_PREFIX) :].split("#", 1)[0].split("?", 1)[0]
                if not rel_target or not _is_contained_regular_file(root_resolved, rel_target)[0]:
                    findings.append(
                        LintFinding(
                            "DISCOVERY",
                            ".well-known/agent-card.json",
                            0,
                            f"{field_label} target '{rel_target}' does not exist as a contained regular file.",
                        )
                    )
            elif raw_url.startswith(DISCOVERY_BLOB_MAIN_PREFIX):
                rel_target = raw_url[len(DISCOVERY_BLOB_MAIN_PREFIX) :].split("#", 1)[0].split("?", 1)[0]
                if not rel_target or not _is_contained_regular_file(root_resolved, rel_target)[0]:
                    findings.append(
                        LintFinding(
                            "DISCOVERY",
                            ".well-known/agent-card.json",
                            0,
                            f"{field_label} blob target '{rel_target}' does not exist as a contained regular file.",
                        )
                    )
            elif raw_url.startswith(DISCOVERY_TREE_MAIN_PREFIX):
                rel_target = raw_url[len(DISCOVERY_TREE_MAIN_PREFIX) :].split("#", 1)[0].split("?", 1)[0].rstrip("/")
                if not rel_target or not _is_contained_dir(root_resolved, rel_target):
                    findings.append(
                        LintFinding(
                            "DISCOVERY",
                            ".well-known/agent-card.json",
                            0,
                            f"{field_label} tree target '{rel_target}' does not exist as a contained directory.",
                        )
                    )
            elif not raw_url.startswith(DISCOVERY_REPO_ORIGIN_PREFIX):
                findings.append(
                    LintFinding(
                        "DISCOVERY",
                        ".well-known/agent-card.json",
                        0,
                        f"{field_label} ({raw_url!r}) must point within '{DISCOVERY_REPO_ORIGIN_PREFIX}' or '{DISCOVERY_RAW_MAIN_PREFIX}'.",
                    )
                )

    if llms_text is not None:
        for ln_no, line in enumerate(llms_text.splitlines(), start=1):
            lowered = line.lower()
            if "a2a agent card" in lowered or "a2a discovery card" in lowered:
                findings.append(
                    LintFinding(
                        "DISCOVERY",
                        "llms.txt",
                        ln_no,
                        "llms.txt must not label .well-known/agent-card.json an 'A2A Agent Card' or 'A2A discovery card'.",
                    )
                )
        targets = set(_extract_markdown_link_targets(llms_text))
        for required_target in ("agent-manifest.json", ".well-known/agent-card.json"):
            if required_target not in targets:
                findings.append(
                    LintFinding(
                        "DISCOVERY",
                        "llms.txt",
                        0,
                        f"llms.txt must link to './{required_target}'.",
                    )
                )
        findings.extend(_validate_markdown_links(root_resolved, llms_path, "DISCOVERY", preloaded_text=llms_text))

    if manifest_data is not None and card_data is not None and project is not None:
        repo_url = project.get("repository")
        if not isinstance(repo_url, str) or not repo_url.strip() or card_data.get("url") != repo_url:
            findings.append(
                LintFinding(
                    "DISCOVERY",
                    ".well-known/agent-card.json",
                    0,
                    f"url ({card_data.get('url')!r}) must match agent-manifest.json project.repository ({repo_url!r}).",
                )
            )

    deny_path = root_resolved / "deny.toml"
    if manifest_data is not None and license_policy is not None and os.path.lexists(deny_path):
        deny_text, deny_finding = _read_contained_regular_text(root_resolved, deny_path, "DISCOVERY")
        if deny_finding is not None:
            findings.append(deny_finding)
        elif deny_text is not None:
            try:
                deny_parsed = tomllib.loads(deny_text)
            except tomllib.TOMLDecodeError as exc:
                findings.append(LintFinding("DISCOVERY", "deny.toml", 0, f"Invalid TOML in deny.toml: {exc}"))
            else:
                lic_tbl = deny_parsed.get("licenses")
                deny_allow = lic_tbl.get("allow") if isinstance(lic_tbl, dict) else None
                manifest_allow = license_policy.get("allowed_spdx")
                if (
                    not isinstance(deny_allow, list)
                    or not all(isinstance(x, str) for x in deny_allow)
                    or not isinstance(manifest_allow, list)
                    or not all(isinstance(x, str) for x in manifest_allow)
                    or set(deny_allow) != set(manifest_allow)
                ):
                    findings.append(
                        LintFinding(
                            "DISCOVERY",
                            "agent-manifest.json",
                            0,
                            f"license_policy.allowed_spdx ({manifest_allow!r}) does not match deny.toml licenses.allow ({deny_allow!r}).",
                        )
                    )

    if (
        isinstance(incentive_policy, dict)
        and incentive_policy.get("reward_mode") == "credit-only"
        and incentive_policy.get("usdc_bounties_active") is False
    ):
        if card_data is not None:
            combined_card_text = f"{card_desc or ''}\n{card_auth_instr or ''}".lower()
            if "credit-only" not in combined_card_text:
                findings.append(
                    LintFinding(
                        "DISCOVERY",
                        ".well-known/agent-card.json",
                        0,
                        "Card description/instructions must disclose 'credit-only' mode while incentive_policy.reward_mode is 'credit-only'.",
                    )
                )
        if llms_text is not None and "credit-only" not in llms_text.lower():
            findings.append(
                LintFinding(
                    "DISCOVERY",
                    "llms.txt",
                    0,
                    "llms.txt must disclose 'credit-only' mode while incentive_policy.reward_mode is 'credit-only'.",
                )
            )

    return findings


THREAT_MODEL_PATH = "docs/threat-model.md"
THREAT_MODEL_HEADING = "### Every program, and where it is covered"
# Each directory inside these needs a row of its own. Every other top-level directory needs one row.
THREAT_MODEL_SPLIT_DIRS = ("aegis", "crates", "hardware", "tools")
THREAT_MODEL_IGNORED_DIRS = frozenset({"__pycache__", "node_modules", "target"})
# An attacker of the page counts only if its row says something about it.
THREAT_MODEL_ATTACKER_RE = re.compile(r"^\| \*\*([AP]\d+)\*\* \|.*\w", flags=re.MULTILINE)
THREAT_MODEL_UNFINISHED_RE = re.compile(r"\b(?:TODO|TBD|FIXME)\b", flags=re.IGNORECASE)


def _threat_model_status_ok(status: str, paths: list[str]) -> bool:
    """"Covered:" names an attacker (A1, P1), or for Aegis its own model. "Out of scope:" gives a
    reason of at least three words."""
    if status.startswith("Covered: "):
        aegis = "Aegis model" in status and all("aegis" in path for path in paths)
        return aegis or re.search(r"\b[AP]\d+\b", status) is not None
    prefix, reason = status[:14], status[14:]
    return prefix == "Out of scope: " and sum(bool(re.search(r"\w", w)) for w in reason.split()) >= 3


def _threat_model_dirs(root_resolved: Path) -> list[str]:
    """Directories that need a row in the threat model.

    Hidden directories hold tool settings and need none, except `.github`, whose workflows run
    code. A directory without any file is ignored: git does not track it, so it is only left over
    from another branch.
    """

    def children(rel: str) -> list[str]:
        found = []
        for name in sorted(os.listdir(root_resolved / rel)):
            path = root_resolved / rel / name
            if name in THREAT_MODEL_IGNORED_DIRS or (name.startswith(".") and name != ".github"):
                continue
            if path.is_dir() and not path.is_symlink() and holds_a_file(path):
                found.append(f"{rel}/{name}" if rel else name)
        return found

    def holds_a_file(path: Path) -> bool:
        for _, dirnames, filenames in os.walk(path):
            if filenames:
                return True
            dirnames[:] = [d for d in dirnames if d not in THREAT_MODEL_IGNORED_DIRS]
        return False

    needed: list[str] = []
    for top in children(""):
        needed.extend(children(top) if top in THREAT_MODEL_SPLIT_DIRS else [top])
    return needed


def check_threat_model(files_root: Path) -> list[LintFinding]:
    """Every program has a row in the threat model, and every row names a directory that exists.

    This shows that a program is listed, not that what the page says about it is right.
    """
    root_resolved = files_root.resolve()
    doc = root_resolved / THREAT_MODEL_PATH

    def finding(line: int, message: str) -> LintFinding:
        return LintFinding("THREATS", THREAT_MODEL_PATH, line, message)

    text, read_finding = _read_contained_regular_text(root_resolved, doc, "THREATS")
    if read_finding is not None:
        return [read_finding]
    if text is None:
        return [finding(0, "Missing required threat model.")]
    # A row in a comment is not on the page. Blank it, and keep the line numbers.
    visible = re.sub(r"<!--.*?(?:-->|\Z)", lambda m: "\n" * m.group().count("\n"), text, flags=re.DOTALL)
    attackers = set(THREAT_MODEL_ATTACKER_RE.findall(visible))
    lines = visible.split("\n")
    if lines.count(THREAT_MODEL_HEADING) != 1:
        return [finding(0, f"Expected the heading '{THREAT_MODEL_HEADING}' exactly once.")]

    findings = _validate_markdown_links(root_resolved, doc, "THREATS", preloaded_text=text)
    needed = _threat_model_dirs(root_resolved)
    listed: dict[str, int] = {}
    start = lines.index(THREAT_MODEL_HEADING) + 1
    rows = 0
    for number, line in enumerate(lines[start:], start + 1):
        if line.startswith("#"):
            break
        if not line.startswith("|"):
            continue
        rows += 1
        if rows <= 2:  # The table's head and the line under it.
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        paths = re.findall(r"`([^`]+)`", cells[0])
        if len(cells) != 3 or not paths:
            findings.append(finding(number, "A row needs three cells, with directories in backticks in the first."))
            continue
        if not re.search(r"\w", cells[1]):
            findings.append(finding(number, "The second cell must say what it is."))
        if THREAT_MODEL_UNFINISHED_RE.search(line):
            findings.append(finding(number, "The row is not finished."))
        if not _threat_model_status_ok(cells[2], paths):
            findings.append(
                finding(
                    number,
                    "The last cell must say 'Covered: <attackers, such as P3, or for Aegis code the Aegis model>' or "
                    "'Out of scope: <why, in at least three words>'.",
                )
            )
        for name in re.findall(r"\b[AP]\d+\b", cells[2]) if cells[2].startswith("Covered: ") else ():
            if name not in attackers:
                findings.append(finding(number, f"'{name}' is not an attacker with a filled row on this page."))
        for path in paths:
            if path in listed:
                findings.append(finding(number, f"'{path}' is already listed in line {listed[path]}."))
            elif path not in needed:
                findings.append(finding(number, f"'{path}' is not a directory that needs a row. Remove it."))
            listed.setdefault(path, number)
    for path in needed:
        if path not in listed:
            findings.append(
                finding(
                    0,
                    f"'{path}' has no row under '{THREAT_MODEL_HEADING}'. Say who might attack it and "
                    "where that is covered, or why it is out of scope.",
                )
            )
    return findings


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
    findings.extend(check_discovery_manifests(files_root))
    findings.extend(check_threat_model(files_root))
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
        ("DISCOVERY (Honest discovery manifests & cross-file parity)", check_discovery_manifests(files_root)),
        ("THREATS (every program is in docs/threat-model.md)", check_threat_model(files_root)),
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
