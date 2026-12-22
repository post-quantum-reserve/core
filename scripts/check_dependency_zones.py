#!/usr/bin/env python3
"""Enforce the Two-Zone Workspace Dependency Firewall (#86 §1, ARCHITECTURE.md §3, RFC-005 §2.3).

Reads Cargo manifests (`Cargo.toml`, any `.cargo/config.toml`) and `Cargo.lock` with Python 3.11+
`tomllib` only — never running `cargo` — and fails closed on anything it cannot classify:

  - Zone 1 (`crates/core-types`): zero dependencies of any kind (including `dependencies`,
    `dev-dependencies`, `build-dependencies`, and `[target.<cfg>.*dependencies]`), no `build.rs` or
    `package.build` script, no `[patch]` or `[replace]` entry touching `core-types`, no
    dependencies on `core-types` in `Cargo.lock`, and `#![forbid(unsafe_code)]` at the crate root
    (`src/lib.rs`).
  - Zone 2 (`crates/crypto-diff`, and `crates/node` if present): every direct dependency (including
    renamed `package = "..."` and `workspace = true` entries) must resolve unambiguously in
    `Cargo.lock`, and nothing in the crate's full `Cargo.lock` transitive closure may match the
    banned AI / MCP / A2A / LLM / evaluator name-part patterns. Prints each Zone 2 crate's
    transitive dependency count to stdout.

    python3 -I scripts/check_dependency_zones.py [--root <repo>]
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
import sys
import tomllib

DEFAULT_ROOT = Path(__file__).resolve().parent.parent

ZONE1_CRATE = ("crates/core-types", "core-types")
# Zone 2 crates: (relative directory, expected Cargo package name, required_now).
ZONE2_CRATES = (
    ("crates/crypto-diff", "crypto-diff", True),
    ("crates/node", "node", False),
)

DEP_TABLE_KEYS = ("dependencies", "dev-dependencies", "build-dependencies")

# Allowed top-level keys in Cargo manifests so unrecognised dependency-bearing tables fail closed.
ALLOWED_WORKSPACE_ROOT_KEYS = frozenset({"workspace", "profile", "patch", "replace"})
ALLOWED_CRATE_MANIFEST_KEYS = frozenset(
    {
        "package",
        "lib",
        "bin",
        "example",
        "test",
        "bench",
        "features",
        "lints",
        "badges",
        *DEP_TABLE_KEYS,
        "target",
        "patch",
        "replace",
    }
)
ALLOWED_ZONE1_MANIFEST_KEYS = frozenset({"package", "lib", "lints"})
ALLOWED_ZONE1_PACKAGE_KEYS = frozenset(
    {
        "name",
        "version",
        "edition",
        "license",
        "license-file",
        "repository",
        "description",
        "readme",
        "homepage",
        "documentation",
        "keywords",
        "categories",
        "authors",
        "rust-version",
        "publish",
        "autotests",
        "autobenches",
        "autoexamples",
        "autobins",
    }
)

# Single commented list of banned whole name parts for Zone 2 transitive dependencies
# (RFC-005 §2.3, RFC-006 §1.2, issue #86 §1 & #357). Crate names are split on '-' and '_'
# into lowercase tokens and matched against whole parts so ordinary crates (e.g. `rayon`,
# `tokio`, `sha2`, `bumpalo`, `walkdir`, `trait`, `domain`, `main`) are never caught.
BANNED_ZONE2_NAME_PARTS: tuple[str, ...] = (
    # General AI / LLM / ML inference & agent frameworks
    "ai",          # general AI SDKs (e.g. rig-ai, genai, vercel-ai)
    "llm",         # LLM client / runtime crates (e.g. llm, llm-chain)
    "llms",        # plural LLM crates
    "lm",          # language-model crates (e.g. lm-studio)
    "genai",       # generative-AI client crates
    "openai",      # OpenAI API SDKs (e.g. async-openai, openai-api-rs)
    "chatgpt",     # ChatGPT client crates
    "gpt",         # GPT model/client crates
    "anthropic",   # Anthropic API SDKs (e.g. anthropic-sdk)
    "claude",      # Claude client/agent crates
    "gemini",      # Google Gemini SDKs
    "gemma",       # Gemma model crates
    "vertexai",    # Google Vertex AI SDKs
    "ollama",      # Ollama local LLM client crates (e.g. ollama-rs)
    "llamacpp",    # llama.cpp bindings
    "llama",       # Llama model/inference crates
    "mistral",     # Mistral SDKs / mistral.rs
    "mistralrs",   # mistral.rs inference engine
    "deepseek",    # DeepSeek SDKs
    "qwen",        # Qwen model/client crates
    "grok",        # xAI Grok SDKs
    "xai",         # xAI client crates
    "cohere",      # Cohere API SDKs
    "openrouter",  # OpenRouter client crates
    "bedrock",     # AWS Bedrock LLM SDKs (e.g. aws-sdk-bedrockruntime)
    "bedrockruntime",  # AWS Bedrock runtime crate token
    "huggingface",  # Hugging Face hub / inference crates (e.g. hf-hub/huggingface)
    "transformers",  # Transformer model inference crates
    "candle",      # Hugging Face Candle ML/LLM tensor & model crates
    "ort",         # ONNX Runtime inference bindings
    "onnx",        # ONNX model runtime crates
    "gguf",        # GGUF quantized LLM weight readers
    "ggml",        # GGML tensor/LLM runtime bindings
    "tiktoken",    # OpenAI BPE tokenizer crates (e.g. tiktoken-rs)
    "tokenizers",  # LLM tokenizer crates
    "langchain",   # LangChain orchestration crates
    "autogen",     # AutoGen multi-agent framework crates
    "rig",         # Rig LLM agent framework (rig-core)
    # Agent protocols: Model Context Protocol (MCP) & Agent-to-Agent (A2A)
    "mcp",         # Model Context Protocol SDKs/servers/clients
    "rmcp",        # Rust MCP SDK
    "fastmcp",     # FastMCP crates
    "a2a",         # Agent-to-Agent protocol crates
    # Out-of-process RFC-005 upgrade evaluators & prompt harnesses
    "evaluator",   # RFC-005 upgrade evaluator crates
    "evaluators",  # plural evaluator crates
    "evals",       # LLM eval harness crates
)
BANNED_ZONE2_PART_SET = frozenset(BANNED_ZONE2_NAME_PARTS)

CRATE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
FORBID_UNSAFE_INNER_ATTR_RE = re.compile(
    r"#!\s*\[\s*forbid\s*\(\s*(?:[A-Za-z_][A-Za-z0-9_:]*\s*,\s*)*unsafe_code"
    r"(?:\s*,\s*[A-Za-z_][A-Za-z0-9_:]*)*\s*,?\s*\)\s*\]"
)


class FirewallError(Exception):
    """One deterministic violation of the Two-Zone Workspace Dependency Firewall."""


def show(value: str) -> str:
    return json.dumps(value)


def canonical_crate_name(name: str) -> str:
    return name.replace("-", "_").lower()


def name_parts(crate_name: str) -> list[str]:
    if not CRATE_NAME_RE.fullmatch(crate_name):
        raise FirewallError(f"unclassifiable crate name {show(crate_name)}")
    parts = [part for part in re.split(r"[-_]+", crate_name.lower()) if part]
    if not parts:
        raise FirewallError(f"unclassifiable crate name {show(crate_name)}")
    return parts


def banned_parts_in(crate_name: str) -> list[str]:
    parts = name_parts(crate_name)
    return [part for part in parts if part in BANNED_ZONE2_PART_SET]


# --- Filesystem & TOML readers (fail-closed on missing, symlinked, or malformed files) -----------


def ensure_contained_regular_file(root: Path, rel_path: str) -> Path:
    cur = root
    for part in Path(rel_path).parts:
        if part in ("", ".", ".."):
            raise FirewallError(f"invalid relative path {show(rel_path)}")
        cur = cur / part
        if os.path.lexists(cur):
            try:
                st = os.lstat(cur)
            except OSError as exc:
                raise FirewallError(f"cannot stat {show(rel_path)}: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                sym_rel = cur.relative_to(root).as_posix()
                raise FirewallError(f"{show(sym_rel)} must not be a symlink")
    if not os.path.lexists(cur):
        raise FirewallError(f"missing required file {show(rel_path)}")
    st = os.lstat(cur)
    if not stat.S_ISREG(st.st_mode):
        raise FirewallError(f"{show(rel_path)} is not a regular file")
    resolved = cur.resolve()
    if resolved != cur or not resolved.is_relative_to(root):
        raise FirewallError(f"{show(rel_path)} resolves outside repository root")
    return cur


def ensure_no_symlink_components(root: Path, rel_path: str) -> Path:
    cur = root
    for part in Path(rel_path).parts:
        if part in ("", ".", ".."):
            raise FirewallError(f"invalid relative path {show(rel_path)}")
        cur = cur / part
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                sym_rel = cur.relative_to(root).as_posix()
                raise FirewallError(f"{show(sym_rel)} must not be a symlink")
    return cur


def read_utf8(root: Path, rel_path: str) -> str:
    path = ensure_contained_regular_file(root, rel_path)
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise FirewallError(f"cannot read {show(rel_path)} as UTF-8: {exc}") from exc


def load_toml(root: Path, rel_path: str) -> dict[str, object]:
    raw = read_utf8(root, rel_path)
    try:
        data = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        raise FirewallError(f"unreadable TOML in {show(rel_path)}: {exc}") from exc
    if not isinstance(data, dict):
        raise FirewallError(f"{show(rel_path)} did not parse to a TOML table")
    return data


# --- Rust crate-root `#![forbid(unsafe_code)]` check ---------------------------------------------


def strip_rust_comments_and_strings(source: str) -> str:
    """Replace Rust comments and string/char literals with spaces so comments cannot spoof attrs."""
    n = len(source)
    out: list[str] = []
    i = 0
    while i < n:
        ch = source[i]
        # Line comments
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            j = source.find("\n", i)
            if j == -1:
                j = n
            out.append(" " * (j - i))
            i = j
            continue
        # Nested block comments
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if source[j] == "/" and j + 1 < n and source[j + 1] == "*":
                    depth += 1
                    j += 2
                elif source[j] == "*" and j + 1 < n and source[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            if depth != 0:
                raise FirewallError("unterminated block comment in Rust source")
            out.extend("\n" if c == "\n" else " " for c in source[i:j])
            i = j
            continue
        # Raw strings: r"...", r#"..."#, br"...", cr"..."
        matched_raw = False
        for prefix in ("br", "cr", "r"):
            if source.startswith(prefix, i) and (
                i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_")
            ):
                k = i + len(prefix)
                hashes = 0
                while k < n and source[k] == "#":
                    hashes += 1
                    k += 1
                if k < n and source[k] == '"':
                    close = '"' + ("#" * hashes)
                    end = source.find(close, k + 1)
                    if end == -1:
                        raise FirewallError("unterminated raw string literal in Rust source")
                    j = end + len(close)
                    out.extend("\n" if c == "\n" else " " for c in source[i:j])
                    i = j
                    matched_raw = True
                    break
        if matched_raw:
            continue
        # Byte/C strings and ordinary strings
        if (
            ch in ("b", "c")
            and i + 1 < n
            and source[i + 1] == '"'
            and (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_"))
        ):
            i_start = i
            j = i + 2
        elif ch == '"':
            i_start = i
            j = i + 1
        else:
            i_start = -1
            j = i
        if i_start != -1:
            closed = False
            while j < n:
                if source[j] == "\\":
                    j += 2
                elif source[j] == '"':
                    j += 1
                    closed = True
                    break
                else:
                    j += 1
            if not closed:
                raise FirewallError("unterminated string literal in Rust source")
            out.extend("\n" if c == "\n" else " " for c in source[i_start:j])
            i = j
            continue
        # Character literals (avoiding lifetimes like `'a`)
        if ch == "'":
            if i + 2 < n and source[i + 1] != "\\" and source[i + 1] != "'" and source[i + 2] == "'":
                out.append("   ")
                i += 3
                continue
            if i + 3 < n and source[i + 1] == "\\":
                close = source.find("'", i + 2)
                if close != -1 and "\n" not in source[i:close] and close - i <= 12:
                    out.append(" " * (close + 1 - i))
                    i = close + 1
                    continue
        out.append(ch)
        i += 1
    return "".join(out)


def has_unconditional_crate_forbid_unsafe(source: str) -> bool:
    """Return True iff `#![forbid(unsafe_code)]` appears at the crate root before any item.

    Rejects `#[cfg_attr(..., forbid(unsafe_code))]`, outer `#[forbid(unsafe_code)]`, comments,
    strings, or inner attributes placed inside an inner module/block.
    """
    clean = strip_rust_comments_and_strings(source)
    pos = 0
    n = len(clean)
    while pos < n:
        while pos < n and clean[pos].isspace():
            pos += 1
        if pos >= n:
            break
        if not clean.startswith("#![", pos):
            # Crate-level inner attributes (`#![...]`) in Rust must precede the first item or
            # outer attribute at the root of `lib.rs`.
            break
        m = FORBID_UNSAFE_INNER_ATTR_RE.match(clean, pos)
        if m is not None:
            return True
        # Advance across balanced `[...]` of another crate-level inner attribute (e.g. `#![no_std]`).
        depth = 0
        j = pos + 2
        while j < n:
            if clean[j] == "[":
                depth += 1
            elif clean[j] == "]":
                depth -= 1
                if depth == 0:
                    j += 1
                    break
            j += 1
        else:
            raise FirewallError("unterminated inner attribute in Rust source")
        pos = j
    return False


# --- Cargo.lock & manifest analysis --------------------------------------------------------------


@dataclass(frozen=True)
class DepSpec:
    manifest: str
    section: str
    alias: str
    package_name: str
    version_req: str | None


@dataclass(frozen=True)
class LockPackage:
    name: str
    version: str
    source: str | None
    dependencies: tuple[str, ...]


class LockGraph:
    """Parsed `Cargo.lock` dependency graph."""

    def __init__(self, lock_data: dict[str, object]) -> None:
        unknown = set(lock_data.keys()) - {"version", "package", "metadata", "patch"}
        if unknown:
            raise FirewallError(
                f"Cargo.lock has unsupported top-level keys: {', '.join(sorted(unknown))}"
            )
        version = lock_data.get("version")
        if not isinstance(version, int) or isinstance(version, bool) or version not in (3, 4):
            raise FirewallError(f"Cargo.lock has unsupported lockfile version: {version!r}")
        raw_packages = lock_data.get("package")
        if not isinstance(raw_packages, list) or not raw_packages:
            raise FirewallError("Cargo.lock is missing a non-empty [[package]] list")

        self.by_id: dict[tuple[str, str, str | None], LockPackage] = {}
        self.by_name: dict[str, list[LockPackage]] = {}
        self.by_name_version: dict[tuple[str, str], list[LockPackage]] = {}

        allowed_pkg_keys = {"name", "version", "source", "checksum", "dependencies", "replace"}
        for idx, entry in enumerate(raw_packages):
            if not isinstance(entry, dict):
                raise FirewallError(f"Cargo.lock [[package]] #{idx} is not a table")
            extra_keys = set(entry.keys()) - allowed_pkg_keys
            if extra_keys:
                raise FirewallError(
                    f"Cargo.lock [[package]] #{idx} has unsupported keys: {', '.join(sorted(extra_keys))}"
                )
            if "replace" in entry:
                raise FirewallError(
                    f"Cargo.lock [[package]] #{idx} uses legacy `replace = {entry['replace']!r}`, "
                    "which is not allowed"
                )
            name = entry.get("name")
            ver = entry.get("version")
            source = entry.get("source")
            deps = entry.get("dependencies", [])
            if not isinstance(name, str) or not CRATE_NAME_RE.fullmatch(name):
                raise FirewallError(f"Cargo.lock [[package]] #{idx} has invalid name {name!r}")
            if not isinstance(ver, str) or not ver.strip():
                raise FirewallError(f"Cargo.lock [[package]] {show(name)} has invalid version {ver!r}")
            if source is not None and (not isinstance(source, str) or not source.strip()):
                raise FirewallError(f"Cargo.lock [[package]] {show(name)} has invalid source {source!r}")
            if not isinstance(deps, list) or not all(isinstance(d, str) and d.strip() for d in deps):
                raise FirewallError(f"Cargo.lock [[package]] {show(name)} has invalid dependencies list")

            pkg = LockPackage(name=name, version=ver, source=source, dependencies=tuple(deps))
            pkg_id = (name, ver, source)
            if pkg_id in self.by_id:
                raise FirewallError(f"duplicate [[package]] {name} {ver} in Cargo.lock")
            self.by_id[pkg_id] = pkg
            self.by_name.setdefault(name, []).append(pkg)
            self.by_name_version.setdefault((name, ver), []).append(pkg)

        patch_tbl = lock_data.get("patch")
        if patch_tbl is not None:
            if not isinstance(patch_tbl, dict) or set(patch_tbl.keys()) - {"unused"}:
                raise FirewallError("Cargo.lock has unsupported [patch] table contents")
            unused = patch_tbl.get("unused", [])
            if not isinstance(unused, list):
                raise FirewallError("Cargo.lock [patch].unused is not a list")
            for item in unused:
                if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                    raise FirewallError("Cargo.lock [patch].unused entry is malformed")
                if canonical_crate_name(item["name"]) == canonical_crate_name(ZONE1_CRATE[1]):
                    raise FirewallError("Cargo.lock records a [patch] entry touching Zone 1 core-types")

    def resolve_dep_ref(self, referrer: LockPackage, dep_ref: str) -> LockPackage:
        """Resolve a `Cargo.lock` dependency string (`"name"`, `"name ver"`, or `"name ver (src)"`)."""
        m = re.fullmatch(r"([A-Za-z0-9_-]+)(?: (\S+)(?: \(([^()]+)\))?)?", dep_ref)
        if m is None:
            raise FirewallError(
                f"Cargo.lock: unparseable dependency reference {show(dep_ref)} in package "
                f"{referrer.name} {referrer.version}"
            )
        dep_name, dep_ver, dep_src = m.group(1), m.group(2), m.group(3)
        if dep_ver is None:
            matches = self.by_name.get(dep_name, [])
            if not matches:
                raise FirewallError(
                    f"Cargo.lock: dependency {show(dep_name)} of {referrer.name} {referrer.version} "
                    "is missing from [[package]]"
                )
            if len(matches) > 1:
                raise FirewallError(
                    f"Cargo.lock: unversioned dependency {show(dep_name)} of "
                    f"{referrer.name} {referrer.version} is ambiguous across multiple versions"
                )
            return matches[0]
        if dep_src is None:
            matches = self.by_name_version.get((dep_name, dep_ver), [])
            if not matches:
                raise FirewallError(
                    f"Cargo.lock: dependency '{dep_name} {dep_ver}' of "
                    f"{referrer.name} {referrer.version} is missing from [[package]]"
                )
            if len(matches) > 1:
                raise FirewallError(
                    f"Cargo.lock: dependency '{dep_name} {dep_ver}' of "
                    f"{referrer.name} {referrer.version} is ambiguous across multiple sources"
                )
            return matches[0]
        pkg = self.by_id.get((dep_name, dep_ver, dep_src))
        if pkg is None:
            raise FirewallError(
                f"Cargo.lock: dependency '{dep_name} {dep_ver} ({dep_src})' of "
                f"{referrer.name} {referrer.version} is missing from [[package]]"
            )
        return pkg

    def workspace_package(self, name: str, expected_version: str) -> LockPackage:
        matches = [
            pkg
            for pkg in self.by_name.get(name, [])
            if pkg.source is None and pkg.version == expected_version
        ]
        if not matches:
            raise FirewallError(
                f"workspace crate {show(name)} (version {show(expected_version)}) is missing from Cargo.lock"
            )
        if len(matches) > 1:
            raise FirewallError(f"workspace crate {show(name)} appears multiple times in Cargo.lock")
        return matches[0]

    def closure(self, root_pkg: LockPackage) -> tuple[set[LockPackage], dict[LockPackage, tuple[str, ...]]]:
        """Return all transitive `LockPackage`s reachable from `root_pkg` (excluding `root_pkg` itself),
        together with one shortest dependency chain from `root_pkg` to each reached package."""
        visited: set[LockPackage] = {root_pkg}
        chains: dict[LockPackage, tuple[str, ...]] = {root_pkg: (f"{root_pkg.name}@{root_pkg.version}",)}
        queue: list[LockPackage] = [root_pkg]
        idx = 0
        while idx < len(queue):
            current = queue[idx]
            idx += 1
            cur_chain = chains[current]
            for dep_ref in current.dependencies:
                target = self.resolve_dep_ref(current, dep_ref)
                if target not in visited:
                    visited.add(target)
                    chains[target] = (*cur_chain, f"{target.name}@{target.version}")
                    queue.append(target)
        visited.remove(root_pkg)
        return visited, chains


def check_patch_and_replace_tables(
    root: Path,
    manifest_rel: str,
    manifest_dir: Path,
    toml_data: dict[str, object],
) -> None:
    """Fail if `[patch]` or `[replace]` touches Zone 1 `core-types`, or is malformed."""
    zone1_canon = canonical_crate_name(ZONE1_CRATE[1])
    zone1_dir = (root / ZONE1_CRATE[0]).resolve()

    def check_spec_touches_zone1(where: str, key_name: str, spec: object) -> None:
        if canonical_crate_name(key_name) == zone1_canon:
            raise FirewallError(f"{manifest_rel}: {where} touches Zone 1 crate {show(ZONE1_CRATE[1])}")
        if not isinstance(spec, dict):
            raise FirewallError(f"{manifest_rel}: {where} entry {show(key_name)} must be a TOML table")
        pkg_override = spec.get("package")
        if pkg_override is not None:
            if not isinstance(pkg_override, str) or not CRATE_NAME_RE.fullmatch(pkg_override):
                raise FirewallError(f"{manifest_rel}: {where} entry {show(key_name)} has invalid package field")
            if canonical_crate_name(pkg_override) == zone1_canon:
                raise FirewallError(
                    f"{manifest_rel}: {where} entry {show(key_name)} redirects package to Zone 1 "
                    f"{show(ZONE1_CRATE[1])}"
                )
        path_val = spec.get("path")
        if path_val is not None:
            if not isinstance(path_val, str) or not path_val.strip():
                raise FirewallError(f"{manifest_rel}: {where} entry {show(key_name)} has invalid path")
            resolved_target = (manifest_dir / path_val).resolve()
            if resolved_target == zone1_dir or resolved_target.is_relative_to(zone1_dir):
                raise FirewallError(
                    f"{manifest_rel}: {where} entry {show(key_name)} points into Zone 1 directory "
                    f"{show(ZONE1_CRATE[0])}"
                )
            patched_toml = resolved_target / "Cargo.toml"
            if os.path.lexists(patched_toml):
                if patched_toml.is_symlink() or not resolved_target.is_relative_to(root):
                    raise FirewallError(
                        f"{manifest_rel}: {where} entry {show(key_name)} points to symlink or outside repo"
                    )
                p_data = load_toml(root, patched_toml.relative_to(root).as_posix())
                p_pkg = p_data.get("package")
                if isinstance(p_pkg, dict) and isinstance(p_pkg.get("name"), str):
                    if canonical_crate_name(p_pkg["name"]) == zone1_canon:
                        raise FirewallError(
                            f"{manifest_rel}: {where} entry {show(key_name)} points to a manifest named "
                            f"{show(ZONE1_CRATE[1])}"
                        )

    if "patch" in toml_data:
        patch_tbl = toml_data["patch"]
        if not isinstance(patch_tbl, dict):
            raise FirewallError(f"{manifest_rel}: [patch] must be a TOML table")
        for source_key, source_tbl in patch_tbl.items():
            if not isinstance(source_tbl, dict):
                raise FirewallError(f"{manifest_rel}: [patch.{source_key}] must be a TOML table")
            for dep_key, spec in source_tbl.items():
                check_spec_touches_zone1(f"[patch.{source_key}]", dep_key, spec)

    if "replace" in toml_data:
        replace_tbl = toml_data["replace"]
        if not isinstance(replace_tbl, dict):
            raise FirewallError(f"{manifest_rel}: [replace] must be a TOML table")
        for replace_key, spec in replace_tbl.items():
            pkg_part = replace_key.split(":", 1)[0]
            check_spec_touches_zone1("[replace]", pkg_part, spec)


def check_cargo_configs(root: Path) -> None:
    """Inspect any `.cargo/config.toml` or `.cargo/config` inside the repository.

    Cargo config files can define `[patch]`, `[source.*.replace-with]`, `paths = [...]` overrides,
    or `build.rustflags` that could subvert manifest-only checks. Fail closed on any override that
    touches dependencies or Zone 1.
    """
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in {".git", "target", ".lake", "__pycache__", ".venv", "venv"}
        )
        cur_dir = Path(dirpath)
        for d in list(dirnames):
            cand = cur_dir / d
            if os.path.islink(cand):
                if d == ".cargo":
                    rel = cand.relative_to(root).as_posix()
                    raise FirewallError(f"{show(rel)} must not be a symlink")
                dirnames.remove(d)
        if cur_dir.name != ".cargo":
            continue
        for fname in sorted(filenames):
            if fname not in ("config.toml", "config"):
                continue
            rel = (cur_dir / fname).relative_to(root).as_posix()
            cfg = load_toml(root, rel)
            for forbidden_key in ("paths", "patch", "replace", "source"):
                if forbidden_key in cfg:
                    raise FirewallError(
                        f"{rel}: [{forbidden_key}] dependency/source override in Cargo config is not allowed"
                    )


def resolve_package_version(
    manifest_rel: str,
    pkg_tbl: dict[str, object],
    workspace_pkg_version: str | None,
) -> str:
    ver = pkg_tbl.get("version")
    if isinstance(ver, str) and ver.strip():
        return ver
    if isinstance(ver, dict) and ver.get("workspace") is True and len(ver) == 1:
        if not workspace_pkg_version:
            raise FirewallError(
                f"{manifest_rel}: package.version uses workspace = true, "
                "but [workspace.package].version is missing in root Cargo.toml"
            )
        return workspace_pkg_version
    raise FirewallError(f"{manifest_rel}: missing or invalid [package].version")


def parse_dep_entry(
    manifest_rel: str,
    section: str,
    alias: str,
    raw_spec: object,
    workspace_deps: dict[str, object],
) -> DepSpec:
    if not CRATE_NAME_RE.fullmatch(alias):
        raise FirewallError(f"{manifest_rel}: [{section}] has invalid dependency key {show(alias)}")
    if isinstance(raw_spec, str):
        if not raw_spec.strip():
            raise FirewallError(
                f"{manifest_rel}: [{section}].{alias} has an empty version requirement"
            )
        return DepSpec(manifest_rel, section, alias, alias, raw_spec.strip())
    if not isinstance(raw_spec, dict):
        raise FirewallError(
            f"{manifest_rel}: [{section}].{alias} must be a version string or table"
        )

    allowed_dep_keys = {
        "version",
        "path",
        "git",
        "branch",
        "tag",
        "rev",
        "registry",
        "registry-index",
        "package",
        "default-features",
        "default_features",
        "features",
        "optional",
        "public",
        "workspace",
        "artifact",
        "bindep",
        "lib",
        "target",
    }
    unknown = set(raw_spec.keys()) - allowed_dep_keys
    if unknown:
        raise FirewallError(
            f"{manifest_rel}: [{section}].{alias} has unsupported keys: {', '.join(sorted(unknown))}"
        )

    if raw_spec.get("workspace") is True:
        if "package" in raw_spec or "version" in raw_spec or "path" in raw_spec or "git" in raw_spec:
            raise FirewallError(
                f"{manifest_rel}: [{section}].{alias} mixes workspace = true with direct source/package keys"
            )
        if alias not in workspace_deps:
            raise FirewallError(
                f"{manifest_rel}: [{section}].{alias} sets workspace = true, "
                "but root [workspace.dependencies] has no matching entry"
            )
        ws_resolved = parse_dep_entry(
            "Cargo.toml",
            "workspace.dependencies",
            alias,
            workspace_deps[alias],
            {},
        )
        return DepSpec(
            manifest_rel,
            section,
            alias,
            ws_resolved.package_name,
            ws_resolved.version_req,
        )
    if "workspace" in raw_spec:
        raise FirewallError(
            f"{manifest_rel}: [{section}].{alias} has unsupported workspace = {raw_spec['workspace']!r}"
        )

    pkg_name = alias
    if "package" in raw_spec:
        raw_pkg = raw_spec["package"]
        if not isinstance(raw_pkg, str) or not CRATE_NAME_RE.fullmatch(raw_pkg):
            raise FirewallError(
                f"{manifest_rel}: [{section}].{alias} has invalid package = {raw_pkg!r}"
            )
        pkg_name = raw_pkg

    ver_req: str | None = None
    if "version" in raw_spec:
        raw_ver = raw_spec["version"]
        if not isinstance(raw_ver, str) or not raw_ver.strip():
            raise FirewallError(
                f"{manifest_rel}: [{section}].{alias} has invalid version = {raw_ver!r}"
            )
        ver_req = raw_ver.strip()

    if ver_req is None and "path" not in raw_spec and "git" not in raw_spec:
        raise FirewallError(
            f"{manifest_rel}: [{section}].{alias} specifies none of version, path, git, or workspace = true"
        )
    return DepSpec(manifest_rel, section, alias, pkg_name, ver_req)


def collect_manifest_dependencies(
    manifest_rel: str,
    toml_data: dict[str, object],
    workspace_deps: dict[str, object],
) -> list[DepSpec]:
    deps: list[DepSpec] = []
    for key in DEP_TABLE_KEYS:
        if key not in toml_data:
            continue
        tbl = toml_data[key]
        if not isinstance(tbl, dict):
            raise FirewallError(f"{manifest_rel}: [{key}] must be a TOML table")
        for alias, spec in tbl.items():
            deps.append(parse_dep_entry(manifest_rel, key, alias, spec, workspace_deps))

    if "target" in toml_data:
        target_tbl = toml_data["target"]
        if not isinstance(target_tbl, dict):
            raise FirewallError(f"{manifest_rel}: [target] must be a TOML table")
        for cfg_expr, cfg_tbl in target_tbl.items():
            if not isinstance(cfg_tbl, dict):
                raise FirewallError(f"{manifest_rel}: [target.{cfg_expr}] must be a TOML table")
            unknown_cfg_keys = set(cfg_tbl.keys()) - set(DEP_TABLE_KEYS)
            if unknown_cfg_keys:
                raise FirewallError(
                    f"{manifest_rel}: [target.{cfg_expr}] has unsupported keys: "
                    f"{', '.join(sorted(unknown_cfg_keys))}"
                )
            for key in DEP_TABLE_KEYS:
                if key not in cfg_tbl:
                    continue
                tbl = cfg_tbl[key]
                if not isinstance(tbl, dict):
                    raise FirewallError(
                        f"{manifest_rel}: [target.{cfg_expr}.{key}] must be a TOML table"
                    )
                for alias, spec in tbl.items():
                    deps.append(
                        parse_dep_entry(
                            manifest_rel,
                            f"target.{cfg_expr}.{key}",
                            alias,
                            spec,
                            workspace_deps,
                        )
                    )
    return deps


# --- Zone 1 & Zone 2 checks ----------------------------------------------------------------------


def check_zone1(
    root: Path,
    workspace_members: set[str],
    workspace_pkg_version: str | None,
    workspace_deps: dict[str, object],
    lock: LockGraph,
) -> None:
    rel_dir, expected_name = ZONE1_CRATE
    if rel_dir not in workspace_members:
        raise FirewallError(f"Zone 1 crate {show(rel_dir)} is missing from root [workspace].members")

    manifest_rel = f"{rel_dir}/Cargo.toml"
    toml_data = load_toml(root, manifest_rel)

    # Check dependency / patch / replace / target tables first for crystal-clear error messages.
    check_patch_and_replace_tables(root, manifest_rel, root / rel_dir, toml_data)
    deps = collect_manifest_dependencies(manifest_rel, toml_data, workspace_deps)
    if deps:
        first = deps[0]
        raise FirewallError(
            f"Zone 1 {manifest_rel} must have zero dependencies, found [{first.section}].{first.alias}"
        )
    for dep_key in (*DEP_TABLE_KEYS, "target"):
        if dep_key in toml_data:
            raise FirewallError(
                f"Zone 1 {manifest_rel} must not declare [{dep_key}] (even if empty)"
            )

    unknown_top = set(toml_data.keys()) - ALLOWED_ZONE1_MANIFEST_KEYS
    if unknown_top:
        raise FirewallError(
            f"Zone 1 {manifest_rel} has disallowed top-level sections: {', '.join(sorted(unknown_top))}"
        )

    pkg_tbl = toml_data.get("package")
    if not isinstance(pkg_tbl, dict):
        raise FirewallError(f"Zone 1 {manifest_rel} is missing [package]")
    if pkg_tbl.get("name") != expected_name:
        raise FirewallError(
            f"Zone 1 {manifest_rel} [package].name must be {show(expected_name)}, "
            f"got {pkg_tbl.get('name')!r}"
        )
    if "build" in pkg_tbl or "links" in pkg_tbl:
        raise FirewallError(
            f"Zone 1 {manifest_rel} must not set package.build or package.links"
        )
    unknown_pkg = set(pkg_tbl.keys()) - ALLOWED_ZONE1_PACKAGE_KEYS
    if unknown_pkg:
        raise FirewallError(
            f"Zone 1 {manifest_rel} [package] has unrecognised keys: {', '.join(sorted(unknown_pkg))}"
        )

    # No build.rs anywhere at the crate root (or custom lib path outside src/lib.rs).
    build_rs = ensure_no_symlink_components(root, f"{rel_dir}/build.rs")
    if os.path.lexists(build_rs):
        raise FirewallError(f"Zone 1 {rel_dir} must not contain build.rs")

    lib_rel = f"{rel_dir}/src/lib.rs"
    if "lib" in toml_data:
        lib_tbl = toml_data["lib"]
        if not isinstance(lib_tbl, dict):
            raise FirewallError(f"Zone 1 {manifest_rel}: [lib] must be a TOML table")
        if "path" in lib_tbl and lib_tbl["path"] != "src/lib.rs":
            raise FirewallError(
                f"Zone 1 {manifest_rel}: [lib].path must be 'src/lib.rs' if set, got {lib_tbl['path']!r}"
            )
        if lib_tbl.get("proc-macro") or lib_tbl.get("proc_macro"):
            raise FirewallError(f"Zone 1 {manifest_rel} must not be a proc-macro crate")

    lib_source = read_utf8(root, lib_rel)
    if not has_unconditional_crate_forbid_unsafe(lib_source):
        raise FirewallError(
            f"Zone 1 {lib_rel} must carry an unconditional crate-level `#![forbid(unsafe_code)]`"
        )

    # Cargo.lock entry for core-types must exist and have zero dependencies.
    pkg_version = resolve_package_version(manifest_rel, pkg_tbl, workspace_pkg_version)
    lock_pkg = lock.workspace_package(expected_name, pkg_version)
    if lock_pkg.dependencies:
        raise FirewallError(
            f"Zone 1 {expected_name} must have zero dependencies in Cargo.lock, "
            f"found: {', '.join(lock_pkg.dependencies)}"
        )


def version_matches_exact_pin(version_req: str | None, locked_version: str) -> bool:
    """When a manifest pins `=X.Y.Z`, check that the resolved lock entry matches `X.Y.Z`."""
    if version_req is None:
        return True
    req = version_req.strip()
    if req.startswith("="):
        pinned = req[1:].strip()
        return locked_version == pinned
    return True


def check_zone2_crate(
    root: Path,
    rel_dir: str,
    expected_name: str,
    workspace_members: set[str],
    workspace_pkg_version: str | None,
    workspace_deps: dict[str, object],
    lock: LockGraph,
) -> int:
    if rel_dir not in workspace_members:
        raise FirewallError(
            f"Zone 2 crate {show(rel_dir)} exists on disk, so it must be listed in root [workspace].members"
        )

    manifest_rel = f"{rel_dir}/Cargo.toml"
    toml_data = load_toml(root, manifest_rel)
    unknown_top = set(toml_data.keys()) - ALLOWED_CRATE_MANIFEST_KEYS
    if unknown_top:
        raise FirewallError(
            f"Zone 2 {manifest_rel} has unsupported top-level sections: {', '.join(sorted(unknown_top))}"
        )
    check_patch_and_replace_tables(root, manifest_rel, root / rel_dir, toml_data)

    pkg_tbl = toml_data.get("package")
    if not isinstance(pkg_tbl, dict):
        raise FirewallError(f"Zone 2 {manifest_rel} is missing [package]")
    if pkg_tbl.get("name") != expected_name:
        raise FirewallError(
            f"Zone 2 {manifest_rel} [package].name must be {show(expected_name)}, "
            f"got {pkg_tbl.get('name')!r}"
        )

    pkg_version = resolve_package_version(manifest_rel, pkg_tbl, workspace_pkg_version)
    lock_pkg = lock.workspace_package(expected_name, pkg_version)

    # Check every declared direct dependency in Cargo.toml (including renamed `package = "..."`,
    # dev-dependencies, build-dependencies, and target-specific dependencies).
    direct_specs = collect_manifest_dependencies(manifest_rel, toml_data, workspace_deps)
    direct_lock_targets = {lock.resolve_dep_ref(lock_pkg, ref) for ref in lock_pkg.dependencies}

    for dep in direct_specs:
        # Check both the local alias and the real package name against the banned list so
        # neither `mcp_sdk = { package = "..." }` nor `safe_alias = { package = "mcp-sdk" }` slips by.
        alias_hits = banned_parts_in(dep.alias)
        pkg_hits = banned_parts_in(dep.package_name)
        if pkg_hits:
            renamed_note = (
                f" (hidden behind renamed dependency `{dep.alias}` via `package = {show(dep.package_name)}`)"
                if dep.alias != dep.package_name
                else ""
            )
            raise FirewallError(
                f"Zone 2 {manifest_rel} [{dep.section}] depends on banned crate "
                f"{show(dep.package_name)}{renamed_note}: matched banned name part(s) "
                f"{', '.join(map(show, pkg_hits))}"
            )
        if alias_hits:
            raise FirewallError(
                f"Zone 2 {manifest_rel} [{dep.section}] uses banned dependency alias "
                f"{show(dep.alias)}: matched banned name part(s) {', '.join(map(show, alias_hits))}"
            )

        matching_locked = [pkg for pkg in direct_lock_targets if pkg.name == dep.package_name]
        if not matching_locked:
            if dep.package_name in lock.by_name:
                raise FirewallError(
                    f"Zone 2 {manifest_rel} [{dep.section}] declares dependency {show(dep.package_name)} "
                    f"(key {show(dep.alias)}), which is missing from {expected_name}'s dependencies in Cargo.lock"
                )
            raise FirewallError(
                f"Zone 2 {manifest_rel} [{dep.section}] declares dependency {show(dep.package_name)} "
                f"(key {show(dep.alias)}), which is missing from Cargo.lock"
            )
        if not any(version_matches_exact_pin(dep.version_req, pkg.version) for pkg in matching_locked):
            raise FirewallError(
                f"Zone 2 {manifest_rel} [{dep.section}] pins {dep.package_name} {dep.version_req!r}, "
                f"which does not match Cargo.lock ({', '.join(p.version for p in matching_locked)})"
            )

    # Also ensure Cargo.lock does not record direct dependencies on lock_pkg that are absent from Cargo.toml.
    declared_pkg_names = {dep.package_name for dep in direct_specs}
    for locked_direct in sorted(direct_lock_targets, key=lambda p: (p.name, p.version)):
        if locked_direct.name not in declared_pkg_names:
            raise FirewallError(
                f"Cargo.lock lists undeclared direct dependency {show(locked_direct.name)} on "
                f"Zone 2 crate {show(expected_name)} (not present in {manifest_rel})"
            )

    closure, chains = lock.closure(lock_pkg)
    for pkg in sorted(closure, key=lambda p: (p.name, p.version)):
        hits = banned_parts_in(pkg.name)
        if hits:
            chain_str = " -> ".join(chains[pkg])
            raise FirewallError(
                f"Zone 2 crate {show(expected_name)} pulls in banned crate "
                f"'{pkg.name} {pkg.version}' via {chain_str}: matched banned name part(s) "
                f"{', '.join(map(show, hits))}"
            )
    return len(closure)


def check_repository(repo_root: Path) -> list[tuple[str, int]]:
    """Validate Zone 1 and Zone 2 firewall rules on `repo_root`.

    Returns `[(zone2_crate_rel_dir, transitive_dependency_count), ...]`.
    """
    if os.path.islink(repo_root):
        raise FirewallError(f"repository root {show(str(repo_root))} must not be a symlink")
    if not repo_root.is_dir():
        raise FirewallError(f"repository root {show(str(repo_root))} is not a directory")
    root = repo_root.resolve()

    check_cargo_configs(root)

    root_toml = load_toml(root, "Cargo.toml")
    unknown_root = set(root_toml.keys()) - ALLOWED_WORKSPACE_ROOT_KEYS
    if unknown_root:
        raise FirewallError(
            f"Cargo.toml has unsupported top-level sections: {', '.join(sorted(unknown_root))}"
        )
    check_patch_and_replace_tables(root, "Cargo.toml", root, root_toml)

    ws_tbl = root_toml.get("workspace")
    if not isinstance(ws_tbl, dict):
        raise FirewallError("Cargo.toml is missing [workspace]")
    raw_members = ws_tbl.get("members")
    if (
        not isinstance(raw_members, list)
        or not raw_members
        or not all(isinstance(m, str) and m.strip() for m in raw_members)
    ):
        raise FirewallError("Cargo.toml [workspace].members must be a non-empty list of strings")
    if len(set(raw_members)) != len(raw_members):
        raise FirewallError("Cargo.toml [workspace].members contains duplicate entries")
    for member in raw_members:
        if any(ch in member for ch in "*?[]"):
            raise FirewallError(
                f"Cargo.toml [workspace].members entry {show(member)} uses glob characters; "
                "list workspace members explicitly"
            )
    workspace_members = set(raw_members)

    workspace_pkg_version: str | None = None
    if "package" in ws_tbl:
        ws_pkg = ws_tbl["package"]
        if not isinstance(ws_pkg, dict):
            raise FirewallError("Cargo.toml [workspace.package] must be a TOML table")
        if "version" in ws_pkg:
            if not isinstance(ws_pkg["version"], str) or not ws_pkg["version"].strip():
                raise FirewallError("Cargo.toml [workspace.package].version must be a non-empty string")
            workspace_pkg_version = ws_pkg["version"].strip()

    workspace_deps: dict[str, object] = {}
    if "dependencies" in ws_tbl:
        raw_ws_deps = ws_tbl["dependencies"]
        if not isinstance(raw_ws_deps, dict):
            raise FirewallError("Cargo.toml [workspace.dependencies] must be a TOML table")
        workspace_deps = raw_ws_deps

    # Every workspace member manifest must exist, be readable valid TOML, and not patch/replace Zone 1.
    for member in sorted(workspace_members):
        member_manifest = f"{member}/Cargo.toml"
        member_toml = load_toml(root, member_manifest)
        check_patch_and_replace_tables(root, member_manifest, root / member, member_toml)

    # Also scan crates/ for any Cargo.toml directory not listed in [workspace].members that could
    # be a non-member crates/node or carry a local [patch]/[replace].
    crates_dir = ensure_no_symlink_components(root, "crates")
    if os.path.lexists(crates_dir):
        if not crates_dir.is_dir():
            raise FirewallError('"crates" is not a directory')
        for entry_name in sorted(os.listdir(crates_dir)):
            cand = crates_dir / entry_name
            if os.path.islink(cand):
                rel = cand.relative_to(root).as_posix()
                raise FirewallError(f"{show(rel)} must not be a symlink")
            if cand.is_dir() and os.path.lexists(cand / "Cargo.toml"):
                rel_member = f"crates/{entry_name}"
                if rel_member not in workspace_members:
                    raise FirewallError(
                        f"crate directory {show(rel_member)} has a Cargo.toml but is not in "
                        "Cargo.toml [workspace].members"
                    )

    lock = LockGraph(load_toml(root, "Cargo.lock"))

    check_zone1(root, workspace_members, workspace_pkg_version, workspace_deps, lock)

    zone2_counts: list[tuple[str, int]] = []
    for rel_dir, expected_name, required_now in ZONE2_CRATES:
        crate_path = ensure_no_symlink_components(root, rel_dir)
        exists = os.path.lexists(crate_path)
        if not exists:
            if rel_dir in workspace_members:
                raise FirewallError(
                    f"Cargo.toml [workspace].members lists {show(rel_dir)}, but the directory does not exist"
                )
            if required_now:
                raise FirewallError(f"required Zone 2 crate directory {show(rel_dir)} is missing")
            continue
        if not crate_path.is_dir():
            raise FirewallError(f"{show(rel_dir)} is not a directory")
        count = check_zone2_crate(
            root,
            rel_dir,
            expected_name,
            workspace_members,
            workspace_pkg_version,
            workspace_deps,
            lock,
        )
        zone2_counts.append((rel_dir, count))

    return zone2_counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Enforce the Two-Zone Workspace Dependency Firewall (#86 §1, ARCHITECTURE.md §3)."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=DEFAULT_ROOT,
        help="repository root containing Cargo.toml and Cargo.lock (default: repository root)",
    )
    args = parser.parse_args(argv)
    try:
        zone2_counts = check_repository(args.root)
    except (FirewallError, OSError) as exc:
        print(f"check_dependency_zones: error: {exc}", file=sys.stderr)
        return 1

    print(
        f"Zone 1 ({ZONE1_CRATE[0]}): 0 dependencies, no build.rs, no [patch]/[replace], "
        "#![forbid(unsafe_code)] present"
    )
    for rel_dir, count in zone2_counts:
        noun = "dependency" if count == 1 else "dependencies"
        print(f"Zone 2 ({rel_dir}): {count} transitive {noun} in Cargo.lock (0 banned)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
