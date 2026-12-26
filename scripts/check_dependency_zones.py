#!/usr/bin/env python3
"""Enforce the Two-Zone Workspace Dependency Firewall (#86 §1, ARCHITECTURE.md §3, RFC-005 §2.3).

Reads the Cargo manifests and `Cargo.lock` with `tomllib` (Python 3.11+) and never runs `cargo`.

  - Zone 1 (`crates/core-types`): no dependencies of any kind, no build script, no `[patch]` or
    `[replace]` entry touching it, and `#![forbid(unsafe_code)]` at the top of `src/lib.rs`.
  - Zone 2 (`crates/crypto-diff`, and the node, its interface, the local test network and the
    wallets if present): every direct dependency must be in `Cargo.lock`, and nothing in the
    crate's full `Cargo.lock` closure may match the banned AI / MCP / A2A / LLM / evaluator names.
    Prints each crate's number of transitive dependencies.
  - No Cargo config file anywhere in the repository. One can replace sources, or pass
    `--cap-lints=allow`, which switches `forbid(unsafe_code)` off.

Anything the script does not recognise is an error. Cargo validates the files' syntax in full, so
malformed input only has to fail here, not to be explained.

    python3 -I scripts/check_dependency_zones.py [--root <repo>]
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import sys
import tomllib

DEFAULT_ROOT = Path(__file__).resolve().parent.parent

ZONE1_DIR, ZONE1_NAME = "crates/core-types", "core-types"
# Zone 2 crates: (relative directory, Cargo package name, required now).
ZONE2_CRATES = (
    ("crates/crypto-diff", "crypto-diff", True),
    ("crates/node", "node", False),
    ("crates/node-rpc", "node-rpc", False),
    ("crates/devnet", "devnet", False),
    ("crates/wallet", "wallet", False),
    ("crates/wallet-online", "wallet-online", False),
)

DEP_TABLE_KEYS = ("dependencies", "dev-dependencies", "build-dependencies")

# Allowed top-level manifest keys, so an unrecognised table that could carry a dependency fails.
ALLOWED_ROOT_KEYS = frozenset({"workspace", "profile", "patch", "replace"})
ALLOWED_ZONE1_KEYS = frozenset({"package", "lib", "lints"})
ALLOWED_ZONE2_KEYS = frozenset(
    {"package", "lib", "bin", "example", "test", "bench", "features", "lints", "badges", "target"}
    | set(DEP_TABLE_KEYS)
)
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
# into lowercase parts and matched against whole parts, so ordinary crates (e.g. `trait`,
# `domain`, `main`) are not caught. A part of three or more letters also matches without its
# trailing digits (`gpt4`, `llama3`, `mcp2`). No name list can be complete: it catches known
# families, and review still has to look at each new dependency.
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
    "huggingface",  # Hugging Face hub / inference crates crates
    "hf",          # Hugging Face hub clients (e.g. hf-hub)
    "transformers",  # Transformer model inference crates
    "candle",      # Hugging Face Candle ML/LLM tensor & model crates
    "burn",        # Burn ML framework
    "tch",         # PyTorch bindings
    "tract",       # tract ONNX/TensorFlow inference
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
    "agent2agent",  # Agent-to-Agent, spelled out
    # Out-of-process RFC-005 upgrade evaluators & prompt harnesses
    "evaluator",   # RFC-005 upgrade evaluator crates
    "evaluators",  # plural evaluator crates
    "evals",       # LLM eval harness crates
)

IGNORED_DIRS = frozenset({".git", "target", ".lake", "node_modules", "__pycache__", ".venv", "venv"})

# What may come before `#![forbid(unsafe_code)]` in `lib.rs`: blank space, comments (not nested),
# and simple crate attributes. Anything else ends the search, so an odd file fails.
LIB_PREAMBLE_RE = re.compile(
    r"\s+|//[^\n]*|/\*(?:(?!/\*|\*/).)*\*/"
    r"|#!\[\s*(?:no_std|(?:allow|warn|deny|forbid)\s*\([\w:,\s]*\))\s*\]",
    re.DOTALL,
)
FORBID_RE = re.compile(r"#!\[\s*forbid\s*\(([\w:,\s]*)\)\s*\]")
LOCK_REF_RE = re.compile(r"(\S+)(?: (\S+)(?: \((\S+)\))?)?")


class FirewallError(Exception):
    """One violation of the dependency firewall, or input the script cannot classify."""


def show(value: object) -> str:
    return json.dumps(value)


def same_crate(a: str, b: str) -> bool:
    return a.replace("-", "_").lower() == b.replace("-", "_").lower()


def banned_parts_in(crate_name: str) -> list[str]:
    hits = []
    for part in re.split(r"[-_]+", crate_name.lower()):
        stem = part.rstrip("0123456789")
        if part in BANNED_ZONE2_NAME_PARTS:
            hits.append(part)
        elif len(stem) >= 3 and stem in BANNED_ZONE2_NAME_PARTS:
            hits.append(stem)
    return hits


def require_known_keys(where: str, table: dict, allowed: frozenset[str]) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise FirewallError(f"{where} has disallowed top-level sections: {', '.join(unknown)}")


def read_text(root: Path, rel_path: str) -> str:
    path = root / rel_path
    if not os.path.lexists(path):
        raise FirewallError(f"missing required file {show(rel_path)}")
    if path.resolve() != path:
        raise FirewallError(f"{show(rel_path)} must not be a symlink or lie behind one")
    # From the bytes: read_text() ends a line at a lone carriage return, and Rust does not (#733).
    return path.read_bytes().decode("utf-8")


def load_toml(root: Path, rel_path: str) -> dict:
    try:
        return tomllib.loads(read_text(root, rel_path))
    except ValueError as exc:  # TOMLDecodeError and UnicodeDecodeError
        raise FirewallError(f"unreadable TOML in {show(rel_path)}: {exc}") from exc


def forbids_unsafe_code(source: str) -> bool:
    """True if an unconditional `#![forbid(unsafe_code)]` comes before the first item."""
    pos = 0
    while True:
        forbid = FORBID_RE.match(source, pos)
        # Only a comma ends a name: Rust reads `clippy:: unsafe_code` as one name, of another lint.
        if forbid and "unsafe_code" in (name.strip() for name in forbid.group(1).split(",")):
            return True
        preamble = LIB_PREAMBLE_RE.match(source, pos)
        if preamble is None:
            return False
        pos = preamble.end()


# --- Cargo.lock ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class LockPackage:
    name: str
    version: str
    source: str | None
    dependencies: tuple[str, ...]


class LockGraph:
    def __init__(self, data: dict) -> None:
        if data.get("version") not in (3, 4):
            raise FirewallError(f"Cargo.lock has unsupported version {data.get('version')!r}")
        for package in data["package"]:
            if "replace" in package:
                raise FirewallError(
                    f"Cargo.lock: {package['name']} is replaced through [replace], which hides the "
                    "replacement's dependencies here; use [patch]"
                )
        self.packages = [
            LockPackage(p["name"], p["version"], p.get("source"), tuple(p.get("dependencies", ())))
            for p in data["package"]
        ]
        for unused in data.get("patch", {}).get("unused", ()):
            if same_crate(unused["name"], ZONE1_NAME):
                raise FirewallError(f"Cargo.lock records a [patch] entry for Zone 1 {ZONE1_NAME}")

    def resolve(self, referrer: LockPackage, ref: str) -> LockPackage:
        """Resolve `"name"`, `"name version"` or `"name version (source)"`."""
        match = LOCK_REF_RE.fullmatch(ref)
        if match is None:
            raise FirewallError(f"Cargo.lock: unparseable dependency reference {show(ref)}")
        name, version, source = match.groups()
        found = [
            p
            for p in self.packages
            if p.name == name and version in (None, p.version) and source in (None, p.source)
        ]
        if len(found) != 1:
            kind = "unversioned dependency" if version is None and found else "dependency"
            problem = "is ambiguous" if found else "is missing from [[package]]"
            raise FirewallError(
                f"Cargo.lock: {kind} {show(ref)} of {referrer.name} {referrer.version} {problem}"
            )
        return found[0]

    def workspace_package(self, name: str) -> LockPackage:
        found = [p for p in self.packages if p.name == name and p.source is None]
        if len(found) != 1:
            raise FirewallError(
                f"workspace crate {show(name)} must appear exactly once in Cargo.lock, found {len(found)}"
            )
        return found[0]

    def closure(self, start: LockPackage) -> dict[LockPackage, str]:
        """Map every package reachable from `start` to one shortest chain that reaches it."""
        chains = {start: f"{start.name}@{start.version}"}
        queue = [start]
        for current in queue:  # grows while iterating: breadth-first
            for ref in current.dependencies:
                target = self.resolve(current, ref)
                if target not in chains:
                    chains[target] = f"{chains[current]} -> {target.name}@{target.version}"
                    queue.append(target)
        del chains[start]
        return chains


# --- Manifests -----------------------------------------------------------------------------------


def direct_dependencies(rel: str, manifest: dict, workspace_deps: dict) -> list[tuple[str, str, str]]:
    """Return `(section, alias, real package name)` for every dependency in the manifest."""
    tables = [(key, manifest.get(key, {})) for key in DEP_TABLE_KEYS]
    for cfg, cfg_table in manifest.get("target", {}).items():
        require_known_keys(f"{rel}: [target.{cfg}]", cfg_table, frozenset(DEP_TABLE_KEYS))
        tables += [(f"target.{cfg}.{key}", table) for key, table in cfg_table.items()]

    deps = []
    for section, table in tables:
        for alias, spec in table.items():
            if isinstance(spec, dict) and "workspace" in spec:
                if alias not in workspace_deps:
                    raise FirewallError(
                        f"{rel}: [{section}].{alias} is not in root [workspace.dependencies]"
                    )
                spec = workspace_deps[alias]
            package = spec.get("package", alias) if isinstance(spec, dict) else alias
            deps.append((section, alias, package))
    return deps


def check_patches(root: Path, manifest: dict) -> None:
    """Refuse a root `[patch]` or `[replace]` entry that touches Zone 1."""
    entries = [
        (f"[patch.{source}]", name, spec)
        for source, table in manifest.get("patch", {}).items()
        for name, spec in table.items()
    ]
    entries += [
        ("[replace]", key.rsplit("#", 1)[-1].split(":", 1)[0].split("@", 1)[0], spec)
        for key, spec in manifest.get("replace", {}).items()
    ]
    zone1_dir = root / ZONE1_DIR
    for where, name, spec in entries:
        if same_crate(name, ZONE1_NAME):
            raise FirewallError(f"Cargo.toml: {where} touches Zone 1 crate {show(ZONE1_NAME)}")
        if same_crate(spec.get("package", name), ZONE1_NAME):
            raise FirewallError(
                f"Cargo.toml: {where}.{name} redirects package to Zone 1 {show(ZONE1_NAME)}"
            )
        if "path" in spec and (root / spec["path"]).resolve().is_relative_to(zone1_dir):
            raise FirewallError(
                f"Cargo.toml: {where}.{name} points into Zone 1 directory {show(ZONE1_DIR)}"
            )


def check_no_cargo_config(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath)
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS]
        found = [here / d for d in dirnames if d == ".cargo" and (here / d).is_symlink()]
        if here.name == ".cargo":
            found += [here / f for f in filenames if f in ("config", "config.toml")]
        if found:
            rel = found[0].relative_to(root).as_posix()
            raise FirewallError(
                f"{rel}: Cargo config files are not allowed; they can replace dependencies or "
                "switch off forbid(unsafe_code)"
            )


def load_member(root: Path, rel_dir: str, name: str, members: list[str]) -> dict:
    manifest = load_toml(root, f"{rel_dir}/Cargo.toml")
    if rel_dir not in members:
        raise FirewallError(
            f"crate directory {show(rel_dir)} has a Cargo.toml but is not in "
            "Cargo.toml [workspace].members"
        )
    if manifest["package"]["name"] != name:
        raise FirewallError(f"{rel_dir}/Cargo.toml: [package].name must be {show(name)}")
    return manifest


# --- Zones ---------------------------------------------------------------------------------------


def check_zone1(root: Path, members: list[str], workspace_deps: dict, lock: LockGraph) -> None:
    rel = f"{ZONE1_DIR}/Cargo.toml"
    manifest = load_member(root, ZONE1_DIR, ZONE1_NAME, members)
    for section, alias, _ in direct_dependencies(rel, manifest, workspace_deps):
        raise FirewallError(f"Zone 1 {rel} must have zero dependencies, found [{section}].{alias}")
    for key in (*DEP_TABLE_KEYS, "target"):
        if key in manifest:
            raise FirewallError(f"Zone 1 {rel} must not declare [{key}] (even if empty)")
    require_known_keys(f"Zone 1 {rel}", manifest, ALLOWED_ZONE1_KEYS)

    package = manifest["package"]
    if "build" in package or "links" in package:
        raise FirewallError(f"Zone 1 {rel} must not set package.build or package.links")
    require_known_keys(f"Zone 1 {rel} [package]", package, ALLOWED_ZONE1_PACKAGE_KEYS)
    if os.path.lexists(root / ZONE1_DIR / "build.rs"):
        raise FirewallError(f"Zone 1 {ZONE1_DIR} must not contain build.rs")
    if manifest.get("lib", {}).get("path", "src/lib.rs") != "src/lib.rs":
        raise FirewallError(f"Zone 1 {rel}: [lib].path must stay src/lib.rs, the file checked here")

    if not forbids_unsafe_code(read_text(root, f"{ZONE1_DIR}/src/lib.rs")):
        raise FirewallError(
            f"Zone 1 {ZONE1_DIR}/src/lib.rs must have an unconditional `#![forbid(unsafe_code)]` "
            "before its first item"
        )
    locked = lock.workspace_package(ZONE1_NAME).dependencies
    if locked:
        raise FirewallError(
            f"Zone 1 {ZONE1_NAME} must have zero dependencies in Cargo.lock, found: {', '.join(locked)}"
        )


def check_zone2(
    root: Path, rel_dir: str, name: str, members: list[str], workspace_deps: dict, lock: LockGraph
) -> int:
    rel = f"{rel_dir}/Cargo.toml"
    manifest = load_member(root, rel_dir, name, members)
    require_known_keys(f"Zone 2 {rel}", manifest, ALLOWED_ZONE2_KEYS)
    lock_pkg = lock.workspace_package(name)
    locked = {lock.resolve(lock_pkg, ref).name for ref in lock_pkg.dependencies}
    declared = direct_dependencies(rel, manifest, workspace_deps)

    for section, alias, package in declared:
        hits = banned_parts_in(package)
        if hits:
            hidden = (
                f" (hidden behind renamed dependency `{alias}` via `package = {show(package)}`)"
                if alias != package
                else ""
            )
            raise FirewallError(
                f"Zone 2 {rel} [{section}] depends on banned crate {show(package)}{hidden}: "
                f"matched {', '.join(map(show, hits))}"
            )
        hits = banned_parts_in(alias)
        if hits:
            raise FirewallError(
                f"Zone 2 {rel} [{section}] uses banned dependency alias {show(alias)}: "
                f"matched {', '.join(map(show, hits))}"
            )
        if package not in locked:
            in_lock = any(p.name == package for p in lock.packages)
            place = f"{name}'s dependencies in Cargo.lock" if in_lock else "Cargo.lock"
            raise FirewallError(
                f"Zone 2 {rel} [{section}] declares dependency {show(package)} (key {show(alias)}), "
                f"which is missing from {place}"
            )
    undeclared = sorted(locked - {package for _, _, package in declared})
    if undeclared:
        raise FirewallError(
            f"Cargo.lock lists undeclared direct dependency {show(undeclared[0])} of Zone 2 {name}"
        )

    closure = lock.closure(lock_pkg)
    for pkg, chain in closure.items():
        hits = banned_parts_in(pkg.name)
        if hits:
            raise FirewallError(
                f"Zone 2 crate {show(name)} pulls in banned crate '{pkg.name} {pkg.version}' "
                f"via {chain}: matched {', '.join(map(show, hits))}"
            )
    return len(closure)


def check_repository(repo_root: Path) -> list[tuple[str, int]]:
    """Check both zones and return `[(Zone 2 directory, transitive dependency count), ...]`."""
    root = repo_root.resolve()
    check_no_cargo_config(root)
    manifest = load_toml(root, "Cargo.toml")
    require_known_keys("Cargo.toml", manifest, ALLOWED_ROOT_KEYS)
    check_patches(root, manifest)
    members = manifest["workspace"]["members"]
    workspace_deps = manifest["workspace"].get("dependencies", {})
    lock = LockGraph(load_toml(root, "Cargo.lock"))

    check_zone1(root, members, workspace_deps, lock)
    counts = []
    for rel_dir, name, required in ZONE2_CRATES:
        if required or rel_dir in members or os.path.lexists(root / rel_dir):
            counts.append((rel_dir, check_zone2(root, rel_dir, name, members, workspace_deps, lock)))
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT, help="repository root to check")
    args = parser.parse_args(argv)
    try:
        counts = check_repository(args.root)
    except (FirewallError, OSError) as exc:
        print(f"check_dependency_zones: error: {exc}", file=sys.stderr)
        return 1
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        print(f"check_dependency_zones: error: malformed input: {exc!r}", file=sys.stderr)
        return 1

    print(
        f"Zone 1 ({ZONE1_DIR}): 0 dependencies, no build.rs, no [patch]/[replace], "
        "#![forbid(unsafe_code)] present"
    )
    for rel_dir, count in counts:
        noun = "dependency" if count == 1 else "dependencies"
        print(f"Zone 2 ({rel_dir}): {count} transitive {noun} in Cargo.lock (0 banned)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
