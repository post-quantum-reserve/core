#!/usr/bin/env python3
"""Generate and verify SPEC-MANIFEST.sha256 (Constitution §1.7, wave2 §6.1 step 1, issue #253).

wave2 §6.1 step 1 is the normative list of members and failure conditions. This script fails closed:
any failure exits 1 with one reason on stderr and writes nothing to stdout.

    python3 scripts/spec_manifest.py generate --commit <rev> > SPEC-MANIFEST.sha256
    python3 scripts/spec_manifest.py verify --commit <rev> [--manifest <file>]
    python3 scripts/spec_manifest.py check --commit <rev>

`verify` without --manifest checks the SPEC-MANIFEST.sha256 blob committed at <rev>. CI runs `check`:
it is `verify` once that file is committed and `generate` before, except that it passes, with a
message, while no consensus component has been admitted.

Everything is read from Git objects, never the working tree. The Lean import closure needs `lake` on
PATH and is computed twice on a clean export of the commit: from source headers by the pinned `lean`
(`--src-deps`), then from the imports recorded in the .olean files that a fresh `lake build` writes.
The export is compared with the Git blobs after Lake has run, because a lakefile can write files.

Running Lake executes the commit's lakefiles and those of every package they require, listed or not,
external ones included. A hostile one could still hide a change by undoing it, so use this only on
commits whose lakefiles and required packages you trust.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

MANIFEST = "SPEC-MANIFEST.sha256"
WAVE2 = "rfcs/specs/wave2-tier1-consensus.md"
REGISTRY = "lean/consensus-registry.yaml"
FORMALIZATION = "lean/formalization.yaml"
CI_GATES = ".github/workflows/ci-gates.yml"

# Classes (a) to (c), and the registry itself from class (d).
FIXED_MEMBERS = (
    "CONSTITUTION.md",
    WAVE2,
    "rfcs/001-consensus-and-propagation.md",
    "rfcs/002-proof-of-work.md",
    "rfcs/003-pq-cryptography-and-privacy.md",
    REGISTRY,
)
LAKE_CONFIGS = ("lakefile.lean", "lakefile.toml")
REGULAR_MODES = ("100644", "100755")
ANCHOR_FIELDS = ("h", "subsidyAtHeight", "scheduledSupplyAfter")

# Prints each .olean's recorded imports as arrays of name components.
OLEAN_READER = """import Lean
open Lean
def main (args : List String) : IO Unit := do
  for file in args do
    let (data, _) ← readModuleData file
    let imports := data.imports.map fun i =>
      Json.arr (i.module.components.map fun c => Json.str c.getString!).toArray
    IO.println (Json.arr imports).compress
"""

# A module is identified by its Lake package directory and its path without extension.
Module = tuple[str, str]


class ManifestError(Exception):
    """One reason the manifest cannot be produced or does not verify."""


class NothingAdmitted(ManifestError):
    """The registry is well formed and lists no spec."""


def show(path: str) -> str:
    return json.dumps(path)


# --- Git objects ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class Entry:
    mode: str
    oid: str


class Commit:
    """The tree of one commit, read only through Git objects."""

    def __init__(self, repo: Path, rev: str) -> None:
        self.repo = repo
        self.env = {k: v for k, v in os.environ.items() if k not in (
            "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_COMMON_DIR")}
        self.sha = self.git("rev-parse", "--verify", "--quiet", "--end-of-options",
                            f"{rev}^{{commit}}").decode().strip()
        self.tree: dict[str, Entry] = {}
        self.blobs: dict[str, bytes] = {}  # Blobs already read, by object ID.
        for record in self.git("ls-tree", "-r", "-z", "--full-tree", self.sha).split(b"\0")[:-1]:
            meta, raw_path = record.split(b"\t", 1)
            mode, _, oid = meta.decode().split(" ")
            path = os.fsdecode(raw_path)
            if path in self.tree:
                raise ManifestError(f"duplicate path {show(path)} in the commit tree")
            self.tree[path] = Entry(mode, oid)

    def git(self, *args: str, stdin: bytes = b"") -> bytes:
        done = subprocess.run(["git", "--no-replace-objects", "-C", str(self.repo), *args],
                              env=self.env, input=stdin, capture_output=True, check=False)
        if done.returncode != 0:
            detail = done.stderr.decode(errors="replace").strip()
            raise ManifestError(f"git {args[0]} failed for {args[-1]!r}: {detail or 'no such object'}")
        return done.stdout

    def require_regular(self, path: str) -> Entry:
        entry = self.tree.get(path)
        if entry is None:
            raise ManifestError(f"{show(path)} is not a file in the commit tree")
        if entry.mode not in REGULAR_MODES:
            raise ManifestError(f"{show(path)} is not a regular file (Git mode {entry.mode})")
        return entry

    def blob(self, path: str) -> bytes:
        oid = self.require_regular(path).oid
        if oid not in self.blobs:
            self.blobs[oid] = self.git("cat-file", "blob", oid)
        return self.blobs[oid]

    def text(self, path: str) -> str:
        try:
            return self.blob(path).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ManifestError(f"{path} is not valid UTF-8") from exc

    def export(self, dest: Path) -> None:
        """Write every regular blob as-is. `git archive` would apply .gitattributes."""
        files = {path: e.oid for path, e in self.tree.items() if e.mode in REGULAR_MODES}
        for path in files:
            if ".lake" in path.split("/"):
                raise ManifestError(f"{show(path)}: tracked Lake build output would taint the build")
        rest = memoryview(self.git("cat-file", "--batch", stdin="".join(
            f"{oid}\n" for oid in files.values()).encode()))
        for path, oid in files.items():
            # Each record is "<oid> blob <size>\n<bytes>\n".
            header = bytes(rest[:200]).split(b"\n", 1)[0]
            fields = header.decode().split(" ")
            if len(fields) != 3 or fields[:2] != [oid, "blob"]:
                raise ManifestError(f"cannot read the Git blob of {show(path)}: {header!r}")
            start, end = len(header) + 1, len(header) + 1 + int(fields[2])
            target = dest / path
            target.parent.mkdir(parents=True, exist_ok=True)
            self.blobs[oid] = bytes(rest[start:end])
            with target.open("xb") as out:
                out.write(self.blobs[oid])
            rest = rest[end + 1:]

    def require_unchanged(self, dest: Path) -> None:
        """Fail if anything rewrote an exported file. Both closures read the export."""
        for path, entry in self.tree.items():
            if entry.mode in REGULAR_MODES and (dest / path).read_bytes() != self.blob(path):
                raise ManifestError(f"{show(path)} changed in the clean export while Lake ran")


# --- Strict readers for the generator's inputs ---------------------------------------------------


def yaml_scalar(raw: str, where: str) -> str:
    """Accept only a plain one-line YAML string that means exactly what it shows."""
    if (not raw or raw != raw.strip(" ") or raw[0] in "\"'#&*!|>%@`{}[],?:-"
            or " #" in raw or ": " in raw or raw.endswith(":")):
        raise ManifestError(f"{where}: unsupported YAML value {show(raw)}")
    return raw


def parse_registry(text: str) -> dict[str, list[str]]:
    keys = ("consensus_spec_files", "consensus_vector_files")
    found: dict[str, list[str]] = {}
    current: list[str] | None = None  # The block list being read, if any.
    for number, line in enumerate(text.split("\n"), 1):
        where = f"{REGISTRY}:{number}"
        if not line or line.startswith("#"):
            continue
        if line.startswith("  - ") and current is not None:
            current.append(yaml_scalar(line[4:], where))
            continue
        match = re.fullmatch(r"([a-z_]+):( \[\])?", line)
        if match is None or match[1] not in keys:
            raise ManifestError(f"{where}: unsupported line {show(line)}")
        if match[1] in found:
            raise ManifestError(f"{where}: {match[1]} appears twice")
        found[match[1]] = []
        current = None if match[2] else found[match[1]]
    for key in keys:
        if key not in found:
            raise ManifestError(f"{key} is missing from {REGISTRY}")
    if found["consensus_vector_files"] and not found["consensus_spec_files"]:
        raise ManifestError(f"{REGISTRY} lists vector files but no spec")
    return found


def parse_locked_specs(text: str) -> set[str]:
    """Read packages[].locked_spec_files. Other package fields are skipped, not interpreted."""
    lines = text.split("\n")
    if lines.count("packages:") != 1:
        raise ManifestError(f"{FORMALIZATION} must have exactly one 'packages:' line")
    locked: set[str] = set()
    package: dict[str, str] | None = None
    seen: set[str] = set()
    in_list = False
    for number, line in enumerate(lines[lines.index("packages:") + 1:], lines.index("packages:") + 2):
        where = f"{FORMALIZATION}:{number}"
        if not line.strip(" ") or line.lstrip(" ").startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            if re.fullmatch(r"[a-z_]+:.*", line) is None:
                raise ManifestError(f"{where}: unsupported line {show(line)}")
            break  # The next top-level key ends the package list.
        if indent == 2:
            if not line.startswith("  - name: "):
                raise ManifestError(f"{where}: expected '- name:', got {show(line)}")
            package, seen, in_list = {"name": yaml_scalar(line[10:], where)}, {"name"}, False
        elif indent == 4:
            match = re.fullmatch(r"    ([a-z_]+):(?: (.*))?", line)
            if package is None or match is None:
                raise ManifestError(f"{where}: unsupported line {show(line)}")
            key, value = match[1], match[2] or ""
            if key in seen:
                raise ManifestError(f"{where}: {key} appears twice in one package")
            seen.add(key)
            in_list = key == "locked_spec_files"
            if key == "path":
                package["path"] = yaml_scalar(value, where)
            if in_list and value not in ("", "[]"):
                raise ManifestError(f"{where}: locked_spec_files must be a block list")
            if value == "[]":
                in_list = False
        elif in_list:
            if not line.startswith("      - ") or package is None:
                raise ManifestError(f"{where}: unsupported locked_spec_files line {show(line)}")
            path = yaml_scalar(line[8:], where)
            if "path" not in package or not path.startswith(package["path"] + "/"):
                raise ManifestError(f"{where}: {show(path)} is outside its package's path")
            locked.add(path)
        elif indent < 4:
            raise ManifestError(f"{where}: unsupported indentation")
    return locked


def parse_g1_patterns(text: str) -> list[str]:
    """Read the shell patterns of the G1 job's only `case "$file" in` branch."""
    jobs = re.findall(r"(?ms)^  g1-spec-lock:\n(.*?)(?=^ {0,2}[^ \n]|\Z)", text)
    if len(jobs) != 1:
        raise ManifestError(f"{CI_GATES} must have exactly one g1-spec-lock job")
    cases = re.findall(r'(?m)^ +case "\$file" in\n +([^\s)]+)\)\n +violations\+=\("\$file"\)\n'
                       r" +;;\n +esac$", jobs[0])
    if len(cases) != 1 or jobs[0].count('case "$file" in') != 1:
        raise ManifestError(f"{CI_GATES}: cannot read the G1 lock patterns")
    patterns = cases[0].split("|")
    for pattern in patterns:
        if re.fullmatch(r"[A-Za-z0-9_./*-]+", pattern) is None:
            raise ManifestError(f"{CI_GATES}: unsupported G1 lock pattern {show(pattern)}")
    return patterns


def shell_match(path: str, patterns: list[str]) -> bool:
    """Match like shell `case`, where * also matches '/'."""
    return any(re.fullmatch(".*".join(map(re.escape, p.split("*"))), path, re.DOTALL)
               for p in patterns)


def parse_emission_anchors(text: str) -> dict[str, tuple[str, str]]:
    """Read the §5 anchor table as {h: (subsidyAtHeight, scheduledSupplyAfter)}."""
    sections = re.findall(r"(?ms)^## 5\. Emission .*?(?=^## )", text)
    header = ("  | `h` | `subsidyAtHeight(h)` (atoms) | `scheduledSupplyAfter(h)` (atoms) "
              "| Milestone / Boundary |\n  | --- | --- | --- | --- |\n")
    if len(sections) != 1 or sections[0].count(header) != 1:
        raise ManifestError(f"{WAVE2}: cannot find the §5 emission anchor table")
    anchors: dict[str, tuple[str, str]] = {}
    for line in sections[0].split(header)[1].split("\n"):
        if not line.strip():
            break
        match = re.fullmatch(r"  \| `([\d_]+)` \| `([\d_]+)` \| `([\d_]+)` \| .* \|", line)
        if match is None:
            raise ManifestError(f"{WAVE2}: unreadable §5 emission anchor {show(line)}")
        height, subsidy, supply = (value.replace("_", "") for value in match.groups())
        if height in anchors:
            raise ManifestError(f"{WAVE2}: §5 emission anchor h = {height} appears twice")
        anchors[height] = (subsidy, supply)
    if not anchors:
        raise ManifestError(f"{WAVE2}: the §5 emission anchor table is empty")
    return anchors


def holds_anchors(raw: bytes, anchors: dict[str, tuple[str, str]]) -> bool:
    """True if a JSON file has every anchor, as §5's decimal strings, and contradicts none."""
    def unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
        if len({key for key, _ in pairs}) != len(pairs):
            raise ValueError("duplicate JSON key")
        return dict(pairs)

    try:
        stack = [json.loads(raw.decode("utf-8"), object_pairs_hook=unique)]
    except (ValueError, RecursionError):
        return False
    held: set[str] = set()
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            stack.extend(node.values())
            height, subsidy, supply = (node.get(field) for field in ANCHOR_FIELDS)
            if isinstance(height, str) and height in anchors:
                if (subsidy, supply) != anchors[height]:
                    return False
                held.add(height)
    return held == set(anchors)


# --- Lake packages -------------------------------------------------------------------------------


def package_of(path: str, commit: Commit) -> str:
    """The nearest ancestor directory that has any Lake package file."""
    parent = path.rpartition("/")[0]
    while parent:
        if any(f"{parent}/{name}" in commit.tree
               for name in (*LAKE_CONFIGS, "lean-toolchain", "lake-manifest.json")):
            return parent
        parent = parent.rpartition("/")[0]
    raise ManifestError(f"{show(path)} is in no Lake package (no Lake configuration file above it)")


def package_files(package: str, commit: Commit) -> list[str]:
    configs = [f"{package}/{name}" for name in LAKE_CONFIGS if f"{package}/{name}" in commit.tree]
    if not configs:
        raise ManifestError(f"Lake package {package} has no Lake configuration file")
    if len(configs) > 1:
        raise ManifestError(f"Lake package {package} has more than one Lake configuration file")
    toolchain = f"{package}/lean-toolchain"
    if toolchain not in commit.tree:
        raise ManifestError(f"Lake package {package} has no lean-toolchain")
    lock = f"{package}/lake-manifest.json"
    return [*configs, toolchain, *([lock] if lock in commit.tree else [])]


def pinned_version(packages: set[str], commit: Commit) -> str:
    """The one Lean release all listed packages pin. Lake would use only the root package's."""
    pins = {package: commit.text(f"{package}/lean-toolchain") for package in sorted(packages)}
    if len(set(pins.values())) != 1:
        raise ManifestError("listed Lake packages pin different Lean toolchains: "
                            + ", ".join(f"{p} {show(pin.strip())}" for p, pin in pins.items()))
    match = re.fullmatch(r"leanprover/lean4:v(\d+\.\d+\.\d+(?:-rc\d+)?)\n?", next(iter(pins.values())))
    if match is None:
        raise ManifestError("lean-toolchain does not name an official Lean release: "
                            + show(next(iter(pins.values()))))
    return match[1]


# --- Lean import closure -------------------------------------------------------------------------


def run_lean_tool(command: list[str], cwd: Path, env: dict[str, str]) -> str:
    """The only place that runs Lean or Lake."""
    try:
        done = subprocess.run(command, cwd=cwd, env=env, capture_output=True, check=False)
    except FileNotFoundError as exc:
        raise ManifestError(f"{command[0]} not found: the pinned Lean toolchain is required") from exc
    if done.returncode != 0:
        output = (done.stderr + done.stdout).decode(errors="replace").strip()
        raise ManifestError(f"{' '.join(command)} failed in {cwd.name}: {output}")
    return done.stdout.decode("utf-8")


@dataclass
class LakeEnv:
    """One package of the clean export, as the pinned Lake resolves it."""
    root: Path  # The export directory.
    cwd: Path
    env: dict[str, str]
    lean: str
    sysroot: Path
    source_roots: list[Path]
    olean_roots: list[Path]


def open_lake(root: Path, package: str, version: str) -> LakeEnv:
    # Drop caller overrides (ELAN_TOOLCHAIN beats lean-toolchain) and Lake's shared artifact cache.
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("LEAN", "LAKE")) and k != "ELAN_TOOLCHAIN"}
    env.update(LAKE_NO_CACHE="true", LAKE_ARTIFACT_CACHE="false",
               LAKE_CONFIG=str(root.parent / "no-lake-config.toml"))
    cwd = root / package
    values: dict[str, str] = {}
    for line in run_lean_tool(["lake", "env"], cwd, env).split("\n"):
        key, _, value = line.partition("=")
        if key in ("LEAN_SYSROOT", "LEAN_SRC_PATH", "LEAN_PATH"):
            if key in values or not value:
                raise ManifestError(f"lake env gave no single value for {key}")
            values[key] = value
    if len(values) != 3:
        raise ManifestError("lake env did not report LEAN_SYSROOT, LEAN_SRC_PATH and LEAN_PATH")
    sysroot = Path(os.path.realpath(values["LEAN_SYSROOT"]))
    lean = str(sysroot / "bin" / "lean")
    banner = run_lean_tool([lean, "--version"], cwd, env)
    if not banner.startswith(f"Lean (version {version}, ") or not banner.rstrip().endswith("Release)"):
        raise ManifestError(f"lean-toolchain pins {version}, but the resolved toolchain is "
                            + show(banner.strip()))
    env.update(LEAN_SRC_PATH=values["LEAN_SRC_PATH"], LEAN_PATH=values["LEAN_PATH"])

    def roots(value: str) -> list[Path]:
        return [Path(os.path.realpath(cwd / part)) for part in value.split(os.pathsep) if part]

    return LakeEnv(root, cwd, env, lean, sysroot,
                   roots(values["LEAN_SRC_PATH"]), roots(values["LEAN_PATH"]))


def inside(path: Path, parent: Path) -> str | None:
    return path.relative_to(parent).as_posix() if path.is_relative_to(parent) else None


def source_closure(lake: LakeEnv, specs: list[str], commit: Commit) -> set[str]:
    """In-repository files reached by applying the pinned `lean --src-deps` recursively."""
    closure: set[str] = set()
    todo = list(specs)
    while todo:
        source = todo.pop()
        if source in closure:
            continue
        closure.add(source)
        listed = run_lean_tool([lake.lean, "--src-deps", str(lake.root / source)], lake.cwd, lake.env)
        for line in filter(None, listed.split("\n")):
            path = Path(os.path.realpath(line))
            in_repo = inside(path, lake.root)
            if in_repo is not None and in_repo in commit.tree:
                commit.require_regular(in_repo)
                todo.append(in_repo)
            elif inside(path, lake.sysroot / "src" / "lean") is None or not path.is_file():
                raise ManifestError(
                    f"{source} has an import that resolves to {show(in_repo or line)}, which is "
                    "neither a tracked file nor part of the pinned Lean release")
    return closure


def compiled_closure(lake: LakeEnv, specs: list[str], commit: Commit) -> set[Module]:
    """The same closure, from the imports recorded in the .olean files of a fresh build."""
    reader = lake.root.parent / "ReadImports.lean"
    reader.write_text(OLEAN_READER, encoding="utf-8")
    package = inside(lake.cwd, lake.root)
    shipped = lake.sysroot / "lib" / "lean"
    local_roots = [r for r in dict.fromkeys(lake.olean_roots) if inside(r, shipped) is None]

    def locate(name: str) -> tuple[Module, Path] | None:
        """Find a module's build output. None means the pinned release ships it."""
        hits = [root / f"{name}.olean" for root in local_roots if (root / f"{name}.olean").is_file()]
        is_shipped = (shipped / f"{name}.olean").is_file()
        if len(hits) + is_shipped != 1:
            raise ManifestError(f"compiled module {show(name)} resolves to "
                                f"{len(hits) + is_shipped} files, expected exactly one")
        if is_shipped:
            return None
        in_repo = inside(hits[0], lake.root)
        if in_repo is None:
            raise ManifestError(f"compiled module {show(name)} is outside the clean export")
        return (package_of(in_repo, commit), name), hits[0]

    run_lean_tool(["lake", "build", *(s.removeprefix(f"{package}/") for s in specs)],
                  lake.cwd, lake.env)
    closure: set[Module] = set()
    todo = [module_of(spec, lake, commit)[1] for spec in specs]
    while todo:
        batch: list[Path] = []
        for name in dict.fromkeys(todo):
            found = locate(name)
            if found is not None and found[0] not in closure:
                closure.add(found[0])
                batch.append(found[1])
        todo = []
        if batch:
            output = run_lean_tool([lake.lean, "--run", str(reader), *map(str, batch)],
                                   lake.cwd, lake.env)
            for line in filter(None, output.split("\n")):
                todo.extend("/".join(parts) for parts in json.loads(line))
    return closure


def module_of(source: str, lake: LakeEnv, commit: Commit) -> Module:
    names = {inside(lake.root / source, root) for root in lake.source_roots} - {None}
    if not source.endswith(".lean") or len(names) != 1:
        raise ManifestError(f"{show(source)} does not belong to exactly one Lean source root")
    return package_of(source, commit), str(names.pop()).removesuffix(".lean")


def lean_closure(specs: list[str], version: str, commit: Commit) -> set[str]:
    """Compute the import closure both ways and fail unless they agree."""
    closure: set[str] = set()
    with tempfile.TemporaryDirectory(prefix="spec-manifest-") as temp:
        root = Path(os.path.realpath(temp)) / "export"
        root.mkdir()
        commit.export(root)
        for package in sorted({package_of(spec, commit) for spec in specs}):
            own = [spec for spec in specs if package_of(spec, commit) == package]
            lake = open_lake(root, package, version)
            sources = source_closure(lake, own, commit)
            resolved = {module_of(source, lake, commit) for source in sources}
            compiled = compiled_closure(lake, own, commit)
            if resolved != compiled:
                names = sorted("/".join(module) for module in resolved ^ compiled)
                raise ManifestError("the source import closure and the compiled .olean imports "
                                    f"disagree on: {', '.join(names)}")
            commit.require_unchanged(root)
            closure |= sources
    return closure


# --- Manifest ------------------------------------------------------------------------------------


def render(paths: list[str], commit: Commit) -> bytes:
    if len(set(paths)) != len(paths):
        repeated = sorted({path for path in paths if paths.count(path) > 1})
        raise ManifestError(f"duplicate path {show(repeated[0])}")
    lines = []
    for path in sorted(paths, key=os.fsencode):
        raw = os.fsencode(path)
        if any(byte < 0x20 or byte == 0x7F for byte in raw):
            raise ManifestError(f"{show(path)} contains a control byte")
        lines.append(hashlib.sha256(commit.blob(path)).hexdigest().encode() + b"  " + raw + b"\n")
    return b"".join(lines)


def build_manifest(commit: Commit) -> bytes:
    for path in FIXED_MEMBERS:
        commit.require_regular(path)
    registry = parse_registry(commit.text(REGISTRY))
    specs, vectors = registry["consensus_spec_files"], registry["consensus_vector_files"]
    # Reject bad entries before Lean runs: duplicates, control bytes, missing and non-regular files.
    render([*FIXED_MEMBERS, *specs, *vectors], commit)

    locked = parse_locked_specs(commit.text(FORMALIZATION))
    patterns = parse_g1_patterns(commit.text(CI_GATES))
    anchors = parse_emission_anchors(commit.text(WAVE2))
    if not specs:  # After the parsers, so that `check` reports a file they cannot read already now.
        raise NothingAdmitted(f"consensus_spec_files is empty in {REGISTRY}: "
                              "no consensus component has been admitted yet")
    for spec in specs:
        if not spec.endswith("Spec.lean"):
            raise ManifestError(f"{show(spec)} in consensus_spec_files is not a *Spec.lean file")
        if spec not in locked:
            raise ManifestError(f"{spec} is not in any package's locked_spec_files in {FORMALIZATION}")
        if not shell_match(spec, patterns):
            raise ManifestError(f"{spec} matches no G1 lock pattern in {CI_GATES}")
    if any(spec.rpartition("/")[2] == "EmissionSpec.lean" for spec in specs):
        if not any(holds_anchors(commit.blob(path), anchors) for path in vectors):
            raise ManifestError("consensus_spec_files lists EmissionSpec.lean, but no file in "
                                "consensus_vector_files holds the wave2 §5 emission anchors")

    packages = {package_of(spec, commit) for spec in specs}
    for package in sorted(packages):
        package_files(package, commit)
    closure = lean_closure(specs, pinned_version(packages, commit), commit)
    if not closure >= set(specs):  # Defensive: source_closure starts from the specs.
        raise ManifestError("the import closure does not contain every listed spec")
    packages = {package_of(path, commit) for path in closure}
    configs = [path for package in sorted(packages) for path in package_files(package, commit)]
    pinned_version(packages, commit)
    return render([*FIXED_MEMBERS, *vectors, *sorted(closure), *configs], commit)


def describe_difference(expected: bytes, actual: bytes) -> str:
    def entries(raw: bytes) -> dict[str, str]:
        rows = (line.rstrip(b"\r").partition(b"  ") for line in raw.split(b"\n") if line)
        return {os.fsdecode(path): os.fsdecode(digest) for digest, _, path in rows}

    want, have = entries(expected), entries(actual)
    parts = []
    for label, paths in (("missing", want.keys() - have.keys()),
                         ("unexpected", have.keys() - want.keys()),
                         ("wrong hash", {p for p in want.keys() & have.keys() if want[p] != have[p]})):
        if paths:
            parts.append(f"{label}: {', '.join(map(show, sorted(paths)))}")
    return "; ".join(parts) or "same paths and hashes, but the order, repeats or line endings differ"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate or verify the specification manifest "
                                     "(wave2 §6.1 step 1) from Git objects.")
    parser.add_argument("--repo", type=Path, default=Path("."), help="Git repository (default: .)")
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate", help="print the manifest to stdout")
    verify = commands.add_parser("verify", help="regenerate and compare byte for byte")
    check = commands.add_parser("check", help=f"verify {MANIFEST} if it is committed, else generate")
    for command in (generate, verify, check):
        command.add_argument("--commit", required=True, help="launch commit")
    verify.add_argument("--manifest", type=Path,
                        help=f"file to check (default: {MANIFEST} as committed at --commit)")
    args = parser.parse_args(argv)
    given = None
    try:
        commit = Commit(args.repo, args.commit)
        if args.command == "verify" and args.manifest:
            given = args.manifest.read_bytes()
        elif args.command == "verify" or (args.command == "check" and MANIFEST in commit.tree):
            given = commit.blob(MANIFEST)
        manifest = build_manifest(commit)
        if given is not None and given != manifest:
            raise ManifestError(f"manifest does not match commit {commit.sha}: "
                                + describe_difference(manifest, given))
    except (ManifestError, OSError) as exc:
        if args.command == "check" and given is None and isinstance(exc, NothingAdmitted):
            print(f"spec_manifest: nothing to generate: {exc}", file=sys.stderr)
            return 0
        print(f"spec_manifest: error: {exc}", file=sys.stderr)
        return 1
    if given is None:
        sys.stdout.buffer.write(manifest)
        sys.stdout.buffer.flush()
    print(f"spec_manifest: {'generated' if given is None else 'verified'} at commit {commit.sha}, "
          f"manifest SHA-256 {hashlib.sha256(manifest).hexdigest()}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
