"""Replay one Lake package through Lean's external checkers (#83).

Run from the repository root after `lake build` in the package:
python3 -I scripts/lean_check.py lean/CoreLemmas [--paranoid]
python3 -m unittest discover -s scripts -p test_lean_check.py

1. Coverage: every module under lean/<pkg>/, executable roots included, must
   have a built .olean that is newer than its source, so a module outside the
   default targets cannot escape the replay, and neither can a stale or
   pre-seeded .olean (CI also deletes every .lake directory before
   `lake build`).
2. scripts/lean_export.lean exports the constants those modules declare,
   with all their dependencies, and `lake check --from-export` replays the
   export in a bwrap sandbox, accepting only propext, Classical.choice and
   Quot.sound. A plain `lake check` cannot be used here: its sandbox cannot
   read `require ... from "../CoreLemmas"`, two default-target executables
   collide on `main`, and its whole-environment export of `import Std` made
   nanoda exceed 30 GB on monetary-invariants.
Library modules are replayed in one export. Each lean_exe root is replayed in
an export of its own, restricted to its proofs (theorems, axioms, and Prop-typed
definitions; skipped if it has none), because every root defines `main`. So declaring a module as an
executable root does not keep a proof out of coverage or replay.
A root AxiomCheck.lean is skipped only if it is the text manifest that
Axioms.lean parses (`import` and `#print axioms` lines); otherwise it is a
module. The executable roots come from
Lake itself: a lakefile.lean is translated with `lake translate-config toml`,
so strings, comments, attributes and «» names are read exactly as
`lake build` reads them, and a lakefile that Lake cannot load fails the check.
Prints one Markdown table row: package, coverage, result, wall time and peak
RSS of the largest child process.
"""
import argparse
import re
import resource
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

TEXT_ONLY = {"lakefile.lean"}
MANIFEST = "AxiomCheck.lean"
EXPORTER = Path(__file__).resolve().with_name("lean_export.lean")
NAME_PART = re.compile(r"«([^»]*)»|([^.«»]+)")


def lean_name(name: str) -> str:
    """Module name `A.«b-c».D` -> `A.b-c.D`, as its file path A/b-c/D.lean spells it."""
    parts, i = [], 0
    while True:
        part = NAME_PART.match(name, i)
        if not part:
            raise ValueError(f"not a Lean module name: {name!r}")
        parts.append(part.group(1) if part.group(1) is not None else part.group(2))
        i = part.end()
        if i == len(name):
            return ".".join(parts)
        if name[i] != ".":
            raise ValueError(f"not a Lean module name: {name!r}")
        i += 1


def lake_config(pkg: Path) -> dict:
    """The package configuration as Lake loads it, in Lake's TOML form."""
    if (pkg / "lakefile.toml").is_file() and (pkg / "lakefile.lean").is_file():
        # Lake would load lakefile.lean; refuse rather than guess which one a reader means.
        raise ValueError("both lakefile.lean and lakefile.toml are present")
    if (pkg / "lakefile.toml").is_file():
        return tomllib.loads((pkg / "lakefile.toml").read_text())
    if not (pkg / "lakefile.lean").is_file():
        return {}
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "lakefile.toml"
        subprocess.run(["lake", "translate-config", "toml", str(out)], cwd=pkg, check=True,
                       stdout=subprocess.DEVNULL)
        return tomllib.loads(out.read_text())


def exe_roots(pkg: Path) -> set[str]:
    """Root modules of the package's lean_exe targets (Lake defaults root to the name)."""
    return {lean_name(e.get("root", e["name"])) for e in lake_config(pkg).get("lean_exe", [])}


def split_modules(pkg: Path) -> tuple[list[Path], list[Path]]:
    """Relative paths of the package's library modules and of its lean_exe root modules."""
    roots = exe_roots(pkg)
    libs, exes = [], []
    for src in sorted(pkg.rglob("*.lean")):
        rel = src.relative_to(pkg)
        if rel.parts[0] == ".lake" or str(rel) in TEXT_ONLY:
            continue
        if str(rel) == MANIFEST and is_manifest(src.read_text()):
            continue
        (exes if module_name(rel) in roots else libs).append(rel)
    return libs, exes


def modules(pkg: Path) -> list[Path]:
    """Relative paths of the package's proof and library modules."""
    return split_modules(pkg)[0]


def module_name(rel: Path) -> str:
    return ".".join(rel.with_suffix("").parts)


def is_manifest(text: str) -> bool:
    """The AxiomCheck.lean format, parsed as listedTheorems in lean/*/Axioms.lean parses it."""
    for raw in text.split("\n"):
        line = raw.replace("\r", "").replace("\t", " ").split("--")[0]
        words = line.split(" ")
        words = [w for w in words if w]
        if not (words == [] or (len(words) == 2 and words[0] == "import")
                or (len(words) == 3 and words[:2] == ["#print", "axioms"])):
            return False
    return True


def uncovered(pkg: Path, mods: list[Path] | None = None) -> list[str]:
    """Return modules under pkg, exe roots included, with no .olean or a stale one.

    An .olean reached through a symlink (the file or any directory below .lake) does
    not count: it could point at a pre-built file from anywhere.
    """
    out = pkg / ".lake" / "build" / "lib" / "lean"
    missing = []
    for rel in sum(split_modules(pkg), []) if mods is None else mods:
        olean = out / rel.with_suffix(".olean")
        linked = any(p.is_symlink() for p in [olean, *olean.parents][:len(rel.parts) + 4])
        if (linked or not olean.is_file()
                or olean.stat().st_mtime <= (pkg / rel).stat().st_mtime):
            missing.append(str(rel))
    return missing


def replay(pkg: Path, libs: list[Path], exes: list[Path], paranoid: bool) -> int:
    """Replay the library modules together, then the theorems of each executable root.

    Executable roots each define `main`, so they cannot share one environment. Each root's
    own theorems and axioms are replayed on their own, so a lean_exe root cannot keep a
    proof out of replay; tooling roots that declare none (Axioms, ExportVectors) are skipped
    rather than exporting the `Lean` meta-level code they import.
    """
    groups = ([([module_name(rel) for rel in libs], False)] if libs else []) + \
        [([module_name(rel)], True) for rel in exes]
    for names, thms_only in groups:
        code = replay_group(pkg, names, thms_only, paranoid)
        if code:
            return code
    return 0


def replay_group(pkg: Path, names: list[str], thms_only: bool, paranoid: bool) -> int:
    flag = ["--theorems-only"] if thms_only else []
    with tempfile.NamedTemporaryFile(suffix=".ndjson") as export:
        code = subprocess.run(["lake", "env", "lean", "--run", str(EXPORTER), *flag, "--", *names],
                              cwd=pkg, stdout=export).returncode
        if code:  # `lean --run` reports errors on stdout
            print(Path(export.name).read_text()[:4000], file=sys.stderr)
            return code
        if thms_only and Path(export.name).stat().st_size == 0:
            return 0  # an executable root with no theorems or axioms
        cmd = ["lake", "check", f"--from-export={export.name}"]
        return subprocess.run(cmd + (["--paranoid"] if paranoid else []), cwd=pkg).returncode


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("pkg", type=Path)
    ap.add_argument("--paranoid", action="store_true")
    args = ap.parse_args(argv)

    if (args.pkg / ".lake").is_symlink():
        # a committed .lake link could point at pre-built .olean files elsewhere in the tree
        print(f"::error::{args.pkg}: .lake is a symlink", file=sys.stderr)
        return 1
    try:  # the lakefile is evaluated once; OSError includes a missing `lake`
        libs, exes = split_modules(args.pkg) if args.pkg.is_dir() else ([], [])
        missing = uncovered(args.pkg, libs + exes)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError,
            tomllib.TOMLDecodeError) as err:
        print(f"::error::{args.pkg}: cannot read the Lake configuration: {err}", file=sys.stderr)
        return 1
    if not libs + exes:
        print(f"::error::{args.pkg}: no Lean modules to check", file=sys.stderr)
        return 1
    coverage = (f"all {len(libs)} modules and {len(exes)} exe roots built" if not missing
                else "missing " + ", ".join(missing))
    if missing:
        print(f"::error::{args.pkg}: no fresh .olean from the default targets: "
              f"{', '.join(missing)}",
              file=sys.stderr)

    start = time.monotonic()
    if missing:
        code, result = 1, "not run"
    else:
        code = replay(args.pkg, libs, exes, args.paranoid)
        result = "accepted" if code == 0 else f"failed (exit {code})"
    wall = time.monotonic() - start

    rss_mib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // 1024
    print(f"| `{args.pkg}` | {coverage} | {result} | {wall / 60:.1f} min | {rss_mib} MiB |")
    return 1 if missing or code else 0


if __name__ == "__main__":
    sys.exit(main())
