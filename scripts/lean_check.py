"""Replay one Lake package through Lean's external checkers (#83).

Run from the repository root after `lake build` in the package:
python3 -I scripts/lean_check.py lean/CoreLemmas [--paranoid]
python3 -m unittest discover -s scripts -p test_lean_check.py

1. Coverage: every module under lean/<pkg>/ must have a built .olean that is
   newer than its source, so a module outside the default targets cannot
   escape the replay, and neither can a stale or pre-seeded .olean (CI also
   deletes every .lake directory before `lake build`).
2. scripts/lean_export.lean exports the constants those modules declare,
   with all their dependencies, and `lake check --from-export` replays the
   export in a bwrap sandbox, accepting only propext, Classical.choice and
   Quot.sound. A plain `lake check` cannot be used here: its sandbox cannot
   read `require ... from "../CoreLemmas"`, two default-target executables
   collide on `main`, and its whole-environment export of `import Std` made
   nanoda exceed 30 GB on monetary-invariants.
Executable roots (tooling) and AxiomCheck.lean (a text manifest) are skipped.
The executable roots come from Lake itself: a lakefile.lean is translated with
`lake translate-config toml`, so strings, comments, attributes and «» names are
read exactly as `lake build` reads them, and a lakefile that Lake cannot load
fails the check.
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

TEXT_ONLY = {"AxiomCheck.lean", "lakefile.lean"}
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


def modules(pkg: Path) -> list[Path]:
    """Relative paths of the package's proof and library modules."""
    skip = exe_roots(pkg)
    found = []
    for src in sorted(pkg.rglob("*.lean")):
        rel = src.relative_to(pkg)
        if rel.parts[0] == ".lake" or str(rel) in TEXT_ONLY:
            continue
        if ".".join(rel.with_suffix("").parts) not in skip:
            found.append(rel)
    return found


def uncovered(pkg: Path, mods: list[Path] | None = None) -> list[str]:
    """Return modules under pkg with no .olean, or one older than the source."""
    out = pkg / ".lake" / "build" / "lib" / "lean"
    missing = []
    for rel in modules(pkg) if mods is None else mods:
        olean = out / rel.with_suffix(".olean")
        if not olean.is_file() or olean.stat().st_mtime < (pkg / rel).stat().st_mtime:
            missing.append(str(rel))
    return missing


def replay(pkg: Path, mods: list[Path], paranoid: bool) -> int:
    names = [".".join(rel.with_suffix("").parts) for rel in mods]
    with tempfile.NamedTemporaryFile(suffix=".ndjson") as export:
        code = subprocess.run(["lake", "env", "lean", "--run", str(EXPORTER), *names],
                              cwd=pkg, stdout=export).returncode
        if code:  # `lean --run` reports errors on stdout
            print(Path(export.name).read_text()[:4000], file=sys.stderr)
            return code
        cmd = ["lake", "check", f"--from-export={export.name}"]
        return subprocess.run(cmd + (["--paranoid"] if paranoid else []), cwd=pkg).returncode


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("pkg", type=Path)
    ap.add_argument("--paranoid", action="store_true")
    args = ap.parse_args(argv)

    try:  # the lakefile is evaluated once; OSError includes a missing `lake`
        mods = modules(args.pkg) if args.pkg.is_dir() else []
        missing = uncovered(args.pkg, mods)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError,
            tomllib.TOMLDecodeError) as err:
        print(f"::error::{args.pkg}: cannot read the Lake configuration: {err}", file=sys.stderr)
        return 1
    if not mods:
        print(f"::error::{args.pkg}: no Lean modules to check", file=sys.stderr)
        return 1
    coverage = "all modules built" if not missing else "missing " + ", ".join(missing)
    if missing:
        print(f"::error::{args.pkg}: no fresh .olean from the default targets: "
              f"{', '.join(missing)}",
              file=sys.stderr)

    start = time.monotonic()
    if missing:
        code, result = 1, "not run"
    else:
        code = replay(args.pkg, mods, args.paranoid)
        result = "accepted" if code == 0 else f"failed (exit {code})"
    wall = time.monotonic() - start

    rss_mib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // 1024
    print(f"| `{args.pkg}` | {coverage} | {result} | {wall / 60:.1f} min | {rss_mib} MiB |")
    return 1 if missing or code else 0


if __name__ == "__main__":
    sys.exit(main())
