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
Module names are kept as path components, so `«A.B»` (file A.B.lean) is not
`A.B` (file A/B.lean). A package that moves its sources or build outputs
(srcDir, buildDir, leanLibDir, lakeDir, packagesDir), nests another Lake
package, or depends on anything but a sibling package fails the check, because
coverage assumes the default layout. lean_export.lean refuses unsafe,
@[extern] and @[implemented_by] constants, which the checkers never see,
except the shape of Lean's generated `I.ctorIdx` / `I.ctorIdx._impl` pair.
Prints one Markdown table row: package, coverage, result, wall time and peak
RSS of the largest child process.
"""
import argparse
import json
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
# Lake settings that move sources or build outputs; coverage assumes the defaults
DIR_KEYS = {"srcDir": ".", "buildDir": ".lake/build", "leanLibDir": "lib/lean",
            "lakeDir": ".lake", "packagesDir": ".lake/packages"}


def lean_name(name: str) -> tuple[str, ...]:
    """Module name `A.«b-c».D` -> ("A", "b-c", "D"), the components of its path A/b-c/D.lean.

    Components stay separate, so `«A.B»` (file A.B.lean) and `A.B` (file A/B.lean) differ.
    """
    parts, i = [], 0
    while True:
        part = NAME_PART.match(name, i)
        if not part:
            raise ValueError(f"not a Lean module name: {name!r}")
        parts.append(part.group(1) if part.group(1) is not None else part.group(2))
        i = part.end()
        if i == len(name):
            break
        if name[i] != ".":
            raise ValueError(f"not a Lean module name: {name!r}")
        i += 1
    if any(p in ("", ".", "..") or "/" in p for p in parts):
        raise ValueError(f"not a Lean module name: {name!r}")
    return tuple(parts)


def check_package(pkg: Path) -> None:
    """Refuse nested Lake packages and dependencies that are not sibling packages.

    Both would be outside the per-package replay matrix.
    """
    for f in pkg.rglob("lakefile.*"):
        rel = f.relative_to(pkg)
        if rel.parts[0] != ".lake" and len(rel.parts) > 1 and f.suffix in (".lean", ".toml"):
            raise ValueError(f"nested Lake package {rel} is not supported")
    manifest = pkg / "lake-manifest.json"
    if manifest.is_file():
        for dep in json.loads(manifest.read_text()).get("packages", []):
            if dep.get("type") != "path":
                raise ValueError(f"dependency {dep.get('name')!r} is not a local path")
            # a sibling package (lean/<dep>) is replayed by its own matrix leg
            where = (pkg / dep.get("dir", "")).resolve()
            if where.parent != pkg.resolve().parent or not any(
                    (where / f).is_file() for f in ("lakefile.lean", "lakefile.toml")):
                raise ValueError(f"dependency {dep.get('name')!r} is not a sibling package")


def lake_config(pkg: Path) -> dict:
    """The package configuration as Lake loads it, in Lake's TOML form."""
    check_package(pkg)
    if (pkg / "lakefile.toml").is_file() and (pkg / "lakefile.lean").is_file():
        # Lake would load lakefile.lean; refuse rather than guess which one a reader means.
        raise ValueError("both lakefile.lean and lakefile.toml are present")
    if (pkg / "lakefile.toml").is_file():
        config = tomllib.loads((pkg / "lakefile.toml").read_text())
        check_dirs(config)
        return config
    if not (pkg / "lakefile.lean").is_file():
        return {}
    with tempfile.TemporaryDirectory() as d:
        out = Path(d) / "lakefile.toml"
        subprocess.run(["lake", "translate-config", "toml", str(out)], cwd=pkg, check=True,
                       stdout=subprocess.DEVNULL)
        config = tomllib.loads(out.read_text())
    check_dirs(config)
    return config


def check_dirs(config: dict) -> None:
    """Refuse a package that moves sources or build outputs (coverage assumes the defaults)."""
    targets = [config] + config.get("lean_lib", []) + config.get("lean_exe", [])
    for table in targets:
        for key, default in DIR_KEYS.items():
            if key in table and table[key].rstrip("/") not in (default, f"./{default}"):
                raise ValueError(f"non-default {key} = {table[key]!r} is not supported")


def exe_roots(pkg: Path) -> set[tuple[str, ...]]:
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


def module_name(rel: Path) -> tuple[str, ...]:
    return rel.with_suffix("").parts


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
        code = replay_group(pkg, ["/".join(name) for name in names], thms_only, paranoid)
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
    except (OSError, ValueError, KeyError, AttributeError, subprocess.CalledProcessError,
            tomllib.TOMLDecodeError) as err:  # json.JSONDecodeError is a ValueError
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
        if code:
            print(f"::error::{args.pkg}: external checker replay failed (exit {code})",
                  file=sys.stderr)
    wall = time.monotonic() - start

    rss_mib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // 1024
    print(f"| `{args.pkg}` | {coverage} | {result} | {wall / 60:.1f} min | {rss_mib} MiB |")
    return 1 if missing or code else 0


if __name__ == "__main__":
    sys.exit(main())
