"""Replay one Lake package through Lean's external checkers (#83).

Run from the repository root after `lake build` in the package:
python3 -I scripts/lean_check.py lean/CoreLemmas [--paranoid]
python3 -m unittest discover -s scripts -p test_lean_check.py

1. Coverage: every module under lean/<pkg>/ must have a built .olean, so a
   module outside the default targets cannot escape the replay.
2. scripts/lean_export.lean exports the constants those modules declare,
   with all their dependencies, and `lake check --from-export` replays the
   export in a bwrap sandbox, accepting only propext, Classical.choice and
   Quot.sound. A plain `lake check` cannot be used here: its sandbox cannot
   read `require ... from "../CoreLemmas"`, two default-target executables
   collide on `main`, and its whole-environment export of `import Std` made
   nanoda exceed 30 GB on monetary-invariants.
Executable roots (tooling) and AxiomCheck.lean (a text manifest) are skipped.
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
NAME = r'«[^»]*»|"[^"]*"|[\w.]+'
EXE_RE = re.compile(rf"^lean_exe\s+({NAME})(.*?)(?=^\S|\Z)", re.M | re.S)
ROOT_RE = re.compile(rf"(?:^|\s)root\s*:=\s*`?({NAME})")
STRING_RE = re.compile(r'"(?:\\.|[^"\\])*"')


def strip_lean(src: str) -> str:
    """Blank out `--` and nested /- -/ comments; string literals are kept as they are."""
    out, i, depth = [], 0, 0
    while i < len(src):
        if not depth and src[i] == '"':
            end = STRING_RE.match(src, i)
            j = end.end() if end else len(src)
            out.append(src[i:j])
            i = j
        elif src.startswith("/-", i):
            depth, i = depth + 1, i + 2
        elif depth and src.startswith("-/", i):
            depth, i = depth - 1, i + 2
        elif depth:
            out.append("\n" if src[i] == "\n" else " ")
            i += 1
        elif src.startswith("--", i):
            j = src.find("\n", i)
            i = j if j >= 0 else len(src)
        else:
            out.append(src[i])
            i += 1
    return "".join(out)


def lean_name(token: str) -> str:
    return token.strip('"').replace("«", "").replace("»", "")


def exe_roots(pkg: Path) -> set[str]:
    """Root modules of the package's lean_exe targets (Lake defaults root to the name)."""
    roots = set()
    if (pkg / "lakefile.toml").is_file():
        data = tomllib.loads((pkg / "lakefile.toml").read_text())
        roots |= {e.get("root", e["name"]) for e in data.get("lean_exe", [])}
    if (pkg / "lakefile.lean").is_file():
        for name, body in EXE_RE.findall(strip_lean((pkg / "lakefile.lean").read_text())):
            root = ROOT_RE.search(body)
            roots.add(lean_name(root.group(1) if root else name))
    return roots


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


def uncovered(pkg: Path) -> list[str]:
    """Return modules under pkg that `lake build` did not compile."""
    out = pkg / ".lake" / "build" / "lib" / "lean"
    return [str(rel) for rel in modules(pkg) if not (out / rel.with_suffix(".olean")).is_file()]


def replay(pkg: Path, paranoid: bool) -> int:
    names = [".".join(rel.with_suffix("").parts) for rel in modules(pkg)]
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

    if not args.pkg.is_dir() or not modules(args.pkg):
        print(f"::error::{args.pkg}: no Lean modules to check", file=sys.stderr)
        return 1
    missing = uncovered(args.pkg)
    coverage = "all modules built" if not missing else "missing " + ", ".join(missing)
    if missing:
        print(f"::error::{args.pkg}: not built by the default targets: {', '.join(missing)}",
              file=sys.stderr)

    start = time.monotonic()
    if missing:
        code, result = 1, "not run"
    else:
        code = replay(args.pkg, args.paranoid)
        result = "accepted" if code == 0 else f"failed (exit {code})"
    wall = time.monotonic() - start

    rss_mib = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // 1024
    print(f"| `{args.pkg}` | {coverage} | {result} | {wall / 60:.1f} min | {rss_mib} MiB |")
    return 1 if missing or code else 0


if __name__ == "__main__":
    sys.exit(main())
