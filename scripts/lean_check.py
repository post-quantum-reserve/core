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
from pathlib import Path

TEXT_ONLY = {"AxiomCheck.lean", "lakefile.lean"}
EXPORTER = Path(__file__).resolve().with_name("lean_export.lean")
ROOT_RE = re.compile(r"^\s*root\s*:?=\s*[`\"]([\w.]+)\"?", re.M)


def exe_roots(pkg: Path) -> set[str]:
    roots = set()
    for cfg in ("lakefile.lean", "lakefile.toml"):
        if (pkg / cfg).is_file():
            roots |= set(ROOT_RE.findall((pkg / cfg).read_text()))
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
