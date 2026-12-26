"""Replay one Lake package through Lean's external checkers (#83).

Run from the repository root after `lake build` in the package:
python3 -I scripts/lean_check.py lean/CoreLemmas [--paranoid]
python3 -I scripts/test_lean_check.py

1. Coverage: every module under lean/<pkg>/, executable roots included, must
   have a built .olean that is newer than its source, so a module outside the
   default targets cannot escape the replay, and neither can a stale or
   pre-seeded .olean (CI also deletes every .lake directory before
   `lake build`).
2. Clean tree: elaborating a proof file can run any code, so everything below
   .lake after the build is only a claim. The checks run in a copy of the
   package's sources. There, each G1-locked module (every *Spec.lean) is compiled
   again, and it may import only locked modules: otherwise an unlocked file could
   change what a locked statement says. For the other modules the .olean files of
   step 1 are copied next to those. Lean is started directly, with the toolchain's
   library ahead of that directory, so no file in .lake can stand in for
   LeanExport, Lean or a locked spec.
3. scripts/lean_export.lean exports the constants those modules declare,
   with all their dependencies and, for the library modules, every constant of the
   required packages they load: the same build could write to those packages'
   .lake, and their own replay sees another build. `lake check --from-export` replays the
   export in a bwrap sandbox, accepting only propext, Classical.choice and
   Quot.sound. A plain `lake check` cannot be used here: its sandbox cannot
   read `require ... from "../CoreLemmas"`, two default-target executables
   collide on `main`, and its whole-environment export of `import Std` made
   nanoda exceed 30 GB on monetary-invariants.
4. The package's Axioms.lean, if any, runs on the same files, so the theorems it
   ties to locked statements are tied to the freshly compiled ones.
5. The programs that print the files in vectors/ start again from sources alone, in a sandbox,
   and what they print must be the committed file (compare_vectors).
So a proof file can still forge its own .olean, but not one in which a theorem that
Axioms.lean lists is missing, unproved or about another statement. That assumes a well-formed
file: Lean maps an .olean without checking its layout. The damaged ones tried so far crashed the
exporter, which fails the check.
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
import difflib
import json
import os
import re
import resource
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

# Import spec_manifest.py from a folder that holds nothing else. With scripts/ on sys.path, an unlocked file
# in it could stand in for that script or for a standard module (Gemini review of #598).
with tempfile.TemporaryDirectory() as alone:
    Path(alone, "spec_manifest.py").symlink_to(Path(__file__).resolve().with_name("spec_manifest.py"))
    sys.path.insert(0, alone)
    from spec_manifest import CI_GATES, ManifestError, parse_g1_patterns, shell_match
    sys.path.remove(alone)

REPO = Path(__file__).resolve().parents[1]
OLEAN_PARTS = (".olean", ".olean.server", ".olean.private", ".ir")
TEXT_ONLY = {"lakefile.lean"}
MANIFEST = "AxiomCheck.lean"
EXPORTER = Path(__file__).resolve().with_name("lean_export.lean")
NAME_PART = re.compile(r"«([^»]*)»|([^.«»]+)")
# Lake settings that move sources or build outputs; coverage assumes the defaults
DIR_KEYS = {"srcDir": ".", "buildDir": ".lake/build", "leanLibDir": "lib/lean",
            "lakeDir": ".lake", "packagesDir": ".lake/packages",
            "manifestFile": "lake-manifest.json"}
# The programs of each package that print a file in vectors/.
VECTORS = {
    "aegis-checker": {"export-vectors": "aegis_checker_vectors.json",
                      "export-inputs": "aegis_checker_inputs.json",
                      "export-lifecycle-traces": "aegis_lifecycle_traces.json"},
    "consensus-rules": {"export-vectors": "asert_vectors.json",
                        "export-template-vectors": "template_vectors.json",
                        "export-chain-vectors": "chain_vectors.json",
                        "export-weight-vectors": "weight_vectors.json",
                        "export-spend-vectors": "spend_vectors.json",
                        "export-valid-block-vectors": "valid_block_vectors.json"},
    "domain-merkle": {"export-vectors": "domain_merkle_vectors.json"},
    "mersenne31": {"export-vectors": "mersenne31_vectors.json"},
    "monetary-invariants": {"export-vectors": "verified_vectors.json",
                            "export-emission-vectors": "emission_vectors.json"},
    "wire-codec": {"export-vectors": "codec_vectors.json"},
}
# These programs and their test values are not G1-locked, so that a PR can add test values without
# the label. Whoever changes them can change what is printed, but only where the diff shows it.
VECTOR_SOURCES = ["lean/*/Export*.lean", "lean/*Vectors.lean"]


def clean_env(**extra: str) -> dict[str, str]:
    """The environment without the caller's Lean and Lake settings or shared build cache."""
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("LEAN", "LAKE")) and k != "ELAN_TOOLCHAIN"}
    return env | {"LAKE_NO_CACHE": "true", "LAKE_ARTIFACT_CACHE": "false"} | extra


def lean_name(name: str) -> tuple[str, ...]:
    """Module name `A.«b-c».D` -> ("A", "b-c", "D"), the components of its path A/b-c/D.lean.

    Components stay separate, so `«A.B»` (file A.B.lean) and `A.B` (file A/B.lean) differ.
    """
    if not isinstance(name, str):
        raise ValueError(f"not a Lean module name: {name!r}")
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


def sibling_package(pkg: Path, name, where) -> None:
    """Refuse a dependency that is not a sibling package (lean/<dep>, with its own replay leg)."""
    if not isinstance(where, str):
        raise ValueError(f"dependency {name!r} is not a local path")
    where = (pkg / where).resolve()
    if where == pkg.resolve() or where.parent != pkg.resolve().parent or not any(
            (where / f).is_file() for f in ("lakefile.lean", "lakefile.toml")):
        raise ValueError(f"dependency {name!r} is not a sibling package")


def check_requires(pkg: Path, config: dict) -> None:
    """Every `require` in the configuration must be a path to a sibling package.

    This holds whether or not a lake-manifest.json has been written yet.
    """
    for req in config.get("require", []):
        if not isinstance(req, dict) or set(req) - {"name", "path"}:
            raise ValueError(f"require {req!r} is not a plain path dependency")
        sibling_package(pkg, req.get("name"), req.get("path"))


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
            if not isinstance(dep, dict) or dep.get("type") != "path":
                raise ValueError(f"dependency {dep!r} is not a local path")
            sibling_package(pkg, dep.get("name"), dep.get("dir"))


def lake_config(pkg: Path) -> dict:
    """The package configuration as Lake loads it, in Lake's TOML form."""
    check_package(pkg)
    if (pkg / "lakefile.toml").is_file() and (pkg / "lakefile.lean").is_file():
        # Lake would load lakefile.lean; refuse rather than guess which one a reader means.
        raise ValueError("both lakefile.lean and lakefile.toml are present")
    if (pkg / "lakefile.toml").is_file():
        config = tomllib.loads((pkg / "lakefile.toml").read_text())
        check_dirs(config)
        check_requires(pkg, config)
        return config
    if not (pkg / "lakefile.lean").is_file():
        return {}
    with tempfile.TemporaryDirectory() as d:  # not in pkg: Lake would load .lake/config from there
        for name in ("lakefile.lean", "lean-toolchain"):
            if (pkg / name).is_file():
                shutil.copyfile(pkg / name, Path(d) / name)
        out = Path(d) / "translated.toml"
        subprocess.run(["lake", "translate-config", "toml", str(out)], cwd=d, check=True,
                       stdout=subprocess.DEVNULL, env=clean_env())
        config = tomllib.loads(out.read_text())
    check_dirs(config)
    check_requires(pkg, config)
    return config


def check_dirs(config: dict) -> None:
    """Refuse a package that moves sources or build outputs (coverage assumes the defaults)."""
    targets = [config]
    for kind in ("lean_lib", "lean_exe"):
        tables = config.get(kind, [])
        if not isinstance(tables, list) or not all(isinstance(t, dict) for t in tables):
            raise ValueError(f"{kind} must be an array of tables ([[{kind}]])")
        targets += tables
    for table in targets:
        for key, default in DIR_KEYS.items():
            if key in table and (not isinstance(table[key], str)
                                 or table[key].rstrip("/") not in (default, f"./{default}")):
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
    """The AxiomCheck.lean format, parsed as listedTheorems in lean/*/Axioms.lean parses it.

    It must list at least one theorem: an empty manifest audits nothing, so it is a module.
    """
    listed = False
    for raw in text.split("\n"):
        line = raw.replace("\r", "").replace("\t", " ").split("--")[0]
        words = line.split(" ")
        words = [w for w in words if w]
        if not (words == [] or (len(words) == 2 and words[0] == "import")
                or (len(words) == 3 and words[:2] == ["#print", "axioms"])):
            return False
        listed = listed or len(words) == 3
    return listed


def uncovered(pkg: Path, mods: list[Path] | None = None) -> list[str]:
    """Return modules under pkg, exe roots included, with no .olean or a stale one."""
    missing = []
    for rel in sum(split_modules(pkg), []) if mods is None else mods:
        olean = built_file(pkg, rel, ".olean")
        if olean is None or olean.stat().st_mtime <= (pkg / rel).stat().st_mtime:
            missing.append(str(rel))
    return missing


def built_file(pkg: Path, rel: Path, suffix: str) -> Path | None:
    """The file that `lake build` wrote for a module, or None.

    One reached through a symlink (the file or any directory below .lake) does
    not count: it could point at a pre-built file from anywhere.
    """
    path = pkg / ".lake" / "build" / "lib" / "lean" / rel.with_suffix(suffix)
    linked = any(p.is_symlink() for p in [path, *path.parents][:len(rel.parts) + 4])
    return path if path.is_file() and not linked else None


def dependencies(pkg: Path) -> list[Path]:
    """The sibling packages that pkg requires, directly or through another one."""
    found, queue = [pkg.resolve()], [pkg.resolve()]
    while queue:
        here = queue.pop()
        for req in lake_config(here).get("require", []):
            dep = (here / req["path"]).resolve()
            if dep not in found:
                found.append(dep)
                queue.append(dep)
    return found[1:]


def repo_path(pkg: Path, rel: Path) -> str:
    """The path that the G1 patterns see. Test packages outside the repository count as lean/<name>."""
    pkg = pkg.resolve()
    where = pkg.relative_to(REPO) if pkg.is_relative_to(REPO) else Path("lean") / pkg.name
    return (where / rel).as_posix()


def g1_patterns() -> list[str]:
    return parse_g1_patterns((REPO / CI_GATES).read_text())


def closure_of(pkgs: list[Path], clean: Path, roots: list[Path], allowed: list[str],
               why: str) -> set[tuple[Path, Path]]:
    """These modules of pkgs[0] and all they import, as (package, relative path).

    Fails if one of the imports has a path that is not allowed. Reads import lines only, so
    nothing else has been elaborated by then. Lake leaves out the toolchain's own modules, and
    any it cannot find, which then fail to build.
    """
    if not roots:
        return set()
    lists = subprocess.run(["lake", "query", "--json", *(f"./{rel}:transImports" for rel in roots)],
                           cwd=clean / pkgs[0].name, check=True, env=clean_env(),
                           stdout=subprocess.PIPE).stdout.splitlines()
    if len(lists) != len(roots):
        raise ValueError(f"lake query did not list the imports of {len(roots)} modules")
    closure = {(pkgs[0], rel) for rel in roots}
    for rel, names in zip(roots, lists):
        for name in json.loads(names):
            *above, last = lean_name(name)
            source = Path(*above, last + ".lean")
            owners = [p for p in pkgs if (clean / p.name / source).is_file()]
            if len(owners) != 1:
                raise ValueError(f"{len(owners)} packages have a file for module {name}")
            path = repo_path(owners[0], source)
            if not shell_match(path, allowed):
                raise ValueError(f"{rel} imports {path}, {why}")
            closure.add((owners[0], source))
    return closure


def copy_sources(pkgs: list[Path], clean: Path) -> None:
    for p in pkgs:
        shutil.copytree(p, clean / p.name, symlinks=True,
                        ignore=shutil.ignore_patterns(".lake", "*.olean"))
    for path in clean.rglob("*"):
        if path.is_symlink():  # a locked path could point at an unlocked file
            raise ValueError(f"{path.relative_to(clean)} is a symlink")


def lean_prefix(cwd: Path) -> str:
    return subprocess.run(["lean", "--print-prefix"], cwd=cwd, check=True, env=clean_env(),
                          stdout=subprocess.PIPE, text=True).stdout.strip()


def clean_tree(pkg: Path, mods: list[Path], root: Path) -> tuple[Path, dict[str, str]]:
    """Copy the package's sources below root and gather its compiled modules there.

    Returns the copied package and an environment in which Lean finds the toolchain's modules
    first, then the locked modules as compiled here from source, then the others as pkg/.lake
    has them.
    """
    pkgs = [pkg.resolve(), *dependencies(pkg)]
    clean, lib = root / "src", root / "lib"
    copy_sources(pkgs, clean)
    patterns = g1_patterns()
    locked = [rel for rel in mods if shell_match(repo_path(pkgs[0], rel), patterns)]
    fresh = closure_of(pkgs, clean, locked, patterns,
                       "which is not G1-locked, so a change there could alter a locked statement "
                       "unseen: lock that file too or drop the import")
    if fresh:
        built = subprocess.run(["lake", "build", *(f"./{rel}" for p, rel in sorted(fresh) if p == pkgs[0])],
                               cwd=clean / pkgs[0].name, env=clean_env(), text=True,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if built.returncode:
            raise ValueError(f"the locked modules do not build on their own:\n{built.stdout[-4000:]}")

    for p in pkgs:
        for rel in mods if p == pkgs[0] else modules(p):
            for suffix in OLEAN_PARTS:
                file = built_file(clean / p.name if (p, rel) in fresh else p, rel, suffix)
                if file is None:  # e.g. a module of a dependency that pkg does not import
                    continue
                dest = lib / rel.with_suffix(suffix)
                if dest.exists():
                    raise ValueError(f"two packages have a module {rel}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(file, dest)

    lean = lean_prefix(clean / pkgs[0].name)
    return clean / pkgs[0].name, clean_env(LEAN_PATH=f"{lean}/lib/lean{os.pathsep}{lib}")


def needs_audit(pkg: Path) -> bool:
    """Whether the package must have an Axioms.lean: all under lean/ but the one with statements only."""
    pkg = pkg.resolve()
    return pkg.parent == REPO / "lean" and pkg.name != "open-challenges"


def judge(pkg: Path, libs: list[Path], exes: list[Path], paranoid: bool) -> int:
    """Replay the package and run its Axioms.lean, both on a clean tree."""
    with tempfile.TemporaryDirectory() as d:
        clean, env = clean_tree(pkg, libs + exes, Path(d).resolve())
        code = replay(clean, env, libs, exes, paranoid)
        if not (clean / "Axioms.lean").is_file():
            if needs_audit(pkg):
                raise ValueError("no Axioms.lean in the package's own folder, so nothing checks its axioms")
        elif code == 0:
            axioms = subprocess.run(["lean", "--run", "Axioms.lean"], cwd=clean, env=env, text=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            code = axioms.returncode
            if code:
                print(axioms.stdout[-4000:], file=sys.stderr)
        return code or compare_vectors(pkg, Path(d).resolve() / "vectors")


def compare_vectors(pkg: Path, root: Path) -> int:
    """Run the package's programs that print test vectors, and compare each with its file.

    Each runs on its own copy of the sources, in a sandbox that can write only there. A program may
    import only locked files and VECTOR_SOURCES. So no proof file, whose code runs when it is built,
    and no other program can change what a program prints.
    """
    vectors = VECTORS.get(pkg.resolve().name, {})
    programs = {lean_name(exe["name"])[-1]: lean_name(exe.get("root", exe["name"]))
                for exe in lake_config(pkg).get("lean_exe", [])}
    programs = {name: Path(*above, last + ".lean")
                for name, (*above, last) in programs.items() if last.startswith("Export")}
    if programs.keys() != vectors.keys():
        raise ValueError(f"the programs that print vectors are {sorted(programs)}, but VECTORS in "
                         f"lean_check.py has {sorted(vectors)}")
    if not programs:
        return 0
    for path in (REPO / "vectors", *(REPO / "vectors" / file for file in vectors.values())):
        if path.is_symlink():  # perhaps into .lake, where a proof can write when it is built
            raise ValueError(f"{path.relative_to(REPO)} is a symlink")
    pkgs = [pkg.resolve(), *dependencies(pkg)]
    code = 0
    for name, file in vectors.items():
        tree = root / name
        copy_sources(pkgs, tree)
        closure_of(pkgs, tree, [programs[name]], g1_patterns() + VECTOR_SOURCES,
                   "but a program that prints vectors may import only locked files and other files of "
                   "test values: a proof could change what it prints")
        cwd = tree / pkgs[0].name
        lean = os.path.realpath(lean_prefix(cwd))
        sandbox = ["bwrap", "--unshare-all", "--die-with-parent", "--dev", "/dev", "--proc", "/proc",
                   "--tmpfs", "/tmp", "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin",
                   "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
                   "--ro-bind", lean, lean, "--bind", str(tree), str(tree), "--chdir", str(cwd)]
        done = subprocess.run([*sandbox, f"{lean}/bin/lake", "exe", name], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=clean_env(PATH=f"{lean}/bin:/usr/bin"))
        committed = (REPO / "vectors" / file).read_bytes()
        if done.returncode:
            print(f"{name} failed:", done.stderr.decode(errors="replace")[-4000:], file=sys.stderr)
        elif done.stdout != committed:
            print(f"vectors/{file} is not what {name} prints:", file=sys.stderr)
            lines = [text.decode(errors="replace").splitlines() for text in (committed, done.stdout)]
            for line in list(difflib.unified_diff(*lines, "committed", "printed", n=1, lineterm=""))[:40]:
                print(line[:300], file=sys.stderr)
        else:
            continue
        code = 1
    return code


def replay(pkg: Path, env: dict[str, str], libs: list[Path], exes: list[Path],
           paranoid: bool) -> int:
    """Replay the library modules together, then the theorems of each executable root.

    Executable roots each define `main`, so they cannot share one environment. Each root's
    own theorems and axioms are replayed on their own, so a lean_exe root cannot keep a
    proof out of replay; tooling roots that declare none (Axioms, ExportVectors) are skipped
    rather than exporting the `Lean` meta-level code they import.
    """
    groups = ([([module_name(rel) for rel in libs], False)] if libs else []) + \
        [([module_name(rel)], True) for rel in exes]
    for names, thms_only in groups:
        code = replay_group(pkg, env, ["/".join(name) for name in names], thms_only, paranoid)
        if code:
            return code
    return 0


def replay_group(pkg: Path, env: dict[str, str], names: list[str], thms_only: bool,
                 paranoid: bool) -> int:
    flag = ["--theorems-only"] if thms_only else []
    with tempfile.NamedTemporaryFile(suffix=".ndjson") as export:
        code = subprocess.run(["lean", "--run", str(EXPORTER), *flag, "--", *names],
                              cwd=pkg, env=env, stdout=export).returncode
        if code:  # `lean --run` reports errors on stdout
            print(Path(export.name).read_text()[:4000], file=sys.stderr)
            return code
        if Path(export.name).stat().st_size == 0:
            if thms_only:
                return 0  # an executable root with no theorems or axioms
            # lean_export.lean fails when it has nothing to export; `lake check` accepts an empty file
            print("lean_export.lean wrote nothing for the library modules", file=sys.stderr)
            return 1
        cmd = ["lake", "check", f"--from-export={export.name}"]
        return subprocess.run(cmd + (["--paranoid"] if paranoid else []), cwd=pkg,
                              env=clean_env()).returncode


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
    except (OSError, ValueError, KeyError, AttributeError, TypeError,
            subprocess.CalledProcessError, tomllib.TOMLDecodeError) as err:  # json.JSONDecodeError is a ValueError
        print(f"::error::{args.pkg}: cannot read the Lake configuration: {err}", file=sys.stderr)
        return 1
    if not libs + exes:
        print(f"::error::{args.pkg}: no Lean modules to check", file=sys.stderr)
        return 1
    coverage = (f"all {len(libs)} modules and {len(exes)} exe roots built" if not missing
                else "missing " + ", ".join(missing))
    if missing:
        hint = (" (a lean_exe root must be a default target: add @[default_target])"
                if any(Path(m) in exes for m in missing) else "")
        print(f"::error::{args.pkg}: no fresh .olean from the default targets: "
              f"{', '.join(missing)}{hint}",
              file=sys.stderr)

    start = time.monotonic()
    if missing:
        code, result = 1, "not run"
    else:
        try:
            code = judge(args.pkg, libs, exes, args.paranoid)
        except (OSError, ValueError, KeyError, TypeError, ManifestError,
                subprocess.CalledProcessError) as err:  # e.g. `lake` is missing
            print(f"::error::{args.pkg}: cannot run the replay: {err}", file=sys.stderr)
            code = 1
        result = "accepted" if code == 0 else f"failed (exit {code})"
        if code:
            print(f"::error::{args.pkg}: external checker replay failed (exit {code})",
                  file=sys.stderr)
    wall = time.monotonic() - start

    # ru_maxrss is in KiB on Linux and in bytes on macOS
    rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    rss_mib = rss // (1 << 20) if sys.platform == "darwin" else rss // 1024
    print(f"| `{args.pkg}` | {coverage} | {result} | {wall / 60:.1f} min | {rss_mib} MiB |")
    return 1 if missing or code else 0


if __name__ == "__main__":
    sys.exit(main())
