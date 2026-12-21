#!/usr/bin/env python3
"""Check or update the public-API snapshots of the Aegis library crates.

Every crate under crates/aegis-*/ ships as a library (the phone app and
other wallets link against it), so a refactor must not change its public
API without a reviewer seeing it. Each such crate keeps its API, as listed
by cargo-public-api, in crates/<crate>/public-api.txt. CI fails when the
listed API differs from the snapshot, or when an Aegis crate has none.
A crate with no library target (only binaries, such as a CLI-only tool)
has no public API to list: it is skipped, and must not keep a snapshot.

    python3 scripts/public_api.py            # check (what CI runs)
    python3 scripts/public_api.py --bless    # rewrite the snapshots
    python3 scripts/public_api.py --print-toolchain
    python3 base/scripts/public_api.py --root pr   # main's checker on a PR tree

The rustdoc JSON format and its rendering change between nightlies and
tool releases, so both are pinned here and CI installs these exact ones.
Bump them together and re-bless in a PR of their own: CI runs main's copy of
this script, so that PR needs a maintainer's `public-api-checker-approved`.

Threat model (maintainer decision, 2026-12-20): this gate catches public-API
changes that reach a PR unreviewed, such as refactor drift or an edit to the
checker itself. It does not defend against hostile build code in the PR
(a build.rs or proc-macro that tampers with the runner or the toolchain).
PR code already runs with full access on CI runners (G3), so that is left to
review: a new build.rs, linked source file or .cargo/config.toml shows in the diff.

Limits of cargo-public-api, left to review: `#[doc(hidden)]` items, and
`#[no_mangle]`/`#[export_name]` symbols that are not public Rust items (such as
JNI functions in a private module of a cdylib), are not listed.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable, NamedTuple

ROOT = Path(__file__).resolve().parents[1]
TOOLCHAIN = "nightly-2026-12-20"
TOOL_VERSION = "0.53.0"
SNAPSHOT = "public-api.txt"
# -ss: leave out blanket impls (`impl<T> From<T> for T`) and auto-trait impls
# (Send, Sync, Unpin), which change with the standard library, not with us.
# Derived impls such as Clone and Eq stay: they are API.
FLAGS = ["-ss", "--color", "never"]
# A crate without features is listed once, with --all-features. A crate with
# features is listed three times, as sections: all features, default features and
# no default features, so moving an item into or out of the default set shows up.
# Moving it between two features that are both off by default does not: review.
FEATURE_SETS = {"--all-features": ["--all-features"], "default features": [],
                "--no-default-features": ["--no-default-features"]}

# Target kinds `cargo metadata` reports for a library, e.g. ["cdylib", "rlib"] for the JNI bridge.
LIB_KINDS = {"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"}

Runner = Callable[[list[str]], str]


class Crate(NamedTuple):
    name: str
    dir: Path
    featured: bool  # declares [features]: listed with and without them
    lib: bool  # has a library target; binary-only crates are skipped


def aegis_named(name: str) -> bool:
    """`aegis`, `aegis-x` and `aegis_x` all name an Aegis crate (Rust sees `aegis_x`)."""
    name = name.lower()
    return name == "aegis" or name.startswith(("aegis-", "aegis_"))


def aegis_crates(runner: Runner, root: Path = ROOT) -> list[Crate]:
    """Return every library crate in crates/aegis-*/.

    Cargo parses the manifests (`cargo metadata`), not a regex, so the name is
    the one Cargo builds. Every crates/aegis-*/Cargo.toml must be a workspace
    library package, and package names must be unique.
    """
    root = root.resolve()
    crates_dir = root / "crates"
    # Walk the Aegis crate dirs without following links, and refuse any linked
    # directory: a linked crate would resolve outside crates/ and be skipped below.
    manifests = []
    for top in sorted(crates_dir.iterdir()) if crates_dir.is_dir() else []:
        if aegis_named(top.name) and not top.name.startswith("aegis-"):
            raise SystemExit(f"{top.relative_to(root)}: Aegis crates belong in crates/aegis-*/")
    for top in sorted(crates_dir.glob("aegis-*")):
        if top.is_symlink():
            raise SystemExit(f"{top.relative_to(root)} must be a directory, not a link")
        for dirpath, dirnames, filenames in os.walk(top):
            for d in dirnames:
                if (Path(dirpath) / d).is_symlink():
                    raise SystemExit(f"{(Path(dirpath) / d).relative_to(root)} must be a directory, not a link")
            if "Cargo.toml" in filenames:
                manifests.append(Path(dirpath) / "Cargo.toml")
    # Rust crates under aegis/ would escape the snapshot check: they belong in crates/aegis-*.
    if (root / "aegis").is_symlink():
        raise SystemExit("aegis must be a directory, not a link")
    for dirpath, dirnames, filenames in os.walk(root / "aegis"):
        for d in dirnames:  # a linked directory would hide a Cargo.toml from this walk
            if (Path(dirpath) / d).is_symlink():
                raise SystemExit(f"{(Path(dirpath) / d).relative_to(root)} must be a directory, not a link")
        if "Cargo.toml" in filenames:
            rel = (Path(dirpath) / "Cargo.toml").relative_to(root)
            raise SystemExit(f"{rel}: Aegis Rust crates belong in crates/aegis-*/")
    meta = json.loads(runner(["cargo", "metadata", "--no-deps", "--format-version", "1",
                              "--manifest-path", str(root / "Cargo.toml")]))
    by_dir: dict[Path, Crate] = {}
    for pkg in meta["packages"]:
        crate_dir = Path(pkg["manifest_path"]).resolve().parent
        try:
            top = crate_dir.relative_to(crates_dir).parts[0]
        except (ValueError, IndexError):
            top = ""
        if not top.startswith("aegis-"):  # nested members of an Aegis crate count too
            if aegis_named(pkg["name"]):
                raise SystemExit(f"{pkg['name']}: Aegis packages belong in crates/aegis-*/")
            continue
        lib = any(LIB_KINDS & set(t["kind"]) for t in pkg["targets"])
        by_dir[crate_dir] = Crate(pkg["name"], crate_dir, bool(pkg.get("features")), lib)
    for manifest in manifests:  # nested ones too
        if manifest.parent not in by_dir:
            raise SystemExit(f"{manifest.relative_to(root)} is not a workspace member")
    names = [c.name for c in by_dir.values()]
    dupes = sorted({n for n in names if names.count(n) > 1})
    if dupes:
        raise SystemExit(f"duplicate package names: {', '.join(dupes)}")
    return sorted(by_dir.values(), key=lambda c: str(c.dir))


def runner_in(workdir: Path) -> Runner:
    """Run commands in `workdir`, which must lie outside the tree being checked.

    Cargo reads `.cargo/config.toml` from its working directory upward, and a
    checked tree's config could alias `public-api` to its own program. So the
    tree is named only by --manifest-path, never by the working directory.
    """
    def run(cmd: list[str]) -> str:
        proc = subprocess.run(cmd, cwd=workdir, capture_output=True, text=True)
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr)
            raise SystemExit(f"command failed ({proc.returncode}): {' '.join(cmd)}")
        return proc.stdout
    return run


def tool_version(runner: Runner) -> str:
    out = runner(["cargo", "public-api", "--version"]).strip()
    # The whole version token, so 0.53.0-alpha or 0.53.0+local is not 0.53.0.
    match = re.fullmatch(r"cargo-public-api (\S+)", out)
    return match.group(1) if match else out


def listed_api(crate: Crate, runner: Runner, root: Path) -> str:
    def listing(features: list[str]) -> str:
        out = runner(["cargo", f"+{TOOLCHAIN}", "public-api", "--manifest-path",
                      str(root / "Cargo.toml"), "-p", crate.name, *features, *FLAGS])
        return out if out.endswith("\n") else out + "\n"
    if not crate.featured:
        return listing(FEATURE_SETS["--all-features"])
    return "".join(f"# {name}\n" + listing(args) for name, args in FEATURE_SETS.items())


def skipped(rel: Path) -> bool:
    """Build output, VCS and Lake state, which a listing may write: only the workspace's
    own target/ and .git/ and the Lake packages' lean/<pkg>/.lake/, never a directory
    that merely has one of those names deeper in the tree."""
    parts = rel.parts
    return parts in (("target",), (".git",)) or (
        len(parts) == 3 and parts[0] == "lean" and parts[2] == ".lake")


def tree_digest(root: Path) -> str:
    """Hash every file under root (names, link targets and contents), except skipped dirs.

    The checker hashes the files itself rather than asking git, whose index and
    flags a build script in the checked tree could also rewrite.
    """
    digest = hashlib.sha256()
    for dirpath, dirnames, filenames in os.walk(root):
        base = Path(dirpath).relative_to(root)
        dirnames[:] = sorted(d for d in dirnames if not skipped(base / d))
        for name in sorted(filenames):
            path = Path(dirpath) / name
            digest.update(str(path.relative_to(root)).encode() + b"\0")
            if path.is_symlink():
                digest.update(b"L" + os.readlink(path).encode() + b"\0")
            elif path.is_file():
                digest.update(b"F" + hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def main(argv: list[str] | None = None, runner: Runner | None = None,
         root: Path | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bless", action="store_true", help="rewrite the snapshots")
    parser.add_argument("--print-toolchain", action="store_true",
                        help="print the pinned nightly and cargo-public-api version")
    parser.add_argument("--root", type=Path, default=None,
                        help="workspace to check (CI runs main's copy of this script on the PR tree)")
    args = parser.parse_args(argv)
    root = (args.root or root or ROOT).resolve()

    if args.print_toolchain:
        print(f"{TOOLCHAIN} {TOOL_VERSION}")
        return 0
    if runner is None:
        with tempfile.TemporaryDirectory(prefix="public-api-") as workdir:
            return check(args.bless, runner_in(Path(workdir)), root)
    return check(args.bless, runner, root)


def check(bless: bool, runner: Runner, root: Path) -> int:

    have = tool_version(runner)
    if have != TOOL_VERSION:
        print(f"cargo-public-api {have} found, {TOOL_VERSION} required. Run:\n"
              f"  cargo install cargo-public-api --version {TOOL_VERSION} --locked\n"
              f"  rustup toolchain install {TOOLCHAIN} --profile minimal", file=sys.stderr)
        return 2

    crates = aegis_crates(runner, root)
    if not crates:
        print("no crates/aegis-*/ crates found", file=sys.stderr)
        return 2

    failed = []
    # Build scripts of the checked tree run during each listing: read every snapshot
    # before the first one, and fail as soon as a listing changes any file in the tree.
    snapshots: dict[str, str | None] = {}
    for crate in crates:
        package, crate_dir = crate.name, crate.dir
        snapshot = crate_dir / SNAPSHOT
        if snapshot.is_symlink() or (snapshot.exists() and not snapshot.is_file()):
            # --bless would write through a link to any file; check would read one.
            rel = snapshot.relative_to(root)
            print(f"::error file={rel}::{rel} must be a regular file, not a link")
            failed.append(package)
            continue
        if not crate.lib:
            if snapshot.exists():
                rel = snapshot.relative_to(root)
                print(f"::error file={rel}::{package} has no library target; remove {rel}")
                failed.append(package)
            else:
                print(f"skipped {package}: no library target")
            continue
        snapshots[package] = snapshot.read_text(encoding="utf-8") if snapshot.is_file() else None
    before = tree_digest(root)
    for crate in crates:
        package, crate_dir = crate.name, crate.dir
        if package not in snapshots:
            continue
        snapshot = crate_dir / SNAPSHOT
        rel = snapshot.relative_to(root)
        expected = snapshots[package]
        actual = listed_api(crate, runner, root)
        if not bless and tree_digest(root) != before:
            print(f"::error::files in the tree changed while listing {package} (a build script?)")
            return 1
        if bless:
            if expected != actual:
                snapshot.write_text(actual, encoding="utf-8")
                print(f"updated {rel}")
            continue
        if expected is None:
            print(f"::error file={rel}::{package} has no public-API snapshot")
            failed.append(package)
            continue
        if expected != actual:
            diff = difflib.unified_diff(expected.splitlines(keepends=True),
                                        actual.splitlines(keepends=True),
                                        f"{rel} (snapshot)", f"{package} (this tree)")
            print(f"::error file={rel}::the public API of {package} differs from its snapshot")
            sys.stdout.writelines(diff)
            failed.append(package)
        else:
            print(f"{package}: public API matches {rel}")

    if failed:
        print(f"\nPublic API changed for: {', '.join(failed)}.\n"
              "If the change is intended, run `python3 scripts/public_api.py --bless`, "
              "commit the snapshot and say why in the PR description.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
