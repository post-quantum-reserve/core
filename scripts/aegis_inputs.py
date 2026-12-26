#!/usr/bin/env python3
"""Decide whether a pull request can change the Aegis app or its tests (stdlib only).

  python3 -I aegis_inputs.py BASE HEAD     run inside the checkout; prints run=true or run=false

The Aegis workflows start on any change to Cargo.toml or Cargo.lock, because either can change
the app. Most such changes only add a node or wallet crate. This prints run=false only when no
Aegis file changed, and the parts of both manifests that reach an Aegis crate are the same.
Anything it cannot read or does not understand is run=true.

.github/workflows/aegis-inputs.yml runs main's copy of this script, so editing it in a pull
request does not change that pull request's answer. An edit to the workflow does, which is why
it is locked: G1 fails until a maintainer adds `spec-lock-approved`.
"""

import re
import subprocess
import sys
import tomllib

MANIFESTS = {"Cargo.toml", "Cargo.lock"}
# At least the path filters of the Aegis workflows; scripts/test_aegis_inputs.py compares them.
AEGIS = re.compile(r"aegis/|crates/(aegis-|Cargo\.)|\.cargo(/|$)|rust-toolchain|deny\.toml$|(.*/)?\.gitattributes$"
                   r"|\.github/workflows/aegis-|scripts/(aegis_|verify_aegis|check_gradle)")


def git(*args: str) -> str:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout.decode("utf-8")


def aegis_packages(lock: dict) -> list[dict]:
    """Every locked package that an Aegis crate reaches, in any version, for any purpose."""
    by_name: dict[str, list[dict]] = {}
    for package in lock["package"]:
        by_name.setdefault(package["name"], []).append(package)
    todo = [name for name, found in by_name.items()
            if name.startswith("aegis-") and any("source" not in p for p in found)]
    if not todo:
        raise ValueError("Cargo.lock names no Aegis crate")
    seen: set[str] = set()
    while todo:
        name = todo.pop()
        if name not in seen:
            seen.add(name)
            # A dependency is "name", "name version" or "name version (source)".
            todo += [d.split()[0] for p in by_name[name] for d in p.get("dependencies", [])]
    return [p for p in lock["package"] if p["name"] in seen]


def aegis_manifest(manifest: dict, names: set[str]) -> dict:
    """The root Cargo.toml without the member list and the build settings of other crates."""
    # An Aegis crate that joins or leaves shows in Cargo.lock; one that moves, in reason_to_run.
    manifest["workspace"].pop("members")
    for profile in manifest.get("profile", {}).values():
        if "package" in profile:
            # Keep "*" and any other form that is not the plain name of another crate.
            profile["package"] = {k: v for k, v in profile["package"].items()
                                  if k in names or not re.fullmatch(r"[A-Za-z0-9_-]+", k)}
    return manifest


def reason_to_run(base: str, head: str) -> str:
    """Why the Aegis jobs must run, or an empty string."""
    changed = [p for p in git("diff", "-z", "--name-only", "--no-renames", base, head).split("\0") if p]
    for path in changed:
        if AEGIS.match(path):
            return f"{path} changed"
    # `git show` prints the target of a link, while Cargo reads the file behind it.
    if not all(git("ls-tree", head, "--", path).startswith("100644 ") for path in MANIFESTS):
        return "a manifest is missing or not a plain file"
    locks = [tomllib.loads(git("show", f"{rev}:Cargo.lock")) for rev in (base, head)]
    packages = [aegis_packages(lock) for lock in locks]
    # The checksum covers a registry crate. A crate of this repository has none: look at its files.
    ours = {p["name"] for side in packages for p in side if "source" not in p}
    for local in ours:
        for path in changed:
            if path.startswith(f"crates/{local}/"):
                return f"{path} changed, and an Aegis crate uses it"
    if locks[0].get("version") != locks[1].get("version") or packages[0] != packages[1]:
        return "Cargo.lock changed for an Aegis crate"
    names = {p["name"] for side in packages for p in side}
    manifests = [tomllib.loads(git("show", f"{rev}:Cargo.toml")) for rev in (base, head)]
    # Cargo builds the member of that name wherever it lives, and refuses two of one name.
    if not {f"crates/{name}" for name in ours} <= set(manifests[1]["workspace"]["members"]):
        return "an Aegis crate, or one it uses, is not the member crates/<name>"
    manifests = [aegis_manifest(manifest, names) for manifest in manifests]
    if manifests[0] != manifests[1]:
        return "Cargo.toml changed for an Aegis crate"
    return ""


def main() -> int:
    try:
        reason = reason_to_run(*sys.argv[1:])
    except Exception as error:  # fail towards running the jobs
        reason = f"cannot tell what changed ({type(error).__name__})"
    # A path comes from the pull request: keep it on one line.
    print(f"Aegis jobs: {ascii(reason) if reason else 'nothing that reaches an Aegis crate changed'}", file=sys.stderr)
    print("run=true" if reason else "run=false")
    return 0


if __name__ == "__main__":
    sys.exit(main())
