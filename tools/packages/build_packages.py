#!/usr/bin/env python3
"""Writes the source folders of the `continuon` packages for crates.io and PyPI. Publishes nothing."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CHECKER = "tools/claim-check"
VERSION = "0.0.1"
REPOSITORY = "https://github.com/continuon-org/core"
LICENCES = ("LICENSE-MIT", "LICENSE-APACHE")

CARGO = f"""[package]
name = "continuon"
version = "{VERSION}"
edition = "2021"
license = "MIT OR Apache-2.0"
repository = "{REPOSITORY}"
readme = "README.md"
description = "Consensus rules of Continuon as a library, tested against their Lean 4 specifications. Before launch, unstable."
categories = ["cryptography::cryptocurrencies"]

[lints.rust]
unexpected_cfgs = {{ level = "warn", check-cfg = ['cfg(kani)'] }}

[workspace]
"""

PYPROJECT = f"""[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[project]
name = "continuon"
version = "{VERSION}"
description = "Says what backs a claim about Continuon: the rule, the Lean statement, the evidence and its limits."
readme = "README.md"
requires-python = ">=3.11"
license = "MIT OR Apache-2.0"
license-files = ["LICENSE-*"]
urls = {{ Repository = "{REPOSITORY}" }}

[project.scripts]
continuon = "continuon.cli:main"

[tool.hatch.build.targets.wheel]
packages = ["continuon"]
"""


def files_read() -> list[str]:
    """Every file the claim checker opens to answer all of its names."""
    sys.path.insert(0, str(ROOT / CHECKER))
    from claim_check import Checker

    checker = Checker()
    for name in checker.names:
        checker.check(name)
    return sorted(checker.src._texts)


def copy(paths: list[str], target: Path) -> None:
    for path in paths:
        (target / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / path, target / path)


def build(out: Path, commit: str) -> None:
    rust, python = out / "rust", out / "python"
    shutil.copytree(ROOT / "crates/core-types/src", rust / "src")
    (rust / "Cargo.toml").write_text(CARGO, encoding="utf-8")
    package = python / "continuon"
    copy([*files_read(), *(f"{CHECKER}/{name}" for name in ("claim_check.py", "mcp_server.py", "claims.json"))],
         package / "repo")
    (package / "__init__.py").touch()
    shutil.copyfile(HERE / "python/cli.py", package / "cli.py")
    (package / "built.json").write_text(json.dumps({"version": VERSION, "commit": commit}) + "\n", encoding="utf-8")
    (python / "pyproject.toml").write_text(PYPROJECT, encoding="utf-8")
    for name, folder in (("rust", rust), ("python", python)):
        shutil.copyfile(HERE / name / "README.md", folder / "README.md")
        copy(list(LICENCES), folder)


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True, text=True).stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="a folder that does not exist yet")
    out = parser.parse_args().out
    if git("status", "--porcelain"):
        print("Commit or remove your changes first: a package names the commit it was built from.", file=sys.stderr)
        return 1
    out.mkdir(parents=True)
    build(out, git("rev-parse", "HEAD"))
    print(f"Wrote {out / 'rust'} and {out / 'python'}. Nothing was published.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
