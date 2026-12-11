#!/usr/bin/env python3
"""Zero-Human-Trust Self-Verification Bootstrap for post-quantum-reserve/core.

Pure Python 3 stdlib only (zero external dependencies).
Verifies permissive licenses (G0), Lean 4 proofs/axioms/vectors (G2), Rust debug+release
tests (G3), and computes a deterministic SHA-256 fingerprint over specs and vectors.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

ALLOWED_PERMISSIVE_SPDX = {
    "MIT",
    "Apache-2.0",
    "ISC",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "Zlib",
    "Unicode-3.0",
}

AXIOMS_EXEMPT_PACKAGES = {"lean/open-challenges"}

VECTOR_EXPORTS: list[tuple[str, str]] = [
    ("lean/monetary-invariants", "vectors/verified_vectors.json"),
    ("lean/mersenne31", "vectors/mersenne31_vectors.json"),
]


def _sha256_file(path: Path) -> tuple[int, str]:
    data = path.read_bytes()
    return len(data), hashlib.sha256(data).hexdigest()


def _domain_digest(domain_tag: str, entries: list[tuple[str, int, str]]) -> str:
    h = hashlib.sha256()
    h.update(f"{domain_tag}\n".encode("utf-8"))
    for rel_posix, size, digest in entries:
        h.update(f"{rel_posix}\0{size}\0{digest}\n".encode("utf-8"))
    return h.hexdigest()


def _git_head(repo_root: Path) -> str | None:
    git_bin = shutil.which("git")
    if git_bin is None:
        return None
    proc = subprocess.run(
        [git_bin, "-c", "core.hooksPath=/dev/null", "rev-parse", "HEAD"],
        cwd=str(repo_root),
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def compute_protocol_fingerprint(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Compute canonical domain-separated SHA-256 fingerprints over specs, vectors, and governance files."""
    base_rel_paths = ["CONSTITUTION.md", "deny.toml", "Cargo.lock"]
    spec_paths = sorted(
        p.relative_to(repo_root).as_posix()
        for p in (repo_root / "lean").rglob("*Spec.lean")
        if p.is_file()
    )
    vector_paths = sorted(
        p.relative_to(repo_root).as_posix()
        for p in (repo_root / "vectors").glob("*.json")
        if p.is_file()
    )

    all_paths = sorted(set(base_rel_paths + spec_paths + vector_paths))
    file_entries: list[tuple[str, int, str]] = []
    files_map: dict[str, dict[str, Any]] = {}
    missing: list[str] = []

    for rel in all_paths:
        abs_path = repo_root / rel
        if not abs_path.is_file():
            missing.append(rel)
            continue
        size, digest = _sha256_file(abs_path)
        file_entries.append((rel, size, digest))
        files_map[rel] = {"bytes": size, "sha256": digest}

    spec_entries = [e for e in file_entries if e[0] in spec_paths]
    vector_entries = [e for e in file_entries if e[0] in vector_paths]

    constitution_digest = files_map.get("CONSTITUTION.md", {}).get("sha256")
    specs_digest = _domain_digest("pqr-lean-specs-v1", spec_entries)
    vectors_digest = _domain_digest("pqr-canonical-vectors-v1", vector_entries)
    protocol_digest = _domain_digest("pqr-self-verify-v1", file_entries)

    return {
        "status": "pass" if not missing else "fail",
        "missing_files": missing,
        "protocol_artifact_digest": protocol_digest,
        "constitution_digest": constitution_digest,
        "specs_digest": specs_digest,
        "vectors_digest": vectors_digest,
        "file_count": len(file_entries),
        "files": files_map,
    }


def _run_cmd(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        text=True,
        capture_output=True,
        check=False,
    )


def verify_g0_licenses(
    repo_root: Path = REPO_ROOT, require_all_tools: bool = False
) -> dict[str, Any]:
    """Verify static deny.toml allowlist + cargo deny check licenses (when installed)."""
    errors: list[str] = []
    deny_path = repo_root / "deny.toml"
    cargo_path = repo_root / "Cargo.toml"

    if not deny_path.is_file():
        errors.append("Missing deny.toml")
    else:
        found_spdx = set(re.findall(r'"([A-Za-z0-9.-]+)"', deny_path.read_text(encoding="utf-8")))
        unknown = sorted(found_spdx - ALLOWED_PERMISSIVE_SPDX)
        if unknown:
            errors.append(f"Non-allowlisted SPDX entries in deny.toml: {unknown}")

    if not cargo_path.is_file():
        errors.append("Missing Cargo.toml")
    else:
        if 'license = "MIT OR Apache-2.0"' not in cargo_path.read_text(encoding="utf-8"):
            errors.append("Cargo.toml missing permissive workspace license 'MIT OR Apache-2.0'")

    if errors:
        return {"status": "fail", "static_errors": errors}

    cargo_deny = shutil.which("cargo-deny")
    cargo_bin = shutil.which("cargo")
    if cargo_deny is None or cargo_bin is None:
        return {
            "status": "fail" if require_all_tools else "skipped_missing_tool",
            "static_check": "pass",
            "detail": "cargo-deny executable not found on PATH",
        }

    proc = _run_cmd([cargo_bin, "deny", "check", "licenses"], cwd=repo_root)
    return {
        "status": "pass" if proc.returncode == 0 else "fail",
        "static_check": "pass",
        "returncode": proc.returncode,
        "stderr_tail": proc.stderr[-500:] if proc.returncode != 0 else "",
    }


def discover_lean_packages(repo_root: Path = REPO_ROOT) -> list[str]:
    """Discover lean/<pkg>/ Lake packages in the same order as .github/workflows/ci-gates.yml."""
    lean_root = repo_root / "lean"
    if not lean_root.is_dir():
        return []

    pkgs: list[str] = []
    if (lean_root / "CoreLemmas").is_dir():
        pkgs.append("lean/CoreLemmas")

    discovered = sorted(
        {
            p.relative_to(repo_root).as_posix()
            for p in lean_root.iterdir()
            if p.is_dir()
            for f in (p / "lakefile.lean", p / "lakefile.toml")
            if f.is_file()
        }
    )
    for pkg in discovered:
        if pkg != "lean/CoreLemmas":
            pkgs.append(pkg)
    return pkgs


def verify_g2_lean(
    repo_root: Path = REPO_ROOT, require_all_tools: bool = False
) -> dict[str, Any]:
    """Run Lean 4 package builds, standard axiom checks, and Lean->Rust vector diff."""
    packages = discover_lean_packages(repo_root)
    lake_bin = shutil.which("lake")
    if lake_bin is None:
        return {
            "status": "fail" if require_all_tools else "skipped_missing_tool",
            "discovered_packages": packages,
            "detail": "lake executable not found on PATH",
        }

    pkg_results: dict[str, Any] = {}
    all_ok = True

    for rel_pkg in packages:
        pkg_dir = repo_root / rel_pkg
        build = _run_cmd([lake_bin, "build"], cwd=pkg_dir)
        entry: dict[str, Any] = {
            "build_status": "pass" if build.returncode == 0 else "fail",
            "build_returncode": build.returncode,
        }
        if build.returncode != 0:
            entry["build_stderr_tail"] = build.stderr[-500:]
            all_ok = False
            pkg_results[rel_pkg] = entry
            continue

        lakefiles = [
            f.read_text(encoding="utf-8")
            for f in (pkg_dir / "lakefile.lean", pkg_dir / "lakefile.toml")
            if f.is_file()
        ]
        lake_text = "\n".join(lakefiles)
        has_axioms_exe = bool(
            re.search(
                r'^\s*lean_exe\s+axioms(\s|$)|^\s*name\s*=\s*"axioms"',
                lake_text,
                re.MULTILINE,
            )
        )

        if has_axioms_exe:
            ax = _run_cmd([lake_bin, "exe", "axioms"], cwd=pkg_dir)
            entry["axioms_status"] = "pass" if ax.returncode == 0 else "fail"
            if ax.returncode != 0:
                entry["axioms_stderr_tail"] = ax.stderr[-500:]
                all_ok = False
        elif rel_pkg in AXIOMS_EXEMPT_PACKAGES:
            entry["axioms_status"] = "exempt_statement_only"
        else:
            entry["axioms_status"] = "fail"
            entry["detail"] = "Missing required 'axioms' lean_exe target"
            all_ok = False

        pkg_results[rel_pkg] = entry

    vector_results: dict[str, Any] = {}
    for rel_pkg, rel_vec in VECTOR_EXPORTS:
        pkg_dir = repo_root / rel_pkg
        vec_file = repo_root / rel_vec
        if not pkg_dir.is_dir() or not vec_file.is_file():
            vector_results[rel_vec] = {"status": "fail", "detail": "missing package or vector file"}
            all_ok = False
            continue
        exp = _run_cmd([lake_bin, "exe", "export-vectors"], cwd=pkg_dir)
        if exp.returncode != 0:
            vector_results[rel_vec] = {
                "status": "fail",
                "returncode": exp.returncode,
                "stderr_tail": exp.stderr[-500:],
            }
            all_ok = False
        elif exp.stdout == vec_file.read_text(encoding="utf-8"):
            vector_results[rel_vec] = {"status": "pass"}
        else:
            vector_results[rel_vec] = {
                "status": "fail",
                "detail": "Lean export-vectors output differs from committed vector file",
            }
            all_ok = False

    return {
        "status": "pass" if all_ok else "fail",
        "packages": pkg_results,
        "vectors": vector_results,
    }


def verify_g3_rust(
    repo_root: Path = REPO_ROOT, require_all_tools: bool = False
) -> dict[str, Any]:
    """Run Rust workspace tests in debug and --release modes."""
    cargo_bin = shutil.which("cargo")
    if cargo_bin is None:
        return {
            "status": "fail" if require_all_tools else "skipped_missing_tool",
            "detail": "cargo executable not found on PATH",
        }

    dbg = _run_cmd([cargo_bin, "test", "--workspace", "--locked"], cwd=repo_root)
    rel = (
        _run_cmd([cargo_bin, "test", "--workspace", "--locked", "--release"], cwd=repo_root)
        if dbg.returncode == 0
        else None
    )
    passed = dbg.returncode == 0 and rel is not None and rel.returncode == 0
    return {
        "status": "pass" if passed else "fail",
        "debug_returncode": dbg.returncode,
        "release_returncode": rel.returncode if rel is not None else None,
        "stderr_tail": (
            dbg.stderr[-500:]
            if dbg.returncode != 0
            else (rel.stderr[-500:] if rel is not None and rel.returncode != 0 else "")
        ),
    }


def run_self_verification(
    repo_root: Path = REPO_ROOT,
    fingerprint_only: bool = False,
    require_all_tools: bool = False,
    skip_lean: bool = False,
    skip_rust: bool = False,
) -> dict[str, Any]:
    started = time.monotonic()
    fingerprint = compute_protocol_fingerprint(repo_root)

    gates: dict[str, Any] = {}
    if not fingerprint_only:
        gates["g0_licenses"] = verify_g0_licenses(repo_root, require_all_tools=require_all_tools)
        if not skip_lean:
            gates["g2_lean4_axioms"] = verify_g2_lean(
                repo_root, require_all_tools=require_all_tools
            )
        if not skip_rust:
            gates["g3_rust_tests"] = verify_g3_rust(
                repo_root, require_all_tools=require_all_tools
            )

    if fingerprint_only:
        verified = fingerprint["status"] == "pass"
        has_failure = not verified
    else:
        statuses = [fingerprint["status"]] + [g["status"] for g in gates.values()]
        verified = (
            all(s == "pass" for s in statuses)
            and not skip_lean
            and not skip_rust
        )
        has_failure = any(s == "fail" for s in statuses)

    return {
        "schema_version": "1.0.0",
        "tool": "pqr-self-verify",
        "git_head": _git_head(repo_root),
        "verified": verified,
        "has_failure": has_failure,
        "duration_ms": int((time.monotonic() - started) * 1000),
        "fingerprint": fingerprint,
        "gates": gates,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-human-trust self-verification bootstrap for post-quantum-reserve/core."
    )
    parser.add_argument(
        "--fingerprint-only",
        action="store_true",
        help="Compute deterministic SHA-256 fingerprint over specs, vectors, and governance files only.",
    )
    parser.add_argument(
        "--require-all-tools",
        action="store_true",
        help="Fail closed (exit non-zero) if cargo, cargo-deny, or lake is missing.",
    )
    parser.add_argument("--skip-lean", action="store_true", help="Skip Gate G2 Lean 4 checks.")
    parser.add_argument("--skip-rust", action="store_true", help="Skip Gate G3 Rust tests.")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON attestation.")
    args = parser.parse_args(argv)

    report = run_self_verification(
        repo_root=REPO_ROOT,
        fingerprint_only=args.fingerprint_only,
        require_all_tools=args.require_all_tools,
        skip_lean=args.skip_lean,
        skip_rust=args.skip_rust,
    )

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        fp = report["fingerprint"]
        print(f"git_head:                 {report['git_head']}")
        print(f"protocol_artifact_digest: {fp['protocol_artifact_digest']}")
        print(f"specs_digest:             {fp['specs_digest']}")
        print(f"vectors_digest:           {fp['vectors_digest']}")
        for name, gate in report["gates"].items():
            detail = f" ({gate['detail']})" if "detail" in gate else ""
            print(f"  [{gate['status'].upper():20s}] {name}{detail}")
        print(f"verified: {report['verified']} ({report['duration_ms']}ms)")

    if report["has_failure"]:
        return 1
    if args.require_all_tools and not report["verified"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
