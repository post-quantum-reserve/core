#!/usr/bin/env python3
"""Zero-Human-Trust Self-Verification Bootstrap for continuon-org/core.

Pure Python 3 stdlib only (zero external dependencies).
Verifies permissive licenses (G0), Lean 4 proofs/axioms/vectors (G2), Rust debug+release
tests (G3), and computes a deterministic SHA-256 fingerprint over specs and vectors.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import time
import tomllib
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

# Gate G2 keeps the only list of the programs that print the files in vectors/.
VECTOR_LIST = "scripts/lean_check.py"

REQUIRED_GATES = ("g0_licenses", "g2_lean4_axioms", "g3_rust_tests")


def _sha256_file(path: Path) -> tuple[int, str]:
    data = path.read_bytes()
    return len(data), hashlib.sha256(data).hexdigest()


def _check_contained_regular_file(root_resolved: Path, candidate: Path) -> tuple[bool, str | None]:
    """Verify candidate is a regular non-symlink file inside resolved repo root before reading."""
    try:
        rel = candidate.relative_to(root_resolved).as_posix()
    except ValueError:
        return False, f"outside repo root: {candidate}"
    cur = root_resolved
    for part in Path(rel).parts:
        cur = cur / part
        if cur.is_symlink():
            return False, f"symlink not allowed: {cur.relative_to(root_resolved).as_posix()}"
    if not os.path.lexists(candidate):
        return False, "missing"
    try:
        st = os.lstat(candidate)
    except OSError as exc:
        return False, f"stat error for {rel}: {exc}"
    if not stat.S_ISREG(st.st_mode):
        return False, f"not a regular file: {rel}"
    if not candidate.resolve().is_relative_to(root_resolved):
        return False, f"resolves outside repo root: {rel}"
    return True, None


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
    """Compute canonical domain-separated SHA-256 local artifact fingerprints over specs, vectors, and governance files."""
    root_resolved = repo_root.resolve()
    base_rel_paths = ["CONSTITUTION.md", "deny.toml", "Cargo.lock"]
    spec_paths: list[str] = []
    vector_paths: list[str] = []
    symlink_or_escape_errors: list[str] = []

    lean_dir = root_resolved / "lean"
    if lean_dir.is_symlink():
        symlink_or_escape_errors.append("symlink not allowed: lean")
    elif os.path.lexists(lean_dir) and lean_dir.is_dir():
        for dirpath, dirnames, filenames in os.walk(lean_dir, topdown=True, followlinks=False):
            cur = Path(dirpath)
            kept: list[str] = []
            for dname in sorted(dirnames):
                if dname == ".lake":
                    continue
                dpath = cur / dname
                if dpath.is_symlink():
                    symlink_or_escape_errors.append(
                        f"symlink directory not allowed: {dpath.relative_to(root_resolved).as_posix()}"
                    )
                    continue
                kept.append(dname)
            dirnames[:] = kept
            for fname in sorted(filenames):
                if not fname.endswith("Spec.lean"):
                    continue
                fpath = cur / fname
                rel = fpath.relative_to(root_resolved).as_posix()
                ok, reason = _check_contained_regular_file(root_resolved, fpath)
                if ok:
                    spec_paths.append(rel)
                elif reason and reason != "missing":
                    symlink_or_escape_errors.append(reason)

    vectors_dir = root_resolved / "vectors"
    if vectors_dir.is_symlink():
        symlink_or_escape_errors.append("symlink not allowed: vectors")
    elif os.path.lexists(vectors_dir) and vectors_dir.is_dir():
        for entry in sorted(vectors_dir.iterdir()):
            if not entry.name.endswith(".json"):
                continue
            rel = entry.relative_to(root_resolved).as_posix()
            ok, reason = _check_contained_regular_file(root_resolved, entry)
            if ok:
                vector_paths.append(rel)
            elif reason and reason != "missing":
                symlink_or_escape_errors.append(reason)

    spec_paths = sorted(set(spec_paths))
    vector_paths = sorted(set(vector_paths))
    all_paths = sorted(set(base_rel_paths + spec_paths + vector_paths))
    file_entries: list[tuple[str, int, str]] = []
    files_map: dict[str, dict[str, Any]] = {}
    missing: list[str] = []

    for rel in all_paths:
        abs_path = root_resolved / rel
        ok, reason = _check_contained_regular_file(root_resolved, abs_path)
        if not ok:
            if reason == "missing":
                missing.append(rel)
            elif reason:
                symlink_or_escape_errors.append(reason)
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
        "label": "local_artifact_fingerprint",
        "status": "pass" if (not missing and not symlink_or_escape_errors) else "fail",
        "missing_files": missing,
        "symlink_or_escape_errors": symlink_or_escape_errors,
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
    """Verify static deny.toml allowlist via tomllib + cargo deny check licenses (when installed)."""
    root_resolved = repo_root.resolve()
    errors: list[str] = []
    deny_path = root_resolved / "deny.toml"
    cargo_path = root_resolved / "Cargo.toml"

    ok_deny, deny_reason = _check_contained_regular_file(root_resolved, deny_path)
    if not ok_deny:
        errors.append("Missing deny.toml" if deny_reason == "missing" else f"Invalid deny.toml ({deny_reason})")
    else:
        try:
            deny_data = tomllib.loads(deny_path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            errors.append(f"Malformed TOML in deny.toml: {exc}")
        else:
            licenses_tbl = deny_data.get("licenses")
            allow_list = licenses_tbl.get("allow") if isinstance(licenses_tbl, dict) else None
            if (
                not isinstance(allow_list, list)
                or not allow_list
                or not all(isinstance(entry, str) and entry.strip() for entry in allow_list)
            ):
                errors.append("deny.toml missing non-empty [licenses].allow SPDX list")
            else:
                unknown = sorted(set(allow_list) - ALLOWED_PERMISSIVE_SPDX)
                if unknown:
                    errors.append(f"Non-allowlisted SPDX entries in deny.toml: {unknown}")

    ok_cargo, cargo_reason = _check_contained_regular_file(root_resolved, cargo_path)
    if not ok_cargo:
        errors.append("Missing Cargo.toml" if cargo_reason == "missing" else f"Invalid Cargo.toml ({cargo_reason})")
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

    proc = _run_cmd([cargo_bin, "deny", "check", "licenses"], cwd=root_resolved)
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


def read_vector_exports(repo_root: Path) -> list[tuple[str, str, str]]:
    """Read (package, program, vector file) from `VECTORS` in lean_check.py, without running it.

    A second list here once missed 9 of 13 files. Raises ValueError if the list cannot be read.
    """
    try:
        tree = ast.parse((repo_root / VECTOR_LIST).read_text(encoding="utf-8"))
        [table] = [
            ast.literal_eval(node.value)
            for node in tree.body
            if isinstance(node, ast.Assign)
            and [ast.unparse(target) for target in node.targets] == ["VECTORS"]
        ]
        exports = [
            ("lean/" + pkg, exe, "vectors/" + vec)
            for pkg, programs in table.items()
            for exe, vec in programs.items()
        ]
    except (OSError, SyntaxError, ValueError, TypeError, AttributeError) as e:
        raise ValueError(f"cannot read VECTORS in {VECTOR_LIST}: {e}") from e
    if not exports:
        raise ValueError(f"VECTORS in {VECTOR_LIST} is empty")
    return exports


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
    try:
        exports = read_vector_exports(repo_root)
    except ValueError as e:
        exports = []
        vector_results[VECTOR_LIST] = {"status": "fail", "detail": str(e)}
        all_ok = False
    printed = {rel_vec for _, _, rel_vec in exports}
    for vec_file in sorted((repo_root / "vectors").glob("*.json")):
        rel_vec = f"vectors/{vec_file.name}"
        if rel_vec not in printed:
            vector_results[rel_vec] = {"status": "fail", "detail": f"no program in {VECTOR_LIST} prints it"}
            all_ok = False
    for rel_pkg, exe, rel_vec in exports:
        pkg_dir = repo_root / rel_pkg
        vec_file = repo_root / rel_vec
        if not pkg_dir.is_dir() or not vec_file.is_file():
            vector_results[rel_vec] = {"status": "fail", "detail": "missing package or vector file"}
            all_ok = False
            continue
        exp = _run_cmd([lake_bin, "exe", exe], cwd=pkg_dir)
        if exp.returncode != 0:
            vector_results[rel_vec] = {
                "status": "fail",
                "returncode": exp.returncode,
                "stderr_tail": exp.stderr[-500:],
            }
            all_ok = False
        elif exp.stdout.encode("utf-8") == vec_file.read_bytes():
            vector_results[rel_vec] = {"status": "pass"}
        else:
            vector_results[rel_vec] = {
                "status": "fail",
                "detail": f"Lean {exe} output differs from committed vector file",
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


def inspect_target_alignment(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Report formalization inventory metadata and known scope limits without overclaiming target parity."""
    root_resolved = repo_root.resolve()
    manifest_rel = "lean/formalization.yaml"
    manifest_path = root_resolved / manifest_rel
    ok_manifest, _ = _check_contained_regular_file(root_resolved, manifest_path)
    formalization_manifest: dict[str, Any] = {
        "path": manifest_rel,
        "present": ok_manifest,
        "sha256": _sha256_file(manifest_path)[1] if ok_manifest else None,
    }

    emission_spec_path = root_resolved / "lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean"
    emission_rs_path = root_resolved / "crates/core-types/src/emission.rs"

    spec_text = ""
    ok_spec, _ = _check_contained_regular_file(root_resolved, emission_spec_path)
    if ok_spec:
        spec_text = emission_spec_path.read_text(encoding="utf-8")

    rs_text = ""
    ok_rs, _ = _check_contained_regular_file(root_resolved, emission_rs_path)
    if ok_rs:
        rs_text = emission_rs_path.read_text(encoding="utf-8")

    spec_legacy = bool(
        re.search(r"\bhalvingInterval\b\s*:=\s*210000\b|\bEpochSubsidyZeroAfter33Stmt\b", spec_text)
    )
    rs_legacy = bool(re.search(r"\bHALVING_INTERVAL\b[^;\n]*210_000\b", rs_text))

    spec_current = bool(re.search(r"^def FRONTIER_PERIOD_BLOCKS : Nat := 2629800$", spec_text, re.M))
    rs_current = bool(re.search(r"^pub const FRONTIER_PERIOD_BLOCKS: u64 = 2_629_800;$", rs_text, re.M))

    if spec_legacy or rs_legacy:
        alignment = "legacy_prototype_pending_relock"
    elif spec_current and rs_current:
        alignment = "testnet_v0_schedule"
    else:
        alignment = "unknown"

    return {
        "g1_spec_lock_checked": False,
        "emission_target_alignment": alignment,
        "rust_lean_equivalence": "sample_vector_parity_only",
        "formalization_manifest": formalization_manifest,
        "unresolved_assumptions": [
            "Gate G1 (Spec-Lock integrity) requires comparison against a trusted git base ref and is not verified here.",
            "Merkle binding soundness models hash collision resistance via explicit collision extraction rather than concrete SHA3-256 assumptions.",
            "Differential vector exports verify parity on committed sample inputs only, not full Rust-to-Lean semantic equivalence.",
            "emission_target_alignment compares declared constants only; it does not prove that emission.rs computes the schedule in EmissionSpec.lean.",
        ],
    }


def _collect_provenance() -> dict[str, Any]:
    script_path = Path(__file__).resolve()
    _, verifier_sha = _sha256_file(script_path)
    return {
        "digest_kind": "local_artifact_fingerprint",
        "is_rfc005_protocol_identity": False,
        "independent_attestation": False,
        "verifier_script": "tools/self-verify/verify_protocol.py",
        "verifier_sha256": verifier_sha,
        "warning": (
            "Local artifact fingerprint computed by the checkout's own script. "
            "It is neither the RFC-005 protocol identity nor an independent attestation of CI/G1 state."
        ),
    }


def _collect_environment(skipped_gates: list[str]) -> dict[str, Any]:
    return {
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "skipped_gates": list(skipped_gates),
        "tools": {
            "cargo": shutil.which("cargo"),
            "cargo_deny": shutil.which("cargo-deny"),
            "lake": shutil.which("lake"),
            "git": shutil.which("git"),
        },
    }


def run_self_verification(
    repo_root: Path = REPO_ROOT,
    fingerprint_only: bool = False,
    require_all_tools: bool = False,
    skip_lean: bool = False,
    skip_rust: bool = False,
) -> dict[str, Any]:
    started = time.monotonic()

    fp_start = time.monotonic()
    fingerprint = compute_protocol_fingerprint(repo_root)
    fingerprint_ms = int((time.monotonic() - fp_start) * 1000)

    gates: dict[str, Any] = {}
    gate_timings_ms: dict[str, int] = {}

    if not fingerprint_only:
        t0 = time.monotonic()
        gates["g0_licenses"] = verify_g0_licenses(repo_root, require_all_tools=require_all_tools)
        gate_timings_ms["g0_licenses"] = int((time.monotonic() - t0) * 1000)

        if skip_lean:
            gates["g2_lean4_axioms"] = {
                "status": "skipped_by_flag",
                "detail": "Skipped via --skip-lean",
            }
            gate_timings_ms["g2_lean4_axioms"] = 0
        else:
            t2 = time.monotonic()
            gates["g2_lean4_axioms"] = verify_g2_lean(
                repo_root, require_all_tools=require_all_tools
            )
            gate_timings_ms["g2_lean4_axioms"] = int((time.monotonic() - t2) * 1000)

        if skip_rust:
            gates["g3_rust_tests"] = {
                "status": "skipped_by_flag",
                "detail": "Skipped via --skip-rust",
            }
            gate_timings_ms["g3_rust_tests"] = 0
        else:
            t3 = time.monotonic()
            gates["g3_rust_tests"] = verify_g3_rust(
                repo_root, require_all_tools=require_all_tools
            )
            gate_timings_ms["g3_rust_tests"] = int((time.monotonic() - t3) * 1000)

    if fingerprint_only:
        mode = "fingerprint-only"
        verified = False
        has_failure = fingerprint["status"] != "pass"
        verification_status = "fail" if has_failure else "fingerprint_only"
        skipped_gates = list(REQUIRED_GATES)
    else:
        mode = "partial" if (skip_lean or skip_rust) else "full"
        statuses = [fingerprint["status"]] + [g["status"] for g in gates.values()]
        has_failure = any(s == "fail" for s in statuses)
        verified = (
            not skip_lean
            and not skip_rust
            and fingerprint["status"] == "pass"
            and all(gates.get(gate_key, {}).get("status") == "pass" for gate_key in REQUIRED_GATES)
        )
        verification_status = "pass" if verified else ("fail" if has_failure else "incomplete")
        skipped_gates = [
            gate_key
            for gate_key in REQUIRED_GATES
            if str(gates.get(gate_key, {}).get("status", "")).startswith("skipped")
        ]

    total_ms = int((time.monotonic() - started) * 1000)

    return {
        "schema_version": "2.0.0",
        "tool": "pqr-self-verify",
        "git_head": _git_head(repo_root),
        "mode": mode,
        "fingerprint_computed": fingerprint["status"] == "pass",
        "verified": verified,
        "verification_status": verification_status,
        "has_failure": has_failure,
        "duration_ms": total_ms,
        "timings_ms": {
            "total_ms": total_ms,
            "fingerprint_ms": fingerprint_ms,
            "gates": gate_timings_ms,
        },
        "environment": _collect_environment(skipped_gates),
        "provenance": _collect_provenance(),
        "scope_and_limits": inspect_target_alignment(repo_root),
        "fingerprint": fingerprint,
        "gates": gates,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Self-verification bootstrap and local artifact fingerprint tool for continuon-org/core."
    )
    parser.add_argument(
        "--fingerprint-only",
        action="store_true",
        help="Compute deterministic SHA-256 local artifact fingerprint only (always reports verified=false).",
    )
    parser.add_argument(
        "--require-all-tools",
        action="store_true",
        help="Fail closed (exit non-zero) unless fingerprint and all required gates (G0, G2, G3) execute and pass.",
    )
    parser.add_argument("--skip-lean", action="store_true", help="Skip Gate G2 Lean 4 checks.")
    parser.add_argument("--skip-rust", action="store_true", help="Skip Gate G3 Rust tests.")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report.")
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
        print(f"mode:                     {report['mode']} ({report['verification_status']})")
        print(f"local_artifact_digest:    {fp['protocol_artifact_digest']} (not RFC-005 identity)")
        print(f"specs_digest:             {fp['specs_digest']}")
        print(f"vectors_digest:           {fp['vectors_digest']}")
        print(f"emission_alignment:       {report['scope_and_limits']['emission_target_alignment']}")
        for name, gate in report["gates"].items():
            detail = f" ({gate['detail']})" if "detail" in gate else ""
            print(f"  [{gate['status'].upper():20s}] {name}{detail}")
        print(
            f"verified: {report['verified']} "
            f"(fingerprint_computed={report['fingerprint_computed']}, {report['timings_ms']['total_ms']}ms)"
        )

    if report["has_failure"]:
        return 1
    if args.require_all_tools and not report["verified"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
