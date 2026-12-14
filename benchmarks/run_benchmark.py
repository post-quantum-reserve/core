#!/usr/bin/env python3
"""Permissive Lean 4 + Rust Formal Verification Benchmark Harness (pqr-formal-bench).

Pure Python 3 stdlib only (zero external dependencies).
Designed for reproducible RL evaluation, theorem-prover benchmarking, and local verification.
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MANIFEST = Path(__file__).resolve().parent / "pqr-formal-bench.json"

FORBIDDEN_LEAN_TOKENS = (
    "sorry",
    "admit",
    "sorryAx",
    "axiom",
    "unsafe",
    "implemented_by",
    "extern",
    "native_decide",
    "ofReduceBool",
    "trustCompiler",
)

FORBIDDEN_TOKEN_RE = re.compile(
    r"\b(" + "|".join(re.escape(tok) for tok in FORBIDDEN_LEAN_TOKENS) + r")\b"
)

ALLOWED_PERMISSIVE_SPDX = {
    "MIT",
    "Apache-2.0",
    "ISC",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "Zlib",
    "Unicode-3.0",
}


def strip_lean_comments_and_strings(source: str) -> str:
    """Remove Lean line comments (`--`), nested block comments (`/- ... -/`), and string literals."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    in_string = False

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if block_depth > 0:
            if ch == "/" and nxt == "-":
                block_depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue

        if in_string:
            if ch == "\\" and i + 1 < n:
                i += 2
            elif ch == '"':
                in_string = False
                out.append('""')
                i += 1
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue

        if ch == "-" and nxt == "-":
            while i < n and source[i] != "\n":
                i += 1
            continue

        if ch == "/" and nxt == "-":
            block_depth = 1
            out.append(" ")
            i += 2
            continue

        if ch == "'" and i + 1 < n:
            if source[i + 1] == "\\" and i + 3 < n and source[i + 3] == "'":
                out.append("''")
                i += 4
                continue
            if source[i + 1] != "'" and i + 2 < n and source[i + 2] == "'":
                out.append("''")
                i += 3
                continue

        if ch == '"':
            in_string = True
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def scan_lean_anti_cheat(files: list[Path], repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Static anti-cheat scan over candidate Lean proof files."""
    findings: list[dict[str, Any]] = []
    for path in files:
        if not path.is_file():
            findings.append(
                {
                    "file": str(path.relative_to(repo_root)),
                    "line": 0,
                    "token": "<missing-file>",
                }
            )
            continue
        cleaned = strip_lean_comments_and_strings(path.read_text(encoding="utf-8"))
        for lineno, line in enumerate(cleaned.splitlines(), start=1):
            for match in FORBIDDEN_TOKEN_RE.finditer(line):
                findings.append(
                    {
                        "file": str(path.relative_to(repo_root)),
                        "line": lineno,
                        "token": match.group(1),
                    }
                )
    return {
        "status": "pass" if not findings else "fail",
        "findings": findings,
    }


def load_manifest(path: Path = DEFAULT_MANIFEST) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _extract_short_symbol(qualified_symbol: str) -> str:
    return qualified_symbol.split(".")[-1]


def validate_manifest(
    manifest: dict[str, Any], repo_root: Path = REPO_ROOT
) -> list[str]:
    """Validate manifest schema, referenced files, symbol presence, and permissive licensing."""
    errors: list[str] = []

    if manifest.get("license") != "MIT OR Apache-2.0":
        errors.append(f"Expected manifest license 'MIT OR Apache-2.0', got {manifest.get('license')!r}")

    cargo_toml = repo_root / "Cargo.toml"
    if not cargo_toml.is_file():
        errors.append("Missing root Cargo.toml")
    else:
        cargo_text = cargo_toml.read_text(encoding="utf-8")
        if 'license = "MIT OR Apache-2.0"' not in cargo_text:
            errors.append("Root Cargo.toml missing permissive workspace license 'MIT OR Apache-2.0'")

    deny_toml = repo_root / "deny.toml"
    if not deny_toml.is_file():
        errors.append("Missing deny.toml")
    else:
        deny_text = deny_toml.read_text(encoding="utf-8")
        found_spdx = set(re.findall(r'"([A-Za-z0-9.-]+)"', deny_text))
        unknown = found_spdx - ALLOWED_PERMISSIVE_SPDX
        if unknown:
            errors.append(f"deny.toml contains non-allowlisted SPDX entries: {sorted(unknown)}")

    suite_ids = {s["id"] for s in manifest.get("suites", [])}
    seen_task_ids: set[str] = set()

    for task in manifest.get("tasks", []):
        tid = task.get("id", "<missing-id>")
        if tid in seen_task_ids:
            errors.append(f"Duplicate task id: {tid}")
        seen_task_ids.add(tid)

        if task.get("suite") not in suite_ids:
            errors.append(f"Task {tid}: unknown suite {task.get('suite')!r}")

        pkg_dir = repo_root / task["lean_package"]
        if not pkg_dir.is_dir():
            errors.append(f"Task {tid}: missing lean_package directory {task['lean_package']}")

        for rel in task.get("locked_spec_files", []) + task.get("editable_proof_files", []):
            if not (repo_root / rel).is_file():
                errors.append(f"Task {tid}: missing referenced file {rel}")

        if task.get("verified_vectors_file"):
            vpath = repo_root / task["verified_vectors_file"]
            if not vpath.is_file():
                errors.append(f"Task {tid}: missing verified_vectors_file {task['verified_vectors_file']}")

        # Verify target theorem symbol appears in one of its editable proof files
        short_sym = _extract_short_symbol(task["symbol"])
        sym_pattern = re.compile(rf"\b(theorem|lemma|def)\s+{re.escape(short_sym)}\b")
        proof_texts = "\n".join(
            strip_lean_comments_and_strings((repo_root / rel).read_text(encoding="utf-8"))
            for rel in task.get("editable_proof_files", [])
            if (repo_root / rel).is_file()
        )
        if not sym_pattern.search(proof_texts):
            errors.append(
                f"Task {tid}: symbol '{short_sym}' not found in editable_proof_files {task.get('editable_proof_files')}"
            )

        # Verify statement_def (when set) appears in one of its locked_spec_files
        stmt_def = task.get("statement_def")
        if stmt_def:
            short_stmt = _extract_short_symbol(stmt_def)
            stmt_pattern = re.compile(rf"\b(def|abbrev)\s+{re.escape(short_stmt)}\b")
            spec_texts = "\n".join(
                strip_lean_comments_and_strings((repo_root / rel).read_text(encoding="utf-8"))
                for rel in task.get("locked_spec_files", [])
                if (repo_root / rel).is_file()
            )
            if not stmt_pattern.search(spec_texts):
                errors.append(
                    f"Task {tid}: statement_def '{short_stmt}' not found in locked_spec_files {task.get('locked_spec_files')}"
                )

    return errors


def _run_cmd(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        text=True,
        capture_output=True,
        check=False,
    )


def evaluate_task(
    task: dict[str, Any],
    repo_root: Path = REPO_ROOT,
    require_all_tools: bool = False,
    skip_rust: bool = False,
) -> dict[str, Any]:
    """Grade a single benchmark task and return a structured reward scorecard."""
    started = time.monotonic()
    checks: dict[str, dict[str, Any]] = {}

    proof_paths = [repo_root / rel for rel in task.get("editable_proof_files", [])]
    checks["anti_cheat"] = scan_lean_anti_cheat(proof_paths, repo_root=repo_root)

    lake_bin = shutil.which("lake")
    pkg_dir = repo_root / task["lean_package"]

    if lake_bin is None:
        missing_status = "fail" if require_all_tools else "skipped_missing_tool"
        checks["lean_build"] = {
            "status": missing_status,
            "detail": "lake executable not found on PATH",
        }
        if task.get("axioms_exe"):
            checks["lean_axioms"] = {
                "status": missing_status,
                "detail": "lake executable not found on PATH",
            }
        if task.get("vector_export_exe") and task.get("verified_vectors_file"):
            checks["vector_diff"] = {
                "status": missing_status,
                "detail": "lake executable not found on PATH",
            }
    else:
        build_proc = _run_cmd([lake_bin, "build"], cwd=pkg_dir)
        checks["lean_build"] = {
            "status": "pass" if build_proc.returncode == 0 else "fail",
            "returncode": build_proc.returncode,
            "stderr_tail": build_proc.stderr[-500:] if build_proc.returncode != 0 else "",
        }

        if task.get("axioms_exe"):
            if build_proc.returncode != 0:
                checks["lean_axioms"] = {
                    "status": "fail",
                    "detail": "skipped due to failed lake build",
                }
            else:
                ax_proc = _run_cmd([lake_bin, "exe", task["axioms_exe"]], cwd=pkg_dir)
                checks["lean_axioms"] = {
                    "status": "pass" if ax_proc.returncode == 0 else "fail",
                    "returncode": ax_proc.returncode,
                    "stdout_tail": ax_proc.stdout[-500:],
                    "stderr_tail": ax_proc.stderr[-500:] if ax_proc.returncode != 0 else "",
                }

        if task.get("vector_export_exe") and task.get("verified_vectors_file"):
            if build_proc.returncode != 0:
                checks["vector_diff"] = {
                    "status": "fail",
                    "detail": "skipped due to failed lake build",
                }
            else:
                vec_proc = _run_cmd([lake_bin, "exe", task["vector_export_exe"]], cwd=pkg_dir)
                if vec_proc.returncode != 0:
                    checks["vector_diff"] = {
                        "status": "fail",
                        "returncode": vec_proc.returncode,
                        "stderr_tail": vec_proc.stderr[-500:],
                    }
                else:
                    expected = (repo_root / task["verified_vectors_file"]).read_text(encoding="utf-8")
                    if vec_proc.stdout == expected:
                        checks["vector_diff"] = {"status": "pass"}
                    else:
                        diff_preview = "".join(
                            difflib.unified_diff(
                                expected.splitlines(keepends=True),
                                vec_proc.stdout.splitlines(keepends=True),
                                fromfile=task["verified_vectors_file"],
                                tofile="lean-export-vectors",
                            )
                        )[:500]
                        checks["vector_diff"] = {
                            "status": "fail",
                            "diff_preview": diff_preview,
                        }

    if task.get("rust_crate"):
        if skip_rust:
            checks["rust_tests"] = {
                "status": "skipped_by_flag",
                "detail": "Rust workspace tests skipped via --skip-rust (partial, non-scoring run)",
            }
        else:
            cargo_bin = shutil.which("cargo")
            if cargo_bin is None:
                missing_status = "fail" if require_all_tools else "skipped_missing_tool"
                checks["rust_tests"] = {
                    "status": missing_status,
                    "detail": "cargo executable not found on PATH",
                }
            else:
                dbg = _run_cmd([cargo_bin, "test", "--workspace", "--locked"], cwd=repo_root)
                rel = (
                    _run_cmd([cargo_bin, "test", "--workspace", "--locked", "--release"], cwd=repo_root)
                    if dbg.returncode == 0
                    else None
                )
                passed = dbg.returncode == 0 and rel is not None and rel.returncode == 0
                checks["rust_tests"] = {
                    "status": "pass" if passed else "fail",
                    "debug_returncode": dbg.returncode,
                    "release_returncode": rel.returncode if rel is not None else None,
                }

    statuses = [c["status"] for c in checks.values()]
    if all(s == "pass" for s in statuses):
        overall = "pass"
        reward = 1
    elif any(s == "fail" for s in statuses):
        overall = "fail"
        reward = 0
    else:
        overall = "incomplete"
        reward = 0

    partial_run = any(s.startswith("skipped") for s in statuses)
    scoring_complete = overall == "pass"

    duration_ms = int((time.monotonic() - started) * 1000)
    return {
        "schema_version": "1.0.0",
        "task_id": task["id"],
        "suite": task["suite"],
        "symbol": task["symbol"],
        "status": overall,
        "reward": reward,
        "partial_run": partial_run,
        "scoring_complete": scoring_complete,
        "duration_ms": duration_ms,
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run or validate the permissive Continuum Lean 4 + Rust verification benchmark."
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help="Path to benchmark manifest JSON.",
    )
    parser.add_argument("--list", action="store_true", help="List all tasks in the manifest.")
    parser.add_argument(
        "--validate-manifest",
        action="store_true",
        help="Validate manifest schema, paths, symbols, and permissive licenses.",
    )
    parser.add_argument("--task", action="append", default=[], help="Task ID(s) to evaluate.")
    parser.add_argument("--suite", help="Evaluate all tasks in a specific suite.")
    parser.add_argument("--all", action="store_true", help="Evaluate every task in the manifest.")
    parser.add_argument(
        "--require-all-tools",
        action="store_true",
        help="Fail closed if lake or cargo is unavailable.",
    )
    parser.add_argument(
        "--skip-rust",
        action="store_true",
        help="Skip Rust workspace tests (useful when iterating on Lean proofs only).",
    )
    parser.add_argument("--json", action="store_true", help="Emit summary scorecard as JSON.")
    parser.add_argument("--jsonl", action="store_true", help="Emit one JSON object per task.")
    args = parser.parse_args(argv)

    manifest = load_manifest(args.manifest)

    if args.validate_manifest:
        errors = validate_manifest(manifest, repo_root=REPO_ROOT)
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print(
            f"Manifest valid: {len(manifest['tasks'])} tasks across "
            f"{len(manifest['suites'])} suites ({manifest['license']})."
        )
        if not (args.list or args.task or args.suite or args.all):
            return 0

    if args.list:
        for t in manifest["tasks"]:
            print(f"{t['id']:42s}  [{t['suite']:19s}]  {t['tier']}  {t['symbol']}")
        return 0

    selected: list[dict[str, Any]] = []
    tasks_by_id = {t["id"]: t for t in manifest["tasks"]}

    if args.all:
        selected = list(manifest["tasks"])
    elif args.suite:
        selected = [t for t in manifest["tasks"] if t["suite"] == args.suite]
        if not selected:
            print(f"ERROR: Unknown or empty suite '{args.suite}'", file=sys.stderr)
            return 2
    elif args.task:
        for tid in args.task:
            if tid not in tasks_by_id:
                print(f"ERROR: Unknown task id '{tid}'", file=sys.stderr)
                return 2
            selected.append(tasks_by_id[tid])
    else:
        parser.print_help()
        return 2

    results = [
        evaluate_task(
            task,
            repo_root=REPO_ROOT,
            require_all_tools=args.require_all_tools,
            skip_rust=args.skip_rust,
        )
        for task in selected
    ]

    if args.jsonl:
        for res in results:
            print(json.dumps(res, sort_keys=True))
    elif args.json:
        summary = {
            "benchmark_name": manifest["benchmark_name"],
            "schema_version": manifest["schema_version"],
            "license": manifest["license"],
            "total_tasks": len(results),
            "passed_tasks": sum(1 for r in results if r["status"] == "pass"),
            "incomplete_tasks": sum(1 for r in results if r["status"] == "incomplete"),
            "failed_tasks": sum(1 for r in results if r["status"] == "fail"),
            "partial_run": any(r["partial_run"] for r in results),
            "scoring_complete": bool(results) and all(r["scoring_complete"] for r in results),
            "total_reward": sum(r["reward"] for r in results),
            "results": results,
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        for r in results:
            print(
                f"[{r['status'].upper():10s}] reward={r['reward']} "
                f"{r['task_id']} ({r['duration_ms']}ms)"
            )

    if any(r["status"] == "fail" for r in results):
        return 1
    if args.require_all_tools and any(r["status"] != "pass" for r in results):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
