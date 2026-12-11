#!/usr/bin/env python3
"""Vero-style Spec-Lock integrity verifier, Lean anti-cheating scanner, and clean-overlay helper.

Pure Python 3 standard library only (zero external runtime dependencies).
"""

from __future__ import annotations

import argparse
import io
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile


EXACT_LOCKED_FILES = frozenset(
    {
        "CONSTITUTION.md",
        "deny.toml",
        "LEDGER.json",
        "INCENTIVES.md",
        "lean/formalization.yaml",
        "lean/monetary-invariants/MonetaryInvariants.lean",
        "lean/mersenne31/Mersenne31.lean",
        "scripts/generate_leaderboard.py",
        "scripts/verify_spec_lock.py",
        "scripts/test_verify_spec_lock.py",
    }
)

LOCKED_LEAN_BASENAMES = frozenset(
    {
        "Axioms.lean",
        "AxiomCheck.lean",
        "ExportVectors.lean",
        "lakefile.lean",
        "lakefile.toml",
        "lean-toolchain",
    }
)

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

FORBIDDEN_TOKEN_RE = re.compile(r"\b(" + "|".join(FORBIDDEN_LEAN_TOKENS) + r")\b")
PROOF_INSTANCE_DECL_RE = re.compile(
    r"(?m)^\s*(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|local|scoped|noncomputable|unsafe)\s+)*instance\b"
)
PROOF_INSTANCE_ATTR_RE = re.compile(r"@\[[^\]]*\binstance\b[^\]]*\]")
LEAN_IMPORT_RE = re.compile(r"(?m)^\s*(?:(?:private|public|meta)\s+)*import\s+([A-Za-z0-9_.]+)")


def normalize_relpath(relpath: str) -> str:
    """Normalize a repository-relative path using forward slashes."""
    norm = relpath.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def is_locked_path(relpath: str) -> bool:
    """Return True iff `relpath` is protected by Gate G1 Spec-Lock."""
    norm = normalize_relpath(relpath)
    if not norm:
        return False
    if norm in EXACT_LOCKED_FILES:
        return True
    if norm.startswith(".github/workflows/"):
        return True
    if norm.startswith("vectors/") and norm.endswith(".json"):
        return True
    if norm.startswith("lean/"):
        basename = norm.rsplit("/", 1)[-1]
        if basename.endswith("Spec.lean") or basename in LOCKED_LEAN_BASENAMES:
            return True
    return False


def parse_git_diff_name_status_z(raw: bytes) -> list[str]:
    """Extract all touched repository paths (including old and new paths on renames/copies)."""
    tokens = [t.decode("utf-8", errors="surrogateescape") for t in raw.split(b"\0") if t]
    paths: list[str] = []
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        idx += 1
        if not status:
            continue
        if status[0] in {"R", "C"}:
            if idx + 1 < len(tokens):
                paths.append(tokens[idx])
                paths.append(tokens[idx + 1])
                idx += 2
            elif idx < len(tokens):
                paths.append(tokens[idx])
                idx += 1
        else:
            if idx < len(tokens):
                paths.append(tokens[idx])
                idx += 1
    return paths


# Event actions that change the PR head. A `spec-lock-approved` label seen on one of these events
# was applied to an earlier head, so it is stale and must not satisfy G1 (AGENTS.md §1.7 binds
# approval to the reviewed head SHA). The trusted workflow removes the label on these events; the
# maintainer re-applies it after reviewing the new head, and the `labeled` run then binds it.
HEAD_CHANGING_ACTIONS = frozenset({"synchronize", "opened", "reopened"})


def check_g1(
    repo_root: Path, base_sha: str, head_sha: str, labels_csv: str, event_action: str = ""
) -> tuple[bool, list[str]]:
    """Verify no G1-locked files were added, modified, deleted, or renamed unless override label is set.

    The override only counts when the label was applied to the current head, i.e. when the event is
    not one that moved the head (see HEAD_CHANGING_ACTIONS).
    """
    labels = {item.strip() for item in labels_csv.split(",") if item.strip()}
    notes: list[str] = []
    if "spec-lock-approved" in labels:
        if event_action.strip() in HEAD_CHANGING_ACTIONS:
            notes.append(
                f"Ignoring stale 'spec-lock-approved' on '{event_action.strip()}' event: it predates head "
                f"{head_sha[:12]}. Re-apply it after reviewing this head."
            )
        else:
            return True, ["Maintainer override label 'spec-lock-approved' present; skipping G1 lock."]

    proc = subprocess.run(
        [
            "git",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "diff.external=",
            "-C",
            str(repo_root),
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "-z",
            "--name-status",
            f"{base_sha}...{head_sha}",
        ],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        return False, [f"git diff failed ({proc.returncode}): {err}"]

    touched = parse_git_diff_name_status_z(proc.stdout)
    violations: list[str] = []
    seen: set[str] = set()
    for path in touched:
        norm = normalize_relpath(path)
        if is_locked_path(norm) and norm not in seen:
            seen.add(norm)
            violations.append(norm)

    if violations:
        return False, notes + violations
    return True, notes + ["Gate G1 Spec-Lock check passed (zero unauthorized edits or renames to locked files)."]


def strip_lean_comments_and_strings(src: str) -> str:
    """Strip Lean `--` line comments, nested `/- ... -/` block comments, and string literals.

    Replaces stripped characters with spaces (preserving newlines) so token boundaries never fuse.
    """
    out: list[str] = []
    n = len(src)
    i = 0
    block_depth = 0
    in_line_comment = False
    in_string = False

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
                out.append("\n")
            else:
                out.append(" ")
            i += 1
            continue

        if block_depth > 0:
            if ch == "/" and nxt == "-":
                block_depth += 1
                out.extend((" ", " "))
                i += 2
            elif ch == "-" and nxt == "/":
                block_depth -= 1
                out.extend((" ", " "))
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        if in_string:
            if ch == "\\" and i + 1 < n:
                out.append("\n" if nxt == "\n" else " ")
                out.append(" ")
                i += 2
            elif ch == '"':
                in_string = False
                out.append(" ")
                i += 1
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        if ch == "-" and nxt == "-":
            in_line_comment = True
            out.extend((" ", " "))
            i += 2
        elif ch == "/" and nxt == "-":
            block_depth = 1
            out.extend((" ", " "))
            i += 2
        elif ch == '"':
            in_string = True
            out.append(" ")
            i += 1
        else:
            out.append(ch)
            i += 1

    return "".join(out)


def parse_formalization_yaml(yaml_text: str) -> list[dict]:
    """Parse `packages` and their `theorems` from `lean/formalization.yaml` using stdlib only."""
    packages: list[dict] = []
    in_packages = False
    current_pkg: dict | None = None
    in_theorems = False
    current_thm: dict | None = None

    for raw_line in yaml_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            if current_thm is not None and current_pkg is not None:
                current_pkg["theorems"].append(current_thm)
                current_thm = None
            if current_pkg is not None:
                packages.append(current_pkg)
                current_pkg = None
            in_theorems = False
            in_packages = stripped == "packages:"
            continue

        if not in_packages:
            continue

        if indent == 2 and stripped.startswith("- name:"):
            if current_thm is not None and current_pkg is not None:
                current_pkg["theorems"].append(current_thm)
                current_thm = None
            if current_pkg is not None:
                packages.append(current_pkg)
            name_val = stripped.split(":", 1)[1].strip().strip('"').strip("'")
            current_pkg = {"name": name_val, "path": "", "theorems": []}
            in_theorems = False
            continue

        if current_pkg is None:
            continue

        if indent == 4:
            if current_thm is not None:
                current_pkg["theorems"].append(current_thm)
                current_thm = None
            in_theorems = False
            if stripped.startswith("path:"):
                current_pkg["path"] = stripped.split(":", 1)[1].strip().strip('"').strip("'")
            elif stripped == "theorems:":
                in_theorems = True
            continue

        if in_theorems:
            if indent == 6 and stripped.startswith("- "):
                if current_thm is not None:
                    current_pkg["theorems"].append(current_thm)
                current_thm = {}
                kv = stripped[2:].strip()
                if ":" in kv:
                    k, v = kv.split(":", 1)
                    current_thm[k.strip()] = v.strip().strip('"').strip("'")
            elif indent >= 8 and current_thm is not None and ":" in stripped:
                k, v = stripped.split(":", 1)
                current_thm[k.strip()] = v.strip().strip('"').strip("'")

    if current_thm is not None and current_pkg is not None:
        current_pkg["theorems"].append(current_thm)
    if current_pkg is not None:
        packages.append(current_pkg)

    return packages


def scan_lean_files(repo_root: Path) -> list[str]:
    """Scan all verified Lean files for escape hatches and proof-file instance trivializations."""
    lean_root = repo_root / "lean"
    if not lean_root.is_dir():
        return [f"Missing lean directory at {lean_root}"]

    errors: list[str] = []
    for lean_file in sorted(lean_root.rglob("*.lean")):
        rel = normalize_relpath(lean_file.relative_to(repo_root).as_posix())
        parts = set(lean_file.relative_to(lean_root).parts)
        if ".lake" in parts or "build" in parts:
            continue
        if rel.startswith("lean/open-challenges/"):
            continue
        if lean_file.name == "Axioms.lean":
            continue

        raw = lean_file.read_text(encoding="utf-8")
        cleaned = strip_lean_comments_and_strings(raw)

        for match in FORBIDDEN_TOKEN_RE.finditer(cleaned):
            line_no = cleaned[: match.start()].count("\n") + 1
            errors.append(f"{rel}:{line_no}: forbidden Lean token '{match.group(1)}'")

        if lean_file.name.endswith("Proofs.lean"):
            for match in PROOF_INSTANCE_DECL_RE.finditer(cleaned):
                line_no = cleaned[: match.start()].count("\n") + 1
                errors.append(f"{rel}:{line_no}: forbidden 'instance' declaration inside *Proofs.lean")
            for match in PROOF_INSTANCE_ATTR_RE.finditer(cleaned):
                line_no = cleaned[: match.start()].count("\n") + 1
                errors.append(f"{rel}:{line_no}: forbidden '@[instance]' attribute inside *Proofs.lean")

    return errors


def check_formalization_parity(repo_root: Path) -> list[str]:
    """Verify lean/formalization.yaml theorems match AxiomCheck.lean #print axioms + type pinning."""
    manifest_path = repo_root / "lean" / "formalization.yaml"
    if not manifest_path.is_file():
        return [f"Missing formalization manifest: {manifest_path}"]

    packages = parse_formalization_yaml(manifest_path.read_text(encoding="utf-8"))
    if not packages:
        return ["Parsed zero packages from lean/formalization.yaml"]

    errors: list[str] = []
    for pkg in packages:
        pkg_name = pkg.get("name", "<unknown>")
        pkg_path = pkg.get("path", "")
        if not pkg_path:
            errors.append(f"Package '{pkg_name}' is missing 'path' in lean/formalization.yaml")
            continue

        axiom_check = repo_root / pkg_path / "AxiomCheck.lean"
        if not axiom_check.is_file():
            errors.append(f"Missing AxiomCheck.lean for package '{pkg_name}': {axiom_check}")
            continue

        cleaned = strip_lean_comments_and_strings(axiom_check.read_text(encoding="utf-8"))
        rel_axiom_check = normalize_relpath(axiom_check.relative_to(repo_root).as_posix())

        for thm in pkg.get("theorems", []):
            sym = thm.get("symbol", "").strip()
            stmt = thm.get("statement_def", "").strip()
            if not sym:
                errors.append(f"Package '{pkg_name}' contains theorem entry without 'symbol'")
                continue

            print_pat = re.compile(rf"#print\s+axioms\s+{re.escape(sym)}(?=\s|$)")
            if not print_pat.search(cleaned):
                errors.append(f"{rel_axiom_check}: missing '#print axioms {sym}' required by lean/formalization.yaml")

            if stmt:
                pin_pat = re.compile(
                    rf"\bexample\s*:\s*{re.escape(stmt)}\s*:=\s*{re.escape(sym)}(?=\s|$)"
                )
                if not pin_pat.search(cleaned):
                    errors.append(
                        f"{rel_axiom_check}: missing statement-type pin 'example : {stmt} := {sym}'"
                    )

    return errors


def check_spec_import_closure(repo_root: Path) -> list[str]:
    """Ensure no G1-locked *Spec.lean file imports an unlocked local Lean module."""
    lean_root = repo_root / "lean"
    if not lean_root.is_dir():
        return [f"Missing lean directory at {lean_root}"]

    module_map: dict[str, set[str]] = {}
    spec_files: list[Path] = []
    for lean_file in sorted(lean_root.rglob("*.lean")):
        rel_parts = lean_file.relative_to(lean_root).parts
        if ".lake" in rel_parts or "build" in rel_parts:
            continue
        if not rel_parts or rel_parts[0] == "open-challenges":
            continue
        if len(rel_parts) < 2:
            continue

        pkg_dir = lean_root / rel_parts[0]
        mod_parts = lean_file.relative_to(pkg_dir).with_suffix("").parts
        mod_name = ".".join(mod_parts)
        rel_path = normalize_relpath(lean_file.relative_to(repo_root).as_posix())
        module_map.setdefault(mod_name, set()).add(rel_path)

        if lean_file.name.endswith("Spec.lean"):
            spec_files.append(lean_file)

    errors: list[str] = []
    for spec_file in spec_files:
        rel_spec = normalize_relpath(spec_file.relative_to(repo_root).as_posix())
        cleaned = strip_lean_comments_and_strings(spec_file.read_text(encoding="utf-8"))
        for match in LEAN_IMPORT_RE.finditer(cleaned):
            mod = match.group(1)
            line_no = cleaned[: match.start()].count("\n") + 1
            for target_rel in sorted(module_map.get(mod, set())):
                if not is_locked_path(target_rel):
                    errors.append(
                        f"{rel_spec}:{line_no}: locked spec imports unlocked local module '{mod}' ({target_rel})"
                    )

    return errors


def check_anti_cheat(repo_root: Path) -> tuple[bool, list[str]]:
    """Run all Vero-style anti-cheating and Spec-Lock parity checks."""
    errors = scan_lean_files(repo_root)
    errors.extend(check_spec_import_closure(repo_root))
    errors.extend(check_formalization_parity(repo_root))
    if errors:
        return False, errors
    return True, ["Anti-cheat scan, spec import-closure check, and lean/formalization.yaml <-> AxiomCheck.lean parity check passed."]


def prepare_clean_overlay(repo_root: Path, base_ref: str, out_dir: Path) -> tuple[bool, list[str]]:
    """Build a Vero-style clean grading tree: base locked files from `base_ref` + non-locked candidate files."""
    if out_dir.exists() and any(out_dir.iterdir()):
        return False, [f"Output directory already exists and is non-empty: {out_dir}"]
    out_dir.mkdir(parents=True, exist_ok=True)

    arch = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(repo_root), "archive", "--format=tar", base_ref],
        capture_output=True,
        check=False,
    )
    if arch.returncode != 0:
        err = arch.stderr.decode("utf-8", errors="replace").strip()
        return False, [f"git archive failed for '{base_ref}': {err}"]

    with tarfile.open(fileobj=io.BytesIO(arch.stdout), mode="r:") as tf:
        tf.extractall(out_dir, filter="data")

    ls_proc = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(repo_root), "ls-files", "-co", "--exclude-standard", "-z"],
        capture_output=True,
        check=False,
    )
    if ls_proc.returncode != 0:
        err = ls_proc.stderr.decode("utf-8", errors="replace").strip()
        return False, [f"git ls-files failed: {err}"]

    candidate_files = [
        normalize_relpath(p.decode("utf-8", errors="surrogateescape"))
        for p in ls_proc.stdout.split(b"\0")
        if p
    ]

    copied = 0
    skipped_locked = 0
    present_candidates: set[str] = set()
    for rel in candidate_files:
        src = repo_root / rel
        if is_locked_path(rel):
            skipped_locked += 1
            if src.is_file():
                present_candidates.add(rel)
            continue
        if not src.is_file():
            continue
        present_candidates.add(rel)
        dst = out_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        copied += 1

    # Remove unlocked base files deleted in the candidate tree and verify every locked base file matches base_ref.
    base_tree = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(repo_root), "ls-tree", "-r", "--name-only", "-z", base_ref],
        capture_output=True,
        check=False,
    )
    if base_tree.returncode != 0:
        err = base_tree.stderr.decode("utf-8", errors="replace").strip()
        return False, [f"git ls-tree failed: {err}"]

    removed_deleted = 0
    verified_locked = 0
    for raw_path in base_tree.stdout.split(b"\0"):
        if not raw_path:
            continue
        rel = normalize_relpath(raw_path.decode("utf-8", errors="surrogateescape"))
        if not is_locked_path(rel):
            if rel not in present_candidates:
                stale = out_dir / rel
                if stale.is_file() or stale.is_symlink():
                    stale.unlink()
                    removed_deleted += 1
                    parent = stale.parent
                    while parent != out_dir and parent.is_dir():
                        try:
                            parent.rmdir()
                        except OSError:
                            break
                        parent = parent.parent
            continue
        expected = subprocess.run(
            ["git", "-c", "core.hooksPath=/dev/null", "-C", str(repo_root), "show", f"{base_ref}:{rel}"],
            capture_output=True,
            check=False,
        )
        if expected.returncode != 0:
            return False, [f"git show failed for locked path '{rel}'"]
        out_file = out_dir / rel
        if not out_file.is_file() or out_file.read_bytes() != expected.stdout:
            return False, [f"Overlay integrity error: locked file '{rel}' does not match '{base_ref}'"]
        verified_locked += 1

    return True, [
        f"Prepared clean overlay at {out_dir} from '{base_ref}': "
        f"copied {copied} non-locked files, removed {removed_deleted} deleted unlocked files, "
        f"skipped {skipped_locked} locked candidate paths, verified {verified_locked} locked base files byte-identical."
    ]


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Vero-style Spec-Lock integrity, Lean anti-cheating, and clean-overlay tool."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory (defaults to parent of scripts/)",
    )

    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check-g1", action="store_true", help="Enforce Gate G1 Spec-Lock against git diff")
    group.add_argument("--check-anti-cheat", action="store_true", help="Scan Lean files and AxiomCheck parity")
    group.add_argument(
        "--prepare-clean-overlay",
        action="store_true",
        help="Export base ref and overlay only non-locked files into --out-dir",
    )

    parser.add_argument("--base-sha", default="", help="Base commit SHA for --check-g1")
    parser.add_argument("--head-sha", default="", help="Head commit SHA for --check-g1")
    parser.add_argument("--labels", default="", help="Comma-separated PR labels for --check-g1")
    parser.add_argument(
        "--event-action",
        default="",
        help="pull_request(_target) event action for --check-g1; head-changing actions void the override label",
    )
    parser.add_argument("--base-ref", default="origin/main", help="Base git ref for --prepare-clean-overlay")
    parser.add_argument("--out-dir", type=Path, default=None, help="Target directory for --prepare-clean-overlay")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()

    if args.check_g1:
        if not args.base_sha or not args.head_sha:
            parser.error("--check-g1 requires --base-sha and --head-sha")
        ok, msgs = check_g1(repo_root, args.base_sha, args.head_sha, args.labels, args.event_action)
        if not ok:
            print("::error::Gate G1 Spec-Lock violation! Locked files modified without 'spec-lock-approved' label:", file=sys.stderr)
            for m in msgs:
                print(f"  - {m}", file=sys.stderr)
            return 1
        for m in msgs:
            print(m)
        return 0

    if args.check_anti_cheat:
        ok, msgs = check_anti_cheat(repo_root)
        if not ok:
            for m in msgs:
                print(f"::error::{m}", file=sys.stderr)
            return 1
        for m in msgs:
            print(m)
        return 0

    if args.prepare_clean_overlay:
        if args.out_dir is None:
            parser.error("--prepare-clean-overlay requires --out-dir")
        ok, msgs = prepare_clean_overlay(repo_root, args.base_ref, args.out_dir.resolve())
        stream = sys.stdout if ok else sys.stderr
        for m in msgs:
            print(m, file=stream)
        return 0 if ok else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
