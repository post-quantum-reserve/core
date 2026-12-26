#!/usr/bin/env python3
"""Plant one fault at a time in a locked Lean spec and check that something fails.

A locked statement can be true and proved while a clause of the rule it describes matters to no
proof and no test vector. The refutation check in Axioms.lean cannot see that (L-261216-qzii). So
each list in lean/faults/ holds small edits that change a rule. For each edit this script rebuilds
the spec's proofs, compares the exported vectors, and reports the edits that nothing notices.

    python3 scripts/spec_faults.py --check            # every edit still fits its spec (no Lean)
    python3 scripts/spec_faults.py ChainSpec          # plant every fault of one list
    python3 scripts/spec_faults.py SpendSpec -k burn  # only faults whose name contains "burn"

A fault "same_rule" gives the reason why the edited spec accepts exactly the same things. It may
survive, but it may not change a vector. Every other survivor is a gap: add a statement, a refuted
example or a vector row.

"Caught" means that an exported vector changed. "Only proofs broke" can also mean that a proof script
no longer fits the edited text, although every statement is still true: find the false statement by
hand. A run that timed out or was killed says nothing and counts as a gap.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LISTS = ROOT / "lean/faults"
TIMEOUT = 900


def load(path: Path) -> dict:
    """One list. Raises ValueError if it is malformed or an edit no longer fits the spec."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if set(data) != {"spec", "proofs", "vectors", "faults"}:
        raise ValueError(f"{path.name}: expected the keys spec, proofs, vectors and faults")
    if Path(data["spec"]).stem != path.stem:
        raise ValueError(f"{path.name}: named after another spec than {data['spec']}")
    text = (ROOT / data["spec"]).read_text(encoding="utf-8")
    names, results = set(), {text}
    for fault in data["faults"]:
        name = fault.get("name", "")
        if not name or name in names or not set(fault) <= {"name", "edits", "same_rule"}:
            raise ValueError(f"{path.name}: {name!r}: missing or repeated name, or an unknown key")
        names.add(name)
        if "same_rule" in fault and not fault["same_rule"].strip():
            raise ValueError(f"{path.name}: {name}: same_rule needs a reason")
        planted = plant(text, fault, path.name)
        if planted in results:
            raise ValueError(f"{path.name}: {name}: changes nothing, or repeats another fault")
        results.add(planted)
    return data


def plant(text: str, fault: dict, where: str) -> str:
    for old, new in fault["edits"]:
        if text.count(old) != 1:
            raise ValueError(f"{where}: {fault['name']}: occurs {text.count(old)} times: {old!r}")
        text = text.replace(old, new)
    return text


class Unclear(Exception):
    """Lake, Lean or an exporter died, so the failure says nothing about the planted fault."""


def lake(package: Path, *args: str) -> tuple[bool, str]:
    """(ok, output). A build may fail only with an error at a line of a Lean file."""
    command = f"lake {' '.join(args)}"
    # Its own process group: a timeout must also stop the Lean processes that lake started, or they
    # would go on writing in a folder that holds the next fault.
    with subprocess.Popen(["lake", *args], cwd=package, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, start_new_session=True) as process:
        try:
            out, err = process.communicate(timeout=TIMEOUT)
        except BaseException as error:
            os.killpg(process.pid, signal.SIGKILL)
            if isinstance(error, subprocess.TimeoutExpired):
                raise Unclear(f"{command} took over {TIMEOUT} s") from None
            raise
    log = out + err
    # When an exporter is killed, `lake exe` itself exits normally with 128 + the signal.
    if process.returncode not in (0, 1):
        raise Unclear(f"{command}: exit code {process.returncode}")
    died = re.search(r"error: Lean exited with code (?!1$)\d+$", log, re.M)
    if died:
        raise Unclear(f"{command}: {died[0]}")
    if process.returncode and args[0] == "build" and not re.search(r"error: \S+\.lean:\d+:", log):
        raise Unclear(f"{command}: {(re.findall('error: (.*)', log) or ['no Lean error'])[0]}")
    return process.returncode == 0, out if args[0] == "exe" else log


def broken(package: Path, output: str) -> str:
    """The theorems that the errors in `output` point at."""
    names: list[str] = []
    for file, line in re.findall(r"error: (\S+\.lean):(\d+):", output):
        path = package / file
        if not path.is_file():
            continue
        for text in reversed(path.read_text(encoding="utf-8").splitlines()[:int(line)]):
            found = re.match(r"(?:private |protected )*(?:theorem|def|instance|example)\b\s*(\S*)", text)
            if found:
                name = found[1] or path.stem
                if name not in names:
                    names.append(name)
                break
    return ", ".join(names[:4]) or (re.findall(r"error: (.*)", output) or ["?"])[0][:120]


def changed_vectors(package: Path, data: dict) -> str:
    """The first committed vector file that the package no longer exports, or "". An exporter that
    cannot be built, because it imports a broken proof, tells nothing: the proofs decide then."""
    for exe, vectors in data["vectors"].items():
        if not lake(package, "build", exe)[0]:
            continue
        ok, output = lake(package, "exe", exe)
        if not ok or output.encode() != (ROOT / vectors).read_bytes():
            return vectors
    return ""


def require_clean(package: Path, data: dict) -> None:
    """Stop if the unchanged tree fails already: every fault would then look caught."""
    try:
        ok, output = lake(package, "build")
        if ok:
            ok, output = lake(package, "build", *data["vectors"])
        stale = ok and changed_vectors(package, data)
    except Unclear as error:
        raise SystemExit(f"the unchanged tree: {error}") from None
    if not ok:
        raise SystemExit(f"the unchanged tree does not build:\n{output[-2000:]}")
    if stale:
        raise SystemExit(f"the unchanged tree does not export {stale}: update the vectors first")


def verdict(lean: Path, data: dict, fault: dict) -> tuple[str, str]:
    """(result, detail) for one planted fault. The spec file is restored afterwards."""
    _, folder, *rest = Path(data["spec"]).parts
    package, spec = lean / folder, lean / folder / Path(*rest)
    module = ".".join(Path(*rest).with_suffix("").parts)
    original = spec.read_text(encoding="utf-8")
    try:
        spec.write_text(plant(original, fault, module), encoding="utf-8")
        ok, output = lake(package, "build", module)
        if not ok:
            return "does not compile", broken(package, output)
        stale = changed_vectors(package, data)
        if stale:
            return "caught", f"vectors: {stale}"
        for target in (*data["proofs"], module.split(".")[0]):
            ok, output = lake(package, "build", target)
            if not ok:
                return "only proofs broke", broken(package, output)
        return "survives", ""
    except Unclear as error:
        return "unclear", str(error)
    finally:
        spec.write_text(original, encoding="utf-8")


def run(data: dict, chosen: list[dict], jobs: int) -> int:
    """Plant the chosen faults in private copies of lean/. Returns the number of gaps."""
    gaps, results = 0, Counter()
    with tempfile.TemporaryDirectory(prefix="spec-faults-") as tmp:
        folders: queue.Queue[Path] = queue.Queue()
        for index in range(min(jobs, len(chosen))):
            copy = Path(tmp) / str(index) / "lean"
            shutil.copytree(ROOT / "lean", copy, symlinks=True)
            folders.put(copy)
        require_clean(folders.queue[0] / Path(data["spec"]).parts[1], data)

        def one(fault: dict) -> tuple[dict, str, str]:
            copy = folders.get()
            try:
                return fault, *verdict(copy, data, fault)
            finally:
                folders.put(copy)

        with ThreadPoolExecutor(jobs) as pool:
            for fault, result, detail in pool.map(one, chosen):
                results[result] += 1
                # A changed vector shows that a same_rule reason is wrong.
                good = ("survives", "only proofs broke") if "same_rule" in fault else ("caught",)
                gap = result not in (*good, "only proofs broke")
                gaps += gap
                note = f" (same rule: {fault['same_rule']})" if "same_rule" in fault else ""
                mark = "GAP " if gap else "ok  " if result in good else "?   "
                print(f"{mark} {fault['name']}: {result}{'. ' + detail if detail else ''}{note}", flush=True)
    print("; ".join(f"{count} {result}" for result, count in results.most_common()))
    return gaps


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("specs", nargs="*", help="lists in lean/faults, such as ChainSpec (default: all)")
    parser.add_argument("--check", action="store_true", help="only check that every edit fits its spec")
    parser.add_argument("-k", default="", help="only faults whose name contains this text")
    parser.add_argument("-j", type=int, default=4, help="faults to build at once (default: 4)")
    args = parser.parse_args()
    names = args.specs or sorted(path.stem for path in LISTS.glob("*.json"))
    gaps = 0
    for name in names:
        try:
            data = load(LISTS / f"{name}.json")
        except (OSError, ValueError) as error:
            print(f"error: {error}", file=sys.stderr)
            return 2
        chosen = [fault for fault in data["faults"] if args.k in fault["name"]]
        print(f"{name}: {len(chosen)} faults")
        if chosen and not args.check:
            gaps += run(data, chosen, args.j)
    if gaps:
        print(f"{gaps} planted faults went unnoticed, gave no clear result or are listed wrongly.", file=sys.stderr)
    return 1 if gaps else 0


if __name__ == "__main__":
    sys.exit(main())
