#!/usr/bin/env python3
"""Says what backs a claim about this project, using only files in this repository.

Reads files and nothing else: no network, no other programs, no keys. Python standard library only.
See README.md for how answers are built and SKILL.md for how an agent should use them.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shlex
import sys
import unicodedata

ROOT = Path(__file__).resolve().parents[2]
INDEX = Path(__file__).resolve().with_name("claims.json")
INVENTORY = "lean/formalization.yaml"
REGISTRY = "lean/consensus-registry.yaml"
REGISTER = "ARCHITECTURE.md"

MODEL = "proved for a Lean model"
TRANSLATION = "proved for a Lean translation of the Rust functions named below"
SAMPLES = "tested in Rust on chosen inputs"
MEASURED = "measured"
ESTIMATE = "estimate"
STATED = "stated only: a rule or promise in a document, with no proof or test listed here"

RAN_NOTHING = "This tool read files. It ran no proof and no test."
UNKNOWN = ("Not known. This tool has no entry under that name. That does not make the statement "
           "true or false. Known names:")


class SourceError(Exception):
    """A source file no longer says what the index expects, so there is no answer."""


# --- Reading the sources ---------------------------------------------------------------------


class Sources:
    """The files of one checkout, each read once."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._texts: dict[str, str] = {}

    def text(self, path: str) -> str:
        if path not in self._texts:
            try:
                self._texts[path] = (self.root / path).read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise SourceError(f"cannot read {path}: {type(exc).__name__}") from exc
        return self._texts[path]

    def quote(self, path: str, text: str) -> dict:
        """`text`, if the file holds it exactly once."""
        found = self.text(path).count(text)
        if found != 1:
            raise SourceError(f"{path} holds this text {found} times, not once: {text!r}")
        return {"file": path, "line": self.line(path, self.text(path).index(text)), "text": text}

    def line(self, path: str, offset: int) -> int:
        return self.text(path).count("\n", 0, offset) + 1


def scalar(value: str) -> str:
    return json.loads(value) if value.startswith('"') else value


def read_inventory(src: Sources) -> list[dict]:
    """The packages of formalization.yaml.

    It reads the few YAML forms that the file uses and refuses every other line, so that a new form
    cannot be skipped without notice.
    """
    text = src.text(INVENTORY)
    if text.count("\npackages:\n") != 1:
        raise SourceError(f"{INVENTORY}: expected one 'packages:' section")
    head, body = text.split("\npackages:\n")
    packages: list[dict] = []
    package: dict = {}
    section, theorem = "", {}
    for number, line in enumerate(body.split("\n"), start=head.count("\n") + 3):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if m := re.fullmatch(r"  - name: (\S+)", line):
            package = {"name": m[1], "scopes": {}, "theorems": []}
            packages.append(package)
            section = ""
        elif package and (m := re.fullmatch(r"    (\w+):(?: (.+))?", line)):
            section = m[1]
            if m[2] is not None:
                package[section] = scalar(m[2])
                section = ""
            elif section not in ("scopes", "theorems"):
                package[section] = []
        elif section == "scopes" and (m := re.fullmatch(r"      (\w+): (.+)", line)):
            package["scopes"][m[1]] = scalar(m[2])
        elif section == "theorems" and (m := re.fullmatch(r"      - id: (\w+)", line)):
            theorem = {"id": m[1]}
            package["theorems"].append(theorem)
        elif section == "theorems" and package["theorems"] and (
                m := re.fullmatch(r"        (\w+): (.+)", line)):
            theorem[m[1]] = scalar(m[2])
        elif section and section not in ("scopes", "theorems") and (
                m := re.fullmatch(r"      - (\S+)", line)):
            package[section].append(m[1])
        else:
            raise SourceError(f"{INVENTORY}:{number}: cannot read this line")
    return packages


def admitted_specs(src: Sources) -> list[str]:
    """The specifications that consensus code may use (ARCHITECTURE.md section 8)."""
    text = "".join(f"{line}\n" for line in src.text(REGISTRY).split("\n") if not line.lstrip().startswith("#"))
    m = re.search(r"(?m)^consensus_spec_files:(?: (\[\]))?\n((?: *- \S+\n)*)(?=\w+:|\n*\Z)", text)
    if m is None or bool(m[1]) == bool(m[2]):
        raise SourceError(f"{REGISTRY}: cannot read consensus_spec_files")
    return re.findall(r"- (\S+)", m[2])


def register_row(src: Sources, claim: str) -> dict:
    """The row of the evidence register in ARCHITECTURE.md whose claim starts with `claim`."""
    text = src.text(REGISTER)
    start = text.find("\n### Current evidence\n")
    end = text.find("\n### ", start + 1)
    if start < 0 or end < 0:
        raise SourceError(f"{REGISTER}: no 'Current evidence' section")
    rows = [m for m in re.finditer(r"(?m)^\| (.+?) \| (.+) \|$", text[start:end]) if m[1].startswith(claim)]
    if len(rows) != 1:
        raise SourceError(f"{REGISTER}: {len(rows)} evidence rows start with {claim!r}, not one")
    return {"file": REGISTER, "line": src.line(REGISTER, start + rows[0].start()),
            "claim": rows[0][1], "text": rows[0][2]}


# --- Lean statements -------------------------------------------------------------------------


def without_comments(text: str) -> str:
    """The same text with every comment blanked out, so that line numbers and columns stay."""
    out, depth = [], 0
    for token in re.split(r"(/-|-/|--[^\n]*)", text):
        if token.startswith("--") and not depth:
            token = " " * len(token)
        elif token.startswith("--") and "-/" in token:  # `--/` ends a block comment too
            raise SourceError("cannot read a comment that ends in --/")
        depth += (token == "/-") - (token == "-/")
        out.append(re.sub(r"[^\n]", " ", token) if depth or token == "-/" else token)
    return "".join(out)


def declaration(src: Sources, path: str, full_name: str) -> dict | None:
    """A `def`, `structure` or `theorem` with its doc comment, or None if this file does not declare it."""
    namespace, _, name = full_name.rpartition(".")
    lines = src.text(path).split("\n")
    opened: list[str] = []
    found = []
    for i, line in enumerate(without_comments(src.text(path)).split("\n")):
        if m := re.match(r"namespace (\S+)", line):
            opened.append(m[1])
        elif (m := re.match(r"end (\S+)", line)) and opened and opened[-1] == m[1]:
            opened.pop()
        elif re.match(rf"(?:def|structure|theorem) {re.escape(name)}(?![\w.'])", line) and ".".join(opened) == namespace:
            found.append(i)
    if not found:
        return None
    if len(found) > 1:
        raise SourceError(f"{path} declares {full_name} {len(found)} times, not once")
    i = found[0]
    end = next((j for j in range(i + 1, len(lines)) if lines[j] and not lines[j][0].isspace()), len(lines))
    code = "\n".join(lines[i:end]).rstrip()
    if code.startswith("theorem "):
        code = without_proof(code)
    doc = ""
    if i and lines[i - 1].endswith("-/"):
        start = next(j for j in range(i - 1, -1, -1) if "/-" in lines[j])
        if lines[start].startswith("/--"):
            doc = " ".join("\n".join(lines[start:i])[3:-2].split())
    return {"file": path, "line": i + 1, "doc": doc, "lean": code}


def without_proof(code: str) -> str:
    """A theorem up to the `:=` that starts its proof, which is not one that belongs to a `let`."""
    depth = 0
    for k, char in enumerate(code):
        depth += (char in "([{⟨") - (char in ")]}⟩")
        if depth == 0 and code.startswith(":=", k) and not re.search(r"\blet [^:;\n]*(?::[^=;\n]*)?$", code[:k]):
            return code[:k].rstrip()
    raise SourceError(f"cannot find where this proof starts: {code.splitlines()[0]}")


def statement(src: Sources, package: dict, theorem: dict) -> dict:
    """What a listed theorem says, as written in its Lean file."""
    if theorem.get("spec_locked") == "false":
        paths, name = [theorem["source"]], theorem["symbol"]
    else:
        paths, name = package["locked_spec_files"], theorem["statement_def"]
    found = [d for path in paths if (d := declaration(src, path, name))]
    if len(found) != 1:
        raise SourceError(f"{name} is declared {len(found)} times in {', '.join(paths)}, not once")
    result = found[0]
    # `def XStmt : Prop := XFor f` says nothing by itself, so show `XFor` too.
    if m := re.search(r":= (\w+For)\b", " ".join(result["lean"].split())):
        general = declaration(src, result["file"], f"{name.rpartition('.')[0]}.{m[1]}")
        if general is None:
            raise SourceError(f"{result['file']}: {m[1]} is not declared there")
        result = {"file": result["file"], "line": general["line"],
                  "doc": " ".join(filter(None, (general["doc"], result["doc"]))),
                  "lean": f"{general['lean']}\n\n{result['lean']}"}
    return {"id": theorem["id"], "theorem": theorem["symbol"],
            "locked": theorem.get("spec_locked") != "false", **result}


# --- Answers ---------------------------------------------------------------------------------


def rust_test(name: str) -> str:
    """The file of a test program named `crate/program`."""
    crate, program = name.split("/")
    return f"crates/{crate}/tests/{program}.rs"


def normal(name: str) -> str:
    """Case and the punctuation of plain text do not matter. Every word and every other sign does."""
    text = unicodedata.normalize("NFKC", name).lower().replace("_", " ")
    text = re.sub(r"(?<=\w)-(?=\w)", " ", text)
    return " ".join(re.findall(r"\w+|[^\w\s.,:;?'\"()]", text))


class Checker:
    def __init__(self, root: Path = ROOT, index: Path = INDEX) -> None:
        self.src = Sources(root)
        self.topics: list[dict] = json.loads(index.read_text(encoding="utf-8"))
        self.packages = read_inventory(self.src)
        self.theorems = {t["id"]: (p, t) for p in self.packages for t in p["theorems"]}
        self.names: dict[str, dict] = {}
        self.theorem_names: dict[str, dict] = {}
        for topic in self.topics:
            for name in (topic["id"], *topic["aliases"]):
                self._add(name, topic)
        for key, (_, theorem) in self.theorems.items():
            single = {"id": key, "theorems": [key]}
            # Only as written: "aegis protections hold" is a sentence that nobody checked as a claim.
            for name in (key, theorem["symbol"]):
                if self.theorem_names.setdefault(name, single) is not single:
                    raise SourceError(f"two theorems are called {name!r}")

    def _add(self, name: str, topic: dict) -> None:
        if self.names.setdefault(normal(name), topic)["id"] != topic["id"]:
            raise SourceError(f"two claims are called {name!r}")

    def known(self) -> list[str]:
        return [topic["id"] for topic in self.topics]

    def check(self, claim: str) -> dict:
        # A topic keeps its name. The theorem still answers to its full Lean name.
        topic = self.names.get(normal(claim)) or self.theorem_names.get(claim.strip())
        if topic is None:
            return {"known": False, "message": UNKNOWN, "names": self.known()}
        src = self.src
        picked = [self.theorems[key] if key in self.theorems else self._missing(key)
                  for key in topic.get("theorems", [])]
        rules = [src.quote(**q) for q in topic.get("rule", [])]
        proofs = [src.quote(**q) for q in topic.get("code_proof", [])]
        row = register_row(src, topic["evidence_row"]) if "evidence_row" in topic else None
        tests = topic.get("tests", [])
        for test in tests:
            src.text(rust_test(test))  # Refuses the answer if the test is gone.
        if row and re.search(r"(?i)\b(?:not|no|never|un\w+)\W+(?:\w+\W+){0,2}\[(?:proved|tested|measured)\b", row["text"]):
            raise SourceError(f"{REGISTER}:{row['line']}: cannot tell whether this tag is denied")

        tags = set(re.findall(r"\[(proved|tested|measured|estimate)\b", row["text"])) if row else set()
        unproved = [t["id"] for _, t in picked if t.get("status") != "verified"]
        levels = []
        if picked and not unproved:
            levels.append(MODEL)
        if proofs:
            levels.append(TRANSLATION)
        if tests or "tested" in tags:
            levels.append(SAMPLES)
        if "measured" in tags:
            levels.append(MEASURED)
        if "estimate" in tags:
            levels.append(ESTIMATE)

        limits = [topic["caution"]] if "caution" in topic else []
        limits += [f"{key} is listed, but not as proved." for key in unproved]
        for package, theorem in picked:
            scope = package["scopes"][theorem["scope"]]
            if scope not in limits:
                limits.append(scope)
        limits += [f"{src.quote(**q)['text']} ({q['path']})" for q in topic.get("limits", [])]
        statements = [statement(src, package, theorem) for package, theorem in picked]
        specs = sorted({s["file"] for s in statements if s["locked"] and not s["file"].startswith("lean/aegis-")})
        if waiting := [s for s in specs if s not in admitted_specs(src)]:
            names = ", ".join(Path(s).name for s in waiting)
            limits.append(f"Not admitted to consensus code yet: {names} (not in {REGISTRY}).")

        commands = self._commands(topic, picked)
        return {"known": True, "claim": topic["id"], "evidence": levels or [STATED], "limits": limits,
                "rule": rules, "code_proof": proofs, "statements": statements, "register": row,
                "check": commands, "read": [] if commands else self._reading(rules, bool(row)), "note": RAN_NOTHING}

    def _missing(self, key: str) -> tuple[dict, dict]:
        raise SourceError(f"{INVENTORY} lists no theorem {key!r}")

    @staticmethod
    def _commands(topic: dict, picked: list) -> list[str]:
        commands = [f"(cd {path} && lake build && lake exe axioms)"
                    for path in dict.fromkeys(package["path"] for package, _ in picked)]
        commands += topic.get("run", [])
        for test in topic.get("tests", []):
            crate, name = test.split("/")
            commands.append(f"cargo test --locked -p {crate} --test {name}")
        return commands

    @staticmethod
    def _reading(rules: list[dict], row: bool) -> list[str]:
        """Commands that show the source text. They check nothing."""
        register = [f"sed -n '/^### Current evidence/,/^### Minimum/p' {REGISTER}"] if row else []
        return register + [f"grep -nF {shlex.quote(q['text'])} {q['file']}" for q in rules]


def render(answer: dict) -> str:
    """The answer as short plain text, for the command line and the MCP server."""
    if not answer["known"]:
        return f"{answer['message']} {', '.join(answer['names'])}"
    out = [f"Claim: {answer['claim']}", f"Evidence: {'; '.join(answer['evidence'])}"]
    for q in answer["rule"]:
        out.append(f"Rule ({q['file']}:{q['line']}): {q['text']}")
    out += [f"Not proved, or limited: {text}" for text in answer["limits"]]
    for q in answer["code_proof"]:
        out.append(f"Proof about the code ({q['file']}:{q['line']}): {q['text']}")
    for k, s in enumerate(answer["statements"]):
        lock = "" if s["locked"] else ", statement not locked"
        place = f"{s['theorem']} ({s['file']}:{s['line']}{lock})"
        if k == 0:
            out += [f"Lean statement of {place}: {s['doc']}".rstrip(": "), s["lean"]]
        else:
            out.append(f"Also {s['id']}, {place}: {s['doc']}".rstrip(": "))
    if row := answer["register"]:
        out.append(f"Evidence register ({row['file']}:{row['line']}): {row['claim']}: {row['text']}")
    out.append("Check it without this tool, from the top folder of a copy you trust:" if answer["check"] else
               "Nothing here to run. These commands only show the source text:")
    out += [f"  {command}" for command in answer["check"] or answer["read"]]
    out.append(answer["note"])
    return "\n".join(out)


def listing(checker: Checker) -> str:
    return (f"Names: {', '.join(checker.known())}\n"
            f"Each of the {len(checker.theorems)} theorem ids in {INVENTORY} works too, written exactly as there.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Say what backs a claim about this project.")
    parser.add_argument("claim", nargs="*", help="a name such as supply-cap; leave out to list the names")
    parser.add_argument("--json", action="store_true", help="print the answer as JSON")
    parser.add_argument("--root", type=Path, default=ROOT, help="read another checkout")
    args = parser.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")
    try:
        checker = Checker(args.root)
        if not args.claim:
            print(json.dumps({"names": checker.known(), "theorems": list(checker.theorems)}) if args.json
                  else listing(checker))
            return 0
        answer = checker.check(" ".join(args.claim))
    except SourceError as exc:
        print(f"No answer: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(answer, ensure_ascii=False, indent=2) if args.json else render(answer))
    return 0 if answer["known"] else 3


if __name__ == "__main__":
    sys.exit(main())
