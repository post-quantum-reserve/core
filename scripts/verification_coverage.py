"""Join the #190 review questions to the local Lean inventory. No proof execution."""
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
TABLE = "docs/verification-applications.md"
INVENTORY = "lean/formalization.yaml"


def read_scopes(text, audit):
    """Read the repository's one-field-per-line convention, as in test_proof_inventory."""
    scopes = {}
    _, sep, body = text.partition("\npackages:\n")
    packages = re.split(r"^  - name: ", body, flags=re.M)[1:]
    if not sep or not packages:
        raise ValueError("No Lean packages in the inventory")
    seen = set()
    for block in packages:
        header, *entries = block.split("\n      - id: ")
        package = header.splitlines()[0]
        if not re.fullmatch(r"[A-Za-z0-9_-]+", package) or not entries:
            raise ValueError(f"Expected a named package with declarations: {package}")
        if package in seen:
            raise ValueError(f"Repeated inventory package: {package}")
        seen.add(package)
        descriptions = dict(re.findall(r'^      (\w+): "(.+)"$', header.split("    scopes:\n")[1], re.M))
        names = []
        for item in entries:
            fields = dict(re.findall(r"^        (symbol|scope): (\S+)$", item, re.M))
            scope, symbol = fields["scope"], fields["symbol"]
            names.append(symbol)
            key = f"{package}.{scope}"
            record = scopes.setdefault(key, {
                "scope": descriptions[scope],
                "audit_list": f"lean/{package}/AxiomCheck.lean",
                "symbols": [],
            })
            record["symbols"].append(symbol)
        listed = re.findall(r"^#print axioms (\S+)$", audit(package), re.M)
        if len(set(names)) != len(names) or sorted(names) != sorted(listed):
            raise ValueError(f"{package} inventory and audit declarations differ")
    return scopes


def questions(markdown, scopes):
    rows = []
    for line in markdown.splitlines():
        if not re.match(r"^\| \d", line):
            continue
        number, title, exercise, links, keys = (v.strip() for v in line.strip("|").split("|"))
        refs = re.findall(r"\[#(\d+)\]\(https://github.com/post-quantum-reserve/core/(?:issues|pull)/\1\)", links)
        if not title or not exercise or not refs or len(refs) != len(links.split()):
            raise ValueError(f"Incomplete application or work reference: {number}")
        related = [] if keys == "-" else keys.split()
        if not keys or any(not re.fullmatch(r"[\w-]+\.\w+", k) for k in related):
            raise ValueError(f"Invalid scope reference: {number}")
        rows.append({
            "id": number, "application": title, "exercise": exercise,
            "work": [int(ref) for ref in refs],
            "listed_scopes": [k for k in related if k in scopes],
            "absent_scopes": [k for k in related if k not in scopes],
        })
    if [r["id"] for r in rows] != [f"{n:02}" for n in range(1, 21)]:
        raise ValueError("Expected questions 01–20 in order, each exactly once")
    return rows


def report(root=ROOT):
    inventory = (root / INVENTORY).read_bytes()
    table = (root / TABLE).read_bytes()

    def audit(package):
        return (root / "lean" / package / "AxiomCheck.lean").read_text(encoding="utf-8")

    scopes = read_scopes(inventory.decode(), audit)
    rows = questions(table.decode(), scopes)
    mapped = {k for row in rows for k in row["listed_scopes"]}
    return {
        "purpose": "Index of related models only. No proof replay or product verification.",
        "proofs_executed": False,
        "sources_sha256": {TABLE: hashlib.sha256(table).hexdigest(),
                           INVENTORY: hashlib.sha256(inventory).hexdigest()},
        "applications": rows,
        "inventory_scopes": scopes,
        "unmapped_scopes": sorted(scopes.keys() - mapped),
    }


if __name__ == "__main__":
    print(json.dumps(report(), ensure_ascii=False, indent=2))
