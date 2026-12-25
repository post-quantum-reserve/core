"""docs/valid-block-coverage.md: every wave 2 block rule has a Lean definition (#528)."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs/valid-block-coverage.md"
WAVE2 = ROOT / "rfcs/specs/wave2-tier1-consensus.md"
RULES = "lean/consensus-rules/ConsensusRules/"
SPECS = {
    "AsertSpec": RULES + "AsertSpec.lean",
    "ChainSpec": RULES + "ChainSpec.lean",
    "CodecSpec": "lean/wire-codec/WireCodec/CodecSpec.lean",
    "EmissionSpec": "lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean",
    "SpendSpec": RULES + "SpendSpec.lean",
    "ValidBlockSpec": RULES + "ValidBlockSpec.lean",
    "WeightSpec": RULES + "WeightSpec.lean",
}


def table(text: str, heading: str) -> list[list[str]]:
    """The body rows of the one table under `## heading`."""
    section = text.split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]
    lines = [line for line in section.splitlines() if line.startswith("|")]
    return [[cell.strip() for cell in line.strip("|").split("|")] for line in lines[2:]]


def wave2_sections(text: str) -> set[str]:
    """`1`, and every numbered heading in sections 2 to 5 that has text of its own."""
    found = re.findall(r"^#{2,4} ([1-5](?:\.\d+)*)\.? ", text, re.M)
    return {n for n in found if n not in {"2", "3", "4"}}


def problems(doc: str, wave2: str, specs: dict[str, str]) -> list[str]:
    out = []
    rules, others = table(doc, "Rules"), table(doc, "Parts that are not block rules")
    for row in rules:
        if len(row) != 4 or not all(row):
            out.append(f"empty or missing cell: {row}")
            continue
        names = re.findall(r"`([^`]+)`", row[2])
        files = [f.strip() for f in row[3].split(",")]
        if not names:
            out.append(f"no definition: {row}")
        unknown = [f for f in files if f not in specs]
        if unknown:
            out.append(f"unknown file {unknown}: {row}")
            continue
        for name in names:
            pattern = rf"^(?:def|abbrev|structure|inductive) {re.escape(name)}(?![\w.])"
            if not any(re.search(pattern, specs[f], re.M) for f in files):
                out.append(f"{name} is not defined in {files}")
    out += [f"empty or missing cell: {row}" for row in others if len(row) != 3 or not all(row)]
    covered = {row[0] for row in rules + others}
    out += [f"wave 2 section {n} has no row" for n in sorted(wave2_sections(wave2) - covered)]
    out += [f"section {n} is not in wave 2" for n in sorted(covered - wave2_sections(wave2))]
    return out


class ValidBlockCoverageTests(unittest.TestCase):
    def setUp(self):
        self.doc = DOC.read_text(encoding="utf-8")
        self.wave2 = WAVE2.read_text(encoding="utf-8")
        self.specs = {k: (ROOT / v).read_text(encoding="utf-8") for k, v in SPECS.items()}

    def test_every_rule_has_a_definition(self):
        self.assertEqual(problems(self.doc, self.wave2, self.specs), [])

    def test_sections_are_found(self):
        self.assertEqual(
            wave2_sections("## 1. A\n## 3. B\n### 3.1 C\n#### 3.1.2 D\n## 5. E\n## 6. F\n### 6.1 G\n"),
            {"1", "3.1", "3.1.2", "5"},
        )

    def test_a_gap_is_reported(self):
        def edited(old, new):
            self.assertEqual(self.doc.count(old), 1, old)
            return problems(self.doc.replace(old, new), self.wave2, self.specs)

        self.assertIn("empty or missing cell", edited("| `powValid` | ChainSpec |", "| | ChainSpec |")[0])
        self.assertIn("no definition", edited("| `powValid` |", "| the target |")[0])
        self.assertIn("powVali is not defined", edited("| `powValid` |", "| `powVali` |")[0])
        self.assertIn("powValid is not defined",
                      edited("| `powValid` | ChainSpec |", "| `powValid` | AsertSpec |")[0])
        self.assertEqual(problems(self.doc, self.wave2 + "\n### 2.9 New rule\n", self.specs),
                         ["wave 2 section 2.9 has no row"])


if __name__ == "__main__":
    unittest.main()
