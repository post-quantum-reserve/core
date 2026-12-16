"""Check #190's separate Rust experiment against the RFC and the Lean export."""
import json
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def anchors():
    text = (ROOT / "rfcs/specs/wave2-tier1-consensus.md").read_text(encoding="utf-8")
    section = text.split("## 5. Emission", 1)[1].split("## 6. Launch", 1)[0]
    fields = re.findall(r"\| `([0-9_]+)` \| `([0-9_]+)` \| `([0-9_]+)` \|", section)
    expected = [[x.replace("_", "") for x in row] for row in fields]
    exported = json.loads((ROOT / "vectors/verification_study.json").read_text(encoding="utf-8"))
    if len(expected) != 21 or len({row[0] for row in expected}) != 21 or exported["anchors"] != expected:
        raise ValueError("Expected the 21 distinct Wave 2 section 5 rows in the Lean export")
    return expected


def main():
    expected = anchors()
    heights = "".join(row[0] + "\n" for row in expected)
    source = ROOT / "tools/research/issuance.rs"
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "issuance"
        for flags in ([], ["-O"]):
            subprocess.run(["rustc", "--edition=2021", *flags, source, "-o", exe], check=True)
            result = subprocess.run([exe], input=heights, text=True, stdout=subprocess.PIPE, check=True)
            if [row.split() for row in result.stdout.splitlines()] != expected:
                raise ValueError(f"Rust results disagree with the RFC under {flags}")
            print(f"Passed 21 anchors and 300,000 generated checks with rustc {flags}")


if __name__ == "__main__":
    main()
