"""Verify Gate G2 Axioms.lean binds locked theorem types to their *Stmt defs (#266)."""

from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_BOUND_PACKAGES = frozenset({
    "monetary-invariants",
    "mersenne31",
    "domain-merkle",
})


def read_text(rel_path: str) -> str:
    return (ROOT / rel_path).read_text(encoding="utf-8")


def spec_module_for_file(pkg_path: str, spec_file: str) -> str:
    prefix = pkg_path.rstrip("/") + "/"
    if not spec_file.startswith(prefix) or not spec_file.endswith(".lean"):
        raise AssertionError(f"Unexpected spec path {spec_file} for package {pkg_path}")
    rel = spec_file[len(prefix):-len(".lean")]
    return rel.replace("/", ".")


def parse_expected_triples(pkg_block: str) -> tuple[str, list[tuple[str, str, str]]]:
    header, *entries = pkg_block.split("\n      - id: ")
    pkg_path_match = re.search(r"(?m)^    path: (\S+)$", header)
    if pkg_path_match is None:
        raise AssertionError("Missing package path in formalization.yaml")
    pkg_path = pkg_path_match.group(1)
    locked_section = header.split("    locked_spec_files:\n", 1)[1].split(
        "    editable_proof_files:", 1
    )[0]
    spec_files = re.findall(r"- (\S+Spec\.lean)", locked_section)
    stmt_to_module: dict[str, str] = {}
    for spec_file in spec_files:
        mod_name = spec_module_for_file(pkg_path, spec_file)
        src = read_text(spec_file)
        for def_name in re.findall(r"(?m)^def ([A-Za-z0-9_']+)\b", src):
            stmt_to_module[def_name] = mod_name

    triples: list[tuple[str, str, str]] = []
    for entry in entries:
        fields = dict(
            line.strip().split(": ", 1)
            for line in entry.splitlines()[1:]
            if line.startswith("        ")
        )
        if fields.get("spec_locked") == "false":
            continue
        symbol = fields["symbol"]
        stmt = fields["statement_def"]
        short_stmt = stmt.split(".")[-1]
        if short_stmt not in stmt_to_module:
            raise AssertionError(f"{stmt} not found in locked_spec_files of {pkg_path}")
        triples.append((symbol, stmt, stmt_to_module[short_stmt]))
    return pkg_path, triples


def parse_axioms_triples(axioms_src: str) -> list[tuple[str, str, str]]:
    triples = re.findall(
        r"\(`([A-Za-z0-9_.']+),\s*`([A-Za-z0-9_.']+),\s*`([A-Za-z0-9_.']+)\)",
        axioms_src,
    )
    if triples:
        return triples
    mod_match = re.search(
        r"(?m)^def lockedSpecModule\s*:\s*Name\s*:=\s*`([A-Za-z0-9_.']+)\s*$",
        axioms_src,
    )
    if mod_match is None:
        return []
    spec_mod = mod_match.group(1)
    pairs = re.findall(
        r"\(`([A-Za-z0-9_.']+),\s*`([A-Za-z0-9_.']+)\)",
        axioms_src,
    )
    return [(thm, stmt, spec_mod) for thm, stmt in pairs]


class G2StmtBindingTests(unittest.TestCase):
    def test_formalization_locked_statements_match_axioms_bindings(self) -> None:
        inventory = read_text("lean/formalization.yaml").split("\npackages:\n", 1)[1]
        checked: set[str] = set()
        for block in inventory.split("  - name: ")[1:]:
            pkg_name = block.splitlines()[0].strip()
            pkg_path, expected = parse_expected_triples(block)
            axioms_src = read_text(f"{pkg_path}/Axioms.lean")
            actual = parse_axioms_triples(axioms_src)
            if pkg_name not in REQUIRED_BOUND_PACKAGES and not actual:
                # Packages whose G1/G2 lock PR is landing separately (e.g. #280)
                # are checked automatically as soon as lockedPairs/lockedTriples lands.
                continue
            with self.subTest(package=pkg_name):
                self.assertTrue(expected, f"{pkg_name} has no locked statements")
                self.assertEqual(actual, expected)
                self.assertIn("is not the locked", axioms_src)
                self.assertIn("missing from AxiomCheck.lean", axioms_src)
                checked.add(pkg_name)
        self.assertTrue(REQUIRED_BOUND_PACKAGES.issubset(checked))

    def test_weakened_proof_theorems_fail_g2_axioms(self) -> None:
        lake = shutil.which("lake")
        if lake is None:
            self.skipTest("lake not on PATH")

        cases = (
            (
                "monetary-invariants",
                "MonetaryInvariants/MonetaryProofs.lean",
                "theorem no_double_spend : NoDoubleSpendStmt := by\n"
                "  intro st id hValid hIn\n"
                "  exact hValid.1 id hIn",
                "theorem no_double_spend : True := trivial",
                "MonetaryInvariants.no_double_spend: type True is not the locked "
                "MonetaryInvariants.NoDoubleSpendStmt",
            ),
            (
                "mersenne31",
                "Mersenne31/Mersenne31Proofs.lean",
                "theorem field_identity_inverse : FieldIdentityInverseStmt := by",
                "theorem field_identity_inverse : True := trivial\n"
                "private theorem field_identity_inverse_orig : FieldIdentityInverseStmt := by",
                "Mersenne31.field_identity_inverse: type True is not the locked "
                "Mersenne31.FieldIdentityInverseStmt",
            ),
            (
                "domain-merkle",
                "DomainMerkle/DomainMerkleProofs.lean",
                "theorem padding_stmt : PaddingStmt H :=\n"
                "  fun hlen leaves bytes i n' π h hdepth hi =>\n"
                "    padding_soundness hlen leaves bytes i n' π h hdepth hi",
                "theorem padding_stmt (_ : UInt8 → List UInt8 → Digest) : True := trivial",
                "is not the locked DomainMerkle.PaddingStmt",
            ),
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_lean = Path(tmp) / "lean"
            tmp_lean.mkdir()
            for dep in ("CoreLemmas", "monetary-invariants", "mersenne31", "domain-merkle"):
                shutil.copytree(
                    ROOT / "lean" / dep,
                    tmp_lean / dep,
                    ignore=shutil.ignore_patterns(".lake", "lake-manifest.json"),
                )

            for pkg_name, rel_proof, old_text, new_text, expected_err in cases:
                with self.subTest(package=pkg_name):
                    pkg_dir = tmp_lean / pkg_name
                    proof_file = pkg_dir / rel_proof
                    original = proof_file.read_text(encoding="utf-8")
                    self.assertIn(old_text, original)
                    proof_file.write_text(
                        original.replace(old_text, new_text, 1),
                        encoding="utf-8",
                    )
                    build = subprocess.run(
                        [lake, "build"],
                        cwd=pkg_dir,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(
                        build.returncode,
                        0,
                        f"{pkg_name} lake build failed:\n{build.stderr}\n{build.stdout}",
                    )
                    audit = subprocess.run(
                        [lake, "exe", "axioms"],
                        cwd=pkg_dir,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(
                        audit.returncode,
                        0,
                        f"{pkg_name} lake exe axioms accepted weakened theorem",
                    )
                    self.assertIn(expected_err, audit.stderr)
                    self.assertIn(pkg_name, audit.stderr)


if __name__ == "__main__":
    unittest.main()
