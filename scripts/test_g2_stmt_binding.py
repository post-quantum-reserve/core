"""Verify Gate G2 Axioms.lean binds locked theorem types to their *Stmt defs (#266)."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import check_review_passes

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_BOUND_PACKAGES = frozenset({
    "monetary-invariants",
    "mersenne31",
    "domain-merkle",
    "aegis-checker",
    "consensus-rules",
})

# Packages with locked statements whose binding lands in another PR. The entry
# expires on its own: the parity test fails once the package has bindings
# (move it to REQUIRED_BOUND_PACKAGES then) or no longer has locked statements.
# Any other package that has locked statements but no bindings fails the parity
# test.
PENDING_BOUND_PACKAGES: frozenset[str] = frozenset()

# Packages with locked statements that do not carry the shared copy of the refutation check,
# each with the reason. Every other one must.
OWN_REFUTATION_CHECK = {
    "aegis-checker": "has an older copy that also lists the allowed definitions (#320)",
    "monetary-invariants": "no refutation check yet (#294)",
}


def strip_lean_comments(src: str) -> str:
    no_blocks = re.sub(r"/-.*?-/", "", src, flags=re.DOTALL)
    return re.sub(r"--[^\n]*", "", no_blocks)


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
    code = strip_lean_comments(axioms_src)
    triples = re.findall(
        r"\(`([A-Za-z0-9_.']+),\s*`([A-Za-z0-9_.']+),\s*`([A-Za-z0-9_.']+)\)",
        code,
    )
    if triples:
        return triples
    mod_match = re.search(
        r"(?m)^def lockedSpecModule\s*:\s*Name\s*:=\s*`([A-Za-z0-9_.']+)\s*$",
        code,
    )
    if mod_match is None:
        return []
    spec_mod = mod_match.group(1)
    pairs = re.findall(
        r"\(`([A-Za-z0-9_.']+),\s*`([A-Za-z0-9_.']+)\)",
        code,
    )
    return [(thm, stmt, spec_mod) for thm, stmt in pairs]


def locked_spec_files() -> dict[str, list[str]]:
    """The locked spec files of each package that has any, from formalization.yaml."""
    inventory = read_text("lean/formalization.yaml").split("\npackages:\n", 1)[1]
    found = {}
    for block in inventory.split("  - name: ")[1:]:
        section = re.search(r"(?m)^    locked_spec_files:\n((?:      - \S+\n)+)", block)
        if section:
            found[block.splitlines()[0].strip()] = re.findall(r"- (\S+)", section[1])
    return found


class G2StmtBindingTests(unittest.TestCase):
    def test_formalization_locked_statements_match_axioms_bindings(self) -> None:
        inventory = read_text("lean/formalization.yaml").split("\npackages:\n", 1)[1]
        checked: set[str] = set()
        for block in inventory.split("  - name: ")[1:]:
            pkg_name = block.splitlines()[0].strip()
            pkg_path, expected = parse_expected_triples(block)
            axioms_src = read_text(f"{pkg_path}/Axioms.lean")
            actual = parse_axioms_triples(axioms_src)
            if pkg_name in PENDING_BOUND_PACKAGES:
                with self.subTest(package=pkg_name, pending=True):
                    self.assertTrue(
                        expected,
                        f"{pkg_name} has no locked statements: remove it from "
                        "PENDING_BOUND_PACKAGES",
                    )
                    self.assertEqual(
                        actual,
                        [],
                        f"{pkg_name} now has bindings: move it from "
                        "PENDING_BOUND_PACKAGES to REQUIRED_BOUND_PACKAGES",
                    )
                continue
            if not actual and not expected:
                # Nothing locked to bind (e.g. CoreLemmas).
                continue
            with self.subTest(package=pkg_name):
                self.assertTrue(expected, f"{pkg_name} has no locked statements")
                self.assertEqual(actual, expected)
                self.assertIn("is not the locked", axioms_src)
                self.assertIn("missing from AxiomCheck.lean", axioms_src)
                checked.add(pkg_name)
        self.assertTrue(REQUIRED_BOUND_PACKAGES.issubset(checked))

    def test_packages_share_one_refutation_check(self) -> None:
        """The Lean packages are isolated, so each carries a copy of the check. The copies may
        differ only in names, so a fix to one cannot miss the others."""
        def shared(pkg: str, lib: str) -> str:
            code = strip_lean_comments(read_text(f"lean/{pkg}/Axioms.lean"))
            for table in ("lockedTriples", "exemptFromRefutation", "unclaimedDefinitions"):
                code, found = re.subn(rf"(?s)(def {table} : [^\n]*? := )\[.*?\]\n", r"\1[]\n", code)
                self.assertEqual(found, 1, f"{pkg}: {table}")
            return code.replace(pkg, "PKG").replace(lib, "LIB")

        reference = shared("consensus-rules", "ConsensusRules")
        self.assertIn("refutationErrors inSpec exemptFromRefutation", reference)
        packages = locked_spec_files()
        self.assertLessEqual(set(OWN_REFUTATION_CHECK), set(packages))
        for pkg in sorted(set(packages) - set(OWN_REFUTATION_CHECK)):
            with self.subTest(package=pkg):
                lib = packages[pkg][0].removeprefix(f"lean/{pkg}/").split("/")[0]
                self.assertEqual(shared(pkg, lib), reference)

    def test_every_spec_file_is_locked_and_bound(self) -> None:
        """G2 sees only what the library root imports, so compare the files on disk too."""
        packages = locked_spec_files()
        self.assertLessEqual(REQUIRED_BOUND_PACKAGES, set(packages))
        for folder in sorted((ROOT / "lean").iterdir()):
            files = {path.relative_to(ROOT).as_posix() for path in folder.rglob("*Spec.lean")
                     if ".lake" not in path.parts}
            with self.subTest(package=folder.name):
                self.assertEqual(files, set(packages.get(folder.name, [])))
                if files:
                    bound = {module for _, _, module in
                             parse_axioms_triples(read_text(f"lean/{folder.name}/Axioms.lean"))}
                    self.assertEqual({spec_module_for_file(f"lean/{folder.name}", f) for f in files}, bound)

    def test_auto_implicit_is_off(self) -> None:
        # Lean's default turns a misspelt type in a signature into a new implicit variable.
        for lakefile in sorted((ROOT / "lean").glob("*/lakefile.lean")):
            with self.subTest(package=lakefile.parent.name):
                self.assertIn("leanOptions := #[⟨`autoImplicit, false⟩]",
                              strip_lean_comments(lakefile.read_text(encoding="utf-8")))

    def test_every_package_with_locked_statements_is_g1_locked(self) -> None:
        # Unlocked, the lakefile or the manifest can point a locked module at another file, and
        # Axioms.lean can drop the binding it enforces (#266).
        workflow = read_text(".github/workflows/ci-gates.yml")
        case = re.search(r'case "\$file" in\n\s+(\S+)\)\n', workflow)
        self.assertIsNotNone(case)
        locked = set(case[1].split("|"))
        self.assertEqual(locked, set(check_review_passes.G1_GLOBS))
        for pkg in locked_spec_files():
            for name in ("*Spec.lean", "lakefile.lean", "lake-manifest.json", "Axioms.lean"):
                self.assertIn(f"lean/{pkg}/{name}", locked)

    def test_weakened_proof_theorems_fail_g2_axioms(self) -> None:
        lake = shutil.which("lake")
        if lake is None:
            if os.environ.get("LEAN_CHECK_REQUIRE_LAKE") == "1":
                self.fail("LEAN_CHECK_REQUIRE_LAKE=1 but lake is not on PATH")
            self.skipTest("lake not on PATH")

        # Each case edits theorem headers only, so proof-body refactors do not
        # break the test: the locked theorem is renamed to a private `_orig`
        # and a weakened theorem takes its name. Each case is a list of
        # (old, new) replacements applied to the package's original proof file.
        dm_header = "theorem padding_stmt : PaddingStmt :="
        dm_orig = "private theorem padding_stmt_orig : PaddingStmt :="
        dm_end = "\nend DomainMerkle"
        dm_err = "is not the locked DomainMerkle.PaddingStmt"
        cases = (
            (
                "monetary-invariants",
                "MonetaryInvariants/MonetaryProofs.lean",
                [(
                    "theorem no_double_spend : NoDoubleSpendStmt := by",
                    "theorem no_double_spend : True := trivial\n"
                    "private theorem no_double_spend_orig : NoDoubleSpendStmt := by",
                )],
                "MonetaryInvariants.no_double_spend: type True is not the locked "
                "MonetaryInvariants.NoDoubleSpendStmt",
            ),
            (
                "mersenne31",
                "Mersenne31/Mersenne31Proofs.lean",
                [(
                    "theorem field_identity_inverse : FieldIdentityInverseStmt := by",
                    "theorem field_identity_inverse : True := trivial\n"
                    "private theorem field_identity_inverse_orig : FieldIdentityInverseStmt := by",
                )],
                "Mersenne31.field_identity_inverse: type True is not the locked "
                "Mersenne31.FieldIdentityInverseStmt",
            ),
            # A statement outside RulesSpec: the audit covers all four locked modules.
            (
                "aegis-checker",
                "AegisChecker/ApprovalProofs.lean",
                [(
                    "theorem transition_safety : TransitionSafetyStmt := by",
                    "theorem transition_safety : True := trivial\n"
                    "private theorem transition_safety_orig : TransitionSafetyStmt := by",
                )],
                "Aegis.Approval.transition_safety: type True is not the locked "
                "Aegis.Approval.TransitionSafetyStmt",
            ),
            # Also a statement about another verifier, and one with a false hypothesis.
            (
                "domain-merkle",
                "DomainMerkle/DomainMerkleProofs.lean",
                [(dm_header, "theorem padding_stmt : True := trivial\n" + dm_orig)],
                dm_err,
            ),
            (
                "domain-merkle",
                "DomainMerkle/DomainMerkleProofs.lean",
                [
                    (dm_header, dm_orig),
                    (
                        dm_end,
                        "\ntheorem padding_stmt : PaddingFor (fun _ _ _ _ _ _ => false) :=\n"
                        "  fun _ _ _ _ _ _ _ h => nomatch h\n" + dm_end,
                    ),
                ],
                dm_err,
            ),
            (
                "domain-merkle",
                "DomainMerkle/DomainMerkleProofs.lean",
                [
                    (dm_header, dm_orig),
                    (
                        dm_end,
                        "\ntheorem padding_stmt (_ : False) : PaddingStmt := padding_stmt_orig\n"
                        + dm_end,
                    ),
                ],
                dm_err,
            ),
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_lean = Path(tmp) / "lean"
            tmp_lean.mkdir()
            for dep in (
                "CoreLemmas", "monetary-invariants", "mersenne31", "domain-merkle", "aegis-checker",
            ):
                shutil.copytree(
                    ROOT / "lean" / dep,
                    tmp_lean / dep,
                    ignore=shutil.ignore_patterns(".lake", "lake-manifest.json"),
                )

            for index, (pkg_name, rel_proof, edits, expected_err) in enumerate(cases):
                with self.subTest(package=pkg_name, case=index):
                    pkg_dir = tmp_lean / pkg_name
                    proof_file = pkg_dir / rel_proof
                    original = proof_file.read_text(encoding="utf-8")
                    mutated = original
                    for old_text, new_text in edits:
                        self.assertEqual(mutated.count(old_text), 1, old_text)
                        mutated = mutated.replace(old_text, new_text, 1)
                    proof_file.write_text(mutated, encoding="utf-8")
                    try:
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
                    finally:
                        proof_file.write_text(original, encoding="utf-8")

if __name__ == "__main__":
    unittest.main()
