"""Cross-check the checked-in discovery inventory using only the CI standard library."""
import json
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


class ProofInventoryTests(unittest.TestCase):
    def test_discovery_paths_and_rust_profiles(self):
        manifest = json.loads(read("agent-manifest.json"))
        for key, path in (("formalization", "lean/formalization.yaml"),
                          ("monetary_policy", "docs/monetary-policy.md")):
            self.assertEqual(manifest["project"].get(key), path)
            self.assertTrue((ROOT / path).is_file())
            self.assertIn(path, read("llms.txt"))
        gates = {g["id"]: g for g in manifest["verification_gates"]}
        commands = gates["G3"]["command"].split(" && ")
        self.assertEqual(commands, ["cargo test --workspace --locked",
                                    "cargo test --workspace --locked --release"])
        workflow = read(".github/workflows/ci-gates.yml").splitlines()
        for command in commands:
            self.assertIn(command, [line.strip() for line in workflow])

    def test_inventory_matches_axiom_checks(self):
        # Check the inventory's one-symbol-per-line convention, without parsing arbitrary YAML.
        inventory = read("lean/formalization.yaml")
        expected = []
        for package in ("monetary-invariants", "mersenne31"):
            checks = read(f"lean/{package}/AxiomCheck.lean")
            expected.extend(re.findall(r"^#print axioms (\S+)$", checks, re.M))
        listed = re.findall(r"^ +symbol: (\S+)$", inventory, re.M)
        self.assertTrue(expected)
        self.assertEqual(len(set(listed)), len(listed))
        self.assertCountEqual(listed, expected)

    def test_abstract_statements_have_no_differential_vectors(self):
        inventory = read("lean/formalization.yaml")
        for theorem in ("conservation_of_value", "supply_cap_bound", "no_double_spend"):
            with self.subTest(theorem=theorem):
                entry = inventory.split(f"- id: {theorem}\n", 1)[1].split("- id:", 1)[0]
                self.assertIn("scope: abstract_transition", entry)
                self.assertIn("vector_samples: []", entry)

    def test_legacy_emission_scope(self):
        # When the re-lock lands this fixture and the published scope must change together.
        vectors = json.loads(read("vectors/verified_vectors.json"))
        self.assertEqual(vectors["halving_interval"], 210_000)
        first = vectors["emission_vectors"][0]
        self.assertEqual((first["height"], first["block_subsidy"]), (0, 5_000_000_000))
        spec = read("lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean")
        self.assertRegex(spec, r"def halvingInterval : Nat := 210000\b")
        self.assertRegex(spec, r"def initialSubsidy : Nat := 5000000000\b")
        self.assertIn("emission_target_alignment: legacy_prototype_pending_relock",
                      read("lean/formalization.yaml"))
        for path in ("README.md", "llms.txt"):
            with self.subTest(path=path):
                intro = read(path).split("## Mandatory Reading")[0].split("## What CI verifies")[0]
                self.assertIn("legacy", intro.lower())
                self.assertIn("Testnet v0", intro)
                self.assertNotIn("core rules machine-checked", intro)
