import unittest

import verification_coverage as coverage


class CoverageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = (coverage.ROOT / coverage.TABLE).read_text(encoding="utf-8")

    def test_local_inventory_is_context_only(self):
        data = coverage.report()
        self.assertFalse(data["proofs_executed"])
        # Every listed symbol must be accounted for, including the first package.
        audit_count = sum(len(v["symbols"]) for v in data["inventory_scopes"].values())
        inventory = (coverage.ROOT / coverage.INVENTORY).read_text(encoding="utf-8")
        self.assertEqual(audit_count, inventory.count("        symbol: "))
        self.assertEqual(len(data["applications"]), 20)
        for row in data["applications"]:
            for key in row["listed_scopes"]:
                self.assertTrue(data["inventory_scopes"][key]["symbols"])
            for key in row["absent_scopes"]:
                self.assertNotIn(key, data["inventory_scopes"])
        self.assertIn(195, data["applications"][9]["work"])
        self.assertEqual(data["applications"][9]["listed_scopes"], [])

    def test_absent_research_is_explicit(self):
        row = coverage.questions(self.text, {})[15]
        self.assertEqual(row["listed_scopes"], [])
        self.assertCountEqual(row["absent_scopes"],
                              ["verification-study.handover", "monetary-invariants.joint_spending"])
        # Same short name in another package does not resolve this reference.
        row = coverage.questions(self.text, {"other.handover", "verification-study.handover"})[15]
        self.assertEqual(row["listed_scopes"], ["verification-study.handover"])
        self.assertEqual(row["absent_scopes"], ["monetary-invariants.joint_spending"])

    def test_identity_and_links(self):
        for changed in [self.text.replace("| 01 |", "| 02 |"),
                        self.text.replace("| 20 |", "| XX |"),
                        self.text.replace("[#142]", "[#141]")]:
            with self.assertRaises(ValueError):
                coverage.questions(changed, {})

    def test_mismatched_inventory_is_rejected(self):
        text = (coverage.ROOT / coverage.INVENTORY).read_text(encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "inventory and audit"):
            coverage.read_scopes(text, lambda package: "#print axioms Other.name\n")

    def test_repeat_package_is_rejected(self):
        text = (coverage.ROOT / coverage.INVENTORY).read_text(encoding="utf-8")
        duplicate = text + "\n" + text.split("\npackages:\n", 1)[1]
        with self.assertRaisesRegex(ValueError, "Repeated inventory package"):
            coverage.read_scopes(duplicate, lambda p: (coverage.ROOT / "lean" / p / "AxiomCheck.lean").read_text())

    def test_same_name_keeps_changed_scope_visible(self):
        fixture = """
packages:
  - name: trial
    scopes:
      rule: "Original"
    theorems:
      - id: result
        symbol: Test.result
        scope: rule
"""
        for description in ("Original", "Amended"):
            scopes = coverage.read_scopes(fixture.replace("Original", description),
                                          lambda package: "#print axioms Test.result\n")
            self.assertEqual(scopes["trial.rule"]["scope"], description)
            self.assertEqual(scopes["trial.rule"]["symbols"], ["Test.result"])
