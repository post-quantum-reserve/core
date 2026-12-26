"""Cross-check the checked-in discovery inventory using only the CI standard library."""
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

# As in lean_check.py: nothing unlocked in this folder may run here.
with tempfile.TemporaryDirectory() as alone:
    Path(alone, "spec_manifest.py").symlink_to(Path(__file__).resolve().with_name("spec_manifest.py"))
    sys.path.insert(0, alone)
    import spec_manifest
    sys.path.remove(alone)


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def package_section(name):
    """The formalization.yaml entry of one package, up to the next package."""
    return read("lean/formalization.yaml").split(f"  - name: {name}\n", 1)[1].split("\n  - name: ", 1)[0]


def locked_pairs(section):
    pairs = []
    for entry in section.split("\n      - id: ")[1:]:
        fields = dict(line.strip().split(": ", 1) for line in entry.splitlines()[1:]
                      if line.startswith("        "))
        if fields.get("spec_locked") != "false":
            pairs.append((fields["symbol"], fields["statement_def"]))
    return pairs


def axioms_triples(path):
    """The `(theorem, statement, spec module)` entries of an Axioms.lean, comments removed."""
    code = re.sub(r"--[^\n]*", "", re.sub(r"/-.*?-/", "", read(path), flags=re.DOTALL))
    return re.findall(r"\(`([A-Za-z0-9_.]+),\s*`([A-Za-z0-9_.]+),\s*`([A-Za-z0-9_.]+)\)", code)


def vector_files(header):
    """A package's vector files: `verified_vectors_file`, then any `extra_vector_files`."""
    files = [re.search(r"(?m)^    verified_vectors_file: (\S+)$", header)[1]]
    extra = re.search(r"(?m)^    extra_vector_files:\n((?:      - \S+\n)+)", header)
    return files + (re.findall(r"- (\S+)", extra[1]) if extra else [])


def copy_lean_tree(tmp):
    """Copy `lean/` without build output, so packages find their `../<package>` dependencies."""
    return Path(shutil.copytree(ROOT / "lean", Path(tmp) / "lean", ignore=shutil.ignore_patterns(".lake")))


class ProofInventoryTests(unittest.TestCase):
    def test_toolchain_metadata_matches_workspace(self):
        # L007 already checks that every Lake package shares the CoreLemmas pin.
        pin = read("lean/CoreLemmas/lean-toolchain").strip()
        inventory = read("lean/formalization.yaml")
        self.assertEqual(re.findall(r"^lean_toolchain: (.+)$", inventory, re.M),
                         [json.dumps(pin)])
        benchmark = json.loads(read("benchmarks/pqr-formal-bench.json"))
        self.assertEqual(benchmark["lean_toolchain"], pin)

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
        packages = {p.parent.name for p in ROOT.glob("lean/*/AxiomCheck.lean")}
        # CoreLemmas is a dependency, not a package with exported Rust vectors.
        packages.remove("CoreLemmas")
        declared = re.findall(r"^  - name: (\S+)$", inventory.split("\npackages:\n")[1], re.M)
        self.assertCountEqual(packages, declared)
        for package in packages:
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
                entry = inventory.split(f"- id: {theorem}\n", 1)[1].split("\n      - id:", 1)[0].split("\n  - name:", 1)[0]
                self.assertIn("scope: abstract_transition", entry)
                self.assertIn("vector_samples: []", entry)

    def test_emission_schedule_matches_the_specification(self):
        # The exporter fixes only the heights. The specification table is the independent source.
        anchors = spec_manifest.parse_emission_anchors(read(spec_manifest.WAVE2))
        vectors = json.loads(read("vectors/emission_vectors.json"))
        rows = [(row["h"], (row["subsidyAtHeight"], row["scheduledSupplyAfter"]))
                for row in vectors["emission"]]
        self.assertEqual(len(rows), 21)
        self.assertEqual(rows, list(anchors.items()))
        # The file must stay registrable: consensus values only (wave2 §6.1(e)).
        self.assertEqual(set(vectors), {"schema", "spec", "max_supply_cap",
                                        "frontier_period_blocks", "emission"})
        self.assertNotIn("emission_vectors", json.loads(read("vectors/verified_vectors.json")))
        spec = read("lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean")
        self.assertRegex(spec, r"(?m)^def MAX_SUPPLY_CAP : Nat := 2100000000000000$")
        self.assertRegex(spec, r"(?m)^def FRONTIER_PERIOD_BLOCKS : Nat := 2629800$")
        self.assertIn("diff -u vectors/emission_vectors.json",
                      read(".github/workflows/ci-gates.yml"))

    def test_published_emission_scope(self):
        self.assertIn("emission_target_alignment: testnet_v0_schedule",
                      read("lean/formalization.yaml"))
        for path in ("README.md", "llms.txt"):
            with self.subTest(path=path):
                intro = read(path).split("## Mandatory Reading")[0].split("## What CI verifies")[0]
                self.assertNotIn("legacy", intro.lower())
                self.assertIn("Testnet v0", intro)
                # The proofs cover the model, not the Rust code or a node.
                self.assertRegex(intro, r"(?i)no node")
                self.assertRegex(intro, r"not prove[d]?|not proof")
                self.assertNotIn("core rules machine-checked", intro)

    def test_sources_and_samples(self):
        inventory = read("lean/formalization.yaml").split("\npackages:\n")[1]
        for package in inventory.split("  - name: ")[1:]:
            header, *entries = package.split("\n      - id: ")
            self.assertTrue(entries)
            scopes = re.findall(r'^      (\w+): "', header.split("    scopes:\n")[1], re.M)
            self.assertEqual("extra_vector_files:" in header, len(vector_files(header)) > 1)
            vectors = {}
            for path in vector_files(header):
                arrays = {k: v for k, v in json.loads(read(path)).items() if isinstance(v, list)}
                self.assertFalse(arrays.keys() & vectors.keys(), f"{path} repeats an array name")
                vectors.update(arrays)
            locked = header.split("    locked_spec_files:\n")[1].split("    editable_proof_files:")[0]
            sources = [read(path) for path in re.findall(r"- (\S+Spec\.lean)", locked)]
            for entry in entries:
                with self.subTest(entry=entry.splitlines()[0]):
                    fields = dict(line.strip().split(": ", 1) for line in entry.splitlines()[1:]
                                  if line.startswith("        "))
                    self.assertIn(fields["scope"], scopes)
                    samples = fields["vector_samples"]
                    self.assertRegex(samples, r"^\[.*\]$")
                    for key in filter(None, samples[1:-1].split(", ")):
                        self.assertIsInstance(vectors[key], list)
                        self.assertTrue(vectors[key])
                    if fields.get("spec_locked") == "false":
                        name = fields["symbol"].split(".")[-1]
                        self.assertRegex(read(fields["source"]), rf"(?m)^theorem {re.escape(name)}\b")
                    else:
                        name = fields["statement_def"].split(".")[-1]
                        self.assertRegex("\n".join(sources), rf"(?m)^def {re.escape(name)}\b")

    def test_full_discovery_text(self):
        for path in ("README.md", "llms.txt", "agent-manifest.json", ".well-known/agent-card.json"):
            with self.subTest(path=path):
                text = " ".join(read(path).lower().split())
                for phrase in ("core rules machine-checked", "fully verified rust",
                               "all consensus rules are proved", "rust implementation is formally verified"):
                    self.assertNotIn(phrase, text)

    def test_aegis_checker_locked_pairs_and_ci_vector_diffs(self):
        inventory = package_section("aegis-checker")
        header, *entries = inventory.split("\n      - id: ")
        self.assertRegex(header, r"(?m)^    inputs_export_exe: export-inputs$")
        self.assertRegex(header, r"(?m)^    verified_inputs_file: vectors/aegis_checker_inputs\.json$")
        self.assertRegex(header, r"(?m)^    lifecycle_traces_export_exe: export-lifecycle-traces$")
        self.assertRegex(
            header,
            r"(?m)^    verified_lifecycle_traces_file: vectors/aegis_lifecycle_traces\.json$",
        )
        inputs = json.loads(read("vectors/aegis_checker_inputs.json"))
        for key in ("p01_vectors", "rule_vectors"):
            self.assertIsInstance(inputs.get(key), list)
            self.assertTrue(inputs[key])
        traces = json.loads(read("vectors/aegis_lifecycle_traces.json"))
        self.assertTrue(traces["state_traces"])
        for key in ("ledger_decode_cases", "commit_auth_cases", "vault_traces"):
            self.assertTrue(traces["persistence_traces"][key])

        # Each statement must be declared in exactly one locked spec file.
        locked = header.split("    locked_spec_files:\n")[1].split("    editable_proof_files:")[0]
        spec_paths = re.findall(r"- (\S+Spec\.lean)", locked)
        self.assertEqual(len(spec_paths), 4)
        declared = {}
        for path in spec_paths:
            source = read(path)
            namespace = re.search(r"(?m)^namespace (\S+)$", source)[1]
            for name in re.findall(r"(?m)^def (\w+Stmt) : Prop :=", source):
                self.assertNotIn(f"{namespace}.{name}", declared)
                declared[f"{namespace}.{name}"] = f"AegisChecker.{Path(path).stem}"

        expected_triples = []
        for entry in entries:
            fields = dict(line.strip().split(": ", 1) for line in entry.splitlines()[1:]
                          if line.startswith("        "))
            if fields.get("spec_locked") != "false":
                stmt = fields["statement_def"]
                expected_triples.append((fields["symbol"], stmt, declared[stmt]))
        self.assertEqual(len(expected_triples), 20)
        self.assertCountEqual([stmt for _, stmt, _ in expected_triples], declared)

        axioms_src = read("lean/aegis-checker/Axioms.lean")
        axioms_code = re.sub(r"--[^\n]*", "", re.sub(r"/-.*?-/", "", axioms_src, flags=re.DOTALL))
        modules = axioms_code.split("def lockedSpecModules : List Name := [")[1].split("]")[0]
        self.assertEqual(
            re.findall(r"`([A-Za-z0-9_.]+)", modules),
            [f"AegisChecker.{Path(path).stem}" for path in spec_paths],
        )
        triple = r"\(`([A-Za-z0-9_.]+),\s*`([A-Za-z0-9_.]+),\s*`([A-Za-z0-9_.]+)\)"
        self.assertEqual(re.findall(triple, axioms_code), expected_triples)
        commented_sample = re.sub(
            r"--[^\n]*",
            "",
            "-- (`Aegis.Checker.waiver, `Aegis.Checker.WaiverStmt, `AegisChecker.RulesSpec)\n"
            + axioms_code,
        )
        self.assertEqual(re.findall(triple, commented_sample), expected_triples)
        self.assertIn("def exemptFromRefutation : List (Name × String) := []", axioms_code)

        workflow = read(".github/workflows/ci-gates.yml")
        for exe, vec_file in (
            ("export-vectors", "vectors/aegis_checker_vectors.json"),
            ("export-inputs", "vectors/aegis_checker_inputs.json"),
            ("export-lifecycle-traces", "vectors/aegis_lifecycle_traces.json"),
        ):
            self.assertIn(f"lake exe {exe}", workflow)
            self.assertIn(f"diff -u {vec_file}", workflow)

    def test_aegis_checker_axioms_rejects_weakened_theorem_type(self):
        import shutil
        import subprocess
        import tempfile

        lake = shutil.which("lake")
        if lake is None:
            if os.environ.get("LEAN_CHECK_REQUIRE_LAKE") == "1":
                self.fail("LEAN_CHECK_REQUIRE_LAKE=1 but lake is not on PATH")
            self.skipTest("lake not on PATH")

        src_pkg = ROOT / "lean/aegis-checker"
        with tempfile.TemporaryDirectory() as tmp:
            dst_pkg = Path(tmp) / "aegis-checker"
            shutil.copytree(src_pkg, dst_pkg, ignore=shutil.ignore_patterns(".lake"))
            proofs = dst_pkg / "AegisChecker/RulesProofs.lean"
            original = proofs.read_text(encoding="utf-8")
            # Rename the real proof, whatever its body, and add a weakened theorem in its place.
            header = re.compile(r"(?m)^theorem\s+reject_dominates\s*:\s*RejectDominatesStmt\s*:=")
            self.assertEqual(len(header.findall(original)), 1)
            proofs.write_text(
                header.sub(
                    "theorem reject_dominates : True := trivial\n\n"
                    "theorem reject_dominates_real : RejectDominatesStmt :=",
                    original,
                    count=1,
                ),
                encoding="utf-8",
            )
            build = subprocess.run(
                [lake, "build"],
                cwd=dst_pkg,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(build.returncode, 0, f"lake build failed: {build.stderr}\n{build.stdout}")
            audit = subprocess.run(
                [lake, "exe", "axioms"],
                cwd=dst_pkg,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(audit.returncode, 0, "lake exe axioms accepted weakened theorem type")
            self.assertIn(
                "Aegis.Checker.reject_dominates: type True is not the locked Aegis.Checker.RejectDominatesStmt",
                audit.stderr,
            )

    def test_vector_files_reads_the_extra_list(self):
        header = "    verified_vectors_file: vectors/a.json\n"
        self.assertEqual(vector_files(header), ["vectors/a.json"])
        header += "    extra_vector_files:\n      - vectors/b.json\n      - vectors/c.json\n    scopes:\n"
        self.assertEqual(vector_files(header), ["vectors/a.json", "vectors/b.json", "vectors/c.json"])

    def test_consensus_rules_locked_triples_and_ci_vector_diff(self):
        # test_g2_stmt_binding.py checks that each statement is bound to the file that declares it.
        section = package_section("consensus-rules")
        expected = locked_pairs(section)
        self.assertTrue(expected)
        bound = axioms_triples("lean/consensus-rules/Axioms.lean")
        self.assertEqual([(thm, stmt) for thm, stmt, _ in bound], expected)
        specs = re.findall(r"- lean/consensus-rules/(\S+Spec)\.lean", section)
        self.assertEqual({module for _, _, module in bound}, {path.replace("/", ".") for path in specs})
        workflow = read(".github/workflows/ci-gates.yml")
        for path in vector_files(section):
            self.assertIn(f"diff -u {path}", workflow)

    def test_wire_codec_locked_triples_and_ci_vector_diff(self):
        section = package_section("wire-codec")
        expected = locked_pairs(section)
        self.assertEqual(len(expected), 16)  # 16th: PowBindsStmt (wave2 v5.7)
        bound = axioms_triples("lean/wire-codec/Axioms.lean")
        self.assertEqual([(thm, stmt) for thm, stmt, _ in bound], expected)
        self.assertEqual({module for _, _, module in bound}, {"WireCodec.CodecSpec"})
        workflow = read(".github/workflows/ci-gates.yml")
        for path in vector_files(section):
            self.assertIn(f"diff -u {path}", workflow)

    def test_consensus_rules_axioms_rejects_weakened_theorem_type(self):
        import shutil
        import subprocess
        import tempfile

        lake = shutil.which("lake")
        if lake is None:
            if os.environ.get("LEAN_CHECK_REQUIRE_LAKE") == "1":
                self.fail("LEAN_CHECK_REQUIRE_LAKE=1 but lake is not on PATH")
            self.skipTest("lake not on PATH")

        with tempfile.TemporaryDirectory() as tmp:
            dst_pkg = copy_lean_tree(tmp) / "consensus-rules"
            proofs = dst_pkg / "ConsensusRules/AsertProofs.lean"
            original = proofs.read_text(encoding="utf-8")
            header = re.compile(r"(?m)^theorem\s+asert_time_monotone\s*:\s*AsertTimeMonotoneStmt\s*:=")
            self.assertEqual(len(header.findall(original)), 1)
            proofs.write_text(
                header.sub(
                    "theorem asert_time_monotone : True := trivial\n\n"
                    "theorem asert_time_monotone_real : AsertTimeMonotoneStmt :=",
                    original,
                    count=1,
                ),
                encoding="utf-8",
            )
            build = subprocess.run([lake, "build"], cwd=dst_pkg, capture_output=True, text=True, check=False)
            self.assertEqual(build.returncode, 0, f"lake build failed: {build.stderr}\n{build.stdout}")
            audit = subprocess.run([lake, "exe", "axioms"], cwd=dst_pkg, capture_output=True, text=True,
                                   check=False)
            self.assertNotEqual(audit.returncode, 0, "lake exe axioms accepted weakened theorem type")
            self.assertIn(
                "ConsensusRules.asert_time_monotone: type True is not the locked "
                "ConsensusRules.AsertTimeMonotoneStmt",
                audit.stderr,
            )

    def test_aegis_checker_axioms_requires_an_audited_refutation(self):
        import shutil
        import subprocess
        import tempfile

        lake = shutil.which("lake")
        if lake is None:
            if os.environ.get("LEAN_CHECK_REQUIRE_LAKE") == "1":
                self.fail("LEAN_CHECK_REQUIRE_LAKE=1 but lake is not on PATH")
            self.skipTest("lake not on PATH")

        src_pkg = ROOT / "lean/aegis-checker"
        with tempfile.TemporaryDirectory() as tmp:
            dst_pkg = Path(tmp) / "aegis-checker"
            shutil.copytree(src_pkg, dst_pkg, ignore=shutil.ignore_patterns(".lake"))
            # Control: the unmodified copy passes, so the failure below is
            # caused by the edit and not by a gate that rejects every tree.
            build = subprocess.run(
                [lake, "build"], cwd=dst_pkg, capture_output=True, text=True, check=False
            )
            self.assertEqual(build.returncode, 0, f"lake build failed: {build.stderr}\n{build.stdout}")
            control = subprocess.run(
                [lake, "exe", "axioms"], cwd=dst_pkg, capture_output=True, text=True, check=False
            )
            self.assertEqual(control.returncode, 0, control.stderr)
            check = dst_pkg / "AxiomCheck.lean"
            original = check.read_text(encoding="utf-8")
            stripped = original
            for name in (
                "Aegis.Checker.statements_nonvacuous",
                "Aegis.Approval.approval_statements_nonvacuous",
                "Aegis.Accounting.accounting_statements_nonvacuous",
                "Aegis.Persistence.persistence_statements_nonvacuous",
            ):
                target = f"#print axioms {name}\n"
                self.assertEqual(original.count(target), 1)
                stripped = stripped.replace(target, "", 1)
            # The refutations still exist and still build, but nothing audited
            # states them, so the locked statements count as unrefuted.
            check.write_text(stripped, encoding="utf-8")
            build = subprocess.run(
                [lake, "build"], cwd=dst_pkg, capture_output=True, text=True, check=False
            )
            self.assertEqual(build.returncode, 0, f"lake build failed: {build.stderr}\n{build.stdout}")
            audit = subprocess.run(
                [lake, "exe", "axioms"], cwd=dst_pkg, capture_output=True, text=True, check=False
            )
            self.assertNotEqual(audit.returncode, 0, "lake exe axioms accepted unrefuted locked statements")
            # Every locked statement is reported, not only the first or one.
            locked = [
                "Aegis.Checker.MatchIffNoFindings",
                "Aegis.Checker.RejectDominates",
                "Aegis.Checker.WaitOnly",
                "Aegis.Checker.Waiver",
                "Aegis.Checker.MatchOutputs",
                "Aegis.Checker.MatchAmounts",
                "Aegis.Checker.MatchSilentFields",
                "Aegis.Checker.MatchPayeeAmounts",
                "Aegis.Approval.InitialGate",
                "Aegis.Approval.TransitionSafety",
                "Aegis.Approval.ClockDiscipline",
                "Aegis.Accounting.StoreAtomicityAndInvariants",
                "Aegis.Accounting.ShowQrSoundness",
                "Aegis.Accounting.WaitHoldAndPrecedence",
                "Aegis.Accounting.RollingAccountingAndLoosening",
                "Aegis.Accounting.OperationEffects",
                "Aegis.Accounting.Protections",
                "Aegis.Persistence.LedgerDecodingStrictness",
                "Aegis.Persistence.UnauthenticatedCommitPrefix",
                "Aegis.Persistence.TwoPhaseVaultCrashAndRollback",
            ]
            self.assertEqual(len(locked), 20)
            for name in locked:
                self.assertIn(
                    f"{name}Stmt: no audited theorem proves ¬ {name}For for another candidate",
                    audit.stderr,
                )
            self.assertEqual(audit.stderr.count("no audited theorem proves"), len(locked))

    def test_consensus_rules_axioms_requires_refutations_and_entries(self):
        import shutil
        import subprocess
        import tempfile

        lake = shutil.which("lake")
        if lake is None:
            if os.environ.get("LEAN_CHECK_REQUIRE_LAKE") == "1":
                self.fail("LEAN_CHECK_REQUIRE_LAKE=1 but lake is not on PATH")
            self.skipTest("lake not on PATH")

        with tempfile.TemporaryDirectory() as tmp:
            pkg = copy_lean_tree(tmp) / "consensus-rules"

            def audit():
                build = subprocess.run([lake, "build"], cwd=pkg, capture_output=True, text=True, check=False)
                self.assertEqual(build.returncode, 0, f"lake build failed: {build.stderr}\n{build.stdout}")
                return subprocess.run([lake, "exe", "axioms"], cwd=pkg, capture_output=True, text=True,
                                      check=False)

            # Control: the unmodified copy passes.
            control = audit()
            self.assertEqual(control.returncode, 0, control.stderr)

            # Each refutation is needed: with none audited, every locked statement is reported.
            check = pkg / "AxiomCheck.lean"
            original = check.read_text(encoding="utf-8")
            locked = [thm for thm, _, _ in axioms_triples("lean/consensus-rules/Axioms.lean")]
            check.write_text("import ConsensusRules\n" + "".join(f"#print axioms {thm}\n" for thm in locked),
                             encoding="utf-8")
            result = audit()
            self.assertNotEqual(result.returncode, 0, "accepted unrefuted locked statements")
            self.assertEqual(result.stderr.count("no audited theorem proves"), len(locked), result.stderr)
            check.write_text(original, encoding="utf-8")

            # One tree with several mistakes, each of which must be reported. The first three are
            # locked statements with no entry in Axioms.lean: one in a new spec module, and two in
            # a listed one, of which one is not named *Stmt. The last has an entry, but it is
            # declared in the unlocked proof file, with an unlocked predicate.
            def edit(path, *replacements):
                file = pkg / path
                text = file.read_text(encoding="utf-8")
                for old, new in replacements:
                    self.assertEqual(text.count(old), 1, old)
                    text = text.replace(old, new)
                file.write_text(text, encoding="utf-8")

            end = "\nend ConsensusRules\n"
            (pkg / "ConsensusRules/UnlistedSpec.lean").write_text(
                "namespace ConsensusRules\ndef NewModuleStmt : Prop := 1 = 2\nend ConsensusRules\n",
                encoding="utf-8")
            edit("ConsensusRules.lean", ("import ConsensusRules.AsertSpec\n",
                                         "import ConsensusRules.AsertSpec\nimport ConsensusRules.UnlistedSpec\n"))
            edit("ConsensusRules/AsertSpec.lean",
                 (end, "\ndef UnlistedStmt : Prop := 1 = 2\ndef UnlistedClaim : Prop := 1 = 2\n"
                       "structure UnlistedStructure : Prop where\n  wrong : 1 = 2\n"
                       "def unclaimed : Nat := 1\nopaque hidden : Nat\n"
                       "partial def looping (n : Nat) : Nat := looping n\n"
                       "@[extern \"other\"] def foreign (n : Nat) : Nat := n\n"
                       "@[implemented_by unclaimed] def replaced : Nat := 2\n" + end))
            edit("ConsensusRules/AsertProofs.lean",
                 (end, "\ndef WeakFor (f : Nat → Nat) : Prop := f 0 = compress 0\n"
                       "def WeakStmt : Prop := WeakFor compress\ntheorem weak : WeakStmt := rfl\n" + end))
            edit("AxiomCheck.lean", ("import ConsensusRules\n",
                                     "import ConsensusRules\n#print axioms ConsensusRules.weak\n"))
            edit("Axioms.lean", ("def lockedTriples : List (Name × Name × Name) := [\n",
                                 "def lockedTriples : List (Name × Name × Name) := [\n"
                                 "  (`ConsensusRules.weak, `ConsensusRules.WeakStmt, `ConsensusRules.AsertSpec),\n"))
            result = audit()
            self.assertNotEqual(result.returncode, 0, "accepted unlisted or unlocked statements")
            for message in (
                "NewModuleStmt: declared in ConsensusRules.UnlistedSpec but missing from lockedTriples",
                "UnlistedStmt: declared in ConsensusRules.AsertSpec but missing from lockedTriples",
                "UnlistedClaim: declared in ConsensusRules.AsertSpec but missing from lockedTriples",
                "UnlistedStructure: declared in ConsensusRules.AsertSpec but missing from lockedTriples",
                "unclaimed: no locked statement mentions it",
                "hidden: a spec module cannot use",
                "looping: a spec module cannot use",
                "foreign: a spec module cannot use",
                "replaced: a spec module cannot use",
                "WeakStmt: not declared in ConsensusRules.AsertSpec",
                "WeakStmt: not a locked predicate applied to one locked definition",
            ):
                self.assertIn(f"ConsensusRules.{message}", result.stderr)


if __name__ == "__main__":
    unittest.main()
