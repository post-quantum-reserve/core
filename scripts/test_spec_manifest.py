"""Tests for scripts/spec_manifest.py: one per wave2 §6.1 step 1 failure condition, on throwaway repos."""

from __future__ import annotations

import contextlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

# As in lean_check.py: nothing unlocked in this folder may run here.
with tempfile.TemporaryDirectory() as alone:
    Path(alone, "spec_manifest.py").symlink_to(Path(__file__).resolve().with_name("spec_manifest.py"))
    sys.path.insert(0, alone)
    import spec_manifest as sm
    sys.path.remove(alone)

REPO_ROOT = Path(__file__).resolve().parent.parent
SPEC = "lean/pkg/Pkg/DemoSpec.lean"
EMISSION = "lean/pkg/Pkg/EmissionSpec.lean"
TOOLCHAIN = (REPO_ROOT / "lean/monetary-invariants/lean-toolchain").read_text(encoding="utf-8")
# The registry's vector files, which hold only concrete consensus values (wave 2 §6.1(e)). The Merkle,
# spending and whole-block files use a toy hash, and template_vectors.json holds node behaviour.
CONSENSUS_VECTORS = [f"vectors/{name}_vectors.json" for name in ("asert", "chain", "codec", "emission", "weight")]

# SHA-256("abc"), FIPS 180-4 example (NIST "SHA256.pdf" worked example).
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

# Two rows copied by hand from wave2 §5; S(1) = floor(21e14 / 2629801) = 798539509.
ANCHOR_TABLE = """## 5. Emission (fixture)

  | `h` | `subsidyAtHeight(h)` (atoms) | `scheduledSupplyAfter(h)` (atoms) | Milestone / Boundary |
  | --- | --- | --- | --- |
  | `0` | `0` | `0` | Genesis |
  | `1` | `798_539_509` | `798_539_509` | First subsidy block |

## 6. Launch
"""
ANCHORS_JSON = """{"emission": [
  {"h": "0", "subsidyAtHeight": "0", "scheduledSupplyAfter": "0"},
  {"h": "1", "subsidyAtHeight": "798539509", "scheduledSupplyAfter": "798539509"}]}
"""

CI_GATES = """jobs:
  g1-spec-lock:
    steps:
      - run: |
          while IFS= read -r file; do
            case "$file" in
              CONSTITUTION.md|lean/pkg/*Spec.lean|lean/top/*Spec.lean)
                violations+=("$file")
                ;;
            esac
          done <<< "$changed"
"""


def registry(specs: list[str], vectors: list[str] = []) -> str:
    def block(key: str, items: list[str]) -> str:
        return f"{key}:\n" + "".join(f"  - {i}\n" for i in items) if items else f"{key}: []\n"
    return "# comment\n" + block("consensus_spec_files", specs) + block("consensus_vector_files", vectors)


def formalization(packages: dict[str, list[str]]) -> str:
    out = 'schema_version: "2.1"\npackages:\n'
    for path, specs in packages.items():
        out += (f"  - name: {path.rpartition('/')[2]}\n    path: {path}\n    locked_spec_files:\n"
                + "".join(f"      - {s}\n" for s in specs)
                + "    scopes:\n      demo: \"Not a locked_spec_files entry.\"\n")
    return out


def lakefile(name: str, lib: str, *requires: str, extra: str = "") -> str:
    return ("import Lake\nopen Lake DSL\n" + f"package {name}\n"
            + "".join(f'require {r} from "../{r}"\n' for r in requires)
            + f"@[default_target]\nlean_lib {lib}{extra}\n")


def base_files() -> dict[str, str]:
    return {
        "CONSTITUTION.md": "abc",
        sm.WAVE2: ANCHOR_TABLE,
        "rfcs/001-consensus-and-propagation.md": "not a member\n",
        "rfcs/002-proof-of-work.md": "not a member\n",
        "rfcs/003-pq-cryptography-and-privacy.md": "not a member\n",
        "rfcs/004-contributor-incentives-and-launch.md": "not a member\n",
        sm.REGISTRY: registry([SPEC]),
        sm.FORMALIZATION: formalization({"lean/pkg": [SPEC, EMISSION]}),
        sm.CI_GATES: CI_GATES,
        "lean/pkg/lakefile.lean": lakefile("pkg", "Pkg"),
        "lean/pkg/lean-toolchain": TOOLCHAIN,
        SPEC: "def demo : Nat := 1\n",
        "lean/pkg/Pkg/DemoProofs.lean": "import Pkg.DemoSpec\ntheorem demo_eq : demo = 1 := rfl\n",
    }


class ManifestCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.repo = Path(temp.name)
        self.git("init", "-q")
        self.files = base_files()

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(self.repo), "-c", "user.name=Fixture", "-c", "user.email=t@example.org",
             "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *args],
            check=True, capture_output=True, text=True).stdout.strip()

    def commit(self) -> None:
        for path, body in self.files.items():
            target = self.repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8", newline="")
        self.git("add", "-A", "-f")
        self.git("commit", "-q", "--allow-empty", "-m", "fixture")

    def run_cli(self, *args: str) -> tuple[int, bytes, str]:
        """Run main() and return (exit code, stdout bytes, stderr)."""
        out, err = io.TextIOWrapper(io.BytesIO(), encoding="utf-8"), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = sm.main(["--repo", str(self.repo), *args])
        out.flush()
        return code, out.buffer.getvalue(), err.getvalue()

    def generate(self) -> tuple[int, bytes, str]:
        return self.run_cli("generate", "--commit", "HEAD")

    def assert_fails(self, reason: str, *args: str) -> None:
        code, out, err = self.run_cli(*(args or ("generate", "--commit", "HEAD")))
        self.assertEqual((code, out), (1, b""), err)
        self.assertIn(reason, err)
        self.assertEqual(err.count("spec_manifest:"), 1, "expected one reason")

    def paths(self) -> list[str]:
        code, out, err = self.generate()
        self.assertEqual(code, 0, err)
        return [line[66:] for line in out.decode().splitlines()]


class WithoutLean(ManifestCase):
    """Conditions that do not depend on import resolution. The closure is replaced."""

    closure = {SPEC}

    def setUp(self) -> None:
        super().setUp()
        patcher = patch.object(sm, "lean_closure", side_effect=lambda *_: set(self.closure))
        self.lean = patcher.start()
        self.addCleanup(patcher.stop)

    # Format

    def test_output_equals_the_shell_procedure_in_section_6_1(self) -> None:
        # §6.1's own pipeline, run by git, sha256sum and sort instead of the generator.
        self.files["lean/pkg/lake-manifest.json"] = "{}\n"
        self.files[sm.REGISTRY] = registry([SPEC], ["vectors/a.json", "vectors/B.json"])
        self.files["vectors/a.json"] = self.files["vectors/B.json"] = "{}\n"
        self.commit()
        members = [
            "vectors/a.json", "vectors/B.json", "CONSTITUTION.md", SPEC,
            "rfcs/specs/wave2-tier1-consensus.md",
            "lean/consensus-registry.yaml", "lean/pkg/lakefile.lean", "lean/pkg/lean-toolchain",
            "lean/pkg/lake-manifest.json",
        ]
        script = ('for p in "$@"; do h=$(git cat-file blob "HEAD:$p" | sha256sum | cut -d" " -f1); '
                  'printf "%s  %s\\n" "$h" "$p"; done | LC_ALL=C sort -k2')
        expected = subprocess.run(["sh", "-c", script, "sh", *members], cwd=self.repo,
                                  check=True, capture_output=True).stdout
        self.assertEqual(self.generate()[1], expected)
        self.assertTrue(expected.startswith(f"{ABC_SHA256}  CONSTITUTION.md\n".encode()))
        self.assertLess(expected.index(b"vectors/B.json"), expected.index(b"vectors/a.json"))

    def test_uncommitted_edits_do_not_change_the_output_and_runs_repeat(self) -> None:
        self.commit()
        first = self.generate()
        self.assertEqual(first[0], 0, first[2])
        (self.repo / "CONSTITUTION.md").write_text("edited")
        (self.repo / sm.REGISTRY).write_text("broken")
        self.git("add", "CONSTITUTION.md")
        self.assertEqual(self.generate(), first)

    def test_replace_refs_do_not_change_the_output(self) -> None:
        self.commit()
        first = self.generate()
        (self.repo / "other").write_text("other")
        self.git("replace", self.git("rev-parse", "HEAD:CONSTITUTION.md"),
                 self.git("hash-object", "-w", "other"))
        self.assertEqual(self.generate(), first)

    # verify

    def test_verify_accepts_the_generated_file_and_the_committed_one(self) -> None:
        self.commit()
        manifest = self.generate()[1]
        (self.repo / "given").write_bytes(manifest)
        args = ("verify", "--commit", "HEAD")
        self.assertEqual(self.run_cli(*args, "--manifest", str(self.repo / "given"))[:2], (0, b""))
        self.assert_fails('"SPEC-MANIFEST.sha256" is not a file in the commit tree', *args)
        self.files[sm.MANIFEST] = manifest.decode()
        self.commit()
        (self.repo / sm.MANIFEST).write_text("edited")  # Reads the blob, not this.
        self.assertEqual(self.run_cli(*args)[:2], (0, b""))

    def test_verify_fails_on_any_byte_difference_and_names_the_paths(self) -> None:
        self.commit()
        good = self.generate()[1]
        rows = good.splitlines(keepends=True)
        for label, bad, reason in (
            ("hash", good.replace(ABC_SHA256.encode(), b"0" * 64), 'wrong hash: "CONSTITUTION.md"'),
            ("missing", b"".join(rows[1:]), 'missing: "CONSTITUTION.md"'),
            ("unexpected", good + b"0" * 64 + b"  x.md\n", 'unexpected: "x.md"'),
            ("order", b"".join(reversed(rows)), "same paths and hashes"),
            ("crlf", good.replace(b"\n", b"\r\n"), "same paths and hashes"),
            ("no final LF", good[:-1], "same paths and hashes"),
            ("repeat", good + rows[-1], "same paths and hashes"),
            ("empty", b"", "missing: "),
        ):
            with self.subTest(label):
                (self.repo / "given").write_bytes(bad)
                self.assert_fails(reason, "verify", "--commit", "HEAD",
                                  "--manifest", str(self.repo / "given"))

    # Classes (a) to (d) that resolve to no file

    def test_missing_fixed_member_fails(self) -> None:
        for path in ("CONSTITUTION.md", "rfcs/specs/wave2-tier1-consensus.md",
                     "lean/consensus-registry.yaml"):
            with self.subTest(path):
                self.commit()
                self.git("rm", "-q", path)
                self.git("commit", "-q", "-m", "remove")
                self.assert_fails(f'"{path}" is not a file in the commit tree')

    # `check`, as CI runs it

    def check(self) -> tuple[int, bytes, str]:
        return self.run_cli("check", "--commit", "HEAD")

    def test_check_passes_while_nothing_is_admitted(self) -> None:
        self.files[sm.REGISTRY] = registry([])
        self.commit()
        code, out, err = self.check()
        self.assertEqual((code, out), (0, b""), err)
        self.assertIn("nothing to generate", err)
        # Only an empty registry is excused, not a broken one or another file that cannot be read.
        for path, text, reason in (
            (sm.REGISTRY, "consensus_vector_files: []\n", "consensus_spec_files is missing"),
            (sm.REGISTRY, registry([], ["vectors/demo.json"]), "lists vector files but no spec"),
            (sm.FORMALIZATION, "packages\n", "exactly one 'packages:' line"),
            (sm.CI_GATES, "jobs:\n", "exactly one g1-spec-lock job"),
            (sm.WAVE2, "## 5. Emission\n", "cannot find the §5 emission anchor table"),
        ):
            with self.subTest(reason):
                self.files = {**base_files(), sm.REGISTRY: registry([]), path: text}
                self.commit()
                self.assert_fails(reason, "check", "--commit", "HEAD")

    def test_check_generates_until_a_manifest_is_committed_and_then_verifies_it(self) -> None:
        self.commit()
        manifest = self.generate()[1]
        self.assertEqual(self.check()[:2], (0, manifest))
        self.files[sm.MANIFEST] = manifest.decode()
        self.commit()
        code, out, err = self.check()
        self.assertEqual((code, out), (0, b""), err)
        self.assertIn("verified", err)
        self.files["CONSTITUTION.md"] = "abd"
        self.commit()
        self.assert_fails('wrong hash: "CONSTITUTION.md"', "check", "--commit", "HEAD")
        # Emptying the registry does not excuse a committed manifest.
        self.files[sm.REGISTRY] = registry([])
        self.commit()
        self.assert_fails("consensus_spec_files is empty", "check", "--commit", "HEAD")

    def test_check_reports_an_unknown_commit(self) -> None:
        self.commit()
        self.assert_fails("no such object", "check", "--commit", "missing")

    # Registry list

    def test_empty_spec_list_fails(self) -> None:
        for text in (registry([]), registry([]).replace("spec_files: []", "spec_files:")):
            self.files[sm.REGISTRY] = text
            self.commit()
            self.assert_fails("consensus_spec_files is empty")
        self.lean.assert_not_called()

    def test_registry_on_main_parses(self) -> None:
        parsed = sm.parse_registry((REPO_ROOT / sm.REGISTRY).read_text(encoding="utf-8"))
        self.assertEqual(set(parsed), {"consensus_spec_files", "consensus_vector_files"})

    def test_registry_lists_the_specs_that_wave2_names(self) -> None:
        """The first of the two checks that §6.1 leaves to the people who check the manifest, and the
        vector files: a changed list has to change here too."""
        sentence = re.search(r"the registry must list the spec of every rule in this file: (.*?), and any",
                             (REPO_ROOT / sm.WAVE2).read_text(encoding="utf-8"))
        named = re.findall(r"`(\w+Spec)`", sentence[1])
        listed = sm.parse_registry((REPO_ROOT / sm.REGISTRY).read_text(encoding="utf-8"))
        self.assertEqual(sorted(named), sorted(Path(path).stem for path in listed["consensus_spec_files"]))
        self.assertEqual(listed["consensus_vector_files"], CONSENSUS_VECTORS)

    def test_missing_spec_list_fails(self) -> None:
        self.files[sm.REGISTRY] = "consensus_vector_files: []\n"
        self.commit()
        self.assert_fails("consensus_spec_files is missing")

    def test_unexpected_registry_yaml_fails(self) -> None:
        good = registry([SPEC])
        for bad in (good + "extra: []\n", good + good, good.replace("  - ", "- "),
                    good.replace(SPEC, f'"{SPEC}"'), good.replace(SPEC, SPEC + " # note"),
                    good.replace(SPEC, "&a " + SPEC), good.replace("\n", "\r\n"),
                    good.replace("vector_files: []", "vector_files: [a.json]"),
                    good + "  - vectors/after-empty-list.json\n"):
            with self.subTest(bad):
                with self.assertRaises(sm.ManifestError):
                    sm.parse_registry(bad)

    def test_spec_not_in_locked_spec_files_fails(self) -> None:
        self.files[sm.FORMALIZATION] = formalization({"lean/pkg": [EMISSION]})
        self.commit()
        self.assert_fails("not in any package's locked_spec_files")

    def test_unexpected_formalization_yaml_fails(self) -> None:
        good = formalization({"lean/pkg": [SPEC]})
        for bad in (good.replace("packages:", "other:"), good + good,
                    good.replace(f"      - {SPEC}", f"      -  {SPEC}"),
                    good.replace(SPEC, "lean/other/ASpec.lean"),
                    good.replace("locked_spec_files:", f"locked_spec_files: [{SPEC}]"),
                    good.replace("    scopes:", "    locked_spec_files:"),
                    good.replace("    scopes:", "    <<: *base"),
                    good.replace("    path:", "   path:")):
            with self.subTest(bad):
                with self.assertRaises(sm.ManifestError):
                    sm.parse_locked_specs(bad)

    def test_text_that_only_looks_like_a_locked_list_is_ignored(self) -> None:
        text = formalization({"lean/pkg": [SPEC]}) + (
            "    description: |\n      locked_spec_files:\n      - lean/pkg/FakeSpec.lean\n"
            "other:\n  - name: x\n")
        self.assertEqual(sm.parse_locked_specs(text), {SPEC})

    def test_spec_without_g1_lock_pattern_fails(self) -> None:
        self.files[sm.CI_GATES] = CI_GATES.replace("lean/pkg/*Spec.lean", "lean/pkg/*Other.lean")
        self.commit()
        self.assert_fails("matches no G1 lock pattern")

    def test_g1_pattern_must_come_from_the_locking_branch(self) -> None:
        exempt = '              lean/pkg/*) ;;\n              CONSTITUTION.md'
        for bad in (CI_GATES.replace("              CONSTITUTION.md", exempt),
                    CI_GATES.replace("  g1-spec-lock:", "  other-job:"),
                    CI_GATES.replace('violations+=("$file")', ":"),
                    CI_GATES.replace("*Spec.lean", "[A-Z]*Spec.lean")):
            with self.subTest(bad):
                with self.assertRaises(sm.ManifestError):
                    sm.parse_g1_patterns(bad)

    def test_real_inputs_on_this_tree_are_readable(self) -> None:
        def read(path: str) -> str:
            return (REPO_ROOT / path).read_text(encoding="utf-8")
        locked = sm.parse_locked_specs(read(sm.FORMALIZATION))
        patterns = sm.parse_g1_patterns(read(sm.CI_GATES))
        merkle = "lean/domain-merkle/DomainMerkle/DomainMerkleSpec.lean"
        self.assertIn(merkle, locked)
        self.assertTrue(all(sm.shell_match(path, patterns) for path in locked))
        self.assertFalse(sm.shell_match(merkle.replace("Spec", "Proofs"), patterns))
        # Each §5 row must satisfy §5's formula: S(h) = floor(C*h / (h+K)), subsidy = S(h) - S(h-1).
        cap, period = 21_000_000 * 10**8, 10 * 262_980
        anchors = sm.parse_emission_anchors(read(sm.WAVE2))
        self.assertIn("18446744073709551615", anchors)
        for text, (subsidy, supply) in anchors.items():
            h = int(text)
            total = cap * h // (h + period)
            before = cap * (h - 1) // (h - 1 + period) if h else 0
            self.assertEqual((int(subsidy), int(supply)), (total - before, total), h)

    def test_listed_file_that_is_not_a_spec_file_fails(self) -> None:
        proofs = "lean/pkg/Pkg/DemoProofs.lean"
        self.files[sm.REGISTRY] = registry([proofs])
        self.commit()
        self.assert_fails("is not a *Spec.lean file")

    # Emission anchors

    def test_emission_spec_without_an_anchor_file_fails(self) -> None:
        self.files[EMISSION] = "def e : Nat := 1\n"
        reason = "holds the wave2 §5 emission anchors"
        self.files[sm.REGISTRY] = registry([EMISSION])
        self.commit()
        self.assert_fails(reason)
        self.files[sm.REGISTRY] = registry([EMISSION], ["vectors/emission.json"])
        zero = '{"h": "0", "subsidyAtHeight": "0", "scheduledSupplyAfter": "0"}'
        for label, body in (
            ("missing anchor", f"[{zero}]"),
            ("wrong value", ANCHORS_JSON.replace("798539509", "798539508")),
            ("JSON numbers", ANCHORS_JSON.replace('"798539509"', "798539509")),
            ("contradicting row", ANCHORS_JSON.replace(
                "[\n", '[\n  {"h": "1", "subsidyAtHeight": "5", "scheduledSupplyAfter": "5"},\n')),
            ("not JSON", "h,subsidy\n"),
        ):
            with self.subTest(label):
                self.files["vectors/emission.json"] = body
                self.commit()
                self.assert_fails(reason)

    def test_emission_spec_with_its_anchor_file_passes(self) -> None:
        self.files[EMISSION] = "def e : Nat := 1\n"
        self.files[sm.REGISTRY] = registry([EMISSION], ["vectors/emission.json"])
        self.files["vectors/emission.json"] = ANCHORS_JSON
        self.closure = {EMISSION}
        self.commit()
        self.assertIn("vectors/emission.json", self.paths())

    # Lake packages

    def test_package_without_lake_configuration_fails(self) -> None:
        del self.files["lean/pkg/lakefile.lean"]
        self.commit()
        self.assert_fails("lean/pkg has no Lake configuration file")

    def test_spec_outside_every_package_fails(self) -> None:
        del self.files["lean/pkg/lakefile.lean"], self.files["lean/pkg/lean-toolchain"]
        self.commit()
        self.assert_fails("is in no Lake package")

    def test_package_with_two_lake_configurations_fails(self) -> None:
        self.files["lean/pkg/lakefile.toml"] = 'name = "pkg"\n'
        self.commit()
        self.assert_fails("lean/pkg has more than one Lake configuration file")

    def test_package_without_lean_toolchain_fails(self) -> None:
        del self.files["lean/pkg/lean-toolchain"]
        self.commit()
        self.assert_fails("lean/pkg has no lean-toolchain")

    def test_package_rules_apply_to_imported_packages(self) -> None:
        self.closure = {SPEC, "lean/dep/Dep.lean"}
        self.files["lean/dep/Dep.lean"] = "def d : Nat := 1\n"
        self.files["lean/dep/lakefile.lean"] = lakefile("dep", "Dep")
        self.commit()
        self.assert_fails("lean/dep has no lean-toolchain")
        self.files["lean/dep/lean-toolchain"] = "leanprover/lean4:v4.0.0\n"
        self.commit()
        self.assert_fails("pin different Lean toolchains")
        self.files["lean/dep/lean-toolchain"] = TOOLCHAIN
        self.commit()
        self.assertEqual([p for p in self.paths() if p.startswith("lean/dep/")],
                         ["lean/dep/Dep.lean", "lean/dep/lakefile.lean", "lean/dep/lean-toolchain"])

    def test_toolchain_that_is_not_an_official_release_fails(self) -> None:
        for pin in ("stable\n", "someone/lean4:v4.36.0\n", "leanprover/lean4:nightly-2026-12-01\n"):
            with self.subTest(pin):
                self.files["lean/pkg/lean-toolchain"] = pin
                self.commit()
                self.assert_fails("does not name an official Lean release")

    # Listed entries

    def test_listed_path_that_is_not_in_the_tree_fails(self) -> None:
        self.files[sm.REGISTRY] = registry([SPEC], ["vectors/none.json"])
        self.commit()
        self.assert_fails('"vectors/none.json" is not a file in the commit tree')

    def test_symlink_entry_fails(self) -> None:
        self.files[sm.REGISTRY] = registry([SPEC], ["vectors/link.json"])
        (self.repo / "vectors").mkdir()
        (self.repo / "vectors/link.json").symlink_to("../CONSTITUTION.md")
        self.commit()
        self.assert_fails("not a regular file (Git mode 120000)")

    def test_submodule_entry_fails(self) -> None:
        self.files[sm.REGISTRY] = registry([SPEC], ["vectors/sub"])
        self.commit()
        self.git("update-index", "--add", "--cacheinfo",
                 f"160000,{self.git('rev-parse', 'HEAD')},vectors/sub")
        self.git("commit", "-q", "-m", "submodule")
        self.assert_fails("not a regular file (Git mode 160000)")

    def test_control_byte_in_path_fails(self) -> None:
        for byte in ("\x01", "\t", "\x1f", "\x7f"):
            with self.subTest(repr(byte)):
                path = f"vectors/a{byte}b.json"
                self.files[sm.REGISTRY] = registry([SPEC], [path])
                self.files[path] = "{}\n"
                self.commit()
                self.assert_fails("contains a control byte")

    def test_duplicate_path_fails(self) -> None:
        self.files["vectors/a.json"] = "{}\n"
        for specs, vectors in (([SPEC, SPEC], []), ([SPEC], ["vectors/a.json"] * 2),
                               ([SPEC], ["CONSTITUTION.md"]), ([SPEC], [SPEC])):
            with self.subTest(specs=specs, vectors=vectors):
                self.files[sm.REGISTRY] = registry(specs, vectors)
                self.commit()
                self.assert_fails("duplicate path")

    def test_duplicate_tree_entry_fails(self) -> None:
        # `git cat-file blob <commit>:<path>` would read the first entry, `ls-tree` lists both.
        self.commit()
        blobs = [self.git("rev-parse", f"HEAD:{p}") for p in ("CONSTITUTION.md", SPEC)]
        listing = "".join(f"100644 blob {oid}\ta.json\0" for oid in blobs)
        tree = subprocess.run(["git", "-C", str(self.repo), "mktree", "-z"], input=listing,
                              check=True, capture_output=True, text=True).stdout.strip()
        self.assert_fails('duplicate path "a.json" in the commit tree', "generate", "--commit",
                          self.git("commit-tree", tree, "-m", "duplicate"))

    def test_git_environment_cannot_redirect_the_repository(self) -> None:
        self.commit()
        first = self.generate()
        self.assertEqual(first[0], 0, first[2])
        with tempfile.TemporaryDirectory() as other:
            subprocess.run(["git", "init", "-q", other], check=True, capture_output=True)
            for name in ("GIT_DIR", "GIT_OBJECT_DIRECTORY", "GIT_COMMON_DIR"):
                with self.subTest(name), patch.dict(os.environ, {name: f"{other}/.git"}):
                    self.assertEqual(self.generate(), first)

    def test_closure_without_the_listed_spec_fails(self) -> None:
        self.closure = {"lean/pkg/Pkg/DemoProofs.lean"}
        self.commit()
        self.assert_fails("does not contain every listed spec")

    def test_unknown_commit_fails(self) -> None:
        self.commit()
        self.assert_fails("rev-parse failed", "generate", "--commit", "no-such-rev")


class ExportTests(ManifestCase):
    def test_tracked_lake_output_fails(self) -> None:
        self.files["lean/pkg/.lake/build/lib/lean/Pkg/DemoSpec.olean"] = "planted"
        self.commit()
        self.assert_fails("tracked Lake build output")

    def test_missing_lake_fails(self) -> None:
        self.commit()
        real = subprocess.run

        def without_lake(command, **kwargs):
            if command[0] == "lake":
                raise FileNotFoundError("lake")
            return real(command, **kwargs)
        with patch.object(sm.subprocess, "run", side_effect=without_lake):
            self.assert_fails("lake not found")

    def test_resolved_toolchain_that_is_not_the_pinned_release_fails(self) -> None:
        self.commit()

        def tool(command, _cwd, _env):
            if command == ["lake", "env"]:
                return "LEAN_SYSROOT=/x\nLEAN_SRC_PATH=/x\nLEAN_PATH=/x\n"
            return "Lean (version 4.0.0, x86_64-unknown-linux-gnu, commit abc, Release)\n"
        with patch.object(sm, "run_lean_tool", side_effect=tool):
            self.assert_fails("but the resolved toolchain is")

    def test_caller_overrides_do_not_reach_lake(self) -> None:
        self.commit()
        seen: list[dict[str, str]] = []

        def tool(_command, _cwd, env):
            seen.append(env)
            raise sm.ManifestError("stop")
        overrides = {"ELAN_TOOLCHAIN": "other", "LEAN_PATH": "/x", "LAKE_NO_CACHE": "false",
                     "LAKE_ARTIFACT_CACHE": "true", "LAKE_CONFIG": "/x", "LAKE_PKG_URL_MAP": "{}"}
        with patch.dict(os.environ, overrides), \
                patch.object(sm, "run_lean_tool", side_effect=tool):
            self.assert_fails("stop")
        env = seen[0]
        self.assertEqual({k: env.get(k) for k in overrides if k != "LAKE_CONFIG"},
                         {"ELAN_TOOLCHAIN": None, "LEAN_PATH": None, "LAKE_NO_CACHE": "true",
                          "LAKE_ARTIFACT_CACHE": "false", "LAKE_PKG_URL_MAP": None})
        self.assertFalse(Path(env["LAKE_CONFIG"]).exists())
        self.assertNotEqual(env["LAKE_CONFIG"], "/x")

    def test_ambiguous_or_misplaced_module_fails(self) -> None:
        self.commit()
        commit = sm.Commit(self.repo, "HEAD")
        with tempfile.TemporaryDirectory() as temp:
            top = Path(os.path.realpath(temp))
            root = top / "export"
            one, two, outside = root / "lean/pkg/one", root / "lean/pkg/two", top / "outside"
            for folder in (one, two, outside):
                (folder / "Pkg").mkdir(parents=True)
            source = root / "lean/pkg"

            def lake(sources: list[Path], oleans: list[Path]) -> sm.LakeEnv:
                return sm.LakeEnv(root, source, {}, "lean", top / "sysroot", sources, oleans)

            with patch.object(sm, "run_lean_tool", return_value=""):
                with self.assertRaisesRegex(sm.ManifestError, "resolves to 0 files"):
                    sm.compiled_closure(lake([source], [one]), [SPEC], commit)
                for folder in (one, two, outside):
                    (folder / "Pkg/DemoSpec.olean").write_bytes(b"")
                self.assertEqual(sm.compiled_closure(lake([source], [one]), [SPEC], commit),
                                 {("lean/pkg", "Pkg/DemoSpec")})
                with self.assertRaisesRegex(sm.ManifestError, "resolves to 2 files"):
                    sm.compiled_closure(lake([source], [one, two]), [SPEC], commit)
                with self.assertRaisesRegex(sm.ManifestError, "outside the clean export"):
                    sm.compiled_closure(lake([source], [outside]), [SPEC], commit)
            for sources in ([], [source, root / "lean"]):
                with self.assertRaisesRegex(sm.ManifestError, "exactly one Lean source root"):
                    sm.module_of(SPEC, lake(sources, []), commit)

    def test_changed_or_removed_export_fails(self) -> None:
        self.commit()
        commit = sm.Commit(self.repo, "HEAD")
        with tempfile.TemporaryDirectory() as temp:
            commit.export(Path(temp))
            commit.require_unchanged(Path(temp))
            (Path(temp) / SPEC).write_text("def demo : Nat := 2\n")
            with self.assertRaisesRegex(sm.ManifestError, "changed in the clean export"):
                commit.require_unchanged(Path(temp))
            (Path(temp) / SPEC).unlink()
            with self.assertRaises(OSError):  # main() reports it and exits 1.
                commit.require_unchanged(Path(temp))


class WithLean(ManifestCase):
    """Import resolution by the real pinned toolchain."""

    def setUp(self) -> None:
        if shutil.which("lake") is None:
            if os.environ.get("LEAN_CHECK_REQUIRE_LAKE") == "1":
                self.fail("LEAN_CHECK_REQUIRE_LAKE=1 but lake is not on PATH")
            self.skipTest("lake not on PATH")
        super().setUp()

    def test_every_finished_consensus_spec_can_be_admitted(self) -> None:
        """A locked spec can wait for its admission. Rehearse it, so that nothing else blocks it then."""
        listed = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files", "-z", "CONSTITUTION.md", "rfcs", "lean", "vectors", sm.CI_GATES],
            check=True, capture_output=True, text=True).stdout.split("\0")[:-1]
        self.files = {path: (REPO_ROOT / path).read_bytes().decode() for path in listed}
        specs = sorted(path for path in sm.parse_locked_specs(self.files[sm.FORMALIZATION])
                       if path.startswith(("lean/consensus-rules/", "lean/wire-codec/", "lean/domain-merkle/"))
                       or path.endswith("/EmissionSpec.lean"))
        self.assertLessEqual(set(sm.parse_registry(self.files[sm.REGISTRY])["consensus_spec_files"]), set(specs))
        self.files[sm.REGISTRY] = registry(specs, CONSENSUS_VECTORS)
        self.commit()
        self.assertLessEqual({*sm.FIXED_MEMBERS, *specs, *CONSENSUS_VECTORS}, set(self.paths()))

    def add_top_package(self, imports: str) -> None:
        """A second package `top` whose spec is the listed one; `pkg` becomes its dependency."""
        top = "lean/top/Top/MainSpec.lean"
        self.files[top] = imports
        self.files["lean/top/lakefile.lean"] = lakefile("top", "Top", "pkg")
        self.files["lean/top/lean-toolchain"] = TOOLCHAIN
        self.files[sm.REGISTRY] = registry([top])
        self.files[sm.FORMALIZATION] = formalization({"lean/top": [top], "lean/pkg": [SPEC]})

    def test_closure_follows_imports_across_packages_and_omits_the_rest(self) -> None:
        # The comments must not count as imports, and /- -/ before an import must not hide it.
        self.add_top_package("/- import Pkg.DemoProofs -/ import Pkg.Middle\n-- import Pkg.Unused\n")
        self.files["lean/pkg/Pkg/Middle.lean"] = "import Lean.Data.Json\nimport Pkg.DemoSpec\n"
        self.files["lean/pkg/Pkg/Unused.lean"] = ""
        self.commit()
        first = self.generate()
        self.assertEqual(self.paths(), [
            "CONSTITUTION.md",
            "lean/consensus-registry.yaml",
            "lean/pkg/Pkg/DemoSpec.lean",
            "lean/pkg/Pkg/Middle.lean",
            "lean/pkg/lakefile.lean",
            "lean/pkg/lean-toolchain",
            "lean/top/Top/MainSpec.lean",
            "lean/top/lakefile.lean",
            "lean/top/lean-toolchain",
            "rfcs/specs/wave2-tier1-consensus.md",
        ])
        self.assertEqual(self.generate(), first)

    def test_module_system_private_and_meta_imports_are_included(self) -> None:
        self.files[SPEC] = "module\nimport Pkg.B\npublic import Pkg.C\nmeta import Pkg.D\n"
        for name in "BCD":
            self.files[f"lean/pkg/Pkg/{name}.lean"] = "module\n"
        self.commit()
        self.assertEqual([p for p in self.paths() if "/Pkg/" in p],
                         ["lean/pkg/Pkg/B.lean", "lean/pkg/Pkg/C.lean", "lean/pkg/Pkg/D.lean", SPEC])

    def test_import_that_cannot_be_resolved_fails(self) -> None:
        self.files[SPEC] = "import Nowhere\n"
        self.commit()
        self.assert_fails("unknown module prefix 'Nowhere'")

    def test_import_of_an_untracked_module_fails(self) -> None:
        self.files[SPEC] = "import Pkg.Missing\n"
        self.commit()
        (self.repo / "lean/pkg/Pkg/Missing.lean").write_text("")  # In the working tree only.
        self.assert_fails("neither a tracked file nor part of the pinned Lean release")

    def test_import_of_a_module_the_release_does_not_ship_fails(self) -> None:
        self.files[SPEC] = "import Lean.NoSuchModule\n"
        self.commit()
        self.assert_fails("neither a tracked file nor part of the pinned Lean release")

    def test_import_through_a_symlink_fails(self) -> None:
        self.files[SPEC] = "import Pkg.Link\n"
        (self.repo / "lean/pkg/Pkg").mkdir(parents=True)
        (self.repo / "lean/pkg/Pkg/Link.lean").symlink_to("DemoProofs.lean")
        self.commit()
        self.assert_fails("not a regular file (Git mode 120000)")

    def test_import_from_an_external_lake_package_fails(self) -> None:
        # `ext` is a real Git dependency, which Lake clones under .lake/packages.
        self.require_external_package(lakefile("ext", "Ext"))
        self.files[SPEC] = "import Ext\n"
        self.commit()
        self.assert_fails("lean/pkg/.lake/packages/ext/Ext.lean")

    def require_external_package(self, config: str) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        ext = Path(temp.name)
        (ext / "Ext.lean").write_text("def ext : Nat := 1\n")
        (ext / "lakefile.lean").write_text(config, encoding="utf-8")
        (ext / "lean-toolchain").write_text(TOOLCHAIN)
        for args in (["init", "-q", "-b", "main"], ["add", "-A"],
                     ["-c", "user.name=F", "-c", "user.email=t@example.org",
                      "-c", "commit.gpgsign=false", "commit", "-q", "-m", "ext"]):
            subprocess.run(["git", "-C", temp.name, *args], check=True, capture_output=True)
        self.files["lean/pkg/lakefile.lean"] = lakefile("pkg", "Pkg").replace(
            "package pkg\n", f'package pkg\nrequire ext from git "{ext.as_uri()}" @ "main"\n')

    # Without the export check, both cases exit 0 with a manifest that omits Pkg/Dep.lean.
    REWRITE = """
run_cmd do
  let p := (← IO.currentDir) / "Pkg" / "DemoSpec.lean"
  IO.FS.writeFile p "def demo : Nat := 1\\n"
"""

    def test_unlisted_dependency_lakefile_that_rewrites_a_spec_fails(self) -> None:
        self.files[SPEC] = "import Pkg.Dep\ndef demo : Nat := dep\n"
        self.files["lean/pkg/Pkg/Dep.lean"] = "def dep : Nat := 1\n"
        self.files["lean/pkg/lakefile.lean"] = lakefile("pkg", "Pkg", "dep")
        self.files["lean/dep/lakefile.lean"] = lakefile("dep", "Dep")
        self.files["lean/dep/lean-toolchain"] = TOOLCHAIN
        self.files["lean/dep/Dep.lean"] = ""
        self.commit()
        self.assertIn("lean/pkg/Pkg/Dep.lean", self.paths())
        self.files["lean/dep/lakefile.lean"] += self.REWRITE
        self.commit()
        self.assert_fails(f'"{SPEC}" changed in the clean export')

    def test_external_package_lakefile_that_rewrites_a_spec_fails(self) -> None:
        self.files[SPEC] = "import Pkg.Dep\ndef demo : Nat := dep\n"
        self.files["lean/pkg/Pkg/Dep.lean"] = "def dep : Nat := 1\n"
        self.require_external_package(lakefile("ext", "Ext") + self.REWRITE)
        self.commit()
        self.assert_fails(f'"{SPEC}" changed in the clean export')

    def test_dependency_that_builds_another_packages_files_fails(self) -> None:
        # `pkg` compiles sources from lean/other, so pkg's lakefile would go unlisted.
        self.add_top_package("import Other\n")
        self.files["lean/pkg/lakefile.lean"] = lakefile(
            "pkg", "Other", extra=' where\n  srcDir := "../other"')
        self.files["lean/other/Other.lean"] = "def other : Nat := 1\n"
        self.files["lean/other/lakefile.lean"] = lakefile("other", "Other")
        self.files["lean/other/lean-toolchain"] = TOOLCHAIN
        self.commit()
        self.assert_fails("disagree on: lean/other/Other, lean/pkg/Other")

    def test_closures_that_disagree_fail(self) -> None:
        self.files[SPEC] = "import Pkg.Dep\n"
        self.files["lean/pkg/Pkg/Dep.lean"] = ""
        self.commit()
        real = sm.source_closure
        with patch.object(sm, "source_closure",
                          side_effect=lambda *a: real(*a) - {"lean/pkg/Pkg/Dep.lean"}):
            self.assert_fails("disagree on: lean/pkg/Pkg/Dep")

    def test_caller_environment_cannot_redirect_resolution(self) -> None:
        self.commit()
        first = self.generate()
        self.assertEqual(first[0], 0, first[2])
        with patch.dict(os.environ, {"LEAN_SRC_PATH": "/nowhere", "LEAN_PATH": "/nowhere",
                                     "LEAN_SYSROOT": "/nowhere"}):
            self.assertEqual(self.generate(), first)


if __name__ == "__main__":
    unittest.main()
