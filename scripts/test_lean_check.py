"""Run python3 -I scripts/test_lean_check.py.

Tests that read a lakefile.lean need `lake` on PATH, and the end-to-end replay test also
needs a working bwrap sandbox. The replay job runs them with LEAN_CHECK_REQUIRE_LAKE=1,
which turns a missing `lake` or sandbox into an error instead of a skip.
"""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

# As in lean_check.py: nothing unlocked in this folder may run here.
with tempfile.TemporaryDirectory() as alone:
    Path(alone, "lean_check.py").symlink_to(Path(__file__).resolve().with_name("lean_check.py"))
    sys.path.insert(0, alone)
    import lean_check as m
    sys.path.remove(alone)

TOOLCHAIN = (Path(__file__).resolve().parents[1] / "lean/CoreLemmas/lean-toolchain").read_text()
HEADER = "import Lake\nopen Lake DSL\n\npackage pkg\n\n"
HAVE_LAKE = shutil.which("lake") is not None
if not HAVE_LAKE and os.environ.get("LEAN_CHECK_REQUIRE_LAKE") == "1":
    raise RuntimeError("LEAN_CHECK_REQUIRE_LAKE=1 but `lake` is not on PATH")
needs_lake = unittest.skipUnless(HAVE_LAKE, "lake not on PATH")


def sandbox_works() -> bool:
    try:
        return subprocess.run(["bwrap", "--unshare-all", "--ro-bind", "/", "/", "true"],
                              capture_output=True).returncode == 0
    except OSError:
        return False


HAVE_SANDBOX = HAVE_LAKE and sandbox_works()
if not HAVE_SANDBOX and os.environ.get("LEAN_CHECK_REQUIRE_LAKE") == "1":
    raise RuntimeError("LEAN_CHECK_REQUIRE_LAKE=1 but bwrap cannot start a sandbox")
needs_sandbox = unittest.skipUnless(HAVE_SANDBOX, "lake or a working bwrap sandbox missing")


def touch(root: Path, *paths: str) -> None:
    """Create empty files; each .olean is dated a second later, as a real build would be."""
    for p in paths:
        (root / p).parent.mkdir(parents=True, exist_ok=True)
        (root / p).write_text("")
        if p.endswith(".olean"):
            later = (root / p).stat().st_mtime + 1
            os.utime(root / p, (later, later))


def lakefile(pkg: Path, body: str) -> None:
    (pkg / "lean-toolchain").write_text(TOOLCHAIN)  # elan picks the pinned toolchain
    (pkg / "lakefile.lean").write_text(HEADER + body)


LAKEFILE_TOML = """
defaultTargets = ["Pkg", "axioms"]

[[lean_lib]]
name = "Pkg"

[[lean_exe]]
name = "axioms"
root = "Axioms"

[[lean_exe]]
name = "«export-vectors»"
root = "ExportVectors"
"""

LAKEFILE = """
@[default_target]
lean_lib Pkg where
  roots := #[`Pkg]

@[default_target]
lean_exe axioms where
  root := `Axioms
  supportInterpreter := true

lean_exe «export-vectors» where
  root := `ExportVectors
"""


# Elaborating a proof file runs its `run_cmd`s. PLANT adds a theorem without a kernel check, and
# compile_over puts another module's compiled file under .lake (reviews of #598).
SPEC = "def Stmt : Prop := ∀ n : Nat, n + 0 = n\n"
PROOF = "import Pkg.MySpec\ntheorem t : Stmt := fun _ => rfl\n"
PLANT = """
open Lean Elab Command in
run_cmd liftCoreM <| withOptions (·.setBool `debug.skipKernelTC true) <| addDecl (.thmDecl
  {{ name := `{name}, levelParams := [], type := mkConst ``{type}, value := mkConst ``True.intro }})
"""
# Like `lake exe axioms`: passes if the theorem t rests on no axiom, as far as Lean's report shows.
AXIOM_REPORT = """import Lean
open Lean
abbrev EnvM := StateM Environment
instance : MonadEnv EnvM := ⟨get, modify⟩
def main : IO UInt32 := do
  initSearchPath (← findSysroot)
  let env ← importModules #[{ module := `Pkg }] {}
  let used := (collectAxioms `t : EnvM (Array Name)).run' env
  return if env.contains `t && used.isEmpty then 0 else 1
"""


def compile_over(module: str, text: str) -> str:
    return f"""
open Lean Elab Command in
run_cmd do
  let olean := (← IO.currentDir) / ".lake/build/lib/lean/{module}.olean"
  IO.FS.createDirAll olean.parent.get!
  IO.FS.writeFile ".lake/other.lean" {json.dumps(text, ensure_ascii=False)}
  let lean ← IO.appPath
  let r ← IO.Process.output
    {{ cmd := lean.toString, args := #["-o", olean.toString, ".lake/other.lean"] }}
  unless r.exitCode == 0 do throwError r.stdout ++ r.stderr
"""


class CoverageTests(unittest.TestCase):
    def test_all_modules_built(self):
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "AxiomCheck.lean", "Axioms.lean", "ExportVectors.lean", "Pkg.lean",
                  "Pkg/Spec.lean", ".lake/packages/Dep/Dep.lean",
                  ".lake/build/lib/lean/Pkg.olean", ".lake/build/lib/lean/Pkg/Spec.olean",
                  ".lake/build/lib/lean/Axioms.olean", ".lake/build/lib/lean/ExportVectors.olean")
            (pkg / "lakefile.toml").write_text(LAKEFILE_TOML)
            (pkg / "AxiomCheck.lean").write_text("import Pkg\n#print axioms Pkg.t\n")
            self.assertEqual(m.uncovered(pkg), [])
            libs, exes = m.split_modules(pkg)
            self.assertEqual(set(libs), {Path("Pkg.lean"), Path("Pkg/Spec.lean")})
            self.assertEqual(set(exes), {Path("Axioms.lean"), Path("ExportVectors.lean")})

    def test_exe_root_is_still_covered(self):
        # DeepSeek and Muse reviews on e6a729d: naming a module as a lean_exe root must not
        # take it out of coverage (or replay, see replay()).
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "Pkg.lean", "Pkg/Proof.lean", ".lake/build/lib/lean/Pkg.olean")
            (pkg / "lakefile.toml").write_text('[[lean_exe]]\nname = "x"\nroot = "Pkg.Proof"\n')
            self.assertEqual(m.uncovered(pkg), ["Pkg/Proof.lean"])

    def test_exe_roots_toml(self):
        cases = [
            (LAKEFILE_TOML, {("Axioms",), ("ExportVectors",)}),
            ("[[lean_exe]]\nname = 'axioms'\nroot = 'Axioms'\n", {("Axioms",)}),
            ('[[lean_exe]]\nname = "Axioms"\n', {("Axioms",)}),
            ('[[lean_exe]]\nname = "tool"\nroot = "Pkg.«my-tool»"\n', {("Pkg", "my-tool")}),
            ('[[lean_lib]]\nname = "Pkg"\nroot = "Pkg.Orphan"\n', set()),
        ]
        for text, roots in cases:
            with self.subTest(text=text), tempfile.TemporaryDirectory() as d:
                (Path(d) / "lakefile.toml").write_text(text)
                self.assertEqual(m.exe_roots(Path(d)), roots)

    def test_lean_name(self):
        self.assertEqual(m.lean_name("Pkg.«my-tool».X"), ("Pkg", "my-tool", "X"))
        self.assertEqual(m.lean_name("«export-vectors»"), ("export-vectors",))
        # Richard's Gemini review on c2218cc: «A.B» is the file A.B.lean, not A/B.lean
        self.assertEqual(m.lean_name("«A.B»"), ("A.B",))
        self.assertNotEqual(m.lean_name("«A.B»"), m.lean_name("A.B"))
        for bad in ["", "Pkg.", ".Pkg", "Pkg..X", "«open", "Pkg.«a»b", "«»", "«..».X",
                    "«.»", "«a/b»"]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                m.lean_name(bad)

    @needs_lake
    def test_exe_roots_follow_lake_syntax(self):
        # Cases 6-9 are the Gemini review cases on 53b0714: a string holding `root :=`, a
        # string holding a whole `lean_exe` block, a same-line attribute and a hierarchical
        # «» name. Lake reads each one as `lake build` does.
        cases = [
            (LAKEFILE, {("Axioms",), ("ExportVectors",)}),
            ("/-\n  root := `Pkg.Orphan\n-/\n-- root := `Pkg.Other\n", set()),
            ("lean_exe Axioms\n", {("Axioms",)}),
            ("lean_exe «export-vectors» where root := `«ExportVectors»\n", {("ExportVectors",)}),
            ('lean_exe tool where\n  moreLeanArgs := #["--x"]\n  root := `Tool\n', {("Tool",)}),
            ('lean_exe axioms where\n  moreLinkArgs := #["note: root := Pkg.Orphan"]\n'
             "  root := `Axioms\n", {("Axioms",)}),
            ('def doc := "\nlean_exe fake where\n  root := `Pkg.Orphan\n"\n', set()),
            ("@[default_target] lean_exe axioms where\n  root := `Axioms\n", {("Axioms",)}),
            ("lean_exe tool where\n  root := `Pkg.«my-tool»\n", {("Pkg", "my-tool")}),
            ('def raw := r#"/-"#\nlean_exe tool where\n  root := `Tool\n', {("Tool",)}),
        ]
        for text, roots in cases:
            with self.subTest(text=text), tempfile.TemporaryDirectory() as d:
                lakefile(Path(d), text)
                self.assertEqual(m.exe_roots(Path(d)), roots)
                # Lake keeps a compiled lakefile in .lake/config and would trust one it finds.
                self.assertFalse((Path(d) / ".lake").exists())

    @needs_lake
    def test_unloadable_lakefile_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "Pkg.lean", ".lake/build/lib/lean/Pkg.olean")
            (pkg / "lean-toolchain").write_text(TOOLCHAIN)
            (pkg / "lakefile.lean").write_text("lean_exe axioms where\n  root := `Axioms\n")
            self.assertEqual(m.main([d]), 1)

    def test_both_lakefiles_fail_closed(self):
        # Muse and DeepSeek reviews on 3d37620: Lake loads lakefile.lean when both exist
        # (`lake translate-config` logs "both present; using lakefile.lean"), so a
        # lakefile.toml beside it could name a proof module as an exe root and hide it.
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "Pkg.lean", "Pkg/Proof.lean", ".lake/build/lib/lean/Pkg.olean")
            lakefile(pkg, "lean_lib Pkg\n")
            (pkg / "lakefile.toml").write_text('[[lean_exe]]\nname = "hide"\nroot = "Pkg.Proof"\n')
            with self.assertRaises(ValueError):
                m.exe_roots(pkg)
            self.assertEqual(m.main([d]), 1)

    def test_missing_lake_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "Pkg.lean", ".lake/build/lib/lean/Pkg.olean")
            lakefile(pkg, "lean_lib Pkg\n")
            path = os.environ.get("PATH", "")
            os.environ["PATH"] = ""
            try:
                self.assertEqual(m.main([d]), 1)
            finally:
                os.environ["PATH"] = path

    @needs_lake
    def test_commented_root_does_not_hide_a_module(self):
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "Pkg.lean", "Pkg/Orphan.lean", ".lake/build/lib/lean/Pkg.olean")
            lakefile(pkg, "/-\n  root := `Pkg.Orphan\n-/\n")
            self.assertEqual(m.uncovered(pkg), ["Pkg/Orphan.lean"])

    @needs_sandbox
    def test_replay_accepts_standard_axioms_and_rejects_others(self):
        # End to end: lake build, export and `lake check --paranoid` on a scratch package.
        # Muse and DeepSeek reviews on e6a729d asked for both branches, and for an exe root.
        clean = "theorem t (p : Prop) (h : p) : p ∨ False := Or.inl h\n"
        bad = "axiom myAx : False\ntheorem u : 1 = 2 := myAx.elim\n"
        exe = 'def main : IO Unit := IO.println "x"\n'
        # DeepSeek review on 86fcf9a: `sorry` (sorryAx), and a proof carried by a `def` in an
        # exe root, are rejected too.
        sorry = "theorem s : 1 = 2 := by sorry\n"
        def_proof = "def d : 1 = 2 := by sorry\n"
        cases = [
            ({"Pkg.lean": clean, "Tool.lean": exe}, 0),
            ({"Pkg.lean": bad, "Tool.lean": exe}, 1),
            ({"Pkg.lean": clean, "Tool.lean": bad + exe}, 1),
            ({"Pkg.lean": sorry, "Tool.lean": exe}, 1),
            ({"Pkg.lean": clean, "Tool.lean": def_proof + exe}, 1),
            ({"Pkg.lean": clean + "def _bad : False := by sorry\n", "Tool.lean": exe}, 1),
            # Richard's Gemini review on c2218cc: code the external checkers never see
            ({"Pkg.lean": clean + "unsafe def u : Nat := 0\n", "Tool.lean": exe}, 1),
            ({"Pkg.lean": clean + "def impl (n : Nat) : Nat := n\n"
              "@[implemented_by impl] def f (n : Nat) : Nat := n + 1\n", "Tool.lean": exe}, 1),
            ({"Pkg.lean": clean + '@[extern "c_f"] def g (n : Nat) : Nat := n\n',
              "Tool.lean": exe}, 1),
            ({"Pkg.lean": clean, "Tool.lean": "unsafe def u : Nat := 0\n" + exe}, 1),
            # ...but Lean's own `C.ctorIdx` (implemented by the unsafe `C.ctorIdx._impl`) is fine
            ({"Pkg.lean": clean + "inductive C where\n  | a | b\n", "Tool.lean": exe}, 0),
            # DeepSeek on c389482: an unsafe `_impl` that no `I.ctorIdx` is implemented by fails
            ({"Pkg.lean": clean + "inductive P : Prop where\n  | a | b\n"
              "unsafe def P.ctorIdx._impl : Nat := 0\n", "Tool.lean": exe}, 1),
            # Richard's Gemini review on 2ce5de0: a hand-written pair for a Prop inductive,
            # with an unsafe `ctorIdx` and an @[extern] `_impl`, fails too
            ({"Pkg.lean": clean + "inductive Q : Prop where\n  | a | b\n"
              '@[extern "c_f"] unsafe def Q.ctorIdx._impl : Nat := 0\n'
              "@[implemented_by Q.ctorIdx._impl] unsafe def Q.ctorIdx : Nat := Q.ctorIdx\n",
              "Tool.lean": exe}, 1),
            # Richard's Gemini review on 010fb42: with genCtorIdx off, a hand-written pair
            # whose _impl runs other code fails
            ({"Pkg.lean": clean + "set_option genCtorIdx false in\n"
              "inductive B : Type where\n  | x | y\n"
              "unsafe def B.ctorIdx._impl (n : Nat) : Nat := n + 999\n"
              "@[implemented_by B.ctorIdx._impl] def B.ctorIdx (n : Nat) : Nat := n\n",
              "Tool.lean": exe}, 1),
        ]
        for files, expected in cases:
            with self.subTest(files=files), tempfile.TemporaryDirectory() as d:
                pkg = Path(d)
                lakefile(pkg, "@[default_target]\nlean_lib Pkg\n\n"
                         "@[default_target]\nlean_exe tool where\n  root := `Tool\n")
                for name, text in files.items():
                    (pkg / name).write_text(text)
                subprocess.run(["lake", "build"], cwd=pkg, check=True, capture_output=True)
                self.assertEqual(m.main([d, "--paranoid"]), expected)

    def judged(self, files: dict[str, str], dep: str | None = None,
               vectors: str | None = None) -> tuple[int, str]:
        """Build a package from these files, then the exit code and errors of lean_check.py.

        `vectors` is the committed file for the program ExportVectors.lean.
        """
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d) / "pkg"
            touch(pkg, *files)
            require = 'require dep from "../dep"\n\n' if dep is not None else ""
            lakefile(pkg, require + "@[default_target]\nlean_lib Pkg\n\n"
                     "@[default_target]\nlean_exe axioms where\n  root := `Axioms\n"
                     "  supportInterpreter := true\n"
                     + ("\n@[default_target]\nlean_exe «export-vectors» where\n"
                        "  root := `ExportVectors\n" if "ExportVectors.lean" in files else ""))
            table = {}
            if vectors is not None:
                (Path(d) / "vectors.json").write_text(vectors)
                table = {"pkg": {"export-vectors": str(Path(d) / "vectors.json")}}
            if dep is not None:
                touch(Path(d), "dep/Dep.lean")
                lakefile(Path(d) / "dep", "@[default_target]\nlean_lib Dep\n")
                (Path(d) / "dep/Dep.lean").write_text(dep)
            files = {"Axioms.lean": "def main : IO UInt32 := return 0\n"} | files
            for name, text in files.items():
                (pkg / name).write_text(text)
            subprocess.run(["lake", "build"], cwd=pkg, check=True, capture_output=True)
            for marker in Path(d).glob("*/ran"):
                marker.unlink()
            err = io.StringIO()
            with contextlib.redirect_stderr(err), mock.patch.object(m, "VECTORS", table):
                code = m.main([str(pkg), "--paranoid"])
            if vectors is not None:
                self.assertEqual((Path(d) / "vectors.json").read_text(), vectors)
            self.assertEqual(list(Path(d).glob("*/ran")), [], "unlocked code ran in the checker")
            return code, err.getvalue()

    @needs_sandbox
    def test_a_proof_file_cannot_change_what_is_checked(self):
        # Opus review of #598: the build may write .lake, and the exporter was found through it.
        false_plant = PLANT.format(name="planted", type="False")
        no_export = ("import Lean\ndef LeanExport.dumpEnv (_ : Lean.Environment) "
                     "(_ : List Lean.Name) : IO Unit := pure ()\n")
        weak_proof = ("import Lean\nimport Pkg.MySpec\n"
                      + compile_over("Pkg/MySpec", "def Stmt : Prop := True\n")
                      + PLANT.format(name="t", type="Stmt"))
        own_stmt = ("import Lean\nimport Pkg.Proofs\n" + compile_over(
            "Pkg/Proofs", "def Stmt : Prop := True\ntheorem t : Stmt := trivial\n"))
        cases = {
            "honest": ({"Pkg.lean": PROOF}, 0),
            "unchecked theorem": ({"Pkg.lean": "import Lean\n" + PROOF + false_plant}, 1),
            "own LeanExport": ({"Pkg.lean": "import Lean\n" + PROOF + false_plant
                                + compile_over("LeanExport/Basic", no_export)}, 1),
            "rewritten locked spec": ({"Pkg.lean": weak_proof}, 1),
            "proof with its own copy of the statement": (
                {"Pkg/Proofs.lean": PROOF, "Pkg.lean": own_stmt}, 1),
        }
        for name, (files, expected) in cases.items():
            with self.subTest(name):
                code, err = self.judged({"Pkg/MySpec.lean": SPEC} | files)
                self.assertEqual(code, expected, err)
                self.assertEqual("external checker replay failed" in err, bool(expected), err)

    @needs_sandbox
    def test_an_empty_export_is_refused(self):
        # Second review of #598: `lake check` accepts an empty export of the library modules.
        with tempfile.TemporaryDirectory() as d:
            silent = Path(d) / "silent.lean"
            silent.write_text("def main (_ : List String) : IO Unit := pure ()\n")
            with mock.patch.object(m, "EXPORTER", silent):
                code, err = self.judged({"Pkg/MySpec.lean": SPEC, "Pkg.lean": PROOF})
        self.assertEqual(code, 1, err)
        self.assertIn("wrote nothing", err)

    @needs_sandbox
    def test_a_proof_file_cannot_hide_a_theorem_in_a_required_package(self):
        # That package's own replay builds it without this proof file, so it never sees the theorem.
        planted = "import Lean\nimport Pkg.MySpec\n" + PLANT.format(name="t", type="Stmt")
        hide = compile_over("../../../../../dep/.lake/build/lib/lean/Dep", planted)
        files = {"Pkg/MySpec.lean": SPEC}
        for name, proof, expected in [("honest", "import Dep\n" + PROOF, 0),
                                      ("hidden", "import Lean\nimport Dep\nimport Pkg.MySpec\n" + hide, 1)]:
            with self.subTest(name):
                code, err = self.judged(files | {"Pkg.lean": proof}, "theorem d : True := trivial\n")
                self.assertEqual(code, expected, err)

    @needs_sandbox
    def test_axioms_lean_judges_the_same_files(self):
        # Axioms.lean ties theorems to locked statements, so it must run on the replayed files.
        axioms = """import Lean
open Lean
def main : IO UInt32 := do
  initSearchPath (← findSysroot)
  let env ← importModules #[{ module := `Pkg }] {}
  return if (env.find? `t).any (·.type == mkConst `Stmt) then 0 else 1
"""
        for proof, expected in [(PROOF, 0), (PROOF.replace("Stmt", "∀ n : Nat, n + 0 = n"), 1)]:
            with self.subTest(proof=proof):
                code, err = self.judged({"Pkg/MySpec.lean": SPEC, "Pkg.lean": proof,
                                         "Axioms.lean": axioms})
                self.assertEqual(code, expected, err)

    def test_every_package_but_the_open_challenges_needs_an_audit(self):
        packages = {path.parent for path in m.REPO.glob("lean/*/lakefile.*")}
        self.assertEqual({pkg.name for pkg in packages if not m.needs_audit(pkg)}, {"open-challenges"})
        for pkg in packages:
            self.assertEqual((pkg / "Axioms.lean").is_file(), m.needs_audit(pkg), pkg)

    @needs_lake
    def test_a_package_without_axioms_lean_is_refused(self):
        # Gemini review of #690: an `axioms` program in another file satisfied the lint, and this
        # script skipped the audit.
        for needed in (False, True):
            with self.subTest(needed=needed), tempfile.TemporaryDirectory() as d:
                pkg = Path(d)
                (pkg / "Pkg").mkdir()
                lakefile(pkg, "@[default_target]\nlean_lib Pkg\n\n"
                         "@[default_target]\nlean_exe axioms where\n  root := `Pkg.Axioms\n")
                (pkg / "Pkg.lean").write_text("theorem t : True := trivial\n")
                (pkg / "Pkg/Axioms.lean").write_text("def main : IO UInt32 := return 1\n")
                subprocess.run(["lake", "build"], cwd=pkg, check=True, capture_output=True)
                err = io.StringIO()
                with contextlib.redirect_stderr(err), mock.patch.object(m, "needs_audit", return_value=needed):
                    self.assertEqual(m.main([d, "--paranoid"]), int(needed), err.getvalue())
                self.assertEqual("no Axioms.lean" in err.getvalue(), needed)

    @needs_sandbox
    def test_a_theorem_replaced_on_import_is_refused(self):
        # Reviews of #598 and #600: of two theorems with one name and type, Lean keeps the later
        # module's. Here T and U then prove each other, and the axiom report shows no `sorry`.
        files = {
            "Pkg/MySpec.lean": SPEC,
            "Pkg/A.lean": "theorem T : False := by sorry\n",
            "Pkg/B.lean": "theorem U : False := by sorry\n",
            "Pkg/C.lean": "import Pkg.A\ntheorem U : False := T\n",
            "Pkg/D.lean": "import Pkg.B\ntheorem T : False := U\n",
            "Pkg.lean": "import Pkg.B\nimport Pkg.C\nimport Pkg.D\nimport Pkg.MySpec\n"
                        "theorem t : Stmt := T.elim\n",
            "Axioms.lean": AXIOM_REPORT,
        }
        with mock.patch.object(m, "replay", return_value=0):
            code, err = self.judged(files)
        self.assertEqual(code, 0, "the axiom report alone finds it, so this test shows nothing: " + err)
        code, err = self.judged(files)
        self.assertEqual(code, 1, err)
        self.assertIn("external checker replay failed", err)

    @needs_sandbox
    def test_a_theorem_named_like_an_axiom_is_refused(self):
        # Opus review of #598: the same rule replaces Lean's `sorryAx` by a theorem of that name, so
        # `sorry` no longer shows up as an axiom.
        fake = """import Lean
import Pkg.Dummy
open Lean Elab Command
run_cmd liftCoreM do
  let some ax := (← getEnv).find? ``sorryAx | throwError "no sorryAx"
  let fake : ConstantInfo := .thmInfo
    { name := ``sorryAx, levelParams := ax.levelParams, type := ax.type,
      value := mkConst ``True.intro, all := [``sorryAx] }
  let data : ModuleData :=
    { isModule := false, imports := #[{ module := `Init }], constNames := #[``sorryAx],
      constants := #[fake], extraConstNames := #[], entries := #[] }
  let dir : System.FilePath := ".lake/build/lib/lean/Pkg"
  saveModuleData (dir / "new") `Pkg.Dummy data
  IO.FS.rename (dir / "new") (dir / "Dummy.olean")
"""
        files = {"Pkg/MySpec.lean": SPEC, "Pkg/Dummy.lean": "", "Pkg/Fake.lean": fake,
                 "Pkg.lean": "import Pkg.Fake\nimport Pkg.MySpec\ntheorem t : Stmt := sorry\n",
                 "Axioms.lean": AXIOM_REPORT}
        with mock.patch.object(m, "replay", return_value=0):
            code, err = self.judged(files)
        self.assertEqual(code, 0, "the axiom report alone finds it, so this test shows nothing: " + err)
        code, err = self.judged(files)
        self.assertEqual(code, 1, err)
        self.assertIn("external checker replay failed", err)

    @needs_sandbox
    def test_a_locked_spec_imports_only_locked_files(self):
        # Opus review of #598: MonetarySpec imported an unlocked file, where one `≤` instance
        # made the 21M cap statements true for every supply.
        defs = 'import Lean\nrun_cmd IO.FS.writeFile "ran" ""\ndef zero : Nat := 0\n'
        spec = "import {}\ndef Stmt : Prop := ∀ n : Nat, n + zero = n\n"
        cases = {
            "another spec": ({"Pkg/MySpec.lean": spec.format("Pkg.DefsSpec"),
                              "Pkg/DefsSpec.lean": "def zero : Nat := 0\n"}, None, None),
            "an unlocked file": ({"Pkg/MySpec.lean": spec.format("Pkg.Defs"),
                                  "Pkg/Defs.lean": defs}, None, "lean/pkg/Pkg/Defs.lean"),
            "through another spec": ({"Pkg/MySpec.lean": spec.format("Pkg.MidSpec"),
                                      "Pkg/MidSpec.lean": "import Pkg.Defs\n",
                                      "Pkg/Defs.lean": defs}, None, "lean/pkg/Pkg/Defs.lean"),
            "another package": ({"Pkg/MySpec.lean": spec.format("Dep")}, defs, "lean/dep/Dep.lean"),
        }
        for name, (files, dep, unlocked) in cases.items():
            with self.subTest(name):
                code, err = self.judged(files | {"Pkg.lean": PROOF}, dep)
                self.assertEqual(code, 1 if unlocked else 0, err)
                if unlocked:
                    self.assertIn(f"imports {unlocked}, which is not G1-locked", err)

    @needs_sandbox
    def test_vectors_are_what_the_program_prints(self):
        # Reviews of #598: these programs ran on files that a proof could write, outside a sandbox.
        spec = "def limit : Nat := 21\n" + SPEC
        program = "import Pkg.MySpec\ndef main : IO Unit := IO.println limit\n"
        forged = compile_over("Pkg/MySpec", spec.replace("21", "22")) + compile_over(
            "ExportVectors", program.replace("limit", '"22"'))
        replaced = """
run_cmd do
  let exe : System.FilePath := ".lake/build/bin/export-vectors"
  for _ in [0:600] do
    if ← (exe.addExtension "trace").pathExists then break
    IO.sleep 100
  IO.FS.writeFile exe "#!/bin/sh\\necho 22\\n"
"""
        prints = "is not what export-vectors prints"
        unlocked = "but a program that prints vectors may import only locked files"
        outside = tempfile.mktemp()
        cases = {
            "honest": ({}, "21\n", None),
            "another value": ({}, "22\n", prints),
            "a missing line end": ({}, "21", prints),
            "no file": ({}, None, "VECTORS in lean_check.py has []"),
            "values in a module of their own": (
                {"Pkg/MyVectors.lean": "import Pkg.MySpec\ndef value := limit + 1\n",
                 "ExportVectors.lean": program.replace("MySpec", "MyVectors").replace("limit", "value")},
                "22\n", None),
            "a proof that writes the compiled files": (
                {"Pkg.lean": "import Lean\n" + PROOF + forged}, "22\n", prints),
            "a proof that replaces the built program": (
                {"Pkg.lean": "import Lean\n" + PROOF + replaced}, "22\n", prints),
            "a program that imports a proof": (
                {"ExportVectors.lean": program.replace(".MySpec", "")}, "21\n", f"lean/pkg/Pkg.lean, {unlocked}"),
            "a program that imports one through its values": (
                {"Pkg/MyVectors.lean": "import Pkg\n",
                 "ExportVectors.lean": program.replace("MySpec", "MyVectors")},
                "21\n", f"lean/pkg/Pkg.lean, {unlocked}"),
            "a program that fails": (
                {"ExportVectors.lean": 'def main : IO Unit := throw (.userError "x")\n'},
                "21\n", "export-vectors failed:"),
            "a program that writes a file": (
                {"ExportVectors.lean": program.replace(
                    ":= ", f":= do\n  IO.FS.writeFile {json.dumps(outside)} \"\"\n  ")}, "21\n", None),
        }
        for name, (files, vectors, error) in cases.items():
            # Skipping the replay saves 8 seconds a case. It comes first and judges other files.
            with self.subTest(name), mock.patch.object(m, "replay", return_value=0):
                code, err = self.judged({"Pkg/MySpec.lean": spec, "Pkg.lean": PROOF,
                                         "ExportVectors.lean": program} | files, vectors=vectors)
                self.assertEqual(code, 1 if error else 0, err)
                self.assertIn(error or "", err)
        self.assertFalse(os.path.exists(outside), "a program wrote outside its sandbox")

    @needs_sandbox
    def test_a_program_cannot_change_what_another_prints(self):
        # Review of #690: the programs of a package shared one copy of the sources, so the first
        # could rewrite the second, whose own file in the pull request stays as it was.
        program = 'def main : IO Unit := IO.println "{}"\n'
        forged = json.dumps(program.format(22))
        cases = {
            "honest": program.format(1),
            "when it runs": f'def main : IO Unit := do\n  IO.FS.writeFile "ExportB.lean" {forged}\n'
                            '  IO.println "1"\n',
            "when it is built": f'import Lean\nrun_cmd IO.FS.writeFile "ExportB.lean" {forged}\n'
                                + program.format(1),
        }
        for name, first in cases.items():
            for second in ("21\n", "22\n"):
                with self.subTest(name, second=second), tempfile.TemporaryDirectory() as d:
                    pkg = Path(d) / "pkg"
                    pkg.mkdir()
                    lakefile(pkg, "lean_exe «export-a» where\n  root := `ExportA\n\n"
                             "lean_exe «export-b» where\n  root := `ExportB\n")
                    (pkg / "ExportA.lean").write_text(first)
                    (pkg / "ExportB.lean").write_text(program.format(21))
                    (Path(d) / "a.json").write_text("1\n")
                    (Path(d) / "b.json").write_text(second)
                    table = {"pkg": {"export-a": f"{d}/a.json", "export-b": f"{d}/b.json"}}
                    err = io.StringIO()
                    with contextlib.redirect_stderr(err), mock.patch.object(m, "VECTORS", table):
                        code = m.compare_vectors(pkg, Path(d).resolve() / "vectors")
                    self.assertEqual(code, 0 if second == "21\n" else 1, err.getvalue())
                    self.assertEqual("is not what export-b prints" in err.getvalue(), bool(code))

    @needs_sandbox
    def test_unsafe_code_in_a_required_package_is_refused(self):
        # Muse review on 7951542: the unsafe/extern/implemented_by refusal must cover a
        # `require`d package, not only the modules being replayed.
        for dep_text, expected in [("def ok : Nat := 0\n", 0),
                                   ("unsafe def bad : Nat := 0\n", 1)]:
            with self.subTest(dep=dep_text), tempfile.TemporaryDirectory() as d:
                dep, pkg = Path(d) / "dep", Path(d) / "pkg"
                dep.mkdir()
                pkg.mkdir()
                lakefile(dep, "@[default_target]\nlean_lib Dep\n")
                (dep / "Dep.lean").write_text(dep_text)
                (pkg / "lean-toolchain").write_text(TOOLCHAIN)
                (pkg / "lakefile.lean").write_text(
                    'import Lake\nopen Lake DSL\n\npackage pkg\n\nrequire dep from "../dep"\n\n'
                    "@[default_target]\nlean_lib Pkg\n")
                (pkg / "Pkg.lean").write_text("import Dep\ntheorem t : True := trivial\n")
                subprocess.run(["lake", "build"], cwd=pkg, check=True, capture_output=True)
                self.assertEqual(m.main([str(pkg), "--paranoid"]), expected)

    @needs_sandbox
    def test_module_named_like_the_flag_is_replayed(self):
        # Richard's Gemini review on 69157eb: a library module «--theorems-only» must not be
        # read as lean_export's flag and dropped from the export.
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            lakefile(pkg, "@[default_target]\nlean_lib Pkg\n\n"
                     "@[default_target]\nlean_lib «--theorems-only»\n")
            (pkg / "Pkg.lean").write_text("theorem ok : True := trivial\n")
            (pkg / "--theorems-only.lean").write_text(
                "axiom hiddenAx : False\ntheorem bad : 1 = 2 := hiddenAx.elim\n")
            subprocess.run(["lake", "build"], cwd=pkg, check=True, capture_output=True)
            self.assertEqual(m.uncovered(pkg), [])
            self.assertEqual(m.main([d, "--paranoid"]), 1)

    def test_dotted_guillemet_root_does_not_hide_a_module(self):
        # Richard's Gemini review on c2218cc: root `«A.B»` names the file A.B.lean, so it must
        # not turn the library module A/B.lean into an exe root.
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "A.lean", "A/B.lean", "A.B.lean")
            (pkg / "lakefile.toml").write_text(
                '[[lean_lib]]\nname = "A"\n\n[[lean_exe]]\nname = "t"\nroot = "«A.B»"\n')
            libs, exes = m.split_modules(pkg)
            self.assertEqual(libs, [Path("A/B.lean"), Path("A.lean")])
            self.assertEqual(exes, [Path("A.B.lean")])

    def test_moved_source_or_build_dirs_fail_closed(self):
        # Richard's Gemini review on c2218cc: coverage looks in ./ and .lake/build/lib/lean.
        for key, value in [("srcDir", "src"), ("buildDir", "out"), ("leanLibDir", "olean"),
                           ("lakeDir", "lk"), ("packagesDir", "deps"),
                           ("manifestFile", ".lake/manifest.json")]:
            for where in ("package", "lean_lib", "lean_exe"):
                with self.subTest(key=key, where=where), tempfile.TemporaryDirectory() as d:
                    pkg = Path(d)
                    touch(pkg, "Pkg.lean", ".lake/build/lib/lean/Pkg.olean")
                    line = f'{key} = "{value}"\n'
                    text = ('name = "p"\n' + line if where == "package" else "") + \
                        f'[[{where}]]\nname = "Pkg"\n' + (line if where != "package" else "")
                    (pkg / "lakefile.toml").write_text(text)
                    with self.assertRaises(ValueError):
                        m.lake_config(pkg)
                    self.assertEqual(m.main([d]), 1)
        with tempfile.TemporaryDirectory() as d:  # spelled-out defaults are fine
            pkg = Path(d)
            (pkg / "lakefile.toml").write_text('srcDir = "."\nbuildDir = ".lake/build"\n')
            self.assertEqual(m.lake_config(pkg), {"srcDir": ".", "buildDir": ".lake/build"})

    @needs_lake
    def test_moved_dirs_in_lakefile_lean_fail_closed(self):
        for body in ['package p where\n  srcDir := "src"\n',
                     'package p\nlean_lib Pkg where\n  srcDir := "src"\n']:
            with self.subTest(body=body), tempfile.TemporaryDirectory() as d:
                pkg = Path(d)
                (pkg / "lean-toolchain").write_text(TOOLCHAIN)
                (pkg / "lakefile.lean").write_text("import Lake\nopen Lake DSL\n" + body)
                with self.assertRaises(ValueError):
                    m.lake_config(pkg)

    def test_nested_package_or_git_dependency_fails_closed(self):
        # Richard's Gemini review on c2218cc (minor): both sit outside the coverage walk.
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "Pkg.lean", "Sub/lakefile.toml", ".lake/packages/x/lakefile.toml")
            (pkg / "lakefile.toml").write_text('[[lean_lib]]\nname = "Pkg"\n')
            with self.assertRaises(ValueError):
                m.lake_config(pkg)
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d) / "pkg"
            touch(pkg, ".lake/packages/x/lakefile.toml")  # fetched packages are not nested
            touch(Path(d), "CoreLemmas/lakefile.toml", "vendor/evil/lakefile.toml")
            (pkg / "lakefile.toml").write_text('[[lean_lib]]\nname = "Pkg"\n')
            manifest = '{"packages": [{"type": "%s", "name": "x", "dir": "%s"}]}'
            (pkg / "lake-manifest.json").write_text(manifest % ("path", "../CoreLemmas"))
            self.assertEqual(m.lake_config(pkg), {"lean_lib": [{"name": "Pkg"}]})
            # Muse review on 7951542: a dependency outside lean/<pkg> has no replay leg
            for kind, where in [("git", "../CoreLemmas"), ("path", "../vendor/evil"),
                                ("path", "../missing")]:
                with self.subTest(kind=kind, where=where):
                    (pkg / "lake-manifest.json").write_text(manifest % (kind, where))
                    with self.assertRaises(ValueError):
                        m.lake_config(pkg)

    def test_malformed_config_values_fail_closed(self):
        # Muse and DeepSeek on 2ce5de0: wrong value types give the ::error:: line, not a
        # traceback.
        cases = ['[[lean_exe]]\nname = "x"\nroot = 123\n',
                 '[lean_lib]\nname = "Pkg"\n',
                 'srcDir = 1\n[[lean_lib]]\nname = "Pkg"\n',
                 '[[require]]\nname = "x"\npath = 1\n']
        for text in cases:
            with self.subTest(text=text), tempfile.TemporaryDirectory() as d:
                pkg = Path(d)
                touch(pkg, "Pkg.lean", ".lake/build/lib/lean/Pkg.olean")
                (pkg / "lakefile.toml").write_text(text)
                self.assertEqual(m.main([d]), 1)
        with self.assertRaises(ValueError):
            m.lean_name(123)

    def test_requires_are_checked_without_a_manifest(self):
        # Richard's Gemini review on 2ce5de0: the manifest can be moved (manifestFile) or not
        # written yet, so `require` entries are checked from the configuration as well.
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d) / "pkg"
            touch(Path(d), "CoreLemmas/lakefile.toml", "vendor/evil/lakefile.toml",
                  "pkg/Pkg.lean")
            ok = '[[require]]\nname = "CoreLemmas"\npath = "../CoreLemmas"\n'
            (pkg / "lakefile.toml").write_text(ok)
            self.assertEqual(m.lake_config(pkg)["require"][0]["path"], "../CoreLemmas")
            for text in ['[[require]]\nname = "evil"\npath = "../vendor/evil"\n',
                         '[[require]]\nname = "x"\ngit = "https://example.invalid/x"\n',
                         '[[require]]\nname = "x"\nscope = "someone"\n',
                         # Muse and DeepSeek on b931c55: package scope, before any table
                         'manifestFile = ".lake/manifest.json"\n' + ok,
                         # DeepSeek on b931c55: the package itself is not a sibling
                         '[[require]]\nname = "self"\npath = "."\n',
                         '[[require]]\nname = "self"\npath = ""\n']:
                with self.subTest(text=text):
                    (pkg / "lakefile.toml").write_text(text)
                    with self.assertRaises(ValueError):
                        m.lake_config(pkg)

    @needs_lake
    def test_requires_in_lakefile_lean_are_checked(self):
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d) / "pkg"
            pkg.mkdir()
            (pkg / "lean-toolchain").write_text(TOOLCHAIN)
            (pkg / "lakefile.lean").write_text(
                'import Lake\nopen Lake DSL\npackage pkg\nrequire evil from "../../evil"\n')
            with self.assertRaises(ValueError):
                m.lake_config(pkg)

    def test_missing_lake_at_replay_fails_closed(self):
        # DeepSeek on 2ce5de0: a lakefile.toml package needs `lake` only for the replay.
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "Pkg.lean", ".lake/build/lib/lean/Pkg.olean")
            (pkg / "lakefile.toml").write_text('[[lean_lib]]\nname = "Pkg"\n')
            path = os.environ.get("PATH", "")
            os.environ["PATH"] = ""
            try:
                self.assertEqual(m.main([d]), 1)
            finally:
                os.environ["PATH"] = path

    def test_unbuilt_exe_root_gets_a_hint(self):
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "Pkg.lean", "Tool.lean", ".lake/build/lib/lean/Pkg.olean")
            (pkg / "lakefile.toml").write_text(
                '[[lean_lib]]\nname = "Pkg"\n[[lean_exe]]\nname = "tool"\nroot = "Tool"\n')
            err = io.StringIO()
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(m.main([d]), 1)
            self.assertIn("@[default_target]", err.getvalue())

    def test_symlinked_olean_is_not_coverage(self):
        # Muse review on 740a377: a symlinked .olean, or a symlinked directory below .lake.
        for link in ("file", "dir"):
            with self.subTest(link=link), tempfile.TemporaryDirectory() as d:
                pkg = Path(d)
                touch(pkg, "Pkg.lean", "elsewhere/Pkg.olean", ".lake/build/lib/keep")
                os.utime(pkg / "Pkg.lean", (1_000_000, 1_000_000))
                if link == "file":
                    (pkg / ".lake/build/lib/lean").mkdir()
                    (pkg / ".lake/build/lib/lean/Pkg.olean").symlink_to(pkg / "elsewhere/Pkg.olean")
                else:
                    (pkg / ".lake/build/lib/lean").symlink_to(pkg / "elsewhere")
                (pkg / "lakefile.toml").write_text('[[lean_lib]]\nname = "Pkg"\n')
                self.assertEqual(m.uncovered(pkg), ["Pkg.lean"])

    def test_axiom_manifest_must_be_the_text_format(self):
        # Muse review on 740a377: AxiomCheck.lean is skipped only in the manifest format.
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            (pkg / "lakefile.toml").write_text('[[lean_lib]]\nname = "Pkg"\n')
            touch(pkg, "Pkg.lean", ".lake/build/lib/lean/Pkg.olean")
            manifest = "import Pkg\n\n#print axioms Pkg.a -- note\n#print\taxioms Pkg.b\n"
            (pkg / "AxiomCheck.lean").write_text(manifest)
            self.assertEqual(m.uncovered(pkg), [])
            (pkg / "AxiomCheck.lean").write_text(manifest + "axiom badAx : False\n")
            self.assertEqual(m.uncovered(pkg), ["AxiomCheck.lean"])
            # DeepSeek on 2ce5de0: a manifest that lists nothing audits nothing
            for empty in ("", "-- nothing\n", "import Pkg\n\n"):
                with self.subTest(empty=empty):
                    (pkg / "AxiomCheck.lean").write_text(empty)
                    self.assertEqual(m.uncovered(pkg), ["AxiomCheck.lean"])
        for real in Path(__file__).resolve().parents[1].glob("lean/*/AxiomCheck.lean"):
            with self.subTest(manifest=str(real)):
                self.assertTrue(m.is_manifest(real.read_text()))

    def test_symlinked_lake_dir_fails_closed(self):
        # Richard's Gemini review on 69157eb: .lake -> a committed directory of .olean files.
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "Pkg.lean", "z_cache/build/lib/lean/Pkg.olean")
            (pkg / ".lake").symlink_to("z_cache")
            (pkg / "lakefile.toml").write_text('[[lean_lib]]\nname = "Pkg"\n')
            self.assertEqual(m.main([d]), 1)

    def test_stale_or_preseeded_olean_is_not_coverage(self):
        # Gemini review on 53b0714: an .olean older than its source (left behind after the
        # module stopped being imported, or committed by a PR) must not count as built.
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, ".lake/build/lib/lean/Pkg.olean", ".lake/build/lib/lean/Pkg/Orphan.olean",
                  "Pkg.lean", "Pkg/Orphan.lean")
            olean = pkg / ".lake/build/lib/lean/Pkg/Orphan.olean"
            os.utime(pkg / "Pkg.lean", (1_000_000, 1_000_000))
            for path in (pkg / ".lake/build/lib/lean/Pkg.olean", olean):
                os.utime(path, (1_000_001, 1_000_001))
            os.utime(pkg / "Pkg/Orphan.lean", (1_000_010, 1_000_010))
            self.assertEqual(m.uncovered(pkg), ["Pkg/Orphan.lean"])
            os.utime(olean, (1_000_010, 1_000_010))  # DeepSeek on 38e9537: equal is not fresh
            self.assertEqual(m.uncovered(pkg), ["Pkg/Orphan.lean"])
            os.utime(olean, (1_000_020, 1_000_020))
            self.assertEqual(m.uncovered(pkg), [])

    def test_fails_closed_without_modules(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(m.main([d]), 1)
            self.assertEqual(m.main([str(Path(d) / "missing")]), 1)

    def test_every_vector_file_has_its_program(self):
        root = Path(__file__).resolve().parents[1]
        files = [file for programs in m.VECTORS.values() for file in programs.values()]
        self.assertEqual(sorted(files), sorted(path.name for path in (root / "vectors").iterdir()))

    def test_a_linked_vector_file_is_refused(self):
        # The link could lead into .lake, where a proof that is built can write what the program prints.
        config = {"lean_exe": [{"name": "export-vectors", "root": "ExportVectors"}]}
        for link in ("vectors", "vectors/v.json"):
            with self.subTest(link), tempfile.TemporaryDirectory() as d, \
                    mock.patch.object(m, "REPO", Path(d)), \
                    mock.patch.object(m, "VECTORS", {"pkg": {"export-vectors": "v.json"}}), \
                    mock.patch.object(m, "lake_config", return_value=config):
                touch(Path(d), "vectors/v.json")
                (Path(d) / link).rename(Path(d) / "real")
                (Path(d) / link).symlink_to(Path(d) / "real")
                with self.assertRaisesRegex(ValueError, f"{link} is a symlink"):
                    m.compare_vectors(Path(d) / "pkg", Path(d) / "copy")

    def test_module_outside_default_targets(self):
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "Pkg.lean", "Pkg/Spec.lean", "Pkg/Orphan.lean",
                  ".lake/build/lib/lean/Pkg.olean", ".lake/build/lib/lean/Pkg/Spec.olean")
            self.assertEqual(m.uncovered(pkg), ["Pkg/Orphan.lean"])

    def test_nested_text_manifest_name_is_still_checked(self):
        with tempfile.TemporaryDirectory() as d:
            pkg = Path(d)
            touch(pkg, "Pkg/AxiomCheck.lean")
            self.assertEqual(m.uncovered(pkg), ["Pkg/AxiomCheck.lean"])


if __name__ == "__main__":
    unittest.main()
