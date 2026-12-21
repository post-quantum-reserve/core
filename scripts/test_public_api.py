"""Tests for scripts/public_api.py (snapshot discovery, check and bless)."""

import contextlib
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import public_api  # noqa: E402


def make_crate(root: Path, dirname: str, package: str, extra: str = "", member=True,
               tail: str = "") -> Path:
    crate = root / "crates" / dirname
    (crate / "src").mkdir(parents=True)
    (crate / "src" / "lib.rs").write_text("", encoding="utf-8")
    (crate / "Cargo.toml").write_text(
        f'[package]\n{extra}name = "{package}"\nversion = "0.1.0"\nedition = "2021"\n{tail}',
        encoding="utf-8")
    if member:
        listed = root / "members.txt"  # workspace members so far, one per line
        members = (listed.read_text().split() if listed.exists() else []) + [dirname]
        listed.write_text("\n".join(members))
        entries = ", ".join(f'"crates/{m}"' for m in members)
        (root / "Cargo.toml").write_text(f'[workspace]\nresolver = "2"\nmembers = [{entries}]\n')
    return crate


class FakeCargo:
    def __init__(self, apis, version=public_api.TOOL_VERSION):
        self.apis = apis
        self.version = version
        self.calls = []

    def __call__(self, cmd):
        self.calls.append(cmd)
        if cmd[1] == "metadata":  # real Cargo parses the manifests
            return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
        if cmd[-1] == "--version":
            return f"cargo-public-api {self.version}\n"
        return self.apis[cmd[cmd.index("-p") + 1]]


class PublicApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Discovery runs real `cargo metadata`. Skip only off CI: on CI a
        # missing cargo must fail, or the whole gate would go untested.
        if not shutil.which("cargo"):
            if os.environ.get("CI"):
                raise RuntimeError("cargo is required to test scripts/public_api.py on CI")
            raise unittest.SkipTest("cargo not installed")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.check = make_crate(self.root, "aegis-check", "aegis-check")
        self.qr = make_crate(self.root, "aegis-qr", "aegis-qr")
        make_crate(self.root, "core-types", "core-types")
        self.cargo = FakeCargo({"aegis-check": "pub fn a()\n", "aegis-qr": "pub fn b()\n"})

    def tearDown(self):
        self.tmp.cleanup()

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = public_api.main(list(argv), runner=self.cargo, root=self.root)
        return code, out.getvalue(), err.getvalue()

    def bless(self):
        self.assertEqual(self.run_main("--bless")[0], 0)

    def test_discovers_only_aegis_crates_by_package_name(self):
        names = [c.name for c in public_api.aegis_crates(self.cargo, self.root)]
        self.assertEqual(names, ["aegis-check", "aegis-qr"])

    def test_name_inside_a_multiline_string_is_not_the_package_name(self):
        # Muse on 439c7b2: a regex took `name` from inside a description string.
        make_crate(self.root, "aegis-spoof", "aegis-spoof",
                   extra='description = """\nname = "aegis-qr"\n"""\n')
        found = {c.name: c.dir for c in public_api.aegis_crates(self.cargo, self.root)}
        self.assertIn("aegis-spoof", found)
        self.assertEqual(found["aegis-qr"].name, "aegis-qr")

    def test_nested_member_and_cdylib_crate_are_covered(self):
        # DeepSeek on 6b980dc: nested members were skipped, cdylib-only crates refused.
        make_crate(self.root, "aegis-qr/extra", "aegis-qr-extra")
        make_crate(self.root, "aegis-jni", "aegis-jni", tail='[lib]\ncrate-type = ["cdylib"]\n')
        names = [c.name for c in public_api.aegis_crates(self.cargo, self.root)]
        self.assertEqual(names, ["aegis-check", "aegis-jni", "aegis-qr", "aegis-qr-extra"])

    def test_binary_only_crate_is_skipped_without_a_snapshot(self):
        # Richard's Gemini pass on d75edd9: a bin-only crates/aegis-* package was refused.
        tool = make_crate(self.root, "aegis-tool", "aegis-tool",
                          tail='[[bin]]\nname = "aegis-tool"\npath = "src/main.rs"\n')
        (tool / "src" / "lib.rs").unlink()
        (tool / "src" / "main.rs").write_text("fn main() {}\n")
        self.bless()
        self.assertFalse((tool / "public-api.txt").exists())
        code, out, _ = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("skipped aegis-tool: no library target", out)
        self.assertFalse(any("aegis-tool" in c for c in self.cargo.calls if "-p" in c))
        (tool / "public-api.txt").write_text("pub fn stale()\n")
        code, out, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("aegis-tool has no library target; remove crates/aegis-tool/public-api.txt", out)

    def test_crate_with_features_is_listed_with_and_without_them(self):
        # Richard's Gemini pass on d75edd9: moving an item behind a feature must show.
        make_crate(self.root, "aegis-chain", "aegis-chain", tail='[features]\ndefault = ["std"]\nstd = []\n')
        self.cargo.apis["aegis-chain"] = "pub fn c()\n"
        self.bless()
        self.assertEqual((self.root / "crates/aegis-chain/public-api.txt").read_text(),
                         "# --all-features\npub fn c()\n# default features\npub fn c()\n"
                         "# --no-default-features\npub fn c()\n")
        chain = [c[c.index("aegis-chain") + 1:c.index("-ss")] for c in self.cargo.calls
                 if "-p" in c and "aegis-chain" in c]
        self.assertEqual(chain, [["--all-features"], [], ["--no-default-features"]])
        self.assertEqual((self.check / "public-api.txt").read_text(), "pub fn a()\n")

    def test_aegis_package_outside_crates_aegis_fails(self):
        make_crate(self.root, "qr2", "aegis-qr2")
        with self.assertRaisesRegex(SystemExit, "aegis-qr2: Aegis packages belong in crates/aegis-"):
            public_api.aegis_crates(self.cargo, self.root)

    def test_underscore_and_bare_aegis_names_fail_outside_crates_aegis(self):
        # Richard's Gemini pass on 58050e7: `aegis_x` and `aegis` escaped discovery.
        for dirname, package, message in (
                ("aegis_jni", "aegis_jni", "crates/aegis_jni: Aegis crates belong in crates/aegis-"),
                ("aegis", "aegis", "crates/aegis: Aegis crates belong in crates/aegis-"),
                ("jni", "aegis_jni", "aegis_jni: Aegis packages belong in crates/aegis-")):
            with self.subTest(dirname=dirname), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                make_crate(root, "aegis-check", "aegis-check")
                make_crate(root, dirname, package)
                with self.assertRaisesRegex(SystemExit, message):
                    public_api.aegis_crates(self.cargo, root)

    def test_linked_directory_under_aegis_is_refused(self):
        outside = self.root / "tools" / "native"
        outside.mkdir(parents=True)
        (outside / "Cargo.toml").write_text('[package]\nname = "native"\n')
        (self.root / "aegis" / "android").mkdir(parents=True)
        (self.root / "aegis" / "android" / "native").symlink_to(outside)
        with self.assertRaisesRegex(SystemExit, "aegis/android/native must be a directory, not a link"):
            public_api.aegis_crates(self.cargo, self.root)

    def test_rust_crate_under_aegis_dir_fails(self):
        native = self.root / "aegis" / "android" / "native"
        native.mkdir(parents=True)
        (native / "Cargo.toml").write_text('[package]\nname = "native"\n')
        with self.assertRaisesRegex(SystemExit, "aegis/android/native/Cargo.toml: Aegis Rust crates belong"):
            public_api.aegis_crates(self.cargo, self.root)

    def test_aegis_crate_outside_the_workspace_fails(self):
        make_crate(self.root, "aegis-stray", "aegis-stray", member=False)
        with self.assertRaisesRegex(SystemExit, "aegis-stray/Cargo.toml is not a workspace member"):
            public_api.aegis_crates(self.cargo, self.root)

    def test_missing_snapshot_fails(self):
        code, out, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("aegis-check has no public-API snapshot", out)

    def test_bless_then_check_passes(self):
        self.bless()
        self.assertEqual((self.check / "public-api.txt").read_text(), "pub fn a()\n")
        self.assertEqual(self.run_main()[0], 0)

    def test_changed_api_fails_with_diff(self):
        self.bless()
        self.cargo.apis["aegis-qr"] = "pub fn b()\npub fn c()\n"
        code, out, err = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("+pub fn c()", out)
        self.assertIn("aegis-qr", err)
        self.assertNotIn("aegis-check", err)

    def test_removed_item_fails(self):
        self.bless()
        self.cargo.apis["aegis-check"] = ""
        code, out, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("-pub fn a()", out)

    def test_new_aegis_crate_needs_a_snapshot(self):
        self.bless()
        make_crate(self.root, "aegis-chain", "aegis-chain")
        self.cargo.apis["aegis-chain"] = "pub fn d()\n"
        code, out, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("aegis-chain has no public-API snapshot", out)

    def test_symlinked_snapshot_is_refused_and_not_written_through(self):
        target = self.root / "victim.txt"
        target.write_text("keep\n")
        (self.check / "public-api.txt").symlink_to(target)
        for argv in ([], ["--bless"]):
            code, out, _ = self.run_main(*argv)
            self.assertEqual(code, 1)
            self.assertIn("must be a regular file, not a link", out)
        self.assertEqual(target.read_text(), "keep\n")

    def test_root_option_checks_another_tree(self):
        self.bless()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = public_api.main(["--root", str(self.root)], runner=self.cargo)
        self.assertEqual(code, 0)
        self.assertIn("aegis-qr: public API matches", out.getvalue())

    def test_nested_non_member_fails(self):
        make_crate(self.root, "aegis-qr/extra", "aegis-qr-extra", member=False)
        with self.assertRaisesRegex(SystemExit, "aegis-qr/extra/Cargo.toml is not a workspace member"):
            public_api.aegis_crates(self.cargo, self.root)

    def test_prerelease_of_the_pinned_version_refuses(self):
        self.cargo.version = public_api.TOOL_VERSION + "-alpha.1"
        self.assertEqual(self.run_main()[0], 2)

    def run_with_build_script(self, effect):
        """Run a check whose listing of each package calls effect(package) first."""
        def listing(cmd):
            if "-p" in cmd:
                effect(cmd[cmd.index("-p") + 1])
            return self.cargo(cmd)
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = public_api.main([], runner=listing, root=self.root)
        return code, out.getvalue()

    def test_source_rewritten_then_restored_during_listing_fails(self):
        # DeepSeek on a6c34e4: rewrite during one listing, restore during the next.
        self.bless()
        lib = self.check / "src" / "lib.rs"
        original = lib.read_text()
        code, out = self.run_with_build_script(
            lambda p: lib.write_text("// rewritten\n" if p == "aegis-check" else original))
        self.assertEqual(code, 1)
        self.assertIn("files in the tree changed while listing aegis-check", out)

    def test_new_untracked_file_during_listing_fails_without_git(self):
        # Muse on b972fcd: git state is not a safe signal; the tree is not even a repo here.
        self.bless()
        code, out = self.run_with_build_script(
            lambda p: (self.check / "src" / "extra.rs").write_text("pub fn x() {}\n"))
        self.assertEqual(code, 1)
        self.assertIn("changed while listing", out)

    def test_build_output_in_target_is_allowed(self):
        self.bless()
        target = self.root / "target"

        def build(_package):
            target.mkdir(exist_ok=True)
            (target / "out.json").write_text("{}")
        self.assertEqual(self.run_with_build_script(build)[0], 0)

    def test_nested_dir_named_target_is_still_hashed(self):
        # Muse on 57d3555: only the workspace's own target/ is build output.
        self.bless()
        nested = self.check / "src" / "target"
        nested.mkdir()
        (nested / "api.rs").write_text("pub fn a() {}\n")
        code, out = self.run_with_build_script(
            lambda p: (nested / "api.rs").write_text("pub fn other() {}\n"))
        self.assertEqual(code, 1)
        self.assertIn("changed while listing", out)

    def test_linked_crate_directory_is_refused(self):
        # Muse on 57d3555: a linked crates/aegis-* dir resolves outside crates/.
        outside = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, outside)
        (self.root / "crates" / "aegis-evil").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(SystemExit, "aegis-evil must be a directory, not a link"):
            public_api.aegis_crates(self.cargo, self.root)
        (self.root / "crates" / "aegis-evil").unlink()
        (self.qr / "linked").symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(SystemExit, "aegis-qr/linked must be a directory, not a link"):
            public_api.aegis_crates(self.cargo, self.root)

    def test_print_toolchain_is_one_line_of_two_fields(self):
        # The workflow reads it with `read -r toolchain tool_version`.
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(public_api.main(["--print-toolchain"], runner=self.cargo), 0)
        self.assertEqual(out.getvalue(), f"{public_api.TOOLCHAIN} {public_api.TOOL_VERSION}\n")
        self.assertEqual(self.cargo.calls, [])

    def test_commands_run_outside_the_checked_tree(self):
        # DeepSeek on a74bff8: a checked tree's .cargo/config.toml could alias public-api.
        workdir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, workdir)
        cwd = public_api.runner_in(workdir)([sys.executable, "-c", "import os; print(os.getcwd())"])
        self.assertEqual(Path(cwd.strip()).resolve(), workdir.resolve())
        self.bless()
        listing = [c for c in self.cargo.calls if "-p" in c][0]
        manifest = listing[listing.index("--manifest-path") + 1]
        self.assertEqual(Path(manifest), self.root.resolve() / "Cargo.toml")

    def test_wrong_tool_version_refuses(self):
        self.cargo.version = "0.1.0"
        code, _, err = self.run_main()
        self.assertEqual(code, 2)
        self.assertIn(f"--version {public_api.TOOL_VERSION}", err)

    def test_uses_pinned_toolchain_and_simplified_output(self):
        self.bless()
        listing = [c for c in self.cargo.calls if "-p" in c][0]
        self.assertEqual(listing[1], f"+{public_api.TOOLCHAIN}")
        self.assertIn("-ss", listing)
        self.assertIn("--all-features", listing)
        self.assertIn("never", listing)


if __name__ == "__main__":
    unittest.main()
