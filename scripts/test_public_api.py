"""Tests for scripts/public_api.py (snapshot discovery, check and bless)."""

import contextlib
import io
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import public_api  # noqa: E402


def make_crate(root: Path, dirname: str, package: str, extra: str = "", member=True) -> Path:
    crate = root / "crates" / dirname
    (crate / "src").mkdir(parents=True)
    (crate / "src" / "lib.rs").write_text("", encoding="utf-8")
    (crate / "Cargo.toml").write_text(
        f'[package]\n{extra}name = "{package}"\nversion = "0.1.0"\nedition = "2021"\n',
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


@unittest.skipUnless(shutil.which("cargo"), "cargo not installed")
class PublicApiTest(unittest.TestCase):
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
        names = [name for name, _ in public_api.aegis_crates(self.cargo, self.root)]
        self.assertEqual(names, ["aegis-check", "aegis-qr"])

    def test_name_inside_a_multiline_string_is_not_the_package_name(self):
        # Muse on 439c7b2: a regex took `name` from inside a description string.
        make_crate(self.root, "aegis-spoof", "aegis-spoof",
                   extra='description = """\nname = "aegis-qr"\n"""\n')
        found = dict(public_api.aegis_crates(self.cargo, self.root))
        self.assertIn("aegis-spoof", found)
        self.assertEqual(found["aegis-qr"].name, "aegis-qr")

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
