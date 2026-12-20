"""Tests for scripts/public_api.py (snapshot discovery, check and bless)."""

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import public_api  # noqa: E402


def make_crate(root: Path, dirname: str, package: str) -> Path:
    crate = root / "crates" / dirname
    crate.mkdir(parents=True)
    (crate / "Cargo.toml").write_text(
        f'[package]\nname = "{package}"\nversion = "0.1.0"\n\n[dependencies]\nname = "x"\n',
        encoding="utf-8")
    return crate


class FakeCargo:
    def __init__(self, apis, version=public_api.TOOL_VERSION):
        self.apis = apis
        self.version = version
        self.calls = []

    def __call__(self, cmd):
        self.calls.append(cmd)
        if cmd[-1] == "--version":
            return f"cargo-public-api {self.version}\n"
        return self.apis[cmd[cmd.index("-p") + 1]]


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
        names = [name for name, _ in public_api.aegis_crates(self.root)]
        self.assertEqual(names, ["aegis-check", "aegis-qr"])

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
        self.assertIn("never", listing)


if __name__ == "__main__":
    unittest.main()
