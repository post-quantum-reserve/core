"""Tests of tools/packages: the packages must work outside this repository."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools/packages"))
import build_packages  # noqa: E402


class Packages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.out = Path(folder.name)
        build_packages.build(cls.out, "c0ffee")

    def continuon(self, *args, stdin=""):
        code = "import sys; from continuon.cli import main; sys.exit(main())"
        return subprocess.run([sys.executable, "-c", code, *args], cwd=self.out / "python", input=stdin,
                              capture_output=True, text=True, timeout=60)

    def test_every_claim_gets_the_same_answer_as_in_the_repository(self):
        names = json.loads(self.continuon("claims", "--json").stdout)["names"]
        self.assertIn("supply-cap", names)
        for name in names:
            here = subprocess.run([sys.executable, ROOT / "tools/claim-check/claim_check.py", name],
                                  capture_output=True, text=True, timeout=60)
            packaged = self.continuon("claims", name)
            self.assertEqual((packaged.returncode, packaged.stdout), (0, here.stdout), name)
            self.assertIn("c0ffee", packaged.stderr)

    def test_mcp_server_answers_and_names_its_commit(self):
        meta = {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}
        calls = [{"method": "tools/list", "params": meta},
                 {"method": "tools/call", "params": {**meta, "name": "check_claim", "arguments": {"claim": "supply-cap"}}}]
        lines = "".join(json.dumps({"jsonrpc": "2.0", "id": i, **c}) + "\n" for i, c in enumerate(calls))
        tools, answer = (json.loads(line)["result"] for line in self.continuon("mcp", stdin=lines).stdout.splitlines())
        self.assertIn("c0ffee", tools["tools"][0]["description"])
        self.assertFalse(answer["isError"])
        self.assertIn("proved for a Lean model", answer["content"][0]["text"])

    def test_wrong_use_is_refused(self):
        self.assertEqual(self.continuon("publish").returncode, 2)
        self.assertEqual(self.continuon("claims", "22 million cap").returncode, 3)

    def test_rust_package_is_the_core_types_source_without_dependencies(self):
        source = ROOT / "crates/core-types/src"
        for path in source.rglob("*.rs"):
            self.assertEqual((self.out / "rust/src" / path.relative_to(source)).read_bytes(), path.read_bytes())
        self.assertNotIn("[dependencies]", (ROOT / "crates/core-types/Cargo.toml").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
