"""The fixtures of crates/node must be what the Python programs next to them write.

The Rust tests of crates/node only read the fixtures. A refused payment or block that was changed by
hand is often still refused, but no longer for the fault that it is about.
"""

from pathlib import Path
import subprocess
import sys
import unittest

FIXTURES = Path(__file__).resolve().parent.parent / "crates/node/tests/fixtures"


class NodeFixtures(unittest.TestCase):
    def test_fixtures_come_from_their_programs(self):
        programs = sorted(FIXTURES.glob("*.py"))
        self.assertTrue(programs)
        for program in programs:
            with self.subTest(program.name):
                written = subprocess.run(
                    [sys.executable, "-I", program], check=True, capture_output=True, timeout=300
                ).stdout
                [fixture] = [f for f in FIXTURES.glob(f"{program.stem}.*") if f != program]
                self.assertTrue(written == fixture.read_bytes(), f"{fixture.name} differs")


if __name__ == "__main__":
    unittest.main()
