"""Runs the tests of tools/genesis-beacon, the off-node launch tool, in CI.

CI only looks for Python tests in this directory. The tests also hold the files that the node's
Rust tests read to what the launch tool writes, so a change to one side alone fails.
"""

from pathlib import Path
import unittest

TOOL = Path(__file__).resolve().parent.parent / "tools/genesis-beacon"


def load_tests(_loader, _tests, _pattern):
    return unittest.TestLoader().discover(str(TOOL), pattern="test_*.py", top_level_dir=str(TOOL))


if __name__ == "__main__":
    unittest.main()
