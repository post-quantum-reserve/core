"""Runs the tests of tools/self-verify in CI, which only looks for Python tests in this directory.

They fail when a file in vectors/ is not compared with what Lean prints.
"""

from pathlib import Path
import unittest

TOOL = Path(__file__).resolve().parent.parent / "tools/self-verify"


def load_tests(_loader, _tests, _pattern):
    return unittest.TestLoader().discover(str(TOOL), pattern="test_*.py", top_level_dir=str(TOOL))


if __name__ == "__main__":
    unittest.main()
