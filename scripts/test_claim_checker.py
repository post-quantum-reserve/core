"""Runs the tests of tools/claim-check in CI, which only looks for Python tests in this directory.

They fail when a file that the claim checker quotes no longer says what its index expects.
"""

from pathlib import Path
import unittest

TOOL = Path(__file__).resolve().parent.parent / "tools/claim-check"


def load_tests(_loader, _tests, _pattern):
    return unittest.TestLoader().discover(str(TOOL), pattern="test_*.py", top_level_dir=str(TOOL))


if __name__ == "__main__":
    unittest.main()
