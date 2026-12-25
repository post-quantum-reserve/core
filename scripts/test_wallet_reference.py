"""The wallet's test vectors must be what the Python reference writes.

The Rust tests of crates/wallet read the same file, so this ties the two implementations of
docs/wallet-format.md together. Without it, a file rewritten from the Rust wallet's own output
would pass.
"""

from pathlib import Path
import subprocess
import sys
import unittest

WALLET = Path(__file__).resolve().parent.parent / "crates/wallet"


class WalletReference(unittest.TestCase):
    def test_vectors_come_from_the_python_reference(self):
        program = WALLET / "scripts/wallet_reference.py"
        written = subprocess.run(
            [sys.executable, "-I", program], check=True, capture_output=True, timeout=300
        ).stdout
        vectors = (WALLET / "tests/fixtures/wallet_vectors.txt").read_bytes()
        self.assertEqual(written.decode().splitlines(), vectors.decode().splitlines())
        self.assertEqual(written, vectors)


if __name__ == "__main__":
    unittest.main()
