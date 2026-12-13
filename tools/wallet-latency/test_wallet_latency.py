"""Run with Python 3.10+ and OpenSSL 3.5+. Uses only disposable fixtures."""

import unittest
from dataclasses import replace
from pathlib import Path
from subprocess import CalledProcessError
from tempfile import TemporaryDirectory

from delivery import Route, summarize
from receipt import Observation
from wallet_latency import Coin, Payment, make_key, output, owner, receive, send, u32
from concurrent.futures import ThreadPoolExecutor


class TestPayment(unittest.TestCase):
    def test_parallel_inputs_share_key(self):
        with TemporaryDirectory() as tmp, ThreadPoolExecutor(2) as pool:
            root = Path(tmp)
            key = root / "shared.pem"
            public = make_key(key, 1)
            coins = tuple(Coin(b"x"*32 + u32(i), 5000, owner(1, public)) for i in range(2))
            tx = Payment(coins, (output(9900, b"r"*32),))
            wire = send(tx, [(key, 1, public)] * 2, pool)
            self.assertEqual(receive(tx, wire, root), "pending")
            self.assertFalse(list(root.glob("*.msg")))

    def test_s1(self):
        # Wave 2 v5.3 §4.4.1 published S-1, including the burn output.
        tx = Payment((Coin(b"\x11"*32 + u32(0), 5000, b"\xaa"*32),
                      Coin(b"\x22"*32 + u32(3), 7000, b"\xbb"*32, 720)),
                     (output(9000, b"\xcc"*32), bytes.fromhex("01e80300000000000003707172")))
        self.assertEqual(tx.message(1, 1).hex(),
                         "381e9c52663f7459979e2ebf52f0690cdc267375a5b364bd2e8a61e67015e02f")

    def test_reference_includes_output_index(self):
        with self.assertRaises(ValueError):
            Coin(bytes(32), 10000, bytes(32))

    def test_actual_payment_and_mismatch(self):
        with TemporaryDirectory() as tmp, ThreadPoolExecutor(2) as pool:
            root = Path(tmp)
            keys, coins = [], []
            for s in (1, 2):
                path = root / f"key-{s}.pem"
                pk = make_key(path, s)
                keys.append((path, s, pk))
                coins.append(Coin(bytes([s])*32 + u32(0), 10000, owner(s, pk)))
            for n, size in [(1, 8028), (2, 15958)]:
                tx = Payment(tuple(coins[:n]), (output(6000, b"r"*32),
                                                 output(10000*n-6100, coins[0].lock)))
                wire = send(tx, keys[:n], pool)
                self.assertEqual(len(wire), size)
                self.assertEqual(receive(tx, wire, root), "pending")
                with self.assertRaisesRegex(ValueError, "payment mismatch"):
                    other = Payment(tx.coins, (output(6000, b"s"*32), tx.outputs[1]))
                    receive(other, wire, root)
                with self.assertRaisesRegex(ValueError, "unexpected length"):
                    receive(tx, wire[:-1], root)
                with self.assertRaises(CalledProcessError):
                    receive(tx, wire[:-1] + bytes([wire[-1] ^ 1]), root)


class TestDelivery(unittest.TestCase):
    def test_race_and_fallback(self):
        # 1,000 bytes at 8 Mbps takes 1 ms per copy.
        self.assertEqual(Route(20, 50, 8, copies=2).pending(1000, 300, 5), 357)
        self.assertEqual(Route(50, 20, 8, copies=2).pending(1000, 300, 5), 357)
        self.assertEqual(Route(50, None, 8, copies=2).pending(1000, 300, 5), 387)
        self.assertEqual(Route(50, None, 8, lookup_ms=10).pending(1000, 300, 5), 396)

    def test_invalid_scenarios(self):
        for rate in (0, -1, float("nan")):
            with self.assertRaises(ValueError):
                Route(1, None, rate)
        with self.assertRaises(ValueError):
            Route(1, -1, 8)

    def test_counts_strict_deadline_and_duplicate(self):
        row = dict(schemes="1", workers=1, trial=1, wire_bytes=8028,
                   sender_ms=980, receiver_ms=5)
        routes = {"edge": Route(0, None, 8.028, display_ms=7)}
        result = list(summarize([row], routes))
        self.assertEqual(result, [("1", 1, "edge", 1, 1000.0, 1000.0, 0)])
        with self.assertRaises(ValueError):
            list(summarize([row, row], routes))
        with self.assertRaises(ValueError):
            list(summarize([dict(row, wire_bytes=8024)], routes))


class TestDisplay(unittest.TestCase):
    def test_inconsistent_snapshot(self):
        self.assertEqual(Observation(checked=True, confirmations=1, evicted=True).display(),
                         "rechecking")

    def test_direct_first_or_node_first(self):
        direct = Observation(checked=True)
        node = Observation(node_seen=True)
        self.assertEqual(node.display(), "checking")
        self.assertEqual(direct.display(), "pending")
        both = replace(direct, node_seen=True)
        self.assertEqual(both, replace(node, checked=True))
        self.assertEqual(both.display(), "pending")
        self.assertEqual(replace(both, node_seen=True).display(), "pending")

    def test_reconcile(self):
        pending = Observation(checked=True, node_seen=True)
        included = replace(pending, confirmations=1)
        self.assertEqual(replace(pending, evicted=True).display(), "no longer observed")
        self.assertEqual(included.display(), "included (1)")
        self.assertEqual(replace(included, fresh=False).display(), "rechecking")
        self.assertEqual(replace(included, reorg=True).display(), "rechecking")
        self.assertEqual(replace(pending, conflict=True).display(), "conflict")


if __name__ == "__main__":
    unittest.main()
