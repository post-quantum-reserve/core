"""Synthetic payment histories for #183. No live wallet, node, or external input."""

from concurrent.futures import ThreadPoolExecutor
from hashlib import sha3_256
from itertools import combinations
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "wallet-latency"))
import wallet_latency as wallet

sys.path.pop(0)


def txid(payment):
    return sha3_256(b"\x10" + payment.base()).digest()


def child(payment, index, age=0):
    output = payment.outputs[index]
    if output[0] != 0 or len(output) != 41:
        raise ValueError("only ordinary fixture outputs are supported")
    return wallet.Coin(txid(payment) + wallet.u32(index),
                       int.from_bytes(output[1:9], "little"), output[9:], age)


def pay(coin, *outputs):
    if sum(value for value, _ in outputs) + 1 != coin.amount:
        raise ValueError("fixture fee must be one unit")
    return wallet.Payment((coin,), tuple(wallet.output(v, k) for v, k in outputs))


def fixture(owner, agent, seller, replacement):
    source = wallet.Coin(sha3_256(b"synthetic mature input").digest() + wallet.u32(0), 50, owner)
    a = pay(source, (20, agent), (29, owner))
    b = pay(child(a, 1, 360), (20, agent), (8, owner))
    c = pay(child(b, 1, 360), (7, agent))
    purchase = pay(child(a, 0), (17, seller), (2, agent))
    reassign = pay(child(a, 1), (28, replacement))
    return source, a, b, c, purchase, reassign


def include(state, payment, height):
    """Bookkeeping for ordered, pre-authorized single-input payments only."""
    coin, = payment.coins
    previous = state.get(coin.outpoint)
    if previous is None:
        return False
    amount, lock, created = previous
    if (amount, lock) != (coin.amount, coin.lock) or height < created + coin.age:
        return False
    del state[coin.outpoint]
    for index in range(len(payment.outputs)):
        output = child(payment, index)
        state[output.outpoint] = output.amount, output.lock, height
    return True


class Handover(unittest.TestCase):
    def setUp(self):
        self.locks = [bytes([i]) * 32 for i in range(4)]
        self.source, self.a, self.b, self.c, self.purchase, self.reassign = fixture(*self.locks)
        self.start = {self.source.outpoint: (50, self.source.lock, 1)}

    def test_both_histories_conserve_the_budget(self):
        state = self.start.copy()
        self.assertFalse(include(state, self.b, 1000))
        self.assertTrue(include(state, self.a, 1000))
        self.assertTrue(include(state, self.purchase, 1001))
        self.assertFalse(include(state, self.b, 1359))
        alternative = state.copy()
        self.assertTrue(include(state, self.b, 1360))
        self.assertFalse(include(state, self.reassign, 1361))
        self.assertFalse(include(state, self.c, 1719))
        self.assertTrue(include(state, self.c, 1720))
        self.assertTrue(include(alternative, self.reassign, 1360))
        self.assertFalse(include(alternative, self.b, 1361))
        self.assertFalse(include(alternative, self.c, 1720))

        for history, fees, expected in [(state, 4, [0, 29, 17, 0]),
                                        (alternative, 3, [0, 2, 17, 28])]:
            balances = [sum(v for v, k, _ in history.values() if k == key)
                        for key in self.locks]
            self.assertEqual(balances, expected)
            self.assertEqual(sum(balances) + fees, 50)

    def test_changed_parent_invalidates_original_references(self):
        owner, agent, _, _ = self.locks
        amended = pay(self.source, (19, agent), (30, owner))
        self.assertNotEqual(txid(amended), txid(self.a))
        self.assertTrue(include(self.start, amended, 1000))
        for payment in (self.b, self.c, self.purchase, self.reassign):
            self.assertFalse(include(self.start, payment, 2000))

    def test_same_public_output_different_private_authority(self):
        owner, _, seller, _ = self.locks
        payment = pay(self.source, (17, seller), (32, owner))
        self.assertTrue(include(self.start, payment, 1000))
        change = self.start[child(payment, 1).outpoint][0]

        def available(controllers, obligations):
            if controllers != {"owner"} or obligations is None:
                return None  # withhold authorization
            return max(0, change - 1 - obligations)

        self.assertEqual(available({"owner"}, 0), 31)
        self.assertEqual(available({"owner"}, 9), 22)
        self.assertIsNone(available({"owner"}, None))
        for holders in ({"old"}, {"old", "owner"}, None):
            self.assertIsNone(available(holders, 0))

    def test_two_family_availability(self):
        # Two devices per family. A symbolic policy comparison, no new wire type.
        devices = {"A1", "A2", "B1", "B2"}
        policies = [
            lambda s: {"A1", "B1"} <= s,
            lambda s: len(s) >= 3,
            lambda s: {key[0] for key in s} == {"A", "B"},
        ]
        for policy in policies:
            self.assertFalse(policy({"A1", "A2"}))
            self.assertFalse(policy({"B1", "B2"}))
        for size, counts in [(2, [1, 0, 4]), (3, [2, 4, 4]), (4, [1, 1, 1])]:
            self.assertEqual([sum(policy(set(s)) for s in combinations(devices, size))
                              for policy in policies], counts)


@unittest.skipUnless(__name__ == "__main__", "run this file directly with OpenSSL 3.5+")
class Signing(unittest.TestCase):
    def test_reverse_order(self):
        for scheme in (1, 2):
            with self.subTest(scheme=scheme), TemporaryDirectory() as tmp, ThreadPoolExecutor(1) as pool:
                root = Path(tmp)
                keys = []
                for name in ("owner", "agent", "seller", "replacement"):
                    path = root / (name + ".pem")
                    keys.append((path, scheme, wallet.make_key(path, scheme)))
                locks = [wallet.owner(scheme, public) for _, _, public in keys]
                _, a, b, c, purchase, reassign = fixture(*locks)
                self.assertEqual(b.coins[0].outpoint, txid(a) + wallet.u32(1))
                self.assertEqual(c.coins[0].outpoint, txid(b) + wallet.u32(1))
                owner, agent = keys[:2]
                for payment, key in [(c, owner), (b, owner), (a, owner),
                                     (purchase, agent), (reassign, owner)]:
                    before = txid(payment)
                    wire = wallet.send(payment, [key], pool)
                    self.assertEqual(wallet.receive(payment, wire, root), "pending")
                    self.assertEqual(sha3_256(b"\x10" + wire[:len(payment.base())]).digest(), before)


if __name__ == "__main__":
    unittest.main()
