#!/usr/bin/env python3
"""Tests of the reference model behind rfcs/proposals/003-coin-types.md."""

import hashlib
import itertools
import random
import unittest
from pathlib import Path

import coin_types as ct
from coin_swap_search import FIRST_DRAFT, JOINT_RULE, find_loss

RFC = Path(__file__).resolve().parents[1] / "rfcs" / "proposals" / "003-coin-types.md"
S = b"\x99" * ct.SIG
A, B, C = ct.key(1, 0x01), ct.key(1, 0x02), ct.key(2, 0x01)


def custody(*branches, keys=(A, B, C)):
    return ct.Custody(b"\0" * 32, tuple(keys), tuple(ct.Branch(*b) for b in branches))


def decode(data):
    r = ct.Reader(data)
    tag = r.uint(1)
    w = {1: ct.decode_custody, 3: ct.decode_swap}[tag](r)
    r.end()
    return w


class Figures(unittest.TestCase):
    def test_rfc_states_every_computed_row(self):
        text = RFC.read_text(encoding="utf-8")
        for quote in ct.quotes():
            self.assertIn(quote, text)

    def test_digests_from_bytes_written_out(self):
        def h(hexa):
            return hashlib.sha3_256(bytes.fromhex(hexa)).hexdigest()

        year = "44030400"  # 262,980 = 0x040344
        self.assertEqual(
            ct.EX_CUSTODY.digest().hex(),
            h(
                "3001" + "5a" * 32 + "04"
                + "01" + "a1" * 32 + "01" + "a2" * 32 + "02" + "b1" * 32 + "02" + "b2" * 32
                + "04" + "050200000000" + "060200000000" + "090200000000" + "0a01" + year
            ),
        )
        lock = hashlib.sha256(b"\x07" * 32).hexdigest()
        self.assertEqual(
            ct.EX_SWAP.digest().hex(),
            h("3003" + lock + "01" + "c1" * 32 + "02" + "d1" * 32 + "a086010000000000"),
        )
        outputs = h("25" + "01000000" + "00" + "2823000000000000" + "cc" * 32)
        self.assertEqual(
            ct.EX_PAYOUT.digest().hex(),
            h("3004" + outputs + "01" + "e1" * 32 + "400d030000000000"),
        )

    def test_witness_lengths_match_encodings(self):
        w = ct.CustodyWitness(ct.EX_CUSTODY, 0, 0b0101, (S, S)).encode()
        self.assertEqual(len(w), ct.custody_witness_len(4, 4, 2))
        for path, secret, n in ((0, b"\x07" * 32, 7996), (1, b"", 7964), (2, b"", 15820)):
            sigs = (S,) * (2 if path == 2 else 1)
            self.assertEqual(len(ct.SwapWitness(ct.EX_SWAP, path, secret, sigs).encode()), n)

    def test_known_wave2_weights(self):
        self.assertEqual(ct.spend_weight([ct.SINGLE_WITNESS]), 8458)
        self.assertEqual(ct.spend_weight([ct.SINGLE_WITNESS], 2), 8970)

    ANCHOR = 1 << 200

    def asert(self, height_delta, time_delta):
        """The integer rule of wave 2 §3.3.1, written out."""
        q, r = divmod(time_delta - 120 * height_delta, 172_800)
        f = (r << 16) // 172_800
        cubic = 195_766_423_245_049 * f + 971_821_376 * f**2 + 5_127 * f**3
        scaled = self.ANCHOR * ((1 << 16) + ((cubic + (1 << 47)) >> 48)) >> 16
        return scaled << q if q >= 0 else scaled >> -q

    def test_swap_length_against_integer_asert(self):
        """Block by block after hashrate changes on an on-schedule chain. The
        funding needs an amount of work, the refund limit a number of blocks, and
        the refund then needs the same amount of work before the other lock ends."""
        for speed in (0.4, 0.7, 1, 2):
            seconds = work = blocks = 0
            buried = None
            refund = float("inf")  # work up to `refund_height`
            while work < refund + 4_320:
                target = self.asert(10_000 + blocks, 1_200_000 + int(seconds))
                work += self.ANCHOR / target
                seconds += 120 * self.ANCHOR / target / speed
                blocks += 1
                if buried is None and work >= 4_320:
                    buried = blocks
                    self.assertAlmostEqual(
                        seconds / 86_400, ct.days_for_work(4_320, speed), delta=0.02
                    )
                    self.assertAlmostEqual(
                        blocks, ct.blocks_in_days(seconds / 86_400, speed), delta=0.01 * blocks
                    )
                if blocks == ct.SWAP_BLOCKS:
                    refund = work
                    self.assertGreaterEqual(blocks - buried, ct.REFUND_BLOCKS)
                    self.assertAlmostEqual(
                        seconds / 86_400, ct.days_for_blocks(blocks, speed), delta=0.1
                    )
            self.assertAlmostEqual(seconds / 86_400, ct.other_lock_days(speed), delta=0.1)

    def test_refund_limit_against_integer_asert(self):
        """Block by block with the exact rule of wave 2 §3.3.1. The attacker
        leaves an on-schedule chain, spends a fixed amount of work and stamps
        every block with the time of publication. Wave 2 §3.2 allows only six blocks
        a second, so the real branch is spread over minutes and slightly shorter."""
        fork = 10_000

        def branch(work, published):  # `published`: seconds after the fork
            spent = blocks = 0
            parent_time = 120 * fork
            while True:
                spent += self.ANCHOR / self.asert(fork + blocks, parent_time)
                if spent > work:
                    return blocks
                blocks += 1
                parent_time = 120 * fork + published

        self.assertEqual(self.asert(5, 600 + 3 * 172_800), 1 << 203)
        for work in (1_440, 2_880, 4_320):
            # The branch wins until the public chain has done the same work.
            counts = [branch(work, 120 * work * k // 8) for k in range(1, 9)]
            self.assertEqual(max(counts), counts[-1])
            self.assertLess(abs(counts[-1] - ct.private_blocks(work)), 0.01 * counts[-1])
        self.assertLess(max(counts), ct.REFUND_BLOCKS)

    def test_wallet_derivations_from_bytes_written_out(self):
        def h(text, hexa):
            return hashlib.shake_256(text + bytes.fromhex(hexa)).digest(32)

        self.assertEqual(
            ct.wallet_salt(b"\x42" * 32, 1, 0, 7),
            h(b"PQR-WALLET-SALT-V1", "42" * 32 + "01" + "00" + "07000000"),
        )
        rest = ct.EX_CUSTODY.params().hex()[64:]
        self.assertTrue(rest.startswith("0401a1"))
        self.assertEqual(
            ct.policy_code(b"\x42" * 32, 1, ct.EX_CUSTODY),
            h(b"PQR-WALLET-POLICY-V1", "42" * 32 + "01" + rest),
        )


class CustodyRules(unittest.TestCase):
    def reject(self, policy):
        with self.assertRaises(ct.Invalid):
            policy.check()

    def test_policy_limits(self):
        custody((0b111, 2, 0)).check()
        custody((0b111, 1, 9), (0b111, 2, 0)).check()  # one mask, two thresholds
        keys = tuple(ct.key(1, i) for i in range(1, 10))
        custody((255, 8, 0), keys=keys[:8]).check()
        sixteen = [(m, 1, 0) for m in range(1, 17)]
        custody(*sixteen, keys=keys[:5]).check()
        for bad in (
            custody((1, 1, 0), keys=()),
            custody((1, 1, 0), keys=keys),
            custody(*sixteen, (17, 1, 0), keys=keys[:5]),
            custody((1, 1, 0), keys=(B, A)),
            custody((1, 1, 0), keys=(A, A)),
            custody((1, 1, 0), keys=(b"\x03" + A[1:],)),
            custody((1, 1, 0), keys=(b"\x00" + A[1:],)),
            custody(),
            custody((0, 1, 0)),
            custody((0b1000, 1, 0)),
            custody((0b011, 0, 0)),
            custody((0b011, 3, 0)),
            custody((0b011, 1, 0), (0b001, 1, 0)),
            custody((0b011, 2, 0), (0b011, 1, 9)),
            custody((0b011, 1, 0), (0b011, 1, 9)),
            custody((0b011, 1, 0), (0b011, 1, 0)),
        ):
            self.reject(bad)

    def test_every_accepted_spend_has_its_signers(self):
        """All 1- and 2-branch policies over three keys, every branch and signer byte."""
        rows = [(m, t) for m in range(1, 8) for t in range(1, m.bit_count() + 1)]
        policies = [(a,) for a in rows] + list(itertools.combinations(rows, 2))
        accepted = 0
        for policy in policies:
            p = custody(*[(m, t, 5 * i) for i, (m, t) in enumerate(policy)])
            for branch, signers in itertools.product(range(3), range(16)):
                sigs = (S,) * signers.bit_count()
                try:
                    tag, keys = ct.CustodyWitness(p, branch, signers, sigs).unlock(104, 100)
                except ct.Invalid:
                    continue
                accepted += 1
                mask, threshold = policy[branch]
                self.assertEqual((tag, branch), (0, 0))  # branch 1 waits until 105
                self.assertEqual(len(set(keys)), threshold)
                self.assertTrue(all(p.keys.index(k) in _bits(mask) for k in keys))
        # Independent count: one accepted spend for each choice of `t` keys of
        # `m`. The first branch is the only one that is open at this height.
        choices = {
            r: len(list(itertools.combinations(_bits(r[0]), r[1]))) for r in rows
        }
        self.assertEqual(accepted, sum(choices[policy[0]] for policy in policies))

    def test_last_branch_and_signer_count(self):
        def spend(branch, signers, signatures, height=262_980):
            w = ct.CustodyWitness(ct.EX_CUSTODY, branch, signers, (S,) * signatures)
            return w.unlock(height, 0)

        self.assertEqual(spend(3, 0b1000, 1), (3, [ct.key(2, 0xB2)]))
        self.assertEqual(spend(2, 0b1001, 2), (2, [ct.key(1, 0xA1), ct.key(2, 0xB2)]))
        for bad in ((3, 0b1010, 1), (3, 0b1010, 2), (3, 0b1000, 2), (0, 0b0101, 1), (4, 1, 1)):
            with self.assertRaises(ct.Invalid):
                spend(*bad)
        with self.assertRaises(ct.Invalid):
            spend(3, 0b1000, 1, height=262_979)

    def test_key_that_no_branch_names_is_valid(self):
        w = ct.CustodyWitness(custody((0b011, 2, 0)), 0, 0b011, (S, S))
        self.assertEqual(w.unlock(1, 1), (0, [A, B]))

    def test_wait_boundary(self):
        w = ct.CustodyWitness(custody((1, 1, 65_536)), 0, 1, (S,))
        self.assertEqual(w.unlock(65_636, 100), (0, [A]))
        with self.assertRaises(ct.Invalid):
            w.unlock(65_635, 100)

    def test_useless_branches(self):
        def useless(keys, *rows):
            return ct.useless_branches(tuple(ct.Branch(*r) for r in rows), keys)

        # A and B now, or A alone after a year: both branches are useful.
        self.assertEqual(useless(2, (0b01, 1, 262_980), (0b11, 2, 0)), [])
        # The same with the waits exchanged: A and B gains nothing.
        self.assertEqual(useless(2, (0b01, 1, 0), (0b11, 2, 262_980)), [1])
        # 2 of 3 next to all three pairs: no single pair covers it, together they do.
        pairs = [(0b011, 2, 0), (0b101, 2, 0), (0b110, 2, 0), (0b111, 2, 0)]
        self.assertIn(3, useless(3, *pairs))
        for pair in pairs[:3]:
            self.assertNotIn(1, useless(3, pair, pairs[3]))
        self.assertEqual(ct.useless_branches(ct.EX_CUSTODY.branches, 4), [])


class SwapRules(unittest.TestCase):
    T = ct.EX_SWAP

    def unlock(self, path, height, secret=b"", n=1):
        return ct.SwapWitness(self.T, path, secret, (S,) * n).unlock(height)

    def test_paths(self):
        for height in (1, 99_999, 100_000, 100_001):  # a claim never expires
            self.assertEqual(self.unlock(0, height, ct.EX_SECRET), (0, [self.T.claim_key]))
        self.assertEqual(self.unlock(1, 100_000), (1, [self.T.refund_key]))
        both = [self.T.claim_key, self.T.refund_key]
        self.assertEqual(self.unlock(2, 1, n=2), (2, both))
        for path, height, secret in (
            (1, 99_999, b""),
            (0, 1, b"\x08" * 32),
            (0, 1, ct.EX_SECRET[:31]),
            (0, 1, ct.EX_SECRET + b"\0"),
            (3, 1, b""),
        ):
            with self.assertRaises(ct.Invalid):
                self.unlock(path, height, secret)

    def test_long_secret_that_matches_the_hash(self):
        secret = b"\x07" * 33
        terms = self.T._replace(hash_lock=hashlib.sha256(secret).digest())
        with self.assertRaises(ct.Invalid):
            ct.SwapWitness(terms, 0, secret, (S,)).unlock(1)

    def test_equal_keys(self):
        with self.assertRaises(ct.Invalid):
            self.T._replace(refund_key=self.T.claim_key).params()
        # The same 32 bytes under the other scheme are another key.
        self.T._replace(refund_key=b"\x02" + self.T.claim_key[1:]).params()


class Encoding(unittest.TestCase):
    def test_one_encoding_for_each_witness(self):
        """A changed head either fails to decode or decodes to exactly its bytes."""
        samples = [
            ct.CustodyWitness(ct.EX_CUSTODY, 0, 0b0101, (S, S)).encode(),
            ct.SwapWitness(ct.EX_SWAP, 0, ct.EX_SECRET, (S,)).encode(),
            ct.SwapWitness(ct.EX_SWAP, 1, b"", (S,)).encode(),
            ct.SwapWitness(ct.EX_SWAP, 2, b"", (S, S)).encode(),
        ]
        rng = random.Random(1)
        for data in samples:
            self.assertEqual(decode(data).encode(), data)
            for bad in (data[:-1], data + b"\0"):
                with self.assertRaises(ct.Invalid):
                    decode(bad)
            for _ in range(3000):
                changed = bytearray(data)
                changed[rng.randrange(1, 210)] = rng.randrange(256)
                try:
                    w = decode(bytes(changed))
                except ct.Invalid:
                    continue
                self.assertEqual(w.encode(), changed)


class SwapSearch(unittest.TestCase):
    def test_joint_rule(self):
        for honest, maker in itertools.product("CR", repeat=2):
            self.assertIsNone(find_loss(honest, maker, JOINT_RULE))
            # The first draft of the rule only asked whether the secret was known.
            self.assertIsNotNone(find_loss(honest, maker, FIRST_DRAFT))


class PayoutRules(unittest.TestCase):
    def test_paths(self):
        p, out = ct.EX_PAYOUT, ct.EX_OUTPUT

        def run(path, height=1, outputs=(out,), lock=p.digest(), **kw):
            return ct.payout_unlock(
                lock, path, p.sweep_key, p.sweep_height, height, tx_outputs=list(outputs), **kw
            )

        self.assertEqual(run(0), [])
        self.assertEqual(run(2, 200_000, (), swept_outputs=p.outputs, inputs=3), [p.sweep_key])
        empty = p._replace(outputs=ct.outputs_digest([])).digest()
        self.assertEqual(run(1, lock=empty, inputs=5), [])
        two = [out, out[:-1] + b"\xcd"]
        pair = p._replace(outputs=ct.outputs_digest(two)).digest()
        self.assertEqual(run(0, outputs=two, lock=pair), [])
        for bad in (
            lambda: run(0, outputs=two[::-1], lock=pair),
            lambda: run(0, inputs=2),
            lambda: run(0, min_spend_height=1),
            lambda: run(0, min_age=1),
            lambda: run(0, outputs=(out, out)),
            lambda: run(1),
            lambda: run(2, 199_999, swept_outputs=p.outputs),
            lambda: run(3),
        ):
            with self.assertRaises(ct.Invalid):
                bad()


def _bits(mask):
    return [i for i in range(8) if mask >> i & 1]


if __name__ == "__main__":
    unittest.main()
