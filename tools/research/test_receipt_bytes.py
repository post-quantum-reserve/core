"""Independent wire examples and boundary checks for the #157 estimate."""

import unittest

from receipt_bytes import CASES, traffic


class ReceiptTests(unittest.TestCase):
    def test_wire_sizes(self):
        # W-1 and W-3 are published vectors. Derived examples include
        # 144 header bytes, a one-byte count and a 53-byte coinbase (1+8+1+1+41+1).
        self.assertEqual([(x.name, x.wire, x.signatures) for x in CASES], [
            ("sparse", 8185, 1),
            ("W-1", 1972987, 247),
            ("payment-change-mixed", 1870722, 233),
            ("W-3", 190012, 3),
        ])

    def test_sparse_crossover_and_fallback(self):
        case = CASES[0]
        self.assertEqual(traffic(case, 7855).initial_saving_bytes, 1)
        self.assertEqual(traffic(case, 7856).initial_saving_bytes, 0)
        self.assertEqual(traffic(case, 7857).initial_saving_bytes, -1)
        self.assertEqual(traffic(case, 100).total_after_signature_fetch, 8285)
        self.assertEqual(traffic(case, 100).total_after_block_refetch, 8614)

    def test_different_occupancy(self):
        # 247 signatures versus three, even though both blocks are near full weight.
        self.assertEqual(traffic(CASES[1], 200000).initial_saving_bytes, 1740432)
        self.assertEqual(traffic(CASES[3], 200000).initial_saving_bytes, -176432)

    def test_negative_size(self):
        with self.assertRaises(ValueError):
            traffic(CASES[0], -1)


if __name__ == "__main__":
    unittest.main()
