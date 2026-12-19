"""Fast regression checks. Full weekly runs are opt-in."""

import unittest

import recovery_timing as m


class RecoveryTests(unittest.TestCase):
    def test_boundaries(self):
        self.assertEqual([m.debit(n) for n in (0, 1, 360, 361, 3240, 3241, 9000)],
                         [0, 5, 5, 10, 45, 50, 50])
        self.assertEqual(m.saturated_blocks(172801, 10, 172800), 0)
        self.assertEqual(m.saturated_blocks(172800, 10, 172800), 1)
        with self.assertRaises(ValueError):
            m.saturated_blocks(1, 1, 7 * m.DAY)

    def test_floor_binds_all_week(self):
        self.assertEqual(m.target(0), m.ANCHOR)
        self.assertEqual(m.target(-2 * m.DAY), m.ANCHOR // 2)
        self.assertEqual(m.target(2 * m.DAY), m.ANCHOR * 2)
        for pace in m.FLOORS:
            drift_min = 180 * m.DAY - (m.saturated_blocks(1, pace, 7 * m.DAY)) * 120
            self.assertGreaterEqual(m.target(drift_min), 1 << 248)
            self.assertLess(53 * m.log(2) * 12000 * m.ANCHOR / (1 << 248), pace)

    def test_paired_sweep(self):
        results = [m.sensitivity(p) for p in m.FLOORS]
        self.assertEqual(results[0], (10, 1500, 16413, 50, 1500, 1500))
        self.assertEqual(results[-1], (60, 1500, 2736, 40, 1499, 0))
        self.assertEqual([r[-1] for r in results], [1500, 1499, 1324, 856, 665, 438, 115, 0, 0])

    def test_control_paths_and_supply(self):
        self.assertEqual(m.supply(m.K), 1_050_000_000_000_000)
        self.assertEqual(m.week(0, True, .01, 0)[:2], (168, 1463))
        self.assertEqual([m.week(0, True, 1, i)[1] for i in range(3)], [9838, 14890, 19853])
