"""Run python3 -m unittest discover -s scripts -p test_compare_emission.py."""
import random
import unittest

import compare_emission as m


class EmissionTests(unittest.TestCase):
    def test_wave2_vectors(self):
        for h, reward, total in [
            (0, 0, 0), (1, 1326445082, 1326445082),
            (16406, 1326445082, 21761658015292),
            (16407, 1316082229, 21762974097521),
            (1049984, 673585393, 1049999998721050),
            (1049985, 663222541, 1050000661943591),
            (17882540, 10040, 2099984298360234),
            (17882541, 9961, 2099984298370195),
            (31909670, 1, 2099999981036100),
            (31909671, 0, 2099999981036100),
            (41999361, 0, 2099999981036100),
        ]:
            self.assertEqual(m.baseline(h), total)
            self.assertEqual(total - m.baseline(max(h - 1, 0)), reward)

    def test_step_edges(self):
        for i in range(1, 2561):
            for h in (16406 * i, 16406 * i + 1):
                epoch, rem = divmod(h - 1, 1049984)
                expected = 0 if epoch >= 40 else (
                    1326445082 * (128 - rem // 16406) // 2**(epoch + 7))
                self.assertEqual(m.baseline(h) - m.baseline(h - 1), expected)

    def test_uniform(self):
        def supply(h):
            return m.hybrid(h, 10, 1000)
        end = 262980000
        self.assertEqual(supply(1), 1194599123)
        self.assertEqual(supply(m.YEAR), 295722053553728)
        self.assertEqual(supply(200 * m.YEAR), 1932000000000000)
        self.assertEqual(supply(end - 1), m.CAP - 798540)
        self.assertEqual(supply(end), m.CAP)
        self.assertEqual(supply(end + 1), m.CAP)
        self.assertEqual(m.hybrid(end, 10, 1000, m.TERMINAL), m.TERMINAL)

    def test_comparators(self):
        for n in (0, 1, 2):
            h = m.LAST + n * m.YEAR
            values = dict(m.schedules(h))
            self.assertEqual(values["uncapped-fixed"], m.TERMINAL + n * m.TAIL)
            expected = m.TERMINAL
            for _ in range(n):
                expected += expected // 10000
            self.assertEqual(values["uncapped-proportional"], expected)
        self.assertEqual(m.stretch(1, 2, m.TERMINAL), 663222541)
        self.assertEqual(dict(m.schedules(5 * m.YEAR))["hyperbolic-5"], m.CAP // 2)

    def test_frontier_eras(self):
        for years in (4, 5, 10, 15, 20, 25):
            start = 0
            for n in range(1, 10):
                end = (2**n - 1) * years * m.YEAR
                expected = m.CAP * (2**n - 1) // 2**n
                for stepped in (False, True):
                    values = [m.frontier(end + d, years, stepped=stepped)
                              for d in (-1, 0, 1)]
                    self.assertEqual(values[1], expected)
                    self.assertEqual(values, sorted(values))
                mid = (start + end) // 2
                self.assertGreater(m.frontier(mid, years),
                                   m.frontier(mid, years, stepped=True))
                start = end

    def test_frontier_launch_and_boundaries(self):
        self.assertEqual(m.frontier(1), 798539509)
        self.assertEqual(m.frontier(30 * 720), 17107942973523)
        self.assertEqual(m.frontier(150 * m.YEAR), 1968750000000000)
        for h in (0, 1, 720, 5040, 21600, m.YEAR, 2**64 - 1):
            # Independent complement form using ceiling division.
            remaining = -(-(m.CAP * 2629800) // (h + 2629800))
            self.assertEqual(m.frontier(h), m.CAP - remaining)
        self.assertEqual(m.CAP - m.frontier(2**64 - 1), 300)
        for h, years in ((-1, 10), (1, 0)):
            with self.assertRaises(ValueError):
                m.frontier(h, years)

    def test_frontier_division_free(self):
        # #142: the 21 spec anchors also accept floor((C*h + d)/(h + K)) for any d in
        # 0..299 (d = 128 first differs at h = 6,253). Floor is the unique q with
        # q*(h+K) <= C*h < (q+1)*(h+K), so check that at every height through year 1
        # and at seeded u64 heights, with C and K fixed here, not taken from the module.
        cap, k = 2_100_000_000_000_000, 2_629_800
        rng = random.Random(142)
        # C*K mod (h+K) == 1 at 94,333,737,591,958,793, so any offset d >= 1 changes
        # the floor there (found in the Codex review of #193).
        heights = [*range(m.YEAR + 1), *(rng.randrange(2**64) for _ in range(20_000)),
                   94_333_737_591_958_793, 2**64 - 1]
        for h in heights:
            q = m.frontier(h)
            self.assertLessEqual(q * (h + k), cap * h, h)
            self.assertLess(cap * h, (q + 1) * (h + k), h)
            # Equivalent complement form, C - ceil(C*K/(h+K)).
            self.assertEqual(q, cap + (-cap * k) // (h + k), h)
        self.assertEqual(m.frontier(0), 0)
        self.assertEqual([m.frontier(h) - m.frontier(h - 1) for h in (6252, 6253, 6254)],
                         [794_756_767, 794_756_163, 794_755_561])

    def test_frontier_rounding(self):
        def reward(h):
            return m.frontier(h) - m.frontier(h - 1)
        self.assertEqual([reward(39446999), reward(39447000)], [3119296, 3119297])
        # At a distant height the ideal rate is below one atom per block.
        h = 100_000_000_000
        self.assertEqual({reward(h + i) for i in range(10)}, {0, 1})

    def test_frontier_step_rates(self):
        for y, annual in [(1, 1050000), (10, 1050000), (11, 262500),
                          (30, 262500), (31, 65625)]:
            delta = (m.frontier(y * m.YEAR, stepped=True)
                     - m.frontier((y - 1) * m.YEAR, stepped=True))
            self.assertEqual(delta, annual * 10**8)

    def test_sweep(self):
        previous = dict(m.schedules(0, True))
        self.assertEqual(len(previous), 67)
        self.assertEqual(set(previous.values()), {0})
        for h in [1, m.LAST, m.LAST + 1] + [
            y * m.YEAR + d for y in (250, 500, 1000, 2000, 10000)
            for d in (-1, 0, 1)
        ]:
            current = dict(m.schedules(h, True))
            self.assertEqual(current.keys(), previous.keys())
            for name, total in current.items():
                self.assertGreaterEqual(total, previous[name], name)
                if not name.startswith("uncapped"):
                    self.assertLessEqual(total, m.CAP, name)
            previous = current
        for name, total in previous.items():
            if name.startswith(("uniform", "taper", "blend", "stretch", "75-")):
                self.assertEqual(total, m.CAP, name)
