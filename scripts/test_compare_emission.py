"""Run python3 -m unittest discover -s scripts -p test_compare_emission.py."""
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

    def test_proposal(self):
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

    def test_sweep(self):
        previous = dict(m.schedules(0, True))
        self.assertEqual(len(previous), 61)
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
