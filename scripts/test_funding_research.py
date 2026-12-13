import unittest

import funding_research as m


class FundingResearchTests(unittest.TestCase):
    def test_fixed_crossover_and_rate(self):
        # K=10, year 90: 90% issued. 21,000 per year adds 210,000 by Y100.
        rows = list(m.schedules(10, 21000, 0))
        self.assertEqual(rows[89], (90, 18900000, 18900000, 90))
        self.assertEqual(rows[99][1:3], (19110000, 19110000))

    def test_compounding_boundaries(self):
        # At K=25 and t=100 the slope is 33,600 on 16.8M, exactly 20 bp.
        rows = list(m.schedules(25, 0, .002))
        self.assertEqual(rows[99], (100, 16800000, 16800000, 100))
        self.assertAlmostEqual(rows[100][1], 16833600)
        # Sum 16.8M * (1/500)^n / n! for n=0..5. Remainder < 2e-12 units.
        self.assertAlmostEqual(rows[100][2], 16833633.622411204, delta=1e-8)

    def test_grid(self):
        data = iter(m.comparisons())
        next(data)
        rows = {(mode,k,p,y): rest for mode,k,p,y,*rest in data}
        self.assertEqual(len(rows), 462)
        for (mode,k,p,y), (switch,supply,units,opening,closing,share,*gaps) in rows.items():
            self.assertEqual(opening is None, y == 1)
            self.assertEqual(share is None, y < 25)
            if y == 25:
                self.assertEqual(share, 1)
            if p == "fixed6574.5" and y <= 150:
                self.assertEqual(supply, rows[mode,k,"cap",y][1])
            if p == "cap" and y == k:
                self.assertEqual(supply, 10500000)
            self.assertGreater(units, 0)
        # K=10: Y9 9/19 and Y10 1/2. Difference 1/38 of cap.
        row = rows["annual",10,"cap",10]
        self.assertAlmostEqual(row[3], 10000/18)
        self.assertAlmostEqual(row[4], 10000/19)
        self.assertEqual(row[-3:], [0,0,0])
        # At K=25 the previous share of closing supply is (149*175)/(174*150).
        late = rows["continuous",25,"cap",150]
        self.assertAlmostEqual(late[-1], 20 - 10000/1044)

    def test_fee_models_and_denominators(self):
        data = iter(m.sensitivity())
        next(data)
        count = 0
        matched = {}
        for row in data:
            count += 1
            if row[2] == "cap":
                self.assertEqual(row[9], 0)
            if row[:4] == ("continuous", 25, "10bp", 150) and row[5:7] == (.5, .05):
                matched[row[4]] = row
        self.assertEqual(count, 2*3*11*4*2*(1+6*6))
        # Equal absolute fees preserve the missing 5% of 0.5 bp.
        a, b = matched["equal_amount"], matched["equal_yield"]
        self.assertAlmostEqual(a[7] - b[7], .025)
        # Both endpoints follow the 10 bp floor. The alternating series for
        # 10000*(1-exp(-1/1000)) gives 9.99500166625 bp on closing supply.
        # The capped benchmark earns 10000/1044 bp. At 95% valuation,
        # 0.5 bp of cap buys 10/19 bp of own value vs 0.5 bp for equal yield.
        for row, cap_income, own_income, breakeven in (
            (a, 9.99525158294, 10.52131745572, .041666586845),
            (b, 9.97025158294, 10.49500166625, .039681518707),
        ):
            self.assertAlmostEqual(row[7], cap_income, delta=1e-9)
            self.assertAlmostEqual(row[10], own_income, delta=1e-9)
            self.assertAlmostEqual(row[11], breakeven, delta=1e-10)
        self.assertLess(b[9], 0)

    def test_installment_balances(self):
        self.assertEqual(list(m.payout_ledger([6,0,3], 3)),
                         [(2,4), (2,2), (3,2), (1,1), (1,0)])

    def test_conservation(self):
        self.assertEqual(list(m.payouts([6,0,3], 3)), [2,2,3,1,1])
        data = iter(m.timing())
        next(data)
        rows = list(data)
        self.assertEqual(len(rows), 12)
        by_profile = {(r[0], r[1]): r for r in rows}
        self.assertEqual(by_profile["intermittent", 1][6:], (3, 3, 9000))
        self.assertEqual(by_profile["intermittent", 10][6:], (3, 0, 0))
        self.assertEqual(by_profile["smooth", 2016][4], 1007.5)
        for _, window, received, paid, balance, runoff, *_ in rows:
            self.assertEqual(received, 10000)
            self.assertAlmostEqual(paid + runoff, received)
            self.assertAlmostEqual(balance, runoff)
            if window == 1:
                self.assertEqual(balance, 0)
