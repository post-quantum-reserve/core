# Research comparison for #152

Off-consensus scenarios only. Keep the capped Testnet reference and the existing
#126 calculator unchanged. Run from the repo root with Python 3.

```sh
python3 scripts/funding_research.py > schedules.csv
python3 scripts/funding_research.py --income > income.csv
python3 scripts/funding_research.py --timing > timing.csv
python3 -m unittest discover -s scripts -p 'test_funding_research.py'
```

## Schedules

462 rows cover two calendars, K of 10, 15 or 25 nominal years, seven policies
and eleven anniversaries. A year is 262,980 blocks. Supply uses whole PQR as
the display unit and assumes full claims with no burns. The capped path uses
the existing integer frontier function. Floating point tails are research
approximations. They override no protocol rule.

Compare the cap with fixed annual minimums of 6,574.5, 13,149 and 21,000
units and proportional minimums of 10, 20 and 25 basis points per year.
One bp is 0.01%. These are minimums on annual issuance, never additions.
Unlike the legacy controls, they can activate while the baseline is positive.

- Annual takes the larger of the scheduled annual increment and the minimum
  on opening supply, starting from zero. No atom rounding of the tail.
- Continuous uses S = C t/(t+K), C = 21 million. Switch when the slope equals
  F for a fixed minimum or r S for a proportional rate. Continue from the
  switch supply linearly at F or exponentially at r. Switch year is blank
  for the cap and annual rows.
- Annual units are the last one-year difference, even for sparse checkpoints.
  Opening yield starts undefined. Closing yield drives the income cases.
  Retention is the unchanged holder's share relative to year 25, blank before
  then. Purchasing power is unknown. Fee gaps equal max(0, target minus closing
  yield) for illustrative targets of 5, 10 and 20 bp of each policy's own value.
  No target establishes funding adequacy.

## Income

For issuance yield i, cap yield c, fee yield f and aggregate valuation discount d,
gross income in bp of capped value is i(1−d)+f with equal fee amounts, or
(i+f)(1−d) with equal fee yields. Compare with c+f. Divide by 1−d for income
as bp of the policy's own value. Equal-income discounts are (i−c)/i and
(i−c)/(i+f) respectively. Cap rows use zero as a reference. Discounts are
fractions. A 5% discount in value corresponds to d=0.05.

Two calendars × three K × eleven years × four fee assumptions × two fee models
× (one cap + six alternatives × six discounts) gives 19,536 rows. Excluding
fixed13149 and fixed21000 recovers the original 13,200 cases. Rows can have
identical outcomes. These are stress assumptions, not independent observations.
Compare policies at the same K before varying K. The model omits endogenous
demand and fee elasticity. Do not interpret choice shares as valuation discounts.

## Timing

Each of three synthetic streams receives 10,000 units across 10,000 periods.
Pay equal installments starting at receipt over 1, 10, 100 or 2,016 periods.
Start with zero balance. Each period credits receipts and deducts installments
in units of 1/window. Record the outstanding balance after the final in-period
payment and compare it with the subsequent payouts. Report population standard deviations and zero payouts
within the original interval only. Report remaining payments separately so
delayed income cannot disappear from the accounting. No response by users or
miners is modeled. Smoothing changes timing without creating additional income.
