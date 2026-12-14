# Reproduce the [#126](https://github.com/post-quantum-reserve/core/issues/126) comparison

Run from the repository root with Python 3.9+ (standard library only).

```sh
python3 -m unittest discover -s scripts -p test_compare_emission.py
python3 scripts/compare_emission.py --years 1 5 10 11 25 30 31 50 70 75 100 125 150 1000
python3 scripts/compare_emission.py --sweep --years 20 50 100 500 999 1000 1001 2001 10000
```

Each CSV row gives cumulative scheduled atoms at year end and the change
since the preceding year, even when requested years skip dates. Divide by
100,000,000 for continuum. A year is 262,980 blocks. No calendar dates are guaranteed.

## Expanding Frontier

Half of the remaining supply is scheduled in each era. Each era lasts
twice as long as the last. With a ten-year start, 50%, 75%, 87.5% and
93.75% are scheduled by years 10, 30, 70 and 150. These are targets for
scheduled issuance, independent of claims or subsequent ownership.

* **frontier-10** uses floor(C h / (h + K)), K = 2,629,800 blocks.
  At h = K(2^n − 1) the ideal remaining fraction is 1/2^n. Annual CSV
  amounts are actual differences of scheduled totals. For example year 150
  pays 8,254.71698114 continuum. The instantaneous rate at its end is 8,203.125
  continuum/year, obtained by differentiating the continuous curve.
* **frontier-step-10** interpolates linearly between the same exact era
  endpoints before flooring. The ideal reward rate falls 75% at each
  transition. Year 5 reaches 25% here versus about 33.33% for the smooth curve.
* The sweep also includes smooth founding periods of 4, 15, 20 and 25 years.
  **hyperbolic-5** is the five-year case under its original CSV label.

Both forms floor the cumulative total once. Block h pays S(h) − S(h−1)
for h ≥ 1, with zero at genesis. Cumulative supply never decreases. Individual
rewards can rise by one atom due to rounding. For smooth ten-year issuance
only, the first zero subsidy after genesis occurs at h = 74,311,696,405.
Rewards then alternate irregularly between zero and one, the last positive
reward within u64 is at h = 18,408,599,999,997,370,200, and every later u64
height pays zero, leaving 300 atoms below C at maximum u64 height. No
explicit clamp is involved. The stepped form has different boundaries. The numerator fits 115 bits and
h + K needs up to 65 bits. Widen before both operations. The stepped
comparator uses arbitrary precision and has different intermediate bounds.

## Other comparisons

* **wave2** follows [v5.2 §5](../rfcs/specs/wave2-tier1-consensus.md), including
  its terminal D = 2,099,999,981,036,100 atoms. Other capped models use the
  full C = 2,100,000,000,000,000 unless marked matched-terminal.
* **stretch-f** evaluates the baseline at height h/f, interpolating before
  normalizing to C. **blend-p** puts p percent on stretch-8 and the rest
  on the normalized baseline. Each component floors separately.
* **uniform-p-y** puts p percent on a straight line over y years from genesis
  and the rest on the normalized baseline. **matched-terminal** uses D for
  the same 10%, 1,000-year experiment. **taper** replaces linear progress x
  with x(2−x) for x between zero and one. **75-15-10** allocates 75% on
  the normalized baseline and 15% and 10% uniformly over 100 and 1,000 years.
* **hyperbolic-5** floors C h / (h + 5 years in blocks), approaching C−1
  atoms in integer arithmetic. Both **uncapped** counterfactuals begin after
  the last nonzero baseline subsidy. One pays 2,100 continuum per year, the other
  spreads one basis point of scheduled supply at each anniversary over the
  following year. Both conflict with the current Constitution.
* The sweep varies p over 5, 10, 15, 20, 25 and y over 100, 250, 500,
  1,000, 2,000. It reports 67 distinct model labels including the base run.

Uniform 10/1000 gives 2,100 continuum in year 1,000 and zero in 1,001.
Equal payments maximize the minimum annual extended allocation for a fixed
budget and window. That argument cannot select the budget or window.
Compare annual results with a fee-demand model before drawing conclusions.

Research only. Python integers do not demonstrate bounded consensus arithmetic.
No prices, fee revenue, underclaims, redistribution of balances, adaptive policy,
mining costs or security outcomes are simulated. Demurrage requires a holdings
model. No client should import this script.
