# Reproduce the [#126](https://github.com/post-quantum-reserve/core/issues/126) comparison

Run from the repository root with Python 3.9+ (standard library only).

```sh
python3 -m unittest discover -s scripts -p test_compare_emission.py
python3 scripts/compare_emission.py
python3 scripts/compare_emission.py --sweep --years 20 50 100 500 999 1000 1001 2001 10000
```

Each CSV row gives cumulative scheduled atoms at year end and the change
since the preceding year, even when requested years skip dates. Divide by
100,000,000 for PQR. A year is 262,980 blocks. No calendar dates are guaranteed.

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
  the last nonzero baseline subsidy. One pays 2,100 PQR per year, the other
  spreads one basis point of scheduled supply at each anniversary over the
  following year. Both conflict with the current Constitution.
* The sweep varies p over 5, 10, 15, 20, 25 and y over 100, 250, 500,
  1,000, 2,000. It reports 61 distinct model labels including the base run.

Uniform 10/1000 gives 2,100 PQR in year 1,000 and zero in 1,001.
Equal payments maximize the minimum annual extended allocation for a fixed
budget and window. That argument cannot select the budget or window.
Compare annual results with a fee-demand model before drawing conclusions.

Research only. Python integers do not demonstrate bounded consensus arithmetic.
No prices, fee revenue, underclaims, redistribution of balances, adaptive policy,
mining costs or security outcomes are simulated. Demurrage requires a holdings
model. No client should import this script.
