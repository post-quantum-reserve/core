# How long does a block allowance protect an absent owner?

Research for #180 and #183. Run `python3 scripts/recovery_timing.py --controls`
from the repository root with Python 3.10+. Omit the flag for just the fast sweep.
All scenarios are synthetic. This changes no consensus rule.

## What the model measures

A hypothetical agent is already eligible for 5 units including fees in the first
new block, then 5 every 360 blocks up to a lifetime allocation of 50. Draws are
included immediately. The clock starts at restoration after a 180-day interruption
and includes the initial wait. Full use requires 3,241 new blocks. At 10 seconds
between successors those 3,240 intervals take nine hours after the first draw.
At 54 seconds they take 48.6 hours even with an immediate first draw.

With 1% mining capacity, no intervening blocks and full elapsed-time credit,
1,500 paired paths give the following counts within 48 hours.

| Minimum seconds between successors | Median blocks | Median debit | Over 20 | All 50 |
|---:|---:|---:|---:|---:|
| 10 | 16,413 | 50 | 1,500 | 1,500 |
| 30 | 5,471.5 | 50 | 1,500 | 1,499 |
| 45 | 3,647.5 | 50 | 1,500 | 1,324 |
| 50 | 3,283 | 50 | 1,500 | 856 |
| 51 | 3,218.5 | 45 | 1,500 | 665 |
| 52 | 3,156.5 | 45 | 1,500 | 438 |
| 53 | 3,097.5 | 45 | 1,500 | 115 |
| 54 | 3,039.5 | 45 | 1,500 | 0 |
| 60 | 2,736 | 40 | 1,499 | 0 |

## Recovery controls

The second table uses a 10-second floor. Each isolated block is forced at an
even subdivision of the outage. A seven-day cap credits each individual gap
up to seven days. Each row reports medians and the fraction exhausting 50.
Maturity runs from the first returned block through its 720 successors. All
paths here reached it within a week. The issuance ratio compares seven days
of scheduled supply with 5,040 blocks from the same return height.

| Gap credit | Capacity | Isolated blocks | All 50 by 48h | Hours to maturity | Week issuance ratio |
|---|---:|---:|---:|---:|---:|
| Full | 1% | 0 | 1,500/1,500 | 2.000 | 11.7066 |
| 7 days | 1% | 0 | 0/1,500 | 106.779 | 0.3092 |
| 7 days | 100% | 0 | 600/600 | 3.107 | 1.9594 |
| 7 days | 100% | 1 | 600/600 | 2.000 | 2.9455 |
| 7 days | 100% | 2 | 600/600 | 2.000 | 3.9274 |

A per-gap cap can stall a weak return and still accelerate a fragmented
recovery. Keep any hard budget finite across all releases. Test candidate
difficulty rules against both outcomes before selecting parameters. Include
work accumulated, reorganization outcomes and observed node throughput in
the next comparison. These figures cannot establish finality or a safe cap.

## Reproduction assumptions

- The study uses the [Wave 2 draft](../rfcs/specs/wave2-tier1-consensus.md)
  supply formula at height K plus the isolated prefix, and a study-specific
  compact ASERT model with 120-second spacing, two-day half-life, anchor
  2^200 and maximum target 2^252. Timestamps truncate elapsed seconds.
- SplitMix64 stream i starts at 0xCAFE260000 + 3100013i. The first wait is
  exponential at the current target with a one-second minimum. Later waits
  take the larger of the mining draw and the processing floor.
- With full credit and no isolated blocks, at most 60,480 blocks fit in a
  week. Even subtracting 120 seconds for every block leaves at least 156 days
  of drift in the 48-hour sweep and at least 96 days over the week. The smallest
  uniform draw is 2^-53. Even the longest successor draw at 1% capacity is
  bounded by 53 × ln(2) × 12,000 / 2^48 seconds. Counting by the floor is
  therefore exact for these streams. Capped paths simulate every block.
- There is one selected history and no competing payment, inclusion delay,
  timestamp disagreement or intervention. The floors are sensitivity inputs.
  Neither frequency in the real world nor physical energy is estimated.
