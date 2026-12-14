# Continuum monetary policy

**Pre-launch.** No coin exists yet. The proposed currency is called **continuum**.

**21 million maximum. Half in the first decade. Half of what remains in twice the time.**

That is the whole rule. Every other number on this page follows from it.

| By nominal year | Total issued | Share of the 21M maximum |
|---:|---:|---:|
| 10 | 10,500,000 continuum | 50% |
| 30 | 15,750,000 continuum | 75% |
| 70 | 18,375,000 continuum | 87.5% |
| 150 | 19,687,500 continuum | 93.75% |

Each era is twice as long as the one before (10, 20, 40, 80 years…) and issues half of what remains. Years are nominal: one year is 262,980 blocks at the 2-minute target, so calendar dates shift a little with real block times.

## How it pays miners

The reward falls a little with every block instead of dropping by half every few years, so there is no "halving day". The first block pays about 7.99 continuum, block rewards are about 2.00 continuum at year 10, 0.50 continuum at year 30 and 0.03 continuum at year 150. Formally, total issuance after block `h` is `floor(21,000,000 × 10⁸ × h / (h + 2,629,800))` atoms, and each block may claim the increase from the previous block. The exact consensus text is in [Wave 2 spec §5](../rfcs/specs/wave2-tier1-consensus.md).

Supply stays below 21 million forever, as with Bitcoin. Because rewards are whole atoms (10⁻⁸ continuum), issuance eventually stops: after an astronomically distant block (about 7 × 10¹³ years away) every reward is zero and the schedule has allowed 300 atoms less than 21 million. Actual supply can only be lower: miners who claim less than allowed simply leave those coins unissued forever.

## Who it is fair to

- **Nobody gets coins without mining.** There is no premine, founder share, treasury or sale. Block 0 pays nothing.
- **Early miners get less than under a Bitcoin-style curve.** Year 1 issues 9.1% of the maximum (Bitcoin's schedule issued 12.5% in its first year). The first 30 days issue about 171,000 continuum.
- **Later arrivals still find meaningful issuance.** A quarter of all coins are still unissued at year 30, and one-sixteenth at year 150.

## What it costs holders

Spreading issuance out means more new coins arrive in decades two and three than with Bitcoin at the same age:

| Age of network | New supply per year, continuum | Bitcoin at the same age (approx.) |
|---:|---:|---:|
| Year 10 | 5.6% | ≈4% |
| Year 20 | 1.75% | ≈0.8% |
| Year 30 | 0.86% | ≈0.1% |
| Year 50 | 0.34% | ≈0.003% |

We accept that dilution on purpose. The trade is a longer period in which miners are paid by new coins rather than only by fees. Whether fees alone could secure the network decades from now is unknown for any coin, and this schedule buys time to find out. **It does not guarantee security.** At year 150 new issuance is about 0.04% of supply a year, and fees must carry most of the load by then.

## What is still open

The ten-year founding period is a design choice under test ([#126](https://github.com/post-quantum-reserve/core/issues/126)): founding periods from 4 to 25 years, fee scenarios, and how quickly new mining hardware spreads. The schedule is fixed at Mainnet launch and can never change after that.

## FAQ

- **Is there a tail emission?** No. Issuance shrinks toward zero and, through rounding to whole atoms, eventually reaches it. Total supply always stays below 21 million.
- **Why not copy Bitcoin's halvings?** A sudden 50% (or 75%) drop in miner income is a predictable shock. A smooth curve avoids it, and it keeps more coins for later generations.
- **Does anyone control the schedule?** No. It is a fixed function of block height, checked by every node. Its Lean 4 spec and proofs are pending: `lean/monetary-invariants` currently proves the legacy halving prototype, and the re-lock to this schedule must land before any node enforces it ([`ARCHITECTURE.md`](../ARCHITECTURE.md) §4.2).

---

*Method note:* The Bitcoin column uses Bitcoin's schedule with nominal years of 52,560 blocks (10-minute target), the same method as the Continuum column, so real calendar years differ slightly. The Continuum figures come from the exact formula: issuance during the year ending at that age, divided by supply at its start.
