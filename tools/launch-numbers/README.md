# `launch-numbers` — Recompute Wave 2 Section 6 Launch Estimates

`launch_numbers.py` reproduces and checks every `[estimate]` figure in section 6 of [`rfcs/specs/wave2-tier1-consensus.md`](../../rfcs/specs/wave2-tier1-consensus.md) (`v5.4`) directly from the consensus rules in sections 3, 5, and 6, and compares the section 6.1 fixed-height Bitcoin beacon rule against an alternative BIP 113 median-time rule across synthetic hashrate drifts and all 25 completed 2026 Bitcoin mainnet difficulty periods.

The script uses only the Python 3 standard library and never opens a network connection.

## Usage

```bash
# Print Markdown comparison and abort-share tables
python3 tools/launch-numbers/launch_numbers.py

# Print the full structured report as JSON
python3 tools/launch-numbers/launch_numbers.py --json

# Rerun with custom launch parameters or a custom Bitcoin difficulty-period CSV
python3 tools/launch-numbers/launch_numbers.py \
  --periods-csv tools/launch-numbers/bitcoin_periods_2026.csv \
  --lead-days 7 \
  --horizon-days 14 \
  --hashrate 1000000000 \
  --safety-factor 10 \
  --anchor 0x100000000000000000000000000000000000000000000000000

# Run the unit test suite (including Lean ASERT vectors and §5 emission anchors)
python3 -m unittest discover -s tools/launch-numbers -p 'test_*.py' -v
```

## Model Assumptions

1. **Bitcoin hashrate and drift (§6.1):**
   - **Baseline rate:** Nominal Bitcoin block production is a homogeneous Poisson process at $\lambda_0 = 1 / 600\text{ blocks/s}$ (one block per $600\text{ s}$).
   - **Synthetic drift sweep (`±1%, ±2%, ±5%, ±10%, ±20%`):** Blocks arrive $p\%$ faster or slower than one per $600\text{ s}$, i.e. $\lambda = (1 + d) / 600\text{ blocks/s}$ (mean spacing $600 / (1 + d)\text{ s}$, proportional to hashrate at fixed Bitcoin difficulty) for $d \in \{-0.20, -0.10, -0.05, -0.02, -0.01, 0, +0.01, +0.02, +0.05, +0.10, +0.20\}$, held constant from $T_{\text{freeze}}$ through the $K_{\text{BTC}} = 6$-th confirmation block with no mid-window Bitcoin difficulty retarget.
   - **2026 empirical Bitcoin speeds ([`bitcoin_periods_2026.csv`](./bitcoin_periods_2026.csv)):** Contains all 25 completed 2,016-block Bitcoin mainnet difficulty periods that ended in 2026 (`929,375 → 979,775`, `2025-12-25T03:39:13Z` to `2026-12-12T07:16:06Z`, verified by double-SHA-256 PoW from raw 80-byte headers fetched via `https://mempool.space/api/v1/blocks` on `2026-12-23`, tip `981,287` prior to the `981,792` retarget). Each period's empirical rate $\hat{\lambda}_i = (\text{end\_height} - \text{start\_height}) / (\text{end\_timestamp} - \text{start\_timestamp})$ is evaluated as a constant-rate Poisson process over a launch window, and the unweighted average abort share is taken across all 25 periods.

2. **Random vs. expected block times:**
   - **Section 6.1 (random block times):** Bitcoin inter-block arrival times are i.i.d. $\text{Exp}(\lambda)$ random variables. By memorylessness of the exponential distribution, the remaining wait from $T_{\text{freeze}}$ to `H_tip + 1` is also $\text{Exp}(\lambda)$, so block `H_btc = H_tip + ΔH` is the $\Delta H$-th arrival ($T_{\Delta H} \sim \text{Erlang}(\Delta H, \lambda)$) and its 6th confirmation (`H_btc + 5`) is the $(\Delta H + 5)$-th arrival. Header timestamps in the Poisson abort model equal wall-clock arrival times. For worst-case pre-launch disclosure lead time, both honest wall-clock timestamps (`0 s` slack) and Bitcoin's `+2 h` (`7,200 s`) future header-timestamp acceptance limit are reported.
   - **Section 6.2 (deterministic expected block times, no hashing):** Launch hashrate is assumed constant over the simulation horizon (default `14 d = 1,209,600 s`). No hashing or Monte Carlo sampling is performed: each candidate block $h \ge 1$ uses exact integer §3.3.1 `asert_next_target_u256` and canonical 23-bit-mantissa `compress` / `expand` (`T_h = expand(compress(expected_target_256))`), advances cumulative wall time by its exact expected wait $120 \times \text{initial\_wait\_factor} \times (\text{anchor} + 1) / (T_h + 1)$ (evaluated in 80-digit `decimal.Decimal`), and sets block $h$'s consensus header timestamp from §3.2 `max(floor(cumulative_secs), parent_timestamp, mtp11 + 1)` starting at `G.timestamp = 0`.

3. **Starting target and `GENESIS_NBITS` inputs (§6.2):**
   - **Cold-start starting target:** `anchor = expand(G.n_bits) = 2²⁰⁰` (`n_bits = 0x1a010000`, matching §6.2 item 2). At `2²⁰⁰`, neither `10×` hard-side relaxation nor `1,000×` easy-side tightening approaches `[MIN_TARGET = 1, MAX_TARGET = 2²⁵²]`.
   - **`GENESIS_NBITS` calibration:** Evaluated with exact integer division `compress(clamp(⌊2²⁵⁶ / (H_expected · F_safety · 120)⌋ − 1, 1, 2²⁵²))`. Default CLI inputs are `H_expected = 1,000,000,000 H/s` (`1 GH/s`, illustrative reference input) and `F_safety = 10` (`GENESIS_NBITS = 469,822,095 = 0x1c00ea8f`).
   - **Precision rules:** Targets, `n_bits`, heights, timestamps, and coin amounts in atoms (`1 PQR = 10⁸` atoms) are exact Python integers (`int`), tested against [`vectors/asert_vectors.json`](../../vectors/asert_vectors.json) and all 21 §5 emission anchors. Rounded coin figures and ASERT expected-time trajectories use `fractions.Fraction` and `decimal.Decimal`; `float` is used only for Poisson/normal probabilities and period-spread statistics.

4. **What the model leaves out:**
   - **Mid-window Bitcoin 2,016-block difficulty adjustments:** Under uniform epoch phase, `936 / 2,016 = 46.4%` of 7-day freezes and `1,944 / 2,016 = 96.4%` of 14-day freezes cross a Bitcoin retarget boundary before `H_btc`. If hashrate drifted earlier in the epoch, a mid-window retarget pulls post-retarget block speed back toward `600 s/block` and lowers abort odds; if a temporary pre-freeze spike or drop reverses after the retarget, the retarget pushes block speed away from `600 s/block` and raises abort odds.
   - **The 2026 averages:** the main figure holds each period's speed for the whole freeze, which is an upper-end figure. With the speed changing at each retarget inside the freeze, the same CSV gives about 22.0% (7 days) and 43.3% (14 days); the script prints both.
   - **A miner who wants the launch to abort:** all figures assume honest miners. A miner can stamp blocks as old as the median allows or up to 2 h ahead, withhold blocks, or mine a secret fork, to move which block the median-time rule chooses or to make the launch abort (a delay of at least 48 h, not a gain in the genesis value). The 6 h worst-case lead also assumes no secret fork.
   - **Non-Bitcoin and consensus edge effects:** drand `quicknet` round unavailability at `GENESIS_TIMESTAMP + 3,600 s`, miner timestamp jitter within Bitcoin's `(MTP_11, local_clock + 2 h]` interval, Bitcoin reorgs deeper than `K_BTC − 1 = 5` blocks, and stochastic block-arrival variance around the §6.2 expected-time cold-start curve.
