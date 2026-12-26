# `hopping-sim` — Profit-Switching Miner Model for Wave 2 ASERT-2d

`hopping_sim.py` models miners who switch machines between PQR and other coins for profit under the parent-anchored 256-bit integer `ASERT-2d` difficulty rule (`H = 172,800 s = 2 days`, `T = 120 s`) defined in [`rfcs/specs/wave2-tier1-consensus.md`](../../rfcs/specs/wave2-tier1-consensus.md) sections 3.2, 3.3, 3.3.1, and 5. Unlike [`crates/adversary-sim/src/a2_partition.rs`](../../crates/adversary-sim/src/a2_partition.rs), which models a one-time loss or network split of miners, this tool models a profit-switching group (`1×`, `3×`, and `10×` the steady miners' hash rate) that repeatedly joins and leaves after a reaction delay (`10 min`, `1 h`, and `6 h`), as well as one-time price steps (`+50%` and `-50%`) and a `1-day` visitor group that never returns.

The script uses only the Python 3 standard library, performs no hashing, and never opens a network connection.

## Usage

```bash
# Print the full 90-day Markdown report (all tables, 5 seeded runs per row)
python3 tools/hopping-sim/hopping_sim.py

# Emit the full structured report and assumption manifest as JSON
python3 tools/hopping-sim/hopping_sim.py --json

# Rerun with custom assumptions from flags or an untrusted JSON config file
python3 tools/hopping-sim/hopping_sim.py \
  --days 90 \
  --runs 5 \
  --seed 20261223 \
  --parity-difficulty 1.5 \
  --join-margin 0.05

# Run deterministic unit tests (including all 560 Lean ASERT vectors)
python3 -m unittest discover -s tools/hopping-sim -p 'test_*.py' -v
```

## Consensus Rules vs. Model Assumptions

Every input is explicitly classified below as either a fixed consensus rule from [`rfcs/specs/wave2-tier1-consensus.md`](../../rfcs/specs/wave2-tier1-consensus.md) (`[spec]`) or a scenario parameter (`[assumption]`):

- **Consensus rules `[spec]`:**
  - Target block spacing $T = 120\text{ s}$ and half-life $H = 172,800\text{ s}$ (`2 days`), evaluated with exact integer parent-anchored `asert_next_target_u256`, clamped to $[\text{MIN\_TARGET} = 1,\; \text{MAX\_TARGET} = 2^{252}]$, and quantized through canonical 23-bit-mantissa `compress` / `expand` (`n_bits`) on every block (§3.3, §3.3.1), verified against all 560 `asert` rows (plus `nbits`, `compress`, and `timestamps` rows) in [`vectors/asert_vectors.json`](../../vectors/asert_vectors.json).
  - Honest miner header timestamps follow §3.2 `max(floor(wall_clock), parent.timestamp, mtp11 + 1)` starting from `G.timestamp = 0`.
  - Block rewards follow §5 Expanding Frontier exact integer division `scheduledSupplyAfter(h) = ⌊(C · h) / (h + K)⌋` and `subsidyAtHeight(h) = S(h) − S(h − 1)` with $C = 2,100,000,000,000,000$ atoms (`21,000,000 PQR`) and $K = 2,629,800$ blocks (`10` nominal Julian years).
- **Simulation inputs `[assumption]`:**
  - **Horizon and Monte Carlo spread `[assumption]`:** `90 days` (`7,776,000 s` = `64,800` planned blocks = `505,010.02004008 PQR` scheduled emission from height `1..=64,800`), run across **`5` deterministic seeds** (`20261223..20261227`). Every table reports **`mean (min..max)`** across all `5` runs, and two invocations with the same seed print identical bytes.
  - **Steady hash rate and anchor target `[assumption]`:** Steady miners contribute constant hash rate $H_{\text{steady}} = 1.0$ relative unit, calibrated to steady-equilibrium anchor target $T_{\text{steady}} = 2^{200}$ (`n_bits = 0x1a010000`, far from both $[1, 2^{252}]$ clamps, matching §6.2) so that at relative difficulty $D(T_h) = (T_{\text{steady}} + 1) / (T_h + 1) = 1.0$ steady miners alone average one block per `120 s` via a piecewise-homogeneous Poisson process $\lambda(t) = M(t) / (120 \cdot D(T_h))$.
  - **Outside-option parity and switching hysteresis `[assumption]`:** At initial price $P_0 = 1.0$ and height-1 subsidy $\text{sub}(1)$, mining elsewhere pays the same per hash as mining here at difficulty $D_{\text{parity}} = 1.5 \times D_{\text{steady}}$ (so steady miners supply $2/3$ of the chain's parity hash-rate capacity, leaving room for profit-switching miners to cycle repeatedly; the `D_parity = 1.0` steady-parity baseline is also checked). Genesis starts at $D_0 = D_{\text{parity}}$. Using exact integer cross-multiplication on $P(t) \cdot \text{sub}(h) \cdot (T_h + 1)$, the switching group (`1×`, `3×`, or `10×` steady hash rate) schedules a **join** when payout per hash here exceeds `(1 + 5%)` of elsewhere, and schedules a **leave** when payout per hash here drops below `1.00×` of elsewhere, executing the transition after its reaction delay (`10 min`, `1 h`, or `6 h`) if the condition still holds.
  - **One-time shocks `[assumption]`:** Price steps jump once at `day 30` (`2,592,000 s`) from `1.0` to `1.5` (`+50%`, up by half) or `0.5` (`-50%`, down by half) with a `1 h` reaction delay. The one-day visitor group (`1×`, `3×`, or `10×`) joins a steady `D_0 = 1.0` chain unconditionally at `day 10` (`864,000 s`), mines for `1 day` (`86,400 s`), leaves at `day 11`, and never returns.
  - **Comparison half-lives `[assumption]`:** The 9-row main table is repeated with $H \in \{3,600\text{ s (1 h)},\; 43,200\text{ s (12 h)},\; 345,600\text{ s (4 d)}\}$ strictly to illustrate sensitivity; the consensus spec value remains `2 days` (`172,800 s`).
  - **Fees and relay `[assumption]`:** Zero transaction fees and zero block-propagation delay, isolating difficulty-adjustment and issuance effects cleanly.

## Hand-Worked Arithmetic Checks

### 1. Steady miners with no switching group (`1×` steady, `D_0 = 1.0`, `90 days`)

1. **Average block time and 90-day planned emission:**
   - Planned block count over $90 \times 86,400 = 7,776,000\text{ s}$ at $T = 120\text{ s}$ is $N_{\text{plan}} = 7,776,000 / 120 = 64,800$ blocks (`120.0 s` mean wait).
   - Scheduled 90-day supply under §5 (`C = 2,100,000,000,000,000`, `K = 2,629,800`):
     $$S(64,800) = \left\lfloor \frac{2,100,000,000,000,000 \times 64,800}{64,800 + 2,629,800} \right\rfloor = \left\lfloor \frac{136,080,000,000,000,000,000}{2,694,600} \right\rfloor = 50,501,002,004,008\text{ atoms}$$
     which equals `505,010.02004008 PQR`.
   - **Model result (`5` seeds):** `120.0 s (119.9..120.1)` average wait, `-134 PQR / -0.03% (-0.08..+0.06%)` against plan.

2. **Share of wall time in blocks slower than 10 minutes (`600 s`):**
   - For exponential inter-block waits $\tau \sim \text{Exp}(\lambda)$ with $\lambda = 1/120\text{ s}^{-1}$ and slow-block cutoff $c = 600\text{ s}$ ($\lambda c = 5$), by the Renewal Reward Theorem the expected fraction of wall time spent inside intervals longer than $c$ is:
     $$\frac{\mathbb{E}[\tau \cdot \mathbf{1}_{\{\tau > c\}}]}{\mathbb{E}[\tau]} = \frac{\int_c^\infty \tau \lambda e^{-\lambda \tau}\,d\tau}{1 / \lambda} = (1 + \lambda c) e^{-\lambda c} = 6 e^{-5} \approx 0.04042768 = 4.04\%$$
   - **Model result (`5` seeds):** `3.95% (3.73..4.14)`.

3. **Natural Poisson difficulty noise vs. the `5%` switching margin:**
   - Each block innovation shifts $\ln D$ by $\frac{\ln 2}{H}(\tau - T)$ with mean-reversion rate $\frac{\ln 2}{H / T}$ per block ($N_H = H / T = 1,440$ blocks per 2-day half-life), giving stationary standard deviation $\sigma_{\ln D} \approx \sqrt{\frac{\ln 2}{2 N_H}} = \sqrt{\frac{0.69315}{2,880}} \approx 1.55\%$. Because $5\% > 3.2\sigma_{\ln D}$, a `10×` switcher at `D_parity = 1.0` triggers **`0.0` switches** across all `5` 90-day runs under `H = 2 days` (whereas under `H = 1 hour`, $N_H = 30 \implies \sigma_{\ln D} \approx 10.7\%$, triggering about `500` noise-driven switches).

### 2. Permanent tenfold hash-rate increase (`1× → 10×` at `t = 0`, `H = 2 days`)

Under continuous ASERT expectation, target is $T(t) = T_0 \cdot 2^{(t - 120 \cdot h(t)) / H}$, so relative difficulty $D(t) = T_0 / T(t)$ satisfies:

$$\ln D(t) = -\frac{\ln 2}{H}\bigl(t - 120 \cdot h(t)\bigr)$$

Differentiating with respect to wall time $t$ and substituting the instantaneous expected block rate $\frac{dh}{dt} = \frac{M}{120 \cdot D(t)}$ cancels $D(t)$ in the denominator and gives an exact linear first-order differential equation in $D(t)$:

$$\frac{1}{D}\frac{dD}{dt} = -\frac{\ln 2}{H}\left(1 - \frac{M}{D}\right) \implies \frac{dD}{dt} = \frac{\ln 2}{H}\bigl(M - D(t)\bigr)$$

For a permanent tenfold hash-rate step ($D(0) = 1 \to M = 10$), the closed-form solution is:

$$D(t) = 10 - 9 \cdot 2^{-t / H}$$

- **After 1 half-life (`t = H = 2 d = 172,800 s`):** half the gap $(10 - 1) = 9$ closes: $D(2\text{ d}) = 10 - \frac{9}{2} = \mathbf{5.5000\times}$ (expected block spacing $120 \times 5.5 / 10 = \mathbf{66.00\text{ s}}$). Simulated: **`5.4653× (5.3534..5.5886)`**.
- **After 2 half-lives (`t = 2H = 4 d = 345,600 s`):** three-quarters closes: $D(4\text{ d}) = 10 - \frac{9}{4} = \mathbf{7.7500\times}$ (spacing $\mathbf{93.00\text{ s}}$). Simulated: **`7.6012× (7.5128..7.7332)`**.
- **Within 10% of `120 s` target spacing (`spacing = 108 s`, `D = 9.0×`):** $9 \cdot 2^{-t / H} = 1 \implies t_{10\%} = H \log_2(9) = 2 \times 3.169925 = \mathbf{6.34\text{ d}}$ (`547,763 s`). Simulated: **`8.9822× (8.8273..9.2949)`**.
- **After 4 half-lives (`t = 4H = 8 d = 691,200 s`):** $D(8\text{ d}) = 10 - \frac{9}{16} = \mathbf{9.4375\times}$ (spacing $\mathbf{113.25\text{ s}}$). Simulated: **`9.4710× (9.3050..9.6706)`**.
- **Within 1% of `120 s` target spacing (`spacing = 118.8 s`, `D = 9.9×`):** $9 \cdot 2^{-t / H} = 0.1 \implies t_{1\%} = H \log_2(90) = 2 \times 6.491853 = \mathbf{12.98\text{ d}}$ (`1,121,792 s`). Simulated: **`9.8833× (9.7356..9.9996)`**.
- **Post-settling spacing (`days 20..90`, `t ≥ 10H` where $D(20\text{ d}) = 10 - 9/1024 = 9.9912\times$):** simulated mean wait is **`120.00 s (119.92..120.23)`** vs. **`120.00 s`** exact target.
- **Total excess blocks emitted during the transition:** as $D(t) \to 10$, $-\frac{\ln 2}{H}(t - 120 h(t)) \to \ln 10$, so:
  $$h(t) - \frac{t}{120} \;\longrightarrow\; \frac{H}{120}\log_2(10) = 1,440 \times 3.321928 = \mathbf{+4,783.6\text{ blocks}}$$
  (`+36,322 PQR` at `S(69,584) − S(64,800)`, matching `wave2` §6.2). Simulated: **`+4,756.2` blocks (`+36,112 PQR`)**.

By the same ODE, a **`1-day` (`0.5 H`) `10×` visitor** joining steady `1×` miners ($M = 11$ from $D_0 = 1$) drives difficulty at departure to $D_{\text{peak}} = 11 - 10 \cdot 2^{-0.5} = \mathbf{3.93\times}$ (simulated peak swing `4.13×`), and once the visitor leaves forever ($M \to 1$), $D(t)$ decays back to `1.0×`, returning net 90-day block issuance to zero deviation (`-0.05%`).

### 3. Slow blocks while a group holds difficulty at parity (`D_parity = 5`, `10×` group)

The group joins and leaves around $D = D_{\text{parity}}$, so the hash rate averages $D_{\text{parity}}$ and the group is present for a share $f = (D_{\text{parity}} - 1) / S = 4 / 10 = 40\%$ of the time. While it is away, blocks average $120 \times 5 = 600\text{ s}$ and $(1 + 1) e^{-1} = 73.58\%$ of that time is in waits over 10 minutes. While it is present they average $600 / 11 = 55\text{ s}$ and that share is $0.02\%$. Together: $0.6 \times 73.58 + 0.4 \times 0.02 = \mathbf{44.15\%}$. Simulated: **`44.41% (43.73..45.00)`**. The half-life does not appear in this sum.

## Summary of 90-Day Results

Full tables (with `mean (min..max)` across `5` runs per row) are printed by `python3 tools/hopping-sim/hopping_sim.py`:

| Regime (`90 days`, `5` runs/row) | Difficulty swing (`max/min`) | Longest wait (mean) | Wall time in `>10 min` waits | Coins vs. 90-day plan | Steady / other coins per unit of work |
| --- | --- | --- | --- | --- | --- |
| Steady miners only (`D_0 = 1.0`, `H = 2 d`) | `1.10×` | `1,488 s` (`24.8 min`) | `3.95%` | `-0.03%` (`-134 PQR`) | `n/a` |
| Main hopping grid (`1×..10×`, `10m..6h`, **`H = 2 d` spec**) | `1.11×` to `1.75×` | `1,728 s` to `2,419 s` (`29..40 min`) | `7.95%` to `19.59%` | `-0.25%` to `+0.50%` | `0.999×` to `1.055×` |
| Price `+50%` once at day 30 (`1×..10×`, `1h`, `H = 2 d`) | `1.49×` to `1.69×` | `1,619 s` to `2,711 s` (`27..45 min`) | `5.37%` to `24.16%` | `+0.88%` to `+1.15%` | `1.054×` to `1.077×` |
| Price `-50%` once at day 30 (`1×..10×`, `1h`, `H = 2 d`) | `1.59×` to `1.72×` | `1,701 s` to `1,770 s` (`28..30 min`) | `5.71%` to `7.95%` | `-1.28%` to `-1.26%` | `1.259×` to `1.306×` |
| 1-day visitor, never returns (`1×..10×`, `H = 2 d`) | `1.35×` to `4.13×` | `1,513 s` to `2,309 s` (`25..38 min`) | `4.08%` to `6.07%` | `-0.05%` to `-0.02%` | `1.059×` to `2.050×` |
| `10×` group, other `D_parity` (`2`, `3`, `5`, `8`; `1h`, `H = 2 d`) | `1.14×` to `1.19×` | `2,765 s` to `6,624 s` (`46..110 min`) | `25.21%` to `44.41%` | `-0.22%` to `-0.02%` | `0.997×` to `1.001×` |
| Comparison `H = 1 hour` (`1×..10×`, `10m..6h`) | `2.01×` to `21.77×` | `1,821 s` to `7,737 s` (`30..129 min`) | `6.00%` to `29.62%` | `-0.01%` to `+0.04%` | `0.977×` to `3.470×` |
| Comparison `H = 12 hours` (`1×..10×`, `10m..6h`) | `1.14×` to `3.75×` | `1,777 s` to `3,594 s` (`30..60 min`) | `8.05%` to `27.71%` | `-0.06%` to `+0.21%` | `0.997×` to `1.266×` |
| Comparison `H = 4 days` (`1×..10×`, `10m..6h`) | `1.10×` to `1.42×` | `1,869 s` to `2,394 s` (`31..40 min`) | `8.08%` to `16.88%` | `-0.48%` to `+0.64%` | `0.997×` to `1.023×` |

Every run starts at `D_0 = D_parity`. In section 5 of the output, some `1×` and `3×` groups are too small to hold that difficulty: they join once, and difficulty falls to `1 + S`. The missing coins (`-0.72%` to `-4.35%`) and most of the long waits in those rows come from this start, not from switching. For `D_parity = 8` and a `1×` group the fall costs $1,440 \cdot \log_2(8 / 2) = 2,880$ blocks, `4.4%` of `64,800`.

## Short Answer: How Bad the Swings Get, When, and For Whom

The answer depends most on two inputs that nobody has measured: how much of the hash rate that the outside price supports the steady miners supply by themselves (`1 / D_parity`), and how large the group is. The main tables assume `2/3`. With a `10×` group, a `1 h` delay and the spec's 2-day half-life:

| Steady miners' share of parity | Wall time in `>10 min` waits | Longest wait, mean of 5 runs (worst run) |
| --- | --- | --- |
| `2/3` (`D_parity = 1.5`, main tables) | `14.28%` | `34 min` (`41 min`) |
| `1/2` (`2`) | `25.21%` | `46 min` (`53 min`) |
| `1/3` (`3`) | `39.22%` | `63 min` (`82 min`) |
| `1/5` (`5`) | `44.41%` | `99 min` (`116 min`) |
| `1/8` (`8`) | `29.58%` | `110 min` (`135 min`) |
| Steady miners only | `3.95%` | `25 min` (`28 min`) |

The share falls again at `1/8` only because a `10×` group is then barely large enough: it has to stay for `(8 - 1) / 10 = 70%` of the time. A larger group stays for less. By the sum in section 3 above, a `100×` group gives `71%` at `1/5` and `81%` at `1/8`.

- **How bad they get:** Difficulty and issuance stay calm at the 2-day half-life: in the main grid difficulty swings `1.11×` to `1.75×` and issuance stays within `-0.25%` to `+0.50%` of plan. Waiting times do not. While the group is away, blocks average `120 × D_parity` seconds. At `D_parity = 1.5` the main grid spends `8.0%` to `19.6%` of the time in waits over 10 minutes, and a `+50%` price jump raises that to `24.2%`, with a longest wait of `45 min` (`66 min` in the worst run). With fewer steady miners it reaches `44%` for a `10×` group, and more for a larger one.
- **What the half-life changes:** With `D_parity = 1.5`, a `1 hour` half-life makes the slow `10×` group much worse (difficulty `21.8×`, longest wait `2.1` to `2.7 hours`), and `4 days` trims the swing from `1.75×` to `1.42×` while doubling the catch-up after a permanent change. It does not remove the slow blocks: with `--parity-difficulty 5` the `10×` group causes `42.7%` to `44.7%` at `12 hours`, `2 days` and `4 days` alike.
- **When they happen:** Only when the steady miners alone supply less than parity (`D_parity > 1`) and the group is large enough to bring difficulty up to it (`1 + S > D_parity`). A smaller group joins once and stays. The slow blocks come each time the group leaves. A `10×` visitor who leaves after one day leaves difficulty at `3.93×`, so blocks average `471 s` at first and `296 s` two days later; the worst waits come in those first two days. A `-50%` price drop at `D_parity = 1.5` sends the group away for good, and difficulty falls from about `1.5×` to `1×`. The steady miners alone then spend `15.5%` of the time in waits over 10 minutes at first, `9.2%` two days later and `6.4%` after four days. Before the drop it was `8.0%` with a `1×` group and `14.3%` with a `10×` group (`1 h` delay), so a small group's exit means more slow blocks for about two days, and fewer after that.
- **For whom:**
  - **Users waiting for confirmations** carry the slow blocks.
  - **The emission schedule** is protected, because ASERT depends only on total height and time since genesis.
  - **Steady miners** collect less than they would alone. A unit of work earns `1 / D`, and the group holds `D` near `D_parity` instead of `1`. Alone they would collect the whole emission. With a `10×` group (`1 h` delay) they collect about `67%` of the 90-day plan at `D_parity = 1.5` and `21%` at `5`. That is ordinary competition, not a gain from switching: a fast (`10 min`) group earns about the same per unit of work as they do (`0.999×` to `1.005×` at the 2-day half-life). A slow group or a one-day visitor earns less, because its own hash rate raises difficulty while it stays (`1.055×` for the `10×`, `6 h` group and `2.050×` for the `10×` visitor, steady against other).
