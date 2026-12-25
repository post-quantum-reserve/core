# `timestamp-sim` — False Block-Timestamp & ASERT-2d Manipulation Model

`timestamp_sim.py` models how much a miner or coalition reporting false block timestamps within the consensus and relay limits of [`rfcs/specs/wave2-tier1-consensus.md`](../../rfcs/specs/wave2-tier1-consensus.md) (`v5.7`, §§3.2–3.4 and §5) can shift block intervals, difficulty, total coin issuance, and its own block or coin share.

The script uses only the Python 3 standard library, performs exact integer consensus arithmetic tested against [`vectors/asert_vectors.json`](../../vectors/asert_vectors.json), does no Proof-of-Work hashing, and never opens a network connection.

## Usage

```bash
# Print Markdown tables (90-day minority sweep + 30-day 60% majority sweep, 20 runs each)
python3 tools/timestamp-sim/timestamp_sim.py

# Emit the full structured report as JSON
python3 tools/timestamp-sim/timestamp_sim.py --json

# Override simulation assumptions via CLI flags or a validated JSON config file
python3 tools/timestamp-sim/timestamp_sim.py --days 90 --majority-days 30 --runs 20 --seed 20261223

# Run the deterministic unit test suite
python3 -m unittest discover -s tools/timestamp-sim -p 'test_*.py' -v
```

## Model Assumptions

Every simulation input is an explicit assumption (`[assumption]`):

1. **Hash-rate shares (`[assumption]`):**
   - Minority runs test a dishonest miner holding `10%`, `25%`, `40%`, or `49%` of total network hash rate over `90` days (`7,776,000 s`, `64,800` nominal `120 s` blocks), while the remaining `90%`, `75%`, `60%`, or `51%` reports honest wall-clock timestamps (`max(floor(local_clock), parent.timestamp, mtp11 + 1)` per §3.2).
   - Majority runs test a `60%` dishonest coalition over `30` days (`2,592,000 s`, `21,600` nominal blocks) building a majority-only chain whose blocks need no honest-node local-clock acceptance.
2. **Block arrival & propagation process (`[assumption]`):**
   - Constant total network hash rate calibrated so that at the genesis anchor target `anchor = expand(0x1a010000) = 2^200` (`G.timestamp = 0`), expected inter-block arrival time is `T = 120 s`. At `2^200`, minority difficulty excursions stay `> 50` bits clear of `[MIN_TARGET = 1, MAX_TARGET = 2^252]`.
   - Memoryless Poisson arrivals with instant propagation (`0 s` relay latency), one clock shared by all nodes, and zero transaction fees (issuance measured strictly via §5 `scheduledSupplyAfter(h)` / `subsidyAtHeight(h)`).
   - **Coupled Common Random Numbers (`[assumption]`):** Runs use `20` deterministic seeds (`20261223..20261242`). Within each seed, the unit exponential work draws `E_h ~ Exp(1)` and uniform winner draws `U_h ~ Uniform(0, 1)` are shared between the all-honest baseline chain and each `(share, plan)` chain. Coupling removes common Poisson arrival noise (`±35` blocks over 90 days) without altering any chain's marginal distribution.
3. **Timestamp plans (`[assumption]`):**
   - **`latest`:** Always writes the latest timestamp honest nodes accept at once under §3.2 and §3.4 item 2: `max(floor(local_clock) + 900, parent.timestamp, mtp11 + 1)` (deferring wall-clock acceptance until `local_clock >= ts - 900` if `mtp11 + 1` ever exceeds `floor(local_clock) + 900` in a sub-second 7-block burst).
   - **`earliest`:** Always writes the earliest timestamp consensus allows under §3.2: `max(parent.timestamp, mtp11 + 1)`.
   - **`switching`:** Alternates `2`-day (`1` half-life `H = 172,800 s`) phases between `earliest` (pulling reported timestamps behind `local_clock`) and `latest` (jumping reported timestamps up to `local_clock + 900`), and stays on `latest` throughout the final `3` half-lives (`6` days) to harvest coins before the 90-day cutoff.

## Hand Arithmetic: Constant `±900 s` False-Offset Bound (Section 3.3 & 3.4)

Under §3.3, block `h >= 1` derives its target solely from its **parent** `P = chain[h - 1]` and genesis `G = chain[0]`:

$$\text{drift} = (P.\text{timestamp} - G.\text{timestamp}) - 120 \cdot (h - 1)$$

Honest nodes defer any block with `B.timestamp > local_clock + 900` (`MAX_FUTURE_DRIFT_SECS = 900`, §3.4 item 2), and half-life is `H = 172,800 s` (`2` days, §3.3.1).

### 1. Maximum instantaneous target & difficulty change from a constant `±900 s` offset

Shifting `P.timestamp` by a constant false offset `Δ = ±900 s` at fixed height and wall-clock time shifts `drift / H` by:

$$\frac{\Delta}{H} = \frac{\pm 900}{172{,}800} = \pm \frac{1}{192} = \pm 0.005208\overline{3}$$

- **Continuous exponential bound:**
  - Forward `+900 s`: $2^{1/192} \approx 1.00361667$ (**`+0.3617%` target**, **`-0.3604%` difficulty**).
  - Backward `-900 s`: $2^{-1/192} \approx 0.99639637$ (**`-0.3604%` target**, **`+0.3617%` difficulty**).
- **Exact §3.3.1 integer `aserti3-2d` polynomial bound:**
  - From on-schedule `drift = 0` (`q = 0, r = 0, poly(0) = 65,536`) to `drift = +900` (`q = 0, r = 900`):
    $$\text{frac} = \left\lfloor \frac{900 \times 65{,}536}{172{,}800} \right\rfloor = \lfloor 341.\overline{3} \rfloor = 341$$
    $$\text{poly}(341) = 65{,}536 + \left\lfloor \frac{195{,}766{,}423{,}245{,}049 \cdot 341 + 971{,}821{,}376 \cdot 341^2 + 5{,}127 \cdot 341^3 + 2^{47}}{2^{48}} \right\rfloor = 65{,}536 + \left\lfloor \frac{67{,}010{,}295{,}470{,}225{,}960}{281{,}474{,}976{,}710{,}656} \right\rfloor = 65{,}774$$
    With `anchor = 2^200`, `scaled = 65,774 * 2^184 = 0x0100ee * 2^184` fits in `23` mantissa bits without `compress` truncation, giving an exact target ratio of:
    $$\frac{65{,}774}{65{,}536} = \frac{32{,}887}{32{,}768} = 1.003631591796875 \quad (\mathbf{+0.3632\%}\text{ target},\; \mathbf{-0.3618\%}\text{ difficulty})$$
  - From `drift = 0` to `drift = -900` (`q = -1, r = 171,900`):
    `frac = floor(171,900 * 65,536 / 172,800) = 65,194`, `poly(65,194) = 65,536 + 65,064 = 130,600`, and shifting right by `1` (`q = -1`) gives `65,300 / 65,536 = 16,325 / 16,384 = 0.99639893` (**`-0.3601%` target**, **`+0.3614%` difficulty**).
  - Across all `172,800` baseline residues `r in [0, 172,799]`, `900 * 65,536 / 172,800 = 341 + 1/3` advances `frac` by `341` or `342`. The exact maximum discrete `+900 s` step occurs at `r = 867` (`frac = 328 -> poly = 65,764`) to `r + 900 = 1,767` (`frac = 670 -> poly = 66,004`):
    $$\max_{r} \frac{T(r + 900)}{T(r)} = \frac{66{,}004}{65{,}764} = \frac{16{,}501}{16{,}441} \approx 1.00364941 \quad (\mathbf{\le +0.3649\%}\text{ target},\; \mathbf{\ge -0.3636\%}\text{ difficulty})$$

### 2. Steady-state extra blocks and why switching never beats `latest`

In continuous expected time (`h(0) = 0`, target spacing `T_0 = 120 s`, reported timestamp `ts(t) = t + δ(t)` with `δ(t) <= 900 s`), ASERT's block production rate satisfies:

$$\frac{dh}{dt} = \frac{1}{120} \cdot 2^{\frac{t + \delta(t) - 120\,h(t)}{H}} \implies \frac{d}{dt}\left(2^{\frac{120\,h(t)}{H}}\right) = \frac{\ln 2}{H}\,2^{\frac{t}{H}}\,2^{\frac{\delta(t)}{H}}$$

Integrating over `[0, L]` gives the exact closed-form height at horizon `L`:

$$2^{\frac{120\,h(L)}{H}} = 1 + \frac{\ln 2}{H} \int_0^L 2^{\frac{t}{H}}\,2^{\frac{\delta(t)}{H}}\,dt$$

Two consequences follow directly:

1. **One-time `7.5`-block cap (no ongoing inflation rate):** Setting `δ(t) = +900 s` everywhere gives $120\,h(L) - L \to 900\text{ s}$ for $L \gg H$, so cumulative extra blocks saturate at **`900 / 120 = +7.5` blocks** (`≈ +57 PQR` across the entire network at Year-0 subsidy `~7.6–8.0 PQR/block`), after which `drift -> 0` and difficulty returns to `1.0000`.
2. **Pointwise optimality of `latest` & zero block-share gain:** Because $2^{t/H} > 0$ and $2^{\delta/H}$ is strictly increasing in $\delta$, any period spent at `earliest` ($\delta(t) \le 0$) strictly lowers $h(L)$ without raising the future ceiling `local_clock + 900`. Furthermore, because ASERT is **parent-anchored**, honest and dishonest miners always face the exact same `n_bits` target on every candidate block `h`, so each block is won by the dishonest miner with probability $\alpha$ independently of prior timestamps ($\mathbb{E}[\text{DishonestCoins}] = \alpha \cdot \mathbb{E}[\text{TotalCoins}]$). Notice also why `earliest` and `switching` can show transient difficulty *rises* around `+0.6%..+1.2%` while `latest` never drops difficulty past `-0.3631%`: §3.2 has no wall-clock floor on past timestamps, so a lucky streak of `k >= 8` dishonest `earliest` blocks holds `ts` flat for `120 k > 900 s`, briefly making blocks *harder* (hurting the attacker) until the next honest block snaps `ts` back to `local_clock`.

## Results (`20` Seeded Runs)

### 1. Minority Dishonest Hash Rate (`90` Days, `seeds 20261223..20261242`)

Honest 90-day baseline across `20` runs: mean `64,791.3` blocks (`64,725..64,871`, sd `35.5`), mean spacing `120.015 s` (`119.860..120.138 s`), mean supply `504,943.84 PQR` (`504,439.56..505,550.03 PQR`).

| Share | Plan | Avg block time (Δ vs honest) | Difficulty Δ vs honest `[worst drop .. worst rise]` | Extra / missing chain coins (PQR) | Dishonest miner coin Δ (PQR) | Dishonest block share (Δ vs hash share) |
| --- | --- | --- | --- | --- | --- | --- |
| `10%` | `latest` | `120.009 s` (`-0.005 s`, `[-0.010..+0.002]`) | `[-0.3631% .. +0.1514%]` (peak `-0.3631%`) | `+22.06` (`[+0.00..+45.64]`, sd `11.81`) | `+3.04` (`[+0.00..+15.21]`) | `9.981%` (`-0.019 pp`, `[-0.198..+0.163]`) |
| `10%` | `earliest` | `120.015 s` (`+0.000 s`, `[-0.002..+0.001]`) | `[-0.0093% .. +0.6313%]` (peak `+0.6313%`) | `-0.76` (`[-7.61..+0.00]`, sd `2.34`) | `+0.00` (`[+0.00..+0.00]`) | `9.981%` (`-0.019 pp`, `[-0.199..+0.163]`) |
| `10%` | `switching` | `120.010 s` (`-0.005 s`, `[-0.010..+0.002]`) | `[-0.3652% .. +0.6405%]` (peak `+0.6405%`) | `+21.68` (`[+0.00..+45.64]`, sd `11.91`) | `+3.04` (`[+0.00..+15.21]`) | `9.981%` (`-0.019 pp`, `[-0.198..+0.163]`) |
| `25%` | `latest` | `120.005 s` (`-0.010 s`, `[-0.020..-0.004]`) | `[-0.3624% .. +0.2539%]` (peak `-0.3624%`) | `+39.17` (`[+15.21..+83.67]`, sd `19.63`) | `+11.41` (`[+0.00..+30.42]`) | `24.936%` (`-0.064 pp`, `[-0.472..+0.198]`) |
| `25%` | `earliest` | `120.015 s` (`+0.000 s`, `[-0.003..+0.003]`) | `[-0.0227% .. +0.7709%]` (peak `+0.7709%`) | `-3.42` (`[-15.21..+0.00]`, sd `4.60`) | `-0.76` (`[-7.61..+0.00]`) | `24.936%` (`-0.064 pp`, `[-0.474..+0.197]`) |
| `25%` | `switching` | `120.005 s` (`-0.009 s`, `[-0.020..-0.003]`) | `[-0.3715% .. +0.9353%]` (peak `+0.9353%`) | `+37.65` (`[+15.21..+83.67]`, sd `18.38`) | `+11.03` (`[+0.00..+30.42]`) | `24.936%` (`-0.064 pp`, `[-0.472..+0.198]`) |
| `40%` | `latest` | `120.002 s` (`-0.012 s`, `[-0.023..-0.006]`) | `[-0.3621% .. +0.3024%]` (peak `-0.3621%`) | `+47.92` (`[+15.21..+98.88]`, sd `22.50`) | `+20.54` (`[+0.00..+53.24]`) | `39.928%` (`-0.072 pp`, `[-0.474..+0.251]`) |
| `40%` | `earliest` | `120.015 s` (`+0.001 s`, `[-0.007..+0.006]`) | `[-0.0408% .. +0.8846%]` (peak `+0.8846%`) | `-6.08` (`[-22.82..+0.00]`, sd `5.29`) | `-2.66` (`[-7.61..+0.00]`) | `39.928%` (`-0.072 pp`, `[-0.479..+0.247]`) |
| `40%` | `switching` | `120.003 s` (`-0.012 s`, `[-0.022..-0.005]`) | `[-0.3793% .. +1.0728%]` (peak `+1.0728%`) | `+45.64` (`[+15.21..+91.27]`, sd `20.65`) | `+19.78` (`[+0.00..+53.24]`) | `39.928%` (`-0.072 pp`, `[-0.473..+0.251]`) |
| `49%` | `latest` | `120.001 s` (`-0.013 s`, `[-0.025..-0.005]`) | `[-0.3630% .. +0.3201%]` (peak `-0.3630%`) | `+51.72` (`[+15.21..+106.48]`, sd `25.72`) | `+26.62` (`[+7.61..+60.85]`) | `48.976%` (`-0.024 pp`, `[-0.392..+0.306]`) |
| `49%` | `earliest` | `120.015 s` (`+0.001 s`, `[-0.006..+0.006]`) | `[-0.0585% .. +1.1287%]` (peak `+1.1287%`) | `-9.13` (`[-30.43..+0.00]`, sd `7.24`) | `-4.94` (`[-15.21..+0.00]`) | `48.975%` (`-0.025 pp`, `[-0.393..+0.308]`) |
| `49%` | `switching` | `120.002 s` (`-0.013 s`, `[-0.025..-0.004]`) | `[-0.3882% .. +1.1806%]` (peak `+1.1806%`) | `+49.06` (`[+15.21..+106.48]`, sd `22.95`) | `+25.86` (`[+7.61..+60.85]`) | `48.976%` (`-0.024 pp`, `[-0.392..+0.307]`) |

### 2. `60%` Dishonest Majority Without Honest Acceptance (`30` Days, `20` Runs)

**A hash-rate majority can do far worse things than manipulate timestamps:** with `60%` of the hash rate, an attacker can censor every transaction, execute arbitrarily deep 51% reorganizations to double-spend confirmed payments, or orphan `100%` of honest blocks to collect every block reward on a chain with normal timestamps.

When its blocks need no honest-node `local_clock + 900` acceptance, a `60%` majority mining alone over `30` days (`L = 15 H = 2,592,000 s`) can drive reported times and difficulty as follows:

- **Backward freeze (`ts_earliest`):** Integrating $dh/dt = (0.60/120)\,2^{-120h/H}$ gives $D(30\text{ d})/D_0 = 1 + 0.60 \times 15 \ln 2 = 1 + 9\ln 2 \approx 7.24\times$ (`+624%`) and $1{,}440 \log_2(7.2383) \approx 4{,}112$ blocks. Across `20` runs, the simulator averages **`4,106.7` blocks** (`4,007..4,185`), **`630.9 s` average block time**, **`7.20×` (`+620.0%`, max `7.47×`) peak difficulty**, and **`+687 s` reported timestamp advance** (lagging real time by **`29.99` days** and issuing `138,336.9 PQR` less than a 30-day nominal chain, while still accumulating `60% > 40%` total PoW work).
- **Forward 30-day pre-date (jumping block 1 to `+2,586,900 s`, valid on honest clocks by day 30):** Drops block-2 difficulty to **`1 / 32,768` (`0.000031×`, `-99.9969%`)**, mines **`25,393.8` blocks** (`25,361..25,472`, average spacing `102.0 s`, `+29,760.8 PQR` above a 100%-hashrate 30-day chain using only 60% hashrate), and rebounds to **`6.23×` (`+523.2%`)** difficulty by day 30.
- **Unbounded §3.2 stateless ceiling (never aligning with real clocks):** Jumping `ts[1]` ahead by `52 H + 120 s = 8,985,720 s` (`~104` days, compensating `height_delta = 1` from `anchor = 2^200`) immediately clamps block 2's target to **`MAX_TARGET = 2^252` (`n_bits = 0x20100000`, `2.22 × 10^-16×` difficulty)**. Jumping to `MAX_CONSENSUS_TIMESTAMP = 2^40` (`1,099,511,627,776`) pushes `mtp11` to `2^40` and permanently halts the chain. If block 1 does it, no block 2 is valid, because at `h = 2` `mtp11` is block 1's own time. Once 5 or more blocks have normal times, 6 blocks fit at `2^40` before the halt (`timestamp > mtp11` vs. `timestamp <= 2^40`).

## Short Answer

- **Which plan gains most?** **`latest`** (`local_clock + 900`) gains the most coins at every minority share. `earliest` slightly slows the chain and loses a few coins, and `switching` never beats `latest`: under parent-anchored ASERT-2d, any blocks stamped `earliest` strictly reduce cumulative height without banking extra future slack above `local_clock + 900`. None of the plans increases the dishonest miner's **share of blocks** above its hash-rate share (differences are zero-mean Binomial noise).
- **How much does it gain?** Almost nothing. Even at **`49%` dishonest hash rate** over `90` days (`~504,944 PQR` total issuance), `latest` adds an average of **`+51.72 PQR`** across the entire chain (`+6.8` blocks, bounded in expectation by `900 / 120 = +7.5` blocks forever), of which the `49%` miner earns **`+26.62 PQR`** (`+0.011%` over 90 days, `< 0.30 PQR/day`). At `10%` hash rate, the dishonest miner gains **`+3.04 PQR`** over 90 days (`~0.03 PQR/day`). Under `latest`, difficulty never drops by more than `-0.3631%` relative to the coupled honest chain. Under `switching` it drops by up to `-0.3882%` (`49%`): the `earliest` phase leaves the chain slightly behind schedule, so the return to `+900 s` starts from an easier target than the honest chain's. The `±900 s` bound above is for a constant offset and does not cover this.
- **Does any rule in section 3 look too loose?** **No consensus rule in section 3 looks too loose under an honest majority.** The 15-minute future deferral (`MAX_FUTURE_DRIFT_SECS = 900`, 8× tighter than Bitcoin's 2 hours), the 2-day half-life (`H = 172,800 s`), non-decreasing timestamps (`block.timestamp >= parent.timestamp`), and parent-anchored `asert_next_target_u256` cap forward target inflation at `0.36%` for a constant offset (`0.39%` was the most seen with switching) and total accelerated issuance at `7.5` blocks one-time while defeating backward-jump timewarps and candidate-timestamp grinding. Two implementation details are worth keeping in mind: (1) §3.2 intentionally has no wall-clock floor on old timestamps (needed so historical sync and partition recovery work), which lets a lucky streak of `earliest` blocks temporarily *raise* difficulty by `~1%` at the attacker's own expense; and (2) because stateless §3.2 allows a single header jump of `>= 52 H + 120 s` up to `2^40` (dropping descendant target to `MAX_TARGET = 2^252`), P2P header sync must apply §3.4's `local_clock + 900` deferral before it stores future-dated headers. `crates/node` does (`MAX_FUTURE` in `src/p2p/sync.rs`).
