# Full-Node Disk, Traffic, and First-Sync Calculator (`tools/node-costs`)

Zero-dependency Python 3 standard-library calculator estimating what a commodity home full node needs after **1, 5, and 10 years** under the ratified Testnet v0 post-quantum wire and storage design ([`rfcs/specs/wave2-tier1-consensus.md`](../../rfcs/specs/wave2-tier1-consensus.md) `v5.7` §§2–5 and [`crates/node/src`](../../crates/node/src/lib.rs)).

Every number is tagged by provenance:

- `[computed]` — exact integer arithmetic from `wave2-tier1-consensus.md` §§2–5 and the on-disk formats in [`crates/node/src/archive.rs`](../../crates/node/src/archive.rs), [`redb_index.rs`](../../crates/node/src/redb_index.rs) and [`spending.rs`](../../crates/node/src/spending.rs).
- `[measured]` — benchmarked on this machine (`Intel(R) Xeon(R) 6985P-C`, `x86_64`, `sha_ni` present, `rustc 1.100.1`, commit `b28ba69`) with [`crates/node/examples/storage_bench.rs`](../../crates/node/examples/storage_bench.rs) and [`crates/crypto-diff/examples/block_verify.rs`](../../crates/crypto-diff/examples/block_verify.rs).
- `[assumed]` — scenario parameters (block fullness, payment shape, link goodput, peer count, and P2P gossip framing). Overriding any `[measured]` default on the CLI or via `--config` relabels it `[assumed]`.

## Usage

```bash
# Print Markdown tables with default parameters
python3 tools/node-costs/node_costs.py

# Print the full exact-integer report as JSON
python3 tools/node-costs/node_costs.py --json

# Rerun with custom signature verification speed, peer counts, or fullness
python3 tools/node-costs/node_costs.py --checks-per-sec 1407 --peers 8 16 64 --fullness 25 100

# Rerun from an untrusted JSON parameter file
python3 tools/node-costs/node_costs.py --config path/to/params.json

# Run unit tests
python3 -m unittest discover -s tools/node-costs -p 'test_*.py' -v
```

## Provenance of Formulas and Measurements

### 1. Block Cadence and Payment Shapes (`[computed]` from `wave2` §§3–5)

- **Cadence (`wave2` §3.3.1, §5):** `T = 120 s` → `720` blocks/day, `21,915` blocks/month (`1/12` nominal Julian year), and `262,980` blocks per `365.25`-day nominal Julian year (`K = 2,629,800` blocks in 10 years). *(Note: [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §4.3 rounds `233/block` to `≈ 61.2 M tx/year [estimate]`, corresponding to `233 × 720 × 365 = 61,232,400` in a 365-day year; over the `wave2` §5 `262,980`-block Julian year the exact count is `61,274,340`.)*
- **Block limits (`wave2` §§2.1, 4.1–4.5):** `144 B` header, `W_MAX = B_MAX = 2,097,152`, `S_OUT_WEIGHT = 471` (`41 B` `TxOut::Spendable` costs `512` weight), `40 B` `TxIn`, `7,890 B` `SingleSig` `InputWitness` (`7,856 B` FIPS 205 `SLH-DSA-128s` signature), `extra_sig_weight = 0`. A block at `p%` fullness (`[assumed]`) packs whole transactions up to weight budget `⌊p × 2,097,152 / 100⌋`.
- **Two shapes evaluated (`[assumed]` workload scenarios, `[computed]` wire/weight packing):**
  1. **`1-in / 2-out` standard payment (`+ 1-out` empty-tag `Coinbase`):** Each `Spend` is `8,028 B` and `8,970` weight (`+1` net coin in `UtxoIndex`: `2` created, `1` spent), alongside a `53 B` / `524`-weight `1`-output `Coinbase` (`+1` coin). Fits `23`, `116`, and `233` `Spend` payments/block (`24`, `117`, and `234` net new coins/block) at `10%`, `50%`, and `100%` fullness.
  2. **`Max coins (W-3)` (`wave2` §4.5 Vector `W-3` generalized to `10%`, `50%`, `100%`):** Maximizes new `Spendable` outputs under `VecBounded<1024, TxOut>` by filling `Coinbase` up to `1,024` outputs (`0` signature bytes) and then `1`-input `Spend`s up to `1,024` outputs each. At `100%` this is `W-3`: `1,024`-out `Coinbase` + `3` `1`-input `Spend`s (`1,024`, `1,024`, `977` outputs) = `190,012 B`, `2,097,091` weight, `4,049` created outputs, `3` spent, and `4,046` net new coins/block (`409` net at `10%`, `2,031` net at `50%`). *(If `Coinbase` is held to `1` output and fan-out uses only `1`-input `Spend` payments, `100%` reaches `4,033` created / `4,029` net new coins in `197,302 B`.)*

### 2. Archive and Index Record Sizes (`[computed]` + `[measured]`)

- **Block archive (`blocks/blkNNNNN.dat`, [`crates/node/src/archive.rs`](../../crates/node/src/archive.rs)) `[computed]`:** `60 B` header per `128 MiB` (`134,217,728 B`) segment file, plus `20 B` framing (`16 B` record header + `4 B` CRC-32C) around every block, starting from height-0 genesis (`157 B` `G-0` wire block).
- **`RedbIndex` logical bytes (`index.redb`, [`crates/node/src/redb_index.rs`](../../crates/node/src/redb_index.rs)) `[computed]`:**
  - `COINS` (live UTXO set): `36 B` `OutPoint` key + `49 B` value = `85 B` per unspent coin. The value is what `encode_coin` in [`spending.rs`](../../crates/node/src/spending.rs) writes: `8 B` amount, `32 B` `locking_digest`, `8 B` creation height and `1 B` coinbase flag. `storage_bench.rs` still writes `41 B` coins.
  - `UNDO` (active-chain rollback log): [`crates/node/src/chain.rs`](../../crates/node/src/chain.rs) retains one `UNDO` row (`12 B` `(segment, offset)` key) for **every block on the active chain back to genesis**, encoding `37 B` per newly created coin and `45 + coin_bytes = 94 B` per spent pre-existing coin (`0` intra-block spends `[assumed]`).
  - `BLOCKS`, `NUMBERS`, `ACTIVE` & `STATE` (index format 4): `216 B` per archived block (`8 + 152 B`, `32 + 8 B` and `8 + 8 B`) and `92 B` single `STATE` row. `storage_bench.rs` still counts the `136 B` of format 3, which changes its ratio by less than `0.1%`.
  - Not counted: the header database, about `328 B` of rows per block, or `0.9 GB` after 10 years.
- **`redb` B-tree space amplification `[measured]`:** Running `cargo run --release --locked -p node --example storage_bench -- <dir> 300` produced `130.7 MB` of logical record data (`82.4 MB` coins, `48.2 MB` undo) in a **`285.2 MB` file (`2.18×`)** before compaction and a **`201.3 MB` file (`1.54×`)** after `redb::Database::compact`, with index rebuild speed **`52 MB/s`** of block bytes (`481,760 kB` peak RSS with a `256 MiB` `redb` cache). The node never compacts its index, so `2.18×` is the figure to plan with. Both are rough: the file grows by doubling at this size, so the ratio depends on where a run stops, and the benchmark holds only about 1 million coins, most of them written in one sorted batch.

### 3. Single-Core `SLH-DSA-SHA2-128s` Verification Speed (`[measured]`)

[`crates/pq-bench`](../../crates/pq-bench/README.md) benchmarks a reduced-height (`h = 12, d = 2`) educational hypertree rather than NIST FIPS 205, whereas [`crates/crypto-diff`](../../crates/crypto-diff/BENCHMARKS.md) (`cargo run --release --locked -p crypto-diff --example block_verify`) benchmarks the real FIPS 205 verifiers over `264` pure-mode signatures:

- **`SLH-DSA-SHA2-128s` (`slh-dsa =0.2.0`, 1 thread, random sigs) `[measured]`:** `37.813 ms` median (`37.474–40.186 ms`) for `264` checks → **`6,982` checks/s** (default `--checks-per-sec`). Scaling by the `1.775×` worst-case WOTS+ chain-step ratio (`3,893 / 2,193` SHA-256 compressions) gives `≈ 3,934` checks/s.
- **Other 1-thread reference points `[measured]` (use with `--checks-per-sec`):** `SLH-DSA-SHA2-128s` via `fips205 =0.5.0`: `61.345 ms` → `4,304` checks/s; `SLH-DSA-SHAKE-128s` (portable software Keccak, no SHA-NI benefit) via `slh-dsa`: `187.676 ms` → `1,407` checks/s (worst-case ratio `1.789×` → `≈ 786` checks/s); via `fips205`: `360.294 ms` → `733` checks/s.

### 4. Monthly P2P Relay Assumptions (`[assumed]`)

All monthly figures cover `21,915` blocks (`30.4375` days) in steady state (excluding serving multi-terabyte historical archives to bootstrapping peers). The message sizes are Bitcoin-like assumptions. With one ID per message, those of our own protocol ([`docs/p2p-wire.md`](../../docs/p2p-wire.md)) give totals `0.2%` to `1.6%` lower:

1. **Message framing:** `24 B` P2P envelope per message; `61 B` single-item `inv` or `getdata` (`24 + 1 + 4 + 32`); `169 B` single-header announcement (`24 + 1 + 144`).
2. **Mempool `wtxid` gossip:** Every confirmed `Spend` is relayed once in the mempool. Each of the `P` peer links carries one `61 B` `inv(wtxid)` (`1 + ⌊(P−1)/2⌋` inbound, `⌈(P−1)/2⌉` outbound). The node downloads each `Spend` once (`61 B` `getdata` tx + `24 B + tx_bytes` rx). Under network outbound degree `D = 8`, flow conservation implies each peer link requests `1/8` of newly announced transactions on average (`1×` upload at `P = 8` outbound-only peers; `4×` upload at `P = 32` listening peers).
3. **BIP-152-style `wtxid` compact blocks:** Each block arrives as one compact sketch (`24 B` frame + `144 B` header + `8 B` SipHash nonce + prefilled `Coinbase` + `6 B` short `wtxid` per `Spend`, e.g. `1,631 B` for a `233`-spend block) plus `169 B` header announcements on the other `P − 1` links. With **`98%` mempool overlap** (matching `a3_starlink.rs`), only `2%` of `Spend` transactions miss the mempool cache and require `getblocktxn` / `blocktxn` transfer; `P / 8` compact sketches and `2%` miss responses are likewise served outbound.
4. **Keepalive:** One `32 B` `ping` and `32 B` `pong` initiated each way per `120 s` block interval on every peer connection.

## Default Calculator Output

```text
## 1. Payments, Block Bytes, and New Coins per Block, Day, and Year
| Shape [assumed] | Full [assumed] | Spends / blk (txs) | Bytes / blk | Net coins / blk (created) | Spends / day | Bytes / day | Net coins / day | Spends / yr | Bytes / yr | Net coins / yr |
| --------------- | -------------- | ------------------ | ----------- | ------------------------- | ------------ | ----------- | --------------- | ----------- | ---------- | -------------- |
| 1-in / 2-out    | 10%            | 23 (24)            | 184,842 B   | 24 (47)                   | 16,560       | 133.1 MB    | 17,280          | 6,048,540   | 48.61 GB   | 6,311,520      |
| 1-in / 2-out    | 50%            | 116 (117)          | 931,446 B   | 117 (233)                 | 83,520       | 670.6 MB    | 84,240          | 30,505,680  | 244.95 GB  | 30,768,660     |
| 1-in / 2-out    | 100%           | 233 (234)          | 1,870,722 B | 234 (467)                 | 167,760      | 1.35 GB     | 168,480         | 61,274,340  | 491.96 GB  | 61,537,320     |
| Max coins (W-3) | 10%            | 0 (1)              | 16,928 B    | 409 (409)                 | 0            | 12.2 MB     | 294,480         | 0           | 4.45 GB    | 107,558,820    |
| Max coins (W-3) | 50%            | 1 (2)              | 91,419 B    | 2,031 (2,032)             | 720          | 65.8 MB     | 1,462,320       | 262,980     | 24.04 GB   | 534,112,380    |
| Max coins (W-3) | 100%           | 3 (4)              | 190,012 B   | 4,046 (4,049)             | 2,160        | 136.8 MB    | 2,913,120       | 788,940     | 49.97 GB   | 1,064,017,080  |

## 2. Cumulative Disk Footprint (Block Files, Coin Index, Undo Data)
| Shape           | Full | Yr | Block files (segs) [computed] | Unspent coins [computed] | Coins raw (compacted) | Undo raw (compacted)  | index.redb (comp / raw-db) | Total disk (comp / raw-db) |
| --------------- | ---- | -- | ----------------------------- | ------------------------ | --------------------- | --------------------- | -------------------------- | -------------------------- |
| 1-in / 2-out    | 10%  | 1  | 48.62 GB (363)                | 6,311,520                | 536.5 MB (826.2 MB)   | 1.03 GB (1.58 GB)     | 2.50 GB / 3.54 GB          | 51.11 GB / 52.15 GB        |
| 1-in / 2-out    | 10%  | 5  | 243.08 GB (1,812)             | 31,557,600               | 2.68 GB (4.13 GB)     | 5.15 GB (7.92 GB)     | 12.49 GB / 17.68 GB        | 255.57 GB / 260.76 GB      |
| 1-in / 2-out    | 10%  | 10 | 486.15 GB (3,623)             | 63,115,200               | 5.36 GB (8.26 GB)     | 10.29 GB (15.85 GB)   | 24.98 GB / 35.37 GB        | 511.13 GB / 521.52 GB      |
| 1-in / 2-out    | 50%  | 1  | 244.96 GB (1,827)             | 30,768,660               | 2.62 GB (4.03 GB)     | 5.14 GB (7.91 GB)     | 12.03 GB / 17.03 GB        | 256.98 GB / 261.98 GB      |
| 1-in / 2-out    | 50%  | 5  | 1.22 TB (9,132)               | 153,843,300              | 13.08 GB (20.14 GB)   | 25.69 GB (39.56 GB)   | 60.14 GB / 85.13 GB        | 1.28 TB / 1.31 TB          |
| 1-in / 2-out    | 50%  | 10 | 2.45 TB (18,263)              | 307,686,600              | 26.15 GB (40.28 GB)   | 51.38 GB (79.12 GB)   | 120.27 GB / 170.26 GB      | 2.57 TB / 2.62 TB          |
| 1-in / 2-out    | 100% | 1  | 491.97 GB (3,704)             | 61,537,320               | 5.23 GB (8.06 GB)     | 10.31 GB (15.87 GB)   | 24.02 GB / 34.00 GB        | 515.98 GB / 525.96 GB      |
| 1-in / 2-out    | 100% | 5  | 2.46 TB (18,520)              | 307,686,600              | 26.15 GB (40.28 GB)   | 51.53 GB (79.36 GB)   | 120.08 GB / 169.98 GB      | 2.58 TB / 2.63 TB          |
| 1-in / 2-out    | 100% | 10 | 4.92 TB (37,040)              | 615,373,200              | 52.31 GB (80.55 GB)   | 103.07 GB (158.73 GB) | 240.15 GB / 339.96 GB      | 5.16 TB / 5.26 TB          |
| Max coins (W-3) | 10%  | 1  | 4.46 GB (34)                  | 107,558,820              | 9.14 GB (14.08 GB)    | 3.98 GB (6.13 GB)     | 20.30 GB / 28.74 GB        | 24.76 GB / 33.19 GB        |
| Max coins (W-3) | 10%  | 5  | 22.28 GB (167)                | 537,794,100              | 45.71 GB (70.40 GB)   | 19.91 GB (30.67 GB)   | 101.50 GB / 143.69 GB      | 123.79 GB / 165.97 GB      |
| Max coins (W-3) | 10%  | 10 | 44.57 GB (333)                | 1,075,588,200            | 91.42 GB (140.79 GB)  | 39.83 GB (61.34 GB)   | 203.00 GB / 287.37 GB      | 247.57 GB / 331.94 GB      |
| Max coins (W-3) | 50%  | 1  | 24.05 GB (180)                | 534,112,380              | 45.40 GB (69.92 GB)   | 19.80 GB (30.49 GB)   | 100.49 GB / 142.26 GB      | 124.54 GB / 166.30 GB      |
| Max coins (W-3) | 50%  | 5  | 120.23 GB (897)               | 2,670,561,900            | 227.00 GB (349.58 GB) | 99.00 GB (152.46 GB)  | 502.47 GB / 711.29 GB      | 622.71 GB / 831.52 GB      |
| Max coins (W-3) | 50%  | 10 | 240.47 GB (1,793)             | 5,341,123,800            | 454.00 GB (699.15 GB) | 198.00 GB (304.92 GB) | 1.00 TB / 1.42 TB          | 1.25 TB / 1.66 TB          |
| Max coins (W-3) | 100% | 1  | 49.97 GB (373)                | 1,064,017,080            | 90.44 GB (139.28 GB)  | 39.48 GB (60.79 GB)   | 200.16 GB / 283.34 GB      | 250.13 GB / 333.32 GB      |
| Max coins (W-3) | 100% | 5  | 249.87 GB (1,863)             | 5,320,085,400            | 452.21 GB (696.40 GB) | 197.38 GB (303.96 GB) | 1.00 TB / 1.42 TB          | 1.25 TB / 1.67 TB          |
| Max coins (W-3) | 100% | 10 | 499.75 GB (3,725)             | 10,640,170,800           | 904.41 GB (1.39 TB)   | 394.75 GB (607.92 GB) | 2.00 TB / 2.83 TB          | 2.50 TB / 3.33 TB          |

## 3. First-Sync Download Time and Signature Verification Time
| Shape           | Full | Yr | Wire bytes [computed] | Sync @ 20 Mbit/s | Sync @ 100 Mbit/s | Sync @ 1,000 Mbit/s | Signatures [computed] | 1-core sig check @ 6982/s [measured] |
| --------------- | ---- | -- | --------------------- | ---------------- | ----------------- | ------------------- | --------------------- | ------------------------------------ |
| 1-in / 2-out    | 10%  | 1  | 48.61 GB              | 5.40 h           | 1.08 h            | 6.5 min             | 6,048,540             | 14.4 min                             |
| 1-in / 2-out    | 10%  | 5  | 243.05 GB             | 1.13 d           | 5.40 h            | 32.4 min            | 30,242,700            | 1.20 h                               |
| 1-in / 2-out    | 10%  | 10 | 486.10 GB             | 2.25 d           | 10.80 h           | 1.08 h              | 60,485,400            | 2.41 h                               |
| 1-in / 2-out    | 50%  | 1  | 244.95 GB             | 1.13 d           | 5.44 h            | 32.7 min            | 30,505,680            | 1.21 h                               |
| 1-in / 2-out    | 50%  | 5  | 1.22 TB               | 5.67 d           | 1.13 d            | 2.72 h              | 152,528,400           | 6.07 h                               |
| 1-in / 2-out    | 50%  | 10 | 2.45 TB               | 11.34 d          | 2.27 d            | 5.44 h              | 305,056,800           | 12.14 h                              |
| 1-in / 2-out    | 100% | 1  | 491.96 GB             | 2.28 d           | 10.93 h           | 1.09 h              | 61,274,340            | 2.44 h                               |
| 1-in / 2-out    | 100% | 5  | 2.46 TB               | 11.39 d          | 2.28 d            | 5.47 h              | 306,371,700           | 12.19 h                              |
| 1-in / 2-out    | 100% | 10 | 4.92 TB               | 22.78 d          | 4.56 d            | 10.93 h             | 612,743,400           | 1.02 d                               |
| Max coins (W-3) | 10%  | 1  | 4.45 GB               | 29.7 min         | 5.9 min           | 35.6 s              | 0                     | 0 s                                  |
| Max coins (W-3) | 10%  | 5  | 22.26 GB              | 2.47 h           | 29.7 min          | 3.0 min             | 0                     | 0 s                                  |
| Max coins (W-3) | 10%  | 10 | 44.52 GB              | 4.95 h           | 59.4 min          | 5.9 min             | 0                     | 0 s                                  |
| Max coins (W-3) | 50%  | 1  | 24.04 GB              | 2.67 h           | 32.1 min          | 3.2 min             | 262,980               | 37.7 s                               |
| Max coins (W-3) | 50%  | 5  | 120.21 GB             | 13.36 h          | 2.67 h            | 16.0 min            | 1,314,900             | 3.1 min                              |
| Max coins (W-3) | 50%  | 10 | 240.41 GB             | 1.11 d           | 5.34 h            | 32.1 min            | 2,629,800             | 6.3 min                              |
| Max coins (W-3) | 100% | 1  | 49.97 GB              | 5.55 h           | 1.11 h            | 6.7 min             | 788,940               | 1.9 min                              |
| Max coins (W-3) | 100% | 5  | 249.85 GB             | 1.16 d           | 5.55 h            | 33.3 min            | 3,944,700             | 9.4 min                              |
| Max coins (W-3) | 100% | 10 | 499.69 GB             | 2.31 d           | 11.10 h           | 1.11 h              | 7,889,400             | 18.8 min                             |

## 4. Steady-State Monthly P2P Traffic (21,915 Blocks / Month)
| Shape           | Full | Peers [assumed] | Compact sketch | Download / mo | Upload / mo | Total / mo | Exact total bytes | Avg rate     |
| --------------- | ---- | --------------- | -------------- | ------------- | ----------- | ---------- | ----------------- | ------------ |
| 1-in / 2-out    | 10%  | 8               | 371 B          | 4.32 GB       | 4.33 GB     | 8.65 GB    | 8,653,513,837 B   | 26.3 kbit/s  |
| 1-in / 2-out    | 10%  | 32              | 371 B          | 4.87 GB       | 17.22 GB    | 22.09 GB   | 22,086,406,042 B  | 67.2 kbit/s  |
| 1-in / 2-out    | 50%  | 8               | 929 B          | 21.70 GB      | 21.70 GB    | 43.40 GB   | 43,400,119,745 B  | 132.0 kbit/s |
| 1-in / 2-out    | 50%  | 32              | 929 B          | 24.11 GB      | 86.34 GB    | 110.44 GB  | 110,444,806,353 B | 336.0 kbit/s |
| 1-in / 2-out    | 100% | 8               | 1,631 B        | 43.55 GB      | 43.56 GB    | 87.11 GB   | 87,110,078,141 B  | 265.0 kbit/s |
| 1-in / 2-out    | 100% | 32              | 1,631 B        | 48.31 GB      | 173.29 GB   | 221.60 GB  | 221,596,590,602 B | 674.1 kbit/s |
| Max coins (W-3) | 10%  | 8               | 16,963 B       | 394.1 MB      | 397.8 MB    | 791.9 MB   | 791,854,695 B     | 2.4 kbit/s   |
| Max coins (W-3) | 10%  | 32              | 16,963 B       | 472.2 MB      | 1.59 GB     | 2.06 GB    | 2,063,297,250 B   | 6.3 kbit/s   |
| Max coins (W-3) | 50%  | 8               | 42,184 B       | 2.06 GB       | 2.06 GB     | 4.11 GB    | 4,114,778,977 B   | 12.5 kbit/s  |
| Max coins (W-3) | 50%  | 32              | 42,184 B       | 2.15 GB       | 8.23 GB     | 10.39 GB   | 10,386,649,495 B  | 31.6 kbit/s  |
| Max coins (W-3) | 100% | 8               | 42,196 B       | 4.27 GB       | 4.28 GB     | 8.55 GB    | 8,552,113,131 B   | 26.0 kbit/s  |
| Max coins (W-3) | 100% | 32              | 42,196 B       | 4.41 GB       | 17.10 GB    | 21.51 GB   | 21,512,068,679 B  | 65.4 kbit/s  |
```

## Plain-Words Answer: What a Home User Needs in Year 1 and Year 10

- **Year 1:** Any modern 4-core PC or mini-PC with **8 GB of RAM**, a **1 TB SSD** (about `262 GB` used at `50%` full blocks, or `526 GB` at `100%` full blocks), and a **20–100 Mbit/s** home internet line is enough. Keeping up with live blocks uses less than `0.3%` of one CPU core, steady monthly traffic is **`9–87 GB/month`** with 8 peers (`22–222 GB/month` with 32 peers), and syncing from the start takes **1 to 11 hours** at `100 Mbit/s`.
- **Year 10:** The same **4-core CPU with 8–16 GB of RAM** still verifies the whole 10-year chain (`50%` to `100%` full) in **about 12 to 24 hours** on one core with SHA hardware, plus 13 to 26 hours or more of `redb` index writes, measured with only 1 million coins. The node does both on one thread today. Spread over 4 cores the signatures would take 3 to 6 hours. If they were all software-only `SLH-DSA-SHAKE-128s`, they would take 5 days on one core (~30 hours on 4), and with the index writes the first sync would then wait longer for that core than for a `100 Mbit/s` line. An **unmetered 100 Mbit/s** home line downloads 10 years of `100%`-full blocks in **4.6 days** (`2.3 days` at `50%` full) while relaying new blocks and payments takes **`87–222 GB/month`** once synced, without the old blocks it serves (see below). Storage, however, reaches **`2.6 TB` at `50%` full** and **`5.3 TB` at `100%` full** (with `index.redb` taking `340 GB` on full payment blocks, or up to `2.8 TB` under 10 years of continuous `W-3` coin-splitting), so a Year-10 archival home node needs a **6–8 TB drive** (or a **1–2 TB NVMe SSD** for `index.redb` paired with a **6–8 TB HDD/SSD** for `blocks/`).
- **A line faster than about `170 Mbit/s` does not speed up the first sync.** By default a node sends one peer at most `2 MiB` per second ([`docs/p2p-wire.md`](../../docs/p2p-wire.md), C23), and ten outbound peers together give `168 Mbit/s`. So 10 years of full blocks take at least `2.7 days`. The `1,000 Mbit/s` column above leaves this limit out, as the note above that table in the output says.
- **Which runs out first: disk.** Typical home computers come with **512 GB to 1 TB SSDs**, which full `7,856`-byte signature blocks fill within **1 to 2 years** (and `crates/node` currently keeps undo records back to genesis, making `UNDO` twice as large as `COINS` on payment blocks). By contrast, a synced node never comes close to saturating a 4-core CPU even in Year 10, and neither does an unmetered `100 Mbit/s` connection that only relays. The connection hurts first in two cases:
  - **First sync** from scratch in Year 10 over a slow `20 Mbit/s` line (`23 days`) or with a `1 TB/month` data cap (`4.9 TB` one-time download).
  - **Serving old blocks to new nodes**, which the traffic table leaves out. One first sync in Year 10 is `4.9 TB` of someone's upload. A node that accepts inbound peers limits these answers to `256 GiB` a day by default ([`docs/p2p-wire.md`](../../docs/p2p-wire.md), G25). That is up to `8.4 TB` a month, or `25 Mbit/s` of upload all day, so on a slow or capped line lower that limit or accept no inbound peers.
