# Off-Node Genesis Launch Calculator and Beacon Check (`tools/genesis-beacon/launch.py`)

Offline, zero-dependency Python 3 calculator and verifier for the dual-beacon genesis launch procedure defined in [`rfcs/specs/wave2-tier1-consensus.md`](../../rfcs/specs/wave2-tier1-consensus.md) Section 6.1 (Steps 1–6).

Layer-1 consensus nodes (`crates/node`) contain no Bitcoin header or BLS12-381 verification code. A node takes the two launch hashes as plain bytes, derives the genesis block from them ([`genesis.rs`](../../crates/node/src/genesis.rs)) and refuses to start if its ID is not `expected_genesis_id`. Whether they are the right hashes is checked here: operators and independent verifiers run `launch.py` off-node on caller-supplied files to:

1. Derive and verify the `T_freeze` beacon parameters from `GENESIS_TIMESTAMP` (`plan`).
2. Cross-check at least three independent Bitcoin node header slices for proof of work, parent linkage, median-time-past selection of `H_btc` (`mtp_btc >= GENESIS_TIMESTAMP - 21,600`), `K_BTC = 6` confirmations, and multi-node agreement (`check`).
3. Verify the League of Entropy `quicknet` round `R_launch` BLS12-381 signature and `randomness` via [`drand.py`](./DRAND.md), evaluate the Step 5 outage deadline, and assemble the 79-byte `Coinbase.miner_tag` (`b"PQR-MAINNET-V1:" || btc_hash_be(H_btc) || drand_randomness_32B`) once ready.
4. Encode the genesis block from the time, the difficulty and the `miner_tag`, and give `expected_genesis_id`, its block ID.

## Commands

### 1. Derive a Launch Manifest (`plan --genesis-time G --genesis-n-bits N --freeze-time T`)

```bash
python3 tools/genesis-beacon/launch.py plan \
  --genesis-time 1713579654 \
  --genesis-n-bits 537919488 \
  --freeze-time 1712974854
```

Checks `N` and derives every beacon field from `G` using Section 6.1's exact integer formulas:

- `G = 1692803367 + 3 * (r_launch - 1)` (`1 <= r_launch <= 2^64 - 1`, `G <= 2^40`). Refuses any `G` that no `quicknet` round matches exactly.
- `genesis_n_bits = N` is `GENESIS_NBITS` (Section 6.2) as a decimal number. The example is the easiest target, `0x20100000`, which is right only for a rehearsal. The tool refuses a number that Section 3.3 does not allow in any header, but cannot tell whether the difficulty suits the expected miners.
- `freeze_time <= G - 604,800` (at least 7 days before `G`). Refuses a shorter freeze lead.
- `btc_threshold = G - 21,600` (6 hours before `G`).
- `k_btc = 6`.
- `outage_deadline = G + 3,600`.
- `chain_hash = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"`.

Prints one JSON object to `stdout` and exits `0`:

```json
{
  "genesis_time": 1713579654,
  "genesis_n_bits": 537919488,
  "freeze_time": 1712974854,
  "btc_threshold": 1713558054,
  "k_btc": 6,
  "r_launch": 6925430,
  "outage_deadline": 1713583254,
  "chain_hash": "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
}
```

### 2. Re-Derive and Check an Existing Manifest (`plan --manifest m.json`)

```bash
python3 tools/genesis-beacon/launch.py plan --manifest m.json
```

Reads `m.json`, rejects missing or unknown fields, re-computes every derived field from `genesis_time`, checks the 7-day freeze rule, and refuses the manifest (naming every field that differs) unless they all match. `genesis_n_bits` cannot be derived, so it is only checked as above.

### 3. Check Bitcoin Node Slices and drand Round (`check`)

```bash
python3 tools/genesis-beacon/launch.py check \
  --manifest m.json \
  --node node_a.json \
  --node node_b.json \
  --node node_c.json \
  --drand round.json \
  --now 1713579700
```

- **`--node FILE` (at least 3 required):** JSON object `{"start_height": int, "tip_height": int, "headers": ["<160-hex 80-byte raw header>", ...]}` containing `11..=2,016` consecutive headers from `start_height` through `tip_height`. For every node file, `launch.py` checks that:
  - each 80-byte header's double SHA-256 meets the target encoded in its own little-endian `nBits`, and each header after `start_height` names the previous header's hash as `prev_hash`;
  - each header's timestamp exceeds the median time past of its parent, as Bitcoin requires, so the median never decreases and `H_btc` is unique. The file holds the parent's whole window from `start_height + 11` on. For the five headers before that, the check uses the lowest median that the headers in the file allow, and the first six headers are not checked;
  - the 11-block median time past (using each header's 4-byte little-endian timestamp) at `start_height + 10` is strictly below `btc_threshold`, proving that the first crossing lies inside the file (otherwise the file is refused with `headers start too late`);
  - `H_btc` is the first height with `mtp_btc >= btc_threshold`, and all nodes agree on `H_btc` and its block hash. Node tips above `H_btc` may differ, also on competing blocks: each file must show 6 confirmations by itself, so whichever chain has the most work selects the same block;
  - once a file shows 6 confirmations, a file that shows fewer ends on a block of that chain, as far as the files overlap. A node on another chain is refused, because its file must not turn a launch that goes ahead into an `"abort"`. A node that is only behind still gives `"wait"`, and `"abort"` from the deadline on: export its file again before acting on an `"abort"` when other files show 6 confirmations.
- **`--drand FILE` (optional while round `r_launch` is not yet available):** JSON object `{"round": int, "signature": "<96-hex>", "randomness": "<64-hex>"}`. When provided, `round` must equal the manifest's `r_launch`, the BLS12-381 G1 signature must pass `verify_quicknet_round` from `tools/genesis-beacon/drand.py`, and `randomness` must match `SHA-256(signature_48B)`.
- **`--now N`:** Current Unix timestamp in seconds used to distinguish `wait` from `abort` when an input is still missing.

#### Outage Deadline Rule and Verdicts

Section 6.1 Step 5 aborts the launch window if either beacon input is still missing within `MAX_BEACON_WAIT_SECS = 3,600` after `GENESIS_TIMESTAMP`. `launch.py` sets `outage_deadline = genesis_time + 3,600` and **treats the deadline second itself (`N == outage_deadline`) as passed** (reading "within 3,600 s" as `N < genesis_time + 3,600`):

- **`"status": "ready"` (exit `0`):** Every node file passes validation, all agree on `H_btc` and its hash, every node has at least `k_btc` (`6`) confirmations (`tip_height >= H_btc + k_btc - 1`), and the drand round verifies. Only `"ready"` includes `"miner_tag"` (158 lowercase hex characters = 79 bytes: `b"PQR-MAINNET-V1:"` followed by the 32-byte big-endian Bitcoin RPC display hash and 32-byte `drand_randomness_32B`) and `"genesis"`, which holds the inputs of the genesis block and its `expected_genesis_id`.
- **`"status": "wait"` (exit `0`):** All supplied files are valid and consistent, `N < outage_deadline`, and something is still missing (`H_btc` not yet reached, `< 6` confirmations on at least one node, or `--drand` not yet provided). Lists every missing item in `"reasons"`.
- **`"status": "abort"` (exit `0`):** All supplied files are valid and consistent, `N >= outage_deadline` (including `N == outage_deadline`), and something is still missing. Lists every missing item plus the passed deadline in `"reasons"`.
- **Error / refusal (exit `1` on `stderr`, no traceback):** Invalid CLI flags, file larger than `1,048,576` bytes, more than `2,016` headers per file, malformed UTF-8 or JSON, duplicate JSON keys, floats, booleans, negative or out-of-range integers, missing or unknown fields, invalid manifest values, fewer than 3 `--node` files, bad PoW or broken `prev_hash` link, `headers start too late` at `start_height + 10`, a timestamp that does not exceed its parent's median time past, disagreeing nodes, wrong drand round, failed BLS12-381 verification, or mismatched drand `randomness`.

## What This Tool Does Not Check

1. **Bitcoin difficulty retarget rules (`nBits` per height):** `launch.py` checks that every header's double SHA-256 hash satisfies the compact target in that header's own `nBits`, and that consecutive headers link by `prev_hash`, but it does **not** verify that each `nBits` is the canonical Bitcoin difficulty for its height (or re-check Bitcoin's 2,016-block retarget schedule). Of Bitcoin's two timestamp rules it checks the lower limit, as far as the file allows, but not the limit of 2 hours ahead of the clock.
2. **Most-work chain membership:** From bounded header slices (`<= 2,016` headers per file), the tool cannot prove from Bitcoin height 0 that the headers belong to Bitcoin's global most-work chain. Operators must export header slices from at least three independent, fully validating Bitcoin nodes.
3. **The choice of `genesis_n_bits`:** the tool checks its form, not whether it follows from the hashrate estimate of Section 6.2.
4. **Wall-clock publication time vs. `--now`:** The tool opens no network connections and judges only the static files supplied alongside `--now N`. Neither Bitcoin header timestamps (chosen by miners within Bitcoin's tolerances) nor drand JSON files prove when a value first became publicly available; if complete, valid files are supplied with `N >= outage_deadline`, the tool reports `"ready"`. Whether `H_btc` (with 6 confirmations) and `R_launch` genuinely became public before the outage deadline is the operators' call.
5. **Independence of the node files:** The tool refuses the same path given twice, but three copies of one node's answer look the same as three honest nodes that agree. Collecting each file from a different node is the operators' job.

## From the Answer to a Node

Each participant should run `check` on their own files and compare `expected_genesis_id` before it is pinned in a release. A node then derives the block again from the same inputs with its own encoder. To rehearse this, start a local test node from the answer:

```bash
python3 tools/genesis-beacon/launch.py check ... > ready.json
cargo run --release -p devnet -- rehearse ready.json ./rehearsal-data
```

It stops with both IDs if the inputs and `expected_genesis_id` do not fit together. [`node_vectors.py`](./node_vectors.py) writes the blocks that the node's tests must derive too.

## Running Tests

```bash
python3 -m unittest discover -s tools/genesis-beacon -p 'test_*.py' -v
```
