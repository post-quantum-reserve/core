# Block Space & Weight Limit Checker (`tools/block-space`)

Independent Python 3 standard-library calculator and wire-format checker for the Testnet v0 block, input, output, witness, and `BurnData` limits, written directly from:

- `rfcs/specs/wave2-tier1-consensus.md` (`v5.4` on `main`), sections 4.1–4.5 and 8
- `lean/wire-codec/WireCodec/CodecSpec.lean` on PR #427 (`v5.5` wire codec specification)

All arithmetic uses exact integers and `fractions.Fraction`. The script never opens a network connection.

## Differences Between `wave2-tier1-consensus.md` (`v5.4`) and `CodecSpec.lean` (PR #427)

1. **`SighashPreimage` length (`228 B` vs. `227 B`):** `CodecSpec.lean` (`sighashCodec`, `LayoutStmt`, `LengthsStmt`) appends one trailing byte `witness_form = 0x00` after `spend_branch_tag = 0x00`, making the `0x20`-tagged `SighashPreimage` `228 B` instead of the `227 B` listed in `wave2-tier1-consensus.md` `v5.4` §4.4 (and `ARCHITECTURE.md`). Under `CodecSpec.lean`, Vector `S-1`'s five sub-digests (`0x21..0x25`) are unchanged while `SHA3-256(SighashPreimage)` becomes `359b5ea82230ca8e58be341f4ef1255059bf0ba8c139824c90cb27c2bb549ae0` (vs. `381e9c52663f7459979e2ebf52f0690cdc267375a5b364bd2e8a61e67015e02f` for `227 B`). Because `SighashPreimage` is hashed during spend verification and never appears inside a serialized `Transaction` or `Block`, transaction and block wire sizes and weights are identical across both sources.
2. **Wire-only decoding vs. contextual consensus validity:** `CodecSpec.lean` checks wire encoding and decoding only (`Block` decodes any `1..=4,096` valid `Transaction`s), explicitly leaving `txs[0] = Coinbase`, `txs[1..] = Spend` (`wave2` §4.2 / §3.4), `OutPoint` uniqueness, value conservation (§4.3), and `block_weight <= 2,097,152` (§4.5 `WeightSpec`) to contextual consensus checks. All wire field widths, tags, `compactSize` cutoffs, and vector bounds match byte for byte.

## Usage

```bash
# Print the full report answering Questions 1-6 and checking §4.5 W-1..W-3
python3 tools/block-space/block_space.py

# Print exact integer / rational results as JSON
python3 tools/block-space/block_space.py --json

# Decode and meter an untrusted hex-encoded wire Block file
python3 tools/block-space/block_space.py --check-block-hex path/to/block.hex

# Validate and meter an untrusted JSON block-shape file
python3 tools/block-space/block_space.py --check-json path/to/shape.json

# Run unit tests
python3 -m unittest discover -s tools/block-space -p 'test_*.py' -v
```

## Summary of Computed Limits (`W_MAX = B_MAX = 2,097,152`, `S_OUT_WEIGHT = 471`, `extra_sig_weight = 0`)

| Quantity | Exact Value | Reaching Transaction or Block | Wire Bytes | Weight |
| --- | --- | --- | --- | --- |
| Smallest valid `Coinbase` tx | `12 B` / `12` weight | `0`-output, empty-`miner_tag` `Coinbase` (`[0x00]` witness) | `12` | `12` |
| Smallest valid `Spend` tx | `7,956 B` / `7,956` weight | `1`-input `Spend` + `1` empty `BurnData` output (`10 B`) + `1` `SingleSig` witness | `7,956` | `7,956` |
| Smallest `Spend` with `Spendable` out | `7,987 B` / `8,458` weight | `1`-input `Spend` + `1` `Spendable` output (`41 B` + `471`) | `7,987` | `8,458` |
| Smallest possible valid `Block` | `157 B` / `157` weight | `144 B` header + `compactSize(1)` + `1` `12 B` `Coinbase` (e.g. `G-0`) | `157` | `157` |
| Can a `Spend` have `0` inputs / `0` outputs? | **No** / **No** | `Vec TxIn 1 1024` and `Vec TxOut 1 1024` (`VecBoundedNonEmpty<1024, ...>`) | — | — |
| Can any valid tx weigh `< 1` signed input (`7,930`)? | **Yes** (`Coinbase`, `>= 12`), **No** (`Spend`, `>= 7,956`) | Any `Coinbase` with `0..=15` `Spendable` outputs weighs `<= 7,792 < 7,890 < 7,930` | `12..=727` | `12..=7,792` |
| Most transactions in one block | **`264`** (`1` `Coinbase` + `263` `Spend`s) | `1` `0`-out `Coinbase` + `263` `1`-in/`1`-empty-`BurnData` `Spend`s | `2,092,587` | `2,092,587` |
| Most inputs in one block | **`264`** | `1` `0`-out `Coinbase` + `1` `Spend` with `264` inputs & `1` empty `BurnData` | `2,093,707` | `2,093,707` |
| Most outputs (all `TxOut` kinds) in one block | **`117,770`** (`10` `Spendable` + `117,760` `BurnData`) | `1` `10`-out `Coinbase` + `115` `1`-in `Spend`s each with `1,024` empty `BurnData`s | `2,092,187` | `2,096,897` |
| Most new coins (`Spendable` outputs) in one block | **`4,049`** (loose bound `4,095`) | `1,024`-out `Coinbase` + `3` `1`-in `Spend`s with `1,024`, `1,024`, `977` `Spendable`s (`W-3`) | `190,012` | `2,097,091` |
| Most `BurnData` payload bytes (unrestricted) | **`1,715,627 B`** (`1,715,627 / 1,931,440 = 88.826316%` of non-witness bytes) | `0`-out `Coinbase` + `21` `1`-in `Spend`s (`21,445 × 80 B + 1 × 27 B` across `21,446` outputs) | `2,097,152` | `2,097,152` |
| Most `BurnData` payload bytes (`<= 1` `BurnData`/tx) | **`20,800 B`** (`10,400 / 18,929 = 54.942152%` of non-witness bytes; this limits `BurnData` only, not all data stored outside the witnesses, because a `Spendable` output's 32-byte `locking_digest` can carry any bytes if nobody means to spend it) | `0`-out `Coinbase` + `260` `1`-in `Spend`s each with `1 × 80 B` `BurnData` | `2,089,519` | `2,089,519` |
| `1`-in / `2`-`Spendable`-out payments per block | **`233`** (`TxWitness` share `1,838,604 / 1,870,722 = 3,034 / 3,087 = 98.283123%`) | `1`-out empty-tag `Coinbase` + `233` `1`-in/`2`-`Spendable`-out `Spend`s (`8,028 B`, `8,970` weight each) | `1,870,722` | `2,090,679` |
| Spending vs. creating `1` coin | **`7,930` vs. `512` weight** (`3,965 / 256 = 15.48828125x`, `+7,418`) | Marginal `TxIn + InputWitness` (`7,930 B`) vs. `SpendableOut + 471` (`41 B`, wire ratio `7,930 / 41 ≈ 193.414634x`) | `7,930` vs. `41` | `7,930` vs. `512` |
