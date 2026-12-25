# Independent Wire-Format Codec & Vector Verifier (`tools/codec-check`)

An independent, zero-dependency Python 3 encoder, strict decoder, and vector verifier for the Testnet v0 wire format, domain-separated identifiers, Merkle commitments, sighash preimage, and block-weight boundaries specified in [`rfcs/specs/wave2-tier1-consensus.md`](../../rfcs/specs/wave2-tier1-consensus.md) (`v5.7`, sections 2–4 and 8).

Written directly from the specification text before inspecting `lean/wire-codec/WireCodec/CodecSpec.lean` or `crates/core-types/src/codec.rs`, to cross-check whether the prose leaves any wire or hashing detail open (#87). That was `v5.5`. The `v5.7` `pow_hash` rule (§2.2) was added later, from the text, by a reviewer who had already seen both.

## What It Implements and Verifies

1. **Canonical Encoders & Strict Decoders (`codec_check.py`):**
   - Shortest-form Bitcoin-style `compactSize` (`u64`) rejecting non-minimal 3-, 5-, and 9-byte forms.
   - `BlockHeader` (`144 B`, `version == 1`, `timestamp <= 2^40`, `canonicalNBits(n_bits)` with `1 <= exp <= 32`, non-zero 23-bit signed-clean mantissa, round-trip `compress(expand(n_bits)) == n_bits`, and `expand(n_bits) <= 2^252`).
   - `TxOut` (`0x00 Spendable` `41 B` with `1..=MAX_SUPPLY_ATOMS`; `0x01 BurnData` `10..=90 B` with `0..=MAX_SUPPLY_ATOMS` and `VecBounded<80, u8>`).
   - `TxIn` (`40 B`), `BaseTx` (`0x00 Coinbase` with `miner_tag <= 100 B`, `outputs <= 1,024`, all `Spendable`, and `block_height == 0 => outputs.isEmpty`; `0x01 Spend` with `tx_version == 1` and `1..=1,024` inputs and outputs).
   - `InputWitness` (`0x00 SingleSig`, `scheme_id in {0x01, 0x02}`, `32 B` public key, `7,856 B` signature = `7,890 B`), `TxWitness` (`0..=1,024`), `Transaction` (`Coinbase => 0` witnesses, `Spend => inputs.len()` witnesses), and `Block` (`1..=4,096` transactions).
   - `SighashPreimage` (`228 B`, `0x20`-prefixed, `tx_version == 1`, `scheme_id in {0x01, 0x02}`, `spend_branch_tag == 0x00`, `witness_form == 0x00`) and all five `u32le`-count-prefixed sub-digests (`0x21..0x25`).
   - All domain-separated `SHA3-256` identifiers (`0x00..0x04` Merkle tree and root wrappers, `0x06` `block_id`, `0x07` and `0x08` `pow_hash` outer stage and context, `0x10` `txid`, `0x11` `witness_hash`, `0x12` `wtxid`, `0x20..0x25` sighash and sub-digests, `0x30` `locking_digest`), plus a clean-room unkeyed 32-byte `BLAKE3` implementation for `pow_hash` tested against all 35 official BLAKE3 designer vectors in `crates/crypto-diff/tests/fixtures/blake3_official.rs`.

2. **Full Vector & Spec `[computed]` Replay (335 checks, one line per value):**
   - Replays every row of [`vectors/codec_vectors.json`](../../vectors/codec_vectors.json): `compact_size` (12), `valid` (26, including truncation and trailing-byte refusal), `boundary` (70), `byte_sweep` (58 ranges = 162,048 single-byte mutations across all 633 byte positions of `header`, `spendable`, `burn`, `coinbase`, `spend`, and `sighash`), `blocks` (6), `roots` (6), `signed` (2), `locks` (2), `pow` (2), and `hashes` (123).
   - Independently builds and verifies every `[computed]` value in sections 4 and 8 of `wave2-tier1-consensus.md`: `S-1` burn output bytes, totals, five sub-digests, and signature message `M`; block-weight boundary fixtures `W-1`, `W-2`, `W-3`, the 4,050-output minimum weight, and the 264-input `SingleSig` byte/weight bound; and genesis fixtures `G-0`, `G-1`, `G-2`, plus the `btc_hash_be` ascending/descending byte-order sensitivity prefixes (`7c3c2c6b` vs. `45689bad`).

## Usage

```bash
# Verify vectors/codec_vectors.json and all wave2 §§4 & 8 [computed] values
python3 tools/codec-check/codec_check.py

# Run the unit test suite (including official BLAKE3 vectors and refusal tests)
python3 -m unittest discover -s tools/codec-check -p 'test_*.py' -v
```

Exit codes: `0` when all checks match; `1` if any vector or `[computed]` value differs; `2` on malformed CLI arguments or untrusted input files (never a traceback).

## Comparison Notes (Spec Text vs. Vectors vs. Lean & Rust)

All 307 vector entries in `vectors/codec_vectors.json` and all 28 `[computed]` values in `wave2-tier1-consensus.md` §§4 & 8 match with zero discrepancies between the specification, the Lean-exported vectors, and `crates/core-types/src/codec.rs`. Points where `wave2-tier1-consensus.md` §§2–4 relies on outside convention or leaves the wire-vs-contextual split implicit:

1. **`compactSize` wire thresholds and `VecBounded` framing:** `wave2-tier1-consensus.md` §4.1–4.2 names `VecBounded<N, T>`, `VecBoundedNonEmpty<N, T>`, and `compactSize(tx_count)` without spelling out the 1/3/5/9-byte `0xfd` / `0xfe` / `0xff` little-endian thresholds, shortest-form rule, or that `VecBounded` prefixes elements with `compactSize(len)`. Bitcoin's `compactSize` convention matches `CodecSpec.lean` and `codec.rs`.
2. **Wire-level `Block` framing vs. contextual block structure (§4.2 vs. §3.4):** §4.2 writes "`txs[0]` is the `Coinbase`... `txs[1..]` are `Spend`s", while §3.4 classifies transaction-structure failures *after* root matching as contextual consensus failures rather than wire-decode failures. `CodecSpec.lean`, `codec.rs`, and `boundary` vector `"4096 transactions"` (which repeats a coinbase 4,096 times under a sample header) treat `Block` wire decoding as `header_144B || compactSize(1..=4,096) || Transaction*`, leaving coinbase position, `Spend`-only `txs[1..]`, and header-root equality to contextual block validation.
3. **`domain_merkle_root` tree construction (§2.1):** §2.1 names tags `0x00`, `0x01`, and `[0x02]` and delegates the tree shape (next-power-of-two width `2^ceil(log2 n)`, single-leaf depth 0 with no internal node, and sentinel padding at leaf level without last-leaf duplication) to `crates/core-types/src/merkle.rs`.
4. **`n_bits` `expand` / `compress` formula (§3.3):** §3.3 states the `canonicalNBits` bit-mask predicates, bounds (`0x0101_0000..=0x2010_0000`), and round-trip condition `compress(expand(n_bits)) == n_bits`, while leaving the base-256 mantissa scaling formula `mant * 256^(exp - 3)` (and right-shift truncation for `exp < 3`) implicit from Bitcoin compact-target convention (explicitly written out in `CodecSpec.lean` lines 251–266).
5. **Upper count bound on standalone `tx_merkle_root` / `witness_commitment_root` helpers:** §2.1 specifies `tx_count >= 1` and "Both header counts must equal `txs.len()`" (where §4.2 caps a block's `tx_count <= 4,096`). Both `CodecSpec.lean` (`Vec Hash32 1 MAX_BLOCK_TXS`) and `codec.rs` (`counted_root`) enforce `1 <= len <= 4,096` directly on the root helper functions as well.
6. **Unchecked `u64` totals and `u32` `input_index` in `SighashPreimage` wire codec (§4.4):** At the wire/preimage codec layer, `SighashPreimage` accepts arbitrary `u64le` values for `total_input_atoms` and `fee_atoms` and any `u32le` for `input_index` (exercised by `valid` / `signed` vector `"distinct fields"`, where `fee_atoms > total_input_atoms` and `input_index = 1,364,349,780`), whereas contextual spend verification (`SpendSpec`) enforces `<= MAX_SUPPLY_ATOMS`, exact sum/difference conservation, and `input_index < inputs.len()`.
