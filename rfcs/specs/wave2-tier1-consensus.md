# Wave 2 Tier-1 Consensus Specification (Testnet v0 Baseline)

- **Version:** `v5.8` (consolidates the #92 `v4` blueprint and its `v5` addendum into one file; `v5.1` replaces the frozen Bitcoin literal in §6.1 with a future Bitcoin block hash so the launch beacon does not rest on BLS alone; `v5.2` settles the two open items from #114: `canonicalNBits` caps the target at `2²⁵²` (§3.3), and the `0x21..0x25` sighash sub-digest element encodings are fixed (§4.4.1); `v5.3` replaces the 64-sub-epoch smooth halving schedule in §5 with Direct `u128` Expanding Frontier (`K = 2,629,800` blocks = 10 nominal years) for Testnet v0 and Mainnet candidate under #126, updates §6.2 cold-start excess-coin figures to match, and records the Mainnet emission ratification gate in §7; a `v5.3` §5 erratum from #142 corrects the tail wording and adds three boundary anchors, with no change to the formula, constants or Testnet economics; a `v5.3` §6.1 launch-procedure note from #191 adds the Constitution §1.7 specification manifest to the `T_freeze` release manifest as a launch gate, with no wire-format, PoW, weight or emission change, so references to `v5.3` from before that note still pinned the same consensus rules; `v5.4` pins `asert_next_target_u256` in new §3.3.1, which earlier versions named without defining, using the `aserti3-2d` polynomial already in `crates/adversary-sim` (#114); a `v5.4` §5 and §6.1 note from the `EmissionSpec.lean` re-lock (#126) names `vectors/emission_vectors.json` as the anchor file, with no rule change; `v5.5` adds the `witness_form` byte at the end of the sighash preimage, which grows from `227 B` to `228 B`, and recomputes the `S-1` message (§4.4, #87); `v5.6` limits a `Spend` to one `BurnData` output, and states two §4.2 rules that earlier versions left open: what `prev_vout` counts, and that a block may not create an `OutPoint` that is still unspent (#114); `v5.7` changes `pow_hash` (§2.2, §2.3): the outer `0x07` input adds the nonce and a new `0x08` digest of the rest of the header, so one proof of work fixes one header under `SHA3-256` alone and rolling the timestamp no longer saves work while a permutation costs more than two `BLAKE3` compressions. Per nonce the cost stays 3 `BLAKE3` compressions and one Keccak-f[1600] permutation; `v5.8` changes no block-validity rule: it says which parts of this file are rules (§0), names the outside standards with their editions and the parameter set of each `scheme_id` (§2.4), writes out the Merkle tree shape and the fork-choice rule, which only files outside the manifest or Lean stated in full, and the parent link (§3.1), which was only implied, omits the `#72` header root (§1), records the `#105` decision on coin types (§7), takes RFC-001 to RFC-003 out of the specification manifest and adds an order of precedence (§6.1, #527); a later `v5.8` note, also with no rule change, writes out `compress` and `expand` as the Lean files define them (§3.3, #561), and states how the launch commit relates to the commits before and after it and when the step 5 deadline has passed (§6.1, #563))
- **Status:** Ratified as the Testnet v0 Tier-1 target specification (`#92`, `#126`; synchronized with [`ARCHITECTURE.md`](../../ARCHITECTURE.md) and `RFC-001`–`RFC-004`). Admission into live consensus code still requires [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §8(a), and pre-Mainnet items in §7 remain deferred until Mainnet freeze. This file is the single text that `#87` (`lean/wire-codec`), `#86` (`crates/node`), `#65` (weight), `#95` (calibration) and the `AsertSpec` / `SpendSpec` / `EmissionSpec` Lean packages lock against.
- **Source:** Issue #92: [`v4`](https://github.com/post-quantum-reserve/core/issues/92#issuecomment-7626013785) and [`v5` addendum](https://github.com/post-quantum-reserve/core/issues/92#issuecomment-7626858486), plus Issue [#126](https://github.com/post-quantum-reserve/core/issues/126) (Expanding Frontier, `scripts/compare_emission.py`) for §5. Neither #92 addendum changes the other's wire codec, tag registry, ASERT equations, weight formula, spend predicates or emission schedule.
- **Governance:** [`CONSTITUTION.md`](../../CONSTITUTION.md) wins on any conflict; §6.1 gives the full order of precedence. Implementing any rule below in consensus code still requires [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §8(a) admission (G1-locked `*Spec.lean`, G2 proofs, Rust ↔ Lean vectors).
- **Launch procedure note (§6, #95):** the Bitcoin block for the genesis beacon is now chosen by median time past, 6 h before launch, instead of by a height fixed at `T_freeze`, and §6.2 corrects how long the excess issuance takes. No wire format, PoW, weight, emission or other block-validity rule changes, so the version stays the same.
- **Scope:** Testnet v0 consensus bytes and rules. Items deferred to the pre-Mainnet gate are listed in §7.

Tags: `[computed]` reproduced by script by at least one reviewer · `[estimate]` model output, not a measurement.

---

## 0. What in This File Is a Rule

After launch this file is the only prose specification (§6.1), so it says here which parts of it are consensus rules.

| Part | Status |
| --- | --- |
| §1 | Rules: the values and definitions it fixes. What it rejects or reserves is a decision, not a check that a node makes, except W2-C(2): nodes reject every other `template_tag` (§§4.2, 4.4) |
| §§2, 3.1–3.3 and 4 | Rules |
| §3.4 | **Not a consensus rule.** Node behaviour, which never decides whether a block is valid |
| §5 | Rules: the constants and the formula. The anchor table holds test values, like §8. The other bullets are consequences of the formula, or say how the project implements and checks it |
| §6.1 | Launch procedure. It fixes how the Mainnet genesis block, and so the Mainnet `expected_genesis_id` (§3.1), is computed. The inputs chosen for the launch are in the release manifest, which Constitution §1.7 keeps outside the specification. It also defines the specification manifest and the order of precedence |
| §6.2 | **Not a consensus rule.** Advice for choosing `GENESIS_NBITS` |
| §7 | **Not a consensus rule.** What was still open or left out when this version was written |
| §8 | Test values that follow from the rules |

The worked examples `S-1` (§4.4.1) and `W-1` to `W-3` (§4.5) are test values too, like §8. In every part, reasons, costs, limits derived from other rules, issue links, names of source files and everything tagged `[estimate]` are explanation. Where this file uses a name without writing it out, such as `compactSize` or `VecBounded`, the listed Lean files define it.

---

## 1. Gate Closures

| Gate | Decision |
| --- | --- |
| **W2-A** `BlockHeader` | Lock the `144 B` nonce-first header (§2.1). Permanently reject a consensus UTXO root (option iii). The header history root (option ii, `+32 B` `chain_mmr_root`) is [omitted](https://github.com/post-quantum-reserve/core/issues/72#issuecomment-8017617136), decided by the maintainer on 2026-12-24 (`#72`). |
| **W2-B(1)** Fork choice | Flat cumulative target work `W(T) = ⌊2²⁵⁶ / (T + 1)⌋` over `T = expand(header.n_bits)`, summed in a `≥ 320-bit` accumulator (`U384` / `U512` / Lean `Nat`). `chain_work(0) = 0`; `chain_work(h) = chain_work(h − 1) + W(expand(header_h.n_bits))` for `h ≥ 1`. The best chain is a valid chain with the most `chain_work` at its tip. PoEM permanently rejected. Equal-work tie-breaking is off-consensus node policy. |
| **W2-B(2)** Hash | `SHA3-256` for all Merkle trees, tx/witness IDs, sighashes, locking digests and `block_id`. `BLAKE3` appears only inside `pow_hash`. |
| **W2-C(1)** HBM boundary | 100 % off-consensus HBM coprocessor plane (`#104` Easy Wins A–E). `s = 0` L1 subsidy split (`#100`). `#103` Stage 2 (L1 STARK verifier) permanently rejected. |
| **W2-C(2)** Spend templates | Testnet v0 admits only `template_tag = 0x00 SingleSig`, `spend_branch_tag = 0x00` and `witness_form = 0x00`. `locking_digest`, the `template_tag`-prefixed `InputWitness` and the `228 B` `SighashPreimage` are frozen now. See §7 for pre-Mainnet template admission. |

---

## 2. Block Header, Identity, PoW and Domain Separation

### 2.1 Header (`144 B`)

`nonce[0..32] ‖ prev_hash[32..64] ‖ tx_merkle_root[64..96] ‖ witness_commitment_root[96..128] ‖ timestamp_u64le[128..136] ‖ n_bits_u32le[136..140] ‖ version_u32le[140..144]`, with `version == 1`.

- `tx_merkle_root = SHA3-256(0x03 ‖ tx_count_u64le ‖ domain_merkle_root(txids))`
- `witness_commitment_root = SHA3-256(0x04 ‖ tx_count_u64le ‖ domain_merkle_root(wtxids))`
- `domain_merkle_root(ids)` over `n ≥ 1` 32-byte `txid`s / `wtxid`s (`DomainMerkleSpec.lean`): let `d = ⌈log₂ n⌉`. The bottom level has `2^d` digests: `SHA3-256(0x00 ‖ ids[i])` for `i < n`, then the padding digest `SHA3-256([0x02])`. Each next level replaces every pair by `SHA3-256(0x01 ‖ left ‖ right)`, pairs of padding included, until one digest is left. That digest is the root, so for `n = 1` it is the leaf digest. The last leaf is never duplicated. `tx_count ≥ 1`. Both header counts must equal `txs.len()`.

### 2.2 Identity and PoW

- `block_id(header) = SHA3-256(0x06 ‖ header_144B)`. Used for `prev_hash`, `network.expected_genesis_id`, `SighashPreimage.genesis_hash`, P2P inventory and SPV linkage.
- `pow_hash(header) = SHA3-256(0x07 ‖ BLAKE3(header_144B) ‖ header[0..32] ‖ context)`, where `header[0..32]` is the nonce and `context = SHA3-256(0x08 ‖ header[32..144])` covers every other field. The outer input is `97 B` and the context input `113 B`, one Keccak-f[1600] permutation each. `BLAKE3` over `144 B` is 3 compressions. `pow_hash` is compared only against `expand(header.n_bits)`, as an unsigned big-endian `U256`, for every `h ≥ 1`.
- **Cost.** The context leaves out only the nonce, so a miner computes it once per template and timestamp. Each new nonce costs 3 `BLAKE3` compressions and one permutation, as before `v5.7`. A new timestamp costs one `BLAKE3` compression, because the timestamp sits in `BLAKE3`'s last block, plus two permutations. So rolling the timestamp instead of the nonce saves nothing while a permutation costs more than two compressions. Published GPU and ASIC rates put it at 3 to 8.5 `[estimate]`. Before `v5.7`, rolling the timestamp from a cached `BLAKE3` chaining value over `header[0..128]` saved about 17% to 32% per trial.
- **Binding.** Neither block identity nor proof of work rests on `BLAKE3`. Two different headers with the same `pow_hash` give a `SHA3-256` collision on their `0x07` inputs or on their `0x08` inputs, whatever `BLAKE3` does (`PowBindsStmt` in `CodecSpec.lean`). So one proof of work fixes one header and one `block_id`. Before `v5.7` a `BLAKE3` collision gave one proof of work for two headers: two parents, two nonces on one parent, or two coinbases on one parent. Adding only `prev_hash` to the outer input would have stopped the first case and not the other two. Because the outer input fixes the whole header, even an attacker who could invert `BLAKE3` must still compute it forward on every trial.

### 2.3 Global `SHA3-256` domain-tag registry (`CodecSpec.lean`)

Every protocol `SHA3-256` input is non-empty and starts with a unique tag byte. Distinct first bytes give pairwise set- and prefix-disjointness across all L1 `SHA3-256` calls.

| Tag | Use | Preimage |
| --- | --- | --- |
| `0x00` | Merkle leaf | `0x00 ‖ leaf_32B` |
| `0x01` | Merkle internal node | `0x01 ‖ L_32B ‖ R_32B` |
| `0x02` | Merkle padding sentinel | `[0x02]` |
| `0x03` | `tx_merkle_root` | `0x03 ‖ tx_count_u64le ‖ root` |
| `0x04` | `witness_commitment_root` | `0x04 ‖ tx_count_u64le ‖ root` |
| `0x05` | Not used. It was held for the omitted `#72` root (§1) | — |
| `0x06` | `block_id` | `0x06 ‖ header_144B` |
| `0x07` | `pow_hash` outer stage | `0x07 ‖ BLAKE3(header_144B) ‖ nonce ‖ context` (`97 B`) |
| `0x08` | `pow_hash` context | `0x08 ‖ header[32..144]` (`113 B`) |
| `0x10` | `txid` | `0x10 ‖ encode(BaseTx)` |
| `0x11` | `witness_hash` | `0x11 ‖ encode(TxWitness)` |
| `0x12` | `wtxid` | `0x12 ‖ txid ‖ witness_hash` |
| `0x20` | `SighashPreimage` | `228 B` (§4.4) |
| `0x21..0x25` | Sighash sub-digests | `tag ‖ u32le count ‖ elements` (§4.4.1) |
| `0x30` | `locking_digest` | `0x30 ‖ template_tag ‖ params` |
| `0x40..0x4F` | *Reserved* for off-consensus proof transcripts (`#103` Stage 1, `#104` vouchers) | — |

### 2.4 Outside standards

The rules use these algorithms exactly as these editions define them. A later edition, a revision or a withdrawal changes nothing here. That matters, because NIST has decided to revise both [FIPS 180-4](https://csrc.nist.gov/news/2023/decision-to-revise-fips-180-4) and [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final).

| Algorithm | Edition | Use |
| --- | --- | --- |
| `SHA3-256` | NIST FIPS 202, August 2015, [doi:10.6028/NIST.FIPS.202](https://doi.org/10.6028/NIST.FIPS.202) | Every hash in §2.3 |
| `BLAKE3` | "BLAKE3: one function, fast everywhere", version `20211102173700`, [`blake3.pdf`](https://github.com/BLAKE3-team/BLAKE3-specs/blob/ac78a717924dd9e6f16f547baa916c6f71470b1a/blake3.pdf) with SHA-256 `ce179e62f29a6e43ec1ac2fe62b5e063a18632cf936c430d1373bfa0b81fb349` | Inside `pow_hash` only: `hash` mode, without a key, 32-byte output |
| `SLH-DSA.Verify` | NIST FIPS 205, 13 August 2024, [doi:10.6028/NIST.FIPS.205](https://doi.org/10.6028/NIST.FIPS.205) | Signatures (§4.4): `slh_verify` (Algorithm 24), the pure version, with an empty context |
| `SHA-256` | NIST FIPS 180-4, August 2015, [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4) | Only inside `SLH-DSA-SHA2-128s`, also through `MGF1` of RFC 8017 (November 2016), as FIPS 205 §11.2 says |
| `SHAKE256` | FIPS 202, the same edition | Only inside `SLH-DSA-SHAKE-128s` |

The `scheme_id` byte selects the FIPS 205 parameter set, for the public key, the signature and the check alike:

- `0x01`: `SLH-DSA-SHA2-128s`
- `0x02`: `SLH-DSA-SHAKE-128s`

Every other value is invalid.

---

## 3. Genesis, Timestamps, ASERT and Validation Caching

### 3.1 Per-network genesis (`h = 0`)

- Every `NetworkConfig` (`Mainnet`, `TestnetV0`, `Regtest`) carries an immutable `expected_genesis_id: Bytes32`.
- **Height-0 header validity**, enforced identically by full nodes and light clients: canonical `144 B` header with `version == 1`, `timestamp ≤ 2⁴⁰`, `canonicalNBits(n_bits)`, `nonce == [0u8; 32]`, `prev_hash == [0u8; 32]` and `block_id(header) == network.expected_genesis_id`. There is no height-0 PoW: `chain_work(0) = 0`.
- **Height-0 block validity:** the header is valid, `txs` is a single 0-output `Coinbase` (`block_height == 0`, `outputs == []`, `TxWitness == []`), and both header roots match `txs`. So `supply(0) = 0`.
- **Parent link:** for every `h ≥ 1`, `header_h.prev_hash == block_id(header_{h − 1})`.
- Every chain of height `h ≥ 1` must descend from `chain[0]` with `block_id(chain[0]) == network.expected_genesis_id`.

### 3.2 Stateless timestamp validity (`h ≥ 1`, `AsertSpec.lean`)

1. **Non-decreasing:** `block.timestamp ≥ parent.timestamp`. By induction `ancestor.timestamp ≤ tip.timestamp`, so `mtp11` is the O(1) lookup `ts[h − k + ⌊k/2⌋]` with `k = min(h, 11)`. At `h = 1`, `mtp11 = genesis.timestamp`.
2. **Strict median progress:** `block.timestamp > mtp11(chain[0..=h−1])`. Up to 6 consecutive blocks may share one second.
3. **Ceiling:** `block.timestamp ≤ MAX_CONSENSUS_TIMESTAMP = 2⁴⁰`.

### 3.3 Parent-anchored ASERT-2d and canonical `n_bits`

- For `h ≥ 1`, with parent `P` at `h − 1` and genesis `G`:
  `expected_target_256 = asert_next_target_u256(expand(G.n_bits), height_delta = h − 1, time_delta = P.timestamp − G.timestamp, MIN_TARGET = 1, MAX_TARGET = 2²⁵²)`.
  This is independent of the candidate's own timestamp. Then require `header.n_bits == compress(expected_target_256)` and `pow_hash(header) ≤ expand(header.n_bits)`.
- `expand` turns `n_bits` into a target. With `exp = n_bits >> 24` and `m = n_bits & 0x007f_ffff` (bit 23 left out):
  `expand(n_bits) = m × 256^(exp − 3)` for `exp ≥ 3`, else `⌊m / 256^(3 − exp)⌋`.
  The result is an exact integer, never reduced modulo `2²⁵⁶`.
- `compress` turns a target `t` into `n_bits`. Let `s` be the number of bytes of `t` without leading zero bytes (`0` for `t = 0`), and `c = t × 256^(3 − s)` for `s ≤ 3`, else `⌊t / 256^(s − 3)⌋`. Then
  `compress(t) = s × 2²⁴ + c` if `c < 2²³`, else `(s + 1) × 2²⁴ + ⌊c / 256⌋`.
  It rounds down and does not clamp `t`.
- On the canonical values the two are inverse to each other. **`canonicalNBits(n_bits)`** holds iff `1 ≤ exp = n_bits >> 24 ≤ 32`, `mant = n_bits & 0x00ff_ffff ≠ 0`, `(mant & 0x0080_0000) == 0`, `compress(expand(n_bits)) == n_bits` **and** `expand(n_bits) ≤ MAX_TARGET = 2²⁵²`. `MIN_NBITS = 0x0101_0000 ↔ 1`, `MAX_NBITS = 0x2010_0000 ↔ MAX_TARGET = 2²⁵²`.
- The `2²⁵²` cap is part of `canonicalNBits`, so it is checked at wire decode (`CodecSpec.lean`) for every header, including height 0. Without it a genesis header could carry a target up to `≈ 2²⁵⁵`, outside the range ASERT can ever produce. For `h ≥ 1` the cap changes nothing, because `expected_target_256` is already clamped to `[1, 2²⁵²]`. Rejected examples: `0x2010_0001`, `0x207f_ffff`, and `0x0101_2345` (round-trip failure).

#### 3.3.1 `asert_next_target_u256` (`AsertSpec.lean`)

Constants: target spacing `T = 120 s`, half-life `H = 172,800 s` (2 days), radix `2¹⁶`. Inputs are `anchor = expand(G.n_bits) ∈ [1, 2²⁵²]`, `height_delta = h − 1 ≥ 0` and the signed `time_delta = P.timestamp − G.timestamp`. All steps are exact integer arithmetic with no floating point:

1. `drift = time_delta − T × height_delta`, computed in signed arithmetic of **at least 128 bits** (widen `height_delta` before multiplying, as §5 does for `u64` heights). On a valid chain `0 ≤ time_delta ≤ 2⁴⁰` and, with at most six blocks per timestamp second (§3.2), `height_delta < 6 × (2⁴⁰ + 1)`, so `−720 × (2⁴⁰ + 1) < drift ≤ 2⁴⁰` and `|drift| < 2⁵⁰`. `T × height_delta` overflows `i64` once `height_delta > ⌊i64::MAX / 120⌋`, so a 64-bit product is not conforming even though valid chains stay far below that.
2. `q = ⌊drift / H⌋` and `r = drift − q × H`, Euclidean, so `0 ≤ r < H` also for negative `drift`.
3. `frac = ⌊r × 2¹⁶ / H⌋`, so `0 ≤ frac ≤ 65,535`.
4. `poly = 2¹⁶ + ⌊(195,766,423,245,049 × frac + 971,821,376 × frac² + 5,127 × frac³ + 2⁴⁷) / 2⁴⁸⌋`, the `aserti3-2d` cubic approximation of `2¹⁶ × 2^(frac / 2¹⁶)`. `poly(0) = 65,536` and `poly(65,535) = 131,071`.
5. `scaled = ⌊anchor × poly / 2¹⁶⌋`. The product is below `2²⁶⁹`, so it must be computed in at least 269 bits (for example five 64-bit limbs). A 256-bit multiply wraps when `anchor` is near `MAX_TARGET`, and the vectors include rows that catch it.
6. `shifted = scaled × 2^q` for `q ≥ 0`, else `⌊scaled / 2^(−q)⌋`. An implementation may saturate a left shift at any value above `MAX_TARGET`.
7. `expected_target_256 = min(MAX_TARGET, max(MIN_TARGET, shifted))`.

`scaled` is floored **before** the shift (step 5, then step 6). Bitcoin Cash's reference shifts the full product by `q − 16` in one step, which differs from this order in the last bits for `q > 0`. `vectors/asert_vectors.json` includes rows that tell the two orders apart.

Properties proved in `AsertSpec.lean` / `AsertProofs.lean`: for `t` in `[1, 2²⁵²]`, `compress(t)` encodes the greatest canonical target `≤ t` and `expand ∘ compress` is monotone; the result is in `[1, 2²⁵²]`; on schedule (`drift = 0`) it equals `anchor`; each whole half-life of drift doubles or halves it exactly, up to the clamp; it is non-decreasing in `time_delta` and non-increasing in `height_delta`; and `compress(expected_target_256)` is always canonical. Hand-check anchors: `(2²⁰⁰, height_delta = 5, time_delta = 600 ± 3H) → 2²⁰³ / 2¹⁹⁷`, and `(2²⁵², 0, H) → 2²⁵²` (clamped).

### 3.4 Node behaviour: validation cache, failure isolation and block templates (`#86`)

**Not a consensus rule.** Nodes need this to stay on the same chain, but nothing here makes a block valid or invalid.

1. **Uncommitted or mismatching body:** wire decode failure, a framing limit exceeded before commitment checks, or a mismatch with `tx_merkle_root` or `witness_commitment_root` rejects only that `(peer, payload)` delivery. The peer may be scored. `block_id(header)` is **never** cached as invalid, and a later delivery of the genuine body under the same header MUST be accepted. Bounded queues may evict payloads but must keep the ID retryable.
2. **Not yet valid:** a block `B` (and all its descendants) with `B.timestamp > local_clock + 900` (`MAX_FUTURE_DRIFT_SECS = 900`), or one hit by a local storage or worker failure, is deferred and retried. It is held until `local_clock ≥ B.timestamp − 900` and MUST NEVER enter the permanent invalid-ID cache.
3. **Permanently invalid:** `block_id(header)` and its descendants may be cached as invalid **only** if the header violates intrinsic or contextual rules (`version`, `timestamp`, ASERT `n_bits`, `pow_hash`, or a permanently invalid `prev_hash`), **or** if a body that already matched both header roots deterministically fails consensus (weight, transaction structure, missing or double-spent UTXO, height locks, value conservation, key-commitment match, `SLH-DSA.Verify`).
4. **Block templates:** a miner template uses the timestamp `max(local_clock, parent.timestamp, mtp11 + 1)`.

---

## 4. Transactions, Outputs, Weight and Spend Authorization

### 4.1 Outputs (one tagged codec for coinbase and spends)

- `0x00 => Spendable { amount: u64le (1..=MAX_SUPPLY_ATOMS), locking_digest: Bytes32 }`: exactly `41 B`. Zero-value UTXOs are forbidden. There is no storage rent and no confiscation, ever.
- `0x01 => BurnData { burn_amount: u64le (0..=MAX_SUPPLY_ATOMS), payload: VecBounded<80, u8> }`: `10..=90 B`. Validated in `BaseTx`, never inserted into `UtxoIndex`.

### 4.2 `BaseTx`, witnesses and block framing

- `0x00 => Coinbase { block_height: u64le, miner_tag: VecBounded<100, u8>, outputs: VecBounded<1024, TxOut> }`. Wire `refine`: every output is `Spendable`, **and** `(block_height == 0) → outputs.isEmpty`. A coinbase at `h ≥ 1` with 0 outputs is a valid underclaim.
- `0x01 => Spend { tx_version: u32le (== 1), min_spend_height: u64le, inputs: VecBoundedNonEmpty<1024, TxIn>, outputs: VecBoundedNonEmpty<1024, TxOut> }`, where `TxIn = { prev_txid: Bytes32, prev_vout: u32le, min_input_age_blocks: u32le }` (`40 B`).
- `InputWitness` starts with `template_tag: u8`. Testnet v0 admits only `0x00 => SingleSig { scheme_id: SchemeId (0x01 | 0x02), pubkey: BytesFixed<32>, signature: BytesFixed<7856> }` (`7,890 B`).
- `TxWitness = VecBounded<1024, InputWitness>`. In `Transaction = (BaseTx, TxWitness)`, a dependent `refine` enforces `Coinbase ⇒ witness.len() == 0` (encoded `[0x00]`) and `Spend ⇒ witness.len() == inputs.len()`. There is no special-case coinbase `wtxid`.
- `Block = header_144B ‖ compactSize(tx_count) ‖ Transaction_0 ‖ … ‖ Transaction_{tx_count−1}` with `1 ≤ tx_count ≤ 4,096`. `txs[0]` is the `Coinbase`, with contextual check `coinbase.block_height == candidate_height`. `txs[1..]` are `Spend`s executed left to right, with intra-tx and intra-block `OutPoint` uniqueness.
- **One data output:** a `Spend` may carry at most one `BurnData` output, whatever it burns. A `Spend` with more still decodes, but it invalidates the block. A coinbase carries none (see above). Every node keeps `BaseTx` bytes, burn payloads included. Because every `Spend` has at least one signed input, this limits a block to at most `80 B` of burn payload per signature (`BurnBytesStmt`). It does not limit other data that a spender chooses, such as the `locking_digest` of an output.
- **Output index:** `prev_vout` is the zero-based position in the creating transaction's `outputs`, counting every `TxOut`, `BurnData` included.
- **Created `OutPoint`s:** a transaction that would create an `OutPoint` which is still unspent invalidates the block, because overwriting the entry would destroy its value. The check runs after the transaction's own inputs are removed, and the coinbase's outputs are checked and added after the last `Spend`. `SpendSpec.lean` (`CreatedFreshStmt`) proves that no valid chain reaches this case unless two of its distinct transactions share a `txid`, which is a `SHA3-256` collision.

### 4.3 Value conservation and height locks (candidate height `h_spend ≥ 1`)

- `total_input_atoms = Σ prevout.amount ≤ MAX_SUPPLY_ATOMS`
- `total_output_atoms = Σ_Spendable amount + Σ_BurnData burn_amount ≤ MAX_SUPPLY_ATOMS`
- `fee_atoms = total_input_atoms − total_output_atoms ≥ 0`
- `Σ_Coinbase amount ≤ subsidyAtHeight(h_spend) + Σ_Spend fee_atoms`
- `h_spend ≥ spend.min_spend_height`; checked `h_spend ≥ h_create + u64::from(in.min_input_age_blocks)`; for coinbase prevouts, checked `h_spend ≥ h_create + 720` (`COINBASE_MATURITY = 720`).

### 4.4 Spend authorization (both checks are required)

For every `Spend` input `i` spending `prevout_i` (`Spendable`) with witness `wit_i`:

1. **Key and template commitment:** `SHA3-256(0x30 ‖ wit_i.template_tag ‖ template_commitment_bytes(wit_i)) == prevout_i.locking_digest`. In Testnet v0 this is `SHA3-256(0x30 ‖ 0x00 ‖ wit_i.scheme_id ‖ wit_i.pubkey) == prevout_i.locking_digest` (`35 B` preimage).
2. **Signature under the same `(scheme_id, pubkey)`:** build the `228 B` preimage

   `0x20 ‖ network.expected_genesis_id(32) ‖ tx_version(4) ‖ min_spend_height(8) ‖ prevouts_digest(32) ‖ amounts_digest(32) ‖ locking_digests_digest(32) ‖ input_ages_digest(32) ‖ outputs_digest(32) ‖ total_input_atoms(8) ‖ fee_atoms(8) ‖ input_index_u32le(4) ‖ wit_i.scheme_id(1) ‖ spend_branch_tag(1) ‖ witness_form(1)`

   with `spend_branch_tag == 0x00` and `witness_form == 0x00` in v0. `witness_form`, the last byte (offset `227`), says how the signature reaches the input. `0x00` means that the input's own `InputWitness` carries it. Every other value is reserved and rejected, and reserving the byte does not admit any other form. The sub-digests `0x21..0x25` are defined in §4.4.1. `0x25` covers every encoded `TxOut`, including `BurnData`. Then require pure FIPS 205 `SLH-DSA.Verify(wit_i.pubkey, M = SHA3-256(SighashPreimage_228B), wit_i.signature, ctx = b"") == true` under the parameter set that `wit_i.scheme_id` selects (§2.4).
3. **Mandatory negative vectors (`SpendSpec.lean` / `core-types`):** a valid signature over the exact preimage by a different key `pk_B ≠ pk_A` MUST reject. So MUST a signature under `scheme_id = 0x02` when the prevout committed `0x01` over the same `32 B` key.

#### 4.4.1 Sighash sub-digests (`CodecSpec.lean`)

Each sub-digest is computed once per `Spend` and shared by all of its inputs; `input_index` and `scheme_id` are what differ per input. Each is `SHA3-256(tag ‖ u32le(count) ‖ e_0 ‖ … ‖ e_{count−1})`, with elements in the order of `spend.inputs` (`0x21..0x24`, `count = inputs.len()`) or `spend.outputs` (`0x25`, `count = outputs.len()`). Every element has a fixed width or is a self-delimiting canonical codec encoding, so the concatenation is unambiguous.

| Tag | Field | Element `e_j` | Width |
| --- | --- | --- | --- |
| `0x21` | `prevouts_digest` | `inputs[j].prev_txid ‖ u32le(inputs[j].prev_vout)` | `36 B` |
| `0x22` | `amounts_digest` | `u64le(prevout_j.amount)`, the amount of the `Spendable` being spent (from `UtxoIndex`, not from the spending tx) | `8 B` |
| `0x23` | `locking_digests_digest` | `prevout_j.locking_digest` | `32 B` |
| `0x24` | `input_ages_digest` | `u32le(inputs[j].min_input_age_blocks)` | `4 B` |
| `0x25` | `outputs_digest` | `encode(outputs[j])`: the §4.1 `TxOut` codec bytes, tag included | `41 B` or `10..=90 B` |

- `0x22` and `0x23` commit to UTXO data the signer cannot read from the spending transaction, so an offline signer can check `total_input_atoms` and `fee_atoms` without trusting the host.
- `count` is always `≥ 1` (`Spend` has non-empty inputs and outputs) and `≤ 1,024`.
- **Vector `S-1` `[computed]`:** a `Spend` with `tx_version = 1`, `min_spend_height = 0` and two inputs:

  | `j` | `prev_txid` | `prev_vout` | `min_input_age_blocks` | prevout `amount` | prevout `locking_digest` |
  | --- | --- | --- | --- | --- | --- |
  | `0` | `[0x11; 32]` | `0` | `0` | `5,000` | `[0xaa; 32]` |
  | `1` | `[0x22; 32]` | `3` | `720` | `7,000` | `[0xbb; 32]` |

  and outputs `Spendable { amount: 9,000, locking_digest: [0xcc; 32] }` and `BurnData { burn_amount: 1,000, payload: b"pqr" }` (`13 B`: `01 ‖ e803000000000000 ‖ 03 ‖ 707172`). So `total_input_atoms = 12,000` and `fee_atoms = 2,000`.
  - `prevouts_digest = bf696494ea2da8b66705380c73e684aecb2ba744a2868e7addc614f16367d53c`
  - `amounts_digest = 1732e98c027c1ab3bbc4065a319cd7c309c33916aa9f48eefae1d1503c9f2b9c`
  - `locking_digests_digest = 8faa6342bb8b5962bcac62bf1b8d89df95a7fa14be5037551355ed4e6c6ebc6a`
  - `input_ages_digest = 0701f2173be5948b201798c3f2c0cb3ed7ea2f0a5027b92607f561d6c191eec8`
  - `outputs_digest = aad76dd42281c5f9352a12b0e4d0bc0d1db93caea70dd527d468078a00b62ce8`
  - Signature message for `input_index = 1`, `scheme_id = 0x01`, `spend_branch_tag = 0x00`, `witness_form = 0x00` and `network.expected_genesis_id = block_id(G-0)` (§8): `M = SHA3-256(SighashPreimage_228B) = 359b5ea82230ca8e58be341f4ef1255059bf0ba8c139824c90cb27c2bb549ae0`.

### 4.5 Block weight (`WeightSpec.lean`, `#65`)

- `W_MAX = B_MAX = 2,097,152`. `S_OUT_WEIGHT = 471`, so each `41 B` `Spendable` costs `512` weight units.
- `tx_weight(tx) = wire_bytes(tx) + Σ_{in ∈ tx} extra_sig_weight(in.scheme_id) + 471 × count_spendable(tx)`
- `block_weight(block) = wire_bytes(header_144B) + wire_bytes(compactSize(tx_count)) + Σ_i tx_weight(txs[i]) ≤ 2,097,152`, **including `txs[0]`**.
- **Testnet v0 profile:** `extra_sig_weight(0x01) = 0`, `extra_sig_weight(0x02) = 0`. The function stays an explicit `Nat` (`≥ 0`). Mainnet freeze is gated on the `#65` / `#85` commodity-CPU benchmark (`< 500 ms` for a worst-case 264-input block).
- **Invariants:** `wire_bytes(block) ≤ block_weight(block) ≤ 2,097,152`. At most `264` `SingleSig` inputs per block (`2,093,707 B`), i.e. `≤ 264 × 3,893 = 1,027,752` SHA-256 compressions or `≤ 264 × 3,854 = 1,017,456` Keccak-f[1600] permutations.
- **New `Spendable` outputs per block:** `≤ 4,095` is the loose, `tx_count`-independent theorem bound (`⌊(2,097,152 − 157) / 512⌋`). **`4,049`** is the exact attainable maximum under `VecBounded<1024, TxOut>`.
- **Boundary vectors `[computed]`:**

  | Vector | Contents | Wire bytes | Weight | Result |
  | --- | --- | --- | --- | --- |
  | `W-1` | 1-output empty-tag coinbase + 247 one-in/one-out `SingleSig` spends (`tx_count = 248`) | `1,972,987` | `2,089,795` | valid |
  | `W-2` | same with 248 spends (`tx_count = 249`) | `1,980,974` | `2,098,253` | **invalid** |
  | `W-3` | coinbase with 1,024 outputs + 3 one-input spends with 1,024 / 1,024 / 977 outputs (4,049 total) | `190,012` | `2,097,091` (61 spare) | valid; 4,050 outputs needs `≥ 2,097,603` |

---

## 5. Emission (`EmissionSpec.lean`, RFC-004, `#126`)

- **Constants:** `MAX_SUPPLY_CAP = C = 2_100_000_000_000_000` atoms (`21,000,000 × 10⁸`); `FRONTIER_PERIOD_BLOCKS = K = 2_629_800` (`10 × 262,980` nominal Julian years at `T = 120 s` — half the supply in decade 1, half of what remains in 20 years, then 40, then 80).
- **Consensus formula (exact integer arithmetic, `O(1)` closed form for both supply and subsidy; zero loops, lookup tables, or terminal clamps):**
  - `scheduledSupplyAfter(h) = ⌊(C · h) / (h + K)⌋` (giving `scheduledSupplyAfter(0) = 0` directly).
  - `subsidyAtHeight(0) = 0`; for `h ≥ 1`, `subsidyAtHeight(h) = scheduledSupplyAfter(h) − scheduledSupplyAfter(h − 1)`.
  - **Rust implementation (`crates/core-types/src/emission.rs`), not a consensus rule:** widen `C`, `h`, and `K` to `u128` **before** multiplying or adding: `((C as u128 * h as u128) / (h as u128 + K as u128)) as u64`. For all `h : u64`, `C · h < 2¹¹⁵ < 2¹²⁸` and `h + K ≤ 2⁶⁴ + K < 2⁶⁵` (`h + K` overflows `u64` near `u64::MAX`, so casting before addition is mandatory).
- **Consequences of the formula, stated in `EmissionSpec.lean` (G1-locked), and how they are checked (`#80`, `#84`):**
  - **Genesis & strict cap:** `scheduledSupplyAfter 0 = 0`, `subsidyAtHeight 0 = 0`, and `scheduledSupplyAfter h < MAX_SUPPLY_CAP` for all `h : Nat` (within `u64`, `scheduledSupplyAfter u64::MAX = 2_099_999_999_999_700`, leaving `300` atoms permanently unmined below `C`).
  - **Cumulative monotonicity & telescoping:** `h₁ ≤ h₂ → scheduledSupplyAfter h₁ ≤ scheduledSupplyAfter h₂` (discharges `u64` non-underflow on `S(h) − S(h − 1)` in Rust/Aeneas) and `∑_{i=1}^h subsidyAtHeight i = scheduledSupplyAfter h`.
  - **1-atom almost-monotonicity (do NOT assert strict `Antitone subsidy`):** `1 ≤ h₁ → h₁ ≤ h₂ → subsidyAtHeight h₂ ≤ subsidyAtHeight h₁ + 1`. Integer flooring produces `+1`-atom (`10⁻⁸ PQR`) bumps starting at `h = 19_736_007` (Year `75.05`, `11_040_097 → 11_040_098`); downstream explorers and tests must treat `+1`-atom increases as valid.
  - **Exact dyadic milestones (`n = 1..=14`, since `C = 21 · 2¹⁴ · 5¹⁴`):** `scheduledSupplyAfter (K * (2^n − 1)) = C − C / 2^n` (`n = 15` differs by `0.5` atom due to flooring).
  - **Tail and finite plateaus (no explicit terminal clamp):** the unrounded curve `C · h / (h + K)` approaches `C` and never reaches it. Integer flooring and bounded height still end positive subsidies at finite heights. Rewrite the floor exactly as `scheduledSupplyAfter(h) = C − ⌈C · K / (h + K)⌉`:
    - **First `0`-atom block after genesis:** `h = 74_311_696_405` (Year `282,575.47`). From there, per-block subsidies alternate irregularly between `0` and `1` atom.
    - **Final positive subsidy within `u64`:** `H = ⌈C · K / 300⌉ − K = (C / 300 − 1) · K = 18_408_599_999_997_370_200` (about `7 × 10¹³` nominal years), where `scheduledSupplyAfter(H) = C − 300`. Because `scheduledSupplyAfter` is monotone and `scheduledSupplyAfter(H) = scheduledSupplyAfter(u64::MAX)`, `subsidyAtHeight(h) = 0` for every `H < h ≤ u64::MAX`.
    - **Unbounded `Nat` plateau:** past `u64`, 299 further `1`-atom subsidies occur. The last is at `h = (C − 1) · K = C · K − K`, after which `scheduledSupplyAfter h = C − 1` and `subsidyAtHeight h = 0` for every larger `h`. `C` itself is never reached.
    - These plateaus follow from the formula, so consensus needs no clamp. Do not state that some later block always pays a positive subsidy: that is false over `u64` and over `Nat`.
  - **Vector encoding and checks, not a consensus rule:** `vectors/emission_vectors.json`, which holds these anchors and no toy-hash harness (§6.1(e)), MUST encode all `h`, `subsidyAtHeight`, and `scheduledSupplyAfter` emission fields as decimal strings (e.g., `"18446744073709551615"`) so Lean exporters and Rust parsers share one unambiguous schema and IEEE-754 float parsers cannot truncate values exceeding `2⁵³`. A Charon/Aeneas proof (`#80`, `#541`) shows that the Lean translation of `emission.rs` equals `EmissionSpec.lean` for every `u64` height. AWS Kani (`#84`) checks bounded ranges of heights without that translator.
- **Mandatory `vectors/emission_vectors.json` anchors `[computed]`:**

  | `h` | `subsidyAtHeight(h)` (atoms) | `scheduledSupplyAfter(h)` (atoms) | Milestone / Boundary |
  | --- | --- | --- | --- |
  | `0` | `0` | `0` | Genesis (`0%` premine) |
  | `1` | `798_539_509` | `798_539_509` | First subsidy block (`~7.9854 PQR`) |
  | `2` | `798_538_902` | `1_597_078_411` | Second subsidy block |
  | `1_314_900` | `354_906_674` | `700_000_000_000_000` | Year 5 (`1/3` of cap) |
  | `2_629_800` | `199_634_992` | `1_050_000_000_000_000` | Year 10, `n = 1` (`50%`) |
  | `2_629_801` | `199_634_915` | `1_050_000_199_634_915` | First block after Year 10 |
  | `7_889_400` | `49_908_744` | `1_575_000_000_000_000` | Year 30, `n = 2` (`75%`) |
  | `18_408_600` | `12_477_186` | `1_837_500_000_000_000` | Year 70, `n = 3` (`87.5%`) |
  | `19_736_006` | `11_040_097` | `1_853_079_321_174_474` | Block before first `+1`-atom wobble |
  | `19_736_007` | `11_040_098` | `1_853_079_332_214_572` | First `+1`-atom rounding bump (Year `75.05`) |
  | `39_447_000` | `3_119_297` | `1_968_750_000_000_000` | Year 150, `n = 4` (`93.75%`) |
  | `81_523_800` | `779_825` | `2_034_375_000_000_000` | Year 310, `n = 5` (`96.875%`) |
  | `165_677_400` | `194_957` | `2_067_187_500_000_000` | Year 630, `n = 6` (`98.4375%`) |
  | `43_084_013_400` | `3` | `2_099_871_826_171_875` | `n = 14`, last exact dyadic milestone |
  | `74_311_696_404` | `1` | `2_099_925_686_199_659` | Last block before first `0`-atom block |
  | `74_311_696_405` | `0` | `2_099_925_686_199_659` | First `0`-atom block after genesis (Year `282,575.47`; `0/1` intermittency) |
  | `74_311_696_406` | `1` | `2_099_925_686_199_660` | `1`-atom block immediately after first `0`-atom block |
  | `18_408_599_999_997_370_199` | `0` | `2_099_999_999_999_699` | Block before the final positive `u64` subsidy (`H − 1`) |
  | `18_408_599_999_997_370_200` | `1` | `2_099_999_999_999_700` | Final positive subsidy within `u64` (`H`) |
  | `18_408_599_999_997_370_201` | `0` | `2_099_999_999_999_700` | First block of the `u64` zero plateau (`H + 1`) |
  | `18_446_744_073_709_551_615` | `0` | `2_099_999_999_999_700` | `u64::MAX` (inside the zero plateau, `300` atoms below cap; no `u128` overflow) |

---

## 6. Launch Procedure (RFC-004 Q2, `#95`)

### 6.1 Deterministic genesis from a public beacon

Genesis randomness mixes two independent future sources. The genesis is unpredictable as long as **either** source is: a future Bitcoin block hash (hash-only PoW, at best Grover-bound to predict) and a drand round (threshold BLS, which a colluding drand quorum or a Shor-capable A4 attacker could compute in advance).

1. **At `T_freeze` (≥ 7 days before `GENESIS_TIMESTAMP`)**, publish a release manifest freezing:
   - source code, `GENESIS_TIMESTAMP` and `GENESIS_NBITS` (§6.2);
   - the Bitcoin threshold `BTC_THRESHOLD = GENESIS_TIMESTAMP − 21,600` (6 h before launch) and confirmation depth `K_BTC = 6`;
   - the drand round `R_launch`;
   - the `miner_tag` template below;
   - the specification manifest that [`CONSTITUTION.md`](../../CONSTITUTION.md) §1.7 makes the definition of Mainnet consensus rules, committed as `SPEC-MANIFEST.sha256` in the tree of the launch commit. The **launch commit** is the commit this release manifest names. It can be later than the candidate freeze, the commit that the red-team window examines ([`ARCHITECTURE.md`](../../ARCHITECTURE.md) §8). The node release that pins `expected_genesis_id` (step 6) is made later still, and must carry the same `SPEC-MANIFEST.sha256`, byte for byte, with every listed file unchanged. Mainnet rules do not exist until genesis, so a change to a listed file between `T_freeze` and `GENESIS_TIMESTAMP` is not a §1.7 rule change: it aborts this launch window, and another starts only with a new `T_freeze` release manifest under this step 1, at least 7 days before its own `GENESIS_TIMESTAMP`. This 7-day notice also applies when step 5 aborts the same window: the longer notice wins. After genesis, §1.7 applies. Given the registry in (d), membership follows from the classes below without further judgment. What the registry lists is decided by the reviewed §8(a) admissions:
     (a) `CONSTITUTION.md`, which this file says wins on any conflict;
     (b) this file, `rfcs/specs/wave2-tier1-consensus.md`, and no other file under `rfcs/specs/` (adding one needs a new version of this file that names it here);
     (c) no file. Until `v5.8` this class held RFC-001 to RFC-003; the letter stays so that references to (d) and (e) stay right. No RFC is listed: RFCs explain the design, and this file states their rules (listing one needs a new version of this file);
     (d) `lean/consensus-registry.yaml` and the `*Spec.lean` files in its `consensus_spec_files` list. That file is the single registry of admitted [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §8(a) consensus components, and each §8(a) admission edits it (condition 4). Legacy and research specs, such as `JointSpendSpec.lean` and `mersenne31`, stay out, and so does a locked consensus spec such as `EmissionSpec.lean` until its admission. The generator fails if that list is missing or empty, or names a file that is not in some package's `locked_spec_files` in `lean/formalization.yaml` or that no G1 lock pattern in `.github/workflows/ci-gates.yml` matches. Then come the transitive closure of in-repository Lean modules each imports, and, for every Lake package containing a listed file or module, its `lean-toolchain`, its one Lake configuration file (`lakefile.lean` or `lakefile.toml`) and its `lake-manifest.json` where present. The closure comes from the pinned toolchain's own import resolution (for example `lean --deps`, applied recursively), not from scanning source text, and the generator fails on any import it cannot resolve to a tracked file in the launch-commit Git tree or to a file shipped in the pinned Lean release named by `lean-toolchain`. Imports into in-repository Lake packages (such as `lean/CoreLemmas`, required by path) are allowed and their files are listed. An import that resolves outside the Git tree, into an external Lake package (for example Batteries under `.lake/packages/`), is a hard failure. Proof modules (`*Proofs.lean`), `Axioms*.lean` reports and other files that the listed statements do not import are not listed: they are evidence that G2 checks at the launch commit, not rules, so the manifest freezes what the statements say, and a later change to a proof is not a §1.7 rule change (it still has to pass G2);
     (e) the differential-vector files in the registry's `consensus_vector_files` list: only files of concrete Mainnet consensus values and bytes, which a §8(a) admission adds where one exists. Off-consensus files (such as `vectors/mersenne31_vectors.json`) and toy-hash harnesses that instantiate an abstract primitive with a test function (such as `test_domain_hash32` in `vectors/domain_merkle_vectors.json`, or `test_mix_hash` in the `merkle_vectors` array of `vectors/verified_vectors.json`) are never listed, and a listed file must hold only consensus vectors. The generator cannot tell a consensus vector from a harness, so this rule is a §8(a) admission requirement that review checks when the registry is edited (a G1 change), not one of the generator conditions below. So the §5 emission anchors live in `vectors/emission_vectors.json`, apart from the `merkle_vectors` in `vectors/verified_vectors.json`, and the `EmissionSpec.lean` admission registers that file. The generator fails if `consensus_spec_files` lists `EmissionSpec.lean` but no file in `consensus_vector_files` holds the §5 emission anchors. Otherwise `consensus_vector_files` may stay empty while no admitted spec has concrete consensus vectors.
     `ARCHITECTURE.md`, explainers under `docs/` and all RFCs are excluded. `lean/formalization.yaml` and `.github/workflows/ci-gates.yml` are generator inputs for the checks below, not manifest members, so changing them is not a §1.7 rule change. The generator fails if such a package has no Lake configuration file or more than one, or has no `lean-toolchain`, or if any class above other than (c) and (e) resolves to no file. The generator rejects any listed entry that is not a regular file in the Git tree (mode `100644` or `100755`; symlinks and submodules fail), any path containing a byte below `0x20` or `0x7f`, and duplicate paths. Each line is the lowercase hex `SHA-256` of the file's Git blob at the launch commit (`git cat-file blob <commit>:<path> | sha256sum`), two spaces, then the path. Lines are sorted bytewise (`LC_ALL=C`) by path, not by hash, and end in LF. These are the generator's complete fail-closed conditions; [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §5 gate 6 refers to them and does not restate them. Generation and verification read Git objects, never a working tree, so line-ending conversion cannot change the result. The release manifest records the specification manifest's own `SHA-256`. The people who check the generated manifest also check two things that the generator does not. First, the registry must list the spec of every rule in this file: `DomainMerkleSpec`, `CodecSpec`, `AsertSpec`, `ChainSpec`, `WeightSpec`, `SpendSpec`, `EmissionSpec` and `ValidBlockSpec`, and any that a later version adds, such as for a new coin type. Second, no listed file may still call its rules open or limited to Testnet v0. The release manifest is not published while either check fails, and the launch does not proceed without the specification manifest.

     **Order of precedence.** If two listed artifacts conflict, the first in this order wins:
     1. `CONSTITUTION.md`;
     2. the definitions and statements in the listed Lean files;
     3. the listed vector files;
     4. this file.

     An artifact that does not cover a point does not conflict with one that does. The Lean files treat `SHA3-256`, `BLAKE3` and signature verification as abstract functions, so §2.4 stays the only source for those. Comments in Lean files are not rules. A conflict found before genesis is a defect: it is fixed and the manifest regenerated, not settled by this order.

   **Bitcoin block selection:** `H_btc` is the height of the first block on the Bitcoin most-work chain with `mtp_btc ≥ BTC_THRESHOLD`.
   - `mtp_btc(B)` is Bitcoin's own median time past at `B`: the median of the 11 header timestamps of `B` and its 10 predecessors, reported as `mediantime` by `getblockheader`. `B`'s own timestamp is one of the 11, but reaching the threshold with that timestamp alone is not enough.
   - Bitcoin requires every timestamp to exceed the median time past of the parent, so `mtp_btc` never decreases along a chain. `H_btc` is therefore unique, and the headers of `H_btc` and its 11 predecessors show it: `mtp_btc ≥ BTC_THRESHOLD` at `H_btc`, and `< BTC_THRESHOLD` at its parent.
   - **Expected timing `[estimate]`:** six blocks stamped at or after the threshold are needed, so `H_btc` is mined about 1 h after it, 5 h before launch, and has 6 confirmations about 50 min later.
   - **Abort odds `[estimate]`:** with honest miners, `H_btc` misses the step 5 deadline only if Bitcoin mines fewer than 11 blocks (6 to select it, 5 more to confirm it) in the 7 h from the threshold to the deadline: about `4 × 10⁻⁹` at 6 blocks per hour, and `2 × 10⁻⁶` at 20 % fewer blocks per hour (4.8). The odds do not depend on how long before launch `T_freeze` is. Step 8 covers a miner who wants an abort.
2. **`Coinbase.miner_tag` (exactly `79 B`):** `b"PQR-MAINNET-V1:"` `[0..15]` ‖ `btc_hash_be(H_btc)` `[15..47]` ‖ `drand_randomness_32B` `[47..79]`.
3. **Bitcoin input `[15..47]`:**
   - **Value:** the hash of the block at height `H_btc` on the Bitcoin most-work chain, once that block has `≥ K_BTC` confirmations (the tip is at `≥ H_btc + K_BTC − 1`). Until then a reorg can change which block is selected, and the selection is made again on the new most-work chain.
   - **Byte order:** the 64-hex RPC display hash (`getblockhash`) decoded big-endian, so the leading `00` bytes sit at `miner_tag[15..]`, not internal header byte order.
   - **Verification:** off-node launch tooling checks it against several independent Bitcoin nodes.
   - **Residual assumption, stated explicitly:** no Bitcoin reorg deeper than `K_BTC − 1` at `H_btc` during the launch window. Operators publish and cross-check the resulting `expected_genesis_id` before it is pinned in a node release.
4. **drand input `[47..79]`:** League of Entropy `quicknet` (`chain_hash = 52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971`, genesis `1692803367`, period `3 s`, scheme `bls-unchained-g1-rfc9380`). Round `R_launch` is fixed at `T_freeze` so that `GENESIS_TIMESTAMP = 1692803367 + 3 × (R_launch − 1)`.
   - Off-node launch tooling verifies the `48 B` G1 signature over `SHA-256(R_launch.to_be_bytes())` against the pinned `96 B` G2 group key (also in the manifest), and sets `drand_randomness_32B = SHA-256(signature_48B)`, matching drand's `randomness` field decoded big-endian.
   - `crates/node` contains no elliptic-curve or Bitcoin code. It only checks `expected_genesis_id`.
5. **Outage rule:** the launch window aborts, with no discretionary substitution, if within `MAX_BEACON_WAIT_SECS = 3,600` after `GENESIS_TIMESTAMP` either:
   - round `R_launch` is not public; or
   - no block has `mtp_btc ≥ BTC_THRESHOLD` yet, or block `H_btc` has fewer than `K_BTC` confirmations.

   "Within" means before `GENESIS_TIMESTAMP + MAX_BEACON_WAIT_SECS`: at that second itself, the deadline has passed.

   This is the only deadline for the Bitcoin input. A header timestamp never aborts the launch by itself. No "too early" check is needed, because the timestamp of `H_btc` is always `≥ BTC_THRESHOLD`.

   A new manifest (`≥ 48 h` notice, or the 7 days of step 1 if a listed file also changed after `T_freeze`) then pins a new `(GENESIS_TIMESTAMP′, R_launch′)`, and `BTC_THRESHOLD′` follows from it.
6. Because height 0 fixes `nonce = [0u8; 32]` and `outputs = []`, every participant computes the same genesis block and `expected_genesis_id = block_id(genesis)`, which is pinned into `NetworkConfig::MAINNET`. There is no height-0 nonce race.
7. **Head-start bound:** before `GENESIS_TIMESTAMP`, nobody can know the genesis unless they can predict **both** inputs.
   - An attacker who breaks or controls drand learns the genesis only once `H_btc` is public. That is typically 5 h before launch `[estimate]`. Bitcoin nodes reject timestamps more than 2 h ahead of their clock, so it is at most 8 h, unless a miner wins with a secret fork of 6 or more blocks.
   - The miner of `H_btc` sees its hash about one Bitcoin block earlier than everyone else, and still cannot predict the drand round.
8. **What a Bitcoin miner can influence:** only whether and when the launch happens, not who gains from it.
   - Every genesis value is equally hard to mine on, so changing the selected block (by timestamps, or by withholding a block) gives no advantage in PQR mining. It moves the time the hash is known, within the bounds of step 7.
   - A miner can try to force an abort with old timestamps, withheld blocks and secret forks. Old timestamps alone cost nothing but rarely work: a miner with 30 % of Bitcoin's hashrate that publishes every block it finds and only backdates them aborts about 0.015 % of launches `[estimate]` ([review of #521](https://github.com/post-quantum-reserve/core/pull/521#pullrequestreview-6479649290)). It cannot remove honest blocks from the chain, so the median stays behind the threshold only while at least 6 of the last 11 blocks carry timestamps before it. The best strategy also withholds blocks and orphans honest ones, which costs Bitcoin blocks (below). An abort gains the attacker no coins and only delays the launch, by at least the step 5 notice, but it can be tried again at the next launch.
   - **Odds of a forced abort per launch `[estimate]`**, for the best strategy found by an optimal-strategy calculation that treats block propagation as instant. The range covers how often honest miners build on the attacker's block in a tie (never to half the time), and whether the attacker prepared a lead. The calculation is described in the [review of #507](https://github.com/post-quantum-reserve/core/pull/507#pullrequestreview-6476640756), and a second solver with the same model agreed in the [review of #513](https://github.com/post-quantum-reserve/core/pull/513#pullrequestreview-6478075666). The programs are not in the repository yet (#95):

     | Share of Bitcoin hashrate | Abort odds |
     | --- | --- |
     | 10 % | < 0.01 % |
     | 20 % | 0.2–0.7 % |
     | 30 % | 4–12 % |

     Each attempt costs the attacker about 1 to 3 Bitcoin blocks. A miner with most of Bitcoin's hashrate could abort every launch.

### 6.2 `GENESIS_NBITS` calibration (hard side, no consensus slow-start)

**Not a consensus rule.** This is how to choose the value that step 1 of §6.1 freezes.

- **Formula:** `GENESIS_NBITS = compress(clamp(⌊2²⁵⁶ / (H_expected · F_safety · 120)⌋ − 1, 1, 2²⁵²))`. `H_expected` is `#95`'s published open-hardware reference throughput times the estimated launch fleet, and `F_safety ≥ 10`.
- **Why hard-side:** underestimating launch hashrate by `F` costs ≈ `1,440 · log₂(F)` fast blocks — cumulative excess issuance `≈ scheduledSupplyAfter(⌈1,440 · log₂(F)⌉)` under §5 — which cannot be undone: `≈ 38.1 k` coins (`0.18 %`, `S(4,784)`) at `10×`, `≈ 114.0 k` (`0.54 %`, `S(14,351)`) at `1,000×` `[estimate]`. Most of it comes early: 83 % (`10×`) and 94 % (`1,000×`) of the excess blocks arrive within 3 days, and 99 % within ≈ 10.6 and ≈ 7.8 days (constant-hashrate model). Overestimating by `F` costs time and emits zero excess coins.
- **What `#95` must report** `[estimate]` model curves beside `[measured]` hardware throughput. `H · log₂(F) ≈ 6.64 d` at `10×` is the *schedule lag* needed to relax the target, not the wall time to 120 s blocks:
  1. Expected wait for the first block: `120 s × F_over` (20.0 min at `10×` hard-side).
  2. Wall time and height until expected spacing is `≤ 132 s` (+10 %): ≈ 12.98 d / height 4,762 at `10×` hard-side (constant-hashrate model, anchor `2²⁰⁰`).
  3. Issuance versus the nominal 120 s schedule at fixed horizons, e.g. at `t = 14 d`: −4,642 blocks, 0 excess coins at `10×` hard-side, versus +4,769 blocks (`≈ +37.7 k` coins) at `10×` too-easy.

---

## 7. Deferred to the Pre-Mainnet Gate

**Not a consensus rule.** Except where a bullet explicitly states a Testnet v0 §8(a) admission prerequisite, these do not block Testnet v0. Each Mainnet-deferred item needs its own §8(a) admission before Mainnet freeze, or is permanently omitted.

- **Mainnet emission ratification (`#126`):** `K` = 10 nominal years is [decided](https://github.com/post-quantum-reserve/core/issues/126#issuecomment-7997489545) for Mainnet as well as Testnet v0. The §5 invariants are G1-locked in `EmissionSpec.lean` and G2-proved, CI checks the 21 anchors, and the Lean translation of `emission.rs` is proved equal to that spec for every `u64` height (`#541`). `emission.rs` stays a prototype until its `ARCHITECTURE.md` §8(a) registry entry, which comes **before Testnet v0 consensus admission**. **Deferred to Mainnet freeze:** the final economic sign-off, with a review by someone who did not write the schedule (explicitly accepting Years 10–30 dilution vs. Years 50–150 PoW runway under the strict `21 M` hard cap with zero tail emission).
- **Templates:** two flat types are [decided](https://github.com/post-quantum-reserve/core/issues/105#issuecomment-7997488971) (`#105`) and specified in a [draft RFC](../proposals/003-coin-types.md): `0x01` shared custody with an optional wait on each branch (earlier `ThresholdMultisig`), and `0x03` swap (earlier `HashTimeLock`), for which the RFC proposes SHA-256 of a secret of exactly 32 bytes as the hash lock. The RFC is not a rule: on admission, a new version of this file states the rules of the type. The wait makes a separate `0x02 DelayedVault` unnecessary. Each is admitted only with independent G1/G2 proofs and vectors.
- **`witness_form`:** any value other than `0x00` in the last sighash byte (§4.4). Its [proposed use](https://github.com/post-quantum-reserve/core/issues/63#issuecomment-7970860721), one signature for several coins of the same key (`#63`), is decided after Testnet v0 has run.
- **`#65` / `#85`** commodity-CPU verification benchmark, before `extra_sig_weight` is frozen for Mainnet.

**Omitted, decided by the maintainer:** the header history root `chain_mmr_root` ([2026-12-24](https://github.com/post-quantum-reserve/core/issues/72#issuecomment-8017617136), `#72`), and the 256-bit signature sets `SLH-DSA-SHAKE-256s` and `SLH-DSA-SHA2-256s` ([2026-12-23](https://github.com/post-quantum-reserve/core/issues/72#issuecomment-7994314719), `#72`).

---

## 8. Test Vectors `[computed]`

All use `timestamp = 0`, `n_bits = 0x2010_0000`, `version = 1`, `nonce = prev_hash = [0u8; 32]`, a single 0-output height-0 coinbase and witness `[0x00]`.

| Fixture | `miner_tag` | `block_id` |
| --- | --- | --- |
| `G-0` | `b""` | `1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3` |
| `G-1` | `b"alt"` | `e897aaa604754099809389f76229a130cdbd810e49a79e90b172481b39abf3b0` |
| `G-2` | `b"PQR-MAINNET-V1:" ‖ [0x00..=0x1f] ‖ [0xa0..=0xbf]` (79 B) | `93db1391ff63342dc7c33da01df3e90c1eef2e74300713542fa6b9cd075f0200` |

- Under a fixed `NetworkConfig` pinning `G-0`, `G-1` MUST be rejected.
- `G-0` coinbase (`11` zero bytes): `txid = 04c201f85150b3b9c157fb4cc47738bee9c8703cbe1446bb4640344ab0c84d9c`, `witness_hash = fc7db002e53e3950727d62e261d9b6ad0eb6c39071b82f43c94b699f29b91b81`, `wtxid = 4528fd00b40545848e92ca7a9e9ae482239cce618b6d5f878f2865643c7ce0db`.
- `G-2`: `txid = 886d01e6051c83db1d26a95d126a72d7b315b862aaefb725991aa5bcf83a91c4`, `wtxid = e1a09d5adc9f3b8623b137550a583e19edc6b28a0fc949abd4549d12e74c0dd6`, `tx_merkle_root = 0eafd6a945c3ca107586df861ffd3423d6963e27a39af26cd70f00c3409e7449`, `witness_commitment_root = 1ecbd7b226f61316060f9cf2748f441ee76fc325970fba3c763743e366b9bf64`.
- **Byte-order sensitivity:** with drand bytes `[0x00; 32]`, Bitcoin field (`btc_hash_be`) `[0x00..=0x1f]` gives a `block_id` starting `7c3c2c6b`; the reversed field gives `45689bad`.
- `0x1f` / `0xbf` above are inclusive upper bounds.

---

*Assisted-by: Antigravity (Gemini) for the #92 `v4` / `v5` source text; Claude Code (Anthropic) for consolidation into this file; Antigravity (Gemini) for v5.3 Direct u128 Expanding Frontier update; Claude Code (Claude Opus 5.5) for the v5.4 §3.3.1 ASERT definition; Claude Code (Claude Opus 5.6) for the v5.5 `witness_form` byte; Claude Code (Claude Opus 5.5) for the v5.7 `pow_hash`; Claude Code (Claude Opus 5.6) for the v5.8 separation of rules from explanation.*
