# ARCHITECTURE.md — Minimalist Store-of-Value Stack (Testnet v0 Tier-1 Baseline)

- **Status:** Testnet v0 Tier-1 consensus wire & monetary baseline ([`wave2-tier1-consensus.md`](./rfcs/specs/wave2-tier1-consensus.md) `v5.8`, [`#92`](https://github.com/post-quantum-reserve/core/issues/92), [`#126`](https://github.com/post-quantum-reserve/core/issues/126)), synchronized with `RFC-001`–`RFC-004`. **Ratification fixes the Testnet v0 target specification; no rule may be wired into live consensus code until it independently satisfies the §8 Consensus Admission Rule (`G1` `*Spec.lean` + `G2` proofs + CI Rust ↔ Lean vectors). Pre-Mainnet gates (§5 and `wave2` §7, including Mainnet emission ratification under `#126`) remain open until Mainnet freeze.**
- **Governance anchor:** [`CONSTITUTION.md`](./CONSTITUTION.md). Where this document and the Constitution disagree, the Constitution wins. This document explains the design. It is not in the §1.7 specification manifest, whose files and order of precedence `wave2` §6.1 lists.
- **Purpose:** Lock the Tier-1 consensus-byte, Proof-of-Work, difficulty/fork-choice, witness-metering, spend-authorization, and Testnet v0 monetary-emission specifications for **`crates/node`** (`#86`, `#87`, `#114`), while explicitly delineating the remaining pre-Mainnet gates (§1.3 ossification) and off-consensus subsystems.

**Reading guide.** Every quantitative or correctness claim carries a tag:
`[measured: <source>]` reproducible benchmark · `[tested: <tests>]` merged tests run in CI in debug and `--release` (evidence, not a proof) · `[proved: <theorem>]` Lean 4, standard axioms · `[estimate]` analysis not yet backed by an executable artifact (Constitution §2.2: estimates are not security claims).

---

## 1. Goals & Non-Goals

**Goals**
1. A store of value whose monetary and consensus rules can be verified by a commodity node and **never need to change** after Mainnet.
2. Post-quantum security resting on the smallest possible assumption set: hash functions only.
3. Security that degrades gracefully under rented hashpower, network partitions, and long-horizon cryptanalytic surprises.

**Non-goals**
- High throughput, smart contracts, privacy pools, or L1 programmability (Constitution §1.3).
- Shipping features "later": after Mainnet there is no later. Anything deferred is deferred forever unless it fits inside a mechanism committed at genesis (§4).

---

## 2. Adversary Model

Adversaries are defined by **capability and cost**, not by geography. Each line names a target the design must meet and how it will be evidenced.

| ID | Adversary capability | Design target | Evidence status |
| --- | --- | --- | --- |
| **A1** | **Rented general-purpose compute** (cloud GPUs/FPGAs, hyperscaler off-peak capacity) applied for hours, with no sunk cost | Zero external single-algorithm ASIC/FPGA overhang via the two-stage `pow_hash` (`BLAKE3` of the header inside `0x07`-tagged `SHA3-256`, §3); cost of a 6-block reorg must exceed spot-rental capacity once dedicated ASICs exist; cold-start window mitigated off-consensus via open reference RTL/FPGA/GPU kernels (#95), conservative-hard `GENESIS_NBITS` calibration (`F_safety ≥ 10×`), and work-cost confirmation RPC (#86) | `[tested: crates/adversary-sim/src/a1_rental.rs]` deterministic model; hardware $/hash inputs remain `[estimate]` pending #95 measurements |
| **A2** | **Network partition** of 40–60 % of hashrate (grid, cable, or regulatory) | Parent-anchored 256-bit integer `ASERT-2d` (`H = 172,800 s`) + monotonic `MTP-11` timestamps recover difficulty without floating point or backward-jump timewarp sawtooths; heaviest flat cumulative work rejoins cleanly | `[tested: crates/adversary-sim/src/a2_partition.rs]` simulation harness; `[proved: lean/consensus-rules/ConsensusRules/AsertProofs.lean]` the 16 locked timestamp, `n_bits` and ASERT statements of `AsertSpec.lean` (e.g. `asert_range`, `asert_half_life`, `asert_time_monotone`, `compress_canonical`; #114); `[tested: crates/core-types/tests/asert_vectors.rs, timestamp_vectors.rs, crates/crypto-diff/tests/asert_oracle.rs]` consensus Rust mirror against the Lean vectors, and ASERT and `n_bits` against `ruint` (#86); not yet admitted (§8(a) condition 4) |
| **A3** | **Constrained-link participants** (LEO satellite, high-latency/low-bandwidth regions) | Full `txid ≠ wtxid` witness segregation enables `wtxid`-keyed compact-block relay under `W_MAX = B_MAX = 2,097,152` so orphan pressure stays bounded (`≈ 1 − e^(−d/T)` first-order `[estimate]`) | `[tested: crates/adversary-sim/src/a3_starlink.rs]` harness; link/mempool-overlap telemetry remains `[estimate]` |
| **A4** | **Cryptanalytic progress** — quantum (Shor, Grover) and AI-assisted classical cryptanalysis, including against implementation edge cases | No elliptic curves or lattices on L1; two-family PoW (`BLAKE3` + `SHA3-256`) whose binding to one header, like `block_id`, rests on `SHA3-256` alone; dual hash-family signatures (`SLH-DSA-SHA2-128s` + `SLH-DSA-SHAKE-128s`) diversify signature exposure (§4.1); Grover's sequential quadratic speedup revisited before Mainnet (#132) | Testnet v0 emission schedule (§4.2) `[proved]` for the Lean model in `lean/monetary-invariants`; `CodecSpec` and `SpendSpec` locked and proved in Lean, not yet admitted (§8) |
| **A5** | **Implementation bugs** in consensus code (overflow, release/debug divergence, non-canonical encodings) | Every consensus invariant checked in release builds; compositional bijective wire encodings (#87) proved round-trip + canonical | Findings harvested in §7; required proofs listed in §8 |

---

## 3. Ratified Testnet v0 Tier-1 Consensus Baseline (`wave2-tier1-consensus.md` `v5.8`)

| Layer | Ratified Testnet v0 Baseline (`#92`, `#126`, `wave2` `v5.8`) | Rationale | Ratifying RFC / Tracking |
| --- | --- | --- | --- |
| **Consensus & Fork Choice** | Linear Nakamoto chain, `T = 120 s`, `W_MAX = B_MAX = 2,097,152` (`2 MiB`); flat cumulative target work `W(T) = ⌊2²⁵⁶ / (T + 1)⌋` over `T = expand(header.n_bits)` in a `≥ 320-bit` (`U384`/`U512`) accumulator (`chain_work(0) = 0`, accumulated for `h ≥ 1`) | Simplest formally tractable topology; `2⁶⁴ · W(1) = 2³¹⁹ < 2³²⁰` cannot overflow; `PoEM` rejected; equal-work tie-breaking stays off-consensus | [`RFC-001`](./rfcs/001-consensus-and-propagation.md), #86, #92, #114 |
| **Genesis (`h = 0`) & `ASERT-2d` (`h ≥ 1`)** | Per-network `expected_genesis_id: Bytes32`; height `0` is unmined (`nonce == [0u8; 32]`, `prev_hash == [0u8; 32]`, `0` coinbase outputs, accepted iff `block_id(header) == network.expected_genesis_id`). For `h ≥ 1`: parent-anchored 256-bit integer `ASERT` (`H = 172,800 s`, `height_delta = h - 1`, `time_delta = parent.ts - genesis.ts`, `MIN_TARGET = 1`, `MAX_TARGET = 2²⁵²`), `block.ts ≥ parent.ts`, `block.ts > mtp11`, `block.ts ≤ 2⁴⁰`; local `> local_clock + 900` deferred as `not-yet-valid` (never invalid-cached) | Eliminates height-0 nonce-fork races, pre-launch head starts, and backward-timestamp ASERT sawtooth timewarps; makes `mtp11` an `O(1)` index lookup `ts[h - k + ⌊k/2⌋]` (`k = min(h, 11)`) | [`RFC-001`](./rfcs/001-consensus-and-propagation.md), [`RFC-004`](./rfcs/004-contributor-incentives-and-launch.md), #41, #86, #92, #114 |
| **Proof of Work & Block ID** | `pow_hash(header) = SHA3-256(0x07 ‖ BLAKE3(header_144B) ‖ nonce ‖ SHA3-256(0x08 ‖ header[32..144])) ≤ expand(header.n_bits)` (`97 B` outer input; the `0x08` context covers every field but the nonce and is computed once per template; `h ≥ 1`, unsigned big-endian `U256`); `block_id(header) = SHA3-256(0x06 ‖ header_144B)` | Zero external ASIC overhang; two-family PoW hedge (`3` `BLAKE3` blocks + `1` `Keccak-f[1600]` permutation per nonce); `BLAKE3` carries zero collision-resistance weight in `block_id` or in binding one proof of work to one header (`PowBindsStmt`); rolling the timestamp saves no work while a Keccak-f[1600] permutation costs more than two `BLAKE3` compressions (3 to 8.5 today, `[estimate]`) | [`RFC-002`](./rfcs/002-proof-of-work.md), #92, #95, #132 |
| **Header (`144 B`) & Root Commitments** | `nonce[0..32]` · `prev_hash[32..64]` · `tx_merkle_root[64..96]` · `witness_commitment_root[96..128]` · `timestamp_u64le[128..136]` · `n_bits_u32le[136..140]` · `version_u32le[140..144]` (`version == 1`); `0x03`/`0x04` wrap `tx_count_u64le ‖ domain_merkle_root(ids)` (`0x00` leaf / `0x01` node / `0x02` padding) | Nonce-first defeats midstate shortcuts (#43); `canonicalNBits` enforces `0x0101_0000..=0x2010_0000` (`expand(n_bits) ≤ 2²⁵²` checked at wire decode including height `0`, `wave2` §3.3); committed `tx_count` binds Merkle depth (#46/#53). *(No header history root (#72) and no consensus UTXO root, §6)* | [`RFC-001`](./rfcs/001-consensus-and-propagation.md), [`RFC-002`](./rfcs/002-proof-of-work.md), #43, #53, #56, #87 |
| **Witness Segregation & Weight** | `txid = SHA3-256(0x10 ‖ encode(BaseTx))`, `witness_hash = SHA3-256(0x11 ‖ encode(TxWitness))`, `wtxid = SHA3-256(0x12 ‖ txid ‖ witness_hash)` (uniform for `Coinbase` with `TxWitness = []` → `[0x00]`); 1-D `block_weight ≤ 2,097,152` including `Coinbase`, `+471` weight per `41 B` `Spendable` UTXO (`= 512`/UTXO), `extra_sig_weight(0x01, 0x02) = (0, 0)` | Fixes Block-0 txid non-malleability, compact-block relay, and ~98 % historical witness pruning `[estimate]`; caps new UTXOs at `≤ 4,095` loose / `4,049` exact attainable max and `SingleSig` inputs at `≤ 264`/block | [`RFC-001`](./rfcs/001-consensus-and-propagation.md), [`RFC-003`](./rfcs/003-pq-cryptography-and-privacy.md), #65, #87, #92, #114 |
| **Signatures, Templates & `O(1)` Sighash** | Pure NIST FIPS 205 (`ctx = b""`) behind `scheme_id` (`0x01` `SLH-DSA-SHA2-128s`, `0x02` `SLH-DSA-SHAKE-128s`, both `32 B` pk / `7,856 B` sig); Testnet v0 ships `0x00 SingleSig` only (`locking_digest = SHA3-256(0x30 ‖ 0x00 ‖ scheme_id ‖ pk)`); `228 B` `0x20`-tagged `SighashPreimage` committing to `expected_genesis_id`, `0x21..0x25` count-prefixed sub-digests (`wave2` §4.4.1 / Vector `S-1`), `total_input_atoms`, `fee_atoms`, `input_index`, `scheme_id`, `spend_branch_tag`, and `witness_form` (`0x00` only) | Stateless hash-only PQ security; spend validation checks **both** `locking_digest` key match **and** `SLH-DSA.Verify` under the same `(scheme_id, pk)`; `O(1)` sighash prevents `O(N²)` hashing DoS and hardware-wallet fee-lying | [`RFC-003`](./rfcs/003-pq-cryptography-and-privacy.md), #50, #65, #85, #87, #92, #114 |
| **Implementation Firewall** | Two-zone workspace (#86): zero-dependency `#![forbid(unsafe_code)]` `crates/core-types` + permissively licensed pure-Rust primitives (`crates/crypto-diff`, `crates/node`) passing §8(b) ACVP/designer KATs and two-implementation differential tests | Preserves mechanical Lean 4 / Charon+Aeneas verification (#80/#113), eliminates C++ FFI (`redb` disposable index over flat `BlockArchive`), and isolates uncommitted-body P2P rejections from tainting valid `block_id`s | [`RFC-003`](./rfcs/003-pq-cryptography-and-privacy.md), #79, #85, #86, #90 |

> [!NOTE]
> **Why `BLAKE3` inside `0x07`-tagged `SHA3-256` instead of `SHA-256d` or `SHA3-256d`?** Sharing `SHA-256d` (or Bitcoin `AuxPoW`) exposes a challenger chain to zero-stranded-CAPEX incumbent pool attacks (`crates/adversary-sim/src/a1_rental.rs`). Double-hashing `SHA3-256` adds a permutation without buying length-extension defense (sponges are already immune). Piping `144 B` through `BLAKE3` (`3` `64 B` blocks, nonce in block `0`) into `0x07`-tagged `SHA3-256`, together with the nonce and a once-per-template `0x08` digest of the rest of the header (`97 B < 136 B` rate → `1` `Keccak-f[1600]` permutation per nonce), hedges across two orthogonal hash designs (ARX tree/Merkle-Damgård compression + sponge permutation) while keeping `block_id = SHA3-256(0x06 ‖ header_144B)` and the binding of one proof of work to one header purely `SHA3-256`-bound. Because the `SHA3-256` input fixes the whole header, a `BLAKE3` collision gives no proof of work for two headers, and rolling the timestamp (1 `BLAKE3` compression and 2 permutations per trial) is not cheaper than rolling the nonce (3 compressions and 1 permutation) while a permutation costs more than two compressions, which published GPU and ASIC rates put at 3 to 8.5 `[estimate]` (`wave2` §2.2, `v5.7`).

---

## 4. Decisions That Become Permanent at Mainnet

Under Constitution §1.3 these cannot be revisited after launch. `#92` and [`wave2-tier1-consensus.md`](./rfcs/specs/wave2-tier1-consensus.md) (`v5.8`) fix the Testnet v0 Tier-1 baseline below so `G1` `*Spec.lean` proofs, differential vectors, and open hardware work (#95) exercise the target architecture; remaining pre-Mainnet gates (§5 and `wave2` §7) must close explicitly before Mainnet freeze.

### 4.1 Cryptographic agility & explicit witness-key binding
An ossified chain cannot migrate keys after a cryptanalytic surprise. Every spendable output commits to `locking_digest = SHA3-256(0x30 ‖ template_tag ‖ params)` (`template_tag = 0x00` for `SingleSig`, where `params = scheme_id ‖ pubkey_32B`), and genesis enables **two** hash-based FIPS 205 parameter sets from independent hash families:

| `scheme_id` | Scheme | Hash family | Sizes (`InputWitness = 7,890 B`) | Pinned `extra_sig_weight` |
| --- | --- | --- | --- | --- |
| `0x01` | `SLH-DSA-SHA2-128s` | SHA-2 | `32 B` pk / `7,856 B` sig | `0` (gated on #65/#85 `< 500 ms` 264-sig block check) |
| `0x02` | `SLH-DSA-SHAKE-128s` | Keccak | `32 B` pk / `7,856 B` sig | `0` (gated on #65/#85 `< 500 ms` 264-sig block check) |

Contextual spend validation for `SingleSig` enforces **two independent predicates**: (1) `SHA3-256(0x30 ‖ 0x00 ‖ witness.scheme_id ‖ witness.pubkey) == prevout.locking_digest`, and (2) pure FIPS 205 `SLH-DSA.Verify(witness.pubkey, SHA3-256(SighashPreimage_228B), witness.signature, ctx = b"") == true` under `witness.scheme_id`. Splitting savings across different signature families (`0x01` and `0x02`) incurs zero consensus weight penalty and diversifies exposure; each `SingleSig` output still relies on its selected scheme and shared `SHA3-256` protocol commitments (`wave2` §2). Unknown `scheme_id` values are rejected at wire decode forever.

### 4.2 Emission schedule (`RFC-004`, `#77`, `#126`)
> **In one sentence:** 21 million PQR maximum, all issued to miners. Half is issued in the first decade, and each later era is twice as long and issues half of what remains (75% by year 30, 93.75% by year 150). Plain-language explainer: [`docs/monetary-policy.md`](./docs/monetary-policy.md). (Discussed in `#126` and `wave2` `v5.3` under the working name "Direct `u128` Expanding Frontier".)

Under [`CONSTITUTION.md`](./CONSTITUTION.md) §§1.1–1.2 (**strictly 0 % premine — 100 % pure PoW emission** under hard cap `MAX_SUPPLY_CAP = C = 2,100,000,000,000,000` atomic units `= 21,000,000 × 10⁸`), Testnet v0 adopts the following emission schedule (`wave2-tier1-consensus.md` `v5.3` §5, `K = 10` nominal years = `2,629,800` blocks at `T = 120 s` — half the supply in the first decade, half of what remains in 20 years, then 40, then 80) as the working Mainnet candidate:

- **Consensus formula (`O(1)` closed form, zero loops/tables/clamps):** `scheduledSupplyAfter(h) = ⌊(C · h) / (h + K)⌋` (`S(0) = 0`), `subsidyAtHeight(0) = 0`, and `subsidyAtHeight(h) = S(h) − S(h − 1)` for `h ≥ 1` (`subsidyAtHeight(1) = 798,539,509` atoms `≈ 7.9854` coins). Rust widens `C`, `h`, and `K` to `u128` **before** multiplying or adding (`C · h < 2¹¹⁵ < 2¹²⁸`, `h + K < 2⁶⁵`; `h + K` overflows `u64` near `u64::MAX`).
- **Milestones, finite tail plateaus & `+1`-atom wobbles:** Exact dyadic milestones `S(K · (2^n − 1)) = C − C / 2^n` hold for `n = 1..=14` (`50%` at Year `10`, `75%` at Year `30`, `87.5%` at Year `70`, `93.75%` at Year `150`). `S(h) < C` strictly forever (`S(u64::MAX) = C − 300` atoms), with `+1`-atom rounding bumps beginning at `h = 19,736,007` (Year `75.05`, requiring 1-atom almost-monotonicity `1 ≤ h₁ → h₁ ≤ h₂ → subsidyAtHeight(h₂) ≤ subsidyAtHeight(h₁) + 1` rather than strict `Antitone subsidy`) and `0/1`-atom intermittency beginning with the first zero subsidy after genesis at `h = 74,311,696,405` (Year `282,575.47`). Without any explicit clamp, flooring ends positive subsidies within `u64` at `h = 18,408,599,999,997,370,200`: every later `u64` height pays `0` and `scheduledSupplyAfter` stays at `C − 300`. Over unbounded heights `scheduledSupplyAfter` stops at `C − 1` (`wave2` §5). Actually issued supply is at most the scheduled amount.
- **Monetary trade-off (`#126`):** Accepts higher Years `10–30` dilution (`5.56%/yr` at Year `10`, `0.86%/yr` at Year `30`) in exchange for ~`100–150` extra years of subsidy-funded mining (not by itself a security guarantee) (`59,322 → 8,255 PQR/yr` across Years `50–150`) while preserving a strict `21 M` hard cap and zero perpetual tail emission.
- **Implementation, admission & Mainnet gate:** `lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean` locks this schedule and the `RFC-004` strict hard-cap acceptance criteria, `crates/core-types/src/emission.rs` implements it, and CI compares the two on all 21 decimal-string anchors of [`wave2-tier1-consensus.md` §5](./rfcs/specs/wave2-tier1-consensus.md) in `vectors/emission_vectors.json`. `emission.rs` stays a prototype until its §8(a) admission PR registers the spec and that vector file in `lean/consensus-registry.yaml` (`wave2` §6.1(e)), before **Testnet v0** `crates/node` may call it. Deferred to **Mainnet freeze**: the final `#126` economic sign-off. A mechanical Charon/Aeneas proof (`#80`, `#541`) already covers `emission.rs` for every `u64` height; its statement still has to be G1-locked.

### 4.3 Long-term security budget & 1-D UTXO weight metering
With a hard cap and no tail emission, long-run security is paid **entirely by fees** once block subsidies taper (coinbase maturity `COINBASE_MATURITY = 720` blocks `≈ 24 h`). Under unified 1-D `block_weight ≤ 2,097,152` (`+471` UTXO-creation surcharge per `41 B` `TxOut::Spendable` `= 512` weight/UTXO; `0` UTXO surcharge on `10..=90 B` `TxOut::BurnData`; `extra_sig_weight = 0`):

- A `1`-input / `1`-`Spendable`-output `SingleSig` transaction is `7,987` wire bytes and `8,458` weight units (`247`/block alongside a 1-out empty-tag `Coinbase` = `2,089,795` weight; `248` = `2,098,253` rejected); a `1`-input / `2`-`Spendable`-output transaction (payment + change) is `8,028` wire bytes and `8,970` weight units (**`233`/block → `≈ 1.94 tx/s ≈ 61.2 M tx/year`** `[estimate]`).
- New `Spendable` UTXOs per block are bounded by `≤ 4,095` (loose structure-free ceiling) and **`4,049` exact attainable maximum** (`190,012` wire B, `2,097,091` weight across `Coinbase` + `3` 1-input `Spend`s), blocking `1→52,200` toxic-dust UTXO state-bloat DoS without storage rent or confiscation (`amount ≥ 1` atom).
- Illustration only: at `≈ 61.2 M tx/year`, a \$100 M/year fee security budget implies `≈ \$1.63` average fee per transaction; \$1 B/year implies `≈ \$16.30` `[estimate]`. The emission schedule keeps subsidy-funded mining going through ~Year `150` (about `0.04 %`/yr of supply by then; not by itself a security guarantee), giving L2 payment channels (`#105`) and compact hash-based signatures (`#63`) longer to build fee demand without changing the eventual fee-only steady state.

### 4.4 Canonical wire codecs, global domain-tag registry & HBM/template boundaries
1. **Unconditional 1-byte `SHA3-256` domain separation (`CodecSpec.lean`, `#87`):** Every L1 `SHA3-256` preimage is non-empty and starts with a unique tag byte (`x[0] ≠ y[0]`, guaranteeing pairwise set- and prefix-disjointness): `0x00` Merkle leaf · `0x01` Merkle node · `0x02` Merkle padding (`[0x02]`) · `0x03` `tx_merkle_root` · `0x04` `witness_commitment_root` · `0x05` not used · `0x06` `block_id` · `0x07` `pow_hash` outer stage · `0x08` `pow_hash` context (`header[32..144]`) · `0x10` `txid` · `0x11` `witness_hash` · `0x12` `wtxid` · `0x20` `228 B` `SighashPreimage` · `0x21..0x25` `u32le`-count-prefixed sighash sub-digests (`prevouts`, `amounts`, `locking_digests`, `input_ages`, `outputs` including `BurnData`, `wave2` §4.4.1) · `0x30` `locking_digest` · `0x40..0x4F` *reserved* for off-consensus proof transcripts (#103/#104).
2. **Spend templates & height locks:** Testnet v0 admits only `0x00 SingleSig` (`TxIn` `40 B` carries `min_input_age_blocks: u32le`, `BaseTx::Spend` carries `min_spend_height: u64le`, both checked inclusively via `h_spend ≥ min_spend_height` and checked `h_spend ≥ h_create + age`). Two more are [decided](https://github.com/post-quantum-reserve/core/issues/105#issuecomment-7997488971) and specified in a [draft RFC](./rfcs/proposals/003-coin-types.md): `0x01` shared custody (strictly increasing `33 B` `scheme_id ‖ pk` keys, and branches of the form "any `k` of these keys, after this wait") and `0x03` swap (exact `32 B` SHA-256 preimage, or a refund height, or both keys). The wait makes a separate `0x02` vault unnecessary. Each must be admitted or omitted before Mainnet freeze, and admission requires §8(a) proofs and negative vectors (`#105` F1/F5/F15).
3. **100 % off-consensus HBM boundary:** L1 consensus contains zero STARK verifiers, zero GPU/HBM subsidy splits, and zero consensus UTXO state roots; optional HBM acceleration (sync receipts, PIR, batch screening) lives strictly off-consensus.

---

## 5. Remaining Pre-Mainnet Engineering & Measurement Gates

1. **Mainnet emission ratification (`#126`, `#80`):** Beyond the Testnet v0 `EmissionSpec` lock and its §8(a) admission, lock the statement of the merged full-`u64` Charon/Aeneas proof of `emission.rs` (`#80`, `#541`) and finalize `#126` economic sign-off on the emission schedule (`K = 10 y`, zero tail emission).
2. **Day-0 hardware symmetry, `GENESIS_NBITS` calibration & quantum cost check (`A1`/`A4`, [`RFC-002`](./rfcs/002-proof-of-work.md), [`RFC-004`](./rfcs/004-contributor-incentives-and-launch.md), #95, #132):** Measure open GPU/FPGA/ASIC PPA for `pow_hash` (3 `BLAKE3` compressions and 1 `Keccak-f[1600]` permutation per nonce) to replace `[estimate]` rows in `a1_rental.rs`, drive the conservative-hard `GENESIS_NBITS` formula (`F_safety ≥ 10×`), and evaluate quantum vs. classical PoW cost across candidate intervals (`#132`).
3. **Commodity-CPU `264`-signature block verification benchmark & pre-Mainnet `scheme_id` slots (`A3`/`A5`, #65, #85, #63, #72):** Measure worst-case `264 × SLH-DSA-SHA2-128s` (`≤ 1,027,752` `SHA-256` compressions) and `264 × SLH-DSA-SHAKE-128s` (`≤ 1,017,456` `Keccak-f[1600]` permutations) single-block verification time across x86_64/ARM64 hosts (with and without SHA hardware extensions) to confirm `< 500 ms` under `extra_sig_weight = (0, 0)`, and decide the compact stateless hash-signature slot (`#63` `shrincspl.us` / finalized SP 800-230) before Mainnet freeze. The Category-5 slot is [omitted](https://github.com/post-quantum-reserve/core/issues/72#issuecomment-7994314719) (`#72`).
4. **Fee-spike compact relay (#86):** Extend `a3_starlink.rs` with `70–80 %` mempool-overlap fee-spike simulations.
5. **Lean 4 proof & Rust proof coverage (§8, #80, #83, #87, #114, #528):** Complete all §8(a) `*Spec.lean` packages (`DomainMerkleSpec`, `CodecSpec`, `AsertSpec`, `ChainSpec`, `WeightSpec`, `SpendSpec`, the re-locked emission `EmissionSpec`, and `ValidBlockSpec`, which joins them) before wiring rules into `crates/node`. Before the candidate freeze, prove that the Rust rule code matches those specs ([§8, Proof of the Rust rule code](#proof-of-the-rust-rule-code-before-mainnet)).
6. **Frozen specification manifest (Constitution §1.7, `wave2` §6.1, #253):** Before `T_freeze`, build a script that generates `SPEC-MANIFEST.sha256` from Git objects by the `wave2` §6.1 procedure. It must compute the Lean import closure from the toolchain's resolved dependency graph, fail closed on every condition `wave2` §6.1 step 1 lists for it, in (d)–(e) and the paragraph after them (the single normative list, not restated here), and as a self-check re-derive that graph independently and compare it with the emitted manifest. Two reviewers independently run it on the launch commit and confirm the output matches byte for byte. Its digest goes in the `T_freeze` release manifest. A Mainnet release without it does not meet §1.7. The generator is [`scripts/spec_manifest.py`](./scripts/spec_manifest.py) (#337); it fails while `consensus_spec_files` is empty, so there is no manifest yet. G2 runs its `check` command on every PR, which passes while the registry is empty. Once a spec is listed, it must be possible to generate the manifest, and once `SPEC-MANIFEST.sha256` is committed, it must match byte for byte.

---

## 6. Rejected Alternatives

| Alternative | Reason for rejection |
| --- | --- |
| **Bitcoin merge-mining (`AuxPoW`) or shared `SHA-256d`** | Incumbent BTC pools incur \$0 stranded hardware CAPEX to censor or 51 %-reorg a challenger chain (e.g. CoiledCoin, 2012), and `AuxPoW` permanently embeds Bitcoin's variable-length coinbase/Merkle parser in L1 consensus and Lean specs. |
| **Hybrid GPU/HBM PoW + bonded (staked) finality, or L1 HBM subsidy splits** | Violates Constitution §§1.1–1.3 and §2.2; introduces validator sets, slashing/weak subjectivity, or unverifiable L1 coprocessor rent. |
| **Pure GPU / memory-hard PoW without finality** | Rented-hashpower 51 % attacks are well documented on small and mid-cap chains (e.g. ETC, BTG, VTC). |
| **"Useful work" PoW (AI training/inference)** | If honest block production is subsidized by useful output, forging a competing chain is subsidized too; also fails bit-exact determinism across accelerators and `O(1)` verification, or requires trusted hardware. |
| **Custom STARK VM or L1 STARK signature-aggregation verifier** | Large soundness surface incompatible with permanent ossification. Neptune Cash: a July 2025 inflation bug led to a chain restart from a UTXO snapshot at block 21,310 ([source](https://neptune.cash/articles/inflation-bug-discovered)); a Triton VM vulnerability reported by OtterSec in January 2026 was addressed by a hard fork at block 55,000, and a later soundness report found no inflation. |
| **Consensus UTXO state roots or `PoEM` logarithmic fork choice** | Mandatory per-block UTXO tree updates bloat `redb` I/O on every block; `PoEM` requires multi-limb consensus `log₂` fixed-point approximations with negligible gain at `T = 120 s` over exact integer `W(T) = ⌊2²⁵⁶ / (T + 1)⌋`. |
| **Lattice signatures (`ML-DSA`, Falcon) on L1** | No practical break is known, and some PQ chains (e.g. Quantus, mainnet Sept 2026, `ML-DSA`) chose them for size. Rejected here only to keep the assumption set to hash functions, given permanent ossification. |
| **Header history root (`+32 B` `chain_mmr_root`)** | [Omitted](https://github.com/post-quantum-reserve/core/issues/72#issuecomment-8017617136) on 2026-12-24 (#72). The sampled proofs it would serve have no published security proof for difficulty that changes every block, and all headers together grow by only about 36 MiB a year. Light clients check every header instead. |
| **A share of the block reward for Bitcoin miners** | Part of the issuance would go to miners because they mine Bitcoin. That favours the incumbents of the first row, and the rules for valid blocks would again have to read Bitcoin's data. |
| **BlockDAG topologies** | More complex ordering rules and proofs for throughput this design does not target. |

---

## 7. Findings Already Incorporated (with credit)

Credit is recorded per [`INCENTIVES.md`](./INCENTIVES.md) (Credit-Only transition policy). Findings against code already on `main` are `T4`-eligible.

| # | Finding | Author / PR | Target | Required change |
| --- | --- | --- | --- | --- |
| 1 | Merkle second-preimage / internal-node forgery | `@lihaoxi`, #46 | `main` (`merkle.rs`) | `0x00` leaf / `0x01` node domain separation, **plus** proof length = depth derived from a committed leaf count (single-leaf trees stay valid), **plus** sentinel padding (`0x02`) instead of last-leaf duplication, which blocks CVE-2012-2459. **Status:** Rust verifier and builder in #53; Lean spec, proofs and vectors in `lean/domain-merkle` (#185; claimed counts of another tree depth in #334). Not yet admitted to consensus (§8(a) condition 4). |
| 2 | Consensus bounds only checked in debug builds | `@lihaoxi`, #46 | `main` (`mersenne31.rs`, 7 `debug_assert!` sites) | Checked bounds in release builds for every consensus invariant. **Status:** fixed in #53, G3 now also runs `--release` tests, and the full-`u64` 3-fold reduction proof (`fastReduce3_eq_mod`) landed in #66. |
| 3 | First-block midstate shortcut; non-canonical `n_bits` | `@moxingddyp`, #43 | Draft #39 | Nonce-first header (§3); enforce `compress(expand(n_bits)) == n_bits`. |
| 4 | `u128` overflow in DAA → monotonicity inversion | `@moxingddyp`, #41 | Draft #38 | Full 256-bit target arithmetic with checked signed drift. |
| 5 | HTLC fee-siphoning, supply-minting, sighash, timelock breaks | `@khanglvm`, #50 | Draft #48 | Single spend template for Testnet v0; richer templates only after formal specification. |

Design inputs (not yet ratified): Draft RFCs #38/#39 (`@Seraphimchyk`), #35 (`@khanglvm`), #48 (`@moxingddyp`).

---

## 8. Evidence Register & Lean Proof Bar

### Current evidence

| Claim | Status |
| --- | --- |
| Testnet v0 emission schedule (§4.2): zero at genesis, supply strictly below 21 M, subsidies that sum to the scheduled supply, one-atom bound on increases, milestones `n = 1..=14`, and the `u64` and unbounded zero plateaus | `[proved]` for the Lean model over `Nat` in `lean/monetary-invariants` (G1 spec-locked in `EmissionSpec.lean`). `[tested]` in Rust: the 21 `wave2` §5 anchors, plus a division-free quotient check at every height through year 1 and at 20,000 pseudorandom `u64` heights. `[proved]` for the Rust as Charon and Aeneas translate it: `emission.rs` equals the model at every `u64` height (#541, `verification/emission-aeneas`; statement not yet G1-locked) |
| Mersenne31 ring laws (closure, commutativity, associativity, distributivity, identities, additive inverse) and `fastReduce x = x % P` for `x < 2^62` | `[proved]` in `lean/mersenne31` (G1 spec-locked in `Mersenne31Spec.lean`) |
| Mersenne31 3-fold `fastReduce3 x = x % P` for all `u64` (`x < 2^64`) and agreement with `fastReduce` on `x < 2^62` | `[proved]` in `lean/mersenne31/Mersenne31/FastReduce64.lean` (#66; standard axioms, not yet moved into G1-locked `Mersenne31Spec.lean`) |
| Mersenne31 multiplicative inverse (`inv`) | `[tested]` in Rust only (`crates/core-types`). `inv` has no Lean theorem yet |
| `SHA3-256`, `SHAKE256`, and `SHA-256` differential and NIST CAVP/ACVP test vectors (`crates/crypto-diff`, #90) | `[tested]` in Rust (`crates/crypto-diff`, #90 / #79) |
| `BLAKE3` (`RFC-002` inner PoW hash) official designer vectors & two-implementation differential suite | `[tested]` in Rust (`crates/crypto-diff`, #327 / #335): the pinned `blake3` crate passes the designers' 35 vectors and matches a second implementation written from the paper. This meets the §8(b) conditions for the primitive; the `0x07`/`0x08` PoW wrapper around it is §8(a) logic, specified in `CodecSpec` (`IdentifiersStmt`, and `PowBindsStmt`: equal `pow_hash` means equal headers or a `SHA3-256` collision) |
| `SLH-DSA-SHA2-128s` / `SLH-DSA-SHAKE-128s` (FIPS 205) NIST ACVP & two-implementation differential suite (`#85`) | `[tested]` in Rust (`crates/crypto-diff`, #135): two pinned implementations checked against NIST ACVP demo vectors and against each other on valid and malformed inputs. This meets the §8(b) conditions for the primitives; `scheme_id` dispatch and message encoding around them are §8(a) logic, specified in `CodecSpec` and `SpendSpec` |
| Timestamps, `n_bits` and ASERT-2d (`AsertSpec`, `#114`) | `[proved]` for the Lean model in `lean/consensus-rules` (G1 spec-locked in `AsertSpec.lean`). `[tested]`: `crates/core-types` replays its vectors (`#86`). Not yet admitted to consensus (§8(a) condition 4) |
| Domain-separated, depth-checked Merkle (`0x00`/`0x01`/`0x02` tags, sentinel padding) | `[tested]` in Rust (#53, all indices for `n ≤ 17`, mutation and odd-tree regressions). `[proved]` for the Lean model in `lean/domain-merkle` (G1 spec-locked in `DomainMerkleSpec.lean`): completeness; soundness, including padding indices and claimed leaf counts of another depth; and binding under the committed count. Soundness and binding extract a hash collision on the opening's path, assuming 32-byte digests. Rust ↔ Lean vectors in CI use a toy hash |
| Checking the proof of work of one header (`pow_hash` and the comparison with the target) takes ≈ 1.0 to 1.3 µs on one core | `[measured: crates/node/examples/pow_check.rs]`: medians of 0.98 to 1.32 µs in eight runs over two cloud sessions (Intel Xeon at 2.10 GHz, `rustc` 1.100.1, release build). Other machines will differ, and nobody has repeated it independently |
| Orbit/LEO orphan rate, DAA partition recovery, rental-attack cost | `[tested: crates/adversary-sim]` deterministic harnesses (#59); hardware and link inputs remain `[estimate]` pending sourced telemetry |
| Throughput `≈ 1.94 tx/s` (`233` `1`-in/`2`-out `SingleSig` spends/block) to `≈ 2.06 tx/s` (`247` `1`-in/`1`-out spends/block) | `[estimate]` — exact wire/weight arithmetic in §4.3 |

CI note: G2 auto-discovers every `lean/<pkg>/` Lake package and **fails closed**. It replays every package through the kernel and Lean's five bundled external checkers (`scripts/lean_check.py`, #83), and then runs the package's `Axioms.lean` on the replayed files (`lake exe axioms` runs the same check locally). Every package must have one unless it is explicitly allowlisted as statement-only (today only `lean/open-challenges`). G3 runs the Rust tests in both debug and `--release` (#53).

### Minimum proofs

Every consensus rule wired into `crates/node`—including `CodecSpec` (`228 B` sighash, `0x00`–`0x4F` prefix-disjointness) and `SpendSpec` (`SingleSig` key-binding + verification)—must satisfy the §8(a) admission rule before Testnet v0 activation; the **Before Mainnet** column lists the additional chain-wide and cross-template safety theorems required before Mainnet freeze.

| Before **Testnet v0** | Before **Mainnet** |
| --- | --- |
| Emission/cap re-locked to the Testnet v0 emission schedule (`K = 10 y`, §4.2: G1-locked `EmissionSpec`, G2 proofs & 21 decimal-string anchors before `crates/node` admission; `#126` economic sign-off deferred to Mainnet freeze) | UTXO state transition conserves value: Σ inputs ≥ Σ outputs (including `BurnData`), coinbase ≤ subsidy + fees |
| Parent-anchored `ASERT-2d` bounds, monotonic `MTP-11` timestamps, and `W(T)` chainwork in 256/320-bit arithmetic | Any admitted pre-Mainnet spend templates (`0x01` and `0x03`, `wave2` §7) |
| Domain-separated, depth-checked Merkle binding (`0x00`–`0x04`) | Chain-level supply soundness across reorgs |
| `CodecSpec`: header, transaction, `n_bits`, 1-D `block_weight` canonicity + canonical `228 B` sighash + global `SHA3-256` prefix-disjointness (`0x00`–`0x4F`) (`#87`, `#65`) | Full fuzzing of all consensus decoders in release mode |
| `SpendSpec`: `0x00 SingleSig` soundness (`locking_digest` key match **and** signature verification under committed `scheme_id` + key) + Rust ↔ Lean differential vectors for each rule above | Same Rust ↔ Lean differential vectors for all Mainnet extensions |
| `ValidBlockSpec`: one rule for a whole valid block and a valid chain, which joins the specs above and adds the genesis fields and the parent link (#528) | The Rust rule code proved to match the locked specs ([below](#proof-of-the-rust-rule-code-before-mainnet)) |

### Consensus admission rule

Consensus code (anything in `crates/node` or its workspace dependencies that decides block or transaction validity or heaviest-work chain selection) admits components through one of two paths.

**(a) Protocol-specific consensus logic** covers all non-primitive consensus rules — including, without limitation, emission, coinbase maturity and fee accounting, Merkle binding, the 256-bit ASERT DAA, `n_bits` target expansion/canonicity and PoW comparison, `MTP-11` timestamp and locktime bounds, block size and resource limits (`W_MAX = B_MAX`), canonical header and transaction encodings, sighash construction and domain tags, spend-template and `scheme_id` dispatch rules (including `prevout.locking_digest` key binding), the UTXO state transition, and cumulative-work fork choice. It may be called only when **all** of the following hold:

1. A `*Spec.lean` statement is merged and spec-locked (G1).
2. Its proofs pass G2 with standard axioms only.
3. Rust ↔ Lean differential vectors for it are checked in CI.
4. The admission PR adds the `*Spec.lean` path to a package's `locked_spec_files` in `lean/formalization.yaml` and to `consensus_spec_files` and, where the spec has concrete Mainnet consensus values, a vector file that holds only such values to `consensus_vector_files` in [`lean/consensus-registry.yaml`](./lean/consensus-registry.yaml), which defines the Constitution §1.7 manifest's Lean and vector classes (`wave2` §6.1). Condition 3 harnesses that instantiate an abstract §8(b) primitive with a non-cryptographic test function (such as `test_domain_hash32` in `vectors/domain_merkle_vectors.json`) stay in CI and are never registered. A file that mixes them with consensus values is split first: the `EmissionSpec.lean` admission must register `vectors/emission_vectors.json`, which holds the §5 emission anchors and nothing else, while the toy-hash `merkle_vectors` harness stays in `vectors/verified_vectors.json` (`wave2` §6.1(e)).

Until then it stays a Rust-only prototype and must say so in its docs. Example: `verify_domain_merkle_proof` meets conditions 1–3 (`lean/domain-merkle`, replayed in Rust by `crates/core-types/tests/domain_merkle_vectors.rs`) but remains a prototype until its admission PR meets condition 4. Decoders must also reject non-canonical encodings (e.g. `mersenne31::from_canonical`, tracked in #57).

**(b) Standardized cryptographic primitives** are `SHA3-256` (FIPS 202), `BLAKE3` (`RFC-002` inner PoW hash over the `144 B` header), and `SLH-DSA-SHA2-128s` / `SLH-DSA-SHAKE-128s` (FIPS 205, pure mode with `ctx = b""`). They are admitted when:

1. The implementation is pinned and permissively licensed (G0).
2. It passes the official known-answer tests in CI: NIST CAVP/ACVP vectors for FIPS algorithms, or the designers' official reference vectors for `BLAKE3`.
3. It is differentially tested in CI (on both valid and malformed inputs) against an independent reference implementation; any waiver for a newly standardized primitive with only one implementation requires an external audit and maintainer `spec-lock-approved` sign-off.

Formal verification of the primitive itself is optional. Lean specs under (a) model these primitives as **abstract functions with explicitly stated assumptions** (e.g. collision resistance, expressed as collision extraction, not as an `axiom`). Everything that *calls* or wraps a primitive (parameter/mode/context selection, the `0x07`/`0x08` PoW stages around `BLAKE3(header)`, `scheme_id` dispatch, message encoding, domain separation, tag bytes) is protocol logic and falls under (a).

### Proof of the Rust rule code (before Mainnet)

On 2026-12-24 the maintainer decided that the code that checks blocks must be proved to match the rules before launch. The details below are the project's reading of that decision.

Vectors and random comparison show that Rust and Lean agree on the inputs tried. The proof must cover every input. It is due by the candidate freeze: the commit from which the §1.7 manifest is generated for the red-team window, before `T_freeze`. Testnet v0 does not wait for it.

**Scope.** The code behind the four methods of `ChainRules` in [`crates/node/src/chain.rs`](./crates/node/src/chain.rs), and every function under (a) that it calls: `link` (reading a block), `chain_work` (header checks and work), `connect` (the block's transactions and coins) and `outworks` (comparing the work of two chains). If that interface changes, its replacement is in scope.

**What must be proved.** For every input that meets the stated conditions, the function returns (no panic, overflow or out-of-bounds access) and its result equals the locked Lean definition. For `connect` the result includes every coin removed or added, with all its fields, not only whether the block is valid. Each caller is proved to meet the conditions of what it calls.

**The whole block.** A block passes `link`, `chain_work` and `connect` exactly when the locked whole-block definition (`#528`) accepts it, and `connect` then gives the coin set of that definition. `outworks` equals the comparison in `ChainSpec`. A helper function needs no Lean definition or statement of its own: it is covered when the proof goes through the translation of its caller.

**How.** A tool translates the unmodified Rust to Lean (today Charon and Aeneas). CI translates again and compares, and a Lean proof under the standard axioms ties the result to the locked definition. The translation adds no axioms. Only §8(b) primitives and the coin and ancestor lookups may be abstract, as function arguments. A Lean model of a standard-library function that the project writes itself is an assumption: it is locked and listed like a statement, and tested against the real function.

**Statements and coverage.** Each statement, with its input conditions, is in a G1-locked `*Spec.lean`. A table lists these statements, the functions each one covers, their assumptions and their CI jobs. The freeze waits while a row is empty or a listed job fails on the frozen commit. The launch commit must pass the same jobs, so a rule function changed after the freeze needs its proof again.

**Other checks.** Vectors, random blocks and fuzzing are still required and do not replace a proof. Neither does Kani: it compares the Rust with conditions restated in Rust and never reads the Lean text. It stays as a second check that does not depend on the translator.

**If a function resists proof,** rewrite the Rust in a simpler form. Never change a locked spec to suit the code. If it still resists, the freeze waits, or the maintainer records an exception here by name.

**Outside the proof:**
- §8(b) primitives, which have known-answer and differential tests;
- storage: that lookups return the right coins, heights, recent headers, genesis header and stored work, and that coin changes are saved, applied and undone correctly;
- the store's own decisions: that it runs all three block checks, refuses the descendants of an invalid block and follows the best valid chain;
- networking and the mempool;
- memory use and running time;
- the Rust compiler, the translator with its model of Rust, and Lean.

**Public claims.** Until every row is proved, say which functions are. After that, claims may say "the code that checks the rules is proved to match them", and must name the version, the assumptions and any exception (Constitution §2.2). They never say "the node is proved".

**Review requirement.** Architecture, governance, CI/verification-gate, and consensus-design PRs need at least two independent review passes before merge (see [`AGENTS.md`](./AGENTS.md) §1.7).
