# RFC Proposal: Permissionless STARK Prover Market for SLH-DSA Signature Aggregation

- **Target Open RFC:** `RFC-003` (Core Design Question 1: per-block hash-based STARK signature aggregation). Cross-references `RFC-002` and its elastic HBM open problem ([PR #100](https://github.com/post-quantum-reserve/core/pull/100)).
- **Author(s):** `@richardmentormatch`
- **Assisted-by:** `Claude Code (Anthropic)`
- **Status:** Draft Proposal (for discussion; changes no consensus code)
- **Recognition Mode:** `Credit-Only (LEDGER.json credit_points; Base USDC paused during Testnet v0 sprint)`

---

## 1. Summary & Core Recommendation

[PR #100](https://github.com/post-quantum-reserve/core/pull/100) asks whether HBM GPUs can take part in the network without putting chain integrity at risk, and offers *reward-only HBM shares* as one answer. This proposal offers a second answer that sits in a different layer of the stack: **give GPUs proving work, not mining work.**

Each `SLH-DSA-SHA2-128s` signature is 7,856 B, which is about 98 % of a 1-input / 2-output transaction ([`ARCHITECTURE.md`](../../ARCHITECTURE.md) §3, §4.3). A STARK can prove "every signature in this set verifies" in one proof of a few hundred KiB that a commodity CPU checks in ~12–15 ms (§5.1). Anyone with a GPU can generate these proofs. A permissionless market of provers sells them to block producers, who earn more fees from the space saved.

The proposal is built around three properties:

1. **Proving carries no fork-choice weight and no issuance.** Provers are paid out of fees, so there is no subsidy split and no dilution of the PoW security budget, unlike the share fraction `s` in PR #100.
2. **Liveness never depends on provers.** Raw signatures stay valid forever. If every prover vanishes or refuses service, blocks fall back to today's format.
3. **The new soundness risk is opt-in.** A dishonest or rented prover cannot forge a proof, but a *bug or cryptanalytic break in the proof system* could. So only outputs that opted in at creation (a new `scheme_id`) may be spent through an aggregate proof. Long-term savings held under raw-only `scheme_id`s are never exposed (§3.6).

**Recommendation:** adopt it in two stages. **Stage 1** (Testnet-compatible, no consensus change) uses proofs only for relay, storage, light clients and fast sync. **Stage 2** (consensus, permanent at Mainnet) admits aggregate proofs as an alternative witness for opted-in outputs, *only if* the AIR and verifier clear the §8 consensus admission bar before Mainnet. Ossification means Stage 2 is decided before Mainnet or never (§6).

> **A correction to the motivating claim.** The idea came with two claims: that the proposal carries *"no consensus risk"*, and that HBM *"shines"* at this work. Both need qualifying. Prover *honesty* is irrelevant, but proof-system *soundness* becomes consensus-critical the moment a proof replaces signatures (§4.1). The only public benchmark (§5.1) also found the workload compute-bound, with a B200 (HBM3e) only 1.3× faster than an RTX 5090 (GDDR7). Proving opens paid work to **all** GPUs, HBM or not. An HBM advantage, if one exists, has to be measured with a dedicated prover (§7).

## 2. Constitutional Compliance Check

- [x] **Zero founder/VC premine:** Not touched. No issuance is redirected.
- [x] **Hard, commodity-verifiable supply cap:** Not touched. Amounts stay transparent, and value conservation is checked outside the proof (§4.1), so a proof-system bug cannot inflate supply.
- [x] **Zero elliptic-curve / Shor-vulnerable assumptions:** STARKs are hash-based. This proposal also requires a SHA3-256 commitment hash, so it adds no algebraic hash such as Poseidon2 (§3.4).
- [x] **Zero trusted setup:** STARKs are transparent.
- [ ] **Safe for permanent L1 ossification:** *Open.* Stage 1 is fine. Stage 2 freezes a proof system forever. §6 sets out the conditions under which that is acceptable, and this box should stay unticked until they are met.
- [x] **Permissive license compatibility (`deny.toml`):** S-two / Stwo (Apache-2.0), Plonky3 (MIT/Apache-2.0) and RISC Zero (Apache-2.0) are all permissive. Any consensus verifier must still pass G0 itself.

## 3. Technical Specification

### 3.1 What is proven (Stage 2 authorization statement)

This section uses the wire layout proposed in [#92](https://github.com/post-quantum-reserve/core/issues/92) Decision 1 (`txid ≠ wtxid`, `O(1)` sighash from [#65](https://github.com/post-quantum-reserve/core/issues/65)). It adds one field to each output (§3.6): a clear `scheme_id` byte, authenticated by `txid`, beside `locking_digest = H(scheme_id ‖ pk)`.

For a block, the node derives the **covered list** `L` itself, without input from the prover. `L` is every input whose witness is the `aggregated` marker (§3.2), in canonical order: transaction index, then input index. The coinbase is excluded. Each entry is

```
e_j = ( scheme_id_j , locking_digest_j , sighash_j )
```

where `scheme_id_j` and `locking_digest_j` come from the **spent UTXO**, and `sighash_j` is computed by the node as for a raw spend. The public input is

```
PI = SHA3-256( 0x30 ‖ genesis_hash ‖ u32(|L|) ‖ e_1 ‖ … ‖ e_|L| )
```

Each `e_j` has a fixed width (1 + 32 + 32 B), so this encoding is injective. The relation proven is: *for every `j`, there exist `pk_j, σ_j` such that `H(scheme_id_j ‖ pk_j) = locking_digest_j` and `SLH-DSA.Verify(pk_j, sighash_j, σ_j) = 1`.*

The public key is private witness too, which saves a further 32 B per input. This is safe because eligibility no longer depends on `pk` (§3.6).

- `PI` deliberately leaves out the header, nonce, `wtxid` root and the proof itself. A proof can therefore be produced before the block is mined (§3.3), and no root that contains the proof bytes feeds back into that proof's own public input.
- Value conservation, coinbase bounds, UTXO existence, locktimes and sighash construction stay **outside** the proof and are checked as today. The proof replaces exactly one check: signature validity for the inputs in `L`.

### 3.2 Witness modes and canonical block encoding (Stage 2)

**Per-input witness** (inside `TxWitness`, so it is committed by `witness_hash` and `wtxid`):

| Tag byte | Mode | Witness bytes | Allowed when the spent output's clear `scheme_id` is |
| --- | --- | --- | --- |
| `0x00` | `raw` | `0x00 ‖ scheme_id ‖ pk ‖ σ` | any defined id. `scheme_id` must equal the output's tag, and `H(scheme_id ‖ pk) = locking_digest` |
| `0x01` | `aggregated` | `0x01` (1 B, nothing else) | `0x11` or `0x12` **only**. This is checked from the UTXO before any proof is verified |

Any other tag, or trailing bytes after the `0x01` marker, is a non-canonical encoding and is rejected.

**Block-level proof and header commitment:**

- `wtxid_root` is the #46/#53 domain-separated Merkle root of the block's `wtxid`s, as in #92. The `wtxid` of an aggregated input commits to its 1-byte marker, not to the proof.
- **Empty-aggregate rule:** if `L` is empty, the block carries **no** `agg_proof` field, and `witness_commitment_root = wtxid_root`. Such a block is byte-identical to the #92 baseline. A block that has an `agg_proof` field but an empty `L` is invalid.
- **Non-empty `L`:** the block carries exactly one `agg_proof`, and
  `witness_commitment_root = SHA3-256( 0x31 ‖ wtxid_root ‖ SHA3-256( 0x32 ‖ agg_proof ) )`.
  The header then binds to the proof, and the proof's `PI` (tag `0x30`) never includes either root. Tags `0x30–0x32` are chosen not to collide with #92's `0x10–0x12` and `0x20`.
- **Validity:** every `raw` input verifies its own signature. If `L` is non-empty, `agg_proof` verifies against the node-derived `PI`. Coverage is exact *by construction*, because `L` comes from the witness markers rather than from the prover. "Missing" means a marker whose input is not in the proven list. "Duplicate" means an input listed twice. Both are impossible unless `PI` mismatches, and a mismatch is rejected.
- **Required common vectors (Rust ↔ Lean):** raw-only block (header identical to baseline); mixed block; `agg_proof` present with empty `L` (reject); `0x01` marker on a `0x01`/`0x02` output (reject even if the verifier is stubbed to accept); proof for `L` with one entry dropped or duplicated (reject); non-canonical witness tags (reject).

### 3.2a Stage 1 statement (off-consensus sync proofs)

Stage 1 has two uses, and only the second needs a new statement:

1. **Relay or compression hint.** Full nodes keep validating raw signatures from the archive. The proof is only an optimisation and needs no binding.
2. **Proof-assisted sync** (a client skips raw signature checks for a historical block). Here a proof that "these `(scheme_id, locking_digest, sighash)` triples have valid signatures" is **not enough**. Under #92, changing only witness bytes changes the `wtxid`s and so the header's `witness_commitment_root`, while those triples stay the same. One receipt would then fit two different headers.

   The Stage 1 statement therefore takes the **raw witness bytes** as private input. Inside the proof it (a) verifies each signature, (b) recomputes each `witness_hash` and `wtxid = SHA3-256(0x12 ‖ txid ‖ witness_hash)` from **those same bytes**, with `txid`s as public input and the coinbase's canonical empty witness included, and (c) recomputes the canonical ordered `wtxid_root`. It outputs that root as a public value. The client compares the output root with the root in the header it selected. Passing a caller-supplied root into the transcript is not enough.

   **Acceptance test:** a receipt that outputs root A must fail against a header with root B and identical base transactions.

   *Cost note:* step (b) hashes ~7.9 KB of witness per input through SHA3-256 inside the proof. That adds roughly 58 Keccak-f permutations per input on top of SLH-DSA verification `[estimate]`, and it must be included in the §7 benchmark.

Raw witness archives must stay retrievable in Stage 1. Proof-assisted sync and raw-archive sync are measured separately.

### 3.3 Proving pipeline (why proving latency need not sit on the mining path)

1. **Mempool pre-proving.** Transactions relay with raw signatures. Provers pick them up and prove small batches (for example 8 to 64 inputs) as they arrive. This is where nearly all the GPU work happens.
2. **Template-time aggregation.** When a producer builds a template, a recursive proof folds the chosen batch proofs into one. Recursion costs roughly the same however many signatures sit below it.
3. **Fallback.** Any input that is not covered by a batch proof by template time is either left for the next block or included `raw`.

remix7531's benchmark (§5.1) suggests the same structure, and Heilman's original proposal raised the concern it answers: a slow per-block proving step favours large miners. Pre-proving turns proving into a *throughput* market rather than a *latency* race.

### 3.4 Proof system: grounded in the repo's Mersenne31 module

Use a **Circle STARK** over Mersenne31 (`p = 2^31 − 1`) with FRI, following Haböck, Levit and Papini ([ePrint 2024/278](https://eprint.iacr.org/2024/278)), as implemented in S-two.

- **Why Circle STARK.** `p − 1 = 2 · (2^30 − 1)` has 2-adicity 1, so classic radix-2 FFT STARKs do not apply over M31. The circle group `x² + y² = 1` over `F_p` has order `p + 1 = 2^31`, which supplies the power-of-two domains instead.
- **What already exists.** [`crates/core-types/src/mersenne31.rs`](../../crates/core-types/src/mersenne31.rs) provides division-free base-field arithmetic and canonical decoding (`from_canonical`, which rejects `a ≥ P`). [`lean/mersenne31`](../../lean/mersenne31) proves the ring laws and `fastReduce` / `fastReduce3` correct, with the spec locked in `Mersenne31Spec.lean`.
- **What is missing**, and would become consensus code in Stage 2:
  - the degree-4 extension `QM31` (via `CM31`), which is needed for ~128-bit soundness, since FRI challenges must come from a field much larger than 2^31;
  - Lean theorems for `inv`, which is `[tested]` only today, and which FRI folding and DEEP quotients use;
  - circle-group laws and the circle FFT/FRI domain maps;
  - canonical decoding of every field and extension element in the proof format.
- **Commitment hash: SHA3-256** for the FRI and trace Merkle trees and for the Fiat–Shamir transcript. This hash is already assumed by the PoW (ARCHITECTURE §3), so STARK soundness adds no new hash family. Algebraic hashes such as Poseidon2 make recursion much cheaper, but they add an assumption that conflicts with Constitution §2.1's preference for "conservative, hash-based or minimal-assumption constructions". That is rejected here, and the cost is slower recursion.
- **The AIR** must arithmetize SHA-256 (for `scheme_id 0x01`) and, if the SHAKE scheme is also opt-in-eligible, Keccak-f[1600] (for `0x02`). Each hash family roughly doubles the AIR and its proof burden. A smaller Stage 2 could admit only one of them (§4.4).

### 3.5 Size and bandwidth: measured inputs, estimated outputs

Inputs, all from the repo: `B_max = 2 MiB = 2,097,152 B`, raw 1-in/2-out tx ≈ 8,000 B (ARCHITECTURE §4.3), signature 7,856 B, and so ≈ 144 B of non-signature bytes per tx. Proof sizes are RISC Zero succinct proofs `[measured: remix7531, §5.1]`.

| Scenario | Tx per block | Bytes per block | vs. today |
| --- | --- | --- | --- |
| **Today** (raw only) | ≈ 262 | ≈ 2.10 MB | 1× |
| **A: same throughput, smaller blocks** | 262 | 262 × 144 B + proof (measured 247 KiB at N = 64, 454 KiB at N = 512) ≈ **0.29–0.50 MB** | **≈ 4–7× fewer bytes**, same 2.2 tx/s `[estimate]` |
| **B: fill `B_max`** | (2,097,152 − 464,896) / 144 ≈ **11,300** | ≈ 2.10 MB | **≈ 43× throughput (≈ 94 tx/s)** `[estimate; proof size at N ≈ 11k is unmeasured, recursion should keep it in the hundreds of KiB]` |

Scenario B counts **bytes only**. #92 Decision 3 proposes separate verification-weight and input-count ceilings (#65), and those may bind well before 11,300 inputs (§7, item 5). Scenario B also depends on a new **weight rule**: `B_max` counts aggregated inputs at their non-signature bytes plus the proof. That rule is a monetary-security decision, because it raises fee capacity (ARCHITECTURE §4.3: a fee-only security budget is "the central economic trade-off"). It is also a decentralization decision (§4.3 below).

**Where the bandwidth saving does and does not land.** Mempool relay still carries raw signatures, because provers need them. So the savings are in **block storage, initial block download, and block relay to nodes that did not see the transactions**. A constrained (A3) node in blocks-only mode gets the full saving. A node relaying the mempool does not.

### 3.6 Opt-in `scheme_id`s, preserving the §4.1 two-family hedge

ARCHITECTURE §4.1 splits savings across two hash families, so that one break does not lose funds. A soundness break in a single frozen proof system would **bypass both families at once** if every output could be spent by aggregate proof. This proposal therefore adds new `scheme_id`s instead of changing existing ones:

| `scheme_id` | Spend path |
| --- | --- |
| `0x01` / `0x02` | `raw` only (unchanged, recommended for long-term savings) |
| `0x11` | `SLH-DSA-SHA2-128s`, `raw` **or** `aggregated` |
| `0x12` (optional) | `SLH-DSA-SHAKE-128s`, `raw` **or** `aggregated` |

**Eligibility must not depend on the proof system.** If the node held only `locking_digest = H(scheme_id ‖ pk)` and `pk` stayed hidden, then "this output is `0x11`" would be shown *inside the very proof whose failure this section guards against*. A broken verifier could then let `0x01` savings be spent through aggregation. So eligibility is checked from data authenticated independently of the STARK. Two options:

- **(a) Clear output tag (recommended).** Each output carries `scheme_id` in clear in `BaseTx`, committed by `txid`. That adds 1 B per output to #92's output encoding. The node checks the UTXO's tag ∈ `{0x11, 0x12}` before it considers an `aggregated` marker. `pk` can stay private, so the 32 B saving in §3.1 holds.
- **(b) Revealed `pk`.** The aggregated witness carries `pk`, and the node recomputes `H(0x11 ‖ pk)` itself. This needs no output-format change, but it costs 32 B per aggregated input, which drops the §3.1 saving.

**Acceptance criterion:** a `0x01`/`0x02` output cannot enter aggregated mode even if the proof verifier returns success for every input (vector in §3.2).

If the proof system breaks, only outputs under `0x11` / `0x12` are at risk, and an owner can still move them with a `raw` spend, racing the attacker. Cold storage under `0x01` / `0x02` is never exposed.

### 3.7 How provers get paid

| Option | Mechanism | Assessment |
| --- | --- | --- |
| **P1. Out-of-band (recommended)** | Producers buy proofs off-chain from any prover. Users pay the ordinary fee for their *aggregated* weight. The fee for space saved is shared between user, producer and prover by competition. | No consensus rule and nothing new to ossify. Risk: private producer–prover deals and vertical integration, analysed in §4.3. |
| **P2. In-protocol prover output** | `PI` commits to a prover payout script, and consensus forces the coinbase to pay it a fixed fraction of fees from aggregated inputs. | Freezes a price-setting fraction forever. A producer with its own GPUs can reprove and capture it anyway, so the fraction only works as a ceiling. More consensus code. Not recommended. |
| **P3. User-paid proving bounty** | The user adds an output that a prover can claim. | The output must be fixed before signing, so the user picks a prover in advance, and claiming it needs new spend logic (Constitution §1.3, ARCHITECTURE §3 single template). Not recommended. |

**Scale of the market** (illustrative, at the measured 3.1 s per signature on an RTX 5090):

- Scenario A: 2.2 sig/s × 3.1 s ≈ **7 GPUs** running continuously.
- Scenario B: 94 sig/s × 3.1 s ≈ **290 GPUs** (≈ 220 B200s).
- At an *illustrative* $1 per GPU-hour, scenario B is about $2.6 M per year of prover revenue at cost, or ≈ $0.0009 per signature. That is far below every per-transaction fee in ARCHITECTURE §4.3.
- A dedicated AIR may cut these GPU counts by an order of magnitude (§5.1).

The honest conclusion is that this is **real, paid, useful work for hundreds of GPUs, not an elastic sink for hyperscaler fleets.** It complements PR #100's distribution goal. It does not replace it. That count may also shrink sharply if CPU-side Boolean provers mature (§4.5).

**A precedent for proving markets.** RISC Zero's Boundless paid provers partly from token issuance (proof-of-verifiable-work rewards). It stopped accepting new proof requests and reward claims on **5 Nov 2026**, pausing indefinitely ([Boundless Foundation](https://boundlessfdn.org/blog/zkc-introducing-tokenized-ai-inference/), [TokenPost](https://www.tokenpost.com/news/technology/48701)). The stated reason was a shift of its token to AI inference. *Our inference, not a reported finding:* the episode shows that a proving market propped up by issuance can be wound down by whoever controls that issuance. That supports P1's choice to pay provers only from fees and space saved, which no party can switch off.

## 4. Adversarial Threat Model & Trade-Offs

### 4.1 Proof-system soundness (the real new risk)

- **Dishonest or rented provers:** harmless. A prover cannot make a false statement verify without breaking soundness. A malformed proof costs a node ~15 ms to reject, and the sending peer can be penalised.
- **Soundness bug or cryptanalytic break:** an attacker could make a proof that accepts forged spends of opted-in outputs. This means **theft, not inflation.** Amounts and conservation are checked outside the proof, so supply stays elementary to audit (RFC-003 Q2), and the blast radius is bounded by §3.6.
- **Precedent.** ARCHITECTURE §6 rejects a *custom STARK VM at genesis*, citing the Neptune Cash inflation bug and the Triton VM vulnerability. This proposal differs in three ways: it uses a fixed-function AIR for one relation rather than a VM, amounts stay transparent, and exposure is opt-in. **It is still the same class of risk**, and the §8 admission bar applies in full.
- **FRI parameters must not rest on disproved conjectures.** [ePrint 2025/2046](https://eprint.iacr.org/2025/2046) disproved the up-to-capacity correlated-agreement and list-decoding conjectures behind many deployed FRI/STIR/WHIR parameter choices. For an ossified chain, parameters must be set in the **provable** regime (Johnson bound), plus grinding if needed, and the larger proofs accepted. Production zkVMs often use conjectured-security parameters, so their proof sizes understate the cost here.

### 4.2 Censorship and withholding

| Who | What they can do | Bound |
| --- | --- | --- |
| **A prover** | Refuse to prove a given transaction, or price-discriminate | The user goes to any other prover (permissionless, no registration), or spends `raw`. Worst case: the user pays for ~8 KB at the market fee rate, which is exactly today's baseline. |
| **The whole prover market** (e.g. a few large GPU owners) | Collectively refuse a class of transactions | Same `raw` fallback. In scenario B, raw spends compete with ~55× cheaper aggregated spends for space, so the *relative* censorship premium is real. Proving capacity is small enough (§3.7) that a single producer or user can self-prove. |
| **A prover at template time** | Withhold the final recursive proof | The producer mines the block with `raw` inputs, or with fewer transactions. Liveness is unaffected. |
| **A block producer** | Exclude aggregated inputs | No change from today's miner censorship. That is RFC-001 / RFC-002 territory. |

### 4.3 Centralization pressure (the strongest objection)

In scenario B, a producer *without* access to proofs fills its block with ~262 raw transactions, while a producer *with* proofs fits ~11,300. Fee revenue per block can then differ by up to ~43×. That is a direct push towards pool–prover integration, and it is exactly the concern Heilman raised. There are three mitigations, each with a cost:

1. **Scenario A (no capacity increase).** No revenue gap, so no pressure, but also almost no fee surplus to pay provers. The market then lives only on bandwidth and orphan-rate savings, which are small.
2. **An intermediate weight discount** (e.g. aggregated inputs weighted at 25 % of raw). This bounds the revenue gap to a chosen factor. It is a frozen parameter.
3. **A competitive open proof market with mempool pre-proving** (§3.3). This makes proofs a commodity any producer can buy at a posted price. It relies on enough independent provers existing, which is a claim the `adversary-sim` work in §7 should test.

The choice between these is the central trade-off of this proposal. It belongs in `RFC-004`'s fee-security analysis.

### 4.4 Lean 4 and verification burden

Under the ARCHITECTURE §8 consensus admission rule, Stage 2 adds protocol logic under path (a). It is not a "standardized primitive" under path (b), because no FIPS standard exists for it. The new statements needed, before Mainnet, are:

1. **Witness-mode dispatch and eligibility:** an input is accepted only if (`raw` ∧ signature verifies) ∨ (`aggregated` ∧ the spent UTXO's clear tag ∈ `{0x11, 0x12}` ∧ the block proof verifies against `PI`). The eligibility conjunct must hold even when the verifier is modelled as an arbitrary function (§3.6).
2. **Covered-list agreement:** the node-derived list `L` contains every `aggregated` input of the block exactly once, in canonical order, with the spend statement `(scheme_id, locking_digest, sighash)` each would have under raw validation, and the `PI` encoding of `(genesis_hash, L)` is injective. `PI` is deliberately independent of the header, so two candidate blocks differing only in nonce share it (§3.1). It also covers block encoding: canonical round-trip of the §3.2 witness tags and `agg_proof` placement, and an all-raw block's header byte-identical to the #92 baseline.
3. **Field tower:** `QM31` field laws, `inv` correctness for M31 and QM31, and circle-group laws, all extending `lean/mersenne31`.
4. **Verifier correctness:** the Rust verifier implements the specified Circle-FRI verifier, including canonical decoding of the proof format.
5. **AIR ↔ FIPS 205:** constraints are satisfiable *iff* `SLH-DSA.Verify = 1` for the committed `(pk, m, σ)`, for each admitted hash family. Every round of SHA-256 (and of Keccak-f if `0x12` is admitted) would be formalized here. This is the largest item.
6. **FRI / STARK soundness:** stated as an explicit hypothesis (random-oracle / Fiat–Shamir soundness at the chosen provable parameters), not as an `axiom`, consistent with Constitution §3.2. A full machine-checked FRI soundness proof is a research project. This proposal does not assume it is available.

`[estimate]`: items 3–5 are larger than everything in `lean/` today. Stage 1 needs none of this in consensus, although wallets and light clients that trust Stage 1 proofs inherit item 6.

### 4.5 Risk that CPUs make GPU proving unnecessary

Flock (Bünz, Rothblum and Wang, [arXiv 2607.27491](https://arxiv.org/abs/2607.27491), July 2026; updated version at [ePrint 2026/1329](https://eprint.iacr.org/2026/1329)) is a hash-based SNARK for batched Boolean computations. It works over binary fields, not M31. On **one M4 Max core** it reports ~42k SHA-256 compressions per second, ~30k Keccak permutations per second, and ~82k BLAKE3 compressions per second. It reports more than 9× faster SHA-256 proving than Binius64. It handles hash chains and Merkle openings, but only says full hash-based signature verification is possible *"in principle"*. No SLH-DSA end-to-end figure is published.

If those rates carried over to SLH-DSA verification (an SLH-DSA verification needs on the order of 10³ SHA-256 compressions `[estimate]`), a few CPU cores could keep up with scenario A, and a modest server with scenario B. That cuts both ways:

- **Against this proposal's motivation:** GPU or HBM proving would stop being needed, and §3.7's "paid GPU work" would shrink towards zero.
- **For decentralization:** if any producer can self-prove on commodity CPUs, the centralization pressure in §4.3 largely disappears, and the censorship premium in §4.2 falls with it.

Flock's ideas also bear on the §3.4 choice of proof system. A binary-field verifier is a different object to freeze and formalize than the M31 Circle-STARK proposed here. The Stage 1-first recommendation lets both be benchmarked on Testnet v0 before any Stage 2 verifier is fixed (§7, item 1).

### 4.6 What this design gives up

- A second, permanent cryptographic dependency (the proof system) for opted-in outputs.
- A larger consensus verifier and Lean surface (§4.4).
- In scenario B, a 43× larger UTXO-growth and validation rate (≈ 94 tx/s) that commodity nodes must keep up with. Nodes skip signature checks, but they still apply every UTXO update.

## 5. Verification Artifacts (Benchmarks / Prototypes / Lean 4 Specs)

None are included in this PR. This is a design proposal, and it touches no code, `*Spec.lean` file, or consensus rule.

### 5.1 External evidence relied on

- **remix7531, "Benchmarking SLH-DSA STARK Aggregation"**, bitcoin-dev, 2026-04-13 ([thread](https://groups.google.com/g/bitcoindev/c/0IdqdnlC4Og), [write-up](https://remix7531.com/post/slh-dsa-stark-bench/), [code](https://github.com/remix7531/slh-dsa-stark-bench)). It aggregates N `SLH-DSA-SHA2-128s` verifications in RISC Zero with the SHA-256 precompile `[measured, external, not reproduced here]`:

  | N | RTX 5090 | B200 | Proof size |
  | --- | --- | --- | --- |
  | 1 | 4.1 s | 4.2 s | 218 KiB |
  | 8 | 28.9 s | 19.5 s | 222 KiB |
  | 64 | 3 min 31 s | 2 min 33 s | 247 KiB |
  | 512 | 26 min 28 s | 20 min 3 s | 454 KiB (vs. 3.8 MiB raw) |

  Proving takes ≈ 3.1 s per signature on an RTX 5090 and ≈ 2.3 s on a B200. Verification is ~12–15 ms, constant in N. That fits RFC-003's `< 50 ms` target. The author notes the workload was compute-bound, which is why HBM gave only 1.3×.
- **S-two benchmarks** ([docs](https://docs.starknet.io/learn/S-two-book/benchmarks)) show SHA-256 chains proving much faster than RISC Zero's precompile. The bitcoin-dev post cites up to 85× on CPU. SLH-DSA has overhead beyond SHA-256, so the end-to-end speedup of a dedicated M31 AIR is **unknown**.
- **Kudinov & Nick, [ePrint 2025/2203](https://eprint.iacr.org/2025/2203):** SPHINCS+ variants with ~3× fewer SHA-256 compressions. Out of scope here, because ARCHITECTURE §8(b) admits only FIPS 205 parameter sets, but relevant to the NIST SP 800-230 discussion in ARCHITECTURE §5 Q2.

## 6. Ossification

- **Stage 1 can be added at any time**, because it is not consensus. It can ship with Testnet v0 and be retired freely.
- **Stage 2 must be in the genesis rule set or never.** ARCHITECTURE §4.1 states that unused `scheme_id`s stay invalid forever. If `0x11` is not defined at genesis, aggregated spends can never be added. Everything in Stage 2 then freezes: the field (M31 / QM31), the FRI parameters (blow-up, queries, grinding, folding), the commitment hash (SHA3-256), the AIR, the proof encoding, the `PI` layout, and the weight rule.
- **A future, better prover is fine.** Any prover that outputs proofs the frozen verifier accepts can be used, so prover hardware and software stay free to improve. Only the *verifier* is frozen.
- **A future, better proof system is not.** If smaller or faster proof systems appear after Mainnet, the chain cannot adopt them. That argues for choosing conservative (provable-regime) parameters over the smallest proofs available at launch.

## 7. Evidence Needed Before This Goes Further

1. **A dedicated benchmark**: an M31 Circle-STARK AIR for `SLH-DSA-SHA2-128s` verification with SHA3-256 commitments and provable-regime FRI parameters. Report seconds per signature on a consumer GPU (GDDR) *and* an HBM GPU, proof size at N ∈ {262, 2,048, 11,300}, and CPU verify time. Benchmark a **Flock-style binary-field prover on commodity CPUs** head-to-head on the same SLH-DSA workload (§4.5). This settles the market size (§3.7), whether HBM has any edge, and whether GPUs are needed at all.
2. **A `crates/adversary-sim` scenario** for §4.3: producer revenue with and without proof access, under each weight rule, and with the prover market concentrated in k operators.
3. **An RFC-004 fee-security analysis** of scenario A vs. B vs. a weight discount, alongside ARCHITECTURE §4.3.
4. **A scoped Lean plan** for §4.4 items 1–4, with an honest size estimate for item 5.
5. **End-to-end commodity-node validation** for scenario B: prevout reads, sighash construction, commitment and eligibility checks, and UTXO updates per block, not just the ~12–15 ms receipt check. Test it against #65's verification-weight and `MAX_BLOCK_INPUTS` ceilings (#92 Decision 3). The ~11,300-transaction figure in §3.5 uses only the byte budget, and those ceilings may bind first.
6. **A Stage 1 sync-proof prototype** meeting the §3.2a acceptance test, with the cost of in-proof `wtxid` recomputation.

## 8. Relation to PR #100 (RFC-002 elastic HBM open problem)

| | PR #100: reward-only HBM shares | This proposal: proving market |
| --- | --- | --- |
| Layer | Issuance (PoW side channel) | Transaction witness / data |
| Paid from | Subsidy fraction `s` | Fees, through space saved |
| Fork-choice weight | None | None |
| Dilutes ASIC security budget | Yes, by up to `(1 − s)` in the subsidy era | No. Scenario B *raises* fee capacity |
| New consensus soundness risk | Share validity and a second difficulty target | Proof-system soundness (opt-in outputs only) |
| Scale of GPU participation | Elastic, potentially very large | Hundreds of GPUs at measured speeds |
| Hardware | HBM-targeted memory-hard puzzle | Any GPU. HBM advantage unproven |

The two designs are independent and could coexist. Both meet PR #100's integrity target, because neither gives GPU work any chain weight. This proposal also meets the liveness target at `δ = 1`: if every prover exits, blocks revert to raw signatures.
