# RFC-003: Post-Quantum Cryptography, Supply Auditability & Privacy

- **Status:** Testnet v0 Tier-1 Wire, `O(1)` Sighash & `SingleSig` Baseline Ratified ([`wave2-tier1-consensus.md`](./specs/wave2-tier1-consensus.md), [`#92`](https://github.com/post-quantum-reserve/core/issues/92)); Pre-Mainnet Templates, `#63` Slot & Off-Consensus Sync Proofs Open
- **Reward Eligibility:** Tier T2 (Benchmarks/Differential Harnesses), Tier T3 (Ratified Extensions), Tier T4 (Executable Red-Team Breaks)
- **Baseline Anchor:** See [`ARCHITECTURE.md`](../ARCHITECTURE.md) (§3, §4.1, §4.3–§4.4, §5–§6) and [`wave2-tier1-consensus.md`](./specs/wave2-tier1-consensus.md) (§§2, 4, 7) — Testnet v0 ships pure FIPS 205 `SLH-DSA-128s` (`7,856 B` sig) with transparent UTXOs and **permanently rejects a custom STARK VM / recursive prover on L1**.

> **Explanation, not specification.** This RFC records the problem, the reasons and the open questions. The rules are in the [wave 2 specification](./specs/wave2-tier1-consensus.md) and the locked Lean statements it names. Where this text differs from them, this text is wrong. It is not in the specification manifest (wave 2 §6.1).

---

## Problem Statement

Elliptic-curve signatures (ECDSA, Schnorr) are vulnerable to Shor's algorithm. However, post-quantum signatures are significantly larger than ECDSA, and adding default shielded privacy introduces a direct tension with trivial, trustless auditability of the hard supply cap.

## Ratified Testnet v0 Tier-1 Cryptographic & Transaction Wire Baseline (`wave2` / `#92` — Admission Subject to [`ARCHITECTURE.md` §8](../ARCHITECTURE.md))

1. **Transparent UTXO Supply & Dual-Family Pure FIPS 205 `SLH-DSA-128s` Agility (`ARCHITECTURE.md` §4.1):**
   - L1 uses **transparent UTXOs** (`sum(UTXOs) ≤ scheduledSupplyAfter(h) ≤ MAX_SUPPLY_CAP`) with **zero L1 STARK verifiers** (permanently rejecting default shielded L1 pools and L1 consensus STARK signature-aggregation circuits).
   - Genesis enables two stateless hash-only NIST FIPS 205 parameter sets (`32 B` public key, `7,856 B` signature, verified in pure FIPS 205 mode with empty context `ctx = b""`): **`0x01 = SLH-DSA-SHA2-128s`** (SHA-2) and **`0x02 = SLH-DSA-SHAKE-128s`** (Keccak), both pinned at `extra_sig_weight = 0` in Testnet v0 (subject to `#65`/`#85` `< 500 ms` `264`-signature single-block commodity-CPU verification benchmarks prior to Mainnet freeze).
2. **Full Witness Segregation (`txid ≠ wtxid`), Unified `TxOut` & Canonical `Transaction` Framing (`#87`):**
   - **Unified `TxOut`:** `0x00 => Spendable { amount: u64le (1..=MAX_SUPPLY_ATOMS), locking_digest: Bytes32 }` (`41 B`, `+471` weight surcharge `= 512` weight/UTXO; `0`-value spendable outputs forbidden, zero storage rent/confiscation) and `0x01 => BurnData { burn_amount: u64le (0..=MAX_SUPPLY_ATOMS), payload: VecBounded<80, u8> }` (`10..=90 B`, counted in `total_output_atoms`, never inserted into `UtxoIndex`).
   - **`BaseTx`:** `0x00 => Coinbase { block_height: u64le, miner_tag: VecBounded<100, u8>, outputs: VecBounded<1024, TxOut> }` (wire-refined so all outputs are `Spendable` and `(block_height == 0) → outputs.isEmpty`); `0x01 => Spend { tx_version: u32le (== 1), min_spend_height: u64le, inputs: VecBoundedNonEmpty<1024, TxIn>, outputs: VecBoundedNonEmpty<1024, TxOut> }` with `TxIn = { prev_txid: Bytes32, prev_vout: u32le, min_input_age_blocks: u32le }` (`40 B`).
   - **`TxWitness` & Uniform IDs:** `InputWitness` starts with `template_tag: u8` (`0x00 => SingleSig { scheme_id, pubkey: BytesFixed<32>, signature: BytesFixed<7856> }`, `7,890 B`). `Transaction = (BaseTx, TxWitness)` enforces `Coinbase ⇒ witness.len() == 0` (`[0x00]`) and `Spend ⇒ witness.len() == inputs.len()`, with `txid = SHA3-256(0x10 ‖ encode(BaseTx))`, `witness_hash = SHA3-256(0x11 ‖ encode(TxWitness))`, and `wtxid = SHA3-256(0x12 ‖ txid ‖ witness_hash)`.
3. **Two-Part Spend Authorization (`locking_digest` Key Binding + `228 B` `O(1)` `SighashPreimage`):**
   - Every `locking_digest` is `SHA3-256(0x30 ‖ template_tag ‖ params)` (`0x30 ‖ 0x00 ‖ scheme_id ‖ pubkey_32B` for `SingleSig`).
   - Contextual validation of `Spend` input `i` (at height `h_spend ≥ 1`, enforcing inclusive `h_spend ≥ min_spend_height`, checked `h_spend ≥ h_create + min_input_age_blocks`, checked `h_spend ≥ h_create + 720` for coinbase prevouts, and checked value conservation `fee_atoms = total_input_atoms - total_output_atoms ≥ 0`) MUST check **both**:
     1. **Key/template commitment match:** `SHA3-256(0x30 ‖ 0x00 ‖ wit_i.scheme_id ‖ wit_i.pubkey) == prevout_i.locking_digest`, **and**
     2. **Pure FIPS 205 verification under that exact `(wit_i.scheme_id, wit_i.pubkey)`:** `SLH-DSA.Verify(wit_i.pubkey, SHA3-256(SighashPreimage_228B), wit_i.signature, ctx = b"") == true` over `0x20 ‖ network.expected_genesis_id(32) ‖ tx_version(4) ‖ min_spend_height(8) ‖ prevouts_digest(32) ‖ amounts_digest(32) ‖ locking_digests_digest(32) ‖ input_ages_digest(32) ‖ outputs_digest(32) ‖ total_input_atoms(8) ‖ fee_atoms(8) ‖ input_index_u32le(4) ‖ wit_i.scheme_id(1) ‖ spend_branch_tag(1) ‖ witness_form(1)` (`spend_branch_tag == 0x00` and `witness_form == 0x00` in v0; exact `u32le`-count-prefixed element encodings for `0x21..0x25` and computed Vector `S-1` are specified in [`wave2-tier1-consensus.md` §4.4.1](./specs/wave2-tier1-consensus.md), computed once per `Spend` with `0x25` covering all encoded `TxOut`s including `BurnData`).
4. **Global 1-Byte `SHA3-256` Domain-Tag Registry (`CodecSpec.lean`):**
   - `0x00` Merkle leaf · `0x01` Merkle node · `0x02` Merkle padding (`[0x02]`) · `0x03` `tx_merkle_root` · `0x04` `witness_commitment_root` · `0x05` not used · `0x06` `block_id` · `0x07` `pow_hash` outer stage · `0x08` `pow_hash` context · `0x10` `txid` · `0x11` `witness_hash` · `0x12` `wtxid` · `0x20` `SighashPreimage` · `0x21..0x25` sighash sub-digests · `0x30` `locking_digest` · `0x40..0x4F` reserved for off-consensus proof transcripts (#103/#104).

## Remaining Open Pre-Mainnet & Off-Consensus Questions

1. **Two-Implementation `SLH-DSA` Differential Harness, CPU Weight Gate & Pre-Mainnet `scheme_id` Slot (`#65`, `#85`, `#63`):**
   - Cross-check `slh-dsa` vs. `fips205` on NIST ACVP and malformed inputs (`ARCHITECTURE.md` §8(b)) and benchmark `264`-input worst-case blocks across commodity CPUs (`extra_sig_weight` freeze); evaluate compact stateless hash-based signatures (`#63` `shrincspl.us` / SHRINCS / finalized SP 800-230) before Mainnet freeze. A Category-5 `scheme_id` is [omitted](https://github.com/post-quantum-reserve/core/issues/72#issuecomment-7994314719) (`#72`).
2. **Pre-Mainnet `§8(a)` Spend-Template Candidates (`0x01` and `0x03`, `#105` F1/F5/F15):**
   - Two flat types are [decided](https://github.com/post-quantum-reserve/core/issues/105#issuecomment-7997488971) and specified in the draft [coin-type proposal](./proposals/003-coin-types.md): `0x01` shared custody (up to 8 strictly increasing `33 B` `scheme_id ‖ pk` keys, and up to 16 branches of the form "any `k` of these keys, after this wait") and `0x03` swap (exact `32 B` SHA-256 preimage, a refund height, or both keys together). The wait replaces `0x02 DelayedVault`, and routed payments get no type of their own. The proposal also describes a payout list `0x04`, for a testnet trial only. Omit permanently at Mainnet any template lacking `§8(a)` `G1`/`G2` proofs and CI vectors.
3. **Off-Consensus Sync Receipts & Light-Wallet Privacy (`#103` Stage 1, `#104`):**
   - Optional off-consensus `0x40..0x4F`-tagged proof transcripts for fast historical witness-verification catch-up and PIR light-client queries without touching L1 consensus validity.
