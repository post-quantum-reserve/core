# RFC-001: Consensus Topology & Block Propagation

- **Status:** Testnet v0 Tier-1 Consensus Baseline Ratified ([`wave2-tier1-consensus.md`](./specs/wave2-tier1-consensus.md), [`#92`](https://github.com/post-quantum-reserve/core/issues/92)); P2P Transport Open
- **Reward Eligibility:** Tier T2 (Benchmarks/Models), Tier T3 (Ratified Extensions), Tier T4 (Executable Red-Team Breaks)
- **Baseline Anchor:** See [`ARCHITECTURE.md`](../ARCHITECTURE.md) (§3, §5, §6) and [`wave2-tier1-consensus.md`](./specs/wave2-tier1-consensus.md) (§§1–3, §4.5) for the ratified Testnet v0 consensus baseline; admission into live code still requires [`ARCHITECTURE.md` §8(a)](../ARCHITECTURE.md).

> **Explanation, not specification.** This RFC records the problem, the reasons and the open questions. The rules are in the [wave 2 specification](./specs/wave2-tier1-consensus.md) and the locked Lean statements it names. Where this text differs from them, this text is wrong. It is not in the specification manifest (wave 2 §6.1).

---

## Problem Statement

An ossified Store of Value L1 cannot rely on post-launch hard forks to fix consensus bugs. We must choose the simplest, most censorship-resistant consensus topology and block-propagation architecture that allows commodity hardware to verify the chain independently.

## Ratified Testnet v0 Tier-1 Consensus Baseline (`wave2` / `#92` — Admission Subject to [`ARCHITECTURE.md` §8](../ARCHITECTURE.md))

1. **Linear Nakamoto Heaviest-Work Chain (`T = 120 s`, `W_MAX = B_MAX = 2,097,152`):**
   - BlockDAG topologies and `PoEM` logarithmic fork choice are permanently rejected.
   - **Per-network Genesis (`h = 0`):** Every `NetworkConfig` pins an immutable `expected_genesis_id: Bytes32`. Height `0` fixes `nonce == [0u8; 32]`, `prev_hash == [0u8; 32]`, `version == 1`, `chain_work(0) = 0`, and a single `0`-output `Coinbase` (`block_height == 0`, `outputs == []`), and is accepted by full nodes and SPV light clients **iff** `block_id(header) == network.expected_genesis_id` (`SHA3-256(0x06 ‖ header_144B)`).
   - **Flat Cumulative Target Work (`h ≥ 1`):** `W(T) = ⌊2²⁵⁶ / (T + 1)⌋` over `T = expand(header.n_bits)`, accumulated in a `≥ 320-bit` (`U384`/`U512` / Lean `Nat`) integer (`chain_work(h) = chain_work(h - 1) + W(T)`). Equal-work tie-breaking stays off-consensus node policy.
2. **Parent-Anchored 256-Bit Integer `ASERT-2d` & Monotonic `MTP-11` Timestamps (`h ≥ 1`):**
   - **Stateless timestamp rules (`AsertSpec.lean`):** (i) `block.timestamp ≥ parent.timestamp` (eliminates backward-jump ASERT sawtooth timewarps and reduces `mtp11` to `O(1)` index lookup `ts[h - k + ⌊k/2⌋]` for `k = min(h, 11)`); (ii) `block.timestamp > mtp11(chain[0..=h-1])` (permits up to 6 consecutive blocks at the same second via `max(local_clock, parent.ts, mtp11 + 1)`); (iii) `block.timestamp ≤ MAX_CONSENSUS_TIMESTAMP (2⁴⁰)`.
   - **Parent-anchored target (`H = 172,800 s`):** With genesis `G = chain[0]` and parent `P = chain[h - 1]`, `expected_target_256 = asert_next_target_u256(expand(G.n_bits), height_delta = h - 1, time_delta = P.timestamp - G.timestamp, MIN_TARGET = 1, MAX_TARGET = 2²⁵²)` (independent of candidate `block.timestamp`), and `header.n_bits == compress(expected_target_256)` under the canonical signed-clean 23-bit mantissa bijection (`MIN_NBITS = 0x0101_0000` ↔ `1`, `MAX_NBITS = 0x2010_0000` ↔ `2²⁵²`, `compress(expand(n)) == n` and `expand(n) ≤ 2²⁵²` enforced at wire decode for every header including height `0`).
3. **3-Way Validation Cache Isolation & `900 s` Future-Timestamp Deferral (`#86`):**
   - **(a) Uncommitted / mismatching body:** Any body failing canonical decode, pre-commitment framing, or `header.tx_merkle_root` (`0x03`) / `header.witness_commitment_root` (`0x04`) equality rejects that `(peer, payload)` delivery and penalizes the sender **without** tainting `block_id(header)` (leaving `block_id(header)` retryable for the genuine committed body).
   - **(b) Future-timestamp deferral or local I/O fault:** Any unvalidated block `B` (and descendants) with `B.timestamp > local_clock + 900` (`MAX_FUTURE_DRIFT_SECS = 900`) or transient local storage/worker fault is deferred as `not-yet-valid` until `local_clock ≥ B.timestamp - 900` and **never** enters the permanent invalid-ID cache.
   - **(c) Permanent consensus invalidity:** `block_id(header)` enters the invalid-ID cache only on intrinsic/contextual header invalidity or deterministic consensus invalidity **after** both `tx_merkle_root` and `witness_commitment_root` match `header`.
4. **`BIP-54` Hygiene, Witness Segregation & Unified 1-D `block_weight` (`#65`, `#87`):**
   - `txs[0]` is `BaseTx::Coinbase` carrying mandatory `block_height: u64le == candidate_height` (`(block_height == 0) → outputs.isEmpty` enforced at wire decode); `txs[1..]` (`1 ≤ tx_count ≤ 4,096`) are `BaseTx::Spend` executed left-to-right with intra-tx and intra-block `OutPoint` uniqueness and `COINBASE_MATURITY = 720`.
   - `block_weight(block) = wire_bytes(header_144B) + wire_bytes(compactSize(tx_count)) + Σ_{tx ∈ block.txs} (wire_bytes(tx) + Σ_{in ∈ tx} extra_sig_weight(in.scheme_id) + 471 × count_spendable(tx)) ≤ 2,097,152` (including `Coinbase`, `extra_sig_weight(0x01, 0x02) = (0, 0)`), bounding `wire_bytes(block) ≤ block_weight(block) ≤ 2,097,152`, new `Spendable` UTXOs to `≤ 4,095` loose / `4,049` exact attainable max, and `SingleSig` inputs to `≤ 264`/block.

## Remaining Open Design Questions

1. **Network Propagation & Censorship Resistance (`#86`):**
   - Zero-EC PQ encrypted P2P transport, `wtxid`-keyed compact-block gossip (`a3_starlink.rs` `70–80 %` fee-spike mempool-overlap simulations), set reconciliation, and eclipse-resistant peer bucketing.
2. **Header History MMR (`#72`): closed.** [Omitted](https://github.com/post-quantum-reserve/core/issues/72#issuecomment-8017617136) by the maintainer on 2026-12-24. The header stays at `144 B`.
3. **Formal Verification Admission (`ARCHITECTURE.md` §8(a), [`#114`](https://github.com/post-quantum-reserve/core/issues/114)):**
   - Discharge `DomainMerkleSpec.lean` (#56), `CodecSpec.lean` (#87), and the `#114` contextual consensus packages (`AsertSpec.lean`, `ChainSpec.lean`, `SpendSpec.lean`, `WeightSpec.lean`) with standard-axiom Lean 4 proofs and CI Rust ↔ Lean differential vectors.
