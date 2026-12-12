# RFC Proposal: Zero-Downside Hardware & Quantum-Era Openings (Pre-Mainnet Hygiene)

- **Target Open RFC:** `RFC-003` (with supporting Zone-2 boundaries for `RFC-001` / `#86` and `#96`)
- **Author(s):** `@richardmentormatch`
- **Assisted-by:** `Antigravity (Gemini)`
- **Status:** Draft Proposal
- **Recognition Mode:** `Credit-Only (LEDGER.json credit_points; Base USDC paused during Testnet v0 sprint)`
- **Related Issues & Discussions:** [`#86`](https://github.com/post-quantum-reserve/core/issues/86), [`#92`](https://github.com/post-quantum-reserve/core/issues/92), [`#96`](https://github.com/post-quantum-reserve/core/issues/96), [`#105`](https://github.com/post-quantum-reserve/core/issues/105), [`#119`](https://github.com/post-quantum-reserve/core/discussions/119)–[`#125`](https://github.com/post-quantum-reserve/core/discussions/125), [`#134`](https://github.com/post-quantum-reserve/core/discussions/134)

---

## 1. Summary & Core Recommendation

Following the whole-server classical and quantum hardware architecture mapping in Discussions [`#119`](https://github.com/post-quantum-reserve/core/discussions/119)–[`#125`](https://github.com/post-quantum-reserve/core/discussions/125) and [`#134`](https://github.com/post-quantum-reserve/core/discussions/134), this proposal isolates **only strictly zero-downside, all-upside architectural openings** for PQR—while **explicitly deferring every Pre-Mainnet trade-off** (`wave2` §7 templates, `#72` MMR/Category-5 choices, `#104` Q1 UTXO root, `#65` verification weights, and `#105` Finding 3 public-peer KEM selection).

Specifically, this RFC specifies four concrete, non-conflicting invariants and interface boundaries:

1. **L1 `256-bit` Commitment Floor Invariant (`0` extra L1 bytes):** Document and preserve the rule that every consensus hash commitment stays full `32 B` (`256-bit`) `SHA3-256`, never truncated to `160` or `128` bits.
2. **Decoupled `SessionKeySource` Boundary Inside `#86` `PeerTransport` (Zone-2 Only):** Separate session-key acquisition from symmetric AEAD stream framing so static operator PSKs, future PQ KEMs, and future **QKD (`ETSI GS QKD 014`)** keys drop in without rewriting node P2P or touching L1.
3. **Monotonic `EntropySource` Mixing, `PQR-AE-SLH` Anti-Exfiltration & Stateless-Sighash `PQR-PSBT` Contract (Zone-3 Only, `#96` Deliverable 4):** Mix optional hardware TRNG/QRNG entropy monotonically on top of the OS CSPRNG, defend air-gapped `SLH-DSA` signers against single-signature `SK.seed` exfiltration (`"PQ Dark Skippy"`, `#105` Finding 11) via two `SHA3-256` commitment/coin-flip checks plus mandatory host-side `SLH-DSA.Verify` before broadcast (zero L1 verifier changes), and standardize stateless input-amount sighash verification for tiny-SRAM microcontrollers.
4. **Off-Consensus `BlockArchive` Framing (`u64` Offsets & Prunable `BaseTx`/`TxWitness`) + UTXO-First Validation Order (`#86` Zone-2 Hygiene):** Prevent `4 GiB` archive-offset overflow (`Project Loupe`), align cold disk layout with `BaseTx`/`TxWitness` pruning, and stop CPU DoS via cheap RAM UTXO lookup before `SLH-DSA.Verify`.

None of these additions change L1 wire bytes, weaken formal-verification guarantees, pull in new crate dependencies, or close off any open Pre-Mainnet design question.

---

## 2. Constitutional Compliance Check

- [x] Strictly 0% premine (100% pure PoW L1 emission; zero genesis or streamed L1 contributor allocation)
- [x] Hard, commodity-verifiable supply cap (no consensus verification penalty; UTXO-first ordering improves commodity node DoS resistance)
- [x] Zero elliptic-curve / Shor-vulnerable assumptions (all additions are hash-only or symmetric-key/interface abstractions)
- [x] Zero trusted setup (zero consensus TEEs; external TRNG/QRNG entropy is mixed monotonically on top of OS CSPRNG so hardware faults never weaken randomness)
- [x] Safe for permanent L1 ossification (Addition 1 locks an existing conservative property; Additions 2–4 live strictly in Zone 2/3 off-consensus boundaries)
- [x] Permissive license compatibility (`deny.toml`) (zero new crates added; `crates/core-types` stays zero-dependency)

---

## 3. Technical Specification

### 3.1 Addition 1 — Explicit `256-bit` Commitment Floor Invariant (L1 Policy Lock, `0` Extra Bytes)

In [`wave2-tier1-consensus.md`](../specs/wave2-tier1-consensus.md) §2.3 and §4.4, all existing consensus commitments (`tx_merkle_root`, `witness_commitment_root`, `block_id`, `txid`, `witness_hash`, `wtxid`, `locking_digest`, and `SighashPreimage` sub-digests `0x21..0x25`) are already `32 B` (`256-bit`) `SHA3-256` digests.

This RFC formalizes the invariant across all future Pre-Mainnet specifications and Lean specs:

- **Invariant:** Every L1 consensus hash commitment—including `locking_digest` (`0x30`), Merkle roots/leaves/nodes, transaction and block identifiers, sighash preimage digests, and **any** future Pre-Mainnet template commitment (`0x01`–`0x03`, if admitted)—MUST preserve a full **`32 B` (`256-bit`)** output width. That provides `128-bit` generic Grover preimage and second-preimage resistance, an `~85.3-bit` (`O(2^{256/3})`) generic BHT quantum collision query bound, and `~128-bit` practical non-QRAM physical-cost collision resistance (Bernstein; Jaques–Schanck).
- **Prohibition:** Truncating L1 addresses, script commitments, or hashlocks to `20 B` (`160-bit`, Bitcoin legacy P2PKH/P2SH style—only `80-bit` classical / `~53.3-bit` BHT query collision resistance) or `16 B` (`128-bit`) is permanently rejected.
- **Cost:** `0` additional bytes vs. the current [`wave2-tier1-consensus.md`](../specs/wave2-tier1-consensus.md) baseline.

---

### 3.2 Addition 2 — Decoupled `SessionKeySource` Boundary in `PeerTransport` (`#86` Zone-2 Only)

[`#105`](https://github.com/post-quantum-reserve/core/issues/105) Finding 3 identified that [`#86`](https://github.com/post-quantum-reserve/core/issues/86) §6 bans elliptic curves and lattices, leaving P2P transport encryption open. Rather than hard-coding key exchange inside stream framing, `crates/node`'s `PeerTransport` adapter boundary SHOULD separate **key acquisition** from **symmetric transport encryption**:

```rust
pub struct PeerSessionKeys {
    /// Domain-separated public identifier / rotation epoch for the session key.
    pub key_id: [u8; 16],
    /// Directional 256-bit symmetric AEAD keys derived via KDF below.
    pub tx_key: [u8; 32],
    pub rx_key: [u8; 32],
}

pub trait SessionKeySource: Send + Sync {
    /// Establishes or refreshes symmetric session keys for `peer_context`.
    fn establish_keys(
        &self,
        peer_context: &[u8],
        initiator: bool,
    ) -> Result<PeerSessionKeys, TransportKeyError>;
}
```

- **Canonical KDF (Zero New Dependencies):** Any raw shared secret `ss_bytes` from a `SessionKeySource` backend MUST pass through domain-separated `SHA3-256`:
  - `tx_key = SHA3-256(b"PQR_P2P_KDF_V1\0" ‖ role_tx_byte ‖ peer_context_len_u32le ‖ peer_context ‖ ss_bytes)`
  - `rx_key = SHA3-256(b"PQR_P2P_KDF_V1\0" ‖ role_rx_byte ‖ peer_context_len_u32le ‖ peer_context ‖ ss_bytes)`
  where `role_tx_byte = 0x01` / `role_rx_byte = 0x02` for the initiator and swapped for the responder.
- **Immediate & Future Backends Enabled (With Zero Framing Rewrites):**
  1. **Today (Zero Extra Deps / Zero Lattices / Zero Curves):** Operator-configured pairwise symmetric pre-shared keys (PSKs) for private pool/sentry/bridge links.
  2. **Post-`#105` F3 Public Peers:** Pluggable drop-in for whichever public-peer PQ KEM (`HQC-128`, `Classic McEliece`, or scoped Zone-2 `ML-KEM-768`) `#86` selects separately.
  3. **Quantum Era:** Direct adapter for fiber/satellite **QKD (`ETSI GS QKD 014` key-delivery API)** symmetric keys—delivering **QKD-sourced computational link confidentiality** (physics-backed eavesdropping detection on key establishment, eliminating public-key KEM assumptions, while stream encryption relies on the computational security of the `SHA3-256` KDF and `256-bit` symmetric AEAD; unconditional information-theoretic link confidentiality would require a separate one-time-pad framing mode with 1:1 key consumption).

---

### 3.3 Addition 3 — Monotonic `EntropySource`, `PQR-AE-SLH` Anti-Exfiltration & `PQR-PSBT` Contract (`#96` Deliverable 4, Zone-3 Only)

#### 3.3.1 Monotonic External Entropy Mixing (`TRNG` / `QRNG`)

Hardware wallets, HSMs, and air-gapped CLI signers implementing [`#96`](https://github.com/post-quantum-reserve/core/issues/96) Deliverable 4 MUST NEVER replace the host/MCU CSPRNG blindly with an external chip (which could fail stuck or be backdoored). Instead, mix external entropy **monotonically**:

```text
mixed_rand = SHA3-256(
    b"PQR_ENTROPY_MIX_V1\0"
    ‖ os_csprng_32B
    ‖ u32le(ext_entropy.len())
    ‖ ext_entropy
)
```

- When no hardware TRNG/QRNG is attached, `ext_entropy = b""` (`u32le(0)`).
- If **either** the primary CSPRNG **or** the physical TRNG/QRNG is unpredictable, `mixed_rand` remains unpredictable in the random oracle model.

#### 3.3.2 Two-Hash `"PQ Dark Skippy"` Anti-Exfiltration Protocol (`PQR-AE-SLH`)

As shown in [`#105`](https://github.com/post-quantum-reserve/core/issues/105) Finding 11 and [`comparative-chain-canvass.md`](../../docs/comparative-chain-canvass.md), NIST FIPS 205 `SLH-DSA-128s` (`scheme_id = 0x01 | 0x02`) sets `|R| = |SIG[0..16]| = 16 B == |SK.seed|`, allowing malicious signing firmware to exfiltrate 100% of `SK.seed` inside one valid signature's `R` field, while `CVE-2026-3503` showed deterministic repeated-`(R, M)` fault recovery.

`PQR-AE-SLH` eliminates both vectors using **two `SHA3-256` hashes** and **zero L1 verifier modifications**:

1. **Signer Internal Commitment (Device):**
   - Draw `opt_rand` (`32 B`) via the §3.3.1 monotonic mixer.
   - Compute a full `256-bit` hedged internal commitment mixing `SK.prf`, `opt_rand`, and message `M` (`32 B` `SHA3-256(SighashPreimage)`):
     `c_dev = SHA3-256(b"PQR_AE_PRF_V1\0" ‖ SK.prf_16B ‖ opt_rand_32B ‖ M_32B)` (`32 B`).
   - *(Note: using a `32 B` `SHA3-256` PRF output rather than FIPS 205's truncated `16 B` `PRF_msg` ensures full `256-bit` preimage resistance on the commitment while still binding `SK.prf` and physical randomness against fault glitching.)*
   - Send `h_dev = SHA3-256(b"PQR_AE_COMMIT_V1\0" ‖ c_dev)` (`32 B`) to Host.
2. **Host Freshness Contribution (Host):**
   - Host draws fresh `r_host` (`32 B`) via §3.3.1 and sends `r_host` to Device.
3. **Coin-Flipped `R` & Explicit-`R` Signing (Device):**
   - Device derives `R = SHA3-256(b"PQR_AE_R_V1\0" ‖ c_dev ‖ r_host)[0..16]` (`16 B`).
   - Under pure FIPS 205 (`ctx = b""`), the padded domain-separated message is `M' = 0x00 ‖ 0x00 ‖ M_32B` (`34 B`). Device runs FIPS 205 `FORS` + `HT` signing over `H_msg(R, PK.seed, PK.root, M')` using that exact `R` and returns `(SIG_7856B, c_dev)`.
   - *(Implementation requirement for Zone-3 signer crates: standard FIPS 205 `slh_sign_internal(M', SK, addrnd)` derives `R ← PRF_msg(SK.prf, addrnd, M')` rather than taking raw `R` directly; therefore the Zone-3 wallet signing crate MUST expose an explicit-`R` internal helper `sign_with_explicit_r(sk, m, r_16b)` while L1 `SLH-DSA.Verify` calls standard, unmodified FIPS 205 `Verify(pk, M, sig, ctx = b"")`.)*
4. **Mandatory Host Verification Before Release (Host):**
   - Before releasing, logging, or broadcasting any signature bytes onto the network, Host MUST verify **all four conditions locally**:
     1. `SIG.len() == 7_856`;
     2. `SHA3-256(b"PQR_AE_COMMIT_V1\0" ‖ c_dev) == h_dev`;
     3. `SIG[0..16] == SHA3-256(b"PQR_AE_R_V1\0" ‖ c_dev ‖ r_host)[0..16]`; and
     4. **Full standard FIPS 205 `SLH-DSA.Verify(PK, M, SIG, ctx = b"") == true`** against the expected public key `PK` (matching the input's committed `locking_digest` and `scheme_id`) and the exact host-approved `M = SHA3-256(SighashPreimage_227B)`.
   - *(Why condition 4 is mandatory: checking only `h_dev` and `SIG[0..16]` leaves the remaining `7,840 B` (`SIG[16..7856]`) unconstrained; malicious firmware could return an invalid signature containing raw `SK.seed` in trailing bytes and leak it before receiving nodes reject the transaction. Because a valid `SLH-DSA` signature uniquely binds `SIG[16..7856]` to `(R, PK.seed, PK.root, M')` up to hash collision/second-preimage resistance, full local verification closes trailing-byte smuggling.)*
   - If any check fails, Host MUST abort immediately and discard `SIG` and `c_dev` without broadcasting; if all four pass, Host **discards `c_dev` locally** (never serialized on chain) and broadcasts only standard `SIG` (`7,856 B`).

#### 3.3.3 Stateless-Sighash `PQR-PSBT` Signer Input Contract

Because [`wave2-tier1-consensus.md`](../specs/wave2-tier1-consensus.md) §4.4 already embeds `amounts_digest` (`0x22`), `locking_digests_digest` (`0x23`), `total_input_atoms`, and `fee_atoms` into the `227 B` `SighashPreimage`, air-gapped MCUs (`< 8–32 KB` SRAM) do **not** need predecessor full transactions to prevent fee-lying attacks.

Any `PQR-PSBT` interchange format for `#96` Deliverable 4 MUST supply:
- Canonical encoded `BaseTx` (`Spend`),
- Per-input `prevout_amount_u64le` and `prevout_locking_digest_32B` (plus optional `self_change_proof` for bounded-delta outflow display), and
- Streaming chunk-by-chunk support for `7,856 B` signatures (`WOTS+` / `FORS` / `HT` trees emitted incrementally over USB / microSD / multi-frame QR without holding the entire `7,856 B` signature or predecessor blocks in MCU RAM).

#### 3.3.4 Global Domain-Tag Disjointness Registry Check

All Zone-2 and Zone-3 `SHA3-256` tags specified above start with ASCII `'P'` (`0x50`), guaranteeing strict single-first-byte prefix disjointness from every L1 and reserved proof-transcript tag in [`wave2-tier1-consensus.md`](../specs/wave2-tier1-consensus.md) §2.3 (`0x00..0x4F`):

| Layer | First Byte / Range | Examples | Overlap Risk |
| --- | --- | --- | --- |
| **L1 Consensus (`wave2` §2.3)** | `0x00..0x30` | `0x00..0x07`, `0x10..0x12`, `0x20..0x25`, `0x30` | Disjoint (`< 0x50`) |
| **Reserved Transcripts (`wave2` §2.3)** | `0x40..0x4F` | Off-consensus STARK / voucher transcripts | Disjoint (`< 0x50`) |
| **Zone-2 / Zone-3 (This RFC)** | `0x50` (`'P'`) | `PQR_P2P_KDF_V1\0`, `PQR_ENTROPY_MIX_V1\0`, `PQR_AE_PRF_V1\0`, `PQR_AE_COMMIT_V1\0`, `PQR_AE_R_V1\0` | Disjoint (`== 0x50`, unique NUL-terminated ASCII labels) |

---

### 3.4 Addition 4 — Off-Consensus `BlockArchive` Framing & UTXO-First Validation Order (`#86` Zone-2 Hygiene)

1. **Mandatory `u64` Archive & Undo Offsets:** All flat block-archive indices, undo-log offsets, and storage segment headers in `crates/node` MUST use `u64` (never `u32`), preventing `4 GiB` wraparound bugs under `~525 GiB/yr` worst-case PQ witness traffic (`Project Loupe` lesson, [`#105`](https://github.com/post-quantum-reserve/core/issues/105) Finding 9).
2. **Prunable `BaseTx` / `TxWitness` Storage Boundaries:** Align cold `BlockArchive` framing with `#92`'s `BaseTx` / `TxWitness` (`txid ≠ wtxid`) segregation so commodity nodes can prune `TxWitness` slabs past configurable confirmation depth `D` while keeping `redb`'s active `UtxoIndex` hot on NVMe and archival witnesses optionally tiered onto HDDs.
3. **UTXO-First Validation & Mempool Admission Order:**
   - Before invoking `SLH-DSA.Verify` (`~3,854–3,893` hash compressions per input), `crates/node` MUST first check in DRAM/`redb`:
     1. Wire codec canonicity and weight/input limits (`wave2` §4.2, §4.5);
     2. `OutPoint` existence in `UtxoIndex` / `UtxoCache`, `COINBASE_MATURITY = 720`, `min_spend_height`, `min_input_age_blocks`, and `total_input_atoms >= total_output_atoms`;
     3. Fast `35 B` `locking_digest` (`0x30`) commitment match (`1` `SHA3-256` call).
   - Pair with explicit per-peer receive/mempool byte ceilings (`Project Loupe` / `Monad` carriage-cost hygiene).

---

### 3.5 Explicit Pre-Mainnet Trade-Off Quarantine (Intentionally NOT Decided Here)

To keep Phase 0 / Testnet v0 free of premature trade-off lock-ins, this RFC **explicitly leaves every trade-off item open** for independent benchmarking and Pre-Mainnet Gate review:

| Deferred Item | Where Tracked | Why Excluded From This Zero-Downside RFC |
| --- | --- | --- |
| Declarative `0x01 ThresholdMultisig`, `0x02 DelayedVault`, `0x03 HashTimeLock` | [`wave2-tier1-consensus.md`](../specs/wave2-tier1-consensus.md) §7, `#105` F1 & F15 | Requires `§8(a)` `G1`/`G2` Lean specs & proofs before Mainnet admission |
| Optional `+32 B` `chain_mmr_root` (`0x05`) | [`#72`](https://github.com/post-quantum-reserve/core/issues/72) Decision 1, `wave2` §7 | Trade-off between `+32 B` header (`+22.2%` header growth) + `ChainHistoryMmrSpec.lean` proof complexity vs. `< 50 KB` SPV proofs |
| Category-5 Cold Vault `SLH-DSA-SHAKE-256s` | [`#72`](https://github.com/post-quantum-reserve/core/issues/72) Decision 2 | `29,792 B` sigs (`~3.8×` larger than `128s`); default-rejected unless quantified multi-target bounds justify it |
| Consensus UTXO root vs. `W2-A` off-consensus STARK-only | [`#104`](https://github.com/post-quantum-reserve/core/issues/104) Q1 vs. `wave2` §1 (`W2-A`) | Non-trivial I/O / header-byte / STARK-trust trade-off |
| Mainnet `extra_sig_weight(scheme_id)` | [`#65`](https://github.com/post-quantum-reserve/core/issues/65), [`#85`](https://github.com/post-quantum-reserve/core/issues/85), `wave2` §7 | Must wait for measured commodity-CPU SIMD benchmarks |
| Public-peer PQ P2P KEM (`HQC-128` vs. `McEliece` vs. Zone-2 `ML-KEM-768`) | [`#86`](https://github.com/post-quantum-reserve/core/issues/86), `#105` F3 | Distinct handshake bandwidth / crate maturity / assumption trade-offs |
| Adding a 3rd live quantum beacon to genesis launch | `wave2` §6.1, [`#134`](https://github.com/post-quantum-reserve/core/discussions/134) | Mixing a 3rd mandatory live outage rule increases launch-abort odds, whereas `wave2` §6.1's Bitcoin PoW block hash is already Shor-safe |

---

## 4. Adversarial Threat Model & Trade-Offs

- **Adversary A4 (Quantum / Cryptanalytic) & RNG Backdoors:** Addition 1 preserves full `256-bit` digest widths (`128-bit` generic Grover preimage/second-preimage resistance, `~85.3-bit` BHT quantum collision query bound, and `~128-bit` practical non-QRAM collision resistance); Addition 3 (`PQR-AE-SLH` + monotonic CSPRNG/TRNG/QRNG mixing + mandatory host-side `SLH-DSA.Verify` before broadcast) closes both covert `16 B` `R`-channel exfiltration and invalid trailing-byte smuggling as well as `CVE-2026-3503`-style deterministic fault recovery without weakening determinism if an external QRNG fails.
- **P2P / Witness DoS (`Project Loupe` / `A3`):** Addition 4 cuts unauthenticated `SLH-DSA.Verify` CPU work on invalid/unbacked inputs from `~3,893` hash compressions down to a single DRAM lookup + `1` `SHA3-256` call, eliminates `4 GiB` archive overflow risks, and keeps witness pruning cheap.
- **What is sacrificed:** **Nothing in consensus.** Zone-2/Zone-3 components incur only minimal client overhead (two `SHA3-256` anti-exfil checks plus one host-side `SLH-DSA.Verify` call—`~3,854–3,893` compressions, `< 1 ms` on commodity host CPUs—before signature broadcast, and an explicit-`R` internal hook on the Zone-3 signer crate).

---

## 5. Verification Artifacts & Promotion Targets

- **Zero runtime/consensus code modified in this RFC PR** (pure specification proposal enabling clean multi-pass design review under [`AGENTS.md`](../../AGENTS.md) §1.7 before wiring into implementation issues).
- **Target Issues for Accepted Elements:**
  - Addition 1 → preserve in [`wave2-tier1-consensus.md`](../specs/wave2-tier1-consensus.md) §2.3 / §4.4 & `CodecSpec.lean` ([`#87`](https://github.com/post-quantum-reserve/core/issues/87));
  - Additions 2 & 4 → fold into `crates/node` requirements on [`#86`](https://github.com/post-quantum-reserve/core/issues/86);
  - Addition 3 → fold into `crates/crypto-diff` / wallet signing requirements on [`#85`](https://github.com/post-quantum-reserve/core/issues/85) & [`#96`](https://github.com/post-quantum-reserve/core/issues/96) Deliverable 4.
