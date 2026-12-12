# RFC Proposal: Zero-Downside Hardware & Quantum-Era Openings (Pre-Mainnet Hygiene)

- **Target Open RFC:** `RFC-003` (with supporting Zone-2 boundaries for `RFC-001` / `#86` and `#96`)
- **Author(s):** `@richardmentormatch`
- **Assisted-by:** `Antigravity (Gemini)`
- **Status:** Draft Proposal
- **Recognition Mode:** `Credit-Only (LEDGER.json credit_points; Base USDC paused during Testnet v0 sprint)`
- **Related Issues & Discussions:** [`#86`](https://github.com/post-quantum-reserve/core/issues/86), [`#92`](https://github.com/post-quantum-reserve/core/issues/92), [`#96`](https://github.com/post-quantum-reserve/core/issues/96), [`#105`](https://github.com/post-quantum-reserve/core/issues/105), [`#119`](https://github.com/post-quantum-reserve/core/discussions/119)–[`#125`](https://github.com/post-quantum-reserve/core/discussions/125), [`#134`](https://github.com/post-quantum-reserve/core/discussions/134)

---

## 1. Summary & Core Recommendation

Following the whole-server classical and quantum hardware architecture mapping in Discussions [`#119`](https://github.com/post-quantum-reserve/core/discussions/119)–[`#125`](https://github.com/post-quantum-reserve/core/discussions/125) and [`#134`](https://github.com/post-quantum-reserve/core/discussions/134), this proposal isolates **only strictly zero-downside, all-upside architectural openings** for PQR—while **explicitly deferring every Pre-Mainnet trade-off** (`wave2` §7 templates, `#72` MMR/Category-5 choices, `#65` verification weights, and `#105` Finding 3 public-peer KEM selection; note `wave2` §1 `W2-A` already permanently rejects a consensus UTXO root).

Specifically, this RFC specifies four concrete, non-conflicting invariants and interface boundaries:

1. **L1 `256-bit` Commitment Floor Invariant (`0` extra L1 bytes):** Formalizes that all existing `wave2` §2.3 & §4.4 consensus hash commitments stay full `32 B` (`256-bit`) `SHA3-256` (never truncated to `160` or `128` bits), while leaving deferred Pre-Mainnet templates (such as `0x03 HashTimeLock`) to their own `§8(a)` admissions.
2. **Decoupled Handshake Boundary for `#86` `PeerTransport` (Zone-2 Only):** Sets the Zone-2 architectural requirement that `PeerTransport` decouple message-passing session-key establishment (transcript-bound bilateral fresh nonces and rekeying, supporting authenticated modes and opportunistic public-peer KEMs) from symmetric AEAD stream framing—leaving exact wire handshake messages to `#86` while keeping operator PSKs, future PQ KEMs, and future **ETSI GS QKD 014** links pluggable.
3. **Monotonic `EntropySource` Mixing, `PQR-AE-SLH` Anti-Exfiltration & WYSIWYS `PQR-PSBT` Contract (Zone-3 Only, `#96` Deliverable 4):** Mixes optional hardware TRNG/QRNG entropy monotonically on top of the OS CSPRNG; eliminates direct single-signature `R`-channel and trailing-byte `SK.seed` exfiltration (`"PQ Dark Skippy"`, `#105` Finding 11) and bounds residual `R`-selection leakage via the visible post-challenge abort channel (`≤ log₂(attempts_i)` bits per broadcast signature; `≤ Σ_i log₂(attempts_i) ≤ F_max` bits over a paired device's lifetime across all keys) via an immutable single-`h_dev` volatile pre-challenge pin, volatile-only no-export handling of `h_dev`/`c_dev`, mandatory host-assigned `pairing_handle` device-scope quarantine with hard-bounded lifetime cap `F_max`, and mandatory host-side `SLH-DSA.Verify` before broadcast; and mandates independent signer recomputation of the `227 B` sighash and bounded self-change verification (WYSIWYS) for tiny-SRAM microcontrollers.
4. **Off-Consensus `BlockArchive` Framing (`u64` Offsets & Prunable `TxWitness` Storage Boundary) + Accept-Set-Equivalent Block-Local UTXO-First Validation Ordering (`#86`):** Prevents `4 GiB` archive-offset overflow (`Project Loupe`), retains `BaseTx` while making `TxWitness` slabs prunable, keeps mempool admission off-consensus, and executes `crates/node` block validation via an accept-set-equivalent sequential block-local UTXO resolution before `SLH-DSA.Verify` paired with invalid-signature connection-local disconnect (restricting durable peer bans to authenticated sessions).

None of these additions change L1 wire bytes, weaken formal-verification guarantees, add new crate dependencies in Zone 1 (`crates/core-types`) or Zone 2 (`crates/node`), or close off any open Pre-Mainnet design question (Zone-3 wallet signing in `#96` requires only an explicit-`R` internal signer hook on a clean-room or patched pinned `SLH-DSA` crate).

---

## 2. Constitutional Compliance Check

- [x] Strictly 0% premine (100% pure PoW L1 emission; zero genesis or streamed L1 contributor allocation)
- [x] Hard, commodity-verifiable supply cap (no consensus verification penalty; block-local UTXO-first ordering improves commodity node DoS resistance)
- [x] Zero elliptic-curve / Shor-vulnerable assumptions (all additions are hash-only or symmetric-key/interface abstractions; optional off-consensus QKD key delivery MUST use PSK- or PQ-authenticated local KMS channels rather than legacy PKI/ECDHE TLS to preserve Shor resistance)
- [x] Zero trusted setup (zero consensus TEEs; external TRNG/QRNG entropy is mixed monotonically on top of OS CSPRNG so hardware faults never weaken randomness)
- [x] Safe for permanent L1 ossification (Addition 1 preserves an existing `wave2` §2.3 property; Additions 2–3 and `BlockArchive`/mempool policy are strictly off-consensus Zone 2/3 boundaries, and Addition 4's block-local validation ordering is an accept-set-equivalent execution ordering of consensus rules that must be admitted under `ARCHITECTURE.md` §8(a) before `crates/node` activation (remaining in the documented Rust-only prototype until G1/G2/vectors land), adding zero new consensus rules; promoting the optional `0x50..0x5F` off-consensus tag reservation into `CodecSpec.lean` lands only through a `spec-lock-approved` G1 PR under `ARCHITECTURE.md` §8(a), and no `0x50..0x5F` tag may ever enter an L1 preimage)
- [x] Permissive license compatibility (`deny.toml`) (zero new crates in Zone 1/Zone 2; `crates/core-types` stays zero-dependency)

---

## 3. Technical Specification

### 3.1 Addition 1 — Explicit `256-bit` Commitment Floor Invariant (Existing `wave2` §2.3 Commitments Only, `0` Extra Bytes)

In [`wave2-tier1-consensus.md`](../specs/wave2-tier1-consensus.md) §2.3 and §4.4, all existing consensus hash outputs (`tx_merkle_root`, `witness_commitment_root`, `block_id`, `txid`, `witness_hash`, `wtxid`, `locking_digest`, Merkle leaf/node digests, the five `SighashPreimage` sub-digests `0x21..0x25`, and the resulting signature digest `M = SHA3-256(SighashPreimage_227B)` whose `227 B` preimage carries domain tag `0x20`) are already `32 B` (`256-bit`) `SHA3-256` digests.

This RFC formalizes that invariant strictly for those existing `wave2` §2.3 / §4.4 commitments:

- **Invariant:** Every existing `wave2` §2.3 and §4.4 consensus hash commitment (`tx_merkle_root`, `witness_commitment_root`, `block_id`, `txid`, `witness_hash`, `wtxid`, `locking_digest`, Merkle leaf/node digests, the five `SighashPreimage` sub-digests `0x21..0x25`, and the resulting `32 B` signature digest `M = SHA3-256(SighashPreimage_227B)`) MUST preserve a full **`32 B` (`256-bit`)** `SHA3-256` output width. That provides `128-bit` generic Grover preimage and second-preimage resistance, an `~85.3-bit` (`O(2^{256/3})`) generic BHT quantum collision query bound, and `[estimate]` `~128-bit` practical non-QRAM physical-cost collision resistance (Bernstein; Jaques–Schanck).
- **Prohibition:** Truncating those commitments to `20 B` (`160-bit`, Bitcoin legacy P2PKH/P2SH style—only `80-bit` classical / `~53.3-bit` BHT query collision resistance) or `16 B` (`128-bit`) is permanently rejected.
- **Explicit Exclusion of Deferred Pre-Mainnet Templates:** This invariant intentionally does **not** constrain future Pre-Mainnet spend templates deferred in [`wave2-tier1-consensus.md`](../specs/wave2-tier1-consensus.md) §7—specifically `0x03 HashTimeLock`, whose hash algorithm (e.g., `SHA-256` for Bitcoin atomic-swap interoperability per [`comparative-chain-canvass.md`](../../docs/comparative-chain-canvass.md)) and hashlock width belong solely to `0x03`'s own `§8(a)` admission, and whose counterparty security rests on preimage resistance rather than collision resistance.
- **Cost:** `0` additional bytes vs. the current [`wave2-tier1-consensus.md`](../specs/wave2-tier1-consensus.md) baseline.

---

### 3.2 Addition 2 — Decoupled Handshake & `SessionKeySource` Architecture Requirement for `#86` `PeerTransport` (Zone-2 Only)

[`#105`](https://github.com/post-quantum-reserve/core/issues/105) Finding 3 identified that [`#86`](https://github.com/post-quantum-reserve/core/issues/86) §6 bans elliptic curves and lattices, leaving P2P transport encryption open. Rather than locking a custom handshake state machine or partial Rust trait in `RFC-003`, this section establishes the **Zone-2 architectural requirement** for `#86`'s `PeerTransport` adapter boundary (leaving exact wire handshake messages and framing to `#86`):

1. **Decoupled Message-Passing Handshake vs. Symmetric AEAD Stream:**
   - `PeerTransport` MUST decouple **session-key establishment** (authenticated for PSK, QKD, and operator-pinned links; opportunistic or authenticated for public peers per [`#86`](https://github.com/post-quantum-reserve/core/issues/86) / [`#105`](https://github.com/post-quantum-reserve/core/issues/105) Finding 3—via a bidirectional message-passing handshake abstraction supporting fresh per-session nonces and, when needed, KEM public keys and ciphertexts) from **symmetric AEAD stream framing** (`tx_key`, `rx_key`).
2. **Mandatory Handshake & AEAD Hygiene in `#86`:**
   - Any concrete key-establishment backend specified in `#86` MUST derive directional `(tx_key, rx_key)` from a canonical, length-prefixed **handshake transcript** binding:
     - protocol version and directional role tags,
     - for authenticated modes (PSK, QKD, and operator-pinned links), both peers' verified identities; for opportunistic public-peer KEM backends, the ephemeral KEM public key and ciphertext without requiring mutual PQ peer-identity signatures (`#86` MUST explicitly disclose that opportunistic public-peer sessions are unauthenticated against active MITM unless `#86` / `#105` Finding 3 elects peer authentication),
     - **both sides' fresh `≥ 32 B` session nonces** and rotation `key_id` / epoch counter (preventing static key/nonce reuse across reconnects and cross-connection replay), and
     - for authenticated or hybrid KEM modes, the full KEM public key and ciphertext alongside any peer authentication context.
   - `#86` MUST specify per-connection monotonic AEAD nonces and explicit key-rotation / exhaustion limits.
   - **Forward-Secrecy Disclosure:** `#86` MUST disclose explicitly that a static PSK-only mode provides **zero forward secrecy** (compromise of the long-term PSK exposes recorded sessions unless paired with an ephemeral KEM or fresh QKD key material).
3. **Immediate & Future Backends Supported Behind One Interface:**
   - **Operator PSK Mode (Zero Extra Deps):** Pairwise symmetric pre-shared keys plus bilateral fresh session nonces over the transcript KDF for private pool/sentry/bridge links.
   - **Post-`#105` F3 Public Peers:** Pluggable drop-in for whichever public-peer PQ KEM (`HQC-128`, `Classic McEliece`, or scoped Zone-2 `ML-KEM-768`) `#86` selects separately.
   - **Quantum Era (`ETSI GS QKD 014`):** Adapter consuming symmetric keys from a local QKD Key Management System (KMS) mixed into the transcript KDF.
     - *Operational Trust Scope:* The local QKD KMS and the classical QKD authentication/delivery channel are explicitly **trusted operational boundaries**; to maintain Shor-free link guarantees, local `QKD 014` REST delivery and classical authentication MUST use PSK or PQ-authenticated channels (never unauthenticated or legacy ECDSA/ECDHE PKI TLS).
     - *Confidentiality Scope:* Feeding QKD keys into `256-bit` AEAD delivers **QKD-sourced computational link confidentiality** (eliminating public-key KEM assumptions while relying on the computational security of the KDF and AEAD; unconditional information-theoretic link confidentiality would require a separate one-time-pad framing mode with 1:1 key consumption).

---

### 3.3 Addition 3 — Monotonic `EntropySource`, `PQR-AE-SLH` Anti-Exfiltration & WYSIWYS `PQR-PSBT` Contract (`#96` Deliverable 4, Zone-3 Only)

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

Under the explicit threat-model assumption of an **honest verifying host, a confidential device↔host transport, an immutable single-`h_dev` volatile pre-challenge pin, volatile-only no-export handling of all device-chosen session values (`h_dev`, `c_dev`), and a mandatory host-assigned `pairing_handle` enforcing device-scope quarantine**, `PQR-AE-SLH` eliminates direct single-signature `R`-channel and invalid trailing-byte exfiltration, **reducing residual malicious-device `R`-selection leakage to the visible post-challenge abort channel (`≤ log₂(attempts_i)` bits per broadcast signature, and `≤ Σ_i log₂(attempts_i) ≤ F_max` bits in aggregate across all keys over the paired device's entire lifetime when post-challenge failures/overrides under `pairing_handle` are hard-capped at `F_max`)**—with **zero L1 verifier modifications**:

1. **Signer Internal Commitment (Device):**
   - Draw `opt_rand` (`32 B`) via the §3.3.1 monotonic mixer.
   - Compute a full `256-bit` hedged internal commitment mixing `SK.prf`, `opt_rand`, and message `M` (`32 B` `SHA3-256(SighashPreimage_227B)`):
     `c_dev = SHA3-256(b"PQR_AE_PRF_V1\0" ‖ SK.prf_16B ‖ opt_rand_32B ‖ M_32B)` (`32 B`).
   - *(Note: using a `32 B` `SHA3-256` PRF output rather than FIPS 205's truncated `16 B` `PRF_msg` ensures full `256-bit` preimage resistance on the commitment while still binding `SK.prf` and physical randomness against fault glitching.)*
   - Send `h_dev = SHA3-256(b"PQR_AE_COMMIT_V1\0" ‖ c_dev)` (`32 B`) to Host. Host MUST accept **exactly one** `h_dev` per signing session, immediately reject any wrong-length (`h_dev.len() != 32`) or duplicate `h_dev` before Step 2, and **immutably pin that single `h_dev` in volatile RAM before drawing or transmitting `r_host`** (never accepting multiple candidate commitments or replacing the pinned `h_dev` later; see Step 4).
2. **Host-Keyed Durable Challenge Binding & Host Freshness (Host):**
   - Every paired hardware signer / wallet descriptor MUST have a **mandatory host-assigned `pairing_handle`** generated locally by the host upon pairing or account-descriptor import (never chosen, reported, or alterable by the device over USB/BLE/QR/microSD, and mapped locally by the host to every `locking_digest` derived under that paired device/seed).
   - After pinning the single `h_dev` in volatile RAM and **before** drawing or transmitting `r_host`, Host draws `host_session_nonce` (`32 B` via §3.3.1) and durably records the pending challenge **keyed strictly on host-derived values only**: `(pairing_handle, locking_digest, M, host_session_nonce)`—**never including `h_dev`, `c_dev`, or any device-reported identifier in any durable record**.
   - Host then draws fresh `r_host` (`32 B` via §3.3.1) and sends `r_host` to Device. Once `r_host` is transmitted, the session enters the post-challenge phase: Host MUST reject (issuing no new `r_host` and triggering immediate quarantine per Step 4) any duplicate `h_dev`, replacement commitment `(h_dev', c_dev')`, or out-of-state message.
3. **Coin-Flipped `R` & Explicit-`R` Signing (Device):**
   - Device derives `R = SHA3-256(b"PQR_AE_R_V1\0" ‖ c_dev ‖ r_host)[0..16]` (`16 B`).
   - Under pure FIPS 205 (`ctx = b""`), the padded domain-separated message is `M' = 0x00 ‖ 0x00 ‖ M_32B` (`34 B`). Device runs FIPS 205 `FORS` + `HT` signing over `H_msg(R, PK.seed, PK.root, M')` using that exact `R` and returns `(SIG_7856B, c_dev_32B)`.
   - *(Implementation & Full ACVP KAT Requirement for Zone-3 Signer Crates: standard FIPS 205 `slh_sign_internal(M', SK, addrnd)` derives `R ← PRF_msg(SK.prf, addrnd, M')` rather than taking raw `R` directly. Zone-3 wallet crates MUST expose an internal helper `sign_with_explicit_r_internal(sk, m_prime, r_16b)`—with the PQR L1 wrapper `sign_with_explicit_r(sk, m, r_16b)` prepending `M' = 0x00 ‖ 0x00 ‖ m`, zero changes to Zone-1 `crates/core-types`, and unmodified FIPS 205 L1 `SLH-DSA.Verify(pk, M, sig, ctx = b"")`. CI MUST validate `sign_with_explicit_r_internal` for both `0x01` and `0x02` as follows:*
     - *External-interface NIST ACVP `SLH-DSA` `sigGen` (`signatureInterface == "external"`, `preHash == "pure"`): across **all** deterministic (`opt_rand = PK.seed`) and nondeterministic (`opt_rand = addrnd`) pure test groups—including empty and non-empty `ctx`—construct `M' = 0x00 ‖ u8(ctx.len()) ‖ ctx ‖ msg`, compute `R = PRF_msg(SK.prf, opt_rand, M')`, and assert `sign_with_explicit_r_internal(sk, M', R) == expected_sig` byte-for-byte. (`preHash == "preHash"` / `HashSLH-DSA` FIPS 205 Alg. 23, which prepends `0x01 ‖ u8(|ctx|) ‖ ctx ‖ OID(PH) ‖ PH(msg)`, is out of scope for PQR L1 pure signing.)*
     - *Internal-interface / raw unwrapped `M' = msg`: validate against NIST ACVP `signatureInterface == "internal"` `sigGen` groups where present (where `expected_sig` is produced directly by `slh_sign_internal(msg, SK, opt_rand)` with `opt_rand = addrnd` or `PK.seed`), AND differentially cross-check `sign_with_explicit_r_internal(sk, M', R)` against an independent FIPS 205 `slh_sign_internal` reference implementation (e.g., `fips205` crate in `#85`) across deterministic and nondeterministic raw `M'` vectors with `R = PRF_msg(SK.prf, opt_rand, M')`.)*
4. **Mandatory Host Verification, Volatile-Only `h_dev`/`c_dev` Handling & Post-Challenge Quarantine (Host):**
   - **Volatile-Only Handling of `h_dev` and `c_dev`:** Both `h_dev` and `c_dev` are device-chosen session values (`32 B` each). Host MUST hold both `h_dev` and `c_dev` strictly in volatile memory during the active signing session (keeping the Step 1 `h_dev` pin immutable in volatile RAM for the entire session), immediately zeroize/discard both on pass or fail, and **MUST NEVER log, persist, back up, embed in durable quarantine records or PSBT/audit transcripts, or transmit `h_dev` or `c_dev` off-host** (closing pre-`r_host` commitment grinding into logs/backups).
   - **Mandatory Host Checks Before Release:** Before releasing, logging, or broadcasting any signature bytes, Host MUST verify locally:
     1. `h_dev.len() == 32` and `c_dev.len() == 32`;
     2. `SIG.len() == 7_856`;
     3. `SHA3-256(b"PQR_AE_COMMIT_V1\0" ‖ c_dev) == h_dev`, evaluated **strictly against the immutable pre-challenge volatile-pinned `h_dev` from Step 1**;
     4. `SIG[0..16] == SHA3-256(b"PQR_AE_R_V1\0" ‖ c_dev ‖ r_host)[0..16]`; and
     5. **Full standard FIPS 205 `SLH-DSA.Verify(PK, M, SIG, ctx = b"") == true`** against the expected public key `PK` (matching the input's committed `locking_digest` and `scheme_id`) and the exact host-approved `M = SHA3-256(SighashPreimage_227B)`.
   - *(Why condition 5 is mandatory: checking only `h_dev` and `SIG[0..16]` leaves `SIG[16..7856]` unconstrained, allowing invalid trailing-byte exfiltration before P2P nodes reject. Valid `SLH-DSA.Verify` uniquely binds `SIG[16..7856]` to `(R, PK.seed, PK.root, M')` up to hash collision/second-preimage resistance.)*
   - **Post-Challenge Quarantine, Device-Scope Lifetime Cap & Retry Policy:** If **any** post-challenge event fails—any of checks 1–5 fails, `SIG`/`c_dev` is malformed or wrong-length, any duplicate or post-`r_host` `h_dev` / replacement `(h_dev', c_dev')` arrives, the device aborts explicitly, the session times out after `r_host` is sent, or a host restart/crash discovers an unresolved durable pending challenge `(pairing_handle, locking_digest, M, host_session_nonce)` with no live volatile `h_dev` pin—Host MUST immediately zeroize/discard `SIG`, `h_dev`, and `c_dev` without broadcasting, permanently increment a **durable device-scope lifetime post-challenge failure/override counter keyed strictly on `pairing_handle`** (never on any device-reported USB/transport identifier and never reset by rotating keys or changing `M`), update `(pairing_handle, locking_digest, M, host_session_nonce)` to **quarantine the entire `pairing_handle` (blocking signing across all keys/UTXOs controlled by that paired device, not merely the single `locking_digest`) and flag `locking_digest` as suspect**, and **MUST NOT automatically retry** with a fresh `r_host` on any key. Resumption requires explicit manual operator intervention, and the `pairing_handle` lifetime counter MUST be displayed to the operator and **hard-bounded by a small lifetime cap `F_max`** (e.g., single-digit cap before requiring full device retirement and key sweep to an independent vendor). Together with the immutable Step 1 `h_dev` pin, this bounds aggregate `R`-selection leakage across all keys and signatures over the paired device's lifetime to `≤ Σ_i log₂(attempts_i) ≤ F_max` bits (since `log₂(1 + r_i) ≤ r_i` for `r_i` discarded challenges per broadcast signature, with `0` `R`-selection bits on zero-failure sessions).
   - **Threat-Model Boundary Note:** `PQR-AE-SLH` assumes an honest verifying host, confidential device↔host channel, immutable single-`h_dev` volatile pre-challenge pin, volatile-only no-export handling of `h_dev`/`c_dev`, and mandatory host-assigned `pairing_handle` device-scope quarantine; transaction-broadcast timing or omission side channels are visible to the operator and outside `R`-selection bounds, and collusion with a compromised or logging host remains out of scope.

#### 3.3.3 Stateless-Sighash WYSIWYS `PQR-PSBT` Signer Input Contract

Because [`wave2-tier1-consensus.md`](../specs/wave2-tier1-consensus.md) §4.4 already embeds `amounts_digest` (`0x22`), `locking_digests_digest` (`0x23`), `total_input_atoms`, and `fee_atoms` into the `227 B` `SighashPreimage`, air-gapped MCUs (`< 8–32 KB` SRAM) do **not** need predecessor full transactions to prevent fee-lying attacks—provided the signer recomputes the entire `227 B` sighash itself:

Any `PQR-PSBT` interchange format for [`#96`](https://github.com/post-quantum-reserve/core/issues/96) Deliverable 4 MUST:
1. Supply canonical encoded `BaseTx` (`Spend`), per-input `prevout_amount_u64le` and `prevout_locking_digest_32B` (plus optional derivation metadata for a candidate self-change `Spendable` output, subject to the bounded change-path verification rule below), `input_index_u32le`, `scheme_id`, `spend_branch_tag` (fixed to `0x00` for Testnet v0 `SingleSig`), `network.expected_genesis_id` (`32 B`), and streaming chunk-by-chunk framing for `7,856 B` signatures (`WOTS+` / `FORS` / `HT` trees emitted incrementally over USB / microSD / multi-frame QR without buffering the entire signature or predecessor blocks in MCU RAM).
2. **Mandate Signer-Side Bounds Checks, Preimage Authentication & Sighash Recomputation (WYSIWYS):** Before indexing or computing any digest, the hardware signer:
   - **MUST** verify `1 ≤ spend.inputs.len() ≤ 1_024`, `1 ≤ spend.outputs.len() ≤ 1_024` (`wave2` §4.2 / §4.4.1), `prevout_amounts.len() == spend.inputs.len()`, `prevout_locking_digests.len() == spend.inputs.len()`, and `(input_index_u32le as usize) < spend.inputs.len()`, aborting immediately on any bounds or array-length violation (eliminating out-of-bounds reads and `count` mismatches on untrusted PSBT inputs);
   - **MUST NOT** blind-sign or accept an opaque host-supplied sighash digest `M` as authoritative;
   - **MUST** use a **device-pinned `network.expected_genesis_id`** for Mainnet/Testnet (or prominently display and require explicit operator confirmation of the target network ID, never silently trusting a host-supplied `genesis_id`);
   - **MUST** enforce `spend_branch_tag == 0x00` (for v0 `SingleSig`) and verify `prevout_locking_digest[input_index] == SHA3-256(0x30 ‖ 0x00 ‖ scheme_id ‖ device_pk)` before signing;
   - **MUST** treat a `0x00 Spendable` output as self-change (eligible to be omitted from external outflow display) **only** if: (a) the derivation metadata targets the device's own canonical change branch for the active account with an index within a device-enforced bounded discovery window (e.g., `change_index ≤ last_confirmed_change_index + gap_limit`, preventing change-path ransom at unscannable indices or foreign accounts), (b) the signer independently derives `change_pk` and `change_scheme_id` (`0x01 | 0x02`) from its own seed/policy at that validated path, and (c) `output.locking_digest == SHA3-256(0x30 ‖ 0x00 ‖ change_scheme_id ‖ change_pk)`; otherwise the signer **MUST** display the output explicitly (amount and `locking_digest`) for operator confirmation (preventing host change-substitution and change-path ransom attacks; `0x01 BurnData` outputs are never self-change and are always displayed); and
   - **MUST** independently recompute `prevouts_digest` (`0x21`), `amounts_digest` (`0x22`), `locking_digests_digest` (`0x23`), `input_ages_digest` (`0x24`), `outputs_digest` (`0x25`), checked `total_input_atoms`, checked `fee_atoms = total_input_atoms - total_output_atoms`, the full `227 B` `SighashPreimage` (`0x20`), and `M = SHA3-256(SighashPreimage)` directly from `BaseTx`, per-input prevout fields, and the verified `(expected_genesis_id, input_index_u32le, scheme_id, spend_branch_tag)`, display the target network (`expected_genesis_id`), every non-self-change output (including any output failing the bounded self-change verification above), all `BurnData` amounts (if any), and `fee_atoms` for operator confirmation, and abort immediately on any bounds/length failure, arithmetic overflow, key-binding mismatch, or host-digest mismatch.

#### 3.3.4 Global Domain-Tag Disjointness Registry Check

All Zone-3 `SHA3-256` tags specified above start with ASCII `'P'` (`0x50`), which is disjoint from every tag in [`wave2-tier1-consensus.md`](../specs/wave2-tier1-consensus.md) §2.3 (`0x00..0x4F`). Because `0x40..0x4F` is already reserved in `wave2` §2.3 for off-consensus STARK/voucher transcripts (`#103` Stage 1 / `#104`) and the strings below start with `0x50` (`'P'`), §5 promotes **reserving `0x50..0x5F` for Zone-2/3 off-consensus tags in `wave2` §2.3 / `CodecSpec.lean` (`#87`)**. Promoting the `0x50..0x5F` reservation into `wave2` §2.3 and G1-locked `CodecSpec.lean` (`#87`) MUST land through a `spec-lock-approved` G1 PR under [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §8(a) (with G2 proofs and differential vectors), and **no Zone-2/3 `0x50..0x5F` tag may ever enter an L1 `SHA3-256` consensus preimage**:

| Layer | First Byte / Range | Examples | Registry Status |
| --- | --- | --- | --- |
| **L1 Consensus (`wave2` §2.3)** | `0x00..0x30` | `0x00..0x07`, `0x10..0x12`, `0x20..0x25`, `0x30` | Defined in `wave2` §2.3 |
| **Reserved Transcripts (`wave2` §2.3)** | `0x40..0x4F` | Off-consensus STARK / voucher transcripts (`#103`, `#104`) | Reserved in `wave2` §2.3 |
| **Zone-3 Wallet / Anti-Exfil (This RFC)** | `0x50` (`'P'`) | `PQR_ENTROPY_MIX_V1\0`, `PQR_AE_PRF_V1\0`, `PQR_AE_COMMIT_V1\0`, `PQR_AE_R_V1\0` | Disjoint today (`0x50`, NUL-terminated; never enters L1 preimages); **reserve `0x50..0x5F` via `spec-lock-approved` G1 PR in `CodecSpec.lean` (`#87`)** |

---

### 3.4 Addition 4 — Off-Consensus `BlockArchive` Framing & Block-Local UTXO-First Validation Ordering (`#86`)

*(Scope boundary: items 1–2 (`BlockArchive` disk framing) and mempool/peer disconnect policy are strictly off-consensus Zone-2 engineering; item 3 specifies an **accept-set-equivalent execution ordering** inside `crates/node` consensus block validation over consensus rules subject to [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §8(a) admission (remaining in the documented Rust-only `crates/node` prototype until G1-locked `*Spec.lean`, G2 proofs, and Rust ↔ Lean vectors land), introducing zero new consensus rules.)*

1. **Mandatory `u64` Archive & Undo Offsets:** All flat block-archive indices, undo-log offsets, and storage segment headers in `crates/node` MUST use `u64` (never `u32`), preventing `4 GiB` wraparound bugs under `≈ 514 GiB/yr` (`≈ 551.5 GB/yr`) worst-case total block archive growth (`262,980` blocks/yr × `2 MiB` `B_MAX`, dominated by PQ witnesses) (`Project Loupe` lesson, [`#105`](https://github.com/post-quantum-reserve/core/issues/105) Finding 9).
2. **Prunable `TxWitness` Storage Boundary:** Align cold `BlockArchive` framing with `#92`'s `BaseTx` / `TxWitness` (`txid ≠ wtxid`) segregation so **only `TxWitness` slabs are prunable** on witness-pruned history nodes past configurable confirmation depth `D`. History- and SPV-serving nodes retain full `BaseTx` records (preserving `txid = SHA3-256(0x10 ‖ encode(BaseTx))` recomputation, Merkle inclusion proofs, and archival audit), whereas strictly pruned commodity nodes that discard historical blocks past depth `D` retain `UtxoIndex` + headers + recent reorg-window blocks and do not advertise historical SPV serving. Meanwhile `redb`'s active `UtxoIndex` stays hot on NVMe and archival `TxWitness` slabs can tier onto HDDs.
3. **Accept-Set-Equivalent Block-Local UTXO-First Validation Ordering & Invalid-Signature Disconnect:**
   - Before invoking `SLH-DSA.Verify` (`~3,854–3,893` hash compressions per input), `crates/node` MUST first execute cheap structural and state checks of the `wave2` spend rules (admitted under [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §8(a) before activation; documented Rust-only prototype until then) using a **sequential block-local UTXO overlay** (never raw `UtxoIndex` alone, because [`wave2-tier1-consensus.md`](../specs/wave2-tier1-consensus.md) §4.2 executes `txs[1..]` left-to-right and permits same-block spends with `min_input_age_blocks = 0`):
     1. Wire codec canonicity and weight/input limits (`wave2` §4.2, §4.5);
     2. For block transactions `txs[1..]` processed in order `i`, resolve each `OutPoint` against `UtxoIndex` / `UtxoCache` **overlaid with `0x00 Spendable` outputs created by prior `Spend` transactions `txs[1..i]` (never `0x01 BurnData` outputs, which `wave2` §4.1 never inserts into `UtxoIndex`) and minus outputs spent in `txs[1..i]`** (enforcing intra-tx and intra-block `OutPoint` uniqueness), then verify `COINBASE_MATURITY = 720`, `min_spend_height`, `min_input_age_blocks`, and `total_input_atoms >= total_output_atoms`;
     3. Fast `35 B` `locking_digest` (`0x30`) commitment match (`1` `SHA3-256` call).
   - Parallel batch `SLH-DSA.Verify` MAY run after sequential block-local resolution (or across mutually independent inputs), preserving identical accept-set and validity-cache semantics under `wave2` §3.4(3).
   - **Required Equivalence Evidence (`#86`):** Alongside a deterministic **in-block chained-spend regression vector** (`txs[2]` spending `txs[1]:0`), `#86` MUST run **differential / randomized accept-set equivalence tests** comparing this UTXO-first block-local ordering against a naive sequential `UtxoIndex` reference applicator across intra-block chained spends, same-block double-spends of a newly created output, create-and-spend within a single `Spend`, a same-block `Spend` attempting to reference a `txs[1]` `0x01 BurnData` outpoint, and coinbase-maturity boundary cases.
   - **Off-Consensus Peer Penalty & Mempool Ceilings:** Pair with hard per-peer receive/mempool byte ceilings (`Project Loupe` / `Monad` carriage-cost hygiene) AND **mandatory connection-local discard + immediate session disconnect** on an invalid `SLH-DSA` signature for a fully committed transaction (closing infinite relay floods by attackers holding owned or key-reused UTXOs). **Authentication Gate for Durable Bans:** Durable peer/IP bans or cross-session reputation penalties MAY be applied **only** on sessions with verified peer identity (or authenticated origin proof); on unauthenticated opportunistic public-peer KEM sessions (§3.2), `#86` MUST restrict invalid-signature enforcement to connection-local discard and disconnect (never durable peer/IP bans), preventing an active inline MITM from corrupting relayed signatures to induce lasting eclipse/partition bans against honest peers.

---

### 3.5 Explicit Pre-Mainnet Trade-Off Quarantine (Intentionally NOT Decided Here)

To keep Phase 0 / Testnet v0 free of premature trade-off lock-ins, this RFC **explicitly leaves open trade-off items deferred** for independent benchmarking and Pre-Mainnet Gate review:

| Item | Current Baseline / Tracking | Status & Why Excluded From This Zero-Downside RFC |
| --- | --- | --- |
| Declarative `0x01 ThresholdMultisig`, `0x02 DelayedVault`, `0x03 HashTimeLock` | [`wave2-tier1-consensus.md`](../specs/wave2-tier1-consensus.md) §7, `#105` F1 & F15 | Requires `§8(a)` `G1`/`G2` Lean specs & proofs before Mainnet admission (including `0x03` hash choice) |
| Optional `+32 B` `chain_mmr_root` (`0x05`) | [`#72`](https://github.com/post-quantum-reserve/core/issues/72) Decision 1, `wave2` §7 | Trade-off between `+32 B` header (`+22.2%` header growth) + `ChainHistoryMmrSpec.lean` proof complexity vs. `< 50 KB` SPV proofs |
| Category-5 Cold Vault `SLH-DSA-SHAKE-256s` | [`#72`](https://github.com/post-quantum-reserve/core/issues/72) Decision 2 | `29,792 B` sigs (`~3.8×` larger than `128s`); default-rejected unless quantified multi-target bounds justify it |
| Consensus UTXO root | [`wave2-tier1-consensus.md`](../specs/wave2-tier1-consensus.md) §1 (`W2-A`), [`comparative-chain-canvass.md`](../../docs/comparative-chain-canvass.md) | **Already closed (permanently rejected)** in `wave2` §1 `W2-A` (ratified Testnet v0 target specification; consensus admission remains gated on §8(a)); off-consensus HBM STARK/PIR options stay tracked in [`#104`](https://github.com/post-quantum-reserve/core/issues/104) |
| Mainnet `extra_sig_weight(scheme_id)` | [`#65`](https://github.com/post-quantum-reserve/core/issues/65), [`#85`](https://github.com/post-quantum-reserve/core/issues/85), `wave2` §7 | Must wait for measured commodity-CPU SIMD benchmarks |
| Public-peer PQ P2P KEM (`HQC-128` vs. `McEliece` vs. Zone-2 `ML-KEM-768`) | [`#86`](https://github.com/post-quantum-reserve/core/issues/86), `#105` F3 | Distinct handshake bandwidth / crate maturity / assumption trade-offs |
| Adding a 3rd live quantum beacon to genesis launch | `wave2` §6.1, [`#134`](https://github.com/post-quantum-reserve/core/discussions/134) | Mixing a 3rd mandatory live outage rule increases launch-abort odds, whereas `wave2` §6.1's Bitcoin PoW block hash is already Shor-safe |

---

## 4. Adversarial Threat Model & Trade-Offs

- **Adversary A4 (Quantum / Cryptanalytic) & RNG Backdoors:** Addition 1 preserves full `256-bit` widths on existing `wave2` §2.3 commitments (`128-bit` generic Grover preimage/second-preimage resistance, `~85.3-bit` BHT quantum collision query bound, and `[estimate]` `~128-bit` practical non-QRAM collision resistance). Addition 3 (`PQR-AE-SLH` + monotonic CSPRNG/TRNG/QRNG mixing + immutable single-`h_dev` volatile pin + volatile-only no-export handling of `h_dev`/`c_dev` + mandatory host `SLH-DSA.Verify` + mandatory host-assigned `pairing_handle` device-scope quarantine with lifetime cap `F_max` + WYSIWYS signer bounds, preimage authentication, bounded self-change verification, and sighash recomputation) closes direct single-sig `R`-channel and invalid trailing-byte exfiltration, bounds residual `R`-selection leakage under an honest verifying host and confidential transport via the visible post-challenge abort channel (`≤ log₂(attempts_i)` bits per broadcast signature; `≤ Σ_i log₂(attempts_i) ≤ F_max` bits over a paired device's lifetime across all keys), defeats `CVE-2026-3503` repeated-`(R, M)` glitch recovery, and stops host digest, bounds, change-path ransom, or network substitution without weakening randomness if an external QRNG fails.
- **P2P / Witness DoS (`Project Loupe` / `A3`):** Addition 4 eliminates `SLH-DSA.Verify` CPU cost on unbacked, missing-UTXO, immature, or mismatched-`locking_digest` inputs (`~3,893` compressions → RAM overlay lookup + `1` `SHA3-256`), tests accept-set equivalence against naive `UtxoIndex` application (`[tested]`, not `[proved]`) to prevent chained same-block or maturity edge-case divergence, enforces invalid-signature connection-local disconnect on committed inputs (restricting durable peer/IP bans to authenticated sessions so an on-path MITM on opportunistic KEM links cannot frame honest peers), eliminates `4 GiB` archive overflow risks, and keeps `TxWitness` pruning cheap.
- **What is sacrificed:** **Nothing in L1 consensus rules or Zone 1/2 dependencies.** Zone-2/Zone-3 components incur only minimal engineering requirements: transcript-bound handshake nonces/rekeying and differential accept-set equivalence tests in `#86`, two `SHA3-256` checks + one host-side `SLH-DSA.Verify` (`< 1 ms`) + immutable single-`h_dev` volatile pin + `pairing_handle` device-scope quarantine + bounded self-change-window checks in `#96`, and an explicit-`R` internal signer hook (`sign_with_explicit_r_internal`) verified across `preHash = pure` external ACVP groups and an independent `slh_sign_internal` reference oracle on the Zone-3 signer crate.

---

## 5. Verification Artifacts & Promotion Targets

- **Zero runtime/consensus code modified in this RFC PR** (pure specification proposal enabling clean multi-pass design review under [`AGENTS.md`](../../AGENTS.md) §1.7 before wiring into implementation issues).
- **Target Issues for Accepted Elements:**
  - Addition 1 & §3.3.4 tag reservation (`0x50..0x5F` for Zone-2/3 off-consensus tags; no `0x50..0x5F` tag may enter an L1 preimage) → [`wave2-tier1-consensus.md`](../specs/wave2-tier1-consensus.md) §2.3 / §4.4 & `CodecSpec.lean` ([`#87`](https://github.com/post-quantum-reserve/core/issues/87)) via a `spec-lock-approved` G1 PR under [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §8(a);
  - Additions 2 & 4 (handshake transcript requirements, `u64` archive/prunable `TxWitness`, chained-spend regression vector, `BurnData`-outpoint vector, and randomized accept-set equivalence suite) → `crates/node` requirements on [`#86`](https://github.com/post-quantum-reserve/core/issues/86);
  - Addition 3 (`preHash = pure` ACVP + `slh_sign_internal` differential `sign_with_explicit_r_internal` KAT suite, immutable `h_dev` pin + `pairing_handle` device-scope quarantine, and WYSIWYS `PQR-PSBT` bounds/network/key/bounded self-change-window checks) → [`#85`](https://github.com/post-quantum-reserve/core/issues/85) & [`#96`](https://github.com/post-quantum-reserve/core/issues/96) Deliverable 4.
