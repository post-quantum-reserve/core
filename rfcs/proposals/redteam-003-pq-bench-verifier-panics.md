# Tier T4 Executable Red-Team Break: Verifier Panics & 12-Bit Key-Reuse Collisions in `crates/pq-bench` (`RFC-003`)

- **Target:** `crates/pq-bench/src/schemes.rs` (merged in PR #19 for `RFC-003`)
- **Reward Tier:** `T4 — Executable Red-Team Break`
- **PoC Suite:** `crates/pq-bench/tests/redteam_t4_pq_bench.rs`
- **Assisted-by:** Antigravity (Gemini)

## Summary of Executable Findings

All four vulnerabilities below are reproduced deterministically by `cargo test -p pq-bench --test redteam_t4_pq_bench` in **both** debug and `--release` builds:

1. **HIGH — Unchecked `usize` overflow in `XmssKeypair::verify` panics on a 4-byte signature in both debug and `--release` (`schemes.rs:534-550`):**
   - `let expected = 4 + N + wots_len + height * N;` uses wrapping/unchecked arithmetic.
   - For `height = (usize::MAX / 32) - 67` on 64-bit targets, `2180 + height * 32` equals `2^64 + 4`.
   - In debug builds, `expected` panics with arithmetic overflow; in `--release` builds, `expected` wraps modulo `2^64` to **`4`**, so a 4-byte `sig = [0; 4]` passes `sig.len() != expected`, passes `leaf_idx >= (1usize << height)`, and panics at `&sig[4..4 + N]` — crashing any verifier node or harness given an untrusted height parameter.

2. **HIGH — Shift overflow (`1usize << height`) in `XmssKeypair::verify` for `height >= 64` (`schemes.rs:546`):**
   - `if (leaf_idx as usize) >= (1usize << height)` panics in debug mode at `height = 64` and silently wraps the shift amount mod 64 in `--release` (`1usize.wrapping_shl(64) == 1`), causing valid indices `>= 1` to fail silently.

3. **MEDIUM/HIGH — Public `WotsKeypair::{keygen, verify}` panic or enter an unbounded release loop on invalid Winternitz parameter `w` (`schemes.rs:285, 321-331, 389-419`):**
   - `WotsKeypair::verify(&pk, msg, sig, 8)` panics inside `wots_digits` instead of returning `false`.
   - `WotsKeypair::keygen(&seed, 0)` underflows `w - 1` in `wots_pk_root`: debug builds panic immediately, while `--release` builds wrap `0usize - 1` to **`usize::MAX`**, causing `wots_chain` to loop for $2^{64}-1$ SHA-256 evaluations (an unbounded CPU hang/DoS).
   - `WotsKeypair::keygen(&seed, 4)` silently succeeds using a mismatched 34-chain layout (`if w == 16 { 67 } else { 34 }`), and then panics unconditionally when `sign()` is called.

4. **MEDIUM — `SlhStyleKeypair` 12-bit hypertree space triggers birthday key-reuse collisions within `< 100` messages (`schemes.rs:617-631`):**
   - Although `hash_msg_to_indices` computes `d2 = sha256(&d1)` to obtain 64 bytes (`bits[0..64]`), only 12 bits (`tree_idx` 6 bits, `leaf_idx` 6 bits = 4,096 slots) are used to select the FORS + Layer-0 WOTS+ keypair, leaving `d2` unused.
   - Our PoC finds two distinct valid messages whose public signatures share byte-for-byte identical Layer-0 and Layer-1 Merkle authentication paths (`sig[5312..5504]` and `sig[7648..7840]`) within 1,000 deterministic messages, proving one-time FORS/WOTS+ instance reuse even under deterministic randomized hashing.

## Reproduction

```bash
cargo test -p pq-bench --test redteam_t4_pq_bench --locked
cargo test -p pq-bench --test redteam_t4_pq_bench --locked --release
```

## Minimal Hardening Recommendations

- Replace `expected = 4 + N + wots_len + height * N` with `checked_mul`/`checked_add`, guard `height >= usize::BITS as usize` (or cap `height <= 31`), and return `false` on malformed/unsupported `height` or `w` instead of panicking in `verify`.
- Validate `matches!(w, 16 | 256)` in `WotsKeypair::keygen` (returning `Result` / `Option`) so invalid keypairs cannot be constructed.
- Keep `crates/pq-bench` explicitly documented as non-production and widen hypertree height (per NIST FIPS 205) for any `RFC-003` protocol crate.
