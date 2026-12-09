# Tier T4 Executable Red-Team Break: Merkle Second-Preimage Forgery & Release-Mode `Mersenne31` Corruption in `crates/core-types` (`RFC-001` & `RFC-003`)

- **Target:** `crates/core-types/src/merkle.rs` & `crates/core-types/src/mersenne31.rs`
- **Reward Tier:** `T4 — Executable Red-Team Break`
- **PoC Suite:** `crates/core-types/tests/redteam_t4_core_types.rs`
- **Assisted-by:** Antigravity (Gemini)

## Summary of Executable Findings

1. **HIGH — Merkle Internal-Node & Empty-Proof Forgery (`crates/core-types/src/merkle.rs:24-39`):**
   - `verify_merkle_proof` hashes `leaf` directly inside the same domain as internal nodes (`hash(cur, sibling)`) and enforces neither leaf/node domain separation (RFC 6962 `0x00` vs `0x01`) nor expected tree depth.
   - As demonstrated deterministically in `merkle_verify_accepts_internal_node_and_empty_proof_forgery`:
     - Any internal node `n01 = hash(l0, l1)` is accepted as a valid "leaf" with a truncated proof `[n23]`;
     - The root itself (`proof = &[]`) is accepted as a valid leaf against `root` (CVE-2012-2459 / multi-depth Merkle ambiguity class).

2. **HIGH — Unchecked `u32` preconditions in `mersenne31` cause debug-mode node panics and silent `as u32` release-mode field corruption (`crates/core-types/src/mersenne31.rs:27-99`):**
   - All public arithmetic functions (`inv`, `add`, `sub`, `mul`, `neg`) accept raw unvalidated `u32` inputs guarded only by `debug_assert!`.
   - In debug builds, non-canonical inputs (`P`, `u32::MAX`) panic; in `--release` builds (`debug_assert!` compiled out), the exact same inputs silently break field laws:
     - `inv(P)` returns `Some(0)` even though `P ≡ 0 (mod P)` (`mul(P, 0) == 0 ≠ 1`);
     - `add(u32::MAX, u32::MAX)` computes `((2^33 - 2) - (2^31 - 1)) as u32` = `0x1_7FFF_FFFF as u32`, silently losing the carry bit above `2^32` and returning **`P` (`≡ 0 mod P`)** instead of **`2`** (`(2 * u32::MAX) % P`);
     - `neg(u32::MAX)` and `sub(0, u32::MAX)` silently return non-canonical `2^31 ≥ P`.

## Reproduction

```bash
cargo test -p core-types --test redteam_t4_core_types --locked
cargo test -p core-types --test redteam_t4_core_types --locked --release
```

## Minimal Hardening Recommendations

- Bind leaf hashing and internal-node hashing with distinct domain prefixes and verify explicit tree depth in `verify_merkle_proof` (mirroring a strengthened `MerkleSpec.lean` theorem when ratified).
- Expose a canonical `#[repr(transparent)] struct Mersenne31(u32)` newtype with checked/reducing constructors (`from_canonical(u32) -> Option<Self>`, `from_u32_mod(u32) -> Self`) so untrusted deserialized inputs can neither panic debug nodes nor silently corrupt release arithmetic via `as u32` truncation.
