//! Differential cryptographic testing harness (ARCHITECTURE.md section 8(b)).
//!
//! This crate is deliberately isolated from the zero-dependency consensus and
//! benchmark crates (`core-types`, `pq-bench`): it exists only to cross-check
//! independent implementations of the standardized hash primitives the design
//! admits, so a silent divergence in any one of them fails CI instead of
//! reaching the wire.
//!
//! Implementations under test:
//! - SHA3-256 / SHAKE256: `libcrux-sha3` (Cryspen/CE Labs, whose README
//!   marks 0.0.13 "pre-verification") against RustCrypto `sha3`.
//! - SHA-256: `libcrux-sha2` against RustCrypto `sha2` and the clean-room
//!   `pq_bench::sha256::sha256`.
//! - BLAKE3: official `blake3` crate against `blake3_clean::hash`, written
//!   from the paper.
//!
//! The test suite in `tests/differential.rs` pins NIST known-answer values,
//! a deterministic differential corpus over every input length `0..=4096`,
//! and streaming/reset edge cases. See `README.md` for pinned versions and
//! feature-flag policy.

pub mod blake3_clean;
pub mod slh_dsa;

/// SHA3-256 via libcrux (one-shot).
pub fn sha3_256_libcrux(data: &[u8]) -> [u8; 32] {
    libcrux_sha3::sha256(data)
}

/// SHA3-256 via RustCrypto (one-shot).
pub fn sha3_256_rustcrypto(data: &[u8]) -> [u8; 32] {
    use sha3::Digest;
    sha3::Sha3_256::digest(data).into()
}

/// SHAKE256 with a 32-byte output via libcrux (one-shot).
pub fn shake256_32_libcrux(data: &[u8]) -> [u8; 32] {
    libcrux_sha3::shake256::<32>(data)
}

/// SHAKE256 with a 32-byte output via RustCrypto (one-shot).
pub fn shake256_32_rustcrypto(data: &[u8]) -> [u8; 32] {
    use shake::digest::{ExtendableOutput, Update, XofReader};
    let mut hasher = shake::Shake256::default();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize_xof().read(&mut out);
    out
}

/// SHA-256 via libcrux (one-shot).
pub fn sha256_libcrux(data: &[u8]) -> [u8; 32] {
    libcrux_sha2::sha256(data)
}

/// SHA-256 via RustCrypto (one-shot).
pub fn sha256_rustcrypto(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

/// SHA-256 via the clean-room pq-bench implementation (one-shot).
pub fn sha256_pq_bench(data: &[u8]) -> [u8; 32] {
    pq_bench::sha256::sha256(data)
}

/// BLAKE3 via the official blake3 crate (one-shot).
pub fn blake3_official(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

/// BLAKE3 via the implementation written from the paper (one-shot).
pub fn blake3_clean_room(data: &[u8]) -> [u8; 32] {
    blake3_clean::hash(data)
}
