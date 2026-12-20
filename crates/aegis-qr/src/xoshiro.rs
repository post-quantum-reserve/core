//! Xoshiro256** seeded from SHA-256, the PRNG of the BC-UR fountain-code
//! consensus stack (BCR-2024-001 §4). Encoder and decoder must agree on every
//! output bit, so this follows the reference arithmetic exactly, including the
//! IEEE-754 `f64` conversions.

use alloc::vec::Vec;
use sha2::{Digest, Sha256};

/// Xoshiro256** state.
#[derive(Clone, Debug)]
pub struct Xoshiro256 {
    s: [u64; 4],
}

impl Xoshiro256 {
    /// Seed from a SHA-256 digest, read as four big-endian `u64` words.
    pub fn from_digest(digest: &[u8; 32]) -> Self {
        let mut s = [0u64; 4];
        for (i, word) in s.iter_mut().enumerate() {
            let mut b = [0u8; 8];
            b.copy_from_slice(&digest[i * 8..i * 8 + 8]);
            *word = u64::from_be_bytes(b);
        }
        Xoshiro256 { s }
    }

    /// Seed from SHA-256 of `seed`.
    pub fn from_seed(seed: &[u8]) -> Self {
        let digest: [u8; 32] = Sha256::digest(seed).into();
        Self::from_digest(&digest)
    }

    /// Next raw output.
    pub fn next_u64(&mut self) -> u64 {
        let s = &mut self.s;
        let result = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s[1] << 17;
        s[2] ^= s[0];
        s[3] ^= s[1];
        s[1] ^= s[2];
        s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        result
    }

    /// `next / (u64::MAX + 1)`, nominally in [0, 1). The reference arithmetic
    /// returns exactly 1.0 for outputs of at least 2^64 - 1024 (those round
    /// to 2^64 in `f64`; the next value down is 2^64 - 2048), so every caller
    /// that turns it into an index clamps (see [`int_from_double`]).
    pub fn next_double(&mut self) -> f64 {
        // u64::MAX as f64 rounds to 2^64, and 2^64 + 1 is 2^64 again, exactly
        // as the reference's Double(UInt64.max) + 1.
        (self.next_u64() as f64) / (u64::MAX as f64 + 1.0)
    }

    /// Integer in `low..low + count`, by truncating `next_double() * count`.
    /// See [`int_from_double`] for the range when `low + count` overflows.
    pub fn next_int(&mut self, low: u64, count: u64) -> u64 {
        int_from_double(self.next_double(), low, count)
    }

    /// `count` pseudo-random bytes (each `next_int(0, 256)`).
    pub fn next_data(&mut self, count: usize) -> Vec<u8> {
        (0..count).map(|_| self.next_int(0, 256) as u8).collect()
    }
}

/// `low + trunc(d * count)`, clamped to `low + count - 1` for `count > 0`.
///
/// `next_double` can return exactly 1.0 (any output of at least
/// 2^64 - 1024 rounds to 2^64 in `f64`), and `d * count` for `d` just below
/// 1.0 can round up to `count`. Unclamped, either gives an index
/// one past the end. The clamp changes nothing else, so the published vectors
/// still hold.
///
/// The sum saturates at `u64::MAX`, so when `low + count - 1` exceeds it the
/// result stays at or above `low` rather than wrapping. Every caller in this
/// crate passes `low = 0`.
pub fn int_from_double(d: f64, low: u64, count: u64) -> u64 {
    let i = (d * count as f64) as u64;
    low.saturating_add(i.min(count.saturating_sub(1)))
}
