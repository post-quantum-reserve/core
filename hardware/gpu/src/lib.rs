//! Reference OpenCL kernel for the proof of work, `SHA3-256(0x07 ‖ BLAKE3(header))`
//! (`rfcs/specs/wave2-tier1-consensus.md` §2.2), and the host code that checks and times it.
//!
//! Nothing here decides consensus. [`pow_hash`] is the CPU reference that every result from a
//! device is compared with.

mod bench;
mod check;
mod device;

pub use bench::{bench, BenchReport, BENCH_TARGET};
pub use check::{self_check, CheckReport};
pub use device::{list_devices, DeviceInfo, Miner, HIT_CAPACITY};

/// Errors from the OpenCL driver, or a wrong answer from a device.
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Header length of wave 2.
pub const HEADER_BYTES: usize = 144;

/// Where the 64-bit little-endian counter sits in the header: the last 8 of the 32 nonce bytes.
pub const COUNTER_RANGE: std::ops::Range<usize> = 24..32;

/// The proof-of-work hash on the CPU, from the pinned `blake3` and `sha3` crates.
pub fn pow_hash(header: &[u8]) -> [u8; 32] {
    use sha3::Digest;
    let mut outer = sha3::Sha3_256::new();
    outer.update([0x07]);
    outer.update(blake3::hash(header).as_bytes());
    outer.finalize().into()
}

/// [`pow_hash`] of `header` with `counter` written into its nonce.
pub fn pow_hash_at(header: &[u8], counter: u64) -> [u8; 32] {
    let mut header = header.to_vec();
    header[COUNTER_RANGE].copy_from_slice(&counter.to_le_bytes());
    pow_hash(&header)
}
