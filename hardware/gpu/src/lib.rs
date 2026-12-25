//! Reference OpenCL kernel for the proof of work,
//! `SHA3-256(0x07 ‖ BLAKE3(header) ‖ header[0..32] ‖ SHA3-256(0x08 ‖ header[32..]))`
//! (`rfcs/specs/wave2-tier1-consensus.md` §2.2), and the host code that checks and times it.
//!
//! Nothing here decides consensus. [`pow_hash`] is the CPU reference that every result from a
//! device is compared with.

mod bench;
mod check;
mod device;

pub use bench::{bench, plausible, BenchReport, BENCH_TARGET};
pub use check::{self_check, CheckReport};
pub use device::{list_devices, DeviceInfo, Miner, HIT_CAPACITY};

/// Errors from the OpenCL driver, or a wrong answer from a device.
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// Set by hosted machines on which `AGENTS.md` section 3, item 5 rules out long hashing.
const HOSTED: [&str; 3] = ["CI", "GITHUB_ACTIONS", "CODESPACES"];

/// An error if this looks like a hosted machine, where nothing may mine or measure for long.
pub fn refuse_hosted_machine() -> Result<()> {
    match HOSTED.iter().find(|name| std::env::var_os(name).is_some()) {
        Some(name) => Err(format!(
            "{name} is set, so this looks like a hosted machine. Run this on hardware you own or \
             control (AGENTS.md section 3, item 5)."
        )
        .into()),
        None => Ok(()),
    }
}

/// Header length of wave 2.
pub const HEADER_BYTES: usize = 144;

/// Where the 64-bit little-endian counter sits in the header: the last 8 of the 32 nonce bytes.
pub const COUNTER_RANGE: std::ops::Range<usize> = 24..32;

/// The proof-of-work hash on the CPU, from the pinned `blake3` and `sha3` crates. Panics if the
/// header is shorter than its 32-byte nonce.
pub fn pow_hash(header: &[u8]) -> [u8; 32] {
    use sha3::Digest;
    let mut outer = sha3::Sha3_256::new();
    outer.update([0x07]);
    outer.update(blake3::hash(header).as_bytes());
    outer.update(&header[..32]);
    outer.update(pow_context(header));
    outer.finalize().into()
}

/// The context of [`pow_hash`], `SHA3-256(0x08 ‖ header[32..])`: every field but the nonce. The
/// host computes it once for all counters of a run. Panics if the header is shorter than its
/// 32-byte nonce.
pub fn pow_context(header: &[u8]) -> [u8; 32] {
    use sha3::Digest;
    let mut context = sha3::Sha3_256::new();
    context.update([0x08]);
    context.update(&header[32..]);
    context.finalize().into()
}

/// [`pow_hash`] of `header` with `counter` written into its nonce.
pub fn pow_hash_at(header: &[u8], counter: u64) -> [u8; 32] {
    let mut header = header.to_vec();
    header[COUNTER_RANGE].copy_from_slice(&counter.to_le_bytes());
    pow_hash(&header)
}
