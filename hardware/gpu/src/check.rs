//! Short, fixed-size comparison of a device with the CPU reference and the ChainSpec vectors.

use crate::{pow_hash_at, Miner, Result, HIT_CAPACITY};
use core_types::asert::expand;

/// The rows exported from `lean/consensus-rules/ConsensusRules/ChainSpec.lean`.
const CHAIN_VECTORS: &str = include_str!("../../../vectors/chain_vectors.json");

/// Counters per digest comparison.
const DIGESTS: usize = 1024;

/// What [`self_check`] compared. Every comparison matched, otherwise it returns an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckReport {
    /// Hashes compared bit for bit with the CPU.
    pub digests: usize,
    /// `pow` rows of `chain_vectors.json` whose verdict the kernel's comparison reproduced.
    pub chain_spec_rows: usize,
    /// Hand-made digest and target pairs, two for each byte of a 256-bit number and one equal.
    pub byte_pairs: usize,
    /// Counters for which `search` returned exactly the hits the CPU expects.
    pub searched: usize,
}

/// Compares `miner` with the CPU on a fixed set of under 100,000 hashes, about a second of
/// work even on a CPU driver.
pub fn self_check(miner: &Miner) -> Result<CheckReport> {
    let mut digests = 0;
    // Bit patterns first, then counters around each carry: into the high word, and at 2^64.
    for (seed, first) in [
        (0u8, 0u64),
        (1, u64::from(u32::MAX) - 511),
        (2, 0x0123_4567_89ab_cdef),
        (3, u64::MAX - 511),
    ] {
        let header = sample_header(miner.header_bytes(), seed);
        let got = miner.digests(&header, first, DIGESTS)?;
        for (i, digest) in got.iter().enumerate() {
            let counter = first.wrapping_add(i as u64);
            let want = pow_hash_at(&header, counter);
            if *digest != want {
                return Err(format!(
                    "wrong hash for header {seed}, counter {counter:#018x}: device {}, CPU {}",
                    hex(digest),
                    hex(&want)
                )
                .into());
            }
            digests += 1;
        }
    }
    Ok(CheckReport {
        digests,
        chain_spec_rows: check_chain_spec(miner)?,
        byte_pairs: check_byte_pairs(miner)?,
        searched: check_search(miner)?,
    })
}

/// Header `seed` 0 is the bytes 0, 1, 2, ...; the others are BLAKE3 output, so every bit varies.
fn sample_header(len: usize, seed: u8) -> Vec<u8> {
    if seed == 0 {
        return (0..len).map(|i| i as u8).collect();
    }
    let mut header = vec![0u8; len];
    for (i, chunk) in header.chunks_mut(32).enumerate() {
        let block = blake3::hash(&[seed, i as u8]);
        chunk.copy_from_slice(&block.as_bytes()[..chunk.len()]);
    }
    header
}

/// Replays the `pow` rows: `valid` is `digest <= expand(n_bits)` in the Lean specification.
fn check_chain_spec(miner: &Miner) -> Result<usize> {
    let doc: serde_json::Value = serde_json::from_str(CHAIN_VECTORS)?;
    if doc["schema"] != "chain_vectors/v1" {
        return Err("chain_vectors.json has an unknown schema".into());
    }
    let rows = doc["pow"].as_array().ok_or("no pow rows")?;
    let mut pairs = Vec::new();
    let mut want = Vec::new();
    for row in rows {
        let digest = unhex(row["digest"].as_str().ok_or("no digest")?)?;
        let n_bits = u32::try_from(row["n_bits"].as_u64().ok_or("no n_bits")?)?;
        let target = expand(n_bits).ok_or_else(|| format!("n_bits {n_bits:#x} has no target"))?;
        pairs.push((digest, target.to_be_bytes()));
        want.push(row["valid"].as_bool().ok_or("no verdict")?);
    }
    if !want.contains(&true) || !want.contains(&false) {
        return Err("the pow rows must hold both verdicts".into());
    }
    expect_verdicts(miner, &pairs, &want, "ChainSpec row")
}

/// Pairs that differ in one byte, while every less significant byte says the opposite.
fn check_byte_pairs(miner: &Miner) -> Result<usize> {
    let mut pairs = vec![([0x80; 32], [0x80; 32])];
    let mut want = vec![true];
    for i in 0..32 {
        let mut low = [0x80; 32];
        let mut high = [0x80; 32];
        (low[i], high[i]) = (0x7f, 0x80);
        low[i + 1..].fill(0xff);
        high[i + 1..].fill(0x00);
        pairs.extend([(low, high), (high, low)]);
        want.extend([true, false]);
    }
    expect_verdicts(miner, &pairs, &want, "byte pair")
}

fn expect_verdicts(
    miner: &Miner,
    pairs: &[([u8; 32], [u8; 32])],
    want: &[bool],
    what: &str,
) -> Result<usize> {
    let got = miner.compare(pairs)?;
    match got.iter().zip(want).position(|(g, w)| g != w) {
        Some(i) => Err(format!(
            "wrong verdict for {what} {i}: digest {}, target {}, expected {}",
            hex(&pairs[i].0),
            hex(&pairs[i].1),
            want[i]
        )
        .into()),
        None => Ok(want.len()),
    }
}

/// `search` must return exactly the counters whose CPU hash meets the target. The targets are
/// one of the hashes itself, so equality counts, and one less than it.
fn check_search(miner: &Miner) -> Result<usize> {
    const COUNT: u32 = 2048;
    let header = sample_header(miner.header_bytes(), 4);
    let first = u64::from(u32::MAX) - 1023;
    let hashes: Vec<(u64, [u8; 32])> = (0..u64::from(COUNT))
        .map(|i| (first + i, pow_hash_at(&header, first + i)))
        .collect();
    let mut sorted: Vec<[u8; 32]> = hashes.iter().map(|(_, hash)| *hash).collect();
    sorted.sort_unstable();

    let exact = sorted[99];
    let mut below = exact;
    for byte in below.iter_mut().rev() {
        let (value, borrow) = byte.overflowing_sub(1);
        *byte = value;
        if !borrow {
            break;
        }
    }
    for (target, hits) in [(exact, 100), (below, 99), ([0; 32], 0), ([0xff; 32], 2048)] {
        let want: Vec<u64> = hashes
            .iter()
            .filter(|(_, hash)| *hash <= target)
            .map(|(counter, _)| *counter)
            .collect();
        let got = miner.search(&header, &target, first, COUNT)?;
        if want.len() != hits || got != want {
            return Err(format!(
                "search with target {} returned {} hits, expected {hits}",
                hex(&target),
                got.len()
            )
            .into());
        }
    }

    // One hit more than fits must be reported, not dropped.
    let full = HIT_CAPACITY as u32;
    let all = miner.search(&header, &[0xff; 32], 0, full)?;
    if !all.into_iter().eq(0..u64::from(full)) {
        return Err("search lost a hit at full capacity".into());
    }
    match miner.search(&header, &[0xff; 32], 0, full + 1) {
        Err(e) if e.to_string().contains("only 4096 fit") => {}
        Err(e) => return Err(e),
        Ok(_) => return Err("search did not report hits beyond its capacity".into()),
    }

    // Offsets of more than 16 bits, in a batch that is not a round number.
    const WIDE: u32 = 70_001;
    let mut target = [0xff; 32];
    target[0] = 0x07; // one hash in 32
    let want: Vec<u64> = (first..first + u64::from(WIDE))
        .filter(|counter| pow_hash_at(&header, *counter) <= target)
        .collect();
    if want.is_empty() || miner.search(&header, &target, first, WIDE)? != want {
        return Err(format!("search over {WIDE} counters returned the wrong hits").into());
    }
    Ok(4 * COUNT as usize + WIDE as usize)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Result<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return Err(format!("expected 64 hex digits, got {text:?}").into());
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&text[2 * i..2 * i + 2], 16)?;
    }
    Ok(out)
}
