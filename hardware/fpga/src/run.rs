//! What the program does with a card: check it, measure it, or mine on the test network.

use crate::{Job, Link, Port, Result};
use core_types::Hash32;
use node_rpc::client::call;
use node_rpc::hex::Hex;
use pow_gpu::{plausible, BENCH_TARGET, COUNTER_RANGE, HEADER_BYTES};
use serde::Deserialize;
use serde_json::json;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Compares the card with the CPU. For several headers, the CPU finds the smallest hash of the first
/// `tries` counters. With that hash as the target, the first hit must be exactly that counter. With a
/// target one below it, none of those counters may be a hit.
///
/// Returns the number of headers.
pub fn check<P: Port>(link: &mut Link<P>, tries: u64) -> Result<usize> {
    // Counters that carry into the high word and that wrap at 2^64.
    let half = tries / 2;
    let firsts = [
        0,
        u64::from(u32::MAX) - half,
        0x0123_4567_89ab_cdef,
        u64::MAX - half,
    ];
    for (seed, first) in (0u8..).zip(firsts) {
        let mut header: [u8; HEADER_BYTES] =
            std::array::from_fn(|i| (i as u8).wrapping_mul(2 * seed + 1) ^ seed);
        header[COUNTER_RANGE].copy_from_slice(&first.to_le_bytes());
        let mut job = Job {
            header,
            target: [0; 32],
        };
        let hashes = (0..tries).map(|i| first.wrapping_add(i));
        let (smallest, counter) = hashes
            .map(|counter| (job.hash_at(counter), counter))
            .min()
            .ok_or("no counters to check")?;

        // A job without hits empties the line, so that the card holds the first hit of the next one.
        link.load(&job)?;
        job.target = smallest;
        link.load(&job)?;
        let hit = link.next_hit(Duration::from_secs(2))?;
        if hit.map(|hit| hit.counter) != Some(counter) {
            return Err(format!("the card missed counter {counter:#x}, header {seed}").into());
        }

        job.target = [0; 32];
        link.load(&job)?;
        job.target = one_less(smallest);
        link.load(&job)?;
        // `next_hit` refuses a hit above the target, so it finds any of those counters.
        link.next_hit(Duration::from_millis(100))?;
    }
    link.load(&Job {
        header: [0; HEADER_BYTES],
        target: [0; 32],
    })?;
    Ok(firsts.len())
}

fn one_less(mut number: [u8; 32]) -> [u8; 32] {
    for byte in number.iter_mut().rev() {
        let borrow = *byte == 0;
        *byte = byte.wrapping_sub(1);
        if !borrow {
            break;
        }
    }
    number
}

#[derive(Clone, Copy, Debug)]
pub struct BenchReport {
    /// Counters between the first and the last hit.
    pub hashes: u64,
    pub elapsed: Duration,
    pub hits: u64,
}

impl BenchReport {
    pub fn gigahashes_per_second(&self) -> f64 {
        self.hashes as f64 / self.elapsed.as_secs_f64() / 1e9
    }
}

/// Measures the rate from the counters of the hits and the times they arrive, at one hit in 2^24
/// hashes. The number of hits must fit the number of hashes, so a card that skips counters fails.
pub fn bench<P: Port>(link: &mut Link<P>, duration: Duration) -> Result<BenchReport> {
    let job = Job {
        header: std::array::from_fn(|i| {
            if COUNTER_RANGE.contains(&i) {
                0
            } else {
                i as u8
            }
        }),
        target: BENCH_TARGET,
    };
    link.load(&job)?;
    let mut samples = Vec::new();
    let start = Instant::now();
    while start.elapsed() < duration {
        if let Some(hit) = link.next_hit(Duration::from_secs(5))? {
            if hit.others_lost {
                return Err("the card is too fast for the serial line: hits were dropped".into());
            }
            samples.push((start.elapsed(), job.offset(hit.counter)));
        }
    }
    link.load(&Job {
        target: [0; 32],
        ..job
    })?;
    report(&samples)
}

fn report(samples: &[(Duration, u64)]) -> Result<BenchReport> {
    let (Some(first), Some(last)) = (samples.first(), samples.last()) else {
        return Err("the card reported no hit".into());
    };
    let mut counters: Vec<u64> = samples.iter().map(|s| s.1).collect();
    counters.sort_unstable();
    counters.dedup();
    if counters.len() != samples.len() {
        return Err("the card reported a counter twice".into());
    }
    // The first hit starts the clock, so it is not counted.
    let hits = samples.len() as u64 - 1;
    if hits < 30 {
        return Err(format!("{hits} hits are too few to measure a rate. Measure longer.").into());
    }
    let hashes = last.1.saturating_sub(first.1);
    if !plausible(hits, hashes, &BENCH_TARGET) {
        return Err(format!("{hits} hits do not fit {hashes} hashes: work was skipped").into());
    }
    Ok(BenchReport {
        hashes,
        elapsed: last.0 - first.0,
        hits,
    })
}

#[derive(Deserialize)]
struct Template {
    height: u64,
    target: Hex<Hash32>,
    block: Hex<Vec<u8>>,
}

#[derive(Deserialize)]
struct Submitted {
    status: String,
}

/// Mines `count` blocks for a node on this computer, which pay to `locking_digest`. It asks for a new
/// template every `refresh`, because the time, the transactions or the parent may have changed.
/// Returns the height of the last block.
pub fn mine<P: Port>(
    link: &mut Link<P>,
    node: SocketAddr,
    locking_digest: Hash32,
    count: u64,
    refresh: Duration,
) -> Result<Option<u64>> {
    let payee = json!({ "locking_digest": Hex(locking_digest) });
    let mut height = None;
    let mut mined = 0;
    while mined < count {
        let template: Template = call(node, "getblocktemplate", &payee)?;
        let mut block = template.block.0;
        let header = block
            .first_chunk::<HEADER_BYTES>()
            .ok_or("the node gave a block without a header")?;
        let job = Job {
            header: *header,
            target: template.target.0,
        };
        link.load(&job)?;
        let Some(hit) = link.next_hit(refresh)? else {
            continue;
        };
        block[COUNTER_RANGE].copy_from_slice(&hit.counter.to_le_bytes());
        let block = json!({ "block": Hex(block) });
        let submitted: Submitted = call(node, "submitblock", &block)?;
        match submitted.status.as_str() {
            "active" => {
                mined += 1;
                height = Some(template.height);
            }
            // Another block came first.
            "side_branch" => {}
            status => return Err(format!("the node says that the block is {status}").into()),
        }
    }
    Ok(height)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_less_borrows() {
        let mut number = [0; 32];
        number[29] = 1;
        let mut less = [0; 32];
        less[30] = 0xff;
        less[31] = 0xff;
        assert_eq!(one_less(number), less);
    }

    #[test]
    fn a_rate_needs_enough_hits_without_gaps() {
        // One hit in 2^24 hashes and 100 ms: 0.16777216 GH/s.
        let sample = |i: u64| (Duration::from_millis(500 + 100 * i), 7 + (i << 24));
        let steady: Vec<_> = (0..=100).map(sample).collect();
        let r = report(&steady).unwrap();
        assert_eq!((r.hits, r.hashes), (100, 100 << 24));
        assert!((r.gigahashes_per_second() - 0.167_772_16).abs() < 1e-12);

        assert!(report(&steady[..30]).is_err(), "too few");
        assert!(report(&[]).is_err());
        // Every second counter is skipped: half the hits for the same counters.
        let skipped: Vec<_> = (0..=200).step_by(2).map(sample).collect();
        assert!(skipped.len() == 101 && report(&skipped).is_err());
        let mut twice = steady.clone();
        twice[50].1 = twice[49].1;
        assert!(report(&twice).is_err());
    }
}
