//! Measures the hash rate of `search`, and checks while measuring that the work was done.

use crate::{pow_hash_at, Miner, Result};
use std::time::{Duration, Instant};

/// Numbers below 2^232: one hash in 2^24 meets it. Every hit is recomputed on the CPU, and the
/// number of hits must fit the number of hashes claimed.
pub const BENCH_TARGET: [u8; 32] = {
    let mut target = [0xff; 32];
    target[0] = 0;
    target[1] = 0;
    target[2] = 0;
    target
};

/// Wanted duration of one kernel run. Long enough that starting it costs little, and short enough
/// for the time limit that desktop systems put on a card that also drives a screen.
const RUN_TIME: Duration = Duration::from_millis(200);

/// Largest single run. [`BENCH_TARGET`] gives about 64 hits in it, far below the capacity.
const MAX_RUN: u32 = 1 << 30;

#[derive(Clone, Copy, Debug)]
pub struct BenchReport {
    pub hashes: u64,
    pub elapsed: Duration,
    pub hits: u64,
    pub run_size: u32,
}

impl BenchReport {
    pub fn gigahashes_per_second(&self) -> f64 {
        self.hashes as f64 / self.elapsed.as_secs_f64() / 1e9
    }
}

/// Runs `search` for at least `duration`, starting with runs of `first_run` hashes and doubling
/// them until one takes [`RUN_TIME`]. Those warm-up runs are not counted.
pub fn bench(
    miner: &Miner,
    target: &[u8; 32],
    first_run: u32,
    duration: Duration,
) -> Result<BenchReport> {
    let header: Vec<u8> = (0..miner.header_bytes()).map(|i| i as u8).collect();
    let mut next = 0u64;
    let mut run = |size: u32| -> Result<(Duration, Vec<u64>)> {
        let start = Instant::now();
        let hits = miner.search(&header, target, next, size)?;
        next += u64::from(size);
        Ok((start.elapsed(), hits))
    };

    let mut run_size = first_run;
    if !duration.is_zero() {
        loop {
            // A driver may compile at the first launch of a size, so only the second is timed.
            run(run_size)?;
            if run(run_size)?.0 >= RUN_TIME || run_size > MAX_RUN / 2 {
                break;
            }
            run_size *= 2;
        }
    }

    let mut counters = Vec::new();
    let mut hashes = 0u64;
    let start = Instant::now();
    let elapsed = loop {
        counters.extend(run(run_size)?.1);
        hashes += u64::from(run_size);
        let elapsed = start.elapsed();
        if elapsed >= duration {
            break elapsed;
        }
    };

    for counter in &counters {
        if pow_hash_at(&header, *counter) > *target {
            return Err(format!("the device returned a false hit, counter {counter:#x}").into());
        }
    }
    let hits = counters.len() as u64;
    if !plausible(hits, hashes, target) {
        return Err(format!("{hits} hits do not fit {hashes} hashes: work was skipped").into());
    }
    Ok(BenchReport {
        hashes,
        elapsed,
        hits,
        run_size,
    })
}

/// Whether `hits` lies within six standard deviations of what `hashes` random hashes give, plus
/// a margin of 20 for the long upper tail when few hits are expected.
pub fn plausible(hits: u64, hashes: u64, target: &[u8; 32]) -> bool {
    let share = target
        .iter()
        .rev()
        .fold(0.0, |acc, byte| (acc + f64::from(*byte)) / 256.0);
    let expected = hashes as f64 * share;
    (hits as f64 - expected).abs()
        <= 6.0 * expected.sqrt() + if expected < 40.0 { 20.0 } else { 0.0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hit_counts_must_fit_the_work() {
        // 2^34 hashes at one in 2^24 give 1,024 hits, with a standard deviation of 32.
        let hashes = 1u64 << 34;
        assert!(plausible(1024, hashes, &BENCH_TARGET));
        assert!(plausible(1024 - 191, hashes, &BENCH_TARGET));
        assert!(!plausible(1024 - 193, hashes, &BENCH_TARGET));
        assert!(!plausible(1024 + 193, hashes, &BENCH_TARGET));
        assert!(!plausible(0, hashes, &BENCH_TARGET));
        // A short run may see no hit.
        assert!(plausible(0, 4096, &BENCH_TARGET));
        assert!(!plausible(30, 4096, &BENCH_TARGET));
    }
}
