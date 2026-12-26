//! Times the proof-of-work check of one header: `pow_hash` with the node's own hash functions, then
//! `pow_valid`. A fixed amount of work, under a second. It searches for nothing.
//!
//! `cargo run --release --locked -p node --example pow_check`

use std::hint::black_box;
use std::time::Instant;

use core_types::block::{pow_hash, pow_valid};
use core_types::codec::{BlockHeader, NBits, Timestamp};
use node::rules::{blake3, sha3};

const ROUNDS: usize = 11;
const HEADERS: u32 = 20_000;

fn main() {
    let mut header = BlockHeader {
        nonce: [0; 32],
        prev_hash: [1; 32],
        tx_merkle_root: [2; 32],
        witness_commitment_root: [3; 32],
        timestamp: Timestamp::new(1_800_000_000).unwrap(),
        n_bits: NBits::new(0x1d00_ffff).unwrap(),
    };
    let mut times: Vec<f64> = (0..ROUNDS)
        .map(|_| {
            let start = Instant::now();
            for n in 0..HEADERS {
                header.nonce[..4].copy_from_slice(&n.to_le_bytes());
                let header = black_box(&header);
                black_box(pow_valid(
                    &pow_hash(&sha3, &blake3, header),
                    header.n_bits.get(),
                ));
            }
            start.elapsed().as_secs_f64() * 1e6 / f64::from(HEADERS)
        })
        .collect();
    times.sort_by(f64::total_cmp);
    println!(
        "one proof-of-work check, {ROUNDS} rounds of {HEADERS}: median {:.2} us, fastest {:.2} us, slowest {:.2} us",
        times[ROUNDS / 2],
        times[0],
        times[ROUNDS - 1]
    );
}
