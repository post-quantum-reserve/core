//! How much hashing SLH-DSA-128s verification takes, for the 264-signature
//! block benchmark (#65, `BENCHMARKS.md`).
//!
//! Verification time is almost all hashing, and most of the hashing is the
//! WOTS+ chains: Algorithm 5 runs `w - 1 - digit` steps on each of the 35
//! chains of each of the 7 layers, so a layer whose digits are small costs the
//! most. The other hash calls are the same for every signature. The benchmark
//! verifies random signatures, which do far less than the worst case. These
//! tests pin the worst case and the average from the parameters by hand-worked
//! arithmetic, and check the average against the chain steps of real
//! signatures from both crates, counted by the model in `support/slh_model.rs`.

use crypto_diff::slh_dsa::{sha2_128s, shake_128s};

#[path = "support/slh_model.rs"]
mod model;
use model::{Set, LEN1, LGW, W};

/// The chain steps of the three checksum chains for a layer whose 32 message
/// chains take `msg_steps` steps (FIPS 205 Algorithm 7 steps 1 to 7). The
/// checksum is the sum of `w - 1 - digit`, which is `msg_steps` itself,
/// shifted left by 4 bits and split into base-16 digits, of which the first
/// three are signed.
fn checksum_steps(msg_steps: u32) -> u32 {
    let csum = msg_steps << ((8 - (3 * LGW) % 8) % 8);
    [12, 8, 4]
        .iter()
        .map(|shift| W as u32 - 1 - ((csum >> shift) & 0xf))
        .sum()
}

/// Every value of `msg_steps` from 0 to 32 * 15 occurs for some digest.
fn max_layer_steps() -> u32 {
    (0..=(LEN1 as u32 * 15))
        .map(|s| s + checksum_steps(s))
        .max()
        .unwrap()
}

/// The exact distribution of one layer's chain steps when its 32 message
/// digits are uniform and independent: entry `s` is the chance that the layer
/// takes `s` steps, message and checksum chains together.
fn layer_dist() -> Vec<f64> {
    let mut msg = vec![1.0f64];
    for _ in 0..LEN1 {
        let mut next = vec![0.0; msg.len() + 15];
        for (s, p) in msg.iter().enumerate() {
            for d in 0..16 {
                next[s + d] += p / 16.0;
            }
        }
        msg = next;
    }
    let mut layer = vec![0.0; max_layer_steps() as usize + 1];
    for (s, p) in msg.iter().enumerate() {
        layer[(s as u32 + checksum_steps(s as u32)) as usize] += p;
    }
    layer
}

/// The mean chain steps of one layer.
fn mean_layer_steps() -> f64 {
    layer_dist()
        .iter()
        .enumerate()
        .map(|(s, p)| p * s as f64)
        .sum()
}

/// The expected chain steps of the slowest of `tries` independent layers,
/// and its median: what `Signer::sign_slow` gets by trying `tries` siblings.
fn best_of_layer_steps(tries: u32) -> (f64, u32) {
    let mut cdf = 0.0f64;
    let mut mean = 0.0;
    let mut median = None;
    for (s, p) in layer_dist().iter().enumerate() {
        let below = cdf.powf(f64::from(tries));
        cdf += p;
        let upto = cdf.min(1.0).powf(f64::from(tries));
        mean += (upto - below) * s as f64;
        if median.is_none() && upto >= 0.5 {
            median = Some(s as u32);
        }
    }
    (mean, median.unwrap())
}

/// SHA-256 compressions to verify one SHA2-128s signature with a 32-byte
/// message and empty context, with the `PK.seed` block precomputed (one
/// compression per key, not counted). F and H fit one block after it: 22-byte
/// address plus 16 or 32 bytes. T_len hashes 22 + 35 * 16 = 582 bytes (10
/// blocks with padding), T_k 22 + 14 * 16 = 246 (4 blocks). H_msg is
/// MGF1-SHA-256 of SHA-256(R || PK.seed || PK.root || M'): 2 compressions for
/// the 82-byte inner input and 2 for the one MGF1 block (68 bytes).
///
/// fips205 0.5.0 does not precompute that block: it hashes `PK.seed` again in
/// every F, H and T_l call, so each of the 253 calls outside the chains and
/// each chain step costs one compression more (7,716 in the worst case, 4,316
/// on average, ratio 1.788). slh-dsa 0.2.0 precomputes it.
fn sha2_compressions(layer_steps: u32) -> u32 {
    let h_msg = 2 + 2;
    let fors = 14 + 14 * 12 + 4;
    let layer = 10 + 9; // T_len, then 9 H up the XMSS tree
    h_msg + fors + 7 * layer + layer_steps
}

/// Keccak-f permutations to verify one SHAKE-128s signature (rate 136 bytes,
/// at least one padding byte). F and H: 16 + 32 + 16 or 32 bytes, 1 each.
/// T_len: 16 + 32 + 560 = 608 bytes, 5. T_k: 16 + 32 + 224 = 272 bytes, 3.
/// H_msg: 16 + 16 + 16 + 34 = 82 bytes in, 30 out, 1.
fn shake_permutations(layer_steps: u32) -> u32 {
    let h_msg = 1;
    let fors = 14 + 14 * 12 + 3;
    let layer = 5 + 9;
    h_msg + fors + 7 * layer + layer_steps
}

#[test]
fn worst_and_mean_work_from_the_parameters() {
    // All 32 message digits 0 gives 480 steps, and its checksum 480 << 4 =
    // 0x1E00 signs the digits 1, 14, 0: 14 + 1 + 15 = 30 more. No digest does
    // more than 510 in a layer.
    assert_eq!(checksum_steps(480), 30);
    assert_eq!(max_layer_steps(), 510);
    assert_eq!(sha2_compressions(7 * 510), 3893);
    assert_eq!(shake_permutations(7 * 510), 3854);

    let mean = mean_layer_steps();
    assert!((mean - 267.12).abs() < 0.01, "mean {mean}");
    let sha2_mean = f64::from(sha2_compressions(0)) + 7.0 * mean;
    let shake_mean = f64::from(shake_permutations(0)) + 7.0 * mean;
    // The figures BENCHMARKS.md scales the measured times by.
    assert_eq!(format!("{sha2_mean:.0} {shake_mean:.0}"), "2193 2154");
    assert_eq!(
        format!("{:.3} {:.3}", 3893.0 / sha2_mean, 3854.0 / shake_mean),
        "1.775 1.789"
    );

    // fips205 SHA2 pays one compression more per call outside the chains
    // (253) and per chain step.
    let fips_sha2 = |steps: f64| f64::from(sha2_compressions(0) + 253) + 2.0 * steps;
    let fips_mean = fips_sha2(7.0 * mean);
    assert_eq!(fips_sha2(7.0 * 510.0), 7716.0);
    assert_eq!(
        format!("{fips_mean:.0} {:.3}", 7716.0 / fips_mean),
        "4316 1.788"
    );

    // Slow signatures (BENCHMARKS.md): the expected and median steps of the
    // best of 2^k layers, and the work of a signature whose 7 layers each
    // take the expected best of 2^16.
    let best: Vec<String> = [12, 16, 20, 24]
        .iter()
        .map(|k| {
            let (e, m) = best_of_layer_steps(1 << k);
            format!("{e:.1}/{m}")
        })
        .collect();
    assert_eq!(best.join(" "), "365.0/360 379.8/375 392.7/390 405.2/405");
    let (slow, _) = best_of_layer_steps(1 << 16);
    let slow_sha2 = f64::from(sha2_compressions(0)) + 7.0 * slow;
    let slow_shake = f64::from(shake_permutations(0)) + 7.0 * slow;
    let slow_fips = fips_sha2(7.0 * slow);
    assert_eq!(
        format!("{slow_sha2:.0} {slow_shake:.0} {slow_fips:.0}"),
        "2981 2942 5893"
    );
    assert_eq!(
        format!(
            "{:.2} {:.2} {:.2}",
            slow_sha2 / sha2_mean,
            slow_shake / shake_mean,
            slow_fips / fips_mean
        ),
        "1.36 1.37 1.37"
    );
    assert_eq!(
        format!(
            "{:.2} {:.2} {:.2}",
            3893.0 / slow_sha2,
            3854.0 / slow_shake,
            7716.0 / slow_fips
        ),
        "1.31 1.31 1.31"
    );
}

#[test]
fn real_signatures_do_about_the_mean_work() {
    let count = 6u8;
    for set in [Set::Sha2, Set::Shake] {
        let mut total = 0u32;
        for i in 0..count {
            let seed = [i ^ set.scheme_id(); 16];
            let msg = [0x5a ^ i; 32];
            let mprime = [&[0u8, 0][..], &msg].concat();
            let (pk, sig) = match set {
                Set::Sha2 => {
                    let (pk, sk) = sha2_128s::keygen(&seed, &[1; 16], &[2; 16]);
                    (pk, sha2_128s::sign_slh(&sk, &msg, b"", None))
                }
                Set::Shake => {
                    let (pk, sk) = shake_128s::keygen(&seed, &[1; 16], &[2; 16]);
                    (pk, shake_128s::sign_slh(&sk, &msg, b"", None))
                }
            };
            let ((ok, steps), work) =
                model::hash_work(|| model::wots_steps(set, &pk, &mprime, &sig));
            assert!(ok, "the model rejects a crate signature");
            total += steps;
            // The model counts the steps as its chains run, and the hash work
            // from the lengths of the inputs it hashes. Each layer's steps
            // must split as the checksum rule says, and the work must be what
            // the hand count above gives for those steps.
            for layer in model::layer_steps(set, &pk, &mprime, &sig) {
                assert_eq!(layer.chain, layer.message + checksum_steps(layer.message));
                assert!(layer.chain <= max_layer_steps());
            }
            let expected = match set {
                Set::Sha2 => sha2_compressions(steps),
                Set::Shake => shake_permutations(steps),
            };
            assert_eq!(work, u64::from(expected), "{set:?}");
        }
        // 42 layers; one layer's steps have a standard deviation near 26, so
        // the mean of 42 is within 25 of 267.12 except with odds far below
        // one in a million. The signatures are deterministic, so the test is too.
        let mean = f64::from(total) / f64::from(7 * u32::from(count));
        assert!((mean - mean_layer_steps()).abs() < 25.0, "{set:?}: {mean}");
    }
}

/// The smallest chain steps of the 7 layers of a signature, and their total.
fn layer_steps(set: Set, pk: &[u8], mprime: &[u8], sig: &[u8]) -> (u32, u32) {
    let (ok, total) = model::wots_steps(set, pk, mprime, sig);
    assert!(ok, "the model rejects the signature");
    let min = model::layer_steps(set, pk, mprime, sig)
        .into_iter()
        .map(|l| l.chain)
        .min()
        .unwrap();
    (min, total)
}

#[test]
fn a_key_holder_can_make_slow_signatures() {
    // 2^12 tries per layer: the best of 4,096 layers takes 365 steps on
    // average, median 360 (`best_of_layer_steps`); a random layer averages 267.
    let tries = 1 << 12;
    for set in [Set::Sha2, Set::Shake] {
        let b = set.scheme_id();
        let signer = model::Signer::new(set, [0x11 ^ b; 16], [0x22 ^ b; 16]);
        let top = signer.top_tree();
        let pk = signer.pk();
        for i in 0..3u8 {
            let msg = [0xa5 ^ i; 32];
            let mprime = [&[0u8, 0][..], &msg].concat();
            let sig = signer.sign_slow(&mprime, &[i; 16], tries, &top);
            let (slh, fips) = match set {
                Set::Sha2 => (
                    sha2_128s::verify_slh(&pk, &msg, b"", &sig),
                    sha2_128s::verify_fips(&pk, &msg, b"", &sig),
                ),
                Set::Shake => (
                    shake_128s::verify_slh(&pk, &msg, b"", &sig),
                    shake_128s::verify_fips(&pk, &msg, b"", &sig),
                ),
            };
            assert!(slh && fips, "{set:?}: a crate rejects a slow signature");
            let (min, total) = layer_steps(set, &pk, &mprime, &sig);
            assert!(min >= 330, "{set:?}: a layer took only {min} steps");
            assert!(total >= 7 * 350, "{set:?}: {total} steps");
        }
    }
}
