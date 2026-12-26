//! The trial verifier against the vectors of `crypto-diff` and against the `slh-dsa` crate, which
//! the node uses.

use crypto_diff::slh_dsa::{sha2_128s, shake_128s};
use slh_verify::hashes::{verify_sha2_128s, verify_shake_128s};
use slh_verify::{verify, verify_internal, Hashes, Node, FORS_TREES, WOTS_CHAINS};

#[path = "support/hashes.rs"]
mod hashes;
use hashes::{Sha256Crate, Shake256Crate};

type Sha2 = slh_verify::hashes::Sha2<Sha256Crate>;
type Shake = slh_verify::hashes::Shake<Shake256Crate>;
type Verify = fn(&[u8; 32], &[u8; 32], &[u8; 7856]) -> bool;

#[allow(dead_code)]
#[path = "../../crypto-diff/tests/fixtures/slh_dsa_acvp.rs"]
mod acvp;

const ONE_CHECK: &str = include_str!("../../crypto-diff/tests/fixtures/slh_dsa_one_check.vec");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// `slh_verify` (Algorithm 24) with the two checks that the types leave to the caller.
fn accepts(sha2: bool, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig), Ok(ctx_len)) = (pk.try_into(), sig.try_into(), u8::try_from(ctx.len()))
    else {
        return false;
    };
    let m = [&[0, ctx_len], ctx, msg].concat();
    if sha2 {
        verify_internal::<Sha2>(pk, &m, sig)
    } else {
        verify_internal::<Shake>(pk, &m, sig)
    }
}

#[test]
fn nist_vectors() {
    let mut verdicts = [0, 0];
    for (scheme, _, case, hash, pk, msg, ctx, sig, valid) in acvp::ACVP_SIGVER {
        if hash.is_empty() {
            let (pk, msg, ctx, sig) = (unhex(pk), unhex(msg), unhex(ctx), unhex(sig));
            assert_eq!(
                accepts(*scheme == 1, &pk, &msg, &ctx, &sig),
                *valid,
                "{case}"
            );
            verdicts[*valid as usize] += 1;
        }
    }
    assert!(verdicts[0] > 0 && verdicts[1] > 0, "{verdicts:?}");
}

#[test]
fn one_check_vectors() {
    let mut count = 0;
    for line in ONE_CHECK
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let fields: Vec<&str> = line.split(' ').collect();
        let bytes = |i: usize| unhex(fields[i].strip_prefix('x').unwrap());
        assert_eq!(
            accepts(
                line.starts_with("SLH-DSA-SHA2"),
                &bytes(4),
                &bytes(1),
                &bytes(3),
                &bytes(2)
            ),
            fields[6] == "1",
            "{}",
            &line[..60]
        );
        count += 1;
    }
    assert_eq!(count, 20);
}

/// One flipped bit in every node of a valid signature is refused, and so is a wrong key or message.
fn every_node_counts(verify: Verify, pk: &[u8], msg: &[u8; 32], sig: &[u8]) {
    let mut pk: [u8; 32] = pk.try_into().unwrap();
    let mut sig: [u8; 7856] = sig.try_into().unwrap();
    assert!(verify(&pk, msg, &sig));
    for node in 0..491 {
        let at = 16 * node + node % 16;
        sig[at] ^= 1 << (node % 8);
        assert!(!verify(&pk, msg, &sig), "node {node}");
        sig[at] ^= 1 << (node % 8);
    }
    for i in 0..32 {
        pk[i] ^= 1;
        assert!(!verify(&pk, msg, &sig), "key byte {i}");
        pk[i] ^= 1;
        let mut msg = *msg;
        msg[i] ^= 1;
        assert!(!verify(&pk, &msg, &sig), "message byte {i}");
    }
}

#[test]
fn signatures_of_the_slh_dsa_crate() {
    let msg = [7; 32];
    let (pk, sk) = sha2_128s::keygen(&[1; 16], &[2; 16], &[3; 16]);
    let sig = sha2_128s::sign_slh(&sk, &msg, b"", None);
    every_node_counts(verify_sha2_128s::<Sha256Crate>, &pk, &msg, &sig);
    let (pk, sk) = shake_128s::keygen(&[1; 16], &[2; 16], &[3; 16]);
    let sig = shake_128s::sign_slh(&sk, &msg, b"", None);
    every_node_counts(verify_shake_128s::<Shake256Crate>, &pk, &msg, &sig);
}

/// Hash functions that always give zeros, so `PK.root` changes nothing but the last comparison. With
/// the real ones it also changes the digest, and then every byte of the computed root.
struct Zeros;

impl Hashes for Zeros {
    fn new(_: &Node) -> Self {
        Zeros
    }
    fn h_msg(&self, _: &Node, _: &Node, _: &[u8]) -> [u8; 30] {
        [0; 30]
    }
    fn f(&self, _: &[u8; 32], _: &Node) -> Node {
        [0; 16]
    }
    fn h(&self, _: &[u8; 32], _: &Node, _: &Node) -> Node {
        [0; 16]
    }
    fn t_len(&self, _: &[u8; 32], _: &[Node; WOTS_CHAINS]) -> Node {
        [0; 16]
    }
    fn t_k(&self, _: &[u8; 32], _: &[Node; FORS_TREES]) -> Node {
        [0; 16]
    }
}

#[test]
fn every_bit_of_the_root_is_compared() {
    let (mut pk, msg, sig) = ([0; 32], [0; 32], [0; 7856]);
    assert!(verify::<Zeros>(&pk, &msg, &sig));
    for bit in 128..256 {
        pk[bit / 8] ^= 1 << (bit % 8);
        assert!(!verify::<Zeros>(&pk, &msg, &sig), "bit {bit} of the key");
        pk[bit / 8] ^= 1 << (bit % 8);
    }
}

/// Prints the time of one verification beside the `slh-dsa` crate's. Run with
/// `cargo test --release -p slh-verify -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn time_beside_the_slh_dsa_crate() {
    fn time(name: &str, check: impl Fn() -> bool) {
        let mut runs: Vec<f64> = (0..200)
            .map(|_| {
                let start = std::time::Instant::now();
                assert!(std::hint::black_box(check()));
                start.elapsed().as_secs_f64() * 1e6
            })
            .collect();
        runs.sort_by(f64::total_cmp);
        println!("{name}: median {:.0} us", runs[100]);
    }
    let msg = [7; 32];
    let (pk, sk) = sha2_128s::keygen(&[1; 16], &[2; 16], &[3; 16]);
    let sig = sha2_128s::sign_slh(&sk, &msg, b"", None);
    time("SHA2 slh-verify", || accepts(true, &pk, &msg, b"", &sig));
    time("SHA2 slh-dsa", || {
        sha2_128s::verify_slh(&pk, &msg, b"", &sig)
    });
    let (pk, sk) = shake_128s::keygen(&[1; 16], &[2; 16], &[3; 16]);
    let sig = shake_128s::sign_slh(&sk, &msg, b"", None);
    time("SHAKE slh-verify", || accepts(false, &pk, &msg, b"", &sig));
    time("SHAKE slh-dsa", || {
        shake_128s::verify_slh(&pk, &msg, b"", &sig)
    });
}
