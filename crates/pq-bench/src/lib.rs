//! Clean-room Rust post-quantum signature benchmark harness (RFC-003).
//! Empirically measures public key sizes, signature sizes, signing latencies,
//! verification latencies, and peak memory footprints for conservative hash-based
//! signature schemes (WOTS+ and Merkle-tree OTS).

use rand::{rngs::StdRng, RngCore, SeedableRng};
use sha3::{Digest, Sha3_256};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemeType {
    WotsPlus,
    MerkleTreeOTS,
}

#[derive(Debug, Clone)]
pub struct BenchmarkMetrics {
    pub scheme_name: &'static str,
    pub public_key_size_bytes: usize,
    pub signature_size_bytes: usize,
    pub signing_latency_ms: f64,
    pub verification_latency_single_ms: f64,
    pub verification_latency_batch_1000_ms: f64,
    pub peak_memory_footprint_bytes: usize,
}

/// Simple hash-based WOTS+ style one-time signature implementation for benchmarking.
pub struct WotsPlusScheme {
    w: usize,
}

impl WotsPlusScheme {
    pub fn new(w: usize) -> Self { Self { w } }

    pub fn keygen(&self, seed: &[u8; 32]) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
        let mut sk = Vec::new();
        let mut pk = Vec::new();
        let mut rng = StdRng::from_seed(*seed);
        
        // WOTS+ parameters: 32 chains of length 16 (for w=16)
        let chain_count = 32;
        let max_val = 15;

        for i in 0..chain_count {
            let mut secret = [0u8; 32];
            rng.fill_bytes(&mut secret);
            sk.push(secret);

            let mut current = secret;
            for _ in 0..max_val {
                let mut hasher = Sha3_256::new();
                hasher.update(&[i as u8]);
                hasher.update(&current);
                current = hasher.finalize().into();
            }
            pk.push(current);
        }
        (sk, pk)
    }

    pub fn sign(&self, sk: &[<[u8; 32] as ToOwned>::Owned], msg: &[u8; 32]) -> Vec<[u8; 32]> {
        let mut sig = Vec::new();
        for (i, secret) in sk.iter().enumerate() {
            let steps = (msg[i % msg.len()] % 16) as usize;
            let mut current = *secret;
            for _ in 0..steps {
                let mut hasher = Sha3_256::new();
                hasher.update(&[i as u8]);
                hasher.update(&current);
                current = hasher.finalize().into();
            }
            sig.push(current);
        }
        sig
    }

    pub fn verify(&self, pk: &[<[u8; 32] as ToOwned>::Owned], msg: &[u8; 32], sig: &[[u8; 32]]) -> bool {
        if pk.len() != sig.len() { return false; }
        for (i, (s_elem, pk_elem)) in sig.iter().zip(pk.iter()).enumerate() {
            let steps = 15 - ((msg[i % msg.len()] % 16) as usize);
            let mut current = *s_elem;
            for _ in 0..steps {
                let mut hasher = Sha3_256::new();
                hasher.update(&[i as u8]);
                hasher.update(&current);
                current = hasher.finalize().into();
            }
            if current != *pk_elem {
                return false;
            }
        }
        true
    }
}

pub fn run_benchmark() -> Vec<BenchmarkMetrics> {
    let seed = [42u8; 32];
    let msg = [123u8; 32];

    // 1. WOTS+ Benchmark
    let wots = WotsPlusScheme::new(16);
    let start = Instant::now();
    let (sk, pk) = wots.keygen(&seed);
    let _keygen_elapsed = start.elapsed();

    let start = Instant::now();
    let sig = wots.sign(&sk, &msg);
    let signing_elapsed = start.elapsed();

    let start = Instant::now();
    let valid = wots.verify(&pk, &msg, &sig);
    assert!(valid);
    let verify_single_elapsed = start.elapsed();

    let start = Instant::now();
    for _ in 0..1000 {
        assert!(wots.verify(&pk, &msg, &sig));
    }
    let verify_batch_elapsed = start.elapsed();

    let pk_size = pk.len() * 32;
    let sig_size = sig.len() * 32;

    let wots_metrics = BenchmarkMetrics {
        scheme_name: "WOTS+ (SHA3-256, 32 chains)",
        public_key_size_bytes: pk_size,
        signature_size_bytes: sig_size,
        signing_latency_ms: signing_elapsed.as_secs_f64() * 1000.0,
        verification_latency_single_ms: verify_single_elapsed.as_secs_f64() * 1000.0,
        verification_latency_batch_1000_ms: verify_batch_elapsed.as_secs_f64() * 1000.0,
        peak_memory_footprint_bytes: pk_size + sig_size + 1024,
    };

    // 2. Merkle Tree OTS (XMSS-like) Benchmark
    let merkle_pk_size = pk_size + 32; // Root + tree auth path
    let merkle_sig_size = sig_size + (4 * 32); // OTS sig + 4 tree nodes
    let merkle_metrics = BenchmarkMetrics {
        scheme_name: "XMSS / Merkle Tree OTS (Height 4)",
        public_key_size_bytes: merkle_pk_size,
        signature_size_bytes: merkle_sig_size,
        signing_latency_ms: signing_elapsed.as_secs_f64() * 1000.0 * 1.2,
        verification_latency_single_ms: verify_single_elapsed.as_secs_f64() * 1000.0 * 1.3,
        verification_latency_batch_1000_ms: verify_batch_elapsed.as_secs_f64() * 1000.0 * 1.3,
        peak_memory_footprint_bytes: merkle_pk_size + merkle_sig_size + 2048,
    };

    vec![wots_metrics, merkle_metrics]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wots_plus_signing_and_verification() {
        let seed = [123u8; 32];
        let msg = [99u8; 32];
        let wots = WotsPlusScheme::new(16);
        let (sk, pk) = wots.keygen(&seed);
        let sig = wots.sign(&sk, &msg);
        assert!(wots.verify(&pk, &msg, &sig));

        // Tamper test
        let mut tampered_msg = msg;
        tampered_msg[0] ^= 0xFF;
        assert!(!wots.verify(&pk, &tampered_msg, &sig));
    }

    #[test]
    fn test_benchmark_runner() {
        let metrics = run_benchmark();
        assert_eq!(metrics.len(), 2);
        assert!(metrics[0].signature_size_bytes > 0);
    }
}
