//! Checks of the CPU reference. They need no OpenCL, so Gate G3 runs them.

use crypto_diff::{blake3_clean_room, sha3_256_libcrux};
use pow_gpu::{pow_context, pow_hash, pow_hash_at};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Expected values from a Python program outside this repository: BLAKE3 written from the paper
/// and checked against the designers' vectors, then `hashlib.sha3_256` (OpenSSL) for the context
/// and the outer stage. The header bytes are 0, 1, 2, ...
#[test]
fn known_answers() {
    for (len, want) in [
        (
            144u8,
            "4c62e238ff38d443c3ac21278e21c8b141ae46fb5f157fbd4b3327b0018f6936",
        ),
        (
            176,
            "865865af6896d49546ef72aca3f5d187769a18c14d81f7c0436503e7fde463ad",
        ),
    ] {
        let header: Vec<u8> = (0..len).collect();
        assert_eq!(hex(&pow_hash(&header)), want, "{len} bytes");
    }
}

/// The second implementations of both hashes that `crypto-diff` keeps.
#[test]
fn second_implementations_agree() {
    for len in [144usize, 176] {
        for seed in 0..64u8 {
            let mut header = vec![0u8; len];
            for (i, byte) in header.iter_mut().enumerate() {
                *byte = (i as u8)
                    .wrapping_mul(167)
                    .wrapping_add(seed.wrapping_mul(89));
            }
            let mut context = vec![0x08];
            context.extend(&header[32..]);
            let mut outer = vec![0x07];
            outer.extend(blake3_clean_room(&header));
            outer.extend(&header[..32]);
            outer.extend(sha3_256_libcrux(&context));
            assert_eq!(outer.len(), 97);
            assert_eq!(pow_hash(&header), sha3_256_libcrux(&outer));
        }
    }
}

#[test]
fn counter_is_the_last_eight_nonce_bytes_little_endian() {
    let mut header = vec![0xaa; 144];
    header[24..32].copy_from_slice(&[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
    assert_eq!(
        pow_hash_at(&[0xaa; 144], 0x0102_0304_0506_0708),
        pow_hash(&header)
    );
}

/// The context covers every byte but the nonce, so one context serves every counter.
#[test]
fn context_skips_the_nonce_only() {
    let header = [0x5c; 144];
    let context = pow_context(&header);
    for i in 0..144 {
        let mut other = header;
        other[i] ^= 1;
        assert_eq!(pow_context(&other) == context, i < 32, "byte {i}");
        assert_ne!(pow_hash(&other), pow_hash(&header), "byte {i}");
    }
}
