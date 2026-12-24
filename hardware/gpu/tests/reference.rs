//! Checks of the CPU reference. They need no OpenCL, so Gate G3 runs them.

use crypto_diff::{blake3_clean_room, sha3_256_libcrux};
use pow_gpu::{pow_hash, pow_hash_at};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Expected values from a Python program outside this repository: BLAKE3 written from the paper,
/// then `hashlib.sha3_256` (OpenSSL). The header bytes are 0, 1, 2, ...
#[test]
fn known_answers() {
    for (len, want) in [
        (
            144u8,
            "9dc1c21ceebd3eeedea55c126ea0e174a7b9284a9e071b5523295d33622607cf",
        ),
        (
            176,
            "a4611f2d0cd22897905dee6bb77a3f78503e1270198e22d876fd441bcc4ba132",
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
            let mut tagged = vec![0x07];
            tagged.extend(blake3_clean_room(&header));
            assert_eq!(pow_hash(&header), sha3_256_libcrux(&tagged));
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
