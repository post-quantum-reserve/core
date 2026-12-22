//! Differential + known-answer tests for the BLAKE3 admission gate (#86,
//! ARCHITECTURE.md section 8(b)).
//!
//! Provenance of expected values:
//! 1. Official designers' vectors (`official_blake3_vectors_clean_and_official`):
//!    loaded from `tests/fixtures/blake3_official.rs` (added in PR #327 from
//!    the official `BLAKE3-team/BLAKE3` `test_vectors/test_vectors.json` file,
//!    first 32 bytes of `hash` output over the repeating `0..=250` input
//!    pattern).
//! 2. Differential, header-length, streaming, and bit-flip cases:
//!    cross-check the independent specification implementation
//!    (`blake3_clean_room`) against the pinned official `blake3` (`=1.8.9`)
//!    crate (`blake3_official` and `blake3::Hasher`). No self-computed hex
//!    literals are hardcoded for unpublished input lengths.

#[path = "fixtures/blake3_official.rs"]
mod fixture;

use crypto_diff::{blake3_clean_room, blake3_official};

/// Deterministic xorshift64* corpus generator matching `tests/differential.rs`.
/// Fixed seed: byte-identical on every run and platform with no RNG dependency.
struct Corpus(u64);

impl Corpus {
    fn fill(&mut self, buf: &mut [u8]) {
        for byte in buf.iter_mut() {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            *byte = (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
    }
}

fn unhex(s: &str) -> [u8; 32] {
    assert_eq!(s.len(), 64);
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// Feed `input` to a streaming hasher in `chunk`-byte pieces, with an empty
/// update interleaved before and after the stream and before every piece.
fn chunked<F: FnMut(&[u8])>(input: &[u8], chunk: usize, mut update: F) {
    update(&[]);
    for piece in input.chunks(chunk) {
        update(&[]);
        update(piece);
    }
    update(&[]);
}

#[test]
fn official_blake3_vectors_clean_and_official() {
    assert_eq!(
        fixture::BLAKE3_OFFICIAL.len(),
        35,
        "expected all 35 official BLAKE3 test vectors"
    );

    let max_len = fixture::BLAKE3_OFFICIAL
        .iter()
        .map(|&(len, _)| len)
        .max()
        .unwrap_or(0);
    // Official BLAKE3 test_vectors.json input rule: repeating 0..=250 bytes.
    let pattern: Vec<u8> = (0..max_len).map(|i| (i % 251) as u8).collect();

    for &(len, expected_hex) in fixture::BLAKE3_OFFICIAL {
        let input = &pattern[..len];
        let expected = unhex(expected_hex);
        assert_eq!(
            blake3_clean_room(input),
            expected,
            "clean-room blake3 official vector mismatch at len={len}"
        );
        assert_eq!(
            blake3_official(input),
            expected,
            "official blake3 crate vector mismatch at len={len}"
        );
    }
}

#[test]
fn differential_corpus_every_length_0_to_4096() {
    let mut corpus = Corpus(0x9E37_79B9_7F4A_7C15);
    let mut buf = vec![0u8; 4096];
    corpus.fill(&mut buf);

    for len in 0..=4096usize {
        let input = &buf[..len];
        assert_eq!(
            blake3_clean_room(input),
            blake3_official(input),
            "blake3 divergence at len={len}"
        );
    }
}

#[test]
fn differential_corpus_chunk_boundaries_to_16384_and_102400() {
    let mut corpus = Corpus(0xBF58_476D_1CE4_E5B9);
    let mut buf = vec![0u8; 102_400];
    corpus.fill(&mut buf);

    // 1 byte either side of each multiple of 1024 up to 16,384 (plus the
    // exact multiple itself), then a last chunk of one block and one of three.
    for k in 1..=16usize {
        let multiple = k * 1024;
        for len in [
            multiple - 1,
            multiple,
            multiple + 1,
            multiple + 64,
            multiple + 144,
        ] {
            let input = &buf[..len];
            assert_eq!(
                blake3_clean_room(input),
                blake3_official(input),
                "blake3 chunk-boundary divergence at len={len}"
            );
        }
    }

    // 100-chunk message (102,400 bytes).
    let full = &buf[..102_400];
    assert_eq!(
        blake3_clean_room(full),
        blake3_official(full),
        "blake3 divergence at len=102400"
    );
}

fn assert_header_length_parity(header_len: usize, label: &str) {
    let mut corpus = Corpus(0x94D0_49BB_1331_11EB ^ (header_len as u64));
    let mut seeded = vec![0u8; header_len + 16];
    corpus.fill(&mut seeded);

    let repeating: Vec<u8> = (0..header_len).map(|i| (i % 251) as u8).collect();
    let cases: [(&str, Vec<u8>); 5] = [
        ("all-zero", vec![0x00; header_len]),
        ("all-a", vec![b'a'; header_len]),
        ("all-ff", vec![0xFF; header_len]),
        ("repeating-0..=250", repeating),
        ("seeded-corpus", seeded[..header_len].to_vec()),
    ];

    for (case_name, payload) in &cases {
        assert_eq!(payload.len(), header_len);
        let expected = blake3_official(payload);
        assert_eq!(
            blake3_clean_room(payload),
            expected,
            "{label} ({case_name}) clean-room vs official mismatch"
        );

        let mut hasher = blake3::Hasher::new();
        chunked(payload, 19, |piece| {
            hasher.update(piece);
        });
        assert_eq!(
            *hasher.finalize().as_bytes(),
            expected,
            "{label} ({case_name}) streaming mismatch"
        );
    }

    // Unaligned subslice check at this exact header length.
    for offset in 1..16usize {
        let slice = &seeded[offset..offset + header_len];
        assert_eq!(
            blake3_clean_room(slice),
            blake3_official(slice),
            "{label} unaligned subslice mismatch at offset={offset}"
        );
    }
}

#[test]
fn named_case_144_byte_block_header() {
    assert_header_length_parity(144, "144-byte block header");
}

#[test]
fn named_case_176_byte_candidate_header() {
    assert_header_length_parity(176, "176-byte candidate header");
}

#[test]
fn streaming_official_hasher_with_empty_updates_matches_one_shot() {
    let mut corpus = Corpus(0xD1B5_4A32_D192_ED03);
    let mut buf = vec![0u8; 4097];
    corpus.fill(&mut buf);

    for len in [
        0usize, 1, 63, 64, 65, 144, 176, 1023, 1024, 1025, 2048, 3073, 4097,
    ] {
        let input = &buf[..len];
        let expected_official = blake3_official(input);
        let expected_clean = blake3_clean_room(input);
        assert_eq!(
            expected_clean, expected_official,
            "one-shot mismatch at len={len}"
        );

        for piece_len in [1usize, 3, 63, 64, 65, 144, 176, 512, 1023, 1024, 1025, 4097] {
            let mut hasher = blake3::Hasher::new();
            chunked(input, piece_len, |piece| {
                hasher.update(piece);
            });
            assert_eq!(
                *hasher.finalize().as_bytes(),
                expected_official,
                "blake3::Hasher streaming mismatch at len={len} piece_len={piece_len}"
            );
            // Non-consuming finalize must remain stable after a trailing empty update.
            hasher.update(&[]);
            assert_eq!(
                *hasher.finalize().as_bytes(),
                expected_official,
                "blake3::Hasher repeated finalize mismatch at len={len} piece_len={piece_len}"
            );
        }
    }

    // Reset must discard previously absorbed multi-chunk state.
    let first = &buf[..2049];
    let second = &buf[17..17 + 1025];
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[]);
    hasher.update(first);
    assert_eq!(*hasher.finalize().as_bytes(), blake3_clean_room(first));
    hasher.reset();
    hasher.update(&[]);
    hasher.update(second);
    hasher.update(&[]);
    assert_eq!(*hasher.finalize().as_bytes(), blake3_clean_room(second));
}

#[test]
fn flipping_any_input_bit_changes_digest() {
    let mut corpus = Corpus(0xA076_1D64_78BD_642F);

    // Exhaustive single-bit flips across every bit of a 144-byte block header
    // and a 176-byte candidate header.
    for len in [144usize, 176] {
        let mut msg = vec![0u8; len];
        corpus.fill(&mut msg);
        let base_clean = blake3_clean_room(&msg);
        let base_official = blake3_official(&msg);
        assert_eq!(base_clean, base_official);

        for byte_idx in 0..len {
            for bit in 0..8u8 {
                let mask = 1u8 << bit;
                msg[byte_idx] ^= mask;

                let flipped_clean = blake3_clean_room(&msg);
                let flipped_official = blake3_official(&msg);
                assert_eq!(
                    flipped_clean, flipped_official,
                    "divergence after bit flip at len={len} byte={byte_idx} bit={bit}"
                );
                assert_ne!(
                    flipped_clean, base_clean,
                    "collision on single-bit flip at len={len} byte={byte_idx} bit={bit}"
                );

                msg[byte_idx] ^= mask;
            }
        }
    }

    // Boundary single-bit flips across all four chunks of a 3073-byte input.
    let mut multi = vec![0u8; 3073];
    corpus.fill(&mut multi);
    let base = blake3_clean_room(&multi);
    assert_eq!(base, blake3_official(&multi));

    for byte_idx in [0usize, 1, 63, 64, 1023, 1024, 2047, 2048, 3071, 3072] {
        for bit in 0..8u8 {
            let mask = 1u8 << bit;
            multi[byte_idx] ^= mask;

            let flipped_clean = blake3_clean_room(&multi);
            let flipped_official = blake3_official(&multi);
            assert_eq!(
                flipped_clean, flipped_official,
                "multi-chunk divergence at byte={byte_idx} bit={bit}"
            );
            assert_ne!(
                flipped_clean, base,
                "multi-chunk collision at byte={byte_idx} bit={bit}"
            );

            multi[byte_idx] ^= mask;
        }
    }
}
