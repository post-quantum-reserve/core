//! The pinned `blake3` crate against the designers' official unkeyed vectors.
//! This is one half of ARCHITECTURE.md section 8(b). The other half, the suite
//! against an independent implementation, is `blake3_differential.rs`.

#[path = "fixtures/blake3_official.rs"]
mod fixture;

use fixture::BLAKE3_OFFICIAL;

fn official_input(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn blake3_crate_matches_every_official_unkeyed_vector() {
    assert_eq!(BLAKE3_OFFICIAL.len(), 35, "official case count");
    for &(len, expected) in BLAKE3_OFFICIAL {
        let got = blake3::hash(&official_input(len));
        assert_eq!(hex(got.as_bytes()), expected, "input_len {len}");
    }
}
