//! Rust replay of the `asert` rows in `vectors/asert_vectors.json`.
//!
//! The rows are emitted by `lean/consensus-rules/ExportVectors.lean` from the
//! spec-locked `AsertSpec.lean` (`asertNextTarget`, wave2 spec v5.4 §3.3.1).
//! This checks sample parity with the non-consensus prototype
//! `adversary_sim::a2_partition::asert_next_target_u256`. It is not a proof of
//! equivalence. The consensus mirror (`core_types::asert` and
//! `core_types::timestamps`, #86) replays the same file in
//! `crates/core-types/tests/`.

use adversary_sim::a2_partition::{asert_next_target_u256, U256};

const VECTORS_JSON: &str = include_str!("../../../vectors/asert_vectors.json");

/// Value of `"key":` on a one-line JSON object, without quotes.
fn field<'a>(line: &'a str, key: &str) -> &'a str {
    let pat = format!("\"{key}\":");
    let start = line.find(&pat).unwrap_or_else(|| panic!("missing {key} in {line}")) + pat.len();
    let rest = &line[start..];
    let end = rest.find([',', '}']).expect("unterminated field");
    rest[..end].trim_matches('"')
}

/// Parse `0x…` (at most 64 hex digits) into little-endian limbs.
fn u256_from_hex(s: &str) -> U256 {
    let digits = s.strip_prefix("0x").expect("hex prefix");
    assert!(digits.len() <= 64, "value wider than 256 bits: {s}");
    let mut limbs = [0u64; 4];
    for (i, c) in digits.chars().rev().enumerate() {
        let d = c.to_digit(16).expect("hex digit") as u64;
        limbs[i / 16] |= d << (4 * (i % 16));
    }
    U256(limbs)
}

#[test]
fn asert_matches_lean_vectors() {
    let min_t = U256::pow2(0);
    let max_t = U256::pow2(252);
    let mut rows = 0;
    for line in VECTORS_JSON.lines().filter(|l| l.contains("\"anchor\"")) {
        let anchor = u256_from_hex(field(line, "anchor"));
        let height_delta: i64 = field(line, "height_delta").parse().expect("height_delta");
        let time_delta: i64 = field(line, "time_delta").parse().expect("time_delta");
        let expected = u256_from_hex(field(line, "expected"));
        let got = asert_next_target_u256(anchor, height_delta, time_delta, min_t, max_t);
        assert_eq!(got, expected, "mismatch on {line}");
        rows += 1;
    }
    // Exact count, so the boundary rows at the end of the table (2^32, 2^40,
    // 6 * 2^40, 2^62 and four coefficient rows) cannot be dropped silently.
    assert_eq!(rows, 564, "unexpected number of asert rows");
}
