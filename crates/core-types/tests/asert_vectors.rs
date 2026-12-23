//! Rust↔Lean differential vector replay for parent-anchored ASERT-2d and compact `n_bits`
//! (`#86` section 3, `vectors/asert_vectors.json` emitted from `AsertSpec.lean`).
//!
//! Replays the `asert`, `nbits`, `compress` and `header_nbits` tables and asserts exact row counts
//! (`562`, `24`, `22`, `13`). The `timestamps`, `histories` and `templates` tables are
//! replayed by `timestamp_vectors.rs`.

use core_types::asert::{asert_next_target, compress, expand};
use core_types::u256::U256;

const VECTORS_JSON: &str = include_str!("../../../vectors/asert_vectors.json");

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Bool(bool),
    Int(i128),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

struct Parser<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
}

impl<'a> Parser<'a> {
    fn ws(&mut self) {
        while matches!(self.chars.peek(), Some(c) if c.is_whitespace()) {
            self.chars.next();
        }
    }

    fn expect(&mut self, want: char) {
        self.ws();
        assert_eq!(
            self.chars.next(),
            Some(want),
            "expected {want:?} in asert_vectors.json"
        );
    }

    fn expect_word(&mut self, word: &str) {
        for want in word.chars() {
            assert_eq!(
                self.chars.next(),
                Some(want),
                "expected {word:?} in asert_vectors.json"
            );
        }
    }

    fn string(&mut self) -> String {
        self.expect('"');
        let mut out = String::new();
        loop {
            match self.chars.next() {
                Some('"') => return out,
                Some('\\') => match self.chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(c) => out.push(c),
                    None => panic!("unterminated escape in asert_vectors.json"),
                },
                Some(c) => out.push(c),
                None => panic!("unterminated string in asert_vectors.json"),
            }
        }
    }

    fn value(&mut self) -> Json {
        self.ws();
        match self.chars.peek() {
            Some('{') => {
                self.chars.next();
                let mut fields = Vec::new();
                loop {
                    self.ws();
                    if self.chars.peek() == Some(&'}') {
                        self.chars.next();
                        return Json::Obj(fields);
                    }
                    if !fields.is_empty() {
                        self.expect(',');
                    }
                    let key = self.string();
                    self.expect(':');
                    let val = self.value();
                    fields.push((key, val));
                }
            }
            Some('[') => {
                self.chars.next();
                let mut items = Vec::new();
                loop {
                    self.ws();
                    if self.chars.peek() == Some(&']') {
                        self.chars.next();
                        return Json::Arr(items);
                    }
                    if !items.is_empty() {
                        self.expect(',');
                    }
                    items.push(self.value());
                }
            }
            Some('"') => Json::Str(self.string()),
            Some('t') => {
                self.expect_word("true");
                Json::Bool(true)
            }
            Some('f') => {
                self.expect_word("false");
                Json::Bool(false)
            }
            Some(c) if *c == '-' || c.is_ascii_digit() => {
                let neg = if self.chars.peek() == Some(&'-') {
                    self.chars.next();
                    true
                } else {
                    false
                };
                let mut n: i128 = 0;
                let mut saw_digit = false;
                while let Some(c) = self.chars.peek() {
                    if let Some(d) = c.to_digit(10) {
                        n = n * 10 + i128::from(d);
                        saw_digit = true;
                        self.chars.next();
                    } else {
                        break;
                    }
                }
                assert!(saw_digit, "expected digit after '-' in asert_vectors.json");
                Json::Int(if neg { -n } else { n })
            }
            other => panic!("unexpected token in asert_vectors.json: {other:?}"),
        }
    }
}

impl Json {
    fn get<'a>(&'a self, key: &str) -> &'a Json {
        match self {
            Json::Obj(fields) => fields
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
                .unwrap_or_else(|| panic!("missing key {key:?} in asert_vectors.json")),
            _ => panic!("expected object when reading key {key:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            _ => panic!("expected string, got {self:?}"),
        }
    }

    fn as_bool(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            _ => panic!("expected bool, got {self:?}"),
        }
    }

    fn as_u32(&self) -> u32 {
        match self {
            Json::Int(n) => u32::try_from(*n).unwrap_or_else(|_| panic!("u32 out of range: {n}")),
            _ => panic!("expected integer, got {self:?}"),
        }
    }

    fn as_u64(&self) -> u64 {
        match self {
            Json::Int(n) => u64::try_from(*n).unwrap_or_else(|_| panic!("u64 out of range: {n}")),
            _ => panic!("expected integer, got {self:?}"),
        }
    }

    fn as_i64(&self) -> i64 {
        match self {
            Json::Int(n) => i64::try_from(*n).unwrap_or_else(|_| panic!("i64 out of range: {n}")),
            _ => panic!("expected integer, got {self:?}"),
        }
    }

    fn as_arr(&self) -> &[Json] {
        match self {
            Json::Arr(items) => items,
            _ => panic!("expected array, got {self:?}"),
        }
    }
}

fn parse_u256_hex(s: &str) -> U256 {
    let hex = s
        .strip_prefix("0x")
        .unwrap_or_else(|| panic!("expected 0x-prefixed hex, got {s:?}"));
    assert!(
        !hex.is_empty() && hex.len() <= 64,
        "expected 1..=64 hex digits for U256, got {s:?}"
    );
    let padded = format!("{hex:0>64}");
    let mut bytes = [0u8; 32];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&padded[2 * i..2 * i + 2], 16)
            .unwrap_or_else(|e| panic!("invalid hex in {s:?}: {e}"));
    }
    U256::from_be_bytes(&bytes)
}

#[test]
fn lean_asert_and_nbits_vectors_match_rust() {
    let mut parser = Parser {
        chars: VECTORS_JSON.chars().peekable(),
    };
    let doc = parser.value();
    parser.ws();
    assert!(
        parser.chars.peek().is_none(),
        "trailing characters after JSON document"
    );
    assert_eq!(doc.get("schema").as_str(), "asert_vectors/v1");

    let asert_rows = doc.get("asert").as_arr();
    assert_eq!(asert_rows.len(), 562, "expected exactly 562 asert rows");
    for (idx, row) in asert_rows.iter().enumerate() {
        let anchor = parse_u256_hex(row.get("anchor").as_str());
        let height_delta = row.get("height_delta").as_u64();
        let time_delta = row.get("time_delta").as_i64();
        let expected = parse_u256_hex(row.get("expected").as_str());
        assert_eq!(
            asert_next_target(&anchor, height_delta, time_delta),
            Some(expected),
            "asert row {idx} mismatch (anchor={anchor:?}, height_delta={height_delta}, time_delta={time_delta})"
        );
    }

    let nbits_rows = doc.get("nbits").as_arr();
    assert_eq!(nbits_rows.len(), 24, "expected exactly 24 nbits rows");
    for (idx, row) in nbits_rows.iter().enumerate() {
        let n_bits = row.get("n_bits").as_u32();
        let canonical = row.get("canonical").as_bool();
        if canonical {
            let expected = parse_u256_hex(row.get("expand").as_str());
            assert_eq!(
                expand(n_bits),
                Some(expected),
                "canonical nbits row {idx} mismatch for {n_bits:#010x}"
            );
        } else {
            assert_eq!(
                expand(n_bits),
                None,
                "non-canonical nbits row {idx} ({n_bits:#010x}) must return None"
            );
        }
    }

    let compress_rows = doc.get("compress").as_arr();
    assert_eq!(compress_rows.len(), 22, "expected exactly 22 compress rows");
    for (idx, row) in compress_rows.iter().enumerate() {
        let target = parse_u256_hex(row.get("target").as_str());
        let expected_nbits = row.get("n_bits").as_u32();
        let expected_expand = parse_u256_hex(row.get("expand").as_str());
        let actual_nbits = compress(&target);
        assert_eq!(
            actual_nbits, expected_nbits,
            "compress row {idx} mismatch for target {target:?}"
        );
        assert_eq!(
            expand(actual_nbits),
            Some(expected_expand),
            "compress->expand row {idx} mismatch for n_bits {actual_nbits:#010x}"
        );
    }

    let header_rows = doc.get("header_nbits").as_arr();
    assert_eq!(header_rows.len(), 13, "expected exactly 13 header rows");
    for (idx, row) in header_rows.iter().enumerate() {
        assert_eq!(
            header_nbits_valid(row),
            row.get("valid").as_bool(),
            "header_nbits row {idx} mismatch: {row:?}"
        );
    }
}

/// The spec section 3.3 header rule, built from the crate's ASERT functions. The crate has no
/// such function yet; the node that adds one replays these rows too.
fn header_nbits_valid(row: &Json) -> bool {
    let Some(height_delta) = row.get("height").as_u64().checked_sub(1) else {
        return false;
    };
    let anchor = expand(row.get("genesis_n_bits").as_u32()).expect("canonical genesis n_bits");
    let time_delta = row.get("parent_timestamp").as_i64() - row.get("genesis_timestamp").as_i64();
    let target = asert_next_target(&anchor, height_delta, time_delta).expect("anchor in range");
    compress(&target) == row.get("n_bits").as_u32()
}
