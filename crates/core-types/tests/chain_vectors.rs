//! Rust↔Lean differential vector replay for proof of work, chain work and fork choice
//! (`#114`, `vectors/chain_vectors.json` emitted from `ChainSpec.lean`).
//!
//! `block_work` and `chains` replay `core_types::chainwork`. This crate has no proof-of-work or
//! fork-choice function, and `crates/node` leaves both to its `ChainRules` interface, which only
//! tests implement. The other tables therefore cover only the parts such rules would use. `pow`
//! checks big-endian `U256` reading, its order and `expand`, with the comparison written in this
//! test. `pow_chains` does the same for whole chains, where only genesis is exempt. `forks`
//! checks that the order of `ChainWork` picks the chains Lean allows.

use core_types::asert::expand;
use core_types::chainwork::{block_work, ChainWork};
use core_types::u256::U256;

const VECTORS_JSON: &str = include_str!("../../../vectors/chain_vectors.json");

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
            "expected {want:?} in chain_vectors.json"
        );
    }

    fn expect_word(&mut self, word: &str) {
        for want in word.chars() {
            assert_eq!(
                self.chars.next(),
                Some(want),
                "expected {word:?} in chain_vectors.json"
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
                    None => panic!("unterminated escape in chain_vectors.json"),
                },
                Some(c) => out.push(c),
                None => panic!("unterminated string in chain_vectors.json"),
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
                assert!(saw_digit, "expected digit after '-' in chain_vectors.json");
                Json::Int(if neg { -n } else { n })
            }
            other => panic!("unexpected token in chain_vectors.json: {other:?}"),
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
                .unwrap_or_else(|| panic!("missing key {key:?} in chain_vectors.json")),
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

/// Up to 96 hex digits as a 384-bit little-endian limb array.
fn parse_work_hex(s: &str) -> ChainWork {
    let hex = s
        .strip_prefix("0x")
        .unwrap_or_else(|| panic!("expected 0x-prefixed hex, got {s:?}"));
    assert!(!hex.is_empty() && hex.len() <= 96, "bad chain work {s:?}");
    let padded = format!("{hex:0>96}");
    let mut limbs = [0u64; 6];
    for (i, limb) in limbs.iter_mut().rev().enumerate() {
        *limb = u64::from_str_radix(&padded[16 * i..16 * (i + 1)], 16)
            .unwrap_or_else(|e| panic!("invalid hex in {s:?}: {e}"));
    }
    ChainWork(limbs)
}

/// 64 hex digits, first byte first.
fn parse_digest(s: &str) -> [u8; 32] {
    assert!(
        s.len() == 64 && s.is_ascii(),
        "expected 32 bytes, got {s:?}"
    );
    let mut bytes = [0u8; 32];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
            .unwrap_or_else(|e| panic!("invalid hex in {s:?}: {e}"));
    }
    bytes
}

fn n_bits_list(row: &Json) -> Vec<u32> {
    row.as_arr().iter().map(Json::as_u32).collect()
}

/// Chain work at every height, by the spec's recurrence: genesis adds nothing.
fn work_by_height(n_bits: &[u32]) -> Vec<ChainWork> {
    let mut acc = ChainWork::ZERO;
    let mut out = vec![acc];
    for &n in &n_bits[1..] {
        let target = expand(n).unwrap_or_else(|| panic!("non-canonical n_bits {n:#010x}"));
        let work = block_work(&target).expect("canonical targets are non-zero");
        acc = acc.checked_add(&work).expect("fits 384 bits");
        out.push(acc);
    }
    out
}

fn document() -> Json {
    let mut parser = Parser {
        chars: VECTORS_JSON.chars().peekable(),
    };
    let doc = parser.value();
    parser.ws();
    assert!(
        parser.chars.peek().is_none(),
        "trailing characters after JSON document"
    );
    assert_eq!(doc.get("schema").as_str(), "chain_vectors/v1");
    doc
}

#[test]
fn lean_block_work_vectors_match_rust() {
    let doc = document();
    let rows = doc.get("block_work").as_arr();
    assert_eq!(rows.len(), 34, "expected exactly 34 block_work rows");
    for (idx, row) in rows.iter().enumerate() {
        let target = parse_u256_hex(row.get("target").as_str());
        let work = parse_u256_hex(row.get("work").as_str());
        assert_eq!(block_work(&target), Some(work), "block_work row {idx}");
    }
}

#[test]
fn lean_pow_vectors_match_rust() {
    let doc = document();
    let rows = doc.get("pow").as_arr();
    assert_eq!(rows.len(), 99, "expected exactly 99 pow rows");
    for (idx, row) in rows.iter().enumerate() {
        let digest = U256::from_be_bytes(&parse_digest(row.get("digest").as_str()));
        let target = expand(row.get("n_bits").as_u32()).expect("canonical n_bits");
        assert_eq!(
            digest <= target,
            row.get("valid").as_bool(),
            "pow row {idx}"
        );
    }
}

#[test]
fn lean_pow_chain_vectors_match_rust() {
    let doc = document();
    let rows = doc.get("pow_chains").as_arr();
    assert_eq!(rows.len(), 5, "expected exactly 5 pow_chains rows");
    for (idx, row) in rows.iter().enumerate() {
        let n_bits = n_bits_list(row.get("n_bits"));
        let digests = row.get("digests").as_arr();
        assert_eq!(n_bits.len(), digests.len(), "pow_chains row {idx}");
        let mut headers = n_bits.iter().zip(digests);
        // Genesis must exist and is exempt; every later header must meet its own target.
        let valid = headers.next().is_some()
            && headers.all(|(&n, d)| {
                let digest = U256::from_be_bytes(&parse_digest(d.as_str()));
                digest <= expand(n).expect("canonical n_bits")
            });
        assert_eq!(valid, row.get("valid").as_bool(), "pow_chains row {idx}");
    }
}

#[test]
fn lean_chain_work_vectors_match_rust() {
    let doc = document();
    let rows = doc.get("chains").as_arr();
    assert_eq!(rows.len(), 8, "expected exactly 8 chains rows");
    for (idx, row) in rows.iter().enumerate() {
        let expected: Vec<ChainWork> = row
            .get("chain_work")
            .as_arr()
            .iter()
            .map(|w| parse_work_hex(w.as_str()))
            .collect();
        let actual = work_by_height(&n_bits_list(row.get("n_bits")));
        assert_eq!(actual, expected, "chains row {idx}");
    }
}

#[test]
fn lean_fork_vectors_match_rust_work_order() {
    let doc = document();
    let rows = doc.get("forks").as_arr();
    assert_eq!(rows.len(), 12, "expected exactly 12 forks rows");
    for (idx, row) in rows.iter().enumerate() {
        let tips: Vec<ChainWork> = row
            .get("candidates")
            .as_arr()
            .iter()
            .map(|c| *work_by_height(&n_bits_list(c)).last().unwrap())
            .collect();
        let best = *tips.iter().max().unwrap();
        let actual: Vec<bool> = tips.iter().map(|w| *w == best).collect();
        let allowed: Vec<bool> = row
            .get("allowed")
            .as_arr()
            .iter()
            .map(Json::as_bool)
            .collect();
        assert_eq!(actual, allowed, "forks row {idx}");
    }
}
