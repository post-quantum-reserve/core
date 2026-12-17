//! Rust↔Lean cross-check for the domain-separated Merkle tree (#56).
//!
//! Recomputes every root, leaf digest and proof in
//! `vectors/domain_merkle_vectors.json` (emitted by the Lean exporter
//! `lean/domain-merkle/ExportVectors.lean`) with the deterministic test
//! hash, byte-for-byte, and checks the accept/reject expectations.
//!
//! The test hash is NOT cryptographic; it exists only so the Lean spec and
//! the Rust implementation can be differentially tested.

use core_types::merkle::{
    domain_merkle_proof, domain_merkle_root, verify_domain_merkle_proof, LEAF_DOMAIN_TAG,
};

/// Deterministic 32-byte domain-separated mixer, identical to the Lean
/// exporter's `testHash` and to `test_domain_hash32` in the `merkle.rs`
/// unit tests:
///
/// * `state[0] = tag * 0x9E3779B97F4A7C15 ^ len(data)` (u64 wrapping)
/// * per byte `b` at position `i`:
///   `state[i % 4] = rotl13(state[i % 4]) * 6364136223846793005 + (b + i)`
/// * output: the four state words, little-endian.
fn test_domain_hash32(tag: u8, data: &[u8]) -> [u8; 32] {
    let mut state = [0u64; 4];
    state[0] = (tag as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (data.len() as u64);
    for (i, &b) in data.iter().enumerate() {
        let lane = i & 3;
        state[lane] = state[lane]
            .rotate_left(13)
            .wrapping_mul(6364136223846793005)
            .wrapping_add((b as u64).wrapping_add(i as u64));
    }
    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }
    out
}

const VECTORS_JSON: &str = include_str!("../../../vectors/domain_merkle_vectors.json");

// Minimal JSON reader for the vector file (objects, arrays, strings,
// numbers). Keeps this test dependency-free.
#[derive(Debug, Clone, PartialEq)]
enum Json {
    Str(String),
    Num(u64),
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
        assert_eq!(self.chars.next(), Some(want), "expected {want:?} in vectors JSON");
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
                    None => panic!("unterminated escape in vectors JSON"),
                },
                Some(c) => out.push(c),
                None => panic!("unterminated string in vectors JSON"),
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
            Some(c) if c.is_ascii_digit() => {
                let mut n: u64 = 0;
                while let Some(c) = self.chars.peek() {
                    if let Some(d) = c.to_digit(10) {
                        n = n * 10 + d as u64;
                        self.chars.next();
                    } else {
                        break;
                    }
                }
                Json::Num(n)
            }
            other => panic!("unexpected token in vectors JSON: {other:?}"),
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
                .unwrap_or_else(|| panic!("missing key {key:?} in vectors JSON")),
            _ => panic!("expected object when reading key {key:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            _ => panic!("expected string in vectors JSON, got {self:?}"),
        }
    }

    fn as_num(&self) -> u64 {
        match self {
            Json::Num(n) => *n,
            _ => panic!("expected number in vectors JSON, got {self:?}"),
        }
    }

    fn as_arr(&self) -> &[Json] {
        match self {
            Json::Arr(items) => items,
            _ => panic!("expected array in vectors JSON, got {self:?}"),
        }
    }
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd-length hex string {s:?}");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("invalid hex in vectors"))
        .collect()
}

fn unhex32(s: &str) -> [u8; 32] {
    let bytes = unhex(s);
    bytes
        .try_into()
        .unwrap_or_else(|_| panic!("expected 32-byte digest, got {s:?}"))
}

#[test]
fn lean_domain_merkle_vectors_match_rust_byte_for_byte() {
    let mut parser = Parser {
        chars: VECTORS_JSON.chars().peekable(),
    };
    let doc = parser.value();
    let cases = doc.get("cases").as_arr();
    assert!(!cases.is_empty(), "vectors file has no cases");

    for case in cases {
        let name = case.get("name").as_str();
        let leaves: Vec<Vec<u8>> = case
            .get("leaves")
            .as_arr()
            .iter()
            .map(|l| unhex(l.as_str()))
            .collect();
        let n = leaves.len();
        let leaf_refs: Vec<&[u8]> = leaves.iter().map(|l| l.as_slice()).collect();

        // Root: Rust recomputation equals the Lean-exported root.
        let expected_root = unhex32(case.get("root").as_str());
        let root = domain_merkle_root(test_domain_hash32, &leaf_refs)
            .unwrap_or_else(|| panic!("case {name}: Rust root is None"));
        assert_eq!(root, expected_root, "case {name}: root mismatch");

        // Leaf digests.
        let leaf_digests = case.get("leaf_digests").as_arr();
        assert_eq!(leaf_digests.len(), n, "case {name}: leaf_digests length");
        for (i, (leaf, digest_json)) in leaves.iter().zip(leaf_digests).enumerate() {
            assert_eq!(
                test_domain_hash32(LEAF_DOMAIN_TAG, leaf),
                unhex32(digest_json.as_str()),
                "case {name}: leaf digest {i} mismatch"
            );
        }

        // Proofs: byte-for-byte, and each one verifies.
        let proofs = case.get("proofs").as_arr();
        assert_eq!(proofs.len(), n, "case {name}: proofs length");
        for (i, proof_json) in proofs.iter().enumerate() {
            let expected_proof: Vec<[u8; 32]> =
                proof_json.as_arr().iter().map(|s| unhex32(s.as_str())).collect();
            let proof = domain_merkle_proof(test_domain_hash32, &leaf_refs, i)
                .unwrap_or_else(|| panic!("case {name}: Rust proof {i} is None"));
            assert_eq!(proof, expected_proof, "case {name}: proof {i} mismatch");
            assert!(
                verify_domain_merkle_proof(
                    test_domain_hash32,
                    &leaves[i],
                    i as u64,
                    n as u64,
                    &proof,
                    &root
                ),
                "case {name}: valid proof {i} rejected"
            );
        }

        // Rejection vectors: every forged/tampered input must fail.
        for reject in case.get("rejects").as_arr() {
            let rname = reject.get("name").as_str();
            let leaf = unhex(reject.get("leaf").as_str());
            let index = reject.get("index").as_num();
            let count = reject.get("count").as_num();
            let proof: Vec<[u8; 32]> =
                reject.get("proof").as_arr().iter().map(|s| unhex32(s.as_str())).collect();
            assert!(
                !verify_domain_merkle_proof(test_domain_hash32, &leaf, index, count, &proof, &root),
                "case {name}: rejection vector {rname} was ACCEPTED"
            );
        }
    }
}
