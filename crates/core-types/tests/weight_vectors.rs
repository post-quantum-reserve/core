//! Rust ↔ Lean differential vector replay for `weight` (#65, #114,
//! `vectors/weight_vectors.json` from `lean/consensus-rules/ExportWeightVectors.lean`).
//!
//! Each row gives the contents of a block. This test works out the transaction lengths from the
//! field widths in `rfcs/specs/wave2-tier1-consensus.md` §4.1 and §4.2, separately from the Lean
//! model, and compares the block length, weight and result.

use core_types::weight::{
    block_weight, block_weight_valid, block_wire_bytes, compact_size_bytes, ExtraSigWeight,
    SchemeId, TxMeasure,
};

const VECTORS_JSON: &str = include_str!("../../../vectors/weight_vectors.json");

fn field<'a>(row: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\":");
    let mut found = row.match_indices(&needle);
    let (start, _) = found
        .next()
        .unwrap_or_else(|| panic!("missing key {key} in row: {row}"));
    assert!(found.next().is_none(), "repeated key {key} in row: {row}");
    &row[start + needle.len()..]
}

fn number(row: &str, key: &str) -> u64 {
    let rest = field(row, key);
    let end = rest.find([',', '}']).expect("unterminated number");
    rest[..end]
        .parse()
        .unwrap_or_else(|e| panic!("bad u64 for {key} in {row}: {e}"))
}

/// The body of the array under `key`. The arrays read here hold no nested array.
fn array<'a>(row: &'a str, key: &str) -> &'a str {
    let rest = field(row, key).strip_prefix('[').expect("not an array");
    &rest[..rest.find(']').expect("unterminated array")]
}

/// The rows of one top-level section: one JSON object on each line.
fn section(name: &str) -> Vec<&'static str> {
    let header = format!("\"{name}\": [");
    let mut lines = VECTORS_JSON.lines().map(str::trim);
    lines
        .find(|line| *line == header)
        .unwrap_or_else(|| panic!("missing section {name}"));
    lines.take_while(|line| !line.starts_with(']')).collect()
}

/// Length of a list of `count` items that take `bytes` together.
fn list(count: u64, bytes: u64) -> u64 {
    compact_size_bytes(count) + bytes
}

/// The transactions of one run object from a row's `txs`.
fn run(row: &str) -> Vec<TxMeasure> {
    let spendables = number(row, "spendable");
    let kind = field(row, "kind");
    let tx = if kind.starts_with("\"coinbase\"") {
        let tag = number(row, "miner_tag");
        TxMeasure {
            // tag, block_height, miner_tag, outputs, empty witness list
            wire_bytes: 1 + 8 + list(tag, tag) + list(spendables, 41 * spendables) + 1,
            schemes: vec![],
            spendables,
        }
    } else {
        assert!(kind.starts_with("\"spend\""), "unknown kind in {row}");
        let sha2 = number(row, "sha2_inputs");
        let shake = number(row, "shake_inputs");
        let burns = number(row, "burns");
        let inputs = sha2 + shake;
        let output_bytes = 41 * spendables + burns * (1 + 8 + 1 + number(row, "burn_payload"));
        let mut schemes = vec![SchemeId::SlhDsaSha2_128s; sha2 as usize];
        schemes.extend(vec![SchemeId::SlhDsaShake128s; shake as usize]);
        TxMeasure {
            // tag, tx_version, min_spend_height, inputs, outputs, witnesses
            wire_bytes: 1
                + 4
                + 8
                + list(inputs, (32 + 4 + 4) * inputs)
                + list(spendables + burns, output_bytes)
                + list(inputs, (1 + 1 + 32 + 7_856) * inputs),
            schemes,
            spendables,
        }
    };
    vec![tx; number(row, "count") as usize]
}

#[test]
fn replay_lean_compact_size_vectors() {
    let rows = section("compact_size");
    assert_eq!(rows.len(), 8);
    for row in rows {
        assert_eq!(
            compact_size_bytes(number(row, "n")),
            number(row, "bytes"),
            "{row}"
        );
    }
}

#[test]
fn replay_lean_block_weight_vectors() {
    let rows = section("block_weights");
    assert_eq!(rows.len(), 28);
    for row in rows {
        let (sha2_128s, shake_128s) = array(row, "extra_sig_weight")
            .split_once(',')
            .expect("two surcharges");
        let extra = ExtraSigWeight {
            sha2_128s: sha2_128s.parse().unwrap(),
            shake_128s: shake_128s.parse().unwrap(),
        };
        let txs: Vec<TxMeasure> = array(row, "txs")
            .split_inclusive('}')
            .flat_map(run)
            .collect();
        let valid = match field(row, "valid") {
            rest if rest.starts_with("true") => true,
            rest if rest.starts_with("false") => false,
            _ => panic!("bad bool in {row}"),
        };
        let inputs: usize = txs.iter().map(|tx| tx.schemes.len()).sum();
        let new_utxos: u64 = txs.iter().map(|tx| tx.spendables).sum();

        assert_eq!(txs.len() as u64, number(row, "tx_count"), "{row}");
        assert_eq!(inputs as u64, number(row, "inputs"), "{row}");
        assert_eq!(new_utxos, number(row, "new_utxos"), "{row}");
        assert_eq!(
            block_wire_bytes(&txs),
            Some(number(row, "wire_bytes")),
            "{row}"
        );
        assert_eq!(
            block_weight(&extra, &txs),
            Some(number(row, "weight")),
            "{row}"
        );
        assert_eq!(block_weight_valid(&extra, &txs), valid, "{row}");
    }
}

/// Spec §4.5 states these numbers. They do not come from the Lean export.
#[test]
fn vectors_contain_the_spec_boundary_blocks() {
    let expected = [
        ("W-1", 1_972_987, 2_089_795, "true"),
        ("W-2", 1_980_974, 2_098_253, "false"),
        ("W-3", 190_012, 2_097_091, "true"),
        ("4050 outputs", 190_053, 2_097_603, "false"),
        ("264 inputs", 2_093_707, 2_093_707, "true"),
    ];
    for (name, wire_bytes, weight, valid) in expected {
        let row = section("block_weights")
            .into_iter()
            .find(|row| field(row, "name").starts_with(&format!("\"{name}\"")))
            .unwrap_or_else(|| panic!("missing block {name}"));
        assert_eq!(number(row, "wire_bytes"), wire_bytes, "{name}");
        assert_eq!(number(row, "weight"), weight, "{name}");
        assert!(field(row, "valid").starts_with(valid), "{name}");
    }
}
