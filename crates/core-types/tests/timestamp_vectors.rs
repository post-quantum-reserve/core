//! Rust ↔ Lean differential vector replay for timestamps (#86): the `timestamps` and `histories`
//! rows of `vectors/asert_vectors.json`, and `vectors/template_vectors.json`, which holds node
//! behaviour and no consensus rule. Lean computes both from `AsertSpec.lean`.

use core_types::timestamps::{mtp11, template_timestamp, timestamp_valid, MAX_CONSENSUS_TIMESTAMP};

const VECTORS_JSON: &str = include_str!("../../../vectors/asert_vectors.json");
const TEMPLATE_VECTORS_JSON: &str = include_str!("../../../vectors/template_vectors.json");

fn field_after<'a>(line: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\":");
    let start = line
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key {key} in line: {line}"))
        + needle.len();
    line[start..].trim_start()
}

fn extract_u64_list(line: &str, key: &str) -> Vec<u64> {
    let rest = field_after(line, key)
        .strip_prefix('[')
        .unwrap_or_else(|| panic!("expected '[' for {key} in line: {line}"));
    let end = rest
        .find(']')
        .unwrap_or_else(|| panic!("missing ']' for {key} in line: {line}"));
    let inner = rest[..end].trim();
    if inner.is_empty() {
        return Vec::new();
    }
    inner
        .split(',')
        .map(|item| {
            item.trim()
                .parse::<u64>()
                .unwrap_or_else(|e| panic!("bad u64 in {key} on {line}: {e}"))
        })
        .collect()
}

fn extract_u64(line: &str, key: &str) -> u64 {
    let rest = field_after(line, key);
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end]
        .parse::<u64>()
        .unwrap_or_else(|e| panic!("bad u64 for {key} on {line}: {e}"))
}

fn extract_bool(line: &str, key: &str) -> bool {
    let rest = field_after(line, key);
    if rest.starts_with("true") {
        true
    } else if rest.starts_with("false") {
        false
    } else {
        panic!("bad bool for {key} on {line}");
    }
}

#[test]
fn replay_lean_asert_timestamp_vectors() {
    let mut in_timestamps = false;
    let mut rows_checked = 0usize;

    for raw_line in VECTORS_JSON.lines() {
        let line = raw_line.trim();
        if line == "\"timestamps\": [" {
            in_timestamps = true;
            continue;
        }
        if !in_timestamps {
            continue;
        }
        if line.starts_with(']') {
            break;
        }

        let ancestors = extract_u64_list(line, "ancestors");
        let candidate = extract_u64(line, "candidate");
        let raw_mtp11 = extract_u64(line, "mtp11");
        let expected_valid = extract_bool(line, "valid");

        // Lean's `mtp11` uses `List.getD ... 0` on `[]`, emitting `"mtp11":0`;
        // the Rust API returns `None` when `ancestors` is empty.
        let expected_mtp11 = if ancestors.is_empty() {
            assert_eq!(
                raw_mtp11, 0,
                "unexpected non-zero empty-ancestors mtp11: {line}"
            );
            None
        } else {
            Some(raw_mtp11)
        };

        assert_eq!(
            mtp11(&ancestors),
            expected_mtp11,
            "mtp11 mismatch on {line}"
        );
        assert_eq!(
            timestamp_valid(&ancestors, candidate),
            expected_valid,
            "timestamp_valid mismatch on {line}"
        );
        rows_checked += 1;
    }

    assert_eq!(
        rows_checked, 15,
        "expected exactly 15 timestamp vector rows"
    );
}

/// Lines of one table, without its header and closing bracket.
fn table_rows(json: &'static str, name: &str) -> Vec<&'static str> {
    let header = format!("\"{name}\": [");
    json.lines()
        .map(str::trim)
        .skip_while(|line| *line != header)
        .skip(1)
        .take_while(|line| !line.starts_with(']'))
        .collect()
}

/// The whole-history rule, built from the crate's check of one timestamp. The crate has no function
/// for a whole history, because a node checks headers one at a time.
fn history_valid(history: &[u64]) -> bool {
    let Some(&genesis) = history.first() else {
        return false;
    };
    genesis <= MAX_CONSENSUS_TIMESTAMP
        && (1..history.len()).all(|h| timestamp_valid(&history[..h], history[h]))
}

#[test]
fn replay_lean_timestamp_histories() {
    let rows = table_rows(VECTORS_JSON, "histories");
    assert_eq!(rows.len(), 15, "expected exactly 15 history rows");
    for line in rows {
        assert_eq!(
            history_valid(&extract_u64_list(line, "history")),
            extract_bool(line, "valid"),
            "history mismatch on {line}"
        );
    }
}

#[test]
fn replay_lean_template_timestamps() {
    let rows = table_rows(TEMPLATE_VECTORS_JSON, "templates");
    assert_eq!(rows.len(), 9, "expected exactly 9 template rows");
    for line in rows {
        let ancestors = extract_u64_list(line, "ancestors");
        let local_clock = extract_u64(line, "local_clock");
        assert_eq!(
            template_timestamp(&ancestors, local_clock),
            Some(extract_u64(line, "template")),
            "template mismatch on {line}"
        );
    }
}
