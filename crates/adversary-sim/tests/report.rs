//! Deterministic tests for `adversary-sim` CLI overrides, Markdown default-output parity,
//! and zero-dependency RFC 8259 JSON rendering (`crates/adversary-sim/src/report.rs`).
//!
//! Every expected numerical value below was derived independently by hand / Python
//! `fractions.Fraction` arithmetic from the documented formulas in `a1_rental.rs`,
//! `a2_partition.rs`, and `a3_starlink.rs`, never by copying the simulator's own output.

#![forbid(unsafe_code)]

use std::process::Command;

use adversary_sim::{
    a1_rental::SpotFeasibility,
    report::{
        parse_cli_args, push_json_f64, push_json_str, render_json, render_markdown, run_simulation,
        FpgaProfileSelector, GpuProfileSelector, OutputFormat, SimConfig, DEFAULT_BLOCK_TIME_SECS,
        DEFAULT_USD_PER_KWH, JSON_SCHEMA_VERSION,
    },
};

const REL_TOL: f64 = 1e-12;

fn assert_rel_close(actual: f64, expected: f64, label: &str) {
    assert!(
        expected.is_finite(),
        "{label}: expected value must be finite (got {expected})"
    );
    assert!(
        actual.is_finite(),
        "{label}: expected finite {expected:.17e}, got non-finite {actual}"
    );
    if expected == 0.0 {
        assert!(
            actual == 0.0 && !actual.is_sign_negative(),
            "{label}: expected +0.0, got {actual:.17e}"
        );
    } else {
        let rel_err = (actual - expected).abs() / expected.abs();
        assert!(
            rel_err <= REL_TOL,
            "{label}: actual={actual:.17e}, expected={expected:.17e}, rel_err={rel_err:.3e} > {REL_TOL:.1e}"
        );
    }
}

/// Minimal strict RFC 8259 JSON value parser used inside Rust tests so JSON syntax,
/// string escapes, `null` handling of non-finite values, and every field value are
/// verified deterministically without external Rust crates or sub-shells.
#[derive(Debug, Clone, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
    fn as_obj(&self) -> &[(String, JsonVal)] {
        match self {
            Self::Obj(entries) => entries,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn get(&self, key: &str) -> &JsonVal {
        self.as_obj()
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
            .unwrap_or_else(|| panic!("missing JSON key `{key}`"))
    }

    fn as_arr(&self) -> &[JsonVal] {
        match self {
            Self::Arr(items) => items,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }

    fn as_f64(&self) -> f64 {
        match self {
            Self::Num(n) => *n,
            other => panic!("expected JSON number, got {other:?}"),
        }
    }

    fn as_bool(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            other => panic!("expected JSON boolean, got {other:?}"),
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn parse_document(src: &'a str) -> Result<JsonVal, String> {
        let mut p = Self {
            bytes: src.as_bytes(),
            pos: 0,
        };
        p.skip_ws();
        let val = p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing bytes at offset {}", p.pos));
        }
        Ok(val)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b't') => self.expect_literal(b"true", JsonVal::Bool(true)),
            Some(b'f') => self.expect_literal(b"false", JsonVal::Bool(false)),
            Some(b'n') => self.expect_literal(b"null", JsonVal::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(other) => Err(format!(
                "unexpected byte `{}` (0x{other:02x}) at offset {} (Infinity/NaN are forbidden in RFC 8259 JSON)",
                other as char, self.pos
            )),
            None => Err("unexpected EOF".to_string()),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], out: JsonVal) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(out)
        } else {
            Err(format!("invalid literal at offset {}", self.pos))
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected `\"` at offset {}", self.pos));
        }
        self.pos += 1;
        let start_src = std::str::from_utf8(&self.bytes[self.pos..])
            .map_err(|_| "invalid UTF-8 in JSON input".to_string())?;
        let mut out = String::new();
        let mut chars = start_src.char_indices();
        while let Some((byte_off, ch)) = chars.next() {
            if ch == '"' {
                self.pos += byte_off + 1;
                return Ok(out);
            }
            if (ch as u32) < 0x20 {
                return Err(format!(
                    "unescaped control character U+{:04X} at offset {}",
                    ch as u32,
                    self.pos + byte_off
                ));
            }
            if ch == '\\' {
                let (_, esc) = chars
                    .next()
                    .ok_or_else(|| "unterminated escape in JSON string".to_string())?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000c}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let mut hex = String::with_capacity(4);
                        for _ in 0..4 {
                            let (_, hc) = chars
                                .next()
                                .ok_or_else(|| "incomplete \\uXXXX escape".to_string())?;
                            if !hc.is_ascii_hexdigit() {
                                return Err(format!("non-hex digit `{hc}` in \\uXXXX escape"));
                            }
                            hex.push(hc);
                        }
                        let code = u32::from_str_radix(&hex, 16)
                            .map_err(|_| "bad \\uXXXX hex".to_string())?;
                        let decoded = char::from_u32(code)
                            .ok_or_else(|| format!("surrogate codepoint U+{code:04X}"))?;
                        out.push(decoded);
                    }
                    other => return Err(format!("invalid JSON escape `\\{other}`")),
                }
            } else {
                out.push(ch);
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(format!("leading zero in JSON number at offset {start}"));
                }
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid JSON number at offset {start}")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("missing fraction digits at offset {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(format!("missing exponent digits at offset {}", self.pos));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let num_str = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in JSON number".to_string())?;
        let val: f64 = num_str
            .parse()
            .map_err(|_| format!("unparsable JSON number `{num_str}`"))?;
        if !val.is_finite() {
            return Err(format!("non-finite JSON number `{num_str}`"));
        }
        Ok(JsonVal::Num(val))
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                other => {
                    return Err(format!(
                        "expected `,` or `]` in array at offset {}, got {other:?}",
                        self.pos
                    ))
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries: Vec<(String, JsonVal)> = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if entries.iter().any(|(k, _)| k == &key) {
                return Err(format!("duplicate JSON object key `{key}`"));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected `:` after key `{key}`"));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(entries));
                }
                other => {
                    return Err(format!(
                        "expected `,` or `}}` in object at offset {}, got {other:?}",
                        self.pos
                    ))
                }
            }
        }
    }
}

/// Recursively verifies that every leaf input or container under `inputs` is explicitly
/// tagged with `"status": "estimate"`.
fn assert_all_inputs_tagged_estimate(node: &JsonVal, path: &str) {
    match node {
        JsonVal::Obj(entries) => {
            let status = entries
                .iter()
                .find(|(k, _)| k == "status")
                .unwrap_or_else(|| panic!("input object at `{path}` is missing `status` tag"));
            assert_eq!(
                status.1.as_str(),
                "estimate",
                "input object at `{path}` must have `\"status\": \"estimate\"`"
            );
            for (k, v) in entries {
                if k == "status" || k == "value" && !matches!(v, JsonVal::Arr(_) | JsonVal::Obj(_))
                {
                    continue;
                }
                if matches!(v, JsonVal::Obj(_) | JsonVal::Arr(_)) {
                    assert_all_inputs_tagged_estimate(v, &format!("{path}.{k}"));
                }
            }
        }
        JsonVal::Arr(items) => {
            for (idx, item) in items.iter().enumerate() {
                if matches!(item, JsonVal::Obj(_) | JsonVal::Arr(_)) {
                    assert_all_inputs_tagged_estimate(item, &format!("{path}[{idx}]"));
                }
            }
        }
        _ => {}
    }
}

#[test]
fn json_string_escaping_and_non_finite_null_encoding() {
    // Source: RFC 8259 §7 (Strings) and §6 (Numbers: "Numeric values that cannot be
    // represented in the grammar below (such as Infinity and NaN) are not permitted.")
    let mut buf = String::new();
    push_json_str(
        &mut buf,
        "quote\"slash\\bs\u{0008}ff\u{000c}nl\ncr\rtab\tctrl\u{0000}\u{001f}ok",
    );
    assert_eq!(
        buf,
        "\"quote\\\"slash\\\\bs\\bff\\fnl\\ncr\\rtab\\tctrl\\u0000\\u001fok\""
    );
    let parsed = StrictJsonParser::parse_document(&buf).expect("escaped string must parse");
    assert_eq!(
        parsed.as_str(),
        "quote\"slash\\bs\u{0008}ff\u{000c}nl\ncr\rtab\tctrl\u{0000}\u{001f}ok"
    );

    for non_finite in [f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
        let mut num_buf = String::new();
        push_json_f64(&mut num_buf, non_finite);
        assert_eq!(
            num_buf, "null",
            "non-finite {non_finite} must print as null"
        );
    }

    let mut neg_zero_buf = String::new();
    push_json_f64(&mut neg_zero_buf, -0.0);
    assert_eq!(neg_zero_buf, "0");
}

#[test]
fn cli_parser_accepts_valid_flags_and_rejects_bad_inputs() {
    // Default (no args): T = 120.0 s, $0.05/kWh, Markdown, no overrides.
    let def = parse_cli_args(std::iter::empty::<&str>()).expect("empty args must succeed");
    assert_eq!(def.format, OutputFormat::Markdown);
    assert_rel_close(def.block_time_secs, DEFAULT_BLOCK_TIME_SECS, "default T");
    assert_rel_close(
        def.industrial_usd_per_kwh,
        DEFAULT_USD_PER_KWH,
        "default kWh",
    );
    assert!(def.is_default_inputs());

    // Named profiles via `=` and two-token `<profile> <price>` forms:
    let cfg = parse_cli_args([
        "--json",
        "--block-time-secs",
        "90",
        "--usd-per-kwh=0.08",
        "--gpu-usd-per-hr",
        "rtx4090=0.56",
        "--gpu-usd-per-hr",
        "h100",
        "3.15",
        "--fpga-usd-per-hr",
        "vu13p=1.89",
    ])
    .expect("valid overrides must parse");
    assert_eq!(cfg.format, OutputFormat::Json);
    assert_rel_close(cfg.block_time_secs, 90.0, "override T");
    assert_rel_close(cfg.industrial_usd_per_kwh, 0.08, "override kWh");
    assert_rel_close(
        cfg.rtx4090_usd_per_hr.expect("rtx4090 override"),
        0.56,
        "rtx4090 override",
    );
    assert_rel_close(
        cfg.h100_usd_per_hr.expect("h100 override"),
        3.15,
        "h100 override",
    );
    assert_rel_close(
        cfg.vu13p_usd_per_hr.expect("vu13p override"),
        1.89,
        "vu13p override",
    );
    assert!(!cfg.is_default_inputs());

    // Exact profile names and shorthand numeric defaults:
    assert_eq!(
        GpuProfileSelector::parse("Consumer GPU (RTX 4090 spot) [est]").unwrap(),
        GpuProfileSelector::Rtx4090
    );
    assert_eq!(
        GpuProfileSelector::parse("AI Datacenter GPU (H100/B200 spot) [est]").unwrap(),
        GpuProfileSelector::H100
    );
    assert_eq!(
        FpgaProfileSelector::parse("FPGA (VU13P-class spot) [est]").unwrap(),
        FpgaProfileSelector::Vu13p
    );

    let shorthand = parse_cli_args(["--gpu-usd-per-hr", "0.75", "--fpga-usd-per-hr=2.25"])
        .expect("shorthand default-profile overrides must parse");
    assert_rel_close(shorthand.rtx4090_usd_per_hr.unwrap(), 0.75, "shorthand gpu");
    assert_eq!(shorthand.h100_usd_per_hr, None);
    assert_rel_close(shorthand.vu13p_usd_per_hr.unwrap(), 2.25, "shorthand fpga");

    // Bad inputs that MUST be refused (zero, negative, NaN, inf, -inf, unparsable,
    // missing values, unknown profile names, unknown flags):
    let bad_arg_lists: &[&[&str]] = &[
        &["--unknown-flag"],
        &["positional"],
        &["--help"],
        &["--block-time-secs"],
        &["--block-time-secs", "0"],
        &["--block-time-secs", "-0.0"],
        &["--block-time-secs", "-120"],
        &["--block-time-secs", "NaN"],
        &["--block-time-secs", "inf"],
        &["--block-time-secs", "Infinity"],
        &["--block-time-secs", "-inf"],
        &["--block-time-secs", "abc"],
        &["--block-time-secs="],
        &["--block-time-secs", " 120 "],
        &["--usd-per-kwh"],
        &["--usd-per-kwh", "0"],
        &["--usd-per-kwh", "-0.05"],
        &["--usd-per-kwh", "NaN"],
        &["--usd-per-kwh", "inf"],
        &["--usd-per-kwh", "notanumber"],
        &["--gpu-usd-per-hr"],
        &["--gpu-usd-per-hr", "0"],
        &["--gpu-usd-per-hr", "-1.0"],
        &["--gpu-usd-per-hr", "NaN"],
        &["--gpu-usd-per-hr", "inf"],
        &["--gpu-usd-per-hr", "rtx4090"],
        &["--gpu-usd-per-hr", "rtx4090=0"],
        &["--gpu-usd-per-hr", "rtx4090=-0.4"],
        &["--gpu-usd-per-hr", "rtx4090=NaN"],
        &["--gpu-usd-per-hr", "rtx4090=inf"],
        &["--gpu-usd-per-hr", "asic=1.0"],
        &["--gpu-usd-per-hr", "vu13p=1.0"],
        &["--gpu-usd-per-hr", "garbage"],
        &["--fpga-usd-per-hr"],
        &["--fpga-usd-per-hr", "0"],
        &["--fpga-usd-per-hr", "-1.5"],
        &["--fpga-usd-per-hr", "NaN"],
        &["--fpga-usd-per-hr", "inf"],
        &["--fpga-usd-per-hr", "vu13p"],
        &["--fpga-usd-per-hr", "vu13p=0"],
        &["--fpga-usd-per-hr", "vu13p=-1.5"],
        &["--fpga-usd-per-hr", "vu13p=NaN"],
        &["--fpga-usd-per-hr", "rtx4090=1.5"],
    ];

    for bad in bad_arg_lists {
        let res = parse_cli_args(*bad);
        assert!(
            res.is_err(),
            "expected CLI args {bad:?} to be rejected, but got {res:?}"
        );
        let msg = res.unwrap_err();
        assert!(
            !msg.trim().is_empty(),
            "rejection message for {bad:?} must be non-empty"
        );
    }
}

#[test]
fn binary_exits_nonzero_with_message_on_bad_flags_and_matches_default_markdown() {
    let bin = env!("CARGO_BIN_EXE_adversary-sim");

    // 1. Default run with zero arguments exits 0 and matches `render_markdown(&run_simulation(&default))`
    //    and has the expected line count and hand-computed anchor lines.
    let ok_out = Command::new(bin)
        .output()
        .expect("failed to execute adversary-sim binary");
    assert!(
        ok_out.status.success(),
        "default run must exit 0, stderr={}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(ok_out.stderr.is_empty(), "default run stderr must be empty");

    let expected_md = render_markdown(&run_simulation(&SimConfig::default()));
    assert_eq!(ok_out.stdout, expected_md.as_bytes());
    // Line count: 113 lines for the six older tables, plus 11 for A1c (2 blank lines, a
    // heading, 2 header lines, 6 rows).
    //   Anchor lines, starting with `# Post-Quantum Reserve — Adversary Simulation Report`
    //   Row 1 (Cold-Start 1 MW RTX 4090): units = 20_000/7 ≈ 2857, 6-block = 1_600/7 ≈ $229, 1h = 8_000/7 ≈ $1143
    //   Row 21 (Mature 100 MW ASIC): units = 250_000, 6-block = $1000, 1h = $5000, sunk = 250_000 * $1_431 = $357750000
    //   A1c row 3 (Cold-Start 100 MW): 25_000 FPGAs + 150_000 RTX 4090s + 550_000/63 ≈ 8730 H100s, 1h = 7_242_500/63 ≈ $114960, 6-block ≈ $22992
    assert_eq!(
        ok_out.stdout.iter().filter(|&&b| b == b'\n').count(),
        124,
        "line count of the seven tables"
    );
    assert!(expected_md.contains(
        "| Cold-Start (Honest=GPU) | 1 MW | 0.007 | Consumer GPU (RTX 4090 spot) [est] | 2857 | Feasible | $229 | $1143 | $0 | $1143 |"
    ));
    assert!(expected_md.contains(
        "| Mature (Honest=ASIC) | 100 MW | 225.000 | Dedicated SHA3-256(BLAKE3) ASIC [est] | 250000 | Feasible | $1000 | $5000 | $357750000 | $357755000 |"
    ));
    assert!(expected_md.contains(
        "| Cold-Start (Honest=GPU) | 100 MW | 0.714 | 1.125 | 157.50 MW | 25000 × FPGA (VU13P-class spot) [est] + 150000 × Consumer GPU (RTX 4090 spot) [est] + 8730 × AI Datacenter GPU (H100/B200 spot) [est] | Feasible | $22992 | $114960 |"
    ));
    assert!(expected_md.contains(
        "| Mature (Honest=ASIC) | 1 MW | 2.250 | 1.125 | 0.50 MW | — | INFEASIBLE (exceeds all rentals) | — | — |"
    ));
    assert!(expected_md.contains(
        "| Two-family SHA3-256(BLAKE3) (0 MW peer at launch) | 10 MW | 0 MW | N/A | N/A | NO |"
    ));

    // 2. Bad invocations must return non-zero exit code and write a clear message to stderr.
    let bad_cli_cases: &[&[&str]] = &[
        &["--bogus"],
        &["--block-time-secs", "0"],
        &["--block-time-secs", "-5"],
        &["--usd-per-kwh", "NaN"],
        &["--gpu-usd-per-hr", "rtx4090=inf"],
        &["--fpga-usd-per-hr", "unknown=1.5"],
    ];
    for bad_args in bad_cli_cases {
        let out = Command::new(bin)
            .args(*bad_args)
            .output()
            .expect("failed to execute adversary-sim with bad args");
        assert!(
            !out.status.success(),
            "args {bad_args:?} must exit non-zero"
        );
        assert!(
            out.stdout.is_empty(),
            "args {bad_args:?} must not print partial report to stdout"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("error:"),
            "stderr for {bad_args:?} must start with clear error message, got: {stderr}"
        );
    }
}

#[test]
fn default_json_schema_null_infinity_and_estimate_labels() {
    // Source of expected values (hand / Python `fractions.Fraction` arithmetic):
    //   - schema = 1
    //   - 7 table arrays with row counts:
    //       a1_attack_cost:            3 MW * 3 cold-start + 3 MW * 4 mature = 21 rows
    //       a1b_algorithm_sharing:     3 PoW peer cases = 3 rows
    //       a1c_combined_rental:       2 regimes * 3 MW = 6 rows
    //       a2a_single_side_liveness:  3 drops * (1 ASERT + 3 epoch phases) = 12 rows
    //       a2b_partition_rejoin:      2 splits * 2 durations = 4 rows
    //       a3a_differential_orphan:   2 slow links * 2 relay modes * 6 envelopes = 24 rows
    //       a3b_mempool_overlap_sweep: 2 envelopes * 2 slow links * 4 overlaps = 16 rows
    //   - A1b row 2 (`0 MW` peer): `external_share_needed_pct = +inf` and
    //     `six_block_bribe_opex_usd = +inf` in Rust MUST serialize as JSON `null`,
    //     and raw JSON text must contain neither `Infinity` nor `NaN`.
    //   - A1 row 0 (Cold-Start, 1 MW, RTX 4090 vs RTX 4090, T=120, $0.05/kWh):
    //       honest_units = 1_000_000 / 350 = 20_000 / 7
    //       honest_ph    = (20_000 / 7) * 2.5 / 1_000_000 = 1 / 140
    //       1h_opex      = (20_000 / 7) * 0.40 = 8_000 / 7
    //       6b_opex      = (8_000 / 7) * (720 / 3_600) = 1_600 / 7
    //       day_opex     = (8_000 / 7) * 24 = 192_000 / 7
    //   - A3a row 0 (Starlink LEO, Raw, T=15 s, B_max=256 KiB):
    //       size_scale = 256 / 2048 = 1/8 = 0.125
    //       cold_verify = 0.15 * 0.125 = 0.01875 s
    //       wire_secs = (256 * 1024 * 8) / 15_000_000 = 2_097_152 / 15_000_000 = 0.13981013333333333 s
    //       publish_delay = 1.5 * 0.15 + 0.13981013333333333 + 0.01875 = 0.38356013333333333 s
    //       header_mb_per_year = (144 * (365.25 * 86400 / 15)) / 1_048_576 = 302_952_960 / 1_048_576 = 591_705 / 2_048 = 288.91845703125
    let cfg = parse_cli_args(["--json"]).expect("--json must parse");
    let report = run_simulation(&cfg);
    let raw_json = render_json(&report);

    assert!(
        !raw_json.contains("Infinity") && !raw_json.contains("NaN"),
        "JSON output must never emit Infinity or NaN"
    );

    let doc = StrictJsonParser::parse_document(&raw_json).expect("rendered JSON must be RFC 8259");
    assert_rel_close(
        doc.get("schema").as_f64(),
        f64::from(JSON_SCHEMA_VERSION),
        "schema",
    );
    assert!(
        doc.get("evidence_status").as_str().contains("[estimate]"),
        "evidence_status must note [estimate]"
    );

    let inputs = doc.get("inputs");
    assert_all_inputs_tagged_estimate(inputs, "inputs");
    assert_rel_close(
        inputs.get("block_time_secs").get("value").as_f64(),
        120.0,
        "inputs.block_time_secs",
    );
    assert_rel_close(
        inputs.get("industrial_usd_per_kwh").get("value").as_f64(),
        0.05,
        "inputs.industrial_usd_per_kwh",
    );

    let hw = inputs.get("hardware_profiles").as_arr();
    assert_eq!(hw.len(), 4);
    assert_rel_close(
        hw[0].get("spot_rental_usd_per_hr").get("value").as_f64(),
        0.40,
        "default rtx4090 rental",
    );
    assert!(
        hw[3].get("spot_rental_usd_per_hr").get("value").is_null(),
        "dedicated ASIC has no spot rental price (null)"
    );

    let a1 = doc.get("a1_attack_cost").as_arr();
    let a1b = doc.get("a1b_algorithm_sharing").as_arr();
    let a1c = doc.get("a1c_combined_rental").as_arr();
    let a2a = doc.get("a2a_single_side_liveness").as_arr();
    let a2b = doc.get("a2b_partition_rejoin").as_arr();
    let a3a = doc.get("a3a_differential_orphan").as_arr();
    let a3b = doc.get("a3b_mempool_overlap_sweep").as_arr();

    assert_eq!(a1.len(), 21);
    assert_eq!(a1b.len(), 3);
    assert_eq!(a1c.len(), 6);
    assert_eq!(a2a.len(), 12);
    assert_eq!(a2b.len(), 4);
    assert_eq!(a3a.len(), 24);
    assert_eq!(a3b.len(), 16);

    // Check hand-derived A1 row 0:
    assert_rel_close(
        a1[0].get("honest_ph_per_sec").as_f64(),
        1.0 / 140.0,
        "a1[0].honest_ph_per_sec",
    );
    assert_rel_close(
        a1[0].get("attacker_units").as_f64(),
        20_000.0 / 7.0,
        "a1[0].attacker_units",
    );
    assert_eq!(a1[0].get("feasibility").as_str(), "Feasible");
    assert_rel_close(
        a1[0].get("six_block_opex_usd").as_f64(),
        1_600.0 / 7.0,
        "a1[0].six_block_opex_usd",
    );
    assert_rel_close(
        a1[0].get("one_hour_opex_usd").as_f64(),
        8_000.0 / 7.0,
        "a1[0].one_hour_opex_usd",
    );
    assert_rel_close(
        a1[0].get("day_opex_usd").as_f64(),
        192_000.0 / 7.0,
        "a1[0].day_opex_usd",
    );

    // Check A1b row 0 (500 MW peer: share = 10/500 * 100 = 2.0%, bribe = 10_000 * 0.10 * 0.2 = $200)
    // and row 2 (0 MW peer: infinite share & bribe serialized as JSON `null`):
    assert_rel_close(
        a1b[0].get("external_share_needed_pct").as_f64(),
        2.0,
        "a1b[0].share",
    );
    assert_rel_close(
        a1b[0].get("six_block_bribe_opex_usd").as_f64(),
        200.0,
        "a1b[0].bribe",
    );
    assert!(a1b[0].get("feasible_from_external_chain").as_bool());

    assert!(
        a1b[2].get("external_share_needed_pct").is_null(),
        "infinite external_share_needed_pct must serialize as null"
    );
    assert!(
        a1b[2].get("six_block_bribe_opex_usd").is_null(),
        "infinite six_block_bribe_opex_usd must serialize as null"
    );
    assert!(!a1b[2].get("feasible_from_external_chain").as_bool());

    // Check A1c row 2 (100 MW of GPUs: 25_000 FPGAs, 150_000 RTX 4090s, then 550_000/63 H100s) and row 3
    // (1 MW of ASICs exceeds all rentals: costs are `null`):
    assert_eq!(a1c[2].get("feasibility").as_str(), "Feasible");
    assert_rel_close(
        a1c[2].get("one_hour_opex_usd").as_f64(),
        7_242_500.0 / 63.0,
        "a1c[2].1h",
    );
    for (key, value) in [
        ("six_block_opex_usd", 1_448_500.0 / 63.0),
        ("day_opex_usd", 57_940_000.0 / 21.0),
        ("pool_matches_mw", 157.5),
    ] {
        assert_rel_close(a1c[2].get(key).as_f64(), value, key);
    }
    let rented = a1c[2].get("rented_units").as_arr();
    assert_eq!(rented.len(), 3);
    assert_eq!(
        rented[1].get("profile").as_str(),
        "Consumer GPU (RTX 4090 spot) [est]"
    );
    assert_rel_close(
        rented[1].get("units").as_f64(),
        150_000.0,
        "a1c[2].rtx4090",
    );
    assert_rel_close(
        rented[2].get("units").as_f64(),
        550_000.0 / 63.0,
        "a1c[2].h100",
    );
    assert_eq!(a1c[3].get("feasibility").as_str(), "ExceedsSpotLiquidity");
    assert!(a1c[3].get("one_hour_opex_usd").is_null());
    assert_rel_close(a1c[3].get("pool_ph_per_sec").as_f64(), 1.125, "a1c[3].pool");

    // Check A2a initial stall hand arithmetic: 40% drop -> remaining 0.6 -> 120 / 0.6 = 200.0 s
    assert_rel_close(
        a2a[0].get("initial_stall_block_secs").as_f64(),
        200.0,
        "a2a[0].initial_stall_block_secs",
    );

    // Check A3a row 0 hand arithmetic:
    assert_rel_close(
        a3a[0].get("header_mb_per_year").as_f64(),
        591_705.0 / 2_048.0,
        "a3a[0].header_mb_per_year",
    );
    assert_rel_close(
        a3a[0].get("publish_delay_secs").as_f64(),
        0.225 + (2_097_152.0 / 15_000_000.0) + 0.018_75,
        "a3a[0].publish_delay_secs",
    );
}

#[test]
fn overrides_propagate_to_a1_and_a1b_in_exact_hand_arithmetic() {
    // Source: independent hand / Python `fractions.Fraction` calculation:
    //   Overrides:
    //     --block-time-secs 90        => six_block_hours = (6 * 90) / 3_600 = 540 / 3_600 = 3 / 20 = 0.15 hr
    //     --usd-per-kwh 0.08          => 2 / 25 USD/kWh
    //     --gpu-usd-per-hr rtx4090=0.56 => 14 / 25 USD/hr
    //     --gpu-usd-per-hr h100=3.15    => 63 / 20 USD/hr
    //     --fpga-usd-per-hr vu13p=1.89  => 189 / 100 USD/hr
    //
    //   Cold-Start 10 MW (`Honest = RTX 4090`: 2.5 GH/s, 350 W => honest_gh = 25_000_000 / 350 = 500_000 / 7 GH/s):
    //     - Row 3 (Attacker = RTX 4090 @ $0.56/hr):
    //         units   = (500_000 / 7) / (5 / 2) = 200_000 / 7
    //         1h_opex = (200_000 / 7) * (14 / 25) = 8_000 * 2 = $16_000.0 (exact integer!)
    //         6b_opex = 16_000 * (3 / 20) = $2_400.0
    //         day_opex= 16_000 * 24 = $384_000.0
    //     - Row 4 (Attacker = H100 @ $3.15/hr):
    //         units   = (500_000 / 7) / (9 / 2) = 1_000_000 / 63
    //         1h_opex = (1_000_000 / 63) * (63 / 20) = $50_000.0 (exact integer!)
    //         6b_opex = 50_000 * (3 / 20) = $7_500.0
    //         day_opex= 50_000 * 24 = $1_200_000.0
    //     - Row 5 (Attacker = VU13P @ $1.89/hr):
    //         units   = (500_000 / 7) / 12 = 125_000 / 21
    //         1h_opex = (125_000 / 21) * (189 / 100) = 1_250 * 9 = $11_250.0 (exact integer!)
    //         6b_opex = 11_250 * (3 / 20) = $1_687.5
    //         day_opex= 11_250 * 24 = $270_000.0
    //
    //   Mature 10 MW (`Honest = ASIC`: 900 GH/s, 400 W => honest_gh = 22_500_000 GH/s = 22.5 PH/s):
    //     - Row 13 (Attacker = RTX 4090 @ $0.56/hr):
    //         units   = 22_500_000 / 2.5 = 9_000_000 > 150_000 (ExceedsSpotLiquidity)
    //         1h_opex = 9_000_000 * 0.56 = $5_040_000.0, 6b_opex = $756_000.0
    //     - Row 14 (Attacker = H100 @ $3.15/hr):
    //         units   = 22_500_000 / 4.5 = 5_000_000 > 100_000 (ExceedsSpotLiquidity)
    //         1h_opex = 5_000_000 * 3.15 = $15_750_000.0, 6b_opex = $2_362_500.0
    //     - Row 15 (Attacker = VU13P @ $1.89/hr):
    //         units   = 22_500_000 / 12 = 1_875_000 > 25_000 (ExceedsSpotLiquidity)
    //         1h_opex = 1_875_000 * 1.89 = $3_543_750.0, 6b_opex = $531_562.5
    //     - Row 16 (Attacker = ASIC, electricity-driven @ $0.08/kWh):
    //         units   = 22_500_000 / 900 = 25_000 (Feasible)
    //         hourly_per_unit = (400 / 1_000) * 0.08 = $0.032/hr
    //         1h_opex = 25_000 * 0.032 = $800.0
    //         6b_opex = 800 * 0.15 = $120.0
    //         day_opex= 800 * 24 = $19_200.0
    //         sunk_capex = 25_000 * 1_431 = $35_775_000.0
    //         total_1h = $35_775_800.0
    //
    //   A1c Combined rental, cold-start 100 MW (5_000_000/7 GH/s), at the overridden prices:
    //     25_000 FPGAs @ $1.89 = $47_250, then 150_000 RTX 4090s @ $0.56 = $84_000,
    //     then 550_000/63 H100s @ $3.15 = $27_500
    //     1h_opex = $158_750.0, 6b_opex = 158_750 * 0.15 = $23_812.5
    //
    //   A1b Algorithm-Sharing (`T = 90 s`, `$0.08/kWh`):
    //     - Feasible rows (500 MW and 100 MW peers against 10 MW target):
    //         bribe_opex = (10 * 1_000 kW) * (2 * $0.08/kWh) * 0.15 hr = 10_000 * 0.16 * 0.15 = $240.0
    let cfg = parse_cli_args([
        "--json",
        "--block-time-secs=90",
        "--usd-per-kwh",
        "0.08",
        "--gpu-usd-per-hr",
        "rtx4090=0.56",
        "--gpu-usd-per-hr=h100=3.15",
        "--fpga-usd-per-hr",
        "vu13p",
        "1.89",
    ])
    .expect("override args must parse");

    let report = run_simulation(&cfg);

    // Check struct values first:
    assert_rel_close(
        report.a1_attack_cost[3].six_block_opex_usd,
        2_400.0,
        "10MW cold rtx 6b",
    );
    assert_rel_close(
        report.a1_attack_cost[3].one_hour_opex_usd,
        16_000.0,
        "10MW cold rtx 1h",
    );
    assert_rel_close(
        report.a1_attack_cost[3].day_opex_usd,
        384_000.0,
        "10MW cold rtx 24h",
    );

    assert_rel_close(
        report.a1_attack_cost[4].six_block_opex_usd,
        7_500.0,
        "10MW cold h100 6b",
    );
    assert_rel_close(
        report.a1_attack_cost[4].one_hour_opex_usd,
        50_000.0,
        "10MW cold h100 1h",
    );
    assert_rel_close(
        report.a1_attack_cost[4].day_opex_usd,
        1_200_000.0,
        "10MW cold h100 24h",
    );

    assert_rel_close(
        report.a1_attack_cost[5].six_block_opex_usd,
        1_687.5,
        "10MW cold fpga 6b",
    );
    assert_rel_close(
        report.a1_attack_cost[5].one_hour_opex_usd,
        11_250.0,
        "10MW cold fpga 1h",
    );
    assert_rel_close(
        report.a1_attack_cost[5].day_opex_usd,
        270_000.0,
        "10MW cold fpga 24h",
    );

    assert_eq!(
        report.a1_attack_cost[13].feasibility,
        SpotFeasibility::ExceedsSpotLiquidity
    );
    assert_rel_close(
        report.a1_attack_cost[13].six_block_opex_usd,
        756_000.0,
        "10MW mature rtx 6b",
    );
    assert_rel_close(
        report.a1_attack_cost[14].six_block_opex_usd,
        2_362_500.0,
        "10MW mature h100 6b",
    );
    assert_rel_close(
        report.a1_attack_cost[15].six_block_opex_usd,
        531_562.5,
        "10MW mature fpga 6b",
    );
    assert_eq!(
        report.a1_attack_cost[16].feasibility,
        SpotFeasibility::Feasible
    );
    assert_rel_close(
        report.a1_attack_cost[16].six_block_opex_usd,
        120.0,
        "10MW mature asic 6b",
    );
    assert_rel_close(
        report.a1_attack_cost[16].one_hour_opex_usd,
        800.0,
        "10MW mature asic 1h",
    );
    assert_rel_close(
        report.a1_attack_cost[16].day_opex_usd,
        19_200.0,
        "10MW mature asic 24h",
    );
    assert_rel_close(
        report.a1_attack_cost[16].total_1h_at_risk_usd,
        35_775_800.0,
        "10MW mature asic tot1h",
    );

    assert_rel_close(
        report.a1c_combined_rental[2].one_hour_opex_usd,
        158_750.0,
        "100MW combined 1h override",
    );
    assert_rel_close(
        report.a1c_combined_rental[2].six_block_opex_usd,
        23_812.5,
        "100MW combined 6b override",
    );

    assert_rel_close(
        report.a1b_algorithm_sharing[0].six_block_bribe_opex_usd,
        240.0,
        "a1b[0] bribe override",
    );
    assert_rel_close(
        report.a1b_algorithm_sharing[1].six_block_bribe_opex_usd,
        240.0,
        "a1b[1] bribe override",
    );

    // Check serialized JSON reflects the overridden `[estimate]` inputs and computed values:
    let json_text = render_json(&report);
    let doc = StrictJsonParser::parse_document(&json_text).expect("override JSON must parse");
    let inputs = doc.get("inputs");
    assert_all_inputs_tagged_estimate(inputs, "inputs");

    assert_rel_close(
        inputs.get("block_time_secs").get("value").as_f64(),
        90.0,
        "json inputs.block_time_secs",
    );
    assert_rel_close(
        inputs.get("industrial_usd_per_kwh").get("value").as_f64(),
        0.08,
        "json inputs.industrial_usd_per_kwh",
    );

    let hw = inputs.get("hardware_profiles").as_arr();
    assert_rel_close(
        hw[0].get("spot_rental_usd_per_hr").get("value").as_f64(),
        0.56,
        "json rtx4090 rental",
    );
    assert_rel_close(
        hw[1].get("spot_rental_usd_per_hr").get("value").as_f64(),
        3.15,
        "json h100 rental",
    );
    assert_rel_close(
        hw[2].get("spot_rental_usd_per_hr").get("value").as_f64(),
        1.89,
        "json vu13p rental",
    );

    let a1_json = doc.get("a1_attack_cost").as_arr();
    assert_rel_close(
        a1_json[3].get("one_hour_opex_usd").as_f64(),
        16_000.0,
        "json a1[3].1h",
    );
    assert_rel_close(
        a1_json[4].get("one_hour_opex_usd").as_f64(),
        50_000.0,
        "json a1[4].1h",
    );
    assert_rel_close(
        a1_json[5].get("one_hour_opex_usd").as_f64(),
        11_250.0,
        "json a1[5].1h",
    );
    assert_rel_close(
        a1_json[16].get("total_1h_at_risk_usd").as_f64(),
        35_775_800.0,
        "json a1[16].tot1h",
    );

    // Markdown output with overrides also labels overridden parameters `[estimate]`:
    let md_text = render_markdown(&report);
    assert!(
        md_text.contains("`T = 90 s` [estimate], `$0.08/kWh` [estimate]"),
        "overridden Markdown header must label T and $/kWh as [estimate]"
    );
    assert!(md_text.contains(
        "| Cold-Start (Honest=GPU) | 10 MW | 0.071 | Consumer GPU (RTX 4090 spot) [est] | 28571 | Feasible | $2400 | $16000 | $0 | $16000 |"
    ));
}

/// Every JSON field and input equals the model value it is named after. `model_checks.rs` pins
/// the A1 and A3 model values by hand arithmetic; the A2 values are not pinned there.
#[test]
fn every_json_field_and_input_matches_the_model() {
    use adversary_sim::{a1_rental, a2_partition, a3_starlink};

    fn same(json: &JsonVal, key: &str, want: f64) {
        let got = json.get(key);
        let got = if matches!(got, JsonVal::Obj(_)) {
            got.get("value")
        } else {
            got
        };
        match got {
            JsonVal::Null => assert!(!want.is_finite(), "{key}: null, want {want}"),
            JsonVal::Bool(b) => assert_eq!(f64::from(u8::from(*b)), want, "{key}"),
            other => assert_eq!(other.as_f64(), want, "{key}"),
        }
    }
    macro_rules! fields {
        ($json:expr, $row:expr, $($f:ident),+) => { $(same($json, stringify!($f), $row.$f as f64);)+ };
    }
    macro_rules! flags {
        ($json:expr, $row:expr, $($f:ident),+) => { $(same($json, stringify!($f), f64::from(u8::from($row.$f)));)+ };
    }
    macro_rules! names {
        ($json:expr, $row:expr, $($f:ident),+) => { $(assert_eq!($json.get(stringify!($f)).as_str(), $row.$f);)+ };
    }
    /// The numbers of one list input.
    fn list(inputs: &JsonVal, key: &str) -> Vec<f64> {
        let items = inputs.get(key).get("value").as_arr();
        items.iter().map(JsonVal::as_f64).collect()
    }
    /// The distinct values of a column, in table order.
    fn column(rows: &[JsonVal], key: &str) -> Vec<f64> {
        let mut seen = Vec::new();
        for v in rows.iter().map(|r| r.get(key).as_f64()) {
            if !seen.contains(&v) {
                seen.push(v);
            }
        }
        seen
    }

    let doc =
        StrictJsonParser::parse_document(&render_json(&run_simulation(&SimConfig::default())))
            .expect("valid JSON");
    // A new table must be added here and compared below.
    let JsonVal::Obj(top) = &doc else {
        panic!("not an object")
    };
    let mut keys: Vec<&str> = top.iter().map(|(k, _)| k.as_str()).collect();
    keys.sort_unstable();
    let known = "a1_attack_cost a1b_algorithm_sharing a1c_combined_rental \
                 a2a_single_side_liveness a2b_partition_rejoin a3a_differential_orphan \
                 a3b_mempool_overlap_sweep evidence_status inputs schema";
    assert_eq!(keys.join(" "), known);
    let table = |key: &str| doc.get(key).as_arr();
    let inputs = doc.get("inputs");

    let rows = a1_rental::run_a1_matrices(120.0, 0.05);
    assert_eq!(table("a1_attack_cost").len(), rows.len());
    for (j, r) in table("a1_attack_cost").iter().zip(&rows) {
        names!(j, r, regime, honest_profile, attacker_profile);
        assert_eq!(
            j.get("feasibility").as_str(),
            format!("{:?}", r.feasibility)
        );
        fields!(
            j,
            r,
            network_mw,
            honest_ph_per_sec,
            attacker_units,
            six_block_opex_usd,
            one_hour_opex_usd
        );
        fields!(j, r, day_opex_usd, sunk_capex_usd, total_1h_at_risk_usd);
    }
    let rows = a1_rental::run_algorithm_sharing_scenarios(120.0, 0.05);
    let cases = inputs
        .get("a1b_algorithm_sharing_cases")
        .get("value")
        .as_arr();
    assert_eq!(
        (table("a1b_algorithm_sharing").len(), cases.len()),
        (rows.len(), rows.len())
    );
    for ((j, case), r) in table("a1b_algorithm_sharing").iter().zip(cases).zip(&rows) {
        names!(j, r, pow_choice);
        names!(case, r, pow_choice);
        fields!(
            j,
            r,
            target_network_mw,
            external_same_algo_mw,
            external_share_needed_pct,
            six_block_bribe_opex_usd
        );
        fields!(case, r, target_network_mw, external_same_algo_mw);
        flags!(j, r, feasible_from_external_chain);
    }
    let rows = a1_rental::run_combined_rental(&a1_rental::reference_profiles(), 120.0);
    assert_eq!(table("a1c_combined_rental").len(), rows.len());
    for (j, r) in table("a1c_combined_rental").iter().zip(&rows) {
        names!(j, r, regime);
        assert_eq!(
            j.get("feasibility").as_str(),
            format!("{:?}", r.feasibility)
        );
        fields!(j, r, network_mw, honest_ph_per_sec, pool_ph_per_sec);
        fields!(j, r, pool_matches_mw, six_block_opex_usd);
        fields!(j, r, one_hour_opex_usd, day_opex_usd);
        let units = j.get("rented_units").as_arr();
        assert_eq!(units.len(), r.rented_units.len());
        for (u, (profile, n)) in units.iter().zip(&r.rented_units) {
            assert_eq!(u.get("profile").as_str(), *profile);
            same(u, "units", *n);
        }
    }
    let rows = a2_partition::run_a2_liveness_matrix();
    assert_eq!(table("a2a_single_side_liveness").len(), rows.len());
    for (j, r) in table("a2a_single_side_liveness").iter().zip(&rows) {
        names!(j, r, algorithm);
        fields!(
            j,
            r,
            drop_pct,
            blocks_produced_in_7_days,
            initial_stall_block_secs,
            hours_to_within_10pct_of_target
        );
    }
    let rows = a2_partition::run_a2_rejoin_matrix();
    assert_eq!(table("a2b_partition_rejoin").len(), rows.len());
    for (j, r) in table("a2b_partition_rejoin").iter().zip(&rows) {
        fields!(
            j,
            r,
            majority_pct,
            minority_pct,
            partition_hours,
            majority_blocks,
            minority_blocks
        );
        fields!(
            j,
            r,
            majority_work_units,
            minority_work_units,
            minority_reorg_depth
        );
        flags!(j, r, majority_wins_heaviest_work);
    }
    for (key, rows) in [
        ("a3a_differential_orphan", a3_starlink::run_a3_matrix()),
        (
            "a3b_mempool_overlap_sweep",
            a3_starlink::run_a3_overlap_sweep(),
        ),
    ] {
        assert_eq!(table(key).len(), rows.len());
        for (j, r) in table(key).iter().zip(&rows) {
            names!(j, r, link, relay_mode);
            fields!(
                j,
                r,
                mempool_overlap_pct,
                block_time_secs,
                block_size_kib,
                header_mb_per_year
            );
            fields!(
                j,
                r,
                publish_delay_secs,
                majority_delay_secs,
                miner_orphan_pct,
                majority_orphan_pct
            );
            fields!(j, r, differential_orphan_pct);
        }
    }

    let profiles = a1_rental::reference_profiles();
    for (j, p) in inputs
        .get("hardware_profiles")
        .as_arr()
        .iter()
        .zip(&profiles)
    {
        names!(j, p, name);
        fields!(j, p, gh_per_sec, watts, unit_capex_usd);
        flags!(j, p, sunk_capex);
        same(
            j,
            "spot_rental_usd_per_hr",
            p.spot_rental_usd_per_hr.unwrap_or(f64::NAN),
        );
        same(
            j,
            "max_rentable_units",
            p.max_rentable_units.unwrap_or(f64::NAN),
        );
    }
    assert_eq!(inputs.get("link_profiles").as_arr().len(), 3);
    for (j, l) in inputs
        .get("link_profiles")
        .as_arr()
        .iter()
        .zip(&a3_starlink::reference_links())
    {
        names!(j, l, name);
        fields!(
            j,
            l,
            rtt_secs,
            uplink_mbps,
            downlink_mbps,
            cold_verify_secs,
            cached_verify_secs
        );
    }
    assert_eq!(
        list(inputs, "a1_network_mw"),
        column(table("a1_attack_cost"), "network_mw")
    );
    let (a2, a3) = (inputs.get("a2_parameters"), inputs.get("a3_parameters"));
    same(a2, "target_spacing_secs", 120.0);
    same(a2, "asert_half_life_secs", 172_800.0);
    let (a2a, a2b) = (
        table("a2a_single_side_liveness"),
        table("a2b_partition_rejoin"),
    );
    assert_eq!(list(a2, "liveness_drop_pcts"), column(a2a, "drop_pct"));
    assert_eq!(
        list(a2, "rejoin_majority_pcts"),
        column(a2b, "majority_pct")
    );
    assert_eq!(
        list(a2, "rejoin_partition_hours"),
        column(a2b, "partition_hours")
    );
    let phases = list(a2, "epoch_2016_blocks_remaining");
    assert_eq!(phases.len(), 3);
    for (k, row) in phases.iter().zip(&a2a[1..4]) {
        assert!(row.get("algorithm").as_str().contains(&format!("k={k} ")));
    }
    // Re-run one Raw and one Compact row from the printed inputs: they must be the inputs used.
    let links = a3_starlink::reference_links();
    let alpha = a3.get("miner_share_alpha").get("value").as_f64();
    let overlap = a3
        .get("matrix_compact_mempool_overlap_pct")
        .get("value")
        .as_f64();
    let envelopes = a3.get("proportional_envelopes").get("value").as_arr();
    assert_eq!(envelopes.len(), 6);
    for (i, env) in envelopes.iter().enumerate() {
        let (t, kib) = (
            env.get("block_time_secs").as_f64(),
            env.get("block_size_kib").as_f64(),
        );
        let r = a3_starlink::evaluate_differential_orphan(
            links[1], links[0], alpha, true, overlap, t as u64, kib as u64,
        );
        let j = &table("a3a_differential_orphan")[6 + i];
        fields!(
            j,
            r,
            mempool_overlap_pct,
            block_time_secs,
            block_size_kib,
            miner_orphan_pct
        );
    }
    let a3b = table("a3b_mempool_overlap_sweep");
    assert_eq!(
        list(a3, "sweep_mempool_overlap_pcts"),
        column(a3b, "mempool_overlap_pct")
    );
}

/// Overriding every rental price with its default changes no A1 row.
#[test]
fn overriding_with_the_default_prices_gives_the_default_rows() {
    let cfg = parse_cli_args([
        "--gpu-usd-per-hr=rtx4090=0.40",
        "--gpu-usd-per-hr=h100=2.00",
        "--fpga-usd-per-hr=vu13p=1.50",
    ])
    .expect("valid prices");
    let default_rows = adversary_sim::a1_rental::run_a1_matrices(120.0, 0.05);
    let rows = run_simulation(&cfg).a1_attack_cost;
    assert_eq!(format!("{rows:?}"), format!("{default_rows:?}"));
}
