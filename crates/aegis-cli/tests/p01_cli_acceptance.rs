//! End-to-end command-line acceptance tests (`aegis/phone-verifier.md` §§10–11):
//!
//! 1. All 32 committed real-key P01 byte fixtures (`p01_00`..`p01_31`) run
//!    through the compiled `aegis-cli` binary (`check` and `confirm`) against the
//!    frozen answer key (`tests/data/p01_answer_key.json`).
//! 2. Policy overrides from §10 (`p01_04` with `--intended`, `p01_21` with
//!    `--disallow-rbf`, and BIP 21 address mismatch).
//! 3. All three P2WPKH regtest recordings (`one.json`, `fixture.json`,
//!    `three.json`) replayed end-to-end through `check` -> `confirm` (`ur:crypto-psbt`)
//!    -> `check-signed`.
//! 4. Authentic Bitcoin Core 29.0 BIP 86 P2TR key-path regtest recording
//!    (`tests/data/taproot_regtest_recording.json`) replayed end-to-end across
//!    all signed return forms (64-byte `SIGHASH_DEFAULT` and 65-byte `SIGHASH_ALL`,
//!    unfinalized PSBT, finalized PSBT, and raw signed transaction).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::psbt::{decode, non_witness_utxos, DecodeResult};
use aegis_check::rules::{Chain, ScriptKind};
use aegis_check::tx::{self, Tx};
use aegis_cli::codec::{base64_decode, base64_encode, format_display_txid, hex_decode, hex_encode};
use serde_json::{json, Value};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aegis_cli_test_{}_{}_{}",
            prefix,
            std::process::id(),
            id
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn write(&self, name: &str, contents: &[u8]) -> PathBuf {
        let p = self.path.join(name);
        fs::write(&p, contents).expect("write temp file");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// A path for a state file that does not exist yet, so `confirm` seeds a
/// fresh state from the context (no earlier approvals or reservations).
fn fresh_state(tmp: &TempDir) -> String {
    let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    tmp.path
        .join(format!("state_{id}.json"))
        .to_str()
        .expect("utf8 path")
        .to_string()
}

/// `unknownOutput` -> `unknown_output` (Lean constructor to CLI tag).
fn camel_to_snake(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        if ch.is_ascii_uppercase() {
            out.push('_');
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn data_file(name: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join(name);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

fn repo_file(rel: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel);
    fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
}

fn run_bin(args: &[&str], stdin_data: Option<&[u8]>) -> (i32, Vec<u8>, String) {
    let exe = env!("CARGO_BIN_EXE_aegis-cli");
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().expect("spawn aegis-cli");
    if let Some(input) = stdin_data {
        child
            .stdin
            .take()
            .expect("stdin pipe")
            .write_all(input)
            .expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait aegis-cli");
    let code = out.status.code().expect("exit code");
    let stderr = String::from_utf8(out.stderr).expect("utf8 stderr");
    (code, out.stdout, stderr)
}

#[test]
fn cli_p01_all_32_cases_match_answer_key_and_relay_gate() {
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let answer_key: Value =
        serde_json::from_str(&data_file("p01_answer_key.json")).expect("answer key");

    let cases = fixtures["cases"].as_array().expect("cases array");
    let answers = answer_key["cases"].as_array().expect("answers array");
    assert_eq!(cases.len(), 32);
    assert_eq!(answers.len(), 32);

    let tmp = TempDir::new("p01");
    let ctx_bytes = serde_json::to_vec_pretty(&fixtures["context"]).expect("ctx json");
    let ctx_path = tmp.write("context.json", &ctx_bytes);
    let ctx_str = ctx_path.to_str().expect("utf8 path");

    // Lean's exported P01 vectors: decision and full findings list per case,
    // computed by `RulesSpec.lean` (`lake exe export-inputs`). The CLI must
    // agree with them exactly, so a change to `Vectors.lean` fails here.
    let lean: Value = serde_json::from_str(&repo_file("vectors/aegis_checker_inputs.json"))
        .expect("Lean inputs JSON");
    let lean_p01 = lean["p01_vectors"].as_array().expect("p01_vectors");
    assert_eq!(lean_p01.len(), 32);

    let mut matched_ids = Vec::new();
    let mut wait_ids = Vec::new();

    for (case_val, ans_val) in cases.iter().zip(answers.iter()) {
        let id = case_val["id"].as_str().expect("id");
        assert_eq!(id, ans_val["id"].as_str().expect("ans id"));
        let psbt_b64 = case_val["psbt_base64"].as_str().expect("psbt_base64");
        let psbt_path = tmp.write(&format!("{id}.psbt.b64"), psbt_b64.as_bytes());
        let psbt_str = psbt_path.to_str().expect("utf8 path");

        let want_decision = ans_val["decision"].as_str().expect("decision");
        let want_exit = ans_val["exit_code"].as_i64().expect("exit_code") as i32;

        // 1. JSON check output
        let (code, stdout, stderr) =
            run_bin(&["check", "--context", ctx_str, "--psbt", psbt_str, "--json"], None);
        assert_eq!(
            code, want_exit,
            "{id}: exit code mismatch (stderr={stderr}, stdout={})",
            String::from_utf8_lossy(&stdout)
        );
        assert!(stderr.is_empty(), "{id}: unexpected stderr: {stderr}");

        let report: Value = serde_json::from_slice(&stdout).expect("valid JSON report");
        assert_eq!(report["decision"].as_str(), Some(want_decision), "{id}: decision");
        assert_eq!(report["network"].as_str(), Some("regtest"), "{id}: network");
        assert_eq!(report["network_highlighted"].as_bool(), Some(true), "{id}");

        let got_tags: Vec<&str> = report["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .map(|f| f["tag"].as_str().expect("tag"))
            .collect();
        let lean_case = lean_p01
            .iter()
            .find(|v| v["name"].as_str() == Some(id))
            .unwrap_or_else(|| panic!("{id}: missing from Lean vectors"));
        assert_eq!(
            report["decision"].as_str(),
            lean_case["decision"].as_str(),
            "{id}: decision differs from Lean"
        );
        let mut lean_tags: Vec<String> = lean_case["findings"]
            .as_array()
            .expect("Lean findings")
            .iter()
            .map(|f| camel_to_snake(f["tag"].as_str().expect("Lean tag")))
            .collect();
        let mut cli_tags: Vec<String> = got_tags.iter().map(|t| t.to_string()).collect();
        lean_tags.sort();
        cli_tags.sort();
        assert_eq!(cli_tags, lean_tags, "{id}: findings differ from Lean's full list");

        for req in ans_val["required_findings"].as_array().expect("req findings") {
            let req_tag = req.as_str().expect("req tag");
            assert!(
                got_tags.contains(&req_tag),
                "{id}: missing required finding '{req_tag}' in {got_tags:?}"
            );
        }

        assert_eq!(
            report["fee_sats"], ans_val["expected_fee_sats"],
            "{id}: fee_sats mismatch"
        );
        assert_eq!(
            report["debit_sats"], ans_val["expected_debit_sats"],
            "{id}: debit_sats mismatch"
        );

        // 2. Human-readable §6 summary screen output
        let (h_code, h_stdout, h_stderr) =
            run_bin(&["check", "--context", ctx_str, "--psbt", psbt_str], None);
        assert_eq!(h_code, want_exit, "{id}: human exit code");
        assert!(h_stderr.is_empty(), "{id}: human stderr");
        let h_text = String::from_utf8(h_stdout).expect("utf8 summary");
        assert!(
            h_text.starts_with(&format!("DECISION: {want_decision}")),
            "{id}: bad summary first line: {h_text}"
        );
        assert!(
            h_text.contains("NETWORK: REGTEST [NON-MAINNET]"),
            "{id}: non-mainnet must be highlighted: {h_text}"
        );
        if ans_val["expected_fee_sats"].is_null() {
            assert!(
                h_text.contains("FEE: unknown") && h_text.contains("DEBIT: unknown"),
                "{id}: disputed funding must print unknown, never zero: {h_text}"
            );
        }
        if want_decision == "WAIT" {
            assert!(
                h_text.contains("WAIT RELEASE: unix "),
                "{id}: WAIT must show release time: {h_text}"
            );
            wait_ids.push(id.to_string());
        }

        // 3. Relay gate: emits canonical PSBT v0 ONLY on MATCH, zero stdout bytes otherwise
        let st = fresh_state(&tmp);
        let (r_code, r_stdout, r_stderr) = run_bin(
            &["confirm", "--context", ctx_str, "--state", &st, "--psbt", psbt_str],
            None,
        );
        assert_eq!(r_code, want_exit, "{id}: relay exit code");
        if want_decision == "MATCH" {
            matched_ids.push(id.to_string());
            assert!(r_stderr.is_empty(), "{id}: relay stderr: {r_stderr}");
            let rebuilt_b64 = String::from_utf8(r_stdout).expect("utf8 b64");
            let rebuilt_bytes = base64_decode(rebuilt_b64.trim()).expect("valid relay b64");
            assert!(rebuilt_bytes.starts_with(b"psbt\xff"), "{id}: PSBT magic");
        } else {
            assert!(
                r_stdout.is_empty(),
                "{id}: non-MATCH decision {want_decision} must never emit PSBT bytes on stdout"
            );
            assert!(
                r_stderr.starts_with(want_decision),
                "{id}: expected refusal reason on stderr, got: {r_stderr}"
            );
        }
    }

    // Confirm §10 invariant: under default settings, ONLY p01_00 (honest),
    // p01_04 (50k -> 58k inside caps, no intended entered), and p01_21 (RBF)
    // MATCH; p01_05 is WAIT; all other 28 malicious cases are HOLD or REJECT.
    assert_eq!(matched_ids, vec!["p01_00", "p01_04", "p01_21"]);
    assert_eq!(wait_ids, vec!["p01_05"]);
}

#[test]
fn cli_p01_policy_overrides_catch_p01_04_and_p01_21_and_bip21_mismatch() {
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let answer_key: Value =
        serde_json::from_str(&data_file("p01_answer_key.json")).expect("answer key");

    let tmp = TempDir::new("p01_overrides");
    let ctx_bytes = serde_json::to_vec_pretty(&fixtures["context"]).expect("ctx json");
    let ctx_path = tmp.write("context.json", &ctx_bytes);
    let ctx_str = ctx_path.to_str().expect("utf8 path");

    let cases = fixtures["cases"].as_array().expect("cases");
    let find_psbt = |cid: &str| -> String {
        cases
            .iter()
            .find(|c| c["id"].as_str() == Some(cid))
            .and_then(|c| c["psbt_base64"].as_str())
            .expect("case psbt")
            .to_string()
    };

    for ov in answer_key["policy_overrides"].as_array().expect("overrides") {
        let ov_id = ov["id"].as_str().expect("ov id");
        let cid = ov["case_id"].as_str().expect("case_id");
        let psbt_b64 = find_psbt(cid);
        let psbt_path = tmp.write(&format!("{ov_id}.b64"), psbt_b64.as_bytes());
        let psbt_str = psbt_path.to_str().expect("utf8");

        let extra: Vec<&str> = ov["cli_args"]
            .as_array()
            .expect("cli_args")
            .iter()
            .map(|x| x.as_str().expect("arg"))
            .collect();

        let mut check_args = vec!["check", "--context", ctx_str, "--psbt", psbt_str, "--json"];
        check_args.extend_from_slice(&extra);
        let (code, stdout, _) = run_bin(&check_args, None);
        let want_exit = ov["exit_code"].as_i64().expect("exit") as i32;
        let want_dec = ov["decision"].as_str().expect("dec");
        assert_eq!(code, want_exit, "{ov_id}");

        let rep: Value = serde_json::from_slice(&stdout).expect("json");
        assert_eq!(rep["decision"].as_str(), Some(want_dec), "{ov_id}");
        let got_tags: Vec<&str> = rep["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .map(|f| f["tag"].as_str().expect("tag"))
            .collect();
        for req in ov["required_findings"].as_array().expect("req") {
            let tag = req.as_str().expect("tag");
            assert!(got_tags.contains(&tag), "{ov_id}: missing {tag} in {got_tags:?}");
        }

        // Confirm must also refuse and emit zero stdout bytes. Confirm takes no
        // rule flags (they would change stored rules), so the RBF case runs
        // against a context whose own rules disallow RBF.
        let st = fresh_state(&tmp);
        let mut confirm_ctx = fixtures["context"].clone();
        let mut confirm_extra: Vec<&str> = Vec::new();
        for a in &extra {
            if *a == "--disallow-rbf" {
                confirm_ctx["rules"]["allow_rbf"] = json!(false);
            } else {
                confirm_extra.push(a);
            }
        }
        let confirm_ctx_path = tmp.write(
            &format!("{ov_id}.ctx.json"),
            &serde_json::to_vec(&confirm_ctx).expect("ctx json"),
        );
        let confirm_ctx_str = confirm_ctx_path.to_str().expect("utf8");
        let mut confirm_args =
            vec!["confirm", "--context", confirm_ctx_str, "--state", &st, "--psbt", psbt_str];
        confirm_args.extend_from_slice(&confirm_extra);
        let (r_code, r_stdout, _) = run_bin(&confirm_args, None);
        assert_eq!(r_code, want_exit, "{ov_id}: confirm exit");
        assert!(r_stdout.is_empty(), "{ov_id}: confirm stdout must be empty");
    }

    // BIP 21 script mismatch: p01_00 pays 50,000 sats to enrolled `payee`, but if
    // the scanned BIP 21 request fixed a different script for `payee` (e.g. a
    // second address on the same payee name or wrong script), `intended_script_mismatch`
    // rejects it.
    let p01_00_b64 = find_psbt("p01_00");
    let p01_00_path = tmp.write("p01_00.b64", p01_00_b64.as_bytes());
    let wrong_script_hex = "00141111111111111111111111111111111111111111";
    let intended_spec = format!("payee:50000:{wrong_script_hex}");
    let (code, stdout, _) = run_bin(
        &[
            "check",
            "--context",
            ctx_str,
            "--psbt",
            p01_00_path.to_str().expect("path"),
            "--intended",
            &intended_spec,
            "--json",
        ],
        None,
    );
    assert_eq!(code, 4);
    let rep: Value = serde_json::from_slice(&stdout).expect("json");
    assert_eq!(rep["decision"].as_str(), Some("REJECT"));
    let tags: Vec<&str> = rep["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|f| f["tag"].as_str().expect("tag"))
        .collect();
    assert!(tags.contains(&"intended_script_mismatch"), "got {tags:?}");
}

fn write_var(out: &mut Vec<u8>, key_type: u8, key_data: &[u8], val: &[u8]) {
    let mut k = vec![key_type];
    k.extend_from_slice(key_data);
    tx::write_var_bytes(out, &k);
    tx::write_var_bytes(out, val);
}

fn origin_bytes(fp: &[u8; 4], path: &[u32]) -> Vec<u8> {
    let mut out = fp.to_vec();
    for p in path {
        out.extend_from_slice(&p.to_le_bytes());
    }
    out
}

#[test]
fn cli_replays_all_three_p2wpkh_regtest_recordings_end_to_end() {
    const H: u32 = 0x8000_0000;
    const FP: [u8; 4] = [0xa5, 0x0e, 0x91, 0x5c];
    const NOW: u64 = 1_800_000_000;

    let tmp = TempDir::new("wpkh_recordings");

    for name in ["one.json", "fixture.json", "three.json"] {
        let doc: Value = serde_json::from_str(&repo_file(&format!(
            "aegis/payments/experiments/regtest/{name}"
        )))
        .expect("recording json");
        let ins = &doc["instruction"];
        let tpub_str = ins["account"].as_str().expect("tpub");
        let enrollment = Enrollment {
            kind: ScriptKind::P2wpkh,
            xpub: Xpub::parse(tpub_str).expect("xpub"),
            fingerprint: FP,
            account_path: vec![84 + H, 1 + H, H],
        };

        let funding_raw = hex_decode(doc["funding"].as_str().expect("funding")).expect("hex");
        let funding_tx: Tx = tx::parse_tx(&funding_raw, true).expect("funding tx");
        let funding_txid_disp = format_display_txid(&funding_tx.txid());

        let unsigned_raw = hex_decode(doc["approved"].as_str().expect("approved")).expect("hex");
        let unsigned_tx: Tx = tx::parse_tx(&unsigned_raw, false).expect("unsigned tx");

        let paths: Vec<(u32, u32)> = ins["inputs"]
            .as_array()
            .expect("inputs")
            .iter()
            .map(|i| {
                let p = i["path"].as_array().expect("path");
                (
                    p[3].as_u64().expect("c") as u32,
                    p[4].as_u64().expect("idx") as u32,
                )
            })
            .collect();
        let max_ext = paths.iter().filter(|p| p.0 == 0).map(|p| p.1).max();
        let max_int = paths.iter().filter(|p| p.0 == 1).map(|p| p.1).max();

        // Build wallet unsigned PSBT v0 for this recording
        let mut psbt_v0 = b"psbt\xff".to_vec();
        write_var(&mut psbt_v0, 0x00, &[], &unsigned_tx.serialize_no_witness());
        psbt_v0.push(0x00);
        for (txin, &(c, idx)) in unsigned_tx.inputs.iter().zip(&paths) {
            let ch = if c == 0 { Chain::External } else { Chain::Internal };
            let dk = enrollment.derive(ch, idx).expect("derive in");
            write_var(&mut psbt_v0, 0x00, &[], &funding_raw);
            let mut wu = Vec::new();
            tx::write_txout(&mut wu, &funding_tx.outputs[txin.prevout.vout as usize]);
            write_var(&mut psbt_v0, 0x01, &[], &wu);
            write_var(&mut psbt_v0, 0x06, &dk.origin.key, &origin_bytes(&FP, &dk.origin.path));
            psbt_v0.push(0x00);
        }
        let change_idx = doc["change_index"].as_u64().expect("change_index") as u32;
        let change_dk = enrollment.derive(Chain::Internal, change_idx).expect("derive chg");
        for txout in &unsigned_tx.outputs {
            if txout.script == change_dk.script {
                write_var(
                    &mut psbt_v0,
                    0x02,
                    &change_dk.origin.key,
                    &origin_bytes(&FP, &change_dk.origin.path),
                );
            }
            psbt_v0.push(0x00);
        }

        let used_hex: Vec<String> = unsigned_tx
            .inputs
            .iter()
            .map(|i| hex_encode(&funding_tx.outputs[i.prevout.vout as usize].script))
            .collect();
        let conf_count = doc["confirmations"].as_u64().expect("confirmations");
        let confs: Vec<Value> = unsigned_tx
            .inputs
            .iter()
            .map(|i| {
                json!({
                    "txid": funding_txid_disp,
                    "vout": i.prevout.vout,
                    "count": conf_count,
                })
            })
            .collect();

        let amount = ins["amount"].as_u64().expect("amount");
        let fee_cap = ins["fee_cap"].as_u64().expect("fee_cap");
        let debit_cap = ins["debit_cap"].as_u64().expect("debit_cap");
        let recip_script = ins["recipient_script"].as_str().expect("recipient_script");

        let ctx_json = json!({
            "network": "regtest",
            "now": NOW,
            "account": {
                "kind": "p2wpkh",
                "xpub": tpub_str,
                "fingerprint": "a50e915c",
                "account_path": "m/84'/1'/0'",
                "highest_used": { "external": max_ext, "internal": max_int },
                "window": { "external": 20, "internal": 20 }
            },
            "payees": [{
                "name": "recipient",
                "scripts": [recip_script],
                "enrolled_at": NOW - 30 * 86_400,
                "cooling_off": 86_400,
                "cap": amount
            }],
            "rules": {
                "fee_rate_cap": 10,
                "fee_cap": fee_cap,
                "payment_cap": debit_cap,
                "day_cap": 10 * debit_cap,
                "month_cap": 100 * debit_cap,
                "allow_rbf": true
            },
            "chain": {
                "tip": 200,
                "synced_at": NOW - 60,
                "mtp": NOW - 3600,
                "used": used_hex,
                "confirmations": confs
            },
            "intended": {
                "payee": "recipient",
                "amount": amount
            }
        });

        let ctx_path = tmp.write(&format!("{name}.ctx.json"), serde_json::to_vec(&ctx_json).expect("ctx").as_slice());
        let psbt_path = tmp.write(&format!("{name}.psbt.b64"), base64_encode(&psbt_v0).as_bytes());
        let ctx_s = ctx_path.to_str().expect("ctx path");
        let psbt_s = psbt_path.to_str().expect("psbt path");

        // 1. Pre-sign check -> MATCH
        let (code, stdout, stderr) =
            run_bin(&["check", "--context", ctx_s, "--psbt", psbt_s, "--json"], None);
        assert_eq!(code, 0, "{name}: check failed: {stderr}");
        let rep: Value = serde_json::from_slice(&stdout).expect("json");
        assert_eq!(rep["decision"].as_str(), Some("MATCH"), "{name}");
        assert_eq!(rep["txid"].as_str(), doc["txid"].as_str(), "{name}: txid");

        // 2. Relay rebuild as multi-part UR (`ur:crypto-psbt`) -> feed back into `check --psbt -`!
        let st = fresh_state(&tmp);
        let (r_code, r_stdout, r_stderr) = run_bin(
            &[
                "confirm",
                "--context",
                ctx_s,
                "--state",
                &st,
                "--psbt",
                psbt_s,
                "--format",
                "ur",
                "--max-fragment-len",
                "70",
            ],
            None,
        );
        assert_eq!(r_code, 0, "{name}: relay failed: {r_stderr}");
        let ur_text = String::from_utf8(r_stdout.clone()).expect("ur utf8");
        assert!(
            ur_text.lines().count() > 1 && ur_text.starts_with("UR:CRYPTO-PSBT/"),
            "{name}: expected multipart UR frames, got: {ur_text}"
        );

        let (ur_code, ur_out, ur_err) = run_bin(
            &["check", "--context", ctx_s, "--psbt", "-", "--json"],
            Some(&r_stdout),
        );
        assert_eq!(ur_code, 0, "{name}: UR round-trip check failed: {ur_err}");
        let ur_rep: Value = serde_json::from_slice(&ur_out).expect("ur json");
        assert_eq!(ur_rep["decision"].as_str(), Some("MATCH"));
        assert_eq!(ur_rep["txid"].as_str(), doc["txid"].as_str());

        // 3. Post-sign check-signed on the Trezor-signed mined transaction
        let signed_hex = doc["signed"].as_str().expect("signed hex");
        let (s_code, s_stdout, s_stderr) = run_bin(
            &[
                "check-signed",
                "--context",
                ctx_s,
                "--approved-psbt",
                psbt_s,
                "--signed",
                "-",
            ],
            Some(signed_hex.as_bytes()),
        );
        assert_eq!(s_code, 0, "{name}: check-signed failed: {s_stderr}");
        assert_eq!(
            String::from_utf8(s_stdout).expect("utf8").trim(),
            signed_hex,
            "{name}: broadcast tx hex must equal mined signed tx"
        );

        // 4. Tampering 1 byte in the witness signature must REJECT with empty stdout
        let mut tampered_bytes = hex_decode(signed_hex).expect("hex");
        let flip_idx = tampered_bytes.len() - 12;
        tampered_bytes[flip_idx] ^= 0x01;
        let tampered_hex = hex_encode(&tampered_bytes);
        let (t_code, t_stdout, t_stderr) = run_bin(
            &[
                "check-signed",
                "--context",
                ctx_s,
                "--approved-psbt",
                psbt_s,
                "--signed",
                "-",
            ],
            Some(tampered_hex.as_bytes()),
        );
        assert_eq!(t_code, 4, "{name}: tampered sig must REJECT (stderr={t_stderr})");
        assert!(t_stdout.is_empty(), "{name}: tampered sig must emit zero stdout bytes");
    }
}

#[test]
fn cli_replays_taproot_p2tr_regtest_recording_end_to_end() {
    let rec: Value =
        serde_json::from_str(&data_file("taproot_regtest_recording.json")).expect("taproot json");
    let tmp = TempDir::new("taproot_recording");

    let ctx_path = tmp.write(
        "taproot_ctx.json",
        serde_json::to_vec_pretty(&rec["context"]).expect("ctx").as_slice(),
    );
    let wallet_psbt_b64 = rec["wallet_unsigned_psbt_base64"]
        .as_str()
        .expect("wallet_unsigned_psbt_base64");
    let psbt_path = tmp.write("wallet_unsigned.psbt.b64", wallet_psbt_b64.as_bytes());
    let ctx_s = ctx_path.to_str().expect("ctx");
    let psbt_s = psbt_path.to_str().expect("psbt");

    // 1. Pre-sign check on Bitcoin Core 29.0's unsigned Taproot PSBT
    let (code, stdout, stderr) =
        run_bin(&["check", "--context", ctx_s, "--psbt", psbt_s, "--json"], None);
    assert_eq!(code, 0, "taproot check failed: {stderr}");
    let rep: Value = serde_json::from_slice(&stdout).expect("json");
    assert_eq!(rep["decision"].as_str(), Some("MATCH"));
    assert_eq!(rep["txid"], rec["mined"]["txid"]);
    assert_eq!(rep["vsize"], rec["mined"]["vsize"]);
    assert_eq!(rep["fee_sats"].as_u64(), Some(1_000));
    assert_eq!(rep["debit_sats"].as_u64(), Some(51_000));
    assert_eq!(rep["inputs"][0]["source"].as_str(), Some("taproot_claim"));

    // 2. Relay rebuild: must match expected_relay_psbt_base64 and omit NON_WITNESS_UTXO (§3.1)
    let st = fresh_state(&tmp);
    let (r_code, r_stdout, r_stderr) = run_bin(
        &["confirm", "--context", ctx_s, "--state", &st, "--psbt", psbt_s],
        None,
    );
    assert_eq!(r_code, 0, "taproot relay failed: {r_stderr}");
    let rebuilt_b64 = String::from_utf8(r_stdout).expect("utf8");
    assert_eq!(
        rebuilt_b64.trim(),
        rec["expected_relay_psbt_base64"].as_str().expect("expected relay")
    );
    let rebuilt_raw = base64_decode(rebuilt_b64.trim()).expect("b64");
    match decode(&rebuilt_raw) {
        DecodeResult::Ok(p) => {
            assert!(p.inputs[0].non_witness_utxo.is_none());
            assert!(p.inputs[0].witness_utxo.is_some());
            assert!(p.inputs[0].tap_internal_key.is_some());
        }
        other => panic!("rebuilt P2TR PSBT failed to decode: {other:?}"),
    }
    assert_eq!(
        non_witness_utxos(&rebuilt_raw),
        Some(vec![None]),
        "P2TR Relay PSBT must carry WITNESS_UTXO and no NON_WITNESS_UTXO"
    );

    // 3. Check all five Bitcoin Core 29.0 signed returns (SIGHASH_DEFAULT 64B & SIGHASH_ALL 65B)
    let sr = &rec["signed_returns"];
    let default_raw_hex = sr["sighash_default_raw_tx_hex"].as_str().expect("default raw");
    let all_raw_hex = sr["sighash_all_raw_tx_hex"].as_str().expect("all raw");

    let cases = [
        (
            "sighash_default_unfinalized_psbt",
            sr["sighash_default_unfinalized_psbt_base64"].as_str().expect("s"),
            default_raw_hex,
        ),
        (
            "sighash_default_finalized_psbt",
            sr["sighash_default_finalized_psbt_base64"].as_str().expect("s"),
            default_raw_hex,
        ),
        ("sighash_default_raw_tx", default_raw_hex, default_raw_hex),
        (
            "sighash_all_unfinalized_psbt",
            sr["sighash_all_unfinalized_psbt_base64"].as_str().expect("s"),
            all_raw_hex,
        ),
        ("sighash_all_raw_tx", all_raw_hex, all_raw_hex),
    ];

    for (label, payload, expected_broadcast_hex) in cases {
        let (sc_code, sc_out, sc_err) = run_bin(
            &[
                "check-signed",
                "--context",
                ctx_s,
                "--approved-psbt",
                psbt_s,
                "--signed",
                "-",
            ],
            Some(payload.as_bytes()),
        );
        assert_eq!(sc_code, 0, "{label} failed: {sc_err}");
        assert_eq!(
            String::from_utf8(sc_out).expect("utf8").trim(),
            expected_broadcast_hex,
            "{label}: verified broadcast hex mismatch"
        );
    }

    // 4. Negative checks: tampered BIP 340 Schnorr signature -> REJECT (4),
    //    truncated multipart UR -> HOLD (3).
    let mut bad_tr_tx = hex_decode(default_raw_hex).expect("hex");
    let witness_byte = bad_tr_tx.len() - 10;
    bad_tr_tx[witness_byte] ^= 0x80;
    let (bad_code, bad_out, _) = run_bin(
        &[
            "check-signed",
            "--context",
            ctx_s,
            "--approved-psbt",
            psbt_s,
            "--signed",
            "-",
        ],
        Some(hex_encode(&bad_tr_tx).as_bytes()),
    );
    assert_eq!(bad_code, 4, "tampered Schnorr sig must REJECT");
    assert!(bad_out.is_empty());

    let incomplete_ur = b"UR:CRYPTO-PSBT/1-4/LPADASCFADGDCXCPAZADAE";
    let (inc_code, inc_out, _) = run_bin(
        &["confirm", "--context", ctx_s, "--state", &fresh_state(&tmp), "--psbt", "-"],
        Some(incomplete_ur),
    );
    assert_eq!(inc_code, 3, "incomplete multipart QR must HOLD, never MATCH");
    assert!(inc_out.is_empty());
}

#[test]
fn cli_accepts_hex_and_raw_binary_psbt_inputs() {
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let tmp = TempDir::new("hex_and_raw_psbt");
    let ctx_path = tmp.write(
        "context.json",
        serde_json::to_vec(&fixtures["context"]).expect("ctx").as_slice(),
    );
    let ctx_s = ctx_path.to_str().expect("ctx");

    let p01_00_b64 = fixtures["cases"][0]["psbt_base64"].as_str().expect("b64");
    let raw_psbt = base64_decode(p01_00_b64).expect("decode b64");
    let hex_psbt = hex_encode(&raw_psbt);

    let hex_path = tmp.write("p01_00.psbt.hex", hex_psbt.as_bytes());
    let bin_path = tmp.write("p01_00.psbt", &raw_psbt);

    for p in [&hex_path, &bin_path] {
        let p_s = p.to_str().expect("path");
        let (c_code, c_out, c_err) =
            run_bin(&["check", "--context", ctx_s, "--psbt", p_s, "--json"], None);
        assert_eq!(c_code, 0, "check failed on {p_s}: {c_err}");
        let rep: Value = serde_json::from_slice(&c_out).expect("json");
        assert_eq!(rep["decision"].as_str(), Some("MATCH"));

        let (r_code, r_out, r_err) =
            run_bin(
                &["confirm", "--context", ctx_s, "--state", &fresh_state(&tmp), "--psbt", p_s, "--format", "hex"],
                None,
            );
        assert_eq!(r_code, 0, "relay failed on {p_s}: {r_err}");
        let rebuilt_hex = String::from_utf8(r_out).expect("hex utf8");
        let rebuilt_bytes = hex_decode(rebuilt_hex.trim()).expect("valid hex output");
        assert!(rebuilt_bytes.starts_with(b"psbt\xff"));
    }
}
