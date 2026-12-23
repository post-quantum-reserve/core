//! End-to-end stateful CLI (`confirm`, `release`, `cancel`, `sync-spends`) and
//! §7 tampering evidence export tests (`aegis/phone-verifier.md` §§4.2–4.3,
//! 5.2–5.3, 5.6, 7).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use aegis_check::psbt::{decode, DecodeResult};
use aegis_check::tx::{self, Tx, TxIn};
use aegis_cli::codec::{base64_decode, base64_encode, format_display_txid, hex_decode, hex_encode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aegis_cli_state_test_{}_{}_{}",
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

fn data_file(name: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join(name);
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
            .expect("stdin")
            .write_all(input)
            .expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait aegis-cli");
    (
        out.status.code().expect("exit code"),
        out.stdout,
        String::from_utf8(out.stderr).expect("utf8 stderr"),
    )
}

#[test]
fn stateful_confirm_rolling_caps_reservations_cancel_and_timed_hold_release() {
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let tmp = TempDir::new("stateful_lifecycle");

    // Set a tight 24h day_cap of 90,000 sats so one 51,000-sat debit MATCHes
    // immediately while a second 51,000-sat debit within 24h enters WAIT (102,000 > 90,000).
    let mut ctx_doc = fixtures["context"].clone();
    ctx_doc["rules"]["day_cap"] = json!(90_000);

    let ctx_path = tmp.write(
        "context.json",
        serde_json::to_vec_pretty(&ctx_doc).expect("ctx").as_slice(),
    );
    let state_path = tmp.path.join("state.json");
    let ctx_s = ctx_path.to_str().expect("ctx");
    let st_s = state_path.to_str().expect("state");

    let cases = fixtures["cases"].as_array().expect("cases");
    let find_case = |id: &str| -> String {
        cases
            .iter()
            .find(|c| c["id"].as_str() == Some(id))
            .and_then(|c| c["psbt_base64"].as_str())
            .expect("psbt")
            .to_string()
    };

    // 1. Payment 1 (`p01_00`, 51,000 debit, change to 1/0) -> immediate MATCH (exit 0)
    let p1_b64 = find_case("p01_00");
    let p1_path = tmp.write("p1.psbt.b64", p1_b64.as_bytes());
    let p1_s = p1_path.to_str().expect("p1");

    let (c1_code, c1_out, c1_err) = run_bin(
        &["confirm", "--context", ctx_s, "--state", st_s, "--psbt", p1_s],
        None,
    );
    assert_eq!(c1_code, 0, "payment 1 confirm failed: {c1_err}");
    assert!(
        base64_decode(String::from_utf8(c1_out).expect("utf8").trim())
            .expect("b64")
            .starts_with(b"psbt\xff")
    );
    assert!(state_path.is_file(), "state.json must be durably written");

    // 2. A distinct transaction (`p01_21`, sequence 0xfffffffd so different txid!)
    //    that reuses internal change address `1/0` reserved by Payment 1 still has
    //    valid change (`1/0` is unused on chain, §5.3): only the day cap counts
    //    against it (51,000 + 51,000 = 102,000 > 90,000), so WAIT.
    let p_reuse_b64 = find_case("p01_21");
    let p_reuse_path = tmp.write("p_reuse.psbt.b64", p_reuse_b64.as_bytes());
    let p_reuse_s = p_reuse_path.to_str().expect("p_reuse");

    let (reuse_code, reuse_out, reuse_err) = run_bin(
        &["check", "--context", ctx_s, "--state", st_s, "--psbt", p_reuse_s, "--json"],
        None,
    );
    assert_eq!(reuse_code, 2, "only the day cap may hold the reuse of 1/0: {reuse_err}");
    let reuse: Value = serde_json::from_slice(&reuse_out).expect("json");
    let tags: Vec<_> = reuse["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|f| f["tag"].as_str().expect("tag"))
        .collect();
    assert_eq!(tags, ["day_cap_exceeded"]);

    // 3. Payment 2 (`p01_05`: 199,000 sats to payee, no change output so no 1/0 collision,
    //    exceeds payee_cap 100k, payment_cap 150k, and day_cap 90k) -> WAIT (exit 2, empty stdout).
    let p2_b64 = find_case("p01_05");
    let p2_bytes = base64_decode(&p2_b64).expect("p2 bytes");
    let DecodeResult::Ok(p2_decoded) = decode(&p2_bytes) else {
        panic!("decode p2");
    };
    let p2_txid_hex = format_display_txid(&p2_decoded.txid);
    let p2_path = tmp.write("p2.psbt.b64", p2_b64.as_bytes());
    let p2_s = p2_path.to_str().expect("p2");

    let (c2_code, c2_out, c2_err) = run_bin(
        &["confirm", "--context", ctx_s, "--state", st_s, "--psbt", p2_s],
        None,
    );
    assert_eq!(c2_code, 2, "payment 2 must enter WAIT timed hold: {c2_err}");
    assert!(c2_out.is_empty(), "WAIT must never emit signing bytes");
    assert!(c2_err.contains("WAIT: timed hold started"));

    // 4a. Phone clock jumps +48h without fresh chain sync -> HOLD (exit 3: stale_chain_data + hold_not_released).
    let (unsynced_code, unsynced_out, unsynced_err) = run_bin(
        &[
            "release",
            "--context",
            ctx_s,
            "--state",
            st_s,
            "--psbt",
            p2_s,
            "--now",
            "1800172800",
        ],
        None,
    );
    assert_eq!(unsynced_code, 3, "unsynced +48h jump must HOLD: {unsynced_err}");
    assert!(unsynced_out.is_empty());
    assert!(unsynced_err.contains("stale_chain_data"));
    assert!(unsynced_err.contains("hold_not_released"));

    // 4b. Phone clock jumps +48h and stamps a fresh `synced_at`, while PoW header `mtp`
    //     has only advanced +1h -> MUST stay in WAIT (exit 2: the release time is not
    //     reached on the rules' clock, min(now, mtp)) with empty stdout!
    let mut skewed_ctx = ctx_doc.clone();
    let jumped_now = 1_800_000_000u64 + 172_800;
    skewed_ctx["now"] = json!(jumped_now);
    skewed_ctx["chain"]["synced_at"] = json!(jumped_now - 30);
    skewed_ctx["chain"]["mtp"] = json!(1_800_000_000u64 + 3_600);
    let skewed_ctx_path = tmp.write(
        "context_clock_jump.json",
        serde_json::to_vec_pretty(&skewed_ctx).expect("ctx").as_slice(),
    );
    let (early_code, early_out, early_err) = run_bin(
        &[
            "release",
            "--context",
            skewed_ctx_path.to_str().expect("skewed ctx"),
            "--state",
            st_s,
            "--psbt",
            p2_s,
        ],
        None,
    );
    assert_eq!(
        early_code, 2,
        "phone clock jump ahead without 24h chain MTP advance must stay WAIT: {early_err}"
    );
    assert!(early_out.is_empty());
    assert!(early_err.contains("timed hold has not reached release_at"));

    // 5. Advance BOTH phone clock AND synced chain (`synced_at` and `mtp`) by +86,400s -> `release` succeeds (exit 0)!
    let mut released_ctx = ctx_doc.clone();
    let after_hold = 1_800_000_000u64 + 86_400;
    released_ctx["now"] = json!(after_hold);
    released_ctx["chain"]["synced_at"] = json!(after_hold - 60);
    released_ctx["chain"]["mtp"] = json!(after_hold);
    let rel_ctx_path = tmp.write(
        "context_after_24h.json",
        serde_json::to_vec_pretty(&released_ctx).expect("ctx").as_slice(),
    );

    // First test `cancel` on a separate copy of `state.json`: unauthenticated cancel frees the hold!
    let cancel_state_path = tmp.path.join("state_for_cancel.json");
    fs::copy(&state_path, &cancel_state_path).expect("copy state");
    let cancel_st_s = cancel_state_path.to_str().expect("cancel state");
    let (can_code, can_out, can_err) = run_bin(
        &["cancel", "--state", cancel_st_s, "--network", "regtest", "--txid", &p2_txid_hex],
        None,
    );
    assert_eq!(can_code, 0, "cancel failed: {can_err}");
    assert!(String::from_utf8_lossy(&can_out).contains(&p2_txid_hex));

    // After cancel, `release` on that cancelled state must fail closed (HOLD, exit 3, empty stdout)!
    let (post_can_code, post_can_out, _) = run_bin(
        &[
            "release",
            "--context",
            rel_ctx_path.to_str().expect("rel ctx"),
            "--state",
            cancel_st_s,
            "--psbt",
            p2_s,
        ],
        None,
    );
    assert_eq!(post_can_code, 3);
    assert!(post_can_out.is_empty());

    // Meanwhile on the uncanceled `state.json`, `release` after 24h on both clocks emits the Relay PSBT (exit 0)!
    let (rel_code, rel_out, rel_err) = run_bin(
        &[
            "release",
            "--context",
            rel_ctx_path.to_str().expect("rel ctx"),
            "--state",
            st_s,
            "--psbt",
            p2_s,
        ],
        None,
    );
    assert_eq!(rel_code, 0, "release after 24h on both clocks failed: {rel_err}");
    assert!(
        base64_decode(String::from_utf8(rel_out).expect("utf8").trim())
            .expect("b64")
            .starts_with(b"psbt\xff")
    );

    // 6. `sync-spends`: if Payment 1's funding input is spent by a conflicting transaction with 6 confirmations,
    //    Payment 1 is voided and `p01_21`, with the same change script `1/0`, MATCHes.
    let DecodeResult::Ok(p1_decoded) = decode(&base64_decode(&p1_b64).expect("p1")) else {
        panic!("decode p1");
    };
    let in0 = p1_decoded.inputs[0].prevout;
    let conflicting_txid = "99".repeat(32);
    let spends_doc = json!([{
        "txid": format_display_txid(&in0.txid),
        "vout": in0.vout,
        "spent_by": conflicting_txid,
        "confirmations": 6
    }]);
    let spends_path = tmp.write(
        "spends.json",
        serde_json::to_vec(&spends_doc).expect("spends").as_slice(),
    );
    let (sp_code, _, sp_err) = run_bin(
        &[
            "sync-spends",
            "--state",
            cancel_st_s,
            "--network",
            "regtest",
            "--spends",
            spends_path.to_str().expect("spends"),
            "--now",
            &after_hold.to_string(),
            "--mtp",
            &after_hold.to_string(),
        ],
        None,
    );
    assert_eq!(sp_code, 0, "sync-spends failed: {sp_err}");

    let (reuse_ok_code, reuse_ok_out, reuse_ok_err) = run_bin(
        &[
            "confirm",
            "--context",
            rel_ctx_path.to_str().expect("rel ctx"),
            "--state",
            cancel_st_s,
            "--psbt",
            p_reuse_s,
        ],
        None,
    );
    assert_eq!(
        reuse_ok_code, 0,
        "after 6-conf conflicting spend voids p1, p01_21 must MATCH: {reuse_ok_err}"
    );
    assert!(!reuse_ok_out.is_empty());
}

#[test]
fn atomic_confirm_does_not_record_debit_when_p2wpkh_prev_tx_is_missing() {
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let tmp = TempDir::new("atomic_exposure");

    // Build a PSBT identical to p01_00 EXCEPT omit NON_WITNESS_UTXO while supplying
    // the verified UTXO in `chain.utxos` (and omitting `chain.prev_txs`).
    // `rules::check` returns `MATCH`, but `relay::rebuild` cannot construct a P2WPKH
    // PSBT without the full previous transaction (`RebuildError::MissingPrevTx`).
    // `confirm` MUST return HOLD (3) with empty stdout and MUST NOT commit an approval!
    let (wu_only_psbt, ctx_doc) = wu_only_p01_00(&fixtures);
    let ctx_path = tmp.write(
        "ctx.json",
        serde_json::to_vec(&ctx_doc).expect("ctx").as_slice(),
    );
    let psbt_path = tmp.write("wu_only.psbt.b64", base64_encode(&wu_only_psbt).as_bytes());
    let state_path = tmp.path.join("state.json");

    let (code, stdout, stderr) = run_bin(
        &[
            "confirm",
            "--context",
            ctx_path.to_str().expect("ctx"),
            "--state",
            state_path.to_str().expect("st"),
            "--psbt",
            psbt_path.to_str().expect("psbt"),
        ],
        None,
    );
    assert_eq!(code, 3, "MissingPrevTx must HOLD before committing: {stderr}");
    assert!(stdout.is_empty());
    assert!(
        !state_path.exists(),
        "state.json must not record an approval when Relay QR cannot be built"
    );
}

#[test]
fn section7_tampering_classifier_and_evidence_bundle_export() {
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let tap_rec: Value =
        serde_json::from_str(&data_file("taproot_regtest_recording.json")).expect("taproot");
    let tmp = TempDir::new("evidence_export");

    let ctx_path = tmp.write(
        "ctx.json",
        serde_json::to_vec(&fixtures["context"]).expect("ctx").as_slice(),
    );
    let ctx_s = ctx_path.to_str().expect("ctx");
    let cases = fixtures["cases"].as_array().expect("cases");
    let find_case = |id: &str| -> String {
        cases
            .iter()
            .find(|c| c["id"].as_str() == Some(id))
            .and_then(|c| c["psbt_base64"].as_str())
            .expect("psbt")
            .to_string()
    };

    // 1. Pre-sign tampering (`p01_10`: far change 1/999999 claiming owner fingerprint)
    //    -> REJECT (4), `tampering_detected == true`, `compromise_advisory` populated,
    //       exact raw PSBT SHA-256 and hex recorded in exported bundle!
    let p10_b64 = find_case("p01_10");
    let p10_raw = base64_decode(&p10_b64).expect("b64");
    let p10_path = tmp.write("p01_10.b64", p10_b64.as_bytes());
    let ev1_path = tmp.path.join("ev_p01_10.json");

    let (code, stdout, _) = run_bin(
        &[
            "check",
            "--context",
            ctx_s,
            "--psbt",
            p10_path.to_str().expect("p10"),
            "--export-evidence",
            ev1_path.to_str().expect("ev1"),
        ],
        None,
    );
    assert_eq!(code, 4);
    let human = String::from_utf8(stdout).expect("utf8");
    assert!(human.contains("TAMPERING ALERT:"));
    let ev1: Value =
        serde_json::from_str(&fs::read_to_string(&ev1_path).expect("read ev1")).expect("json");
    assert_eq!(ev1["stage"].as_str(), Some("pre_sign"));
    assert_eq!(ev1["decision"].as_str(), Some("REJECT"));
    assert_eq!(ev1["tampering_detected"].as_bool(), Some(true));
    assert!(ev1["compromise_advisory"].as_str().is_some());
    assert!(ev1["emergency_self_spend_advisory"].is_null());
    let want_sha = hex_encode(&Sha256::digest(&p10_raw));
    assert_eq!(ev1["raw_payload_sha256"].as_str(), Some(want_sha.as_str()));
    assert_eq!(
        ev1["raw_payload_hex"].as_str(),
        Some(hex_encode(&p10_raw).as_str())
    );

    // 2. Non-tampering fee-cap rejection (`p01_06`: fee over 25 sat/vB cap)
    //    -> REJECT (4), evidence exported, `tampering_detected == false` (no compromise alarm).
    let p06_b64 = find_case("p01_06");
    let p06_path = tmp.write("p01_06.b64", p06_b64.as_bytes());
    let ev2_path = tmp.path.join("ev_p01_06.json");
    let (c6_code, c6_out, _) = run_bin(
        &[
            "check",
            "--context",
            ctx_s,
            "--psbt",
            p06_path.to_str().expect("p06"),
            "--export-evidence",
            ev2_path.to_str().expect("ev2"),
        ],
        None,
    );
    assert_eq!(c6_code, 4);
    assert!(!String::from_utf8(c6_out).expect("utf8").contains("TAMPERING ALERT:"));
    let ev2: Value =
        serde_json::from_str(&fs::read_to_string(&ev2_path).expect("read ev2")).expect("json");
    assert_eq!(ev2["tampering_detected"].as_bool(), Some(false));
    assert!(ev2["compromise_advisory"].is_null());

    // 3. Post-sign tampering (`check-signed` with tampered Schnorr signature on Taproot recording)
    //    -> REJECT (4), `tampering_detected == true`, AND `emergency_self_spend_advisory` populated (§7 step 5)!
    let tap_ctx_path = tmp.write(
        "tap_ctx.json",
        serde_json::to_vec(&tap_rec["context"]).expect("ctx").as_slice(),
    );
    let tap_psbt_path = tmp.write(
        "tap_unsigned.b64",
        tap_rec["wallet_unsigned_psbt_base64"]
            .as_str()
            .expect("b64")
            .as_bytes(),
    );
    let mut bad_signed = hex_decode(
        tap_rec["signed_returns"]["sighash_default_raw_tx_hex"]
            .as_str()
            .expect("hex"),
    )
    .expect("decode hex");
    let last_sig_byte = bad_signed.len() - 8;
    bad_signed[last_sig_byte] ^= 0x01;
    let ev3_path = tmp.path.join("ev_post_sign.json");

    let (sc_code, sc_out, sc_err) = run_bin(
        &[
            "check-signed",
            "--context",
            tap_ctx_path.to_str().expect("tap ctx"),
            "--approved-psbt",
            tap_psbt_path.to_str().expect("tap psbt"),
            "--signed",
            "-",
            "--export-evidence",
            ev3_path.to_str().expect("ev3"),
        ],
        Some(hex_encode(&bad_signed).as_bytes()),
    );
    assert_eq!(sc_code, 4);
    assert!(sc_out.is_empty());
    assert!(sc_err.contains("TAMPERING ALERT:"));
    assert!(sc_err.contains("EMERGENCY ACTION:"));
    let ev3: Value =
        serde_json::from_str(&fs::read_to_string(&ev3_path).expect("read ev3")).expect("json");
    assert_eq!(ev3["stage"].as_str(), Some("post_sign"));
    assert_eq!(ev3["tampering_detected"].as_bool(), Some(true));
    assert!(ev3["compromise_advisory"].as_str().is_some());
    assert!(
        ev3["emergency_self_spend_advisory"]
            .as_str()
            .expect("step 5 advisory")
            .contains("self output")
    );
}

fn p01_case(fixtures: &Value, id: &str) -> String {
    fixtures["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|c| c["id"].as_str() == Some(id))
        .and_then(|c| c["psbt_base64"].as_str())
        .expect("case psbt")
        .to_string()
}

#[test]
fn relay_subcommand_is_gone_so_only_confirm_and_release_emit_psbts() {
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let tmp = TempDir::new("no_relay");
    let ctx = tmp.write("ctx.json", &serde_json::to_vec(&fixtures["context"]).expect("ctx"));
    let psbt = tmp.write("p01_00.b64", p01_case(&fixtures, "p01_00").as_bytes());
    let (code, out, err) = run_bin(
        &["relay", "--context", ctx.to_str().expect("p"), "--psbt", psbt.to_str().expect("p")],
        None,
    );
    assert_eq!(code, 1, "relay must be an unknown subcommand: {err}");
    assert!(out.is_empty());
    assert!(err.contains("unknown subcommand 'relay'"), "{err}");
}

#[test]
fn confirm_and_release_refuse_rule_flags_and_never_write_them_to_state() {
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let tmp = TempDir::new("no_rule_flags");
    let mut ctx_doc = fixtures["context"].clone();
    ctx_doc["rules"]["allow_rbf"] = json!(false);
    let ctx = tmp.write("ctx.json", &serde_json::to_vec(&ctx_doc).expect("ctx"));
    let ctx_s = ctx.to_str().expect("p");
    let psbt = tmp.write("p01_00.b64", p01_case(&fixtures, "p01_00").as_bytes());
    let psbt_s = psbt.to_str().expect("p");
    let st = tmp.path.join("state.json");
    let st_s = st.to_str().expect("p");

    for cmd in ["confirm", "release"] {
        for flags in [&["--allow-rbf", "true"][..], &["--disallow-rbf"][..]] {
            let mut args = vec![cmd, "--context", ctx_s, "--state", st_s, "--psbt", psbt_s];
            args.extend_from_slice(flags);
            let (code, out, err) = run_bin(&args, None);
            assert_eq!(code, 1, "{cmd} {flags:?} must be refused: {err}");
            assert!(out.is_empty(), "{cmd} {flags:?}: no PSBT bytes");
            assert!(err.contains("loosening delay"), "{cmd}: {err}");
            assert!(!st.exists(), "{cmd} {flags:?} must not write state");
        }
    }

    // A normal confirm stores the context's own rule, unchanged.
    let (code, _, err) = run_bin(
        &["confirm", "--context", ctx_s, "--state", st_s, "--psbt", psbt_s],
        None,
    );
    assert_eq!(code, 0, "{err}");
    let stored: Value = serde_json::from_str(&fs::read_to_string(&st).expect("state")).expect("json");
    assert_eq!(stored["rules"]["allow_rbf"], json!(false));
}

#[test]
fn check_signed_with_state_requires_a_released_approval() {
    let rec: Value =
        serde_json::from_str(&data_file("taproot_regtest_recording.json")).expect("taproot json");
    let tmp = TempDir::new("signed_needs_approval");
    let ctx = tmp.write("ctx.json", &serde_json::to_vec(&rec["context"]).expect("ctx"));
    let ctx_s = ctx.to_str().expect("p");
    let unsigned = tmp.write(
        "unsigned.b64",
        rec["wallet_unsigned_psbt_base64"].as_str().expect("psbt").as_bytes(),
    );
    let unsigned_s = unsigned.to_str().expect("p");
    let signed_hex = rec["signed_returns"]["sighash_default_raw_tx_hex"]
        .as_str()
        .expect("raw tx");
    let signed = tmp.write("signed.hex", signed_hex.as_bytes());
    let signed_s = signed.to_str().expect("p");

    // State with the payment confirmed (Released): the signed return passes.
    let st = tmp.path.join("state.json");
    let st_s = st.to_str().expect("p");
    let (code, _, err) = run_bin(
        &["confirm", "--context", ctx_s, "--state", st_s, "--psbt", unsigned_s],
        None,
    );
    assert_eq!(code, 0, "{err}");
    let check = |state: &str| {
        run_bin(
            &[
                "check-signed",
                "--context",
                ctx_s,
                "--state",
                state,
                "--approved-psbt",
                unsigned_s,
                "--signed",
                signed_s,
            ],
            None,
        )
    };
    let (code, out, err) = check(st_s);
    assert_eq!(code, 0, "{err}");
    assert_eq!(String::from_utf8(out).expect("utf8").trim(), signed_hex);

    // Same state without that approval: refused, no broadcast bytes.
    let mut doc: Value = serde_json::from_str(&fs::read_to_string(&st).expect("state")).expect("json");
    doc["approvals"] = json!([]);
    let bare = tmp.write("bare_state.json", &serde_json::to_vec(&doc).expect("json"));
    let (code, out, err) = check(bare.to_str().expect("p"));
    assert_eq!(code, 3, "{err}");
    assert!(out.is_empty());
    assert!(err.contains("no released approval"), "{err}");

    // Held, voided or mined: refused too, saying why (only an unsettled
    // Released approval may be broadcast).
    for (status, why) in [
        ("held", "still held"),
        ("voided", "voided"),
        ("mined", "already confirmed"),
    ] {
        let mut doc: Value =
            serde_json::from_str(&fs::read_to_string(&st).expect("state")).expect("json");
        doc["approvals"][0]["status"] = json!(status);
        let f = tmp.write(
            &format!("{status}_state.json"),
            &serde_json::to_vec(&doc).expect("json"),
        );
        let (code, out, err) = check(f.to_str().expect("p"));
        assert_eq!(code, 3, "{status}: {err}");
        assert!(out.is_empty(), "{status}");
        assert!(err.contains(why), "{status}: {err}");
    }

    // A released record whose txid is also tombstoned is refused outright.
    let mut doc: Value =
        serde_json::from_str(&fs::read_to_string(&st).expect("state")).expect("json");
    let txid = doc["approvals"][0]["txid"].clone();
    doc["spent"] = json!([txid]);
    let f = tmp.write("spent_state.json", &serde_json::to_vec(&doc).expect("json"));
    let (code, out, err) = check(f.to_str().expect("p"));
    assert_ne!(code, 0, "{err}");
    assert!(out.is_empty());
}

#[test]
fn context_hold_cannot_seed_a_new_state_file() {
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let tmp = TempDir::new("hold_seed");
    let psbt_b64 = p01_case(&fixtures, "p01_00");
    let raw = base64_decode(&psbt_b64).expect("b64");
    let DecodeResult::Ok(p) = decode(&raw) else {
        panic!("decode p01_00");
    };
    let mut ctx_doc = fixtures["context"].clone();
    ctx_doc["hold"] = json!({
        "txid": format_display_txid(&p.txid),
        "confirmed_at": ctx_doc["now"],
        "tip_at_confirm": ctx_doc["chain"]["tip"],
        "caps": []
    });
    let ctx = tmp.write("ctx.json", &serde_json::to_vec(&ctx_doc).expect("ctx"));
    let psbt = tmp.write("p01_00.b64", psbt_b64.as_bytes());
    let st = tmp.path.join("state.json");
    let (code, out, err) = run_bin(
        &[
            "confirm",
            "--context",
            ctx.to_str().expect("p"),
            "--state",
            st.to_str().expect("p"),
            "--psbt",
            psbt.to_str().expect("p"),
        ],
        None,
    );
    assert_eq!(code, 1, "{err}");
    assert!(out.is_empty());
    assert!(err.contains("'hold' cannot seed"), "{err}");
    assert!(!st.exists());
}

#[test]
fn failed_evidence_export_keeps_the_reject_verdict_and_report() {
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let tmp = TempDir::new("evidence_fail");
    let ctx = tmp.write("ctx.json", &serde_json::to_vec(&fixtures["context"]).expect("ctx"));
    let psbt = tmp.write("p01_01.b64", p01_case(&fixtures, "p01_01").as_bytes());
    // The evidence path's parent is a regular file, so the export cannot be written.
    let blocker = tmp.write("blocker", b"not a directory");
    let ev = blocker.join("evidence.json");
    let (code, out, err) = run_bin(
        &[
            "check",
            "--context",
            ctx.to_str().expect("p"),
            "--psbt",
            psbt.to_str().expect("p"),
            "--json",
            "--export-evidence",
            ev.to_str().expect("p"),
        ],
        None,
    );
    assert_eq!(code, 4, "REJECT must survive a failed export: {err}");
    let rep: Value = serde_json::from_slice(&out).expect("JSON report still printed");
    assert_eq!(rep["decision"].as_str(), Some("REJECT"));
    assert!(err.contains("evidence export failed"), "{err}");
}

/// p01_00 without NON_WITNESS_UTXO, with the verified UTXO in `chain.utxos`
/// and no `chain.prev_txs`: `rules::check` can MATCH, but `relay::rebuild`
/// cannot build a P2WPKH Relay PSBT (`RebuildError::MissingPrevTx`).
fn wu_only_p01_00(fixtures: &Value) -> (Vec<u8>, Value) {
    let p01_00_raw =
        base64_decode(fixtures["cases"][0]["psbt_base64"].as_str().expect("b64")).expect("b64");
    let DecodeResult::Ok(p) = decode(&p01_00_raw) else {
        panic!("decode p01_00");
    };
    let wu = p.inputs[0].witness_utxo.as_ref().expect("wu");

    let unsigned = Tx {
        version: p.tx_version,
        inputs: vec![TxIn {
            prevout: p.inputs[0].prevout,
            script_sig: Vec::new(),
            sequence: p.inputs[0].sequence,
            witness: Vec::new(),
        }],
        outputs: p.outputs.iter().map(|o| o.txout.clone()).collect(),
        locktime: p.locktime,
    };
    let mut wu_only_psbt = b"psbt\xff".to_vec();
    let kv = |t: u8, kd: &[u8], v: &[u8], dst: &mut Vec<u8>| {
        let mut k = vec![t];
        k.extend_from_slice(kd);
        tx::write_var_bytes(dst, &k);
        tx::write_var_bytes(dst, v);
    };
    kv(0x00, &[], &unsigned.serialize_no_witness(), &mut wu_only_psbt);
    wu_only_psbt.push(0x00);
    let mut wu_bytes = Vec::new();
    tx::write_txout(&mut wu_bytes, wu);
    kv(0x01, &[], &wu_bytes, &mut wu_only_psbt);
    let d_in = &p.inputs[0].derivations[0].origin;
    let mut orig_in = d_in.fingerprint.to_vec();
    for step in &d_in.path {
        orig_in.extend_from_slice(&step.to_le_bytes());
    }
    kv(0x06, &d_in.key, &orig_in, &mut wu_only_psbt);
    wu_only_psbt.push(0x00);
    // Output 0 (payee), Output 1 (change)
    wu_only_psbt.push(0x00);
    let d_out = &p.outputs[1].derivations[0].origin;
    let mut orig_out = d_out.fingerprint.to_vec();
    for step in &d_out.path {
        orig_out.extend_from_slice(&step.to_le_bytes());
    }
    kv(0x02, &d_out.key, &orig_out, &mut wu_only_psbt);
    wu_only_psbt.push(0x00);

    let mut ctx_doc = fixtures["context"].clone();
    ctx_doc["chain"]["utxos"] = json!([{
        "outpoint": {
            "txid": format_display_txid(&p.inputs[0].prevout.txid),
            "vout": p.inputs[0].prevout.vout
        },
        "txout": {
            "value": wu.value,
            "script": hex_encode(&wu.script)
        }
    }]);
    (wu_only_psbt, ctx_doc)
}

#[test]
fn release_of_a_held_payment_does_not_commit_when_the_relay_psbt_cannot_be_built() {
    // Held over a cap at Confirm (no rebuild needed for WAIT), then released
    // after 24 h. At release time the state's hold record waives the cap, so the
    // CLI's pre-commit rebuild runs, fails, and the approval must stay Held.
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let tmp = TempDir::new("atomic_release");
    let (psbt, mut ctx_doc) = wu_only_p01_00(&fixtures);
    ctx_doc["rules"]["payment_cap"] = json!(40_000);
    let ctx0 = tmp.write("ctx0.json", &serde_json::to_vec(&ctx_doc).expect("ctx"));
    let psbt_path = tmp.write("wu_only.b64", base64_encode(&psbt).as_bytes());
    let st = tmp.path.join("state.json");
    let st_s = st.to_str().expect("st");
    let psbt_s = psbt_path.to_str().expect("psbt");

    let (code, out, err) = run_bin(
        &["confirm", "--context", ctx0.to_str().expect("p"), "--state", st_s, "--psbt", psbt_s],
        None,
    );
    assert_eq!(code, 2, "over-cap payment must start a timed hold: {err}");
    assert!(out.is_empty());
    let held = fs::read_to_string(&st).expect("state after confirm");

    let later = ctx_doc["now"].as_u64().expect("now") + 2 * 86_400;
    ctx_doc["now"] = json!(later);
    ctx_doc["chain"]["mtp"] = json!(later);
    ctx_doc["chain"]["synced_at"] = json!(later - 60);
    let ctx1 = tmp.write("ctx1.json", &serde_json::to_vec(&ctx_doc).expect("ctx"));
    let (code, out, err) = run_bin(
        &["release", "--context", ctx1.to_str().expect("p"), "--state", st_s, "--psbt", psbt_s],
        None,
    );
    assert_eq!(code, 3, "rebuild failure must HOLD before release commits: {err}");
    assert!(err.contains("rebuild refused before release"), "{err}");
    assert!(out.is_empty());
    assert_eq!(
        fs::read_to_string(&st).expect("state after release"),
        held,
        "release must not change the state when the Relay PSBT cannot be built"
    );
}

#[test]
fn concurrent_confirms_on_one_state_file_never_both_match() {
    // Two debits of 51,000 against a day cap of 90,000: once one is confirmed the
    // other must WAIT. Without a lock around the load-check-commit transaction
    // both could MATCH and one approval be lost.
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let tmp = TempDir::new("concurrent_confirm");
    let mut ctx_doc = fixtures["context"].clone();
    ctx_doc["rules"]["day_cap"] = json!(90_000);
    let ctx = tmp.write("ctx.json", &serde_json::to_vec(&ctx_doc).expect("ctx"));
    let a = tmp.write("a.b64", p01_case(&fixtures, "p01_00").as_bytes());
    let b = tmp.write("b.b64", p01_case(&fixtures, "p01_21").as_bytes());
    let exe = env!("CARGO_BIN_EXE_aegis-cli");
    for round in 0..8 {
        let st = tmp.path.join(format!("state_{round}.json"));
        let spawn = |psbt: &Path| {
            Command::new(exe)
                .args([
                    "confirm",
                    "--context",
                    ctx.to_str().expect("p"),
                    "--state",
                    st.to_str().expect("p"),
                    "--psbt",
                    psbt.to_str().expect("p"),
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn")
        };
        let (ca, cb) = (spawn(&a), spawn(&b));
        let ra = ca.wait_with_output().expect("wait");
        let rb = cb.wait_with_output().expect("wait");
        let mut codes = [ra.status.code(), rb.status.code()];
        codes.sort_unstable();
        assert_eq!(codes, [Some(0), Some(2)], "round {round}: one MATCH and one WAIT");
        let doc: Value =
            serde_json::from_str(&fs::read_to_string(&st).expect("state")).expect("json");
        assert_eq!(doc["approvals"].as_array().map(Vec::len), Some(2), "round {round}");
    }
}

#[test]
fn release_refused_with_tampering_findings_shows_the_tampering_alert() {
    // Held over a cap at Confirm; at release the account no longer derives the
    // change (another descriptor), so release REJECTs with unknown_output and
    // must print the §7 alert, as confirm does.
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let tap: Value =
        serde_json::from_str(&data_file("taproot_regtest_recording.json")).expect("taproot");
    let tmp = TempDir::new("release_tamper");
    let mut ctx_doc = fixtures["context"].clone();
    ctx_doc["rules"]["payment_cap"] = json!(40_000);
    let ctx0 = tmp.write("ctx0.json", &serde_json::to_vec(&ctx_doc).expect("ctx"));
    let psbt = tmp.write("p01_00.b64", p01_case(&fixtures, "p01_00").as_bytes());
    let st = tmp.path.join("state.json");
    let (st_s, psbt_s) = (st.to_str().expect("p"), psbt.to_str().expect("p"));
    let (code, _, err) = run_bin(
        &["confirm", "--context", ctx0.to_str().expect("p"), "--state", st_s, "--psbt", psbt_s],
        None,
    );
    assert_eq!(code, 2, "{err}");

    let later = ctx_doc["now"].as_u64().expect("now") + 2 * 86_400;
    ctx_doc["now"] = json!(later);
    ctx_doc["chain"]["mtp"] = json!(later);
    ctx_doc["chain"]["synced_at"] = json!(later - 60);
    ctx_doc["account"]["descriptor"] = tap["context"]["account"]["descriptor"].clone();
    let ctx1 = tmp.write("ctx1.json", &serde_json::to_vec(&ctx_doc).expect("ctx"));
    let (code, out, err) = run_bin(
        &["release", "--context", ctx1.to_str().expect("p"), "--state", st_s, "--psbt", psbt_s],
        None,
    );
    assert_eq!(code, 4, "{err}");
    assert!(out.is_empty());
    assert!(err.contains("unknown_output"), "{err}");
    assert!(err.contains("TAMPERING ALERT:"), "{err}");
}

#[test]
fn a_change_address_used_by_another_approved_payment_raises_no_alert() {
    // p01_00 and p01_21 return change to 1/0 (§5.3). Once a payment to it is on
    // chain, p01_00 is refused at release and by check. That is no
    // tampering when p01_21 was approved too, and stays an alert when not.
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    for both in [true, false] {
        let tmp = TempDir::new("shared_change");
        let mut ctx_doc = fixtures["context"].clone();
        ctx_doc["rules"]["payment_cap"] = json!(40_000);
        let ctx0 = tmp.write("ctx0.json", &serde_json::to_vec(&ctx_doc).expect("ctx"));
        let a = tmp.write("a.b64", p01_case(&fixtures, "p01_00").as_bytes());
        let b = tmp.write("b.b64", p01_case(&fixtures, "p01_21").as_bytes());
        let st = tmp.path.join("state.json");
        let ev = tmp.path.join("ev.json");
        let run = |cmd: &str, ctx: &Path, psbt: &Path, more: &[&str]| {
            let mut args = vec![cmd, "--context", ctx.to_str().expect("p"), "--state", st.to_str().expect("p")];
            args.extend(["--psbt", psbt.to_str().expect("p")]);
            args.extend(more);
            let (code, out, err) = run_bin(&args, None);
            (code, String::from_utf8_lossy(&out).into_owned() + &err)
        };
        assert_eq!(run("confirm", &ctx0, &a, &[]).0, 2);
        if both {
            assert_eq!(run("confirm", &ctx0, &b, &[]).0, 2);
        }
        let state: Value = serde_json::from_str(&fs::read_to_string(&st).expect("state")).expect("json");
        let approvals = state["approvals"].as_array().expect("approvals");
        let change = approvals.last().expect("approval")["reserved"][0].clone();
        assert!(change.is_string(), "{state}");
        let later = ctx_doc["now"].as_u64().expect("now") + 2 * 86_400;
        ctx_doc["now"] = json!(later);
        ctx_doc["chain"]["mtp"] = json!(later);
        ctx_doc["chain"]["synced_at"] = json!(later - 60);
        ctx_doc["chain"]["used"].as_array_mut().expect("used").push(change);
        let ctx1 = tmp.write("ctx1.json", &serde_json::to_vec(&ctx_doc).expect("ctx"));
        let evidence = ["--export-evidence", ev.to_str().expect("p")];
        // A coin the chain values differently still raises the alert.
        let mut doc = ctx_doc.clone();
        doc["chain"]["utxos"] = json!([{"txid": "2f047451f648c337b051133e73aa308927a1fadf1f7ed4bae189168d08d3af22", "vout": 0, "txout": {"value": 199_999, "script": "001419fa09af4f6835acc28f7d139a3dcc4be47d5e22"}}]);
        let ctx2 = tmp.write("ctx2.json", &serde_json::to_vec(&doc).expect("ctx"));
        let (code, text) = run("check", &ctx2, &a, &evidence);
        assert_eq!(code, 4, "{text}");
        assert!(text.contains("TAMPERING ALERT:"), "{text}");
        let doc: Value = serde_json::from_str(&fs::read_to_string(&ev).expect("evidence")).expect("json");
        assert_eq!(doc["tampering_detected"], json!(true));
        for (cmd, more) in [("release", &[][..]), ("check", &evidence[..])] {
            let (code, text) = run(cmd, &ctx1, &a, more);
            assert_eq!(code, 4, "{cmd}: {text}");
            assert_eq!(text.contains("TAMPERING ALERT:"), !both, "{cmd}: {text}");
            assert_eq!(text.contains("NOTE: Another approved payment"), both, "{cmd}: {text}");
            if !more.is_empty() {
                let doc: Value = serde_json::from_str(&fs::read_to_string(&ev).expect("evidence")).expect("json");
                assert_eq!(doc["tampering_detected"], json!(!both), "{cmd}");
            }
        }
        // Voided by a fee bump with six confirmations, it has no reservation
        // left. Like the app, check says that it is settled, also when it was
        // mined itself. A wrong amount typed for it is still tampering.
        let mut state: Value = serde_json::from_str(&fs::read_to_string(&st).expect("state")).expect("json");
        for status in ["voided", "mined"] {
            state["approvals"][0]["status"] = json!(status);
            fs::write(&st, state.to_string()).expect("write");
            let (code, text) = run("check", &ctx1, &a, &[]);
            assert_eq!((code, text.contains("already settled")), (3, true), "{text}");
            assert!(!text.contains("TAMPERING ALERT:"), "{text}");
            let (code, text) = run("check", &ctx0, &a, &["--intended", "payee:1"]);
            assert_eq!((code, text.contains("TAMPERING ALERT:")), (4, true), "{text}");
            let (code, text) = run("check", &ctx0, &a, &["--intended", "payee:50000"]);
            assert_eq!((code, text.contains("different payee or amount")), (3, true), "{text}");
        }
        // Its record gone, the txid stays settled.
        let id = state["approvals"].as_array_mut().expect("approvals").remove(0)["txid"].clone();
        state["spent"] = json!([id]);
        fs::write(&st, state.to_string()).expect("write");
        let (code, text) = run("check", &ctx1, &a, &[]);
        assert_eq!((code, text.contains("already settled")), (3, true), "{text}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_failed_stdout_write_exits_1_even_for_raw_output() {
    // /dev/full fails every write with ENOSPC. Raw PSBT bytes end without a
    // newline, so without an explicit flush they stayed buffered and the CLI
    // exited 0 although nothing reached stdout.
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let tmp = TempDir::new("stdout_full");
    let ctx = tmp.write("ctx.json", &serde_json::to_vec(&fixtures["context"]).expect("ctx"));
    let psbt = tmp.write("p01_00.b64", p01_case(&fixtures, "p01_00").as_bytes());
    let st = tmp.path.join("state.json");
    let full = fs::OpenOptions::new().write(true).open("/dev/full").expect("/dev/full");
    let out = Command::new(env!("CARGO_BIN_EXE_aegis-cli"))
        .args([
            "confirm",
            "--context",
            ctx.to_str().expect("p"),
            "--state",
            st.to_str().expect("p"),
            "--psbt",
            psbt.to_str().expect("p"),
            "--format",
            "raw",
        ])
        .stdout(Stdio::from(full))
        .stderr(Stdio::piped())
        .output()
        .expect("run");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("failed to write output"), "{err}");
}

/// The advice needs a signature from the signer that repeated a nonce.
#[test]
fn no_self_spend_advice_after_a_repeated_nonce() {
    use aegis_check::signed::SignedFinding::{HighS, RepeatedNonce};
    use aegis_cli::evidence::needs_emergency_self_spend;
    assert!(needs_emergency_self_spend(&[HighS(1)]));
    assert!(!needs_emergency_self_spend(&[HighS(1), RepeatedNonce(0)]));
    assert!(!needs_emergency_self_spend(&[RepeatedNonce(0)]));
}
