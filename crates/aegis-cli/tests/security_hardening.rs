//! Regression tests for `aegis-cli` input-frame framing, strict JSON/context
//! validation, durable state network binding & private file permissions, and
//! §7 tampering classification (`aegis/phone-verifier.md` §§4.1–4.3, 5.2, 5.5, 7).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use aegis_check::rules::Finding;
use aegis_cli::codec::{base64_decode, format_display_txid, hex_encode};
use aegis_cli::evidence::is_presign_tampering;
use aegis_qr::bbqr::{self, Encoding, FileType};
use serde_json::{json, Value};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aegis_cli_sec_test_{}_{}_{}",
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
fn trailing_lines_refused_while_wrapped_base64_hex_and_bbqr_succeed() {
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let cases = fixtures["cases"].as_array().expect("cases");
    let p01_00_b64 = cases[0]["psbt_base64"].as_str().expect("p01_00");
    let p01_00_raw = base64_decode(p01_00_b64).expect("raw");

    let tmp = TempDir::new("framing");
    let ctx_path = tmp.write(
        "ctx.json",
        serde_json::to_vec_pretty(&fixtures["context"])
            .expect("ctx")
            .as_slice(),
    );
    let ctx_s = ctx_path.to_str().expect("ctx");
    let state_path = tmp.path.join("state.json");
    let st_s = state_path.to_str().expect("st");

    // 1. Trailing garbage line after a valid single-line Base64 PSBT MUST NOT
    //    silently MATCH or commit to state (`L-261216-7tvl` latched Scanner).
    let smuggled = format!("{p01_00_b64}\nTRAILING_GARBAGE_PAYLOAD\n");
    let (smug_code, smug_out, _) = run_bin(
        &["confirm", "--context", ctx_s, "--state", st_s, "--psbt", "-"],
        Some(smuggled.as_bytes()),
    );
    assert_ne!(
        smug_code, 0,
        "trailing line after Base64 PSBT must never MATCH"
    );
    assert!(smug_out.is_empty());
    assert!(
        !state_path.exists(),
        "refused smuggled input must not commit state.json"
    );

    // 2. Standard RFC 2045 76-column wrapped Base64 MUST decode and MATCH.
    let wrapped_b64: String = p01_00_b64
        .as_bytes()
        .chunks(76)
        .map(|c| std::str::from_utf8(c).expect("ascii"))
        .collect::<Vec<_>>()
        .join("\n");
    let (wb_code, _, wb_err) = run_bin(
        &["check", "--context", ctx_s, "--psbt", "-", "--json"],
        Some(wrapped_b64.as_bytes()),
    );
    assert_eq!(wb_code, 0, "76-col wrapped Base64 must MATCH: {wb_err}");

    // 3. Standard 60-column wrapped hex (`xxd -p`) MUST decode and MATCH.
    let p01_00_hex = hex_encode(&p01_00_raw);
    let wrapped_hex: String = p01_00_hex
        .as_bytes()
        .chunks(60)
        .map(|c| std::str::from_utf8(c).expect("ascii"))
        .collect::<Vec<_>>()
        .join("\n");
    let (wh_code, _, wh_err) = run_bin(
        &["check", "--context", ctx_s, "--psbt", "-", "--json"],
        Some(wrapped_hex.as_bytes()),
    );
    assert_eq!(wh_code, 0, "60-col wrapped hex must MATCH: {wh_err}");

    // 4. Multipart BBQr (`B$...`) round-trips cleanly, and refuses trailing frames.
    let bbqr_frames = bbqr::split(&p01_00_raw, FileType::Psbt, Encoding::Base32, 80).expect("bbqr");
    assert!(bbqr_frames.len() > 1);
    let bbqr_joined = bbqr_frames.join("\n");
    let (bb_code, _, bb_err) = run_bin(
        &["check", "--context", ctx_s, "--psbt", "-", "--json"],
        Some(bbqr_joined.as_bytes()),
    );
    assert_eq!(bb_code, 0, "multipart BBQr PSBT must MATCH: {bb_err}");

    let bbqr_trailing = format!("{bbqr_joined}\nEXTRA_TRAILING_FRAME\n");
    let (bb_bad_code, bb_bad_out, _) = run_bin(
        &["confirm", "--context", ctx_s, "--state", st_s, "--psbt", "-"],
        Some(bbqr_trailing.as_bytes()),
    );
    assert_eq!(bb_bad_code, 3, "BBQr with trailing line must HOLD");
    assert!(bb_bad_out.is_empty());
}

#[test]
fn context_and_state_strict_validation_and_private_permissions() {
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let cases = fixtures["cases"].as_array().expect("cases");
    let find_case = |id: &str| -> String {
        cases
            .iter()
            .find(|c| c["id"].as_str() == Some(id))
            .and_then(|c| c["psbt_base64"].as_str())
            .expect("psbt")
            .to_string()
    };

    let tmp = TempDir::new("context_state");
    let p01_00_b64 = find_case("p01_00");
    let p01_00_raw = base64_decode(&p01_00_b64).expect("raw");
    let p01_04_b64 = find_case("p01_04");
    let p01_00_path = tmp.write("p01_00.b64", p01_00_b64.as_bytes());
    let p01_04_path = tmp.write("p01_04.b64", p01_04_b64.as_bytes());

    // 1. `"intended": {"address": null, "script": "<wrong_hex>"}` MUST preserve `Intended.script`
    //    (REJECT exit 4 on p01_04, never dropping `script` to `None`).
    let mut null_addr_ctx = fixtures["context"].clone();
    null_addr_ctx["intended"] = json!({
        "payee": "payee",
        "amount": 58000,
        "address": null,
        "script": "00141111111111111111111111111111111111111111"
    });
    let null_addr_ctx_path = tmp.write(
        "null_addr_ctx.json",
        serde_json::to_vec_pretty(&null_addr_ctx)
            .expect("ctx")
            .as_slice(),
    );
    let (na_code, na_out, _) = run_bin(
        &[
            "check",
            "--context",
            null_addr_ctx_path.to_str().expect("ctx"),
            "--psbt",
            p01_04_path.to_str().expect("p04"),
            "--json",
        ],
        None,
    );
    assert_eq!(na_code, 4, "intended.address=null must not drop intended.script");
    let na_rep: Value = serde_json::from_slice(&na_out).expect("json");
    assert_eq!(na_rep["decision"].as_str(), Some("REJECT"));

    // 2. Duplicate JSON keys in context.json -> exit 1 (`L-261216-7tvl`).
    let base_ctx_bytes = serde_json::to_vec_pretty(&fixtures["context"]).expect("ctx");
    let base_ctx_path = tmp.write("base_ctx.json", &base_ctx_bytes);
    let raw_base = String::from_utf8(base_ctx_bytes).expect("utf8");
    let dup_key_json = raw_base.replacen(
        "\"allow_rbf\": true",
        "\"allow_rbf\": false, \"allow_rbf\": true",
        1,
    );
    let dup_ctx_path = tmp.write("dup_key_ctx.json", dup_key_json.as_bytes());
    let (dup_code, _, _) = run_bin(
        &[
            "check",
            "--context",
            dup_ctx_path.to_str().expect("dup"),
            "--psbt",
            p01_00_path.to_str().expect("p0"),
        ],
        None,
    );
    assert_eq!(dup_code, 1, "duplicate JSON keys in context.json must exit 1");

    // 3. `state.json` written with `0600` permissions on Unix, bound to `network`,
    //    rejecting `cooling_off < 86400` / `window > 1000` on load, and preserving
    //    waived `cooling_off == 0` payees on initial seed.
    let state_path = tmp.path.join("state.json");
    let (c_code, _, c_err) = run_bin(
        &[
            "confirm",
            "--context",
            base_ctx_path.to_str().expect("ctx"),
            "--state",
            state_path.to_str().expect("st"),
            "--psbt",
            p01_00_path.to_str().expect("p0"),
        ],
        None,
    );
    assert_eq!(c_code, 0, "confirm failed: {c_err}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&state_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "state.json must be written with 0600 permissions");
    }

    let persisted_state: Value =
        serde_json::from_str(&fs::read_to_string(&state_path).expect("read")).expect("json");
    assert_eq!(persisted_state["network"].as_str(), Some("regtest"));

    let mut testnet_ctx = fixtures["context"].clone();
    testnet_ctx["network"] = json!("testnet");
    testnet_ctx["payees"][0]
        .as_object_mut()
        .expect("obj")
        .remove("addresses");
    testnet_ctx["payees"][0]["scripts"] =
        json!(["0014eb789ab593895df0bb7f131865501c34ecaa3c47"]);
    let testnet_ctx_path = tmp.write(
        "testnet_ctx.json",
        serde_json::to_vec_pretty(&testnet_ctx)
            .expect("ctx")
            .as_slice(),
    );
    let (wn_code, _, _) = run_bin(
        &[
            "check",
            "--context",
            testnet_ctx_path.to_str().expect("wn"),
            "--state",
            state_path.to_str().expect("st"),
            "--psbt",
            p01_00_path.to_str().expect("p0"),
        ],
        None,
    );
    assert_eq!(wn_code, 1, "reusing regtest state.json under testnet context must exit 1");

    let mut bad_cool_state = persisted_state.clone();
    bad_cool_state["payees"][0]["cooling_off"] = json!(0);
    let bad_cool_path = tmp.write(
        "bad_cool_state.json",
        serde_json::to_vec_pretty(&bad_cool_state)
            .expect("st")
            .as_slice(),
    );
    let (bc_code, _, _) = run_bin(
        &[
            "check",
            "--context",
            base_ctx_path.to_str().expect("ctx"),
            "--state",
            bad_cool_path.to_str().expect("st"),
            "--psbt",
            p01_00_path.to_str().expect("p0"),
        ],
        None,
    );
    assert_eq!(bc_code, 1, "state.json with cooling_off < 86400 must exit 1");

    // Stateless `check` and seeded `confirm --state` MUST agree across the
    // `cooling_off` boundary matrix `{0, 1, 86_399, 86_400, 86_401}` (`RulesSpec.lean`:
    // `coolingEnd = enrolled_at + max(cooling_off, 86_400)`; `cooling_off = 0`
    // is still clamped to 24h from `enrolled_at`, never waived to `added_at = 0`).
    let now_ts = 1_800_000_000u64;
    for (idx, (cool, enrolled, want_code)) in [
        (0u64, now_ts - 100, 2i32),
        (1, now_ts - 86_399, 2),
        (86_399, now_ts - 86_399, 2),
        (0, now_ts - 86_400, 0),
        (86_400, now_ts - 86_399, 2),
        (86_400, now_ts - 86_400, 0),
        (86_401, now_ts - 86_400, 2),
        (86_401, now_ts - 86_401, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let mut parity_ctx = fixtures["context"].clone();
        parity_ctx["payees"][0]["cooling_off"] = json!(cool);
        parity_ctx["payees"][0]["enrolled_at"] = json!(enrolled);
        let p_ctx_path = tmp.write(
            &format!("cool_parity_{idx}.json"),
            serde_json::to_vec_pretty(&parity_ctx)
                .expect("ctx")
                .as_slice(),
        );
        let p_st_path = tmp.path.join(format!("cool_state_{idx}.json"));
        let (stateless_code, _, stateless_err) = run_bin(
            &[
                "check",
                "--context",
                p_ctx_path.to_str().expect("ctx"),
                "--psbt",
                p01_00_path.to_str().expect("p0"),
                "--json",
            ],
            None,
        );
        let (seeded_code, _, seeded_err) = run_bin(
            &[
                "confirm",
                "--context",
                p_ctx_path.to_str().expect("ctx"),
                "--state",
                p_st_path.to_str().expect("st"),
                "--psbt",
                p01_00_path.to_str().expect("p0"),
            ],
            None,
        );
        assert_eq!(
            stateless_code, want_code,
            "case {idx} (cool={cool}, enrolled={enrolled}) stateless mismatch: {stateless_err}"
        );
        assert_eq!(
            seeded_code, stateless_code,
            "case {idx} (cool={cool}, enrolled={enrolled}) seeded confirm diverged from stateless check: {seeded_err}"
        );
    }

    // `cancel --network testnet` and `sync-spends --network testnet` on a
    // `regtest`-bound `state.json` must also fail closed (exit 1).
    let spends_path = tmp.write("empty_spends.json", b"[]");
    let (sp_net_code, _, _) = run_bin(
        &[
            "sync-spends",
            "--state",
            state_path.to_str().expect("st"),
            "--network",
            "testnet",
            "--spends",
            spends_path.to_str().expect("sp"),
            "--now",
            "1800000000",
            "--mtp",
            "1800000000",
        ],
        None,
    );
    assert_eq!(
        sp_net_code, 1,
        "sync-spends --network testnet on regtest state.json must exit 1"
    );
    let (can_net_code, _, _) = run_bin(
        &[
            "cancel",
            "--state",
            state_path.to_str().expect("st"),
            "--network",
            "testnet",
            "--txid",
            &"11".repeat(32),
        ],
        None,
    );
    assert_eq!(
        can_net_code, 1,
        "cancel --network testnet on regtest state.json must exit 1"
    );

    // 4. `tpub` under `"mainnet"` refused, owner script in `payees` refused,
    //    `chain.prev_txs` cross-checked against `chain.utxos`, and `NonStandardOutput`
    //    classified as §7 tampering.
    assert!(is_presign_tampering(&Finding::NonStandardOutput(vec![0x6a, 0x01, 0x00])));

    let mut mainnet_tpub_ctx = testnet_ctx.clone();
    mainnet_tpub_ctx["network"] = json!("mainnet");
    let mainnet_tpub_path = tmp.write(
        "mainnet_tpub.json",
        serde_json::to_vec_pretty(&mainnet_tpub_ctx)
            .expect("ctx")
            .as_slice(),
    );
    let (mt_code, _, _) = run_bin(
        &[
            "check",
            "--context",
            mainnet_tpub_path.to_str().expect("ctx"),
            "--psbt",
            p01_00_path.to_str().expect("p0"),
        ],
        None,
    );
    assert_eq!(mt_code, 1, "tpub descriptor under mainnet context must exit 1");

    let mut owner_payee_ctx = fixtures["context"].clone();
    owner_payee_ctx["payees"][0]["scripts"] =
        json!(["0014ab1b809e43fef1c27d86d2c9a7e05cb0f52ade09"]);
    let owner_payee_path = tmp.write(
        "owner_payee.json",
        serde_json::to_vec_pretty(&owner_payee_ctx)
            .expect("ctx")
            .as_slice(),
    );
    let (op_code, _, _) = run_bin(
        &[
            "check",
            "--context",
            owner_payee_path.to_str().expect("ctx"),
            "--psbt",
            p01_00_path.to_str().expect("p0"),
        ],
        None,
    );
    assert_eq!(op_code, 1, "owner script enrolled in payees must exit 1 (§4.2)");

    let prev_txs_in_p01 = aegis_check::psbt::non_witness_utxos(&p01_00_raw)
        .expect("nwu")
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert_eq!(prev_txs_in_p01.len(), 1);
    let prev_tx_hex = hex_encode(&prev_txs_in_p01[0].serialize());
    let prev_txid_disp = format_display_txid(&prev_txs_in_p01[0].txid());
    let mut mismatch_prev_ctx = fixtures["context"].clone();
    mismatch_prev_ctx["chain"]["prev_txs"] = json!([prev_tx_hex]);
    mismatch_prev_ctx["chain"]["utxos"] = json!([{
        "outpoint": { "txid": prev_txid_disp, "vout": 0 },
        "txout": {
            "value": 999_999_999u64,
            "script": hex_encode(&prev_txs_in_p01[0].outputs[0].script)
        }
    }]);
    let mismatch_prev_path = tmp.write(
        "mismatch_prev_ctx.json",
        serde_json::to_vec_pretty(&mismatch_prev_ctx)
            .expect("ctx")
            .as_slice(),
    );
    let (mp_code, _, _) = run_bin(
        &[
            "check",
            "--context",
            mismatch_prev_path.to_str().expect("mp"),
            "--psbt",
            p01_00_path.to_str().expect("p0"),
        ],
        None,
    );
    assert_eq!(
        mp_code, 1,
        "chain.prev_txs disagreeing with chain.utxos must exit 1"
    );
}
