//! Regression tests for `aegis-cli` input-frame framing, strict JSON/context
//! validation, durable state network binding & private file permissions, and
//! §7 tampering classification (`aegis/phone-verifier.md` §§4.1–4.3, 5.2, 5.5, 7).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use aegis_check::address::Network;
use aegis_check::rules::Finding;
use aegis_cli::codec::{base64_decode, format_display_txid, hex_encode, parse_descriptor};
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
    assert_eq!(
        smug_code, 3,
        "trailing line after Base64 PSBT must HOLD as unreadable input"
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
    //    and rejecting `cooling_off < 86400` on load (window bounds are tested in
    //    `context_and_state_boundaries_on_load`).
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

// ---------------------------------------------------------------------------
// Follow-up to Richard's Gemini pass on ce871f2 (PR #296).
// ---------------------------------------------------------------------------

struct Fixture {
    tmp: TempDir,
    ctx: Value,
    psbt: PathBuf,
}

impl Fixture {
    fn new(prefix: &str) -> Self {
        let fixtures: Value =
            serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
        let tmp = TempDir::new(prefix);
        let b64 = fixtures["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .find(|c| c["id"].as_str() == Some("p01_00"))
            .and_then(|c| c["psbt_base64"].as_str())
            .expect("p01_00")
            .to_string();
        let psbt = tmp.write("p01_00.b64", b64.as_bytes());
        Self {
            ctx: fixtures["context"].clone(),
            tmp,
            psbt,
        }
    }

    fn write_json(&self, name: &str, v: &Value) -> PathBuf {
        self.tmp
            .write(name, serde_json::to_vec_pretty(v).expect("json").as_slice())
    }

    /// `check` with `ctx` (and optionally `--state`), returning (exit, stderr).
    fn check(&self, name: &str, ctx_text: &str, state: Option<&Path>) -> (i32, String) {
        let ctx_path = self.tmp.write(name, ctx_text.as_bytes());
        let mut args = vec![
            "check".to_string(),
            "--context".into(),
            ctx_path.to_str().expect("ctx").into(),
            "--psbt".into(),
            self.psbt.to_str().expect("psbt").into(),
        ];
        if let Some(st) = state {
            args.push("--state".into());
            args.push(st.to_str().expect("state").into());
        }
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        let (code, _, err) = run_bin(&argv, None);
        (code, err)
    }

    fn ctx_text(v: &Value) -> String {
        serde_json::to_string_pretty(v).expect("json")
    }

    /// `confirm --state` on the base context, returning the written state.
    fn seeded_state(&self, name: &str) -> (PathBuf, Value) {
        let ctx_path = self.write_json(&format!("{name}_ctx.json"), &self.ctx);
        let st = self.tmp.path.join(name);
        let (code, _, err) = run_bin(
            &[
                "confirm",
                "--context",
                ctx_path.to_str().expect("ctx"),
                "--state",
                st.to_str().expect("st"),
                "--psbt",
                self.psbt.to_str().expect("psbt"),
            ],
            None,
        );
        assert_eq!(code, 0, "seed confirm failed: {err}");
        let v: Value = serde_json::from_str(&fs::read_to_string(&st).expect("read")).expect("json");
        (st, v)
    }
}

const OTHER_TXID: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const OWNER_SCRIPT: &str = "0014ab1b809e43fef1c27d86d2c9a7e05cb0f52ade09";

#[test]
fn conflicting_or_mistyped_context_fields_are_refused() {
    let f = Fixture::new("dual_fields");
    assert_eq!(f.check("base.json", &Fixture::ctx_text(&f.ctx), None).0, 0, "base context must MATCH");

    let hold = |caps: Value| {
        json!({"txid": OTHER_TXID, "confirmed_at": 0, "tip_at_confirm": 0, "caps": caps})
    };
    let conf_txid = f.ctx["chain"]["confirmations"][0]["txid"].clone();
    type Mutation = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(&str, Mutation)> = vec![
        ("outpoint object next to flat txid/vout", Box::new(move |c: &mut Value| {
            c["chain"]["confirmations"][0]["outpoint"] = json!({"txid": OTHER_TXID, "vout": 1});
        })),
        ("outpoint object next to flat vout only", Box::new(move |c: &mut Value| {
            let e = c["chain"]["confirmations"][0].as_object_mut().expect("obj");
            e.remove("txid");
            e.insert("outpoint".into(), json!({"txid": conf_txid.clone(), "vout": 0}));
        })),
        ("txid and txid_internal disagree", Box::new(|c: &mut Value| {
            c["chain"]["confirmations"][0]["txid_internal"] = json!(OTHER_TXID);
        })),
        ("intended payee and name disagree", Box::new(|c: &mut Value| {
            c["intended"] = json!({"payee": "payee", "name": "other", "amount": 58000});
        })),
        ("descriptor and xpub both given", Box::new(|c: &mut Value| {
            c["account"]["xpub"] = json!("tpubDCsM27sr4BVqRVdPRs6QsrUTBXj6KLLACs3TwgJ5K8gUTG3fLgPhDwkqyUMPd3GPbVhRotwSSeYP74DTJWztgSfEXcTazDNwLcz4QfsHeRW");
        })),
        ("window is a number", Box::new(|c: &mut Value| c["account"]["window"] = json!(1001))),
        ("window is a string", Box::new(|c: &mut Value| c["account"]["window"] = json!("20"))),
        ("highest_used is a number", Box::new(|c: &mut Value| c["account"]["highest_used"] = json!(3))),
        ("window 1001", Box::new(|c: &mut Value| {
            c["account"]["window"] = json!({"external": 1001, "internal": 20});
        })),
        ("same script under two payees", Box::new(|c: &mut Value| {
            let mut other = c["payees"][0].clone();
            other["name"] = json!("other");
            c["payees"].as_array_mut().expect("arr").push(other);
        })),
        ("hold cap object next to flat tag", Box::new(move |c: &mut Value| {
            c["hold"] = hold(json!([{"cap": {"tag": "payee", "payee": "payee"}, "tag": "payment", "limit": 1}]));
        })),
        ("hold cap payee and args disagree", Box::new(move |c: &mut Value| {
            c["hold"] = hold(json!([{"cap": {"tag": "payee", "payee": "payee", "args": ["other"]}, "limit": 1}]));
        })),
        ("hold cap payee not a string", Box::new(move |c: &mut Value| {
            c["hold"] = hold(json!([{"cap": {"tag": "payee", "payee": 123, "args": ["payee"]}, "limit": 1}]));
        })),
        ("confirmations list one outpoint twice", Box::new(|c: &mut Value| {
            let mut dup = c["chain"]["confirmations"][0].clone();
            dup["count"] = json!(1);
            c["chain"]["confirmations"].as_array_mut().expect("arr").push(dup);
        })),
        ("hold cap args with two names", Box::new(move |c: &mut Value| {
            c["hold"] = hold(json!([{"cap": {"tag": "payee", "args": ["payee", "other"]}, "limit": 1}]));
        })),
    ];
    for (i, (label, mutate)) in cases.iter().enumerate() {
        let mut ctx = f.ctx.clone();
        mutate(&mut ctx);
        let (code, err) = f.check(&format!("case_{i}.json"), &Fixture::ctx_text(&ctx), None);
        assert_eq!(code, 1, "{label}: expected exit 1, got {code} ({err})");
    }

    // Accepted spellings stay accepted: a null `outpoint` is absent, matching
    // copies agree, a single-name `args` works, and window 1000 is the maximum.
    let mut ok = f.ctx.clone();
    ok["chain"]["confirmations"][0]["outpoint"] = Value::Null;
    ok["account"]["window"] = json!({"external": 1000, "internal": 1000});
    assert_eq!(f.check("ok.json", &Fixture::ctx_text(&ok), None).0, 0, "null outpoint / window 1000");
    let mut ok_hold = f.ctx.clone();
    ok_hold["hold"] = hold(json!([{"cap": {"tag": "payee", "args": ["payee"]}, "limit": 1},
                                  {"cap": {"tag": "payee_day", "payee": "payee", "args": ["payee"]}, "limit": 1},
                                  {"tag": "payment", "limit": 1}]));
    let (code, err) = f.check("ok_hold.json", &Fixture::ctx_text(&ok_hold), None);
    assert_ne!(code, 1, "well-formed hold caps must parse: {err}");
}

#[test]
fn strict_json_refuses_floats_and_escaped_duplicate_keys() {
    let f = Fixture::new("strict_json");
    let base = Fixture::ctx_text(&f.ctx);
    let float = base.replacen("\"fee_cap\": 20000", "\"fee_cap\": 20000.0", 1);
    assert_ne!(float, base);
    assert_eq!(f.check("float.json", &float, None).0, 1, "float literal must exit 1");
    let exp = base.replacen("\"fee_cap\": 20000", "\"fee_cap\": 2e4", 1);
    assert_eq!(f.check("exp.json", &exp, None).0, 1, "exponent literal must exit 1");
    let dup = base.replacen(
        "\"allow_rbf\": true",
        "\"allow_rbf\": false, \"allow\\u005frbf\": true",
        1,
    );
    assert_ne!(dup, base);
    assert_eq!(f.check("dup.json", &dup, None).0, 1, "escaped duplicate key must exit 1");
}

#[test]
fn context_and_state_boundaries_on_load() {
    let f = Fixture::new("boundaries");
    let ctx = Fixture::ctx_text(&f.ctx);
    let (_, st) = f.seeded_state("seed.json");

    let mut cases: Vec<(&str, Value, i32)> = Vec::new();
    let mut w1000 = st.clone();
    w1000["window"] = json!({"external": 1000, "internal": 1000});
    cases.push(("state window 1000", w1000, 0));
    let mut w1001 = st.clone();
    w1001["window"] = json!({"external": 20, "internal": 1001});
    cases.push(("state window 1001", w1001, 1));
    let mut c86399 = st.clone();
    c86399["payees"][0]["cooling_off"] = json!(86_399);
    cases.push(("state cooling_off 86399", c86399, 1));
    let mut c86400 = st.clone();
    c86400["payees"][0]["cooling_off"] = json!(86_400);
    cases.push(("state cooling_off 86400", c86400, 0));
    let mut no_net = st.clone();
    no_net.as_object_mut().expect("obj").remove("network");
    cases.push(("state without network", no_net, 1));
    let mut owner_payee = st.clone();
    owner_payee["payees"][0]["addresses"][0]["script"] = json!(OWNER_SCRIPT);
    cases.push(("state payee holds an owner script", owner_payee, 1));
    let mut owner_second = st.clone();
    owner_second["payees"][0]["addresses"]
        .as_array_mut()
        .expect("arr")
        .push(json!({"added_at": 0, "method": "scanned", "script": OWNER_SCRIPT}));
    cases.push(("state payee adds an owner script", owner_second, 1));
    let mut dup_script = st.clone();
    let mut other = dup_script["payees"][0].clone();
    other["name"] = json!("other");
    dup_script["payees"].as_array_mut().expect("arr").push(other);
    cases.push(("state script under two payees", dup_script, 1));

    for (i, (label, state, want)) in cases.into_iter().enumerate() {
        let sp = f.write_json(&format!("state_{i}.json"), &state);
        let (code, err) = f.check(&format!("ctx_{i}.json"), &ctx, Some(&sp));
        assert_eq!(code, want, "{label}: expected exit {want}, got {code} ({err})");
    }
}

#[cfg(unix)]
#[test]
fn state_path_errors_other_than_not_found_fail_closed() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new("state_path");
    let ctx = Fixture::ctx_text(&f.ctx);

    // A path component that is a regular file (ENOTDIR).
    let file = f.tmp.write("plain_file", b"x");
    let (code, err) = f.check("enotdir.json", &ctx, Some(&file.join("state.json")));
    assert_eq!(code, 1, "ENOTDIR must exit 1, not seed: {err}");

    // A symlink loop (ELOOP).
    let looped = f.tmp.path.join("loop.json");
    symlink(&looped, &looped).expect("symlink");
    let (code, err) = f.check("eloop.json", &ctx, Some(&looped));
    assert_eq!(code, 1, "ELOOP must exit 1, not seed: {err}");

    // A dangling symlink: the state file it names is missing, but seeding
    // would write through or replace a link someone placed there.
    let dangling = f.tmp.path.join("dangling.json");
    symlink(f.tmp.path.join("missing.json"), &dangling).expect("symlink");
    let (code, err) = f.check("dangling.json", &ctx, Some(&dangling));
    assert_eq!(code, 1, "dangling symlink must exit 1, not seed: {err}");

    // Not found still seeds.
    let (code, err) = f.check("fresh.json", &ctx, Some(&f.tmp.path.join("fresh_state.json")));
    assert_eq!(code, 0, "a missing state file seeds: {err}");
}

#[cfg(unix)]
#[test]
fn lock_symlink_refused_and_private_files_stay_private() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let f = Fixture::new("lock_evidence");
    let ctx_path = f.write_json("ctx.json", &f.ctx);

    // `<state>.lock` placed as a symlink is refused and its target is not created.
    let st = f.tmp.path.join("state.json");
    let target = f.tmp.path.join("elsewhere");
    symlink(&target, f.tmp.path.join("state.json.lock")).expect("symlink");
    let (code, _, err) = run_bin(
        &["confirm", "--context", ctx_path.to_str().expect("ctx"), "--state",
          st.to_str().expect("st"), "--psbt", f.psbt.to_str().expect("psbt")],
        None,
    );
    assert_eq!(code, 1, "symlinked lock file must exit 1: {err}");
    assert!(!target.exists(), "lock symlink target must not be created");
    assert!(!st.exists(), "no state may be written without the lock");

    // A fresh lock file is 0600.
    let st2 = f.tmp.path.join("state2.json");
    let (code, _, err) = run_bin(
        &["confirm", "--context", ctx_path.to_str().expect("ctx"), "--state",
          st2.to_str().expect("st"), "--psbt", f.psbt.to_str().expect("psbt")],
        None,
    );
    assert_eq!(code, 0, "{err}");
    let mode = |p: &Path| fs::metadata(p).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode(&f.tmp.path.join("state2.json.lock")), 0o600);

    // Evidence for a REJECT: written 0600; when the destination is a directory
    // the write fails and leaves no temp file behind.
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let reject_b64 = fixtures["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|c| c["id"].as_str() == Some("p01_04"))
        .and_then(|c| c["psbt_base64"].as_str())
        .expect("p01_04")
        .to_string();
    let reject = f.tmp.write("p01_04.b64", reject_b64.as_bytes());
    let mut ctx = f.ctx.clone();
    ctx["intended"] = json!({"payee": "payee", "amount": 58000,
                             "script": "00141111111111111111111111111111111111111111"});
    let rctx = f.write_json("rctx.json", &ctx);
    let ev = f.tmp.path.join("evidence.json");
    let (code, _, err) = run_bin(
        &["check", "--context", rctx.to_str().expect("ctx"), "--psbt",
          reject.to_str().expect("psbt"), "--export-evidence", ev.to_str().expect("ev")],
        None,
    );
    assert_eq!(code, 4, "{err}");
    assert_eq!(mode(&ev), 0o600, "evidence must be 0600");

    let ev_dir = f.tmp.path.join("evidence_dir");
    fs::create_dir(&ev_dir).expect("dir");
    let (code, _, err) = run_bin(
        &["check", "--context", rctx.to_str().expect("ctx"), "--psbt",
          reject.to_str().expect("psbt"), "--export-evidence", ev_dir.to_str().expect("ev")],
        None,
    );
    assert_eq!(code, 4, "verdict kept when the export fails: {err}");
    let leftovers: Vec<String> = fs::read_dir(&f.tmp.path)
        .expect("ls")
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .filter(|n| n.contains(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "temp files left behind: {leftovers:?}");
}

#[test]
fn state_window_wider_than_context_derives_owner_keys_for_it() {
    // The context's window is 20 (keys for external 0..24 with highest_used 3);
    // the state's window is 50. An owner script at external index 30 is only
    // known if the keys are derived again for the state's window, and then a
    // state payee holding it must be refused (§4.2, §5.3).
    let f = Fixture::new("state_window");
    let desc = f.ctx["account"]["descriptor"].as_str().expect("descriptor");
    let enrollment = parse_descriptor(desc, Network::Regtest).expect("descriptor");
    let owner_30 = enrollment
        .derive(aegis_check::rules::Chain::External, 30)
        .expect("derive");
    let owner_30_hex = hex_encode(&owner_30.script);
    let ctx = Fixture::ctx_text(&f.ctx);
    let (_, st) = f.seeded_state("seed.json");

    let mut narrow = st.clone();
    narrow["payees"][0]["addresses"][0]["script"] = json!(owner_30_hex);
    let narrow_path = f.write_json("narrow.json", &narrow);
    let (code, err) = f.check("ctx_narrow.json", &ctx, Some(&narrow_path));
    assert_ne!(code, 1, "index 30 is outside window 20, so not an owner script yet: {err}");

    let mut wide = narrow.clone();
    wide["window"] = json!({"external": 50, "internal": 50});
    let wide_path = f.write_json("wide.json", &wide);
    let (code, err) = f.check("ctx_wide.json", &ctx, Some(&wide_path));
    assert_eq!(code, 1, "with window 50, index 30 is the owner's and must be refused: {err}");
    assert!(err.contains("§4.2"), "{err}");
}

#[test]
fn cancel_and_sync_spends_require_network_and_a_bound_state() {
    let f = Fixture::new("network_required");
    let (st, state) = f.seeded_state("seed.json");
    let st_s = st.to_str().expect("st");
    let spends = f.tmp.write("spends.json", b"[]");
    let spends_s = spends.to_str().expect("spends");
    let txid = "11".repeat(32);

    let before = fs::read(&st).expect("read");
    let (code, _, err) = run_bin(&["cancel", "--state", st_s, "--txid", &txid], None);
    assert_eq!(code, 1, "cancel without --network: {err}");
    let (code, _, err) = run_bin(
        &["sync-spends", "--state", st_s, "--spends", spends_s, "--now", "1800000000",
          "--mtp", "1800000000"],
        None,
    );
    assert_eq!(code, 1, "sync-spends without --network: {err}");
    assert_eq!(fs::read(&st).expect("read"), before, "state must be unchanged");

    let (code, _, err) = run_bin(
        &["sync-spends", "--state", st_s, "--spends", spends_s, "--now", "1800000000",
          "--mtp", "1800000000", "--network", "regtest"],
        None,
    );
    assert_eq!(code, 0, "sync-spends with the right network: {err}");

    let mut unbound = state.clone();
    unbound.as_object_mut().expect("obj").remove("network");
    let ub = f.write_json("unbound.json", &unbound);
    let (code, _, err) = run_bin(
        &["sync-spends", "--state", ub.to_str().expect("ub"), "--spends", spends_s,
          "--now", "1800000000", "--mtp", "1800000000", "--network", "regtest"],
        None,
    );
    assert_eq!(code, 1, "unbound state file must be refused: {err}");
}
