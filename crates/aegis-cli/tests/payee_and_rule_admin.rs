//! End-to-end integration tests for `aegis-cli` durable payee-book (§4.2),
//! delayed-loosening rule administration (§4.3), and state-inspection
//! subcommands (`add-payee`, `add-payee-address`, `remove-payee`, `set-rule`,
//! `show-state`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use aegis_check::address::{address as encode_script_address, bech32_encode, Network, Variant};
use aegis_check::psbt::{decode, DecodeResult};
use aegis_check::rules::{Chain, DAY};
use aegis_check::state::Status;
use aegis_check::time::MAX_CLOCK_AHEAD;
use aegis_cli::codec::{base64_decode, base64_encode, hex_encode};
use aegis_cli::context::parse_context_json;
use aegis_cli::state_store::JsonStateStore;
use serde_json::{json, Value};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aegis_cli_admin_test_{}_{}_{}",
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

fn run_cli(args: &[&str]) -> (i32, String, String) {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let out = aegis_cli::run(&owned, None);
    (
        out.exit_code,
        String::from_utf8(out.stdout).expect("utf8 stdout"),
        out.stderr,
    )
}

/// Deterministically craft a regtest P2WPKH address (`bcrt1q...`) from a 20-byte
/// tag distinct from the enrolled account's derived keys.
fn synthetic_regtest_p2wpkh(tag: u8) -> (String, Vec<u8>) {
    let mut prog = [tag; 20];
    prog[0] = 0xa5;
    prog[19] = tag ^ 0x5a;
    let mut data = Vec::with_capacity(33);
    data.push(0u8);
    // Convert 20 bytes (160 bits) to 32 5-bit groups.
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in prog {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data.push(((acc >> bits) & 31) as u8);
        }
    }
    assert_eq!(bits, 0);
    let addr = bech32_encode(Network::Regtest.hrp(), &data, Variant::Bech32).expect("bech32");
    let mut script = Vec::with_capacity(22);
    script.push(0x00);
    script.push(0x14);
    script.extend_from_slice(&prog);
    (addr, script)
}

/// Replace the payee output script (output index 0) in a canonical v0 PSBT's
/// `GLOBAL_UNSIGNED_TX` (`0x00`) so we can test payments to newly enrolled
/// payee addresses while preserving valid funding inputs and change output.
fn rewrite_v0_psbt_first_output_script(psbt_b64: &str, new_script: &[u8]) -> String {
    let raw = base64_decode(psbt_b64).expect("b64");
    let DecodeResult::Ok(parsed) = decode(&raw) else {
        panic!("decode psbt");
    };
    let old_script = &parsed.outputs[0].txout.script;
    assert_eq!(
        old_script.len(),
        new_script.len(),
        "test helper expects equal-length P2WPKH scripts"
    );
    let mut patched = raw.clone();
    let pos = patched
        .windows(old_script.len())
        .position(|w| w == old_script.as_slice())
        .expect("locate output 0 script in unsigned tx");
    patched[pos..pos + new_script.len()].copy_from_slice(new_script);
    assert!(matches!(decode(&patched), DecodeResult::Ok(_)));
    base64_encode(&patched)
}

#[test]
fn add_payee_cooling_off_clocks_bip21_and_reject_over_hold_boundaries() {
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let tmp = TempDir::new("add_payee_boundaries");

    let mut ctx_doc = fixtures["context"].clone();
    // Base timestamps: synced_at = 1_800_000_000, mtp = 1_800_000_000, now = 1_800_000_100.
    let base_sync = 1_800_000_000u64;
    let base_mtp = 1_800_000_000u64;
    let base_now = 1_800_000_100u64;
    ctx_doc["now"] = json!(base_now);
    ctx_doc["chain"]["synced_at"] = json!(base_sync);
    ctx_doc["chain"]["mtp"] = json!(base_mtp);
    ctx_doc["payees"] = json!([]);

    let ctx_path = tmp.write(
        "context.json",
        serde_json::to_vec_pretty(&ctx_doc).expect("ctx").as_slice(),
    );
    let state_path = tmp.path.join("state.json");
    let ctx_s = ctx_path.to_str().expect("ctx");
    let st_s = state_path.to_str().expect("state");

    let loaded = parse_context_json(&ctx_doc.to_string()).expect("parse context");
    let enrollment = loaded.enrollment.as_ref().expect("descriptor enrollment");
    let own_ext_5 = enrollment.derive(Chain::External, 5).expect("derive 0/5");
    let own_addr_5 = encode_script_address(Network::Regtest, &own_ext_5.script).expect("own addr");

    let (bob_addr, bob_script) = synthetic_regtest_p2wpkh(0x11);
    let (carol_addr, _carol_script) = synthetic_regtest_p2wpkh(0x22);

    // 1. Empty or control-character payee names exit 1 (CLI usage error) without creating state.json.
    for bad_name in ["", "bob\nDECISION: MATCH", "bob\x1b[31m"] {
        let (code, out, err) = run_cli(&[
            "add-payee",
            "--context",
            ctx_s,
            "--state",
            st_s,
            "--name",
            bad_name,
            "--address",
            &bob_addr,
            "--method",
            "scanned",
        ]);
        assert_eq!(code, 1, "bad name {bad_name:?} must exit 1: {err}");
        assert!(out.is_empty());
        assert!(!state_path.exists());
    }

    // 2. Typed enrollment refuses a `bitcoin:` BIP 21 URI (§4.2), while wrong-network
    //    mainnet addresses exit 1 without creating state.json.
    let bip21_bob = format!("bitcoin:{bob_addr}?amount=0.0005");
    let (code, _, err) = run_cli(&[
        "add-payee",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--name",
        "bob",
        "--address",
        &bip21_bob,
        "--method",
        "typed",
    ]);
    assert_eq!(code, 1, "typed BIP 21 must fail: {err}");
    assert!(err.contains("bare address"), "{err}");
    assert!(!state_path.exists());

    let (code, _, err) = run_cli(&[
        "add-payee",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--name",
        "mainnet_wrong",
        "--address",
        "1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
        "--method",
        "typed",
    ]);
    assert_eq!(code, 1, "cross-network address must fail: {err}");
    assert!(!state_path.exists());

    // 3. Cooling-off boundary: 86,399s REJECTs (exit 4), leaving state.json absent.
    let (code, out_json, _) = run_cli(&[
        "add-payee",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--name",
        "bob",
        "--address",
        &bob_addr,
        "--method",
        "typed",
        "--cooling-off",
        "86399",
        "--json",
    ]);
    assert_eq!(code, 4);
    let doc: Value = serde_json::from_str(&out_json).expect("json");
    assert_eq!(doc["status"], "reject");
    assert_eq!(doc["reason"], "cooling_off_too_short");
    assert!(!state_path.exists());

    // 4. §4.2 Own-script REJECTs (exit 4) even when chain data is stale (`now = synced_at + 86_401`),
    //    preserving §5.6 `REJECT > HOLD` precedence.
    let stale_now = (base_sync + DAY + 1).to_string();
    let (code, out_json, _) = run_cli(&[
        "add-payee",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--name",
        "self_collision",
        "--address",
        &own_addr_5,
        "--method",
        "scanned",
        "--now",
        &stale_now,
        "--json",
    ]);
    assert_eq!(code, 4, "own_script REJECT must beat stale_chain_data HOLD");
    let doc: Value = serde_json::from_str(&out_json).expect("json");
    assert_eq!(doc["reason"], "own_script");
    assert!(!state_path.exists());

    // 5. Chain freshness boundary on a valid payee:
    //    - `now = synced_at + 86_401` -> HOLD (exit 3, `stale_chain_data`)
    //    - `now = mtp + 7_201` (with fresh sync) -> HOLD (exit 3, `clock_ahead`)
    //    - `now = mtp + 7_200` -> MATCH (exit 0)
    let (code, out_json, _) = run_cli(&[
        "add-payee",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--name",
        "bob",
        "--address",
        &bob_addr,
        "--method",
        "scanned",
        "--now",
        &stale_now,
        "--json",
    ]);
    assert_eq!(code, 3);
    let doc: Value = serde_json::from_str(&out_json).expect("json");
    assert_eq!(doc["reason"], "stale_chain_data");
    assert!(!state_path.exists());

    let ahead_bad = (base_mtp + MAX_CLOCK_AHEAD + 1).to_string();
    let (code, out_json, _) = run_cli(&[
        "add-payee",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--name",
        "bob",
        "--address",
        &bob_addr,
        "--method",
        "scanned",
        "--now",
        &ahead_bad,
        "--json",
    ]);
    assert_eq!(code, 3);
    let doc: Value = serde_json::from_str(&out_json).expect("json");
    assert_eq!(doc["reason"], "clock_ahead");
    assert!(!state_path.exists());

    // Phone clock rolled back behind MTP (`now = base_mtp - 5000`): `Clocks::date`
    // dates `added_at` to `max(now, mtp) == base_mtp`, preventing backdating!
    let behind_now = (base_mtp - 5_000).to_string();
    let (code, out_json, err) = run_cli(&[
        "add-payee",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--name",
        "bob",
        "--address",
        &bip21_bob,
        "--method",
        "scanned",
        "--cooling-off",
        "86400",
        "--now",
        &behind_now,
        "--json",
    ]);
    assert_eq!(code, 0, "scanned BIP 21 add-payee failed: {err}");
    let doc: Value = serde_json::from_str(&out_json).expect("json");
    assert_eq!(doc["status"], "ok");
    assert_eq!(doc["added_at"], json!(base_mtp));
    assert_eq!(doc["cooling_off_ends_at"], json!(base_mtp + DAY));
    assert_eq!(doc["script"], json!(hex_encode(&bob_script)));

    // Exact `MAX_CLOCK_AHEAD` edge (`now = base_mtp + 7_200`) succeeds for Carol.
    let ahead_exact = (base_mtp + MAX_CLOCK_AHEAD).to_string();
    let (code, out_json, err) = run_cli(&[
        "add-payee",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--name",
        "carol",
        "--address",
        &carol_addr,
        "--method",
        "typed",
        "--now",
        &ahead_exact,
        "--json",
    ]);
    assert_eq!(code, 0, "exact MAX_CLOCK_AHEAD must succeed: {err}");
    let doc: Value = serde_json::from_str(&out_json).expect("json");
    assert_eq!(doc["method"], "typed_and_confirmed");
    assert_eq!(doc["added_at"], json!(base_mtp + MAX_CLOCK_AHEAD));

    // Duplicate name and duplicate script both HOLD (exit 3).
    let (dup_addr, _) = synthetic_regtest_p2wpkh(0x33);
    let (code, out_json, _) = run_cli(&[
        "add-payee",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--name",
        "bob",
        "--address",
        &dup_addr,
        "--method",
        "typed",
        "--json",
    ]);
    assert_eq!(code, 3);
    assert_eq!(
        serde_json::from_str::<Value>(&out_json).expect("json")["reason"],
        "duplicate_name"
    );

    let (code, out_json, _) = run_cli(&[
        "add-payee",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--name",
        "dave",
        "--address",
        &bob_addr,
        "--method",
        "typed",
        "--json",
    ]);
    assert_eq!(code, 3);
    assert_eq!(
        serde_json::from_str::<Value>(&out_json).expect("json")["reason"],
        "script_in_use"
    );

    // 6. Payment to Bob (`added_at = base_mtp`) enters `WAIT` at `base_mtp + 86_399`,
    //    stays `WAIT` when only phone clock reaches `base_mtp + 86_400` while MTP is
    //    `base_mtp + 86_399`, and `MATCH`es once BOTH clocks reach `base_mtp + 86_400`.
    let p01_00_b64 = fixtures["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|c| c["id"] == "p01_00")
        .and_then(|c| c["psbt_base64"].as_str())
        .expect("p01_00");
    let bob_psbt_b64 = rewrite_v0_psbt_first_output_script(p01_00_b64, &bob_script);
    let bob_psbt_path = tmp.write("bob.psbt.b64", bob_psbt_b64.as_bytes());
    let bob_psbt_s = bob_psbt_path.to_str().expect("bob psbt");

    let (chk_code, chk_json, _) = run_cli(&[
        "check",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--psbt",
        bob_psbt_s,
        "--json",
    ]);
    assert_eq!(chk_code, 2, "Bob must be in cooling-off WAIT: {chk_json}");

    // Advance phone clock to `base_mtp + DAY` while chain MTP is `base_mtp + DAY - 1` -> still WAIT!
    let mut ctx_one_sec_short = ctx_doc.clone();
    ctx_one_sec_short["now"] = json!(base_mtp + DAY);
    ctx_one_sec_short["chain"]["synced_at"] = json!(base_mtp + DAY);
    ctx_one_sec_short["chain"]["mtp"] = json!(base_mtp + DAY - 1);
    let ctx_short_path = tmp.write(
        "ctx_short.json",
        serde_json::to_vec_pretty(&ctx_one_sec_short)
            .expect("json")
            .as_slice(),
    );
    let (chk_code, _, _) = run_cli(&[
        "check",
        "--context",
        ctx_short_path.to_str().expect("p"),
        "--state",
        st_s,
        "--psbt",
        bob_psbt_s,
    ]);
    assert_eq!(
        chk_code, 2,
        "cooling-off must not end while chain MTP is 1s short"
    );

    // Advance chain MTP to `base_mtp + DAY` as well -> MATCH!
    let mut ctx_matured = ctx_one_sec_short;
    ctx_matured["chain"]["mtp"] = json!(base_mtp + DAY);
    let ctx_mat_path = tmp.write(
        "ctx_matured.json",
        serde_json::to_vec_pretty(&ctx_matured)
            .expect("json")
            .as_slice(),
    );
    let ctx_mat_s = ctx_mat_path.to_str().expect("p");
    let (chk_code, _, chk_err) = run_cli(&[
        "check",
        "--context",
        ctx_mat_s,
        "--state",
        st_s,
        "--psbt",
        bob_psbt_s,
    ]);
    assert_eq!(
        chk_code, 0,
        "Bob must MATCH at exact cooling_off end: {chk_err}"
    );

    // 7. `add-payee-address`: adding a second address (`bob_addr_2`) to Bob at
    //    `base_mtp + DAY` puts `bob_addr_2` in a new 24h cooling-off (`WAIT`)
    //    WITHOUT delaying payments to Bob's already-matured `bob_addr` (`MATCH`, §4.2)!
    let (bob_addr_2, bob_script_2) = synthetic_regtest_p2wpkh(0x44);
    let (code, _, err) = run_cli(&[
        "add-payee-address",
        "--context",
        ctx_mat_s,
        "--state",
        st_s,
        "--name",
        "bob",
        "--address",
        &bob_addr_2,
        "--method",
        "scanned",
    ]);
    assert_eq!(code, 0, "add-payee-address failed: {err}");

    let (old_addr_code, _, _) = run_cli(&[
        "check",
        "--context",
        ctx_mat_s,
        "--state",
        st_s,
        "--psbt",
        bob_psbt_s,
    ]);
    assert_eq!(
        old_addr_code, 0,
        "older matured address on same payee must stay MATCH"
    );

    let bob2_psbt_b64 = rewrite_v0_psbt_first_output_script(p01_00_b64, &bob_script_2);
    let bob2_psbt_path = tmp.write("bob2.psbt.b64", bob2_psbt_b64.as_bytes());
    let (new_addr_code, _, _) = run_cli(&[
        "check",
        "--context",
        ctx_mat_s,
        "--state",
        st_s,
        "--psbt",
        bob2_psbt_path.to_str().expect("p"),
    ]);
    assert_eq!(
        new_addr_code, 2,
        "newly added address on existing payee must enter 24h cooling-off WAIT"
    );
}

#[test]
fn set_rule_tightening_offline_delayed_loosening_remove_payee_and_window_collisions() {
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let tmp = TempDir::new("set_rule_and_remove");

    let t0 = 1_800_000_000u64;
    let mut ctx_doc = fixtures["context"].clone();
    ctx_doc["now"] = json!(t0);
    ctx_doc["chain"]["synced_at"] = json!(t0);
    ctx_doc["chain"]["mtp"] = json!(t0);
    // Start with tight payment_cap = 40,000 so `p01_00` (51,000 debit to Alice) enters `WAIT`.
    ctx_doc["rules"]["payment_cap"] = json!(40_000);
    ctx_doc["rules"]["allow_rbf"] = json!(false);

    let ctx_path = tmp.write(
        "context.json",
        serde_json::to_vec_pretty(&ctx_doc).expect("ctx").as_slice(),
    );
    let state_path = tmp.path.join("state.json");
    let ctx_s = ctx_path.to_str().expect("ctx");
    let st_s = state_path.to_str().expect("state");

    let p01_00_b64 = fixtures["cases"]
        .as_array()
        .expect("cases")
        .iter()
        .find(|c| c["id"] == "p01_00")
        .and_then(|c| c["psbt_base64"].as_str())
        .expect("p01_00");
    let psbt_path = tmp.write("p01_00.psbt.b64", p01_00_b64.as_bytes());
    let psbt_s = psbt_path.to_str().expect("psbt");

    // 1. Operator footgun checks: `--payee` on wallet-wide `payment_cap` or missing
    //    `--payee` on `payee_cap` must exit 1 with a clear usage error.
    let (code, _, err) = run_cli(&[
        "set-rule",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--payee",
        "payee",
        "--rule",
        "payment_cap=999999",
    ]);
    assert_eq!(code, 1);
    assert!(err.contains("payee_cap"), "{err}");

    let (code, _, err) = run_cli(&[
        "set-rule",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--rule",
        "payee_cap=100000",
    ]);
    assert_eq!(code, 1);
    assert!(err.contains("--payee"), "{err}");

    // 2. Confirm `p01_00` (`allow_rbf` is false, wait: does `p01_00` signal RBF?
    //    Check first; loosen `allow_rbf` or start with `allow_rbf = true` for the cap hold!).
    ctx_doc["rules"]["allow_rbf"] = json!(true);
    fs::write(
        &ctx_path,
        serde_json::to_vec_pretty(&ctx_doc).expect("ctx").as_slice(),
    )
    .expect("rewrite ctx");

    let (c_code, c_out, c_err) = run_cli(&[
        "confirm",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--psbt",
        psbt_s,
    ]);
    assert_eq!(c_code, 2, "over-cap confirm must enter WAIT: {c_err}");
    assert!(c_out.is_empty());

    // 3. Offline emergency tightening (§4.3): even when chain data is >24h stale
    //    (`now = t0 + DAY + 500`, `synced_at = t0`), tightening `allow_rbf=false`
    //    or `payee_cap=30000` on Alice applies IMMEDIATELY (`delayed == false`)
    //    and blocks `release` of the already-`Held` payment!
    let offline_stale_now = (t0 + DAY + 500).to_string();
    let (code, out_json, err) = run_cli(&[
        "set-rule",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--payee",
        "payee",
        "--rule",
        "payee-cap=30000",
        "--now",
        &offline_stale_now,
        "--json",
    ]);
    assert_eq!(code, 0, "offline tightening must succeed: {err}");
    let doc: Value = serde_json::from_str(&out_json).expect("json");
    assert_eq!(doc["delayed"], json!(false));
    assert_eq!(doc["effective_at"], json!(t0 + DAY + 500));

    // Meanwhile, loosening `payee_cap=none` while chain is stale MUST HOLD (exit 3)!
    let (code, out_json, _) = run_cli(&[
        "set-rule",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--payee",
        "payee",
        "--rule",
        "payee_cap=none",
        "--now",
        &offline_stale_now,
        "--json",
    ]);
    assert_eq!(code, 3, "loosening with stale chain must HOLD");
    assert_eq!(
        serde_json::from_str::<Value>(&out_json).expect("json")["reason"],
        "stale_chain_data"
    );

    // Sync fresh chain at `t1 = t0 + DAY + 500`: trying to `release` the held 50,000-sat
    // payment to Alice now fails (`WAIT`, `payee_cap_exceeded`) because Alice's tightened
    // `payee_cap = 30,000` took effect immediately against the waiting hold!
    let t1 = t0 + DAY + 500;
    ctx_doc["now"] = json!(t1);
    ctx_doc["chain"]["synced_at"] = json!(t1);
    ctx_doc["chain"]["mtp"] = json!(t1);
    fs::write(
        &ctx_path,
        serde_json::to_vec_pretty(&ctx_doc).expect("ctx").as_slice(),
    )
    .expect("write ctx t1");

    let (rel_code, rel_out, rel_err) = run_cli(&[
        "release",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--psbt",
        psbt_s,
    ]);
    assert_eq!(
        rel_code, 2,
        "tightened payee_cap must block release: {rel_err}"
    );
    assert!(rel_out.is_empty());

    // 4. Queue loosenings (`payee_cap=none` and `payment_cap=200000`) at `t1`:
    //    both must queue with `delayed == true` and `effective_at == t1 + DAY`.
    let (code, out_json, err) = run_cli(&[
        "set-rule",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--payee",
        "payee",
        "--rule",
        "payee_cap",
        "--value",
        "none",
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    let doc: Value = serde_json::from_str(&out_json).expect("json");
    assert_eq!(doc["delayed"], json!(true));
    assert_eq!(doc["effective_at"], json!(t1 + DAY));

    let (code, out_json, err) = run_cli(&[
        "set-rule",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--rule",
        "payment_cap=200000",
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    let doc: Value = serde_json::from_str(&out_json).expect("json");
    assert_eq!(doc["delayed"], json!(true));
    assert_eq!(doc["effective_at"], json!(t1 + DAY));

    // 5. Inspect via `show-state --json` at `t1 + DAY - 1` vs `t1 + DAY`:
    //    - single-clock `--now` without `--mtp` is refused (L-261220-t1sx)
    let (bad_show, _, bad_err) = run_cli(&[
        "show-state",
        "--state",
        st_s,
        "--network",
        "regtest",
        "--now",
        "100",
    ]);
    assert_eq!(bad_show, 1);
    assert!(bad_err.contains("both --now and --mtp"), "{bad_err}");

    let before_due = (t1 + DAY - 1).to_string();
    let (code, show_before, err) = run_cli(&[
        "show-state",
        "--state",
        st_s,
        "--network",
        "regtest",
        "--now",
        &before_due,
        "--mtp",
        &before_due,
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    let sb: Value = serde_json::from_str(&show_before).expect("json");
    assert_eq!(sb["settled"]["rules"]["payment_cap"], json!(40_000));
    assert_eq!(sb["pending"].as_array().expect("pending").len(), 2);
    assert_eq!(sb["pending"][0]["due"], json!(false));

    // When phone clock is at `t1 + DAY` but MTP is `t1 + DAY - 1`, loosening is STILL not due!
    let at_due = (t1 + DAY).to_string();
    let (code, show_skew, _) = run_cli(&[
        "show-state",
        "--state",
        st_s,
        "--network",
        "regtest",
        "--now",
        &at_due,
        "--mtp",
        &before_due,
        "--json",
    ]);
    assert_eq!(code, 0);
    let ss: Value = serde_json::from_str(&show_skew).expect("json");
    assert_eq!(ss["settled"]["rules"]["payment_cap"], json!(40_000));
    assert_eq!(ss["pending"][0]["due"], json!(false));

    // Once BOTH phone clock and MTP reach `t1 + DAY`, both loosenings are settled!
    let (code, show_after, _) = run_cli(&[
        "show-state",
        "--state",
        st_s,
        "--network",
        "regtest",
        "--now",
        &at_due,
        "--mtp",
        &at_due,
        "--json",
    ]);
    assert_eq!(code, 0);
    let sa: Value = serde_json::from_str(&show_after).expect("json");
    assert_eq!(sa["settled"]["rules"]["payment_cap"], json!(200_000));
    assert_eq!(sa["pending"][0]["due"], json!(true));

    // 6. Window bounds & owner-script collision across pending and target windows (§4.2, §5.3):
    //    - `external_window=1001` HOLDs (`window_too_large`)
    //    - `external_window=30` queues a pending widening to 30; while pending, `add-payee`
    //      with owner external index `25` REJECTs immediately (`own_script`)!
    let (code, out_json, _) = run_cli(&[
        "set-rule",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--rule",
        "external_window=1001",
        "--json",
    ]);
    assert_eq!(code, 3);
    assert_eq!(
        serde_json::from_str::<Value>(&out_json).expect("json")["reason"],
        "window_too_large"
    );

    let (code, out_json, err) = run_cli(&[
        "set-rule",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--rule",
        "window",
        "--chain",
        "external",
        "--value",
        "30",
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        serde_json::from_str::<Value>(&out_json).expect("json")["delayed"],
        json!(true)
    );

    let loaded = parse_context_json(&ctx_doc.to_string()).expect("ctx");
    let enrollment = loaded.enrollment.as_ref().expect("enrollment");
    let own_ext_25 = enrollment.derive(Chain::External, 25).expect("0/25");
    let own_addr_25 = encode_script_address(Network::Regtest, &own_ext_25.script).expect("addr 25");

    let (code, out_json, _) = run_cli(&[
        "add-payee",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--name",
        "future_window_self",
        "--address",
        &own_addr_25,
        "--method",
        "scanned",
        "--json",
    ]);
    assert_eq!(
        code, 4,
        "add-payee must reject owner script inside a pending window widening"
    );
    assert_eq!(
        serde_json::from_str::<Value>(&out_json).expect("json")["reason"],
        "own_script"
    );

    // #559: an own address outside every window in force or pending is refused too,
    // up to index 999 on a chain without history.
    for (chain, index) in [
        (Chain::External, 45),
        (Chain::External, 999),
        (Chain::Internal, 20),
        (Chain::Internal, 999),
    ] {
        let own = enrollment.derive(chain, index).expect("own key");
        let own_addr = encode_script_address(Network::Regtest, &own.script).expect("own address");
        for args in [
            vec!["add-payee", "--name", "far_self"],
            vec!["add-payee-address", "--name", "payee"],
        ] {
            let mut args = args;
            args.extend(["--context", ctx_s, "--state", st_s, "--address", &own_addr]);
            args.extend(["--method", "scanned", "--json"]);
            let (code, out_json, err) = run_cli(&args);
            assert_eq!(code, 4, "{chain:?} {index}: {err}");
            assert_eq!(
                serde_json::from_str::<Value>(&out_json).expect("json")["reason"],
                "own_script"
            );
        }
    }

    // A state from an older version can hold owner external index `45` (outside
    // window 30) as a payee: widening `external_window=50` must then REJECT
    // (`own_script`) instead of queueing a poisoning window widening!
    let own_ext_45 = enrollment.derive(Chain::External, 45).expect("0/45");
    let mut old: Value =
        serde_json::from_slice(&std::fs::read(st_s).expect("read state")).expect("state json");
    let payees = old["payees"].as_array_mut().expect("payees");
    let mut far = payees[0].clone();
    far["name"] = json!("far_index_45");
    let first = far["addresses"][0].clone();
    far["addresses"] = json!([first]);
    far["addresses"][0]["script"] = json!(hex_encode(&own_ext_45.script));
    payees.push(far);
    std::fs::write(st_s, serde_json::to_vec(&old).expect("state")).expect("write state");

    let (code, out_json, _) = run_cli(&[
        "set-rule",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--rule",
        "external_window=50",
        "--json",
    ]);
    assert_eq!(
        code, 4,
        "widening window onto an already-enrolled owner script must REJECT"
    );
    assert_eq!(
        serde_json::from_str::<Value>(&out_json).expect("json")["reason"],
        "own_script"
    );

    // 7. `remove-payee` on Alice takes effect immediately, drops Alice's pending
    //    `payee_cap=none` loosening, AND automatically cancels the `Status::Held`
    //    approval for `p01_00`!
    let (code, rem_json, err) = run_cli(&[
        "remove-payee",
        "--state",
        st_s,
        "--name",
        "payee",
        "--network",
        "regtest",
        "--json",
    ]);
    assert_eq!(code, 0, "remove-payee failed: {err}");
    let rem: Value = serde_json::from_str(&rem_json).expect("json");
    assert_eq!(rem["removed_payee"], "payee");
    assert_eq!(
        rem["cancelled_txids"].as_array().expect("cancelled").len(),
        1,
        "held payment to Alice must be auto-cancelled"
    );

    let st_after = JsonStateStore::new(&state_path, Network::Regtest)
        .load_existing()
        .expect("load state");
    assert!(st_after.payees.iter().all(|p| p.name != "payee"));
    assert!(
        st_after.approvals.iter().all(|a| a.status != Status::Held),
        "no Held approval to Alice may remain"
    );
    assert!(
        st_after.pending.len() == 2,
        "Alice's pending payee_cap loosening was dropped while wallet-wide payment_cap and window remain"
    );
}

#[test]
fn all_eleven_setting_variants_and_sparse_keys_mode_refusal() {
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let tmp = TempDir::new("all_settings_and_keys");

    let t0 = 1_800_000_000u64;
    let mut ctx_doc = fixtures["context"].clone();
    ctx_doc["now"] = json!(t0);
    ctx_doc["chain"]["synced_at"] = json!(t0);
    ctx_doc["chain"]["mtp"] = json!(t0);

    let ctx_path = tmp.write(
        "context.json",
        serde_json::to_vec_pretty(&ctx_doc).expect("ctx").as_slice(),
    );
    let state_path = tmp.path.join("state.json");
    let ctx_s = ctx_path.to_str().expect("ctx");
    let st_s = state_path.to_str().expect("state");

    // Exercise every remaining Setting variant (tightenings + loosenings).
    for (args, expect_delayed) in [
        (
            vec![
                "set-rule",
                "--context",
                ctx_s,
                "--state",
                st_s,
                "--rule",
                "fee_rate_cap=10",
                "--json",
            ],
            false,
        ),
        (
            vec![
                "set-rule",
                "--context",
                ctx_s,
                "--state",
                st_s,
                "--rule",
                "fee_cap=5000",
                "--json",
            ],
            false,
        ),
        (
            vec![
                "set-rule",
                "--context",
                ctx_s,
                "--state",
                st_s,
                "--rule",
                "day_cap=100000",
                "--json",
            ],
            false,
        ),
        (
            vec![
                "set-rule",
                "--context",
                ctx_s,
                "--state",
                st_s,
                "--rule",
                "month_cap=500000",
                "--json",
            ],
            false,
        ),
        (
            vec![
                "set-rule",
                "--context",
                ctx_s,
                "--state",
                st_s,
                "--rule",
                "allow_rbf=false",
                "--json",
            ],
            false,
        ),
        (
            vec![
                "set-rule",
                "--context",
                ctx_s,
                "--state",
                st_s,
                "--rule",
                "allow_rbf=true",
                "--json",
            ],
            true,
        ),
        (
            vec![
                "set-rule",
                "--context",
                ctx_s,
                "--state",
                st_s,
                "--rule",
                "internal_window=15",
                "--json",
            ],
            false,
        ),
        (
            vec![
                "set-rule",
                "--context",
                ctx_s,
                "--state",
                st_s,
                "--payee",
                "payee",
                "--rule",
                "payee_day_cap=80000",
                "--json",
            ],
            false,
        ),
        (
            vec![
                "set-rule",
                "--context",
                ctx_s,
                "--state",
                st_s,
                "--payee",
                "payee",
                "--rule",
                "payee_month_cap=300000",
                "--json",
            ],
            false,
        ),
        (
            vec![
                "set-rule",
                "--context",
                ctx_s,
                "--state",
                st_s,
                "--payee",
                "payee",
                "--rule",
                "cooling_off=172800",
                "--json",
            ],
            false,
        ),
        (
            vec![
                "set-rule",
                "--context",
                ctx_s,
                "--state",
                st_s,
                "--payee",
                "payee",
                "--rule",
                "cooling_off=86400",
                "--json",
            ],
            true,
        ),
    ] {
        let (code, out, err) = run_cli(&args);
        assert_eq!(code, 0, "args {args:?} failed: {err}");
        let doc: Value = serde_json::from_str(&out).expect("json");
        assert_eq!(doc["delayed"], json!(expect_delayed), "args {args:?}");
    }

    // Shortening per-payee cooling_off below 86,400 REJECTs (exit 4).
    let (code, out, _) = run_cli(&[
        "set-rule",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--payee",
        "payee",
        "--rule",
        "cooling_off=86399",
        "--json",
    ]);
    assert_eq!(code, 4);
    assert_eq!(
        serde_json::from_str::<Value>(&out).expect("json")["reason"],
        "cooling_off_too_short"
    );

    // Human `show-state` output renders cleanly.
    let (code, human, err) = run_cli(&["show-state", "--context", ctx_s, "--state", st_s]);
    assert_eq!(code, 0, "{err}");
    assert!(human.contains("NETWORK: regtest"), "{human}");
    assert!(human.contains("RULES (settled):"), "{human}");
    assert!(human.contains("PENDING_LOOSENINGS: 2"), "{human}");

    // Sparse `"keys"`-mode context (covering only index 0 while window is 5)
    // is refused closed on `add-payee` so §4.2 own-script checks cannot be skipped.
    let loaded = parse_context_json(&ctx_doc.to_string()).expect("ctx");
    let k0 = &loaded.ctx.account.keys[0];
    let mut sparse_ctx = ctx_doc.clone();
    sparse_ctx["account"] = json!({
        "kind": "p2wpkh",
        "fingerprint": "00000000",
        "highest_used": { "external": null, "internal": null },
        "window": { "external": 5, "internal": 5 },
        "keys": [{
            "chain": "external",
            "index": 0,
            "script": hex_encode(&k0.script),
            "origin": {
                "key": hex_encode(&k0.origin.key),
                "fingerprint": hex_encode(&k0.origin.fingerprint),
                "path": "84'/1'/0'/0/0"
            }
        }]
    });
    sparse_ctx["payees"] = json!([]);
    let sparse_path = tmp.write(
        "sparse_keys.json",
        serde_json::to_vec_pretty(&sparse_ctx)
            .expect("json")
            .as_slice(),
    );
    let sparse_st = tmp.path.join("sparse_state.json");
    let (bob_addr, _) = synthetic_regtest_p2wpkh(0x77);
    let (code, _, err) = run_cli(&[
        "add-payee",
        "--context",
        sparse_path.to_str().expect("p"),
        "--state",
        sparse_st.to_str().expect("s"),
        "--name",
        "bob",
        "--address",
        &bob_addr,
        "--method",
        "scanned",
    ]);
    assert_eq!(code, 1, "sparse keys mode must fail closed: {err}");
    assert!(err.contains("missing external index 1"), "{err}");
    assert!(!sparse_st.exists());
}

#[test]
fn review_regressions_settled_payee_view_window_tightening_and_exact_n_edges() {
    let fixtures: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("fixtures");
    let tmp = TempDir::new("review_regressions");

    let t0 = 1_800_000_000u64;
    let mut ctx_doc = fixtures["context"].clone();
    ctx_doc["now"] = json!(t0);
    ctx_doc["chain"]["synced_at"] = json!(t0);
    ctx_doc["chain"]["mtp"] = json!(t0);
    ctx_doc["payees"] = json!([]);

    let ctx_path = tmp.write(
        "context.json",
        serde_json::to_vec_pretty(&ctx_doc).expect("ctx").as_slice(),
    );
    let state_path = tmp.path.join("state.json");
    let ctx_s = ctx_path.to_str().expect("ctx");
    let st_s = state_path.to_str().expect("state");

    // 1. Exact `n` sync-age edge (`now == synced_at + 86_400`) on `add-payee` and loosening
    //    `set-rule`, plus exact `MAX_WINDOW = 1000` on `set-rule` (Claude Minor 1 / L-261216-9he4).
    let exact_fresh_now = (t0 + DAY).to_string();
    // Keep `now <= mtp + MAX_CLOCK_AHEAD` at `t0 + DAY` by setting `mtp = t0 + DAY` while
    // keeping `synced_at = t0` so sync age is still exactly `86_400`s!
    ctx_doc["chain"]["mtp"] = json!(t0 + DAY);
    fs::write(
        &ctx_path,
        serde_json::to_vec_pretty(&ctx_doc).expect("ctx").as_slice(),
    )
    .expect("write ctx");

    let (erin_addr, _) = synthetic_regtest_p2wpkh(0x51);
    let (code, _, err) = run_cli(&[
        "add-payee",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--name",
        "erin",
        "--address",
        &erin_addr,
        "--method",
        "scanned",
        "--cooling-off",
        "172800",
        "--now",
        &exact_fresh_now,
    ]);
    assert_eq!(
        code, 0,
        "add-payee at exact synced_at + 86_400 must succeed: {err}"
    );

    // Tighten erin's `payee_cap=50000` immediately, then queue two per-payee loosenings
    // (`cooling_off=86400` and `payee_cap=120000`) and `external_window=1000` at exact
    // `now == synced_at + 86_400` (`t1 = t0 + DAY`).
    let (code, _, err) = run_cli(&[
        "set-rule",
        "--context",
        ctx_s,
        "--state",
        st_s,
        "--payee",
        "erin",
        "--rule",
        "payee_cap=50000",
        "--now",
        &exact_fresh_now,
    ]);
    assert_eq!(code, 0, "{err}");

    for (args, label) in [
        (
            vec![
                "set-rule",
                "--context",
                ctx_s,
                "--state",
                st_s,
                "--payee",
                "erin",
                "--rule",
                "cooling_off=86400",
                "--now",
                &exact_fresh_now,
                "--json",
            ],
            "cooling_off loosening at exact 86400s sync age",
        ),
        (
            vec![
                "set-rule",
                "--context",
                ctx_s,
                "--state",
                st_s,
                "--payee",
                "erin",
                "--rule",
                "payee_cap=120000",
                "--now",
                &exact_fresh_now,
                "--json",
            ],
            "payee_cap loosening at exact 86400s sync age",
        ),
        (
            vec![
                "set-rule",
                "--context",
                ctx_s,
                "--state",
                st_s,
                "--rule",
                "external_window=1000",
                "--now",
                &exact_fresh_now,
                "--json",
            ],
            "external_window at exact MAX_WINDOW=1000",
        ),
    ] {
        let (code, out, err) = run_cli(&args);
        assert_eq!(code, 0, "{label} failed: {err}");
        let doc: Value = serde_json::from_str(&out).expect("json");
        assert_eq!(doc["delayed"], json!(true), "{label}");
    }

    // 2. Codex P2 #1 (`show-state` settled payee policy):
    //    `erin` was added at `t1 = t0 + DAY` with `cooling_off = 172_800` and `cap = 50_000`,
    //    and loosenings to `cooling_off = 86_400` and `cap = 120_000` were queued with
    //    `effective_at = t1 + DAY = t0 + 2 * DAY`.
    //    Once both clocks reach `t1 + DAY`, `State::settled` ends erin's cooling-off
    //    (`t1 + 86_400 <= t1 + DAY`) and raises `cap` to `120_000` — `show-state` MUST
    //    report the settled payee policy (`in_cooling_off: false`, `cooling_off: 86_400`,
    //    `cooling_off_ends_at: t1 + DAY`, `cap: 120_000`), while `stored.payees` retains
    //    the pre-settlement values!
    let t2_str = (t0 + 2 * DAY).to_string();
    let (code, show_json, err) = run_cli(&[
        "show-state",
        "--state",
        st_s,
        "--network",
        "regtest",
        "--now",
        &t2_str,
        "--mtp",
        &t2_str,
        "--json",
    ]);
    assert_eq!(code, 0, "{err}");
    let view: Value = serde_json::from_str(&show_json).expect("json");
    assert_eq!(view["payees"][0]["cooling_off"], json!(DAY));
    assert_eq!(view["payees"][0]["cap"], json!(120_000));
    assert_eq!(
        view["payees"][0]["addresses"][0]["cooling_off_ends_at"],
        json!(t0 + 2 * DAY)
    );
    assert_eq!(
        view["payees"][0]["addresses"][0]["in_cooling_off"],
        json!(false)
    );
    assert_eq!(view["stored"]["payees"][0]["cooling_off"], json!(2 * DAY));
    assert_eq!(view["stored"]["payees"][0]["cap"], json!(50_000));
    assert_eq!(view["settled"]["payees"][0]["cooling_off"], json!(DAY));
    assert_eq!(view["settled"]["payees"][0]["cap"], json!(120_000));

    let (code, show_human, err) = run_cli(&[
        "show-state",
        "--state",
        st_s,
        "--network",
        "regtest",
        "--now",
        &t2_str,
        "--mtp",
        &t2_str,
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(
        show_human.contains("cooling_off=86400s, cap=Some(120000)"),
        "human show-state must reflect settled payee policy: {show_human}"
    );

    // 3. Codex P2 #2 (window tightening in a sparse `keys`-mode context):
    //    With `keys: []`, `payees: []`, and `window: {external: 5, internal: 0}`,
    //    tightening `external_window=0` needs no derived keys and cannot introduce
    //    any payee collision, so it must succeed immediately instead of failing with
    //    a missing-key config error!
    let mut empty_keys_ctx = ctx_doc.clone();
    empty_keys_ctx["account"] = json!({
        "kind": "p2wpkh",
        "fingerprint": "00000000",
        "highest_used": { "external": null, "internal": null },
        "window": { "external": 5, "internal": 0 },
        "keys": []
    });
    empty_keys_ctx["payees"] = json!([]);
    let ek_ctx_path = tmp.write(
        "empty_keys_ctx.json",
        serde_json::to_vec_pretty(&empty_keys_ctx)
            .expect("json")
            .as_slice(),
    );
    let ek_st_path = tmp.path.join("empty_keys_state.json");
    let (code, out_json, err) = run_cli(&[
        "set-rule",
        "--context",
        ek_ctx_path.to_str().expect("p"),
        "--state",
        ek_st_path.to_str().expect("s"),
        "--rule",
        "external_window=0",
        "--now",
        &exact_fresh_now,
        "--json",
    ]);
    assert_eq!(
        code, 0,
        "window tightening to 0 in sparse keys mode must succeed: {err}"
    );
    let doc: Value = serde_json::from_str(&out_json).expect("json");
    assert_eq!(doc["delayed"], json!(false));
}

#[test]
fn add_payee_and_add_payee_address_enforce_standard_types_before_stale_chain() {
    // Published BIP 84 mainnet account 0, plus BIP 173/350 and Bitcoin Wiki standard and BIP 350 non-standard vectors.
    const DESC: &str = "wpkh([73c5da0a/84'/0'/0']zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs/<0;1>/*)";
    const P2WPKH: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
    const P2WSH: &str = "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3";
    const P2TR: &str = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
    const P2PKH: &str = "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM";
    const P2SH: &str = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";
    const BC1Z: &str = "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs";
    const BC1Z_SCRIPT: &str = "5210751e76e8199196d454941c45d1b3a323";
    const V16: &str = "BC1SW50QGDZ25J";
    const V1_40B: &str = "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y";

    let tmp = TempDir::new("payee_standard_types");
    let t0 = 1_800_000_000u64;
    let ctx_doc = json!({
        "network": "mainnet", "now": t0,
        "account": {
            "descriptor": DESC,
            "highest_used": { "external": null, "internal": null },
            "window": { "external": 20, "internal": 20 }
        },
        "payees": [],
        "rules": {
            "fee_rate_cap": 25, "fee_cap": 20_000, "payment_cap": 150_000,
            "day_cap": 300_000, "month_cap": 1_000_000, "allow_rbf": true
        },
        "history": [],
        "chain": {
            "tip": 850_000, "synced_at": t0, "mtp": t0,
            "utxos": [], "used": [], "reserved": [], "confirmations": []
        },
        "intended": null, "hold": null
    });
    let ctx_path = tmp.write("ctx.json", serde_json::to_vec_pretty(&ctx_doc).unwrap().as_slice());
    let state_path = tmp.path.join("state.json");
    let (ctx_s, st_s) = (ctx_path.to_str().unwrap(), state_path.to_str().unwrap());
    let (fresh, stale) = (t0.to_string(), (t0 + DAY + 1).to_string());

    for bad in [BC1Z, V16, V1_40B] {
        for now_v in [fresh.as_str(), stale.as_str()] {
            let (code, out, _) = run_cli(&[
                "add-payee", "--context", ctx_s, "--state", st_s, "--name", "bad",
                "--address", bad, "--method", "scanned", "--now", now_v, "--json",
            ]);
            assert_eq!(code, 4);
            let doc: Value = serde_json::from_str(&out).unwrap();
            assert_eq!((doc["status"].as_str(), doc["reason"].as_str()), (Some("reject"), Some("non_standard_script")));
            assert!(!state_path.exists());
        }
    }
    let bip21_z = format!("bitcoin:{BC1Z}?amount=0.001");
    let (code, _, err) = run_cli(&[
        "add-payee", "--context", ctx_s, "--state", st_s, "--name", "z21",
        "--address", &bip21_z, "--method", "scanned", "--now", &stale,
    ]);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("REJECT:") && !state_path.exists());
    assert!(err.contains("Bitcoin has not activated this address type"), "{err}");

    for (name, addr, method) in [
        ("p2wpkh", P2WPKH, "scanned"), ("p2wsh", P2WSH, "typed"), ("p2tr", P2TR, "scanned"),
        ("p2pkh", P2PKH, "typed"), ("p2sh", P2SH, "scanned"),
    ] {
        let (code, _, err) = run_cli(&[
            "add-payee", "--context", ctx_s, "--state", st_s, "--name", name, "--address", addr, "--method", method,
        ]);
        assert_eq!(code, 0, "{err}");
    }
    let st2 = tmp.path.join("multi.json");
    let st2_s = st2.to_str().unwrap();
    assert_eq!(run_cli(&["add-payee", "--context", ctx_s, "--state", st2_s, "--name", "m", "--address", P2WPKH, "--method", "scanned"]).0, 0);
    for addr in [P2WSH, P2TR, P2PKH, P2SH] {
        assert_eq!(run_cli(&["add-payee-address", "--context", ctx_s, "--state", st2_s, "--name", "m", "--address", addr, "--method", "typed"]).0, 0);
    }

    let saved = fs::read(&state_path).unwrap();
    for bad in [BC1Z, V16, V1_40B] {
        for now_v in [fresh.as_str(), stale.as_str()] {
            let (code, out, _) = run_cli(&[
                "add-payee", "--context", ctx_s, "--state", st_s, "--name", "p2wpkh",
                "--address", bad, "--method", "typed", "--now", now_v, "--json",
            ]);
            assert_eq!(code, 4);
            assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["reason"], "non_standard_script");
            assert_eq!(fs::read(&state_path).unwrap(), saved);
            for target in ["p2wpkh", "unknown"] {
                let (code, out, _) = run_cli(&[
                    "add-payee-address", "--context", ctx_s, "--state", st_s, "--name", target,
                    "--address", bad, "--method", "scanned", "--now", now_v, "--json",
                ]);
                assert_eq!(code, 4);
                assert_eq!(serde_json::from_str::<Value>(&out).unwrap()["reason"], "non_standard_script");
                assert_eq!(fs::read(&state_path).unwrap(), saved);
            }
        }
    }

    let mut raw: Value = serde_json::from_slice(&saved).unwrap();
    raw["payees"].as_array_mut().unwrap().push(json!({
        "name": "legacy_bc1z",
        "addresses": [{"script": BC1Z_SCRIPT, "added_at": t0 - 10 * DAY, "method": "scanned"}],
        "cooling_off": DAY, "cap": null, "day_cap": null, "month_cap": null
    }));
    fs::write(&state_path, serde_json::to_vec_pretty(&raw).unwrap()).unwrap();
    let (code, show_out, show_err) = run_cli(&["show-state", "--state", st_s, "--network", "mainnet", "--json"]);
    assert_eq!(code, 0, "{show_err}");
    let shown: Value = serde_json::from_str(&show_out).unwrap();
    let legacy = shown["payees"].as_array().unwrap().iter().find(|p| p["name"] == "legacy_bc1z").unwrap();
    assert_eq!(legacy["addresses"][0]["address"], json!(BC1Z));
    assert_eq!(legacy["addresses"][0]["usable"], json!(false));
    let ok = shown["payees"].as_array().unwrap().iter().find(|p| p["name"] == "p2wpkh").unwrap();
    assert_eq!(ok["addresses"][0]["usable"], json!(true));
    let (code, text, _) = run_cli(&["show-state", "--state", st_s, "--network", "mainnet"]);
    assert_eq!(code, 0);
    assert_eq!(text.matches("unusable address type:").count(), 1, "{text}");
    assert!(text.contains(&format!("unusable address type: {BC1Z}")), "{text}");
}
