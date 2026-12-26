//! End-to-end integration tests for `aegis-cli` BC-UR account enrollment (§4.1),
//! BIP 21 payment-request verification (§5.2), and single-source Base58Check /
//! SegWit address decoding (`aegis_check::address`).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use aegis_check::address::{address, Network};
use aegis_check::bip32::Xpub;
use aegis_cli::codec::{decode_address, decode_base58check_address};
use aegis_cli::context::parse_context_json;
use aegis_qr::account::{AccountProgress, AccountScanner};
use aegis_qr::cbor::{
    write_array_head, write_bool, write_bytes, write_map_head, write_tag, write_text, write_uint,
};
use aegis_qr::ur::{self, UrEncoder};
use serde_json::{json, Value};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Official BCR-2020-015 `ur:crypto-account` mainnet vector (7 descriptors).
const BCR_2020_015_CRYPTO_ACCOUNT_UR: &str =
    "ur:crypto-account/oeadcyemrewytyaolttaadeetaadmutaaddloxaxhdclaxwmfmdeiamecsdsemgtvsjzcncygrkowtrontzschgezokstswkkscfmklrtauteyaahdcxiehfonurdppfyntapejpproypegrdawkgmaewejlsfdtsrfybdehcaflmtrlbdhpamtaaddyoeadlncsdwykaeykaeykaocyemrewytyaycynlytsnyltaadeetaadmhtaadmwtaaddloxaxhdclaostvelfemdyynwydwyaievosrgmambklovabdgypdglldvespsthysadamhpmjeinaahdcxntdllnaaeykoytdacygegwhgjsiyonpywmcmrpwphsvodsrerozsbyaxluzcoxdpamtaaddyoeadlncsehykaeykaeykaocyemrewytyaycypdbskeuytaadeetaadmwtaaddloxaxhdclaxzcfxeegdrpmogrgwkbzctlttweadkiengrwlhtprremouoluutqdpfbncedkynfhaahdcxjpwevdeogthttkmeswzcolcpsaahcfnshkhtehytclmnteatmoteadtlwynnftloamtaaddyoeadlncsghykaeykaeykaocyemrewytyaycybthlvytstaadeetaadmhtaadnytaaddloxaxhdclaxhhsnhdrpftdwuocntilydibehnecmovdfekpjkclcslasbhkpawsaddmcmmnahnyaahdcxlotedtndfymyltclhlmtpfsadscnhtztaolbnnkistaedegwfmmedreetnwmcycnamtaaddyoeadlfcsdpykaocyemrewytyaycyemrewytytaadeetaadmhtaadmetaadnytaaddloxaxhdclaxdwkswmztpytnswtsecnblfbayajkdldeclqzzolrsnhljedsgminetytbnahatbyaahdcxkkguwsvyimjkvwteytwztyswvendtpmncpasfrrylprnhtkblndrgrmkoyjtbkrpamtaaddyoeadlocsdyykaeykaeykadykaocyemrewytyaycyhkrpnddrtaadeetaadmetaadnytaaddloxaxhdclaohnhffmvsbndslrfgclpfjejyatbdpebacnzokotofxntaoemvskpaowmryfnotfgaahdcxdlnbvecentssfsssgylnhkrstoytecrdlyadrekirfaybglahltalsrfcaeerobwamtaaddyoeadlocsdyykaeykaeykaoykaocyemrewytyaycyhkrpnddrtaadeetaadnltaaddloxaxhdclaorkrhkeytwsoykorletwstbwycagtbsotmeptjkesgwrfcmveskvdmngujzttgtdpaahdcxgrfgmuvyylmwcxjtttechplslgoegagaptdniatidmhdmebdwfryfsnsdkcplyvaamtaaddyoeadlncshfykaeykaeykaocyemrewytyaycytostatbngmdavolk";

/// Official BCR-2023-019 `ur:account-descriptor` v2 mainnet vector.
const BCR_2023_019_ACCOUNT_DESCRIPTOR_UR: &str =
    "ur:account-descriptor/oeadcyemrewytyaolttantjyoeadiojojeisdefzdydtaolytantjloxaxhdclaxwmfmdeiamecsdsemgtvsjzcncygrkowtrontzschgezokstswkkscfmklrtauteyaahdcxiehfonurdppfyntapejpproypegrdawkgmaewejlsfdtsrfybdehcaflmtrlbdhpamtantjooeadlncsdwykaeykaeykaocyemrewytyaycynlytsnyltantjyoeadjzjkisdektjojeisdefzdydtdtaolytantjloxaxhdclaostvelfemdyynwydwyaievosrgmambklovabdgypdglldvespsthysadamhpmjeinaahdcxntdllnaaeykoytdacygegwhgjsiyonpywmcmrpwphsvodsrerozsbyaxluzcoxdpamtantjooeadlncsehykaeykaeykaocyemrewytyaycypdbskeuytantjyoeadisktjojeisdefzdydtaolytantjloxaxhdclaxzcfxeegdrpmogrgwkbzctlttweadkiengrwlhtprremouoluutqdpfbncedkynfhaahdcxjpwevdeogthttkmeswzcolcpsaahcfnshkhtehytclmnteatmoteadtlwynnftloamtantjooeadlncsghykaeykaeykaocyemrewytyaycybthlvytstantjyoeadjojkisdeiajljkiniojtihjpdefzdydtdtaolytantjloxaxhdclaxhhsnhdrpftdwuocntilydibehnecmovdfekpjkclcslasbhkpawsaddmcmmnahnyaahdcxlotedtndfymyltclhlmtpfsadscnhtztaolbnnkistaedegwfmmedreetnwmcycnamtantjooeadlfcsdpykaocyemrewytyaycyemrewytytantjyoeadkpjkisdektjkisdeiajljkiniojtihjpdefzdydtdtdtaolytantjloxaxhdclaxdwkswmztpytnswtsecnblfbayajkdldeclqzzolrsnhljedsgminetytbnahatbyaahdcxkkguwsvyimjkvwteytwztyswvendtpmncpasfrrylprnhtkblndrgrmkoyjtbkrpamtantjooeadlocsdyykaeykaeykadykaocyemrewytyaycyhkrpnddrtantjyoeadjsktjkisdeiajljkiniojtihjpdefzdydtdtaolytantjloxaxhdclaohnhffmvsbndslrfgclpfjejyatbdpebacnzokotofxntaoemvskpaowmryfnotfgaahdcxdlnbvecentssfsssgylnhkrstoytecrdlyadrekirfaybglahltalsrfcaeerobwamtantjooeadlocsdyykaeykaeykaoykaocyemrewytyaycyhkrpnddrtantjyoeadiyjyjpdefzdydtaolytantjloxaxhdclaorkrhkeytwsoykorletwstbwycagtbsotmeptjkesgwrfcmveskvdmngujzttgtdpaahdcxgrfgmuvyylmwcxjtttechplslgoegagaptdniatidmhdmebdwfryfsnsdkcplyvaamtantjooeadlncshfykaeykaeykaocyemrewytyaycytostatbnyadleoeh";

/// Official BCR-2020-007 Vector 1: master private key (`xprv...`), unconditionally refused.
const BCR_2020_007_MASTER_XPRV_UR: &str =
    "ur:hdkey/otadykaxhdclaevswfdmjpfswpwkahcywspsmndwmusoskprbbehetchsnpfcybbmwrhchspfxjeecaahdcxltfszmlyrtdlgmhfcnzcctvwcmkbpsftgonbgauefsehgrqzdmvodizmweemtlaybakiylat";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "aegis_cli_qr_bip21_{}_{}_{}",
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

    fn write_json(&self, name: &str, val: &Value) -> PathBuf {
        self.write(
            name,
            serde_json::to_string_pretty(val).expect("json").as_bytes(),
        )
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
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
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

/// Encode an `Xpub` + master fingerprint + hardened `[purpose', coin', account']`
/// into a canonical BCR-2020-007 `crypto-hdkey` CBOR map (untagged body; caller
/// wraps with tag 303 or 40303 when embedding inside an output descriptor).
fn encode_hdkey_cbor_map(
    xpub: &Xpub,
    master_fp: u32,
    purpose: u32,
    coin_type: u32,
    account: u32,
    v2_tags: bool,
) -> Vec<u8> {
    let (coininfo_tag, keypath_tag) = if v2_tags { (40305, 40304) } else { (305, 304) };
    let net_code = if coin_type == 0 { 0u64 } else { 1u64 };
    let parent_fp = u32::from_be_bytes(xpub.parent_fingerprint);

    let mut buf = Vec::new();
    write_map_head(&mut buf, 5);
    // 3: key-data (33B compressed pubkey)
    write_uint(&mut buf, 3);
    write_bytes(&mut buf, &xpub.key);
    // 4: chain-code (32B)
    write_uint(&mut buf, 4);
    write_bytes(&mut buf, &xpub.chain_code);
    // 5: use-info ({ 1: coin_type (0=BTC), 2: network })
    write_uint(&mut buf, 5);
    write_tag(&mut buf, coininfo_tag);
    write_map_head(&mut buf, 2);
    write_uint(&mut buf, 1);
    write_uint(&mut buf, 0);
    write_uint(&mut buf, 2);
    write_uint(&mut buf, net_code);
    // 6: origin ({ 1: [purpose, true, coin_type, true, account, true], 2: master_fp, 3: 3 })
    write_uint(&mut buf, 6);
    write_tag(&mut buf, keypath_tag);
    write_map_head(&mut buf, 3);
    write_uint(&mut buf, 1);
    write_array_head(&mut buf, 6);
    write_uint(&mut buf, u64::from(purpose));
    write_bool(&mut buf, true);
    write_uint(&mut buf, u64::from(coin_type));
    write_bool(&mut buf, true);
    write_uint(&mut buf, u64::from(account));
    write_bool(&mut buf, true);
    write_uint(&mut buf, 2);
    write_uint(&mut buf, u64::from(master_fp));
    write_uint(&mut buf, 3);
    write_uint(&mut buf, 3);
    // 8: parent-fingerprint
    write_uint(&mut buf, 8);
    write_uint(&mut buf, u64::from(parent_fp));
    buf
}

/// Extract `(master_fp_u32, Xpub)` from a descriptor like
/// `wpkh([fp/84'/1'/0']tpub.../0/*)` or `tr([fp/86'/1'/0']tpub...)`.
fn parse_test_desc_parts(desc: &str) -> (u32, Xpub) {
    let body = desc.split('#').next().expect("body");
    let (_, after_open) = body.split_once('[').expect("[");
    let (origin, rest) = after_open.split_once(']').expect("]");
    let fp_hex = origin.split('/').next().expect("fp");
    let fp = u32::from_str_radix(fp_hex, 16).expect("fp hex");
    let xpub_s = rest
        .trim_end_matches(')')
        .trim_end_matches("/0/*")
        .trim_end_matches("/1/*")
        .trim_end_matches("/<0;1>/*");
    (fp, Xpub::parse(xpub_s).expect("xpub"))
}

/// Encode just the minimal frames required for `AccountScanner` to converge so
/// no trailing frames remain after `AccountProgress::Complete`.
fn minimal_converging_frames(ur_type: &str, cbor: &[u8], max_frag_len: usize) -> Vec<String> {
    let mut enc = UrEncoder::new(ur_type, cbor, max_frag_len).expect("ur encoder");
    assert!(
        !enc.is_single_part(),
        "expected multipart fountain sequence"
    );
    let mut scanner = AccountScanner::new();
    let mut frames = Vec::new();
    for _ in 0..(enc.seq_len() * 3) {
        let f = enc.next_part_qr();
        let done = matches!(
            scanner.receive(&f).expect("valid fountain frame"),
            AccountProgress::Complete(_)
        );
        frames.push(f);
        if done {
            return frames;
        }
    }
    panic!("fountain encoder did not converge");
}

#[test]
fn official_bcr_account_vectors_enroll_on_mainnet_and_enforce_v1_profile_and_network() {
    let p01: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("p01");
    let mut base = p01["context"].clone();
    base["network"] = json!("mainnet");
    base["payees"] = json!([]);
    base["chain"] = json!({
        "tip": 850000,
        "synced_at": 1700000000,
        "mtp": 1700000000,
        "utxos": [],
        "used": [],
        "reserved": [],
        "confirmations": []
    });

    for ur_str in [
        BCR_2020_015_CRYPTO_ACCOUNT_UR,
        BCR_2023_019_ACCOUNT_DESCRIPTOR_UR,
    ] {
        // Multi-descriptor bundle without `ur_script` must be refused cleanly.
        let mut no_script = base.clone();
        no_script["account"] = json!({ "ur": ur_str });
        let err = parse_context_json(&no_script.to_string()).expect_err("ambiguous bundle");
        assert!(
            err.to_string().contains("multiple descriptors"),
            "unexpected error: {err}"
        );

        // Selecting BIP 84 (`p2wpkh`) and BIP 86 (`p2tr`) derives the exact published xpubs.
        for (script_name, expected_desc) in [
            (
                "p2wpkh",
                "wpkh([37b5eed4/84'/0'/0']xpub6BkU445MSEBXbPjD3g2c2ch6mn8yy1SXXQUM7EwjgYiq6Wt1NDwDZ45npqWcV8uQC5oi2gHuVukoCoZZyT4HKq8EpotPMqGqxdZRuapCQ23)",
            ),
            (
                "p2tr",
                "tr([37b5eed4/86'/0'/0']xpub6DAvL2L5bgGSpDygSQUDpjwE47saoMk2rSRtYhN7Dma7HvnFLTXNrcSC1AmEN8G2SCD958bUwgc6Bew4sAFa2kqYynF8Rmu6P5jMt2FDPtm)",
            ),
        ] {
            let mut ur_ctx = base.clone();
            ur_ctx["account"] = json!({ "ur": ur_str, "ur_script": script_name });
            let from_ur = parse_context_json(&ur_ctx.to_string()).expect("valid UR enrollment");

            let mut desc_ctx = base.clone();
            desc_ctx["account"] = json!({ "descriptor": expected_desc });
            let from_desc = parse_context_json(&desc_ctx.to_string()).expect("descriptor baseline");

            assert_eq!(from_ur.ctx.account, from_desc.ctx.account);
            assert_eq!(from_ur.enrollment, from_desc.enrollment);
        }

        // Legacy BIP 44 / BIP 49 profiles inside the bundle are outside v1 (`wpkh` / `tr` only).
        for legacy in ["p2pkh", "p2sh-p2wpkh"] {
            let mut leg_ctx = base.clone();
            leg_ctx["account"] = json!({ "ur": ur_str, "ur_script": legacy });
            assert!(
                parse_context_json(&leg_ctx.to_string()).is_err(),
                "{legacy} must be refused in v1"
            );
        }

        // Mainnet UR on regtest/testnet context is refused.
        let mut wrong_net = base.clone();
        wrong_net["network"] = json!("regtest");
        wrong_net["account"] = json!({ "ur": ur_str, "ur_script": "p2wpkh" });
        assert!(parse_context_json(&wrong_net.to_string()).is_err());
    }

    // Master private key UR (`ur:hdkey` xprv) is unconditionally refused (§2).
    let mut xprv_ctx = base.clone();
    xprv_ctx["account"] = json!({ "ur": BCR_2020_007_MASTER_XPRV_UR });
    assert!(parse_context_json(&xprv_ctx.to_string()).is_err());
}

#[test]
fn end_to_end_cli_ur_account_enrollment_single_and_multipart_with_non_latching_guard() {
    let p01: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("p01");
    let tr_rec: Value =
        serde_json::from_str(&data_file("taproot_regtest_recording.json")).expect("taproot");

    let p01_ctx = &p01["context"];
    let p01_00_b64 = p01["cases"][0]["psbt_base64"].as_str().expect("p01_00");
    let wpkh_desc = p01_ctx["account"]["descriptor"]
        .as_str()
        .expect("wpkh desc");
    let (wpkh_fp, wpkh_xpub) = parse_test_desc_parts(wpkh_desc);

    let tr_ctx = &tr_rec["context"];
    let tr_psbt_b64 = tr_rec["wallet_unsigned_psbt_base64"]
        .as_str()
        .expect("tr psbt");
    let tr_signed_hex = tr_rec["signed_returns"]["sighash_default_raw_tx_hex"]
        .as_str()
        .expect("tr signed tx");
    let tr_desc = tr_ctx["account"]["descriptor"].as_str().expect("tr desc");
    let (tr_fp, tr_xpub) = parse_test_desc_parts(tr_desc);

    // 1. Single-frame `ur:crypto-hdkey` for the P01 BIP 84 regtest account.
    let wpkh_hd_cbor = encode_hdkey_cbor_map(&wpkh_xpub, wpkh_fp, 84, 1, 0, false);
    let wpkh_hd_ur = ur::encode_single("crypto-hdkey", &wpkh_hd_cbor);

    let tmp = TempDir::new("ur_e2e");
    let p01_psbt_path = tmp.write("p01_00.b64", p01_00_b64.as_bytes());

    let mut ctx_hd = p01_ctx.clone();
    ctx_hd["account"] = json!({
        "ur": wpkh_hd_ur,
        "highest_used": p01_ctx["account"]["highest_used"],
        "window": p01_ctx["account"]["window"],
    });
    let ctx_hd_path = tmp.write_json("ctx_hd.json", &ctx_hd);
    let (code, stdout, stderr) = run_bin(
        &[
            "check",
            "--context",
            ctx_hd_path.to_str().expect("ctx"),
            "--psbt",
            p01_psbt_path.to_str().expect("psbt"),
            "--json",
        ],
        None,
    );
    assert_eq!(code, 0, "ur:crypto-hdkey check failed: {stderr}");
    let summary: Value = serde_json::from_slice(&stdout).expect("summary json");
    assert_eq!(summary["decision"], "MATCH");

    // 2. Multipart fountain `ur:account-descriptor` (BCR-2023-019 v2) for the Taproot
    //    regtest account through `confirm --state` -> `check-signed --state`.
    let tr_hd_v2 = encode_hdkey_cbor_map(&tr_xpub, tr_fp, 86, 1, 0, true);
    let mut acct_v2 = Vec::new();
    write_tag(&mut acct_v2, 40311);
    write_map_head(&mut acct_v2, 2);
    write_uint(&mut acct_v2, 1);
    write_uint(&mut acct_v2, u64::from(tr_fp));
    write_uint(&mut acct_v2, 2);
    write_array_head(&mut acct_v2, 1);
    write_tag(&mut acct_v2, 40308);
    write_map_head(&mut acct_v2, 2);
    write_uint(&mut acct_v2, 1);
    write_text(&mut acct_v2, "tr(@0/<0;1>/*)");
    write_uint(&mut acct_v2, 2);
    write_array_head(&mut acct_v2, 1);
    write_tag(&mut acct_v2, 40303);
    acct_v2.extend_from_slice(&tr_hd_v2);

    let frames = minimal_converging_frames("account-descriptor", &acct_v2, 45);
    assert!(frames.len() >= 2);

    let mut ctx_tr_ur = tr_ctx.clone();
    ctx_tr_ur["account"] = json!({
        "ur": frames,
        "ur_script": "p2tr",
        "highest_used": tr_ctx["account"]["highest_used"],
        "window": tr_ctx["account"]["window"],
    });
    let ctx_tr_path = tmp.write_json("ctx_tr_ur.json", &ctx_tr_ur);
    let tr_psbt_path = tmp.write("tr.b64", tr_psbt_b64.as_bytes());
    let tr_signed_path = tmp.write("tr_signed.hex", tr_signed_hex.as_bytes());
    let st_path = tmp.path.join("tr_state.json");

    let (c_code, c_out, c_err) = run_bin(
        &[
            "confirm",
            "--context",
            ctx_tr_path.to_str().expect("ctx"),
            "--state",
            st_path.to_str().expect("st"),
            "--psbt",
            tr_psbt_path.to_str().expect("psbt"),
        ],
        None,
    );
    assert_eq!(c_code, 0, "Taproot UR confirm failed: {c_err}");
    let relay_path = tmp.write("relay.b64", &c_out);

    let (s_code, s_out, s_err) = run_bin(
        &[
            "check-signed",
            "--context",
            ctx_tr_path.to_str().expect("ctx"),
            "--state",
            st_path.to_str().expect("st"),
            "--approved-psbt",
            relay_path.to_str().expect("relay"),
            "--signed",
            tr_signed_path.to_str().expect("signed"),
        ],
        None,
    );
    assert_eq!(s_code, 0, "Taproot UR check-signed failed: {s_err}");
    assert_eq!(String::from_utf8_lossy(&s_out).trim(), tr_signed_hex);

    // 3. Non-latching & conflicting-field guards (`L-261216-7tvl`, `L-261216-b35j`).
    let mut with_trailing = frames.clone();
    with_trailing.push(frames[0].clone());
    let mut bad_trailing = ctx_tr_ur.clone();
    bad_trailing["account"]["ur"] = json!(with_trailing);
    let p = tmp.write_json("bad_trailing.json", &bad_trailing);
    assert_eq!(
        run_bin(
            &[
                "check",
                "--context",
                p.to_str().unwrap(),
                "--psbt",
                tr_psbt_path.to_str().unwrap()
            ],
            None
        )
        .0,
        1,
        "trailing frame after completed account UR must fail closed"
    );

    let mut incomplete = ctx_tr_ur.clone();
    incomplete["account"]["ur"] = json!(&frames[..frames.len() - 1]);
    let p = tmp.write_json("incomplete.json", &incomplete);
    assert_eq!(
        run_bin(
            &[
                "check",
                "--context",
                p.to_str().unwrap(),
                "--psbt",
                tr_psbt_path.to_str().unwrap()
            ],
            None
        )
        .0,
        1,
        "incomplete multipart account UR must fail closed"
    );

    // Bare `ur:crypto-hdkey` with no origin metadata (`§4.1: "A bare xpub is not enough"`),
    // `ur:account-descriptor` whose top-level master fingerprint disagrees with `origin`,
    // and a testnet-coin `ur:crypto-hdkey` on a `"mainnet"` context must all exit `1`.
    let mut bare_hd = Vec::new();
    write_map_head(&mut bare_hd, 2);
    write_uint(&mut bare_hd, 3);
    write_bytes(&mut bare_hd, &wpkh_xpub.key);
    write_uint(&mut bare_hd, 4);
    write_bytes(&mut bare_hd, &wpkh_xpub.chain_code);
    let bare_hd_ur = ur::encode_single("crypto-hdkey", &bare_hd);

    let mut mismatched_fp_acct = Vec::new();
    write_tag(&mut mismatched_fp_acct, 40311);
    write_map_head(&mut mismatched_fp_acct, 2);
    write_uint(&mut mismatched_fp_acct, 1);
    write_uint(&mut mismatched_fp_acct, u64::from(tr_fp ^ 0x0000_0001));
    write_uint(&mut mismatched_fp_acct, 2);
    write_array_head(&mut mismatched_fp_acct, 1);
    write_tag(&mut mismatched_fp_acct, 40308);
    write_map_head(&mut mismatched_fp_acct, 2);
    write_uint(&mut mismatched_fp_acct, 1);
    write_text(&mut mismatched_fp_acct, "tr(@0/<0;1>/*)");
    write_uint(&mut mismatched_fp_acct, 2);
    write_array_head(&mut mismatched_fp_acct, 1);
    write_tag(&mut mismatched_fp_acct, 40303);
    mismatched_fp_acct.extend_from_slice(&tr_hd_v2);
    let mismatched_fp_ur = ur::encode_single("account-descriptor", &mismatched_fp_acct);

    let mut testnet_on_mainnet = p01_ctx.clone();
    testnet_on_mainnet["network"] = json!("mainnet");
    testnet_on_mainnet["payees"] = json!([]);
    testnet_on_mainnet["chain"] = json!({
        "tip": 850000,
        "synced_at": 1700000000,
        "mtp": 1700000000,
        "utxos": [],
        "used": [],
        "reserved": [],
        "confirmations": []
    });
    testnet_on_mainnet["account"] = json!({ "ur": wpkh_hd_ur.clone() });
    assert!(
        parse_context_json(&testnet_on_mainnet.to_string()).is_err(),
        "testnet UR on mainnet context must fail closed"
    );

    for (label, bad_acct) in [
        (
            "ur_script without ur",
            json!({ "descriptor": wpkh_desc, "ur_script": "p2wpkh" }),
        ),
        (
            "ur and descriptor together",
            json!({ "descriptor": wpkh_desc, "ur": wpkh_hd_ur.clone() }),
        ),
        (
            "ur and fingerprint together",
            json!({ "ur": wpkh_hd_ur, "fingerprint": "deadbeef" }),
        ),
        (
            "bare hdkey UR without origin (§4.1)",
            json!({ "ur": bare_hd_ur }),
        ),
        (
            "account-descriptor with conflicting master fingerprint",
            json!({ "ur": mismatched_fp_ur }),
        ),
        (
            "PSBT UR fed into account enrollment",
            json!({ "ur": ur::encode_single("crypto-psbt", &[0x45, b'p', b's', b'b', b't', 0xff]) }),
        ),
    ] {
        let mut bad = p01_ctx.clone();
        bad["account"] = bad_acct;
        let bp = tmp.write_json("bad_acct.json", &bad);
        let (b_code, _, b_err) = run_bin(
            &[
                "check",
                "--context",
                bp.to_str().unwrap(),
                "--psbt",
                p01_psbt_path.to_str().unwrap(),
            ],
            None,
        );
        assert_eq!(
            b_code, 1,
            "{label}: expected exit 1, got {b_code} ({b_err})"
        );
    }
}

#[test]
fn bip21_intended_payment_enforces_enrolled_address_exact_amount_and_stateful_payee_book() {
    let p01: Value = serde_json::from_str(&data_file("p01_fixtures.json")).expect("p01");
    let base_ctx = &p01["context"];
    let cases = p01["cases"].as_array().expect("cases");
    let p01_00_b64 = cases[0]["psbt_base64"].as_str().expect("p01_00");
    let p01_04_b64 = cases
        .iter()
        .find(|c| c["id"] == "p01_04")
        .and_then(|c| c["psbt_base64"].as_str())
        .expect("p01_04");

    let payee_addr = base_ctx["payees"][0]["addresses"][0]
        .as_str()
        .expect("payee address");
    // Independent valid regtest P2WPKH address NOT in the payee book.
    let unenrolled_script = {
        let mut s = vec![0x00, 0x14];
        s.extend_from_slice(&[0x77; 20]);
        s
    };
    let unenrolled_addr = address(Network::Regtest, &unenrolled_script).expect("regtest addr");
    // Second address enrolled on the same payee ("payee") to test multi-address script mismatch.
    let second_payee_script = {
        let mut s = vec![0x00, 0x14];
        s.extend_from_slice(&[0x88; 20]);
        s
    };
    let second_payee_addr = address(Network::Regtest, &second_payee_script).expect("second addr");

    let tmp = TempDir::new("bip21");
    let psbt_50k = tmp.write("p01_00.b64", p01_00_b64.as_bytes());
    let psbt_58k = tmp.write("p01_04.b64", p01_04_b64.as_bytes());
    let ctx_path = tmp.write_json("ctx.json", base_ctx);

    // 1. Exact enrolled BIP 21 URI (`0.0005` BTC = 50,000 sats) -> MATCH (`0`),
    //    including uppercase alphanumeric QR form with label & message.
    let exact_uri = format!("bitcoin:{payee_addr}?amount=0.0005&label=Invoice%2042");
    let (code, _, err) = run_bin(
        &[
            "check",
            "--context",
            ctx_path.to_str().unwrap(),
            "--psbt",
            psbt_50k.to_str().unwrap(),
            "--intended",
            &exact_uri,
        ],
        None,
    );
    assert_eq!(code, 0, "exact BIP 21 URI must MATCH: {err}");

    let upper_uri = format!(
        "BITCOIN:{}?AMOUNT=0.00050000&MESSAGE=Coffee",
        payee_addr.to_ascii_uppercase()
    );
    let (code, _, err) = run_bin(
        &[
            "check",
            "--context",
            ctx_path.to_str().unwrap(),
            "--psbt",
            psbt_50k.to_str().unwrap(),
            "--intended",
            &upper_uri,
        ],
        None,
    );
    assert_eq!(code, 0, "uppercase QR BIP 21 URI must MATCH: {err}");

    // 2. Amount tampering (`p01_04` pays 58,000 sats while BIP 21 says 0.0005 BTC = 50,000 sats)
    //    -> REJECT (`4`) with `intended_amount_mismatch`.
    let (code, out, _) = run_bin(
        &[
            "check",
            "--context",
            ctx_path.to_str().unwrap(),
            "--psbt",
            psbt_58k.to_str().unwrap(),
            "--intended",
            &exact_uri,
            "--json",
        ],
        None,
    );
    assert_eq!(code, 4, "raised amount against BIP 21 must REJECT");
    let rep: Value = serde_json::from_slice(&out).expect("json");
    let tags: Vec<&str> = rep["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["tag"].as_str())
        .collect();
    assert!(tags.contains(&"intended_amount_mismatch"), "got {tags:?}");

    // 3. Multi-address enrolled payee: PSBT pays `payee_addr`, but BIP 21 requested
    //    `second_payee_addr` (enrolled under the same payee!) -> REJECT (`4`, `intended_script_mismatch`).
    let mut multi_ctx = base_ctx.clone();
    multi_ctx["payees"][0]["addresses"] = json!([payee_addr, second_payee_addr]);
    let multi_ctx_path = tmp.write_json("multi_ctx.json", &multi_ctx);
    let second_uri = format!("bitcoin:{second_payee_addr}?amount=0.0005");
    let (code, out, _) = run_bin(
        &[
            "check",
            "--context",
            multi_ctx_path.to_str().unwrap(),
            "--psbt",
            psbt_50k.to_str().unwrap(),
            "--intended",
            &second_uri,
            "--json",
        ],
        None,
    );
    assert_eq!(code, 4, "wrong address on multi-address payee must REJECT");
    let rep: Value = serde_json::from_slice(&out).expect("json");
    let tags: Vec<&str> = rep["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["tag"].as_str())
        .collect();
    assert!(tags.contains(&"intended_script_mismatch"), "got {tags:?}");

    // 4. Unenrolled BIP 21 address (§5.2: "which must be enrolled. REJECT otherwise"),
    //    including adversarial payee literally named `unenrolled:<addr>`.
    let mut collide_ctx = base_ctx.clone();
    collide_ctx["payees"][0]["name"] = json!(format!("unenrolled:{unenrolled_addr}"));
    let collide_ctx_path = tmp.write_json("collide_ctx.json", &collide_ctx);
    let unenrolled_uri = format!("bitcoin:{unenrolled_addr}?amount=0.0005");
    let (code, out, err) = run_bin(
        &[
            "check",
            "--context",
            collide_ctx_path.to_str().unwrap(),
            "--psbt",
            psbt_50k.to_str().unwrap(),
            "--intended",
            &unenrolled_uri,
            "--json",
        ],
        None,
    );
    assert_eq!(
        code, 4,
        "unenrolled BIP 21 address must REJECT (exit 4), not error or collide: {err}"
    );
    let rep: Value = serde_json::from_slice(&out).expect("json");
    assert_eq!(rep["decision"], "REJECT");

    // 5. Context JSON BIP 21 forms: `"intended": "bitcoin:..."` string and
    //    `{"bip21": "bitcoin:<addr>", "amount": 50000}` address-only QR + owner amount.
    for intended_val in [
        json!(exact_uri),
        json!({ "bip21": format!("bitcoin:{payee_addr}"), "amount": 50000 }),
        json!({ "bip21": exact_uri, "amount": 50000 }),
    ] {
        let mut c = base_ctx.clone();
        c["intended"] = intended_val;
        let cp = tmp.write_json("ctx_bip21_json.json", &c);
        let (code, _, err) = run_bin(
            &[
                "check",
                "--context",
                cp.to_str().unwrap(),
                "--psbt",
                psbt_50k.to_str().unwrap(),
            ],
            None,
        );
        assert_eq!(code, 0, "JSON BIP 21 intended must MATCH: {err}");
    }

    // 6. Stateful `--state` payee-book authority + timed-hold `confirm` -> `release` with BIP 21:
    //    Seed `state.json` where the payee is in cooling-off (WAIT on confirm), while a separate
    //    `empty_payees_ctx.json` has `"payees": []` and `"intended": "bitcoin:<payee_addr>?amount=0.0005"`.
    let mut cooling_seed = base_ctx.clone();
    let now_ts = cooling_seed["now"].as_u64().expect("now");
    cooling_seed["payees"][0]["enrolled_at"] = json!(now_ts - 100);
    cooling_seed["payees"][0]["cooling_off"] = json!(86_400);
    let cooling_seed_path = tmp.write_json("cooling_seed.json", &cooling_seed);
    let state_path = tmp.path.join("bip21_state.json");

    // Seed state via `confirm` with `--intended <exact_uri>` -> WAIT (`2`).
    let (w_code, w_out, w_err) = run_bin(
        &[
            "confirm",
            "--context",
            cooling_seed_path.to_str().unwrap(),
            "--state",
            state_path.to_str().unwrap(),
            "--psbt",
            psbt_50k.to_str().unwrap(),
            "--intended",
            &exact_uri,
        ],
        None,
    );
    assert_eq!(w_code, 2, "cooling-off BIP 21 confirm must WAIT: {w_err}");
    assert!(w_out.is_empty());

    // Now use a context with `"payees": []` (empty!) and advance both clocks (`now` and `chain.mtp`)
    // past the 24h cooling-off window: stateless `check` REJECTs (`4`), while `--state` resolves
    // BIP 21 against `state.json` and `release` succeeds (`0`)!
    let mut later_empty_ctx = base_ctx.clone();
    later_empty_ctx["payees"] = json!([]);
    later_empty_ctx["intended"] = json!(exact_uri);
    later_empty_ctx["now"] = json!(now_ts + 90_000);
    later_empty_ctx["chain"]["mtp"] = json!(now_ts + 90_000);
    later_empty_ctx["chain"]["synced_at"] = json!(now_ts + 90_000);
    let later_ctx_path = tmp.write_json("later_empty_ctx.json", &later_empty_ctx);

    let (stateless_code, _, _) = run_bin(
        &[
            "check",
            "--context",
            later_ctx_path.to_str().unwrap(),
            "--psbt",
            psbt_50k.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(
        stateless_code, 4,
        "stateless check with empty payees must REJECT"
    );

    // Releasing with a DIFFERENT BIP 21 URI is refused (`Changed` -> REJECT `4`).
    let tampered_uri = format!("bitcoin:{payee_addr}?amount=0.0006");
    let (chg_code, _, _) = run_bin(
        &[
            "release",
            "--context",
            later_ctx_path.to_str().unwrap(),
            "--state",
            state_path.to_str().unwrap(),
            "--psbt",
            psbt_50k.to_str().unwrap(),
            "--intended",
            &tampered_uri,
        ],
        None,
    );
    assert_eq!(chg_code, 4, "changing BIP 21 amount at release must REJECT");

    // A state file from before scripts were kept has `[name, sats]`, and its hold
    // still releases.
    let mut old: Value =
        serde_json::from_str(&fs::read_to_string(&state_path).expect("state")).expect("json");
    assert_eq!(old["approvals"][0]["paid"][0][2], json!(50_000));
    old["approvals"][0]["paid"] = json!([["payee", 50_000]]);
    fs::write(&state_path, old.to_string()).expect("write");

    // Releasing with the matching BIP 21 URI from `later_empty_ctx.json` resolves `"payee"`
    // from `state.json` and emits the canonical Relay PSBT (`0`)!
    let (rel_code, rel_out, rel_err) = run_bin(
        &[
            "release",
            "--context",
            later_ctx_path.to_str().unwrap(),
            "--state",
            state_path.to_str().unwrap(),
            "--psbt",
            psbt_50k.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(rel_code, 0, "stateful BIP 21 release failed: {rel_err}");
    assert!(!rel_out.is_empty());

    // 7. Backward compatibility: `--intended bitcoin:50000` when a payee is named `"bitcoin"`.
    let mut btc_named = base_ctx.clone();
    btc_named["payees"][0]["name"] = json!("bitcoin");
    let btc_named_path = tmp.write_json("btc_named.json", &btc_named);
    let (code, _, err) = run_bin(
        &[
            "check",
            "--context",
            btc_named_path.to_str().unwrap(),
            "--psbt",
            psbt_50k.to_str().unwrap(),
            "--intended",
            "bitcoin:50000",
        ],
        None,
    );
    assert_eq!(
        code, 0,
        "legacy --intended bitcoin:50000 must still MATCH: {err}"
    );

    // 8. Invalid BIP 21 flags and conflicting JSON fields fail closed with exit `1`.
    for bad_flag in [
        format!("bitcoin:{payee_addr}"),
        format!("bitcoin:{payee_addr}?amount=0"),
        format!("bitcoin:{payee_addr}?amount=0.0005&amount=0.0005"),
        format!("bitcoin:{payee_addr}?amount=0.0005&req-pj=https://example.com"),
        "bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?amount=0.0005".to_string(),
    ] {
        let (b_code, _, b_err) = run_bin(
            &[
                "check",
                "--context",
                ctx_path.to_str().unwrap(),
                "--psbt",
                psbt_50k.to_str().unwrap(),
                "--intended",
                &bad_flag,
            ],
            None,
        );
        assert_eq!(
            b_code, 1,
            "bad BIP 21 flag '{bad_flag}' must exit 1: {b_err}"
        );
    }

    for bad_json_intended in [
        json!({ "bip21": exact_uri, "amount": 50001 }),
        json!({ "bip21": exact_uri, "payee": "payee" }),
        json!({ "bip21": format!("bitcoin:{payee_addr}") }),
        json!("payee:50000"),
    ] {
        let mut bad_c = base_ctx.clone();
        bad_c["intended"] = bad_json_intended.clone();
        let bp = tmp.write_json("bad_intended.json", &bad_c);
        let (b_code, _, b_err) = run_bin(
            &[
                "check",
                "--context",
                bp.to_str().unwrap(),
                "--psbt",
                psbt_50k.to_str().unwrap(),
            ],
            None,
        );
        assert_eq!(
            b_code, 1,
            "bad JSON intended {bad_json_intended} must exit 1: {b_err}"
        );
    }
}

#[test]
fn cli_base58check_and_segwit_decoding_matches_aegis_check_kats() {
    use aegis_cli::codec::hex_decode;

    // 1. Satoshi genesis P2PKH (`1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa`).
    let genesis_p2pkh = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
    let expected_p2pkh =
        hex_decode("76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac").expect("hex");
    assert_eq!(
        decode_base58check_address(Network::Mainnet, genesis_p2pkh).expect("mainnet p2pkh"),
        expected_p2pkh
    );
    assert_eq!(
        decode_address(Network::Mainnet, genesis_p2pkh).expect("mainnet decode_address"),
        expected_p2pkh
    );
    assert!(decode_address(Network::Testnet, genesis_p2pkh).is_err());
    assert!(decode_address(Network::Regtest, genesis_p2pkh).is_err());

    // 2. Mainnet P2SH from the Bitcoin Wiki (`3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy`, hash160 = b472a266...).
    let mainnet_p2sh = "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy";
    let expected_p2sh =
        hex_decode("a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87").expect("hex");
    assert_eq!(
        decode_base58check_address(Network::Mainnet, mainnet_p2sh).expect("mainnet p2sh"),
        expected_p2sh
    );
    assert_eq!(
        decode_address(Network::Mainnet, mainnet_p2sh).expect("mainnet p2sh decode_address"),
        expected_p2sh
    );
    assert!(decode_address(Network::Testnet, mainnet_p2sh).is_err());

    // 3. Official BIP 173 P2WPKH and BIP 350 P2TR test vectors.
    let bip173_v0 = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4";
    let expected_v0 = hex_decode("0014751e76e8199196d454941c45d1b3a323f1433bd6").expect("hex");
    assert_eq!(
        decode_address(Network::Mainnet, bip173_v0).expect("bip173 v0"),
        expected_v0
    );
    assert!(decode_address(Network::Regtest, bip173_v0).is_err());

    let bip350_v1 = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
    let expected_v1 = hex_decode(
        "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )
    .expect("hex");
    assert_eq!(
        decode_address(Network::Mainnet, bip350_v1).expect("bip350 v1"),
        expected_v1
    );
}

/// Exports read from the screens of real signers and Sparrow (recorded, see
/// the file's `source`), as a context's account. The CLI takes a UR or one
/// descriptor line; two-line and BBQr exports are read by the app only.
#[test]
fn real_signer_exports_enroll_the_same_account() {
    let doc: Value = serde_json::from_str(&data_file("signer_accounts.json")).expect("json");
    let sparrow: Value = serde_json::from_str(&data_file("sparrow_payments.json")).expect("json");
    let mut read = 0;
    for e in doc["exports"].as_array().expect("exports") {
        let frames = e["frames"].as_array().expect("frames");
        let first = frames[0].as_str().expect("frame");
        let account = if first.starts_with("UR:") {
            json!({ "ur": frames })
        } else if first.contains('\n') || first.starts_with("B$") {
            continue;
        } else {
            json!({ "descriptor": first })
        };
        let script = e["script"].as_str().expect("script");
        let mut ctx = sparrow["recordings"]
            .as_array()
            .expect("recordings")
            .iter()
            .find(|r| r["name"].as_str().is_some_and(|n| n.starts_with(script)))
            .expect("context")["context"]
            .clone();
        // The descriptor that Sparrow's payments were checked with.
        let want = parse_context_json(&ctx.to_string()).expect("context").ctx.account;
        for (k, v) in account.as_object().expect("account") {
            ctx["account"].as_object_mut().expect("account").remove("descriptor");
            ctx["account"][k] = v.clone();
        }
        let got = parse_context_json(&ctx.to_string());
        let got = got.unwrap_or_else(|x| panic!("{} {}: {x:?}", e["program"], e["form"]));
        assert_eq!(got.ctx.account, want, "{} {}", e["program"], e["form"]);
        read += 1;
    }
    assert_eq!(read, 11);
}
