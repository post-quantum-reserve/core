//! Whole-report comparisons against hand-written expected files, determinism
//! checks, exact position/value checks across all 45 `Finding` and 19
//! `SignedFinding` variants, and the five wrong-position cases from the review
//! of #435 for `aegis-report` (`aegis/phone-verifier.md` §7.1).
//!
//! Sources of expected values (none taken from `aegis-report`'s own output):
//! - Enrolled owner account and P2WPKH keys/scripts/addresses: BIP 84 test
//!   vectors (`abandon … about`, master fingerprint `73c5da0a`, path `m/84'/0'/0'`,
//!   receive `0/0` `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu` =
//!   `0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2` (pubkey
//!   `0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c`),
//!   receive `0/1` = `00149c90f934ea51fa0f6504177043e0908da6929983` (pubkey
//!   `03e775fd51f0dfb8cd865d9ff1cca2a158cf651fe997fdc9fee9c1d3b5e995ea77`),
//!   receive `0/2` = `00140d0a4c5855ee698ae52872a147248c189fdff7c3`,
//!   change `1/0` `bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el` =
//!   `00143e34985dca6fddc9fb369940e4c7d8e2873f529c` (pubkey
//!   `03025324888e429ab8e3dbaf1f7802648b9cd01e9b418485c5fa4c1b9b5700e1a6`),
//!   change `1/1` = `00144227d834f1aae95273f0c87495f4ff0cb3665452`,
//!   descriptor
//!   `wpkh([73c5da0a/84'/0'/0']xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)`).
//! - Foreign key/origin: BIP 32 test vector 2 master public key
//!   `03cbcaa9c98c877a26977d00825c956a238e8dddfbd322cce4f74b0b5bd6ace4a7`,
//!   fingerprint `bd16bee5`.
//! - Taproot keys/scripts: BIP 86 test vectors (`xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ`,
//!   receive `0/0` `5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c`,
//!   change `1/0` `5120882d74e5d0572d5a816cef0041a96b6c1de832f6f9676d9605c44d5e9a97d3dc`).
//! - Enrolled payee and unknown recipient addresses: BIP 173 test vectors
//!   (`bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4` =
//!   `0014751e76e8199196d454941c45d1b3a323f1433bd6`, P2WSH
//!   `bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3` =
//!   `00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262`).
//! - Chain tip: Bitcoin mainnet block 413,567 header (`0000000000000000025aff8be8a55df8f89c77296db6198f272d6577325d4069`,
//!   timestamp `0x57478db3` = `1_464_307_123`).
//! - Unsigned tx serializations, SHA-256d txids and BIP 143 ECDSA signatures
//!   for `RepeatedNonce(1)`: computed independently in Python from Bitcoin wire
//!   format, BIP 143 preimages and BIP 84 `0/0` WIF
//!   `KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d`.
//! - Nominal `vsize` and fee cap (`fee_over_cap.json`): 1 P2WPKH input + 2
//!   P2WPKH outputs has base `113` B, witness `109` B, weight `561`, `vsize = 141`
//!   vB, so at `20` sat/vB (`fee_cap = 10_000`) limit is `2_820` sats vs `5_000`.

use aegis_check::address::Network;
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::psbt::{decode, DecodeResult, Malformed, Map};
use aegis_check::relay::{write_psbt_v0, Field};
use aegis_check::rules::{
    Approval, CapKind, ChainState, Context, Derivation, GlobalKey, HoldRecord, Input, InputKey,
    Intended, KeyOrigin, OutPoint, Output, OutputKey, Paid, Payee, PerChain, PrevTx, Psbt, Rules,
    ScriptKind, TxOut, DAY, MAX_MONEY,
};
use aegis_check::signed::{
    check_signed, check_signed_with_history, Approved, EarlierTx, SignedFinding,
};
use aegis_check::tx::{write_txout, ParseError, Tx, TxIn};
use aegis_report::{
    build_psbt_report, build_signed_report, ChainTip, ReportError, ReportMeta, ReportScope, FORMAT,
    FORMAT_VERSION, NOTICE,
};
use serde_json::{json, Value};

const H: u32 = 0x8000_0000;
const BLOCK_413567_TIME: u64 = 1_464_307_123;
const REPORT_DATE: u64 = 1_464_307_200;
const BIP84_DESCRIPTOR: &str = "wpkh([73c5da0a/84'/0'/0']xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)";

const PUBKEY_0_0: &str = "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c";
const PUBKEY_0_1: &str = "03e775fd51f0dfb8cd865d9ff1cca2a158cf651fe997fdc9fee9c1d3b5e995ea77";
const PUBKEY_1_0: &str = "03025324888e429ab8e3dbaf1f7802648b9cd01e9b418485c5fa4c1b9b5700e1a6";
const FOREIGN_PUBKEY: &str = "03cbcaa9c98c877a26977d00825c956a238e8dddfbd322cce4f74b0b5bd6ace4a7";

const SCRIPT_0_0: &str = "0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2";
const SCRIPT_0_1: &str = "00149c90f934ea51fa0f6504177043e0908da6929983";
const SCRIPT_0_2: &str = "00140d0a4c5855ee698ae52872a147248c189fdff7c3";
const SCRIPT_1_0: &str = "00143e34985dca6fddc9fb369940e4c7d8e2873f529c";
const SCRIPT_1_1: &str = "00144227d834f1aae95273f0c87495f4ff0cb3665452";
const PAYEE_SCRIPT: &str = "0014751e76e8199196d454941c45d1b3a323f1433bd6";
const UNKNOWN_P2WSH_SCRIPT: &str =
    "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262";

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// An earlier payment to the payee, at an address nobody has now.
fn tea_house(amount: u64) -> Paid {
    Paid {
        payee: "River Tea House".into(),
        script: unhex("00141111111111111111111111111111111111111111"),
        amount,
    }
}

fn display_hex_to_internal(s: &str) -> [u8; 32] {
    let mut b: [u8; 32] = unhex(s).try_into().unwrap();
    b.reverse();
    b
}

fn mainnet_meta() -> ReportMeta<'static> {
    ReportMeta {
        app_version: "0.1.0",
        network: Network::Mainnet,
        date: REPORT_DATE,
        chain_tip: ChainTip {
            height: 413_567,
            hash: display_hex_to_internal(
                "0000000000000000025aff8be8a55df8f89c77296db6198f272d6577325d4069",
            ),
            time: BLOCK_413567_TIME,
        },
    }
}

fn bip84_enrollment() -> Enrollment {
    Enrollment {
        kind: ScriptKind::P2wpkh,
        xpub: Xpub::parse("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs").unwrap(),
        fingerprint: [0x73, 0xc5, 0xda, 0x0a],
        account_path: vec![84 + H, H, H],
    }
}

fn bip86_enrollment() -> Enrollment {
    Enrollment {
        kind: ScriptKind::P2tr,
        xpub: Xpub::parse("xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ").unwrap(),
        fingerprint: [0x73, 0xc5, 0xda, 0x0a],
        account_path: vec![86 + H, H, H],
    }
}

fn tx_in(txid: [u8; 32], vout: u32, sequence: u32) -> TxIn {
    TxIn {
        prevout: OutPoint { txid, vout },
        script_sig: Vec::new(),
        sequence,
        witness: Vec::new(),
    }
}

fn tx_out_hex(value: u64, script_hex: &str) -> TxOut {
    TxOut {
        value,
        script: unhex(script_hex),
    }
}

fn prev_tx() -> Tx {
    Tx {
        version: 2,
        inputs: vec![tx_in([0x11; 32], 0, 0xffff_ffff)],
        outputs: vec![tx_out_hex(100_000, SCRIPT_0_0)],
        locktime: 0,
    }
}

fn single_funded_tx_and_psbt(funding: &Tx, outputs: &[(u64, &str)]) -> (Tx, Psbt) {
    let utx = Tx {
        version: 2,
        inputs: vec![tx_in(funding.txid(), 0, 0xffff_fffe)],
        outputs: outputs.iter().map(|&(v, s)| tx_out_hex(v, s)).collect(),
        locktime: 0,
    };
    let out_maps = vec![Vec::new(); outputs.len()];
    let psbt = decode_v0(&utx, &[vec![nwu_field(funding)]], &out_maps);
    (utx, psbt)
}

fn base_context(payee_cap: Option<u64>) -> Context {
    let account = bip84_enrollment().account(
        PerChain {
            external: None,
            internal: None,
        },
        PerChain {
            external: 20,
            internal: 20,
        },
    );
    Context {
        now: REPORT_DATE,
        account,
        payees: vec![Payee {
            name: "River Tea House".into(),
            scripts: vec![unhex(PAYEE_SCRIPT)],
            enrolled_at: 1_460_000_000,
            cooling_off: DAY,
            cap: payee_cap,
            day_cap: Some(150_000),
            month_cap: Some(600_000),
        }],
        rules: Rules {
            fee_rate_cap: 20,
            fee_cap: 10_000,
            payment_cap: 200_000,
            day_cap: 500_000,
            month_cap: 2_000_000,
            allow_rbf: true,
        },
        history: Vec::new(),
        chain: ChainState {
            tip: 413_567,
            synced_at: BLOCK_413567_TIME,
            utxos: Vec::new(),
            used: Vec::new(),
            reserved: Vec::new(),
            confirmations: Vec::new(),
            mtp: BLOCK_413567_TIME,
        },
        intended: None,
        hold: None,
    }
}

fn decode_v0(unsigned: &Tx, in_maps: &[Vec<Field>], out_maps: &[Vec<Field>]) -> Psbt {
    let bytes = write_psbt_v0(unsigned, in_maps, out_maps);
    match decode(&bytes) {
        DecodeResult::Ok(p) => p,
        other => panic!("expected valid PSBT, got {other:?}"),
    }
}

fn nwu_field(tx: &Tx) -> Field {
    (vec![0x00], tx.serialize_no_witness())
}

fn wu_field(out: &TxOut) -> Field {
    let mut v = Vec::new();
    write_txout(&mut v, out);
    (vec![0x01], v)
}

fn plain_input(op: OutPoint, seq: u32) -> Input {
    Input {
        prevout: op,
        sequence: seq,
        keys: Vec::new(),
        non_witness_utxo: None,
        witness_utxo: None,
        sighash: None,
        derivations: Vec::new(),
        tap_internal_key: None,
    }
}

fn plain_output(value: u64, script: Vec<u8>) -> Output {
    Output {
        txout: TxOut { value, script },
        keys: Vec::new(),
        derivations: Vec::new(),
        tap_internal_key: None,
    }
}

fn deriv_output(
    value: u64,
    script: &[u8],
    pubkey_hex: &str,
    fp: [u8; 4],
    path: Vec<u32>,
) -> Output {
    let mut o = plain_output(value, script.to_vec());
    o.keys = vec![OutputKey::Bip32Derivation];
    o.derivations = vec![Derivation {
        origin: KeyOrigin {
            key: unhex(pubkey_hex),
            fingerprint: fp,
            path,
        },
        tap: false,
        leaf_hashes: Vec::new(),
    }];
    o
}

fn psbt_from_parts(txid: [u8; 32], inputs: Vec<Input>, outputs: Vec<Output>) -> Psbt {
    Psbt {
        psbt_version: 0,
        global_keys: vec![GlobalKey::UnsignedTx],
        txid,
        tx_version: 2,
        locktime: 0,
        inputs,
        outputs,
    }
}

fn parse_psbt_report(ctx: &Context, psbt: &Psbt, scope: ReportScope<'_>) -> Value {
    let s = build_psbt_report(ctx, psbt, &mainnet_meta(), scope).unwrap();
    serde_json::from_str(&s).unwrap()
}

fn find_rule<'a>(report: &'a Value, rule: &str) -> &'a Value {
    let matches = find_all_rules(report, rule);
    assert_eq!(matches.len(), 1, "expected 1 {rule}, got {matches:?}");
    matches[0]
}

fn find_all_rules<'a>(report: &'a Value, rule: &str) -> Vec<&'a Value> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == rule)
        .collect()
}

fn assert_whole_payment_target(f: &Value) {
    let obj = f.as_object().unwrap();
    for k in ["input", "outpoint", "output", "payee", "payee_outputs"] {
        assert!(!obj.contains_key(k), "unexpected {k} key in {f}");
    }
}

fn assert_output_only_target(f: &Value, expected_output: u64) {
    let obj = f.as_object().unwrap();
    assert_eq!(f["output"], expected_output, "wrong output index in {f}");
    for k in ["input", "outpoint", "payee", "payee_outputs"] {
        assert!(!obj.contains_key(k), "unexpected {k} key in {f}");
    }
}

fn assert_input_target(f: &Value, expected_input: u64, expected_txid: &str, expected_vout: u64) {
    let obj = f.as_object().unwrap();
    assert_eq!(f["input"], expected_input, "wrong input index in {f}");
    assert_eq!(
        f["outpoint"],
        json!({ "txid": expected_txid, "vout": expected_vout }),
        "wrong outpoint in {f}"
    );
    for k in ["output", "payee", "payee_outputs"] {
        assert!(!obj.contains_key(k), "unexpected {k} key in {f}");
    }
}

fn assert_in_rule(
    report: &Value,
    rule: &str,
    (sev, tamp): (&str, bool),
    (idx, txid, vout): (u64, &str, u64),
    (exp, act): (Value, Value),
) {
    let f = find_rule(report, rule);
    assert_eq!(f["severity"], sev, "{rule}");
    assert_eq!(f["tampering"], tamp, "{rule}");
    assert_input_target(f, idx, txid, vout);
    assert_eq!(f["expected"], exp, "{rule} expected");
    assert_eq!(f["actual"], act, "{rule} actual");
}

fn assert_out_rule(
    report: &Value,
    rule: &str,
    sev: &str,
    tamp: bool,
    idx: u64,
    exp: Value,
    act: Value,
) {
    let f = find_rule(report, rule);
    assert_eq!(f["severity"], sev, "{rule}");
    assert_eq!(f["tampering"], tamp, "{rule}");
    assert_output_only_target(f, idx);
    assert_eq!(f["expected"], exp, "{rule} expected");
    assert_eq!(f["actual"], act, "{rule} actual");
}

// ---------------------------------------------------------------- Six expected files

#[test]
fn report_matches_expected_unknown_output_file() {
    let ctx = base_context(Some(80_000));
    let funding = prev_tx();
    let (_, psbt) = single_funded_tx_and_psbt(
        &funding,
        &[(40_000, UNKNOWN_P2WSH_SCRIPT), (59_000, SCRIPT_1_0)],
    );
    let meta = mainnet_meta();
    let got = build_psbt_report(&ctx, &psbt, &meta, ReportScope::Default).unwrap();
    let again = build_psbt_report(&ctx, &psbt, &meta, ReportScope::Default).unwrap();
    assert_eq!(got, again, "report output must be deterministic");
    serde_json::from_str::<Value>(&got).expect("valid JSON");
    assert_eq!(got, include_str!("data/unknown_output.json"));
}

#[test]
fn report_matches_expected_fee_over_cap_file() {
    let ctx = base_context(Some(80_000));
    let funding = prev_tx();
    let (_, psbt) =
        single_funded_tx_and_psbt(&funding, &[(50_000, PAYEE_SCRIPT), (45_000, SCRIPT_1_0)]);
    let got = build_psbt_report(&ctx, &psbt, &mainnet_meta(), ReportScope::Default).unwrap();
    serde_json::from_str::<Value>(&got).expect("valid JSON");
    assert_eq!(got, include_str!("data/fee_over_cap.json"));
}

#[test]
fn report_matches_expected_payee_cap_default_and_account_files() {
    let ctx = base_context(Some(40_000));
    let funding = prev_tx();
    let (_, psbt) =
        single_funded_tx_and_psbt(&funding, &[(50_000, PAYEE_SCRIPT), (49_000, SCRIPT_1_0)]);
    let meta = mainnet_meta();

    let redacted = build_psbt_report(&ctx, &psbt, &meta, ReportScope::Default).unwrap();
    serde_json::from_str::<Value>(&redacted).expect("valid JSON");
    assert_eq!(redacted, include_str!("data/payee_cap.json"));

    let full = build_psbt_report(
        &ctx,
        &psbt,
        &meta,
        ReportScope::WithAccountDetails {
            account_descriptor: BIP84_DESCRIPTOR,
        },
    )
    .unwrap();
    serde_json::from_str::<Value>(&full).expect("valid JSON");
    assert_eq!(full, include_str!("data/payee_cap_with_account.json"));
}

#[test]
fn report_matches_expected_missing_funding_file() {
    let ctx = base_context(Some(80_000));
    let utx = Tx {
        version: 2,
        inputs: vec![
            tx_in([0x22; 32], 0, 0xffff_fffe),
            tx_in([0x33; 32], 1, 0xffff_fffe),
        ],
        outputs: vec![
            tx_out_hex(50_000, PAYEE_SCRIPT),
            tx_out_hex(74_000, SCRIPT_1_0),
        ],
        locktime: 0,
    };
    let claimed = tx_out_hex(75_000, SCRIPT_0_0);
    let psbt = decode_v0(&utx, &[vec![wu_field(&claimed)], vec![]], &[vec![], vec![]]);
    let got = build_psbt_report(&ctx, &psbt, &mainnet_meta(), ReportScope::Default).unwrap();
    serde_json::from_str::<Value>(&got).expect("valid JSON");
    assert_eq!(got, include_str!("data/missing_funding.json"));
}

#[test]
fn report_matches_expected_refused_signer_file() {
    let ctx = base_context(Some(80_000));
    let funding = prev_tx();
    let (mut bad_signed, psbt) =
        single_funded_tx_and_psbt(&funding, &[(50_000, PAYEE_SCRIPT), (49_000, SCRIPT_1_0)]);
    let approved = Approved::new(&ctx, &psbt).expect("valid payment matches before signing");

    // Strict-DER signature (R=1, S=1, SIGHASH_ALL=0x01) + BIP 84 0/0 pubkey -> BadSignature(0).
    bad_signed.inputs[0].witness = vec![unhex("300602010102010101"), unhex(PUBKEY_0_0)];
    let check = check_signed(&approved, &bad_signed.serialize());
    assert_eq!(check.findings, vec![SignedFinding::BadSignature(0)]);

    let got = build_signed_report(
        &ctx,
        &approved,
        &check.findings,
        &mainnet_meta(),
        ReportScope::Default,
    )
    .unwrap();
    serde_json::from_str::<Value>(&got).expect("valid JSON");
    assert_eq!(got, include_str!("data/refused_signer.json"));
}

#[test]
fn matched_payments_are_refused_by_report_builders() {
    let ctx = base_context(Some(80_000));
    let funding = prev_tx();
    let (_, psbt) =
        single_funded_tx_and_psbt(&funding, &[(50_000, PAYEE_SCRIPT), (49_000, SCRIPT_1_0)]);
    let meta = mainnet_meta();

    assert_eq!(
        build_psbt_report(&ctx, &psbt, &meta, ReportScope::Default),
        Err(ReportError::NotRefused)
    );
    let approved = Approved::new(&ctx, &psbt).unwrap();
    assert_eq!(
        build_signed_report(&ctx, &approved, &[], &meta, ReportScope::Default),
        Err(ReportError::NotRefused)
    );
}

#[test]
fn taproot_witness_utxo_claim_marks_verified_false_until_chain_verifies() {
    let mut ctx = base_context(Some(40_000));
    ctx.account = bip86_enrollment().account(
        PerChain {
            external: None,
            internal: None,
        },
        PerChain {
            external: 20,
            internal: 20,
        },
    );
    let p2tr_in_0 = "5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c";
    let p2tr_chg_0 = "5120882d74e5d0572d5a816cef0041a96b6c1de832f6f9676d9605c44d5e9a97d3dc";
    let utx = Tx {
        version: 2,
        inputs: vec![tx_in([0x44; 32], 0, 0xffff_fffe)],
        outputs: vec![
            tx_out_hex(50_000, PAYEE_SCRIPT),
            tx_out_hex(49_000, p2tr_chg_0),
        ],
        locktime: 0,
    };
    let claimed = tx_out_hex(100_000, p2tr_in_0);
    let psbt = decode_v0(&utx, &[vec![wu_field(&claimed)]], &[vec![], vec![]]);
    let meta = mainnet_meta();

    let pre = parse_psbt_report(&ctx, &psbt, ReportScope::Default);
    assert_eq!(pre["format"], FORMAT);
    assert_eq!(pre["format_version"], FORMAT_VERSION);
    assert_eq!(pre["notice"], NOTICE);
    assert_eq!(pre["inputs"][0]["amount"], 100_000);
    assert_eq!(pre["inputs"][0]["verified"], false);

    ctx.payees[0].cap = Some(80_000);
    let approved = Approved::new(&ctx, &psbt).unwrap();
    let post_unverified: Value = serde_json::from_str(
        &build_signed_report(
            &ctx,
            &approved,
            &[SignedFinding::NotApproved],
            &meta,
            ReportScope::Default,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(post_unverified["inputs"][0]["verified"], false);

    ctx.chain.utxos.push((
        OutPoint {
            txid: [0x44; 32],
            vout: 0,
        },
        claimed,
    ));
    let post_verified: Value = serde_json::from_str(
        &build_signed_report(
            &ctx,
            &approved,
            &[SignedFinding::NotApproved],
            &meta,
            ReportScope::Default,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(post_verified["inputs"][0]["verified"], true);
}

// ---------------------------------------------------------------- Review #435's five wrong-position cases

#[test]
fn review_five_wrong_position_cases_and_reproducer_report_exact_positions_and_values() {
    let payee_s = unhex(PAYEE_SCRIPT);
    let change_s = unhex(SCRIPT_1_0);
    let owner_op = OutPoint {
        txid: [0x81; 32],
        vout: 0,
    };
    let owner_op_hex = "81".repeat(32);
    let owner_fp = [0x73, 0xc5, 0xda, 0x0a];
    let acc_scope = ReportScope::WithAccountDetails {
        account_descriptor: BIP84_DESCRIPTOR,
    };

    let mut ctx = base_context(Some(500_000));
    ctx.chain
        .utxos
        .push((owner_op, tx_out_hex(1_000_000, SCRIPT_0_0)));

    // 1. Two outputs (50,000 and 100 sats) to one payee; P2WPKH dust limit is 294 -> output 1 only.
    let p_dust = psbt_from_parts(
        [0x82; 32],
        vec![plain_input(owner_op, 0xffff_fffe)],
        vec![
            plain_output(50_000, payee_s.clone()),
            plain_output(100, payee_s.clone()),
            plain_output(948_900, change_s.clone()),
        ],
    );
    let v_dust = parse_psbt_report(&ctx, &p_dust, ReportScope::Default);
    assert_out_rule(
        &v_dust,
        "dust_output",
        "REJECT",
        false,
        1,
        json!(294),
        json!(100),
    );

    // 2. Owner derivation data only on the second payee output (output 1).
    let out1_claims = deriv_output(
        50_000,
        &payee_s,
        PUBKEY_1_0,
        owner_fp,
        vec![84 + H, H, H, 1, 0],
    );
    let p_claims = psbt_from_parts(
        [0x83; 32],
        vec![plain_input(owner_op, 0xffff_fffe)],
        vec![
            plain_output(50_000, payee_s.clone()),
            out1_claims,
            plain_output(899_000, change_s.clone()),
        ],
    );
    let v_claims_def = parse_psbt_report(&ctx, &p_claims, ReportScope::Default);
    let f_claims_def = find_rule(&v_claims_def, "output_claims_owner");
    assert_eq!(f_claims_def["severity"], "REJECT");
    assert_eq!(f_claims_def["tampering"], true);
    assert_output_only_target(f_claims_def, 1);
    assert_eq!(f_claims_def["fields"], json!(["fingerprint"]));
    assert!(!f_claims_def.as_object().unwrap().contains_key("expected"));
    assert!(!f_claims_def.as_object().unwrap().contains_key("actual"));

    let v_claims_acc = parse_psbt_report(&ctx, &p_claims, acc_scope);
    assert_out_rule(
        &v_claims_acc,
        "output_claims_owner",
        "REJECT",
        true,
        1,
        json!({ "owner_fingerprint": "73c5da0a", "allowed_on_non_owner_output": false }),
        json!({
            "derivations": [{
                "public_key": PUBKEY_1_0,
                "fingerprint": "73c5da0a",
                "derivation_path": "m/84'/0'/0'/1/0",
                "tap": false,
                "tap_leaf_hashes": []
            }],
            "tap_internal_key": null
        }),
    );

    // 3. Wrong derivation path only on the second output to one change address (`SCRIPT_1_0`).
    let chg0_ok = deriv_output(
        470_000,
        &change_s,
        PUBKEY_1_0,
        owner_fp,
        vec![84 + H, H, H, 1, 0],
    );
    let chg1_bad = deriv_output(
        479_000,
        &change_s,
        PUBKEY_1_0,
        owner_fp,
        vec![84 + H, H, H, 1, 1],
    );
    let p_chg = psbt_from_parts(
        [0x84; 32],
        vec![plain_input(owner_op, 0xffff_fffe)],
        vec![chg0_ok, chg1_bad, plain_output(50_000, payee_s.clone())],
    );
    let v_chg_def = parse_psbt_report(&ctx, &p_chg, ReportScope::Default);
    let f_chg_def = find_rule(&v_chg_def, "output_derivation_mismatch");
    assert_eq!(f_chg_def["severity"], "REJECT");
    assert_eq!(f_chg_def["tampering"], false);
    assert_output_only_target(f_chg_def, 1);
    assert_eq!(f_chg_def["fields"], json!(["derivation_path"]));
    assert!(!f_chg_def.as_object().unwrap().contains_key("expected"));
    assert!(!f_chg_def.as_object().unwrap().contains_key("actual"));

    let v_chg_acc = parse_psbt_report(&ctx, &p_chg, acc_scope);
    assert_out_rule(
        &v_chg_acc,
        "output_derivation_mismatch",
        "REJECT",
        false,
        1,
        json!({
            "public_key": PUBKEY_1_0,
            "fingerprint": "73c5da0a",
            "derivation_path": "m/84'/0'/0'/1/0",
            "tap": false
        }),
        json!({
            "derivations": [{
                "public_key": PUBKEY_1_0,
                "fingerprint": "73c5da0a",
                "derivation_path": "m/84'/0'/0'/1/1",
                "tap": false,
                "tap_leaf_hashes": []
            }],
            "tap_internal_key": null
        }),
    );

    // 4. Two forbidden keys on output 0 and none on identical output 1 -> both report output 0.
    let mut out0_keys = plain_output(50_000, payee_s.clone());
    out0_keys.keys = vec![OutputKey::RedeemScript, OutputKey::WitnessScript];
    let p_keys = psbt_from_parts(
        [0x85; 32],
        vec![plain_input(owner_op, 0xffff_fffe)],
        vec![
            out0_keys,
            plain_output(50_000, payee_s.clone()),
            plain_output(899_000, change_s.clone()),
        ],
    );
    let v_keys = parse_psbt_report(&ctx, &p_keys, ReportScope::Default);
    let key_findings = find_all_rules(&v_keys, "output_key_not_allowed");
    assert_eq!(key_findings.len(), 2);
    for (f, want_actual) in key_findings
        .into_iter()
        .zip(["redeem_script", "witness_script"])
    {
        assert_eq!(f["severity"], "HOLD");
        assert_eq!(f["tampering"], false);
        assert_output_only_target(f, 0);
        assert_eq!(f["expected"], "allowed_output_key");
        assert_eq!(f["actual"], want_actual);
    }

    // 5. One outpoint spent twice, SIGHASH_SINGLE (3) only on input 1 -> sighash at input 1.
    let mut in1_sh = plain_input(owner_op, 0xffff_fffe);
    in1_sh.sighash = Some(3);
    let p_dup = psbt_from_parts(
        [0x86; 32],
        vec![plain_input(owner_op, 0xffff_fffe), in1_sh],
        vec![
            plain_output(50_000, payee_s),
            plain_output(1_949_000, change_s),
        ],
    );
    let v_dup = parse_psbt_report(&ctx, &p_dup, ReportScope::Default);
    assert_in_rule(
        &v_dup,
        "sighash_not_allowed",
        ("REJECT", true),
        (1, &owner_op_hex, 0),
        (json!([1]), json!(3)),
    );
    let dups = find_all_rules(&v_dup, "duplicate_input");
    assert_eq!(dups.len(), 2);
    for (idx, f) in dups.into_iter().enumerate() {
        assert_eq!(f["severity"], "REJECT");
        assert_eq!(f["tampering"], false);
        assert_input_target(f, idx as u64, &owner_op_hex, 0);
        assert_eq!(f["expected"], 1);
        assert_eq!(f["actual"], 2);
    }
}

// ---------------------------------------------------------------- All 45 pre-sign Finding variants

#[test]
fn every_pre_sign_finding_variant_reports_hand_worked_position_expected_and_actual() {
    let acc_scope = ReportScope::WithAccountDetails {
        account_descriptor: BIP84_DESCRIPTOR,
    };

    // Group A: Whole-payment envelope, staleness (`stale_tip` = 3600s, `stale_chain_data` = 86400s),
    // locktime (`tip_at_confirm - 100 = 413460`), and `hold_not_released` (`confirmed_at + 86400`
    // vs `RuleTime = min(now, mtp) = 1_464_350_000`).
    let mut ctx_a = base_context(Some(80_000));
    ctx_a.account.kind = ScriptKind::P2sh;
    ctx_a.account.window.external = 1_001;
    ctx_a.now = BLOCK_413567_TIME + DAY + 5; // elapsed = 86_405
    ctx_a.chain.mtp = 1_464_350_000;
    ctx_a.hold = Some(HoldRecord {
        txid: [0x90; 32],
        confirmed_at: 1_464_320_000,
        tip_at_confirm: 413_560,
        caps: vec![(CapKind::Payment, 30_000)],
    });
    let psbt_a = Psbt {
        psbt_version: 3,
        global_keys: vec![GlobalKey::Other(99)],
        txid: [0x90; 32],
        tx_version: 1,
        locktime: 500_000_001,
        inputs: Vec::new(),
        outputs: Vec::new(),
    };
    let va = parse_psbt_report(&ctx_a, &psbt_a, ReportScope::Default);
    for (rule, sev, tamp, exp, act) in [
        (
            "unsupported_account",
            "HOLD",
            false,
            json!(["p2wpkh", "p2tr"]),
            json!("p2sh"),
        ),
        (
            "unsupported_psbt_version",
            "HOLD",
            false,
            json!([0, 2]),
            json!(3),
        ),
        (
            "window_too_large",
            "HOLD",
            false,
            json!(1000),
            json!({ "external": 1001, "internal": 20 }),
        ),
        (
            "stale_chain_data",
            "HOLD",
            false,
            json!(86_400),
            json!(86_405),
        ),
        ("stale_tip", "HOLD", false, json!(3_600), json!(86_405)),
        ("no_inputs", "REJECT", false, json!(1), json!(0)),
        ("no_outputs", "REJECT", false, json!(1), json!(0)),
        (
            "global_key_not_allowed",
            "HOLD",
            false,
            json!("allowed_global_key"),
            json!("other:99"),
        ),
        ("version_not_two", "HOLD", false, json!(2), json!(1)),
        (
            "locktime_not_allowed",
            "HOLD",
            false,
            json!({ "zero_or_min_height": 413_460, "max_height": 413_567 }),
            json!(500_000_001u64),
        ),
        (
            "hold_not_released",
            "WAIT",
            false,
            json!(1_464_406_400u64),
            json!(1_464_350_000u64),
        ),
    ] {
        let f = find_rule(&va, rule);
        assert_eq!(f["severity"], sev, "{rule}");
        assert_eq!(f["tampering"], tamp, "{rule}");
        assert_whole_payment_target(f);
        assert_eq!(f["expected"], exp, "{rule} expected");
        assert_eq!(f["actual"], act, "{rule} actual");
    }

    // Group B: Rolling 24h & 30d caps with history (H1 in 24h+30d, H2 in 30d only, H3 voided),
    // two payee entries sharing name "River Tea House" (Entry 0 generous, Entry 1 breached),
    // `payee_cooling_off` with `now = 1_464_307_200 > mtp = 1_464_306_500`, and `rbf_not_allowed`.
    let mut ctx_b = base_context(Some(40_000));
    ctx_b.now = REPORT_DATE;
    ctx_b.chain.mtp = 1_464_306_500;
    ctx_b.rules.allow_rbf = false;
    ctx_b.rules.payment_cap = 45_000;
    ctx_b.rules.day_cap = 70_000;
    ctx_b.rules.month_cap = 150_000;
    ctx_b.payees = vec![
        Payee {
            name: "River Tea House".into(),
            scripts: vec![unhex("00141111111111111111111111111111111111111111")],
            enrolled_at: 1_460_000_000,
            cooling_off: DAY,
            cap: Some(200_000),
            day_cap: Some(300_000),
            month_cap: Some(500_000),
        },
        Payee {
            name: "River Tea House".into(),
            scripts: vec![unhex(PAYEE_SCRIPT)],
            enrolled_at: 1_464_300_000,
            cooling_off: DAY,
            cap: Some(40_000),
            day_cap: Some(65_000),
            month_cap: Some(140_000),
        },
    ];
    ctx_b.history = vec![
        Approval {
            txid: [0xa1; 32],
            time: 1_464_303_000, // age 3,500s < 86,400s (24h & 30d)
            debit: 30_000,
            voided: false,
            paid: vec![tea_house(25_000)],
        },
        Approval {
            txid: [0xa2; 32],
            time: 1_464_133_700, // age 172,800s (30d only)
            debit: 90_000,
            voided: false,
            paid: vec![tea_house(85_000)],
        },
        Approval {
            txid: [0xa3; 32],
            time: 1_464_305_000,
            debit: 999_999,
            voided: true,
            paid: vec![tea_house(999_999)],
        },
    ];
    let op_b = OutPoint {
        txid: [0x91; 32],
        vout: 0,
    };
    ctx_b
        .chain
        .utxos
        .push((op_b, tx_out_hex(200_000, SCRIPT_0_0)));
    let psbt_b = psbt_from_parts(
        [0x92; 32],
        vec![plain_input(op_b, 0xffff_fffd)],
        vec![
            plain_output(149_000, unhex(SCRIPT_1_0)),
            plain_output(50_000, unhex(PAYEE_SCRIPT)),
        ],
    );
    let vb = parse_psbt_report(&ctx_b, &psbt_b, ReportScope::Default);

    assert_out_rule(
        &vb,
        "payee_cooling_off",
        "WAIT",
        false,
        1,
        json!(1_464_386_400u64),
        json!(1_464_306_500u64),
    );
    for (rule, exp, act) in [
        ("payee_cap_exceeded", 40_000u64, 50_000u64),
        ("payee_day_cap_exceeded", 65_000, 75_000),
        ("payee_month_cap_exceeded", 140_000, 160_000),
    ] {
        let f = find_rule(&vb, rule);
        assert_eq!(f["severity"], "WAIT", "{rule}");
        assert_eq!(f["tampering"], false, "{rule}");
        assert_eq!(f["payee"], "a payee", "{rule}");
        assert_eq!(f["payee_outputs"], json!([1]), "{rule}");
        assert_eq!(f["expected"], exp, "{rule} expected");
        assert_eq!(f["actual"], act, "{rule} actual");
    }
    for (rule, sev, exp, act) in [
        ("rbf_not_allowed", "HOLD", 0xffff_fffeu64, 0xffff_fffdu64),
        ("payment_cap_exceeded", "WAIT", 45_000, 51_000),
        ("day_cap_exceeded", "WAIT", 70_000, 81_000),
        ("month_cap_exceeded", "WAIT", 150_000, 171_000),
    ] {
        let f = find_rule(&vb, rule);
        assert_eq!(f["severity"], sev, "{rule}");
        assert_eq!(f["tampering"], false, "{rule}");
        assert_whole_payment_target(f);
        assert_eq!(f["expected"], exp, "{rule} expected");
        assert_eq!(f["actual"], act, "{rule} actual");
    }

    // Group C: Input funding/lock/derivation/key rules, output rules, and intended-payment rules.
    let mut ctx_c = base_context(Some(80_000));
    let harbor_script = unhex("00142222222222222222222222222222222222222222");
    let harbor_addr = aegis_check::address::address(Network::Mainnet, &harbor_script).unwrap();
    ctx_c.payees.push(Payee {
        name: "Harbor Books".into(),
        scripts: vec![harbor_script.clone()],
        enrolled_at: 1_460_000_000,
        cooling_off: DAY,
        cap: Some(80_000),
        day_cap: None,
        month_cap: None,
    });
    ctx_c.intended = Some(Intended {
        payee: "River Tea House".into(),
        amount: 40_000,
        script: Some(unhex(SCRIPT_0_0)),
    });

    let op0 = OutPoint {
        txid: [0x71; 32],
        vout: 0,
    };
    let op1 = OutPoint {
        txid: [0x72; 32],
        vout: 2,
    };
    let op2 = OutPoint {
        txid: [0x73; 32],
        vout: 0,
    };
    ctx_c.chain.utxos = vec![
        (op0, tx_out_hex(30_000, SCRIPT_0_0)),
        (op1, tx_out_hex(40_000, SCRIPT_0_1)),
        (op2, tx_out_hex(50_000, PAYEE_SCRIPT)),
    ];
    ctx_c.chain.confirmations = vec![(op0, 4)];

    let mut in0 = plain_input(op0, 10);
    in0.keys = vec![InputKey::NonWitnessUtxo];
    in0.non_witness_utxo = Some(PrevTx {
        txid: [0x99; 32],
        outputs: vec![tx_out_hex(30_000, SCRIPT_0_0)],
    });

    let mut in1 = plain_input(op1, 7);
    in1.keys = vec![
        InputKey::NonWitnessUtxo,
        InputKey::Bip32Derivation,
        InputKey::Other(77),
    ];
    in1.non_witness_utxo = Some(PrevTx {
        txid: [0x72; 32],
        outputs: vec![tx_out_hex(40_000, SCRIPT_0_1)],
    });
    in1.derivations = vec![Derivation {
        origin: KeyOrigin {
            key: unhex(FOREIGN_PUBKEY),
            fingerprint: [0xbd, 0x16, 0xbe, 0xe5],
            path: vec![44 + H, H, 99 + H, 0, 7],
        },
        tap: false,
        leaf_hashes: Vec::new(),
    }];

    let mut in2 = plain_input(op2, 0x0040_0001);
    in2.keys = vec![InputKey::WitnessUtxo];
    in2.witness_utxo = Some(tx_out_hex(99_000, PAYEE_SCRIPT));

    let psbt_c = psbt_from_parts(
        [0x74; 32],
        vec![in0, in1, in2],
        vec![
            plain_output(45_000, unhex(PAYEE_SCRIPT)),
            plain_output(20_000, harbor_script),
            plain_output(25_000, unhex(SCRIPT_0_2)),
            plain_output(20_000, unhex(SCRIPT_1_0)),
            plain_output(20_000, unhex(SCRIPT_1_1)),
            plain_output(0, vec![0x6a, 0x02, 0xaa, 0xbb]),
        ],
    );
    let vc_def = parse_psbt_report(&ctx_c, &psbt_c, ReportScope::Default);
    let vc_acc = parse_psbt_report(&ctx_c, &psbt_c, acc_scope);
    let (h71, h72, h73, h99) = (
        "71".repeat(32),
        "72".repeat(32),
        "73".repeat(32),
        "99".repeat(32),
    );

    assert_in_rule(
        &vc_def,
        "prev_tx_mismatch",
        ("REJECT", true),
        (0, &h71, 0),
        (json!(h71), json!(h99)),
    );
    assert_in_rule(
        &vc_def,
        "prev_index_missing",
        ("REJECT", true),
        (1, &h72, 2),
        (json!(3), json!(1)),
    );
    assert_in_rule(
        &vc_def,
        "input_key_not_allowed",
        ("HOLD", false),
        (1, &h72, 2),
        (json!("allowed_input_key"), json!("other:77")),
    );
    assert_in_rule(
        &vc_def,
        "relative_lock_age",
        ("HOLD", false),
        (1, &h72, 2),
        (json!(7), Value::Null),
    );
    assert_in_rule(
        &vc_def,
        "funding_conflict",
        ("REJECT", true),
        (2, &h73, 0),
        (
            json!({ "amount": 50_000, "script": PAYEE_SCRIPT }),
            json!({ "amount": 99_000, "script": PAYEE_SCRIPT }),
        ),
    );
    assert_in_rule(
        &vc_def,
        "input_not_owned",
        ("HOLD", false),
        (2, &h73, 0),
        (
            json!("enrolled_account"),
            json!("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
        ),
    );

    let f_in_d = find_rule(&vc_def, "input_derivation_mismatch");
    assert_eq!(f_in_d["severity"], "REJECT");
    assert_eq!(f_in_d["tampering"], false);
    assert_input_target(f_in_d, 1, &h72, 2);
    assert_eq!(
        f_in_d["fields"],
        json!(["public_key", "fingerprint", "derivation_path"])
    );
    assert!(!f_in_d.as_object().unwrap().contains_key("expected"));
    assert!(!f_in_d.as_object().unwrap().contains_key("actual"));

    assert_in_rule(
        &vc_acc,
        "input_derivation_mismatch",
        ("REJECT", false),
        (1, &h72, 2),
        (
            json!({
                "public_key": PUBKEY_0_1,
                "fingerprint": "73c5da0a",
                "derivation_path": "m/84'/0'/0'/0/1",
                "tap": false
            }),
            json!({
                "derivations": [{
                    "public_key": FOREIGN_PUBKEY,
                    "fingerprint": "bd16bee5",
                    "derivation_path": "m/44'/0'/99'/0/7",
                    "tap": false,
                    "tap_leaf_hashes": []
                }],
                "tap_internal_key": null
            }),
        ),
    );

    let rel_locks = find_all_rules(&vc_def, "relative_timelock");
    assert_eq!(rel_locks.len(), 2);
    assert_input_target(rel_locks[0], 0, &h71, 0);
    assert_eq!(
        (&rel_locks[0]["expected"], &rel_locks[0]["actual"]),
        (&json!(4), &json!(10))
    );
    assert_input_target(rel_locks[1], 2, &h73, 0);
    assert_eq!(
        (&rel_locks[1]["expected"], &rel_locks[1]["actual"]),
        (&json!("block_based_or_disabled"), &json!(0x0040_0001u64))
    );

    assert_out_rule(
        &vc_def,
        "self_in_payment",
        "REJECT",
        true,
        2,
        json!("change"),
        json!("self"),
    );
    assert_out_rule(
        &vc_def,
        "non_standard_output",
        "REJECT",
        false,
        5,
        json!(["p2wpkh", "p2wsh", "p2tr", "p2pkh", "p2sh"]),
        json!("op_return"),
    );

    for (rule, sev, exp, act) in [
        ("split_change", "HOLD", 1u64, 2u64),
        ("outputs_exceed_inputs", "REJECT", 120_000, 130_000),
    ] {
        let f = find_rule(&vc_def, rule);
        assert_eq!(f["severity"], sev, "{rule}");
        assert_eq!(f["tampering"], false, "{rule}");
        assert_whole_payment_target(f);
        assert_eq!(f["expected"], exp, "{rule}");
        assert_eq!(f["actual"], act, "{rule}");
    }

    for (rule, exp, act) in [
        ("intended_amount_mismatch", json!(40_000), json!(45_000)),
        ("intended_output_count", json!(1), json!(2)),
        (
            // The payment does not pay it, so the default report leaves out
            // where the owner meant to pay (#686, F-38).
            "intended_script_mismatch",
            Value::Null,
            json!(["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", harbor_addr]),
        ),
    ] {
        let f = find_rule(&vc_def, rule);
        assert_eq!(f["severity"], "REJECT", "{rule}");
        assert_eq!(f["tampering"], true, "{rule}");
        assert_eq!(f["payee"], "a payee", "{rule}");
        assert_eq!(f["payee_outputs"], json!([0, 1]), "{rule}");
        assert_eq!(f["expected"], exp, "{rule}");
        assert_eq!(f["actual"], act, "{rule}");
    }

    assert_eq!(
        find_rule(&vc_acc, "intended_script_mismatch")["expected"],
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    );

    let f_unint_def = find_rule(&vc_def, "unintended_payee");
    assert_eq!(f_unint_def["severity"], "REJECT");
    assert_eq!(f_unint_def["tampering"], true);
    assert_output_only_target(f_unint_def, 1);
    assert_eq!(f_unint_def["fields"], json!(["payee_name"]));
    assert!(!f_unint_def.as_object().unwrap().contains_key("expected"));
    assert!(!f_unint_def.as_object().unwrap().contains_key("actual"));
    assert_out_rule(
        &vc_acc,
        "unintended_payee",
        "REJECT",
        true,
        1,
        json!("River Tea House"),
        json!("Harbor Books"),
    );

    // Group D: AmountOutOfRange (`MAX_MONEY = 2_100_000_000_000_000` sats).
    let psbt_d = psbt_from_parts(
        [0x75; 32],
        vec![plain_input(op0, 0xffff_fffe)],
        vec![plain_output((MAX_MONEY as u64) + 1, unhex(SCRIPT_1_0))],
    );
    let vd = parse_psbt_report(&ctx_c, &psbt_d, ReportScope::Default);
    for f in find_all_rules(&vd, "amount_out_of_range") {
        assert_eq!(f["severity"], "REJECT");
        assert_eq!(f["tampering"], false);
        assert_whole_payment_target(f);
        assert_eq!(f["expected"], 2_100_000_000_000_000u64);
        assert_eq!(f["actual"], 2_100_000_000_000_001u64);
    }
}

// ---------------------------------------------------------------- All 19 post-sign SignedFinding variants

#[test]
fn every_post_sign_finding_variant_reports_hand_worked_position_expected_and_actual() {
    let meta = mainnet_meta();
    let mut ctx = base_context(Some(80_000));
    let op_in0 = OutPoint {
        txid: [0xb1; 32],
        vout: 0,
    };
    let op_in1 = OutPoint {
        txid: [0xb2; 32],
        vout: 0,
    };
    ctx.chain.utxos = vec![
        (op_in0, tx_out_hex(60_000, SCRIPT_0_0)),
        (op_in1, tx_out_hex(50_000, SCRIPT_0_1)),
    ];
    let utx = Tx {
        version: 2,
        inputs: vec![
            tx_in([0xb1; 32], 0, 0xffff_fffe),
            tx_in([0xb2; 32], 0, 0xffff_fffe),
        ],
        outputs: vec![
            tx_out_hex(50_000, PAYEE_SCRIPT),
            tx_out_hex(59_000, SCRIPT_1_0),
        ],
        locktime: 0,
    };
    let want_txid = "99558f476b5fefbb9d4a8f9b8bf9eede8a65c22c5db3ca4a6c2a77c008b74d12";
    let psbt = decode_v0(&utx, &[vec![], vec![]], &[vec![], vec![]]);
    let approved = Approved::new(&ctx, &psbt).expect("2-input payment must MATCH");

    // Exercise all 19 SignedFinding variants at non-zero input index 1.
    let all_19 = [
        SignedFinding::UnsupportedPsbtVersion(4),
        SignedFinding::MalformedPsbt(Malformed::BadField(Map::Input, 2)),
        SignedFinding::MalformedTx(ParseError::BadWitness),
        SignedFinding::MalformedFinalWitness(1),
        SignedFinding::FieldForOtherVersion,
        SignedFinding::PartlyFinalized,
        SignedFinding::NotFinalizable(1),
        SignedFinding::NotApproved,
        SignedFinding::UnsupportedScript(1),
        SignedFinding::ScriptSigNotEmpty(1),
        SignedFinding::WitnessShape(1),
        SignedFinding::SignatureEncoding(1),
        SignedFinding::HighS(1),
        SignedFinding::SighashNotAll(1),
        SignedFinding::KeyNotCompressed(1),
        SignedFinding::KeyMismatch(1),
        SignedFinding::BadSignature(1),
        SignedFinding::RepeatedNonce(1),
        SignedFinding::FeeOverCap {
            fee: 5_000,
            cap: 2_820,
        },
    ];

    let def_v: Value = serde_json::from_str(
        &build_signed_report(&ctx, &approved, &all_19, &meta, ReportScope::Default).unwrap(),
    )
    .unwrap();
    let acc_v: Value = serde_json::from_str(
        &build_signed_report(
            &ctx,
            &approved,
            &all_19,
            &meta,
            ReportScope::WithAccountDetails {
                account_descriptor: BIP84_DESCRIPTOR,
            },
        )
        .unwrap(),
    )
    .unwrap();

    let expected_def = [
        json!({ "rule": "unsupported_psbt_version", "severity": "HOLD", "tampering": false, "expected": [0, 2], "actual": 4 }),
        json!({ "rule": "malformed_psbt", "severity": "REJECT", "tampering": false, "expected": "well_formed_psbt", "actual": { "kind": "bad_field", "map": "input", "key_type": 2 } }),
        json!({ "rule": "malformed_tx", "severity": "REJECT", "tampering": false, "expected": "well_formed_tx", "actual": "bad_witness" }),
        json!({ "rule": "malformed_final_witness", "severity": "REJECT", "tampering": true, "input": 1 }),
        json!({ "rule": "field_for_other_version", "severity": "REJECT", "tampering": false, "expected": "version_matching_psbt_fields" }),
        json!({ "rule": "partly_finalized", "severity": "REJECT", "tampering": false, "expected": "all_or_no_inputs_finalized" }),
        json!({ "rule": "not_finalizable", "severity": "REJECT", "tampering": false, "input": 1, "expected": 1 }),
        json!({ "rule": "not_approved", "severity": "REJECT", "tampering": true, "expected": want_txid }),
        json!({ "rule": "unsupported_script", "severity": "HOLD", "tampering": false, "input": 1, "expected": ["p2wpkh", "p2tr"], "actual": "p2wpkh" }),
        json!({ "rule": "scriptsig_not_empty", "severity": "REJECT", "tampering": true, "input": 1, "expected": 0 }),
        json!({ "rule": "witness_shape", "severity": "REJECT", "tampering": true, "input": 1, "expected": 2 }),
        json!({ "rule": "signature_encoding", "severity": "REJECT", "tampering": true, "input": 1 }),
        json!({ "rule": "high_s", "severity": "REJECT", "tampering": true, "input": 1 }),
        json!({ "rule": "sighash_not_all", "severity": "REJECT", "tampering": true, "input": 1, "expected": [1] }),
        json!({ "rule": "key_not_compressed", "severity": "REJECT", "tampering": true, "input": 1, "fields": ["public_key"] }),
        json!({ "rule": "key_mismatch", "severity": "REJECT", "tampering": true, "input": 1, "fields": ["public_key"] }),
        json!({ "rule": "bad_signature", "severity": "REJECT", "tampering": true, "input": 1 }),
        json!({ "rule": "repeated_nonce", "severity": "REJECT", "tampering": false, "input": 1 }),
        json!({ "rule": "fee_over_cap", "severity": "REJECT", "tampering": false, "expected": 2_820, "actual": 5_000 }),
    ];
    let fs_def = def_v["findings"].as_array().unwrap();
    let fs_acc = acc_v["findings"].as_array().unwrap();
    assert_eq!(fs_def.as_slice(), expected_def.as_slice());
    assert_eq!(
        fs_acc[14],
        json!({ "rule": "key_not_compressed", "severity": "REJECT", "tampering": true, "input": 1, "fields": ["public_key"], "expected": PUBKEY_0_1 })
    );
    assert_eq!(
        fs_acc[15],
        json!({ "rule": "key_mismatch", "severity": "REJECT", "tampering": true, "input": 1, "fields": ["public_key"], "expected": PUBKEY_0_1 })
    );

    // End-to-end check_signed_with_history -> build_signed_report for RepeatedNonce(1).
    let mut ctx_nonce = base_context(Some(80_000));
    ctx_nonce.chain.utxos = vec![
        (op_in0, tx_out_hex(60_000, SCRIPT_0_0)),
        (op_in1, tx_out_hex(50_000, SCRIPT_0_0)),
    ];
    let approved_nonce = Approved::new(&ctx_nonce, &psbt).unwrap();
    let mut past_in = tx_in([0xa1; 32], 0, 0xffff_fffe);
    past_in.witness = vec![
        unhex("304402205cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc0220591c3212c4b527ab8f4a07be9078c9da7d8fe9661304a3ea1c4d9b208394958d01"),
        unhex(PUBKEY_0_0),
    ];
    let past_tx = Tx {
        version: 2,
        inputs: vec![past_in],
        outputs: vec![tx_out_hex(59_000, PAYEE_SCRIPT)],
        locktime: 0,
    };
    let mut signed_cur = utx;
    signed_cur.inputs[0].witness = vec![
        unhex("30440220774ae7f858a9411e5ef4246b70c65aac5649980be5c17891bbec17895da008cb022044a3200b73b2a26ab680b2f4bb68aca88032d664a8fc1a304e6b30f98d84740e01"),
        unhex(PUBKEY_0_0),
    ];
    signed_cur.inputs[1].witness = vec![
        unhex("304402205cbdf0646e5db4eaa398f365f2ea7a0e3d419b7e0330e39ce92bddedcac4f9bc0220102cd53ff7f6d6d9e2d35e89ceb4b4491a0e08f4ac9367891e334a2d1b4819ea01"),
        unhex(PUBKEY_0_0),
    ];
    let past_funding = tx_out_hex(60_000, SCRIPT_0_0);
    let history = [EarlierTx {
        tx: &past_tx,
        funding: vec![Some(&past_funding)],
        confirmed: true,
    }];
    let sc = check_signed_with_history(
        &approved_nonce,
        &signed_cur.serialize(),
        &[],
        Some(&history),
    );
    assert_eq!(sc.findings, vec![SignedFinding::RepeatedNonce(1)]);

    let nonce_rep: Value = serde_json::from_str(
        &build_signed_report(
            &ctx_nonce,
            &approved_nonce,
            &sc.findings,
            &meta,
            ReportScope::Default,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        find_rule(&nonce_rep, "repeated_nonce"),
        &json!({ "rule": "repeated_nonce", "severity": "REJECT", "tampering": false, "input": 1 })
    );
}

#[test]
fn account_form_records_non_null_highest_used_and_mtp_while_default_omits_them() {
    let mut ctx = base_context(Some(40_000));
    ctx.account = bip84_enrollment().account(
        PerChain {
            external: Some(7),
            internal: Some(3),
        },
        PerChain {
            external: 20,
            internal: 20,
        },
    );
    ctx.chain.mtp = 1_464_304_000;
    let funding = prev_tx();
    let (_, psbt) =
        single_funded_tx_and_psbt(&funding, &[(50_000, PAYEE_SCRIPT), (49_000, SCRIPT_1_0)]);

    let def_v = parse_psbt_report(&ctx, &psbt, ReportScope::Default);
    assert!(!def_v.as_object().unwrap().contains_key("highest_used"));
    assert!(!def_v.as_object().unwrap().contains_key("mtp"));

    let acc_v = parse_psbt_report(
        &ctx,
        &psbt,
        ReportScope::WithAccountDetails {
            account_descriptor: BIP84_DESCRIPTOR,
        },
    );
    assert_eq!(
        acc_v["highest_used"],
        json!({ "external": 7, "internal": 3 })
    );
    assert_eq!(acc_v["mtp"], 1_464_304_000u64);
}

/// One payee-level finding lists at most MAX_LISTED (256) payee output indices and
/// counts the rest, so payees times outputs can't make the report grow.
#[test]
fn payee_outputs_list_is_capped() {
    let ctx = base_context(Some(40_000));
    let funding = prev_tx();
    let outs: Vec<(u64, &str)> = vec![(100, PAYEE_SCRIPT); 1_000];
    let (_, psbt) = single_funded_tx_and_psbt(&funding, &outs);
    let got = build_psbt_report(&ctx, &psbt, &mainnet_meta(), ReportScope::Default).unwrap();
    let parsed: Value = serde_json::from_str(&got).unwrap();
    let with_list: Vec<&Value> = parsed["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f.get("payee_outputs").is_some())
        .collect();
    assert!(!with_list.is_empty());
    for f in with_list {
        assert_eq!(f["payee_outputs"].as_array().unwrap().len(), 256);
        assert_eq!(f["payee_outputs"][255], 255);
        assert_eq!(f["payee_outputs_omitted"], 1_000 - 256);
    }
    assert_eq!(parsed["outputs_omitted"], 1_000 - 256);
}
