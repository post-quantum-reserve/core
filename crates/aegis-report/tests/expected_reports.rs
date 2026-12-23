//! Whole-report comparisons against hand-written expected files, determinism
//! checks, and rule coverage for `aegis-report` (`aegis/phone-verifier.md` §7.1).
//!
//! Sources of expected values (none taken from `aegis-report`'s own output):
//! - Enrolled owner account and P2WPKH keys/scripts/addresses: BIP 84 test
//!   vectors (`abandon … about`, master fingerprint `73c5da0a`, path `m/84'/0'/0'`,
//!   receive `0/0` `bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu` =
//!   `0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2`, change `1/0`
//!   `bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el` =
//!   `00143e34985dca6fddc9fb369940e4c7d8e2873f529c`, descriptor
//!   `wpkh([73c5da0a/84'/0'/0']xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)`).
//! - Taproot keys/scripts: BIP 86 test vectors (`xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ`,
//!   receive `0/0` script `5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c`,
//!   change `1/0` script `5120882d74e5d0572d5a816cef0041a96b6c1de832f6f9676d9605c44d5e9a97d3dc`).
//! - Enrolled payee and unknown recipient addresses: BIP 173 test vectors
//!   (`bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4` =
//!   `0014751e76e8199196d454941c45d1b3a323f1433bd6`, and P2WSH
//!   `bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3` =
//!   `00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262`).
//! - Chain tip: Bitcoin mainnet block 413,567 header (from
//!   `crates/aegis-chain/tests/data/block413567_proofs.json`):
//!   `SHA256d(0400000011cec5c6...03b95f7e)` =
//!   `0000000000000000025aff8be8a55df8f89c77296db6198f272d6577325d4069`,
//!   header timestamp `0x57478db3` = `1_464_307_123`.
//! - Unsigned transaction serializations and SHA-256d txids: computed
//!   independently from the Bitcoin non-witness wire format with Python's
//!   `hashlib.sha256` (`prev_txid` =
//!   `4db5fc92d632e1234822f17eed69535236f24e26720e38846bf8283ec3c6bec8`).
//! - Nominal virtual size and fee cap (`fee_over_cap.json`): by BIP 141 and
//!   `phone-verifier.md` §5.2 hand arithmetic, 1 P2WPKH input + 2 P2WPKH (22 B)
//!   outputs has base size `4 + 1 + 41 + 1 + 31 + 31 + 4 = 113` B, nominal
//!   witness `2 + (1 + 1 + 71 + 1 + 33) = 109` B, weight `4 * 113 + 109 = 561`,
//!   `vsize = ceil(561 / 4) = 141` vB, so at `20` sat/vB (`fee_cap = 10_000`)
//!   the limit is `min(20 * 141, 10_000) = 2_820` sats against the actual fee
//!   `100_000 - (50_000 + 45_000) = 5_000` sats.

use aegis_check::address::Network;
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::psbt::{decode, DecodeResult, Malformed, Map};
use aegis_check::relay::{write_psbt_v0, Field};
use aegis_check::rules::{
    Chain, ChainState, Context, GlobalKey, HoldRecord, Input, InputKey, Intended, OutPoint, Output,
    OutputKey, Payee, PerChain, PrevTx, Psbt, Rules, ScriptKind, TxOut, DAY, MAX_MONEY,
};
use aegis_check::signed::{check_signed, Approved, SignedFinding};
use aegis_check::tx::{write_txout, ParseError, Tx, TxIn};
use aegis_report::{
    build_psbt_report, build_signed_report, ChainTip, ReportError, ReportMeta, ReportScope, FORMAT,
    FORMAT_VERSION, NOTICE,
};
use serde_json::Value;

const H: u32 = 0x8000_0000;
const BLOCK_413567_TIME: u64 = 1_464_307_123;
const REPORT_DATE: u64 = 1_464_307_200;
const BIP84_DESCRIPTOR: &str = "wpkh([73c5da0a/84'/0'/0']xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)";

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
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

fn prev_tx() -> Tx {
    Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: [0x11; 32],
                vout: 0,
            },
            script_sig: Vec::new(),
            sequence: 0xffff_ffff,
            witness: Vec::new(),
        }],
        outputs: vec![TxOut {
            value: 100_000,
            script: unhex("0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2"),
        }],
        locktime: 0,
    }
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
            scripts: vec![unhex("0014751e76e8199196d454941c45d1b3a323f1433bd6")],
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

#[test]
fn report_matches_expected_unknown_output_file() {
    let ctx = base_context(Some(80_000));
    let funding = prev_tx();
    let utx = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: funding.txid(),
                vout: 0,
            },
            script_sig: Vec::new(),
            sequence: 0xffff_fffe,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: 40_000,
                // BIP 173 P2WSH test vector (not enrolled, not owner).
                script: unhex(
                    "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
                ),
            },
            TxOut {
                value: 59_000,
                script: unhex("00143e34985dca6fddc9fb369940e4c7d8e2873f529c"),
            },
        ],
        locktime: 0,
    };
    let psbt = decode_v0(&utx, &[vec![nwu_field(&funding)]], &[vec![], vec![]]);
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
    let utx = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: funding.txid(),
                vout: 0,
            },
            script_sig: Vec::new(),
            sequence: 0xffff_fffe,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: 50_000,
                script: unhex("0014751e76e8199196d454941c45d1b3a323f1433bd6"),
            },
            TxOut {
                value: 45_000,
                script: unhex("00143e34985dca6fddc9fb369940e4c7d8e2873f529c"),
            },
        ],
        locktime: 0,
    };
    let psbt = decode_v0(&utx, &[vec![nwu_field(&funding)]], &[vec![], vec![]]);
    let meta = mainnet_meta();

    let got = build_psbt_report(&ctx, &psbt, &meta, ReportScope::Default).unwrap();
    serde_json::from_str::<Value>(&got).expect("valid JSON");
    assert_eq!(got, include_str!("data/fee_over_cap.json"));
}

#[test]
fn report_matches_expected_payee_cap_default_and_account_files() {
    let ctx = base_context(Some(40_000));
    let funding = prev_tx();
    let utx = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: funding.txid(),
                vout: 0,
            },
            script_sig: Vec::new(),
            sequence: 0xffff_fffe,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: 50_000,
                script: unhex("0014751e76e8199196d454941c45d1b3a323f1433bd6"),
            },
            TxOut {
                value: 49_000,
                script: unhex("00143e34985dca6fddc9fb369940e4c7d8e2873f529c"),
            },
        ],
        locktime: 0,
    };
    let psbt = decode_v0(&utx, &[vec![nwu_field(&funding)]], &[vec![], vec![]]);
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
            TxIn {
                prevout: OutPoint {
                    txid: [0x22; 32],
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffe,
                witness: Vec::new(),
            },
            TxIn {
                prevout: OutPoint {
                    txid: [0x33; 32],
                    vout: 1,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffe,
                witness: Vec::new(),
            },
        ],
        outputs: vec![
            TxOut {
                value: 50_000,
                script: unhex("0014751e76e8199196d454941c45d1b3a323f1433bd6"),
            },
            TxOut {
                value: 74_000,
                script: unhex("00143e34985dca6fddc9fb369940e4c7d8e2873f529c"),
            },
        ],
        locktime: 0,
    };
    let claimed = TxOut {
        value: 75_000,
        script: unhex("0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2"),
    };
    let psbt = decode_v0(&utx, &[vec![wu_field(&claimed)], vec![]], &[vec![], vec![]]);
    let meta = mainnet_meta();

    let got = build_psbt_report(&ctx, &psbt, &meta, ReportScope::Default).unwrap();
    serde_json::from_str::<Value>(&got).expect("valid JSON");
    assert_eq!(got, include_str!("data/missing_funding.json"));
}

#[test]
fn report_matches_expected_refused_signer_file() {
    let ctx = base_context(Some(80_000));
    let funding = prev_tx();
    let utx = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: funding.txid(),
                vout: 0,
            },
            script_sig: Vec::new(),
            sequence: 0xffff_fffe,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: 50_000,
                script: unhex("0014751e76e8199196d454941c45d1b3a323f1433bd6"),
            },
            TxOut {
                value: 49_000,
                script: unhex("00143e34985dca6fddc9fb369940e4c7d8e2873f529c"),
            },
        ],
        locktime: 0,
    };
    let psbt = decode_v0(&utx, &[vec![nwu_field(&funding)]], &[vec![], vec![]]);
    let approved = Approved::new(&ctx, &psbt).expect("valid payment matches before signing");

    // Signer returns a witness with a valid-shape strict-DER signature (R=1, S=1,
    // SIGHASH_ALL=0x01) and the real BIP 84 0/0 compressed pubkey, which fails
    // ECDSA verification with `BadSignature(0)`.
    let mut bad_signed = utx.clone();
    bad_signed.inputs[0].witness = vec![
        unhex("300602010102010101"),
        unhex("0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c"),
    ];
    let check = check_signed(&approved, &bad_signed.serialize());
    assert_eq!(check.findings, vec![SignedFinding::BadSignature(0)]);

    let meta = mainnet_meta();
    let got = build_signed_report(
        &ctx,
        &approved,
        &check.findings,
        &meta,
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
    let utx = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: funding.txid(),
                vout: 0,
            },
            script_sig: Vec::new(),
            sequence: 0xffff_fffe,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: 50_000,
                script: unhex("0014751e76e8199196d454941c45d1b3a323f1433bd6"),
            },
            TxOut {
                value: 49_000,
                script: unhex("00143e34985dca6fddc9fb369940e4c7d8e2873f529c"),
            },
        ],
        locktime: 0,
    };
    let psbt = decode_v0(&utx, &[vec![nwu_field(&funding)]], &[vec![], vec![]]);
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
    let p2tr_in_0 = unhex("5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c");
    let p2tr_chg_0 = unhex("5120882d74e5d0572d5a816cef0041a96b6c1de832f6f9676d9605c44d5e9a97d3dc");
    let utx = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: [0x44; 32],
                vout: 0,
            },
            script_sig: Vec::new(),
            sequence: 0xffff_fffe,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: 50_000,
                script: unhex("0014751e76e8199196d454941c45d1b3a323f1433bd6"),
            },
            TxOut {
                value: 49_000,
                script: p2tr_chg_0,
            },
        ],
        locktime: 0,
    };
    let claimed = TxOut {
        value: 100_000,
        script: p2tr_in_0.clone(),
    };
    let psbt = decode_v0(&utx, &[vec![wu_field(&claimed)]], &[vec![], vec![]]);
    let meta = mainnet_meta();

    let pre: Value =
        serde_json::from_str(&build_psbt_report(&ctx, &psbt, &meta, ReportScope::Default).unwrap())
            .unwrap();
    assert_eq!(pre["format"], FORMAT);
    assert_eq!(pre["format_version"], FORMAT_VERSION);
    assert_eq!(pre["notice"], NOTICE);
    assert_eq!(pre["inputs"][0]["amount"], 100_000);
    assert_eq!(pre["inputs"][0]["verified"], false);

    // Post-sign Taproot report without chain.utxos also stays verified: false;
    // once chain.utxos verifies the UTXO, verified flips to true.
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

#[test]
fn remaining_pre_sign_and_post_sign_findings_include_expected_and_actual() {
    let mut ctx = base_context(Some(80_000));
    ctx.rules.allow_rbf = false;
    ctx.rules.payment_cap = 30_000;
    ctx.rules.day_cap = 35_000;
    ctx.rules.month_cap = 40_000;
    ctx.payees[0].enrolled_at = REPORT_DATE - 100; // Still cooling off (< 86,400 s).
    ctx.payees[0].day_cap = Some(25_000);
    ctx.payees[0].month_cap = Some(30_000);
    ctx.intended = Some(Intended {
        payee: "River Tea House".into(),
        amount: 20_000,
        script: Some(unhex("0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2")),
    });

    let dup_op = OutPoint {
        txid: [0x55; 32],
        vout: 0,
    };
    let utx = Tx {
        version: 1,
        inputs: vec![
            TxIn {
                prevout: dup_op,
                script_sig: Vec::new(),
                sequence: 5, // signals RBF + unmatured relative lock
                witness: Vec::new(),
            },
            TxIn {
                prevout: dup_op,
                script_sig: Vec::new(),
                sequence: 0x0040_0001, // time-based relative lock
                witness: Vec::new(),
            },
        ],
        outputs: vec![
            TxOut {
                value: 50_000,
                script: unhex("0014751e76e8199196d454941c45d1b3a323f1433bd6"),
            },
            TxOut {
                value: 200, // below P2WPKH dust limit 294
                script: unhex("00143e34985dca6fddc9fb369940e4c7d8e2873f529c"),
            },
            TxOut {
                value: 0,
                script: vec![0x6a, 0x02, 0xaa, 0xbb], // OP_RETURN
            },
        ],
        locktime: 500_000_001,
    };
    ctx.chain.utxos.push((
        dup_op,
        TxOut {
            value: 100_000,
            script: unhex("0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2"),
        },
    ));
    let psbt = Psbt {
        psbt_version: 3,
        global_keys: vec![GlobalKey::Other(99)],
        txid: utx.txid(),
        tx_version: utx.version,
        locktime: utx.locktime,
        inputs: utx
            .inputs
            .iter()
            .map(|i| Input {
                prevout: i.prevout,
                sequence: i.sequence,
                keys: vec![InputKey::Other(77)],
                non_witness_utxo: None,
                witness_utxo: None,
                sighash: Some(2),
                derivations: Vec::new(),
                tap_internal_key: None,
            })
            .collect(),
        outputs: utx
            .outputs
            .iter()
            .map(|o| Output {
                txout: o.clone(),
                keys: vec![OutputKey::Other(88)],
                derivations: Vec::new(),
                tap_internal_key: None,
            })
            .collect(),
    };
    ctx.hold = Some(HoldRecord {
        txid: psbt.txid,
        confirmed_at: BLOCK_413567_TIME - 10,
        tip_at_confirm: 413_567,
        caps: vec![(aegis_check::rules::CapKind::Payment, 30_000)],
    });

    let meta = mainnet_meta();
    let v: Value =
        serde_json::from_str(&build_psbt_report(&ctx, &psbt, &meta, ReportScope::Default).unwrap())
            .unwrap();
    let rules: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    for expected_rule in [
        "unsupported_psbt_version",
        "global_key_not_allowed",
        "version_not_two",
        "locktime_not_allowed",
        "rbf_not_allowed",
        "hold_not_released",
        "intended_amount_mismatch",
        "intended_script_mismatch",
        "duplicate_input",
        "payee_day_cap_exceeded",
        "payee_month_cap_exceeded",
        "input_key_not_allowed",
        "sighash_not_allowed",
        "relative_lock_age",
        "relative_timelock",
        "payee_cooling_off",
        "output_key_not_allowed",
        "dust_output",
        "non_standard_output",
        "payment_cap_exceeded",
        "day_cap_exceeded",
        "month_cap_exceeded",
    ] {
        assert!(
            rules.contains(&expected_rule),
            "missing finding {expected_rule} in {rules:?}"
        );
    }

    // Verify duplicate_input findings carry distinct input indices 0 and 1.
    let dup_indices: Vec<u64> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "duplicate_input")
        .map(|f| f["input"].as_u64().unwrap())
        .collect();
    assert_eq!(dup_indices, vec![0, 1]);

    // Exercise all SignedFinding variants and verify clean JSON without Debug formatting.
    let funding_tx = prev_tx();
    let clean_tx = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: funding_tx.txid(),
                vout: 0,
            },
            script_sig: Vec::new(),
            sequence: 0xffff_fffe,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: 50_000,
                script: unhex("0014751e76e8199196d454941c45d1b3a323f1433bd6"),
            },
            TxOut {
                value: 49_000,
                script: unhex("00143e34985dca6fddc9fb369940e4c7d8e2873f529c"),
            },
        ],
        locktime: 0,
    };
    let clean_ctx = base_context(Some(80_000));
    let clean_psbt = decode_v0(
        &clean_tx,
        &[vec![nwu_field(&funding_tx)]],
        &[vec![], vec![]],
    );
    let approved = Approved::new(&clean_ctx, &clean_psbt).unwrap();
    let all_signed_findings = [
        SignedFinding::UnsupportedPsbtVersion(4),
        SignedFinding::MalformedPsbt(Malformed::BadField(Map::Input, 2)),
        SignedFinding::MalformedPsbt(Malformed::Parse(ParseError::Truncated)),
        SignedFinding::MalformedTx(ParseError::BadWitness),
        SignedFinding::MalformedFinalWitness(0),
        SignedFinding::FieldForOtherVersion,
        SignedFinding::PartlyFinalized,
        SignedFinding::NotFinalizable(0),
        SignedFinding::NotApproved,
        SignedFinding::UnsupportedScript(0),
        SignedFinding::ScriptSigNotEmpty(0),
        SignedFinding::WitnessShape(0),
        SignedFinding::SignatureEncoding(0),
        SignedFinding::HighS(0),
        SignedFinding::SighashNotAll(0),
        SignedFinding::KeyNotCompressed(0),
        SignedFinding::KeyMismatch(0),
        SignedFinding::BadSignature(0),
        SignedFinding::RepeatedNonce(0),
        SignedFinding::FeeOverCap {
            fee: 5_000,
            cap: 2_820,
        },
    ];
    let signed_json = build_signed_report(
        &clean_ctx,
        &approved,
        &all_signed_findings,
        &meta,
        ReportScope::Default,
    )
    .unwrap();
    let parsed_signed: Value = serde_json::from_str(&signed_json).unwrap();
    assert_eq!(
        parsed_signed["findings"].as_array().unwrap().len(),
        all_signed_findings.len()
    );
}

#[test]
fn remaining_fourteen_pre_sign_finding_variants_all_serialize_cleanly() {
    let meta = mainnet_meta();
    let enroll = bip84_enrollment();
    let ext_1_script = enroll.derive(Chain::External, 1).unwrap().script;
    let int_0_script = enroll.derive(Chain::Internal, 0).unwrap().script;
    let int_1_script = enroll.derive(Chain::Internal, 1).unwrap().script;

    // 1. UnsupportedAccount, WindowTooLarge, StaleChainData, StaleTip, NoInputs, NoOutputs.
    let mut empty_ctx = base_context(Some(80_000));
    empty_ctx.account.kind = ScriptKind::P2sh;
    empty_ctx.account.window.external = 1_001;
    empty_ctx.now = BLOCK_413567_TIME + DAY + 1;
    let empty_psbt = Psbt {
        psbt_version: 0,
        global_keys: vec![GlobalKey::UnsignedTx],
        txid: [0x60; 32],
        tx_version: 2,
        locktime: 413_567, // nonzero so StaleTip triggers too
        inputs: Vec::new(),
        outputs: Vec::new(),
    };
    let v_empty: Value = serde_json::from_str(
        &build_psbt_report(&empty_ctx, &empty_psbt, &meta, ReportScope::Default).unwrap(),
    )
    .unwrap();
    let empty_rules: Vec<&str> = v_empty["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    for r in [
        "unsupported_account",
        "window_too_large",
        "stale_chain_data",
        "stale_tip",
        "no_inputs",
        "no_outputs",
    ] {
        assert!(empty_rules.contains(&r), "missing {r} in {empty_rules:?}");
    }

    // 2. PrevTxMismatch, PrevIndexMissing, FundingConflict, InputNotOwned,
    //    block-based RelativeTimelock, SelfInPayment, SplitChange, OutputsExceedInputs.
    let mut ctx = base_context(Some(80_000));
    let op_mismatch = OutPoint {
        txid: [0x71; 32],
        vout: 0,
    };
    let op_missing_vout = OutPoint {
        txid: [0x72; 32],
        vout: 2,
    };
    let op_conflict = OutPoint {
        txid: [0x73; 32],
        vout: 0,
    };
    ctx.chain.utxos.push((
        op_conflict,
        TxOut {
            value: 50_000,
            // Foreign script -> triggers InputNotOwned too!
            script: unhex("0014751e76e8199196d454941c45d1b3a323f1433bd6"),
        },
    ));
    ctx.chain.utxos.push((
        op_mismatch,
        TxOut {
            value: 30_000,
            script: unhex("0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2"),
        },
    ));
    ctx.chain.utxos.push((
        op_missing_vout,
        TxOut {
            value: 20_000,
            script: unhex("0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2"),
        },
    ));
    ctx.chain.confirmations.push((op_conflict, 4));

    let psbt_multi = Psbt {
        psbt_version: 0,
        global_keys: vec![GlobalKey::UnsignedTx],
        txid: [0x74; 32],
        tx_version: 2,
        locktime: 0,
        inputs: vec![
            Input {
                prevout: op_mismatch,
                sequence: 0xffff_fffe,
                keys: vec![InputKey::NonWitnessUtxo],
                non_witness_utxo: Some(PrevTx {
                    txid: [0x99; 32], // wrong txid
                    outputs: vec![TxOut {
                        value: 30_000,
                        script: unhex("0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2"),
                    }],
                }),
                witness_utxo: None,
                sighash: None,
                derivations: Vec::new(),
                tap_internal_key: None,
            },
            Input {
                prevout: op_missing_vout,
                sequence: 0xffff_fffe,
                keys: vec![InputKey::NonWitnessUtxo],
                non_witness_utxo: Some(PrevTx {
                    txid: [0x72; 32],
                    outputs: vec![TxOut {
                        value: 20_000,
                        script: unhex("0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2"),
                    }], // only 1 output, vout 2 is missing
                }),
                witness_utxo: None,
                sighash: None,
                derivations: Vec::new(),
                tap_internal_key: None,
            },
            Input {
                prevout: op_conflict,
                sequence: 10, // needs 10 blocks, chain has 4 -> RelativeTimelock
                keys: vec![InputKey::WitnessUtxo],
                non_witness_utxo: None,
                witness_utxo: Some(TxOut {
                    value: 99_000, // conflicts with chain.utxos 50,000
                    script: unhex("0014751e76e8199196d454941c45d1b3a323f1433bd6"),
                }),
                sighash: None,
                derivations: Vec::new(),
                tap_internal_key: None,
            },
        ],
        outputs: vec![
            // Payee output
            Output {
                txout: TxOut {
                    value: 50_000,
                    script: unhex("0014751e76e8199196d454941c45d1b3a323f1433bd6"),
                },
                keys: Vec::new(),
                derivations: Vec::new(),
                tap_internal_key: None,
            },
            // Self output inside a payee payment -> SelfInPayment
            Output {
                txout: TxOut {
                    value: 30_000,
                    script: ext_1_script,
                },
                keys: Vec::new(),
                derivations: Vec::new(),
                tap_internal_key: None,
            },
            // Two change outputs -> SplitChange, and sum(outputs) = 110,000 > sum(inputs) = 100,000 -> OutputsExceedInputs
            Output {
                txout: TxOut {
                    value: 15_000,
                    script: int_0_script.clone(),
                },
                keys: Vec::new(),
                derivations: Vec::new(),
                tap_internal_key: None,
            },
            Output {
                txout: TxOut {
                    value: 15_000,
                    script: int_1_script,
                },
                keys: Vec::new(),
                derivations: Vec::new(),
                tap_internal_key: None,
            },
        ],
    };
    let v_multi: Value = serde_json::from_str(
        &build_psbt_report(&ctx, &psbt_multi, &meta, ReportScope::Default).unwrap(),
    )
    .unwrap();
    let multi_rules: Vec<&str> = v_multi["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    for r in [
        "split_change",
        "prev_tx_mismatch",
        "prev_index_missing",
        "funding_conflict",
        "input_not_owned",
        "relative_timelock",
        "self_in_payment",
        "outputs_exceed_inputs",
    ] {
        assert!(multi_rules.contains(&r), "missing {r} in {multi_rules:?}");
    }

    // 3. AmountOutOfRange (output above MAX_MONEY = 2,100,000,000,000,000 sats).
    let psbt_range = Psbt {
        psbt_version: 0,
        global_keys: vec![GlobalKey::UnsignedTx],
        txid: [0x75; 32],
        tx_version: 2,
        locktime: 0,
        inputs: vec![Input {
            prevout: op_mismatch,
            sequence: 0xffff_fffe,
            keys: Vec::new(),
            non_witness_utxo: None,
            witness_utxo: None,
            sighash: None,
            derivations: Vec::new(),
            tap_internal_key: None,
        }],
        outputs: vec![Output {
            txout: TxOut {
                value: (MAX_MONEY as u64) + 1,
                script: int_0_script,
            },
            keys: Vec::new(),
            derivations: Vec::new(),
            tap_internal_key: None,
        }],
    };
    let v_range: Value = serde_json::from_str(
        &build_psbt_report(&ctx, &psbt_range, &meta, ReportScope::Default).unwrap(),
    )
    .unwrap();
    let range_finding = v_range["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "amount_out_of_range")
        .expect("amount_out_of_range must fire");
    assert_eq!(range_finding["expected"], 2_100_000_000_000_000u64);
    assert_eq!(range_finding["actual"], 2_100_000_000_000_001u64);
}
