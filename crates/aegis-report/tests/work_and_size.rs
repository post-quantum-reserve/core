//! Near-linear work and report-size bounds on hostile payments for both
//! `build_psbt_report` and `build_signed_report` (`L-261222-ot7p`, #438).

use aegis_check::address::Network;
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::rules::{
    ChainState, Context, GlobalKey, Input, OutPoint, Output, Payee, PerChain, PrevTx, Psbt, Rules,
    ScriptKind, TxOut, DAY,
};
use aegis_check::signed::{Approved, SignedFinding};
use aegis_check::tx::{Tx, TxIn};
use aegis_report::{
    build_psbt_report, build_signed_report, ChainTip, ReportMeta, ReportScope, MAX_LISTED,
};
use serde_json::Value;

work_harness::count_allocations!();

const H: u32 = 0x8000_0000;
const NOW: u64 = 1_800_050_000;
const MTP: u64 = 1_800_049_000;
const DESCRIPTOR: &str = "wpkh([73c5da0a/84'/0'/0']xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)";

const OWNER_0_0_SCRIPT: [u8; 22] = [
    0x00, 0x14, 0xc0, 0xce, 0xbc, 0xd6, 0xc3, 0xd3, 0xca, 0x8c, 0x75, 0xdc, 0x5e, 0xc6, 0x2e, 0xbe,
    0x55, 0x33, 0x0e, 0xf9, 0x10, 0xe2,
];
const PAYEE_SCRIPT: [u8; 22] = [
    0x00, 0x14, 0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94, 0x1c, 0x45, 0xd1, 0xb3,
    0xa3, 0x23, 0xf1, 0x43, 0x3b, 0xd6,
];

fn meta() -> ReportMeta<'static> {
    ReportMeta {
        app_version: "0.1.0",
        network: Network::Mainnet,
        date: NOW,
        chain_tip: ChainTip {
            height: 880_000,
            hash: [0x11; 32],
            time: MTP,
        },
    }
}

fn cooling_context() -> Context {
    let enrollment = Enrollment {
        kind: ScriptKind::P2wpkh,
        xpub: Xpub::parse("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs").unwrap(),
        fingerprint: [0x73, 0xc5, 0xda, 0x0a],
        account_path: vec![84 + H, H, H],
    };
    let account = enrollment.account(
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
        now: NOW,
        account,
        payees: vec![Payee {
            name: "Cooling Payee".into(),
            scripts: vec![PAYEE_SCRIPT.to_vec()],
            // Enrolled 100 s ago: cooling_end = NOW - 100 + 86_400 > MTP, so still cooling off.
            enrolled_at: NOW - 100,
            cooling_off: DAY,
            cap: Some(500_000_000),
            day_cap: Some(500_000_000),
            month_cap: Some(500_000_000),
        }],
        rules: Rules {
            fee_rate_cap: 50,
            fee_cap: 50_000_000,
            payment_cap: 500_000_000,
            day_cap: 500_000_000,
            month_cap: 500_000_000,
            allow_rbf: true,
        },
        history: Vec::new(),
        chain: ChainState {
            tip: 880_000,
            synced_at: NOW - 10,
            utxos: vec![(
                OutPoint {
                    txid: [0x22; 32],
                    vout: 0,
                },
                TxOut {
                    value: 100_000_000,
                    script: OWNER_0_0_SCRIPT.to_vec(),
                },
            )],
            used: Vec::new(),
            reserved: Vec::new(),
            confirmations: Vec::new(),
            mtp: MTP,
        },
        intended: None,
        hold: None,
    }
}

fn unknown_p2wpkh(i: u32) -> Vec<u8> {
    let mut s = vec![0x00, 0x14];
    s.extend_from_slice(&[0xee; 16]);
    s.extend_from_slice(&i.to_be_bytes());
    s
}

fn verified_owner_input(txid: [u8; 32], vout: u32, value: u64) -> Input {
    let mut outputs = vec![
        TxOut {
            value: 0,
            script: Vec::new(),
        };
        vout as usize
    ];
    outputs.push(TxOut {
        value,
        script: OWNER_0_0_SCRIPT.to_vec(),
    });
    Input {
        prevout: OutPoint { txid, vout },
        sequence: 0xffff_fffe,
        keys: Vec::new(),
        non_witness_utxo: Some(PrevTx { txid, outputs }),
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

fn psbt_with(inputs: Vec<Input>, outputs: Vec<Output>) -> Psbt {
    Psbt {
        psbt_version: 0,
        global_keys: vec![GlobalKey::UnsignedTx],
        txid: [0x33; 32],
        tx_version: 2,
        locktime: 0,
        inputs,
        outputs,
    }
}

// ---------------------------------------------------------------- build_psbt_report scaling & size

#[test]
fn psbt_report_is_near_linear_for_many_cooling_off_payee_outputs() {
    let ctx = cooling_context();
    let meta = meta();
    let out = plain_output(1_000, PAYEE_SCRIPT.to_vec());

    let build = |k: usize| {
        let input = verified_owner_input([0x23; 32], 0, k as u64 * 1_000 + 1_000);
        psbt_with(vec![input], vec![out.clone(); k])
    };
    work_harness::assert_near_linear(
        "build_psbt_report cooling-off payee outputs",
        250,
        build,
        |p| {
            let report = build_psbt_report(&ctx, p, &meta, ReportScope::Default).unwrap();
            assert!(report.contains("\"decision\": \"WAIT\""));
            assert!(report.contains("\"rule\": \"payee_cooling_off\""));
            assert!(!report.contains("\"payee_outputs\""));
            assert!(report.len() > p.outputs.len().min(MAX_LISTED) * 150);
        },
    );
}

#[test]
fn psbt_report_is_near_linear_for_many_unknown_outputs() {
    let ctx = cooling_context();
    let meta = meta();
    let input = verified_owner_input([0x23; 32], 0, 100_000_000);

    let build = |k: usize| {
        let outputs = (0..k as u32)
            .map(|i| plain_output(1_000, unknown_p2wpkh(i)))
            .collect();
        psbt_with(vec![input.clone()], outputs)
    };
    work_harness::assert_near_linear("build_psbt_report unknown outputs", 250, build, |p| {
        let report = build_psbt_report(&ctx, p, &meta, ReportScope::Default).unwrap();
        assert!(report.contains("\"decision\": \"REJECT\""));
        assert!(report.contains("\"rule\": \"unknown_output\""));
        assert!(report.len() > p.outputs.len().min(MAX_LISTED) * 150);
    });
}

#[test]
fn psbt_report_is_near_linear_for_many_inputs() {
    let mut ctx = cooling_context();
    // Clear chain.utxos so `aegis-check` resolves each input locally without scanning
    // chain UTXOs; all k inputs raise `FundingMissing` and inputs 0 and k-1 raise
    // `DuplicateInput`.
    ctx.chain.utxos.clear();
    let meta = meta();
    let out = plain_output(50_000, PAYEE_SCRIPT.to_vec());

    let build = |k: usize| {
        let mut inputs: Vec<Input> = (0..k as u32)
            .map(|i| {
                let mut txid = [0x44; 32];
                txid[0..4].copy_from_slice(&i.to_le_bytes());
                Input {
                    prevout: OutPoint { txid, vout: 0 },
                    sequence: 0xffff_fffe,
                    keys: Vec::new(),
                    non_witness_utxo: None,
                    witness_utxo: Some(TxOut {
                        value: 10_000,
                        script: OWNER_0_0_SCRIPT.to_vec(),
                    }),
                    sighash: None,
                    derivations: Vec::new(),
                    tap_internal_key: None,
                }
            })
            .collect();
        if k > 1 {
            inputs[k - 1].prevout = inputs[0].prevout;
        }
        psbt_with(inputs, vec![out.clone()])
    };
    work_harness::assert_near_linear("build_psbt_report many inputs", 250, build, |p| {
        let report = build_psbt_report(&ctx, p, &meta, ReportScope::Default).unwrap();
        assert!(report.contains("\"rule\": \"funding_missing\""));
        assert!(report.contains("\"rule\": \"duplicate_input\""));
        assert!(report.len() > p.inputs.len().min(MAX_LISTED) * 150);
    });
}

#[test]
fn four_thousand_cooling_off_payee_outputs_report_is_under_5_mb() {
    let ctx = cooling_context();
    let meta = meta();
    let input = verified_owner_input([0x23; 32], 0, 4_000 * 1_000 + 1_000);
    let out = plain_output(1_000, PAYEE_SCRIPT.to_vec());
    let psbt = psbt_with(vec![input], vec![out; 4_000]);

    let default_report = build_psbt_report(&ctx, &psbt, &meta, ReportScope::Default).unwrap();
    assert!(
        default_report.len() < 5_000_000,
        "4,000-output default report was {} bytes (>= 5 MB)",
        default_report.len()
    );
    let parsed: Value = serde_json::from_str(&default_report).unwrap();
    let findings = parsed["findings"].as_array().unwrap();
    // Only the first MAX_LISTED (256) findings and outputs are listed; the rest are counted.
    assert_eq!(findings.len(), 256);
    assert_eq!(parsed["findings_omitted"], 4_000 - 256);
    assert_eq!(parsed["outputs"].as_array().unwrap().len(), 256);
    assert_eq!(parsed["outputs_omitted"], 4_000 - 256);
    assert_eq!(parsed["inputs_omitted"], 0);
    assert_eq!(findings[0]["rule"], "payee_cooling_off");
    assert_eq!(findings[0]["output"], 0);
    assert!(!findings[0]
        .as_object()
        .unwrap()
        .contains_key("payee_outputs"));
    assert_eq!(findings[255]["rule"], "payee_cooling_off");
    assert_eq!(findings[255]["output"], 255);
    assert!(!findings[255]
        .as_object()
        .unwrap()
        .contains_key("payee_outputs"));

    let account_report = build_psbt_report(
        &ctx,
        &psbt,
        &meta,
        ReportScope::WithAccountDetails {
            account_descriptor: DESCRIPTOR,
        },
    )
    .unwrap();
    assert!(
        account_report.len() < 5_000_000,
        "4,000-output account report was {} bytes (>= 5 MB)",
        account_report.len()
    );
}

// ---------------------------------------------------------------- build_signed_report scaling

#[test]
fn signed_report_is_near_linear_for_many_cooling_off_payee_outputs() {
    let ctx = cooling_context();
    let meta = meta();
    let findings = [SignedFinding::NotApproved];

    let build = |k: usize| {
        let tx = Tx {
            version: 2,
            inputs: vec![TxIn {
                prevout: OutPoint {
                    txid: [0x22; 32],
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffe,
                witness: Vec::new(),
            }],
            outputs: vec![
                TxOut {
                    value: 1_000,
                    script: PAYEE_SCRIPT.to_vec(),
                };
                k
            ],
            locktime: 0,
        };
        let funding = vec![TxOut {
            value: 100_000_000,
            script: OWNER_0_0_SCRIPT.to_vec(),
        }];
        Approved::from_parts(tx, funding, 50_000_000).unwrap()
    };
    work_harness::assert_near_linear(
        "build_signed_report cooling-off payee outputs",
        250,
        build,
        |approved| {
            let report =
                build_signed_report(&ctx, approved, &findings, &meta, ReportScope::Default)
                    .unwrap();
            assert!(report.contains("\"stage\": \"signed_return\""));
            assert!(report.contains("\"class\": \"payee\""));
            assert!(report.len() > approved.tx().outputs.len().min(MAX_LISTED) * 150);
        },
    );
}

#[test]
fn signed_report_is_near_linear_for_many_unknown_outputs() {
    let ctx = cooling_context();
    let meta = meta();
    let findings = [SignedFinding::NotApproved];

    let build = |k: usize| {
        let outputs = (0..k as u32)
            .map(|i| TxOut {
                value: 1_000,
                script: unknown_p2wpkh(i),
            })
            .collect();
        let tx = Tx {
            version: 2,
            inputs: vec![TxIn {
                prevout: OutPoint {
                    txid: [0x22; 32],
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffe,
                witness: Vec::new(),
            }],
            outputs,
            locktime: 0,
        };
        let funding = vec![TxOut {
            value: 100_000_000,
            script: OWNER_0_0_SCRIPT.to_vec(),
        }];
        Approved::from_parts(tx, funding, 50_000_000).unwrap()
    };
    work_harness::assert_near_linear(
        "build_signed_report unknown outputs",
        250,
        build,
        |approved| {
            let report =
                build_signed_report(&ctx, approved, &findings, &meta, ReportScope::Default)
                    .unwrap();
            assert!(report.contains("\"stage\": \"signed_return\""));
            assert!(report.contains("\"class\": \"unknown\""));
            assert!(report.len() > approved.tx().outputs.len().min(MAX_LISTED) * 150);
        },
    );
}

#[test]
fn signed_report_is_near_linear_for_many_inputs() {
    let ctx = cooling_context();
    let meta = meta();

    let build = |k: usize| {
        let inputs: Vec<TxIn> = (0..k as u32)
            .map(|i| {
                let mut txid = [0x55; 32];
                txid[0..4].copy_from_slice(&i.to_le_bytes());
                TxIn {
                    prevout: OutPoint { txid, vout: 0 },
                    script_sig: Vec::new(),
                    sequence: 0xffff_fffe,
                    witness: Vec::new(),
                }
            })
            .collect();
        let funding = vec![
            TxOut {
                value: 10_000,
                script: OWNER_0_0_SCRIPT.to_vec(),
            };
            k
        ];
        let tx = Tx {
            version: 2,
            inputs,
            outputs: vec![TxOut {
                value: 5_000,
                script: PAYEE_SCRIPT.to_vec(),
            }],
            locktime: 0,
        };
        let approved = Approved::from_parts(tx, funding, 50_000_000).unwrap();
        let findings: Vec<SignedFinding> = (0..k).map(SignedFinding::BadSignature).collect();
        (approved, findings)
    };
    work_harness::assert_near_linear(
        "build_signed_report many inputs",
        250,
        build,
        |(approved, findings)| {
            let report = build_signed_report(
                &ctx,
                approved,
                findings,
                &meta,
                ReportScope::WithAccountDetails {
                    account_descriptor: DESCRIPTOR,
                },
            )
            .unwrap();
            assert!(report.contains("\"rule\": \"bad_signature\""));
            assert!(report.len() > approved.tx().inputs.len().min(MAX_LISTED) * 150);
        },
    );
}

// ---------------------------------------------------------------- absolute size at the scanner's limit

/// `aegis_qr::Scanner` accepts messages up to 4 MiB (`MAX_MESSAGE_LEN`). A PSBT of that
/// size with empty outputs holds about 419,000 of them (9 bytes each in the transaction
/// and 1 byte for each output map). Growth checks alone pass a report many times the
/// size of its input, so this checks the absolute size: the listed part stays under
/// 1 MB, and `unsigned_tx` adds its hex (twice the transaction's bytes).
#[test]
fn report_at_the_scanner_limit_stays_small() {
    const SCANNER_LIMIT: usize = 4 * 1024 * 1024;
    let n = SCANNER_LIMIT / 10;
    let ctx = cooling_context();
    let meta = meta();
    let input = verified_owner_input([0x23; 32], 0, 100_000_000);
    let psbt = psbt_with(vec![input], vec![plain_output(0, Vec::new()); n]);
    let tx_hex_len = 2 * (10 + 41 + 9 * n + 4);

    let report = build_psbt_report(&ctx, &psbt, &meta, ReportScope::Default).unwrap();
    assert!(
        report.len() < tx_hex_len + 1_000_000,
        "report at the scanner limit was {} bytes",
        report.len()
    );
    let parsed: Value = serde_json::from_str(&report).unwrap();
    assert_eq!(parsed["outputs"].as_array().unwrap().len(), MAX_LISTED);
    assert_eq!(parsed["outputs_omitted"], (n - MAX_LISTED) as u64);
    let findings = parsed["findings"].as_array().unwrap().len();
    assert_eq!(findings, MAX_LISTED);
    assert!(parsed["findings_omitted"].as_u64().unwrap() > 0);
}
