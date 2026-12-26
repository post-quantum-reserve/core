//! Leak tests for `aegis-report` (`aegis/phone-verifier.md` §7.1).
//!
//! Plants recognisable extended public keys, compressed and uncompressed public
//! keys, master fingerprints, BIP 32 derivation paths, payee names, labels,
//! signatures, scriptSigs and witness items in P2WPKH inputs — including cases
//! where those sensitive values are the exact values a failed rule compared
//! (`OutputClaimsOwner`, `InputDerivationMismatch`, `OutputDerivationMismatch`,
//! `UnintendedPayee`, `PayeeCapExceeded`, `PayeeCoolingOff`,
//! `IntendedAmountMismatch`, `KeyMismatch`, `KeyNotCompressed`, `BadSignature`).
//!
//! Checks:
//! 1. None of the planted keys, fingerprints, derivation paths, payee names,
//!    signatures or witnesses appears anywhere in the default report, in hex or
//!    as text (checked case-insensitively).
//! 2. No signature, scriptSig, witness item or returned signed transaction
//!    appears in *either* the default report or the `WithAccountDetails` report.
//!
//! Published test keys used (no invented curve points):
//! - Owner account: BIP 84 account 0 (`73c5da0a`, `m/84'/0'/0'`,
//!   `zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs`,
//!   `xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V`,
//!   external `0/0` `0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c`,
//!   internal `1/0` `03025324888e429ab8e3dbaf1f7802648b9cd01e9b418485c5fa4c1b9b5700e1a6`).
//! - Foreign key/origin: BIP 32 test vector 2 master public key
//!   `03cbcaa9c98c877a26977d00825c956a238e8dddfbd322cce4f74b0b5bd6ace4a7`,
//!   fingerprint `bd16bee5`, `xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB`.
//! - Payee addresses: BIP 173 P2WPKH `bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4`
//!   (`0014751e76e8199196d454941c45d1b3a323f1433bd6`) and BIP 84 external `0/1`
//!   of a separate test vector (`00149c90f934ea51fa0f6504177043e0908da6929983`,
//!   enrolled here as a second payee).

use aegis_check::address::Network;
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::psbt::{decode, DecodeResult};
use aegis_check::relay::{write_psbt_v0, Field};
use aegis_check::rules::{
    Approval, CapKind, ChainState, Context, HoldRecord, Intended, OutPoint, Paid, Payee, PerChain,
    Psbt, Rules, ScriptKind, TxOut, DAY,
};
use aegis_check::signed::{check_signed, Approved};
use aegis_check::tx::{write_compact, write_var_bytes, Tx, TxIn};
use aegis_report::{build_psbt_report, build_signed_report, ChainTip, ReportMeta, ReportScope};
use serde_json::Value;

const H: u32 = 0x8000_0000;

const OWNER_ZPUB: &str = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
const OWNER_XPUB: &str = "xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V";
const FOREIGN_XPUB: &str = "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB";
const ACCOUNT_DESCRIPTOR: &str = "wpkh([73c5da0a/84'/0'/0']xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V/<0;1>/*)";

const OWNER_FP_HEX: &str = "73c5da0a";
const FOREIGN_FP_HEX: &str = "bd16bee5";

const OWNER_PUBKEY_0_0: &str = "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c";
const OWNER_PUBKEY_1_0: &str = "03025324888e429ab8e3dbaf1f7802648b9cd01e9b418485c5fa4c1b9b5700e1a6";
const FOREIGN_PUBKEY: &str = "03cbcaa9c98c877a26977d00825c956a238e8dddfbd322cce4f74b0b5bd6ace4a7";
// Uncompressed 65-byte SEC1 form of the secp256k1 generator point G (SEC 2 §2.4.2).
const UNCOMPRESSED_G: &str = "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8";

const PAYEE_PRIMARY: &str = "OrchardVaultCustody";
const PAYEE_SECONDARY: &str = "VelvetHarborBroker";
const PAYEE_UNENROLLED_LABEL: &str = "SecretInvoiceLabel99";

// Distinct signature, scriptSig and witness markers planted in PSBTs and signed returns.
const PLANTED_DER_SIG: &str = "304402205a77e1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e02201f2e3d4c5b6a798807162534435261708f9eaebdc0d1e2f30415263748596a7b01";
const PLANTED_SCRIPTSIG: &str = "160014deadbeefcafefeed112233445566778899aabbcc";
const PLANTED_WITNESS_EXTRA: &str = "feedface4433221100ffeeddccbbaa998877665544332211";

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn xpub_raw_78(x: &Xpub) -> Vec<u8> {
    let mut b = Vec::with_capacity(78);
    b.extend_from_slice(&x.version);
    b.push(x.depth);
    b.extend_from_slice(&x.parent_fingerprint);
    b.extend_from_slice(&x.child_number.to_be_bytes());
    b.extend_from_slice(&x.chain_code);
    b.extend_from_slice(&x.key);
    assert_eq!(b.len(), 78);
    b
}

fn path_le_bytes(fp: [u8; 4], steps: &[u32]) -> Vec<u8> {
    let mut out = fp.to_vec();
    for s in steps {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

fn bip32_deriv_field(key_type: u8, pubkey: &[u8], fp: [u8; 4], steps: &[u32]) -> Field {
    let mut k = vec![key_type];
    k.extend_from_slice(pubkey);
    (k, path_le_bytes(fp, steps))
}

fn partial_sig_field(pubkey: &[u8], sig: &[u8]) -> Field {
    let mut k = vec![0x02];
    k.extend_from_slice(pubkey);
    (k, sig.to_vec())
}

fn final_witness_field(items: &[&[u8]]) -> Field {
    let mut v = Vec::new();
    write_compact(&mut v, items.len() as u64);
    for item in items {
        write_var_bytes(&mut v, item);
    }
    (vec![0x08], v)
}

/// Inject a `PSBT_GLOBAL_XPUB` (`0x01`) entry right after the `psbt\xff` header
/// of a canonical v0 PSBT so the decoded PSBT carries `GlobalKey::Xpub` and the
/// raw bytes carry an actual 78-byte extended public key and origin path.
fn inject_global_xpub(v0_psbt: &[u8], xpub: &Xpub, fp: [u8; 4], steps: &[u32]) -> Vec<u8> {
    assert_eq!(&v0_psbt[..5], b"psbt\xff");
    let mut key = vec![0x01];
    key.extend_from_slice(&xpub_raw_78(xpub));
    let val = path_le_bytes(fp, steps);

    let mut out = Vec::from(&b"psbt\xff"[..]);
    write_var_bytes(&mut out, &key);
    write_var_bytes(&mut out, &val);
    out.extend_from_slice(&v0_psbt[5..]);
    out
}

fn meta() -> ReportMeta<'static> {
    let mut tip_hash = [0u8; 32];
    tip_hash[0] = 0x91;
    tip_hash[31] = 0x00;
    ReportMeta {
        app_version: "0.1.0",
        network: Network::Mainnet,
        date: 1_800_050_000,
        chain_tip: ChainTip {
            height: 880_000,
            hash: tip_hash,
            time: 1_800_049_500,
        },
    }
}

fn assert_contains_none(haystack: &str, forbidden: &[(&str, String)]) {
    let lower = haystack.to_ascii_lowercase();
    for (label, needle) in forbidden {
        let needle_lower = needle.to_ascii_lowercase();
        assert!(
            !needle_lower.is_empty(),
            "empty forbidden needle for {label}"
        );
        assert!(
            !lower.contains(&needle_lower),
            "report leaked {label} ({needle}):\n{haystack}"
        );
    }
}

#[test]
fn default_report_leaks_no_keys_fingerprints_paths_or_payee_names_and_neither_leaks_signatures() {
    let owner_zpub = Xpub::parse(OWNER_ZPUB).unwrap();
    let owner_xpub = Xpub::parse(OWNER_XPUB).unwrap();
    let foreign_xpub = Xpub::parse(FOREIGN_XPUB).unwrap();

    let enrollment = Enrollment {
        kind: ScriptKind::P2wpkh,
        xpub: owner_zpub.clone(),
        fingerprint: [0x73, 0xc5, 0xda, 0x0a],
        account_path: vec![84 + H, H, H],
    };
    let account = enrollment.account(
        PerChain {
            external: Some(4),
            internal: Some(3),
        },
        PerChain {
            external: 20,
            internal: 20,
        },
    );

    let owner_0_0_script = unhex("0014c0cebcd6c3d3ca8c75dc5ec62ebe55330ef910e2");
    let owner_1_0_script = unhex("00143e34985dca6fddc9fb369940e4c7d8e2873f529c");
    let payee_1_script = unhex("0014751e76e8199196d454941c45d1b3a323f1433bd6");
    let payee_2_script = unhex("00149c90f934ea51fa0f6504177043e0908da6929983");

    // Previous funding transaction WITH a witness on its own input, to prove
    // even NON_WITNESS_UTXO / chain funding never leaks witness data.
    let mut funding_tx = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: [0x12; 32],
                vout: 0,
            },
            script_sig: unhex(PLANTED_SCRIPTSIG),
            sequence: 0xffff_ffff,
            witness: vec![unhex(PLANTED_DER_SIG), unhex(PLANTED_WITNESS_EXTRA)],
        }],
        outputs: vec![TxOut {
            value: 120_000,
            script: owner_0_0_script.clone(),
        }],
        locktime: 0,
    };
    let prev_outpoint = OutPoint {
        txid: funding_tx.txid(),
        vout: 0,
    };
    // Clear scriptSig for a normal segwit prev_tx copy while keeping a separate
    // witness-bearing transaction serialization for post-sign leak checks.
    funding_tx.inputs[0].script_sig.clear();
    let valid_prev_tx = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: OutPoint {
                txid: [0x12; 32],
                vout: 0,
            },
            script_sig: Vec::new(),
            sequence: 0xffff_ffff,
            witness: Vec::new(),
        }],
        outputs: funding_tx.outputs.clone(),
        locktime: 0,
    };
    let funded_op = OutPoint {
        txid: valid_prev_tx.txid(),
        vout: 0,
    };

    let utx = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: funded_op,
            script_sig: Vec::new(),
            sequence: 0xffff_fffe,
            witness: Vec::new(),
        }],
        outputs: vec![
            // Output 0 pays PAYEE_PRIMARY (triggers PayeeCoolingOff, PayeeCapExceeded,
            // PayeeDayCapExceeded, PayeeMonthCapExceeded, AND OutputClaimsOwner!).
            TxOut {
                value: 60_000,
                script: payee_1_script.clone(),
            },
            // Output 1 pays PAYEE_SECONDARY (triggers UnintendedPayee & IntendedOutputCount!).
            TxOut {
                value: 15_000,
                script: payee_2_script.clone(),
            },
            // Output 2 returns change to owner 1/0 (carries mismatched derivation!).
            TxOut {
                value: 44_000,
                script: owner_1_0_script.clone(),
            },
        ],
        locktime: 0,
    };

    let owner_fp = [0x73, 0xc5, 0xda, 0x0a];
    let foreign_fp = [0xbd, 0x16, 0xbe, 0xe5];
    let owner_path_0_0 = [84 + H, H, H, 0, 0];
    let owner_path_1_0 = [84 + H, H, H, 1, 0];
    let foreign_path = [44 + H, H, 99 + H, 0, 7];

    // Build a PSBT packed with sensitive fields:
    // - Global XPUB (`owner_xpub` + `owner_fp` + `m/84'/0'/0'`)
    // - Input 0: NON_WITNESS_UTXO, mismatched BIP32_DERIVATION (foreign key,
    //   foreign fp, foreign path -> triggers InputDerivationMismatch), PLUS a
    //   PARTIAL_SIG, FINAL_SCRIPTSIG and FINAL_SCRIPTWITNESS!
    // - Output 0 (Payee 1): owner's own BIP32_DERIVATION (`owner_1_0` key,
    //   `owner_fp`, `owner_path_1_0`) -> triggers OutputClaimsOwner!
    // - Output 2 (Change 1/0): foreign BIP32_DERIVATION -> triggers OutputDerivationMismatch!
    let in0_fields = vec![
        (vec![0x00], valid_prev_tx.serialize_no_witness()),
        partial_sig_field(&unhex(OWNER_PUBKEY_0_0), &unhex(PLANTED_DER_SIG)),
        bip32_deriv_field(0x06, &unhex(FOREIGN_PUBKEY), foreign_fp, &foreign_path),
        (vec![0x07], unhex(PLANTED_SCRIPTSIG)),
        final_witness_field(&[&unhex(PLANTED_DER_SIG), &unhex(PLANTED_WITNESS_EXTRA)]),
    ];
    let out0_fields = vec![bip32_deriv_field(
        0x02,
        &unhex(OWNER_PUBKEY_1_0),
        owner_fp,
        &owner_path_1_0,
    )];
    let out2_fields = vec![bip32_deriv_field(
        0x02,
        &unhex(FOREIGN_PUBKEY),
        foreign_fp,
        &foreign_path,
    )];
    let raw_v0 = write_psbt_v0(&utx, &[in0_fields], &[out0_fields, vec![], out2_fields]);
    let raw_with_xpub = inject_global_xpub(&raw_v0, &owner_xpub, owner_fp, &[84 + H, H, H]);
    let psbt: Psbt = match decode(&raw_with_xpub) {
        DecodeResult::Ok(p) => p,
        other => panic!("expected PSBT to decode, got {other:?}"),
    };

    let ctx = Context {
        now: 1_800_050_000,
        account,
        payees: vec![
            Payee {
                name: PAYEE_PRIMARY.into(),
                scripts: vec![payee_1_script.clone()],
                enrolled_at: 1_800_040_000, // cooling off (< 86,400s)
                cooling_off: DAY,
                cap: Some(50_000),
                day_cap: Some(55_000),
                month_cap: Some(70_000),
            },
            Payee {
                name: PAYEE_SECONDARY.into(),
                scripts: vec![payee_2_script],
                enrolled_at: 1_790_000_000,
                cooling_off: DAY,
                cap: Some(90_000),
                day_cap: None,
                month_cap: None,
            },
        ],
        rules: Rules {
            fee_rate_cap: 25,
            fee_cap: 15_000,
            payment_cap: 500_000,
            day_cap: 1_000_000,
            month_cap: 5_000_000,
            allow_rbf: true,
        },
        history: vec![Approval {
            txid: prev_outpoint.txid,
            time: 1_800_045_000,
            debit: 20_000,
            voided: false,
            paid: vec![
                Paid {
                    payee: PAYEE_PRIMARY.into(),
                    script: payee_1_script.clone(),
                    amount: 20_000,
                },
                Paid {
                    payee: PAYEE_UNENROLLED_LABEL.into(),
                    script: unhex("00141111111111111111111111111111111111111111"),
                    amount: 5_000,
                },
            ],
        }],
        chain: ChainState {
            tip: 880_000,
            synced_at: 1_800_049_500,
            utxos: vec![(
                funded_op,
                TxOut {
                    value: 120_000,
                    script: owner_0_0_script.clone(),
                },
            )],
            used: Vec::new(),
            reserved: Vec::new(),
            confirmations: Vec::new(),
            mtp: 1_800_049_500,
        },
        intended: Some(Intended {
            payee: PAYEE_PRIMARY.into(),
            amount: 55_000,
            script: Some(payee_1_script.clone()),
        }),
        hold: Some(HoldRecord {
            txid: psbt.txid,
            confirmed_at: 1_800_049_000,
            tip_at_confirm: 879_995,
            caps: vec![(CapKind::Payee(PAYEE_PRIMARY.into()), 50_000)],
        }),
    };

    let forbidden_in_default: Vec<(&str, String)> = vec![
        ("owner zpub text", OWNER_ZPUB.into()),
        ("owner xpub text", OWNER_XPUB.into()),
        ("foreign xpub text", FOREIGN_XPUB.into()),
        ("owner zpub 78B hex", to_hex(&xpub_raw_78(&owner_zpub))),
        ("owner xpub 78B hex", to_hex(&xpub_raw_78(&owner_xpub))),
        ("foreign xpub 78B hex", to_hex(&xpub_raw_78(&foreign_xpub))),
        ("owner chain_code hex", to_hex(&owner_zpub.chain_code)),
        ("foreign chain_code hex", to_hex(&foreign_xpub.chain_code)),
        ("owner xpub key hex", to_hex(&owner_zpub.key)),
        ("owner 0/0 pubkey hex", OWNER_PUBKEY_0_0.into()),
        ("owner 1/0 pubkey hex", OWNER_PUBKEY_1_0.into()),
        ("foreign pubkey hex", FOREIGN_PUBKEY.into()),
        ("uncompressed key hex", UNCOMPRESSED_G.into()),
        ("owner fingerprint hex", OWNER_FP_HEX.into()),
        ("foreign fingerprint hex", FOREIGN_FP_HEX.into()),
        ("account path text", "84'/0'/0'".into()),
        ("account path h-text", "84h/0h/0h".into()),
        ("foreign path text", "44'/0'/99'".into()),
        ("owner child path 0/0", "/0/0".into()),
        ("owner child path 1/0", "/1/0".into()),
        ("foreign child path 0/7", "/0/7".into()),
        (
            "owner path 0/0 LE hex",
            to_hex(&path_le_bytes(owner_fp, &owner_path_0_0)[4..]),
        ),
        (
            "owner path 1/0 LE hex",
            to_hex(&path_le_bytes(owner_fp, &owner_path_1_0)[4..]),
        ),
        (
            "foreign path LE hex",
            to_hex(&path_le_bytes(foreign_fp, &foreign_path)[4..]),
        ),
        ("primary payee name", PAYEE_PRIMARY.into()),
        ("secondary payee name", PAYEE_SECONDARY.into()),
        ("history payee label", PAYEE_UNENROLLED_LABEL.into()),
    ];

    let always_forbidden_sigs_and_witnesses: Vec<(&str, String)> = vec![
        ("planted DER signature", PLANTED_DER_SIG.into()),
        ("planted scriptSig", PLANTED_SCRIPTSIG.into()),
        ("planted witness item", PLANTED_WITNESS_EXTRA.into()),
    ];

    let meta = meta();
    let default_report = build_psbt_report(&ctx, &psbt, &meta, ReportScope::Default).unwrap();
    let parsed_default: Value = serde_json::from_str(&default_report).unwrap();

    // Confirm all the key/path/fingerprint/payee-name findings actually fired!
    let fired_rules: Vec<&str> = parsed_default["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule"].as_str().unwrap())
        .collect();
    for must_fire in [
        "global_key_not_allowed",
        "input_derivation_mismatch",
        "output_claims_owner",
        "output_derivation_mismatch",
        "unintended_payee",
        "payee_cooling_off",
        "payee_cap_exceeded",
        "payee_day_cap_exceeded",
        "payee_month_cap_exceeded",
        "intended_amount_mismatch",
        "intended_output_count",
    ] {
        assert!(
            fired_rules.contains(&must_fire),
            "expected {must_fire} to fire in leak test, got {fired_rules:?}"
        );
    }

    // 1. None of the planted keys, fingerprints, paths, payee names, signatures
    //    or witnesses may appear in the default report.
    assert_contains_none(&default_report, &forbidden_in_default);
    assert_contains_none(&default_report, &always_forbidden_sigs_and_witnesses);

    // 2. Full report (`WithAccountDetails`) intentionally includes the account
    //    descriptor, payee names and derivation mismatch values, while STILL
    //    excluding every signature, scriptSig and witness item.
    let full_report = build_psbt_report(
        &ctx,
        &psbt,
        &meta,
        ReportScope::WithAccountDetails {
            account_descriptor: ACCOUNT_DESCRIPTOR,
        },
    )
    .unwrap();
    serde_json::from_str::<Value>(&full_report).unwrap();
    assert!(full_report.contains(PAYEE_PRIMARY));
    assert!(full_report.contains(PAYEE_SECONDARY));
    assert!(full_report.contains(OWNER_XPUB));
    assert!(full_report.contains(OWNER_FP_HEX));
    assert!(full_report.contains(FOREIGN_PUBKEY));
    assert_contains_none(&full_report, &always_forbidden_sigs_and_witnesses);

    // 3. Post-sign refusals (`check_signed` on tampered/invalid signed returns):
    //    plant signatures, uncompressed/foreign keys, scriptSigs, witnesses and
    //    an unapproved output in returned transactions, and verify that neither
    //    form leaks signatures/witnesses/returned bytes, and the default form
    //    leaks no public keys, fingerprints, paths or payee names.
    let clean_utx = Tx {
        version: 2,
        inputs: vec![TxIn {
            prevout: funded_op,
            script_sig: Vec::new(),
            sequence: 0xffff_fffe,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: 40_000,
                script: payee_1_script,
            },
            TxOut {
                value: 79_000,
                script: owner_1_0_script,
            },
        ],
        locktime: 0,
    };
    let mut clean_ctx = ctx.clone();
    clean_ctx.intended = None;
    clean_ctx.hold = None;
    clean_ctx.payees[0].enrolled_at = 1_790_000_000;
    clean_ctx.payees[0].cap = Some(90_000);
    clean_ctx.payees[0].day_cap = Some(200_000);
    clean_ctx.payees[0].month_cap = Some(500_000);
    let clean_psbt_bytes = write_psbt_v0(&clean_utx, &[vec![]], &[vec![], vec![]]);
    let DecodeResult::Ok(clean_psbt) = decode(&clean_psbt_bytes) else {
        panic!("clean PSBT must decode");
    };
    let approved = Approved::new(&clean_ctx, &clean_psbt).expect("clean payment must MATCH");

    // 3a: Returned tx with foreign pubkey (`KeyMismatch`), non-empty scriptSig,
    //     and planted DER signature.
    let mut wrong_key_tx = clean_utx.clone();
    wrong_key_tx.inputs[0].script_sig = unhex(PLANTED_SCRIPTSIG);
    wrong_key_tx.inputs[0].witness = vec![unhex(PLANTED_DER_SIG), unhex(FOREIGN_PUBKEY)];
    let wrong_key_bytes = wrong_key_tx.serialize();
    let sc_wrong_key = check_signed(&approved, &wrong_key_bytes);

    // 3b: Returned tx with uncompressed 65-byte pubkey (`KeyNotCompressed`).
    let mut uncomp_tx = clean_utx.clone();
    uncomp_tx.inputs[0].witness = vec![unhex(PLANTED_DER_SIG), unhex(UNCOMPRESSED_G)];
    let uncomp_bytes = uncomp_tx.serialize();
    let sc_uncomp = check_signed(&approved, &uncomp_bytes);

    // 3c: Returned tx paying an attacker (`NotApproved`) with planted witness.
    let mut substituted_tx = clean_utx.clone();
    substituted_tx.outputs[0].value = 118_000;
    substituted_tx.outputs[0].script = unhex("0014eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
    substituted_tx.inputs[0].witness = vec![unhex(PLANTED_DER_SIG), unhex(PLANTED_WITNESS_EXTRA)];
    let substituted_bytes = substituted_tx.serialize();
    let sc_sub = check_signed(&approved, &substituted_bytes);

    for sc in [&sc_wrong_key, &sc_uncomp, &sc_sub] {
        let post_default = build_signed_report(
            &clean_ctx,
            &approved,
            &sc.findings,
            &meta,
            ReportScope::Default,
        )
        .unwrap();
        let post_full = build_signed_report(
            &clean_ctx,
            &approved,
            &sc.findings,
            &meta,
            ReportScope::WithAccountDetails {
                account_descriptor: ACCOUNT_DESCRIPTOR,
            },
        )
        .unwrap();

        let post_forbidden_returned = vec![
            ("planted DER signature", PLANTED_DER_SIG.into()),
            ("planted scriptSig", PLANTED_SCRIPTSIG.into()),
            ("planted witness item", PLANTED_WITNESS_EXTRA.into()),
            ("wrong_key signed tx hex", to_hex(&wrong_key_bytes)),
            ("uncomp signed tx hex", to_hex(&uncomp_bytes)),
            ("substituted signed tx hex", to_hex(&substituted_bytes)),
            (
                "substituted attacker script",
                "0014eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(),
            ),
            ("uncompressed key hex", UNCOMPRESSED_G.into()),
            ("foreign pubkey hex", FOREIGN_PUBKEY.into()),
        ];

        assert_contains_none(&post_default, &forbidden_in_default);
        assert_contains_none(&post_default, &post_forbidden_returned);
        assert_contains_none(&post_full, &post_forbidden_returned);
    }
}
