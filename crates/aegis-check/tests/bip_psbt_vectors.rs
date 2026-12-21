//! The reader against the PSBT test vectors of BIP 174, BIP 370 and BIP 371
//! (`tests/data/bip_psbt_vectors.txt`).
//!
//! Every valid PSBT must decode. Every invalid one must never reach MATCH: the
//! reader returns `Malformed` (REJECT) or `Unsupported` (HOLD), or, for the
//! BIP 370 cases that put a v2-only field in a v0 PSBT (or the reverse), it
//! decodes and the rules' key allowlist holds it for either account type. The
//! last group is listed by name, so a change in how any case is handled shows up.

mod support;

use aegis_check::psbt::{decode, DecodeResult, Malformed};
use aegis_check::rules::*;
use support::{hex, repo_file};

fn allowlisted(p: &Psbt, kind: ScriptKind) -> bool {
    let a = Account {
        kind,
        fingerprint: [0; 4],
        keys: vec![],
        highest_used: PerChain {
            external: None,
            internal: None,
        },
        window: PerChain {
            external: 0,
            internal: 0,
        },
    };
    let v = p.psbt_version;
    p.global_keys.iter().all(|k| global_key_allowed(v, *k))
        && p.inputs
            .iter()
            .all(|i| i.keys.iter().all(|k| input_key_allowed(&a, v, *k)))
        && p.outputs
            .iter()
            .all(|o| o.keys.iter().all(|k| output_key_allowed(&a, v, true, *k)))
}

/// Invalid under BIP 370 because a v0 PSBT carries a v2-only field or a v2 PSBT
/// a v0-only one. The reader lists the key and the allowlist holds it.
const HELD_BY_ALLOWLIST: &[&str] = &[
    "PSBTv0 but with PSBT_GLOBAL_TX_VERSION.",
    "PSBTv0 but with PSBT_GLOBAL_FALLBACK_LOCKTIME.",
    "PSBTv0 but with PSBT_GLOBAL_INPUT_COUNT.",
    "PSBTv0 but with PSBT_GLOBAL_OUTPUT_COUNT.",
    "PSBTv0 but with PSBT_GLOBAL_TX_MODIFIABLE.",
    "PSBTv0 but with PSBT_IN_PREVIOUS_TXID.",
    "PSBTv0 but with PSBT_IN_OUTPUT_INDEX.",
    "PSBTv0 but with PSBT_IN_SEQUENCE.",
    "PSBTv0 but with PSBT_IN_REQUIRED_TIME_LOCKTIME.",
    "PSBTv0 but with PSBT_IN_REQUIRED_HEIGHT_LOCKTIME.",
    "PSBTv0 but with PSBT_OUT_AMOUNT.",
    "PSBTv0 but with PSBT_OUT_SCRIPT.",
    "PSBTv2 but with PSBT_GLOBAL_UNSIGNED_TX.",
];

#[test]
fn bip_psbt_vectors() {
    let data = repo_file("crates/aegis-check/tests/data/bip_psbt_vectors.txt");
    let (mut valid, mut invalid, mut held) = (0, 0, Vec::new());
    for line in data
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let mut parts = line.splitn(4, ' ');
        let (bip, label, h, case) = (
            parts.next().unwrap(),
            parts.next().unwrap(),
            parts.next().unwrap(),
            parts.next().unwrap_or(""),
        );
        let d = decode(&hex(h));
        match label {
            "valid" => {
                assert!(
                    matches!(d, DecodeResult::Ok(_)),
                    "BIP {bip} valid case rejected: {case}: {d:?}"
                );
                valid += 1;
            }
            "invalid" => {
                invalid += 1;
                if let DecodeResult::Ok(p) = &d {
                    assert!(
                        !allowlisted(p, ScriptKind::P2wpkh) && !allowlisted(p, ScriptKind::P2tr),
                        "BIP {bip} invalid case decodes with only allowed keys: {case}"
                    );
                    held.push(case.to_string());
                }
            }
            "locktime=none" => {
                assert_eq!(
                    d,
                    DecodeResult::Malformed(Malformed::LocktimeConflict),
                    "{case}"
                );
                invalid += 1;
            }
            lt => {
                let want: u32 = lt
                    .strip_prefix("locktime=")
                    .expect("label")
                    .parse()
                    .unwrap();
                let DecodeResult::Ok(p) = &d else {
                    panic!("BIP {bip} locktime case rejected: {case}: {d:?}")
                };
                assert_eq!(p.locktime, want, "{case}");
                valid += 1;
            }
        }
    }
    assert_eq!((valid, invalid), (37, 56));
    let mut want: Vec<String> = HELD_BY_ALLOWLIST.iter().map(|s| s.to_string()).collect();
    want.sort();
    held.sort();
    assert_eq!(
        held, want,
        "invalid cases that decode and are held by the allowlist"
    );
}
