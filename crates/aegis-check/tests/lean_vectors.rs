//! Replays every vector of `lean/aegis-checker/AegisChecker/Vectors.lean` (the
//! 31 P01 cases, the honest baseline and the one-rule vectors), exported by
//! `lake exe export-inputs` to `vectors/aegis_checker_inputs.json`.
//!
//! The expected decisions and findings are the hand-written ones in
//! `Vectors.lean`, which `all_vectors_pass` proves the Lean `check` agrees with;
//! nothing here is regenerated from this crate's output.

mod support;

work_harness::count_allocations!();

use aegis_check::psbt::{check_bytes, decode, DecodeResult};
use aegis_check::rules::{check, findings, Decision, Finding, OutPoint};
use serde_json::Value;
use support::*;

fn assert_outcome(
    name: &str,
    layer: &str,
    got: Decision,
    fs: &[Finding],
    expect: Decision,
    because: &[Finding],
) {
    assert_eq!(got, expect, "{name} ({layer}): decision; findings {fs:?}");
    for f in because {
        assert!(
            fs.contains(f),
            "{name} ({layer}): missing finding {f:?}; got {fs:?}"
        );
    }
}

/// The inputs export and the expectation manifest that `export-vectors` writes
/// name the same vectors with the same decisions.
#[test]
fn inputs_match_the_expectation_manifest() {
    let manifest: Value =
        serde_json::from_str(&repo_file("vectors/aegis_checker_vectors.json")).expect("json");
    let mut names = Vec::new();
    for group in ["p01_vectors", "rule_vectors"] {
        for v in manifest[group].as_array().expect("array") {
            names.push((
                v["name"].as_str().unwrap().to_string(),
                decision(&v["decision"]),
            ));
        }
    }
    let vectors = lean_vectors();
    let ours: Vec<_> = vectors.iter().map(|v| (v.name.clone(), v.expect)).collect();
    assert_eq!(ours, names);
    assert_eq!(
        vectors
            .iter()
            .filter(|v| v.name.starts_with("p01_"))
            .count(),
        32
    );
}

/// Layer 1: the ported rules on the decoded PSBT exactly as Lean states it.
#[test]
fn rules_agree_with_every_lean_vector() {
    let vectors = lean_vectors();
    assert!(vectors.len() >= 177, "only {} vectors", vectors.len());
    for v in &vectors {
        let fs = findings(&v.ctx, &v.psbt);
        // Exact parity: the same findings, in the same order, as Lean's `findings`.
        assert_eq!(fs, v.all_findings, "{}: findings differ from Lean", v.name);
        assert_outcome(
            &v.name,
            "decoded",
            check(&v.ctx, &v.psbt),
            &fs,
            v.expect,
            &v.because,
        );
    }
}

/// Layer 2: each vector written as real PSBT bytes (real txids, 32-byte
/// Taproot keys), decoded by this crate's reader back to exactly the PSBT the
/// rules expect, then checked.
#[test]
fn every_lean_vector_as_psbt_bytes() {
    let mut unsupported = 0;
    let mut malformed = Vec::new();
    for v in &lean_vectors() {
        let mat = materialize(v);
        match decode(&mat.bytes) {
            DecodeResult::Ok(p) => {
                assert_eq!(p, mat.expect_psbt, "{}: decoded PSBT differs", v.name);
                let fs = findings(&mat.ctx, &p);
                assert_outcome(
                    &v.name,
                    "bytes",
                    check(&mat.ctx, &p),
                    &fs,
                    v.expect,
                    &mat.because,
                );
            }
            DecodeResult::Unsupported(ver) => {
                // A PSBT version the reader cannot read is HOLD before any rule
                // runs, so the Lean finding `unsupportedPsbtVersion` has no
                // counterpart here; the decision must still agree.
                assert_eq!(ver, v.psbt.psbt_version, "{}", v.name);
                assert_eq!(v.expect, Decision::Hold, "{}", v.name);
                assert_eq!(
                    v.because,
                    vec![Finding::UnsupportedPsbtVersion],
                    "{}",
                    v.name
                );
                unsupported += 1;
            }
            DecodeResult::Malformed(e) => {
                // Bytes BIP 174/371 forbid (a 33-byte `TAP_INTERNAL_KEY`) are
                // REJECT at decoding (`checkDecoded`), before any rule runs, so
                // only a vector the rules also REJECT may land here.
                assert_eq!(v.expect, Decision::Reject, "{}: malformed {e:?}", v.name);
                assert_eq!(
                    check_bytes(&mat.ctx, &mat.bytes).0,
                    Decision::Reject,
                    "{}",
                    v.name
                );
                malformed.push(v.name.clone());
            }
        }
    }
    assert_eq!(unsupported, 1, "only r_psbt_v1 uses an unreadable version");
    assert_eq!(malformed, ["r_taproot_internal_key_compressed"]);
}

/// The rules have `Nat` semantics on times (RulesSpec.lean header): shifting
/// every timestamp in a vector by the same amount cannot change its outcome.
/// Each vector with a height locktime (or none) is shifted so that `now` is
/// `u64::MAX`, where a saturating `u64` sum would flip a comparison.
#[test]
fn time_shift_to_u64_max_keeps_every_decision() {
    let mut shifted = 0;
    for v in &lean_vectors() {
        if v.psbt.locktime >= 500_000_000 {
            continue;
        }
        let d = u64::MAX - v.ctx.now;
        let sh = |t: u64| t.checked_add(d);
        let mut c = v.ctx.clone();
        let ok = (|| {
            c.now = sh(c.now)?;
            c.chain.synced_at = sh(c.chain.synced_at)?;
            c.chain.mtp = sh(c.chain.mtp)?;
            for e in &mut c.payees {
                e.enrolled_at = sh(e.enrolled_at)?;
            }
            for h in &mut c.history {
                h.time = sh(h.time)?;
            }
            if let Some(h) = &mut c.hold {
                h.confirmed_at = sh(h.confirmed_at)?;
            }
            Some(())
        })();
        if ok.is_none() {
            continue;
        }
        let fs = findings(&c, &v.psbt);
        assert_outcome(
            &v.name,
            "shifted",
            check(&c, &v.psbt),
            &fs,
            v.expect,
            &v.because,
        );
        shifted += 1;
    }
    assert!(shifted >= 100, "only {shifted} vectors shifted");
}

/// The inputs export and the expectation manifest give each vector the same
/// required findings: the same count and the same constructors, in order.
#[test]
fn because_matches_the_expectation_manifest() {
    let manifest: Value =
        serde_json::from_str(&repo_file("vectors/aegis_checker_vectors.json")).expect("json");
    let ctor = |s: &str| -> String {
        let s = s.strip_prefix("Aegis.Checker.Finding.").expect("Lean repr");
        let name: String = s.chars().take_while(|c| c.is_alphanumeric()).collect();
        let mut c = name.chars();
        c.next().unwrap().to_uppercase().chain(c).collect()
    };
    let mut lean = Vec::new();
    for group in ["p01_vectors", "rule_vectors"] {
        for v in manifest[group].as_array().expect("array") {
            let b: Vec<String> = v["because"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| ctor(f.as_str().unwrap()))
                .collect();
            lean.push(b);
        }
    }
    let ours: Vec<Vec<String>> = lean_vectors()
        .iter()
        .map(|v| {
            v.because
                .iter()
                .map(|f| {
                    format!("{f:?}")
                        .chars()
                        .take_while(|c| c.is_alphanumeric())
                        .collect()
                })
                .collect()
        })
        .collect();
    assert_eq!(ours, lean);
}

/// Duplicate-input detection is not quadratic: 1,500 and 12,000 inputs are
/// checked in near-linear work, and a repeated
/// outpoint is still reported once per occurrence.
#[test]
fn many_inputs_check_in_near_linear_work() {
    let v = &lean_vectors()[0];
    let proto = v.psbt.inputs[0].clone();
    let build = |k: usize| {
        let mut p = v.psbt.clone();
        p.inputs = (0..k as u32)
            .map(|n| {
                let mut i = proto.clone();
                i.prevout = OutPoint {
                    txid: [0x42; 32],
                    vout: n,
                };
                i
            })
            .collect();
        p.inputs[k - 1].prevout.vout = 0;
        p
    };
    work_harness::assert_near_linear("duplicate inputs", 1_500, build, |p| {
        let dups = findings(&v.ctx, p)
            .iter()
            .filter(|f| matches!(f, Finding::DuplicateInput(_)))
            .count();
        assert_eq!(dups, 2);
    });
}

/// Output classification is not quadratic: many outputs to one fresh self
/// script (each asking whether any output pays a payee) take near-linear work.
#[test]
fn many_self_outputs_check_in_near_linear_work() {
    let v = lean_vectors()
        .into_iter()
        .find(|v| v.name == "r_self_transfer")
        .expect("r_self_transfer");
    let proto = v.psbt.outputs[0].clone();
    let build = |k: usize| {
        let mut p = v.psbt.clone();
        p.outputs = vec![proto.clone(); k];
        p
    };
    work_harness::assert_near_linear("self outputs", 1_500, build, |p| {
        assert!(!findings(&v.ctx, p).is_empty());
    });
}

/// A large account (5,000 and 40,000 keys, half used on chain and all reserved
/// by another approval) with 1,000 and
/// 8,000 outputs to owner scripts takes near-linear work: owner lookup and the used
/// and reserved checks are indexed, not linear scans per output. Keys and
/// outputs grow together, so a scan of one per item of the other is
/// quadratic in `k`.
#[test]
fn large_account_many_owner_outputs_check_in_near_linear_work() {
    use aegis_check::rules::{DerivedKey, KeyOrigin};
    let v = lean_vectors()
        .into_iter()
        .find(|v| v.name == "r_self_transfer")
        .expect("r_self_transfer");
    let script = |i: u32| {
        let mut s = vec![0x00, 0x14];
        s.extend([0xee; 16]);
        s.extend(i.to_be_bytes());
        s
    };
    let proto = v.psbt.outputs[0].clone();
    let build = |k: usize| {
        let keys = 5 * k as u32;
        let mut ctx = v.ctx.clone();
        for i in 0..keys {
            ctx.account.keys.push(DerivedKey {
                chain: aegis_check::rules::Chain::External,
                index: 1_000_000 + i,
                script: script(i),
                origin: KeyOrigin {
                    key: vec![2; 33],
                    fingerprint: [0; 4],
                    path: vec![],
                },
            });
            // Half the scripts are only reserved, so the reserved index is
            // reached: `fresh` stops at the first index that holds a script.
            if i % 2 == 0 {
                ctx.chain.used.push(script(i));
            }
            ctx.chain.reserved.push((script(i), [0x99; 32]));
        }
        ctx.account.highest_used.external = Some(1_000_000 + keys);
        let mut p = v.psbt.clone();
        p.outputs = (0..k as u32)
            .map(|i| {
                let mut o = proto.clone();
                o.txout.script = script(2 * k as u32 + i);
                o
            })
            .collect();
        (ctx, p)
    };
    work_harness::assert_near_linear("owner outputs", 1_000, build, |(ctx, p)| {
        assert!(!findings(ctx, p).is_empty());
    });
}

/// A large payee book (250 and 2,000 entries, two scripts each, all with caps)
/// and 1,000 and 8,000 outputs to the last entry take near-linear work: payee
/// lookup and the per-name paid totals are indexed once per check, so the
/// work is not payees² × outputs. Payees and outputs grow together.
#[test]
fn large_payee_book_many_payee_outputs_check_in_near_linear_work() {
    use aegis_check::rules::Payee;
    let v = lean_vectors()
        .into_iter()
        .find(|v| v.name == "r_sighash_all")
        .expect("r_sighash_all");
    let proto = v.ctx.payees[0].clone();
    let build = |k: usize| {
        let mut ctx = v.ctx.clone();
        for i in 0..(k / 4) as u32 {
            let script = |j: u8| {
                let mut s = vec![0x00, 0x14];
                s.extend([0xdd; 15]);
                s.push(j);
                s.extend(i.to_be_bytes());
                s
            };
            ctx.payees.push(Payee {
                name: format!("payee {i}"),
                scripts: vec![script(0), script(1)],
                cap: Some(1),
                day_cap: Some(1),
                month_cap: Some(1),
                ..proto.clone()
            });
        }
        let last = ctx.payees.last().expect("payee");
        let (name, target) = (last.name.clone(), last.scripts[1].clone());
        let mut p = v.psbt.clone();
        let mut out = p.outputs[0].clone();
        out.txout.script = target;
        p.outputs = vec![out; k];
        (ctx, p, name)
    };
    work_harness::assert_near_linear("payee outputs", 1_000, build, |(ctx, p, name)| {
        assert!(findings(ctx, p).contains(&Finding::PayeeCapExceeded(name.clone())));
    });
}

/// `tally`, `input_funding` and `funding_outputs` are read without the
/// findings beside them, so each must itself refuse a `WITNESS_UTXO` that
/// §5.1#2 does not accept.
#[test]
fn accessors_give_nothing_for_an_unaccepted_claim() {
    use aegis_check::rules::{funding_outputs, input_funding, tally};
    for name in ["r_wu_only_wpkh", "r_taproot_mixed"] {
        let v = lean_vectors()
            .into_iter()
            .find(|v| v.name == name)
            .expect(name);
        assert!(v.psbt.inputs[0].witness_utxo.is_some(), "{name}");
        assert_eq!(input_funding(&v.ctx, &v.psbt)[0], None, "{name}");
        assert_eq!(funding_outputs(&v.ctx, &v.psbt), None, "{name}");
        assert_eq!(tally(&v.ctx, &v.psbt), None, "{name}");
    }
}

/// An input with no evidence is not known to be Taproot, so it withdraws the
/// §5.1#2 exception from the other inputs too (Lean `allTaproot`, `none`).
#[test]
fn an_input_without_evidence_ends_the_taproot_exception() {
    let v = lean_vectors()
        .into_iter()
        .find(|v| {
            v.expect == Decision::Matched
                && v.psbt.inputs[0].non_witness_utxo.is_none()
                && v.psbt.inputs[0].witness_utxo.is_some()
                && v.ctx.chain.utxos.is_empty()
        })
        .expect("a MATCH on a Taproot claim");
    let mut p = v.psbt.clone();
    let mut bare = p.inputs[0].clone();
    bare.prevout.txid = [0x99; 32];
    bare.witness_utxo = None;
    p.inputs.push(bare);
    let fs = findings(&v.ctx, &p);
    for i in &p.inputs {
        assert!(
            fs.contains(&Finding::FundingMissing(i.prevout)),
            "{}: {fs:?}",
            v.name
        );
    }
}
