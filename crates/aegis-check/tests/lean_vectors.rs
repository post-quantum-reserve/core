//! Replays every vector of `lean/aegis-checker/AegisChecker/Vectors.lean` (the
//! 31 P01 cases, the honest baseline and the one-rule vectors), exported by
//! `lake exe export-inputs` to `vectors/aegis_checker_inputs.json`.
//!
//! The expected decisions and findings are the hand-written ones in
//! `Vectors.lean`, which `all_vectors_pass` proves the Lean `check` agrees with;
//! nothing here is regenerated from this crate's output.

mod support;

use aegis_check::psbt::{check_bytes, decode, DecodeResult};
use aegis_check::rules::{check, findings, Decision, Finding};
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
    assert!(vectors.len() >= 152, "only {} vectors", vectors.len());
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
