//! Tampering mismatch classification and §7 evidence export (`aegis/phone-verifier.md` §7).

use std::fs;
use std::io::Write;
use std::path::Path;

use aegis_check::address::Network;
use aegis_check::rules::{is_shared_change, Context, Decision, Finding, Psbt, Txid};
use aegis_check::signed::SignedFinding;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::codec::{format_display_txid, hex_encode, network_name};
use crate::error::CliError;
use crate::report::{decision_name, finding_to_json, signed_finding_tag};

/// Advisory shown on any §7 tampering finding.
pub const COMPROMISE_ADVISORY: &str =
    "Do not approve anything on the hardware wallet for this payment. Treat the desktop computer as compromised.";

/// Shown instead of [`COMPROMISE_ADVISORY`] when two approved payments share a
/// change address and one of them is on chain (§5.3).
pub const SHARED_CHANGE_NOTE: &str =
    "Another approved payment returned change to the same address, and that address is now used on chain. If this payment is still held, cancel it, then make it again with a new change address. If it was already signed, first check whether it reached the network.";

/// Additional §7 step 5 advisory shown when a signature already exists or a
/// signed return differs from the approved transaction.
pub const EMERGENCY_SELF_SPEND_ADVISORY: &str =
    "A signature may already exist: spend the affected inputs promptly in a fresh, checked payment to one of your own receive addresses (a self output, §5.1) so any leaked transaction becomes invalid.";

/// True when a pre-sign [`Finding`] points to a compromised or broken host
/// computer under `aegis/phone-verifier.md` §7.
///
/// Cap overruns (`WAIT`), new-payee cooling-off (`WAIT`), fee-cap rejections,
/// input-derivation mismatches alone, and stale chain data do not trigger the
/// §7 compromise response.
pub fn is_presign_tampering(f: &Finding) -> bool {
    use Finding::*;
    matches!(
        f,
        UnknownOutput(_)
            | NonStandardOutput(_)
            | SelfInPayment(_)
            | RelativeTimelock(_)
            | OutputClaimsOwner(_)
            | OutputDerivationMismatch(_)
            | PrevTxMismatch(_)
            | PrevIndexMissing(_)
            | FundingConflict(_)
            | SighashNotAllowed(_)
            | IntendedAmountMismatch(_)
            | UnintendedPayee(_)
            | IntendedOutputCount(_)
            | IntendedScriptMismatch(_)
    )
}

/// True when any pre-sign finding triggers §7 tampering response. One that only
/// says that another payment approved here used this one's change address does
/// not (§5.3).
pub fn has_presign_tampering(ctx: &Context, p: &Psbt, fs: &[Finding]) -> bool {
    fs.iter()
        .any(|f| is_presign_tampering(f) && !is_shared_change(ctx, p, f))
}

/// What to tell the owner below a refusal: the §7 alert, or what happened to a
/// change address that two approved payments share.
pub fn refusal_note(ctx: &Context, p: &Psbt, fs: &[Finding]) -> String {
    if has_presign_tampering(ctx, p, fs) {
        format!("TAMPERING ALERT: {COMPROMISE_ADVISORY}\n")
    } else if fs.iter().any(|f| is_shared_change(ctx, p, f)) {
        format!("NOTE: {SHARED_CHANGE_NOTE}\n")
    } else {
        String::new()
    }
}

/// True when a post-sign [`SignedFinding`] (§5.4) indicates tampering with the
/// returned signed PSBT or transaction.
pub fn is_postsign_tampering(f: &SignedFinding) -> bool {
    use SignedFinding::*;
    matches!(
        f,
        NotApproved
            | ScriptSigNotEmpty(_)
            | WitnessShape(_)
            | SignatureEncoding(_)
            | HighS(_)
            | SighashNotAll(_)
            | KeyNotCompressed(_)
            | KeyMismatch(_)
            | BadSignature(_)
            | MalformedFinalWitness(_)
            | FieldForOtherVersion
            | PartlyFinalized
    )
}

/// True when a post-sign refusal indicates a signature may already exist and
/// §7 step 5 emergency self-transfer guidance applies. Never after a repeated
/// nonce: the same signer would have to sign that transfer (§5.4 step 6).
pub fn needs_emergency_self_spend(fs: &[SignedFinding]) -> bool {
    use SignedFinding::*;
    !fs.iter().any(|f| matches!(f, RepeatedNonce(_)))
        && fs.iter().any(|f| {
            matches!(
                f,
                NotApproved
                    | BadSignature(_)
                    | SighashNotAll(_)
                    | HighS(_)
                    | SignatureEncoding(_)
                    | KeyMismatch(_)
                    | KeyNotCompressed(_)
                    | WitnessShape(_)
                    | ScriptSigNotEmpty(_)
                    | PartlyFinalized
            )
        })
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    hex_encode(&digest)
}

fn write_atomic_json(path: &str, doc: &Value) -> Result<(), CliError> {
    let mut encoded = serde_json::to_vec_pretty(doc)
        .map_err(|e| CliError::Config(format!("failed to serialize evidence JSON: {e}")))?;
    encoded.push(b'\n');

    let dest = Path::new(path);
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                CliError::Io(format!(
                    "failed to create directory '{}': {e}",
                    parent.display()
                ))
            })?;
        }
    }
    let tmp_path = crate::codec::temp_name(path);
    let mut file = crate::codec::create_new_file(Path::new(&tmp_path))?;
    // On any failure the temp file (rejected PSBT bytes included) is removed.
    if let Err(e) = file.write_all(&encoded).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(format!("failed to sync '{tmp_path}': {e}")));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(format!(
            "failed to commit evidence '{path}': {e}"
        )));
    }
    crate::codec::sync_parent_dir(dest)
}

/// Inputs captured when exporting a §7 pre-sign rejection / tampering record.
pub struct PreSignEvidence<'a> {
    pub recorded_at: u64,
    pub network: Network,
    pub decision: Decision,
    pub txid: Option<Txid>,
    pub raw_bytes: &'a [u8],
    pub findings: &'a [Finding],
    /// [`has_presign_tampering`] of `findings`.
    pub tampering: bool,
    pub malformed_reason: Option<&'a str>,
}

/// Export a §7 pre-sign rejection / tampering evidence record as JSON.
pub fn export_presign_evidence(path: &str, ev: &PreSignEvidence<'_>) -> Result<(), CliError> {
    let tampering = ev.tampering;
    let findings_json: Vec<Value> = ev.findings.iter().map(finding_to_json).collect();
    let doc = json!({
        "schema_version": 1,
        "stage": "pre_sign",
        "recorded_at": ev.recorded_at,
        "network": network_name(ev.network),
        "decision": decision_name(ev.decision),
        "txid": ev.txid.as_ref().map(format_display_txid),
        "tampering_detected": tampering,
        "compromise_advisory": tampering.then_some(COMPROMISE_ADVISORY),
        "emergency_self_spend_advisory": Value::Null,
        "malformed_reason": ev.malformed_reason,
        "findings": findings_json,
        "raw_payload_sha256": sha256_hex(ev.raw_bytes),
        "raw_payload_hex": hex_encode(ev.raw_bytes),
    });
    write_atomic_json(path, &doc)
}

/// Export a §7 post-sign (`check-signed`) rejection / tampering evidence record.
pub fn export_postsign_evidence(
    path: &str,
    recorded_at: u64,
    network: Network,
    decision: Decision,
    approved_txid: Txid,
    signed_bytes: &[u8],
    findings: &[SignedFinding],
) -> Result<(), CliError> {
    let tampering = findings.iter().any(is_postsign_tampering);
    let emergency = needs_emergency_self_spend(findings);
    let findings_json: Vec<Value> = findings
        .iter()
        .map(|f| {
            json!({
                "tag": signed_finding_tag(f),
                "severity": decision_name(f.severity()),
                "tampering": is_postsign_tampering(f),
                "detail": format!("{f:?}"),
            })
        })
        .collect();
    let doc = json!({
        "schema_version": 1,
        "stage": "post_sign",
        "recorded_at": recorded_at,
        "network": network_name(network),
        "decision": decision_name(decision),
        "approved_txid": format_display_txid(&approved_txid),
        "tampering_detected": tampering,
        "compromise_advisory": tampering.then_some(COMPROMISE_ADVISORY),
        "emergency_self_spend_advisory": emergency.then_some(EMERGENCY_SELF_SPEND_ADVISORY),
        "findings": findings_json,
        "raw_payload_sha256": sha256_hex(signed_bytes),
        "raw_payload_hex": hex_encode(signed_bytes),
    });
    write_atomic_json(path, &doc)
}
