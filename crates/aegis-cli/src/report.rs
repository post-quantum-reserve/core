//! Deterministic human-readable (§6) and JSON report rendering for `aegis-cli`.

use aegis_check::address::Network;
use aegis_check::psbt::Malformed;
use aegis_check::rules::{
    Decision, Finding, FundingSource, GlobalKey, InputKey, OutPoint, OutputKey,
};
use aegis_check::signed::{SignedCheck, SignedFinding};
use aegis_check::summary::{btc, Role, Summary};
use serde_json::{json, Value};

use crate::codec::{format_display_txid, hex_encode, network_name};

/// Process exit code when every check passes (`MATCH`).
pub const EXIT_MATCH: i32 = 0;
/// Process exit code for CLI usage or configuration/file errors.
pub const EXIT_ERROR: i32 = 1;
/// Process exit code when a payment enters a timed hold (`WAIT`).
pub const EXIT_WAIT: i32 = 2;
/// Process exit code when evidence is missing or soft policy blocks (`HOLD`).
pub const EXIT_HOLD: i32 = 3;
/// Process exit code when a rule is definitely broken (`REJECT`).
pub const EXIT_REJECT: i32 = 4;

/// Map a checker [`Decision`] to its deterministic process exit code.
pub fn decision_exit_code(d: Decision) -> i32 {
    match d {
        Decision::Matched => EXIT_MATCH,
        Decision::Wait => EXIT_WAIT,
        Decision::Hold => EXIT_HOLD,
        Decision::Reject => EXIT_REJECT,
    }
}

/// Canonical uppercase name of a [`Decision`].
pub fn decision_name(d: Decision) -> &'static str {
    match d {
        Decision::Matched => "MATCH",
        Decision::Wait => "WAIT",
        Decision::Hold => "HOLD",
        Decision::Reject => "REJECT",
    }
}

fn format_outpoint(o: &OutPoint) -> String {
    format!("{}:{}", format_display_txid(&o.txid), o.vout)
}

fn global_key_name(k: GlobalKey) -> String {
    match k {
        GlobalKey::UnsignedTx => "unsigned_tx".into(),
        GlobalKey::Xpub => "xpub".into(),
        GlobalKey::TxVersion => "tx_version".into(),
        GlobalKey::FallbackLocktime => "fallback_locktime".into(),
        GlobalKey::InputCount => "input_count".into(),
        GlobalKey::OutputCount => "output_count".into(),
        GlobalKey::TxModifiable(f) => format!("tx_modifiable:{f}"),
        GlobalKey::Version => "version".into(),
        GlobalKey::Proprietary => "proprietary".into(),
        GlobalKey::Other(t) => format!("other:{t}"),
    }
}

fn input_key_name(k: InputKey) -> String {
    match k {
        InputKey::NonWitnessUtxo => "non_witness_utxo".into(),
        InputKey::WitnessUtxo => "witness_utxo".into(),
        InputKey::PartialSig => "partial_sig".into(),
        InputKey::SighashType => "sighash_type".into(),
        InputKey::RedeemScript => "redeem_script".into(),
        InputKey::WitnessScript => "witness_script".into(),
        InputKey::Bip32Derivation => "bip32_derivation".into(),
        InputKey::FinalScriptSig => "final_scriptsig".into(),
        InputKey::FinalScriptWitness => "final_scriptwitness".into(),
        InputKey::PreviousTxid => "previous_txid".into(),
        InputKey::OutputIndex => "output_index".into(),
        InputKey::Sequence => "sequence".into(),
        InputKey::RequiredTimeLocktime => "required_time_locktime".into(),
        InputKey::RequiredHeightLocktime => "required_height_locktime".into(),
        InputKey::TapKeySig => "tap_key_sig".into(),
        InputKey::TapScriptSig => "tap_script_sig".into(),
        InputKey::TapLeafScript => "tap_leaf_script".into(),
        InputKey::TapBip32Derivation => "tap_bip32_derivation".into(),
        InputKey::TapInternalKey => "tap_internal_key".into(),
        InputKey::TapMerkleRoot => "tap_merkle_root".into(),
        InputKey::Proprietary => "proprietary".into(),
        InputKey::Other(t) => format!("other:{t}"),
    }
}

fn output_key_name(k: OutputKey) -> String {
    match k {
        OutputKey::RedeemScript => "redeem_script".into(),
        OutputKey::WitnessScript => "witness_script".into(),
        OutputKey::Bip32Derivation => "bip32_derivation".into(),
        OutputKey::Amount => "amount".into(),
        OutputKey::Script => "script".into(),
        OutputKey::TapInternalKey => "tap_internal_key".into(),
        OutputKey::TapTree => "tap_tree".into(),
        OutputKey::TapBip32Derivation => "tap_bip32_derivation".into(),
        OutputKey::Proprietary => "proprietary".into(),
        OutputKey::Other(t) => format!("other:{t}"),
    }
}

/// Canonical snake_case tag of a [`Finding`], matching `vectors/aegis_checker_inputs.json`.
pub fn finding_tag(f: &Finding) -> &'static str {
    use Finding::*;
    match f {
        UnsupportedAccount => "unsupported_account",
        UnsupportedPsbtVersion => "unsupported_psbt_version",
        WindowTooLarge => "window_too_large",
        StaleChainData => "stale_chain_data",
        StaleTip => "stale_tip",
        NoInputs => "no_inputs",
        NoOutputs => "no_outputs",
        DuplicateInput(_) => "duplicate_input",
        GlobalKeyNotAllowed(_) => "global_key_not_allowed",
        InputKeyNotAllowed(..) => "input_key_not_allowed",
        OutputKeyNotAllowed(..) => "output_key_not_allowed",
        PrevTxMismatch(_) => "prev_tx_mismatch",
        PrevIndexMissing(_) => "prev_index_missing",
        FundingConflict(_) => "funding_conflict",
        FundingMissing(_) => "funding_missing",
        InputNotOwned(_) => "input_not_owned",
        SighashNotAllowed(_) => "sighash_not_allowed",
        InputDerivationMismatch(_) => "input_derivation_mismatch",
        OutputDerivationMismatch(_) => "output_derivation_mismatch",
        OutputClaimsOwner(_) => "output_claims_owner",
        NonStandardOutput(_) => "non_standard_output",
        UnknownOutput(_) => "unknown_output",
        SelfInPayment(_) => "self_in_payment",
        SplitChange => "split_change",
        PayeeCoolingOff(_) => "payee_cooling_off",
        AmountOutOfRange => "amount_out_of_range",
        OutputsExceedInputs => "outputs_exceed_inputs",
        FeeOverCap { .. } => "fee_over_cap",
        PayeeCapExceeded(_) => "payee_cap_exceeded",
        PaymentCapExceeded(_) => "payment_cap_exceeded",
        DayCapExceeded(_) => "day_cap_exceeded",
        MonthCapExceeded(_) => "month_cap_exceeded",
        VersionNotTwo => "version_not_two",
        LocktimeNotAllowed => "locktime_not_allowed",
        RelativeTimelock(_) => "relative_timelock",
        RelativeLockAge(_) => "relative_lock_age",
        RbfNotAllowed => "rbf_not_allowed",
        DustOutput(_) => "dust_output",
        IntendedAmountMismatch(_) => "intended_amount_mismatch",
        UnintendedPayee(_) => "unintended_payee",
        PayeeDayCapExceeded(_) => "payee_day_cap_exceeded",
        PayeeMonthCapExceeded(_) => "payee_month_cap_exceeded",
        IntendedOutputCount(_) => "intended_output_count",
        IntendedScriptMismatch(_) => "intended_script_mismatch",
        HoldNotReleased => "hold_not_released",
    }
}

/// Format a [`Finding`] as structured JSON.
pub fn finding_to_json(f: &Finding) -> Value {
    use Finding::*;
    let tag = finding_tag(f);
    let severity = decision_name(f.severity());
    match f {
        DuplicateInput(o)
        | PrevTxMismatch(o)
        | PrevIndexMissing(o)
        | FundingConflict(o)
        | FundingMissing(o)
        | InputNotOwned(o)
        | SighashNotAllowed(o)
        | InputDerivationMismatch(o)
        | RelativeTimelock(o)
        | RelativeLockAge(o) => json!({
            "tag": tag,
            "severity": severity,
            "outpoint": { "txid": format_display_txid(&o.txid), "vout": o.vout },
        }),
        GlobalKeyNotAllowed(k) => json!({
            "tag": tag,
            "severity": severity,
            "key": global_key_name(*k),
        }),
        InputKeyNotAllowed(o, k) => json!({
            "tag": tag,
            "severity": severity,
            "outpoint": { "txid": format_display_txid(&o.txid), "vout": o.vout },
            "key": input_key_name(*k),
        }),
        OutputKeyNotAllowed(s, k) => json!({
            "tag": tag,
            "severity": severity,
            "script": hex_encode(s),
            "key": output_key_name(*k),
        }),
        OutputDerivationMismatch(s)
        | OutputClaimsOwner(s)
        | NonStandardOutput(s)
        | UnknownOutput(s)
        | SelfInPayment(s)
        | DustOutput(s)
        | UnintendedPayee(s) => json!({
            "tag": tag,
            "severity": severity,
            "script": hex_encode(s),
        }),
        PayeeCoolingOff(n)
        | PayeeCapExceeded(n)
        | PayeeDayCapExceeded(n)
        | PayeeMonthCapExceeded(n)
        | IntendedAmountMismatch(n)
        | IntendedOutputCount(n)
        | IntendedScriptMismatch(n) => json!({
            "tag": tag,
            "severity": severity,
            "payee": n,
        }),
        FeeOverCap { fee, cap } => json!({
            "tag": tag,
            "severity": severity,
            "fee": fee.to_string(),
            "cap": cap.to_string(),
        }),
        PaymentCapExceeded(amt) | DayCapExceeded(amt) | MonthCapExceeded(amt) => json!({
            "tag": tag,
            "severity": severity,
            "amount": amt.to_string(),
        }),
        _ => json!({
            "tag": tag,
            "severity": severity,
        }),
    }
}

/// Human-readable one-line summary of a [`Finding`].
pub fn finding_label(f: &Finding) -> String {
    use Finding::*;
    let tag = finding_tag(f);
    match f {
        DuplicateInput(o)
        | PrevTxMismatch(o)
        | PrevIndexMissing(o)
        | FundingConflict(o)
        | FundingMissing(o)
        | InputNotOwned(o)
        | SighashNotAllowed(o)
        | InputDerivationMismatch(o)
        | RelativeTimelock(o)
        | RelativeLockAge(o) => format!("{tag}({})", format_outpoint(o)),
        GlobalKeyNotAllowed(k) => format!("{tag}({})", global_key_name(*k)),
        InputKeyNotAllowed(o, k) => {
            format!("{tag}({}, {})", format_outpoint(o), input_key_name(*k))
        }
        OutputKeyNotAllowed(s, k) => {
            format!("{tag}({}, {})", hex_encode(s), output_key_name(*k))
        }
        OutputDerivationMismatch(s)
        | OutputClaimsOwner(s)
        | NonStandardOutput(s)
        | UnknownOutput(s)
        | SelfInPayment(s)
        | DustOutput(s)
        | UnintendedPayee(s) => format!("{tag}({})", hex_encode(s)),
        PayeeCoolingOff(n)
        | PayeeCapExceeded(n)
        | PayeeDayCapExceeded(n)
        | PayeeMonthCapExceeded(n)
        | IntendedAmountMismatch(n)
        | IntendedOutputCount(n)
        | IntendedScriptMismatch(n) => format!("{tag}({n})"),
        FeeOverCap { fee, cap } => format!("{tag}(fee={fee}, cap={cap})"),
        PaymentCapExceeded(a) | DayCapExceeded(a) | MonthCapExceeded(a) => format!("{tag}({a})"),
        _ => tag.to_string(),
    }
}

fn network_banner(network: Network) -> String {
    match network {
        Network::Mainnet => "mainnet".into(),
        other => format!("{} [NON-MAINNET]", network_name(other).to_ascii_uppercase()),
    }
}

/// Render the §6 human-readable summary screen for a decoded PSBT.
pub fn render_summary_human(s: &Summary) -> String {
    let mut lines = Vec::new();
    let d_name = decision_name(s.decision);
    if s.findings.is_empty() {
        lines.push(format!("DECISION: {d_name}"));
    } else {
        let reasons: Vec<String> = s.findings.iter().map(finding_label).collect();
        lines.push(format!("DECISION: {d_name} — {}", reasons.join(", ")));
    }
    lines.push(format!("NETWORK: {}", network_banner(s.network)));
    lines.push(format!("TXID: {}", format_display_txid(&s.txid)));

    for (idx, out) in s.outputs.iter().enumerate() {
        let addr_grouped = out.address_grouped.as_deref().unwrap_or("<no-address>");
        let addr_full = out.address.as_deref().unwrap_or("<no-address>");
        match &out.role {
            Role::Payee(name) => {
                lines.push(format!(
                    "OUT {idx}: PAYEE {name} | {} BTC ({} sats) | {addr_grouped}",
                    out.btc, out.sats
                ));
            }
            Role::Change(n) => {
                lines.push(format!(
                    "OUT {idx}: CHANGE | {} BTC ({} sats) | returns to your wallet, internal address {n}",
                    out.btc, out.sats
                ));
            }
            Role::SelfOut(n) => {
                lines.push(format!(
                    "OUT {idx}: SELF | {} BTC ({} sats) | returns to your wallet, receive address {n} | {addr_grouped}",
                    out.btc, out.sats
                ));
            }
            Role::Unknown => {
                let target = if out.address.is_some() {
                    addr_full.to_string()
                } else {
                    format!("script:{}", hex_encode(&out.script))
                };
                lines.push(format!(
                    "OUT {idx}: [RED/UNKNOWN] | {} BTC ({} sats) | {target}",
                    out.btc, out.sats
                ));
            }
        }
    }

    match (s.fee, s.fee_rate.as_deref()) {
        (Some(f), Some(rate)) => {
            lines.push(format!(
                "FEE: {f} sats ({rate} sat/vB, nominal {} vB)",
                s.vsize
            ));
        }
        (Some(f), None) => {
            lines.push(format!("FEE: {f} sats (nominal {} vB)", s.vsize));
        }
        (None, _) => {
            lines.push(format!("FEE: unknown (nominal {} vB)", s.vsize));
        }
    }

    match s.debit {
        Some(d) => lines.push(format!("DEBIT: {d} sats ({} BTC)", btc(d))),
        None => lines.push("DEBIT: unknown".into()),
    }

    for (idx, inp) in s.inputs.iter().enumerate() {
        let amt = match (inp.sats, inp.source) {
            (Some(v), Some(FundingSource::Verified)) => format!("{v} sats (verified)"),
            (Some(v), Some(FundingSource::TaprootClaim)) => {
                format!("{v} sats (taproot witness_utxo)")
            }
            _ => "unknown".into(),
        };
        lines.push(format!(
            "IN {idx}: {}:{} | {amt}",
            inp.txid_display, inp.outpoint.vout
        ));
    }

    if let Some(rel) = s.release_time {
        lines.push(format!(
            "WAIT RELEASE: unix {rel} (timed hold; Cancel payment remains available until release)"
        ));
    }

    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// Render a decoded PSBT [`Summary`] as deterministic JSON.
pub fn render_summary_json(s: &Summary) -> String {
    let outputs: Vec<Value> = s
        .outputs
        .iter()
        .enumerate()
        .map(|(idx, o)| {
            let role_val = match &o.role {
                Role::Payee(name) => json!({ "kind": "payee", "name": name }),
                Role::Change(n) => json!({ "kind": "change", "index": n }),
                Role::SelfOut(n) => json!({ "kind": "self", "index": n }),
                Role::Unknown => json!({ "kind": "unknown" }),
            };
            json!({
                "index": idx,
                "role": role_val,
                "sats": o.sats,
                "btc": o.btc,
                "address": o.address,
                "address_grouped": o.address_grouped,
                "script": hex_encode(&o.script),
            })
        })
        .collect();

    let inputs: Vec<Value> = s
        .inputs
        .iter()
        .enumerate()
        .map(|(idx, i)| {
            let src = i.source.map(|f| match f {
                FundingSource::Verified => "verified",
                FundingSource::TaprootClaim => "taproot_claim",
            });
            json!({
                "index": idx,
                "txid": i.txid_display,
                "vout": i.outpoint.vout,
                "sats": i.sats,
                "source": src,
            })
        })
        .collect();

    let findings: Vec<Value> = s.findings.iter().map(finding_to_json).collect();
    let release = s.release_time.and_then(|r| u64::try_from(r).ok());

    let doc = json!({
        "decision": decision_name(s.decision),
        "decode_status": "ok",
        "network": network_name(s.network),
        "network_highlighted": s.network != Network::Mainnet,
        "txid": format_display_txid(&s.txid),
        "findings": findings,
        "fee_sats": s.fee,
        "vsize": s.vsize,
        "fee_rate_sat_vb": s.fee_rate,
        "debit_sats": s.debit,
        "release_time": release,
        "outputs": outputs,
        "inputs": inputs,
    });
    let mut out = doc.to_string();
    out.push('\n');
    out
}

/// Render a non-decodable (`Malformed`, `Unsupported`, or `UnreadableInput`)
/// PSBT check result in human-readable or JSON form.
pub fn render_undecoded(
    decision: Decision,
    network: Network,
    status: &str,
    detail: &str,
    as_json: bool,
) -> String {
    if as_json {
        let doc = json!({
            "decision": decision_name(decision),
            "decode_status": status,
            "detail": detail,
            "network": network_name(network),
            "network_highlighted": network != Network::Mainnet,
            "findings": [],
        });
        let mut out = doc.to_string();
        out.push('\n');
        out
    } else {
        format!(
            "DECISION: {} — {status}: {detail}\nNETWORK: {}\n",
            decision_name(decision),
            network_banner(network)
        )
    }
}

/// Format a [`Malformed`] PSBT error tag cleanly.
pub fn malformed_detail(m: &Malformed) -> String {
    format!("{m:?}")
}

/// Canonical snake_case tag of a [`SignedFinding`] (§5.4).
pub fn signed_finding_tag(f: &SignedFinding) -> &'static str {
    use SignedFinding::*;
    match f {
        UnsupportedPsbtVersion(_) => "unsupported_psbt_version",
        MalformedPsbt(_) => "malformed_psbt",
        MalformedTx(_) => "malformed_tx",
        MalformedFinalWitness(_) => "malformed_final_witness",
        FieldForOtherVersion => "field_for_other_version",
        PartlyFinalized => "partly_finalized",
        NotFinalizable(_) => "not_finalizable",
        NotApproved => "not_approved",
        UnsupportedScript(_) => "unsupported_script",
        ScriptSigNotEmpty(_) => "scriptsig_not_empty",
        WitnessShape(_) => "witness_shape",
        SignatureEncoding(_) => "signature_encoding",
        HighS(_) => "high_s",
        SighashNotAll(_) => "sighash_not_all",
        KeyNotCompressed(_) => "key_not_compressed",
        KeyMismatch(_) => "key_mismatch",
        BadSignature(_) => "bad_signature",
        RepeatedNonce(_) => "repeated_nonce",
        FeeOverCap { .. } => "fee_over_cap",
    }
}

/// What the nonces were compared with (§5.4 step 6); null when nothing was.
fn earlier_json(sc: &SignedCheck) -> Value {
    sc.earlier.map_or(
        Value::Null,
        |e| json!({ "compared": e.compared, "unverified": e.unverified }),
    )
}

/// Render [`SignedCheck`] as JSON (`--json`).
pub fn render_signed_json(sc: &SignedCheck, txid: Option<[u8; 32]>) -> String {
    let findings: Vec<Value> = sc
        .findings
        .iter()
        .map(|f| {
            json!({
                "tag": signed_finding_tag(f),
                "severity": decision_name(f.severity()),
                "detail": format!("{f:?}"),
            })
        })
        .collect();
    let doc = json!({
        "decision": decision_name(sc.decision),
        "txid": txid.as_ref().map(format_display_txid),
        "tx_hex": sc.tx.as_deref().map(hex_encode),
        "findings": findings,
        "earlier_signatures": earlier_json(sc),
    });
    let mut out = doc.to_string();
    out.push('\n');
    out
}

/// Render [`SignedCheck`] plus `--broadcast` outcome as JSON (`--json --broadcast`).
pub(crate) fn render_signed_broadcast_json(
    decision: Decision,
    sc: &SignedCheck,
    txid: Option<[u8; 32]>,
    tx_bytes: Option<&[u8]>,
    broadcast: bool,
    broadcast_error: Option<&str>,
) -> String {
    let findings: Vec<Value> = sc
        .findings
        .iter()
        .map(|f| {
            json!({
                "tag": signed_finding_tag(f),
                "severity": decision_name(f.severity()),
                "detail": format!("{f:?}"),
            })
        })
        .collect();
    let doc = json!({
        "decision": decision_name(decision),
        "txid": txid.as_ref().map(format_display_txid),
        "tx_hex": tx_bytes.map(hex_encode),
        "findings": findings,
        "earlier_signatures": earlier_json(sc),
        "broadcast": broadcast,
        "broadcast_error": broadcast_error,
    });
    let mut out = doc.to_string();
    out.push('\n');
    out
}
