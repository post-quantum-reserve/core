//! Shareable report of a refused payment (`aegis/phone-verifier.md` §7.1).
//!
//! Built from a fixed allowlist of fields produced by [`aegis_check`], never by
//! copying a PSBT and stripping fields or serializing [`Summary`] whole:
//!
//! - [`ReportScope::Default`] leaves out extended public keys, public keys,
//!   derivation paths, master fingerprints, payee names and labels. Findings on
//!   payee-named rules refer to `"a payee"` and list the payment's payee output
//!   indices; findings on key, derivation-path, fingerprint or payee-name
//!   comparisons report the rule, input or output index, and the field names
//!   that differed without their values.
//! - [`ReportScope::WithAccountDetails`] adds the caller-supplied account
//!   descriptor, the derivation chain and index of each owner input and output,
//!   the active policy rules and address windows, the payee book (names,
//!   addresses and limits), and the expected and actual values of those
//!   key/path/fingerprint/payee-name rules so a full recheck can run.
//! - Both forms omit signatures, witnesses and any signed transaction bytes.
//!   A post-signing refusal ([`build_signed_report`]) takes only [`Approved`]
//!   and its [`SignedFinding`]s, never the signer's returned bytes.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use aegis_check::address::{address, Network};
use aegis_check::backup::path_text;
use aegis_check::psbt::{Malformed, Map};
use aegis_check::rules::{
    cap_limit, dust_limit, input_funding, owner_keys, script_kind, waived, Amount, CapKind, Chain,
    Context, Decision, Derivation, DerivedKey, Finding, FundingSource, GlobalKey, Input, InputKey,
    OutPoint, Output, OutputKey, Payee, Psbt, Rules, ScriptKind, TxOut, DAY, MAX_MONEY,
};
use aegis_check::signed::{unsigned_tx, Approved, SignedFinding};
use aegis_check::summary::{summarize, Role, Summary};
use aegis_check::time::Clocks;
use aegis_check::tx::{ParseError, Tx};
use serde_json::Value;

/// Fixed `format` identifier written at the top of every report.
pub const FORMAT: &str = "aegis-refusal-report";

/// Fixed `format_version` written at the top of every report.
pub const FORMAT_VERSION: u64 = 1;

/// Mandatory disclaimer included verbatim in every report (§7.1).
pub const NOTICE: &str =
    "This report is a record made by the phone's owner. It does not prove that a payment was checked.";

/// The synced chain tip used for the check (§7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainTip {
    pub height: u64,
    /// Block hash in internal byte order (serialized in display/byte-reversed hex,
    /// matching Bitcoin block explorers and transaction txids).
    pub hash: [u8; 32],
    /// Block timestamp (Unix seconds).
    pub time: u64,
}

/// Caller-supplied metadata for a refusal report (§7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportMeta<'a> {
    pub app_version: &'a str,
    pub network: Network,
    /// Unix time in seconds when the refusal was recorded.
    pub date: u64,
    pub chain_tip: ChainTip,
}

/// Explicit choice between the default redacted report and the full-recheck
/// report that includes account and payee details (§7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportScope<'a> {
    /// Default shareable report: omits extended keys, public keys, derivation
    /// paths, fingerprints and payee names.
    Default,
    /// Extended report (shown behind an explicit warning in the app): adds the
    /// account descriptor, owner input/output derivation chains and indices,
    /// policy rules, payee names with their addresses, and sensitive rule
    /// comparison values. Signatures and witnesses remain excluded.
    WithAccountDetails { account_descriptor: &'a str },
}

/// Why a refusal report could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportError {
    /// The payment matched every check (`MATCH` / no findings), so nothing was refused.
    NotRefused,
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReportError::NotRefused => {
                f.write_str("cannot build a refusal report for a payment that matched")
            }
        }
    }
}

// ---------------------------------------------------------------- JSON tree

enum Node {
    Null,
    Bool(bool),
    U64(u64),
    U128(u128),
    Str(String),
    Array(Vec<Node>),
    Object(Vec<(&'static str, Node)>),
}

impl Node {
    fn str(s: impl Into<String>) -> Node {
        Node::Str(s.into())
    }

    fn write_into(&self, out: &mut String, indent: usize) {
        match self {
            Node::Null => out.push_str("null"),
            Node::Bool(true) => out.push_str("true"),
            Node::Bool(false) => out.push_str("false"),
            Node::U64(n) => out.push_str(&alloc::format!("{n}")),
            Node::U128(n) => out.push_str(&alloc::format!("{n}")),
            // Delegate RFC 8259 string quoting and escaping to serde_json.
            Node::Str(s) => out.push_str(&Value::String(s.clone()).to_string()),
            Node::Array(items) => {
                if items.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                let child = indent + 2;
                for (i, item) in items.iter().enumerate() {
                    push_spaces(out, child);
                    item.write_into(out, child);
                    if i + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                push_spaces(out, indent);
                out.push(']');
            }
            Node::Object(fields) => {
                if fields.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                let child = indent + 2;
                for (i, (key, val)) in fields.iter().enumerate() {
                    push_spaces(out, child);
                    out.push_str(&Value::String((*key).to_string()).to_string());
                    out.push_str(": ");
                    val.write_into(out, child);
                    if i + 1 < fields.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                push_spaces(out, indent);
                out.push('}');
            }
        }
    }
}

fn push_spaces(out: &mut String, n: usize) {
    for _ in 0..n {
        out.push(' ');
    }
}

fn render_json(root: &Node) -> String {
    let mut out = String::new();
    root.write_into(&mut out, 0);
    out.push('\n');
    out
}

// ---------------------------------------------------------------- Encoding helpers

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

fn display_hash(h: &[u8; 32]) -> String {
    let mut rev = *h;
    rev.reverse();
    hex(&rev)
}

fn decision_name(d: Decision) -> &'static str {
    match d {
        Decision::Matched => "MATCH",
        Decision::Wait => "WAIT",
        Decision::Hold => "HOLD",
        Decision::Reject => "REJECT",
    }
}

fn network_name(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
    }
}

fn chain_name(c: Chain) -> &'static str {
    match c {
        Chain::External => "external",
        Chain::Internal => "internal",
    }
}

fn script_kind_name(k: ScriptKind) -> &'static str {
    match k {
        ScriptKind::P2wpkh => "p2wpkh",
        ScriptKind::P2wsh => "p2wsh",
        ScriptKind::P2tr => "p2tr",
        ScriptKind::P2pkh => "p2pkh",
        ScriptKind::P2sh => "p2sh",
        ScriptKind::OpReturn => "op_return",
        ScriptKind::Other => "other",
    }
}

fn role_class_name(r: &Role) -> &'static str {
    match r {
        Role::Payee(_) => "payee",
        Role::Change(_) => "change",
        Role::SelfOut(_) => "self",
        Role::Unknown => "unknown",
    }
}

fn global_key_name(k: GlobalKey) -> String {
    match k {
        GlobalKey::UnsignedTx => "unsigned_tx".into(),
        GlobalKey::Xpub => "global_xpub".into(),
        GlobalKey::TxVersion => "tx_version".into(),
        GlobalKey::FallbackLocktime => "fallback_locktime".into(),
        GlobalKey::InputCount => "input_count".into(),
        GlobalKey::OutputCount => "output_count".into(),
        GlobalKey::TxModifiable(flags) => alloc::format!("tx_modifiable:{flags}"),
        GlobalKey::Version => "version".into(),
        GlobalKey::Proprietary => "proprietary".into(),
        GlobalKey::Other(t) => alloc::format!("other:{t}"),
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
        InputKey::Other(t) => alloc::format!("other:{t}"),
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
        OutputKey::Other(t) => alloc::format!("other:{t}"),
    }
}

fn map_name(m: Map) -> &'static str {
    match m {
        Map::Global => "global",
        Map::Input => "input",
        Map::Output => "output",
    }
}

fn parse_error_name(e: ParseError) -> &'static str {
    match e {
        ParseError::Truncated => "truncated",
        ParseError::NonMinimalCompactSize => "non_minimal_compact_size",
        ParseError::TrailingBytes => "trailing_bytes",
        ParseError::BadWitness => "bad_witness",
        ParseError::WitnessNotAllowed => "witness_not_allowed",
    }
}

fn malformed_node(m: &Malformed) -> Node {
    match m {
        Malformed::BadMagic => Node::str("bad_magic"),
        Malformed::Parse(e) => Node::Object(vec![
            ("kind", Node::str("parse")),
            ("error", Node::str(parse_error_name(*e))),
        ]),
        Malformed::DuplicateKey => Node::str("duplicate_key"),
        Malformed::BadField(map, key_type) => Node::Object(vec![
            ("kind", Node::str("bad_field")),
            ("map", Node::str(map_name(*map))),
            ("key_type", Node::U64(*key_type)),
        ]),
        Malformed::MissingUnsignedTx => Node::str("missing_unsigned_tx"),
        Malformed::UnsignedTxNotEmpty => Node::str("unsigned_tx_not_empty"),
        Malformed::MissingV2Field(map, key_type) => Node::Object(vec![
            ("kind", Node::str("missing_v2_field")),
            ("map", Node::str(map_name(*map))),
            ("key_type", Node::U64(*key_type)),
        ]),
        Malformed::LocktimeConflict => Node::str("locktime_conflict"),
    }
}

fn outpoint_node(o: &OutPoint) -> Node {
    Node::Object(vec![
        ("txid", Node::Str(display_hash(&o.txid))),
        ("vout", Node::U64(u64::from(o.vout))),
    ])
}

fn derivation_node(c: Chain, index: u32) -> Node {
    Node::Object(vec![
        ("chain", Node::str(chain_name(c))),
        ("index", Node::U64(u64::from(index))),
    ])
}

fn address_or_script(network: Network, script: &[u8]) -> String {
    match address(network, script) {
        Some(a) => a,
        None => alloc::format!("script:{}", hex(script)),
    }
}

// ---------------------------------------------------------------- Entry points

/// Build a shareable JSON report for a payment refused before signing (§7.1).
///
/// Returns [`ReportError::NotRefused`] when [`summarize`] decides [`Decision::Matched`].
pub fn build_psbt_report(
    ctx: &Context,
    psbt: &Psbt,
    meta: &ReportMeta<'_>,
    scope: ReportScope<'_>,
) -> Result<String, ReportError> {
    let summary = summarize(ctx, psbt, meta.network);
    if summary.decision == Decision::Matched || summary.findings.is_empty() {
        return Err(ReportError::NotRefused);
    }
    let established = input_funding(ctx, psbt);
    let utx = unsigned_tx(psbt);
    let owned = owner_keys(&ctx.account);
    let with_account = match scope {
        ReportScope::Default => false,
        ReportScope::WithAccountDetails { .. } => true,
    };

    let mut cursors = FindingCursors::new(ctx, psbt);
    let findings_nodes: Vec<Node> = summary
        .findings
        .iter()
        .map(|f| {
            render_psbt_finding(
                f,
                ctx,
                psbt,
                &summary,
                &established,
                &owned,
                meta.network,
                with_account,
                &mut cursors,
            )
        })
        .collect();

    let inputs_nodes: Vec<Node> = psbt
        .inputs
        .iter()
        .zip(&established)
        .enumerate()
        .map(|(idx, (inp, est))| {
            let (txout, verified) = resolve_psbt_input(ctx, inp, est.as_ref());
            build_input_node(idx, &inp.prevout, txout, verified, &owned, with_account)
        })
        .collect();

    let outputs_nodes: Vec<Node> = summary
        .outputs
        .iter()
        .enumerate()
        .map(|(idx, out)| {
            build_output_node(
                idx,
                out.sats,
                out.address.as_deref(),
                &out.script,
                &out.role,
                &owned,
                with_account,
            )
        })
        .collect();

    Ok(render_report_document(
        meta,
        "pre_sign",
        summary.decision,
        findings_nodes,
        &utx,
        inputs_nodes,
        outputs_nodes,
        ctx,
        scope,
    ))
}

/// Build a shareable JSON report for a refused signer return (§5.4, §7.1).
///
/// Built strictly from [`Approved`] and its [`SignedFinding`]s so the signer's
/// returned bytes, signatures and witnesses can never appear in either report
/// form. Returns [`ReportError::NotRefused`] when `findings` is empty.
pub fn build_signed_report(
    ctx: &Context,
    approved: &Approved,
    findings: &[SignedFinding],
    meta: &ReportMeta<'_>,
    scope: ReportScope<'_>,
) -> Result<String, ReportError> {
    if findings.is_empty() {
        return Err(ReportError::NotRefused);
    }
    let decision = if findings.iter().any(|f| f.severity() == Decision::Reject) {
        Decision::Reject
    } else {
        Decision::Hold
    };
    let utx = approved.tx();
    let funding = approved.funding();
    let owned = owner_keys(&ctx.account);
    let with_account = match scope {
        ReportScope::Default => false,
        ReportScope::WithAccountDetails { .. } => true,
    };
    let all_taproot = funding
        .iter()
        .all(|o| script_kind(&o.script) == ScriptKind::P2tr);

    let inputs_nodes: Vec<Node> = utx
        .inputs
        .iter()
        .zip(funding)
        .enumerate()
        .map(|(idx, (txin, txout))| {
            let verified = match chain_utxo(ctx, &txin.prevout) {
                Some(chain_out) => chain_out == txout,
                None => !all_taproot,
            };
            build_input_node(
                idx,
                &txin.prevout,
                Some(txout),
                verified,
                &owned,
                with_account,
            )
        })
        .collect();

    let summary = summarize_approved(ctx, approved, meta.network);
    let outputs_nodes: Vec<Node> = summary
        .outputs
        .iter()
        .enumerate()
        .map(|(idx, out)| {
            build_output_node(
                idx,
                out.sats,
                out.address.as_deref(),
                &out.script,
                &out.role,
                &owned,
                with_account,
            )
        })
        .collect();

    let findings_nodes: Vec<Node> = findings
        .iter()
        .map(|f| render_signed_finding(f, approved, &owned, with_account))
        .collect();

    Ok(render_report_document(
        meta,
        "signed_return",
        decision,
        findings_nodes,
        utx,
        inputs_nodes,
        outputs_nodes,
        ctx,
        scope,
    ))
}

#[allow(clippy::too_many_arguments)]
fn render_report_document(
    meta: &ReportMeta<'_>,
    stage: &'static str,
    decision: Decision,
    findings: Vec<Node>,
    utx: &Tx,
    inputs: Vec<Node>,
    outputs: Vec<Node>,
    ctx: &Context,
    scope: ReportScope<'_>,
) -> String {
    let tx_bytes = utx.serialize_no_witness();
    let txid = utx.txid();
    let mut fields = vec![
        ("format", Node::str(FORMAT)),
        ("format_version", Node::U64(FORMAT_VERSION)),
        ("notice", Node::str(NOTICE)),
        ("app_version", Node::str(meta.app_version)),
        ("network", Node::str(network_name(meta.network))),
        ("date", Node::U64(meta.date)),
        ("stage", Node::str(stage)),
        ("decision", Node::str(decision_name(decision))),
        ("findings", Node::Array(findings)),
        ("txid", Node::Str(display_hash(&txid))),
        ("unsigned_tx", Node::Str(hex(&tx_bytes))),
        ("inputs", Node::Array(inputs)),
        ("outputs", Node::Array(outputs)),
        (
            "chain_tip",
            Node::Object(vec![
                ("height", Node::U64(meta.chain_tip.height)),
                ("hash", Node::Str(display_hash(&meta.chain_tip.hash))),
                ("time", Node::U64(meta.chain_tip.time)),
            ]),
        ),
    ];

    match scope {
        ReportScope::Default => {}
        ReportScope::WithAccountDetails { account_descriptor } => {
            fields.push(("account_descriptor", Node::str(account_descriptor)));
            fields.push(("rules", rules_node(&ctx.rules)));
            fields.push((
                "window",
                Node::Object(vec![
                    (
                        "external",
                        Node::U64(u64::from(ctx.account.window.external)),
                    ),
                    (
                        "internal",
                        Node::U64(u64::from(ctx.account.window.internal)),
                    ),
                ]),
            ));
            fields.push((
                "payees",
                Node::Array(
                    ctx.payees
                        .iter()
                        .map(|p| payee_node(p, meta.network))
                        .collect(),
                ),
            ));
        }
    }

    render_json(&Node::Object(fields))
}

fn rules_node(r: &Rules) -> Node {
    Node::Object(vec![
        ("fee_rate_cap", Node::U64(r.fee_rate_cap)),
        ("fee_cap", Node::U64(r.fee_cap)),
        ("payment_cap", Node::U64(r.payment_cap)),
        ("day_cap", Node::U64(r.day_cap)),
        ("month_cap", Node::U64(r.month_cap)),
        ("allow_rbf", Node::Bool(r.allow_rbf)),
    ])
}

fn payee_node(p: &Payee, network: Network) -> Node {
    let addresses = p
        .scripts
        .iter()
        .map(|s| Node::Str(address_or_script(network, s)))
        .collect();
    Node::Object(vec![
        ("name", Node::Str(p.name.clone())),
        ("addresses", Node::Array(addresses)),
        ("enrolled_at", Node::U64(p.enrolled_at)),
        ("cooling_off", Node::U64(p.cooling_off)),
        ("cap", p.cap.map(Node::U64).unwrap_or(Node::Null)),
        ("day_cap", p.day_cap.map(Node::U64).unwrap_or(Node::Null)),
        (
            "month_cap",
            p.month_cap.map(Node::U64).unwrap_or(Node::Null),
        ),
    ])
}

fn build_input_node(
    idx: usize,
    prevout: &OutPoint,
    txout: Option<&TxOut>,
    verified: bool,
    owned: &BTreeMap<&[u8], &DerivedKey>,
    with_account: bool,
) -> Node {
    let mut fields = vec![
        ("index", Node::U64(idx as u64)),
        ("txid", Node::Str(display_hash(&prevout.txid))),
        ("vout", Node::U64(u64::from(prevout.vout))),
        (
            "amount",
            txout.map(|o| Node::U64(o.value)).unwrap_or(Node::Null),
        ),
        (
            "script",
            txout
                .map(|o| Node::Str(hex(&o.script)))
                .unwrap_or(Node::Null),
        ),
        ("verified", Node::Bool(verified)),
    ];
    if with_account {
        let deriv = txout
            .and_then(|o| owned.get(o.script.as_slice()).copied())
            .map(|dk| derivation_node(dk.chain, dk.index))
            .unwrap_or(Node::Null);
        fields.push(("derivation", deriv));
    }
    Node::Object(fields)
}

fn build_output_node(
    idx: usize,
    sats: u64,
    addr: Option<&str>,
    script: &[u8],
    role: &Role,
    owned: &BTreeMap<&[u8], &DerivedKey>,
    with_account: bool,
) -> Node {
    let mut fields = vec![
        ("index", Node::U64(idx as u64)),
        ("amount", Node::U64(sats)),
        ("address", addr.map(Node::str).unwrap_or(Node::Null)),
        ("script", Node::Str(hex(script))),
        ("class", Node::str(role_class_name(role))),
    ];
    if with_account {
        let payee = match role {
            Role::Payee(name) => Node::Str(name.clone()),
            Role::Change(_) | Role::SelfOut(_) | Role::Unknown => Node::Null,
        };
        let deriv = match role {
            Role::Change(i) => derivation_node(Chain::Internal, *i),
            Role::SelfOut(i) => derivation_node(Chain::External, *i),
            Role::Payee(_) | Role::Unknown => match owned.get(script).copied() {
                Some(dk) => derivation_node(dk.chain, dk.index),
                None => Node::Null,
            },
        };
        fields.push(("payee", payee));
        fields.push(("derivation", deriv));
    }
    Node::Object(fields)
}

// ---------------------------------------------------------------- Funding & summary helpers

fn nwu_output(inp: &Input) -> Option<&TxOut> {
    match &inp.non_witness_utxo {
        Some(prev) if prev.txid == inp.prevout.txid => prev.outputs.get(inp.prevout.vout as usize),
        _ => None,
    }
}

fn chain_utxo<'a>(ctx: &'a Context, op: &OutPoint) -> Option<&'a TxOut> {
    ctx.chain
        .utxos
        .iter()
        .find(|(o, _)| o == op)
        .map(|(_, out)| out)
}

fn resolve_psbt_input<'a>(
    ctx: &'a Context,
    inp: &'a Input,
    est: Option<&'a aegis_check::rules::Funding>,
) -> (Option<&'a TxOut>, bool) {
    if matches!((nwu_output(inp), chain_utxo(ctx, &inp.prevout)), (Some(a), Some(b)) if a != b) {
        return (inp.witness_utxo.as_ref(), false);
    }
    match est {
        Some(f) => match f.source {
            FundingSource::Verified => (Some(&f.txout), true),
            FundingSource::TaprootClaim => (Some(&f.txout), false),
        },
        None => (inp.witness_utxo.as_ref(), false),
    }
}

fn summarize_approved(ctx: &Context, approved: &Approved, network: Network) -> Summary {
    let utx = approved.tx();
    let psbt = Psbt {
        psbt_version: 0,
        global_keys: vec![GlobalKey::UnsignedTx],
        txid: utx.txid(),
        tx_version: utx.version,
        locktime: utx.locktime,
        inputs: utx
            .inputs
            .iter()
            .map(|i| Input {
                prevout: i.prevout,
                sequence: i.sequence,
                keys: Vec::new(),
                non_witness_utxo: None,
                witness_utxo: None,
                sighash: None,
                derivations: Vec::new(),
                tap_internal_key: None,
            })
            .collect(),
        outputs: utx
            .outputs
            .iter()
            .map(|o| Output {
                txout: o.clone(),
                keys: Vec::new(),
                derivations: Vec::new(),
                tap_internal_key: None,
            })
            .collect(),
    };
    let mut ctx_with_funding = ctx.clone();
    for (txin, txout) in utx.inputs.iter().zip(approved.funding()) {
        if !ctx_with_funding
            .chain
            .utxos
            .iter()
            .any(|(o, _)| *o == txin.prevout)
        {
            ctx_with_funding
                .chain
                .utxos
                .push((txin.prevout, txout.clone()));
        }
    }
    summarize(&ctx_with_funding, &psbt, network)
}

// ---------------------------------------------------------------- Finding rendering

struct FindingCursors {
    input_by_rule: BTreeMap<(&'static str, OutPoint), usize>,
    output_by_rule: BTreeMap<(&'static str, Vec<u8>), usize>,
    cooling_ends: Vec<(String, u128)>,
    cooling_pos: usize,
    payee_caps: Vec<(String, u64)>,
    payee_caps_pos: usize,
    payee_day_caps: Vec<(String, u64)>,
    payee_day_caps_pos: usize,
    payee_month_caps: Vec<(String, u64)>,
    payee_month_caps_pos: usize,
}

impl FindingCursors {
    fn new(ctx: &Context, psbt: &Psbt) -> Self {
        let mut payee_by_script: BTreeMap<&[u8], &Payee> = BTreeMap::new();
        for e in &ctx.payees {
            for s in &e.scripts {
                payee_by_script.entry(s.as_slice()).or_insert(e);
            }
        }
        let rule_clock = Clocks::new(ctx.now, ctx.chain.mtp).rule();
        let mut cooling_ends = Vec::new();
        for o in &psbt.outputs {
            if let Some(e) = payee_by_script.get(o.txout.script.as_slice()).copied() {
                let end = cooling_end(e);
                if !rule_clock.reached(end) {
                    cooling_ends.push((e.name.clone(), end));
                }
            }
        }
        let (mut payee_caps, mut payee_day_caps, mut payee_month_caps) =
            (Vec::new(), Vec::new(), Vec::new());
        for e in &ctx.payees {
            let paid = paid_to_name(ctx, psbt, &e.name);
            if let Some(c) = e.cap {
                if u128::from(c) < paid && !waived(ctx, psbt, &CapKind::Payee(e.name.clone())) {
                    payee_caps.push((e.name.clone(), c));
                }
            }
            if let Some(c) = e.day_cap {
                if paid > 0
                    && u128::from(c) < payee_window_total(ctx, psbt, &e.name, DAY) + paid
                    && !waived(ctx, psbt, &CapKind::PayeeDay(e.name.clone()))
                {
                    payee_day_caps.push((e.name.clone(), c));
                }
            }
            if let Some(c) = e.month_cap {
                if paid > 0
                    && u128::from(c) < payee_window_total(ctx, psbt, &e.name, 30 * DAY) + paid
                    && !waived(ctx, psbt, &CapKind::PayeeMonth(e.name.clone()))
                {
                    payee_month_caps.push((e.name.clone(), c));
                }
            }
        }
        FindingCursors {
            input_by_rule: BTreeMap::new(),
            output_by_rule: BTreeMap::new(),
            cooling_ends,
            cooling_pos: 0,
            payee_caps,
            payee_caps_pos: 0,
            payee_day_caps,
            payee_day_caps_pos: 0,
            payee_month_caps,
            payee_month_caps_pos: 0,
        }
    }

    fn next_input_index(&mut self, rule: &'static str, psbt: &Psbt, op: OutPoint) -> Option<usize> {
        let matches: Vec<usize> = psbt
            .inputs
            .iter()
            .enumerate()
            .filter_map(|(i, inp)| (inp.prevout == op).then_some(i))
            .collect();
        let nth = self.input_by_rule.entry((rule, op)).or_insert(0);
        let chosen = matches.get(*nth).or_else(|| matches.first()).copied();
        *nth += 1;
        chosen
    }

    fn next_output_index(
        &mut self,
        rule: &'static str,
        psbt: &Psbt,
        script: &[u8],
    ) -> Option<usize> {
        let matches: Vec<usize> = psbt
            .outputs
            .iter()
            .enumerate()
            .filter_map(|(i, out)| (out.txout.script == script).then_some(i))
            .collect();
        let nth = self
            .output_by_rule
            .entry((rule, script.to_vec()))
            .or_insert(0);
        let chosen = matches.get(*nth).or_else(|| matches.first()).copied();
        *nth += 1;
        chosen
    }

    fn next_cooling_end(&mut self, ctx: &Context, name: &str) -> Option<u128> {
        while self.cooling_pos < self.cooling_ends.len() {
            let idx = self.cooling_pos;
            self.cooling_pos += 1;
            if self.cooling_ends[idx].0 == name {
                return Some(self.cooling_ends[idx].1);
            }
        }
        ctx.payees
            .iter()
            .filter(|e| e.name == name)
            .map(cooling_end)
            .max()
    }

    fn next_payee_cap(&mut self, ctx: &Context, name: &str) -> Option<u64> {
        next_cursor_value(&self.payee_caps, &mut self.payee_caps_pos, name)
            .or_else(|| cap_limit(ctx, &CapKind::Payee(name.to_string())))
    }

    fn next_payee_day_cap(&mut self, ctx: &Context, name: &str) -> Option<u64> {
        next_cursor_value(&self.payee_day_caps, &mut self.payee_day_caps_pos, name)
            .or_else(|| cap_limit(ctx, &CapKind::PayeeDay(name.to_string())))
    }

    fn next_payee_month_cap(&mut self, ctx: &Context, name: &str) -> Option<u64> {
        next_cursor_value(&self.payee_month_caps, &mut self.payee_month_caps_pos, name)
            .or_else(|| cap_limit(ctx, &CapKind::PayeeMonth(name.to_string())))
    }
}

fn next_cursor_value(items: &[(String, u64)], pos: &mut usize, name: &str) -> Option<u64> {
    while *pos < items.len() {
        let idx = *pos;
        *pos += 1;
        if items[idx].0 == name {
            return Some(items[idx].1);
        }
    }
    None
}

fn cooling_end(e: &Payee) -> u128 {
    u128::from(e.enrolled_at) + u128::from(core::cmp::max(e.cooling_off, DAY))
}

fn paid_to_name(ctx: &Context, psbt: &Psbt, name: &str) -> Amount {
    let scripts: Vec<&[u8]> = ctx
        .payees
        .iter()
        .filter(|e| e.name == name)
        .flat_map(|e| e.scripts.iter().map(Vec::as_slice))
        .collect();
    psbt.outputs
        .iter()
        .filter(|o| scripts.contains(&o.txout.script.as_slice()))
        .map(|o| u128::from(o.txout.value))
        .sum()
}

fn payee_window_total(ctx: &Context, psbt: &Psbt, name: &str, window_secs: u64) -> Amount {
    let rule_clock = Clocks::new(ctx.now, ctx.chain.mtp).rule();
    ctx.history
        .iter()
        .filter(|h| {
            !h.voided
                && h.txid != psbt.txid
                && !rule_clock.reached(u128::from(h.time) + u128::from(window_secs))
        })
        .map(|h| {
            h.paid
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, amt)| u128::from(*amt))
                .sum::<Amount>()
        })
        .sum()
}

fn payee_output_indices(summary: &Summary) -> Vec<usize> {
    summary
        .outputs
        .iter()
        .enumerate()
        .filter_map(|(i, o)| match o.role {
            Role::Payee(_) => Some(i),
            Role::Change(_) | Role::SelfOut(_) | Role::Unknown => None,
        })
        .collect()
}

fn payee_label(name: &str, with_account: bool) -> Node {
    if with_account {
        Node::Str(name.to_string())
    } else {
        Node::str("a payee")
    }
}

fn push_input_target(
    fields: &mut Vec<(&'static str, Node)>,
    cursors: &mut FindingCursors,
    rule: &'static str,
    psbt: &Psbt,
    op: OutPoint,
) -> Option<usize> {
    let idx = cursors.next_input_index(rule, psbt, op);
    if let Some(i) = idx {
        fields.push(("input", Node::U64(i as u64)));
    }
    fields.push(("outpoint", outpoint_node(&op)));
    idx
}

fn push_output_target(
    fields: &mut Vec<(&'static str, Node)>,
    cursors: &mut FindingCursors,
    rule: &'static str,
    psbt: &Psbt,
    script: &[u8],
) -> Option<usize> {
    let idx = cursors.next_output_index(rule, psbt, script);
    if let Some(i) = idx {
        fields.push(("output", Node::U64(i as u64)));
    }
    idx
}

fn push_payee_target(
    fields: &mut Vec<(&'static str, Node)>,
    name: &str,
    with_account: bool,
    summary: &Summary,
) -> Vec<usize> {
    let idxs = payee_output_indices(summary);
    fields.push(("payee", payee_label(name, with_account)));
    fields.push((
        "payee_outputs",
        Node::Array(idxs.iter().map(|&i| Node::U64(i as u64)).collect()),
    ));
    idxs
}

fn push_expected_actual(fields: &mut Vec<(&'static str, Node)>, expected: Node, actual: Node) {
    fields.push(("expected", expected));
    fields.push(("actual", actual));
}

fn derivation_diff_fields(
    account_kind: ScriptKind,
    expected: Option<&DerivedKey>,
    derivations: &[Derivation],
    tap_internal_key: &Option<Vec<u8>>,
) -> Vec<&'static str> {
    let mut out = Vec::new();
    let mut push_unique = |name: &'static str| {
        if !out.contains(&name) {
            out.push(name);
        }
    };
    if let Some(k) = expected {
        let want_tap = account_kind == ScriptKind::P2tr;
        for d in derivations {
            if d.origin.key != k.origin.key {
                push_unique("public_key");
            }
            if d.origin.fingerprint != k.origin.fingerprint {
                push_unique("fingerprint");
            }
            if d.origin.path != k.origin.path {
                push_unique("derivation_path");
            }
            if d.tap != want_tap {
                push_unique("derivation_type");
            }
            if !d.leaf_hashes.is_empty() {
                push_unique("tap_leaf_hashes");
            }
        }
        if matches!(tap_internal_key, Some(ik) if *ik != k.origin.key) {
            push_unique("tap_internal_key");
        }
    }
    if out.is_empty() {
        out.push("derivation");
    }
    out
}

fn expected_derived_key_node(account_kind: ScriptKind, k: &DerivedKey) -> Node {
    Node::Object(vec![
        ("public_key", Node::Str(hex(&k.origin.key))),
        ("fingerprint", Node::Str(hex(&k.origin.fingerprint))),
        ("derivation_path", Node::Str(path_text(&k.origin.path))),
        ("tap", Node::Bool(account_kind == ScriptKind::P2tr)),
    ])
}

fn actual_derivations_node(derivations: &[Derivation], tap_internal_key: &Option<Vec<u8>>) -> Node {
    let entries = derivations
        .iter()
        .map(|d| {
            let leaves = d.leaf_hashes.iter().map(|h| Node::Str(hex(h))).collect();
            Node::Object(vec![
                ("public_key", Node::Str(hex(&d.origin.key))),
                ("fingerprint", Node::Str(hex(&d.origin.fingerprint))),
                ("derivation_path", Node::Str(path_text(&d.origin.path))),
                ("tap", Node::Bool(d.tap)),
                ("tap_leaf_hashes", Node::Array(leaves)),
            ])
        })
        .collect();
    Node::Object(vec![
        ("derivations", Node::Array(entries)),
        (
            "tap_internal_key",
            tap_internal_key
                .as_ref()
                .map(|ik| Node::Str(hex(ik)))
                .unwrap_or(Node::Null),
        ),
    ])
}

fn finding_rule_tag(f: &Finding) -> &'static str {
    // Exhaustive match with no wildcard: adding a new Finding variant fails
    // compilation until its report format is explicitly chosen.
    match f {
        Finding::UnsupportedAccount => "unsupported_account",
        Finding::UnsupportedPsbtVersion => "unsupported_psbt_version",
        Finding::WindowTooLarge => "window_too_large",
        Finding::StaleChainData => "stale_chain_data",
        Finding::StaleTip => "stale_tip",
        Finding::NoInputs => "no_inputs",
        Finding::NoOutputs => "no_outputs",
        Finding::DuplicateInput(_) => "duplicate_input",
        Finding::GlobalKeyNotAllowed(_) => "global_key_not_allowed",
        Finding::InputKeyNotAllowed(_, _) => "input_key_not_allowed",
        Finding::OutputKeyNotAllowed(_, _) => "output_key_not_allowed",
        Finding::PrevTxMismatch(_) => "prev_tx_mismatch",
        Finding::PrevIndexMissing(_) => "prev_index_missing",
        Finding::FundingConflict(_) => "funding_conflict",
        Finding::FundingMissing(_) => "funding_missing",
        Finding::InputNotOwned(_) => "input_not_owned",
        Finding::SighashNotAllowed(_) => "sighash_not_allowed",
        Finding::InputDerivationMismatch(_) => "input_derivation_mismatch",
        Finding::OutputDerivationMismatch(_) => "output_derivation_mismatch",
        Finding::OutputClaimsOwner(_) => "output_claims_owner",
        Finding::NonStandardOutput(_) => "non_standard_output",
        Finding::UnknownOutput(_) => "unknown_output",
        Finding::SelfInPayment(_) => "self_in_payment",
        Finding::SplitChange => "split_change",
        Finding::PayeeCoolingOff(_) => "payee_cooling_off",
        Finding::AmountOutOfRange => "amount_out_of_range",
        Finding::OutputsExceedInputs => "outputs_exceed_inputs",
        Finding::FeeOverCap { .. } => "fee_over_cap",
        Finding::PayeeCapExceeded(_) => "payee_cap_exceeded",
        Finding::PaymentCapExceeded(_) => "payment_cap_exceeded",
        Finding::DayCapExceeded(_) => "day_cap_exceeded",
        Finding::MonthCapExceeded(_) => "month_cap_exceeded",
        Finding::VersionNotTwo => "version_not_two",
        Finding::LocktimeNotAllowed => "locktime_not_allowed",
        Finding::RelativeTimelock(_) => "relative_timelock",
        Finding::RelativeLockAge(_) => "relative_lock_age",
        Finding::RbfNotAllowed => "rbf_not_allowed",
        Finding::DustOutput(_) => "dust_output",
        Finding::IntendedAmountMismatch(_) => "intended_amount_mismatch",
        Finding::UnintendedPayee(_) => "unintended_payee",
        Finding::PayeeDayCapExceeded(_) => "payee_day_cap_exceeded",
        Finding::PayeeMonthCapExceeded(_) => "payee_month_cap_exceeded",
        Finding::IntendedOutputCount(_) => "intended_output_count",
        Finding::IntendedScriptMismatch(_) => "intended_script_mismatch",
        Finding::HoldNotReleased => "hold_not_released",
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn render_psbt_finding(
    finding: &Finding,
    ctx: &Context,
    psbt: &Psbt,
    summary: &Summary,
    established: &[Option<aegis_check::rules::Funding>],
    owned: &BTreeMap<&[u8], &DerivedKey>,
    network: Network,
    with_account: bool,
    cursors: &mut FindingCursors,
) -> Node {
    let rule = finding_rule_tag(finding);
    let mut fields = vec![
        ("rule", Node::str(rule)),
        ("severity", Node::str(decision_name(finding.severity()))),
        ("tampering", Node::Bool(finding.is_tampering())),
    ];

    // Exhaustive match with no wildcard and no Debug output.
    match finding {
        Finding::UnsupportedAccount => push_expected_actual(
            &mut fields,
            Node::Array(vec![Node::str("p2wpkh"), Node::str("p2tr")]),
            Node::str(script_kind_name(ctx.account.kind)),
        ),
        Finding::UnsupportedPsbtVersion => push_expected_actual(
            &mut fields,
            Node::Array(vec![Node::U64(0), Node::U64(2)]),
            Node::U64(u64::from(psbt.psbt_version)),
        ),
        Finding::WindowTooLarge => push_expected_actual(
            &mut fields,
            Node::U64(1000),
            Node::Object(vec![
                (
                    "external",
                    Node::U64(u64::from(ctx.account.window.external)),
                ),
                (
                    "internal",
                    Node::U64(u64::from(ctx.account.window.internal)),
                ),
            ]),
        ),
        Finding::StaleChainData => push_expected_actual(
            &mut fields,
            Node::U64(DAY),
            Node::U64(ctx.now.saturating_sub(ctx.chain.synced_at)),
        ),
        Finding::StaleTip => push_expected_actual(
            &mut fields,
            Node::U64(3600),
            Node::U64(ctx.now.saturating_sub(ctx.chain.synced_at)),
        ),
        Finding::NoInputs => push_expected_actual(
            &mut fields,
            Node::U64(1),
            Node::U64(psbt.inputs.len() as u64),
        ),
        Finding::NoOutputs => push_expected_actual(
            &mut fields,
            Node::U64(1),
            Node::U64(psbt.outputs.len() as u64),
        ),
        Finding::DuplicateInput(op) => {
            push_input_target(&mut fields, cursors, rule, psbt, *op);
            let count = psbt.inputs.iter().filter(|i| i.prevout == *op).count() as u64;
            push_expected_actual(&mut fields, Node::U64(1), Node::U64(count));
        }
        Finding::GlobalKeyNotAllowed(gk) => push_expected_actual(
            &mut fields,
            Node::str("allowed_global_key"),
            Node::Str(global_key_name(*gk)),
        ),
        Finding::InputKeyNotAllowed(op, ik) => {
            push_input_target(&mut fields, cursors, rule, psbt, *op);
            push_expected_actual(
                &mut fields,
                Node::str("allowed_input_key"),
                Node::Str(input_key_name(*ik)),
            );
        }
        Finding::OutputKeyNotAllowed(script, ok) => {
            push_output_target(&mut fields, cursors, rule, psbt, script);
            push_expected_actual(
                &mut fields,
                Node::str("allowed_output_key"),
                Node::Str(output_key_name(*ok)),
            );
        }
        Finding::PrevTxMismatch(op) => {
            let idx = push_input_target(&mut fields, cursors, rule, psbt, *op);
            let actual = idx
                .and_then(|i| psbt.inputs.get(i))
                .and_then(|inp| inp.non_witness_utxo.as_ref())
                .map(|prev| Node::Str(display_hash(&prev.txid)))
                .unwrap_or(Node::Null);
            push_expected_actual(&mut fields, Node::Str(display_hash(&op.txid)), actual);
        }
        Finding::PrevIndexMissing(op) => {
            let idx = push_input_target(&mut fields, cursors, rule, psbt, *op);
            let actual = idx
                .and_then(|i| psbt.inputs.get(i))
                .and_then(|inp| inp.non_witness_utxo.as_ref())
                .map(|prev| Node::U64(prev.outputs.len() as u64))
                .unwrap_or(Node::Null);
            push_expected_actual(&mut fields, Node::U64(u64::from(op.vout) + 1), actual);
        }
        Finding::FundingConflict(op) => {
            let idx = push_input_target(&mut fields, cursors, rule, psbt, *op);
            if let Some(inp) = idx.and_then(|i| psbt.inputs.get(i)) {
                let (nwu, chain, wu) = (
                    nwu_output(inp),
                    chain_utxo(ctx, op),
                    inp.witness_utxo.as_ref(),
                );
                let (exp, act) = match (nwu, chain, wu) {
                    (Some(n), Some(c), _) if n != c => (Some(c), Some(n)),
                    (Some(n), _, Some(w)) => (Some(n), Some(w)),
                    (_, Some(c), Some(w)) => (Some(c), Some(w)),
                    (n, c, w) => (n.or(c), w),
                };
                push_expected_actual(
                    &mut fields,
                    exp.map(txout_summary_node).unwrap_or(Node::Null),
                    act.map(txout_summary_node).unwrap_or(Node::Null),
                );
            }
        }
        Finding::FundingMissing(op) => {
            push_input_target(&mut fields, cursors, rule, psbt, *op);
            push_expected_actual(&mut fields, Node::str("verified"), Node::str("unverified"));
        }
        Finding::InputNotOwned(op) => {
            let idx = push_input_target(&mut fields, cursors, rule, psbt, *op);
            let actual = idx
                .and_then(|i| established.get(i))
                .and_then(|f| f.as_ref())
                .map(|f| Node::Str(address_or_script(network, &f.txout.script)))
                .unwrap_or(Node::Null);
            push_expected_actual(&mut fields, Node::str("enrolled_account"), actual);
        }
        Finding::SighashNotAllowed(op) => {
            let idx = push_input_target(&mut fields, cursors, rule, psbt, *op);
            let allowed = if ctx.account.kind == ScriptKind::P2tr {
                Node::Array(vec![Node::U64(0), Node::U64(1)])
            } else {
                Node::Array(vec![Node::U64(1)])
            };
            let actual = idx
                .and_then(|i| psbt.inputs.get(i))
                .and_then(|inp| inp.sighash)
                .map(|sh| Node::U64(u64::from(sh)))
                .unwrap_or(Node::Null);
            push_expected_actual(&mut fields, allowed, actual);
        }
        Finding::InputDerivationMismatch(op) => {
            let idx = push_input_target(&mut fields, cursors, rule, psbt, *op);
            let dk = idx
                .and_then(|i| established.get(i))
                .and_then(|f| f.as_ref())
                .and_then(|f| owned.get(f.txout.script.as_slice()).copied());
            let inp = idx.and_then(|i| psbt.inputs.get(i));
            let diff = match inp {
                Some(i) => derivation_diff_fields(
                    ctx.account.kind,
                    dk,
                    &i.derivations,
                    &i.tap_internal_key,
                ),
                None => vec!["derivation"],
            };
            fields.push((
                "fields",
                Node::Array(diff.into_iter().map(Node::str).collect()),
            ));
            if with_account {
                push_expected_actual(
                    &mut fields,
                    dk.map(|k| expected_derived_key_node(ctx.account.kind, k))
                        .unwrap_or(Node::Null),
                    inp.map(|i| actual_derivations_node(&i.derivations, &i.tap_internal_key))
                        .unwrap_or(Node::Null),
                );
            }
        }
        Finding::OutputDerivationMismatch(script) => {
            let idx = push_output_target(&mut fields, cursors, rule, psbt, script);
            let dk = owned.get(script.as_slice()).copied();
            let out = idx.and_then(|i| psbt.outputs.get(i));
            let diff = match out {
                Some(o) => derivation_diff_fields(
                    ctx.account.kind,
                    dk,
                    &o.derivations,
                    &o.tap_internal_key,
                ),
                None => vec!["derivation"],
            };
            fields.push((
                "fields",
                Node::Array(diff.into_iter().map(Node::str).collect()),
            ));
            if with_account {
                push_expected_actual(
                    &mut fields,
                    dk.map(|k| expected_derived_key_node(ctx.account.kind, k))
                        .unwrap_or(Node::Null),
                    out.map(|o| actual_derivations_node(&o.derivations, &o.tap_internal_key))
                        .unwrap_or(Node::Null),
                );
            }
        }
        Finding::OutputClaimsOwner(script) => {
            let idx = push_output_target(&mut fields, cursors, rule, psbt, script);
            fields.push(("fields", Node::Array(vec![Node::str("fingerprint")])));
            if with_account {
                let out = idx.and_then(|i| psbt.outputs.get(i));
                push_expected_actual(
                    &mut fields,
                    Node::Object(vec![
                        (
                            "owner_fingerprint",
                            Node::Str(hex(&ctx.account.fingerprint)),
                        ),
                        ("allowed_on_non_owner_output", Node::Bool(false)),
                    ]),
                    out.map(|o| actual_derivations_node(&o.derivations, &o.tap_internal_key))
                        .unwrap_or(Node::Null),
                );
            }
        }
        Finding::NonStandardOutput(script) => {
            push_output_target(&mut fields, cursors, rule, psbt, script);
            push_expected_actual(
                &mut fields,
                Node::Array(vec![
                    Node::str("p2wpkh"),
                    Node::str("p2wsh"),
                    Node::str("p2tr"),
                    Node::str("p2pkh"),
                    Node::str("p2sh"),
                ]),
                Node::str(script_kind_name(script_kind(script))),
            );
        }
        Finding::UnknownOutput(script) => {
            push_output_target(&mut fields, cursors, rule, psbt, script);
            push_expected_actual(
                &mut fields,
                Node::Array(vec![
                    Node::str("payee"),
                    Node::str("change"),
                    Node::str("self"),
                ]),
                Node::str("unknown"),
            );
        }
        Finding::SelfInPayment(script) => {
            push_output_target(&mut fields, cursors, rule, psbt, script);
            push_expected_actual(&mut fields, Node::str("change"), Node::str("self"));
        }
        Finding::SplitChange => {
            let n = summary
                .outputs
                .iter()
                .filter(|o| matches!(o.role, Role::Change(_)))
                .count() as u64;
            push_expected_actual(&mut fields, Node::U64(1), Node::U64(n));
        }
        Finding::PayeeCoolingOff(name) => {
            push_payee_target(&mut fields, name, with_account, summary);
            if let Some(end) = cursors.next_cooling_end(ctx, name) {
                fields.push(("expected", Node::U128(end)));
            }
            fields.push(("actual", Node::U64(ctx.now.min(ctx.chain.mtp))));
        }
        Finding::AmountOutOfRange => {
            let in_est: Amount = established
                .iter()
                .filter_map(|f| f.as_ref().map(|f| u128::from(f.txout.value)))
                .sum();
            let out_sum: Amount = psbt.outputs.iter().map(|o| u128::from(o.txout.value)).sum();
            let max_in = established
                .iter()
                .filter_map(|f| f.as_ref().map(|f| u128::from(f.txout.value)))
                .max()
                .unwrap_or(0);
            let max_out = psbt
                .outputs
                .iter()
                .map(|o| u128::from(o.txout.value))
                .max()
                .unwrap_or(0);
            push_expected_actual(
                &mut fields,
                Node::U128(MAX_MONEY),
                Node::U128(in_est.max(out_sum).max(max_in).max(max_out)),
            );
        }
        Finding::OutputsExceedInputs => {
            let in_sum: Amount = established
                .iter()
                .filter_map(|f| f.as_ref().map(|f| u128::from(f.txout.value)))
                .sum();
            let out_sum: Amount = psbt.outputs.iter().map(|o| u128::from(o.txout.value)).sum();
            push_expected_actual(&mut fields, Node::U128(in_sum), Node::U128(out_sum));
        }
        Finding::FeeOverCap { fee, cap } => {
            push_expected_actual(&mut fields, Node::U128(*cap), Node::U128(*fee))
        }
        Finding::PayeeCapExceeded(name) => {
            push_payee_target(&mut fields, name, with_account, summary);
            push_expected_actual(
                &mut fields,
                cursors
                    .next_payee_cap(ctx, name)
                    .map(Node::U64)
                    .unwrap_or(Node::Null),
                Node::U128(paid_to_name(ctx, psbt, name)),
            );
        }
        Finding::PaymentCapExceeded(debit) => push_expected_actual(
            &mut fields,
            Node::U64(ctx.rules.payment_cap),
            Node::U128(*debit),
        ),
        Finding::DayCapExceeded(day24) => push_expected_actual(
            &mut fields,
            Node::U64(ctx.rules.day_cap),
            Node::U128(*day24),
        ),
        Finding::MonthCapExceeded(day30) => push_expected_actual(
            &mut fields,
            Node::U64(ctx.rules.month_cap),
            Node::U128(*day30),
        ),
        Finding::VersionNotTwo => push_expected_actual(
            &mut fields,
            Node::U64(2),
            Node::U64(u64::from(psbt.tx_version)),
        ),
        Finding::LocktimeNotAllowed => {
            let floor_tip = ctx
                .hold
                .as_ref()
                .filter(|h| h.txid == psbt.txid)
                .map(|h| h.tip_at_confirm)
                .unwrap_or(ctx.chain.tip);
            push_expected_actual(
                &mut fields,
                Node::Object(vec![
                    (
                        "zero_or_min_height",
                        Node::U64(floor_tip.saturating_sub(100)),
                    ),
                    ("max_height", Node::U64(ctx.chain.tip)),
                ]),
                Node::U64(u64::from(psbt.locktime)),
            );
        }
        Finding::RelativeTimelock(op) => {
            let idx = push_input_target(&mut fields, cursors, rule, psbt, *op);
            if let Some(inp) = idx.and_then(|i| psbt.inputs.get(i)) {
                if (inp.sequence / 0x40_0000) % 2 == 1 {
                    push_expected_actual(
                        &mut fields,
                        Node::str("block_based_or_disabled"),
                        Node::U64(u64::from(inp.sequence)),
                    );
                } else {
                    let confs = ctx
                        .chain
                        .confirmations
                        .iter()
                        .find(|(o, _)| o == op)
                        .map(|(_, c)| *c);
                    push_expected_actual(
                        &mut fields,
                        confs.map(Node::U64).unwrap_or(Node::Null),
                        Node::U64(u64::from(inp.sequence % 0x1_0000)),
                    );
                }
            }
        }
        Finding::RelativeLockAge(op) => {
            let idx = push_input_target(&mut fields, cursors, rule, psbt, *op);
            let needed = idx
                .and_then(|i| psbt.inputs.get(i))
                .map(|inp| Node::U64(u64::from(inp.sequence % 0x1_0000)))
                .unwrap_or(Node::Null);
            push_expected_actual(&mut fields, needed, Node::Null);
        }
        Finding::RbfNotAllowed => {
            let min_seq = psbt
                .inputs
                .iter()
                .map(|i| u64::from(i.sequence))
                .min()
                .unwrap_or(0);
            push_expected_actual(&mut fields, Node::U64(0xffff_fffe), Node::U64(min_seq));
        }
        Finding::DustOutput(script) => {
            let idx = push_output_target(&mut fields, cursors, rule, psbt, script);
            let actual = idx
                .and_then(|i| psbt.outputs.get(i))
                .map(|o| Node::U64(o.txout.value))
                .unwrap_or(Node::Null);
            push_expected_actual(
                &mut fields,
                Node::U64(dust_limit(script_kind(script))),
                actual,
            );
        }
        Finding::IntendedAmountMismatch(name) => {
            push_payee_target(&mut fields, name, with_account, summary);
            push_expected_actual(
                &mut fields,
                ctx.intended
                    .as_ref()
                    .map(|i| Node::U64(i.amount))
                    .unwrap_or(Node::Null),
                Node::U128(paid_to_name(ctx, psbt, name)),
            );
        }
        Finding::UnintendedPayee(script) => {
            push_output_target(&mut fields, cursors, rule, psbt, script);
            fields.push(("fields", Node::Array(vec![Node::str("payee_name")])));
            if with_account {
                let actual_name = ctx
                    .payees
                    .iter()
                    .find(|e| e.scripts.iter().any(|s| s.as_slice() == script.as_slice()))
                    .map(|e| Node::Str(e.name.clone()))
                    .unwrap_or(Node::Null);
                push_expected_actual(
                    &mut fields,
                    ctx.intended
                        .as_ref()
                        .map(|i| Node::Str(i.payee.clone()))
                        .unwrap_or(Node::Null),
                    actual_name,
                );
            }
        }
        Finding::PayeeDayCapExceeded(name) => {
            push_payee_target(&mut fields, name, with_account, summary);
            let total = payee_window_total(ctx, psbt, name, DAY) + paid_to_name(ctx, psbt, name);
            push_expected_actual(
                &mut fields,
                cursors
                    .next_payee_day_cap(ctx, name)
                    .map(Node::U64)
                    .unwrap_or(Node::Null),
                Node::U128(total),
            );
        }
        Finding::PayeeMonthCapExceeded(name) => {
            push_payee_target(&mut fields, name, with_account, summary);
            let total =
                payee_window_total(ctx, psbt, name, 30 * DAY) + paid_to_name(ctx, psbt, name);
            push_expected_actual(
                &mut fields,
                cursors
                    .next_payee_month_cap(ctx, name)
                    .map(Node::U64)
                    .unwrap_or(Node::Null),
                Node::U128(total),
            );
        }
        Finding::IntendedOutputCount(name) => {
            let idxs = push_payee_target(&mut fields, name, with_account, summary);
            push_expected_actual(&mut fields, Node::U64(1), Node::U64(idxs.len() as u64));
        }
        Finding::IntendedScriptMismatch(name) => {
            let idxs = push_payee_target(&mut fields, name, with_account, summary);
            let actual_addrs = idxs
                .iter()
                .filter_map(|&i| psbt.outputs.get(i))
                .map(|o| Node::Str(address_or_script(network, &o.txout.script)))
                .collect();
            let expected = ctx
                .intended
                .as_ref()
                .and_then(|i| i.script.as_ref())
                .map(|s| Node::Str(address_or_script(network, s)))
                .unwrap_or(Node::Null);
            push_expected_actual(&mut fields, expected, Node::Array(actual_addrs));
        }
        Finding::HoldNotReleased => {
            let release_at = ctx
                .hold
                .as_ref()
                .filter(|h| h.txid == psbt.txid)
                .map(|h| Node::U128(u128::from(h.confirmed_at) + u128::from(DAY)))
                .unwrap_or(Node::Null);
            push_expected_actual(
                &mut fields,
                release_at,
                Node::U64(ctx.now.min(ctx.chain.mtp)),
            );
        }
    }

    Node::Object(fields)
}

fn txout_summary_node(o: &TxOut) -> Node {
    Node::Object(vec![
        ("amount", Node::U64(o.value)),
        ("script", Node::Str(hex(&o.script))),
    ])
}

fn signed_finding_rule_tag(f: &SignedFinding) -> &'static str {
    // Exhaustive match with no wildcard: adding a new SignedFinding variant fails
    // compilation until its report format is explicitly chosen.
    match f {
        SignedFinding::UnsupportedPsbtVersion(_) => "unsupported_psbt_version",
        SignedFinding::MalformedPsbt(_) => "malformed_psbt",
        SignedFinding::MalformedTx(_) => "malformed_tx",
        SignedFinding::MalformedFinalWitness(_) => "malformed_final_witness",
        SignedFinding::FieldForOtherVersion => "field_for_other_version",
        SignedFinding::PartlyFinalized => "partly_finalized",
        SignedFinding::NotFinalizable(_) => "not_finalizable",
        SignedFinding::NotApproved => "not_approved",
        SignedFinding::UnsupportedScript(_) => "unsupported_script",
        SignedFinding::ScriptSigNotEmpty(_) => "scriptsig_not_empty",
        SignedFinding::WitnessShape(_) => "witness_shape",
        SignedFinding::SignatureEncoding(_) => "signature_encoding",
        SignedFinding::HighS(_) => "high_s",
        SignedFinding::SighashNotAll(_) => "sighash_not_all",
        SignedFinding::KeyNotCompressed(_) => "key_not_compressed",
        SignedFinding::KeyMismatch(_) => "key_mismatch",
        SignedFinding::BadSignature(_) => "bad_signature",
        SignedFinding::RepeatedNonce(_) => "repeated_nonce",
        SignedFinding::FeeOverCap { .. } => "fee_over_cap",
    }
}

fn render_signed_finding(
    finding: &SignedFinding,
    approved: &Approved,
    owned: &BTreeMap<&[u8], &DerivedKey>,
    with_account: bool,
) -> Node {
    let mut fields = vec![
        ("rule", Node::str(signed_finding_rule_tag(finding))),
        ("severity", Node::str(decision_name(finding.severity()))),
        ("tampering", Node::Bool(finding.is_tampering())),
    ];

    // Exhaustive match with no wildcard and no Debug output.
    match finding {
        SignedFinding::UnsupportedPsbtVersion(v) => push_expected_actual(
            &mut fields,
            Node::Array(vec![Node::U64(0), Node::U64(2)]),
            Node::U64(u64::from(*v)),
        ),
        SignedFinding::MalformedPsbt(m) => push_expected_actual(
            &mut fields,
            Node::str("well_formed_psbt"),
            malformed_node(m),
        ),
        SignedFinding::MalformedTx(e) => push_expected_actual(
            &mut fields,
            Node::str("well_formed_tx"),
            Node::str(parse_error_name(*e)),
        ),
        SignedFinding::MalformedFinalWitness(i)
        | SignedFinding::SignatureEncoding(i)
        | SignedFinding::HighS(i)
        | SignedFinding::BadSignature(i)
        | SignedFinding::RepeatedNonce(i) => {
            fields.push(("input", Node::U64(*i as u64)));
        }
        SignedFinding::FieldForOtherVersion => {
            fields.push(("expected", Node::str("version_matching_psbt_fields")));
        }
        SignedFinding::PartlyFinalized => {
            fields.push(("expected", Node::str("all_or_no_inputs_finalized")));
        }
        SignedFinding::NotFinalizable(i) => {
            fields.push(("input", Node::U64(*i as u64)));
            fields.push(("expected", Node::U64(1)));
        }
        SignedFinding::NotApproved => {
            fields.push(("expected", Node::Str(display_hash(&approved.tx().txid()))));
        }
        SignedFinding::UnsupportedScript(i) => {
            fields.push(("input", Node::U64(*i as u64)));
            let actual = approved
                .funding()
                .get(*i)
                .map(|o| Node::str(script_kind_name(script_kind(&o.script))))
                .unwrap_or(Node::Null);
            push_expected_actual(
                &mut fields,
                Node::Array(vec![Node::str("p2wpkh"), Node::str("p2tr")]),
                actual,
            );
        }
        SignedFinding::ScriptSigNotEmpty(i) => {
            fields.push(("input", Node::U64(*i as u64)));
            fields.push(("expected", Node::U64(0)));
        }
        SignedFinding::WitnessShape(i) => {
            fields.push(("input", Node::U64(*i as u64)));
            let expected_items = approved
                .funding()
                .get(*i)
                .map(|o| {
                    Node::U64(if script_kind(&o.script) == ScriptKind::P2tr {
                        1
                    } else {
                        2
                    })
                })
                .unwrap_or(Node::Null);
            fields.push(("expected", expected_items));
        }
        SignedFinding::SighashNotAll(i) => {
            fields.push(("input", Node::U64(*i as u64)));
            let allowed = approved
                .funding()
                .get(*i)
                .map(|o| {
                    if script_kind(&o.script) == ScriptKind::P2tr {
                        Node::Array(vec![Node::U64(0), Node::U64(1)])
                    } else {
                        Node::Array(vec![Node::U64(1)])
                    }
                })
                .unwrap_or(Node::Null);
            fields.push(("expected", allowed));
        }
        SignedFinding::KeyNotCompressed(i) | SignedFinding::KeyMismatch(i) => {
            fields.push(("input", Node::U64(*i as u64)));
            fields.push(("fields", Node::Array(vec![Node::str("public_key")])));
            if with_account {
                let expected = approved
                    .funding()
                    .get(*i)
                    .and_then(|o| owned.get(o.script.as_slice()).copied())
                    .map(|dk| Node::Str(hex(&dk.origin.key)))
                    .unwrap_or(Node::Null);
                fields.push(("expected", expected));
            }
        }
        SignedFinding::FeeOverCap { fee, cap } => {
            push_expected_actual(&mut fields, Node::U128(*cap), Node::U128(*fee))
        }
    }

    Node::Object(fields)
}
