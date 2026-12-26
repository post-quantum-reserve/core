//! Shareable report of a refused payment (`aegis/phone-verifier.md` §7.1).
//!
//! Built from a fixed allowlist of fields produced by [`aegis_check`], never by
//! copying a PSBT and stripping fields or serializing [`Summary`] whole:
//!
//! - [`ReportScope::Default`] leaves out extended public keys, public keys,
//!   derivation paths, master fingerprints, payee names and labels. Findings
//!   raised for one output name only that output; findings raised for a payee
//!   entry or the whole payment refer to `"a payee"` and list the payment's
//!   payee output indices; findings on key, derivation-path, fingerprint or
//!   payee-name comparisons report the rule, input or output index, and the
//!   field names that differed without their values.
//! - [`ReportScope::WithAccountDetails`] adds the caller-supplied account
//!   descriptor, the derivation chain and index of each owner input and output,
//!   the active policy rules, the address windows and each chain's highest used
//!   index, the synced tip's median time past, the payee book (names, addresses
//!   and limits), and the expected and actual values of those
//!   key/path/fingerprint/payee-name rules so a full recheck can run.
//! - Both forms omit signatures, witnesses and any signed transaction bytes.
//!   A post-signing refusal ([`build_signed_report`]) takes only [`Approved`]
//!   and its [`SignedFinding`]s, never the signer's returned bytes.
//!
//! **When to build:** the caller must build the report at the refusal, from the
//! exact [`Context`] used for that refusal check, and store the resulting JSON
//! text for later export (§7). Rebuilding later against a newer [`Context`] can
//! give different output classes (for example, once an approved change address
//! appears in `chain.used`, it classifies as `"unknown"`) or return
//! [`ReportError::NotRefused`] once a cooling-off period, hold or rolling
//! window has passed.
#![no_std]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::string_slice,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::float_arithmetic
    )
)]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use aegis_check::address::{address, Network};
use aegis_check::backup::path_text;
use aegis_check::psbt::{Malformed, Map};
use aegis_check::rules::{
    cooling_off_ends, dust_limit, input_funding, is_shared_change, located_findings, output_roles,
    owner_keys, payee_totals, release_time, script_kind, Amount, Chain, Context, Decision,
    Derivation, DerivedKey, Finding, Funding, FundingSource, GlobalKey, Input, InputKey, OutPoint,
    Output, OutputKey, OutputRole, Payee, PayeeTotals, Place, PrevTx, Psbt, Rules, ScriptKind,
    TxOut, DAY, MAX_MONEY,
};
use aegis_check::signed::{unsigned_tx, Approved, SignedFinding};
use aegis_check::state::MAX_WINDOW;
use aegis_check::summary::{summarize, Role, Summary};
use aegis_check::tx::{ParseError, Tx};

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
    /// policy rules, address windows, each chain's highest used index, median
    /// time past, payee names with their addresses, and sensitive rule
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
            Node::Str(s) => write_json_str(out, s),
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
                    write_json_str(out, key);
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

/// Delegate RFC 8259 string quoting and escaping to `serde_json`.
fn write_json_str(out: &mut String, s: &str) {
    if let Ok(encoded) = serde_json::to_string(s) {
        out.push_str(&encoded);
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

fn hex_nibble(n: u8) -> char {
    match n & 0x0f {
        0 => '0',
        1 => '1',
        2 => '2',
        3 => '3',
        4 => '4',
        5 => '5',
        6 => '6',
        7 => '7',
        8 => '8',
        9 => '9',
        10 => 'a',
        11 => 'b',
        12 => 'c',
        13 => 'd',
        14 => 'e',
        _ => 'f',
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(hex_nibble(b >> 4));
        out.push(hex_nibble(b & 0x0f));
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

/// The most findings, inputs, outputs and payee output indices one report lists.
///
/// A hostile payment can hold hundreds of thousands of outputs or unknown keys,
/// and the app builds the report at the refusal, so the report must stay small
/// whatever the payment. `findings` keeps the first finding of every failed rule,
/// and the first of that rule that points to tampering, and `inputs` and `outputs` keep those a listed finding names. The earliest
/// others fill each list up to `MAX_LISTED`. Otherwise a payment could fill the
/// lists with harmless entries and push out the reason it was refused. The
/// report gives the number left out (`findings_omitted`, `inputs_omitted`,
/// `outputs_omitted`, and `payee_outputs_omitted` in a finding). `unsigned_tx`
/// still holds every input and output.
pub const MAX_LISTED: usize = 256;

/// The indices a list of `total` entries shows: `wanted`, then the earliest others.
fn listed(total: usize, wanted: impl Iterator<Item = usize>) -> BTreeSet<usize> {
    let mut shown: BTreeSet<usize> = wanted.take(MAX_LISTED).collect();
    for i in 0..total {
        if shown.len() >= MAX_LISTED {
            break;
        }
        shown.insert(i);
    }
    shown
}

/// The index of the first finding of each failed rule, and of each rule's first
/// that points to tampering.
fn first_of_each_rule(
    tags: impl Iterator<Item = (&'static str, bool)>,
) -> impl Iterator<Item = usize> {
    let mut seen = BTreeSet::new();
    tags.enumerate()
        .filter_map(move |(i, tag)| seen.insert(tag).then_some(i))
}

fn is_tampering(ctx: &Context, psbt: &Psbt, f: &Finding) -> bool {
    f.is_tampering() && !is_shared_change(ctx, psbt, f)
}

/// Every finding, where the rules count change to an address that another
/// approved payment has used since (§5.3) as leaving the wallet. The caps are
/// judged as if that change were still the owner's, as the app shows them.
fn findings_with_own_change(ctx: &Context, psbt: &Psbt) -> Vec<(Place, Finding)> {
    let mut located = located_findings(ctx, psbt);
    let shared = |s: &[u8]| is_shared_change(ctx, psbt, &Finding::UnknownOutput(s.to_vec()));
    if !psbt.outputs.iter().any(|o| shared(&o.txout.script)) {
        return located;
    }
    let is_cap = |f: &Finding| {
        matches!(
            f,
            Finding::PaymentCapExceeded(_)
                | Finding::DayCapExceeded(_)
                | Finding::MonthCapExceeded(_)
        )
    };
    let mut own = ctx.clone();
    own.chain.used.retain(|s| !shared(s));
    located.retain(|(_, f)| !is_cap(f));
    located.extend(
        located_findings(&own, psbt)
            .into_iter()
            .filter(|(_, f)| is_cap(f)),
    );
    located
}

/// Build a shareable JSON report for a payment refused before signing (§7.1).
///
/// Build this report at the refusal, from the exact [`Context`] used for that
/// check, and store the resulting JSON text for later export. A later
/// [`Context`] can give different output classes (for example after an address
/// appears in `chain.used`) or no refusal at all.
///
/// Returns [`ReportError::NotRefused`] when [`summarize`] decides [`Decision::Matched`].
pub fn build_psbt_report(
    ctx: &Context,
    psbt: &Psbt,
    meta: &ReportMeta<'_>,
    scope: ReportScope<'_>,
) -> Result<String, ReportError> {
    let summary = summarize(ctx, psbt, meta.network);
    let located = findings_with_own_change(ctx, psbt);
    if summary.decision == Decision::Matched || located.is_empty() {
        return Err(ReportError::NotRefused);
    }
    let established = input_funding(ctx, psbt);
    let totals = payee_totals(ctx, psbt);
    let cooling_ends = cooling_off_ends(ctx, psbt);
    let utx = unsigned_tx(psbt);
    let owned = owner_keys(&ctx.account);
    let chain_utxos = chain_utxo_map(ctx);
    let confirmations = confirmations_map(ctx);
    let input_counts = input_counts_map(psbt);
    let payee_outputs = payee_output_indices(&summary);
    let with_account = match scope {
        ReportScope::Default => false,
        ReportScope::WithAccountDetails { .. } => true,
    };

    let precomputed = PreSignLookups {
        ctx,
        psbt,
        summary: &summary,
        established: &established,
        totals: &totals,
        cooling_ends: &cooling_ends,
        owned: &owned,
        chain_utxos: &chain_utxos,
        confirmations: &confirmations,
        input_counts: &input_counts,
        payee_outputs: &payee_outputs,
        network: meta.network,
        with_account,
    };

    let shown = listed(
        located.len(),
        first_of_each_rule(
            located
                .iter()
                .map(|(_, f)| (finding_rule_tag(f), is_tampering(ctx, psbt, f))),
        ),
    );
    let shown_findings = || shown.iter().filter_map(|&i| located.get(i));
    let shown_inputs = listed(
        psbt.inputs.len(),
        shown_findings().filter_map(|(place, _)| match place {
            Place::Input(i) => Some(*i),
            Place::Payment | Place::Output(_) | Place::Payee(_) => None,
        }),
    );
    let shown_outputs = listed(
        psbt.outputs.len(),
        shown_findings().filter_map(|(place, _)| match place {
            Place::Output(i) => Some(*i),
            Place::Payment | Place::Input(_) | Place::Payee(_) => None,
        }),
    );

    let findings_nodes: Vec<Node> = shown_findings()
        .map(|(place, f)| render_psbt_finding(*place, f, &precomputed))
        .collect();

    let inputs_nodes: Vec<Node> = psbt
        .inputs
        .iter()
        .zip(&established)
        .enumerate()
        .filter(|(idx, _)| shown_inputs.contains(idx))
        .map(|(idx, (inp, est))| {
            let (txout, verified) = resolve_psbt_input(&chain_utxos, inp, est.as_ref());
            build_input_node(idx, &inp.prevout, txout, verified, &owned, with_account)
        })
        .collect();

    let outputs_nodes: Vec<Node> = summary
        .outputs
        .iter()
        .enumerate()
        .filter(|(idx, _)| shown_outputs.contains(idx))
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
        (findings_nodes, located.len()),
        &utx,
        inputs_nodes,
        outputs_nodes,
        ctx,
        scope,
    ))
}

/// Build a shareable JSON report for a refused signer return (§5.4, §7.1).
///
/// Build this report at the refusal, from the same [`Context`] used when
/// checking the refusal, and store the resulting JSON text for later export.
/// A later [`Context`] can give different output classes (for example once an
/// approved change address appears in `chain.used`).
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
    let chain_utxos = chain_utxo_map(ctx);
    let with_account = match scope {
        ReportScope::Default => false,
        ReportScope::WithAccountDetails { .. } => true,
    };
    let all_taproot = funding
        .iter()
        .all(|o| script_kind(&o.script) == ScriptKind::P2tr);

    let shown = listed(
        findings.len(),
        first_of_each_rule(findings.iter().map(|f| (signed_finding_rule_tag(f), true))),
    );
    let shown_findings = || shown.iter().filter_map(|&i| findings.get(i));
    let shown_inputs = listed(
        utx.inputs.len(),
        shown_findings().filter_map(signed_finding_input),
    );

    let inputs_nodes: Vec<Node> = utx
        .inputs
        .iter()
        .zip(funding)
        .enumerate()
        .filter(|(idx, _)| shown_inputs.contains(idx))
        .map(|(idx, (txin, txout))| {
            let verified = match chain_utxos.get(&txin.prevout).copied() {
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

    let roles = approved_output_roles(ctx, approved);
    let outputs_nodes: Vec<Node> = utx
        .outputs
        .iter()
        .zip(roles)
        .enumerate()
        .take(MAX_LISTED)
        .map(|(idx, (out, role))| {
            let addr = address(meta.network, &out.script);
            build_output_node(
                idx,
                out.value,
                addr.as_deref(),
                &out.script,
                &role,
                &owned,
                with_account,
            )
        })
        .collect();

    let findings_nodes: Vec<Node> = shown_findings()
        .map(|f| render_signed_finding(f, approved, &owned, with_account))
        .collect();

    Ok(render_report_document(
        meta,
        "signed_return",
        decision,
        (findings_nodes, findings.len()),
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
    (findings, findings_total): (Vec<Node>, usize),
    utx: &Tx,
    inputs: Vec<Node>,
    outputs: Vec<Node>,
    ctx: &Context,
    scope: ReportScope<'_>,
) -> String {
    let tx_bytes = utx.serialize_no_witness();
    let txid = utx.txid();
    let omitted = |listed: usize, total: usize| Node::U64(total.saturating_sub(listed) as u64);
    let findings_omitted = omitted(findings.len(), findings_total);
    let inputs_omitted = omitted(inputs.len(), utx.inputs.len());
    let outputs_omitted = omitted(outputs.len(), utx.outputs.len());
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
        ("findings_omitted", findings_omitted),
        ("txid", Node::Str(display_hash(&txid))),
        ("unsigned_tx", Node::Str(hex(&tx_bytes))),
        ("inputs", Node::Array(inputs)),
        ("inputs_omitted", inputs_omitted),
        ("outputs", Node::Array(outputs)),
        ("outputs_omitted", outputs_omitted),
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
                "highest_used",
                Node::Object(vec![
                    (
                        "external",
                        ctx.account
                            .highest_used
                            .external
                            .map(|n| Node::U64(u64::from(n)))
                            .unwrap_or(Node::Null),
                    ),
                    (
                        "internal",
                        ctx.account
                            .highest_used
                            .internal
                            .map(|n| Node::U64(u64::from(n)))
                            .unwrap_or(Node::Null),
                    ),
                ]),
            ));
            fields.push(("mtp", Node::U64(ctx.chain.mtp)));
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

// ---------------------------------------------------------------- Precomputed O(n log n) maps & roles

fn chain_utxo_map(ctx: &Context) -> BTreeMap<OutPoint, &TxOut> {
    let mut map = BTreeMap::new();
    for (op, txout) in &ctx.chain.utxos {
        map.entry(*op).or_insert(txout);
    }
    map
}

fn confirmations_map(ctx: &Context) -> BTreeMap<OutPoint, u64> {
    let mut map = BTreeMap::new();
    for (op, confs) in &ctx.chain.confirmations {
        map.entry(*op).or_insert(*confs);
    }
    map
}

fn input_counts_map(psbt: &Psbt) -> BTreeMap<OutPoint, u64> {
    let mut map = BTreeMap::new();
    for inp in &psbt.inputs {
        let entry = map.entry(inp.prevout).or_insert(0u64);
        *entry = (*entry).saturating_add(1);
    }
    map
}

fn nwu_output(inp: &Input) -> Option<&TxOut> {
    match &inp.non_witness_utxo {
        Some(prev) if prev.txid == inp.prevout.txid => prev.outputs.get(inp.prevout.vout as usize),
        _ => None,
    }
}

fn resolve_psbt_input<'a>(
    chain_utxos: &BTreeMap<OutPoint, &'a TxOut>,
    inp: &'a Input,
    est: Option<&'a Funding>,
) -> (Option<&'a TxOut>, bool) {
    if matches!((nwu_output(inp), chain_utxos.get(&inp.prevout).copied()), (Some(a), Some(b)) if a != b)
    {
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

/// Classify the outputs of an [`Approved`] transaction via [`output_roles`]
/// without cloning [`Context`] or growing `ctx.chain.utxos` (each input's
/// established funding output is attached as an O(1) `non_witness_utxo`).
fn approved_output_roles(ctx: &Context, approved: &Approved) -> Vec<Role> {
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
            .zip(approved.funding())
            .map(|(i, txout)| Input {
                prevout: OutPoint {
                    txid: i.prevout.txid,
                    vout: 0,
                },
                sequence: i.sequence,
                keys: Vec::new(),
                non_witness_utxo: Some(PrevTx {
                    txid: i.prevout.txid,
                    outputs: vec![txout.clone()],
                }),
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
    output_roles(ctx, &psbt)
        .into_iter()
        .map(|r| match r {
            OutputRole::Payee(n) => Role::Payee(n),
            OutputRole::Change(k) if k.chain == Chain::Internal => Role::Change(k.index),
            OutputRole::SelfOut(k) if k.chain == Chain::External => Role::SelfOut(k.index),
            _ => Role::Unknown,
        })
        .collect()
}

// ---------------------------------------------------------------- Finding rendering

struct PreSignLookups<'a> {
    ctx: &'a Context,
    psbt: &'a Psbt,
    summary: &'a Summary,
    established: &'a [Option<Funding>],
    totals: &'a [PayeeTotals],
    cooling_ends: &'a [Option<u128>],
    owned: &'a BTreeMap<&'a [u8], &'a DerivedKey>,
    chain_utxos: &'a BTreeMap<OutPoint, &'a TxOut>,
    confirmations: &'a BTreeMap<OutPoint, u64>,
    input_counts: &'a BTreeMap<OutPoint, u64>,
    payee_outputs: &'a [usize],
    network: Network,
    with_account: bool,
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

fn place_input(place: Place) -> Option<usize> {
    match place {
        Place::Input(i) => Some(i),
        Place::Payment | Place::Output(_) | Place::Payee(_) => None,
    }
}

fn place_output(place: Place) -> Option<usize> {
    match place {
        Place::Output(i) => Some(i),
        Place::Payment | Place::Input(_) | Place::Payee(_) => None,
    }
}

fn place_payee(place: Place) -> Option<usize> {
    match place {
        Place::Payee(i) => Some(i),
        Place::Payment | Place::Input(_) | Place::Output(_) => None,
    }
}

fn push_input_target(
    fields: &mut Vec<(&'static str, Node)>,
    place: Place,
    op: OutPoint,
) -> Option<usize> {
    let idx = place_input(place);
    if let Some(i) = idx {
        fields.push(("input", Node::U64(i as u64)));
    }
    fields.push(("outpoint", outpoint_node(&op)));
    idx
}

fn push_output_target(fields: &mut Vec<(&'static str, Node)>, place: Place) -> Option<usize> {
    let idx = place_output(place);
    if let Some(i) = idx {
        fields.push(("output", Node::U64(i as u64)));
    }
    idx
}

fn push_payee_target(
    fields: &mut Vec<(&'static str, Node)>,
    name: &str,
    with_account: bool,
    payee_outputs: &[usize],
) {
    fields.push(("payee", payee_label(name, with_account)));
    fields.push((
        "payee_outputs",
        Node::Array(
            payee_outputs
                .iter()
                .take(MAX_LISTED)
                .map(|&i| Node::U64(i as u64))
                .collect(),
        ),
    ));
    fields.push((
        "payee_outputs_omitted",
        Node::U64(payee_outputs.len().saturating_sub(MAX_LISTED) as u64),
    ));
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

#[allow(clippy::too_many_lines)]
fn render_psbt_finding(place: Place, finding: &Finding, lk: &PreSignLookups<'_>) -> Node {
    let ctx = lk.ctx;
    let psbt = lk.psbt;
    let rule = finding_rule_tag(finding);
    let mut fields = vec![
        ("rule", Node::str(rule)),
        ("severity", Node::str(decision_name(finding.severity()))),
        // Two payments approved here may share a change address (§5.3).
        ("tampering", Node::Bool(is_tampering(ctx, psbt, finding))),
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
            Node::U64(u64::from(MAX_WINDOW)),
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
            push_input_target(&mut fields, place, *op);
            let count = lk.input_counts.get(op).copied().unwrap_or(0);
            push_expected_actual(&mut fields, Node::U64(1), Node::U64(count));
        }
        Finding::GlobalKeyNotAllowed(gk) => push_expected_actual(
            &mut fields,
            Node::str("allowed_global_key"),
            Node::Str(global_key_name(*gk)),
        ),
        Finding::InputKeyNotAllowed(op, ik) => {
            push_input_target(&mut fields, place, *op);
            push_expected_actual(
                &mut fields,
                Node::str("allowed_input_key"),
                Node::Str(input_key_name(*ik)),
            );
        }
        Finding::OutputKeyNotAllowed(_script, ok) => {
            push_output_target(&mut fields, place);
            push_expected_actual(
                &mut fields,
                Node::str("allowed_output_key"),
                Node::Str(output_key_name(*ok)),
            );
        }
        Finding::PrevTxMismatch(op) => {
            let idx = push_input_target(&mut fields, place, *op);
            let actual = idx
                .and_then(|i| psbt.inputs.get(i))
                .and_then(|inp| inp.non_witness_utxo.as_ref())
                .map(|prev| Node::Str(display_hash(&prev.txid)))
                .unwrap_or(Node::Null);
            push_expected_actual(&mut fields, Node::Str(display_hash(&op.txid)), actual);
        }
        Finding::PrevIndexMissing(op) => {
            let idx = push_input_target(&mut fields, place, *op);
            let actual = idx
                .and_then(|i| psbt.inputs.get(i))
                .and_then(|inp| inp.non_witness_utxo.as_ref())
                .map(|prev| Node::U64(prev.outputs.len() as u64))
                .unwrap_or(Node::Null);
            push_expected_actual(&mut fields, Node::U64(u64::from(op.vout) + 1), actual);
        }
        Finding::FundingConflict(op) => {
            let idx = push_input_target(&mut fields, place, *op);
            if let Some(inp) = idx.and_then(|i| psbt.inputs.get(i)) {
                let (nwu, chain, wu) = (
                    nwu_output(inp),
                    lk.chain_utxos.get(op).copied(),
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
            push_input_target(&mut fields, place, *op);
            push_expected_actual(&mut fields, Node::str("verified"), Node::str("unverified"));
        }
        Finding::InputNotOwned(op) => {
            let idx = push_input_target(&mut fields, place, *op);
            let actual = idx
                .and_then(|i| lk.established.get(i))
                .and_then(|f| f.as_ref())
                .map(|f| Node::Str(address_or_script(lk.network, &f.txout.script)))
                .unwrap_or(Node::Null);
            push_expected_actual(&mut fields, Node::str("enrolled_account"), actual);
        }
        Finding::SighashNotAllowed(op) => {
            let idx = push_input_target(&mut fields, place, *op);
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
            let idx = push_input_target(&mut fields, place, *op);
            let dk = idx
                .and_then(|i| lk.established.get(i))
                .and_then(|f| f.as_ref())
                .and_then(|f| lk.owned.get(f.txout.script.as_slice()).copied());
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
            if lk.with_account {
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
            let idx = push_output_target(&mut fields, place);
            let dk = lk.owned.get(script.as_slice()).copied();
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
            if lk.with_account {
                push_expected_actual(
                    &mut fields,
                    dk.map(|k| expected_derived_key_node(ctx.account.kind, k))
                        .unwrap_or(Node::Null),
                    out.map(|o| actual_derivations_node(&o.derivations, &o.tap_internal_key))
                        .unwrap_or(Node::Null),
                );
            }
        }
        Finding::OutputClaimsOwner(_script) => {
            let idx = push_output_target(&mut fields, place);
            fields.push(("fields", Node::Array(vec![Node::str("fingerprint")])));
            if lk.with_account {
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
            push_output_target(&mut fields, place);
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
        Finding::UnknownOutput(_script) => {
            push_output_target(&mut fields, place);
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
        Finding::SelfInPayment(_script) => {
            push_output_target(&mut fields, place);
            push_expected_actual(&mut fields, Node::str("change"), Node::str("self"));
        }
        Finding::SplitChange => {
            let n = lk
                .summary
                .outputs
                .iter()
                .filter(|o| matches!(o.role, Role::Change(_)))
                .count() as u64;
            push_expected_actual(&mut fields, Node::U64(1), Node::U64(n));
        }
        Finding::PayeeCoolingOff(_name) => {
            let idx = push_output_target(&mut fields, place);
            let end = idx
                .and_then(|i| lk.cooling_ends.get(i))
                .and_then(|e| *e)
                .map(Node::U128)
                .unwrap_or(Node::Null);
            push_expected_actual(&mut fields, end, Node::U64(ctx.now.min(ctx.chain.mtp)));
        }
        Finding::AmountOutOfRange => {
            let in_est: Amount = lk
                .established
                .iter()
                .filter_map(|f| f.as_ref().map(|f| u128::from(f.txout.value)))
                .sum();
            let out_sum: Amount = psbt.outputs.iter().map(|o| u128::from(o.txout.value)).sum();
            push_expected_actual(
                &mut fields,
                Node::U128(MAX_MONEY),
                Node::U128(in_est.max(out_sum)),
            );
        }
        Finding::OutputsExceedInputs => {
            let in_sum: Amount = lk
                .established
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
            push_payee_target(&mut fields, name, lk.with_account, lk.payee_outputs);
            let p_idx = place_payee(place);
            let expected = p_idx
                .and_then(|i| ctx.payees.get(i))
                .and_then(|e| e.cap)
                .map(Node::U64)
                .unwrap_or(Node::Null);
            let actual = p_idx
                .and_then(|i| lk.totals.get(i))
                .map(|t| Node::U128(t.payment))
                .unwrap_or(Node::Null);
            push_expected_actual(&mut fields, expected, actual);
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
            let idx = push_input_target(&mut fields, place, *op);
            if let Some(inp) = idx.and_then(|i| psbt.inputs.get(i)) {
                if (inp.sequence / 0x40_0000) % 2 == 1 {
                    push_expected_actual(
                        &mut fields,
                        Node::str("block_based_or_disabled"),
                        Node::U64(u64::from(inp.sequence)),
                    );
                } else {
                    let confs = lk.confirmations.get(op).copied();
                    push_expected_actual(
                        &mut fields,
                        confs.map(Node::U64).unwrap_or(Node::Null),
                        Node::U64(u64::from(inp.sequence % 0x1_0000)),
                    );
                }
            }
        }
        Finding::RelativeLockAge(op) => {
            let idx = push_input_target(&mut fields, place, *op);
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
            let idx = push_output_target(&mut fields, place);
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
            push_payee_target(&mut fields, name, lk.with_account, lk.payee_outputs);
            let paid = ctx
                .payees
                .iter()
                .zip(lk.totals)
                .find(|(e, _)| e.name == *name)
                .map(|(_, t)| t.payment)
                .unwrap_or(0);
            push_expected_actual(
                &mut fields,
                ctx.intended
                    .as_ref()
                    .map(|i| Node::U64(i.amount))
                    .unwrap_or(Node::Null),
                Node::U128(paid),
            );
        }
        Finding::UnintendedPayee(_script) => {
            let idx = push_output_target(&mut fields, place);
            fields.push(("fields", Node::Array(vec![Node::str("payee_name")])));
            if lk.with_account {
                let actual_name = idx
                    .and_then(|i| lk.summary.outputs.get(i))
                    .and_then(|o| match &o.role {
                        Role::Payee(n) => Some(Node::Str(n.clone())),
                        Role::Change(_) | Role::SelfOut(_) | Role::Unknown => None,
                    })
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
            push_payee_target(&mut fields, name, lk.with_account, lk.payee_outputs);
            let p_idx = place_payee(place);
            let expected = p_idx
                .and_then(|i| ctx.payees.get(i))
                .and_then(|e| e.day_cap)
                .map(Node::U64)
                .unwrap_or(Node::Null);
            let actual = p_idx
                .and_then(|i| lk.totals.get(i))
                .map(|t| Node::U128(t.day))
                .unwrap_or(Node::Null);
            push_expected_actual(&mut fields, expected, actual);
        }
        Finding::PayeeMonthCapExceeded(name) => {
            push_payee_target(&mut fields, name, lk.with_account, lk.payee_outputs);
            let p_idx = place_payee(place);
            let expected = p_idx
                .and_then(|i| ctx.payees.get(i))
                .and_then(|e| e.month_cap)
                .map(Node::U64)
                .unwrap_or(Node::Null);
            let actual = p_idx
                .and_then(|i| lk.totals.get(i))
                .map(|t| Node::U128(t.month))
                .unwrap_or(Node::Null);
            push_expected_actual(&mut fields, expected, actual);
        }
        Finding::IntendedOutputCount(name) => {
            push_payee_target(&mut fields, name, lk.with_account, lk.payee_outputs);
            push_expected_actual(
                &mut fields,
                Node::U64(1),
                Node::U64(lk.payee_outputs.len() as u64),
            );
        }
        Finding::IntendedScriptMismatch(name) => {
            push_payee_target(&mut fields, name, lk.with_account, lk.payee_outputs);
            let actual_addrs = lk
                .payee_outputs
                .iter()
                .take(MAX_LISTED)
                .filter_map(|&i| psbt.outputs.get(i))
                .map(|o| Node::Str(address_or_script(lk.network, &o.txout.script)))
                .collect();
            // An address that the payment does not pay is only in the owner's
            // payee book, which the default report leaves out.
            let in_payment = |s: &&Vec<u8>| psbt.outputs.iter().any(|o| &o.txout.script == *s);
            let expected = ctx
                .intended
                .as_ref()
                .and_then(|i| i.script.as_ref())
                .filter(|s| lk.with_account || in_payment(s))
                .map(|s| Node::Str(address_or_script(lk.network, s)))
                .unwrap_or(Node::Null);
            push_expected_actual(&mut fields, expected, Node::Array(actual_addrs));
        }
        Finding::HoldNotReleased => {
            let release_at = release_time(ctx, psbt, &[Finding::HoldNotReleased])
                .map(Node::U128)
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

/// The input a finding names.
fn signed_finding_input(f: &SignedFinding) -> Option<usize> {
    match f {
        SignedFinding::MalformedFinalWitness(i)
        | SignedFinding::NotFinalizable(i)
        | SignedFinding::UnsupportedScript(i)
        | SignedFinding::ScriptSigNotEmpty(i)
        | SignedFinding::WitnessShape(i)
        | SignedFinding::SignatureEncoding(i)
        | SignedFinding::HighS(i)
        | SignedFinding::SighashNotAll(i)
        | SignedFinding::KeyNotCompressed(i)
        | SignedFinding::KeyMismatch(i)
        | SignedFinding::BadSignature(i)
        | SignedFinding::RepeatedNonce(i) => Some(*i),
        SignedFinding::UnsupportedPsbtVersion(_)
        | SignedFinding::MalformedPsbt(_)
        | SignedFinding::MalformedTx(_)
        | SignedFinding::FieldForOtherVersion
        | SignedFinding::PartlyFinalized
        | SignedFinding::NotApproved
        | SignedFinding::FeeOverCap { .. } => None,
    }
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
