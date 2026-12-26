//! Command-line checker for the Aegis phone verifier (`aegis/phone-verifier.md`).
//!
//! Exposes the Relay workflow (§3.1, §§4–7). Only `confirm` and `release`
//! emit a Relay PSBT, and both record the approval in durable `--state`
//! before they do, so every PSBT handed to a signer counts against the
//! rolling caps and reservations:
//! * `check`: decode a PSBT (raw bytes, Base64, hex, BC-UR, or BBQr), run the
//!   Lean-ported checker rules (optionally overlaid with durable `--state`),
//!   print either the §6 human summary or JSON, and optionally export a §7
//!   tampering evidence bundle on `REJECT`.
//! * `confirm`: stateful owner confirmation over `--state <state.json>`
//!   (`aegis_check::state::State::confirm`); commits reservations and rolling
//!   debits durably before emitting the Relay PSBT on `MATCH`, or starts a 24h
//!   timed hold (`WAIT`, exit `2`, empty `stdout`).
//! * `release`: re-verifies a held PSBT after its timed hold expires on both
//!   phone clock and chain MTP (`State::release`), emitting the Relay PSBT only
//!   on `MATCH`.
//! * `cancel`: one-step unauthenticated cancellation of a held payment
//!   (`State::cancel`), freeing its reserved change/self scripts.
//! * `sync-chain`: verifies block headers (PoW + difficulty transitions) and
//!   Merkle inclusion proofs over Electrum TCP (`aegis-chain`), persists an
//!   atomic `ChainSource` cache, and reconciles confirmed spends against
//!   `--state` (`State::observe_spends`).
//! * `sync-spends`: records confirmed on-chain spends (`State::observe_spends`)
//!   to mark approvals mined or voided and release reservations after 6 blocks.
//! * `check-signed`: verifies a returned signed PSBT, finalized PSBT, or raw
//!   signed transaction against the approved unsigned PSBT (§5.4), emitting the
//!   verified broadcast transaction hex only on `MATCH` (and optionally
//!   broadcasting it via `--electrum` when `--broadcast` is given, §3.1 / §8.2)
//!   and surfacing §7 step 5 emergency self-transfer guidance on post-sign
//!   tampering.
//! * `add-payee`, `add-payee-address`, `remove-payee`: durable §4.2 payee-book
//!   administration with network-bound address / BIP 21 QR decoding, owner-script
//!   refusal across active and pending windows, ≥24h cooling-off dating on
//!   [`aegis_check::time::Clocks`], and immediate hold cancellation on removal.
//! * `set-rule`, `show-state`: durable §4.3 policy and window administration
//!   (immediate tightening even offline; 24h delayed loosening gated on fresh
//!   chain sync and MTP clock-ahead bounds) and read-only state inspection.
#![forbid(unsafe_code)]

pub(crate) mod admin;
pub mod chain_sync;
pub mod codec;
pub mod context;
pub mod error;
pub mod evidence;
pub mod report;
pub mod state_store;

use std::borrow::Cow;
use std::fs;
use std::path::Path;

use aegis_check::intake::without_account_xpub;
use aegis_check::psbt::{self, decode, DecodeResult};
use aegis_check::relay;
use aegis_check::rules::{self, Context, Decision, Intended, OutPoint, Psbt, Txid};
use aegis_check::signed::{check_signed, check_signed_with_history, Approved, Earlier};
use aegis_check::state::{self, Confirmed, External};
use aegis_check::summary::summarize;
use aegis_check::tx::Tx;
use aegis_qr::ur::UrEncoder;
use serde_json::Value;

use crate::chain_sync::{
    apply_chain_options, broadcast_raw_tx, parse_timeout_ms_arg, ChainOverlayResult, ChainSyncOpts,
};
use crate::codec::{
    base64_encode, format_display_txid, hex_encode, load_input_bytes, parse_display_txid,
    parse_json_no_dup_keys, parse_network, read_limited, read_utf8_file_limited, MAX_INPUT_BYTES,
};
use crate::context::{
    is_bip21_intended_spec, parse_bip21_intended_flag, parse_context_json,
    parse_context_json_with_optional_chain, parse_intended_flag, LoadedContext,
};
use crate::error::CliError;
use crate::evidence::{
    export_postsign_evidence, export_presign_evidence, has_presign_tampering,
    is_postsign_tampering, needs_emergency_self_spend, refusal_note, PreSignEvidence, COMPROMISE_ADVISORY,
    EMERGENCY_SELF_SPEND_ADVISORY,
};
use crate::report::{
    decision_exit_code, decision_name, finding_label, malformed_detail,
    render_signed_broadcast_json, render_signed_json, render_summary_human, render_summary_json,
    render_undecoded, signed_finding_tag, EXIT_ERROR, EXIT_HOLD, EXIT_MATCH, EXIT_REJECT,
    EXIT_WAIT,
};
use crate::state_store::{check_payees_against_account, JsonStateStore};

/// Result of executing a CLI invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelayFormat {
    Base64,
    Hex,
    Ur,
    Raw,
}

#[derive(Default)]
pub(crate) struct CommonOverrides {
    pub(crate) intended: Option<String>,
    pub(crate) allow_rbf: Option<bool>,
    pub(crate) now: Option<u64>,
    pub(crate) chain: ChainSyncOpts,
}

pub(crate) struct NoopStore;

impl state::Store for NoopStore {
    type Error = CliError;

    fn commit(&mut self, _: &state::State) -> Result<(), CliError> {
        Ok(())
    }
}

const USAGE_TEXT: &str = "\
aegis-cli — Aegis Phone Verifier command-line checker

USAGE:
  aegis-cli check --context <context.json> --psbt <file|-> [--state <state.json>] [OPTIONS]
  aegis-cli confirm --context <context.json> --state <state.json> --psbt <file|-> [OPTIONS]
  aegis-cli release --context <context.json> --state <state.json> --psbt <file|-> [OPTIONS]
  aegis-cli cancel --state <state.json> --txid <txid_hex> --network <net>
  aegis-cli sync-chain --context <context.json> --electrum <host:port> [--chain-cache <chain.bin>] [--state <state.json>] [OPTIONS]
  aegis-cli sync-spends --state <state.json> --spends <spends.json> --now <unix> --mtp <unix> --network <net>
  aegis-cli check-signed --context <context.json> --approved-psbt <file> --signed <file|-> [--state <state.json>] [OPTIONS]
  aegis-cli add-payee --context <context.json> --state <state.json> --name <name> --address <addr_or_bip21> --method <scanned|typed> [--cooling-off <secs>] [OPTIONS]
  aegis-cli add-payee-address --context <context.json> --state <state.json> --name <name> --address <addr_or_bip21> --method <scanned|typed> [OPTIONS]
  aegis-cli remove-payee --state <state.json> --name <name> (--network <net> | --context <context.json>) [--json]
  aegis-cli set-rule --context <context.json> --state <state.json> --rule <rule>[=<val>] [--value <val>] [--payee <name>] [--chain <external|internal>] [OPTIONS]
  aegis-cli show-state --state <state.json> (--context <context.json> | --network <net> [--now <unix> --mtp <unix>]) [OPTIONS]

COMMON OPTIONS (check, confirm, release, check-signed):
  --intended <payee>:<sats>[:<address_or_script>]  Override intended payment (§5.2; also accepts
             | bitcoin:<addr>?amount=<btc>[&...]     a BIP 21 payment-request URI)
  --now <unix_seconds>                             Override phone clock timestamp

CHAIN SOURCE OPTIONS (check, confirm, release, check-signed, sync-chain, add-payee, add-payee-address, set-rule, show-state; §5.5):
  --electrum <host:port>                           Sync headers & Merkle-verified wallet txs via Electrum TCP
  --chain-cache <file.bin>                         Read/write durable ChainSource snapshot & header store
  --checkpoint <height>:<block_hash_hex>           Override pinned header checkpoint
  --timeout-ms <ms>                                Electrum TCP connect & per-reply deadline (default: 15000)

SYNC-CHAIN OPTIONS:
  --backfill-to <height>                           Backfill headers down to <height> before scanning
  --json                                           Emit deterministic JSON sync report

PAYEE BOOK & RULE ADMINISTRATION (§4.2, §4.3):
  --rule <fee_rate_cap|fee_cap|payment_cap|day_cap|month_cap|allow_rbf|
          external_window|internal_window|window|payee_cap|payee_day_cap|
          payee_month_cap|cooling_off>             Target rule for set-rule (per-payee caps accept 'none')
  --json                                           Emit deterministic JSON output

CHECK / CHECK-SIGNED OPTIONS:
  --json                                           Emit deterministic JSON output
  --disallow-rbf                                   Check with rules.allow_rbf = false
  --allow-rbf <true|false>                         Check with rules.allow_rbf overridden
                                                   (this run only; never written to --state)
  --broadcast                                      (check-signed only; requires --state and
                                                   --electrum) Submit verified raw tx ONLY on
                                                   MATCH (§3.1, §8.2)

CHECK / CONFIRM / CHECK-SIGNED OPTIONS:
  --export-evidence <file.json>                    Export §7 evidence when the checked payload is REJECTed

CONFIRM / RELEASE OPTIONS:
  --format <base64|hex|ur|raw>                     Output encoding on MATCH (default: base64)
  --max-fragment-len <bytes>                       Max UR fragment size for --format ur (default: 120)

Rule changes such as allow_rbf are not CLI flags on confirm or release: use
'set-rule' so a looser rule takes effect only after the §4.3 / §5.6 24h delay.

INPUT LIMIT: payload files and stdin are refused above 16 MiB.

EXIT CODES:
  0  MATCH (or cancel / sync-chain / sync-spends / payee / rule / show-state success)
  1  CLI usage or configuration/file error
  2  WAIT (timed hold active or started)
  3  HOLD (missing evidence or soft policy refusal)
  4  REJECT (definite rule violation or tampering)
";

fn read_source(path: &str, stdin_bytes: Option<&[u8]>) -> Result<Vec<u8>, CliError> {
    if path == "-" {
        let bytes = stdin_bytes
            .ok_or_else(|| CliError::Io("stdin requested ('-') but no stdin provided".into()))?;
        if (bytes.len() as u64) > MAX_INPUT_BYTES {
            return Err(CliError::Io(format!(
                "stdin exceeds the {MAX_INPUT_BYTES}-byte input limit"
            )));
        }
        Ok(bytes.to_vec())
    } else {
        let file = fs::File::open(Path::new(path))
            .map_err(|e| CliError::Io(format!("failed to read '{path}': {e}")))?;
        read_limited(file, &format!("'{path}'"))
    }
}

pub(crate) fn load_context_with_overrides_and_chain(
    context_path: &str,
    overrides: &CommonOverrides,
    state_path: Option<&str>,
) -> Result<(LoadedContext, ChainOverlayResult), CliError> {
    let raw = read_utf8_file_limited(Path::new(context_path), "context")?;
    let mut loaded = if overrides.chain.is_active() {
        parse_context_json_with_optional_chain(&raw)?
    } else {
        parse_context_json(&raw)?
    };
    if let Some(now) = overrides.now {
        loaded.ctx.now = now;
    }
    if let Some(allow_rbf) = overrides.allow_rbf {
        loaded.ctx.rules.allow_rbf = allow_rbf;
    }
    if let Some(spec) = &overrides.intended {
        if is_bip21_intended_spec(spec) {
            let bip = parse_bip21_intended_flag(loaded.network, spec)?;
            loaded.ctx.intended = Some(bip.resolve_in_payees(&loaded.ctx.payees));
            loaded.bip21_intended = Some(bip);
        } else {
            loaded.ctx.intended = Some(parse_intended_flag(loaded.network, spec)?);
            loaded.bip21_intended = None;
        }
    }
    let chain_res = apply_chain_options(&mut loaded, &overrides.chain, state_path)?;
    Ok((loaded, chain_res))
}

/// [`state::State::already_on_chain`] by the snapshot in use, which may be a
/// cached one that recorded no spends in the state.
fn on_chain(st: &state::State, chain: &ChainOverlayResult, id: &Txid, typed: Option<&Intended>) -> Option<&'static str> {
    st.already_on_chain(&chain.snapshot.as_ref()?.spends(), id, typed)
}

fn hold_on_chain(warning: &str, why: &str) -> RunOutput {
    RunOutput {
        exit_code: EXIT_HOLD,
        stdout: Vec::new(),
        stderr: format!("{warning}HOLD: {why}\n"),
    }
}

/// The answer to a payment that is on chain, before any check. Another typed
/// instruction than the recorded one is a change, as for a payment on hold.
fn refuse_on_chain(st: &state::State, chain: &ChainOverlayResult, id: &Txid, typed: Option<&Intended>) -> Option<RunOutput> {
    if let Some(why) = on_chain(st, chain, id, typed) {
        return Some(hold_on_chain(&chain.warning, why));
    }
    let a = st.approval(id).filter(|a| a.status == state::Status::OnChain)?;
    let differs = typed.is_some_and(|t| a.intended.as_ref() != Some(t));
    differs.then(|| RunOutput {
        exit_code: EXIT_REJECT,
        stdout: Vec::new(),
        stderr: format!("{}REJECT: approval parameters differ from recorded confirmation\n", chain.warning),
    })
}

/// The status word and the sentence of a HOLD that needs no check.
type Note = (&'static str, &'static str);

/// The context to check `psbt` in. Then, for a payment approved before: why it
/// needs no check any more, and whether the typed instruction differs from the
/// recorded one.
fn effective_context_for_psbt_with_spends(
    loaded: &LoadedContext,
    state_path: Option<&str>,
    allow_rbf_override: Option<bool>,
    chain: &ChainOverlayResult,
    psbt: &Psbt,
) -> Result<(Context, Option<Note>, bool), CliError> {
    let Some(sp) = state_path else {
        return Ok((loaded.ctx.clone(), None, false));
    };
    let store = JsonStateStore::new(sp, loaded.network);
    let mut st = store.load_or_seed(&loaded.ctx)?;
    if let Some(ss) = &chain.synced_spends {
        st.observe_spends(
            &mut NoopStore,
            &ss.spends,
            aegis_check::time::Clocks::new(loaded.ctx.now, ss.mtp),
        )
        .map_err(|e| match e {
            state::Error::Store(ce) => ce,
            other => CliError::Config(format!("observe_spends error: {other:?}")),
        })?;
    }
    if let Some(rbf) = allow_rbf_override {
        st.rules.allow_rbf = rbf;
    }
    let ext = stateful_external(loaded, &st)?;
    let approval = st.approval(&psbt.txid);
    // `context` takes the instruction recorded at Confirm. A typed one that
    // differs is checked instead, as in the app.
    let typed = ext.intended.clone().filter(|t| approval.is_some_and(|a| a.intended.as_ref() != Some(t)));
    let differs = typed.is_some();
    let done = match on_chain(&st, chain, &psbt.txid, ext.intended.as_ref()) {
        Some(why) if approval.is_some_and(|a| a.status.live() || a.status == state::Status::OnChain) => {
            Some(("already_on_chain", why))
        }
        // A payment never shown keeps the alert for another instruction.
        _ if differs && approval.is_some_and(|a| a.status == state::Status::OnChain) => None,
        _ if st.spent.contains(&psbt.txid) || approval.is_some_and(|a| a.status.settled()) => {
            Some(("already_settled", "This payment is already settled or invalidated on chain. It cannot be confirmed again."))
        }
        _ => None,
    };
    let mut ctx = st.context(ext, psbt);
    if differs {
        ctx.intended = typed;
    }
    Ok((ctx, done, differs))
}

fn effective_context_for_psbt(
    loaded: &LoadedContext,
    state_path: Option<&str>,
    allow_rbf_override: Option<bool>,
    psbt: &Psbt,
) -> Result<Context, CliError> {
    effective_context_for_psbt_with_spends(loaded, state_path, allow_rbf_override, &ChainOverlayResult::default(), psbt)
        .map(|(ctx, ..)| ctx)
}

/// The context's external inputs for a command that reads `st`. In
/// `descriptor`/`xpub`/`ur` mode the owner's keys are derived again for the
/// window the state settles to (§5.3), which may be wider than the context's;
/// then the state's payees are checked against those keys (§4.2), since they
/// replace the context's checked payees, and any BIP 21 intended payment is
/// resolved against the state's settled payee book (§5.2).
fn stateful_external(loaded: &LoadedContext, st: &state::State) -> Result<External, CliError> {
    let settled = st.settled(aegis_check::time::Clocks::new(
        loaded.ctx.now,
        loaded.ctx.chain.mtp,
    ));
    let mut account = loaded.ctx.account.clone();
    if let Some(enrollment) = &loaded.enrollment {
        if settled.window != account.window {
            account = enrollment.account(account.highest_used, settled.window);
        }
    }
    check_payees_against_account(st, &account)?;
    check_payees_against_account(&settled, &account)?;
    let intended = match &loaded.bip21_intended {
        Some(bip) => Some(bip.resolve_in_state(&settled.payees)),
        None => loaded.ctx.intended.clone(),
    };
    Ok(External {
        now: loaded.ctx.now,
        account,
        chain: loaded.ctx.chain.clone(),
        intended,
    })
}

/// The PSBT as the checker reads it: without the enrolled account's own
/// `GLOBAL_XPUB` (§5.1#7). A `keys` account has no xpub to compare it with, so
/// its PSBTs are read as they are. Evidence keeps the original bytes.
fn intake<'a>(loaded: &LoadedContext, bytes: &'a [u8]) -> Cow<'a, [u8]> {
    match &loaded.enrollment {
        Some(e) => without_account_xpub(e, bytes),
        None => Cow::Borrowed(bytes),
    }
}

fn collect_prev_txs(psbt_bytes: &[u8], extra: &[Tx]) -> Vec<Tx> {
    let mut all = Vec::new();
    if let Some(in_psbt) = psbt::non_witness_utxos(psbt_bytes) {
        for maybe_tx in in_psbt.into_iter().flatten() {
            all.push(maybe_tx);
        }
    }
    all.extend(extra.iter().cloned());
    all
}

fn format_relay_output(
    rebuilt: Vec<u8>,
    format: RelayFormat,
    max_fragment_len: usize,
) -> Result<Vec<u8>, CliError> {
    match format {
        RelayFormat::Base64 => Ok(format!("{}\n", base64_encode(&rebuilt)).into_bytes()),
        RelayFormat::Hex => Ok(format!("{}\n", hex_encode(&rebuilt)).into_bytes()),
        RelayFormat::Raw => Ok(rebuilt),
        RelayFormat::Ur => {
            let mut enc = UrEncoder::psbt(&rebuilt, max_fragment_len)
                .map_err(|e| CliError::Config(format!("UR encoder error: {e:?}")))?;
            let count = enc.seq_len();
            let mut frames = Vec::with_capacity(count);
            for _ in 0..count {
                frames.push(enc.next_part_qr());
            }
            let mut text = frames.join("\n");
            text.push('\n');
            Ok(text.into_bytes())
        }
    }
}

pub(crate) fn parse_bool_arg(flag: &str, val: &str) -> Result<bool, CliError> {
    match val {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        other => Err(CliError::Usage(format!(
            "invalid boolean '{other}' for {flag}; expected true or false"
        ))),
    }
}

pub(crate) fn next_arg<'a>(
    args: &'a [String],
    idx: &mut usize,
    flag: &str,
) -> Result<&'a str, CliError> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| CliError::Usage(format!("missing value for {flag}")))
}

fn parse_format_arg(val: &str) -> Result<RelayFormat, CliError> {
    match val {
        "base64" => Ok(RelayFormat::Base64),
        "hex" => Ok(RelayFormat::Hex),
        "ur" => Ok(RelayFormat::Ur),
        "raw" => Ok(RelayFormat::Raw),
        other => Err(CliError::Usage(format!(
            "unknown --format '{other}'; expected base64, hex, ur, or raw"
        ))),
    }
}

/// A failed `--export-evidence` write must not hide the verdict: the decision,
/// exit code and stdout stay as they are, and the failure goes to stderr.
fn evidence_warning(res: Result<(), CliError>) -> String {
    match res {
        Ok(()) => String::new(),
        Err(e) => format!("warning: evidence export failed: {e}\n"),
    }
}

pub(crate) fn parse_chain_flag(
    flag: &str,
    args: &[String],
    idx: &mut usize,
    chain: &mut ChainSyncOpts,
) -> Result<bool, CliError> {
    match flag {
        "--electrum" => {
            chain.electrum = Some(next_arg(args, idx, "--electrum")?.to_string());
            Ok(true)
        }
        "--chain-cache" => {
            chain.chain_cache = Some(next_arg(args, idx, "--chain-cache")?.to_string());
            Ok(true)
        }
        "--checkpoint" => {
            chain.checkpoint = Some(next_arg(args, idx, "--checkpoint")?.to_string());
            Ok(true)
        }
        "--timeout-ms" => {
            chain.timeout_ms = Some(parse_timeout_ms_arg(next_arg(args, idx, "--timeout-ms")?)?);
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn ensure_stale_finding(findings: &mut Vec<rules::Finding>) {
    if !findings.contains(&rules::Finding::StaleChainData) {
        findings.push(rules::Finding::StaleChainData);
    }
}

fn run_check(args: &[String], stdin_bytes: Option<&[u8]>) -> Result<RunOutput, CliError> {
    let mut ev_warn = String::new();
    let mut context_path: Option<&str> = None;
    let mut state_path: Option<&str> = None;
    let mut psbt_path: Option<&str> = None;
    let mut evidence_path: Option<&str> = None;
    let mut as_json = false;
    let mut overrides = CommonOverrides::default();

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if parse_chain_flag(flag, args, &mut i, &mut overrides.chain)? {
            i += 1;
            continue;
        }
        match flag {
            "--context" | "-c" => context_path = Some(next_arg(args, &mut i, "--context")?),
            "--state" => state_path = Some(next_arg(args, &mut i, "--state")?),
            "--psbt" | "-p" => psbt_path = Some(next_arg(args, &mut i, "--psbt")?),
            "--export-evidence" => {
                evidence_path = Some(next_arg(args, &mut i, "--export-evidence")?);
            }
            "--json" => as_json = true,
            "--intended" => {
                overrides.intended = Some(next_arg(args, &mut i, "--intended")?.to_string());
            }
            "--disallow-rbf" => overrides.allow_rbf = Some(false),
            "--allow-rbf" => {
                let v = next_arg(args, &mut i, "--allow-rbf")?;
                overrides.allow_rbf = Some(parse_bool_arg("--allow-rbf", v)?);
            }
            "--now" => {
                let v = next_arg(args, &mut i, "--now")?;
                let ts: u64 = v
                    .parse()
                    .map_err(|_| CliError::Usage(format!("invalid --now timestamp '{v}'")))?;
                overrides.now = Some(ts);
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unknown option '{other}' for 'check'"
                )));
            }
        }
        i += 1;
    }

    let ctx_file =
        context_path.ok_or_else(|| CliError::Usage("'check' requires --context <file>".into()))?;
    let psbt_file =
        psbt_path.ok_or_else(|| CliError::Usage("'check' requires --psbt <file|->".into()))?;

    let (loaded, chain_res) =
        load_context_with_overrides_and_chain(ctx_file, &overrides, state_path)?;
    let raw_input = read_source(psbt_file, stdin_bytes)?;
    let psbt_bytes = match load_input_bytes(&raw_input) {
        Ok(b) => b,
        Err(CliError::UnreadableInput(detail)) => {
            let text = render_undecoded(
                Decision::Hold,
                loaded.network,
                "unreadable_input",
                &detail,
                as_json,
            );
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: text.into_bytes(),
                stderr: chain_res.warning,
            });
        }
        Err(e) => return Err(e),
    };

    match decode(&intake(&loaded, &psbt_bytes)) {
        DecodeResult::Ok(psbt) => {
            let (eff_ctx, done, differs) = effective_context_for_psbt_with_spends(
                &loaded,
                state_path,
                overrides.allow_rbf,
                &chain_res,
                &psbt,
            )?;
            let mut summary = summarize(&eff_ctx, &psbt, loaded.network);
            // Confirm refuses both, so say so rather than judge the payment as
            // new: its reservations may be gone. The app does the same.
            let refused = if differs && matches!(summary.decision, Decision::Matched | Decision::Wait) {
                Some(("already_confirmed", "This payment was already confirmed with a different payee or amount. Check it without --intended, or cancel it first."))
            } else if differs {
                None
            } else {
                done
            };
            if let Some((status, detail)) = refused {
                return Ok(RunOutput {
                    exit_code: EXIT_HOLD,
                    stdout: render_undecoded(Decision::Hold, loaded.network, status, detail, as_json).into_bytes(),
                    stderr: chain_res.warning,
                });
            }
            if chain_res.unsynced {
                ensure_stale_finding(&mut summary.findings);
                summary.decision = rules::verdict(&summary.findings);
                if summary.decision != Decision::Wait {
                    summary.release_time = None;
                }
            }
            if summary.decision == Decision::Reject {
                if let Some(ev_path) = evidence_path {
                    ev_warn = evidence_warning(export_presign_evidence(
                        ev_path,
                        &PreSignEvidence {
                            recorded_at: eff_ctx.now,
                            network: loaded.network,
                            decision: summary.decision,
                            txid: Some(psbt.txid),
                            raw_bytes: &psbt_bytes,
                            findings: &summary.findings,
                            tampering: has_presign_tampering(&eff_ctx, &psbt, &summary.findings),
                            malformed_reason: None,
                        },
                    ));
                }
            }
            let exit_code = decision_exit_code(summary.decision);
            let mut text = if as_json {
                render_summary_json(&summary)
            } else {
                render_summary_human(&summary)
            };
            if !as_json {
                text.push_str(&refusal_note(&eff_ctx, &psbt, &summary.findings));
            }
            Ok(RunOutput {
                exit_code,
                stdout: text.into_bytes(),
                stderr: format!("{}{ev_warn}", chain_res.warning),
            })
        }
        DecodeResult::Malformed(m) => {
            let detail = malformed_detail(&m);
            if let Some(ev_path) = evidence_path {
                ev_warn = evidence_warning(export_presign_evidence(
                    ev_path,
                    &PreSignEvidence {
                        recorded_at: loaded.ctx.now,
                        network: loaded.network,
                        decision: Decision::Reject,
                        txid: None,
                        raw_bytes: &psbt_bytes,
                        findings: &[],
                        tampering: false,
                        malformed_reason: Some(&detail),
                    },
                ));
            }
            let text = render_undecoded(
                Decision::Reject,
                loaded.network,
                "malformed_psbt",
                &detail,
                as_json,
            );
            Ok(RunOutput {
                exit_code: EXIT_REJECT,
                stdout: text.into_bytes(),
                stderr: format!("{}{ev_warn}", chain_res.warning),
            })
        }
        DecodeResult::Unsupported(ver) => {
            let detail = format!("PSBT version {ver}");
            let text = render_undecoded(
                Decision::Hold,
                loaded.network,
                "unsupported_psbt_version",
                &detail,
                as_json,
            );
            Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: text.into_bytes(),
                stderr: chain_res.warning,
            })
        }
    }
}

/// Complete this payment's record if its file is from before scripts were kept.
fn restore_scripts(st: &mut state::State, p: &rules::Psbt) {
    let paid = p.outputs.iter().filter_map(|o| {
        let pays = |e: &&state::PayeeEntry| e.addresses.iter().any(|a| a.script == o.txout.script);
        Some(rules::Paid {
            payee: st.payees.iter().find(pays)?.name.clone(),
            script: o.txout.script.clone(),
            amount: o.txout.value,
        })
    });
    let paid = paid.collect();
    if let Some(a) = st.approvals.iter_mut().find(|a| a.txid == p.txid) {
        a.restore_scripts(paid);
    }
}

fn run_confirm(args: &[String], stdin_bytes: Option<&[u8]>) -> Result<RunOutput, CliError> {
    let mut ev_warn = String::new();
    let mut context_path: Option<&str> = None;
    let mut state_path: Option<&str> = None;
    let mut psbt_path: Option<&str> = None;
    let mut evidence_path: Option<&str> = None;
    let mut format = RelayFormat::Base64;
    let mut max_fragment_len: usize = 120;
    let mut overrides = CommonOverrides::default();

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if parse_chain_flag(flag, args, &mut i, &mut overrides.chain)? {
            i += 1;
            continue;
        }
        match flag {
            "--context" | "-c" => context_path = Some(next_arg(args, &mut i, "--context")?),
            "--state" => state_path = Some(next_arg(args, &mut i, "--state")?),
            "--psbt" | "-p" => psbt_path = Some(next_arg(args, &mut i, "--psbt")?),
            "--export-evidence" => {
                evidence_path = Some(next_arg(args, &mut i, "--export-evidence")?);
            }
            "--format" | "-f" => {
                format = parse_format_arg(next_arg(args, &mut i, "--format")?)?;
            }
            "--max-fragment-len" => {
                let v = next_arg(args, &mut i, "--max-fragment-len")?;
                max_fragment_len = v
                    .parse()
                    .map_err(|_| CliError::Usage(format!("invalid --max-fragment-len '{v}'")))?;
                if max_fragment_len < 10 {
                    return Err(CliError::Usage(
                        "--max-fragment-len must be at least 10".into(),
                    ));
                }
            }
            "--intended" => {
                overrides.intended = Some(next_arg(args, &mut i, "--intended")?.to_string());
            }
            "--disallow-rbf" | "--allow-rbf" => {
                return Err(CliError::Usage(format!(
                    "{} is not accepted by '{}': it would change the stored rules without the §5.6 loosening delay",
                    args[i], "confirm"
                )));
            }
            "--now" => {
                let v = next_arg(args, &mut i, "--now")?;
                let ts: u64 = v
                    .parse()
                    .map_err(|_| CliError::Usage(format!("invalid --now timestamp '{v}'")))?;
                overrides.now = Some(ts);
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unknown option '{other}' for 'confirm'"
                )));
            }
        }
        i += 1;
    }

    let ctx_file = context_path
        .ok_or_else(|| CliError::Usage("'confirm' requires --context <file>".into()))?;
    let st_file =
        state_path.ok_or_else(|| CliError::Usage("'confirm' requires --state <file>".into()))?;
    let psbt_file =
        psbt_path.ok_or_else(|| CliError::Usage("'confirm' requires --psbt <file|->".into()))?;

    let (loaded, chain_res) =
        load_context_with_overrides_and_chain(ctx_file, &overrides, Some(st_file))?;
    let raw_input = read_source(psbt_file, stdin_bytes)?;
    let psbt_bytes = match load_input_bytes(&raw_input) {
        Ok(b) => b,
        Err(CliError::UnreadableInput(detail)) => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!("{}HOLD: unreadable input ({detail})\n", chain_res.warning),
            });
        }
        Err(e) => return Err(e),
    };

    let psbt = match decode(&intake(&loaded, &psbt_bytes)) {
        DecodeResult::Ok(p) => p,
        DecodeResult::Malformed(m) => {
            let detail = malformed_detail(&m);
            if let Some(ev_path) = evidence_path {
                ev_warn = evidence_warning(export_presign_evidence(
                    ev_path,
                    &PreSignEvidence {
                        recorded_at: loaded.ctx.now,
                        network: loaded.network,
                        decision: Decision::Reject,
                        txid: None,
                        raw_bytes: &psbt_bytes,
                        findings: &[],
                        tampering: false,
                        malformed_reason: Some(&detail),
                    },
                ));
            }
            return Ok(RunOutput {
                exit_code: EXIT_REJECT,
                stdout: Vec::new(),
                stderr: format!(
                    "{}REJECT: malformed PSBT ({detail})\n{ev_warn}",
                    chain_res.warning
                ),
            });
        }
        DecodeResult::Unsupported(ver) => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!(
                    "{}HOLD: unsupported PSBT version {ver}\n",
                    chain_res.warning
                ),
            });
        }
    };

    let mut store = JsonStateStore::new(st_file, loaded.network);
    let _state_lock = store.lock()?;
    let mut st = store.load_or_seed(&loaded.ctx)?;
    if let Some(ss) = &chain_res.synced_spends {
        st.observe_spends(
            &mut store,
            &ss.spends,
            aegis_check::time::Clocks::new(loaded.ctx.now, ss.mtp),
        )
        .map_err(|e| match e {
            state::Error::Store(ce) => ce,
            other => CliError::Config(format!("observe_spends error: {other:?}")),
        })?;
    }

    let ext = stateful_external(&loaded, &st)?;
    if let Some(refusal) = refuse_on_chain(&st, &chain_res, &psbt.txid, ext.intended.as_ref()) {
        return Ok(refusal);
    }

    // Atomic exposure check: if the payment is an immediate MATCH, ensure the
    // canonical Relay PSBT v0 can actually be rebuilt BEFORE committing debits
    // or reservations to durable state.
    let preview_ctx = st.context(ext.clone(), &psbt);
    let mut preview_fs = rules::findings(&preview_ctx, &psbt);
    if chain_res.unsynced {
        if st
            .approval(&psbt.txid)
            .is_some_and(|a| ext.intended.is_some() && ext.intended != a.intended)
        {
            return Ok(RunOutput {
                exit_code: EXIT_REJECT,
                stdout: Vec::new(),
                stderr: format!(
                    "{}REJECT: approval parameters differ from recorded confirmation\n",
                    chain_res.warning
                ),
            });
        }
        ensure_stale_finding(&mut preview_fs);
        let d = rules::verdict(&preview_fs);
        if d == Decision::Reject {
            if let Some(ev_path) = evidence_path {
                ev_warn = evidence_warning(export_presign_evidence(
                    ev_path,
                    &PreSignEvidence {
                        recorded_at: loaded.ctx.now,
                        network: loaded.network,
                        decision: d,
                        txid: Some(psbt.txid),
                        raw_bytes: &psbt_bytes,
                        findings: &preview_fs,
                        tampering: has_presign_tampering(&preview_ctx, &psbt, &preview_fs),
                        malformed_reason: None,
                    },
                ));
            }
        }
        let reasons: Vec<String> = preview_fs.iter().map(finding_label).collect();
        let mut msg = format!(
            "{}{}: confirm refused ({})\n",
            chain_res.warning,
            decision_name(d),
            reasons.join(", ")
        );
        msg.push_str(&refusal_note(&preview_ctx, &psbt, &preview_fs));
        msg.push_str(&ev_warn);
        return Ok(RunOutput {
            exit_code: decision_exit_code(d),
            stdout: Vec::new(),
            stderr: msg,
        });
    }

    let all_prev_txs = collect_prev_txs(&psbt_bytes, &loaded.prev_txs);
    let prebuilt = if rules::verdict(&preview_fs) == Decision::Matched {
        match relay::rebuild(&preview_ctx, &psbt, &all_prev_txs) {
            Ok(bytes) => Some(bytes),
            Err(err) => {
                return Ok(RunOutput {
                    exit_code: EXIT_HOLD,
                    stdout: Vec::new(),
                    stderr: format!(
                        "{}HOLD: relay rebuild refused before confirm ({err:?})\n",
                        chain_res.warning
                    ),
                });
            }
        }
    } else {
        None
    };
    // Encode the output before committing too, so an encoder error (for
    // example `--format ur`) cannot leave a recorded approval with no PSBT.
    let pre_output = match prebuilt {
        Some(b) => Some(format_relay_output(b, format, max_fragment_len)?),
        None => None,
    };

    restore_scripts(&mut st, &psbt);
    match st.confirm(&mut store, ext, &psbt) {
        Ok(Confirmed::Show(_show_qr)) => {
            let stdout = match pre_output {
                Some(out) => out,
                None => {
                    let rebuilt = relay::rebuild(&preview_ctx, &psbt, &all_prev_txs)
                        .map_err(|e| CliError::Config(format!("relay rebuild failed: {e:?}")))?;
                    format_relay_output(rebuilt, format, max_fragment_len)?
                }
            };
            Ok(RunOutput {
                exit_code: EXIT_MATCH,
                stdout,
                stderr: chain_res.warning,
            })
        }
        Ok(Confirmed::Held { txid, release_at }) => Ok(RunOutput {
            exit_code: EXIT_WAIT,
            stdout: Vec::new(),
            stderr: format!(
                "{}WAIT: timed hold started for {} (release_at={release_at})\n",
                chain_res.warning,
                format_display_txid(&txid)
            ),
        }),
        Err(state::Error::Store(e)) => Err(e),
        Err(state::Error::NotApprovable(d, fs)) => {
            if d == Decision::Reject {
                if let Some(ev_path) = evidence_path {
                    ev_warn = evidence_warning(export_presign_evidence(
                        ev_path,
                        &PreSignEvidence {
                            recorded_at: loaded.ctx.now,
                            network: loaded.network,
                            decision: d,
                            txid: Some(psbt.txid),
                            raw_bytes: &psbt_bytes,
                            findings: &fs,
                            tampering: has_presign_tampering(&preview_ctx, &psbt, &fs),
                            malformed_reason: None,
                        },
                    ));
                }
            }
            let reasons: Vec<String> = fs.iter().map(finding_label).collect();
            let mut msg = format!(
                "{}{}: confirm refused ({})\n",
                chain_res.warning,
                decision_name(d),
                reasons.join(", ")
            );
            msg.push_str(&refusal_note(&preview_ctx, &psbt, &fs));
            msg.push_str(&ev_warn);
            Ok(RunOutput {
                exit_code: decision_exit_code(d),
                stdout: Vec::new(),
                stderr: msg,
            })
        }
        Err(state::Error::Changed) => Ok(RunOutput {
            exit_code: EXIT_REJECT,
            stdout: Vec::new(),
            stderr: format!(
                "{}REJECT: approval parameters differ from recorded confirmation\n",
                chain_res.warning
            ),
        }),
        Err(other) => Ok(RunOutput {
            exit_code: EXIT_HOLD,
            stdout: Vec::new(),
            stderr: format!("{}HOLD: confirm refused ({other:?})\n", chain_res.warning),
        }),
    }
}

fn run_release(args: &[String], stdin_bytes: Option<&[u8]>) -> Result<RunOutput, CliError> {
    let mut context_path: Option<&str> = None;
    let mut state_path: Option<&str> = None;
    let mut psbt_path: Option<&str> = None;
    let mut format = RelayFormat::Base64;
    let mut max_fragment_len: usize = 120;
    let mut overrides = CommonOverrides::default();

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if parse_chain_flag(flag, args, &mut i, &mut overrides.chain)? {
            i += 1;
            continue;
        }
        match flag {
            "--context" | "-c" => context_path = Some(next_arg(args, &mut i, "--context")?),
            "--state" => state_path = Some(next_arg(args, &mut i, "--state")?),
            "--psbt" | "-p" => psbt_path = Some(next_arg(args, &mut i, "--psbt")?),
            "--format" | "-f" => {
                format = parse_format_arg(next_arg(args, &mut i, "--format")?)?;
            }
            "--max-fragment-len" => {
                let v = next_arg(args, &mut i, "--max-fragment-len")?;
                max_fragment_len = v
                    .parse()
                    .map_err(|_| CliError::Usage(format!("invalid --max-fragment-len '{v}'")))?;
                if max_fragment_len < 10 {
                    return Err(CliError::Usage(
                        "--max-fragment-len must be at least 10".into(),
                    ));
                }
            }
            "--intended" => {
                overrides.intended = Some(next_arg(args, &mut i, "--intended")?.to_string());
            }
            "--disallow-rbf" | "--allow-rbf" => {
                return Err(CliError::Usage(format!(
                    "{} is not accepted by '{}': it would change the stored rules without the §5.6 loosening delay",
                    args[i], "release"
                )));
            }
            "--now" => {
                let v = next_arg(args, &mut i, "--now")?;
                let ts: u64 = v
                    .parse()
                    .map_err(|_| CliError::Usage(format!("invalid --now timestamp '{v}'")))?;
                overrides.now = Some(ts);
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unknown option '{other}' for 'release'"
                )));
            }
        }
        i += 1;
    }

    let ctx_file = context_path
        .ok_or_else(|| CliError::Usage("'release' requires --context <file>".into()))?;
    let st_file =
        state_path.ok_or_else(|| CliError::Usage("'release' requires --state <file>".into()))?;
    let psbt_file =
        psbt_path.ok_or_else(|| CliError::Usage("'release' requires --psbt <file|->".into()))?;

    let (loaded, chain_res) =
        load_context_with_overrides_and_chain(ctx_file, &overrides, Some(st_file))?;
    let raw_input = read_source(psbt_file, stdin_bytes)?;
    let psbt_bytes = match load_input_bytes(&raw_input) {
        Ok(b) => b,
        Err(CliError::UnreadableInput(detail)) => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!("{}HOLD: unreadable input ({detail})\n", chain_res.warning),
            });
        }
        Err(e) => return Err(e),
    };

    let psbt = match decode(&intake(&loaded, &psbt_bytes)) {
        DecodeResult::Ok(p) => p,
        DecodeResult::Malformed(m) => {
            return Ok(RunOutput {
                exit_code: EXIT_REJECT,
                stdout: Vec::new(),
                stderr: format!(
                    "{}REJECT: malformed PSBT ({})\n",
                    chain_res.warning,
                    malformed_detail(&m)
                ),
            });
        }
        DecodeResult::Unsupported(ver) => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!(
                    "{}HOLD: unsupported PSBT version {ver}\n",
                    chain_res.warning
                ),
            });
        }
    };

    let mut store = JsonStateStore::new(st_file, loaded.network);
    let _state_lock = store.lock()?;
    let mut st = store.load_existing()?;
    if let Some(ss) = &chain_res.synced_spends {
        st.observe_spends(
            &mut store,
            &ss.spends,
            aegis_check::time::Clocks::new(loaded.ctx.now, ss.mtp),
        )
        .map_err(|e| match e {
            state::Error::Store(ce) => ce,
            other => CliError::Config(format!("observe_spends error: {other:?}")),
        })?;
    }

    let ext = stateful_external(&loaded, &st)?;
    if let Some(refusal) = refuse_on_chain(&st, &chain_res, &psbt.txid, ext.intended.as_ref()) {
        return Ok(refusal);
    }
    let preview_ctx = st.context(ext.clone(), &psbt);
    if chain_res.unsynced {
        let Some(a) = st.approval(&psbt.txid) else {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!(
                    "{}HOLD: release refused ({:?})\n",
                    chain_res.warning,
                    state::Error::<CliError>::NotHeld
                ),
            });
        };
        if a.status != state::Status::Held {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!(
                    "{}HOLD: release refused ({:?})\n",
                    chain_res.warning,
                    state::Error::<CliError>::NotHeld
                ),
            });
        }
        if ext.intended.is_some() && ext.intended != a.intended {
            return Ok(RunOutput {
                exit_code: EXIT_REJECT,
                stdout: Vec::new(),
                stderr: format!(
                    "{}REJECT: PSBT or intended payment changed since Confirm\n",
                    chain_res.warning
                ),
            });
        }
        let mut fs = rules::findings(&preview_ctx, &psbt);
        ensure_stale_finding(&mut fs);
        let d = rules::verdict(&fs);
        let reasons: Vec<String> = fs.iter().map(finding_label).collect();
        let mut msg = format!(
            "{}{}: release refused ({})\n",
            chain_res.warning,
            decision_name(d),
            reasons.join(", ")
        );
        msg.push_str(&refusal_note(&preview_ctx, &psbt, &fs));
        return Ok(RunOutput {
            exit_code: decision_exit_code(d),
            stdout: Vec::new(),
            stderr: msg,
        });
    }

    let all_prev_txs = collect_prev_txs(&psbt_bytes, &loaded.prev_txs);
    // Rebuild and encode before `State::release` commits (it commits only on
    // MATCH under this same context), so a failure leaves the hold in place.
    let pre_output = if rules::check(&preview_ctx, &psbt) == Decision::Matched {
        match relay::rebuild(&preview_ctx, &psbt, &all_prev_txs) {
            Ok(bytes) => Some(format_relay_output(bytes, format, max_fragment_len)?),
            Err(err) => {
                return Ok(RunOutput {
                    exit_code: EXIT_HOLD,
                    stdout: Vec::new(),
                    stderr: format!(
                        "{}HOLD: relay rebuild refused before release ({err:?})\n",
                        chain_res.warning
                    ),
                });
            }
        }
    } else {
        None
    };

    restore_scripts(&mut st, &psbt);
    match st.release(&mut store, ext, &psbt) {
        Ok(_show_qr) => {
            let stdout = match pre_output {
                Some(out) => out,
                None => {
                    let rebuilt = relay::rebuild(&preview_ctx, &psbt, &all_prev_txs)
                        .map_err(|e| CliError::Config(format!("relay rebuild failed: {e:?}")))?;
                    format_relay_output(rebuilt, format, max_fragment_len)?
                }
            };
            Ok(RunOutput {
                exit_code: EXIT_MATCH,
                stdout,
                stderr: chain_res.warning,
            })
        }
        Err(state::Error::Store(e)) => Err(e),
        Err(state::Error::TooEarly { release_at }) => Ok(RunOutput {
            exit_code: EXIT_WAIT,
            stdout: Vec::new(),
            stderr: format!(
                "{}WAIT: timed hold has not reached release_at={release_at}\n",
                chain_res.warning
            ),
        }),
        Err(state::Error::NotApprovable(d, fs)) => {
            let reasons: Vec<String> = fs.iter().map(finding_label).collect();
            let mut msg = format!(
                "{}{}: release refused ({})\n",
                chain_res.warning,
                decision_name(d),
                reasons.join(", ")
            );
            msg.push_str(&refusal_note(&preview_ctx, &psbt, &fs));
            Ok(RunOutput {
                exit_code: decision_exit_code(d),
                stdout: Vec::new(),
                stderr: msg,
            })
        }
        Err(state::Error::Changed) => Ok(RunOutput {
            exit_code: EXIT_REJECT,
            stdout: Vec::new(),
            stderr: format!(
                "{}REJECT: PSBT or intended payment changed since Confirm\n",
                chain_res.warning
            ),
        }),
        Err(other) => Ok(RunOutput {
            exit_code: EXIT_HOLD,
            stdout: Vec::new(),
            stderr: format!("{}HOLD: release refused ({other:?})\n", chain_res.warning),
        }),
    }
}

fn run_cancel(args: &[String]) -> Result<RunOutput, CliError> {
    let mut state_path: Option<&str> = None;
    let mut txid_str: Option<&str> = None;
    let mut network = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state" => state_path = Some(next_arg(args, &mut i, "--state")?),
            "--txid" => txid_str = Some(next_arg(args, &mut i, "--txid")?),
            "--network" => {
                network = Some(parse_network(next_arg(args, &mut i, "--network")?)?);
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unknown option '{other}' for 'cancel'"
                )));
            }
        }
        i += 1;
    }
    let st_file =
        state_path.ok_or_else(|| CliError::Usage("'cancel' requires --state <file>".into()))?;
    let txid_hex =
        txid_str.ok_or_else(|| CliError::Usage("'cancel' requires --txid <txid_hex>".into()))?;
    let txid = parse_display_txid(txid_hex)?;

    let net = network.ok_or_else(|| {
        CliError::Usage("'cancel' requires --network <net> (the state file's network)".into())
    })?;
    let mut store = JsonStateStore::new(st_file, net);
    let _state_lock = store.lock()?;
    let mut st = store.load_existing()?;
    match st.cancel(&mut store, &txid) {
        Ok(()) => Ok(RunOutput {
            exit_code: EXIT_MATCH,
            stdout: format!("CANCELLED: {txid_hex}\n").into_bytes(),
            stderr: String::new(),
        }),
        Err(state::Error::Store(e)) => Err(e),
        Err(other) => Ok(RunOutput {
            exit_code: EXIT_HOLD,
            stdout: Vec::new(),
            stderr: format!("HOLD: cancel refused ({other:?})\n"),
        }),
    }
}

fn run_sync_spends(args: &[String]) -> Result<RunOutput, CliError> {
    let mut state_path: Option<&str> = None;
    let mut spends_path: Option<&str> = None;
    let mut now: Option<u64> = None;
    let mut mtp: Option<u64> = None;
    let mut network = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state" => state_path = Some(next_arg(args, &mut i, "--state")?),
            "--spends" => spends_path = Some(next_arg(args, &mut i, "--spends")?),
            "--network" => {
                network = Some(parse_network(next_arg(args, &mut i, "--network")?)?);
            }
            "--now" => {
                let v = next_arg(args, &mut i, "--now")?;
                now = Some(
                    v.parse()
                        .map_err(|_| CliError::Usage(format!("invalid --now '{v}'")))?,
                );
            }
            "--mtp" => {
                let v = next_arg(args, &mut i, "--mtp")?;
                mtp = Some(
                    v.parse()
                        .map_err(|_| CliError::Usage(format!("invalid --mtp '{v}'")))?,
                );
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unknown option '{other}' for 'sync-spends'"
                )));
            }
        }
        i += 1;
    }

    let st_file = state_path
        .ok_or_else(|| CliError::Usage("'sync-spends' requires --state <file>".into()))?;
    let sp_file = spends_path
        .ok_or_else(|| CliError::Usage("'sync-spends' requires --spends <file>".into()))?;
    let now_ts =
        now.ok_or_else(|| CliError::Usage("'sync-spends' requires --now <unix>".into()))?;
    let mtp_ts =
        mtp.ok_or_else(|| CliError::Usage("'sync-spends' requires --mtp <unix>".into()))?;

    let raw = read_utf8_file_limited(Path::new(sp_file), "spends")?;
    let root = parse_json_no_dup_keys(&raw, "spends JSON")?;
    let arr = root
        .as_array()
        .ok_or_else(|| CliError::Config("spends JSON must be an array".into()))?;

    let mut parsed_spends: Vec<(OutPoint, Txid, u64)> = Vec::with_capacity(arr.len());
    for item in arr {
        let txid_s = item
            .get("txid")
            .and_then(Value::as_str)
            .ok_or_else(|| CliError::Config("spend entry missing 'txid'".into()))?;
        let vout_u = item
            .get("vout")
            .and_then(Value::as_u64)
            .ok_or_else(|| CliError::Config("spend entry missing 'vout'".into()))?;
        let vout =
            u32::try_from(vout_u).map_err(|_| CliError::Config("vout exceeds u32".into()))?;
        let by_s = item
            .get("spent_by")
            .and_then(Value::as_str)
            .ok_or_else(|| CliError::Config("spend entry missing 'spent_by'".into()))?;
        let confs = item
            .get("confirmations")
            .and_then(Value::as_u64)
            .ok_or_else(|| CliError::Config("spend entry missing 'confirmations'".into()))?;
        parsed_spends.push((
            OutPoint {
                txid: parse_display_txid(txid_s)?,
                vout,
            },
            parse_display_txid(by_s)?,
            confs,
        ));
    }

    let net = network.ok_or_else(|| {
        CliError::Usage("'sync-spends' requires --network <net> (the state file's network)".into())
    })?;
    let mut store = JsonStateStore::new(st_file, net);
    let _state_lock = store.lock()?;
    let mut st = store.load_existing()?;
    st.observe_spends(
        &mut store,
        &parsed_spends,
        aegis_check::time::Clocks::new(now_ts, mtp_ts),
    )
    .map_err(|e| match e {
        state::Error::Store(ce) => ce,
        other => CliError::Config(format!("observe_spends error: {other:?}")),
    })?;
    Ok(RunOutput {
        exit_code: EXIT_MATCH,
        stdout: b"SPENDS_SYNCED\n".to_vec(),
        stderr: String::new(),
    })
}

/// What a MATCH says about nonces repeated from earlier payments (§5.4 step 6).
fn nonce_history_note(earlier: Option<Earlier>) -> String {
    match earlier {
        None => "note: signature nonces not compared with earlier payments (needs --electrum or --chain-cache)\n".into(),
        Some(e) => format!(
            "note: signature nonces compared with earlier payments the server showed ({} signatures compared, {} spends not comparable)\n",
            e.compared, e.unverified
        ),
    }
}

fn run_check_signed(args: &[String], stdin_bytes: Option<&[u8]>) -> Result<RunOutput, CliError> {
    let mut ev_warn = String::new();
    let mut context_path: Option<&str> = None;
    let mut state_path: Option<&str> = None;
    let mut approved_path: Option<&str> = None;
    let mut signed_path: Option<&str> = None;
    let mut evidence_path: Option<&str> = None;
    let mut as_json = false;
    let mut broadcast = false;
    let mut overrides = CommonOverrides::default();

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if parse_chain_flag(flag, args, &mut i, &mut overrides.chain)? {
            i += 1;
            continue;
        }
        match flag {
            "--context" | "-c" => context_path = Some(next_arg(args, &mut i, "--context")?),
            "--state" => state_path = Some(next_arg(args, &mut i, "--state")?),
            "--approved-psbt" | "-a" => {
                approved_path = Some(next_arg(args, &mut i, "--approved-psbt")?);
            }
            "--signed" | "-s" => signed_path = Some(next_arg(args, &mut i, "--signed")?),
            "--export-evidence" => {
                evidence_path = Some(next_arg(args, &mut i, "--export-evidence")?);
            }
            "--json" => as_json = true,
            "--broadcast" => broadcast = true,
            "--intended" => {
                overrides.intended = Some(next_arg(args, &mut i, "--intended")?.to_string());
            }
            "--disallow-rbf" => overrides.allow_rbf = Some(false),
            "--allow-rbf" => {
                let v = next_arg(args, &mut i, "--allow-rbf")?;
                overrides.allow_rbf = Some(parse_bool_arg("--allow-rbf", v)?);
            }
            "--now" => {
                let v = next_arg(args, &mut i, "--now")?;
                let ts: u64 = v
                    .parse()
                    .map_err(|_| CliError::Usage(format!("invalid --now timestamp '{v}'")))?;
                overrides.now = Some(ts);
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unknown option '{other}' for 'check-signed'"
                )));
            }
        }
        i += 1;
    }

    let ctx_file = context_path
        .ok_or_else(|| CliError::Usage("'check-signed' requires --context <file>".into()))?;
    let approved_file = approved_path
        .ok_or_else(|| CliError::Usage("'check-signed' requires --approved-psbt <file>".into()))?;
    let signed_file = signed_path
        .ok_or_else(|| CliError::Usage("'check-signed' requires --signed <file|->".into()))?;
    let broadcast_addr = if broadcast {
        if state_path.is_none() {
            return Err(CliError::Usage(
                "'check-signed --broadcast' requires --state <state.json>".into(),
            ));
        }
        Some(overrides.chain.electrum.clone().ok_or_else(|| {
            CliError::Usage("'check-signed --broadcast' requires --electrum <host:port>".into())
        })?)
    } else {
        None
    };

    let (loaded, chain_res) =
        load_context_with_overrides_and_chain(ctx_file, &overrides, state_path)?;

    if let (Some(sp), Some(ss)) = (state_path, &chain_res.synced_spends) {
        let mut store = JsonStateStore::new(sp, loaded.network);
        let _state_lock = store.lock()?;
        let mut st = store.load_existing()?;
        st.observe_spends(
            &mut store,
            &ss.spends,
            aegis_check::time::Clocks::new(loaded.ctx.now, ss.mtp),
        )
        .map_err(|e| match e {
            state::Error::Store(ce) => ce,
            other => CliError::Config(format!("observe_spends error: {other:?}")),
        })?;
    }

    if approved_file == "-" && signed_file == "-" {
        return Err(CliError::Usage(
            "cannot read both --approved-psbt and --signed from stdin ('-')".into(),
        ));
    }

    let approved_raw = read_source(approved_file, stdin_bytes)?;
    let approved_bytes = match load_input_bytes(&approved_raw) {
        Ok(b) => b,
        Err(CliError::UnreadableInput(detail)) => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!(
                    "{}HOLD: unreadable approved PSBT ({detail})\n",
                    chain_res.warning
                ),
            });
        }
        Err(e) => return Err(e),
    };

    let approved_psbt = match decode(&intake(&loaded, &approved_bytes)) {
        DecodeResult::Ok(p) => p,
        DecodeResult::Malformed(m) => {
            return Ok(RunOutput {
                exit_code: EXIT_REJECT,
                stdout: Vec::new(),
                stderr: format!(
                    "{}REJECT: approved PSBT is malformed ({})\n",
                    chain_res.warning,
                    malformed_detail(&m)
                ),
            });
        }
        DecodeResult::Unsupported(ver) => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!(
                    "{}HOLD: approved PSBT version {ver} unsupported\n",
                    chain_res.warning
                ),
            });
        }
    };

    // With durable state, the stored approval is the authority (§5.4, signed.rs):
    // only a payment whose signing QR was shown (Released) and that is not
    // yet settled may be broadcast: a voided or mined one may not.
    if let Some(sp) = state_path {
        let st = JsonStateStore::new(sp, loaded.network).load_existing()?;
        let status = st.approval(&approved_psbt.txid).map(|a| a.status);
        // The decoder already refuses a record for a spent txid; checked
        // here too, so the broadcast gate does not rest on that alone.
        let tombstoned = st.spent.contains(&approved_psbt.txid);
        if tombstoned || status != Some(state::Status::Released) {
            let why = match status {
                Some(state::Status::Mined | state::Status::OnChain) => "already confirmed (mined)",
                Some(state::Status::Voided) => "voided by a conflicting spend",
                Some(state::Status::Held) => "still held",
                _ if tombstoned => "spent (tombstoned)",
                _ => "no released approval",
            };
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!(
                    "HOLD: {} in the state file: {why}\n",
                    format_display_txid(&approved_psbt.txid)
                ),
            });
        }
    }
    let eff_ctx =
        effective_context_for_psbt(&loaded, state_path, overrides.allow_rbf, &approved_psbt)?;
    let approved = match Approved::new(&eff_ctx, &approved_psbt) {
        Ok(a) if !chain_res.unsynced => a,
        Ok(_) => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!(
                    "{}HOLD: approved PSBT requires synced chain data\n",
                    chain_res.warning
                ),
            });
        }
        Err(Decision::Reject) => {
            return Ok(RunOutput {
                exit_code: EXIT_REJECT,
                stdout: Vec::new(),
                stderr: format!(
                    "{}REJECT: approved PSBT does not pass pre-sign rules\n",
                    chain_res.warning
                ),
            });
        }
        Err(_) if chain_res.unsynced => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!(
                    "{}HOLD: approved PSBT requires synced chain data\n",
                    chain_res.warning
                ),
            });
        }
        Err(d) => {
            return Ok(RunOutput {
                exit_code: decision_exit_code(d),
                stdout: Vec::new(),
                stderr: format!(
                    "{}{}: approved PSBT does not pass pre-sign rules\n",
                    chain_res.warning,
                    decision_name(d)
                ),
            });
        }
    };

    let signed_raw = read_source(signed_file, stdin_bytes)?;
    let signed_bytes = match load_input_bytes(&signed_raw) {
        Ok(b) => b,
        Err(CliError::UnreadableInput(detail)) => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!(
                    "{}HOLD: unreadable signed return ({detail})\n",
                    chain_res.warning
                ),
            });
        }
        Err(e) => return Err(e),
    };

    let sc = match &chain_res.snapshot {
        Some(s) => {
            check_signed_with_history(&approved, &signed_bytes, &[], Some(&s.earlier_spends()))
        }
        None => check_signed(&approved, &signed_bytes),
    };
    let history_note = nonce_history_note(sc.earlier);
    if sc.decision == Decision::Reject {
        if let Some(ev_path) = evidence_path {
            ev_warn = evidence_warning(export_postsign_evidence(
                ev_path,
                eff_ctx.now,
                loaded.network,
                sc.decision,
                approved.tx().txid(),
                &signed_bytes,
                &sc.findings,
            ));
        }
    }

    let exit_code = decision_exit_code(sc.decision);
    if let Some(addr) = broadcast_addr.as_deref() {
        let expected_txid = approved.tx().txid();
        return match (sc.decision, sc.tx.as_deref()) {
            (Decision::Matched, Some(tx_bytes)) => {
                // Fail closed (§8.2): if live `--electrum` sync fell back to
                // `--chain-cache`, refuse to open a broadcast session rather
                // than submitting after a failed live sync. Note: an echoed
                // txid confirms server submission receipt only, not network
                // propagation or mining (confirmed later via sync-chain).
                let bcast_outcome = if chain_res.synced_spends.is_none() {
                    Err(
                        "live electrum sync failed; refusing to broadcast after offline fallback"
                            .to_string(),
                    )
                } else {
                    match broadcast_raw_tx(addr, overrides.chain.timeout_ms, tx_bytes) {
                        Ok(txid) if txid == expected_txid => Ok(txid),
                        Ok(other) => Err(format!(
                            "broadcast txid mismatch ({})",
                            format_display_txid(&other)
                        )),
                        Err(err) => Err(format!("{err:?}")),
                    }
                };
                match bcast_outcome {
                    Ok(txid) => {
                        if as_json {
                            let text = render_signed_broadcast_json(
                                Decision::Matched,
                                &sc,
                                Some(txid),
                                Some(tx_bytes),
                                true,
                                None,
                            );
                            Ok(RunOutput {
                                exit_code: EXIT_MATCH,
                                stdout: text.into_bytes(),
                                stderr: format!("{}{history_note}{ev_warn}", chain_res.warning),
                            })
                        } else {
                            Ok(RunOutput {
                                exit_code: EXIT_MATCH,
                                stdout: format!("{}\n", hex_encode(tx_bytes)).into_bytes(),
                                stderr: format!(
                                    "{}{history_note}BROADCAST: {}\n",
                                    chain_res.warning,
                                    format_display_txid(&txid)
                                ),
                            })
                        }
                    }
                    Err(reason) => {
                        let stderr =
                            format!("{}HOLD: broadcast failed ({reason})\n", chain_res.warning);
                        if as_json {
                            let text = render_signed_broadcast_json(
                                Decision::Hold,
                                &sc,
                                Some(expected_txid),
                                None,
                                false,
                                Some(&reason),
                            );
                            Ok(RunOutput {
                                exit_code: EXIT_HOLD,
                                stdout: text.into_bytes(),
                                stderr,
                            })
                        } else {
                            Ok(RunOutput {
                                exit_code: EXIT_HOLD,
                                stdout: Vec::new(),
                                stderr,
                            })
                        }
                    }
                }
            }
            (d, _) => {
                if as_json {
                    let text = render_signed_broadcast_json(d, &sc, None, None, false, None);
                    return Ok(RunOutput {
                        exit_code,
                        stdout: text.into_bytes(),
                        stderr: format!("{}{ev_warn}", chain_res.warning),
                    });
                }
                let reasons: Vec<&str> = sc.findings.iter().map(signed_finding_tag).collect();
                let mut msg = format!(
                    "{}{}: signed return refused ({})\n",
                    chain_res.warning,
                    decision_name(d),
                    reasons.join(", ")
                );
                if sc.findings.iter().any(is_postsign_tampering) {
                    msg.push_str(&format!("TAMPERING ALERT: {COMPROMISE_ADVISORY}\n"));
                }
                if needs_emergency_self_spend(&sc.findings) {
                    msg.push_str(&format!(
                        "EMERGENCY ACTION: {EMERGENCY_SELF_SPEND_ADVISORY}\n"
                    ));
                }
                msg.push_str(&ev_warn);
                Ok(RunOutput {
                    exit_code,
                    stdout: Vec::new(),
                    stderr: msg,
                })
            }
        };
    }

    if as_json {
        let txid = (sc.decision == Decision::Matched).then(|| approved.tx().txid());
        let text = render_signed_json(&sc, txid);
        let note = txid.map_or("", |_| &history_note);
        return Ok(RunOutput {
            exit_code,
            stdout: text.into_bytes(),
            stderr: format!("{}{note}{ev_warn}", chain_res.warning),
        });
    }

    match (sc.decision, sc.tx.as_deref()) {
        (Decision::Matched, Some(tx_bytes)) => Ok(RunOutput {
            exit_code: EXIT_MATCH,
            stdout: format!("{}\n", hex_encode(tx_bytes)).into_bytes(),
            stderr: chain_res.warning + &history_note,
        }),
        (d, _) => {
            let reasons: Vec<&str> = sc.findings.iter().map(signed_finding_tag).collect();
            let mut msg = format!(
                "{}{}: signed return refused ({})\n",
                chain_res.warning,
                decision_name(d),
                reasons.join(", ")
            );
            if sc.findings.iter().any(is_postsign_tampering) {
                msg.push_str(&format!("TAMPERING ALERT: {COMPROMISE_ADVISORY}\n"));
            }
            if needs_emergency_self_spend(&sc.findings) {
                msg.push_str(&format!(
                    "EMERGENCY ACTION: {EMERGENCY_SELF_SPEND_ADVISORY}\n"
                ));
            }
            msg.push_str(&ev_warn);
            Ok(RunOutput {
                exit_code,
                stdout: Vec::new(),
                stderr: msg,
            })
        }
    }
}

/// Execute `aegis-cli` over `args` (excluding `argv[0]`).
pub fn run(args: &[String], stdin_bytes: Option<&[u8]>) -> RunOutput {
    let Some(cmd) = args.first().map(String::as_str) else {
        return RunOutput {
            exit_code: EXIT_ERROR,
            stdout: Vec::new(),
            stderr: USAGE_TEXT.to_string(),
        };
    };

    if matches!(cmd, "--help" | "-h" | "help") {
        return RunOutput {
            exit_code: EXIT_MATCH,
            stdout: USAGE_TEXT.as_bytes().to_vec(),
            stderr: String::new(),
        };
    }

    let result = match cmd {
        "check" => run_check(&args[1..], stdin_bytes),
        "confirm" => run_confirm(&args[1..], stdin_bytes),
        "release" => run_release(&args[1..], stdin_bytes),
        "cancel" => run_cancel(&args[1..]),
        "sync-chain" => crate::chain_sync::run_sync_chain(&args[1..]),
        "sync-spends" => run_sync_spends(&args[1..]),
        "check-signed" => run_check_signed(&args[1..], stdin_bytes),
        "add-payee" => crate::admin::run_add_payee(&args[1..]),
        "add-payee-address" => crate::admin::run_add_payee_address(&args[1..]),
        "remove-payee" => crate::admin::run_remove_payee(&args[1..]),
        "set-rule" => crate::admin::run_set_rule(&args[1..]),
        "show-state" => crate::admin::run_show_state(&args[1..]),
        other => Err(CliError::Usage(format!(
            "unknown subcommand '{other}'; expected check, confirm, release, cancel, sync-chain, sync-spends, check-signed, add-payee, add-payee-address, remove-payee, set-rule, or show-state"
        ))),
    };

    match result {
        Ok(out) => out,
        Err(err) => RunOutput {
            exit_code: EXIT_ERROR,
            stdout: Vec::new(),
            stderr: format!("error: {err}\n"),
        },
    }
}
