//! Command-line checker for the Aegis phone verifier (`aegis/phone-verifier.md`).
//!
//! Exposes both stateless and durable-state Relay workflows (§3.1, §§4–7):
//! * `check`: decode a PSBT (raw bytes, Base64, hex, BC-UR, or BBQr), run the
//!   Lean-ported checker rules (optionally overlaid with durable `--state`),
//!   print either the §6 human summary or JSON, and optionally export a §7
//!   tampering evidence bundle on `REJECT`.
//! * `relay`: stateless canonical PSBT v0 rebuild (`aegis_check::relay::rebuild`),
//!   emitting bytes only on `MATCH`.
//! * `confirm`: stateful owner confirmation over `--state <state.json>`
//!   (`aegis_check::state::State::confirm`); commits reservations and rolling
//!   debits durably before emitting the Relay PSBT on `MATCH`, or starts a 24h
//!   timed hold (`WAIT`, exit `2`, empty `stdout`).
//! * `release`: re-verifies a held PSBT after its timed hold expires on both
//!   phone clock and chain MTP (`State::release`), emitting the Relay PSBT only
//!   on `MATCH`.
//! * `cancel`: one-step unauthenticated cancellation of a held payment
//!   (`State::cancel`), freeing its reserved change/self scripts.
//! * `sync-spends`: records confirmed on-chain spends (`State::observe_spends`)
//!   to mark approvals mined or voided and release reservations after 6 blocks.
//! * `check-signed`: verifies a returned signed PSBT, finalized PSBT, or raw
//!   signed transaction against the approved unsigned PSBT (§5.4), emitting the
//!   verified broadcast transaction hex only on `MATCH` and surfacing §7 step 5
//!   emergency self-transfer guidance on post-sign tampering.
#![forbid(unsafe_code)]

pub mod codec;
pub mod context;
pub mod error;
pub mod evidence;
pub mod report;
pub mod state_store;

use std::fs;
use std::path::Path;

use aegis_check::psbt::{self, decode, DecodeResult};
use aegis_check::relay;
use aegis_check::rules::{self, Context, Decision, OutPoint, Psbt, Txid};
use aegis_check::signed::{check_signed, Approved};
use aegis_check::state::{self, Confirmed, External};
use aegis_check::summary::summarize;
use aegis_check::tx::Tx;
use aegis_qr::ur::UrEncoder;
use serde_json::Value;

use crate::codec::{
    base64_encode, format_display_txid, hex_encode, load_input_bytes, parse_display_txid,
};
use crate::context::{parse_context_json, parse_intended_flag, LoadedContext};
use crate::error::CliError;
use crate::evidence::{
    export_postsign_evidence, export_presign_evidence, has_presign_tampering,
    is_postsign_tampering, needs_emergency_self_spend, PreSignEvidence, COMPROMISE_ADVISORY,
    EMERGENCY_SELF_SPEND_ADVISORY,
};
use crate::report::{
    decision_exit_code, decision_name, finding_label, malformed_detail, render_signed_json,
    render_summary_human, render_summary_json, render_undecoded, signed_finding_tag, EXIT_ERROR,
    EXIT_HOLD, EXIT_MATCH, EXIT_REJECT, EXIT_WAIT,
};
use crate::state_store::JsonStateStore;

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

struct CommonOverrides {
    intended: Option<String>,
    allow_rbf: Option<bool>,
    now: Option<u64>,
}

const USAGE_TEXT: &str = "\
aegis-cli — Aegis Phone Verifier command-line checker

USAGE:
  aegis-cli check --context <context.json> --psbt <file|-> [--state <state.json>] [OPTIONS]
  aegis-cli relay --context <context.json> --psbt <file|-> [OPTIONS]
  aegis-cli confirm --context <context.json> --state <state.json> --psbt <file|-> [OPTIONS]
  aegis-cli release --context <context.json> --state <state.json> --psbt <file|-> [OPTIONS]
  aegis-cli cancel --state <state.json> --txid <txid_hex>
  aegis-cli sync-spends --state <state.json> --spends <spends.json> --now <unix> --mtp <unix>
  aegis-cli check-signed --context <context.json> --approved-psbt <file> --signed <file|-> [--state <state.json>] [OPTIONS]

COMMON OPTIONS:
  --intended <payee>:<sats>[:<address_or_script>]  Override intended payment (§5.2)
  --disallow-rbf                                   Set rules.allow_rbf = false
  --allow-rbf <true|false>                         Override rules.allow_rbf
  --now <unix_seconds>                             Override phone clock timestamp
  --export-evidence <file.json>                    Export §7 tampering evidence bundle on REJECT

CHECK / CHECK-SIGNED OPTIONS:
  --json                                           Emit deterministic JSON output

RELAY / CONFIRM / RELEASE OPTIONS:
  --format <base64|hex|ur|raw>                     Output encoding on MATCH (default: base64)
  --max-fragment-len <bytes>                       Max UR fragment size for --format ur (default: 120)

EXIT CODES:
  0  MATCH (or cancel / sync-spends success)
  1  CLI usage or configuration/file error
  2  WAIT (timed hold active or started)
  3  HOLD (missing evidence or soft policy refusal)
  4  REJECT (definite rule violation or tampering)
";

fn read_source(path: &str, stdin_bytes: Option<&[u8]>) -> Result<Vec<u8>, CliError> {
    if path == "-" {
        stdin_bytes
            .map(<[u8]>::to_vec)
            .ok_or_else(|| CliError::Io("stdin requested ('-') but no stdin provided".into()))
    } else {
        fs::read(Path::new(path))
            .map_err(|e| CliError::Io(format!("failed to read '{path}': {e}")))
    }
}

fn load_context_with_overrides(
    context_path: &str,
    overrides: &CommonOverrides,
) -> Result<LoadedContext, CliError> {
    let raw = fs::read_to_string(Path::new(context_path))
        .map_err(|e| CliError::Io(format!("failed to read context '{context_path}': {e}")))?;
    let mut loaded = parse_context_json(&raw)?;
    if let Some(now) = overrides.now {
        loaded.ctx.now = now;
    }
    if let Some(allow_rbf) = overrides.allow_rbf {
        loaded.ctx.rules.allow_rbf = allow_rbf;
    }
    if let Some(spec) = &overrides.intended {
        loaded.ctx.intended = Some(parse_intended_flag(loaded.network, spec)?);
    }
    Ok(loaded)
}

fn effective_context_for_psbt(
    loaded: &LoadedContext,
    state_path: Option<&str>,
    allow_rbf_override: Option<bool>,
    psbt: &Psbt,
) -> Result<Context, CliError> {
    let Some(sp) = state_path else {
        return Ok(loaded.ctx.clone());
    };
    let store = JsonStateStore::new(sp);
    let mut st = store.load_or_seed(&loaded.ctx)?;
    if let Some(rbf) = allow_rbf_override {
        st.rules.allow_rbf = rbf;
    }
    let ext = External {
        now: loaded.ctx.now,
        account: loaded.ctx.account.clone(),
        chain: loaded.ctx.chain.clone(),
        intended: loaded.ctx.intended.clone(),
    };
    Ok(st.context(ext, psbt))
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

fn parse_bool_arg(flag: &str, val: &str) -> Result<bool, CliError> {
    match val {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        other => Err(CliError::Usage(format!(
            "invalid boolean '{other}' for {flag}; expected true or false"
        ))),
    }
}

fn next_arg<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, CliError> {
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

fn run_check(args: &[String], stdin_bytes: Option<&[u8]>) -> Result<RunOutput, CliError> {
    let mut context_path: Option<&str> = None;
    let mut state_path: Option<&str> = None;
    let mut psbt_path: Option<&str> = None;
    let mut evidence_path: Option<&str> = None;
    let mut as_json = false;
    let mut overrides = CommonOverrides {
        intended: None,
        allow_rbf: None,
        now: None,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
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

    let loaded = load_context_with_overrides(ctx_file, &overrides)?;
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
                stderr: String::new(),
            });
        }
        Err(e) => return Err(e),
    };

    match decode(&psbt_bytes) {
        DecodeResult::Ok(psbt) => {
            let eff_ctx =
                effective_context_for_psbt(&loaded, state_path, overrides.allow_rbf, &psbt)?;
            let summary = summarize(&eff_ctx, &psbt, loaded.network);
            if summary.decision == Decision::Reject {
                if let Some(ev_path) = evidence_path {
                    export_presign_evidence(
                        ev_path,
                        &PreSignEvidence {
                            recorded_at: eff_ctx.now,
                            network: loaded.network,
                            decision: summary.decision,
                            txid: Some(psbt.txid),
                            raw_bytes: &psbt_bytes,
                            findings: &summary.findings,
                            malformed_reason: None,
                        },
                    )?;
                }
            }
            let exit_code = decision_exit_code(summary.decision);
            let mut text = if as_json {
                render_summary_json(&summary)
            } else {
                render_summary_human(&summary)
            };
            if !as_json && has_presign_tampering(&summary.findings) {
                text.push_str(&format!("TAMPERING ALERT: {COMPROMISE_ADVISORY}\n"));
            }
            Ok(RunOutput {
                exit_code,
                stdout: text.into_bytes(),
                stderr: String::new(),
            })
        }
        DecodeResult::Malformed(m) => {
            let detail = malformed_detail(&m);
            if let Some(ev_path) = evidence_path {
                export_presign_evidence(
                    ev_path,
                    &PreSignEvidence {
                        recorded_at: loaded.ctx.now,
                        network: loaded.network,
                        decision: Decision::Reject,
                        txid: None,
                        raw_bytes: &psbt_bytes,
                        findings: &[],
                        malformed_reason: Some(&detail),
                    },
                )?;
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
                stderr: String::new(),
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
                stderr: String::new(),
            })
        }
    }
}

fn run_relay(args: &[String], stdin_bytes: Option<&[u8]>) -> Result<RunOutput, CliError> {
    let mut context_path: Option<&str> = None;
    let mut psbt_path: Option<&str> = None;
    let mut format = RelayFormat::Base64;
    let mut max_fragment_len: usize = 120;
    let mut overrides = CommonOverrides {
        intended: None,
        allow_rbf: None,
        now: None,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--context" | "-c" => context_path = Some(next_arg(args, &mut i, "--context")?),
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
                    "unknown option '{other}' for 'relay'"
                )));
            }
        }
        i += 1;
    }

    let ctx_file =
        context_path.ok_or_else(|| CliError::Usage("'relay' requires --context <file>".into()))?;
    let psbt_file =
        psbt_path.ok_or_else(|| CliError::Usage("'relay' requires --psbt <file|->".into()))?;

    let loaded = load_context_with_overrides(ctx_file, &overrides)?;
    let raw_input = read_source(psbt_file, stdin_bytes)?;
    let psbt_bytes = match load_input_bytes(&raw_input) {
        Ok(b) => b,
        Err(CliError::UnreadableInput(detail)) => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!("HOLD: unreadable input ({detail})\n"),
            });
        }
        Err(e) => return Err(e),
    };

    let psbt = match decode(&psbt_bytes) {
        DecodeResult::Ok(p) => p,
        DecodeResult::Malformed(m) => {
            return Ok(RunOutput {
                exit_code: EXIT_REJECT,
                stdout: Vec::new(),
                stderr: format!("REJECT: malformed PSBT ({})\n", malformed_detail(&m)),
            });
        }
        DecodeResult::Unsupported(ver) => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!("HOLD: unsupported PSBT version {ver}\n"),
            });
        }
    };

    let fs = rules::findings(&loaded.ctx, &psbt);
    let decision = rules::verdict(&fs);
    if decision != Decision::Matched {
        let reasons: Vec<String> = fs.iter().map(finding_label).collect();
        return Ok(RunOutput {
            exit_code: decision_exit_code(decision),
            stdout: Vec::new(),
            stderr: format!(
                "{}: relay refused ({})\n",
                decision_name(decision),
                reasons.join(", ")
            ),
        });
    }

    let all_prev_txs = collect_prev_txs(&psbt_bytes, &loaded.prev_txs);
    let rebuilt = match relay::rebuild(&loaded.ctx, &psbt, &all_prev_txs) {
        Ok(bytes) => bytes,
        Err(err) => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!("HOLD: relay rebuild refused ({err:?})\n"),
            });
        }
    };

    let stdout = format_relay_output(rebuilt, format, max_fragment_len)?;
    Ok(RunOutput {
        exit_code: EXIT_MATCH,
        stdout,
        stderr: String::new(),
    })
}

fn run_confirm(args: &[String], stdin_bytes: Option<&[u8]>) -> Result<RunOutput, CliError> {
    let mut context_path: Option<&str> = None;
    let mut state_path: Option<&str> = None;
    let mut psbt_path: Option<&str> = None;
    let mut evidence_path: Option<&str> = None;
    let mut format = RelayFormat::Base64;
    let mut max_fragment_len: usize = 120;
    let mut overrides = CommonOverrides {
        intended: None,
        allow_rbf: None,
        now: None,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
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

    let loaded = load_context_with_overrides(ctx_file, &overrides)?;
    let raw_input = read_source(psbt_file, stdin_bytes)?;
    let psbt_bytes = match load_input_bytes(&raw_input) {
        Ok(b) => b,
        Err(CliError::UnreadableInput(detail)) => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!("HOLD: unreadable input ({detail})\n"),
            });
        }
        Err(e) => return Err(e),
    };

    let psbt = match decode(&psbt_bytes) {
        DecodeResult::Ok(p) => p,
        DecodeResult::Malformed(m) => {
            let detail = malformed_detail(&m);
            if let Some(ev_path) = evidence_path {
                export_presign_evidence(
                    ev_path,
                    &PreSignEvidence {
                        recorded_at: loaded.ctx.now,
                        network: loaded.network,
                        decision: Decision::Reject,
                        txid: None,
                        raw_bytes: &psbt_bytes,
                        findings: &[],
                        malformed_reason: Some(&detail),
                    },
                )?;
            }
            return Ok(RunOutput {
                exit_code: EXIT_REJECT,
                stdout: Vec::new(),
                stderr: format!("REJECT: malformed PSBT ({detail})\n"),
            });
        }
        DecodeResult::Unsupported(ver) => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!("HOLD: unsupported PSBT version {ver}\n"),
            });
        }
    };

    let mut store = JsonStateStore::new(st_file);
    let mut st = store.load_or_seed(&loaded.ctx)?;
    if let Some(rbf) = overrides.allow_rbf {
        st.rules.allow_rbf = rbf;
    }

    let ext = External {
        now: loaded.ctx.now,
        account: loaded.ctx.account.clone(),
        chain: loaded.ctx.chain.clone(),
        intended: loaded.ctx.intended.clone(),
    };

    // Atomic exposure check: if the payment is an immediate MATCH, ensure the
    // canonical Relay PSBT v0 can actually be rebuilt BEFORE committing debits
    // or reservations to durable state.
    let preview_ctx = st.context(ext.clone(), &psbt);
    let preview_fs = rules::findings(&preview_ctx, &psbt);
    let all_prev_txs = collect_prev_txs(&psbt_bytes, &loaded.prev_txs);
    let prebuilt = if rules::verdict(&preview_fs) == Decision::Matched {
        match relay::rebuild(&preview_ctx, &psbt, &all_prev_txs) {
            Ok(bytes) => Some(bytes),
            Err(err) => {
                return Ok(RunOutput {
                    exit_code: EXIT_HOLD,
                    stdout: Vec::new(),
                    stderr: format!("HOLD: relay rebuild refused before confirm ({err:?})\n"),
                });
            }
        }
    } else {
        None
    };

    match st.confirm(&mut store, ext, &psbt) {
        Ok(Confirmed::Show(_show_qr)) => {
            let rebuilt = match prebuilt {
                Some(b) => b,
                None => relay::rebuild(&preview_ctx, &psbt, &all_prev_txs)
                    .map_err(|e| CliError::Config(format!("relay rebuild failed: {e:?}")))?,
            };
            let stdout = format_relay_output(rebuilt, format, max_fragment_len)?;
            Ok(RunOutput {
                exit_code: EXIT_MATCH,
                stdout,
                stderr: String::new(),
            })
        }
        Ok(Confirmed::Held { txid, release_at }) => Ok(RunOutput {
            exit_code: EXIT_WAIT,
            stdout: Vec::new(),
            stderr: format!(
                "WAIT: timed hold started for {} (release_at={release_at})\n",
                format_display_txid(&txid)
            ),
        }),
        Err(state::Error::Store(e)) => Err(e),
        Err(state::Error::NotApprovable(d, fs)) => {
            if d == Decision::Reject {
                if let Some(ev_path) = evidence_path {
                    export_presign_evidence(
                        ev_path,
                        &PreSignEvidence {
                            recorded_at: loaded.ctx.now,
                            network: loaded.network,
                            decision: d,
                            txid: Some(psbt.txid),
                            raw_bytes: &psbt_bytes,
                            findings: &fs,
                            malformed_reason: None,
                        },
                    )?;
                }
            }
            let reasons: Vec<String> = fs.iter().map(finding_label).collect();
            let mut msg = format!("{}: confirm refused ({})\n", decision_name(d), reasons.join(", "));
            if has_presign_tampering(&fs) {
                msg.push_str(&format!("TAMPERING ALERT: {COMPROMISE_ADVISORY}\n"));
            }
            Ok(RunOutput {
                exit_code: decision_exit_code(d),
                stdout: Vec::new(),
                stderr: msg,
            })
        }
        Err(state::Error::Changed) => Ok(RunOutput {
            exit_code: EXIT_REJECT,
            stdout: Vec::new(),
            stderr: "REJECT: approval parameters differ from recorded confirmation\n".into(),
        }),
        Err(other) => Ok(RunOutput {
            exit_code: EXIT_HOLD,
            stdout: Vec::new(),
            stderr: format!("HOLD: confirm refused ({other:?})\n"),
        }),
    }
}

fn run_release(args: &[String], stdin_bytes: Option<&[u8]>) -> Result<RunOutput, CliError> {
    let mut context_path: Option<&str> = None;
    let mut state_path: Option<&str> = None;
    let mut psbt_path: Option<&str> = None;
    let mut format = RelayFormat::Base64;
    let mut max_fragment_len: usize = 120;
    let mut overrides = CommonOverrides {
        intended: None,
        allow_rbf: None,
        now: None,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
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

    let loaded = load_context_with_overrides(ctx_file, &overrides)?;
    let raw_input = read_source(psbt_file, stdin_bytes)?;
    let psbt_bytes = match load_input_bytes(&raw_input) {
        Ok(b) => b,
        Err(CliError::UnreadableInput(detail)) => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!("HOLD: unreadable input ({detail})\n"),
            });
        }
        Err(e) => return Err(e),
    };

    let psbt = match decode(&psbt_bytes) {
        DecodeResult::Ok(p) => p,
        DecodeResult::Malformed(m) => {
            return Ok(RunOutput {
                exit_code: EXIT_REJECT,
                stdout: Vec::new(),
                stderr: format!("REJECT: malformed PSBT ({})\n", malformed_detail(&m)),
            });
        }
        DecodeResult::Unsupported(ver) => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!("HOLD: unsupported PSBT version {ver}\n"),
            });
        }
    };

    let mut store = JsonStateStore::new(st_file);
    let mut st = store.load_existing()?;
    if let Some(rbf) = overrides.allow_rbf {
        st.rules.allow_rbf = rbf;
    }

    let ext = External {
        now: loaded.ctx.now,
        account: loaded.ctx.account.clone(),
        chain: loaded.ctx.chain.clone(),
        intended: loaded.ctx.intended.clone(),
    };
    let preview_ctx = st.context(ext.clone(), &psbt);
    let all_prev_txs = collect_prev_txs(&psbt_bytes, &loaded.prev_txs);
    if rules::check(&preview_ctx, &psbt) == Decision::Matched {
        if let Err(err) = relay::rebuild(&preview_ctx, &psbt, &all_prev_txs) {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!("HOLD: relay rebuild refused before release ({err:?})\n"),
            });
        }
    }

    match st.release(&mut store, ext, &psbt) {
        Ok(_show_qr) => {
            let rebuilt = relay::rebuild(&preview_ctx, &psbt, &all_prev_txs)
                .map_err(|e| CliError::Config(format!("relay rebuild failed: {e:?}")))?;
            let stdout = format_relay_output(rebuilt, format, max_fragment_len)?;
            Ok(RunOutput {
                exit_code: EXIT_MATCH,
                stdout,
                stderr: String::new(),
            })
        }
        Err(state::Error::Store(e)) => Err(e),
        Err(state::Error::TooEarly { release_at }) => Ok(RunOutput {
            exit_code: EXIT_WAIT,
            stdout: Vec::new(),
            stderr: format!("WAIT: timed hold has not reached release_at={release_at}\n"),
        }),
        Err(state::Error::NotApprovable(d, fs)) => {
            let reasons: Vec<String> = fs.iter().map(finding_label).collect();
            Ok(RunOutput {
                exit_code: decision_exit_code(d),
                stdout: Vec::new(),
                stderr: format!("{}: release refused ({})\n", decision_name(d), reasons.join(", ")),
            })
        }
        Err(state::Error::Changed) => Ok(RunOutput {
            exit_code: EXIT_REJECT,
            stdout: Vec::new(),
            stderr: "REJECT: PSBT or intended payment changed since Confirm\n".into(),
        }),
        Err(other) => Ok(RunOutput {
            exit_code: EXIT_HOLD,
            stdout: Vec::new(),
            stderr: format!("HOLD: release refused ({other:?})\n"),
        }),
    }
}

fn run_cancel(args: &[String]) -> Result<RunOutput, CliError> {
    let mut state_path: Option<&str> = None;
    let mut txid_str: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state" => state_path = Some(next_arg(args, &mut i, "--state")?),
            "--txid" => txid_str = Some(next_arg(args, &mut i, "--txid")?),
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

    let mut store = JsonStateStore::new(st_file);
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

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state" => state_path = Some(next_arg(args, &mut i, "--state")?),
            "--spends" => spends_path = Some(next_arg(args, &mut i, "--spends")?),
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

    let raw = fs::read_to_string(Path::new(sp_file))
        .map_err(|e| CliError::Io(format!("failed to read '{sp_file}': {e}")))?;
    let root: Value = serde_json::from_str(&raw)
        .map_err(|e| CliError::Config(format!("invalid spends JSON: {e}")))?;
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

    let mut store = JsonStateStore::new(st_file);
    let mut st = store.load_existing()?;
    st.observe_spends(&mut store, &parsed_spends, now_ts, mtp_ts)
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

fn run_check_signed(args: &[String], stdin_bytes: Option<&[u8]>) -> Result<RunOutput, CliError> {
    let mut context_path: Option<&str> = None;
    let mut state_path: Option<&str> = None;
    let mut approved_path: Option<&str> = None;
    let mut signed_path: Option<&str> = None;
    let mut evidence_path: Option<&str> = None;
    let mut as_json = false;
    let mut overrides = CommonOverrides {
        intended: None,
        allow_rbf: None,
        now: None,
    };

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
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

    let loaded = load_context_with_overrides(ctx_file, &overrides)?;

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
                stderr: format!("HOLD: unreadable approved PSBT ({detail})\n"),
            });
        }
        Err(e) => return Err(e),
    };

    let approved_psbt = match decode(&approved_bytes) {
        DecodeResult::Ok(p) => p,
        DecodeResult::Malformed(m) => {
            return Ok(RunOutput {
                exit_code: EXIT_REJECT,
                stdout: Vec::new(),
                stderr: format!(
                    "REJECT: approved PSBT is malformed ({})\n",
                    malformed_detail(&m)
                ),
            });
        }
        DecodeResult::Unsupported(ver) => {
            return Ok(RunOutput {
                exit_code: EXIT_HOLD,
                stdout: Vec::new(),
                stderr: format!("HOLD: approved PSBT version {ver} unsupported\n"),
            });
        }
    };

    let eff_ctx =
        effective_context_for_psbt(&loaded, state_path, overrides.allow_rbf, &approved_psbt)?;
    let approved = match Approved::new(&eff_ctx, &approved_psbt) {
        Ok(a) => a,
        Err(d) => {
            return Ok(RunOutput {
                exit_code: decision_exit_code(d),
                stdout: Vec::new(),
                stderr: format!(
                    "{}: approved PSBT does not pass pre-sign rules\n",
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
                stderr: format!("HOLD: unreadable signed return ({detail})\n"),
            });
        }
        Err(e) => return Err(e),
    };

    let sc = check_signed(&approved, &signed_bytes);
    if sc.decision == Decision::Reject {
        if let Some(ev_path) = evidence_path {
            export_postsign_evidence(
                ev_path,
                eff_ctx.now,
                loaded.network,
                sc.decision,
                approved.tx().txid(),
                &signed_bytes,
                &sc.findings,
            )?;
        }
    }

    let exit_code = decision_exit_code(sc.decision);
    if as_json {
        let txid = (sc.decision == Decision::Matched).then(|| approved.tx().txid());
        let text = render_signed_json(&sc, txid);
        return Ok(RunOutput {
            exit_code,
            stdout: text.into_bytes(),
            stderr: String::new(),
        });
    }

    match (sc.decision, sc.tx.as_deref()) {
        (Decision::Matched, Some(tx_bytes)) => Ok(RunOutput {
            exit_code: EXIT_MATCH,
            stdout: format!("{}\n", hex_encode(tx_bytes)).into_bytes(),
            stderr: String::new(),
        }),
        (d, _) => {
            let reasons: Vec<&str> = sc.findings.iter().map(signed_finding_tag).collect();
            let mut msg = format!(
                "{}: signed return refused ({})\n",
                decision_name(d),
                reasons.join(", ")
            );
            if sc.findings.iter().any(is_postsign_tampering) {
                msg.push_str(&format!("TAMPERING ALERT: {COMPROMISE_ADVISORY}\n"));
            }
            if needs_emergency_self_spend(&sc.findings) {
                msg.push_str(&format!("EMERGENCY ACTION: {EMERGENCY_SELF_SPEND_ADVISORY}\n"));
            }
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
        "relay" => run_relay(&args[1..], stdin_bytes),
        "confirm" => run_confirm(&args[1..], stdin_bytes),
        "release" => run_release(&args[1..], stdin_bytes),
        "cancel" => run_cancel(&args[1..]),
        "sync-spends" => run_sync_spends(&args[1..]),
        "check-signed" => run_check_signed(&args[1..], stdin_bytes),
        other => Err(CliError::Usage(format!(
            "unknown subcommand '{other}'; expected check, relay, confirm, release, cancel, sync-spends, or check-signed"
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
