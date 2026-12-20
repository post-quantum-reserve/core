//! Command-line checker for the Aegis phone verifier (`aegis/phone-verifier.md`).
//!
//! Exposes the three Relay-mode workflows (§3.1, §5, §6):
//! * `check`: decode a PSBT (raw bytes, Base64, hex, BC-UR, or BBQr), run the
//!   Lean-ported checker rules, and print either the §6 human summary or JSON.
//! * `relay`: on `MATCH`, emit the canonical rebuilt PSBT v0 (`aegis_check::relay::rebuild`);
//!   on `WAIT`, `HOLD`, or `REJECT`, emit zero bytes to `stdout`.
//! * `check-signed`: verify a returned signed PSBT, finalized PSBT, or raw
//!   signed transaction against the approved unsigned PSBT (§5.4), emitting the
//!   verified broadcast transaction hex only on `MATCH`.
#![forbid(unsafe_code)]

pub mod codec;
pub mod context;
pub mod error;
pub mod report;

use std::fs;
use std::path::Path;

use aegis_check::psbt::{self, decode, DecodeResult};
use aegis_check::relay;
use aegis_check::rules::{self, Decision};
use aegis_check::signed::{check_signed, Approved};
use aegis_check::summary::summarize;
use aegis_qr::ur::UrEncoder;

use crate::codec::{base64_encode, hex_encode, load_input_bytes};
use crate::context::{parse_context_json, parse_intended_flag, LoadedContext};
use crate::error::CliError;
use crate::report::{
    decision_exit_code, decision_name, finding_label, malformed_detail, render_signed_json,
    render_summary_human, render_summary_json, render_undecoded, signed_finding_tag, EXIT_ERROR,
    EXIT_HOLD, EXIT_MATCH, EXIT_REJECT,
};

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
  aegis-cli check --context <context.json> --psbt <file|-> [OPTIONS]
  aegis-cli relay --context <context.json> --psbt <file|-> [OPTIONS]
  aegis-cli check-signed --context <context.json> --approved-psbt <file> --signed <file|-> [OPTIONS]

COMMON OPTIONS:
  --intended <payee>:<sats>[:<address_or_script>]  Override intended payment (§5.2)
  --disallow-rbf                                   Set rules.allow_rbf = false
  --allow-rbf <true|false>                         Override rules.allow_rbf
  --now <unix_seconds>                             Override phone clock timestamp

CHECK / CHECK-SIGNED OPTIONS:
  --json                                           Emit deterministic JSON output

RELAY OPTIONS:
  --format <base64|hex|ur|raw>                     Output encoding on MATCH (default: base64)
  --max-fragment-len <bytes>                       Max UR fragment size for --format ur (default: 120)

EXIT CODES:
  0  MATCH
  1  CLI usage or configuration/file error
  2  WAIT (timed hold required)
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

fn run_check(args: &[String], stdin_bytes: Option<&[u8]>) -> Result<RunOutput, CliError> {
    let mut context_path: Option<&str> = None;
    let mut psbt_path: Option<&str> = None;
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
            "--psbt" | "-p" => psbt_path = Some(next_arg(args, &mut i, "--psbt")?),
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
            let summary = summarize(&loaded.ctx, &psbt, loaded.network);
            let exit_code = decision_exit_code(summary.decision);
            let text = if as_json {
                render_summary_json(&summary)
            } else {
                render_summary_human(&summary)
            };
            Ok(RunOutput {
                exit_code,
                stdout: text.into_bytes(),
                stderr: String::new(),
            })
        }
        DecodeResult::Malformed(m) => {
            let detail = malformed_detail(&m);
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
                format = match next_arg(args, &mut i, "--format")? {
                    "base64" => RelayFormat::Base64,
                    "hex" => RelayFormat::Hex,
                    "ur" => RelayFormat::Ur,
                    "raw" => RelayFormat::Raw,
                    other => {
                        return Err(CliError::Usage(format!(
                            "unknown --format '{other}'; expected base64, hex, ur, or raw"
                        )));
                    }
                };
            }
            "--max-fragment-len" => {
                let v = next_arg(args, &mut i, "--max-fragment-len")?;
                max_fragment_len = v.parse().map_err(|_| {
                    CliError::Usage(format!("invalid --max-fragment-len '{v}'"))
                })?;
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

    let mut all_prev_txs = Vec::new();
    if let Some(in_psbt) = psbt::non_witness_utxos(&psbt_bytes) {
        for maybe_tx in in_psbt.into_iter().flatten() {
            all_prev_txs.push(maybe_tx);
        }
    }
    all_prev_txs.extend(loaded.prev_txs.iter().cloned());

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

    let stdout = match format {
        RelayFormat::Base64 => format!("{}\n", base64_encode(&rebuilt)).into_bytes(),
        RelayFormat::Hex => format!("{}\n", hex_encode(&rebuilt)).into_bytes(),
        RelayFormat::Raw => rebuilt,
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
            text.into_bytes()
        }
    };

    Ok(RunOutput {
        exit_code: EXIT_MATCH,
        stdout,
        stderr: String::new(),
    })
}

fn run_check_signed(args: &[String], stdin_bytes: Option<&[u8]>) -> Result<RunOutput, CliError> {
    let mut context_path: Option<&str> = None;
    let mut approved_path: Option<&str> = None;
    let mut signed_path: Option<&str> = None;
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
            "--approved-psbt" | "-a" => {
                approved_path = Some(next_arg(args, &mut i, "--approved-psbt")?);
            }
            "--signed" | "-s" => signed_path = Some(next_arg(args, &mut i, "--signed")?),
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

    // Do not allow both --approved-psbt and --signed to consume '-' stdin simultaneously.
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
                stderr: format!("REJECT: approved PSBT is malformed ({})\n", malformed_detail(&m)),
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

    let approved = match Approved::new(&loaded.ctx, &approved_psbt) {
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
            Ok(RunOutput {
                exit_code,
                stdout: Vec::new(),
                stderr: format!(
                    "{}: signed return refused ({})\n",
                    decision_name(d),
                    reasons.join(", ")
                ),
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
        "check-signed" => run_check_signed(&args[1..], stdin_bytes),
        other => Err(CliError::Usage(format!(
            "unknown subcommand '{other}'; expected check, relay, or check-signed"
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
