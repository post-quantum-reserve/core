//! Reproducible CLI runner for Adversary Harnesses A1, A2, and A3 (`ARCHITECTURE.md` §2 & §5).
//! All hardware/network inputs are explicitly tagged `[estimate]` pending sourced telemetry.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use adversary_sim::report::{
    parse_cli_args, render_json, render_markdown, run_simulation, OutputFormat,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = match parse_cli_args(&args) {
        Ok(cfg) => cfg,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(1);
        }
    };

    let report = run_simulation(&config);
    match config.format {
        OutputFormat::Markdown => print!("{}", render_markdown(&report)),
        OutputFormat::Json => print!("{}", render_json(&report)),
    }
    ExitCode::SUCCESS
}
