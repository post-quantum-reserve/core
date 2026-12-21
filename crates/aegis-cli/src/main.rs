//! Binary entry point for `aegis-cli`.
#![forbid(unsafe_code)]

use std::env;
use std::io::{self, Write};
use std::process;

use aegis_cli::report::EXIT_ERROR;

fn uses_stdin(args: &[String]) -> bool {
    let mut i = 0;
    while i + 1 < args.len() {
        let flag = args[i].as_str();
        if matches!(flag, "--psbt" | "-p" | "--approved-psbt" | "-a" | "--signed" | "-s")
            && args[i + 1] == "-"
        {
            return true;
        }
        i += 1;
    }
    false
}

fn main() {
    let mut all_args = Vec::new();
    for os_arg in env::args_os().skip(1) {
        match os_arg.into_string() {
            Ok(s) => all_args.push(s),
            Err(_) => {
                let _ = writeln!(io::stderr(), "error: CLI argument contains invalid UTF-8");
                process::exit(EXIT_ERROR);
            }
        }
    }
    let stdin_buf = if uses_stdin(&all_args) {
        match aegis_cli::codec::read_limited(io::stdin(), "stdin") {
            Ok(buf) => Some(buf),
            Err(err) => {
                let _ = writeln!(io::stderr(), "error: {err}");
                process::exit(EXIT_ERROR);
            }
        }
    } else {
        None
    };

    let out = aegis_cli::run(&all_args, stdin_buf.as_deref());
    // `process::exit` skips the exit-time flush, and stdout is line-buffered:
    // raw PSBT bytes after the last newline would otherwise stay buffered and a
    // failed write could exit 0. Flush explicitly and fail with exit 1.
    if !out.stdout.is_empty() {
        let mut stdout = io::stdout().lock();
        if let Err(err) = stdout.write_all(&out.stdout).and_then(|()| stdout.flush()) {
            let mut stderr = io::stderr();
            let _ = stderr.write_all(out.stderr.as_bytes());
            let _ = writeln!(stderr, "error: failed to write output: {err}");
            let _ = stderr.flush();
            process::exit(EXIT_ERROR);
        }
    }
    if !out.stderr.is_empty() {
        let mut stderr = io::stderr();
        let _ = stderr.write_all(out.stderr.as_bytes());
        let _ = stderr.flush();
    }
    process::exit(out.exit_code);
}
