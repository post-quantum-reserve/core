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
    if !out.stdout.is_empty() && io::stdout().write_all(&out.stdout).is_err() {
        process::exit(EXIT_ERROR);
    }
    if !out.stderr.is_empty() {
        let _ = io::stderr().write_all(out.stderr.as_bytes());
    }
    process::exit(out.exit_code);
}
