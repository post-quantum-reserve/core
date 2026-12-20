//! Binary entry point for `aegis-cli`.
#![forbid(unsafe_code)]

use std::env;
use std::io::{self, Read, Write};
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
    let all_args: Vec<String> = env::args().skip(1).collect();
    let stdin_buf = if uses_stdin(&all_args) {
        let mut buf = Vec::new();
        if let Err(err) = io::stdin().read_to_end(&mut buf) {
            let _ = writeln!(io::stderr(), "error: failed to read stdin: {err}");
            process::exit(EXIT_ERROR);
        }
        Some(buf)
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
