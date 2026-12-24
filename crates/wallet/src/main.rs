#![forbid(unsafe_code)]

use std::io::Write;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Result<Vec<_>, _> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect();
    let mut output = std::io::stdout().lock();
    let done = args
        .map_err(|_| "an argument is not valid Unicode".to_owned())
        .and_then(|args| wallet::cli::run(&args, &mut std::io::stdin().lock(), &mut output))
        .and_then(|()| output.flush().map_err(|e| format!("output: {e}")));
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
