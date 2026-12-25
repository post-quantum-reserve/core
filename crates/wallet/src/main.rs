#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    wallet::cli::main_with(wallet::cli::run)
}
