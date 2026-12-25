//! Runs `aegis-trezor` against one of Trezor's own emulators.
//!
//!     emulators <emulator binary> <model> <firmware>
//!
//! See README.md. It exits with an error if any case fails.

mod cases;
mod emulator;
#[path = "../../../aegis-trezor/tests/support/mod.rs"]
mod support;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::process::ExitCode;

use aegis_trezor::{Firmware, Model};

fn usage() -> ! {
    eprintln!("usage: emulators <emulator> <T2B1|T3B1|T3T1|T2T1> <firmware, as 2.12.0>");
    std::process::exit(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [exe, model, firmware] = &args[..] else {
        usage()
    };
    let model = match model.as_str() {
        "T2B1" | "T3B1" => Model::Safe3,
        "T3T1" => Model::Safe5,
        "T2T1" => Model::T,
        _ => usage(),
    };
    let n: Vec<u32> = firmware.split('.').flat_map(str::parse).collect();
    let [major, minor, patch] = n[..] else {
        usage()
    };
    let device = cases::Expected {
        exe: PathBuf::from(exe),
        model,
        firmware: Firmware(major, minor, patch),
    };

    let mut failed = vec![];
    // Every case gets an empty device of its own, and its own ports.
    for (n, (name, case)) in cases::ALL.iter().enumerate() {
        println!("== {name}");
        let port = 21_324 + 10 * n as u16;
        let run = catch_unwind(AssertUnwindSafe(|| case(&device, port)));
        println!("== {name}: {}", if run.is_ok() { "ok" } else { "FAILED" });
        if run.is_err() {
            failed.push(*name);
        }
    }
    println!(
        "{} of {} cases passed",
        cases::ALL.len() - failed.len(),
        cases::ALL.len()
    );
    if failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        eprintln!("failed: {failed:?}");
        ExitCode::FAILURE
    }
}
