//! `list`, `check` and `bench` for the reference kernel. See `README.md`.

use pow_gpu::{bench, list_devices, self_check, Miner, Result, BENCH_TARGET, HEADER_BYTES};
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "usage: pow-gpu list
       pow-gpu check [--device N]
       pow-gpu bench [--device N] [--seconds S]

bench needs a GPU on a machine you own or control. Without --device, check and bench use the
first GPU, and check uses the first device of any kind if there is no GPU.";

/// Set by hosted machines on which AGENTS.md section 3, item 5 rules out long hashing.
const HOSTED: [&str; 3] = ["CI", "GITHUB_ACTIONS", "CODESPACES"];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<()> {
    let (command, options) = args.split_first().ok_or(USAGE)?;
    let mut device = None;
    let mut seconds = 30u64;
    let mut options = options.iter();
    while let Some(name) = options.next() {
        let value = options.next().ok_or(USAGE)?;
        match (command.as_str(), name.as_str()) {
            ("check" | "bench", "--device") => device = Some(value.parse()?),
            ("bench", "--seconds") => seconds = value.parse()?,
            _ => return Err(USAGE.into()),
        }
    }
    match command.as_str() {
        "list" => list(),
        "check" => check(choose(device)?),
        "bench" => measure(device, seconds),
        _ => Err(USAGE.into()),
    }
}

fn list() -> Result<()> {
    for (i, d) in list_devices()?.iter().enumerate() {
        let kind = if d.is_gpu { "GPU" } else { "not a GPU" };
        println!(
            "{i}: {} ({}, {kind}, {} compute units, driver {})",
            d.name, d.vendor, d.compute_units, d.driver
        );
    }
    Ok(())
}

fn choose(device: Option<usize>) -> Result<usize> {
    match device {
        Some(index) => Ok(index),
        None => Ok(list_devices()?.iter().position(|d| d.is_gpu).unwrap_or(0)),
    }
}

fn check(index: usize) -> Result<()> {
    for header_bytes in [HEADER_BYTES, 176] {
        let miner = Miner::new(index, header_bytes)?;
        let r = self_check(&miner)?;
        println!(
            "{}, {header_bytes}-byte header: {} hashes, {} ChainSpec rows, {} byte pairs and {} \
             searched counters all match the CPU",
            miner.info().name,
            r.digests,
            r.chain_spec_rows,
            r.byte_pairs,
            r.searched
        );
    }
    Ok(())
}

fn measure(device: Option<usize>, seconds: u64) -> Result<()> {
    if let Some(name) = HOSTED.iter().find(|name| std::env::var_os(name).is_some()) {
        return Err(format!(
            "{name} is set, so this looks like a hosted machine. Run the benchmark on hardware \
             you own or control (AGENTS.md section 3, item 5)."
        )
        .into());
    }
    if !(1..=600).contains(&seconds) {
        return Err("--seconds must be between 1 and 600".into());
    }
    let index = choose(device)?;
    match list_devices()?.get(index) {
        Some(d) if d.is_gpu => {}
        Some(d) => return Err(format!("{} is not a GPU", d.name).into()),
        None => return Err(format!("there is no device {index}").into()),
    }
    check(index)?;
    let miner = Miner::new(index, HEADER_BYTES)?;
    println!("measuring for {seconds} s ...");
    let r = bench(&miner, &BENCH_TARGET, 1 << 20, Duration::from_secs(seconds))?;
    println!(
        "{} (driver {}): {:.3} GH/s\n{} hashes in {:.2} s, runs of {}, {} hits, all confirmed on \
         the CPU",
        miner.info().name,
        miner.info().driver,
        r.gigahashes_per_second(),
        r.hashes,
        r.elapsed.as_secs_f64(),
        r.run_size,
        r.hits
    );
    Ok(())
}
