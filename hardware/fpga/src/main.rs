//! `check`, `bench` and `mine` for a card with the design in `rtl/`. See `README.md`.
#![forbid(unsafe_code)]

use pow_fpga::Result;
use std::process::ExitCode;

const USAGE: &str = "usage: pow-fpga check --port PATH
       pow-fpga bench --port PATH [--seconds S]
       pow-fpga mine --port PATH --to ADDRESS [--blocks N] [--node PORT]

PATH is the card's serial port, such as /dev/ttyUSB0.
bench and mine need a card on a machine you own or control.
mine works for a node of the local test network (pqr-devnet). FOR TESTS ONLY: its coins have no
value. Pre-launch: no coin exists yet.";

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

#[cfg(not(unix))]
fn run(_: &[String]) -> Result<()> {
    Err("serial ports are only supported on Linux and macOS".into())
}

#[cfg(unix)]
fn run(args: &[String]) -> Result<()> {
    use pow_fpga::{bench, check, mine, Link, Serial};
    use std::net::Ipv4Addr;
    use std::time::Duration;
    use wallet::keys::Network;
    use wallet::text::Address;

    let (command, options) = args.split_first().ok_or(USAGE)?;
    let (mut port, mut to) = (None, None);
    let (mut seconds, mut blocks, mut node) = (60u64, 1u64, 19332u16);
    let mut options = options.iter();
    while let Some(name) = options.next() {
        let value = options.next().ok_or(USAGE)?;
        match (command.as_str(), name.as_str()) {
            ("check" | "bench" | "mine", "--port") => port = Some(value),
            ("bench", "--seconds") => seconds = value.parse()?,
            ("mine", "--to") => {
                let to_address = Address::parse_for(Network::Regtest, value);
                to = Some(to_address.map_err(|e| format!("{value}: {e}"))?);
            }
            ("mine", "--blocks") => blocks = value.parse()?,
            ("mine", "--node") => node = value.parse()?,
            _ => return Err(USAGE.into()),
        }
    }
    if matches!(command.as_str(), "bench" | "mine") {
        pow_gpu::refuse_hosted_machine()?;
    }
    if !(10..=3600).contains(&seconds) {
        return Err("--seconds must be between 10 and 3600".into());
    }
    let port = port.ok_or(USAGE)?;
    let serial = Serial::open(port.as_ref()).map_err(|e| format!("{port}: {e}"))?;
    let mut link = Link::new(serial);
    match command.as_str() {
        "check" => {
            let headers = check(&mut link, CHECKED)?;
            println!("{headers} headers, {CHECKED} counters each: the card agrees with the CPU");
        }
        "bench" => {
            check(&mut link, CHECKED)?;
            println!("measuring for {seconds} s ...");
            let r = bench(&mut link, Duration::from_secs(seconds))?;
            println!(
                "{:.4} GH/s\n{} hashes in {:.2} s, {} hits, all confirmed on the CPU",
                r.gigahashes_per_second(),
                r.hashes,
                r.elapsed.as_secs_f64(),
                r.hits
            );
        }
        "mine" => {
            let to = to.ok_or(USAGE)?;
            let node = (Ipv4Addr::LOCALHOST, node).into();
            let refresh = Duration::from_secs(5);
            let height = mine(&mut link, node, to.locking_digest, blocks, refresh)?;
            if let Some(height) = height {
                println!("Mined {blocks} block(s), up to height {height}.");
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

/// Counters per header that `check` compares.
#[cfg(unix)]
const CHECKED: u64 = 1 << 20;
