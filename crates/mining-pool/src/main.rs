//! `pqr-pool`: a mining pool for the local test network, a miner for it, and its auditor.
#![forbid(unsafe_code)]

use mining_pool::audit::{audit, chain_height, Seen};
use mining_pool::book::Rules;
use mining_pool::miner::Miner;
use mining_pool::pool::{AccountInfo, LogPage, Pool, PoolInfo};
use node_rpc::client::call;
use node_rpc::hex::Hex;
use node_rpc::server::Server;
use serde::Deserialize;
use serde_json::json;
use std::error::Error;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};
use wallet::keys::Network;
use wallet::text::{coins_text, Address};

const USAGE: &str = "\
pqr-pool: a mining pool that never holds miners' coins. FOR TESTS ONLY: a prototype for the local
test network, whose coins have no value. Pre-launch: no coin exists yet.

  run <directory> [port] [node port]
      Runs a pool that keeps its log in the directory. It needs a running node (pqr-devnet run).
  mine <address> <count> [port] [node port]
      Finds up to 10,000 shares for the address (rpqr1...). Then it looks for them in the pool's
      log, and audits the same copy of it.
  account <address> [port]
      Shows an address's work in the window, and its credit or advance.
  audit [port] [node port]
      Checks the pool's whole log against the chain of a node that you trust.

mine and audit remember the log in the file pool-seen-<port>.json of the current directory. The
next time, the pool must still show what it showed then.
";

const POOL_PORT: u16 = 19333;
const NODE_PORT: u16 = 19332;

/// How often the pool looks for a new tip, and how old a job can get.
const POLL: Duration = Duration::from_millis(250);
const JOB_AGE: Duration = Duration::from_secs(5);

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        ["run", dir] => run(dir, POOL_PORT, NODE_PORT),
        ["run", dir, port] => number(port).and_then(|p| run(dir, p, NODE_PORT)),
        ["run", dir, port, node] => number(port).and_then(|p| run(dir, p, number(node)?)),
        ["mine", to, count] => number(count).and_then(|n| mine(to, n, POOL_PORT, NODE_PORT)),
        ["mine", to, count, port] => {
            number(count).and_then(|n| mine(to, n, number(port)?, NODE_PORT))
        }
        ["mine", to, count, port, node] => {
            number(count).and_then(|n| mine(to, n, number(port)?, number(node)?))
        }
        ["account", of] => account(of, POOL_PORT),
        ["account", of, port] => number(port).and_then(|p| account(of, p)),
        ["audit"] => check(POOL_PORT, NODE_PORT),
        ["audit", port] => number(port).and_then(|p| check(p, NODE_PORT)),
        ["audit", port, node] => number(port).and_then(|p| check(p, number(node)?)),
        _ => Err(USAGE.into()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn number(text: &str) -> Result<u16> {
    text.parse()
        .map_err(|_| format!("{text} is not a number up to 65,535").into())
}

fn local(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

fn run(dir: &str, port: u16, node: u16) -> Result<()> {
    let pool = Arc::new(Pool::open(Path::new(dir), local(node), Rules::DEFAULT)?);
    let server = Server::bind(local(port))?;
    let info = pool.info()?;
    println!(
        "Test network only: these coins have no value.\nListening on {}, {} shares and {} blocks in the log.",
        server.address()?,
        info.shares,
        info.blocks_found
    );
    let maker = pool.clone();
    std::thread::spawn(move || keep_up_to_date(&maker));
    server.serve(pool)
}

/// Makes a new job at each new tip, and every few seconds.
fn keep_up_to_date(pool: &Pool) {
    let mut made: Option<Instant> = None;
    let mut problem = String::new();
    loop {
        let old = made.is_none_or(|made| made.elapsed() > JOB_AGE);
        let done = pool.up_to_date().and_then(|current| {
            if old || !current {
                pool.refresh()?;
                made = Some(Instant::now());
            }
            Ok(())
        });
        // Each problem is shown once, not four times a second.
        let now = done.err().map_or_else(String::new, |e| e.to_string());
        if now != problem && !now.is_empty() {
            eprintln!("No new job: {now}");
        }
        problem = now;
        std::thread::sleep(POLL);
    }
}

fn digest_of(address: &str, port: u16) -> Result<[u8; 32]> {
    let info: PoolInfo = call(local(port), "getpoolinfo", json!({}))?;
    let network = match info.network.as_str() {
        "regtest" => Network::Regtest,
        "testnet" => Network::Testnet,
        other => return Err(format!("the pool is on the unknown network {other}").into()),
    };
    let address = Address::parse_for(network, address).map_err(|e| format!("{address}: {e}"))?;
    Ok(address.locking_digest)
}

#[derive(Deserialize)]
struct ChainInfo {
    tip: Hex<[u8; 32]>,
}

fn mine(to: &str, count: u16, port: u16, node: u16) -> Result<()> {
    if count > 10_000 {
        return Err("at most 10,000 shares".into());
    }
    let payee = digest_of(to, port)?;
    let process = std::process::id().to_le_bytes();
    let machine = std::array::from_fn(|i| process.get(i).copied().unwrap_or(0));
    let mut miner = Miner::new(local(port), payee, Rules::DEFAULT.max_level, machine);
    let (mut shares, mut blocks, mut problem) = (0, 0, None);
    let (mut late, mut refused) = (0, 0);
    for _ in 0..count {
        match miner.step() {
            Ok(accepted) => {
                shares += 1;
                blocks += usize::from(accepted.block.is_some());
            }
            // Another miner's block came first. Or the pool only says so, to count less work.
            Err(e) if e.contains("out of date") => {
                let info: ChainInfo = call(local(node), "getchaininfo", json!({}))?;
                late += 1;
                refused += usize::from(info.tip.0 == miner.parent);
            }
            // The log is still checked: a pool that hides a job could answer with an error.
            Err(e) => {
                problem = Some(e);
                break;
            }
        }
    }
    println!(
        "Found {shares} share(s), {blocks} of them blocks.\n\
         {late} more came too late, says the pool. It does not pay for them."
    );
    let height = chain_height(local(node))?;
    let log = whole_log(port)?;
    miner.check_log(&log)?;
    println!("The pool's log has all of them, and every job.");
    // The same copy. A pool could show this miner another log than the auditors.
    judge(&log, height, port, node)?;
    if refused > 0 {
        let message = format!(
            "The pool refused {refused} share(s) as out of date, but your node still had the same tip."
        );
        return Err(message.into());
    }
    problem.map_or(Ok(()), |problem| Err(problem.into()))
}

fn account(of: &str, port: u16) -> Result<()> {
    let payee = digest_of(of, port)?;
    let params = json!({ "locking_digest": Hex(payee) });
    let info: AccountInfo = call(local(port), "getaccount", params)?;
    let percent = 100.0 * info.units as f64 / (info.window_units as f64).max(1.0);
    println!(
        "Work in the window: {percent:.2}%\n{}",
        balance(info.balance_atoms)
    );
    Ok(())
}

fn balance(atoms: i64) -> String {
    let kind = if atoms < 0 { "Advance" } else { "Credit" };
    format!("{kind}: {}", coins_text(atoms.unsigned_abs()))
}

fn whole_log(port: u16) -> Result<String> {
    let mut log = String::new();
    loop {
        let from = log.len() as u64;
        let page: LogPage = call(local(port), "getlog", json!({ "from": from }))?;
        if page.text.is_empty() {
            return Ok(log);
        }
        log.push_str(&page.text);
    }
}

fn check(port: u16, node: u16) -> Result<()> {
    let height = chain_height(local(node))?;
    judge(&whole_log(port)?, height, port, node)
}

/// `height` is that of the chain before the log was read.
fn judge(log: &str, height: u64, port: u16, node: u16) -> Result<()> {
    let info: PoolInfo = call(local(port), "getpoolinfo", json!({}))?;
    let report = audit(info.rules, log, local(node), height)?;
    println!(
        "Rules: {:?}\n{} shares, {} of them on blocks outside the chain.\n{} blocks found, {} in the chain.\n\
         The last job is for block {}, and the chain has {}.",
        info.rules,
        report.shares,
        report.shares_off_chain,
        report.blocks_found,
        report.blocks_active,
        report.log_height,
        report.chain_height
    );
    for (payee, atoms) in &report.balances {
        let network = if info.network == "regtest" {
            Network::Regtest
        } else {
            Network::Testnet
        };
        let address = Address {
            network,
            locking_digest: *payee,
        };
        println!("{address}  {}", balance(*atoms));
    }
    if !report.not_in_log.is_empty() {
        println!(
            "WARNING: {} block(s) in the chain name this log but are not in it: {:?}. The pool \
             hides them, or shows other people another log, or somebody else copied its tag.",
            report.not_in_log.len(),
            report.not_in_log
        );
    }
    if !report.faults.is_empty() {
        return Err(report.faults.join("\n").into());
    }
    println!("Every share is real work, and every job pays what the log says.");
    let Some(seen) = report.seen() else {
        return Ok(());
    };
    println!(
        "Others who audit this pool must have the same digest after {} shares: {}",
        seen.shares,
        node_rpc::hex::encode(&seen.head.0)
    );
    let name = format!("pool-seen-{port}.json");
    let earlier = match std::fs::read(&name) {
        Ok(text) => Some(serde_json::from_slice::<Seen>(&text)?),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    if let Some(earlier) = earlier.filter(|earlier| !report.continues(earlier)) {
        let message = format!(
            "This is another log than the one of {} shares that the pool showed before ({name}). \
             Work in that one is not paid any more.",
            earlier.shares
        );
        return Err(message.into());
    }
    std::fs::write(&name, serde_json::to_vec(&seen)?)?;
    Ok(())
}
