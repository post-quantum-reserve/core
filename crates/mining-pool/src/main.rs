//! `pqr-pool`: a mining pool for the local test network, a miner for it, and its auditor.
#![forbid(unsafe_code)]

use mining_pool::audit::{audit, chain_height, copy_log, Seen, MOST_LOG_BYTES, MOST_LOG_TIME};
use mining_pool::book::Rules;
use mining_pool::miner::Miner;
use mining_pool::pool::{AccountInfo, Pool, PoolInfo};
use mining_pool::proxy::Proxy;
use mining_pool::remote::{Limits, Remote};
use mining_pool::share::BLOCK_UNITS;
use mining_pool::sign::PoolKey;
use node_rpc::client::call;
use node_rpc::hex::Hex;
use node_rpc::server::Server;
use serde::Deserialize;
use serde_json::json;
use std::error::Error;
use std::fs::File;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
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
  run <directory> <port> <node port> <address:port>
      The same, and miners on other computers can connect at the last address. It prints the pool's
      name, which they need.
  connect <directory> <name>@<host:port> [port]
      Connects to a pool on another computer, checks what it sends, and looks like a pool on this
      one. The directory keeps a copy of the pool's log. Then use mine and audit with this port.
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
        ["run", dir] => run(dir, POOL_PORT, NODE_PORT, None),
        ["run", dir, port] => number(port).and_then(|p| run(dir, p, NODE_PORT, None)),
        ["run", dir, port, node] => number(port).and_then(|p| run(dir, p, number(node)?, None)),
        ["run", dir, port, node, open] => {
            number(port).and_then(|p| run(dir, p, number(node)?, Some(open)))
        }
        ["connect", dir, pool] => connect(dir, pool, POOL_PORT),
        ["connect", dir, pool, port] => number(port).and_then(|p| connect(dir, pool, p)),
        ["mine", to, count] => {
            number(count).and_then(|n| fair(POOL_PORT, mine(to, n, POOL_PORT, NODE_PORT)))
        }
        ["mine", to, count, port] => {
            number(count).and_then(|n| fair(number(port)?, mine(to, n, number(port)?, NODE_PORT)))
        }
        ["mine", to, count, port, node] => number(count)
            .and_then(|n| fair(number(port)?, mine(to, n, number(port)?, number(node)?))),
        ["account", of] => account(of, POOL_PORT),
        ["account", of, port] => number(port).and_then(|p| account(of, p)),
        ["audit"] => fair(POOL_PORT, check(POOL_PORT, NODE_PORT)),
        ["audit", port] => number(port).and_then(|p| fair(p, check(p, NODE_PORT))),
        ["audit", port, node] => number(port).and_then(|p| fair(p, check(p, number(node)?))),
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

fn run(dir: &str, port: u16, node: u16, open: Option<&str>) -> Result<()> {
    let pool = Arc::new(Pool::open(Path::new(dir), local(node), Rules::DEFAULT)?);
    let server = Server::bind(local(port))?;
    let info = pool.info()?;
    println!(
        "Test network only: these coins have no value.\nListening on {}, {} shares and {} blocks in the log.",
        server.address()?,
        info.shares,
        info.blocks_found
    );
    if let Some(open) = open {
        let listener = TcpListener::bind(open)?;
        let at = listener.local_addr()?;
        let remote = Remote::new(
            pool.clone(),
            PoolKey::open(Path::new(dir))?,
            Limits::DEFAULT,
        )?;
        remote.serve(listener)?;
        let name = node_rpc::hex::encode(remote.log());
        println!("Miners on other computers can connect to {name}@{at}");
    }
    let maker = pool.clone();
    std::thread::spawn(move || keep_up_to_date(&maker));
    server.serve(pool)
}

fn connect(dir: &str, pool: &str, port: u16) -> Result<()> {
    let name = pool.split_once('@');
    let name = name.and_then(|(name, at)| Some((node_rpc::hex::decode(name)?, at)));
    let name = name.and_then(|(name, at)| Some((<[u8; 32]>::try_from(name).ok()?, at)));
    let (log, at) = name.ok_or("a pool is its name of 64 digits, @, its host, : and its port")?;
    let proxy = Proxy::open(Path::new(dir), at.to_owned(), log)?;
    let server = Server::bind(local(port))?;
    proxy.start()?;
    println!(
        "Test network only: these coins have no value.\nThe pool at {at} is on {} now.",
        server.address()?
    );
    server.serve(proxy)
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

/// Nobody can change a pool's jobs or its log on the way, but they can change its other answers, and hold
/// back all of them. So a problem with a pool on another computer needs a second look.
fn fair(port: u16, done: Result<()>) -> Result<()> {
    let problem = match done {
        Ok(()) => return Ok(()),
        Err(problem) => problem,
    };
    let far: std::result::Result<bool, _> = call(local(port), "isremote", json!({}));
    if far.is_ok_and(|far| far) {
        return Err(format!(
            "{problem}\nThe pool is on another computer. Somebody on the way can cause this too, by \
             holding back what it sends. Try again on another connection before you blame the pool."
        )
        .into());
    }
    Err(problem)
}

fn mine(to: &str, count: u16, port: u16, node: u16) -> Result<()> {
    if count > 10_000 {
        return Err("at most 10,000 shares".into());
    }
    let payee = digest_of(to, port)?;
    let process = std::process::id().to_le_bytes();
    let machine = std::array::from_fn(|i| process.get(i).copied().unwrap_or(0));
    let mut miner = Miner::new(local(port), payee, Rules::DEFAULT.max_level, machine);
    miner.node = Some(local(node));
    let (mut shares, mut blocks, mut problem) = (0, 0, None);
    let mut refused = 0;
    for _ in 0..count {
        let late = miner.late;
        match miner.step() {
            Ok(accepted) => {
                shares += 1;
                blocks += usize::from(accepted.block.is_some());
            }
            // Another miner's block came first. Or the pool only says so, to count less work.
            Err(_) if miner.late > late => {
                let info: ChainInfo = call(local(node), "getchaininfo", json!({}))?;
                refused += usize::from(info.tip.0 == miner.parent);
                if miner.too_many_late() {
                    let message = "the pool refused too many shares of this miner as out of date";
                    problem = Some(message.into());
                    break;
                }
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
         {} more came too late, says the pool. It pays only for those that are blocks.\n\
         This miner waited {:.1} seconds for the pool.",
        miner.late,
        miner.waited().as_secs_f64()
    );
    let copy = Copied::get(port, node)?;
    let unpaid = miner.check_log(&copy.log)?;
    println!("The pool's log has all of them, and every job.");
    // The same copy. A pool could show this miner another log than the auditors.
    judge(&copy, port, node)?;
    for block in &unpaid {
        if miner.in_chain(block)? {
            let message = "The pool refused a share as out of date, but its block is in the chain.";
            return Err(message.into());
        }
    }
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

/// A copy of the pool's log, and what was known before it was made. A block can come while the copy
/// is checked.
struct Copied {
    height: u64,
    earlier: Option<Seen>,
    info: PoolInfo,
    log: String,
    /// Programs in one directory copy, check and remember the log one after the other. Otherwise the
    /// slower one would forget what the faster one saw.
    _turn: File,
}

impl Copied {
    fn get(port: u16, node: u16) -> Result<Self> {
        let turn = File::create(format!("pool-seen-{port}.lock"))?;
        turn.lock()?;
        let earlier = match std::fs::read(seen_file(port)) {
            Ok(text) => Some(serde_json::from_slice(&text)?),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let height = chain_height(local(node))?;
        // Before it answers, the pool looks for blocks that a miner sent to the node itself.
        let info: PoolInfo = call(local(port), "getpoolinfo", json!({}))?;
        Ok(Self {
            height,
            earlier,
            info,
            log: copy_log(local(port), MOST_LOG_BYTES, MOST_LOG_TIME)?,
            _turn: turn,
        })
    }
}

fn seen_file(port: u16) -> String {
    format!("pool-seen-{port}.json")
}

/// Replaces the file in one step, because another miner may read it now.
fn remember(seen: &Seen, port: u16) -> Result<()> {
    let name = seen_file(port);
    let new = format!("{name}.{}", std::process::id());
    std::fs::write(&new, serde_json::to_vec(seen)?)?;
    Ok(std::fs::rename(&new, &name)?)
}

fn check(port: u16, node: u16) -> Result<()> {
    judge(&Copied::get(port, node)?, port, node)
}

fn judge(copy: &Copied, port: u16, node: u16) -> Result<()> {
    let info = &copy.info;
    let report = audit(info.rules, &copy.log, local(node), copy.height)?;
    println!(
        "Rules: {:?}\n{} shares, {} of them on blocks outside the chain.\n\
         {} blocks found, {} in the chain. The shares are worth {:.1} blocks.\n\
         The last job is for block {}, and the chain has {}.",
        info.rules,
        report.shares,
        report.shares_off_chain,
        report.blocks_found,
        report.blocks_active,
        report.units as f64 / BLOCK_UNITS as f64,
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
    println!(
        "Every share is real work, and every job on a block of the chain pays what the log says."
    );
    let Some(seen) = report.seen() else {
        return Ok(());
    };
    println!(
        "Others who audit this pool must have the same digest after {} lines: {}",
        seen.lines,
        node_rpc::hex::encode(&seen.head.0)
    );
    let earlier = copy.earlier.as_ref();
    if let Some(earlier) = earlier.filter(|earlier| !report.continues(earlier)) {
        let message = format!(
            "This is another log than the one of {} lines that the pool showed before ({}). \
             Work in that one is not paid any more.",
            earlier.lines,
            seen_file(port)
        );
        return Err(message.into());
    }
    remember(&seen, port)
}
