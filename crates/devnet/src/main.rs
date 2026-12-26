//! `pqr-devnet`: a node of the local test network, and a small miner for it.
#![forbid(unsafe_code)]

use core_types::u256::U256;
use core_types::Hash32;
use devnet::genesis::REGTEST;
use devnet::launch;
use node::archive::DEFAULT_SEGMENT_BYTES;
use node::fs::DirFs;
use node::genesis::NetworkConfig;
use node::redb_index::RedbIndex;
use node::spending::Spending;
use node_rpc::client::call;
use node_rpc::hex::Hex;
use node_rpc::mining::solve;
use node_rpc::server::Server;
use node_rpc::service::Node;
use serde::Deserialize;
use serde_json::{json, Value};
use std::error::Error;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use wallet::keys::Network;
use wallet::text::Address;

const USAGE: &str = "\
pqr-devnet: a local test network for miners and wallets. FOR TESTS ONLY: its coins have no value
and its rules can still change. Pre-launch: no coin exists yet.

  run <directory> [port]
      Runs a node that keeps its chain in the directory.
  rehearse <answer> <directory> [port]
      Like run, for the genesis block of a rehearsed launch. The first file holds the answer
      \"ready\" of tools/genesis-beacon/launch.py.
  mine <address> <count> [port]
      Mines up to 10,000 blocks that pay to the address (rpqr1...).
  call <method> [parameters as JSON] [port]
      Calls a method of the node, such as getchaininfo.
";

const DEFAULT_PORT: u16 = 19332;

/// Tries for one block. The easiest target needs 16 on average, so only a much harder one fails.
/// That keeps this from ever being a real miner (`AGENTS.md` §3 item 5).
const TRIES: u64 = 100_000;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match args[..] {
        ["run", dir] => run(&REGTEST, dir, DEFAULT_PORT),
        ["run", dir, port] => parse(port).and_then(|port| run(&REGTEST, dir, port)),
        ["rehearse", answer, dir] => rehearse(answer, dir, DEFAULT_PORT),
        ["rehearse", answer, dir, port] => parse(port).and_then(|port| rehearse(answer, dir, port)),
        ["mine", to, count] => parse(count).and_then(|n| mine(to, n, DEFAULT_PORT)),
        ["mine", to, count, port] => parse(count).and_then(|n| mine(to, n, parse(port)?)),
        ["call", method] => print_call(method, "{}", DEFAULT_PORT),
        ["call", method, params] => print_call(method, params, DEFAULT_PORT),
        ["call", method, params, port] => {
            parse(port).and_then(|port| print_call(method, params, port))
        }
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

fn parse(text: &str) -> Result<u16> {
    text.parse()
        .map_err(|_| format!("{text} is not a number up to 65,535").into())
}

fn address(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

fn now() -> u64 {
    // A clock before 1970 is wrong, and 0 is as good as any other value then.
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |time| time.as_secs())
}

fn rehearse(answer: &str, dir: &str, port: u16) -> Result<()> {
    let text = std::fs::read_to_string(answer).map_err(|e| format!("{answer}: {e}"))?;
    let network = launch::read(&text).map_err(|e| format!("{answer}: {e}"))?;
    run(&network, dir, port)
}

fn run(network: &NetworkConfig, dir: &str, port: u16) -> Result<()> {
    // Before the directory is touched. `open` checks it again.
    network.genesis_block()?;
    let fs = DirFs::open(dir)?;
    let index = RedbIndex::open(Path::new(dir).join("index.redb"), 64 << 20)?;
    let store = network.open(fs, DEFAULT_SEGMENT_BYTES, index, Spending::REAL)?;
    let height = store.height();
    let server = Server::bind(address(port))?;
    println!(
        "Test network only: these coins have no value.\nListening on {}, height {height}.",
        server.address()?
    );
    let node = Node::new("regtest", network.expected_genesis_id, store, now);
    let waiting = Path::new(dir).join("waiting");
    let node = node.keep_waiting_in(&waiting);
    server.serve(Arc::new(
        node.map_err(|e| format!("{}: {e}", waiting.display()))?,
    ))
}

#[derive(Deserialize)]
struct Template {
    height: u64,
    target: Hex<Hash32>,
    block: Hex<Vec<u8>>,
}

#[derive(Deserialize)]
struct Submitted {
    status: String,
}

fn mine(to: &str, count: u16, port: u16) -> Result<()> {
    let to = Address::parse_for(Network::Regtest, to).map_err(|e| format!("{to}: {e}"))?;
    if count > 10_000 {
        return Err("at most 10,000 blocks".into());
    }
    let payee = json!({ "locking_digest": Hex(to.locking_digest) });
    let mut height = None;
    for _ in 0..count {
        let template: Template = call(address(port), "getblocktemplate", &payee)?;
        let (mut block, target) = (template.block.0, U256::from_be_bytes(&template.target.0));
        if !solve(&mut block, &target, TRIES) {
            return Err("the target is too hard for this test miner".into());
        }
        let block = json!({ "block": Hex(block) });
        let submitted: Submitted = call(address(port), "submitblock", &block)?;
        if submitted.status != "active" {
            return Err(format!("the node says that the block is {}", submitted.status).into());
        }
        height = Some(template.height);
    }
    if let Some(height) = height {
        println!("Mined {count} block(s), up to height {height}.");
    }
    Ok(())
}

fn print_call(method: &str, params: &str, port: u16) -> Result<()> {
    let params: Value = serde_json::from_str(params)?;
    let result: Value = call(address(port), method, params)?;
    println!("{result:#}");
    Ok(())
}
