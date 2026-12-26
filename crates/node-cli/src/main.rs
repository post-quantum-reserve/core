//! `pqr-node`: a whole node, which finds other nodes, syncs with them and serves programs on the same
//! computer. `docs/running-a-node.md` says how to use it.
//!
//! **For tests only.** Its rules are not admitted yet (`ARCHITECTURE.md` §8), so it runs only the
//! local test network and rehearsals of a launch. Coins there have no value.
#![forbid(unsafe_code)]

mod args;
mod link;
mod run;

use args::{Command, USAGE};
use serde_json::{json, Value};
use std::error::Error;
use std::net::{Ipv4Addr, SocketAddr};
use std::process::ExitCode;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let done = match args::parse(&args) {
        Ok(Command::Help) => {
            print!("{USAGE}");
            Ok(())
        }
        Ok(Command::Run(options)) => run::run(&options),
        Ok(Command::Status { rpc_port }) => status(rpc_port),
        Err(e) => Err(format!("{e}\n\n{USAGE}").into()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn local(port: u16) -> SocketAddr {
    (Ipv4Addr::LOCALHOST, port).into()
}

fn status(port: u16) -> Result<()> {
    let ask = |method| node_rpc::client::call::<Value>(local(port), method, json!({}));
    println!("chain {:#}", ask("getchaininfo")?);
    println!("network {:#}", ask("getnetworkinfo")?);
    Ok(())
}
