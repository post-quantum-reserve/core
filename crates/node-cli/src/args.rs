//! The command line.

use node::p2p::finder::Seed;
use std::net::SocketAddr;
use std::path::PathBuf;

pub const USAGE: &str = "\
pqr-node: runs a node. FOR TESTS ONLY: its coins have no value and its rules can still change.
Pre-launch: no coin exists yet.

  run <directory> [options]
      Runs a node that keeps its data in the directory. Ctrl-C or SIGTERM stops it.
        --listen <address:port>    accept connections from other nodes, for example 0.0.0.0:19333
        --announce <address:port>  the address at which others reach this node, to pass on
        --seed <address:port[=operator]>
                                   a node to connect to first; can be repeated
        --rpc-port <port>          where programs on this computer reach the node (default 19332)
        --launch <file>            run a rehearsed launch instead of the local test network. The
                                   file holds the answer \"ready\" of tools/genesis-beacon/launch.py
        --private                  with --launch: the nodes have private addresses
  status [--rpc-port <port>]
      Shows the chain and the connections of the node that runs on this computer.
";

const RPC_PORT: u16 = 19332;

#[derive(Debug, PartialEq, Eq)]
pub struct Options {
    pub dir: PathBuf,
    pub listen: Option<SocketAddr>,
    pub announce: Option<SocketAddr>,
    pub seeds: Vec<Seed>,
    pub rpc_port: u16,
    pub launch: Option<PathBuf>,
    pub private: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Run(Options),
    Status { rpc_port: u16 },
}

pub fn parse(args: &[String]) -> Result<Command, String> {
    let mut args = args.iter().map(String::as_str);
    match args.next() {
        None | Some("help" | "--help" | "-h") => Ok(Command::Help),
        Some("run") => run(args).map(Command::Run),
        Some("status") => {
            let mut rpc_port = None;
            while let Some(name) = args.next() {
                match name {
                    "--rpc-port" => set(&mut rpc_port, name, port(value(name, args.next())?)?)?,
                    _ => return Err(format!("status does not know {name}")),
                }
            }
            let rpc_port = rpc_port.unwrap_or(RPC_PORT);
            Ok(Command::Status { rpc_port })
        }
        Some(other) => Err(format!("there is no command {other}")),
    }
}

fn run<'a>(mut args: impl Iterator<Item = &'a str>) -> Result<Options, String> {
    let (mut dir, mut listen, mut announce, mut rpc_port, mut launch) =
        (None, None, None, None, None);
    let mut seeds: Vec<Seed> = Vec::new();
    let mut private = false;
    while let Some(name) = args.next() {
        match name {
            "--private" => private = true,
            "--listen" => set(&mut listen, name, address(value(name, args.next())?)?)?,
            "--announce" => set(&mut announce, name, address(value(name, args.next())?)?)?,
            "--rpc-port" => set(&mut rpc_port, name, port(value(name, args.next())?)?)?,
            "--launch" => set(&mut launch, name, value(name, args.next())?.into())?,
            "--seed" => {
                let seed = seed(value(name, args.next())?)?;
                if seeds.iter().any(|known| known.addr == seed.addr) {
                    return Err(format!("the seed {} is there twice", seed.addr));
                }
                seeds.push(seed);
            }
            _ if name.starts_with('-') => return Err(format!("run does not know {name}")),
            _ => set(&mut dir, "the directory", name.into())?,
        }
    }
    if let Some(at) = announce {
        if listen.is_none() {
            return Err("--announce needs --listen, or nobody can connect".into());
        }
        if at.ip().is_unspecified() || at.port() == 0 {
            return Err(format!(
                "nobody can connect to {at}, so it cannot be announced"
            ));
        }
    }
    if private && launch.is_none() {
        return Err("--private is only for --launch: the local test network is private".into());
    }
    Ok(Options {
        dir: dir.ok_or("run needs a directory")?,
        listen,
        announce,
        seeds,
        rpc_port: rpc_port.unwrap_or(RPC_PORT),
        launch,
        private,
    })
}

fn value<'a>(name: &str, value: Option<&'a str>) -> Result<&'a str, String> {
    let value = value.filter(|value| !value.starts_with("--"));
    value.ok_or_else(|| format!("{name} needs a value"))
}

fn set<T>(place: &mut Option<T>, name: &str, value: T) -> Result<(), String> {
    match place.replace(value) {
        None => Ok(()),
        Some(_) => Err(format!("{name} is there twice")),
    }
}

fn port(text: &str) -> Result<u16, String> {
    let port = text.parse();
    port.map_err(|_| format!("{text} is not a port: it must be a number up to 65,535"))
}

fn address(text: &str) -> Result<SocketAddr, String> {
    let address = text.parse();
    address.map_err(|_| format!("{text} is not an IP address with a port, such as 10.0.0.1:19333"))
}

fn seed(text: &str) -> Result<Seed, String> {
    let (at, operator) = match text.split_once('=') {
        Some((_, "")) => return Err(format!("{text} names no operator after the =")),
        Some((at, operator)) => (at, Some(operator.to_owned())),
        None => (text, None),
    };
    let addr = address(at)?;
    if addr.ip().is_unspecified() || addr.port() == 0 {
        return Err(format!("no node can be reached at {addr}"));
    }
    Ok(Seed { addr, operator })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(line: &str) -> Result<Command, String> {
        let args: Vec<_> = line.split_whitespace().map(str::to_owned).collect();
        parse(&args)
    }

    #[test]
    fn every_option() {
        let line = "run --listen 0.0.0.0:1 data --announce 1.2.3.4:2 --seed 5.6.7.8:3=ann \
                    --seed [2001:db8::1]:4 --rpc-port 5 --launch a.json --private";
        let at = |text: &str| text.parse().unwrap();
        let seed = |addr, operator: Option<&str>| Seed {
            addr: at(addr),
            operator: operator.map(str::to_owned),
        };
        let expected = Options {
            dir: "data".into(),
            listen: Some(at("0.0.0.0:1")),
            announce: Some(at("1.2.3.4:2")),
            seeds: vec![
                seed("5.6.7.8:3", Some("ann")),
                seed("[2001:db8::1]:4", None),
            ],
            rpc_port: 5,
            launch: Some("a.json".into()),
            private: true,
        };
        assert_eq!(parsed(line), Ok(Command::Run(expected)));
    }

    #[test]
    fn what_is_left_out() {
        let expected = Options {
            dir: "data".into(),
            listen: None,
            announce: None,
            seeds: vec![],
            rpc_port: 19332,
            launch: None,
            private: false,
        };
        assert_eq!(parsed("run data"), Ok(Command::Run(expected)));
        assert_eq!(parsed("status"), Ok(Command::Status { rpc_port: 19332 }));
        assert_eq!(
            parsed("status --rpc-port 7"),
            Ok(Command::Status { rpc_port: 7 })
        );
        assert_eq!(parsed(""), Ok(Command::Help));
    }

    #[test]
    fn mistakes_are_named() {
        for (line, part) in [
            ("walk", "walk"),
            ("run", "directory"),
            ("run a b", "twice"),
            ("run a --listen", "--listen needs"),
            ("run a --listen --private", "--listen needs"),
            ("run a --listen example.org:1", "example.org"),
            ("run a --listen 1.2.3.4", "1.2.3.4"),
            ("run a --rpc-port 65536", "65536"),
            (
                "run a --rpc-port 1 --rpc-port 2",
                "--rpc-port is there twice",
            ),
            ("run a --announce 1.2.3.4:5", "--announce needs --listen"),
            ("run a --listen 0.0.0.0:1 --announce 0.0.0.0:1", "0.0.0.0:1"),
            ("run a --listen 0.0.0.0:1 --announce 1.2.3.4:0", "1.2.3.4:0"),
            (
                "run a --seed 1.2.3.4:5 --seed 1.2.3.4:5=ann",
                "1.2.3.4:5 is there twice",
            ),
            ("run a --seed 1.2.3.4:5=", "operator"),
            ("run a --seed 1.2.3.4:0", "1.2.3.4:0"),
            ("run a --seed 0.0.0.0:5", "0.0.0.0:5"),
            ("run a --private", "--private"),
            ("run a --peers 5", "--peers"),
            ("status a", "status does not know a"),
        ] {
            let error = parsed(line).unwrap_err();
            assert!(error.contains(part), "{line}: {error}");
        }
    }
}
