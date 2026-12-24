//! The commands against a node of the local test network, through its real server: a restore on a
//! clean machine finds every coin (item T6 of the testnet work list), and a payment arrives.

use core_types::u256::U256;
use core_types::Hash32;
use devnet::genesis::{genesis_block, GENESIS_ID};
use devnet::rules::{regtest, StandInSpending};
use node::chain::ChainStore;
use node::fs::DirFs;
use node::index::MemoryIndex;
use node::rules::{signature_valid, Rules};
use node_rpc::client::call;
use node_rpc::hex::Hex;
use node_rpc::jsonrpc::{Params, RpcError, Service};
use node_rpc::mining::solve;
use node_rpc::server::Server;
use node_rpc::service::Node;
use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use wallet::file::to_hex;
use wallet::text::{coins_text, Address};

/// A directory for the test, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("pqr-restore-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        Dir(dir)
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

type TestNode = Node<DirFs, MemoryIndex, Rules<StandInSpending>>;

/// A node that takes no transactions.
struct Refusing(Arc<TestNode>);

impl Service for Refusing {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        if method == "sendtransaction" {
            return Err(RpcError::new(RpcError::TRANSACTION_REFUSED, "not today"));
        }
        self.0.call(method, params)
    }
}

/// Serves on a free port until the test ends.
fn serve<S: Service + Send + 'static>(service: Arc<S>) -> SocketAddr {
    let server = Server::bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let address = server.address().unwrap();
    std::thread::spawn(move || server.serve(service));
    address
}

fn new_node(dir: &Path) -> TestNode {
    std::fs::create_dir(dir).unwrap();
    let fs = DirFs::open(dir).unwrap();
    let (index, rules) = (MemoryIndex::default(), regtest(signature_valid));
    let genesis = genesis_block().unwrap();
    let store = ChainStore::open(fs, 1 << 24, index, rules, GENESIS_ID, &genesis).unwrap();
    Node::new("regtest", GENESIS_ID, store, || 1_798_070_400)
}

#[derive(Deserialize)]
struct Template {
    reward_atoms: u64,
    target: Hex<Hash32>,
    block: Hex<Vec<u8>>,
}

/// Mines one block and returns its reward.
fn mine(node: SocketAddr, payee: Hash32) -> u64 {
    let payee = json!({ "locking_digest": Hex(payee) });
    let mut template: Template = call(node, "getblocktemplate", payee).unwrap();
    let target = U256::from_be_bytes(&template.target.0);
    assert!(solve(&mut template.block.0, &target, 10_000));
    let block = json!({ "block": template.block });
    let submitted: Value = call(node, "submitblock", block).unwrap();
    assert_eq!(submitted["status"], "active");
    template.reward_atoms
}

type Run = fn(&[String], &mut dyn std::io::BufRead, &mut dyn std::io::Write) -> Result<(), String>;

fn run(program: Run, args: &[&str], input: &str) -> Result<String, String> {
    let args: Vec<String> = args.iter().map(|&arg| arg.to_owned()).collect();
    let mut output = Vec::new();
    program(&args, &mut input.as_bytes(), &mut output)?;
    Ok(String::from_utf8(output).unwrap())
}

const STRANGER: Hash32 = [0x33; 32];

#[test]
fn a_restored_wallet_finds_its_coins_and_pays() {
    let dir = Dir::new();
    let service = Arc::new(new_node(&dir.0.join("node")));
    let refusing = serve(Arc::new(Refusing(service.clone())));
    let node = serve(service);
    let offline = |args: &[&str], input: &str| run(wallet::cli::run, args, input).unwrap();
    let at = |node: SocketAddr, args: &[&str], input: &str| {
        let port = node.port().to_string();
        let args = [args, &["--port", &port]].concat();
        run(wallet_online::run, &args, input)
    };
    let online = |args: &[&str]| at(node, args, "").unwrap();
    let genesis = to_hex(&GENESIS_ID);
    let (lost, restored, other) = (dir.file("lost"), dir.file("restored"), dir.file("other"));
    for wallet in [&lost, &other] {
        let network = ["--network", "regtest", "--genesis", &genesis];
        offline(&[&["new", wallet][..], &network].concat(), "");
    }
    let address = |wallet: &str, options: &[&str]| -> String {
        let args = [&["address", wallet], options].concat();
        offline(&args, "").trim().to_owned()
    };

    // Coins on every branch of every scheme, at the ends of what is searched. Index 38 comes
    // before 19, without which it is out of reach.
    let mut coins = Vec::new();
    for options in [
        &["--index", "38", "--scheme", "sha2"][..],
        &["--index", "19", "--scheme", "sha2"],
        &["--index", "0", "--scheme", "sha2"],
        &["--index", "19", "--scheme", "sha2", "--change"],
        &["--index", "0"],
        &["--index", "1", "--change"],
    ] {
        let to: Address = address(&lost, options).parse().unwrap();
        coins.push(mine(node, to.locking_digest));
    }
    // Further than the usual search goes.
    let far = address(&other, &["--index", "20", "--scheme", "sha2"]);
    let far = mine(node, far.parse::<Address>().unwrap().locking_digest);
    // The coins of the blocks 1 to 4 can be spent in block 724.
    for _ in 8..=723 {
        mine(node, STRANGER);
    }

    // A clean machine knows the recovery text, the genesis ID and the node, and nothing else.
    let text = offline(&["backup", &lost], "");
    std::fs::remove_file(&lost).unwrap();
    offline(&["restore", &restored, "--genesis", &genesis], &text);
    let balance = |height: u32, [ready, mined, coming]: [&[u64]; 3]| {
        let total = |coins: &[u64]| {
            let atoms = coins_text(coins.iter().sum());
            format!("{atoms} in {} coin(s)", coins.len())
        };
        format!(
            "Height   {height}\nReady    {}\nMined    {}, less than 720 blocks ago\n\
             Coming   {}, in the next block\n",
            total(ready),
            total(mined),
            total(coming)
        )
    };
    assert_eq!(
        online(&["balance", &restored]),
        balance(723, [&coins[..4], &coins[4..], &[]])
    );

    let to = address(&other, &[]);
    let (first, second) = (dir.file("first"), dir.file("second"));
    let send = |node, amount: &str, out: &str| {
        let payment = ["send", &restored, &to, amount, "--fee", "0.00000007"];
        at(node, &[&payment[..], &["--out", out]].concat(), "yes\n")
    };
    let sent = send(node, "10.5", &first).unwrap();
    // It spends the two largest coins, which are the oldest ones.
    let change = coins[0] + coins[1] - 1_050_000_007;
    for line in [
        format!("Pays     10.50000000 PQR to {to}"),
        format!(
            "Change   {} back to this wallet, shake change key 2",
            coins_text(change)
        ),
        "Leaves   10.50000007 PQR in total, with 1 payment(s)".into(),
        "Type yes to sign: Signed.".into(),
    ] {
        assert!(sent.lines().any(|l| l == line), "{line}\n{sent}");
    }
    let text = std::fs::read_to_string(&first).unwrap();
    let transaction = json!({ "transaction": text.trim() });
    let known: Value = call(node, "sendtransaction", transaction).unwrap();
    let id = known["txid"].as_str().unwrap();
    let waiting = sent.lines().last().unwrap();
    assert_eq!(waiting, format!("Waiting for the next block: {id}"));
    // Submitting it again is harmless.
    assert_eq!(online(&["submit", &first]).trim(), waiting);

    // The next payment leaves out the coins that the first one spends. Its file helps after a
    // failure.
    let error = send(refusing, "11", &second).unwrap_err();
    assert!(error.contains("in no block: not today"), "{error}");
    assert!(error.contains(&format!("still in {second}")), "{error}");
    online(&["submit", &second]);
    let changes = [change, coins[2] + coins[3] - 1_100_000_007];
    assert_eq!(
        online(&["balance", &restored]),
        balance(723, [&[], &coins[4..], &changes])
    );

    mine(node, STRANGER);
    assert_eq!(
        online(&["balance", &other, "--gap", "21"]),
        balance(724, [&[1_050_000_000, 1_100_000_000], &[far], &[]])
    );
    // The node refuses a payment that is in a block. For the wallet it is paid.
    for _ in 0..2 {
        let paid = format!("Paid in block 724: {id}\n");
        assert_eq!(online(&["submit", &first]), paid);
        mine(node, STRANGER);
    }
    let next = online(&["receive", &other]);
    assert_eq!(next.trim(), address(&other, &["--index", "1"]));
}

#[test]
fn wrong_arguments_are_refused() {
    let dir = Dir(std::env::temp_dir().join(format!("pqr-online-{}", std::process::id())));
    std::fs::create_dir(&dir.0).unwrap();
    let wallet = dir.file("wallet");
    let new = ["new", &wallet, "--network", "regtest", "--genesis"];
    let genesis = to_hex(&GENESIS_ID);
    run(wallet::cli::run, &[&new[..], &[&genesis]].concat(), "").unwrap();
    let damaged = dir.file("damaged");
    std::fs::write(&damaged, "00ff\n").unwrap();
    let regtest = "rpqr1qqenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxvenxlfpl3f";
    let testnet = "tpqr1qqnpsdkxj7lshxm6knc3hx6p4prjghnahghgtxqvc26a640cdcls6f5ccdn";
    for (args, error) in [
        (&[][..], "pqr-wallet-online"),
        (&["spend"], "no command spend"),
        (&["balance", &wallet, "--port", "65536"], "--port needs"),
        // Nothing listens on port 1.
        (
            &["balance", &wallet, "--port", "1"],
            "the node cannot be used",
        ),
        (&["balance"], "exactly: the wallet file"),
        (&["balance", &wallet, "--gap", "19"], "--gap needs"),
        (&["send", &wallet, regtest, "1"], "--out is missing"),
        (
            &["send", &wallet, regtest, "--out", "x"],
            "exactly: the wallet file, the address",
        ),
        (
            &["send", &wallet, regtest, "1,5", "--out", "x"],
            "1,5 is not an amount",
        ),
        (
            &["send", &wallet, regtest, "1", "--out", "x", "--fee", "-1"],
            "-1 is not an amount",
        ),
        (
            &["send", &wallet, testnet, "1", "--out", "x"],
            "it belongs to another network",
        ),
        (&["submit", &wallet], "not hexadecimal"),
        (&["submit", &damaged], "is not a payment"),
    ] {
        let refusal = run(wallet_online::run, args, "").unwrap_err();
        assert!(refusal.contains(error), "{args:?}: {refusal}");
    }
}
