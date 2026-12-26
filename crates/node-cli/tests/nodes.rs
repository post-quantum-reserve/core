//! Runs the program itself, several times at once, and looks at it from outside: nodes find each
//! other, sync, go on after a crash or a stop, and agree after a split.

use core_types::codec::{
    txid, Amount, BaseTx, Block, BlockHeader, BoundedVec, OutPoint, Reader, SchemeId, Spend,
    Spendable, TxIn, TxOut, Wire,
};
use core_types::u256::U256;
use core_types::Hash32;
use devnet::genesis::GENESIS_ID;
use node::rules::sha3;
use node_rpc::client::{call, CallError};
use node_rpc::hex::Hex;
use node_rpc::mining::solve;
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use wallet::file::Wallet;
use wallet::keys::{Branch, KeyPath, Network, Seed};
use wallet::request::{SigningRequest, Source};

/// More than any step here takes. Only a failure waits this long.
const PATIENCE: Duration = Duration::from_secs(120);

/// Directories for nodes, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let number = COUNT.fetch_add(1, Ordering::Relaxed);
        let name = format!("pqr-node-{}-{number}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir(&dir).unwrap();
        Dir(dir)
    }

    fn of(&self, node: &str) -> PathBuf {
        self.0.join(node)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn program(dir: &Path, options: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pqr-node"));
    command.arg("run").arg(dir).args(options);
    command
}

/// What the program says when it does not start.
fn refusal(dir: &Path, options: &[&str]) -> String {
    let output = program(dir, options).output().unwrap();
    assert!(!output.status.success());
    String::from_utf8(output.stderr).unwrap()
}

struct Node {
    child: Child,
    rpc: SocketAddr,
    /// Where others connect.
    address: Option<SocketAddr>,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Node {
    fn start(dir: &Path, options: &[&str]) -> Node {
        // Port 0: the system chooses a free one.
        Node::watch(program(dir, &[options, &["--rpc-port", "0"]].concat()))
    }

    /// Starts this command and waits until the node says where it is.
    fn watch(mut command: Command) -> Node {
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut find = |start: &str| {
            let mut lines = lines.by_ref().map_while(Result::ok);
            let found = lines.find_map(|line| Some(line.strip_prefix(start)?.to_owned()));
            found.unwrap_or_else(|| panic!("the node did not say {start}"))
        };
        let rpc = find("Programs on this computer: ").parse().unwrap();
        let address = find("Other nodes: ").parse().ok();
        // Otherwise a full pipe would stop the node.
        std::thread::spawn(move || lines.map_while(Result::ok).for_each(drop));
        Node {
            child,
            rpc,
            address,
        }
    }

    fn call(&self, method: &str, params: Value) -> Value {
        call(self.rpc, method, params).unwrap()
    }

    fn height(&self) -> u64 {
        self.call("getchaininfo", json!({}))["height"]
            .as_u64()
            .unwrap()
    }

    fn tip(&self) -> Value {
        self.call("getchaininfo", json!({}))["tip"].take()
    }

    /// Mines blocks and returns them.
    fn mine(&self, count: usize, payee: &Hash32) -> Vec<Vec<u8>> {
        (0..count).map(|_| self.mine_one(payee).unwrap()).collect()
    }

    /// The error is that of the node, if it refuses the block or has ended.
    fn mine_one(&self, payee: &Hash32) -> Result<Vec<u8>, CallError> {
        #[derive(Deserialize)]
        struct Template {
            target: Hex<Hash32>,
            block: Hex<Vec<u8>>,
        }
        let params = json!({ "locking_digest": Hex(*payee) });
        let template: Template = call(self.rpc, "getblocktemplate", params)?;
        let mut block = template.block.0;
        let target = U256::from_be_bytes(&template.target.0);
        assert!(solve(&mut block, &target, 10_000));
        let answer: Value = call(self.rpc, "submitblock", json!({ "block": Hex(&block[..]) }))?;
        assert_eq!(answer["status"], "active");
        Ok(block)
    }

    /// Ends the node at once, as a power cut of the program would.
    fn kill(mut self) {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }

    /// Waits until the node has ended by itself, and returns its exit code and what it said then.
    fn end(mut self) -> (Option<i32>, String) {
        let start = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(start.elapsed() < PATIENCE, "the node goes on");
            std::thread::sleep(Duration::from_millis(50));
        };
        let mut error = String::new();
        let mut from = self.child.stderr.take().unwrap();
        from.read_to_string(&mut error).unwrap();
        (status.code(), error)
    }

    /// Asks the node to stop, and waits until it has.
    fn stop(mut self) -> ExitStatus {
        let id = self.child.id().to_string();
        let sent = Command::new("kill").args(["-TERM", &id]).status().unwrap();
        assert!(sent.success());
        self.child.wait().unwrap()
    }
}

fn until(what: &str, is_true: impl Fn() -> bool) {
    let start = Instant::now();
    while !is_true() {
        assert!(start.elapsed() < PATIENCE, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn agree(nodes: &[&Node]) {
    until("all have the same tip", || {
        nodes.windows(2).all(|pair| pair[0].tip() == pair[1].tip())
    });
}

const LISTEN: [&str; 2] = ["--listen", "127.0.0.1:0"];

#[test]
fn a_node_syncs_and_goes_on_after_a_crash_and_a_stop() {
    let dirs = Dir::new();
    let first = Node::start(&dirs.of("first"), &LISTEN);
    first.mine(30, &[1; 32]);
    let seed = first.address.unwrap().to_string();
    let with_seed = ["--seed", &seed];

    let second = Node::start(&dirs.of("second"), &with_seed);
    agree(&[&first, &second]);
    assert_eq!(second.height(), 30);
    until("the first sync has ended", || {
        let info = second.call("getnetworkinfo", json!({}));
        info["first_sync_done"] == true && info["synced"] == true
    });
    // New blocks go both ways.
    first.mine(1, &[1; 32]);
    agree(&[&first, &second]);
    second.mine(2, &[2; 32]);
    agree(&[&first, &second]);
    assert_eq!(first.height(), 33);
    let info = second.call("getnetworkinfo", json!({}));
    assert_eq!(info["best_header_height"], 33);
    assert_eq!(info["listening"], Value::Null);
    assert_eq!(info["last_failure"], Value::Null);
    assert!(info["connections"].as_u64().unwrap() > 0);

    second.kill();
    first.mine(20, &[1; 32]);
    let second = Node::start(&dirs.of("second"), &with_seed);
    // What it had is still there.
    assert!(second.height() >= 33);
    agree(&[&first, &second]);
    assert_eq!(second.height(), 53);

    assert!(second.stop().success());
    first.mine(1, &[1; 32]);
    // Without a seed, it knows the other one from the last run.
    let second = Node::start(&dirs.of("second"), &[]);
    agree(&[&first, &second]);
    assert_eq!(second.height(), 54);
}

/// Two nodes mine apart. When they meet, the chain with more work wins on both.
#[test]
fn nodes_agree_after_a_split() {
    let dirs = Dir::new();
    let long = Node::start(&dirs.of("long"), &LISTEN);
    let short = Node::start(&dirs.of("short"), &[]);
    let lost = short.mine(5, &[1; 32]);
    long.mine(8, &[2; 32]);
    assert_ne!(long.tip(), short.tip());
    assert!(short.stop().success());

    let seed = long.address.unwrap().to_string();
    let short = Node::start(&dirs.of("short"), &["--seed", &seed]);
    assert_eq!(short.height(), 5);
    agree(&[&long, &short]);
    assert_eq!(short.height(), 8);
    // The lost blocks are still stored, and can be sent again without harm.
    let again = short.call("submitblock", json!({ "block": Hex(&lost[4][..]) }));
    assert_eq!(again["status"], "side_branch");
    assert_eq!(short.height(), 8);
}

/// Two connected nodes have different blocks at the same height. One of them can be told to change, and
/// both go on together.
#[test]
fn a_node_can_be_told_which_block_wins_a_tie() {
    let dirs = Dir::new();
    let first = Node::start(&dirs.of("first"), &LISTEN);
    let second = Node::start(&dirs.of("second"), &[]);
    let theirs = first.mine(1, &[1; 32]);
    let ours = second.mine(1, &[2; 32]);
    assert!(second.stop().success());
    let seed = first.address.unwrap().to_string();
    let second = Node::start(&dirs.of("second"), &["--seed", &seed]);
    let own = second.tip();
    let submit = |block: &[u8], more: Value| {
        let mut params = json!({ "block": Hex(block) });
        params
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        second.call("submitblock", params)["status"].clone()
    };
    assert_eq!(submit(&theirs[0], json!({})), "side_branch");
    assert_eq!(
        submit(&theirs[0], json!({ "prefer": false })),
        "side_branch"
    );
    assert_eq!(second.tip(), own);
    assert_eq!(submit(&theirs[0], json!({ "prefer": true })), "active");
    assert_eq!(second.tip(), first.tip());
    // Each hears of the other's next block.
    first.mine(1, &[1; 32]);
    agree(&[&first, &second]);
    second.mine(1, &[2; 32]);
    agree(&[&first, &second]);
    assert_eq!(submit(&ours[0], json!({ "prefer": true })), "side_branch");
    assert_eq!(second.height(), 3);
}

/// Here the node that connects has the chain with more work. The other one does not ask it, and no
/// new block comes that would tell.
#[test]
fn a_node_that_connects_shows_its_chain() {
    let dirs = Dir::new();
    let short = Node::start(&dirs.of("short"), &LISTEN);
    let long = Node::start(&dirs.of("long"), &[]);
    short.mine(5, &[1; 32]);
    long.mine(8, &[2; 32]);
    assert!(long.stop().success());

    let seed = short.address.unwrap().to_string();
    let long = Node::start(&dirs.of("long"), &["--seed", &seed]);
    assert_eq!(long.height(), 8);
    agree(&[&long, &short]);
    assert_eq!(short.height(), 8);
}

/// The first sync ends when the seeds of all operators have answered (`docs/p2p-wire.md` §8). A
/// restart with a recent chain does not take their place, and once is enough.
#[test]
fn a_restart_does_not_end_the_first_sync() {
    let dirs = Dir::new();
    let one = Node::start(&dirs.of("one"), &LISTEN);
    one.mine(10, &[1; 32]);
    // It accepts connections and says nothing.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let seeds = [
        format!("{}=one", one.address.unwrap()),
        format!("{}=two", silent.local_addr().unwrap()),
    ];
    let options = ["--seed", &seeds[0], "--seed", &seeds[1]];
    let dir = dirs.of("node");
    let is_done = |node: &Node| node.call("getnetworkinfo", json!({}))["first_sync_done"] == true;
    let node = Node::start(&dir, &options);
    agree(&[&one, &node]);
    until("it has all blocks", || {
        node.call("getnetworkinfo", json!({}))["synced"] == true
    });
    assert!(!is_done(&node));
    node.kill();
    let node = Node::start(&dir, &options);
    assert_eq!(node.height(), 10);
    assert!(!is_done(&node));
    assert!(node.stop().success());

    // With an answer of every operator it ends, and the next start needs none.
    let node = Node::start(&dir, &options[..2]);
    until("the node remembers it", || dir.join("synced").exists());
    assert!(is_done(&node));
    assert!(node.stop().success());
    let node = Node::start(&dir, &options[2..]);
    assert!(is_done(&node));
}

/// The third node is told of the second one only by the first one, which then leaves.
#[test]
fn nodes_find_each_other_through_a_seed() {
    let dirs = Dir::new();
    let seed = Node::start(&dirs.of("seed"), &LISTEN);
    let seeds = ["--seed", &seed.address.unwrap().to_string()];
    // A free port, which is known before the start.
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = free.local_addr().unwrap().to_string();
    drop(free);
    let options = [&seeds[..], &["--listen", &at, "--announce", &at]].concat();
    let second = Node::start(&dirs.of("second"), &options);
    let third = Node::start(&dirs.of("third"), &seeds);
    let connections = |node: &Node| node.call("getnetworkinfo", json!({}))["connections"].as_u64();
    until("the third node knows the second", || {
        connections(&third) >= Some(2)
    });
    seed.kill();
    until("the seed is gone", || connections(&third) == Some(1));
    second.mine(3, &[1; 32]);
    agree(&[&second, &third]);
    assert_eq!(third.height(), 3);
}

/// A payment with real signatures goes from one node to the miner at the other one, and a payment
/// that waits is still there after a restart.
#[test]
fn payments_reach_the_other_node_and_survive_a_restart() {
    let path = KeyPath {
        scheme: SchemeId::Sha2_128s,
        branch: Branch::Receive,
        index: 0,
    };
    let wallet = Wallet {
        network: Network::Regtest,
        genesis_id: GENESIS_ID,
        seed: Seed::from_bytes(&[7; 32]),
    };
    let owner = wallet.key(&path).locking_digest();
    // Pays the first output of the block's coinbase back to the owner.
    let pay = |block: &[u8]| {
        let block = Block::decode(block).unwrap();
        let base = block.txs.as_slice()[0].base();
        let BaseTx::Coinbase(coinbase) = base else {
            panic!("no coinbase");
        };
        let TxOut::Spendable(spent) = coinbase.outputs()[0] else {
            panic!("a burn");
        };
        let prevout = OutPoint {
            txid: txid(&sha3, base),
            vout: 0,
        };
        let output = Spendable {
            amount: Amount::new(spent.amount.get() - 10_000).unwrap(),
            locking_digest: owner,
        };
        let input = TxIn {
            prevout,
            min_input_age_blocks: 0,
        };
        let request = SigningRequest {
            genesis_id: GENESIS_ID,
            spend: Spend {
                min_spend_height: 0,
                inputs: BoundedVec::new(vec![input]).unwrap(),
                outputs: BoundedVec::new(vec![TxOut::Spendable(output)]).unwrap(),
            },
            sources: BoundedVec::new(vec![Source { spent, path }]).unwrap(),
            change: BoundedVec::new(vec![]).unwrap(),
        };
        let tx = request.review(&wallet).unwrap().sign().unwrap();
        json!({ "transaction": Hex(&tx.encode()[..]) })
    };
    let pending = |node: &Node| node.call("getchaininfo", json!({}))["pending_transactions"].take();

    let dirs = Dir::new();
    let miner = Node::start(&dirs.of("miner"), &LISTEN);
    // A coinbase can be spent after 720 blocks.
    let blocks = miner.mine(721, &owner);
    let seed = miner.address.unwrap().to_string();
    let shop = Node::start(&dirs.of("shop"), &["--seed", &seed]);
    agree(&[&miner, &shop]);

    let first = pay(&blocks[0]);
    let sent = shop.call("sendtransaction", first.clone());
    assert_eq!(sent["fee_atoms"], 10_000);
    // Once more does no harm.
    assert_eq!(shop.call("sendtransaction", first), sent);
    until("the miner has the payment", || pending(&miner) == 1);
    let mined = &miner.mine(1, &[1; 32])[0];
    assert_eq!(Block::decode(mined).unwrap().txs.as_slice().len(), 2);
    agree(&[&miner, &shop]);
    assert_eq!(pending(&shop), 0);

    // This payment has nobody to go to. After the restart no program asks the node for anything.
    assert!(miner.stop().success());
    shop.call("sendtransaction", pay(&blocks[1]));
    shop.kill();
    let miner = Node::start(&dirs.of("miner"), &LISTEN);
    let seed = miner.address.unwrap().to_string();
    let shop = Node::start(&dirs.of("shop"), &["--seed", &seed]);
    until("the miner has the second payment", || pending(&miner) == 1);
    assert_eq!(pending(&shop), 1);
}

/// A limit on the size of files stands for a full disk. The program must not go on with a store that
/// refuses every block, and it must tell a service manager to start it again.
#[cfg(unix)]
#[test]
fn a_node_that_cannot_write_a_block_ends() {
    let dirs = Dir::new();
    let dir = dirs.of("node");
    let mut limited = Command::new("sh");
    // 512-byte or 1,024-byte units. Without the trap the system would kill the program.
    let limit = "trap '' XFSZ; ulimit -f 800; exec \"$0\" \"$@\"";
    limited.args(["-c", limit, env!("CARGO_BIN_EXE_pqr-node"), "run"]);
    limited.arg(&dir).args(["--rpc-port", "0"]);
    let node = Node::watch(limited);
    // Mines until the node refuses a block or is gone.
    let mined = (0..20_000)
        .take_while(|_| node.mine_one(&[1; 32]).is_ok())
        .count();
    assert!((1..20_000).contains(&mined), "{mined}");
    let (code, error) = node.end();
    assert_eq!(code, Some(1), "{error}");
    assert!(error.contains("cannot go on"), "{error}");

    // With room again it has all blocks that it accepted, and goes on.
    let node = Node::start(&dir, &[]);
    assert!(node.height() >= mined as u64);
    node.mine(1, &[1; 32]);
}

#[test]
fn what_a_node_refuses() {
    let dirs = Dir::new();
    let dir = dirs.of("node");
    let node = Node::start(&dir, &LISTEN);
    let error = refusal(&dir, &["--rpc-port", "0"]);
    assert!(error.contains("in use"), "{error}");
    // A port in use stops the start before it touches the directory.
    let (rpc, other) = (node.rpc.port().to_string(), dirs.of("other"));
    let listen = node.address.unwrap().to_string();
    for (options, port) in [
        (vec!["--rpc-port", &rpc], &rpc),
        (vec!["--rpc-port", "0", "--listen", &listen], &listen),
    ] {
        let error = refusal(&other, &options);
        assert!(error.contains(port.as_str()), "{error}");
        assert!(!other.exists());
    }

    // Blocks that are none, or come too early.
    let status = |block: &[u8]| node.call("submitblock", json!({ "block": Hex(block) }));
    assert_eq!(status(&[1; 20])["status"], "invalid");
    let mut block = node.mine(1, &[1; 32]).remove(0);
    let mut header = BlockHeader::read(&mut Reader::new(&block)).unwrap();
    header.prev_hash = [9; 32];
    block.splice(..144, header.encode());
    assert_eq!(status(&block)["status"], "unknown_parent");
    let error = call::<Value>(node.rpc, "getnetworkinfo", json!({ "a": 1 })).unwrap_err();
    assert!(error.to_string().contains("-32602"), "{error}");

    // The directory of one network does not serve another.
    let tip = node.tip();
    assert!(node.stop().success());
    let answer = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../devnet/tests/fixtures/launch_ready.json"
    );
    let error = refusal(&dir, &["--rpc-port", "0", "--launch", answer]);
    assert!(error.contains("genesis"), "{error}");
    let node = Node::start(&dir, &[]);
    assert_eq!(node.tip(), tip);
}

/// A rehearsed launch, whose nodes have private addresses here.
#[test]
fn a_rehearsed_launch() {
    let dirs = Dir::new();
    let answer = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../devnet/tests/fixtures/launch_ready.json"
    );
    let node = Node::start(&dirs.of("node"), &["--launch", answer, "--private"]);
    let answer: Value = serde_json::from_str(&std::fs::read_to_string(answer).unwrap()).unwrap();
    let id = &answer["genesis"]["expected_genesis_id"];
    assert_eq!(&node.tip(), id);
    assert_eq!(&node.call("getchainspec", json!({}))["genesis_id"], id);
    assert!(node.stop().success());
}
