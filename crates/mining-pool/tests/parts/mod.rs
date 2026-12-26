//! What the tests with a real node share.

#![allow(dead_code)]

use crate::common::{created, owner, quick_rules, spend, target, Twist, FEE, NOW};
use core_types::codec::{Block, Transaction, Wire};
use core_types::Hash32;
use devnet::genesis::{genesis_block, GENESIS_ID};
use node::chain::ChainStore;
use node::fs::DirFs;
use node::index::MemoryIndex;
use node_rpc::client::call;
use node_rpc::hex::Hex;
use node_rpc::jsonrpc::Service;
use node_rpc::mining::solve;
use node_rpc::server::Server;
use node_rpc::service::Node;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Directories that are deleted at the end of a test.
pub struct Place(pub PathBuf);

impl Place {
    pub fn new(name: &str) -> Self {
        let name = format!("pqr-pool-{name}-{}", std::process::id());
        let place = std::env::temp_dir().join(name);
        std::fs::create_dir(&place).unwrap();
        Place(place)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The node's own block, with its proof of work.
pub fn mine_alone(node: SocketAddr) -> Block {
    let params = json!({ "locking_digest": Hex(owner()) });
    let template: Value = call(node, "getblocktemplate", params).unwrap();
    let mut bytes = serde_json::from_value::<Hex<Vec<u8>>>(template["block"].clone())
        .unwrap()
        .0;
    assert!(solve(&mut bytes, &target(&template), 100_000));
    Block::decode(&bytes).unwrap()
}

/// Puts eight payments of weight 262,232 each on the node's waiting list. Seven fit into a block.
pub fn fill(node: SocketAddr) {
    let mut coins = Vec::new();
    for _ in 0..(720 + 264) {
        let block = mine_alone(node);
        coins.extend(created(&block.txs.as_slice()[0]));
        let params = json!({ "block": Hex(block.encode()) });
        let _: Value = call(node, "submitblock", params).unwrap();
    }
    for part in coins[..264].chunks(33) {
        let tx: Transaction = spend(part, 20 * FEE, 1, Twist::default());
        let params = json!({ "transaction": Hex(tx.encode()) });
        let _: Value = call(node, "sendtransaction", params).unwrap();
    }
}

pub fn serve<S: Service + Send + 'static>(service: Arc<S>) -> SocketAddr {
    let server = Server::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let address = server.address().unwrap();
    std::thread::spawn(move || server.serve(service));
    address
}

pub fn start_node(place: &Path) -> SocketAddr {
    node_with(place, ticking)
}

pub fn node_with(place: &Path, clock: fn() -> u64) -> SocketAddr {
    std::fs::create_dir(place).unwrap();
    let genesis = genesis_block().unwrap();
    let (fs, index) = (DirFs::open(place).unwrap(), MemoryIndex::default());
    let store = ChainStore::open(fs, 1 << 24, index, quick_rules(), GENESIS_ID, &genesis);
    serve(Arc::new(Node::new(
        "regtest",
        GENESIS_ID,
        store.unwrap(),
        clock,
    )))
}

/// A second later at each look, so that no two jobs are of the same second.
pub fn ticking() -> u64 {
    static SECONDS: AtomicU64 = AtomicU64::new(0);
    NOW + SECONDS.fetch_add(1, Ordering::SeqCst)
}

/// Runs `pqr-pool mine` for `count` shares in the directory. Returns whether it succeeds, and what it
/// prints.
pub fn mine_program(
    pool: SocketAddr,
    node: SocketAddr,
    dir: &Path,
    payee: Hash32,
    count: usize,
) -> (bool, String, String) {
    let address = wallet::text::Address {
        network: wallet::keys::Network::Regtest,
        locking_digest: payee,
    };
    let ports = [pool, node].map(|at| at.port().to_string());
    let mut program = std::process::Command::new(env!("CARGO_BIN_EXE_pqr-pool"));
    program
        .args(["mine", &address.to_string(), &count.to_string()])
        .args(ports)
        .current_dir(dir);
    let out = program.output().unwrap();
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    (out.status.success(), text(out.stdout), text(out.stderr))
}
