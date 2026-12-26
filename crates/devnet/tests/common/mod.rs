//! A node of the local test network inside the test, called without a connection.
#![allow(dead_code)] // No test file uses all of this.

use core_types::codec::{
    single_sig_locking_digest, txid, Amount, BaseTx, BoundedVec, Burn, BurnAmount, InputWitness,
    OutPoint, SchemeId, SighashPreimage, Spend, SpendDigests, Spendable, Transaction, TxIn, TxOut,
    Wire, SIGNATURE_BYTES,
};
use core_types::u256::U256;
use core_types::Hash32;
use devnet::genesis::{genesis_block, GENESIS_ID};
use devnet::rules::regtest;
use node::chain::ChainStore;
use node::fs::DirFs;
use node::index::MemoryIndex;
use node::rules::{sha3, Rules};
use node::spending::Spending;
use node::template::TemplateRules;
use node_rpc::hex::{decode, encode};
use node_rpc::jsonrpc::handle;
use node_rpc::mining::solve;
use node_rpc::service::Node;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// Midnight on 2026-12-24. The chain's clock stands still, and block times follow the median.
pub const NOW: u64 = 1_798_070_400;

/// Enough for a payment of up to two inputs and three outputs at the lowest rate.
pub const FEE: u64 = 20_000;

pub struct TestNode<R = Rules<Spending>> {
    node: Node<DirFs, MemoryIndex, R>,
    clock: fn() -> u64,
    dir: Dir,
}

/// A directory that goes when this is dropped.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Rules whose signatures are hashes that anybody can make, because real ones take a second.
pub fn quick_rules() -> Rules<Spending> {
    regtest(Spending::with_test_signatures(
        |_, public, message, signature| *signature == quick_signature(public, message),
    ))
}

pub fn quick_signature(public: &[u8; 32], message: &Hash32) -> [u8; SIGNATURE_BYTES] {
    let hash = sha3(0xff, &[public.as_slice(), message].concat());
    std::array::from_fn(|i| hash[i % 32])
}

pub const SCHEME: SchemeId = SchemeId::Sha2_128s;

pub fn target(template: &Value) -> U256 {
    let target = decode(template["target"].as_str().unwrap()).unwrap();
    U256::from_be_bytes(&target.try_into().unwrap())
}

impl TestNode {
    pub fn new(name: &str) -> Self {
        TestNode::with(name, quick_rules(), || NOW)
    }
}

impl<R: TemplateRules + Send> TestNode<R> {
    pub fn with(name: &str, rules: R, clock: fn() -> u64) -> Self {
        let dir = std::env::temp_dir().join(format!("pqr-devnet-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        TestNode::open(Dir(dir), rules, clock)
    }

    fn open(dir: Dir, rules: R, clock: fn() -> u64) -> Self {
        let fs = DirFs::open(&dir.0).unwrap();
        let index = MemoryIndex::default();
        let genesis = genesis_block().unwrap();
        let store = ChainStore::open(fs, 1 << 24, index, rules, GENESIS_ID, &genesis).unwrap();
        let node = Node::new("regtest", GENESIS_ID, store, clock);
        let node = node.keep_waiting_in(dir.0.join("waiting")).unwrap();
        TestNode { node, clock, dir }
    }

    /// Its file of waiting payments.
    pub fn file(&self) -> PathBuf {
        self.dir.0.join("waiting")
    }

    /// Stops the node, lets `change` have its file of waiting payments, and starts it again.
    pub fn restart(self, rules: R, change: impl FnOnce(&Path)) -> Self {
        let TestNode { node, clock, dir } = self;
        drop(node);
        change(&dir.0.join("waiting"));
        TestNode::open(dir, rules, clock)
    }

    /// The result, or the error's code and message.
    pub fn try_call(&self, method: &str, params: Value) -> Result<Value, (i64, String)> {
        let call = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
        let answer = handle(&self.node, call.to_string().as_bytes());
        let mut answer: Value = serde_json::from_slice(&answer).unwrap();
        match answer.get("error") {
            Some(e) => Err((
                e["code"].as_i64().unwrap(),
                e["message"].as_str().unwrap().to_owned(),
            )),
            None => Ok(answer["result"].take()),
        }
    }

    pub fn call(&self, method: &str, params: Value) -> Value {
        self.try_call(method, params).unwrap()
    }

    /// A template with its nonce filled in, and the template as the node gave it.
    pub fn mine(&self, payee: &Hash32) -> (Vec<u8>, Value) {
        let params = json!({ "locking_digest": encode(payee) });
        let template = self.call("getblocktemplate", params);
        let mut block = decode(template["block"].as_str().unwrap()).unwrap();
        assert!(solve(&mut block, &target(&template), 10_000));
        (block, template)
    }

    pub fn submit(&self, block: &[u8]) -> String {
        let answer = self.call("submitblock", json!({ "block": encode(block) }));
        answer["status"].as_str().unwrap().to_owned()
    }

    /// Whether the node accepts the transaction for its next block.
    pub fn send(&self, tx: &Transaction) -> bool {
        let params = json!({ "transaction": encode(&tx.encode()) });
        match self.try_call("sendtransaction", params) {
            Ok(_) => true,
            Err((-32002, _)) => false,
            Err(e) => panic!("{e:?}"),
        }
    }

    /// Mines blocks onto the active chain and returns them.
    pub fn grow(&self, payee: &Hash32, count: usize) -> Vec<Vec<u8>> {
        let blocks = (0..count).map(|_| {
            let (block, _) = self.mine(payee);
            assert_eq!(self.submit(&block), "active");
            block
        });
        blocks.collect()
    }
}

const PUBLIC: [u8; 32] = [0x55; 32];

pub fn owner() -> Hash32 {
    single_sig_locking_digest(&sha3, SCHEME, &PUBLIC)
}

/// An output of the test's one key.
#[derive(Debug, Clone, Copy)]
pub struct Coin {
    pub at: OutPoint,
    pub atoms: u64,
}

/// What a transaction does wrong, if anything.
#[derive(Debug, Clone, Copy, Default)]
pub struct Twist {
    pub min_spend_height: u64,
    pub min_input_age: u32,
    /// The outputs pay more than the inputs hold.
    pub too_much: bool,
    pub bad_signature: bool,
    pub two_burns: bool,
    /// Another key signs, correctly, for coins that are not its own.
    pub stranger: bool,
}

/// Spends `coins` with a fee of `fee` and `parts` equal outputs to the same key, and a burn.
pub fn spend(coins: &[Coin], fee: u64, parts: u64, twist: Twist) -> Transaction {
    let total: u64 = coins.iter().map(|coin| coin.atoms).sum();
    let left = if twist.too_much {
        total + 1
    } else {
        total - fee
    };
    let output = |atoms| Spendable {
        amount: Amount::new(atoms).unwrap(),
        locking_digest: owner(),
    };
    let mut outputs: Vec<_> = (1..parts).map(|_| output(left / parts)).collect();
    outputs.push(output(left - left / parts * (parts - 1)));
    let mut outputs: Vec<_> = outputs.into_iter().map(TxOut::Spendable).collect();
    let burn = TxOut::BurnData(Burn {
        amount: BurnAmount::new(0).unwrap(),
        payload: BoundedVec::new(b"test".to_vec()).unwrap(),
    });
    outputs.extend(vec![burn; 1 + usize::from(twist.two_burns)]);
    let public = if twist.stranger { [0x66; 32] } else { PUBLIC };
    let inputs = coins.iter().map(|coin| TxIn {
        prevout: coin.at,
        min_input_age_blocks: twist.min_input_age,
    });
    let spend = Spend {
        min_spend_height: twist.min_spend_height,
        inputs: BoundedVec::new(inputs.collect()).unwrap(),
        outputs: BoundedVec::new(outputs).unwrap(),
    };
    let spent: Vec<_> = coins.iter().map(|coin| output(coin.atoms)).collect();
    let digests = SpendDigests::compute(&sha3, &spend, &spent).unwrap();
    let witness = (0..coins.len() as u32).map(|input_index| {
        let message = SighashPreimage {
            genesis_id: GENESIS_ID,
            min_spend_height: spend.min_spend_height,
            digests,
            total_input_atoms: total,
            fee_atoms: total.saturating_sub(left),
            input_index,
            scheme: SCHEME,
        }
        .message(&sha3);
        let mut signature = Box::new(quick_signature(&public, &message));
        signature[0] ^= u8::from(twist.bad_signature);
        InputWitness {
            scheme: SCHEME,
            pubkey: public,
            signature,
        }
    });
    let witness = BoundedVec::new(witness.collect()).unwrap();
    Transaction::new(BaseTx::Spend(spend), witness).unwrap()
}

pub fn created(tx: &Transaction) -> Vec<Coin> {
    let outputs = match tx.base() {
        BaseTx::Coinbase(coinbase) => coinbase.outputs(),
        BaseTx::Spend(spend) => spend.outputs.as_slice(),
    };
    let txid = txid(&sha3, tx.base());
    let coins = (0..)
        .zip(outputs)
        .filter_map(|(vout, output)| match output {
            TxOut::Spendable(output) => Some(Coin {
                at: OutPoint { txid, vout },
                atoms: output.amount.get(),
            }),
            TxOut::BurnData(_) => None,
        });
    coins.collect()
}
