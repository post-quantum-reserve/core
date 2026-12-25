//! Wrong payments and coinbases, sent to a node as a wallet and a miner would.

mod common;

use common::{created, owner, spend, TestNode, Twist, FEE};
use core_types::codec::{
    tx_merkle_root, txid, witness_commitment_root, wtxid, Amount, BaseTx, Block, BoundedVec,
    Coinbase, Spendable, Transaction, TxOut, Wire,
};
use node::rules::sha3;
use node_rpc::hex::encode;
use node_rpc::mining::solve;
use serde_json::json;

#[test]
fn false_payments() {
    let node = TestNode::new("payments");
    let blocks = node.grow(&owner(), 720);
    let coin = created(&Block::decode(&blocks[0]).unwrap().txs.as_slice()[0])[0];
    let sound = Twist::default();
    // Not for its fee or another limit of this node.
    let invalid = (-32002, "it is not valid in the next block".to_owned());
    let refusal = |tx: &Transaction| {
        let params = json!({ "transaction": encode(&tx.encode()) });
        node.try_call("sendtransaction", params).unwrap_err()
    };
    for (what, twist) in [
        (
            "two burns",
            Twist {
                two_burns: true,
                ..sound
            },
        ),
        (
            "another owner",
            Twist {
                stranger: true,
                ..sound
            },
        ),
        (
            "a bad signature",
            Twist {
                bad_signature: true,
                ..sound
            },
        ),
        (
            "one atom too much",
            Twist {
                too_much: true,
                ..sound
            },
        ),
    ] {
        assert_eq!(refusal(&spend(&[coin], FEE, 1, twist)), invalid, "{what}");
    }
    let twice = refusal(&spend(&[coin, coin], FEE, 1, sound));
    assert_eq!(twice, invalid, "one coin twice");
    assert!(node.send(&spend(&[coin], FEE, 1, sound)));
}

/// A block whose coinbase claims `extra` atoms more than the template's, or has another height.
fn with_coinbase(node: &TestNode, extra: u64, height: u64) -> Vec<u8> {
    let (block, template) = node.mine(&owner());
    let mut block = Block::decode(&block).unwrap();
    let atoms = template["reward_atoms"].as_u64().unwrap() + extra;
    let outputs = vec![TxOut::Spendable(Spendable {
        amount: Amount::new(atoms).unwrap(),
        locking_digest: owner(),
    })];
    let (tag, outputs) = (BoundedVec::new(vec![]), BoundedVec::new(outputs));
    let coinbase = Coinbase::new(height, tag.unwrap(), outputs.unwrap()).unwrap();
    let witness = BoundedVec::new(vec![]).unwrap();
    let tx = Transaction::new(BaseTx::Coinbase(coinbase), witness).unwrap();
    let hash = &sha3;
    block.header.tx_merkle_root = tx_merkle_root(hash, &[txid(hash, tx.base())]).unwrap();
    block.header.witness_commitment_root =
        witness_commitment_root(hash, &[wtxid(hash, &tx)]).unwrap();
    block.txs = BoundedVec::new(vec![tx]).unwrap();
    let mut bytes = block.encode();
    let target = common::target(&template);
    assert!(solve(&mut bytes, &target, 10_000));
    bytes
}

#[test]
fn false_coinbases() {
    let node = TestNode::new("coinbases");
    for (extra, height, status) in [(1, 1, "invalid"), (0, 2, "invalid"), (0, 1, "active")] {
        let block = with_coinbase(&node, extra, height);
        assert_eq!(node.submit(&block), status, "{extra} {height}");
    }
}
