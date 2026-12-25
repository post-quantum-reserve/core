//! A payment from the wallet's key to a mined block, with real signatures.

mod common;

use common::{TestNode, NOW};
use core_types::codec::{
    Amount, BaseTx, Block, BoundedVec, OutPoint, SchemeId, Spend, Spendable, TxIn, TxOut, Wire,
};
use devnet::genesis::GENESIS_ID;
use devnet::rules::regtest;
use node::rules::sha3;
use node::spending::Spending;
use node_rpc::hex::encode;
use serde_json::json;
use wallet::file::Wallet;
use wallet::keys::{Branch, KeyPath, Network, Seed};
use wallet::request::{SigningRequest, Source};

const MINED: KeyPath = KeyPath {
    scheme: SchemeId::Shake128s,
    branch: Branch::Receive,
    index: 0,
};
const PAID: KeyPath = KeyPath {
    scheme: SchemeId::Sha2_128s,
    ..MINED
};

fn wallet(genesis_id: [u8; 32]) -> Wallet {
    Wallet {
        network: Network::Regtest,
        genesis_id,
        seed: Seed::from_bytes(&[7; 32]),
    }
}

/// Signs a payment of everything in `coin` but `fee` to the key at `to`.
fn pay(
    genesis_id: [u8; 32],
    (at, coin): (OutPoint, Spendable),
    from: KeyPath,
    fee: u64,
    to: KeyPath,
) -> String {
    let wallet = wallet(genesis_id);
    let request = SigningRequest {
        genesis_id,
        spend: Spend {
            min_spend_height: 0,
            inputs: BoundedVec::new(vec![TxIn {
                prevout: at,
                min_input_age_blocks: 0,
            }])
            .unwrap(),
            outputs: BoundedVec::new(vec![TxOut::Spendable(Spendable {
                amount: Amount::new(coin.amount.get() - fee).unwrap(),
                locking_digest: wallet.key(&to).locking_digest(),
            })])
            .unwrap(),
        },
        sources: BoundedVec::new(vec![Source {
            spent: coin,
            path: from,
        }])
        .unwrap(),
        change: BoundedVec::new(vec![]).unwrap(),
    };
    let tx = request.review(&wallet).unwrap().sign().unwrap();
    encode(&tx.encode())
}

fn output(block: &[u8], tx: usize) -> (OutPoint, Spendable) {
    let block = Block::decode(block).unwrap();
    let base = block.txs.as_slice()[tx].base();
    let outputs = match base {
        BaseTx::Coinbase(coinbase) => coinbase.outputs(),
        BaseTx::Spend(spend) => spend.outputs.as_slice(),
    };
    let TxOut::Spendable(output) = outputs[0] else {
        panic!("a burn")
    };
    let txid = core_types::codec::txid(&sha3, base);
    (OutPoint { txid, vout: 0 }, output)
}

#[test]
fn both_signature_schemes_pay() {
    let node = TestNode::with("wallet", regtest(Spending::REAL), || NOW);
    let owner = wallet(GENESIS_ID).key(&MINED).locking_digest();
    let blocks = node.grow(&owner, 720);
    let send =
        |transaction| node.try_call("sendtransaction", json!({ "transaction": transaction }));

    let mined = output(&blocks[0], 0);
    let other_chain = pay([9; 32], mined, MINED, 10_000, PAID);
    assert_eq!(send(other_chain).unwrap_err().0, -32002);
    let sent = send(pay(GENESIS_ID, mined, MINED, 10_000, PAID)).unwrap();
    assert_eq!(sent["fee_atoms"], 10_000);

    let (block, template) = node.mine(&owner);
    assert_eq!(template["fee_atoms"], 10_000);
    assert_eq!(node.submit(&block), "active");
    let paid = output(&block, 1);
    assert_eq!(sent["txid"], encode(&paid.0.txid));
    assert_eq!(paid.1.amount.get(), 798_539_509 - 10_000);

    // The coin with the other scheme can be spent in the next block.
    send(pay(GENESIS_ID, paid, PAID, 9_000, MINED)).unwrap();
    assert_eq!(node.submit(&node.mine(&owner).0), "active");
}
