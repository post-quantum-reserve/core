//! Item T1 of the testnet work list: whatever transactions arrive and however the chain changes,
//! a template is a valid block except for its proof of work.

mod common;

use common::{created, owner, quick_rules, spend, TestNode, Twist};
use core_types::codec::{Block, Transaction, Wire};
use core_types::emission::subsidy_at_height;
use core_types::Hash32;
use devnet::rules::StandInSpending;
use node::chain::Coins;
use node::error::StoreError;
use node::rules::{Rules, SpendRules};
use node_rpc::hex::encode;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// A small generator (SplitMix64), so that a failure can be repeated.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }
}

/// Two nodes share the start of a chain and then mostly mine apart, so that the shorter branch is
/// given up again and again. Any coin of any branch is spent at any time.
#[test]
fn every_template_is_a_valid_block() {
    let nodes = [TestNode::new("left"), TestNode::new("right")];
    let mut coins = Vec::new();
    // A coinbase can be spent 720 blocks later.
    for block in nodes[0].grow(&owner(), 730) {
        assert_eq!(nodes[1].submit(&block), "active");
        coins.extend(created(&Block::decode(&block).unwrap().txs.as_slice()[0]));
    }

    let mut random = Random(1);
    let mut seen = BTreeMap::<&str, usize>::new();
    let mut count = |what: &'static str| *seen.entry(what).or_default() += 1;
    let mut unknown: [Vec<Vec<u8>>; 2] = [vec![], vec![]];
    for _ in 0..1200 {
        let at = random.below(2);
        let node = &nodes[at];
        match random.below(10) {
            0..=6 => {
                let height = node.call("getchaininfo", json!({}))["height"]
                    .as_u64()
                    .unwrap();
                let inputs = 1 + random.below(2);
                let first = match random.below(4) {
                    0 => random.below(coins.len()),          // often too young
                    1 => random.below(60),                   // old enough soon
                    _ => coins.len() - 1 - random.below(15), // often of a pending payment
                };
                let chosen: Vec<_> = coins[first..].iter().take(inputs).copied().collect();
                let mut twist = Twist::default();
                let (kept, refused) = match random.below(8) {
                    0 => {
                        twist.min_spend_height = height + random.below(4) as u64;
                        ("height lock met", "height lock not met")
                    }
                    1 => {
                        twist.min_input_age = random.below(12) as u32;
                        ("age lock met", "age lock not met")
                    }
                    2 => {
                        twist.too_much = true;
                        ("", "too much")
                    }
                    3 => {
                        twist.bad_signature = true;
                        ("", "bad signature")
                    }
                    _ => ("plain", ""),
                };
                let total: u64 = chosen.iter().map(|coin| coin.atoms).sum();
                let fee = random.below(1000) as u64;
                if total < fee + 10 {
                    continue;
                }
                let parts = 1 + random.below(3) as u64;
                let tx = spend(&chosen, fee, parts, twist);
                if node.send(&tx) {
                    count(kept);
                    coins.extend(created(&tx));
                } else {
                    // Was it refused for what is wrong with it, or for its coins?
                    let sound = spend(&chosen, fee, parts, Twist::default());
                    if !refused.is_empty() && node.send(&sound) {
                        count(refused);
                        coins.extend(created(&sound));
                    } else {
                        count("coins missing, spent or too young");
                    }
                }
            }
            7 | 8 => {
                let (block, template) = node.mine(&owner());
                let txs = Block::decode(&block).unwrap().txs;
                let info = node.call("getchaininfo", json!({}));
                let pending = info["pending_transactions"].as_u64().unwrap() as usize;
                assert_eq!(txs.as_slice().len(), pending + 1, "no transaction is lost");
                let fees = template["fee_atoms"].as_u64().unwrap();
                if fees > 0 {
                    count("template with fees");
                }
                let reward = subsidy_at_height(template["height"].as_u64().unwrap()) + fees;
                assert_eq!(template["reward_atoms"], reward);
                assert_eq!(created(&txs.as_slice()[0])[0].atoms, reward);
                // This is the check: the node takes its own template as the new tip.
                assert_eq!(node.submit(&block), "active");
                unknown[1 - at].push(block);
            }
            _ => {
                // The other node's blocks arrive, and may take over.
                for block in std::mem::take(&mut unknown[at]) {
                    match node.submit(&block).as_str() {
                        "active" => count("active block of the other node"),
                        "side_branch" => count("side branch"),
                        status => panic!("{status}"),
                    }
                }
            }
        }
    }
    for (what, least) in [
        ("plain", 100),
        ("height lock met", 10),
        ("height lock not met", 10),
        ("age lock met", 10),
        ("age lock not met", 10),
        ("too much", 10),
        ("bad signature", 10),
        ("coins missing, spent or too young", 100),
        ("template with fees", 50),
        ("side branch", 50),
        ("active block of the other node", 50),
    ] {
        assert!(seen.get(what) >= Some(&least), "{what}: {seen:?}");
    }
    assert_eq!(seen.get(""), None, "a wrong payment was accepted");
    println!("{seen:?}");
}

/// Pending transactions leave when a block of another miner spends the same coin, and only those.
#[test]
fn a_new_tip_drops_what_is_not_valid_any_more() {
    let (a, b) = (TestNode::new("drop-a"), TestNode::new("drop-b"));
    let blocks = a.grow(&owner(), 730);
    for block in &blocks {
        assert_eq!(b.submit(block), "active");
    }
    let coin = |i: usize| created(&Block::decode(&blocks[i]).unwrap().txs.as_slice()[0])[0];
    let pending =
        |node: &TestNode| node.call("getchaininfo", json!({}))["pending_transactions"].clone();
    let listed = |node: &TestNode| node.call("getpending", json!({}))["transactions"].clone();
    let texts =
        |txs: &[&Transaction]| json!(txs.iter().map(|t| encode(&t.encode())).collect::<Vec<_>>());

    let first = spend(&[coin(0)], 100, 1, Twist::default());
    let child = spend(&created(&first), 100, 1, Twist::default());
    let others: Vec<_> = (1..10)
        .map(|i| spend(&[coin(i)], 100, 1, Twist::default()))
        .collect();
    assert!(!a.send(&child), "its input does not exist yet");
    for tx in [&first, &child, &first].into_iter().chain(&others) {
        assert!(a.send(tx));
    }
    assert_eq!(pending(&a), 2 + 9);
    let others: Vec<_> = others.iter().collect();
    assert_eq!(
        listed(&a),
        texts(&[&[&first, &child][..], &others].concat())
    );
    assert!(b.send(&spend(&[coin(0)], 200, 1, Twist::default())));
    let (block, _) = b.mine(&owner());
    assert_eq!(b.submit(&block), "active");
    assert_eq!(a.submit(&block), "active");
    assert_eq!(listed(&a), texts(&others));
    assert_eq!(pending(&a), 9);
    assert_eq!(a.mine(&owner()).1["fee_atoms"], 900);
}

/// The coin of block 1 is 720 blocks old in block 721.
#[test]
fn coins_have_their_required_age() {
    let node = TestNode::new("mature");
    let blocks = node.grow(&owner(), 719);
    let coin = created(&Block::decode(&blocks[0]).unwrap().txs.as_slice()[0])[0];
    let aged = |min_input_age| {
        let twist = Twist {
            min_input_age,
            ..Twist::default()
        };
        spend(&[coin], 1, 1, twist)
    };
    assert!(!node.send(&aged(0)), "a coinbase needs 720 blocks");
    node.grow(&owner(), 1);
    assert!(!node.send(&aged(721)));
    assert!(node.send(&aged(720)));
}

/// A transaction with 265 inputs has 265 × (40 + 7,890) + 78 bytes, so two of 132 inputs and
/// their outputs fill the block and a third does not fit.
#[test]
fn a_full_block_takes_no_more() {
    let node = TestNode::new("full");
    let mut coins = Vec::new();
    for block in node.grow(&owner(), 720 + 264) {
        coins.extend(created(&Block::decode(&block).unwrap().txs.as_slice()[0]));
    }
    for part in [&coins[..132], &coins[132..263]] {
        assert!(node.send(&spend(part, 5, 1, Twist::default())));
    }
    let params = |tx: &Transaction| json!({ "transaction": encode(&tx.encode()) });
    let one_more = spend(&coins[263..264], 5, 1, Twist::default());
    // 263 × 7,930 + 2 × (90 + 471) + 671 is 2,086,... : there is room for one more input.
    assert!(node.send(&one_more));
    let tx = spend(&coins[200..201], 5, 1, Twist::default());
    let error = node.try_call("sendtransaction", params(&tx)).unwrap_err();
    assert_eq!(error, (-32002, "the next block is full".to_owned()));
    let (block, template) = node.mine(&owner());
    assert_eq!(template["fee_atoms"], 15);
    assert_eq!(node.submit(&block), "active");
}

/// Spending rules that check single transactions more loosely than blocks.
struct Careless(StandInSpending);

impl SpendRules for Careless {
    fn connect(
        &self,
        genesis_id: &Hash32,
        height: u64,
        txs: &[Transaction],
        coins: &mut Coins<'_>,
    ) -> Result<bool, StoreError> {
        self.0.connect(genesis_id, height, txs, coins)
    }

    fn spend(
        &self,
        _: &Hash32,
        _: u64,
        _: &Transaction,
        _: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError> {
        Ok(Some(0))
    }
}

/// The planted mismatch: the miner still gets a valid block, without the bad transaction.
#[test]
fn a_template_that_the_block_rules_refuse_is_not_handed_out() {
    let sound = quick_rules();
    let rules = Rules {
        genesis_id: sound.genesis_id,
        spending: Careless(sound.spending),
    };
    let node = TestNode::with("careless", rules, || common::NOW);
    let block = &node.grow(&owner(), 1)[0];
    let coin = created(&Block::decode(block).unwrap().txs.as_slice()[0])[0];
    assert!(
        node.send(&spend(&[coin], 1, 1, Twist::default())),
        "far too young"
    );
    let pending = || node.call("getchaininfo", json!({}))["pending_transactions"].clone();
    assert_eq!(pending(), 1);
    let (block, _) = node.mine(&owner());
    assert_eq!(Block::decode(&block).unwrap().txs.as_slice().len(), 1);
    assert_eq!(node.submit(&block), "active");
    assert_eq!(pending(), 0);
}

#[test]
fn what_is_no_payment_is_refused() {
    let node = TestNode::new("refused");
    let block = &node.grow(&owner(), 1)[0];
    let coinbase = Block::decode(block).unwrap().txs.as_slice()[0].encode();
    for bytes in [&coinbase[..], &[], &[1, 2, 3]] {
        let params = json!({ "transaction": encode(bytes) });
        assert_eq!(
            node.try_call("sendtransaction", params).unwrap_err().0,
            -32002
        );
    }
    for transaction in [json!("0"), json!("zz"), json!(7), Value::Null] {
        let params = json!({ "transaction": transaction });
        assert_eq!(
            node.try_call("sendtransaction", params).unwrap_err().0,
            -32602
        );
    }
}
