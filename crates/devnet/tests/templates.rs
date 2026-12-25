//! Item T1 of the testnet work list: whatever transactions arrive and however the chain changes,
//! a template is a valid block except for its proof of work.

mod common;

use common::{created, owner, quick_rules, quick_signature, spend, TestNode, Twist};
use core_types::codec::{Block, Transaction, Wire};
use core_types::emission::subsidy_at_height;
use core_types::Hash32;
use devnet::genesis::GENESIS_ID;
use devnet::rules::regtest;
use node::chain::Coins;
use node::error::StoreError;
use node::rules::{Rules, SpendRules};
use node::spending::Spending;
use node_rpc::hex::encode;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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

    let first = spend(&[coin(0), coin(10)], 100, 1, Twist::default());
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
    let other_coin = spend(&[coin(10)], 100, 1, Twist::default());
    assert!(a.send(&other_coin), "nothing spends it any more");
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
    let error = |part| {
        let tx = spend(part, 5, 1, Twist::default());
        node.try_call("sendtransaction", params(&tx)).unwrap_err().1
    };
    assert_eq!(error(&coins[200..202]), "the next block is full");
    assert_eq!(error(&coins[200..201]), "it is not valid in the next block");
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

/// Spending rules that let a single transaction spend coins too early, but not a block.
struct Careless(Spending);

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
        genesis_id: &Hash32,
        height: u64,
        tx: &Transaction,
        coins: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError> {
        self.0.spend(genesis_id, height + 720, tx, coins)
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
    let young = spend(&[coin], 1, 1, Twist::default());
    assert!(node.send(&young));
    let pending = || node.call("getchaininfo", json!({}))["pending_transactions"].clone();
    assert_eq!(pending(), 1);
    node.mine(&owner());
    assert_eq!(pending(), 0);
    // The dropped payment has not spent its coin.
    assert!(node.send(&young));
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

/// Rules that fail once when told to, as a disk can.
struct Failing(Spending);

static FAIL: AtomicBool = AtomicBool::new(false);

fn working() -> Result<(), StoreError> {
    let fail = FAIL.swap(false, Ordering::Relaxed);
    (!fail).then_some(()).ok_or(StoreError::NeedsReopen)
}

impl SpendRules for Failing {
    fn connect(
        &self,
        genesis_id: &Hash32,
        height: u64,
        txs: &[Transaction],
        coins: &mut Coins<'_>,
    ) -> Result<bool, StoreError> {
        working()?;
        self.0.connect(genesis_id, height, txs, coins)
    }

    fn spend(
        &self,
        genesis_id: &Hash32,
        height: u64,
        tx: &Transaction,
        coins: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError> {
        working()?;
        self.0.spend(genesis_id, height, tx, coins)
    }
}

/// After a local failure the same call gives its normal answer, and no payment is lost.
#[test]
fn a_local_failure_is_no_verdict() {
    let sound = quick_rules();
    let rules = Rules {
        genesis_id: sound.genesis_id,
        spending: Failing(sound.spending),
    };
    let node = TestNode::with("failing", rules, || common::NOW);
    let blocks = node.grow(&owner(), 720);
    let coin = |i: usize| created(&Block::decode(&blocks[i]).unwrap().txs.as_slice()[0])[0];
    let (empty, _) = node.mine(&owner());
    let twice = |method: &str, params: Value| {
        FAIL.store(true, Ordering::Relaxed);
        let error = node.try_call(method, params.clone()).unwrap_err();
        assert_eq!(error.0, -32603, "{method}");
        node.call(method, params)
    };
    let parent = spend(&[coin(0)], 100, 1, Twist::default());
    let child = spend(&created(&parent), 7, 1, Twist::default());
    let both = [&parent, &child].map(|tx| encode(&tx.encode()));
    for (tx, fee) in both.iter().zip([100, 7]) {
        let sent = twice("sendtransaction", json!({ "transaction": tx }));
        assert_eq!(sent["fee_atoms"], fee);
    }
    let again = node.call("sendtransaction", json!({ "transaction": both[1] }));
    assert_eq!(again["fee_atoms"], 7);

    let payee = json!({ "locking_digest": encode(&owner()) });
    assert_eq!(twice("getblocktemplate", payee)["fee_atoms"], 107);
    // The new tip has neither payment, so both are checked again and stay.
    assert_eq!(node.submit(&empty), "active");
    assert_eq!(twice("getpending", json!({}))["transactions"], json!(both));
    // The next one has both, and only a later payment stays.
    let (block, _) = node.mine(&owner());
    let last = spend(&[coin(1)], 1, 1, Twist::default());
    assert!(node.send(&last));
    assert_eq!(node.submit(&block), "active");
    let last = [encode(&last.encode())];
    assert_eq!(twice("getpending", json!({}))["transactions"], json!(last));
    // Sending is the first call after this one.
    let (block, _) = node.mine(&owner());
    assert_eq!(node.submit(&block), "active");
    let tx = encode(&spend(&[coin(2)], 3, 1, Twist::default()).encode());
    let sent = twice("sendtransaction", json!({ "transaction": tx }));
    assert_eq!(sent["fee_atoms"], 3);
}

/// Whichever method is called first after a new tip, the waiting payments are checked again.
#[test]
fn the_first_call_after_a_new_tip_sees_it() {
    let node = TestNode::new("first-call");
    let blocks = node.grow(&owner(), 730);
    let paid = |i: usize, fee: u64| {
        let coin = created(&Block::decode(&blocks[i]).unwrap().txs.as_slice()[0])[0];
        spend(&[coin], fee, 1, Twist::default())
    };
    // The new tip has the first payment, and the second one still waits.
    let next = |i: usize| {
        let mined = paid(i, 1);
        assert!(node.send(&mined));
        let (block, _) = node.mine(&owner());
        assert!(node.send(&paid(i + 1, 10)));
        assert_eq!(node.submit(&block), "active");
        (mined, Block::decode(&block).unwrap().header)
    };
    let (mined, _) = next(0);
    assert!(!node.send(&mined));
    next(2);
    let payee = json!({ "locking_digest": encode(&owner()) });
    assert_eq!(node.call("getblocktemplate", payee)["fee_atoms"], 10);
    let (_, tip) = next(4);
    let info = node.call("getchaininfo", json!({}));
    assert_eq!(info["pending_transactions"], 1);
    assert_eq!(info["genesis_id"], json!(encode(&GENESIS_ID)));
    assert_eq!(info["n_bits"], tip.n_bits.get());
    assert_eq!(info["timestamp"], tip.timestamp.get());
}

static CHECKS: AtomicUsize = AtomicUsize::new(0);

/// However many payments wait, a new one costs the check of its own signatures.
#[test]
fn a_waiting_payment_is_checked_once_per_tip() {
    let rules = regtest(Spending::with_test_signatures(
        |_, public, message, signature| {
            CHECKS.fetch_add(1, Ordering::Relaxed);
            *signature == quick_signature(public, message)
        },
    ));
    let node = TestNode::with("once", rules, || common::NOW);
    let blocks = node.grow(&owner(), 725);
    let paid = |i: usize, twist| {
        let coin = created(&Block::decode(&blocks[i]).unwrap().txs.as_slice()[0])[0];
        spend(&[coin], 1, 1, twist)
    };
    let (empty, _) = node.mine(&owner());
    let checks = || CHECKS.swap(0, Ordering::Relaxed);
    assert_eq!(checks(), 0);
    for i in 0..5 {
        assert!(node.send(&paid(i, Twist::default())));
        assert_eq!(checks(), 1);
    }
    let forged = Twist {
        bad_signature: true,
        ..Twist::default()
    };
    assert!(!node.send(&paid(5, forged)));
    assert_eq!(checks(), 1);
    assert!(node.send(&paid(0, Twist::default())));
    assert_eq!(checks(), 0);
    assert_eq!(node.submit(&empty), "active");
    assert!(node.send(&paid(5, Twist::default())));
    assert_eq!(checks(), 6);
    // The new payment has not made the node forget the ones before it.
    assert!(!node.send(&spend(
        &created(&Block::decode(&blocks[0]).unwrap().txs.as_slice()[0]),
        2,
        1,
        Twist::default()
    )));
}

/// No call makes the node forget what the waiting payments spend.
#[test]
fn a_waiting_payment_keeps_its_coin() {
    let node = TestNode::new("keeps");
    let block = &node.grow(&owner(), 720)[0];
    let coin = created(&Block::decode(block).unwrap().txs.as_slice()[0])[0];
    let [paid, double] = [1, 2].map(|fee| spend(&[coin], fee, 1, Twist::default()));
    assert!(node.send(&paid));
    let paid = json!({ "transaction": encode(&paid.encode()) });
    let payee = json!({ "locking_digest": encode(&owner()) });
    for (method, params) in [
        ("sendtransaction", paid),
        ("getblocktemplate", payee),
        ("getpending", json!({})),
        ("getchaininfo", json!({})),
    ] {
        node.call(method, params);
        assert!(!node.send(&double), "{method}");
    }
}
