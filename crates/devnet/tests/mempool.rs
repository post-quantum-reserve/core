//! What happens to waiting payments when blocks join and leave the chain (`docs/mempool.md` §6).

mod common;

use common::{created, owner, quick_rules, spend, Coin, TestNode, Twist, FEE, NOW};
use core_types::codec::{Block, Transaction, Wire};
use core_types::Hash32;
use node::chain::Coins;
use node::error::StoreError;
use node::rules::{Rules, SpendRules};
use node::spending::Spending;
use node::template::TemplateRules;
use node_rpc::hex::encode;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const SOUND: Twist = Twist {
    min_spend_height: 0,
    min_input_age: 0,
    too_much: false,
    bad_signature: false,
    two_burns: false,
    stranger: false,
};

fn pending<R: TemplateRules + Send>(node: &TestNode<R>) -> usize {
    let info = node.call("getchaininfo", json!({}));
    info["pending_transactions"].as_u64().unwrap() as usize
}

fn listed<R: TemplateRules + Send>(node: &TestNode<R>) -> Value {
    node.call("getpending", json!({}))["transactions"].clone()
}

/// All answers of `getpending`, one after the other.
fn pages<R: TemplateRules + Send>(node: &TestNode<R>) -> Vec<Vec<Value>> {
    let mut pages = Vec::new();
    let mut after = Value::Null;
    loop {
        let answer = node.call("getpending", json!({ "after": after }));
        pages.push(answer["transactions"].as_array().unwrap().clone());
        after = answer["next"].clone();
        if after.is_null() {
            return pages;
        }
        assert!(pages.len() < 100, "it never ends");
    }
}

fn texts(txs: &[Transaction]) -> Value {
    json!(txs
        .iter()
        .map(|tx| encode(&tx.encode()))
        .collect::<Vec<_>>())
}

/// Mines what waits, and returns the block.
fn confirm<R: TemplateRules + Send>(node: &TestNode<R>) -> Vec<u8> {
    let (block, _) = node.mine(&owner());
    assert_eq!(node.submit(&block), "active");
    block
}

/// `count` empty blocks in a row, which no node has seen. The last one takes over a chain that has
/// fewer.
fn rivals(name: &str, chain: &[Vec<u8>], count: usize) -> Vec<Vec<u8>> {
    let node = TestNode::new(name);
    for block in chain {
        assert_eq!(node.submit(block), "active");
    }
    // Another payee, so that the blocks are not the same as those of the first chain.
    node.grow(&[9; 32], count)
}

fn take_over<R: TemplateRules + Send>(node: &TestNode<R>, rivals: &[Vec<u8>]) {
    let (last, before) = rivals.split_last().unwrap();
    for block in before {
        assert_eq!(node.submit(block), "side_branch");
    }
    assert_eq!(node.submit(last), "active");
}

fn coins(blocks: &[Vec<u8>]) -> Vec<Coin> {
    let first = |block| created(&Block::decode(block).unwrap().txs.as_slice()[0])[0];
    blocks.iter().map(|block| first(block)).collect()
}

/// Each payment spends the change of the one before.
fn chain_of(coin: Coin, count: usize) -> Vec<Transaction> {
    let mut last = coin;
    let next = |_| {
        let tx = spend(&[last], FEE, 1, SOUND);
        last = created(&tx)[0];
        tx
    };
    (0..count).map(next).collect()
}

/// Mined payments wait again, in front of those that waited. All are listed. One that is too heavy to depend on a
/// waiting one, and what depends on it, come back when their parent is mined again.
#[test]
fn a_reorganization_loses_no_payment() {
    let node = TestNode::new("reorg");
    let blocks = node.grow(&owner(), 730);
    let rivals = rivals("reorg-rival", &blocks, 3);
    let coin = coins(&blocks);

    let parent = spend(&[coin[0]], FEE, 1, SOUND);
    assert!(node.send(&parent));
    confirm(&node);
    let payout = spend(&[created(&parent)[0], coin[1], coin[2]], 30_000, 1, SOUND);
    assert!(node.send(&payout));
    confirm(&node);
    let after = spend(&created(&payout), FEE, 1, SOUND);
    let other = spend(&[coin[3]], FEE, 1, SOUND);
    assert!(node.send(&after) && node.send(&other));

    take_over(&node, &rivals);
    let all = [parent.clone(), other.clone(), payout.clone(), after.clone()];
    assert_eq!(listed(&node), texts(&all));
    assert_eq!(pending(&node), 4);
    // Sending it again does not help.
    let params = json!({ "transaction": encode(&payout.encode()) });
    let (_, reason) = node.try_call("sendtransaction", params).unwrap_err();
    assert!(reason.contains("is in a block again"), "{reason}");
    let mined = Block::decode(&confirm(&node)).unwrap().txs;
    let mined: BTreeSet<_> = mined.as_slice()[1..].iter().map(Wire::encode).collect();
    assert_eq!(mined, BTreeSet::from([parent.encode(), other.encode()]));
    assert_eq!(listed(&node), texts(&[payout, after]));
    confirm(&node);
    assert_eq!(pending(&node), 0);
}

/// Ten payments in a row were in three blocks. Eight can wait together.
#[test]
fn a_long_chain_comes_back_in_two_parts() {
    let node = TestNode::new("long");
    let blocks = node.grow(&owner(), 730);
    let rivals = rivals("long-rival", &blocks, 4);
    let chain = chain_of(coins(&blocks)[0], 10);
    for part in chain.chunks(4) {
        for tx in part {
            assert!(node.send(tx));
        }
        confirm(&node);
    }
    take_over(&node, &rivals);
    assert_eq!(listed(&node), texts(&chain));
    let block = confirm(&node);
    assert_eq!(
        Block::decode(&block).unwrap().txs.as_slice()[1..],
        chain[..8]
    );
    assert_eq!(listed(&node), texts(&chain[8..]));
}

/// What a payment that is kept aside spends can be spent in a block, and then it never comes back.
#[test]
fn a_payment_aside_can_lose_its_coin() {
    let [node, rival] = ["aside", "aside-rival"].map(TestNode::new);
    let blocks = node.grow(&owner(), 730);
    for block in &blocks {
        assert_eq!(rival.submit(block), "active");
    }
    let coin = coins(&blocks);
    let parent = spend(&[coin[0]], FEE, 1, SOUND);
    assert!(node.send(&parent));
    confirm(&node);
    let payout = spend(&[created(&parent)[0], coin[1], coin[2]], 30_000, 1, SOUND);
    assert!(node.send(&payout));

    let first = rival.grow(&[9; 32], 2);
    take_over(&node, &first);
    assert_eq!(listed(&node), texts(&[parent.clone(), payout]));
    // The next block has the parent, and another payment with a coin of the one aside.
    let other = spend(&[coin[1]], FEE, 1, SOUND);
    assert!(rival.send(&parent) && rival.send(&other));
    let block = confirm(&rival);
    assert_eq!(node.submit(&block), "active");
    assert_eq!(pending(&node), 0);
    confirm(&node);
    assert_eq!(pending(&node), 0);
}

/// Whoever pays with a coin of a payment that is kept aside has given that one up.
#[test]
fn a_newer_payment_takes_the_place_of_one_aside() {
    let node = TestNode::new("newer");
    let blocks = node.grow(&owner(), 730);
    let rivals = rivals("newer-rival", &blocks, 2);
    let coin = coins(&blocks);
    let parent = spend(&[coin[0]], FEE, 1, SOUND);
    assert!(node.send(&parent));
    confirm(&node);
    let payout = spend(&[created(&parent)[0], coin[1], coin[2]], 500_000, 1, SOUND);
    let after = spend(&created(&payout), FEE, 1, SOUND);
    let other = spend(&[created(&parent)[0], coin[3]], 40_000, 1, SOUND);
    for tx in [&payout, &after] {
        assert!(node.send(tx));
    }
    take_over(&node, &rivals);
    assert_eq!(pending(&node), 3);
    // One that is refused changes nothing.
    let newer = |fee| spend(&[coin[2]], fee, 1, SOUND);
    assert!(!node.send(&newer(8_000)));
    assert_eq!(pending(&node), 3);
    assert!(node.send(&newer(FEE)));
    assert_eq!(listed(&node), texts(&[parent, newer(FEE)]));
    assert!(node.send(&other), "its coins are free again");
    confirm(&node);
    assert_eq!(pending(&node), 0);
}

/// What is kept aside goes with the payment that it depends on.
#[test]
fn a_payment_aside_goes_with_its_parent() {
    let node = TestNode::new("orphaned");
    let blocks = node.grow(&owner(), 730);
    let rivals = rivals("orphaned-rival", &blocks, 2);
    let coin = coins(&blocks);
    let parent = spend(&[coin[0]], FEE, 1, SOUND);
    assert!(node.send(&parent));
    confirm(&node);
    let payout = spend(&[created(&parent)[0], coin[1], coin[2]], 500_000, 1, SOUND);
    assert!(node.send(&payout));
    take_over(&node, &rivals);
    assert_eq!(pending(&node), 2);
    let newer = spend(&[coin[0]], 2 * FEE, 1, SOUND);
    assert!(node.send(&newer));
    assert_eq!(listed(&node), texts(&[newer]));
}

/// 32 blocks leave, and the payments of the last 30 wait again.
#[test]
fn payments_of_older_lost_blocks_are_given_up() {
    let node = TestNode::new("deep");
    let blocks = node.grow(&owner(), 760);
    let rivals = rivals("deep-rival", &blocks, 33);
    let payments: Vec<_> = coins(&blocks[..32])
        .iter()
        .map(|coin| spend(&[*coin], FEE, 1, SOUND))
        .collect();
    for tx in &payments {
        assert!(node.send(tx));
        confirm(&node);
    }
    // The node has seen all of them.
    assert_eq!(pending(&node), 0);
    take_over(&node, &rivals);
    assert_eq!(listed(&node), texts(&payments[2..]));
}

/// The node reads up to 30 new blocks at once, and checks everything again after more.
#[test]
fn many_blocks_can_arrive_at_once() {
    let [node, other] = ["many", "many-other"].map(TestNode::new);
    let blocks = node.grow(&owner(), 760);
    for block in &blocks {
        assert_eq!(other.submit(block), "active");
    }
    let coin = coins(&blocks);
    for (round, count) in [1, 30, 31].into_iter().enumerate() {
        let paid = |i: usize, fee| spend(&[coin[3 * round + i]], fee, 1, SOUND);
        let [mined, replaced, stays] = [0, 1, 2].map(|i| paid(i, FEE));
        for tx in [&mined, &replaced, &stays] {
            assert!(node.send(tx));
        }
        assert!(other.send(&mined) && other.send(&paid(1, FEE + 1)));
        let mut new = vec![confirm(&other)];
        new.extend(other.grow(&owner(), count - 1));
        for block in &new {
            assert_eq!(node.submit(block), "active");
        }
        assert_eq!(
            listed(&node),
            texts(std::slice::from_ref(&stays)),
            "{count}"
        );
        assert!(other.send(&stays));
        assert_eq!(node.submit(&confirm(&other)), "active");
        assert_eq!(pending(&node), 0);
    }
}

static CLOCK: AtomicU64 = AtomicU64::new(NOW);

/// A payment waits for 14 days from when it came, whatever happens to the chain or the clock.
#[test]
fn old_payments_leave() {
    const DAY: u64 = 86_400;
    let node = TestNode::with("old", quick_rules(), || CLOCK.load(Ordering::Relaxed));
    let blocks = node.grow(&owner(), 730);
    let rivals = rivals("old-rival", &blocks, 2);
    let coin = coins(&blocks);
    let first = spend(&[coin[0]], FEE, 1, SOUND);
    assert!(node.send(&first));
    CLOCK.store(NOW + 10 * DAY, Ordering::Relaxed);
    let empty = {
        let other = TestNode::new("old-empty");
        for block in &blocks {
            assert_eq!(other.submit(block), "active");
        }
        other.mine(&[8; 32]).0
    };
    let second = spend(&[coin[1]], FEE, 1, SOUND);
    assert!(node.send(&second));
    assert_eq!(node.submit(&empty), "active");
    assert_eq!(pending(&node), 2);
    take_over(&node, &rivals);
    assert_eq!(pending(&node), 2);
    CLOCK.store(NOW + 14 * DAY, Ordering::Relaxed);
    assert_eq!(pending(&node), 2);
    CLOCK.store(NOW + 14 * DAY + 1, Ordering::Relaxed);
    assert_eq!(listed(&node), texts(&[second]));
    // A clock that goes back makes nothing younger or older.
    CLOCK.store(NOW, Ordering::Relaxed);
    let third = spend(&[coin[2]], FEE, 1, SOUND);
    assert!(node.send(&third));
    CLOCK.store(NOW + 24 * DAY + 1, Ordering::Relaxed);
    assert_eq!(listed(&node), texts(&[third]));
}

/// At most 16 MiB are kept aside, and the oldest go first.
#[test]
fn what_is_kept_aside_is_bounded() {
    let node = TestNode::new("bounded");
    let blocks = node.grow(&owner(), 730);
    let rivals = rivals("bounded-rival", &blocks, 12);
    // 5 payments with 450 coins each, and then 68 of 33 inputs that spend these.
    let coin = coins(&blocks);
    let mut small = Vec::new();
    for coin in &coin[..5] {
        let tx = spend(&[*coin], 300_000, 450, SOUND);
        assert!(node.send(&tx));
        small.extend(created(&tx));
    }
    confirm(&node);
    let heavy: Vec<_> = small[..68 * 33]
        .chunks(33)
        .map(|coins| spend(coins, 300_000, 1, SOUND))
        .collect();
    for part in heavy.chunks(7) {
        for tx in part {
            assert!(node.send(tx));
        }
        confirm(&node);
    }
    take_over(&node, &rivals);
    // These come later than the first page of what is aside, and are listed before it.
    for coin in &coin[5..15] {
        assert!(node.send(&spend(&[*coin], FEE, 1, SOUND)));
    }
    // Its bytes, 300 for each input and 1,300. 262,232 is its weight, with 471 for its output.
    let each = 262_232 - 471 + 33 * 300 + 1_300;
    let kept = (16 << 20) / each;
    assert_eq!(kept, 61);
    assert_eq!(pending(&node), 15 + kept);
    let listed = pages(&node).concat();
    // The last 61, because the oldest go first.
    assert_eq!(listed.len(), 15 + kept);
    assert_eq!(json!(listed[15..]), texts(&heavy[68 - kept..]));
    confirm(&node);
    assert_eq!(pending(&node), kept);
    let mut left = 0;
    while pending(&node) > 0 {
        left += Block::decode(&confirm(&node)).unwrap().txs.as_slice().len() - 1;
    }
    assert_eq!(left, kept);
}

/// Every method that lists nothing but a part says how to get the rest.
#[test]
fn waiting_payments_come_in_pages() {
    let node = TestNode::new("pages");
    let blocks = node.grow(&owner(), 721);
    let many = spend(&coins(&blocks)[..1], 300_000, 500, SOUND);
    assert!(node.send(&many));
    confirm(&node);
    let payments: Vec<_> = created(&many)
        .iter()
        .enumerate()
        .map(|(i, coin)| match i {
            0 => spend(&[*coin], 5 * FEE, 8, SOUND),
            _ => spend(&[*coin], FEE, 1, SOUND),
        })
        .collect();
    for tx in &payments {
        assert!(node.send(tx));
    }
    let pages = pages(&node);
    let sizes: Vec<_> = pages.iter().map(Vec::len).collect();
    // One has 8,001 bytes, and the first 287 more. So 250 are over 2,000,000 and 249 are not.
    assert_eq!(payments[1].encode().len(), 8_001);
    assert_eq!(sizes, [250, 250]);
    assert_eq!(json!(pages.concat()), texts(&payments));
    // A block has room for 2,096,152. The first weighs 12,056 and pays most, and 245 of the
    // others with 8,472 each fill the rest but for 8,456.
    let block = Block::decode(&confirm(&node)).unwrap();
    assert_eq!(block.txs.as_slice().len(), 1 + 1 + 245);
    assert_eq!(pending(&node), 500 - 246);
}

/// Fails the call with this number, counted down to 0, and none before it.
static FAIL_IN: AtomicUsize = AtomicUsize::new(usize::MAX);

struct Failing(Spending);

impl SpendRules for Failing {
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
        if FAIL_IN.fetch_sub(1, Ordering::Relaxed) == 0 {
            return Err(StoreError::NeedsReopen);
        }
        self.0.spend(genesis_id, height, tx, coins)
    }
}

/// The disk can fail at any step after a reorganization. The next call goes on, with the same end.
#[test]
fn a_failure_after_a_reorganization_loses_nothing() {
    let sound = quick_rules();
    let blocks = TestNode::new("fails-start").grow(&owner(), 721);
    let rivals = rivals("fails-rival", &blocks, 2);
    // Five payments are in a block and four wait. Later eight can wait, and one is kept aside.
    let chain = chain_of(coins(&blocks)[0], 9);
    for fail_in in 0.. {
        let rules = Rules {
            genesis_id: sound.genesis_id,
            spending: Failing(sound.spending),
        };
        let node = TestNode::with("fails", rules, || NOW);
        for block in &blocks {
            assert_eq!(node.submit(block), "active");
        }
        for tx in &chain[..5] {
            assert!(node.send(tx));
        }
        confirm(&node);
        for tx in &chain[5..] {
            assert!(node.send(tx));
        }
        take_over(&node, &rivals);
        FAIL_IN.store(fail_in, Ordering::Relaxed);
        let first = node.try_call("getpending", json!({}));
        let failed = FAIL_IN.swap(usize::MAX, Ordering::Relaxed) > usize::MAX / 2;
        assert_eq!(first.is_err(), failed);
        assert_eq!(listed(&node), texts(&chain), "{fail_in}");
        confirm(&node);
        assert_eq!(listed(&node), texts(&chain[8..]));
        if !failed {
            // Each of the eight was checked after all that it depends on.
            assert_eq!(fail_in, 1 + 2 + 3 + 4 + 5 + 6 + 7 + 8);
            break;
        }
    }
}
