//! What happens to waiting payments when blocks join and leave the chain (`docs/mempool.md` §6).

mod common;

use common::{created, owner, quick_rules, spend, Coin, TestNode, Twist, FEE, NOW};
use core_types::codec::{Block, Transaction, Wire};
use core_types::Hash32;
use devnet::genesis::{genesis_block, GENESIS_ID};
use node::chain::{Added, ChainStore, Coins};
use node::error::StoreError;
use node::fs::DirFs;
use node::index::MemoryIndex;
use node::mempool::Mempool;
use node::pool::{Payment, FLOOR_HALF_LIFE};
use node::rules::{sha3, Rules, SpendRules};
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
    let mut node = TestNode::new("long");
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
    // The file has those that are aside too.
    node = node.restart(quick_rules(), |_| {});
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
    let mut node = TestNode::new("newer");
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
    // The file still has the old one, which pays more.
    for _ in 0..2 {
        assert_eq!(listed(&node), texts(&[parent.clone(), newer(FEE)]));
        node = node.restart(quick_rules(), |_| {});
    }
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
    // The first pays 100,000 for 12,056, and the others 20,000 for 8,472.
    let rate = |blocks: u32| node.call("getfeerate", json!({ "blocks": blocks }))["rate"].clone();
    assert_eq!([0, 1, 2, 3].map(rate), [8_295, 2_361, 2_361, 1_000]);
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
        block: &[u8],
        coins: &mut Coins<'_>,
    ) -> Result<bool, StoreError> {
        self.0.connect(genesis_id, height, block, coins)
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
        // The node has the new block, whether or not the list could follow it.
        FAIL_IN.store(fail_in, Ordering::Relaxed);
        take_over(&node, &rivals);
        let failed = FAIL_IN.swap(usize::MAX, Ordering::Relaxed) > usize::MAX / 2;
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

/// A payment leaves the list while somebody reads it page by page. The tip stays.
#[test]
fn no_page_leaves_out_what_waits() {
    let node = TestNode::new("page");
    let blocks = node.grow(&owner(), 735);
    let rivals = rivals("page-rival", &blocks, 4);
    let coin = coins(&blocks);
    let parent = spend(&[coin[0]], 600_000, 400, SOUND);
    assert!(node.send(&parent));
    confirm(&node);
    // Ten that are too heavy to wait with their parent, with a coin of their own each.
    let shared = created(&parent);
    let with_own =
        |(part, own): (&[Coin], &Coin)| spend(&[part, &[*own]].concat(), 300_000, 1, SOUND);
    let heavy: Vec<_> = shared.chunks(32).zip(&coin[1..11]).map(with_own).collect();
    for part in heavy.chunks(5) {
        for tx in part {
            assert!(node.send(tx));
        }
        confirm(&node);
    }
    take_over(&node, &rivals);
    let first = node.call("getpending", json!({}));
    assert_eq!(first["tip"], node.call("getchaininfo", json!({}))["tip"]);
    assert!(node.send(&spend(&coin[1..2], FEE, 1, SOUND)));
    let second = node.call("getpending", json!({ "after": first["next"] }));
    let list = |page: Value| page["transactions"].as_array().unwrap().clone();
    let seen = [first, second].map(list).concat();
    let waits = pages(&node).concat();
    let texts = heavy.iter().map(|tx| json!(encode(&tx.encode())));
    let left_out = texts.filter(|tx| waits.contains(tx) && !seen.contains(tx));
    assert_eq!(left_out.count(), 0);
}

/// Brings `node` to 730 blocks and four more, after which a row of 11 payments waits again, the last
/// three aside. The last one also spends the second coin. `other` gets the blocks and no payment.
/// Returns the 730 blocks, their coins and the row.
fn with_three_aside(
    node: &TestNode,
    name: &str,
    other: &TestNode,
) -> (Vec<Vec<u8>>, Vec<Coin>, Vec<Transaction>) {
    let blocks = node.grow(&owner(), 730);
    let first = rivals(&format!("{name}-first"), &blocks, 4);
    let coin = coins(&blocks);
    let mut row = chain_of(coin[0], 10);
    row.push(spend(&[created(&row[9])[0], coin[1]], 100_000, 1, SOUND));
    for part in row.chunks(4) {
        for tx in part {
            assert!(node.send(tx));
        }
        confirm(node);
    }
    take_over(node, &first);
    assert_eq!(listed(node), texts(&row));
    for block in blocks.iter().chain(&first) {
        assert_eq!(other.submit(block), "active");
    }
    (blocks, coin, row)
}

/// Another reorganization while three payments are aside, and then a block with their parents only.
#[test]
fn what_is_aside_survives_another_reorganization() {
    let [node, other] = ["twice", "twice-other"].map(TestNode::new);
    let blocks = node.grow(&owner(), 730);
    let first = rivals("twice-first", &blocks, 4);
    let second = rivals("twice-second", &blocks[..729], 6);
    let coin = coins(&blocks);
    let chain = chain_of(coin[0], 11);
    for part in chain.chunks(4) {
        for tx in part {
            assert!(node.send(tx));
        }
        confirm(&node);
    }
    for rivals in [&first, &second] {
        take_over(&node, rivals);
        assert_eq!(listed(&node), texts(&chain));
    }
    for block in blocks[..729].iter().chain(&second) {
        assert_eq!(other.submit(block), "active");
    }
    for tx in &chain[..8] {
        assert!(other.send(tx));
    }
    // The three come back although something else waits.
    assert!(node.send(&spend(&coin[1..2], FEE, 1, SOUND)));
    assert_eq!(node.submit(&confirm(&other)), "active");
    confirm(&node);
    assert_eq!(pending(&node), 0);
}

/// Somebody else's block spends a coin of a payment that is aside. If that block is lost too, its
/// payment waits, and the one aside has lost its coin for good.
#[test]
fn a_payment_from_a_lost_block_beats_one_aside() {
    let [mut node, other] = ["beats", "beats-other"].map(TestNode::new);
    let (blocks, coin, chain) = with_three_aside(&node, "beats", &other);
    let second = rivals("beats-second", &blocks[..729], 7);
    let rival = spend(&[coin[1]], FEE, 1, SOUND);
    assert!(other.send(&rival));
    assert_eq!(node.submit(&confirm(&other)), "active");
    assert_eq!(listed(&node), texts(&chain));
    take_over(&node, &second);
    let expected = [&[rival][..], &chain[..10]].concat();
    for _ in 0..2 {
        assert_eq!(listed(&node), texts(&expected));
        node = node.restart(quick_rules(), |_| {});
    }
}

/// The same if the payment from the lost block has to wait aside too, because its parent is back.
#[test]
fn of_two_aside_the_one_from_a_lost_block_stays() {
    let [mut node, other] = ["both", "both-other"].map(TestNode::new);
    let (blocks, coin, chain) = with_three_aside(&node, "both", &other);
    let second = rivals("both-second", &blocks[..729], 8);
    let parent = spend(&[coin[2]], FEE, 1, SOUND);
    let rival = spend(&[created(&parent)[0], coin[1], coin[3]], 100_000, 1, SOUND);
    for tx in [&parent, &rival] {
        assert!(other.send(tx));
        assert_eq!(node.submit(&confirm(&other)), "active");
    }
    assert_eq!(listed(&node), texts(&chain));
    take_over(&node, &second);
    let expected = [&[parent][..], &chain[..8], &[rival], &chain[8..10]].concat();
    for _ in 0..2 {
        assert_eq!(listed(&node), texts(&expected));
        node = node.restart(quick_rules(), |_| {});
    }
}

static ASIDE_CLOCK: AtomicU64 = AtomicU64::new(NOW);

/// What is aside waits for 14 days too, and not longer.
#[test]
fn old_payments_aside_leave() {
    let node = TestNode::with("aside-old", quick_rules(), || {
        ASIDE_CLOCK.load(Ordering::Relaxed)
    });
    let blocks = node.grow(&owner(), 730);
    let rivals = rivals("aside-old-rival", &blocks, 3);
    for part in chain_of(coins(&blocks)[0], 9).chunks(8) {
        for tx in part {
            assert!(node.send(tx));
        }
        confirm(&node);
    }
    take_over(&node, &rivals);
    assert_eq!(pending(&node), 9);
    for (seconds, count) in [(0, 9), (1, 0)] {
        ASIDE_CLOCK.store(NOW + 14 * 86_400 + seconds, Ordering::Relaxed);
        assert_eq!(pending(&node), count);
    }
}

/// What a payment depends on can itself depend on several that wait.
#[test]
fn a_waiting_payment_can_have_two_parents() {
    let node = TestNode::new("parents");
    let coin = coins(&node.grow(&owner(), 730));
    let parents = [0, 1].map(|i| spend(&[coin[i]], FEE, 1, SOUND));
    let both = parents.each_ref().map(|tx| created(tx)[0]);
    let joined = spend(&both, FEE, 1, SOUND);
    let last = spend(&created(&joined), FEE, 1, SOUND);
    let all = [&parents[0], &parents[1], &joined, &last];
    assert!(all.into_iter().all(|tx| node.send(tx)));
}

/// A payment comes back from a lost block that the node saw, although nobody asked for the list
/// while that block was in the chain.
#[test]
fn a_block_that_nobody_asked_about_can_leave() {
    let node = TestNode::new("unasked");
    let blocks = node.grow(&owner(), 721);
    let rivals = rivals("unasked-rival", &blocks, 2);
    let other = TestNode::new("unasked-other");
    for block in &blocks {
        assert_eq!(other.submit(block), "active");
    }
    let tx = spend(&coins(&blocks)[..1], FEE, 1, SOUND);
    assert!(other.send(&tx));
    assert_eq!(node.submit(&confirm(&other)), "active");
    take_over(&node, &rivals);
    assert_eq!(listed(&node), texts(&[tx]));
}

/// A full list makes room after a reorganization, and keeps its lowest rate through another one.
#[test]
fn a_full_list_stays_full() {
    let node = TestNode::new("room");
    let blocks = node.grow(&owner(), 730);
    let first = rivals("room-first", &blocks, 2);
    // From one block earlier, because the same blocks would come out otherwise.
    let second = rivals("room-second", &blocks[..729], 4);
    let coin = coins(&blocks);
    // One input, one output and the burn weigh 8,472. This one pays 1,000 times `rate`.
    let paying = |i: usize, rate: u64| spend(&[coin[i]], 8_472 * rate, 1, SOUND);
    assert!(node.send(&paying(0, 10)));
    let mined = confirm(&node);

    let dir = std::env::temp_dir().join(format!("pqr-devnet-room-store-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let fs = DirFs::open(&dir).unwrap();
    let genesis = genesis_block().unwrap();
    let index = MemoryIndex::default();
    let store = ChainStore::open(fs, 1 << 24, index, quick_rules(), GENESIS_ID, &genesis);
    let mut store = store.unwrap();
    for block in &blocks {
        assert_eq!(store.add_block(block).unwrap(), Added::Active);
    }
    let each = Payment::new(sha3, &paying(0, 10), 0).unwrap().memory();
    let mut list = Mempool::with_limit(store.tip(), 4 * each);
    for i in 2..=6 {
        let left = list
            .add(&store, &paying(i, i as u64), NOW)
            .unwrap()
            .unwrap();
        // The fifth pushes out the one that pays 2.
        assert_eq!(left.evicted.len(), usize::from(i == 6));
    }
    assert_eq!((list.pool().len(), list.pool().floor(NOW)), (4, 3_000));
    assert_eq!(store.add_block(&mined).unwrap(), Added::Active);
    list.follow(&store, NOW).unwrap();

    // The payment of the lost block pays 10, so the one that pays 3 leaves.
    let later = NOW + FLOOR_HALF_LIFE;
    for block in &first {
        store.add_block(block).unwrap();
    }
    assert_eq!(list.pool().floor(later), 1_500);
    list.follow(&store, later).unwrap();
    assert_eq!((list.pool().len(), list.pool().floor(later)), (4, 4_000));
    // Nothing comes back now, and the lowest rate stays.
    for block in &second {
        store.add_block(block).unwrap();
    }
    list.follow(&store, later).unwrap();
    assert_eq!((list.pool().len(), list.pool().floor(later)), (4, 4_000));
    let rest: BTreeSet<_> = list
        .pool()
        .arrivals(None)
        .iter()
        .map(|(_, p)| p.fee / 8_472)
        .collect();
    assert_eq!(rest, BTreeSet::from([4, 5, 6, 10]));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Payments wait again after a restart, in the same order and with the time at which they came. What
/// has left before does not come back.
#[test]
fn payments_survive_a_restart() {
    const DAY: u64 = 86_400;
    static LATER: AtomicU64 = AtomicU64::new(NOW);
    let mut node = TestNode::with("restart", quick_rules(), || LATER.load(Ordering::Relaxed));
    let blocks = node.grow(&owner(), 730);
    let rivals = rivals("restart-rival", &blocks, 2);
    let coin = coins(&blocks);
    let mined = spend(&[coin[0]], FEE, 1, SOUND);
    let replaced = spend(&[coin[1]], FEE, 1, SOUND);
    assert!(node.send(&mined) && node.send(&replaced));
    confirm(&node);
    let first = spend(&[coin[2]], FEE, 1, SOUND);
    let old = spend(&[coin[3]], FEE, 1, SOUND);
    let new = spend(&[coin[3]], 2 * FEE, 1, SOUND);
    let after = spend(&created(&new), FEE, 1, SOUND);
    for tx in [&first, &old, &new] {
        assert!(node.send(tx));
    }
    LATER.store(NOW + 10 * DAY, Ordering::Relaxed);
    assert!(node.send(&after));
    let expected = [first.clone(), new.clone(), after.clone()];
    for _ in 0..2 {
        node = node.restart(quick_rules(), |_| {});
        assert_eq!(listed(&node), texts(&expected));
    }
    // A payment from a lost block is in the file too.
    take_over(&node, &rivals);
    let expected = [&[mined, replaced][..], &expected].concat();
    let sorted = |txs: &Value| {
        let txs = txs.as_array().unwrap().iter();
        txs.map(Value::to_string).collect::<BTreeSet<_>>()
    };
    assert_eq!(sorted(&listed(&node)), sorted(&texts(&expected)));
    node = node.restart(quick_rules(), |_| {});
    assert_eq!(sorted(&listed(&node)), sorted(&texts(&expected)));
    // They leave 14 days after they came. Those from the block came again on the tenth.
    LATER.store(NOW + 14 * DAY + 1, Ordering::Relaxed);
    assert_eq!(sorted(&listed(&node)), sorted(&texts(&expected[..2])));
}

/// The file still has payments that left because they were too old. They must not take the place of
/// what came later for the same coins, even if that pays less.
#[test]
fn an_old_record_does_not_beat_a_newer_one() {
    const LATER: u64 = NOW + 14 * 86_400 + 1;
    static CLOCK: AtomicU64 = AtomicU64::new(NOW);
    let mut node = TestNode::with("records", quick_rules(), || CLOCK.load(Ordering::Relaxed));
    let coin = coins(&node.grow(&owner(), 760));
    // The first has more than 64 KiB.
    let again = spend(&coin[10..20], 90_000, 1, SOUND);
    assert!(again.encode().len() > 1 << 16);
    let old = spend(&[coin[0]], 5 * FEE, 1, SOUND);
    let child = spend(&created(&old), FEE, 1, SOUND);
    let new = spend(&[coin[0]], FEE, 1, SOUND);
    for tx in [&again, &old, &child] {
        assert!(node.send(tx));
    }
    CLOCK.store(LATER, Ordering::Relaxed);
    assert_eq!(pending(&node), 0);
    assert!(node.send(&again) && node.send(&new));
    for _ in 0..2 {
        assert_eq!(listed(&node), texts(&[again.clone(), new.clone()]));
        node = node.restart(quick_rules(), |_| {});
    }
    // They wait for 14 days from the second time.
    CLOCK.store(LATER + 14 * 86_400, Ordering::Relaxed);
    assert_eq!(pending(&node), 2);
    CLOCK.store(LATER + 14 * 86_400 + 1, Ordering::Relaxed);
    assert_eq!(pending(&node), 0);
}

/// Only the last payment for a coin comes back, whatever the rules for a replacement say now.
#[test]
fn what_was_replaced_stays_replaced() {
    let [mut node, other] = ["replaced", "replaced-other"].map(TestNode::new);
    let blocks = node.grow(&owner(), 760);
    let coin = coins(&blocks);
    for block in &blocks {
        assert_eq!(other.submit(block), "active");
    }
    // The second has the coins of both others, so the first has gone although the third is not its
    // rival.
    let row = [
        spend(&[coin[0]], FEE, 1, SOUND),
        spend(&coin[..2], 3 * FEE, 1, SOUND),
        spend(&[coin[1]], 5 * FEE, 1, SOUND),
    ];
    // The newer child pays more, but at a lower rate. It wins only as long as the cheap parent waits.
    let parent = spend(&coin[20..30], 85_000, 1, SOUND);
    let old = spend(&created(&parent), 100_000, 1, SOUND);
    let new = spend(&[created(&parent)[0], coin[2]], 120_000, 1, SOUND);
    for tx in row.iter().chain([&parent, &old, &new]) {
        assert!(node.send(tx));
    }
    assert!(other.send(&parent));
    assert_eq!(node.submit(&confirm(&other)), "active");
    for _ in 0..2 {
        assert_eq!(listed(&node), texts(&[row[2].clone(), new.clone()]));
        node = node.restart(quick_rules(), |_| {});
    }
}

/// When the file cannot grow any more, the node goes on without it, and writes it anew with the
/// next block. The test runs itself again in a process that may only write files of 1 or 2 MiB, and
/// where standard error is a full disk too.
#[cfg(target_os = "linux")]
#[test]
fn a_full_disk_does_not_end_the_file() {
    const CHILD: &str = "PQR_TEST_SMALL_FILES";
    if std::env::var_os(CHILD).is_none() {
        // The limit counts in 512 or 1,024 bytes. Without the signal, a write fails with an error.
        let run = std::process::Command::new("sh")
            .args([
                "-c",
                "trap '' XFSZ; ulimit -f 2048; exec \"$0\" \"$@\" 2>/dev/full",
            ])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "--nocapture",
                "a_full_disk_does_not_end_the_file",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&run.stdout);
        assert!(run.status.success() && said.contains("1 passed"), "{said}");
        return;
    }
    let mut node = TestNode::new("full-disk");
    let blocks = node.grow(&owner(), 730);
    let next = rivals("full-disk-next", &blocks, 1);
    let coin = coins(&blocks);
    let size = |node: &TestNode| std::fs::metadata(node.file()).unwrap().len();
    let record = |tx: &Transaction| 16 + tx.encode().len() as u64;
    // One payment is replaced again and again, until a record does not fit.
    let paying = |fee: u64| spend(&coin[3..6], fee * 30_000, 1, SOUND);
    let large = record(&paying(1));
    let mut fee = 0;
    let full = loop {
        fee += 1;
        let before = size(&node);
        assert!(node.send(&paying(fee)));
        if size(&node) < before + large {
            break before;
        }
        assert!(fee < 200, "no write failed");
    };
    // There is room for a smaller one, which must not go behind half a record.
    assert_eq!(size(&node), full);
    let other = spend(&[coin[1]], FEE, 1, SOUND);
    let small = record(&other);
    assert!(node.send(&other));
    assert_eq!(size(&node), full + small);
    assert!(node.send(&paying(fee + 1)));
    assert_eq!(node.submit(&next[0]), "active");
    let more = spend(&[coin[2]], FEE, 1, SOUND);
    assert_eq!(pending(&node), 2);
    assert_eq!(size(&node), 8 + small + large);
    assert!(node.send(&more));
    let expected = texts(&[other, paying(fee + 1), more]);
    assert_eq!(listed(&node), expected);
    node = node.restart(quick_rules(), |_| {});
    assert_eq!(listed(&node), expected);
}

/// A file that is damaged or cut off gives back what comes before, and the node goes on with it.
#[test]
fn a_damaged_file_costs_only_waiting_payments() {
    let mut node = TestNode::new("damaged");
    let blocks = node.grow(&owner(), 730);
    let coin = coins(&blocks);
    let txs: Vec<_> = (0..3).map(|i| spend(&[coin[i]], FEE, 1, SOUND)).collect();
    assert!(txs.iter().all(|tx| node.send(tx)));
    let record = 16 + txs[0].encode().len();
    let mut whole = Vec::new();
    node = node.restart(quick_rules(), |file| whole = std::fs::read(file).unwrap());
    assert_eq!(whole.len(), 8 + 3 * record);
    let flipped = |at: usize| {
        let mut bytes = whole.clone();
        bytes[at] ^= 1;
        bytes
    };
    let second = 8 + record;
    let cases = [
        (flipped(0), 0),
        (flipped(second), 1),
        (flipped(second + 3), 1),
        (flipped(second + 4), 1),
        (flipped(second + 12), 1),
        (flipped(second + 16), 1),
        (flipped(8 + 2 * record - 1), 1),
        (whole[..second].to_vec(), 1),
        (whole[..second + 15].to_vec(), 1),
        (whole[..8 + 2 * record - 1].to_vec(), 1),
        (whole[..5].to_vec(), 0),
        (Vec::new(), 0),
        (whole.clone(), 3),
    ];
    for (bytes, kept) in cases {
        node = node.restart(quick_rules(), |file| std::fs::write(file, &bytes).unwrap());
        assert_eq!(listed(&node), texts(&txs[..kept]));
        // The next one goes behind what is left.
        for tx in &txs[kept..] {
            assert!(node.send(tx));
        }
        node = node.restart(quick_rules(), |file| {
            assert_eq!(std::fs::read(file).unwrap(), whole);
        });
        assert_eq!(pending(&node), 3);
    }
}

/// The file does not grow for ever.
#[test]
fn the_file_is_written_anew() {
    let mut node = TestNode::new("tidy");
    let blocks = node.grow(&owner(), 960);
    let coin = coins(&blocks);
    let stays = spend(&[coin[239]], FEE, 1, SOUND);
    assert!(node.send(&stays));
    // Each of the others is replaced again and again: 2,240 payments of 8,000 bytes.
    let size = |node: &TestNode| std::fs::metadata(node.file()).unwrap().len();
    for round in 0..14 {
        for coin in &coin[..160] {
            assert!(node.send(&spend(&[*coin], (round + 1) * FEE, 1, SOUND)));
        }
    }
    assert!(size(&node) > 17 << 20);
    let before = listed(&node);
    assert_eq!(node.submit(&node.mine(&owner()).0), "active");
    let after = listed(&node);
    let left = after.as_array().unwrap().len() as u64;
    assert!(left < before.as_array().unwrap().len() as u64);
    let record = 16 + stays.encode().len() as u64;
    assert_eq!(size(&node), 8 + left * record);
    // What comes now goes into the new file.
    assert!(node.send(&spend(&[coin[240]], FEE, 1, SOUND)));
    let after = listed(&node);
    assert_eq!(after.as_array().unwrap().len() as u64, left + 1);
    node = node.restart(quick_rules(), |_| {});
    assert_eq!(listed(&node), after);
}
