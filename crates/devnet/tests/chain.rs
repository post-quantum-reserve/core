//! Mining, the active chain and the work above a block, on chains small enough to work out by
//! hand.

mod common;

use common::{quick_rules, TestNode, NOW};
use core_types::codec::{Block, Wire};
use node_rpc::hex::encode;
use serde_json::{json, Value};

const PAYEE: [u8; 32] = [0x33; 32];

fn id(node: &TestNode, height: u64) -> Value {
    node.call("getblock", json!({ "height": height }))["id"].clone()
}

fn work_above(node: &TestNode, height: u64) -> Value {
    node.call("getworkabove", json!({ "block_id": id(node, height) }))
}

/// `2^256 / 16` rounded: the easiest target needs `floor(2^256 / (2^252 + 1)) = 15` hashes.
#[test]
fn work_at_one_difficulty() {
    let node = TestNode::new("work");
    node.grow(&PAYEE, 5);
    let work = |height: u64| work_above(&node, height);
    let expected = |blocks: u64, work: &str| {
        json!({
            "blocks": blocks,
            "work": format!("{work:0>64}"),
            "blocks_at_tip_difficulty": blocks,
        })
    };
    assert_eq!(work(5), expected(1, "f"));
    assert_eq!(work(3), expected(3, "2d")); // 45
    assert_eq!(work(1), expected(5, "4b")); // 75
                                            // Genesis has no work, but is a block.
    let mut genesis = expected(6, "4b");
    genesis["blocks_at_tip_difficulty"] = json!(5);
    assert_eq!(work(0), genesis);
}

/// Every block of this chain is found in second 1, so each comes 120 s earlier than planned and
/// the difficulty rises by a factor of `2^(120 / 172,800)`. The first block still has the easiest
/// target and 15 hashes of work. For the next ones `2^256 / target` is a little above 16, which
/// makes 16 hashes each.
#[test]
fn work_at_two_difficulties() {
    let node = TestNode::with("two", quick_rules(), || 1);
    node.grow(&PAYEE, 4);
    assert_eq!(
        work_above(&node, 1),
        json!({
            "blocks": 4,
            "work": format!("{:0>64}", "3f"), // 15 + 3 × 16 = 63
            "blocks_at_tip_difficulty": 3,    // 63 / 16 = 3.9
        })
    );
    let info = node.call("getchaininfo", json!({}));
    assert_eq!(info["chain_work"], format!("{:0>96}", "3f"));
}

#[test]
fn a_block_that_is_not_active_has_no_work_above_it() {
    let (a, b) = (TestNode::new("a"), TestNode::new("b"));
    let lost = a.grow(&PAYEE, 1);
    let lost_id = id(&a, 1);
    let winning = b.grow(&[0x44; 32], 2);
    assert_eq!(a.submit(&winning[1]), "unknown_parent");
    assert_eq!(a.submit(&winning[0]), "side_branch");
    assert!(a
        .call("getworkabove", json!({ "block_id": lost_id }))
        .is_object());
    assert_eq!(a.submit(&winning[1]), "active");
    assert_eq!(
        a.call("getworkabove", json!({ "block_id": lost_id })),
        Value::Null
    );
    let unknown = json!({ "block_id": encode(&[9; 32]) });
    assert_eq!(a.call("getworkabove", unknown), Value::Null);
    assert_eq!(id(&a, 1), id(&b, 1));
    assert_eq!(a.submit(&lost[0]), "side_branch");
}

#[test]
fn blocks_by_height() {
    let node = TestNode::new("height");
    let blocks = node.grow(&PAYEE, 2);
    let found = node.call("getblock", json!({ "height": 2 }));
    assert_eq!(found["block"], encode(&blocks[1]));
    assert_eq!(node.call("getblock", json!({ "height": 3 })), Value::Null);
    let info = node.call("getchaininfo", json!({}));
    assert_eq!((&info["height"], &info["tip"]), (&json!(2), &found["id"]));
}

/// The first block may create `floor(C / (1 + K))` atoms, with `C = 2,100,000,000,000,000` and
/// `K = 2,629,800`: 798,539,509.
#[test]
fn the_first_template() {
    let node = TestNode::new("first");
    let (block, template) = node.mine(&PAYEE);
    assert_eq!(template["height"], 1);
    assert_eq!(template["reward_atoms"], 798_539_509);
    assert_eq!(template["fee_atoms"], 0);
    // 2^252
    assert_eq!(template["target"], format!("10{}", "0".repeat(62)));
    let block = Block::decode(&block).unwrap();
    assert_eq!(block.header.timestamp.get(), NOW);
    assert_eq!(block.txs.as_slice().len(), 1);
}

/// A block may be 900 seconds ahead of this computer's clock. One further ahead is not judged,
/// because it is valid later.
#[test]
fn a_block_from_the_future_waits() {
    let node = TestNode::new("now");
    let edge = TestNode::with("edge", quick_rules(), || NOW + 900);
    let ahead = TestNode::with("ahead", quick_rules(), || NOW + 901);
    assert_eq!(node.submit(&ahead.grow(&PAYEE, 1)[0]), "too_early");
    assert_eq!(node.call("getchaininfo", json!({}))["height"], 0);
    assert_eq!(node.submit(&edge.grow(&PAYEE, 1)[0]), "active");
}

#[test]
fn bad_blocks() {
    let node = TestNode::new("bad");
    let (good, _) = node.mine(&PAYEE);
    let mut unmined = good.clone();
    unmined[..32].fill(0xff);
    let mut damaged = good.clone();
    *damaged.last_mut().unwrap() ^= 1;
    for block in [&unmined, &damaged, &good[..100].to_vec(), &vec![]] {
        assert_eq!(node.submit(block), "invalid");
    }
    // The damaged copy did not block the good one.
    assert_eq!(node.submit(&good), "active");
}
