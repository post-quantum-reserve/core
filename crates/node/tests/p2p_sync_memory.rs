//! How much memory header sync holds at its limits: G11, G12 and G21 (`docs/p2p-wire.md` §11). The
//! only test of this file, because it counts what all threads hold.

work_harness::count_all_threads!();

mod header_chain;

use core_types::codec::BlockHeader;
use header_chain::*;
use node::p2p::finder::Now;
use node::p2p::headers::MAX_SIDE_HEADERS;
use node::p2p::message::{Headers, Message};
use node::p2p::network::Verdict;
use node::p2p::peers::{Outbound, PeerId};
use node::p2p::sync::*;
use std::net::IpAddr;
use std::time::Duration;
use work_harness::{held_by_all, most_held_by_all};

const YEAR: u64 = 365 * 24 * 3_600;
const NOW: Now = Now {
    unix: START + YEAR,
    mono: Duration::ZERO,
};

fn start(min_work: u64) -> HeaderSync<TestRules> {
    HeaderSync::new(genesis(), TestRules { min_work }, quick, NOW)
}

fn connect(sync: &mut HeaderSync<TestRules>, id: u64) -> Out {
    let ip = IpAddr::from([10, id as u8, 0, 1]);
    let kind = (id < 100).then_some(Outbound::Full);
    sync.connected(PeerId(id), kind, ip, NOW)
}

fn receive(
    sync: &mut HeaderSync<TestRules>,
    id: u64,
    request_id: u32,
    headers: Vec<BlockHeader>,
) -> Out {
    let message = Headers {
        request_id,
        headers,
    };
    let (verdict, out) = sync.headers(PeerId(id), message, NOW);
    assert!(matches!(verdict, Verdict::Keep));
    out
}

#[test]
fn memory_at_the_limits() {
    // The first pass keeps 32 bytes for each answer of 2,000 headers, whatever their number.
    let mut sync = start(u64::MAX / 2);
    let base = held_by_all();
    let mut out = connect(&mut sync, 1);
    let mut tip = genesis();
    let (answers, mut peak) = (150, 0);
    for _ in 0..answers {
        let [(PeerId(1), Message::GetHeaders(request))] = out.as_slice() else {
            panic!("{out:?}")
        };
        let id = request.locator[0];
        let mut part = Chain {
            hash: quick,
            ids: vec![id],
            headers: vec![tip],
        };
        // All at one time, so that the chain can be long.
        (0..2_000).for_each(|_| part.add(START, EASY, 1));
        tip = part.headers.pop().unwrap();
        let mut headers = part.headers.split_off(1);
        headers.push(tip.clone());
        let request_id = request.request_id;
        let before = held_by_all();
        out = receive(&mut sync, 1, request_id, headers);
        peak = peak.max(most_held_by_all() - before);
    }
    let held = held_by_all() - base;
    println!("sync: {held} bytes after {answers} answers");
    // A vector may have twice the room it needs. The rest is the state of the sync and the peer.
    assert!(held < 2 * 32 * answers + 6_000, "{held}");
    assert_eq!(sync.syncs(), 1);
    // While an answer is checked, a copy of its headers with their IDs and work.
    println!("sync: {peak} bytes more while it checks an answer");
    assert!(peak < 2_000 * 250, "{peak}");
    drop((sync, out, tip));

    // 1,024 headers that wait. Each keeps the end of its chain with eleven links.
    let chain = Chain::new(quick).grow(20, EASY, 1);
    let mut sync = start(0);
    for header in &chain.headers {
        sync.add_own(header.clone());
    }
    let base = held_by_all();
    for id in 100..132 {
        connect(&mut sync, id);
        for n in 0..32 {
            let salt = n as u8 + 1;
            let new = header(chain.tip(), START + YEAR + 1_000 + id, EASY, salt);
            receive(&mut sync, id, 0, vec![new]);
        }
    }
    assert_eq!(sync.deferred(), MAX_DEFERRED);
    let held = held_by_all() - base;
    println!("deferred: {held} bytes");
    assert!(held < 2 << 20, "{held}");
    drop(sync);

    // The header index with 100,000 headers beside the best chain.
    let mut sync = start(0);
    let side = Chain::new(quick).grow(MAX_SIDE_HEADERS, EASY, 1);
    let best = Chain::new(quick).grow(200, HARD, 2);
    let own = held_by_all();
    for header in best.headers.iter().chain(&side.headers) {
        sync.add_own(header.clone());
    }
    assert_eq!(sync.tree().count(), 1 + 200 + MAX_SIDE_HEADERS);
    let held = held_by_all() - own;
    println!("index: {held} bytes, {} each", held / 100_201);
    assert!(held < 100_201 * 500, "{held}");
    // One more: a walk over all of them.
    let one = Chain::new(quick).grow(1, EASY, 3);
    let before = held_by_all();
    sync.add_own(one.headers[1].clone());
    assert_eq!(sync.tree().count(), 1 + 200 + 90_000 + 1);
    println!("trim: {} bytes more", most_held_by_all() - before);
}
