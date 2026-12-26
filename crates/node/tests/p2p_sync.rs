//! Header sync (`docs/p2p-wire.md` §7) and its limits in §11: C10, C11, C20, C22, G11 to G13, G21 and
//! G24, each at the limit and one past it, and with honest peers only. No socket and no clock is
//! involved. Expected values come from the document or are worked out by hand.

mod header_chain;

use core_types::codec::BlockHeader;
use core_types::Hash32;
use header_chain::*;
use node::p2p::finder::Now;
use node::p2p::headers::{Missing, MAX_SIDE_HEADERS, SIDE_HEADERS_KEPT};
use node::p2p::message::{GetHeaders, Headers, Message};
use node::p2p::network::Verdict;
use node::p2p::peers::{Check, Outbound, PeerId};
use node::p2p::sync::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;

const YEAR: u64 = 365 * 24 * 3_600;

/// `t` seconds after the node started, a year after genesis.
fn at(t: u64) -> Now {
    Now {
        unix: START + YEAR + t,
        mono: Duration::from_secs(t),
    }
}

fn chain() -> Chain {
    Chain::new(quick)
}

/// A node, the time, and what waits to be answered.
struct Node {
    sync: HeaderSync<TestRules>,
    time: u64,
    asked: BTreeMap<PeerId, GetHeaders>,
    announced: Vec<(PeerId, Headers)>,
}

fn ip(n: u64) -> IpAddr {
    IpAddr::from([10, (n >> 8) as u8, n as u8, 1])
}

impl Node {
    fn new(min_work: u64) -> Self {
        Node {
            sync: HeaderSync::new(tree(quick), TestRules { min_work }, quick, at(0)),
            time: 0,
            asked: BTreeMap::new(),
            announced: Vec::new(),
        }
    }

    /// A node that has this chain and has finished its first sync.
    fn with(chain: &Chain) -> Self {
        let mut node = Node::new(0);
        node.own(chain);
        node.sync.first_sync_done();
        // A first peer that has nothing new ends the first header sync.
        node.connect(999, true, ip(999));
        node.answer(999, &[]);
        assert!(node.sync.is_ready());
        node.close(999);
        node.announced.clear();
        node
    }

    fn own(&mut self, chain: &Chain) {
        assert!(self.sync.add_own_chain(chain.headers.clone()));
        self.sync.activate(chain.tip()).unwrap();
    }

    fn out(&mut self, out: Out) {
        for (peer, message) in out {
            match message {
                Message::GetHeaders(g) => {
                    // C10
                    assert!(
                        self.asked.insert(peer, g).is_none(),
                        "two requests to {peer:?}"
                    );
                }
                Message::Headers(h) => self.announced.push((peer, h)),
                other => panic!("{other:?}"),
            }
        }
        assert!(self.sync.syncs() <= MAX_SYNCS);
    }

    fn connect(&mut self, id: u64, outbound: bool, ip: IpAddr) {
        self.connect_as(id, outbound.then_some(Outbound::Full), ip);
    }

    fn connect_as(&mut self, id: u64, kind: Option<Outbound>, ip: IpAddr) {
        let out = self.sync.connected(PeerId(id), kind, ip, at(self.time));
        self.out(out);
    }

    fn close(&mut self, id: u64) {
        self.asked.remove(&PeerId(id));
        let out = self.sync.closed(PeerId(id), at(self.time));
        self.out(out);
    }

    /// Moves the time in steps of one second.
    fn until(&mut self, time: u64) {
        while self.time < time {
            self.time += 1;
            let out = self.sync.tick(at(self.time));
            self.out(out);
        }
    }

    fn is_asked(&self, id: u64) -> bool {
        self.asked.contains_key(&PeerId(id))
    }

    /// Answers the outstanding request of a peer.
    fn answer(&mut self, id: u64, headers: &[BlockHeader]) -> Verdict {
        let request = self.asked.remove(&PeerId(id)).expect("nothing was asked");
        self.receive(id, request.request_id, headers)
    }

    /// Answers as a node with this chain does. Returns how many headers that took.
    fn serve(&mut self, id: u64, chain: &Chain) -> usize {
        let headers = honest(&self.asked[&PeerId(id)], chain);
        assert!(matches!(self.answer(id, &headers), Verdict::Keep));
        headers.len()
    }

    /// Serves until nothing more is asked.
    fn serve_all(&mut self, id: u64, chain: &Chain) {
        while self.is_asked(id) {
            self.serve(id, chain);
        }
    }

    fn receive(&mut self, id: u64, request_id: u32, headers: &[BlockHeader]) -> Verdict {
        let headers = headers.to_vec();
        let message = Headers {
            request_id,
            headers,
        };
        let (verdict, out) = self.sync.headers(PeerId(id), message, at(self.time));
        self.out(out);
        verdict
    }

    fn best(&self) -> Hash32 {
        self.sync.tree().best()
    }
}

/// What an honest node with this chain answers.
fn honest(request: &GetHeaders, chain: &Chain) -> Vec<BlockHeader> {
    let known = |id: &Hash32| chain.ids.iter().position(|i| i == id);
    let from = request.locator.iter().find_map(known).unwrap() + 1;
    let ids = chain.ids[from..].iter().take(2_000);
    let count = ids.clone().position(|id| *id == request.stop_id);
    let count = count.map_or(ids.len(), |at| at + 1);
    chain.headers[from..from + count].to_vec()
}

fn is_keep(verdict: Verdict) -> bool {
    matches!(verdict, Verdict::Keep)
}

fn is_charge(verdict: Verdict) -> bool {
    matches!(verdict, Verdict::Charge)
}

fn is_disconnect(verdict: Verdict) -> bool {
    matches!(verdict, Verdict::Disconnect)
}

// ---------------------------------------------------------------- the tree

#[test]
fn test_rules() {
    assert_eq!((work_of(EASY), work_of(HARD)), (EASY_WORK, HARD_WORK));
}

/// The last ten IDs, then steps that double, then genesis.
#[test]
fn locators() {
    let main = chain().grow(100, EASY, 1);
    let mut node = Node::new(0);
    node.own(&main);
    let heights = |ids: &[Hash32], chain: &Chain| -> Vec<usize> {
        let height = |id| chain.ids.iter().position(|i| i == id).unwrap();
        ids.iter().map(height).collect()
    };
    let ids = node.sync.tree().locator(&main.tip());
    let expected = [
        100, 99, 98, 97, 96, 95, 94, 93, 92, 91, 89, 85, 77, 61, 29, 0,
    ];
    assert_eq!(heights(&ids, &main), expected);
    // Short chains name every header once.
    assert_eq!(node.sync.tree().locator(&main.ids[0]), [main.ids[0]]);
    let ids = node.sync.tree().locator(&main.ids[3]);
    assert_eq!(heights(&ids, &main), [3, 2, 1, 0]);
    let ids = node.sync.tree().locator(&main.ids[12]);
    assert_eq!(
        heights(&ids, &main),
        [12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 1, 0]
    );

    // From a branch of any length into the best chain.
    for branch in [1, 5, 10, 11, 12, 40] {
        let side = main.clone().cut(100 - branch - 1).grow(branch, EASY, 2);
        assert!(node.sync.add_own_chain(side.headers.clone()));
        assert_eq!(node.best(), main.tip());
        let ids = node.sync.tree().locator(&side.tip());
        let expected: Vec<_> = expected
            .iter()
            .map(|h: &usize| h.saturating_sub(1))
            .collect();
        // One lower than above, except that 29 - 1 = 28 and genesis stays.
        assert_eq!(heights(&ids, &side), expected);
    }
}

#[test]
fn chain_ends() {
    let main = chain().grow(15, HARD, 1);
    let mut node = Node::new(0);
    node.own(&main);
    let tree = node.sync.tree();
    for height in [0, 1, 9, 10, 11, 15] {
        let end = tree.end(&main.ids[height]).unwrap();
        assert_eq!(end.height, height as u64);
        assert_eq!(end.work, work(height as u64 * HARD_WORK));
        assert_eq!(end.tip().id, main.ids[height]);
        assert_eq!(end.genesis.id, main.ids[0]);
        // The median time rule needs the last eleven.
        let recent: Vec<_> = end.recent().iter().map(|l| l.id).collect();
        assert_eq!(recent, main.ids[(height + 1).saturating_sub(11)..=height]);
        assert_eq!(
            end.recent()[0].timestamp,
            START + 120 * (height as u64 + 1).saturating_sub(11)
        );
    }
    assert_eq!(tree.end(&[9; 32]), None);
}

/// The best chain has the most work, and the first one wins a tie.
#[test]
fn best_and_active_chain() {
    let short = chain().grow(4, HARD, 1);
    let long = short.clone().cut(2).grow(1_000, EASY, 2);
    let tie = short.clone().cut(2).grow(2, HARD, 3);
    let better = short.clone().cut(1).grow(4, HARD, 4);
    let mut node = Node::new(0);
    node.own(&short);
    let mut add = |chain: &Chain| {
        assert!(node.sync.add_own_chain(chain.headers.clone()));
        node.best()
    };
    // 1,000 × 15 is less than one more block of 16,383.
    assert_eq!(add(&long), short.tip());
    assert_eq!(add(&tie), short.tip());
    assert_eq!(add(&better), better.tip());
    let tree = node.sync.tree();
    assert_eq!((tree.best_height(), tree.active_height()), (5, 4));
    let best: Vec<_> = (0..=6).map(|h| tree.best_at(h)).collect();
    let expected: Vec<_> = better.ids.iter().copied().map(Some).chain([None]).collect();
    assert_eq!(best, expected);
    // A header without its parent is not taken.
    assert!(!node.sync.add_own(header([5; 32], START, EASY, 1)));
}

// ---------------------------------------------------------------- the first sync

/// Without a threshold one pass is enough. Then the other outbound peers are asked, and the chain
/// with the most work wins.
#[test]
fn first_sync_and_the_other_peers() {
    let main = chain().grow(4_500, EASY, 1);
    let better = main.clone().cut(4_400).grow(101, EASY, 2);
    let mut node = Node::new(0);
    // An inbound peer is not asked, nor are more outbound ones than one.
    node.connect(1, false, ip(1));
    assert!(!node.is_asked(1));
    node.connect(2, true, ip(2));
    node.connect(3, true, ip(3));
    node.connect(4, true, ip(4));
    assert_eq!(node.asked.len(), 1);
    assert_eq!(node.asked[&PeerId(2)].locator, [main.ids[0]]);
    assert_eq!(node.serve(2, &main), 2_000);
    // The next part follows the last header.
    let next = node.asked[&PeerId(2)].clone();
    assert_eq!(next.locator, [main.ids[2_000], main.ids[0]]);
    assert_eq!(next.stop_id, [0; 32]);
    assert_eq!(node.serve(2, &main), 2_000);
    assert!(!node.sync.is_ready());
    let told_all = |node: &Node| [2, 3, 4].map(|id| node.sync.has_told_all(PeerId(id)));
    assert_eq!(told_all(&node), [false; 3]);
    assert_eq!(node.serve(2, &main), 500);
    assert_eq!((node.best(), node.sync.syncs()), (main.tip(), 0));

    // Now all the others. The steps of the locator end 9, 11, 15, 23, 39, 71 and 135 below its tip,
    // so the first ID that the better chain has is at 4,365.
    assert!(!node.is_asked(2) && !node.is_asked(1));
    assert_eq!(told_all(&node), [true, false, false]);
    node.serve(3, &main);
    assert!(!node.sync.is_ready());
    assert_eq!(node.serve(4, &better), 4_501 - 4_365);
    assert_eq!(node.best(), better.tip());
    assert!(node.sync.is_ready());
    assert_eq!(told_all(&node), [true; 3]);
    node.close(2);
    assert_eq!(told_all(&node), [false, true, true]);
}

/// A block that came after the node had caught up, and before its first sync ended, is announced
/// then to those that do not have it.
#[test]
fn the_end_of_the_first_sync_announces_the_tip() {
    let main = chain().grow(4, EASY, 1);
    let old = main.clone().cut(3);
    let mut node = Node::new(0);
    node.connect(1, true, ip(1));
    node.serve_all(1, &old);
    node.connect(2, false, ip(2));
    node.own(&old);
    // The node makes block 4.
    assert!(node.sync.add_own(main.headers[4].clone()));
    let (_, out) = node.sync.activate(main.tip()).unwrap();
    assert_eq!(out.len(), 0);
    node.receive(2, 0, &main.headers[1..=4]);
    node.sync.first_sync_done();
    let out = node.sync.take_out();
    node.out(out);
    let news = Headers {
        request_id: 0,
        headers: vec![main.headers[4].clone()],
    };
    assert_eq!(node.announced, [(PeerId(1), news)]);
    // Only once.
    node.sync.first_sync_done();
    assert_eq!(node.sync.take_out().len(), 0);
}

/// So does a node that has had no outbound peer for 10 minutes. The first node of a network makes
/// blocks before it has anyone to sync with.
#[test]
fn a_lone_node_announces_the_tip() {
    let main = chain().grow(4, EASY, 1);
    let mut node = Node::new(0);
    node.own(&main);
    node.connect(1, false, ip(1));
    node.connect(2, false, ip(2));
    node.receive(2, 0, &main.headers[1..=4]);
    node.until(599);
    assert_eq!(node.announced, []);
    node.until(600);
    let news = Headers {
        request_id: 0,
        headers: vec![main.headers[4].clone()],
    };
    assert_eq!(node.announced, [(PeerId(1), news)]);
    // Only once.
    node.until(700);
    node.sync.first_sync_done();
    let out = node.sync.take_out();
    node.out(out);
    assert_eq!(node.announced.len(), 1);

    // Everybody has genesis.
    let mut node = Node::new(0);
    node.connect(1, false, ip(1));
    node.until(600);
    assert_eq!(node.announced, []);
}

/// A peer that this node dials does not ask it for headers. So a node that serves says what it has,
/// also if it has got nothing new since. It tells no temporary peer (`docs/p2p-wire.md` §10.1).
#[test]
fn a_new_outbound_peer_hears_of_the_tip() {
    let main = chain().grow(4, EASY, 1);
    let mut node = Node::new(0);
    node.own(&main);
    // As `pqr-node` does at a start with a recent chain, before it has any peer.
    node.sync.first_sync_done();
    assert_eq!(node.sync.take_out().len(), 0);
    node.connect(1, true, ip(1));
    node.connect(2, false, ip(2));
    node.connect_as(3, Some(Outbound::Temporary), ip(3));
    let news = Headers {
        request_id: 0,
        headers: vec![main.headers[4].clone()],
    };
    assert_eq!(node.announced, [(PeerId(1), news)]);

    // During the first sync nothing is announced, and everybody has genesis.
    let mut node = Node::new(0);
    node.own(&main);
    node.connect(1, true, ip(1));
    assert_eq!(node.announced, []);
    let mut node = Node::new(0);
    node.sync.first_sync_done();
    node.connect(1, true, ip(1));
    assert_eq!(node.announced, []);
}

/// A peer that does not answer delays the choice of a chain by 60 s at most.
#[test]
fn silent_peers_delay_the_choice_for_a_minute() {
    let mut node = Node::new(0);
    node.connect(1, true, ip(1));
    node.connect(2, true, ip(2));
    node.until(5);
    assert!(is_keep(node.answer(1, &[])));
    node.until(64);
    assert!(!node.sync.is_ready());
    node.until(65);
    assert!(node.sync.is_ready());
}

/// An inbound peer cannot end the first header sync before the node reaches its own peers, but it
/// can help a node that reaches none.
#[test]
fn inbound_peers_come_last() {
    let mut node = Node::new(0);
    node.connect(1, false, ip(1));
    node.until(599);
    assert!(!node.is_asked(1));
    node.until(600);
    assert!(node.is_asked(1));

    let mut node = Node::new(0);
    node.connect(1, false, ip(1));
    node.until(500);
    node.connect(2, true, ip(2));
    node.until(1_099);
    node.close(2);
    node.until(1_600);
    assert!(!node.is_asked(1));
    node.until(1_699);
    assert!(node.is_asked(1));
}

/// Below the threshold nothing is stored. The second pass asks for the same ranges, and the headers
/// after them need no second request.
#[test]
fn two_passes() {
    let main = chain().grow(7_000, EASY, 1);
    // Reached with header 4,001, in the third answer.
    let mut node = Node::new(4_001 * EASY_WORK);
    node.connect(1, true, ip(1));
    let ranges = [
        // first pass
        (0, 0, 2_000),
        (2_000, 0, 2_000),
        (4_000, 0, 2_000),
        // second pass
        (0, 2_000, 2_000),
        (2_000, 4_000, 2_000),
        (4_000, 6_000, 2_000),
        // the rest
        (6_000, 0, 1_000),
    ];
    let stored = [1, 1, 1, 2_001, 4_001, 6_001, 7_001];
    for ((from, stop, count), stored) in ranges.into_iter().zip(stored) {
        let request = &node.asked[&PeerId(1)];
        assert_eq!(request.locator[0], main.ids[from]);
        let expected = if stop == 0 { [0; 32] } else { main.ids[stop] };
        assert_eq!(request.stop_id, expected);
        assert_eq!(node.serve(1, &main), count);
        assert_eq!(node.sync.tree().count(), stored);
    }
    assert!(node.asked.is_empty());
    assert_eq!(node.best(), main.tip());
}

/// The threshold at its exact value: in one answer, no second pass.
#[test]
fn threshold() {
    let main = chain().grow(100, EASY, 1);
    for (min_work, stored) in [(100 * EASY_WORK, 101), (100 * EASY_WORK + 1, 1)] {
        let mut node = Node::new(min_work);
        node.connect(1, true, ip(1));
        let headers = main.headers[1..].to_vec();
        node.answer(1, &headers);
        assert_eq!(node.sync.tree().count(), stored);
    }
    // The end of the chain in the last answer of the first pass.
    let main = chain().grow(2_100, EASY, 1);
    let mut node = Node::new(2_100 * EASY_WORK);
    node.connect(1, true, ip(1));
    for count in [2_000, 100, 2_000, 100] {
        assert_eq!(node.serve(1, &main), count);
    }
    assert_eq!(node.best(), main.tip());
    assert!(node.asked.is_empty());
    // An empty last answer.
    let main = chain().grow(4_000, EASY, 1);
    let mut node = Node::new(3_000 * EASY_WORK);
    node.connect(1, true, ip(1));
    for count in [2_000, 2_000, 2_000, 2_000, 0] {
        assert_eq!(node.serve(1, &main), count);
    }
    assert_eq!(node.best(), main.tip());
    assert!(node.sync.is_ready());
}

/// C22: a peer whose chain has too little work gets no `getheaders` for 10 minutes, not even on a new
/// connection.
#[test]
fn too_little_work() {
    let main = chain().grow(2_100, EASY, 1);
    let mut node = Node::new(2_101 * EASY_WORK);
    node.connect(1, true, ip(1));
    node.until(100);
    node.serve(1, &main);
    node.serve(1, &main);
    assert_eq!((node.sync.syncs(), node.sync.tree().count()), (0, 1));
    // Another peer of the same address, and one of another.
    node.connect(2, true, ip(1));
    node.connect(3, true, ip(3));
    assert!(!node.is_asked(2) && node.is_asked(3));
    node.close(3);
    node.until(699);
    assert!(node.asked.is_empty());
    node.until(700);
    // Peer 2 has had no turn yet.
    assert!(node.is_asked(2));
}

/// A wrong last answer in the second pass costs only that answer: the next peer goes on from the
/// headers that did match.
#[test]
fn second_pass_does_not_match() {
    let main = chain().grow(7_000, EASY, 1);
    let mut node = Node::new(5_000 * EASY_WORK);
    node.connect(1, true, ip(1));
    node.connect(2, true, ip(2));
    for _ in 0..4 {
        node.serve(1, &main);
    }
    assert_eq!(node.sync.tree().count(), 2_001);
    // The peer has reorganized. It keeps its connection.
    let other = main.clone().cut(3_000).grow(4_000, EASY, 2);
    node.serve(1, &other);
    assert_eq!(node.sync.tree().count(), 2_001);
    assert!(!node.is_asked(1));
    assert_eq!(node.asked[&PeerId(2)].locator[0], main.ids[2_000]);
    // Its chain is now known to have enough work only up to there, so there are two passes again.
    node.serve_all(2, &main);
    assert_eq!(node.best(), main.tip());

    // Too short an answer does not match either, and one that starts elsewhere fails too.
    for wrong in [&main.headers[1..2_000], &main.headers[1..1]] {
        let mut node = Node::new(5_000 * EASY_WORK);
        node.connect(1, true, ip(1));
        (0..3).for_each(|_| {
            node.serve(1, &main);
        });
        assert!(is_keep(node.answer(1, wrong)));
        assert_eq!((node.sync.syncs(), node.sync.tree().count()), (0, 1));
    }
    // The answer to the second request begins after genesis, which its locator also names.
    let mut node = Node::new(5_000 * EASY_WORK);
    node.connect(1, true, ip(1));
    node.serve(1, &main);
    assert!(is_keep(node.answer(1, &main.headers[1..2_001])));
    assert_eq!(node.sync.syncs(), 0);
}

/// The headers that matched are on a branch beside the best chain. The next sync still begins there.
#[test]
fn a_failed_sync_leaves_a_branch() {
    let main = chain().grow(5_000, HARD, 1);
    // The threshold is the work of 5,000 − 720 = 4,280 blocks: the third answer reaches it.
    let rival = chain().grow(8_000, HARD, 2);
    let lie = rival.clone().cut(3_000).grow(5_000, HARD, 3);
    let mut node = Node::with(&main);
    node.connect(1, true, ip(1));
    for _ in 0..4 {
        assert_eq!(node.serve(1, &rival), 2_000);
    }
    assert_eq!(node.sync.tree().count(), 7_001);
    node.serve(1, &lie);
    assert_eq!((node.sync.syncs(), node.best()), (0, main.tip()));
    // The next peer is first asked what it has, and then for the headers after the branch.
    node.connect(2, true, ip(2));
    assert_eq!(node.serve(2, &rival), 2_000);
    assert_eq!(node.sync.tree().count(), 7_001);
    node.serve_all(2, &rival);
    assert_eq!(node.best(), rival.tip());
}

/// A header that breaks a rule disconnects in every pass and in an announcement.
#[test]
fn invalid_headers_disconnect() {
    let main = chain().grow(4_500, EASY, 1);
    let mut bad = main.clone();
    bad.add(START + YEAR, EASY, 0xff);
    let mut early = main.clone();
    early.add(START, EASY, 1);
    for wrong in [&bad, &early] {
        for (min_work, answers) in [(0, 2), (100_000 * EASY_WORK, 2)] {
            let mut node = Node::new(min_work);
            node.connect(1, true, ip(1));
            for _ in 0..answers {
                node.serve(1, wrong);
            }
            let last = &wrong.headers[4_001..];
            assert!(is_disconnect(node.answer(1, last)));
            // Not even the valid ones of that answer are stored.
            let stored = if min_work == 0 { 4_001 } else { 1 };
            assert_eq!(node.sync.tree().count(), stored);
            assert_eq!(node.sync.syncs(), 0);
        }
        let mut node = Node::with(&main);
        node.connect(1, false, ip(1));
        assert!(is_disconnect(node.receive(1, 0, &wrong.headers[4_501..])));
        // And in the answer to a first question.
        node.connect(2, true, ip(2));
        assert!(is_disconnect(node.answer(2, &wrong.headers[4_501..])));
    }
}

/// Nobody can have mined a height above `1 + ⌊(now + 900 − genesis time) / 120⌋ + 362,880`.
#[test]
fn height_bound() {
    // now − genesis = 60 s, so the bound is 1 + 8 + 362,880.
    const BOUND: usize = 362_889;
    let now = Now {
        unix: START + 60,
        mono: Duration::ZERO,
    };
    let mut long = chain();
    for _ in 0..=BOUND {
        long.add(START, EASY, 1);
    }
    let rules = TestRules { min_work: 0 };
    let mut sync = HeaderSync::new(tree(quick), rules, quick, now);
    assert!(sync.add_own_chain(long.headers[1..BOUND].to_vec()));
    assert_eq!(sync.tree().best_height(), BOUND as u64 - 1);
    sync.connected(PeerId(1), None, ip(1), now);
    let mut announce = |n: usize| {
        let headers = vec![long.headers[n].clone()];
        let request_id = 0;
        let message = Headers {
            request_id,
            headers,
        };
        sync.headers(PeerId(1), message, now).0
    };
    assert!(is_keep(announce(BOUND)));
    assert!(is_disconnect(announce(BOUND + 1)));
}

/// What brings nothing new is charged, or a peer could have it checked again for nothing.
#[test]
fn useless_answers_are_charged() {
    let main = chain().grow(1_000, HARD, 1);
    let mut node = Node::with(&main);
    node.connect(1, true, ip(1));
    // Known headers. The peer pretends that it has only the last ID of the locator.
    assert!(is_charge(node.answer(1, &main.headers[1..])));
    // Too little work: the threshold is at 280 blocks.
    node.connect(2, true, ip(2));
    let side = chain().grow(279, HARD, 2);
    assert!(is_charge(node.answer(2, &side.headers[1..])));
    assert_eq!(node.sync.tree().count(), 1_001);
    node.connect(3, true, ip(3));
    let side = chain().grow(280, HARD, 2);
    assert!(is_keep(node.answer(3, &side.headers[1..])));
    assert_eq!(node.sync.tree().count(), 1_281);
}

/// A peer announces a header with an unknown parent, and then sends the chain that the node has, from
/// genesis on. Each answer is full, so this becomes a sync, which has failed when it brings nothing.
/// Otherwise the peer could repeat it (lesson L-261222-xsbe).
#[test]
fn a_known_chain_is_sent_once() {
    // The best chain ends in the middle of an answer, at the end of one, or at that of the first.
    for blocks in [9_000, 8_000, 2_000] {
        let main = chain().grow(blocks, HARD, 1);
        for outbound in [false, true] {
            let mut node = Node::with(&main);
            node.connect(1, outbound, ip(1));
            if outbound {
                node.answer(1, &[]);
            }
            let unknown = [header([5; 32], START + YEAR, EASY, 1)];
            assert!(is_keep(node.receive(1, 0, &unknown)));
            node.answer(1, &main.headers[1..=2_000]);
            node.serve_all(1, &main);
            assert_eq!(node.sync.syncs(), 0);
            // It is not asked again for 10 minutes, also after it connected again.
            node.receive(1, 0, &unknown);
            assert!(!node.is_asked(1));
            node.close(1);
            node.connect(1, outbound, ip(1));
            node.receive(1, 0, &unknown);
            node.until(599);
            assert!(!node.is_asked(1));
            node.until(600);
            assert!(node.is_asked(1));
        }
    }
}

/// The same for a peer that had to wait for a place first.
#[test]
fn a_known_chain_after_waiting() {
    let main = chain().grow(9_000, HARD, 1);
    let mut node = Node::with(&main);
    let unknown = [header([5; 32], START + YEAR, EASY, 1)];
    node.connect(1, false, ip(1));
    node.receive(1, 0, &unknown);
    node.serve(1, &chain().grow(9_000, EASY, 2));
    node.connect(2, false, ip(2));
    node.receive(2, 0, &unknown);
    assert!(is_charge(node.answer(2, &main.headers[1..=2_000])));
    node.close(1);
    // Now it gets the place, and pretends to know nothing but genesis of the locator.
    assert!(node.is_asked(2));
    node.answer(2, &main.headers[1..=2_000]);
    node.serve_all(2, &main);
    assert_eq!(node.sync.syncs(), 0);
    node.receive(2, 0, &unknown);
    assert!(!node.is_asked(2));
}

/// An honest peer that has one block more than a long chain which the node knows has not failed.
#[test]
fn a_long_chain_with_something_new() {
    let main = chain().grow(9_000, HARD, 1);
    let next = main.clone().grow(1, HARD, 1);
    let mut node = Node::with(&main);
    node.connect(1, false, ip(1));
    node.receive(1, 0, &[header([5; 32], START + YEAR, EASY, 1)]);
    node.answer(1, &next.headers[1..=2_000]);
    node.serve_all(1, &next);
    assert_eq!(node.best(), next.tip());
    node.receive(1, 0, &[header([5; 32], START + YEAR, EASY, 1)]);
    assert!(node.is_asked(1));
}

/// Nor has one whose only answer with headers was full, and new.
#[test]
fn one_full_answer() {
    let main = chain().grow(1_000, HARD, 1);
    let next = main.clone().grow(2_000, HARD, 1);
    let mut node = Node::with(&main);
    node.connect(1, false, ip(1));
    let unknown = [header([5; 32], START + YEAR, EASY, 1)];
    node.receive(1, 0, &unknown);
    assert_eq!(node.serve(1, &next), 2_000);
    assert_eq!(node.serve(1, &next), 0);
    assert_eq!((node.best(), node.sync.syncs()), (next.tip(), 0));
    node.receive(1, 0, &unknown);
    assert!(node.is_asked(1));
}

/// A peer that breaks a rule in its first answer is disconnected, and may not repeat that at once.
#[test]
fn a_false_answer_is_sent_once() {
    let main = chain().grow(5_000, HARD, 1);
    let mut wrong = main.clone().cut(1_999);
    wrong.add(START + YEAR, HARD, 0xff);
    for outbound in [false, true] {
        let mut node = Node::with(&main);
        let ask = |node: &mut Node| {
            node.connect(1, outbound, ip(1));
            node.receive(1, 0, &[header([5; 32], START + YEAR, EASY, 1)]);
            node.is_asked(1)
        };
        assert!(ask(&mut node));
        assert!(is_disconnect(node.answer(1, &wrong.headers[1..])));
        node.close(1);
        assert!(!ask(&mut node));
        node.until(600);
        assert!(node.is_asked(1));
    }
}

// ---------------------------------------------------------------- slow peers

/// One slow outbound sync, which has checked 2,000 headers of `main`, and others that can take the
/// second place.
fn slow_leader(main: &Chain) -> Node {
    let mut node = Node::new(0);
    for id in 1..=3 {
        node.connect(id, true, ip(id));
    }
    node.serve(1, main);
    node.until(599);
    assert_eq!(node.sync.syncs(), 1);
    node.until(600);
    assert!(node.is_asked(2) && !node.is_asked(3));
    assert_eq!(node.sync.syncs(), 2);
    node
}

/// Every 10 minutes the second sync goes, unless it checked twice as many headers as the leader.
#[test]
fn the_slower_sync_is_replaced() {
    let main = chain().grow(30_000, EASY, 1);
    // The second begins at the best stored header, so it leads as soon as it checks one. With a
    // threshold, both begin at genesis.
    let start = || {
        let mut node = Node::new(1_000_000 * EASY_WORK);
        for id in 1..=3 {
            node.connect(id, true, ip(id));
        }
        for _ in 0..4 {
            node.serve(1, &main);
        }
        node.until(600);
        assert!(node.is_asked(2) && !node.is_asked(3));
        node.serve(1, &main);
        node
    };
    // 2,000 headers against 2,000, which is less than twice as many.
    let mut node = start();
    node.serve(2, &main);
    node.until(1_199);
    assert!(!node.is_asked(3));
    node.until(1_200);
    assert!(node.is_asked(3));
    // The answer to the request of the ended sync is no longer of use, and no offence.
    assert_eq!(node.serve(2, &main), 2_000);
    assert!(!node.is_asked(2));
    // Next time it is the turn of peer 2 again, because it has not failed.
    node.serve(1, &main);
    node.until(1_800);
    assert!(node.is_asked(2));

    // 4,000 against 2,000: it stays, although it is behind.
    let mut node = start();
    node.serve(2, &main);
    node.serve(2, &main);
    node.until(1_200);
    assert!(!node.is_asked(3));
    // What counts is the last 10 minutes only.
    node.serve(1, &main);
    node.serve(2, &main);
    node.until(1_800);
    assert!(node.is_asked(3));

    // Once it has checked more work it leads, and the first one goes.
    let mut node = start();
    for _ in 0..6 {
        node.serve(2, &main);
    }
    node.until(1_200);
    assert!(node.is_asked(3));
    node.serve(1, &main);
    assert!(!node.is_asked(1) && node.is_asked(2));
}

/// With as much work in both, the earlier leader stays.
#[test]
fn a_tie_changes_nothing() {
    let main = chain().grow(30_000, EASY, 1);
    let mut node = Node::new(1_000_000 * EASY_WORK);
    for id in 1..=3 {
        node.connect(id, true, ip(id));
    }
    node.serve(1, &main);
    node.until(600);
    node.serve(2, &main);
    // Neither checked twice as much as the other: 0 against 2,000 would keep the second.
    node.serve(1, &main);
    node.serve(2, &main);
    node.until(1_200);
    // Peer 1 checked 2,000 and peer 2 checked 4,000 in this time, so both stay.
    assert!(!node.is_asked(3));
    node.until(1_800);
    // Nobody checked anything: 0 is twice 0.
    assert!(!node.is_asked(3));
    node.serve(1, &main);
    node.serve(2, &main);
    node.until(2_400);
    assert!(node.is_asked(3));
    node.serve(1, &main);
    node.serve(2, &main);
    assert!(node.is_asked(1) && !node.is_asked(2));
}

/// On a tie, the one that led before stays, also if it is the later one of the two.
#[test]
fn a_tie_after_a_change() {
    // `floor(2²⁵⁶ / (2²⁵⁰ + 1))` is 63, so 1,875 of these weigh as much as 7,875 easy ones.
    const MIDDLE: u32 = 0x2004_0000;
    assert_eq!(work_of(MIDDLE), 63);
    let main = chain().grow(30_000, EASY, 1);
    let side = chain().grow(2_125, EASY, 2).grow(1_875, MIDDLE, 2);
    let side = side.grow(10_000, EASY, 2);
    let mut node = Node::new(6_000 * EASY_WORK);
    for id in 1..=3 {
        node.connect(id, true, ip(id));
    }
    // The first pass of peer 1.
    for _ in 0..3 {
        node.serve(1, &main);
    }
    node.until(600);
    // Its second pass, and 2,000 more: 8,000 checked, and the work of 8,000 easy ones.
    for _ in 0..4 {
        node.serve(1, &main);
    }
    // 4,000 checked, and the work of 10,000. Peer 2 leads now, and peer 1 is twice as fast.
    for _ in 0..2 {
        node.serve(2, &side);
    }
    node.until(1_200);
    assert!(node.is_asked(1) && node.is_asked(2));
    // Both checked 2,000 more, and peer 1 has as much work as peer 2 now.
    node.serve(1, &main);
    node.serve(2, &side);
    node.until(1_800);
    assert!(node.is_asked(3));
    node.serve(1, &main);
    node.serve(2, &side);
    assert!(!node.is_asked(1) && node.is_asked(2));
}

/// G11: at most one of the two syncs is with an inbound peer, and only without an outbound one that
/// could take the place.
#[test]
fn places_for_inbound_peers() {
    let main = chain().grow(30_000, EASY, 1);
    let mut node = Node::new(0);
    node.connect(1, false, ip(1));
    node.connect(2, false, ip(2));
    node.connect(3, true, ip(3));
    node.serve(3, &main);
    node.until(600);
    assert_eq!(node.asked.keys().map(|p| p.0).collect::<Vec<_>>(), [1, 3]);
    node.close(3);
    // The free place is not for peer 2.
    node.until(1_800);
    assert_eq!(node.sync.syncs(), 1);
    node.connect(4, true, ip(4));
    node.until(2_400);
    assert_eq!(node.sync.syncs(), 2);
    assert!(node.is_asked(4));

    let mut node = slow_leader(&main);
    node.connect(4, false, ip(4));
    node.serve(1, &main);
    node.until(1_200);
    assert!(node.is_asked(3) && !node.is_asked(4));
}

/// C11: 10 minutes and `deadline(2 × 144 × most headers)`. A year after genesis the height bound is
/// 1 + ⌊(31,536,000 + 900 + t) / 120⌋ + 362,880.
#[test]
fn time_for_one_sync() {
    let main = chain().grow(60_000, EASY, 1);
    let mut node = Node::new(1_000_000 * EASY_WORK);
    node.connect(1, true, ip(1));
    // At t = 6,128: 1 + 262,858 + 362,880 = 625,739 headers, 180,212,832 bytes, 5,499.6 s and
    // 30 s and 600 s more make 6,129.7 s.
    let end = 6_130;
    while node.time < end - 100 {
        node.serve(1, &main);
        node.until((node.time + 400).min(end - 1));
    }
    node.until(end - 1);
    assert_eq!(node.sync.syncs(), 1);
    node.until(end);
    assert_eq!(node.sync.syncs(), 0);
    // It counts as failed, so the peer is not asked again for 10 minutes.
    node.asked.clear();
    let answer = node.receive(1, 1, &[]);
    assert!(is_keep(answer));
    node.until(end + 599);
    assert!(!node.is_asked(1));
    node.until(end + 600);
    assert!(node.is_asked(1));
}

// ---------------------------------------------------------------- failed syncs of inbound peers

/// Lets an inbound peer announce an unknown block, and answer with a chain that has too little work.
/// Returns whether it was asked.
fn fails(node: &mut Node, id: u64, ip: IpAddr, outbound: bool) -> bool {
    let side = chain().grow(2, EASY, 9);
    node.connect(id, outbound, ip);
    assert!(is_keep(node.receive(id, 0, &side.headers[2..])));
    let asked = node.is_asked(id);
    if asked {
        node.answer(id, &side.headers[1..]);
    }
    asked
}

/// G24: 6 failures per hour, of which 2 with one address group.
#[test]
fn failures_of_inbound_peers() {
    let main = chain().grow(1_000, HARD, 1);
    let in_group = |group: u8, n: u8| IpAddr::from([10, group, n, 1]);
    let mut node = Node::with(&main);
    assert!(fails(&mut node, 1, in_group(1, 1), false));
    assert!(fails(&mut node, 2, in_group(1, 2), false));
    assert!(!fails(&mut node, 3, in_group(1, 3), false));
    node.until(100);
    assert!(fails(&mut node, 4, in_group(2, 1), false));
    assert!(fails(&mut node, 5, in_group(2, 2), false));
    assert!(fails(&mut node, 6, in_group(3, 1), false));
    // A failure with an outbound peer does not count.
    assert!(fails(&mut node, 7, in_group(4, 1), true));
    assert!(fails(&mut node, 8, in_group(5, 1), false));
    assert!(!fails(&mut node, 9, in_group(6, 1), false));
    assert!(fails(&mut node, 10, in_group(7, 1), true));
    // After an hour the first two are forgotten. Peers 3 and 9 have waited since, and both go on.
    node.until(3_599);
    assert!(!node.is_asked(3) && !node.is_asked(9));
    node.until(3_600);
    assert!(node.is_asked(3) && node.is_asked(9));
}

/// An inbound peer that leaves in the middle of its sync has failed, or it could repeat that.
#[test]
fn leaving_during_a_sync() {
    let main = chain().grow(3_000, HARD, 1);
    let long = chain().grow(5_000, EASY, 2);
    let mut node = Node::with(&main);
    for (outbound, asked_again) in [(false, false), (true, true)] {
        let ip = ip(50 + u64::from(outbound));
        node.connect(1, outbound, ip);
        node.receive(1, 0, &long.headers[5_000..]);
        node.serve(1, &long);
        assert_eq!(node.sync.syncs(), 1);
        node.close(1);
        assert_eq!(node.sync.syncs(), 0);
        node.connect(1, outbound, ip);
        node.receive(1, 0, &long.headers[5_000..]);
        assert_eq!(node.is_asked(1), asked_again);
        node.close(1);
    }
}

/// A peer with more to give waits for a place, and gets it.
#[test]
fn waiting_for_a_place() {
    let main = chain().grow(100, EASY, 1);
    let long = main.clone().grow(9_000, EASY, 1);
    let mut node = Node::with(&main);
    for id in 1..=3 {
        node.connect(id, true, ip(id));
    }
    for id in 1..=3 {
        node.serve(id, &long);
    }
    assert_eq!(node.sync.syncs(), 2);
    assert!(!node.is_asked(3));
    node.serve_all(1, &long);
    assert!(node.is_asked(3));
}

/// A free place goes to an outbound peer first, whoever connected first.
#[test]
fn outbound_peers_get_a_free_place_first() {
    let main = chain().grow(100, EASY, 1);
    let long = main.clone().grow(9_000, EASY, 1);
    let mut node = Node::with(&main);
    node.connect(1, false, ip(1));
    for id in 2..=4 {
        node.connect(id, true, ip(id));
    }
    node.serve(2, &long);
    node.serve(3, &long);
    node.receive(1, 0, &long.headers[9_100..]);
    node.serve(1, &long);
    node.serve(4, &long);
    assert!(!node.is_asked(1) && !node.is_asked(4));
    node.close(2);
    assert!(!node.is_asked(1) && node.is_asked(4));
}

/// A full answer without enough work is not stored, and without a free place it starts no sync. Then
/// it is charged. Otherwise a peer could connect again and repeat it.
#[test]
fn a_full_answer_without_a_place() {
    let main = chain().grow(10_000, HARD, 1);
    let mut node = Node::with(&main);
    let unknown = [header([5; 32], START + YEAR, EASY, 1)];
    node.connect(1, false, ip(1));
    node.receive(1, 0, &unknown);
    node.serve(1, &chain().grow(9_000, EASY, 2));
    assert_eq!(node.sync.syncs(), 1);
    let weak = chain().grow(2_000, EASY, 3);
    for id in 2..=3 {
        node.connect(id, false, ip(2));
        node.receive(id, 0, &unknown);
        assert!(is_charge(node.answer(id, &weak.headers[1..])));
        node.close(id);
    }
    assert_eq!(node.sync.tree().count(), 10_001);
}

/// C22 belongs to an address, but an inbound peer cannot use it up for an outbound one.
#[test]
fn a_shared_address() {
    let main = chain().grow(1_000, HARD, 1);
    let next = main.clone().grow(5, HARD, 1);
    let mut node = Node::with(&main);
    let same = |n: u16| IpAddr::from([0x2001, 0xdb8, 1, 1, 0, 0, 0, n]);
    node.connect(1, true, same(1));
    node.serve(1, &main);
    assert!(fails(&mut node, 2, same(2), false));
    assert!(!fails(&mut node, 3, same(3), false));
    node.receive(1, 0, &next.headers[1_005..]);
    assert!(node.is_asked(1));
    // Nor the other way round.
    let mut node = Node::with(&main);
    assert!(fails(&mut node, 1, same(1), true));
    assert!(fails(&mut node, 2, same(2), false));
}

/// A node that starts with a recent chain asks all its outbound peers at once, so a slow one delays
/// nothing.
#[test]
fn a_start_with_a_recent_chain() {
    let main = chain().grow(1_000, HARD, 1);
    let next = main.clone().grow(30, HARD, 1);
    let mut node = Node::new(0);
    node.own(&main);
    node.sync.first_sync_done();
    for id in 1..=8 {
        node.connect(id, true, ip(id));
    }
    assert_eq!(node.asked.len(), 8);
    node.serve(8, &next);
    assert_eq!(node.best(), next.tip());

    // A sync that runs already goes on and ends the phase itself.
    let mut node = Node::new(0);
    node.own(&main);
    node.connect(1, true, ip(1));
    node.connect(2, true, ip(2));
    node.sync.first_sync_done();
    assert!(!node.sync.is_ready() && !node.is_asked(2));
    node.serve(1, &next);
    assert!(node.is_asked(2));
}

/// A sync that comes to its end behind another one does not end the first header sync.
#[test]
fn the_end_of_a_shorter_chain() {
    let main = chain().grow(9_000, EASY, 1);
    let short = chain().grow(2_500, EASY, 2);
    let mut node = Node::new(2_400 * EASY_WORK);
    for id in 1..=3 {
        node.connect(id, true, ip(id));
    }
    node.serve(1, &main);
    node.until(600);
    node.serve(1, &main);
    node.serve_all(2, &short);
    assert_eq!(node.sync.syncs(), 1);
    assert!(!node.is_asked(3) && !node.sync.is_ready());
    node.serve_all(1, &main);
    assert!(node.is_asked(3));
}

// ---------------------------------------------------------------- headers from the future

/// Wave 2 §3.4 and G13: 900 s ahead is fine, up to 7,200 s ahead a header waits, and beyond that it is
/// dropped. No peer is disconnected.
#[test]
fn headers_from_the_future() {
    let main = chain().grow(10, EASY, 1);
    let now = START + YEAR;
    for (ahead, stored, deferred) in [
        (900, true, 0),
        (901, false, 1),
        (7_200, false, 1),
        (7_201, false, 0),
    ] {
        let mut node = Node::with(&main);
        node.connect(1, false, ip(1));
        let mut next = main.clone();
        next.add(now + ahead, EASY, 1);
        next.add(now + ahead, EASY, 1);
        assert!(is_keep(node.receive(1, 0, &next.headers[11..12])));
        assert_eq!(node.best() == next.ids[11], stored, "{ahead}");
        assert_eq!(node.sync.deferred(), deferred, "{ahead}");
        // The same again, and its child.
        assert!(is_keep(node.receive(1, 0, &next.headers[11..12])));
        assert!(is_keep(node.receive(1, 0, &next.headers[12..])));
        assert_eq!(node.sync.deferred(), 2 * deferred, "{ahead}");
        if deferred == 1 {
            node.until(ahead - 901);
            assert_eq!(node.best(), main.tip());
            node.until(ahead - 900);
            assert_eq!(node.best(), next.tip());
            assert_eq!(node.sync.deferred(), 0);
        }
    }
    // In the answers of a sync they end it, and wait too.
    let mut next = main.clone();
    next.add(now + 5_000, EASY, 1);
    let mut node = Node::new(0);
    node.connect(1, true, ip(1));
    node.serve(1, &next);
    assert_eq!((node.best(), node.sync.deferred()), (main.tip(), 1));
    assert!(node.sync.is_ready());
}

/// The threshold counts when the time of the header comes, since the best chain has grown.
#[test]
fn a_deferred_header_needs_enough_work() {
    let main = chain().grow(1_000, HARD, 1);
    let mut side = main.clone().cut(300);
    side.add(START + YEAR + 1_000, HARD, 2);
    let mut node = Node::with(&main);
    node.connect(1, false, ip(1));
    // The threshold is at 280 blocks, and after 30 more at 310.
    node.receive(1, 0, &side.headers[301..]);
    assert_eq!(node.sync.deferred(), 1);
    node.own(&main.clone().grow(30, HARD, 1));
    node.until(100);
    assert_eq!((node.sync.deferred(), node.sync.tree().count()), (0, 1_031));
}

/// C20 and G12: 32 of one peer and 1,024 in all. The latest timestamp goes first.
#[test]
fn deferred_headers_have_limits() {
    let main = chain().grow(10, EASY, 1);
    let now = START + YEAR;
    let mut node = Node::with(&main);
    let next = |time: u64, salt: u8| header(main.tip(), now + time, EASY, salt);
    let send = |node: &mut Node, id: u64, time: u64| {
        let verdict = node.receive(id, 0, &[next(time, id as u8)]);
        assert!(is_keep(verdict));
    };
    for id in 1..=33 {
        node.connect(id, false, ip(id));
    }
    for n in 0..31 {
        send(&mut node, 1, 2_000 + n);
    }
    send(&mut node, 1, 7_000);
    assert_eq!(node.sync.deferred(), 32);
    // A later one is not taken, and an earlier one takes the place of the latest.
    send(&mut node, 1, 7_001);
    assert_eq!(node.sync.deferred(), 32);
    send(&mut node, 1, 1_000);
    assert_eq!(node.sync.deferred(), 32);

    for id in 2..=32 {
        for n in 0..32 {
            send(&mut node, id, 3_000 + n);
        }
    }
    assert_eq!(node.sync.deferred(), 1_024);
    send(&mut node, 33, 3_032);
    send(&mut node, 33, 1_001);
    assert_eq!(node.sync.deferred(), 1_024);
    // 1,000 − 900 = 100 and 1,001 − 900 = 101: both were kept.
    node.until(100);
    assert_eq!(node.sync.deferred(), 1_023);
    node.until(101);
    assert_eq!(node.sync.deferred(), 1_022);
    // Times 2,000 to 2,030 of peer 1 follow, and 3,000 to 3,031 of 31 others without one of the last.
    node.until(1_130);
    assert_eq!(node.sync.deferred(), 31 * 32 - 1);
    node.until(2_130);
    assert_eq!(node.sync.deferred(), 30);
    node.until(6_400);
    assert_eq!(node.sync.deferred(), 0);
}

// ---------------------------------------------------------------- serving and announcing

fn request(locator: &[Hash32], stop_id: Hash32) -> GetHeaders {
    GetHeaders {
        request_id: 5,
        locator: locator.to_vec(),
        stop_id,
    }
}

#[test]
fn answers() {
    let main = chain().grow(3_000, EASY, 1);
    let side = main.clone().cut(2_990).grow(2, EASY, 2);
    let mut node = Node::with(&main);
    assert!(node.sync.add_own_chain(side.headers.clone()));
    node.connect(1, false, ip(1));
    let mut ask = |locator: &[Hash32], stop| node.sync.answer(PeerId(1), &request(locator, stop));
    let zero = [0; 32];
    // The first ID on the best chain counts. A stored branch is not that chain.
    let locator = [[9; 32], side.tip(), main.ids[2_990], main.ids[0]];
    assert_eq!(ask(&locator, zero).unwrap(), main.ids[2_991..]);
    assert_eq!(ask(&[main.ids[0]], zero).unwrap(), main.ids[1..=2_000]);
    assert_eq!(ask(&[main.ids[0]], main.ids[7]).unwrap(), main.ids[1..=7]);
    // A stop that does not come is no stop.
    assert_eq!(ask(&locator, main.ids[5]).unwrap(), main.ids[2_991..]);
    assert_eq!(ask(&[main.tip()], zero).unwrap(), [[0; 32]; 0]);
    // No common block, not even genesis.
    assert_eq!(ask(&[[9; 32]], zero), None);
}

/// During its first sync a node answers with nothing. That ends when its blocks are connected, or
/// after 10 minutes without an outbound peer.
#[test]
fn answers_during_the_first_sync() {
    let main = chain().grow(5, EASY, 1);
    let start = || {
        let mut node = Node::new(0);
        node.own(&main);
        node
    };
    let count = |node: &mut Node| {
        let answer = node
            .sync
            .answer(PeerId(1), &request(&main.ids[..1], [0; 32]));
        assert_eq!(
            node.sync.answer(PeerId(1), &request(&[[9; 32]], [0; 32])),
            None
        );
        answer.unwrap().len()
    };
    let mut node = start();
    assert_eq!(count(&mut node), 0);
    node.sync.first_sync_done();
    assert_eq!(count(&mut node), 5);

    let mut node = start();
    node.until(300);
    node.connect(1, true, ip(1));
    node.connect(2, true, ip(2));
    node.until(400);
    node.close(1);
    node.until(1_100);
    node.close(2);
    node.connect(3, false, ip(3));
    node.until(1_699);
    assert_eq!(count(&mut node), 0);
    node.until(1_700);
    assert_eq!(count(&mut node), 5);
}

/// A new best block goes to every peer that has not shown it knows it.
#[test]
fn announcements() {
    let main = chain().grow(50, EASY, 1);
    let long = main.clone().grow(20, EASY, 1);
    let mut node = Node::with(&main);
    for id in 1..=5 {
        node.connect(id, false, ip(id));
    }
    // Peer 1 announces the block itself, peer 2 a later one, and peer 3 names it in a locator.
    // Peer 4 shows only an older one.
    let new = long.ids[51];
    node.receive(1, 0, &long.headers[51..52]);
    node.receive(2, 0, &long.headers[52..53]);
    node.sync
        .answer(PeerId(3), &request(&[new, long.ids[0]], [0; 32]))
        .unwrap();
    node.sync
        .answer(PeerId(4), &request(&[long.ids[50], long.ids[0]], [0; 32]))
        .unwrap();
    let mut activate = |id: Hash32| {
        let (height, out) = node.sync.activate(id).unwrap();
        node.out(out);
        (height, std::mem::take(&mut node.announced))
    };
    let (height, sent) = activate(new);
    assert_eq!(height, 51);
    let expected = Headers {
        request_id: 0,
        headers: long.headers[51..52].to_vec(),
    };
    assert_eq!(sent, [(PeerId(4), expected.clone()), (PeerId(5), expected)]);
    // The same block again is no news.
    assert_eq!(activate(new).1, []);

    let rival = long.clone().cut(51).grow(9, EASY, 5);
    assert!(is_keep(node.receive(5, 0, &rival.headers[52..])));
    // Eight new blocks go out together, and of nine only the last.
    let grow = long.headers[52..].iter();
    grow.for_each(|h| assert!(node.sync.add_own(h.clone())));
    let mut activate = |id: Hash32| {
        let (_, out) = node.sync.activate(id).unwrap();
        node.out(out);
        let sent = std::mem::take(&mut node.announced);
        sent.into_iter()
            .map(|(p, h)| (p.0, h.headers))
            .collect::<Vec<_>>()
    };
    let sent = activate(long.ids[59]);
    // Peer 5 knows a block at this height, but on another chain.
    assert_eq!(sent.len(), 5);
    assert!(sent.iter().all(|(_, h)| *h == long.headers[52..60]));
    let sent = activate(long.ids[68]);
    assert_eq!(sent.len(), 5);
    assert!(sent.iter().all(|(_, h)| *h == long.headers[68..69]));
    // After a reorganization, all headers from the fork on.
    let fork = long.clone().cut(65).grow(6, EASY, 4);
    node.sync.first_sync_done();
    assert!(node.sync.add_own_chain(fork.headers.clone()));
    let (height, out) = node.sync.activate(fork.tip()).unwrap();
    node.out(out);
    assert_eq!((height, node.announced.len()), (71, 5));
    let sent = std::mem::take(&mut node.announced);
    assert!(sent.iter().all(|(_, h)| h.headers == fork.headers[66..]));
    assert_eq!(node.sync.activate([9; 32]), None);

    // Not during the first sync.
    let mut node = Node::new(0);
    node.connect(1, false, ip(1));
    node.sync.add_own(main.headers[1].clone());
    assert_eq!(node.sync.activate(main.ids[1]).unwrap(), (1, Vec::new()));
}

/// An announced header without a known parent leads to a `getheaders`, one with little work to
/// nothing.
#[test]
fn announced_headers() {
    let main = chain().grow(1_000, HARD, 1);
    let long = main.clone().grow(5, HARD, 1);
    let mut node = Node::with(&main);
    node.connect(1, false, ip(1));
    assert!(!node.is_asked(1));
    node.receive(1, 0, &long.headers[1_005..]);
    // A second one meanwhile leads to no second request (C10), but to one more afterwards.
    node.receive(1, 0, &long.headers[1_004..]);
    assert_eq!(
        node.asked[&PeerId(1)].locator[..2],
        [main.ids[1_000], main.ids[999]]
    );
    node.serve(1, &long);
    assert_eq!(node.best(), long.tip());
    assert_eq!(node.serve(1, &long), 0);
    assert!(!node.is_asked(1));
    // On top of height 279 and 280. The best chain has 1,005 blocks, so the limit is at 285.
    for (from, stored) in [(283, false), (284, true)] {
        let before = node.sync.tree().count();
        let side = main.clone().cut(from).grow(1, HARD, 3);
        assert!(is_keep(node.receive(1, 0, &side.headers[from + 1..])));
        assert_eq!(node.sync.tree().count() > before, stored);
    }
}

/// Headers that another peer sent since the request are no offence.
#[test]
fn late_answers_are_not_charged() {
    let main = chain().grow(100, EASY, 1);
    let long = main.clone().grow(50, EASY, 1);
    let mut node = Node::with(&main);
    for id in 1..=3 {
        node.connect(id, true, ip(id));
    }
    node.serve(1, &long);
    node.serve(2, &long);
    assert_eq!(node.best(), long.tip());
    // Nor is the very first one that came since.
    node.connect(4, true, ip(4));
    let next = long.clone().grow(1, EASY, 1);
    node.receive(1, 0, &next.headers[151..]);
    assert!(is_keep(node.answer(4, &next.headers[151..])));
    // This one could have been sent before.
    assert!(is_charge(node.answer(3, &long.headers[50..=100])));
}

/// A peer whose sync was replaced is asked again when another one has ended the first sync.
#[test]
fn replaced_peers_are_asked_too() {
    let main = chain().grow(9_000, EASY, 1);
    let better = main.clone().grow(4_000, EASY, 1);
    let mut node = Node::new(8_000 * EASY_WORK);
    for id in 1..=3 {
        node.connect(id, true, ip(id));
    }
    node.serve(1, &main);
    node.until(600);
    assert!(node.is_asked(2));
    node.serve(1, &main);
    node.until(1_200);
    // Peer 2 has lost its place to peer 3, which stays silent, and answers only after the sync
    // with peer 1.
    assert!(node.is_asked(3));
    node.serve_all(1, &main);
    assert_eq!(node.best(), main.tip());
    assert!(!node.sync.is_ready());
    node.serve(2, &better);
    assert!(node.is_asked(2) && !node.sync.is_ready());
    node.serve_all(2, &better);
    assert_eq!(node.best(), better.tip());
    assert!(node.sync.is_ready());
}

/// A peer whose sync failed cannot be asked for 10 minutes, so nobody waits for it.
#[test]
fn failed_peers_are_not_awaited() {
    let main = chain().grow(20, EASY, 1);
    let mut node = Node::new(10 * EASY_WORK);
    node.connect(1, true, ip(1));
    node.connect(2, true, ip(2));
    node.serve(1, &chain().grow(5, EASY, 1));
    node.serve(2, &main);
    assert_eq!(node.best(), main.tip());
    assert!(node.sync.is_ready());
    node.until(599);
    assert!(!node.is_asked(1));
    node.until(600);
    assert!(node.is_asked(1));
}

/// §7.1: after a mismatch in the second pass, the next sync goes on from the headers that did match,
/// even if another chain is better.
#[test]
fn the_next_sync_goes_on() {
    let main = chain().grow(1_000, HARD, 1);
    // The threshold is the work of 280 blocks of `main`.
    let side = chain().grow(2_000, EASY, 2).grow(300, HARD, 2);
    let side = side.grow(3_000, EASY, 2);
    let mut node = Node::new(0);
    node.own(&main);
    node.connect(1, true, ip(1));
    node.connect(2, true, ip(2));
    node.serve(1, &side);
    node.serve(1, &side);
    assert_eq!(node.sync.tree().count(), 1_001);
    node.serve(1, &side);
    assert_eq!(node.sync.tree().count(), 3_001);
    // It reorganizes.
    let other = side.clone().cut(2_100).grow(3_000, HARD, 3);
    node.serve(1, &other);
    assert_eq!(node.best(), main.tip());
    assert_eq!(node.asked[&PeerId(2)].locator[0], side.ids[2_000]);
    // Before anything is stored, the next one starts from the best chain.
    let mut node = Node::new(0);
    node.own(&main);
    node.connect(1, true, ip(1));
    node.connect(2, true, ip(2));
    node.serve(1, &side);
    node.serve(1, &side);
    node.serve(1, &chain().grow(2_500, HARD, 4));
    assert_eq!(node.asked[&PeerId(2)].locator[0], main.tip());
}

/// If a request cannot be sent, the peer keeps its place among those that can be asked.
#[test]
fn unsent_requests() {
    let mut node = Node::new(0);
    node.connect(1, true, ip(1));
    node.connect(2, true, ip(2));
    node.asked.clear();
    node.sync.unsent(PeerId(1));
    assert_eq!(node.sync.syncs(), 0);
    node.until(1);
    assert!(node.is_asked(2));
    node.answer(2, &[]);
    assert!(node.is_asked(1));
}

// ---------------------------------------------------------------- G21

/// 100,000 headers beside the best chain stay. One more, and the branches with the least work go
/// until 90,000 are left.
#[test]
fn headers_beside_the_best_chain() {
    let main = chain().grow(1_000, HARD, 1);
    let mut node = Node::with(&main);
    let add = |node: &mut Node, chain: &Chain| {
        assert!(node.sync.add_own_chain(chain.headers.clone()));
    };
    // The best chain is longer than the validated one. Neither counts.
    let best = main.clone().grow(300, EASY, 1);
    add(&mut node, &best);
    // 74,750 × 15 is as much as 68.4 blocks of `main`, so this one ends at the work of 518.4. Its
    // first headers have less work than those of all the others.
    let large = main.clone().cut(450).grow(74_750, EASY, 2);
    add(&mut node, &large);
    // 101 small ones, which end at 500.2, 501.2 and so on.
    let small: Vec<_> = (0..101)
        .map(|n| main.clone().cut(500 + n).grow(250, EASY, 3))
        .collect();
    small.iter().for_each(|s| add(&mut node, s));
    assert_eq!(MAX_SIDE_HEADERS, 74_750 + 101 * 250);
    let has = |node: &Node, id: &Hash32| node.sync.tree().contains(id);
    assert_eq!(node.sync.tree().count(), 1_301 + 100_000);
    assert!(has(&node, &small[0].tip()));

    let one = main.clone().cut(999).grow(1, EASY, 4);
    add(&mut node, &one);
    assert_eq!(node.sync.tree().count(), 1_301 + 90_000 + 1);
    // The 19 small ones up to 518.2, and the last 5,250 headers of the large one.
    assert_eq!(SIDE_HEADERS_KEPT, 100_000 - 19 * 250 - 5_250);
    assert!((0..19).all(|n| !has(&node, &small[n].ids[501 + n])));
    assert!((19..101).all(|n| has(&node, &small[n].tip())));
    let left = 450 + 69_500;
    assert!(has(&node, &large.ids[left]) && !has(&node, &large.ids[left + 1]));
    assert!(large.ids[..left].iter().all(|id| has(&node, id)));
    assert!(has(&node, &one.tip()) && has(&node, &best.tip()));
}

/// Headers that leave the best or the active chain count, and those that join one do not any more.
#[test]
fn headers_that_change_sides() {
    let add = |node: &mut Node, chain: &Chain| {
        assert!(node.sync.add_own_chain(chain.headers.clone()));
    };
    let main = chain().grow(1_000, HARD, 1);
    let a = main.clone().grow(50_000, EASY, 2);
    let b = main.clone().grow(49_999, EASY, 3);
    let c = main.clone().cut(999).grow(49_998, EASY, 4);
    let mut node = Node::with(&main);
    for chain in [&a, &b, &c] {
        add(&mut node, chain);
    }
    // `b` and `c` are beside the best chain `a`: 99,997. The best chain changes twice.
    assert_eq!(node.sync.tree().count(), 1_001 + 149_997);
    let b = b.grow(2, EASY, 3);
    add(&mut node, &b);
    let a = a.grow(2, EASY, 2);
    add(&mut node, &a);
    assert_eq!(node.best(), a.tip());
    // Now `b` has 50,001 and `c` 49,998 headers. They count once, so nothing had to go.
    assert_eq!(node.sync.tree().count(), 1_001 + 50_002 + 99_999);
    // `c` is validated, so it does not count, and there is room for others.
    node.sync.activate(c.tip()).unwrap();
    let d = main.clone().cut(998).grow(49_998, EASY, 5);
    add(&mut node, &d);
    assert_eq!(node.sync.tree().count(), 1_001 + 50_002 + 149_997);
    // Without `c` again, one more header is too many, and `d` has the least work.
    node.sync.activate(a.tip()).unwrap();
    add(&mut node, &a.clone().grow(1, EASY, 2));
    assert_eq!(node.sync.tree().count(), 1_001 + 50_003 + 90_000);
    let has = |chain: &Chain| node.sync.tree().contains(&chain.tip());
    assert!(!has(&d) && has(&b) && !has(&c));

    // The active chain is never trimmed, although it has the least work.
    let mut node = Node::new(0);
    let old = chain().grow(10, EASY, 7);
    node.own(&old);
    add(&mut node, &main);
    add(&mut node, &a);
    for n in 0..3 {
        let side = main.clone().cut(940 + 30 * n);
        add(&mut node, &side.grow(40_000, EASY, 8 + n as u8));
    }
    assert!(old.ids.iter().all(|id| node.sync.tree().contains(id)));
    // At 100,000, 10,000 go, and 20,000 more come. That happens twice.
    assert_eq!(node.sync.tree().count(), 11 + 1_000 + 50_002 + 100_000);
}

/// When the headers of a sync become the best chain, they make no more room for others.
#[test]
fn a_sync_that_becomes_the_best_chain() {
    // 40 of these weigh as much as 43,688 easy ones.
    let main = chain().grow(40, HARD, 1);
    let better = chain().grow(60_000, EASY, 2);
    let mut node = Node::with(&main);
    node.connect(1, true, ip(1));
    (0..20).for_each(|_| assert_eq!(node.serve(1, &better), 2_000));
    let add = |node: &mut Node, length, salt| {
        assert!(node
            .sync
            .add_own_chain(chain().grow(length, EASY, salt).headers));
    };
    add(&mut node, 30_000, 3);
    add(&mut node, 30_000, 4);
    (0..3).for_each(|_| assert_eq!(node.serve(1, &better), 2_000));
    assert_eq!(node.best(), better.ids[46_000]);
    assert_eq!(node.sync.tree().count(), 1 + 40 + 46_000 + 60_000);
    // 60,000 are on neither that chain nor the active one now. One past 100,000, 10,000 go.
    add(&mut node, 40_001, 5);
    assert_eq!(node.sync.syncs(), 1);
    assert_eq!(node.sync.tree().count(), 1 + 40 + 46_000 + 90_001);
}

/// A branch that grows by announcements counts too, so it cannot pass the limit.
#[test]
fn a_branch_of_announcements_is_limited() {
    let main = chain().grow(1_000, HARD, 1);
    let side = main.clone().cut(500).grow(100_200, EASY, 2);
    let mut node = Node::with(&main);
    node.connect(1, false, ip(1));
    for part in side.headers[501..].chunks(8) {
        assert!(is_keep(node.receive(1, 0, part)));
        assert!(node.sync.tree().count() <= 1_001 + 100_000);
        if node.is_asked(1) {
            break;
        }
    }
    // Its own end had to go, so the next announcement has no known parent.
    assert!(node.is_asked(1));
    assert_eq!(node.sync.tree().count(), 1_001 + 90_000);
}

/// A trim leaves the headers of all syncs in progress alone, not only those of the one that causes it.
#[test]
fn a_trim_during_two_syncs() {
    let main = chain().grow(1_000, HARD, 1);
    let weak = main.clone().cut(500).grow(9_000, EASY, 2);
    let mut node = Node::with(&main);
    node.connect(1, true, ip(1));
    node.serve(1, &weak);
    node.serve(1, &weak);
    for n in 0..3 {
        let side = main.clone().cut(900 + 20 * n);
        assert!(node
            .sync
            .add_own_chain(side.grow(35_000, EASY, 3 + n as u8).headers));
    }
    // The locator has the block at 481, so the sync has stored 3,981 headers after 500. With 96,019
    // others, 6,019 had to go, and 8,981 more came after that.
    assert_eq!(node.sync.tree().count(), 1_001 + 3_981 + 98_981);
    assert!(node.sync.tree().contains(&weak.ids[4_481]));
    node.serve_all(1, &weak);
    assert!(node.sync.tree().contains(&weak.tip()));
}

/// A sync that was to go on from an old branch, but gets another chain, does not protect that branch
/// any more.
#[test]
fn a_sync_that_leaves_an_old_branch() {
    let main = chain().grow(1_000, HARD, 1);
    // The threshold is the work of 280 blocks of `main`.
    let side = chain().grow(50_000, EASY, 2).grow(300, HARD, 2);
    let side = side.grow(3_000, EASY, 2);
    let mut node = Node::new(0);
    node.own(&main);
    node.connect(1, true, ip(1));
    node.connect(2, true, ip(2));
    while node.sync.tree().count() < 1_001 + 50_000 {
        node.serve(1, &side);
    }
    // It reorganizes, and the next sync asks from the end of what is stored.
    node.serve(1, &chain().grow(2_500, HARD, 4));
    assert_eq!(node.asked[&PeerId(2)].locator[0], side.ids[50_000]);
    let add = |node: &mut Node, length, salt| {
        assert!(node
            .sync
            .add_own_chain(main.clone().cut(900).grow(length, EASY, salt).headers));
    };
    // More than 100,000 in all, so the 50,000 of that sync are left out of the count.
    add(&mut node, 50_001, 5);
    assert_eq!(node.sync.tree().count(), 1_001 + 100_001);
    // The peer has only `main`. Now all of them count.
    node.answer(2, &main.headers[1..]);
    add(&mut node, 1, 6);
    assert_eq!(node.sync.tree().count(), 1_001 + 90_001);
}

/// The headers of a sync in progress do not count, and count as soon as it ends.
#[test]
fn headers_of_a_sync_do_not_count() {
    // A year has 262,800 blocks. The rival has far less work than the best chain.
    let main = chain().grow(1_000, HARD, 1);
    let rival = main.clone().cut(850).grow(130_000, EASY, 2);
    let mut node = Node::with(&main);
    node.connect(1, true, ip(1));
    for _ in 0..62 {
        node.serve(1, &rival);
    }
    let len = node.sync.tree().count();
    assert!(len > 120_000, "{len}");
    assert_eq!((node.best(), node.sync.syncs()), (main.tip(), 1));
    node.close(1);
    // The next stored header brings the count up to date.
    node.sync
        .add_own(main.clone().grow(1, HARD, 1).headers[1_001].clone());
    assert_eq!(node.sync.tree().count(), 1_001 + 1 + 90_000);
}

// ---------------------------------------------------------------- everything together

/// Random numbers for the simulation.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }
}

/// Peers that lie, stall and leave cannot keep the node from the best chain, as long as one of its
/// own peers is honest.
#[test]
fn one_honest_peer_is_enough() {
    let main = chain().grow(9_000, EASY, 1);
    let mut bad = main.clone().cut(5_500).grow(900, EASY, 2);
    bad.add(START + YEAR, EASY, 0xff);
    let short = main.clone().cut(3_000);
    let fork = main.clone().cut(2_500).grow(6_000, EASY, 3);
    for seed in 0..15 {
        let mut rng = Rng(seed);
        let min_work = [0, 5_000 * EASY_WORK, 8_999 * EASY_WORK][seed as usize % 3];
        let mut node = Node::new(min_work);
        let mut next = 0;
        let mut kinds = BTreeMap::new();
        while node.time < 4 * 3_600 && !(node.best() == main.tip() && node.sync.is_ready()) {
            node.until(node.time + 5);
            if kinds.len() < 10 {
                next += 1;
                let outbound = kinds.is_empty() || rng.below(2) == 0;
                // One honest peer always stays: the node chose it, and it is number 1.
                let kind = if next == 1 { 0 } else { 1 + rng.below(6) };
                node.connect(next, outbound, ip(next));
                kinds.insert(next, kind);
            }
            let asked: Vec<_> = node.asked.keys().map(|p| p.0).collect();
            for id in asked {
                // A slow line: one answer in 20 s or so.
                if !node.is_asked(id) || rng.below(4) != 0 {
                    continue;
                }
                let request = node.asked[&PeerId(id)].clone();
                let verdict = match kinds[&id] {
                    0 => node.answer(id, &honest(&request, &main)),
                    1 => node.answer(id, &honest(&request, &bad)),
                    2 => node.answer(id, &honest(&request, &short)),
                    3 => node.answer(id, &honest(&request, &fork)),
                    4 => node.answer(id, &[]),
                    // Changes its chain between two requests.
                    5 => {
                        let chain = if rng.below(2) == 0 { &main } else { &fork };
                        node.answer(id, &honest(&request, chain))
                    }
                    // Says nothing until C13 ends the connection.
                    _ if rng.below(5) == 0 => Verdict::Disconnect,
                    _ => continue,
                };
                if is_disconnect(verdict) {
                    assert_ne!(kinds[&id], 0);
                    node.close(id);
                    kinds.remove(&id);
                }
            }
        }
        assert_eq!(node.best(), main.tip(), "seed {seed}");
        assert!(node.time < 2 * 3_600, "seed {seed}: {} s", node.time);
    }
}

/// Honest peers only, on a line on which the sync takes longer than 10 minutes: no limit acts, and
/// the second sync that starts then is the only one.
#[test]
fn honest_peers_on_a_slow_line() {
    let main = chain().grow(60_000, EASY, 1);
    let mut node = Node::new(50_000 * EASY_WORK);
    for id in 1..=8 {
        node.connect(id, true, ip(id));
    }
    // 25 kB/s: 288,006 bytes take 11.5 s. Two syncs share the line.
    let (mut line, mut served) = (0.0, BTreeMap::new());
    let mut ready = None;
    while ready.is_none() || node.sync.syncs() > 0 {
        if node.sync.is_ready() {
            ready.get_or_insert(node.time);
        }
        node.until(node.time + 1);
        line += 25_000.0;
        let asked: Vec<_> = node.asked.keys().map(|p| p.0).collect();
        // The one that has waited longest is next.
        let next = asked
            .into_iter()
            .min_by_key(|id| served.get(id).copied().unwrap_or(0));
        if let Some(id) = next.filter(|_| line >= 288_006.0) {
            line -= 6.0 + 144.0 * node.serve(id, &main) as f64;
            served.insert(id, node.time);
        }
        line = line.min(300_000.0);
    }
    assert_eq!(node.best(), main.tip());
    // Two passes of 8.64 MB each take 691 s on that line. The second sync shares it from 600 s on.
    let ready = ready.unwrap();
    assert!((690..1_100).contains(&ready), "{ready} s");
    assert!(node.time < 1_800, "{} s", node.time);
    // Nobody was refused: every peer can be asked again at once.
    for id in 1..=8 {
        node.receive(id, 0, &[header([5; 32], START + YEAR, EASY, 1)]);
        assert!(node.is_asked(id));
    }
}

// ---------------------------------------------------------------- hidden blocks

/// A synced node with a chain of 1,000 blocks, that chain, and one with this many blocks after the
/// block at `height`.
fn behind(height: usize, blocks: usize) -> (Node, Chain, Chain) {
    let main = chain().grow(1_000, HARD, 1);
    let other = main.clone().cut(height).grow(blocks, HARD, 2);
    (Node::with(&main), main, other)
}

/// A temporary peer has shown a better chain, which has this many blocks in all and lacks `blocks`
/// of the node's.
fn ahead(blocks: usize, height: u64) -> Check {
    Check::Ahead(blocks, work(height * HARD_WORK))
}

/// The missing blocks count from the block where the two chains part.
#[test]
fn chains_with_more_work() {
    for (height, blocks, is_ahead) in [
        (1_000, 0, false),
        (1_000, 1, true),
        (1_000, 5, true),
        // A branch counts once it has more work.
        (998, 1, false),
        (998, 2, false),
        (998, 3, true),
    ] {
        let (mut node, _, other) = behind(height, blocks);
        assert_eq!(node.sync.compare(PeerId(1)), Check::Waiting);
        node.connect_as(1, Some(Outbound::Temporary), ip(1));
        assert_eq!(node.sync.compare(PeerId(1)), Check::Waiting);
        node.serve(1, &other);
        let height = (height + blocks) as u64;
        assert_eq!(node.sync.lacks(&work(height * HARD_WORK)), is_ahead);
        let expected = if is_ahead {
            ahead(blocks, height)
        } else {
            Check::Nothing
        };
        assert_eq!(node.sync.compare(PeerId(1)), expected, "{height} {blocks}");
        // Once the node has the blocks too, nothing is missing.
        if is_ahead {
            node.own(&other);
            assert!(!node.sync.lacks(&work(height * HARD_WORK)));
            assert_eq!(node.sync.compare(PeerId(1)), Check::Nothing);
        }
    }
}

/// If the clock of the node is slow, the newest header is from the future. Those before it count.
#[test]
fn a_chain_that_ends_in_the_future() {
    let (mut node, _, mut other) = behind(1_000, 2);
    other.add(at(0).unix + 901, HARD, 2);
    node.connect_as(1, Some(Outbound::Temporary), ip(1));
    node.serve(1, &other);
    assert_eq!(node.sync.compare(PeerId(1)), ahead(2, 1_002));
    // It does not get into the tree later either.
    assert_eq!(node.sync.deferred(), 0);
}

/// Peers can pass on headers and hide the blocks. So a temporary peer is asked what lies beyond the
/// blocks, and the others what lies beyond the headers.
#[test]
fn headers_without_blocks() {
    let (mut node, main, other) = behind(1_000, 3);
    node.connect(1, false, ip(1));
    node.receive(1, 0, &other.headers[1_001..]);
    assert_eq!(node.best(), other.tip());
    node.connect_as(2, Some(Outbound::Full), ip(2));
    assert_eq!(node.asked[&PeerId(2)].locator[0], other.tip());
    node.connect_as(3, Some(Outbound::Temporary), ip(3));
    assert_eq!(node.asked[&PeerId(3)].locator[0], main.tip());
    node.serve(3, &other);
    assert_eq!(node.sync.compare(PeerId(3)), ahead(3, 1_003));
    // A peer that is as far behind as the node has nothing to say.
    node.connect_as(4, Some(Outbound::Temporary), ip(4));
    node.serve(4, &main);
    assert_eq!(node.sync.compare(PeerId(4)), Check::Nothing);
}

/// What a peer has shown stays, also if it names an older block later.
#[test]
fn a_peer_cannot_take_back_what_it_has_shown() {
    let (mut node, main, other) = behind(1_000, 2);
    node.connect_as(1, Some(Outbound::Temporary), ip(1));
    node.serve(1, &other);
    let locator = request(&[main.ids[900], main.ids[0]], [0; 32]);
    node.sync.answer(PeerId(1), &locator).unwrap();
    assert_eq!(node.sync.compare(PeerId(1)), ahead(2, 1_002));
}

/// Peers that hide blocks would pass them on if they noticed that somebody has shown them. Anyone
/// can have the node ask for the headers after its best one.
#[test]
fn others_do_not_notice_what_a_temporary_peer_shows() {
    let (mut node, main, mut other) = behind(1_000, 3);
    let unknown = [header([5; 32], START + YEAR, HARD, 1)];
    let ask = |node: &mut Node| {
        node.receive(9, 0, &unknown);
        let request = node.asked[&PeerId(9)].clone();
        assert!(is_keep(node.answer(9, &[])));
        (request.request_id, request.locator)
    };
    node.connect(9, false, ip(9));
    let (number, before) = ask(&mut node);
    assert_eq!(before[0], main.tip());

    node.connect_as(1, Some(Outbound::Temporary), ip(1));
    assert_eq!(ask(&mut node), (number + 1, before.clone()));
    node.serve(1, &other);
    // New blocks that it announces, and one with an unknown parent.
    let old = other.headers.len();
    other = other.grow(2, HARD, 2);
    assert!(is_keep(node.receive(1, 0, &other.headers[old..])));
    assert!(is_keep(node.receive(1, 0, &unknown)));
    assert!(!node.is_asked(1));
    assert_eq!(ask(&mut node), (number + 2, before));
    assert_eq!(node.sync.tree().count(), 1_001);
    assert_eq!(node.sync.compare(PeerId(1)), ahead(3, 1_003));
    // Strangers can find out what it has heard of. So it is not told of a block that hostile peers may
    // have made for this node alone.
    let new = main.grow(1, HARD, 3);
    assert!(node.sync.add_own(new.headers[1_001].clone()));
    let (_, out) = node.sync.activate(new.tip()).unwrap();
    let told: Vec<_> = out.into_iter().map(|(peer, _)| peer).collect();
    assert_eq!(told, [PeerId(9)]);

    // Once it is a full peer, it is asked like the others.
    let out = node.sync.keep(PeerId(1), at(0));
    node.out(out);
    assert_eq!(node.asked[&PeerId(1)].locator[0], new.tip());
    node.serve(1, &other);
    assert_eq!(node.best(), other.tip());
    assert_eq!(ask(&mut node).1[0], other.tip());
    node.receive(1, 0, &unknown);
    assert!(node.is_asked(1));
}

/// The first answer of a temporary peer is enough, so there is no sync with it. The place would show
/// in what the node asks others.
#[test]
fn a_long_chain_of_a_temporary_peer() {
    let (mut node, _, long) = behind(1_000, 4_100);
    // A sync with somebody else leaves a place free, which the node fills after 10 minutes.
    node.connect(2, false, ip(2));
    node.receive(2, 0, &[header([5; 32], START + YEAR, EASY, 1)]);
    node.serve(2, &chain().grow(9_000, EASY, 2));
    assert_eq!(node.sync.syncs(), 1);

    node.connect_as(1, Some(Outbound::Temporary), ip(1));
    assert_eq!(node.serve(1, &long), 2_000);
    assert_eq!(node.sync.compare(PeerId(1)), ahead(2_000, 3_000));
    node.until(601);
    assert!(!node.is_asked(1));
    assert_eq!((node.sync.syncs(), node.sync.tree().count()), (1, 1_001));
}

/// During the first sync a temporary peer is as good as any other, also if the node has already begun
/// to answer because nobody else was there.
#[test]
fn a_temporary_peer_in_the_first_sync() {
    let main = chain().grow(2_100, HARD, 1);
    for start in [0, 601] {
        let mut node = Node::new(0);
        node.until(start);
        node.connect_as(1, Some(Outbound::Temporary), ip(1));
        node.serve(1, &main);
        assert_eq!(node.sync.compare(PeerId(1)), Check::Syncing);
        node.serve_all(1, &main);
        assert_eq!(node.best(), main.tip());
        assert_eq!(node.sync.compare(PeerId(1)), ahead(2_100, 2_100));
        let new = main.clone().grow(1, HARD, 1);
        assert!(node.sync.add_own(new.headers[2_101].clone()));
        let (_, out) = node.sync.activate(new.tip()).unwrap();
        assert_eq!(out.len(), usize::from(start > 0));
    }
}

// ---------------------------------------------------------------- blocks

/// The tree of headers as a plain list, for the test below.
#[derive(Default)]
struct Plain {
    /// By ID: the parent, the height, and whether the block is stored.
    known: HashMap<Hash32, (Hash32, u64, bool)>,
}

impl Plain {
    /// The chain that ends here, from genesis.
    fn path(&self, id: &Hash32) -> Vec<Hash32> {
        let next = |id: &Hash32| self.known.get(&self.known[id].0).map(|_| self.known[id].0);
        let mut path: Vec<_> = std::iter::successors(Some(*id), next).collect();
        path.reverse();
        path
    }
}

/// Random trees, in which blocks arrive, the active chain moves and branches turn out invalid. After
/// each step the tree says the same about blocks as a plain search does.
#[test]
fn which_blocks_are_missing() {
    let mut random = 1u64;
    let mut next = move |below: usize| {
        random = random
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (random >> 33) as usize % below
    };
    let rules = TestRules { min_work: 0 };
    let start = chain().tip();
    let mut removed = 0;
    for _ in 0..60 {
        let mut tree = tree(quick);
        let mut plain = Plain::default();
        plain.known.insert(start, ([0; 32], 0, true));
        let mut order = vec![start];
        for step in 0..60u8 {
            let recent = |next: &mut dyn FnMut(usize) -> usize, order: &[Hash32]| {
                order[order.len() - 1 - next(order.len().min(6))]
            };
            let id = recent(&mut next, &order);
            match next(8) {
                0..=4 => {
                    let time = tree.header(&id).unwrap().timestamp.get();
                    let new = header(id, time + 1, EASY, step + 1);
                    let new_id = core_types::codec::block_id(&quick, &new);
                    let height = plain.known[&id].1 + 1;
                    assert!(tree.insert((new_id, work(height * EASY_WORK), new), &rules));
                    plain.known.insert(new_id, (id, height, false));
                    order.push(new_id);
                }
                // A block is stored only after its parent.
                5 if plain.known[&plain.path(&id)[plain.path(&id).len().max(2) - 2]].2 => {
                    tree.set_block(&id);
                    plain.known.get_mut(&id).unwrap().2 = true;
                }
                6 => {
                    let before = tree.active();
                    tree.activate(id).unwrap();
                    let path = plain.path(&id);
                    path.iter()
                        .for_each(|id| plain.known.get_mut(id).unwrap().2 = true);
                    let old = plain.path(&before);
                    let new: Vec<_> = path.iter().filter(|id| !old.contains(id)).collect();
                    let told = |max| -> Vec<Hash32> {
                        let new = tree.new_since(&before, max);
                        let id = |h: &BlockHeader| core_types::codec::block_id(&quick, h);
                        new.iter().map(id).collect()
                    };
                    assert_eq!(
                        told(new.len()),
                        new.into_iter().copied().collect::<Vec<_>>()
                    );
                    if path.len() > old.len() + 1 {
                        assert_eq!(told(1), [id]);
                    }
                    let last = path.len().saturating_sub(3);
                    assert_eq!(tree.last_active(3), &path[last..]);
                }
                7 if !tree.is_active(&id) => {
                    let ends_in = |other: &Hash32| plain.path(other).contains(&id);
                    let gone: HashSet<_> = order.iter().filter(|o| ends_in(o)).copied().collect();
                    assert_eq!(tree.remove_branch(&id, &rules), gone.len());
                    let missing = order.iter().filter(|id| !tree.contains(id)).copied();
                    assert_eq!(missing.collect::<HashSet<_>>(), gone);
                    plain.known.retain(|id, _| !gone.contains(id));
                    order.retain(|id| !gone.contains(id));
                    removed += gone.len();
                    // The first of those with the most work.
                    let most = order.iter().map(|id| plain.known[id].1).max().unwrap();
                    let best = order.iter().find(|id| plain.known[*id].1 == most);
                    assert_eq!(Some(&tree.best()), best);
                }
                _ => {}
            }
            assert_eq!(tree.count(), order.len());
            let (tip, other) = (recent(&mut next, &order), recent(&mut next, &order));
            let path = plain.path(&tip);
            let ids: Vec<_> = path.iter().filter(|id| !plain.known[*id].2).collect();
            let max = 1 + next(4);
            let missing = ids.first().map(|first| Missing {
                from: plain.known[*first].1,
                ids: ids.iter().take(max).map(|id| **id).collect(),
                more: ids.len() > max,
            });
            assert_eq!(tree.missing(&tip, max), missing);
            if let Some(missing) = missing {
                let path = plain.path(&other);
                let shared = missing.ids.iter().filter(|id| path.contains(id)).count();
                assert_eq!(tree.shared(&missing, &other), shared);
            }
        }
    }
    assert!(removed > 100);
}

/// Nothing happens to a chain that this node has validated.
#[test]
fn the_active_chain_cannot_be_invalid() {
    let main = chain().grow(5, EASY, 1);
    let mut node = Node::with(&main);
    assert_eq!(
        node.sync.mark_invalid(main.ids[3], []),
        HashSet::from([main.ids[3]])
    );
    assert_eq!(node.sync.tree().best(), main.tip());
}

/// G14: 4,096 invalid blocks are remembered, and then the oldest is forgotten.
#[test]
fn how_many_invalid_blocks_are_remembered() {
    let main = chain().grow(1, EASY, 1);
    let mut node = Node::with(&main);
    node.connect(1, false, ip(1));
    let bad: Vec<_> = (0..=MAX_INVALID as u64)
        .map(|n| {
            let mut bad = chain();
            bad.add(START + 1_000 + n, EASY, 2);
            bad
        })
        .collect();
    let send = |node: &mut Node, n: usize| node.receive(1, 0, &bad[n].headers[1..]);
    bad[..MAX_INVALID].iter().for_each(|b| {
        node.sync.mark_invalid(b.tip(), []);
    });
    // Twice does not count twice.
    node.sync.mark_invalid(bad[1].tip(), []);
    assert!(is_disconnect(send(&mut node, 0)));
    assert!(is_disconnect(send(&mut node, MAX_INVALID - 1)));
    node.sync.mark_invalid(bad[MAX_INVALID].tip(), []);
    assert!(is_disconnect(send(&mut node, MAX_INVALID)));
    assert!(is_disconnect(send(&mut node, 1)));
    assert!(is_keep(send(&mut node, 0)));
}

/// A sync that builds on an invalid block ends, and what peers have shown of it counts no more.
#[test]
fn an_invalid_block_ends_a_sync() {
    let main = chain().grow(10, EASY, 1);
    let mut node = Node::with(&main);
    let long = main.clone().grow(4_500, EASY, 2);
    node.connect(1, true, ip(1));
    assert_eq!(node.serve(1, &long), 2_000);
    assert_eq!(node.sync.syncs(), 1);
    assert_eq!(node.sync.suppliers()[0].has, long.ids[2_010]);
    // Only what was asked for comes back, and the last header, which the sync and the peer name.
    let asked = [499, 501, 2_010, 2_011].map(|n| long.ids[n]);
    let gone = node.sync.mark_invalid(long.ids[500], asked);
    assert_eq!(gone, [500, 501, 2_010].map(|n| long.ids[n]).into());
    assert_eq!(node.sync.tree().count(), 500);
    assert_eq!(node.sync.syncs(), 0);
    assert_eq!(node.sync.tree().best(), long.ids[499]);
    assert_eq!(node.sync.suppliers(), []);
}

/// What a peer has: the headers it sent, the first ID of its own locator, and the parent of a header
/// that is still too far in the future. A peer cannot take that back.
#[test]
fn what_peers_have() {
    let main = chain().grow(20, EASY, 1);
    let mut node = Node::with(&main);
    let has = |node: &Node, id: u64| {
        let suppliers = node.sync.suppliers();
        let of = suppliers.iter().find(|s| s.id == PeerId(id));
        of.map(|s| (s.outbound, s.has))
    };
    node.connect(1, true, ip(1));
    assert_eq!(has(&node, 1), None);
    // Nothing beyond the locator, which starts at the best header.
    node.answer(1, &[]);
    assert_eq!(has(&node, 1), Some((true, main.tip())));
    node.connect(2, false, ip(2));
    let more = main.clone().grow(2, EASY, 2);
    node.receive(2, 0, &more.headers[21..22]);
    assert_eq!(has(&node, 2), Some((false, more.ids[21])));
    node.receive(2, 0, &main.headers[3..4]);
    assert_eq!(has(&node, 2), Some((false, more.ids[21])));
    let mut future = more.clone();
    let time = START + YEAR + node.time + MAX_FUTURE + 5;
    future.add(time, EASY, 3);
    node.connect(3, false, ip(3));
    node.receive(3, 0, &future.headers[23..]);
    assert_eq!(has(&node, 3), None, "its parent is unknown");
    node.receive(1, 0, &more.headers[21..]);
    node.receive(3, 0, &future.headers[23..]);
    assert_eq!(has(&node, 3), Some((false, more.tip())));
    node.until(node.time + 5);
    assert_eq!(has(&node, 3), Some((false, future.tip())));
    // A temporary peer has no part in this.
    node.connect_as(4, Some(Outbound::Temporary), ip(4));
    node.answer(4, &[]);
    assert_eq!(has(&node, 4), None);
}

/// Blocks that wait to be checked are not hidden from the node, and neither are invalid ones.
#[test]
fn received_and_invalid_blocks_are_not_hidden() {
    let main = chain().grow(5, EASY, 1);
    let more = main.clone().grow(2, EASY, 1);
    let mut node = Node::with(&main);
    node.connect_as(1, Some(Outbound::Temporary), ip(1));
    node.answer(1, &more.headers[6..]);
    let shown = work(7 * EASY_WORK);
    assert_eq!(node.sync.compare(PeerId(1)), Check::Ahead(2, shown));
    // A lasting peer passes the headers on, and one block.
    node.connect(2, true, ip(2));
    node.answer(2, &more.headers[6..]);
    node.sync.set_received(more.ids[6]);
    assert!(node.sync.lacks(&shown));
    node.sync.set_received(more.ids[7]);
    assert!(!node.sync.lacks(&shown));
    assert_eq!(node.sync.compare(PeerId(1)), Check::Nothing);
    // The first of them turns out to be invalid.
    node.sync.mark_invalid(more.ids[6], []);
    assert!(!node.sync.lacks(&shown));
    assert_eq!(node.sync.compare(PeerId(1)), Check::Nothing);
    // That is over with the next temporary peer.
    node.close(1);
    node.connect_as(3, Some(Outbound::Temporary), ip(3));
    let other = main.clone().grow(2, EASY, 4);
    node.answer(3, &other.headers[6..]);
    assert_eq!(node.sync.compare(PeerId(3)), Check::Ahead(2, shown));
}

/// A node that is catching up announces nothing until it is done, and then the new blocks at once.
#[test]
fn announcements_after_catching_up() {
    let main = chain().grow(5, EASY, 1);
    let more = main.clone().grow(12, EASY, 1);
    let mut node = Node::with(&main);
    node.connect(1, true, ip(1));
    node.serve_all(1, &more);
    node.connect(2, false, ip(2));
    for height in 6..=8 {
        assert_eq!(node.sync.connect(more.ids[height]), Some(height as u64));
        assert_eq!(node.sync.take_out(), []);
    }
    node.sync.announce();
    let told = Headers {
        request_id: 0,
        headers: more.headers[6..=8].to_vec(),
    };
    // Peer 1 has them.
    assert_eq!(node.sync.take_out(), [(PeerId(2), Message::Headers(told))]);
    node.sync.announce();
    assert_eq!(node.sync.take_out(), []);
    assert_eq!(node.sync.connect([7; 32]), None);
}
