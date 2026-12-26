//! `node::p2p::blocks`: which blocks a node requests from whom, and when it asks somebody else
//! (`docs/p2p-wire.md` §8, limits G6, G7, G9 and G28). There are no sockets here. The peers of
//! [`Line`] send over a line of a given speed, as in the model that the document quotes.

mod header_chain;

use core_types::codec::block_id;
use core_types::Hash32;
use header_chain::{genesis, quick, tree, Chain, TestRules, EASY, START};
use node::chain::Added;
use node::p2p::blocks::*;
use node::p2p::finder::Now;
use node::p2p::message::*;
use node::p2p::network::Verdict;
use node::p2p::peers::{Outbound, PeerId};
use node::p2p::storage::Body;
use node::p2p::sync::HeaderSync;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

const FULL: u32 = 2_097_152;

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// A node without sockets, whose store takes no time.
struct Node {
    headers: HeaderSync<TestRules>,
    blocks: BlockSync,
    received: Arc<AtomicU64>,
    now: Duration,
    /// Chains by the ID of any of their headers, so that peers can answer.
    chains: Vec<Chain>,
    /// The index in `chains` of what each peer has, and how many blocks of it.
    peers: BTreeMap<PeerId, (usize, usize)>,
    stored: HashSet<Hash32>,
    /// Blocks that the store refuses.
    bad: HashSet<Hash32>,
    /// Requests for blocks since the last look.
    asked: Vec<(PeerId, Vec<Hash32>)>,
    /// The same for compact blocks, and who was told to push them or not to.
    asked_compact: Vec<(u64, Hash32)>,
    relay: Vec<(u64, bool)>,
    /// Other actions since then.
    acts: Vec<Action>,
    bodies: HashSet<u64>,
    counter: u64,
    /// The store does nothing, and `Add` waits in `acts`.
    busy_store: bool,
    most_waiting: usize,
}

impl Node {
    fn new(chains: Vec<Chain>) -> Self {
        let now = Now {
            unix: START + 30_000_000,
            mono: Duration::ZERO,
        };
        let rules = TestRules { min_work: 0 };
        let received = Arc::new(AtomicU64::new(0));
        Node {
            headers: HeaderSync::new(tree(quick), rules, quick, now),
            blocks: BlockSync::new(received.clone(), now),
            received,
            now: Duration::ZERO,
            chains,
            peers: BTreeMap::new(),
            stored: HashSet::from([block_id(&quick, &genesis())]),
            bad: HashSet::new(),
            asked: Vec::new(),
            asked_compact: Vec::new(),
            relay: Vec::new(),
            acts: Vec::new(),
            bodies: HashSet::new(),
            counter: 0,
            busy_store: false,
            most_waiting: 0,
        }
    }

    fn now(&self) -> Now {
        Now {
            unix: START + 30_000_000 + self.now.as_secs(),
            mono: self.now,
        }
    }

    /// Connects a peer that has the first `count` blocks of a chain. It answers questions for
    /// headers at once.
    fn connect(&mut self, id: u64, kind: Option<Outbound>, chain: usize, count: usize) {
        let peer = PeerId(id);
        self.peers.insert(peer, (chain, count));
        let ip = IpAddr::V4(Ipv4Addr::new(20, id as u8, (id >> 8) as u8, 1));
        self.blocks
            .connected(peer, kind.is_some(), FULL_HISTORY, count as u64, self.now());
        let out = self.headers.connected(peer, kind, ip, self.now());
        self.send(out);
        self.go_on();
    }

    fn full(&mut self, id: u64, chain: usize) {
        let count = self.chains[chain].height();
        self.connect(id, Some(Outbound::Full), chain, count);
    }

    fn send(&mut self, out: Vec<(PeerId, Message)>) {
        let mut out = VecDeque::from(out);
        while let Some((peer, message)) = out.pop_front() {
            match message {
                Message::GetHeaders(request) => {
                    let (chain, count) = self.peers[&peer];
                    let chain = &self.chains[chain];
                    let known = request.locator.iter().find_map(|id| {
                        let at = chain.ids.iter().position(|i| i == id)?;
                        (at <= count).then_some(at)
                    });
                    let from = known.unwrap() + 1;
                    let to = (from + MAX_HEADERS).min(count + 1).max(from);
                    let answer = Headers {
                        request_id: request.request_id,
                        headers: chain.headers[from..to].to_vec(),
                    };
                    let now = self.now();
                    let more = self.headers(peer, answer, now);
                    out.extend(more);
                }
                Message::GetBlock(GetBlock::Full(ids)) => self.asked.push((peer, ids)),
                Message::GetBlock(GetBlock::Compact(id)) => self.asked_compact.push((peer.0, id)),
                Message::SetRelay(on) => self.relay.push((peer.0, on)),
                Message::Headers(_) => {}
                other => panic!("{other:?}"),
            }
        }
    }

    fn headers(&mut self, peer: PeerId, message: Headers, now: Now) -> Vec<(PeerId, Message)> {
        let last = message.headers.last().map(|h| block_id(&quick, h));
        let (verdict, out) = self.headers.headers(peer, message, now);
        assert!(matches!(verdict, Verdict::Keep));
        last.inspect(|id| self.blocks.shown(&self.headers, peer, id));
        out
    }

    /// The peer announces the next block of its chain.
    fn announce(&mut self, id: u64) {
        let peer = PeerId(id);
        let (chain, count) = self.peers[&peer];
        self.peers.insert(peer, (chain, count + 1));
        let headers = Headers {
            request_id: 0,
            headers: vec![self.chains[chain].headers[count + 1].clone()],
        };
        let now = self.now();
        let out = self.headers(peer, headers, now);
        self.send(out);
        self.go_on();
    }

    fn go_on(&mut self) {
        loop {
            let now = self.now();
            let actions = self.blocks.go_on(&mut self.headers, now);
            self.check_limits();
            if actions.is_empty() {
                return;
            }
            for action in actions {
                match action {
                    Action::Send(peer, message) => self.send(vec![(peer, message)]),
                    Action::Add(id, body) if !self.busy_store => {
                        assert!(self.bodies.contains(&u64::from(body.length)));
                        let outcome = self.add(id);
                        let now = self.now();
                        let headers = &mut self.headers;
                        self.blocks.added(headers, id, Some(outcome), false, now);
                    }
                    Action::MayEndFirstSync => {
                        self.headers.first_sync_done();
                        self.acts.push(Action::MayEndFirstSync);
                    }
                    Action::Remove(body) => assert!(self.bodies.remove(&u64::from(body.length))),
                    other => self.acts.push(other),
                }
            }
        }
    }

    /// What must hold after every step.
    fn check_limits(&mut self) {
        let waiting = self.blocks.waiting();
        self.most_waiting = self.most_waiting.max(waiting);
        // One more for the stall rule.
        assert!(self.blocks.asked() <= MAX_ASKED + 1, "G6");
        // One more while the store checks it.
        let most = 1_023 + usize::from(self.busy_store);
        assert!(waiting <= most, "G28: {waiting}");
    }

    /// What a store does: it follows the chain with the most work, whose blocks it has.
    fn add(&mut self, id: Hash32) -> Outcome {
        let parent = self.headers.tree().header(&id).unwrap().prev_hash;
        let active = self.headers.tree().active();
        let mut outcome = Outcome {
            added: Added::Active,
            tip: id,
            invalid: None,
        };
        if !self.stored.contains(&parent) {
            outcome.added = Added::UnknownParent;
        } else if self.bad.contains(&id) {
            outcome.added = Added::Invalid;
            outcome.invalid = Some(id);
        } else {
            self.stored.insert(id);
            if !self.headers.is_better(&id, &active) {
                outcome.added = Added::SideBranch;
            }
        }
        if outcome.added != Added::Active {
            outcome.tip = active;
        }
        outcome
    }

    /// A block arrives. The length names the body, so that each is removed exactly once.
    fn deliver(&mut self, peer: PeerId, id: Hash32) {
        self.deliver_as(peer, id, false);
    }

    fn deliver_as(&mut self, peer: PeerId, id: Hash32, is_push: bool) {
        let now = self.now();
        self.blocks.answered(peer, &id, now);
        if self.blocks.wants(&self.headers, peer, &id) {
            self.counter += 1;
            self.bodies.insert(self.counter);
            let body = Body::imagined(self.counter, self.counter as u32);
            self.blocks.arrived(&self.headers, peer, id, body, is_push);
        }
        self.go_on();
    }

    /// The peer pushes the next block of its chain, but nothing else happens yet. Returns whether
    /// the node uses it.
    fn push(&mut self, id: u64) -> bool {
        let peer = PeerId(id);
        let (chain, count) = self.peers[&peer];
        self.peers.insert(peer, (chain, count + 1));
        let header = self.chains[chain].headers[count + 1].clone();
        let block = block_id(&quick, &header);
        let headers = Headers {
            request_id: 0,
            headers: vec![header],
        };
        let now = self.now();
        let (verdict, out) = self.headers.headers(peer, headers, now);
        assert!(matches!(verdict, Verdict::Keep));
        assert_eq!(out, []);
        self.blocks.pushed(&self.headers, peer, block, now)
    }

    fn relay(&mut self) -> Vec<(u64, bool)> {
        std::mem::take(&mut self.relay)
    }

    fn selected(&self) -> Vec<u64> {
        self.blocks.selected().iter().map(|id| id.0).collect()
    }

    fn close(&mut self, peer: PeerId) {
        self.peers.remove(&peer);
        self.blocks.closed(peer);
        let now = self.now();
        let out = self.headers.closed(peer, now);
        self.send(out);
        self.go_on();
    }

    fn tick(&mut self) {
        let now = self.now();
        let out = self.headers.tick(now);
        self.send(out);
        self.go_on();
    }

    fn pass(&mut self, time: Duration) {
        self.now += time;
        self.tick();
    }

    fn asked(&mut self) -> Vec<(u64, Vec<Hash32>)> {
        let asked = std::mem::take(&mut self.asked);
        asked.into_iter().map(|(peer, ids)| (peer.0, ids)).collect()
    }

    fn height(&self) -> u64 {
        self.headers.tree().active_height()
    }
}

fn chain(n: usize) -> Chain {
    Chain::new(quick).grow(n, EASY, 1)
}

/// What one peer was asked for, as heights.
fn heights(chain: &Chain, ids: &[Hash32]) -> Vec<usize> {
    let height = |id| chain.ids.iter().position(|i| i == id).unwrap();
    ids.iter().map(height).collect()
}

/// A node whose ten outbound peers all have a chain of `n` blocks, and what it asks them first.
fn ten_peers(n: usize) -> (Node, Chain, Vec<(u64, Vec<usize>)>) {
    let chain = chain(n);
    let mut node = Node::new(vec![chain.clone()]);
    (1..=10).for_each(|id| node.full(id, 0));
    let asked = node.asked();
    let asked = asked.iter().map(|(id, ids)| (*id, heights(&chain, ids)));
    let asked = asked.collect();
    (node, chain, asked)
}

#[test]
fn blocks_are_requested_in_order_from_all_peers() {
    let (mut node, chain, asked) = ten_peers(300);
    // The first peer to answer gets the first blocks, and each has 16 (C12).
    let all: Vec<usize> = asked.iter().flat_map(|(_, h)| h.clone()).collect();
    assert_eq!(all, (1..=160).collect::<Vec<_>>());
    assert!(asked.iter().all(|(_, h)| h.len() == 16));
    let peers: HashSet<u64> = asked.iter().map(|(id, _)| *id).collect();
    assert_eq!(peers.len(), 10);
    // G6 is full. Another peer gets nothing.
    node.full(11, 0);
    assert_eq!(node.asked(), []);
    // Eight blocks that arrive make room for the next eight, also if their parent is missing.
    let (first, second) = (asked[0].0, asked[1].0);
    (17..=23).for_each(|h| node.deliver(PeerId(second), chain.ids[h]));
    assert_eq!(node.asked(), []);
    node.deliver(PeerId(second), chain.ids[24]);
    assert_eq!(node.asked(), [(second, chain.ids[161..=168].to_vec())]);
    assert_eq!((node.height(), node.blocks.waiting()), (0, 8));
    (1..=16).for_each(|h| node.deliver(PeerId(first), chain.ids[h]));
    assert_eq!((node.height(), node.blocks.waiting()), (24, 0));
    assert!(node.bodies.is_empty());
}

/// The peer counts each request as a frame that it did not ask for, and reads only 50 a second after
/// the first 1,000 (C7). So a request must name several blocks, also when the store is the slow part
/// and each block that it has checked moves the window by one.
#[test]
fn requests_name_several_blocks() {
    let chain = chain(3_000);
    let mut node = Node::new(vec![chain.clone()]);
    node.busy_store = true;
    node.full(1, 0);
    let mut requests = Vec::new();
    let mut take = |node: &mut Node| {
        let asked = node.asked();
        requests.extend(asked.iter().map(|(_, ids)| ids.len()));
        let ids = asked.into_iter().flat_map(|(_, ids)| ids);
        ids.collect::<VecDeque<_>>()
    };
    let mut todo = take(&mut node);
    while node.height() < 3_000 {
        // All that the peer was asked for arrives before the store has checked the next block.
        while let Some(id) = todo.pop_front() {
            node.deliver(PeerId(1), id);
            todo.extend(take(&mut node));
        }
        let at = node.acts.iter().position(|a| matches!(a, Action::Add(..)));
        let Action::Add(id, _) = node.acts.swap_remove(at.expect("a block to check")) else {
            panic!()
        };
        let outcome = node.add(id);
        let now = node.now();
        node.blocks
            .added(&mut node.headers, id, Some(outcome), false, now);
        node.go_on();
        todo.extend(take(&mut node));
    }
    assert_eq!(requests.iter().sum::<usize>(), 3_000);
    // All but the last one name at least 8: 3,000 / 8 = 375.
    assert!(requests.len() <= 375, "{}", requests.len());
}

#[test]
fn nothing_is_requested_before_the_headers_are_known() {
    let chain = chain(5);
    let mut node = Node::new(vec![chain]);
    // An inbound peer cannot end the first header sync.
    node.connect(1, None, 0, 5);
    node.pass(secs(60));
    assert_eq!(node.asked(), []);
    assert!(!node.blocks.is_synced());
    node.full(2, 0);
    assert_eq!(node.asked().len(), 1);
}

#[test]
fn a_silent_peer_does_not_stop_the_window() {
    let (mut node, chain, asked) = ten_peers(3_000);
    // One peer keeps silent. The others deliver all they are asked for, and time passes so that
    // the speed is known: 1 s for each block.
    let (silent, held) = asked[0].clone();
    let mut todo: VecDeque<(u64, usize)> = VecDeque::new();
    todo.extend(
        asked[1..]
            .iter()
            .flat_map(|(id, h)| h.iter().map(|h| (*id, *h))),
    );
    let mut highest = 0;
    let mut second = None;
    let mut ends_at = None;
    while let Some((id, h)) = todo.pop_front() {
        node.received.fetch_add(u64::from(FULL), Ordering::Relaxed);
        node.now += secs(1);
        node.deliver(PeerId(id), chain.ids[h]);
        for (id, ids) in node.asked() {
            for h in heights(&chain, &ids) {
                if h == held[0] {
                    second = Some(id);
                } else {
                    highest = highest.max(h);
                    todo.push_back((id, h));
                }
            }
        }
        if highest == WINDOW && ends_at.is_none() {
            // The stall time is twice the block time of all peers that owe something.
            let mut busy: HashSet<u64> = todo.iter().map(|(id, _)| *id).collect();
            busy.insert(silent);
            ends_at = Some(node.now + secs(2 * busy.len() as u64));
        }
        if second.is_some() {
            break;
        }
    }
    // G7: the window ends 1,024 blocks after the last connected one, which is genesis.
    assert_eq!(highest, WINDOW);
    let second = second.expect("another peer is asked for the first missing block");
    assert_ne!(second, silent);
    // The speed is rounded.
    let left = ends_at.unwrap() - node.now;
    node.pass(left - Duration::from_millis(10));
    let left = |a: &&Action| matches!(a, Action::Disconnect(_));
    assert_eq!(node.acts.iter().filter(left).count(), 0);
    node.pass(Duration::from_millis(10));
    let gone: Vec<_> = node.acts.iter().filter(left).collect();
    assert_eq!(gone, [&Action::Disconnect(PeerId(silent))]);
}

/// A node with two peers that both have three blocks. The first has been asked for all of them.
fn two_peers() -> (Node, Chain) {
    let chain = chain(3);
    let mut node = Node::new(vec![chain.clone()]);
    node.full(1, 0);
    assert_eq!(node.asked(), [(1, chain.ids[1..].to_vec())]);
    (node, chain)
}

/// At the end of a sync, with no speed known, C3 is the stall time: 30 s + 2 MiB / 32 KiB/s.
#[test]
fn the_end_of_a_sync_does_not_wait_for_a_silent_peer() {
    let (mut node, chain) = two_peers();
    node.pass(secs(10));
    node.full(2, 0);
    // The stall began when nothing was left to request. A second peer gets the first block at once,
    // and the others when the first peer has gone.
    assert_eq!(node.asked(), [(2, vec![chain.ids[1]])]);
    node.pass(secs(84) - Duration::from_millis(1));
    assert_eq!(node.acts, []);
    node.pass(Duration::from_millis(1));
    assert_eq!(node.acts, [Action::Disconnect(PeerId(1))]);
    assert_eq!(node.asked(), [(2, chain.ids[2..].to_vec())]);
    node.close(PeerId(1));
    chain.ids[1..]
        .iter()
        .for_each(|id| node.deliver(PeerId(2), *id));
    assert!(node.blocks.is_synced());
    let done = [
        Action::Disconnect(PeerId(1)),
        Action::AtTip(true),
        Action::MayEndFirstSync,
    ];
    let useful = |a: &&Action| !matches!(a, Action::WasUseful(PeerId(2)));
    assert_eq!(
        node.acts.iter().filter(useful).cloned().collect::<Vec<_>>(),
        done
    );
}

/// The stall time doubles with each peer that has to go, from 2 s to 64 s. At the end of a sync it
/// is at least 20 s, and 94 s while the speed is not known.
#[test]
fn the_stall_time_doubles() {
    let mut node = Node::new(vec![chain(3)]);
    (1..=9).for_each(|id| node.full(id, 0));
    let mut last = 0;
    for time in [94, 20, 20, 20, 32, 64, 64] {
        let gone = loop {
            // The line is so fast that the block time does not matter.
            node.received.fetch_add(1 << 30, Ordering::Relaxed);
            node.pass(secs(1));
            if let Some(Action::Disconnect(id)) = node.acts.pop() {
                break id;
            }
        };
        assert_eq!(node.now.as_secs() - last, time);
        last = node.now.as_secs();
        node.close(gone);
    }
}

/// Any answer ends the wait, and a peer that held up the sync gets one block at a time until it has
/// delivered all it owes.
#[test]
fn a_slow_peer_gets_one_block_at_a_time() {
    let chain = chain(33);
    let mut node = Node::new(vec![chain.clone()]);
    node.full(1, 0);
    node.full(2, 0);
    // Peer 1 has blocks 1 to 16 and peer 2 the next 16. Block 33 waits for the first free place.
    assert_eq!(node.asked().len(), 2);
    (17..=32).for_each(|h| node.deliver(PeerId(2), chain.ids[h]));
    let asked = node.asked();
    // Then nothing is left to request, so peer 2 is asked for block 1 too.
    let both = [(2, vec![chain.ids[33]]), (2, vec![chain.ids[1]])];
    let one = [(2, vec![chain.ids[33], chain.ids[1]])];
    assert!(asked == both || asked == one, "{asked:?}");
    node.pass(secs(93));
    node.deliver(PeerId(1), chain.ids[1]);
    node.pass(secs(93));
    assert_eq!(
        node.acts
            .iter()
            .filter(|a| matches!(a, Action::Disconnect(_)))
            .count(),
        0
    );
    // Peer 1 still owes 15, so it is not asked for a new block that only it has.
    let longer = chain.clone().grow(1, EASY, 2);
    node.chains.push(longer.clone());
    node.asked.clear();
    node.peers.insert(PeerId(1), (1, 33));
    node.announce(1);
    (2..=16).for_each(|h| {
        assert!(node.asked().iter().all(|(id, _)| *id != 1), "{h}");
        node.deliver(PeerId(1), chain.ids[h]);
    });
    assert_eq!(node.asked()[0], (1, vec![longer.ids[34]]));
}

#[test]
fn a_peer_without_the_block_is_not_asked_again() {
    let chain = chain(40);
    let mut node = Node::new(vec![chain.clone()]);
    node.connect(1, Some(Outbound::Full), 0, 40);
    assert_eq!(
        heights(&chain, &node.asked()[0].1),
        (1..=16).collect::<Vec<_>>()
    );
    let now = node.now();
    let lost: Vec<_> = chain.ids[5..=16].to_vec();
    node.blocks.not_found(&node.headers, PeerId(1), &lost, now);
    node.go_on();
    // It said that it has every block, and block 5 is not a recent one.
    assert_eq!(node.acts, [Action::Replace(PeerId(1))]);
    // Block 5 and all later ones are for somebody else.
    assert_eq!(node.asked(), []);
    (1..=4).for_each(|h| node.deliver(PeerId(1), chain.ids[h]));
    assert_eq!(node.asked(), []);
    node.full(2, 0);
    assert_eq!(
        heights(&chain, &node.asked()[0].1),
        (5..=20).collect::<Vec<_>>()
    );
    node.close(PeerId(2));
    assert_eq!(node.asked(), []);
    node.now = LACKS_FOR - Duration::from_millis(1);
    node.tick();
    assert_eq!(node.asked(), []);
    node.pass(Duration::from_millis(1));
    assert_eq!(node.asked().len(), 1);
}

/// Once it announces a block, it has that one and those before it.
#[test]
fn a_peer_that_gets_the_block_later() {
    let (mut node, chain) = caught_up(20, 3, &[(1, FULL_PEER)]);
    node.announce(1);
    assert_eq!(node.asked(), [(1, vec![chain.ids[21]])]);
    let now = node.now();
    let lost = [chain.ids[21]];
    node.blocks.not_found(&node.headers, PeerId(1), &lost, now);
    node.pass(secs(1));
    assert_eq!(node.asked(), []);
    // An earlier header says nothing.
    let again = |h: usize| Headers {
        request_id: 0,
        headers: vec![chain.headers[h].clone()],
    };
    for (height, asked) in [(20, vec![]), (21, vec![(1, lost.to_vec())])] {
        let now = node.now();
        let out = node.headers(PeerId(1), again(height), now);
        node.send(out);
        node.go_on();
        assert_eq!(node.asked(), asked, "{height}");
    }
}

/// While a block that has arrived is checked and written, nobody else is asked for it.
#[test]
fn a_block_that_is_being_checked() {
    for is_synced in [false, true] {
        let (mut node, chain) = if is_synced {
            let (mut node, chain) = caught_up(20, 1, &[(1, FULL_PEER), (2, FULL_PEER)]);
            node.announce(1);
            node.announce(2);
            (node, chain)
        } else {
            two_peers()
        };
        let id = if is_synced {
            chain.ids[21]
        } else {
            chain.ids[1]
        };
        node.asked.clear();
        let check = |node: &mut Node, peer: u64| {
            let now = node.now();
            node.blocks.answered(PeerId(peer), &id, now);
            assert!(node.blocks.wants(&node.headers, PeerId(peer), &id));
        };
        let who_is_asked = |node: &mut Node| {
            let asked = node.asked();
            let asked = asked.iter().find(|(_, ids)| ids.contains(&id));
            asked.map(|(peer, _)| *peer)
        };
        check(&mut node, 1);
        if !is_synced {
            node.full(2, 0);
        }
        node.pass(secs(30));
        assert_eq!(who_is_asked(&mut node), None, "{is_synced}");
        // This node's disk fails, so it pauses, and then asks again.
        let now = node.now();
        node.blocks.not_written(PeerId(1), &id, now);
        node.pass(PAUSE - Duration::from_millis(1));
        assert_eq!(who_is_asked(&mut node), None, "{is_synced}");
        node.pass(Duration::from_millis(1));
        let first = who_is_asked(&mut node).unwrap();
        if !is_synced {
            continue; // the stall rule has asked both
        }
        // The body is wrong, so the peer goes, and the other one is asked.
        check(&mut node, first);
        node.pass(secs(1));
        assert_eq!(who_is_asked(&mut node), None);
        node.close(PeerId(first));
        assert_eq!(who_is_asked(&mut node), Some(3 - first));
    }
}

/// Only a peer that promised the full history is replaced for an old block that it lacks.
#[test]
fn a_peer_that_keeps_no_old_blocks() {
    for (services, acts) in [(FULL_HISTORY, 1), (0, 0)] {
        let chain = chain(40);
        let mut node = Node::new(vec![chain.clone()]);
        node.full(1, 0);
        let now = node.now();
        node.blocks.connected(PeerId(1), true, services, 40, now);
        let lost = [chain.ids[5]];
        node.blocks.not_found(&node.headers, PeerId(1), &lost, now);
        node.go_on();
        assert_eq!(node.acts.len(), acts);
    }
}

/// A peer that lacks one of its last ten blocks has perhaps changed to another branch.
#[test]
fn a_missing_recent_block_is_no_reason_to_leave() {
    for (height, acts) in [(30, 1), (31, 0)] {
        let chain = chain(40);
        let mut node = Node::new(vec![chain.clone()]);
        node.full(1, 0);
        let now = node.now();
        let lost = [chain.ids[height]];
        node.blocks.not_found(&node.headers, PeerId(1), &lost, now);
        node.go_on();
        assert_eq!(node.acts.len(), acts, "{height}");
    }
}

#[test]
fn inbound_peers_give_what_no_outbound_one_has() {
    let chain = chain(20);
    let mut node = Node::new(vec![chain.clone()]);
    node.connect(1, Some(Outbound::Full), 0, 5);
    assert_eq!(heights(&chain, &node.asked()[0].1), [1, 2, 3, 4, 5]);
    node.connect(2, None, 0, 7);
    node.announce(2);
    // Nothing is left to request then, so the stall rule wants a second source for block 1.
    let new = [6, 7, 8, 1].map(|h| chain.ids[h]);
    assert_eq!(node.asked(), [(2, new.to_vec())]);
}

/// Hostile peers must not notice a check for hidden blocks.
#[test]
fn a_temporary_peer_gives_no_blocks() {
    let chain = chain(5);
    let mut node = Node::new(vec![chain.clone()]);
    node.connect(1, Some(Outbound::Full), 0, 3);
    (1..=3).for_each(|h| node.deliver(PeerId(1), chain.ids[h]));
    assert!(node.blocks.is_synced() && !node.headers.is_first_sync());
    node.asked.clear();
    node.connect(2, Some(Outbound::Temporary), 0, 5);
    node.pass(secs(1));
    assert_eq!(node.asked(), []);
    // Once it is a full one, it is a peer like the others.
    let now = node.now();
    let out = node.headers.keep(PeerId(2), now);
    node.send(out);
    node.go_on();
    assert_eq!(node.asked(), [(2, chain.ids[4..=5].to_vec())]);
}

/// A node that has all `n` blocks of a chain that goes on, with these peers.
fn caught_up(n: usize, more: usize, peers: &[(u64, Option<Outbound>)]) -> (Node, Chain) {
    let chain = chain(n + more);
    let mut node = Node::new(vec![chain.clone()]);
    for (id, kind) in peers {
        node.connect(*id, *kind, 0, n);
    }
    while !node.asked.is_empty() {
        for (id, ids) in node.asked() {
            ids.iter().for_each(|b| node.deliver(PeerId(id), *b));
        }
    }
    assert!(node.blocks.is_synced());
    assert_eq!(node.height(), n as u64);
    node.acts.clear();
    (node, chain)
}

const FULL_PEER: Option<Outbound> = Some(Outbound::Full);

#[test]
fn another_peer_is_asked_for_a_new_block_after_20_seconds() {
    let peers = [(1, FULL_PEER), (2, FULL_PEER), (3, FULL_PEER)];
    let (mut node, chain) = caught_up(20, 2, &peers);
    let new = vec![chain.ids[21]];
    node.announce(1);
    assert_eq!(node.asked(), [(1, new.clone())]);
    node.announce(2);
    node.announce(3);
    node.pass(secs(20) - Duration::from_millis(1));
    assert_eq!(node.asked(), []);
    node.pass(Duration::from_millis(1));
    let second = node.asked();
    assert_eq!((second.len(), &second[0].1), (1, &new));
    assert_ne!(second[0].0, 1);
    node.pass(secs(20));
    let third = node.asked();
    assert_eq!((third.len(), &third[0].1), (1, &new));
    assert_eq!(1 + second[0].0 + third[0].0, 6, "each once");
    node.pass(secs(60));
    assert_eq!(node.asked(), []);
    node.deliver(PeerId(third[0].0), new[0]);
    assert_eq!(node.height(), 21);
    // Nobody was disconnected, but the silent ones are asked last from now on.
    assert_eq!(node.acts, [Action::WasUseful(PeerId(third[0].0))]);
    node.announce(second[0].0);
    assert_eq!(node.asked().len(), 1);
}

#[test]
fn those_who_let_a_block_wait_are_asked_last() {
    let (mut node, chain) = caught_up(20, 2, &[(1, FULL_PEER), (2, FULL_PEER)]);
    // Block 21 comes from peer 2 after peer 1 has let it wait.
    node.announce(1);
    node.announce(2);
    node.pass(secs(20));
    assert_eq!(node.asked().len(), 2);
    node.deliver(PeerId(2), chain.ids[21]);
    // Both have block 22 before the node can ask, because its disk has failed.
    let now = node.now();
    node.blocks.failed(now);
    node.announce(1);
    node.announce(2);
    assert_eq!(node.asked(), []);
    node.pass(PAUSE);
    assert_eq!(node.asked(), [(2, vec![chain.ids[22]])]);
}

/// Otherwise an inbound peer that announces every block first could delay each by 20 s.
#[test]
fn an_outbound_peer_is_asked_soon_if_only_inbound_ones_were() {
    let peers = [(1, FULL_PEER), (2, None), (3, None), (4, None)];
    let (mut node, chain) = caught_up(20, 2, &peers);
    let new = vec![chain.ids[21]];
    // Without an outbound peer that has it, the inbound ones are asked one after the other.
    node.peers.insert(PeerId(2), (0, 20));
    node.announce(2);
    assert_eq!(node.asked(), [(2, new.clone())]);
    node.peers.insert(PeerId(3), (0, 20));
    node.announce(3);
    node.announce(1);
    node.pass(secs(2) - Duration::from_millis(1));
    assert_eq!(node.asked(), []);
    node.pass(Duration::from_millis(1));
    assert_eq!(node.asked(), [(1, new.clone())]);
    // After that, the usual time.
    node.pass(secs(20) - Duration::from_millis(1));
    assert_eq!(node.asked(), []);
    node.pass(Duration::from_millis(1));
    assert_eq!(node.asked(), [(3, new)]);
}

#[test]
fn an_invalid_block_costs_its_sender_the_connection() {
    // Peer 1 has a longer chain with an invalid block, and peer 2 the good one.
    let good = chain(6);
    let bad = good.clone().cut(3).grow(5, EASY, 9);
    let mut node = Node::new(vec![bad.clone(), good.clone()]);
    node.bad.insert(bad.ids[5]);
    node.full(1, 0);
    assert_eq!(node.asked(), [(1, bad.ids[1..].to_vec())]);
    // The later blocks wait on disk and have to go too.
    (4..=8)
        .rev()
        .for_each(|h| node.deliver(PeerId(1), bad.ids[h]));
    node.full(2, 1);
    (1..=3)
        .rev()
        .for_each(|h| node.deliver(PeerId(1), bad.ids[h]));
    assert!(node.acts.contains(&Action::Disconnect(PeerId(1))));
    assert_eq!(node.height(), 4);
    assert!(node.bodies.is_empty());
    assert!(node.headers.is_invalid(&bad.ids[5]));
    assert_eq!(node.headers.tree().best(), good.tip());
    node.close(PeerId(1));
    let asked: Vec<_> = node
        .asked()
        .into_iter()
        .flat_map(|(id, ids)| ids.into_iter().map(move |b| (id, b)))
        .collect();
    for h in 4..=6 {
        assert!(asked.contains(&(2, good.ids[h])), "{h}: {asked:?}");
        node.deliver(PeerId(2), good.ids[h]);
    }
    assert_eq!(node.headers.tree().active(), good.tip());
    // Whoever sends the header again breaks a rule.
    let now = node.now();
    let again = Headers {
        request_id: 0,
        headers: vec![bad.headers[5].clone()],
    };
    node.connect(3, None, 1, 6);
    let (verdict, _) = node.headers.headers(PeerId(3), again, now);
    assert!(matches!(verdict, Verdict::Disconnect));
}

/// A block on a side branch is only checked once the branch wins. If it is invalid then, its sender
/// goes, not the one that brought the last block.
#[test]
fn the_sender_of_an_invalid_side_block() {
    let (mut node, chain) = caught_up(20, 0, &[(1, FULL_PEER), (2, FULL_PEER)]);
    let side = chain.clone().cut(17).grow(4, EASY, 9);
    node.chains.push(side.clone());
    // The branch has more work only with its last block.
    let headers = Headers {
        request_id: 0,
        headers: side.headers[18..=21].to_vec(),
    };
    let now = node.now();
    let (_, out) = node.headers.headers(PeerId(1), headers.clone(), now);
    node.send(out);
    let (_, out) = node.headers.headers(PeerId(2), headers, now);
    node.send(out);
    node.go_on();
    let asked = node.asked();
    let owner = |b| asked.iter().find(|(_, ids)| ids.contains(b)).unwrap().0;
    let (first, last) = (owner(&side.ids[18]), owner(&side.ids[21]));
    assert_ne!(first, last, "the test needs two senders");
    (18..=20).for_each(|h| node.deliver(PeerId(owner(&side.ids[h])), side.ids[h]));
    assert_eq!(node.height(), 20);
    // The store finds out only now that block 18 is invalid.
    node.busy_store = true;
    node.deliver(PeerId(last), side.ids[21]);
    let Some(Action::Add(id, _)) = node.acts.pop() else {
        panic!()
    };
    assert_eq!(id, side.ids[21]);
    let outcome = Outcome {
        added: Added::Invalid,
        tip: chain.tip(),
        invalid: Some(side.ids[18]),
    };
    node.acts.clear();
    let now = node.now();
    node.blocks
        .added(&mut node.headers, id, Some(outcome), false, now);
    node.go_on();
    assert_eq!(node.acts, [Action::Disconnect(PeerId(first))]);
    assert!(node.bodies.is_empty());
    assert_eq!(node.headers.tree().best(), chain.tip());
}

#[test]
fn a_better_branch_takes_over() {
    let (mut node, chain) = caught_up(20, 0, &[(1, FULL_PEER)]);
    let other = chain.clone().cut(10).grow(11, EASY, 9);
    node.chains.push(other.clone());
    node.full(2, 1);
    assert_eq!(node.asked(), [(2, other.ids[11..].to_vec())]);
    other.ids[11..]
        .iter()
        .for_each(|id| node.deliver(PeerId(2), *id));
    assert_eq!(node.headers.tree().active(), other.tip());
    assert_eq!(node.height(), 21);
    // One with the same work does not.
    let third = chain.clone().cut(20).grow(1, EASY, 7);
    node.chains.push(third);
    node.full(3, 2);
    assert_eq!(node.asked(), []);
}

/// Somebody shows headers of a better chain, and has no blocks of it.
#[test]
fn a_chain_without_blocks_does_not_keep_a_node_from_another_one() {
    let real = chain(30);
    let empty = real.clone().cut(5).grow(40, EASY, 9);
    let mut node = Node::new(vec![empty.clone(), real.clone()]);
    node.full(1, 0);
    node.full(2, 1);
    let mut asked = node.asked();
    for _ in 0..200 {
        for (id, ids) in asked {
            for b in ids {
                if id == 1 {
                    let now = node.now();
                    node.blocks.not_found(&node.headers, PeerId(1), &[b], now);
                    node.go_on();
                } else {
                    node.deliver(PeerId(id), b);
                }
            }
        }
        node.pass(secs(1));
        asked = node.asked();
        if asked.is_empty() {
            break;
        }
    }
    assert_eq!(node.headers.tree().active(), real.tip());
    // The best chain is still not there, so this is not the end of the first sync.
    assert!(node.blocks.is_synced() && node.headers.is_first_sync());
}

/// A failure of this node's disk is nobody's fault, and the node tries again.
#[test]
fn a_failing_disk() {
    let (mut node, chain) = two_peers();
    node.busy_store = true;
    (1..=3).for_each(|h| node.deliver(PeerId(1), chain.ids[h]));
    let Some(Action::Add(id, body)) = node.acts.pop() else {
        panic!()
    };
    assert_eq!(id, chain.ids[1]);
    for is_lost in [false, true] {
        let now = node.now();
        node.blocks.added(&mut node.headers, id, None, is_lost, now);
        node.go_on();
        assert_eq!(node.asked(), []);
        assert_eq!(node.acts, []);
        node.pass(PAUSE - Duration::from_millis(1));
        assert_eq!(node.asked(), []);
        assert_eq!(node.acts, []);
        node.pass(Duration::from_millis(1));
        if is_lost {
            // It has to come again.
            assert!(!node.bodies.contains(&u64::from(body.length)));
            assert_eq!(node.asked(), [(1, vec![id])]);
        } else {
            assert_eq!(node.acts.pop(), Some(Action::Add(id, body)));
        }
    }
    node.busy_store = false;
    node.deliver(PeerId(1), chain.ids[1]);
    assert_eq!(node.height(), 3);
}

/// A miner sends this node a block while a peer sends the same one. The store may be about to read
/// the peer's one, which therefore stays. A missing file would count as a failure of the disk.
#[test]
fn the_same_block_from_a_miner() {
    let (mut node, chain) = two_peers();
    node.busy_store = true;
    node.deliver(PeerId(1), chain.ids[1]);
    let Some(Action::Add(id, body)) = node.acts.pop() else {
        panic!()
    };
    let active = |tip| Outcome {
        added: Added::Active,
        tip,
        invalid: None,
    };
    let now = node.now();
    node.blocks.stored(&mut node.headers, id, active(id), now);
    node.go_on();
    assert_eq!(node.height(), 1);
    assert!(node.bodies.contains(&u64::from(body.length)));
    node.blocks
        .added(&mut node.headers, id, Some(active(id)), false, now);
    node.go_on();
    assert!(node.bodies.is_empty());
}

/// The store has lost a block of a side branch that it had before.
#[test]
fn a_lost_parent_is_requested_again() {
    let (mut node, chain) = caught_up(20, 0, &[(1, FULL_PEER)]);
    let side = chain.clone().cut(19).grow(2, EASY, 9);
    node.chains.push(side.clone());
    node.full(2, 1);
    assert_eq!(node.asked(), [(2, side.ids[20..].to_vec())]);
    node.deliver(PeerId(2), side.ids[20]);
    assert!(node.stored.remove(&side.ids[20]));
    node.deliver(PeerId(2), side.ids[21]);
    assert_eq!(node.asked(), []);
    node.pass(PAUSE);
    assert_eq!(node.asked(), [(2, vec![side.ids[20]])]);
    node.deliver(PeerId(2), side.ids[20]);
    assert_eq!(node.headers.tree().active(), side.tip());
}

#[test]
fn a_request_that_could_not_be_sent_goes_to_somebody() {
    let (mut node, chain) = two_peers();
    let ids = chain.ids[1..].to_vec();
    node.blocks.unsent(PeerId(1), &ids);
    node.pass(secs(1));
    assert_eq!(node.asked(), [(1, ids)]);
}

/// A block that comes twice, or that nobody needs any more, leaves nothing on disk.
#[test]
fn a_second_copy_is_dropped() {
    let (mut node, chain) = caught_up(20, 1, &[(1, FULL_PEER), (2, FULL_PEER)]);
    node.announce(1);
    node.announce(2);
    node.pass(secs(20));
    assert_eq!(node.blocks.asked(), 2);
    node.busy_store = true;
    let new = chain.ids[21];
    node.deliver(PeerId(2), new);
    // What has arrived does not count in G6 any more.
    assert_eq!(node.blocks.asked(), 0);
    let now = node.now();
    node.blocks.answered(PeerId(1), &new, now);
    assert!(!node.blocks.wants(&node.headers, PeerId(1), &new));
    // Two threads can both have found that the node wants it.
    node.bodies.insert(1_000_000);
    let body = Body::imagined(1_000_000, 1_000_000);
    node.blocks
        .arrived(&node.headers, PeerId(1), new, body, false);
    node.go_on();
    assert_eq!(node.bodies.len(), 1);
}

/// One that falls far behind again, for example because its line was down, takes blocks from many.
#[test]
fn a_node_that_falls_behind_syncs_again() {
    for (behind, synced) in [(NEAR, true), (NEAR + 1, false)] {
        let (mut node, _) = caught_up(20, 40, &[(1, FULL_PEER)]);
        node.connect(2, FULL_PEER, 0, 20 + behind);
        assert_eq!(node.blocks.is_synced(), synced, "{behind}");
        assert_eq!(node.acts.contains(&Action::AtTip(false)), !synced);
    }
}

// ------------------------------------------------------------ compact blocks

/// Each new block selects its sender. Three peers push at most, and one of them is outbound (G10).
#[test]
fn who_pushes_blocks() {
    let peers: Vec<_> = [(1, FULL_PEER), (2, FULL_PEER)]
        .into_iter()
        .chain((3..=6).map(|id| (id, None)))
        .collect();
    let (mut node, chain) = caught_up(20, 10, &peers);
    assert_eq!(node.relay(), []);
    let give = |node: &mut Node, id: u64, height: usize| {
        node.peers.insert(PeerId(id), (0, height - 1));
        node.announce(id);
        node.deliver(PeerId(id), chain.ids[height]);
        assert_eq!(node.height(), height as u64);
        node.asked();
    };
    // Without a mempool each push would bring the whole block again.
    give(&mut node, 1, 21);
    assert_eq!((node.selected(), node.relay()), (vec![], vec![]));
    node.blocks.use_compact();
    // An inbound peer alone could hold blocks back.
    give(&mut node, 3, 22);
    assert_eq!(node.selected(), [3, 1]);
    assert_eq!(node.relay(), [(3, true), (1, true)]);
    give(&mut node, 4, 23);
    assert_eq!(node.selected(), [4, 3, 1]);
    assert_eq!(node.relay(), [(4, true)]);
    // The last one is the only outbound one, so the one before it goes.
    give(&mut node, 5, 24);
    assert_eq!(node.selected(), [5, 4, 1]);
    assert_eq!(node.relay(), [(3, false), (5, true)]);
    give(&mut node, 2, 25);
    assert_eq!(node.selected(), [2, 5, 4]);
    assert_eq!(node.relay(), [(1, false), (2, true)]);
    give(&mut node, 5, 26);
    assert_eq!(node.selected(), [5, 2, 4]);
    assert_eq!(node.relay(), []);
    // Another outbound one takes its place, and without any nobody is selected.
    node.close(PeerId(2));
    assert_eq!(node.selected(), [5, 4, 1]);
    assert_eq!(node.relay(), [(1, true)]);
    node.close(PeerId(1));
    assert_eq!(node.selected(), []);
    assert_eq!(node.relay(), [(4, false), (5, false)]);
}

/// While the node is behind, pushes are of no use.
#[test]
fn nobody_pushes_to_a_node_that_is_behind() {
    let (mut node, chain) = caught_up(20, 40, &[(1, FULL_PEER)]);
    node.blocks.use_compact();
    node.announce(1);
    node.deliver(PeerId(1), chain.ids[21]);
    assert_eq!(node.relay(), [(1, true)]);
    node.full(2, 0);
    assert!(!node.blocks.is_synced());
    assert_eq!(node.relay(), [(1, false)]);
    assert_eq!(node.selected(), []);
    // A push that comes now would have to wait for 17 others.
    node.peers.insert(PeerId(1), (0, 59));
    assert!(!node.push(1));
}

/// What becomes of a pushed block.
#[test]
fn which_pushes_are_used() {
    let peers = [(1, FULL_PEER), (2, FULL_PEER), (3, FULL_PEER)];
    let inbound = (4..=7).map(|id| (id, None));
    let peers: Vec<_> = peers.into_iter().chain(inbound).collect();
    let (mut node, chain) = caught_up(20, 3, &peers);
    // Up to three peers at once, of which two are inbound (G9).
    assert!(node.push(4));
    assert!(node.push(5));
    assert!(!node.push(6));
    assert!(node.push(1));
    assert!(!node.push(2));
    // Nobody else is asked meanwhile.
    node.go_on();
    assert_eq!(node.asked(), []);
    assert!(node.blocks.is_owed(PeerId(4), &chain.ids[21]));
    // After 20 s those three do not count any more. Neither the same peer again.
    node.now += secs(20);
    assert!(node.push(3));
    node.peers.insert(PeerId(3), (0, 20));
    assert!(!node.push(3));
    node.deliver_as(PeerId(3), chain.ids[21], true);
    assert_eq!(node.height(), 21);
    assert!(!node.blocks.is_owed(PeerId(4), &chain.ids[21]));
    // The node has it now.
    assert!(!node.push(7));
    // Its parent is unknown to the node, so the header is not stored.
    node.peers.insert(PeerId(7), (0, 22));
    let header = node.chains[0].headers[23].clone();
    let now = node.now();
    let id = block_id(&quick, &header);
    let headers = Headers {
        request_id: 0,
        headers: vec![header],
    };
    node.headers.headers(PeerId(7), headers, now);
    assert!(!node.blocks.pushed(&node.headers, PeerId(7), id, now));
}

/// A push with less work than the best chain is of no use, and one that the same peer was asked for
/// comes in full anyway.
#[test]
fn pushes_without_a_place() {
    let (mut node, chain) = caught_up(20, 3, &[(1, FULL_PEER), (2, FULL_PEER)]);
    node.chains.push(chain.clone().cut(18).grow(1, EASY, 9));
    node.peers.insert(PeerId(2), (1, 18));
    assert!(!node.push(2));
    node.announce(1);
    assert_eq!(node.asked(), [(1, vec![chain.ids[21]])]);
    node.peers.insert(PeerId(1), (0, 20));
    assert!(!node.push(1));
}

/// A peer gets one try with each block, also if the first came to nothing.
#[test]
fn a_second_push_of_a_block() {
    let (mut node, chain) = caught_up(20, 3, &[(1, FULL_PEER), (2, FULL_PEER)]);
    assert!(node.push(1));
    let now = node.now();
    let ids = [chain.ids[21]];
    node.blocks.not_found(&node.headers, PeerId(1), &ids, now);
    assert!(!node.blocks.is_owed(PeerId(1), &ids[0]));
    node.peers.insert(PeerId(1), (0, 20));
    assert!(!node.push(1));
    assert!(node.push(2));
}

/// Requests for compact blocks: only from a peer that may not push, and only for the next block.
#[test]
fn when_compact_blocks_are_requested() {
    let compact = |node: &mut Node| std::mem::take(&mut node.asked_compact);
    let (mut node, chain) = caught_up(20, 12, &[(1, FULL_PEER), (2, FULL_PEER)]);
    node.blocks.use_compact();
    node.announce(1);
    assert_eq!(compact(&mut node), [(1, chain.ids[21])]);
    assert_eq!(node.asked(), []);
    // The one after it waits for the first, so the mempool may not fit it.
    node.announce(1);
    assert_eq!(compact(&mut node), []);
    assert_eq!(node.asked(), [(1, vec![chain.ids[22]])]);
    node.deliver(PeerId(1), chain.ids[21]);
    node.deliver(PeerId(1), chain.ids[22]);
    assert_eq!(node.relay(), [(1, true)]);
    // Peer 1 may push now.
    node.announce(1);
    assert_eq!(compact(&mut node), []);
    assert_eq!(node.asked(), [(1, vec![chain.ids[23]])]);
    // It lets the node wait, so it is not selected any more. A push can still come for 60 s.
    node.pass(secs(20));
    node.peers.insert(PeerId(2), (0, 22));
    node.announce(2);
    assert_eq!(node.relay(), [(1, false)]);
    assert_eq!(compact(&mut node), [(2, chain.ids[23])]);
    node.deliver(PeerId(2), chain.ids[23]);
    assert_eq!(node.relay(), [(2, true)]);
    node.close(PeerId(2));
    node.deliver(PeerId(1), chain.ids[23]);
    node.now += secs(60) - Duration::from_millis(1);
    node.announce(1);
    assert_eq!(node.asked(), [(1, vec![chain.ids[24]])]);
    node.deliver(PeerId(1), chain.ids[24]);
    node.now += Duration::from_millis(1);
    node.announce(1);
    assert_eq!(compact(&mut node), [(1, chain.ids[25])]);
    // The session may still refuse one.
    let now = node.now();
    node.blocks.compact_unsent(PeerId(1), chain.ids[25], now);
    node.go_on();
    assert_eq!(node.asked(), [(1, vec![chain.ids[25]])]);
    node.deliver(PeerId(1), chain.ids[25]);
    // Peer 1 was of no use 81 s ago, so it is not selected for 10 minutes.
    assert_eq!(node.selected(), []);
    node.now += secs(600);
    node.announce(1);
    node.deliver(PeerId(1), chain.ids[26]);
    assert_eq!(node.relay(), [(1, true)]);
}

/// A push that does not become the block costs the peer its place, and it has to send the full one.
#[test]
fn a_push_that_does_not_fit() {
    let (mut node, chain) = caught_up(20, 3, &[(1, FULL_PEER), (2, FULL_PEER)]);
    node.blocks.use_compact();
    node.announce(1);
    node.deliver(PeerId(1), chain.ids[21]);
    node.asked();
    node.asked_compact.clear();
    assert_eq!(node.relay(), [(1, true)]);
    assert!(node.push(1));
    node.now += secs(15);
    let now = node.now();
    node.blocks.not_rebuilt(PeerId(1), chain.ids[22], now);
    node.go_on();
    assert_eq!(node.asked(), [(1, vec![chain.ids[22]])]);
    assert_eq!(node.relay(), [(1, false)]);
    // It has 20 s from the push on, and not from the request.
    node.peers.insert(PeerId(2), (0, 21));
    node.announce(2);
    node.pass(Duration::from_millis(4_999));
    assert_eq!((node.asked(), node.asked_compact.len()), (vec![], 0));
    node.pass(Duration::from_millis(1));
    assert_eq!(node.asked_compact, [(2, chain.ids[22])]);
    node.deliver(PeerId(1), chain.ids[22]);
    assert_eq!(node.height(), 22);
    assert_eq!(node.selected(), []);
    // If somebody else has delivered the block, nothing is asked.
    assert!(node.push(1));
    node.peers.insert(PeerId(2), (0, 22));
    assert!(node.push(2));
    node.deliver_as(PeerId(2), chain.ids[23], true);
    let now = node.now();
    node.blocks.not_rebuilt(PeerId(1), chain.ids[23], now);
    node.go_on();
    assert_eq!(node.asked(), []);
}

/// A peer that pushes and then never sends the transactions, while another one brings each block.
#[test]
fn who_never_finishes_loses_its_place() {
    let peers = [(1, FULL_PEER), (2, FULL_PEER), (3, None)];
    let (mut node, chain) = caught_up(20, 3, &peers);
    node.blocks.use_compact();
    node.announce(1);
    node.deliver(PeerId(1), chain.ids[21]);
    assert_eq!(node.selected(), [1]);
    assert!(node.push(1));
    // Useless pushes do not hide that one.
    for n in 0..20 {
        let now = node.now();
        assert!(!node.blocks.pushed(&node.headers, PeerId(1), [n; 32], now));
    }
    node.peers.insert(PeerId(3), (0, 21));
    assert!(node.push(3));
    node.deliver_as(PeerId(3), chain.ids[22], true);
    node.pass(Duration::from_millis(19_999));
    assert_eq!(node.selected(), [3, 1]);
    node.pass(Duration::from_millis(1));
    // Peer 3 is inbound, so another outbound one joins it.
    assert_eq!(node.selected(), [3, 2]);
}

/// Who pushes a block may not have checked it yet (§8.2).
#[test]
fn an_invalid_push_costs_nothing() {
    let (mut node, chain) = caught_up(20, 1, &[(1, FULL_PEER), (2, FULL_PEER)]);
    node.bad.insert(chain.ids[21]);
    assert!(node.push(1));
    node.deliver_as(PeerId(1), chain.ids[21], true);
    assert!(node.headers.is_invalid(&chain.ids[21]));
    assert!(!node.acts.contains(&Action::Disconnect(PeerId(1))));
    assert_eq!((node.height(), node.selected()), (20, vec![]));
}

// ---------------------------------------------------------------- a line of a given speed

struct Random(u64);

impl Random {
    /// Between `low` and `high`.
    fn within(&mut self, low: f64, high: f64) -> f64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        low + (high - low) * (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }
}

#[derive(Debug, Clone)]
struct Setting {
    /// Megabits per second of the node, and of each peer.
    down: f64,
    up: f64,
    blocks: usize,
    /// How many of the ten peers never answer. If one goes, another one of its kind comes.
    silent: usize,
    /// Those answer `notfound` after 90 s instead, and show a header so that they are asked again.
    refuses: bool,
    /// Bytes of a block.
    size: f64,
}

struct Upload {
    id: PeerId,
    silent: bool,
    /// Blocks it was asked for, and when C13 ends the wait for each.
    queue: VecDeque<(Hash32, f64)>,
    left: f64,
    /// It sends nothing before this time.
    from: f64,
    /// When its current frame began (C3).
    began: Option<f64>,
    /// When it answers `notfound` for all it was asked.
    refuses_at: Option<f64>,
    /// Its share of the line, against that of others.
    weight: f64,
}

#[derive(Debug)]
struct Result {
    seconds: f64,
    honest_dropped: usize,
}

/// The first sync of a node from ten outbound peers, after `sim_round3.py` of the document.
fn first_sync(setting: &Setting, seed: u64) -> Result {
    let mut random = Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let mut node = Node::new(vec![chain(setting.blocks)]);
    let (down, up) = (setting.down * 125_000.0, setting.up * 125_000.0);
    let (mut now, mut next_tick, mut count) = (0.0_f64, 1.0, 0);
    let mut honest_dropped = 0;
    let mut coming: Vec<(f64, bool)> = (0..10).map(|n| (0.0, n < setting.silent)).collect();
    let mut peers: Vec<Upload> = Vec::new();
    let limit = |bytes: f64| 30.0 + bytes / 32_768.0;
    loop {
        node.now = Duration::from_secs_f64(now);
        for (_, silent) in coming.extract_if(.., |(at, _)| *at <= now) {
            count += 1;
            peers.push(Upload {
                id: PeerId(count),
                silent,
                queue: VecDeque::new(),
                left: 0.0,
                from: now + random.within(0.0, 5.0),
                began: None,
                refuses_at: None,
                weight: random.within(0.7, 1.3),
            });
            node.full(count, 0);
        }
        if now >= next_tick {
            next_tick += 1.0;
            node.tick();
        }
        // What the node has decided.
        for (id, ids) in std::mem::take(&mut node.asked) {
            let Some(peer) = peers.iter_mut().find(|p| p.id == id) else {
                continue; // it has just gone
            };
            if peer.queue.is_empty() {
                peer.left = setting.size;
                peer.from = peer.from.max(now + 0.1);
                peer.began = None;
            }
            let all = (peer.queue.len() + ids.len()) as f64 * f64::from(FULL);
            peer.queue
                .extend(ids.iter().map(|id| (*id, now + limit(all))));
            assert!(peer.queue.len() <= 16, "C12");
            if peer.silent && setting.refuses {
                peer.refuses_at.get_or_insert(now + 90.0);
            }
        }
        let due = |p: &&mut Upload| p.refuses_at.is_some_and(|at| now >= at - 1e-9);
        let mut refused = false;
        for peer in peers.iter_mut().filter(due) {
            let ids: Vec<_> = peer.queue.drain(..).map(|(id, _)| id).collect();
            peer.refuses_at = None;
            refused = true;
            let at = node.now();
            node.blocks.not_found(&node.headers, peer.id, &ids, at);
            let tip = Headers {
                request_id: 0,
                headers: vec![node.chains[0].headers[setting.blocks].clone()],
            };
            let out = node.headers(peer.id, tip, at);
            node.send(out);
        }
        if refused {
            node.go_on();
            continue;
        }
        if node.height() == setting.blocks as u64 {
            return Result {
                seconds: now,
                honest_dropped,
            };
        }
        assert!(now < 86_400.0, "no end in a day");
        let mut gone: Vec<PeerId> = Vec::new();
        node.acts.retain(|a| match a {
            Action::Disconnect(id) => {
                gone.push(*id);
                false
            }
            _ => true,
        });
        let late = |p: &Upload| {
            let frame = p
                .began
                .is_some_and(|at| now >= at + limit(f64::from(FULL)) - 1e-9);
            frame
                || p.queue
                    .front()
                    .is_some_and(|(_, until)| now >= *until - 1e-9)
        };
        gone.extend(peers.iter().filter(|p| late(p)).map(|p| p.id));
        if !gone.is_empty() {
            for id in gone {
                let Some(at) = peers.iter().position(|p| p.id == id) else {
                    continue;
                };
                let peer = peers.remove(at);
                honest_dropped += usize::from(!peer.silent);
                coming.push((now + 1.0, peer.silent));
                node.close(id);
            }
            continue;
        }

        // Each gets its share of the line, or what it can send.
        let sends = |p: &Upload| !p.queue.is_empty() && !p.silent && p.from <= now + 1e-9;
        let mut active: Vec<usize> = (0..peers.len()).filter(|i| sends(&peers[*i])).collect();
        active.sort_by(|a, b| peers[*b].weight.total_cmp(&peers[*a].weight));
        let mut rates = BTreeMap::new();
        let mut left = down;
        for (n, i) in active.iter().enumerate() {
            let weights: f64 = active[n..].iter().map(|i| peers[*i].weight).sum();
            let rate = up.min(left * peers[*i].weight / weights);
            rates.insert(*i, rate);
            left -= rate;
        }
        let mut next = next_tick;
        for (at, _) in &coming {
            next = next.min(at.max(now));
        }
        for at in peers.iter().filter_map(|p| p.refuses_at) {
            next = next.min(at.max(now));
        }
        for (i, peer) in peers.iter_mut().enumerate() {
            if let Some(rate) = rates.get(&i) {
                peer.began.get_or_insert(now);
                next = next.min(now + peer.left / rate);
            } else if peer.from > now {
                next = next.min(peer.from);
            }
        }
        let time = next - now;
        now = next;
        node.now = Duration::from_secs_f64(now);
        let sent: f64 = rates.values().map(|rate| rate * time).sum();
        node.received.fetch_add(sent as u64, Ordering::Relaxed);
        for (i, rate) in rates {
            let peer = &mut peers[i];
            peer.left -= rate * time;
            if peer.left < 1e-3 {
                let (id, _) = peer.queue.pop_front().unwrap();
                peer.left = setting.size;
                peer.began = (!peer.queue.is_empty()).then_some(now);
                let from = peer.id;
                node.deliver(from, id);
            }
        }
    }
}

/// The runs with these seeds: the longest time, and the most honest peers that were dropped.
fn worst(setting: &Setting, seeds: std::ops::RangeInclusive<u64>) -> Result {
    let runs: Vec<_> = seeds.map(|seed| first_sync(setting, seed)).collect();
    let worst = Result {
        seconds: runs.iter().map(|r| r.seconds).fold(0.0, f64::max),
        honest_dropped: runs.iter().map(|r| r.honest_dropped).max().unwrap(),
    };
    println!("{setting:?}: {worst:?}");
    worst
}

/// Ten peers with 20 Mbit/s each and a line of 100 Mbit/s, as in the table of section 8.
fn table(blocks: usize, silent: usize) -> Setting {
    Setting {
        down: 100.0,
        up: 20.0,
        blocks,
        silent,
        refuses: false,
        size: f64::from(FULL),
    }
}

#[test]
fn a_first_sync_of_a_day() {
    let honest = worst(&table(720, 0), 1..=5);
    assert!(honest.seconds < 131.0 && honest.honest_dropped == 0);
    let silent = worst(&table(720, 4), 1..=5);
    assert!(silent.seconds < 194.0 && silent.honest_dropped == 0);
}

#[test]
fn a_first_sync_of_a_week() {
    let honest = worst(&table(5_000, 0), 1..=1);
    assert!(honest.seconds < 847.0 && honest.honest_dropped == 0);
    let silent = worst(&table(5_000, 4), 1..=2);
    assert!(silent.seconds < 915.0 && silent.honest_dropped == 0);
}

/// All peers are honest. On a slow line, the node first asks ten, and they cannot all deliver in
/// time. After that it asks as many as the line can serve.
#[test]
fn slow_lines() {
    // Megabits per second, blocks, honest peers that may go, and how much longer than needed.
    let lines = [
        (5.0, 300, 0, 1.15),
        (3.0, 300, 5, 1.15),
        (1.5, 300, 20, 1.15),
        (1.0, 150, 20, 1.25),
        (0.5, 100, 20, 1.25),
    ];
    for (down, blocks, dropped, longer) in lines {
        let setting = Setting {
            down,
            ..table(blocks, 0)
        };
        let result = worst(&setting, 1..=3);
        let least = blocks as f64 * f64::from(FULL) / (down * 125_000.0);
        assert!(result.seconds < longer * least, "{least}");
        assert!(result.honest_dropped <= dropped);
    }
}

/// Peers that deliver nothing must not hold the few places that a slow line has, whether they are
/// silent or answer `notfound` just in time.
#[test]
fn silent_peers_on_a_slow_line() {
    let lines = [
        (0.75, 2, false),
        (0.9, 3, false),
        (1.0, 2, false),
        (1.05, 2, false),
        (0.5, 3, true),
        (0.75, 2, true),
        (1.0, 2, true),
        (1.2, 4, true),
    ];
    let run = |(down, silent, refuses)| {
        move || {
            let setting = Setting {
                down,
                refuses,
                ..table(300, silent)
            };
            let result = worst(&setting, 1..=3);
            let least = 300.0 * f64::from(FULL) / (down * 125_000.0);
            assert!(result.seconds < 1.2 * least, "{down}");
            assert!(result.honest_dropped <= 25, "{down}");
        }
    };
    let runs = lines.map(|line| std::thread::spawn(run(line)));
    runs.into_iter().for_each(|run| run.join().unwrap());
}

/// If the peers are slow and not the line, asking fewer of them would only cost time.
#[test]
fn slow_peers() {
    let setting = Setting {
        up: 0.3,
        ..table(300, 0)
    };
    let result = worst(&setting, 1..=3);
    let least = 300.0 * f64::from(FULL) / (10.0 * 0.3 * 125_000.0);
    assert!(result.seconds < 1.15 * least && result.honest_dropped == 0);
}
