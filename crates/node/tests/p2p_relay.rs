//! `node::p2p::relay`: which transactions a node requests from whom, in which order it checks them,
//! and what it announces (`docs/p2p-wire.md` §9, limits C14 to C17, C21, G15 to G18 and G23, and
//! `docs/mempool.md` §7). There are no sockets here, and signatures are not checked.

use core_types::codec::{
    Amount, BaseTx, BoundedVec, Coinbase, InputWitness, OutPoint, SchemeId, Spend, Spendable,
    Transaction, TxIn, TxOut, Wire,
};
use core_types::Hash32;
use node::p2p::budget::Budgets;
use node::p2p::finder::Now;
use node::p2p::message::*;
use node::p2p::peers::PeerId;
use node::p2p::relay::*;
use node::pool::{Payment, Pool, MEMORY};
use node::rules::sha3;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A fee of 10 atoms for each unit of weight of a payment with one input and one output.
const FEE: u64 = 84_580;

fn millis(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// A coin from a block.
fn coin(n: u64) -> OutPoint {
    let mut txid = [0; 32];
    txid[..8].copy_from_slice(&n.to_le_bytes());
    OutPoint { txid, vout: 0 }
}

fn is_mined(coin: &OutPoint) -> bool {
    coin.txid[8..] == [0; 24]
}

/// Pays its first output as the fee, so that a node knows the fee from the transaction. `outputs`
/// makes it longer.
fn payment(inputs: &[OutPoint], fee: u64, outputs: usize) -> Transaction {
    let inputs = inputs.iter().map(|&prevout| TxIn {
        prevout,
        min_input_age_blocks: 0,
    });
    let inputs: Vec<_> = inputs.collect();
    let witness = inputs.iter().map(|_| InputWitness {
        scheme: SchemeId::Shake128s,
        pubkey: [0; 32],
        signature: Box::new([0; 7_856]),
    });
    let witness = BoundedVec::new(witness.collect()).unwrap();
    let output = TxOut::Spendable(Spendable {
        amount: Amount::new(fee).unwrap(),
        locking_digest: [7; 32],
    });
    let spend = Spend {
        min_spend_height: 0,
        inputs: BoundedVec::new(inputs).unwrap(),
        outputs: BoundedVec::new(vec![output; outputs]).unwrap(),
    };
    Transaction::new(BaseTx::Spend(spend), witness).unwrap()
}

fn simple(n: u64) -> Transaction {
    payment(&[coin(n)], FEE, 1)
}

fn child_of(parent: &Transaction, fee: u64) -> Transaction {
    let txid = read(parent).txid;
    payment(&[OutPoint { txid, vout: 0 }], fee, 1)
}

/// With 33 inputs, the most that can be passed on.
fn heavy(n: u64) -> Transaction {
    let coins: Vec<_> = (0..33).map(|i| coin(n * 100 + i)).collect();
    payment(&coins, 33 * FEE, 1)
}

fn read(tx: &Transaction) -> Payment {
    let BaseTx::Spend(spend) = tx.base() else {
        panic!("a coinbase");
    };
    let TxOut::Spendable(first) = &spend.outputs.as_slice()[0] else {
        panic!("a burn");
    };
    Payment::new(sha3, tx, first.amount.get()).unwrap()
}

fn id(tx: &Transaction) -> Hash32 {
    read(tx).wtxid
}

/// A node without sockets that follows the rules of the caller of [`Relay`].
struct Node {
    relay: Relay,
    pool: Pool,
    now: Duration,
    accounts: HashMap<IpAddr, Arc<Mutex<Budgets>>>,
}

impl Node {
    fn new() -> Self {
        Node::with_seed(1)
    }

    fn with_seed(seed: u8) -> Self {
        let now = Duration::from_secs(1_000);
        let mut relay = Relay::new(sha3, [seed; 32], at(now));
        relay.set_ready(true);
        Node {
            relay,
            pool: Pool::new(MEMORY),
            now,
            accounts: HashMap::new(),
        }
    }

    fn connect(&mut self, n: u64, outbound: bool, ip: [u8; 4]) -> PeerId {
        let ip = IpAddr::V4(Ipv4Addr::from(ip));
        let new = || Arc::new(Mutex::new(Budgets::new(self.now)));
        let budgets = match outbound {
            true => new(),
            false => self.accounts.entry(ip).or_insert_with(new).clone(),
        };
        let new = NewPeer {
            id: PeerId(n),
            outbound,
            ip,
            takes: true,
            gives: true,
            budgets,
        };
        self.relay.connected(new, at(self.now));
        PeerId(n)
    }

    fn outbound(&mut self, n: u64) -> PeerId {
        self.connect(n, true, [10, n as u8, 0, 1])
    }

    /// From an address group of its own.
    fn inbound(&mut self, n: u64) -> PeerId {
        self.connect(n, false, [20, n as u8, 0, 1])
    }

    fn announce(&mut self, peer: PeerId, txs: &[Transaction]) {
        let ids: Vec<_> = txs.iter().map(id).collect();
        self.relay.announced(peer, &ids, &self.pool, at(self.now));
    }

    fn arrive(&mut self, peer: PeerId, tx: &Transaction) {
        self.relay.arrived(peer, tx, &self.pool, at(self.now));
    }

    fn not_found(&mut self, peer: PeerId, tx: &Transaction) {
        self.relay
            .not_found(peer, &[id(tx)], &self.pool, at(self.now));
    }

    fn close(&mut self, peer: PeerId) {
        self.relay.closed(peer, &self.pool, at(self.now));
    }

    fn tip(&mut self, mined: &[Transaction]) {
        let ids: Vec<_> = mined.iter().map(id).collect();
        self.relay.new_tip(&ids, at(self.now));
    }

    /// The node's own user sends this.
    fn own(&mut self, tx: &Transaction) {
        let payment = read(tx);
        self.pool.add(payment.clone(), 0).unwrap();
        self.relay.accepted(&payment.wtxid, &payment.txid);
    }

    /// Lets time pass in steps of a tenth of a second.
    fn pass(&mut self, tenths: u64) {
        for _ in 0..tenths {
            self.now += millis(100);
            self.relay.go_on(&self.pool, at(self.now));
        }
    }

    fn take(&mut self) -> Option<Check> {
        self.relay.next_check(at(self.now))
    }

    fn end(&mut self, check: Check, outcome: Outcome, signatures: usize) {
        self.relay
            .checked(check, outcome, signatures, &self.pool, at(self.now));
    }

    /// Checks one transaction, by its inputs and the rules of the pool.
    fn check(&mut self) -> Option<(Hash32, Outcome)> {
        let check = self.take()?;
        let wtxid = check.wtxid;
        let payment = read(&Transaction::decode(&check.bytes).unwrap());
        let known = |coin: &OutPoint| is_mined(coin) || self.pool.get(&coin.txid).is_some();
        let signatures = payment.spends.len();
        let outcome = if !payment.spends.iter().all(known) {
            Outcome::Later
        } else if self.pool.add(payment, 0).is_ok() {
            Outcome::Added
        } else {
            Outcome::Refused
        };
        self.end(check, outcome, signatures);
        Some((wtxid, outcome))
    }

    /// The requests since the last look, in the order of the peers. Everything else is dropped.
    fn requests(&mut self) -> Vec<(u64, Vec<Hash32>)> {
        let out = self.relay.take_out().into_iter();
        out.filter_map(|action| match action {
            Action::Send(peer, Message::GetTx(ids)) => Some((peer.0, ids)),
            _ => None,
        })
        .collect()
    }

    /// Like [`Node::requests`], for announcements.
    fn announcements(&mut self) -> Vec<(u64, Vec<Hash32>)> {
        let out = self.relay.take_out().into_iter();
        out.filter_map(|action| match action {
            Action::Send(peer, Message::TxInv(ids)) => Some((peer.0, ids)),
            _ => None,
        })
        .collect()
    }

    fn filters(&mut self) -> Vec<(u64, u64)> {
        let out = self.relay.take_out().into_iter();
        out.filter_map(|action| match action {
            Action::Send(peer, Message::FeeFilter(rate)) => Some((peer.0, rate)),
            _ => None,
        })
        .collect()
    }

    fn disconnected(&mut self) -> Vec<u64> {
        let out = self.relay.take_out().into_iter();
        out.filter_map(|action| match action {
            Action::Disconnect(peer) => Some(peer.0),
            _ => None,
        })
        .collect()
    }

    /// The peer announces, is asked and answers at once.
    fn deliver(&mut self, peer: PeerId, tx: &Transaction) {
        self.announce(peer, std::slice::from_ref(tx));
        self.arrive(peer, tx);
    }
}

fn at(now: Duration) -> Now {
    Now {
        unix: now.as_secs(),
        mono: now,
    }
}

fn txs(range: std::ops::Range<u64>) -> Vec<Transaction> {
    range.map(simple).collect()
}

fn ids(txs: &[Transaction]) -> Vec<Hash32> {
    txs.iter().map(id).collect()
}

#[test]
fn an_outbound_peer_is_asked_first() {
    let mut node = Node::new();
    let (inbound, outbound) = (node.inbound(1), node.outbound(2));
    let tx = simple(1);
    node.announce(inbound, std::slice::from_ref(&tx));
    node.pass(19);
    assert_eq!(node.requests(), []);
    node.announce(outbound, std::slice::from_ref(&tx));
    assert_eq!(node.requests(), [(2, vec![id(&tx)])]);
    // Another one is asked after 60 s, and not a second time.
    node.pass(599);
    assert_eq!(node.requests(), []);
    node.pass(1);
    assert_eq!(node.requests(), [(1, vec![id(&tx)])]);
    node.pass(1_300);
    assert_eq!(node.requests(), []);

    // Without an outbound one, the node asks after 2 s.
    let tx = simple(2);
    node.announce(inbound, std::slice::from_ref(&tx));
    node.pass(19);
    assert_eq!(node.requests(), []);
    node.pass(1);
    assert_eq!(node.requests(), [(1, vec![id(&tx)])]);
}

#[test]
fn the_first_to_announce_has_no_advantage() {
    let mut first = 0;
    for seed in 0..200 {
        let mut node = Node::with_seed(seed);
        let tx = simple(1);
        for n in 1..=4 {
            let peer = node.inbound(n);
            node.announce(peer, std::slice::from_ref(&tx));
        }
        node.pass(20);
        let requests = node.requests();
        assert_eq!(requests.len(), 1);
        first += usize::from(requests[0].0 == 1);
    }
    // One in four, give or take four standard deviations of 6.1.
    assert!((25..=75).contains(&first), "{first}");
}

#[test]
fn sixteen_at_a_time_in_order() {
    let mut node = Node::new();
    let peer = node.outbound(1);
    let txs = txs(0..40);
    node.announce(peer, &txs);
    assert_eq!(node.requests(), [(1, ids(&txs[..16]))]);
    node.pass(1);
    assert_eq!(node.requests(), []);
    node.arrive(peer, &txs[0]);
    node.not_found(peer, &txs[1]);
    assert_eq!(node.requests(), [(1, ids(&txs[16..18]))]);
    // What was not asked for has no effect.
    node.arrive(peer, &txs[39]);
    node.not_found(peer, &txs[38]);
    assert_eq!(node.requests(), []);
    assert_eq!(node.check(), Some((id(&txs[0]), Outcome::Added)));
    assert_eq!(node.check(), None);
}

#[test]
fn somebody_else_is_asked_at_once_if_a_peer_cannot_deliver() {
    let mut node = Node::new();
    let peers = [1, 2, 3].map(|n| node.outbound(n));
    let tx = simple(1);
    for peer in peers {
        node.announce(peer, std::slice::from_ref(&tx));
    }
    assert_eq!(node.requests(), [(1, vec![id(&tx)])]);
    node.not_found(peers[0], &tx);
    let second = node.requests()[0].0;
    assert_ne!(second, 1);
    node.close(PeerId(second));
    assert_eq!(node.requests(), [(5 - second, vec![id(&tx)])]);
    // Nobody is left, so the next one to announce it is asked, even the first again.
    node.not_found(PeerId(5 - second), &tx);
    assert_eq!(node.requests(), []);
    node.announce(peers[0], std::slice::from_ref(&tx));
    assert_eq!(node.requests(), [(1, vec![id(&tx)])]);
}

#[test]
fn a_late_answer_is_accepted_quietly() {
    let mut node = Node::new();
    let (a, b) = (node.outbound(1), node.outbound(2));
    let tx = simple(1);
    node.announce(a, std::slice::from_ref(&tx));
    node.announce(b, std::slice::from_ref(&tx));
    node.pass(600);
    assert_eq!(node.requests().len(), 2);
    node.arrive(b, &tx);
    node.arrive(a, &tx);
    assert_eq!(node.check(), Some((id(&tx), Outcome::Added)));
    assert_eq!(node.check(), None);
    assert_eq!(node.disconnected(), []);
}

#[test]
fn nothing_is_requested_twice_or_without_need() {
    let mut node = Node::new();
    let (a, b) = (node.outbound(1), node.outbound(2));
    let (kept, orphan) = (simple(1), child_of(&simple(9), FEE));
    let refused = payment(&[coin(3)], 8_000, 1);
    for (tx, outcome) in [
        (&kept, Outcome::Added),
        (&orphan, Outcome::Later),
        (&refused, Outcome::Refused),
    ] {
        node.deliver(a, tx);
        node.requests();
        // While it waits for the check, during it and after it.
        node.announce(b, std::slice::from_ref(tx));
        let check = node.take().unwrap();
        node.announce(b, std::slice::from_ref(tx));
        node.relay = {
            // Put the outcome in by the pool's own answer.
            if outcome == Outcome::Added {
                node.pool.add(read(tx), 0).unwrap();
            }
            let mut relay = std::mem::replace(&mut node.relay, Node::new().relay);
            relay.checked(check, outcome, 1, &node.pool, at(node.now));
            relay
        };
        node.announce(b, std::slice::from_ref(tx));
        node.pass(700);
        assert_eq!(node.requests(), []);
    }
    // A new block can make a refused one acceptable. What the block contains is not needed.
    let mined = simple(4);
    node.tip(std::slice::from_ref(&mined));
    node.announce(b, &[refused.clone(), mined]);
    assert_eq!(node.requests(), [(2, vec![id(&refused)])]);
}

#[test]
fn announcements_are_limited() {
    let mut node = Node::new();
    let peer = node.outbound(1);
    let many: Vec<_> = (0..3_000u64).map(|n| sha3(9, &n.to_le_bytes())).collect();
    for part in many.chunks(1_000) {
        node.relay.announced(peer, part, &node.pool, at(node.now));
    }
    // 2,000 beside the 16 that were requested at once.
    let mut asked = 0;
    loop {
        let requests = node.requests();
        let Some((_, ids)) = requests.first() else {
            break;
        };
        asked += ids.len();
        let ids = ids.clone();
        node.relay.not_found(peer, &ids, &node.pool, at(node.now));
    }
    assert_eq!(asked, 2_016);
}

#[test]
fn a_node_that_syncs_requests_nothing() {
    let mut node = Node::new();
    let peer = node.outbound(1);
    node.relay.set_ready(false);
    let txs = txs(0..2);
    node.announce(peer, &txs[..1]);
    node.pass(30);
    assert_eq!(node.relay.take_out(), []);
    node.relay.set_ready(true);
    node.announce(peer, &txs[1..]);
    assert_eq!(node.requests(), [(1, ids(&txs[1..]))]);
}

/// The peer sends transactions that the node refuses until it is asked for no more. Returns how many.
fn useless(node: &mut Node, peer: PeerId, first: u64) -> usize {
    let txs: Vec<_> = (first..first + 40).map(heavy).collect();
    node.announce(peer, &txs);
    node.pass(20);
    let mut sent = 0;
    loop {
        let asked: Vec<_> = node.requests().into_iter().flat_map(|r| r.1).collect();
        if asked.is_empty() {
            return sent;
        }
        for tx in txs.iter().filter(|tx| asked.contains(&id(tx))) {
            node.arrive(peer, tx);
            let check = node.take().unwrap();
            node.end(check, Outcome::Refused, 0);
            sent += 1;
        }
    }
}

#[test]
fn useless_transactions_use_up_a_budget() {
    let length = heavy(0).encode().len();
    assert_eq!(length, 261_747);
    let mut node = Node::new();
    let peer = node.inbound(1);
    // 4 MiB are 16.02 of them, and the budget refills by 32 KiB in the 2 s before the first.
    assert_eq!(useless(&mut node, peer, 0), 17);
    // Another connection of the same address has nothing left, also after the first has gone.
    let same = node.connect(2, false, [20, 1, 0, 1]);
    node.close(peer);
    assert_eq!(useless(&mut node, same, 100), 0);
    // Another address has its own.
    let other = node.connect(3, false, [20, 1, 0, 2]);
    assert_eq!(useless(&mut node, other, 200), 17);
    // 16 KiB refill in a second.
    node.pass(300);
    assert!(!node.requests().is_empty());
}

#[test]
fn what_a_peer_owes_stays_charged() {
    let mut node = Node::new();
    let txs = txs(0..32);
    let peer = node.inbound(1);
    node.announce(peer, &txs[..16]);
    node.pass(20);
    assert_eq!(node.requests()[0].1.len(), 16);
    node.close(peer);
    let again = node.connect(2, false, [20, 1, 0, 1]);
    node.announce(again, &txs[16..]);
    node.pass(20);
    // Only what the 2 s have brought.
    assert_eq!(node.requests(), [(2, ids(&txs[16..17]))]);
}

#[test]
fn useful_transactions_cost_nothing() {
    let mut node = Node::new();
    let peer = node.outbound(1);
    for n in 0..100 {
        node.deliver(peer, &heavy(n));
        // Its signatures need 5 s of the budget of the peer.
        node.pass(50);
        assert_eq!(node.check().unwrap().1, Outcome::Added, "{n}");
    }
}

#[test]
fn inbound_peers_share_a_budget_for_useless_ones() {
    let mut node = Node::new();
    let mut sent = 0;
    // 16 MiB are 64.1 of them, and the 2 s before each peer is asked bring half a MiB, which is 2.
    // The fifth peer uses up the rest.
    for n in 1..=5 {
        let peer = node.inbound(n);
        sent += useless(&mut node, peer, n * 100);
    }
    assert_eq!(sent, 5 * 17);
    // Another address of its group gets nothing any more, though it has its own budget.
    let peer = node.connect(6, false, [20, 5, 0, 2]);
    assert_eq!(useless(&mut node, peer, 600), 0);
    // A new group may still use 1 MiB. All 17 are on the way before that much has arrived.
    let peer = node.connect(7, false, [20, 9, 0, 1]);
    assert_eq!(useless(&mut node, peer, 1_000), 17);
    let peer = node.connect(8, false, [20, 9, 0, 2]);
    assert_eq!(useless(&mut node, peer, 2_000), 0);
    // An outbound peer is not affected.
    let peer = node.outbound(9);
    assert_eq!(useless(&mut node, peer, 3_000), 17);
}

#[test]
fn signatures_have_budgets() {
    let mut node = Node::new();
    let (a, b) = (node.inbound(1), node.inbound(2));
    for (peer, n) in [(a, 0), (b, 10)] {
        let txs: Vec<_> = (n..n + 3).map(heavy).collect();
        node.announce(peer, &txs);
        node.pass(20);
        txs.iter().for_each(|tx| node.arrive(peer, tx));
    }
    node.requests();
    // Two with 33 signatures take the 64 of the first peer to -2, and those of all inbound peers.
    let mut checked = || node.check().map(|(wtxid, _)| wtxid);
    assert_eq!(checked(), Some(id(&heavy(0))));
    assert_eq!(checked(), Some(id(&heavy(1))));
    assert_eq!(checked(), None);
    // After 0.3 s all of them together have 17 again, but the first peer only 0.4.
    node.pass(3);
    let mut checked = || node.check().map(|(wtxid, _)| wtxid);
    assert_eq!(checked(), Some(id(&heavy(10))));
    assert_eq!(checked(), None);

    // Outbound peers have their own.
    let c = node.outbound(3);
    (20..23).for_each(|n| node.deliver(c, &heavy(n)));
    node.requests();
    assert!(node.check().is_some());
    assert!(node.check().is_some());
    assert_eq!(node.check(), None);
    // The node requests nothing more while one of its transactions has to wait for the budget.
    let more = simple(5_000);
    node.announce(c, std::slice::from_ref(&more));
    node.pass(3);
    assert_eq!(node.requests(), []);
    node.pass(1);
    assert_eq!(node.requests(), [(3, vec![id(&more)])]);
    assert!(node.check().is_some());

    // One may always wait, so an empty budget alone does not stop a request.
    let mut node = Node::new();
    let d = node.outbound(4);
    (30..32).for_each(|n| node.deliver(d, &heavy(n)));
    node.requests();
    assert!(node.check().is_some());
    assert!(node.check().is_some());
    let more = simple(5_001);
    node.announce(d, std::slice::from_ref(&more));
    assert_eq!(node.requests(), [(4, vec![id(&more)])]);
    node.arrive(d, &more);
    assert_eq!(node.check(), None);
}

/// Lets a peer send this many heavy transactions that nobody checks.
fn fill(node: &mut Node, peer: PeerId, first: u64, count: u64) -> usize {
    let txs: Vec<_> = (first..first + count).map(heavy).collect();
    node.announce(peer, &txs);
    node.pass(20);
    let asked: Vec<_> = node.requests().into_iter().flat_map(|r| r.1).collect();
    let asked = txs.iter().filter(|tx| asked.contains(&id(tx)));
    asked.map(|tx| node.arrive(peer, tx)).count()
}

#[test]
fn whoever_has_most_waiting_loses_the_last() {
    let mut node = Node::new();
    let modest = node.inbound(1);
    assert_eq!(fill(&mut node, modest, 0, 2), 2);
    // 8 MiB have room for 31 of them, and here 50 come.
    for n in 2..=4 {
        let peer = node.inbound(n);
        assert_eq!(fill(&mut node, peer, n * 100, 16), 16);
    }
    let outbound = node.outbound(5);
    assert_eq!(fill(&mut node, outbound, 500, 16), 16);
    let mut waiting = Vec::new();
    while let Some(check) = node.take() {
        waiting.push(check.wtxid);
        node.end(check, Outcome::Failed, 0);
    }
    let of = |range: std::ops::Range<u64>| {
        let all: Vec<_> = range.map(|n| id(&heavy(n))).collect();
        let kept: Vec<_> = all.iter().map(|tx| waiting.contains(tx)).collect();
        assert!(kept.is_sorted_by(|a, b| a >= b), "the first are kept");
        kept.iter().filter(|kept| **kept).count()
    };
    assert_eq!(of(0..2), 2);
    let others = [of(200..216), of(300..316), of(400..416)];
    assert_eq!(others.iter().sum::<usize>(), 29);
    assert!(others.iter().all(|n| (9..=10).contains(n)), "{others:?}");
    assert_eq!(of(500..516), 16);
}

#[test]
fn a_child_waits_for_its_parent() {
    let mut node = Node::new();
    let (a, b) = (node.outbound(1), node.outbound(2));
    let parent = simple(1);
    let child = child_of(&parent, FEE);
    let grandchild = child_of(&child, FEE);
    node.deliver(a, &grandchild);
    node.deliver(a, &child);
    assert_eq!(node.check().unwrap().1, Outcome::Later);
    assert_eq!(node.check().unwrap().1, Outcome::Later);
    node.pass(10);
    assert_eq!(node.check(), None);
    node.deliver(b, &parent);
    let order: Vec<_> = std::iter::from_fn(|| node.check()).collect();
    let added = [&parent, &child, &grandchild].map(|tx| (id(tx), Outcome::Added));
    assert_eq!(order, added);
}

#[test]
fn an_orphan_is_tried_again_after_a_block_and_then_forgotten() {
    let mut node = Node::new();
    let (a, b) = (node.outbound(1), node.outbound(2));
    let (tx, other) = (child_of(&simple(1), FEE), child_of(&simple(2), FEE));
    node.deliver(a, &tx);
    node.deliver(a, &other);
    node.check();
    node.check();
    node.pass(1_500);
    node.tip(std::slice::from_ref(&other));
    assert_eq!(node.check(), Some((id(&tx), Outcome::Later)));
    assert_eq!(node.check(), None);
    // 5 minutes count from the first time.
    node.pass(1_499);
    node.tip(&[]);
    assert_eq!(node.check(), Some((id(&tx), Outcome::Later)));
    node.requests();
    node.pass(1);
    node.tip(&[]);
    assert_eq!(node.check(), None);
    node.announce(b, std::slice::from_ref(&tx));
    assert_eq!(node.requests(), [(2, vec![id(&tx)])]);
}

#[test]
fn orphans_are_limited() {
    let mut node = Node::new();
    let lost = simple(1_000_000);
    let orphan = |n| {
        let txid = read(&lost).txid;
        payment(&[OutPoint { txid, vout: n }], FEE, 1)
    };
    let modest = node.outbound(1);
    node.deliver(modest, &orphan(0));
    node.check();
    let greedy = node.outbound(2);
    for n in 1..=150 {
        node.deliver(greedy, &orphan(n));
        assert_eq!(node.check().unwrap().1, Outcome::Later);
        node.pass(10);
    }
    node.tip(&[]);
    let mut kept = Vec::new();
    while let Some(check) = node.take() {
        kept.push(check.wtxid);
        node.end(check, Outcome::Failed, 0);
    }
    // The oldest of the greedy one have gone.
    let expected: Vec<_> = std::iter::once(0).chain(52..=150).collect();
    assert_eq!(kept.len(), 100);
    assert_eq!(
        kept,
        expected.iter().map(|n| id(&orphan(*n))).collect::<Vec<_>>()
    );

    // Their bytes too: 4 MiB have room for 15 heavy ones with 1,024 bytes on top.
    let mut sent = 0;
    for n in 3..=6 {
        let peer = node.outbound(n);
        for i in 0..5 {
            node.deliver(peer, &heavy(n * 10 + i));
            let check = node.take().unwrap();
            node.end(check, Outcome::Later, 0);
            sent += 1;
        }
    }
    node.tip(&[]);
    let kept = std::iter::from_fn(|| {
        let check = node.take()?;
        node.end(check, Outcome::Failed, 0);
        Some(())
    });
    assert_eq!((sent, kept.count()), (20, 15));
}

#[test]
fn a_broken_transaction_ends_the_connection() {
    let mut node = Node::new();
    let (a, b) = (node.outbound(1), node.outbound(2));
    let tx = simple(1);
    node.deliver(a, &tx);
    let check = node.take().unwrap();
    node.end(check, Outcome::Broken, 1);
    assert_eq!(node.disconnected(), [1]);
    node.announce(b, std::slice::from_ref(&tx));
    assert_eq!(node.requests(), []);

    let none = || BoundedVec::new(vec![]).unwrap();
    let coinbase = Coinbase::new(1, BoundedVec::new(vec![]).unwrap(), none()).unwrap();
    let witness = BoundedVec::new(vec![]).unwrap();
    let tx = Transaction::new(BaseTx::Coinbase(coinbase), witness).unwrap();
    let wtxid = core_types::codec::wtxid(&sha3, &tx);
    node.relay.announced(b, &[wtxid], &node.pool, at(node.now));
    node.arrive(b, &tx);
    assert_eq!(node.disconnected(), [2]);
    assert_eq!(node.check(), None);
}

#[test]
fn a_useful_peer_is_named() {
    let mut node = Node::new();
    let peer = node.outbound(1);
    node.deliver(peer, &simple(1));
    node.requests();
    node.check();
    assert_eq!(node.relay.take_out(), [Action::WasUseful(peer)]);
}

#[test]
fn parents_are_announced_first_and_once() {
    let mut node = Node::new();
    let (a, b) = (node.outbound(1), node.inbound(2));
    let deaf = NewPeer {
        id: PeerId(3),
        outbound: true,
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        takes: false,
        gives: true,
        budgets: Arc::new(Mutex::new(Budgets::new(node.now))),
    };
    node.relay.connected(deaf, at(node.now));
    let parent = simple(1);
    let child = child_of(&parent, FEE);
    // `a` knows the parent already.
    node.deliver(a, &parent);
    node.check();
    node.own(&child);
    let gone = simple(2);
    node.own(&gone);
    node.pool.remove([read(&gone).txid]);
    node.pass(1_000);
    let mut seen = node.announcements();
    seen.sort();
    assert_eq!(
        seen,
        [
            (1, vec![id(&child)]),
            (2, ids(&[parent.clone(), child.clone()]))
        ]
    );

    // Only what was announced is served, and only the first time is free.
    assert_eq!(node.relay.serve(a, &id(&child)), Some(true));
    assert_eq!(node.relay.serve(a, &id(&child)), Some(false));
    assert_eq!(node.relay.serve(a, &id(&parent)), None);
    assert_eq!(node.relay.serve(b, &id(&parent)), Some(true));
    assert_eq!(node.relay.serve(b, &id(&gone)), None);
    assert_eq!(node.relay.serve(PeerId(3), &id(&child)), None);
    // The user sends the child again.
    node.relay.announce_again(&id(&child));
    node.pass(1_000);
    let mut seen = node.announcements();
    seen.sort();
    assert_eq!(seen, [(1, vec![id(&child)]), (2, ids(&[child]))]);
}

#[test]
fn a_child_of_an_unknown_parent_is_not_announced() {
    let mut node = Node::new();
    let parent = simple(1);
    node.own(&parent);
    node.outbound(1);
    node.own(&child_of(&parent, FEE));
    node.pass(1_000);
    assert_eq!(node.announcements(), []);
}

#[test]
fn announcements_come_at_random_times() {
    for (outbound, mean) in [(true, 2_000.0), (false, 5_000.0)] {
        let mut node = Node::new();
        let count = 400;
        let mut waited = Vec::new();
        let peers = [1, 2].map(|n| match outbound {
            true => node.outbound(n),
            false => node.inbound(n),
        });
        let mut together = 0;
        for n in 0..count {
            node.own(&simple(n));
            let mut times = BTreeMap::new();
            for tenth in 1.. {
                node.pass(1);
                for (peer, _) in node.announcements() {
                    times.insert(peer, tenth);
                }
                if times.len() == peers.len() {
                    break;
                }
            }
            waited.push(times[&1] as f64 * 100.0 - 50.0);
            together += u32::from(times[&1] == times[&2]);
        }
        let average = waited.iter().sum::<f64>() / count as f64;
        // The standard deviation of an average of 400 is a twentieth of the mean.
        assert!((average / mean - 1.0).abs() < 0.2, "{average}");
        // Of an exponential distribution, 13.5% are above twice the mean, 36.8% above the mean.
        let above = |k: f64| waited.iter().filter(|w| **w > k * mean).count() as f64 / count as f64;
        assert!((above(1.0) - 0.368).abs() < 0.1, "{}", above(1.0));
        assert!((above(2.0) - 0.135).abs() < 0.07, "{}", above(2.0));
        // Many inbound connections learn no more than one.
        match outbound {
            true => assert!(together < 40, "{together}"),
            false => assert_eq!(together, count as u32),
        }
    }
}

/// Else a new peer could tell from the time of the first announcement who has a payment first.
#[test]
fn a_new_peer_waits_for_its_first_announcement_too() {
    let mut node = Node::new();
    for n in 0..100 {
        node.outbound(n);
    }
    node.own(&simple(1));
    node.pass(1);
    // Of 100, 5 are due in the first tenth of 2 s on average.
    let heard = node.announcements().len();
    assert!(heard < 20, "{heard}");
}

#[test]
fn a_filter_holds_back_and_lets_go() {
    let mut node = Node::new();
    let peer = node.outbound(1);
    let old = payment(&[coin(9)], 8_458, 1);
    node.relay.filter(peer, 3_000);
    // The parent pays 1,000 and its child 9,000, together 5,000. The peer would refuse the parent.
    let parent = payment(&[coin(1)], 8_458, 1);
    let child = child_of(&parent, 9 * 8_458);
    let exact = payment(&[coin(2)], 3 * 8_458, 1);
    let below = payment(&[coin(3)], 3 * 8_458 - 1, 1);
    for tx in [&old, &parent, &child, &exact, &below] {
        node.own(tx);
    }
    node.pass(200);
    assert_eq!(node.announcements(), [(1, ids(&[exact]))]);
    // It falls, but the node looks again only 10 minutes after the start.
    node.relay.filter(peer, 2_000);
    node.relay.filter(peer, 1_001);
    node.pass(5_799);
    assert_eq!(node.announcements(), []);
    node.pass(201);
    assert_eq!(node.announcements(), [(1, ids(&[below]))]);
    node.relay.filter(peer, 1_000);
    node.pass(6_300);
    assert_eq!(node.announcements(), [(1, ids(&[old, parent, child]))]);
}

#[test]
fn peers_hear_the_lowest_rate() {
    let mut node = Node::new();
    // Room for two payments.
    node.pool = Pool::new(2 * read(&simple(1)).memory() + 100);
    node.outbound(1);
    node.pass(1);
    assert_eq!(node.filters(), [(1, 1_000)]);
    node.own(&payment(&[coin(1)], 8_458 * 13 / 10, 1));
    node.own(&payment(&[coin(2)], 8_458 * 5, 1));
    // The worst pays 1,299.9, so only 1,300 is of use. The steps are 1,000, 1,250, 1,563 and 1,954.
    // 1,563 is more than a third above 1,000.
    node.pass(1);
    assert_eq!(node.filters(), [(1, 1_563)]);
    // 1,954 is not a third above 1,563, so it waits for the 10 minutes.
    let worst = node.pool.spender(&coin(1)).unwrap().txid;
    node.pool.remove([worst]);
    node.own(&payment(&[coin(3)], 8_458 * 17 / 10, 1));
    node.pass(5_999);
    assert_eq!(node.filters(), []);
    node.pass(1);
    assert_eq!(node.filters(), [(1, 1_954)]);
    // It falls at the next time.
    let worst = node.pool.spender(&coin(3)).unwrap().txid;
    node.pool.remove([worst]);
    node.pass(5_999);
    assert_eq!(node.filters(), []);
    node.pass(1);
    assert_eq!(node.filters(), [(1, 1_000)]);
    node.pass(6_100);
    assert_eq!(node.filters(), []);
}

#[test]
fn a_message_that_was_not_sent_comes_again() {
    let mut node = Node::new();
    let (a, b) = (node.outbound(1), node.outbound(2));
    let txs = txs(0..20);
    node.announce(a, &txs);
    let requests = node.requests();
    assert_eq!(requests, [(1, ids(&txs[..16]))]);
    let failed = Message::GetTx(requests[0].1.clone());
    node.relay.unsent(a, &failed, at(node.now));
    // Nothing stays charged, and the order is the same.
    node.pass(1);
    assert_eq!(node.requests(), requests);
    node.relay.unsent(a, &failed, at(node.now));
    node.close(a);
    node.announce(b, &txs[..1]);
    assert_eq!(node.requests(), [(2, ids(&txs[..1]))]);

    let mut node = Node::new();
    let peer = node.outbound(1);
    let parent = simple(1);
    let both = [parent.clone(), child_of(&parent, FEE)];
    both.iter().for_each(|tx| node.own(tx));
    let mut filters = 0;
    for _ in 0..3 {
        node.pass(300);
        for action in node.relay.take_out() {
            let Action::Send(to, message) = action else {
                panic!("{action:?}");
            };
            match &message {
                Message::TxInv(sent) => assert_eq!(*sent, ids(&both)),
                Message::FeeFilter(_) => filters += 1,
                other => panic!("{other:?}"),
            }
            node.relay.unsent(to, &message, at(node.now));
        }
        assert_eq!(node.relay.serve(peer, &id(&parent)), None);
    }
    assert!(filters >= 3);
}

/// Honest nodes pass on every payment to all, each asks for it once, and nobody is disconnected.
#[test]
fn payments_reach_every_node() {
    const NODES: usize = 12;
    let mut nodes: Vec<_> = (0..NODES).map(|n| Node::with_seed(n as u8)).collect();
    let mut links = BTreeSet::new();
    for a in 0..NODES {
        for step in [1, 3] {
            let b = (a + step) % NODES;
            links.insert((a, b));
            nodes[a].outbound(b as u64);
            nodes[b].connect(a as u64, false, [20, a as u8, 0, 1]);
        }
    }
    // Every message takes 0.1 s.
    let mut line: VecDeque<(usize, usize, Message)> = VecDeque::new();
    let mut asked: HashMap<(usize, Hash32), usize> = HashMap::new();
    let mut all = Vec::new();
    let mut last = simple(0);
    for tenth in 0..3_000u64 {
        if tenth < 1_000 && tenth % 10 == 0 {
            // Every third payment spends the one before it.
            last = match tenth % 30 {
                20 => child_of(&last, FEE),
                _ => simple(tenth),
            };
            let from = match tenth % 30 {
                20 => (tenth as usize / 10 - 1) % NODES,
                _ => tenth as usize / 10 % NODES,
            };
            nodes[from].own(&last);
            all.push(read(&last).txid);
        }
        for (from, to, message) in std::mem::take(&mut line) {
            let node = &mut nodes[to];
            let peer = PeerId(from as u64);
            match message {
                Message::TxInv(ids) => node.relay.announced(peer, &ids, &node.pool, at(node.now)),
                Message::FeeFilter(rate) => node.relay.filter(peer, rate),
                Message::Tx(tx) => node.arrive(peer, &tx),
                Message::GetTx(ids) => {
                    for wtxid in ids {
                        *asked.entry((from, wtxid)).or_default() += 1;
                        assert_eq!(node.relay.serve(peer, &wtxid), Some(true));
                        let payment = node.pool.by_wtxid(&wtxid).unwrap();
                        let tx = Transaction::decode(&payment.bytes).unwrap();
                        line.push_back((to, from, Message::Tx(tx)));
                    }
                }
                other => panic!("{other:?}"),
            }
        }
        for (n, node) in nodes.iter_mut().enumerate() {
            node.pass(1);
            while node.check().is_some() {}
            for action in node.relay.take_out() {
                match action {
                    Action::Send(to, message) => line.push_back((n, to.0 as usize, message)),
                    Action::WasUseful(_) => {}
                    Action::Disconnect(peer) => panic!("{n} disconnects {peer:?}"),
                }
            }
        }
    }
    for node in &nodes {
        assert!(all.iter().all(|txid| node.pool.get(txid).is_some()));
    }
    assert!(asked.values().all(|times| *times == 1));
    assert_eq!(asked.len(), (NODES - 1) * all.len());
}
