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
use node::pool::{fee_at, Payment, Pool, MEMORY};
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
        relay.set_ready(true, &Pool::new(MEMORY), at(now));
        Node {
            relay,
            pool: Pool::new(MEMORY),
            now,
            accounts: HashMap::new(),
        }
    }

    fn set_ready(&mut self, is_ready: bool) {
        self.relay.set_ready(is_ready, &self.pool, at(self.now));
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
            is_temporary: false,
            budgets,
        };
        self.relay.connected(new, at(self.now));
        PeerId(n)
    }

    fn outbound(&mut self, n: u64) -> PeerId {
        self.connect(n, true, [10, n as u8, 0, 1])
    }

    /// Its first round is over.
    fn settled(&mut self, n: u64) -> PeerId {
        let peer = self.outbound(n);
        self.pass(300);
        peer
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

    /// The mempool has this from now on.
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
        // Whatever the mempool refuses is refused before its signatures are checked.
        let is_verified = outcome == Outcome::Added;
        self.end(check, outcome, if is_verified { signatures } else { 0 });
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

    /// Like [`Node::requests`], for announcements. The order in a message is one of chance, so they
    /// are sorted here: parents first, and then by ID.
    fn announcements(&mut self) -> Vec<(u64, Vec<Hash32>)> {
        let mut heard = self.announcements_as_sent();
        for (_, ids) in &mut heard {
            self.parents_first(ids);
            ids.sort_by_key(|id| (self.generation(id), *id));
        }
        heard
    }

    fn announcements_as_sent(&mut self) -> Vec<(u64, Vec<Hash32>)> {
        let out = self.relay.take_out().into_iter();
        out.filter_map(|action| match action {
            Action::Send(peer, Message::TxInv(ids)) => Some((peer.0, ids)),
            _ => None,
        })
        .collect()
    }

    /// The waiting transactions that this one spends outputs of.
    fn parents(&self, wtxid: &Hash32) -> Vec<Hash32> {
        let spends = self.pool.by_wtxid(wtxid).map(|tx| &tx.spends);
        let coins = spends.into_iter().flatten();
        let parents = coins.filter_map(|coin| Some(self.pool.get(&coin.txid)?.wtxid));
        parents.collect()
    }

    fn generation(&self, wtxid: &Hash32) -> usize {
        let above = self.parents(wtxid);
        let above = above.iter().map(|id| 1 + self.generation(id));
        above.max().unwrap_or(0)
    }

    /// Nobody can use a child before its parent.
    fn parents_first(&self, ids: &[Hash32]) {
        let places: HashMap<_, _> = ids.iter().zip(0..).collect();
        for id in ids {
            for parent in self.parents(id) {
                assert!(places.get(&parent).is_none_or(|place| *place < places[id]));
            }
        }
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
fn the_choice_is_random_among_outbound_peers() {
    let mut node = Node::new();
    let inbound = node.inbound(4);
    let outbound = [1, 2, 3].map(|n| node.outbound(n));
    let txs = txs(0..100);
    let mut last = BTreeSet::new();
    for tx in &txs {
        // The first one is asked at once and does not have it.
        for peer in outbound.into_iter().chain([inbound]) {
            node.announce(peer, std::slice::from_ref(tx));
        }
        assert_eq!(node.requests(), [(1, vec![id(tx)])]);
        node.pass(20);
        node.not_found(outbound[0], tx);
        let requests = node.requests();
        let [(peer, _)] = requests[..] else {
            panic!("{requests:?}");
        };
        last.insert(peer);
        node.arrive(PeerId(peer), tx);
        node.check();
        node.relay.take_out();
    }
    assert_eq!(last, BTreeSet::from([2, 3]));
}

/// Each gets its 60 s.
#[test]
fn one_after_the_other_is_asked() {
    let mut node = Node::new();
    let peers = [1, 2, 3].map(|n| node.outbound(n));
    let tx = simple(1);
    for peer in peers {
        node.announce(peer, std::slice::from_ref(&tx));
    }
    let mut asked = Vec::new();
    for _ in 0..3 {
        asked.extend(node.requests().into_iter().map(|(peer, _)| peer));
        node.pass(599);
        assert_eq!(node.requests(), []);
        node.pass(1);
    }
    asked.sort();
    assert_eq!(asked, [1, 2, 3]);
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
    // What a block contains is not needed.
    let mined = simple(4);
    node.tip(std::slice::from_ref(&mined));
    let both = [refused.clone(), mined.clone()];
    node.announce(b, &both);
    assert_eq!(node.requests(), []);
    // After an hour the node asks again for one that it has refused, and at once if a block is lost.
    node.pass(36_000 - 700);
    node.announce(b, &both);
    assert_eq!(node.requests(), [(2, vec![id(&refused)])]);
    node.tip(&[]);
    node.announce(b, &both);
    assert_eq!(node.requests(), [(2, vec![id(&mined)])]);
}

#[test]
fn announcements_are_limited() {
    let mut node = Node::new();
    let peer = node.outbound(1);
    let many: Vec<_> = (0..3_000u64).map(|n| sha3(9, &n.to_le_bytes())).collect();
    for part in many.chunks(1_000) {
        node.relay.announced(peer, part, &node.pool, at(node.now));
    }
    // 1,000 beside the 16 that were requested at once.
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
    assert_eq!(asked, 1_016);
}

/// An honest peer cannot know that this node has rivals of what it announces. They use up its budget,
/// and then the newest goes first, or nothing good would ever get through.
#[test]
fn the_newest_message_is_asked_for_first() {
    let mut node = Node::new();
    let peer = node.outbound(1);
    let old: Vec<_> = (0..40).map(heavy).collect();
    let parent = simple(1_000);
    let new = [parent.clone(), child_of(&parent, FEE)];
    let newest = txs(1_001..1_004);
    let all = [&old[..], &new, &newest].concat();
    node.announce(peer, &old);
    let mut asked = Vec::new();
    let mut deliver = |node: &mut Node| {
        for (_, wtxids) in node.requests() {
            for wtxid in &wtxids {
                let place = all.iter().position(|tx| id(tx) == *wtxid).unwrap();
                node.arrive(peer, &all[place]);
                let check = node.take().unwrap();
                let is_good = place >= old.len();
                let outcome = [Outcome::Refused, Outcome::Added][usize::from(is_good)];
                node.end(check, outcome, 0);
            }
            asked.extend(wtxids);
        }
        asked.len()
    };
    // 4 MiB are 16.02 of them.
    while deliver(&mut node) < 17 {}
    node.announce(peer, &new);
    node.announce(peer, &newest);
    for _ in 0..60 {
        node.pass(1);
        deliver(&mut node);
    }
    assert_eq!(asked[..17], ids(&old[..17]));
    let next = [ids(&newest), ids(&new), ids(&old[17..])].concat();
    assert!(asked.len() > 22, "{}", asked.len());
    assert_eq!(asked[17..], next[..asked.len() - 17]);
}

/// The newest message is asked for first, so what is new goes out after a round.
#[test]
fn new_ones_go_out_after_a_round() {
    let mut node = Node::new();
    let peer = node.settled(1);
    let mut last = Vec::new();
    let mut both = 0;
    // Each step has a new payment, so there is always a message with new ones.
    for n in 0..6_200 {
        let tx = simple(n);
        node.own(&tx);
        last.push(id(&tx));
        node.pass(1);
        let heard = node.announcements();
        let Some((_, newest)) = heard.last() else {
            continue;
        };
        last.sort();
        assert_eq!(*newest, last);
        last.clear();
        both += usize::from(heard.len() == 2);
        assert!(heard.len() <= 2 && heard.iter().all(|(to, _)| *to == peer.0));
    }
    assert_eq!(both, 1);
}

/// 1,000 that this node does not want must not keep out the next one (C15).
#[test]
fn a_new_announcement_takes_the_place_of_an_old_one() {
    let mut node = Node::new();
    let peer = node.outbound(1);
    let old = txs(0..1_000);
    let next = txs(1_000..1_020);
    node.announce(peer, &old);
    // 16 are requested at once, so 984 of the old ones wait, and then there is room for 16 more.
    node.announce(peer, &next);
    let mut asked = Vec::new();
    while let [(1, wtxids)] = &node.requests()[..] {
        for wtxid in wtxids {
            node.relay
                .not_found(peer, &[*wtxid], &node.pool, at(node.now));
        }
        asked.extend(wtxids.clone());
    }
    let expected = [&old[..16], &next, &old[16..996]].concat();
    assert_eq!(asked, ids(&expected));
    // The first peer cannot be asked any more for those that had to go.
    let other = node.outbound(2);
    node.announce(other, &old[996..]);
    assert_eq!(node.requests(), [(2, ids(&old[996..]))]);
}

#[test]
fn a_node_that_syncs_requests_nothing() {
    let mut node = Node::new();
    let peer = node.outbound(1);
    node.set_ready(false);
    let txs = txs(0..2);
    node.announce(peer, &txs[..1]);
    node.pass(30);
    assert_eq!(node.relay.take_out(), []);
    // The peer will not announce it a second time.
    node.set_ready(true);
    assert_eq!(node.requests(), [(1, ids(&txs[..1]))]);
    node.set_ready(true);
    node.announce(peer, &txs[1..]);
    assert_eq!(node.requests(), [(1, ids(&txs[1..]))]);
}

/// Of many, the node asks for the newest, but not for what it has announced itself.
#[test]
fn a_node_that_has_synced_asks_for_the_newest() {
    let mut node = Node::new();
    let peer = node.settled(1);
    node.set_ready(false);
    let txs = txs(1..MAX_OFFERS as u64 + 5);
    node.announce(peer, &txs[..500]);
    let own = simple(0);
    node.own(&own);
    node.pass(300);
    assert_eq!(node.announcements(), [(1, vec![id(&own)])]);
    node.pool.remove([read(&own).txid]);
    node.announce(peer, &txs[500..]);
    node.set_ready(true);
    let mut asked = Vec::new();
    while let [(1, wtxids)] = &node.requests()[..] {
        for wtxid in wtxids {
            node.relay
                .not_found(peer, &[*wtxid], &node.pool, at(node.now));
        }
        asked.extend(wtxids.clone());
    }
    assert_eq!(asked, ids(&txs[4..]));
}

/// The peer sends transactions that the node refuses until it is asked for no more. Returns how many.
fn useless(node: &mut Node, peer: PeerId, first: u64) -> usize {
    deliver_40(node, peer, first, Outcome::Refused)
}

/// The same with any outcome, and at most 40.
fn deliver_40(node: &mut Node, peer: PeerId, first: u64, outcome: Outcome) -> usize {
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
            node.end(check, outcome, 0);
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
    // 4 MiB are 16.02 of them, and the budget is full, so 17 overdraw it by 255,395.
    assert_eq!(useless(&mut node, peer, 0), 17);
    // Another connection of the same address has nothing left, also after the first has gone.
    let same = node.connect(2, false, [20, 1, 0, 1]);
    node.close(peer);
    assert_eq!(useless(&mut node, same, 100), 0);
    // Another address has its own.
    let other = node.connect(3, false, [20, 1, 0, 2]);
    assert_eq!(useless(&mut node, other, 200), 17);
    // 64 KiB refill in a second, so it takes 3.9 s.
    node.pass(38);
    assert!(node.requests().iter().all(|(peer, _)| *peer != 3));
    node.pass(2);
    assert!(node.requests().iter().any(|(peer, _)| *peer == 3));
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

/// Useful transactions, and those that the node could not check, count for neither the peer nor its
/// address group nor all inbound peers.
#[test]
fn only_useless_ones_count() {
    let mut node = Node::new();
    let useful = |node: &mut Node, n: u64, ip, outcome| {
        let peer = node.connect(n, false, ip);
        deliver_40(node, peer, n * 100, outcome)
    };
    for n in 1..=4 {
        let ip = [20, 1, 0, n as u8];
        let outcome = [Outcome::Added, Outcome::Failed][n as usize % 2];
        assert_eq!(useful(&mut node, n, ip, outcome), 40);
    }
    // These were 42 MB. The 16 MiB of all inbound peers are still there: a group that has used up its
    // own MiB goes on.
    for n in 5..=6 {
        let peer = node.connect(n, false, [20, 2, 0, n as u8]);
        assert_eq!(useless(&mut node, peer, n * 100), 17);
    }
    for n in 7..=9 {
        let peer = node.inbound(n);
        assert_eq!(useless(&mut node, peer, n * 100), 17);
    }
    let peer = node.connect(10, false, [20, 2, 0, 10]);
    assert_eq!(useless(&mut node, peer, 1_000), 0);
    // They are used up now, and the first group has its own MiB.
    assert_eq!(useful(&mut node, 11, [20, 1, 0, 11], Outcome::Added), 40);
    assert_eq!(useful(&mut node, 12, [20, 1, 0, 12], Outcome::Added), 40);

    // After an hour the group has a new one, also when the 16 MiB are used up again.
    node.pass(36_000);
    for n in 13..=17 {
        let peer = node.inbound(n);
        assert_eq!(useless(&mut node, peer, n * 100), 17);
    }
    let peer = node.connect(18, false, [20, 2, 0, 18]);
    assert_eq!(useless(&mut node, peer, 1_800), 17);
    let peer = node.connect(19, false, [20, 2, 0, 19]);
    assert_eq!(useless(&mut node, peer, 1_900), 0);
}

/// Mined while they waited for a check.
#[test]
fn mined_transactions_are_not_charged() {
    let mut node = Node::new();
    let peer = node.inbound(1);
    assert_eq!(fill(&mut node, peer, 0, 16), 16);
    let mined: Vec<_> = (0..16).map(heavy).collect();
    node.tip(&mined);
    assert!(node.take().is_none());
    assert_eq!(useless(&mut node, peer, 100), 17);
}

/// The same for orphans.
#[test]
fn mined_orphans_are_not_charged() {
    let mut node = Node::new();
    let peer = node.inbound(1);
    assert_eq!(fill(&mut node, peer, 0, 12), 12);
    while let Some(check) = node.take() {
        node.end(check, Outcome::Later, 0);
    }
    let mined: Vec<_> = (0..12).map(heavy).collect();
    node.tip(&mined);
    assert!(node.take().is_none());
    assert_eq!(useless(&mut node, peer, 100), 17);
}

#[test]
fn outbound_and_inbound_signatures_are_counted_apart() {
    let mut node = Node::new();
    let (outbound, inbound) = (node.outbound(1), node.inbound(2));
    node.deliver(outbound, &heavy(1));
    let tx = heavy(3);
    node.announce(inbound, std::slice::from_ref(&tx));
    node.pass(20);
    node.arrive(inbound, &tx);
    let check = node.take().unwrap();
    assert_eq!(check.wtxid, id(&heavy(1)));
    node.end(check, Outcome::Refused, 1_000);
    assert_eq!(node.check(), Some((id(&tx), Outcome::Added)));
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

/// 16 MiB have room for 63 of them.
#[test]
fn all_that_waits_is_limited() {
    let mut node = Node::new();
    for n in 1..=5 {
        let peer = node.outbound(n);
        assert_eq!(fill(&mut node, peer, n * 100, 16), 16);
    }
    let mut waiting = 0;
    while let Some(check) = node.take() {
        waiting += 1;
        node.end(check, Outcome::Refused, 0);
    }
    assert_eq!(waiting, 63);
}

/// Four of them are more than 1 MiB.
#[test]
fn nothing_is_requested_while_much_waits() {
    let mut node = Node::new();
    let peer = node.outbound(1);
    assert_eq!(fill(&mut node, peer, 0, 4), 4);
    let more = simple(5_000);
    node.announce(peer, std::slice::from_ref(&more));
    node.pass(20);
    assert_eq!(node.requests(), []);
    node.check();
    assert_eq!(node.requests(), [(1, vec![id(&more)])]);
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

/// Four addresses with 26 small orphans each cannot push out the only one of somebody else, however
/// large it is. If there are too many bytes, somebody with 20 small ones keeps them.
#[test]
fn the_number_of_orphans_is_shared_by_number() {
    let mut node = Node::new();
    let mut n = 1_000;
    for spy in 1..=4 {
        node.inbound(spy);
    }
    for _ in 0..26 {
        for spy in 1..=4 {
            n += 1;
            let orphan = child_of(&simple(n), FEE);
            node.announce(PeerId(spy), std::slice::from_ref(&orphan));
            node.pass(20);
            node.arrive(PeerId(spy), &orphan);
            assert_eq!(node.check().unwrap().1, Outcome::Later);
        }
    }
    let honest = node.outbound(5);
    let early = heavy(1);
    node.deliver(honest, &early);
    let check = node.take().unwrap();
    node.end(check, Outcome::Later, 0);
    node.tip(&[]);
    let kept = std::iter::from_fn(|| {
        let check = node.take()?;
        let wtxid = check.wtxid;
        node.end(check, Outcome::Failed, 0);
        Some(wtxid)
    });
    let kept: Vec<_> = kept.collect();
    assert_eq!(kept.len(), MAX_ORPHANS);
    assert!(kept.contains(&id(&early)));

    let mut node = Node::new();
    let (modest, greedy) = (node.outbound(1), node.outbound(2));
    let small: Vec<_> = (0..20).map(|n| child_of(&simple(n), FEE)).collect();
    let large = (1..=16).map(heavy);
    let all = small.iter().cloned().map(|tx| (modest, tx));
    for (peer, tx) in all.chain(large.map(|tx| (greedy, tx))) {
        node.deliver(peer, &tx);
        let check = node.take().unwrap();
        node.end(check, Outcome::Later, 0);
    }
    node.tip(&[]);
    let kept: Vec<_> = std::iter::from_fn(|| Some(node.check()?.0)).collect();
    assert!(kept.len() < 36 && kept.starts_with(&ids(&small)));
}

/// If as many addresses have one orphan each as there are places, a new one takes the place of the
/// oldest. Else it would go at once, however new it is.
#[test]
fn many_addresses_do_not_keep_new_orphans_out() {
    let mut node = Node::new();
    let orphan = |n| child_of(&simple(1_000 + n), FEE);
    for n in 0..MAX_ORPHANS as u64 {
        let spy = node.inbound(n);
        node.announce(spy, &[orphan(n)]);
        node.pass(20);
        node.arrive(spy, &orphan(n));
        assert_eq!(node.check().unwrap().1, Outcome::Later);
    }
    let honest = node.outbound(200);
    node.deliver(honest, &orphan(200));
    assert_eq!(node.check().unwrap().1, Outcome::Later);
    node.tip(&[]);
    let mut kept = Vec::new();
    while let Some(check) = node.take() {
        kept.push(check.wtxid);
        node.end(check, Outcome::Later, 0);
    }
    let expected: Vec<_> = (1..MAX_ORPHANS as u64).chain([200]).map(orphan).collect();
    assert_eq!(kept, ids(&expected));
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
    // Nothing is left of it, so the next one who announces it is asked at once.
    node.close(b);
    let c = node.outbound(3);
    node.relay.announced(c, &[wtxid], &node.pool, at(node.now));
    assert_eq!(node.requests(), [(3, vec![wtxid])]);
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
    let (a, b) = (node.settled(1), node.inbound(2));
    let deaf = NewPeer {
        id: PeerId(3),
        outbound: true,
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        takes: false,
        gives: true,
        is_temporary: false,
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
    seen.sort_by_key(|(peer, _)| *peer);
    let family = ids(&[parent.clone(), child.clone()]);
    assert_eq!(seen, [(1, vec![id(&child)]), (2, family)]);

    // Only what was announced is served, and only the first time is free.
    assert_eq!(node.relay.serve(a, &id(&child)), Some(true));
    assert_eq!(node.relay.serve(a, &id(&child)), Some(false));
    assert_eq!(node.relay.serve(a, &id(&parent)), None);
    assert_eq!(node.relay.serve(b, &id(&parent)), Some(true));
    assert_eq!(node.relay.serve(b, &id(&gone)), None);
    assert_eq!(node.relay.serve(PeerId(3), &id(&child)), None);
    // Later both hear again of all that waits.
    node.pass(5_100);
    let mut seen = node.announcements();
    seen.sort();
    assert_eq!(
        seen,
        [1, 2].map(|peer| (peer, ids(&[parent.clone(), child.clone()])))
    );
}

/// A peer that may not know a waiting parent hears of it before the child. Else nobody would hear of
/// the child, because it is announced only once.
#[test]
fn a_parent_is_announced_again_with_its_child() {
    // The peer came after the parent.
    let mut node = Node::new();
    let parent = simple(1);
    node.own(&parent);
    let peer = node.outbound(1);
    let child = child_of(&parent, FEE);
    node.own(&child);
    node.pass(1_000);
    let family = ids(&[parent.clone(), child.clone()]);
    // The second one is the first round.
    let twice = [(1, family.clone()), (1, family.clone())];
    assert_eq!(node.announcements(), twice);
    // The peer can come again before each child, or push out the note, so the parent is not free.
    assert_eq!(node.relay.serve(peer, &id(&parent)), Some(false));
    assert_eq!(node.relay.serve(peer, &id(&child)), Some(true));

    // So many payments came between them that C17 has pushed out the note of the parent.
    for others in [MAX_KNOWN as u64 - 1, MAX_KNOWN as u64] {
        let mut node = Node::new();
        node.settled(1);
        node.own(&parent);
        node.pass(1_000);
        assert_eq!(node.announcements(), [(1, vec![id(&parent)])]);
        let mut heard = 0;
        for n in 0..others {
            node.own(&simple(10 + n));
            if n % 1_000 == 999 || n + 1 == others {
                node.pass(1_000);
                heard += node
                    .announcements()
                    .iter()
                    .map(|a| a.1.len())
                    .sum::<usize>();
            }
        }
        assert_eq!(heard as u64, others);
        node.own(&child);
        node.pass(1_000);
        let is_forgotten = others == MAX_KNOWN as u64;
        let family = if is_forgotten {
            &family[..]
        } else {
            &family[1..]
        };
        assert_eq!(node.announcements(), [(1, family.to_vec())]);
    }
}

/// A parent below the filter of a peer holds back its child, and a message never gets too long.
#[test]
fn a_parent_and_its_child_stay_within_the_limits() {
    let mut node = Node::new();
    let cheap = payment(&[coin(1)], FEE / 10, 1);
    node.own(&cheap);
    let peer = node.outbound(1);
    node.relay.filter(peer, 5_000);
    node.own(&child_of(&cheap, 10 * FEE));
    node.pass(1_000);
    assert_eq!(node.announcements(), []);

    // Each child spends two coins of its parent, which still comes only once. The first message has
    // room for one ID more than it can use.
    let mut node = Node::new();
    let parents: Vec<_> = (0..600).map(|n| payment(&[coin(n)], FEE, 2)).collect();
    parents.iter().for_each(|tx| node.own(tx));
    // The round for inbound peers goes, and the next peer hears nothing of them at first.
    node.pass(1_000);
    node.inbound(1);
    let alone = simple(1_000);
    node.own(&alone);
    let child = |parent: &Transaction| {
        let txid = read(parent).txid;
        payment(&[0, 1].map(|vout| OutPoint { txid, vout }), 2 * FEE, 1)
    };
    let children: Vec<_> = parents.iter().map(child).collect();
    children.iter().for_each(|tx| node.own(tx));
    node.pass(1_000);
    let heard = node.announcements();
    let lengths: Vec<_> = heard.iter().map(|(_, ids)| ids.len()).collect();
    assert_eq!(lengths, [MAX_TXINV_IDS - 1, 1_201 - (MAX_TXINV_IDS - 1)]);
    // Whole families, and in each message the parents before all children.
    let mut first = ids(&parents[..499]);
    first.push(id(&alone));
    first.sort();
    first.extend(sorted(&children[..499]));
    assert_eq!(heard[0].1, first);
    let rest = [sorted(&parents[499..]), sorted(&children[499..])];
    assert_eq!(heard[1].1, rest.concat());
}

fn sorted(txs: &[Transaction]) -> Vec<Hash32> {
    let mut ids = ids(txs);
    ids.sort();
    ids
}

/// A peer that sends payments of its own could tell from the order between which two of them another
/// one came, although it hears of all only after a random delay.
#[test]
fn the_order_of_announcements_does_not_show_that_of_arrival() {
    let parents = txs(0..50);
    let children: Vec<_> = parents[..9].iter().map(|tx| child_of(tx, FEE)).collect();
    let grandchildren: Vec<_> = children.iter().map(|tx| child_of(tx, FEE)).collect();
    let heard = |came: Vec<&Transaction>| {
        let mut node = Node::new();
        node.settled(1);
        node.inbound(2);
        came.into_iter().for_each(|tx| node.own(tx));
        node.pass(600);
        let heard = node.announcements_as_sent();
        heard.iter().for_each(|(_, ids)| node.parents_first(ids));
        heard.into_iter().map(|(_, ids)| ids)
    };
    let generations = [&parents[..], &children, &grandchildren];
    let in_order: Vec<_> = heard(generations.into_iter().flatten().collect()).collect();
    // A peer may have no budget left for the last ones. They must not be the same ones for every peer,
    // and neither those with the highest IDs nor all that have a parent.
    let [first, second] = &in_order[..] else {
        panic!("{} messages", in_order.len());
    };
    assert_ne!(first, second);
    let by_generation = generations.map(sorted).concat();
    let mut youngest_go_early = 0;
    for ids in [first, second] {
        assert_eq!(
            ids.iter().collect::<BTreeSet<_>>(),
            by_generation.iter().collect()
        );
        let early = ids[..34].iter().collect::<BTreeSet<_>>();
        let youngest = &by_generation[59..];
        youngest_go_early += youngest.iter().filter(|id| early.contains(id)).count();
    }
    assert!(youngest_go_early > 0);
    let backwards = generations.into_iter().flat_map(|txs| txs.iter().rev());
    let backwards: Vec<_> = heard(backwards.collect()).collect();
    assert_eq!(backwards, in_order);
}

/// Peers of both kinds, with new payments and in a round. If two messages with the same payments had
/// the same order, both could end with the same ones that nobody has a budget for.
#[test]
fn every_message_has_an_order_of_its_own() {
    let mut node = Node::new();
    (1..=2).for_each(|n| _ = node.outbound(n));
    (3..=4).for_each(|n| _ = node.inbound(n));
    node.pass(300);
    txs(0..60).iter().for_each(|tx| node.own(tx));
    let mut orders = BTreeSet::from([sorted(&txs(0..60))]);
    // New ones first, and then twice in a round.
    for _ in 0..3 {
        node.pass(6_500);
        for (_, ids) in node.announcements_as_sent() {
            assert_eq!(ids.len(), 60);
            assert!(orders.insert(ids));
        }
    }
    assert!(orders.len() > 12, "{} messages", orders.len() - 1);
}

/// Somebody who sends rows of payments that spend each other must not get ahead of single ones, or
/// the budget (C21) is used up before the single ones.
#[test]
fn rows_do_not_get_ahead() {
    let mut node = Node::new();
    (0..50).for_each(|n| _ = node.outbound(n));
    node.pass(300);
    let singles = txs(1_000..1_040);
    for n in 0..40 {
        let mut tx = simple(n);
        for _ in 0..8 {
            node.own(&tx);
            tx = child_of(&tx, FEE);
        }
    }
    singles.iter().for_each(|tx| node.own(tx));
    node.pass(300);
    let single = ids(&singles);
    let heard = node.announcements_as_sent();
    assert_eq!(heard.len(), 50);
    let mut ahead = 0;
    for (_, ids) in &heard {
        node.parents_first(ids);
        let first = ids[..180].iter().filter(|id| single.contains(id));
        ahead += first.count();
    }
    // Half of them if all had the same chance.
    assert!(ahead >= 1_000, "{ahead} of 2,000 singles in the first half");
}

/// The others must not notice a temporary peer (`docs/p2p-wire.md` §10.1). Once it is a full one, it
/// is asked for what it has announced before.
#[test]
fn nothing_passes_to_or_from_a_temporary_peer() {
    let mut node = Node::new();
    // The last one wants no transactions.
    for (id, takes) in [(1, true), (3, false)] {
        let new = NewPeer {
            id: PeerId(id),
            outbound: true,
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            takes,
            gives: true,
            is_temporary: true,
            budgets: Arc::new(Mutex::new(Budgets::new(node.now))),
        };
        node.relay.connected(new, at(node.now));
    }
    let (temporary, other) = (PeerId(1), node.inbound(2));
    let (theirs, ours) = (simple(1), simple(2));
    node.announce(temporary, std::slice::from_ref(&theirs));
    node.deliver(other, &theirs);
    node.pass(20);
    node.arrive(other, &theirs);
    let check = node.take().unwrap();
    // It is not even asked if this node has to ask somebody else.
    node.end(check, Outcome::Failed, 0);
    node.own(&ours);
    node.pass(1_000);
    let mut out = node.relay.take_out();
    out.retain(|action| matches!(action, Action::Send(PeerId(1 | 3), _)));
    assert_eq!(out, []);
    assert_eq!(node.relay.serve(temporary, &id(&ours)), None);

    node.relay.keep(temporary, &node.pool, at(node.now));
    assert_eq!(node.requests(), [(1, vec![id(&theirs)])]);
    node.relay.keep(PeerId(3), &node.pool, at(node.now));
    let next = simple(3);
    node.own(&next);
    node.pass(1_000);
    let mut heard = node.relay.take_out();
    heard.retain(|action| !matches!(action, Action::Send(PeerId(2), _)));
    for action in &mut heard {
        if let Action::Send(_, Message::TxInv(ids)) = action {
            ids.sort();
        }
    }
    let filter = |id| Action::Send(PeerId(id), Message::FeeFilter(1_000));
    // It hears of the new one, and then of all that waits.
    let offer = |wtxids| Action::Send(temporary, Message::TxInv(wtxids));
    let (new, all) = (offer(vec![id(&next)]), offer(sorted(&[ours, next])));
    assert_eq!(heard, [filter(1), filter(3), new, all]);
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
    let peer = node.settled(1);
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
    assert_eq!(
        node.announcements(),
        [(1, ids(std::slice::from_ref(&exact)))]
    );
    // It falls, but the first round was in the first 30 seconds.
    node.relay.filter(peer, 2_000);
    node.relay.filter(peer, 1_001);
    node.pass(5_500);
    assert_eq!(node.announcements(), []);
    node.pass(700);
    assert_eq!(
        node.announcements(),
        [(1, sorted(&[exact.clone(), below.clone()]))]
    );
    node.relay.filter(peer, 1_000);
    node.pass(6_300);
    let mut all = sorted(&[exact, below, old, parent]);
    all.push(id(&child));
    assert_eq!(node.announcements(), [(1, all)]);
}

/// The node has asked this peer for no transactions, so a filter would tell it nothing.
#[test]
fn a_peer_for_blocks_gets_no_filter() {
    let mut node = Node::new();
    let new = NewPeer {
        id: PeerId(1),
        outbound: true,
        ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        takes: false,
        gives: false,
        is_temporary: false,
        budgets: Arc::new(Mutex::new(Budgets::new(node.now))),
    };
    node.relay.connected(new, at(node.now));
    node.pass(100);
    assert_eq!(node.filters(), []);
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

/// While the lowest rate is raised, a peer with the same mempool hears of a payment that pays what
/// `getfeerate` names. The two rates differ, because the peer tells its own in steps.
#[test]
fn the_recommended_rate_passes_the_filter_of_a_peer() {
    let mut node = Node::new();
    node.pool = Pool::new(10 * read(&simple(1)).memory());
    let unix = |node: &Node| node.now.as_secs();
    let accept = |node: &mut Node, tx: &Transaction| {
        let payment = read(tx);
        node.pool.add(payment.clone(), unix(node)).unwrap();
        node.relay.accepted(&payment.wtxid, &payment.txid);
    };
    // The worst has to go, so nothing below 11,000 is accepted any more. Then a block takes the rest.
    (0..11).for_each(|n| accept(&mut node, &payment(&[coin(n)], FEE + n, 1)));
    let left: Vec<_> = node.pool.wtxids().copied().collect();
    let left = left.iter().map(|id| node.pool.by_wtxid(id).unwrap().txid);
    let left: Vec<_> = left.collect();
    node.pool.remove(left);
    assert_eq!(node.pool.floor(unix(&node)), 11_000);

    let peer = node.outbound(1);
    let weight = read(&simple(1)).weight;
    let mut told = 0;
    for n in 100..160 {
        let rate = node.pool.rate_within(3, unix(&node));
        let tx = payment(&[coin(n)], fee_at(rate, weight), 1);
        // The filter of the peer is what this node would tell.
        let mut heard = Vec::new();
        for _ in 0..600 {
            node.pass(1);
            for action in node.relay.take_out() {
                match action {
                    Action::Send(_, Message::FeeFilter(rate)) => {
                        node.relay.filter(peer, rate);
                        told += 1;
                    }
                    Action::Send(_, Message::TxInv(ids)) => heard.extend(ids),
                    _ => {}
                }
            }
            if node.now.as_millis() % 60_000 == 1_000 {
                accept(&mut node, &tx);
            }
        }
        heard.dedup();
        assert_eq!(heard, [id(&tx)], "{rate}");
        node.pool.remove([read(&tx).txid]);
        node.pass(4_800);
    }
    assert!(told > 5);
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

/// While nothing can be sent, more than one message is due. Then each comes in its place.
#[test]
fn messages_that_were_not_sent_keep_their_order() {
    let mut node = Node::new();
    node.settled(1);
    let parent = simple(0);
    let mut own = vec![parent.clone()];
    own.extend(txs(1..1_000));
    own.push(child_of(&parent, FEE));
    own.iter().for_each(|tx| node.own(tx));
    let mut sent = Vec::new();
    for step in 0..600 {
        node.pass(1);
        for action in node.relay.take_out() {
            match action {
                Action::Send(to, message @ Message::TxInv(_)) if step < 300 => {
                    node.relay.unsent(to, &message, at(node.now));
                }
                Action::Send(_, Message::TxInv(ids)) => {
                    assert!(ids.len() <= MAX_TXINV_IDS);
                    sent.extend(ids);
                }
                _ => {}
            }
        }
    }
    // The first message is full, and the child comes after it.
    sent[..MAX_TXINV_IDS].sort();
    assert_eq!(sent[..MAX_TXINV_IDS], sorted(&own[..MAX_TXINV_IDS]));
    assert_eq!(sent[MAX_TXINV_IDS..], ids(&own[MAX_TXINV_IDS..]));
}

/// Lets a minute pass in which the peer `honest` delivers `tx` if it is asked, and everything is
/// checked.
fn delivers(node: &mut Node, honest: PeerId, tx: &Transaction) -> bool {
    let mut was_asked = false;
    for _ in 0..600 {
        node.pass(1);
        for (peer, ids) in node.requests() {
            if PeerId(peer) == honest && ids.contains(&id(tx)) {
                was_asked = true;
                node.arrive(honest, tx);
            }
        }
        while node.check().is_some() {}
    }
    was_asked
}

/// A peer delivers a payment before its parent is known. Then it sends so many orphans that the
/// payment is dropped. The honest peer has announced it meanwhile, and will not do so again.
#[test]
fn a_peer_cannot_make_the_node_drop_a_payment_as_an_orphan() {
    let mut node = Node::new();
    let (spy, honest) = (node.inbound(1), node.outbound(2));
    let parent = simple(1);
    let child = child_of(&parent, FEE);
    node.announce(spy, std::slice::from_ref(&child));
    node.pass(20);
    node.arrive(spy, &child);
    assert_eq!(node.check(), Some((id(&child), Outcome::Later)));
    node.announce(honest, std::slice::from_ref(&child));
    for n in 0..MAX_ORPHANS as u64 {
        let orphan = child_of(&simple(1_000 + n), FEE);
        node.announce(spy, std::slice::from_ref(&orphan));
        node.pass(20);
        node.arrive(spy, &orphan);
        while node.check().is_some() {}
    }
    assert!(delivers(&mut node, honest, &child));
    node.own(&parent);
    while node.check().is_some() {}
    assert!(node.pool.by_wtxid(&id(&child)).is_some());
}

/// The same for a payment that waits for its check when G15 is reached, and for one that the node
/// could not check.
#[test]
fn a_payment_that_was_dropped_unchecked_is_requested_from_others() {
    let mut node = Node::new();
    let (spy, honest) = (node.inbound(1), node.outbound(2));
    let wanted = simple(1);
    let mut number = 1_000;
    let mut fill = |node: &mut Node, peer| {
        for _ in 0..3 {
            let tx = heavy(number);
            number += 1;
            node.announce(peer, std::slice::from_ref(&tx));
            node.pass(21);
            node.arrive(peer, &tx);
        }
    };
    fill(&mut node, spy);
    node.announce(spy, std::slice::from_ref(&wanted));
    node.pass(20);
    node.arrive(spy, &wanted);
    node.announce(honest, std::slice::from_ref(&wanted));
    for n in 10..40 {
        let peer = node.inbound(n);
        fill(&mut node, peer);
    }
    assert!(delivers(&mut node, honest, &wanted));

    let mut node = Node::new();
    let (first, second) = (node.outbound(1), node.outbound(2));
    node.announce(first, std::slice::from_ref(&wanted));
    node.arrive(first, &wanted);
    node.announce(second, std::slice::from_ref(&wanted));
    let check = node.take().unwrap();
    node.end(check, Outcome::Failed, 0);
    assert!(delivers(&mut node, second, &wanted));

    // Each of the others can be asked.
    let mut node = Node::new();
    let first = node.outbound(1);
    let others = [node.outbound(2), node.outbound(3)];
    node.announce(first, std::slice::from_ref(&wanted));
    node.arrive(first, &wanted);
    for peer in others {
        node.announce(peer, std::slice::from_ref(&wanted));
    }
    node.requests();
    let check = node.take().unwrap();
    node.end(check, Outcome::Failed, 0);
    node.pass(10);
    let mut asked = Vec::new();
    while let [(peer, _)] = node.requests()[..] {
        node.not_found(PeerId(peer), &wanted);
        asked.push(peer);
    }
    asked.sort();
    assert_eq!(asked, [2, 3]);
}

/// While the disk of this node fails, it asks each peer for a payment once and not again and again.
#[test]
fn a_failing_disk_does_not_repeat_requests() {
    let mut node = Node::new();
    let peers: Vec<_> = (1..=4).map(|n| node.outbound(n)).collect();
    let txs = txs(0..16);
    for peer in &peers {
        node.announce(*peer, &txs);
    }
    let mut asked = BTreeSet::new();
    for _ in 0..100 {
        node.pass(1);
        for (peer, ids) in node.requests() {
            for wtxid in ids {
                assert!(asked.insert((peer, wtxid)), "asked {peer} again");
                let tx = txs.iter().find(|tx| id(tx) == wtxid).unwrap();
                node.arrive(PeerId(peer), tx);
            }
        }
        while let Some(check) = node.take() {
            node.end(check, Outcome::Failed, 0);
        }
    }
    assert_eq!(asked.len(), 4 * 16);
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

/// Somebody spends the same coins in a different way at each node. Every node has to refuse what the
/// others offer, and cannot blame them for it. Good payments must still get through at once.
#[test]
fn rivals_at_every_node_hold_up_nothing() {
    const NODES: usize = 6;
    const RIVALS: u64 = 60;
    let mut nodes: Vec<_> = (0..NODES).map(|n| Node::with_seed(n as u8)).collect();
    for a in 0..NODES {
        // Each has two outbound peers. Inbound ones alone would not do: they share G23, and that is
        // used up here.
        for b in [1, 2].map(|step| (a + step) % NODES) {
            nodes[a].outbound(b as u64);
            nodes[b].connect(a as u64, false, [20, a as u8, 0, 1]);
        }
    }
    for n in 0..RIVALS {
        for (side, node) in nodes.iter_mut().enumerate() {
            let coins: Vec<_> = (0..33).map(|i| coin(100_000 + n * 64 + i)).collect();
            node.own(&payment(&coins, 33 * FEE + side as u64, 1));
        }
    }
    let mut line: VecDeque<(usize, usize, Message)> = VecDeque::new();
    let mut good: Vec<(u64, Transaction)> = Vec::new();
    let mut refused = 0;
    let mut slowest = 0;
    // An outbound peer has 60 rivals of 256 KiB. Its budget takes 176 s for them.
    for tenth in 0..1_500u64 {
        if tenth >= 300 && tenth % 100 == 0 && tenth <= 1_200 {
            let tx = simple(tenth);
            nodes[tenth as usize / 100 % NODES].own(&tx);
            good.push((tenth, tx));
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
                        assert!(node.relay.serve(peer, &wtxid).is_some());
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
            while let Some((_, outcome)) = node.check() {
                refused += u64::from(outcome == Outcome::Refused);
            }
            for action in node.relay.take_out() {
                match action {
                    Action::Send(to, message) => line.push_back((n, to.0 as usize, message)),
                    Action::WasUseful(_) => {}
                    Action::Disconnect(peer) => panic!("{n} disconnects {peer:?}"),
                }
            }
        }
        good.retain(|(since, tx)| {
            let txid = read(tx).txid;
            let is_everywhere = nodes.iter().all(|node| node.pool.get(&txid).is_some());
            slowest = slowest.max(tenth - since);
            !is_everywhere
        });
    }
    // The first 4 MiB of each of the 24 directions alone are 16 rivals.
    assert!(refused > 24 * 16, "{refused}");
    assert!(good.is_empty(), "{} are missing", good.len());
    assert!(slowest < 200, "{slowest}");
}

/// Every 10 minutes a peer hears of the next 1,000 that wait, from the newest to the oldest, whether it
/// has asked for them or announced them itself. A transaction always comes with its parents.
#[test]
fn all_that_waits_is_announced_again() {
    let mut node = Node::new();
    let all = txs(0..2_500);
    all.iter().for_each(|tx| node.own(tx));
    // It is the newest, and its parent is the oldest.
    let child = child_of(&all[0], FEE);
    node.own(&child);
    let outbound = node.outbound(1);
    let inbound = node.inbound(2);
    node.announce(inbound, &all[2_400..]);
    node.pass(300);
    let first = [
        sorted(&[&all[..1], &all[1_502..]].concat()),
        ids(std::slice::from_ref(&child)),
    ]
    .concat();
    let mut heard = node.announcements();
    let mut told = BTreeSet::new();
    let mut note = |heard: &mut Vec<(u64, Vec<Hash32>)>| {
        let theirs = heard.iter().filter(|(peer, _)| *peer == inbound.0);
        told.extend(theirs.flat_map(|(_, ids)| ids.clone()));
        heard.retain(|(peer, _)| *peer == outbound.0);
    };
    note(&mut heard);
    assert_eq!(heard, [(1, first.clone())]);
    let second = sorted(&all[502..1_502]);
    let third = sorted(&all[..502]);
    for part in [&second, &third, &first] {
        node.pass(5_700);
        let mut heard = node.announcements();
        note(&mut heard);
        assert_eq!(heard, []);
        node.pass(300);
        let mut heard = node.announcements();
        note(&mut heard);
        assert_eq!(heard, [(1, part.clone())]);
        // These copies count, because they come again and again.
        assert_eq!(node.relay.serve(outbound, &part[7]), Some(false));
    }
    // An inbound one hears of all too, and of what it has announced itself.
    assert_eq!(told.len(), 2_501);
}

/// A peer that has announced a payment can have lost it since.
#[test]
fn a_peer_hears_again_of_what_it_has_announced() {
    let mut node = Node::new();
    let peers = [node.outbound(1), node.inbound(2)];
    let tx = simple(1);
    node.own(&tx);
    for peer in peers {
        node.announce(peer, std::slice::from_ref(&tx));
    }
    node.pass(6_300);
    let heard: BTreeSet<_> = node.announcements().into_iter().collect();
    let expected = [1, 2].map(|peer| (peer, vec![id(&tx)]));
    assert_eq!(heard, BTreeSet::from(expected));
}

/// What a peer sees of a payment does not depend on who made it, nor on when the peer came. In one
/// world the first of two payments is from this node's user and the second from another peer, and in
/// the other world it is the other way round.
#[test]
fn nobody_sees_who_made_a_payment() {
    let both = txs(0..2);
    for seed in 0..20 {
        let worlds = [0, 1].map(|own| {
            let mut node = Node::with_seed(seed);
            let giver = node.outbound(1);
            node.outbound(2);
            node.inbound(3);
            node.pass(100);
            node.announce(giver, &both[1 - own..2 - own]);
            node.pass(1);
            let mut seen = Vec::new();
            for tenth in 0..15_000 {
                // The second one comes 17 seconds after the first.
                for (n, tx) in both.iter().enumerate() {
                    if tenth != n as u64 * 170 {
                        continue;
                    }
                    if n == own {
                        node.own(tx);
                    } else {
                        node.arrive(giver, tx);
                        assert_eq!(node.check().unwrap().1, Outcome::Added);
                    }
                }
                // One new inbound connection every second at first, and later others.
                if tenth < 300 && tenth % 10 == 3 {
                    node.inbound(100 + tenth);
                }
                if tenth == 1_000 {
                    node.inbound(4);
                    node.outbound(5);
                }
                node.pass(1);
                for action in node.relay.take_out() {
                    let Action::Send(peer, Message::TxInv(ids)) = action else {
                        continue;
                    };
                    if peer == giver {
                        continue;
                    }
                    let free = ids.iter().map(|id| node.relay.serve(peer, id));
                    seen.push((tenth, peer.0, ids.clone(), free.collect::<Vec<_>>()));
                }
            }
            seen
        });
        assert!(worlds[0].len() > 30);
        assert_eq!(worlds[0], worlds[1], "seed {seed}");
    }
}

/// All inbound peers hear the same at the same moment. Otherwise somebody who opens one connection
/// after the other would see by those that hear of a payment when it came.
#[test]
fn inbound_peers_hear_the_same_whenever_they_came() {
    let mut node = Node::new();
    node.pass(600);
    let first = simple(1);
    node.own(&first);
    node.inbound(1);
    let second = simple(2);
    node.own(&second);
    node.inbound(2);
    let heard = loop {
        node.pass(1);
        let heard = node.announcements();
        if !heard.is_empty() {
            break heard;
        }
    };
    let both = sorted(&[first, second]);
    assert_eq!(heard, [(1, both.clone()), (2, both)]);
    // This one hears of them with all that waits, like the others.
    node.inbound(3);
    node.pass(4_000);
    assert_eq!(node.announcements(), []);
    node.pass(2_000);
    assert_eq!(node.announcements().len(), 3);
}

/// Numbers from a seed. They need not be good.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005) + 1;
        (self.0 >> 33) % n
    }
}

/// Whatever the relay puts off or drops has to reach every node in the end. So here nodes sync for a
/// while and lose payments, filters rise and fall, messages cannot be sent, connections begin as
/// temporary ones, one node makes payments before it has a peer, and somebody asks every node for
/// everything and tells nobody.
#[test]
fn random_networks_lose_no_payment() {
    (0..40).for_each(random_network);
}

fn random_network(seed: u64) {
    const NODES: u64 = 6;
    const ALONE: u64 = NODES;
    /// Asks every node for everything, and tells nobody.
    const THIEF: u64 = NODES + 1;
    // In tenths of a second. At first there is trouble, and then every filter has time to fall.
    const TROUBLE: u64 = 3_000;
    const END: u64 = TROUBLE + 14_000;
    let mut dice = Dice(seed);
    (0..9).for_each(|_| _ = dice.below(2));
    let mut nodes: Vec<_> = (0..=NODES).map(|n| Node::with_seed(n as u8)).collect();
    // Who has connected to whom. The first ones hold the network together, and the others begin as
    // temporary connections of the one who made them.
    let ring = (0..NODES).map(|a| (a, (a + 1) % NODES));
    let across = [(0, 3), (1, 4)];
    for (a, b) in ring {
        nodes[a as usize].outbound(b);
        nodes[b as usize].inbound(a);
    }
    for (a, b) in across {
        let node = &mut nodes[a as usize];
        let new = NewPeer {
            id: PeerId(b),
            outbound: true,
            ip: IpAddr::V4(Ipv4Addr::new(10, b as u8, 0, 1)),
            takes: true,
            gives: true,
            is_temporary: true,
            budgets: Arc::new(Mutex::new(Budgets::new(node.now))),
        };
        node.relay.connected(new, at(node.now));
        nodes[b as usize].inbound(a);
    }
    for node in &mut nodes {
        node.inbound(THIEF);
    }
    let kept_at = dice.below(TROUBLE);
    let connected_at = dice.below(TROUBLE);
    let mut syncs = vec![false; nodes.len()];
    let mut line: VecDeque<(u64, u64, Message)> = VecDeque::new();
    let (mut made, mut makers, mut last) = (Vec::new(), Vec::new(), Vec::new());
    for tenth in 0..END {
        let is_trouble = tenth < TROUBLE;
        // The end goes in steps of a second.
        if !is_trouble && tenth % 10 != 0 {
            continue;
        }
        if tenth == kept_at {
            for (a, b) in across {
                let node = &mut nodes[a as usize];
                node.relay.keep(PeerId(b), &node.pool, at(node.now));
            }
        }
        if tenth == connected_at {
            nodes[ALONE as usize].outbound(0);
            nodes[0].inbound(ALONE);
        }
        if is_trouble && dice.below(10) == 0 {
            let n = dice.below(NODES + 1);
            // A payment often spends the last one that its node has made or got.
            let node = &mut nodes[n as usize];
            let tx = match last.pop() {
                Some((at, tx)) if at == n && dice.below(4) > 0 => child_of(&tx, FEE),
                _ => simple(tenth),
            };
            if read(&tx)
                .spends
                .iter()
                .all(|coin| is_mined(coin) || node.pool.get(&coin.txid).is_some())
                && node.pool.check(&read(&tx), 0).is_ok()
            {
                node.own(&tx);
                made.push(tx.clone());
                makers.push(n);
                last.push((n, tx));
            }
        }
        // A node loses a payment that is not its own, for whatever reason.
        if is_trouble && dice.below(50) == 0 && !made.is_empty() {
            let (n, which) = (
                dice.below(NODES + 1),
                dice.below(made.len() as u64) as usize,
            );
            let node = &mut nodes[n as usize];
            let gone = [read(&made[which]).txid];
            let after = |tx: &Payment| tx.spends.iter().any(|coin| gone.contains(&coin.txid));
            let has_child = node.pool.arrivals(None).iter().any(|(_, tx)| after(tx));
            if makers[which] != n && !has_child {
                node.pool.remove(gone);
            }
        }
        for n in 0..=NODES {
            let node = &mut nodes[n as usize];
            let syncs = &mut syncs[n as usize];
            if *syncs && (!is_trouble || dice.below(200) == 0) {
                *syncs = false;
                node.set_ready(true);
            } else if is_trouble && dice.below(600) == 0 {
                *syncs = true;
                node.set_ready(false);
            }
            if tenth == TROUBLE || is_trouble && dice.below(300) == 0 {
                let rate = if is_trouble {
                    1_000 << dice.below(6)
                } else {
                    0
                };
                for peer in 0..=NODES {
                    line.push_back((n, peer, Message::FeeFilter(rate)));
                }
            }
        }
        for (from, to, message) in std::mem::take(&mut line) {
            let node = &mut nodes[to as usize];
            let peer = PeerId(from);
            match message {
                Message::TxInv(ids) => node.relay.announced(peer, &ids, &node.pool, at(node.now)),
                Message::FeeFilter(rate) => node.relay.filter(peer, rate),
                Message::NotFound(NotFound::Transactions(ids)) => {
                    node.relay.not_found(peer, &ids, &node.pool, at(node.now));
                }
                Message::Tx(tx) => node.arrive(peer, &tx),
                Message::GetTx(ids) => {
                    for wtxid in ids {
                        // It can have lost the payment, or have failed to announce it again.
                        let is_known = node.relay.serve(peer, &wtxid).is_some();
                        let Some(payment) = node.pool.by_wtxid(&wtxid).filter(|_| is_known) else {
                            line.push_back((
                                to,
                                from,
                                Message::NotFound(NotFound::Transactions(vec![wtxid])),
                            ));
                            continue;
                        };
                        let tx = Transaction::decode(&payment.bytes).unwrap();
                        line.push_back((to, from, Message::Tx(tx)));
                    }
                }
                other => panic!("{other:?}"),
            }
        }
        for (n, node) in nodes.iter_mut().enumerate() {
            if is_trouble {
                node.pass(1);
            } else {
                node.now += millis(900);
                node.pass(1);
            }
            while node.check().is_some() {}
            for action in node.relay.take_out() {
                match action {
                    // The filters above take the place of these.
                    Action::Send(_, Message::FeeFilter(_)) | Action::WasUseful(_) => {}
                    Action::Send(to, message) if is_trouble && dice.below(10) == 0 => {
                        node.relay.unsent(to, &message, at(node.now));
                    }
                    Action::Send(PeerId(THIEF), Message::TxInv(ids)) => {
                        for wtxid in ids {
                            assert!(node.relay.serve(PeerId(THIEF), &wtxid).is_some());
                        }
                    }
                    Action::Send(to, message) => line.push_back((n as u64, to.0, message)),
                    Action::Disconnect(peer) => panic!("{n} disconnects {peer:?}"),
                }
            }
        }
    }
    assert!(made.len() > 100, "{}", made.len());
    for (n, node) in nodes.iter().enumerate() {
        let lacks = made
            .iter()
            .filter(|tx| node.pool.by_wtxid(&id(tx)).is_none());
        assert_eq!(lacks.count(), 0, "seed {seed}: node {n} lacks payments");
    }
}
