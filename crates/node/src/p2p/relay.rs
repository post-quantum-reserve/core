//! Transaction relay (`docs/p2p-wire.md` §9, `docs/mempool.md` §7): which transactions to request
//! from which peer, in which order to check them, and when to announce them to whom (limits C14 to
//! C17, C21, G15 to G18 and G23).
//!
//! Nothing here opens a socket or reads a clock, and it does not check a transaction. The caller
//! gives it what peers send, takes the next [`Check`] whenever it has time for one, and reports the
//! [`Outcome`]. [`Relay::go_on`] must be called about once a second too. After each call, the
//! caller takes the [`Action`]s from [`Relay::take_out`].
//!
//! [`super::service`] joins it with the connections.

use super::budget::{Bucket, Budgets, Payer};
use super::finder::{Now, Rng};
use super::message::{Message, MAX_TXINV_IDS, MAX_TX_BYTES};
use super::peers::{Group, PeerId};
use super::session::MAX_TXS_ASKED;
use super::table::HashFn;
use crate::pool::{step_from, OwnChunk, Payment, Pool};
use core_types::codec::{txid, wtxid, BaseTx, Transaction, Wire};
use core_types::Hash32;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// Announced transactions of one peer that wait to be requested (C15).
pub const MAX_OFFERS: usize = 1_000;
/// Transactions remembered as known to one peer (C17), and at most waiting to be announced to it.
pub const MAX_KNOWN: usize = 2_048;
/// Bytes that wait for a check, and how many of them may be from inbound peers (G15). Each
/// transaction counts [`OVERHEAD`] on top.
pub const MAX_WAITING: usize = 16 << 20;
pub const MAX_WAITING_INBOUND: usize = 8 << 20;
pub const OVERHEAD: usize = 1_024;
/// A peer with this many bytes waiting for a check is asked for nothing more.
pub const ENOUGH_WAITING: usize = 1 << 20;
/// Transactions that wait for a parent or for the next blocks, their bytes, and how long (G17).
pub const MAX_ORPHANS: usize = 100;
pub const ORPHAN_BYTES: usize = 4 << 20;
pub const ORPHAN_FOR: Duration = Duration::from_secs(300);
/// Refused transactions that are remembered, and how long (G18).
pub const MAX_REFUSED: usize = 16_384;
pub const REFUSED_FOR: Duration = Duration::from_secs(3_600);
/// How long the node waits for an outbound peer to announce a transaction too.
pub const WAIT_FOR_OUTBOUND: Duration = Duration::from_secs(2);
/// How long a peer may take before the node also asks another one.
pub const ASK_AGAIN: Duration = Duration::from_secs(60);
/// The mean delay before an announcement (OPEN-9).
pub const DELAY_OUTBOUND: Duration = Duration::from_secs(2);
pub const DELAY_INBOUND: Duration = Duration::from_secs(5);
/// How often a peer hears again of what waits, up to [`MAX_TXINV_IDS`] at a time.
pub const AGAIN: Duration = Duration::from_secs(600);
/// A new peer has this long to send its `feefilter` before its first round.
pub const FIRST_ROUND: Duration = Duration::from_secs(5);
/// The shortest time between two `feefilter`, unless the rate has risen by a third.
pub const FILTER_AGAIN: Duration = Duration::from_secs(600);
/// What an inbound address group may use of G23 in an hour once G23 is used up.
pub const GROUP_BYTES: u64 = 1 << 20;
const HOUR: Duration = Duration::from_secs(3_600);
/// Address groups whose use of G23 is counted. More would need that many different networks.
const MAX_GROUPS: usize = 20_000;
/// What a requested transaction counts in C21 until it arrives.
const ASKED_BYTES: u64 = MAX_TX_BYTES as u64;

/// What the caller has to do, in this order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// If it cannot be sent, [`Relay::unsent`] has to follow.
    Send(PeerId, Message),
    /// The peer sent a transaction that no honest node passes on.
    Disconnect(PeerId),
    /// The peer delivered a transaction that the node keeps.
    WasUseful(PeerId),
}

/// A peer whose handshake has ended.
pub struct NewPeer {
    pub id: PeerId,
    pub outbound: bool,
    pub ip: IpAddr,
    /// It wants to hear of transactions (bit 0 of its `flags`).
    pub takes: bool,
    /// This node has asked it to announce transactions.
    pub gives: bool,
    /// The peer shows whether others hide blocks (`docs/p2p-wire.md` §10.1). The others must not
    /// notice, so no transaction passes in either direction before [`Relay::keep`].
    pub is_temporary: bool,
    /// Shared by all inbound connections of one address.
    pub budgets: Arc<Mutex<Budgets>>,
}

/// Who shares what a node keeps for its peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Owner {
    Outbound(PeerId),
    Inbound(Payer, Group),
}

/// Who sent a transaction. The connection may have ended since.
#[derive(Debug, Clone)]
struct Sender {
    peer: PeerId,
    owner: Owner,
    budgets: Arc<Mutex<Budgets>>,
}

impl Sender {
    fn budgets(&self) -> MutexGuard<'_, Budgets> {
        self.budgets.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Charges bytes in C21.
    fn charge(&self, bytes: u64, now: Duration) {
        self.budgets().transactions.charge(bytes, now);
    }

    fn refund(&self, bytes: u64, now: Duration) {
        self.budgets().transactions.refund(bytes, now);
    }

    fn is_outbound(&self) -> bool {
        matches!(self.owner, Owner::Outbound(_))
    }
}

/// A transaction to check on top of the active chain and the waiting ones.
#[derive(Debug)]
pub struct Check {
    pub wtxid: Hash32,
    /// The encoded transaction.
    pub bytes: Arc<[u8]>,
    txid: Hash32,
    /// The transactions that it spends outputs of.
    parents: Vec<Hash32>,
    sender: Sender,
    /// Since when it is an orphan.
    orphan_since: Option<Duration>,
}

impl Check {
    fn memory(&self) -> usize {
        self.bytes.len() + OVERHEAD
    }

    fn length(&self) -> u64 {
        self.bytes.len() as u64
    }
}

/// What came out of a [`Check`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// It waits for a block now.
    Added,
    /// An input is unknown, or it becomes valid one or two blocks after the next one.
    Later,
    /// The node does not want it, and the sender could not know that.
    Refused,
    /// It can never be valid: a key or a signature is wrong, for example.
    Broken,
    /// This node could not check it.
    Failed,
}

/// The last IDs, each with a note.
#[derive(Debug)]
struct Ids<T> {
    limit: usize,
    notes: HashMap<Hash32, T>,
    order: VecDeque<Hash32>,
}

impl<T> Ids<T> {
    fn new(limit: usize) -> Self {
        Ids {
            limit,
            notes: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn contains(&self, id: &Hash32) -> bool {
        self.notes.contains_key(id)
    }

    /// Adds an ID, unless it is there.
    fn insert(&mut self, id: Hash32, note: T) {
        if self.contains(&id) {
            return;
        }
        if self.order.len() >= self.limit {
            if let Some(oldest) = self.order.pop_front() {
                self.notes.remove(&oldest);
            }
        }
        self.notes.insert(id, note);
        self.order.push_back(id);
    }

    fn remove(&mut self, ids: &[Hash32]) {
        for id in ids {
            self.notes.remove(id);
        }
        self.order.retain(|id| self.notes.contains_key(id));
    }

    /// Forgets the oldest one if its note says so.
    fn expires(&mut self, is_over: impl Fn(&T) -> bool) -> bool {
        let oldest = self.order.front();
        let note = oldest.and_then(|id| self.notes.get(id));
        if !note.is_some_and(is_over) {
            return false;
        }
        if let Some(oldest) = self.order.pop_front() {
            self.notes.remove(&oldest);
        }
        true
    }

    fn clear(&mut self) {
        self.notes.clear();
        self.order.clear();
    }
}

/// How a peer has come to know a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Known {
    /// It announced it.
    Theirs,
    /// It sent it, and this node had it from nobody else. It is not asked a second time.
    Delivered,
    /// This node announced it, and has not sent it yet.
    Announced,
    /// This node has sent it, or announced it because of a child or with all that waits. It may go to
    /// the peer again and again in these ways, so it is not free (G25).
    Sent,
}

/// Orders what a peer has announced: the newest message first, and each message from its beginning,
/// where the parents are. Whatever fills the budget of an honest peer must not hold up what comes
/// after it. One number for both, because there can be a hundred thousand of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Place(u64);

impl Place {
    /// The number of the message is as good as unlimited, and there are far fewer IDs in one.
    const PER_MESSAGE: u64 = 1 << 20;

    fn first_of(message: u64) -> Self {
        Place(u64::MAX - message * Self::PER_MESSAGE - (Self::PER_MESSAGE - 1))
    }

    fn is_with(self, other: Self) -> bool {
        self.0 / Self::PER_MESSAGE == other.0 / Self::PER_MESSAGE
    }
}

struct Peer {
    sender: Sender,
    takes: bool,
    gives: bool,
    /// What `takes` and `gives` become once the peer is not a temporary one any more.
    after_keep: Option<(bool, bool)>,
    /// What it has announced and was not asked for.
    offers: BTreeMap<Place, Hash32>,
    /// What it was asked for, with the place that it had in `offers`.
    asked: HashMap<Hash32, Place>,
    known: Ids<Known>,
    /// What to announce to it next, parents first.
    queue: VecDeque<Hash32>,
    /// Its `feefilter`.
    filter: u64,
    /// When to announce next. Inbound peers have one time for all.
    announce_at: Duration,
    /// When it hears again of what waits. Inbound peers have one time for all.
    round: Round,
    /// The last `feefilter` that it got, and when.
    told: Option<(u64, Duration)>,
    /// For the order in each message. It is the peer's own, so that nothing it sees depends on what
    /// others were sent.
    chance: u64,
}

/// Goes through all that waits, from the newest to the oldest and then from the beginning, one message
/// each time.
#[derive(Debug, Clone, Copy)]
struct Round {
    at: Duration,
    /// The next one begins before this arrival in the mempool, or with the newest.
    before: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
struct Offer {
    peer: PeerId,
    is_outbound: bool,
    /// Its place in [`Peer::offers`].
    place: Place,
}

/// A transaction that somebody has announced and nobody has delivered.
#[derive(Debug, Default)]
struct Want {
    first: Duration,
    /// Who can be asked.
    from: Vec<Offer>,
    /// Who was asked and has not answered, and when.
    asked: Vec<(PeerId, Duration)>,
}

struct Orphan {
    check: Check,
    since: Duration,
    /// Something has changed, so it has to be checked again.
    is_ready: bool,
}

/// Transactions on their way between this node and its peers.
pub struct Relay {
    hash: HashFn,
    rng: Rng,
    /// Whether the node has caught up with the chain. Until then it cannot check transactions.
    is_ready: bool,
    peers: BTreeMap<PeerId, Peer>,
    /// Counts the messages in which peers announce.
    messages: u64,
    /// For the next one that a peer can be asked for.
    place: Place,
    /// A tree, because a table takes a third more memory while it grows.
    wanted: BTreeMap<Hash32, Want>,
    /// In the order they arrived.
    waiting: VecDeque<Check>,
    held: HashMap<Owner, usize>,
    /// The oldest first.
    orphans: VecDeque<Orphan>,
    /// What the caller is checking.
    checking: Option<Hash32>,
    refused: Ids<Duration>,
    /// What the mempool has got since the inbound peers were told last.
    untold: Ids<()>,
    /// G16, for inbound and for outbound peers.
    signatures: [Bucket; 2],
    /// G23, and what each address group has used since when.
    useless: Bucket,
    groups: HashMap<Group, (u64, Duration)>,
    announce_inbound_at: Duration,
    inbound_round: Round,
    /// What to request with the next [`Relay::take_out`].
    requests: BTreeMap<PeerId, Vec<Hash32>>,
    out: Vec<Action>,
}

/// A random time with this mean, distributed exponentially, so that the time since the last
/// announcement says nothing about the next one.
fn random_delay(rng: &mut Rng, mean: Duration) -> Duration {
    // For a uniform u = 2^-(zeros + 1) * m with m from 1 to 2, it is -ln(u) = ln 2 * -log2(u), and
    // each squaring of m gives the next binary digit of log2(m).
    let drawn = rng.draw() | 1;
    let zeros = drawn.leading_zeros();
    let mut m = u128::from(drawn << zeros);
    let mut log = 0u64;
    for _ in 0..16 {
        m = (m * m) >> 63;
        log <<= 1;
        if m >> 64 != 0 {
            m >>= 1;
            log |= 1;
        }
    }
    let minus_log = (u64::from(zeros) + 1) * 65_536 - log;
    // ln 2 = 0.693147, and at most 64 * 65,536 * 693,147 fits.
    let millionths = minus_log * 693_147 / 65_536;
    Duration::from_nanos((mean.as_nanos() as u64 / 1_000_000).saturating_mul(millionths))
}

impl Relay {
    /// `random` must be 32 fresh random bytes from the operating system at every start.
    pub fn new(hash: HashFn, random: Hash32, now: Now) -> Self {
        let now = now.mono;
        let signatures = || Bucket::new(64, 640, now);
        Relay {
            hash,
            rng: Rng::new(hash, random),
            is_ready: false,
            peers: BTreeMap::new(),
            messages: 0,
            place: Place::first_of(0),
            wanted: BTreeMap::new(),
            waiting: VecDeque::new(),
            held: HashMap::new(),
            orphans: VecDeque::new(),
            checking: None,
            refused: Ids::new(MAX_REFUSED),
            untold: Ids::new(MAX_KNOWN),
            signatures: [signatures(), signatures()],
            useless: Bucket::new(16 << 20, 2_621_440, now),
            groups: HashMap::new(),
            announce_inbound_at: now,
            inbound_round: Round::new(now),
            requests: BTreeMap::new(),
            out: Vec::new(),
        }
    }

    pub fn take_out(&mut self) -> Vec<Action> {
        let requests = std::mem::take(&mut self.requests).into_iter();
        let requests = requests.map(|(id, wtxids)| Action::Send(id, Message::GetTx(wtxids)));
        self.out.extend(requests);
        std::mem::take(&mut self.out)
    }

    /// Whether the node has caught up with the chain. It requests nothing before. Then it asks for
    /// what its peers have announced until now, because they will not announce it again.
    pub fn set_ready(&mut self, is_ready: bool, pool: &Pool, now: Now) {
        if std::mem::replace(&mut self.is_ready, is_ready) || !is_ready {
            return;
        }
        let ids: Vec<_> = self.peers.keys().copied().collect();
        for id in ids {
            let known = self.peers.get(&id).map(|peer| &peer.known);
            let theirs = known.into_iter().flat_map(|known| {
                let ids = known.order.iter().rev();
                ids.filter(|id| known.notes.get(*id) == Some(&Known::Theirs))
            });
            // The newest, because the others are more likely to be in a block by now.
            let mut wtxids: Vec<_> = theirs.take(MAX_OFFERS).copied().collect();
            wtxids.reverse();
            self.announced(id, &wtxids, pool, now);
        }
    }

    // ------------------------------------------------------------ peers

    pub fn connected(&mut self, new: NewPeer, now: Now) {
        let now = now.mono;
        let owner = match new.outbound {
            true => Owner::Outbound(new.id),
            false => Owner::Inbound(Payer::of(new.ip), Group::of(new.ip)),
        };
        let peer = Peer {
            sender: Sender {
                peer: new.id,
                owner,
                budgets: new.budgets,
            },
            takes: new.takes && !new.is_temporary,
            gives: new.gives && !new.is_temporary,
            after_keep: new.is_temporary.then_some((new.takes, new.gives)),
            offers: BTreeMap::new(),
            asked: HashMap::new(),
            known: Ids::new(MAX_KNOWN),
            // It hears the same as the other inbound ones. Otherwise somebody who opens a connection
            // every second would see by those that hear of a transaction when it came.
            queue: match new.outbound || new.is_temporary || !new.takes {
                true => VecDeque::new(),
                false => self.untold.order.clone(),
            },
            filter: 0,
            announce_at: now + random_delay(&mut self.rng, DELAY_OUTBOUND),
            round: Round::new(now + FIRST_ROUND),
            told: None,
            chance: self.rng.draw(),
        };
        self.peers.insert(new.id, peer);
    }

    /// A temporary peer has become a full one. What it has announced until now, it will not announce
    /// again.
    pub fn keep(&mut self, id: PeerId, pool: &Pool, now: Now) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        let Some((takes, gives)) = peer.after_keep.take() else {
            return;
        };
        (peer.takes, peer.gives) = (takes, gives);
        peer.round = Round::new(now.mono + FIRST_ROUND);
        let wtxids: Vec<_> = peer.known.order.iter().copied().collect();
        self.announced(id, &wtxids, pool, now);
    }

    /// The connection has ended. What the peer still owes stays charged to its address, and what it
    /// has sent is still checked.
    pub fn closed(&mut self, id: PeerId, pool: &Pool, now: Now) {
        let Some(peer) = self.peers.remove(&id) else {
            return;
        };
        for wtxid in peer.offers.into_values().chain(peer.asked.into_keys()) {
            self.forget_from(id, &wtxid);
            self.ask(&wtxid, pool, now.mono);
        }
    }

    /// The peer cannot, or can no longer, deliver this.
    fn forget_from(&mut self, id: PeerId, wtxid: &Hash32) {
        if let Some(want) = self.wanted.get_mut(wtxid) {
            want.from.retain(|offer| offer.peer != id);
            want.asked.retain(|(peer, _)| *peer != id);
            if want.from.is_empty() && want.asked.is_empty() {
                self.wanted.remove(wtxid);
            }
        }
    }

    /// A message could not be sent.
    pub fn unsent(&mut self, id: PeerId, message: &Message, now: Now) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        match message {
            Message::GetTx(wtxids) => {
                for wtxid in wtxids {
                    let Some(place) = peer.asked.remove(wtxid) else {
                        continue;
                    };
                    peer.sender.refund(ASKED_BYTES, now.mono);
                    if let Some(want) = self.wanted.get_mut(wtxid) {
                        want.asked.retain(|(peer, _)| *peer != id);
                        want.from.push(Offer {
                            peer: id,
                            is_outbound: peer.sender.is_outbound(),
                            place,
                        });
                        peer.offers.insert(place, *wtxid);
                    }
                }
            }
            Message::TxInv(wtxids) => {
                let notes = &peer.known.notes;
                let is_new = |id: &&Hash32| notes.get(*id) == Some(&Known::Announced);
                let news: Vec<_> = wtxids.iter().filter(is_new).copied().collect();
                if news.len() < wtxids.len() {
                    // The others come again with all that waits.
                    peer.round = Round::new(now.mono);
                }
                peer.known.remove(&news);
                let room = MAX_KNOWN.saturating_sub(peer.queue.len());
                for wtxid in news.iter().rev().take(room) {
                    peer.queue.push_front(*wtxid);
                }
            }
            Message::FeeFilter(_) => peer.told = None,
            _ => {}
        }
    }

    // ------------------------------------------------------------ requests

    /// A `txinv` has come.
    pub fn announced(&mut self, id: PeerId, wtxids: &[Hash32], pool: &Pool, now: Now) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        for wtxid in wtxids {
            peer.known.insert(*wtxid, Known::Theirs);
        }
        if !self.is_ready || !peer.gives {
            return;
        }
        self.messages += 1;
        self.place = Place::first_of(self.messages);
        for wtxid in wtxids {
            if self.has(wtxid, pool) {
                continue;
            }
            self.add_offer(id, wtxid, now.mono);
            self.ask(wtxid, pool, now.mono);
        }
    }

    /// Notes that this peer can be asked, unless it has been. If it has too many offers, one from an
    /// older message goes.
    fn add_offer(&mut self, id: PeerId, wtxid: &Hash32, now: Duration) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        if peer.asked.contains_key(wtxid) {
            return;
        }
        let place = self.place;
        let is_offered = self
            .wanted
            .get(wtxid)
            .is_some_and(|want| want.from.iter().any(|offer| offer.peer == id));
        if is_offered {
            return;
        }
        let mut dropped = None;
        if peer.offers.len() >= MAX_OFFERS {
            let last = peer.offers.last_key_value();
            if last.is_none_or(|(last, _)| last.is_with(place)) {
                return;
            }
            dropped = peer.offers.pop_last().map(|(_, wtxid)| wtxid);
        }
        let want = self.wanted.entry(*wtxid).or_insert_with(|| Want {
            first: now,
            // Most are announced by few.
            from: Vec::with_capacity(1),
            ..Want::default()
        });
        want.from.push(Offer {
            peer: id,
            is_outbound: peer.sender.is_outbound(),
            place,
        });
        peer.offers.insert(place, *wtxid);
        self.place = Place(place.0 + 1);
        if let Some(dropped) = dropped {
            self.forget_from(id, &dropped);
        }
    }

    /// The node has dropped this for want of room, or could not check it. The others that have
    /// announced it can still deliver it, and will not announce it again. Each does so once at most.
    /// Else a node whose disk fails would download the same transactions without end.
    fn offer_again(&mut self, check: &Check, now: Duration) {
        let others = self.peers.iter().filter(|(_, peer)| {
            peer.gives && peer.known.notes.get(&check.wtxid) == Some(&Known::Theirs)
        });
        let others: Vec<_> = others.map(|(id, _)| *id).collect();
        for id in others {
            self.add_offer(id, &check.wtxid, now);
        }
    }

    /// Whether the node has this transaction, or knows that it does not want it.
    fn has(&self, wtxid: &Hash32, pool: &Pool) -> bool {
        pool.by_wtxid(wtxid).is_some()
            || self.refused.contains(wtxid)
            || self.checking == Some(*wtxid)
            || self.waiting.iter().any(|check| check.wtxid == *wtxid)
            || self.orphans.iter().any(|o| o.check.wtxid == *wtxid)
    }

    /// Requests a transaction from somebody who has announced it, if it is time and somebody may be
    /// asked: an outbound peer if possible, and else a random one, so that nobody gains control by
    /// announcing first.
    fn ask(&mut self, wtxid: &Hash32, pool: &Pool, now: Duration) {
        let Some(want) = self.wanted.get(wtxid) else {
            return;
        };
        let last = want.asked.iter().map(|(_, at)| *at).max();
        if last.is_some_and(|at| now < at + ASK_AGAIN) {
            return;
        }
        let is_early = now < want.first + WAIT_FOR_OUTBOUND;
        let (outbound, inbound): (Vec<_>, Vec<_>) = want
            .from
            .iter()
            .filter(|offer| offer.is_outbound || !is_early)
            .partition(|offer| offer.is_outbound);
        let mut choose = |mut from: Vec<Offer>| {
            from.retain(|offer| self.may_ask(offer.peer, now));
            self.rng.choose(&from)
        };
        let Some(Offer { peer: id, .. }) = choose(outbound).or_else(|| choose(inbound)) else {
            return;
        };
        if self.has(wtxid, pool) {
            self.unwanted(wtxid);
            return;
        }
        let (Some(peer), Some(want)) = (self.peers.get_mut(&id), self.wanted.get_mut(wtxid)) else {
            return;
        };
        let place = want.from.iter().position(|offer| offer.peer == id);
        if let Some(Offer { place, .. }) = place.map(|i| want.from.remove(i)) {
            peer.offers.remove(&place);
            peer.asked.insert(*wtxid, place);
        }
        want.asked.push((id, now));
        peer.sender.charge(ASKED_BYTES, now);
        self.requests.entry(id).or_default().push(*wtxid);
    }

    /// Whether one more transaction may be requested from this peer.
    fn may_ask(&mut self, id: PeerId, now: Duration) -> bool {
        let Some(peer) = self.peers.get(&id) else {
            return false;
        };
        let held = self.held.get(&peer.sender.owner).copied().unwrap_or(0);
        if peer.asked.len() >= MAX_TXS_ASKED || held >= ENOUGH_WAITING {
            return false;
        }
        let budgets = &mut *peer.sender.budgets();
        if !budgets.transactions.is_open(now) || held > 0 && !budgets.signatures.is_open(now) {
            return false;
        }
        match peer.sender.owner {
            Owner::Outbound(_) => true,
            Owner::Inbound(_, group) => {
                self.useless.is_open(now)
                    || self
                        .groups
                        .get(&group)
                        .is_none_or(|(used, since)| *used < GROUP_BYTES || now >= *since + HOUR)
            }
        }
    }

    /// Requests what this peer has announced, as far as it may be asked.
    fn ask_from(&mut self, id: PeerId, pool: &Pool, now: Duration) {
        if !self.may_ask(id, now) {
            return;
        }
        let peer = self.peers.get(&id);
        let offers = peer.map(|peer| peer.offers.values().copied().collect::<Vec<_>>());
        for wtxid in offers.unwrap_or_default() {
            self.ask(&wtxid, pool, now);
            if !self.may_ask(id, now) {
                return;
            }
        }
    }

    /// Nobody has to be asked for this any more. Who was asked still owes it.
    fn unwanted(&mut self, wtxid: &Hash32) {
        let from = self.wanted.remove(wtxid).map(|want| want.from);
        for offer in from.unwrap_or_default() {
            if let Some(peer) = self.peers.get_mut(&offer.peer) {
                peer.offers.remove(&offer.place);
            }
        }
    }

    /// A `notfound` for transactions has come.
    pub fn not_found(&mut self, id: PeerId, wtxids: &[Hash32], pool: &Pool, now: Now) {
        for wtxid in wtxids {
            let Some(peer) = self.peers.get_mut(&id) else {
                return;
            };
            if peer.asked.remove(wtxid).is_none() {
                continue;
            }
            peer.sender.refund(ASKED_BYTES, now.mono);
            self.forget_from(id, wtxid);
            self.ask(wtxid, pool, now.mono);
        }
        self.ask_from(id, pool, now.mono);
    }

    // ------------------------------------------------------------ checks

    /// A `tx` has come that this peer was asked for.
    pub fn arrived(&mut self, id: PeerId, tx: &Transaction, pool: &Pool, now: Now) {
        let id_of_tx = wtxid(&self.hash, tx);
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        if peer.asked.remove(&id_of_tx).is_none() {
            return;
        }
        peer.known.insert(id_of_tx, Known::Theirs);
        let BaseTx::Spend(spend) = tx.base() else {
            self.forget_from(id, &id_of_tx);
            self.out.push(Action::Disconnect(id));
            return;
        };
        let parents = spend.inputs.as_slice().iter().map(|i| i.prevout.txid);
        let check = Check {
            wtxid: id_of_tx,
            bytes: tx.encode().into(),
            txid: txid(&self.hash, tx.base()),
            parents: parents.collect(),
            sender: peer.sender.clone(),
            orphan_since: None,
        };
        let unused = ASKED_BYTES.saturating_sub(check.length());
        check.sender.refund(unused, now.mono);
        self.charge_useless(&check, now.mono);
        // Somebody else may have been faster.
        if !self.has(&id_of_tx, pool) {
            self.unwanted(&id_of_tx);
            let peer = self.peers.get_mut(&id);
            if let Some(known) = peer.and_then(|peer| peer.known.notes.get_mut(&id_of_tx)) {
                *known = Known::Delivered;
            }
            *self.held.entry(check.sender.owner).or_default() += check.memory();
            self.waiting.push_back(check);
            self.make_room(now.mono);
        }
        self.ask_from(id, pool, now.mono);
    }

    /// Counts a transaction in G23 until the mempool has it.
    fn charge_useless(&mut self, check: &Check, now: Duration) {
        let Owner::Inbound(_, group) = check.sender.owner else {
            return;
        };
        self.useless.charge(check.length(), now);
        if self.groups.len() >= MAX_GROUPS && !self.groups.contains_key(&group) {
            self.groups.retain(|_, (_, since)| now < *since + HOUR);
            if self.groups.len() >= MAX_GROUPS {
                return;
            }
        }
        let used = self.groups.entry(group).or_insert((0, now));
        if now >= used.1 + HOUR {
            *used = (0, now);
        }
        used.0 += check.length();
    }

    /// The transaction was useful, or it was this node's fault that it was not.
    fn refund(&mut self, check: &Check, now: Duration) {
        check.sender.refund(check.length(), now);
        if let Owner::Inbound(_, group) = check.sender.owner {
            self.useless.refund(check.length(), now);
            if let Some((used, _)) = self.groups.get_mut(&group) {
                *used = used.saturating_sub(check.length());
            }
        }
    }

    /// Takes a transaction out of those that wait for a check.
    fn take_waiting(&mut self, place: usize) -> Option<Check> {
        let check = self.waiting.remove(place)?;
        if let Some(held) = self.held.get_mut(&check.sender.owner) {
            *held = held.saturating_sub(check.memory());
            if *held == 0 {
                self.held.remove(&check.sender.owner);
            }
        }
        Some(check)
    }

    /// Keeps G15. Whoever has the most waiting loses what came last, so that nobody can take the
    /// place of the others.
    fn make_room(&mut self, now: Duration) {
        loop {
            let sum = |outbound: bool| {
                let held = self.held.iter();
                let held = held.filter(|(o, _)| matches!(o, Owner::Outbound(_)) == outbound);
                held.map(|(_, bytes)| *bytes).sum::<usize>()
            };
            let (inbound, outbound) = (sum(false), sum(true));
            let from_outbound = match (inbound, outbound) {
                (i, _) if i > MAX_WAITING_INBOUND => false,
                (i, o) if i + o > MAX_WAITING => true,
                _ => return,
            };
            let owners = self.waiting.iter().map(|check| check.sender.owner);
            let owners = owners.filter(|o| matches!(o, Owner::Outbound(_)) == from_outbound);
            let most = owners.max_by_key(|owner| self.held.get(owner));
            let last = |check: &Check| Some(check.sender.owner) == most;
            let Some(place) = self.waiting.iter().rposition(last) else {
                return;
            };
            if let Some(check) = self.take_waiting(place) {
                self.offer_again(&check, now);
            }
        }
    }

    /// The next transaction to check, if a budget for signatures allows one. Its [`Outcome`] has to
    /// follow before the next call.
    pub fn next_check(&mut self, now: Now) -> Option<Check> {
        let now = now.mono;
        let is_open = [0, 1].map(|class| self.signatures[class].is_open(now));
        let is_open = |sender: &Sender| {
            is_open[usize::from(sender.is_outbound())] && sender.budgets().signatures.is_open(now)
        };
        let mut orphans = self.orphans.iter();
        let orphan = orphans.position(|o| o.is_ready && is_open(&o.check.sender));
        let check = match orphan {
            Some(place) => self.orphans.remove(place).map(|orphan| Check {
                orphan_since: Some(orphan.since),
                ..orphan.check
            }),
            None => {
                let place = self.waiting.iter().position(|c| is_open(&c.sender))?;
                self.take_waiting(place)
            }
        };
        self.checking = check.as_ref().map(|check| check.wtxid);
        check
    }

    /// The end of a check, which has verified this many signatures. `pool` has the transaction if it
    /// was [`Outcome::Added`].
    pub fn checked(
        &mut self,
        check: Check,
        outcome: Outcome,
        signatures: usize,
        pool: &Pool,
        now: Now,
    ) {
        let mono = now.mono;
        self.checking = None;
        let class = usize::from(check.sender.is_outbound());
        let signatures = signatures as u64;
        self.signatures[class].charge(signatures, mono);
        check.sender.budgets().signatures.charge(signatures, mono);
        let id = check.sender.peer;
        match outcome {
            Outcome::Added => {
                self.refund(&check, mono);
                self.out.push(Action::WasUseful(id));
                self.accepted(&check.wtxid, &check.txid);
            }
            Outcome::Later => {
                self.orphans.push_back(Orphan {
                    since: check.orphan_since.unwrap_or(mono),
                    is_ready: false,
                    check,
                });
                self.drop_orphans(mono);
            }
            Outcome::Refused => self.refused.insert(check.wtxid, mono),
            Outcome::Broken => {
                self.refused.insert(check.wtxid, mono);
                self.out.push(Action::Disconnect(id));
            }
            Outcome::Failed => {
                self.refund(&check, mono);
                self.offer_again(&check, mono);
            }
        }
        self.ask_from(id, pool, mono);
    }

    /// Keeps G17. Whoever has the most orphans loses the oldest one. If several have as many, it is the
    /// oldest of theirs. Else a new one would go at once when many addresses have one each.
    fn drop_orphans(&mut self, now: Duration) {
        self.orphans
            .retain(|orphan| now < orphan.since + ORPHAN_FOR);
        loop {
            let mut held: HashMap<Owner, usize> = HashMap::new();
            for Orphan { check, .. } in &self.orphans {
                *held.entry(check.sender.owner).or_default() += check.memory();
            }
            let bytes: usize = held.values().sum();
            if self.orphans.len() <= MAX_ORPHANS && bytes <= ORPHAN_BYTES {
                return;
            }
            if bytes <= ORPHAN_BYTES {
                // There are too many, so their number counts and not their size.
                held.clear();
                for Orphan { check, .. } in &self.orphans {
                    *held.entry(check.sender.owner).or_default() += 1;
                }
            }
            let orphans = self.orphans.iter().enumerate();
            let goes = orphans
                .max_by_key(|(_, o)| (held.get(&o.check.sender.owner), Reverse(o.since)))
                .map(|(place, _)| place);
            let Some(place) = goes else {
                return;
            };
            if let Some(orphan) = self.orphans.remove(place) {
                self.offer_again(&orphan.check, now);
            }
        }
    }

    /// The best block has changed. `mined` are the transactions of the blocks that joined, or nothing
    /// if others have left. Then what was refused can be good.
    pub fn new_tip(&mut self, mined: &[Hash32], now: Now) {
        if mined.is_empty() {
            self.refused.clear();
        }
        for wtxid in mined {
            // Others may still announce it.
            self.refused.insert(*wtxid, now.mono);
            self.unwanted(wtxid);
        }
        while let Some(place) = self
            .orphans
            .iter()
            .position(|o| mined.contains(&o.check.wtxid))
        {
            if let Some(orphan) = self.orphans.remove(place) {
                self.refund(&orphan.check, now.mono);
            }
        }
        for orphan in &mut self.orphans {
            orphan.is_ready = true;
        }
        while let Some(place) = self.waiting.iter().position(|c| mined.contains(&c.wtxid)) {
            if let Some(check) = self.take_waiting(place) {
                self.refund(&check, now.mono);
            }
        }
    }

    // ------------------------------------------------------------ announcements

    /// The mempool has a new transaction, from a peer or from the node's own user. It is announced to
    /// every peer that does not know it. This must be all that happens, whoever it is from, or a peer
    /// could see which ones this node has made.
    pub fn accepted(&mut self, wtxid: &Hash32, txid: &Hash32) {
        self.unwanted(wtxid);
        self.untold.insert(*wtxid, ());
        for orphan in &mut self.orphans {
            orphan.is_ready |= orphan.check.parents.contains(txid);
        }
        for peer in self.peers.values_mut() {
            if peer.takes && !peer.known.contains(wtxid) {
                peer.add_to_queue(*wtxid);
            }
        }
    }

    /// A `feefilter` has come.
    pub fn filter(&mut self, id: PeerId, rate: u64) {
        if let Some(peer) = self.peers.get_mut(&id) {
            peer.filter = rate;
        }
    }

    /// Whether this peer may have a transaction that it asks for, and whether it is for the first
    /// time. `None` if the node has not announced it on this connection, or has forgotten that.
    pub fn serve(&mut self, id: PeerId, wtxid: &Hash32) -> Option<bool> {
        let known = self.peers.get_mut(&id)?.known.notes.get_mut(wtxid)?;
        match *known {
            Known::Announced => {
                *known = Known::Sent;
                Some(true)
            }
            Known::Sent => Some(false),
            Known::Theirs | Known::Delivered => None,
        }
    }

    /// Takes the steps that are due.
    pub fn go_on(&mut self, pool: &Pool, now: Now) {
        let mono = now.mono;
        self.drop_orphans(mono);
        let ids: Vec<_> = self.peers.keys().copied().collect();
        for id in ids {
            self.ask_from(id, pool, mono);
        }
        let wanted = step_from(pool.wanted(now.unix));
        while self.refused.expires(|since| mono >= *since + REFUSED_FOR) {}
        let inbound_is_due = mono >= self.announce_inbound_at;
        if inbound_is_due {
            self.announce_inbound_at = mono + random_delay(&mut self.rng, DELAY_INBOUND);
            self.untold.clear();
        }
        let inbound_window = match inbound_is_due && mono >= self.inbound_round.at {
            true => self.inbound_round.next(pool, mono),
            false => Vec::new(),
        };
        let mut rates = Rates::default();
        for (id, peer) in &mut self.peers {
            if peer.gives && self.is_ready && peer.has_to_hear(wanted, mono) {
                peer.told = Some((wanted, mono));
                self.out.push(Action::Send(*id, Message::FeeFilter(wanted)));
            }
            let is_due = match peer.sender.is_outbound() {
                true => mono >= peer.announce_at,
                false => inbound_is_due,
            };
            if !is_due {
                continue;
            }
            peer.announce_at = mono + random_delay(&mut self.rng, DELAY_OUTBOUND);
            let news = peer.take_announcements(pool, &mut rates);
            let is_outbound = peer.sender.is_outbound();
            let again = if is_outbound && peer.takes && mono >= peer.round.at {
                let window = peer.round.next(pool, mono);
                peer.take_again(&window, pool, &mut rates, &news)
            } else if !is_outbound && peer.takes {
                peer.take_again(&inbound_window, pool, &mut rates, &news)
            } else {
                Vec::new()
            };
            // A peer asks for the newest message first.
            for wtxids in [again, news] {
                if !wtxids.is_empty() {
                    let wtxids = by_chance(wtxids, pool, &mut peer.chance);
                    self.out.push(Action::Send(*id, Message::TxInv(wtxids)));
                }
            }
        }
    }
}

impl Peer {
    fn add_to_queue(&mut self, wtxid: Hash32) {
        if self.queue.len() >= MAX_KNOWN {
            self.queue.pop_front();
        }
        self.queue.push_back(wtxid);
    }

    /// Whether it needs a `feefilter` with this rate now.
    fn has_to_hear(&self, rate: u64, now: Duration) -> bool {
        self.told.is_none_or(|(told, at)| {
            let has_risen = u128::from(rate) * 3 >= u128::from(told) * 4;
            has_risen || rate != told && now >= at + FILTER_AGAIN
        })
    }

    /// Takes one message from the front of the queue, without what has left the mempool, what the
    /// peer knows, and what is below its filter. One message at a time, so that [`Relay::unsent`] can
    /// put it back in its place.
    ///
    /// Parents come first, and otherwise the order says nothing. The order in which they arrived would
    /// tell the peer when each one did, by those that it has sent itself, whatever the delay is.
    fn take_announcements(&mut self, pool: &Pool, rates: &mut Rates) -> Vec<Hash32> {
        let mut chosen = Vec::new();
        while let Some(wtxid) = self.queue.front() {
            let mut family = Vec::new();
            if self.with_parents(pool, rates, wtxid, &mut family) {
                if chosen.len() + family.len() > MAX_TXINV_IDS {
                    break;
                }
                for id in family {
                    let is_parent = id != *wtxid;
                    let note = match is_parent {
                        true => Known::Sent,
                        false => Known::Announced,
                    };
                    self.known.insert(id, note);
                    chosen.push(id);
                }
            }
            self.queue.pop_front();
        }
        in_order(chosen, pool)
    }

    /// Adds a transaction to `found` unless the peer knows it, and before it each waiting parent that
    /// the peer may not know: it came later than the parent, or C17 has pushed out the note. Without
    /// the parent it could not use the child, and it cannot ask for it. `false` if one of them has
    /// left the mempool or is below the filter.
    fn with_parents(
        &self,
        pool: &Pool,
        rates: &mut Rates,
        wtxid: &Hash32,
        found: &mut Vec<Hash32>,
    ) -> bool {
        if self.known.contains(wtxid) || found.contains(wtxid) {
            return true;
        }
        let payment = pool.by_wtxid(wtxid);
        let Some(payment) = payment.filter(|tx| rates.reaches(pool, tx, self.filter)) else {
            return false;
        };
        if !waiting_parents(pool, payment).all(|id| self.with_parents(pool, rates, &id, found)) {
            return false;
        }
        found.push(*wtxid);
        true
    }

    /// Which of these the peer hears of again: all except `news` and what its filter holds back. That
    /// it has announced one itself does not show that it still has it.
    fn take_again(
        &mut self,
        window: &[Hash32],
        pool: &Pool,
        rates: &mut Rates,
        news: &[Hash32],
    ) -> Vec<Hash32> {
        let news: HashSet<_> = news.iter().collect();
        let mut chosen = Vec::new();
        let mut held = HashSet::new();
        for wtxid in window {
            if news.contains(wtxid) {
                continue;
            }
            // Parents come first here, and without one of them the peer cannot use the child.
            let payment = pool.by_wtxid(wtxid);
            let payment = payment.filter(|tx| rates.reaches(pool, tx, self.filter));
            let is_held = |payment| waiting_parents(pool, payment).any(|id| held.contains(&id));
            if payment.is_none_or(is_held) {
                held.insert(*wtxid);
            } else {
                chosen.push(*wtxid);
            }
        }
        for wtxid in &chosen {
            match self.known.notes.get_mut(wtxid) {
                Some(Known::Announced) => {}
                Some(note) => *note = Known::Sent,
                None => self.known.insert(*wtxid, Known::Sent),
            }
        }
        chosen
    }
}

impl Round {
    fn new(at: Duration) -> Self {
        Round { at, before: None }
    }

    /// The next part of what waits, with all parents, and parents first. Otherwise the order says
    /// nothing.
    fn next(&mut self, pool: &Pool, now: Duration) -> Vec<Hash32> {
        self.at = now + AGAIN;
        let waiting = pool.arrivals(None);
        // The mempool has numbered them anew after a reorganization, or the old ones have gone.
        if waiting
            .first()
            .is_none_or(|(first, _)| self.before <= Some(*first))
        {
            self.before = None;
        }
        let mut found = HashSet::new();
        let mut last = None;
        for (number, payment) in waiting.into_iter().rev() {
            if self.before.is_some_and(|before| number >= before) {
                continue;
            }
            let mut family = Vec::new();
            add_family(pool, payment, &found, &mut family);
            if found.len() + family.len() > MAX_TXINV_IDS {
                self.before = last;
                return in_order(found, pool);
            }
            found.extend(family);
            last = Some(number);
        }
        self.before = None;
        in_order(found, pool)
    }
}

/// In an order by chance, except that parents come before their children. `wtxids` has parents first
/// already. A peer asks for the first ones first, and may have no budget left for the rest. In the
/// order of the IDs, somebody could sign until theirs are low, a child would come after everything
/// without a parent, and all peers would leave out the same ones.
///
/// A child waits for its parents. If it pulled them to the front instead, somebody who sends rows of
/// payments would get most of the first places.
fn by_chance(wtxids: Vec<Hash32>, pool: &Pool, state: &mut u64) -> Vec<Hash32> {
    // SplitMix64, because a hash for each ID would take 0.1 s for all peers.
    let mut places: Vec<_> = (0..wtxids.len()).collect();
    for last in (1..places.len()).rev() {
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = (*state ^ (*state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^= mixed >> 31;
        places.swap(last, (mixed % (last as u64 + 1)) as usize);
    }
    let mut place_of = HashMap::with_capacity(wtxids.len());
    let mut found = Vec::with_capacity(wtxids.len());
    for (n, (wtxid, place)) in wtxids.into_iter().zip(places).enumerate() {
        let payment = pool.by_wtxid(&wtxid).into_iter();
        let parents = payment.flat_map(|payment| waiting_parents(pool, payment));
        let after = parents.filter_map(|id| place_of.get(&id).copied()).max();
        let place = after.map_or(place, |after: usize| after.max(place));
        place_of.insert(wtxid, place);
        found.push((place, n, wtxid));
    }
    found.sort_unstable();
    found.into_iter().map(|(_, _, wtxid)| wtxid).collect()
}

/// Parents first, and then by ID.
fn in_order(wtxids: impl IntoIterator<Item = Hash32>, pool: &Pool) -> Vec<Hash32> {
    let mut wtxids: Vec<_> = wtxids.into_iter().collect();
    wtxids.sort_by_cached_key(|wtxid| (generation(pool, wtxid), *wtxid));
    wtxids
}

/// The chunks that decide who hears of a payment. It takes a while to find one, and every peer can
/// have another filter.
#[derive(Default)]
struct Rates(HashMap<Hash32, Option<OwnChunk>>);

impl Rates {
    fn reaches(&mut self, pool: &Pool, payment: &Payment, filter: u64) -> bool {
        let chunk = self.0.entry(payment.txid);
        let chunk = chunk.or_insert_with(|| pool.own_chunk(&payment.txid));
        chunk.is_some_and(|chunk| chunk.reaches(filter))
    }
}

/// Adds a transaction and all that it depends on, unless they are in `found`.
fn add_family(pool: &Pool, payment: &Payment, found: &HashSet<Hash32>, family: &mut Vec<Hash32>) {
    if found.contains(&payment.wtxid) || family.contains(&payment.wtxid) {
        return;
    }
    family.push(payment.wtxid);
    for parent in waiting_parents(pool, payment) {
        if let Some(parent) = pool.by_wtxid(&parent) {
            add_family(pool, parent, found, family);
        }
    }
}

/// How many waiting transactions there are above this one, on the longest way.
fn generation(pool: &Pool, wtxid: &Hash32) -> usize {
    let payment = pool.by_wtxid(wtxid).into_iter();
    let parents = payment.flat_map(|payment| waiting_parents(pool, payment));
    let above = parents.map(|id| 1 + generation(pool, &id)).max();
    above.unwrap_or(0)
}

/// The `wtxid` of each waiting transaction that `payment` spends outputs of.
fn waiting_parents<'a>(pool: &'a Pool, payment: &'a Payment) -> impl Iterator<Item = Hash32> + 'a {
    let parents = payment.spends.iter();
    parents.filter_map(|coin| Some(pool.get(&coin.txid)?.wtxid))
}
