//! Header sync (`docs/p2p-wire.md` §7): which peer to ask for headers, when to store them, and what
//! to tell others (limits C11, C20, C22, G11 to G13, G21 and G24).
//!
//! Checking proof of work does not make stored headers expensive, because a false chain can lower
//! its own difficulty. So a header is stored only on a chain with enough work, and until a peer has
//! shown that much, the node keeps one ID for each answer and asks for the headers again.
//!
//! Nothing here opens a socket or reads a clock. Each call returns the messages to send. The
//! caller passes on what happens to the connections, and calls [`HeaderSync::tick`] about once a
//! second.

use super::budget::Payer;
use super::finder::Now;
use super::frame::deadline;
use super::headers::{link, ChainEnd, HeaderRules, HeaderTree};
use super::message::{GetHeaders, Headers, Message, MAX_ANNOUNCED_HEADERS, MAX_HEADERS};
use super::network::{Hash, Verdict};
use super::peers::{Check, Group, Outbound, PeerId};
use crate::error::StoreError;
use core_types::chainwork::ChainWork;
use core_types::codec::{block_id, BlockHeader, HEADER_BYTES};
use core_types::Hash32;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::time::Duration;

/// Syncs in progress (G11). At most one of them is with an inbound peer.
pub const MAX_SYNCS: usize = 2;
/// How often the slower of two syncs may be replaced, and a second one started.
pub const REVIEW_EVERY: Duration = Duration::from_secs(600);
/// The part of C11 that does not depend on the length of the chain.
const SYNC_TIME: Duration = Duration::from_secs(600);
/// How long a peer whose sync failed gets no `getheaders` (C22).
pub const FAILED_FOR: Duration = Duration::from_secs(600);
/// Failed syncs with inbound peers within [`FAILED_WINDOW`], in all and in one address group (G24).
pub const MAX_FAILED_INBOUND: usize = 6;
pub const MAX_FAILED_PER_GROUP: usize = 2;
pub const FAILED_WINDOW: Duration = Duration::from_secs(3_600);
/// How long a new node waits for its other outbound peers after its first header sync.
pub const ASK_OTHERS_FOR: Duration = Duration::from_secs(60);
/// After this long without an outbound peer the first sync counts as over.
pub const ALONE_FOR: Duration = Duration::from_secs(600);
/// How many seconds a header may be ahead of the local clock (wave 2 §3.4), and how many if it is
/// kept until then (G13).
pub const MAX_FUTURE: u64 = 900;
pub const MAX_DEFERRED_FUTURE: u64 = 7_200;
/// Headers kept until their time comes: from one peer (C20) and in all (G12).
pub const MAX_DEFERRED_PER_PEER: usize = 32;
pub const MAX_DEFERRED: usize = 1_024;
/// IDs of invalid blocks that the node remembers (G14).
pub const MAX_INVALID: usize = 4_096;
/// How often new headers are written to the disk. After a power cut, the node fetches the last ones
/// again.
pub const FLUSH_EVERY: Duration = Duration::from_secs(60);
/// Messages to send, in this order.
pub type Out = Vec<(PeerId, Message)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Purpose {
    /// To find out whether the peer has a better chain.
    Probe,
    /// The next part of a sync.
    Sync,
}

struct Peer {
    outbound: bool,
    /// Whether it is a temporary one, asked what lies beyond the validated blocks. The others are
    /// asked what lies beyond the headers.
    temporary: bool,
    /// How many headers a temporary peer has shown after the first sync, and the work of its chain.
    /// They are not in the tree, see [`HeaderSync::is_check`].
    ahead: Option<(usize, ChainWork)>,
    /// The first ID of the locator it was last asked with.
    asked_from: Hash32,
    /// The header with the most work whose block the peer says it has validated.
    has: Option<Hash32>,
    ip: IpAddr,
    /// The number of the last `getheaders`. If all peers shared one count, each could see when the
    /// node asks somebody else.
    requests: u32,
    /// The purpose of the outstanding `getheaders`.
    asked: Option<Purpose>,
    /// [`HeaderTree::inserted`] at the time of that request.
    asked_at: u64,
    /// What to ask it for when that is possible.
    next: Option<Purpose>,
    /// When its last sync began, as a number that counts syncs. 0 for none.
    turn: u64,
    /// The header with the most work that the peer has shown to know.
    known: Option<Hash32>,
    /// The last block that was pushed to it, so that it needs no announcement.
    pushed: Option<Hash32>,
}

enum Pass {
    /// Check headers and store none. The last ID of each answer is kept.
    First,
    /// Get the headers of the kept IDs again and store them. Holds the number of answers that
    /// matched, and whether the first pass came to the end of the peer's chain.
    Second(usize, bool),
    /// The chain has enough work: store what comes.
    Store,
}

struct Sync {
    peer: PeerId,
    outbound: bool,
    began: Duration,
    /// Where the peer's chain leaves the stored ones. Known after the first answer.
    start: Option<ChainEnd>,
    /// The last header of this pass.
    end: Option<ChainEnd>,
    pass: Pass,
    kept: Vec<Hash32>,
    /// The last stored header this sync builds on, which G21 has to leave alone.
    stored: Hash32,
    /// Work of the best chain it has checked.
    most: ChainWork,
    /// Headers checked since the last review.
    checked: u64,
    /// [`HeaderTree::inserted`] when it began.
    began_at: u64,
    /// Whether an answer was full.
    long: bool,
}

struct Deferred {
    from: PeerId,
    header: BlockHeader,
    /// The chain that ends in it.
    end: ChainEnd,
}

/// Headers of one answer that follow the rules.
struct Checked {
    ok: Vec<(Hash32, ChainWork, BlockHeader)>,
    /// The chain that ends in the last of them.
    end: ChainEnd,
    /// Those after it whose time has not come.
    future: Vec<(BlockHeader, ChainEnd)>,
    /// Whether the peer may have more.
    more: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The first header sync since the start.
    First,
    /// The other outbound peers are asked whether they have a better chain, until this time.
    Asking(Duration),
    Done,
}

/// The invalid blocks that the node remembers (G14), from the oldest.
#[derive(Default)]
struct Invalid {
    ids: HashSet<Hash32>,
    order: VecDeque<Hash32>,
}

impl Invalid {
    fn insert(&mut self, id: Hash32) {
        if self.ids.insert(id) {
            self.order.push_back(id);
            if self.order.len() > MAX_INVALID {
                self.order.pop_front().map(|old| self.ids.remove(&old));
            }
        }
    }
}

/// A peer that block sync can ask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Supplier {
    pub id: PeerId,
    pub outbound: bool,
    /// The last block it says it has validated.
    pub has: Hash32,
}

/// The headers of a node, and its header syncs.
pub struct HeaderSync<R> {
    rules: R,
    hash: Hash,
    tree: HeaderTree,
    peers: BTreeMap<PeerId, Peer>,
    syncs: Vec<Sync>,
    /// The peer of the sync that led last, for a tie.
    leader: Option<PeerId>,
    phase: Phase,
    review_at: Duration,
    turns: u64,
    /// The last stored header of a sync that failed in its second pass.
    resume: Option<Hash32>,
    /// When the last sync with each address failed (C22), outbound and inbound apart. Otherwise an
    /// inbound peer could keep this node from asking an outbound one with the same address. G24 and the rate of new outbound
    /// connections bound its size.
    failed: HashMap<(bool, Payer), Duration>,
    /// Failed syncs with inbound peers, oldest first (G24).
    failed_inbound: VecDeque<(Duration, Group)>,
    /// By timestamp, then in the order they came, which puts parents before children.
    deferred: BTreeMap<(u64, u64), Deferred>,
    deferrals: u64,
    /// Until every block of the chosen chain is connected.
    first_sync: bool,
    /// The first sync has ended, or there was nobody to ask, so that this node answers and
    /// announces.
    serving: bool,
    /// Since when there is no outbound peer.
    alone_since: Option<Duration>,
    invalid: Invalid,
    /// The last block of the chain with the most work of which this node has every block, whether it
    /// has validated them or not.
    received: Hash32,
    /// The last validated block that this node has announced, or chose not to.
    announced: Hash32,
    /// What the last temporary peer has shown: the work of its chain, and its IDs.
    shown: Option<(ChainWork, Vec<Hash32>)>,
    /// The work of such a chain that turned out to be invalid.
    dismissed: Option<ChainWork>,
    /// When to write the headers to the disk.
    flush_at: Duration,
    out: Out,
}

impl<R: HeaderRules> HeaderSync<R> {
    /// `hash` must be the one that `tree` was opened with.
    pub fn new(tree: HeaderTree, rules: R, hash: Hash, now: Now) -> Self {
        let start = tree.genesis().id;
        HeaderSync {
            rules,
            hash,
            tree,
            peers: BTreeMap::new(),
            syncs: Vec::new(),
            leader: None,
            phase: Phase::First,
            review_at: now.mono,
            turns: 0,
            resume: None,
            failed: HashMap::new(),
            failed_inbound: VecDeque::new(),
            deferred: BTreeMap::new(),
            deferrals: 0,
            first_sync: true,
            serving: false,
            alone_since: Some(now.mono),
            invalid: Invalid::default(),
            received: start,
            announced: start,
            shown: None,
            dismissed: None,
            flush_at: now.mono + FLUSH_EVERY,
            out: Vec::new(),
        }
    }

    pub fn tree(&self) -> &HeaderTree {
        &self.tree
    }

    /// Whether the node knows enough chains to choose one and request its blocks (§8).
    pub fn is_ready(&self) -> bool {
        self.phase == Phase::Done
    }

    /// Syncs in progress.
    pub fn syncs(&self) -> usize {
        self.syncs.len()
    }

    /// Headers that wait for their time.
    pub fn deferred(&self) -> usize {
        self.deferred.len()
    }

    /// Stores the header of a block of this node's own, from its archive or its miner. Returns
    /// whether it is stored now. It needs no threshold.
    pub fn add_own(&mut self, header: BlockHeader) -> bool {
        self.add_own_chain(vec![header])
    }

    /// The same for many headers that follow each other, much faster. Returns whether the last one is
    /// stored now.
    pub fn add_own_chain(&mut self, headers: Vec<BlockHeader>) -> bool {
        self.add_chain(headers, false)
    }

    /// `in_sync` is that of [`HeaderSync::store`].
    fn add_chain(&mut self, headers: Vec<BlockHeader>, in_sync: bool) -> bool {
        let mut end: Option<ChainEnd> = None;
        let (mut ids, mut new) = (Vec::with_capacity(headers.len()), Vec::new());
        for header in headers {
            let id = block_id(&self.hash, &header);
            ids.push(id);
            if end.is_none() && self.tree.contains(&id) {
                continue;
            }
            let Some(parent) = end.take().or_else(|| self.tree.end(&header.prev_hash)) else {
                return false;
            };
            let Some(work) = self.rules.chain_work(&parent, &header) else {
                return false;
            };
            end.insert(parent).push(link(id, &header), work);
            new.push((id, work, header));
        }
        self.store(new, in_sync);
        ids.iter().for_each(|id| self.tree.set_block(id));
        ids.last().is_none_or(|id| self.tree.contains(id))
    }

    /// The node has fully validated the chain up to this header, and it is the best one. Announces
    /// it once the first sync has ended. Returns the new height, or `None` if the header is not
    /// stored.
    pub fn activate(&mut self, id: Hash32) -> Option<(u64, Out)> {
        let height = self.connect(id)?;
        self.announce();
        Some((height, self.take_out()))
    }

    /// Stores the headers of validated blocks that follow each other, at a start. They stay whatever
    /// else is stored. Returns whether the last one is stored now.
    pub(super) fn load(&mut self, headers: Vec<BlockHeader>) -> bool {
        let last = headers.last().map(|h| block_id(&self.hash, h));
        self.add_chain(headers, true) && last.is_none_or(|id| self.tree.activate(id).is_some())
    }

    /// The last block that this node has validated, at a start. The block store has no others that
    /// are known here. Returns whether its header is stored.
    pub(super) fn start_at(&mut self, id: Hash32) -> bool {
        self.received = id;
        self.announced = id;
        self.tree.activate_first(id).is_some()
    }

    /// Like [`HeaderSync::activate`], but announces nothing. For a node that is catching up.
    pub fn connect(&mut self, id: Hash32) -> Option<u64> {
        self.tree.activate(id)
    }

    /// Puts the announcements of the validated blocks since the last call into the next [`Out`].
    pub fn announce(&mut self) {
        let tip = self.tree.active();
        let before = std::mem::replace(&mut self.announced, tip);
        if !self.serving || before == tip {
            return;
        }
        let headers = self.tree.new_since(&before, MAX_ANNOUNCED_HEADERS);
        for (peer, state) in &self.peers {
            if !self.lacks_block(*peer, state, &tip) {
                continue;
            }
            let announcement = Headers {
                request_id: 0,
                headers: headers.clone(),
            };
            self.out.push((*peer, Message::Headers(announcement)));
        }
    }

    /// Whether to tell the peer of this block.
    fn lacks_block(&self, id: PeerId, peer: &Peer, block: &Hash32) -> bool {
        let knows = |k: Hash32| self.tree.is_before(block, &k);
        !peer.known.is_some_and(knows) && peer.pushed != Some(*block) && !self.is_check(id)
    }

    /// Which of these peers a new block can be pushed to. They get no announcement of it later.
    pub fn push(&mut self, block: &Hash32, to: impl Iterator<Item = PeerId>) -> Vec<PeerId> {
        if !self.serving {
            return Vec::new();
        }
        let mut chosen = Vec::new();
        for id in to {
            let peer = self.peers.get(&id);
            if peer.is_some_and(|peer| self.lacks_block(id, peer, block)) {
                chosen.push(id);
            }
        }
        for id in &chosen {
            if let Some(peer) = self.peers.get_mut(id) {
                peer.pushed = Some(*block);
            }
        }
        chosen
    }

    /// Takes the messages that wait to be sent.
    pub fn take_out(&mut self) -> Out {
        let out = std::mem::take(&mut self.out);
        // What the tree says after a failure is no base for a question to a peer.
        if self.failure().is_some() {
            return Vec::new();
        }
        out
    }

    /// The error of the disk that stopped header sync, see [`HeaderTree`]. From then on it sends
    /// nothing and blames nobody. The node has to open the headers again.
    pub fn failure(&self) -> Option<&StoreError> {
        self.tree.failure()
    }

    /// Writes the headers to the disk and closes their database, see [`HeaderTree::close`].
    pub(super) fn close(&mut self) {
        self.tree.close();
    }

    /// The block with this ID is invalid, and so are all that build on it. The headers are
    /// forgotten, and a peer that sends one of them again breaks a rule. Returns this ID and those of
    /// `asked` that are forgotten now. All of them can be far too many to list.
    pub fn mark_invalid(
        &mut self,
        id: Hash32,
        asked: impl IntoIterator<Item = Hash32>,
    ) -> HashSet<Hash32> {
        self.invalid.insert(id);
        let syncs = self.syncs.iter().flat_map(|sync| {
            let end = sync.end.as_ref().map(|end| end.tip().id);
            [Some(sync.stored), end]
        });
        let of_peers = self.peers.values().flat_map(|peer| [peer.known, peer.has]);
        let own = syncs
            .chain(of_peers)
            .chain([self.resume, Some(self.received)]);
        let mut gone: HashSet<_> = own.flatten().chain(asked).collect();
        gone.retain(|id| self.tree.contains(id));
        self.tree.remove_branch(&id, &self.rules);
        gone.retain(|id| !self.tree.contains(id));
        gone.insert(id);
        self.syncs.retain(|sync| {
            let end = sync.end.as_ref().map(|end| end.tip().id);
            !gone.contains(&sync.stored) && end.is_none_or(|end| !gone.contains(&end))
        });
        for peer in self.peers.values_mut() {
            peer.known.take_if(|id| gone.contains(id));
            peer.has.take_if(|id| gone.contains(id));
        }
        self.resume.take_if(|id| gone.contains(id));
        if gone.contains(&self.received) {
            self.received = self.tree.active();
        }
        // The lasting peers did right not to pass it on.
        let shown = self.shown.take_if(|(_, ids)| ids.contains(&id));
        self.dismissed = shown.map(|(work, _)| work).or(self.dismissed);
        gone
    }

    /// Whether this block was found invalid.
    pub fn is_invalid(&self, id: &Hash32) -> bool {
        self.invalid.ids.contains(id)
    }

    /// The node has every block of the chain that ends in this one.
    pub fn set_received(&mut self, id: Hash32) {
        self.received = id;
    }

    /// The peers that can be asked for blocks. A temporary one never is: hostile peers must not
    /// notice it, and it may be hostile itself.
    pub fn suppliers(&self) -> Vec<Supplier> {
        let full = self.peers.iter().filter(|(_, p)| !p.temporary);
        full.filter_map(|(id, p)| {
            Some(Supplier {
                id: *id,
                outbound: p.outbound,
                has: p.has?,
            })
        })
        .collect()
    }

    /// Whether a chain that ends in stored header `a` has more work than one that ends in `b`.
    pub fn is_better(&self, a: &Hash32, b: &Hash32) -> bool {
        match (self.tree.work(a), self.tree.work(b)) {
            (Some(a), Some(b)) => self.rules.outworks(&a, &b),
            _ => false,
        }
    }

    /// The block store turned out not to have this block.
    pub fn block_is_gone(&mut self, id: &Hash32) {
        self.tree.unset_block(id);
    }

    /// The block store has the block of this header, on whatever branch.
    pub fn block_is_stored(&mut self, id: &Hash32) {
        self.tree.set_block(id);
    }

    /// Whether the first sync goes on.
    pub fn is_first_sync(&self) -> bool {
        self.first_sync
    }

    /// The first sync has ended: every block of the chosen chain is connected.
    pub fn first_sync_done(&mut self) {
        self.first_sync = false;
        self.start_serving();
        // A node that starts with a recent chain asks all its outbound peers at once.
        if self.phase == Phase::First && self.syncs.is_empty() {
            self.phase = Phase::Done;
        }
    }

    /// From now on this node answers and announces. Announces its last block, because it may have
    /// made it or got it since it caught up.
    fn start_serving(&mut self) {
        if std::mem::replace(&mut self.serving, true) {
            return;
        }
        let tip = self.tree.active();
        let header = self.tree.header(&tip);
        if let Some(header) = header.filter(|_| tip != self.tree.genesis().id) {
            self.announced = header.prev_hash;
            self.announce();
        }
    }

    /// Announces the last block to one outbound peer. To that peer this node is an inbound one, so
    /// it does not ask what this node has.
    fn show_tip(&mut self, id: PeerId) {
        let tip = self.tree.active();
        let is_temporary = self.peers.get(&id).is_none_or(|peer| peer.temporary);
        if !self.serving || is_temporary || tip == self.tree.genesis().id {
            return;
        }
        if let Some(header) = self.tree.header(&tip) {
            let announcement = Headers {
                request_id: 0,
                headers: vec![header],
            };
            self.out.push((id, Message::Headers(announcement)));
        }
    }

    // ------------------------------------------------------------ connections

    /// A handshake is done.
    pub fn connected(&mut self, id: PeerId, kind: Option<Outbound>, ip: IpAddr, now: Now) -> Out {
        let outbound = kind.is_some();
        let peer = Peer {
            outbound,
            temporary: kind == Some(Outbound::Temporary),
            ahead: None,
            asked_from: self.tree.genesis().id,
            has: None,
            ip,
            requests: 0,
            asked: None,
            asked_at: 0,
            // An inbound peer announces its blocks.
            next: outbound.then_some(Purpose::Probe),
            turn: 0,
            known: None,
            pushed: None,
        };
        self.peers.insert(id, peer);
        if outbound {
            self.alone_since = None;
            self.show_tip(id);
        }
        self.go_on(now)
    }

    /// This temporary peer is a full one from now on. What it has shown is no secret any more, so it
    /// is asked again like the others.
    pub fn keep(&mut self, id: PeerId, now: Now) -> Out {
        if let Some(peer) = self.peers.get_mut(&id) {
            peer.temporary = false;
            peer.next = Some(Purpose::Probe);
        }
        self.go_on(now)
    }

    /// Whether this peer only shows whether the others hide blocks.
    ///
    /// Those must not notice, or they would pass the blocks on just in time. Every peer can find out
    /// what this node takes for the best header, and later which blocks it requests. So nothing that
    /// this peer sends is stored.
    fn is_check(&self, id: PeerId) -> bool {
        !self.first_sync && self.peers.get(&id).is_some_and(|p| p.temporary)
    }

    pub fn closed(&mut self, id: PeerId, now: Now) -> Out {
        // An inbound peer could otherwise leave just before its sync fails, and come back. An
        // address that this node dialled has to wait before the next attempt anyway.
        if self.syncs.iter().any(|s| s.peer == id && !s.outbound) {
            self.note_failure(id, now);
        }
        self.end_sync(id);
        self.peers.remove(&id);
        if !self.peers.values().any(|p| p.outbound) {
            self.alone_since.get_or_insert(now.mono);
        }
        self.go_on(now)
    }

    /// A `getheaders` of this node could not be sent.
    pub fn unsent(&mut self, id: PeerId) {
        self.end_sync(id);
        if let Some(peer) = self.peers.get_mut(&id) {
            peer.next = peer.asked.take().or(peer.next);
        }
    }

    pub fn tick(&mut self, now: Now) -> Out {
        if now.mono >= self.flush_at {
            self.flush_at = now.mono + FLUSH_EVERY;
            self.tree.flush();
        }
        self.release_deferred(now);
        self.failed.retain(|_, at| now.mono < *at + FAILED_FOR);
        while self
            .failed_inbound
            .front()
            .is_some_and(|(at, _)| now.mono >= *at + FAILED_WINDOW)
        {
            self.failed_inbound.pop_front();
        }
        if self.is_alone(now) {
            // Otherwise the first nodes of a network would wait for each other.
            self.start_serving();
        }
        let bytes = self
            .height_bound(now)
            .saturating_mul(2 * HEADER_BYTES as u64);
        let most = SYNC_TIME + deadline(bytes);
        let late = self.syncs.iter().filter(|s| now.mono > s.began + most);
        for id in late.map(|s| s.peer).collect::<Vec<_>>() {
            self.fail(id, now);
        }
        if !self.syncs.is_empty() && now.mono >= self.review_at {
            self.review(now);
        }
        self.go_on(now)
    }

    fn is_alone(&self, now: Now) -> bool {
        self.alone_since
            .is_some_and(|at| now.mono >= at + ALONE_FOR)
    }

    // ------------------------------------------------------------ serving

    /// The IDs of the headers that answer a `getheaders`, or `None` if the peer has to be
    /// disconnected, because it knows no block of this node, not even genesis.
    pub fn answer(&mut self, id: PeerId, request: &GetHeaders) -> Option<Vec<Hash32>> {
        let max = if self.serving { MAX_HEADERS } else { 0 };
        let ids = self.tree.after(&request.locator, &request.stop_id, max);
        if self.failure().is_some() {
            return Some(Vec::new());
        }
        let ids = ids?;
        if let Some(first) = request.locator.first() {
            self.shown(id, *first);
        }
        Some(ids)
    }

    /// The peer says that it has validated the chain up to this header.
    fn validated(&mut self, id: PeerId, header: Hash32) {
        let before = self.peers.get(&id).and_then(|p| p.has);
        if self.tree.contains(&header) && before.is_none_or(|b| !self.is_better(&b, &header)) {
            if let Some(peer) = self.peers.get_mut(&id) {
                peer.has = Some(header);
            }
        }
    }

    fn shown(&mut self, id: PeerId, header: Hash32) {
        let (Some(work), Some(peer)) = (self.tree.work(&header), self.peers.get_mut(&id)) else {
            return;
        };
        let before = peer.known.and_then(|known| self.tree.work(&known));
        if before.is_none_or(|before| !self.rules.outworks(&before, &work)) {
            peer.known = Some(header);
        }
    }

    /// Whether the peer has answered all that this node wants to ask it about its headers.
    pub fn has_told_all(&self, id: PeerId) -> bool {
        let peer = self.peers.get(&id);
        let is_done = peer.is_some_and(|p| p.asked.is_none() && p.next.is_none());
        is_done && self.syncs.iter().all(|s| s.peer != id)
    }

    /// How the chain of this peer compares with the validated blocks, as far as it is known.
    pub fn compare(&self, id: PeerId) -> Check {
        let Some(peer) = self.peers.get(&id) else {
            return Check::Waiting;
        };
        if self.syncs.iter().any(|s| s.peer == id) {
            return Check::Syncing;
        }
        let known = || {
            let known = peer.known?;
            let blocks = self.tree.count_beyond_active(&known) as usize;
            Some((blocks, self.tree.work(&known)?))
        };
        let ahead = peer.ahead.or_else(known);
        if let Some((blocks, work)) = ahead.filter(|(_, work)| self.lacks(work)) {
            return Check::Ahead(blocks, work);
        }
        if peer.asked.is_some() || peer.next.is_some() || self.failure().is_some() {
            Check::Waiting
        } else {
            Check::Nothing
        }
    }

    /// Whether a chain with this work has more than the blocks that this node has. Those that wait to
    /// be checked count. A chain that a temporary peer has shown is not missing if it is invalid.
    pub fn lacks(&self, work: &ChainWork) -> bool {
        let has = |id| {
            let known = self.tree.work(&id);
            known.is_some_and(|known| !self.rules.outworks(work, &known))
        };
        let is_lacking = !has(self.tree.active()) && !has(self.received);
        self.dismissed != Some(*work) && is_lacking && self.failure().is_none()
    }

    // ------------------------------------------------------------ receiving

    /// Handles a `headers` message, which the connection has matched with its request.
    pub fn headers(&mut self, id: PeerId, message: Headers, now: Now) -> (Verdict, Out) {
        self.release_deferred(now);
        let last = message.headers.last().map(|h| block_id(&self.hash, h));
        let is_answer = message.request_id != 0;
        let verdict = if message.request_id == 0 {
            self.announced(id, message.headers, now)
        } else {
            let asked = self.peers.get_mut(&id).and_then(|p| p.asked.take());
            match asked {
                Some(Purpose::Sync) => self.synced(id, message.headers, now),
                Some(Purpose::Probe) => self.probed(id, message.headers, now),
                None => Some(Verdict::Keep),
            }
        };
        // An answer without headers says that the peer has no more than it was asked from, or that it
        // is still in its first sync. Then it will say so when it is asked for a block.
        let from = self.peers.get(&id).map(|p| p.asked_from);
        if let Some(last) = last.or(from.filter(|_| is_answer)) {
            self.validated(id, last);
        }
        if let Some(last) = last {
            self.shown(id, last);
        }
        if self.failure().is_some() {
            // The peer is not to blame for what this node cannot read.
            return (Verdict::Keep, self.take_out());
        }
        let verdict = verdict.unwrap_or_else(|| {
            // Also in the answer to a probe, or the peer could connect again and repeat it.
            if self.end_sync(id).is_some() || is_answer {
                self.note_failure(id, now);
            }
            Verdict::Disconnect
        });
        (verdict, self.go_on(now))
    }

    /// `None` in this and the next functions means that the peer broke a rule.
    fn announced(&mut self, id: PeerId, headers: Vec<BlockHeader>, now: Now) -> Option<Verdict> {
        if self.is_check(id) {
            // Only what it shows first counts.
            return Some(Verdict::Keep);
        }
        let parent = headers.first()?.prev_hash;
        let deferred = || {
            let mut deferred = self.deferred.values();
            let end = deferred.find(|d| d.end.tip().id == parent);
            end.map(|d| d.end.clone())
        };
        let Some(base) = self.tree.end(&parent).or_else(deferred) else {
            if let Some(peer) = self.peers.get_mut(&id) {
                peer.next.get_or_insert(Purpose::Probe);
            }
            return Some(Verdict::Keep);
        };
        let checked = self.check(base, headers, now)?;
        if self.is_enough(&checked.end.work) {
            self.store(checked.ok, false);
            self.defer(id, checked.future);
        }
        Some(Verdict::Keep)
    }

    fn probed(&mut self, id: PeerId, headers: Vec<BlockHeader>, now: Now) -> Option<Verdict> {
        let Some(first) = headers.first() else {
            return Some(Verdict::Keep);
        };
        // G21 may have removed it since the request.
        let Some(base) = self.tree.end(&first.prev_hash) else {
            return Some(Verdict::Keep);
        };
        let checked = self.check(base.clone(), headers, now)?;
        if self.is_check(id) {
            let ids = checked.ok.iter().map(|(id, _, _)| *id).collect();
            self.shown = Some((checked.end.work, ids));
            self.dismissed = None;
            self.peers.get_mut(&id)?.ahead = Some((checked.ok.len(), checked.end.work));
            return Some(Verdict::Keep);
        }
        let end = checked.end.clone();
        let enough = self.is_enough(&end.work);
        if !enough && !checked.more {
            self.note_failure(id, now);
            return Some(Verdict::Charge);
        }
        let (count, more) = (checked.ok.len() as u64, checked.more);
        // Otherwise a peer could have the same headers checked again and again for nothing. If they
        // came from another peer since the request, this one did nothing wrong.
        let asked_at = self.peers.get(&id)?.asked_at;
        let last = end.tip().id;
        // Without enough work and without a place, nothing is stored and no sync starts, so nothing
        // else would count it.
        let is_lost = !enough && !self.has_place(id) && !self.tree.contains(&last);
        let useless = is_lost || self.tree.is_older(&last, asked_at);
        if enough {
            self.store(checked.ok, more && self.has_place(id));
            self.defer(id, checked.future);
            // Its last header may be from the future, and then only the ones before it count.
            self.shown(id, last);
        }
        if more && !self.has_place(id) {
            if let Some(peer) = self.peers.get_mut(&id) {
                peer.next = Some(Purpose::Sync);
            }
        } else if more {
            // The answer was the first one of a sync.
            let mut sync = self.new_sync(id, base.tip().id, now)?;
            sync.began_at = asked_at;
            sync.long = true;
            sync.most = end.work;
            sync.checked = count;
            sync.start = Some(base);
            sync.end = Some(end);
            if enough {
                sync.pass = Pass::Store;
                sync.stored = last;
            } else {
                sync.kept.push(last);
            }
            self.syncs.push(sync);
            self.ask_next(id);
            return Some(Verdict::Keep);
        }
        Some(if useless {
            Verdict::Charge
        } else {
            Verdict::Keep
        })
    }

    fn synced(&mut self, id: PeerId, headers: Vec<BlockHeader>, now: Now) -> Option<Verdict> {
        // The sync may have been replaced since the request.
        let Some(at) = self.syncs.iter().position(|s| s.peer == id) else {
            return Some(Verdict::Keep);
        };
        let mut sync = self.syncs.remove(at);
        let step = self.sync_step(&mut sync, headers, now);
        // Otherwise a peer could have the headers that this node has checked again and again.
        let last = sync.end.as_ref().map(|end| end.tip().id);
        let useless = sync.long && last.is_some_and(|id| self.tree.is_older(&id, sync.began_at));
        self.syncs.insert(at, sync);
        match step? {
            Step::Ask => self.ask_next(id),
            Step::Done if !useless => self.finish(id, now),
            Step::Done | Step::Failed => self.fail(id, now),
        }
        Some(Verdict::Keep)
    }

    /// `None` means that the peer broke a rule. `sync` is not in the list during this call.
    fn sync_step(&mut self, sync: &mut Sync, headers: Vec<BlockHeader>, now: Now) -> Option<Step> {
        let base = match (&sync.end, headers.first()) {
            (Some(end), Some(first)) if first.prev_hash != end.tip().id => {
                // The peer has reorganized. It can also answer from genesis then.
                self.remember(sync);
                return Some(Step::Failed);
            }
            (Some(end), _) => end.clone(),
            (None, Some(first)) => match self.tree.end(&first.prev_hash) {
                Some(end) => end,
                None => return Some(Step::Done),
            },
            // It has nothing that this node lacks.
            (None, None) => return Some(Step::Done),
        };
        if sync.start.is_none() {
            sync.start = Some(base.clone());
            sync.stored = base.tip().id;
            // It protects less now if it was to go on from a branch that this peer does not have.
            self.tree.recount();
        }
        let checked = self.check(base, headers, now)?;
        sync.checked += checked.ok.len() as u64;
        sync.long |= checked.more;
        if self.rules.outworks(&checked.end.work, &sync.most) {
            sync.most = checked.end.work;
        }
        let last = checked.end.tip().id;
        let enough = self.is_enough(&checked.end.work);
        match &mut sync.pass {
            Pass::First if enough && !sync.kept.is_empty() => {
                if !checked.ok.is_empty() {
                    sync.kept.push(last);
                }
                sync.pass = Pass::Second(0, !checked.more);
                sync.end = sync.start.clone();
                return Some(Step::Ask);
            }
            Pass::First if !enough => {
                if !checked.more {
                    return Some(Step::Failed);
                }
                sync.kept.push(last);
                sync.end = Some(checked.end);
                return Some(Step::Ask);
            }
            Pass::First => sync.pass = Pass::Store,
            Pass::Second(done, _) => {
                if sync.kept.get(*done) != Some(&last) {
                    self.remember(sync);
                    return Some(Step::Failed);
                }
                *done += 1;
            }
            Pass::Store => {}
        }
        sync.end = Some(checked.end);
        self.store(checked.ok, true);
        sync.stored = last;
        match sync.pass {
            Pass::Second(done, at_end) if done == sync.kept.len() => {
                sync.pass = Pass::Store;
                sync.kept = Vec::new();
                Some(if at_end { Step::Done } else { Step::Ask })
            }
            _ => {
                self.defer(sync.peer, checked.future);
                Some(if checked.more { Step::Ask } else { Step::Done })
            }
        }
    }

    /// The next sync goes on from the headers that this one has stored.
    fn remember(&mut self, sync: &Sync) {
        let start = sync.start.as_ref().map(|s| s.tip().id);
        if start.is_some_and(|start| start != sync.stored) {
            self.resume = Some(sync.stored);
        }
    }

    /// Checks headers that follow each other on top of `base`. `None` if one breaks a rule.
    fn check(&self, base: ChainEnd, headers: Vec<BlockHeader>, now: Now) -> Option<Checked> {
        let bound = self.height_bound(now);
        let mut more = headers.len() == MAX_HEADERS;
        let (mut end, mut tail) = (base.clone(), base);
        let (mut ok, mut future) = (Vec::with_capacity(headers.len()), Vec::new());
        for header in headers {
            if tail.height >= bound {
                return None;
            }
            let work = self.rules.chain_work(&tail, &header)?;
            let id = block_id(&self.hash, &header);
            if self.is_invalid(&id) {
                return None;
            }
            tail.push(link(id, &header), work);
            let time = header.timestamp.get();
            if future.is_empty() && time <= now.unix.saturating_add(MAX_FUTURE) {
                end.clone_from(&tail);
                ok.push((id, work, header));
                continue;
            }
            // What follows cannot have an earlier timestamp.
            more = false;
            let keep = time <= now.unix.saturating_add(MAX_DEFERRED_FUTURE);
            if !keep || future.len() == MAX_DEFERRED_PER_PEER {
                break;
            }
            future.push((header, tail.clone()));
        }
        Some(Checked {
            ok,
            end,
            future,
            more,
        })
    }

    /// The greatest height that anyone can have mined by now.
    fn height_bound(&self, now: Now) -> u64 {
        let time = now.unix.saturating_add(MAX_FUTURE);
        self.rules.height_bound(&self.tree.genesis(), time)
    }

    fn is_enough(&self, work: &ChainWork) -> bool {
        let threshold = self.rules.threshold(self.tree.best_end());
        !self.rules.outworks(&threshold, work)
    }

    /// Stores headers that follow each other. `in_sync` tells whether they belong to a sync that is
    /// not in the list during this call. If not, G21 can end their own branch, and the rest of them
    /// is not stored.
    fn store(&mut self, headers: Vec<(Hash32, ChainWork, BlockHeader)>, in_sync: bool) {
        let syncs: Vec<_> = self.syncs.iter().map(|s| s.stored).collect();
        self.tree.store(headers, &syncs, in_sync, &self.rules);
    }

    // ------------------------------------------------------------ headers from the future

    fn defer(&mut self, from: PeerId, headers: Vec<(BlockHeader, ChainEnd)>) {
        if let Some((first, _)) = headers.first() {
            self.validated(from, first.prev_hash);
        }
        for (header, end) in headers {
            let id = end.tip().id;
            if self.deferred.values().any(|d| d.end.tip().id == id) {
                continue;
            }
            self.deferrals += 1;
            let key = (header.timestamp.get(), self.deferrals);
            self.deferred.insert(key, Deferred { from, header, end });
            let of_peer = self.deferred.iter().filter(|(_, d)| d.from == from);
            let of_peer: Vec<_> = of_peer.map(|(key, _)| *key).collect();
            if of_peer.len() > MAX_DEFERRED_PER_PEER {
                of_peer.last().map(|key| self.deferred.remove(key));
            }
            if self.deferred.len() > MAX_DEFERRED {
                self.deferred.pop_last();
            }
        }
    }

    fn release_deferred(&mut self, now: Now) {
        while let Some(first) = self.deferred.first_entry() {
            if first.key().0 > now.unix.saturating_add(MAX_FUTURE) {
                break;
            }
            let Deferred { from, header, end } = first.remove();
            if self.is_enough(&end.work) {
                self.store(vec![(end.tip().id, end.work, header)], false);
                self.validated(from, end.tip().id);
            }
        }
    }

    // ------------------------------------------------------------ choosing peers

    /// Whether G11 leaves a place for a sync with this peer.
    fn has_place(&self, id: PeerId) -> bool {
        if self.is_check(id) {
            return false;
        }
        let outbound = self.peers.get(&id).is_some_and(|p| p.outbound);
        self.syncs.len() < MAX_SYNCS && (outbound || self.syncs.iter().all(|s| s.outbound))
    }

    /// Whether the peer may get a `getheaders` now (C10, C22, G24).
    fn may_ask(&self, id: PeerId) -> bool {
        let Some(peer) = self.peers.get(&id) else {
            return false;
        };
        let group = Group::of(peer.ip);
        let of_group = self.failed_inbound.iter().filter(|(_, g)| *g == group);
        let inbound_ok = self.failed_inbound.len() < MAX_FAILED_INBOUND
            && of_group.count() < MAX_FAILED_PER_GROUP;
        peer.asked.is_none()
            && !self
                .failed
                .contains_key(&(peer.outbound, Payer::of(peer.ip)))
            && (peer.outbound || inbound_ok)
            && self.syncs.iter().all(|s| s.peer != id)
    }

    /// The peer whose turn it is. An inbound one gets a turn only if no outbound one can.
    fn next_peer(&self, except: Option<PeerId>) -> Option<PeerId> {
        let able = |(id, _): &(&PeerId, &Peer)| {
            Some(**id) != except && self.may_ask(**id) && self.has_place(**id)
        };
        let able = self.peers.iter().filter(able);
        able.min_by_key(|(id, p)| (Reverse(p.outbound), p.turn, **id))
            .map(|(id, _)| *id)
    }

    /// Starts whatever can start now, and returns all messages that wait to be sent.
    fn go_on(&mut self, now: Now) -> Out {
        if self.phase == Phase::First && self.syncs.is_empty() {
            let peer = self.next_peer(None);
            // An inbound peer that has nothing must not end the first header sync of a node that is
            // about to reach its own peers.
            let is_outbound = |id| self.peers.get(&id).is_some_and(|p| p.outbound);
            if let Some(peer) = peer.filter(|id| is_outbound(*id) || self.is_alone(now)) {
                self.start_sync(peer, now);
            }
        }
        if self.phase != Phase::First {
            let waiting = self.peers.iter().filter_map(|(id, p)| Some((*id, p.next?)));
            let mut waiting: Vec<_> = waiting.collect();
            // Outbound peers get a free place first.
            let turn = |id| self.peers.get(&id).map(|p| (Reverse(p.outbound), p.turn));
            waiting.sort_by_key(|(id, _)| turn(*id));
            for (id, purpose) in waiting {
                if !self.may_ask(id) {
                    continue;
                }
                match purpose {
                    Purpose::Sync if self.has_place(id) => self.start_sync(id, now),
                    Purpose::Sync => {}
                    Purpose::Probe => {
                        let tip = if self.peers.get(&id).is_some_and(|p| p.temporary) {
                            // Peers that hide blocks may still pass on their headers.
                            self.tree.active()
                        } else {
                            self.tree.best()
                        };
                        let locator = self.tree.locator(&tip);
                        self.ask(id, Purpose::Probe, locator, [0; 32]);
                    }
                }
            }
        }
        if let Phase::Asking(until) = self.phase {
            // One whose sync was replaced may still owe the answer to its last request.
            let asked = |p: &Peer| {
                let later = p.asked.is_some() && p.next == Some(Purpose::Probe);
                p.outbound && (p.asked == Some(Purpose::Probe) || later)
            };
            if now.mono >= until || !self.peers.values().any(asked) {
                self.phase = Phase::Done;
            }
        }
        self.take_out()
    }

    fn new_sync(&mut self, id: PeerId, stored: Hash32, now: Now) -> Option<Sync> {
        let peer = self.peers.get_mut(&id)?;
        self.turns += 1;
        peer.turn = self.turns;
        peer.next = None;
        if self.syncs.is_empty() {
            self.review_at = now.mono + REVIEW_EVERY;
            self.leader = Some(id);
        }
        Some(Sync {
            peer: id,
            outbound: peer.outbound,
            began: now.mono,
            start: None,
            end: None,
            pass: Pass::First,
            kept: Vec::new(),
            stored,
            most: ChainWork::ZERO,
            checked: 0,
            began_at: self.tree.inserted(),
            long: false,
        })
    }

    fn start_sync(&mut self, id: PeerId, now: Now) {
        let resume = self.resume.take().filter(|id| self.tree.contains(id));
        let tip = resume.unwrap_or_else(|| self.tree.best());
        if let Some(sync) = self.new_sync(id, tip, now) {
            self.syncs.push(sync);
            let locator = self.tree.locator(&tip);
            self.ask(id, Purpose::Sync, locator, [0; 32]);
        }
    }

    /// Asks for the headers after the last ones of a sync.
    fn ask_next(&mut self, id: PeerId) {
        let Some(sync) = self.syncs.iter().find(|s| s.peer == id) else {
            return;
        };
        let end = sync.end.as_ref().map_or(sync.stored, |end| end.tip().id);
        let stop = match sync.pass {
            Pass::Second(done, _) => sync.kept.get(done).copied(),
            _ => None,
        };
        let genesis = self.tree.genesis().id;
        let mut locator = vec![end];
        if end != genesis {
            locator.push(genesis);
        }
        self.ask(id, Purpose::Sync, locator, stop.unwrap_or([0; 32]));
    }

    fn ask(&mut self, id: PeerId, purpose: Purpose, locator: Vec<Hash32>, stop_id: Hash32) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        peer.asked = Some(purpose);
        peer.asked_from = locator.first().copied().unwrap_or(peer.asked_from);
        peer.asked_at = self.tree.inserted();
        peer.next = None;
        peer.requests = peer.requests.checked_add(1).unwrap_or(1);
        let request = GetHeaders {
            request_id: peer.requests,
            locator,
            stop_id,
        };
        self.out.push((id, Message::GetHeaders(request)));
    }

    // ------------------------------------------------------------ the end of a sync

    fn finish(&mut self, id: PeerId, now: Now) {
        let Some(sync) = self.end_sync(id) else {
            return;
        };
        // One that came to its end behind another one says nothing about the best chain.
        let behind = |other: &Sync| self.rules.outworks(&other.most, &sync.most);
        if self.phase == Phase::First && !self.syncs.iter().any(behind) {
            self.phase = Phase::Asking(now.mono + ASK_OTHERS_FOR);
            // Also those whose sync was replaced or failed, as soon as C22 allows it.
            for (other, peer) in &mut self.peers {
                let in_sync = *other == id || self.syncs.iter().any(|s| s.peer == *other);
                if peer.outbound && !in_sync {
                    peer.next.get_or_insert(Purpose::Probe);
                }
            }
        }
    }

    fn fail(&mut self, id: PeerId, now: Now) {
        if self.end_sync(id).is_some() {
            self.note_failure(id, now);
        }
    }

    fn note_failure(&mut self, id: PeerId, now: Now) {
        let Some(peer) = self.peers.get(&id) else {
            return;
        };
        let key = (peer.outbound, Payer::of(peer.ip));
        self.failed.insert(key, now.mono);
        if !peer.outbound {
            let group = Group::of(peer.ip);
            self.failed_inbound.push_back((now.mono, group));
        }
    }

    fn end_sync(&mut self, id: PeerId) -> Option<Sync> {
        let at = self.syncs.iter().position(|s| s.peer == id)?;
        let sync = self.syncs.remove(at);
        if !self.tree.is_before(&sync.stored, &self.tree.best()) {
            self.tree.recount();
        }
        Some(sync)
    }

    /// Every ten minutes: the sync that has checked the most work stays, and the other one only if
    /// it is at least twice as fast. If a place is free, one with another peer starts.
    fn review(&mut self, now: Now) {
        self.review_at = now.mono + REVIEW_EVERY;
        let mut replaced = None;
        if let [a, b] = self.syncs.as_slice() {
            let ahead = |x: &Sync, y: &Sync| self.rules.outworks(&x.most, &y.most);
            let (leader, other) = if ahead(b, a) || !ahead(a, b) && self.leader == Some(b.peer) {
                (b, a)
            } else {
                (a, b)
            };
            self.leader = Some(leader.peer);
            if other.checked < leader.checked.saturating_mul(2) {
                replaced = Some(other.peer);
            }
        }
        if let Some(id) = replaced {
            self.end_sync(id);
        }
        for sync in &mut self.syncs {
            sync.checked = 0;
        }
        if self.syncs.len() < MAX_SYNCS {
            if let Some(id) = self.next_peer(replaced) {
                self.start_sync(id, now);
            }
        }
    }
}

enum Step {
    Ask,
    Done,
    Failed,
}
