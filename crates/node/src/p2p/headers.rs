//! The tree of block headers that this node stores (`docs/p2p-wire.md` §7, limit G21).
//!
//! Every header here passed [`HeaderRules`]. The tree knows two chains: the *best* one, which has
//! the most work of all stored headers, and the *active* one, whose blocks this node has fully
//! validated. Only the active one is served to peers. It also knows which blocks the block store
//! has, and so which are missing.
//!
//! The headers are in a database on disk ([`HeaderStore`]), because a peer can make a new node store
//! millions of them (§7.3).

use crate::chain::{BlockLink, RECENT_ANCESTORS};
use crate::error::StoreError;
use core_types::chainwork::ChainWork;
use core_types::codec::{block_id, BlockHeader};
use core_types::Hash32;
use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::OnceLock;

use super::header_store::{
    ancestor, fork, jump, parent, HeaderStore, Node, Read, Rows, Which, Write,
};
use super::message::MAX_LOCATOR_IDS;
use super::network::Hash;

/// Stored headers that are on neither the best nor the active chain, nor in a sync (G21).
pub const MAX_SIDE_HEADERS: usize = 100_000;
/// How many of them are left after some had to go. Looking for the branch with the least work takes
/// a walk over all headers, so a peer must not be able to cause one with every header it sends.
pub const SIDE_HEADERS_KEPT: usize = 90_000;

/// A new best chain gets into the table of the settled one at once if at most this many headers join
/// or leave. Otherwise that waits for the next [`HeaderTree::flush`] or trim.
const SETTLE_AT_ONCE: u64 = 2_000;

/// Block sync leaves a chain alone that is not the best one and lacks more blocks than this.
const MAX_MISSING: u64 = 4_096;

/// The consensus rules that header sync depends on.
///
/// No implementation may be used outside tests before its rules pass `ARCHITECTURE.md` §8(a), as
/// with [`crate::chain::ChainRules`].
pub trait HeaderRules: Send + Sync + 'static {
    /// Work of the chain that ends in `header`, or `None` if the header breaks a rule on top of
    /// `parent`. The local clock plays no part here.
    fn chain_work(&self, parent: &ChainEnd, header: &BlockHeader) -> Option<ChainWork>;

    /// Whether a chain with work `a` is strictly better than one with work `b`.
    fn outworks(&self, a: &ChainWork, b: &ChainWork) -> bool;

    /// The work a chain needs before its headers are stored, given the best chain:
    /// `max(MIN_CHAIN_WORK, work(best) − 720 × W(target of best))`, not below 0 (§7.1).
    fn threshold(&self, best: &ChainEnd) -> ChainWork;

    /// The greatest height that a chain from this genesis can have reached at a Unix time, if every
    /// header needs a target that somebody can mine: `1 + ⌊(time − genesis time) / 120⌋ + 362,880`
    /// (§7.1).
    fn height_bound(&self, genesis: &BlockLink, time: u64) -> u64;
}

/// The end of a chain: all that the rules need to check the header after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainEnd {
    pub genesis: BlockLink,
    pub height: u64,
    pub work: ChainWork,
    /// The last [`RECENT_ANCESTORS`] headers, or all of them if there are fewer. The oldest comes
    /// first. Never empty.
    recent: Vec<BlockLink>,
}

impl ChainEnd {
    pub fn recent(&self) -> &[BlockLink] {
        &self.recent
    }

    pub fn tip(&self) -> BlockLink {
        self.recent.last().copied().unwrap_or(self.genesis)
    }

    /// Adds a header that the rules accepted, with the work they returned.
    pub fn push(&mut self, link: BlockLink, work: ChainWork) {
        if self.recent.len() == RECENT_ANCESTORS {
            self.recent.remove(0);
        }
        self.recent.push(link);
        self.height += 1;
        self.work = work;
    }
}

pub fn link(id: Hash32, header: &BlockHeader) -> BlockLink {
    BlockLink {
        id,
        parent: header.prev_hash,
        timestamp: header.timestamp.get(),
        n_bits: header.n_bits.get(),
    }
}

/// The first blocks of a chain that the block store does not have, in a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Missing {
    /// Height of the first one.
    pub from: u64,
    pub ids: Vec<Hash32>,
    /// Whether the chain goes on after them.
    pub more: bool,
}

/// What the tree keeps in memory about the tables.
#[derive(Debug, Clone, Copy)]
struct State {
    best: Node,
    /// The last header of [`Which::Settled`].
    settled: Node,
    active: Node,
    /// Stored headers.
    count: usize,
    /// Headers on neither chain, those in a sync included.
    beside: usize,
    /// How many of them there may be before those in a sync are counted again.
    limit: usize,
    /// The number of the next header. No number comes twice while the node runs.
    next: u64,
}

impl State {
    /// Makes the chain that ends in `tip` the best one, for [`Which::Settled`], or the active one.
    fn set(&mut self, t: &impl Rows, which: Which, tip: Node) -> Result<(), StoreError> {
        let (old, other) = match which {
            Which::Settled => (&mut self.best, self.active),
            Which::Active => (&mut self.active, self.best),
        };
        let from_old = fork(t, &tip, old)?.height;
        let from_other = fork(t, &tip, &other)?.height;
        *old = tip;
        // Those that joined may have been in a sync, which raised the limit.
        let joined = tip.height - from_old.max(from_other);
        let limit = self.limit.saturating_sub(joined as usize);
        self.limit = limit.max(MAX_SIDE_HEADERS);
        let on_chains = self.best.height + self.active.height + 1 - from_other;
        self.beside = self.count - on_chains as usize;
        Ok(())
    }
}

/// A header that passed the rules, with its ID and the work of the chain that ends in it.
pub type NewHeader = (Hash32, ChainWork, BlockHeader);

/// The headers are in a database, and only a few facts about them in memory.
///
/// After a storage error the tree changes no more, and each question gets the answer for a header
/// that is not stored. [`HeaderTree::failure`] then tells why, and whoever asks has to look at it
/// before blaming a peer. Only opening the database again helps.
pub struct HeaderTree {
    genesis: BlockLink,
    state: State,
    best_end: ChainEnd,
    /// The headers beside the active chain whose block the block store has.
    side_blocks: HashSet<u64>,
    window: RefCell<Window>,
    /// Whether there are changes that are not on disk.
    is_dirty: bool,
    failure: OnceLock<StoreError>,
    /// `None` once the tree is closed.
    files: Option<Files>,
}

struct Files {
    /// The tables after the last change. Goes before the database.
    read: Read,
    store: HeaderStore,
}

impl HeaderTree {
    /// A tree with the headers that are in the database.
    ///
    /// Its active chain is the one of the last run, which may have ended before the database got
    /// everything. So a node with blocks calls [`super::storage::load_headers`] next.
    pub fn open(store: HeaderStore, genesis: BlockHeader, hash: Hash) -> Result<Self, StoreError> {
        let id = block_id(&hash, &genesis);
        let link = link(id, &genesis);
        store.start(id, &genesis)?;
        let read = store.read()?;
        let mut state = State {
            best: read.best()?,
            settled: read.tip(Which::Settled)?,
            active: read.tip(Which::Active)?,
            count: read.count()?,
            beside: 0,
            limit: MAX_SIDE_HEADERS,
            next: read.last_number()? + 1,
        };
        let active = state.active;
        state.set(&read, Which::Active, active)?;
        Ok(HeaderTree {
            genesis: link,
            state,
            best_end: end_of(&read, link, state.best)?,
            side_blocks: HashSet::new(),
            window: RefCell::default(),
            is_dirty: false,
            failure: OnceLock::new(),
            files: Some(Files { read, store }),
        })
    }

    /// The error that stopped the tree.
    pub fn failure(&self) -> Option<&StoreError> {
        self.failure.get()
    }

    /// Writes all changes so far to the disk. Without this, a power cut takes them back.
    pub fn flush(&mut self) {
        if self.state.settled != self.state.best {
            self.change(settle);
        }
        let files = self.files.as_ref().filter(|_| self.is_dirty);
        if let Some(files) = files.filter(|_| self.failure.get().is_none()) {
            match files.store.flush() {
                Ok(()) => self.is_dirty = false,
                Err(e) => self.fail(e),
            }
        }
    }

    /// Writes all changes to the disk and closes the database, so that it can be opened again while
    /// others still hold this tree. After this the tree answers as after a failure.
    pub fn close(&mut self) {
        self.flush();
        self.fail(StoreError::NeedsReopen);
        self.files = None;
    }

    fn fail(&self, error: StoreError) {
        // The first one tells the most.
        let _ = self.failure.set(error);
    }

    fn look<T>(&self, f: impl FnOnce(&Read) -> Result<T, StoreError>) -> Option<T> {
        if self.failure.get().is_some() {
            return None;
        }
        let files = self.files.as_ref()?;
        f(&files.read).map_err(|e| self.fail(e)).ok()
    }

    fn find(&self, id: &Hash32) -> Option<Node> {
        self.look(|t| t.find(id)).flatten()
    }

    /// Makes a change, as a whole or not at all.
    fn change<T>(
        &mut self,
        f: impl FnOnce(&mut Write<'_>, &mut State) -> Result<T, StoreError>,
    ) -> Option<T> {
        if self.failure.get().is_some() {
            return None;
        }
        let files = self.files.as_mut()?;
        let mut state = self.state;
        let old = self.state.best;
        let change = |t: &mut Write<'_>| {
            let done = f(t, &mut state)?;
            if state.best != old {
                t.set_best(state.best.number)?;
            }
            Ok(done)
        };
        let done = files.store.write(change).and_then(|done| {
            files.read = files.store.read()?;
            if state.best != old {
                self.best_end = end_of(&files.read, self.genesis, state.best)?;
            }
            Ok(done)
        });
        self.is_dirty = true;
        let done = done.map_err(|e| self.fail(e)).ok()?;
        self.state = state;
        Some(done)
    }

    pub fn genesis(&self) -> BlockLink {
        self.genesis
    }

    /// Stored headers, genesis included.
    pub fn count(&self) -> usize {
        self.state.count
    }

    pub fn contains(&self, id: &Hash32) -> bool {
        self.look(|t| t.number(id)).flatten().is_some()
    }

    /// A number that grows with every stored header, for [`HeaderTree::is_older`].
    pub fn inserted(&self) -> u64 {
        self.state.next
    }

    /// Whether this header is stored, and was when [`HeaderTree::inserted`] returned `then`.
    pub fn is_older(&self, id: &Hash32, then: u64) -> bool {
        let number = self.look(|t| t.number(id)).flatten();
        number.is_some_and(|number| number < then)
    }

    pub fn header(&self, id: &Hash32) -> Option<BlockHeader> {
        let header = self.look(|t| t.number(id)?.map(|n| t.header(n)).transpose());
        header.flatten()
    }

    pub fn best(&self) -> Hash32 {
        self.state.best.id
    }

    pub fn best_height(&self) -> u64 {
        self.state.best.height
    }

    /// The ID at this height of the best chain.
    pub fn best_at(&self, height: u64) -> Option<Hash32> {
        let best = self.state.best;
        if height > best.height {
            return None;
        }
        self.look(|t| Ok(ancestor(t, &best, height)?.id))
    }

    pub fn active_height(&self) -> u64 {
        self.state.active.height
    }

    pub fn height(&self, id: &Hash32) -> Option<u64> {
        self.find(id).map(|node| node.height)
    }

    /// Whether this node has validated this block and it is on the best validated chain.
    pub fn is_active(&self, id: &Hash32) -> bool {
        self.find(id).is_some_and(|node| self.is_on_active(&node))
    }

    fn is_on_active(&self, node: &Node) -> bool {
        self.look(|t| t.has(Which::Active, node)).unwrap_or(false)
    }

    /// The last block that this node has validated.
    pub fn active(&self) -> Hash32 {
        self.state.active.id
    }

    /// The last `count` blocks of the validated chain, or fewer.
    pub fn last_active(&self, count: usize) -> Vec<Hash32> {
        let from = (self.active_height() + 1).saturating_sub(count as u64);
        let ids = self.look(|t| ids_from(t, Which::Active, from, count));
        ids.unwrap_or_default()
    }

    /// The work of the chain that ends in a stored header.
    pub fn work(&self, id: &Hash32) -> Option<ChainWork> {
        self.find(id).map(|node| node.work)
    }

    /// How many headers there are from the one after the active chain up to `id`.
    pub fn count_beyond_active(&self, id: &Hash32) -> u64 {
        let count = self.look(|t| {
            let Some(node) = t.find(id)? else {
                return Ok(0);
            };
            Ok(node.height - fork(t, &node, &self.state.active)?.height)
        });
        count.unwrap_or(0)
    }

    /// The chain that ends in a stored header.
    pub fn end(&self, id: &Hash32) -> Option<ChainEnd> {
        let node = self.find(id)?;
        self.look(|t| end_of(t, self.genesis, node))
    }

    pub fn best_end(&self) -> &ChainEnd {
        &self.best_end
    }

    /// Stores one header as [`HeaderTree::store`] does, but without G21. Returns whether it is new.
    pub fn insert(&mut self, header: NewHeader, rules: &impl HeaderRules) -> bool {
        let new = self.change(|t, state| insert(t, state, header, rules));
        new.unwrap_or(false)
    }

    /// Stores headers that passed the rules and follow each other. One that is stored already or has
    /// no stored parent is left out. Applies G21: `syncs` are the last stored headers of the other
    /// syncs in progress, and `in_sync` tells whether these headers belong to one too. If not, G21 can
    /// end their own branch, and the rest of them is not stored.
    pub fn store(
        &mut self,
        headers: Vec<NewHeader>,
        syncs: &[Hash32],
        in_sync: bool,
        rules: &impl HeaderRules,
    ) {
        let gone = self.change(|t, state| {
            let mut gone = Vec::new();
            for header in headers {
                if state.beside >= state.limit {
                    let own = in_sync.then_some(&header.2.prev_hash);
                    let mut tips = HashSet::new();
                    for id in syncs.iter().chain(own) {
                        tips.extend(t.number(id)?);
                    }
                    gone.extend(trim(t, state, tips)?);
                }
                insert(t, state, header, rules)?;
            }
            if state.settled != state.best {
                let fork = fork(t, &state.settled, &state.best)?;
                if state.settled.height + state.best.height - 2 * fork.height <= SETTLE_AT_ONCE {
                    settle(t, state)?;
                }
            }
            Ok(gone)
        });
        for number in gone.unwrap_or_default() {
            self.side_blocks.remove(&number);
        }
    }

    /// This node has fully validated the chain up to this stored header. Returns the new height, or
    /// `None` if the header is not stored.
    pub fn activate(&mut self, id: Hash32) -> Option<u64> {
        let tip = self.find(&id)?;
        let moved = self.change(|t, state| {
            let moved = follow(t, Which::Active, state.active, tip)?;
            state.set(t, Which::Active, tip)?;
            Ok(moved)
        })?;
        for number in &moved.joined {
            self.side_blocks.remove(number);
        }
        self.side_blocks.extend(moved.left);
        Some(tip.height)
    }

    /// The same at a start, when the active chain is that of the last run. The block store may have
    /// lost some of those blocks since, so only the ones up to this header count as stored.
    pub fn activate_first(&mut self, id: Hash32) -> Option<u64> {
        let height = self.activate(id)?;
        self.side_blocks.clear();
        Some(height)
    }

    /// The headers of the active chain that are not on the one that ends in `before`, oldest first. If
    /// there are more than `max`, only the last one.
    pub fn new_since(&self, before: &Hash32, max: usize) -> Vec<BlockHeader> {
        let new = self.look(|t| {
            // Genesis is on every chain. If the old branch is gone, only the last header is sure to be
            // new.
            let mut from = self.active_height();
            if let Some(mut node) = t.find(before)? {
                while !t.has(Which::Active, &node)? {
                    node = parent(t, &node)?;
                }
                if self.active_height() - node.height <= max as u64 {
                    from = node.height + 1;
                }
            }
            let mut headers = Vec::new();
            for height in from..=self.active_height() {
                let number = t.at(Which::Active, height)?;
                headers.extend(number.map(|n| t.header(n)).transpose()?);
            }
            Ok(headers)
        });
        new.unwrap_or_default()
    }

    /// The block store has the block of this header. It then has all earlier ones of the chain too.
    pub fn set_block(&mut self, id: &Hash32) {
        if let Some(node) = self.find(id).filter(|node| !self.is_on_active(node)) {
            self.side_blocks.insert(node.number);
        }
    }

    /// The block store turned out not to have this block.
    pub fn unset_block(&mut self, id: &Hash32) {
        if let Some(node) = self.find(id) {
            self.side_blocks.remove(&node.number);
        }
    }

    pub fn has_block(&self, id: &Hash32) -> bool {
        self.find(id).is_some_and(|node| self.has_block_of(&node))
    }

    fn has_block_of(&self, node: &Node) -> bool {
        self.side_blocks.contains(&node.number) || self.is_on_active(node)
    }

    /// The first `max` blocks that the block store lacks on the chain that ends in `tip`. `None` if
    /// it lacks none, or if this chain is not the best one and lacks more than 4,096.
    pub fn missing(&self, tip: &Hash32, max: usize) -> Option<Missing> {
        let tip = self.find(tip)?;
        let is_best = tip.number == self.state.best.number;
        self.look(|t| {
            let has = |height| {
                let node = ancestor(t, &tip, height)?;
                Ok(self.side_blocks.contains(&node.number) || t.has(Which::Active, &node)?)
            };
            let mut low = 0;
            if ancestor(t, &tip, self.active_height().min(tip.height))?.number
                == self.state.active.number
            {
                low = self.active_height() + 1;
            }
            let from = first_without(low, tip.height + 1, has)?;
            let left = tip.height + 1 - from;
            if left == 0 || !is_best && left > MAX_MISSING {
                return Ok(None);
            }
            let count = left.min(max as u64);
            let ids = self.window.borrow_mut().ids(t, &tip, from, count)?;
            Ok(Some(Missing {
                from,
                ids,
                more: left > count,
            }))
        })
        .flatten()
    }

    /// How many of the `missing` blocks, counted from the first, are on the chain that ends in `tip`.
    pub fn shared(&self, missing: &Missing, tip: &Hash32) -> usize {
        let count = self.look(|t| {
            let Some(tip) = t.find(tip)?.filter(|tip| tip.height >= missing.from) else {
                return Ok(0);
            };
            let is_on = |at: u64| {
                let node = ancestor(t, &tip, missing.from + at)?;
                Ok(missing.ids.get(at as usize) == Some(&node.id))
            };
            let count = (missing.ids.len() as u64).min(tip.height + 1 - missing.from);
            // Most often all of them are.
            if count > 0 && is_on(count - 1)? {
                return Ok(count);
            }
            first_without(0, count, is_on)
        });
        count.unwrap_or(0) as usize
    }

    /// Forgets a header whose block is invalid, and all that follow it. Returns how many went. Nothing
    /// happens if it is on the active chain.
    ///
    /// Peers choose how long such a branch is, so this makes no list of it.
    pub fn remove_branch(&mut self, id: &Hash32, rules: &impl HeaderRules) -> usize {
        let first = self.find(id).filter(|node| !self.is_on_active(node));
        let Some(first) = first else {
            return 0;
        };
        let before = self.count();
        let gone = self.change(|t, state| {
            settle(t, state)?;
            // Parents were stored before their children.
            let mut gone = Numbers::new(first.number, state.next);
            gone.insert(first.number);
            for row in t.later(first.number)? {
                let (number, parent) = row?;
                if gone.contains(parent) {
                    gone.insert(number);
                }
            }
            let was_best = t.has(Which::Settled, &first)?;
            if was_best {
                for height in (first.height..=state.best.height).rev() {
                    t.pop(Which::Settled, height)?;
                }
                state.best = parent(t, &first)?;
                state.settled = state.best;
            }
            for number in gone.iter() {
                t.remove(number)?;
            }
            if was_best {
                // Each header has more work than its parent, so only the ends of branches count.
                let mut best = state.best;
                let ends = ends(t)?.into_iter().map(|n| t.node(n));
                for end in ends.chain([Ok(state.active)]) {
                    let end = end?;
                    // The first of two equal ones, as when they arrived.
                    if rules.outworks(&end.work, &best.work)
                        || !rules.outworks(&best.work, &end.work) && end.number < best.number
                    {
                        best = end;
                    }
                }
                state.best = best;
                settle(t, state)?;
            }
            state.count = t.count()?;
            state.set(t, Which::Active, state.active)?;
            state.limit = MAX_SIDE_HEADERS;
            Ok(gone)
        });
        if let Some(gone) = gone {
            self.side_blocks.retain(|number| !gone.contains(*number));
        }
        before - self.count()
    }

    /// A sync has ended, so the headers it stored may now count in G21.
    pub fn recount(&mut self) {
        self.state.limit = MAX_SIDE_HEADERS;
    }

    /// The locator of the chain that ends in a stored header: its last ten IDs, then in steps that
    /// double, and genesis last.
    pub fn locator(&self, tip: &Hash32) -> Vec<Hash32> {
        let ids = self.look(|t| {
            let mut ids = Vec::new();
            let Some(mut node) = t.find(tip)? else {
                return Ok(ids);
            };
            let mut step = 1;
            while node.height > 0 {
                ids.push(node.id);
                if ids.len() >= 10 {
                    step *= 2;
                }
                node = ancestor(t, &node, node.height.saturating_sub(step))?;
            }
            Ok(ids)
        });
        let mut ids = ids.unwrap_or_default();
        ids.truncate(MAX_LOCATOR_IDS - 1);
        ids.push(self.genesis.id);
        ids
    }

    /// The IDs after the first one of the locator that is on the active chain, up to `stop` or `max`
    /// of them. `None` if there is no such ID.
    pub fn after(&self, locator: &[Hash32], stop: &Hash32, max: usize) -> Option<Vec<Hash32>> {
        let mut known = locator.iter().filter_map(|id| self.find(id));
        let known = known.find(|node| self.is_on_active(node))?;
        let ids = self.look(|t| ids_from(t, Which::Active, known.height + 1, max));
        let mut ids = ids?;
        if let Some(at) = ids.iter().position(|id| id == stop) {
            ids.truncate(at + 1);
        }
        Some(ids)
    }

    /// Whether `id` is on the chain that ends in `tip`.
    pub fn is_before(&self, id: &Hash32, tip: &Hash32) -> bool {
        let is_before = self.look(|t| {
            let (Some(a), Some(b)) = (t.find(id)?, t.find(tip)?) else {
                return Ok(false);
            };
            Ok(a.height <= b.height && ancestor(t, &b, a.height)?.number == a.number)
        });
        is_before.unwrap_or(false)
    }
}

/// The first number from `low` on for which `has` is false, or `high`. It must be false for all numbers
/// after that one.
pub(super) fn first_without(
    mut low: u64,
    mut high: u64,
    has: impl Fn(u64) -> Result<bool, StoreError>,
) -> Result<u64, StoreError> {
    // The answer is most often the first number.
    if low < high && !has(low)? {
        return Ok(low);
    }
    while low < high {
        let middle = low + (high - low) / 2;
        if has(middle)? {
            low = middle + 1;
        } else {
            high = middle;
        }
    }
    Ok(low)
}

/// The IDs of a part of one chain, because block sync asks for nearly the same ones again and again.
#[derive(Default)]
struct Window {
    /// Height of the first one.
    from: u64,
    /// With the numbers.
    ids: VecDeque<(u64, Hash32)>,
}

impl Window {
    /// The `count` IDs from this height on of the chain that ends in `tip`.
    fn ids(
        &mut self,
        t: &impl Rows,
        tip: &Node,
        from: u64,
        count: u64,
    ) -> Result<Vec<Hash32>, StoreError> {
        if from < self.from {
            self.ids.clear();
        }
        let mut node = ancestor(t, tip, from + count - 1)?;
        // A header has only one chain behind it. So from the first that is here, all are.
        let mut new = VecDeque::new();
        while node.height >= from && self.at(node.height) != Some(node.number) {
            new.push_front((node.number, node.id));
            if node.height == from {
                break;
            }
            node = parent(t, &node)?;
        }
        if new.len() as u64 == count {
            self.ids = new;
        } else {
            self.ids.truncate((node.height + 1 - self.from) as usize);
            self.ids.append(&mut new);
            self.ids.drain(..(from - self.from) as usize);
        }
        self.from = from;
        Ok(self.ids.iter().map(|(_, id)| *id).collect())
    }

    fn at(&self, height: u64) -> Option<u64> {
        let at = usize::try_from(height.checked_sub(self.from)?).ok()?;
        self.ids.get(at).map(|(number, _)| *number)
    }
}

fn id_at(t: &impl Rows, which: Which, height: u64) -> Result<Option<Hash32>, StoreError> {
    let number = t.at(which, height)?;
    number.map(|n| Ok(t.node(n)?.id)).transpose()
}

/// The IDs of a chain from this height on, at most `max`.
fn ids_from(t: &impl Rows, which: Which, from: u64, max: usize) -> Result<Vec<Hash32>, StoreError> {
    let ids = (from..).take(max).map(|height| id_at(t, which, height));
    ids.map_while(Result::transpose).collect()
}

fn end_of(t: &impl Rows, genesis: BlockLink, last: Node) -> Result<ChainEnd, StoreError> {
    let mut recent = vec![t.link(&last)?];
    let mut node = last;
    while node.number != 0 && recent.len() < RECENT_ANCESTORS {
        node = parent(t, &node)?;
        recent.push(t.link(&node)?);
    }
    recent.reverse();
    Ok(ChainEnd {
        genesis,
        height: last.height,
        work: last.work,
        recent,
    })
}

/// Returns whether the header is new and has a stored parent.
fn insert(
    t: &mut Write<'_>,
    state: &mut State,
    (id, work, header): NewHeader,
    rules: &impl HeaderRules,
) -> Result<bool, StoreError> {
    let Some(parent) = t.find(&header.prev_hash)? else {
        return Ok(false);
    };
    if t.number(&id)?.is_some() {
        return Ok(false);
    }
    let node = Node {
        number: state.next,
        id,
        height: parent.height + 1,
        parent: parent.number,
        jump: jump(t, &parent)?,
        work,
    };
    t.insert(&node, &header)?;
    state.next += 1;
    state.count += 1;
    let is_best = rules.outworks(&work, &state.best.work);
    if is_best && parent.number == state.settled.number {
        t.push(Which::Settled, node.height, node.number)?;
        state.settled = node;
    } else {
        t.put_beside(&node)?;
    }
    if !is_best {
        state.beside += 1;
    } else if parent.number == state.best.number {
        state.best = node;
    } else {
        state.set(t, Which::Settled, node)?;
    }
    Ok(true)
}

/// The numbers of the headers that left a chain and that joined it.
struct Moved {
    left: Vec<u64>,
    joined: Vec<u64>,
}

/// Makes the settled chain the best one.
fn settle(t: &mut Write<'_>, state: &mut State) -> Result<(), StoreError> {
    follow(t, Which::Settled, state.settled, state.best)?;
    state.settled = state.best;
    Ok(())
}

/// Changes the table of a chain from the one that ends in `last` to the one that ends in `tip`.
fn follow(t: &mut Write<'_>, which: Which, last: Node, tip: Node) -> Result<Moved, StoreError> {
    let mut joined = Vec::new();
    let mut node = tip;
    while !t.has(which, &node)? {
        joined.push(node.number);
        node = parent(t, &node)?;
    }
    joined.reverse();
    let mut left = Vec::new();
    for height in (node.height + 1..=last.height).rev() {
        let number = t.pop(which, height)?;
        if t.at(which.other(), height)? != Some(number) {
            t.put_beside(&t.node(number)?)?;
        }
        left.push(number);
    }
    for (height, number) in (node.height + 1..).zip(&joined) {
        t.push(which, height, *number)?;
        if t.at(which.other(), height)? != Some(*number) {
            t.take_from_beside(*number)?;
        }
    }
    Ok(Moved { left, joined })
}

/// A set of numbers in a range, with one bit for each number of the range.
struct Numbers {
    first: u64,
    bits: Vec<u64>,
}

impl Numbers {
    /// For the numbers from `first` to the one before `end`.
    fn new(first: u64, end: u64) -> Self {
        let words = (end - first).div_ceil(64) as usize;
        Numbers {
            first,
            bits: vec![0; words],
        }
    }

    fn insert(&mut self, number: u64) {
        let at = number - self.first;
        self.bits[(at / 64) as usize] |= 1 << (at % 64);
    }

    fn contains(&self, number: u64) -> bool {
        let at = number.checked_sub(self.first);
        let word = at.and_then(|at| Some((at, self.bits.get((at / 64) as usize)?)));
        word.is_some_and(|(at, word)| word >> (at % 64) & 1 == 1)
    }

    /// In rising order.
    fn iter(&self) -> impl Iterator<Item = u64> + '_ {
        let all = self.first..self.first + 64 * self.bits.len() as u64;
        all.filter(|number| self.contains(*number))
    }
}

/// The numbers of the headers beside the chains that nothing follows.
fn ends(t: &Write<'_>) -> Result<Vec<u64>, StoreError> {
    // The parents that are still to come. Of a long branch that is one at a time.
    let (mut parents, mut ends) = (HashSet::new(), Vec::new());
    for row in t.side()? {
        let (number, parent) = row?;
        if !parents.remove(&number) {
            ends.push(number);
        }
        parents.insert(parent);
    }
    Ok(ends)
}

/// The headers beside the chains, without those of the syncs in progress.
struct Side {
    /// The latest first, so each one after its children.
    rows: Vec<SideHeader>,
    /// How many belong to syncs.
    in_sync: usize,
}

struct SideHeader {
    number: u64,
    parent: u64,
    /// How many others in the list follow it.
    children: u32,
}

impl Side {
    /// `tips` are the last headers of the syncs, and `most` is how many rows there can be.
    fn read(t: &Write<'_>, tips: HashSet<u64>, most: usize) -> Result<Self, StoreError> {
        let mut side = Side {
            // A list that grows would take three times this at its peak.
            rows: Vec::with_capacity(most),
            in_sync: 0,
        };
        // Headers of syncs, and headers with children, that are still to come.
        let (mut owned, mut parents) = (tips, HashMap::new());
        for row in t.side()? {
            let (number, parent) = row?;
            if owned.remove(&number) {
                owned.insert(parent);
                side.in_sync += 1;
                continue;
            }
            *parents.entry(parent).or_default() += 1;
            side.rows.push(SideHeader {
                number,
                parent,
                children: parents.remove(&number).unwrap_or(0),
            });
        }
        Ok(side)
    }

    /// The numbers of those that nothing follows.
    fn ends(&self) -> impl Iterator<Item = u64> + '_ {
        let ends = self.rows.iter().filter(|h| h.children == 0);
        ends.map(|h| h.number)
    }

    fn position(&self, number: u64) -> Option<usize> {
        let order = |h: &SideHeader| number.cmp(&h.number);
        self.rows.binary_search_by(order).ok()
    }
}

/// Applies G21. `tips` are the last stored headers of the syncs in progress. Returns the numbers of
/// the headers that had to go.
fn trim(t: &mut Write<'_>, state: &mut State, tips: HashSet<u64>) -> Result<Vec<u64>, StoreError> {
    settle(t, state)?;
    let mut side = Side::read(t, tips, state.beside)?;
    let many = side.rows.len().saturating_sub(SIDE_HEADERS_KEPT);
    let mut gone = Vec::with_capacity(many);
    let mut ends = Vec::new();
    if many > 0 {
        for number in side.ends() {
            ends.push((t.node(number)?.work, Reverse(number)));
        }
    }
    // The one with the least work comes last, and of equal ones the latest.
    ends.sort_unstable_by(|a, b| b.cmp(a));
    while gone.len() < many {
        let Some((_, Reverse(end))) = ends.pop() else {
            break;
        };
        // The branch goes back to the header where another one begins.
        let mut next = side.position(end);
        while let Some(header) = next.and_then(|at| side.rows.get(at)) {
            if header.children > 0 || gone.len() == many {
                break;
            }
            t.remove(header.number)?;
            gone.push(header.number);
            next = side.position(header.parent);
            if let Some(parent) = next.and_then(|at| side.rows.get_mut(at)) {
                parent.children -= 1;
            }
        }
    }
    state.count -= gone.len();
    state.beside = side.rows.len() - gone.len() + side.in_sync;
    state.limit = MAX_SIDE_HEADERS + side.in_sync;
    Ok(gone)
}
