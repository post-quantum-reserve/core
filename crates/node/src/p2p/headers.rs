//! The tree of block headers that this node stores (`docs/p2p-wire.md` §7, limit G21).
//!
//! Every header here passed [`HeaderRules`]. The tree knows two chains: the *best* one, which has
//! the most work of all stored headers, and the *active* one, whose blocks this node has fully
//! validated. Only the active one is served to peers. It also knows which blocks the block store
//! has, and so which are missing.
//!
//! Status: the tree is in memory only, at about 320 bytes per header.

use crate::chain::{BlockLink, RECENT_ANCESTORS};
use core_types::chainwork::ChainWork;
use core_types::codec::{block_id, BlockHeader};
use core_types::Hash32;
use std::collections::{BTreeSet, HashMap, HashSet};

use super::message::MAX_LOCATOR_IDS;
use super::network::Hash;

/// Stored headers that are on neither the best nor the active chain, nor in a sync (G21).
pub const MAX_SIDE_HEADERS: usize = 100_000;
/// How many of them are left after some had to go. Looking for the branch with the least work takes
/// a walk over all headers, so a peer must not be able to cause one with every header it sends.
pub const SIDE_HEADERS_KEPT: usize = 90_000;

/// How far below the end of a branch the tree looks for what the branch shares with another chain. A
/// longer branch counts as one that shares nothing.
const MAX_WALK: usize = 4_096;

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
    fn start(genesis: BlockLink) -> Self {
        ChainEnd {
            genesis,
            height: 0,
            work: ChainWork::ZERO,
            recent: vec![genesis],
        }
    }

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

#[derive(Debug)]
struct Stored {
    /// How many headers were stored before it.
    number: u64,
    header: BlockHeader,
    height: u64,
    work: ChainWork,
    /// Whether the block store has the block. It then has all earlier ones of the chain too.
    has_block: bool,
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

/// The IDs of one chain by height, from genesis.
#[derive(Debug)]
struct Chain(Vec<Hash32>);

impl Chain {
    fn has(&self, height: u64, id: &Hash32) -> bool {
        self.at(height) == Some(id)
    }

    fn at(&self, height: u64) -> Option<&Hash32> {
        self.0.get(usize::try_from(height).ok()?)
    }

    fn height(&self) -> u64 {
        self.0.len() as u64 - 1
    }
}

#[derive(Debug)]
pub struct HeaderTree {
    genesis: BlockLink,
    stored: HashMap<Hash32, Stored>,
    best: Chain,
    active: Chain,
    /// Headers on neither chain, those in a sync included.
    beside: usize,
    /// How many of them there may be before those in a sync are counted again.
    limit: usize,
    /// Headers stored so far, whether they are still here or not.
    inserted: u64,
}

impl HeaderTree {
    pub fn new(genesis: BlockHeader, hash: Hash) -> Self {
        let id = block_id(&hash, &genesis);
        let link = link(id, &genesis);
        let stored = Stored {
            number: 0,
            header: genesis,
            height: 0,
            work: ChainWork::ZERO,
            has_block: true,
        };
        HeaderTree {
            genesis: link,
            stored: HashMap::from([(id, stored)]),
            best: Chain(vec![id]),
            active: Chain(vec![id]),
            beside: 0,
            limit: MAX_SIDE_HEADERS,
            inserted: 1,
        }
    }

    pub fn genesis(&self) -> BlockLink {
        self.genesis
    }

    /// Stored headers, genesis included.
    pub fn count(&self) -> usize {
        self.stored.len()
    }

    pub fn contains(&self, id: &Hash32) -> bool {
        self.stored.contains_key(id)
    }

    /// A number that grows with every stored header, for [`HeaderTree::is_older`].
    pub fn inserted(&self) -> u64 {
        self.inserted
    }

    /// Whether this header is stored, and was when [`HeaderTree::inserted`] returned `then`.
    pub fn is_older(&self, id: &Hash32, then: u64) -> bool {
        self.stored.get(id).is_some_and(|s| s.number < then)
    }

    pub fn header(&self, id: &Hash32) -> Option<&BlockHeader> {
        self.stored.get(id).map(|s| &s.header)
    }

    pub fn best(&self) -> Hash32 {
        self.best.0.last().copied().unwrap_or(self.genesis.id)
    }

    pub fn best_height(&self) -> u64 {
        self.best.height()
    }

    /// The ID at this height of the best chain.
    pub fn best_at(&self, height: u64) -> Option<Hash32> {
        self.best.at(height).copied()
    }

    pub fn active_height(&self) -> u64 {
        self.active.height()
    }

    pub fn height(&self, id: &Hash32) -> Option<u64> {
        self.stored.get(id).map(|s| s.height)
    }

    /// Whether this node has validated this block and it is on the best validated chain.
    pub fn is_active(&self, id: &Hash32) -> bool {
        self.stored
            .get(id)
            .is_some_and(|s| self.active.has(s.height, id))
    }

    /// The last block that this node has validated.
    pub fn active(&self) -> Hash32 {
        self.active.0.last().copied().unwrap_or(self.genesis.id)
    }

    /// The last `count` blocks of the validated chain, or fewer.
    pub fn last_active(&self, count: usize) -> &[Hash32] {
        let from = self.active.0.len().saturating_sub(count);
        self.active.0.get(from..).unwrap_or_default()
    }

    /// The work of the chain that ends in a stored header.
    pub fn work(&self, id: &Hash32) -> Option<ChainWork> {
        self.stored.get(id).map(|s| s.work)
    }

    /// The headers from the one after the active chain up to `id`, newest first.
    pub fn beyond_active(&self, id: Hash32) -> impl Iterator<Item = &BlockHeader> {
        let mut id = id;
        std::iter::from_fn(move || {
            let s = self.stored.get(&id)?;
            if self.active.has(s.height, &id) {
                return None;
            }
            id = s.header.prev_hash;
            Some(&s.header)
        })
    }

    /// The chain that ends in a stored header.
    pub fn end(&self, id: &Hash32) -> Option<ChainEnd> {
        let last = self.stored.get(id)?;
        let mut recent = vec![link(*id, &last.header)];
        while let Some(first) = recent.last().filter(|l| l.id != self.genesis.id) {
            if recent.len() == RECENT_ANCESTORS {
                break;
            }
            let parent = self.stored.get(&first.parent)?;
            recent.push(link(first.parent, &parent.header));
        }
        recent.reverse();
        Some(ChainEnd {
            genesis: self.genesis,
            height: last.height,
            work: last.work,
            recent,
        })
    }

    pub fn best_end(&self) -> ChainEnd {
        self.end(&self.best())
            .unwrap_or_else(|| ChainEnd::start(self.genesis))
    }

    /// Stores a header that passed the rules, with its ID and the work of the chain that ends in it.
    /// Returns whether it is new. Without its parent it is not stored.
    pub fn insert(
        &mut self,
        (id, work, header): (Hash32, ChainWork, BlockHeader),
        rules: &impl HeaderRules,
    ) -> bool {
        let Some(parent) = self.stored.get(&header.prev_hash) else {
            return false;
        };
        if self.stored.contains_key(&id) {
            return false;
        }
        let stored = Stored {
            number: self.inserted,
            height: parent.height + 1,
            work,
            header,
            has_block: false,
        };
        self.stored.insert(id, stored);
        self.inserted += 1;
        let best = self.stored.get(&self.best()).map(|s| s.work);
        self.beside += 1;
        if best.is_some_and(|best| rules.outworks(&work, &best)) {
            let (_, moved) = follow(&self.stored, &mut self.best, &self.active, id);
            self.moved(moved);
        }
        true
    }

    /// This node has fully validated the chain up to this stored header. Returns the IDs that are
    /// new on the active chain, oldest first, or `None` if the header is not stored.
    pub fn activate(&mut self, id: Hash32) -> Option<Vec<Hash32>> {
        self.stored.get(&id)?;
        let before = self.active.0.len();
        let (left, moved) = follow(&self.stored, &mut self.active, &self.best, id);
        self.moved(moved);
        let new = self.active.0.split_off(before - left);
        self.active.0.extend(&new);
        new.iter().for_each(|id| self.set_block(id));
        Some(new)
    }

    /// The headers of the active chain that are not on the one that ends in `before`, oldest first. If
    /// there are more than `max`, only the last one.
    pub fn new_since(&self, before: &Hash32, max: usize) -> Vec<BlockHeader> {
        let mut id = *before;
        // Genesis is on every chain. If the old branch is gone, only the last header is sure to be new.
        let mut shared = None;
        while let Some(s) = self.stored.get(&id) {
            if self.active.has(s.height, &id) {
                shared = Some(s.height as usize + 1);
                break;
            }
            id = s.header.prev_hash;
        }
        let new = shared.and_then(|n| self.active.0.get(n..));
        let new = new.filter(|new| new.len() <= max);
        let last = || self.active.0.last().map_or(&[][..], std::slice::from_ref);
        let new = new.unwrap_or_else(last);
        new.iter()
            .filter_map(|id| self.header(id).cloned())
            .collect()
    }

    /// The block store has the block of this header.
    pub fn set_block(&mut self, id: &Hash32) {
        if let Some(stored) = self.stored.get_mut(id) {
            stored.has_block = true;
        }
    }

    /// The block store turned out not to have this block.
    pub fn unset_block(&mut self, id: &Hash32) {
        let on_active = |s: &Stored| self.active.has(s.height, id);
        if self.stored.get(id).is_some_and(|s| !on_active(s)) {
            if let Some(stored) = self.stored.get_mut(id) {
                stored.has_block = false;
            }
        }
    }

    pub fn has_block(&self, id: &Hash32) -> bool {
        self.stored.get(id).is_some_and(|s| s.has_block)
    }

    /// The first `max` blocks that the block store lacks on the chain that ends in `tip`. `None` if
    /// it lacks none, or if this chain is not the best one and lacks more than 4,096.
    pub fn missing(&self, tip: &Hash32, max: usize) -> Option<Missing> {
        if *tip == self.best() {
            let from = self.best.0.partition_point(|id| self.has_block(id));
            let left = self.best.0.get(from..).filter(|left| !left.is_empty())?;
            return Some(Missing {
                from: from as u64,
                ids: left.iter().take(max).copied().collect(),
                more: left.len() > max,
            });
        }
        let (mut id, mut from) = (*tip, 0);
        let mut ids = Vec::new();
        while let Some(s) = self.stored.get(&id).filter(|s| !s.has_block) {
            if ids.len() == MAX_WALK {
                return None;
            }
            ids.push(id);
            from = s.height;
            id = s.header.prev_hash;
        }
        ids.reverse();
        let more = ids.len() > max;
        ids.truncate(max);
        let is_any = !ids.is_empty();
        is_any.then_some(Missing { from, ids, more })
    }

    /// How many of the `missing` blocks, counted from the first, are on the chain that ends in `tip`.
    pub fn shared(&self, missing: &Missing, tip: &Hash32) -> usize {
        let mut id = *tip;
        for _ in 0..MAX_WALK {
            let Some(s) = self.stored.get(&id) else {
                return 0;
            };
            let at = s.height.checked_sub(missing.from);
            let Some(at) = at.and_then(|at| usize::try_from(at).ok()) else {
                return 0;
            };
            if missing.ids.get(at) == Some(&id) {
                return at + 1;
            }
            // Above the last of them, the best chain is known without a walk.
            if let Some(last) = missing.ids.last().filter(|_| at >= missing.ids.len()) {
                let top = missing.from + missing.ids.len() as u64 - 1;
                if self.best.has(s.height, &id) && self.best.has(top, last) {
                    return missing.ids.len();
                }
            }
            id = s.header.prev_hash;
        }
        0
    }

    /// Forgets a header whose block is invalid, and all that follow it. Returns their IDs. Nothing
    /// happens if it is on the active chain.
    pub fn remove_branch(&mut self, id: &Hash32, rules: &impl HeaderRules) -> HashSet<Hash32> {
        let mut gone = HashSet::new();
        let first = match self.stored.get(id) {
            Some(s) if !self.active.has(s.height, id) => s.number,
            _ => return gone,
        };
        // Parents were stored before their children.
        let later = self.stored.iter().filter(|(_, s)| s.number > first);
        let mut later: Vec<_> = later.map(|(id, s)| (s.number, *id)).collect();
        later.sort_unstable();
        gone.insert(*id);
        for (_, id) in later {
            let parent = self.stored.get(&id).map(|s| s.header.prev_hash);
            if parent.is_some_and(|parent| gone.contains(&parent)) {
                gone.insert(id);
            }
        }
        for id in &gone {
            self.stored.remove(id);
        }
        self.find_best(rules);
        gone
    }

    fn find_best(&mut self, rules: &impl HeaderRules) {
        let mut best: Option<(Hash32, &Stored)> = None;
        for (id, s) in &self.stored {
            let is_better = best.is_none_or(|(_, b)| {
                // The first of two equal ones, as when they arrived.
                rules.outworks(&s.work, &b.work)
                    || !rules.outworks(&b.work, &s.work) && s.number < b.number
            });
            if is_better {
                best = Some((*id, s));
            }
        }
        if let Some((id, _)) = best {
            follow(&self.stored, &mut self.best, &self.active, id);
        }
        let on_chain = |(id, s): &(&Hash32, &Stored)| self.on_chain(s.height, id);
        self.beside = self.stored.len() - self.stored.iter().filter(on_chain).count();
        self.recount();
    }

    /// A sync has ended, so the headers it stored may now count in G21.
    pub fn recount(&mut self) {
        self.limit = MAX_SIDE_HEADERS;
    }

    /// Headers have left the chains or joined them. Those that joined may have been in a sync, which
    /// raised the limit.
    fn moved(&mut self, moved: Moved) {
        self.beside = (self.beside + moved.out).saturating_sub(moved.back);
        let limit = self.limit.saturating_sub(moved.back);
        self.limit = limit.max(MAX_SIDE_HEADERS);
    }

    /// Whether [`HeaderTree::trim`] has to run before more headers are stored.
    pub fn is_full(&self) -> bool {
        self.beside >= self.limit
    }

    /// Applies G21. `in_sync` are the last stored headers of the syncs in progress.
    pub fn trim(&mut self, in_sync: &[Hash32]) {
        let mut owned = HashSet::new();
        for tip in in_sync {
            let mut id = *tip;
            while let Some(s) = self
                .stored
                .get(&id)
                .filter(|s| !self.on_chain(s.height, &id))
            {
                if !owned.insert(id) {
                    break;
                }
                id = s.header.prev_hash;
            }
        }
        let mut side: HashMap<Hash32, (ChainWork, usize)> = self
            .stored
            .iter()
            .filter(|(id, s)| !self.on_chain(s.height, id) && !owned.contains(*id))
            .map(|(id, s)| (*id, (s.work, 0)))
            .collect();
        if side.len() > SIDE_HEADERS_KEPT {
            let ids: Vec<_> = side.keys().chain(&owned).copied().collect();
            for id in ids {
                let parent = self.stored.get(&id).map(|s| s.header.prev_hash);
                if let Some((_, children)) = parent.and_then(|p| side.get_mut(&p)) {
                    *children += 1;
                }
            }
            let ends = side.iter().filter(|(_, (_, children))| *children == 0);
            let mut ends: BTreeSet<_> = ends.map(|(id, (work, _))| (*work, *id)).collect();
            while side.len() > SIDE_HEADERS_KEPT {
                let Some((_, mut id)) = ends.pop_first() else {
                    break;
                };
                // The branch goes back to the header where another one begins.
                while side.len() > SIDE_HEADERS_KEPT
                    && side.get(&id).is_some_and(|(_, children)| *children == 0)
                {
                    side.remove(&id);
                    let Some(gone) = self.stored.remove(&id) else {
                        break;
                    };
                    id = gone.header.prev_hash;
                    if let Some((_, children)) = side.get_mut(&id) {
                        *children -= 1;
                    }
                }
            }
        }
        self.beside = side.len() + owned.len();
        self.limit = MAX_SIDE_HEADERS + owned.len();
    }

    fn on_chain(&self, height: u64, id: &Hash32) -> bool {
        self.best.has(height, id) || self.active.has(height, id)
    }

    /// The locator of the chain that ends in a stored header: its last ten IDs, then in steps that
    /// double, and genesis last.
    pub fn locator(&self, tip: &Hash32) -> Vec<Hash32> {
        let mut ids = Vec::new();
        // Distances from the tip: of the current header, of the next one to name, and between that
        // one and the one after it.
        let (mut at, mut next, mut step) = (0u64, 0u64, 1u64);
        let mut push = |id, next: &mut u64| {
            ids.push(id);
            if ids.len() >= 10 {
                step = step.saturating_mul(2);
            }
            *next = next.saturating_add(step);
        };
        let mut id = *tip;
        let mut height = 0;
        while let Some(s) = self.stored.get(&id) {
            height = s.height;
            if self.best.has(height, &id) {
                break;
            }
            if at == next {
                push(id, &mut next);
            }
            at += 1;
            id = s.header.prev_hash;
        }
        // From here on the chain is the best one, where a height gives the ID.
        while height > next - at {
            height -= next - at;
            at = next;
            if let Some(id) = self.best_at(height) {
                push(id, &mut next);
            }
        }
        ids.truncate(MAX_LOCATOR_IDS - 1);
        ids.push(self.genesis.id);
        ids
    }

    /// The IDs after the first one of the locator that is on the active chain, up to `stop` or `max`
    /// of them. `None` if there is no such ID.
    pub fn after(&self, locator: &[Hash32], stop: &Hash32, max: usize) -> Option<Vec<Hash32>> {
        let known = locator.iter().find_map(|id| {
            let height = self.stored.get(id)?.height;
            self.active.has(height, id).then_some(height)
        })?;
        let from = usize::try_from(known).ok()?.saturating_add(1);
        let next = self.active.0.iter().skip(from).take(max);
        let mut ids: Vec<_> = next.copied().collect();
        if let Some(at) = ids.iter().position(|id| id == stop) {
            ids.truncate(at + 1);
        }
        Some(ids)
    }

    /// Whether `id` is on the chain that ends in `tip`, as far as the two chains tell.
    pub fn is_before(&self, id: &Hash32, tip: &Hash32) -> bool {
        let (Some(a), Some(b)) = (self.stored.get(id), self.stored.get(tip)) else {
            return false;
        };
        let both = |chain: &Chain| chain.has(a.height, id) && chain.has(b.height, tip);
        id == tip || a.height <= b.height && (both(&self.best) || both(&self.active))
    }
}

/// Headers that a change of one chain put beside both chains, or took from there.
struct Moved {
    out: usize,
    back: usize,
}

/// Makes `chain` the one that ends in `tip`. Returns how many headers left it, and what that means
/// for the headers beside `chain` and `other`. Every stored header leads back to genesis, which is
/// on every chain.
fn follow(
    stored: &HashMap<Hash32, Stored>,
    chain: &mut Chain,
    other: &Chain,
    tip: Hash32,
) -> (usize, Moved) {
    let mut new = Vec::new();
    let mut id = tip;
    let (mut keep, mut back) = (0, 0);
    while let Some(s) = stored.get(&id) {
        if chain.has(s.height, &id) {
            keep = s.height as usize + 1;
            break;
        }
        back += usize::from(!other.has(s.height, &id));
        new.push(id);
        id = s.header.prev_hash;
    }
    let old = chain.0.split_off(keep);
    let is_beside = |(n, id): &(usize, &Hash32)| !other.has((keep + n) as u64, id);
    let out = old.iter().enumerate().filter(is_beside).count();
    chain.0.extend(new.into_iter().rev());
    (old.len(), Moved { out, back })
}
