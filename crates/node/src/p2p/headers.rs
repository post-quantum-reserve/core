//! The tree of block headers that this node stores (`docs/p2p-wire.md` §7, limit G21).
//!
//! Every header here passed [`HeaderRules`]. The tree knows two chains: the *best* one, which has
//! the most work of all stored headers, and the *active* one, whose blocks this node has fully
//! validated. Only the active one is served to peers.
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

    /// The last block that this node has validated.
    pub fn active(&self) -> Hash32 {
        self.active.0.last().copied().unwrap_or(self.genesis.id)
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
        Some(self.active.0.split_off(before - left)).inspect(|new| self.active.0.extend(new))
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
