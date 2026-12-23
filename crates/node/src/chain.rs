//! Keeps the block archive and the index in step, and follows the best chain (#86 §2, RFC-006
//! §6.1 and §6.2).
//!
//! A block is durable in the archive before the index refers to it, and one index commit carries
//! the coin changes, the tip and the archive position together. The index can therefore only be
//! behind the archive. [`ChainStore::open`] catches it up by reading the archive from the index's
//! position. For a new or deleted index that position is the start, so rebuilding the index is
//! the same code as a normal start.
//!
//! Status: Rust-only prototype. Validity, chain work and the comparison of two chains are not
//! decided here but asked of [`ChainRules`]. No implementation of it may be used outside tests
//! before its rules pass `ARCHITECTURE.md` §8(a).

use crate::archive::{BlockArchive, Position};
use crate::error::StoreError;
use crate::fs::ArchiveFs;
use crate::index::{BlockEntry, CoinChanges, IndexChange, IndexState, OutPoint, UtxoIndex};
use core_types::chainwork::ChainWork;
use core_types::Hash32;
use std::collections::{BTreeMap, HashMap};

/// Changed coins held in memory before they are committed, unless a reorganization needs more.
const COINS_PER_COMMIT: usize = 100_000;

/// How a block links into the tree of blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockLink {
    pub id: Hash32,
    pub parent: Hash32,
}

/// The consensus rules that storage depends on.
///
/// Every method must be deterministic, or a rebuilt index can differ from the one it replaces.
/// The rules answer only for the block. A local failure, such as an error from [`Coins`], is
/// returned as an error and never as "invalid".
///
/// Not settled yet: no method sees the ancestors' headers. The rules for `n_bits` and for the
/// median time of the last 11 blocks need them, and must run before a block is archived. The
/// slice that adds validation has to extend this interface (#86). Headers remembered inside the rules
/// would not do, because known blocks come from the index after a restart.
pub trait ChainRules {
    /// Reads a block's ID and parent, or returns `None` if the bytes are not a block whose body
    /// matches its header. The ID of a block refused here is not remembered.
    fn link(&self, block: &[u8]) -> Option<BlockLink>;

    /// Work of the chain that ends in `block`, given its parent's. `None` for the parent means
    /// that `block` is the genesis block. Returns `None` if the header is invalid.
    fn chain_work(&self, parent: Option<&ChainWork>, block: &[u8]) -> Option<ChainWork>;

    /// Whether a chain with work `a` is strictly better than one with work `b`.
    fn outworks(&self, a: &ChainWork, b: &ChainWork) -> bool;

    /// Checks `block` at `height` on top of `coins` and applies it to them. Returns whether it is
    /// valid. The changes made for an invalid block are dropped.
    fn connect(&self, block: &[u8], height: u64, coins: &mut Coins<'_>)
        -> Result<bool, StoreError>;
}

/// The unspent outputs as a block sees them.
pub struct Coins<'a> {
    index: &'a dyn UtxoIndex,
    /// Changes of earlier blocks that are not committed yet.
    pending: &'a CoinChanges,
    changes: CoinChanges,
    /// For each changed coin, what it was before this block.
    undo: CoinChanges,
    read_failed: bool,
}

impl Coins<'_> {
    /// The coin at `outpoint`, or `None` if there is no such unspent output.
    pub fn get(&mut self, outpoint: &OutPoint) -> Result<Option<Vec<u8>>, StoreError> {
        if let Some(coin) = self
            .changes
            .get(outpoint)
            .or_else(|| self.pending.get(outpoint))
        {
            return Ok(coin.clone());
        }
        let coin = self.index.coin(outpoint);
        self.read_failed |= coin.is_err();
        coin
    }

    /// Writes a coin, or removes it with `None`. Returns what was there before.
    pub fn set(
        &mut self,
        outpoint: OutPoint,
        coin: Option<Vec<u8>>,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        let before = self.get(&outpoint)?;
        self.undo.entry(outpoint).or_insert_with(|| before.clone());
        self.changes.insert(outpoint, coin);
        Ok(before)
    }
}

/// What became of a block given to [`ChainStore::add_block`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Added {
    /// It is stored and part of the active chain.
    Active,
    /// It is stored on a branch that is not active.
    SideBranch,
    /// The rules refused it, or an ancestor of it.
    Invalid,
    /// Its parent is not known. It was not stored and may be offered again.
    UnknownParent,
}

#[derive(Debug)]
struct Node {
    entry: BlockEntry,
    /// Index of the parent in `nodes`, or its own index for genesis.
    parent: usize,
    height: usize,
    /// Kept in memory only: after a restart the block is checked again, so that a verdict caused
    /// by a local fault cannot last.
    invalid: bool,
}

/// The block archive, its index and the tree of blocks.
#[derive(Debug)]
pub struct ChainStore<F, I, R> {
    archive: BlockArchive<F>,
    index: I,
    rules: R,
    genesis_id: Hash32,
    /// All archived blocks in archive order, which puts parents before children.
    nodes: Vec<Node>,
    by_id: HashMap<Hash32, usize>,
    /// Where the archive's last record ends. The archive itself may end later, in an empty segment.
    archived_to: Position,
    /// How many of `nodes` the index knows.
    indexed: usize,
    /// The chain the index describes, by height. Empty for a new index.
    active: Vec<usize>,
    /// The best block not known to be invalid. The earliest archived one wins a tie, which is
    /// node policy and gives the same choice after a rebuild.
    best: usize,
    needs_reopen: bool,
}

impl<F: ArchiveFs, I: UtxoIndex, R: ChainRules> ChainStore<F, I, R> {
    /// Opens the store of the network whose genesis block has the ID `genesis_id`, brings the
    /// index up to date with the archive and activates the best chain.
    ///
    /// A new archive starts with `genesis`. `segment_bytes` is as for [`BlockArchive::open`].
    pub fn open(
        fs: F,
        segment_bytes: u64,
        index: I,
        rules: R,
        genesis_id: Hash32,
        genesis: &[u8],
    ) -> Result<Self, StoreError> {
        if rules.link(genesis).is_none_or(|link| link.id != genesis_id) {
            return Err(StoreError::Corrupt {
                at: Position::START,
                reason: "the given genesis block does not have the genesis ID",
            });
        }
        let state = index.state()?;
        if let Some(state) = state.filter(|state| state.genesis_id != genesis_id) {
            return Err(StoreError::WrongNetwork {
                found: state.genesis_id,
            });
        }
        let durable = match (state, index.blocks()?.last()) {
            (None, _) => None,
            (Some(state), Some(last)) => Some(last.at..state.archive_end),
            (Some(_), None) => return Err(StoreError::IndexCorrupt("it has no blocks")),
        };
        let mut archive = BlockArchive::open(fs, genesis_id, segment_bytes, durable)?;
        if archive.end() == Position::START {
            archive.append(genesis)?;
        }
        let mut store = ChainStore {
            archive,
            index,
            rules,
            genesis_id,
            nodes: Vec::new(),
            by_id: HashMap::new(),
            archived_to: Position::START,
            indexed: 0,
            active: Vec::new(),
            best: 0,
            needs_reopen: false,
        };
        if let Some(state) = state {
            store.load_index(&state)?;
            // An index of another copy of the archive most likely differs here.
            store.read_block(store.nodes.len() - 1)?;
        }
        let indexed = store.nodes.len();
        let skipped =
            store.read_archive(state.map_or(Position::START, |state| state.archive_end))?;
        if skipped {
            // The index may be the one that does not fit, so check all of it. This is slow, but
            // rare: the next block stored moves the index's position past the skipped ones.
            for node in 0..indexed {
                store.read_block(node)?;
            }
        }
        store.activate_best()?;
        Ok(store)
    }

    /// ID of the active tip.
    pub fn tip(&self) -> Hash32 {
        // `open` has activated at least the genesis block.
        self.active
            .last()
            .map_or(self.genesis_id, |&tip| self.nodes[tip].entry.id)
    }

    /// Height of the active tip.
    pub fn height(&self) -> u64 {
        self.active.len().saturating_sub(1) as u64
    }

    pub fn index(&self) -> &I {
        &self.index
    }

    /// The archived block with this ID, on any branch.
    pub fn block(&self, id: &Hash32) -> Result<Option<Vec<u8>>, StoreError> {
        match self.by_id.get(id) {
            Some(&node) => self.read_block(node).map(Some),
            None => Ok(None),
        }
    }

    /// Stores a block and follows the best chain, which may now be another one.
    ///
    /// The block is durable once this returns `Active` or `SideBranch`. After an error it may be
    /// stored or not, and may be offered again: errors are local failures and never a verdict on
    /// the block. After [`StoreError::NeedsReopen`] that takes a reopened store.
    pub fn add_block(&mut self, block: &[u8]) -> Result<Added, StoreError> {
        if self.needs_reopen {
            return Err(StoreError::NeedsReopen);
        }
        let Some(link) = self.rules.link(block) else {
            return Ok(Added::Invalid);
        };
        let node = match self.by_id.get(&link.id) {
            Some(&node) => node,
            None => {
                let Some(&parent) = self.by_id.get(&link.parent) else {
                    return Ok(Added::UnknownParent);
                };
                if self.nodes[parent].invalid {
                    return Ok(Added::Invalid);
                }
                let work = self
                    .rules
                    .chain_work(Some(&self.nodes[parent].entry.work), block);
                let Some(work) = work else {
                    return Ok(Added::Invalid);
                };
                let at = self.archive.append(block)?;
                self.archived_to = self.archive.end();
                let entry = BlockEntry {
                    id: link.id,
                    parent: link.parent,
                    work,
                    at,
                };
                self.insert(entry, Some(parent))
            }
        };
        self.activate_best()?;
        Ok(if self.nodes[node].invalid {
            Added::Invalid
        } else if self.is_active(node) {
            Added::Active
        } else {
            Added::SideBranch
        })
    }

    /// Moves the active chain to the best valid one and records all archived blocks in the index.
    ///
    /// `add_block` does this too. Call it to try again after a local failure other than
    /// [`StoreError::NeedsReopen`].
    pub fn activate_best(&mut self) -> Result<(), StoreError> {
        if self.needs_reopen {
            return Err(StoreError::NeedsReopen);
        }
        while self.active.last() != Some(&self.best) {
            if let Some(invalid) = self.move_towards(self.best)? {
                if invalid == 0 {
                    return Err(StoreError::Corrupt {
                        at: Position::START,
                        reason: "the rules refuse the genesis block",
                    });
                }
                self.mark_invalid(invalid);
            }
        }
        if self.indexed < self.nodes.len() {
            self.commit(
                &CoinChanges::new(),
                &BTreeMap::new(),
                self.active.len(),
                &[],
            )?;
        }
        Ok(())
    }

    /// Goes from the active tip to `target` through their common ancestor. Returns the first
    /// invalid block on the way, if there is one.
    ///
    /// The active chain only changes to one that is better than before, or longer. Going to a
    /// better branch is therefore one commit up to the point where the branch is better.
    fn move_towards(&mut self, target: usize) -> Result<Option<usize>, StoreError> {
        let mut path = Vec::new();
        let mut node = target;
        while !self.is_active(node) {
            path.push(node);
            if node == 0 {
                break;
            }
            node = self.nodes[node].parent;
        }
        // Heights below `shared` stay as they are, and `connected` goes on top of them.
        let mut shared = if self.is_active(node) {
            self.nodes[node].height + 1
        } else {
            0
        };

        let old_tip = self.active.last().copied();
        let mut connected = Vec::new();
        let mut pending = CoinChanges::new();
        let mut undo = BTreeMap::new();
        for &node in self.active[shared..].iter().rev() {
            let at = self.nodes[node].entry.at;
            let changes = self.index.undo(at)?.ok_or(StoreError::IndexCorrupt(
                "undo data of an active block is missing",
            ))?;
            pending.extend(changes);
            undo.insert(at, None);
        }

        while let Some(node) = path.pop() {
            let block = self.read_block(node)?;
            let mut coins = Coins {
                index: &self.index,
                pending: &pending,
                changes: CoinChanges::new(),
                undo: CoinChanges::new(),
                read_failed: false,
            };
            let height = (shared + connected.len()) as u64;
            let valid = self.rules.connect(&block, height, &mut coins)?;
            if coins.read_failed {
                return Err(StoreError::Io(std::io::Error::other(
                    "a coin could not be read while a block was checked",
                )));
            }
            let Coins {
                changes,
                undo: before,
                ..
            } = coins;
            if !valid {
                return Ok(Some(node));
            }
            pending.extend(changes);
            undo.insert(self.nodes[node].entry.at, Some(before));
            connected.push(node);

            let work = &self.nodes[node].entry.work;
            let is_better =
                old_tip.is_none_or(|old| self.rules.outworks(work, &self.nodes[old].entry.work));
            if path.is_empty() || (is_better && pending.len() >= COINS_PER_COMMIT) {
                self.commit(&pending, &undo, shared, &connected)?;
                shared = self.active.len();
                connected.clear();
                pending.clear();
                undo.clear();
            }
        }
        Ok(None)
    }

    /// Commits a new active chain, which is the first `shared` blocks of the old one and then
    /// `connected`, along with every archived block the index does not know yet.
    fn commit(
        &mut self,
        coins: &CoinChanges,
        undo: &BTreeMap<Position, Option<CoinChanges>>,
        shared: usize,
        connected: &[usize],
    ) -> Result<(), StoreError> {
        let Some(&tip) = connected.last().or(self.active[..shared].last()) else {
            return Err(StoreError::IndexCorrupt(
                "there is no active chain to commit",
            ));
        };
        let new_blocks: Vec<_> = self.nodes[self.indexed..]
            .iter()
            .map(|node| node.entry.clone())
            .collect();
        let change = IndexChange {
            state: IndexState {
                genesis_id: self.genesis_id,
                tip: self.nodes[tip].entry.id,
                archive_end: self.archived_to,
            },
            new_blocks: &new_blocks,
            coins,
            undo,
        };
        if let Err(e) = self.index.commit(change) {
            self.needs_reopen = true;
            return Err(e);
        }
        self.indexed = self.nodes.len();
        self.active.truncate(shared);
        self.active.extend_from_slice(connected);
        Ok(())
    }

    fn load_index(&mut self, state: &IndexState) -> Result<(), StoreError> {
        for entry in self.index.blocks()? {
            let parent = self.by_id.get(&entry.parent).copied();
            if parent.is_none() && !self.nodes.is_empty() || self.by_id.contains_key(&entry.id) {
                return Err(StoreError::IndexCorrupt("its blocks do not form one tree"));
            }
            self.insert(entry, parent);
        }
        self.indexed = self.nodes.len();
        self.archived_to = state.archive_end;
        let Some(&tip) = self.by_id.get(&state.tip) else {
            return Err(StoreError::IndexCorrupt("its tip is not among its blocks"));
        };
        let mut node = tip;
        self.active.push(node);
        while node != 0 {
            node = self.nodes[node].parent;
            self.active.push(node);
        }
        self.active.reverse();
        Ok(())
    }

    /// Adds the archived blocks from `at` on to the tree, except repeated and unconnected ones.
    fn read_archive(&mut self, mut at: Position) -> Result<bool, StoreError> {
        let mut skipped = false;
        while let Some(record) = self.archive.read(at)? {
            let corrupt = |reason| StoreError::Corrupt {
                at: record.at,
                reason,
            };
            let link = self
                .rules
                .link(&record.block)
                .ok_or(corrupt("the archived block does not parse"))?;
            let parent = self.by_id.get(&link.parent).copied();
            let is_genesis = self.nodes.is_empty();
            if is_genesis && link.id != self.genesis_id {
                return Err(corrupt("the first archived block is not the genesis block"));
            }
            if !is_genesis && parent.is_none() || self.by_id.contains_key(&link.id) {
                // Written while the index of another archive was in use, which cannot always be
                // noticed. Failing here would make the archive useless for good. The block adds
                // nothing to the tree, and can be stored again once its parent is known.
                // `archived_to` stays: it has to be the end of the last block in the tree.
                skipped = true;
                at = record.next;
                continue;
            }
            let parent_work = parent.map(|parent| &self.nodes[parent].entry.work);
            let work = self
                .rules
                .chain_work(parent_work, &record.block)
                .ok_or(corrupt("the archived block's header is invalid"))?;
            let entry = BlockEntry {
                id: link.id,
                parent: link.parent,
                work,
                at: record.at,
            };
            self.insert(entry, parent);
            at = record.next;
            self.archived_to = at;
        }
        Ok(skipped)
    }

    /// Adds a block to the tree. Without a parent it is the genesis block.
    fn insert(&mut self, entry: BlockEntry, parent: Option<usize>) -> usize {
        let node = self.nodes.len();
        let (height, invalid) = parent.map_or((0, false), |parent| {
            (self.nodes[parent].height + 1, self.nodes[parent].invalid)
        });
        self.by_id.insert(entry.id, node);
        self.nodes.push(Node {
            entry,
            parent: parent.unwrap_or(node),
            height,
            invalid,
        });
        self.prefer(node);
        node
    }

    fn prefer(&mut self, node: usize) {
        let (new, best) = (&self.nodes[node], &self.nodes[self.best]);
        if !new.invalid && self.rules.outworks(&new.entry.work, &best.entry.work) {
            self.best = node;
        }
    }

    /// Marks a block and its descendants invalid and looks for the best of the others.
    fn mark_invalid(&mut self, node: usize) {
        self.nodes[node].invalid = true;
        self.best = 0;
        for node in 1..self.nodes.len() {
            self.nodes[node].invalid |= self.nodes[self.nodes[node].parent].invalid;
            self.prefer(node);
        }
    }

    fn is_active(&self, node: usize) -> bool {
        self.active.get(self.nodes[node].height) == Some(&node)
    }

    fn read_block(&self, node: usize) -> Result<Vec<u8>, StoreError> {
        let at = self.nodes[node].entry.at;
        let record = self.archive.read(at)?;
        let record = record.ok_or(StoreError::IndexCorrupt("a block is not in the archive"))?;
        // The archive only vouches for the record, not for its being the one the index means.
        let link = self.rules.link(&record.block);
        if link.is_none_or(|link| link.id != self.nodes[node].entry.id) {
            return Err(StoreError::IndexCorrupt(
                "the archive holds another block at this position",
            ));
        }
        Ok(record.block)
    }
}
