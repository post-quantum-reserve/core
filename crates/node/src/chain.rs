//! Keeps the block archive and the index in step, and follows the best chain (#86 §2, RFC-006
//! §6.1 and §6.2).
//!
//! A block is durable in the archive before the index refers to it, and one index commit carries
//! the coin changes, the tip and the archive position together. The index can therefore only be
//! behind the archive. [`ChainStore::open`] catches it up by reading the archive from the index's
//! position. For a new or deleted index that position is the start, so rebuilding the index is
//! the same code as a normal start.
//!
//! The index names its last archived block with a [`RecordMark`], whose checksum covers the whole
//! archive up to there. An index of another archive is therefore refused, even one that differs
//! in a single early block.
//!
//! Status: Rust-only prototype. Validity, chain work and the comparison of two chains are not
//! decided here but asked of [`ChainRules`]. No implementation of it may be used outside tests
//! before its rules pass `ARCHITECTURE.md` §8(a).

use crate::archive::{BlockArchive, Position, RecordMark};
use crate::error::StoreError;
use crate::fs::ArchiveFs;
use crate::index::{BlockEntry, CoinChanges, IndexChange, IndexState, OutPoint, UtxoIndex};
pub use core_types::chain_rules::BlockLink;
use core_types::chainwork::ChainWork;
use core_types::Hash32;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Changed coins held in memory before they are committed, unless a reorganization needs more.
const COINS_PER_COMMIT: usize = 100_000;

/// How many archived blocks may wait for the index while it is rebuilt.
const BLOCKS_PER_COMMIT: usize = 1_000;

/// How many blocks to read from the index at once when all are looked at.
const BLOCKS_PER_READ: usize = 1_000;

/// How many of the blocks before a new one the rules can see, besides genesis: the median time
/// rule needs 11 (`rfcs/specs/wave2-tier1-consensus.md` §3.2).
pub const RECENT_ANCESTORS: usize = 11;

/// The consensus rules that storage depends on.
///
/// Every method must be deterministic, or a rebuilt index can differ from the one it replaces.
/// The rules answer only for the block. A local failure, such as an error from [`Coins`], is
/// returned as an error and never as "invalid".
///
/// The rules must not remember blocks themselves: after a restart the store does not show them the
/// known ones again. What they need of earlier headers is in [`Ancestors`].
pub trait ChainRules {
    /// Reads a block's [`BlockLink`], or returns `None` if the bytes are not a block whose body
    /// matches its header. The ID of a block refused here is not remembered.
    fn link(&self, block: &[u8]) -> Option<BlockLink>;

    /// Checks the header of `block` against the chain it extends and returns the work of the chain
    /// that ends in it, or `None` if the header is invalid. Without ancestors, `block` is the
    /// genesis block.
    ///
    /// This runs before a block is archived. A block refused here is not remembered.
    fn chain_work(&self, ancestors: Option<&Ancestors<'_>>, block: &[u8]) -> Option<ChainWork>;

    /// Whether a chain with work `a` is strictly better than one with work `b`.
    fn outworks(&self, a: &ChainWork, b: &ChainWork) -> bool;

    /// Checks `block` at `height` on top of `coins` and applies it to them. Returns whether it is
    /// valid. The changes made for an invalid block are dropped.
    fn connect(&self, block: &[u8], height: u64, coins: &mut Coins<'_>)
        -> Result<bool, StoreError>;
}

/// What the store knows about the end of a chain without reading it again.
#[derive(Debug, Clone)]
struct ChainEnd {
    /// The number of its last block.
    number: u64,
    /// The height of its last block.
    height: u64,
    work: ChainWork,
    /// Its last [`RECENT_ANCESTORS`] blocks, or all of them if there are fewer. The oldest comes
    /// first.
    recent: Vec<BlockLink>,
}

/// The chain that a block extends, on whichever branch that is. It is never empty.
///
/// All of it was read before the rules see it, so nothing here can fail and a local fault cannot
/// look like an invalid header.
pub struct Ancestors<'a> {
    genesis: BlockLink,
    end: &'a ChainEnd,
}

impl Ancestors<'_> {
    /// Height of the new block, which is the number of its ancestors.
    pub fn height(&self) -> u64 {
        self.end.height + 1
    }

    /// Work of the chain that ends in the parent.
    pub fn parent_work(&self) -> &ChainWork {
        &self.end.work
    }

    pub fn genesis(&self) -> BlockLink {
        self.genesis
    }

    /// The last [`RECENT_ANCESTORS`] ancestors, or all of them if there are fewer. The oldest comes
    /// first and the parent last.
    pub fn recent(&self) -> Vec<BlockLink> {
        self.end.recent.clone()
    }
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
    /// Asks the rules about the coins of `index` after the `pending` changes. Returns the answer,
    /// the changes that they made and, for each changed coin, what it was before.
    ///
    /// Every such question goes through here, so that a failed read is an error even if the rules
    /// took it for a missing coin.
    pub(crate) fn ask<T>(
        index: &dyn UtxoIndex,
        pending: &CoinChanges,
        question: impl FnOnce(&mut Coins<'_>) -> Result<T, StoreError>,
    ) -> Result<(T, CoinChanges, CoinChanges), StoreError> {
        let mut coins = Coins {
            index,
            pending,
            changes: CoinChanges::new(),
            undo: CoinChanges::new(),
            read_failed: false,
        };
        let answer = question(&mut coins)?;
        if coins.read_failed {
            return Err(StoreError::Io(std::io::Error::other(
                "a coin could not be read while the rules were asked",
            )));
        }
        Ok((answer, coins.changes, coins.undo))
    }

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

/// The block archive, its index and the tree of blocks.
///
/// The tree is in the index, because it grows with the chain. In memory are only the blocks that the
/// index does not know yet, those that could be the best and those found invalid. The work in their
/// headers makes the last two expensive to add to.
#[derive(Debug)]
pub struct ChainStore<F, I, R> {
    archive: BlockArchive<F>,
    index: I,
    rules: R,
    genesis: BlockLink,
    /// The archive's last record. `None` before genesis.
    last_record: Option<RecordMark>,
    /// How many blocks the index knows.
    indexed: u64,
    /// The archived blocks after these, and their numbers by ID.
    fresh: Vec<BlockEntry>,
    fresh_numbers: HashMap<Hash32, u64>,
    /// The number of blocks in the active chain, which is the one the index describes. 0 for a new
    /// index.
    active_len: u64,
    /// The end of the active chain, or the genesis block before there is one.
    tip: ChainEnd,
    /// Number and work of each block that is not known to be invalid and has at least the work of
    /// the active tip, in archive order. The active tip is one of them.
    candidates: Vec<(u64, ChainWork)>,
    /// The candidate that wins a tie. Kept in memory only.
    preferred: Option<u64>,
    /// Blocks known to be invalid, with all their descendants. Kept in memory only: after a restart
    /// they are checked again, so that a verdict caused by a local fault cannot last.
    invalid: HashSet<u64>,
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
        let link = rules.link(genesis).filter(|link| link.id == genesis_id);
        let genesis_link = link.ok_or(StoreError::Corrupt {
            at: Position::START,
            reason: "the given genesis block does not have the genesis ID",
        })?;
        let state = index.state()?;
        if let Some(state) = state.filter(|state| state.genesis_id != genesis_id) {
            return Err(StoreError::WrongNetwork {
                found: state.genesis_id,
            });
        }
        let last_record = state.map(|state| state.last_record);
        let mut archive = BlockArchive::open(fs, genesis_id, segment_bytes, last_record)?;
        if archive.end() == Position::START {
            archive.append(genesis)?;
        }
        let mut store = ChainStore {
            archive,
            index,
            rules,
            genesis: genesis_link,
            last_record,
            indexed: 0,
            fresh: Vec::new(),
            fresh_numbers: HashMap::new(),
            active_len: 0,
            tip: ChainEnd {
                number: 0,
                height: 0,
                work: ChainWork::ZERO,
                recent: vec![genesis_link],
            },
            candidates: Vec::new(),
            preferred: None,
            invalid: HashSet::new(),
            needs_reopen: false,
        };
        if let Some(state) = state {
            store.load_index(&state)?;
        }
        store.read_archive(last_record.map_or(Position::START, |record| record.end))?;
        store.activate_best()?;
        Ok(store)
    }

    /// ID of the active tip.
    pub fn tip(&self) -> Hash32 {
        self.tip.recent.last().map_or(self.genesis.id, |tip| tip.id)
    }

    /// Height of the active tip.
    pub fn height(&self) -> u64 {
        self.tip.height
    }

    /// The active chain, as the rules for the next block on it see it.
    pub fn tip_ancestors(&self) -> Ancestors<'_> {
        self.ancestors(&self.tip)
    }

    /// The block of the active chain at `height`.
    pub fn active_block(&self, height: u64) -> Result<Option<BlockEntry>, StoreError> {
        let number = self.index.active(height)?;
        number.map(|number| self.entry(number)).transpose()
    }

    /// The height of the block with this ID, if it is in the active chain.
    pub fn active_height(&self, id: &Hash32) -> Result<Option<u64>, StoreError> {
        let Some(number) = self.number(id)? else {
            return Ok(None);
        };
        let height = self.entry(number)?.height;
        Ok(self.is_active(number, height)?.then_some(height))
    }

    pub fn index(&self) -> &I {
        &self.index
    }

    /// The index and the rules, unless the store must be reopened before it is used again.
    pub(crate) fn parts(&self) -> Result<(&I, &R), StoreError> {
        if self.needs_reopen || self.archive.needs_reopen() {
            return Err(StoreError::NeedsReopen);
        }
        Ok((&self.index, &self.rules))
    }

    /// The archived block with this ID, on any branch.
    pub fn block(&self, id: &Hash32) -> Result<Option<Vec<u8>>, StoreError> {
        let number = self.number(id)?;
        let entry = number.map(|number| self.entry(number)).transpose()?;
        entry.map(|entry| self.read_block(&entry)).transpose()
    }

    /// The length of the archived block with this ID, on any branch. Its record is checked now, so
    /// that [`ChainStore::read_part`] can read it in parts.
    pub fn block_size(&self, id: &Hash32) -> Result<Option<u32>, StoreError> {
        let Some(number) = self.number(id)? else {
            return Ok(None);
        };
        let record = self.archive.read(self.entry(number)?.at)?;
        let record = record.ok_or(StoreError::IndexCorrupt("a block is not in the archive"))?;
        // The archive stores no block longer than `MAX_BLOCK_BYTES`.
        Ok(Some(record.block.len() as u32))
    }

    /// Fills `part` with the bytes of an archived block from `offset` on. Ask for its
    /// [`ChainStore::block_size`] first.
    pub fn read_part(&self, id: &Hash32, offset: u64, part: &mut [u8]) -> Result<(), StoreError> {
        let number = self.number(id)?;
        let number = number.ok_or(StoreError::IndexCorrupt("no block with this ID"))?;
        let start = self.entry(number)?.at;
        self.archive.read_part(start, offset, part)
    }

    /// The earliest block known to be invalid among this archived one and its ancestors.
    pub fn first_invalid(&self, id: &Hash32) -> Result<Option<Hash32>, StoreError> {
        let mut first = None;
        let mut next = self.number(id)?;
        // Descendants of an invalid block are invalid too, so the first one ends the chain of them.
        while let Some(number) = next.filter(|number| self.invalid.contains(number)) {
            let entry = self.entry(number)?;
            first = Some(entry.id);
            next = Some(entry.parent_number);
        }
        Ok(first)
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
        let number = match self.number(&link.id)? {
            Some(number) => number,
            None => {
                let Some(parent) = self.number(&link.parent)? else {
                    return Ok(Added::UnknownParent);
                };
                if self.invalid.contains(&parent) {
                    return Ok(Added::Invalid);
                }
                let parent = self.chain_end(parent)?;
                let ancestors = self.ancestors(&parent);
                let Some(work) = self.rules.chain_work(Some(&ancestors), block) else {
                    return Ok(Added::Invalid);
                };
                let record = self.archive.append(block)?;
                self.insert(link, work, record, Some(&parent))
            }
        };
        self.activate_best()?;
        Ok(if self.invalid.contains(&number) {
            Added::Invalid
        } else if self.is_active(number, self.entry(number)?.height)? {
            Added::Active
        } else {
            Added::SideBranch
        })
    }

    /// Like [`ChainStore::add_block`], but this block wins a tie, also against the active tip. It never
    /// wins against more work.
    ///
    /// Which of two chains with the same work a node follows is its own policy. After a restart, the
    /// block that was stored first wins again.
    pub fn prefer_block(&mut self, block: &[u8]) -> Result<Added, StoreError> {
        let added = self.add_block(block)?;
        if added != Added::SideBranch {
            return Ok(added);
        }
        let id = self.rules.link(block).map(|link| link.id);
        let number = id.map(|id| self.number(&id)).transpose()?.flatten();
        let work = |number| self.candidates.iter().find(|(n, _)| Some(*n) == number);
        let tip = self.number(&self.tip())?;
        // With less work, it would only forget the choice that led to this tip.
        if work(number).map(|(_, work)| work) != work(tip).map(|(_, work)| work) {
            return Ok(added);
        }
        let before = std::mem::replace(&mut self.preferred, number);
        let done = self.activate_best();
        if done.is_err() || number.is_some_and(|number| self.invalid.contains(&number)) {
            self.preferred = before;
        }
        done?;
        self.add_block(block)
    }

    /// Moves the active chain to the best valid one and records all archived blocks in the index.
    ///
    /// `add_block` does this too. Call it to try again after a local failure other than
    /// [`StoreError::NeedsReopen`].
    pub fn activate_best(&mut self) -> Result<(), StoreError> {
        if self.needs_reopen {
            return Err(StoreError::NeedsReopen);
        }
        loop {
            // The active tip is a candidate, and a new store has its genesis block.
            let best = self
                .best()
                .ok_or(StoreError::IndexCorrupt("it has no best block"))?;
            if self.active_len > 0 && self.tip.number == best {
                break;
            }
            if let Some(invalid) = self.move_towards(best)? {
                if invalid == 0 {
                    return Err(StoreError::Corrupt {
                        at: Position::START,
                        reason: "the rules refuse the genesis block",
                    });
                }
                self.mark_invalid(invalid)?;
            }
        }
        if !self.fresh.is_empty() {
            let (coins, undo) = (CoinChanges::new(), BTreeMap::new());
            self.commit(&coins, &undo, self.active_len, &[])?;
        }
        Ok(())
    }

    /// Goes from the active tip to `target` through their common ancestor. Returns the first
    /// invalid block on the way, if there is one.
    ///
    /// The active chain only changes to one that is better than before, or longer. Going to a
    /// better branch is therefore one commit up to the point where the branch is better.
    fn move_towards(&mut self, target: u64) -> Result<Option<u64>, StoreError> {
        let mut path = Vec::new();
        let mut number = target;
        // Heights below `shared` stay as they are, and `connected` goes on top of them.
        let mut shared = loop {
            let entry = self.entry(number)?;
            if self.is_active(number, entry.height)? {
                break entry.height + 1;
            }
            path.push(number);
            if number == 0 {
                break 0;
            }
            number = entry.parent_number;
        };

        let old_work = (self.active_len > 0).then_some(self.tip.work);
        let mut connected = Vec::new();
        let mut pending = CoinChanges::new();
        let mut undo = BTreeMap::new();
        for height in (shared..self.active_len).rev() {
            let block = self.active_block(height)?;
            let block = block.ok_or(StoreError::IndexCorrupt("an active block is missing"))?;
            let at = block.at;
            let changes = self.index.undo(at)?.ok_or(StoreError::IndexCorrupt(
                "undo data of an active block is missing",
            ))?;
            pending.extend(changes);
            undo.insert(at, None);
        }

        while let Some(number) = path.pop() {
            let entry = self.entry(number)?;
            let block = self.read_block(&entry)?;
            let (valid, changes, before) = Coins::ask(&self.index, &pending, |coins| {
                self.rules.connect(&block, entry.height, coins)
            })?;
            if !valid {
                return Ok(Some(number));
            }
            pending.extend(changes);
            undo.insert(entry.at, Some(before));
            connected.push(number);

            let is_better = old_work.is_none_or(|old| self.rules.outworks(&entry.work, &old));
            if path.is_empty() || (is_better && pending.len() >= COINS_PER_COMMIT) {
                self.commit(&pending, &undo, shared, &connected)?;
                shared = self.active_len;
                connected.clear();
                pending.clear();
                undo.clear();
            }
        }
        Ok(None)
    }

    /// Commits a new active chain, which is the first `shared` blocks of the old one and then
    /// `connected`, along with every archived block the index does not know yet. If `connected` is
    /// empty, the active chain must stay as it is.
    fn commit(
        &mut self,
        coins: &CoinChanges,
        undo: &BTreeMap<Position, Option<CoinChanges>>,
        shared: u64,
        connected: &[u64],
    ) -> Result<(), StoreError> {
        // Nothing may be left to read after the index has changed.
        let tip = match connected.last() {
            Some(&number) => self.chain_end(number)?,
            None => self.tip.clone(),
        };
        let (Some(link), Some(last_record)) = (tip.recent.last(), self.last_record) else {
            return Err(StoreError::IndexCorrupt(
                "there is no active chain to commit",
            ));
        };
        let change = IndexChange {
            state: IndexState {
                genesis_id: self.genesis.id,
                tip: link.id,
                last_record,
            },
            new_blocks: &self.fresh,
            shared,
            connected,
            coins,
            undo,
        };
        if let Err(e) = self.index.commit(change) {
            self.needs_reopen = true;
            return Err(e);
        }
        self.indexed += self.fresh.len() as u64;
        self.fresh.clear();
        self.fresh_numbers.clear();
        self.active_len = shared + connected.len() as u64;
        self.tip = tip;
        let (rules, tip) = (&self.rules, &self.tip.work);
        self.candidates
            .retain(|(_, work)| !rules.outworks(tip, work));
        Ok(())
    }

    fn load_index(&mut self, state: &IndexState) -> Result<(), StoreError> {
        if self.index.block(0)?.map(|block| block.id) != Some(self.genesis.id) {
            return Err(StoreError::IndexCorrupt(
                "its first block is not the genesis block",
            ));
        }
        let tip = self.index.number(&state.tip)?;
        let tip = tip.ok_or(StoreError::IndexCorrupt("its tip is not among its blocks"))?;
        let no_tree = StoreError::IndexCorrupt("its blocks do not form one tree");
        let tip_entry = self.index.block(tip)?;
        let Some(BlockEntry { work, height, .. }) = tip_entry else {
            return Err(no_tree);
        };

        let mut last: Option<BlockEntry> = None;
        loop {
            let blocks = self.index.blocks(self.indexed, BLOCKS_PER_READ)?;
            let is_end = blocks.len() < BLOCKS_PER_READ;
            for entry in blocks {
                let number = self.indexed;
                let fits = match &last {
                    None => (entry.parent_number, entry.height) == (0, 0),
                    // The parent is nearly always the block before.
                    Some(last) => {
                        let far = if entry.parent_number < number - 1 {
                            self.index.block(entry.parent_number)?
                        } else {
                            None
                        };
                        let parent = far.as_ref().unwrap_or(last);
                        entry.parent_number < number
                            && (entry.parent, entry.height) == (parent.id, parent.height + 1)
                    }
                };
                if !fits {
                    return Err(no_tree);
                }
                if !self.rules.outworks(&work, &entry.work) {
                    self.candidates.push((number, entry.work));
                }
                self.indexed += 1;
                last = Some(entry);
            }
            if is_end {
                break;
            }
        }
        if last.map(|entry| entry.at) != Some(state.last_record.start) {
            return Err(StoreError::IndexCorrupt(
                "its last block is not at its last record",
            ));
        }
        if self.index.active(height)? != Some(tip) || self.index.active(height + 1)?.is_some() {
            return Err(StoreError::IndexCorrupt(
                "its active chain does not end in its tip",
            ));
        }
        self.tip = self.chain_end(tip)?;
        self.active_len = height + 1;
        Ok(())
    }

    /// Adds the archived blocks from `at` on to the tree.
    fn read_archive(&mut self, mut at: Position) -> Result<(), StoreError> {
        while let Some(record) = self.archive.read(at)? {
            let corrupt = |reason| StoreError::Corrupt {
                at: record.mark.start,
                reason,
            };
            let link = self
                .rules
                .link(&record.block)
                .ok_or(corrupt("the archived block does not parse"))?;
            let is_genesis = self.next_number() == 0;
            if is_genesis && link.id != self.genesis.id {
                return Err(corrupt("the first archived block is not the genesis block"));
            }
            let parent = if is_genesis {
                None
            } else {
                let number = self.number(&link.parent)?;
                let number =
                    number.ok_or(corrupt("the archived block's parent is not before it"))?;
                Some(self.chain_end(number)?)
            };
            if self.number(&link.id)?.is_some() {
                return Err(corrupt("the block is archived twice"));
            }
            let ancestors = parent.as_ref().map(|parent| self.ancestors(parent));
            let work = self
                .rules
                .chain_work(ancestors.as_ref(), &record.block)
                .ok_or(corrupt("the archived block's header is invalid"))?;
            self.insert(link, work, record.mark, parent.as_ref());
            at = record.mark.end;
            if self.fresh.len() >= BLOCKS_PER_COMMIT {
                self.activate_best()?;
            }
        }
        Ok(())
    }

    fn ancestors<'a>(&self, end: &'a ChainEnd) -> Ancestors<'a> {
        Ancestors {
            genesis: self.genesis,
            end,
        }
    }

    /// Adds a block, whose record is now the archive's last, to the tree. Without a parent it is the
    /// genesis block. Returns its number.
    fn insert(
        &mut self,
        link: BlockLink,
        work: ChainWork,
        record: RecordMark,
        parent: Option<&ChainEnd>,
    ) -> u64 {
        let number = self.next_number();
        self.last_record = Some(record);
        self.fresh_numbers.insert(link.id, number);
        self.fresh.push(BlockEntry {
            id: link.id,
            parent: link.parent,
            timestamp: link.timestamp,
            n_bits: link.n_bits,
            work,
            at: record.start,
            parent_number: parent.map_or(number, |parent| parent.number),
            height: parent.map_or(0, |parent| parent.height + 1),
        });
        if parent.is_some_and(|parent| self.invalid.contains(&parent.number)) {
            self.invalid.insert(number);
        } else if self.active_len == 0 || !self.rules.outworks(&self.tip.work, &work) {
            self.candidates.push((number, work));
        }
        number
    }

    /// The best block not known to be invalid. The preferred one wins a tie, or else the earliest
    /// archived one, which is node policy and gives the same choice after a rebuild.
    fn best(&self) -> Option<u64> {
        let preferred = |(number, _): &&(u64, ChainWork)| Some(*number) == self.preferred;
        let preferred = self.candidates.iter().find(preferred);
        let best = preferred.into_iter().chain(&self.candidates);
        let best = best.reduce(|best, new| {
            if self.rules.outworks(&new.1, &best.1) {
                new
            } else {
                best
            }
        });
        best.map(|&(number, _)| number)
    }

    /// Marks a block and its descendants invalid. After an error none of them is marked.
    fn mark_invalid(&mut self, number: u64) -> Result<(), StoreError> {
        let mut found = HashSet::from([number]);
        let mut next = number + 1;
        while next < self.next_number() {
            let blocks = if next < self.indexed {
                self.index.blocks(next, BLOCKS_PER_READ)?
            } else {
                self.fresh[(next - self.indexed) as usize..].to_vec()
            };
            if blocks.is_empty() {
                return Err(StoreError::IndexCorrupt("a block is missing"));
            }
            for (number, entry) in (next..).zip(&blocks) {
                if found.contains(&entry.parent_number) {
                    found.insert(number);
                }
            }
            next += blocks.len() as u64;
        }
        self.candidates
            .retain(|(number, _)| !found.contains(number));
        self.invalid.extend(found);
        Ok(())
    }

    fn next_number(&self) -> u64 {
        self.indexed + self.fresh.len() as u64
    }

    /// The number of the archived block with this ID, on any branch.
    fn number(&self, id: &Hash32) -> Result<Option<u64>, StoreError> {
        match self.fresh_numbers.get(id) {
            Some(&number) => Ok(Some(number)),
            None => self.index.number(id),
        }
    }

    /// The archived block with this number, which must exist.
    fn entry(&self, number: u64) -> Result<BlockEntry, StoreError> {
        let entry = match number.checked_sub(self.indexed) {
            Some(place) => self.fresh.get(place as usize).cloned(),
            None => self.index.block(number)?,
        };
        entry.ok_or(StoreError::IndexCorrupt("a block is missing"))
    }

    /// The end of the chain whose last block has this number.
    fn chain_end(&self, number: u64) -> Result<ChainEnd, StoreError> {
        if self.active_len > 0 && number == self.tip.number {
            return Ok(self.tip.clone());
        }
        let mut entry = self.entry(number)?;
        let (height, work) = (entry.height, entry.work);
        let mut recent = vec![entry.link()];
        while recent.len() < RECENT_ANCESTORS && entry.height > 0 {
            entry = self.entry(entry.parent_number)?;
            recent.push(entry.link());
        }
        recent.reverse();
        Ok(ChainEnd {
            number,
            height,
            work,
            recent,
        })
    }

    /// Whether the block with this number and height is in the active chain.
    fn is_active(&self, number: u64, height: u64) -> Result<bool, StoreError> {
        Ok(height < self.active_len && self.index.active(height)? == Some(number))
    }

    fn read_block(&self, entry: &BlockEntry) -> Result<Vec<u8>, StoreError> {
        let record = self.archive.read(entry.at)?;
        let record = record.ok_or(StoreError::IndexCorrupt("a block is not in the archive"))?;
        // The archive only vouches for the record, not for its being the one the index means.
        let link = self.rules.link(&record.block);
        if link.is_none_or(|link| link.id != entry.id) {
            return Err(StoreError::IndexCorrupt(
                "the archive holds another block at this position",
            ));
        }
        Ok(record.block)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::DirFs;
    use crate::index::MemoryIndex;
    use core_types::u256::U256;

    /// Blocks of an ID and a parent, each with a work of 1.
    struct Tiny;

    impl ChainRules for Tiny {
        fn link(&self, block: &[u8]) -> Option<BlockLink> {
            let (id, parent) = block.split_first_chunk()?;
            Some(BlockLink {
                id: *id,
                parent: *parent.first_chunk()?,
                timestamp: 0,
                n_bits: 0,
            })
        }

        fn chain_work(&self, ancestors: Option<&Ancestors<'_>>, _: &[u8]) -> Option<ChainWork> {
            let Some(ancestors) = ancestors else {
                return Some(ChainWork::ZERO);
            };
            ancestors.parent_work().checked_add(&U256::ONE)
        }

        fn outworks(&self, a: &ChainWork, b: &ChainWork) -> bool {
            a > b
        }

        fn connect(&self, _: &[u8], _: u64, _: &mut Coins<'_>) -> Result<bool, StoreError> {
            Ok(true)
        }
    }

    /// What is in memory must not grow with the chain, or with the branches that have lost.
    #[test]
    fn only_the_tip_and_its_rivals_stay_in_memory() {
        let dir = std::env::temp_dir().join(format!("node-rivals-{}", std::process::id()));
        let id = |n: u8| [n; 32];
        let genesis = [id(0), id(0)].concat();
        let open = |index| {
            let fs = DirFs::open(&dir).unwrap();
            ChainStore::open(fs, 1 << 20, index, Tiny, id(0), &genesis).unwrap()
        };
        let mut store = open(MemoryIndex::default());
        for n in 1..=50 {
            for block in [n, 100 + n] {
                store.add_block(&[id(block), id(n - 1)].concat()).unwrap();
            }
        }
        assert_eq!(store.tip(), id(50));
        for index in [store.index.clone(), MemoryIndex::default()] {
            assert_eq!(store.candidates.len(), 2);
            assert!(store.fresh.is_empty() && store.fresh_numbers.is_empty());
            // Only one store at a time can have the directory.
            drop(store);
            store = open(index);
        }
        assert_eq!(store.candidates.len(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
