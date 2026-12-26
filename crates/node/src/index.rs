//! The index over the block archive: unspent outputs, the active tip and the known blocks.
//!
//! An index is disposable. Everything in it can be rebuilt from the archive.

use crate::archive::{Position, RecordMark};
use crate::chain::BlockLink;
use crate::error::StoreError;
use core_types::chainwork::ChainWork;
use core_types::Hash32;
use std::collections::{BTreeMap, HashMap};

/// Names one transaction output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutPoint {
    pub txid: Hash32,
    pub vout: u32,
}

/// Coins to write, or to remove where the value is `None`. A coin is whatever bytes the rules
/// chose to store for an unspent output.
pub type CoinChanges = BTreeMap<OutPoint, Option<Vec<u8>>>;

/// An archived block. Blocks are numbered from 0 in archive order, which puts parents before
/// children.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockEntry {
    pub id: Hash32,
    pub parent: Hash32,
    pub timestamp: u64,
    pub n_bits: u32,
    /// Work of the chain that ends in this block.
    pub work: ChainWork,
    pub at: Position,
    /// The parent's number, or its own for genesis.
    pub parent_number: u64,
    pub height: u64,
}

impl BlockEntry {
    pub fn link(&self) -> BlockLink {
        BlockLink {
            id: self.id,
            parent: self.parent,
            timestamp: self.timestamp,
            n_bits: self.n_bits,
        }
    }
}

/// What the index as a whole describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexState {
    pub genesis_id: Hash32,
    /// The active block that the coins belong to.
    pub tip: Hash32,
    /// The last archived block that the index knows. It knows all before it too, and the checksum
    /// ties it to the one archive that holds exactly these.
    pub last_record: RecordMark,
}

/// One atomic update.
#[derive(Debug, Clone, Copy)]
pub struct IndexChange<'a> {
    pub state: IndexState,
    /// Their numbers follow those of the blocks that the index knows.
    pub new_blocks: &'a [BlockEntry],
    /// How many blocks of the old active chain stay, from genesis on.
    pub shared: u64,
    /// The numbers of the blocks that follow these in the new active chain.
    pub connected: &'a [u64],
    pub coins: &'a CoinChanges,
    /// By block position: the coin changes that take a newly active block back, or `None` for a
    /// block that is no longer active.
    pub undo: &'a BTreeMap<Position, Option<CoinChanges>>,
}

/// The whole content of an index, for comparing two of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexContents {
    pub state: Option<IndexState>,
    pub blocks: Vec<BlockEntry>,
    /// Block numbers by height.
    pub active: Vec<u64>,
    pub coins: BTreeMap<OutPoint, Vec<u8>>,
    pub undo: BTreeMap<Position, CoinChanges>,
}

/// Storage for the index.
pub trait UtxoIndex {
    /// The state of the last commit, or `None` for a new index.
    fn state(&self) -> Result<Option<IndexState>, StoreError>;
    /// Up to `count` known blocks from number `from` on. There are fewer only at the end.
    fn blocks(&self, from: u64, count: usize) -> Result<Vec<BlockEntry>, StoreError>;
    /// The block with this number.
    fn block(&self, number: u64) -> Result<Option<BlockEntry>, StoreError>;
    /// The number of the block with this ID.
    fn number(&self, id: &Hash32) -> Result<Option<u64>, StoreError>;
    /// The number of the active block at `height`.
    fn active(&self, height: u64) -> Result<Option<u64>, StoreError>;
    fn coin(&self, outpoint: &OutPoint) -> Result<Option<Vec<u8>>, StoreError>;
    /// The changes that take back the active block at `at`.
    fn undo(&self, at: Position) -> Result<Option<CoinChanges>, StoreError>;
    /// Applies all of `change` or none of it, durably if the index is durable at all.
    ///
    /// After an error it is unknown which of the two happened, until the index is reopened.
    fn commit(&mut self, change: IndexChange<'_>) -> Result<(), StoreError>;
    /// Loads everything into memory.
    fn contents(&self) -> Result<IndexContents, StoreError>;
}

/// The reference index: plain maps in memory, rebuilt on every start.
#[derive(Debug, Clone, Default)]
pub struct MemoryIndex {
    state: Option<IndexState>,
    blocks: Vec<BlockEntry>,
    numbers: HashMap<Hash32, u64>,
    active: Vec<u64>,
    coins: BTreeMap<OutPoint, Vec<u8>>,
    undo: BTreeMap<Position, CoinChanges>,
}

/// The item at `place`, which is not there if it is beyond what memory can hold.
fn item<T: Clone>(items: &[T], place: u64) -> Option<T> {
    items.get(usize::try_from(place).ok()?).cloned()
}

impl UtxoIndex for MemoryIndex {
    fn state(&self) -> Result<Option<IndexState>, StoreError> {
        Ok(self.state)
    }

    fn blocks(&self, from: u64, count: usize) -> Result<Vec<BlockEntry>, StoreError> {
        let from = usize::try_from(from).unwrap_or(usize::MAX);
        Ok(self.blocks.iter().skip(from).take(count).cloned().collect())
    }

    fn block(&self, number: u64) -> Result<Option<BlockEntry>, StoreError> {
        Ok(item(&self.blocks, number))
    }

    fn number(&self, id: &Hash32) -> Result<Option<u64>, StoreError> {
        Ok(self.numbers.get(id).copied())
    }

    fn active(&self, height: u64) -> Result<Option<u64>, StoreError> {
        Ok(item(&self.active, height))
    }

    fn coin(&self, outpoint: &OutPoint) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.coins.get(outpoint).cloned())
    }

    fn undo(&self, at: Position) -> Result<Option<CoinChanges>, StoreError> {
        Ok(self.undo.get(&at).cloned())
    }

    fn commit(&mut self, change: IndexChange<'_>) -> Result<(), StoreError> {
        self.state = Some(change.state);
        for block in change.new_blocks {
            self.numbers.insert(block.id, self.blocks.len() as u64);
            self.blocks.push(block.clone());
        }
        self.active.truncate(change.shared as usize);
        self.active.extend_from_slice(change.connected);
        for (outpoint, coin) in change.coins {
            match coin {
                Some(coin) => self.coins.insert(*outpoint, coin.clone()),
                None => self.coins.remove(outpoint),
            };
        }
        for (at, undo) in change.undo {
            match undo {
                Some(undo) => self.undo.insert(*at, undo.clone()),
                None => self.undo.remove(at),
            };
        }
        Ok(())
    }

    fn contents(&self) -> Result<IndexContents, StoreError> {
        Ok(IndexContents {
            state: self.state,
            blocks: self.blocks.clone(),
            active: self.active.clone(),
            coins: self.coins.clone(),
            undo: self.undo.clone(),
        })
    }
}
