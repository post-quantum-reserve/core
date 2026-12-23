//! The index over the block archive: unspent outputs, the active tip and the known blocks.
//!
//! An index is disposable. Everything in it can be rebuilt from the archive.

use crate::archive::{Position, RecordMark};
use crate::chain::BlockLink;
use crate::error::StoreError;
use core_types::chainwork::ChainWork;
use core_types::Hash32;
use std::collections::BTreeMap;

/// Names one transaction output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OutPoint {
    pub txid: Hash32,
    pub vout: u32,
}

/// Coins to write, or to remove where the value is `None`. A coin is whatever bytes the rules
/// chose to store for an unspent output.
pub type CoinChanges = BTreeMap<OutPoint, Option<Vec<u8>>>;

/// An archived block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockEntry {
    pub id: Hash32,
    pub parent: Hash32,
    pub timestamp: u64,
    pub n_bits: u32,
    /// Work of the chain that ends in this block.
    pub work: ChainWork,
    pub at: Position,
}

impl BlockEntry {
    pub fn new(link: BlockLink, work: ChainWork, at: Position) -> BlockEntry {
        BlockEntry {
            id: link.id,
            parent: link.parent,
            timestamp: link.timestamp,
            n_bits: link.n_bits,
            work,
            at,
        }
    }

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
    pub new_blocks: &'a [BlockEntry],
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
    pub coins: BTreeMap<OutPoint, Vec<u8>>,
    pub undo: BTreeMap<Position, CoinChanges>,
}

/// Storage for the index.
pub trait UtxoIndex {
    /// The state of the last commit, or `None` for a new index.
    fn state(&self) -> Result<Option<IndexState>, StoreError>;
    /// All known blocks, in archive order.
    fn blocks(&self) -> Result<Vec<BlockEntry>, StoreError>;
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
    coins: BTreeMap<OutPoint, Vec<u8>>,
    undo: BTreeMap<Position, CoinChanges>,
}

impl UtxoIndex for MemoryIndex {
    fn state(&self) -> Result<Option<IndexState>, StoreError> {
        Ok(self.state)
    }

    fn blocks(&self) -> Result<Vec<BlockEntry>, StoreError> {
        Ok(self.blocks.clone())
    }

    fn coin(&self, outpoint: &OutPoint) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.coins.get(outpoint).cloned())
    }

    fn undo(&self, at: Position) -> Result<Option<CoinChanges>, StoreError> {
        Ok(self.undo.get(&at).cloned())
    }

    fn commit(&mut self, change: IndexChange<'_>) -> Result<(), StoreError> {
        self.state = Some(change.state);
        self.blocks.extend_from_slice(change.new_blocks);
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
            coins: self.coins.clone(),
            undo: self.undo.clone(),
        })
    }
}
