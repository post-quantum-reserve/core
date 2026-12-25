//! The database of the header tree in [`super::headers`].
//!
//! The file is disposable: without it, the node reads the headers of its own blocks from the block
//! store, and fetches the others again.

use crate::chain::BlockLink;
use crate::error::StoreError;
use crate::redb_index::{begin_write, builder, bytes, database, open_file};
use core_types::chainwork::ChainWork;
use core_types::codec::{BlockHeader, Wire, HEADER_BYTES};
use core_types::Hash32;
use redb::backends::InMemoryBackend;
use redb::{
    Database, Durability, ReadOnlyTable, ReadableDatabase, ReadableTable, StorageBackend, Table,
    TableDefinition, WriteTransaction,
};
use std::path::Path;

use super::headers::link;

/// Page cache for [`HeaderStore::open`]. Nearly all the memory that stored headers take, however many
/// there are.
pub const HEADER_CACHE_BYTES: usize = 32 << 20;

/// Also to be raised when the header rules change, because stored headers are not checked again.
const FORMAT_VERSION: u32 = 1;

const STATE_BYTES: usize = 36;
/// The bytes of a row before the header.
const NODE_BYTES: usize = 104;
const ROW_BYTES: usize = NODE_BYTES + HEADER_BYTES;

/// Single row. Format version, genesis ID.
const STATE: TableDefinition<(), &[u8; STATE_BYTES]> = TableDefinition::new("state");
/// The number of each header by its ID. Headers are numbered in the order they were stored, so a
/// parent has a lower number than its children.
const NUMBERS: TableDefinition<&[u8; 32], u64> = TableDefinition::new("numbers");
/// By number. ID, height, number of the parent, number of the jump, work, header.
const HEADERS: TableDefinition<u64, &[u8; ROW_BYTES]> = TableDefinition::new("headers");
/// Single row. The number of the last header of the best chain.
const TIP: TableDefinition<(), u64> = TableDefinition::new("tip");
/// The numbers of the settled chain by height.
const SETTLED: TableDefinition<u64, u64> = TableDefinition::new("settled");
/// The same of the active chain.
const ACTIVE: TableDefinition<u64, u64> = TableDefinition::new("active");
/// The headers on neither of these two chains, with the numbers of their parents.
const SIDE: TableDefinition<u64, u64> = TableDefinition::new("side");

/// A stored header, without the header itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Node {
    pub number: u64,
    pub id: Hash32,
    pub height: u64,
    /// The number of the parent. For genesis, its own.
    pub parent: u64,
    /// The number of an earlier header of its chain, see [`jump`].
    pub jump: u64,
    pub work: ChainWork,
}

impl Node {
    pub fn genesis(id: Hash32) -> Self {
        Node {
            number: 0,
            id,
            height: 0,
            parent: 0,
            jump: 0,
            work: ChainWork::ZERO,
        }
    }
}

/// The chains that have a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Which {
    /// The best chain, or one that was the best not long ago. To change this table takes a step for
    /// each header that joins or leaves, and that must not happen as often as peers like.
    Settled,
    /// The chain that this node has validated.
    Active,
}

impl Which {
    pub fn other(self) -> Self {
        match self {
            Which::Settled => Which::Active,
            Which::Active => Which::Settled,
        }
    }
}

/// Where a header after `parent` jumps to. With these, a walk to any earlier header of a chain takes
/// a number of steps that grows with the logarithm of the distance (Myers, "An applicative
/// random-access stack", 1983).
pub(super) fn jump(t: &impl Rows, parent: &Node) -> Result<u64, StoreError> {
    let first = t.node(parent.jump)?;
    let second = t.node(first.jump)?;
    let is_equal = parent.height - first.height == first.height - second.height;
    Ok(if is_equal {
        second.number
    } else {
        parent.number
    })
}

/// The header at this height of the chain that ends in `node`, which must not be lower.
pub(super) fn ancestor(t: &impl Rows, node: &Node, height: u64) -> Result<Node, StoreError> {
    if t.has(Which::Settled, node)? {
        return t.node(t.at(Which::Settled, height)?.ok_or(LOST)?);
    }
    let mut node = *node;
    while node.height > height {
        let far = t.node(node.jump)?;
        node = if far.height >= height {
            far
        } else {
            t.node(node.parent)?
        };
    }
    Ok(node)
}

pub(super) fn parent(t: &impl Rows, node: &Node) -> Result<Node, StoreError> {
    // Every walk ends at genesis, which is on all chains.
    if node.number == 0 {
        return Err(LOST);
    }
    t.node(node.parent)
}

/// The last header that the chains of these two have in common.
pub(super) fn fork(t: &impl Rows, a: &Node, b: &Node) -> Result<Node, StoreError> {
    let height = a.height.min(b.height);
    let (mut a, mut b) = (ancestor(t, a, height)?, ancestor(t, b, height)?);
    while a.number != b.number {
        // Headers of the same height jump equally far.
        if a.jump == b.jump {
            (a, b) = (parent(t, &a)?, parent(t, &b)?);
        } else {
            (a, b) = (t.node(a.jump)?, t.node(b.jump)?);
        }
    }
    Ok(a)
}

/// The tables, in a transaction that reads or in one that writes.
pub(super) struct Tables<N, H, P, C> {
    numbers: N,
    headers: H,
    tip: P,
    settled: C,
    active: C,
    side: C,
}

pub(super) type Read = Tables<
    ReadOnlyTable<&'static [u8; 32], u64>,
    ReadOnlyTable<u64, &'static [u8; ROW_BYTES]>,
    ReadOnlyTable<(), u64>,
    ReadOnlyTable<u64, u64>,
>;
pub(super) type Write<'t> = Tables<
    Table<'t, &'static [u8; 32], u64>,
    Table<'t, u64, &'static [u8; ROW_BYTES]>,
    Table<'t, (), u64>,
    Table<'t, u64, u64>,
>;

pub(super) const LOST: StoreError = StoreError::IndexCorrupt("a header is missing");

/// Reads the tables, in either kind of transaction.
pub(super) trait Rows {
    fn number(&self, id: &Hash32) -> Result<Option<u64>, StoreError>;

    /// The header with this number, which must exist.
    fn node(&self, number: u64) -> Result<Node, StoreError>;

    fn header(&self, number: u64) -> Result<BlockHeader, StoreError>;

    /// The number of the header at this height of a chain.
    fn at(&self, which: Which, height: u64) -> Result<Option<u64>, StoreError>;

    fn find(&self, id: &Hash32) -> Result<Option<Node>, StoreError> {
        self.number(id)?.map(|n| self.node(n)).transpose()
    }

    fn link(&self, node: &Node) -> Result<BlockLink, StoreError> {
        Ok(link(node.id, &self.header(node.number)?))
    }

    fn has(&self, which: Which, node: &Node) -> Result<bool, StoreError> {
        Ok(self.at(which, node.height)? == Some(node.number))
    }
}

impl<N, H, P, C> Rows for Tables<N, H, P, C>
where
    N: ReadableTable<&'static [u8; 32], u64>,
    H: ReadableTable<u64, &'static [u8; ROW_BYTES]>,
    P: ReadableTable<(), u64>,
    C: ReadableTable<u64, u64>,
{
    fn number(&self, id: &Hash32) -> Result<Option<u64>, StoreError> {
        Ok(self.numbers.get(id).map_err(database)?.map(|n| n.value()))
    }

    fn node(&self, number: u64) -> Result<Node, StoreError> {
        let row = self.headers.get(number).map_err(database)?.ok_or(LOST)?;
        decode_node(number, row.value())
    }

    fn header(&self, number: u64) -> Result<BlockHeader, StoreError> {
        let row = self.headers.get(number).map_err(database)?.ok_or(LOST)?;
        BlockHeader::decode(&row.value()[NODE_BYTES..])
            .map_err(|_| StoreError::IndexCorrupt("a header does not parse"))
    }

    fn at(&self, which: Which, height: u64) -> Result<Option<u64>, StoreError> {
        let number = self.chain(which).get(height).map_err(database)?;
        Ok(number.map(|n| n.value()))
    }
}

impl<N, H, P, C> Tables<N, H, P, C>
where
    N: ReadableTable<&'static [u8; 32], u64>,
    H: ReadableTable<u64, &'static [u8; ROW_BYTES]>,
    P: ReadableTable<(), u64>,
    C: ReadableTable<u64, u64>,
{
    fn chain(&self, which: Which) -> &C {
        match which {
            Which::Settled => &self.settled,
            Which::Active => &self.active,
        }
    }

    /// The last header of the best chain.
    pub fn best(&self) -> Result<Node, StoreError> {
        let number = self.tip.get(()).map_err(database)?.ok_or(LOST)?;
        self.node(number.value())
    }

    /// The last header of a chain that has a table.
    pub fn tip(&self, which: Which) -> Result<Node, StoreError> {
        let last = self.chain(which).last().map_err(database)?;
        let (height, number) = last.map(|(h, n)| (h.value(), n.value())).ok_or(LOST)?;
        let node = self.node(number)?;
        if node.height != height {
            return Err(StoreError::IndexCorrupt("a header has the wrong height"));
        }
        Ok(node)
    }

    /// The highest number in use.
    pub fn last_number(&self) -> Result<u64, StoreError> {
        let last = self.headers.last().map_err(database)?;
        Ok(last.ok_or(LOST)?.0.value())
    }

    /// Stored headers.
    pub fn count(&self) -> Result<usize, StoreError> {
        Ok(self.headers.len().map_err(database)? as usize)
    }

    /// The headers on neither chain and the numbers of their parents, the latest first.
    pub fn side(&self) -> Result<impl Iterator<Item = SideRow> + '_, StoreError> {
        let rows = self.side.iter().map_err(database)?.rev();
        Ok(rows.map(|row| {
            let (number, parent) = row.map_err(database)?;
            Ok((number.value(), parent.value()))
        }))
    }

    /// The numbers after this one and those of their parents.
    pub fn later(&self, number: u64) -> Result<impl Iterator<Item = SideRow> + '_, StoreError> {
        let rows = self.headers.range(number + 1..).map_err(database)?;
        Ok(rows.map(|row| {
            let (number, row) = row.map_err(database)?;
            let node = decode_node(number.value(), row.value())?;
            Ok((node.number, node.parent))
        }))
    }
}

/// A number and that of its parent.
pub(super) type SideRow = Result<(u64, u64), StoreError>;

impl Write<'_> {
    /// Stores a header that belongs to no chain and is not yet beside the chains either.
    pub fn insert(&mut self, node: &Node, header: &BlockHeader) -> Result<(), StoreError> {
        let mut row = [0; ROW_BYTES];
        encode_node(node, header, &mut row);
        self.headers.insert(node.number, &row).map_err(database)?;
        self.numbers
            .insert(&node.id, node.number)
            .map_err(database)?;
        Ok(())
    }

    /// Removes a header that is beside the chains. Returns what it was.
    pub fn remove(&mut self, number: u64) -> Result<Node, StoreError> {
        let node = {
            let row = self.headers.remove(number).map_err(database)?.ok_or(LOST)?;
            decode_node(number, row.value())?
        };
        self.numbers.remove(&node.id).map_err(database)?;
        self.side.remove(number).map_err(database)?;
        Ok(node)
    }

    pub fn set_best(&mut self, number: u64) -> Result<(), StoreError> {
        self.tip.insert((), number).map_err(database)?;
        Ok(())
    }

    pub fn put_beside(&mut self, node: &Node) -> Result<(), StoreError> {
        let parent = node.parent;
        self.side.insert(node.number, parent).map_err(database)?;
        Ok(())
    }

    pub fn take_from_beside(&mut self, number: u64) -> Result<(), StoreError> {
        self.side.remove(number).map_err(database)?;
        Ok(())
    }

    /// Puts a header at the end of a chain.
    pub fn push(&mut self, which: Which, height: u64, number: u64) -> Result<(), StoreError> {
        let chain = match which {
            Which::Settled => &mut self.settled,
            Which::Active => &mut self.active,
        };
        chain.insert(height, number).map_err(database)?;
        Ok(())
    }

    /// Takes the header at the end of a chain away. Returns its number.
    pub fn pop(&mut self, which: Which, height: u64) -> Result<u64, StoreError> {
        let chain = match which {
            Which::Settled => &mut self.settled,
            Which::Active => &mut self.active,
        };
        let number = chain.remove(height).map_err(database)?;
        Ok(number.ok_or(LOST)?.value())
    }
}

fn encode_node(node: &Node, header: &BlockHeader, row: &mut [u8; ROW_BYTES]) {
    row[..32].copy_from_slice(&node.id);
    row[32..40].copy_from_slice(&node.height.to_le_bytes());
    row[40..48].copy_from_slice(&node.parent.to_le_bytes());
    row[48..56].copy_from_slice(&node.jump.to_le_bytes());
    for (bytes, limb) in row[56..NODE_BYTES].chunks_exact_mut(8).zip(node.work.0) {
        bytes.copy_from_slice(&limb.to_le_bytes());
    }
    row[NODE_BYTES..].copy_from_slice(&header.encode());
}

fn decode_node(number: u64, row: &[u8; ROW_BYTES]) -> Result<Node, StoreError> {
    let node = Node {
        number,
        id: bytes(row, 0),
        height: u64::from_le_bytes(bytes(row, 32)),
        parent: u64::from_le_bytes(bytes(row, 40)),
        jump: u64::from_le_bytes(bytes(row, 48)),
        work: ChainWork(std::array::from_fn(|i| {
            u64::from_le_bytes(bytes(row, 56 + 8 * i))
        })),
    };
    // Otherwise a walk back to genesis could go on for ever.
    if node.parent.max(node.jump) >= number.max(1) {
        return Err(StoreError::IndexCorrupt("a header comes before its parent"));
    }
    Ok(node)
}

/// A database for headers. Give it to [`super::headers::HeaderTree::open`].
#[derive(Debug)]
pub struct HeaderStore {
    db: Database,
}

impl HeaderStore {
    /// Opens or creates the file, as [`crate::redb_index::RedbIndex::open`] does. A node uses
    /// [`HEADER_CACHE_BYTES`]. No other process may have the file open.
    pub fn open(path: impl AsRef<Path>, cache_bytes: usize) -> Result<Self, StoreError> {
        let create = |db| HeaderStore::with_database(db)?.close();
        HeaderStore::with_database(open_file(path.as_ref(), cache_bytes, create)?)
    }

    /// Opens or creates a database on other storage than a file. If creating it is interrupted, the
    /// storage must be emptied before the next try.
    pub fn with_backend(
        backend: impl StorageBackend,
        cache_bytes: usize,
    ) -> Result<Self, StoreError> {
        let db = builder(cache_bytes).create_with_backend(backend);
        HeaderStore::with_database(db.map_err(database)?)
    }

    /// A database that is gone when it is dropped, for tests.
    pub fn in_memory() -> Result<Self, StoreError> {
        HeaderStore::with_backend(InMemoryBackend::new(), 64 << 20)
    }

    /// Closes the database, reporting errors that dropping it would hide.
    pub fn close(self) -> Result<(), StoreError> {
        self.db.close().map_err(database)
    }

    fn with_database(db: Database) -> Result<Self, StoreError> {
        // Reading a table that was never created is an error, so create them all.
        let txn = begin_write(&db)?;
        txn.open_table(STATE).map_err(database)?;
        tables(&txn)?;
        txn.commit().map_err(database)?;
        Ok(HeaderStore { db })
    }

    /// Puts genesis into a new database. In another one, checks that it is of the same network and
    /// has a format that this version reads.
    pub(super) fn start(&self, id: Hash32, genesis: &BlockHeader) -> Result<(), StoreError> {
        let txn = begin_write(&self.db)?;
        {
            let mut state = txn.open_table(STATE).map_err(database)?;
            let row = state.get(()).map_err(database)?.map(|row| *row.value());
            if let Some(row) = row {
                if u32::from_le_bytes(bytes(&row, 0)) != FORMAT_VERSION {
                    return Err(StoreError::IndexCorrupt("it has another format version"));
                }
                let found = bytes(&row, 4);
                let is_same = found == id;
                return is_same
                    .then_some(())
                    .ok_or(StoreError::WrongNetwork { found });
            }
            let mut row = [0; STATE_BYTES];
            row[..4].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
            row[4..].copy_from_slice(&id);
            state.insert((), &row).map_err(database)?;
            let mut tables = tables(&txn)?;
            tables.insert(&Node::genesis(id), genesis)?;
            tables.set_best(0)?;
            tables.push(Which::Settled, 0, 0)?;
            tables.push(Which::Active, 0, 0)?;
        }
        txn.commit().map_err(database)
    }

    pub(super) fn read(&self) -> Result<Read, StoreError> {
        let txn = self.db.begin_read().map_err(database)?;
        Ok(Tables {
            numbers: txn.open_table(NUMBERS).map_err(database)?,
            headers: txn.open_table(HEADERS).map_err(database)?,
            tip: txn.open_table(TIP).map_err(database)?,
            settled: txn.open_table(SETTLED).map_err(database)?,
            active: txn.open_table(ACTIVE).map_err(database)?,
            side: txn.open_table(SIDE).map_err(database)?,
        })
    }

    /// Makes changes, all of them or none. They are not on disk before the next
    /// [`HeaderStore::flush`], and a power cut takes back all that came after the last one.
    pub(super) fn write<T>(
        &self,
        change: impl FnOnce(&mut Write<'_>) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let mut txn = self.db.begin_write().map_err(database)?;
        txn.set_durability(Durability::None)
            .map_err(|e| StoreError::Database(Box::new(e)))?;
        let result = change(&mut tables(&txn)?)?;
        txn.commit().map_err(database)?;
        Ok(result)
    }

    pub(super) fn flush(&self) -> Result<(), StoreError> {
        begin_write(&self.db)?.commit().map_err(database)
    }
}

fn tables(txn: &WriteTransaction) -> Result<Write<'_>, StoreError> {
    Ok(Tables {
        numbers: txn.open_table(NUMBERS).map_err(database)?,
        headers: txn.open_table(HEADERS).map_err(database)?,
        tip: txn.open_table(TIP).map_err(database)?,
        settled: txn.open_table(SETTLED).map_err(database)?,
        active: txn.open_table(ACTIVE).map_err(database)?,
        side: txn.open_table(SIDE).map_err(database)?,
    })
}
