//! The index in a [`redb`] database file.

use crate::archive::{Position, RecordMark};
use crate::error::StoreError;
use crate::index::{
    BlockEntry, CoinChanges, IndexChange, IndexContents, IndexState, OutPoint, UtxoIndex,
};
use core_types::chainwork::ChainWork;
use redb::{Builder, Database, ReadableDatabase, ReadableTable, StorageBackend, TableDefinition};
use std::collections::BTreeMap;
use std::path::Path;
use std::{fs, io};

const FORMAT_VERSION: u32 = 3;

const OUTPOINT_BYTES: usize = 36;
const STATE_BYTES: usize = 92;
const BLOCK_BYTES: usize = 124;

/// Single row. Format version, genesis ID, tip, last archived record: segment, start, end, checksum.
const STATE: TableDefinition<(), &[u8; STATE_BYTES]> = TableDefinition::new("state");
/// By archive position. ID, parent, work, timestamp, `n_bits`.
const BLOCKS: TableDefinition<(u32, u64), &[u8; BLOCK_BYTES]> = TableDefinition::new("blocks");
/// By transaction ID and output number.
const COINS: TableDefinition<&[u8; OUTPOINT_BYTES], &[u8]> = TableDefinition::new("coins");
/// By archive position. See [`encode_changes`].
const UNDO: TableDefinition<(u32, u64), &[u8]> = TableDefinition::new("undo");

/// An index in one `redb` file.
///
/// The file is disposable: delete it and opening the store rebuilds it from the archive.
#[derive(Debug)]
pub struct RedbIndex {
    db: Database,
}

impl RedbIndex {
    /// Opens or creates the file. `cache_bytes` bounds the database's page cache.
    ///
    /// Opening reads the whole file to verify its checksums, because `redb` does not check them
    /// when it reads a page later. Damage that happens while the file is open is therefore only
    /// noticed the next time.
    ///
    /// `redb` cannot open a file whose creation was interrupted. A new file is therefore made
    /// under another name, `path` with `.new` added, and renamed once it is complete.
    pub fn open(path: impl AsRef<Path>, cache_bytes: usize) -> Result<Self, StoreError> {
        let create = |db| RedbIndex::with_database(db)?.close();
        RedbIndex::with_database(open_file(path.as_ref(), cache_bytes, create)?)
    }

    /// Opens or creates a database on other storage than a file. If creating it is interrupted,
    /// the storage must be emptied before the next try.
    pub fn with_backend(
        backend: impl StorageBackend,
        cache_bytes: usize,
    ) -> Result<Self, StoreError> {
        let db = builder(cache_bytes)
            .create_with_backend(backend)
            .map_err(database)?;
        RedbIndex::with_database(db)
    }

    fn with_database(db: Database) -> Result<Self, StoreError> {
        // Reading a table that was never created is an error, so create them all.
        let txn = begin_write(&db)?;
        {
            txn.open_table(STATE).map_err(database)?;
            txn.open_table(BLOCKS).map_err(database)?;
            txn.open_table(COINS).map_err(database)?;
            txn.open_table(UNDO).map_err(database)?;
        }
        txn.commit().map_err(database)?;
        let index = RedbIndex { db };
        index.state()?;
        Ok(index)
    }

    /// Closes the database, reporting errors that dropping it would hide.
    pub fn close(self) -> Result<(), StoreError> {
        self.db.close().map_err(database)
    }

    /// Shrinks the file as far as free pages allow. Returns whether it did anything.
    pub fn compact(&mut self) -> Result<bool, StoreError> {
        self.db
            .compact(redb::CompactionMode::Balanced)
            .map_err(database)
    }
}

impl UtxoIndex for RedbIndex {
    fn state(&self) -> Result<Option<IndexState>, StoreError> {
        let txn = self.db.begin_read().map_err(database)?;
        let table = txn.open_table(STATE).map_err(database)?;
        let row = table.get(()).map_err(database)?;
        row.map(|row| decode_state(row.value())).transpose()
    }

    fn blocks(&self) -> Result<Vec<BlockEntry>, StoreError> {
        let txn = self.db.begin_read().map_err(database)?;
        let table = txn.open_table(BLOCKS).map_err(database)?;
        let mut blocks = Vec::new();
        for row in table.iter().map_err(database)? {
            let (at, block) = row.map_err(database)?;
            blocks.push(decode_block(at.value(), block.value()));
        }
        Ok(blocks)
    }

    fn coin(&self, outpoint: &OutPoint) -> Result<Option<Vec<u8>>, StoreError> {
        let txn = self.db.begin_read().map_err(database)?;
        let table = txn.open_table(COINS).map_err(database)?;
        let row = table.get(&encode_outpoint(outpoint)).map_err(database)?;
        Ok(row.map(|coin| coin.value().to_vec()))
    }

    fn undo(&self, at: Position) -> Result<Option<CoinChanges>, StoreError> {
        let txn = self.db.begin_read().map_err(database)?;
        let table = txn.open_table(UNDO).map_err(database)?;
        let row = table.get((at.segment, at.offset)).map_err(database)?;
        row.map(|undo| decode_changes(undo.value())).transpose()
    }

    fn commit(&mut self, change: IndexChange<'_>) -> Result<(), StoreError> {
        let txn = begin_write(&self.db)?;
        {
            let mut state = txn.open_table(STATE).map_err(database)?;
            state
                .insert((), &encode_state(&change.state))
                .map_err(database)?;

            let mut blocks = txn.open_table(BLOCKS).map_err(database)?;
            for block in change.new_blocks {
                let at = (block.at.segment, block.at.offset);
                blocks.insert(at, &encode_block(block)).map_err(database)?;
            }

            let mut coins = txn.open_table(COINS).map_err(database)?;
            for (outpoint, coin) in change.coins {
                let key = encode_outpoint(outpoint);
                match coin {
                    Some(coin) => coins.insert(&key, coin.as_slice()),
                    None => coins.remove(&key),
                }
                .map_err(database)?;
            }

            let mut undos = txn.open_table(UNDO).map_err(database)?;
            for (at, undo) in change.undo {
                let at = (at.segment, at.offset);
                match undo {
                    Some(undo) => undos.insert(at, encode_changes(undo).as_slice()),
                    None => undos.remove(at),
                }
                .map_err(database)?;
            }
        }
        txn.commit().map_err(database)
    }

    fn contents(&self) -> Result<IndexContents, StoreError> {
        let txn = self.db.begin_read().map_err(database)?;
        let mut coins = BTreeMap::new();
        for row in txn
            .open_table(COINS)
            .map_err(database)?
            .iter()
            .map_err(database)?
        {
            let (outpoint, coin) = row.map_err(database)?;
            coins.insert(decode_outpoint(outpoint.value()), coin.value().to_vec());
        }
        let mut undo = BTreeMap::new();
        for row in txn
            .open_table(UNDO)
            .map_err(database)?
            .iter()
            .map_err(database)?
        {
            let (at, changes) = row.map_err(database)?;
            let (segment, offset) = at.value();
            undo.insert(
                Position { segment, offset },
                decode_changes(changes.value())?,
            );
        }
        Ok(IndexContents {
            state: self.state()?,
            blocks: self.blocks()?,
            coins,
            undo,
        })
    }
}

/// Opens a database file. `create` puts the tables into a new one and closes it.
pub(crate) fn open_file(
    path: &Path,
    cache_bytes: usize,
    create: impl FnOnce(Database) -> Result<(), StoreError>,
) -> Result<Database, StoreError> {
    if !path.try_exists()? {
        let mut new = path.as_os_str().to_owned();
        new.push(".new");
        match fs::remove_file(&new) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        create(Builder::new().create(&new).map_err(database)?)?;
        fs::rename(&new, path)?;
    }
    builder(cache_bytes).open(path).map_err(database)
}

pub(crate) fn builder(cache_bytes: usize) -> Builder {
    let mut builder = Builder::new();
    builder
        .set_cache_size(cache_bytes)
        .set_check_integrity_on_open(true);
    builder
}

/// Starts a transaction that commits in two phases and leaves nothing to repair.
///
/// `redb`'s one-phase commit trusts a non-cryptographic checksum after a crash, and most of what
/// is stored here was chosen by strangers. Its repair would also read the whole database.
pub(crate) fn begin_write(db: &Database) -> Result<redb::WriteTransaction, StoreError> {
    let mut txn = db.begin_write().map_err(database)?;
    txn.set_quick_repair(true);
    Ok(txn)
}

pub(crate) fn database(e: impl Into<redb::Error>) -> StoreError {
    match e.into() {
        redb::Error::Corrupted(_) => StoreError::IndexCorrupt("the database file is damaged"),
        redb::Error::TableTypeMismatch(_) | redb::Error::TypeDefinitionChanged(_) => {
            StoreError::IndexCorrupt("it has another format version")
        }
        // `redb` refuses everything after an I/O error, even one of a read.
        redb::Error::PreviousIo => StoreError::NeedsReopen,
        e => StoreError::Database(Box::new(e)),
    }
}

/// Copies `N` bytes from `at`. The callers' offsets are constants within fixed-size rows.
pub(crate) fn bytes<const N: usize>(row: &[u8], at: usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&row[at..at + N]);
    out
}

fn encode_state(state: &IndexState) -> [u8; STATE_BYTES] {
    let mut row = [0; STATE_BYTES];
    row[..4].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    row[4..36].copy_from_slice(&state.genesis_id);
    row[36..68].copy_from_slice(&state.tip);
    let RecordMark {
        start,
        end,
        checksum,
    } = state.last_record;
    row[68..72].copy_from_slice(&start.segment.to_le_bytes());
    row[72..80].copy_from_slice(&start.offset.to_le_bytes());
    row[80..88].copy_from_slice(&end.offset.to_le_bytes());
    row[88..92].copy_from_slice(&checksum.to_le_bytes());
    row
}

fn decode_state(row: &[u8; STATE_BYTES]) -> Result<IndexState, StoreError> {
    if u32::from_le_bytes(bytes(row, 0)) != FORMAT_VERSION {
        return Err(StoreError::IndexCorrupt("it has another format version"));
    }
    let at = |offset| Position {
        segment: u32::from_le_bytes(bytes(row, 68)),
        offset: u64::from_le_bytes(bytes(row, offset)),
    };
    Ok(IndexState {
        genesis_id: bytes(row, 4),
        tip: bytes(row, 36),
        last_record: RecordMark {
            start: at(72),
            end: at(80),
            checksum: u32::from_le_bytes(bytes(row, 88)),
        },
    })
}

fn encode_block(block: &BlockEntry) -> [u8; BLOCK_BYTES] {
    let mut row = [0; BLOCK_BYTES];
    row[..32].copy_from_slice(&block.id);
    row[32..64].copy_from_slice(&block.parent);
    for (bytes, limb) in row[64..112].chunks_exact_mut(8).zip(block.work.0) {
        bytes.copy_from_slice(&limb.to_le_bytes());
    }
    row[112..120].copy_from_slice(&block.timestamp.to_le_bytes());
    row[120..].copy_from_slice(&block.n_bits.to_le_bytes());
    row
}

fn decode_block((segment, offset): (u32, u64), row: &[u8; BLOCK_BYTES]) -> BlockEntry {
    BlockEntry {
        id: bytes(row, 0),
        parent: bytes(row, 32),
        timestamp: u64::from_le_bytes(bytes(row, 112)),
        n_bits: u32::from_le_bytes(bytes(row, 120)),
        work: ChainWork(std::array::from_fn(|i| {
            u64::from_le_bytes(bytes(row, 64 + 8 * i))
        })),
        at: Position { segment, offset },
    }
}

fn encode_outpoint(outpoint: &OutPoint) -> [u8; OUTPOINT_BYTES] {
    let mut key = [0; OUTPOINT_BYTES];
    key[..32].copy_from_slice(&outpoint.txid);
    key[32..].copy_from_slice(&outpoint.vout.to_be_bytes());
    key
}

fn decode_outpoint(key: &[u8; OUTPOINT_BYTES]) -> OutPoint {
    OutPoint {
        txid: bytes(key, 0),
        vout: u32::from_be_bytes(bytes(key, 32)),
    }
}

/// For each coin: its outpoint, then a zero byte to remove it, or a one byte, its length as a
/// little-endian u64 and its bytes.
fn encode_changes(changes: &CoinChanges) -> Vec<u8> {
    let mut out = Vec::new();
    for (outpoint, coin) in changes {
        out.extend_from_slice(&encode_outpoint(outpoint));
        match coin {
            None => out.push(0),
            Some(coin) => {
                out.push(1);
                out.extend_from_slice(&(coin.len() as u64).to_le_bytes());
                out.extend_from_slice(coin);
            }
        }
    }
    out
}

fn decode_changes(row: &[u8]) -> Result<CoinChanges, StoreError> {
    const BAD: StoreError = StoreError::IndexCorrupt("undo data does not parse");
    let mut changes = CoinChanges::new();
    let mut rest = row;
    while !rest.is_empty() {
        let (key, after) = rest.split_first_chunk().ok_or(BAD)?;
        let (tag, after) = after.split_first().ok_or(BAD)?;
        rest = after;
        let coin = match tag {
            0 => None,
            1 => {
                let (len, after) = rest.split_first_chunk().ok_or(BAD)?;
                let len = usize::try_from(u64::from_le_bytes(*len)).map_err(|_| BAD)?;
                let (coin, after) = after.split_at_checked(len).ok_or(BAD)?;
                rest = after;
                Some(coin.to_vec())
            }
            _ => return Err(BAD),
        };
        changes.insert(decode_outpoint(key), coin);
    }
    Ok(changes)
}
