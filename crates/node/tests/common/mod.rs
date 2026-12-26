//! A simulated disk that can lose power, or fail, at any single operation, and an index that can fail.
#![allow(dead_code)] // each test binary uses a part

use core_types::Hash32;
use node::archive::Position;
use node::error::StoreError;
use node::fs::ArchiveFs;
use node::index::{
    BlockEntry, CoinChanges, IndexChange, IndexContents, IndexState, MemoryIndex, OutPoint,
    UtxoIndex,
};
use node::p2p::header_store::HeaderStore;
use node::redb_index::RedbIndex;
use redb::{BackendError, StorageBackend};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};

/// Unit in which an unsynced write reaches the disk. Smaller than any real sector, so writes tear
/// inside headers and checksums too.
const SECTOR: usize = 8;

/// What the disk holds of the unsynced changes after the power comes back.
#[derive(Debug, Clone, Copy)]
pub enum Cut {
    /// None of them.
    Nothing,
    /// All of them.
    Everything,
    /// The first half of each write.
    FirstHalf,
    /// Each write except its first sector, which reads as zeros in new space.
    AllButFirstSector,
    /// New file sizes, but no data: new space reads as zeros.
    SizesOnly,
    /// Each sector and each size change independently, by a fixed pseudorandom sequence.
    Random(u64),
}

pub const CUTS: [Cut; 9] = [
    Cut::Nothing,
    Cut::Everything,
    Cut::FirstHalf,
    Cut::AllButFirstSector,
    Cut::SizesOnly,
    Cut::Random(1),
    Cut::Random(2),
    Cut::Random(3),
    Cut::Random(4),
];

/// When an operation fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    Never,
    /// Operation number `n` and all later ones fail: the machine is off.
    PowerOff(usize),
    /// Only operation number `n` fails. A failed sync loses the unsynced data but keeps showing
    /// it to readers, as Linux does.
    Once(usize),
}

/// Syncs that the disk silently skips, to prove that the tests notice a missing sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    Nothing,
    FileSyncs,
    DirSyncs,
    /// Only the archive's, so that the index can get ahead of it.
    BlockFileSyncs,
}

#[derive(Debug, Clone)]
enum Change {
    Write(usize, Vec<u8>),
    SetLen(usize),
}

#[derive(Debug, Clone, Default)]
struct SimFile {
    durable: Vec<u8>,
    /// What readers see.
    live: Vec<u8>,
    unsynced: Vec<Change>,
    name_is_durable: bool,
}

#[derive(Debug, Clone)]
struct State {
    files: BTreeMap<String, SimFile>,
    changes_made: usize,
    fault: Fault,
    skip: Skip,
    /// The next read of this file fails.
    failing_read: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SimDisk(Arc<Mutex<State>>);

impl SimDisk {
    pub fn new(fault: Fault) -> SimDisk {
        SimDisk::with_files(BTreeMap::new(), fault, Skip::Nothing)
    }

    fn with_files(files: BTreeMap<String, SimFile>, fault: Fault, skip: Skip) -> SimDisk {
        SimDisk(Arc::new(Mutex::new(State {
            files,
            changes_made: 0,
            fault,
            skip,
            failing_read: None,
        })))
    }

    pub fn fail_next_read(&self, name: &str) {
        self.state().failing_read = Some(name.to_owned());
    }

    pub fn skipping(skip: Skip, fault: Fault) -> SimDisk {
        SimDisk::with_files(BTreeMap::new(), fault, skip)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    /// Number of changing operations so far, failed ones included.
    pub fn changes_made(&self) -> usize {
        self.state().changes_made
    }

    /// The disk as the next process finds it when only the process died: nothing is lost, and
    /// nothing more is synced.
    pub fn after_kill(&self, fault: Fault) -> SimDisk {
        let state = self.state();
        SimDisk::with_files(state.files.clone(), fault, state.skip)
    }

    /// The disk after a power cut. `keep_names` says whether files with an unsynced name survive.
    pub fn after_power_cut(&self, cut: Cut, keep_names: bool, fault: Fault) -> SimDisk {
        let state = self.state();
        let mut random = match cut {
            Cut::Random(seed) => seed.wrapping_mul(0x9e37_79b9_7f4a_7c15),
            _ => 0,
        };
        let mut files = BTreeMap::new();
        for (name, file) in &state.files {
            if !file.name_is_durable && !keep_names {
                continue;
            }
            let mut bytes = file.durable.clone();
            for change in &file.unsynced {
                apply_partly(&mut bytes, change, cut, &mut random);
            }
            let file = SimFile {
                durable: bytes.clone(),
                live: bytes,
                unsynced: Vec::new(),
                name_is_durable: true,
            };
            files.insert(name.clone(), file);
        }
        SimDisk::with_files(files, fault, state.skip)
    }

    /// A disk on which these are the only files.
    pub fn holding(files: &[(&str, &[u8])]) -> SimDisk {
        let files = files.iter().map(|(name, bytes)| {
            let file = SimFile {
                durable: bytes.to_vec(),
                live: bytes.to_vec(),
                unsynced: Vec::new(),
                name_is_durable: true,
            };
            (name.to_string(), file)
        });
        SimDisk::with_files(files.collect(), Fault::Never, Skip::Nothing)
    }

    pub fn contents(&self) -> BTreeMap<String, Vec<u8>> {
        let state = self.state();
        state
            .files
            .iter()
            .map(|(name, file)| (name.clone(), file.live.clone()))
            .collect()
    }
}

fn apply(bytes: &mut Vec<u8>, change: &Change) {
    match change {
        Change::Write(offset, data) => {
            if bytes.len() < offset + data.len() {
                bytes.resize(offset + data.len(), 0);
            }
            bytes[*offset..offset + data.len()].copy_from_slice(data);
        }
        Change::SetLen(len) => bytes.resize(*len, 0),
    }
}

fn next_bit(random: &mut u64) -> bool {
    // xorshift64
    *random ^= *random << 13;
    *random ^= *random >> 7;
    *random ^= *random << 17;
    *random >> 63 == 1
}

fn apply_partly(bytes: &mut Vec<u8>, change: &Change, cut: Cut, random: &mut u64) {
    let (offset, data) = match change {
        Change::Write(offset, data) => (*offset, data),
        Change::SetLen(_) => {
            let keep = match cut {
                Cut::Nothing => false,
                Cut::Random(_) => next_bit(random),
                _ => true,
            };
            if keep {
                apply(bytes, change);
            }
            return;
        }
    };
    if let Cut::FirstHalf = cut {
        return apply(
            bytes,
            &Change::Write(offset, data[..data.len() / 2].to_vec()),
        );
    }
    let grow = match cut {
        Cut::Nothing => false,
        Cut::Random(_) => next_bit(random),
        _ => true,
    };
    if grow && bytes.len() < offset + data.len() {
        bytes.resize(offset + data.len(), 0);
    }
    for (i, sector) in data.chunks(SECTOR).enumerate() {
        let keep = match cut {
            Cut::Everything => true,
            Cut::AllButFirstSector => i > 0,
            Cut::Random(_) => next_bit(random),
            _ => false,
        };
        if keep {
            apply(bytes, &Change::Write(offset + i * SECTOR, sector.to_vec()));
        }
    }
}

impl State {
    /// Counts a changing operation and says whether it fails.
    fn step(&mut self) -> bool {
        let n = self.changes_made;
        self.changes_made += 1;
        match self.fault {
            Fault::Never => false,
            Fault::PowerOff(at) => n >= at,
            Fault::Once(at) => n == at,
        }
    }

    fn is_off(&self) -> bool {
        matches!(self.fault, Fault::PowerOff(at) if self.changes_made > at)
    }

    fn change(&mut self, name: &str, change: Change) -> io::Result<()> {
        let fails = self.step();
        if fails && self.changes_made > 1 + self.fault_at() {
            return Err(fault()); // the machine was already off
        }
        let file = self.files.get_mut(name).ok_or(io::ErrorKind::NotFound)?;
        // A failing write may still have reached the cache, and from there the disk.
        apply(&mut file.live, &change);
        file.unsynced.push(change);
        if fails {
            Err(fault())
        } else {
            Ok(())
        }
    }

    fn fault_at(&self) -> usize {
        match self.fault {
            Fault::Never => usize::MAX - 1,
            Fault::PowerOff(at) | Fault::Once(at) => at,
        }
    }
}

fn fault() -> io::Error {
    io::Error::other("injected fault")
}

impl ArchiveFs for SimDisk {
    fn list(&self) -> io::Result<Vec<String>> {
        let state = self.state();
        if state.is_off() {
            return Err(fault());
        }
        Ok(state.files.keys().cloned().collect())
    }

    fn len(&self, name: &str) -> io::Result<u64> {
        let state = self.state();
        if state.is_off() {
            return Err(fault());
        }
        Ok(state
            .files
            .get(name)
            .ok_or(io::ErrorKind::NotFound)?
            .live
            .len() as u64)
    }

    fn read_at(&self, name: &str, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let mut state = self.state();
        if state.is_off()
            || state
                .failing_read
                .take_if(|failing| failing == name)
                .is_some()
        {
            return Err(fault());
        }
        let file = state.files.get(name).ok_or(io::ErrorKind::NotFound)?;
        let start = offset as usize;
        let bytes = file
            .live
            .get(start..start + buf.len())
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        buf.copy_from_slice(bytes);
        Ok(())
    }

    fn create(&mut self, name: &str) -> io::Result<()> {
        let mut state = self.state();
        if state.step() {
            return Err(fault());
        }
        if state.files.contains_key(name) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        state.files.insert(name.to_owned(), SimFile::default());
        Ok(())
    }

    fn write_at(&mut self, name: &str, offset: u64, data: &[u8]) -> io::Result<()> {
        self.state()
            .change(name, Change::Write(offset as usize, data.to_vec()))
    }

    fn set_len(&mut self, name: &str, len: u64) -> io::Result<()> {
        self.state().change(name, Change::SetLen(len as usize))
    }

    fn sync_file(&mut self, name: &str) -> io::Result<()> {
        let mut state = self.state();
        let fails = state.step();
        let powered_off = matches!(state.fault, Fault::PowerOff(_));
        let skipped = match state.skip {
            Skip::FileSyncs => true,
            Skip::BlockFileSyncs => name.starts_with("blk"),
            Skip::Nothing | Skip::DirSyncs => false,
        };
        let file = state.files.get_mut(name).ok_or(io::ErrorKind::NotFound)?;
        if fails {
            if !powered_off {
                file.unsynced.clear();
            }
            return Err(fault());
        }
        if !skipped {
            for change in std::mem::take(&mut file.unsynced) {
                apply(&mut file.durable, &change);
            }
        }
        Ok(())
    }

    fn sync_dir(&mut self) -> io::Result<()> {
        let mut state = self.state();
        if state.step() {
            return Err(fault());
        }
        if state.skip != Skip::DirSyncs {
            state
                .files
                .values_mut()
                .for_each(|file| file.name_is_durable = true);
        }
        Ok(())
    }
}

/// One file of a simulated disk, as storage for a `redb` database.
#[derive(Debug)]
struct SimBackend(SimDisk, &'static str);

/// Opens the index on `disk`. It creates a new one the way `RedbIndex::open` does on real files.
pub fn open_index(disk: &SimDisk, cache_bytes: usize) -> Result<RedbIndex, StoreError> {
    let open = |backend| RedbIndex::with_backend(backend, cache_bytes);
    open_database(disk, ["index.redb", "index.redb.new"], open, |new| {
        new.close()
    })
}

/// The same for the header database.
pub fn open_headers(disk: &SimDisk, cache_bytes: usize) -> Result<HeaderStore, StoreError> {
    let open = |backend| HeaderStore::with_backend(backend, cache_bytes);
    open_database(disk, ["headers.redb", "headers.redb.new"], open, |new| {
        new.close()
    })
}

fn open_database<T>(
    disk: &SimDisk,
    [path, new]: [&'static str; 2],
    open: impl Fn(SimBackend) -> Result<T, StoreError>,
    close: impl Fn(T) -> Result<(), StoreError>,
) -> Result<T, StoreError> {
    let mut disk = disk.clone();
    let names = disk.list()?;
    if !names.iter().any(|name| name == path) {
        if names.iter().any(|name| name == new) {
            disk.remove(new)?;
        }
        disk.create(new)?;
        close(open(SimBackend(disk.clone(), new))?)?;
        disk.rename(new, path)?;
    }
    open(SimBackend(disk, path))
}

impl SimDisk {
    fn remove(&mut self, name: &str) -> io::Result<()> {
        let mut state = self.state();
        if state.step() {
            return Err(fault());
        }
        state
            .files
            .remove(name)
            .map(drop)
            .ok_or(io::ErrorKind::NotFound.into())
    }

    /// Until the directory is synced, a power cut may lose the file under both names. That is
    /// harsher than a real disk, which keeps the old name.
    fn rename(&mut self, from: &str, to: &str) -> io::Result<()> {
        let mut state = self.state();
        if state.step() {
            return Err(fault());
        }
        let mut file = state.files.remove(from).ok_or(io::ErrorKind::NotFound)?;
        file.name_is_durable = false;
        state.files.insert(to.to_owned(), file);
        Ok(())
    }
}

impl StorageBackend for SimBackend {
    fn len(&self) -> Result<u64, BackendError> {
        Ok(ArchiveFs::len(&self.0, self.1)?)
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        Ok(self.0.read_at(self.1, offset, out)?)
    }

    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        Ok(ArchiveFs::set_len(&mut self.0.clone(), self.1, len)?)
    }

    fn sync_data(&self) -> Result<(), BackendError> {
        Ok(self.0.clone().sync_file(self.1)?)
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        Ok(self.0.clone().write_at(self.1, offset, data)?)
    }
}

/// A memory index that can fail one read of a coin, one other read or every commit, and counts its
/// commits.
#[derive(Debug, Default)]
pub struct TestIndex {
    pub inner: MemoryIndex,
    pub reads_until_failure: Cell<Option<usize>>,
    /// The same for reads about blocks and for undo data.
    pub block_reads_until_failure: Cell<Option<usize>>,
    pub fail_commits: Cell<bool>,
    pub commits: usize,
}

/// Fails when the count of reads that still work is used up.
fn count_read(left: &Cell<Option<usize>>) -> Result<(), StoreError> {
    let before = left.get();
    left.set(before.and_then(|n| n.checked_sub(1)));
    match before {
        Some(0) => Err(io::Error::other("injected read failure").into()),
        _ => Ok(()),
    }
}

impl UtxoIndex for TestIndex {
    fn state(&self) -> Result<Option<IndexState>, StoreError> {
        self.inner.state()
    }
    fn blocks(&self, from: u64, count: usize) -> Result<Vec<BlockEntry>, StoreError> {
        count_read(&self.block_reads_until_failure)?;
        self.inner.blocks(from, count)
    }
    fn block(&self, number: u64) -> Result<Option<BlockEntry>, StoreError> {
        count_read(&self.block_reads_until_failure)?;
        self.inner.block(number)
    }
    fn number(&self, id: &Hash32) -> Result<Option<u64>, StoreError> {
        count_read(&self.block_reads_until_failure)?;
        self.inner.number(id)
    }
    fn active(&self, height: u64) -> Result<Option<u64>, StoreError> {
        count_read(&self.block_reads_until_failure)?;
        self.inner.active(height)
    }
    fn coin(&self, outpoint: &OutPoint) -> Result<Option<Vec<u8>>, StoreError> {
        count_read(&self.reads_until_failure)?;
        self.inner.coin(outpoint)
    }
    fn undo(&self, at: Position) -> Result<Option<CoinChanges>, StoreError> {
        count_read(&self.block_reads_until_failure)?;
        self.inner.undo(at)
    }
    fn commit(&mut self, change: IndexChange<'_>) -> Result<(), StoreError> {
        if self.fail_commits.get() {
            return Err(io::Error::other("injected commit failure").into());
        }
        self.commits += 1;
        self.inner.commit(change)
    }
    fn contents(&self) -> Result<IndexContents, StoreError> {
        self.inner.contents()
    }
}
