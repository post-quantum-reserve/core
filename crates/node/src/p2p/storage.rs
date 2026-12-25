//! What block sync needs from the disk: the block store, and a place for blocks that wait for their
//! parent (`docs/p2p-wire.md` §§8 and 11.2, G28).

use super::blocks::Outcome;
use super::compact::Pool;
use super::headers::{first_without, HeaderRules};
use super::message::MAX_HEADERS;
use super::network::{Hash, Source};
use super::served::Charge;
use super::sync::HeaderSync;
use crate::chain::{Added, ChainRules, ChainStore};
use crate::crc32c::crc32c;
use crate::error::StoreError;
use crate::fs::ArchiveFs;
use crate::index::UtxoIndex;
use crate::mempool::{Mempool, Refused};
use crate::template::TemplateRules;
use core_types::block::{read_block, BodyError};
use core_types::codec::{Block, BlockHeader, Transaction, Wire, HEADER_BYTES};
use core_types::Hash32;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

const SUFFIX: &str = ".body";

/// A block in [`Bodies`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Body {
    number: u64,
    pub length: u32,
    checksum: u32,
}

impl Body {
    /// One that is on no disk, for tests of what only counts them.
    pub fn imagined(number: u64, length: u32) -> Self {
        Body {
            number,
            length,
            checksum: 0,
        }
    }
}

/// Blocks on disk that wait for their parent. They are not in the block archive, because the archive
/// keeps what it gets. Each block is a file of its own in one directory, which only one process may
/// use at a time. It is emptied at every start, so nothing here is synced to disk: after a power cut
/// the node requests these blocks again.
#[derive(Debug)]
pub struct Bodies {
    dir: PathBuf,
    next: AtomicU64,
}

impl Bodies {
    /// Creates the directory if its parent exists, and removes what an earlier run left in it.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        match fs::create_dir(&dir) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            // Other files are not ours to remove.
            let name = entry.file_name();
            let number = name.to_str().and_then(|n| n.strip_suffix(SUFFIX));
            if number.is_some_and(|n| n.parse::<u64>().is_ok()) {
                fs::remove_file(entry.path())?;
            }
        }
        Ok(Bodies {
            dir,
            next: AtomicU64::new(0),
        })
    }

    pub fn write(&self, block: &[u8]) -> io::Result<Body> {
        let body = Body {
            number: self.next.fetch_add(1, Ordering::Relaxed),
            length: u32::try_from(block.len()).map_err(io::Error::other)?,
            checksum: crc32c(&[block]),
        };
        let written = fs::write(self.path(&body), block);
        if written.is_err() {
            // The disk may be full, and part of the file may be there.
            self.remove(&body);
        }
        written.map(|()| body)
    }

    /// Reads a block back. A damaged one is an error, so that no peer is blamed for it.
    pub fn read(&self, body: &Body) -> io::Result<Vec<u8>> {
        let block = fs::read(self.path(body))?;
        if block.len() as u64 != u64::from(body.length) || crc32c(&[&block]) != body.checksum {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a waiting block is damaged",
            ));
        }
        Ok(block)
    }

    /// What cannot be removed now is removed at the next start.
    pub fn remove(&self, body: &Body) {
        let _ = fs::remove_file(self.path(body));
    }

    fn path(&self, body: &Body) -> PathBuf {
        self.dir.join(format!("{}{SUFFIX}", body.number))
    }
}

/// Checks that a decoded block has the body that its header commits to. Returns its bytes.
///
/// This takes no more memory than [`super::message::decoded_bytes_bound`] allows for the message,
/// because the decoded block goes before the check decodes it again.
pub fn check_body(hash: Hash, block: Block) -> Result<Vec<u8>, BodyError> {
    let mut bytes = Vec::new();
    block.write(&mut bytes);
    drop(block);
    bytes.shrink_to_fit();
    read_block(&hash, &bytes)?;
    Ok(bytes)
}

/// The block store, as block sync uses it. The calls come from several threads.
pub trait Blocks: Send + Sync + 'static {
    /// Checks a block and stores it. An error is a failure of this node, never a verdict.
    fn add(&self, id: &Hash32, block: &[u8]) -> Result<Outcome, StoreError>;

    /// The length of a stored block, on any branch.
    fn size(&self, id: &Hash32) -> Result<Option<u32>, StoreError>;

    /// Fills `part` with the bytes of a stored block from `offset` on, after [`Blocks::size`].
    fn read_part(&self, id: &Hash32, offset: u64, part: &mut [u8]) -> Result<(), StoreError>;
}

/// While a block is checked, all others wait. The node checks one at a time anyway.
impl<F, I, R> Blocks for Mutex<ChainStore<F, I, R>>
where
    F: ArchiveFs + Send + 'static,
    I: UtxoIndex + Send + 'static,
    R: ChainRules + Send + 'static,
{
    fn add(&self, id: &Hash32, block: &[u8]) -> Result<Outcome, StoreError> {
        let mut store = lock(self);
        let added = store.add_block(block)?;
        // A block that was refused at once is not in the store.
        let invalid = match added {
            Added::Invalid => Some(store.first_invalid(id)?.unwrap_or(*id)),
            _ => None,
        };
        Ok(Outcome {
            added,
            tip: store.tip(),
            invalid,
        })
    }

    fn size(&self, id: &Hash32) -> Result<Option<u32>, StoreError> {
        lock(self).block_size(id)
    }

    fn read_part(&self, id: &Hash32, offset: u64, part: &mut [u8]) -> Result<(), StoreError> {
        lock(self).read_part(id, offset, part)
    }
}

/// What the last change of the active chain meant for transactions, each by its `wtxid`.
pub struct Followed {
    /// The blocks that joined contain them.
    pub mined: Vec<Hash32>,
    /// They were in blocks that the chain has lost.
    pub returned: Vec<Hash32>,
}

/// The mempool, as the relay of transactions uses it. The calls come from several threads.
pub trait Waiting: Send + Sync + 'static {
    /// Checks a transaction and keeps it. An error is a failure of this node, never a verdict. `now`
    /// is in seconds since 1970.
    fn add(&self, tx: &Transaction, now: u64) -> Result<Result<(), Refused>, StoreError>;

    /// Catches up with the active chain, and says what its last change brought.
    fn follow(&self, now: u64) -> Result<Followed, StoreError>;

    /// Shows what waits. The caller must not call anything else here meanwhile.
    fn read(&self, look: &mut dyn FnMut(&crate::pool::Pool));
}

/// A block store and the mempool on top of it. Each has its own lock, so that the threads of the
/// connections can look into the mempool while a block is checked. Whoever needs both locks the
/// store first.
pub struct StoreAndPool<S> {
    pub store: Arc<Mutex<S>>,
    pub mempool: Mutex<Mempool>,
}

impl<F, I, R> Waiting for StoreAndPool<ChainStore<F, I, R>>
where
    F: ArchiveFs + Send + 'static,
    I: UtxoIndex + Send + 'static,
    R: TemplateRules + Send + 'static,
{
    fn add(&self, tx: &Transaction, now: u64) -> Result<Result<(), Refused>, StoreError> {
        let store = lock(&self.store);
        let added = lock(&self.mempool).add(&store, tx, now)?;
        Ok(added.map(drop))
    }

    fn follow(&self, now: u64) -> Result<Followed, StoreError> {
        let store = lock(&self.store);
        let mut mempool = lock(&self.mempool);
        mempool.follow(&store, now)?;
        Ok(Followed {
            mined: mempool.mined().to_vec(),
            returned: mempool.returned().to_vec(),
        })
    }

    fn read(&self, look: &mut dyn FnMut(&crate::pool::Pool)) {
        look(lock(&self.mempool).pool());
    }
}

impl<S: Send + 'static> Pool for StoreAndPool<S> {
    fn ids(&self) -> Vec<Hash32> {
        lock(&self.mempool).pool().wtxids().copied().collect()
    }

    fn get(&self, wtxid: &Hash32) -> Option<Arc<[u8]>> {
        let mempool = lock(&self.mempool);
        mempool.pool().by_wtxid(wtxid).map(|tx| tx.bytes.clone())
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // After an error in the middle of a write the store refuses to work until it is reopened.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Brings the headers in line with the block store, once at every start. Only what the headers lack is
/// read from there, which is everything if their database is new.
///
/// Side branches in the store are left out. If the node needs one of their blocks, it requests it
/// again.
pub fn load_headers<H, F, I, R>(
    headers: &mut HeaderSync<H>,
    store: &ChainStore<F, I, R>,
) -> Result<(), StoreError>
where
    H: HeaderRules,
    F: ArchiveFs,
    I: UtxoIndex,
    R: ChainRules,
{
    let id_at = |height| store.active_block(height).map(|block| Some(block?.id));
    let genesis = id_at(0)?.unwrap_or_else(|| store.tip());
    if genesis != headers.tree().genesis().id {
        return Err(StoreError::WrongNetwork { found: genesis });
    }
    // Without its parent no header is stored.
    let is_known = |height| Ok(id_at(height)?.is_some_and(|id| headers.tree().contains(&id)));
    let mut next = first_without(1, store.height() + 1, is_known)?;
    while next <= store.height() {
        let mut part = Vec::new();
        for height in (next..=store.height()).take(MAX_HEADERS) {
            let id =
                id_at(height)?.ok_or(StoreError::IndexCorrupt("an active block is missing"))?;
            let mut header = [0; HEADER_BYTES];
            store.read_part(&id, 0, &mut header)?;
            let header = BlockHeader::decode(&header);
            part.push(header.map_err(|_| StoreError::IndexCorrupt("a block does not parse"))?);
        }
        next += part.len() as u64;
        // The ID of the last header commits to all before it.
        let last = id_at(next - 1)?.filter(|_| headers.load(part));
        if !last.is_some_and(|id| headers.tree().contains(&id)) {
            break;
        }
    }
    if headers.start_at(store.tip()) {
        Ok(())
    } else if headers.failure().is_some() {
        Err(StoreError::NeedsReopen)
    } else {
        Err(StoreError::IndexCorrupt(
            "the headers do not fit the blocks",
        ))
    }
}

/// The payload of a `block`.
pub(super) struct BlockAnswer {
    pub blocks: Arc<dyn Blocks>,
    pub id: Hash32,
    pub charge: Charge,
}

impl Source for BlockAnswer {
    fn read_at(&mut self, offset: u64, part: &mut [u8]) -> io::Result<()> {
        let read = self.blocks.read_part(&self.id, offset, part);
        read.map_err(io::Error::other)
    }

    fn sent(&mut self, bytes: u64) {
        self.charge.sent = bytes;
    }
}

/// Where a node keeps its blocks.
pub struct Storage {
    pub blocks: Arc<dyn Blocks>,
    pub bodies: Bodies,
    /// The mempool, if there is one. Without it the node asks for full blocks.
    pub pool: Option<Arc<dyn Pool>>,
    /// The same again, if the node also passes transactions on.
    pub waiting: Option<Arc<dyn Waiting>>,
}
