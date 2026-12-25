//! Compact blocks (`docs/p2p-wire.md` §8.1): what this node keeps of its last blocks to send them in
//! compact form (G26), and the blocks it is rebuilding from what peers sent (G8).
//!
//! Nothing here opens a socket or reads a clock. [`super::blocks`] decides whom to ask, and
//! [`super::service`] joins both.

use super::message::{short_id, BlockTxn, CmpctBlock, GetBlockTxn, Kind, ShortId};
use super::network::{Hash, Source};
use super::peers::PeerId;
use crate::archive::MAX_BLOCK_BYTES;
use core_types::chainwork::ChainWork;
use core_types::codec::{wtxid, Block, BlockHeader, CompactSize, Transaction, Wire};
use core_types::Hash32;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::ops::Range;
use std::sync::Arc;

/// Blocks kept to answer `getblocktxn`, and their memory (G26).
pub const RECENT_BLOCKS: usize = 10;
pub const RECENT_BYTES: usize = 40 << 20;
/// Blocks being rebuilt, and their memory (G8).
pub const MAX_PARTIAL: usize = 16;
pub const PARTIAL_BYTES: usize = 32 << 20;

/// The transactions that wait for a block, as far as rebuilding one needs them.
pub trait Pool: Send + Sync + 'static {
    /// The `wtxid` of each.
    fn ids(&self) -> Vec<Hash32>;

    /// The encoding of one, if it is still there.
    fn get(&self, wtxid: &Hash32) -> Option<Arc<[u8]>>;
}

/// One of the last blocks.
#[derive(Debug)]
pub struct Recent {
    id: Hash32,
    bytes: Vec<u8>,
    /// Where each transaction ends in `bytes`. The first one begins at `begin`.
    ends: Vec<u32>,
    begin: u32,
    compact: CmpctBlock,
}

impl Recent {
    /// `bytes` is a block whose body belongs to its header, and `id` its ID. `None` if its coinbase
    /// is too long for a compact block.
    pub fn new(hash: Hash, id: Hash32, bytes: Vec<u8>, nonce: u64) -> Option<Self> {
        let block = Block::decode(&bytes).ok()?;
        let txs = block.txs.as_slice();
        let mut head = block.header.encode();
        CompactSize(txs.len() as u64).write(&mut head);
        let begin = u32::try_from(head.len()).ok()?;
        let mut end = begin;
        let mut ends = Vec::with_capacity(txs.len());
        let mut short_ids = Vec::with_capacity(txs.len());
        for (place, tx) in txs.iter().enumerate() {
            end += u32::try_from(tx.encode().len()).ok()?;
            ends.push(end);
            if place > 0 {
                short_ids.push(short_id(&hash, &id, nonce, &wtxid(&hash, tx)));
            }
        }
        let compact = CmpctBlock {
            header: block.header,
            nonce,
            full: vec![(0, txs.first()?.clone())],
            short_ids,
        };
        let first = ends.first()? - begin;
        // The header, the nonce, two counts and the index of the coinbase come on top.
        let length = begin as usize + 14 + first as usize + 6 * (txs.len() - 1);
        let fits = length <= Kind::CmpctBlock.max_payload();
        (fits && end as usize == bytes.len()).then_some(Recent {
            id,
            bytes,
            ends,
            begin,
            compact,
        })
    }

    /// The memory it takes. The coinbase in `compact` counts four times its length, because its
    /// outputs take more memory than bytes.
    fn size(&self) -> usize {
        let first = self.place(0).map_or(0, |place| place.len());
        self.bytes.capacity() + 10 * self.ends.len() + 4 * first + 1_024
    }

    pub fn compact(&self) -> &CmpctBlock {
        &self.compact
    }

    /// Where a transaction is in `bytes`.
    fn place(&self, index: usize) -> Option<Range<usize>> {
        let begin = match index.checked_sub(1) {
            None => self.begin,
            Some(before) => *self.ends.get(before)?,
        };
        Some(begin as usize..*self.ends.get(index)? as usize)
    }
}

/// The payload of a `blocktxn`.
pub struct TxnAnswer {
    block: Arc<Recent>,
    head: Vec<u8>,
    places: Vec<Range<usize>>,
    length: u32,
}

impl TxnAnswer {
    /// `None` if the block has fewer transactions than the request says.
    pub fn new(block: Arc<Recent>, request: &GetBlockTxn) -> Option<Self> {
        let places = request.indexes.iter().map(|i| block.place(usize::from(*i)));
        let places = places.collect::<Option<Vec<_>>>()?;
        let mut head = block.id.to_vec();
        head.extend(u16::try_from(places.len()).ok()?.to_le_bytes());
        let length = head.len() + places.iter().map(ExactSizeIterator::len).sum::<usize>();
        Some(TxnAnswer {
            block,
            head,
            places,
            length: u32::try_from(length).ok()?,
        })
    }

    pub fn length(&self) -> u32 {
        self.length
    }
}

impl Source for TxnAnswer {
    fn read_at(&mut self, offset: u64, part: &mut [u8]) -> io::Result<()> {
        let mut skip = usize::try_from(offset).map_err(io::Error::other)?;
        let mut done = 0;
        let bytes = &self.block.bytes;
        let txs = self.places.iter().filter_map(|p| bytes.get(p.clone()));
        for piece in std::iter::once(&self.head[..]).chain(txs) {
            let Some(rest) = piece.get(skip..) else {
                skip -= piece.len();
                continue;
            };
            skip = 0;
            let to = part.get_mut(done..).unwrap_or_default();
            let count = rest.len().min(to.len());
            to.iter_mut().zip(rest).for_each(|(to, from)| *to = *from);
            done += count;
            if done == part.len() {
                return Ok(());
            }
        }
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

/// The last blocks (G26).
#[derive(Debug, Default)]
pub struct RecentBlocks(VecDeque<Arc<Recent>>);

impl RecentBlocks {
    pub fn add(&mut self, block: Recent) {
        self.remove(&block.id);
        self.0.push_back(Arc::new(block));
        while self.0.len() > RECENT_BLOCKS || self.size() > RECENT_BYTES {
            self.0.pop_front();
        }
    }

    pub fn get(&self, id: &Hash32) -> Option<&Arc<Recent>> {
        self.0.iter().find(|b| b.id == *id)
    }

    pub fn remove(&mut self, id: &Hash32) {
        self.0.retain(|b| b.id != *id);
    }

    pub fn size(&self) -> usize {
        self.0.iter().map(|b| b.size()).sum()
    }
}

/// A compact block that is not whole yet.
#[derive(Debug)]
pub struct Partial {
    pub peer: PeerId,
    pub id: Hash32,
    /// Whether the peer sent it without a request.
    pub is_push: bool,
    /// Whether the missing transactions were requested.
    pub is_asked: bool,
    header: BlockHeader,
    nonce: u64,
    work: ChainWork,
    /// The encoded transactions, as far as they are known.
    txs: Vec<Option<Arc<[u8]>>>,
    /// Those of the transactions that were not sent in full, in order.
    short_ids: Vec<ShortId>,
    /// Bytes of the known transactions.
    known: usize,
}

impl Partial {
    /// `work` is that of the chain which ends in this block.
    pub fn new(
        peer: PeerId,
        id: Hash32,
        is_push: bool,
        work: ChainWork,
        block: CmpctBlock,
    ) -> Self {
        let mut partial = Partial {
            peer,
            id,
            is_push,
            is_asked: false,
            txs: vec![None; block.tx_count()],
            header: block.header,
            nonce: block.nonce,
            work,
            short_ids: block.short_ids,
            known: 0,
        };
        for (index, tx) in &block.full {
            partial.put(usize::from(*index), tx.encode().into());
        }
        partial
    }

    fn put(&mut self, index: usize, tx: Arc<[u8]>) {
        if let Some(place) = self.txs.get_mut(index) {
            self.known += tx.len();
            *place = Some(tx);
        }
    }

    /// The memory it takes. Transactions of the mempool count too, because the mempool may forget
    /// them meanwhile.
    fn size(&self) -> usize {
        self.known + 38 * self.txs.len() + 1_024
    }

    /// Puts in what this node has. Call it once, before anything else is missing.
    pub fn fill(&mut self, hash: Hash, pool: &dyn Pool) {
        let places = self.missing();
        let mut wanted = HashMap::with_capacity(places.len());
        for (index, short) in places.iter().zip(&self.short_ids) {
            // Two transactions of the block with one short ID cannot be told apart.
            let place = wanted.entry(*short).or_insert((Some(*index), None));
            if place.0 != Some(*index) {
                place.0 = None;
            }
        }
        if wanted.is_empty() {
            return;
        }
        for id in pool.ids() {
            let short = short_id(&hash, &self.id, self.nonce, &id);
            if let Some((place, found)) = wanted.get_mut(&short) {
                // Nor can two of the mempool.
                if found.replace(id).is_some_and(|other| other != id) {
                    *place = None;
                }
            }
        }
        for (place, found) in wanted.into_values() {
            let (Some(index), Some(id)) = (place, found) else {
                continue;
            };
            if let Some(tx) = pool.get(&id) {
                self.put(usize::from(index), tx);
            }
        }
    }

    /// The places of the transactions that are missing.
    pub fn missing(&self) -> Vec<u16> {
        let missing = self.txs.iter().enumerate().filter(|(_, tx)| tx.is_none());
        // A block has at most 4,096.
        missing.map(|(index, _)| index as u16).collect()
    }

    /// Puts in the answer to a request for all that is missing.
    pub fn answer(&mut self, txs: &[Transaction]) {
        for (index, tx) in self.missing().into_iter().zip(txs) {
            self.put(usize::from(index), tx.encode().into());
        }
    }

    /// The whole block. `None` if something is missing or it is too long. Whether the body belongs
    /// to the header is for the caller to check.
    pub fn block(&self) -> Option<Vec<u8>> {
        let mut out = self.header.encode();
        CompactSize(self.txs.len() as u64).write(&mut out);
        let length = out.len() + self.known;
        if length > MAX_BLOCK_BYTES {
            return None;
        }
        out.reserve_exact(self.known);
        for tx in &self.txs {
            out.extend_from_slice(tx.as_ref()?);
        }
        Some(out)
    }
}

/// The compact blocks being rebuilt (G8).
#[derive(Debug, Default)]
pub struct Partials {
    /// From the oldest.
    blocks: VecDeque<Partial>,
    /// The memory of the one that [`Partials::take`] gave out.
    taken: Option<usize>,
}

impl Partials {
    /// Returns those that have to go for it, which may include this one: the one with the least
    /// work, and of equal ones the oldest.
    pub fn add(&mut self, block: Partial) -> Vec<Partial> {
        self.blocks.push_back(block);
        let mut gone = Vec::new();
        while self.count() > MAX_PARTIAL || self.size() > PARTIAL_BYTES {
            let least = self.blocks.iter().enumerate();
            let least = least
                .min_by_key(|(age, b)| (b.work, *age))
                .map(|(at, _)| at);
            let Some(block) = least.and_then(|at| self.blocks.remove(at)) else {
                break;
            };
            gone.push(block);
        }
        gone
    }

    /// Takes one out to work on it. It still counts, until [`Partials::done`] or
    /// [`Partials::put_back`].
    pub fn take(&mut self, peer: PeerId, id: &Hash32) -> Option<Partial> {
        let block = self.remove(peer, id)?;
        self.taken = Some(block.size());
        Some(block)
    }

    pub fn done(&mut self) {
        self.taken = None;
    }

    /// Like [`Partials::add`].
    pub fn put_back(&mut self, block: Partial) -> Vec<Partial> {
        self.done();
        self.add(block)
    }

    pub fn remove(&mut self, peer: PeerId, id: &Hash32) -> Option<Partial> {
        let at = self
            .blocks
            .iter()
            .position(|b| b.peer == peer && b.id == *id)?;
        self.blocks.remove(at)
    }

    /// Adds the transactions that a peer sent. Returns whether they belong to a block here.
    pub fn answer(&mut self, peer: PeerId, answer: &BlockTxn) -> Option<Vec<Partial>> {
        let mut block = self.remove(peer, &answer.block_id)?;
        block.answer(&answer.txs);
        Some(self.add(block))
    }

    pub fn retain(&mut self, is_needed: impl Fn(PeerId, &Hash32) -> bool) {
        self.blocks.retain(|b| is_needed(b.peer, &b.id));
    }

    pub fn count(&self) -> usize {
        self.blocks.len() + usize::from(self.taken.is_some())
    }

    pub fn size(&self) -> usize {
        self.blocks.iter().map(Partial::size).sum::<usize>() + self.taken.unwrap_or(0)
    }
}
