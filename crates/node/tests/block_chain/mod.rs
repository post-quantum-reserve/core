//! Whole blocks on top of `header_chain`, and a block store for them. The rules are only for tests:
//! the real ones are not admitted yet (`ARCHITECTURE.md` §8).
#![allow(dead_code)] // each test binary uses a part

use crate::common::{Fault, SimDisk};
use crate::header_chain::{genesis, header, EASY};
use core_types::asert::expand;
use core_types::chainwork::{block_work, ChainWork};
use core_types::codec::*;
use core_types::Hash32;
use node::chain::{Ancestors, BlockLink, ChainRules, ChainStore, Coins};
use node::error::StoreError;
use node::index::MemoryIndex;
use node::p2p::compact::Pool;
use node::p2p::storage::{Bodies, Storage};
use node::rules::sha3;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The tag of the coinbase in a block that these rules refuse, although all else is right.
const INVALID: &[u8] = b"invalid";

/// Most work wins, and every transaction is valid but one with that tag.
#[derive(Debug, Clone, Default)]
pub struct BlockRules {
    /// While somebody holds this, no block can be checked.
    pub gate: Arc<Mutex<()>>,
}

fn read(block: &[u8]) -> Option<Block> {
    Block::decode(block).ok()
}

impl ChainRules for BlockRules {
    fn link(&self, block: &[u8]) -> Option<BlockLink> {
        let header = read(block)?.header;
        Some(BlockLink {
            id: block_id(&sha3, &header),
            parent: header.prev_hash,
            timestamp: header.timestamp.get(),
            n_bits: header.n_bits.get(),
        })
    }

    fn chain_work(&self, ancestors: Option<&Ancestors<'_>>, block: &[u8]) -> Option<ChainWork> {
        let work = block_work(&expand(self.link(block)?.n_bits)?)?;
        match ancestors {
            None => Some(ChainWork::ZERO),
            Some(chain) => chain.parent_work().checked_add(&work),
        }
    }

    fn outworks(&self, a: &ChainWork, b: &ChainWork) -> bool {
        a > b
    }

    fn connect(&self, block: &[u8], _: u64, _: &mut Coins<'_>) -> Result<bool, StoreError> {
        let _open = self.gate.lock().unwrap();
        let block = read(block).unwrap();
        let BaseTx::Coinbase(coinbase) = block.txs.as_slice()[0].base() else {
            panic!()
        };
        Ok(coinbase.miner_tag() != INVALID)
    }
}

fn coinbase(height: u64, tag: &[u8]) -> Transaction {
    let tag = BoundedVec::new(tag.to_vec()).unwrap();
    let base = Coinbase::new(height, tag, BoundedVec::new(vec![]).unwrap()).unwrap();
    Transaction::new(BaseTx::Coinbase(base), BoundedVec::new(vec![]).unwrap()).unwrap()
}

/// A spend of one input that no rule here looks at. Each `n` gives another one, of 8,000 bytes and
/// `extra` more.
pub fn spend(n: u32, extra: usize) -> Transaction {
    let mut tx = vec![1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    tx.extend(n.to_le_bytes());
    tx.extend([0; 36]);
    // One output that burns nothing and carries `extra` bytes.
    let burns = extra / 80 + 1;
    tx.push(burns as u8);
    for i in 0..burns {
        let length = if i + 1 < burns { 80 } else { extra % 80 };
        tx.extend([1, 0, 0, 0, 0, 0, 0, 0, 0, length as u8]);
        tx.extend(vec![7; length]);
    }
    tx.push(1);
    tx.extend([0, 1]);
    tx.extend([0; 32 + 7_856]);
    Transaction::decode(&tx).unwrap()
}

/// Waiting transactions.
#[derive(Default)]
pub struct TestPool(pub Mutex<Vec<(Hash32, Arc<[u8]>)>>);

impl TestPool {
    pub fn add(&self, tx: &Transaction) {
        let entry = (wtxid(&sha3, tx), tx.encode().into());
        self.0.lock().unwrap().push(entry);
    }
}

impl Pool for TestPool {
    fn ids(&self) -> Vec<Hash32> {
        self.0.lock().unwrap().iter().map(|(id, _)| *id).collect()
    }

    fn get(&self, wtxid: &Hash32) -> Option<Arc<[u8]>> {
        let txs = self.0.lock().unwrap();
        let found = txs.iter().find(|(id, _)| id == wtxid);
        found.map(|(_, tx)| tx.clone())
    }
}

/// A chain of blocks from the genesis block of `header_chain`.
#[derive(Clone)]
pub struct Blocks {
    pub ids: Vec<Hash32>,
    pub blocks: Vec<Block>,
}

impl Blocks {
    pub fn new() -> Self {
        let block = Block {
            header: genesis(),
            txs: BoundedVec::new(vec![coinbase(0, b"")]).unwrap(),
        };
        Blocks {
            ids: vec![block_id(&sha3, &block.header)],
            blocks: vec![block],
        }
    }

    /// `n` more blocks, 120 s apart. Chains with different tags differ from here on.
    pub fn grow(mut self, n: usize, tag: &[u8]) -> Self {
        for _ in 0..n {
            self = self.grow_with(tag, vec![]);
        }
        self
    }

    /// One block more, with these transactions.
    pub fn grow_with(mut self, tag: &[u8], spends: Vec<Transaction>) -> Self {
        let last = &self.blocks.last().unwrap().header;
        let time = last.timestamp.get() + 120;
        let mut txs = vec![coinbase(self.blocks.len() as u64, tag)];
        txs.extend(spends);
        let mut header = header(self.tip(), time, EASY, 1);
        let txids: Vec<_> = txs.iter().map(|tx| txid(&sha3, tx.base())).collect();
        let wtxids: Vec<_> = txs.iter().map(|tx| wtxid(&sha3, tx)).collect();
        header.tx_merkle_root = tx_merkle_root(&sha3, &txids).unwrap();
        header.witness_commitment_root = witness_commitment_root(&sha3, &wtxids).unwrap();
        self.ids.push(block_id(&sha3, &header));
        let txs = BoundedVec::new(txs).unwrap();
        self.blocks.push(Block { header, txs });
        self
    }

    /// One block more, which the rules refuse.
    pub fn grow_invalid(self) -> Self {
        self.grow(1, INVALID)
    }

    /// The first `n` blocks after genesis only.
    pub fn cut(mut self, n: usize) -> Self {
        self.ids.truncate(n + 1);
        self.blocks.truncate(n + 1);
        self
    }

    pub fn tip(&self) -> Hash32 {
        *self.ids.last().unwrap()
    }

    pub fn height(&self) -> usize {
        self.ids.len() - 1
    }

    pub fn bytes(&self, height: usize) -> Vec<u8> {
        let mut out = Vec::new();
        self.blocks[height].write(&mut out);
        out
    }

    pub fn find(&self, id: &Hash32) -> Option<Block> {
        let at = self.ids.iter().position(|i| i == id)?;
        Some(self.blocks[at].clone())
    }
}

pub type Store = ChainStore<SimDisk, MemoryIndex, BlockRules>;

/// A directory for waiting blocks, which goes when this is dropped.
pub struct Dir(pub PathBuf);

impl Dir {
    pub fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!("pqr-bodies-{}-{n}", std::process::id());
        Dir(std::env::temp_dir().join(name))
    }

    pub fn files(&self) -> usize {
        std::fs::read_dir(&self.0).unwrap().count()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The disk of one node.
pub struct Disk {
    pub blocks: SimDisk,
    pub headers: SimDisk,
    pub bodies: Dir,
    pub gate: Arc<Mutex<()>>,
    pub pool: Option<Arc<dyn Pool>>,
}

impl Disk {
    pub fn new() -> Self {
        Disk {
            blocks: SimDisk::new(Fault::Never),
            headers: SimDisk::new(Fault::Never),
            bodies: Dir::new(),
            gate: Arc::default(),
            pool: None,
        }
    }

    pub fn open(&self) -> Arc<Mutex<Store>> {
        let genesis = Blocks::new();
        let rules = BlockRules {
            gate: self.gate.clone(),
        };
        let index = MemoryIndex::default();
        let bytes = genesis.bytes(0);
        let store = ChainStore::open(
            self.blocks.clone(),
            1 << 20,
            index,
            rules,
            genesis.tip(),
            &bytes,
        );
        Arc::new(Mutex::new(store.unwrap()))
    }

    pub fn storage(&self, store: Arc<Mutex<Store>>) -> Storage {
        Storage {
            blocks: store,
            bodies: Bodies::open(&self.bodies.0).unwrap(),
            pool: self.pool.clone(),
            waiting: None,
        }
    }
}
