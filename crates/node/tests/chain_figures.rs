//! How much memory and time the chain store takes with a long chain. In a file of its own, because
//! it counts what all threads hold.

work_harness::count_all_threads!();

use core_types::chainwork::ChainWork;
use core_types::u256::U256;
use core_types::Hash32;
use node::archive::{BlockArchive, DEFAULT_SEGMENT_BYTES};
use node::chain::{Ancestors, BlockLink, ChainRules, ChainStore, Coins};
use node::error::StoreError;
use node::fs::DirFs;
use node::index::OutPoint;
use node::redb_index::RedbIndex;
use std::path::Path;
use std::time::Instant;
use work_harness::{held_by_all, most_held_by_all};

const CACHE_BYTES: usize = 16 << 20;

/// Blocks of an ID and a parent, each of which makes one coin.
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
        ancestors.map_or(Some(ChainWork::ZERO), |ancestors| {
            assert!(!ancestors.recent().is_empty());
            ancestors.parent_work().checked_add(&U256::ONE)
        })
    }

    fn outworks(&self, a: &ChainWork, b: &ChainWork) -> bool {
        a > b
    }

    fn connect(&self, block: &[u8], _: u64, coins: &mut Coins<'_>) -> Result<bool, StoreError> {
        let txid = *block.first_chunk().unwrap();
        coins.set(OutPoint { txid, vout: 0 }, Some(vec![0; 41]))?;
        Ok(true)
    }
}

/// IDs in no order, as real ones are.
fn id(n: u64) -> Hash32 {
    let mut x = n + 1;
    let mut id = [0; 32];
    for word in id.chunks_exact_mut(8) {
        x = (x ^ (x >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
        x ^= x >> 29;
        word.copy_from_slice(&x.to_le_bytes());
    }
    id
}

fn block(n: u64) -> Vec<u8> {
    let parent = n.checked_sub(1).map_or([0; 32], id);
    [id(n), parent].concat()
}

fn open(dir: &Path, what: &str) -> ChainStore<DirFs, RedbIndex, Tiny> {
    let (start, base) = (Instant::now(), held_by_all());
    let index = RedbIndex::open(dir.join("index.redb"), CACHE_BYTES).unwrap();
    let fs = DirFs::open(dir.join("blocks")).unwrap();
    let store = ChainStore::open(fs, DEFAULT_SEGMENT_BYTES, index, Tiny, id(0), &block(0)).unwrap();
    let (time, peak) = (start.elapsed(), most_held_by_all());
    println!(
        "{what}: {:.1?}, {:.1} MB held, {:.1} at the peak, index file {} MB",
        time,
        (held_by_all() - base) as f64 / 1e6,
        (peak - base) as f64 / 1e6,
        std::fs::metadata(dir.join("index.redb")).unwrap().len() / 1_000_000,
    );
    store
}

/// `BLOCKS=2628000 DIR=/dev/shm cargo test --release -p node --test chain_figures -- --ignored
/// --nocapture`, where `DIR` should not be on a real disk, because each block is synced.
#[test]
#[ignore = "prints figures"]
fn figures() {
    let blocks = std::env::var("BLOCKS").map_or(262_800, |n| n.parse().unwrap());
    let dir = std::env::var("DIR").map_or_else(|_| std::env::temp_dir(), Into::into);
    let dir = dir.join(format!("pqr-chain-figures-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();

    let fs = DirFs::open(dir.join("blocks")).unwrap();
    let mut archive = BlockArchive::open(fs, id(0), DEFAULT_SEGMENT_BYTES, None).unwrap();
    for n in 0..blocks {
        archive.append(&block(n)).unwrap();
    }
    drop(archive);
    drop(open(&dir, "new index"));
    let mut store = open(&dir, "opened again");
    let (start, more) = (Instant::now(), 1_000);
    for n in blocks..blocks + more {
        store.add_block(&block(n)).unwrap();
    }
    println!("one more block: {:.1?}", start.elapsed() / more as u32);

    // A branch that leaves the chain 1,000 blocks below its tip.
    let (tip, side) = (blocks + more - 1, 1 << 40);
    let mut parent = id(tip - 1_000);
    let mut slowest = std::time::Duration::ZERO;
    for n in side..=side + 1_000 {
        let start = Instant::now();
        store.add_block(&[id(n), parent].concat()).unwrap();
        slowest = slowest.max(start.elapsed());
        parent = id(n);
    }
    assert_eq!(store.tip(), id(side + 1_000));
    println!("reorganization of 1,000 blocks: {slowest:.1?}");
    drop(store);
    std::fs::remove_dir_all(&dir).unwrap();
}
