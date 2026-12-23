//! Measures block storage on made-up full blocks: time to add a block, to rebuild the index and
//! to switch branches, and the size of the index (#86 §2).
//!
//! ```text
//! cargo run --release -p node --example storage_bench -- <empty directory> [blocks]
//! ```
//!
//! Each block has the shape of a full Testnet v0 payment block (`ARCHITECTURE.md` §4.3): 233
//! transactions of 8,028 bytes, each spending one coin and making two of 41 bytes. The rules
//! check only that the spent coins exist, so no signature or proof-of-work time is included.

use core_types::chainwork::ChainWork;
use core_types::u256::U256;
use core_types::Hash32;
use node::archive::DEFAULT_SEGMENT_BYTES;
use node::chain::{Ancestors, BlockLink, ChainRules, ChainStore, Coins};
use node::error::StoreError;
use node::fs::DirFs;
use node::index::{OutPoint, UtxoIndex};
use node::redb_index::RedbIndex;
use std::path::Path;
use std::time::Instant;

const TXS: usize = 233;
const TX_BYTES: usize = 8_028;
const COIN_BYTES: usize = 41;
/// Coins of the genesis block, which the other blocks spend.
const GENESIS_COINS: u32 = 1_000_000;
const CACHE_BYTES: usize = 256 << 20;
const REORG_DEPTH: u32 = 10;

struct BenchRules;

fn id(branch: u32, n: u32) -> Hash32 {
    // Spreads the keys over the whole table, as hashes would.
    let mut x = u64::from(branch) << 32 | u64::from(n);
    let mut id = [0; 32];
    for bytes in id.chunks_exact_mut(8) {
        x = (x ^ (x >> 31))
            .wrapping_add(1)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15);
        bytes.copy_from_slice(&x.to_be_bytes());
    }
    id
}

/// ID, parent, then transactions of an ID, the spent coin and padding.
fn block(branch: u32, height: u32, parent: Hash32) -> Vec<u8> {
    let mut out = [id(branch, height * 1_000), parent].concat();
    for tx in 0..TXS as u32 {
        let start = out.len();
        out.extend(id(branch, height * 1_000 + 1 + tx));
        // A step coprime to the number of coins, so that no coin comes up twice.
        let coin = u64::from(height * TXS as u32 + tx) * 7_919 % u64::from(GENESIS_COINS);
        out.extend((coin as u32).to_le_bytes());
        out.resize(start + TX_BYTES, 0x5a);
    }
    out
}

impl ChainRules for BenchRules {
    fn link(&self, block: &[u8]) -> Option<BlockLink> {
        let (id, rest) = block.split_first_chunk()?;
        Some(BlockLink {
            id: *id,
            parent: *rest.first_chunk()?,
            timestamp: 0,
            n_bits: 0,
        })
    }

    fn chain_work(&self, ancestors: Option<&Ancestors<'_>>, _: &[u8]) -> Option<ChainWork> {
        ancestors.map_or(Some(ChainWork::ZERO), |ancestors| {
            ancestors.parent_work().checked_add(&U256::ONE)
        })
    }

    fn outworks(&self, a: &ChainWork, b: &ChainWork) -> bool {
        a > b
    }

    fn connect(
        &self,
        block: &[u8],
        height: u64,
        coins: &mut Coins<'_>,
    ) -> Result<bool, StoreError> {
        let coin = || Some(vec![0x33; COIN_BYTES]);
        let (block_id, _) = block.split_first_chunk().unwrap();
        if height == 0 {
            for vout in 0..GENESIS_COINS {
                coins.set(
                    OutPoint {
                        txid: *block_id,
                        vout,
                    },
                    coin(),
                )?;
            }
        }
        for tx in block[64..].chunks_exact(TX_BYTES) {
            let (txid, rest) = tx.split_first_chunk().unwrap();
            let spent = u32::from_le_bytes(*rest.first_chunk().unwrap());
            if coins
                .set(
                    OutPoint {
                        txid: id(0, 0),
                        vout: spent,
                    },
                    None,
                )?
                .is_none()
            {
                return Ok(false);
            }
            for vout in 0..2 {
                coins.set(OutPoint { txid: *txid, vout }, coin())?;
            }
        }
        Ok(true)
    }
}

fn open(dir: &Path) -> ChainStore<DirFs, RedbIndex, BenchRules> {
    let genesis = [id(0, 0), [0; 32]].concat();
    let index = RedbIndex::open(dir.join("index.redb"), CACHE_BYTES).unwrap();
    let fs = DirFs::open(dir.join("blocks")).unwrap();
    ChainStore::open(
        fs,
        DEFAULT_SEGMENT_BYTES,
        index,
        BenchRules,
        id(0, 0),
        &genesis,
    )
    .unwrap()
}

/// Peak resident memory so far, where the system reports it.
fn peak_memory() -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find_map(|line| line.strip_prefix("VmHWM:"));
    line.map_or("unknown".into(), |peak| peak.trim().to_owned())
}

fn report_size(when: &str, dir: &Path, index: &RedbIndex) {
    let contents = index.contents().unwrap();
    let coins: usize = contents.coins.values().map(|coin| 36 + coin.len()).sum();
    let undo: usize = contents
        .undo
        .values()
        .flat_map(|undo| undo.values())
        .map(|coin| 37 + coin.as_ref().map_or(0, |coin| 8 + coin.len()))
        .sum();
    let blocks = contents.blocks.len() * 136;
    let data = coins + undo + blocks;
    let file = std::fs::metadata(dir.join("index.redb")).unwrap().len();
    println!(
        "index {when}: {:.1} MB file for {:.1} MB of data ({:.1} coins, {:.1} undo), {:.2} times",
        file as f64 / 1e6,
        data as f64 / 1e6,
        coins as f64 / 1e6,
        undo as f64 / 1e6,
        file as f64 / data as f64
    );
}

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = args
        .next()
        .expect("usage: storage_bench <empty directory> [blocks]");
    let dir = Path::new(&dir);
    let blocks: u32 = args.next().map_or(300, |blocks| blocks.parse().unwrap());
    assert!(
        std::fs::read_dir(dir).unwrap().next().is_none(),
        "the directory is not empty"
    );
    assert!(
        (blocks + REORG_DEPTH + 2) * TXS as u32 <= GENESIS_COINS,
        "too many blocks"
    );

    let mut store = open(dir);
    let mut times = Vec::new();
    for height in 1..=blocks {
        let block = block(1, height, store.tip());
        let start = Instant::now();
        store.add_block(&block).unwrap();
        times.push(start.elapsed());
    }
    let total: std::time::Duration = times.iter().sum();
    times.sort_unstable();
    println!(
        "add: {blocks} blocks of {} bytes, mean {:.1} ms, median {:.1} ms, slowest {:.1} ms",
        64 + TXS * TX_BYTES,
        total.as_secs_f64() * 1e3 / f64::from(blocks),
        times[times.len() / 2].as_secs_f64() * 1e3,
        times[times.len() - 1].as_secs_f64() * 1e3
    );

    // A branch that leaves the active chain REORG_DEPTH blocks below its tip.
    let fork = blocks.checked_sub(REORG_DEPTH).expect("too few blocks");
    let mut parent = if fork == 0 {
        id(0, 0)
    } else {
        id(1, fork * 1_000)
    };
    for height in fork + 1..=blocks {
        let block = block(2, height, parent);
        store.add_block(&block).unwrap();
        parent = id(2, height * 1_000);
    }
    let last = block(2, blocks + 1, parent);
    let start = Instant::now();
    store.add_block(&last).unwrap();
    assert_eq!(store.height(), u64::from(blocks) + 1);
    println!(
        "switch: {REORG_DEPTH} blocks back, {} on, {:.0?}",
        REORG_DEPTH + 1,
        start.elapsed()
    );
    println!("peak memory: {}", peak_memory());
    report_size("after adding", dir, store.index());
    drop(store);

    let start = Instant::now();
    let store = open(dir);
    println!("open with the index: {:.0?}", start.elapsed());
    drop(store);

    let index_path = dir.join("index.redb");
    std::fs::remove_file(&index_path).unwrap();
    let start = Instant::now();
    let store = open(dir);
    let time = start.elapsed();
    let bytes = f64::from(blocks + REORG_DEPTH + 1) * (64 + TXS * TX_BYTES) as f64;
    println!(
        "rebuild: {time:.1?}, {:.0} MB of blocks per second",
        bytes / 1e6 / time.as_secs_f64()
    );
    report_size("after the rebuild", dir, store.index());
    drop(store);

    let mut index = RedbIndex::open(&index_path, CACHE_BYTES).unwrap();
    let start = Instant::now();
    index.compact().unwrap();
    println!("compact: {:.1?}", start.elapsed());
    report_size("after compacting", dir, &index);
}
