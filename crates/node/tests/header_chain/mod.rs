//! Header chains for tests, with rules that are only for tests: the real ones are not admitted yet
//! (`ARCHITECTURE.md` §8).
#![allow(dead_code)]

use core_types::asert::expand;
use core_types::chainwork::{block_work, ChainWork};
use core_types::codec::{block_id, BlockHeader, NBits, Timestamp};
use core_types::Hash32;
use node::chain::BlockLink;
use node::p2p::header_store::HeaderStore;
use node::p2p::headers::{ChainEnd, HeaderRules, HeaderTree};
use node::p2p::network::Hash;

pub const START: u64 = 1_800_000_000;
/// The easiest target, 2²⁵². `floor(2²⁵⁶ / (2²⁵² + 1))` is 15.
pub const EASY: u32 = 0x2010_0000;
pub const EASY_WORK: u64 = 15;
/// 2²⁴². `floor(2²⁵⁶ / (2²⁴² + 1))` is 2¹⁴ − 1.
pub const HARD: u32 = 0x1f04_0000;
pub const HARD_WORK: u64 = 16_383;

/// A header is valid if its first byte is not 0xff, which stands for a failed proof of work, and if
/// its timestamp is not before that of its parent. Any target is allowed.
pub struct TestRules {
    /// `MIN_CHAIN_WORK`.
    pub min_work: u64,
}

pub fn work(n: u64) -> ChainWork {
    ChainWork([n, 0, 0, 0, 0, 0])
}

pub fn work_of(n_bits: u32) -> u64 {
    block_work(&expand(n_bits).unwrap()).unwrap().0[0]
}

impl HeaderRules for TestRules {
    fn chain_work(&self, parent: &ChainEnd, header: &BlockHeader) -> Option<ChainWork> {
        assert_eq!(header.prev_hash, parent.tip().id);
        // What every caller has to supply: the last eleven headers in a row, and the right height.
        let recent = parent.recent();
        assert_eq!(recent.len() as u64, (parent.height + 1).min(11));
        assert!(recent.windows(2).all(|w| w[1].parent == w[0].id));
        let genesis = recent.iter().any(|l| l.id == parent.genesis.id);
        assert_eq!(genesis, parent.height < 11);
        let valid = header.nonce[0] != 0xff && header.timestamp.get() >= parent.tip().timestamp;
        valid.then(|| work(parent.work.0[0] + work_of(header.n_bits.get())))
    }

    fn outworks(&self, a: &ChainWork, b: &ChainWork) -> bool {
        a > b
    }

    fn threshold(&self, best: &ChainEnd) -> ChainWork {
        let margin = 720 * work_of(best.tip().n_bits);
        work(self.min_work.max(best.work.0[0].saturating_sub(margin)))
    }

    fn height_bound(&self, genesis: &BlockLink, time: u64) -> u64 {
        1 + (time - genesis.timestamp) / 120 + 362_880
    }
}

/// Quick, and good enough to tell headers apart.
pub fn quick(tag: u8, data: &[u8]) -> Hash32 {
    let mix = |h: u64, n: u64| (h ^ n).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29);
    let word = |b: &[u8]| b.iter().fold(0, |n, b| n << 8 | u64::from(*b));
    let h = data.chunks(8).fold(tag.into(), |h, b| mix(h, word(b)));
    let mut out = [0; 32];
    out[..8].copy_from_slice(&(h ^ (h >> 31)).to_le_bytes());
    out[8..16].copy_from_slice(&h.to_le_bytes());
    out
}

pub fn header(prev_hash: Hash32, timestamp: u64, n_bits: u32, salt: u8) -> BlockHeader {
    BlockHeader {
        nonce: [salt; 32],
        prev_hash,
        tx_merkle_root: [0; 32],
        witness_commitment_root: [0; 32],
        timestamp: Timestamp::new(timestamp).unwrap(),
        n_bits: NBits::new(n_bits).unwrap(),
    }
}

pub fn genesis() -> BlockHeader {
    header([0; 32], START, EASY, 0)
}

/// A header tree that is on no disk.
pub fn tree(hash: Hash) -> HeaderTree {
    HeaderTree::open(HeaderStore::in_memory().unwrap(), genesis(), hash).unwrap()
}

/// A chain from genesis, with the IDs.
#[derive(Clone)]
pub struct Chain {
    pub hash: Hash,
    pub ids: Vec<Hash32>,
    pub headers: Vec<BlockHeader>,
}

impl Chain {
    pub fn new(hash: Hash) -> Self {
        Chain {
            hash,
            ids: vec![block_id(&hash, &genesis())],
            headers: vec![genesis()],
        }
    }

    /// `n` more headers, 120 s apart. Chains with different salts differ from here on.
    pub fn grow(mut self, n: usize, n_bits: u32, salt: u8) -> Self {
        for _ in 0..n {
            let time = self.headers.last().unwrap().timestamp.get() + 120;
            self.add(time, n_bits, salt);
        }
        self
    }

    pub fn add(&mut self, time: u64, n_bits: u32, salt: u8) {
        let new = header(self.tip(), time, n_bits, salt);
        self.ids.push(block_id(&self.hash, &new));
        self.headers.push(new);
    }

    /// The first `n` headers after genesis only.
    pub fn cut(mut self, n: usize) -> Self {
        self.ids.truncate(n + 1);
        self.headers.truncate(n + 1);
        self
    }

    pub fn tip(&self) -> Hash32 {
        *self.ids.last().unwrap()
    }

    pub fn height(&self) -> usize {
        self.ids.len() - 1
    }
}
