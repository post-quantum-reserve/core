//! Asks the rules of [`core_types::block`] about the headers that peers send, with the real hash
//! functions (`docs/p2p-wire.md` §7.1).
//!
//! [`crate::rules`] does the same for whole blocks. A header that passes here can still belong to an
//! invalid block, which the block store finds out.
//!
//! Status: Rust-only prototype, with the limits of [`crate::rules`]: no live node may use it until
//! those rules pass `ARCHITECTURE.md` §8(a).

use crate::chain::BlockLink;
use crate::p2p::headers::{ChainEnd, HeaderRules};
use crate::rules::{blake3, sha3};
use core_types::asert::expand;
use core_types::block::{check_header, HeaderContext};
use core_types::chain_rules;
use core_types::chainwork::{block_work, ChainWork};
use core_types::codec::BlockHeader;
use core_types::u256::U256;

/// How far behind the best chain another one may be, in blocks of today's difficulty.
const MAX_BEHIND: u64 = 720;
/// The target time between two blocks, in seconds.
const SPACING: u64 = 120;
/// How many blocks a chain can be ahead of its schedule: 252 half-lives of 1,440 blocks, after which
/// the target cannot get any lower.
const MAX_AHEAD: u64 = 252 * 1_440;

/// The rules for headers of every network. What differs between networks is in the genesis block,
/// from which each chain starts.
#[derive(Debug, Clone, Copy)]
pub struct RealHeaders;

impl HeaderRules for RealHeaders {
    fn chain_work(&self, parent: &ChainEnd, header: &BlockHeader) -> Option<ChainWork> {
        let recent = parent.recent().iter();
        let timestamps: Vec<_> = recent.map(|link| link.timestamp).collect();
        let chain = HeaderContext {
            parent_id: parent.tip().id,
            parent_work: parent.work,
            height: parent.height.checked_add(1)?,
            genesis_timestamp: parent.genesis.timestamp,
            genesis_n_bits: parent.genesis.n_bits,
            timestamps: &timestamps,
        };
        check_header(&sha3, &blake3, &chain, header).ok()
    }

    fn outworks(&self, a: &ChainWork, b: &ChainWork) -> bool {
        chain_rules::outworks(a, b)
    }

    /// `MIN_CHAIN_WORK` is 0, because no network has started yet (OPEN-3).
    fn threshold(&self, best: &ChainEnd) -> ChainWork {
        threshold(&best.work, best.tip().n_bits)
    }

    fn height_bound(&self, genesis: &BlockLink, time: u64) -> u64 {
        let schedule = time.saturating_sub(genesis.timestamp) / SPACING;
        schedule.saturating_add(1 + MAX_AHEAD)
    }
}

/// The least work that a chain needs, when the best one has this work and ends with this difficulty.
fn threshold(best: &ChainWork, n_bits: u32) -> ChainWork {
    let one = expand(n_bits).and_then(|target| block_work(&target));
    // A stored header always has a target. Without one, nothing is refused.
    one.map_or(ChainWork::ZERO, |one| less(best, &one, MAX_BEHIND))
}

/// `work - count * one`, or 0 if that is negative.
fn less(work: &ChainWork, one: &U256, count: u64) -> ChainWork {
    let [a, b, c, d] = one.0;
    let mut out = [0; 6];
    let mut carry = 0;
    let mut borrow = false;
    for ((out, from), limb) in out.iter_mut().zip(work.0).zip([a, b, c, d, 0, 0]) {
        let part = u128::from(limb) * u128::from(count) + carry;
        carry = part >> 64;
        let (left, first) = from.overflowing_sub(part as u64);
        let (left, second) = left.overflowing_sub(u64::from(borrow));
        *out = left;
        borrow = first || second;
    }
    // The product has at most 320 bits, so `carry` is 0 here.
    if borrow {
        ChainWork::ZERO
    } else {
        ChainWork(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: u64 = u64::MAX;

    #[test]
    fn work_less_a_number_of_blocks() {
        let less = |work, one, count| less(&ChainWork(work), &U256(one), count).0;
        assert_eq!(
            less([10_801, 0, 0, 0, 0, 0], [15, 0, 0, 0], 720),
            [1, 0, 0, 0, 0, 0]
        );
        assert_eq!(less([10_800, 0, 0, 0, 0, 0], [15, 0, 0, 0], 720), [0; 6]);
        assert_eq!(less([10_799, 0, 0, 0, 0, 0], [15, 0, 0, 0], 720), [0; 6]);
        // 2^320 - 1 - 720 * 2^192 borrows nothing, and 2^320 - 1 * 1 borrows through every limb.
        assert_eq!(
            less([MAX, MAX, MAX, MAX, MAX, 0], [0, 0, 0, 1], 720),
            [MAX, MAX, MAX, MAX - 720, MAX, 0]
        );
        assert_eq!(
            less([0, 0, 0, 0, 0, 1], [1, 0, 0, 0], 1),
            [MAX, MAX, MAX, MAX, MAX, 0]
        );
        // 2 * (2^64 - 1) = 2^65 - 2: the product carries into the next limb.
        assert_eq!(
            less([0, 2, 0, 0, 0, 0], [MAX, 0, 0, 0], 2),
            [2, 0, 0, 0, 0, 0]
        );
        // 720 * (2^256 - 1) = 720 * 2^256 - 720.
        assert_eq!(
            less([0, 0, 0, 0, 721, 0], [MAX; 4], 720),
            [720, 0, 0, 0, 1, 0]
        );
        assert_eq!(less([0, 0, 0, 0, 719, 0], [MAX; 4], 720), [0; 6]);
    }

    #[test]
    fn a_chain_may_be_720_blocks_behind() {
        let least = |work, n_bits| threshold(&ChainWork([work, 0, 0, 0, 0, 0]), n_bits).0[0];
        // The target 2^252 needs 15 hashes a block (`docs/node-rpc.md`), and 720 * 15 = 10,800.
        assert_eq!(least(10_800, 0x2010_0000), 0);
        assert_eq!(least(15_000, 0x2010_0000), 4_200);
        // The target 2^248 needs floor(2^256 / (2^248 + 1)) = 255, and 720 * 255 = 183,600.
        assert_eq!(least(200_000, 0x2001_0000), 16_400);
        assert_eq!(least(200_000, 0), 0);
    }

    #[test]
    fn the_greatest_height() {
        let genesis = BlockLink {
            id: [0; 32],
            parent: [0; 32],
            timestamp: 1_000,
            n_bits: 0x2010_0000,
        };
        let bound = |time| RealHeaders.height_bound(&genesis, time);
        // From the document: 1 + floor((time - genesis time) / 120) + 362,880.
        assert_eq!([0, 1_000, 1_119].map(bound), [362_881; 3]);
        assert_eq!([1_120, 1_240].map(bound), [362_882, 362_883]);
        assert_eq!(bound(MAX), (MAX - 1_000) / 120 + 362_881);
    }
}
