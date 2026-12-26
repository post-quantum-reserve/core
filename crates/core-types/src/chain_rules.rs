//! The four questions that a block store asks about a block, answered from the block's bytes.
//!
//! `crates/node` keeps the blocks and the coins, and asks these functions what is valid. They join
//! the rules of [`crate::block`], [`crate::chainwork`] and [`crate::spend`] and add none:
//!
//! | Function | Question |
//! | --- | --- |
//! | [`link`] | Is this a block whose body matches its header, and which block does it extend? |
//! | [`chain_work`] | Is its header valid on that chain, and how much work does the chain then have? |
//! | [`connect`] | Are its transactions valid, and which coins does it take and add? |
//! | [`outworks`] | Does one chain have more work than another? |
//!
//! [`unmined_header_valid`] is for a miner, whose block has no proof of work yet.
//!
//! The hash and signature functions are arguments, as in the modules above.
//!
//! Status: its rules are admitted under `ARCHITECTURE.md` section 8(a). The proofs of these answers
//! for every input, which section 8 asks for before Mainnet, are not merged yet (#80).

// The Lean translation has no model for `?` on an `Option` or for `Result::ok`.
#![allow(clippy::question_mark, clippy::manual_ok_err)]

use crate::block::{
    body_weight_valid, check_header, check_unmined_header, genesis_body_valid,
    genesis_header_valid, read_block, HeaderContext,
};
use crate::chainwork::ChainWork;
use crate::codec::{block_id, Block, BlockHeader, Reader, SchemeId, Wire, SIGNATURE_BYTES};
use crate::spend::{connect_block, Coins, Env, Failure};
use crate::weight::ExtraSigWeight;
use crate::{BlockHeight, Hash32};

/// How a block links into the tree of blocks, and the header fields that the rules for later
/// blocks need.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockLink {
    pub id: Hash32,
    pub parent: Hash32,
    pub timestamp: u64,
    pub n_bits: u32,
}

/// The chain that a block after genesis extends.
#[derive(Debug, Clone, Copy)]
pub struct Ancestors<'a> {
    /// Height of the new block, at least 1.
    pub height: BlockHeight,
    /// Work of the chain that ends in the parent.
    pub parent_work: ChainWork,
    pub genesis: BlockLink,
    /// The last `min(height, 11)` blocks or more, oldest first, so the parent is the last one.
    pub recent: &'a [BlockLink],
}

/// Reads how a block links to others. `None` if the bytes are not a block whose body matches its
/// header.
pub fn link<H>(hash: &H, bytes: &[u8]) -> Option<BlockLink>
where
    H: Fn(u8, &[u8]) -> Hash32,
{
    let Ok(decoded) = read_block(hash, bytes) else {
        return None;
    };
    let header = decoded.header;
    Some(BlockLink {
        id: block_id(hash, &header),
        parent: header.prev_hash,
        timestamp: header.timestamp.get(),
        n_bits: header.n_bits.get(),
    })
}

/// The identifier of the last block of `links` and the timestamps of all of them.
fn parent_and_times(genesis_id: Hash32, links: &[BlockLink]) -> (Hash32, Vec<u64>) {
    // Every block after genesis has a parent, so the loop always replaces this.
    let mut parent_id = genesis_id;
    let mut timestamps = Vec::new();
    for earlier in links {
        parent_id = earlier.id;
        timestamps.push(earlier.timestamp);
    }
    (parent_id, timestamps)
}

/// The chain as the header rules need it. The last two arguments are from [`parent_and_times`].
fn header_context<'a>(
    chain: &Ancestors,
    parent_id: Hash32,
    timestamps: &'a [u64],
) -> HeaderContext<'a> {
    HeaderContext {
        parent_id,
        parent_work: chain.parent_work,
        height: chain.height,
        genesis_timestamp: chain.genesis.timestamp,
        genesis_n_bits: chain.genesis.n_bits,
        timestamps,
    }
}

/// Checks the header at the start of `bytes` against the chain that it extends, and returns the
/// work of the chain that ends in it. `None` if the header is invalid. Without a chain, the header
/// must be that of the genesis block with the identifier `genesis_id`.
pub fn chain_work<H, B>(
    hash: &H,
    blake3: &B,
    genesis_id: &Hash32,
    chain: Option<&Ancestors>,
    bytes: &[u8],
) -> Option<ChainWork>
where
    H: Fn(u8, &[u8]) -> Hash32,
    B: Fn(&[u8]) -> Hash32,
{
    let Ok(header) = BlockHeader::read(&mut Reader::new(bytes)) else {
        return None;
    };
    let Some(chain) = chain else {
        if genesis_header_valid(hash, genesis_id, &header) {
            return Some(ChainWork::ZERO);
        }
        return None;
    };
    let (parent_id, timestamps) = parent_and_times(chain.genesis.id, chain.recent);
    match check_header(
        hash,
        blake3,
        &header_context(chain, parent_id, &timestamps),
        &header,
    ) {
        Ok(work) => Some(work),
        Err(_) => None,
    }
}

/// Whether the header at the start of `bytes` is valid on `chain`, except for its proof of work.
pub fn unmined_header_valid(chain: &Ancestors, bytes: &[u8]) -> bool {
    let Ok(header) = BlockHeader::read(&mut Reader::new(bytes)) else {
        return false;
    };
    let (parent_id, timestamps) = parent_and_times(chain.genesis.id, chain.recent);
    check_unmined_header(&header_context(chain, parent_id, &timestamps), &header).is_ok()
}

/// Whether a chain with work `a` is strictly better than one with work `b`.
pub fn outworks(a: &ChainWork, b: &ChainWork) -> bool {
    a > b
}

/// Checks the transactions of the block `bytes` at `height` against `coins`, and moves the coins.
/// Returns whether they are valid. After `Ok(false)` or an error the caller must drop the changes
/// to `coins`. An error is one of `coins` and says nothing about the block.
///
/// This does not check that the header commits to the transactions, which [`link`] does.
pub fn connect<H, V, C>(
    net: &Env<H, V>,
    extra: &ExtraSigWeight,
    height: BlockHeight,
    coins: &mut C,
    bytes: &[u8],
) -> Result<bool, C::Error>
where
    H: Fn(u8, &[u8]) -> Hash32,
    V: Fn(SchemeId, &[u8; 32], &Hash32, &[u8; SIGNATURE_BYTES]) -> bool,
    C: Coins,
{
    let Ok(decoded) = Block::decode(bytes) else {
        return Ok(false);
    };
    let txs = decoded.txs.as_slice();
    if height == 0 {
        return Ok(genesis_body_valid(txs));
    }
    if !body_weight_valid(extra, txs) {
        return Ok(false);
    }
    match connect_block(net, height, coins, txs) {
        Ok(()) => Ok(true),
        Err(Failure::Invalid(_)) => Ok(false),
        Err(Failure::Local(e)) => Err(e),
    }
}
