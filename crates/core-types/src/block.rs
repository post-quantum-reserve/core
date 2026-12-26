//! Which headers and blocks are valid, as far as that does not depend on the coins (#86 slice N1,
//! `rfcs/specs/wave2-tier1-consensus.md` §§2, 3 and 4.5).
//!
//! These functions join the rules of the other modules. They read no storage, network or clock:
//! the caller supplies the earlier headers and both hash functions.
//!
//! | Function | Rule | Lean statements |
//! | --- | --- | --- |
//! | [`expected_n_bits`] | §3.3, difficulty from the parent | `AsertSpec.lean`, `nBitsValid` |
//! | [`pow_hash`] | §2.2, the hash of a header | `CodecSpec.lean`, `powHash` (`IdentifiersStmt`, `PowBindsStmt`) |
//! | [`pow_valid`] | §2.2, §3.3, digest against target | `ChainSpec.lean`, `powValid` |
//! | [`check_unmined_header`], [`check_header`] | §§3.1 to 3.3, a header after genesis | `ValidBlockSpec.lean`, `headerValid` |
//! | [`genesis_header_valid`], [`genesis_body_valid`] | §3.1 | `ValidBlockSpec.lean`, `validGenesis` |
//! | [`read_block`] | §2.1 encoding, both roots | `CodecSpec.lean`, `blockCodec` and `Block.rootsMatch`; the length limit follows from `WireBoundStmt` in `WeightSpec.lean` |
//! | [`body_weight_valid`] | §4.5 | `WeightSpec.lean`, for given lengths |
//!
//! Not here: the limit on timestamps ahead of the local clock (§3.4 item 2), because it only
//! delays a block, and every rule about coins, signatures and the position and height of the
//! coinbase after genesis (`SpendSpec`, #426).
//!
//! `hash(tag, data)` must return `SHA3-256(tag ‖ data)` and `blake3(data)` must return
//! `BLAKE3(data)`, as in [`crate::codec`].
//!
//! Status: its rules are admitted under `ARCHITECTURE.md` section 8(a). `ValidBlockSpec.lean` (#528)
//! defines the rule that joins them. The proof of this code for every input is still open (#80).

use crate::asert::{asert_next_target, compress, expand};
use crate::chainwork::{block_work, ChainWork};
use crate::codec::{
    self, BaseTx, Block, BlockHeader, CodecError, SchemeId, Transaction, TxOut, Wire,
};
use crate::timestamps::{timestamp_valid, MAX_CONSENSUS_TIMESTAMP};
use crate::u256::U256;
use crate::weight::{self, block_weight_valid, ExtraSigWeight, TxMeasure, W_MAX};
use crate::Hash32;

/// The chain that a new header extends.
#[derive(Debug, Clone, Copy)]
pub struct HeaderContext<'a> {
    /// `block_id` of the parent.
    pub parent_id: Hash32,
    /// Chain work up to and including the parent.
    pub parent_work: ChainWork,
    /// Height of the new header, at least 1.
    pub height: u64,
    pub genesis_timestamp: u64,
    pub genesis_n_bits: u32,
    /// Timestamps of the last `min(height, 11)` headers or more, oldest first, so the parent's is
    /// the last one.
    pub timestamps: &'a [u64],
}

/// Why a header after genesis is not valid on the given chain.
///
/// Only the first two say nothing against the header itself. The others are permanent for its ID,
/// because the ID fixes the whole header and, through `prev_hash`, every earlier one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// The caller's mistake: the height is 0, or there are fewer than `min(height, 11)` timestamps.
    IncompleteContext,
    /// `prev_hash` is not the parent's `block_id`, so the header extends another chain than the
    /// given one.
    WrongParent,
    /// The timestamp is before the parent's, or not after the median of the last 11 (§3.2).
    Timestamp,
    /// `n_bits` is not the difficulty that the parent sets (§3.3).
    NBits,
    /// `pow_hash` is above the target (§3.3).
    ProofOfWork,
    /// The chain work does not fit in 384 bits, which would take at least `2^129` blocks.
    WorkOverflow,
}

/// Why bytes are not a block whose transactions are the ones its header commits to.
///
/// None of these condemns the block ID: another delivery may carry the real transactions for the
/// same header (§3.4 item 1). So the ID must not be remembered as invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyError {
    /// More than [`W_MAX`] bytes. No block weighs less than its length, so none this long is valid.
    TooLong,
    Codec(CodecError),
    /// `tx_merkle_root` differs.
    TxRoot,
    /// `witness_commitment_root` differs.
    WitnessRoot,
}

/// `n_bits` of the header at `height`, from the genesis header and the parent's timestamp (§3.3).
///
/// Returns `None` at height 0, and for inputs that no valid chain has: `genesis_n_bits` that is
/// not canonical, or a timestamp above [`MAX_CONSENSUS_TIMESTAMP`].
#[allow(clippy::question_mark)] // `?` on an `Option` translates to an axiom (verification/rules-aeneas).
pub fn expected_n_bits(
    genesis_n_bits: u32,
    genesis_timestamp: u64,
    parent_timestamp: u64,
    height: u64,
) -> Option<u32> {
    if height == 0
        || genesis_timestamp > MAX_CONSENSUS_TIMESTAMP
        || parent_timestamp > MAX_CONSENSUS_TIMESTAMP
    {
        return None;
    }
    let Some(anchor) = expand(genesis_n_bits) else {
        return None;
    };
    // Both are at most 2^40, so neither the casts nor the subtraction can overflow.
    let time_delta = parent_timestamp as i64 - genesis_timestamp as i64;
    let Some(target) = asert_next_target(&anchor, height - 1, time_delta) else {
        return None;
    };
    Some(compress(&target))
}

/// `pow_hash(header) = SHA3-256(0x07 ‖ BLAKE3(header) ‖ nonce ‖ SHA3-256(0x08 ‖ header[32..144]))`
/// (§2.2). The outer input is 97 bytes, so a new nonce costs 3 `BLAKE3` compressions and one
/// Keccak-f[1600] permutation. A new timestamp costs 1 compression, because it sits in `BLAKE3`'s
/// last block, and two permutations (context and outer).
pub fn pow_hash<H, B>(hash: &H, blake3: &B, header: &BlockHeader) -> Hash32
where
    H: Fn(u8, &[u8]) -> Hash32,
    B: Fn(&[u8]) -> Hash32,
{
    let inner = blake3(&header.encode());
    let context = codec::pow_context(hash, header);
    codec::pow_outer(hash, &inner, &header.nonce, &context)
}

/// `digest ≤ expand(n_bits)`, with the digest read as a big-endian number (§2.2). False if
/// `n_bits` is not canonical.
pub fn pow_valid(digest: &Hash32, n_bits: u32) -> bool {
    let Some(target) = expand(n_bits) else {
        return false;
    };
    U256::from_be_bytes(digest) <= target
}

/// Everything that [`check_header`] checks but the proof of work and the total work, for a header
/// that still has to be mined.
///
/// Decoding has already checked the version, the timestamp ceiling and that `n_bits` is
/// canonical.
pub fn check_unmined_header(
    chain: &HeaderContext<'_>,
    header: &BlockHeader,
) -> Result<(), HeaderError> {
    let known = chain.timestamps.len();
    if chain.height == 0 || (known < 11 && (known as u64) < chain.height) {
        return Err(HeaderError::IncompleteContext);
    }
    if header.prev_hash != chain.parent_id {
        return Err(HeaderError::WrongParent);
    }
    if !timestamp_valid(chain.timestamps, header.timestamp.get()) {
        return Err(HeaderError::Timestamp);
    }
    // There is at least one timestamp. (`last` translates to an axiom, verification/rules-aeneas.)
    let parent_timestamp = chain.timestamps[known - 1];
    let expected = expected_n_bits(
        chain.genesis_n_bits,
        chain.genesis_timestamp,
        parent_timestamp,
        chain.height,
    );
    match expected {
        Some(expected) if expected == header.n_bits.get() => Ok(()),
        _ => Err(HeaderError::NBits),
    }
}

/// Checks a header after genesis against the chain it extends (§§3.2, 3.3), and returns the chain
/// work up to and including it.
pub fn check_header<H, B>(
    hash: &H,
    blake3: &B,
    chain: &HeaderContext<'_>,
    header: &BlockHeader,
) -> Result<ChainWork, HeaderError>
where
    H: Fn(u8, &[u8]) -> Hash32,
    B: Fn(&[u8]) -> Hash32,
{
    check_unmined_header(chain, header)?;
    let n_bits = header.n_bits.get();
    if !pow_valid(&pow_hash(hash, blake3, header), n_bits) {
        return Err(HeaderError::ProofOfWork);
    }
    // Neither `expand` nor `block_work` can fail for an `n_bits` that decoded.
    let work = match expand(n_bits) {
        Some(target) => block_work(&target),
        None => None,
    };
    let total = match work {
        Some(work) => chain.parent_work.checked_add(&work),
        None => None,
    };
    match total {
        Some(total) => Ok(total),
        None => Err(HeaderError::WorkOverflow),
    }
}

/// Whether `header` is the genesis header of the network that pins `genesis_id` (§3.1). It needs
/// no proof of work and adds no chain work.
pub fn genesis_header_valid<H>(hash: &H, genesis_id: &Hash32, header: &BlockHeader) -> bool
where
    H: Fn(u8, &[u8]) -> Hash32,
{
    header.nonce == [0; 32]
        && header.prev_hash == [0; 32]
        && codec::block_id(hash, header) == *genesis_id
}

/// Whether `txs` is a valid genesis body: one coinbase with height 0 (§3.1). Decoding has already
/// checked that it has no outputs and no witness.
pub fn genesis_body_valid(txs: &[Transaction]) -> bool {
    if txs.len() != 1 {
        return false;
    }
    match txs[0].base() {
        BaseTx::Coinbase(coinbase) => coinbase.block_height() == 0,
        BaseTx::Spend(_) => false,
    }
}

/// Decodes a block and checks that its header commits to its transactions and witnesses (§2.1).
pub fn read_block<H>(hash: &H, bytes: &[u8]) -> Result<Block, BodyError>
where
    H: Fn(u8, &[u8]) -> Hash32,
{
    if bytes.len() as u64 > W_MAX {
        return Err(BodyError::TooLong);
    }
    let block = match Block::decode(bytes) {
        Ok(block) => block,
        Err(e) => return Err(BodyError::Codec(e)),
    };
    let mut txids = Vec::new();
    let mut wtxids = Vec::new();
    for tx in block.txs.as_slice() {
        txids.push(codec::txid(hash, tx.base()));
        wtxids.push(codec::wtxid(hash, tx));
    }
    match codec::tx_merkle_root(hash, &txids) {
        Ok(root) if root == block.header.tx_merkle_root => {}
        _ => return Err(BodyError::TxRoot),
    }
    match codec::witness_commitment_root(hash, &wtxids) {
        Ok(root) if root == block.header.witness_commitment_root => {}
        _ => return Err(BodyError::WitnessRoot),
    }
    Ok(block)
}

/// What the weight rule reads from `tx`. Every witness of Testnet v0 holds one signature.
fn measure(tx: &Transaction) -> TxMeasure {
    let mut schemes = Vec::new();
    for witness in tx.witness().as_slice() {
        schemes.push(match witness.scheme {
            SchemeId::Sha2_128s => weight::SchemeId::SlhDsaSha2_128s,
            SchemeId::Shake128s => weight::SchemeId::SlhDsaShake128s,
        });
    }
    let outputs = match tx.base() {
        BaseTx::Coinbase(coinbase) => coinbase.outputs(),
        BaseTx::Spend(spend) => spend.outputs.as_slice(),
    };
    let mut spendables = 0;
    for output in outputs {
        if let TxOut::Spendable(_) = output {
            spendables += 1;
        }
    }
    TxMeasure {
        wire_bytes: tx.encode().len() as u64,
        schemes,
        spendables,
    }
}

/// Whether a block of the transactions `txs`, coinbase included, weighs at most [`W_MAX`] (§4.5).
pub fn body_weight_valid(extra: &ExtraSigWeight, txs: &[Transaction]) -> bool {
    let mut measures = Vec::new();
    for tx in txs {
        measures.push(measure(tx));
    }
    block_weight_valid(extra, &measures)
}
