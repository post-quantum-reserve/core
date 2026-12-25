//! Asks the block rules of [`core_types::block`] for the block store, with the real hash and
//! signature functions (#86 slice N1).
//!
//! [`Rules`] implements [`ChainRules`]. It has no rules of its own: this file only passes on what
//! the store knows. The rules about coins come in through [`SpendRules`], and are in
//! [`crate::spending`].
//!
//! These methods must be proved before launch too (`ARCHITECTURE.md` §8). They have not been
//! translated to Lean. The translator also follows them into the hash and signature crates, so the
//! proof will need versions that take those functions as arguments, as [`core_types::block`] does.
//!
//! `crates/crypto-diff` checks the crates behind these functions, at the versions used here, against
//! published vectors and a second implementation (`ARCHITECTURE.md` §8(b)).
//!
//! Status: Rust-only prototype. No live node may use [`Rules`] until its rules pass
//! `ARCHITECTURE.md` §8(a).

use crate::chain::{Ancestors, BlockLink, ChainRules, Coins};
use crate::error::StoreError;
use crate::template::TemplateRules;
use core_types::block::{
    body_weight_valid, check_header, check_unmined_header, genesis_body_valid,
    genesis_header_valid, read_block, HeaderContext,
};
use core_types::chainwork::ChainWork;
use core_types::codec::{
    block_id, Block, BlockHeader, Reader, SchemeId, Transaction, Wire, SIGNATURE_BYTES,
};
use core_types::weight::ExtraSigWeight;
use core_types::Hash32;
use sha3::{Digest, Sha3_256};
use slh_dsa::{ParameterSet, Sha2_128s, Shake128s, Signature, VerifyingKey};

/// `SHA3-256(tag ‖ data)`, the hash that [`core_types::codec`] and [`core_types::merkle`] expect.
pub fn sha3(tag: u8, data: &[u8]) -> Hash32 {
    let mut hasher = Sha3_256::new();
    hasher.update([tag]);
    hasher.update(data);
    hasher.finalize().into()
}

/// `BLAKE3(data)`, the inner hash of the proof of work.
pub fn blake3(data: &[u8]) -> Hash32 {
    *blake3::hash(data).as_bytes()
}

/// `SLH-DSA.Verify` with an empty context, over the digest that
/// [`SighashPreimage::message`](core_types::codec::SighashPreimage::message) returns
/// (`rfcs/specs/wave2-tier1-consensus.md` §4.4).
pub fn signature_valid(
    scheme: SchemeId,
    pubkey: &[u8; 32],
    message: &Hash32,
    signature: &[u8; SIGNATURE_BYTES],
) -> bool {
    match scheme {
        SchemeId::Sha2_128s => verify::<Sha2_128s>(pubkey, message, signature),
        SchemeId::Shake128s => verify::<Shake128s>(pubkey, message, signature),
    }
}

fn verify<P: ParameterSet>(pubkey: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::<P>::try_from(pubkey) else {
        return false;
    };
    let Ok(signature) = Signature::<P>::try_from(signature) else {
        return false;
    };
    key.try_verify_with_context(message, b"", &signature)
        .is_ok()
}

/// The rules that need the unspent outputs. They decide everything about the transactions of a
/// block after genesis but its weight: that the only coinbase comes first and has the block's
/// height, and every spend and signature.
pub trait SpendRules {
    /// Checks one transaction of a block at `height` on top of `coins` and applies it. Returns its
    /// fee, or `None` if it is invalid there or a coinbase.
    ///
    /// [`connect`](SpendRules::connect) must check every transaction but the first with this, in
    /// the order of the block. Errors are as for `connect`.
    fn spend(
        &self,
        genesis_id: &Hash32,
        height: u64,
        tx: &Transaction,
        coins: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError>;

    /// Like [`spend`](SpendRules::spend), but may leave out the signatures. The transaction pool asks
    /// this for transactions whose signatures it has checked or will check, and
    /// [`connect`](SpendRules::connect) must never use it.
    fn spend_unsigned(
        &self,
        genesis_id: &Hash32,
        height: u64,
        tx: &Transaction,
        coins: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError> {
        self.spend(genesis_id, height, tx, coins)
    }

    /// Checks `txs`, the transactions of the block at `height`, on top of `coins` and applies them.
    /// Returns whether they are valid. Like [`ChainRules::connect`], an error is a local failure
    /// and never a verdict.
    fn connect(
        &self,
        genesis_id: &Hash32,
        height: u64,
        txs: &[Transaction],
        coins: &mut Coins<'_>,
    ) -> Result<bool, StoreError>;
}

/// The rules of the network whose genesis block has the ID `genesis_id`, with the Testnet v0
/// weights.
#[derive(Debug, Clone, Copy)]
pub struct Rules<S> {
    pub genesis_id: Hash32,
    pub spending: S,
}

/// The ID of the parent and the timestamps of the last blocks, oldest first.
fn recent(ancestors: &Ancestors<'_>) -> (Hash32, Vec<u64>) {
    // Every new block has a parent, so the loop always replaces this.
    let mut parent_id = ancestors.genesis().id;
    let mut timestamps = Vec::new();
    for link in ancestors.recent() {
        parent_id = link.id;
        timestamps.push(link.timestamp);
    }
    (parent_id, timestamps)
}

/// The chain as the header rules need it. The last two arguments are from [`recent`].
fn header_context<'a>(
    ancestors: &Ancestors<'_>,
    parent_id: Hash32,
    timestamps: &'a [u64],
) -> HeaderContext<'a> {
    let genesis = ancestors.genesis();
    HeaderContext {
        parent_id,
        parent_work: *ancestors.parent_work(),
        height: ancestors.height(),
        genesis_timestamp: genesis.timestamp,
        genesis_n_bits: genesis.n_bits,
        timestamps,
    }
}

impl<S: SpendRules> ChainRules for Rules<S> {
    fn link(&self, block: &[u8]) -> Option<BlockLink> {
        let Ok(Block { header, .. }) = read_block(&sha3, block) else {
            return None;
        };
        Some(BlockLink {
            id: block_id(&sha3, &header),
            parent: header.prev_hash,
            timestamp: header.timestamp.get(),
            n_bits: header.n_bits.get(),
        })
    }

    fn chain_work(&self, ancestors: Option<&Ancestors<'_>>, block: &[u8]) -> Option<ChainWork> {
        let Ok(header) = BlockHeader::read(&mut Reader::new(block)) else {
            return None;
        };
        let Some(ancestors) = ancestors else {
            if genesis_header_valid(&sha3, &self.genesis_id, &header) {
                return Some(ChainWork::ZERO);
            }
            return None;
        };
        let (parent_id, timestamps) = recent(ancestors);
        let chain = header_context(ancestors, parent_id, &timestamps);
        check_header(&sha3, &blake3, &chain, &header).ok()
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
        // The store passes only blocks that `link` accepted, so this always decodes.
        let Ok(block) = Block::decode(block) else {
            return Ok(false);
        };
        let txs = block.txs.as_slice();
        if height == 0 {
            return Ok(genesis_body_valid(txs));
        }
        if !body_weight_valid(&ExtraSigWeight::TESTNET_V0, txs) {
            return Ok(false);
        }
        self.spending.connect(&self.genesis_id, height, txs, coins)
    }
}

impl<S: SpendRules> TemplateRules for Rules<S> {
    fn unmined_header_valid(&self, ancestors: &Ancestors<'_>, block: &[u8]) -> bool {
        let Ok(header) = BlockHeader::read(&mut Reader::new(block)) else {
            return false;
        };
        let (parent_id, timestamps) = recent(ancestors);
        let chain = header_context(ancestors, parent_id, &timestamps);
        check_unmined_header(&chain, &header).is_ok()
    }

    fn spend(
        &self,
        height: u64,
        tx: &Transaction,
        coins: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError> {
        self.spending.spend(&self.genesis_id, height, tx, coins)
    }

    fn spend_unsigned(
        &self,
        height: u64,
        tx: &Transaction,
        coins: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError> {
        let genesis_id = &self.genesis_id;
        self.spending.spend_unsigned(genesis_id, height, tx, coins)
    }
}
