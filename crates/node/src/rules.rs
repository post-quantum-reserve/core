//! Asks the rules of [`core_types::chain_rules`] for the block store, with the real hash and signature
//! functions (#86 slice N1).
//!
//! [`Rules`] implements [`ChainRules`]. It has no rules of its own: this file only passes on what
//! the store knows. The questions about transactions go through [`SpendRules`] to
//! [`crate::spending`].
//!
//! The proofs of those rules for every input (`ARCHITECTURE.md` §8) are written but not merged yet
//! (#80). They take the hash and signature functions and the chain as arguments, so they do not show
//! that this file passes the right ones. Tests cover that.
//!
//! `crates/crypto-diff` checks the crates behind these functions, at the versions used here, against
//! published vectors and a second implementation (`ARCHITECTURE.md` §8(b)).
//!
//! Status: the rules behind [`Rules`] are admitted under `ARCHITECTURE.md` §8(a)
//! (`lean/consensus-registry.yaml`).

use crate::chain::{Ancestors, BlockLink, ChainRules, Coins};
use crate::error::StoreError;
use crate::template::TemplateRules;
use core_types::chain_rules;
use core_types::chainwork::ChainWork;
use core_types::codec::{SchemeId, Transaction, SIGNATURE_BYTES};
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

/// The rules that need the unspent outputs. [`crate::spending::Spending`] has the real ones. This is
/// a trait only so that tests can plug in rules that fail or are wrong.
pub trait SpendRules {
    /// Checks one transaction of a block at `height` on top of `coins` and applies it. Returns its
    /// fee, or `None` if it is invalid there or a coinbase.
    ///
    /// [`connect`](SpendRules::connect) must check every transaction but the first in the same way,
    /// in the order of the block. Errors are as for `connect`.
    fn spend(
        &self,
        genesis_id: &Hash32,
        height: u64,
        tx: &Transaction,
        coins: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError>;

    /// Like [`spend`](SpendRules::spend), but may leave out the check of the signatures. `connect`
    /// must never use it.
    fn spend_unsigned(
        &self,
        genesis_id: &Hash32,
        height: u64,
        tx: &Transaction,
        coins: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError> {
        self.spend(genesis_id, height, tx, coins)
    }

    /// [`ChainRules::connect`] on the network whose genesis block has the ID `genesis_id`.
    fn connect(
        &self,
        genesis_id: &Hash32,
        height: u64,
        block: &[u8],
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

/// The chain as [`chain_rules`] needs it. `recent` is from [`Ancestors::recent`].
fn chain<'a>(ancestors: &Ancestors<'_>, recent: &'a [BlockLink]) -> chain_rules::Ancestors<'a> {
    chain_rules::Ancestors {
        height: ancestors.height(),
        parent_work: *ancestors.parent_work(),
        genesis: ancestors.genesis(),
        recent,
    }
}

impl<S: SpendRules> ChainRules for Rules<S> {
    fn link(&self, block: &[u8]) -> Option<BlockLink> {
        chain_rules::link(&sha3, block)
    }

    fn chain_work(&self, ancestors: Option<&Ancestors<'_>>, block: &[u8]) -> Option<ChainWork> {
        let recent = ancestors.map(Ancestors::recent).unwrap_or_default();
        let chain = ancestors.map(|ancestors| chain(ancestors, &recent));
        chain_rules::chain_work(&sha3, &blake3, &self.genesis_id, chain.as_ref(), block)
    }

    fn outworks(&self, a: &ChainWork, b: &ChainWork) -> bool {
        chain_rules::outworks(a, b)
    }

    fn connect(
        &self,
        block: &[u8],
        height: u64,
        coins: &mut Coins<'_>,
    ) -> Result<bool, StoreError> {
        self.spending
            .connect(&self.genesis_id, height, block, coins)
    }
}

impl<S: SpendRules> TemplateRules for Rules<S> {
    fn unmined_header_valid(&self, ancestors: &Ancestors<'_>, block: &[u8]) -> bool {
        chain_rules::unmined_header_valid(&chain(ancestors, &ancestors.recent()), block)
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
        self.spending
            .spend_unsigned(&self.genesis_id, height, tx, coins)
    }
}
