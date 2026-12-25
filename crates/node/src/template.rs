//! What a miner needs from the block store: which transactions fit into the next block, and
//! whether a finished block is valid before anyone looks for its proof of work.
//!
//! The rules that answer are the ones that check a mined block, so a template cannot pass here and
//! be refused later while the tip stays the same. Choosing the transactions is up to the caller.
//!
//! Status: Rust-only prototype, for the same reasons as [`crate::rules`].

use crate::chain::{Ancestors, ChainRules, ChainStore, Coins};
use crate::error::StoreError;
use crate::fs::ArchiveFs;
use crate::index::{CoinChanges, UtxoIndex};
use core_types::codec::Transaction;

/// The questions that only a miner has. The methods of [`ChainRules`] use the same rules.
pub trait TemplateRules: ChainRules {
    /// Whether the header of `block` is valid after `ancestors`, except for its proof of work.
    fn unmined_header_valid(&self, ancestors: &Ancestors<'_>, block: &[u8]) -> bool;

    /// Checks one transaction of a block at `height` on top of `coins` and applies it. Returns its
    /// fee, or `None` if it is invalid there or a coinbase.
    fn spend(
        &self,
        height: u64,
        tx: &Transaction,
        coins: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError>;

    /// Like [`spend`](TemplateRules::spend), but the signatures need not be right.
    fn spend_unsigned(
        &self,
        height: u64,
        tx: &Transaction,
        coins: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError>;
}

/// The block after the active tip, while its transactions are being chosen.
pub struct NextBlock<'a> {
    index: &'a dyn UtxoIndex,
    rules: &'a dyn TemplateRules,
    height: u64,
    /// What the transactions added so far changed.
    coins: CoinChanges,
}

impl NextBlock<'_> {
    /// Adds a transaction after those already added and returns its fee, or `None` if it is invalid
    /// there. Then, and after an error, the block is as before.
    ///
    /// The limits of the whole block, such as its weight, are not checked here but by
    /// [`ChainStore::check_template`].
    pub fn add(&mut self, tx: &Transaction) -> Result<Option<u64>, StoreError> {
        self.ask(|rules, height, coins| rules.spend(height, tx, coins))
    }

    /// Like [`NextBlock::add`], but does not check the signatures. For transactions whose signatures
    /// were right before, or are checked before anybody relies on the answer. A block for a miner
    /// still passes [`ChainStore::check_template`], which checks them all.
    pub fn add_unsigned(&mut self, tx: &Transaction) -> Result<Option<u64>, StoreError> {
        self.ask(|rules, height, coins| rules.spend_unsigned(height, tx, coins))
    }

    fn ask(
        &mut self,
        spend: impl FnOnce(&dyn TemplateRules, u64, &mut Coins<'_>) -> Result<Option<u64>, StoreError>,
    ) -> Result<Option<u64>, StoreError> {
        let (fee, changes, _) = Coins::ask(self.index, &self.coins, |coins| {
            spend(self.rules, self.height, coins)
        })?;
        if fee.is_some() {
            self.coins.extend(changes);
        }
        Ok(fee)
    }

    /// What the added transactions changed, for [`ChainStore::resume_block`].
    pub fn into_changes(self) -> CoinChanges {
        self.coins
    }
}

impl<F: ArchiveFs, I: UtxoIndex, R: TemplateRules> ChainStore<F, I, R> {
    /// Starts an empty block after the active tip.
    pub fn next_block(&self) -> Result<NextBlock<'_>, StoreError> {
        self.resume_block(CoinChanges::new())
    }

    /// Goes on with a block whose [`NextBlock::into_changes`] gave `coins`, so that its
    /// transactions need not be checked again. The tip must still be the same.
    pub fn resume_block(&self, coins: CoinChanges) -> Result<NextBlock<'_>, StoreError> {
        let (index, rules) = self.parts()?;
        Ok(NextBlock {
            index,
            rules,
            height: self.tip_ancestors().height(),
            coins,
        })
    }

    /// Whether `block` is valid after the active tip, except for its proof of work. Stores nothing.
    pub fn check_template(&self, block: &[u8]) -> Result<bool, StoreError> {
        let (index, rules) = self.parts()?;
        let ancestors = self.tip_ancestors();
        if rules.link(block).is_none() || !rules.unmined_header_valid(&ancestors, block) {
            return Ok(false);
        }
        let (valid, ..) = Coins::ask(index, &CoinChanges::new(), |coins| {
            rules.connect(block, ancestors.height(), coins)
        })?;
        Ok(valid)
    }
}
