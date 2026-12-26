//! What a miner needs from the block store: which transactions fit into the next block, and
//! whether a finished block is valid before anyone looks for its proof of work.
//!
//! The rules that answer are the ones that check a mined block, so a template cannot pass here and
//! be refused later while the tip stays the same. Choosing the transactions is up to the caller.
//!
//! Status: prototype. It adds no rule to those of [`crate::rules`], which are admitted under
//! `ARCHITECTURE.md` §8(a).

use crate::chain::{Ancestors, ChainRules, ChainStore, Coins};
use crate::error::StoreError;
use crate::fs::ArchiveFs;
use crate::index::{CoinChanges, UtxoIndex};
use crate::spending::key;
use core_types::codec::{OutPoint, Transaction};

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

    /// Like [`spend`](TemplateRules::spend), but may leave out the check of the signatures. See
    /// [`NextBlock::add_unsigned`].
    fn spend_unsigned(
        &self,
        height: u64,
        tx: &Transaction,
        coins: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError> {
        self.spend(height, tx, coins)
    }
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

    /// Like [`add`](NextBlock::add), but does not check the signatures. Nothing may be kept or put
    /// into a block on this answer alone: `add`, or a block that was in the active chain, must also
    /// have shown that the same witnesses are valid, on any tip. A signature that was valid once
    /// stays valid, because its message depends only on the network, the transaction and the outputs
    /// that it spends, and the IDs of those outputs fix them.
    ///
    /// [`ChainStore::check_template`] and [`ChainStore::add_block`] still check every signature.
    pub fn add_unsigned(&mut self, tx: &Transaction) -> Result<Option<u64>, StoreError> {
        self.ask(|rules, height, coins| rules.spend_unsigned(height, tx, coins))
    }

    /// Asks for the fee of a transaction, and keeps its changes if it has one.
    fn ask(
        &mut self,
        question: impl FnOnce(
            &dyn TemplateRules,
            u64,
            &mut Coins<'_>,
        ) -> Result<Option<u64>, StoreError>,
    ) -> Result<Option<u64>, StoreError> {
        let (rules, height) = (self.rules, self.height);
        let (fee, changes, _) = Coins::ask(self.index, &self.coins, |coins| {
            question(rules, height, coins)
        })?;
        if fee.is_some() {
            self.coins.extend(changes);
        }
        Ok(fee)
    }

    /// Whether this coin can be spent, as far as anybody knows who does not ask the rules.
    pub fn has_coin(&self, coin: &OutPoint) -> Result<bool, StoreError> {
        let coin = key(coin);
        match self.coins.get(&coin) {
            Some(change) => Ok(change.is_some()),
            None => Ok(self.index.coin(&coin)?.is_some()),
        }
    }

    /// The same as if this were so many blocks later.
    pub fn later(mut self, blocks: u64) -> Self {
        self.height = self.height.saturating_add(blocks);
        self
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
