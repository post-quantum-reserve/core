//! Finds a wallet's coins in the chain (`docs/wallet-format.md` §5). It needs the keys and the
//! blocks. It can go on from what an earlier scan has read, and finds the same then as one that
//! starts at the first block.

use crate::history::History;
use crate::keys::{Branch, KeyPath};
use crate::tagged_sha3;
use core_types::block::read_block;
use core_types::codec::{
    block_id, txid, BaseTx, Block, OutPoint, SchemeId, Spend, Spendable, Transaction, TxIn,
};
use core_types::Hash32;
use std::fmt;

/// Unused indexes that a search covers after the last used one, on each branch of each scheme. A
/// larger number finds coins that a reorganization has put out of reach (`docs/wallet-format.md`
/// §5).
pub const GAP: u32 = 20;

/// Blocks before a coinbase output can be spent (`rfcs/specs/wave2-tier1-consensus.md` §4.3).
pub const COINBASE_MATURITY: u64 = 720;

/// Times that the chain may change during a scan before it gives up.
const MAX_CHANGES: u32 = 10;

/// An unspent output of the wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coin {
    pub at: OutPoint,
    pub output: Spendable,
    pub path: KeyPath,
    /// The block that created it, or that will if its transaction still waits.
    pub height: u64,
    pub is_coinbase: bool,
}

impl Coin {
    /// Whether it can be spent in the block at `height`. The rules also allow it in its own block,
    /// but this wallet waits until the coin is in the chain.
    pub fn spendable_at(&self, height: u64) -> bool {
        let wait = if self.is_coinbase {
            COINBASE_MATURITY
        } else {
            1
        };
        height >= self.height.saturating_add(wait)
    }
}

/// What the chain holds for a wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The oldest first.
    pub coins: Vec<Coin>,
    /// The height of the last block.
    pub height: u64,
    pub unused: Unused,
}

/// The first index after the used ones, on each branch of each scheme. Keys after a hole of [`GAP`]
/// unused ones do not count here. A coin on such a key takes a search with a larger gap to find, and
/// the next address must be in reach of every search. Lost transactions leave such holes, also
/// waiting ones that counted as used until then (`docs/wallet-format.md` §5).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Unused {
    pub shake_receive: u32,
    pub shake_change: u32,
    pub sha2_receive: u32,
    pub sha2_change: u32,
}

impl Unused {
    /// The key for the next address. A wallet that hands out no other leaves no hole by itself.
    pub fn next(mut self, scheme: SchemeId, branch: Branch) -> KeyPath {
        KeyPath {
            scheme,
            branch,
            index: *self.at(scheme, branch),
        }
    }

    pub(crate) fn at(&mut self, scheme: SchemeId, branch: Branch) -> &mut u32 {
        match (scheme, branch) {
            (SchemeId::Shake128s, Branch::Receive) => &mut self.shake_receive,
            (SchemeId::Shake128s, Branch::Change) => &mut self.shake_change,
            (SchemeId::Sha2_128s, Branch::Receive) => &mut self.sha2_receive,
            (SchemeId::Sha2_128s, Branch::Change) => &mut self.sha2_change,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ScanError<E> {
    /// A block could not be fetched.
    Source(E),
    /// These bytes are not a block, or do not match their own header.
    BadBlock(u64),
    /// The first block is not the one that the wallet was made for.
    OtherChain,
    /// The chain changed during every try.
    Unsteady,
}

impl<E: fmt::Display> fmt::Display for ScanError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::Source(e) => write!(f, "{e}"),
            ScanError::BadBlock(height) => write!(f, "block {height} from the node is damaged"),
            ScanError::OtherChain => f.write_str("the node is on another chain than the wallet"),
            ScanError::Unsteady => f.write_str("the chain kept changing, so try again"),
        }
    }
}

impl<E: fmt::Debug + fmt::Display> std::error::Error for ScanError<E> {}

/// Reads the active chain of `genesis_id` from `block`, which returns the bytes of the block at a
/// height, or `None` above the tip. `gap` is [`GAP`] or more, and `digest` gives the locking digest
/// of each of the wallet's keys. `waiting` are the transactions that wait for the next block, read
/// before the first call of `block`. They count as a block after the tip.
pub fn scan<E>(
    genesis_id: &Hash32,
    gap: u32,
    digest: impl Fn(&KeyPath) -> Hash32 + Sync,
    block: impl FnMut(u64) -> Result<Option<Vec<u8>>, E>,
    waiting: &[Transaction],
) -> Result<Found, ScanError<E>> {
    resume(genesis_id, gap, None, digest, block, waiting).map(|(found, _)| found)
}

/// The same as [`scan`], but it goes on from what an earlier one of the same wallet has read, and
/// returns that for the next one. It starts again from the first block if the last blocks of `saved`
/// have all been replaced, or if a key is needed that was not looked for until now.
pub fn resume<E>(
    genesis_id: &Hash32,
    gap: u32,
    saved: Option<History>,
    digest: impl Fn(&KeyPath) -> Hash32 + Sync,
    mut block: impl FnMut(u64) -> Result<Option<Vec<u8>>, E>,
    waiting: &[Transaction],
) -> Result<(Found, History), ScanError<E>> {
    let mut history = saved.unwrap_or_else(|| History::new(genesis_id));
    // This comes first, because making the keys takes seconds.
    if !rewind(&mut history, &mut block)? {
        if first_id(&mut block)? != Some(*genesis_id) {
            return Err(ScanError::OtherChain);
        }
        history.restart(genesis_id);
    }
    let mut new_keys = history.cover(gap, &digest);
    let mut changes = 0;
    loop {
        // They may own something in the blocks before.
        if std::mem::take(&mut new_keys) {
            history.restart(genesis_id);
        }
        if !read_on(&mut history, &mut block, |history| {
            new_keys |= history.cover(gap, &digest);
        })? {
            changes += 1;
            if changes == MAX_CHANGES {
                return Err(ScanError::Unsteady);
            }
            if !rewind(&mut history, &mut block)? {
                history.restart(genesis_id);
            }
        } else if !new_keys {
            match history.found(waiting, gap, &digest) {
                Some(found) => return Ok((found, history)),
                None => new_keys = true,
            }
        }
    }
}

/// Forgets the last blocks if they have been replaced. Returns whether one is left that the chain
/// still contains. Its ID stands for all blocks before it.
fn rewind<E>(
    history: &mut History,
    block: &mut impl FnMut(u64) -> Result<Option<Vec<u8>>, E>,
) -> Result<bool, ScanError<E>> {
    for (height, id) in history.points() {
        let Some(bytes) = block(height).map_err(ScanError::Source)? else {
            continue;
        };
        if block_id(&tagged_sha3, &read(height, &bytes)?.header) == id {
            history.rewind(height);
            return Ok(true);
        }
    }
    Ok(false)
}

/// Adds the blocks up to the tip and calls `added` after each. Returns `false` if one does not
/// follow the one before, so that the chain has changed meanwhile.
fn read_on<E>(
    history: &mut History,
    block: &mut impl FnMut(u64) -> Result<Option<Vec<u8>>, E>,
    mut added: impl FnMut(&mut History),
) -> Result<bool, ScanError<E>> {
    loop {
        let height = history.height() + 1;
        let Some(bytes) = block(height).map_err(ScanError::Source)? else {
            return Ok(true);
        };
        let block = read(height, &bytes)?;
        if Some(&block.header.prev_hash) != history.last_id() {
            return Ok(false);
        }
        history.add(&block);
        added(history);
    }
}

/// What the chain says about a payment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// The block at this height contains it.
    Paid { height: u64 },
    /// The block at this height contains another transaction that spends one of the same coins. The
    /// payment cannot go through while that block stays.
    Replaced { height: u64, by: Hash32 },
    /// Neither. The payment never expires, so it can still go through at any time.
    Open,
}

/// Looks for `payment` and its coins in the chain that `block` returns, as in [`scan`]. A signed
/// payment does not say which chain it is for, so nothing checks the ID of the first block.
pub fn fate<E>(
    payment: &Spend,
    mut block: impl FnMut(u64) -> Result<Option<Vec<u8>>, E>,
) -> Result<Fate, ScanError<E>> {
    let genesis_id = first_id(&mut block)?.ok_or(ScanError::BadBlock(0))?;
    let coins = payment.inputs.as_slice();
    let has_coin = |input: &TxIn| coins.iter().any(|coin| coin.prevout == input.prevout);
    for _ in 0..MAX_CHANGES {
        let mut fate = Fate::Open;
        let height = read_chain(&genesis_id, &mut block, |height, txs| {
            for tx in txs {
                let BaseTx::Spend(spend) = tx.base() else {
                    continue;
                };
                if spend == payment {
                    fate = Fate::Paid { height };
                } else if spend.inputs.as_slice().iter().any(has_coin) {
                    let by = txid(&tagged_sha3, tx.base());
                    fate = Fate::Replaced { height, by };
                }
            }
        })?;
        if height.is_some() {
            return Ok(fate);
        }
    }
    Err(ScanError::Unsteady)
}

/// The ID of the first block.
fn first_id<E>(
    block: &mut impl FnMut(u64) -> Result<Option<Vec<u8>>, E>,
) -> Result<Option<Hash32>, ScanError<E>> {
    let Some(genesis) = block(0).map_err(ScanError::Source)? else {
        return Ok(None);
    };
    Ok(Some(block_id(&tagged_sha3, &read(0, &genesis)?.header)))
}

fn read<E>(height: u64, bytes: &[u8]) -> Result<Block, ScanError<E>> {
    read_block(&tagged_sha3, bytes).map_err(|_| ScanError::BadBlock(height))
}

/// Gives the transactions of every block after genesis to `visit` and returns the height of the last
/// one. `None` means that the chain changed meanwhile.
fn read_chain<E>(
    genesis_id: &Hash32,
    block: &mut impl FnMut(u64) -> Result<Option<Vec<u8>>, E>,
    mut visit: impl FnMut(u64, &[Transaction]),
) -> Result<Option<u64>, ScanError<E>> {
    let mut parent = *genesis_id;
    let mut height = 0;
    while let Some(bytes) = block(height + 1).map_err(ScanError::Source)? {
        height += 1;
        let block = read(height, &bytes)?;
        if block.header.prev_hash != parent {
            return Ok(None);
        }
        parent = block_id(&tagged_sha3, &block.header);
        visit(height, block.txs.as_slice());
    }
    Ok(Some(height))
}
