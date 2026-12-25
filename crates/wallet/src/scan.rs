//! Finds a wallet's coins in the chain (`docs/wallet-format.md` §5). It needs the seed and the
//! blocks, and nothing that an earlier run kept, so using a wallet and restoring it are the same.

use crate::keys::{Branch, KeyPath};
use crate::tagged_sha3;
use core_types::block::read_block;
use core_types::codec::{
    block_id, txid, BaseTx, Block, OutPoint, SchemeId, Spend, Spendable, Transaction, TxIn, TxOut,
};
use core_types::Hash32;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::panic::resume_unwind;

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

    fn at(&mut self, scheme: SchemeId, branch: Branch) -> &mut u32 {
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

/// The keys that are being looked for.
struct Keys<K> {
    gap: u32,
    digest: K,
    /// The first index after all used ones.
    unused: Unused,
    used: HashMap<Hash32, KeyPath>,
    paths: HashMap<Hash32, KeyPath>,
}

impl<K: Fn(&KeyPath) -> Hash32 + Sync> Keys<K> {
    fn new(gap: u32, digest: K) -> Self {
        let mut first = Vec::new();
        for scheme in [SchemeId::Shake128s, SchemeId::Sha2_128s] {
            for branch in [Branch::Receive, Branch::Change] {
                first.extend((0..gap).map(|index| KeyPath {
                    scheme,
                    branch,
                    index,
                }));
            }
        }
        let mut keys = Keys {
            gap,
            digest,
            unused: Unused::default(),
            used: HashMap::new(),
            paths: HashMap::new(),
        };
        keys.derive(&first);
        keys
    }

    fn derive(&mut self, paths: &[KeyPath]) {
        let digest = &self.digest;
        // Keys of one scheme take several times longer, so each thread gets some of both.
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let share = |first| paths.iter().skip(first).step_by(cores);
        self.paths.extend(std::thread::scope(|scope| {
            let thread = |first| {
                let paths = share(first);
                scope.spawn(move || paths.map(|path| (digest(path), *path)).collect::<Vec<_>>())
            };
            let threads: Vec<_> = (0..cores).map(thread).collect();
            // Going on after a panic would leave out keys.
            let done = threads.into_iter().map(|thread| thread.join());
            let done = done.map(|keys| keys.unwrap_or_else(|panic| resume_unwind(panic)));
            done.flatten().collect::<Vec<_>>()
        }));
    }

    fn next_unused(self) -> Unused {
        let mut used: Vec<_> = self.used.into_values().collect();
        used.sort_by_key(|path| path.index);
        let mut unused = Unused::default();
        for path in used {
            let next = unused.at(path.scheme, path.branch);
            if path.index < next.saturating_add(GAP) {
                *next = path.index.saturating_add(1);
            }
        }
        unused
    }

    /// The key that owns `digest`, if it is one of ours. It counts as used from now on, and the
    /// search goes on to `gap` indexes after it.
    fn find(&mut self, digest: &Hash32) -> Option<KeyPath> {
        let path = *self.paths.get(digest)?;
        self.used.insert(*digest, path);
        let unused = self.unused.at(path.scheme, path.branch);
        if path.index >= *unused {
            let old = *unused;
            *unused = path.index.saturating_add(1);
            let new = old.saturating_add(self.gap)..unused.saturating_add(self.gap);
            let new: Vec<_> = new.map(|index| KeyPath { index, ..path }).collect();
            self.derive(&new);
        }
        Some(path)
    }
}

/// Reads the active chain of `genesis_id` from `block`, which returns the bytes of the block at a
/// height, or `None` above the tip. `gap` is [`GAP`] or more, and `digest` gives the locking digest
/// of each of the wallet's keys. `waiting` are the transactions that wait for the next block, read
/// before the first call of `block`. They count as a block after the tip.
pub fn scan<E>(
    genesis_id: &Hash32,
    gap: u32,
    digest: impl Fn(&KeyPath) -> Hash32 + Sync,
    mut block: impl FnMut(u64) -> Result<Option<Vec<u8>>, E>,
    waiting: &[Transaction],
) -> Result<Found, ScanError<E>> {
    // This comes first, because making the keys takes seconds. Genesis pays nobody (§4.2 of the
    // specification), so the search starts after it.
    if first_id(&mut block)? != Some(*genesis_id) {
        return Err(ScanError::OtherChain);
    }
    let mut keys = Keys::new(gap, digest);
    let mut changes = 0;
    while changes < MAX_CHANGES {
        let known = keys.paths.len();
        let Some((coins, height)) = pass(genesis_id, &mut keys, &mut block, waiting)? else {
            changes += 1;
            continue;
        };
        // Keys that were derived during this pass may own something in the blocks before.
        if keys.paths.len() == known {
            return Ok(Found {
                coins,
                height,
                unused: keys.next_unused(),
            });
        }
    }
    Err(ScanError::Unsteady)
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

/// Goes through the chain once. `None` means that it changed meanwhile.
fn pass<E>(
    genesis_id: &Hash32,
    keys: &mut Keys<impl Fn(&KeyPath) -> Hash32 + Sync>,
    block: &mut impl FnMut(u64) -> Result<Option<Vec<u8>>, E>,
    waiting: &[Transaction],
) -> Result<Option<(Vec<Coin>, u64)>, ScanError<E>> {
    let mut coins = Coins::default();
    let height = read_chain(genesis_id, block, |height, txs| {
        coins.apply(keys, height, txs);
    })?;
    let Some(height) = height else {
        return Ok(None);
    };
    coins.apply(keys, height + 1, waiting);
    let mut coins: Vec<_> = coins.unspent.into_values().collect();
    coins.sort_by_key(|coin| (coin.height, coin.at.txid, coin.at.vout));
    Ok(Some((coins, height)))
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

#[derive(Default)]
struct Coins {
    unspent: HashMap<OutPoint, Coin>,
    /// Also the spent ones.
    all: HashSet<OutPoint>,
}

impl Coins {
    /// Removes the coins that `txs` spend and adds the wallet's new ones.
    fn apply(
        &mut self,
        keys: &mut Keys<impl Fn(&KeyPath) -> Hash32 + Sync>,
        height: u64,
        txs: &[Transaction],
    ) {
        for tx in txs {
            let (inputs, outputs, is_coinbase) = match tx.base() {
                BaseTx::Coinbase(coinbase) => (&[][..], coinbase.outputs(), true),
                BaseTx::Spend(spend) => (spend.inputs.as_slice(), spend.outputs.as_slice(), false),
            };
            for input in inputs {
                self.unspent.remove(&input.prevout);
            }
            for (vout, output) in (0..).zip(outputs) {
                let TxOut::Spendable(output) = output else {
                    continue;
                };
                let Some(path) = keys.find(&output.locking_digest) else {
                    continue;
                };
                let at = OutPoint {
                    txid: txid(&tagged_sha3, tx.base()),
                    vout,
                };
                // A waiting transaction can be in a block by now, and its coins spent again.
                if self.all.insert(at) {
                    let coin = Coin {
                        at,
                        output: *output,
                        path,
                        height,
                        is_coinbase,
                    };
                    self.unspent.insert(at, coin);
                }
            }
        }
    }
}
