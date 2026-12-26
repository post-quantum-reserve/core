//! The wallet scan: which of the owner's addresses are used, the owner's
//! transactions with their verified heights, and the chain state the checker
//! reads (`aegis_check::rules::ChainState`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::ToString;
use alloc::vec::Vec;

use aegis_check::bip32::{Enrollment, MAX_ACCOUNT_KEYS};
use aegis_check::rules::{Account, Bytes, Chain, ChainState, OutPoint, PerChain, TxOut, Txid};
use aegis_check::signed::EarlierTx;
use aegis_check::tx::{parse_tx, Tx, TxIn};
use sha2::{Digest, Sha256};

use crate::chain::{Checkpoint, HeaderChain};
use crate::exposure::unproven_key;
use crate::header::{Header, Network};
use crate::merkle::merkle_root;
use crate::source::{Error, HistoryItem, Invalid, MerkleProof, Source};
use crate::Hash;

/// §5.5: a nonzero locktime or a block-based relative lock needs a sync
/// within the last hour.
pub const HOUR: u64 = 3600;
/// §5.5: every other check accepts a sync up to 24 hours old.
pub const DAY: u64 = 86_400;
/// The largest window the checker accepts (§5.3).
pub const MAX_WINDOW: u32 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Receive gap limit (external) and change window (internal), §5.3. The
    /// scan queries indices `0 ..= H + window` on each chain, and never stops
    /// before an index it once found used, so narrowing loses no found coin.
    pub window: PerChain<u32>,
    /// Most history entries accepted for one script. More is
    /// `Error::HistoryTooLong` (a dusted address, or a server padding replies).
    pub max_history: usize,
    /// A sync fails when the tip's timestamp is older than this, since the
    /// server may be behind or withholding blocks. `None` turns the check off
    /// (regtest, where blocks are mined on demand).
    pub max_tip_age: Option<u64>,
    /// Most transaction bytes one scan downloads. More is `Error::TooMuchData`.
    /// [`ChainSource::sync`] may scan twice.
    /// Here and in the next two, a transaction whose parsed form takes over
    /// six times its size in memory counts for a sixth of that memory.
    pub max_sync_bytes: usize,
    /// Most raw transaction bytes the snapshot keeps (and `encode` stores),
    /// cached or new. More is `Error::TooMuchData`, so a server padding a
    /// used address's history across syncs makes the sync fail instead of
    /// growing the store.
    pub max_kept_bytes: usize,
    /// Most transaction bytes the scan examines in one sync, counting a
    /// transaction not yet kept once for every script history that lists it
    /// (a kept or repeated txid costs one lookup and is not counted). More is
    /// `Error::TooMuchData`, so a server repeating large transactions across
    /// many histories cannot make the phone parse and compare without end.
    pub max_examined_bytes: usize,
}

/// Largest transaction accepted from a server: a standard transaction's
/// weight limit (400,000 weight units) cannot exceed this many bytes.
pub const MAX_TX_BYTES: usize = 400_000;

/// What a transaction counts for against every limit on transaction bytes in
/// [`Config`]: its size or, if larger, a sixth of the memory it takes with its
/// parsed form. An ordinary transaction counts for its size. One made of
/// empty outputs or empty witness items, a few bytes each, would otherwise
/// take many times the limit once parsed. So `n` bytes of any limit hold
/// transactions that take at most about `6 n` bytes of memory, their Merkle
/// proofs aside. A sync can hold up to three such amounts at once: the old
/// snapshot, the transactions kept so far and the ones downloaded.
fn held_size(raw: &[u8], tx: &Tx) -> usize {
    use core::mem::size_of;
    // What an allocator may add to a small allocation of its own.
    const EACH: usize = 16;
    let items: usize = tx.inputs.iter().map(|i| i.witness.len()).sum();
    // An entry in the lists by txid, or by script, that a scan builds.
    const INDEXED: usize = 32;
    // The raw bytes, and the scripts and witness items again in `tx`.
    let memory = 2 * raw.len()
        + size_of::<WalletTx>()
        + 2 * INDEXED
        + tx.inputs.len() * (size_of::<TxIn>() + EACH)
        + tx.outputs.len() * (size_of::<TxOut>() + EACH + INDEXED)
        + items * (size_of::<Vec<u8>>() + EACH);
    raw.len().max(memory / 6)
}

impl Config {
    /// The limits `init` and `decode` both enforce.
    pub fn validate(&self) -> Result<(), Error> {
        if self.window.external > MAX_WINDOW || self.window.internal > MAX_WINDOW {
            return Err(Error::Store("window above 1000".to_string()));
        }
        Ok(())
    }
}

impl Config {
    pub fn default_for(n: Network) -> Config {
        Config {
            window: PerChain {
                external: 20,
                internal: 20,
            },
            max_history: 500,
            max_tip_age: match n {
                Network::Regtest => None,
                _ => Some(3 * HOUR),
            },
            max_sync_bytes: 16 * 1024 * 1024,
            max_kept_bytes: 32 * 1024 * 1024,
            max_examined_bytes: 192 * 1024 * 1024,
        }
    }
}

/// A transaction the scan found, checked against its txid, and against a
/// header by its Merkle proof when confirmed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletTx {
    pub txid: Txid,
    pub raw: Vec<u8>,
    pub tx: Tx,
    /// Verified confirmation height; `None` while unconfirmed.
    pub height: Option<u64>,
    pub proof: Option<MerkleProof>,
}

/// An owner address that a found transaction pays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsedScript {
    pub chain: Chain,
    pub index: u32,
    pub script: Bytes,
    /// Paid by a confirmed transaction. Only these move the derivation bound,
    /// so a server cannot stretch the window with made-up unconfirmed payments.
    pub confirmed: bool,
}

/// The result of the last complete sync.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub network: Network,
    pub tip_height: u64,
    pub tip_hash: Hash,
    /// Median time past of the tip.
    pub mtp: u64,
    /// The phone's clock when the last complete sync finished; 0 if never.
    pub synced_at: u64,
    /// Highest index paid by a confirmed transaction on each chain (§5.3 `H`).
    pub highest_used: PerChain<Option<u32>>,
    /// The window this snapshot scanned past `H` on each chain. Indices
    /// above `H + window` were not looked at, except up to the highest one an
    /// earlier sync found used.
    pub window: PerChain<u32>,
    pub used: Vec<UsedScript>,
    pub txs: Vec<WalletTx>,
}

const ZERO: PerChain<u32> = PerChain {
    external: 0,
    internal: 0,
};

impl Snapshot {
    fn empty(chain: &HeaderChain) -> Snapshot {
        Snapshot {
            network: chain.network(),
            tip_height: chain.tip_height(),
            tip_hash: chain.tip_hash(),
            mtp: chain.tip_mtp() as u64,
            synced_at: 0,
            highest_used: PerChain {
                external: None,
                internal: None,
            },
            window: ZERO,
            used: Vec::new(),
            txs: Vec::new(),
        }
    }

    /// Seconds since the last complete sync (`u64::MAX` if never).
    pub fn age(&self, now: u64) -> u64 {
        if self.synced_at == 0 {
            u64::MAX
        } else {
            now.saturating_sub(self.synced_at)
        }
    }

    /// Fresh enough for a nonzero locktime or a relative lock (§5.5).
    pub fn fresh_for_locks(&self, now: u64) -> bool {
        self.age(now) <= HOUR
    }

    /// Fresh enough for every other check (§5.5).
    pub fn fresh(&self, now: u64) -> bool {
        self.age(now) <= DAY
    }

    /// Confirmations of a found transaction: tip − height + 1, or 0 while unconfirmed.
    pub fn confirmations(&self, txid: &Txid) -> Option<u64> {
        self.txs
            .iter()
            .find(|t| t.txid == *txid)
            .map(|t| self.confirmations_of(t))
    }

    fn confirmations_of(&self, t: &WalletTx) -> u64 {
        t.height
            .and_then(|h| self.tip_height.checked_sub(h))
            .map_or(0, |d| d.saturating_add(1))
    }

    /// Every output of a confirmed (Merkle-verified) transaction that pays an
    /// owner address within the scanned window. These are funding evidence
    /// (§5.5): unconfirmed server claims have no inclusion proof and are
    /// excluded, so spending an unconfirmed coin requires `NON_WITNESS_UTXO`
    /// (`WITNESS_UTXO` when `all_taproot`) in the PSBT itself (§5.1#2). Outputs
    /// already spent are kept, since spending one twice fails on chain anyway
    /// and a fee bump needs it.
    pub fn funding_outputs(&self) -> Vec<(OutPoint, TxOut)> {
        let used: BTreeSet<&[u8]> = self
            .used
            .iter()
            .filter(|u| u.confirmed)
            .map(|u| u.script.as_slice())
            .collect();
        let mut out = Vec::new();
        for t in self.txs.iter().filter(|t| t.height.is_some()) {
            for (vout, o) in t.tx.outputs.iter().enumerate() {
                if used.contains(o.script.as_slice()) {
                    out.push((
                        OutPoint {
                            txid: t.txid,
                            vout: vout as u32,
                        },
                        o.clone(),
                    ));
                }
            }
        }
        out
    }

    /// The checker's chain state for an account checked with `window` (the
    /// phone's active window). `reserved` is the phone's own record of
    /// change and self scripts reserved by approvals (§5.3), which the chain
    /// source does not know. Only Merkle-verified confirmed transactions enter
    /// `utxos`, `used` and `confirmations`: an unconfirmed claim is the
    /// server's word alone and must neither masquerade as trusted funding nor
    /// poison unused receive/change window indices. If `window` is wider than
    /// this snapshot scanned on either chain, the state reads as never synced,
    /// so the checker HOLDs (stale chain data) until a sync covers it.
    pub fn chain_state(&self, window: PerChain<u32>, reserved: Vec<(Bytes, Txid)>) -> ChainState {
        let covered =
            window.external <= self.window.external && window.internal <= self.window.internal;
        let utxos = self.funding_outputs();
        let conf: BTreeMap<Txid, u64> = self
            .txs
            .iter()
            .map(|t| (t.txid, self.confirmations_of(t)))
            .collect();
        let confirmations = utxos
            .iter()
            .filter_map(|(o, _)| {
                let c = *conf.get(&o.txid)?;
                (c > 0).then_some((*o, c))
            })
            .collect();
        ChainState {
            tip: self.tip_height,
            synced_at: if covered { self.synced_at } else { 0 },
            utxos,
            used: self
                .used
                .iter()
                .filter(|u| u.confirmed)
                .map(|u| u.script.clone())
                .collect(),
            reserved,
            confirmations,
            mtp: self.mtp,
        }
    }

    /// The checker's account table for `window`, with the derivation bounds
    /// this sync found. It always covers the whole window, so owner
    /// addresses are recognised as the owner's (for the payee book's
    /// own-script guard and for change); freshness past the scanned window
    /// is handled by `chain_state`.
    pub fn account(&self, e: &Enrollment, window: PerChain<u32>) -> Account {
        e.account(self.highest_used, window)
    }

    /// Confirmed spends of the owner's outputs found by this sync:
    /// `(spent_outpoint, spending_txid, confirmations)`, ready for
    /// `aegis_check::state::State::observe_spends`. Only Merkle-verified
    /// confirmed transactions (`confirmations > 0`) are included, and
    /// non-owner inputs (such as foreign inputs on a batch deposit paying the
    /// owner) are omitted.
    pub fn spends(&self) -> Vec<(OutPoint, Txid, u64)> {
        let owner_outs: BTreeSet<OutPoint> =
            self.funding_outputs().into_iter().map(|(o, _)| o).collect();
        let mut out = Vec::new();
        for t in &self.txs {
            let c = self.confirmations_of(t);
            if c == 0 {
                continue;
            }
            for inp in &t.tx.inputs {
                if owner_outs.contains(&inp.prevout) {
                    out.push((inp.prevout, t.txid, c));
                }
            }
        }
        out
    }

    /// The transactions that spend a known coin of the owner, for the
    /// comparison of signature nonces (§5.4 step 6,
    /// `aegis_check::signed::check_signed_with_history`). Unconfirmed ones are
    /// included and marked. A coin counts as the owner's when its transaction
    /// is in this snapshot too, so its txid proves the output.
    ///
    /// This is what the server showed, not the whole history: it can leave a
    /// transaction out, and it can alter a witness, which neither a txid nor
    /// an inclusion proof covers.
    pub fn earlier_spends(&self) -> Vec<EarlierTx<'_>> {
        let used: BTreeSet<&[u8]> = self.used.iter().map(|u| u.script.as_slice()).collect();
        let mut coins: BTreeMap<OutPoint, &TxOut> = BTreeMap::new();
        for t in &self.txs {
            for (vout, o) in t.tx.outputs.iter().enumerate() {
                if used.contains(o.script.as_slice()) {
                    let vout = vout as u32;
                    coins.insert(OutPoint { txid: t.txid, vout }, o);
                }
            }
        }
        self.txs
            .iter()
            .map(|t| EarlierTx {
                tx: &t.tx,
                funding: t
                    .tx
                    .inputs
                    .iter()
                    .map(|i| coins.get(&i.prevout).copied())
                    .collect(),
                confirmed: t.height.is_some(),
            })
            .filter(|e| e.funding.iter().any(Option::is_some))
            .collect()
    }

    /// Full verified transactions held in this snapshot, for P2WPKH
    /// `NON_WITNESS_UTXO` reconstruction during Relay PSBT rebuilds
    /// (`aegis_check::relay::rebuild`).
    pub fn prev_txs(&self) -> Vec<Tx> {
        self.txs.iter().map(|t| t.tx.clone()).collect()
    }
}

/// Which derived scripts the found transactions pay, walking each chain from
/// index 0 to `H + window`, and at least the first `found` indices, as the
/// scan does. Shared by the scan and by
/// `ChainSource::decode`, so a stored state recomputes to the same answer.
fn usage(
    e: &Enrollment,
    window: PerChain<u32>,
    found: PerChain<u32>,
    txs: &[WalletTx],
) -> (PerChain<Option<u32>>, Vec<UsedScript>) {
    let mut highest = PerChain {
        external: None,
        internal: None,
    };
    let mut used = Vec::new();
    let mut paid: BTreeMap<&[u8], bool> = BTreeMap::new();
    for t in txs {
        for o in &t.tx.outputs {
            *paid.entry(o.script.as_slice()).or_insert(false) |= t.height.is_some();
        }
    }
    for c in [Chain::External, Chain::Internal] {
        let mut h: Option<u32> = None;
        let mut i: u64 = 0;
        while i < bound(h, window.get(c), found.get(c)) {
            if let Ok(k) = e.derive(c, i as u32) {
                if let Some(&confirmed) = paid.get(k.script.as_slice()) {
                    if confirmed {
                        h = Some(i as u32);
                    }
                    used.push(UsedScript {
                        chain: c,
                        index: i as u32,
                        script: k.script,
                        confirmed,
                    });
                }
            }
            i += 1;
        }
        match c {
            Chain::External => highest.external = h,
            Chain::Internal => highest.internal = h,
        }
    }
    (highest, used)
}

fn bound(h: Option<u32>, window: u32, found: u32) -> u64 {
    (h.map_or(0, |x| x as u64 + 1) + window as u64).max(found as u64)
}

/// `found` raised to cover every index in `used`. It cannot stretch the scan: a
/// used index is always one that was scanned already. Capped at
/// `MAX_ACCOUNT_KEYS`, past which the checker derives no account, so `decode`
/// reads back everything `sync` can store.
fn raise<'a>(
    found: PerChain<u32>,
    used: impl Iterator<Item = &'a UsedScript> + Clone,
) -> PerChain<u32> {
    let top = |c: Chain| {
        used.clone()
            .filter(|u| u.chain == c)
            .map(|u| u.index + 1)
            .fold(found.get(c), u32::max)
            .min(MAX_ACCOUNT_KEYS)
    };
    PerChain {
        external: top(Chain::External),
        internal: top(Chain::Internal),
    }
}

/// The transactions that pay a scanned owner script, and those that spend an
/// owner output of one of them. A server can list anything in a script's
/// history; the rest is dropped.
fn relevant(txs: Vec<WalletTx>, scanned: &[Bytes]) -> Vec<WalletTx> {
    let scanned: BTreeSet<&[u8]> = scanned.iter().map(|s| s.as_slice()).collect();
    // Owner outputs of the transactions that pay an owner script.
    let mut owner_outs: BTreeSet<OutPoint> = BTreeSet::new();
    let pays: Vec<bool> = txs
        .iter()
        .map(|t| {
            let mut p = false;
            for (vout, o) in t.tx.outputs.iter().enumerate() {
                if scanned.contains(o.script.as_slice()) {
                    owner_outs.insert(OutPoint {
                        txid: t.txid,
                        vout: vout as u32,
                    });
                    p = true;
                }
            }
            p
        })
        .collect();
    txs.into_iter()
        .zip(pays)
        .filter(|(t, p)| *p || t.tx.inputs.iter().any(|i| owner_outs.contains(&i.prevout)))
        .map(|(t, _)| t)
        .collect()
}

/// A stable identity for an enrollment: its origin and the first key of
/// each chain, so a store is never read back under another account.
fn enrollment_id(e: &Enrollment) -> Hash {
    let mut h = Sha256::new();
    h.update(e.fingerprint);
    h.update((e.account_path.len() as u64).to_le_bytes());
    for c in &e.account_path {
        h.update(c.to_le_bytes());
    }
    h.update(e.xpub.chain_code);
    h.update(e.xpub.key);
    for c in [Chain::External, Chain::Internal] {
        let s = e.derive(c, 0).map(|k| k.script).unwrap_or_default();
        h.update((s.len() as u64).to_le_bytes());
        h.update(&s);
    }
    h.finalize().into()
}

/// Check a transaction against its txid; reject a 64-byte stripped
/// serialization, which could stand in for an inner Merkle node.
fn verified_tx(txid: &Txid, raw: &[u8]) -> Result<Tx, Error> {
    let tx = parse_tx(raw, true).map_err(|_| Invalid::BadTransaction(*txid))?;
    let stripped = tx.serialize_no_witness();
    if tx.txid() != *txid {
        return Err(Invalid::TxidMismatch(*txid).into());
    }
    if stripped.len() == 64 {
        return Err(Invalid::SuspiciousTransaction(*txid).into());
    }
    Ok(tx)
}

/// Download a transaction and check it against its txid, within `budget`.
fn download<S: Source>(
    src: &mut S,
    txid: &Txid,
    budget: &mut usize,
) -> Result<(Vec<u8>, Tx), Error> {
    let raw = src.transaction(txid)?;
    // Before it is parsed, and again by its parsed size.
    if raw.len() > MAX_TX_BYTES || raw.len() > *budget {
        return Err(Error::TooMuchData);
    }
    let tx = verified_tx(txid, &raw)?;
    *budget = budget
        .checked_sub(held_size(&raw, &tx))
        .ok_or(Error::TooMuchData)?;
    Ok((raw, tx))
}

fn check_proof(txid: &Txid, header: &Header, p: &MerkleProof) -> Result<(), Error> {
    match merkle_root(txid, p.pos, &p.branch) {
        Some(r) if r == header.merkle_root => Ok(()),
        _ => Err(Invalid::BadMerkleProof(*txid).into()),
    }
}

/// The chain source for one enrolled account on one network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainSource {
    enrollment: Enrollment,
    cfg: Config,
    chain: HeaderChain,
    /// The snapshot's transactions double as the download cache; no second
    /// copy is kept. A txid does not fix the witnesses, so one that a server
    /// altered stays until the store is dropped (see
    /// `Snapshot::earlier_spends`), unless it holds an owner's key that nothing
    /// vouches for: the next sync downloads that transaction again.
    snapshot: Snapshot,
    /// One past the highest index any sync found paid by a confirmed
    /// transaction on each chain. Every scan covers at least these, whatever
    /// the window. Never lowered, so neither a narrower window nor one sync
    /// that omits a payment makes the phone stop looking there.
    found: PerChain<u32>,
    /// `found`, raised to cover the unconfirmed payments in the snapshot, so
    /// that a pending one is not lost by narrowing. An unconfirmed payment is
    /// the server's word alone, so this holds only for the next scan.
    reach: PerChain<u32>,
}

impl ChainSource {
    /// Anchor at `checkpoint`. Nothing is synced yet: the snapshot has
    /// `synced_at` 0, which every check treats as stale.
    pub fn init<S: Source>(
        src: &mut S,
        enrollment: Enrollment,
        network: Network,
        checkpoint: Checkpoint,
        cfg: Config,
    ) -> Result<ChainSource, Error> {
        cfg.validate()?;
        let chain = HeaderChain::init(src, network, checkpoint)?;
        let snapshot = Snapshot::empty(&chain);
        Ok(ChainSource {
            enrollment,
            cfg,
            chain,
            snapshot,
            found: ZERO,
            reach: ZERO,
        })
    }

    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    pub fn chain(&self) -> &HeaderChain {
        &self.chain
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Backfill headers down to `height` (the wallet's birth height, say)
    /// outside a sync. A sync backfills only as far as one call allows and
    /// keeps nothing when it fails, so a wallet with transactions more than
    /// `chain::MAX_NEW_HEADERS` below the store calls this first. Adds at most `chain::MAX_NEW_HEADERS` per call and keeps
    /// what it linked, so repeat it until it returns `Ok`.
    pub fn backfill<S: Source>(&mut self, src: &mut S, height: u64) -> Result<(), Error> {
        self.chain.backfill(src, height)
    }

    /// Change the scan window. Widening it on either chain marks the snapshot
    /// as never synced, since the new indices have not been looked at.
    /// Narrowing it keeps scanning every index already found used.
    pub fn set_window(&mut self, window: PerChain<u32>) -> Result<(), Error> {
        let cfg = Config { window, ..self.cfg };
        cfg.validate()?;
        if window.external > self.snapshot.window.external
            || window.internal > self.snapshot.window.internal
        {
            self.snapshot.synced_at = 0;
        }
        self.cfg = cfg;
        Ok(())
    }

    /// Raw transactions kept between syncs: exactly the snapshot's.
    pub fn cached_transactions(&self) -> usize {
        self.snapshot.txs.len()
    }

    /// Sync headers, then scan both chains. All or nothing: on any error the
    /// previous snapshot, with its older `synced_at`, stays in place.
    ///
    /// Over a limit on data, it tries once more without the stored
    /// transactions. Nothing proves a witness, so an earlier server may have
    /// padded them, and they would count against every later server.
    pub fn sync<S: Source>(&mut self, src: &mut S, now: u64) -> Result<&Snapshot, Error> {
        match self.sync_once(src, now, true) {
            // The first error stands if this fails too: a reply that was cut
            // off at its limit leaves the connection unusable.
            Err(Error::TooMuchData) if !self.snapshot.txs.is_empty() => self
                .sync_once(src, now, false)
                .map_err(|_| Error::TooMuchData)?,
            r => r?,
        }
        Ok(&self.snapshot)
    }

    /// [`ChainSource::sync`], but every transaction is downloaded and none is
    /// taken from the store. For a caller with a size limit of its own, which
    /// padding in the stored ones may have used up.
    pub fn sync_afresh<S: Source>(&mut self, src: &mut S, now: u64) -> Result<&Snapshot, Error> {
        self.sync_once(src, now, false)?;
        Ok(&self.snapshot)
    }

    fn sync_once<S: Source>(&mut self, src: &mut S, now: u64, reuse: bool) -> Result<(), Error> {
        let mut chain = self.chain.clone();
        let srv_tip = chain.sync(src, now)?;
        // A server behind the held tip on the same chain is truthful but may
        // not know the newest blocks' transactions: rebuilding the snapshot
        // from it could drop confirmed coins while reporting the higher tip.
        if srv_tip.hash() != chain.tip_hash() {
            return Err(Error::ServerBehind {
                server_tip: srv_tip.hash(),
            });
        }
        let tip_time = chain.tip().time as u64;
        if let Some(max) = self.cfg.max_tip_age {
            if tip_time.saturating_add(max) < now {
                return Err(Error::TipTooOld { tip_time });
            }
        }
        let mut txs: Vec<WalletTx> = Vec::new();
        let mut scanned: Vec<Bytes> = Vec::new();
        // Nothing from a failed sync is kept, not even headers it linked
        // below the store: the height that asked for them is the server's
        // unproven claim, so keeping them would let a server grow the store
        // towards genesis one failed sync at a time. A wallet older than the
        // store backfills to its birth height with `ChainSource::backfill`
        // first, which keeps its progress.
        self.scan(src, &mut chain, &mut txs, &mut scanned, reuse)?;
        let txs = relevant(txs, &scanned);
        let (highest_used, used) = usage(&self.enrollment, self.cfg.window, self.reach, &txs);
        self.found = raise(self.found, used.iter().filter(|u| u.confirmed));
        self.reach = raise(self.found, used.iter());
        self.snapshot = Snapshot {
            network: chain.network(),
            tip_height: chain.tip_height(),
            tip_hash: chain.tip_hash(),
            mtp: chain.tip_mtp() as u64,
            synced_at: now,
            highest_used,
            window: self.cfg.window,
            used,
            txs,
        };
        self.chain = chain;
        Ok(())
    }

    /// The gap-limit scan. A history entry is kept only if it pays the
    /// queried script or spends an output of a kept transaction that pays
    /// it (Electrum lists exactly those); only kept confirmed entries get a
    /// Merkle proof (and a backfill). Each transaction is downloaded and
    /// verified at most once a sync, and every examination of one counts
    /// against `max_examined_bytes`. With `reuse`, the snapshot's
    /// transactions are not downloaded again.
    fn scan<S: Source>(
        &self,
        src: &mut S,
        chain: &mut HeaderChain,
        txs: &mut Vec<WalletTx>,
        scanned: &mut Vec<Bytes>,
        reuse: bool,
    ) -> Result<(), Error> {
        let mut budget = self.cfg.max_sync_bytes;
        let mut examined = self.cfg.max_examined_bytes;
        let mut kept_bytes: usize = 0;
        // Kept transactions by txid, and the scripts a confirmed one pays.
        let mut kept: BTreeMap<Txid, usize> = BTreeMap::new();
        let mut paid: BTreeSet<Bytes> = BTreeSet::new();
        // Verified this sync but not kept (yet): another script may need them.
        let mut spare: BTreeMap<Txid, (Vec<u8>, Tx)> = BTreeMap::new();
        let cache: BTreeMap<Txid, &WalletTx> = self
            .snapshot
            .txs
            .iter()
            .filter(|_| reuse)
            .map(|t| (t.txid, t))
            .collect();
        for c in [Chain::External, Chain::Internal] {
            let mut h: Option<u32> = None;
            let mut i: u64 = 0;
            while i < bound(h, self.cfg.window.get(c), self.reach.get(c)) {
                let script = match self.enrollment.derive(c, i as u32) {
                    Ok(k) => k.script,
                    Err(_) => {
                        i += 1;
                        continue;
                    }
                };
                scanned.push(script.clone());
                let hist = src.history(&script)?;
                if hist.len() > self.cfg.max_history {
                    return Err(Error::HistoryTooLong);
                }
                let mut here: BTreeSet<Txid> = BTreeSet::new();
                let mut fresh: Vec<(HistoryItem, Vec<u8>, Tx)> = Vec::new();
                for item in hist {
                    if kept.contains_key(&item.txid) || !here.insert(item.txid) {
                        continue;
                    }
                    let (raw, tx) = if let Some(f) = spare.remove(&item.txid) {
                        f
                    } else if let Some(w) = cache.get(&item.txid) {
                        // Verified against its txid when it was kept.
                        (w.raw.clone(), w.tx.clone())
                    } else {
                        download(src, &item.txid, &mut budget)?
                    };
                    examined = examined
                        .checked_sub(held_size(&raw, &tx))
                        .ok_or(Error::TooMuchData)?;
                    fresh.push((item, raw, tx));
                }
                // Payers of this script, then spenders of an output paying it
                // (a spent output's transaction pays the script, so one pass
                // over the payers is enough).
                // Outputs of this history's payers that pay the script, as a
                // set, so each input is one lookup (or one in `kept`).
                let mut paying: BTreeSet<OutPoint> = BTreeSet::new();
                let keep_pay: Vec<bool> = fresh
                    .iter()
                    .map(|(it, _, t)| {
                        let mut p = false;
                        for (vout, o) in t.outputs.iter().enumerate() {
                            if o.script == script {
                                paying.insert(OutPoint {
                                    txid: it.txid,
                                    vout: vout as u32,
                                });
                                p = true;
                            }
                        }
                        p
                    })
                    .collect();
                let pays_at = |txid: &Txid, vout: u32| -> bool {
                    if let Some(&ix) = kept.get(txid) {
                        return txs[ix]
                            .tx
                            .outputs
                            .get(vout as usize)
                            .is_some_and(|o| o.script == script);
                    }
                    paying.contains(&OutPoint { txid: *txid, vout })
                };
                let keep: Vec<bool> = fresh
                    .iter()
                    .zip(keep_pay.iter())
                    .map(|((_, _, t), k)| {
                        *k || t
                            .inputs
                            .iter()
                            .any(|inp| pays_at(&inp.prevout.txid, inp.prevout.vout))
                    })
                    .collect();
                for ((item, raw, tx), k) in fresh.into_iter().zip(keep) {
                    if !k {
                        spare.insert(item.txid, (raw, tx));
                        continue;
                    }
                    let (height, proof) = if item.height > 0 {
                        let ht = item.height as u64;
                        if ht > chain.tip_height() {
                            return Err(Invalid::HeightAboveTip(item.txid).into());
                        }
                        chain.backfill(src, ht)?;
                        let p = src.merkle(&item.txid, ht)?;
                        let hdr = chain
                            .header_at(ht)
                            .ok_or(Invalid::HeightAboveTip(item.txid))?;
                        check_proof(&item.txid, hdr, &p)?;
                        (Some(ht), Some(p))
                    } else {
                        (None, None)
                    };
                    kept_bytes = kept_bytes
                        .checked_add(held_size(&raw, &tx))
                        .filter(|k| *k <= self.cfg.max_kept_bytes)
                        .ok_or(Error::TooMuchData)?;
                    if height.is_some() {
                        paid.extend(tx.outputs.iter().map(|o| o.script.clone()));
                    }
                    kept.insert(item.txid, txs.len());
                    txs.push(WalletTx {
                        txid: item.txid,
                        raw,
                        tx,
                        height,
                        proof,
                    });
                }
                if paid.contains(&script) {
                    h = Some(i as u32);
                }
                i += 1;
            }
        }
        // A stored witness may come from another server, and neither the txid
        // nor the proof covers it. One that holds an owner's key without
        // spending that address's coin would keep the address out of use
        // whatever this server says, so take this server's copy instead.
        let scripts: BTreeSet<&[u8]> = scanned.iter().map(Vec::as_slice).collect();
        let mut stale: Vec<usize> = Vec::new();
        {
            let mut coins: BTreeMap<OutPoint, &[u8]> = BTreeMap::new();
            for t in txs.iter() {
                for (vout, o) in (0u32..).zip(&t.tx.outputs) {
                    if scripts.contains(o.script.as_slice()) {
                        coins.insert(OutPoint { txid: t.txid, vout }, &o.script);
                    }
                }
            }
            for (ix, t) in txs.iter().enumerate() {
                if cache.contains_key(&t.txid) && unproven_key(&t.tx, &scripts, &coins) {
                    stale.push(ix);
                }
            }
        }
        for ix in stale {
            let t = &mut txs[ix];
            let (raw, tx) = download(src, &t.txid, &mut budget)?;
            kept_bytes = (kept_bytes - held_size(&t.raw, &t.tx))
                .checked_add(held_size(&raw, &tx))
                .filter(|k| *k <= self.cfg.max_kept_bytes)
                .ok_or(Error::TooMuchData)?;
            (t.raw, t.tx) = (raw, tx);
        }
        Ok(())
    }

    /// Serialize the header store and the last snapshot for the phone's
    /// storage (to be kept encrypted, like the payee book).
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"AEGISCS4");
        let chain = self.chain.encode();
        put_bytes(&mut b, &chain);
        b.extend_from_slice(&enrollment_id(&self.enrollment));
        b.extend_from_slice(&self.snapshot.window.external.to_le_bytes());
        b.extend_from_slice(&self.snapshot.window.internal.to_le_bytes());
        b.extend_from_slice(&self.found.external.to_le_bytes());
        b.extend_from_slice(&self.found.internal.to_le_bytes());
        b.extend_from_slice(&self.snapshot.synced_at.to_le_bytes());
        b.extend_from_slice(&self.snapshot.tip_height.to_le_bytes());
        b.extend_from_slice(&(self.snapshot.txs.len() as u64).to_le_bytes());
        for t in &self.snapshot.txs {
            put_bytes(&mut b, &t.raw);
            match (&t.height, &t.proof) {
                (Some(h), Some(p)) => {
                    b.push(1);
                    b.extend_from_slice(&h.to_le_bytes());
                    b.extend_from_slice(&p.pos.to_le_bytes());
                    b.push(p.branch.len() as u8);
                    for s in &p.branch {
                        b.extend_from_slice(s);
                    }
                }
                _ => b.push(0),
            }
        }
        b.extend_from_slice(&self.reach.external.to_le_bytes());
        b.extend_from_slice(&self.reach.internal.to_le_bytes());
        b
    }

    /// Read a stored state back, re-checking the headers, every txid and every
    /// proof, and recomputing the address usage over the stored window. The
    /// snapshot keeps its stored `synced_at`, so its age is still honest
    /// offline, unless `cfg` asks for a wider window than was scanned: then
    /// it reads as never synced. A store of another enrollment is refused.
    pub fn decode(
        b: &[u8],
        network: Network,
        checkpoint: Checkpoint,
        enrollment: Enrollment,
        cfg: Config,
    ) -> Result<ChainSource, Error> {
        cfg.validate()?;
        let bad = |m: &str| Error::Store(m.to_string());
        let mut r = Rd { b, i: 0 };
        // Version 3 kept one count for `found` and `reach`, so unconfirmed
        // payments had raised it for good. It is read as `reach` alone: the
        // next scan still covers it, and keeps what is confirmed there.
        let v3 = match r.take(8)? {
            b"AEGISCS3" => true,
            b"AEGISCS4" => false,
            _ => return Err(bad("magic")),
        };
        let chain = HeaderChain::decode(r.bytes()?, network, checkpoint)?;
        if r.take(32)? != enrollment_id(&enrollment) {
            return Err(bad("enrollment"));
        }
        let window = PerChain {
            external: r.u32()?,
            internal: r.u32()?,
        };
        if window.external > MAX_WINDOW || window.internal > MAX_WINDOW {
            return Err(bad("window"));
        }
        let counts = |r: &mut Rd| {
            let n = PerChain {
                external: r.u32()?,
                internal: r.u32()?,
            };
            // Past this the checker derives no account, and the walk below
            // would take minutes.
            if n.external > MAX_ACCOUNT_KEYS || n.internal > MAX_ACCOUNT_KEYS {
                return Err(bad("found"));
            }
            Ok(n)
        };
        let mut found = counts(&mut r)?;
        let mut synced_at = r.u64()?;
        if cfg.window.external > window.external || cfg.window.internal > window.internal {
            synced_at = 0;
        }
        let tip_height = r.u64()?;
        if tip_height != chain.tip_height() {
            return Err(bad("tip"));
        }
        let n = r.u64()?;
        let mut txs: Vec<WalletTx> = Vec::new();
        let mut ids: BTreeMap<Txid, ()> = BTreeMap::new();
        let mut kept_bytes: usize = 0;
        for _ in 0..n {
            let raw = r.bytes()?;
            if raw.len() > MAX_TX_BYTES {
                return Err(bad("tx size"));
            }
            let raw = raw.to_vec();
            let tx = parse_tx(&raw, true).map_err(|_| bad("tx"))?;
            kept_bytes = kept_bytes
                .checked_add(held_size(&raw, &tx))
                .filter(|k| *k <= cfg.max_kept_bytes)
                .ok_or_else(|| bad("kept bytes"))?;
            let txid = tx.txid();
            let (height, proof) = match r.take(1)?[0] {
                0 => (None, None),
                1 => {
                    let h = r.u64()?;
                    let pos = r.u32()?;
                    let len = r.take(1)?[0] as usize;
                    let mut branch = Vec::with_capacity(len);
                    for _ in 0..len {
                        branch.push(r.array::<32>()?);
                    }
                    let p = MerkleProof { pos, branch };
                    let hdr = chain.header_at(h).ok_or_else(|| bad("proof height"))?;
                    check_proof(&txid, hdr, &p).map_err(|_| bad("proof"))?;
                    (Some(h), Some(p))
                }
                _ => return Err(bad("tag")),
            };
            verified_tx(&txid, &raw).map_err(|_| bad("tx"))?;
            if ids.insert(txid, ()).is_some() {
                return Err(bad("duplicate tx"));
            }
            txs.push(WalletTx {
                txid,
                raw,
                tx,
                height,
                proof,
            });
        }
        let reach = if v3 {
            core::mem::replace(&mut found, ZERO)
        } else {
            counts(&mut r)?
        };
        if r.i != b.len() {
            return Err(bad("trailing"));
        }
        let (highest_used, used) = usage(&enrollment, window, reach, &txs);
        let found = raise(found, used.iter().filter(|u| u.confirmed));
        let reach = raise(reach, used.iter());
        let snapshot = Snapshot {
            network: chain.network(),
            tip_height,
            tip_hash: chain.tip_hash(),
            mtp: chain.tip_mtp() as u64,
            synced_at,
            highest_used,
            window,
            used,
            txs,
        };
        Ok(ChainSource {
            enrollment,
            cfg,
            chain,
            snapshot,
            found,
            reach,
        })
    }
}

fn put_bytes(b: &mut Vec<u8>, x: &[u8]) {
    b.extend_from_slice(&(x.len() as u64).to_le_bytes());
    b.extend_from_slice(x);
}

struct Rd<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self
            .i
            .checked_add(n)
            .filter(|e| *e <= self.b.len())
            .ok_or_else(|| Error::Store("truncated".to_string()))?;
        let s = &self.b[self.i..end];
        self.i = end;
        Ok(s)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let chunk = self
            .b
            .get(self.i..)
            .and_then(|s| s.first_chunk::<N>())
            .ok_or_else(|| Error::Store("truncated".to_string()))?;
        self.i += N;
        Ok(*chunk)
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array::<4>()?))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.array::<8>()?))
    }
    fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u64()?;
        let n = usize::try_from(n).map_err(|_| Error::Store("length".to_string()))?;
        self.take(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn found_stops_at_the_account_limit() {
        // decode accepts up to 100,000, so raise must never pass it.
        for (index, want) in [(99_998, 99_999), (99_999, 100_000), (100_000, 100_000)] {
            let used = [UsedScript {
                chain: Chain::External,
                index,
                script: Vec::new(),
                confirmed: true,
            }];
            let f = raise(ZERO, used.iter());
            assert_eq!((f.external, f.internal), (want, 0), "index {index}");
        }
    }
}
