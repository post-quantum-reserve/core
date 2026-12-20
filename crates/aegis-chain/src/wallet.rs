//! The wallet scan: which of the owner's addresses are used, the owner's
//! transactions with their verified heights, and the chain state the checker
//! reads (`aegis_check::rules::ChainState`).

use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::vec::Vec;

use aegis_check::bip32::Enrollment;
use aegis_check::rules::{Account, Bytes, Chain, ChainState, OutPoint, PerChain, TxOut, Txid};
use aegis_check::tx::{parse_tx, Tx};

use crate::chain::{Checkpoint, HeaderChain};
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
    /// scan queries indices `0 ..= H + window` on each chain.
    pub window: PerChain<u32>,
    /// Most history entries accepted for one script. More is
    /// `Error::HistoryTooLong` (a dusted address, or a server padding replies).
    pub max_history: usize,
    /// A sync fails when the tip's timestamp is older than this, since the
    /// server may be behind or withholding blocks. `None` turns the check off
    /// (regtest, where blocks are mined on demand).
    pub max_tip_age: Option<u64>,
    /// Most transaction bytes one sync downloads. More is `Error::TooMuchData`.
    pub max_sync_bytes: usize,
    /// Most raw transaction bytes the snapshot keeps (and `encode` stores),
    /// cached or new. More is `Error::TooMuchData`, so a server padding a
    /// used address's history across syncs makes the sync fail instead of
    /// growing the store.
    pub max_kept_bytes: usize,
}

/// Largest transaction accepted from a server: a standard transaction's
/// weight limit (400,000 weight units) cannot exceed this many bytes.
pub const MAX_TX_BYTES: usize = 400_000;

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
    pub used: Vec<UsedScript>,
    pub txs: Vec<WalletTx>,
}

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
            .map(|t| match t.height {
                Some(h) => self.tip_height + 1 - h,
                None => 0,
            })
    }

    /// Every output of a found transaction that pays an owner address. These
    /// are funding evidence: the amount and script come from a full
    /// transaction whose hash is its txid. Outputs already spent are kept,
    /// since spending one twice fails on chain anyway and a fee bump needs it.
    pub fn funding_outputs(&self) -> Vec<(OutPoint, TxOut)> {
        let mut out = Vec::new();
        for t in &self.txs {
            for (vout, o) in t.tx.outputs.iter().enumerate() {
                if self.used.iter().any(|u| u.script == o.script) {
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

    /// The checker's chain state. `reserved` is the phone's own record of
    /// change and self scripts reserved by approvals (§5.3), which the chain
    /// source does not know.
    pub fn chain_state(&self, reserved: Vec<(Bytes, Txid)>) -> ChainState {
        let utxos = self.funding_outputs();
        // Only Merkle-verified confirmations: an unconfirmed claim is the
        // server's word alone, so it leaves the count unknown (HOLD), never
        // a verified 0 that could turn a relative lock into REJECT.
        let confirmations = utxos
            .iter()
            .filter_map(|(o, _)| {
                let c = self.confirmations(&o.txid)?;
                (c > 0).then_some((*o, c))
            })
            .collect();
        ChainState {
            tip: self.tip_height,
            synced_at: self.synced_at,
            utxos,
            used: self.used.iter().map(|u| u.script.clone()).collect(),
            reserved,
            confirmations,
            mtp: self.mtp,
        }
    }

    /// The checker's account table, with the derivation bounds this sync found.
    pub fn account(&self, e: &Enrollment, window: PerChain<u32>) -> Account {
        e.account(self.highest_used, window)
    }
}

/// Which derived scripts the found transactions pay, walking each chain from
/// index 0 to `H + window` as the scan does. Shared by the scan and by
/// `ChainSource::decode`, so a stored state recomputes to the same answer.
fn usage(
    e: &Enrollment,
    window: PerChain<u32>,
    txs: &[WalletTx],
) -> (PerChain<Option<u32>>, Vec<UsedScript>) {
    let mut highest = PerChain {
        external: None,
        internal: None,
    };
    let mut used = Vec::new();
    for c in [Chain::External, Chain::Internal] {
        let mut h: Option<u32> = None;
        let mut i: u64 = 0;
        while i < bound(h, window.get(c)) {
            if let Ok(k) = e.derive(c, i as u32) {
                if let Some(u) = paid(c, i as u32, &k.script, txs) {
                    if u.confirmed {
                        h = Some(i as u32);
                    }
                    used.push(u);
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

fn bound(h: Option<u32>, window: u32) -> u64 {
    h.map_or(0, |x| x as u64 + 1) + window as u64
}

fn paid(c: Chain, i: u32, script: &[u8], txs: &[WalletTx]) -> Option<UsedScript> {
    let mut found = None;
    for t in txs {
        if t.tx.outputs.iter().any(|o| o.script == script) {
            let confirmed = t.height.is_some();
            found = Some(found.unwrap_or(false) || confirmed);
        }
    }
    found.map(|confirmed| UsedScript {
        chain: c,
        index: i,
        script: script.to_vec(),
        confirmed,
    })
}

/// The transactions that pay a scanned owner script, and those that spend an
/// owner output of one of them. A server can list anything in a script's
/// history; the rest is dropped.
fn relevant(txs: Vec<WalletTx>, scanned: &[Bytes]) -> Vec<WalletTx> {
    let pays = |t: &WalletTx| t.tx.outputs.iter().any(|o| scanned.contains(&o.script));
    let mut keep: Vec<bool> = txs.iter().map(pays).collect();
    loop {
        let mut changed = false;
        for i in 0..txs.len() {
            if keep[i] {
                continue;
            }
            let spends_owner = txs[i].tx.inputs.iter().any(|inp| {
                txs.iter().enumerate().any(|(j, p)| {
                    keep[j]
                        && pays(p)
                        && p.txid == inp.prevout.txid
                        && p.tx
                            .outputs
                            .get(inp.prevout.vout as usize)
                            .is_some_and(|o| scanned.contains(&o.script))
                })
            });
            if spends_owner {
                keep[i] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    txs.into_iter()
        .zip(keep)
        .filter_map(|(t, k)| k.then_some(t))
        .collect()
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
    /// The snapshot's transactions double as the download cache (a txid
    /// fixes the bytes, so they never go stale); no second copy is kept.
    snapshot: Snapshot,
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
    /// outside a sync. Adds at most `chain::MAX_NEW_HEADERS` per call and keeps
    /// what it linked, so repeat it until it returns `Ok`.
    pub fn backfill<S: Source>(&mut self, src: &mut S, height: u64) -> Result<(), Error> {
        self.chain.backfill(src, height)
    }

    /// Raw transactions kept between syncs: exactly the snapshot's.
    pub fn cached_transactions(&self) -> usize {
        self.snapshot.txs.len()
    }

    /// Sync headers, then scan both chains. All or nothing: on any error the
    /// previous snapshot, with its older `synced_at`, stays in place.
    pub fn sync<S: Source>(&mut self, src: &mut S, now: u64) -> Result<&Snapshot, Error> {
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
        let r = self.scan(src, &mut chain, &mut txs, &mut scanned);
        if let Err(e) = r {
            // Headers linked below the store are authenticated by the hash
            // chain alone: keep them, so a deep backfill progresses across
            // retries. Nothing else from this sync is kept.
            self.chain.adopt_prefix(&chain);
            return Err(e);
        }
        let txs = relevant(txs, &scanned);
        let (highest_used, used) = usage(&self.enrollment, self.cfg.window, &txs);
        self.snapshot = Snapshot {
            network: chain.network(),
            tip_height: chain.tip_height(),
            tip_hash: chain.tip_hash(),
            mtp: chain.tip_mtp() as u64,
            synced_at: now,
            highest_used,
            used,
            txs,
        };
        self.chain = chain;
        Ok(&self.snapshot)
    }

    /// The gap-limit scan. A history entry is kept only if it pays the
    /// queried script or spends an owner output of a kept transaction; only
    /// kept confirmed entries get a Merkle proof (and a backfill).
    fn scan<S: Source>(
        &self,
        src: &mut S,
        chain: &mut HeaderChain,
        txs: &mut Vec<WalletTx>,
        scanned: &mut Vec<Bytes>,
    ) -> Result<(), Error> {
        let mut seen: BTreeMap<Txid, ()> = BTreeMap::new();
        let mut budget = self.cfg.max_sync_bytes;
        let mut kept_bytes: usize = 0;
        let cache: BTreeMap<Txid, &[u8]> = self
            .snapshot
            .txs
            .iter()
            .map(|t| (t.txid, t.raw.as_slice()))
            .collect();
        for c in [Chain::External, Chain::Internal] {
            let mut h: Option<u32> = None;
            let mut i: u64 = 0;
            while i < bound(h, self.cfg.window.get(c)) {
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
                let mut fresh: Vec<(HistoryItem, Vec<u8>, Tx)> = Vec::new();
                for item in hist {
                    if seen.insert(item.txid, ()).is_some() {
                        continue;
                    }
                    // Only downloads count against the budget, not cached transactions.
                    let raw = match cache.get(&item.txid) {
                        Some(r) => r.to_vec(),
                        None => {
                            let r = src.transaction(&item.txid)?;
                            if r.len() > MAX_TX_BYTES {
                                return Err(Error::TooMuchData);
                            }
                            budget = budget.checked_sub(r.len()).ok_or(Error::TooMuchData)?;
                            r
                        }
                    };
                    let tx = verified_tx(&item.txid, &raw)?;
                    fresh.push((item, raw, tx));
                }
                // Payers of this script first, then spenders of owner outputs.
                let mut keep: Vec<bool> = fresh
                    .iter()
                    .map(|(_, _, t)| t.outputs.iter().any(|o| o.script == script))
                    .collect();
                loop {
                    let mut changed = false;
                    for k in 0..fresh.len() {
                        if keep[k] {
                            continue;
                        }
                        let spends = fresh[k].2.inputs.iter().any(|inp| {
                            let owner_out = |txid: &Txid, t: &Tx| {
                                *txid == inp.prevout.txid
                                    && t.outputs
                                        .get(inp.prevout.vout as usize)
                                        .is_some_and(|o| scanned.contains(&o.script))
                            };
                            txs.iter().any(|w| owner_out(&w.txid, &w.tx))
                                || fresh
                                    .iter()
                                    .zip(keep.iter())
                                    .any(|((it, _, t), kk)| *kk && owner_out(&it.txid, t))
                        });
                        if spends {
                            keep[k] = true;
                            changed = true;
                        }
                    }
                    if !changed {
                        break;
                    }
                }
                for ((item, raw, tx), k) in fresh.into_iter().zip(keep) {
                    if !k {
                        seen.remove(&item.txid);
                        continue;
                    }
                    let (height, proof) = if item.height > 0 {
                        let ht = item.height as u64;
                        if ht > chain.tip_height() {
                            return Err(Invalid::HeightAboveTip(item.txid).into());
                        }
                        chain.backfill(src, ht)?;
                        let p = src.merkle(&item.txid, ht)?;
                        check_proof(&item.txid, chain.header_at(ht).unwrap(), &p)?;
                        (Some(ht), Some(p))
                    } else {
                        (None, None)
                    };
                    kept_bytes = kept_bytes
                        .checked_add(raw.len())
                        .filter(|k| *k <= self.cfg.max_kept_bytes)
                        .ok_or(Error::TooMuchData)?;
                    txs.push(WalletTx {
                        txid: item.txid,
                        raw,
                        tx,
                        height,
                        proof,
                    });
                }
                if let Some(u) = paid(c, i as u32, &script, txs) {
                    if u.confirmed {
                        h = Some(i as u32);
                    }
                }
                i += 1;
            }
        }
        Ok(())
    }

    /// Serialize the header store and the last snapshot for the phone's
    /// storage (to be kept encrypted, like the payee book).
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"AEGISCS1");
        let chain = self.chain.encode();
        put_bytes(&mut b, &chain);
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
        b
    }

    /// Read a stored state back, re-checking the headers, every txid and every
    /// proof, and recomputing the address usage. The snapshot keeps its
    /// stored `synced_at`, so its age is still honest offline.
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
        if r.take(8)? != b"AEGISCS1" {
            return Err(bad("magic"));
        }
        let chain = HeaderChain::decode(r.bytes()?, network, checkpoint)?;
        let synced_at = r.u64()?;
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
            kept_bytes = kept_bytes
                .checked_add(raw.len())
                .filter(|k| *k <= cfg.max_kept_bytes)
                .ok_or_else(|| bad("kept bytes"))?;
            let tx = parse_tx(&raw, true).map_err(|_| bad("tx"))?;
            let txid = tx.txid();
            let (height, proof) = match r.take(1)?[0] {
                0 => (None, None),
                1 => {
                    let h = r.u64()?;
                    let pos = u32::from_le_bytes(r.take(4)?.try_into().unwrap());
                    let len = r.take(1)?[0] as usize;
                    let mut branch = Vec::with_capacity(len);
                    for _ in 0..len {
                        branch.push(<[u8; 32]>::try_from(r.take(32)?).unwrap());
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
        if r.i != b.len() {
            return Err(bad("trailing"));
        }
        let (highest_used, used) = usage(&enrollment, cfg.window, &txs);
        let snapshot = Snapshot {
            network: chain.network(),
            tip_height,
            tip_hash: chain.tip_hash(),
            mtp: chain.tip_mtp() as u64,
            synced_at,
            highest_used,
            used,
            txs,
        };
        Ok(ChainSource {
            enrollment,
            cfg,
            chain,
            snapshot,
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
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u64()?;
        let n = usize::try_from(n).map_err(|_| Error::Store("length".to_string()))?;
        self.take(n)
    }
}
