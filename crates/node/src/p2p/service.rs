//! The running peer-to-peer side of a node: the connections of [`super::network`] joined with the
//! choice of peers in [`super::finder`], header sync in [`super::sync`] and block sync in
//! [`super::blocks`] (`docs/p2p-wire.md` §§7, 8, 10 and 12).
//!
//! It opens connections, exchanges addresses, syncs headers and blocks, and serves and announces the
//! chain that this node has validated. A temporary peer shows it whether the others hide blocks.
//! It relays new blocks in compact form ([`super::compact`]), and transactions ([`super::relay`]).
//!
//! One thread gives the blocks to the store, in order, rebuilds compact ones, and checks
//! transactions when it has no block to check. The threads of the
//! connections only check that a full block belongs to its header, and put it on disk.
//!
//! Locks: the finder may be locked while the network locks its own state, as [`Finder::dial`] does.
//! So nothing that the network calls with a lock held may lock the finder: that is
//! [`Handler::evict`], and [`Handler::height`], which [`Network::connect`] calls. The headers and
//! what is known of their blocks share one lock. It is never held together with the finder's, while a
//! message is sent, or while a block is read, written or checked. The lock of the compact blocks comes
//! after it.
//!
//! The lock of the relay of transactions comes before that of the mempool, and is not held together
//! with any other. So nobody who holds the lock of the store or of the mempool may lock the relay.

use super::blocks::{Action, BlockSync, Outcome, NEAR};
use super::compact::{Partial, Partials, Pool, Recent, RecentBlocks, TxnAnswer};
use super::connection::{Closed, Wanted, MAX_QUEUED_BYTES};
use super::finder::{evict_inbound, Finder, Now};
use super::headers::HeaderRules;
use super::message::{
    AddrEntry, BlockTxn, CmpctBlock, GetBlock, GetBlockTxn, Headers, Kind, Message, NotFound,
    WANTS_TRANSACTIONS,
};
use super::network::{Answer, Clock, Config, Handler, Hash, Network, Peer, Source, Verdict};
use super::peers::{InboundPeer, Outbound, PeerId};
use super::relay;
use super::served::{Charge, Served, RECENT_BLOCKS};
use super::session::Received;
use super::storage::{check_body, BlockAnswer, Body, Storage, Waiting};
use super::sync::{HeaderSync, Out};
use super::Violation;
use crate::archive::MAX_BLOCK_BYTES;
use crate::chain::Added;
use crate::error::StoreError;
use crate::mempool::Refused;
use crate::pool::{self, Refusal};
use core_types::block::read_block;
use core_types::codec::{
    block_id, txid, wtxid, Block, BlockHeader, Reader, Transaction, Wire, HEADER_BYTES,
};
use core_types::Hash32;
use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::thread::{self, JoinHandle};

impl Now {
    pub fn read(clock: &Clock) -> Self {
        Now {
            unix: clock.unix(),
            mono: clock.now(),
        }
    }
}

/// The peers of one node. Dropping it closes all connections. If the store is checking a block, that
/// is finished first.
pub struct Service<R: HeaderRules> {
    network: Arc<Network<Joined<R>>>,
    /// The thread that gives blocks to the store.
    adder: Option<JoinHandle<()>>,
}

impl<R: HeaderRules> Drop for Service<R> {
    fn drop(&mut self) {
        if let Some(jobs) = &self.network.handler().jobs {
            let _ = jobs.send(Job::Stop);
        }
        if let Some(adder) = self.adder.take() {
            let _ = adder.join();
        }
        // Threads of the network can go on for a moment, and must not keep the file open.
        self.network.handler().chains().headers.close();
    }
}

enum Job {
    Add(Hash32, Body),
    /// Rebuild the compact block that this peer sent.
    Rebuild(PeerId, Hash32),
    /// Check a transaction, if one waits.
    Check,
    Stop,
}

/// The headers, and which blocks to request for them.
struct Chains<R> {
    headers: HeaderSync<R>,
    /// `None` for a node that only follows the headers.
    blocks: Option<BlockSync>,
}

/// The compact blocks of this node and of its peers.
#[derive(Default)]
struct Relay {
    recent: RecentBlocks,
    partials: Partials,
    /// The peers that asked this node to push new blocks.
    wants: BTreeSet<PeerId>,
}

/// What the callbacks of the network work on.
struct Joined<R: HeaderRules> {
    /// Empty only until [`Service::start`] returns. Weak, because the network owns this.
    network: OnceLock<Weak<Network<Joined<R>>>>,
    clock: Clock,
    height: AtomicU64,
    finder: Mutex<Finder>,
    chains: Arc<Mutex<Chains<R>>>,
    hash: Hash,
    storage: Option<Storage>,
    jobs: Option<mpsc::Sender<Job>>,
    /// Locked from before the store gets a block until its answer is in `chains`, so that these come
    /// in the right order.
    adding: Mutex<()>,
    served: Arc<Mutex<Served>>,
    relay: Mutex<Relay>,
    random: RandomState,
    counter: AtomicU64,
    /// The relay of transactions. `None` for a node that has no mempool or does not want any.
    payments: Option<Mutex<relay::Relay>>,
    /// Whether a [`Job::Check`] waits already. So a block never waits for more than two checks.
    check_waits: AtomicBool,
    /// The last failure of this node's own disk.
    failure: Mutex<Option<String>>,
}

/// The payload of a `headers` answer. A full one is longer than C19 lets a peer keep in memory, so
/// this holds only the IDs.
struct HeadersAnswer<R> {
    chains: Arc<Mutex<Chains<R>>>,
    request_id: u32,
    ids: Vec<Hash32>,
    charge: Charge,
}

/// The payload of a `blocktxn`, counted in G25.
struct Charged {
    source: TxnAnswer,
    charge: Charge,
}

impl Source for Charged {
    fn read_at(&mut self, offset: u64, part: &mut [u8]) -> io::Result<()> {
        self.source.read_at(offset, part)
    }

    fn sent(&mut self, bytes: u64) {
        self.charge.sent = bytes;
    }
}

/// The payload of a `tx`. The first copy that a peer gets is not counted.
struct TxAnswer {
    bytes: Arc<[u8]>,
    charge: Option<Charge>,
}

impl Source for TxAnswer {
    fn read_at(&mut self, offset: u64, part: &mut [u8]) -> io::Result<()> {
        let offset = usize::try_from(offset).map_err(io::Error::other)?;
        let wanted = self.bytes.get(offset..offset + part.len());
        part.copy_from_slice(wanted.ok_or(io::ErrorKind::UnexpectedEof)?);
        Ok(())
    }

    fn sent(&mut self, bytes: u64) {
        if let Some(charge) = &mut self.charge {
            charge.sent = bytes;
        }
    }
}

/// The payload of an `addr` or a `cmpctblock`.
struct Bytes {
    payload: Vec<u8>,
    charge: Charge,
}

impl Source for Bytes {
    fn read_at(&mut self, offset: u64, part: &mut [u8]) -> io::Result<()> {
        let offset = usize::try_from(offset).map_err(io::Error::other)?;
        let wanted = self.payload.get(offset..offset + part.len());
        part.copy_from_slice(wanted.ok_or(io::ErrorKind::UnexpectedEof)?);
        Ok(())
    }

    fn sent(&mut self, bytes: u64) {
        self.charge.sent = bytes;
    }
}

const COUNT_BYTES: usize = 6;

impl<R: HeaderRules> Source for HeadersAnswer<R> {
    fn read_at(&mut self, offset: u64, part: &mut [u8]) -> io::Result<()> {
        let offset = usize::try_from(offset).map_err(io::Error::other)?;
        let end = offset + part.len();
        let mut bytes = Vec::new();
        // Whole headers, of which the first may begin before the part.
        let first = offset.saturating_sub(COUNT_BYTES) / HEADER_BYTES;
        let mut start = 0;
        if offset < COUNT_BYTES {
            bytes.extend(self.request_id.to_le_bytes());
            bytes.extend((self.ids.len() as u16).to_le_bytes());
        } else {
            start = COUNT_BYTES + first * HEADER_BYTES;
        }
        let headers = &lock(&self.chains).headers;
        for id in self.ids.iter().skip(first) {
            if start + bytes.len() >= end {
                break;
            }
            // It can only be gone if the best chain has changed and G21 is used up.
            let header = headers.tree().header(id);
            header.ok_or(io::ErrorKind::NotFound)?.write(&mut bytes);
        }
        let wanted = bytes.get(offset - start..end - start);
        part.copy_from_slice(wanted.ok_or(io::ErrorKind::UnexpectedEof)?);
        Ok(())
    }

    fn sent(&mut self, bytes: u64) {
        self.charge.sent = bytes;
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<R: HeaderRules> Service<R> {
    /// Starts to connect to peers. `finder` and `headers` must have been made with a [`Now::read`]
    /// of `clock`, and `headers` with the genesis block that `config` names.
    ///
    /// A node with stored blocks first brings `headers` in line with them
    /// ([`load_headers`](super::storage::load_headers)), so that `hello` gives the right height. If
    /// its best block is recent, it calls [`Service::first_sync_done`] right after this. Otherwise
    /// three places stay reserved for seeds, and it answers `getheaders` with nothing.
    ///
    /// Without `storage` it requests no blocks and has none to give.
    /// [`Config::wants_transactions`] should be set only if `storage` has a mempool for them. Without
    /// one, the node ignores what peers announce.
    pub fn start(
        config: Config,
        finder: Finder,
        headers: HeaderSync<R>,
        storage: Option<Storage>,
        hash: Hash,
        clock: Clock,
    ) -> io::Result<Self> {
        if headers.tree().genesis().id != config.genesis_id {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "genesis"));
        }
        let now = Now::read(&clock);
        let height = headers.tree().active_height();
        let mut served = Served::new(now.mono);
        served.set_recent(&headers.tree().last_active(RECENT_BLOCKS));
        let (jobs, todo) = mpsc::channel();
        let relays = config.wants_transactions
            && storage
                .as_ref()
                .is_some_and(|storage| storage.waiting.is_some());
        let payments = relays.then(|| {
            // Its key comes from the operating system.
            let random = RandomState::new();
            let mut seed = [0; 32];
            for (n, part) in seed.chunks_exact_mut(8).enumerate() {
                part.copy_from_slice(&random.hash_one(n).to_le_bytes());
            }
            Mutex::new(relay::Relay::new(hash, seed, now))
        });
        let joined = Joined {
            network: OnceLock::new(),
            clock: clock.clone(),
            height: AtomicU64::new(height),
            finder: Mutex::new(finder),
            chains: Arc::new(Mutex::new(Chains {
                headers,
                blocks: None,
            })),
            hash,
            jobs: storage.as_ref().map(|_| jobs),
            storage,
            adding: Mutex::new(()),
            served: Arc::new(Mutex::new(served)),
            relay: Mutex::default(),
            random: RandomState::new(),
            counter: AtomicU64::new(0),
            payments,
            check_waits: AtomicBool::new(false),
            failure: Mutex::new(None),
        };
        let network = Arc::new(Network::new(config, joined, hash, clock)?);
        let _ = network.handler().network.set(Arc::downgrade(&network));
        let mut adder = None;
        if network.handler().storage.is_some() {
            let mut blocks = BlockSync::new(network.received(), now);
            if network.handler().pool().is_some() {
                blocks.use_compact();
            }
            network.handler().chains().blocks = Some(blocks);
            let of = Arc::downgrade(&network);
            let add = move || {
                while let Ok(job) = todo.recv() {
                    let Some(network) = of.upgrade() else {
                        return;
                    };
                    match job {
                        Job::Add(id, body) => network.handler().add(&network, id, &body),
                        Job::Rebuild(peer, id) => network.handler().rebuild(&network, peer, id),
                        Job::Check => network.handler().check_payment(),
                        Job::Stop => return,
                    }
                }
            };
            adder = Some(thread::Builder::new().name("blocks".into()).spawn(add)?);
        }
        Ok(Service { network, adder })
    }

    /// Accepts connections too. Returns the address in use.
    pub fn listen(&self, listener: TcpListener) -> io::Result<SocketAddr> {
        self.network.listen(listener)
    }

    /// The node has fully validated a new best chain, which ends in this block. Its header must be
    /// stored. Returns whether it is. Announces the block once the first sync has ended.
    ///
    /// A node with [`Storage`] does this by itself.
    pub fn new_block(&self, id: Hash32) -> bool {
        let joined = self.network.handler();
        let is_stored = {
            let headers = &mut joined.chains().headers;
            let is_stored = headers.connect(id).is_some();
            headers.announce();
            is_stored
        };
        if is_stored {
            joined.tip_changed();
            joined.go_on(&self.network);
        }
        is_stored
    }

    /// Checks and stores a block that this node has made itself, and announces it if it is the best.
    /// `None` without [`Storage`], or if it has no whole header.
    pub fn add_block(&self, block: &[u8]) -> Result<Option<Outcome>, StoreError> {
        self.add_own(block, false)
    }

    /// The same, but this block wins a tie with the best one.
    pub fn prefer_block(&self, block: &[u8]) -> Result<Option<Outcome>, StoreError> {
        self.add_own(block, true)
    }

    fn add_own(&self, block: &[u8], prefer: bool) -> Result<Option<Outcome>, StoreError> {
        let joined = self.network.handler();
        let header = BlockHeader::read(&mut Reader::new(block));
        let (Some(storage), Ok(header)) = (&joined.storage, header) else {
            return Ok(None);
        };
        let id = block_id(&joined.hash, &header);
        let outcome = {
            let _adding = lock(&joined.adding);
            let outcome = storage.blocks.add(&id, block, prefer)?;
            if outcome.added == Added::Active {
                joined.keep_recent(id, block.to_vec());
            }
            if matches!(outcome.added, Added::Active | Added::SideBranch) {
                let chains = &mut *joined.chains();
                chains.headers.add_own(header);
                if let Some(blocks) = &mut chains.blocks {
                    blocks.stored(&mut chains.headers, id, outcome, joined.now());
                }
            }
            outcome
        };
        joined.tip_changed();
        joined.go_on(&self.network);
        Ok(Some(outcome))
    }

    /// Checks a transaction of the node's own user, keeps it and announces it. One that waits already
    /// counts as refused with [`Refusal::Known`], and the node announces it again from time to time
    /// anyway. `None` if this node relays no transactions.
    pub fn add_payment(&self, tx: &Transaction) -> Result<Option<Result<(), Refused>>, StoreError> {
        let joined = self.network.handler();
        let Some((waiting, payments)) = joined.payments() else {
            return Ok(None);
        };
        let added = waiting.add(tx, joined.now().unix)?;
        if added.is_ok() {
            let id = txid(&joined.hash, tx.base());
            lock(payments).accepted(&wtxid(&joined.hash, tx), &id);
        }
        joined.send_check();
        Ok(Some(added))
    }

    /// The last failure of this node's own disk, for the operator. The node tries again by itself.
    /// If the store refuses to work until it is reopened, or the disk of the headers has failed, only
    /// a new start helps. So a failure of the headers goes before any other.
    pub fn last_failure(&self) -> Option<String> {
        let joined = self.network.handler();
        let of_headers = joined.chains().headers.failure().map(|e| e.to_string());
        of_headers.or_else(|| lock(&joined.failure).clone())
    }

    /// Whether every thread that the whole node needs still runs. If an error in the program has ended
    /// one, the node looks alive and does not go on, so it has to start again.
    pub fn is_running(&self) -> bool {
        let is_adding = self.adder.as_ref().is_none_or(|a| !a.is_finished());
        is_adding && self.network.is_running()
    }

    /// Whether the node has every block of the best chain that anybody can give it.
    pub fn is_synced(&self) -> bool {
        let chains = self.network.handler().chains();
        let is_synced = chains.blocks.as_ref().is_some_and(BlockSync::is_synced);
        is_synced && chains.headers.failure().is_none()
    }

    /// The first sync has ended: every block of the chosen chain is connected. The node needs its
    /// connections to seeds no longer, and answers `getheaders` with its headers.
    pub fn first_sync_done(&self) {
        self.network.handler().first_sync_done(&self.network);
    }

    /// Gives access to the headers. No message can be handled meanwhile.
    pub fn with_headers<T>(&self, f: impl FnOnce(&mut HeaderSync<R>) -> T) -> T {
        f(&mut self.network.handler().chains().headers)
    }

    /// What to write to disk at shutdown, for [`Finder::restore`]. Call it before the connections
    /// close, because it holds the block-only peers.
    pub fn save(&self) -> Vec<u8> {
        self.network.handler().finder().save()
    }

    pub fn network(&self) -> &Network<impl Handler> {
        &self.network
    }
}

impl<R: HeaderRules> Joined<R> {
    fn now(&self) -> Now {
        Now::read(&self.clock)
    }

    fn finder(&self) -> MutexGuard<'_, Finder> {
        lock(&self.finder)
    }

    fn chains(&self) -> MutexGuard<'_, Chains<R>> {
        lock(&self.chains)
    }

    /// `None` while the node starts or stops.
    fn network(&self) -> Option<Arc<Network<Self>>> {
        self.network.get()?.upgrade()
    }

    /// Sends each peer its entries in one `addr`. If a peer reads too slowly or has gone, they are
    /// lost, which the protocol allows.
    fn send_addresses(&self, network: &Network<Self>, entries: Vec<(PeerId, AddrEntry)>) {
        let mut by_peer: BTreeMap<PeerId, Vec<AddrEntry>> = BTreeMap::new();
        for (peer, entry) in entries {
            by_peer.entry(peer).or_default().push(entry);
        }
        for (peer, entries) in by_peer {
            let _ = network.send(peer, &Message::Addr(entries));
        }
    }

    /// Sends what header sync wants to send. A lost announcement does no harm, because the peer asks
    /// when it hears of the next block.
    fn send(&self, network: &Network<Self>, out: Out) {
        for (peer, message) in out {
            let sent = network.send(peer, &message);
            if sent.is_err() && matches!(message, Message::GetHeaders(_)) {
                self.chains().headers.unsent(peer);
            }
        }
    }

    // ------------------------------------------------------------ transactions

    fn payments(&self) -> Option<(&dyn Waiting, &Mutex<relay::Relay>)> {
        let waiting = self.storage.as_ref()?.waiting.as_deref()?;
        Some((waiting, self.payments.as_ref()?))
    }

    /// Lets `work` change the relay of transactions, and does what it then asks for.
    fn with_relay(&self, work: impl FnOnce(&mut relay::Relay, &pool::Pool, Now)) {
        let Some((waiting, payments)) = self.payments() else {
            return;
        };
        let now = self.now();
        let actions = {
            let relay = &mut *lock(payments);
            let mut work = Some(work);
            waiting.read(&mut |pool| {
                if let Some(work) = work.take() {
                    work(relay, pool, now);
                }
            });
            relay.take_out()
        };
        let Some(network) = self.network() else {
            return;
        };
        let mut unsent = Vec::new();
        for action in actions {
            match action {
                relay::Action::Send(peer, message) => {
                    if network.send(peer, &message).is_err() {
                        unsent.push((peer, message));
                    }
                }
                relay::Action::Disconnect(peer) => network.disconnect(peer),
                relay::Action::WasUseful(peer) => network.was_useful(peer, false),
            }
        }
        if !unsent.is_empty() {
            let relay = &mut *lock(payments);
            for (peer, message) in &unsent {
                relay.unsent(*peer, message, now);
            }
        }
    }

    /// Has a transaction checked once the blocks before it are done.
    fn send_check(&self) {
        if let Some(jobs) = self.jobs.as_ref().filter(|_| self.payments.is_some()) {
            if !self.check_waits.swap(true, Ordering::SeqCst) {
                let _ = jobs.send(Job::Check);
            }
        }
    }

    /// Checks the next transaction. Runs on the thread that gives blocks to the store.
    fn check_payment(&self) {
        // Whatever arrives from now on needs another one.
        self.check_waits.store(false, Ordering::SeqCst);
        let Some((waiting, payments)) = self.payments() else {
            return;
        };
        let Some(check) = lock(payments).next_check(self.now()) else {
            return;
        };
        let tx = Transaction::decode(&check.bytes);
        let (outcome, signatures) = match tx.map(|tx| (waiting.add(&tx, self.now().unix), tx)) {
            Ok((Ok(added), tx)) => {
                let outcome = match added {
                    Ok(()) => relay::Outcome::Added,
                    // The newest block may contain most of what it is connected to.
                    Err(
                        Refused::Unknown
                        | Refused::Early
                        | Refused::Unwanted(Refusal::ClusterFull | Refusal::ChildTooHeavy),
                    ) => relay::Outcome::Later,
                    Err(Refused::Signature) => relay::Outcome::Broken,
                    Err(_) => relay::Outcome::Refused,
                };
                let is_verified = matches!(outcome, relay::Outcome::Added | relay::Outcome::Broken);
                let signatures = tx.witness().as_slice().len();
                (outcome, if is_verified { signatures } else { 0 })
            }
            Ok((Err(e), _)) => {
                self.failed(&e);
                (relay::Outcome::Failed, 0)
            }
            // It was encoded here.
            Err(_) => (relay::Outcome::Failed, 0),
        };
        self.with_relay(|relay, pool, now| relay.checked(check, outcome, signatures, pool, now));
        self.send_check();
    }

    /// The mempool catches up with a new tip.
    fn follow(&self) {
        let Some((waiting, _)) = self.payments() else {
            return;
        };
        match waiting.follow(self.now().unix) {
            Ok(mined) => {
                self.with_relay(|relay, _, now| relay.new_tip(&mined, now));
                self.send_check();
            }
            // It catches up at the next call.
            Err(e) => self.failed(&e),
        }
    }

    // ------------------------------------------------------------ blocks

    /// Lets block sync take its next steps. Called after everything that may allow one.
    fn go_on(&self, network: &Network<Self>) {
        let actions = {
            let chains = &mut *self.chains();
            match &mut chains.blocks {
                Some(blocks) => {
                    let actions = blocks.go_on(&mut chains.headers, self.now());
                    let is_owed = |peer, id: &Hash32| blocks.is_owed(peer, id);
                    lock(&self.relay).partials.retain(is_owed);
                    actions
                }
                None => {
                    let out = chains.headers.take_out().into_iter();
                    out.map(|(id, message)| Action::Send(id, message)).collect()
                }
            }
        };
        for action in actions {
            self.act(network, action);
        }
    }

    fn act(&self, network: &Network<Self>, action: Action) {
        match action {
            Action::Send(peer, message) => {
                let message = self.in_compact_form(peer, message);
                if network.send(peer, &message).is_ok() {
                    return;
                }
                let now = self.now();
                if let Some(blocks) = &mut self.chains().blocks {
                    match message {
                        Message::GetBlock(GetBlock::Full(ids)) => blocks.unsent(peer, &ids),
                        Message::GetBlock(GetBlock::Compact(id)) => {
                            blocks.compact_unsent(peer, id, now);
                        }
                        Message::SetRelay(true) => blocks.relay_unsent(peer),
                        _ => {}
                    }
                }
            }
            Action::Disconnect(peer) => network.disconnect(peer),
            Action::Replace(peer) => {
                let other = self.finder().knows_another();
                if other {
                    network.disconnect(peer);
                }
            }
            Action::WasUseful(peer) => network.was_useful(peer, true),
            Action::Add(id, body) => {
                if let Some(jobs) = &self.jobs {
                    let _ = jobs.send(Job::Add(id, body));
                }
            }
            Action::Remove(body) => {
                if let Some(storage) = &self.storage {
                    storage.bodies.remove(&body);
                }
            }
            Action::AtTip(at_tip) => {
                network.set_at_tip(at_tip);
                self.with_relay(|relay, pool, now| relay.set_ready(at_tip, pool, now));
            }
            Action::MayEndFirstSync => self.end_first_sync(network),
        }
    }

    /// Every block of the best known chain is connected.
    fn end_first_sync(&self, network: &Network<Self>) {
        let has_all = || {
            // A seed may have shown more just now.
            let headers = &self.chains().headers;
            headers.tree().active() == headers.tree().best()
        };
        if self.finder().has_heard_enough(self.now()) && has_all() {
            self.first_sync_done(network);
        }
    }

    fn first_sync_done(&self, network: &Network<Self>) {
        self.finder().first_sync_done();
        let out = {
            let headers = &mut self.chains().headers;
            headers.first_sync_done();
            headers.take_out()
        };
        self.send(network, out);
    }

    /// Gives a block to the store. Runs on a thread of its own.
    fn add(&self, network: &Network<Self>, id: Hash32, body: &Body) {
        let Some(storage) = &self.storage else {
            return;
        };
        let block = storage.bodies.read(body);
        let is_lost = block.is_err();
        let before = {
            let _adding = lock(&self.adding);
            let result = block.map_err(StoreError::from).and_then(|block| {
                let outcome = storage.blocks.add(&id, &block, false)?;
                match outcome.added {
                    Added::Active => self.keep_recent(id, block),
                    Added::Invalid => lock(&self.relay).recent.remove(&id),
                    _ => {}
                }
                Ok(outcome)
            });
            let outcome = result.map_err(|e| self.failed(&e)).ok();
            let chains = &mut *self.chains();
            let before = chains.headers.tree().active();
            if let Some(blocks) = &mut chains.blocks {
                blocks.added(&mut chains.headers, id, outcome, is_lost, self.now());
            }
            before
        };
        if self.chains().headers.tree().active() != before {
            self.tip_changed();
        }
        self.go_on(network);
    }

    /// Checks that a block which has arrived belongs to its header, and puts it on disk.
    fn block(&self, network: &Network<Self>, peer: PeerId, block: Block) -> Verdict {
        let id = block_id(&self.hash, &block.header);
        let is_wanted = {
            let chains = &mut *self.chains();
            let Some(blocks) = &mut chains.blocks else {
                return Verdict::Keep;
            };
            blocks.answered(peer, &id, self.now());
            blocks.wants(&chains.headers, peer, &id)
        };
        if is_wanted {
            let Ok(bytes) = check_body(self.hash, block) else {
                // The ID stays good, because another peer may have the right body.
                return Verdict::Disconnect;
            };
            self.arrived(network, peer, id, bytes, false);
        }
        self.go_on(network);
        Verdict::Keep
    }

    /// Puts a block, whose body belongs to its header, on disk until the store takes it.
    fn arrived(
        &self,
        network: &Network<Self>,
        peer: PeerId,
        id: Hash32,
        bytes: Vec<u8>,
        is_push: bool,
    ) {
        let Some(storage) = &self.storage else {
            return;
        };
        let body = storage.bodies.write(&bytes);
        let body = body.map_err(|e| self.failed(&e)).ok();
        let is_next = {
            let chains = &mut *self.chains();
            let Some(blocks) = &mut chains.blocks else {
                return;
            };
            let is_wanted = body.is_some() && blocks.is_missing(&chains.headers, &id);
            match body {
                Some(body) => blocks.arrived(&chains.headers, peer, id, body, is_push),
                None => blocks.not_written(peer, &id, self.now()),
            }
            let tree = chains.headers.tree();
            let parent = tree.header(&id).map(|h| h.prev_hash);
            // Its parent is validated, so it may go on at once.
            is_wanted && blocks.is_synced() && id == tree.best() && parent == Some(tree.active())
        };
        if is_next {
            self.keep_recent(id, bytes);
            self.push(network, id);
        }
    }

    // ------------------------------------------------------------ compact blocks

    fn pool(&self) -> Option<&dyn Pool> {
        self.storage.as_ref()?.pool.as_deref()
    }

    /// Keeps a block to send it in compact form, unless it is an old one.
    fn keep_recent(&self, id: Hash32, bytes: Vec<u8>) {
        let is_old = {
            let chains = self.chains();
            let tree = chains.headers.tree();
            let height = |id: &Hash32| tree.height(id).unwrap_or(0);
            // A block of this node's own is not in the tree yet.
            tree.contains(&id) && height(&id) + (NEAR as u64) < height(&tree.best())
        };
        if is_old || lock(&self.relay).recent.get(&id).is_some() {
            return;
        }
        let mut nonce = self.random.build_hasher();
        nonce.write_u64(self.counter.fetch_add(1, Ordering::Relaxed));
        if let Some(block) = Recent::new(self.hash, id, bytes, nonce.finish()) {
            lock(&self.relay).recent.add(block);
        }
    }

    /// Pushes a new block to the peers that asked for that. The store may not have checked it yet.
    fn push(&self, network: &Network<Self>, id: Hash32) {
        let (block, wants) = {
            let relay = lock(&self.relay);
            (relay.recent.get(&id).cloned(), relay.wants.clone())
        };
        let Some(block) = block else {
            return;
        };
        let peers = self.chains().headers.push(&id, wants.into_iter());
        if peers.is_empty() {
            return;
        }
        let message = Message::CmpctBlock(block.compact().clone());
        for peer in peers {
            // A lost one does no harm, because the peer hears of the block from others.
            let _ = network.send(peer, &message);
        }
    }

    /// A peer that asked for pushes gets the compact block instead of an announcement.
    fn in_compact_form(&self, peer: PeerId, message: Message) -> Message {
        if let Message::Headers(Headers { headers, .. }) = &message {
            if let [header] = &headers[..] {
                let relay = lock(&self.relay);
                if relay.wants.contains(&peer) {
                    let block = relay.recent.get(&block_id(&self.hash, header));
                    return block.map_or(message, |b| Message::CmpctBlock(b.compact().clone()));
                }
            }
        }
        message
    }

    /// A peer sent a compact block.
    fn compact(
        &self,
        network: &Network<Self>,
        peer: PeerId,
        block: CmpctBlock,
        is_push: bool,
    ) -> Verdict {
        let id = block_id(&self.hash, &block.header);
        let mut verdict = Verdict::Keep;
        let mut out = Out::new();
        let work = {
            let chains = &mut *self.chains();
            let now = self.now();
            if is_push && chains.headers.is_invalid(&id) {
                // The peer may not have checked the block yet (§8.2), so it only pays for it.
                return Verdict::Charge;
            }
            if is_push {
                let announcement = Headers {
                    request_id: 0,
                    headers: vec![block.header.clone()],
                };
                (verdict, out) = chains.headers.headers(peer, announcement, now);
                if let Some(blocks) = &mut chains.blocks {
                    blocks.shown(&chains.headers, peer, &id);
                }
            }
            let is_used = match &mut chains.blocks {
                Some(blocks) if is_push && matches!(verdict, Verdict::Keep) => {
                    let is_used = blocks.pushed(&chains.headers, peer, id, now);
                    // Also if this node cannot read its headers. An honest peer does not run out.
                    if !is_used {
                        verdict = Verdict::Charge;
                    }
                    is_used
                }
                Some(blocks) if !is_push => {
                    let is_missing = blocks.is_missing(&chains.headers, &id);
                    let is_used = is_missing && blocks.is_owed(peer, &id);
                    if !is_used {
                        blocks.answered(peer, &id, now);
                    }
                    is_used
                }
                _ => false,
            };
            let work = chains.headers.tree().work(&id);
            work.filter(|_| is_used)
        };
        if let Some(work) = work {
            let partial = Partial::new(peer, id, is_push, work, block);
            let gone = lock(&self.relay).partials.add(partial);
            self.dropped(gone);
            self.start(Job::Rebuild(peer, id));
        }
        self.send(network, out);
        self.go_on(network);
        verdict
    }

    /// A peer sent the transactions that a compact block lacked.
    fn transactions(&self, peer: PeerId, answer: &BlockTxn) {
        let gone = lock(&self.relay).partials.answer(peer, answer);
        if let Some(gone) = gone {
            self.dropped(gone);
            self.start(Job::Rebuild(peer, answer.block_id));
        } else if let Some(blocks) = &mut self.chains().blocks {
            // Somebody else was faster.
            blocks.answered(peer, &answer.block_id, self.now());
        }
    }

    /// These blocks had no place (G8).
    fn dropped(&self, gone: Vec<Partial>) {
        if let Some(blocks) = &mut self.chains().blocks {
            gone.iter().for_each(|b| blocks.unsent(b.peer, &[b.id]));
        }
    }

    fn start(&self, job: Job) {
        if let Some(jobs) = &self.jobs {
            let _ = jobs.send(job);
        }
    }

    /// Takes the next step with a compact block. Runs on the thread that adds blocks, because it
    /// takes as much memory as a full block, and the message that led to it still holds some of G5.
    fn rebuild(&self, network: &Network<Self>, peer: PeerId, id: Hash32) {
        let partial = lock(&self.relay).partials.take(peer, &id);
        let Some(mut partial) = partial else {
            // The block has come from elsewhere, or there was no place. No answer is outstanding.
            if let Some(blocks) = &mut self.chains().blocks {
                blocks.unsent(peer, &[id]);
            }
            return;
        };
        if let (false, Some(pool)) = (partial.is_asked, self.pool()) {
            partial.fill(self.hash, pool);
        }
        let missing = partial.missing();
        if !missing.is_empty() && !partial.is_asked {
            partial.is_asked = true;
            // The answer may come at once.
            let gone = lock(&self.relay).partials.put_back(partial);
            self.dropped(gone);
            let request = GetBlockTxn {
                block_id: id,
                indexes: missing,
            };
            if network.send(peer, &Message::GetBlockTxn(request)).is_err() {
                lock(&self.relay).partials.remove(peer, &id);
                if let Some(blocks) = &mut self.chains().blocks {
                    blocks.unsent(peer, &[id]);
                }
            }
            return self.go_on(network);
        }
        let is_push = partial.is_push;
        let bytes = partial.block();
        drop(partial);
        lock(&self.relay).partials.done();
        let bytes = bytes.filter(|bytes| read_block(&self.hash, bytes).is_ok());
        let bytes = {
            let chains = &mut *self.chains();
            let Some(blocks) = &mut chains.blocks else {
                return;
            };
            match &bytes {
                Some(_) => blocks.answered(peer, &id, self.now()),
                None => blocks.not_rebuilt(peer, id, self.now()),
            }
            // Another peer may have been faster.
            bytes.filter(|_| blocks.wants(&chains.headers, peer, &id))
        };
        if let Some(bytes) = bytes {
            self.arrived(network, peer, id, bytes, is_push);
        }
        self.go_on(network);
    }

    /// The answer to a request for a compact block. Another block comes in full.
    fn compact_answer(&self, peer: PeerId, id: &Hash32) -> Option<Answer> {
        if !self.chains().headers.tree().is_active(id) {
            return None;
        }
        let block = lock(&self.relay).recent.get(id).cloned()?;
        let message = Message::CmpctBlock(block.compact().clone());
        let payload = message.encode_payload().ok()?;
        let length = payload.len();
        if length > MAX_QUEUED_BYTES {
            return None;
        }
        let charge = self.charge(peer, length as u64, Some(id))?;
        Some(Answer::Stored {
            kind: Kind::CmpctBlock,
            length: length as u32,
            source: Box::new(Bytes { payload, charge }),
        })
    }

    /// The answer to a request for some transactions of a block.
    fn transactions_answer(&self, peer: PeerId, request: &GetBlockTxn) -> Answer {
        let id = &request.block_id;
        let Some(block) = lock(&self.relay).recent.get(id).cloned() else {
            return Answer::Missing;
        };
        let Some(source) = TxnAnswer::new(block, request) else {
            return Answer::Refused(Violation::WrongCount);
        };
        let length = source.length();
        let Some(charge) = self.charge(peer, u64::from(length), Some(id)) else {
            return Answer::Missing;
        };
        Answer::Stored {
            kind: Kind::BlockTxn,
            length,
            source: Box::new(Charged { source, charge }),
        }
    }

    fn failed(&self, error: &dyn std::error::Error) {
        *lock(&self.failure) = Some(error.to_string());
    }

    /// The validated chain is another one than before.
    fn tip_changed(&self) {
        let (height, timestamp) = {
            let chains = self.chains();
            let tree = chains.headers.tree();
            lock(&self.served).set_recent(&tree.last_active(RECENT_BLOCKS));
            let header = tree.header(&tree.active());
            (
                tree.active_height(),
                header.map_or(0, |h| h.timestamp.get()),
            )
        };
        self.height.store(height, Ordering::SeqCst);
        self.finder().new_block(timestamp, self.now());
        self.follow();
    }

    /// A transaction that was announced to this peer and still waits.
    fn payment_answer(&self, peer: PeerId, id: &Hash32) -> Answer {
        let Some((waiting, payments)) = self.payments() else {
            return Answer::Missing;
        };
        let Some(is_first) = lock(payments).serve(peer, id) else {
            return Answer::Missing;
        };
        let mut bytes = None;
        waiting.read(&mut |pool| bytes = pool.by_wtxid(id).map(|tx| tx.bytes.clone()));
        let Some(bytes) = bytes else {
            return Answer::Missing;
        };
        let length = bytes.len() as u32;
        let charge = match is_first {
            true => None,
            false => match self.charge(peer, length.into(), None) {
                None => return Answer::Enough,
                charge => charge,
            },
        };
        Answer::Stored {
            kind: Kind::Tx,
            length,
            source: Box::new(TxAnswer { bytes, charge }),
        }
    }

    /// The answer to a request for a block. A node gives only blocks of its validated chain.
    fn block_answer(&self, peer: PeerId, id: &Hash32) -> Option<Answer> {
        let blocks = &self.storage.as_ref()?.blocks;
        if !self.chains().headers.tree().is_active(id) {
            return None;
        }
        // To get the length, the store reads the whole block. So the longest one counts before that,
        // or a peer that may have no more could cause those reads for nothing. In the end only what
        // was sent counts.
        let charge = self.charge(peer, MAX_BLOCK_BYTES as u64, Some(id))?;
        let length = blocks.size(id).map_err(|e| self.failed(&e)).ok()??;
        Some(Answer::Stored {
            kind: Kind::Block,
            length,
            source: Box::new(BlockAnswer {
                blocks: blocks.clone(),
                id: *id,
                charge,
            }),
        })
    }

    /// Counts an answer (G25). `None` if the peer may not have it.
    fn charge(&self, peer: PeerId, bytes: u64, block: Option<&Hash32>) -> Option<Charge> {
        Charge::new(&self.served, peer, bytes, block, self.clock.now())
    }

    // ------------------------------------------------------------ hidden blocks

    /// Looks at what the temporary peer has shown, and drops it or a peer that hid blocks.
    fn check(&self, network: &Network<Self>) {
        let (peer, missing) = {
            let finder = self.finder();
            (finder.temporary(), finder.missing())
        };
        let (check, arrived) = {
            let headers = &self.chains().headers;
            let check = peer.map(|id| (id, headers.compare(id)));
            (check, missing.filter(|work| !headers.lacks(work)))
        };
        let result = self.finder().checked(check, arrived, self.now());
        if let Some(peer) = result.keep {
            network.keep(peer);
            self.with_relay(|relay, pool, now| relay.keep(peer, pool, now));
            let _ = network.send(peer, &Message::GetAddr);
            let out = self.chains().headers.keep(peer, self.now());
            self.send(network, out);
        }
        for peer in result.leave {
            network.disconnect(peer);
        }
    }
}

impl<R: HeaderRules> Handler for Joined<R> {
    fn height(&self) -> u64 {
        self.height.load(Ordering::SeqCst)
    }

    fn connected(&self, peer: Peer<'_>) {
        let ask = {
            let mut finder = self.finder();
            let (address, kind) = (peer.address, peer.outbound);
            finder.connected(peer.id, address, kind, peer.hello, self.now());
            finder.wants_getaddr(peer.id)
        };
        let (ip, kind) = (peer.address.ip(), peer.outbound);
        if kind.is_none() {
            lock(&self.served).connected(peer.id, ip);
        }
        let out = {
            let chains = &mut *self.chains();
            if let Some(blocks) = &mut chains.blocks {
                let (services, height) = (peer.hello.services, peer.hello.height);
                blocks.connected(peer.id, kind.is_some(), services, height, self.now());
            }
            chains.headers.connected(peer.id, kind, ip, self.now())
        };
        let has_all = kind != Some(Outbound::BlockOnly);
        let new = relay::NewPeer {
            id: peer.id,
            outbound: kind.is_some(),
            ip,
            takes: has_all && peer.hello.flags & WANTS_TRANSACTIONS != 0,
            gives: has_all,
            is_temporary: kind == Some(Outbound::Temporary),
            budgets: peer.budgets.clone(),
        };
        self.with_relay(|relay, _, now| relay.connected(new, now));
        if let Some(network) = self.network() {
            if ask {
                let _ = network.send(peer.id, &Message::GetAddr);
            }
            self.send(&network, out);
        }
    }

    fn message(&self, peer: PeerId, message: Message, received: Received) -> Verdict {
        let headers = match message {
            Message::Headers(headers) => headers,
            Message::Block(block) => {
                let network = self.network();
                return network.map_or(Verdict::Keep, |n| self.block(&n, peer, block));
            }
            Message::NotFound(NotFound::Blocks(ids)) => {
                {
                    let chains = &mut *self.chains();
                    if let Some(blocks) = &mut chains.blocks {
                        blocks.not_found(&chains.headers, peer, &ids, self.now());
                    }
                }
                if let Some(network) = self.network() {
                    self.go_on(&network);
                }
                return Verdict::Keep;
            }
            Message::CmpctBlock(block) => {
                let is_push = received == Received::Push;
                let network = self.network();
                return network.map_or(Verdict::Keep, |n| self.compact(&n, peer, block, is_push));
            }
            Message::BlockTxn(answer) => {
                self.transactions(peer, &answer);
                return Verdict::Keep;
            }
            Message::NotFound(NotFound::BlockTxn(id)) => {
                let is_known = lock(&self.relay).partials.remove(peer, &id).is_some();
                if let Some(blocks) = &mut self.chains().blocks {
                    if is_known {
                        blocks.not_rebuilt(peer, id, self.now());
                    } else {
                        blocks.unsent(peer, &[id]);
                    }
                }
                if let Some(network) = self.network() {
                    self.go_on(&network);
                }
                return Verdict::Keep;
            }
            Message::SetRelay(on) => {
                let wants = &mut lock(&self.relay).wants;
                if on {
                    wants.insert(peer);
                } else {
                    wants.remove(&peer);
                }
                return Verdict::Keep;
            }
            Message::TxInv(ids) => {
                self.with_relay(|relay, pool, now| relay.announced(peer, &ids, pool, now));
                return Verdict::Keep;
            }
            Message::Tx(tx) => {
                self.with_relay(|relay, pool, now| relay.arrived(peer, &tx, pool, now));
                self.send_check();
                return Verdict::Keep;
            }
            Message::NotFound(NotFound::Transactions(ids)) => {
                self.with_relay(|relay, pool, now| relay.not_found(peer, &ids, pool, now));
                return Verdict::Keep;
            }
            Message::FeeFilter(rate) => {
                self.with_relay(|relay, _, _| relay.filter(peer, rate));
                return Verdict::Keep;
            }
            // Requests and the like do not come here.
            _ => return Verdict::Keep,
        };
        let last = headers.headers.last().map(|h| block_id(&self.hash, h));
        let (verdict, out, has_told_all) = {
            let chains = &mut *self.chains();
            let (verdict, out) = chains.headers.headers(peer, headers, self.now());
            if let (Some(blocks), Some(last)) = (&mut chains.blocks, last) {
                blocks.shown(&chains.headers, peer, &last);
            }
            (verdict, out, chains.headers.has_told_all(peer))
        };
        if has_told_all && !matches!(verdict, Verdict::Disconnect) {
            self.finder().heard(peer, self.now());
        }
        if let Some(network) = self.network() {
            self.send(&network, out);
            self.go_on(&network);
            // Others must not cause this work.
            if self.finder().temporary() == Some(peer) {
                self.check(&network);
            }
        }
        verdict
    }

    fn addresses(&self, peer: PeerId, entries: Vec<AddrEntry>, received: usize) {
        let now = self.now();
        let pass_on = self.finder().addresses(peer, &entries, received, now);
        if let Some(network) = self.network() {
            self.send_addresses(&network, pass_on);
        }
    }

    fn answer(&self, peer: PeerId, wanted: &Wanted) -> Answer {
        match wanted {
            Wanted::Addresses => {
                let entries = self.finder().getaddr_answer(self.now());
                let Ok(payload) = Message::Addr(entries).encode_payload() else {
                    return Answer::Missing;
                };
                let length = payload.len();
                let Some(charge) = self.charge(peer, length as u64, None) else {
                    return Answer::Enough;
                };
                Answer::Stored {
                    kind: Kind::Addr,
                    length: length as u32,
                    source: Box::new(Bytes { payload, charge }),
                }
            }
            Wanted::Headers(request) => {
                let Some(ids) = self.chains().headers.answer(peer, request) else {
                    return Answer::Refused(Violation::UnknownLocator);
                };
                let length = COUNT_BYTES + ids.len() * HEADER_BYTES;
                let Some(charge) = self.charge(peer, length as u64, None) else {
                    return Answer::Enough;
                };
                Answer::Stored {
                    kind: Kind::Headers,
                    length: length as u32,
                    source: Box::new(HeadersAnswer {
                        chains: self.chains.clone(),
                        request_id: request.request_id,
                        ids,
                        charge,
                    }),
                }
            }
            Wanted::Block(id) => self.block_answer(peer, id).unwrap_or(Answer::Missing),
            // A full block is a right answer too.
            Wanted::Compact(id) => {
                let answer = self.compact_answer(peer, id);
                let answer = answer.or_else(|| self.block_answer(peer, id));
                answer.unwrap_or(Answer::Missing)
            }
            Wanted::BlockTxn(request) => self.transactions_answer(peer, request),
            Wanted::Tx(id) => self.payment_answer(peer, id),
            _ => Answer::Missing,
        }
    }

    fn closed(&self, peer: PeerId, why: &Closed) {
        lock(&self.served).closed(peer);
        lock(&self.relay).wants.remove(&peer);
        self.with_relay(|relay, pool, now| relay.closed(peer, pool, now));
        let out = {
            let chains = &mut *self.chains();
            if let Some(blocks) = &mut chains.blocks {
                blocks.closed(peer);
            }
            chains.headers.closed(peer, self.now())
        };
        if let Some(network) = self.network() {
            self.send(&network, out);
            self.go_on(&network);
        }
        let mut finder = self.finder();
        if matches!(why, Closed::Violation(Violation::SelfConnection)) {
            if let Some(own) = finder.address(peer) {
                finder.connected_to_self(own);
            }
        }
        if matches!(why, Closed::Unreachable(_)) {
            finder.unreachable(peer);
        }
        finder.closed(peer, self.now());
    }

    fn evict(&self, newcomer: &InboundPeer, peers: &[InboundPeer]) -> Option<PeerId> {
        evict_inbound(newcomer, peers)
    }

    fn tick(&self) {
        let Some(network) = self.network() else {
            return;
        };
        let now = self.now();
        let own = {
            let mut finder = self.finder();
            // `closed` can come before `connect` returns. It then waits for this lock, so the
            // finder knows the ID first.
            finder.dial(now, |address, kind| network.connect(address, kind));
            finder.announcements(now)
        };
        self.send_addresses(&network, own);
        let out = self.chains().headers.tick(now);
        self.send(&network, out);
        self.go_on(&network);
        self.with_relay(|relay, pool, now| relay.go_on(pool, now));
        // One may have waited for a budget.
        self.send_check();
        self.check(&network);
    }
}

#[cfg(test)]
mod tests {
    use super::super::finder;
    use super::super::header_store::HeaderStore;
    use super::super::headers::{ChainEnd, HeaderTree};
    use super::super::message::GetHeaders;
    use super::super::peers::Group;
    use super::super::served;
    use super::super::storage::{Blocks, Bodies};
    use super::*;
    use crate::chain::BlockLink;
    use core_types::chainwork::ChainWork;
    use core_types::codec::*;
    use std::net::Ipv4Addr;
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    /// No header is valid.
    struct NoRules;

    impl HeaderRules for NoRules {
        fn chain_work(&self, _: &ChainEnd, _: &BlockHeader) -> Option<ChainWork> {
            None
        }
        fn outworks(&self, _: &ChainWork, _: &ChainWork) -> bool {
            false
        }
        fn threshold(&self, _: &ChainEnd) -> ChainWork {
            ChainWork::ZERO
        }
        fn height_bound(&self, _: &BlockLink, _: u64) -> u64 {
            u64::MAX
        }
    }

    /// Every header is valid and adds 1 to the work.
    struct AnyHeader;

    impl HeaderRules for AnyHeader {
        fn chain_work(&self, parent: &ChainEnd, _: &BlockHeader) -> Option<ChainWork> {
            Some(ChainWork([parent.work.0[0] + 1, 0, 0, 0, 0, 0]))
        }
        fn outworks(&self, a: &ChainWork, b: &ChainWork) -> bool {
            a > b
        }
        fn threshold(&self, _: &ChainEnd) -> ChainWork {
            ChainWork::ZERO
        }
        fn height_bound(&self, _: &BlockLink, _: u64) -> u64 {
            u64::MAX
        }
    }

    fn joined() -> Arc<Joined<NoRules>> {
        joined_with(NoRules, Clock::Manual(Arc::default()), |_, _| [0; 32])
    }

    fn joined_with<R: HeaderRules>(rules: R, clock: Clock, hash: Hash) -> Arc<Joined<R>> {
        let now = Now::read(&clock);
        let finder = Finder::new(finder::Config::default(), hash, [0; 32], now);
        let genesis = BlockHeader {
            nonce: [0; 32],
            prev_hash: [0; 32],
            tx_merkle_root: [0; 32],
            witness_commitment_root: [0; 32],
            timestamp: Timestamp::new(1_800_000_000).unwrap(),
            n_bits: NBits::new(0x2010_0000).unwrap(),
        };
        let store = HeaderStore::in_memory().unwrap();
        let tree = HeaderTree::open(store, genesis, hash).unwrap();
        let headers = HeaderSync::new(tree, rules, hash, now);
        Arc::new(Joined {
            network: OnceLock::new(),
            clock,
            height: AtomicU64::new(7),
            finder: Mutex::new(finder),
            chains: Arc::new(Mutex::new(Chains {
                headers,
                blocks: None,
            })),
            hash,
            storage: None,
            jobs: None,
            adding: Mutex::new(()),
            served: Arc::new(Mutex::new(Served::new(now.mono))),
            relay: Mutex::default(),
            random: RandomState::new(),
            counter: AtomicU64::new(0),
            payments: None,
            check_waits: AtomicBool::new(false),
            failure: Mutex::new(None),
        })
    }

    /// A block waits for one check at most, however many transactions have come before it.
    #[test]
    fn a_block_does_not_wait_for_many_checks() {
        let (jobs, todo) = mpsc::channel();
        let mut joined = joined();
        let inner = Arc::get_mut(&mut joined).unwrap();
        inner.jobs = Some(jobs);
        let new = relay::Relay::new(|_, _| [0; 32], [0; 32], inner.now());
        inner.payments = Some(Mutex::new(new));
        for _ in 0..3 {
            for _ in 0..100 {
                joined.send_check();
            }
            assert_eq!(todo.try_iter().count(), 1);
            joined.check_payment();
        }
    }

    /// The network calls these two while its table or the finder is locked, so one that waits for
    /// the finder could stop the node for good.
    #[test]
    fn height_and_evict_do_not_wait_for_the_finder() {
        let joined = joined();
        let _locked = (joined.finder(), joined.chains());
        let (tell, told) = mpsc::channel();
        let other = joined.clone();
        let newcomer = InboundPeer {
            id: PeerId(0),
            group: Group::V4([0; 2]),
            crowding: 1,
            arrived: Duration::ZERO,
            connected: Duration::ZERO,
            lowest_ping: None,
            last_block: None,
            last_tx: None,
        };
        thread::spawn(move || tell.send((other.height(), other.evict(&newcomer, &[]))));
        assert_eq!(told.recv_timeout(Duration::from_secs(20)), Ok((7, None)));
    }

    /// A `getheaders` that cannot be sent leaves the place of its sync to another peer.
    #[test]
    fn a_request_that_cannot_be_sent() {
        let Some(joined) = Arc::into_inner(joined()) else {
            panic!()
        };
        let config = Config {
            genesis_id: [0; 32],
            services: 0,
            agent: String::new(),
            wants_transactions: false,
        };
        let clock = Clock::Manual(Arc::default());
        let network = Network::new(config, joined, |_, _| [0; 32], clock).unwrap();
        let joined = network.handler();
        let ip = Ipv4Addr::new(20, 0, 0, 1).into();
        let out =
            joined
                .chains()
                .headers
                .connected(PeerId(1), Some(Outbound::Full), ip, joined.now());
        assert_eq!((out.len(), joined.chains().headers.syncs()), (1, 1));
        // The network does not have this peer any more.
        joined.send(&network, out);
        assert_eq!(joined.chains().headers.syncs(), 0);
    }

    /// A block with only a coinbase. Each `salt` gives another one.
    fn small_block(prev_hash: Hash32, salt: u8) -> Block {
        let empty = || BoundedVec::new(vec![]).unwrap();
        let coinbase = Coinbase::new(1, empty(), BoundedVec::new(vec![]).unwrap()).unwrap();
        let witnesses = BoundedVec::new(vec![]).unwrap();
        let coinbase = Transaction::new(BaseTx::Coinbase(coinbase), witnesses).unwrap();
        Block {
            header: BlockHeader {
                nonce: [salt; 32],
                prev_hash,
                tx_merkle_root: [0; 32],
                witness_commitment_root: [0; 32],
                timestamp: Timestamp::new(1_800_000_120).unwrap(),
                n_bits: NBits::new(0x2010_0000).unwrap(),
            },
            txs: BoundedVec::new(vec![coinbase]).unwrap(),
        }
    }

    /// Two peers push blocks to a node that has caught up. The network does not know them, and no
    /// thread rebuilds anything.
    fn with_pushes(test: impl Fn(&Network<Joined<AnyHeader>>, &dyn Fn(u64, Hash32, u8) -> bool)) {
        let clock = || Clock::Manual(Arc::new(AtomicU64::new(1_800_086_400_000_000_000)));
        let mut joined =
            Arc::into_inner(joined_with(AnyHeader, clock(), crate::rules::sha3)).unwrap();
        let now = joined.now();
        let mut blocks = BlockSync::new(Arc::default(), now);
        {
            let chains = &mut *lock(&joined.chains);
            let mut out = Out::new();
            for n in [1, 2] {
                let ip = Ipv4Addr::new(20, n, 0, 1).into();
                let id = PeerId(n.into());
                out.extend(chains.headers.connected(id, Some(Outbound::Full), ip, now));
                blocks.connected(id, true, 0, 0, now);
            }
            // They have no headers but the first.
            while let Some((id, message)) = out.pop() {
                if let Message::GetHeaders(request) = message {
                    let nothing = Headers {
                        request_id: request.request_id,
                        headers: vec![],
                    };
                    out.extend(chains.headers.headers(id, nothing, now).1);
                }
            }
            blocks.go_on(&mut chains.headers, now);
            assert!(blocks.is_synced());
            chains.blocks = Some(blocks);
        }
        joined.jobs = None;
        let config = Config {
            genesis_id: [0; 32],
            services: 0,
            agent: String::new(),
            wants_transactions: false,
        };
        let network = Network::new(config, joined, crate::rules::sha3, clock()).unwrap();
        // Whether the push was free.
        let push = |peer: u64, prev_hash: Hash32, salt: u8| {
            let block = small_block(prev_hash, salt);
            let compact = CmpctBlock {
                header: block.header,
                nonce: 0,
                full: vec![(0, block.txs.as_slice()[0].clone())],
                short_ids: vec![[salt; 6]],
            };
            let joined = network.handler();
            match joined.compact(&network, PeerId(peer), compact, true) {
                Verdict::Keep => true,
                Verdict::Charge => false,
                Verdict::Disconnect => panic!("{peer}, {salt}"),
            }
        };
        test(&network, &push);
    }

    fn id_of(prev_hash: Hash32, salt: u8) -> Hash32 {
        block_id(&crate::rules::sha3, &small_block(prev_hash, salt).header)
    }

    /// A push costs the peer nothing only if the node uses it (§11).
    #[test]
    fn useless_pushes_are_charged() {
        with_pushes(|network, push| {
            let joined = network.handler();
            let genesis = joined.chains().headers.tree().genesis().id;
            assert!(push(1, genesis, 1));
            assert!(!push(1, genesis, 1), "the same again");
            // Each has another unknown parent.
            for n in 0..20 {
                assert!(!push(1, [n; 32], 2), "{n}");
            }
            // An honest peer may push a block that this node has already found invalid (§8.2).
            assert!(push(1, genesis, 3));
            let id = id_of(genesis, 3);
            assert!(joined.chains().headers.mark_invalid(id, []).contains(&id));
            assert!(!push(2, genesis, 3));
            // Also after the disk of the headers has failed, or a peer could send without limit.
            joined.chains().headers.close();
            assert!(!push(2, genesis, 4));
            assert!(joined.chains().headers.failure().is_some());
        });
    }

    /// G8: the oldest of 17 has no place, so nobody owes it any more.
    #[test]
    fn a_partial_block_without_a_place() {
        with_pushes(|network, push| {
            let joined = network.handler();
            let genesis = joined.chains().headers.tree().genesis().id;
            let peer = |salt: u8| u64::from(salt % 2) + 1;
            let owed = || {
                let chains = joined.chains();
                let blocks = chains.blocks.as_ref().unwrap();
                let is_owed = |s: &u8| blocks.is_owed(PeerId(peer(*s)), &id_of(genesis, *s));
                (0..17).filter(is_owed).collect::<Vec<u8>>()
            };
            assert!((0..16).all(|salt| push(peer(salt), genesis, salt)));
            assert_eq!(owed(), (0..16).collect::<Vec<_>>());
            assert!(push(peer(16), genesis, 16));
            assert_eq!(owed(), (1..17).collect::<Vec<_>>());
        });
    }

    /// A node that has a block of 200 bytes for every ID.
    fn with_one_block(name: &str) -> Joined<NoRules> {
        with_counted_reads(name).0
    }

    /// The same, and how often the store had to read a whole block for its length.
    fn with_counted_reads(name: &str) -> (Joined<NoRules>, Arc<AtomicU64>) {
        struct OneBlock(Arc<AtomicU64>);
        impl Blocks for OneBlock {
            fn add(&self, _: &Hash32, _: &[u8], _: bool) -> Result<Outcome, StoreError> {
                Err(StoreError::NeedsReopen)
            }
            fn size(&self, _: &Hash32) -> Result<Option<u32>, StoreError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(Some(200))
            }
            fn read_part(&self, _: &Hash32, _: u64, _: &mut [u8]) -> Result<(), StoreError> {
                Ok(())
            }
        }
        let reads = Arc::new(AtomicU64::new(0));
        let mut joined = Arc::into_inner(joined()).unwrap();
        let dir = std::env::temp_dir().join(format!("pqr-{name}-{}", std::process::id()));
        joined.storage = Some(Storage {
            blocks: Arc::new(OneBlock(reads.clone())),
            bodies: Bodies::open(&dir).unwrap(),
            pool: None,
            waiting: None,
        });
        std::fs::remove_dir(&dir).unwrap();
        (joined, reads)
    }

    /// G25: the node reads no block for a peer that may not have it. After its last block, such a
    /// peer has a little left that no other block fits in.
    #[test]
    fn no_read_for_a_peer_that_has_had_enough() {
        const MOST: u64 = 2_097_152;
        let (joined, reads) = with_counted_reads("reads");
        let genesis = joined.chains().headers.tree().genesis().id;
        let has_had = |n: u8, bytes: u64| {
            let id = PeerId(n.into());
            lock(&joined.served).connected(id, Ipv4Addr::new(20, n, 0, 1).into());
            let mut charge = joined.charge(id, bytes, None).unwrap();
            charge.sent = bytes;
            id
        };
        let enough = has_had(1, served::GROUP_SHARE - MOST + 1);
        let nearly = has_had(2, served::GROUP_SHARE - MOST);
        has_had(3, served::SHARED_FROM);
        let gets = |id| {
            matches!(
                joined.answer(id, &Wanted::Block(genesis)),
                Answer::Stored { .. }
            )
        };
        for _ in 0..40 {
            assert!(!gets(enough));
        }
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        assert!(gets(nearly));
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        // The first copy of a recent block does not count.
        lock(&joined.served).set_recent(&[genesis]);
        assert!(gets(enough));
    }

    /// G25: nothing counts if the store lacks the block, or cannot read it before or while it is
    /// sent.
    #[test]
    fn a_failed_read_does_not_count() {
        type Size = fn() -> Result<Option<u32>, StoreError>;
        struct Failing(Size);
        impl Blocks for Failing {
            fn add(&self, _: &Hash32, _: &[u8], _: bool) -> Result<Outcome, StoreError> {
                Err(StoreError::NeedsReopen)
            }
            fn size(&self, _: &Hash32) -> Result<Option<u32>, StoreError> {
                (self.0)()
            }
            fn read_part(&self, _: &Hash32, _: u64, _: &mut [u8]) -> Result<(), StoreError> {
                Err(StoreError::NeedsReopen)
            }
        }
        let sizes: [(&str, Size); 3] = [
            ("lacks", || Ok(None)),
            ("before", || Err(StoreError::NeedsReopen)),
            ("while", || Ok(Some(200))),
        ];
        for (name, size) in sizes {
            let mut joined = with_one_block(name);
            joined.storage.as_mut().unwrap().blocks = Arc::new(Failing(size));
            let genesis = joined.chains().headers.tree().genesis().id;
            let id = PeerId(1);
            lock(&joined.served).connected(id, Ipv4Addr::new(20, 0, 0, 1).into());
            for _ in 0..3 {
                drop(joined.answer(id, &Wanted::Block(genesis)));
            }
            let mut most = joined.charge(id, served::SHARED_FROM - 1, None).unwrap();
            most.sent = served::SHARED_FROM - 1;
            drop(most);
            assert!(joined.charge(id, 1, None).is_some(), "{name}");
        }
    }

    /// G25: a peer that has had enough gets no more blocks. Asking for anything else ends its
    /// connection.
    #[test]
    fn a_peer_that_has_had_enough() {
        let joined = with_one_block("enough");
        let id = PeerId(1);
        let ip = Ipv4Addr::new(20, 0, 0, 1);
        lock(&joined.served).connected(id, ip.into());
        let genesis = joined.chains().headers.tree().genesis().id;
        let headers = Wanted::Headers(GetHeaders {
            request_id: 1,
            locator: vec![genesis],
            stop_id: [0; 32],
        });
        let answers = || {
            let blocks = [Wanted::Block(genesis), Wanted::Compact(genesis)];
            let blocks = blocks.map(|w| matches!(joined.answer(id, &w), Answer::Stored { .. }));
            let is_over = |w| matches!(joined.answer(id, w), Answer::Enough);
            (blocks, [&headers, &Wanted::Addresses].map(is_over))
        };
        assert_eq!(answers(), ([true; 2], [false; 2]));
        let mut all = joined.charge(id, served::SHARED_FROM, None).unwrap();
        all.sent = served::SHARED_FROM;
        drop(all);
        assert_eq!(answers(), ([false; 2], [true; 2]));
        // A block that is not on the validated chain is missing for everybody.
        let other = joined.answer(id, &Wanted::Block([9; 32]));
        assert!(matches!(other, Answer::Missing));
    }

    /// Otherwise the finder would keep places for seeds and never look for hidden blocks.
    #[test]
    fn the_first_sync_ends_for_the_finder_too() {
        let Some(joined) = Arc::into_inner(joined()) else {
            panic!()
        };
        let config = Config {
            genesis_id: [0; 32],
            services: 0,
            agent: String::new(),
            wants_transactions: false,
        };
        let clock = Clock::Manual(Arc::default());
        let network = Network::new(config, joined, |_, _| [0; 32], clock).unwrap();
        let joined = network.handler();
        let is_first = || {
            let finder = joined.finder().is_first_sync();
            (finder, joined.chains().headers.is_first_sync())
        };
        assert_eq!(is_first(), (true, true));
        joined.act(&network, Action::MayEndFirstSync);
        assert_eq!(is_first(), (false, false));
    }

    /// Without one of its threads a node looks alive and does not go on.
    #[test]
    fn a_node_without_one_of_its_threads_is_not_running() {
        let service = |adder: fn(), clock| {
            let joined = Arc::into_inner(joined()).unwrap();
            let config = Config {
                genesis_id: [0; 32],
                services: 0,
                agent: String::new(),
                wants_transactions: false,
            };
            let network = Network::new(config, joined, |_, _| [0; 32], clock).unwrap();
            Service {
                network: Arc::new(network),
                adder: Some(thread::spawn(adder)),
            }
        };
        let ends = |service: &Service<_>| {
            (0..300).any(|_| {
                thread::sleep(Duration::from_millis(10));
                !service.is_running()
            })
        };
        let works = || thread::sleep(Duration::from_secs(5));
        let fails = || panic!("a bug in the store");
        assert!(ends(&service(fails, Clock::Manual(Arc::default()))));
        // Here the thread that keeps the time ends.
        let timeless = service(works, Clock::system());
        assert!(timeless.is_running());
        timeless.network.lose_threads();
        assert!(ends(&timeless));
        // With such a clock only the one that accepts connections is left.
        let deaf = service(works, Clock::Manual(Arc::default()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = deaf.listen(listener).unwrap();
        assert!(deaf.is_running());
        deaf.network.lose_threads();
        let _wake = std::net::TcpStream::connect(address).unwrap();
        assert!(ends(&deaf));
    }

    /// G25 counts what was sent of each kind of answer, and nothing else.
    #[test]
    fn only_what_is_sent_counts() {
        let joined = with_one_block("sent");
        let genesis = joined.chains().headers.tree().genesis().id;
        let headers = Wanted::Headers(GetHeaders {
            request_id: 1,
            locator: vec![genesis],
            stop_id: [0; 32],
        });
        let bytes = small_block([0; 32], 1).encode();
        let recent = Recent::new(joined.hash, genesis, bytes, 0).unwrap();
        lock(&joined.relay).recent.add(recent);
        let transactions = Wanted::BlockTxn(GetBlockTxn {
            block_id: genesis,
            indexes: vec![0],
        });
        let kinds = [
            headers,
            Wanted::Addresses,
            Wanted::Block(genesis),
            Wanted::Compact(genesis),
            transactions,
        ];
        for (n, wanted) in kinds.iter().enumerate() {
            *lock(&joined.served) = Served::new(Duration::ZERO);
            let id = PeerId(n as u64);
            let ip = Ipv4Addr::new(20, 0, 0, 1);
            lock(&joined.served).connected(id, ip.into());
            let mut most = joined.charge(id, served::SHARED_FROM - 1, None).unwrap();
            most.sent = served::SHARED_FROM - 1;
            drop(most);
            // One byte is left, and then the group is over its share.
            for (sent, is_more) in [(0, true), (0, true), (1, true), (0, false)] {
                match joined.answer(id, wanted) {
                    Answer::Stored { mut source, .. } if is_more => source.sent(sent),
                    Answer::Enough | Answer::Missing if !is_more => {}
                    _ => panic!("{n}, {sent}"),
                }
            }
        }
    }

    /// An attempt can fail before [`Network::connect`] has returned its ID.
    #[test]
    fn an_end_before_the_id_is_known() {
        let joined = joined();
        let id = PeerId(1);
        let mut finder = joined.finder();
        let other = joined.clone();
        let end = thread::spawn(move || other.closed(id, &Closed::Here));
        thread::sleep(Duration::from_millis(50));
        let address = SocketAddr::from((Ipv4Addr::new(20, 0, 0, 1), 1));
        let hello = super::super::message::Hello {
            max_version: 1,
            min_version: 1,
            genesis_id: [0; 32],
            services: 0,
            nonce: 0,
            height: 0,
            flags: 0,
            agent: String::new(),
        };
        finder.connected(id, address, None, &hello, joined.now());
        drop(finder);
        end.join().unwrap();
        assert_eq!(joined.finder().address(id), None);
    }
}
