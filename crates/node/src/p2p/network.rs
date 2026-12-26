//! The connections of a node: sockets, threads and the limits that all peers share
//! (`docs/p2p-wire.md` §11, G1 to G5).
//!
//! Each connection has a thread that reads and one that writes. The state of a connection is behind
//! a lock that neither holds while it waits for the socket, for memory or for the [`Handler`]. One
//! more thread checks the time limits once a second and closes the sockets of late peers, which
//! wakes their threads. So a limit acts up to a second late, never early.

use super::budget::{Budgets, Ledger};
use super::connection::{Closed, Connection, Event, Hold, Next, Wanted, HANDSHAKE_TIME};
use super::frame::{encode, magic, FrameHeader, HeaderWriter, HEADER_BYTES};
use super::handshake::Side;
use super::memory::Memory;
use super::message::{
    AddrEntry, Hello, Kind, Message, NotFound, MAX_AGENT_BYTES, VERSION, WANTS_TRANSACTIONS,
};
use super::peers::{most_served, Group, InboundPeer, Newcomer, Outbound, PeerId};
use super::session::{CannotSend, Received};
use super::Violation;
use core_types::codec::{block_id, BlockHeader, Reader, Wire, HEADER_BYTES as BLOCK_HEADER_BYTES};
use core_types::Hash32;
use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

/// Inbound connections that finished the handshake (G1).
pub const MAX_INBOUND: usize = 112;
/// Inbound connections that have not finished the handshake (G3).
pub const MAX_HANDSHAKES: usize = 32;
/// A large answer is read and sent in parts of this size (C19).
pub const PART_BYTES: usize = 65_536;

/// Inbound connections in any state, those that are closing included (G31). Above it, new ones are
/// refused.
pub const MAX_INBOUND_LIVE: usize = MAX_INBOUND + 2 * MAX_HANDSHAKES;

const TICK: Duration = Duration::from_secs(1);

/// `SHA3-256(tag ‖ data)`.
pub type Hash = fn(u8, &[u8]) -> Hash32;

/// The clock of a node: monotonic for durations, and Unix time for what goes into messages.
#[derive(Debug, Clone)]
pub enum Clock {
    System(Instant),
    /// Nanoseconds that a test sets, for both readings. Time limits then act only in
    /// [`Network::tick`].
    Manual(Arc<AtomicU64>),
}

impl Clock {
    pub fn system() -> Self {
        Clock::System(Instant::now())
    }

    pub fn now(&self) -> Duration {
        match self {
            Clock::System(start) => start.elapsed(),
            Clock::Manual(nanoseconds) => Duration::from_nanos(nanoseconds.load(Ordering::SeqCst)),
        }
    }

    /// Unix seconds. The operator can set them wrong, or move them while the node runs.
    pub fn unix(&self) -> u64 {
        match self {
            Clock::System(_) => {
                let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
                since.map_or(0, |time| time.as_secs())
            }
            Clock::Manual(_) => self.now().as_secs(),
        }
    }
}

/// What this node says about itself in each `hello`.
#[derive(Debug, Clone)]
pub struct Config {
    pub genesis_id: Hash32,
    pub services: u64,
    /// At most 64 bytes of printable ASCII.
    pub agent: String,
    /// Whether peers shall announce transactions. Never asked of block-only peers.
    pub wants_transactions: bool,
}

/// A peer after its handshake.
#[derive(Debug, Clone, Copy)]
pub struct Peer<'a> {
    pub id: PeerId,
    /// `None` for an inbound peer.
    pub outbound: Option<Outbound>,
    pub address: SocketAddr,
    pub hello: &'a Hello,
    /// What it may still send and cost. All inbound connections of one address share it.
    pub budgets: &'a Arc<Mutex<Budgets>>,
}

/// What the node thinks of a message, once it has looked at it.
#[derive(Debug)]
pub enum Verdict {
    Keep,
    /// It was of no use: a push of a block the node already has, for example. It counts as data
    /// nobody asked for (C6, C7).
    Charge,
    Disconnect,
}

/// A payload that is read in parts, so that it is never in memory as a whole.
pub trait Source: Send {
    /// Fills `part` with the bytes from `offset` on.
    fn read_at(&mut self, offset: u64, part: &mut [u8]) -> io::Result<()>;

    /// The answer has ended, also if it was cut short, and this much of the payload was sent.
    fn sent(&mut self, _bytes: u64) {}
}

/// The answer to a request.
pub enum Answer {
    /// One message of at most [`super::connection::MAX_QUEUED_BYTES`].
    Message(Message),
    /// The payload of a longer one.
    Stored {
        kind: Kind,
        length: u32,
        source: Box<dyn Source>,
    },
    /// This node does not have it. Sends `notfound`, or nothing where the protocol has no such
    /// answer.
    Missing,
    /// The request breaks a rule, so the connection ends.
    Refused(Violation),
    /// The peer has had enough (G25), so the connection ends.
    Enough,
}

/// The rest of the node, which decides what messages mean.
///
/// The calls come from the threads of the connections, many at a time. No call may wait for a peer.
/// While [`Handler::message`] runs, the node reads nothing more from that peer and the message
/// occupies memory that all peers share, so long work must happen elsewhere, with a budget of its
/// own.
pub trait Handler: Send + Sync + 'static {
    /// Height of the best chain, for the next `hello`.
    fn height(&self) -> u64;

    /// A handshake has ended.
    fn connected(&self, peer: Peer<'_>);

    /// An answer, a push, an announcement or a setting. Requests, `ping`, `pong` and `addr` do not
    /// come here.
    fn message(&self, peer: PeerId, message: Message, received: Received) -> Verdict;

    /// The entries of an `addr` that C8 allows, and how many the message had.
    fn addresses(&self, peer: PeerId, entries: Vec<AddrEntry>, received: usize);

    /// The answer to a request. It is asked for when the peer has read all earlier answers.
    fn answer(&self, peer: PeerId, wanted: &Wanted) -> Answer;

    /// The end of a connection. Comes exactly once for each ID that [`Network::connect`] returned
    /// or [`Handler::connected`] got, and is the last call for it.
    fn closed(&self, peer: PeerId, why: &Closed);

    /// Which of these inbound peers makes room for a new one (§10.1), or `None` to refuse the new
    /// one. It must not call the [`Network`].
    fn evict(&self, newcomer: &InboundPeer, peers: &[InboundPeer]) -> Option<PeerId>;

    /// Comes after each check of the time limits: once a second, or in [`Network::tick`]. The next
    /// check waits for it.
    fn tick(&self) {}
}

/// The connections of one node. Dropping it closes them all.
pub struct Network<H: Handler> {
    shared: Arc<Shared<H>>,
    /// The threads that serve all connections. Each runs until the network stops.
    threads: Mutex<Vec<thread::JoinHandle<()>>>,
}

struct Shared<H> {
    config: Config,
    handler: H,
    hash: Hash,
    clock: Clock,
    memory: Memory,
    at_tip: AtomicBool,
    received: Arc<AtomicU64>,
    table: Mutex<Table>,
    random: RandomState,
    counter: AtomicU64,
}

#[derive(Default)]
struct Table {
    stopping: bool,
    links: BTreeMap<PeerId, Arc<Link>>,
    ledger: Ledger,
    listeners: Vec<SocketAddr>,
}

/// One connection, as both of its threads and the network see it.
struct Link {
    id: PeerId,
    budgets: Arc<Mutex<Budgets>>,
    /// `None` for an inbound peer.
    outbound: Option<Outbound>,
    /// Whether this temporary connection has become a full one.
    kept: AtomicBool,
    address: SocketAddr,
    /// See [`Newcomer::crowding`].
    crowding: u64,
    nonce: u64,
    opened: Duration,
    socket: OnceLock<TcpStream>,
    state: Mutex<State>,
    /// There may be something to send, or room to read.
    changed: Condvar,
    standing: Mutex<Standing>,
}

struct State {
    connection: Connection,
    closed: Option<Closed>,
}

/// What the choice of whom to drop looks at. Its lock may be taken while the table is locked.
#[derive(Default)]
struct Standing {
    /// When the handshake ended.
    connected: Option<Duration>,
    /// It has lost its place to another peer.
    dropped: bool,
    lowest_ping: Option<Duration>,
    last_block: Option<Duration>,
    last_tx: Option<Duration>,
}

// Every lock here guards plain values that are whole between statements, so one that a panic
// poisoned is still good. Order: a memory pool,
// then the state of a link or the table, never both, then a standing or a budget.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Link {
    fn is_closed(&self) -> bool {
        lock(&self.state).closed.is_some()
    }

    /// The place of G2 that it takes.
    fn place(&self) -> Option<Outbound> {
        if self.kept.load(Ordering::SeqCst) {
            return Some(Outbound::Full);
        }
        self.outbound
    }

    fn is_unfinished(&self) -> bool {
        lock(&self.standing).connected.is_none()
    }
}

impl<H: Handler> Network<H> {
    /// Fails only if `config` cannot go into a `hello`, or no thread can be started.
    pub fn new(config: Config, handler: H, hash: Hash, clock: Clock) -> io::Result<Self> {
        let agent = config.agent.as_bytes();
        let printable = agent.iter().all(|b| (0x20..=0x7e).contains(b));
        if agent.len() > MAX_AGENT_BYTES || !printable {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "agent"));
        }
        let shared = Arc::new(Shared {
            config,
            handler,
            hash,
            clock,
            memory: Memory::new(),
            at_tip: AtomicBool::new(false),
            received: Arc::default(),
            table: Mutex::default(),
            random: RandomState::new(),
            counter: AtomicU64::new(0),
        });
        let mut threads = Vec::new();
        if let Clock::System(_) = shared.clock {
            let weak = Arc::downgrade(&shared);
            threads.push(spawn("p2p time", move || keep_time(&weak))?);
        }
        let threads = Mutex::new(threads);
        Ok(Network { shared, threads })
    }

    /// Ends the threads that serve all connections: at the next tick, or the next connection.
    #[cfg(test)]
    pub(super) fn lose_threads(&self) {
        lock(&self.shared.table).stopping = true;
    }

    /// Whether the threads that serve all connections still run. If an error in the program has
    /// ended one, nothing times out any more, or nobody can connect.
    pub fn is_running(&self) -> bool {
        !lock(&self.threads).iter().any(|t| t.is_finished())
    }

    pub fn handler(&self) -> &H {
        &self.shared.handler
    }

    /// Accepts connections until the network is dropped. Returns the address in use.
    pub fn listen(&self, listener: TcpListener) -> io::Result<SocketAddr> {
        let address = listener.local_addr()?;
        lock(&self.shared.table).listeners.push(address);
        let shared = self.shared.clone();
        let thread = spawn("p2p accept", move || accept(shared, listener))?;
        lock(&self.threads).push(thread);
        Ok(address)
    }

    /// Starts to connect, and returns at once. `None` if there is no room for another peer of this
    /// kind (G2). Otherwise [`Handler::closed`] follows, also when the attempt fails.
    pub fn connect(&self, address: SocketAddr, kind: Outbound) -> Option<PeerId> {
        let budgets = Arc::new(Mutex::new(Budgets::new(self.shared.clock.now())));
        let link = self.shared.link(address, Some(kind), budgets, 0).ok()?;
        {
            let mut table = lock(&self.shared.table);
            let same = |l: &&Arc<Link>| l.place() == Some(kind);
            if table.stopping || table.links.values().filter(same).count() >= kind.places() {
                return None;
            }
            table.links.insert(link.id, link.clone());
        }
        let (shared, id) = (self.shared.clone(), link.id);
        let spawned = spawn("p2p connect", {
            let link = link.clone();
            move || {
                let _end = End(&shared, &link);
                match TcpStream::connect_timeout(&link.address, HANDSHAKE_TIME) {
                    Ok(socket) => shared.run(&link, socket),
                    Err(e) => shared.close(&link, Closed::Unreachable(e)),
                }
            }
        });
        if spawned.is_err() {
            lock(&self.shared.table).links.remove(&id);
            return None;
        }
        Some(id)
    }

    /// Queues a request, an announcement, a push or a setting.
    pub fn send(&self, peer: PeerId, message: &Message) -> Result<(), CannotSend> {
        let link = self.link(peer).ok_or(CannotSend::Gone)?;
        let now = self.shared.clock.now();
        lock(&link.state).connection.send(message, now)?;
        link.changed.notify_all();
        Ok(())
    }

    /// Turns a temporary connection into a full one. The caller makes room for it first or right
    /// after. Until then there is one more than G2 says.
    pub fn keep(&self, peer: PeerId) {
        if let Some(link) = self.link(peer) {
            link.kept.store(true, Ordering::SeqCst);
        }
    }

    /// Ends a connection.
    pub fn disconnect(&self, peer: PeerId) {
        if let Some(link) = self.link(peer) {
            self.shared.close(&link, Closed::Here);
        }
    }

    /// Notes that a peer delivered a block, or a transaction, that the node could use.
    pub fn was_useful(&self, peer: PeerId, block: bool) {
        if let Some(link) = self.link(peer) {
            let now = Some(self.shared.clock.now());
            let mut standing = lock(&link.standing);
            if block {
                standing.last_block = now;
            } else {
                standing.last_tx = now;
            }
        }
    }

    /// Whether the node has caught up with the chain. Blocks may then use the reserve of G5.
    pub fn set_at_tip(&self, at_tip: bool) {
        self.shared.at_tip.store(at_tip, Ordering::SeqCst);
    }

    /// Counts the bytes that have arrived on all connections.
    pub fn received(&self) -> Arc<AtomicU64> {
        self.shared.received.clone()
    }

    /// Connections, unfinished ones included.
    pub fn connections(&self) -> usize {
        lock(&self.shared.table).links.len()
    }

    /// Frames that are arriving or being handled, and frames that are leaving. A test that moves
    /// the clock by hand waits for both to settle first.
    pub fn moving(&self) -> (usize, usize) {
        let links: Vec<_> = lock(&self.shared.table).links.values().cloned().collect();
        let moving = links.iter().map(|l| lock(&l.state).connection.moving());
        moving.fold((0, 0), |(a, b), (arriving, leaving)| {
            (a + usize::from(arriving), b + usize::from(leaving))
        })
    }

    /// Bytes of G4 and G5 that are free: small payloads, large payloads, decoding.
    pub fn free_memory(&self) -> [usize; 3] {
        self.shared.memory.free()
    }

    /// Checks every time limit now. With [`Clock::System`] this happens once a second by itself.
    pub fn tick(&self) {
        self.shared.tick();
    }

    fn link(&self, peer: PeerId) -> Option<Arc<Link>> {
        lock(&self.shared.table).links.get(&peer).cloned()
    }
}

impl<H: Handler> Drop for Network<H> {
    fn drop(&mut self) {
        let (links, listeners) = {
            let mut table = lock(&self.shared.table);
            table.stopping = true;
            let links: Vec<_> = table.links.values().cloned().collect();
            (links, std::mem::take(&mut table.listeners))
        };
        for link in links {
            self.shared.close(&link, Closed::Here);
        }
        for mut address in listeners {
            // A connection of its own wakes the thread that accepts, which then stops.
            if address.ip().is_unspecified() {
                address.set_ip(match address.ip() {
                    IpAddr::V4(_) => IpAddr::from([127, 0, 0, 1]),
                    IpAddr::V6(_) => IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]),
                });
            }
            let _ = TcpStream::connect_timeout(&address, TICK);
        }
    }
}

fn spawn(name: &str, run: impl FnOnce() + Send + 'static) -> io::Result<thread::JoinHandle<()>> {
    thread::Builder::new().name(name.into()).spawn(run)
}

fn keep_time<H: Handler>(shared: &Weak<Shared<H>>) {
    loop {
        thread::sleep(TICK);
        let Some(shared) = shared.upgrade() else {
            return;
        };
        if lock(&shared.table).stopping {
            return;
        }
        shared.tick();
    }
}

/// Drops the listener before `shared`, so once the handler is gone nothing listens any more.
fn accept<H: Handler>(shared: Arc<Shared<H>>, listener: TcpListener) {
    loop {
        let accepted = listener.accept();
        if lock(&shared.table).stopping {
            return;
        }
        match accepted {
            Ok((socket, address)) => shared.accepted(socket, address),
            // Out of file handles, for example. Trying again at once would only burn time.
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// Closes the connection when a thread stops for any reason, a panic of the handler included.
struct CloseOnDrop<'a, H: Handler>(&'a Shared<H>, &'a Link);

impl<H: Handler> Drop for CloseOnDrop<'_, H> {
    fn drop(&mut self) {
        // If there is a reason already, that one stays.
        self.0.close(self.1, Closed::Failure);
    }
}

/// Waits for the writer, also when the reader panics. Otherwise the writer could miss that the
/// connection has closed.
struct JoinOnDrop(Option<thread::JoinHandle<()>>);

impl Drop for JoinOnDrop {
    fn drop(&mut self) {
        // It only fails if the thread panicked, and then the connection is over as well.
        let _ = self.0.take().map(thread::JoinHandle::join);
    }
}

/// Forgets the connection when its first thread stops.
struct End<'a, H: Handler>(&'a Shared<H>, &'a Link);

impl<H: Handler> Drop for End<'_, H> {
    fn drop(&mut self) {
        self.0.end(self.1);
    }
}

impl<H: Handler> Shared<H> {
    /// Ends a connection. The first reason counts.
    fn close(&self, link: &Link, why: Closed) {
        lock(&link.state).closed.get_or_insert(why);
        if let Some(socket) = link.socket.get() {
            // It fails if the peer was faster, which is fine.
            let _ = socket.shutdown(Shutdown::Both);
        }
        link.changed.notify_all();
        // Its reader may be waiting there.
        self.memory.wake();
    }

    /// A number that peers cannot guess. Not good enough for a key.
    fn random(&self) -> u64 {
        let mut hasher = self.random.build_hasher();
        hasher.write_u64(self.counter.fetch_add(1, Ordering::Relaxed));
        hasher.finish()
    }

    fn link(
        &self,
        address: SocketAddr,
        outbound: Option<Outbound>,
        budgets: Arc<Mutex<Budgets>>,
        crowding: u64,
    ) -> Result<Arc<Link>, Closed> {
        let now = self.clock.now();
        let nonce = self.random();
        let transactions = self.config.wants_transactions && outbound != Some(Outbound::BlockOnly);
        let hello = Hello {
            max_version: VERSION,
            min_version: VERSION,
            genesis_id: self.config.genesis_id,
            services: self.config.services,
            nonce,
            height: self.handler.height(),
            flags: if transactions { WANTS_TRANSACTIONS } else { 0 },
            agent: self.config.agent.clone(),
        };
        let side = match outbound {
            Some(_) => Side::Opened,
            None => Side::Accepted,
        };
        let connection = Connection::new(side, hello, budgets.clone(), now);
        let connection = connection.map_err(|_| Closed::Failure)?;
        Ok(Arc::new(Link {
            budgets,
            id: PeerId(self.counter.fetch_add(1, Ordering::Relaxed)),
            outbound,
            kept: AtomicBool::new(false),
            address,
            crowding,
            nonce,
            opened: now,
            socket: OnceLock::new(),
            state: Mutex::new(State {
                connection,
                closed: None,
            }),
            changed: Condvar::new(),
            standing: Mutex::default(),
        }))
    }

    fn accepted(self: &Arc<Self>, socket: TcpStream, address: SocketAddr) {
        let now = self.clock.now();
        let (budgets, crowding) = {
            let ledger = &mut lock(&self.table).ledger;
            let budgets = ledger.connect(address.ip(), now);
            (budgets, ledger.crowding(address.ip(), now))
        };
        let link = match self.link(address, None, budgets, crowding) {
            Ok(link) => link,
            Err(_) => return lock(&self.table).ledger.disconnect(address.ip(), now),
        };
        let crowded = {
            let mut table = lock(&self.table);
            if table.stopping {
                return;
            }
            let live = table.links.values().filter(|l| l.outbound.is_none());
            if live.count() >= MAX_INBOUND_LIVE {
                return table.ledger.disconnect(address.ip(), now);
            }
            table.links.insert(link.id, link.clone());
            let crowded = crowded_handshake(&table.links, now);
            if crowded.as_ref().is_some_and(|l| l.id == link.id) {
                // Refused before it gets any thread, so that a flood costs little.
                table.links.remove(&link.id);
                return table.ledger.disconnect(address.ip(), now);
            }
            crowded
        };
        if let Some(old) = crowded {
            self.close(&old, Closed::NoRoom);
        }
        let shared = self.clone();
        let started = spawn("p2p read", {
            let link = link.clone();
            move || {
                let _end = End(&shared, &link);
                shared.run(&link, socket);
            }
        });
        if started.is_err() {
            self.end(&link);
        }
    }

    /// Checks the time limits of every connection.
    fn tick(&self) {
        let links: Vec<_> = lock(&self.table).links.values().cloned().collect();
        let now = self.clock.now();
        for link in links {
            let late = {
                let mut state = lock(&link.state);
                state.connection.check_time(self.random(), now)
            };
            match late {
                Ok(()) => link.changed.notify_all(),
                Err(why) => self.close(&link, why),
            }
        }
        // A bug there must not end the thread that keeps these limits.
        let _ = catch_unwind(AssertUnwindSafe(|| self.handler.tick()));
    }

    /// Reads from the peer until the connection ends, and writes to it on another thread.
    fn run(self: &Arc<Self>, link: &Arc<Link>, socket: TcpStream) {
        // Frames are written whole, so waiting to fill a packet only adds delay.
        let _ = socket.set_nodelay(true);
        let _ = link.socket.set(socket);
        // Whoever closed it before this point could not reach the socket.
        if link.is_closed() {
            return;
        }
        let writer = spawn("p2p write", {
            let (shared, link) = (self.clone(), link.clone());
            move || {
                // Also when the handler panics, so that the reader does not go on alone.
                let failed = CloseOnDrop(&shared, &link);
                if let Err(why) = shared.write(&link) {
                    shared.close(&link, why);
                }
                drop(failed);
            }
        });
        match writer {
            Ok(writer) => {
                // Dropped after `_failed`, also when the handler panics.
                let _writer = JoinOnDrop(Some(writer));
                let _failed = CloseOnDrop(self, link);
                if let Err(why) = self.read(link) {
                    self.close(link, why);
                }
            }
            Err(e) => self.close(link, Closed::Io(e)),
        }
    }

    /// Forgets a connection whose threads are done.
    fn end(&self, link: &Link) {
        let known = link.outbound.is_some() || !link.is_unfinished();
        {
            let mut table = lock(&self.table);
            table.links.remove(&link.id);
            if link.outbound.is_none() {
                let now = self.clock.now();
                table.ledger.disconnect(link.address.ip(), now);
            }
        }
        if known {
            let why = lock(&link.state).closed.take().unwrap_or(Closed::Here);
            self.handler.closed(link.id, &why);
        }
    }

    // ------------------------------------------------------------ reading

    fn read(&self, link: &Link) -> Result<(), Closed> {
        let mut socket = Counted {
            socket: link.socket.get().ok_or(Closed::Here)?,
            bytes: &self.received,
        };
        loop {
            self.wait_to_read(link)?;
            if let Err(why) = self.read_frame(link, &mut socket) {
                let now = self.clock.now();
                lock(&link.state).connection.frame_failed(now);
                return Err(why);
            }
        }
    }

    fn wait_to_read(&self, link: &Link) -> Result<(), Closed> {
        let mut state = lock(&link.state);
        loop {
            if state.closed.is_some() {
                return Err(Closed::Here);
            }
            let until = match state.connection.may_read(self.clock.now()) {
                Ok(()) => return Ok(()),
                Err(Hold::Until(time)) => Some(time),
                Err(Hold::Answers) => None,
            };
            state = self.wait(link, state, until);
        }
    }

    /// Waits for a change, at most until this time.
    fn wait<'a>(
        &self,
        link: &Link,
        state: MutexGuard<'a, State>,
        until: Option<Duration>,
    ) -> MutexGuard<'a, State> {
        match (&self.clock, until) {
            (Clock::System(_), Some(until)) => {
                let time = until.saturating_sub(self.clock.now());
                let waited = link.changed.wait_timeout(state, time);
                waited.unwrap_or_else(PoisonError::into_inner).0
            }
            _ => link
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner),
        }
    }

    fn read_frame(&self, link: &Link, socket: &mut impl Read) -> Result<(), Closed> {
        let with = |f: &mut dyn FnMut(&mut Connection, Duration)| {
            f(&mut lock(&link.state).connection, self.clock.now());
        };
        let mut head = [0; HEADER_BYTES];
        // The time for a frame starts with its first byte. Before that the peer is only silent.
        let (first, rest) = head.split_at_mut(1);
        socket.read_exact(first).map_err(Closed::Io)?;
        with(&mut |c, now| c.frame_started(now));
        socket.read_exact(rest).map_err(Closed::Io)?;
        let header = FrameHeader::parse(&head, magic(&self.config.genesis_id))?;
        let length = usize::try_from(header.length).map_err(|_| Violation::TooLong)?;

        let arrived = self.clock.now();
        {
            let mut state = lock(&link.state);
            state.connection.check_header(&header, arrived)?;
            state.connection.pause(arrived);
        }
        let kind = header.kind();
        let relays_blocks = matches!(kind, Some(Kind::Block | Kind::CmpctBlock | Kind::BlockTxn));
        let at_tip = relays_blocks && self.at_tip.load(Ordering::SeqCst);
        let gone = || link.is_closed();
        let permit = self.memory.payload(length, at_tip, gone);
        let permit = permit.ok_or(Closed::Here)?;
        with(&mut |c, now| c.resume(now));

        let mut payload = vec![0; length];
        let mut read = 0;
        if kind == Some(Kind::Block) && length >= BLOCK_HEADER_BYTES {
            // A wrong block is refused before the rest of it arrives.
            let (head, _) = payload.split_at_mut(BLOCK_HEADER_BYTES);
            socket.read_exact(head).map_err(Closed::Io)?;
            read = BLOCK_HEADER_BYTES;
            // One that does not decode is refused below, after the checksum.
            if let Ok(block) = BlockHeader::read(&mut Reader::new(head)) {
                let id = block_id(&self.hash, &block);
                lock(&link.state).connection.check_block_id(&id)?;
            }
        }
        let (_, rest) = payload.split_at_mut(read);
        socket.read_exact(rest).map_err(Closed::Io)?;
        with(&mut |c, now| c.frame_read(now));

        header.verify(&payload)?;
        if let Some(kind) = kind {
            let room = self.memory.decoded(length, gone).ok_or(Closed::Here)?;
            let message = Message::decode(kind, &payload, &self.hash).map_err(Violation::from)?;
            drop(payload);
            drop(permit);
            self.handle(link, message, &header, arrived)?;
            drop(room);
        } else {
            with(&mut |c, now| c.receive_unknown(&header, now));
        }
        with(&mut |c, now| c.finish(now));
        Ok(())
    }

    fn handle(
        &self,
        link: &Link,
        message: Message,
        header: &FrameHeader,
        arrived: Duration,
    ) -> Result<(), Closed> {
        let own = match &message {
            Message::Hello(h) => {
                let table = lock(&self.table);
                table.links.values().find(|l| l.nonce == h.nonce).cloned()
            }
            _ => None,
        };
        let own_nonce = own.is_some();
        if let Some(other) = own {
            // This is the other end of a connection of this node to itself. The end that dialled
            // would only see it close, and the node would dial its own address again. A finished
            // handshake was with another node, so a repeated nonce does not end that one.
            if other.id != link.id && other.outbound.is_some() && other.is_unfinished() {
                self.close(&other, Closed::Violation(Violation::SelfConnection));
            }
        }
        let event = {
            let mut state = lock(&link.state);
            let now = self.clock.now();
            let connection = &mut state.connection;
            let event = connection.receive(message, header, &self.hash, own_nonce, arrived, now)?;
            lock(&link.standing).lowest_ping = connection.lowest_ping();
            event
        };
        // There may be a request to answer, or a `hello` to send.
        link.changed.notify_all();
        match event {
            Event::Nothing => {}
            Event::Ready(hello) => {
                self.admit(link)?;
                self.handler.connected(Peer {
                    id: link.id,
                    outbound: link.outbound,
                    address: link.address,
                    hello: &hello,
                    budgets: &link.budgets,
                });
            }
            Event::Addresses(entries, received) => {
                self.handler.addresses(link.id, entries, received);
            }
            Event::Message(message, received) => {
                match self.handler.message(link.id, message, received) {
                    Verdict::Keep => {}
                    Verdict::Charge => {
                        let now = self.clock.now();
                        lock(&link.state).connection.charge(header.length, now);
                    }
                    Verdict::Disconnect => return Err(Closed::Here),
                }
            }
        }
        Ok(())
    }

    /// Finds a place for a peer that finished its handshake (G1).
    fn admit(&self, link: &Link) -> Result<(), Closed> {
        let now = self.clock.now();
        let loser = {
            let table = lock(&self.table);
            let mut loser = None;
            if link.outbound.is_none() {
                let peers = inbound_peers(&table.links);
                if peers.len() >= MAX_INBOUND {
                    let newcomer = inbound_peer(link, now, &lock(&link.standing));
                    let id = self.handler.evict(&newcomer, &peers);
                    let id = id.ok_or(Closed::NoRoom)?;
                    let known = peers.iter().any(|p| p.id == id);
                    let old = table.links.get(&id).filter(|_| known);
                    let old = old.ok_or(Closed::NoRoom)?;
                    lock(&old.standing).dropped = true;
                    loser = Some(old.clone());
                }
            }
            lock(&link.standing).connected = Some(now);
            loser
        };
        if let Some(old) = loser {
            self.close(&old, Closed::NoRoom);
        }
        Ok(())
    }

    // ------------------------------------------------------------ writing

    fn write(&self, link: &Link) -> Result<(), Closed> {
        let mut socket = link.socket.get().ok_or(Closed::Here)?;
        loop {
            let next = {
                let mut state = lock(&link.state);
                loop {
                    if state.closed.is_some() {
                        return Ok(());
                    }
                    match state.connection.next(self.clock.now()) {
                        Next::Wait(until) => state = self.wait(link, state, until),
                        next => break next,
                    }
                }
            };
            match next {
                Next::Frame(frame) => socket.write_all(&frame).map_err(Closed::Io)?,
                Next::Answer(wanted) => self.write_answer(link, &wanted, &mut socket)?,
                Next::Wait(_) => {}
            }
            lock(&link.state).connection.frame_sent();
            // The reader may wait for a request to be answered.
            link.changed.notify_all();
        }
    }

    fn write_answer(
        &self,
        link: &Link,
        wanted: &Wanted,
        socket: &mut impl Write,
    ) -> Result<(), Closed> {
        let start = |length: u32| {
            let mut state = lock(&link.state);
            state.connection.answer_started(length, self.clock.now());
        };
        let answer = match wanted {
            Wanted::Pong(nonce) => Answer::Message(Message::Pong(*nonce)),
            _ => self.handler.answer(link.id, wanted),
        };
        let message = match answer {
            Answer::Message(message) => message,
            Answer::Stored {
                kind,
                length,
                source,
            } => {
                if u64::from(length) > kind.max_payload() as u64 {
                    return Err(Closed::Failure);
                }
                return self.write_stored(link, kind, length, source, start, socket);
            }
            Answer::Refused(violation) => return Err(violation.into()),
            Answer::Enough => return Err(Closed::Here),
            Answer::Missing => match wanted {
                Wanted::Block(id) | Wanted::Compact(id) => {
                    Message::NotFound(NotFound::Blocks(vec![*id]))
                }
                Wanted::Tx(id) => Message::NotFound(NotFound::Transactions(vec![*id])),
                Wanted::BlockTxn(g) => Message::NotFound(NotFound::BlockTxn(g.block_id)),
                Wanted::Addresses => return Ok(()),
                // Both always have an answer, if only an empty one.
                Wanted::Headers(_) | Wanted::Pong(_) => return Err(Closed::Failure),
            },
        };
        let frame = encode(&message, magic(&self.config.genesis_id));
        let frame = frame.map_err(|_| Closed::Failure)?;
        drop(message);
        let length = frame.len() - HEADER_BYTES;
        if length > super::connection::MAX_QUEUED_BYTES {
            return Err(Closed::Failure);
        }
        start(length as u32);
        socket.write_all(&frame).map_err(Closed::Io)
    }

    fn write_stored(
        &self,
        link: &Link,
        kind: Kind,
        length: u32,
        mut source: Box<dyn Source>,
        start: impl Fn(u32),
        socket: &mut impl Write,
    ) -> Result<(), Closed> {
        let mut buffer = vec![0; PART_BYTES.min(length as usize)];
        let mut parts = |each: &mut dyn FnMut(&[u8]) -> Result<(), Closed>| {
            let mut offset = 0;
            while offset < u64::from(length) {
                let left = u64::from(length) - offset;
                let size = (buffer.len() as u64).min(left);
                let part = buffer.get_mut(..size as usize).ok_or(Closed::Failure)?;
                // The peer may be gone before the first byte is sent.
                if link.is_closed() {
                    return Err(Closed::Here);
                }
                source.read_at(offset, part).map_err(|_| Closed::Failure)?;
                each(part)?;
                offset += size;
            }
            Ok(())
        };
        let mut header = HeaderWriter::new(kind, length);
        parts(&mut |part| {
            header.add(part);
            Ok(())
        })?;
        start(length);
        let header = header.finish(magic(&self.config.genesis_id));
        socket.write_all(&header).map_err(Closed::Io)?;
        let mut socket = Sent { socket, bytes: 0 };
        let result = parts(&mut |part| socket.write_all(part).map_err(Closed::Io));
        source.sent(socket.bytes);
        result
    }
}

/// Counts what it writes.
struct Sent<'a, W> {
    socket: &'a mut W,
    bytes: u64,
}

impl<W: Write> Write for Sent<'_, W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let written = self.socket.write(buffer)?;
        self.bytes += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

/// Counts what it reads.
struct Counted<'a> {
    socket: &'a TcpStream,
    bytes: &'a AtomicU64,
}

impl Read for Counted<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.socket.read(buffer)?;
        self.bytes.fetch_add(read as u64, Ordering::Relaxed);
        Ok(read)
    }
}

fn inbound_peer(link: &Link, connected: Duration, standing: &Standing) -> InboundPeer {
    InboundPeer {
        id: link.id,
        group: Group::of(link.address.ip()),
        crowding: link.crowding,
        arrived: link.opened,
        connected,
        lowest_ping: standing.lowest_ping,
        last_block: standing.last_block,
        last_tx: standing.last_tx,
    }
}

/// The inbound connections that have a place in G1.
fn inbound_peers(links: &BTreeMap<PeerId, Arc<Link>>) -> Vec<InboundPeer> {
    let inbound = links.values().filter(|l| l.outbound.is_none());
    inbound
        .filter_map(|link| {
            let standing = lock(&link.standing);
            let connected = standing.connected.filter(|_| !standing.dropped)?;
            Some(inbound_peer(link, connected, &standing))
        })
        .collect()
}

/// If there are too many unfinished inbound handshakes, the one that has to go (G3).
fn crowded_handshake(links: &BTreeMap<PeerId, Arc<Link>>, now: Duration) -> Option<Arc<Link>> {
    let unfinished: Vec<_> = links
        .values()
        .filter(|l| l.outbound.is_none() && l.is_unfinished() && !lock(&l.standing).dropped)
        .collect();
    if unfinished.len() <= MAX_HANDSHAKES {
        return None;
    }
    let newcomers = unfinished.iter().map(|l| Newcomer {
        id: l.id,
        crowding: l.crowding,
        arrived: l.opened,
    });
    let link = links.get(&most_served(newcomers, now)?)?;
    lock(&link.standing).dropped = true;
    Some(link.clone())
}

#[cfg(test)]
mod tests {
    use super::super::finder::{evict_inbound, MAX_NEW};
    use super::super::message::{GetHeaders, Headers};
    use super::*;
    use std::collections::VecDeque;

    /// A connection that began to open this many seconds after the start.
    fn link(id: u64, opened: u64, crowding: u64) -> (PeerId, Arc<Link>) {
        let hello = hello(0);
        let opened = Duration::from_secs(opened);
        let budgets = Arc::new(Mutex::new(Budgets::new(opened)));
        let connection = Connection::new(Side::Accepted, hello, budgets, opened).unwrap();
        let link = Link {
            budgets: Arc::new(Mutex::new(Budgets::new(opened))),
            id: PeerId(id),
            outbound: None,
            kept: AtomicBool::new(false),
            address: SocketAddr::from(([10, 0, 0, 1], 1)),
            crowding,
            nonce: 0,
            opened,
            socket: OnceLock::new(),
            state: Mutex::new(State {
                connection,
                closed: None,
            }),
            changed: Condvar::new(),
            standing: Mutex::default(),
        };
        (PeerId(id), Arc::new(link))
    }

    fn hello(nonce: u64) -> Hello {
        Hello {
            max_version: 1,
            min_version: 1,
            genesis_id: GENESIS,
            services: 0,
            nonce,
            height: 0,
            flags: 0,
            agent: String::new(),
        }
    }

    const GENESIS: Hash32 = [7; 32];

    /// G3: with 33 unfinished handshakes, the one that has had the most goes.
    #[test]
    fn which_handshake_makes_room() {
        let now = Duration::from_secs(100);
        let crowd = |links: &BTreeMap<_, _>| crowded_handshake(links, now).map(|l| l.id.0);
        // The IDs run against the ages, so that only the age can decide. The oldest is 31.
        let mut links: BTreeMap<_, _> = (0..32).map(|n| link(n, 90 - 2 * n, 1)).collect();
        // Outbound and finished ones do not count, however much they have had.
        let (id, outbound) = link(100, 0, 1_000);
        let mut outbound = Arc::into_inner(outbound).unwrap();
        outbound.outbound = Some(Outbound::Full);
        links.insert(id, Arc::new(outbound));
        let (id, finished) = link(101, 0, 1_000);
        lock(&finished.standing).connected = Some(Duration::ZERO);
        links.insert(id, finished);
        assert_eq!(crowd(&links), None);
        links.extend([link(32, 100, 1)]);
        assert_eq!(crowd(&links), Some(31));
        // It is on its way out and counts no more.
        assert_eq!(crowd(&links), None);
        // The next one has just come, but from a crowded place.
        links.extend([link(33, 100, 1_000)]);
        assert_eq!(crowd(&links), Some(33));
    }

    struct Nobody;

    impl Handler for Nobody {
        fn height(&self) -> u64 {
            0
        }
        fn connected(&self, _: Peer<'_>) {}
        fn message(&self, _: PeerId, _: Message, _: Received) -> Verdict {
            Verdict::Keep
        }
        fn addresses(&self, _: PeerId, _: Vec<AddrEntry>, _: usize) {}
        fn answer(&self, _: PeerId, _: &Wanted) -> Answer {
            Answer::Missing
        }
        fn closed(&self, _: PeerId, _: &Closed) {}
        fn evict(&self, _: &InboundPeer, _: &[InboundPeer]) -> Option<PeerId> {
            None
        }
        fn tick(&self) {
            panic!("the handler has a bug");
        }
    }

    /// Unix time comes from the clock of the system, not from the start of the node.
    #[test]
    fn unix_time() {
        let read = || SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let before = read().unwrap().as_secs();
        let unix = Clock::system().unix();
        assert!((before..=read().unwrap().as_secs()).contains(&unix));
    }

    /// With the system clock, the time limits act without a call of `tick`, also after the handler
    /// has panicked in its own.
    #[test]
    fn time_is_kept() {
        let config = Config {
            genesis_id: GENESIS,
            services: 0,
            agent: String::new(),
            wants_transactions: false,
        };
        // A node that has run for 2,000 s, and a handshake that began about 1,000 s ago.
        let start = Instant::now() - Duration::from_secs(2_000);
        let network = Network::new(config, Nobody, |_, _| [0; 32], Clock::System(start)).unwrap();
        for n in 0..2 {
            let (id, old) = link(n, 1_000, 1);
            lock(&network.shared.table).links.insert(id, old.clone());
            for _ in 0..1_000 {
                if old.is_closed() {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            let why = lock(&old.state).closed.take();
            assert!(matches!(why, Some(Closed::HandshakeTime)));
        }
    }

    /// Answers each `getheaders` with none, and drops inbound peers as the node does.
    struct Seed;

    impl Handler for Seed {
        fn height(&self) -> u64 {
            0
        }
        fn connected(&self, _: Peer<'_>) {}
        fn message(&self, _: PeerId, _: Message, _: Received) -> Verdict {
            Verdict::Keep
        }
        fn addresses(&self, _: PeerId, _: Vec<AddrEntry>, _: usize) {}
        fn answer(&self, _: PeerId, wanted: &Wanted) -> Answer {
            let Wanted::Headers(asked) = wanted else {
                return Answer::Missing;
            };
            Answer::Message(Message::Headers(Headers {
                request_id: asked.request_id,
                headers: Vec::new(),
            }))
        }
        fn closed(&self, _: PeerId, _: &Closed) {}
        fn evict(&self, newcomer: &InboundPeer, peers: &[InboundPeer]) -> Option<PeerId> {
            evict_inbound(newcomer, peers)
        }
    }

    /// A seed whose peers come over real sockets, from addresses that the test makes up.
    struct Flooded {
        network: Network<Seed>,
        listener: TcpListener,
        time: Arc<AtomicU64>,
        /// The connections of the attacker, the newest last.
        hostile: VecDeque<TcpStream>,
        came: u32,
    }

    impl Flooded {
        /// All places are taken by peers from groups of their own, which are not new any more.
        fn full() -> (Self, Vec<TcpStream>) {
            let seed = Self::empty();
            let lasting = (0..MAX_INBOUND)
                .map(|n| seed.shakes([100 + n as u8, 0, 0, 1]))
                .collect();
            assert_eq!(seed.network.connections(), MAX_INBOUND);
            seed.passes(START);
            (seed, lasting)
        }

        fn empty() -> Self {
            let config = Config {
                genesis_id: GENESIS,
                services: 0,
                agent: String::new(),
                wants_transactions: false,
            };
            let time = Arc::new(AtomicU64::new(0));
            let clock = Clock::Manual(time.clone());
            Flooded {
                network: Network::new(config, Seed, |_, _| [0; 32], clock).unwrap(),
                listener: TcpListener::bind("127.0.0.1:0").unwrap(),
                time,
                hostile: VecDeque::new(),
                came: 0,
            }
        }

        fn passes(&self, time: Duration) {
            self.time
                .fetch_add(time.as_nanos() as u64, Ordering::SeqCst);
        }

        fn arrives(&self, ip: [u8; 4]) -> TcpStream {
            let ours = TcpStream::connect(self.listener.local_addr().unwrap()).unwrap();
            ours.set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            let (socket, _) = self.listener.accept().unwrap();
            self.network.shared.accepted(socket, (ip, 1).into());
            ours
        }

        /// The same, with a whole handshake.
        fn shakes(&self, ip: [u8; 4]) -> TcpStream {
            let mut peer = self.arrives(ip);
            let _ = peer.write_all(&frames(&[Message::Hello(hello(1)), Message::Ready]));
            self.settles(ip);
            peer
        }

        /// Waits until this address has no unfinished handshake, and until those who lost their
        /// place are gone.
        fn settles(&self, ip: [u8; 4]) {
            self.until(|link| {
                let done = !link.is_unfinished() || link.address.ip() != IpAddr::from(ip);
                done && !lock(&link.standing).dropped
            });
        }

        /// Waits until this holds for each connection there is.
        fn until(&self, good: impl Fn(&Link) -> bool) {
            for _ in 0..200_000 {
                if lock(&self.network.shared.table)
                    .links
                    .values()
                    .all(|l| good(l))
                {
                    return;
                }
                thread::sleep(Duration::from_micros(100));
            }
            panic!("still waiting");
        }

        /// A hostile connection. It says nothing, or finishes the handshake.
        fn attacks(&mut self, ip: [u8; 4], finishes: bool) {
            let peer = if finishes {
                self.shakes(ip)
            } else {
                self.arrives(ip)
            };
            self.until(|link| !lock(&link.standing).dropped);
            self.hostile.push_back(peer);
            // More than the seed has places for, so that none is free again too early.
            if self.hostile.len() > 300 {
                self.hostile.pop_front();
            }
        }

        /// A thousand hostile connections a second for this long, from 40 addresses in as many
        /// groups, which is more groups than there are places for handshakes.
        fn flood(&mut self, milliseconds: u32, finishes: bool) {
            for _ in 0..milliseconds {
                self.passes(Duration::from_millis(1));
                self.attacks([20 + (self.came % 40) as u8, 0, 0, 1], finishes);
                self.came += 1;
            }
        }

        /// One hostile connection more than there are places, from addresses that never came before,
        /// each in its own group.
        fn fresh(&mut self, finishes: bool) {
            for _ in 0..=MAX_HANDSHAKES {
                let [.., a, b] = self.came.to_be_bytes();
                self.attacks([20 + a, b, 0, 1], finishes);
                self.came += 1;
            }
        }

        /// An honest node finishes its handshake and gets an answer. `hostile` happens once before
        /// each of its two next steps, while its messages are on their way.
        fn visit(&mut self, ip: [u8; 4], mut hostile: impl FnMut(&mut Self)) {
            let mut honest = self.arrives(ip);
            let first = frames(&[Message::Hello(hello(2))]);
            honest.write_all(&first).unwrap();
            assert!(matches!(next(&mut honest).unwrap(), Message::Hello(_)));
            assert_eq!(next(&mut honest).unwrap(), Message::Ready);
            hostile(self);
            honest.write_all(&frames(&[Message::Ready])).unwrap();
            self.settles(ip);
            hostile(self);
            let ask = Message::GetHeaders(GetHeaders {
                request_id: 1,
                locator: vec![GENESIS],
                stop_id: [0; 32],
            });
            honest.write_all(&frames(&[ask])).unwrap();
            let answer = next(&mut honest).unwrap();
            assert!(matches!(answer, Message::Headers(_)), "{answer:?}");
        }
    }

    const START: Duration = Duration::from_secs(120);

    fn frames(messages: &[Message]) -> Vec<u8> {
        let frames = messages.iter().map(|m| encode(m, magic(&GENESIS)).unwrap());
        frames.collect::<Vec<_>>().concat()
    }

    fn next(peer: &mut TcpStream) -> io::Result<Message> {
        let mut head = [0; HEADER_BYTES];
        peer.read_exact(&mut head)?;
        let header = FrameHeader::parse(&head, magic(&GENESIS)).unwrap();
        let mut payload = vec![0; header.length as usize];
        peer.read_exact(&mut payload)?;
        let kind = header.kind().unwrap();
        Ok(Message::decode(kind, &payload, &|_, _| [0; 32]).unwrap())
    }

    /// Issue #604: during a flood, silent or with whole handshakes, a node 200 ms away can finish its
    /// handshake with a full seed and get an answer. That is what a new node and a check for hidden
    /// blocks need.
    #[test]
    fn a_flood_leaves_room_for_honest_nodes() {
        for finishes in [false, true] {
            let (mut seed, lasting) = Flooded::full();
            // For a second, addresses that come for the first time keep all places.
            seed.flood(40, finishes);
            seed.passes(Duration::from_secs(1));
            seed.flood(300, finishes);
            for n in 0..3 {
                seed.visit([70 + n, 0, 0, 1], |seed| seed.flood(200, finishes));
            }
            // A new peer took the place of a lasting one only while fewer than 32 were new.
            let is_lasting = |l: &&Arc<Link>| l.opened < START;
            let table = lock(&seed.network.shared.table);
            let kept = table.links.values().filter(is_lasting).count();
            drop(table);
            assert_eq!(kept, MAX_INBOUND - if finishes { MAX_NEW } else { 1 });
            // Once all have left, no address counts as connected.
            drop(lasting);
            seed.hostile.clear();
            seed.until(|_| false);
            let addresses = MAX_INBOUND + 40 + 3;
            let table = lock(&seed.network.shared.table);
            assert_eq!(table.ledger.remembered(), addresses);
        }
    }

    /// An attacker who holds all places for new connections notices when an honest node takes one.
    /// Then they come from as many new addresses as there are places, and one more. The honest node
    /// was there first, so it stays.
    #[test]
    fn who_waits_for_honest_nodes_cannot_push_them_out() {
        for finishes in [false, true] {
            let (mut seed, _lasting) = Flooded::full();
            for n in 0..3 {
                for _ in 0..MAX_HANDSHAKES {
                    seed.attacks([19, 0, 0, 1], finishes);
                }
                seed.passes(Duration::from_secs(1));
                seed.visit([10 + n, 0, 0, 1], |seed| {
                    seed.passes(Duration::from_millis(40));
                    seed.fresh(finishes);
                    seed.passes(Duration::from_millis(160));
                });
            }
        }
    }
}
