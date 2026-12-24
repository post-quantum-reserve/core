//! Which peers to connect to, which addresses to pass on, and which inbound peer to drop
//! (`docs/p2p-wire.md` §§10 and 10.1, limits G2, G20, G27 and G30).
//!
//! An attacker who controls all of a node's connections can hide the real chain from it. The
//! rules here make that expensive: outbound peers are in different address groups, a sender can
//! fill only a part of the address table, inbound peers never supply an outbound address
//! directly. Hostile peers can still take all places in time, because they never leave. So the node
//! also asks a seed at random times whether its peers hide blocks, and one that did loses its place.
//!
//! Nothing here opens a socket or reads a clock. The code that owns the connections reports what
//! happens to them, and calls [`Finder::dial`] about once a second.

use super::message::{AddrEntry, Hello, MAX_ADDRESSES, WANTS_TRANSACTIONS};
use super::peers::{
    Check, Group, InboundPeer, Outbound, PeerId, MAX_BLOCK_ONLY, MAX_FULL, MAX_TEMPORARY,
};
use super::table::{canonical, is_public, keyed, Damaged, Entry, HashFn, Table, OLD_AFTER};
use core_types::Hash32;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::time::Duration;

/// Operators of seeds that a node stays connected to during its first sync.
pub const SEED_OPERATORS: usize = 3;
/// Age of the newest block at which the node asks somebody else.
pub const NO_BLOCK_FOR: Duration = Duration::from_secs(30 * 60);
/// Shortest time between two attempts to reach one address, and between the end of one temporary
/// connection and the start of the next.
pub const RETRY_AFTER: Duration = Duration::from_secs(10 * 60);
/// After [`RETRY_AFTER`], the next temporary connection starts at a random second within this time,
/// also while blocks arrive. That makes one an hour on average.
pub const CHECK_WITHIN: Duration = Duration::from_secs(100 * 60);
/// After this many checks in a row that found this node behind, its peers hide blocks, even if they
/// hold each one back only for minutes.
pub const BEHIND_CHECKS: u32 = 3;
/// Longest life of a temporary connection.
pub const CHECK_TIME: Duration = Duration::from_secs(10 * 60);
/// How long the node goes on as if no block arrived after it has found hidden ones.
pub const ALERT_FOR: Duration = DAY;
/// Most attempts within [`DIAL_WINDOW`]. A network that refuses every attempt at once would
/// otherwise keep the node dialling without a pause.
pub const MAX_DIALS: usize = 11;
pub const DIAL_WINDOW: Duration = Duration::from_secs(10);

const HOUR: Duration = Duration::from_secs(3_600);
/// How long a `getaddr` sample is reused, and the time between two messages with this node's own
/// address on one connection.
pub const DAY: Duration = Duration::from_secs(24 * 3_600);
/// How much later than the known value `last_seen` must be, and how long ago the address must
/// have been passed on, before it is passed on again.
pub const PASS_ON_AGAIN: Duration = Duration::from_secs(20 * 3_600);
/// Longest `addr` whose entries are passed on, and to how many peers. Only the entries of a longer
/// one count for [`MAX_FROM_PEER`].
pub const MAX_PASSED_ON: usize = 10;
pub const PASS_ON_TO: usize = 2;
/// Addresses remembered as passed on, in all and in one address group (G27).
pub const MAX_REMEMBERED: usize = 100_000;
pub const MAX_REMEMBERED_PER_GROUP: usize = 1_000;
/// Addresses remembered from one peer that this node chose itself (G30).
pub const MAX_FROM_PEER: usize = 1_000;
/// Inbound peers protected for each of the four reasons.
pub const PROTECTED: usize = 4;
/// Most of its own addresses that a node remembers from connections to itself.
const MAX_OWN: usize = 16;

/// Readings of both clocks. Only `mono` measures how long something took.
#[derive(Debug, Clone, Copy)]
pub struct Now {
    /// Unix seconds, which `last_seen` uses.
    pub unix: u64,
    pub mono: Duration,
}

/// One entry of the seed list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seed {
    pub addr: SocketAddr,
    /// Who runs it. A seed without a name counts as an operator of its own.
    pub operator: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Config {
    pub seeds: Vec<Seed>,
    /// The address and services to announce, if others can reach this node.
    pub own: Option<(SocketAddr, u64)>,
    /// A network of private addresses, for tests. Any address is accepted and two outbound peers
    /// may share an address group.
    pub private: bool,
}

struct Conn {
    addr: SocketAddr,
    /// `None` for an inbound connection.
    kind: Option<Outbound>,
    /// Whether it is a block-only peer of the last run.
    was_saved: bool,
    opened: Duration,
    /// Whether the handshake is done.
    ready: bool,
    /// Whether this temporary peer has answered. Until one has, the node tries others.
    checked: bool,
    /// What its handshake named.
    services: u64,
    /// Whether to send it addresses.
    gossip: bool,
    /// Addresses it sent, from the oldest, if this node chose it (G30).
    sent: VecDeque<SocketAddr>,
    announced: Option<Duration>,
}

/// The answer to `getaddr`.
struct Sample {
    made: Duration,
    filled: Duration,
    entries: Vec<AddrEntry>,
}

pub struct Finder {
    config: Config,
    table: Table,
    rng: Rng,
    conns: BTreeMap<PeerId, Conn>,
    /// Block-only peers of the last run that were not tried yet.
    saved: Vec<SocketAddr>,
    /// When each address was last tried, for [`RETRY_AFTER`]. [`MAX_DIALS`] bounds its size.
    tried: HashMap<SocketAddr, Duration>,
    passed_on: PassedOn,
    sample: Option<Sample>,
    own: Vec<SocketAddr>,
    first_sync: bool,
    /// When the newest block will be [`NO_BLOCK_FOR`] old.
    no_block_at: Duration,
    /// When the last temporary connection with an answer ended.
    last_check: Option<Duration>,
    /// When to open the next one, even if blocks arrive.
    check_at: Duration,
    alert_until: Duration,
    /// Checks in a row whose first answer had a block that this node lacked.
    behind: u32,
}

/// What follows from a look at the temporary peer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Checked {
    /// It is a full peer from now on.
    pub keep: bool,
    /// The peers to disconnect.
    pub leave: Vec<PeerId>,
}

/// Where the next outbound address comes from.
#[derive(Clone, Copy)]
enum Source {
    Seeds,
    Table,
    Peer(PeerId),
}

impl Finder {
    /// `random` must be 32 fresh random bytes from the operating system at every start.
    pub fn new(config: Config, hash: HashFn, random: Hash32, now: Now) -> Self {
        let mut rng = Rng::new(hash, random);
        let table = Table::new(rng.key(), hash);
        Finder::with(config, table, Vec::new(), rng, now)
    }

    /// Like [`Finder::new`], with the table and the block-only peers of the last run. `saved` is
    /// what [`Finder::save`] returned.
    pub fn restore(
        config: Config,
        hash: HashFn,
        random: Hash32,
        now: Now,
        saved: &[u8],
    ) -> Result<Self, Damaged> {
        let (table, peers) = Table::load(saved, hash, now.unix)?;
        let rng = Rng::new(hash, random);
        Ok(Finder::with(config, table, peers, rng, now))
    }

    fn with(
        mut config: Config,
        table: Table,
        saved: Vec<SocketAddr>,
        mut rng: Rng,
        now: Now,
    ) -> Self {
        for seed in &mut config.seeds {
            seed.addr = canonical(seed.addr.ip(), seed.addr.port());
        }
        if let Some((own, _)) = &mut config.own {
            *own = canonical(own.ip(), own.port());
        }
        Finder {
            own: config.own.iter().map(|(addr, _)| *addr).collect(),
            config,
            table,
            check_at: next_check(&mut rng, now),
            rng,
            conns: BTreeMap::new(),
            saved,
            tried: HashMap::new(),
            passed_on: PassedOn::default(),
            sample: None,
            first_sync: true,
            no_block_at: now.mono + NO_BLOCK_FOR,
            last_check: None,
            alert_until: Duration::ZERO,
            behind: 0,
        }
    }

    /// What to write to disk at shutdown: the table, and the block-only peers to try first at the
    /// next start.
    pub fn save(&self) -> Vec<u8> {
        let connected = self.conns.values().filter(|c| c.ready && c.is_block_only());
        let peers: Vec<_> = connected
            .map(|c| c.addr)
            .chain(self.saved.iter().copied())
            .take(MAX_BLOCK_ONLY)
            .collect();
        self.table.save(&peers)
    }

    pub fn table(&self) -> &Table {
        &self.table
    }

    /// The first sync has ended, or this start needs none, because the best chain is recent. The
    /// connections to seeds are no longer needed.
    pub fn first_sync_done(&mut self) {
        self.first_sync = false;
    }

    /// The best chain has a new last block, with this timestamp. Peers that hold blocks back do not
    /// make them any younger.
    pub fn new_block(&mut self, timestamp: u64, now: Now) {
        let age = if self.first_sync {
            0
        } else {
            now.unix.saturating_sub(timestamp)
        };
        self.no_block_at = now.mono + NO_BLOCK_FOR.saturating_sub(Duration::from_secs(age));
    }

    /// Opens at most one connection, and returns whether it did. `connect` has to return at once,
    /// with the ID that later calls use for this connection, or `None` if it did not start one.
    /// Every ID it returns must later be passed to [`Finder::closed`].
    pub fn dial(
        &mut self,
        now: Now,
        connect: impl FnOnce(SocketAddr, Outbound) -> Option<PeerId>,
    ) -> bool {
        self.tried.retain(|_, at| now.mono < *at + RETRY_AFTER);
        let recent = self
            .tried
            .values()
            .filter(|at| now.mono < **at + DIAL_WINDOW);
        if recent.count() >= MAX_DIALS {
            return false;
        }
        let Some((addr, kind)) = self.next(now) else {
            return false;
        };
        let Some(id) = connect(addr, kind) else {
            return false;
        };
        self.tried.insert(addr, now.mono);
        let mut conn = Conn::new(addr, Some(kind), now);
        conn.was_saved = self.saved.contains(&addr);
        self.saved.retain(|a| *a != addr);
        self.conns.insert(id, conn);
        true
    }

    fn next(&mut self, now: Now) -> Option<(SocketAddr, Outbound)> {
        if self.open(Outbound::BlockOnly) < MAX_BLOCK_ONLY {
            let saved = self.saved.iter().find(|a| self.may_dial_unlisted(a));
            if let Some(addr) = saved {
                return Some((*addr, Outbound::BlockOnly));
            }
        }
        let no_blocks = now.mono >= self.no_block_at || now.mono < self.alert_until;
        if (no_blocks || !self.first_sync && now.mono >= self.check_at)
            && self.open(Outbound::Temporary) < MAX_TEMPORARY
            && self
                .last_check
                .is_none_or(|at| now.mono >= at + RETRY_AFTER)
        {
            // A seed is allowed here even if an outbound peer is in its address group. Otherwise
            // hostile peers next to the seeds could prevent this check.
            let addr = self.pick_seed(|_| true, true).or_else(|| self.pick());
            if let Some(addr) = addr {
                return Some((addr, Outbound::Temporary));
            }
        }
        let full = self.open(Outbound::Full);
        if full < MAX_FULL {
            let wanted = self.seeds_wanted();
            if wanted > 0 {
                let connected = self.seed_operators();
                if let Some(addr) = self.pick_seed(|s| !connected.contains(&operator(s)), false) {
                    return Some((addr, Outbound::Full));
                }
            }
            // The places of missing seeds stay free, so that other peers cannot take them.
            if full + wanted < MAX_FULL {
                let seed = no_blocks.then(|| self.pick_seed(|_| true, false)).flatten();
                if let Some(addr) = seed.or_else(|| self.pick()) {
                    return Some((addr, Outbound::Full));
                }
            }
        }
        if self.open(Outbound::BlockOnly) < MAX_BLOCK_ONLY {
            return self.pick().map(|addr| (addr, Outbound::BlockOnly));
        }
        None
    }

    fn open(&self, kind: Outbound) -> usize {
        self.conns.values().filter(|c| c.kind == Some(kind)).count()
    }

    /// How many more operators of seeds the node needs a connection to.
    fn seeds_wanted(&self) -> usize {
        if !self.first_sync {
            return 0;
        }
        let others = self
            .config
            .seeds
            .iter()
            .filter(|s| !self.own.contains(&s.addr));
        let listed: HashSet<_> = others.map(operator).collect();
        let wanted = listed.len().min(SEED_OPERATORS);
        wanted.saturating_sub(self.seed_operators().len())
    }

    /// The operators of the seeds that have a full connection.
    fn seed_operators(&self) -> HashSet<Operator> {
        let full: Vec<_> = self
            .conns
            .values()
            .filter(|c| c.kind == Some(Outbound::Full))
            .map(|c| c.addr)
            .collect();
        self.config
            .seeds
            .iter()
            .filter(|s| full.contains(&s.addr))
            .map(operator)
            .collect()
    }

    fn pick_seed(&mut self, wanted: impl Fn(&Seed) -> bool, any_group: bool) -> Option<SocketAddr> {
        let seeds: Vec<_> = self
            .config
            .seeds
            .iter()
            .filter(|s| wanted(s) && self.may_dial(&s.addr, any_group))
            .map(|s| s.addr)
            .collect();
        self.rng.choose(&seeds)
    }

    /// An address from a random source: the seed list, the table, or a peer that this node chose
    /// itself and that sent it addresses. Each has the same chance, and one that has nothing to
    /// offer is skipped.
    fn pick(&mut self) -> Option<SocketAddr> {
        let mut sources = vec![Source::Seeds, Source::Table];
        let peers = self.conns.iter().filter(|(_, c)| !c.sent.is_empty());
        sources.extend(peers.map(|(id, _)| Source::Peer(*id)));
        while !sources.is_empty() {
            let source = sources.swap_remove(self.rng.below(sources.len()));
            let addr = match source {
                Source::Seeds => self.pick_seed(|_| true, false),
                Source::Table => self.pick_from_table(),
                Source::Peer(id) => {
                    let sent = self.conns.get(&id).map(|c| c.sent.iter());
                    let known: Vec<_> = sent
                        .into_iter()
                        .flatten()
                        .copied()
                        .filter(|a| self.may_dial_unlisted(a))
                        .collect();
                    self.rng.choose(&known)
                }
            };
            if addr.is_some() {
                return addr;
            }
        }
        None
    }

    fn pick_from_table(&mut self) -> Option<SocketAddr> {
        let first = self.rng.below(2) == 1;
        [first, !first].into_iter().find_map(|worked| {
            let known: Vec<_> = self
                .table
                .part(worked)
                .map(|e| e.addr)
                .filter(|a| self.may_dial_unlisted(a))
                .collect();
            self.rng.choose(&known)
        })
    }

    /// Whether an address that comes from somewhere other than the seed list may be dialled.
    /// During the first sync the address groups of the seeds stay free for the seeds, because
    /// anyone can rent an address next to one.
    fn may_dial_unlisted(&self, addr: &SocketAddr) -> bool {
        let group = Group::of(addr.ip());
        let next_to_seed = || {
            let mut seeds = self.config.seeds.iter();
            seeds.any(|s| Group::of(s.addr.ip()) == group)
        };
        self.may_dial(addr, false) && (!self.first_sync || self.config.private || !next_to_seed())
    }

    fn may_dial(&self, addr: &SocketAddr, any_group: bool) -> bool {
        let group = Group::of(addr.ip());
        let taken = |c: &Conn| {
            c.kind.is_some()
                && (c.addr == *addr
                    || !any_group && !self.config.private && Group::of(c.addr.ip()) == group)
        };
        !self.conns.values().any(taken)
            && !self.tried.contains_key(addr)
            && !self.own.contains(addr)
    }

    /// A handshake is done. `kind` is `None` for an inbound connection.
    pub fn connected(
        &mut self,
        id: PeerId,
        addr: SocketAddr,
        kind: Option<Outbound>,
        hello: &Hello,
        now: Now,
    ) {
        let conn = self
            .conns
            .entry(id)
            .or_insert_with(|| Conn::new(canonical(addr.ip(), addr.port()), kind, now));
        conn.ready = true;
        conn.services = hello.services;
        conn.gossip = match conn.kind {
            Some(kind) => kind == Outbound::Full,
            // An inbound peer that wants no transactions may use this connection for blocks only.
            None => hello.flags & WANTS_TRANSACTIONS != 0,
        };
        if conn.kind.is_some() {
            let addr = conn.addr;
            self.table.worked(addr, now.unix);
        }
    }

    /// A connection has ended, or an attempt to open one has failed.
    pub fn closed(&mut self, id: PeerId, now: Now) {
        let Some(conn) = self.conns.remove(&id) else {
            return;
        };
        if conn.checked {
            self.check_ended(now);
            // Whoever answered instead of a seed may be one of those who hide something.
            if self.config.seeds.iter().all(|s| s.addr != conn.addr) {
                self.check_at = now.mono + RETRY_AFTER;
            }
        }
        if conn.ready {
            // Nobody may find out who the block-only peers are, not even after the connection.
            if matches!(conn.kind, Some(Outbound::Full | Outbound::Temporary)) {
                self.table.seen(&conn.addr, conn.services, now.unix);
            }
        } else if self.conns.values().any(|c| c.kind.is_some() && c.ready) {
            self.table.failed(&conn.addr, now.unix);
        } else if conn.was_saved {
            // Without any other peer, the fault may be this node's own line, for example when it
            // starts before its network does.
            self.saved.push(conn.addr);
        }
    }

    /// The temporary peer, once its handshake is done.
    pub fn temporary(&self) -> Option<PeerId> {
        let mut conns = self.conns.iter();
        conns
            .find(|(_, c)| c.ready && c.kind == Some(Outbound::Temporary))
            .map(|(id, _)| *id)
    }

    /// Takes in what the chain of the temporary peer shows, after each answer and once a second.
    ///
    /// If the others hid blocks, this one becomes a full peer in the place of a random one of them.
    /// Only one leaves, because the proof can be forged: a hostile seed that also mines can show two
    /// blocks of its own that nobody else has seen.
    pub fn checked(&mut self, id: PeerId, check: Check, now: Now) -> Checked {
        let suspects = self.suspects(now);
        let Some(conn) = self.conns.get_mut(&id) else {
            return Checked::default();
        };
        if !conn.ready || conn.kind != Some(Outbound::Temporary) {
            return Checked::default();
        }
        let answered = !matches!(check, Check::Waiting | Check::Syncing);
        if answered && !conn.checked {
            // Checks come at random times, so an honest node lacks a block only as often as one is on
            // its way. That happens now and then, but not again and again.
            let is_behind = matches!(check, Check::Ahead | Check::Hidden);
            self.behind = if is_behind { self.behind + 1 } else { 0 };
        }
        conn.checked |= answered;
        let hidden = check == Check::Hidden || check == Check::Ahead && self.behind >= BEHIND_CHECKS;
        if hidden && !self.first_sync && !suspects.is_empty() {
            self.behind = 0;
            conn.kind = Some(Outbound::Full);
            conn.checked = false;
            conn.gossip = true;
            self.check_ended(now);
            self.alert_until = now.mono + ALERT_FOR;
            return Checked {
                keep: true,
                leave: self.make_room(id, suspects),
            };
        }
        let late = now.mono >= conn.opened + CHECK_TIME;
        let is_over = match check {
            Check::Nothing => true,
            // The first header sync can take longer. C11 limits it.
            Check::Syncing => late && !self.first_sync,
            _ => late,
        };
        Checked {
            keep: false,
            leave: is_over.then_some(id).into_iter().collect(),
        }
    }

    /// The full peers that had time to pass on what [`Check::Hidden`] is about. There are none after
    /// the node was offline, when it lacks blocks that nobody hid.
    fn suspects(&self, now: Now) -> Vec<PeerId> {
        let conns = self
            .conns
            .iter()
            .filter(|(_, c)| c.kind == Some(Outbound::Full) && now.mono >= c.opened + CHECK_TIME);
        conns.map(|(id, _)| *id).collect()
    }

    /// The peers that have to leave because this one has become a full peer: any other in its
    /// address group, and a random suspect if there are still too many.
    fn make_room(&mut self, id: PeerId, mut suspects: Vec<PeerId>) -> Vec<PeerId> {
        let group = self.conns.get(&id).map(|c| Group::of(c.addr.ip()));
        let shares = |c: &Conn| !self.config.private && Some(Group::of(c.addr.ip())) == group;
        let others = self.conns.iter().filter(|(other, _)| **other != id);
        let mut leave: Vec<_> = others
            .filter(|(_, c)| c.kind.is_some() && shares(c))
            .map(|(other, _)| *other)
            .collect();
        let stay = self.conns.iter().filter(|(id, _)| !leave.contains(id));
        if stay.filter(|(_, c)| c.kind == Some(Outbound::Full)).count() > MAX_FULL {
            suspects.retain(|id| !leave.contains(id));
            leave.extend(self.rng.choose(&suspects));
        }
        leave
    }

    fn check_ended(&mut self, now: Now) {
        self.last_check = Some(now.mono);
        self.check_at = next_check(&mut self.rng, now);
    }

    /// The node at this address turned out to be this one, so it is not dialled again. A seed is,
    /// because anyone on the network path can send this node's `hello` back to it.
    pub fn connected_to_self(&mut self, addr: SocketAddr) {
        let addr = canonical(addr.ip(), addr.port());
        if self.config.seeds.iter().any(|s| s.addr == addr) {
            return;
        }
        self.table.remove(&addr);
        if !self.own.contains(&addr) {
            if self.own.len() == MAX_OWN {
                self.own.pop();
            }
            self.own.push(addr);
        }
    }

    /// The address of a connection that has not been passed to [`Finder::closed`].
    pub fn address(&self, id: PeerId) -> Option<SocketAddr> {
        self.conns.get(&id).map(|c| c.addr)
    }

    /// Whether to send this peer a `getaddr`.
    pub fn wants_getaddr(&self, id: PeerId) -> bool {
        self.conns
            .get(&id)
            .is_some_and(|c| c.ready && c.gossip && c.kind.is_some())
    }

    /// Takes in the addresses of an `addr` that had `received` entries, of which `entries` are
    /// left after limit C8. Returns what to pass on, and to whom.
    pub fn addresses(
        &mut self,
        id: PeerId,
        entries: &[AddrEntry],
        received: usize,
        now: Now,
    ) -> Vec<(PeerId, AddrEntry)> {
        let mut out = Vec::new();
        let Some(conn) = self.conns.get(&id) else {
            return out;
        };
        if !conn.ready || conn.is_block_only() {
            return out;
        }
        let sender = Group::of(conn.addr.ip());
        let chosen = conn.kind.is_some();
        for entry in entries {
            let addr = canonical(entry.ip, entry.port);
            let usable = self.config.private || is_public(addr.ip());
            if !usable || addr.port() == 0 || self.own.contains(&addr) {
                continue;
            }
            let entry = AddrEntry {
                last_seen: entry.last_seen.min(now.unix),
                ip: addr.ip(),
                ..*entry
            };
            // Nobody passes on what `getaddr` would leave out.
            let recent = now.unix - entry.last_seen <= OLD_AFTER;
            let news = recent
                && self.table.get(&addr).is_none_or(|known| {
                    // Known only from this node's own connection: any claim is news.
                    known.last_seen == 0
                        || entry.last_seen
                            >= known.last_seen.min(now.unix) + PASS_ON_AGAIN.as_secs()
                });
            self.table.heard(addr, &entry, sender, now.unix);
            // A longer message is this peer's own answer to `getaddr`. In a short one it may pass on
            // what strangers sent it, and they would push the answer out.
            if chosen && received > MAX_PASSED_ON {
                self.remember_from(id, addr);
            }
            if news && received <= MAX_PASSED_ON {
                self.pass_on(id, addr, entry, now, &mut out);
            }
        }
        out
    }

    fn remember_from(&mut self, id: PeerId, addr: SocketAddr) {
        if let Some(conn) = self.conns.get_mut(&id) {
            if !conn.sent.contains(&addr) {
                if conn.sent.len() == MAX_FROM_PEER {
                    conn.sent.pop_front();
                }
                conn.sent.push_back(addr);
            }
        }
    }

    fn pass_on(
        &mut self,
        from: PeerId,
        addr: SocketAddr,
        entry: AddrEntry,
        now: Now,
        out: &mut Vec<(PeerId, AddrEntry)>,
    ) {
        if self.passed_on.contains(&addr, now.mono) {
            return;
        }
        let mut peers: Vec<_> = self
            .conns
            .iter()
            .filter(|(id, c)| **id != from && c.ready && c.gossip)
            .map(|(id, _)| *id)
            .collect();
        if peers.is_empty() {
            return;
        }
        self.passed_on.insert(addr, now.mono);
        for _ in 0..PASS_ON_TO.min(peers.len()) {
            let peer = peers.swap_remove(self.rng.below(peers.len()));
            out.push((peer, entry));
        }
    }

    /// The answer to a `getaddr`: the same random sample for 24 h. A sample of fewer than 1,000
    /// addresses is topped up once an hour. So nobody learns more than 1,000 addresses a day, and
    /// a node that was asked when it had just started does not answer with nothing for a day.
    pub fn getaddr_answer(&mut self, now: Now) -> Vec<AddrEntry> {
        let old = self
            .sample
            .take()
            .filter(|s| now.mono < s.made + DAY)
            .unwrap_or(Sample {
                made: now.mono,
                filled: now.mono,
                entries: Vec::new(),
            });
        let mut sample = old;
        let short = sample.entries.len() < MAX_ADDRESSES;
        if short && (sample.entries.is_empty() || now.mono >= sample.filled + HOUR) {
            sample.filled = now.mono;
            let given: HashSet<_> = sample
                .entries
                .iter()
                .map(|e| SocketAddr::new(e.ip, e.port))
                .collect();
            let mut more: Vec<_> = self
                .table
                .entries()
                .filter(|e| !e.is_old(now.unix) && !given.contains(&e.addr))
                .map(Entry::message)
                .collect();
            while sample.entries.len() < MAX_ADDRESSES && !more.is_empty() {
                let entry = more.swap_remove(self.rng.below(more.len()));
                sample.entries.push(entry);
            }
        }
        let answer = sample.entries.clone();
        self.sample = Some(sample);
        answer
    }

    /// The peers to send this node's own address to now, each in an `addr` with one entry.
    pub fn announcements(&mut self, now: Now) -> Vec<(PeerId, AddrEntry)> {
        let Some((own, services)) = self.config.own else {
            return Vec::new();
        };
        let entry = AddrEntry {
            last_seen: now.unix,
            services,
            ip: own.ip(),
            port: own.port(),
        };
        let mut out = Vec::new();
        for (id, conn) in &mut self.conns {
            let due = conn.announced.is_none_or(|at| now.mono >= at + DAY);
            if conn.ready && conn.gossip && due {
                conn.announced = Some(now.mono);
                out.push((*id, entry));
            }
        }
        out
    }
}

impl Conn {
    fn new(addr: SocketAddr, kind: Option<Outbound>, now: Now) -> Self {
        Conn {
            addr,
            kind,
            was_saved: false,
            opened: now.mono,
            ready: false,
            checked: false,
            services: 0,
            gossip: false,
            sent: VecDeque::new(),
            announced: None,
        }
    }

    fn is_block_only(&self) -> bool {
        self.kind == Some(Outbound::BlockOnly)
    }
}

/// When to open the next temporary connection while blocks arrive. Peers must not be able to guess
/// it.
fn next_check(rng: &mut Rng, now: Now) -> Duration {
    let seconds = rng.below(CHECK_WITHIN.as_secs() as usize);
    now.mono + RETRY_AFTER + Duration::from_secs(seconds as u64)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Operator {
    Named(String),
    Unnamed(SocketAddr),
}

fn operator(seed: &Seed) -> Operator {
    match &seed.operator {
        Some(name) => Operator::Named(name.clone()),
        None => Operator::Unnamed(seed.addr),
    }
}

/// Which inbound peer to drop when their places are full (G1), or `None` to refuse the newcomer.
/// It first protects the peers that are hardest to imitate, four for each reason, and then drops
/// the newest peer of the address group with the most peers left.
pub fn evict_inbound(peers: &[InboundPeer]) -> Option<PeerId> {
    let mut left = peers.to_vec();
    protect(&mut left, |p| p.last_block.map(Reverse));
    protect(&mut left, |p| p.last_tx.map(Reverse));
    protect(&mut left, |p| p.lowest_ping);
    protect(&mut left, |p| Some(p.connected));
    let mut groups: BTreeMap<Group, usize> = BTreeMap::new();
    for peer in &left {
        *groups.entry(peer.group).or_default() += 1;
    }
    let size = |p: &InboundPeer| groups.get(&p.group).copied();
    left.iter()
        .max_by_key(|p| (size(p), p.connected, p.id))
        .map(|p| p.id)
}

/// Removes the peers with the lowest keys from the list. A peer without a key is not protected.
fn protect<K: Ord>(left: &mut Vec<InboundPeer>, key: impl Fn(&InboundPeer) -> Option<K>) {
    let mut best: Vec<_> = left.iter().filter_map(|p| Some((key(p)?, p.id))).collect();
    best.sort();
    best.truncate(PROTECTED);
    left.retain(|p| best.iter().all(|(_, id)| *id != p.id));
}

/// The addresses passed on in the last 20 h (G27). An address is added only while it is not in
/// here, so the numbers count up with age. These are trees because a hash map of this size would
/// at times hold two copies of itself.
#[derive(Default)]
struct PassedOn {
    next: u64,
    by_age: BTreeMap<u64, (SocketAddr, Duration)>,
    number: BTreeMap<SocketAddr, u64>,
    groups: BTreeSet<(Group, u64)>,
}

impl PassedOn {
    fn contains(&mut self, addr: &SocketAddr, now: Duration) -> bool {
        while let Some((&oldest, (_, at))) = self.by_age.first_key_value() {
            if now < *at + PASS_ON_AGAIN {
                break;
            }
            self.forget(oldest);
        }
        self.number.contains_key(addr)
    }

    fn insert(&mut self, addr: SocketAddr, now: Duration) {
        let group = Group::of(addr.ip());
        let mut in_group = self.groups.range((group, 0)..=(group, u64::MAX));
        let oldest = in_group.next().map(|(_, number)| *number);
        if in_group.count() + 1 >= MAX_REMEMBERED_PER_GROUP {
            oldest.into_iter().for_each(|n| self.forget(n));
        } else if self.number.len() >= MAX_REMEMBERED {
            let oldest = self.by_age.first_key_value().map(|(number, _)| *number);
            oldest.into_iter().for_each(|n| self.forget(n));
        }
        self.by_age.insert(self.next, (addr, now));
        self.number.insert(addr, self.next);
        self.groups.insert((group, self.next));
        self.next += 1;
    }

    fn forget(&mut self, number: u64) {
        if let Some((addr, _)) = self.by_age.remove(&number) {
            self.number.remove(&addr);
            self.groups.remove(&(Group::of(addr.ip()), number));
        }
    }
}

/// Random numbers nobody outside can predict, from one random seed.
struct Rng {
    hash: HashFn,
    seed: Hash32,
    drawn: u64,
}

impl Rng {
    fn new(hash: HashFn, seed: Hash32) -> Self {
        Rng {
            hash,
            seed,
            drawn: 0,
        }
    }

    fn draw(&mut self) -> u64 {
        self.drawn += 1;
        keyed(
            self.hash,
            &self.seed,
            b"random",
            &[&self.drawn.to_le_bytes()],
        )
    }

    /// A number below `n`, which is not 0. The bias is below 2⁻⁴⁰ for the sizes used here.
    fn below(&mut self, n: usize) -> usize {
        (self.draw() % n as u64) as usize
    }

    fn choose<T: Copy>(&mut self, from: &[T]) -> Option<T> {
        if from.is_empty() {
            return None;
        }
        Some(from[self.below(from.len())])
    }

    fn key(&mut self) -> Hash32 {
        let mut key = [0; 32];
        for part in key.chunks_exact_mut(8) {
            part.copy_from_slice(&self.draw().to_le_bytes());
        }
        key
    }
}
