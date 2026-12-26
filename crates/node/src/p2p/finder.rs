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
    most_served, Check, Group, InboundPeer, Newcomer, Outbound, PeerId, MAX_BLOCK_ONLY, MAX_FULL,
    MAX_TEMPORARY,
};
use super::table::{canonical, is_public, keyed, Damaged, Entry, HashFn, Table, OLD_AFTER};
use core_types::chainwork::ChainWork;
use core_types::Hash32;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::time::Duration;

/// Operators of seeds that a node stays connected to during its first sync.
pub const SEED_OPERATORS: usize = 3;
/// How long the first sync goes on after the first answer to a `getheaders`, if seeds of fewer
/// operators than that have answered one. Each seed is tried twice in this time, so it is longer
/// than [`RETRY_AFTER`] and [`RETRY_WITHIN`] together.
pub const SEEDS_WAIT: Duration = Duration::from_secs(33 * 60);
/// Age of the newest block at which the node asks somebody else.
pub const NO_BLOCK_FOR: Duration = Duration::from_secs(30 * 60);
/// Each node adds a random part of this. Otherwise all of them would ask the seeds in the same
/// second.
pub const NO_BLOCK_WITHIN: Duration = Duration::from_secs(2 * 60);
/// Shortest time between two attempts to reach one address. By then the other node has nearly
/// forgotten the last one, so this node does not count there as somebody who comes often
/// (`docs/p2p-wire.md` §11.3).
pub const RETRY_AFTER: Duration = Duration::from_secs(16 * 60);
/// After [`RETRY_AFTER`], the address may be tried again at a random second within this time.
/// Whoever had the last connection closed must not know when to do it again.
pub const RETRY_WITHIN: Duration = Duration::from_secs(16 * 60);
/// Time until the next attempt if nobody answered and no other outbound peer is connected. Then this
/// node's own line may be down, for example when it starts before its network does. On a private
/// network the same after the only outbound peer has left. This must be shorter than
/// [`super::sync::ALONE_FOR`], when the node stops waiting for its own peers.
pub const RETRY_ALONE: Duration = Duration::from_secs(60);
/// Shortest time between the end of one temporary connection and the start of the next.
pub const CHECK_AFTER: Duration = Duration::from_secs(10 * 60);
/// After [`CHECK_AFTER`], the next temporary connection starts at a random second within this time,
/// also while blocks arrive. That makes one an hour on average.
pub const CHECK_WITHIN: Duration = Duration::from_secs(100 * 60);
/// Longest life of a temporary connection.
pub const CHECK_TIME: Duration = Duration::from_secs(10 * 60);
/// Time in which the lasting peers have to pass on what a temporary peer has shown, plus
/// [`LATE_EACH`] for each missing block. After that they have hidden it.
pub const LATE_AFTER: Duration = Duration::from_secs(2 * 60);
pub const LATE_EACH: Duration = Duration::from_secs(5);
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
/// Inbound peers that a node with full places keeps in their first minute (G1).
pub const MAX_NEW: usize = 32;
/// How long an inbound peer counts as new.
pub const NEW_FOR: Duration = Duration::from_secs(60);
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
    /// A network of private addresses, for tests. Any address is accepted, two outbound peers may
    /// share an address group, and a node that loses its only one tries it again soon.
    pub private: bool,
}

struct Conn {
    addr: SocketAddr,
    /// `None` for an inbound connection.
    kind: Option<Outbound>,
    /// Whether it is a block-only peer of the last run.
    was_saved: bool,
    /// Whether no outbound peer was connected when this attempt began.
    was_alone: bool,
    /// Nobody answered this attempt, and the fault may be this node's own line, for example when it
    /// starts before its network does.
    no_line: bool,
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

struct Tried {
    last: Duration,
    /// When it may be tried again.
    again: Duration,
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
    /// The addresses that must not be tried again yet. [`MAX_DIALS`] bounds their number.
    tried: HashMap<SocketAddr, Tried>,
    passed_on: PassedOn,
    sample: Option<Sample>,
    own: Vec<SocketAddr>,
    first_sync: bool,
    /// The operators of seeds that have shown their headers in the first sync.
    heard: HashSet<Operator>,
    /// When the first peer did so.
    heard_at: Option<Duration>,
    /// [`NO_BLOCK_FOR`] and the random part of this node.
    no_block_for: Duration,
    /// When the newest block will be that old.
    no_block_at: Duration,
    /// When the last temporary connection with an answer ended.
    last_check: Option<Duration>,
    /// When to open the next one, even if blocks arrive.
    check_at: Duration,
    missing: Option<Missing>,
    alert_until: Duration,
}

/// Blocks that a temporary peer has shown and this node lacks.
struct Missing {
    /// The work of the chain that ends in them.
    work: ChainWork,
    since: Duration,
    /// When the lasting peers have hidden them.
    late_at: Duration,
}

/// What follows from [`Finder::checked`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Checked {
    /// This temporary peer is a full one from now on.
    pub keep: Option<PeerId>,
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
        let no_block_for = NO_BLOCK_FOR + rng.within(NO_BLOCK_WITHIN);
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
            heard: HashSet::new(),
            heard_at: None,
            no_block_for,
            no_block_at: now.mono + no_block_for,
            last_check: None,
            missing: None,
            alert_until: Duration::ZERO,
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

    /// Whether the first sync goes on.
    pub fn is_first_sync(&self) -> bool {
        self.first_sync
    }

    /// The peer has answered `getheaders`, and has no more headers to show.
    pub fn heard(&mut self, id: PeerId, now: Now) {
        let conn = self.conns.get(&id).filter(|c| c.kind.is_some());
        let Some(addr) = conn.filter(|_| self.first_sync).map(|c| c.addr) else {
            return;
        };
        self.heard_at.get_or_insert(now.mono);
        let seed = self.config.seeds.iter().find(|s| s.addr == addr);
        self.heard.extend(seed.map(operator));
    }

    /// Whether the first sync may end once the node has every block it knows of. One seed is not
    /// enough, because it could keep the node from the others by showing no blocks, or a few.
    pub fn has_heard_enough(&self, now: Now) -> bool {
        self.heard.len() >= self.operators_needed()
            || self.heard_at.is_some_and(|at| now.mono >= at + SEEDS_WAIT)
    }

    /// [`SEED_OPERATORS`], or how many the list has.
    fn operators_needed(&self) -> usize {
        let seeds = self.config.seeds.iter();
        let others = seeds.filter(|s| !self.own.contains(&s.addr));
        let listed: HashSet<_> = others.map(operator).collect();
        listed.len().min(SEED_OPERATORS)
    }

    /// The best chain has a new last block, with this timestamp. Peers that hold blocks back do not
    /// make them any younger.
    pub fn new_block(&mut self, timestamp: u64, now: Now) {
        let age = if self.first_sync {
            0
        } else {
            now.unix.saturating_sub(timestamp)
        };
        self.no_block_at = now.mono + self.no_block_for.saturating_sub(Duration::from_secs(age));
    }

    /// Opens at most one connection, and returns whether it did. `connect` has to return at once,
    /// with the ID that later calls use for this connection, or `None` if it did not start one.
    /// Every ID it returns must later be passed to [`Finder::closed`].
    pub fn dial(
        &mut self,
        now: Now,
        connect: impl FnOnce(SocketAddr, Outbound) -> Option<PeerId>,
    ) -> bool {
        self.tried.retain(|_, tried| now.mono < tried.again);
        let recent = self
            .tried
            .values()
            .filter(|tried| now.mono < tried.last + DIAL_WINDOW);
        if recent.count() >= MAX_DIALS {
            return false;
        }
        let Some((addr, kind)) = self.next(now) else {
            return false;
        };
        let Some(id) = connect(addr, kind) else {
            return false;
        };
        let tried = Tried {
            last: now.mono,
            again: now.mono + RETRY_AFTER + self.rng.within(RETRY_WITHIN),
        };
        self.tried.insert(addr, tried);
        let mut conn = Conn::new(addr, Some(kind), now);
        conn.was_saved = self.saved.contains(&addr);
        conn.was_alone = self.is_alone();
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
        // Without a lasting peer there is nothing to compare, and the check would only use up an
        // address that the node needs for one.
        if (no_blocks || !self.first_sync && now.mono >= self.check_at)
            && !self.is_alone()
            && self.open(Outbound::Temporary) < MAX_TEMPORARY
            && self
                .last_check
                .is_none_or(|at| now.mono >= at + CHECK_AFTER)
        {
            // A seed is allowed here even if an outbound peer is in its address group. Otherwise
            // hostile peers next to the seeds could prevent this check.
            // Without a seed, one that worked before is the best choice. The rest of the table and
            // the peers' own answers are easier to fill for an attacker.
            let addr = self
                .pick_seed(|_| true, true)
                .or_else(|| self.pick_from_table(true))
                .or_else(|| self.pick());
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
        // The places of saved peers that are tried again within a minute stay free.
        let soon = |a: &&SocketAddr| {
            let tried = self.tried.get(a);
            tried.is_some_and(|t| t.again <= t.last + RETRY_ALONE)
        };
        let waiting = self.saved.iter().filter(soon).count();
        if self.open(Outbound::BlockOnly) + waiting < MAX_BLOCK_ONLY {
            return self.pick().map(|addr| (addr, Outbound::BlockOnly));
        }
        None
    }

    /// Whether there is an address that could take the place of an outbound peer.
    pub fn knows_another(&mut self) -> bool {
        self.pick().is_some()
    }

    fn open(&self, kind: Outbound) -> usize {
        self.conns.values().filter(|c| c.kind == Some(kind)).count()
    }

    /// How many more operators of seeds the node needs a connection to.
    fn seeds_wanted(&self) -> usize {
        if !self.first_sync {
            return 0;
        }
        let wanted = self.operators_needed();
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
                Source::Table => {
                    let first = self.rng.below(2) == 1;
                    let addr = self.pick_from_table(first);
                    addr.or_else(|| self.pick_from_table(!first))
                }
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

    /// An address from the part of the table for those that worked, or from the other part.
    fn pick_from_table(&mut self, worked: bool) -> Option<SocketAddr> {
        let known: Vec<_> = self
            .table
            .part(worked)
            .map(|e| e.addr)
            .filter(|a| self.may_dial_unlisted(a))
            .collect();
        self.rng.choose(&known)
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

    /// Whether no outbound peer is connected.
    fn is_alone(&self) -> bool {
        !self.conns.values().any(|c| c.kind.is_some() && c.ready)
    }

    /// Nobody answered this attempt. Call it before [`Finder::closed`].
    pub fn unreachable(&mut self, id: PeerId) {
        let is_alone = self.is_alone();
        let Some(conn) = self.conns.get_mut(&id) else {
            return;
        };
        conn.no_line = is_alone || conn.was_alone;
        if conn.no_line {
            let addr = conn.addr;
            self.retry_soon(&addr);
        }
    }

    fn retry_soon(&mut self, addr: &SocketAddr) {
        if let Some(tried) = self.tried.get_mut(addr) {
            tried.again = tried.last + RETRY_ALONE;
        }
    }

    /// A connection has ended, or an attempt to open one has failed.
    pub fn closed(&mut self, id: PeerId, now: Now) {
        let Some(conn) = self.conns.remove(&id) else {
            return;
        };
        if conn.checked {
            self.check_ended(&conn.addr, now);
        }
        if conn.ready {
            if conn.kind.is_some() && !conn.is_secret() {
                self.table.seen(&conn.addr, conn.services, now.unix);
            }
            // On a public network somebody may have pushed this node out, so it does not come back
            // at a time that they can foresee.
            if self.config.private && self.is_alone() {
                self.retry_soon(&conn.addr);
            }
        } else if !conn.no_line && !self.is_alone() {
            self.table.failed(&conn.addr, now.unix);
        } else if conn.was_saved {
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

    /// The work of the chain that a temporary peer has shown, while it has not arrived.
    pub fn missing(&self) -> Option<ChainWork> {
        self.missing.as_ref().map(|m| m.work)
    }

    /// Takes in how the chain of the temporary peer compares, after each of its answers and once a
    /// second. `arrived` is [`Finder::missing`] once the validated blocks have as much work.
    ///
    /// If the lasting peers do not pass on in time what this one has shown, they hide blocks, and it
    /// becomes a full peer in the place of a random one of them. Only one leaves, because the proof
    /// can be forged: a hostile seed that also mines can show a block that nobody else has seen.
    pub fn checked(
        &mut self,
        temporary: Option<(PeerId, Check)>,
        arrived: Option<ChainWork>,
        now: Now,
    ) -> Checked {
        self.missing.take_if(|m| Some(m.work) == arrived);
        // It may have closed since.
        let temporary = temporary.filter(|(id, _)| self.temporary() == Some(*id));
        if let Some((id, check)) = temporary {
            self.answered(id, check, now);
        }
        if let Some(missing) = self.missing.take_if(|m| now.mono >= m.late_at) {
            let suspects = self.suspects(missing.since);
            if !suspects.is_empty() {
                self.alert_until = now.mono + ALERT_FOR;
                let knows = |(_, check): &(_, Check)| matches!(check, Check::Ahead(..));
                let keep = temporary.filter(knows).map(|(id, _)| id);
                keep.into_iter().for_each(|id| self.promote(id, now));
                let leave = self.make_room(keep, suspects);
                return Checked { keep, leave };
            }
        }
        let over = temporary.filter(|(id, check)| self.is_over(*id, *check, now));
        Checked {
            keep: None,
            leave: over.into_iter().map(|(id, _)| id).collect(),
        }
    }

    fn answered(&mut self, id: PeerId, check: Check, now: Now) {
        let Some(conn) = self.conns.get_mut(&id) else {
            return;
        };
        let is_first = !conn.checked;
        conn.checked |= !matches!(check, Check::Waiting | Check::Syncing);
        // During the first sync blocks are missing anyway.
        if let (Check::Ahead(blocks, work), true, false) = (check, is_first, self.first_sync) {
            let blocks = u32::try_from(blocks).unwrap_or(u32::MAX);
            self.missing.get_or_insert(Missing {
                work,
                since: now.mono,
                late_at: now.mono + LATE_AFTER + LATE_EACH.saturating_mul(blocks),
            });
        }
    }

    fn is_over(&self, id: PeerId, check: Check, now: Now) -> bool {
        let opened = self.conns.get(&id).map(|c| c.opened);
        let is_late = opened.is_some_and(|at| now.mono >= at + CHECK_TIME);
        match check {
            Check::Nothing => true,
            // What it showed first has arrived.
            Check::Ahead(..) if !self.first_sync && self.missing.is_none() => true,
            // The first header sync can take longer. C11 limits it.
            Check::Syncing => is_late && !self.first_sync,
            Check::Waiting | Check::Ahead(..) => is_late,
        }
    }

    /// The full peers that have been connected since then. Others may not have known of the blocks.
    fn suspects(&self, since: Duration) -> Vec<PeerId> {
        let conns = self.conns.iter();
        conns
            .filter(|(_, c)| c.kind == Some(Outbound::Full) && c.opened <= since)
            .map(|(id, _)| *id)
            .collect()
    }

    /// Turns the temporary peer into a full one.
    fn promote(&mut self, id: PeerId, now: Now) {
        let Some(conn) = self.conns.get_mut(&id) else {
            return;
        };
        conn.kind = Some(Outbound::Full);
        conn.checked = false;
        conn.gossip = true;
        let addr = conn.addr;
        self.check_ended(&addr, now);
    }

    /// The peers that have to leave: any that shares the address group of the new full peer, and a
    /// random suspect if there are still too many. Without a new one, a place has to be free for a
    /// seed.
    fn make_room(&mut self, new: Option<PeerId>, mut suspects: Vec<PeerId>) -> Vec<PeerId> {
        let group = new.and_then(|id| self.conns.get(&id));
        let group = group.map(|c| Group::of(c.addr.ip()));
        let shares = |c: &Conn| !self.config.private && Some(Group::of(c.addr.ip())) == group;
        let others = self.conns.iter().filter(|(id, _)| Some(**id) != new);
        let mut leave: Vec<_> = others
            .filter(|(_, c)| c.kind.is_some() && shares(c))
            .map(|(id, _)| *id)
            .collect();
        let stay = self.conns.iter().filter(|(id, _)| !leave.contains(id));
        let full = stay.filter(|(_, c)| c.kind == Some(Outbound::Full)).count();
        if full + usize::from(new.is_none()) > MAX_FULL {
            suspects.retain(|id| !leave.contains(id));
            leave.extend(self.rng.choose(&suspects));
        }
        leave
    }

    /// A temporary peer at this address has answered, and is none any more.
    fn check_ended(&mut self, addr: &SocketAddr, now: Now) {
        self.last_check = Some(now.mono);
        self.check_at = if self.config.seeds.iter().any(|s| s.addr == *addr) {
            next_check(&mut self.rng, now)
        } else {
            // It may belong to those who hide blocks, so the next check comes soon.
            now.mono + CHECK_AFTER
        };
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
        if !conn.ready || conn.is_secret() {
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
            was_alone: false,
            no_line: false,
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

    /// Whether nobody may find out about this connection, not even when it has ended. Hostile peers
    /// could cut off the block-only peers. While they hide blocks, they would pass them on as soon as
    /// they noticed a temporary peer.
    fn is_secret(&self) -> bool {
        matches!(self.kind, Some(Outbound::BlockOnly | Outbound::Temporary))
    }
}

/// When to open the next temporary connection while blocks arrive. Peers must not be able to guess
/// it.
fn next_check(rng: &mut Rng, now: Now) -> Duration {
    now.mono + CHECK_AFTER + rng.within(CHECK_WITHIN)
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

/// Which inbound peer to drop for a newcomer when their places are full (G1), or `None` to refuse
/// it.
///
/// A peer is new for a minute. If there would be more than 32 new ones, one of them goes, as
/// [`most_served`] says. So a flood pushes out at most 32 of the others in a minute, and an honest
/// new peer has time to ask for something. Otherwise one of the others goes. Those that are hardest
/// to imitate are protected, four for each reason. Of the rest, it is the newest peer of the address
/// group with the most peers left.
pub fn evict_inbound(newcomer: &InboundPeer, peers: &[InboundPeer]) -> Option<PeerId> {
    let now = newcomer.connected;
    let all = peers.iter().chain([newcomer]).copied();
    let (new, mut left): (Vec<_>, Vec<_>) = all.partition(|p| now < p.connected + NEW_FOR);
    if new.len() > MAX_NEW {
        let new = new.iter().map(|p| Newcomer {
            id: p.id,
            crowding: p.crowding,
            arrived: p.arrived,
        });
        return most_served(new, now).filter(|id| *id != newcomer.id);
    }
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
pub(super) struct Rng {
    hash: HashFn,
    seed: Hash32,
    drawn: u64,
}

impl Rng {
    pub(super) fn new(hash: HashFn, seed: Hash32) -> Self {
        Rng {
            hash,
            seed,
            drawn: 0,
        }
    }

    pub(super) fn draw(&mut self) -> u64 {
        self.drawn += 1;
        keyed(
            self.hash,
            &self.seed,
            b"random",
            &[&self.drawn.to_le_bytes()],
        )
    }

    /// A number below `n`, which is not 0. The bias is below 2⁻⁴⁰ for the sizes used here.
    pub(super) fn below(&mut self, n: usize) -> usize {
        (self.draw() % n as u64) as usize
    }

    /// A whole number of seconds below this time.
    fn within(&mut self, time: Duration) -> Duration {
        Duration::from_secs(self.below(time.as_secs() as usize) as u64)
    }

    pub(super) fn choose<T: Copy>(&mut self, from: &[T]) -> Option<T> {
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
