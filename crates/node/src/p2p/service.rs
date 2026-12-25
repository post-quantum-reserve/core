//! The running peer-to-peer side of a node: the connections of [`super::network`] joined with the
//! choice of peers in [`super::finder`] and header sync in [`super::sync`] (`docs/p2p-wire.md` §§7,
//! 10 and 12).
//!
//! It opens connections, exchanges addresses, syncs headers, and serves and announces the headers of
//! the chain that this node has validated. A temporary peer shows it whether the others hide blocks.
//! It has no blocks to give yet and does not relay.
//!
//! Locks: the finder may be locked while the network locks its own state, as [`Finder::dial`] does.
//! So nothing that the network calls with a lock held may lock the finder: that is
//! [`Handler::evict`], and [`Handler::height`], which [`Network::connect`] calls. The headers are
//! never locked together with the finder or while a message is sent.

use super::connection::{Closed, Wanted};
use super::finder::{evict_inbound, Finder, Now};
use super::headers::HeaderRules;
use super::message::{AddrEntry, Kind, Message};
use super::network::{Answer, Clock, Config, Handler, Hash, Network, Peer, Source, Verdict};
use super::peers::{InboundPeer, PeerId};
use super::session::Received;
use super::sync::{HeaderSync, Out};
use super::Violation;
use core_types::codec::{Wire, HEADER_BYTES};
use core_types::Hash32;
use std::collections::BTreeMap;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

impl Now {
    pub fn read(clock: &Clock) -> Self {
        Now {
            unix: clock.unix(),
            mono: clock.now(),
        }
    }
}

/// The peers of one node. Dropping it closes all connections.
pub struct Service<R: HeaderRules> {
    network: Arc<Network<Joined<R>>>,
}

/// What the callbacks of the network work on.
struct Joined<R: HeaderRules> {
    /// Empty only until [`Service::start`] returns. Weak, because the network owns this.
    network: OnceLock<Weak<Network<Joined<R>>>>,
    clock: Clock,
    height: AtomicU64,
    finder: Mutex<Finder>,
    headers: Arc<Mutex<HeaderSync<R>>>,
}

/// The payload of a `headers` answer. A full one is longer than C19 lets a peer keep in memory, so
/// this holds only the IDs.
struct HeadersAnswer<R> {
    headers: Arc<Mutex<HeaderSync<R>>>,
    request_id: u32,
    ids: Vec<Hash32>,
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
        let headers = self.headers.lock().unwrap_or_else(PoisonError::into_inner);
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
}

impl<R: HeaderRules> Service<R> {
    /// Starts to connect to peers. `finder` and `headers` must have been made with a [`Now::read`]
    /// of `clock`, and `headers` with the genesis block that `config` names.
    ///
    /// A node with a stored chain puts it into `headers` first ([`HeaderSync::add_own`] and
    /// [`HeaderSync::activate`]), so that `hello` gives the right height. If its best block is
    /// recent, it calls [`Service::first_sync_done`] right after this. Otherwise three places stay
    /// reserved for seeds, and it answers `getheaders` with nothing.
    pub fn start(
        config: Config,
        finder: Finder,
        headers: HeaderSync<R>,
        hash: Hash,
        clock: Clock,
    ) -> io::Result<Self> {
        if headers.tree().genesis().id != config.genesis_id {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "genesis"));
        }
        let joined = Joined {
            network: OnceLock::new(),
            clock: clock.clone(),
            height: AtomicU64::new(headers.tree().active_height()),
            finder: Mutex::new(finder),
            headers: Arc::new(Mutex::new(headers)),
        };
        let network = Arc::new(Network::new(config, joined, hash, clock)?);
        let _ = network.handler().network.set(Arc::downgrade(&network));
        Ok(Service { network })
    }

    /// Accepts connections too. Returns the address in use.
    pub fn listen(&self, listener: TcpListener) -> io::Result<SocketAddr> {
        self.network.listen(listener)
    }

    /// The node has fully validated a new best chain, which ends in this block. Its header must be
    /// stored. Returns whether it is. Announces the block once the first sync has ended.
    pub fn new_block(&self, id: Hash32) -> bool {
        let joined = self.network.handler();
        let mut headers = joined.headers();
        let Some((height, out)) = headers.activate(id) else {
            return false;
        };
        let header = headers.tree().header(&id);
        let timestamp = header.map_or(0, |h| h.timestamp.get());
        drop(headers);
        joined.height.store(height, Ordering::SeqCst);
        joined.finder().new_block(timestamp, joined.now());
        joined.send(&self.network, out);
        true
    }

    /// The first sync has ended: every block of the chosen chain is connected. The node needs its
    /// connections to seeds no longer, and answers `getheaders` with its headers.
    pub fn first_sync_done(&self) {
        let joined = self.network.handler();
        joined.finder().first_sync_done();
        joined.headers().first_sync_done();
    }

    /// Gives access to the headers. No message can be handled meanwhile.
    pub fn with_headers<T>(&self, f: impl FnOnce(&mut HeaderSync<R>) -> T) -> T {
        f(&mut self.network.handler().headers())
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
        self.finder.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn headers(&self) -> MutexGuard<'_, HeaderSync<R>> {
        self.headers.lock().unwrap_or_else(PoisonError::into_inner)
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
                self.headers().unsent(peer);
            }
        }
    }

    /// Looks at what the temporary peer has shown, and drops it or a peer that hid blocks.
    fn check(&self, network: &Network<Self>) {
        let (peer, missing) = {
            let finder = self.finder();
            (finder.temporary(), finder.missing())
        };
        let (check, arrived) = {
            let headers = self.headers();
            let check = peer.map(|id| (id, headers.compare(id)));
            (check, missing.filter(|work| !headers.lacks(work)))
        };
        let result = self.finder().checked(check, arrived, self.now());
        if let Some(peer) = result.keep {
            network.keep(peer);
            let _ = network.send(peer, &Message::GetAddr);
            let out = self.headers().keep(peer, self.now());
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
        let out = self.headers().connected(peer.id, kind, ip, self.now());
        if let Some(network) = self.network() {
            if ask {
                let _ = network.send(peer.id, &Message::GetAddr);
            }
            self.send(&network, out);
        }
    }

    fn message(&self, peer: PeerId, message: Message, _: Received) -> Verdict {
        let Message::Headers(headers) = message else {
            // The node asks for nothing else yet, so this was unasked and has been charged.
            return Verdict::Keep;
        };
        let (verdict, out) = self.headers().headers(peer, headers, self.now());
        if let Some(network) = self.network() {
            self.send(&network, out);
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
                Answer::Message(Message::Addr(entries))
            }
            Wanted::Headers(request) => match self.headers().answer(peer, request) {
                Some(ids) => Answer::Stored {
                    kind: Kind::Headers,
                    length: (COUNT_BYTES + ids.len() * HEADER_BYTES) as u32,
                    source: Box::new(HeadersAnswer {
                        headers: self.headers.clone(),
                        request_id: request.request_id,
                        ids,
                    }),
                },
                None => Answer::Refused(Violation::UnknownLocator),
            },
            _ => Answer::Missing,
        }
    }

    fn closed(&self, peer: PeerId, why: &Closed) {
        let out = self.headers().closed(peer, self.now());
        if let Some(network) = self.network() {
            self.send(&network, out);
        }
        let mut finder = self.finder();
        if matches!(why, Closed::Violation(Violation::SelfConnection)) {
            if let Some(own) = finder.address(peer) {
                finder.connected_to_self(own);
            }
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
        let out = self.headers().tick(now);
        self.send(&network, out);
        self.check(&network);
    }
}

#[cfg(test)]
mod tests {
    use super::super::finder;
    use super::super::headers::ChainEnd;
    use super::super::peers::{Group, Outbound};
    use super::*;
    use crate::chain::BlockLink;
    use core_types::chainwork::ChainWork;
    use core_types::codec::{BlockHeader, NBits, Timestamp};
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

    fn joined() -> Arc<Joined<NoRules>> {
        let clock = Clock::Manual(Arc::default());
        let now = Now::read(&clock);
        let hash = |_, _: &[u8]| [0; 32];
        let finder = Finder::new(finder::Config::default(), hash, [0; 32], now);
        let genesis = BlockHeader {
            nonce: [0; 32],
            prev_hash: [0; 32],
            tx_merkle_root: [0; 32],
            witness_commitment_root: [0; 32],
            timestamp: Timestamp::new(1_800_000_000).unwrap(),
            n_bits: NBits::new(0x2010_0000).unwrap(),
        };
        let headers = HeaderSync::new(genesis, NoRules, hash, now);
        Arc::new(Joined {
            network: OnceLock::new(),
            clock,
            height: AtomicU64::new(7),
            finder: Mutex::new(finder),
            headers: Arc::new(Mutex::new(headers)),
        })
    }

    /// The network calls these two while its table or the finder is locked, so one that waits for
    /// the finder could stop the node for good.
    #[test]
    fn height_and_evict_do_not_wait_for_the_finder() {
        let joined = joined();
        let _locked = (joined.finder(), joined.headers());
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
        let out = joined
            .headers()
            .connected(PeerId(1), Some(Outbound::Full), ip, joined.now());
        assert_eq!((out.len(), joined.headers().syncs()), (1, 1));
        // The network does not have this peer any more.
        joined.send(&network, out);
        assert_eq!(joined.headers().syncs(), 0);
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
