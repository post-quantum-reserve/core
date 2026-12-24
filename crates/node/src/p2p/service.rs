//! The running peer-to-peer side of a node: the connections of [`super::network`] joined with the
//! choice of peers in [`super::finder`] (`docs/p2p-wire.md` §§10 and 12).
//!
//! It opens connections, asks for addresses, passes them on and answers `getaddr`. It does not sync
//! or relay yet, so it answers as a node in its first sync does: no headers and no blocks.
//!
//! Locks: the finder may be locked while the network locks its own state, as [`Finder::dial`] does.
//! So nothing that the network calls with a lock held may lock the finder: that is
//! [`Handler::evict`], and [`Handler::height`], which [`Network::connect`] calls.

use super::connection::{Closed, Wanted};
use super::finder::{evict_inbound, Finder, Now};
use super::message::{AddrEntry, Headers, Message};
use super::network::{Answer, Clock, Config, Handler, Hash, Network, Peer, Verdict};
use super::peers::{InboundPeer, PeerId};
use super::session::Received;
use super::Violation;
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
pub struct Service {
    network: Arc<Network<Joined>>,
}

/// What the callbacks of the network work on.
struct Joined {
    /// Empty only until [`Service::start`] returns. Weak, because the network owns this.
    network: OnceLock<Weak<Network<Joined>>>,
    clock: Clock,
    height: AtomicU64,
    finder: Mutex<Finder>,
}

impl Service {
    /// Starts to connect to peers. `finder` must have been made with a [`Now::read`] of `clock`.
    pub fn start(config: Config, finder: Finder, hash: Hash, clock: Clock) -> io::Result<Self> {
        let joined = Joined {
            network: OnceLock::new(),
            clock: clock.clone(),
            height: AtomicU64::new(0),
            finder: Mutex::new(finder),
        };
        let network = Arc::new(Network::new(config, joined, hash, clock)?);
        let _ = network.handler().network.set(Arc::downgrade(&network));
        Ok(Service { network })
    }

    /// Accepts connections too. Returns the address in use.
    pub fn listen(&self, listener: TcpListener) -> io::Result<SocketAddr> {
        self.network.listen(listener)
    }

    /// A new block extended the best chain, which now has this height.
    pub fn new_block(&self, height: u64) {
        let joined = self.network.handler();
        joined.height.store(height, Ordering::SeqCst);
        joined.finder().new_block(joined.now());
    }

    /// The first sync has ended: the node needs its connections to seeds no longer.
    pub fn first_sync_done(&self) {
        self.network.handler().finder().first_sync_done();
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

impl Joined {
    fn now(&self) -> Now {
        Now::read(&self.clock)
    }

    fn finder(&self) -> MutexGuard<'_, Finder> {
        self.finder.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `None` while the node starts or stops.
    fn network(&self) -> Option<Arc<Network<Joined>>> {
        self.network.get()?.upgrade()
    }

    /// Sends each peer its entries in one `addr`. If a peer reads too slowly or has gone, they are
    /// lost, which the protocol allows.
    fn send_addresses(&self, network: &Network<Joined>, entries: Vec<(PeerId, AddrEntry)>) {
        let mut by_peer: BTreeMap<PeerId, Vec<AddrEntry>> = BTreeMap::new();
        for (peer, entry) in entries {
            by_peer.entry(peer).or_default().push(entry);
        }
        for (peer, entries) in by_peer {
            let _ = network.send(peer, &Message::Addr(entries));
        }
    }
}

impl Handler for Joined {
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
        if let Some(network) = self.network().filter(|_| ask) {
            let _ = network.send(peer.id, &Message::GetAddr);
        }
    }

    fn message(&self, _: PeerId, _: Message, _: Received) -> Verdict {
        // The node asks for nothing yet, so this was unasked and has been charged.
        Verdict::Keep
    }

    fn addresses(&self, peer: PeerId, entries: Vec<AddrEntry>, received: usize) {
        let now = self.now();
        let pass_on = self.finder().addresses(peer, &entries, received, now);
        if let Some(network) = self.network() {
            self.send_addresses(&network, pass_on);
        }
    }

    fn answer(&self, _: PeerId, wanted: &Wanted) -> Answer {
        match wanted {
            Wanted::Addresses => {
                let entries = self.finder().getaddr_answer(self.now());
                Answer::Message(Message::Addr(entries))
            }
            Wanted::Headers(request) => Answer::Message(Message::Headers(Headers {
                request_id: request.request_id,
                headers: Vec::new(),
            })),
            _ => Answer::Missing,
        }
    }

    fn closed(&self, peer: PeerId, why: &Closed) {
        let mut finder = self.finder();
        if matches!(why, Closed::Violation(Violation::SelfConnection)) {
            if let Some(own) = finder.address(peer) {
                finder.connected_to_self(own);
            }
        }
        finder.closed(peer, self.now());
    }

    fn evict(&self, peers: &[InboundPeer]) -> Option<PeerId> {
        evict_inbound(peers)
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
    }
}
