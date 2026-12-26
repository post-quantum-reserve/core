//! Payments that whole nodes pass on to each other over real connections on loopback, with the rules
//! of the test network (`docs/mempool.md` §7). Whom a node asks, and when, is in
//! `crates/node/tests/p2p_relay.rs`. All nodes of a test share one clock, which the test sets.

mod common;

use common::{created, owner, quick_rules, spend, Coin, TestNode, Twist, FEE, NOW};
use core_types::asert::expand;
use core_types::chainwork::{block_work, ChainWork};
use core_types::codec::{wtxid, Block, BlockHeader, Transaction, Wire};
use devnet::genesis::{genesis_block, GENESIS_ID};
use node::chain::{BlockLink, ChainStore};
use node::fs::DirFs;
use node::index::MemoryIndex;
use node::mempool::{Mempool, Refused};
use node::p2p::finder::{self, Finder, Now, Seed};
use node::p2p::frame::{encode, magic, FrameHeader, HEADER_BYTES};
use node::p2p::header_store::HeaderStore;
use node::p2p::headers::{ChainEnd, HeaderRules, HeaderTree};
use node::p2p::message::*;
use node::p2p::network::{Clock, Config};
use node::p2p::service::Service;
use node::p2p::storage::{load_headers, Bodies, Storage, StoreAndPool, Waiting};
use node::p2p::sync::HeaderSync;
use node::pool::Refusal;
use node::rules::{sha3, Rules};
use node::saved::Saved;
use node::spending::Spending;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SOUND: Twist = Twist {
    min_spend_height: 0,
    min_input_age: 0,
    too_much: false,
    bad_signature: false,
    two_burns: false,
    stranger: false,
};

/// Every header is valid. The store checks the blocks.
struct AnyHeader;

impl HeaderRules for AnyHeader {
    fn chain_work(&self, parent: &ChainEnd, header: &BlockHeader) -> Option<ChainWork> {
        parent
            .work
            .checked_add(&block_work(&expand(header.n_bits.get())?)?)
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

type Store = ChainStore<DirFs, MemoryIndex, Rules<Spending>>;

struct Peer {
    service: Service<AnyHeader>,
    waiting: Arc<StoreAndPool<Store>>,
    address: SocketAddr,
    dir: PathBuf,
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The clock of all nodes in a test.
struct Time(Arc<AtomicU64>);

impl Time {
    fn new() -> Self {
        Time(Arc::new(AtomicU64::new(NOW * 1_000_000_000)))
    }

    /// Lets time pass, a second at a time, until this is true.
    fn until(&self, nodes: &[&Peer], what: impl Fn() -> bool) {
        for _ in 0..1_500 {
            for _ in 0..5 {
                if what() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            self.0.fetch_add(1_000_000_000, Ordering::SeqCst);
            nodes.iter().for_each(|n| n.service.network().tick());
        }
        panic!("it never happens");
    }

    fn pass(&self, nodes: &[&Peer], seconds: u64) {
        let end = self.0.load(Ordering::SeqCst) + seconds * 1_000_000_000;
        self.until(nodes, || self.0.load(Ordering::SeqCst) >= end);
    }
}

impl Peer {
    /// A node that has these blocks already.
    fn new(time: &Time, name: &str, blocks: &[Vec<u8>], seeds: &[SocketAddr]) -> Self {
        let dir = std::env::temp_dir().join(format!("pqr-payments-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let fs = DirFs::open(&dir).unwrap();
        let genesis = genesis_block().unwrap();
        let index = MemoryIndex::default();
        let mut store =
            ChainStore::open(fs, 1 << 24, index, quick_rules(), GENESIS_ID, &genesis).unwrap();
        for block in blocks {
            store.add_block(block).unwrap();
        }
        let clock = Clock::Manual(time.0.clone());
        let now = Now::read(&clock);
        let first = Block::decode(&genesis).unwrap().header;
        let tree = HeaderTree::open(HeaderStore::in_memory().unwrap(), first, sha3).unwrap();
        let mut headers = HeaderSync::new(tree, AnyHeader, sha3, now);
        load_headers(&mut headers, &store).unwrap();
        let mempool = Mutex::new(Mempool::new(store.tip()));
        let store = Arc::new(Mutex::new(store));
        let waiting = Arc::new(StoreAndPool {
            store: store.clone(),
            mempool,
        });
        let storage = Storage {
            blocks: store,
            bodies: Bodies::open(dir.join("bodies")).unwrap(),
            pool: Some(waiting.clone()),
            waiting: Some(waiting.clone()),
        };
        let seed = |addr: &SocketAddr| Seed {
            addr: *addr,
            operator: None,
        };
        let config = finder::Config {
            seeds: seeds.iter().map(seed).collect(),
            own: None,
            private: true,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let finder = Finder::new(config, sha3, sha3(0, name.as_bytes()), now);
        let config = Config {
            genesis_id: GENESIS_ID,
            services: FULL_HISTORY,
            agent: String::new(),
            wants_transactions: true,
        };
        let service = Service::start(config, finder, headers, Some(storage), sha3, clock).unwrap();
        service.first_sync_done();
        service.listen(listener).unwrap();
        Peer {
            service,
            waiting,
            address,
            dir,
        }
    }

    fn has(&self, tx: &Transaction) -> bool {
        let mut has = false;
        let id = wtxid(&sha3, tx);
        self.waiting
            .read(&mut |pool| has = pool.by_wtxid(&id).is_some());
        has
    }

    fn len(&self) -> usize {
        let mut len = 0;
        self.waiting.read(&mut |pool| len = pool.len());
        len
    }

    fn pay(&self, tx: &Transaction) -> Result<(), Refused> {
        self.service.add_payment(tx).unwrap().unwrap()
    }
}

fn coins(blocks: &[Vec<u8>]) -> Vec<Coin> {
    let first = |block| created(&Block::decode(block).unwrap().txs.as_slice()[0])[0];
    blocks.iter().map(|block| first(block)).collect()
}

/// Payments pass from one end of a line of nodes to the other, and a mined one leaves every node.
#[test]
fn payments_reach_every_node() {
    let miner = TestNode::new("payments-miner");
    let blocks = miner.grow(&owner(), 730);
    let coin = coins(&blocks);
    let time = Time::new();
    let first = Peer::new(&time, "first", &blocks, &[]);
    let second = Peer::new(&time, "second", &blocks, &[first.address]);
    let third = Peer::new(&time, "third", &blocks, &[second.address]);
    let all = [&first, &second, &third];
    time.until(&all, || {
        all.iter()
            .map(|n| n.service.network().connections())
            .sum::<usize>()
            >= 4
    });
    // Handshakes and the first header sync.
    time.pass(&all, 5);

    let parent = spend(&[coin[0]], FEE, 1, SOUND);
    let child = spend(&created(&parent), FEE, 1, SOUND);
    let other = spend(&[coin[1]], FEE, 1, SOUND);
    assert_eq!(first.pay(&parent), Ok(()));
    assert_eq!(first.pay(&child), Ok(()));
    assert_eq!(third.pay(&other), Ok(()));
    let everywhere = |tx| all.iter().all(|node| node.has(tx));
    time.until(&all, || {
        [&parent, &child, &other].into_iter().all(everywhere)
    });
    assert_eq!(
        first.pay(&other),
        Err(Refused::Unwanted(Refusal::Known)),
        "it is there"
    );

    // A better payment takes the place of the old one everywhere.
    let newer = spend(&[coin[1]], 3 * FEE, 1, SOUND);
    assert_eq!(second.pay(&newer), Ok(()));
    time.until(&all, || everywhere(&newer));
    assert!(all.iter().all(|node| !node.has(&other)));

    // A block with two of the three.
    assert!(miner.send(&parent) && miner.send(&newer));
    let (block, _) = miner.mine(&owner());
    assert_eq!(miner.submit(&block), "active");
    first.service.add_block(&block).unwrap();
    time.until(&all, || {
        all.iter().all(|node| node.len() == 1 && node.has(&child))
    });
    for node in all {
        assert_eq!(node.service.last_failure(), None);
        assert!(node.service.network().connections() > 0);
    }
}

/// A peer that writes its messages by hand.
struct Raw(TcpStream);

impl Raw {
    fn connect(node: &Peer) -> Self {
        Raw::with_flags(node, WANTS_TRANSACTIONS)
    }

    fn with_flags(node: &Peer, flags: u8) -> Self {
        Raw::open(TcpStream::connect(node.address).unwrap(), flags)
    }

    /// The next connection that the node opens, to any of these addresses.
    fn accept_one(sockets: &[TcpListener]) -> Self {
        for _ in 0..2_000 {
            for listener in sockets {
                listener.set_nonblocking(true).unwrap();
                if let Ok((socket, _)) = listener.accept() {
                    socket.set_nonblocking(false).unwrap();
                    return Raw::open(socket, WANTS_TRANSACTIONS);
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("the node does not connect");
    }

    fn open(socket: TcpStream, flags: u8) -> Self {
        socket
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut raw = Raw(socket);
        raw.send(&Message::Hello(Hello {
            max_version: 1,
            min_version: 1,
            genesis_id: GENESIS_ID,
            services: 0,
            nonce: u64::from(raw.0.local_addr().unwrap().port()),
            height: 0,
            flags,
            agent: String::new(),
        }));
        raw.send(&Message::Ready);
        raw
    }

    fn send(&mut self, message: &Message) {
        let frame = encode(message, magic(&GENESIS_ID)).unwrap();
        self.0.write_all(&frame).unwrap();
    }

    /// Transactions that the node has announced or asks for in the messages before it answers a ping.
    /// It handles the messages of a peer in their order.
    fn heard(&mut self) -> Vec<Message> {
        self.send(&Message::Ping(7));
        let mut heard = Vec::new();
        loop {
            match self.next().unwrap() {
                Message::Pong(7) => return heard,
                Message::FeeFilter(_) => {}
                message => heard.push(message),
            }
        }
    }

    /// The next message about transactions, or the answer to a ping. `None` once the node has closed the connection.
    fn next(&mut self) -> Option<Message> {
        loop {
            match self.message()? {
                Message::GetHeaders(request) => self.send(&Message::Headers(Headers {
                    request_id: request.request_id,
                    headers: Vec::new(),
                })),
                Message::Ping(nonce) => self.send(&Message::Pong(nonce)),
                message @ (Message::TxInv(_)
                | Message::GetTx(_)
                | Message::Tx(_)
                | Message::NotFound(_)
                | Message::FeeFilter(_)
                | Message::Pong(_)) => return Some(message),
                _ => {}
            }
        }
    }

    fn message(&mut self) -> Option<Message> {
        let mut head = [0; HEADER_BYTES];
        if let Err(e) = self.0.read_exact(&mut head) {
            assert!(e.kind() != std::io::ErrorKind::WouldBlock, "nothing comes");
            return None;
        }
        let header = FrameHeader::parse(&head, magic(&GENESIS_ID)).unwrap();
        let mut payload = vec![0; header.length as usize];
        self.0.read_exact(&mut payload).unwrap();
        Some(Message::decode(header.kind().unwrap(), &payload, &sha3).unwrap())
    }

    fn offer(&mut self, tx: &Transaction, time: &Time, node: &Peer) {
        let id = wtxid(&sha3, tx);
        self.send(&Message::TxInv(vec![id]));
        time.pass(&[node], 3);
        assert_eq!(self.next(), Some(Message::GetTx(vec![id])));
        self.send(&Message::Tx(tx.clone()));
    }
}

#[test]
fn what_a_peer_sees() {
    let miner = TestNode::new("raw-miner");
    let blocks = miner.grow(&owner(), 730);
    let coin = coins(&blocks);
    let time = Time::new();
    // It lacks the last two blocks.
    let node = Peer::new(&time, "raw", &blocks[..728], &[]);
    let all = [&node];
    let mut peer = Raw::connect(&node);
    time.until(&all, || node.service.network().connections() == 1);
    time.pass(&all, 2);
    assert_eq!(peer.next(), Some(Message::FeeFilter(1_000)));

    // It gets what was announced to it, and nothing else.
    let paid = spend(&[coin[0]], FEE, 1, SOUND);
    let id = wtxid(&sha3, &paid);
    peer.send(&Message::GetTx(vec![id]));
    let missing = Some(Message::NotFound(NotFound::Transactions(vec![id])));
    assert_eq!(peer.next(), missing);
    assert_eq!(node.pay(&paid), Ok(()));
    peer.send(&Message::GetTx(vec![id]));
    assert_eq!(peer.next(), missing);
    time.pass(&all, 60);
    assert_eq!(peer.next(), Some(Message::TxInv(vec![id])));
    for _ in 0..2 {
        peer.send(&Message::GetTx(vec![id]));
        assert_eq!(peer.next(), Some(Message::Tx(paid.clone())));
    }

    // A payment for the next block but one, as a wallet with a newer node writes it, waits for that
    // block. So does one whose parent is missing.
    let early = Twist {
        min_spend_height: 730,
        ..SOUND
    };
    let early = spend(&[coin[1]], FEE, 1, early);
    let parent = spend(&[coin[2]], FEE, 1, SOUND);
    let child = spend(&created(&parent), FEE, 1, SOUND);
    peer.offer(&early, &time, &node);
    peer.offer(&child, &time, &node);
    peer.offer(&parent, &time, &node);
    time.until(&all, || node.has(&parent) && node.has(&child));
    assert!(!node.has(&early));
    node.service.add_block(&blocks[728]).unwrap();
    time.until(&all, || node.has(&early));

    // A wrong key is refused, and a wrong signature ends the connection.
    let stranger = Twist {
        stranger: true,
        ..SOUND
    };
    let stranger = spend(&[coin[3]], FEE, 1, stranger);
    peer.offer(&stranger, &time, &node);
    let broken = Twist {
        bad_signature: true,
        ..SOUND
    };
    peer.offer(&spend(&[coin[4]], FEE, 1, broken), &time, &node);
    while peer.next().is_some() {}
    assert_eq!(node.len(), 4);
    time.until(&all, || node.service.network().connections() == 0);
}

/// Waits for the node, while its clock stands still.
fn settle(what: impl Fn() -> bool) {
    for _ in 0..2_000 {
        if what() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("it does not happen without the clock");
}

fn ids(txs: &[&Transaction]) -> Vec<[u8; 32]> {
    txs.iter().map(|tx| wtxid(&sha3, tx)).collect()
}

#[test]
fn what_a_peer_says_reaches_the_relay() {
    let miner = TestNode::new("says-miner");
    let blocks = miner.grow(&owner(), 730);
    let coin = coins(&blocks);
    let time = Time::new();
    let node = Peer::new(&time, "says", &blocks, &[]);
    let all = [&node];
    let connections = |n| {
        time.until(&all, || node.service.network().connections() == n);
        time.pass(&all, 2);
    };
    let (mut first, mut second) = (Raw::connect(&node), Raw::connect(&node));
    connections(2);

    // Who does not have it, or leaves, is replaced at once.
    let tx = spend(&[coin[0]], FEE, 1, SOUND);
    let offer = Message::TxInv(ids(&[&tx]));
    let request = Message::GetTx(ids(&[&tx]));
    for peer in [&mut first, &mut second] {
        peer.send(&offer);
        // Inbound peers are asked only after 2 s.
        assert_eq!(peer.heard(), []);
    }
    time.pass(&all, 3);
    if first.heard().is_empty() {
        std::mem::swap(&mut first, &mut second);
        assert_eq!(first.heard(), std::slice::from_ref(&request));
    } else {
        assert_eq!(second.heard(), []);
    }
    first.send(&Message::NotFound(NotFound::Transactions(ids(&[&tx]))));
    assert_eq!(second.next(), Some(request.clone()));
    first.send(&offer);
    assert_eq!(first.heard(), []);
    drop(second);
    assert_eq!(first.next(), Some(request));
    first.send(&Message::Tx(tx.clone()));
    settle(|| node.has(&tx));
    // Inbound peers that come later hear of it only after 10 minutes.
    time.pass(&all, 60);

    // One hears of payments, one has not asked for them, and one wants a higher rate.
    let mut hears = Raw::connect(&node);
    let mut mute = Raw::with_flags(&node, 0);
    let mut picky = Raw::connect(&node);
    connections(4);
    picky.send(&Message::FeeFilter(1_000_000));
    assert_eq!(picky.heard(), []);
    let own = spend(&[coin[1]], FEE, 1, SOUND);
    let offer = Message::TxInv(ids(&[&own]));
    // The wallet has signed the same payment anew. The node keeps the first.
    let twist = Twist {
        bad_signature: true,
        ..SOUND
    };
    let signed_anew = spend(&[coin[1]], FEE, 1, twist);
    assert_ne!(ids(&[&signed_anew]), ids(&[&own]));
    for again in [None, Some(&own), Some(&signed_anew)] {
        let known = Err(Refused::Unwanted(Refusal::Known));
        let paid = node.pay(again.unwrap_or(&own));
        assert_eq!(paid, if again.is_some() { known } else { Ok(()) });
        time.pass(&all, 90);
        // The wallet's user cannot make the node say it once more.
        let expected = if again.is_some() {
            vec![]
        } else {
            vec![offer.clone()]
        };
        assert_eq!(hears.heard(), expected);
        assert_eq!(mute.heard(), []);
        assert_eq!(picky.heard(), []);
    }

    // Nobody is asked for what a block contains.
    let mined = spend(&[coin[2]], FEE, 1, SOUND);
    assert!(miner.send(&mined));
    let (block, _) = miner.mine(&owner());
    node.service.add_block(&block).unwrap();
    hears.send(&Message::TxInv(ids(&[&mined])));
    time.pass(&all, 5);
    assert_eq!(hears.heard(), []);
    let next = spend(&[coin[3]], FEE, 1, SOUND);
    assert_eq!(miner.submit(&block), "active");
    assert!(miner.send(&next));
    let (block, _) = miner.mine(&owner());
    node.service.add_block(&block).unwrap();
    let mempool = node.waiting.mempool.lock().unwrap();
    assert_eq!(mempool.mined(), ids(&[&next]));
}

/// A peer has 64 signatures at once and 8 more in a second, and only those that the node has
/// verified count.
#[test]
fn verified_signatures_are_counted() {
    let blocks = TestNode::new("counts-miner").grow(&owner(), 850);
    let coin = coins(&blocks);
    let time = Time::new();
    let node = Peer::new(&time, "counts", &blocks, &[]);
    let all = [&node];
    let mut peer = Raw::connect(&node);
    time.until(&all, || node.service.network().connections() == 1);
    time.pass(&all, 2);
    let heavy = |n: usize, stranger| {
        let twist = Twist { stranger, ..SOUND };
        spend(&coin[33 * n..33 * (n + 1)], 33 * FEE, 1, twist)
    };
    let txs: Vec<_> = [true, false]
        .into_iter()
        .flat_map(|stranger| (0..3).map(move |n| (n, stranger)))
        .map(|(n, stranger)| heavy(n, stranger))
        .collect();
    peer.send(&Message::TxInv(ids(&txs.iter().collect::<Vec<_>>())));
    time.pass(&all, 3);
    assert!(matches!(&peer.heard()[..], [Message::GetTx(ids)] if ids.len() == 6));
    txs.into_iter().for_each(|tx| peer.send(&Message::Tx(tx)));
    settle(|| node.len() == 2);
    assert_eq!(peer.heard(), []);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(node.len(), 2);
    time.until(&all, || node.len() == 3);
}

/// What waits for a block is checked right after it, and the node knows for which blocks to wait.
#[test]
fn payments_for_later_blocks() {
    let blocks = TestNode::new("later-miner").grow(&owner(), 732);
    let coin = coins(&blocks);
    let time = Time::new();
    // The next block is number 731.
    let node = Peer::new(&time, "later", &blocks[..730], &[]);
    let all = [&node];
    let from = |min_spend_height| {
        let twist = Twist {
            min_spend_height,
            ..SOUND
        };
        spend(&[coin[1]], FEE, 1, twist)
    };
    let pay = |tx| node.service.add_payment(&tx).unwrap().unwrap();
    assert_eq!(pay(from(734)), Err(Refused::Invalid));
    assert_eq!(pay(from(733)), Err(Refused::Early));
    assert_eq!(pay(from(732)), Err(Refused::Early));
    let parent = spend(&[coin[2]], FEE, 1, SOUND);
    let inputs = [coin[0], created(&parent)[0]];
    assert_eq!(
        pay(spend(&inputs, 2 * FEE, 1, SOUND)),
        Err(Refused::Unknown)
    );
    assert_eq!(pay(from(731)), Ok(()));

    let mut peer = Raw::connect(&node);
    time.until(&all, || node.service.network().connections() == 1);
    // The payment that it took before it had a peer.
    let mut heard = Vec::new();
    while heard.is_empty() {
        time.pass(&all, 1);
        heard = peer.heard();
    }
    assert_eq!(heard, [Message::TxInv(ids(&[&from(731)]))]);
    let twist = Twist {
        min_spend_height: 732,
        ..SOUND
    };
    let early = spend(&[coin[3]], FEE, 1, twist);
    assert_eq!(peer.heard(), []);
    peer.offer(&early, &time, &node);
    time.pass(&all, 1);
    assert_eq!(peer.heard(), []);
    assert!(!node.has(&early));
    node.service.add_block(&blocks[730]).unwrap();
    settle(|| node.has(&early));
}

/// A node that lacks the last two blocks, a peer that it asks about that on a temporary connection
/// (`docs/p2p-wire.md` §10.1), and a full peer that hides them.
fn check(time: &Time, name: &str, blocks: &[Vec<u8>]) -> (Peer, Raw, Raw) {
    let sockets = [(); 2].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
    let seeds = sockets.each_ref().map(|s| s.local_addr().unwrap());
    let (known, hidden) = blocks.split_at(blocks.len() - 2);
    let node = Peer::new(time, name, known, &seeds);
    // Answers the first request. Only a full peer gets a `getaddr` before.
    let dialled = |headers: &[Vec<u8>]| {
        node.service.network().tick();
        let mut peer = Raw::accept_one(&sockets);
        let mut is_full = false;
        let request_id = loop {
            match peer.message().unwrap() {
                Message::GetHeaders(request) => break request.request_id,
                message => is_full |= message == Message::GetAddr,
            }
        };
        let headers = headers.iter().map(|b| Block::decode(b).unwrap().header);
        peer.send(&Message::Headers(Headers {
            request_id,
            headers: headers.collect(),
        }));
        assert_eq!(peer.heard(), []);
        (peer, is_full)
    };
    let (mut hides, is_full) = dialled(&[]);
    assert!(is_full);
    // A frame that is under way would be late after such a leap.
    settle(|| node.service.network().moving() == (0, 0));
    time.0.fetch_add(32 * 60 * 1_000_000_000, Ordering::SeqCst);
    let (temporary, is_full) = dialled(hidden);
    assert!(!is_full);
    time.pass(&[&node], 1);
    assert_eq!(hides.heard(), []);
    assert_eq!(node.service.network().connections(), 2);
    (node, temporary, hides)
}

/// Peers that hide blocks must not notice a check, or they would pass the blocks on just in time. So
/// they do not hear of a payment that only the temporary peer has, and it does not hear of one that
/// they may have made for this node alone.
#[test]
fn payments_do_not_show_a_check() {
    let blocks = TestNode::new("check-miner").grow(&owner(), 730);
    let coin = coins(&blocks);
    let time = Time::new();
    let (node, mut temporary, mut hides) = check(&time, "check", &blocks);
    let [theirs, ours] = [0, 1].map(|n| spend(&[coin[n]], FEE, 1, SOUND));
    temporary.send(&Message::TxInv(ids(&[&theirs])));
    assert_eq!(temporary.heard(), []);
    hides.offer(&ours, &time, &node);
    // The check takes 2 minutes and 5 seconds for each of the two blocks.
    for _ in 0..100 {
        time.pass(&[&node], 1);
        assert_eq!(temporary.heard(), []);
        assert_eq!(hides.heard(), []);
    }
    assert!(node.has(&ours));
    // Then the temporary peer becomes a full one, and is asked for what it has announced.
    time.pass(&[&node], 30);
    let request = Message::GetTx(ids(&[&theirs]));
    assert_eq!(temporary.next(), Some(request));
    temporary.send(&Message::Tx(theirs.clone()));
    // And it hears of what waits, like every new peer.
    let mut heard = [vec![], vec![]];
    for _ in 0..90 {
        heard[0].extend(temporary.heard());
        time.pass(&[&node], 1);
        heard[1].extend(hides.heard());
    }
    let [temporary, hides] = heard;
    let told =
        |message: &Message| matches!(message, Message::TxInv(of) if of.contains(&ids(&[&ours])[0]));
    assert!(temporary.iter().any(told));
    assert_eq!(hides, [Message::TxInv(ids(&[&theirs]))]);
}

/// A payment that the node took while it had no peer reaches the first one, and so does one from a
/// block that the chain has lost.
#[test]
fn payments_that_nobody_has_are_passed_on() {
    let miner = TestNode::new("unheard-miner");
    let blocks = miner.grow(&owner(), 730);
    let coin = coins(&blocks);
    let [early, lost] = [0, 1].map(|n| spend(&[coin[n]], FEE, 1, SOUND));
    let rival = TestNode::new("unheard-rival");
    for block in &blocks {
        assert_eq!(rival.submit(block), "active");
    }
    let rivals = rival.grow(&[9; 32], 2);
    assert!(miner.send(&lost));
    let (block, _) = miner.mine(&owner());

    let time = Time::new();
    let alone = Peer::new(&time, "alone", &blocks, &[]);
    alone.service.add_block(&block).unwrap();
    assert_eq!(alone.pay(&early), Ok(()));
    time.pass(&[&alone], 60);
    // This one never has the block that is lost.
    let theirs = [&blocks[..], &rivals[..1]].concat();
    let other = Peer::new(&time, "other", &theirs, &[alone.address]);
    let all = [&alone, &other];
    time.until(&all, || other.has(&early));
    assert!(!other.has(&lost));
    other.service.add_block(&rivals[1]).unwrap();
    time.until(&all, || other.has(&lost));
    assert!(alone.has(&early) && alone.has(&lost));
}

/// A payment with three inputs spends a coin of a block that the chain loses. The nodes with the
/// other block cannot keep it before that coin is in a block again, and it must reach them then.
#[test]
fn a_payment_from_a_fork_reaches_the_others() {
    let miner = TestNode::new("fork-miner");
    let blocks = miner.grow(&owner(), 732);
    let coin = coins(&blocks);
    let rival = TestNode::new("fork-rival");
    for block in &blocks {
        assert_eq!(rival.submit(block), "active");
    }
    let rivals = rival.grow(&[9; 32], 2);
    let parent = spend(&[coin[0]], FEE, 1, SOUND);
    assert!(miner.send(&parent) && rival.send(&parent));
    let (block, _) = miner.mine(&owner());
    let (with_parent, _) = rival.mine(&[9; 32]);
    let from = [created(&parent)[0], coin[1], coin[2]];
    let paid = spend(&from, 3 * FEE, 1, SOUND);

    // The first time the others hear of it before their block wins, and the second time not.
    for is_told in [true, false] {
        let time = Time::new();
        let theirs = [&blocks[..], &rivals[..1]].concat();
        let other = Peer::new(&time, &format!("fork-other-{is_told}"), &theirs, &[]);
        assert_eq!(other.pay(&parent), Ok(()));
        let ours = [&blocks[..], std::slice::from_ref(&block)].concat();
        let name = format!("fork-node-{is_told}");
        let node = Peer::new(&time, &name, &ours, &[other.address]);
        let all = [&node, &other];
        time.until(&all, || node.service.network().connections() == 1);
        time.pass(&all, 30);
        assert_eq!(node.pay(&paid), Ok(()));
        if is_told {
            time.pass(&all, 60);
        }
        assert!(!other.has(&paid));
        other.service.add_block(&rivals[1]).unwrap();
        settle(|| node.has(&parent));
        assert!(!node.has(&paid), "it is aside");
        // It cannot be announced meanwhile.
        time.pass(&all, 60);
        other.service.add_block(&with_parent).unwrap();
        settle(|| node.has(&paid) && !node.has(&parent));
        time.until(&all, || other.has(&paid));
    }
}

/// Eight payments in a row are in the newest block, and the ninth spends the last one. A node that
/// hears of it just before that block has no room for it yet.
#[test]
fn the_ninth_in_a_row_waits_for_the_block() {
    let miner = TestNode::new("ninth-miner");
    let blocks = miner.grow(&owner(), 730);
    let mut row = vec![spend(&coins(&blocks)[..1], FEE, 1, SOUND)];
    let next = |row: &[Transaction], twist| spend(&created(row.last().unwrap()), FEE, 1, twist);
    for _ in 0..7 {
        row.push(next(&row, SOUND));
    }
    let time = Time::new();
    let node = Peer::new(&time, "ninth", &blocks, &[]);
    for tx in &row {
        assert_eq!(node.pay(tx), Ok(()));
        assert!(miner.send(tx));
    }
    let (block, _) = miner.mine(&owner());
    let mut peer = Raw::connect(&node);
    time.until(&[&node], || node.service.network().connections() == 1);
    time.pass(&[&node], 60);
    peer.heard();
    let newest = Twist {
        min_spend_height: 732,
        ..SOUND
    };
    let ninth = next(&row, newest);
    peer.offer(&ninth, &time, &node);
    assert_eq!(peer.heard(), []);
    std::thread::sleep(Duration::from_millis(200));
    assert!(!node.has(&ninth));
    node.service.add_block(&block).unwrap();
    settle(|| node.has(&ninth));
}

/// The node works on without its file, and says why. It writes it again as soon as it can.
#[test]
fn a_lost_file_costs_no_payment() {
    let blocks = TestNode::new("file-miner").grow(&owner(), 731);
    let rival = TestNode::new("file-rival");
    for block in &blocks[..730] {
        assert_eq!(rival.submit(block), "active");
    }
    let rivals = rival.grow(&[9; 32], 3);
    let node = Peer::new(&Time::new(), "file", &blocks, &[]);
    let place = node.dir.join("place");
    std::fs::create_dir(&place).unwrap();
    let failure = || {
        let mempool = node.waiting.mempool.lock().unwrap();
        mempool.save_failure().map(str::to_string)
    };
    let mut mempool = node.waiting.mempool.lock().unwrap();
    mempool.keep_in(place.join("waiting")).unwrap();
    drop(mempool);
    let tx = spend(&[coins(&blocks)[0]], FEE, 1, SOUND);
    assert_eq!(node.pay(&tx), Ok(()));
    assert_eq!(failure(), None);
    // After a reorganization the node writes the file anew, and here it cannot.
    std::fs::remove_dir_all(&place).unwrap();
    for block in &rivals[..2] {
        node.service.add_block(block).unwrap();
    }
    let reason = failure().unwrap();
    assert!(reason.contains("No such file"), "{reason}");
    assert!(node.has(&tx));
    let more = spend(&[coins(&blocks)[1]], FEE, 1, SOUND);
    assert_eq!(node.pay(&more), Ok(()));
    // The new file cannot get its name while a directory has it. Nothing half done stays.
    let file = place.join("waiting");
    std::fs::create_dir_all(file.join("in the way")).unwrap();
    node.service.add_block(&rivals[2]).unwrap();
    assert!(failure().is_some());
    assert_eq!(std::fs::read_dir(&place).unwrap().count(), 1);
    std::fs::remove_dir_all(&file).unwrap();
    let next = rival.grow(&[9; 32], 1);
    node.service.add_block(&next[0]).unwrap();
    assert_eq!(failure(), None);
    let (_, saved) = Saved::open(&file).unwrap();
    let saved: Vec<_> = saved.into_iter().map(|(tx, _)| tx).collect();
    assert_eq!(saved, [tx, more]);
}
