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
        for _ in 0..400 {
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
        let socket = TcpStream::connect(node.address).unwrap();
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
            flags: WANTS_TRANSACTIONS,
            agent: String::new(),
        }));
        raw.send(&Message::Ready);
        raw
    }

    fn send(&mut self, message: &Message) {
        let frame = encode(message, magic(&GENESIS_ID)).unwrap();
        self.0.write_all(&frame).unwrap();
    }

    /// The next message about transactions. `None` once the node has closed the connection.
    fn next(&mut self) -> Option<Message> {
        loop {
            let mut head = [0; HEADER_BYTES];
            if let Err(e) = self.0.read_exact(&mut head) {
                assert!(e.kind() != std::io::ErrorKind::WouldBlock, "nothing comes");
                return None;
            }
            let header = FrameHeader::parse(&head, magic(&GENESIS_ID)).unwrap();
            let mut payload = vec![0; header.length as usize];
            self.0.read_exact(&mut payload).unwrap();
            match Message::decode(header.kind().unwrap(), &payload, &sha3).unwrap() {
                Message::GetHeaders(request) => self.send(&Message::Headers(Headers {
                    request_id: request.request_id,
                    headers: Vec::new(),
                })),
                Message::Ping(nonce) => self.send(&Message::Pong(nonce)),
                message @ (Message::TxInv(_)
                | Message::GetTx(_)
                | Message::Tx(_)
                | Message::NotFound(_)
                | Message::FeeFilter(_)) => return Some(message),
                _ => {}
            }
        }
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
