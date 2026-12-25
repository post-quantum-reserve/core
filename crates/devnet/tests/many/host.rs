//! An honest node: the block store on disk, the network and the miner, joined as a real node would.
//!
//! What other pull requests change about a node is in [`Host::start`] and [`RELAYS_PAYMENTS`] only.

use super::wire::{agent, Id, Wires};
use crate::common::quick_rules;
use core_types::asert::expand;
use core_types::block::{check_header, HeaderContext};
use core_types::chainwork::{block_work, ChainWork};
use core_types::codec::{BlockHeader, Reader, Transaction, Wire};
use core_types::Hash32;
use devnet::genesis::{genesis_block, GENESIS_ID};
use node::chain::{Added, BlockLink, ChainStore};
use node::fs::DirFs;
use node::index::UtxoIndex;
use node::mempool::Mempool;
use node::p2p::compact;
use node::p2p::finder::{self, Finder, Now, Seed};
use node::p2p::header_store::HeaderStore;
use node::p2p::headers::{ChainEnd, HeaderRules, HeaderTree};
use node::p2p::message::FULL_HISTORY;
use node::p2p::network::{Clock, Config};
use node::p2p::service::Service;
use node::p2p::storage::{load_headers, Bodies, Storage};
use node::p2p::sync::HeaderSync;
use node::pool::RESERVED_WEIGHT;
use node::redb_index::RedbIndex;
use node::rules::{blake3, sha3, Rules};
use node::spending::{decode_coin, Spending};
use node_rpc::mining::solve;
use node_rpc::template::build;
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// Whether nodes pass payments on to each other. They don't yet, so the test gives each payment to
/// every node that its sender can reach. Once they do, it has to reach the others by itself.
pub const RELAYS_PAYMENTS: bool = false;

/// The unix time at which the test begins.
pub const START: u64 = 1_800_000_000;
/// A chain whose last block is not older counts as recent at a start.
const RECENT: u64 = 7_200;
/// Memory for the headers on disk. These chains are short, so it is far from full.
const HEADER_CACHE: usize = 1 << 20;

pub type Store = ChainStore<DirFs, RedbIndex, Rules<Spending>>;

/// The header rules of the chain, as header sync asks for them.
pub struct HeadersOf;

impl HeaderRules for HeadersOf {
    fn chain_work(&self, parent: &ChainEnd, header: &BlockHeader) -> Option<ChainWork> {
        let timestamps: Vec<_> = parent.recent().iter().map(|l| l.timestamp).collect();
        let chain = HeaderContext {
            parent_id: parent.tip().id,
            parent_work: parent.work,
            height: parent.height + 1,
            genesis_timestamp: parent.genesis.timestamp,
            genesis_n_bits: parent.genesis.n_bits,
            timestamps: &timestamps,
        };
        check_header(&sha3, &blake3, &chain, header).ok()
    }

    fn outworks(&self, a: &ChainWork, b: &ChainWork) -> bool {
        a > b
    }

    fn threshold(&self, best: &ChainEnd) -> ChainWork {
        // The work of these chains fits into one limb by far.
        let one = block_work(&expand(best.tip().n_bits).unwrap()).unwrap();
        ChainWork([best.work.0[0].saturating_sub(720 * one.0[0]), 0, 0, 0, 0, 0])
    }

    fn height_bound(&self, genesis: &BlockLink, time: u64) -> u64 {
        1 + time.saturating_sub(genesis.timestamp) / 120 + 362_880
    }
}

pub struct Running {
    pub service: Service<HeadersOf>,
    pub store: Arc<Mutex<Store>>,
    /// Locked only after `store`, if both are.
    pub mempool: Arc<Mutex<Mempool>>,
    /// Memory for messages that is free while nothing arrives.
    pub idle: [usize; 3],
}

pub struct Host {
    pub id: Id,
    pub dir: PathBuf,
    /// Where others reach it.
    pub address: SocketAddr,
    /// Its own clock, which is not quite right.
    clock: Arc<AtomicU64>,
    pub running: Option<Running>,
    /// What it wrote to disk about its peers.
    saved: Option<Vec<u8>>,
    starts: u64,
}

pub fn open_store(dir: &std::path::Path) -> Store {
    let _ = fs::create_dir(dir);
    let index = RedbIndex::open(dir.join("index.redb"), 1 << 20).unwrap();
    let blocks = DirFs::open(dir).unwrap();
    let genesis = genesis_block().unwrap();
    ChainStore::open(blocks, 1 << 24, index, quick_rules(), GENESIS_ID, &genesis).unwrap()
}

/// The blocks of the active chain, from genesis on.
pub fn chain(store: &Store) -> impl Iterator<Item = Vec<u8>> + '_ {
    (0..=store.height()).map(|height| {
        let id = store.active_block(height).unwrap().unwrap().id;
        store.block(&id).unwrap().unwrap()
    })
}

/// The coins that the node has, in the form of [`super::ledger::Ledger`].
pub fn coins(store: &Store) -> std::collections::BTreeMap<(Hash32, u32), super::ledger::Coin> {
    let coins = store.index().contents().unwrap().coins;
    let coin = |(at, bytes): (node::index::OutPoint, Vec<u8>)| {
        let coin = decode_coin(&bytes).unwrap();
        let output = coin.output;
        let what = (
            output.amount.get(),
            output.locking_digest,
            coin.create_height,
            coin.is_coinbase,
        );
        ((at.txid, at.vout), what)
    };
    coins.into_iter().map(coin).collect()
}

impl Host {
    pub fn new(id: Id, dir: PathBuf, address: SocketAddr, now: u64, skew: i64) -> Self {
        let unix = (START + now).checked_add_signed(skew).unwrap();
        Host {
            id,
            dir,
            address,
            clock: Arc::new(AtomicU64::new(unix * 1_000_000_000)),
            running: None,
            saved: None,
            starts: 0,
        }
    }

    pub fn unix(&self) -> u64 {
        self.clock.load(Ordering::SeqCst) / 1_000_000_000
    }

    /// A second passes, also while the node is off.
    pub fn pass(&self) {
        self.clock.fetch_add(1_000_000_000, Ordering::SeqCst);
    }

    pub fn start(&mut self, wires: &Wires, seeds: &[SocketAddr], seed: u64) {
        let store = open_store(&self.dir);
        let clock = Clock::Manual(self.clock.clone());
        let now = Now::read(&clock);

        let genesis = BlockHeader::read(&mut Reader::new(&genesis_block().unwrap())).unwrap();
        let kept = HeaderStore::open(self.dir.join("headers.redb"), HEADER_CACHE).unwrap();
        let tree = HeaderTree::open(kept, genesis, sha3).unwrap();
        let mut headers = HeaderSync::new(tree, HeadersOf, sha3, now);
        load_headers(&mut headers, &store).unwrap();

        let seeds = seeds.iter().map(|addr| Seed {
            addr: *addr,
            operator: None,
        });
        let peers = finder::Config {
            seeds: seeds.collect(),
            own: Some((self.address, FULL_HISTORY)),
            private: true,
        };
        self.starts += 1;
        let numbers = [seed, self.id as u64, self.starts].map(u64::to_le_bytes);
        let random = sha3(0xfe, &numbers.concat());
        let finder = match &self.saved {
            Some(saved) => Finder::restore(peers, sha3, random, now, saved).unwrap(),
            None => Finder::new(peers, sha3, random, now),
        };

        let config = Config {
            genesis_id: GENESIS_ID,
            services: FULL_HISTORY,
            agent: agent(self.id),
            wants_transactions: true,
        };
        let mempool = Arc::new(Mutex::new(Mempool::new(store.tip())));
        let last = store.active_block(store.height()).unwrap().unwrap();
        let is_recent = now.unix < last.timestamp + RECENT;
        let store = Arc::new(Mutex::new(store));
        let storage = Storage {
            blocks: store.clone(),
            bodies: Bodies::open(self.dir.join("bodies")).unwrap(),
            pool: Some(Arc::new(Waiting(mempool.clone()))),
        };
        let service = Service::start(config, finder, headers, Some(storage), sha3, clock).unwrap();
        let idle = service.network().free_memory();
        if is_recent {
            service.first_sync_done();
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        wires.is_on(self.id, Some(service.listen(listener).unwrap()));
        self.running = Some(Running {
            service,
            store,
            mempool,
            idle,
        });
    }

    /// Stops the node. With `keeps_peers` it writes down whom it knows, as after a clean stop.
    pub fn stop(&mut self, wires: &Wires, keeps_peers: bool) {
        let Some(Running { service, store, .. }) = self.running.take() else {
            return;
        };
        wires.is_on(self.id, None);
        self.saved = keeps_peers.then(|| service.save());
        drop(service);
        // The threads of the connections may use it for a moment more.
        for _ in 0..2_000 {
            if Arc::strong_count(&store) == 1 {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("node {} was stopped and still uses its blocks", self.id);
    }

    /// A new block on the tip of this node, with its proof of work.
    pub fn mine(&self, payee: &Hash32) -> Option<Vec<u8>> {
        let clock = self.unix();
        let node = self.running.as_ref()?;
        let store = node.store.lock().unwrap();
        let mut mempool = node.mempool.lock().unwrap();
        mempool.follow(&store, clock).unwrap();
        let pool = mempool.pool();
        let chosen = pool.select(core_types::weight::W_MAX - RESERVED_WEIGHT, 4_000);
        let chosen: Vec<_> = chosen.iter().map(|id| pool.get(id).unwrap()).collect();
        let decode = |bytes: &[u8]| Transaction::decode(bytes).unwrap();
        let txs: Vec<_> = chosen.iter().map(|p| decode(&p.bytes)).collect();
        let fees = chosen.iter().map(|p| p.fee).sum();
        let block = build(&store.tip_ancestors(), &txs, fees, payee, clock).unwrap();
        let mut bytes = block.encode();
        assert!(store.check_template(&bytes).unwrap(), "a bad template");
        let target = expand(block.header.n_bits.get()).unwrap();
        assert!(solve(&mut bytes, &target, 10_000));
        Some(bytes)
    }

    /// Gives the node a block that it has mined.
    pub fn add(&self, block: &[u8]) {
        let node = self.running.as_ref().unwrap();
        let outcome = node.service.add_block(block).unwrap().unwrap();
        // Another block can have come in between.
        assert!(matches!(outcome.added, Added::Active | Added::SideBranch));
    }

    /// Whether the node takes the payment, or has it already.
    pub fn pay(&self, tx: &Transaction) -> bool {
        let clock = self.unix();
        let Some(node) = &self.running else {
            return false;
        };
        let store = node.store.lock().unwrap();
        let known = node::mempool::Refused::Unwanted(node::pool::Refusal::Known);
        let added = node.mempool.lock().unwrap().add(&store, tx, clock);
        match added.unwrap() {
            Ok(_) => true,
            Err(refused) => refused == known,
        }
    }

    pub fn tip(&self) -> Option<(u64, Hash32)> {
        // After a failure this still has to describe the node.
        let store = self.running.as_ref()?.store.lock();
        let store = store.unwrap_or_else(PoisonError::into_inner);
        Some((store.height(), store.tip()))
    }
}

/// The payments that wait in a node, from which it rebuilds compact blocks.
struct Waiting(Arc<Mutex<Mempool>>);

impl compact::Pool for Waiting {
    fn ids(&self) -> Vec<Hash32> {
        let pool = self.0.lock().unwrap();
        pool.arrivals(None).iter().map(|(_, p)| p.wtxid).collect()
    }
    fn get(&self, wtxid: &Hash32) -> Option<Arc<[u8]>> {
        let pool = self.0.lock().unwrap();
        let found = pool
            .arrivals(None)
            .into_iter()
            .find(|(_, p)| p.wtxid == *wtxid);
        found.map(|(_, p)| p.bytes.clone())
    }
}
