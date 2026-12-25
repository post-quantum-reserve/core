//! Puts the parts of a node together, and takes them apart again.
//!
//! In the directory: the block archive with its lock, `index.redb` (unspent coins), `headers.redb`,
//! `bodies/` (blocks that wait for their parent, emptied at every start), `waiting` (transactions),
//! `peers.dat` (addresses of other nodes) and `synced` (empty, there once a first sync has ended).
//! The archive is the only file that cannot be made again.

use crate::args::Options;
use crate::link::{Link, Methods, Shared, Store};
use crate::{local, Result};
use core_types::codec::{BlockHeader, Reader, Wire};
use devnet::genesis::REGTEST;
use devnet::launch;
use node::archive::DEFAULT_SEGMENT_BYTES;
use node::error::StoreError;
use node::fs::DirFs;
use node::genesis::NetworkConfig;
use node::header_rules::RealHeaders;
use node::index::{OutPoint, UtxoIndex};
use node::mempool::Mempool;
use node::p2p::finder::{self, Finder, Now};
use node::p2p::header_store::{HeaderStore, HEADER_CACHE_BYTES};
use node::p2p::headers::HeaderTree;
use node::p2p::message::FULL_HISTORY;
use node::p2p::network::{Clock, Config};
use node::p2p::service::Service;
use node::p2p::storage::{load_headers, Bodies, Storage, StoreAndPool};
use node::p2p::sync::HeaderSync;
use node::redb_index::RedbIndex;
use node::rules::sha3;
use node::spending::Spending;
use node_rpc::server::Server;
use node_rpc::service::Node;
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::flag;
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const INDEX_CACHE_BYTES: usize = 64 << 20;
/// A node whose last block is not older than this, in seconds, needs no other first sync after the
/// one that has ended.
const RECENT: u64 = 2 * 3_600;
/// How often the addresses of other nodes are written to disk. A crash loses the news since then.
const SAVE_PEERS_EVERY: Duration = Duration::from_secs(600);
/// How often the node looks at itself, and tells the operator at most.
const LOOK_EVERY: Duration = Duration::from_secs(5);
/// How soon it notices that it should stop.
const STEP: Duration = Duration::from_millis(100);
/// The thread of [`Service`] that gives blocks to the store.
const BLOCKS_THREAD: &str = "blocks";

const PEERS_FILE: &str = "peers.dat";
/// Without it a restart could end a first sync for which the seeds have not answered.
const SYNCED_FILE: &str = "synced";

/// Tells the operator something. Nothing happens if nobody can read it.
fn say(text: impl std::fmt::Display) {
    let _ = writeln!(io::stdout(), "{text}");
}

fn unix_now() -> u64 {
    Clock::system().unix()
}

/// Adds the name of the file or address to an error.
fn at<E: std::fmt::Display>(what: impl std::fmt::Display) -> impl FnOnce(E) -> String {
    move |e| format!("{what}: {e}")
}

/// Runs until a signal comes, or until the node cannot go on.
pub fn run(options: &Options) -> Result<()> {
    let network = match &options.launch {
        None => REGTEST,
        Some(file) => {
            let text = fs::read_to_string(file).map_err(at(file.display()))?;
            launch::read(&text).map_err(at(file.display()))?
        }
    };
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [SIGINT, SIGTERM] {
        // A second signal ends the program at once. This one must be registered first.
        flag::register_conditional_shutdown(signal, 1, stop.clone())?;
        flag::register(signal, stop.clone())?;
    }
    let is_broken = watch_for_panics();

    let parts = Parts::open(options, &network)?;
    let (link, chain) = (parts.link, parts.chain);
    say(format_args!(
        "Test network only: these coins have no value.\n\
         Programs on this computer: {}\nOther nodes: {}",
        parts.rpc.address()?,
        match parts.methods.listening {
            Some(address) => address.to_string(),
            None => "no incoming connections (--listen allows them)".into(),
        }
    ));
    if options.seeds.is_empty() {
        say("No seeds, so this node connects only to nodes that it knows already (--seed).");
    }
    let (rpc, methods) = (parts.rpc, Arc::new(parts.methods));
    // It ends with the program.
    thread::Builder::new()
        .name("rpc".into())
        .spawn(move || rpc.serve(methods))?;

    let file = options.dir.join(PEERS_FILE);
    let failure = watch(&link, &chain, &options.dir, &stop, &is_broken);
    // A second signal still works while this waits for the block that is being checked.
    save_peers(&link, &file);
    link.stop();
    match failure {
        None => {
            say("Stopped.");
            Ok(())
        }
        Some(failure) => Err(format!("The node cannot go on: {failure}. Start it again.").into()),
    }
}

/// A panic on the thread that adds blocks leaves a node that looks alive and never goes on, so the
/// program must end. Other threads belong to one connection or call each, and a stranger must not be
/// able to stop the node with one.
fn watch_for_panics() -> Arc<AtomicBool> {
    let is_broken = Arc::new(AtomicBool::new(false));
    let (flag, print) = (is_broken.clone(), std::panic::take_hook());
    std::panic::set_hook(Box::new(move |panic| {
        print(panic);
        if thread::current().name() == Some(BLOCKS_THREAD) {
            flag.store(true, Ordering::SeqCst);
        }
    }));
    is_broken
}

struct Parts {
    link: Arc<Link>,
    chain: Arc<StoreAndPool<Store>>,
    rpc: Server,
    methods: Methods,
}

impl Parts {
    fn open(options: &Options, network: &NetworkConfig) -> Result<Parts> {
        let dir = &options.dir;
        // Before the directory is touched. `open` checks it again.
        let genesis = network.genesis_block()?;
        let genesis = BlockHeader::read(&mut Reader::new(&genesis))
            .map_err(|e| format!("the genesis block: {e:?}"))?;
        // A port in use should not cost a long start first.
        let rpc = Server::bind(local(options.rpc_port)).map_err(at(local(options.rpc_port)))?;
        let listener = match options.listen {
            Some(address) => Some(TcpListener::bind(address).map_err(at(address))?),
            None => None,
        };

        // This locks the directory, so it comes before every other file.
        let archive = DirFs::open(dir).map_err(at(dir.display()))?;
        let path = dir.join("index.redb");
        let index = RedbIndex::open(&path, INDEX_CACHE_BYTES).map_err(at(path.display()))?;
        let store = network
            .open(archive, DEFAULT_SEGMENT_BYTES, index, Spending::REAL)
            .map_err(at(dir.display()))?;

        let clock = Clock::system();
        let now = Now::read(&clock);
        let path = dir.join("headers.redb");
        let headers = HeaderStore::open(&path, HEADER_CACHE_BYTES)
            .and_then(|store| HeaderTree::open(store, genesis, sha3))
            .map_err(at(path.display()))?;
        let mut headers = HeaderSync::new(headers, RealHeaders, sha3, now);
        load_headers(&mut headers, &store).map_err(at(path.display()))?;

        let mut mempool = Mempool::new(store.tip());
        let path = dir.join("waiting");
        mempool.keep_in(&path).map_err(at(path.display()))?;
        let tip = headers.tree().header(&store.tip());
        let is_recent = tip.is_some_and(|tip| now.unix < tip.timestamp.get() + RECENT)
            && dir.join(SYNCED_FILE).exists();
        say(format_args!("Starting at height {}.", store.height()));

        let chain = Arc::new(StoreAndPool {
            store: Arc::new(Mutex::new(store)),
            mempool: Mutex::new(mempool),
        });
        let path = dir.join("bodies");
        let storage = Storage {
            blocks: chain.store.clone(),
            bodies: Bodies::open(&path).map_err(at(path.display()))?,
            pool: Some(chain.clone()),
            waiting: Some(chain.clone()),
        };
        let config = Config {
            genesis_id: network.expected_genesis_id,
            services: FULL_HISTORY,
            agent: concat!("/pqr-node:", env!("CARGO_PKG_VERSION"), "/").into(),
            wants_transactions: true,
        };
        let finder = finder(options, now)?;
        // The first node of a network has nobody to wait for.
        let is_first = options.seeds.is_empty() && finder.table().is_empty();
        let service = Service::start(config, finder, headers, Some(storage), sha3, clock)?;
        if is_recent || is_first {
            service.first_sync_done();
        }
        let listening = listener.map(|listener| service.listen(listener));
        let listening = listening.transpose()?;

        let link = Arc::new(Link::new(service));
        let node = Node::sharing(
            // The addresses of a rehearsal have the same prefix.
            "regtest",
            network.expected_genesis_id,
            chain.clone(),
            unix_now,
            Some(Box::new(Shared(link.clone()))),
        );
        let methods = Methods {
            node,
            link: link.clone(),
            listening,
        };
        Ok(Parts {
            link,
            chain,
            rpc,
            methods,
        })
    }
}

/// Whom the node connects to: the seeds, and the peers it knows from its last run.
fn finder(options: &Options, now: Now) -> Result<Finder> {
    let config = finder::Config {
        seeds: options.seeds.clone(),
        own: options.announce.map(|address| (address, FULL_HISTORY)),
        private: options.private || options.launch.is_none(),
    };
    let mut random = [0; 32];
    getrandom::fill(&mut random).map_err(at("no random numbers from the system"))?;
    let path = options.dir.join(PEERS_FILE);
    let saved = match fs::read(&path) {
        Ok(saved) => saved,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(Finder::new(config, sha3, random, now))
        }
        Err(e) => return Err(at(path.display())(e).into()),
    };
    let restored = Finder::restore(config.clone(), sha3, random, now, &saved);
    Ok(restored.unwrap_or_else(|_| {
        // The seeds and the peers will name others.
        say(format_args!(
            "{} is damaged and starts anew.",
            path.display()
        ));
        Finder::new(config, sha3, random, now)
    }))
}

fn save_peers(link: &Link, path: &Path) {
    let Some(peers) = link.with(Service::save) else {
        return;
    };
    // Not the old file, so that a crash leaves one that is whole.
    let new = path.with_extension("new");
    let written = File::create(&new)
        .and_then(|mut file| file.write_all(&peers).and_then(|()| file.sync_all()))
        .and_then(|()| fs::rename(&new, path));
    if let Err(e) = written {
        say(format_args!(
            "Cannot save the known nodes: {}: {e}",
            path.display()
        ));
    }
}

/// Waits for the signal, and tells the operator what happens. Returns why the node cannot go on, if
/// it cannot.
fn watch(
    link: &Link,
    chain: &StoreAndPool<Store>,
    dir: &Path,
    stop: &AtomicBool,
    is_broken: &AtomicBool,
) -> Option<String> {
    let (peers, synced) = (dir.join(PEERS_FILE), dir.join(SYNCED_FILE));
    let mut saved = Instant::now();
    let mut told = (None, None);
    loop {
        if is_broken.load(Ordering::SeqCst) {
            return Some("an error in the program (see above)".into());
        }
        if let Err(e) = check(chain) {
            return Some(e);
        }
        // After a failure, the next look tries again.
        if link.with(|service| service.with_headers(|h| !h.is_first_sync()))? && !synced.exists() {
            let _ = File::create(&synced);
        }
        let (tip, failure, headers) = link.with(|service| {
            let (height, best, failure) = service.with_headers(|headers| {
                let tree = headers.tree();
                let failure = headers.failure().map(ToString::to_string);
                (tree.active_height(), tree.best_height(), failure)
            });
            let tip = (height, best, service.is_synced());
            (tip, service.last_failure(), failure)
        })?;
        if let Some(failure) = headers {
            return Some(format!("the headers: {failure}"));
        }
        if told.0 != Some(tip) {
            let (height, best, synced) = tip;
            let state = if synced { "up to date" } else { "syncing" };
            say(format_args!("Height {height} of {best}, {state}."));
            told.0 = Some(tip);
        }
        if told.1 != failure {
            if let Some(failure) = &failure {
                say(format_args!(
                    "A failure of this computer: {failure}. The node tries again."
                ));
            }
            told.1 = failure;
        }
        if saved.elapsed() >= SAVE_PEERS_EVERY {
            save_peers(link, &peers);
            saved = Instant::now();
        }
        let next = Instant::now() + LOOK_EVERY;
        while Instant::now() < next {
            if stop.load(Ordering::SeqCst) {
                return None;
            }
            if is_broken.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(STEP);
        }
    }
}

/// Whether the block store still works. After some failures it does only once it is opened again.
fn check(chain: &StoreAndPool<Store>) -> std::result::Result<(), String> {
    let store = chain.store.lock();
    let store = store.map_err(|_| "an error in the program (see above)")?;
    if chain.mempool.is_poisoned() {
        return Err("an error in the program (see above)".into());
    }
    let nowhere = OutPoint {
        txid: [0; 32],
        vout: 0,
    };
    let read = store
        .next_block()
        .map(drop)
        .and_then(|()| store.index().coin(&nowhere));
    match read {
        // Other failures can pass.
        Err(e @ StoreError::NeedsReopen) => Err(e.to_string()),
        _ => Ok(()),
    }
}
