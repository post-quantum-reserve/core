//! Many real nodes in one network, with everything that goes wrong in one: slow lines, splits that
//! heal, stops and starts, new nodes, and peers that break the rules.
//!
//! The nodes are those of `crates/node`, with their real threads, sockets on loopback and files.
//! Three things are not real. All clocks are set by the test, so that an hour takes a minute or two.
//! Signatures are fast ones ([`common::quick_rules`]). And the target is the easiest one, which
//! about every 16th hash meets.
//!
//! What must hold in the end, and after each round without the last two:
//! - All honest nodes are on one chain, and a split or a restart holds nobody back for long.
//! - Each node has exactly the coins that its blocks give, worked out by [`many::ledger`] without the
//!   node's rules, and all coins and burns together are what the emission schedule allows.
//! - Connections, memory, threads and disk stay within bounds.
//! - No invalid block is on any chain, no node reports a failure of its disk, and no thread panics.
//! - Nodes end each connection on which somebody says nothing, sends a broken frame or falls silent.
//! - Each payment is in the chain once, and of two that spend the same coin exactly one is.
//! - After a restart from disk, each node has the same chain and the same coins.
//!
//! `a_small_network` runs with all other tests. The long one runs by hand:
//!
//! ```sh
//! cargo test --release -p devnet --test many_nodes -- --ignored --nocapture
//! ```
//!
//! `NODES`, `ROGUES`, `ROUNDS` and `SEED` in the environment change it. The seed decides every event of the
//! test. It does not decide the order in which the threads run, so two runs can still differ.
#![cfg(target_os = "linux")] // Only there does all of 127.0.0.0/8 work without setup.

mod common;
mod many;

use common::{created, owner, spend, Coin, Twist, FEE};
use core_types::codec::{txid, Block, Transaction, Wire};
use core_types::Hash32;
use many::host::{chain, coins, open_store, Host, START};
use many::ledger::Ledger;
use many::rogue::{forge, Kind, Rogue, BROKEN_FRAMES};
use many::wire::{Cut, Id, Line, Wires, PERFECT};
use many::Random;
use node::p2p::network::MAX_INBOUND_LIVE;
use node::rules::sha3;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

work_harness::count_all_threads!();

/// Blocks that all but the new nodes have at the beginning. A miner's coin can be spent 720 blocks
/// later, so the first 40 can be.
const HISTORY: usize = 760;
const MINUTE: u64 = 60;
/// Longest time until all nodes agree after everything works again. A node may try an address again
/// after 16 to 32 minutes, and may have lost all its peers.
const AGREE_WITHIN: u64 = 50 * MINUTE;
/// The most outbound peers: 8 full, 2 for blocks only and 1 temporary (G2), and one more while a
/// temporary one takes the place of a full one.
const MAX_OUTBOUND: usize = 12;

/// Ways to forge a block, see [`Sim::show_forged`].
const KINDS: usize = 6;
/// Memory of one node, its connections and its lines, measured at 9 MiB. The document allows a node 384
/// MiB in all (G22), but none of these gets near one of its limits.
const MEMORY_EACH: i64 = 16 << 20;
/// Threads of one node, its connections and its lines, measured at 90.
const THREADS_EACH: usize = 150;
/// What the disk of a node may hold beyond three times the blocks of its chain. The other two parts
/// are for side branches and for old pages of the index.
const DISK_LEAST: u64 = 8 << 20;

/// Real headers with another body that nodes have to get at least.
const WRONG_BODIES: usize = 3;
/// Blocks that a hostile peer shows in the end and never sends. More than the test still mines.
const PHANTOMS: u64 = 150;

/// Threads that have panicked. A node survives a panic while it handles a message, and only ends the
/// connection, so nothing else would show it.
static PANICS: AtomicUsize = AtomicUsize::new(0);

fn count_panics() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let print = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            PANICS.fetch_add(1, Ordering::SeqCst);
            print(info);
        }));
    });
}

struct Plan {
    nodes: usize,
    /// How many of them have no chain yet and join later.
    late: usize,
    rogues: Vec<Kind>,
    rounds: usize,
    /// Seconds between two blocks in the whole network, on average.
    block_time: u64,
    /// Seconds between two payments, on average.
    payment_time: u64,
    /// Seconds that a split lasts.
    split: u64,
    seed: u64,
}

struct Payment {
    tx: Transaction,
    id: Hash32,
    /// The node of its sender.
    from: Id,
    /// Whether that node has taken it since it started. The others get it from each other.
    is_given: bool,
}

struct Sim {
    plan: Plan,
    random: Random,
    wires: Arc<Wires>,
    dir: PathBuf,
    now: u64,
    began: Instant,
    hosts: Vec<Host>,
    rogues: Vec<Arc<Rogue>>,
    seeds: Vec<SocketAddr>,
    /// The side of the split that each node is on, or 0 for all.
    side: Vec<u8>,
    /// Coins that the sender can spend, from the oldest.
    purse: VecDeque<Coin>,
    /// Payments that nobody has seen in a block yet.
    open: Vec<Payment>,
    /// All payments, and what spends the same coin as another one.
    paid: Vec<Vec<Hash32>>,
    /// IDs of blocks that must never be on a chain.
    forged: HashMap<Hash32, usize>,
    /// What is wrong with the next forged block.
    next_kind: usize,
    mines: bool,
    attacks: bool,
    pays: bool,
    seen: Seen,
    /// Threads and memory in use before the test.
    before: (usize, i64),
}

/// What happened, to be sure that something did.
#[derive(Debug, Default)]
struct Seen {
    splits: usize,
    /// Splits with blocks on both sides, which one side had to give up.
    chains_given_up: usize,
    restarts: usize,
    slowest_agreement: u64,
}

impl Drop for Sim {
    fn drop(&mut self) {
        let addresses: Vec<_> = self.hosts.iter().map(|h| h.address).collect();
        let addresses = addresses
            .into_iter()
            .chain(self.rogues.iter().map(|r| r.address));
        self.wires.stop(addresses);
        if std::thread::panicking() {
            eprintln!(
                "seed {}, after {} s: the files are in {}",
                self.plan.seed,
                self.now,
                self.dir.display()
            );
            for host in &self.hosts {
                eprintln!("  {}", describe(host));
            }
        } else {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

fn describe(host: &Host) -> String {
    let Some(node) = &host.running else {
        return format!("node {}: off", host.id);
    };
    let (height, tip) = host.tip().unwrap();
    let network = node.service.network();
    let (best, best_id, first, syncs) = node.service.with_headers(|h| {
        let tree = h.tree();
        (
            tree.best_height(),
            tree.best(),
            h.is_first_sync(),
            h.syncs(),
        )
    });
    format!(
        "node {}: {height} {:02x}{:02x}, headers {best} {:02x}{:02x}, {} connections, synced {}, \
         first sync {first}, {syncs} header syncs, waiting {}, {:?}",
        host.id,
        tip[0],
        tip[1],
        best_id[0],
        best_id[1],
        network.connections(),
        node.service.is_synced(),
        files(&host.dir.join("bodies")).0,
        node.service.last_failure(),
    )
}

/// How many files a directory has, and their length.
fn files(dir: &Path) -> (usize, u64) {
    let entries = fs::read_dir(dir).unwrap().flatten();
    let lengths = entries.filter_map(|e| e.metadata().ok().filter(|m| m.is_file()));
    lengths.fold((0, 0), |(n, sum), m| (n + 1, sum + m.len()))
}

fn threads() -> usize {
    fs::read_dir("/proc/self/task").unwrap().count()
}

/// The chain before the test begins, and its blocks.
fn history(dir: &Path) -> Vec<Vec<u8>> {
    let mut store = open_store(dir);
    let mut blocks = Vec::new();
    for height in 0..HISTORY {
        let time = START - ((HISTORY - height) as u64) * 60;
        let chain = store.tip_ancestors();
        let block = node_rpc::template::build(&chain, &[], 0, &owner(), time).unwrap();
        let mut bytes = block.encode();
        let target = core_types::asert::expand(block.header.n_bits.get()).unwrap();
        assert!(node_rpc::mining::solve(&mut bytes, &target, 10_000));
        assert_eq!(store.add_block(&bytes).unwrap(), node::chain::Added::Active);
        blocks.push(bytes);
    }
    blocks
}

impl Sim {
    fn new(plan: Plan) -> Self {
        count_panics();
        let before = (threads(), work_harness::held_by_all());
        static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let count = COUNT.fetch_add(1, Ordering::SeqCst);
        let name = format!("pqr-many-{}-{count}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        fs::create_dir(&dir).unwrap();
        let blocks = history(&dir.join("history"));
        let first = |block: &Vec<u8>| {
            let block = Block::decode(block).unwrap();
            created(&block.txs.as_slice()[0])[0]
        };
        let purse = blocks.iter().take(HISTORY - 720).map(first).collect();

        let mut random = Random::new(plan.seed);
        let wires = Wires::new(devnet::genesis::GENESIS_ID);
        let mut hosts = Vec::new();
        for id in 0..plan.nodes {
            let own = dir.join(format!("node-{id}"));
            fs::create_dir(&own).unwrap();
            if id < plan.nodes - plan.late {
                for file in fs::read_dir(dir.join("history")).unwrap().flatten() {
                    fs::copy(file.path(), own.join(file.file_name())).unwrap();
                }
            }
            // Clocks are up to 5 minutes off. The limit for a block from the future is 15.
            let skew = random.below(600) as i64 - 300;
            hosts.push(Host::new(id, own, wires.publish(id), 0, skew));
        }
        let rogues = (plan.nodes..).zip(&plan.rogues);
        let rogues: Vec<_> = rogues
            .map(|(id, kind)| Rogue::new(id, *kind, wires.publish(id), &wires))
            .collect();
        // One of the seeds is hostile, if there are hostile peers.
        let seeds = hosts.iter().take(3).map(|h| h.address);
        let seeds = seeds.chain(rogues.first().map(|r| r.address)).collect();
        let mut sim = Sim {
            side: vec![0; plan.nodes],
            plan,
            random,
            wires,
            dir,
            now: 0,
            began: Instant::now(),
            hosts,
            rogues,
            seeds,
            purse,
            open: Vec::new(),
            paid: Vec::new(),
            forged: HashMap::new(),
            next_kind: 0,
            mines: true,
            attacks: true,
            pays: true,
            seen: Seen::default(),
            before,
        };
        sim.change_lines();
        for id in 0..sim.plan.nodes - sim.plan.late {
            sim.start(id);
        }
        sim
    }

    fn log(&self, what: impl std::fmt::Display) {
        let minutes = self.now / MINUTE;
        println!("{minutes:4} min, {:4.0?}: {what}", self.began.elapsed());
    }

    fn start(&mut self, id: Id) {
        self.hosts[id].start(&self.wires, &self.seeds, self.plan.seed);
    }

    fn running(&self) -> Vec<Id> {
        let on = self.hosts.iter().filter(|h| h.running.is_some());
        on.map(|h| h.id).collect()
    }

    /// Gives each line a new speed and delay. Six in ten are perfect.
    fn change_lines(&mut self) {
        let all = self.plan.nodes + self.rogues.len();
        for a in 0..all {
            for b in a + 1..all {
                let line = match self.random.below(20) {
                    0..12 => PERFECT,
                    12..17 => Line {
                        delay: 1,
                        speed: 1_000_000,
                        cut: Cut::No,
                    },
                    _ => Line {
                        delay: 2,
                        speed: 40_000,
                        cut: Cut::No,
                    },
                };
                self.wires.set(a, b, line);
            }
        }
    }

    // ------------------------------------------------------------ one second

    fn step(&mut self) {
        self.now += 1;
        self.wires.pass(1);
        self.hosts.iter().for_each(Host::pass);
        for host in &self.hosts {
            if let Some(node) = &host.running {
                node.service.network().tick();
            }
        }
        if self.mines && self.random.below(self.plan.block_time) == 0 {
            let on = self.running();
            let id = self.random.pick(&on).unwrap();
            let block = self.hosts[id].mine(&owner()).unwrap();
            if self.attacks {
                self.show_wrong_body(&block);
            }
            self.hosts[id].add(&block);
        }
        if self.pays && self.random.below(self.plan.payment_time) == 0 {
            self.pay();
        }
        if self.now.is_multiple_of(10) {
            self.hand_on();
        }
        if self.now.is_multiple_of(MINUTE) {
            self.note_paid();
        }
        if self.attacks {
            self.attack();
        }
        self.settle();
    }

    /// Waits until nothing moves any more: bytes on the lines and messages in the nodes. If the
    /// computer is slow this ends too early, and a node has a second less for something.
    fn settle(&self) {
        let look = || {
            let on = self.hosts.iter().filter_map(|h| h.running.as_ref());
            let moving = on.map(|n| n.service.network().moving());
            let moving = moving.fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
            (self.wires.activity.load(Ordering::SeqCst), moving)
        };
        let mut last = look();
        let mut calm = 0;
        for _ in 0..1_000 {
            std::thread::sleep(Duration::from_millis(2));
            let now = look();
            calm = if now == last { calm + 1 } else { 0 };
            last = now;
            // A frame on a slow line stays half here for many seconds.
            if calm == if now.1 == (0, 0) { 2 } else { 6 } {
                return;
            }
        }
    }

    fn run(&mut self, seconds: u64) {
        (0..seconds).for_each(|_| self.step());
    }

    // ------------------------------------------------------------ payments

    /// Somebody pays. One payment in ten has a rival that spends the same coin elsewhere.
    fn pay(&mut self) {
        let Some(coin) = self.purse.pop_front() else {
            return;
        };
        let on = self.running();
        let mut rivals = Vec::new();
        let has_rival = self.random.below(10) == 0;
        for n in 0..1 + u64::from(has_rival) {
            // Coins stay large enough to split them a few more times.
            let parts = if coin.atoms > 1 << 22 { 3 } else { 1 };
            let tx = spend(&[coin], FEE + n, parts, Twist::default());
            let id = txid(&sha3, tx.base());
            rivals.push(id);
            if !has_rival {
                self.purse.extend(created(&tx));
            }
            self.open.push(Payment {
                tx,
                id,
                from: self.random.pick(&on).unwrap(),
                is_given: false,
            });
        }
        self.paid.push(rivals);
    }

    /// Gives each payment to the node of its sender.
    fn hand_on(&mut self) {
        for payment in self.open.iter_mut().filter(|payment| !payment.is_given) {
            payment.is_given = self.hosts[payment.from].pay(&payment.tx);
        }
    }

    // ------------------------------------------------------------ trouble

    fn attack(&mut self) {
        for rogue in self.rogues.clone() {
            // A flooder comes six times as often as the others.
            let often = if rogue.kind == Kind::Flooder { 5 } else { 30 };
            let on = self.running();
            if self.random.below(often) == 0 {
                let target = self.hosts[self.random.pick(&on).unwrap()].address;
                rogue.attack(target, &mut self.random);
            }
            if rogue.kind == Kind::Forger && self.random.below(self.plan.block_time) == 0 {
                self.show_forged(&rogue);
            }
        }
    }

    /// Every other block of an honest miner comes from a hostile peer first, with another body. That
    /// must not make anybody refuse the real one.
    fn show_wrong_body(&mut self, block: &[u8]) {
        let forgers = self.rogues.iter().filter(|r| r.kind == Kind::Forger);
        let forgers: Vec<_> = forgers.cloned().collect();
        if self.random.below(2) == 0 {
            if let Some(n) = self.random.pick(&(0..forgers.len()).collect::<Vec<_>>()) {
                let header = Block::decode(block).unwrap().header;
                let other = forge(header.prev_hash, 1, START, 1, vec![]);
                let body = Block {
                    header: header.clone(),
                    txs: other.txs,
                };
                forgers[n].show(vec![(header, Some(body))]);
                // Its lines are faster than those of the miner.
                self.settle();
            }
        }
    }

    /// Up to three blocks on the tip of a node, of which the first is bad.
    fn show_forged(&mut self, rogue: &Rogue) {
        let on = self.running();
        let id = self.random.pick(&on).unwrap();
        let (tip, height, time) = {
            let store = &self.hosts[id].running.as_ref().unwrap().store;
            let store = store.lock().unwrap();
            let height = store.height();
            let time = store.active_block(height).unwrap().unwrap().timestamp;
            (store.tip(), height + 1, time + 1)
        };
        let subsidy = core_types::emission::subsidy_at_height(height);
        // The oldest coin that no payment spends is most likely in the chain.
        let a = *self.purse.front().unwrap();
        let pay = |coin, twist| spend(&[coin], FEE, 1, twist);
        let sound = Twist::default();
        let bad_signature = Twist {
            bad_signature: true,
            ..sound
        };
        let too_much = Twist {
            too_much: true,
            ..sound
        };
        let kind = self.next_kind % KINDS;
        self.next_kind += 1;
        let (atoms, payments) = match kind {
            // More than the schedule allows.
            0 => (subsidy + 1, vec![]),
            1 => (subsidy, vec![pay(a, bad_signature)]),
            // The same coin twice.
            2 => (subsidy, vec![pay(a, sound), spend(&[a], FEE, 2, sound)]),
            3 => (subsidy, vec![pay(a, too_much)]),
            // Fees that nobody pays.
            4 => (subsidy + 2 * FEE, vec![pay(a, sound)]),
            // A good one that never comes.
            _ => (subsidy, vec![]),
        };
        let first = forge(tip, height, time, atoms, payments);
        let mut blocks = vec![first];
        for n in 1..=self.random.below(3) {
            let last = blocks.last().unwrap();
            let id = core_types::codec::block_id(&sha3, &last.header);
            let subsidy = core_types::emission::subsidy_at_height(height + n);
            blocks.push(forge(id, height + n, time + n, subsidy, vec![]));
        }
        for block in &blocks {
            let id = core_types::codec::block_id(&sha3, &block.header);
            self.forged.insert(id, kind);
        }
        let shown = blocks.into_iter().map(|block| {
            let header = block.header.clone();
            (header, (kind < KINDS - 1).then_some(block))
        });
        rogue.show(shown.collect());
    }

    /// A long chain on the tip of a node, whose blocks never come. It has more work than any other, and
    /// must not keep the nodes from the best chain that somebody has.
    fn show_phantoms(&mut self) {
        let forger = self.rogues.iter().find(|r| r.kind == Kind::Forger);
        let Some(forger) = forger.cloned() else {
            return;
        };
        let (height, mut id) = self.hosts[0].tip().unwrap();
        let store = self.hosts[0].running.as_ref().unwrap().store.clone();
        let tip = store.lock().unwrap().active_block(height).unwrap();
        let time = tip.unwrap().timestamp;
        let mut shown = Vec::new();
        for n in 1..=PHANTOMS {
            let block = forge(id, height + n, time + n, 1, vec![]);
            id = core_types::codec::block_id(&sha3, &block.header);
            shown.push((block.header, None));
        }
        // Most nodes have ended their connections to it by now.
        for host in &self.hosts {
            forger.attack(host.address, &mut self.random);
        }
        self.run(5);
        forger.show(shown);
        let saw = |host: &Host| {
            let node = host.running.as_ref().unwrap();
            node.service.with_headers(|h| h.tree().contains(&id))
        };
        // It is enough if some nodes hear of them.
        self.run(MINUTE);
        let count = self.hosts.iter().filter(|h| saw(h)).count();
        self.log(format!("{count} nodes know headers without blocks"));
        assert!(count > 0, "nobody heard of the headers without blocks");
    }

    /// Cuts the network in two. Some of the lines go silent, and some connections end.
    fn split(&mut self) {
        let n = self.plan.nodes;
        // Both sides have a seed and at least a quarter of the nodes.
        loop {
            self.side = (0..n).map(|_| 1 + self.random.below(2) as u8).collect();
            let first = self.side.iter().filter(|s| **s == 1).count();
            if self.side[0] != self.side[1] && first >= n / 4 && n - first >= n / 4 {
                break;
            }
        }
        for a in 0..n {
            for b in a + 1..n {
                if self.side[a] != self.side[b] {
                    let line = self.wires.line(a, b);
                    let cut = match self.random.below(2) {
                        0 => Cut::Silent,
                        _ => Cut::Closed,
                    };
                    self.wires.set(a, b, Line { cut, ..line });
                }
            }
        }
        // Peers that break the rules must not carry blocks across, and they do not.
        self.seen.splits += 1;
    }

    fn heal(&mut self) {
        let n = self.plan.nodes;
        for a in 0..n {
            for b in a + 1..n {
                let line = self.wires.line(a, b);
                self.wires.set(
                    a,
                    b,
                    Line {
                        cut: Cut::No,
                        ..line
                    },
                );
            }
        }
        self.side = vec![0; n];
    }

    fn restart(&mut self, id: Id, off_for: u64) {
        let keeps_peers = self.random.below(2) == 0;
        self.hosts[id].stop(&self.wires, keeps_peers);
        self.run(off_for);
        self.start(id);
        for payment in &mut self.open {
            // The node has forgotten what waits.
            payment.is_given &= payment.from != id;
        }
        self.seen.restarts += 1;
    }

    // ------------------------------------------------------------ what must hold

    /// The highest tip, if all other tips are at most `behind` blocks below it on the same chain.
    fn agreed(&self, behind: u64) -> Option<Hash32> {
        let tips = self.hosts.iter().filter_map(Host::tip);
        let tips: Vec<_> = tips.collect();
        let best = tips.iter().max()?;
        let of = self.hosts.iter().find(|h| h.tip() == Some(*best))?;
        let store = of.running.as_ref()?.store.lock().unwrap();
        let is_near = |(height, id): &(u64, Hash32)| {
            store.active_height(id).unwrap() == Some(*height) && height + behind >= best.0
        };
        tips.iter().all(is_near).then_some(best.1)
    }

    /// Goes on until all nodes agree.
    fn agree(&mut self, behind: u64) {
        let began = self.now;
        while self.agreed(behind).is_none() {
            assert!(self.now < began + AGREE_WITHIN, "the nodes do not agree");
            self.step();
        }
        let took = self.now - began;
        self.seen.slowest_agreement = self.seen.slowest_agreement.max(took);
        self.log(format!("all agree after {took} s"));
    }

    /// Compares the coins of each node with those that its chain gives, and looks at the limits.
    fn check(&self) {
        assert_eq!(PANICS.load(Ordering::SeqCst), 0, "a thread has panicked");
        let mut ledgers: BTreeMap<Hash32, Ledger> = BTreeMap::new();
        let mut most = [0; 3];
        for host in &self.hosts {
            let Some(node) = &host.running else {
                continue;
            };
            let who = describe(host);
            assert_eq!(node.service.last_failure(), None, "{who}");
            let chain_bytes = {
                let store = node.store.lock().unwrap();
                let ledger = ledgers.entry(store.tip()).or_insert_with(|| {
                    let ids =
                        (0..=store.height()).map(|h| store.active_block(h).unwrap().unwrap().id);
                    ids.for_each(|id| assert!(!self.forged.contains_key(&id), "a forged block"));
                    Ledger::new(chain(&store))
                });
                assert!(coins(&store) == ledger.coins, "wrong coins in {who}");
                ledger.bytes
            };
            let connections = node.service.network().connections();
            assert!(connections <= MAX_OUTBOUND + MAX_INBOUND_LIVE, "{who}");
            let (waiting, _) = files(&host.dir.join("bodies"));
            assert!(waiting <= node::p2p::blocks::WINDOW, "{who}");
            let (_, disk) = files(&host.dir);
            assert!(disk <= 3 * chain_bytes + DISK_LEAST, "{who}: {disk}");
            most[0] = most[0].max(connections);
            most[1] = most[1].max(waiting);
            most[2] = most[2].max(disk as usize);
        }
        let memory = work_harness::held_by_all();
        let most_memory = MEMORY_EACH * self.plan.nodes as i64;
        assert!(memory <= most_memory, "{memory} bytes of memory in use");
        let threads = threads();
        let most_threads = THREADS_EACH * self.plan.nodes;
        assert!(threads <= most_threads, "{threads} threads");
        self.log(format!(
            "coins are right on {} chain(s); at most {} connections, {} waiting blocks and {} KiB \
             on disk in a node; {} MiB of memory and {} threads in all",
            ledgers.len(),
            most[0],
            most[1],
            most[2] >> 10,
            memory >> 20,
            threads,
        ));
    }

    /// Takes payments off the list that their sender sees in the chain. If that chain is given up,
    /// nobody but the nodes remembers them.
    fn note_paid(&mut self) {
        let mut ledgers: HashMap<Hash32, Ledger> = HashMap::new();
        let hosts = &self.hosts;
        self.open.retain(|payment| {
            let Some(node) = &hosts[payment.from].running else {
                return true;
            };
            let store = node.store.lock().unwrap();
            let ledger = ledgers.entry(store.tip());
            let ledger = ledger.or_insert_with(|| Ledger::new(chain(&store)));
            !ledger.txids.contains(&payment.id)
        });
    }

    // ------------------------------------------------------------ the whole test

    fn round(&mut self, round: usize) {
        let late = self.plan.nodes - self.plan.late + round;
        if late < self.plan.nodes {
            self.log(format!("node {late} joins with an empty disk"));
            self.start(late);
        }
        self.run(2 * MINUTE);
        let split_at = self.now;
        self.split();
        self.run(self.plan.split / 2);
        // A node that stops during a split may come back with peers of the other side only.
        let on = self.running();
        let one = self.random.pick(&on).unwrap();
        self.restart(one, 30);
        self.run(self.plan.split / 2);
        let mut tips = [0; 2].map(|_| None);
        for host in &self.hosts {
            let tip = &mut tips[usize::from(self.side[host.id] == 2)];
            *tip = (*tip).max(host.tip());
        }
        let [a, b] = tips.map(Option::unwrap);
        self.seen.chains_given_up += usize::from(a.1 != b.1);
        self.log(format!("the split ends at heights {} and {}", a.0, b.0));
        self.check();
        let side = self.side.clone();
        self.heal();
        self.change_lines();
        // Nodes that start look for new peers, and may join the two sides again. In every other round
        // the others have to do that without them.
        let on = self.running();
        let count = if round.is_multiple_of(2) {
            1 + on.len() / 8
        } else {
            0
        };
        for _ in 0..count {
            let one = self.random.pick(&on).unwrap();
            self.restart(one, 5);
        }
        self.agree(1);
        // The silent lines were silent for longer than a ping and its answer may take. So both ends
        // must have given up the connection, which shows once the rest of it has arrived.
        let is_cut = |a: Id, b: Id| a.max(b) < side.len() && side[a] != side[b];
        let began = self.now;
        while self.wires.open_since(split_at, is_cut) > 0 {
            assert!(self.now < began + MINUTE, "a node keeps a silent peer");
            self.step();
        }
        self.check();
    }

    /// Ends all trouble, waits for the last payments, and stops the nodes.
    fn finish(mut self) -> Seen {
        for id in 0..self.plan.nodes {
            if self.hosts[id].running.is_none() {
                self.start(id);
            }
        }
        // Each kind of invalid block and of broken frame has to reach a node.
        let began = self.now;
        while !self.has_seen_enough() {
            assert!(
                self.now < began + 60 * MINUTE,
                "nobody asks for forged blocks, or gets broken frames"
            );
            self.step();
        }
        let sent = self.forged_sent();
        self.log(format!("forged blocks sent to nodes, by kind: {sent:?}"));
        self.attacks = false;
        self.pays = false;
        self.hand_on();
        self.show_phantoms();
        for rogue in &self.rogues {
            let [offences, ended] =
                [&rogue.offences, &rogue.thrown_out].map(|n| n.load(Ordering::SeqCst));
            self.log(format!("{:?}: {ended} of {offences} ended", rogue.kind));
            assert_eq!(ended, offences, "a node keeps a peer that breaks the rules");
        }
        self.rogues.iter().for_each(|r| r.stop(&self.wires));
        self.agree(1);
        // Two blocks of the same height can stay the tips of different nodes until the next block, and
        // the payments in one of them wait again. From here on nobody gives a node a payment a
        // second time, so the nodes themselves have to remember those. One that its first node has not
        // taken yet still waits for the payment that it spends.
        self.open.retain(|payment| !payment.is_given);
        self.mines = false;
        let began = self.now;
        while self.agreed(0).is_none() || !self.is_all_paid() {
            let missing = match self.agreed(0) {
                None => "the nodes do not agree at the end",
                Some(_) => "a payment is missing",
            };
            assert!(self.now < began + AGREE_WITHIN, "{missing}");
            let one = self.random.pick(&self.running()).unwrap();
            let block = self.hosts[one].mine(&owner()).unwrap();
            self.hosts[one].add(&block);
            self.run(MINUTE);
        }
        // A slow line may still carry a block that somebody else was faster with.
        self.run(5 * MINUTE);
        self.check();
        self.check_payments();
        // A node may be getting headers at this moment, but each gives its memory back at some time.
        let mut busy = self.running();
        for _ in 0..MINUTE {
            busy.retain(|id| {
                let node = self.hosts[*id].running.as_ref().unwrap();
                node.service.network().free_memory() != node.idle
            });
            if busy.is_empty() {
                break;
            }
            self.step();
        }
        assert!(busy.is_empty(), "nodes {busy:?} keep memory for frames");
        for host in &self.hosts {
            let node = host.running.as_ref().unwrap();
            let who = describe(host);
            assert_eq!(files(&host.dir.join("bodies")).0, 0, "{who}");
            assert!(node.service.is_synced(), "{who}");
        }

        let tips: Vec<_> = self.hosts.iter().map(Host::tip).collect();
        let before: Vec<_> = self
            .hosts
            .iter()
            .map(|h| coins(&h.running.as_ref().unwrap().store.lock().unwrap()))
            .collect();
        for host in &mut self.hosts {
            host.stop(&self.wires, true);
            let store = open_store(&host.dir);
            assert_eq!(Some((store.height(), store.tip())), tips[host.id]);
            assert!(coins(&store) == before[host.id]);
        }
        self.log(format!("{:?}", self.seen));
        // Whatever the nodes leave behind would add up over the restarts of a real one.
        let seen = std::mem::take(&mut self.seen);
        let (threads_before, memory_before) = self.before;
        drop(before);
        drop(self);
        let is_clean = || {
            let memory = work_harness::held_by_all() - memory_before;
            (threads() <= threads_before && memory < 1 << 20, memory)
        };
        for _ in 0..1_000 {
            if is_clean().0 {
                return seen;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let left = threads() as i64 - threads_before as i64;
        panic!("{left} threads and {} bytes are left", is_clean().1);
    }

    /// Whether each payment, or one of its rivals, is in the chain of the first node.
    fn is_all_paid(&mut self) -> bool {
        let store = self.hosts[0].running.as_ref().unwrap().store.clone();
        let ledger = Ledger::new(chain(&store.lock().unwrap()));
        let is_paid = |rivals: &Vec<Hash32>| rivals.iter().any(|id| ledger.txids.contains(id));
        self.paid.iter().all(is_paid)
    }

    /// Whether nodes have got everything that hostile peers can send them.
    fn has_seen_enough(&self) -> bool {
        let forged = self.forged_sent();
        self.rogues.iter().all(|rogue| match rogue.kind {
            // A real block that follows a wrong body may lose to another one by chance, and then
            // nothing shows whether the node still takes it.
            Kind::Forger => !forged.contains(&0) && forged[KINDS - 1] >= WRONG_BODIES,
            Kind::Garbler => rogue.offences.load(Ordering::SeqCst) >= BROKEN_FRAMES,
            Kind::Flooder => rogue.offences.load(Ordering::SeqCst) > 0,
        })
    }

    /// How many bad blocks of each kind nodes have asked for and got.
    fn forged_sent(&self) -> [usize; KINDS] {
        let mut sent = [0; KINDS];
        for rogue in &self.rogues {
            for id in rogue.sent.lock().unwrap().iter() {
                // The last kind is never sent. Its place counts real headers with a wrong body.
                sent[self.forged.get(id).copied().unwrap_or(KINDS - 1)] += 1;
            }
        }
        sent
    }

    fn check_payments(&self) {
        let store = self.hosts[0].running.as_ref().unwrap().store.clone();
        let ledger = Ledger::new(chain(&store.lock().unwrap()));
        for rivals in &self.paid {
            let paid = rivals.iter().filter(|id| ledger.txids.contains(*id));
            assert_eq!(paid.count(), 1, "one of two rivals must win");
        }
        self.log(format!("{} payments are in the chain", self.paid.len()));
    }
}

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |text| text.parse().unwrap())
}

#[test]
fn a_small_network() {
    let mut sim = Sim::new(Plan {
        nodes: 6,
        late: 1,
        rogues: vec![Kind::Forger, Kind::Garbler, Kind::Flooder],
        rounds: 1,
        block_time: 20,
        payment_time: 5,
        split: 3 * MINUTE,
        seed: number("SEED", 1),
    });
    sim.round(0);
    let seen = sim.finish();
    assert_eq!((seen.splits, seen.chains_given_up), (1, 1));
}

/// Many nodes for many simulated hours. For running by hand.
#[test]
#[ignore = "takes many minutes"]
fn a_large_network() {
    let nodes = number("NODES", 24) as usize;
    let rogues = [Kind::Forger, Kind::Garbler, Kind::Flooder, Kind::Forger];
    let rogues = rogues.into_iter().cycle();
    let rogues = rogues.take(number("ROGUES", 4) as usize).collect();
    let mut sim = Sim::new(Plan {
        nodes,
        late: nodes / 6,
        rogues,
        rounds: number("ROUNDS", 6) as usize,
        block_time: 20,
        payment_time: 3,
        split: 15 * MINUTE,
        seed: number("SEED", 1),
    });
    for round in 0..sim.plan.rounds {
        sim.round(round);
    }
    let seen = sim.finish();
    assert_eq!(seen.chains_given_up, seen.splits);
}
