//! Miners on other computers, and those who attack them or the pool. Each attack is one of
//! `docs/mining-pool-remote.md` §3.

#[path = "../../devnet/tests/common/mod.rs"]
mod common;
mod parts;

use core_types::block::pow_hash;
use core_types::codec::{Block, BlockHeader, Timestamp, Transaction, Wire};
use core_types::u256::U256;
use core_types::Hash32;
use mining_pool::audit::audit;
use mining_pool::book::Rules;
use mining_pool::job::Work;
use mining_pool::journal::parse;
use mining_pool::ledger::Entry;
use mining_pool::ledger::LIVE_JOBS;
use mining_pool::miner::Miner;
use mining_pool::pool::{Accepted, LogPage, Pool, PoolInfo, LOG_NAME};
use mining_pool::proxy::{Proxy, COPY_NAME};
use mining_pool::remote::{digest, Limits, Remote};
use mining_pool::share::{miner_id, share_target};
use mining_pool::sign::{PoolKey, KEY_NAME};
use mining_pool::wire::{encode, receive, send, Answer, Ask, MOST_ANSWERED, VERSION};
use node_rpc::client::{call, CallError};
use node_rpc::hex::Hex;
use parts::{fill, mine_alone, mine_program, serve, start_node, Place};
use serde_json::{json, Value};
use std::io::Write;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const RULES: Rules = Rules {
    usual_payees: 3,
    ..Rules::DEFAULT
};

const SECOND: Duration = Duration::from_secs(1);

struct Network {
    node: SocketAddr,
    pool: Arc<Pool>,
    remote: Arc<Remote>,
    open: SocketAddr,
    stop: Arc<AtomicBool>,
    place: Place,
}

impl Drop for Network {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn listen() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    (listener, at)
}

/// A pool that makes a job every second, and more after each block, as the program does.
fn network(name: &str, limits: Limits) -> Network {
    let place = Place::new(name);
    let node = start_node(&place.0.join("node"));
    let dir = place.0.join("pool");
    let pool = Arc::new(Pool::open(&dir, node, RULES).unwrap());
    let key = PoolKey::open(&dir).unwrap();
    let remote = Remote::new(pool.clone(), key, limits).unwrap();
    let (listener, open) = listen();
    remote.serve(listener).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let (maker, end) = (pool.clone(), stop.clone());
    std::thread::spawn(move || {
        while !end.load(Ordering::SeqCst) {
            let _ = maker.refresh();
            std::thread::sleep(SECOND);
        }
    });
    Network {
        node,
        pool,
        remote,
        open,
        stop,
        place,
    }
}

impl Network {
    /// The miner's side, connected to `to`.
    fn proxy(&self, name: &str, to: SocketAddr) -> SocketAddr {
        let proxy = Proxy::open(&self.place.0.join(name), to.to_string(), *self.remote.log());
        let proxy = proxy.unwrap();
        proxy.start().unwrap();
        serve(proxy)
    }

    /// A miner with a node waits for a job on the new tip after each block.
    fn miner(&self, at: SocketAddr, payee: Hash32) -> Miner {
        let mut miner = Miner::new(at, payee, 3, [0; 7]);
        miner.node = Some(self.node);
        miner
    }

    fn shares(&self) -> u64 {
        self.pool.info().unwrap().shares as u64
    }

    /// The header of a job in the pool's log.
    fn pool_job(&self, number: u32) -> Vec<u8> {
        let log = std::fs::read_to_string(self.place.0.join("pool").join(LOG_NAME)).unwrap();
        let jobs = log.lines().filter_map(|line| match parse(line).unwrap() {
            Entry::Job { header, .. } => Some(header.0.to_vec()),
            _ => None,
        });
        jobs.into_iter().nth(number as usize).unwrap()
    }

    /// A connection without a program behind it.
    fn plain(&self) -> TcpStream {
        let line = TcpStream::connect(self.open).unwrap();
        let hello = Ask::Hello {
            version: VERSION,
            log: Hex(*self.remote.log()),
        };
        ask(&line, &hello);
        assert!(matches!(hear(&line), Some(Answer::Welcome { .. })));
        line
    }
}

fn ask(line: &TcpStream, ask: &Ask) {
    let _ = send(line, &encode(ask).unwrap());
}

/// The next answer, or nothing if the pool has ended the connection.
fn hear(line: &TcpStream) -> Option<Answer> {
    receive(line, MOST_ANSWERED, 30 * SECOND).ok()
}

/// The next answer that is no job.
fn reply(line: &TcpStream) -> Option<Answer> {
    loop {
        match hear(line)? {
            Answer::Job(_) => {}
            other => return Some(other),
        }
    }
}

fn job(line: &TcpStream) -> Work {
    loop {
        if let Answer::Job(signed) = hear(line).unwrap() {
            return signed.work;
        }
    }
}

fn work(at: SocketAddr, payee: Hash32) -> Result<Work, CallError> {
    call(at, "getwork", json!({ "locking_digest": Hex(payee) }))
}

fn info(at: SocketAddr) -> Result<PoolInfo, CallError> {
    call(at, "getpoolinfo", json!({}))
}

fn log(at: SocketAddr) -> String {
    let page: LogPage = call(at, "getlog", json!({ "from": 0 })).unwrap();
    assert_eq!(page.next, page.text.len() as u64);
    page.text
}

/// Waits for something that must happen.
fn until(mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < 60 * SECOND, "it does not happen");
        std::thread::sleep(SECOND / 20);
    }
}

type Change = dyn Fn(bool, Value) -> Vec<Value> + Send + Sync;

/// Somebody on the way, who reads and changes every message. The first argument of `change` is whether
/// the miner sent it. Without any message left, the connection ends.
fn between(pool: SocketAddr, change: Arc<Change>) -> SocketAddr {
    let (listener, at) = listen();
    std::thread::spawn(move || {
        for miner in listener.incoming() {
            let (miner, pool) = (miner.unwrap(), TcpStream::connect(pool).unwrap());
            for from_miner in [true, false] {
                let ends = [&miner, &pool].map(|end| end.try_clone().unwrap());
                let change = change.clone();
                std::thread::spawn(move || {
                    let [from, to] = if from_miner {
                        [&ends[0], &ends[1]]
                    } else {
                        [&ends[1], &ends[0]]
                    };
                    while let Ok(message) = receive(from, MOST_ANSWERED, 60 * SECOND) {
                        let messages = change(from_miner, message);
                        if messages.is_empty() {
                            break;
                        }
                        for message in messages {
                            let _ = send(to, &encode(&message).unwrap());
                        }
                    }
                    for end in &ends {
                        let _ = end.shutdown(Shutdown::Both);
                    }
                });
            }
        }
    });
    at
}

/// The programs `mine` and `audit` work as with a pool on the same computer, and nobody has to trust
/// the line: the copy of the log is the pool's own.
#[test]
fn a_miner_elsewhere_is_paid() {
    let net = network("elsewhere", Limits::DEFAULT);
    let (one, other) = (net.proxy("one", net.open), net.proxy("other", net.open));
    let dirs = ["dir-one", "dir-other"].map(|name| net.place.0.join(name));
    let counted = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for ((at, dir), payee) in [one, other].into_iter().zip(&dirs).zip([[1; 32], [2; 32]]) {
            std::fs::create_dir(dir).unwrap();
            let (node, counted) = (net.node, &counted);
            scope.spawn(move || {
                let (good, text, problem) = mine_program(at, node, dir, payee, 40);
                // On a busy computer the signatures take longer than the blocks, as the document says.
                let slow = problem.contains("too often not on the tip of your node");
                assert!(good || slow, "{text}{problem}");
                assert!(text.contains("The pool's log has all of them, and every job."));
                let shares = text.strip_prefix("Found ").unwrap().split(' ').next();
                counted.fetch_add(shares.unwrap().parse().unwrap(), Ordering::SeqCst);
                assert!(!text.contains("WARNING"), "{text}");
            });
        }
    });
    let here = info(one).unwrap();
    // One of them can come too late, because the other one has found a block.
    let counted = counted.into_inner();
    assert!((2..=80).contains(&counted), "{counted}");
    assert_eq!((here.shares, here.miners), (counted, 2));
    assert!(here.blocks_found > 0);
    assert_eq!(here.network, "regtest");
    let text = log(one);
    let whole = std::fs::read_to_string(net.place.0.join("pool").join(LOG_NAME)).unwrap();
    assert!(whole.starts_with(&text));
    let report = audit(RULES, &text, net.node, 0).unwrap();
    assert_eq!((report.faults, report.shares), (vec![], counted));
    // Nobody can ask for more than the miner's programs need.
    let account: Result<Value, _> = call(
        one,
        "getaccount",
        json!({ "locking_digest": Hex([1_u8; 32]) }),
    );
    assert!(account.is_err());
    assert_eq!(net.remote.connections(), 2);
}

/// A block with large transactions comes in parts, and the miner's node takes it. Somebody on the way who
/// gives out the transactions in another order, so that nothing but the header shows it, gets no work.
#[test]
fn nobody_on_the_way_can_change_a_transaction() {
    let net = network("transactions", Limits::DEFAULT);
    fill(net.node);
    let (bad, seen) = (
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicUsize::new(0)),
    );
    let (changing, count) = (bad.clone(), seen.clone());
    let change = move |_: bool, mut message: Value| {
        if !changing.load(Ordering::SeqCst) {
            return vec![message];
        }
        if let Some(job) = message.get_mut("job") {
            let order = job["transactions"].as_array_mut().unwrap();
            if order.len() > 1 {
                order.swap(0, 1);
                count.fetch_add(1, Ordering::SeqCst);
            }
        }
        if let Some(part) = message.get_mut("transaction") {
            part["index"] = match part["index"].as_u64().unwrap() {
                index @ (0 | 1) => json!(1 - index),
                index => json!(index),
            };
        }
        vec![message]
    };
    let at = net.proxy("miner", between(net.open, Arc::new(change)));
    std::thread::scope(|scope| {
        let asked = scope.spawn(|| work(at, [1; 32]));
        until(|| seen.load(Ordering::SeqCst) >= 3);
        assert!(!asked.is_finished());
        bad.store(false, Ordering::SeqCst);
        asked.join().unwrap().unwrap();
    });
    let mut miner = net.miner(at, [1; 32]);
    // The last job stays, so that its block can be asked for.
    net.stop.store(true, Ordering::SeqCst);
    std::thread::sleep(3 * SECOND);
    let job = work(at, [1; 32]).unwrap();
    let ask = |method: &str| -> Value { call(at, method, json!({ "job": job.job })).unwrap() };
    let bytes: Hex<Vec<u8>> = serde_json::from_value(ask("getworkblock")).unwrap();
    let block = Block::decode(&bytes.0).unwrap();
    assert_eq!(bytes.0[32..144], job.header.0);
    assert!(block.txs.as_slice().len() > 2);
    assert!(block.txs.as_slice()[1].encode().len() > 65_536);
    let parent: Hex<Vec<u8>> =
        serde_json::from_value(ask("getparentblock")["block"].clone()).unwrap();
    let parent = Block::decode(&parent.0).unwrap();
    let id = core_types::codec::block_id(&node::rules::sha3, &parent.header);
    assert_eq!(id, block.header.prev_hash);
    let none: Value = call(at, "getparentblock", json!({ "job": 99_999 })).unwrap();
    assert_eq!(none, Value::Null);
    // The miner's own node checks the whole block first.
    miner.step().unwrap();
}

/// Somebody on the way changes one thing. The miner gets no job from that, never a wrong one, and
/// works again as soon as the line is honest.
#[test]
fn nobody_on_the_way_can_change_a_job() {
    let net = network("changes", Limits::DEFAULT);
    // Only to have a job.
    let line = net.plain();
    ask(&line, &Ask::Payee(Hex([9; 32])));
    job(&line);
    type Edit = fn(&mut Value);
    let edits: [(&str, Edit); 6] = [
        ("another payment", |job| {
            // The coinbase pays the thief, and the header's roots stay.
            let text = job["work"]["coinbase"].as_str().unwrap();
            let changed = text.replace(&"09".repeat(32), &"66".repeat(32));
            assert_ne!(text, changed);
            job["work"]["coinbase"] = changed.into();
        }),
        ("another header", |job| flip(&mut job["work"]["header"], 90)),
        ("another number", |job| {
            let number = job["work"]["job"].as_u64().unwrap();
            job["work"]["job"] = (number + 1).into();
        }),
        ("another signature", |job| {
            flip(&mut job["signature"], 5_000)
        }),
        ("a transaction more", |job| {
            job["transactions"] = json!([Hex([7_u8; 32])]);
        }),
        ("no signature", |job| job["signature"] = "".into()),
    ];
    std::thread::scope(|scope| {
        for (name, edit) in edits {
            let net = &net;
            scope.spawn(move || {
                let (bad, seen) = (
                    Arc::new(AtomicBool::new(true)),
                    Arc::new(AtomicUsize::new(0)),
                );
                let (changing, count) = (bad.clone(), seen.clone());
                let at = between(
                    net.open,
                    Arc::new(move |from_miner: bool, mut message| {
                        if !from_miner && message.get("job").is_some() {
                            count.fetch_add(1, Ordering::SeqCst);
                            if changing.load(Ordering::SeqCst) {
                                edit(&mut message["job"]);
                            }
                        }
                        vec![message]
                    }),
                );
                let at = net.proxy(&name.replace(' ', "-"), at);
                std::thread::scope(|scope| {
                    let asked = scope.spawn(|| (work(at, [1; 32]), Instant::now()));
                    until(|| seen.load(Ordering::SeqCst) >= 3);
                    assert!(!asked.is_finished(), "{name}");
                    let start = Instant::now();
                    bad.store(false, Ordering::SeqCst);
                    let (work, end) = asked.join().unwrap();
                    assert!(work.unwrap().check().is_ok(), "{name}");
                    assert!(end > start, "{name}");
                });
            });
        }
    });
}

/// Changes one digit of a hexadecimal text.
fn flip(text: &mut Value, at: usize) {
    let mut bytes = text.as_str().unwrap().as_bytes().to_vec();
    bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
    *text = String::from_utf8(bytes).unwrap().into();
}

/// An old job is really the pool's, but whoever repeats it only wants the miner to work in vain.
#[test]
fn an_old_job_does_not_come_back() {
    let net = network("old", Limits::DEFAULT);
    let first = Arc::new(Mutex::new(None));
    let kept = first.clone();
    let change = move |from_miner: bool, message: Value| {
        if from_miner || message.get("job").is_none() {
            return vec![message];
        }
        let mut kept = kept.lock().unwrap();
        let old = kept.get_or_insert_with(|| message.clone()).clone();
        // The old one is the last word each time.
        vec![message, old]
    };
    let at = net.proxy("miner", between(net.open, Arc::new(change)));
    let start = work(at, [1; 32]).unwrap().check().unwrap().header;
    // From now on, the old job is on a block that is not the last one.
    let next = mine_alone(net.node);
    let params = json!({ "block": Hex(next.encode()) });
    let _: Value = call(net.node, "submitblock", params).unwrap();
    let parent = || work(at, [1; 32]).unwrap().check().unwrap().header.prev_hash;
    until(|| parent() != start.prev_hash);
    let end = Instant::now() + 4 * SECOND;
    while Instant::now() < end {
        assert_ne!(parent(), start.prev_hash);
        std::thread::sleep(SECOND / 50);
    }
}

/// Somebody shows the miner another log than the pool's. No program on the miner's computer sees any
/// of it, and the miner's copy is not spoiled for later.
#[test]
fn nobody_on_the_way_can_change_the_log() {
    fn each(text: &str, edit: fn(&str) -> String) -> String {
        text.lines().map(|line| edit(line) + "\n").collect()
    }
    std::thread::scope(|scope| {
        // Another name in this miner's place, or a job of another second.
        scope.spawn(|| {
            show_another_log("log-name", |text| {
                text.replace(&"01".repeat(32), &"66".repeat(32))
            })
        });
        scope.spawn(|| show_another_log("log-time", |text| each(text, another_time)));
        // The same entries in another spelling, or more lines than there are.
        scope.spawn(|| {
            show_another_log("log-space", |text| {
                each(text, |line| line.replacen(':', ": ", 1))
            })
        });
        scope.spawn(|| {
            show_another_log("log-more", |text| {
                let line = |n: u32| {
                    let payee = std::array::from_fn(|i| n.to_le_bytes()[i % 4]);
                    serde_json::to_string(&Entry::Miner(Hex(payee))).unwrap() + "\n"
                };
                let Some(first) = text.split_inclusive('\n').next() else {
                    return String::new();
                };
                first.to_owned() + &(1..9_000).map(line).collect::<String>()
            })
        });
    });
}

fn another_time(line: &str) -> String {
    let Ok(Entry::Job {
        shares,
        height,
        header,
        paid,
        transactions,
        path,
    }) = parse(line)
    else {
        return line.to_owned();
    };
    let mut changed = BlockHeader::decode(&[&[0; 32][..], &header.0].concat()).unwrap();
    changed.timestamp = Timestamp::new(changed.timestamp.get() + 1).unwrap();
    let header = Hex(changed.encode()[32..].try_into().unwrap());
    let entry = Entry::Job {
        shares,
        height,
        header,
        paid,
        transactions,
        path,
    };
    serde_json::to_string(&entry).unwrap()
}

fn show_another_log(name: &str, edit: fn(&str) -> String) {
    let net = network(name, Limits::DEFAULT);
    let bad = Arc::new(AtomicBool::new(true));
    let changing = bad.clone();
    let change = move |from_miner: bool, mut message: Value| {
        if !from_miner && message.get("log").is_some() && changing.load(Ordering::SeqCst) {
            message["log"]["text"] = edit(message["log"]["text"].as_str().unwrap()).into();
        }
        vec![message]
    };
    let at = net.proxy("miner", between(net.open, Arc::new(change)));
    let mut miner = net.miner(at, [1; 32]);
    let contradicts = |at| info(at).is_err_and(|e| e.to_string().contains("contradicts"));
    work(at, [1; 32]).unwrap();
    until(|| contradicts(at));
    let copy = || std::fs::read_to_string(net.place.0.join("miner").join(COPY_NAME)).unwrap();
    let whole = || std::fs::read_to_string(net.place.0.join("pool").join(LOG_NAME)).unwrap();
    assert!(whole().starts_with(&log(at)) && whole().starts_with(&copy()));
    // With an honest line, the miner has the whole log, and finds its work in it.
    bad.store(false, Ordering::SeqCst);
    until(|| info(at).is_ok());
    for _ in 0..3 {
        miner.step().unwrap();
    }
    info(at).unwrap();
    let text = log(at);
    miner.check_log(&text).unwrap();
    assert!(copy().starts_with(&text) && whole().starts_with(&copy()));
}

/// The first line is the pool's only if each byte is.
#[test]
fn nobody_on_the_way_can_change_the_first_line() {
    let net = network("first", Limits::DEFAULT);
    let greeted = Arc::new(AtomicUsize::new(0));
    let count = greeted.clone();
    let change = move |_: bool, mut message: Value| {
        if message.get("welcome").is_some() && count.fetch_add(1, Ordering::SeqCst) < 2 {
            let line = message["welcome"]["first_line"].as_str().unwrap();
            message["welcome"]["first_line"] = line.replacen(':', ": ", 1).into();
        }
        vec![message]
    };
    let at = net.proxy("miner", between(net.open, Arc::new(change)));
    work(at, [1; 32]).unwrap();
    assert!(greeted.load(Ordering::SeqCst) >= 3);
    info(at).unwrap();
    let whole = std::fs::read_to_string(net.place.0.join("pool").join(LOG_NAME)).unwrap();
    assert!(whole.starts_with(&log(at)));
}

/// Another pool answers, or somebody who has only read the name.
#[test]
fn another_pool_cannot_answer() {
    let (net, thief) = (
        network("right", Limits::DEFAULT),
        network("thief", Limits::DEFAULT),
    );
    assert_ne!(net.remote.log(), thief.remote.log());
    // The other pool sees another name in the first message, and ends the connection.
    let line = TcpStream::connect(thief.open).unwrap();
    let hello = |log: &Hash32| Ask::Hello {
        version: VERSION,
        log: Hex(*log),
    };
    ask(&line, &hello(net.remote.log()));
    assert!(hear(&line).is_none());
    // One that pretends not to see it has another first line.
    let (right, wrong) = (*net.remote.log(), *thief.remote.log());
    let change = move |from_miner: bool, mut message: Value| {
        if from_miner && message.get("hello").is_some() {
            assert_eq!(message["hello"]["log"], json!(Hex(right)));
            message["hello"]["log"] = json!(Hex(wrong));
        }
        vec![message]
    };
    let seen = Arc::new(AtomicUsize::new(0));
    let count = seen.clone();
    let counted = move |from_miner: bool, message: Value| {
        if !from_miner {
            count.fetch_add(1, Ordering::SeqCst);
        }
        change(from_miner, message)
    };
    let to = between(thief.open, Arc::new(counted));
    let dir = net.place.0.join("fooled");
    let proxy = Proxy::open(&dir, to.to_string(), right).unwrap();
    proxy.start().unwrap();
    until(|| seen.load(Ordering::SeqCst) >= 2);
    assert_eq!(std::fs::read_to_string(dir.join(COPY_NAME)).unwrap(), "");
    // A directory with the copy of one pool is not for another one.
    let dir = net.place.0.join("copy");
    let at = net.proxy("copy", net.open);
    work(at, [1; 32]).unwrap();
    let copy = net.place.0.join("moved");
    std::fs::create_dir(&copy).unwrap();
    std::fs::copy(dir.join(COPY_NAME), copy.join(COPY_NAME)).unwrap();
    let other = Proxy::open(&copy, thief.open.to_string(), wrong);
    let problem = other.err().unwrap().to_string();
    assert_eq!(problem, "this directory is for another pool");
    let same = Proxy::open(&dir, net.open.to_string(), right);
    let problem = same.err().unwrap().to_string();
    assert_eq!(problem, "another program uses this directory");
}

/// A share is work for one payee, so whoever copies one from the line gains nothing.
#[test]
fn a_stolen_share_pays_its_owner() {
    let net = network("stolen", Limits::DEFAULT);
    let (owner, thief) = ([1; 32], [2; 32]);
    let line = net.plain();
    ask(&line, &Ask::Payee(Hex(owner)));
    let work = job(&line);
    let checked = work.check().unwrap();
    // Low enough that some shares are no block, so that the job stays.
    let mut miner = Miner::new(net.open, owner, 3, [0; 7]);
    // One that is not good with the thief's name too. That can happen by chance.
    let level = |header: &BlockHeader| share_target(&checked.target, header.nonce[16]).unwrap();
    let (nonce, renamed) = loop {
        let nonce = miner.search(&checked.header, &checked.target).unwrap();
        let mut header = checked.header.clone();
        header.nonce = nonce;
        header.nonce[..16].copy_from_slice(&miner_id(&thief));
        let hash = pow_hash(&node::rules::sha3, &node::rules::blake3, &header);
        if U256::from_be_bytes(&hash) > level(&header) {
            break (nonce, header.nonce);
        }
    };
    let share = |id, payee, nonce| Ask::Share {
        id,
        job: work.job,
        payee: Hex(payee),
        nonce: Hex(nonce),
    };
    let result = |line: &TcpStream, number| match reply(line) {
        Some(Answer::Share { id, result }) if id == number => result,
        other => panic!("{other:?}"),
    };
    // The thief is faster than the owner.
    let other = net.plain();
    ask(&other, &share(7, thief, nonce));
    let refused = result(&other, 7).unwrap_err();
    assert_eq!(refused, "the nonce belongs to another miner");
    ask(&other, &share(8, thief, renamed));
    let refused = result(&other, 8).unwrap_err();
    assert_eq!(refused, "the hash is not good enough for its level");
    // Sent for the owner, it pays the owner, who sends it again without harm.
    ask(&other, &share(9, owner, nonce));
    assert!(result(&other, 9).is_ok());
    ask(&line, &share(1, owner, nonce));
    assert!(result(&line, 1).is_ok());
    assert_eq!(net.shares(), 1);
    // Repeating it for ever costs the place.
    let mut sent = 0;
    while hear(&other).is_some() || sent == 0 {
        ask(&other, &share(10, owner, nonce));
        sent += 1;
        assert!(sent < 1_000);
    }
    assert_eq!(net.shares(), 1);
    until(|| net.remote.connections() == 1);
}

/// The block of a miner can reach the pool's node before its share. The miner said only once who it is,
/// maybe before the first job, and still gets its share. The last one loses its connection in between.
#[test]
fn a_share_from_elsewhere_can_come_after_its_block() {
    let net = network("after", Limits::DEFAULT);
    let here = serve(net.pool.clone());
    let lines: Vec<_> = [[1; 32], [2; 32], [3; 32]]
        .into_iter()
        .map(|payee| {
            let line = net.plain();
            ask(&line, &Ask::Payee(Hex(payee)));
            (line, payee)
        })
        .collect();
    let mut last = 0;
    for (at, (mut line, payee)) in lines.into_iter().enumerate() {
        let mut work = job(&line);
        // The jobs before the other miner's block are of no use any more.
        while work.height <= last {
            work = job(&line);
        }
        last = work.height;
        let params = json!({ "job": work.job });
        let whole: Value = call(here, "getworkblock", params).unwrap();
        let whole: Hex<Vec<u8>> = serde_json::from_value(whole).unwrap();
        let mut block = Block::decode(&whole.0).unwrap();
        let target = work.check().unwrap().target;
        let mut miner = Miner::new(here, payee, 3, [0; 7]);
        while {
            block.header.nonce = miner.search(&block.header, &target).unwrap();
            let hash = pow_hash(&node::rules::sha3, &node::rules::blake3, &block.header);
            U256::from_be_bytes(&hash) > target
        } {}
        if at == 2 {
            line.shutdown(Shutdown::Both).unwrap();
            until(|| net.remote.connections() == 0);
            line = net.plain();
        }
        let params = json!({ "block": Hex(block.encode()) });
        let sent: Value = call(net.node, "submitblock", params).unwrap();
        assert_eq!(sent["status"], "active");
        until(|| net.pool.info().unwrap().blocks_found == at + 1);
        let share = Ask::Share {
            id: 1,
            job: work.job,
            payee: Hex(payee),
            nonce: Hex(block.header.nonce),
        };
        ask(&line, &share);
        match reply(&line) {
            Some(Answer::Share { result, .. }) => assert_eq!(result.unwrap().shares, at + 1),
            other => panic!("{other:?}"),
        }
    }
}

/// The connection breaks after a share is sent and before the answer. The miner's program does not
/// notice, and the share counts once.
#[test]
fn a_share_survives_a_lost_connection() {
    let net = network("lost", Limits::DEFAULT);
    let cuts = Arc::new(AtomicUsize::new(0));
    let count = cuts.clone();
    let change = move |from_miner: bool, message: Value| {
        let answer = !from_miner && message.get("share").is_some();
        if answer && count.fetch_add(1, Ordering::SeqCst).is_multiple_of(2) {
            return vec![];
        }
        vec![message]
    };
    let at = net.proxy("miner", between(net.open, Arc::new(change)));
    let mut miner = net.miner(at, [1; 32]);
    for number in 1..=4 {
        let accepted: Accepted = miner.step().unwrap();
        assert_eq!(accepted.shares, number);
    }
    assert_eq!(net.shares(), 4);
    assert_eq!(cuts.load(Ordering::SeqCst), 8);
    info(at).unwrap();
    miner.check_log(&log(at)).unwrap();
}

/// A share for the job that is no block, so that the job stays.
fn no_block(at: SocketAddr, payee: Hash32, work: &Work) -> Hash32 {
    let checked = work.check().unwrap();
    let mut miner = Miner::new(at, payee, 3, [0; 7]);
    loop {
        let mut header = checked.header.clone();
        header.nonce = miner.search(&header, &checked.target).unwrap();
        let hash = pow_hash(&node::rules::sha3, &node::rules::blake3, &header);
        if U256::from_be_bytes(&hash) > checked.target {
            return header.nonce;
        }
    }
}

fn send_share(
    at: SocketAddr,
    work: &Work,
    payee: Hash32,
    nonce: Hash32,
) -> Result<Accepted, CallError> {
    let share = json!({ "job": work.job, "locking_digest": Hex(payee), "nonce": Hex(nonce) });
    call(at, "submitshare", share)
}

/// The answer to a share gets lost, and the connection comes back when the pool has forgotten the job. The
/// log still has the share.
#[test]
fn a_share_survives_a_long_break() {
    let net = network("break", Limits::DEFAULT);
    let down = Arc::new(AtomicBool::new(false));
    let (cut, done) = (down.clone(), AtomicBool::new(false));
    let change = move |from_miner: bool, message: Value| {
        // Only the first time.
        if !from_miner && message.get("share").is_some() && !done.swap(true, Ordering::SeqCst) {
            cut.store(true, Ordering::SeqCst);
            return vec![];
        }
        if from_miner && message.get("hello").is_some() {
            while cut.load(Ordering::SeqCst) {
                std::thread::sleep(SECOND / 20);
            }
        }
        vec![message]
    };
    let at = net.proxy("miner", between(net.open, Arc::new(change)));
    let payee = [1; 32];
    let first = work(at, payee).unwrap();
    let nonce = no_block(at, payee, &first);
    std::thread::scope(|scope| {
        let sent = scope.spawn(|| send_share(at, &first, payee, nonce));
        until(|| down.load(Ordering::SeqCst));
        for _ in 0..=LIVE_JOBS {
            net.pool.refresh().unwrap();
        }
        // The pool itself would refuse it now.
        assert_eq!(net.shares(), 1);
        let here = serve(net.pool.clone());
        let again = send_share(here, &first, payee, nonce).unwrap_err();
        assert!(again.to_string().contains("out of date"), "{again}");
        down.store(false, Ordering::SeqCst);
        assert_eq!(sent.join().unwrap().unwrap().shares, 1);
    });
    info(at).unwrap();
}

/// Somebody spoils shares and says that they count. The miner's side sends them again, and if that does
/// not help, it says that somebody lies, but not that it must be the pool.
#[test]
fn a_false_answer_about_a_share_shows() {
    let net = network("false", Limits::DEFAULT);
    // How many more shares are spoiled.
    let spoil = Arc::new(AtomicUsize::new(0));
    let (left, wrong) = (spoil.clone(), Mutex::new(Vec::new()));
    let change = move |from_miner: bool, mut message: Value| {
        if let Some(share) = message.get_mut("share") {
            let mut wrong = wrong.lock().unwrap();
            if from_miner && left.load(Ordering::SeqCst) > 0 {
                left.fetch_sub(1, Ordering::SeqCst);
                wrong.push(share["id"].clone());
                flip(&mut share["nonce"], 3);
            } else if !from_miner && wrong.contains(&share["id"]) {
                wrong.retain(|id| *id != share["id"]);
                share["result"] = json!({ "Ok": { "shares": 1, "block": null } });
            }
        }
        vec![message]
    };
    let at = net.proxy("miner", between(net.open, Arc::new(change)));
    let payee = [1; 32];
    let send = |count: usize| {
        spoil.store(count, Ordering::SeqCst);
        let job = work(at, payee).unwrap();
        let nonce = no_block(at, payee, &job);
        assert_eq!(send_share(at, &job, payee, nonce).unwrap().block, None);
    };
    send(1);
    info(at).unwrap();
    assert_eq!(net.shares(), 1);
    // This one never arrives.
    send(1_000);
    let error = info(at).unwrap_err().to_string();
    assert!(error.contains("somebody on the way"), "{error}");
    assert_eq!(net.shares(), 1);
    spoil.store(0, Ordering::SeqCst);
    until(|| info(at).is_ok());
    // This one is too old when it comes again.
    let old = work(at, payee).unwrap();
    let nonce = no_block(at, payee, &old);
    let params = json!({ "block": Hex(mine_alone(net.node).encode()) });
    let _: Value = call(net.node, "submitblock", params).unwrap();
    net.pool.refresh().unwrap();
    spoil.store(1, Ordering::SeqCst);
    send_share(at, &old, payee, nonce).unwrap();
    let start = Instant::now();
    let error = info(at).unwrap_err().to_string();
    assert!(error.contains("somebody on the way"), "{error}");
    assert!(start.elapsed() < 25 * SECOND);
    // It is said once.
    info(at).unwrap();
}

/// The pool's word for its latest job is not signed. Without it, the miner's side still waits until the
/// log has all that this miner did.
#[test]
fn a_false_answer_about_the_latest_job_does_no_harm() {
    let net = network("latest", Limits::DEFAULT);
    let change = |from_miner: bool, mut message: Value| {
        if let Some(pong) = message.get_mut("pong").filter(|_| !from_miner) {
            pong["latest"] = Value::Null;
        }
        vec![message]
    };
    let at = net.proxy("miner", between(net.open, Arc::new(change)));
    let mut miner = net.miner(at, [1; 32]);
    for _ in 0..3 {
        for _ in 0..3 {
            miner.step().unwrap();
        }
        info(at).unwrap();
        miner.check_log(&log(at)).unwrap();
        // Also a job for which no share was found.
        let newest = work(at, [1; 32]).unwrap().job;
        info(at).unwrap();
        let jobs = log(at).matches("{\"job\"").count();
        assert!(jobs > newest as usize);
    }
}

/// The block before a job, and which job it was. The miner's side checks the first and finds the second
/// in the log.
#[test]
fn nobody_on_the_way_can_change_the_block_before_a_job() {
    let net = network("before", Limits::DEFAULT);
    let (bad, seen) = (
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicUsize::new(0)),
    );
    let (changing, count) = (bad.clone(), seen.clone());
    let change = move |from_miner: bool, mut message: Value| {
        let part = message
            .get_mut("parent")
            .filter(|parent| !from_miner && !parent["part"].is_null());
        if let Some(parent) = part.filter(|_| changing.load(Ordering::SeqCst)) {
            // In the header at first, and then in the last transaction, whose signature it may be.
            let at = match count.fetch_add(1, Ordering::SeqCst) % 2 {
                0 => 100,
                _ => parent["part"]["bytes"].as_str().unwrap().len() - 40,
            };
            flip(&mut parent["part"]["bytes"], at);
        }
        vec![message]
    };
    let at = net.proxy("miner", between(net.open, Arc::new(change)));
    let mut miner = net.miner(at, [1; 32]);
    while miner.step().unwrap().block.is_none() {}
    let found = net.pool.info().unwrap().blocks_found;
    assert!(found > 0);
    let parent = || -> Result<Value, CallError> {
        let job = work(at, [1; 32]).unwrap().job;
        call(at, "getparentblock", json!({ "job": job }))
    };
    until(|| {
        assert!(!parent().is_ok_and(|parent| !parent.is_null()));
        seen.load(Ordering::SeqCst) >= 2
    });
    bad.store(false, Ordering::SeqCst);
    let mut got = Value::Null;
    until(|| {
        got = parent().unwrap_or_default();
        !got.is_null()
    });
    let bytes: Hex<Vec<u8>> = serde_json::from_value(got["block"].clone()).unwrap();
    let block = Block::decode(&bytes.0).unwrap();
    let tip: Value = call(net.node, "getchaininfo", json!({})).unwrap();
    let id = core_types::codec::block_id(&node::rules::sha3, &block.header);
    assert_eq!(tip["tip"], json!(Hex(id)));
    let was = got["job"].as_u64().unwrap() as u32;
    let header = net.pool_job(was);
    assert_eq!(header[..], bytes.0[32..144]);
}

/// A transaction with another signature has the same ID, so only the header's second root shows it.
#[test]
fn nobody_on_the_way_can_change_a_signature() {
    let net = network("signature", Limits::DEFAULT);
    fill(net.node);
    let line = net.plain();
    ask(&line, &Ask::Payee(Hex([9; 32])));
    let first = job(&line);
    let here = serve(net.pool.clone());
    let whole: Hex<Vec<u8>> = call(here, "getworkblock", json!({ "job": first.job })).unwrap();
    let block = Block::decode(&whole.0).unwrap();
    let right = block.txs.as_slice()[1].encode();
    let mut changed = right.clone();
    *changed.last_mut().unwrap() ^= 1;
    let [one, other] = [&right, &changed].map(|tx| Transaction::decode(tx).unwrap());
    assert_eq!(one.base(), other.base());
    let name = |tx: &[u8]| json!(Hex(digest(tx)));
    let names = [name(&right), name(&changed)];
    let bad = Arc::new(AtomicBool::new(true));
    let seen = Arc::new(AtomicUsize::new(0));
    let (changing, count) = (bad.clone(), seen.clone());
    let change = move |from_miner: bool, mut message: Value| {
        if from_miner || !changing.load(Ordering::SeqCst) {
            return vec![message];
        }
        if let Some(job) = message.get_mut("job") {
            for digest in job["transactions"].as_array_mut().unwrap() {
                if *digest == names[0] {
                    *digest = names[1].clone();
                }
            }
        }
        if let Some(answer) = message.get_mut("transaction") {
            let from = answer["from"].as_u64().unwrap() as usize;
            let part = &mut answer["part"];
            let bytes: Hex<Vec<u8>> = serde_json::from_value(part["bytes"].clone()).unwrap();
            if right.get(from..from + bytes.0.len()) == Some(&bytes.0) {
                part["bytes"] = json!(Hex(&changed[from..from + bytes.0.len()]));
                count.fetch_add(1, Ordering::SeqCst);
            }
        }
        vec![message]
    };
    let at = net.proxy("miner", between(net.open, Arc::new(change)));
    std::thread::scope(|scope| {
        let asked = scope.spawn(|| work(at, [1; 32]));
        // Often enough for all parts, twice.
        until(|| seen.load(Ordering::SeqCst) >= 2 * right_parts(&block));
        assert!(!asked.is_finished());
        bad.store(false, Ordering::SeqCst);
        asked.join().unwrap().unwrap();
    });
}

fn right_parts(block: &Block) -> usize {
    block.txs.as_slice()[1].encode().len().div_ceil(65_536)
}

/// What the pool says can have commands for the terminal.
#[test]
fn a_text_from_the_way_is_harmless() {
    let net = network("text", Limits::DEFAULT);
    let change = |_: bool, mut message: Value| {
        if let Some(welcome) = message.get_mut("welcome") {
            welcome["network"] = "\u{1b}[2Jregtest\n\u{9b}".into();
        }
        if message
            .get("share")
            .is_some_and(|share| !share["result"].is_null())
        {
            let text = "\u{1b}[2Jout of date\r\n\u{202e}".to_owned() + &"x".repeat(1_000);
            message["share"]["result"] = json!({ "Err": text });
        }
        vec![message]
    };
    let at = net.proxy("miner", between(net.open, Arc::new(change)));
    let first = work(at, [1; 32]).unwrap();
    let nonce = no_block(at, [1; 32], &first);
    let error = send_share(at, &first, [1; 32], nonce)
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("[2Jout of datexxx") && error.len() < 300,
        "{error}"
    );
    assert_eq!(info(at).unwrap().network, "[2Jregtest");
    assert!(call::<bool>(at, "isremote", json!({})).unwrap());
}

/// The miner's side starts again and goes on with its copy of the log.
#[test]
fn the_copy_survives_a_new_start() {
    let net = network("again", Limits::DEFAULT);
    let at = net.proxy("miner", net.open);
    let mut miner = net.miner(at, [1; 32]);
    for _ in 0..3 {
        miner.step().unwrap();
    }
    info(at).unwrap();
    let text = log(at);
    // As after a crash: the program is gone, and the last line is not whole.
    let dir = net.place.0.join("later");
    std::fs::create_dir(&dir).unwrap();
    let half = &text[..text.len() - 10];
    std::fs::write(dir.join(COPY_NAME), half).unwrap();
    let from = Arc::new(Mutex::new(Vec::new()));
    let seen = from.clone();
    let change = move |from_miner: bool, message: Value| {
        if let Some(asked) = message.get("log").filter(|_| from_miner) {
            seen.lock().unwrap().push(asked["from"].as_u64().unwrap());
        }
        vec![message]
    };
    let at = net.proxy("later", between(net.open, Arc::new(change)));
    work(at, [1; 32]).unwrap();
    info(at).unwrap();
    assert!(log(at).starts_with(&text));
    let whole = half.rfind('\n').unwrap() as u64 + 1;
    assert_eq!(from.lock().unwrap()[0], whole);
}

/// Connections that say nothing, or too much, or the wrong thing.
#[test]
fn strangers_lose_their_places() {
    let limits = Limits {
        per_address: 5,
        hello: SECOND,
        idle: 3 * SECOND,
        payees: 2,
        ..Limits::DEFAULT
    };
    let net = network("strangers", limits);
    let ended = |line: &TcpStream| {
        until(|| hear(line).is_none());
    };
    let start = Instant::now();
    let mut lines = Vec::new();
    for bytes in [&b""[..], b"\x01", b"GET / HTTP/1.1\r\n\r\n"] {
        let mut line = TcpStream::connect(net.open).unwrap();
        line.write_all(bytes).unwrap();
        lines.push(line);
    }
    // Only the text at once: its first four bytes are a length of over a gigabyte.
    ended(&lines[2]);
    assert!(start.elapsed() < SECOND);
    ended(&lines[0]);
    assert!(start.elapsed() >= SECOND && start.elapsed() < 5 * SECOND);
    drop(lines);
    until(|| net.remote.connections() == 0);
    // Too many payees.
    let line = net.plain();
    for payee in [[1; 32], [2; 32], [2; 32], [3; 32]] {
        ask(&line, &Ask::Payee(Hex(payee)));
    }
    let start = Instant::now();
    ended(&line);
    assert!(start.elapsed() < 2 * SECOND);
    // A miner who asks nothing any more, although it still reads the jobs.
    let line = net.plain();
    let start = Instant::now();
    ended(&line);
    assert!(start.elapsed() >= 2 * SECOND && start.elapsed() < 10 * SECOND);
    // More from one address than there are places for it.
    until(|| net.remote.connections() == 0);
    let lines: Vec<_> = (0..30).map(|_| TcpStream::connect(net.open)).collect();
    std::thread::sleep(SECOND / 2);
    assert_eq!(net.remote.connections(), 5);
    drop(lines);
}

/// Who asks for much waits, and the others do not.
#[test]
fn a_greedy_connection_waits_alone() {
    let limits = Limits {
        burst: 20,
        per_10_s: 50,
        ..Limits::DEFAULT
    };
    let net = network("greedy", limits);
    let line = net.plain();
    let start = Instant::now();
    // One unit each: 20 at once, and then five a second.
    for id in 0..35 {
        ask(&line, &Ask::Ping { id });
    }
    let other = net.plain();
    let quick = Instant::now();
    ask(&other, &Ask::Ping { id: 1 });
    assert!(matches!(reply(&other), Some(Answer::Pong { id: 1, .. })));
    assert!(quick.elapsed() < SECOND);
    for number in 0..35 {
        assert!(matches!(reply(&line), Some(Answer::Pong { id, .. }) if id == number));
    }
    let time = start.elapsed();
    assert!(time >= 2 * SECOND && time < 10 * SECOND, "{time:?}");
    // The same for what has no answer, and a share costs as much as 15 of them and its answer.
    let share = Ask::Share {
        id: 7,
        job: 99_999,
        payee: Hex([1; 32]),
        nonce: Hex([1; 32]),
    };
    for (count, question) in [(35, Ask::Payee(Hex([1; 32]))), (3, share)] {
        let line = net.plain();
        let start = Instant::now();
        for _ in 0..count {
            ask(&line, &question);
        }
        ask(&line, &Ask::Ping { id: 99 });
        while !matches!(reply(&line), Some(Answer::Pong { id: 99, .. })) {}
        let time = start.elapsed();
        assert!(time >= 2 * SECOND && time < 10 * SECOND, "{time:?}");
    }
}

/// Transactions and blocks come out of one budget for all who have not worked yet, whatever the number of
/// their connections. New jobs do not wait for it.
#[test]
fn strangers_share_one_budget() {
    let limits = Limits {
        strangers_burst: 1,
        strangers_per_10_s: 1,
        ..Limits::DEFAULT
    };
    let net = network("budget", limits);
    let (one, other) = (net.plain(), net.plain());
    ask(&one, &Ask::Payee(Hex([1; 32])));
    let first = job(&one);
    let parent = Ask::Parent {
        job: first.job,
        from: 0,
    };
    ask(&one, &parent);
    assert!(matches!(
        reply(&one),
        Some(Answer::Parent { part: Some(_), .. })
    ));
    // Nothing is left for the other one, which still gets jobs.
    ask(&other, &parent);
    let start = Instant::now();
    let mut jobs = 0;
    while start.elapsed() < 4 * SECOND {
        assert!(matches!(hear(&other), Some(Answer::Job(_))));
        jobs += 1;
    }
    assert!(jobs >= 3);
    // Whoever works does not need that budget.
    let last = loop {
        let last = job(&one);
        if last.job > first.job + 3 {
            break last;
        }
    };
    let share = Ask::Share {
        id: 1,
        job: last.job,
        payee: Hex([1; 32]),
        nonce: Hex(no_block(net.open, [1; 32], &last)),
    };
    ask(&one, &share);
    assert!(matches!(
        reply(&one),
        Some(Answer::Share { result: Ok(_), .. })
    ));
    let start = Instant::now();
    for _ in 0..3 {
        ask(
            &one,
            &Ask::Parent {
                job: last.job,
                from: 0,
            },
        );
        assert!(matches!(
            reply(&one),
            Some(Answer::Parent { part: Some(_), .. })
        ));
    }
    assert!(start.elapsed() < SECOND);
}

/// Strangers can use up what the pool sends of its log, but not for a miner who works.
#[test]
fn strangers_cannot_hide_the_log() {
    let limits = Limits {
        strangers_burst: 1,
        strangers_per_10_s: 1,
        ..Limits::DEFAULT
    };
    let net = network("hide", limits);
    let line = net.plain();
    let mut answers = (0..2).map(|_| {
        ask(&line, &Ask::Log { from: 0 });
        match reply(&line) {
            Some(Answer::Log { text, .. }) => text,
            other => panic!("{other:?}"),
        }
    });
    assert!(answers.next().unwrap().starts_with("{\"pool\""));
    assert_eq!(answers.next().unwrap(), "");
    // From now on, the stranger takes everything as soon as there is something.
    std::thread::spawn(move || loop {
        ask(&line, &Ask::Log { from: 0 });
        if reply(&line).is_none() {
            return;
        }
        std::thread::sleep(SECOND / 50);
    });
    let at = net.proxy("miner", net.open);
    let mut miner = net.miner(at, [1; 32]);
    miner.step().unwrap();
    info(at).unwrap();
    miner.check_log(&log(at)).unwrap();
}

/// The pool would end the connection of a program with more payees.
#[test]
fn a_program_has_few_payees() {
    let net = network("payees", Limits::DEFAULT);
    let at = net.proxy("miner", net.open);
    for payee in 0..16 {
        work(at, [payee; 32]).unwrap();
    }
    let error = work(at, [16; 32]).unwrap_err().to_string();
    assert!(error.contains("16 payees"), "{error}");
    assert!(work(at, [15; 32]).is_ok());
}

/// Somebody who never reads does not stop the jobs of the others.
#[test]
fn a_deaf_connection_stops_nobody() {
    let net = network("deaf", Limits::DEFAULT);
    let deaf = net.plain();
    ask(&deaf, &Ask::Payee(Hex([1; 32])));
    let mut asker = deaf.try_clone().unwrap();
    std::thread::spawn(move || {
        let message = encode(&Ask::Log { from: 0 }).unwrap();
        while asker.write_all(&message).is_ok() {}
    });
    let at = net.proxy("miner", net.open);
    let mut miner = net.miner(at, [2; 32]);
    let start = Instant::now();
    for _ in 0..10 {
        miner.step().unwrap();
    }
    assert!(start.elapsed() < 20 * SECOND);
}

/// Without its own key in the log's first line, a pool cannot serve miners elsewhere. The key is secret.
#[test]
fn the_key_belongs_to_the_log() {
    let place = Place::new("key");
    let node = start_node(&place.0.join("node"));
    let dir = place.0.join("pool");
    let pool = Arc::new(Pool::open(&dir, node, RULES).unwrap());
    let file = dir.join(KEY_NAME);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let secret = std::fs::read(&file).unwrap();
    let key = PoolKey::open(&dir).unwrap();
    assert!(Remote::new(pool.clone(), key, Limits::DEFAULT).is_ok());
    let other = PoolKey::open(&place.0).unwrap();
    assert!(Remote::new(pool, other, Limits::DEFAULT).is_err());
    assert_ne!(std::fs::read(place.0.join(KEY_NAME)).unwrap(), secret);
    std::fs::write(&file, &secret[1..]).unwrap();
    assert!(PoolKey::open(&dir).is_err());
}
