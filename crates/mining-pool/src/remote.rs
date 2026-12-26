//! The pool's side of the connections from other computers. Whoever connects can do no more than what
//! [`Ask`] says, and has a share of the pool's time and line that ends.
//!
//! Every limit here is in `docs/mining-pool-remote.md` §4.

use crate::ledger::{Fault, LIVE_JOBS};
use crate::pool::{Pool, PoolError};
use crate::sign::PoolKey;
use crate::wire::{
    encode, receive, send, Answer, Ask, Part, SignedJob, MOST_ANSWERED, MOST_ASKED, PART, VERSION,
};
use core_types::codec::Wire;
use core_types::Hash32;
use node::p2p::budget::{Bucket, Ledger, Payer};
use node::p2p::peers::{most_served, Newcomer, PeerId};
use node::rules::sha3;
use node_rpc::hex::Hex;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How much the pool does for other computers.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Connections at the same time, and those from one address.
    pub places: usize,
    pub per_address: usize,
    /// Time for the first message.
    pub hello: Duration,
    /// Time without any message.
    pub idle: Duration,
    /// How long a counted share keeps a place.
    pub earned: Duration,
    /// Payees of one connection.
    pub payees: usize,
    /// Refused shares of one connection that no honest miner sends.
    pub wrong: usize,
    /// Answers in units of 1,024 bytes, or part of it: for one connection at once and in 10 s, and
    /// transactions, blocks and the log for all together who have no counted share.
    pub burst: u64,
    pub per_10_s: u64,
    pub strangers_burst: u64,
    pub strangers_per_10_s: u64,
}

impl Limits {
    pub const DEFAULT: Limits = Limits {
        // Many systems allow a program 1,024 open files, and the pool needs some for its node and log.
        places: 500,
        per_address: 16,
        hello: Duration::from_secs(10),
        idle: Duration::from_secs(150),
        earned: Duration::from_secs(3_600),
        payees: 16,
        wrong: 20,
        burst: 10_240,
        per_10_s: 5_120,
        strangers_burst: 65_536,
        strangers_per_10_s: 40_960,
    };
}

/// How often the pool looks for a new job to sign.
const LOOK: Duration = Duration::from_millis(100);

/// What a share costs of a connection's budget, besides the answer.
const SHARE_COST: u64 = 15;

/// Addresses whose counted shares the pool remembers.
const MOST_WORKED: usize = 10_000;

/// Stack of a connection's threads.
const STACK: usize = 256 * 1_024;

struct Place {
    stream: Arc<TcpStream>,
    from: Payer,
    newcomer: Newcomer,
    /// When the last share counted.
    earned: Option<Duration>,
    /// The same for an earlier connection from its address. Only one place at a time has it.
    inherited: Option<Duration>,
}

impl Place {
    /// Whether it cannot be taken away.
    fn is_kept(&self, limits: &Limits, now: Duration) -> bool {
        let last = self.earned.max(self.inherited);
        last.is_some_and(|at| now.saturating_sub(at) <= limits.earned)
    }
}

#[derive(Default)]
struct Places {
    next: u64,
    open: BTreeMap<u64, Place>,
    /// When a share from an address counted last.
    worked: BTreeMap<Payer, Duration>,
    /// Who came lately. The budgets in it are for nodes and stay unused.
    came: Ledger,
}

impl Places {
    fn admit(
        &mut self,
        limits: &Limits,
        stream: &Arc<TcpStream>,
        ip: IpAddr,
        now: Duration,
    ) -> Option<u64> {
        let from = Payer::of(ip);
        let same = || self.open.values().filter(|place| place.from == from);
        // After a broken connection, a miner is not as anybody else who comes.
        let worked = self.worked.get(&from).copied();
        let worked = worked.filter(|at| now.saturating_sub(*at) <= limits.earned);
        let inherited = worked.filter(|_| !same().any(|place| place.is_kept(limits, now)));
        // If its address has no place left, one of the same address goes. Many people can share one.
        let full = same().count() >= limits.per_address;
        let id = self.next;
        self.next += 1;
        let newcomer = Newcomer {
            id: PeerId(id),
            crowding: self.came.crowding(ip, now),
            arrived: now,
        };
        if full || self.open.len() >= limits.places {
            let others = self
                .open
                .values()
                .filter(|place| (!full || place.from == from) && !place.is_kept(limits, now));
            let others = others.map(|place| place.newcomer);
            let itself = inherited.is_none().then_some(newcomer);
            let goes = most_served(others.chain(itself), now)?.0;
            if goes == id {
                return None;
            }
            // Its thread ends by itself. The place is free now, but the thread frees the count.
            if let Some(place) = self.open.remove(&goes) {
                let _ = place.stream.shutdown(Shutdown::Both);
            }
        }
        self.came.connect(ip, now);
        let place = Place {
            stream: stream.clone(),
            from,
            newcomer,
            earned: None,
            inherited,
        };
        self.open.insert(id, place);
        Some(id)
    }

    /// A share of this connection counted.
    fn earn(&mut self, limits: &Limits, id: u64, now: Duration) {
        let Some(place) = self.open.get_mut(&id) else {
            return;
        };
        place.earned = Some(now);
        self.worked.insert(place.from, now);
        if self.worked.len() > MOST_WORKED {
            self.worked
                .retain(|_, at| now.saturating_sub(*at) <= limits.earned);
        }
        if self.worked.len() > MOST_WORKED {
            let oldest = self.worked.iter().min_by_key(|(_, at)| **at);
            if let Some(oldest) = oldest.map(|(from, _)| *from) {
                self.worked.remove(&oldest);
            }
        }
    }
}

#[derive(Default)]
struct Latest {
    number: u64,
    message: Option<Arc<[u8]>>,
    /// The encoded transactions of the latest jobs, without the coinbase.
    transactions: BTreeMap<u32, Arc<[Vec<u8>]>>,
}

/// The block before the current jobs, so that the node is asked for it only once.
#[derive(Default)]
struct Parent {
    id: Hash32,
    block: Vec<u8>,
}

pub struct Remote {
    pool: Arc<Pool>,
    key: PoolKey,
    log: Hash32,
    welcome: Arc<[u8]>,
    limits: Limits,
    start: Instant,
    places: Mutex<Places>,
    latest: Mutex<Latest>,
    parent: Mutex<Parent>,
    changed: Condvar,
    /// For all connections without a counted share.
    strangers: Mutex<Bucket>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Remote {
    /// `key` must be the one in the first line of the pool's log.
    pub fn new(pool: Arc<Pool>, key: PoolKey, limits: Limits) -> Result<Arc<Remote>, PoolError> {
        let (log, named) = pool.name()?;
        if named != Some(key.public()) {
            return Err(PoolError::Other(
                "the pool's log has another key or none, so miners elsewhere cannot check its jobs",
            ));
        }
        let welcome = encode(&Answer::Welcome {
            network: pool.network().to_owned(),
            first_line: pool.first_line()?,
        })?;
        Ok(Arc::new(Remote {
            pool,
            key,
            log,
            welcome,
            limits,
            start: Instant::now(),
            places: Mutex::default(),
            latest: Mutex::default(),
            parent: Mutex::default(),
            changed: Condvar::new(),
            strangers: Mutex::new(Bucket::new(
                limits.strangers_burst,
                limits.strangers_per_10_s,
                Duration::ZERO,
            )),
        }))
    }

    /// The name that miners need to connect.
    pub fn log(&self) -> &Hash32 {
        &self.log
    }

    /// Accepts connections and signs jobs until the program ends.
    pub fn serve(self: &Arc<Self>, listener: TcpListener) -> io::Result<()> {
        let signer = self.clone();
        std::thread::Builder::new().spawn(move || signer.sign_jobs())?;
        let remote = self.clone();
        std::thread::Builder::new().spawn(move || loop {
            match listener.accept() {
                Ok((stream, from)) => remote.admit(stream, from),
                // Too many open files, for example. Do not spin until one is free.
                Err(_) => std::thread::sleep(LOOK),
            }
        })?;
        Ok(())
    }

    fn now(&self) -> Duration {
        self.start.elapsed()
    }

    fn sign_jobs(&self) {
        let mut last = None;
        loop {
            match self.pool.newer(last) {
                Ok(Some((block, work))) => {
                    last = Some(work.job);
                    let signature = self.key.sign(&self.log, work.job, &work.header.0);
                    let (job, txs) = (work.job, block.txs.as_slice().iter().skip(1));
                    let txs: Arc<[Vec<u8>]> = txs.map(Wire::encode).collect();
                    let transactions = txs.iter().map(|tx| Hex(digest(tx))).collect();
                    let message = signature.map(|signature| {
                        encode(&Answer::Job(SignedJob {
                            work,
                            transactions,
                            signature: Hex(signature),
                        }))
                    });
                    match message {
                        Some(Ok(message)) if message.len() <= MOST_ANSWERED => {
                            let mut latest = lock(&self.latest);
                            latest.number += 1;
                            latest.message = Some(message);
                            latest.transactions.insert(job, txs);
                            while latest.transactions.len() > LIVE_JOBS {
                                latest.transactions.pop_first();
                            }
                            self.changed.notify_all();
                        }
                        _ => eprintln!("A job could not be signed for miners on other computers."),
                    }
                }
                _ => std::thread::sleep(LOOK),
            }
        }
    }

    /// Gives a new connection a place. If there is none, the one goes that has done no work lately and
    /// comes from where most came from ([`most_served`]), which can be the new one.
    fn admit(self: &Arc<Self>, stream: TcpStream, from: SocketAddr) {
        let stream = Arc::new(stream);
        let id = lock(&self.places).admit(&self.limits, &stream, from.ip(), self.now());
        let Some(id) = id else {
            let _ = stream.shutdown(Shutdown::Both);
            return;
        };
        let seat = Seat {
            remote: self.clone(),
            id,
            ip: from.ip(),
            stream,
            payees: BTreeSet::new(),
        };
        // If no thread can start, the closure is dropped, which frees the place.
        let thread = std::thread::Builder::new().stack_size(STACK);
        let _ = thread.spawn(move || {
            let _ = seat.answer();
        });
    }

    fn parent(&self, job: u32, from: u32) -> Result<Option<Part>, PoolError> {
        let Some(id) = self.pool.parent_of(job)? else {
            return Ok(None);
        };
        let mut parent = lock(&self.parent);
        if parent.id != id {
            let Some(block) = self.pool.parent_block(job)? else {
                return Ok(None);
            };
            *parent = Parent {
                id,
                block: block.block.0,
            };
        }
        Ok(Part::cut(&parent.block, from))
    }

    /// Connections that have a place now.
    pub fn connections(&self) -> usize {
        lock(&self.places).open.len()
    }
}

/// The digest by which a miner knows that it has a transaction. Only a name: the header decides.
pub fn digest(transaction: &[u8]) -> Hash32 {
    sha3(crate::share::TAG_TRANSACTION, transaction)
}

/// One connection that has a place.
struct Seat {
    remote: Arc<Remote>,
    id: u64,
    ip: IpAddr,
    stream: Arc<TcpStream>,
    payees: BTreeSet<Hash32>,
}

impl Drop for Seat {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
        for payee in &self.payees {
            let _ = self.remote.pool.leave(payee);
        }
        let mut places = lock(&self.remote.places);
        places.open.remove(&self.id);
        places.came.disconnect(self.ip, self.remote.now());
        drop(places);
        // The thread that sends jobs may wait for the next one. Under the lock, so that it cannot miss
        // this between its look and its wait.
        let _latest = lock(&self.remote.latest);
        self.remote.changed.notify_all();
    }
}

impl Seat {
    fn has_place(&self) -> bool {
        lock(&self.remote.places).open.contains_key(&self.id)
    }

    fn answer(mut self) -> io::Result<()> {
        let (remote, limits) = (&self.remote.clone(), self.remote.limits);
        self.stream.set_nodelay(true)?;
        let hello = receive(&self.stream, MOST_ASKED, limits.hello)?;
        if !matches!(hello, Ask::Hello { version: VERSION, log } if log.0 == remote.log) {
            return Ok(());
        }
        // Two threads send. A message must not start inside another one.
        let sending = Arc::new(Mutex::new(()));
        send(&self.stream, &remote.welcome)?;
        let jobs = Jobs {
            remote: remote.clone(),
            id: self.id,
            stream: self.stream.clone(),
            sending: sending.clone(),
        };
        let thread = std::thread::Builder::new().stack_size(STACK);
        thread.spawn(move || jobs.send_all())?;

        let mut budget = Bucket::new(limits.burst, limits.per_10_s, remote.now());
        let mut wrong = 0;
        while self.has_place() {
            // Whoever asks for too much waits, and with it only its own next questions.
            let now = remote.now();
            std::thread::sleep(budget.open_at(now).saturating_sub(now));
            let ask = receive(&self.stream, MOST_ASKED, limits.idle)?;
            // Also for a question that has no answer.
            budget.charge(1, remote.now());
            let answer = match ask {
                Ask::Hello { .. } => return Ok(()),
                Ask::Payee(payee) => {
                    if self.payees.contains(&payee.0) {
                        continue;
                    }
                    if self.payees.len() >= limits.payees {
                        return Ok(());
                    }
                    self.payees.insert(payee.0);
                    // Without a job, this makes the first one.
                    let _ = remote.pool.expect(&payee.0);
                    continue;
                }
                Ask::Share {
                    id,
                    job,
                    payee,
                    nonce,
                } => {
                    let result = remote.pool.submit(job, &payee.0, &nonce.0);
                    match &result {
                        Ok((_, true)) => {
                            lock(&remote.places).earn(&limits, self.id, remote.now());
                        }
                        Err(e) if e.message == Fault::Stale.to_string() => {}
                        // The log is public, so anybody can send its shares again.
                        _ => wrong += 1,
                    }
                    budget.charge(SHARE_COST, remote.now());
                    let result = result.map(|(accepted, _)| accepted);
                    let result = result.map_err(|e| e.message.into_owned());
                    Answer::Share { id, result }
                }
                Ask::Transaction { job, index, from } => {
                    let whole = lock(&remote.latest).transactions.get(&job).cloned();
                    let whole = whole.as_ref().and_then(|txs| txs.get(index as usize));
                    let part = whole.and_then(|whole| Part::cut(whole, from));
                    self.wait_for_turn(part.as_ref());
                    Answer::Transaction {
                        job,
                        index,
                        from,
                        part,
                    }
                }
                Ask::Parent { job, from } => {
                    let part = remote.parent(job, from).map_err(other)?;
                    self.wait_for_turn(part.as_ref());
                    Answer::Parent { job, from, part }
                }
                Ask::Log { from } => {
                    // Not after the text: the log can grow, and it would look as if it ended there.
                    let length = remote.pool.info().map_err(other)?.log_length;
                    let text = self.log(from)?;
                    Answer::Log { from, text, length }
                }
                Ask::Ping { id } => Answer::Pong {
                    id,
                    latest: remote.pool.latest_number().map_err(other)?,
                },
            };
            let message = encode(&answer)?;
            budget.charge(units(message.len()) - 1, remote.now());
            let _turn = lock(&sending);
            send(&self.stream, &message)?;
            if wrong > limits.wrong {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Whether a share of this connection counted lately.
    fn works(&self) -> bool {
        let (now, most) = (self.remote.now(), self.remote.limits.earned);
        let places = lock(&self.remote.places);
        let earned = places.open.get(&self.id).and_then(|place| place.earned);
        earned.is_some_and(|at| now.saturating_sub(at) <= most)
    }

    /// Strangers cannot use up the pool's line, not even with many connections.
    fn wait_for_turn(&self, part: Option<&Part>) {
        let Some(part) = part.filter(|_| !self.works()) else {
            return;
        };
        while self.has_place() {
            let now = self.remote.now();
            let mut strangers = lock(&self.remote.strangers);
            let open = strangers.open_at(now);
            if open == now {
                // Two digits for each byte.
                strangers.charge(units(2 * part.bytes.0.len()), now);
                return;
            }
            drop(strangers);
            std::thread::sleep((open - now).min(LOOK));
        }
    }

    fn log(&self, from: u64) -> io::Result<String> {
        let (now, works) = (self.remote.now(), self.works());
        // It does not wait, because a first share may come next.
        if !works && !lock(&self.remote.strangers).is_open(now) {
            return Ok(String::new());
        }
        let page = self.remote.pool.log(from, 2 * PART as u64).map_err(other)?;
        if !works {
            lock(&self.remote.strangers).charge(units(page.text.len()), now);
        }
        Ok(page.text)
    }
}

fn units(bytes: usize) -> u64 {
    bytes.div_ceil(1_024) as u64
}

fn other(e: PoolError) -> io::Error {
    io::Error::other(e.to_string())
}

/// Sends each new job to one connection. A slow one misses those that a newer one has replaced.
struct Jobs {
    remote: Arc<Remote>,
    id: u64,
    stream: Arc<TcpStream>,
    sending: Arc<Mutex<()>>,
}

impl Jobs {
    fn send_all(self) {
        let mut sent = 0;
        while let Some((number, message)) = self.next(sent) {
            sent = number;
            let _turn = lock(&self.sending);
            if send(&self.stream, &message).is_err() {
                let _ = self.stream.shutdown(Shutdown::Both);
                return;
            }
        }
    }

    fn next(&self, sent: u64) -> Option<(u64, Arc<[u8]>)> {
        let mut latest = lock(&self.remote.latest);
        loop {
            // The place is freed before this lock is taken to wake this thread.
            if !lock(&self.remote.places).open.contains_key(&self.id) {
                return None;
            }
            if let Some(message) = latest.message.as_ref().filter(|_| latest.number > sent) {
                return Some((latest.number, message.clone()));
            }
            let waited = self.remote.changed.wait(latest);
            latest = waited.unwrap_or_else(PoisonError::into_inner);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        places: 8,
        per_address: 3,
        ..Limits::DEFAULT
    };

    fn at(seconds: u64) -> Duration {
        Duration::from_secs(seconds)
    }

    fn come(places: &mut Places, stream: &Arc<TcpStream>, ip: &str, now: u64) -> Option<u64> {
        places.admit(&LIMITS, stream, ip.parse().unwrap(), at(now))
    }

    /// One place of a flood is worth nothing against somebody who works.
    #[test]
    fn a_flood_does_not_push_miners_out() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let stream = Arc::new(stream);
        let mut places = Places::default();
        let miner = come(&mut places, &stream, "203.0.113.1", 0).unwrap();
        places.open.get_mut(&miner).unwrap().earned = Some(at(3_000));
        // Three connections from one address, and no more.
        for _ in 0..4 {
            come(&mut places, &stream, "198.51.100.1", 4_000);
        }
        assert_eq!(places.open.len(), 4);
        // One site with many addresses, again and again.
        for second in 4_000..5_000 {
            let ip = format!("198.51.100.{}", 2 + second % 250);
            come(&mut places, &stream, &ip, second);
            assert!(places.open.len() <= LIMITS.places);
            assert!(places.open.contains_key(&miner));
        }
        // Someone new from elsewhere gets a place, and has time to work for it.
        let new = come(&mut places, &stream, "192.0.2.1", 5_000).unwrap();
        for second in 5_000..5_120 {
            let ip = format!("198.51.100.{}", 2 + second % 250);
            come(&mut places, &stream, &ip, second);
            assert!(places.open.contains_key(&new));
        }
        // If all have worked, nobody goes.
        for place in places.open.values_mut() {
            place.earned = Some(at(5_000));
        }
        assert_eq!(come(&mut places, &stream, "192.0.2.2", 5_200), None);
        // After an hour without a share, one can go again.
        assert!(come(&mut places, &stream, "192.0.2.3", 8_601).is_some());
    }

    /// After a broken connection, a miner is not a stranger. But only one place is kept for its address,
    /// which others may share.
    #[test]
    fn a_miner_finds_its_place_again() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let stream = Arc::new(stream);
        let mut places = Places::default();
        let first = come(&mut places, &stream, "203.0.113.1", 0).unwrap();
        places.earn(&LIMITS, first, at(10));
        places.open.remove(&first);
        let flood = |places: &mut Places, from: u64| {
            for n in from..from + 1_000 {
                let ip = format!("{}.{}.7.7", 1 + n % 99, n % 256);
                come(places, &stream, &ip, n);
            }
        };
        flood(&mut places, 20);
        assert_eq!(places.open.len(), LIMITS.places);
        // Also if its line is so bad that it has come more often than all others.
        for n in 0..20 {
            let id = come(&mut places, &stream, "203.0.113.1", 1_020).unwrap();
            places.open.remove(&id);
            come(&mut places, &stream, &format!("{}.9.9.9", 100 + n), 1_020);
        }
        let again = come(&mut places, &stream, "203.0.113.1", 1_020).unwrap();
        let second = come(&mut places, &stream, "203.0.113.1", 1_020);
        flood(&mut places, 1_021);
        assert!(places.open.contains_key(&again));
        assert!(second.is_none_or(|second| !places.open.contains_key(&second)));
        // Not for ever without work.
        flood(&mut places, 3_700);
        assert!(!places.open.contains_key(&again));
    }

    /// Silent connections cannot keep the others out who share their address.
    #[test]
    fn a_shared_address_stays_open() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let stream = Arc::new(stream);
        let mut places = Places::default();
        for _ in 0..LIMITS.per_address {
            come(&mut places, &stream, "203.0.113.1", 0).unwrap();
        }
        let elsewhere = [0; 3].map(|_| come(&mut places, &stream, "192.0.2.1", 0).unwrap());
        let miner = come(&mut places, &stream, "203.0.113.1", 60).unwrap();
        assert_eq!(places.open.len(), 2 * LIMITS.per_address);
        assert!(elsewhere.iter().all(|id| places.open.contains_key(id)));
        // Those who work there keep their places.
        places.earn(&LIMITS, miner, at(70));
        for second in 100..200 {
            come(&mut places, &stream, "203.0.113.1", second);
        }
        assert!(places.open.contains_key(&miner));
        assert_eq!(places.open.len(), 2 * LIMITS.per_address);
    }

    #[test]
    fn few_addresses_are_remembered() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let stream = Arc::new(stream);
        let mut places = Places::default();
        for n in 0..MOST_WORKED as u64 + 50 {
            let ip = format!("10.{}.{}.1", n / 256, n % 256);
            let id = come(&mut places, &stream, &ip, n / 100).unwrap();
            places.earn(&LIMITS, id, at(n / 100));
            places.open.remove(&id);
        }
        assert_eq!(places.worked.len(), MOST_WORKED);
        let first = Payer::of("10.0.0.1".parse().unwrap());
        assert!(!places.worked.contains_key(&first));
    }
}
