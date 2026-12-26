//! The miner's side of a connection to a pool on another computer. It checks what comes, and looks like
//! a pool on this computer, so that [`crate::miner`] and [`crate::audit`] need not know the difference.
//!
//! Nobody on the way is trusted. The miner knows the pool's name ([`crate::sign`]), and with it:
//!
//! - a job counts only with the pool's signature, and its transactions must be those of its header;
//! - the log is handed on only up to a signed job, because the job fixes every line before it.

use crate::job::{Checked, Work};
use crate::journal::parse;
use crate::ledger::{Entry, HeaderRest, Ledger, LIVE_JOBS};
use crate::pool::{
    Accepted, JobParams, LogPage, LogParams, NoParams, ParentBlock, PayeeParams, PoolInfo,
    ShareParams, LOG_PAGE, NOT_READY, SHARE_REFUSED,
};
use crate::remote::{digest, Limits};
use crate::sign::Identity;
use crate::wire::{encode, receive, send, Answer, Ask, Part, SignedJob, MOST_ANSWERED, VERSION};
use core_types::codec::{
    tx_merkle_root, txid, witness_commitment_root, wtxid, BaseTx, Block, BoundedVec, Transaction,
    Wire,
};
use core_types::weight::W_MAX;
use core_types::Hash32;
use node::rules::sha3;
use node_rpc::hex::Hex;
use node_rpc::jsonrpc::{result, Params, RpcError, Service};
use serde_json::value::RawValue;
use std::collections::btree_map::Entry as Slot;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// The file with the checked part of the pool's log.
pub const COPY_NAME: &str = "pool-copy.jsonl";

/// Without a new job for this long, the connection is worth nothing. A pool makes one every few
/// seconds.
const NO_JOB: Duration = Duration::from_secs(60);

/// How long a program on this computer waits for the pool.
const WAIT: Duration = Duration::from_secs(30);

const CONNECT: Duration = Duration::from_secs(10);
const PING: Duration = Duration::from_secs(50);

/// The wait after a failed connection doubles up to the second value.
const RETRY: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(15));

/// Time until the log is asked for again.
const LOG_AGAIN: Duration = Duration::from_secs(2);

/// Questions for transactions that are on their way at the same time. Few, because the pool reads the
/// next one only after it has sent an answer.
const FETCHES: usize = 32;

/// Bytes of the log that this program keeps. `mine` and `audit` read no longer one either.
const MOST_LOG: usize = 1 << 30;

/// How often in a row the log may contradict a signed job, or itself, before it is the pool's fault and
/// not one of somebody on the way.
const CONTRADICTIONS: usize = 3;

pub struct Proxy {
    /// Host and port.
    pool: String,
    log: Hash32,
    state: Mutex<State>,
    changed: Condvar,
    /// Held while a message is sent, so that none starts inside another one.
    sending: Mutex<()>,
}

struct State {
    line: Option<Arc<TcpStream>>,
    known: Option<Known>,
    file: File,
    payees: BTreeSet<Hash32>,
    /// Jobs whose blocks are complete.
    jobs: BTreeMap<u32, (Work, Block)>,
    /// When the connection began, and when the last signed job came.
    connected: Option<Instant>,
    fresh: Option<Instant>,
    building: Option<(SignedJob, Checked)>,
    transactions: HashMap<Hash32, Vec<u8>>,
    fetches: VecDeque<Fetch>,
    next_id: u64,
    shares: BTreeMap<u64, Pending>,
    /// The pool's answers about its latest job.
    ends: BTreeMap<u64, Option<Option<u32>>>,
    /// The block before a job, while its parts come.
    parents: BTreeMap<u32, Parent>,
    log_asked: Option<Instant>,
    contradictions: usize,
}

/// A transaction on its way.
struct Fetch {
    digest: Hash32,
    job: u32,
    index: u32,
    bytes: Vec<u8>,
}

struct Pending {
    ask: (u32, Hash32, Hash32),
    result: Option<Result<Accepted, String>>,
}

#[derive(Default)]
struct Parent {
    bytes: Vec<u8>,
    done: Option<Option<ParentBlock>>,
}

/// What is known once the pool has shown the first line.
struct Known {
    network: String,
    identity: Identity,
    copy: Copy,
}

/// The pool's log, and how much of it a signed job confirms.
struct Copy {
    text: String,
    ledger: Ledger,
    /// Bytes and jobs that are confirmed.
    confirmed: (usize, usize),
    /// Where the lines of later jobs end.
    ends: BTreeMap<u32, usize>,
    /// The headers of the latest signed jobs.
    signed: BTreeMap<u32, HeaderRest>,
    /// The newest signed job of all.
    newest: Option<u32>,
}

impl Copy {
    fn new(text: &str) -> Result<Copy, String> {
        let first = text.lines().next().unwrap_or_default();
        let Ok(Entry::Pool {
            genesis_id, rules, ..
        }) = parse(first)
        else {
            return Err("the pool's log has no first line".into());
        };
        if !rules.sound() {
            return Err("the pool's rules are out of range".into());
        }
        let mut copy = Copy {
            text: String::new(),
            ledger: Ledger::new(&genesis_id.0, rules),
            confirmed: (0, 0),
            ends: BTreeMap::new(),
            signed: BTreeMap::new(),
            newest: None,
        };
        copy.add(text)?;
        copy.confirmed = (copy.text.len(), copy.ledger.jobs().len());
        copy.ends.clear();
        Ok(copy)
    }

    /// Adds whole lines.
    fn add(&mut self, text: &str) -> Result<(), String> {
        for line in text.split_inclusive('\n') {
            let entry = line.strip_suffix('\n').ok_or("a line has no end")?;
            let entry = parse(entry).map_err(|e| e.to_string())?;
            self.ledger.apply(&entry).map_err(|e| e.to_string())?;
            self.text.push_str(line);
            if matches!(entry, Entry::Job { .. }) {
                let number = u32::try_from(self.ledger.jobs().len() - 1);
                let number = number.map_err(|e| e.to_string())?;
                self.ends.insert(number, self.text.len());
            }
        }
        Ok(())
    }

    /// Compares the log with the signed jobs. Returns the lines that are confirmed now.
    fn confirm(&mut self) -> Result<&str, String> {
        let from = self.confirmed.0;
        for (number, header) in &self.signed {
            let Some(end) = self.ends.get(number) else {
                continue;
            };
            let job = self.ledger.jobs().get(*number as usize);
            if job.is_none_or(|job| job.header.encode()[32..] != header[..]) {
                return Err(format!("job {number} is not the one that the pool signed"));
            }
            self.confirmed = self.confirmed.max((*end, *number as usize + 1));
        }
        self.ends = self.ends.split_off(&(self.confirmed.1 as u32));
        Ok(&self.text[from..self.confirmed.0])
    }

    /// Forgets what is not confirmed. Somebody on the way may have changed it.
    fn take_back(&mut self) -> Result<(), String> {
        let mut copy = Copy::new(&self.text[..self.confirmed.0])?;
        copy.newest = self.newest;
        *self = copy;
        Ok(())
    }

    /// Whether every signed job is there.
    fn is_behind(&self) -> bool {
        self.newest
            .is_some_and(|newest| self.confirmed.1 <= newest as usize)
    }
}

fn wrong(reason: impl Into<String>) -> io::Error {
    io::Error::other(reason.into())
}

/// Puts the block of a job together, and checks that the header is for these transactions.
fn assemble(
    signed: &SignedJob,
    checked: &Checked,
    transactions: &HashMap<Hash32, Vec<u8>>,
) -> Option<Block> {
    let empty = BoundedVec::new(Vec::new()).ok()?;
    let coinbase = BaseTx::decode(&signed.work.coinbase.0).ok()?;
    let mut txs = vec![Transaction::new(coinbase, empty).ok()?];
    for digest in &signed.transactions {
        txs.push(Transaction::decode(transactions.get(&digest.0)?).ok()?);
    }
    let txids: Vec<_> = txs.iter().map(|tx| txid(&sha3, tx.base())).collect();
    let wtxids: Vec<_> = txs.iter().map(|tx| wtxid(&sha3, tx)).collect();
    let header = checked.header.clone();
    let fits = tx_merkle_root(&sha3, &txids).ok()? == header.tx_merkle_root
        && witness_commitment_root(&sha3, &wtxids).ok()? == header.witness_commitment_root;
    let txs = BoundedVec::new(txs).ok()?;
    fits.then_some(Block { header, txs })
}

impl Proxy {
    /// `pool` is a host and a port, and `log` the pool's name. The directory keeps the copy of the log.
    pub fn open(directory: &Path, pool: String, log: Hash32) -> io::Result<Arc<Proxy>> {
        std::fs::create_dir_all(directory)?;
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(directory.join(COPY_NAME))?;
        file.try_lock()
            .map_err(|_| wrong("another program uses this directory"))?;
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        // The last line may have been cut off by a crash.
        text.truncate(text.rfind('\n').map_or(0, |at| at + 1));
        file.set_len(text.len() as u64)?;
        let known = match text.lines().next() {
            None => None,
            Some(first) => {
                let identity = Identity::read(first, &log);
                let mut copy = Copy::new(&text).map_err(wrong)?;
                copy.newest = (copy.confirmed.1 as u32).checked_sub(1);
                Some(Known {
                    // The pool says it again before anybody needs it.
                    network: String::new(),
                    identity: identity
                        .ok_or_else(|| wrong("this directory is for another pool"))?,
                    copy,
                })
            }
        };
        Ok(Arc::new(Proxy {
            pool,
            log,
            state: Mutex::new(State {
                line: None,
                known,
                file,
                payees: BTreeSet::new(),
                jobs: BTreeMap::new(),
                connected: None,
                fresh: None,
                building: None,
                transactions: HashMap::new(),
                fetches: VecDeque::new(),
                next_id: 0,
                shares: BTreeMap::new(),
                ends: BTreeMap::new(),
                parents: BTreeMap::new(),
                log_asked: None,
                contradictions: 0,
            }),
            changed: Condvar::new(),
            sending: Mutex::new(()),
        }))
    }

    /// Keeps a connection until the program ends. Each problem is shown once.
    pub fn start(self: &Arc<Self>) -> io::Result<()> {
        let proxy = self.clone();
        std::thread::Builder::new().spawn(move || {
            let (mut wait, mut shown) = (RETRY.0, String::new());
            loop {
                let start = Instant::now();
                let Err(e) = proxy.connect();
                let problem = e.to_string();
                if problem != shown {
                    eprintln!("No connection to the pool: {problem}");
                    shown = problem;
                }
                if start.elapsed() > NO_JOB {
                    wait = RETRY.0;
                }
                // All miners lose their connections at once when a pool restarts.
                let mut random = [0; 1];
                let _ = getrandom::fill(&mut random);
                std::thread::sleep(wait.mul_f32(1.0 + f32::from(random[0]) / 256.0));
                wait = RETRY.1.min(wait * 2);
            }
        })?;
        let proxy = self.clone();
        std::thread::Builder::new().spawn(move || proxy.tick())?;
        Ok(())
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sends questions. If that fails, the connection ends, and the next one asks again.
    fn ask(&self, line: Option<Arc<TcpStream>>, asks: &[Ask]) {
        let Some(line) = line else {
            return;
        };
        let _turn = self.sending.lock().unwrap_or_else(PoisonError::into_inner);
        for ask in asks {
            let sent = encode(ask).and_then(|message| send(&line, &message));
            if sent.is_err() {
                let _ = line.shutdown(Shutdown::Both);
                return;
            }
        }
    }

    /// Asks for more of the log now and then, and ends a connection without jobs.
    fn tick(&self) {
        let mut ping = Instant::now();
        loop {
            std::thread::sleep(Duration::from_millis(500));
            let mut state = self.state();
            let line = state.line.clone();
            let mut asks = Vec::new();
            asks.extend(state.log_question());
            if ping.elapsed() > PING {
                ping = Instant::now();
                asks.push(Ask::Ping { id: state.id() });
            }
            let waits = !state.payees.is_empty();
            let last = state.fresh.max(state.connected);
            if last.is_some_and(|at| at.elapsed() > NO_JOB) && waits {
                if let Some(line) = &line {
                    let _ = line.shutdown(Shutdown::Both);
                }
            }
            drop(state);
            self.ask(line, &asks);
        }
    }

    /// One connection, until it fails.
    fn connect(&self) -> io::Result<std::convert::Infallible> {
        let mut last = wrong("the pool's host has no address");
        let mut stream = None;
        for address in self.pool.to_socket_addrs()? {
            match TcpStream::connect_timeout(&address, CONNECT) {
                Ok(open) => {
                    stream = Some(open);
                    break;
                }
                Err(e) => last = e,
            }
        }
        let line = Arc::new(stream.ok_or(last)?);
        line.set_nodelay(true)?;
        let log = Hex(self.log);
        let version = VERSION;
        send(&line, &encode(&Ask::Hello { version, log })?)?;
        let done = self.receive_all(&line);
        let _ = line.shutdown(Shutdown::Both);
        let mut state = self.state();
        state.line = None;
        state.building = None;
        state.fetches.clear();
        for parent in state.parents.values_mut() {
            parent.bytes.clear();
        }
        self.changed.notify_all();
        done
    }

    fn receive_all(&self, line: &Arc<TcpStream>) -> io::Result<std::convert::Infallible> {
        let welcome = receive(line, MOST_ANSWERED, WAIT)?;
        let Answer::Welcome {
            network,
            first_line,
        } = welcome
        else {
            return Err(wrong("the pool does not greet"));
        };
        let identity = Identity::read(&first_line, &self.log);
        let identity = identity.ok_or_else(|| wrong("somebody else than the pool answers"))?;
        let asks = {
            let mut state = self.state();
            match &mut state.known {
                Some(known) => known.network = network,
                known => {
                    let copy = Copy::new(&format!("{first_line}\n")).map_err(wrong)?;
                    *known = Some(Known {
                        network,
                        identity,
                        copy,
                    });
                    writeln!(state.file, "{first_line}")?;
                }
            }
            state.line = Some(line.clone());
            state.connected = Some(Instant::now());
            state.log_asked = None;
            self.changed.notify_all();
            state.all_questions()
        };
        self.ask(Some(line.clone()), &asks);
        loop {
            let answer = receive(line, MOST_ANSWERED, 2 * PING)?;
            let mut state = self.state();
            let asks = state.take(answer)?;
            drop(state);
            self.changed.notify_all();
            self.ask(Some(line.clone()), &asks);
        }
    }

    /// Waits until `ready` finds something.
    fn wait<T>(
        &self,
        mut state: MutexGuard<'_, State>,
        mut ready: impl FnMut(&mut State) -> Option<T>,
    ) -> Option<T> {
        let end = Instant::now() + WAIT;
        loop {
            if let Some(found) = ready(&mut state) {
                return Some(found);
            }
            let left = end.checked_duration_since(Instant::now())?;
            let waited = self.changed.wait_timeout(state, left);
            state = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// The pool as this computer knows it. Whoever asks may copy the log next, and expects every line
    /// from before the question in it. So this waits for a job that the pool makes after the question.
    fn info(&self) -> Result<PoolInfo, RpcError> {
        let mut state = self.state();
        let id = state.id();
        state.ends.insert(id, None);
        let line = state.line.clone();
        drop(state);
        self.ask(line, &[Ask::Ping { id }]);
        let ready = |state: &mut State| {
            if state.contradictions >= CONTRADICTIONS {
                return Some(Err(not_ready(
                    "the log contradicts the jobs that the pool signed, by the pool or by somebody \
                     on the way",
                )));
            }
            let end = (*state.ends.get(&id)?)?;
            let known = state.known.as_ref()?;
            let jobs = known.copy.confirmed.1;
            end.is_none_or(|end| jobs > end as usize + 1)
                .then(|| Ok(known.info()))
        };
        let info = self.wait(self.state(), ready);
        self.state().ends.remove(&id);
        let late = not_ready("the pool does not show its log up to a new job");
        info.unwrap_or(Err(late))
    }

    fn work(&self, payee: Hash32) -> Result<Work, RpcError> {
        let mut state = self.state();
        let full = state.payees.len() >= Limits::DEFAULT.payees;
        if full && !state.payees.contains(&payee) {
            return Err(not_ready("a pool takes 16 payees from one connection"));
        }
        if state.payees.insert(payee) {
            let line = state.line.clone();
            drop(state);
            self.ask(line, &[Ask::Payee(Hex(payee))]);
            state = self.state();
        }
        let ready = |state: &mut State| {
            let fresh = state.fresh?.elapsed() < NO_JOB;
            let (work, _) = state.jobs.last_key_value().filter(|_| fresh)?.1;
            Some(work.clone())
        };
        let work = self.wait(state, ready);
        work.ok_or_else(|| not_ready("there is no job from the pool"))
    }

    fn share(&self, job: u32, payee: Hash32, nonce: Hash32) -> Result<Accepted, RpcError> {
        let mut state = self.state();
        let id = state.id();
        let pending = Pending {
            ask: (job, payee, nonce),
            result: None,
        };
        let ask = pending.question(id);
        state.shares.insert(id, pending);
        let line = state.line.clone();
        drop(state);
        self.ask(line, &[ask]);
        let state = self.state();
        let done = self.wait(state, |state| state.shares.get_mut(&id)?.result.take());
        self.state().shares.remove(&id);
        match done {
            Some(Ok(accepted)) => Ok(accepted),
            Some(Err(reason)) => Err(RpcError::new(SHARE_REFUSED, reason)),
            None => Err(not_ready("the pool does not answer")),
        }
    }

    fn parent(&self, job: u32) -> Result<Option<ParentBlock>, RpcError> {
        let mut state = self.state();
        if !state.jobs.contains_key(&job) {
            return Ok(None);
        }
        if let Slot::Vacant(slot) = state.parents.entry(job) {
            slot.insert(Parent::default());
            let line = state.line.clone();
            drop(state);
            self.ask(line, &[Ask::Parent { job, from: 0 }]);
            state = self.state();
        }
        let ready = |state: &mut State| {
            let Some(parent) = state.parents.get(&job) else {
                return Some(None);
            };
            parent.done.clone()
        };
        let parent = self.wait(state, ready);
        parent.ok_or_else(|| not_ready("the pool does not answer"))
    }

    fn page(&self, from: u64) -> Result<LogPage, RpcError> {
        let state = self.state();
        let copy = state.known.as_ref().map(|known| &known.copy);
        let text = copy.map_or("", |copy| &copy.text[..copy.confirmed.0]);
        let rest = usize::try_from(from).ok().and_then(|from| text.get(from..));
        let rest = rest.unwrap_or_default();
        let mut end = rest.len().min(LOG_PAGE as usize);
        // The log is ASCII, but nothing here depends on it.
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        let page = &rest[..end];
        let page = &page[..page.rfind('\n').map_or(0, |at| at + 1)];
        Ok(LogPage {
            text: page.to_owned(),
            next: from + page.len() as u64,
        })
    }
}

fn not_ready(reason: &'static str) -> RpcError {
    RpcError::new(NOT_READY, reason)
}

impl Pending {
    fn question(&self, id: u64) -> Ask {
        let (job, payee, nonce) = self.ask;
        Ask::Share {
            id,
            job,
            payee: Hex(payee),
            nonce: Hex(nonce),
        }
    }
}

impl Known {
    fn info(&self) -> PoolInfo {
        let ledger = &self.copy.ledger;
        PoolInfo {
            network: self.network.clone(),
            genesis_id: Hex(*ledger.genesis_id()),
            rules: ledger.rules,
            miners: ledger.miners().len(),
            shares: ledger.book().shares(),
            blocks_found: ledger.book().found().len(),
            log_length: self.copy.confirmed.0 as u64,
        }
    }
}

impl State {
    fn id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// What a new connection has to ask again. The pool counts a share only once.
    fn all_questions(&mut self) -> Vec<Ask> {
        let mut asks: Vec<Ask> = self.payees.iter().map(|p| Ask::Payee(Hex(*p))).collect();
        let open = self
            .shares
            .iter()
            .filter(|(_, share)| share.result.is_none());
        asks.extend(open.map(|(id, share)| share.question(*id)));
        let open = self.ends.iter().filter(|(_, end)| end.is_none());
        asks.extend(open.map(|(id, _)| Ask::Ping { id: *id }));
        self.parents.retain(|_, parent| parent.done.is_some());
        asks.extend(self.log_question());
        asks
    }

    fn log_question(&mut self) -> Option<Ask> {
        let copy = &self.known.as_ref()?.copy;
        let waits = self.log_asked.is_some_and(|at| at.elapsed() < LOG_AGAIN);
        if waits || self.line.is_none() || !copy.is_behind() {
            return None;
        }
        self.log_asked = Some(Instant::now());
        let from = copy.text.len() as u64;
        Some(Ask::Log { from })
    }

    /// Takes what the pool sent, and returns what to ask next. After an error the connection ends.
    fn take(&mut self, answer: Answer) -> io::Result<Vec<Ask>> {
        match answer {
            Answer::Welcome { .. } => Err(wrong("the pool greets twice")),
            Answer::Pong { id, latest } => {
                if let Some(end) = self.ends.get_mut(&id) {
                    *end = Some(latest);
                }
                Ok(Vec::new())
            }
            Answer::Job(signed) => self.take_job(signed),
            Answer::Transaction {
                job,
                index,
                from,
                part,
            } => self.take_transaction((job, index, from), part),
            Answer::Share { id, result } => {
                if let Some(share) = self.shares.get_mut(&id) {
                    share.result = Some(result);
                }
                Ok(Vec::new())
            }
            Answer::Parent {
                job,
                from,
                part,
                was,
            } => {
                let Some(parent) = self.parents.get_mut(&job) else {
                    return Ok(Vec::new());
                };
                let Some(part) = part else {
                    parent.done = Some(None);
                    return Ok(Vec::new());
                };
                if !add_part(&mut parent.bytes, from, &part)? {
                    let from = parent.bytes.len() as u32;
                    return Ok(vec![Ask::Parent { job, from }]);
                }
                parent.done = Some(Some(ParentBlock {
                    block: Hex(std::mem::take(&mut parent.bytes)),
                    job: was,
                }));
                Ok(Vec::new())
            }
            Answer::Log { from, text } => self.take_log(from, &text),
        }
    }

    fn take_job(&mut self, signed: SignedJob) -> io::Result<Vec<Ask>> {
        let known = self.known.as_mut();
        let known = known.ok_or_else(|| wrong("a job before the name"))?;
        let (job, header) = (signed.work.job, signed.work.header.0);
        if !known.identity.signed(job, &header, &signed.signature.0) {
            return Err(wrong("somebody has changed a job"));
        }
        let copy = &mut known.copy;
        // After a new connection, the pool sends its latest job again. An older one can only come from
        // somebody on the way.
        if copy.newest.is_some_and(|newest| job < newest) {
            return Ok(Vec::new());
        }
        let checked = signed.work.check().map_err(wrong)?;
        let count = signed.transactions.len() as u64 + 1;
        if checked.mark.log != known.identity.log || signed.work.transactions != count {
            return Err(wrong("the pool signed a job that makes no sense"));
        }
        if copy.newest != Some(job) || self.fresh.is_none() {
            self.fresh = Some(Instant::now());
        }
        copy.newest = Some(job);
        copy.signed.insert(job, header);
        while copy.signed.len() > LIVE_JOBS {
            copy.signed.pop_first();
        }
        let mut asks = Vec::new();
        if !self.jobs.contains_key(&job) {
            self.building = Some((signed, checked));
            asks = self.build()?;
        }
        asks.extend(self.confirm()?);
        self.log_asked = None;
        asks.extend(self.log_question());
        Ok(asks)
    }

    /// Asks for transactions that are missing, or finishes the block.
    fn build(&mut self) -> io::Result<Vec<Ask>> {
        let Some((signed, checked)) = &self.building else {
            return Ok(Vec::new());
        };
        let mut asks = Vec::new();
        let mut complete = true;
        for (index, digest) in signed.transactions.iter().enumerate() {
            if self.transactions.contains_key(&digest.0) {
                continue;
            }
            complete = false;
            let comes = self.fetches.iter().any(|fetch| fetch.digest == digest.0);
            if comes || self.fetches.len() >= FETCHES {
                continue;
            }
            let (job, index) = (signed.work.job, index as u32);
            asks.push(Ask::Transaction {
                job,
                index,
                from: 0,
            });
            self.fetches.push_back(Fetch {
                digest: digest.0,
                job,
                index,
                bytes: Vec::new(),
            });
        }
        if !complete {
            return Ok(asks);
        }
        let block = assemble(signed, checked, &self.transactions);
        let block = block.ok_or_else(|| {
            self.transactions.clear();
            wrong("somebody has changed the transactions of a job")
        })?;
        let used: BTreeSet<_> = signed.transactions.iter().map(|d| d.0).collect();
        self.transactions.retain(|digest, _| used.contains(digest));
        let parent = block.header.prev_hash;
        self.jobs
            .retain(|_, (_, other)| other.header.prev_hash == parent);
        self.jobs
            .insert(signed.work.job, (signed.work.clone(), block));
        while self.jobs.len() > LIVE_JOBS {
            self.jobs.pop_first();
        }
        let jobs = &self.jobs;
        self.parents.retain(|job, _| jobs.contains_key(job));
        self.building = None;
        Ok(Vec::new())
    }

    fn take_transaction(
        &mut self,
        (job, index, from): (u32, u32, u32),
        part: Option<Part>,
    ) -> io::Result<Vec<Ask>> {
        // The answers come in the order of the questions.
        let Some(mut fetch) = self.fetches.pop_front() else {
            return Err(wrong("a transaction that nobody asked for"));
        };
        if (fetch.job, fetch.index) != (job, index) {
            return Err(wrong("another transaction than the one asked for"));
        }
        let Some(part) = part else {
            // The job is old. A newer one is here or comes soon.
            let current = self.building.as_ref();
            if current.is_some_and(|(signed, _)| signed.work.job == job) {
                self.building = None;
            }
            return self.build();
        };
        if !add_part(&mut fetch.bytes, from, &part)? {
            let from = fetch.bytes.len() as u32;
            self.fetches.push_back(fetch);
            return Ok(vec![Ask::Transaction { job, index, from }]);
        }
        if digest(&fetch.bytes) != fetch.digest {
            return Err(wrong("somebody has changed a transaction"));
        }
        let held: usize = self.transactions.values().map(Vec::len).sum();
        if held + fetch.bytes.len() > 2 * W_MAX as usize {
            self.transactions.clear();
        }
        self.transactions.insert(fetch.digest, fetch.bytes);
        self.build()
    }

    fn take_log(&mut self, from: u64, text: &str) -> io::Result<Vec<Ask>> {
        let known = self.known.as_mut();
        let copy = &mut known.ok_or_else(|| wrong("a log before the name"))?.copy;
        if from != copy.text.len() as u64 || text.is_empty() {
            return Ok(Vec::new());
        }
        if copy.text.len() + text.len() > MOST_LOG {
            return Err(wrong("the pool's log is too long"));
        }
        if let Err(e) = copy.add(text) {
            return Err(self.contradiction(&e));
        }
        self.confirm()?;
        self.log_asked = None;
        Ok(self.log_question().into_iter().collect())
    }

    fn confirm(&mut self) -> io::Result<Vec<Ask>> {
        let Some(known) = &mut self.known else {
            return Ok(Vec::new());
        };
        match known.copy.confirm() {
            Ok("") => {}
            Ok(new) => {
                self.file.write_all(new.as_bytes())?;
                self.contradictions = 0;
            }
            Err(e) => return Err(self.contradiction(&e)),
        }
        Ok(Vec::new())
    }

    fn contradiction(&mut self, reason: &str) -> io::Error {
        self.contradictions += 1;
        let back = self.known.as_mut().map(|known| known.copy.take_back());
        match back {
            Some(Err(e)) => wrong(e),
            _ => wrong(format!("the log is not the pool's: {reason}")),
        }
    }
}

/// Adds a part that must follow the ones before. Returns whether all are there.
fn add_part(bytes: &mut Vec<u8>, from: u32, part: &Part) -> io::Result<bool> {
    let end = bytes.len() + part.bytes.0.len();
    let fits = from as usize == bytes.len() && end <= part.of as usize;
    if !fits || u64::from(part.of) > W_MAX || part.bytes.0.is_empty() {
        return Err(wrong("a part does not fit"));
    }
    bytes.extend(&part.bytes.0);
    Ok(end == part.of as usize)
}

impl Service for Proxy {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        match method {
            "getpoolinfo" => {
                let NoParams {} = params.read()?;
                result(&self.info()?)
            }
            "getwork" => {
                let params: PayeeParams = params.read()?;
                result(&self.work(params.locking_digest.0)?)
            }
            "submitshare" => {
                let share: ShareParams = params.read()?;
                result(&self.share(share.job, share.locking_digest.0, share.nonce.0)?)
            }
            "getworkblock" => {
                let params: JobParams = params.read()?;
                let state = self.state();
                let block = state.jobs.get(&params.job);
                result(&block.map(|(_, block)| Hex(block.encode())))
            }
            "getparentblock" => {
                let params: JobParams = params.read()?;
                result(&self.parent(params.job)?)
            }
            "getlog" => {
                let params: LogParams = params.read()?;
                result(&self.page(params.from)?)
            }
            _ => Err(RpcError::new(
                RpcError::UNKNOWN_METHOD,
                "there is no such method for a pool on another computer",
            )),
        }
    }
}
