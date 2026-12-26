//! The miner's side of a connection to a pool on another computer. It checks what comes, and looks like
//! a pool on this computer, so that [`crate::miner`] and [`crate::audit`] need not know the difference.
//!
//! Nobody on the way is trusted. The miner knows the pool's name ([`crate::sign`]), and with it:
//!
//! - a job counts only with the pool's signature, and its transactions must be those of its header;
//! - the log is handed on only up to a signed job, because the job fixes every byte before it;
//! - what the pool says beside that is compared with the log, as far as anybody relies on it.

use crate::job::{Checked, Work};
use crate::journal::parse;
use crate::ledger::{line_head, Entry, HeaderRest, Ledger, LIVE_JOBS};
use crate::pool::{
    Accepted, JobParams, LogPage, LogParams, NoParams, ParentBlock, PayeeParams, PoolInfo,
    ShareParams, LOG_PAGE, NOT_READY, SHARE_REFUSED,
};
use crate::remote::{digest, Limits};
use crate::share::nonce;
use crate::sign::Identity;
use crate::wire::{encode, receive, send, Answer, Ask, Part, SignedJob, MOST_ANSWERED, VERSION};
use core_types::codec::{
    block_id, pow_context, tx_merkle_root, txid, witness_commitment_root, wtxid, BaseTx, Block,
    BlockHeader, BoundedVec, Transaction, Wire,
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

/// After so many more jobs, a share that the pool has counted must be in the log. It is much less, but
/// some jobs can be made while the answer is on its way.
const JOBS_LATER: u32 = 4;

/// Characters of a text from the pool that nobody has signed.
const MOST_TEXT: usize = 200;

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
    /// Shares that seemed to count, but the pool refused them when they came again.
    lost: usize,
    /// Why the pool itself, and nobody else, is at fault.
    fault: Option<String>,
}

/// A transaction on its way.
struct Fetch {
    digest: Hash32,
    job: u32,
    index: u32,
    bytes: Vec<u8>,
}

/// Job, payee and nonce of a share.
type Sent = (u32, Hash32, Hash32);

/// A share. It stays until the log has it, because an answer proves nothing.
struct Pending {
    ask: Sent,
    /// For the program that waits for it.
    result: Option<Result<Accepted, String>>,
    /// The connection has ended since it was sent, so the pool may know it already.
    broke: bool,
    /// Such a share was refused. The log must first reach this job, once the pool has said which one is
    /// its latest.
    refused: Option<(String, Option<u32>)>,
    /// The pool says that it counts: the number of shares so far, and the newest job at that time.
    counted: Option<(usize, u32)>,
}

#[derive(Default)]
struct Parent {
    bytes: Vec<u8>,
    /// The block, and the digest that names its job.
    done: Option<Option<(Vec<u8>, Hash32)>>,
}

/// What is known once the pool has shown the first line.
struct Known {
    network: String,
    identity: Identity,
    copy: Copy,
}

/// The pool's log.
///
/// A job commits to the digest of all lines before it. So the bytes that come are only hashed until this
/// digest is that of a signed job. Then they are the pool's, whoever passed them on, and are read.
struct Copy {
    /// Every line before the job `by`, and what they say.
    text: String,
    ledger: Ledger,
    by: Option<u32>,
    /// What came after that and may be anybody's. The digest after all of it, and those before each job
    /// in it, with their places.
    rest: String,
    head: Hash32,
    ends: HashMap<Hash32, usize>,
    /// The headers of the latest signed jobs, and the digests that they commit to.
    signed: BTreeMap<u32, (HeaderRest, Hash32)>,
    /// The newest job that is known to be real.
    newest: Option<u32>,
}

impl Copy {
    /// Reads lines that were confirmed before, or only the first one.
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
        let mut ledger = Ledger::new(&genesis_id.0, rules);
        let mut head = [0; 32];
        for line in text.lines() {
            let entry = parse(line).map_err(|e| e.to_string())?;
            ledger.apply(&entry).map_err(|e| e.to_string())?;
            head = line_head(&head, line.as_bytes());
            if ledger.heads().last() != Some(&head) {
                return Err("the pool does not write a line like this".into());
            }
        }
        Ok(Copy {
            text: text.to_owned(),
            by: None,
            rest: String::new(),
            head,
            ends: HashMap::new(),
            signed: BTreeMap::new(),
            newest: u32::try_from(ledger.jobs().len())
                .ok()
                .and_then(|n| n.checked_sub(1)),
            ledger,
        })
    }

    fn length(&self) -> usize {
        self.text.len() + self.rest.len()
    }

    /// Takes whole lines from anybody.
    fn add(&mut self, text: &str) -> Result<(), &'static str> {
        for line in text.split_inclusive('\n') {
            let bytes = line.strip_suffix('\n').ok_or("a line has no end")?;
            if bytes.starts_with("{\"job\"") {
                self.ends.insert(self.head, self.rest.len());
            }
            self.head = line_head(&self.head, bytes.as_bytes());
            self.rest.push_str(line);
        }
        Ok(())
    }

    /// Forgets what no signed job confirms.
    fn forget_rest(&mut self) {
        self.rest.clear();
        self.ends.clear();
        self.head = self.ledger.heads().last().copied().unwrap_or([0; 32]);
    }

    /// Reads the lines up to the newest signed job. Returns their number of bytes and the shares in them.
    /// An error is the pool's own, because it has signed these lines.
    fn confirm(&mut self) -> Result<(usize, Vec<Sent>), String> {
        let later = self.signed.iter().rev();
        let later = later.take_while(|(job, _)| self.by.is_none_or(|by| **job > by));
        let mut found = later.filter_map(|(job, (_, head))| Some((*job, *self.ends.get(head)?)));
        let Some((by, end)) = found.next() else {
            // The lines before the job have not come yet.
            return Ok((0, Vec::new()));
        };
        drop(found);
        let mut shares = Vec::new();
        for line in self.rest[..end].lines() {
            let entry = parse(line).map_err(|e| e.to_string())?;
            self.ledger.apply(&entry).map_err(|e| e.to_string())?;
            if let Entry::Share(job, miner, tail) = entry {
                let payee = self.ledger.payee(miner).ok_or("there is no such miner")?;
                shares.push((job, *payee, nonce(payee, &tail.0)));
            }
        }
        let jobs = self.ledger.jobs();
        if jobs.len() != by as usize {
            return Err(format!("job {by} has another place"));
        }
        for (number, (header, _)) in self.signed.range(..by) {
            if jobs[*number as usize].header.encode()[32..] != header[..] {
                return Err(format!("job {number} is not the one that the pool signed"));
            }
        }
        self.text.push_str(&self.rest[..end]);
        self.rest.drain(..end);
        self.ends.retain(|_, at| *at >= end);
        self.ends.values_mut().for_each(|at| *at -= end);
        self.by = Some(by);
        Ok((end, shares))
    }

    /// Whether the lines before a signed job are missing.
    fn is_behind(&self) -> bool {
        let last = self.signed.last_key_value();
        last.is_some_and(|(job, _)| self.by.is_none_or(|by| by < *job))
    }

    /// Whether every line before this job is there.
    fn reaches(&self, job: u32) -> bool {
        self.by.is_some_and(|by| by >= job)
    }
}

/// What can be shown of a text that somebody may have changed. It could contain commands for a terminal.
fn clean(text: &str, most: usize) -> String {
    let safe = text.chars().filter(|c| (' '..='~').contains(c));
    safe.take(most).collect()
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
    let header = checked.header.clone();
    if !fits(&header, &txs) {
        return None;
    }
    let txs = BoundedVec::new(txs).ok()?;
    Some(Block { header, txs })
}

/// Whether a header is for these transactions, signatures included.
fn fits(header: &BlockHeader, txs: &[Transaction]) -> bool {
    let txids: Vec<_> = txs.iter().map(|tx| txid(&sha3, tx.base())).collect();
    let wtxids: Vec<_> = txs.iter().map(|tx| wtxid(&sha3, tx)).collect();
    tx_merkle_root(&sha3, &txids).is_ok_and(|root| root == header.tx_merkle_root)
        && witness_commitment_root(&sha3, &wtxids)
            .is_ok_and(|root| root == header.witness_commitment_root)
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
                let copy = Copy::new(&text).map_err(|e| {
                    let file = directory.join(COPY_NAME);
                    wrong(format!(
                        "{} is damaged ({e}). Delete it, and the pool sends its log again",
                        file.display()
                    ))
                })?;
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
                lost: 0,
                fault: None,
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
                let problem = clean(&e.to_string(), MOST_TEXT);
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
            if state.is_idle(Instant::now()) {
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
        for share in state.shares.values_mut() {
            share.broke = true;
        }
        // Somebody on the way may have changed it.
        if let Some(known) = &mut state.known {
            known.copy.forget_rest();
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
            let network = clean(&network, 20);
            let mut state = self.state();
            if let Some(fault) = &state.fault {
                return Err(wrong(fault.clone()));
            }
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
    /// The pool's word for its latest job can be changed on the way, so the log must also have all jobs
    /// that this computer knows, and all shares that were accepted.
    fn info(&self) -> Result<PoolInfo, RpcError> {
        let mut state = self.state();
        let id = state.id();
        state.ends.insert(id, None);
        let known = state.known.as_ref();
        let signed = known.and_then(|known| Some(*known.copy.signed.last_key_value()?.0));
        let line = state.line.clone();
        drop(state);
        self.ask(line, &[Ask::Ping { id }]);
        let ready = |state: &mut State| {
            if let Some(fault) = &state.fault {
                return Some(Err(RpcError::new(NOT_READY, fault.clone())));
            }
            if state.contradictions >= CONTRADICTIONS {
                return Some(Err(not_ready(
                    "the log contradicts the jobs that the pool signed, by the pool or by somebody \
                     on the way",
                )));
            }
            if std::mem::take(&mut state.lost) > 0 {
                return Some(Err(not_ready(UNCOUNTED)));
            }
            let last = (*state.ends.get(&id)?)?.max(signed);
            let known = state.known.as_ref()?;
            let after = last.is_none_or(|last| known.copy.by.is_some_and(|by| by > last));
            let open = state.shares.range(..id);
            let all = !open.into_iter().any(|(_, share)| share.counted.is_some());
            (after && all).then(|| Ok(known.info()))
        };
        let info = self.wait(self.state(), ready);
        let mut state = self.state();
        state.ends.remove(&id);
        let open = state.shares.range(..id);
        let late = if open.into_iter().any(|(_, share)| share.counted.is_some()) {
            UNCOUNTED
        } else {
            "the pool does not show its log up to a new job"
        };
        info.unwrap_or(Err(not_ready(late)))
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
            broke: false,
            refused: None,
            counted: None,
        };
        let ask = pending.question(id);
        state.shares.insert(id, pending);
        let line = state.line.clone();
        drop(state);
        self.ask(line, &[ask]);
        let state = self.state();
        let done = self.wait(state, |state| {
            let share = state.shares.get_mut(&id)?;
            let result = share.result.take()?;
            // One that counts stays until the log has it.
            if share.counted.is_none() {
                state.shares.remove(&id);
            }
            Some(result)
        });
        if done.is_none() {
            self.state().shares.remove(&id);
        }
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
        // Only the log proves which job the block was.
        let ready = |state: &mut State| {
            let Some(parent) = state.parents.get(&job) else {
                return Some(None);
            };
            let Some((block, context)) = parent.done.as_ref()? else {
                return Some(None);
            };
            let copy = &state.known.as_ref()?.copy;
            copy.reaches(job).then(|| {
                Some(ParentBlock {
                    block: Hex(block.clone()),
                    job: copy.ledger.job_of(context),
                })
            })
        };
        let parent = self.wait(state, ready);
        parent.ok_or_else(|| not_ready("the pool does not answer"))
    }

    fn page(&self, from: u64) -> Result<LogPage, RpcError> {
        let state = self.state();
        let copy = state.known.as_ref().map(|known| &known.copy);
        let text = copy.map_or("", |copy| copy.text.as_str());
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

const UNCOUNTED: &str =
    "an accepted share is not in the pool's log, by the pool or by somebody on the way";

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
            log_length: self.copy.text.len() as u64,
        }
    }
}

impl State {
    fn id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    /// Whether somebody waits for a job and none has come for a long time.
    fn is_idle(&self, now: Instant) -> bool {
        let last = self.fresh.max(self.connected);
        !self.payees.is_empty() && last.is_some_and(|at| now.duration_since(at) > NO_JOB)
    }

    /// What a new connection has to ask again. The pool counts a share only once.
    fn all_questions(&mut self) -> Vec<Ask> {
        let mut asks: Vec<Ask> = self.payees.iter().map(|p| Ask::Payee(Hex(*p))).collect();
        let open = self
            .shares
            .iter()
            .filter(|(_, share)| share.result.is_none() && share.counted.is_none());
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
        let from = copy.length() as u64;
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
                let newest = self.newest().max(latest.unwrap_or(0));
                let refused = self.shares.get_mut(&id);
                if let Some((_, job)) = refused.and_then(|share| share.refused.as_mut()) {
                    *job = Some(newest.saturating_add(1));
                }
                Ok(self.settle(&[]))
            }
            Answer::Job(signed) => self.take_job(signed),
            Answer::Transaction {
                job,
                index,
                from,
                part,
            } => self.take_transaction((job, index, from), part),
            Answer::Share { id, result } => Ok(self.take_result(id, result)),
            Answer::Parent { job, from, part } => self.take_parent(job, from, part),
            Answer::Log { from, text, length } => self.take_log(from, &text, length),
        }
    }

    /// The newest job that this computer knows.
    fn newest(&self) -> u32 {
        let copy = self.known.as_ref().map(|known| &known.copy);
        copy.and_then(|copy| copy.newest).unwrap_or(0)
    }

    fn take_result(&mut self, id: u64, result: Result<Accepted, String>) -> Vec<Ask> {
        let newest = self.newest();
        let Some(share) = self.shares.get_mut(&id) else {
            return Vec::new();
        };
        match result {
            Ok(mut accepted) => {
                accepted.block = accepted.block.map(|status| clean(&status, 20));
                let first = share.counted.is_none();
                share.counted = Some((accepted.shares, newest));
                if first {
                    share.result = Some(Ok(accepted));
                }
            }
            // The program was told that it counts.
            Err(_) if share.counted.is_some() => {
                self.shares.remove(&id);
                self.lost += 1;
            }
            Err(reason) => {
                let reason = clean(&reason, MOST_TEXT);
                if share.broke {
                    // It may have counted before, and be too old for the pool now.
                    share.refused = Some((reason, None));
                    return vec![Ask::Ping { id }];
                }
                share.result = Some(Err(reason));
            }
        }
        Vec::new()
    }

    /// Compares the shares of this computer with the log, which has `new` ones. Returns the questions for
    /// those that it lacks.
    fn settle(&mut self, new: &[Sent]) -> Vec<Ask> {
        let Some(known) = &self.known else {
            return Vec::new();
        };
        let (copy, shares) = (&known.copy, known.copy.ledger.book().shares());
        let new: BTreeSet<_> = new.iter().collect();
        let mut asks = Vec::new();
        self.shares.retain(|id, share| {
            if new.contains(&share.ask) {
                let waits = share.counted.is_none() || share.result.is_some();
                share.counted = None;
                let block = None;
                let accepted = Accepted { shares, block };
                share.result.get_or_insert(Ok(accepted));
                return waits;
            }
            if let Some((reason, job)) = &share.refused {
                if job.is_some_and(|job| copy.reaches(job)) && share.result.is_none() {
                    share.result = Some(Err(reason.clone()));
                }
            }
            if let Some((number, job)) = &mut share.counted {
                if shares >= *number || copy.reaches(job.saturating_add(JOBS_LATER)) {
                    // Not again before the next answer or some more jobs.
                    *number = usize::MAX;
                    *job = copy.by.unwrap_or(0);
                    asks.push(share.question(*id));
                }
            }
            true
        });
        asks
    }

    fn take_parent(&mut self, job: u32, from: u32, part: Option<Part>) -> io::Result<Vec<Ask>> {
        let (parent, of) = (self.parents.get_mut(&job), self.jobs.get(&job));
        let Some((parent, (_, of))) = parent.zip(of).filter(|(p, _)| p.done.is_none()) else {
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
        let bytes = std::mem::take(&mut parent.bytes);
        let block = Block::decode(&bytes).ok().filter(|block| {
            block_id(&sha3, &block.header) == of.header.prev_hash
                && fits(&block.header, block.txs.as_slice())
        });
        let block = block.ok_or_else(|| wrong("somebody has changed the block before a job"))?;
        parent.done = Some(Some((bytes, pow_context(&sha3, &block.header))));
        Ok(Vec::new())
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
        copy.signed.insert(job, (header, checked.mark.head));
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

    fn take_log(&mut self, from: u64, text: &str, length: u64) -> io::Result<Vec<Ask>> {
        let known = self.known.as_mut();
        let copy = &mut known.ok_or_else(|| wrong("a log before the name"))?.copy;
        if from != copy.length() as u64 {
            return Ok(Vec::new());
        }
        if text.is_empty() {
            // The pool may only have too much to do. But if its log ends here, the lines before a signed
            // job must have been there.
            if length <= from && copy.is_behind() {
                copy.forget_rest();
                self.contradictions += 1;
            }
            return Ok(Vec::new());
        }
        if copy.length() + text.len() > MOST_LOG {
            return Err(wrong("the pool's log is too long"));
        }
        copy.add(text).map_err(wrong)?;
        let mut asks = self.confirm()?;
        self.log_asked = None;
        asks.extend(self.log_question());
        Ok(asks)
    }

    /// Reads what a signed job confirms. Returns questions about shares that should be there.
    fn confirm(&mut self) -> io::Result<Vec<Ask>> {
        let Some(known) = &mut self.known else {
            return Ok(Vec::new());
        };
        let before = known.copy.by;
        let (bytes, shares) = known.copy.confirm().map_err(|e| {
            let fault = format!("the pool signed a log that breaks its own rules: {e}");
            self.fault = Some(fault.clone());
            wrong(fault)
        })?;
        if known.copy.by == before {
            return Ok(Vec::new());
        }
        let text = &known.copy.text;
        self.file
            .write_all(&text.as_bytes()[text.len() - bytes..])?;
        self.contradictions = 0;
        Ok(self.settle(&shares))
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
            // So that a program knows who else can be at fault. A pool does not know this question.
            "isremote" => {
                let NoParams {} = params.read()?;
                result(&true)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_without_jobs_ends() {
        let dir = std::env::temp_dir().join(format!("pqr-idle-{}", std::process::id()));
        let proxy = Proxy::open(&dir, "127.0.0.1:1".into(), [0; 32]).unwrap();
        let mut state = proxy.state();
        let start = Instant::now();
        let later = |seconds| start + Duration::from_secs(seconds);
        state.connected = Some(start);
        // Nobody waits for a job.
        assert!(!state.is_idle(later(61)));
        state.payees.insert([1; 32]);
        assert!(!state.is_idle(later(60)));
        assert!(state.is_idle(later(61)));
        state.fresh = Some(later(30));
        assert!(!state.is_idle(later(90)));
        assert!(state.is_idle(later(91)));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
