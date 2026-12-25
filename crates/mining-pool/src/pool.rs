//! The pool between its miners and its node. It has no key and no address of its own.

use crate::book::{split, Rules};
use crate::job::{coinbase_weight, read_coinbase, with_payments, Work};
use crate::journal::Journal;
use crate::ledger::{Entry, Fault, Ledger, LIVE_JOBS};
use crate::share::{miner_id, Tail};
use core_types::codec::{block_id, pow_context, Block, Wire};
use core_types::Hash32;
use node::rules::sha3;
use node_rpc::client::{call, CallError};
use node_rpc::hex::Hex;
use node_rpc::jsonrpc::{result, Params, RpcError, Service};
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_json::value::RawValue;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

/// The name of the log in the pool's directory.
pub const LOG_NAME: &str = "pool-log.jsonl";

/// A block this deep below the tip is taken to stay in the chain until the pool starts again.
const SETTLED_DEPTH: u64 = 100;

/// Bytes of the log in one answer.
pub const LOG_PAGE: u64 = 2_000_000;

/// The pool has no job yet, or its node cannot be used.
pub const NOT_READY: i32 = -32010;
/// The share is refused. The message says why.
pub const SHARE_REFUSED: i32 = -32011;

#[derive(Debug)]
pub enum PoolError {
    Node(CallError),
    Log(io::Error),
    Other(&'static str),
}

impl std::fmt::Display for PoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PoolError::Node(e) => e.fmt(f),
            PoolError::Log(e) => e.fmt(f),
            PoolError::Other(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for PoolError {}

impl From<CallError> for PoolError {
    fn from(e: CallError) -> Self {
        PoolError::Node(e)
    }
}

impl From<io::Error> for PoolError {
    fn from(e: io::Error) -> Self {
        PoolError::Log(e)
    }
}

impl From<PoolError> for RpcError {
    fn from(e: PoolError) -> Self {
        RpcError::new(NOT_READY, e.to_string())
    }
}

pub struct Pool {
    node: SocketAddr,
    network: String,
    genesis_id: Hash32,
    state: Mutex<State>,
    /// Held while a job is made, so that only one is made at a time.
    making: Mutex<()>,
}

struct Live {
    block: Block,
    work: Work,
}

struct State {
    ledger: Ledger,
    journal: Journal,
    /// The jobs that shares count for. All have the same parent.
    live: BTreeMap<u32, Live>,
    parent: Hash32,
    /// For each found block, whether it was in the active chain below `parent`.
    active: Vec<bool>,
    /// Blocks of the chain that were compared with the jobs, as were those below them.
    compared: BTreeSet<(u64, Hash32)>,
    /// Found blocks that the node has not answered for.
    unsent: Vec<Vec<u8>>,
    /// Who asked for work first. Paid while there are no shares.
    first: Option<Hash32>,
    /// The log could not be written, so memory and file may differ.
    broken: bool,
}

#[derive(Deserialize)]
struct Template {
    height: u64,
    parent: Hex<Hash32>,
    reward_atoms: u64,
    block: Hex<Vec<u8>>,
}

#[derive(Deserialize)]
struct ChainInfo {
    tip: Hex<Hash32>,
}

#[derive(Deserialize)]
struct ChainSpec {
    network: String,
    genesis_id: Hex<Hash32>,
}

#[derive(Deserialize)]
struct BlockAt {
    id: Hex<Hash32>,
    block: Hex<Vec<u8>>,
}

#[derive(Deserialize)]
struct Checked {
    valid: bool,
}

#[derive(Deserialize)]
struct Submitted {
    status: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PoolInfo {
    pub network: String,
    pub genesis_id: Hex<Hash32>,
    pub rules: Rules,
    pub miners: usize,
    pub shares: usize,
    pub blocks_found: usize,
    /// Bytes of the log.
    pub log_length: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoParams {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PayeeParams {
    locking_digest: Hex<Hash32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShareParams {
    job: u32,
    locking_digest: Hex<Hash32>,
    nonce: Hex<Hash32>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Accepted {
    /// How many shares the log has now. This one is the last.
    pub shares: usize,
    /// What the node says about the block, if the share is one.
    pub block: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AccountInfo {
    /// The miner's work in the window and all work in it, 2^32 for each block's worth.
    pub units: u64,
    pub window_units: u64,
    /// The credit, or the advance as a negative number.
    pub balance_atoms: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LogParams {
    from: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LogPage {
    pub text: String,
    /// Where the next page starts. Equal to `from` at the end.
    pub next: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JobParams {
    job: u32,
}

impl State {
    fn record(&mut self, entry: &Entry) -> Result<(), PoolError> {
        if self.broken {
            return Err(PoolError::Other("the pool failed and must be restarted"));
        }
        let applied = self.ledger.apply(entry);
        applied.map_err(|_| PoolError::Other("the pool made an entry that it refuses"))?;
        let written = self.journal.append(entry);
        self.broken = written.is_err();
        Ok(written?)
    }

    fn sync(&mut self) -> Result<(), PoolError> {
        let synced = self.journal.sync();
        self.broken |= synced.is_err();
        Ok(synced?)
    }

    fn payee_known(&mut self, payee: &Hash32) -> Result<u32, PoolError> {
        if self.ledger.number(payee).is_none() {
            self.record(&Entry::Miner(Hex(*payee)))?;
        }
        let number = self.ledger.number(payee);
        number.ok_or(PoolError::Other("the new miner is missing"))
    }

    fn add_block(
        &mut self,
        job: u32,
        nonce: &Hash32,
        payments: &[(Hash32, u64)],
    ) -> Result<(), PoolError> {
        let mut paid = Vec::new();
        for (payee, atoms) in payments {
            paid.push((self.payee_known(payee)?, *atoms));
        }
        let nonce = Hex(*nonce);
        self.record(&Entry::Block { job, nonce, paid })?;
        self.sync()
    }

    /// Records good work. Returns the encoded block if it is one.
    fn add_share(
        &mut self,
        job: u32,
        payee: &Hash32,
        tail: &Tail,
    ) -> Result<Option<Vec<u8>>, RpcError> {
        let refuse = |reason: String| RpcError::new(SHARE_REFUSED, reason);
        if !self.live.contains_key(&job) {
            return Err(refuse(Fault::Stale.to_string()));
        }
        let judged = self.ledger.judge(job, payee, tail);
        let (header, solved) = judged.map_err(|e| refuse(e.to_string()))?;
        let miner = self.payee_known(payee)?;
        self.record(&Entry::Share(job, miner, Hex(*tail)))?;
        let Some(live) = self.live.get(&job).filter(|_| solved) else {
            return Ok(None);
        };
        let mut block = live.block.clone();
        let first = block.txs.as_slice().first();
        let coinbase = first.and_then(|tx| read_coinbase(tx.base()));
        let (payments, _) = coinbase.ok_or(PoolError::Other("the job has no payments"))?;
        self.add_block(job, &header.nonce, &payments)?;
        block.header = header;
        Ok(Some(block.encode()))
    }
}

impl Pool {
    /// Opens the pool's directory and asks the node which chain it follows.
    pub fn open(directory: &Path, node: SocketAddr, rules: Rules) -> Result<Pool, PoolError> {
        if !rules.sound() {
            return Err(PoolError::Other("these rules are out of range"));
        }
        let spec: ChainSpec = call(node, "getchainspec", json!({}))?;
        let mut ledger = Ledger::new(&spec.genesis_id.0, rules);
        std::fs::create_dir_all(directory)?;
        let journal = Journal::open(&directory.join(LOG_NAME), &mut ledger)?;
        let new = journal.length() == 0;
        let pool = Pool {
            node,
            network: spec.network,
            genesis_id: spec.genesis_id.0,
            state: Mutex::new(State {
                ledger,
                journal,
                live: BTreeMap::new(),
                parent: [0; 32],
                active: Vec::new(),
                compared: BTreeSet::new(),
                unsent: Vec::new(),
                first: None,
                broken: false,
            }),
            making: Mutex::new(()),
        };
        if new {
            let genesis_id = spec.genesis_id;
            pool.state()?.record(&Entry::Pool { genesis_id, rules })?;
        }
        Ok(pool)
    }

    fn state(&self) -> Result<MutexGuard<'_, State>, PoolError> {
        let failed = |_| PoolError::Other("the pool failed and must be restarted");
        self.state.lock().map_err(failed)
    }

    /// Whether the jobs extend the node's tip.
    pub fn up_to_date(&self) -> Result<bool, PoolError> {
        let info: ChainInfo = call(self.node, "getchaininfo", json!({}))?;
        let state = self.state()?;
        Ok(!state.live.is_empty() && state.parent == info.tip.0)
    }

    /// Makes a new job from the node's template and the work so far. Does nothing before the first
    /// miner has asked for work.
    pub fn refresh(&self) -> Result<(), PoolError> {
        let failed = |_| PoolError::Other("the pool failed and must be restarted");
        let _making = self.making.lock().map_err(failed)?;
        self.send_blocks()?;
        let mut payees = self.state()?.ledger.rules.usual_payees;
        // Another try is needed when a block arrives in between, or when there are more payees.
        for _ in 0..10 {
            match self.try_job(payees)? {
                Tried::Done => return Ok(()),
                Tried::NewTip => {}
                Tried::MorePayees(count) => payees = count,
            }
        }
        Err(PoolError::Other("the tip changes too fast to make a job"))
    }

    fn try_job(&self, payees: usize) -> Result<Tried, PoolError> {
        let (first, shares) = {
            let state = self.state()?;
            (state.first, state.ledger.book().shares())
        };
        if first.is_none() && shares == 0 {
            return Ok(Tried::Done);
        }
        // The digest is replaced below, so nobody is ever paid at it.
        let params = json!({
            "locking_digest": Hex([0; 32]),
            "coinbase_weight": coinbase_weight(payees),
        });
        let template: Template = call(self.node, "getblocktemplate", params)?;
        let compared = self.adopt_blocks(&template)?;
        let active = self.active_blocks(&template)?;
        let info: ChainInfo = call(self.node, "getchaininfo", json!({}))?;
        if info.tip.0 != template.parent.0 {
            return Ok(Tried::NewTip);
        }
        self.state()?.compared.extend(compared);

        let (height, reward) = (template.height, template.reward_atoms);
        let (payments, head) = {
            let state = self.state()?;
            let (book, rules) = (state.ledger.book(), &state.ledger.rules);
            let claims = book.claims(rules, shares, reward, |at| {
                active.get(at).is_some_and(|active| *active)
            });
            let mut payments = Vec::new();
            for (miner, atoms) in split(rules, &claims, reward) {
                let payee = state.ledger.payee(miner);
                let payee = payee.ok_or(PoolError::Other("a miner is missing"))?;
                payments.push((*payee, atoms));
            }
            if let (0, Some(first), true) = (shares, first, reward > 0) {
                payments = vec![(first, reward)];
            }
            let head = state.ledger.head(shares);
            let head = *head.ok_or(PoolError::Other("the log's head is missing"))?;
            (payments, head)
        };
        if payments.len() > payees {
            return Ok(Tried::MorePayees(payments.len()));
        }

        let bad = |_| PoolError::Other("the node's template cannot be used");
        let block = Block::decode(&template.block.0).map_err(bad)?;
        let block = with_payments(block, height, &head, &payments).map_err(bad)?;
        let check = json!({ "block": Hex(block.encode()) });
        let checked: Checked = call(self.node, "checktemplate", check)?;
        if !checked.valid {
            let info: ChainInfo = call(self.node, "getchaininfo", json!({}))?;
            if info.tip.0 != template.parent.0 {
                return Ok(Tried::NewTip);
            }
            return Err(PoolError::Other("the node refuses the pool's block"));
        }

        let mut state = self.state()?;
        // If nothing is new since a job of the same second, it is that job again.
        let known = state.ledger.job_of(&pow_context(&sha3, &block.header));
        let next = u32::try_from(state.ledger.jobs().len());
        let next = next.map_err(|_| PoolError::Other("there are too many jobs"))?;
        let job = known.unwrap_or(next);
        let work = Work::of(job, height, &block);
        let work = work.ok_or(PoolError::Other("the job has no coinbase"))?;
        if known.is_none() {
            state.record(&Entry::Job {
                shares,
                height,
                header: work.header.clone(),
            })?;
        }
        // The block commits to the shares so far, so they must not get lost any more.
        state.sync()?;
        if state.parent != template.parent.0 {
            state.live.clear();
            state.parent = template.parent.0;
        }
        state.active = active;
        state.live.insert(job, Live { block, work });
        while state.live.len() > LIVE_JOBS {
            state.live.pop_first();
        }
        Ok(Tried::Done)
    }

    /// Records blocks of the pool's jobs that are in the chain without a share. A miner can send a
    /// block to the network itself. Its payments are real, so the balances must know them.
    ///
    /// Looks from the tip down to the first block that an earlier call has seen, because such a
    /// block can also lose at first and join the chain later. Returns what it has compared.
    fn adopt_blocks(&self, template: &Template) -> Result<Vec<(u64, Hash32)>, PoolError> {
        let mut compared = Vec::new();
        let heights: BTreeSet<u64> = {
            let mut state = self.state()?;
            if state.parent == template.parent.0 {
                return Ok(compared);
            }
            let lowest = template.height.saturating_sub(SETTLED_DEPTH);
            state.compared.retain(|(height, _)| *height >= lowest);
            let heights = state.ledger.jobs().iter().map(|job| job.height);
            heights
                .filter(|height| (lowest..template.height).contains(height))
                .collect()
        };
        for height in heights.into_iter().rev() {
            let params = json!({ "height": height });
            let Some(at) = call::<Option<BlockAt>>(self.node, "getblock", params)? else {
                continue;
            };
            if self.state()?.compared.contains(&(height, at.id.0)) {
                break;
            }
            compared.push((height, at.id.0));
            let block = Block::decode(&at.block.0);
            let block = block.map_err(|_| PoolError::Other("the node's block does not decode"))?;
            let context = pow_context(&sha3, &block.header);
            let id = block_id(&sha3, &block.header);

            let mut state = self.state()?;
            let mut jobs = state.ledger.job_of(&context);
            if state.ledger.book().found().iter().any(|f| f.id == id) {
                jobs = None;
            }
            let first = block.txs.as_slice().first();
            let coinbase = first.and_then(|tx| read_coinbase(tx.base()));
            if let (Some(job), Some((payments, _))) = (jobs, coinbase) {
                state.add_block(job, &block.header.nonce, &payments)?;
            }
        }
        Ok(compared)
    }

    /// Asks the node which of the found blocks are in the active chain.
    fn active_blocks(&self, template: &Template) -> Result<Vec<bool>, PoolError> {
        let (parent, known, found) = {
            let state = self.state()?;
            let found = state.ledger.book().found();
            let found: Vec<_> = found.iter().map(|f| (f.id, f.height)).collect();
            (state.parent, state.active.clone(), found)
        };
        let mut active = Vec::new();
        for (at, (id, height)) in found.into_iter().enumerate() {
            let settled = parent == template.parent.0 || height + SETTLED_DEPTH < template.height;
            active.push(match known.get(at) {
                Some(known) if settled => *known,
                _ => {
                    let params = json!({ "block_id": Hex(id) });
                    let work: Option<Box<RawValue>> = call(self.node, "getworkabove", params)?;
                    work.is_some()
                }
            });
        }
        Ok(active)
    }

    /// Sends found blocks that the node has not answered for.
    fn send_blocks(&self) -> Result<(), PoolError> {
        loop {
            let Some(block) = self.state()?.unsent.first().cloned() else {
                return Ok(());
            };
            self.send_block(&block)?;
        }
    }

    /// Sends one of the unsent blocks. Returns the node's answer.
    fn send_block(&self, block: &[u8]) -> Result<String, PoolError> {
        let params = json!({ "block": Hex(block) });
        let submitted: Submitted = call(self.node, "submitblock", params)?;
        self.state()?.unsent.retain(|unsent| unsent != block);
        if submitted.status != "active" {
            eprintln!("A found block is {}.", submitted.status);
        }
        Ok(submitted.status)
    }

    pub fn info(&self) -> Result<PoolInfo, PoolError> {
        let state = self.state()?;
        Ok(PoolInfo {
            network: self.network.clone(),
            genesis_id: Hex(self.genesis_id),
            rules: state.ledger.rules,
            miners: state.ledger.miners().len(),
            shares: state.ledger.book().shares(),
            blocks_found: state.ledger.book().found().len(),
            log_length: state.journal.length(),
        })
    }

    /// The latest job.
    pub fn work(&self, payee: &Hash32) -> Result<Work, PoolError> {
        let start = {
            let mut state = self.state()?;
            let start = state.live.is_empty();
            if state.first.is_none() {
                state.first = Some(*payee);
            }
            start
        };
        if start {
            self.refresh()?;
        }
        let state = self.state()?;
        let latest = state.live.last_key_value();
        let latest = latest.ok_or(PoolError::Other("there is no job yet"))?;
        Ok(latest.1.work.clone())
    }

    fn submit(&self, share: &ShareParams) -> Result<Accepted, RpcError> {
        let (payee, nonce) = (&share.locking_digest.0, &share.nonce.0);
        if nonce[..16] != miner_id(payee) {
            let message = "the nonce belongs to another miner";
            return Err(RpcError::new(SHARE_REFUSED, message));
        }
        let tail: Tail = std::array::from_fn(|i| nonce[16 + i]);
        let (shares, block) = {
            let mut state = self.state()?;
            let block = state.add_share(share.job, payee, &tail)?;
            state.unsent.extend(block.clone());
            (state.ledger.book().shares(), block)
        };
        // If the node does not answer, the next refresh sends the block again.
        let block = block.map(|block| {
            let sent = self.send_block(&block);
            sent.unwrap_or_else(|_| "waiting".to_owned())
        });
        if block.as_deref() == Some("active") {
            // Work on the old tip is lost, so don't wait for the next look at the node. The share
            // counts either way, and that look tries again if this fails.
            let _ = self.refresh();
        }
        Ok(Accepted { shares, block })
    }

    fn account(&self, payee: &Hash32) -> Result<AccountInfo, PoolError> {
        let state = self.state()?;
        let book = state.ledger.book();
        let window = book.window(&state.ledger.rules, book.shares());
        let accounts = book.accounts(|at| state.active.get(at).is_some_and(|active| *active));
        let miner = state.ledger.number(payee);
        let units = miner.and_then(|m| window.get(&m)).map_or(0, |w| w.units);
        let balance = miner.and_then(|m| accounts.get(&m));
        Ok(AccountInfo {
            units,
            window_units: window.values().map(|work| work.units).sum(),
            balance_atoms: balance.map_or(0, |account| account.balance),
        })
    }

    fn log(&self, from: u64) -> Result<LogPage, PoolError> {
        let state = self.state()?;
        let text = state.journal.read(from, LOG_PAGE)?;
        Ok(LogPage {
            next: from + text.len() as u64,
            text,
        })
    }

    fn block(&self, job: u32) -> Result<Option<Hex<Vec<u8>>>, PoolError> {
        let state = self.state()?;
        let live = state.live.get(&job);
        Ok(live.map(|live| Hex(live.block.encode())))
    }
}

enum Tried {
    Done,
    NewTip,
    MorePayees(usize),
}

impl Service for Pool {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        match method {
            "getpoolinfo" => {
                let NoParams {} = params.read()?;
                result(&self.info()?)
            }
            "getwork" => {
                let params: PayeeParams = params.read()?;
                result(&self.work(&params.locking_digest.0)?)
            }
            "submitshare" => result(&self.submit(&params.read()?)?),
            "getaccount" => {
                let params: PayeeParams = params.read()?;
                result(&self.account(&params.locking_digest.0)?)
            }
            "getlog" => {
                let params: LogParams = params.read()?;
                result(&self.log(params.from)?)
            }
            "getworkblock" => {
                let params: JobParams = params.read()?;
                result(&self.block(params.job)?)
            }
            _ => Err(RpcError::new(
                RpcError::UNKNOWN_METHOD,
                "there is no such method",
            )),
        }
    }
}
