//! The pool between its miners and its node. It has no address of its own. Its key signs jobs and can
//! move no coins.

use crate::book::{split, Rules};
use crate::job::{coinbase_weight, with_payments, Work};
use crate::journal::Journal;
use crate::ledger::{Entry, Fault, Ledger, LIVE_JOBS};
use crate::share::{miner_id, Tail};
use crate::sign::PoolKey;
use core_types::codec::{block_id, pow_context, Block, Wire};
use core_types::Hash32;
use node::rules::sha3;
use node_rpc::client::{call, CallError};
use node_rpc::hex::Hex;
use node_rpc::jsonrpc::{result, Params, RpcError, Service};
use serde::{Deserialize, Serialize};
use serde_json::json;
use serde_json::value::RawValue;
use std::collections::btree_map::Entry as Slot;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

/// The name of the log in the pool's directory.
pub const LOG_NAME: &str = "pool-log.jsonl";

/// Miners that the pool remembers on one tip before their first share.
const MOST_ASKED: usize = 100_000;

/// A block this deep below the last job is taken to stay as it is until the pool starts again.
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
    /// Held from the look at the node's tip until the node has the pool's choice between two blocks.
    /// Otherwise two blocks that are found at once could both be the choice.
    choosing: Mutex<()>,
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
    /// The last found block that became the node's tip, with its ID and height.
    own: Option<(Arc<[u8]>, Hash32, u64)>,
    /// The number of lines after the last job, and the template that it was made from.
    latest: Option<(usize, Vec<u8>)>,
    /// Who asked for work on this tip, by the start of their nonces.
    asked: BTreeMap<[u8; 16], Hash32>,
    /// The same for connections from other computers, which say it only once, and how many of them there
    /// are for each payee.
    near: BTreeMap<[u8; 16], (Hash32, usize)>,
    /// Shares that were found in the chain as blocks. Their miners can still send them.
    adopted: BTreeSet<(u32, Hash32)>,
    /// Who asked for work first, also before a new start. Paid while there are no shares.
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
    height: u64,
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

/// The block that a job follows, and which of the pool's jobs it was, if any.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ParentBlock {
    pub block: Hex<Vec<u8>>,
    pub job: Option<u32>,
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
pub(crate) struct NoParams {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PayeeParams {
    pub locking_digest: Hex<Hash32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ShareParams {
    pub job: u32,
    pub locking_digest: Hex<Hash32>,
    pub nonce: Hex<Hash32>,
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
pub(crate) struct LogParams {
    pub from: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LogPage {
    pub text: String,
    /// Where the next page starts. Equal to `from` at the end.
    pub next: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct JobParams {
    pub job: u32,
}

/// A block for a new job.
struct Planned {
    /// The digest that the block commits to.
    head: Hash32,
    /// How many shares it counts.
    shares: usize,
    paid: Vec<(u32, u64)>,
    block: Block,
}

impl State {
    /// Whose nonces these are, in case that a block comes before its share. Anybody can ask, so there is
    /// a limit. Those beyond it are paid all the same, because the block pays what its job says.
    fn remember(&mut self, payee: &Hash32) {
        if self.asked.len() < MOST_ASKED {
            self.asked.insert(miner_id(payee), *payee);
        }
    }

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

    /// Blocks below this height are as the last job found them. Counted from that job and not from
    /// the tip, because the chain can be much higher after the pool or its node stood still. After a
    /// start, nothing was compared yet.
    fn settled_below(&self, template: &Template) -> u64 {
        if self.compared.is_empty() {
            return 0;
        }
        let last = self.ledger.jobs().last().map_or(0, |job| job.height);
        last.min(template.height).saturating_sub(SETTLED_DEPTH)
    }

    /// The template's block, with its reward split by all the work so far. `active` says which of
    /// the found blocks count.
    fn plan(&mut self, template: &Template, active: &[bool]) -> Result<Planned, PoolError> {
        let (height, reward) = (template.height, template.reward_atoms);
        let shares = self.ledger.book().shares();
        let paid = match self.first {
            // Before the first share there is nobody to pay but the log's first miner.
            Some(first) if shares == 0 && reward > 0 => {
                if self.ledger.miners().is_empty() {
                    self.payee_known(&first)?;
                }
                vec![(0, reward)]
            }
            _ => {
                let (book, rules) = (self.ledger.book(), &self.ledger.rules);
                let claims = book.claims(rules, shares, reward, |at| {
                    active.get(at).is_some_and(|active| *active)
                });
                split(rules, &claims, reward)
            }
        };
        let mut payments = Vec::new();
        for &(miner, atoms) in &paid {
            let payee = self.ledger.payee(miner);
            let payee = payee.ok_or(PoolError::Other("a miner is missing"))?;
            payments.push((*payee, atoms));
        }
        let mark = self.ledger.mark();
        let mark = mark.ok_or(PoolError::Other("the log's digest is missing"))?;
        let bad = |_| PoolError::Other("the node's template cannot be used");
        let block = Block::decode(&template.block.0).map_err(bad)?;
        let block = with_payments(block, height, &mark, &payments).map_err(bad)?;
        Ok(Planned {
            head: mark.head,
            shares,
            paid,
            block,
        })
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
        // The log is on the disk before the block goes out.
        self.sync()?;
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
        let first = ledger.miners().first().copied();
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
                own: None,
                latest: None,
                asked: BTreeMap::new(),
                near: BTreeMap::new(),
                adopted: BTreeSet::new(),
                first,
                broken: false,
            }),
            making: Mutex::new(()),
            choosing: Mutex::new(()),
        };
        if new {
            let mut random = Hex([0; 16]);
            getrandom::fill(&mut random.0)
                .map_err(|_| PoolError::Other("there are no random bytes"))?;
            let key = PoolKey::open(directory)?.public();
            pool.state()?.record(&Entry::Pool {
                genesis_id: spec.genesis_id,
                rules,
                random,
                key: Some(Hex(key)),
            })?;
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
        self.keep_own()?;
        let mut payees = self.state()?.ledger.rules.usual_payees;
        // Another try is needed when a block arrives in between, or when there are more payees. Their
        // number only rises, up to the limit of the rules, so those tries end by themselves.
        let mut new_tips = 0;
        while new_tips < 10 {
            match self.try_job(payees)? {
                Tried::Done => return Ok(()),
                Tried::NewTip => new_tips += 1,
                Tried::MorePayees(count) => payees = count,
            }
        }
        Err(PoolError::Other("the tip changes too fast to make a job"))
    }

    fn try_job(&self, payees: usize) -> Result<Tried, PoolError> {
        {
            let state = self.state()?;
            if state.first.is_none() && state.ledger.book().shares() == 0 {
                return Ok(Tried::Done);
            }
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
        let mut planned = {
            let mut state = self.state()?;
            state.compared.extend(compared);
            // Nothing is new since the last job, not even the second.
            let lines = state.ledger.heads().len();
            if state.latest.as_ref() == Some(&(lines, template.block.0.clone())) {
                return Ok(Tried::Done);
            }
            state.plan(&template, &active)?
        };
        if planned.paid.len() > payees {
            return Ok(Tried::MorePayees(planned.paid.len()));
        }

        let check = json!({ "block": Hex(planned.block.encode()) });
        let checked: Checked = call(self.node, "checktemplate", check)?;
        if !checked.valid {
            let info: ChainInfo = call(self.node, "getchaininfo", json!({}))?;
            if info.tip.0 != template.parent.0 {
                return Ok(Tried::NewTip);
            }
            return Err(PoolError::Other("the node refuses the pool's block"));
        }

        let mut state = self.state()?;
        // A job counts every share before it, and commits to every line. If some came during the
        // check, the reward is split again. The node need not check that: it is the same sum, and
        // there is room for it.
        if state.ledger.heads().last() != Some(&planned.head) {
            planned = state.plan(&template, &active)?;
            if planned.paid.len() > payees {
                return Ok(Tried::MorePayees(planned.paid.len()));
            }
        }
        let Planned {
            head: _,
            shares,
            paid,
            block,
        } = planned;
        let job = u32::try_from(state.ledger.jobs().len());
        let job = job.map_err(|_| PoolError::Other("there are too many jobs"))?;
        let height = template.height;
        let work = Work::of(job, height, &block);
        let work = work.ok_or(PoolError::Other("the job has no coinbase"))?;
        state.record(&Entry::Job {
            shares,
            height,
            header: work.header.clone(),
            paid,
            transactions: work.transactions,
            path: work.path.clone(),
        })?;
        state.latest = Some((state.ledger.heads().len(), template.block.0));
        // The block commits to the shares so far, so they must not get lost any more.
        state.sync()?;
        if state.parent != template.parent.0 {
            state.live.clear();
            state.asked.clear();
            state.parent = template.parent.0;
        }
        state.active = active;
        state.live.insert(job, Live { block, work });
        while state.live.len() > LIVE_JOBS {
            state.live.pop_first();
        }
        Ok(Tried::Done)
    }

    /// Records blocks of the pool's jobs that are in the chain without a share. A miner sends its
    /// blocks to its own node as well. Its payments are real, so the balances must know them. If
    /// there is no newer job yet, the block counts as the share that it is: the share itself may come
    /// after the block, and would be refused.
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
            let lowest = state.settled_below(template);
            state.compared.retain(|(height, _)| *height >= lowest);
            let heights = state.ledger.jobs().iter().map(|job| job.height);
            heights
                .filter(|height| (lowest..template.height).contains(height))
                .collect()
        };
        for height in heights.into_iter().rev() {
            let Some(at) = self.block_at(height)? else {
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
            let known = state.ledger.book().found().iter().any(|f| f.id == id);
            if let Some(job) = state.ledger.job_of(&context).filter(|_| !known) {
                let nonce = block.header.nonce;
                let tail: Tail = std::array::from_fn(|i| nonce[16 + i]);
                let near = state.near.get(&nonce[..16]).map(|(payee, _)| payee);
                let payee = state.asked.get(&nonce[..16]).or(near).copied().or_else(|| {
                    // After a new start, nobody has asked yet.
                    let mut miners = state.ledger.miners().iter();
                    miners.find(|payee| miner_id(payee) == nonce[..16]).copied()
                });
                let payee = payee.filter(|payee| state.ledger.judge(job, payee, &tail).is_ok());
                if let Some(payee) = payee {
                    let miner = state.payee_known(&payee)?;
                    state.record(&Entry::Share(job, miner, Hex(tail)))?;
                    state.adopted.insert((job, nonce));
                } else {
                    let nonce = Hex(nonce);
                    state.record(&Entry::Block { job, nonce })?;
                }
                state.sync()?;
            }
        }
        Ok(compared)
    }

    /// Asks the node which of the found blocks are in the active chain.
    fn active_blocks(&self, template: &Template) -> Result<Vec<bool>, PoolError> {
        let (parent, lowest, known, found) = {
            let state = self.state()?;
            let lowest = state.settled_below(template);
            let found = state.ledger.book().found();
            let found: Vec<_> = found.iter().map(|f| (f.id, f.height)).collect();
            (state.parent, lowest, state.active.clone(), found)
        };
        let mut active = Vec::new();
        for (at, (id, height)) in found.into_iter().enumerate() {
            let settled = parent == template.parent.0 || height < lowest;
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
    ///
    /// If somebody else's block came first at the same height, the pool works on its own one all the
    /// same. If both are the pool's, it stays with the first.
    fn send_block(&self, block: &[u8]) -> Result<String, PoolError> {
        let _choosing = self.choose()?;
        let params = json!({ "block": Hex(block) });
        let mut submitted: Submitted = call(self.node, "submitblock", params)?;
        if submitted.status == "side_branch" && !self.own_tip()? {
            let params = json!({ "block": Hex(block), "prefer": true });
            submitted = call(self.node, "submitblock", params)?;
        }
        self.state()?.unsent.retain(|unsent| unsent != block);
        if submitted.status != "active" {
            eprintln!("A found block is {}.", submitted.status);
            return Ok(submitted.status);
        }
        // Without this the block counts all the same.
        let info: Result<ChainInfo, _> = call(self.node, "getchaininfo", json!({}));
        let own = Block::decode(block).map(|block| block_id(&sha3, &block.header));
        if let Some(info) = info.ok().filter(|info| own == Ok(info.tip.0)) {
            self.state()?.own = Some((block.into(), info.tip.0, info.height));
        }
        Ok(submitted.status)
    }

    fn choose(&self) -> Result<MutexGuard<'_, ()>, PoolError> {
        let failed = |_| PoolError::Other("the pool failed and must be restarted");
        self.choosing.lock().map_err(failed)
    }

    /// Makes the node take the pool's last block again. After a restart, a node goes back to the one of
    /// two tied blocks that it stored first.
    ///
    /// Only once for each block. Two pools on one node would otherwise take it from each other until the
    /// next block.
    fn keep_own(&self) -> Result<(), PoolError> {
        let _choosing = self.choose()?;
        let Some((block, id, height)) = self.state()?.own.clone() else {
            return Ok(());
        };
        let info: ChainInfo = call(self.node, "getchaininfo", json!({}))?;
        if info.tip.0 == id || info.height < height {
            return Ok(());
        }
        if info.height == height && !self.own_tip()? {
            let params = json!({ "block": Hex(&block[..]), "prefer": true });
            let _: Submitted = call(self.node, "submitblock", params)?;
        }
        self.state()?.own = None;
        Ok(())
    }

    /// Whether the last block of the node's chain is one of the pool's jobs.
    fn own_tip(&self) -> Result<bool, PoolError> {
        let info: ChainInfo = call(self.node, "getchaininfo", json!({}))?;
        let at = self.block_at(info.height)?;
        Ok(at
            .map(|at| self.job_of(&at))
            .transpose()?
            .flatten()
            .is_some())
    }

    fn job_of(&self, at: &BlockAt) -> Result<Option<u32>, PoolError> {
        let block = Block::decode(&at.block.0);
        let block = block.map_err(|_| PoolError::Other("the node's block does not decode"))?;
        let context = pow_context(&sha3, &block.header);
        Ok(self.state()?.ledger.job_of(&context))
    }

    fn block_at(&self, height: u64) -> Result<Option<BlockAt>, PoolError> {
        Ok(call(self.node, "getblock", json!({ "height": height }))?)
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

    pub fn network(&self) -> &str {
        &self.network
    }

    /// The name of the log, and the key in its first line.
    pub(crate) fn name(&self) -> Result<(Hash32, Option<Hash32>), PoolError> {
        let state = self.state()?;
        let log = state.ledger.id();
        let log = log.ok_or(PoolError::Other("the log has no first line"))?;
        Ok((*log, state.ledger.key().copied()))
    }

    /// Without its end.
    pub(crate) fn first_line(&self) -> Result<String, PoolError> {
        let text = self.state()?.journal.read(0, 4_096)?;
        Ok(text.lines().next().unwrap_or_default().to_owned())
    }

    /// The latest job if it is another one than `last`, without a look at the node. It is safe on the
    /// disk, because a pool that forgot a signed job would sign another one with its number.
    pub(crate) fn newer(&self, last: Option<u32>) -> Result<Option<(Block, Work)>, PoolError> {
        let mut state = self.state()?;
        let newest = state.live.last_key_value();
        let newest = newest.filter(|(job, _)| last != Some(**job));
        let newest = newest.map(|(_, live)| (live.block.clone(), live.work.clone()));
        if newest.is_some() {
            state.sync()?;
        }
        Ok(newest)
    }

    pub(crate) fn latest_number(&self) -> Result<Option<u32>, PoolError> {
        Ok(self.state()?.live.last_key_value().map(|(job, _)| *job))
    }

    /// Somebody on another computer will work for this payee until [`Pool::leave`]. Only the first one
    /// costs more than a look into memory.
    pub(crate) fn expect(&self, payee: &Hash32) -> Result<(), PoolError> {
        let start = {
            let mut state = self.state()?;
            state.first.get_or_insert(*payee);
            let near = state.near.entry(miner_id(payee));
            near.or_insert((*payee, 0)).1 += 1;
            state.live.is_empty()
        };
        if start {
            self.refresh()?;
        }
        Ok(())
    }

    /// The connection has ended. Its last block may still come, so the payee is known until the next tip.
    pub(crate) fn leave(&self, payee: &Hash32) -> Result<(), PoolError> {
        let mut state = self.state()?;
        if let Slot::Occupied(mut near) = state.near.entry(miner_id(payee)) {
            near.get_mut().1 -= 1;
            if near.get().1 == 0 {
                near.remove();
                state.remember(payee);
            }
        }
        Ok(())
    }

    /// The latest job, on the node's tip if possible. A miner does not work on another one.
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
        } else if matches!(self.up_to_date(), Ok(false)) {
            // If this fails, the old job goes out, and the next look at the node says why.
            let _ = self.refresh();
        }
        let mut state = self.state()?;
        state.remember(payee);
        let latest = state.live.last_key_value();
        let latest = latest.ok_or(PoolError::Other("there is no job yet"))?;
        Ok(latest.1.work.clone())
    }

    /// Counts a share. Also says whether it is new: one that is in the log already is no error, because
    /// a miner whose connection broke sends it again.
    pub(crate) fn submit(
        &self,
        job: u32,
        payee: &Hash32,
        nonce: &Hash32,
    ) -> Result<(Accepted, bool), RpcError> {
        if nonce[..16] != miner_id(payee) {
            let message = "the nonce belongs to another miner";
            return Err(RpcError::new(SHARE_REFUSED, message));
        }
        let tail: Tail = std::array::from_fn(|i| nonce[16 + i]);
        let (shares, block) = {
            let mut state = self.state()?;
            let known = state.adopted.remove(&(job, *nonce));
            if known || state.ledger.has_share(job, nonce) {
                let accepted = Accepted {
                    shares: state.ledger.book().shares(),
                    block: known.then(|| "active".to_owned()),
                };
                return Ok((accepted, known));
            }
            let block = state.add_share(job, payee, &tail)?;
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
        Ok((Accepted { shares, block }, true))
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

    /// About `most` bytes of the log at most.
    pub(crate) fn log(&self, from: u64, most: u64) -> Result<LogPage, PoolError> {
        let mut state = self.state()?;
        // Readers remember what they saw, so a loss of power must not take it back.
        state.sync()?;
        let text = state.journal.read(from, most)?;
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

    /// The ID of the block that a current job follows.
    pub(crate) fn parent_of(&self, job: u32) -> Result<Option<Hash32>, PoolError> {
        let state = self.state()?;
        let live = state.live.get(&job);
        Ok(live.map(|live| live.block.header.prev_hash))
    }

    /// The block that a current job follows. A miner's node may have another one at that height.
    pub(crate) fn parent_block(&self, job: u32) -> Result<Option<ParentBlock>, PoolError> {
        let (height, parent) = {
            let state = self.state()?;
            let Some(live) = state.live.get(&job) else {
                return Ok(None);
            };
            (live.work.height, live.block.header.prev_hash)
        };
        let at = self.block_at(height.saturating_sub(1))?;
        let Some(at) = at.filter(|at| at.id.0 == parent) else {
            return Ok(None);
        };
        let job = self.job_of(&at)?;
        Ok(Some(ParentBlock {
            block: at.block,
            job,
        }))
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
                // So that a log that is copied next has all blocks that are in the chain now.
                if matches!(self.up_to_date(), Ok(false)) {
                    let _ = self.refresh();
                }
                result(&self.info()?)
            }
            "getwork" => {
                let params: PayeeParams = params.read()?;
                result(&self.work(&params.locking_digest.0)?)
            }
            "submitshare" => {
                let share: ShareParams = params.read()?;
                let (job, payee) = (share.job, &share.locking_digest.0);
                result(&self.submit(job, payee, &share.nonce.0)?.0)
            }
            "getaccount" => {
                let params: PayeeParams = params.read()?;
                result(&self.account(&params.locking_digest.0)?)
            }
            "getlog" => {
                let params: LogParams = params.read()?;
                result(&self.log(params.from, LOG_PAGE)?)
            }
            "getworkblock" => {
                let params: JobParams = params.read()?;
                result(&self.block(params.job)?)
            }
            "getparentblock" => {
                let params: JobParams = params.read()?;
                result(&self.parent_block(params.job)?)
            }
            _ => Err(RpcError::new(
                RpcError::UNKNOWN_METHOD,
                "there is no such method",
            )),
        }
    }
}
