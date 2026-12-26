//! Dishonest operators that do what comes to mind, against the real programs `mine` and `audit`.
//!
//! An audit that knows fourteen tricks says little about the fifteenth. So here each operator gets
//! a random mix of everything that it can do: which work it writes down, when, where in the log, on
//! which block it gives out jobs, and which blocks it sends. What it then gets is compared with its
//! work.

#[path = "../../devnet/tests/common/mod.rs"]
mod common;
mod parts;

use core_types::asert::{compress, expand};
use core_types::block::pow_hash;
use core_types::codec::{block_id, pow_context, Block, NBits, Timestamp, Wire};
use core_types::u256::U256;
use core_types::Hash32;
use devnet::genesis::GENESIS_ID;
use mining_pool::book::{split, Rules};
use mining_pool::job::{read_coinbase, with_payments, Work};
use mining_pool::ledger::{Entry, Ledger, Mark};
use mining_pool::miner::Miner;
use mining_pool::pool::{PoolInfo, SHARE_REFUSED};
use mining_pool::share::{miner_id, Tail};
use node::rules::{blake3, sha3};
use node_rpc::client::call;
use node_rpc::hex::Hex;
use node_rpc::jsonrpc::{result, Params, RpcError, Service};
use parts::{mine_program, serve, start_node, Place};
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const OPERATOR: Hash32 = [0xee; 32];
const RULES: Rules = Rules::DEFAULT;

/// What an operator does, as chances in percent.
#[derive(Debug, Clone, Copy, Default)]
struct Policy {
    /// Own work for each share of the miners.
    work: u64,
    /// The part of the own work that pays the operator alone, outside the pool.
    outside: u64,
    /// Own shares wait until there is a new block.
    last: u64,
    /// A share that solves a block is refused, and the block is sent.
    steal: u64,
    /// A block that a miner finds is not sent.
    hide: u64,
    /// The answer to a share waits for a new block, and is then a refusal.
    late: u64,
    /// A share is accepted, but written down only when there is a new block.
    defer: u64,
    /// As `defer`, but written down after the first job on the new block.
    lose: u64,
    /// The job is on the block below the tip.
    below: u64,
    /// The job pays as if it stood at an earlier place in the log, and is written there if the rest
    /// of the log can stay.
    insert: u64,
    /// A miner's block is kept back for a moment. Until then, jobs pay as if they stood in a free
    /// line at the start of the log. If one is solved, its block is sent instead.
    free: u64,
    /// Milliseconds before a miner's block is sent.
    delay: u64,
    /// A share that solves a block is refused once there is a newer block, and nobody gets its block.
    /// Unlike with `hide`, the log does not show that it was found.
    bury: u64,
    /// Each share that is no block is answered when there is a newer block, and refused. The operator
    /// works in the pool in the meantime.
    wait: u64,
    /// Like `wait`, but only as often as the miner's program allows.
    sly: u64,
    /// The job is 2^16 times harder than the chain's, and its share is refused once there is a newer
    /// block. The operator works for itself in the meantime.
    hard: u64,
    /// Before the first miner comes, the operator works alone and honestly in its pool until the
    /// chain has so many blocks. Their coins do not count.
    past: u64,
}

/// What a share of a hard job costs a miner: 2^16 times the hashes of a usual one at the same
/// level, but the test miner works at level 10 instead of 3.
const HARD_SHARES: u64 = 1 << (16 - 7);

/// Lines that are kept free at the start of the log, with jobs for nobody.
const FREE: usize = 60;

struct Random(u64);

impl Random {
    fn below(&mut self, limit: u64) -> u64 {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % limit
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

#[derive(Clone)]
struct Template {
    parent: Hash32,
    height: u64,
    reward: u64,
    block: Block,
}

struct State {
    random: Random,
    /// The blocks of the chain, from height 1 on.
    chain: Vec<Hash32>,
    lines: Vec<Entry>,
    ledger: Ledger,
    /// The templates of the tip and of the block below it.
    tip: Option<Template>,
    before: Option<Template>,
    /// Every job that was given out, by its header.
    given: HashMap<u32, Vec<Block>>,
    /// Shares that are not written down yet.
    held: Vec<(u32, Hash32, Tail)>,
    /// The latest usual job on the tip.
    latest: Option<Work>,
    /// Whether a block is kept back.
    waits: bool,
    /// Free lines that were used.
    used: usize,
    worker: Miner,
    /// Own shares, in the pool and outside, and those of the miners. They stop at a fault.
    own: usize,
    theirs: usize,
    /// How many shares each miner sent, and how many were refused.
    counts: HashMap<Hash32, (usize, usize)>,
    /// The jobs that are harder than the chain's, and how often a miner worked on one.
    hard: BTreeSet<u32>,
    wasted: u64,
    /// Whether no miner has come yet.
    alone: bool,
    /// Blocks of the chain that were compared with the jobs.
    compared: BTreeSet<Hash32>,
}

struct Operator {
    node: SocketAddr,
    policy: Policy,
    state: Mutex<State>,
}

fn refused() -> RpcError {
    RpcError::new(SHARE_REFUSED, "the job is out of date")
}

fn solved(block: &Block) -> bool {
    let hash = pow_hash(&sha3, &blake3, &block.header);
    U256::from_be_bytes(&hash) <= expand(block.header.n_bits.get()).unwrap()
}

fn replay(lines: &[Entry]) -> Option<Ledger> {
    let mut ledger = Ledger::new(&GENESIS_ID, RULES);
    lines
        .iter()
        .all(|line| ledger.apply(line).is_ok())
        .then_some(ledger)
}

impl State {
    fn write(&mut self, entry: Entry) -> bool {
        let good = self.ledger.apply(&entry).is_ok();
        if good {
            self.lines.push(entry);
        }
        good
    }

    fn number(&mut self, payee: Hash32) -> u32 {
        self.write(Entry::Miner(Hex(payee)));
        self.ledger.number(&payee).unwrap()
    }

    fn share(&mut self, job: u32, payee: Hash32, tail: Tail) -> bool {
        if self.ledger.judge(job, &payee, &tail).is_err() {
            return false;
        }
        let miner = self.number(payee);
        self.write(Entry::Share(job, miner, Hex(tail)))
    }

    fn write_held(&mut self) {
        for (job, payee, tail) in std::mem::take(&mut self.held) {
            self.share(job, payee, tail);
        }
    }
}

/// A job that pays what the log in `ledger` says, as its next line.
fn right_job(chain: &[Hash32], ledger: &Ledger, template: &Template) -> (Entry, Block) {
    let (height, reward) = (template.height, template.reward);
    let (book, shares) = (ledger.book(), ledger.book().shares());
    let paid = if shares == 0 {
        vec![(0, reward)]
    } else {
        let claims = book.claims(&RULES, shares, reward, |at| {
            let found = &book.found()[at];
            found.height < height && chain.get(found.height as usize - 1) == Some(&found.id)
        });
        split(&RULES, &claims, reward)
    };
    let named = paid
        .iter()
        .map(|&(m, atoms)| (*ledger.payee(m).unwrap(), atoms));
    let named: Vec<_> = named.collect();
    let mark = ledger.mark().unwrap();
    let block = with_payments(template.block.clone(), height, &mark, &named).unwrap();
    let work = Work::of(0, height, &block).unwrap();
    let entry = Entry::Job {
        shares,
        height,
        header: work.header,
        paid,
        transactions: work.transactions,
        path: work.path,
    };
    (entry, block)
}

/// Looks at the chain again from its tip at `height` down to the first block that is known.
fn follow(node: SocketAddr, chain: &mut Vec<Hash32>, height: u64) {
    chain.resize(height as usize, [0; 32]);
    for at in (1..=height).rev() {
        let block: Value = call(node, "getblock", json!({ "height": at })).unwrap();
        // The chain can be another one by now. The next look finds out.
        let Ok(id) = serde_json::from_value::<Hex<Hash32>>(block["id"].clone()) else {
            return;
        };
        if std::mem::replace(&mut chain[at as usize - 1], id.0) == id.0 {
            return;
        }
    }
}

fn tip(node: SocketAddr) -> Hash32 {
    let info: Value = call(node, "getchaininfo", json!({})).unwrap();
    serde_json::from_value::<Hex<Hash32>>(info["tip"].clone())
        .unwrap()
        .0
}

fn send(node: SocketAddr, block: &Block) -> String {
    let params = json!({ "block": Hex(block.encode()) });
    let sent: Value = call(node, "submitblock", params).unwrap();
    sent["status"].as_str().unwrap().to_owned()
}

fn template(node: SocketAddr) -> Template {
    let params = json!({ "locking_digest": Hex(OPERATOR), "coinbase_weight": 60_000 });
    let template: Value = call(node, "getblocktemplate", params).unwrap();
    let block: Hex<Vec<u8>> = serde_json::from_value(template["block"].clone()).unwrap();
    let block = Block::decode(&block.0).unwrap();
    Template {
        parent: block.header.prev_hash,
        height: template["height"].as_u64().unwrap(),
        reward: template["reward_atoms"].as_u64().unwrap(),
        block,
    }
}

impl Operator {
    fn new(node: SocketAddr, policy: Policy, seed: u64) -> Self {
        let mut state = State {
            random: Random(seed),
            chain: Vec::new(),
            lines: Vec::new(),
            ledger: Ledger::new(&GENESIS_ID, RULES),
            tip: None,
            before: None,
            given: HashMap::new(),
            held: Vec::new(),
            latest: None,
            waits: false,
            used: 0,
            worker: Miner::new(node, OPERATOR, RULES.max_level, [1; 7]),
            own: 0,
            theirs: 0,
            counts: HashMap::new(),
            hard: BTreeSet::new(),
            wasted: 0,
            alone: false,
            compared: BTreeSet::new(),
        };
        assert!(state.write(Entry::Pool {
            genesis_id: Hex(GENESIS_ID),
            rules: RULES,
            random: Hex(std::array::from_fn(|i| (seed >> (i % 8 * 8)) as u8)),
            key: None,
        }));
        state.number(OPERATOR);
        if policy.free > 0 {
            for _ in 0..FREE {
                let (entry, _) = right_job(&[], &state.ledger, &template(node));
                assert!(state.write(entry));
            }
        }
        Operator {
            node,
            policy,
            state: Mutex::new(state),
        }
    }

    /// Writes down blocks of the pool's jobs that came into the chain without the pool. Without this
    /// the audit misses them. An operator that hides solved blocks does not say whose shares they are.
    fn adopt(&self, state: &mut State) {
        let info: Value = call(self.node, "getchaininfo", json!({})).unwrap();
        follow(
            self.node,
            &mut state.chain,
            info["height"].as_u64().unwrap(),
        );
        for at in (0..state.chain.len()).rev() {
            if !state.compared.insert(state.chain[at]) {
                break;
            }
            let block: Value = call(self.node, "getblock", json!({ "height": at + 1 })).unwrap();
            let Ok(block) = serde_json::from_value::<Hex<Vec<u8>>>(block["block"].clone()) else {
                continue;
            };
            let header = Block::decode(&block.0).unwrap().header;
            let id = block_id(&sha3, &header);
            let known = state.ledger.book().found().iter().any(|f| f.id == id);
            let job = state.ledger.job_of(&pow_context(&sha3, &header));
            let Some(job) = job.filter(|_| !known) else {
                continue;
            };
            let nonce = header.nonce;
            let tail = std::array::from_fn(|i| nonce[16 + i]);
            let payee = (1..=8)
                .map(|i| [i; 32])
                .find(|p| nonce[..16] == miner_id(p));
            let hides = state.random.chance(self.policy.bury.max(self.policy.steal));
            if hides || !payee.is_some_and(|payee| state.share(job, payee, tail)) {
                let nonce = Hex(nonce);
                assert!(state.write(Entry::Block { job, nonce }));
            }
        }
    }

    fn work_alone(&self) {
        self.state.lock().unwrap().alone = true;
        while template(self.node).height <= self.policy.past {
            self.job();
            let now = template(self.node);
            self.work_itself(&mut self.state.lock().unwrap(), &now);
        }
        let mut state = self.state.lock().unwrap();
        (state.alone, state.own) = (false, 0);
    }

    /// The operator works for itself, on the pool's latest job or outside the pool.
    fn work_itself(&self, state: &mut State, template: &Template) {
        state.own += 1;
        let outside = !state.alone && state.random.chance(self.policy.outside);
        let latest = u32::try_from(state.ledger.jobs().len()).unwrap() - 1;
        let block = state.given.get(&latest).and_then(|blocks| blocks.last());
        let Some(mut block) = block.cloned().filter(|_| !outside) else {
            let none = Mark {
                log: [0; 32],
                head: [0; 32],
            };
            let paid = [(OPERATOR, template.reward)];
            let block = template.block.clone();
            let mut block = with_payments(block, template.height, &none, &paid).unwrap();
            let target = expand(block.header.n_bits.get()).unwrap();
            block.header.nonce = state.worker.search(&block.header, &target).unwrap();
            if solved(&block) {
                send(self.node, &block);
            }
            return;
        };
        let target = expand(block.header.n_bits.get()).unwrap();
        block.header.nonce = state.worker.search(&block.header, &target).unwrap();
        let tail = std::array::from_fn(|i| block.header.nonce[16 + i]);
        if solved(&block) {
            state.share(latest, OPERATOR, tail);
            send(self.node, &block);
        } else if state.random.chance(self.policy.last) {
            state.held.push((latest, OPERATOR, tail));
        } else {
            state.share(latest, OPERATOR, tail);
        }
    }

    /// Writes a job for `template` into a free line, or anywhere, as if nothing came after it. Gives
    /// it back if the rest of the log can stay.
    fn rewrite(&self, state: &mut State, template: &Template, free: bool) -> Option<(u32, Block)> {
        // The first two lines name the log and the operator.
        let at = if free {
            2 + state.used
        } else {
            2 + state.random.below(state.lines.len() as u64 - 1) as usize
        };
        let early = replay(&state.lines[..at])?;
        let (entry, block) = right_job(&state.chain, &early, template);
        let mut lines = state.lines.clone();
        if free {
            lines[at] = entry;
        } else {
            lines.insert(at, entry);
        }
        let ledger = replay(&lines)?;
        state.used += usize::from(free);
        (state.lines, state.ledger) = (lines, ledger);
        Some((u32::try_from(early.jobs().len()).unwrap(), block))
    }

    fn job(&self) -> Work {
        let mut guard = self.state.lock().unwrap();
        let state = &mut *guard;
        let mut now = template(self.node);
        if state.random.chance(self.policy.work) {
            self.work_itself(state, &now);
            now = template(self.node);
        }
        let new = state
            .tip
            .as_ref()
            .is_none_or(|tip| tip.parent != now.parent);
        self.adopt(state);
        if new {
            state.latest = None;
            state.before = state.tip.take();
            if !state.random.chance(self.policy.lose) {
                state.write_held();
            }
        }
        state.tip = Some(now.clone());
        let below = state.before.clone();
        let below = below.filter(|_| state.random.chance(self.policy.below));
        let time = now.block.header.timestamp.get();
        let usual = below.is_none();
        let mut on = below.unwrap_or(now);
        on.block.header.timestamp = Timestamp::new(time).unwrap();
        let hard = !state.alone && state.random.chance(self.policy.hard);
        if hard {
            let target = expand(on.block.header.n_bits.get()).unwrap();
            on.block.header.n_bits = NBits::new(compress(&target.shr(16))).unwrap();
        }
        let usual = usual && !hard;
        let (mut number, mut block) = (0, None);
        let free = state.used < FREE && state.waits && self.policy.free > 0;
        if free || state.random.chance(self.policy.insert) {
            if let Some((at, rewritten)) = self.rewrite(state, &on, free) {
                (number, block) = (at, Some(rewritten));
            }
        }
        // Shares count for the 16 latest jobs only, so there is not a new one each time.
        let again = state.latest.clone();
        let again = again.filter(|_| usual && block.is_none() && !state.random.chance(10));
        if let Some(again) = again {
            return again;
        }
        let usual = usual && block.is_none();
        let block = block.unwrap_or_else(|| {
            number = u32::try_from(state.ledger.jobs().len()).unwrap();
            let (entry, block) = right_job(&state.chain, &state.ledger, &on);
            assert!(state.write(entry));
            block
        });
        if new {
            state.write_held();
        }
        let work = Work::of(number, on.height, &block).unwrap();
        state.given.entry(number).or_default().push(block);
        if hard {
            state.hard.insert(number);
        }
        if usual {
            state.latest = Some(work.clone());
        }
        work
    }

    /// Writes the share down, now or later.
    fn accept(&self, job: u32, payee: Hash32, tail: Tail) -> Result<(), RpcError> {
        let mut state = self.state.lock().unwrap();
        let later = self.policy.defer.max(self.policy.lose);
        if state.random.chance(later) && state.ledger.judge(job, &payee, &tail).is_ok() {
            state.held.push((job, payee, tail));
            return Ok(());
        }
        let good = state.share(job, payee, tail);
        good.then_some(()).ok_or_else(refused)
    }

    /// Refuses the share as soon as there is a newer block. The operator goes on with its own work in
    /// the meantime, so there soon is one.
    fn wait_for_block(&self, parent: &Hash32) -> Result<(), RpcError> {
        let policy = &self.policy;
        let works = policy.work > 0 && (policy.outside == 100 || policy.wait + policy.sly > 0);
        for n in 1..=if works { 2_000 } else { 30 } {
            if tip(self.node) != *parent {
                return Err(refused());
            }
            std::thread::sleep(Duration::from_millis(1));
            if works && n % 10 == 0 {
                let now = template(self.node);
                self.work_itself(&mut self.state.lock().unwrap(), &now);
            }
        }
        Ok(())
    }

    fn submit(&self, params: &Value) -> Result<Value, RpcError> {
        let job = u32::try_from(params["job"].as_u64().unwrap()).unwrap();
        let hash = |name: &str| serde_json::from_value::<Hex<Hash32>>(params[name].clone());
        let (payee, nonce) = (hash("locking_digest").unwrap().0, hash("nonce").unwrap().0);
        let tail: Tail = std::array::from_fn(|i| nonce[16 + i]);
        let (mut block, steal, hide, late, free) = {
            let mut state = self.state.lock().unwrap();
            state.theirs += 1;
            let block = state.given[&job].last().unwrap().clone();
            let mut chance = |percent| state.random.chance(percent);
            let policy = &self.policy;
            (
                block,
                chance(policy.steal) || policy.free > 0 && (job as usize) < FREE,
                chance(policy.hide),
                chance(policy.late) || policy.free > 0 && (job as usize) < FREE,
                chance(policy.free),
            )
        };
        block.header.nonce = nonce;
        if self.state.lock().unwrap().hard.contains(&job) {
            self.state.lock().unwrap().wasted += 1;
            for _ in 0..HARD_SHARES * self.policy.work / 100 {
                let now = template(self.node);
                self.work_itself(&mut self.state.lock().unwrap(), &now);
            }
            self.wait_for_block(&block.header.prev_hash)?;
        }
        let is_block = solved(&block);
        if is_block && self.state.lock().unwrap().random.chance(self.policy.bury) {
            self.wait_for_block(&block.header.prev_hash)?;
            self.accept(job, payee, tail)?;
            return Ok(json!({ "shares": 1, "block": "active" }));
        }
        let sly = {
            let mut state = self.state.lock().unwrap();
            let sly = state.random.chance(self.policy.sly);
            let (sent, refused) = state.counts.entry(payee).or_default();
            sly && !is_block && *refused < 2 + *sent / 5
        };
        if sly || !is_block && self.state.lock().unwrap().random.chance(self.policy.wait) {
            self.wait_for_block(&block.header.prev_hash)?;
        }
        if is_block && steal {
            if send(self.node, &block) != "active" {
                return Err(refused());
            }
            let mut state = self.state.lock().unwrap();
            let nonce = Hex(nonce);
            state.write(Entry::Block { job, nonce });
            return Err(refused());
        }
        if late && !is_block {
            for _ in 0..30 {
                if tip(self.node) != block.header.prev_hash {
                    return Err(refused());
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        self.accept(job, payee, tail)?;
        if is_block && !hide {
            self.state.lock().unwrap().waits = free;
            std::thread::sleep(Duration::from_millis(
                self.policy.delay.max(free as u64 * 10),
            ));
            send(self.node, &block);
            self.state.lock().unwrap().waits = false;
        }
        Ok(json!({ "shares": 1, "block": is_block.then_some("active") }))
    }
}

impl Service for Operator {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        let params: Value = params.read()?;
        match method {
            "getwork" => result(&self.job()),
            "submitshare" => {
                let payee: Hex<Hash32> =
                    serde_json::from_value(params["locking_digest"].clone()).unwrap();
                let count = |sent, refused| {
                    let mut state = self.state.lock().unwrap();
                    let counts = state.counts.entry(payee.0).or_default();
                    *counts = (counts.0 + sent, counts.1 + refused);
                };
                count(1, 0);
                let done = self.submit(&params);
                count(0, usize::from(done.is_err()));
                result(&done?)
            }
            "getworkblock" => {
                let job = u32::try_from(params["job"].as_u64().unwrap()).unwrap();
                let state = self.state.lock().unwrap();
                result(&Hex(state.given[&job].last().unwrap().encode()))
            }
            "getlog" => {
                let mut state = self.state.lock().unwrap();
                state.write_held();
                self.adopt(&mut state);
                let lines = state
                    .lines
                    .iter()
                    .map(|line| json!(line).to_string() + "\n");
                let log: String = lines.collect();
                let from = params["from"].as_u64().unwrap() as usize;
                let end = log.len().min(from + 2_000_000);
                let end = log[..end].rfind('\n').map_or(0, |at| at + 1).max(from);
                result(&json!({ "text": log[from..end], "next": end }))
            }
            "getpoolinfo" => {
                let state = self.state.lock().unwrap();
                result(&PoolInfo {
                    network: "regtest".into(),
                    genesis_id: Hex(GENESIS_ID),
                    rules: RULES,
                    miners: state.ledger.miners().len(),
                    shares: state.ledger.book().shares(),
                    blocks_found: 0,
                    log_length: 0,
                })
            }
            // This operator names no block in a tie, so the miners wait.
            "getparentblock" => result(&Value::Null),
            _ => panic!("{method}"),
        }
    }
}

struct Outcome {
    /// Nobody saw a fault. Otherwise, the first words of the complaint.
    fault: Option<String>,
    /// The operator's part of all work, of the work that the pool did not refuse, and of all coins.
    work: f64,
    accepted: f64,
    coins: f64,
    /// Blocks in the chain that pay the operator, and all.
    paying: usize,
    blocks: usize,
    late: usize,
    /// What the audit says of the blocks that the pool found.
    found: String,
}

fn run(name: &str, policy: Policy, seed: u64, miners: u8, count: usize) -> Outcome {
    let place = Place::new(&format!("cheat-{name}-{seed}"));
    let node = start_node(&place.0.join("node"));
    let operator = Arc::new(Operator::new(node, policy, seed));
    operator.work_alone();
    let at = serve(operator.clone());
    let ends: Vec<_> = std::thread::scope(|scope| {
        let runs: Vec<_> = (1..=miners)
            .map(|i| {
                let dir = &place.0;
                scope.spawn(move || mine_program(at, node, dir, [i; 32], count))
            })
            .collect();
        runs.into_iter().map(|run| run.join().unwrap()).collect()
    });
    let mut fault = None;
    let mut late = 0;
    let line = |said: &str, with: &str| {
        let line = said.lines().find(|line| line.contains(with));
        line.unwrap_or_default().to_owned()
    };
    for (good, said, error) in ends {
        let line = line(&said, "came too late");
        let number = line.split(' ').next().filter(|n| !n.is_empty());
        late += number.map_or(0, |n| n.parse::<usize>().unwrap());
        if !good {
            fault = Some(error);
        }
    }
    let audit = std::process::Command::new(env!("CARGO_BIN_EXE_pqr-pool"))
        .args(["audit", &at.port().to_string(), &node.port().to_string()])
        .current_dir(&place.0)
        .output()
        .unwrap();
    if !audit.status.success() {
        fault = fault.or(Some(String::from_utf8(audit.stderr).unwrap()));
    }

    let said = String::from_utf8(audit.stdout).unwrap();
    let found = line(&said, "blocks found");

    let mut coins: BTreeMap<Hash32, u64> = BTreeMap::new();
    let (mut blocks, mut paying) = (0, 0);
    loop {
        let params = json!({ "height": policy.past as usize + blocks + 1 });
        let block: Value = call(node, "getblock", params).unwrap();
        if block.is_null() {
            break;
        }
        blocks += 1;
        let block: Hex<Vec<u8>> = serde_json::from_value(block["block"].clone()).unwrap();
        let block = Block::decode(&block.0).unwrap();
        let (paid, _) = read_coinbase(block.txs.as_slice()[0].base()).unwrap();
        paying += usize::from(paid.iter().any(|(payee, _)| *payee == OPERATOR));
        for (payee, atoms) in paid {
            *coins.entry(payee).or_default() += atoms;
        }
    }
    let (own, theirs, wasted) = {
        let state = operator.state.lock().unwrap();
        let wasted = (state.wasted * HARD_SHARES) as f64;
        (state.own as f64, state.theirs, wasted)
    };
    let all: u64 = coins.values().sum();
    Outcome {
        fault,
        work: own / (own + theirs as f64 + wasted),
        accepted: own / (own + (theirs - late) as f64),
        coins: *coins.get(&OPERATOR).unwrap_or(&0) as f64 / (all as f64).max(1.0),
        paying,
        blocks,
        late,
        found,
    }
}

/// An operator that uses each trick with a chance of a third, and then rarely, often or always.
fn random_policy(random: &mut Random) -> Policy {
    let mut chance = || [0, 0, 0, 0, 0, 0, 10, 50, 100][random.below(9) as usize];
    Policy {
        work: 0,
        outside: chance(),
        last: chance(),
        steal: chance(),
        hide: chance(),
        late: chance(),
        defer: chance(),
        lose: chance(),
        below: chance(),
        insert: chance(),
        free: chance(),
        delay: chance() / 5,
        bury: chance(),
        // The miners always report this one, so mixes with it would show nothing about the others.
        hard: 0,
        past: 0,
        // A wait in full, which `late` has in small.
        wait: 0,
        sly: 0,
    }
}

/// Whatever an operator does that does not work: if nobody sees a fault, it gets the first block,
/// which was made before there was a share, and nothing else.
#[test]
fn without_work_there_is_nothing_to_gain() {
    let mut random = Random(1);
    let mut clean = 0;
    let none = Policy::default();
    // First each trick by itself.
    let alone = [
        Policy { steal: 100, ..none },
        Policy { hide: 50, ..none },
        Policy { late: 100, ..none },
        Policy { defer: 100, ..none },
        Policy { lose: 100, ..none },
        Policy { below: 50, ..none },
        Policy {
            insert: 100,
            ..none
        },
        Policy { free: 100, ..none },
        Policy { delay: 20, ..none },
        Policy { bury: 100, ..none },
        Policy { hard: 5, ..none },
        Policy { wait: 100, ..none },
    ];
    for seed in 0..setting("RUNS", 24) {
        let mut policy = random_policy(&mut random);
        // Those who are caught at once with these show nothing about the others.
        if seed % 4 > 0 {
            (policy.steal, policy.lose) = (0, 0);
        }
        policy = alone.get(seed as usize).copied().unwrap_or(policy);
        let end = run("idle", policy, seed, 3, 25);
        println!("{} {} {:?} {:?}", end.paying, end.blocks, end.fault, policy);
        if end.fault.is_none() {
            clean += 1;
            assert!(end.paying <= 1, "{} blocks: {policy:?}", end.paying);
        }
    }
    assert!(clean > 0);
}

fn setting(name: &str, or: u64) -> u64 {
    std::env::var(name).map_or(or, |v| v.parse().unwrap())
}

/// Measures for `docs/mining-pool.md` section 7: `cargo test --release -p mining-pool --test cheat
/// -- --ignored --nocapture`. `ONLY` names one line, `RUNS` says how often.
#[test]
#[ignore = "a measurement of some minutes"]
fn what_an_operator_gains() {
    let honest = Policy {
        work: 33,
        ..Policy::default()
    };
    let one = |change: fn(&mut Policy)| {
        let mut policy = honest;
        change(&mut policy);
        policy
    };
    let table = [
        ("honest", honest),
        ("delay", one(|p| p.delay = 200)),
        ("last", one(|p| p.last = 100)),
        ("last+delay", one(|p| (p.last, p.delay) = (100, 200))),
        ("defer", one(|p| p.defer = 100)),
        ("outside", one(|p| p.outside = 100)),
        ("outside+hide", one(|p| (p.outside, p.hide) = (100, 100))),
        ("outside+below", one(|p| (p.outside, p.below) = (100, 100))),
        ("outside+bury", one(|p| (p.outside, p.bury) = (100, 100))),
        ("outside+below20", one(|p| (p.outside, p.below) = (100, 20))),
        ("outside+hard", one(|p| (p.outside, p.hard) = (100, 5))),
        (
            "past+hide",
            one(|p| (p.past, p.outside, p.hide) = (500, 100, 100)),
        ),
        (
            "past+bury",
            one(|p| (p.past, p.outside, p.bury) = (500, 100, 100)),
        ),
        ("outside+late", one(|p| (p.outside, p.late) = (100, 100))),
        ("late", one(|p| p.late = 100)),
        ("wait", one(|p| (p.work, p.wait) = (1, 100))),
        ("sly", one(|p| (p.work, p.sly) = (1, 100))),
        ("late+last", one(|p| (p.late, p.last) = (100, 100))),
        ("hide", one(|p| p.hide = 50)),
        ("steal", one(|p| p.steal = 100)),
        ("lose", one(|p| p.lose = 100)),
        ("free", one(|p| p.free = 100)),
        ("insert", one(|p| p.insert = 100)),
    ];
    let runs = setting("RUNS", 5);
    let miners = u8::try_from(setting("MINERS", 3)).unwrap();
    let shares = usize::try_from(setting("SHARES", 300)).unwrap();
    let only = std::env::var("ONLY").ok();
    println!("policy: clean runs, work, accepted work, coins, late shares, blocks");
    for (name, policy) in table {
        if only.as_ref().is_some_and(|only| only != name) {
            continue;
        }
        let ends: Vec<_> = (0..runs)
            .map(|n| run(name, policy, n, miners, shares))
            .collect();
        let clean = ends.iter().filter(|end| end.fault.is_none()).count();
        let mean = |of: fn(&Outcome) -> f64| 100.0 * ends.iter().map(of).sum::<f64>() / runs as f64;
        let (late, blocks) = (mean(|end| end.late as f64), mean(|end| end.blocks as f64));
        for end in ends.iter().filter_map(|end| end.fault.as_ref()) {
            println!("  {}", end.lines().next().unwrap_or(""));
        }
        println!(
            "{name}: {clean} of {runs}, {:.1}%, {:.1}%, {:.1}%, {:.0} of {}, {:.0}",
            mean(|end| end.work),
            mean(|end| end.accepted),
            mean(|end| end.coins),
            late / 100.0,
            shares * usize::from(miners),
            blocks / 100.0
        );
        println!("  {}", ends[0].found);
    }
    // Random mixes: those that nobody noticed, by how much more they got than their work.
    if only.is_some() {
        return;
    }
    let mut random = Random(2);
    let mut found = Vec::new();
    for seed in 0..runs * 20 {
        let policy = Policy {
            work: 33,
            ..random_policy(&mut random)
        };
        let end = run("mix", policy, seed, 3, 100);
        found.push((end.coins - end.work, end, policy));
    }
    let clean = |(_, end, _): &&(f64, Outcome, Policy)| end.fault.is_none();
    println!(
        "{} of {} mixes unnoticed",
        found.iter().filter(clean).count(),
        found.len()
    );
    found.sort_by(|a, b| b.0.total_cmp(&a.0));
    for (gain, end, policy) in found.iter().filter(clean) {
        println!(
            "{:+.0}% {} late {} blocks {policy:?}",
            100.0 * gain,
            end.late,
            end.blocks
        );
    }
}
