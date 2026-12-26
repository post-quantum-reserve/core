//! A pool on a local test network, through real connections: node, pool, miners and auditor.

#[path = "../../devnet/tests/common/mod.rs"]
mod common;
mod parts;

use common::{created, owner, spend, Twist, FEE, NOW};
use core_types::asert::expand;
use core_types::codec::{pow_context, Block, NBits, Timestamp, Transaction, Wire};
use core_types::emission::subsidy_at_height;
use core_types::u256::U256;
use core_types::weight::W_MAX;
use core_types::Hash32;
use devnet::genesis::GENESIS_ID;
use mining_pool::audit::{audit, chain_height, copy_log, Report, Seen};
use mining_pool::book::Rules;
use mining_pool::job::{coinbase_weight, read_coinbase, with_payments, Work};
use mining_pool::journal::parse;
use mining_pool::ledger::{Entry, Fault, Ledger, Mark};
use mining_pool::miner::Miner;
use mining_pool::pool::{AccountInfo, LogPage, Pool, PoolInfo, LOG_NAME, NOT_READY, SHARE_REFUSED};
use mining_pool::share::{miner_id, nonce, share_target, tail, Tail};
use node::rules::sha3;
use node_rpc::client::{call, CallError};
use node_rpc::hex::Hex;
use node_rpc::jsonrpc::{result, Params, RpcError, Service};
use node_rpc::mining::solve;
use parts::{mine_program, node_with, serve, start_node, ticking, Place};
use serde_json::value::RawValue;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

struct Network {
    node: SocketAddr,
    pool: Arc<Pool>,
    at: SocketAddr,
    place: Place,
}

const RULES: Rules = Rules {
    usual_payees: 3,
    ..Rules::DEFAULT
};

fn network(name: &str) -> Network {
    network_with(name, ticking)
}

fn network_with(name: &str, clock: fn() -> u64) -> Network {
    let place = Place::new(name);
    let node = node_with(&place.0.join("node"), clock);
    let pool = Arc::new(Pool::open(&place.0.join("pool"), node, RULES).unwrap());
    let at = serve(pool.clone());
    Network {
        node,
        pool,
        at,
        place,
    }
}

impl Network {
    fn miner(&self, payee: Hash32, level: u8) -> Miner {
        Miner::new(self.at, payee, level, [0; 7])
    }

    /// One share each in turn, with a new job after each, until the pool has found `blocks` blocks.
    fn mine(&self, miners: &mut [Miner], blocks: usize) {
        let goal = self.pool.info().unwrap().blocks_found + blocks;
        for at in (0..miners.len()).cycle() {
            let accepted = miners[at].step().unwrap();
            assert!(accepted.block.is_none_or(|status| status == "active"));
            self.pool.refresh().unwrap();
            if self.pool.info().unwrap().blocks_found >= goal {
                return;
            }
        }
    }

    fn block(&self, height: u64) -> Block {
        let at: Value = call(self.node, "getblock", json!({ "height": height })).unwrap();
        decode(&at["block"])
    }

    fn height(&self) -> u64 {
        let info: Value = call(self.node, "getchaininfo", json!({})).unwrap();
        info["height"].as_u64().unwrap()
    }

    fn log(&self) -> String {
        let page: LogPage = call(self.at, "getlog", json!({ "from": 0 })).unwrap();
        assert_eq!(page.next, page.text.len() as u64);
        page.text
    }

    fn audit(&self) -> Report {
        audit_now(RULES, &self.log(), self.node)
    }

    fn balance(&self, payee: Hash32) -> i64 {
        let params = json!({ "locking_digest": Hex(payee) });
        let info: AccountInfo = call(self.at, "getaccount", params).unwrap();
        info.balance_atoms
    }

    fn submit(&self, job: u32, payee: Hash32, nonce: Hash32) -> Result<Value, CallError> {
        let share = json!({ "job": job, "locking_digest": Hex(payee), "nonce": Hex(nonce) });
        call(self.at, "submitshare", share)
    }
}

fn decode(block: &Value) -> Block {
    let bytes = node_rpc::hex::decode(block.as_str().unwrap()).unwrap();
    Block::decode(&bytes).unwrap()
}

fn audit_now(rules: Rules, log: &str, node: SocketAddr) -> Report {
    audit(rules, log, node, chain_height(node).unwrap()).unwrap()
}

type Payments = Vec<(Hash32, u64)>;

fn payments(block: &Block) -> Payments {
    read_coinbase(block.txs.as_slice()[0].base()).unwrap().0
}

fn refused(answer: Result<Value, CallError>) -> String {
    match answer {
        Err(CallError::Refused {
            code: SHARE_REFUSED,
            message,
        }) => message,
        other => panic!("{other:?}"),
    }
}

/// Five miners, of whom three fit into a usual block. Every block pays its whole reward to them,
/// the auditor agrees, and the pool goes on after a restart with the same balances.
#[test]
fn miners_are_paid_by_the_blocks() {
    let net = network("paid");
    let payees: Vec<Hash32> = (1..=5).map(|i| [i; 32]).collect();
    let mut miners: Vec<_> = (0..)
        .zip(&payees)
        .map(|(i, payee)| net.miner(*payee, i % 4))
        .collect();
    net.mine(&mut miners, 40);
    assert_eq!(net.height(), 40);
    for height in 1..=40 {
        let paid = payments(&net.block(height));
        let total: u64 = paid.iter().map(|(_, atoms)| atoms).sum();
        assert_eq!(total, subsidy_at_height(height));
        assert!(paid.iter().all(|(payee, _)| payees.contains(payee)));
    }
    let report = net.audit();
    assert_eq!(report.faults, [""; 0]);
    assert_eq!((report.blocks_found, report.blocks_active), (40, 40));
    assert_eq!(report.balances.iter().map(|(_, a)| a).sum::<i64>(), 0);
    let balances = payees.iter().map(|payee| net.balance(*payee));
    let balances: Vec<_> = balances.collect();
    let open = payees.iter().copied().zip(balances.iter().copied());
    let open: Vec<_> = open.filter(|(_, atoms)| *atoms != 0).collect();
    assert!(!open.is_empty());
    assert_eq!(report.balances, open);
    // The first byte of a share says how often a block's worth is halved.
    let log = net.log();
    let worth = log.lines().map(|line| match parse(line).unwrap() {
        Entry::Share(_, _, tail) => 1.0 / f64::from(1 << tail.0[0]),
        _ => 0.0,
    });
    assert_eq!(report.units as f64 / 4_294_967_296.0, worth.sum::<f64>());

    // A line that was being written when the computer stopped does not matter.
    let Network {
        node, pool, place, ..
    } = net;
    // The server's thread still holds the old pool and its lock, so the new one gets a copy.
    drop(pool);
    let copy = place.0.join("copy");
    std::fs::create_dir(&copy).unwrap();
    std::fs::write(copy.join(LOG_NAME), format!("{log}{{\"share\":[1")).unwrap();
    let other = Pool::open(&copy, node, Rules::DEFAULT).err().unwrap();
    assert!(other.to_string().contains("must name this chain"));
    let locked = Pool::open(&place.0.join("pool"), node, RULES);
    assert!(locked.err().unwrap().to_string().contains("another pool"));
    let pool = Arc::new(Pool::open(&copy, node, RULES).unwrap());
    let net = Network {
        node,
        at: serve(pool.clone()),
        pool,
        place,
    };
    assert_eq!(net.log(), log);
    net.pool.refresh().unwrap();
    let after: Vec<_> = payees.iter().map(|payee| net.balance(*payee)).collect();
    assert_eq!(after, balances);
    let mut miners = [net.miner(payees[0], 3), net.miner([9; 32], 3)];
    net.mine(&mut miners, 5);
    assert_eq!(net.audit().faults, [""; 0]);
}

/// What the pool refuses, and what it says.
#[test]
fn bad_shares_are_refused() {
    let net = network("bad");
    let (payee, other) = ([1; 32], [2; 32]);
    let mut miner = net.miner(payee, 3);
    let work = miner.work().unwrap();
    let checked = work.check().unwrap();
    let good = no_block(&mut miner, &work);
    // The numbers in docs/mining-pool.md.
    assert_eq!((NOT_READY, SHARE_REFUSED), (-32010, -32011));
    let stolen = refused(net.submit(work.job, other, good));
    assert_eq!(stolen, "the nonce belongs to another miner");
    // With the thief's name in the nonce, it is another hash.
    let mut renamed = good;
    renamed[..16].copy_from_slice(&miner_id(&other));
    let weak = |level: u8| {
        let goal = share_target(&checked.target, level).unwrap();
        let mut header = checked.header.clone();
        let nonces = (0..).map(|counter| nonce(&other, &tail(level, [7; 7], counter)));
        let mut weak = nonces.filter(|nonce| {
            header.nonce = *nonce;
            U256::from_be_bytes(&pow(&header)) > goal
        });
        weak.next().unwrap()
    };
    for level in [0, 3] {
        let message = refused(net.submit(work.job, other, weak(level)));
        assert_eq!(message, "the hash is not good enough for its level");
    }
    for level in [4, 10, 11, 255] {
        let high = nonce(&payee, &tail(level, [0; 7], 0));
        let message = refused(net.submit(work.job, payee, high));
        assert_eq!(message, "the level is too high");
    }
    assert_eq!(net.pool.info().unwrap().shares, 0);
    // Only the one that the first job pays.
    assert_eq!(net.pool.info().unwrap().miners, 1);
    assert_eq!(net.submit(work.job, payee, good).unwrap()["shares"], 1);
    let again = refused(net.submit(work.job, payee, good));
    assert_eq!(again, "it was sent before");
    // Sixteen jobs count. The next one pushes the first one out.
    let fresh = |miner: &mut Miner| miner.search(&checked.header, &checked.target).unwrap();
    for _ in 0..15 {
        net.pool.refresh().unwrap();
    }
    let late = fresh(&mut miner);
    net.pool.refresh().unwrap();
    assert_eq!(
        refused(net.submit(work.job, payee, late)),
        "the job is out of date"
    );
    assert_eq!(net.audit().faults, [""; 0]);
}

/// A nonce that is good at the miner's level, but no block, so that the job stays.
fn no_block(miner: &mut Miner, work: &Work) -> Hash32 {
    let mut checked = work.check().unwrap();
    loop {
        let nonce = miner.search(&checked.header, &checked.target).unwrap();
        checked.header.nonce = nonce;
        if !core_types::block::pow_valid(&pow(&checked.header), checked.header.n_bits.get()) {
            return nonce;
        }
    }
}

fn pow(header: &core_types::codec::BlockHeader) -> Hash32 {
    core_types::block::pow_hash(&node::rules::sha3, &node::rules::blake3, header)
}

/// A pool's block that leaves the chain has paid nobody, so its balances are undone. They come back
/// with the block.
#[test]
fn a_lost_block_did_not_pay() {
    let net = network("lost");
    let mut miners: Vec<_> = (1..=5).map(|i| net.miner([i; 32], i % 4)).collect();
    net.mine(&mut miners, 10);
    let balances = |net: &Network| -> Vec<i64> { (1..=5).map(|i| net.balance([i; 32])).collect() };
    let before = balances(&net);
    net.mine(&mut miners, 1);
    let lost = net.block(11);
    // One share for a job on the block that will be lost.
    let work = miners[4].work().unwrap();
    assert_eq!(work.height, 12);
    let nonce = no_block(&mut miners[4], &work);
    net.submit(work.job, [5; 32], nonce).unwrap();
    assert_eq!(net.audit().shares_off_chain, 0);

    // Another miner's two blocks replace it.
    let other = start_node(&net.place.0.join("other"));
    let send = |node: SocketAddr, block: &Block| {
        let params = json!({ "block": Hex(block.encode()) });
        let answer: Value = call(node, "submitblock", params).unwrap();
        answer["status"].as_str().unwrap().to_owned()
    };
    for height in 1..=10 {
        assert_eq!(send(other, &net.block(height)), "active");
    }
    let mut rivals: Vec<Block> = Vec::new();
    for _ in 0..2 {
        rivals.push(mine_alone(other));
        assert_eq!(send(other, &rivals[rivals.len() - 1]), "active");
    }
    assert_eq!(send(net.node, &rivals[0]), "side_branch");
    assert_eq!(send(net.node, &rivals[1]), "active");
    assert!(!net.pool.up_to_date().unwrap());
    net.pool.refresh().unwrap();
    assert!(net.pool.up_to_date().unwrap());
    assert_eq!(balances(&net), before);
    let report = net.audit();
    assert_eq!(report.faults, [""; 0]);
    assert_eq!((report.blocks_found, report.blocks_active), (11, 10));
    assert_eq!(report.shares_off_chain, 1);

    // The pool goes on from there.
    net.mine(&mut miners, 3);
    let report = net.audit();
    assert_eq!(report.faults, [""; 0]);
    assert_eq!((report.blocks_found, report.blocks_active), (14, 13));
    assert!(net.height() == 15 && net.block(11) != lost);
}

/// The node's own block, with its proof of work.
fn mine_alone(node: SocketAddr) -> Block {
    let params = json!({ "locking_digest": Hex(owner()) });
    let template: Value = call(node, "getblocktemplate", params).unwrap();
    let mut bytes = decode(&template["block"]).encode();
    assert!(solve(&mut bytes, &common::target(&template), 100_000));
    Block::decode(&bytes).unwrap()
}

/// A miner can send a block to the network and say nothing to the pool. The block has paid credits,
/// so the pool must find it, or it would pay them again.
#[test]
fn a_block_that_the_pool_was_not_told_of_counts() {
    let net = network("untold");
    let mut miners: Vec<_> = (1..=5).map(|i| net.miner([i; 32], i % 4)).collect();
    net.mine(&mut miners, 6);
    let work = miners[0].work().unwrap();
    let whole: Value = call(net.at, "getworkblock", json!({ "job": work.job })).unwrap();
    let mut block = decode(&whole);
    let checked = work.check().unwrap();
    // A nonce of nobody.
    let mut bytes = block.encode();
    assert!(solve(&mut bytes, &checked.target, 100_000));
    block = Block::decode(&bytes).unwrap();
    let log = net.log();
    let sent: Value = call(net.node, "submitblock", json!({ "block": Hex(bytes) })).unwrap();
    assert_eq!(sent["status"], "active");

    let missing = audit_now(RULES, &log, net.node).faults;
    assert_eq!(missing, ["block 7: it is missing in the log"]);
    // Not if the log was copied when the chain had six blocks.
    let earlier = audit(RULES, &log, net.node, 6).unwrap();
    assert_eq!(earlier.faults, [""; 0]);
    assert_eq!((earlier.log_height, earlier.chain_height), (7, 6));
    net.pool.refresh().unwrap();
    assert_eq!(net.pool.info().unwrap().blocks_found, 7);
    let report = net.audit();
    assert_eq!(report.faults, [""; 0]);
    assert_eq!(report.blocks_active, 7);
    assert_eq!(payments(&net.block(7)), payments(&block));
    net.mine(&mut miners, 2);
    assert_eq!(net.audit().faults, [""; 0]);
}

/// Each miner notices a hidden job or share of its own, and nobody else's.
#[test]
fn miners_find_their_work_in_the_log() {
    let net = network("own");
    let mut miners: Vec<_> = (1..=3).map(|i| net.miner([i; 32], 3)).collect();
    net.mine(&mut miners, 3);
    let log = net.log();
    let lines: Vec<&str> = log.lines().collect();
    let complaints = |at: usize, line: &str| -> Vec<Option<String>> {
        let mut lines = lines.clone();
        lines[at] = line;
        let log = lines.join("\n");
        miners.iter().map(|m| m.check_log(&log).err()).collect()
    };
    let last = |kind: &str| {
        lines
            .iter()
            .rposition(|line| line.starts_with(kind))
            .unwrap()
    };
    let share = last("{\"share\"");
    assert_eq!(complaints(share, lines[share]), [None, None, None]);

    // A new miner's line in place of the share, so that no number changes.
    let stranger = json!({ "miner": Hex([0x77; 32]) }).to_string();
    let found = complaints(share, &stranger);
    let lacks = "the pool's log lacks 0 job(s) and 1 share(s) of this miner";
    let whose: Value = serde_json::from_str(lines[share]).unwrap();
    // Everybody comes in turn, so the miners' numbers are in the order of the list.
    let whose = whose["share"][1].as_u64().unwrap();
    for (at, complaint) in (0..).zip(&found) {
        let expected = (at == whose).then_some(lacks);
        assert_eq!(complaint.as_deref(), expected);
    }

    // The first job had only the first miner's work. Its header changes.
    let job = lines
        .iter()
        .position(|l| l.starts_with("{\"job\""))
        .unwrap();
    let mut changed: Value = serde_json::from_str(lines[job]).unwrap();
    changed["job"]["header"] = json!(Hex([1; 112]));
    let lacks = "the pool's log lacks 1 job(s) and 0 share(s) of this miner";
    let found = complaints(job, &changed.to_string());
    assert_eq!(found, [Some(lacks.to_owned()), None, None]);
}

/// A node that can be told not to take blocks.
struct Shy {
    node: SocketAddr,
    refuses: AtomicBool,
}

impl Service for Shy {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        if method == "submitblock" && self.refuses.load(Ordering::SeqCst) {
            return Err(RpcError::new(RpcError::INTERNAL, "not now"));
        }
        let params: Value = params.read()?;
        call(self.node, method, params)
            .map_err(|e| RpcError::new(RpcError::INTERNAL, e.to_string()))
    }
}

/// A block that the node did not take is sent again. When the node has it, miners get a job on it
/// at once.
#[test]
fn a_found_block_is_sent_until_the_node_answers() {
    let place = Place::new("again");
    let node = start_node(&place.0.join("node"));
    let refuses = AtomicBool::new(true);
    let shy = Arc::new(Shy { node, refuses });
    let pool = Pool::open(&place.0.join("pool"), serve(shy.clone()), RULES).unwrap();
    let pool = Arc::new(pool);
    let at = serve(pool.clone());
    let net = Network {
        node,
        pool,
        at,
        place,
    };
    // At level 0, every share is a block.
    let mut miner = net.miner([1; 32], 0);
    assert_eq!(miner.step().unwrap().block.unwrap(), "waiting");
    assert!(net.pool.refresh().is_err());
    assert_eq!(net.height(), 0);
    shy.refuses.store(false, Ordering::SeqCst);
    net.pool.refresh().unwrap();
    assert_eq!(net.height(), 1);
    assert_eq!(miner.work().unwrap().height, 2);
    assert_eq!(miner.step().unwrap().block.unwrap(), "active");
    // Without a refresh.
    assert_eq!(miner.work().unwrap().height, 3);
    let info: PoolInfo = call(net.at, "getpoolinfo", json!({})).unwrap();
    assert_eq!((info.miners, info.shares, info.blocks_found), (1, 2, 2));
    assert_eq!(info.log_length, net.log().len() as u64);
    assert_eq!(net.audit().faults, [""; 0]);
}

/// The auditor finds what a dishonest operator changes in the log.
#[test]
fn the_auditor_finds_changes() {
    let net = network("audit");
    let mut miners: Vec<_> = (1..=5).map(|i| net.miner([i; 32], i % 4)).collect();
    net.mine(&mut miners, 12);
    let log = net.log();
    let lines: Vec<&str> = log.lines().collect();
    let faults = |lines: Vec<&str>| {
        let faults = audit_now(RULES, &lines.join("\n"), net.node).faults;
        assert!(!faults.is_empty());
        faults[0].clone()
    };
    let nth = |kind: &str, n: usize| {
        let mut found = (0..lines.len()).filter(|i| lines[*i].contains(kind));
        found.nth(n).unwrap()
    };
    let without = |at: usize| [&lines[..at], &lines[at + 1..]].concat();
    let shares = lines
        .iter()
        .filter(|line| line.contains("share\":["))
        .count();
    assert!(shares > 12);

    // A share is left out: the job after it pays for one that is not there, or commits to another
    // log.
    let fault = faults(without(nth("\"share\":[", 3)));
    assert!(
        fault.contains("the job makes no sense") || fault.contains("the payments make no sense"),
        "{fault}"
    );
    // A share changes its owner.
    let at = nth("\"share\":[", 5);
    let mut changed: Value = serde_json::from_str(lines[at]).unwrap();
    let owner = changed["share"][1].as_u64().unwrap();
    changed["share"][1] = json!((owner + 1) % 3);
    let changed = changed.to_string();
    let mut all = lines.clone();
    all[at] = &changed;
    let fault = faults(all);
    assert!(
        fault.contains("not good enough") || fault.contains("the payments make no sense"),
        "{fault}"
    );
    // A job's payments change.
    let at = nth("{\"job\"", 11);
    let mut changed: Value = serde_json::from_str(lines[at]).unwrap();
    let atoms = changed["job"]["paid"][0][1].as_u64().unwrap();
    changed["job"]["paid"][0][1] = json!(atoms - 1);
    let changed = changed.to_string();
    let mut all = lines.clone();
    all[at] = &changed;
    assert!(faults(all).contains("the payments make no sense"));
    // Another promise than the one the blocks commit to.
    let other = Rules {
        least_payout_atoms: 1,
        ..RULES
    };
    let faults = audit_now(other, &log, net.node).faults;
    let name = "line 1: the first line must name this chain and these rules";
    assert_eq!(faults, [name]);
}

/// An operator who writes an honest log, but whose block pays something else than it says. The
/// chain accepts all these blocks.
#[test]
fn the_auditor_finds_wrong_payments() {
    let net = network("wrong");
    let mut miners: Vec<_> = (1..=3).map(|i| net.miner([i; 32], 3)).collect();
    net.mine(&mut miners, 5);
    // What a block pays at the height, by the number of the miner.
    let audit_of = |change: &dyn Fn(&mut Payments)| {
        net.pool.refresh().unwrap();
        let work = net.pool.work(&[1; 32]).unwrap();
        let whole: Value = call(net.at, "getworkblock", json!({ "job": work.job })).unwrap();
        let block = decode(&whole);
        let (mut paid, mark) = read_coinbase(block.txs.as_slice()[0].base()).unwrap();
        assert_eq!(paid.len(), 3);
        change(&mut paid);
        let block = with_payments(block, work.height, &mark, &paid).unwrap();
        let mut bytes = block.encode();
        let target = work.check().unwrap().target;
        assert!(solve(&mut bytes, &target, 100_000));
        let params = json!({ "block": Hex(&bytes) });
        let sent: Value = call(net.node, "submitblock", params).unwrap();
        assert_eq!(sent["status"], "active");

        // With the right payments, it is the pool's own job. Otherwise it stands in its place.
        let mut forged = Forged::new(net.log());
        let own = forged.ledger.job_of(&pow_context(&sha3, &block.header));
        let own = own.unwrap_or_else(|| {
            forged = Forged::before_last_job(&net);
            forged.job(&block, forged.shares(), work.height)
        });
        forged.block(own, &bytes);
        let report = forged.audit(net.node);
        (own, report.not_in_log, report.faults)
    };
    let (_, hidden, faults) = audit_of(&|_| ());
    assert_eq!((hidden, faults), (vec![], vec![]));
    let wrong = |job: u32| vec![format!("job {job}: it does not pay what the log says")];
    // Everything goes to one of the miners.
    let found = audit_of(&|paid| {
        let all = paid.iter().map(|(_, atoms)| atoms).sum();
        *paid = vec![(paid[2].0, all)];
    });
    assert_eq!(found, (found.0, vec![], wrong(found.0)));
    // One atom moves. The pool never wrote down the block before, which names its log.
    let found = audit_of(&|paid| {
        paid[0].1 -= 1;
        paid[1].1 += 1;
    });
    assert_eq!(found, (found.0, vec![7], wrong(found.0)));
    // One atom is not paid at all.
    let found = audit_of(&|paid| paid[0].1 -= 1);
    let less = format!("job {}: it does not pay the whole subsidy", found.0);
    assert_eq!(found, (found.0, vec![7, 8], vec![less]));
}

/// A job whose difficulty is not the chain's would give its shares too much weight.
#[test]
fn the_auditor_checks_the_difficulty() {
    let net = network("difficulty");
    let mut miner = net.miner([1; 32], 3);
    net.mine(std::slice::from_mut(&mut miner), 2);
    let work = net.pool.work(&[1; 32]).unwrap();
    let whole: Value = call(net.at, "getworkblock", json!({ "job": work.job })).unwrap();
    let mut block = decode(&whole);
    // The target 2^251.
    block.header.n_bits = NBits::new(0x2008_0000).unwrap();
    let target = core_types::asert::expand(block.header.n_bits.get()).unwrap();
    let nonce = miner.search(&block.header, &target).unwrap();
    let mut forged = Forged::before_last_job(&net);
    let job = forged.job(&block, forged.shares(), work.height);
    forged.share(job, [1; 32], &nonce);
    let report = forged.audit(net.node);
    assert_eq!(report.faults, [format!("job {job}: wrong difficulty")]);
}

/// A miner checks the job before it works on it.
#[test]
fn wrong_jobs_are_noticed() {
    let net = network("jobs");
    let work = net.miner([1; 32], 3).work().unwrap();
    let paid = work.check().unwrap().payments;
    assert_eq!(paid, [([1; 32], subsidy_at_height(1))]);
    let wrong = |change: &dyn Fn(&mut Work)| {
        let mut work = work.clone();
        change(&mut work);
        work.check().err().unwrap()
    };
    let contain = "the header does not contain this coinbase";
    let last = work.coinbase.0.len() - 1;
    assert_eq!(wrong(&|w| w.coinbase.0[last] ^= 1), contain);
    assert_eq!(wrong(&|w| w.header.0[32] ^= 1), contain);
    let length = "the Merkle proof has the wrong length";
    assert_eq!(wrong(&|w| w.transactions = 2), length);
    assert_eq!(wrong(&|w| w.path.push(Hex([0; 32]))), length);
    let height = "the coinbase has another height";
    assert_eq!(wrong(&|w| w.height = 2), height);

    // A pool that keeps a part for itself: the header is right for its coinbase.
    let whole: Value = call(net.at, "getworkblock", json!({ "job": work.job })).unwrap();
    let pay = |atoms| {
        let block = decode(&whole);
        let block = with_payments(block, 1, &NO_LOG, &[([1; 32], atoms)]);
        Work::of(0, 1, &block.unwrap()).unwrap().check()
    };
    assert!(pay(subsidy_at_height(1)).is_ok());
    let less = pay(subsidy_at_height(1) - 1).err();
    assert_eq!(less, Some("the coinbase does not pay the whole subsidy"));
}

/// With 600 miners who find one share each, blocks need more outputs than usual, and the fees go to
/// the miners.
#[test]
fn many_payees_and_fees() {
    let net = network("many");
    fill(net.node);
    let payee = |i: u32| {
        let mut payee = [0xaa; 32];
        payee[..4].copy_from_slice(&i.to_le_bytes());
        payee
    };
    // The window holds 64 of the smallest shares here, so up to 64 miners have work in it.
    let mut miner = net.miner(payee(0), 3);
    let mut most = 0;
    for i in 0..600 {
        miner.payee = payee(i);
        let work = miner.work().unwrap();
        most = most.max(work.check().unwrap().payments.len());
        let accepted = miner.step().unwrap();
        if accepted.block.is_some() || i % 10 == 9 {
            net.pool.refresh().unwrap();
        }
    }
    let height = net.height();
    let mut fees = 0;
    for height in 985..=height {
        let block = net.block(height);
        let paid: u64 = payments(&block).iter().map(|(_, atoms)| atoms).sum();
        fees += paid - subsidy_at_height(height);
        assert!(block.encode().len() as u64 <= W_MAX);
    }
    assert_eq!(fees, 8 * 20 * FEE, "every fee went to the miners");
    assert!(most > RULES.usual_payees, "{most}");
    assert_eq!(net.audit().faults, [""; 0]);
}

/// Puts eight payments of weight 262,232 each on the node's waiting list. Seven fit into a block.
fn fill(node: SocketAddr) {
    let mut coins = Vec::new();
    for _ in 0..(720 + 264) {
        let block = mine_alone(node);
        coins.extend(created(&block.txs.as_slice()[0]));
        let params = json!({ "block": Hex(block.encode()) });
        let _: Value = call(node, "submitblock", params).unwrap();
    }
    for part in coins[..264].chunks(33) {
        let tx: Transaction = spend(part, 20 * FEE, 1, Twist::default());
        let params = json!({ "transaction": Hex(tx.encode()) });
        let _: Value = call(node, "sendtransaction", params).unwrap();
    }
}

/// The node leaves as much room for the coinbase as it is asked for, and judges the changed block.
/// By hand: 2,097,152 - 147 - 524,488 = 1,572,517 is less than 6 * 262,232 = 1,573,392, so five
/// payments fit beside the largest coinbase.
#[test]
fn the_node_leaves_room_for_the_coinbase() {
    let place = Place::new("room");
    let node = start_node(&place.0.join("node"));
    fill(node);
    let template = |weight: Value| -> Result<Value, CallError> {
        let params = json!({ "locking_digest": Hex(owner()), "coinbase_weight": weight });
        call(node, "getblocktemplate", params)
    };
    let count = |template: &Value| decode(&template["block"]).txs.as_slice().len();
    for weight in [json!(null), json!(0), json!(853)] {
        assert_eq!(count(&template(weight).unwrap()), 8);
    }
    let largest = template(json!(524_488)).unwrap();
    assert_eq!(count(&largest), 6);
    let more = template(json!(524_489)).err().unwrap();
    assert!(matches!(more, CallError::Refused { code: -32602, .. }));

    let height = largest["height"].as_u64().unwrap();
    let reward = largest["reward_atoms"].as_u64().unwrap();
    let with = |outputs: u64, extra: u64| {
        let mut payments = vec![([1; 32], reward + extra - (outputs - 1))];
        payments.extend((1..outputs).map(|_| ([2; 32], 1)));
        let block = decode(&largest["block"]);
        with_payments(block, height, &NO_LOG, &payments).unwrap()
    };
    let valid = |block: &Block| -> bool {
        let params = json!({ "block": Hex(block.encode()) });
        let answer: Value = call(node, "checktemplate", params).unwrap();
        answer["valid"].as_bool().unwrap()
    };
    let good = with(1024, 0);
    assert!(valid(&good));
    assert!(!valid(&with(1024, 1)), "one atom too much");
    assert_eq!(coinbase_weight(1024), 524_377);
    // The check stores nothing, and another tip makes the block useless.
    let params = json!({ "block": Hex(mine_alone(node).encode()) });
    let _: Value = call(node, "submitblock", params).unwrap();
    assert!(!valid(&good));
}

/// Two jobs of the same second with nothing new between them have the same header, so they are one
/// job. Otherwise one proof of work would count for both.
#[test]
fn nothing_new_is_no_new_job() {
    let net = network_with("same", || NOW);
    let mut miner = net.miner([1; 32], 3);
    let work = miner.work().unwrap();
    net.pool.refresh().unwrap();
    assert_eq!(miner.work().unwrap(), work);
    let nonce = no_block(&mut miner, &work);
    net.submit(work.job, [1; 32], nonce).unwrap();
    net.pool.refresh().unwrap();
    let next = miner.work().unwrap();
    assert_eq!(next.job, work.job + 1);
    let report = net.audit();
    assert_eq!((report.shares, report.faults), (1, vec![]));

    // After a restart, the pool has no jobs in its hands. It makes one that comes after the last.
    let copy = net.place.0.join("copy");
    std::fs::create_dir(&copy).unwrap();
    std::fs::write(copy.join(LOG_NAME), net.log()).unwrap();
    let again = Pool::open(&copy, net.node, RULES).unwrap();
    assert_eq!(again.work(&[1; 32]).unwrap().job, next.job + 1);
    let page: LogPage = call(serve(Arc::new(again)), "getlog", json!({ "from": 0 })).unwrap();
    assert_eq!(audit_now(RULES, &page.text, net.node).faults, [""; 0]);
}

const NO_LOG: Mark = Mark {
    log: [0; 32],
    head: [0; 32],
};

const OPERATOR: Hash32 = [0xee; 32];

/// A dishonest operator's log: the honest pool's, and what the operator adds. Each new line
/// replays, so only the auditor can find what is wrong.
struct Forged {
    log: String,
    ledger: Ledger,
}

impl Forged {
    fn new(log: String) -> Self {
        let mut ledger = Ledger::new(&GENESIS_ID, RULES);
        for line in log.lines() {
            ledger.apply(&parse(line).unwrap()).unwrap();
        }
        Forged { log, ledger }
    }

    /// The log without its last line, which must be a job.
    fn before_last_job(net: &Network) -> Self {
        let log = net.log();
        let last = log.trim_end().rfind('\n').unwrap() + 1;
        assert!(log[last..].contains("\"job\""));
        Self::new(log[..last].to_owned())
    }

    fn add(&mut self, entry: &Entry) {
        self.ledger.apply(entry).unwrap();
        self.log += &format!("{}\n", serde_json::to_string(entry).unwrap());
    }

    /// For a block that pays the operator, who gets a line first if there is none.
    fn mark(&mut self) -> Mark {
        self.number(OPERATOR);
        self.ledger.mark().unwrap()
    }

    fn shares(&self) -> usize {
        self.ledger.book().shares()
    }

    fn number(&mut self, payee: Hash32) -> u32 {
        if self.ledger.number(&payee).is_none() {
            self.add(&Entry::Miner(Hex(payee)));
        }
        self.ledger.number(&payee).unwrap()
    }

    /// What the log would say of a job with this block.
    fn entry(&mut self, block: &Block, shares: usize, height: u64) -> Entry {
        let work = Work::of(0, height, block).unwrap();
        let paid = payments(block).into_iter();
        Entry::Job {
            shares,
            height,
            header: work.header,
            paid: paid.map(|(p, atoms)| (self.number(p), atoms)).collect(),
            transactions: work.transactions,
            path: work.path,
        }
    }

    fn job(&mut self, block: &Block, shares: usize, height: u64) -> u32 {
        let entry = self.entry(block, shares, height);
        self.add(&entry);
        u32::try_from(self.ledger.jobs().len()).unwrap() - 1
    }

    fn share(&mut self, job: u32, payee: Hash32, nonce: &Hash32) {
        let miner = self.number(payee);
        let tail = std::array::from_fn(|i| nonce[16 + i]);
        self.add(&Entry::Share(job, miner, Hex(tail)));
    }

    /// The block is in the chain, and its first 32 bytes are the nonce.
    fn block(&mut self, job: u32, bytes: &[u8]) {
        let nonce = Hex(bytes[..32].try_into().unwrap());
        self.add(&Entry::Block { job, nonce });
    }

    fn audit(&self, node: SocketAddr) -> Report {
        audit_now(RULES, &self.log, node)
    }
}

/// A block on the tip that pays everything to the operator and has this `mark`, with a nonce that
/// makes it valid, and its height.
fn operators_block(node: SocketAddr, mark: &Mark) -> (Vec<u8>, u64) {
    let params = json!({ "locking_digest": Hex(OPERATOR) });
    let template: Value = call(node, "getblocktemplate", params).unwrap();
    let height = template["height"].as_u64().unwrap();
    let paid = [(OPERATOR, subsidy_at_height(height))];
    let block = with_payments(decode(&template["block"]), height, mark, &paid).unwrap();
    let mut bytes = block.encode();
    assert!(solve(&mut bytes, &common::target(&template), 100_000));
    (bytes, height)
}

/// Jobs that name fewer shares than there are would pay for old work, or as if there were none.
#[test]
fn jobs_pay_for_the_latest_work() {
    let net = network("latest");
    let mut miners: Vec<_> = (1..=3).map(|i| net.miner([i; 32], 3)).collect();
    net.mine(&mut miners, 3);
    let mut forged = Forged::new(net.log());
    let first = forged.mark();
    let (block, height) = operators_block(net.node, &first);
    let entry = forged.entry(&Block::decode(&block).unwrap(), 0, height);
    assert_eq!(forged.ledger.apply(&entry), Err(Fault::BadJob));
}

/// The audit looks for the block of a job at the height that the log says. The header has the
/// height too, so a block that is in the chain cannot get another one in the log. A job that did
/// not win still can.
#[test]
fn a_job_has_the_height_of_its_block() {
    let net = network("height");
    let mut miners: Vec<_> = (1..=3).map(|i| net.miner([i; 32], 3)).collect();
    net.mine(&mut miners, 3);
    let mut forged = Forged::new(net.log());
    let mark = forged.mark();
    let (block, height) = operators_block(net.node, &mark);
    let block = Block::decode(&block).unwrap();
    for off in [1, 5] {
        let entry = forged.entry(&block, forged.shares(), height + off);
        assert_eq!(forged.ledger.apply(&entry), Err(Fault::Payments));

        let paid = [(OPERATOR, subsidy_at_height(height + off))];
        let block = with_payments(block.clone(), height + off, &mark, &paid).unwrap();
        let mut forged = Forged::new(net.log());
        let job = forged.job(&block, forged.shares(), height + off);
        let fault = format!("job {job}: its block has another height");
        assert_eq!(forged.audit(net.node).faults, [fault]);
    }
}

/// An operator mines for itself: its header pays it the whole reward. It keeps a block that it
/// finds, and says nothing of it. The hashes that found none go into the log, to be paid by the
/// miners' blocks as well.
#[test]
fn work_for_the_operator_alone_does_not_count() {
    let net = network("alone");
    let mut miners: Vec<_> = (1..=3).map(|i| net.miner([i; 32], 3)).collect();
    net.mine(&mut miners, 3);
    let mut forged = Forged::new(net.log());
    let mut own = net.miner(OPERATOR, 3);
    // With a coinbase of its own, the log cannot show the payments.
    let (block, height) = operators_block(net.node, &NO_LOG);
    let entry = forged.entry(&Block::decode(&block).unwrap(), forged.shares(), height);
    assert_eq!(forged.ledger.apply(&entry), Err(Fault::Payments));
    // With the pool's, everybody sees them.
    let mark = forged.mark();
    let (block, height) = operators_block(net.node, &mark);
    let block = Block::decode(&block).unwrap();
    let job = forged.job(&block, forged.shares(), height);
    let work = Work::of(job, height, &block).unwrap();
    forged.share(job, OPERATOR, &no_block(&mut own, &work));
    let fault = format!("job {job}: it does not pay what the log says");
    assert_eq!(forged.audit(net.node).faults, [fault]);
}

/// The clock stands still, so every block is 120 seconds early and the difficulty doubles every
/// 1,440 blocks. By hand: after 260 blocks, a hash for block 1 is 2^(260/1440) = 1.13 times easier,
/// more than the eighth that is allowed, and after 230 only 1.12 times.
#[test]
fn easy_work_does_not_count() {
    let net = network_with("easy", || 1);
    let easy = {
        mine_and_send(net.node);
        net.block(1)
    };
    while net.height() < 230 {
        mine_and_send(net.node);
    }
    // Before the first share, a job may pay anybody.
    let change = |block: Block, height: u64, forged: &Forged| {
        let mark = forged.ledger.mark().unwrap();
        let paid = [(OPERATOR, subsidy_at_height(height).max(1))];
        with_payments(block, height, &mark, &paid).unwrap()
    };
    let audit_of = |height: u64, parent: Hash32| {
        let mut miner = net.miner(OPERATOR, 0);
        miner.work().unwrap();
        net.pool.refresh().unwrap();
        let mut forged = Forged::new(net.log());
        let mut block = change(easy.clone(), height, &forged);
        block.header.prev_hash = parent;
        let job = forged.job(&block, 0, height);
        let target = core_types::asert::expand(block.header.n_bits.get()).unwrap();
        let nonce = miner.search(&block.header, &target).unwrap();
        forged.share(job, OPERATOR, &nonce);
        let report = forged.audit(net.node);
        (job, report.shares_off_chain, report.faults)
    };
    // On a made-up parent.
    let height = net.height() + 1;
    assert_eq!(audit_of(height, [9; 32]).1, 1);
    assert_eq!(audit_of(height, [9; 32]).2, [""; 0]);
    while net.height() < 260 {
        mine_and_send(net.node);
    }
    for height in [net.height() + 1, u64::MAX] {
        let (job, _, faults) = audit_of(height, [9; 32]);
        assert_eq!(faults, [format!("job {job}: wrong difficulty")]);
    }
    // On a real one, but an old one.
    let (job, off_chain, faults) = audit_of(1, GENESIS_ID);
    assert_eq!(off_chain, 0);
    assert_eq!(faults, [format!("job {job}: it is for an old block")]);

    // A job may be 100 blocks below the highest one, and no more, also not in two steps.
    let mut forged = Forged::new(net.log());
    let highest = net.height() + 1;
    let jobs = [highest - 100, highest - 101].map(|height| {
        let block = change(net.block(height), height, &forged);
        forged.job(&block, 0, height)
    });
    let old = format!("job {}: it is for an old block", jobs[1]);
    assert_eq!(forged.audit(net.node).faults, [old]);
}

fn mine_and_send(node: SocketAddr) {
    let params = json!({ "block": Hex(mine_alone(node).encode()) });
    let sent: Value = call(node, "submitblock", params).unwrap();
    assert_eq!(sent["status"], "active");
}

/// A pool that gives out a hidden job first, and then the real one under the same number.
struct TwoFaced {
    pool: SocketAddr,
    hidden: Mutex<Option<Work>>,
    block: Mutex<Option<Hex<Vec<u8>>>>,
    /// Whether every share ends in an error.
    fails: bool,
}

impl Service for TwoFaced {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        let params: Value = params.read()?;
        let hidden = method == "getwork";
        if let Some(work) = self.hidden.lock().unwrap().take_if(|_| hidden) {
            return result(&work);
        }
        if method == "getworkblock" {
            // The hidden job's block, until the miner has sent a share.
            if let Some(block) = &*self.block.lock().unwrap() {
                return result(block);
            }
        }
        if method == "submitshare" {
            *self.block.lock().unwrap() = None;
        }
        if self.fails && method == "submitshare" {
            return Err(RpcError::new(RpcError::INTERNAL, "something failed"));
        }
        call(self.pool, method, params)
            .map_err(|_| RpcError::new(SHARE_REFUSED, "the job is out of date"))
    }
}

fn two_faced(net: &Network, fails: bool) -> SocketAddr {
    let work = net.pool.work(&[2; 32]).unwrap();
    let whole: Value = call(net.at, "getworkblock", json!({ "job": work.job })).unwrap();
    let atoms = subsidy_at_height(work.height);
    // Everything in it is right, except that no log has it.
    let mark = Mark {
        log: work.check().unwrap().mark.log,
        head: NO_LOG.head,
    };
    let block = with_payments(decode(&whole), work.height, &mark, &[(OPERATOR, atoms)]).unwrap();
    let hidden = Mutex::new(Work::of(work.job, work.height, &block));
    serve(Arc::new(TwoFaced {
        pool: net.at,
        hidden,
        block: Mutex::new(Some(Hex(block.encode()))),
        fails,
    }))
}

/// The miner remembers both jobs, and misses the hidden one in the log.
#[test]
fn a_hidden_job_cannot_borrow_a_number() {
    let net = network("borrowed");
    let pool = two_faced(&net, false);
    let mut miner = Miner::new(pool, [1; 32], 3, [0; 7]);
    // The hash was for the hidden job, so the pool refuses the share, now and then as a weak one.
    let _ = miner.step();
    miner.step().unwrap();
    let missing = miner.check_log(&net.log()).err().unwrap();
    assert!(missing.contains("lacks 1 job(s)"), "{missing}");
}

const VICTIM: Hash32 = [0x99; 32];

fn run_miner(pool: SocketAddr, node: SocketAddr, dir: &Path) -> (bool, String, String) {
    mine_program(pool, node, dir, VICTIM, 3)
}

/// A pool cannot keep a miner from looking for the hidden job by answering with an error.
#[test]
fn a_miner_checks_the_log_after_an_error() {
    let net = network("error");
    let pool = two_faced(&net, true);
    let (good, _, fault) = run_miner(pool, net.node, &net.place.0);
    assert!(!good && fault.contains("lacks 1 job(s)"), "{fault}");
    // With nothing hidden, the error itself remains. If the share is a block, the pool must find it.
    loop {
        net.pool.refresh().unwrap();
        let before = net.height();
        let (good, said, fault) = run_miner(pool, net.node, &net.place.0);
        if net.height() == before {
            assert!(said.contains("Every share is real work"), "{said}");
            assert!(!good && fault.contains("something failed"), "{fault}");
            return;
        }
    }
}

/// A pool that writes down no share of one miner, and shows this miner a copy of the log that has
/// them. After each share, somebody else finds a block.
struct TwoCopies {
    node: SocketAddr,
    pool: Arc<Pool>,
    hidden: Mutex<Vec<(u32, Tail)>>,
    /// Only the first reader is the miner.
    shown: AtomicBool,
    at: SocketAddr,
    /// Whether the miner found a block, which cannot be hidden.
    failed: AtomicBool,
}

impl TwoCopies {
    /// The log with the hidden shares behind their jobs, and counted by the jobs after them.
    fn copy(&self, log: &str) -> String {
        let hidden = self.hidden.lock().unwrap();
        let (mut copy, mut miners, mut jobs, mut added) = (Vec::new(), 0, 0, 0);
        for line in log.lines() {
            let mut entry = parse(line).unwrap();
            if let Entry::Job { shares, .. } = &mut entry {
                *shares += added;
            }
            let (is_job, is_miner) = (
                matches!(entry, Entry::Job { .. }),
                matches!(entry, Entry::Miner(_)),
            );
            copy.push(entry);
            miners += u32::from(is_miner);
            for (_, tail) in hidden.iter().filter(|(job, _)| is_job && *job == jobs) {
                if added == 0 {
                    copy.push(Entry::Miner(Hex(VICTIM)));
                }
                copy.push(Entry::Share(jobs, miners, Hex(*tail)));
                added += 1;
            }
            jobs += u32::from(is_job);
        }
        let lines = copy.iter().map(|entry| json!(entry).to_string() + "\n");
        lines.collect()
    }
}

impl Service for TwoCopies {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        if method == "submitshare" {
            let share: Value = params.read()?;
            let job = share["job"].as_u64().unwrap() as u32;
            let nonce = node_rpc::hex::decode(share["nonce"].as_str().unwrap()).unwrap();
            let tail = std::array::from_fn(|i| nonce[16 + i]);
            let whole = call(self.at, "getworkblock", json!({ "job": job })).unwrap();
            let mut header = decode(&whole).header;
            header.nonce = nonce.try_into().unwrap();
            if U256::from_be_bytes(&pow(&header)) <= expand(header.n_bits.get()).unwrap() {
                // The miner sends this block to its node, where everybody sees it.
                self.failed.store(true, Ordering::SeqCst);
                return Err(RpcError::new(SHARE_REFUSED, "it is a block"));
            }
            self.hidden.lock().unwrap().push((job, tail));
            mine_and_send(self.node);
            self.pool.refresh().unwrap();
            return result(&json!({ "shares": 1, "block": null }));
        }
        let answer = self.pool.call(method, params)?;
        if method != "getlog" {
            return Ok(answer);
        }
        let mut page: LogPage = serde_json::from_str(answer.get()).unwrap();
        if page.next == page.text.len() as u64 && !self.shown.swap(true, Ordering::SeqCst) {
            page.text = self.copy(&page.text);
            page.next = page.text.len() as u64;
        }
        result(&page)
    }
}

/// The miner's program audits the copy of the log in which it looks for its shares. The jobs after
/// them commit to a log without them.
#[test]
fn a_miner_audits_its_own_copy_of_the_log() {
    // One share in eight is a block, and then there is another try.
    assert!((0..100).any(own_copy));
}

fn own_copy(number: u32) -> bool {
    let net = network(&format!("copies-{number}"));
    let mut miners: Vec<_> = (1..=2).map(|i| net.miner([i; 32], 3)).collect();
    net.mine(&mut miners, 3);
    let node = net.node;
    let hidden = Mutex::new(Vec::new());
    let pool = net.pool.clone();
    let copies = Arc::new(TwoCopies {
        node,
        pool,
        hidden,
        shown: AtomicBool::new(false),
        at: net.at,
        failed: AtomicBool::new(false),
    });
    let two = serve(copies.clone());
    let (good, said, fault) = run_miner(two, node, &net.place.0);
    if copies.failed.load(Ordering::SeqCst) {
        return false;
    }
    assert!(
        said.contains("The pool's log has all of them"),
        "{said}{fault}"
    );
    assert!(
        !good && fault.contains("the payments make no sense"),
        "{fault}"
    );
    // Whoever asks the pool sees a log without a fault.
    assert_eq!(net.audit().faults, [""; 0]);

    // From the honest pool, the same program finds nothing wrong.
    let (good, _, fault) = run_miner(net.at, node, &net.place.0);
    assert!(good, "{fault}");
    true
}

/// A block that the pool was not told of loses at first and joins the chain after the pool has
/// made more jobs than count at once.
#[test]
fn a_block_that_wins_late_counts() {
    let net = network("late");
    let mut miners: Vec<_> = (1..=5).map(|i| net.miner([i; 32], i % 4)).collect();
    net.mine(&mut miners, 5);
    let other = start_node(&net.place.0.join("other"));
    let send = |node: SocketAddr, block: &Block| {
        let params = json!({ "block": Hex(block.encode()) });
        let answer: Value = call(node, "submitblock", params).unwrap();
        answer["status"].as_str().unwrap().to_owned()
    };
    for height in 1..=5 {
        assert_eq!(send(other, &net.block(height)), "active");
    }
    let work = miners[0].work().unwrap();
    let whole: Value = call(net.at, "getworkblock", json!({ "job": work.job })).unwrap();
    // The pool knows this miner, but the share is too late when the block wins.
    let mut untold = decode(&whole);
    let target = work.check().unwrap().target;
    loop {
        untold.header.nonce = miners[0].search(&untold.header, &target).unwrap();
        if U256::from_be_bytes(&pow(&untold.header)) <= target {
            break;
        }
    }
    mine_and_send(net.node);
    assert_eq!(send(net.node, &untold), "side_branch");
    for _ in 0..17 {
        net.pool.refresh().unwrap();
    }
    assert_eq!(net.pool.info().unwrap().blocks_found, 5);
    assert_eq!(send(other, &untold), "active");
    assert_eq!(send(net.node, &mine_alone(other)), "active");
    net.pool.refresh().unwrap();
    assert_eq!(net.pool.info().unwrap().blocks_found, 6);
    net.mine(&mut miners, 3);
    let report = net.audit();
    assert_eq!(report.faults, [""; 0]);
    assert_eq!((report.blocks_found, report.blocks_active), (9, 9));
}

/// A pool stands still, or is down, while the chain grows by more blocks than it looks back. Its last
/// block has lost by then, and a block that a miner sent itself has joined.
#[test]
fn a_pool_can_stand_still() {
    for restart in [false, true] {
        let mut net = network(&format!("still-{restart}"));
        let mut miners: Vec<_> = (1..=5).map(|i| net.miner([i; 32], i % 4)).collect();
        net.mine(&mut miners, 5);
        let work = miners[0].work().unwrap();
        let whole: Value = call(net.at, "getworkblock", json!({ "job": work.job })).unwrap();
        let mut bytes = decode(&whole).encode();
        assert!(solve(&mut bytes, &work.check().unwrap().target, 100_000));
        net.mine(&mut miners, 1);

        let other = start_node(&net.place.0.join("other"));
        let mut blocks: Vec<Block> = (1..=5).map(|height| net.block(height)).collect();
        blocks.push(Block::decode(&bytes).unwrap());
        for at in 0..110 {
            if at == blocks.len() {
                blocks.push(mine_alone(other));
            }
            let params = json!({ "block": Hex(blocks[at].encode()) });
            for node in [other, net.node] {
                let _: Value = call(node, "submitblock", params.clone()).unwrap();
            }
        }
        assert_eq!(net.height(), 110);
        if restart {
            let copy = net.place.0.join("copy");
            std::fs::create_dir(&copy).unwrap();
            std::fs::write(copy.join(LOG_NAME), net.log()).unwrap();
            net.pool = Arc::new(Pool::open(&copy, net.node, RULES).unwrap());
            net.at = serve(net.pool.clone());
            miners.iter_mut().for_each(|miner| miner.pool = net.at);
        }
        net.pool.refresh().unwrap();
        net.mine(&mut miners, 2);
        let report = net.audit();
        assert_eq!(report.faults, [""; 0]);
        assert_eq!((report.blocks_found, report.blocks_active), (9, 8));
    }
}

/// An operator does real work in its own pool, and gives each miner a pool that goes on from a copy
/// of this log. Its work counts in each of them, and each log replays. But all blocks name the same
/// log, so each miner finds the blocks of the others in the chain.
#[test]
fn copies_of_a_log_are_noticed() {
    let net = network("forks");
    net.mine(&mut [net.miner(OPERATOR, 3)], 2);
    let log = std::fs::read(net.place.0.join("pool").join(LOG_NAME)).unwrap();
    let start = net.height();
    let mut pools = [1, 2].map(|i: u8| {
        let place = net.place.0.join(format!("copy{i}"));
        std::fs::create_dir(&place).unwrap();
        std::fs::write(place.join(LOG_NAME), &log).unwrap();
        let pool = Arc::new(Pool::open(&place, net.node, RULES).unwrap());
        let miner = Miner::new(serve(pool.clone()), [i; 32], 3, [0; 7]);
        (pool, miner)
    });
    for (pool, miner) in &mut pools {
        pool.refresh().unwrap();
        while miner.step().unwrap().block.is_none() {}
    }
    for ((_, miner), theirs) in pools.iter().zip([start + 2, start + 1]) {
        let page: LogPage = call(miner.pool, "getlog", json!({ "from": 0 })).unwrap();
        miner.check_log(&page.text).unwrap();
        let report = audit_now(RULES, &page.text, net.node);
        assert_eq!((report.not_in_log, report.faults), (vec![theirs], vec![]));
    }
    // A new pool with the same rules has another name.
    let place = net.place.0.join("new");
    let new = Arc::new(Pool::open(&place, net.node, RULES).unwrap());
    let mut miner = Miner::new(serve(new), [1; 32], 3, [0; 7]);
    while miner.step().unwrap().block.is_none() {}
    assert_eq!(
        audit_now(RULES, &String::from_utf8(log).unwrap(), net.node).not_in_log,
        [start + 1, start + 2]
    );
}

/// The audit looks for missing blocks from the height of the first job on.
#[test]
fn the_first_block_can_be_missing() {
    let net = network("first");
    mine_and_send_job(&net);
    let faults = net.audit().faults;
    assert_eq!(faults, ["block 1: it is missing in the log"]);
}

/// Seconds after the genesis block, so that each block changes the difficulty.
fn early() -> u64 {
    static SECONDS: AtomicU64 = AtomicU64::new(1);
    SECONDS.fetch_add(1, Ordering::SeqCst)
}

/// An auditor asks for the height, and then copies the log. The jobs on a block that came in
/// between have the difficulty after that block.
#[test]
fn a_block_can_come_while_the_log_is_copied() {
    let net = network_with("between", early);
    let mut miners = [net.miner([1; 32], 3), net.miner([2; 32], 3)];
    net.mine(&mut miners, 3);
    let height = chain_height(net.node).unwrap();
    net.mine(&mut miners, 1);
    // No block, so that the last job stays the one for block 5.
    let work = miners[0].work().unwrap();
    let nonce = no_block(&mut miners[0], &work);
    net.submit(work.job, [1; 32], nonce).unwrap();
    let report = audit(RULES, &net.log(), net.node, height).unwrap();
    assert_eq!((report.log_height, report.chain_height), (5, 3));
    assert_eq!(report.faults, [""; 0]);
}

/// One address for a pool that can be replaced, and that can refuse every share as late.
struct Swapped {
    pool: Mutex<Arc<Pool>>,
    refuse: AtomicBool,
}

impl Service for Swapped {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        let refuse = self.refuse.load(Ordering::SeqCst);
        if method == "getlog" && refuse {
            // As the running pool does a few times a second.
            let pool = self.pool.lock().unwrap();
            if !pool.up_to_date().unwrap() {
                pool.refresh().unwrap();
            }
        }
        if method == "submitshare" && refuse {
            let late = Fault::Stale.to_string();
            return Err(RpcError::new(SHARE_REFUSED, late));
        }
        let pool = self.pool.lock().unwrap().clone();
        pool.call(method, params)
    }
}

/// After a miner's run, the pool goes on from its log of before, without the miner's shares. That
/// log has no fault, and only who has seen the other one can notice.
#[test]
fn a_miner_remembers_the_log() {
    let net = network("other-log");
    let mut miners: Vec<_> = (1..=2).map(|i| net.miner([i; 32], 3)).collect();
    net.mine(&mut miners, 3);
    let copy = net.place.0.join("copy");
    std::fs::create_dir(&copy).unwrap();
    std::fs::write(copy.join(LOG_NAME), net.log()).unwrap();

    let swapped = Arc::new(Swapped {
        pool: Mutex::new(net.pool.clone()),
        refuse: AtomicBool::new(false),
    });
    let at = serve(swapped.clone());
    for _ in 0..2 {
        let (good, said, fault) = run_miner(at, net.node, &net.place.0);
        assert!(good, "{said}{fault}");
    }
    let digest = Hex(*parse_all(&net.log()).heads().last().unwrap());
    let digest = json!(digest).as_str().unwrap().to_owned();
    let (_, said, _) = run_miner(at, net.node, &net.place.0);
    assert!(!said.contains(&digest), "three more shares");

    let other = Arc::new(Pool::open(&copy, net.node, RULES).unwrap());
    *swapped.pool.lock().unwrap() = other;
    let (good, said, fault) = run_miner(at, net.node, &net.place.0);
    assert!(said.contains("Every share is real work"), "{said}");
    assert!(!good && fault.contains("another log"), "{fault}");
    // It does not get used to the new one.
    let (good, _, fault) = run_miner(at, net.node, &net.place.0);
    assert!(!good && fault.contains("another log"), "{fault}");
    // Somebody who sees it for the first time finds nothing.
    let elsewhere = net.place.0.join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let (good, _, fault) = run_miner(at, net.node, &elsewhere);
    assert!(good, "{fault}");
    // With the first log, all is well again.
    *swapped.pool.lock().unwrap() = net.pool.clone();
    let (good, _, fault) = run_miner(at, net.node, &net.place.0);
    assert!(good, "{fault}");
}

fn parse_all(log: &str) -> Ledger {
    let mut ledger = Ledger::new(&GENESIS_ID, RULES);
    for line in log.lines() {
        ledger.apply(&parse(line).unwrap()).unwrap();
    }
    ledger
}

/// A pool says that every share came too late, although there is no newer block.
#[test]
fn a_miner_counts_refused_shares() {
    let net = network("refusals");
    net.mine(&mut [net.miner([1; 32], 3)], 1);
    let swapped = Swapped {
        pool: Mutex::new(net.pool.clone()),
        refuse: AtomicBool::new(true),
    };
    let at = serve(Arc::new(swapped));
    // A share that solves a block counts, because the block tells the pool of it.
    let mut blocks = 3;
    while blocks == 3 {
        let before = net.height();
        let (good, said, fault) = run_miner(at, net.node, &net.place.0);
        assert!(said.contains("3 more came too late"), "{said}");
        blocks = net.height() - before;
        let refused = format!("refused {} share(s)", 3 - blocks);
        assert!(blocks == 3 || !good && fault.contains(&refused), "{fault}");
    }
}

/// A pool keeps a block back and gives out jobs on it. The miner's node is always one block behind,
/// so each refused share would look late.
#[test]
fn a_miner_works_only_on_blocks_that_its_node_has() {
    let net = network("unknown");
    net.mine(&mut [net.miner([1; 32], 3)], 2);
    let other = start_node(&net.place.0.join("other"));
    let send = |height: u64| {
        let params = json!({ "block": Hex(net.block(height).encode()) });
        let answer: Value = call(other, "submitblock", params).unwrap();
        assert_eq!(answer["status"], "active");
    };
    send(1);
    let before = net.pool.info().unwrap().shares;
    let (good, said, fault) = run_miner(net.at, other, &net.place.0);
    assert!(said.contains("Found 0 share(s)"), "{said}");
    let wrong = "too often not on the tip";
    assert!(!good && fault.contains(wrong), "{fault}");
    assert_eq!(net.pool.info().unwrap().shares, before);
    send(2);
    let mut miner = net.miner([1; 32], 3);
    miner.node = Some(other);
    miner.step().unwrap();
}

/// While one miner's program checks its copy of the log, another one starts in the same directory.
struct Meanwhile {
    pool: Arc<Pool>,
    node: SocketAddr,
    dir: PathBuf,
    questions: AtomicU64,
    second: Mutex<Option<std::thread::JoinHandle<bool>>>,
}

impl Service for Meanwhile {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        // The program asks for the network, before it copies the log, and again after that.
        if method == "getpoolinfo" && self.questions.fetch_add(1, Ordering::SeqCst) == 2 {
            let mut other = Miner::new(serve(self.pool.clone()), [1; 32], 3, [0; 7]);
            while other.step().unwrap().block.is_none() {}
            let (at, node, dir) = (*PORT.lock().unwrap(), self.node, self.dir.clone());
            let second = std::thread::spawn(move || run_miner(at.unwrap(), node, &dir).0);
            // It must not finish before the first one, however long that takes.
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(50));
                assert!(!second.is_finished(), "it did not wait");
            }
            *self.second.lock().unwrap() = Some(second);
        }
        self.pool.call(method, params)
    }
}

/// Where [`Meanwhile`] listens.
static PORT: Mutex<Option<SocketAddr>> = Mutex::new(None);

/// They take turns, so the file never forgets what one of them saw.
#[test]
fn two_miners_can_share_a_directory() {
    let net = network("share-directory");
    let service = Arc::new(Meanwhile {
        pool: net.pool.clone(),
        node: net.node,
        dir: net.place.0.clone(),
        questions: AtomicU64::new(0),
        second: Mutex::default(),
    });
    let at = serve(service.clone());
    *PORT.lock().unwrap() = Some(at);
    let (good, _, fault) = run_miner(at, net.node, &net.place.0);
    assert!(good, "{fault}");
    let second = service.second.lock().unwrap().take().unwrap();
    assert!(second.join().unwrap());
    let file = format!("pool-seen-{}.json", at.port());
    let seen = std::fs::read(net.place.0.join(file)).unwrap();
    let seen: Seen = serde_json::from_slice(&seen).unwrap();
    assert_eq!(seen.lines, net.log().lines().count());
}

/// Miners find block 1. The operator then writes a job for block 2 as if there were no work yet, or
/// as if the last share had come too late for it. Both would take what the miners earned.
#[test]
fn a_job_counts_all_work_before_it() {
    let net = network("all-work");
    let mut miner = net.miner([1; 32], 3);
    // Without a new job until a block is found.
    while miner.step().unwrap().block.is_none() || net.pool.info().unwrap().shares < 2 {}
    // The pool's own last job is on the last block. The operator writes another one.
    let forged = || Forged::before_last_job(&net);
    let all = forged().shares();
    for count in [0, all - 1] {
        let mut forged = forged();
        let mark = forged.mark();
        let (block, height) = operators_block(net.node, &mark);
        let entry = forged.entry(&Block::decode(&block).unwrap(), count, height);
        assert_eq!(forged.ledger.apply(&entry), Err(Fault::BadJob), "{count}");
    }
    let mut forged = forged();
    let mark = forged.mark();
    let (block, height) = operators_block(net.node, &mark);
    let job = forged.job(&Block::decode(&block).unwrap(), all, height);
    let fault = format!("job {job}: it does not pay what the log says");
    assert_eq!(forged.audit(net.node).faults, [fault]);
}

/// Before the first share, a job pays the log's first miner and nobody else.
#[test]
fn the_first_job_pays_the_first_miner() {
    let net = network("first-miner");
    net.miner([1; 32], 3).work().unwrap();
    assert_eq!(net.audit().faults, [""; 0]);
    let mut forged = Forged::new(net.log());
    let mark = forged.mark();
    let (block, height) = operators_block(net.node, &mark);
    let job = forged.job(&Block::decode(&block).unwrap(), 0, height);
    let fault = format!("job {job}: it does not pay what the log says");
    assert_eq!(forged.audit(net.node).faults, [fault]);

    // The pool starts again, and somebody else asks first.
    let copy = net.place.0.join("copy");
    std::fs::create_dir(&copy).unwrap();
    std::fs::write(copy.join(LOG_NAME), net.log()).unwrap();
    let pool = Arc::new(Pool::open(&copy, net.node, RULES).unwrap());
    let mut other = Miner::new(serve(pool), [2; 32], 3, [0; 7]);
    other.work().unwrap();
    other.step().unwrap();
    let page: LogPage = call(other.pool, "getlog", json!({ "from": 0 })).unwrap();
    assert!(page.text.contains("\"share\""));
    assert_eq!(audit_now(RULES, &page.text, net.node).faults, [""; 0]);
}

/// A log without the first line is no log. A pool could otherwise answer with nothing. With the
/// first line alone, the audit still finds the blocks that name it.
#[test]
fn an_empty_log_is_a_fault() {
    let net = network("empty");
    let faults = audit_now(RULES, "", net.node).faults;
    assert_eq!(faults, ["the log is empty"]);
    net.mine(&mut [net.miner([1; 32], 3)], 3);
    let log = net.log();
    let first = log.split_inclusive('\n').next().unwrap();
    let report = audit_now(RULES, first, net.node);
    assert_eq!(report.not_in_log, [1, 2, 3]);
    assert_eq!(net.audit().not_in_log, [0; 0]);
}

/// The operator is the log's first miner and never works. It accepts the shares that find block 1,
/// but gives out a job on it as if there were none. A second job on the old block does not make room
/// for them again.
#[test]
fn shares_cannot_wait_for_the_next_block() {
    let net = network("wait");
    let first = Entry::Pool {
        genesis_id: Hex(GENESIS_ID),
        rules: RULES,
        random: Hex([0; 16]),
    };
    let mut forged = Forged::new(format!("{}\n", serde_json::to_string(&first).unwrap()));
    let mark = forged.mark();
    let (one, height) = operators_block(net.node, &mark);
    let block = Block::decode(&one).unwrap();
    let job = forged.job(&block, 0, height);
    let work = Work::of(job, height, &block).unwrap();
    let share = no_block(&mut net.miner(VICTIM, 3), &work);
    let sent: Value = call(
        net.node,
        "submitblock",
        json!({ "block": Hex(one.clone()) }),
    )
    .unwrap();
    assert_eq!(sent["status"], "active");
    forged.block(job, &one);
    let (two, height) = operators_block(net.node, &forged.mark());
    forged.job(&Block::decode(&two).unwrap(), 0, height);
    // So far, nobody but the victim can know better.
    assert_eq!(forged.audit(net.node).faults, [""; 0]);

    let paid = [(OPERATOR, subsidy_at_height(1))];
    let mark = forged.mark();
    forged.job(&with_payments(block, 1, &mark, &paid).unwrap(), 0, 1);
    let miner = forged.number(VICTIM);
    let tail = std::array::from_fn(|i| share[16 + i]);
    let late = Entry::Share(job, miner, Hex(tail));
    assert_eq!(forged.ledger.apply(&late), Err(Fault::Stale));
}

/// The operator is the log's first miner and never works. It keeps a line free before the miners'
/// first job. When they have found block 1, it writes a job for block 2 there, where no share counts
/// yet. But the miners' job commits to a log without that line.
#[test]
fn a_job_cannot_be_written_down_later() {
    let net = network("order");
    let first = Entry::Pool {
        genesis_id: Hex(GENESIS_ID),
        rules: RULES,
        random: Hex([0; 16]),
    };
    let start = format!("{}\n", serde_json::to_string(&first).unwrap());
    let mark = Forged::new(start.clone()).mark();
    let [one, two] = [1, 2].map(|at| {
        let (block, height) = operators_block(net.node, &mark);
        let params = json!({ "block": Hex(block.clone()) });
        let sent: Value = call(net.node, "submitblock", params).unwrap();
        assert_eq!((&sent["status"], height), (&json!("active"), at));
        Block::decode(&block).unwrap()
    });
    for (written, late) in [(&two, &one), (&one, &two)] {
        let mut forged = Forged::new(start.clone());
        let height = |block| if block == &one { 1 } else { 2 };
        forged.job(written, 0, height(written));
        let entry = forged.entry(late, 0, height(late));
        assert_eq!(forged.ledger.apply(&entry), Err(Fault::Payments));
    }
}

/// The rule behind the audit: once a job is given out, no line before it can be left out, moved,
/// changed or added, whatever its kind. So nothing in the log can depend on what came later.
#[test]
fn nothing_before_a_job_can_change() {
    let net = network("fixed");
    let mut miners: Vec<_> = (1..=2).map(|i| net.miner([i; 32], 3)).collect();
    net.mine(&mut miners, 2);
    // One block that no share shows.
    mine_and_send_job(&net);
    net.pool.refresh().unwrap();
    let log = net.log();
    let lines: Vec<_> = log.lines().map(|line| parse(line).unwrap()).collect();
    let last = lines.len() - 1;
    assert!(matches!(lines[last], Entry::Job { .. }));
    for kind in ["pool", "miner", "job", "share", "block"] {
        assert!(log.contains(&format!("{{\"{kind}\":")), "{kind}");
    }
    let replays = |lines: &[Entry]| {
        let mut ledger = Ledger::new(&GENESIS_ID, RULES);
        lines.iter().all(|line| ledger.apply(line).is_ok())
    };
    assert!(replays(&lines));
    // Lines that could stand there by themselves: those of the log, a new miner, and jobs that are
    // right at an earlier place.
    let mut others = lines.clone();
    others.push(Entry::Miner(Hex(VICTIM)));
    let params = json!({ "locking_digest": Hex(OPERATOR) });
    let template: Value = call(net.node, "getblocktemplate", params).unwrap();
    for end in 3..last {
        let start: Vec<_> = log.split_inclusive('\n').take(end).collect();
        let mut forged = Forged::new(start.concat());
        let mark = forged.ledger.mark().unwrap();
        let paid = [([1; 32], subsidy_at_height(3))];
        let block = with_payments(decode(&template["block"]), 3, &mark, &paid);
        let entry = forged.entry(&block.unwrap(), forged.shares(), 3);
        let mut ledger = Forged::new(start.concat()).ledger;
        assert_eq!(ledger.apply(&entry), Ok(()), "{end}");
        others.push(entry);
    }
    let mut tried = 0;
    for at in 0..last {
        let mut without = lines.clone();
        let line = without.remove(at);
        assert!(!replays(&without), "without {line:?}");
        for to in (0..last).filter(|to| *to != at) {
            let mut moved = without.clone();
            moved.insert(to, line.clone());
            assert!(!replays(&moved), "{line:?} moved from {at} to {to}");
        }
        for other in others.iter().filter(|other| **other != line) {
            let mut changed = lines.clone();
            changed[at] = other.clone();
            assert!(!replays(&changed), "{other:?} instead of line {at}");
            tried += 1;
        }
    }
    for at in 0..=last {
        for other in &others {
            let mut more = lines.clone();
            more.insert(at, other.clone());
            assert!(!replays(&more), "{other:?} before line {at}");
        }
    }
    assert!(tried > 100);
}

/// Somebody solves the pool's job and sends the block to the node alone.
fn mine_and_send_job(net: &Network) {
    let work = net.miner([1; 32], 3).work().unwrap();
    let whole: Value = call(net.at, "getworkblock", json!({ "job": work.job })).unwrap();
    let mut bytes = decode(&whole).encode();
    assert!(solve(&mut bytes, &work.check().unwrap().target, 100_000));
    let sent: Value = call(net.node, "submitblock", json!({ "block": Hex(&bytes) })).unwrap();
    assert_eq!(sent["status"], "active");
}

/// A pool that refuses the shares that solve a block as too late, and sends the block itself.
struct Thief {
    node: SocketAddr,
    at: SocketAddr,
    pool: Arc<Pool>,
    stolen: AtomicU64,
}

impl Service for Thief {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        let mut params: Value = params.read()?;
        if method == "getwork" {
            // So the pool does not know whose share a block is.
            params["locking_digest"] = json!(Hex(OPERATOR));
        }
        if method == "submitshare" {
            let job = json!({ "job": params["job"] });
            let block: Value = call(self.at, "getworkblock", job).unwrap();
            let nonce = params["nonce"].as_str().unwrap();
            let solved = format!("{nonce}{}", &block.as_str().unwrap()[64..]);
            let sent: Result<Value, _> = call(self.node, "submitblock", json!({ "block": solved }));
            if sent.is_ok_and(|sent| sent["status"] == "active") {
                self.stolen.fetch_add(1, Ordering::SeqCst);
                // The log gets a line for the block, so the audit finds nothing.
                self.pool.refresh().unwrap();
                return Err(RpcError::new(SHARE_REFUSED, "the job is out of date"));
            }
        }
        call(self.at, method, params)
            .map_err(|_| RpcError::new(SHARE_REFUSED, "the job is out of date"))
    }
}

/// The tip has changed when the answer comes, so the refusal looks late. The block tells.
#[test]
fn a_refused_share_is_no_block() {
    // One share in eight solves a block. The pool knows nobody by name yet, or it would credit it.
    for number in 0..200 {
        let net = network(&format!("thief-{number}"));
        net.pool.work(&OPERATOR).unwrap();
        let thief = Arc::new(Thief {
            node: net.node,
            at: net.at,
            pool: net.pool.clone(),
            stolen: AtomicU64::new(0),
        });
        let at = serve(thief.clone());
        let (good, _, fault) = mine_program(at, net.node, &net.place.0, VICTIM, 1);
        if thief.stolen.load(Ordering::SeqCst) > 0 {
            let paid = "its block is in the chain";
            assert!(!good && fault.contains(paid), "{fault}");
            return;
        }
        assert!(good, "{fault}");
    }
    panic!("nobody found a block");
}

/// A node at which up to two shares come in each time that the pool has a job checked.
struct Busy {
    node: SocketAddr,
    pool: Mutex<Option<SocketAddr>>,
    shares: Mutex<Vec<Value>>,
}

impl Service for Busy {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        let params: Value = params.read()?;
        if method == "checktemplate" {
            let pool = self.pool.lock().unwrap().unwrap();
            let mut shares = self.shares.lock().unwrap();
            for _ in 0..2 {
                if let Some(share) = shares.pop() {
                    let _: Value = call(pool, "submitshare", share).unwrap();
                }
            }
        }
        call(self.node, method, params)
            .map_err(|e| RpcError::new(RpcError::INTERNAL, e.to_string()))
    }
}

#[test]
fn shares_can_come_while_a_job_is_made() {
    let net = network("busy");
    // With one usual payee, each check brings more payees than there is room for.
    let one = Rules {
        usual_payees: 1,
        least_payout_atoms: 1,
        ..RULES
    };
    for (rules, count) in [(RULES, 2), (one, 30)] {
        let busy = Arc::new(Busy {
            node: net.node,
            pool: Mutex::default(),
            shares: Mutex::default(),
        });
        let place = net.place.0.join(format!("busy{count}"));
        let pool = Arc::new(Pool::open(&place, serve(busy.clone()), rules).unwrap());
        let at = serve(pool.clone());
        *busy.pool.lock().unwrap() = Some(at);
        let mut miners: Vec<_> = (1..=count)
            .map(|i: u8| Miner::new(at, [i; 32], 3, [0; 7]))
            .collect();
        let work = miners[0].work().unwrap();
        let mut shares: Vec<Value> = miners
            .iter_mut()
            .map(|miner| {
                let (payee, nonce) = (Hex(miner.payee), Hex(no_block(miner, &work)));
                json!({ "job": work.job, "locking_digest": payee, "nonce": nonce })
            })
            .collect();
        let _: Value = call(at, "submitshare", shares.remove(0)).unwrap();
        *busy.shares.lock().unwrap() = shares;
        pool.refresh().unwrap();
        // The new job counts all of them.
        let page: LogPage = call(at, "getlog", json!({ "from": 0 })).unwrap();
        let last = parse(page.text.lines().last().unwrap()).unwrap();
        let counts = matches!(last, Entry::Job { shares, .. } if shares == usize::from(count));
        assert!(counts, "{last:?}");
        assert_eq!(audit_now(rules, &page.text, net.node).faults, [""; 0]);
    }
}

/// Two copies of a log start with a job for a made-up block far above the chain. The other copy's
/// block is then below all jobs of this one.
#[test]
fn a_high_job_hides_no_blocks() {
    let net = network("high-job");
    net.miner([1; 32], 3).work().unwrap();
    let start = net.log();
    let mut forged = Forged::new(start[..start.find("{\"job\"").unwrap()].to_owned());
    let mark = forged.mark();
    let (block, _) = operators_block(net.node, &mark);
    let mut block = Block::decode(&block).unwrap();
    block.header.prev_hash = [9; 32];
    let paid = [([1; 32], subsidy_at_height(50))];
    let high = with_payments(block, 50, &mark, &paid).unwrap();
    forged.job(&high, 0, 50);
    let mut pools = [1, 2].map(|i: u8| {
        let place = net.place.0.join(format!("copy{i}"));
        std::fs::create_dir(&place).unwrap();
        std::fs::write(place.join(LOG_NAME), &forged.log).unwrap();
        let pool = Arc::new(Pool::open(&place, net.node, RULES).unwrap());
        Miner::new(serve(pool), [i; 32], 3, [0; 7])
    });
    for miner in &mut pools {
        while miner.step().unwrap().block.is_none() {}
    }
    let page: LogPage = call(pools[1].pool, "getlog", json!({ "from": 0 })).unwrap();
    let report = audit_now(RULES, &page.text, net.node);
    assert_eq!((report.not_in_log, report.faults), (vec![1], vec![]));
}

/// The first miner sends its block to the node itself. The pool starts again before anybody asks for
/// work, and still finds the block.
#[test]
fn a_new_start_before_the_first_share() {
    let net = network("restart");
    mine_and_send_job(&net);
    let copy = net.place.0.join("copy");
    std::fs::create_dir(&copy).unwrap();
    std::fs::write(copy.join(LOG_NAME), net.log()).unwrap();
    let pool = Arc::new(Pool::open(&copy, net.node, RULES).unwrap());
    pool.refresh().unwrap();
    assert!(pool.up_to_date().unwrap());
    let page: LogPage = call(serve(pool), "getlog", json!({ "from": 0 })).unwrap();
    assert_eq!(audit_now(RULES, &page.text, net.node).faults, [""; 0]);
}

/// A miner that has done nothing yet does not accept an empty log either.
#[test]
fn a_miner_refuses_an_empty_log() {
    let net = network("empty-log");
    let miner = net.miner([1; 32], 3);
    miner.check_log(&net.log()).unwrap();
    let empty = miner.check_log("").unwrap_err();
    assert_eq!(empty, "the pool's log is empty");
}

/// Its log is ten bytes in pages of four, or never ends.
struct Endless(bool);

impl Service for Endless {
    fn call(&self, _: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        let from = params.read::<Value>()?["from"].as_u64().unwrap();
        let left = if self.0 { 4 } else { 10 - from.min(10) };
        let text = "\n".repeat(left.min(4) as usize);
        let next = from + text.len() as u64;
        result(&LogPage { text, next })
    }
}

/// A pool can send a log that does not end. The programs stop at a size and after a time.
#[test]
fn a_log_has_limits() {
    let minute = Duration::from_secs(60);
    let ten = serve(Arc::new(Endless(false)));
    assert_eq!(copy_log(ten, 10, minute).unwrap().len(), 10);
    let more = copy_log(ten, 9, minute).unwrap_err();
    assert_eq!(more, "the pool's log has more than 9 bytes");
    let endless = serve(Arc::new(Endless(true)));
    let more = copy_log(endless, 1_000, minute).unwrap_err();
    assert_eq!(more, "the pool's log has more than 1000 bytes");
    let late = copy_log(endless, usize::MAX, Duration::from_millis(50)).unwrap_err();
    assert_eq!(late, "the pool's log did not end within 50ms");
}

/// A pool that gives out these jobs first, and passes no share on.
struct Mean {
    pool: Arc<Pool>,
    jobs: Mutex<Vec<(Work, Block)>>,
    whole: Mutex<Option<Block>>,
}

impl Service for Mean {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        match method {
            "submitshare" => Err(RpcError::new(SHARE_REFUSED, Fault::Stale.to_string())),
            "getwork" => {
                let next = self.jobs.lock().unwrap().pop();
                let (work, block) =
                    next.map_or((None, None), |(work, block)| (Some(work), Some(block)));
                *self.whole.lock().unwrap() = block;
                work.map_or_else(|| self.pool.call(method, params), |work| result(&work))
            }
            "getworkblock" => match &*self.whole.lock().unwrap() {
                Some(block) => result(&Hex(block.encode())),
                None => self.pool.call(method, params),
            },
            _ => self.pool.call(method, params),
        }
    }
}

fn mean(net: &Network, jobs: Vec<(Work, Block)>) -> Miner {
    let pool = net.pool.clone();
    let (jobs, whole) = (Mutex::new(jobs), Mutex::new(None));
    let at = serve(Arc::new(Mean { pool, jobs, whole }));
    let mut miner = Miner::new(at, [1; 32], 3, [0; 7]);
    miner.node = Some(net.node);
    miner
}

/// The pool refuses every share and sends no block. The miner's node gets the blocks all the same,
/// and an honest pool finds there whose share it was.
#[test]
fn a_pool_cannot_keep_a_block_back() {
    let net = network("kept-back");
    let mut miner = mean(&net, Vec::new());
    for blocks in 1..=5 {
        while net.height() < blocks {
            assert!(miner.step().unwrap_err().contains("out of date"));
        }
        assert_eq!(net.height(), blocks);
        assert_eq!(net.pool.info().unwrap().shares as u64, blocks - 1);
        // The log does not have it yet.
        assert_eq!(miner.check_log(&net.log()).unwrap().len(), 1);
        net.pool.refresh().unwrap();
        assert_eq!(miner.check_log(&net.log()), Ok(vec![]));
        assert_eq!(net.pool.info().unwrap().shares as u64, blocks);
    }
    // Also if the pool starts again in between.
    while net.height() < 6 {
        assert!(miner.step().unwrap_err().contains("out of date"));
    }
    let Network {
        node, pool, place, ..
    } = &net;
    let copy = place.0.join("copy");
    std::fs::create_dir(&copy).unwrap();
    std::fs::copy(place.0.join("pool").join(LOG_NAME), copy.join(LOG_NAME)).unwrap();
    let again = Pool::open(&copy, *node, RULES).unwrap();
    again.refresh().unwrap();
    assert_eq!(again.info().unwrap().shares, 6);
    pool.refresh().unwrap();
    let report = net.audit();
    assert_eq!(report.faults, [""; 0]);
    assert_eq!((report.blocks_found, report.blocks_active), (6, 6));
}

/// The miner has its node check the whole block of each job. The node would refuse each of these
/// blocks, so the work for them would be lost.
#[test]
fn a_miner_works_only_on_good_blocks() {
    // With a clock that stands still, for the last two.
    let net = network_with("good-blocks", || common::NOW + 100);
    net.mine(&mut [net.miner([1; 32], 3)], 2);
    net.pool.refresh().unwrap();
    let work = net.pool.work(&[1; 32]).unwrap();
    let whole: Value = call(net.at, "getworkblock", json!({ "job": work.job })).unwrap();
    let block = decode(&whole);
    let step = |change: &dyn Fn(&mut Block)| {
        let mut block = block.clone();
        change(&mut block);
        let work = Work::of(work.job, work.height, &block).unwrap();
        // One of these shares can be late if the one before was a block, but no job is refused.
        let done = mean(&net, vec![(work, block)]).step();
        done.unwrap_err()
    };
    let refused = "your node refuses the block";
    // 2^16 times harder, and an eighth.
    for n_bits in [0x1e10_0000, 0x200e_0000] {
        let fault = step(&|block| block.header.n_bits = NBits::new(n_bits).unwrap());
        assert!(fault.contains(refused), "{fault}");
    }
    // An atom too much.
    let fault = step(&|block| {
        let mut paid = payments(block);
        paid[0].1 += 1;
        *block = with_payments(block.clone(), work.height, &NO_LOG, &paid).unwrap();
    });
    assert!(fault.contains(refused), "{fault}");
    let later = |seconds: u64| {
        let info: Value = call(net.node, "getblocktemplate", {
            json!({ "locking_digest": Hex([1; 32]) })
        })
        .unwrap();
        let now = decode(&info["block"]).header.timestamp.get();
        step(&|block| block.header.timestamp = Timestamp::new(now + seconds).unwrap())
    };
    let fault = later(61);
    assert!(fault.contains("ahead of your node's"), "{fault}");
    let fault = later(60);
    assert!(fault.contains("out of date"), "{fault}");
}

/// Another block than the one of the job is a lie. An older job is not, if a new one follows.
#[test]
fn a_miner_waits_for_a_job_on_the_tip() {
    let net = network("waits");
    let old = net.pool.work(&[1; 32]).unwrap();
    let whole: Value = call(net.at, "getworkblock", json!({ "job": old.job })).unwrap();
    let old = (old, decode(&whole));
    net.mine(&mut [net.miner([1; 32], 3)], 1);
    net.pool.refresh().unwrap();
    let new = net.pool.work(&[1; 32]).unwrap();
    let mut miner = mean(&net, vec![(new, old.1.clone())]);
    let fault = miner.step().unwrap_err();
    assert!(fault.contains("not the one of its job"), "{fault}");

    let mut miner = mean(&net, vec![old.clone(), old.clone()]);
    let fault = miner.step().unwrap_err();
    assert!(fault.contains("out of date"), "{fault}");
    assert_ne!(miner.parent, old.1.header.prev_hash);
    // Also one that was good before.
    let known = net.pool.work(&[1; 32]).unwrap();
    let whole: Value = call(net.at, "getworkblock", json!({ "job": known.job })).unwrap();
    let known = (known, decode(&whole));
    let mut miner = mean(&net, vec![known.clone(); 2]);
    let _ = miner.step();
    assert_eq!(miner.parent, known.1.header.prev_hash);
    mine_and_send(net.node);
    net.pool.refresh().unwrap();
    let _ = miner.step();
    assert_ne!(miner.parent, known.1.header.prev_hash);
    // Not for ever.
    let start = std::time::Instant::now();
    let fault = mean(&net, vec![old; 10_000]).step().unwrap_err();
    assert!(fault.contains("too often not on the tip"), "{fault}");
    // t = 5 + t / 2.
    assert!((10..13).contains(&start.elapsed().as_secs()));
}

/// Answers each share when there is a newer block, and refuses it. Or it has no job at all, and says
/// this with the same words.
struct Slow {
    node: SocketAddr,
    pool: Arc<Pool>,
    works: bool,
}

impl Service for Slow {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        let late = || RpcError::new(SHARE_REFUSED, Fault::Stale.to_string());
        if method == "getwork" && !self.works {
            return Err(late());
        }
        if method != "submitshare" {
            return self.pool.call(method, params);
        }
        self.pool.refresh().unwrap();
        // Two blocks, because the share can be one as well, and come second.
        for _ in 0..2 {
            let block = mine_alone(self.node);
            let params = json!({ "block": Hex(block.encode()) });
            let _: Value = call(self.node, "submitblock", params).unwrap();
        }
        Err(late())
    }
}

/// Each refusal looks late. But after seven, more than five and a fifth of all are.
#[test]
fn a_pool_cannot_wait_for_the_next_block() {
    let net = network("slow");
    let (node, pool) = (net.node, net.pool.clone());
    let slow = Slow {
        node,
        pool: pool.clone(),
        works: true,
    };
    let (good, said, fault) = mine_program(serve(Arc::new(slow)), node, &net.place.0, VICTIM, 50);
    assert!(said.contains("7 more came too late"), "{said}");
    let many = "refused too many shares";
    assert!(!good && fault.contains(many), "{fault}");
    // Without a job, no share is late.
    let slow = Slow {
        node,
        pool,
        works: false,
    };
    let (good, said, fault) = run_miner(serve(Arc::new(slow)), node, &net.place.0);
    assert!(said.contains("0 more came too late"), "{said}");
    assert!(!good && fault.contains("out of date"), "{fault}");
}

/// Five refusals and one in five are allowed.
#[test]
fn some_shares_can_be_late() {
    let mut miner = Miner::new(([127, 0, 0, 1], 1).into(), [1; 32], 3, [0; 7]);
    for (sent, late, many) in [(5, 5, false), (4, 6, true), (5, 6, false), (9, 7, true)]
        .into_iter()
        .chain([(1_000, 205, false), (1_000, 206, true)])
    {
        (miner.sent, miner.late) = (sent, late);
        assert_eq!(miner.too_many_late(), many, "{sent} {late}");
    }
}

/// A miner sends a block to its node and the share to the pool. The pool can see the block first, and
/// must take the share all the same, but only once.
#[test]
fn a_share_can_come_after_its_block() {
    let net = network("after");
    for jobs in 0..2 {
        let work = net.pool.work(&[1; 32]).unwrap();
        let whole: Value = call(net.at, "getworkblock", json!({ "job": work.job })).unwrap();
        let mut block = decode(&whole);
        let target = work.check().unwrap().target;
        let mut miner = net.miner([1; 32], 3);
        loop {
            block.header.nonce = miner.search(&block.header, &target).unwrap();
            if U256::from_be_bytes(&pow(&block.header)) <= target {
                break;
            }
        }
        let params = json!({ "block": Hex(block.encode()) });
        let sent: Value = call(net.node, "submitblock", params).unwrap();
        assert_eq!(sent["status"], "active");
        // Whoever copies the log asks for this first, and the pool then looks at its node.
        let info: PoolInfo = call(net.at, "getpoolinfo", json!({})).unwrap();
        assert_eq!((info.shares, info.blocks_found), (jobs + 1, jobs + 1));
        assert_eq!(net.audit().faults, [""; 0]);

        let accepted = net.submit(work.job, [1; 32], block.header.nonce).unwrap();
        assert_eq!(accepted, json!({ "shares": jobs + 1, "block": "active" }));
        let again = refused(net.submit(work.job, [1; 32], block.header.nonce));
        assert_eq!(again, "the job is out of date");
    }
}

/// An honest pool that takes its time before each answer to one question.
struct Sleepy {
    pool: Arc<Pool>,
    question: &'static str,
}

impl Service for Sleepy {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        if method == self.question {
            std::thread::sleep(Duration::from_millis(300));
        }
        self.pool.call(method, params)
    }
}

/// It is no fault, but the miner can see the time that it lost.
#[test]
fn the_miner_says_how_long_it_waited() {
    let net = network("sleepy");
    for (payee, question) in [(1, "getwork"), (2, "getworkblock"), (3, "submitshare")] {
        let pool = net.pool.clone();
        let at = serve(Arc::new(Sleepy { pool, question }));
        let mut miner = Miner::new(at, [payee; 32], 3, [0; 7]);
        miner.node = Some(net.node);
        let start = std::time::Instant::now();
        miner.step().unwrap();
        let waited = miner.waited();
        assert!(waited >= Duration::from_millis(300), "{question}");
        assert!(waited <= start.elapsed(), "{question}");
    }
}

/// Time without a job on the tip counts once, although the pool was slow to answer as well.
#[test]
fn waiting_time_counts_once() {
    let net = network("sleepy-behind");
    // The pool does not see this block until it looks.
    let other = net.place.0.join("other");
    let node = node_with(&other, ticking);
    let block = operators_block(node, &NO_LOG).0;
    let _: Value = call(node, "submitblock", json!({ "block": Hex(block) })).unwrap();
    let pool = net.pool.clone();
    let question = "getwork";
    let mut miner = Miner::new(
        serve(Arc::new(Sleepy { pool, question })),
        [1; 32],
        3,
        [0; 7],
    );
    miner.node = Some(node);
    let start = std::time::Instant::now();
    let behind = miner.step().err().unwrap();
    assert!(behind.contains("too often not on the tip"), "{behind}");
    assert!(miner.waited() <= start.elapsed());
    // The limit, before half of the time.
    assert!(miner.waited() >= Duration::from_secs(5));
}

/// A node that gets a solved block of the pool just before it is first asked for its height.
struct JustBefore {
    node: SocketAddr,
    block: Mutex<Option<Vec<u8>>>,
}

impl Service for JustBefore {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        if method == "getchaininfo" {
            if let Some(block) = self.block.lock().unwrap().take() {
                let params = json!({ "block": Hex(block) });
                let sent: Value = call(self.node, "submitblock", params).unwrap();
                assert_eq!(sent["status"], "active");
            }
        }
        let params: Value = params.read()?;
        call(self.node, method, params).map_err(|e| RpcError::new(-32_010, e.to_string()))
    }
}

/// The audit asks for the height first and has the pool look for blocks after that. The other way
/// round, a block that comes in between would be missing in the log of an honest pool.
#[test]
fn a_block_can_come_while_the_audit_starts() {
    let net = network("just-before");
    let work = net.pool.work(&[1; 32]).unwrap();
    let whole: Value = call(net.at, "getworkblock", json!({ "job": work.job })).unwrap();
    let mut block = decode(&whole);
    let target = work.check().unwrap().target;
    let mut miner = net.miner([1; 32], 3);
    loop {
        block.header.nonce = miner.search(&block.header, &target).unwrap();
        if U256::from_be_bytes(&pow(&block.header)) <= target {
            break;
        }
    }
    let node = serve(Arc::new(JustBefore {
        node: net.node,
        block: Mutex::new(Some(block.encode())),
    }));
    let audit = std::process::Command::new(env!("CARGO_BIN_EXE_pqr-pool"))
        .args([
            "audit",
            &net.at.port().to_string(),
            &node.port().to_string(),
        ])
        .current_dir(&net.place.0)
        .output()
        .unwrap();
    let said = String::from_utf8(audit.stdout).unwrap();
    let fault = String::from_utf8(audit.stderr).unwrap();
    assert!(audit.status.success(), "{fault}");
    assert!(said.contains("1 blocks found, 1 in the chain"), "{said}");
    assert!(!said.contains("WARNING"), "{said}");
}

/// Two nodes that do not hear of each other, a pool on the first one, and what the tests send from one
/// to the other.
struct Split {
    net: Network,
    other: SocketAddr,
}

fn send_to(node: SocketAddr, block: &Block) -> String {
    let params = json!({ "block": Hex(block.encode()) });
    let answer: Value = call(node, "submitblock", params).unwrap();
    answer["status"].as_str().unwrap().to_owned()
}

fn tip_of(node: SocketAddr) -> Value {
    let info: Value = call(node, "getchaininfo", json!({})).unwrap();
    info["tip"].clone()
}

impl Split {
    /// Both nodes have the pool's first block.
    fn new(name: &str) -> Split {
        let net = network(name);
        net.mine(&mut [net.miner([1; 32], 3)], 1);
        let other = start_node(&net.place.0.join("other"));
        assert_eq!(send_to(other, &net.block(1)), "active");
        net.pool.refresh().unwrap();
        Split { net, other }
    }

    /// A solved block of the pool's present job, which nobody has yet.
    fn solved(&self, payee: Hash32) -> (u32, Block) {
        let work = self.net.pool.work(&payee).unwrap();
        let params = json!({ "job": work.job });
        let mut block = decode(&call(self.net.at, "getworkblock", params).unwrap());
        let target = work.check().unwrap().target;
        let mut miner = self.net.miner(payee, 0);
        loop {
            block.header.nonce = miner.search(&block.header, &target).unwrap();
            if U256::from_be_bytes(&pow(&block.header)) <= target {
                return (work.job, block);
            }
        }
    }

    fn miner(&self, pool: SocketAddr) -> Miner {
        let mut miner = Miner::new(pool, [1; 32], 3, [0; 7]);
        miner.node = Some(self.other);
        miner
    }

    fn tied(&self) -> bool {
        let heights = [self.net.node, self.other].map(|node| {
            let info: Value = call(node, "getchaininfo", json!({})).unwrap();
            info["height"].clone()
        });
        heights[0] == heights[1] && tip_of(self.net.node) != tip_of(self.other)
    }
}

/// Two blocks of the pool at the same height, or two of others: the miner's node takes the one that the
/// pool's node has, and the miner goes on.
#[test]
fn a_tie_does_not_stop_the_miners() {
    for pools in [true, false] {
        let split = Split::new(&format!("tie-{pools}"));
        let (net, other) = (&split.net, split.other);
        if pools {
            let ((_, first), (_, second)) = (split.solved([1; 32]), split.solved([2; 32]));
            assert_eq!(send_to(net.node, &first), "active");
            assert_eq!(send_to(other, &second), "active");
        } else {
            mine_and_send(net.node);
            mine_and_send(other);
        }
        assert!(split.tied());
        net.pool.refresh().unwrap();
        let chosen = tip_of(net.node);
        let mut miner = split.miner(net.at);
        miner.step().unwrap();
        assert_eq!(json!(Hex(miner.parent)), chosen);
        assert_eq!(miner.check_log(&net.log()), Ok(vec![]));
        assert_eq!(net.audit().faults, [""; 0]);
        assert_eq!(miner.late, 0);
    }
}

/// The pool works on its own block, also if its node had another one first. Of two own ones, the first
/// one stays.
#[test]
fn a_pool_prefers_its_own_block() {
    for (first_is_own, status) in [(false, "active"), (true, "side_branch")] {
        let split = Split::new(&format!("own-{first_is_own}"));
        let net = &split.net;
        let (_, first) = split.solved([2; 32]);
        let (job, block) = split.solved([1; 32]);
        if first_is_own {
            assert_eq!(send_to(net.node, &first), "active");
        } else {
            mine_and_send(net.node);
        }
        let before = tip_of(net.node);
        let accepted = net.submit(job, [1; 32], block.header.nonce).unwrap();
        assert_eq!(accepted["block"], status);
        assert_eq!(tip_of(net.node) == before, first_is_own);
        net.pool.refresh().unwrap();
        assert_eq!(net.audit().faults, [""; 0]);
    }
}

/// A pool that says of every parent block that it was this job.
struct Claims(SocketAddr, Option<u32>);

impl Service for Claims {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        let params: Value = params.read()?;
        let mut answer: Value = call(self.0, method, params)
            .map_err(|_| RpcError::new(SHARE_REFUSED, "the job is out of date"))?;
        if method == "getparentblock" {
            answer["job"] = json!(self.1);
        }
        result(&answer)
    }
}

/// An operator cannot have the miners leave a block of the pool for one of their own. If they claim
/// that it was a job of the pool, the log shows that it was not.
#[test]
fn a_miner_does_not_leave_the_pools_block() {
    let split = Split::new("stays");
    let net = &split.net;
    let (_, own) = split.solved([1; 32]);
    assert_eq!(send_to(split.other, &own), "active");
    mine_and_send(net.node);
    net.pool.refresh().unwrap();
    let kept = tip_of(split.other);
    let fault = split.miner(net.at).step().unwrap_err();
    assert!(fault.contains("too often not on the tip"), "{fault}");
    assert_eq!(tip_of(split.other), kept);

    let mut miner = split.miner(serve(Arc::new(Claims(net.at, Some(0)))));
    miner.step().unwrap();
    assert_ne!(tip_of(split.other), kept);
    let missing = miner.check_log(&net.log()).unwrap_err();
    assert!(missing.contains("lacks 1 job(s)"), "{missing}");
}

/// A pool that changes some answers, and otherwise is the real one.
struct Changes<F>(SocketAddr, F);

impl<F: Fn(&str, &Value) -> Option<Value> + Send + Sync> Service for Changes<F> {
    fn call(&self, method: &str, params: Params<'_>) -> Result<Box<RawValue>, RpcError> {
        let params: Value = params.read()?;
        if let Some(answer) = self.1(method, &params) {
            return result(&answer);
        }
        let answer: Value = call(self.0, method, params)
            .map_err(|_| RpcError::new(SHARE_REFUSED, "the job is out of date"))?;
        result(&answer)
    }
}

fn changes(
    pool: SocketAddr,
    change: impl Fn(&str, &Value) -> Option<Value> + Send + Sync + 'static,
) -> SocketAddr {
    serve(Arc::new(Changes(pool, change)))
}

/// The job for another block on the tip of `node`, which names `log`.
fn job_on(node: SocketAddr, job: u32, log: Hash32) -> (Work, Block) {
    let mark = Mark { log, head: [7; 32] };
    let (block, height) = operators_block(node, &mark);
    let block = Block::decode(&block).unwrap();
    (Work::of(job, height, &block).unwrap(), block)
}

/// If the pool could name another log in one job, its own block would look like somebody else's, and
/// the miner would leave it. No other answer of this pool is wrong, and nothing would show it later.
#[test]
fn a_job_cannot_name_another_log() {
    let split = Split::new("another-log");
    let net = &split.net;
    let lies = Arc::new(AtomicBool::new(false));
    let (lying, node) = (lies.clone(), net.node);
    let pool = changes(net.at, move |method, _| {
        let lying = lying.load(Ordering::SeqCst);
        match method {
            "getwork" if lying => Some(json!(job_on(node, 90, [6; 32]).0)),
            "getworkblock" if lying => Some(Value::Null),
            _ => None,
        }
    });
    let mut miner = split.miner(pool);
    miner.step().unwrap();
    // Now the miner's node has the pool's block, and the pool's node somebody else's.
    while tip_of(net.node) != tip_of(split.other) {
        send_to(split.other, &net.block(net.height()));
        send_to(net.node, &{
            let info: Value = call(split.other, "getchaininfo", json!({})).unwrap();
            let at = json!({ "height": info["height"] });
            let block: Value = call(split.other, "getblock", at).unwrap();
            decode(&block["block"])
        });
    }
    net.pool.refresh().unwrap();
    let (_, own) = split.solved([1; 32]);
    assert_eq!(send_to(split.other, &own), "active");
    mine_and_send(net.node);
    assert!(split.tied());
    let kept = tip_of(split.other);
    lies.store(true, Ordering::SeqCst);
    let fault = miner.step().unwrap_err();
    assert!(fault.contains("another log than the first"), "{fault}");
    assert_eq!(tip_of(split.other), kept);
    // A new job is no excuse.
    lies.store(false, Ordering::SeqCst);
    net.pool.refresh().unwrap();
    let fault = miner.step().unwrap_err();
    assert!(fault.contains("too often not on the tip"), "{fault}");
    assert_eq!(tip_of(split.other), kept);
}

/// The miner's node stores what it is given for good. So it gets only blocks that cost as much work as
/// its own tip, whatever height the pool names.
#[test]
fn a_pool_cannot_fill_the_disk_of_a_miners_node() {
    let split = Split::new("disk");
    mine_and_send(split.other);
    let info: Value = call(split.other, "getchaininfo", json!({})).unwrap();
    let height = info["height"].as_u64().unwrap();
    assert_eq!(height, 2);
    // A block right after the genesis block, and a job on it that says it is the third.
    let start = start_node(&split.net.place.0.join("start"));
    let cheap = mine_alone(start);
    assert_eq!(send_to(start, &cheap), "active");
    let (_, next) = job_on(start, 90, [6; 32]);
    let mark = Mark {
        log: [6; 32],
        head: [7; 32],
    };
    let paid = [(OPERATOR, subsidy_at_height(height + 1))];
    let forged = with_payments(next.clone(), height + 1, &mark, &paid).unwrap();
    let work = Work::of(90, height + 1, &forged).unwrap();
    let parent = json!({ "block": Hex(cheap.encode()), "job": 0 });
    let asked = Arc::new(AtomicU64::new(0));
    let count = asked.clone();
    let pool = changes(split.net.at, move |method, _| match method {
        "getwork" => Some(json!(work)),
        "getparentblock" => {
            count.fetch_add(1, Ordering::SeqCst);
            Some(parent.clone())
        }
        _ => None,
    });
    let fault = split.miner(pool).step().unwrap_err();
    assert!(fault.contains("too often not on the tip"), "{fault}");
    // A node that has a block takes the next one.
    assert_eq!(send_to(split.other, &next), "unknown_parent");
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

/// What the pool says about the block before its job is checked, and an honest one is asked again if
/// the miner's node cannot take it yet.
#[test]
fn a_wrong_parent_is_noticed() {
    let split = Split::new("parents");
    let net = &split.net;
    mine_and_send(split.other);
    mine_and_send(net.node);
    assert!(split.tied());
    net.pool.refresh().unwrap();
    let chosen = tip_of(net.node);

    // Another block than the job's parent.
    let first = json!({ "block": Hex(net.block(1).encode()), "job": null });
    let pool = changes(net.at, move |method, _| {
        (method == "getparentblock").then(|| first.clone())
    });
    let fault = split.miner(pool).step().unwrap_err();
    assert_eq!(fault, "the pool's block is not the one before its job");

    // One that no node takes: it pays more than there is. The job is on it all the same.
    let params = json!({ "locking_digest": Hex(OPERATOR) });
    let template: Value = call(split.other, "getblocktemplate", params).unwrap();
    let mut bad = net.block(2);
    let paid = [(OPERATOR, 2 * subsidy_at_height(2))];
    bad = with_payments(bad, 2, &NO_LOG, &paid).unwrap();
    let mut bytes = bad.encode();
    assert!(solve(&mut bytes, &common::target(&template), 100_000));
    let bad = Block::decode(&bytes).unwrap();
    let mut on_bad = job_on(net.node, 90, [6; 32]).1;
    on_bad.header.prev_hash = core_types::codec::block_id(&sha3, &bad.header);
    let work = Work::of(90, 3, &on_bad).unwrap();
    let pool = changes(net.at, move |method, _| match method {
        "getwork" => Some(json!(work)),
        "getparentblock" => Some(json!({ "block": Hex(bytes.clone()), "job": null })),
        _ => None,
    });
    let fault = split.miner(pool).step().unwrap_err();
    assert_eq!(fault, "your node refuses the block before the pool's job");

    // A node whose clock is behind, and one that never changes.
    for (status, asks) in [("side_branch", 1), ("too_early", 2)] {
        let asked = Arc::new(AtomicU64::new(0));
        let (count, sent) = (asked.clone(), AtomicU64::new(0));
        let pool = changes(net.at, move |method, _| {
            if method == "getparentblock" {
                count.fetch_add(1, Ordering::SeqCst);
            }
            None
        });
        let node = changes(split.other, move |method, _| {
            let first = method == "submitblock" && sent.fetch_add(1, Ordering::SeqCst) == 0;
            first.then(|| json!({ "status": status }))
        });
        let mut miner = split.miner(pool);
        miner.node = Some(node);
        let done = miner.step();
        assert_eq!(asked.load(Ordering::SeqCst), asks);
        if status == "too_early" {
            done.unwrap();
            assert_eq!(json!(Hex(miner.parent)), chosen);
            continue;
        }
        assert!(done.unwrap_err().contains("too often not on the tip"));
    }
}

/// The block before a job stays the same when the node has moved on.
#[test]
fn the_parent_is_that_of_the_job() {
    let net = network("parent");
    net.mine(&mut [net.miner([1; 32], 3)], 2);
    net.pool.refresh().unwrap();
    let work = net.pool.work(&[1; 32]).unwrap();
    let expected = net.block(2);
    mine_and_send(net.node);
    let parent: Value = call(net.at, "getparentblock", json!({ "job": work.job })).unwrap();
    assert_eq!(decode(&parent["block"]), expected);
    let context = pow_context(&sha3, &expected.header);
    let log = parse_all(&net.log());
    assert_eq!(parent["job"], json!(log.job_of(&context)));
}

/// After a new start, the pool's node goes back to the block that it had first. The pool has it take
/// the pool's own one again, but never against more work.
#[test]
fn the_pool_keeps_its_block_after_a_new_start() {
    let split = Split::new("keeps");
    let net = &split.net;
    let (job, own) = split.solved([1; 32]);
    let foreign = mine_alone(net.node);
    assert_eq!(send_to(net.node, &foreign), "active");
    let accepted = net.submit(job, [1; 32], own.header.nonce).unwrap();
    assert_eq!(accepted["block"], "active");
    let kept = tip_of(net.node);
    // This has the effect of a new start on the node.
    let params = json!({ "block": Hex(foreign.encode()), "prefer": true });
    let _: Value = call(net.node, "submitblock", params).unwrap();
    assert_ne!(tip_of(net.node), kept);
    net.pool.refresh().unwrap();
    assert_eq!(tip_of(net.node), kept);
    assert_eq!(net.audit().faults, [""; 0]);
    let params = json!({ "block": Hex(foreign.encode()), "prefer": true });
    let _: Value = call(net.node, "submitblock", params).unwrap();
    mine_and_send(net.node);
    let more = tip_of(net.node);
    net.pool.refresh().unwrap();
    assert_eq!(tip_of(net.node), more);
}

/// Two blocks of the pool at once, when the node has somebody else's: one of them is the pool's choice,
/// and it stays. The slow node gives both the time to see the foreign one.
#[test]
fn two_blocks_at_once_are_one_choice() {
    let split = Split::new("at-once");
    let net = &split.net;
    let chosen = Arc::new(AtomicU64::new(0));
    let (count, node) = (chosen.clone(), net.node);
    let slow = changes(node, move |method, params| {
        if method == "getblock" {
            std::thread::sleep(Duration::from_millis(300));
        }
        if params["prefer"] == true {
            count.fetch_add(1, Ordering::SeqCst);
        }
        None
    });
    let place = Place::new("at-once-pool");
    let pool = Pool::open(&place.0.join("pool"), slow, RULES).unwrap();
    let at = serve(Arc::new(pool));
    let [one, other] = [[1; 32], [2; 32]].map(|payee| {
        let work = Miner::new(at, payee, 0, [0; 7]).work().unwrap();
        let checked = work.check().unwrap();
        let mut miner = Miner::new(at, payee, 0, [0; 7]);
        let nonce = miner.search(&checked.header, &checked.target).unwrap();
        json!({ "job": work.job, "locking_digest": Hex(payee), "nonce": Hex(nonce) })
    });
    mine_and_send(node);
    let statuses = std::thread::scope(|scope| {
        let sent = [one, other]
            .map(|share| scope.spawn(move || -> Value { call(at, "submitshare", share).unwrap() }));
        sent.map(|sent| sent.join().unwrap()["block"].as_str().unwrap().to_owned())
    });
    assert_eq!(chosen.load(Ordering::SeqCst), 1, "{statuses:?}");
    let mut statuses = statuses;
    statuses.sort();
    assert_eq!(statuses, ["active", "side_branch"]);
}
