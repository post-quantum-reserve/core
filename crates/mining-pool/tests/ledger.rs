//! What the log accepts, at its limits. The auditor relies on these checks alone, because a
//! dishonest pool would not make them.

use core_types::block::pow_hash;
use core_types::codec::{Block, BlockHeader, Timestamp, Wire, MAX_SUPPLY_ATOMS};
use core_types::u256::U256;
use core_types::Hash32;
use devnet::genesis::genesis_block;
use mining_pool::book::Rules;
use mining_pool::ledger::{Entry, Fault, Ledger};
use mining_pool::share::{nonce, share_target, tail, Tail};
use node::rules::{blake3, sha3};
use node_rpc::hex::Hex;

const PAYEE: Hash32 = [1; 32];
const RULES: Rules = Rules {
    max_level: 1,
    ..Rules::DEFAULT
};

/// The header of job number `number`.
fn header(number: u8) -> BlockHeader {
    let genesis = Block::decode(&genesis_block().unwrap()).unwrap();
    let mut header = genesis.header;
    header.nonce = [0; 32];
    header.timestamp = Timestamp::new(u64::from(number)).unwrap();
    header
}

fn job(number: u8, shares: usize, height: u64) -> Entry {
    let header = header(number).encode()[32..].try_into().unwrap();
    let header = Hex(header);
    Entry::Job {
        shares,
        height,
        header,
    }
}

/// The first tail at `level` whose hash is between the target of `above`, if any, and that of
/// `level`.
fn work(number: u8, level: u8, above: Option<u8>) -> Tail {
    let mut header = header(number);
    let target = core_types::asert::expand(header.n_bits.get()).unwrap();
    let most = share_target(&target, level).unwrap();
    let mut tails = (0..10_000).map(|counter| tail(level, [0; 7], counter));
    let found = tails.find(|tail| {
        header.nonce = nonce(&PAYEE, tail);
        let hash = U256::from_be_bytes(&pow_hash(&sha3, &blake3, &header));
        hash <= most && above.is_none_or(|n| hash > share_target(&target, n).unwrap())
    });
    found.unwrap()
}

fn share(number: u8, tail: Tail) -> Entry {
    Entry::Share(u32::from(number), 0, Hex(tail))
}

fn name(genesis_id: Hash32, rules: Rules) -> Entry {
    let genesis_id = Hex(genesis_id);
    Entry::Pool { genesis_id, rules }
}

/// The first line says whose log it is, so an old one cannot be continued with other rules.
#[test]
fn the_first_line() {
    let mut ledger = Ledger::new(&[9; 32], RULES);
    assert_eq!(ledger.apply(&Entry::Miner(Hex(PAYEE))), Err(Fault::Name));
    let wrong = name([9; 32], Rules::DEFAULT);
    assert_eq!(ledger.apply(&wrong), Err(Fault::Name));
    assert_eq!(ledger.apply(&name([8; 32], RULES)), Err(Fault::Name));
    ledger.apply(&name([9; 32], RULES)).unwrap();
    assert_eq!(ledger.apply(&name([9; 32], RULES)), Err(Fault::Name));
    ledger.apply(&Entry::Miner(Hex(PAYEE))).unwrap();
}

fn ledger() -> Ledger {
    let mut ledger = Ledger::new(&[9; 32], RULES);
    ledger.apply(&name([9; 32], RULES)).unwrap();
    ledger.apply(&Entry::Miner(Hex(PAYEE))).unwrap();
    ledger.apply(&Entry::Miner(Hex([2; 32]))).unwrap();
    ledger.apply(&job(0, 0, 1)).unwrap();
    ledger
}

#[test]
fn jobs_and_miners() {
    let mut ledger = ledger();
    let again = ledger.apply(&Entry::Miner(Hex(PAYEE)));
    assert_eq!(again, Err(Fault::RepeatedMiner));
    // No work is there yet, so no job can pay for any.
    assert_eq!(ledger.apply(&job(1, 1, 1)), Err(Fault::BadJob));
    assert_eq!(ledger.apply(&job(1, 0, 0)), Err(Fault::BadJob));
    ledger.apply(&share(0, work(0, 0, None))).unwrap();
    assert_eq!(ledger.apply(&job(1, 2, 1)), Err(Fault::BadJob));
    // It can come while the job is made, so the job need not have it.
    ledger.apply(&job(1, 0, 1)).unwrap();
    // The next job must.
    assert_eq!(ledger.apply(&job(2, 0, 1)), Err(Fault::BadJob));
    ledger.apply(&job(2, 1, 1)).unwrap();
    // The same header again, under another number.
    for number in 0..3 {
        assert_eq!(ledger.apply(&job(number, 1, 1)), Err(Fault::Repeated));
    }
    assert_eq!(ledger.jobs().len(), 3);
}

/// Work for an old tip does not count.
#[test]
fn a_new_parent_ends_the_older_jobs() {
    let mut ledger = ledger();
    let mut next = header(1);
    next.prev_hash = [7; 32];
    let tail = work(0, 0, None);
    ledger.apply(&job(1, 0, 1)).unwrap();
    let rest = Hex(next.encode()[32..].try_into().unwrap());
    let next = Entry::Job {
        shares: 0,
        height: 2,
        header: rest,
    };
    ledger.apply(&next).unwrap();
    assert_eq!(ledger.apply(&share(0, tail)), Err(Fault::Stale));
}

/// A share counts for the 16 latest jobs, once, and up to the highest level of the rules.
#[test]
fn shares() {
    let mut ledger = ledger();
    let (first, second) = (work(0, 1, Some(0)), work(0, 0, None));
    ledger.apply(&share(0, first)).unwrap();
    for level in [2, 3] {
        let high = share(0, work(0, level, None));
        assert_eq!(ledger.apply(&high), Err(Fault::Level), "{level}");
    }
    let stranger = Entry::Share(0, 2, Hex(second));
    assert_eq!(ledger.apply(&stranger), Err(Fault::UnknownMiner));
    assert_eq!(ledger.apply(&share(1, second)), Err(Fault::UnknownJob));
    for number in 1..16 {
        ledger.apply(&job(number, 1, 1)).unwrap();
        assert_eq!(ledger.apply(&share(0, first)), Err(Fault::Repeated));
    }
    ledger.apply(&share(0, second)).unwrap();
    ledger.apply(&job(16, 1, 1)).unwrap();
    assert_eq!(ledger.apply(&share(0, second)), Err(Fault::Stale));
    assert_eq!(ledger.book().shares(), 2);
}

#[test]
fn blocks() {
    let mut ledger = ledger();
    let block = |tail: Tail, paid: &[(u32, u64)]| Entry::Block {
        job: 0,
        nonce: Hex(nonce(&PAYEE, &tail)),
        paid: paid.to_vec(),
    };
    let good = work(0, 0, None);
    let share = work(0, 1, Some(0));
    assert_eq!(ledger.apply(&block(share, &[(0, 5)])), Err(Fault::TooWeak));
    for paid in [
        &[(0, 5), (0, 5)][..],
        &[(0, 5), (1, 0)],
        &[(0, MAX_SUPPLY_ATOMS), (1, 1)],
        &[(0, u64::MAX), (1, 1)],
    ] {
        assert_eq!(ledger.apply(&block(good, paid)), Err(Fault::Payments));
    }
    let stranger = ledger.apply(&block(good, &[(0, 5), (2, 5)]));
    assert_eq!(stranger, Err(Fault::UnknownMiner));
    assert!(ledger.book().found().is_empty());
    ledger.apply(&block(good, &[(0, 5), (1, 5)])).unwrap();
    let again = ledger.apply(&block(good, &[(0, 5), (1, 5)]));
    assert_eq!(again, Err(Fault::Repeated));
}
