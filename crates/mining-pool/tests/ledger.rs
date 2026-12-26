//! What the log accepts, at its limits. The auditor relies on these checks alone, because a
//! dishonest pool would not make them.

use core_types::block::pow_hash;
use core_types::codec::{Block, Timestamp, Wire, MAX_SUPPLY_ATOMS};
use core_types::u256::U256;
use core_types::Hash32;
use devnet::genesis::genesis_block;
use mining_pool::book::Rules;
use mining_pool::job::{with_payments, Work};
use mining_pool::ledger::{Entry, Fault, Ledger, Mark};
use mining_pool::share::{nonce, share_target, tail, Tail};
use node::rules::{blake3, sha3};
use node_rpc::hex::Hex;

const PAYEE: Hash32 = [1; 32];
const RULES: Rules = Rules {
    max_level: 1,
    ..Rules::DEFAULT
};

const NO_LOG: Mark = Mark {
    log: [0; 32],
    head: [0; 32],
};

/// The block of job number `number` on `parent`, and what it says of the log.
fn block(number: u8, parent: Hash32, height: u64, mark: &Mark, paid: &[(Hash32, u64)]) -> Work {
    let mut block = Block::decode(&genesis_block().unwrap()).unwrap();
    block.header.nonce = [0; 32];
    block.header.prev_hash = parent;
    block.header.timestamp = Timestamp::new(u64::from(number)).unwrap();
    let block = with_payments(block, height, mark, paid).unwrap();
    Work::of(u32::from(number), height, &block).unwrap()
}

fn entry(work: Work, shares: usize, paid: &[(u32, u64)]) -> Entry {
    Entry::Job {
        shares,
        height: work.height,
        header: work.header,
        paid: paid.to_vec(),
        transactions: work.transactions,
        path: work.path,
    }
}

/// A right job on the block `parent`. It pays 5 atoms to the first miner and 4 to the second.
fn job_on(parent: Hash32, ledger: &Ledger, number: u8, shares: usize, height: u64) -> Entry {
    let mark = ledger.mark().unwrap_or(NO_LOG);
    let work = block(number, parent, height, &mark, &[(PAYEE, 5), ([2; 32], 4)]);
    entry(work, shares, &[(0, 5), (1, 4)])
}

fn job(ledger: &Ledger, number: u8, shares: usize, height: u64) -> Entry {
    job_on([6; 32], ledger, number, shares, height)
}

/// The first tail at `level` for the log's first job whose hash is between the target of `above`,
/// if any, and that of `level`.
fn work(ledger: &Ledger, level: u8, above: Option<u8>) -> Tail {
    let mut header = ledger.jobs()[0].header.clone();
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
    Entry::Pool {
        genesis_id: Hex(genesis_id),
        rules,
        random: Hex([5; 16]),
        key: None,
    }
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

/// Two pools with the same rules have logs with different names, so a job is for one of them only.
#[test]
fn each_log_has_its_own_name() {
    let mut other = Ledger::new(&[9; 32], RULES);
    assert_eq!((other.id(), other.mark()), (None, None));
    let mut first = name([9; 32], RULES);
    if let Entry::Pool { random, .. } = &mut first {
        random.0[15] = 6;
    }
    other.apply(&first).unwrap();
    other.apply(&Entry::Miner(Hex(PAYEE))).unwrap();
    other.apply(&Entry::Miner(Hex([2; 32]))).unwrap();
    assert_ne!(other.id(), ledger().id());
    let theirs = other.apply(&job(&ledger(), 0, 0, 1));
    assert_eq!(theirs, Err(Fault::Payments));
    other.apply(&job(&other, 0, 0, 1)).unwrap();
}

fn ledger() -> Ledger {
    let mut ledger = Ledger::new(&[9; 32], RULES);
    ledger.apply(&name([9; 32], RULES)).unwrap();
    ledger.apply(&Entry::Miner(Hex(PAYEE))).unwrap();
    ledger.apply(&Entry::Miner(Hex([2; 32]))).unwrap();
    ledger.apply(&job(&ledger, 0, 0, 1)).unwrap();
    ledger
}

#[test]
fn jobs_and_miners() {
    let mut ledger = ledger();
    let again = ledger.apply(&Entry::Miner(Hex(PAYEE)));
    assert_eq!(again, Err(Fault::RepeatedMiner));
    let add = |ledger: &mut Ledger, number, shares, height| {
        let job = job(ledger, number, shares, height);
        ledger.apply(&job)
    };
    // No work is there yet, so no job can pay for any.
    assert_eq!(add(&mut ledger, 1, 1, 1), Err(Fault::BadJob));
    let mut genesis = job(&ledger, 1, 0, 1);
    if let Entry::Job { height, .. } = &mut genesis {
        *height = 0;
    }
    assert_eq!(ledger.apply(&genesis), Err(Fault::BadJob));
    let tail = work(&ledger, 0, None);
    ledger.apply(&share(0, tail)).unwrap();
    assert_eq!(add(&mut ledger, 1, 2, 1), Err(Fault::BadJob));
    // It must count all the work before it.
    assert_eq!(add(&mut ledger, 1, 0, 1), Err(Fault::BadJob));
    add(&mut ledger, 1, 1, 1).unwrap();
    // The same job again is not after the same lines.
    let again = job(&ledger, 2, 1, 1);
    ledger.apply(&again).unwrap();
    assert_eq!(ledger.apply(&again), Err(Fault::Repeated));
    assert_eq!(ledger.jobs().len(), 3);
}

/// The log says what each job pays, and the header must have exactly that. An operator could
/// otherwise mine for itself, keep the blocks, and have the rest of the work paid here.
#[test]
fn a_job_shows_its_payments() {
    let mut ledger = ledger();
    let mark = ledger.mark().unwrap();
    let other_log = Mark {
        log: [7; 32],
        ..mark
    };
    let other_head = Mark {
        head: [7; 32],
        ..mark
    };
    let right = [(PAYEE, 5), ([2; 32], 4)];
    let log = [(0, 5), (1, 4)];
    let parent = [6; 32];
    let good = block(1, parent, 1, &mark, &right);

    // A header that pays the operator, commits to another log, or has another height.
    let mut wrong = vec![
        entry(block(1, parent, 1, &mark, &[([3; 32], 9)]), 0, &log),
        entry(block(1, parent, 1, &other_log, &right), 0, &log),
        entry(block(1, parent, 1, &other_head, &right), 0, &log),
    ];
    let mut other = entry(good.clone(), 0, &log);
    if let Entry::Job { height, .. } = &mut other {
        *height = 2;
    }
    wrong.push(other);
    // The log says something else than the header.
    for paid in [&[(1, 4), (0, 5)][..], &[(0, 5)], &[(0, 4), (1, 5)], &[]] {
        wrong.push(entry(good.clone(), 0, paid));
    }
    // A proof that is not one.
    let mut more = good.clone();
    more.transactions = 2;
    wrong.push(entry(more.clone(), 0, &log));
    more.path.push(Hex([0; 32]));
    wrong.push(entry(more, 0, &log));
    // Impossible payments, although the header has them.
    let twice = [(PAYEE, 5), (PAYEE, 5)];
    wrong.push(entry(
        block(1, parent, 1, &mark, &twice),
        0,
        &[(0, 5), (0, 5)],
    ));
    let much = [(PAYEE, MAX_SUPPLY_ATOMS), ([2; 32], 1)];
    let much = block(1, parent, 1, &mark, &much);
    wrong.push(entry(much, 0, &[(0, MAX_SUPPLY_ATOMS), (1, 1)]));
    wrong.push(entry(good.clone(), 0, &[(0, 5), (1, 0)]));
    wrong.push(entry(good.clone(), 0, &[(0, u64::MAX), (1, 1)]));
    for (at, entry) in wrong.iter().enumerate() {
        assert_eq!(ledger.apply(entry), Err(Fault::Payments), "{at}");
    }
    let stranger = ledger.apply(&entry(good.clone(), 0, &[(0, 5), (2, 4)]));
    assert_eq!(stranger, Err(Fault::UnknownMiner));
    ledger.apply(&entry(good, 0, &log)).unwrap();
    assert_eq!(ledger.jobs()[1].paid, log);
}

/// Work for an old tip does not count, also not after another job on that tip. A pool could otherwise
/// keep shares back until many blocks were paid without them.
#[test]
fn a_new_parent_ends_the_older_jobs() {
    let mut ledger = ledger();
    let tail = work(&ledger, 0, None);
    ledger.apply(&job(&ledger, 1, 0, 1)).unwrap();
    ledger.apply(&job_on([7; 32], &ledger, 2, 0, 2)).unwrap();
    assert_eq!(ledger.apply(&share(0, tail)), Err(Fault::Stale));
    ledger.apply(&job(&ledger, 3, 0, 1)).unwrap();
    for number in [0, 1, 2] {
        let old = share(number, tail);
        assert_eq!(ledger.apply(&old), Err(Fault::Stale), "{number}");
    }
}

/// A share counts for the 16 latest jobs, once, and up to the highest level of the rules.
#[test]
fn shares() {
    let mut ledger = ledger();
    let (first, second) = (work(&ledger, 1, Some(0)), work(&ledger, 0, None));
    ledger.apply(&share(0, first)).unwrap();
    for level in [2, 3] {
        let high = share(0, work(&ledger, level, None));
        assert_eq!(ledger.apply(&high), Err(Fault::Level), "{level}");
    }
    let stranger = Entry::Share(0, 2, Hex(second));
    assert_eq!(ledger.apply(&stranger), Err(Fault::UnknownMiner));
    assert_eq!(ledger.apply(&share(1, second)), Err(Fault::UnknownJob));
    for number in 1..16 {
        ledger.apply(&job(&ledger, number, 1, 1)).unwrap();
        assert_eq!(ledger.apply(&share(0, first)), Err(Fault::Repeated));
    }
    ledger.apply(&share(0, second)).unwrap();
    ledger.apply(&job(&ledger, 16, 2, 1)).unwrap();
    assert_eq!(ledger.apply(&share(0, second)), Err(Fault::Stale));
    assert_eq!(ledger.book().shares(), 2);
}

#[test]
fn blocks() {
    let mut ledger = ledger();
    let block = |tail: Tail| Entry::Block {
        job: 0,
        nonce: Hex(nonce(&PAYEE, &tail)),
    };
    let good = block(work(&ledger, 0, None));
    let weak = block(work(&ledger, 1, Some(0)));
    assert_eq!(ledger.apply(&weak), Err(Fault::TooWeak));
    assert!(ledger.book().found().is_empty());
    ledger.apply(&good).unwrap();
    assert_eq!(ledger.book().found()[0].paid, [(0, 5), (1, 4)]);
    assert_eq!(ledger.apply(&good), Err(Fault::Repeated));
    // Its share still counts, and is no second block.
    let tail = work(&ledger, 0, None);
    ledger.apply(&share(0, tail)).unwrap();
    assert_eq!(
        (ledger.book().shares(), ledger.book().found().len()),
        (1, 1)
    );
}

/// A share that is a block needs no other line, so nobody can leave out that it was found.
#[test]
fn a_share_can_be_a_block() {
    let mut ledger = ledger();
    let (weak, good) = (work(&ledger, 1, Some(0)), work(&ledger, 0, None));
    ledger.apply(&share(0, weak)).unwrap();
    assert!(ledger.book().found().is_empty());
    ledger.apply(&share(0, good)).unwrap();
    assert_eq!(ledger.book().found()[0].height, 1);
    // The job is older than the first share, so nobody has earned more than it pays.
    assert!(ledger.book().accounts(|_| true).is_empty());
    let nonce = Hex(nonce(&PAYEE, &good));
    let again = ledger.apply(&Entry::Block { job: 0, nonce });
    assert_eq!(again, Err(Fault::Repeated));
}

/// Every order of up to six jobs on three blocks, also back and forth. An accepted share must be
/// written down before the first job on another block, so a pool can never keep it back for longer:
/// that job counts exactly the shares before it.
#[test]
fn no_order_of_jobs_makes_room_for_late_shares() {
    for order in 0..3usize.pow(5) {
        let parents: Vec<u8> = (0..5)
            .map(|at| 6 + (order / 3usize.pow(at) % 3) as u8)
            .collect();
        // The first job is on block 6.
        let mut ledger = ledger();
        let mut on = vec![6];
        for parent in parents {
            let number = on.len() as u8;
            let next = job_on([parent; 32], &ledger, number, 0, 1);
            ledger.apply(&next).unwrap();
            on.push(parent);
            for (job, parent) in on.iter().enumerate() {
                let live = on[job..].iter().all(|later| later == parent);
                let judged = ledger.judge(job as u32, &PAYEE, &tail(0, [0; 7], 0));
                assert_eq!(judged != Err(Fault::Stale), live, "{on:?} {job}");
            }
        }
    }
}
