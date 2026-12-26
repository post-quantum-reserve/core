//! The waiting transactions (`docs/mempool.md`). Expected values are worked by hand from the
//! document, or come from a slow model that tries every order of a cluster.

work_harness::count_allocations!();

use core_types::codec::{
    Amount, BaseTx, BoundedVec, Burn, BurnAmount, Coinbase, InputWitness, OutPoint, SchemeId,
    Spend, Spendable, Transaction, TxIn, TxOut,
};
use core_types::Hash32;
use node::pool::{
    fee_at, step_from, Chunk, Left, Payment, Pool, Refusal, FLOOR_HALF_LIFE, MAX_CHILD_WEIGHT,
    MAX_CLUSTER, MAX_WEIGHT, MEMORY, MIN_OUTPUT, MIN_RATE, RESERVED_WEIGHT,
};
use node::rules::sha3;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Weight of a payment with one input and one output, or two (ARCHITECTURE.md §4.3).
const ONE_OUT: u64 = 8_458;
const TWO_OUT: u64 = 8_970;

fn id(n: u64) -> Hash32 {
    let mut id = [0; 32];
    id[..8].copy_from_slice(&n.to_le_bytes());
    id
}

/// A coin from a block, so no waiting transaction made it.
fn coin(n: u64) -> OutPoint {
    OutPoint {
        txid: id(n | 1 << 63),
        vout: 0,
    }
}

fn out(of: u64, vout: u32) -> OutPoint {
    OutPoint { txid: id(of), vout }
}

/// A payment that the pool sees only as numbers.
fn light(n: u64, spends: &[OutPoint], weight: u64, fee: u64) -> Payment {
    Payment {
        txid: id(n),
        wtxid: id(n | 1 << 62),
        bytes: vec![0; 100].into(),
        spends: spends.to_vec(),
        fee,
        weight,
        smallest_output: None,
    }
}

fn pool() -> Pool {
    Pool::new(MEMORY)
}

fn put(pool: &mut Pool, payment: Payment) -> Left {
    pool.add(payment, 0).unwrap()
}

fn chunks(pool: &Pool) -> Vec<(u64, Vec<Hash32>)> {
    pool.chunks().map(|c| (c.fee, c.txids.clone())).collect()
}

/// The transactions in the order in which a restart gives them back.
fn arrivals(pool: Pool) -> Vec<Hash32> {
    pool.restart().1.iter().map(|(p, _)| p.txid).collect()
}

fn transaction(inputs: &[OutPoint], amounts: &[u64], burns: &[usize]) -> Transaction {
    let inputs = inputs.iter().map(|&prevout| TxIn {
        prevout,
        min_input_age_blocks: 0,
    });
    let inputs: Vec<_> = inputs.collect();
    let witness = inputs.iter().map(|_| InputWitness {
        scheme: SchemeId::Shake128s,
        pubkey: [0; 32],
        signature: Box::new([0; 7_856]),
    });
    let witness = BoundedVec::new(witness.collect()).unwrap();
    let mut outputs = Vec::new();
    for &amount in amounts {
        outputs.push(TxOut::Spendable(Spendable {
            amount: Amount::new(amount).unwrap(),
            locking_digest: [7; 32],
        }));
    }
    for &length in burns {
        outputs.push(TxOut::BurnData(Burn {
            amount: BurnAmount::new(1).unwrap(),
            payload: BoundedVec::new(vec![0; length]).unwrap(),
        }));
    }
    let spend = Spend {
        min_spend_height: 0,
        inputs: BoundedVec::new(inputs).unwrap(),
        outputs: BoundedVec::new(outputs).unwrap(),
    };
    Transaction::new(BaseTx::Spend(spend), witness).unwrap()
}

fn read(tx: &Transaction, fee: u64) -> Payment {
    Payment::new(sha3, tx, fee).unwrap()
}

#[test]
fn a_transaction_is_measured() {
    let one = read(&transaction(&[coin(1)], &[9_000], &[]), 5);
    assert_eq!((one.weight, one.bytes.len(), one.fee), (ONE_OUT, 7_987, 5));
    assert_eq!(one.spends, [coin(1)]);
    // A burn adds its 10 to 90 bytes and nothing else, and it has no smallest amount.
    let two = read(&transaction(&[coin(1)], &[9_000, 8_000], &[80]), 5);
    assert_eq!(
        (two.weight, two.smallest_output),
        (TWO_OUT + 90, Some(8_000))
    );
    let burn = read(&transaction(&[coin(1)], &[], &[0]), 5);
    assert_eq!((burn.weight, burn.smallest_output), (7_930 + 16 + 10, None));
    assert_ne!(one.txid, one.wtxid);

    let coinbase = Coinbase::new(
        1,
        BoundedVec::new(vec![]).unwrap(),
        BoundedVec::new(vec![]).unwrap(),
    );
    let none = BoundedVec::new(vec![]).unwrap();
    let coinbase = Transaction::new(BaseTx::Coinbase(coinbase.unwrap()), none).unwrap();
    assert_eq!(Payment::new(sha3, &coinbase, 0), None);
}

/// What the constants promise: the largest transactions by inputs and by outputs.
#[test]
fn the_heaviest_transactions() {
    let coins: Vec<_> = (0..34).map(coin).collect();
    let weigh = |inputs: usize, outputs: usize| {
        let tx = transaction(&coins[..inputs], &vec![9_000; outputs], &[]);
        read(&tx, u64::MAX >> 20)
    };
    for (inputs, outputs, weight, fits) in [
        (33, 2, 262_730, true),
        (34, 1, 270_148, false),
        (1, 502, 264_972, true),
        (1, 503, 265_484, false),
    ] {
        let payment = weigh(inputs, outputs);
        assert_eq!(payment.weight, weight);
        let expected = if fits { Ok(()) } else { Err(Refusal::TooHeavy) };
        assert_eq!(pool().check(&payment, 0), expected);
    }
    assert_eq!(weigh(2, 2).weight, 16_900);
}

#[test]
fn limits_hold_exactly() {
    let limit = |weight, fee, output| {
        let mut payment = light(1, &[coin(1)], weight, fee);
        payment.smallest_output = output;
        pool().check(&payment, 0)
    };
    assert_eq!(limit(MAX_WEIGHT, MAX_WEIGHT, None), Ok(()));
    assert_eq!(
        limit(MAX_WEIGHT + 1, MAX_WEIGHT * 9, None),
        Err(Refusal::TooHeavy)
    );
    assert_eq!(limit(9_000, 9_000, Some(7_930)), Ok(()));
    assert_eq!(
        limit(9_000, 9_000, Some(7_929)),
        Err(Refusal::OutputTooSmall)
    );
    let low = Err(Refusal::FeeTooLow { needed: 9_000 });
    assert_eq!(limit(9_000, 8_999, None), low);
    assert_eq!((MIN_RATE, MIN_OUTPUT), (1_000, 7_930));

    let mut pool = pool();
    put(&mut pool, light(1, &[coin(1)], 9_000, 9_000));
    let child = |weight| light(2, &[out(1, 0)], weight, 90_000);
    assert_eq!(pool.check(&child(MAX_CHILD_WEIGHT), 0), Ok(()));
    let heavy = Err(Refusal::ChildTooHeavy);
    assert_eq!(pool.check(&child(MAX_CHILD_WEIGHT + 1), 0), heavy);
}

/// A transaction from a block that left the chain needs no fee, but the other limits hold.
#[test]
fn a_mined_transaction_comes_back_without_a_fee() {
    let mut pool = pool();
    let mut free = light(1, &[coin(1)], 9_000, 0);
    free.smallest_output = Some(1);
    assert_eq!(pool.check(&free, 0), Err(Refusal::OutputTooSmall));
    pool.add_back(free, 0, 0).unwrap();
    let heavy = light(2, &[coin(2)], MAX_WEIGHT + 1, 0);
    assert_eq!(pool.add_back(heavy, 0, 0), Err(Refusal::TooHeavy));
    // Its child pays for both now.
    put(&mut pool, light(3, &[out(1, 0)], 9_000, 18_000));
    assert_eq!(chunks(&pool), [(18_000, vec![id(1), id(3)])]);
}

#[test]
fn a_cluster_has_at_most_eight() {
    let mut pool = pool();
    put(&mut pool, light(0, &[coin(0)], 9_000, 9_000));
    for n in 1..8 {
        put(&mut pool, light(n, &[out(n - 1, 0)], 9_000, 9_000));
    }
    assert_eq!(MAX_CLUSTER, 8);
    let ninth = light(8, &[out(7, 0)], 9_000, 90_000);
    assert_eq!(pool.check(&ninth, 0), Err(Refusal::ClusterFull));
    // One that joins two clusters counts both.
    put(&mut pool, light(9, &[coin(9)], 9_000, 9_000));
    let joins = light(10, &[out(9, 0), out(3, 1)], 9_000, 90_000);
    assert_eq!(pool.check(&joins, 0), Err(Refusal::ClusterFull));
    // A block makes room.
    let spends = [coin(0)];
    assert!(pool.confirm([(id(0), &spends[..])]).is_empty());
    put(&mut pool, ninth);
}

#[test]
fn a_child_pays_for_its_parent() {
    let mut pool = pool();
    put(&mut pool, light(1, &[coin(1)], 9_000, 9_000));
    put(&mut pool, light(2, &[coin(2)], 9_000, 45_000));
    put(&mut pool, light(3, &[out(1, 0)], 9_000, 99_000));
    // 108,000 for 18,000 is 6 a unit, and 45,000 for 9,000 is 5.
    let order = [(108_000, vec![id(1), id(3)]), (45_000, vec![id(2)])];
    assert_eq!(chunks(&pool), order);
    assert_eq!(pool.select(27_000, 9), [id(1), id(3), id(2)]);
    // A chunk that does not fit is left out, by weight or by number.
    assert_eq!(pool.select(17_999, 9), [id(2)]);
    assert_eq!(pool.select(27_000, 1), [id(2)]);
    assert_eq!(pool.select(27_000, 2), [id(1), id(3)]);
}

/// The rest of a cluster must not be mined without the part that did not fit.
#[test]
fn a_child_is_not_mined_without_its_parent() {
    let mut pool = pool();
    put(&mut pool, light(1, &[coin(1)], 200_000, 900_000));
    put(&mut pool, light(2, &[out(1, 0)], 9_000, 9_000));
    put(&mut pool, light(3, &[coin(3)], 9_000, 9_000));
    assert_eq!(pool.select(100_000, 9), [id(3)]);
}

#[test]
fn a_replacement_pays_for_both() {
    let mut pool = pool();
    put(&mut pool, light(1, &[coin(1)], 9_000, 20_000));
    put(&mut pool, light(2, &[out(1, 0)], 9_000, 10_000));
    // 30,000 for the two, and 9,000 for its own weight.
    let new = |fee| light(3, &[coin(1), coin(5)], 9_000, fee);
    let low = Refusal::FeeTooLow { needed: 39_000 };
    assert_eq!(pool.check(&new(38_999), 0), Err(low));
    let mut left = put(&mut pool, new(39_000));
    left.replaced.sort();
    assert_eq!(left.replaced, [id(1), id(2)]);
    assert_eq!(left.evicted, [[0; 32]; 0]);
    assert_eq!(chunks(&pool), [(39_000, vec![id(3)])]);
    assert_eq!(pool.spender(&coin(5)).unwrap().txid, id(3));
    assert!(pool.spender(&out(1, 0)).is_none());
}

/// Higher in total, but lower for its weight: a full block would earn less with it.
#[test]
fn a_heavier_replacement_must_not_earn_less() {
    let mut pool = pool();
    put(&mut pool, light(1, &[coin(1)], 9_000, 90_000));
    let new = |fee| light(2, &[coin(1)], 90_000, fee);
    assert_eq!(pool.check(&new(899_999), 0), Err(Refusal::WorseForMiners));
    // The same rate is enough, because the total is higher.
    assert_eq!(pool.check(&new(900_000), 0), Ok(()));
}

/// Taking the place of a child leaves its parent without the fee that paid for it. The new payment
/// can beat the pair for its weight, and still leave the miner with less.
#[test]
fn a_replacement_is_compared_in_every_amount_of_space() {
    let mut pool = pool();
    put(&mut pool, light(1, &[coin(1)], 10_000, 40_000));
    put(&mut pool, light(2, &[out(1, 0), coin(2)], 1_000, 100_000));
    // The pair earns 140,000 in 11,000, which is 12.7 a unit. In the same space the new one earns
    // its fee and 4 a unit in the 2,000 it leaves to the parent. At 131,999 it pays 14.7 a unit.
    let new = |fee| light(3, &[coin(2)], 9_000, fee);
    assert_eq!(pool.check(&new(131_999), 0), Err(Refusal::WorseForMiners));
    assert_eq!(pool.check(&new(132_000), 0), Ok(()));
}

#[test]
fn a_replacement_cannot_spend_what_it_replaces() {
    let mut pool = pool();
    put(&mut pool, light(1, &[coin(1)], 9_000, 9_000));
    put(&mut pool, light(2, &[out(1, 0)], 9_000, 9_000));
    let new = light(3, &[coin(1), out(2, 0)], 9_000, 900_000);
    assert_eq!(pool.check(&new, 0), Err(Refusal::SpendsReplaced));
    // It may take the place of a child and keep the parent.
    let new = light(3, &[out(1, 0)], 9_000, 900_000);
    assert_eq!(put(&mut pool, new).replaced, [id(2)]);
    assert_eq!(chunks(&pool), [(909_000, vec![id(1), id(3)])]);
}

#[test]
fn a_block_takes_out_what_it_contains_and_what_it_rules_out() {
    let mut pool = pool();
    put(&mut pool, light(1, &[coin(1)], 9_000, 9_000));
    put(&mut pool, light(2, &[out(1, 0)], 9_000, 9_000));
    put(&mut pool, light(3, &[coin(3)], 9_000, 9_000));
    put(&mut pool, light(4, &[out(3, 0)], 9_000, 9_000));
    put(&mut pool, light(5, &[coin(5)], 9_000, 9_000));
    // The block has 1, and another payment with coin 3.
    let (a, b) = ([coin(1)], [coin(3), coin(77)]);
    let mut gone = pool.confirm([(id(1), &a[..]), (id(70), &b[..])]);
    gone.sort();
    assert_eq!(gone, [id(3), id(4)]);
    let left: BTreeSet<_> = pool.chunks().flat_map(|c| c.txids.clone()).collect();
    assert_eq!(left, BTreeSet::from([id(2), id(5)]));
    assert!(pool.spender(&coin(1)).is_none() && pool.spender(&coin(3)).is_none());
}

#[test]
fn old_transactions_leave_with_their_children() {
    let mut pool = pool();
    pool.add(light(1, &[coin(1)], 9_000, 9_000), 100).unwrap();
    pool.add(light(2, &[coin(2)], 9_000, 9_000), 101).unwrap();
    pool.add(light(3, &[out(1, 0)], 9_000, 9_000), 200).unwrap();
    assert!(pool.expire(100).is_empty());
    let mut gone = pool.expire(101);
    gone.sort();
    assert_eq!(gone, [id(1), id(3)]);
    assert!(pool.len() == 1 && !pool.is_empty());
    assert!(pool.remove([id(1)]).is_empty());
    assert_eq!(pool.remove([id(2)]), [id(2)]);
    assert!(pool.is_empty() && pool.memory() == 0);
}

/// Item T3 of the testnet work list, first half: a pool full of cheap spam admits a better payment.
#[test]
fn spam_gives_way_and_raises_the_floor() {
    let mut pool = Pool::new(100_000);
    let mut spam = 0;
    let full = loop {
        match pool.add(light(spam, &[coin(spam)], 9_000, 18_000), 50) {
            Ok(left) if left.evicted.is_empty() => spam += 1,
            other => break other,
        }
    };
    // Of equal ones the first to come stays, and the refused one leaves no trace.
    assert_eq!(full, Err(Refusal::Full));
    assert_eq!((pool.len() as u64, pool.floor(50)), (spam, 1_000));
    assert!(pool.spender(&coin(spam)).is_none());

    let better = light(1_000, &[coin(1_000)], 9_000, 18_001);
    let left = pool.add(better, 50).unwrap();
    assert_eq!(left.evicted, [id(spam - 1)]);
    // 2 atoms a unit left, so the next one pays 3.
    assert_eq!(pool.floor(50), 3_000);
    let next = |fee| light(1_001, &[coin(1_001)], 9_000, fee);
    let low = Refusal::FeeTooLow { needed: 27_000 };
    assert_eq!(pool.check(&next(26_999), 50), Err(low));
    assert_eq!(pool.check(&next(27_000), 50), Ok(()));

    // Halved after 4 hours, on a straight line, and never below the least.
    let hour = 3_600;
    assert_eq!(FLOOR_HALF_LIFE, 4 * hour);
    assert_eq!(pool.floor(50 + 2 * hour), 2_250);
    assert_eq!(pool.floor(50 + 4 * hour), 1_500);
    assert_eq!(pool.floor(50 + 7 * hour), 1_000);
    assert_eq!(pool.floor(u64::MAX), 1_000);
}

/// A cheap parent with a child that pays for both is not spam.
#[test]
fn eviction_counts_what_a_child_pays() {
    let mut pool = Pool::new(4 * 1_700);
    put(&mut pool, light(1, &[coin(1)], 9_000, 9_000));
    put(&mut pool, light(2, &[out(1, 0)], 9_000, 90_000));
    put(&mut pool, light(3, &[coin(3)], 9_000, 27_000));
    put(&mut pool, light(4, &[coin(4)], 9_000, 27_000));
    let left = put(&mut pool, light(5, &[coin(5)], 9_000, 45_000));
    assert_eq!(left.evicted, [id(4)]);
    // A child that is too cheap goes without its parent.
    let left = put(&mut pool, light(6, &[out(5, 0)], 9_000, 37_000));
    assert_eq!(left.evicted, [id(3)]);
    let left = put(&mut pool, light(7, &[coin(7)], 9_000, 90_000));
    assert_eq!(left.evicted, [id(6)]);
}

/// Each of these counts for 1,700 bytes, and the big one for 5,100: three have to go, and no more.
#[test]
fn eviction_makes_just_enough_room() {
    let mut pool = Pool::new(5 * 1_700);
    for n in 0..5 {
        put(&mut pool, light(n, &[coin(n)], 9_000, 9_000 + n));
    }
    // A replacement uses the room of what it replaces.
    let left = put(&mut pool, light(5, &[coin(0)], 9_000, 20_000));
    assert_eq!((left.replaced, left.evicted), (vec![id(0)], vec![]));
    let mut big = light(6, &[coin(6)], 9_000, 20_000);
    big.bytes = vec![0; 3_500].into();
    assert_eq!(put(&mut pool, big).evicted, [id(1), id(2), id(3)]);
    assert_eq!((pool.len(), pool.memory()), (3, 5 * 1_700));
    // The best of them paid 9,003 for 9,000, rounded up 1,001.
    assert_eq!(pool.floor(0), 2_001);
    // They come out in the order in which they came.
    let order: Vec<_> = arrivals(pool);
    assert_eq!(order, [id(4), id(5), id(6)]);
}

/// Section 5: a transaction reaches the raised rate together with the parents it pays for.
#[test]
fn the_raised_floor_counts_the_parents() {
    let mut pool = Pool::new(4 * 1_700);
    put(&mut pool, light(1, &[coin(1)], 9_000, 22_500));
    put(&mut pool, light(2, &[coin(2)], 9_000, 90_000));
    put(&mut pool, light(3, &[coin(3)], 9_000, 90_000));
    put(&mut pool, light(4, &[coin(4)], 9_000, 18_000));
    let left = put(&mut pool, light(5, &[coin(5)], 9_000, 90_000));
    assert_eq!((left.evicted, pool.floor(0)), (Vec::from([id(4)]), 3_000));
    pool.remove([id(2)]);
    // Parent and child weigh 18,000 and need 54,000, of which the parent pays 22,500.
    let child = |fee| light(6, &[out(1, 0)], 9_000, fee);
    let low = Refusal::FeeTooLow { needed: 31_500 };
    assert_eq!(pool.check(&child(31_499), 0), Err(low));
    assert_eq!(pool.check(&child(31_500), 0), Ok(()));
}

/// The floor is that of the best chunk given up, and not of the worst.
#[test]
fn the_best_chunk_given_up_sets_the_floor() {
    let mut pool = Pool::new(3 * 1_700);
    for n in 1..=3 {
        put(&mut pool, light(n, &[coin(n)], 9_000, 9_000 * n));
    }
    let mut big = light(4, &[coin(4)], 9_000, 90_000);
    big.bytes = vec![0; 3_500].into();
    assert_eq!(put(&mut pool, big).evicted, [id(1), id(2), id(3)]);
    assert_eq!(pool.floor(0), 4_000);
}

/// A later eviction of something cheaper does not lower the floor.
#[test]
fn an_eviction_never_lowers_the_floor() {
    let mut pool = Pool::new(4 * 1_700);
    put(&mut pool, light(1, &[coin(1)], 9_000, 9_000));
    put(&mut pool, light(2, &[out(1, 0), coin(2)], 9_000, 171_000));
    put(&mut pool, light(3, &[coin(3)], 9_000, 45_000));
    // The second counts for 2,000.
    assert_eq!(
        put(&mut pool, light(4, &[coin(4)], 9_000, 90_000)).evicted,
        [id(3)]
    );
    assert_eq!(pool.floor(0), 6_000);
    // A block rules out the child, and the cheap parent stays alone.
    let other = [coin(2)];
    assert_eq!(pool.confirm([(id(70), &other[..])]), [id(2)]);
    put(&mut pool, light(5, &[coin(5)], 9_000, 90_000));
    put(&mut pool, light(6, &[coin(6)], 9_000, 90_000));
    assert_eq!(
        put(&mut pool, light(7, &[coin(7)], 9_000, 90_000)).evicted,
        [id(1)]
    );
    assert_eq!(pool.floor(0), 6_000);
}

/// What a replacement takes out is not given up a second time to make room.
#[test]
fn a_replacement_that_needs_more_room() {
    let mut pool = Pool::new(3 * 1_700);
    for n in 1..=3 {
        put(&mut pool, light(n, &[coin(n)], 9_000, 9_000 * n));
    }
    let mut new = light(4, &[coin(1)], 9_000, 90_000);
    new.bytes = vec![0; 1_800].into();
    let left = put(&mut pool, new);
    assert_eq!(
        (left.replaced, left.evicted),
        (Vec::from([id(1)]), Vec::from([id(2)]))
    );
    assert_eq!((pool.len(), pool.memory()), (2, 3 * 1_700));
}

/// The order of arrival, where the numbers of the transactions say something else.
#[test]
fn parents_come_out_before_their_children() {
    let mut pool = pool();
    put(&mut pool, light(9, &[coin(9)], 9_000, 9_000));
    put(&mut pool, light(3, &[out(9, 0)], 9_000, 9_000));
    put(&mut pool, light(6, &[out(3, 0)], 9_000, 9_000));
    assert_eq!(arrivals(pool), [id(9), id(3), id(6)]);
}

/// `needed` is the least fee that is not too low, whatever the transaction pays now.
#[test]
fn a_fee_that_is_too_low_names_the_least_one() {
    let ask = |pool: &Pool, vout, fee| pool.check(&light(9, &[out(1, vout)], 9_000, fee), 0);
    let low = |needed| Err(Refusal::FeeTooLow { needed });
    // Three evictions leave a floor of 3, and a parent that pays 2.5.
    let mut pool = Pool::new(4 * 1_700);
    put(&mut pool, light(1, &[coin(1)], 9_000, 22_500));
    put(&mut pool, light(2, &[coin(2)], 9_000, 90_000));
    put(&mut pool, light(3, &[coin(3)], 9_000, 90_000));
    put(&mut pool, light(4, &[coin(4)], 9_000, 18_000));
    put(&mut pool, light(5, &[coin(5)], 9_000, 90_000));
    pool.remove([id(2)]);
    // 27,000 for itself, and the 4,500 that the parent lacks.
    for fee in [0, 8_999, 20_000, 31_499] {
        assert_eq!(ask(&pool, 0, fee), low(31_500));
    }
    assert_eq!(ask(&pool, 0, 31_500), Ok(()));

    // The pair of parent and child pays 40,000 for 18,000. A second child joins them.
    let mut pool = Pool::new(5 * 1_700);
    put(&mut pool, light(1, &[coin(1)], 9_000, 15_000));
    put(&mut pool, light(2, &[out(1, 0)], 9_000, 25_000));
    put(&mut pool, light(3, &[coin(3)], 9_000, 90_000));
    put(&mut pool, light(4, &[coin(4)], 9_000, 90_000));
    put(&mut pool, light(5, &[coin(5)], 9_000, 19_900));
    put(&mut pool, light(6, &[coin(6)], 9_000, 90_000));
    pool.remove([id(3)]);
    // 19,900 for 9,000 left: 2,212 and 1,000. The parent and the new one need 57,816 together.
    assert_eq!(pool.floor(0), 3_212);
    assert_eq!(ask(&pool, 1, 20_001), low(42_816));
    assert_eq!(ask(&pool, 1, 42_815), low(42_816));
    assert_eq!(ask(&pool, 1, 42_816), Ok(()));
}

/// A full pool refuses all that does not beat its worst chunk, so it must not ask for it.
#[test]
fn a_full_pool_wants_more_than_its_worst() {
    // A payment with two outputs counts for 9,628, and each of these for 1,700.
    let filled = |limit| {
        let mut pool = Pool::new(limit);
        for n in 0..10 {
            put(&mut pool, light(n, &[coin(n)], 9_000, 90_000 + n));
        }
        pool
    };
    assert_eq!(filled(17_000 + 9_628).wanted(0), 1_000);
    assert_eq!(filled(17_000 + 9_627).wanted(0), 10_001);
    let mut pool = filled(17_000);
    assert_eq!((pool.floor(0), pool.wanted(0)), (1_000, 10_001));
    let new = |fee| light(99, &[coin(99)], 9_000, fee);
    assert_eq!(pool.check(&new(90_000), 0), Err(Refusal::Full));
    // The floor counts where it is higher.
    assert_eq!(put(&mut pool, new(fee_at(10_001, 9_000))).evicted, [id(0)]);
    assert_eq!((pool.floor(0), pool.wanted(0)), (11_000, 11_000));
    assert_eq!(Pool::new(0).wanted(0), 1_000);
}

/// Section 6: a reorganization does not forget the raised rate and the ages, and the raised rate
/// does not apply to what waited already.
#[test]
fn a_restart_keeps_the_floor_and_the_ages() {
    let mut pool = Pool::new(3 * 1_700);
    pool.add(light(1, &[coin(1)], 9_000, 45_000), 5).unwrap();
    pool.add(light(2, &[out(1, 0)], 9_000, 9_000), 6).unwrap();
    pool.add(light(3, &[coin(3)], 9_000, 90_000), 7).unwrap();
    pool.add(light(4, &[coin(4)], 9_000, 90_000), 8).unwrap();
    pool.add(light(5, &[coin(5)], 9_000, 90_000), 9).unwrap();
    assert_eq!((pool.len(), pool.floor(9)), (3, 6_000));
    let (mut new, old) = pool.restart();
    assert!(new.is_empty() && new.memory() == 0);
    assert_eq!((new.floor(9), new.floor(9 + 7_200)), (6_000, 4_500));
    let times: Vec<_> = old.iter().map(|(p, since)| (p.txid, *since)).collect();
    assert_eq!(times, [(id(3), 7), (id(4), 8), (id(5), 9)]);
    // One of a lost block comes first, and pays less than the floor.
    new.add_back(light(6, &[coin(6)], 9_000, 9_000), 20, 20)
        .unwrap();
    for (payment, since) in old {
        new.add_back(payment, since, 20).unwrap();
    }
    assert_eq!(new.make_room(20), [id(6)], "the limit is the same");
    assert_eq!(new.expire(8), [id(3)]);
    assert_eq!(new.expire(9), [id(4)]);
    // 3,000 less in 14,400 s is 2.3 less in the 11 s since the eviction.
    assert_eq!(new.floor(20), 5_998);
}

/// Item T3, second half: the heaviest and cheapest descendants that someone else can attach to a
/// payment do not stop its sender from replacing it, and the price of that is bounded.
#[test]
fn heavy_cheap_children_cannot_block_a_replacement() {
    let mut pool = pool();
    put(&mut pool, light(0, &[coin(0)], TWO_OUT, TWO_OUT));
    // The payee's output, and then a chain.
    let mut last = out(0, 0);
    for n in 1..8 {
        put(
            &mut pool,
            light(n, &[last], MAX_CHILD_WEIGHT, MAX_CHILD_WEIGHT),
        );
        last = out(n, 0);
    }
    let own_child = light(9, &[out(0, 1)], ONE_OUT, 1_000_000);
    assert_eq!(pool.check(&own_child, 0), Err(Refusal::ClusterFull));
    // The old payment, seven children and the new payment, all at the lowest fee.
    let price = TWO_OUT + 7 * 20_000 + TWO_OUT;
    assert_eq!(price, 157_940);
    let new = |fee| light(10, &[coin(0)], TWO_OUT, fee);
    let low = Refusal::FeeTooLow { needed: price };
    assert_eq!(pool.check(&new(price - 1), 0), Err(low));
    assert_eq!(put(&mut pool, new(price)).replaced.len(), 8);
}

/// Any cluster fits into a block, or its transactions would wait for ever.
#[test]
fn the_heaviest_cluster_is_mined() {
    let mut pool = pool();
    for n in 0..7 {
        put(&mut pool, light(n, &[coin(n)], MAX_WEIGHT, MAX_WEIGHT));
    }
    let parents: Vec<_> = (0..7).map(|n| out(n, 0)).collect();
    put(&mut pool, light(7, &parents, MAX_CHILD_WEIGHT, 90_000_000));
    assert_eq!(pool.chunks().count(), 1);
    let room = core_types::weight::W_MAX - RESERVED_WEIGHT;
    assert_eq!(pool.select(room, 4_095).len(), 8);
}

/// The limit is on real memory, not only on bytes of transactions. A map is at its largest for what
/// it holds just after it has grown, which is at 7 / 8 of a power of two.
#[test]
fn memory_is_counted_in_full() {
    for (count, inputs, chained) in [
        (3_585, 1, false),
        (3_585, 1, true),
        (3_584, 1, false),
        (218, 33, false),
        (3_585, 2, true),
    ] {
        let mut parent = None;
        let payments = (0..count).map(|n| {
            let mut coins: Vec<_> = (0..inputs).map(|i| coin(n * 64 + i)).collect();
            if let Some(parent) = parent.filter(|_| chained && n % 8 != 0) {
                coins[0] = parent;
            }
            parent = Some(out(n, 0));
            light(n, &coins, 9_000, 9_000)
        });
        let payments: Vec<_> = payments.collect();
        let sizes = payments.iter().map(|p| p.bytes.len() + 36 * p.spends.len());
        let sizes: usize = sizes.sum();
        let (held, pool) = work_harness::peak_memory(|| {
            let mut pool = pool();
            for payment in payments {
                put(&mut pool, payment);
            }
            pool
        });
        let (held, extra) = (held as usize, pool.memory() - sizes);
        println!("{count} with {inputs} inputs: {held} held, {extra} counted");
        assert!(held <= extra && extra < 3 * held);
    }
}

// The slow model.

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 8) % n
    }
}

type Waiting = BTreeMap<Hash32, Payment>;

fn parents(waiting: &Waiting, payment: &Payment) -> BTreeSet<Hash32> {
    let parents = payment.spends.iter().map(|c| c.txid);
    parents.filter(|p| waiting.contains_key(p)).collect()
}

fn cluster(waiting: &Waiting, of: Hash32) -> BTreeSet<Hash32> {
    let mut found = BTreeSet::from([of]);
    loop {
        let before = found.len();
        for (id, payment) in waiting {
            let parents = parents(waiting, payment);
            if found.contains(id) || !parents.is_disjoint(&found) {
                found.insert(*id);
                found.extend(parents);
            }
        }
        if found.len() == before {
            return found;
        }
    }
}

fn descendants(waiting: &Waiting, mut of: BTreeSet<Hash32>) -> BTreeSet<Hash32> {
    loop {
        let before = of.len();
        let more = waiting
            .values()
            .filter(|p| !parents(waiting, p).is_disjoint(&of));
        let more: Vec<_> = more.map(|p| p.txid).collect();
        of.extend(more);
        if of.len() == before {
            return of;
        }
    }
}

/// Every number up to 24 divides this, so a part of a chunk of up to 24,000 is a whole number.
const SCALE: u128 = 2 * 27_720 * 13 * 17 * 19 * 23;

/// What this order earns, times [`SCALE`], in 0, 1,000, 2,000 and more units of space. A chunk that
/// fits in part counts in part.
fn earnings(order: &[&Payment]) -> Vec<u128> {
    // The points after each transaction, then the highest line over them.
    let mut points = vec![(0u128, 0u128)];
    for payment in order {
        let (space, fee) = points[points.len() - 1];
        let step = u128::from(payment.weight / 1_000);
        points.push((space + step, fee + u128::from(payment.fee)));
    }
    let end = points[points.len() - 1].0;
    let at = |space: u128| {
        let mut top = 0;
        for a in points.iter().filter(|a| a.0 <= space) {
            for b in points.iter().filter(|b| b.0 >= space) {
                let value = if a.0 == b.0 {
                    a.1 * SCALE
                } else {
                    a.1 * SCALE + (b.1 - a.1) * (space - a.0) * (SCALE / (b.0 - a.0))
                };
                top = top.max(value);
            }
        }
        top
    };
    (0..=end).map(at).collect()
}

/// The most that any order with parents first earns in each space.
fn best_order(waiting: &Waiting, members: &BTreeSet<Hash32>) -> Vec<u128> {
    fn go<'a>(
        waiting: &'a Waiting,
        left: &BTreeSet<Hash32>,
        order: &mut Vec<&'a Payment>,
        best: &mut Vec<u128>,
    ) {
        if left.is_empty() {
            for (best, value) in best.iter_mut().zip(earnings(order)) {
                *best = value.max(*best);
            }
        }
        for id in left {
            let payment = &waiting[id];
            if parents(waiting, payment).is_disjoint(left) {
                let mut left = left.clone();
                left.remove(id);
                order.push(payment);
                go(waiting, &left, order, best);
                order.pop();
            }
        }
    }
    let weight: u64 = members.iter().map(|id| waiting[id].weight / 1_000).sum();
    let mut best = vec![0; weight as usize + 1];
    go(waiting, members, &mut Vec::new(), &mut best);
    best
}

/// Random additions, blocks and removals. After each, the pool must hold what the model holds, in
/// clusters whose order earns the most in every amount of space.
#[test]
fn random_pools_agree_with_a_slow_model() {
    std::thread::scope(|scope| {
        for seed in 1..=4 {
            scope.spawn(move || random_pools(Rng(0x9e37_79b9_7f4a_7c15 ^ seed)));
        }
    });
}

fn random_pools(mut rng: Rng) {
    let (mut replaced, mut refused, mut joined, mut mined) = (0, BTreeMap::new(), 0, 0);
    for _ in 0..40 {
        let mut pool = pool();
        let mut waiting = Waiting::new();
        for n in 0..40 {
            let known: Vec<_> = waiting.keys().copied().collect();
            let mut spends = HashSet::new();
            for _ in 0..=rng.below(3) {
                spends.insert(match rng.below(5) {
                    0..3 if !known.is_empty() => OutPoint {
                        txid: known[rng.below(known.len() as u64) as usize],
                        vout: rng.below(3) as u32,
                    },
                    _ => coin(rng.below(30)),
                });
            }
            let mut spends: Vec<_> = spends.into_iter().collect();
            spends.sort_by_key(|coin| (coin.txid, coin.vout));
            let weight = 1_000 * (1 + rng.below(3));
            let new = light(n, &spends, weight, weight * (1 + rng.below(30)));

            let direct = waiting
                .values()
                .filter(|p| p.spends.iter().any(|coin| new.spends.contains(coin)));
            let direct: BTreeSet<_> = direct.map(|p| p.txid).collect();
            let gone = descendants(&waiting, direct);
            let mut after = waiting.clone();
            after.retain(|id, _| !gone.contains(id));
            after.insert(new.txid, new.clone());
            let paid: u64 = gone.iter().map(|id| waiting[id].fee).sum();
            let expected = if new.spends.iter().any(|c| gone.contains(&c.txid)) {
                Err(Refusal::SpendsReplaced)
            } else if cluster(&after, new.txid).len() > 8 {
                Err(Refusal::ClusterFull)
            } else if !gone.is_empty() && new.fee < paid + weight {
                Err(Refusal::FeeTooLow {
                    needed: paid + weight,
                })
            } else if !gone.is_empty() && !improves(&waiting, &after, &new, &gone) {
                Err(Refusal::WorseForMiners)
            } else {
                Ok(())
            };
            assert_eq!(pool.check(&new, 0), expected);
            match pool.add(new.clone(), 0) {
                Ok(left) => {
                    joined += usize::from(parents(&waiting, &new).len() > 1);
                    replaced += usize::from(!left.replaced.is_empty());
                    let left: BTreeSet<_> = left.replaced.into_iter().collect();
                    assert_eq!(left, gone);
                    waiting = after;
                }
                Err(refusal) => {
                    let name = format!("{refusal:?}");
                    let name = name.split(' ').next().unwrap_or_default().to_string();
                    *refused.entry(name).or_insert(0) += 1;
                }
            }
            if rng.below(8) == 0 {
                mined += mine(&mut pool, &mut waiting, &mut rng);
            }
            compare(&pool, &waiting);
        }
        // Each came with a higher number than the ones before.
        let order: Vec<_> = arrivals(pool);
        assert_eq!(order, waiting.keys().copied().collect::<Vec<_>>());
    }
    println!("{replaced} replaced, {joined} joined clusters, {mined} mined, refused {refused:?}");
    assert!(replaced > 10 && joined > 10 && mined > 10);
    assert!(
        refused.len() == 4 && refused.values().all(|&n| n > 3),
        "{refused:?}"
    );
}

/// A block with some waiting transactions, parents first, and one that conflicts with others.
fn mine(pool: &mut Pool, waiting: &mut Waiting, rng: &mut Rng) -> usize {
    let mut block: Vec<(Hash32, Vec<OutPoint>)> = Vec::new();
    let mut taken = BTreeSet::new();
    for chunk in pool.chunks().take(rng.below(3) as usize) {
        for id in &chunk.txids {
            taken.insert(*id);
            block.push((*id, waiting[id].spends.clone()));
        }
    }
    let other = coin(rng.below(30));
    let used = block.iter().any(|(_, spends)| spends.contains(&other));
    let mut gone = BTreeSet::new();
    if !used {
        block.push((id(1 << 40), vec![other]));
        let direct = waiting.values().filter(|p| p.spends.contains(&other));
        gone = descendants(waiting, direct.map(|p| p.txid).collect());
    }
    // What the pool holds is asked for by txid, so the block's order is of no importance.
    block.reverse();
    let block = block.iter().map(|(id, spends)| (*id, &spends[..]));
    let left: BTreeSet<_> = pool.confirm(block).into_iter().collect();
    assert_eq!(left, gone);
    waiting.retain(|id, _| !taken.contains(id) && !gone.contains(id));
    taken.len()
}

/// Whether the clusters that change earn no less in any space, and more in some.
fn improves(before: &Waiting, after: &Waiting, new: &Payment, gone: &BTreeSet<Hash32>) -> bool {
    let mut touched = BTreeSet::new();
    for id in gone.iter().chain(&parents(before, new)) {
        touched.extend(cluster(before, *id));
    }
    let mut rest: BTreeSet<_> = touched.difference(gone).copied().collect();
    rest.insert(new.txid);
    let merged = |waiting: &Waiting, ids: &BTreeSet<Hash32>| {
        // The best of several clusters takes the steepest steps of all first.
        let mut steps = Vec::new();
        let mut left = ids.clone();
        while let Some(id) = left.first().copied() {
            let members = cluster(waiting, id);
            left.retain(|id| !members.contains(id));
            let best = best_order(waiting, &members);
            steps.extend(best.windows(2).map(|pair| pair[1] - pair[0]));
        }
        steps.sort_by(|a, b| b.cmp(a));
        steps
    };
    let (old, new) = (merged(before, &touched), merged(after, &rest));
    let sum = |steps: &[u128], n: usize| steps.iter().take(n).sum::<u128>();
    let spaces = 1..=old.len().max(new.len());
    let mut more = false;
    for n in spaces {
        let (old, new) = (sum(&old, n), sum(&new, n));
        if new < old {
            return false;
        }
        more |= new > old;
    }
    more
}

fn compare(pool: &Pool, waiting: &Waiting) {
    let held: Vec<&Chunk> = pool.chunks().collect();
    let ids: Vec<_> = held.iter().flat_map(|c| &c.txids).copied().collect();
    assert_eq!(ids.len(), waiting.len());
    assert_eq!(
        ids.iter().copied().collect::<BTreeSet<_>>(),
        waiting.keys().copied().collect()
    );
    assert_eq!((pool.len(), pool.wtxids().count()), (ids.len(), ids.len()));
    // Best first, and parents before children.
    let rate = |c: &Chunk| u128::from(c.fee) * SCALE / u128::from(c.weight);
    assert!(held.windows(2).all(|pair| rate(pair[0]) >= rate(pair[1])));
    let mut seen = HashSet::new();
    for id in &ids {
        assert!(parents(waiting, &waiting[id])
            .iter()
            .all(|p| seen.contains(p)));
        seen.insert(*id);
    }
    assert_eq!(pool.select(u64::MAX, usize::MAX), ids);
    let mut memory = 0;
    for payment in waiting.values() {
        assert_eq!(pool.get(&payment.txid), Some(payment));
        assert_eq!(pool.by_wtxid(&payment.wtxid), Some(payment));
        memory += 100 + 300 * payment.spends.len() + 1_300;
        for coin in &payment.spends {
            assert_eq!(pool.spender(coin), Some(payment));
        }
    }
    assert_eq!(pool.memory(), memory);
    // The chunks of each cluster earn as much as the best of all orders.
    let mut left: BTreeSet<_> = waiting.keys().copied().collect();
    while let Some(id) = left.first().copied() {
        let members = cluster(waiting, id);
        left.retain(|id| !members.contains(id));
        let own = held.iter().filter(|c| members.contains(&c.txids[0]));
        let mut earned = vec![0];
        for chunk in own {
            assert!(chunk.txids.iter().all(|id| members.contains(id)));
            let steps = u128::from(chunk.weight / 1_000);
            for _ in 0..steps {
                let last = earned[earned.len() - 1];
                earned.push(last + u128::from(chunk.fee) * (SCALE / steps));
            }
        }
        assert_eq!(earned, best_order(waiting, &members));
    }
}

/// All chunks, the best first, found by growing sets from their parents.
fn slow_chunks(waiting: &Waiting) -> Vec<(u64, u64, BTreeSet<Hash32>)> {
    let sum = |set: &BTreeSet<Hash32>| {
        let payments = || set.iter().map(|id| &waiting[id]);
        let fee: u64 = payments().map(|p| p.fee).sum();
        (fee, payments().map(|p| p.weight).sum::<u64>())
    };
    let mut chunks = Vec::new();
    let mut left: BTreeSet<_> = waiting.keys().copied().collect();
    while let Some(first) = left.first().copied() {
        let mut members = cluster(waiting, first);
        left.retain(|id| !members.contains(id));
        while !members.is_empty() {
            let mut sets = BTreeSet::from([BTreeSet::new()]);
            let mut todo = vec![BTreeSet::new()];
            while let Some(set) = todo.pop() {
                for id in members.difference(&set) {
                    let mut parents = parents(waiting, &waiting[id]);
                    parents.retain(|parent| members.contains(parent));
                    let mut more = set.clone();
                    more.insert(*id);
                    if parents.is_subset(&set) && sets.insert(more.clone()) {
                        todo.push(more);
                    }
                }
            }
            sets.remove(&BTreeSet::new());
            let best = sets.into_iter().reduce(|a, b| {
                let order = cross(sum(&a), sum(&b));
                let fewer = b.len().cmp(&a.len());
                if order.then(fewer).is_ge() {
                    a
                } else {
                    b
                }
            });
            let best = best.unwrap();
            members.retain(|id| !best.contains(id));
            let (fee, weight) = sum(&best);
            chunks.push((fee, weight, best));
        }
    }
    chunks.sort_by(|a, b| cross((b.0, b.1), (a.0, a.1)));
    chunks
}

/// Compares two rates, each a fee and a weight.
fn cross(a: (u64, u64), b: (u64, u64)) -> std::cmp::Ordering {
    (u128::from(a.0) * u128::from(b.1)).cmp(&(u128::from(b.0) * u128::from(a.1)))
}

fn counted(payment: &Payment) -> usize {
    payment.bytes.len() + 300 * payment.spends.len() + 1_300
}

/// Random additions to pools that are full most of the time: which fee is too low and by how much,
/// what is given up, and what that does to the floor.
#[test]
fn random_full_pools_agree_with_a_slow_model() {
    std::thread::scope(|scope| {
        for seed in 1..=4 {
            scope.spawn(move || random_full_pools(Rng(0x2545_f491_4f6c_dd1d ^ seed)));
        }
    });
}

fn random_full_pools(mut rng: Rng) {
    let (mut evicted, mut both, mut low, mut full, mut ties) = (0, 0, 0, 0, 0);
    for _ in 0..200 {
        let limit = 1_700 * (4 + rng.below(8) as usize);
        let mut pool = Pool::new(limit);
        let mut waiting = Waiting::new();
        let mut now = 0;
        // The rate after the last eviction, and its time.
        let mut last = (1_000u64, 0);
        for n in 0..40 {
            let known: Vec<_> = waiting.keys().copied().collect();
            let mut spends = BTreeMap::new();
            for _ in 0..=rng.below(2) {
                let coin = match rng.below(2) {
                    0 if !known.is_empty() => OutPoint {
                        txid: known[rng.below(known.len() as u64) as usize],
                        vout: rng.below(3) as u32,
                    },
                    _ => coin(rng.below(12)),
                };
                spends.insert((coin.txid, coin.vout), coin);
            }
            let spends: Vec<_> = spends.into_values().collect();
            let weight = 100 * (60 + rng.below(100));
            // From just below the lowest rate, and in steps so fine that few are equal.
            let mut new = light(n, &spends, weight, weight - 100 + rng.below(weight * 9));
            new.bytes = vec![0; rng.below(2_500) as usize].into();

            // Only whole halvings, whose rates need no straight line.
            now += [0, 0, 0, FLOOR_HALF_LIFE][rng.below(4) as usize];
            let raised = 1_000.max(last.0 >> ((now - last.1) / FLOOR_HALF_LIFE));
            let direct = waiting
                .values()
                .filter(|p| p.spends.iter().any(|coin| new.spends.contains(coin)));
            let gone = descendants(&waiting, direct.map(|p| p.txid).collect());
            let mut after = waiting.clone();
            after.retain(|id, _| !gone.contains(id));
            after.insert(new.txid, new.clone());
            if new.spends.iter().any(|c| gone.contains(&c.txid))
                || cluster(&after, new.txid).len() > 8
            {
                assert!(pool.add(new, now).is_err());
                continue;
            }
            // Whether `fee` reaches each of the rates.
            let paid: u64 = gone.iter().map(|id| waiting[id].fee).sum();
            let enough = |fee: u64| {
                let mut after = after.clone();
                after.get_mut(&new.txid).unwrap().fee = fee;
                let own = cluster(&after, new.txid);
                after.retain(|id, _| own.contains(id));
                let chunks = slow_chunks(&after);
                let chunk = chunks.iter().find(|c| c.2.contains(&new.txid)).unwrap();
                fee >= weight
                    && (gone.is_empty() || fee >= paid + weight)
                    && cross((chunk.0, chunk.1), (raised, 1_000)).is_ge()
            };
            let got = pool.check(&new, now);
            if !enough(new.fee) {
                let Err(Refusal::FeeTooLow { needed }) = got else {
                    panic!("{got:?}")
                };
                assert!(!enough(needed - 1) && enough(needed));
                low += 1;
                continue;
            }
            if !gone.is_empty() && got == Err(Refusal::WorseForMiners) {
                // The other model covers this one.
                continue;
            }
            let mut chunks = slow_chunks(&after);
            let equal = |w: &[(u64, u64, _)]| cross((w[0].0, w[0].1), (w[1].0, w[1].1)).is_eq();
            if chunks.windows(2).any(equal) {
                ties += 1;
                break;
            }
            let mut memory: usize = after.values().map(counted).sum();
            let (mut out, mut top) = (BTreeSet::new(), None);
            while memory > limit {
                let worst = chunks.pop().unwrap();
                memory -= worst.2.iter().map(|id| counted(&after[id])).sum::<usize>();
                out.extend(worst.2);
                top = Some((worst.0, worst.1));
            }
            if out.contains(&new.txid) {
                assert_eq!(got, Err(Refusal::Full));
                assert_eq!(pool.add(new, now), Err(Refusal::Full));
                full += 1;
                continue;
            }
            assert_eq!(got, Ok(()));
            let left = pool.add(new, now).unwrap();
            assert_eq!(left.replaced.into_iter().collect::<BTreeSet<_>>(), gone);
            assert_eq!(left.evicted.into_iter().collect::<BTreeSet<_>>(), out);
            if let Some((fee, weight)) = top {
                last = (raised.max((fee * 1_000).div_ceil(weight) + 1_000), now);
                evicted += 1;
                both += usize::from(!gone.is_empty());
            }
            after.retain(|id, _| !out.contains(id));
            waiting = after;
            assert_eq!(
                (pool.memory(), pool.floor(now)),
                (memory, if top.is_some() { last.0 } else { raised })
            );
            let held: Vec<_> = pool.chunks().map(|c| (c.fee, c.weight)).collect();
            assert_eq!(held, chunks.iter().map(|c| (c.0, c.1)).collect::<Vec<_>>());
        }
    }
    println!(
        "{evicted} evictions, {both} with a replacement, {low} too low, {full} full, {ties} ties"
    );
    assert!(evicted > 100 && both > 10 && low > 100 && full > 10 && ties < 10);
}

/// A user sees these, so the numbers in them must be the limits.
#[test]
fn refusals_name_the_limits() {
    let says = |refusal: Refusal, number: &str| assert!(refusal.to_string().contains(number));
    says(Refusal::TooHeavy, "265000");
    says(Refusal::ChildTooHeavy, "20000");
    says(Refusal::OutputTooSmall, "7930");
    says(Refusal::ClusterFull, "7 waiting");
    says(Refusal::FeeTooLow { needed: 39_000 }, "39000");
}

#[test]
fn fees_round_up() {
    assert_eq!(fee_at(1_000, 8_970), 8_970);
    assert_eq!(fee_at(1, 1), 1);
    assert_eq!(fee_at(1_001, 1_000), 1_001);
    assert_eq!(fee_at(1_001, 8_970), 8_979);
    assert_eq!(fee_at(u64::MAX, u64::MAX), u64::MAX);
}

/// Section 6: what comes back pays for what it replaces, like any other. Between leaving and coming
/// back, its sender may have paid somebody else with the same coin.
#[test]
fn what_comes_back_does_not_replace_for_nothing() {
    let mut pool = pool();
    put(&mut pool, light(1, &[coin(1)], 9_000, 45_000));
    let back = |fee| light(2, &[coin(1)], 9_000, fee);
    let low = Refusal::FeeTooLow { needed: 54_000 };
    assert_eq!(pool.add_back(back(53_999), 0, 0), Err(low));
    // Enough in total, and less for its weight.
    let heavy = light(2, &[coin(1)], 20_000, 65_000);
    assert_eq!(pool.add_back(heavy, 0, 0), Err(Refusal::WorseForMiners));
    assert_eq!(pool.add_back(back(54_000), 0, 0).unwrap().replaced, [id(1)]);
}

/// The rate to ask for falls with the floor.
#[test]
fn the_wanted_rate_falls_with_the_floor() {
    let mut pool = Pool::new(2 * 1_700);
    put(&mut pool, light(1, &[coin(1)], 9_000, 90_000));
    put(&mut pool, light(2, &[coin(2)], 9_000, 108_000));
    put(&mut pool, light(3, &[coin(3)], 9_000, 126_000));
    // 10,000 given up. The worst that is left pays 12,000.
    assert_eq!((pool.floor(0), pool.wanted(0)), (11_000, 12_001));
    pool.confirm([(id(2), &[][..]), (id(3), &[][..])]);
    assert_eq!(pool.wanted(0), 11_000);
    assert_eq!(pool.wanted(FLOOR_HALF_LIFE), 5_500);
}

/// Section 6: in a full pool a cheap parent waits for the child that pays for it, and only then
/// the worst chunks go.
#[test]
fn a_pair_comes_back_into_a_full_pool() {
    let mut pool = Pool::new(6 * 1_700);
    put(&mut pool, light(1, &[coin(1)], 9_000, 9_000));
    for n in 2..=5 {
        put(&mut pool, light(n, &[coin(n)], 9_000, 9_000 * n));
    }
    put(&mut pool, light(6, &[out(1, 0)], 9_000, 171_000));
    let (mut pool, old) = pool.restart();
    for n in 7..=8 {
        let lost = light(n, &[coin(n)], 9_000, 54_000);
        pool.add_back(lost, 0, 0).unwrap();
    }
    for (payment, since) in old {
        let left = pool.add_back(payment, since, 0).unwrap();
        assert_eq!(left, Left::default());
    }
    assert_eq!((pool.len(), pool.memory()), (8, 8 * 1_700));
    // The pair pays 10, the two from the lost block 6, and the others 2 to 5.
    assert_eq!(pool.make_room(0), [id(2), id(3)]);
    assert_eq!((pool.len(), pool.memory()), (6, 6 * 1_700));
    // The best of the two paid 3.
    assert_eq!(pool.floor(0), 4_000);
    assert!(pool.make_room(9).is_empty());
    assert_eq!(pool.floor(0), 4_000);
}

/// What a wallet pays to be mined soon: more than the first one that would leave it no room.
#[test]
fn the_rate_to_be_mined_within_some_blocks() {
    // A block has room for 2,096,152, and the payment takes 8,970 of the last one.
    let filled = |last| {
        let mut pool = pool();
        for n in 2..=21 {
            put(&mut pool, light(n, &[coin(n)], 100_000, 200_000 * n));
        }
        put(&mut pool, light(1, &[coin(1)], last, 3 * last));
        pool
    };
    let within = |pool: &Pool| [0, 1, 2].map(|blocks| pool.rate_within(blocks, 0));
    assert_eq!(within(&filled(87_182)), [42_001, 1_000, 1_000]);
    assert_eq!(within(&filled(87_183)), [42_001, 3_001, 1_000]);
    let mut pool = filled(87_183);
    // One more that pays 100 pushes the one that pays 4 into the way.
    put(&mut pool, light(30, &[coin(30)], 100_000, 10_000_000));
    assert_eq!(within(&pool), [100_001, 4_001, 1_000]);
    assert_eq!(pool.rate_within(u64::MAX, 0), 1_000);
    // A full pool asks for more than its worst, however many blocks there are.
    let mut full = Pool::new(1_700);
    put(&mut full, light(1, &[coin(1)], 9_000, 45_000));
    assert_eq!(full.wanted(0), 5_001);
    // Peers hear the next step: 1,000, 1,250, 1,563, 1,954, 2,443, 3,054, 3,818, 4,773, 5,967. They
    // would not hear of a payment below it.
    assert_eq!(within(&full), [5_967, 5_967, 5_967]);
    assert_eq!(
        [0, 1_000, 1_001, 1_563, 1_564].map(step_from),
        [1_000, 1_000, 1_250, 1_563, 1_954]
    );
}

/// Payments with one input and two outputs, of which a block holds 233.
#[test]
fn the_rate_is_enough_in_an_ordinary_queue() {
    for blocks in 1..=4 {
        let mut pool = pool();
        for n in 1..=1_000 {
            put(&mut pool, light(n, &[coin(n)], TWO_OUT, 20_000 + 100 * n));
        }
        let fee = fee_at(pool.rate_within(blocks, 0), TWO_OUT);
        put(&mut pool, light(2_000, &[coin(2_000)], TWO_OUT, fee));
        let mut mined = 0;
        while pool.get(&id(2_000)).is_some() {
            let room = core_types::weight::W_MAX - RESERVED_WEIGHT;
            pool.remove(pool.select(room, 4_095));
            mined += 1;
        }
        assert!(mined <= blocks, "wanted within {blocks}, mined in {mined}");
    }
}

#[test]
fn a_transaction_is_judged_without_its_children() {
    let mut pool = pool();
    // A grandparent pays 1,000, its child 4,000, and a grandchild 9,000. Another child pays 1,500.
    put(&mut pool, light(1, &[coin(1)], 1_000, 1_000));
    put(&mut pool, light(2, &[out(1, 0)], 1_000, 4_000));
    put(&mut pool, light(3, &[out(2, 0)], 1_000, 9_000));
    put(&mut pool, light(4, &[out(1, 1)], 1_000, 1_500));
    let highest = |n| (0..20_000).rev().find(|rate| pool.reaches(&id(n), *rate));
    assert_eq!(highest(1), Some(1_000));
    // With what it needs: (1,000 + 4,000) / 2 and (1,000 + 4,000 + 9,000) / 3.
    assert_eq!(highest(2), Some(2_500));
    assert_eq!(highest(3), Some(4_666));
    // Together with the first alone it would pay 1,250. The others pay for the first, and then it
    // has its own 1,500.
    assert_eq!(highest(4), Some(1_500));
    assert_eq!(highest(5), None);
}
