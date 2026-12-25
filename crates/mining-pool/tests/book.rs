//! How rewards are split: small cases by hand, and long random runs of a pool.

use mining_pool::book::{split, Book, Claim, Miner, Rules};
use mining_pool::share::BLOCK_UNITS;
use std::collections::{BTreeMap, BTreeSet};

const HALF: u64 = BLOCK_UNITS / 2;
const QUARTER: u64 = BLOCK_UNITS / 4;

fn small(usual_payees: usize, most_payees: usize) -> Rules {
    Rules {
        window_blocks: 1,
        usual_payees,
        most_payees,
        least_payout_atoms: 20,
        max_level: 10,
    }
}

fn atoms(claims: &[Claim]) -> Vec<(Miner, i64, u64)> {
    claims
        .iter()
        .map(|c| (c.miner, c.atoms, c.advance))
        .collect()
}

/// The window is one block's worth. From the newest: C has a quarter, B half, and A's half counts
/// only by half. So of 100 atoms, B gets 50 and the others 25 each.
///
/// The advance is a quarter of what the work will still earn. All of C's work has 3 quarters of the
/// window ahead of it, so it will earn about 25 * 3/4 = 18.75: the advance is 4.69. B's has one
/// quarter ahead: 50 / 4 / 4 = 3.1. A's is at the end.
#[test]
fn a_window_by_hand() {
    let rules = small(3, 3);
    let mut book = Book::default();
    for (miner, units) in [(9, BLOCK_UNITS), (0, HALF), (1, HALF), (2, QUARTER)] {
        book.add_share(miner, units);
    }
    let claims = book.claims(&rules, 4, 100, |_| true);
    assert_eq!(atoms(&claims), [(0, 25, 0), (1, 50, 3), (2, 25, 4)]);
    assert_eq!(split(&rules, &claims, 100), [(1, 50), (0, 25), (2, 25)]);

    // Before the last share: half and half. Later work does not change an earlier job.
    let claims = book.claims(&rules, 3, 101, |_| true);
    assert_eq!(atoms(&claims), [(0, 51, 0), (1, 50, 6)]);

    // Before any work there is nothing to split.
    assert!(book.claims(&rules, 0, 100, |_| true).is_empty());
    assert!(split(&rules, &[], 100).is_empty());
}

/// One miner did the last eight blocks' worth, one share for each. If others go on, the next blocks
/// pay it 7/8, 6/8 and so on down to 1/8 of the reward: 28/8 of 800 atoms. A quarter of that is 700.
#[test]
fn the_advance_of_a_wide_window() {
    let mut book = Book::default();
    for _ in 0..8 {
        book.add_share(0, BLOCK_UNITS);
    }
    let claims = book.claims(&Rules::DEFAULT, 8, 800, |_| true);
    assert_eq!(atoms(&claims), [(0, 800, 700)]);
}

/// Miners 0, 1 and 2 did 60%, 30% and 10% of the work. Nothing is paid to 2, whose 10 atoms are
/// less than 20. The other two get them as an advance, and 2 is paid by the third block.
#[test]
fn small_claims_wait_as_credit() {
    let rules = small(2, 2);
    let mut book = Book::default();
    let work = BLOCK_UNITS / 10;
    // The oldest share is a little larger, so that the window is exactly full.
    for (miner, units) in [(0, BLOCK_UNITS - 4 * work), (1, 3 * work), (2, work)] {
        book.add_share(miner, units);
    }
    let mut paid = Vec::new();
    for block in 0..3 {
        let claims = book.claims(&rules, 3, 100, |_| true);
        assert_eq!(claims.iter().map(|c| c.atoms).sum::<i64>(), 100);
        let payments = split(&rules, &claims, 100);
        assert_eq!(payments.iter().map(|(_, atoms)| atoms).sum::<u64>(), 100);
        book.add_found(&rules, ([block; 32], u64::from(block)), 3, payments.clone());
        let accounts = book.accounts(|_| true);
        assert_eq!(accounts.values().map(|a| a.balance).sum::<i64>(), 0);
        paid.push(payments);
    }
    let payees = |at: usize| paid[at].iter().map(|(m, _)| *m).collect::<BTreeSet<_>>();
    assert_eq!(payees(0), BTreeSet::from([0, 1]));
    assert_eq!(payees(1), BTreeSet::from([0, 1]));
    assert!(payees(2).contains(&2));
    // The share is a little smaller than a tenth, so it earns 9.99 atoms. The rest goes to miner 0.
    assert_eq!(book.accounts(|at| at < 2)[&2].balance, 9 + 9);
    // If the second block leaves the chain, its payments never happened.
    assert_eq!(book.accounts(|at| at == 0)[&2].balance, 9);
}

#[test]
fn split_by_hand() {
    let claim = |miner, atoms: i64, advance| {
        let mut book = Book::default();
        book.add_share(miner, 1);
        let mut claim = book.claims(&small(1, 1), 1, 1, |_| true)[0];
        (claim.atoms, claim.advance) = (atoms, advance);
        claim
    };
    // 40 are free. They go to the paid ones by their room for advances, 30 and 10.
    let claims = [claim(0, 100, 30), claim(1, 60, 10), claim(2, 40, 9)];
    assert_eq!(split(&small(2, 2), &claims, 200), [(0, 130), (1, 70)]);
    // With less room, a third one is paid instead.
    let claims = [claim(0, 100, 20), claim(1, 60, 10), claim(2, 40, 9)];
    assert_eq!(
        split(&small(2, 3), &claims, 200),
        [(0, 100), (1, 60), (2, 40)]
    );
    // If no more may be paid, the advances get larger than they should: 27 and 13.
    let over = split(&small(2, 2), &claims, 200);
    assert_eq!(over, [(0, 127), (1, 73)]);
    // Miner 2 was paid 50 in advance, so 250 are claimed and 200 are there.
    let claims = [claim(0, 150, 9), claim(1, 100, 9), claim(2, -50, 9)];
    assert_eq!(split(&small(3, 3), &claims, 200), [(0, 120), (1, 80)]);
    // Nobody reaches the least payout, and the block still pays all of its reward.
    let claims = [claim(0, 9, 9), claim(1, 8, 9), claim(2, 3, 0)];
    assert_eq!(split(&small(2, 3), &claims, 20), [(0, 11), (1, 9)]);
    assert!(split(&small(2, 3), &[claim(0, 0, 0)], 0).is_empty());
}

/// The fourth place goes to the longest waiting claim, not to the larger one. Each block here pays
/// 1,000 atoms for its own window. Miner 4 has a credit since the first block. Miner 5 was paid
/// exactly what it had earned there, and has a credit only since the second one.
#[test]
fn the_longest_waiting_claim_is_paid() {
    let rules = small(4, 4);
    let mut book = Book::default();
    let work = |book: &mut Book, parts: &[(Miner, u64)]| {
        for &(miner, percent) in parts {
            // A hundredth is a little more here, so that no older work is left in the window.
            book.add_share(miner, percent * (BLOCK_UNITS / 100 + 1));
        }
        book.shares()
    };
    let shares = work(&mut book, &[(0, 60), (4, 10), (5, 30)]);
    let earned = book.claims(&rules, shares, 1_000, |_| true);
    let of = |claims: &[Claim], miner| claims.iter().find(|c| c.miner == miner).unwrap().atoms;
    let five = of(&earned, 5) as u64;
    book.add_found(
        &rules,
        ([0; 32], 1),
        shares,
        vec![(0, 1_000 - five), (5, five)],
    );
    assert_eq!(book.accounts(|_| true)[&5].balance, 0);
    let shares = work(&mut book, &[(0, 75), (4, 5), (5, 20)]);
    book.add_found(&rules, ([1; 32], 2), shares, vec![(0, 1_000)]);

    let shares = work(&mut book, &[(1, 40), (2, 30), (3, 30)]);
    let claims = book.claims(&rules, shares, 1_000, |_| true);
    assert!(of(&claims, 5) > of(&claims, 4) && of(&claims, 4) >= 20);
    let payments = split(&rules, &claims, 1_000);
    let payees = |payments: &[(Miner, u64)]| payments.iter().map(|p| p.0).collect::<Vec<_>>();
    assert_eq!(payees(&payments), [1, 2, 3, 4]);

    // Now miner 4 has been paid and waits from here on, so miner 5 is next.
    book.add_found(&rules, ([2; 32], 3), shares, payments);
    let shares = work(&mut book, &[(1, 40), (2, 26), (3, 24), (4, 10)]);
    let claims = book.claims(&rules, shares, 1_000, |_| true);
    assert!(book.accounts(|_| true)[&4].balance > 0 && of(&claims, 4) >= 20);
    assert_eq!(payees(&split(&rules, &claims, 1_000)), [1, 2, 3, 5]);
}

/// The limits of the rules, with one step beyond each.
#[test]
fn sound_rules() {
    let change = |change: &dyn Fn(&mut Rules)| {
        let mut rules = Rules::DEFAULT;
        change(&mut rules);
        rules.sound()
    };
    assert!(Rules::DEFAULT.sound());
    for (blocks, sound) in [(0, false), (1, true), (64, true), (65, false)] {
        assert_eq!(change(&|r| r.window_blocks = blocks), sound);
    }
    for (usual, sound) in [(0, false), (1, true), (1_000, true), (1_001, false)] {
        assert_eq!(change(&|r| r.usual_payees = usual), sound);
    }
    for (most, sound) in [(99, false), (100, true), (1_024, true), (1_025, false)] {
        assert_eq!(change(&|r| r.most_payees = most), sound);
    }
    for (level, sound) in [(0, true), (20, true), (21, false)] {
        assert_eq!(change(&|r| r.max_level = level), sound);
    }
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> f64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// A pool whose miners find shares at level 6 by chance, in proportion to `power`.
struct Run {
    rules: Rules,
    book: Book,
    random: Random,
    paid: BTreeMap<Miner, u64>,
    /// Work in blocks' worth, ever.
    done: BTreeMap<Miner, f64>,
    blocks: u64,
    credit: u64,
    most_paid: usize,
}

const REWARD: u64 = 798_539_509;
const LEVEL: u32 = 6;

impl Run {
    fn new(rules: Rules, seed: u64) -> Self {
        Run {
            rules,
            book: Book::default(),
            random: Random(seed),
            paid: BTreeMap::new(),
            done: BTreeMap::new(),
            blocks: 0,
            credit: 0,
            most_paid: 0,
        }
    }

    /// One share. If it is a block, checks what every block must keep to.
    fn step(&mut self, power: &[(Miner, f64)]) -> bool {
        let sum: f64 = power.iter().map(|(_, power)| power).sum();
        let mut at = self.random.next() * sum;
        let chosen = power.iter().find(|(_, power)| {
            at -= power;
            at < 0.0
        });
        let miner = chosen.unwrap_or(&power[0]).0;
        let before = self.book.shares();
        self.book.add_share(miner, BLOCK_UNITS >> LEVEL);
        *self.done.entry(miner).or_default() += 0.5f64.powi(LEVEL as i32);
        if self.random.next() >= 0.5f64.powi(LEVEL as i32) || before == 0 {
            return false;
        }
        let claims = self.book.claims(&self.rules, before, REWARD, |_| true);
        let payments = split(&self.rules, &claims, REWARD);
        assert_eq!(payments.iter().map(|(_, a)| a).sum::<u64>(), REWARD);
        assert!(payments.len() <= self.rules.most_payees);
        self.most_paid = self.most_paid.max(payments.len());
        self.blocks += 1;
        for &(miner, atoms) in &payments {
            assert!(atoms > 0);
            *self.paid.entry(miner).or_default() += atoms;
        }
        let place = ([0; 32], self.blocks);
        self.book.add_found(&self.rules, place, before, payments);
        let accounts = self.book.accounts(|_| true);
        assert_eq!(accounts.values().map(|a| a.balance).sum::<i64>(), 0);
        for claim in &claims {
            let balance = accounts[&claim.miner].balance;
            let room = claim.advance as i64 + 1;
            if payments_below(&self.rules, self.most_paid) {
                assert!(
                    balance >= -room || balance >= claim.atoms,
                    "{claim:?} {balance}"
                );
            }
        }
        let credits = accounts.values().map(|a| a.balance.max(0) as u64);
        self.credit = credits.sum();
        true
    }

    fn balance(&self, miner: Miner) -> i64 {
        let accounts = self.book.accounts(|_| true);
        accounts.get(&miner).map_or(0, |a| a.balance)
    }
}

fn payments_below(rules: &Rules, count: usize) -> bool {
    count < rules.most_payees
}

/// 300 miners, from 10% down to a few millionths of the pool. After 500 blocks, each has been
/// paid what its work earned, except for the balance.
#[test]
fn everybody_is_paid_for_their_work() {
    let rules = Rules {
        usual_payees: 20,
        ..Rules::DEFAULT
    };
    let power: Vec<_> = (0..300).map(|i| (i, 0.96f64.powi(i as i32))).collect();
    let mut run = Run::new(rules, 1);
    while run.blocks < 500 {
        run.step(&power);
    }
    let accounts = run.book.accounts(|_| true);
    let total: f64 = run.done.values().sum();
    let mut checked = 0;
    for (miner, done) in &run.done {
        let paid = run.paid.get(miner).copied().unwrap_or(0) as i64;
        let earned = (paid + accounts.get(miner).map_or(0, |a| a.balance)) as f64;
        let share = earned / (REWARD * run.blocks) as f64;
        // Luck: each block pays for the work of the last 8, so a miner's part varies a little.
        if *done > 4.0 {
            let off = share / (done / total) - 1.0;
            assert!(off.abs() < 0.15, "miner {miner}: {off}");
            checked += 1;
        }
        if share > 1.0 / 5_000.0 {
            assert!(paid > 0, "miner {miner}");
        }
    }
    assert!(checked > 35, "{checked}");
    println!(
        "credit {:.3} blocks, most payees {}",
        run.credit as f64 / REWARD as f64,
        run.most_paid
    );
    assert!(run.credit < 2 * REWARD, "{}", run.credit);
}

/// Miners who stop are paid what is left, even if larger claims always fill the other places.
#[test]
fn credit_is_paid_after_leaving() {
    let rules = Rules {
        usual_payees: 8,
        ..Rules::DEFAULT
    };
    let stay: Vec<_> = (0..60).map(|i| (i, 1.0)).collect();
    let mut all = stay.clone();
    all.extend((100..130).map(|i| (i, 0.02)));
    let mut run = Run::new(rules, 2);
    while run.blocks < 300 {
        run.step(&all);
    }
    while run.blocks < 360 {
        run.step(&stay);
    }
    let mut left = 0;
    for miner in 100..130 {
        if run.done.contains_key(&miner) {
            left += 1;
            let balance = run.balance(miner);
            assert!(
                balance < rules.least_payout_atoms as i64,
                "{miner}: {balance}"
            );
        }
    }
    assert!(left > 20, "{left}");
}

/// Taking an advance and coming back under a new name does not pay: over 1,000 blocks, such a miner
/// gets no more than its work is worth, within the luck of its shares.
#[test]
fn leaving_with_an_advance_does_not_pay() {
    let rules = Rules {
        usual_payees: 10,
        ..Rules::DEFAULT
    };
    // 80 equal miners and one of 10%. Few are paid at once, so advances are large.
    let mut run = Run::new(rules, 3);
    let mut name = 1_000;
    let honest: Vec<_> = (0..80).map(|i| (i, 1.0)).collect();
    while run.blocks < 1_000 {
        let mut power = honest.clone();
        power.push((name, 9.0));
        if run.step(&power) && run.balance(name) < 0 {
            name += 1;
        }
    }
    let runner = |miner: &Miner| *miner >= 1_000;
    let paid: u64 = run
        .paid
        .iter()
        .filter(|(m, _)| runner(m))
        .map(|(_, a)| a)
        .sum();
    let done: f64 = run
        .done
        .iter()
        .filter(|(m, _)| runner(m))
        .map(|(_, d)| d)
        .sum();
    let total: f64 = run.done.values().sum();
    let gain = paid as f64 / (REWARD * run.blocks) as f64 / (done / total) - 1.0;
    println!("{} names, gain {:.4}", name - 999, gain);
    assert!(name > 1_100, "{name}");
    assert!(gain < 0.01, "{gain}");
}
