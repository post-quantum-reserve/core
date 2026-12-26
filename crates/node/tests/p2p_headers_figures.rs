//! How long the header tree takes, and how much memory and disk, with the headers of a long chain
//! (`docs/p2p-wire.md` §7.3). In a file of its own, because it counts what all threads hold.

work_harness::count_all_threads!();

mod header_chain;

use core_types::Hash32;
use header_chain::{genesis as genesis_header, *};
use node::p2p::header_store::{HeaderStore, HEADER_CACHE_BYTES};
use node::p2p::headers::*;
use std::time::{Duration, Instant};
use work_harness::{held_by_all, most_held_by_all};

const RULES: TestRules = TestRules { min_work: 0 };
const PART: usize = 2_000;

/// IDs in no order, as real ones are.
fn hash(tag: u8, data: &[u8]) -> Hash32 {
    let mut n = u64::from_le_bytes(quick(tag, data)[..8].try_into().unwrap());
    let mut out = [0; 32];
    for word in out.chunks_exact_mut(8) {
        n = (n ^ (n >> 33)).wrapping_mul(0xff51_afd7_ed55_8ccd);
        n ^= n >> 29;
        word.copy_from_slice(&n.to_le_bytes());
    }
    out
}

/// A chain that is made while it is stored.
struct Growing {
    tip: Hash32,
    height: u64,
    salt: u8,
}

impl Growing {
    fn next(&mut self, count: usize) -> Vec<NewHeader> {
        let mut new = Vec::with_capacity(count);
        for _ in 0..count {
            self.height += 1;
            let header = header(self.tip, START + 120 * self.height, EASY, self.salt);
            self.tip = core_types::codec::block_id(&hash, &header);
            new.push((self.tip, work(EASY_WORK * self.height), header));
        }
        new
    }

    /// Returns how long the slowest part took.
    fn store(&mut self, tree: &mut HeaderTree, count: usize, in_sync: bool) -> Duration {
        let mut slowest = Duration::ZERO;
        for _ in 0..count / PART {
            let new = self.next(PART);
            let start = Instant::now();
            tree.store(new, &[], in_sync, &RULES);
            slowest = slowest.max(start.elapsed());
        }
        slowest
    }
}

fn time<T>(what: &str, times: u32, mut f: impl FnMut() -> T) {
    let (start, base) = (Instant::now(), held_by_all());
    for _ in 0..times {
        f();
    }
    let each = start.elapsed() / times;
    let (peak, held) = (most_held_by_all() - base, held_by_all() - base);
    println!("{what}: {each:?}, {held} bytes more held, {peak} at the peak");
}

/// `YEARS=10 cargo test --release -p node --test p2p_headers_figures -- --ignored --nocapture`
#[test]
#[ignore = "prints figures"]
fn figures() {
    let number = |name: &str, or| std::env::var(name).map_or(or, |n| n.parse().unwrap());
    let count = number("YEARS", 1) * 262_800;
    let cache = number("CACHE_MB", HEADER_CACHE_BYTES >> 20) << 20;
    let dir = std::env::var("DIR").map_or_else(|_| std::env::temp_dir(), Into::into);
    let path = dir.join(format!("pqr-headers-figures-{}", std::process::id()));
    let megabytes = || std::fs::metadata(&path).unwrap().len() >> 20;
    let open = || {
        let store = HeaderStore::open(&path, cache).unwrap();
        HeaderTree::open(store, genesis(), hash).unwrap()
    };
    let base = held_by_all();
    let mut tree = open();
    let genesis = tree.genesis().id;
    let mut main = Growing {
        tip: genesis,
        height: 0,
        salt: 1,
    };
    let start = Instant::now();
    let (mut slowest, mut flush) = (Duration::ZERO, Duration::ZERO);
    for _ in 0..count.div_ceil(100_000) {
        slowest = slowest.max(main.store(&mut tree, 100_000, false));
        let now = Instant::now();
        tree.flush();
        flush = flush.max(now.elapsed());
    }
    let (n, all) = (tree.count(), start.elapsed());
    println!("{n} headers in {all:?}, slowest {PART}: {slowest:?}, slowest flush: {flush:?}");
    let (peak, held) = (most_held_by_all() - base, held_by_all() - base);
    println!(
        "{} MB on disk, {held} bytes held, {peak} at the peak",
        megabytes()
    );

    let best = tree.best();
    let end = tree.best_height();
    let ids: Vec<_> = (0..1_000)
        .map(|n| tree.best_at(end * n / 1_000).unwrap())
        .collect();
    time("activate all but 5,000", 1, || {
        tree.activate(tree.best_at(end - 5_000).unwrap())
    });
    time("activate one more", 1_000, || {
        tree.activate(tree.best_at(tree.active_height() + 1).unwrap())
    });
    let mut n = 0;
    time("the work of a header anywhere", 1_000, || {
        n += 1;
        tree.work(&ids[n - 1]).unwrap()
    });
    time("the end of the best chain", 1_000, || tree.end(&best));
    time("a locator", 1_000, || tree.locator(&best));
    time("an answer of 2,000", 100, || {
        tree.after(&[ids[500]], &[0; 32], PART)
    });
    time("missing", 1_000, || tree.missing(&best, 1_024));
    time("one more header", 1_000, || {
        tree.store(main.next(1), &[], false, &RULES)
    });
    let mut twig = Growing {
        tip: tree.best_at(end - 4_000).unwrap(),
        height: end - 4_000,
        salt: 2,
    };
    twig.store(&mut tree, 4_000, false);
    let missing = tree.missing(&tree.best(), 1_024).unwrap();
    time("missing beside the best chain", 100, || {
        tree.missing(&twig.tip, 1_024)
    });
    time("shared beside the best chain", 1_000, || {
        tree.shared(&missing, &twig.tip)
    });

    // Two branches from genesis that take turns as the best chain, one header at a time.
    {
        let mut tree = HeaderTree::open(HeaderStore::in_memory().unwrap(), genesis_header(), hash);
        let tree = tree.as_mut().unwrap();
        let mut branches = [5, 6].map(|salt| Growing {
            tip: genesis,
            height: 0,
            salt,
        });
        for branch in &mut branches {
            branch.store(tree, 98_000, true);
        }
        let mut turn = 0;
        time("a new best chain of 98,000 headers", 20, || {
            turn += 1;
            let new = branches[turn % 2].next(if turn == 1 { 1 } else { 2 });
            tree.store(new, &[], true, &RULES);
            assert_eq!(tree.best(), branches[turn % 2].tip);
        });
    }

    // Two syncs with false chains, as long as the height bound allows in the first year.
    for salt in [3, 4] {
        let mut side = Growing {
            tip: genesis,
            height: 0,
            salt,
        };
        let length = 360_000.min(end as usize / 2);
        time("a sync beside the best chain", 1, || {
            println!("slowest part: {:?}", side.store(&mut tree, length, true));
        });
    }
    tree.flush();
    println!("{} headers, {} MB on disk", tree.count(), megabytes());
    tree.recount();
    time("the trim after both have ended", 1, || {
        tree.store(main.next(1), &[], false, &RULES)
    });
    println!("{} headers", tree.count());
    let last = tree.best_at(tree.active_height() + 1).unwrap();
    time("an invalid block", 1, || tree.remove_branch(&last, &RULES));
    assert!(tree.failure().is_none());
    let start = Instant::now();
    drop(tree);
    println!("close: {:?}", start.elapsed());
    time("open", 1, open);
    println!("{} MB on disk", megabytes());
    std::fs::remove_file(&path).unwrap();

    // The worst that peers can do: false chains of full length, and the best one is invalid.
    let mut tree = open();
    let mut chains = [7, 8, 9].map(|salt| Growing {
        tip: genesis,
        height: 0,
        salt,
    });
    let (mut first, mut ended) = (genesis, Vec::new());
    for chain in &mut chains {
        for _ in 0..end as usize / PART {
            tree.store(chain.next(PART), &ended, true, &RULES);
        }
        ended.push(chain.tip);
        if first == genesis {
            first = tree.best_at(1).unwrap();
        }
    }
    tree.flush();
    println!("{} headers, {} MB on disk", tree.count(), megabytes());
    time("an invalid block below all of the best chain", 1, || {
        tree.remove_branch(&first, &RULES)
    });
    println!("{} headers", tree.count());
    tree.recount();
    time("the trim of what is left", 1, || {
        tree.store(chains[1].next(1), &[], false, &RULES)
    });
    println!("{} headers", tree.count());
    assert!(tree.failure().is_none());
    drop(tree);
    std::fs::remove_file(&path).unwrap();
}
