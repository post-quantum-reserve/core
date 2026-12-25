//! The headers on disk (`docs/p2p-wire.md` §7.3): restarts, power cuts, failures of the disk, and what
//! a node reads from its block store at a start. What header sync decides is in `p2p_sync.rs`.

mod block_chain;
mod common;
mod header_chain;

use block_chain::{Blocks, Disk};
use common::{open_headers, Cut, Fault, SimDisk, CUTS};
use core_types::Hash32;
use header_chain::*;
use node::error::StoreError;
use node::p2p::finder::Now;
use node::p2p::header_store::HeaderStore;
use node::p2p::headers::*;
use node::p2p::message::{GetHeaders, Headers, Message};
use node::p2p::network::Verdict;
use node::p2p::peers::{Outbound, PeerId};
use node::p2p::storage::load_headers;
use node::p2p::sync::*;
use node::rules::sha3;
use redb::ReadableTable;
use std::path::PathBuf;
use std::time::Duration;

const CACHE: usize = 1 << 20;
const RULES: TestRules = TestRules { min_work: 0 };

fn open(disk: &SimDisk, cache: usize) -> Result<HeaderTree, StoreError> {
    HeaderTree::open(open_headers(disk, cache)?, genesis(), quick)
}

/// The headers of a chain from height `from` on, as the rules pass them on.
fn new(chain: &Chain, from: usize) -> Vec<NewHeader> {
    let mut sum = 0;
    let mut all = Vec::new();
    for (id, header) in chain.ids.iter().zip(&chain.headers).skip(1) {
        sum += work_of(header.n_bits.get());
        all.push((*id, work(sum), header.clone()));
    }
    all.split_off(from - 1)
}

/// Everything that the tree says about these headers and its chains.
#[derive(Debug, PartialEq)]
struct Facts {
    count: usize,
    best: Vec<Hash32>,
    active: Vec<Hash32>,
    ends: Vec<Option<ChainEnd>>,
    locators: Vec<Vec<Hash32>>,
}

/// `None` if the disk failed meanwhile.
fn facts(tree: &HeaderTree, chains: &[&Chain]) -> Option<Facts> {
    let ids = || chains.iter().flat_map(|c| &c.ids);
    for id in ids().filter(|id| tree.contains(id)) {
        let header = tree.header(id)?;
        assert_eq!(core_types::codec::block_id(&quick, &header), *id);
        let is_whole = *id == tree.genesis().id || tree.contains(&header.prev_hash);
        assert!(is_whole || tree.failure().is_some());
    }
    let facts = Facts {
        count: tree.count(),
        best: (0..=tree.best_height())
            .map(|h| tree.best_at(h))
            .collect::<Option<_>>()?,
        active: tree.last_active(usize::MAX),
        ends: ids().map(|id| tree.end(id)).collect(),
        locators: ids().map(|id| tree.locator(id)).collect(),
    };
    if tree.failure().is_some() {
        return None;
    }
    assert_eq!(facts.best.last(), Some(&tree.best()));
    assert_eq!(facts.active.last(), Some(&tree.active()));
    Some(facts)
}

/// A file that goes when this is dropped.
struct File(PathBuf);

impl File {
    fn new(name: &str) -> Self {
        let name = format!("pqr-headers-{name}-{}", std::process::id());
        File(std::env::temp_dir().join(name))
    }
}

impl Drop for File {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

// ---------------------------------------------------------------- restarts

/// A node that stops in order has all its headers at the next start, without a flush.
#[test]
fn a_restart_keeps_everything() {
    let file = File::new("restart");
    let open = || HeaderTree::open(HeaderStore::open(&file.0, CACHE)?, genesis(), quick);
    let main = Chain::new(quick).grow(60, HARD, 1);
    let side = main.clone().cut(20).grow(30, HARD, 2);
    let mut tree = open().unwrap();
    assert_eq!((tree.count(), tree.best()), (1, tree.genesis().id));
    tree.store(new(&main, 1), &[], false, &RULES);
    tree.store(new(&side, 21), &[], false, &RULES);
    tree.activate(side.ids[45]).unwrap();
    let before = facts(&tree, &[&main, &side]).unwrap();
    assert_eq!((before.count, before.best.len()), (91, 61));
    drop(tree);
    let mut tree = open().unwrap();
    assert_eq!(facts(&tree, &[&main, &side]), Some(before));
    // It goes on as before.
    let later = main.clone().grow(5, HARD, 3);
    tree.store(new(&later, 61), &[], false, &RULES);
    assert_eq!((tree.best(), tree.count()), (later.tip(), 96));
    assert!(tree.is_older(&main.tip(), tree.inserted() - 5));
    assert!(!tree.is_older(&later.tip(), tree.inserted() - 5));
}

/// The headers of another network, or in another format, are refused. They stay as they are.
#[test]
fn a_database_that_does_not_fit() {
    let disk = SimDisk::new(Fault::Never);
    let other = |tag: u8, data: &[u8]| quick(tag ^ 1, data);
    let found = open(&disk, CACHE).unwrap().genesis().id;
    let tree = HeaderTree::open(open_headers(&disk, CACHE).unwrap(), genesis(), other);
    assert!(matches!(tree, Err(StoreError::WrongNetwork { found: id }) if id == found));
    assert_eq!(open(&disk, CACHE).unwrap().count(), 1);

    let file = File::new("version");
    drop(HeaderTree::open(HeaderStore::open(&file.0, CACHE).unwrap(), genesis(), quick).unwrap());
    let database = redb::Database::open(&file.0).unwrap();
    let change = database.begin_write().unwrap();
    {
        let state = redb::TableDefinition::<(), &[u8; 36]>::new("state");
        let mut state = change.open_table(state).unwrap();
        let mut row = *state.get(()).unwrap().unwrap().value();
        assert_eq!((&row[..4], &row[4..]), (&[1, 0, 0, 0][..], &found[..]));
        row[0] = 2;
        state.insert((), &row).unwrap();
    }
    change.commit().unwrap();
    drop(database);
    let tree = HeaderTree::open(HeaderStore::open(&file.0, CACHE).unwrap(), genesis(), quick);
    assert!(matches!(tree, Err(StoreError::IndexCorrupt(_))));
}

/// A damaged file is noticed at the start.
#[test]
fn damage() {
    let disk = SimDisk::new(Fault::Never);
    let chain = Chain::new(quick).grow(300, HARD, 1);
    let mut tree = open(&disk, CACHE).unwrap();
    tree.store(new(&chain, 1), &[], false, &RULES);
    drop(tree);
    let bytes = disk.contents().remove("headers.redb").unwrap();
    // The nonce of one header.
    let row = chain.headers[150].nonce;
    let mut header = Vec::new();
    core_types::codec::Wire::write(&chain.headers[150], &mut header);
    let at = bytes.windows(144).position(|w| w == header).unwrap();
    assert_eq!(bytes[at..at + 32], row);
    let mut bad = bytes.clone();
    bad[at] ^= 1;
    let result = |bytes: &[u8]| open(&SimDisk::holding(&[("headers.redb", bytes)]), CACHE);
    assert_eq!(result(&bytes).unwrap().count(), 301);
    assert!(matches!(result(&bad), Err(StoreError::IndexCorrupt(_))));
}

/// A node that stops closes the file, though a thread may still hold the tree.
#[test]
fn a_closed_tree() {
    let file = File::new("closed");
    let open = || HeaderTree::open(HeaderStore::open(&file.0, CACHE)?, genesis(), quick);
    let main = Chain::new(quick).grow(5, HARD, 1);
    let mut tree = open().unwrap();
    tree.store(new(&main, 1), &[], false, &RULES);
    assert!(open().is_err(), "it is open already");
    tree.close();
    let again = open().unwrap();
    assert_eq!((again.count(), again.best()), (6, main.tip()));
    assert!(matches!(tree.failure(), Some(StoreError::NeedsReopen)));
    assert!(!tree.contains(&main.tip()));
    tree.store(new(&main, 1), &[], false, &RULES);
    tree.flush();
    tree.close();
    assert_eq!(again.count(), 6);
}

/// Headers that went leave gaps in the numbers. New ones after a restart must not take a number that
/// is in use.
#[test]
fn a_restart_after_headers_have_gone() {
    let disk = SimDisk::new(Fault::Never);
    let main = Chain::new(quick).grow(10, HARD, 1);
    let side = main.clone().cut(2).grow(3, HARD, 2);
    let mut tree = open(&disk, CACHE).unwrap();
    tree.store(new(&side, 1), &[], false, &RULES);
    tree.store(new(&main, 3), &[], false, &RULES);
    assert_eq!(tree.remove_branch(&side.ids[3], &RULES), 3);
    drop(tree);
    let mut tree = open(&disk, CACHE).unwrap();
    let later = main.grow(4, HARD, 3);
    tree.store(new(&later, 11), &[], false, &RULES);
    let facts = facts(&tree, &[&later]).unwrap();
    assert_eq!((facts.count, facts.best), (15, later.ids));
}

/// The power goes at every single operation. What a flush has written is there afterwards, and what
/// came later is there as a whole or not at all.
#[test]
fn power_cuts() {
    let main = Chain::new(quick).grow(20, HARD, 1);
    let side = main.clone().cut(5).grow(18, HARD, 2);
    let chains = [&main, &side];
    // Returns the state after each flush, the first one after creation. It stops at the first error.
    let run = |disk: &SimDisk| -> Vec<Facts> {
        let mut done = Vec::new();
        let Ok(mut tree) = open(disk, 1 << 14) else {
            return done;
        };
        done.extend(facts(&tree, &chains));
        let steps: [&dyn Fn(&mut HeaderTree); 4] = [
            &|tree| tree.store(new(&main.clone().cut(12), 1), &[], false, &RULES),
            &|tree| {
                tree.store(new(&main, 13), &[], false, &RULES);
                tree.activate(main.ids[15]);
            },
            // The best chain changes, and then the active one.
            &|tree| {
                tree.store(new(&side, 6), &[], false, &RULES);
                tree.activate(side.ids[21]);
            },
            &|tree| assert!(tree.remove_branch(&main.ids[17], &RULES) <= 4),
        ];
        for step in steps {
            step(&mut tree);
            tree.flush();
            if tree.failure().is_some() {
                break;
            }
            done.extend(facts(&tree, &chains));
        }
        done
    };
    let disk = SimDisk::new(Fault::Never);
    let all = run(&disk);
    assert_eq!(all.len(), 5);
    let operations = disk.changes_made();
    let mut seen = [0; 5];
    for n in 0..operations {
        let disk = SimDisk::new(Fault::PowerOff(n));
        let done = run(&disk);
        assert!(done.iter().eq(&all[..done.len()]));
        for cut in CUTS {
            let after = disk.after_power_cut(cut, true, Fault::Never);
            let tree = open(&after, CACHE).unwrap();
            let now = facts(&tree, &chains).unwrap();
            let at = all.iter().position(|facts| *facts == now).unwrap();
            assert!(at + 1 >= done.len() && at <= done.len(), "{n} {cut:?}");
            seen[at] += 1;
        }
    }
    println!("{operations} operations, states found: {seen:?}");
    assert!(seen.iter().all(|n| *n > 0));
}

// ---------------------------------------------------------------- failures of the disk

const NOW: Now = Now {
    unix: START + 365 * 24 * 3_600,
    mono: Duration::ZERO,
};

fn at(seconds: u64) -> Now {
    Now {
        unix: NOW.unix + seconds,
        mono: Duration::from_secs(seconds),
    }
}

/// What a node does with honest peers. Returns how many messages it sent after the first failure.
/// Nobody may lose anything because of that failure.
fn honest_peers(disk: &SimDisk, cache: usize, mut before: impl FnMut(usize)) -> Option<usize> {
    let main = Chain::new(quick).grow(30, HARD, 1);
    let next = main.clone().grow(3, HARD, 1);
    let mut sync = HeaderSync::new(open(disk, cache).ok()?, RULES, quick, NOW);
    let mut after = 0;
    let mut step = 0;
    let mut wait = |sync: &HeaderSync<TestRules>, out: &Out| {
        if sync.failure().is_some() {
            after += out.len();
        }
        before(step);
        step += 1;
    };
    let answer = |out: &Out, chain: &Chain| -> Vec<(PeerId, Headers)> {
        let requests = out.iter().filter_map(|(id, message)| match message {
            Message::GetHeaders(request) => Some((*id, request)),
            _ => None,
        });
        let answers = requests.map(|(id, request)| {
            let known = |id| chain.ids.iter().position(|i| i == id);
            let from = request.locator.iter().find_map(known).unwrap();
            let headers = Headers {
                request_id: request.request_id,
                headers: chain.headers[from + 1..].to_vec(),
            };
            (id, headers)
        });
        answers.collect()
    };
    wait(&sync, &Vec::new());
    let ip = |id| std::net::IpAddr::from([10, id, 0, 1]);
    let mut out = Vec::new();
    for id in 1..4 {
        let more = sync.connected(PeerId(id), Some(Outbound::Full), ip(id as u8), NOW);
        wait(&sync, &more);
        out.extend(more);
    }
    for _ in 0..3 {
        for (id, headers) in answer(&std::mem::take(&mut out), &main) {
            let (verdict, more) = sync.headers(id, headers, NOW);
            assert!(matches!(verdict, Verdict::Keep));
            wait(&sync, &more);
            out.extend(more);
        }
    }
    for height in [10, 30] {
        let height = sync.activate(main.ids[height]);
        wait(&sync, &height.map(|(_, out)| out).unwrap_or_default());
    }
    sync.first_sync_done();
    let request = GetHeaders {
        request_id: 1,
        locator: vec![main.ids[25], main.ids[0]],
        stop_id: [0; 32],
    };
    let ids = sync.answer(PeerId(1), &request);
    let right = if sync.failure().is_none() { 5 } else { 0 };
    assert_eq!(ids.map(|ids| ids.len()), Some(right));
    wait(&sync, &Vec::new());
    let announced = Headers {
        request_id: 0,
        headers: next.headers[31..].to_vec(),
    };
    let (verdict, out) = sync.headers(PeerId(2), announced, NOW);
    assert!(matches!(verdict, Verdict::Keep));
    wait(&sync, &out);
    for n in 0..4 {
        sync.compare(PeerId(3));
        wait(&sync, &Vec::new());
        // Otherwise the node would take a peer that hides nothing for one that does.
        let lacks = sync.lacks(&work(33 * HARD_WORK));
        assert_eq!(lacks, sync.failure().is_none());
        wait(&sync, &Vec::new());
        let out = sync.tick(at(61 * (n + 1)));
        wait(&sync, &out);
    }
    if sync.failure().is_none() {
        assert_eq!(sync.tree().best(), next.tip());
    }
    let failed = sync.failure().is_some();
    failed.then_some(after)
}

/// Each single write fails once. The node goes quiet, blames nobody, and works after a restart.
#[test]
fn a_write_that_fails() {
    let disk = SimDisk::new(Fault::Never);
    assert_eq!(honest_peers(&disk, 0, |_| ()), None);
    let operations = disk.changes_made();
    let mut failed = 0;
    for n in 0..operations {
        let disk = SimDisk::new(Fault::Once(n));
        if let Some(after) = honest_peers(&disk, 0, |_| ()) {
            assert_eq!(after, 0);
            failed += 1;
        }
        let again = disk.after_kill(Fault::Never);
        assert_eq!(honest_peers(&again, 0, |_| ()), None);
    }
    println!("{failed} of {operations} failed while the node was running");
    assert!(failed > 20);
}

/// The same for the first read of each step.
#[test]
fn a_read_that_fails() {
    let mut steps = 0;
    honest_peers(&SimDisk::new(Fault::Never), 0, |step| steps = step);
    let mut failed = 0;
    for n in 0..steps {
        let disk = SimDisk::new(Fault::Never);
        let fail = |step| {
            if step == n {
                disk.fail_next_read("headers.redb");
            }
        };
        if let Some(after) = honest_peers(&disk, 0, fail) {
            assert_eq!(after, 0);
            failed += 1;
        }
    }
    println!("{failed} of {steps}");
    assert!(failed > 10);
}

/// New headers are on the disk after a minute at most.
#[test]
fn headers_reach_the_disk_within_a_minute() {
    let disk = SimDisk::new(Fault::Never);
    let chain = Chain::new(quick).grow(10, HARD, 1);
    let mut sync = HeaderSync::new(open(&disk, CACHE).unwrap(), RULES, quick, NOW);
    let count = || {
        let after = disk.after_power_cut(Cut::Nothing, true, Fault::Never);
        open(&after, CACHE).unwrap().count()
    };
    assert!(sync.add_own_chain(chain.headers[..6].to_vec()));
    sync.tick(at(59));
    assert_eq!(count(), 1);
    sync.tick(at(60));
    assert_eq!(count(), 6);
    assert!(sync.add_own_chain(chain.headers.clone()));
    sync.tick(at(119));
    assert_eq!(count(), 6);
    sync.tick(at(120));
    assert_eq!(count(), 11);
    // If there is nothing new, the disk stays alone.
    let before = disk.changes_made();
    sync.tick(at(180));
    assert_eq!(disk.changes_made(), before);
}

// ---------------------------------------------------------------- the block store

/// The headers of a node, on a disk of their own.
fn headers_on(disk: &SimDisk) -> HeaderSync<TestRules> {
    let tree = HeaderTree::open(open_headers(disk, CACHE).unwrap(), genesis(), sha3).unwrap();
    HeaderSync::new(tree, RULES, sha3, NOW)
}

/// Whatever the header database holds, the node starts with the chain of its block store.
#[test]
fn headers_from_the_block_store() {
    let main = Blocks::new().grow(2_100, b"a");
    let blocks = Disk::new();
    let store = blocks.open();
    let mut store = store.lock().unwrap();
    for height in 1..=main.height() {
        store.add_block(&main.bytes(height)).unwrap();
    }
    let is_right = |headers: &HeaderSync<TestRules>, count: usize| {
        let tree = headers.tree();
        assert_eq!((tree.active(), tree.count()), (main.tip(), count));
        assert_eq!(tree.last_active(usize::MAX), main.ids);
        assert_eq!(tree.missing(&main.tip(), 10), None);
    };
    let header = |chain: &Blocks, height: usize| chain.blocks[height].header.clone();
    let part = |chain: &Blocks, from: usize| -> Vec<_> {
        (from..=chain.height()).map(|h| header(chain, h)).collect()
    };

    // A new database. The second time it has everything.
    let disk = SimDisk::new(Fault::Never);
    for _ in 0..2 {
        let mut headers = headers_on(&disk);
        load_headers(&mut headers, &store).unwrap();
        is_right(&headers, 2_101);
    }

    // One that lacks the end, as after a power cut.
    let mut headers = headers_on(&SimDisk::new(Fault::Never));
    assert!(headers.add_own_chain(part(&main.clone().cut(77), 1)));
    headers.activate(main.ids[70]).unwrap();
    load_headers(&mut headers, &store).unwrap();
    is_right(&headers, 2_101);

    // One whose active chain is longer than the blocks. The node has to request these again.
    let longer = main.clone().grow(5, b"b");
    let mut headers = headers_on(&SimDisk::new(Fault::Never));
    assert!(headers.add_own_chain(part(&longer, 1)));
    headers.activate(longer.tip()).unwrap();
    load_headers(&mut headers, &store).unwrap();
    assert_eq!(headers.tree().active(), main.tip());
    let missing = headers.tree().missing(&longer.tip(), 10).unwrap();
    assert_eq!(
        (missing.from, &missing.ids[..]),
        (2_101, &longer.ids[2_101..])
    );

    // One whose active chain was on another branch.
    let other = main.clone().cut(2_000).grow(150, b"c");
    let mut headers = headers_on(&SimDisk::new(Fault::Never));
    assert!(headers.add_own_chain(part(&other, 1)));
    headers.activate(other.tip()).unwrap();
    load_headers(&mut headers, &store).unwrap();
    assert_eq!(headers.tree().active(), main.tip());
    assert_eq!(headers.tree().last_active(usize::MAX), main.ids);
    let missing = headers.tree().missing(&other.tip(), 1).unwrap();
    assert_eq!((missing.from, missing.more), (2_001, true));

    // One of another network.
    let tree = HeaderTree::open(HeaderStore::in_memory().unwrap(), genesis(), quick).unwrap();
    let mut headers = HeaderSync::new(tree, RULES, quick, NOW);
    let result = load_headers(&mut headers, &store);
    assert!(matches!(result, Err(StoreError::WrongNetwork { .. })));

    // The disk fails.
    let disk = SimDisk::new(Fault::Never);
    let tree = open_headers(&disk, 0).unwrap();
    let tree = HeaderTree::open(tree, genesis(), sha3).unwrap();
    let mut headers = HeaderSync::new(tree, RULES, sha3, NOW);
    disk.fail_next_read("headers.redb");
    let result = load_headers(&mut headers, &store);
    assert!(matches!(result, Err(StoreError::NeedsReopen)));
}

/// Headers beside the chains, up to G21, do not keep the node from loading its own.
#[test]
fn a_full_database() {
    let main = Blocks::new().grow(3, b"a");
    let blocks = Disk::new();
    let store = blocks.open();
    let mut store = store.lock().unwrap();
    for height in 1..=main.height() {
        store.add_block(&main.bytes(height)).unwrap();
    }
    let mut headers = headers_on(&SimDisk::new(Fault::Never));
    // No header of the block store has as much work as the end of either branch.
    for (length, target, salt) in [(100, HARD, 1), (100_000, EASY, 2)] {
        assert!(headers.add_own_chain(Chain::new(sha3).grow(length, target, salt).headers));
    }
    assert_eq!(headers.tree().count(), 100_101);
    load_headers(&mut headers, &store).unwrap();
    assert_eq!(headers.tree().active(), main.tip());
    assert_eq!(headers.tree().count(), 1 + 100 + 90_000 + 3);
}

// ---------------------------------------------------------------- long branches

/// Questions about branches of thousands of headers, whose answers are known from how they were made.
#[test]
fn long_branches() {
    let main = Chain::new(quick).grow(9_000, HARD, 1);
    let side = main.clone().cut(2_000).grow(6_000, HARD, 2);
    let twig = side.clone().cut(5_000).grow(1_000, HARD, 3);
    let mut tree = tree(quick);
    tree.store(new(&main, 1), &[], false, &RULES);
    tree.store(new(&side, 2_001), &[], false, &RULES);
    tree.store(new(&twig, 5_001), &[], false, &RULES);
    tree.activate(main.ids[2_500]).unwrap();
    let missing = |chain: &Chain, from: usize, max: usize| Missing {
        from: from as u64,
        ids: chain.ids[from..].iter().take(max).copied().collect(),
        more: chain.height() + 1 - from > max,
    };
    let of_main = missing(&main, 2_501, 1_024);
    assert_eq!(tree.missing(&main.tip(), 1_024), Some(of_main.clone()));
    // 6,000 are too many, 4,096 are not.
    assert_eq!(tree.missing(&side.tip(), 1_024), None);
    assert_eq!(tree.missing(&side.ids[6_097], 1_024), None);
    let of_side = missing(&side.clone().cut(6_096), 2_001, 1_024);
    assert_eq!(tree.missing(&side.ids[6_096], 1_024), Some(of_side.clone()));
    let of_twig = missing(&twig, 2_001, 3_500);
    assert_eq!(tree.missing(&twig.tip(), 3_500), Some(of_twig.clone()));

    assert_eq!(tree.shared(&of_main, &main.tip()), 1_024);
    assert_eq!(tree.shared(&of_main, &main.ids[2_510]), 10);
    assert_eq!(tree.shared(&of_main, &main.ids[2_500]), 0);
    assert_eq!(tree.shared(&of_main, &side.tip()), 0);
    for tip in [side.tip(), twig.tip(), side.ids[3_024]] {
        assert_eq!(tree.shared(&of_side, &tip), 1_024);
    }
    assert_eq!(tree.shared(&of_side, &side.ids[3_023]), 1_023);
    // They part after height 5,000.
    assert_eq!(tree.shared(&of_twig, &side.tip()), 3_000);

    // The blocks move on and back.
    for height in [2_501, 2_600, 4_000, 8_999, 2_300, 2_501] {
        tree.activate_first(main.ids[height]).unwrap();
        let expected = missing(&main, height + 1, 1_024);
        assert_eq!(tree.missing(&main.tip(), 1_024), Some(expected));
    }
    tree.activate(main.tip()).unwrap();
    assert_eq!(tree.missing(&main.tip(), 1_024), None);

    // Blocks beside the active chain arrive, and the last ten turn out to be lost.
    let side = side.cut(6_000);
    (2_001..=2_100).for_each(|n| tree.set_block(&side.ids[n]));
    assert_eq!(
        tree.missing(&side.tip(), 1_024),
        Some(missing(&side, 2_101, 1_024))
    );
    (2_091..=2_100)
        .rev()
        .for_each(|n| tree.unset_block(&side.ids[n]));
    assert_eq!(
        tree.missing(&side.tip(), 1_024),
        Some(missing(&side, 2_091, 1_024))
    );
}

/// How far a stored chain goes beyond the active one, which decides how long the node waits for its
/// blocks.
#[test]
fn headers_beyond_the_active_chain() {
    let main = Chain::new(quick).grow(10, HARD, 1);
    let side = main.clone().cut(8).grow(5, HARD, 2);
    let mut tree = tree(quick);
    tree.store(new(&main, 1), &[], false, &RULES);
    tree.store(new(&side, 9), &[], false, &RULES);
    tree.activate(main.tip()).unwrap();
    let ids = [
        side.ids[13],
        side.ids[9],
        main.ids[10],
        main.ids[3],
        [7; 32],
    ];
    let counts = ids.map(|id| tree.count_beyond_active(&id));
    assert_eq!(counts, [5, 1, 0, 0, 0]);
}

/// Two branches that part so early that the table of the best chain does not follow at once.
#[test]
fn long_branches_take_turns() {
    let file = File::new("turns");
    let open =
        || HeaderTree::open(HeaderStore::open(&file.0, CACHE).unwrap(), genesis(), quick).unwrap();
    let trunk = Chain::new(quick).grow(100, HARD, 1);
    let mut branches = [2, 3].map(|salt| trunk.clone().grow(2_500, HARD, salt));
    let mut tree = open();
    for branch in &branches {
        tree.store(new(branch, 1), &[], false, &RULES);
    }
    let check = |tree: &HeaderTree, best: &Chain, other: &Chain| {
        assert_eq!(
            (tree.best(), tree.best_height()),
            (best.tip(), best.height() as u64)
        );
        for height in [0, 1, 100, 101, 1_500, best.height()] {
            assert_eq!(tree.best_at(height as u64), Some(best.ids[height]));
        }
        assert_eq!(tree.best_at(best.height() as u64 + 1), None);
        assert!(tree.is_before(&best.ids[2_000], &best.tip()));
        assert!(!tree.is_before(&other.ids[2_000], &best.tip()));
        assert_eq!(tree.failure().map(|e| e.to_string()), None);
    };
    check(&tree, &branches[0], &branches[1]);
    for turn in 0..6 {
        let from = branches[1].height() + 1;
        branches[1] = branches[1]
            .clone()
            .grow(if turn == 0 { 1 } else { 2 }, HARD, 4 + turn);
        tree.store(new(&branches[1], from), &[], false, &RULES);
        check(&tree, &branches[1], &branches[0]);
        match turn {
            2 => tree.flush(),
            4 => {
                drop(tree);
                tree = open();
            }
            _ => {}
        }
        check(&tree, &branches[1], &branches[0]);
        branches.swap(0, 1);
    }
    // The best branch turns out to be invalid while the table still holds the other one.
    let gone = tree.remove_branch(&branches[0].ids[101], &RULES);
    assert_eq!(gone, branches[0].height() - 100);
    check(&tree, &branches[1], &branches[0]);
    assert_eq!(tree.count(), branches[1].ids.len());
}
