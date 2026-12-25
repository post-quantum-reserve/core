//! The chain store on two index backends, across reorganizations, power cuts, I/O errors and
//! rebuilds (#86 §2 and §4, RFC-006 §6.1 and §6.2).
//!
//! Expected results come from [`Model`], which has no archive, index or undo data: it replays
//! every chain from genesis.

mod common;

use common::{open_index, Cut, Fault, SimDisk, Skip, TestIndex, CUTS};
use core_types::asert::expand;
use core_types::chainwork::{block_work, ChainWork};
use core_types::Hash32;
use node::archive::{BlockArchive, Position, RecordMark};
use node::chain::{Added, Ancestors, BlockLink, ChainRules, ChainStore, Coins};
use node::error::StoreError;
use node::fs::DirFs;
use node::index::{
    BlockEntry, CoinChanges, IndexChange, IndexContents, IndexState, MemoryIndex, OutPoint,
    UtxoIndex,
};
use node::redb_index::RedbIndex;
use std::cell::RefCell;
use std::collections::BTreeMap;

const SEGMENT_BYTES: u64 = 1_000;
const CACHE_BYTES: usize = 1 << 20;

/// Compact targets `2^252`, `2^251` and `2^244`, with `floor(2^256 / (target + 1))` by hand.
const EASY: (u32, u64) = (0x2010_0000, 15);
const MEDIUM: (u32, u64) = (0x2008_0000, 31);
const HARD: (u32, u64) = (0x1f10_0000, 4095);

#[derive(Debug, Clone, Default)]
struct Tx {
    txid: Hash32,
    spends: Vec<OutPoint>,
    outputs: u32,
}

/// A block of the test's own format: ID, parent, `n_bits`, timestamp, then the transactions.
#[derive(Debug, Clone)]
struct Block {
    id: Hash32,
    parent: Hash32,
    difficulty: (u32, u64),
    timestamp: u64,
    txs: Vec<Tx>,
}

fn name(n: u32) -> Hash32 {
    let mut id = [0xab; 32];
    id[..4].copy_from_slice(&n.to_be_bytes());
    id
}

impl Block {
    /// Block `n`, with one transaction that makes two outputs.
    fn new(n: u32, parent: u32, difficulty: (u32, u64)) -> Block {
        let coinbase = Tx {
            txid: name(n),
            spends: vec![],
            outputs: 2,
        };
        Block {
            id: name(n),
            parent: name(parent),
            difficulty,
            timestamp: 1_000_000_000_000 + u64::from(n),
            txs: vec![coinbase],
        }
    }

    /// Adds a transaction with one output.
    fn spending(mut self, spends: &[OutPoint]) -> Block {
        let mut txid = self.id;
        txid[31] = self.txs.len() as u8;
        self.txs.push(Tx {
            txid,
            spends: spends.to_vec(),
            outputs: 1,
        });
        self
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = [self.id, self.parent].concat();
        out.extend(self.difficulty.0.to_le_bytes());
        out.extend(self.timestamp.to_le_bytes());
        for tx in &self.txs {
            out.extend(tx.txid);
            out.extend((tx.spends.len() as u32).to_le_bytes());
            for spend in &tx.spends {
                out.extend(spend.txid);
                out.extend(spend.vout.to_le_bytes());
            }
            out.extend(tx.outputs.to_le_bytes());
        }
        out
    }
}

/// An output of block `n`'s first transaction.
fn out(n: u32, vout: u32) -> OutPoint {
    OutPoint {
        txid: name(n),
        vout,
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (taken, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*taken)
    }

    fn u32(&mut self) -> Option<u32> {
        self.take().map(u32::from_le_bytes)
    }
}

/// Toy rules: most cumulative work wins (`wave2` §1 W2-B(1)), an input must exist and an output
/// must not.
#[derive(Debug, Clone, Copy)]
struct ToyRules;

impl ChainRules for ToyRules {
    fn link(&self, block: &[u8]) -> Option<BlockLink> {
        let mut reader = Reader(block);
        Some(BlockLink {
            id: reader.take()?,
            parent: reader.take()?,
            n_bits: reader.u32()?,
            timestamp: u64::from_le_bytes(reader.take()?),
        })
    }

    fn chain_work(&self, ancestors: Option<&Ancestors<'_>>, block: &[u8]) -> Option<ChainWork> {
        let target = expand(self.link(block)?.n_bits)?;
        match ancestors {
            None => Some(ChainWork::ZERO),
            Some(chain) => chain.parent_work().checked_add(&block_work(&target)?),
        }
    }

    fn outworks(&self, a: &ChainWork, b: &ChainWork) -> bool {
        a > b
    }

    fn connect(
        &self,
        block: &[u8],
        height: u64,
        coins: &mut Coins<'_>,
    ) -> Result<bool, StoreError> {
        let mut reader = Reader(&block[76..]);
        while let Some(txid) = reader.take() {
            for _ in 0..reader.u32().unwrap() {
                let spend = OutPoint {
                    txid: reader.take().unwrap(),
                    vout: reader.u32().unwrap(),
                };
                if coins.set(spend, None)?.is_none() {
                    return Ok(false);
                }
            }
            for vout in 0..reader.u32().unwrap() {
                let coin = height.to_le_bytes().to_vec();
                if coins.set(OutPoint { txid, vout }, Some(coin))?.is_some() {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

type CoinMap = BTreeMap<OutPoint, Vec<u8>>;

/// What a node that knows `blocks`, in this order, must have.
struct Model {
    blocks: Vec<Block>,
}

impl Model {
    /// The coins and work of the chain ending in block `i`, or `None` if it is invalid.
    fn replay(&self, i: usize) -> Option<(CoinMap, u64, u64)> {
        let block = &self.blocks[i];
        let (mut coins, height, work) = match i {
            0 => (CoinMap::new(), 0, 0),
            _ => {
                let parent = self.blocks[..i]
                    .iter()
                    .position(|b| b.id == block.parent)
                    .unwrap();
                let (coins, height, work) = self.replay(parent)?;
                (coins, height + 1, work + block.difficulty.1)
            }
        };
        for tx in &block.txs {
            for spend in &tx.spends {
                coins.remove(spend)?;
            }
            for vout in 0..tx.outputs {
                let coin = height.to_le_bytes().to_vec();
                if coins
                    .insert(
                        OutPoint {
                            txid: tx.txid,
                            vout,
                        },
                        coin,
                    )
                    .is_some()
                {
                    return None;
                }
            }
        }
        Some((coins, height, work))
    }

    /// The earliest known valid block with the most work, and its coins.
    fn best(&self) -> (Hash32, CoinMap) {
        let mut best: Option<(usize, CoinMap, u64)> = None;
        for i in 0..self.blocks.len() {
            if let Some((coins, _, work)) = self.replay(i) {
                if best.as_ref().is_none_or(|(_, _, most)| work > *most) {
                    best = Some((i, coins, work));
                }
            }
        }
        let (i, coins, _) = best.unwrap();
        (self.blocks[i].id, coins)
    }
}

type Store<I> = ChainStore<SimDisk, I, ToyRules>;

fn genesis() -> Block {
    Block {
        parent: [0; 32],
        ..Block::new(0, 0, HARD)
    }
}

fn open<I: UtxoIndex>(disk: &SimDisk, index: I) -> Result<Store<I>, StoreError> {
    let genesis = genesis();
    ChainStore::open(
        disk.clone(),
        SEGMENT_BYTES,
        index,
        ToyRules,
        genesis.id,
        &genesis.encode(),
    )
}

fn open_redb(disk: &SimDisk) -> Result<Store<RedbIndex>, StoreError> {
    open(disk, open_index(disk, CACHE_BYTES)?)
}

/// What a clean replay of the archive on `disk` gives.
fn rebuilt(disk: &SimDisk) -> IndexContents {
    let store = open(&disk.after_kill(Fault::Never), MemoryIndex::default()).unwrap();
    store.index().contents().unwrap()
}

fn next(random: &mut u64, below: usize) -> usize {
    *random = random
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    ((*random >> 33) as usize) % below
}

/// A tree of blocks that often forks near the tip. About one block in ten spends a coin that does
/// not exist, and the rest spend coins of their own chain.
fn random_tree(seed: u64, blocks: u32) -> Vec<Block> {
    let mut random = seed;
    let mut model = Model {
        blocks: vec![genesis()],
    };
    for n in 1..blocks {
        let known = model.blocks.len();
        let parent = known - 1 - next(&mut random, known.min(5));
        let difficulty = [EASY, EASY, EASY, MEDIUM][next(&mut random, 4)];
        let mut block = Block::new(n, 0, difficulty);
        block.parent = model.blocks[parent].id;
        if let Some((coins, ..)) = model.replay(parent) {
            for _ in 0..next(&mut random, 3) {
                let coin = *coins.keys().nth(next(&mut random, coins.len())).unwrap();
                // Choosing one coin twice makes the block invalid too.
                block = block.spending(&[coin]);
            }
        }
        if next(&mut random, 20) == 0 {
            block = block.spending(&[out(n + 1_000, 0)]);
        }
        // Spends an output of the same block.
        if next(&mut random, 4) == 0 {
            block = block.spending(&[out(n, 1)]);
        }
        model.blocks.push(block);
    }
    model.blocks
}

#[test]
fn both_backends_match_the_model_across_random_reorganizations() {
    let (mut switches, mut invalid) = (0, 0);
    for seed in 0..12 {
        let tree = random_tree(seed, 40);
        let (disk_a, disk_b) = (SimDisk::new(Fault::Never), SimDisk::new(Fault::Never));
        let mut memory = open(&disk_a, MemoryIndex::default()).unwrap();
        let mut redb = open_redb(&disk_b).unwrap();
        let mut model = Model {
            blocks: vec![genesis()],
        };
        let mut stored = vec![genesis().id];
        for block in &tree[1..] {
            let old_tip = memory.tip();
            let added = memory.add_block(&block.encode()).unwrap();
            assert_eq!(redb.add_block(&block.encode()).unwrap(), added);
            model.blocks.push(block.clone());

            let (tip, coins) = model.best();
            assert_eq!((memory.tip(), redb.tip()), (tip, tip), "seed {seed}");
            assert_eq!(added == Added::Active, tip == block.id);
            let contents = memory.index().contents().unwrap();
            assert_eq!(contents.coins, coins);
            assert_eq!(redb.index().contents().unwrap(), contents);
            let state = contents.state.unwrap();
            assert_eq!((state.genesis_id, state.tip), (genesis().id, tip));
            // One undo record for each block of the active chain.
            assert_eq!(contents.undo.len() as u64, memory.height() + 1);

            switches += usize::from(added == Added::Active && block.parent != old_tip);
            invalid += usize::from(added == Added::Invalid);
            if stored.contains(&block.parent) && memory.block(&block.id).unwrap().is_some() {
                stored.push(block.id);
            }
        }
        let contents = redb.index().contents().unwrap();
        assert_eq!(
            contents.blocks.iter().map(|b| b.id).collect::<Vec<_>>(),
            stored
        );
        // Reopened, and rebuilt from nothing by either backend.
        drop(redb);
        assert_eq!(
            open_redb(&disk_b).unwrap().index().contents().unwrap(),
            contents
        );
        assert_eq!(rebuilt(&disk_b), contents);
        let redb = open(&disk_a, fresh_redb()).unwrap();
        assert_eq!(redb.index().contents().unwrap(), contents);
    }
    // Enough of both to mean something.
    assert!(
        switches > 20 && invalid > 20,
        "{switches} switches, {invalid} invalid"
    );
}

fn fresh_redb() -> RedbIndex {
    open_index(&SimDisk::new(Fault::Never), CACHE_BYTES).unwrap()
}

/// What [`Ancestors`] shows: height, parent's work, genesis and the recent ancestors.
#[derive(Debug, Clone, PartialEq)]
struct View {
    height: u64,
    parent_work: ChainWork,
    genesis: BlockLink,
    recent: Vec<BlockLink>,
}

/// [`ToyRules`], and a header must be later than the median time of the recent ancestors. Notes
/// what each block was shown.
#[derive(Default)]
struct TimeRules {
    views: RefCell<BTreeMap<Hash32, View>>,
}

impl ChainRules for &TimeRules {
    fn link(&self, block: &[u8]) -> Option<BlockLink> {
        ToyRules.link(block)
    }
    fn chain_work(&self, ancestors: Option<&Ancestors<'_>>, block: &[u8]) -> Option<ChainWork> {
        if let Some(chain) = ancestors {
            let link = self.link(block)?;
            let view = View {
                height: chain.height(),
                parent_work: *chain.parent_work(),
                genesis: chain.genesis(),
                recent: chain.recent(),
            };
            let mut times: Vec<_> = view.recent.iter().map(|link| link.timestamp).collect();
            times.sort_unstable();
            self.views.borrow_mut().insert(link.id, view);
            if link.timestamp <= times[times.len() / 2] {
                return None;
            }
        }
        ToyRules.chain_work(ancestors, block)
    }
    fn outworks(&self, a: &ChainWork, b: &ChainWork) -> bool {
        ToyRules.outworks(a, b)
    }
    fn connect(
        &self,
        block: &[u8],
        height: u64,
        coins: &mut Coins<'_>,
    ) -> Result<bool, StoreError> {
        ToyRules.connect(block, height, coins)
    }
}

/// Rules see the right ancestors on every branch, whether the store has just archived them, read
/// them from the index after a restart, or read them from the archive to rebuild the index.
#[test]
fn rules_see_the_ancestors_on_every_branch_and_after_a_restart() {
    let link = |block: &Block| BlockLink {
        id: block.id,
        parent: block.parent,
        timestamp: block.timestamp,
        n_bits: block.difficulty.0,
    };
    let (mut refused, mut switches) = (0, 0);
    // How often a block was offered at each height.
    let mut heights = [0; 60];
    for seed in 0..8 {
        let mut random = seed;
        let genesis = genesis();
        let bytes = genesis.encode();
        let rules: [TimeRules; 4] = Default::default();
        fn start<'a, I: UtxoIndex>(
            disk: &SimDisk,
            index: I,
            rules: &'a TimeRules,
            genesis: &[u8],
        ) -> ChainStore<SimDisk, I, &'a TimeRules> {
            let id = name(0);
            ChainStore::open(disk.clone(), SEGMENT_BYTES, index, rules, id, genesis).unwrap()
        }
        let (disk_a, disk_b) = (SimDisk::new(Fault::Never), SimDisk::new(Fault::Never));
        let mut running = start(&disk_a, MemoryIndex::default(), &rules[0], &bytes);
        // Each known block with its chain from genesis, itself included, and that chain's work.
        let mut known = vec![(vec![genesis.clone()], 0)];
        let mut expected = BTreeMap::new();
        for n in 1..60 {
            // Mostly near the end, so that branches grow past the limit.
            let back = if next(&mut random, 10) == 0 { 30 } else { 3 };
            let parent = known.len() - 1 - next(&mut random, known.len().min(back));
            let (chain, parent_work) = known[parent].clone();
            let mut block = Block::new(n, 0, [EASY, MEDIUM][next(&mut random, 2)]);
            block.parent = chain.last().unwrap().id;
            // A block is about 10 later than its parent, give or take 40.
            block.timestamp = chain.last().unwrap().timestamp + next(&mut random, 81) as u64 - 30;

            // The definition, over the whole chain: at most 11 blocks, oldest first.
            let recent = &chain[chain.len().saturating_sub(11)..];
            let mut times: Vec<_> = recent.iter().map(|block| block.timestamp).collect();
            times.sort_unstable();
            let valid = block.timestamp > times[times.len() / 2];
            let view = View {
                height: chain.len() as u64,
                parent_work: ChainWork([parent_work, 0, 0, 0, 0, 0]),
                genesis: link(&genesis),
                recent: recent.iter().map(link).collect(),
            };
            heights[chain.len()] += 1;

            let old_tip = running.tip();
            let added = running.add_block(&block.encode()).unwrap();
            // This store restarts before every block, and one with an empty index follows below.
            let index = open_index(&disk_b, CACHE_BYTES).unwrap();
            let mut restarted = start(&disk_b, index, &rules[1], &bytes);
            assert_eq!(restarted.add_block(&block.encode()).unwrap(), added);
            for rules in &rules[..2] {
                assert_eq!(rules.views.borrow()[&block.id], view, "seed {seed}");
            }
            assert_eq!(added != Added::Invalid, valid, "seed {seed}, block {n}");
            // A refused header is not archived.
            for stored in [running.block(&block.id), restarted.block(&block.id)] {
                assert_eq!(stored.unwrap().is_some(), valid);
            }
            if valid {
                switches += usize::from(added == Added::Active && block.parent != old_tip);
                let work = parent_work + block.difficulty.1;
                expected.insert(block.id, view);
                known.push(([chain, vec![block]].concat(), work));
            } else {
                refused += 1;
            }
        }
        let contents = running.index().contents().unwrap();
        // Reading the index asks the rules nothing, and rebuilding it asks about every block.
        let index = open_index(&disk_b, CACHE_BYTES).unwrap();
        let restarted = start(&disk_b, index, &rules[2], &bytes);
        assert_eq!(restarted.index().contents().unwrap(), contents);
        assert!(rules[2].views.borrow().is_empty());
        let rebuilt = start(&disk_a, MemoryIndex::default(), &rules[3], &bytes);
        assert_eq!(rebuilt.index().contents().unwrap(), contents);
        assert_eq!(*rules[3].views.borrow(), expected);
    }
    // Enough of each to mean something, and every height around the limit.
    assert!(
        refused > 20 && switches > 20,
        "{refused} refused, {switches} switches"
    );
    assert!(heights[1..=20].iter().all(|&n| n > 0), "{heights:?}");
}

/// Two branches from genesis. The active chain is 1-2-3, then 11-12-13 overtakes it by one block,
/// then 4 and 5 take it back. Both branches spend the same genesis coin.
fn two_branches() -> Vec<Block> {
    vec![
        Block::new(1, 0, EASY).spending(&[out(0, 0)]),
        Block::new(2, 1, EASY).spending(&[out(1, 0)]),
        Block::new(11, 0, EASY).spending(&[out(0, 0), out(0, 1)]),
        Block::new(12, 11, EASY).spending(&[out(11, 1)]),
        Block::new(3, 2, EASY),
        Block::new(13, 12, MEDIUM).spending(&[out(12, 0), out(13, 0)]),
        Block::new(4, 3, EASY).spending(&[out(0, 1)]),
        Block::new(5, 4, EASY),
    ]
}

/// The blocks of [`two_branches`] and genesis in the archive order, up to `len`.
fn first_blocks(len: usize) -> Model {
    let mut blocks = vec![genesis()];
    blocks.extend(two_branches());
    blocks.truncate(len);
    Model { blocks }
}

#[test]
fn reorganizes_there_and_back() {
    let mut store = open_redb(&SimDisk::new(Fault::Never)).unwrap();
    let mut tips = Vec::new();
    for block in two_branches() {
        store.add_block(&block.encode()).unwrap();
        tips.push((store.tip(), store.height()));
    }
    let expected = [
        (1, 1),
        (2, 2),
        (2, 2),
        (2, 2),
        (3, 3),
        (13, 3),
        (13, 3),
        (5, 5),
    ];
    // The chain to 4 has 15 * 4 = 60 work, still below the 15 + 15 + 31 = 61 of the one to 13.
    assert_eq!(tips, expected.map(|(n, height)| (name(n), height)));
}

/// Adds the blocks until the first error. Returns how many were acknowledged, genesis included.
fn add_two_branches(disk: &SimDisk) -> usize {
    let Ok(mut store) = open_redb(disk) else {
        return 0;
    };
    for (i, block) in two_branches().iter().enumerate() {
        if store.add_block(&block.encode()).is_err() {
            return i + 1;
        }
    }
    two_branches().len() + 1
}

/// Checks a disk left by an interrupted [`add_two_branches`], then finishes the job.
fn check_recovery(disk: &SimDisk, acknowledged: usize) -> Result<(), String> {
    let disk = disk.after_kill(Fault::Never);
    let mut store = open_redb(&disk).map_err(|e| format!("open: {e}"))?;
    let contents = store
        .index()
        .contents()
        .map_err(|e| format!("contents: {e}"))?;
    let known = contents.blocks.len();
    if known < acknowledged.max(1) || known > acknowledged + 1 {
        return Err(format!("{known} blocks known, {acknowledged} acknowledged"));
    }
    let (tip, coins) = first_blocks(known).best();
    if (store.tip(), &contents.coins) != (tip, &coins) {
        return Err("wrong tip or coins".into());
    }
    if rebuilt(&disk) != contents {
        return Err("differs from a clean replay of the archive".into());
    }
    for block in two_branches() {
        store
            .add_block(&block.encode())
            .map_err(|e| format!("add: {e}"))?;
    }
    let all = first_blocks(usize::MAX);
    let contents = store
        .index()
        .contents()
        .map_err(|e| format!("contents: {e}"))?;
    if (store.tip(), contents.coins.clone()) != all.best()
        || contents.blocks.len() != all.blocks.len()
    {
        return Err("wrong result after going on".into());
    }
    drop(store);
    // And all of that is durable.
    let after = open_redb(&disk.after_power_cut(Cut::Nothing, false, Fault::Never))
        .map_err(|e| format!("open after a second power cut: {e}"))?;
    if after
        .index()
        .contents()
        .map_err(|e| format!("contents: {e}"))?
        != contents
    {
        return Err("lost something in a second power cut".into());
    }
    Ok(())
}

fn count_operations(skip: Skip) -> usize {
    let disk = SimDisk::skipping(skip, Fault::Never);
    assert_eq!(add_two_branches(&disk), two_branches().len() + 1);
    disk.changes_made()
}

/// Runs `check` for every operation of [`add_two_branches`], on several threads because each run
/// copies whole database files many times. Returns the error of the earliest operation.
fn at_every_operation(
    skip: Skip,
    check: impl Fn(usize) -> Result<(), String> + Sync,
) -> Result<(), String> {
    const THREADS: usize = 4;
    let operations = count_operations(skip);
    let errors = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..THREADS)
            .map(|first| {
                let check = &check;
                scope.spawn(move || {
                    (first..=operations)
                        .step_by(THREADS)
                        .find_map(|at| check(at).err().map(|e| (at, e)))
                })
            })
            .collect();
        threads.into_iter().filter_map(|t| t.join().unwrap()).min()
    });
    match errors {
        Some((at, e)) => Err(format!("operation {at}: {e}")),
        None => Ok(()),
    }
}

fn cut_power_everywhere(skip: Skip) -> Result<(), String> {
    at_every_operation(skip, |at| {
        let disk = SimDisk::skipping(skip, Fault::PowerOff(at));
        let acknowledged = add_two_branches(&disk);
        for cut in CUTS {
            for keep_names in [false, true] {
                let after = disk.after_power_cut(cut, keep_names, Fault::Never);
                check_recovery(&after, acknowledged)
                    .map_err(|e| format!("{cut:?}, names {keep_names}: {e}"))?;
            }
        }
        check_recovery(&disk, acknowledged).map_err(|e| format!("process killed: {e}"))
    })
}

#[test]
fn survives_a_power_cut_at_every_operation() {
    cut_power_everywhere(Skip::Nothing).unwrap();
}

/// Without the archive's syncs the index gets ahead of it. The test above must notice.
#[test]
fn power_cut_test_notices_an_index_ahead_of_the_archive() {
    let error = cut_power_everywhere(Skip::BlockFileSyncs).unwrap_err();
    assert!(error.contains("corrupt storage"), "{error}");
}

#[test]
fn recovers_from_an_io_error_at_every_operation() {
    at_every_operation(Skip::Nothing, |at| {
        let disk = SimDisk::new(Fault::Once(at));
        let acknowledged = add_two_branches(&disk);
        check_recovery(&disk, acknowledged)?;
        let after = disk.after_power_cut(Cut::Nothing, false, Fault::Never);
        check_recovery(&after, acknowledged)
    })
    .unwrap();
}

/// Every operation of a recovery fails once, after the process died at every fifth operation.
#[test]
fn recovers_from_an_io_error_during_recovery() {
    at_every_operation(Skip::Nothing, |at| {
        if at % 5 != 0 {
            return Ok(());
        }
        let disk = SimDisk::new(Fault::PowerOff(at));
        let acknowledged = add_two_branches(&disk);
        for second in 0.. {
            let recovering = disk.after_kill(Fault::Once(second));
            let finished = open_redb(&recovering).is_ok();
            check_recovery(&recovering, acknowledged)
                .map_err(|e| format!("recovery operation {second}: {e}"))?;
            if finished {
                break;
            }
        }
        Ok(())
    })
    .unwrap();
}

/// Rules with a bug: they take a coin they could not read for a missing one.
struct CarelessRules;

impl ChainRules for CarelessRules {
    fn link(&self, block: &[u8]) -> Option<BlockLink> {
        ToyRules.link(block)
    }
    fn chain_work(&self, ancestors: Option<&Ancestors<'_>>, block: &[u8]) -> Option<ChainWork> {
        ToyRules.chain_work(ancestors, block)
    }
    fn outworks(&self, a: &ChainWork, b: &ChainWork) -> bool {
        ToyRules.outworks(a, b)
    }
    fn connect(
        &self,
        block: &[u8],
        height: u64,
        coins: &mut Coins<'_>,
    ) -> Result<bool, StoreError> {
        Ok(ToyRules.connect(block, height, coins).unwrap_or(false))
    }
}

/// A failed read must not make a block invalid, even under rules that mistake it for that.
#[test]
fn a_failed_read_leaves_the_block_retryable() {
    fn check<R: ChainRules>(rules: impl Fn() -> R) {
        let block = Block::new(1, 0, EASY)
            .spending(&[out(0, 0)])
            .spending(&[out(0, 1)]);
        // The block reads four coins that are not its own: two outputs it makes first, two inputs.
        for reads in 0..4 {
            let genesis = genesis();
            let disk = SimDisk::new(Fault::Never);
            let index = TestIndex::default();
            let bytes = genesis.encode();
            let mut store =
                ChainStore::open(disk, SEGMENT_BYTES, index, rules(), genesis.id, &bytes).unwrap();
            store.index().reads_until_failure.set(Some(reads));
            assert!(matches!(
                store.add_block(&block.encode()),
                Err(StoreError::Io(_))
            ));
            assert_eq!(store.tip(), genesis.id);
            assert_eq!(store.add_block(&block.encode()).unwrap(), Added::Active);
            assert_eq!(store.index().contents().unwrap().blocks.len(), 2);
        }
    }
    check(|| ToyRules);
    check(|| CarelessRules);
}

#[test]
fn blocks_that_cannot_be_stored() {
    let disk = SimDisk::new(Fault::Never);
    let mut store = open_redb(&disk).unwrap();
    let blocks = two_branches();
    let before = disk.contents();
    assert_eq!(
        store.add_block(&blocks[1].encode()).unwrap(),
        Added::UnknownParent
    );
    assert_eq!(store.add_block(b"not a block").unwrap(), Added::Invalid);
    let bad_bits = Block::new(1, 0, (0, 0));
    assert_eq!(store.add_block(&bad_bits.encode()).unwrap(), Added::Invalid);
    assert_eq!(disk.contents(), before);
    // None of that counts against the block with the same ID.
    assert_eq!(store.add_block(&blocks[0].encode()).unwrap(), Added::Active);
    let stored = disk.contents();
    assert_eq!(store.add_block(&blocks[0].encode()).unwrap(), Added::Active);
    assert_eq!(disk.contents(), stored, "a known block was stored again");
    assert_eq!(
        store.block(&blocks[0].id).unwrap(),
        Some(blocks[0].encode())
    );
    assert_eq!(store.block(&blocks[1].id).unwrap(), None);

    let invalid = Block::new(2, 1, HARD).spending(&[out(0, 0)]);
    assert_eq!(store.add_block(&invalid.encode()).unwrap(), Added::Invalid);
    let child = Block::new(3, 2, HARD);
    assert_eq!(store.add_block(&child.encode()).unwrap(), Added::Invalid);
    assert_eq!(store.block(&child.id).unwrap(), None);
    assert_eq!(store.tip(), name(1));
}

/// 60,000 new coins a block, so that a rebuild commits after every second block. The heaviest
/// branch turns out invalid only after such a commit.
#[test]
fn rebuilds_in_several_commits() {
    let block = |n, parent, difficulty| {
        let mut block = Block::new(n, parent, difficulty);
        block.txs[0].outputs = 60_000;
        block
    };
    let mut store = open(&SimDisk::new(Fault::Never), TestIndex::default()).unwrap();
    let disk = SimDisk::new(Fault::Never);
    let mut other = open(&disk, TestIndex::default()).unwrap();
    let last = block(5, 4, HARD).spending(&[out(9, 0)]);
    let blocks = [
        block(1, 0, EASY),
        block(2, 1, EASY),
        block(3, 2, EASY),
        block(4, 3, EASY),
        last,
    ];
    for block in &blocks {
        store.add_block(&block.encode()).unwrap();
        other.add_block(&block.encode()).unwrap();
    }
    assert_eq!(store.tip(), name(4));

    let rebuilt = open(&disk, TestIndex::default()).unwrap();
    assert_eq!(
        rebuilt.index().contents().unwrap(),
        store.index().contents().unwrap()
    );
    // Genesis with blocks 1 and 2, then 3 and 4. Block 5 is dropped.
    assert_eq!(rebuilt.index().commits, 2);
}

#[test]
fn refuses_an_index_that_does_not_fit() {
    let disk = SimDisk::new(Fault::Never);
    assert_eq!(add_two_branches(&disk), two_branches().len() + 1);
    let genesis = genesis();
    let open_with = |state: IndexState, blocks: &[BlockEntry]| {
        let mut index = MemoryIndex::default();
        let (coins, undo) = (CoinChanges::new(), BTreeMap::new());
        index
            .commit(IndexChange {
                state,
                new_blocks: blocks,
                coins: &coins,
                undo: &undo,
            })
            .unwrap();
        open(&disk, index).unwrap_err()
    };
    let contents = rebuilt(&disk);
    let (state, blocks) = (contents.state.unwrap(), contents.blocks);

    let other = IndexState {
        genesis_id: name(9),
        ..state
    };
    assert!(
        matches!(open_with(other, &blocks), StoreError::WrongNetwork { found } if found == name(9))
    );
    let lost_tip = IndexState {
        tip: name(9),
        ..state
    };
    assert!(matches!(
        open_with(lost_tip, &blocks),
        StoreError::IndexCorrupt(_)
    ));
    let hole = [&blocks[..1], &blocks[2..]].concat();
    assert!(matches!(
        open_with(state, &hole),
        StoreError::IndexCorrupt(_)
    ));
    let old_tip = IndexState {
        tip: genesis.id,
        ..state
    };
    assert!(matches!(
        open_with(old_tip, &blocks[..blocks.len() - 1]),
        StoreError::IndexCorrupt(_)
    ));
    let mut other_genesis = blocks.clone();
    other_genesis[0].id = name(9);
    for block in &mut other_genesis[1..] {
        if block.parent == genesis.id {
            block.parent = name(9);
        }
    }
    assert!(matches!(
        open_with(state, &other_genesis),
        StoreError::IndexCorrupt("its first block is not the genesis block")
    ));
    let mut ahead = state;
    ahead.last_record.start.segment = 99;
    ahead.last_record.end.segment = 99;
    assert!(matches!(
        open_with(ahead, &blocks),
        StoreError::Corrupt { .. }
    ));

    let wrong_genesis = Block::new(1, 0, EASY).encode();
    let opened = ChainStore::open(
        disk.clone(),
        SEGMENT_BYTES,
        MemoryIndex::default(),
        ToyRules,
        genesis.id,
        &wrong_genesis,
    );
    assert!(matches!(opened, Err(StoreError::Corrupt { .. })));
}

/// Damage inside the index file must never turn into a verdict on a block.
#[test]
fn a_damaged_index_file_is_never_trusted() {
    let disk = SimDisk::new(Fault::Never);
    let mut store = open_redb(&disk).unwrap();
    store.add_block(&Block::new(1, 0, EASY).encode()).unwrap();
    let expected = store.index().contents().unwrap();
    drop(store);
    let good = disk.contents();

    let check = |damaged_at: &[usize]| {
        let mut files = good.clone();
        for &at in damaged_at {
            files.get_mut("index.redb").unwrap()[at] ^= 1;
        }
        let files: Vec<_> = files.iter().map(|(name, b)| (&name[..], &b[..])).collect();
        match open_redb(&SimDisk::holding(&files)) {
            Ok(store) => {
                // The damage was in unused space, or `redb` went back to its previous commit.
                assert_eq!(store.index().contents().unwrap(), expected);
                false
            }
            Err(_) => true,
        }
    };
    // One bit of a stored coin's key, in every copy of it. The rules would miss the coin.
    let index = &good["index.redb"];
    let key = [&name(1)[..], &[0; 4]].concat();
    let copies: Vec<_> = (0..index.len() - key.len())
        .filter(|&at| index[at..].starts_with(&key))
        .collect();
    assert!(!copies.is_empty() && check(&copies));
    // And one bit in many other places.
    for at in (0..index.len()).step_by(1_009) {
        check(&[at]);
    }
}

/// The archive's files from one disk with the index from another.
fn mixed(archive: &[Block], index: &[Block]) -> SimDisk {
    let node_with = |blocks: &[Block]| {
        let disk = SimDisk::new(Fault::Never);
        let mut store = open_redb(&disk).unwrap();
        for block in blocks {
            store.add_block(&block.encode()).unwrap();
        }
        drop(store);
        disk.contents()
    };
    let mut files = node_with(archive);
    let other = node_with(index).remove("index.redb").unwrap();
    files.insert("index.redb".into(), other);
    let files: Vec<_> = files.iter().map(|(name, b)| (&name[..], &b[..])).collect();
    SimDisk::holding(&files)
}

/// Another copy of the archive may hold the same blocks in another order. Its index must not cost
/// this one a block, nor pass one block off as another.
#[test]
fn an_index_of_another_archive_is_refused() {
    let small = |n, parent| Block::new(n, parent, EASY);
    let large = |n: u32, parent| small(n, parent).spending(&[out(parent, 0)]);

    // Its position is inside, or after, the last record here.
    for (archive, index) in [
        (
            vec![small(1, 0), large(2, 1)],
            vec![small(3, 0), small(4, 3)],
        ),
        (
            vec![small(1, 0), small(2, 1)],
            vec![small(3, 0), large(4, 3)],
        ),
        (vec![small(1, 0)], vec![small(1, 0), small(2, 1)]),
    ] {
        let disk = mixed(&archive, &index);
        let before = disk.contents();
        let opened = open_redb(&disk);
        assert!(matches!(opened, Err(StoreError::Corrupt { .. })));
        for (name, bytes) in disk.contents() {
            assert!(!name.starts_with("blk") || bytes == before[&name], "{name}");
        }
    }

    // The last record is in the same place. Then only the records before it can tell.
    let (a, b, c) = (small(1, 0), small(2, 0), small(3, 2));
    for (archive, index) in [
        // The last block is another one.
        (vec![a.clone(), b.clone()], vec![b.clone(), a.clone()]),
        // Only earlier blocks have changed places. The chain to 3 is active.
        (
            vec![a.clone(), b.clone(), c.clone()],
            vec![b, a.clone(), c.clone()],
        ),
        // The same chain, and one stale block each.
        (
            vec![small(8, 0), a.clone(), small(2, 1)],
            vec![small(9, 0), a, small(2, 1)],
        ),
        // The same last block. Its chain of 3 would hide that of 4 here.
        (
            vec![small(1, 0), small(2, 1), small(3, 2), small(50, 0)],
            vec![small(20, 0), small(21, 0), small(22, 0), small(50, 0)],
        ),
    ] {
        let disk = mixed(&archive, &index);
        let before = disk.contents();
        assert!(matches!(open_redb(&disk), Err(StoreError::IndexCorrupt(_))));
        assert_eq!(disk.contents()["blk00000.dat"], before["blk00000.dat"]);
        // The error says to delete the index and open again.
        let blocks = rebuilt(&disk).blocks;
        assert_eq!(blocks.len(), 1 + archive.len());
    }
}

/// Nodes of one network get the blocks of one tree in different orders, and miss some. The index
/// of one opens the archive of another exactly if that archive starts with the same blocks in the
/// same order, and then gives what the archive alone gives.
#[test]
fn random_nodes_accept_only_an_index_of_their_own_blocks() {
    let (mut accepted, mut same_end) = (0, 0);
    for seed in 0..1_500 {
        let mut random = seed;
        // Blocks 1 to 7. All have one size, so that positions seldom tell archives apart.
        let parents: Vec<_> = (1..8).map(|n| next(&mut random, n) as u32).collect();
        let mut node = || {
            let mut stored = vec![genesis().id];
            let (mut order, disk) = (Vec::new(), SimDisk::new(Fault::Never));
            let mut store = open(&disk, MemoryIndex::default()).unwrap();
            for _ in 0..8 {
                // The next block in order most of the time, so that many nodes agree.
                let new = (1..8).filter(|&n| !stored.contains(&name(n)));
                let known = new.filter(|&n| stored.contains(&name(parents[n as usize - 1])));
                let ready: Vec<_> = known.collect();
                let pick = next(&mut random, 8);
                if ready.is_empty() || pick == 0 {
                    break;
                }
                let n = ready[if pick < 6 { 0 } else { pick % ready.len() }];
                let block = Block::new(n, parents[n as usize - 1], EASY);
                store.add_block(&block.encode()).unwrap();
                stored.push(name(n));
                order.push(n);
            }
            (order, store.index().clone(), disk)
        };
        let (ours, _, disk) = node();
        let (theirs, index, _) = node();
        let before = disk.contents();
        let opened = open(&disk, index);
        assert_eq!(disk.contents(), before);
        if ours.starts_with(&theirs) {
            let contents = opened.unwrap().index().contents().unwrap();
            assert_eq!(contents, rebuilt(&disk), "seed {seed}");
            accepted += 1;
        } else {
            assert!(opened.is_err(), "seed {seed}: {theirs:?} for {ours:?}");
            // Only the first blocks differ.
            same_end += usize::from(
                ours.len() >= theirs.len() && {
                    let last = theirs.len() - 1;
                    ours[last] == theirs[last]
                },
            );
        }
    }
    // Enough of both to mean something.
    assert!(
        accepted > 100 && same_end > 100,
        "{accepted} accepted, {same_end} with the same last block"
    );
}

/// `redb` refuses all work after a failed read, so the store must say that it needs reopening.
#[test]
fn a_failed_database_read_asks_for_a_reopen() {
    let disk = SimDisk::new(Fault::Never);
    let blocks = two_branches();
    // Without a page cache, so that every read reaches the disk.
    let mut store = open(&disk, open_index(&disk, 0).unwrap()).unwrap();
    disk.fail_next_read("index.redb");
    assert!(matches!(
        store.add_block(&blocks[0].encode()),
        Err(StoreError::Database(_))
    ));
    for _ in 0..2 {
        assert!(matches!(
            store.add_block(&blocks[0].encode()),
            Err(StoreError::NeedsReopen)
        ));
    }
    assert_eq!(store.tip(), genesis().id);
    drop(store);
    let mut store = open_redb(&disk).unwrap();
    assert_eq!(store.add_block(&blocks[0].encode()).unwrap(), Added::Active);
}

#[test]
fn works_on_real_files() {
    let dir = std::env::temp_dir().join(format!("node-chain-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let index_path = dir.join("index.redb");
    let genesis = genesis();
    let open = || {
        let fs = DirFs::open(dir.join("blocks")).unwrap();
        let index = RedbIndex::open(&index_path, CACHE_BYTES).unwrap();
        let bytes = genesis.encode();
        ChainStore::open(fs, SEGMENT_BYTES, index, ToyRules, genesis.id, &bytes).unwrap()
    };
    let mut store = open();
    for block in two_branches() {
        store.add_block(&block.encode()).unwrap();
    }
    let contents = store.index().contents().unwrap();
    assert_eq!(
        (store.tip(), contents.coins.clone()),
        first_blocks(usize::MAX).best()
    );
    drop(store);
    assert_eq!(open().index().contents().unwrap(), contents);
    std::fs::remove_file(&index_path).unwrap();
    assert_eq!(open().index().contents().unwrap(), contents);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The tests above use `RedbIndex::with_backend`. The node will use `RedbIndex::open`.
#[test]
fn a_damaged_index_file_on_a_real_disk_is_refused() {
    let dir = std::env::temp_dir().join(format!("node-damaged-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("index.redb");
    let bytes = genesis().encode();
    let open = |index| {
        let fs = DirFs::open(dir.join("blocks")).unwrap();
        ChainStore::open(fs, SEGMENT_BYTES, index, ToyRules, genesis().id, &bytes)
    };
    drop(open(RedbIndex::open(&path, CACHE_BYTES).unwrap()).unwrap());
    let mut file = std::fs::read(&path).unwrap();
    let id = genesis().id;
    let copies: Vec<_> = (0..file.len() - 32)
        .filter(|&at| file[at..].starts_with(&id))
        .collect();
    assert!(!copies.is_empty());
    for at in copies {
        file[at + 31] ^= 1;
    }
    std::fs::write(&path, file).unwrap();
    let opened = RedbIndex::open(&path, CACHE_BYTES);
    assert!(matches!(opened, Err(StoreError::IndexCorrupt(_))));
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The other node's index is older and knows another block 1, so the later blocks here lack a
/// parent, or the only later one is known already. Opening must say that the index is wrong.
#[test]
fn an_index_that_hides_archived_blocks_is_refused() {
    let small = |n, parent| Block::new(n, parent, EASY);
    let stale = small(8, 0);
    for later in [vec![small(2, 1), small(3, 2)], vec![small(9, 0)]] {
        let archive = [vec![small(1, 0), stale.clone()], later].concat();
        let disk = mixed(&archive, &[small(9, 0), stale.clone()]);
        assert!(matches!(open_redb(&disk), Err(StoreError::IndexCorrupt(_))));
    }
}

/// Only an archive that is not this store's work can hold a repeated or an unconnected block. It
/// is refused, because passing over a block could hide the ones after it.
#[test]
fn an_archive_that_is_not_a_tree_is_refused() {
    let (one, orphan) = (Block::new(1, 0, EASY), Block::new(3, 2, EASY));
    for last in [&one, &orphan] {
        let disk = SimDisk::new(Fault::Never);
        let id = genesis().id;
        let mut archive = BlockArchive::open(disk.clone(), id, SEGMENT_BYTES, None).unwrap();
        for block in [&genesis(), &one, last] {
            archive.append(&block.encode()).unwrap();
        }
        let opened = open(&disk, MemoryIndex::default());
        assert!(matches!(opened, Err(StoreError::Corrupt { .. })));
    }
}

/// Version 1 had a shorter state row and version 2 a shorter block row, which `redb` reports as
/// another table type.
#[test]
fn an_index_file_of_the_old_format_is_refused() {
    let path = std::env::temp_dir().join(format!("node-old-index-{}", std::process::id()));
    for version in [1, 2] {
        let _ = std::fs::remove_file(&path);
        let db = redb::Database::create(&path).unwrap();
        let txn = db.begin_write().unwrap();
        if version == 1 {
            txn.open_table(redb::TableDefinition::<(), &[u8; 80]>::new("state"))
                .unwrap();
        } else {
            txn.open_table(redb::TableDefinition::<(u32, u64), &[u8; 112]>::new(
                "blocks",
            ))
            .unwrap();
        }
        txn.commit().unwrap();
        drop(db);
        let opened = RedbIndex::open(&path, CACHE_BYTES);
        assert!(matches!(opened, Err(StoreError::IndexCorrupt(_))));
    }
    std::fs::remove_file(&path).unwrap();
}

/// The toy difficulties never give work above 64 bits, so no other test here would notice if the
/// upper parts were lost.
#[test]
fn a_block_entry_survives_the_index_file_in_full() {
    let at = Position::START;
    let entry = BlockEntry {
        id: name(1),
        parent: name(2),
        timestamp: 0x0102_0304_0506_0708,
        n_bits: 0x1112_1314,
        // 48 different bytes.
        work: ChainWork(std::array::from_fn(|limb| {
            u64::from_le_bytes(std::array::from_fn(|i| (0x20 + 8 * limb + i) as u8))
        })),
        at,
    };
    let state = IndexState {
        genesis_id: entry.id,
        tip: entry.id,
        last_record: RecordMark {
            start: at,
            end: at,
            checksum: 0,
        },
    };
    let mut index = fresh_redb();
    let change = IndexChange {
        state,
        new_blocks: std::slice::from_ref(&entry),
        coins: &CoinChanges::new(),
        undo: &BTreeMap::new(),
    };
    index.commit(change).unwrap();
    assert_eq!(index.blocks().unwrap(), [entry]);
}

/// Blocks can be read in parts, from any branch and any segment, and a damaged one is an error.
#[test]
fn blocks_in_parts() {
    let disk = SimDisk::new(Fault::Never);
    let mut store = open(&disk, MemoryIndex::default()).unwrap();
    let tree = random_tree(3, 40);
    for block in &tree[1..] {
        store.add_block(&block.encode()).unwrap();
    }
    for block in &tree {
        let bytes = block.encode();
        let Some(size) = store.block_size(&block.id).unwrap() else {
            // It has an invalid parent, so it was not stored.
            assert_eq!(store.block(&block.id).unwrap(), None);
            continue;
        };
        assert_eq!(size as usize, bytes.len());
        for from in [0, 1, bytes.len() / 2, bytes.len() - 1] {
            for to in [from, from + 1, bytes.len()] {
                let mut part = vec![0; to - from];
                let read = store.read_part(&block.id, from as u64, &mut part);
                read.unwrap();
                assert_eq!(part, bytes[from..to]);
            }
        }
    }
    assert_eq!(store.block_size(&name(999)).unwrap(), None);
    assert!(store.read_part(&name(999), 0, &mut [0]).is_err());
}

/// The first of several invalid blocks in a row, which is the one that broke a rule.
#[test]
fn the_first_invalid_block() {
    let mut store = open(&SimDisk::new(Fault::Never), MemoryIndex::default()).unwrap();
    let blocks = [
        Block::new(1, 0, EASY),
        Block::new(2, 1, MEDIUM),
        // Invalid, but not known to be until its branch wins.
        Block::new(3, 1, EASY).spending(&[out(77, 0)]),
        Block::new(4, 3, EASY),
        Block::new(5, 4, EASY),
        // Refused at once, so the store does not have it.
        Block::new(6, 5, EASY),
    ];
    let added = blocks.map(|block| store.add_block(&block.encode()).unwrap());
    let (active, side, invalid) = (Added::Active, Added::SideBranch, Added::Invalid);
    assert_eq!(added, [active, active, side, side, invalid, invalid]);
    let first = [1, 2, 3, 4, 5, 6].map(|n| store.first_invalid(&name(n)));
    let bad = Some(name(3));
    assert_eq!(first, [None, None, bad, bad, bad, None]);
}
