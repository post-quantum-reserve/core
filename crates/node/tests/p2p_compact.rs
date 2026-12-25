//! `node::p2p::compact`: the blocks a node keeps to send them in compact form (G26), and those it
//! rebuilds (G8). Expected bytes come from the encoding of whole messages, and expected places from
//! the blocks themselves (`docs/p2p-wire.md` §8.1).

mod block_chain;
mod common;
mod header_chain;

work_harness::count_allocations!();

use block_chain::{spend, Blocks, TestPool};
use core_types::codec::{wtxid, Block, Transaction, Wire};
use core_types::Hash32;
use header_chain::work;
use node::p2p::compact::*;
use node::p2p::message::*;
use node::p2p::network::Source;
use node::p2p::peers::PeerId;
use node::rules::sha3;
use std::sync::Arc;
use work_harness::peak_memory;

const PEER: PeerId = PeerId(1);

/// A block with these spends, its ID and its bytes.
fn block(spends: Vec<Transaction>) -> (Block, Hash32, Vec<u8>) {
    let chain = Blocks::new().grow_with(b"x", spends);
    (chain.blocks[1].clone(), chain.tip(), chain.bytes(1))
}

fn spends(n: u32) -> Vec<Transaction> {
    // Different lengths, so that a wrong place shows.
    (0..n).map(|i| spend(i, 13 * i as usize % 300)).collect()
}

fn partial(peer: u64, id: Hash32, n: u64, compact: &CmpctBlock) -> Partial {
    Partial::new(PeerId(peer), id, true, work(n), compact.clone())
}

fn asks(id: Hash32, indexes: &[u16]) -> GetBlockTxn {
    GetBlockTxn {
        block_id: id,
        indexes: indexes.to_vec(),
    }
}

#[test]
fn the_compact_form_of_a_block() {
    let (block, id, bytes) = block(spends(300));
    let recent = Recent::new(sha3, id, bytes, 77).unwrap();
    let compact = recent.compact();
    assert_eq!((&compact.header, compact.nonce), (&block.header, 77));
    let txs = block.txs.as_slice();
    assert_eq!(compact.full, [(0, txs[0].clone())]);
    let ids = txs[1..].iter().map(|tx| wtxid(&sha3, tx));
    // Hand-written from the document: the first 6 bytes of one hash over all four fields.
    let short = |wtxid: Hash32| -> ShortId {
        let data = [b"QR-P2P-SHORTID", &id[..], &77u64.to_le_bytes(), &wtxid].concat();
        sha3(b'P', &data)[..6].try_into().unwrap()
    };
    assert_eq!(compact.short_ids, ids.map(short).collect::<Vec<_>>());
    let message = Message::CmpctBlock(compact.clone());
    let payload = message.encode_payload().unwrap();
    assert_eq!(
        Message::decode(Kind::CmpctBlock, &payload, &sha3).unwrap(),
        message
    );
}

/// The answer to `getblocktxn` is read in parts of any length.
#[test]
fn transactions_in_parts() {
    let (block, id, bytes) = block(spends(20));
    let recent = Arc::new(Recent::new(sha3, id, bytes, 1).unwrap());
    let txs = block.txs.as_slice();
    for indexes in [&[0][..], &[20], &[3, 4, 9, 20]] {
        let answer = Message::BlockTxn(BlockTxn {
            block_id: id,
            txs: indexes
                .iter()
                .map(|i| txs[usize::from(*i)].clone())
                .collect(),
        });
        let expected = answer.encode_payload().unwrap();
        for length in [1_000, 34, 7_999, expected.len()] {
            let mut source = TxnAnswer::new(recent.clone(), &asks(id, indexes)).unwrap();
            assert_eq!(source.length() as usize, expected.len());
            for (n, part) in expected.chunks(length).enumerate() {
                let mut read = vec![0; part.len()];
                source.read_at((n * length) as u64, &mut read).unwrap();
                assert!(read == part);
            }
            let end = expected.len() as u64;
            assert!(source.read_at(end, &mut [0]).is_err());
            assert!(source.read_at(end - 1, &mut [0; 2]).is_err());
        }
    }
    assert!(TxnAnswer::new(recent, &asks(id, &[3, 21])).is_none());
}

#[test]
fn a_block_is_rebuilt() {
    let all = spends(30);
    let (_, id, bytes) = block(all.clone());
    let recent = Recent::new(sha3, id, bytes.clone(), 5).unwrap();
    let pool = TestPool::default();
    // Others wait too, and five are missing.
    (100..120).for_each(|n| pool.add(&spend(n, 0)));
    let missing = [2u16, 3, 17, 29, 30];
    for (n, tx) in all.iter().enumerate().rev() {
        if !missing.contains(&(n as u16 + 1)) {
            pool.add(tx);
        }
    }
    let mut partial = partial(1, id, 1, recent.compact());
    assert_eq!(partial.missing(), (1..=30).collect::<Vec<_>>());
    partial.fill(sha3, &pool);
    assert_eq!(partial.missing(), missing);
    assert_eq!(partial.block(), None);
    let txs: Vec<_> = missing
        .iter()
        .map(|i| all[usize::from(*i) - 1].clone())
        .collect();
    partial.answer(&txs);
    assert_eq!(partial.missing(), []);
    assert!(partial.block() == Some(bytes));
}

/// A hash whose short IDs have only one bit.
fn clash(tag: u8, data: &[u8]) -> Hash32 {
    let mut out = sha3(tag, data);
    if tag == b'P' {
        out[0] &= 1;
        out[1..6].fill(0);
    }
    out
}

/// If a short ID stands for two transactions, of the block or of the mempool, both ways are wrong
/// half of the time, so the node asks.
#[test]
fn a_short_id_that_fits_twice() {
    let all = spends(40);
    let short = |id: &Hash32, tx: &Transaction| short_id(&clash, id, 5, &wtxid(&sha3, tx))[0];
    // Two transactions of the block, whose short IDs differ.
    let (first, id, bytes) = (0..39)
        .find_map(|n| {
            let (_, id, bytes) = block(vec![all[n].clone(), all[39].clone()]);
            (short(&id, &all[n]) != short(&id, &all[39])).then_some((n, id, bytes))
        })
        .unwrap();
    let recent = Recent::new(clash, id, bytes, 5).unwrap();
    let pool = TestPool::default();
    pool.add(&all[first]);
    pool.add(&all[39]);
    let mut whole = partial(1, id, 1, recent.compact());
    whole.fill(clash, &pool);
    assert_eq!(whole.missing(), []);
    // One in the mempool has the short ID of the first.
    let like = |tx: &&Transaction| short(&id, tx) == short(&id, &all[first]) && **tx != all[first];
    pool.add(all.iter().find(like).unwrap());
    // The mempool names one twice, which is no clash.
    pool.add(&all[39]);
    let mut unsure = partial(1, id, 1, recent.compact());
    unsure.fill(clash, &pool);
    assert_eq!(unsure.missing(), [1]);

    // Two in the block.
    let (one, two) = (all[0].clone(), all[1].clone());
    let others = |tx: &Transaction| block(vec![one.clone(), tx.clone(), two.clone()]);
    let found = all[2..].iter().find_map(|tx| {
        let (_, id, bytes) = others(tx);
        let short = [&one, tx, &two].map(|tx| short(&id, tx));
        (short[0] == short[2] && short[0] != short[1]).then_some((id, bytes))
    });
    let (id, bytes) = found.unwrap();
    let recent = Recent::new(clash, id, bytes, 5).unwrap();
    let pool = TestPool::default();
    all.iter().take(1).for_each(|tx| pool.add(tx));
    let mut unsure = partial(1, id, 1, recent.compact());
    unsure.fill(clash, &pool);
    assert_eq!(unsure.missing(), [1, 2, 3]);
}

/// A compact block can name more than a block can hold.
#[test]
fn a_block_that_is_too_long() {
    let (_, id, bytes) = block(spends(3));
    let recent = Recent::new(sha3, id, bytes, 5).unwrap();
    let mut compact = recent.compact().clone();
    compact.short_ids = vec![[1; 6]; 260];
    let mut partial = partial(1, id, 1, &compact);
    let txs: Vec<_> = (0..260).map(|n| spend(n, 200)).collect();
    let length: usize = txs.iter().map(|tx| tx.encode().len()).sum();
    assert!(length > 2_097_152);
    partial.answer(&txs);
    assert_eq!(partial.missing(), []);
    assert_eq!(partial.block(), None);
}

/// G26: the last ten blocks. An older one makes room.
#[test]
fn how_many_recent_blocks() {
    let mut recent = RecentBlocks::default();
    let blocks: Vec<_> = (0..11).map(|n| block(vec![spend(n, 0)])).collect();
    let add = |recent: &mut RecentBlocks, n: usize| {
        let (_, id, bytes) = &blocks[n];
        recent.add(Recent::new(sha3, *id, bytes.clone(), 0).unwrap());
    };
    (0..10).for_each(|n| add(&mut recent, n));
    // One that is there already takes no second place.
    add(&mut recent, 9);
    assert!(blocks[..10]
        .iter()
        .all(|(_, id, _)| recent.get(id).is_some()));
    add(&mut recent, 10);
    assert!(recent.get(&blocks[0].1).is_none());
    assert!(blocks[1..]
        .iter()
        .all(|(_, id, _)| recent.get(id).is_some()));
    recent.remove(&blocks[4].1);
    assert!(recent.get(&blocks[4].1).is_none());
}

/// Ten full blocks stay far below the 40 MiB of G26, whatever they hold.
#[test]
fn memory_of_recent_blocks() {
    let full = |n: u32| (0..254).map(|i| spend(1_000 * n + i, 200)).collect();
    let small = |_| Vec::new();
    for txs in [&full as &dyn Fn(u32) -> Vec<Transaction>, &small] {
        let blocks: Vec<_> = (0..10).map(|n| block(txs(n))).collect();
        let mut recent = RecentBlocks::default();
        let (peak, ()) = peak_memory(|| {
            for (_, id, bytes) in &blocks {
                recent.add(Recent::new(sha3, *id, bytes.clone(), 0).unwrap());
            }
        });
        let size = recent.size() as u64;
        println!(
            "{} bytes, counted as {size}, peak {peak}",
            blocks[0].2.len()
        );
        assert!(blocks.iter().all(|(_, id, _)| recent.get(id).is_some()));
        assert!(size <= RECENT_BYTES as u64);
        // Making one takes the memory of a second copy for a moment.
        assert!(peak <= size + 8 * blocks[0].2.len() as u64 + 65_536);
    }
}

/// G8: sixteen blocks. The one with the least work goes, and of equal ones the oldest.
#[test]
fn how_many_partial_blocks() {
    let (_, id, bytes) = block(spends(3));
    let recent = Recent::new(sha3, id, bytes, 5).unwrap();
    let mut partials = Partials::default();
    let add = |partials: &mut Partials, peer: u64, work: u64| {
        let gone = partials.add(partial(peer, id, work, recent.compact()));
        gone.iter().map(|p| p.peer.0).collect::<Vec<_>>()
    };
    for peer in 1..=16 {
        let work = if peer == 5 || peer == 7 { 1 } else { 2 };
        assert_eq!(add(&mut partials, peer, work), []);
    }
    assert_eq!(add(&mut partials, 17, 2), [5]);
    assert_eq!(add(&mut partials, 18, 2), [7]);
    assert_eq!(add(&mut partials, 19, 2), [1]);
    assert_eq!(add(&mut partials, 20, 1), [20]);
    // The one being worked on still counts.
    let taken = partials.take(PeerId(3), &id).unwrap();
    assert!(partials.take(PeerId(3), &id).is_none());
    assert_eq!(partials.count(), 16);
    assert_eq!(add(&mut partials, 21, 3), [2]);
    let gone = partials.put_back(taken);
    assert_eq!((gone.len(), partials.count()), (0, 16));
    partials.take(PeerId(4), &id).unwrap();
    partials.done();
    assert_eq!(partials.count(), 15);
    partials.retain(|peer, _| peer == PeerId(6));
    assert_eq!(partials.count(), 1);
    assert!(partials.remove(PEER, &id).is_none());
    assert!(partials.remove(PeerId(6), &id).is_some());
    assert_eq!((partials.count(), partials.size()), (0, 0));
}

/// The 32 MiB of G8: what is counted covers what blocks take that peers fill to the limit.
#[test]
fn memory_of_partial_blocks() {
    let all: Vec<_> = (0..254).map(|n| spend(n, 265)).collect();
    let (_, id, bytes) = block(all.clone());
    let recent = Recent::new(sha3, id, bytes, 5).unwrap();
    let mut partials = Partials::default();
    let mut gone = 0;
    let (peak, ()) = peak_memory(|| {
        for peer in 1..=17 {
            gone += partials.add(partial(peer, id, 1, recent.compact())).len();
            let answer = BlockTxn {
                block_id: id,
                txs: Vec::new(),
            };
            assert!(partials.answer(PeerId(peer), &answer).unwrap().is_empty());
        }
    });
    assert_eq!((gone, partials.count()), (1, 16));
    let few = partials.size() as u64;
    assert!(peak <= few + 65_536, "{peak} for {few}");

    // Sixteen full blocks take more than 32 MiB, so one of them has to go.
    let answer = BlockTxn {
        block_id: id,
        txs: all,
    };
    let (peak, gone) = peak_memory(|| {
        let answers = (2..=17).map(|peer| partials.answer(PeerId(peer), &answer).unwrap());
        answers.flatten().collect::<Vec<_>>()
    });
    let size = partials.size();
    println!("{} went, {size} counted, peak {peak}", gone.len());
    assert!(size <= PARTIAL_BYTES && size + 3_000_000 > PARTIAL_BYTES);
    assert_eq!((gone.len(), partials.count()), (1, 15));
    assert!(peak <= (PARTIAL_BYTES + 3_000_000) as u64);
    let other = BlockTxn {
        block_id: [9; 32],
        txs: Vec::new(),
    };
    assert!(partials.answer(PeerId(17), &other).is_none());
}

/// A coinbase that leaves no room in a compact block. The block then goes in full.
#[test]
fn garbage_gives_no_compact_block() {
    let (_, id, mut bytes) = block(spends(2));
    bytes.pop();
    assert!(Recent::new(sha3, id, bytes, 0).is_none());
}
