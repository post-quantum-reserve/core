//! What decoding a hostile payload holds in memory at once (lesson L-261222-xsbe). A budget has
//! to be charged before the decoder runs, so [`decoded_bytes_bound`] must hold for the worst
//! payload of every type, and a count in a payload must cost nothing by itself.

work_harness::count_allocations!();

use core_types::codec::tag;
use node::p2p::budget::{Budgets, Ledger};
use node::p2p::finder::Now;
use node::p2p::message::{decoded_bytes_bound, Kind, Message};
use node::p2p::peers::PeerId;
use node::p2p::relay::{NewPeer, Relay, MAX_KNOWN, MAX_OFFERS};
use node::p2p::storage::check_body;
use node::pool::{Pool, MEMORY};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use work_harness::peak_memory;

/// The hash decides only which of these payloads decode, so any function will do.
fn hash(tag: u8, _: &[u8]) -> [u8; 32] {
    [tag; 32]
}

fn peak(kind: Kind, payload: &[u8]) -> (u64, bool) {
    let mut ok = false;
    let (bytes, ()) = peak_memory(|| ok = Message::decode(kind, payload, &hash).is_ok());
    (bytes, ok)
}

/// A spend with one input and `n` burns that carry `payload`.
fn burns(n: usize, payload: &[u8]) -> Vec<u8> {
    let mut tx = vec![1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    tx.extend([0; 40]);
    compact_size(&mut tx, n);
    for _ in 0..n {
        tx.extend([1, 0, 0, 0, 0, 0, 0, 0, 0, payload.len() as u8]);
        tx.extend(payload);
    }
    tx.push(1);
    tx.extend([0, 1]);
    tx.extend([0; 32 + 7_856]);
    tx
}

fn compact_size(out: &mut Vec<u8>, n: usize) {
    if n < 0xfd {
        out.push(n as u8);
    } else {
        out.push(0xfd);
        out.extend((n as u16).to_le_bytes());
    }
}

/// The smallest transaction: a coinbase with no tag and no output, 12 bytes.
const SMALLEST: [u8; 12] = [0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

fn block_header() -> Vec<u8> {
    let mut h = vec![6; 128];
    h.extend(1_800_000_000u64.to_le_bytes());
    h.extend(0x2010_0000u32.to_le_bytes());
    h.extend([1, 0, 0, 0]);
    h
}

fn block(txs: &[Vec<u8>]) -> Vec<u8> {
    let mut b = block_header();
    compact_size(&mut b, txs.len());
    b.extend(txs.concat());
    b
}

fn check(name: &str, kind: Kind, payload: &[u8]) {
    assert!(payload.len() <= kind.max_payload(), "{name}");
    let (peak, ok) = peak(kind, payload);
    assert!(ok, "{name} does not decode");
    let bound = decoded_bytes_bound(payload.len()) as u64;
    println!(
        "{name}: {} bytes on the wire, {peak} in memory ({:.1} times)",
        payload.len(),
        peak as f64 / payload.len() as f64
    );
    assert!(peak <= bound, "{name}: {peak} over {bound}");
    if kind == Kind::Block {
        // The node still holds this memory while it checks that the body belongs to the header.
        let (peak, ok) = peak_memory(|| match Message::decode(kind, payload, &hash) {
            Ok(Message::Block(mut block)) => {
                block.header.tx_merkle_root = [tag::TX_ROOT; 32];
                block.header.witness_commitment_root = [tag::WITNESS_ROOT; 32];
                check_body(hash, block).is_ok()
            }
            _ => panic!(),
        });
        assert!(ok, "{name} fails its check");
        println!("  with its check: {peak}");
        assert!(peak <= bound, "{name}, checked: {peak} over {bound}");
    }
}

#[test]
fn worst_payloads_stay_within_the_bound() {
    // A vector grows by doubling, so one element past a power of two is the worst length.
    for n in [1, 5, 9, 17, 33, 65, 129, 257, 513, 1_024] {
        for burn in [&[][..], &[7]] {
            check("burns", Kind::Tx, &burns(n, burn));
        }
        let many: Vec<Vec<u8>> = vec![SMALLEST.to_vec(); n];
        check("smallest transactions", Kind::Block, &block(&many));
    }
    let small = vec![SMALLEST.to_vec(); 2_049];
    check("2,049 smallest transactions", Kind::Block, &block(&small));
    let mut burning = vec![burns(513, &[7]); 154];
    check("a full block of burns", Kind::Block, &block(&burning));
    burning.truncate(150);
    burning.resize(2_049, SMALLEST.to_vec());
    check("burns, then small ones", Kind::Block, &block(&burning));

    let blocktxn = |n: usize| {
        let mut p = vec![1; 32];
        p.extend((n as u16).to_le_bytes());
        p.extend(SMALLEST.repeat(n));
        p
    };
    check("blocktxn", Kind::BlockTxn, &blocktxn(1));
    check("blocktxn", Kind::BlockTxn, &blocktxn(2_049));
    let compact = |full: usize, short: usize| {
        let mut p = block_header();
        p.extend([0; 8]);
        p.extend(((full + short) as u16).to_le_bytes());
        p.extend((full as u16).to_le_bytes());
        for i in 0..full {
            p.extend((i as u16).to_le_bytes());
            p.extend(SMALLEST);
        }
        for i in 0..short {
            p.extend([i as u8; 6]);
        }
        p
    };
    check("cmpctblock, full", Kind::CmpctBlock, &compact(2_049, 0));
    check("cmpctblock, short", Kind::CmpctBlock, &compact(1, 2_049));

    let ids = |prefix: &[u8], n: u16, suffix: &[u8]| {
        let mut p = prefix.to_vec();
        for i in 0..n {
            p.extend([i.to_le_bytes(); 16].concat());
        }
        p.extend(suffix);
        p
    };
    check("txinv", Kind::TxInv, &ids(&[0xe8, 3], 1_000, &[]));
    check("gettx", Kind::GetTx, &ids(&[100], 100, &[]));
    check("getblock", Kind::GetBlock, &ids(&[0, 16], 16, &[]));
    check("notfound", Kind::NotFound, &ids(&[1, 100], 100, &[]));
    let locator = ids(&[1, 0, 0, 0, 64], 64, &[0; 32]);
    check("getheaders", Kind::GetHeaders, &locator);
    let mut indexes = vec![1; 32];
    indexes.extend(4_095u16.to_le_bytes());
    indexes.extend((0..4_095u16).flat_map(u16::to_le_bytes));
    check("getblocktxn", Kind::GetBlockTxn, &indexes);
    let mut headers = vec![1, 0, 0, 0, 0xd0, 7];
    // `prev_hash` is what the hash function above returns for the block ID tag.
    headers.extend(block_header().repeat(2_000));
    check("headers", Kind::Headers, &headers);
    let mut addr = 513u16.to_le_bytes().to_vec();
    addr.extend(
        [&[0; 16][..], &[1, 4, 1, 2, 3, 4, 5, 6]]
            .concat()
            .repeat(513),
    );
    check("addr", Kind::Addr, &addr);
}

/// The same bound for payloads that are refused only after most of them has been read.
#[test]
fn refused_payloads_stay_within_the_bound() {
    let mut cut = burns(513, &[7]);
    cut.truncate(cut.len() - 7_891);
    // A coinbase may not have burns, which shows only once all of them have been read.
    let mut coinbase = vec![0; 10];
    compact_size(&mut coinbase, 513);
    coinbase.extend([1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 7].repeat(513));
    // More transactions than a list may have, one past a power of two.
    let mut answer = [1; 32].to_vec();
    answer.extend(32_769u16.to_le_bytes());
    answer.extend(SMALLEST.repeat(32_769));
    let mut compact = block_header();
    compact.extend([0; 8]);
    compact.extend([16_385u16.to_le_bytes(), 16_385u16.to_le_bytes()].concat());
    compact.extend([&[0; 2][..], &SMALLEST].concat().repeat(16_385));
    for (kind, payload) in [
        (Kind::BlockTxn, answer),
        (Kind::CmpctBlock, compact),
        (Kind::Tx, cut.clone()),
        (Kind::Tx, coinbase.clone()),
        (Kind::Block, block(&[SMALLEST.to_vec(), cut])),
        (Kind::Block, block(&[coinbase])),
    ] {
        let (peak, ok) = peak(kind, &payload);
        let bound = decoded_bytes_bound(payload.len()) as u64;
        assert!(!ok);
        assert!(peak <= bound, "{kind:?}: {peak} over {bound}");
    }
}

/// Hand-worked: 1,024 + 40 × 100, and 1,024 + 6 × 2,097,152 + 1,048,576. The two lines cross at
/// 1,048,576 / 34 = 30,840.5 bytes.
#[test]
fn the_bound_itself() {
    assert_eq!(decoded_bytes_bound(0), 1_024);
    assert_eq!(decoded_bytes_bound(100), 5_024);
    assert_eq!(decoded_bytes_bound(30_840), 1_234_624);
    assert_eq!(decoded_bytes_bound(30_841), 1_234_646);
    assert_eq!(decoded_bytes_bound(2_097_152), 13_632_512);
}

/// The budgets of 20,000 addresses that have left (G29), each in a site and a group of its own,
/// which takes the most. As many again came before and are forgotten.
#[test]
fn remembered_addresses() {
    let (bytes, _ledger) = peak_memory(|| {
        let mut ledger = Ledger::default();
        for n in 0..40_001u32 {
            let [a, b, c, d] = n.to_be_bytes();
            let ip = [0x20 + a, b, c, d, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1].into();
            ledger.connect(ip, Duration::ZERO);
            ledger.disconnect(ip, Duration::ZERO);
        }
        ledger
    });
    println!("{:.1} MiB", bytes as f64 / f64::from(1 << 20));
    assert!(bytes <= 15 << 20, "{bytes}");
}

/// What the relay of payments remembers for 123 peers that all announce as many as they can (C15),
/// while as many are waiting to be announced to them (C17). IDs in ascending order leave the most
/// empty space in the tree, and a peer can choose them.
#[test]
fn lists_of_the_relay() {
    let id = |n: u64| {
        let mut id = [0; 32];
        id[..8].copy_from_slice(&n.to_be_bytes());
        id
    };
    let now = Now {
        unix: 0,
        mono: Duration::from_secs(1_000),
    };
    let pool = Pool::new(MEMORY);
    let (held, _relay) = peak_memory(|| {
        let mut relay = Relay::new(hash, [1; 32], now);
        relay.set_ready(true, &pool, now);
        for n in 0..123u64 {
            let new = NewPeer {
                id: PeerId(n),
                outbound: n < 11,
                ip: IpAddr::V4(Ipv4Addr::new(20, n as u8, 0, 1)),
                takes: true,
                gives: true,
                is_temporary: false,
                budgets: Arc::new(Mutex::new(Budgets::new(now.mono))),
            };
            relay.connected(new, now);
        }
        let mut next = 0;
        for n in 0..123 {
            for _ in 0..=MAX_KNOWN / MAX_OFFERS {
                let ids: Vec<_> = (next..next + MAX_OFFERS as u64).map(id).collect();
                next += MAX_OFFERS as u64;
                relay.announced(PeerId(n), &ids, &pool, now);
            }
        }
        (next..next + MAX_KNOWN as u64).for_each(|n| relay.accepted(&id(n), &id(n)));
        relay
    });
    println!("{held} bytes");
    assert!(held < 66 << 20, "{held}");
}

#[test]
fn a_false_count_costs_nothing() {
    let mut block = block_header();
    compact_size(&mut block, 4_096);
    let mut compact = block_header();
    compact.extend([0; 8]);
    compact.extend([0, 16, 0, 16]);
    let mut blocktxn = vec![0; 32];
    blocktxn.extend(4_095u16.to_le_bytes());
    // A count that the payload could hold as bytes, but not as IDs.
    let mut txinv = vec![0; 102];
    txinv[..2].copy_from_slice(&1_000u16.to_le_bytes());
    let cases: [(Kind, &[u8]); 10] = [
        (Kind::TxInv, &txinv),
        (Kind::TxInv, &[0xff, 0xff]),
        (Kind::GetTx, &[0xff]),
        (Kind::GetHeaders, &[1, 0, 0, 0, 0xff]),
        (Kind::Headers, &[1, 0, 0, 0, 0xff, 0xff]),
        (Kind::Addr, &[0xe8, 3]),
        (Kind::NotFound, &[0, 0xff]),
        (Kind::Block, &block),
        (Kind::CmpctBlock, &compact),
        (Kind::BlockTxn, &blocktxn),
    ];
    for (kind, payload) in cases {
        let (peak, ok) = peak(kind, payload);
        assert!(!ok, "{kind:?}");
        assert!(peak <= 64, "{kind:?} reserved {peak} bytes");
    }
}
