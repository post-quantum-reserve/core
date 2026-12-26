//! The first inputs of a fuzzer: every byte string of the consensus vectors, which come from the
//! Lean specification, every example frame, which a script writes from `docs/p2p-wire.md`, and
//! messages on both sides of each limit.

use crate::check::sha3;
use crate::input::{Input, Object, Target};
use node::p2p::frame::HEADER_BYTES;
use node::p2p::message::Kind;

#[allow(dead_code)]
#[path = "../../core-types/tests/support/mod.rs"]
mod support;
use support::Json;

const FRAMES: &str = include_str!("../../node/tests/fixtures/p2p_frames.txt");

fn object(name: &str) -> Object {
    let mut all = Object::PARTS.to_vec();
    all.extend([Object::Transaction, Object::Block]);
    all.into_iter()
        .find(|o| o.name() == name)
        .unwrap_or_else(|| panic!("no object {name}"))
}

/// Every seed as an object.
pub fn objects() -> Vec<Input> {
    let vectors = Json::vectors();
    let mut out = Vec::new();
    for table in ["valid", "boundary"] {
        for row in vectors.get(table).arr() {
            out.push(Input {
                object: object(row.get("kind").str()),
                bytes: row.get("bytes").bytes(),
            });
        }
    }
    for row in vectors.get("compact_size").arr() {
        out.push(Input {
            object: Object::CompactSize,
            bytes: row.get("bytes").bytes(),
        });
    }
    for row in vectors.get("blocks").arr() {
        out.push(Input {
            object: Object::Block,
            bytes: row.get("block").bytes(),
        });
    }
    // Lean exports no coinbase at height 1 with an output.
    let first = [&[0, 1][..], &[0; 8], &[1, 0, 1], &[0; 7], &[0xaa; 32]].concat();
    out.push(Input {
        object: Object::Transaction,
        bytes: [&first[..], &[0]].concat(),
    });
    out.push(Input {
        object: Object::BaseTx,
        bytes: first,
    });
    // The example frames hold only coinbases, so blocks and transactions also go into messages.
    for i in 0..out.len() {
        let kind = match out[i].object {
            Object::Block => Kind::Block,
            Object::Transaction => Kind::Tx,
            _ => continue,
        };
        let bytes = out[i].bytes.clone();
        out.push(Input {
            object: Object::Message(kind),
            bytes,
        });
    }
    for line in FRAMES.lines() {
        let (_, hex) = line.split_once(' ').expect("a name and a frame");
        let frame = unhex(hex);
        let kind = Kind::from_code(u16::from_le_bytes([frame[4], frame[5]]));
        out.push(Input {
            object: Object::Message(kind.expect("a known type")),
            bytes: frame[HEADER_BYTES..].to_vec(),
        });
    }
    out.extend(
        messages_at_the_limits()
            .into_iter()
            .map(|(kind, bytes)| Input {
                object: Object::Message(kind),
                bytes,
            }),
    );
    out
}

/// A header with the largest target, and roots that fit no block.
fn header() -> Vec<u8> {
    let mut out = vec![0; 128];
    out.extend(1_800_000_000u64.to_le_bytes());
    out.extend([0, 0, 0x10, 0x20, 1, 0, 0, 0]);
    out
}

/// Messages on both sides of the limits in `docs/p2p-wire.md`, which the example frames do not
/// reach. The Python decoder says which ones are valid.
fn messages_at_the_limits() -> Vec<(Kind, Vec<u8>)> {
    /// The smallest transaction: a coinbase at height 1 without a tag or outputs.
    const COINBASE: [u8; 12] = [0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let u16s = |values: &[usize]| -> Vec<u8> {
        let bytes = values.iter().map(|v| (*v as u16).to_le_bytes());
        bytes.flatten().collect()
    };
    let ids = |n: usize| -> Vec<u8> {
        (0..n)
            .flat_map(|i| [&u16s(&[i])[..], &[0xb1; 30]].concat())
            .collect()
    };
    let mut out = Vec::new();

    for agent in [
        vec![0x20, 0x7e],
        vec![0x1f],
        vec![0x7f],
        vec![b'a'; 64],
        vec![b'a'; 65],
    ] {
        let fields = [vec![1, 0, 1, 0], vec![0; 57], vec![agent.len() as u8]];
        out.push((Kind::Hello, [fields.concat(), agent].concat()));
    }
    for length in [64, 65] {
        out.push((Kind::Feature, vec![1; 2 + length]));
    }

    // Lists of IDs: the longest, one more, and one with an ID twice.
    let twice = ids(1).repeat(2);
    let lists = [
        (Kind::GetHeaders, vec![1, 0, 0, 0], 64, vec![0; 32]),
        (Kind::GetBlock, vec![0], 16, vec![]),
        (Kind::GetTx, vec![], 100, vec![]),
        (Kind::NotFound, vec![0], 100, vec![]),
        (Kind::NotFound, vec![1], 100, vec![]),
        (Kind::TxInv, vec![], 1_000, vec![]),
    ];
    for (kind, before, most, after) in lists {
        for (n, list) in [
            (most, ids(most)),
            (most + 1, ids(most + 1)),
            (2, twice.clone()),
        ] {
            let count = match kind {
                Kind::TxInv => u16s(&[n]),
                _ => vec![n as u8],
            };
            out.push((kind, [&before[..], &count, &list, &after].concat()));
        }
    }

    // Addresses: network, length of the address, number of entries.
    for (net, length, n) in [
        (1, 4, 1_000),
        (1, 4, 1_001),
        (1, 16, 1),
        (2, 4, 1),
        (3, 0, 1),
        (3, 32, 1),
        (3, 33, 1),
    ] {
        let entry = [vec![0; 16], vec![net, length], vec![7; length as usize + 2]].concat();
        out.push((Kind::Addr, [u16s(&[n]), entry.repeat(n)].concat()));
    }
    let nine = [vec![0; 4], u16s(&[9]), header().repeat(9)].concat();
    out.push((Kind::Headers, nine));
    // Two headers that follow each other, then one that does not.
    let first = header();
    let mut second = header();
    second[32..64].copy_from_slice(&sha3(6, &first));
    let three = [vec![1, 0, 0, 0], u16s(&[3]), first, second, header()].concat();
    out.push((Kind::Headers, three));
    out.push((Kind::GetHeaders, [&[0, 0, 0, 0, 1][..], &[0; 64]].concat()));

    // Compact blocks: number of transactions, and the places of those sent in full.
    for (n, places) in [
        (3, &[0, 2][..]),
        (3, &[1, 2]),
        (3, &[0, 3]),
        (3, &[0, 0]),
        (3, &[]),
        (1, &[0, 1]),
        (4_096, &[0, 4_095]),
        (4_097, &[0]),
    ] {
        let mut data = [header(), vec![0; 8], u16s(&[n, places.len()])].concat();
        for place in places {
            data.extend(u16s(&[*place]));
            data.extend(COINBASE);
        }
        data.extend(vec![5; 6 * n.saturating_sub(places.len())]);
        out.push((Kind::CmpctBlock, data));
    }
    for places in [
        vec![],
        vec![4_095],
        vec![4_096],
        vec![1, 1],
        (0..4_095).collect(),
        (0..4_096).collect(),
    ] {
        let data = [vec![0; 32], u16s(&[places.len()]), u16s(&places)].concat();
        out.push((Kind::GetBlockTxn, data));
    }
    for n in [0, 4_095, 4_096] {
        let data = [vec![0; 32], u16s(&[n]), COINBASE.repeat(n)].concat();
        out.push((Kind::BlockTxn, data));
    }
    out
}

/// Blocks of the largest length and one more, then of the largest weight and one more. They hold
/// one spend with 264 signatures and coinbases that fill the rest, written out from wave 2 §§2.1,
/// 4.1 and 4.2. They are no seeds, because at 2 MiB each they would slow the fuzzer down.
pub fn blocks_at_the_limits() -> [Vec<u8>; 4] {
    const LIMIT: usize = 2_097_152;
    const INPUTS: usize = 264;
    let burn = [&[1][..], &[0; 9]].concat();
    let spendable = [&[0, 1][..], &[0; 7], &[0xaa; 32]].concat();

    let block = |outputs: &[u8], length: usize| {
        let mut txs = vec![1, 1, 0, 0, 0];
        txs.extend([0; 8]);
        let inputs = [0xfd, INPUTS as u8, (INPUTS >> 8) as u8];
        txs.extend(inputs);
        txs.extend([0x11; 40 * INPUTS]);
        txs.push(2);
        txs.extend(outputs);
        txs.extend(inputs);
        for _ in 0..INPUTS {
            txs.extend([0, 1]);
            txs.extend([0x22; 32]);
            txs.extend([0x33; 7_856]);
        }
        let mut count = 1;
        // The header and a transaction count of one byte. A coinbase without outputs takes 12
        // bytes and its tag, so no coinbase may leave less than 12.
        let mut rest = length - 144 - 1 - txs.len();
        while rest > 0 {
            let size = if rest <= 112 { rest } else { 100 };
            txs.extend([&[0, 1][..], &[0; 7], &[size as u8 - 12]].concat());
            txs.extend(vec![0x44; size - 12]);
            txs.extend([0, 0]);
            count += 1;
            rest -= size;
        }
        let mut out = header();
        out.push(count);
        out.extend(txs);
        out
    };
    let burns = burn.repeat(2);
    let spendables = spendable.repeat(2);
    [
        block(&burns, LIMIT),
        block(&burns, LIMIT + 1),
        block(&spendables, LIMIT - 2 * 471),
        block(&spendables, LIMIT + 1 - 2 * 471),
    ]
}

/// The seeds of one target.
pub fn inputs(target: Target) -> Vec<Vec<u8>> {
    let written = objects().into_iter().map(|input| input.write());
    let mut out: Vec<_> = written
        .filter(|(t, _)| *t == target)
        .map(|(_, data)| data)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Whole list elements as they stand in an input. To grow a list the fuzzer must insert a valid
/// element and raise the count in one step, which it hardly ever does byte by byte.
pub fn dictionary() -> Vec<Vec<u8>> {
    let short = |object, bytes: Vec<u8>| Input { object, bytes }.write().1;
    let spendable = [&[0, 1][..], &[0; 7], &[0xaa; 32]].concat();
    let burn = [&[1][..], &[0; 9]].concat();
    let input = [&[0x11; 32][..], &[0; 8]].concat();
    let witness = [&[0, 1][..], &[0x22; 32], &[0x33; 7_856]].concat();
    let coinbase = [&[0, 1][..], &[0; 10]].concat();
    [spendable, burn, input, witness, coinbase]
        .into_iter()
        .map(|bytes| short(Object::Transaction, bytes))
        .collect()
}

fn unhex(text: &str) -> Vec<u8> {
    let digit = |b: u8| (b as char).to_digit(16).expect("a hexadecimal digit") as u8;
    text.as_bytes()
        .chunks_exact(2)
        .map(|pair| digit(pair[0]) << 4 | digit(pair[1]))
        .collect()
}
