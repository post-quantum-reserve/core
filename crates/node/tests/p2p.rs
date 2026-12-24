//! The peer-to-peer messages against `docs/p2p-wire.md`: its tables and example bytes, frames
//! written by a separate Python script, every limit at its edge, and damaged input.

use core_types::codec::*;
use core_types::Hash32;
use node::p2p::frame::{self, deadline, FrameHeader, HEADER_BYTES as FRAME_HEADER};
use node::p2p::handshake::{Agreed, Handshake, Side, Step, MAX_FEATURES};
use node::p2p::message::*;
use node::p2p::session::{CannotSend, Received, Session, PUSH_GRACE};
use node::p2p::Violation;
use sha3::{Digest, Sha3_256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

const DOCUMENT: &str = include_str!("../../../docs/p2p-wire.md");
const FRAMES: &str = include_str!("fixtures/p2p_frames.txt");
const GENESIS: &str = "1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3";

const T0: Duration = Duration::ZERO;

fn hash(tag: u8, data: &[u8]) -> Hash32 {
    Sha3_256::new()
        .chain_update([tag])
        .chain_update(data)
        .finalize()
        .into()
}

fn unhex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    digits
        .chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

fn genesis() -> Hash32 {
    unhex(GENESIS).try_into().unwrap()
}

fn magic() -> [u8; 4] {
    frame::magic(&genesis())
}

/// A frame with a right checksum around any payload.
fn raw_frame(code: u16, payload: &[u8]) -> Vec<u8> {
    let mut head = code.to_le_bytes().to_vec();
    head.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    let sum = node::crc32c::crc32c(&[&head, payload]);
    [&magic()[..], &head, &sum.to_le_bytes(), payload].concat()
}

fn header_of(bytes: &[u8]) -> FrameHeader {
    FrameHeader::parse(bytes.first_chunk().unwrap(), magic()).unwrap()
}

/// The header of a frame of this type that claims this length.
fn claim(kind: Kind, length: usize) -> FrameHeader {
    let mut bytes = raw_frame(kind.code(), &[]);
    bytes[6..10].copy_from_slice(&(length as u32).to_le_bytes());
    header_of(&bytes)
}

fn open(bytes: &[u8]) -> Result<Message, Violation> {
    let header = header_of(bytes);
    let payload = &bytes[FRAME_HEADER..];
    header.verify(payload)?;
    Ok(Message::decode(header.kind().unwrap(), payload, &hash)?)
}

fn decode(kind: Kind, payload: &[u8]) -> Result<Message, Malformed> {
    Message::decode(kind, payload, &hash)
}

fn id(n: u16) -> Hash32 {
    let mut out = [0xee; 32];
    out[..2].copy_from_slice(&n.to_le_bytes());
    out
}

fn ids(n: usize) -> Vec<Hash32> {
    (0..n).map(|i| id(i as u16)).collect()
}

fn header(nonce: Hash32, prev_hash: Hash32) -> BlockHeader {
    BlockHeader {
        nonce,
        prev_hash,
        tx_merkle_root: [0xa1; 32],
        witness_commitment_root: [0xa2; 32],
        timestamp: Timestamp::new(1_800_000_000).unwrap(),
        n_bits: NBits::new(0x2010_0000).unwrap(),
    }
}

/// `n` headers that follow each other, the first one after `prev`.
fn chain(n: usize, mut prev: Hash32) -> Vec<BlockHeader> {
    (0..n)
        .map(|i| {
            let next = header(id(i as u16), prev);
            prev = block_id(&hash, &next);
            next
        })
        .collect()
}

fn coinbase(height: u64, tag: &[u8]) -> Transaction {
    let base = Coinbase::new(
        height,
        BoundedVec::new(tag.to_vec()).unwrap(),
        BoundedVec::new(vec![]).unwrap(),
    );
    Transaction::new(
        BaseTx::Coinbase(base.unwrap()),
        BoundedVec::new(vec![]).unwrap(),
    )
    .unwrap()
}

fn block(txs: Vec<Transaction>) -> Block {
    Block {
        header: header([1; 32], genesis()),
        txs: BoundedVec::new(txs).unwrap(),
    }
}

fn compact(tx_count: usize, full: &[u16]) -> CmpctBlock {
    CmpctBlock {
        header: header([1; 32], genesis()),
        nonce: 77,
        full: full.iter().map(|&i| (i, coinbase(5, b""))).collect(),
        short_ids: vec![[7; 6]; tx_count - full.len()],
    }
}

fn hello() -> Hello {
    Hello {
        max_version: 1,
        min_version: 1,
        genesis_id: genesis(),
        services: FULL_HISTORY | RECENT_BLOCKS,
        nonce: 0x1122_3344_5566_7788,
        height: 0,
        flags: WANTS_TRANSACTIONS,
        agent: "/pqr:0.1/".into(),
    }
}

// ------------------------------------------------------------ the document

#[test]
fn the_message_table_is_the_one_in_the_document() {
    let number = |s: &str| -> usize {
        let digits = s.split_whitespace().next().unwrap().replace(',', "");
        digits.parse().unwrap()
    };
    let mut rows = 0;
    for line in DOCUMENT.lines().filter(|l| l.starts_with("| `0x")) {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let code = u16::from_str_radix(&cells[1].trim_matches('`')[2..], 16).unwrap();
        let kind = Kind::from_code(code).unwrap_or_else(|| panic!("no kind for {line}"));
        let name = format!("{kind:?}").to_lowercase();
        assert_eq!(format!("`{name}`"), cells[2]);
        assert_eq!(kind.code(), code);
        assert_eq!(kind.max_payload(), number(cells[4]), "{name}");
        if kind == Kind::Headers {
            let short = cells[4].split_once("as an answer, ").unwrap().1;
            assert_eq!(MAX_ANNOUNCEMENT_BYTES, number(short));
        }
        rows += 1;
    }
    assert_eq!((rows, Kind::ALL.len()), (20, 20));
    assert_eq!(Kind::from_code(0), None);
    assert_eq!(Kind::from_code(0x8000), None);
}

#[test]
fn the_example_frames_of_the_document() {
    let examples: Vec<Vec<u8>> = DOCUMENT
        .split("```text\n")
        .skip(1)
        .map(|rest| rest.split("```").next().unwrap())
        .filter(|text| text.starts_with("1ce1c356"))
        .map(unhex)
        .collect();
    let want = [
        Message::Ping(0x0807_0605_0403_0201),
        Message::Ready,
        Message::Hello(hello()),
        Message::GetHeaders(GetHeaders {
            request_id: 1,
            locator: vec![genesis()],
            stop_id: [0; 32],
        }),
    ];
    assert_eq!(examples.len(), want.len());
    for (bytes, message) in examples.iter().zip(want) {
        assert_eq!(open(bytes).as_ref(), Ok(&message));
        assert_eq!(&frame::encode(&message, magic()).unwrap(), bytes);
    }
}

#[test]
fn the_example_short_id_of_the_document() {
    let coinbase = "4528fd00b40545848e92ca7a9e9ae482239cce618b6d5f878f2865643c7ce0db";
    let wtxid = unhex(coinbase).try_into().unwrap();
    let got = short_id(&hash, &genesis(), 1, &wtxid);
    assert_eq!(got.to_vec(), unhex("60e585b45cd0"));
    assert!(DOCUMENT.contains("`wtxid`: `60e585b45cd0`"));
}

/// Hand-worked: a full block takes 30 + 64 s, as the document says, and 16,384 bytes half a
/// second.
#[test]
fn deadlines() {
    assert_eq!(deadline(0), Duration::from_secs(30));
    assert_eq!(deadline(2_097_152), Duration::from_secs(94));
    assert_eq!(deadline(16_384), Duration::from_millis(30_500));
    assert_eq!(deadline(16 * 2_097_152), Duration::from_secs(1_054));
    assert!(deadline(u64::MAX) > Duration::from_secs(1 << 48));
}

// ------------------------------------------------- frames of the Python script

/// The messages that `fixtures/p2p_frames.py` encodes, in its order.
fn fixture_messages() -> Vec<(&'static str, Message)> {
    let (id1, id2) = ([0xb1; 32], [0xb2; 32]);
    let h1 = header([1; 32], genesis());
    let h2 = header([2; 32], block_id(&hash, &h1));
    let (tx1, tx2) = (coinbase(5, b"ab"), coinbase(6, b""));
    let hello = Hello {
        max_version: 7,
        height: 1234,
        agent: "/x:1/".into(),
        ..hello()
    };
    let addrs = vec![
        AddrEntry {
            last_seen: 1_700_000_001,
            services: 1,
            ip: "192.0.2.7".parse().unwrap(),
            port: 8333,
        },
        AddrEntry {
            last_seen: 1_700_000_002,
            services: 2,
            ip: "2001:db8::9".parse().unwrap(),
            port: 65535,
        },
    ];
    let headers = |request_id, headers: &[&BlockHeader]| {
        Message::Headers(Headers {
            request_id,
            headers: headers.iter().map(|h| (*h).clone()).collect(),
        })
    };
    vec![
        ("hello", Message::Hello(hello.clone())),
        ("hello-longer", Message::Hello(hello)),
        (
            "feature",
            Message::Feature(Feature {
                id: 0x0102,
                data: vec![9, 8, 7],
            }),
        ),
        ("ready", Message::Ready),
        ("ping", Message::Ping(0x0807_0605_0403_0201)),
        ("pong", Message::Pong(0x0807_0605_0403_0201)),
        ("getaddr", Message::GetAddr),
        ("addr", Message::Addr(addrs.clone())),
        ("addr-unknown-net", Message::Addr(addrs)),
        (
            "getheaders",
            Message::GetHeaders(GetHeaders {
                request_id: 0x0a0b_0c0d,
                locator: vec![id1, genesis()],
                stop_id: id2,
            }),
        ),
        ("headers-answer", headers(0x0a0b_0c0d, &[&h1, &h2])),
        ("headers-empty", headers(0x0a0b_0c0d, &[])),
        ("headers-announcement", headers(0, &[&h1])),
        (
            "getblock-full",
            Message::GetBlock(GetBlock::Full(vec![id1, id2])),
        ),
        (
            "getblock-compact",
            Message::GetBlock(GetBlock::Compact(id1)),
        ),
        (
            "block",
            Message::Block(block(vec![tx1.clone(), tx2.clone()])),
        ),
        (
            "cmpctblock",
            Message::CmpctBlock(CmpctBlock {
                header: h1,
                nonce: 77,
                full: vec![(0, tx1.clone()), (2, tx2.clone())],
                short_ids: vec![[1, 2, 3, 4, 5, 6], [11, 12, 13, 14, 15, 16]],
            }),
        ),
        (
            "getblocktxn",
            Message::GetBlockTxn(GetBlockTxn {
                block_id: id1,
                indexes: vec![1, 0x0203],
            }),
        ),
        (
            "blocktxn",
            Message::BlockTxn(BlockTxn {
                block_id: id1,
                txs: vec![tx2, tx1.clone()],
            }),
        ),
        ("setrelay-on", Message::SetRelay(true)),
        ("setrelay-off", Message::SetRelay(false)),
        ("txinv", Message::TxInv(vec![id2, id1])),
        ("gettx", Message::GetTx(vec![id2])),
        ("tx", Message::Tx(tx1)),
        ("feefilter", Message::FeeFilter(12_345)),
        (
            "notfound-blocks",
            Message::NotFound(NotFound::Blocks(vec![id1, id2])),
        ),
        (
            "notfound-transactions",
            Message::NotFound(NotFound::Transactions(vec![id1])),
        ),
        (
            "notfound-blocktxn",
            Message::NotFound(NotFound::BlockTxn(id2)),
        ),
    ]
}

/// Frames that a decoder reads but this version never writes in that form.
fn is_read_only(name: &str) -> bool {
    matches!(name, "hello-longer" | "addr-unknown-net")
}

#[test]
fn frames_written_by_the_python_script() {
    let want = fixture_messages();
    assert_eq!(FRAMES.lines().count(), want.len());
    for (line, (name, message)) in FRAMES.lines().zip(&want) {
        let (got_name, hex) = line.split_once(' ').unwrap();
        assert_eq!(got_name, *name);
        let bytes = unhex(hex);
        assert_eq!(open(&bytes).as_ref(), Ok(message), "{name}");
        if !is_read_only(name) {
            assert_eq!(frame::encode(message, magic()).unwrap(), bytes, "{name}");
        }
    }
    for kind in Kind::ALL {
        assert!(want.iter().any(|(_, m)| m.kind() == *kind), "{kind:?}");
    }
}

// ---------------------------------------------------------------- frames

#[test]
fn a_frame_with_any_changed_byte_is_refused() {
    let good = frame::encode(&Message::Ping(5), magic()).unwrap();
    for at in 0..good.len() {
        let mut bad = good.clone();
        bad[at] ^= 0x10;
        match FrameHeader::parse(bad.first_chunk().unwrap(), magic()) {
            Err(e) => assert_eq!((e, at < 4), (Violation::WrongMagic, true)),
            Ok(h) => {
                assert!(at >= 4);
                assert_eq!(h.verify(&bad[FRAME_HEADER..]), Err(Violation::Checksum));
            }
        }
    }
    let header = header_of(&good);
    assert_eq!(header.verify(&good[FRAME_HEADER..]), Ok(()));
    assert_eq!(
        header.verify(&good[FRAME_HEADER..good.len() - 1]),
        Err(Violation::Checksum)
    );
}

// --------------------------------------------------- each limit at its edge

/// The message encodes, and decodes to itself.
fn accepted(message: Message) {
    let payload = message.encode_payload().unwrap();
    assert_eq!(decode(message.kind(), &payload), Ok(message));
}

fn refused(message: Message, error: Malformed) {
    assert_eq!(message.encode_payload(), Err(error), "{message:?}");
}

#[test]
fn list_lengths() {
    type List = (fn(Vec<Hash32>) -> Message, usize);
    let lists: [List; 6] = [
        (
            |locator| {
                Message::GetHeaders(GetHeaders {
                    request_id: 1,
                    locator,
                    stop_id: [0; 32],
                })
            },
            64,
        ),
        (|v| Message::GetBlock(GetBlock::Full(v)), 16),
        (Message::TxInv, 1_000),
        (Message::GetTx, 100),
        (|v| Message::NotFound(NotFound::Blocks(v)), 100),
        (|v| Message::NotFound(NotFound::Transactions(v)), 100),
    ];
    for (make, max) in lists {
        accepted(make(ids(1)));
        accepted(make(ids(max)));
        refused(make(ids(0)), Malformed::Count);
        refused(make(ids(max + 1)), Malformed::Count);
        // The first and the last ID are the same.
        let mut twice = ids(max);
        twice[max - 1] = twice[0];
        refused(make(twice), Malformed::DuplicateId);
    }
}

/// The same edges for bytes that this node would never write.
#[test]
fn list_lengths_on_the_wire() {
    let list = |prefix: &[u8], n: usize, suffix: &[u8]| [prefix, &ids(n).concat(), suffix].concat();
    let count = |r: Result<Message, Malformed>| assert_eq!(r, Err(Malformed::Count));
    let twice = |r: Result<Message, Malformed>| assert_eq!(r, Err(Malformed::DuplicateId));
    count(decode(Kind::TxInv, &list(&[0, 0], 0, &[])));
    count(decode(Kind::GetTx, &list(&[0], 0, &[])));
    count(decode(Kind::GetBlock, &list(&[0, 0], 0, &[])));
    count(decode(Kind::GetBlock, &list(&[1, 0], 0, &[])));
    count(decode(Kind::GetBlock, &list(&[1, 2], 2, &[])));
    count(decode(Kind::NotFound, &list(&[0, 0], 0, &[])));
    count(decode(Kind::NotFound, &list(&[2, 0], 0, &[])));
    count(decode(Kind::NotFound, &list(&[2, 2], 2, &[])));
    count(decode(
        Kind::GetHeaders,
        &list(&[1, 0, 0, 0, 0], 0, &[0; 32]),
    ));
    let same = [[3; 32], [3; 32]].concat();
    twice(decode(Kind::TxInv, &[&[2, 0], &same[..]].concat()));
    twice(decode(Kind::GetTx, &[&[2], &same[..]].concat()));
    twice(decode(Kind::GetBlock, &[&[0, 2], &same[..]].concat()));
    twice(decode(Kind::NotFound, &[&[1, 2], &same[..]].concat()));
    let long = list(&[1, 0, 0, 0, 65], 65, &[0; 32]);
    assert_eq!(decode(Kind::GetHeaders, &long), Err(Malformed::TooLong));
}

#[test]
fn field_values() {
    let value = |kind, payload: &[u8]| assert_eq!(decode(kind, payload), Err(Malformed::Value));
    value(Kind::SetRelay, &[2]);
    value(Kind::GetBlock, &[&[2, 1], &[0; 32][..]].concat());
    value(Kind::NotFound, &[&[3, 1], &[0; 32][..]].concat());
    refused(
        Message::GetHeaders(GetHeaders {
            request_id: 0,
            locator: ids(1),
            stop_id: [0; 32],
        }),
        Malformed::Value,
    );
}

#[test]
fn hello_fields() {
    let with = |change: fn(&mut Hello)| {
        let mut h = hello();
        change(&mut h);
        Message::Hello(h)
    };
    accepted(with(|h| h.agent = String::new()));
    accepted(with(|h| h.agent = " ~".repeat(32)));
    accepted(with(|h| (h.services, h.flags) = (u64::MAX, u8::MAX)));
    accepted(with(|h| (h.min_version, h.max_version) = (3, 9)));
    refused(with(|h| h.agent = "a".repeat(65)), Malformed::Value);
    refused(with(|h| h.agent = "\u{1f}".into()), Malformed::Value);
    refused(with(|h| h.agent = "\u{7f}".into()), Malformed::Value);
    refused(with(|h| h.agent = "é".into()), Malformed::Value);
    refused(with(|h| h.min_version = 0), Malformed::Value);
    refused(with(|h| h.min_version = 2), Malformed::Value);

    // The agent length is byte 61, after 2 + 2 + 32 + 8 + 8 + 8 + 1.
    let payload = Message::Hello(hello()).encode_payload().unwrap();
    for (at, byte) in [(61, 65), (62, 0x1f), (62, 0x7f), (62, 0xff), (2, 0), (2, 2)] {
        let mut bad = payload.clone();
        bad[at] = byte;
        bad.resize(200, b'a');
        assert_eq!(decode(Kind::Hello, &bad), Err(Malformed::Value), "{at}");
    }
    // Later fields fill the message up to its limit.
    let mut long = payload.clone();
    long.resize(1_024, 0xff);
    assert_eq!(decode(Kind::Hello, &long), Ok(Message::Hello(hello())));
    long.push(0);
    assert_eq!(decode(Kind::Hello, &long), Err(Malformed::TooLong));
}

#[test]
fn feature_data() {
    let feature = |n| {
        Message::Feature(Feature {
            id: 1,
            data: vec![5; n],
        })
    };
    accepted(feature(0));
    accepted(feature(64));
    refused(feature(65), Malformed::TooLong);
}

#[test]
fn addresses() {
    let entry = AddrEntry {
        last_seen: 1,
        services: 0,
        ip: [2; 16].into(),
        port: 1,
    };
    accepted(Message::Addr(vec![]));
    accepted(Message::Addr(vec![entry; 1_000]));
    refused(Message::Addr(vec![entry; 1_001]), Malformed::Count);

    let raw = |net: u8, length: usize| {
        let mut p = vec![1, 0];
        p.extend_from_slice(&[0; 16]);
        p.extend_from_slice(&[net, length as u8]);
        p.extend(std::iter::repeat_n(9, length + 2));
        decode(Kind::Addr, &p)
    };
    let skipped = Ok(Message::Addr(vec![]));
    for (net, length) in [(1, 3), (1, 5), (1, 16), (2, 4), (2, 15), (2, 17)] {
        assert_eq!(raw(net, length), Err(Malformed::Value), "{net} {length}");
    }
    assert_eq!(raw(3, 0), Err(Malformed::Value));
    assert_eq!(raw(0, 1), skipped);
    assert_eq!(raw(3, 32), skipped);
    assert_eq!(raw(3, 33), Err(Malformed::Value));
    // Skipped entries count too.
    let mut many = 1_001u16.to_le_bytes().to_vec();
    many.extend([&[0; 16][..], &[3, 1, 0, 0, 0]].concat().repeat(1_001));
    assert_eq!(decode(Kind::Addr, &many), Err(Malformed::Count));
}

#[test]
fn header_counts_and_links() {
    let message = |request_id, headers| {
        Message::Headers(Headers {
            request_id,
            headers,
        })
    };
    let long = chain(2_001, genesis());
    accepted(message(1, vec![]));
    accepted(message(u32::MAX, long[..2_000].to_vec()));
    refused(message(1, long.clone()), Malformed::Count);
    refused(message(0, vec![]), Malformed::Count);
    accepted(message(0, long[..8].to_vec()));
    refused(message(0, long[..9].to_vec()), Malformed::Count);

    // The last header does not follow the one before it.
    let mut broken = long[..5].to_vec();
    broken[4].prev_hash[0] ^= 1;
    let payload = message(1, broken).encode_payload().unwrap();
    assert_eq!(decode(Kind::Headers, &payload), Err(Malformed::Unlinked));
}

#[test]
fn compact_block_shape() {
    let accepted = |c| accepted(Message::CmpctBlock(c));
    let refused = |c, e| refused(Message::CmpctBlock(c), e);
    accepted(compact(1, &[0]));
    accepted(compact(3, &[0, 1, 2]));
    accepted(compact(4_096, &[0, 4_095]));
    refused(compact(4_097, &[0]), Malformed::Count);
    refused(compact(2, &[]), Malformed::Count);
    refused(compact(2, &[1]), Malformed::Index);
    refused(compact(4, &[0, 2, 2]), Malformed::Index);
    refused(compact(4, &[0, 3, 2]), Malformed::Index);
    refused(compact(4, &[0, 4]), Malformed::Index);

    // More full transactions than transactions: tx_count is at byte 152, full_count at 154.
    let mut payload = Message::CmpctBlock(compact(2, &[0, 1]))
        .encode_payload()
        .unwrap();
    payload[152] = 1;
    assert_eq!(decode(Kind::CmpctBlock, &payload), Err(Malformed::Count));
}

#[test]
fn block_transaction_lists() {
    let ask = |indexes| {
        Message::GetBlockTxn(GetBlockTxn {
            block_id: [1; 32],
            indexes,
        })
    };
    accepted(ask(vec![0]));
    accepted(ask((1..4_096).collect()));
    refused(ask(vec![]), Malformed::Count);
    refused(ask((0..4_096).collect()), Malformed::Count);
    refused(ask(vec![4_096]), Malformed::Index);
    refused(ask(vec![3, 3]), Malformed::Index);
    refused(ask(vec![3, 2]), Malformed::Index);

    let answer = |n| {
        Message::BlockTxn(BlockTxn {
            block_id: [1; 32],
            txs: vec![coinbase(5, b""); n],
        })
    };
    accepted(answer(1));
    accepted(answer(4_095));
    refused(answer(0), Malformed::Count);
    refused(answer(4_096), Malformed::Count);
    assert_eq!(
        decode(Kind::BlockTxn, &[0; 34]),
        Err(Malformed::Count),
        "an empty list on the wire"
    );
}

/// `n` inputs and one output with 41 bytes: 1 + 4 + 8 + 1 + 40 n + 42 + 1 + 7,890 n bytes, so 33
/// inputs take 261,747 and 34 take 269,677.
#[test]
fn largest_transaction() {
    let spend = |n: usize| {
        let input = TxIn {
            prevout: OutPoint {
                txid: [1; 32],
                vout: 0,
            },
            min_input_age_blocks: 0,
        };
        let output = TxOut::Spendable(Spendable {
            amount: Amount::new(1).unwrap(),
            locking_digest: [2; 32],
        });
        let witness = InputWitness {
            scheme: SchemeId::Sha2_128s,
            pubkey: [3; 32],
            signature: Box::new([4; SIGNATURE_BYTES]),
        };
        let base = BaseTx::Spend(Spend {
            min_spend_height: 0,
            inputs: BoundedVec::new(vec![input; n]).unwrap(),
            outputs: BoundedVec::new(vec![output]).unwrap(),
        });
        let witnesses = BoundedVec::new(vec![witness; n]).unwrap();
        Message::Tx(Transaction::new(base, witnesses).unwrap())
    };
    assert_eq!(spend(33).encode_payload().unwrap().len(), 261_747);
    accepted(spend(33));
    refused(spend(34), Malformed::TooLong);
}

/// Every payload of the script, cut short anywhere or with a byte added, is refused. The only
/// exceptions are the types whose length is free.
#[test]
fn cut_and_extended_payloads() {
    for line in FRAMES.lines() {
        let (name, hex) = line.split_once(' ').unwrap();
        let bytes = unhex(hex);
        let kind = header_of(&bytes).kind().unwrap();
        let payload = &bytes[FRAME_HEADER..];
        let mut longer = payload.to_vec();
        longer.push(0);
        let free = matches!(kind, Kind::Hello | Kind::Feature);
        assert_eq!(decode(kind, &longer).is_ok(), free, "{name}");
        for end in 0..payload.len() {
            let ok = decode(kind, &payload[..end]).is_ok();
            let shortest = match name {
                "feature" => 2,
                "hello-longer" => payload.len() - 7,
                _ => usize::MAX,
            };
            assert_eq!(ok, end >= shortest, "{name} cut to {end}");
        }
    }
}

/// Pseudorandom damage to every payload: the decoder never panics, and whatever it accepts it
/// writes back as the same bytes, so no message has two encodings.
#[test]
fn damaged_payloads_never_panic_and_have_one_encoding() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut decoded = 0;
    for line in FRAMES.lines() {
        let bytes = unhex(line.split_once(' ').unwrap().1);
        let own = header_of(&bytes).kind().unwrap();
        for round in 0..3_000 {
            let mut payload = bytes[FRAME_HEADER..].to_vec();
            for _ in 0..random() % 4 {
                let at = random() as usize % (payload.len() + 1);
                match random() % 4 {
                    0 => payload.insert(at, random() as u8),
                    1 => payload.truncate(at),
                    2 if at < payload.len() => payload[at] = [0, 1, 0xff][random() as usize % 3],
                    _ if at < payload.len() => payload[at] ^= 1 << (random() % 8),
                    _ => {}
                }
            }
            // Now and then as another type.
            let kind = match round % 5 {
                0 => Kind::ALL[random() as usize % Kind::ALL.len()],
                _ => own,
            };
            let Ok(message) = decode(kind, &payload) else {
                continue;
            };
            decoded += 1;
            let again = message.encode_payload().unwrap();
            match kind {
                // Later fields are dropped, and so are addresses of unknown networks.
                Kind::Hello => assert!(payload.starts_with(&again)),
                Kind::Addr => assert_eq!(decode(kind, &again), Ok(message)),
                _ => assert_eq!(again, payload, "{kind:?}"),
            }
        }
    }
    assert!(decoded > 10_000, "only {decoded} payloads decoded");
}

// ------------------------------------------------------------- handshake

/// Hands `message` over as a frame, as a transport would.
fn deliver(to: &mut Handshake, message: &Message) -> Result<Step, Violation> {
    let bytes = frame::encode(message, magic()).unwrap();
    to.check_frame(&header_of(&bytes))?;
    to.receive(open(&bytes)?, |nonce| nonce == 42)
}

fn sent(step: Step) -> Vec<Message> {
    match step {
        Step::Continue(messages) => messages,
        Step::Done(_) => panic!("done too early"),
    }
}

fn agreed(step: Step) -> Agreed {
    match step {
        Step::Done(agreed) => agreed,
        Step::Continue(_) => panic!("not done"),
    }
}

fn feature(id: u16) -> Message {
    Message::Feature(Feature { id, data: vec![] })
}

/// A side that has received the hello of its peer.
fn greeted(side: Side) -> Handshake {
    let (mut h, _) = Handshake::start(side, hello());
    deliver(&mut h, &Message::Hello(hello())).unwrap();
    h
}

#[test]
fn handshake_order() {
    let (local, other) = (
        hello(),
        Hello {
            height: 9,
            ..hello()
        },
    );
    let (mut a, first) = Handshake::start(Side::Opened, local.clone());
    let (mut b, silent) = Handshake::start(Side::Accepted, other.clone());
    assert_eq!(first, [Message::Hello(local.clone())]);
    assert_eq!(silent, []);
    let answer = sent(deliver(&mut b, &first[0]).unwrap());
    assert_eq!(answer, [Message::Hello(other.clone()), Message::Ready]);
    let last = sent(deliver(&mut a, &answer[0]).unwrap());
    assert_eq!(last, [Message::Ready]);
    let at_a = agreed(deliver(&mut a, &answer[1]).unwrap());
    let at_b = agreed(deliver(&mut b, &last[0]).unwrap());
    assert_eq!((at_a.version, at_a.peer), (1, other));
    assert_eq!((at_b.version, at_b.peer), (1, local));
}

#[test]
fn only_handshake_messages_before_ready() {
    for side in [Side::Opened, Side::Accepted] {
        for kind in Kind::ALL {
            let (fresh, _) = Handshake::start(side, hello());
            let frame = claim(*kind, 0);
            let first = *kind == Kind::Hello;
            assert_eq!(fresh.check_frame(&frame).is_ok(), first, "{kind:?}");
            let later = matches!(kind, Kind::Feature | Kind::Ready);
            assert_eq!(greeted(side).check_frame(&frame).is_ok(), later, "{kind:?}");
        }
        let unknown = header_of(&raw_frame(0x8001, &[]));
        assert_eq!(
            greeted(side).check_frame(&unknown),
            Err(Violation::Unexpected)
        );
    }
    let (fresh, _) = Handshake::start(Side::Accepted, hello());
    assert_eq!(fresh.check_frame(&claim(Kind::Hello, 1_024)), Ok(()));
    assert_eq!(
        fresh.check_frame(&claim(Kind::Hello, 1_025)),
        Err(Violation::TooLong)
    );
    // `receive` holds the same line without `check_frame`.
    let (mut fresh, _) = Handshake::start(Side::Accepted, hello());
    let early = fresh.receive(Message::Ping(1), |_| false);
    assert_eq!(early.unwrap_err(), Violation::Unexpected);
}

#[test]
fn hello_from_the_wrong_peer() {
    let refuse = |peer: Hello, error| {
        let (mut h, _) = Handshake::start(Side::Accepted, hello());
        assert_eq!(deliver(&mut h, &Message::Hello(peer)).unwrap_err(), error);
    };
    let mut other = genesis();
    // The magic is the same, so only the whole ID tells the networks apart.
    other[31] ^= 1;
    refuse(
        Hello {
            genesis_id: other,
            ..hello()
        },
        Violation::WrongNetwork,
    );
    refuse(
        Hello {
            nonce: 42,
            ..hello()
        },
        Violation::SelfConnection,
    );
}

#[test]
fn versions() {
    // (our range, the peer's range, the common version)
    let cases = [
        ((1, 1), (1, 1), Some(1)),
        ((1, 1), (1, 5), Some(1)),
        ((1, 1), (2, 5), None),
        ((2, 4), (1, 3), Some(3)),
        ((2, 4), (1, 2), Some(2)),
        ((2, 4), (1, 1), None),
        ((2, 4), (4, 9), Some(4)),
        ((2, 4), (5, 9), None),
    ];
    let range = |(min_version, max_version)| Hello {
        min_version,
        max_version,
        ..hello()
    };
    for (ours, theirs, common) in cases {
        let (mut h, _) = Handshake::start(Side::Accepted, range(ours));
        match (deliver(&mut h, &Message::Hello(range(theirs))), common) {
            (Ok(_), Some(version)) => {
                let done = agreed(deliver(&mut h, &Message::Ready).unwrap());
                assert_eq!(done.version, version);
            }
            (Err(e), None) => assert_eq!(e, Violation::NoCommonVersion),
            (got, want) => panic!("{ours:?} {theirs:?}: {got:?}, not {want:?}"),
        }
    }
}

#[test]
fn feature_frames() {
    let mut h = greeted(Side::Opened);
    for n in 0..MAX_FEATURES {
        assert_eq!(sent(deliver(&mut h, &feature(n as u16)).unwrap()), []);
    }
    assert_eq!(MAX_FEATURES, 32);
    let next = deliver(&mut h, &feature(99)).unwrap_err();
    assert_eq!(next, Violation::TooManyFeatures);
    agreed(deliver(&mut h, &Message::Ready).unwrap());

    let mut h = greeted(Side::Opened);
    deliver(&mut h, &feature(7)).unwrap();
    let again = deliver(&mut h, &feature(7)).unwrap_err();
    assert_eq!(again, Violation::RepeatedFeature);
}

// --------------------------------------------------------------- session

fn session(side: Side) -> Session {
    agreed(deliver(&mut greeted(side), &Message::Ready).unwrap()).session
}

/// Hands `message` over as a frame that arrives at `at`.
fn give(to: &mut Session, message: &Message, at: Duration) -> Result<Received, Violation> {
    let bytes = frame::encode(message, magic()).unwrap();
    to.check_frame(&header_of(&bytes), at)?;
    to.receive(&open(&bytes)?, &hash, at)
}

fn ask_headers(request_id: u32) -> Message {
    Message::GetHeaders(GetHeaders {
        request_id,
        locator: vec![id(1), genesis()],
        stop_id: [0; 32],
    })
}

fn answer_headers(request_id: u32, headers: Vec<BlockHeader>) -> Message {
    Message::Headers(Headers {
        request_id,
        headers,
    })
}

/// Blocks with different IDs.
fn numbered_block(n: u16) -> (Hash32, Message) {
    let mut b = block(vec![coinbase(5, b"")]);
    b.header.nonce = id(n);
    (block_id(&hash, &b.header), Message::Block(b))
}

fn numbered_tx(n: u64) -> (Hash32, Message) {
    let tx = coinbase(n, b"");
    (wtxid(&hash, &tx), Message::Tx(tx))
}

fn full(ids: &[Hash32]) -> Message {
    Message::GetBlock(GetBlock::Full(ids.to_vec()))
}

#[test]
fn data_nobody_asked_for() {
    let (block_id, block) = numbered_block(1);
    let blocktxn = Message::BlockTxn(BlockTxn {
        block_id,
        txs: vec![coinbase(5, b"")],
    });
    let push = Message::CmpctBlock(compact(1, &[0]));
    let headers = answer_headers(3, vec![]);
    for message in [&block, &blocktxn, &push, &numbered_tx(1).1, &headers] {
        let mut s = session(Side::Opened);
        assert_eq!(give(&mut s, message, T0), Err(Violation::Unasked));
    }
    // Large ones are refused by their header alone, before any memory is reserved.
    for kind in [Kind::Block, Kind::BlockTxn, Kind::CmpctBlock, Kind::Tx] {
        let s = session(Side::Opened);
        assert_eq!(s.check_frame(&claim(kind, 0), T0), Err(Violation::Unasked));
    }
    // Another request does not open the door for them, nor take up their room.
    let mut s = session(Side::Opened);
    for nonce in 0..20 {
        s.sending(&Message::Ping(nonce), T0).unwrap();
    }
    for kind in [Kind::Block, Kind::BlockTxn, Kind::CmpctBlock, Kind::Tx] {
        assert_eq!(s.check_frame(&claim(kind, 0), T0), Err(Violation::Unasked));
    }
    let long = s.check_frame(&claim(Kind::Headers, 1_159), T0);
    assert_eq!(long, Err(Violation::TooLong));
    s.sending(&ask_headers(1), T0).unwrap();
    s.sending(&full(&ids(16)), T0).unwrap();
    s.sending(&Message::GetTx(ids(16)), T0).unwrap();
    for message in [
        Message::Pong(1),
        Message::NotFound(NotFound::Blocks(ids(2))),
        Message::NotFound(NotFound::Transactions(ids(1))),
        Message::NotFound(NotFound::BlockTxn(id(1))),
    ] {
        let mut s = session(Side::Opened);
        assert_eq!(give(&mut s, &message, T0), Ok(Received::Ignore));
    }
}

#[test]
fn messages_a_peer_may_send_by_itself() {
    let mut s = session(Side::Opened);
    for message in [
        Message::Ping(1),
        Message::Addr(vec![]),
        ask_headers(1),
        answer_headers(0, chain(8, id(9))),
        full(&ids(2)),
        Message::GetBlock(GetBlock::Compact(id(1))),
        Message::GetBlockTxn(GetBlockTxn {
            block_id: id(1),
            indexes: vec![1],
        }),
        Message::SetRelay(true),
        Message::TxInv(ids(1)),
        Message::GetTx(ids(1)),
        Message::FeeFilter(1),
    ] {
        assert_eq!(give(&mut s, &message, T0), Ok(Received::Unasked));
    }
    for message in [Message::Hello(hello()), feature(1), Message::Ready] {
        let frame = s.check_frame(&claim(message.kind(), 0), T0);
        assert_eq!(frame, Err(Violation::Unexpected));
        assert_eq!(s.receive(&message, &hash, T0), Err(Violation::Unexpected));
        assert_eq!(s.sending(&message, T0), Err(CannotSend::NotAllowed));
    }
}

#[test]
fn unknown_types_up_to_their_limit() {
    let s = session(Side::Opened);
    let mut bytes = raw_frame(0x8001, &[]);
    for (length, want) in [(65_536u32, Ok(())), (65_537, Err(Violation::TooLong))] {
        bytes[6..10].copy_from_slice(&length.to_le_bytes());
        assert_eq!(s.check_frame(&header_of(&bytes), T0), want);
    }
}

#[test]
fn frame_lengths_after_the_handshake() {
    let s = session(Side::Opened);
    // An announcement holds 8 headers, an answer 2,000.
    assert_eq!(s.check_frame(&claim(Kind::Headers, 1_158), T0), Ok(()));
    let long = s.check_frame(&claim(Kind::Headers, 1_159), T0);
    assert_eq!(long, Err(Violation::TooLong));

    for kind in Kind::ALL {
        if matches!(kind, Kind::Hello | Kind::Feature | Kind::Ready) {
            continue;
        }
        let max = kind.max_payload();
        // The request that makes the largest payload of this type welcome.
        let request = match kind {
            Kind::Headers => Some(ask_headers(1)),
            Kind::Block => Some(full(&ids(1))),
            Kind::CmpctBlock => Some(Message::GetBlock(GetBlock::Compact(id(1)))),
            Kind::BlockTxn => Some(Message::GetBlockTxn(GetBlockTxn {
                block_id: id(1),
                indexes: vec![1],
            })),
            Kind::Tx => Some(Message::GetTx(ids(1))),
            _ => None,
        };
        let mut s = session(Side::Opened);
        if let Some(request) = request {
            // Behind another request, its answer is refused by the frame header already.
            let mut late = session(Side::Opened);
            late.sending(&Message::Ping(1), T0).unwrap();
            late.sending(&request, T0).unwrap();
            let error = match kind {
                Kind::Headers => Violation::TooLong,
                _ => Violation::OutOfOrder,
            };
            assert_eq!(late.check_frame(&claim(*kind, max), T0), Err(error));
            s.sending(&request, T0).unwrap();
        }
        assert_eq!(s.check_frame(&claim(*kind, max), T0), Ok(()), "{kind:?}");
        let over = s.check_frame(&claim(*kind, max + 1), T0);
        assert_eq!(over, Err(Violation::TooLong), "{kind:?}");
    }
}

#[test]
fn header_answers() {
    let asked = || {
        let mut s = session(Side::Opened);
        s.sending(&ask_headers(3), T0).unwrap();
        s
    };
    let mut s = asked();
    let second = s.sending(&ask_headers(4), T0);
    assert_eq!(second, Err(CannotSend::TooManyOutstanding));
    // An announcement is still possible, and answers nothing.
    let news = answer_headers(0, chain(1, id(9)));
    assert_eq!(give(&mut s, &news, T0), Ok(Received::Unasked));
    let wrong = give(&mut s, &answer_headers(4, vec![]), T0);
    assert_eq!(wrong, Err(Violation::Unasked));

    for prev in [id(1), genesis()] {
        let mut s = asked();
        let answer = answer_headers(3, chain(20, prev));
        assert_eq!(give(&mut s, &answer, T0), Ok(Received::Answer));
        assert!(s.is_idle());
        // The same answer again.
        let short = answer_headers(3, chain(2, prev));
        assert_eq!(give(&mut s, &short, T0), Err(Violation::Unasked));
        s.sending(&ask_headers(4), T0).unwrap();
    }
    let empty = give(&mut asked(), &answer_headers(3, vec![]), T0);
    assert_eq!(empty, Ok(Received::Answer));
    let elsewhere = give(&mut asked(), &answer_headers(3, chain(2, id(9))), T0);
    assert_eq!(elsewhere, Err(Violation::NotOnLocator));
}

#[test]
fn block_answers_come_in_order() {
    let blocks: Vec<_> = (0..4).map(numbered_block).collect();
    let ids: Vec<Hash32> = blocks.iter().map(|b| b.0).collect();
    let mut s = session(Side::Opened);
    s.sending(&full(&ids[..3]), T0).unwrap();
    s.sending(&Message::GetBlock(GetBlock::Compact(ids[3])), T0)
        .unwrap();

    assert_eq!(s.check_block_id(&ids[0]), Ok(()));
    assert_eq!(s.check_block_id(&ids[1]), Err(Violation::OutOfOrder));
    assert_eq!(s.check_block_id(&[0; 32]), Err(Violation::Unasked));
    let early = give(&mut s, &blocks[1].1, T0);
    assert_eq!(early, Err(Violation::OutOfOrder));

    assert_eq!(give(&mut s, &blocks[0].1, T0), Ok(Received::Answer));
    let early = Message::NotFound(NotFound::Blocks(vec![ids[2]]));
    assert_eq!(give(&mut s, &early, T0), Err(Violation::OutOfOrder));
    let two = Message::NotFound(NotFound::Blocks(vec![ids[1], ids[2]]));
    assert_eq!(give(&mut s, &two, T0), Ok(Received::Answer));
    // An old block comes in full even if it was asked for in compact form.
    assert_eq!(give(&mut s, &blocks[3].1, T0), Ok(Received::Answer));
    assert!(s.is_idle());
}

/// A `notfound` that covers a request and something else answers neither.
#[test]
fn notfound_with_an_id_too_many() {
    let mut s = session(Side::Opened);
    s.sending(&full(&ids(1)), T0).unwrap();
    let more = Message::NotFound(NotFound::Blocks(ids(2)));
    assert_eq!(give(&mut s, &more, T0), Err(Violation::OutOfOrder));
    // IDs of the other kind answer nothing.
    let other = Message::NotFound(NotFound::Transactions(ids(1)));
    assert_eq!(give(&mut s, &other, T0), Ok(Received::Ignore));
    assert!(!s.is_idle());
}

#[test]
fn outstanding_blocks_and_transactions() {
    type Ask = fn(&[Hash32]) -> Message;
    type Missing = fn(Vec<Hash32>) -> NotFound;
    let asks: [(Ask, Missing); 2] = [
        (full, NotFound::Blocks),
        (|v| Message::GetTx(v.to_vec()), NotFound::Transactions),
    ];
    for (ask, missing) in asks {
        let all = ids(18);
        let mut s = session(Side::Opened);
        s.sending(&ask(&all[..15]), T0).unwrap();
        let two = s.sending(&ask(&all[15..17]), T0);
        assert_eq!(two, Err(CannotSend::TooManyOutstanding));
        s.sending(&ask(&all[15..16]), T0).unwrap();
        let one = s.sending(&ask(&all[16..17]), T0);
        assert_eq!(one, Err(CannotSend::TooManyOutstanding));
        // An answer makes room for one more.
        let answer = Message::NotFound(missing(all[..1].to_vec()));
        assert_eq!(give(&mut s, &answer, T0), Ok(Received::Answer));
        s.sending(&ask(&all[16..17]), T0).unwrap();
    }
    // A compact block counts as a block.
    let mut s = session(Side::Opened);
    s.sending(&full(&ids(16)), T0).unwrap();
    let compact = Message::GetBlock(GetBlock::Compact(id(20)));
    assert_eq!(s.sending(&compact, T0), Err(CannotSend::TooManyOutstanding));
}

#[test]
fn transactions_and_pongs_come_in_order() {
    let (first, second) = (numbered_tx(1), numbered_tx(2));
    let mut s = session(Side::Opened);
    s.sending(&Message::GetTx(vec![first.0, second.0]), T0)
        .unwrap();
    s.sending(&Message::Ping(7), T0).unwrap();
    assert_eq!(give(&mut s, &second.1, T0), Err(Violation::OutOfOrder));
    let pong = Message::Pong(7);
    assert_eq!(give(&mut s, &pong, T0), Err(Violation::OutOfOrder));
    assert_eq!(give(&mut s, &Message::Pong(8), T0), Ok(Received::Ignore));
    assert_eq!(give(&mut s, &first.1, T0), Ok(Received::Answer));
    assert_eq!(give(&mut s, &second.1, T0), Ok(Received::Answer));
    assert_eq!(give(&mut s, &pong, T0), Ok(Received::Answer));
    assert_eq!(give(&mut s, &pong, T0), Ok(Received::Ignore));
}

#[test]
fn block_transactions_match_the_request() {
    let ask = Message::GetBlockTxn(GetBlockTxn {
        block_id: id(1),
        indexes: vec![1, 4],
    });
    let answer = |n: u16, count| {
        Message::BlockTxn(BlockTxn {
            block_id: id(n),
            txs: vec![coinbase(5, b""); count],
        })
    };
    let asked = || {
        let mut s = session(Side::Opened);
        s.sending(&ask, T0).unwrap();
        s
    };
    assert_eq!(give(&mut asked(), &answer(1, 2), T0), Ok(Received::Answer));
    for count in [1, 3] {
        let got = give(&mut asked(), &answer(1, count), T0);
        assert_eq!(got, Err(Violation::WrongCount));
    }
    let other = give(&mut asked(), &answer(2, 2), T0);
    assert_eq!(other, Err(Violation::Unasked));
    let mut s = asked();
    let missing = Message::NotFound(NotFound::BlockTxn(id(1)));
    assert_eq!(give(&mut s, &missing, T0), Ok(Received::Answer));
    assert!(s.is_idle());
}

#[test]
fn pushed_compact_blocks() {
    let push = Message::CmpctBlock(compact(1, &[0]));
    let at = |s| Duration::from_secs(s);
    let mut s = session(Side::Opened);
    // Mode 0 without a mode 1 before it starts no grace period.
    s.sending(&Message::SetRelay(false), at(100)).unwrap();
    assert_eq!(give(&mut s, &push, at(100)), Err(Violation::Unasked));
    s.sending(&Message::SetRelay(true), at(100)).unwrap();
    assert_eq!(give(&mut s, &push, at(9_999)), Ok(Received::Push));
    s.sending(&Message::SetRelay(false), at(10_000)).unwrap();
    // A second mode 0 does not make it longer.
    s.sending(&Message::SetRelay(false), at(10_030)).unwrap();
    assert_eq!(PUSH_GRACE, at(60));
    assert_eq!(give(&mut s, &push, at(10_060)), Ok(Received::Push));
    assert_eq!(give(&mut s, &push, at(10_061)), Err(Violation::Unasked));
    s.sending(&Message::SetRelay(true), at(10_100)).unwrap();
    assert_eq!(give(&mut s, &push, at(20_000)), Ok(Received::Push));
}

#[test]
fn requested_compact_block() {
    let answer = Message::CmpctBlock(compact(1, &[0]));
    let id = block_id(&hash, &compact(1, &[0]).header);
    let ask = Message::GetBlock(GetBlock::Compact(id));
    let mut s = session(Side::Opened);
    s.sending(&full(&ids(1)), T0).unwrap();
    s.sending(&ask, T0).unwrap();
    assert_eq!(give(&mut s, &answer, T0), Err(Violation::OutOfOrder));
    let missing = Message::NotFound(NotFound::Blocks(ids(1)));
    assert_eq!(give(&mut s, &missing, T0), Ok(Received::Answer));
    assert_eq!(give(&mut s, &answer, T0), Ok(Received::Answer));
    assert!(s.is_idle());
    // A push could not be told from the answer, so the two never overlap.
    let at = |s| Duration::from_secs(s);
    let refused = Err(CannotSend::NotAllowed);
    let (on, off) = (Message::SetRelay(true), Message::SetRelay(false));
    s.sending(&ask, T0).unwrap();
    assert_eq!(s.sending(&on, T0), refused);
    assert_eq!(give(&mut s, &answer, T0), Ok(Received::Answer));
    s.sending(&on, T0).unwrap();
    assert_eq!(s.sending(&ask, T0), refused);
    s.sending(&off, T0).unwrap();
    assert_eq!(s.sending(&ask, at(60)), refused);
    assert_eq!(s.sending(&ask, at(61)), Ok(()));
    // A request for the full block is not answered by a compact one.
    let mut s = session(Side::Opened);
    s.sending(&full(&[id]), T0).unwrap();
    assert_eq!(give(&mut s, &answer, T0), Err(Violation::Unasked));
}

#[test]
fn getaddr_once_and_from_the_opening_side() {
    let mut opened = session(Side::Opened);
    let mut accepted = session(Side::Accepted);
    let ask = Message::GetAddr;
    assert_eq!(opened.sending(&ask, T0), Ok(()));
    assert_eq!(opened.sending(&ask, T0), Err(CannotSend::NotAllowed));
    assert_eq!(accepted.sending(&ask, T0), Err(CannotSend::NotAllowed));
    assert_eq!(give(&mut accepted, &ask, T0), Ok(Received::Unasked));
    assert_eq!(give(&mut accepted, &ask, T0), Ok(Received::Ignore));
    assert_eq!(give(&mut opened, &ask, T0), Ok(Received::Ignore));
}

// ------------------------------------------------------- over a real socket

struct Peer {
    socket: TcpStream,
}

impl Peer {
    fn send(&mut self, messages: &[Message]) {
        for m in messages {
            let bytes = frame::encode(m, magic()).unwrap();
            self.socket.write_all(&bytes).unwrap();
        }
    }

    fn next(&mut self, check: impl Fn(&FrameHeader) -> Result<(), Violation>) -> Message {
        let mut head = [0; FRAME_HEADER];
        self.socket.read_exact(&mut head).unwrap();
        let header = FrameHeader::parse(&head, magic()).unwrap();
        check(&header).unwrap();
        let mut payload = vec![0; header.length as usize];
        self.socket.read_exact(&mut payload).unwrap();
        header.verify(&payload).unwrap();
        Message::decode(header.kind().unwrap(), &payload, &hash).unwrap()
    }

    fn shake(&mut self, side: Side) -> Session {
        let (mut handshake, first) = Handshake::start(side, hello());
        self.send(&first);
        loop {
            let message = self.next(|h| handshake.check_frame(h));
            match handshake.receive(message, |_| false).unwrap() {
                Step::Continue(messages) => self.send(&messages),
                Step::Done(agreed) => return agreed.session,
            }
        }
    }
}

/// Two peers on loopback TCP shake hands, then one downloads 500 headers and a block.
#[test]
fn two_peers_over_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let headers = chain(500, genesis());
    let (block_id, block) = numbered_block(1);
    let (served_headers, served_block) = (headers.clone(), block.clone());

    let server = std::thread::spawn(move || {
        let socket = listener.accept().unwrap().0;
        let mut wire = Peer { socket };
        let mut session = wire.shake(Side::Accepted);
        for _ in 0..2 {
            let message = wire.next(|h| session.check_frame(h, T0));
            assert_eq!(session.receive(&message, &hash, T0), Ok(Received::Unasked));
            let answer = match message {
                Message::GetHeaders(g) => answer_headers(g.request_id, served_headers.clone()),
                Message::GetBlock(_) => served_block.clone(),
                other => panic!("unexpected {other:?}"),
            };
            session.sending(&answer, T0).unwrap();
            wire.send(&[answer]);
        }
    });

    let socket = TcpStream::connect(address).unwrap();
    let mut wire = Peer { socket };
    let mut session = wire.shake(Side::Opened);
    for ask in [ask_headers(1), full(&[block_id])] {
        session.sending(&ask, T0).unwrap();
        wire.send(&[ask]);
    }
    for want in [answer_headers(1, headers), block] {
        let message = wire.next(|h| session.check_frame(h, T0));
        assert_eq!(session.receive(&message, &hash, T0), Ok(Received::Answer));
        assert_eq!(message, want);
    }
    assert!(session.is_idle());
    server.join().unwrap();
}
