//! The limits of `docs/p2p-wire.md` §11.1 on one connection, each at its edge and one past it, on
//! a clock the test sets. The last part runs honest peers at realistic speeds.

use core_types::codec::*;
use core_types::Hash32;
use node::p2p::budget::{Budgets, Ledger, MAX_REMEMBERED};
use node::p2p::connection::{Closed, Connection, Event, Hold, Next, Wanted, MAX_QUEUED_BYTES};
use node::p2p::finder::RETRY_AFTER;
use node::p2p::frame::{magic, FrameHeader, HEADER_BYTES as FRAME_HEADER};
use node::p2p::handshake::Side;
use node::p2p::memory::{Memory, Pool};
use node::p2p::message::*;
use node::p2p::session::{CannotSend, Received};
use node::p2p::Violation;
use sha3::{Digest, Sha3_256};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

const GENESIS: Hash32 = [7; 32];
const BLOCK: usize = 2_097_152;
const NS: Duration = Duration::from_nanos(1);

fn hash(tag: u8, data: &[u8]) -> Hash32 {
    let hasher = Sha3_256::new().chain_update([tag]).chain_update(data);
    hasher.finalize().into()
}

fn s(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

fn ms(milliseconds: u64) -> Duration {
    Duration::from_millis(milliseconds)
}

fn id(n: u16) -> Hash32 {
    let mut out = [0xee; 32];
    out[..2].copy_from_slice(&n.to_le_bytes());
    out
}

fn ids(from: u16, n: u16) -> Vec<Hash32> {
    (from..from + n).map(id).collect()
}

/// A header with any type and length. The state machine never looks at the checksum.
fn header(code: u16, length: usize) -> FrameHeader {
    let mut bytes = [0; FRAME_HEADER];
    bytes[..4].copy_from_slice(&GENESIS[..4]);
    bytes[4..6].copy_from_slice(&code.to_le_bytes());
    bytes[6..10].copy_from_slice(&(length as u32).to_le_bytes());
    FrameHeader::parse(&bytes, magic(&GENESIS)).unwrap()
}

fn hello() -> Hello {
    Hello {
        max_version: 1,
        min_version: 1,
        genesis_id: GENESIS,
        services: 0,
        nonce: 1,
        height: 0,
        flags: 0,
        agent: String::new(),
    }
}

fn budgets(now: Duration) -> Arc<Mutex<Budgets>> {
    Arc::new(Mutex::new(Budgets::new(now)))
}

/// One frame from its first byte to the end, all at `now`.
fn give_as(c: &mut Connection, m: Message, length: usize, now: Duration) -> Result<Event, Closed> {
    assert_eq!(c.may_read(now), Ok(()));
    let header = header(m.kind().code(), length);
    c.frame_started(now);
    c.check_header(&header, now)?;
    c.frame_read(now);
    let event = c.receive(m, &header, &hash, false, now, now)?;
    c.finish(now);
    Ok(event)
}

fn give(c: &mut Connection, m: Message, now: Duration) -> Result<Event, Closed> {
    let length = m.encode_payload().unwrap().len();
    give_as(c, m, length, now)
}

fn unknown(c: &mut Connection, length: usize, now: Duration) {
    assert_eq!(c.may_read(now), Ok(()));
    let header = header(0x8000, length);
    c.frame_started(now);
    c.check_header(&header, now).unwrap();
    c.frame_read(now);
    c.receive_unknown(&header, now);
    c.finish(now);
}

/// The kinds of the messages that can leave now.
fn sent(c: &mut Connection, now: Duration) -> Vec<Kind> {
    let mut out = Vec::new();
    while let Next::Frame(frame) = c.next(now) {
        let code = u16::from_le_bytes(frame[4..6].try_into().unwrap());
        out.push(Kind::from_code(code).unwrap());
        c.frame_sent();
    }
    out
}

/// A connection after its handshake at `now`, with full budgets.
fn open_at(side: Side, now: Duration) -> Connection {
    let shared = budgets(now);
    let mut c = Connection::new(side, hello(), shared.clone(), now).unwrap();
    let peer = Hello {
        nonce: 2,
        ..hello()
    };
    give(&mut c, Message::Hello(peer), now).unwrap();
    let end = give(&mut c, Message::Ready, now).unwrap();
    assert!(matches!(end, Event::Ready(h) if h.nonce == 2));
    assert_eq!(sent(&mut c, now), [Kind::Hello, Kind::Ready]);
    *shared.lock().unwrap() = Budgets::new(now);
    c
}

fn open() -> Connection {
    open_at(Side::Opened, s(0))
}

fn in_time(c: &mut Connection, now: Duration) -> bool {
    c.check_time(9, now).is_ok()
}

fn late(c: &mut Connection, now: Duration) -> String {
    format!("{:?}", c.check_time(9, now).unwrap_err())
}

fn full(ids: Vec<Hash32>) -> Message {
    Message::GetBlock(GetBlock::Full(ids))
}

fn missing(ids: Vec<Hash32>) -> Message {
    Message::NotFound(NotFound::Blocks(ids))
}

fn ask(c: &mut Connection, m: Message, now: Duration) {
    c.send(&m, now).unwrap();
    assert_eq!(sent(c, now), [m.kind()]);
}

// ------------------------------------------------------------- time limits

/// Hand-worked: a full block has 30 + 2,097,152 / 32,768 = 94 s.
#[test]
fn time_to_receive_a_frame() {
    let mut c = open();
    ask(&mut c, full(ids(0, 1)), s(100));
    c.frame_started(s(100));
    // The length is not known yet, so the header alone has 30 s.
    assert!(in_time(&mut c, s(130)));
    let mut slow_header = open();
    slow_header.frame_started(s(100));
    assert_eq!(late(&mut slow_header, s(130) + NS), "ReceiveTime");
    // Progress does not start the time again.
    c.check_header(&header(0x23, BLOCK), s(120)).unwrap();
    assert!(in_time(&mut c, s(194)));
    assert_eq!(late(&mut c, s(194) + NS), "ReceiveTime");
}

#[test]
fn waiting_for_memory_does_not_count() {
    let mut c = open();
    ask(&mut c, full(ids(0, 1)), s(0));
    c.frame_started(s(0));
    c.check_header(&header(0x23, BLOCK), s(0)).unwrap();
    c.pause(s(1));
    assert!(in_time(&mut c, s(5_000)));
    c.resume(s(5_001));
    // Both the frame and the request have 94 s without the 5,000 s of waiting.
    assert!(in_time(&mut c, s(5_094)));
    assert_eq!(late(&mut c, s(5_094) + NS), "ReceiveTime");
    // Nor does the time the node takes for the message.
    let mut c = open();
    ask(&mut c, full(ids(0, 2)), s(0));
    c.frame_started(s(0));
    let answer = missing(ids(0, 1));
    let header = header(0x3f, 34);
    c.check_header(&header, s(0)).unwrap();
    c.frame_read(s(0));
    c.receive(answer, &header, &hash, false, s(0), s(0))
        .unwrap();
    assert!(in_time(&mut c, s(9_000)));
    c.finish(s(9_000));
    // Two blocks: 30 + 128 s.
    assert!(in_time(&mut c, s(9_158)));
    assert_eq!(late(&mut c, s(9_158) + NS), "AnswerTime");
}

#[test]
fn time_to_send_a_frame() {
    let mut c = open();
    c.send(&Message::GetAddr, s(10)).unwrap();
    assert!(matches!(c.next(s(10)), Next::Frame(_)));
    assert!(in_time(&mut c, s(40)));
    assert_eq!(late(&mut c, s(40) + NS), "SendTime");
    c.frame_sent();
    assert!(in_time(&mut c, s(41)));
    // 32,002 bytes: 0.9766 s more.
    c.send(&Message::TxInv(ids(0, 1_000)), s(50)).unwrap();
    assert!(matches!(c.next(s(50)), Next::Frame(_)));
    let end = s(80) + Duration::from_nanos(976_623_535);
    assert!(in_time(&mut c, end));
    assert_eq!(late(&mut c, end + NS), "SendTime");

    let mut c = open_at(Side::Accepted, s(0));
    give(&mut c, full(ids(0, 1)), s(0)).unwrap();
    assert!(matches!(c.next(s(0)), Next::Answer(Wanted::Block(_))));
    // Finding the block is not the peer's delay.
    c.answer_started(BLOCK as u32, s(50));
    assert!(in_time(&mut c, s(144)));
    assert_eq!(late(&mut c, s(144) + NS), "SendTime");
}

#[test]
fn time_for_the_handshake() {
    for side in [Side::Opened, Side::Accepted] {
        let mut c = Connection::new(side, hello(), budgets(s(5)), s(5)).unwrap();
        let peer = Hello {
            nonce: 2,
            ..hello()
        };
        give(&mut c, Message::Hello(peer), s(20)).unwrap();
        assert!(in_time(&mut c, s(35)));
        assert_eq!(late(&mut c, s(35) + NS), "HandshakeTime");
        give(&mut c, Message::Ready, s(35)).unwrap();
        assert!(in_time(&mut c, s(36)));
    }
}

/// Hand-worked: 16 blocks have 30 + 16 × 64 = 1,054 s, the figure in the document.
#[test]
fn time_for_answers() {
    let mut c = open();
    ask(&mut c, full(ids(0, 16)), s(0));
    assert!(in_time(&mut c, s(1_054)));
    assert_eq!(late(&mut c, s(1_054) + NS), "AnswerTime");
    // Part of the answers does not start the time again.
    give(&mut c, missing(ids(0, 15)), s(1_000)).unwrap();
    assert_eq!(late(&mut c, s(1_054) + NS), "AnswerTime");
    give(&mut c, missing(ids(15, 1)), s(1_054)).unwrap();
    assert!(in_time(&mut c, s(1_100)));

    // A later request gets the time of all that is outstanding then.
    let mut c = open();
    ask(&mut c, full(ids(0, 2)), s(0));
    give(&mut c, missing(ids(0, 1)), s(1)).unwrap();
    ask(&mut c, full(ids(2, 1)), s(100));
    give(&mut c, missing(ids(1, 1)), s(150)).unwrap();
    assert!(in_time(&mut c, s(258)));
    assert_eq!(late(&mut c, s(258) + NS), "AnswerTime");
}

/// The largest answer to each request, in seconds after the 30: 288,006, 2,097,152 and 262,144
/// bytes at 32,768 per second.
#[test]
fn time_for_each_kind_of_answer() {
    let headers = Message::GetHeaders(GetHeaders {
        request_id: 1,
        locator: vec![GENESIS],
        stop_id: [0; 32],
    });
    let some_txs = Message::GetBlockTxn(GetBlockTxn {
        block_id: id(1),
        indexes: vec![1],
    });
    let compact = Message::GetBlock(GetBlock::Compact(id(1)));
    for (request, nanoseconds) in [
        (headers, 8_789_245_605),
        (some_txs, 64_000_000_000),
        (compact, 64_000_000_000),
        (Message::GetTx(ids(0, 1)), 8_000_000_000),
    ] {
        let end = s(30) + Duration::from_nanos(nanoseconds);
        let mut c = open();
        ask(&mut c, request, s(0));
        assert!(in_time(&mut c, end));
        assert_eq!(late(&mut c, end + NS), "AnswerTime");
    }
}

/// A request that waits behind a large frame has not left yet.
#[test]
fn time_starts_when_the_request_leaves() {
    let mut c = open_at(Side::Opened, s(0));
    give(&mut c, full(ids(0, 1)), s(0)).unwrap();
    assert!(matches!(c.next(s(0)), Next::Answer(_)));
    c.answer_started(BLOCK as u32, s(0));
    c.send(&full(ids(5, 1)), s(0)).unwrap();
    c.send(&Message::SetRelay(true), s(0)).unwrap();
    c.send(&Message::SetRelay(false), s(0)).unwrap();
    c.frame_sent();
    assert!(in_time(&mut c, s(90)));
    let left = [Kind::GetBlock, Kind::SetRelay, Kind::SetRelay];
    assert_eq!(sent(&mut c, s(90)), left);
    assert!(in_time(&mut c, s(184)));
    // The 60 s in which a push may cross start then too.
    c.check_header(&header(0x24, 200), s(150)).unwrap();
    let push = c.check_header(&header(0x24, 200), s(150) + NS);
    assert_eq!(push, Err(Violation::Unasked));
    assert_eq!(late(&mut c, s(184) + NS), "AnswerTime");
}

/// Each of several waiting requests has its own start.
#[test]
fn time_of_two_waiting_requests() {
    let mut c = open();
    ask(&mut c, full(ids(0, 1)), s(0));
    c.send(&full(ids(1, 1)), s(0)).unwrap();
    c.send(&full(ids(2, 1)), s(0)).unwrap();
    assert!(matches!(c.next(s(0)), Next::Frame(_)));
    c.frame_sent();
    give(&mut c, missing(ids(0, 2)), s(1)).unwrap();
    assert!(in_time(&mut c, s(90)));
    assert_eq!(sent(&mut c, s(110)), [Kind::GetBlock]);
    assert!(in_time(&mut c, s(204)));
    assert_eq!(late(&mut c, s(204) + NS), "AnswerTime");
}

#[test]
fn ping_after_silence() {
    let mut c = open();
    assert!(in_time(&mut c, s(120) - NS));
    assert_eq!(sent(&mut c, s(120)), []);
    assert!(in_time(&mut c, s(120)));
    // Only one, even if it cannot leave for a while.
    assert!(in_time(&mut c, s(121)));
    assert_eq!(sent(&mut c, s(125)), [Kind::Ping]);
    assert!(in_time(&mut c, s(185)));
    assert_eq!(sent(&mut c, s(185)), []);
    assert_eq!(late(&mut c, s(185) + NS), "AnswerTime");
    give(&mut c, Message::Pong(9), s(130)).unwrap();
    assert_eq!(c.lowest_ping(), Some(s(5)));
    assert!(in_time(&mut c, s(249)));
    assert_eq!(sent(&mut c, s(249)), []);
    assert!(in_time(&mut c, s(250)));
    assert_eq!(sent(&mut c, s(250)), [Kind::Ping]);
}

/// The 60 s for a `pong` start when the peer owes nothing before it.
#[test]
fn pong_behind_another_answer() {
    let mut c = open();
    ask(&mut c, full(ids(0, 4)), s(0));
    assert!(in_time(&mut c, s(120)));
    assert_eq!(sent(&mut c, s(120)), [Kind::Ping]);
    assert!(in_time(&mut c, s(280)));
    give(&mut c, missing(ids(0, 4)), s(280)).unwrap();
    assert!(in_time(&mut c, s(340)));
    assert_eq!(late(&mut c, s(340) + NS), "AnswerTime");
}

// ------------------------------------------------------------- traffic limits

#[test]
fn bytes_nobody_asked_for() {
    let mut c = open();
    for _ in 0..15 {
        unknown(&mut c, 65_536, s(0));
    }
    unknown(&mut c, 65_535, s(0));
    // One byte is left, which lets one more frame through.
    unknown(&mut c, 16_385, s(0));
    // 16,384 bytes below zero, and 16,384 come back each second.
    let open_again = s(1) + Duration::from_nanos(61_036);
    assert_eq!(c.may_read(s(0)), Err(Hold::Until(open_again)));
    assert_eq!(c.may_read(open_again - NS), Err(Hold::Until(open_again)));
    assert_eq!(c.may_read(open_again), Ok(()));
    let mut c = open();
    (0..16).for_each(|_| unknown(&mut c, 65_536, s(0)));
    assert!(c.may_read(s(0)).is_err());
}

#[test]
fn frames_nobody_asked_for() {
    let mut c = open();
    for _ in 0..1_000 {
        give(&mut c, Message::FeeFilter(1), s(0)).unwrap();
    }
    assert_eq!(c.may_read(s(0)), Err(Hold::Until(ms(20))));
    give(&mut c, Message::FeeFilter(1), ms(20)).unwrap();
    assert_eq!(c.may_read(ms(20)), Err(Hold::Until(ms(40))));
    // It never holds more than the burst.
    for _ in 0..1_000 {
        give(&mut c, Message::FeeFilter(1), s(9_999)).unwrap();
    }
    assert!(c.may_read(s(9_999)).is_err());
}

#[test]
fn answers_are_not_charged() {
    let mut c = open();
    for n in 0..1_100 {
        ask(&mut c, full(ids(n, 1)), s(0));
        give(&mut c, missing(ids(n, 1)), s(0)).unwrap();
    }
    assert_eq!(c.may_read(s(0)), Ok(()));
    // One that answers nothing is.
    for n in 0..1_000 {
        give(&mut c, missing(ids(n, 1)), s(0)).unwrap();
    }
    assert!(c.may_read(s(0)).is_err());
}

#[test]
fn a_push_is_charged_only_when_it_was_useless() {
    let Message::Block(block) = numbered_block(1).1 else {
        unreachable!()
    };
    let push = Message::CmpctBlock(CmpctBlock {
        header: block.header,
        nonce: 0,
        full: vec![(0, block.txs.as_slice()[0].clone())],
        short_ids: Vec::new(),
    });
    let mut c = open();
    ask(&mut c, Message::SetRelay(true), s(0));
    for _ in 0..5 {
        let event = give_as(&mut c, push.clone(), 262_144, s(0)).unwrap();
        assert!(matches!(event, Event::Message(_, Received::Push)));
    }
    assert_eq!(c.may_read(s(0)), Ok(()));
    (0..4).for_each(|_| c.charge(262_144, s(0)));
    assert!(c.may_read(s(0)).is_err());
}

#[test]
fn addresses() {
    let entry = AddrEntry {
        last_seen: 0,
        services: 0,
        ip: IpAddr::from([1, 2, 3, 4]),
        port: 5,
    };
    let mut c = open();
    let mut kept = |n: usize, now| match give(&mut c, Message::Addr(vec![entry; n]), now) {
        Ok(Event::Addresses(entries, received)) => {
            assert_eq!(received, n);
            entries.len()
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(kept(999, s(0)), 999);
    assert_eq!(kept(2, s(0)), 1);
    assert_eq!(kept(1, s(10) - NS), 0);
    assert_eq!(kept(5, s(10)), 1);
    assert_eq!(kept(5, s(30)), 2);
    // 10,000 s fill it up again, and no longer time makes it more.
    assert_eq!(kept(1_000, s(99_999)), 1_000);
    assert_eq!(kept(1, s(99_999)), 0);
}

#[test]
fn requests_waiting_for_an_answer() {
    let mut c = open_at(Side::Accepted, s(0));
    give(&mut c, full(ids(0, 2)), s(0)).unwrap();
    for n in 0..39 {
        assert_eq!(c.may_read(s(0)), Ok(()));
        give(&mut c, Message::Ping(n), s(0)).unwrap();
    }
    assert_eq!(c.may_read(s(0)), Err(Hold::Answers));
    // The request counts until its last part has left.
    for n in 0..2 {
        assert_eq!(c.may_read(s(9)), Err(Hold::Answers));
        let Next::Answer(Wanted::Block(want)) = c.next(s(0)) else {
            panic!()
        };
        assert_eq!(want, id(n));
        c.answer_started(100, s(0));
        assert_eq!(c.may_read(s(9)), Err(Hold::Answers));
        c.frame_sent();
    }
    assert_eq!(c.may_read(s(0)), Ok(()));
    // The others follow in the order they came.
    for n in 0..39 {
        assert!(matches!(c.next(s(0)), Next::Answer(Wanted::Pong(m)) if m == n));
        c.frame_sent();
    }
    assert!(matches!(c.next(s(0)), Next::Wait(None)));
}

#[test]
fn what_each_request_wants() {
    let get_headers = GetHeaders {
        request_id: 1,
        locator: vec![GENESIS],
        stop_id: [0; 32],
    };
    let get_txs = GetBlockTxn {
        block_id: id(1),
        indexes: vec![1],
    };
    let mut c = open_at(Side::Accepted, s(0));
    for (request, want) in [
        (Message::Ping(3), vec![Wanted::Pong(3)]),
        (Message::GetAddr, vec![Wanted::Addresses]),
        (
            Message::GetHeaders(get_headers.clone()),
            vec![Wanted::Headers(get_headers)],
        ),
        (
            full(ids(4, 2)),
            vec![Wanted::Block(id(4)), Wanted::Block(id(5))],
        ),
        (
            Message::GetBlock(GetBlock::Compact(id(6))),
            vec![Wanted::Compact(id(6))],
        ),
        (
            Message::GetBlockTxn(get_txs.clone()),
            vec![Wanted::BlockTxn(get_txs)],
        ),
        (
            Message::GetTx(ids(7, 2)),
            vec![Wanted::Tx(id(7)), Wanted::Tx(id(8))],
        ),
    ] {
        give(&mut c, request, s(0)).unwrap();
        for part in want {
            let Next::Answer(wanted) = c.next(s(0)) else {
                panic!("nothing for {part:?}")
            };
            assert_eq!(wanted, part);
            c.frame_sent();
        }
        assert!(matches!(c.next(s(0)), Next::Wait(None)));
    }
}

/// 32 MiB at once, then 2 MiB per second.
#[test]
fn answer_bytes() {
    let mut c = open_at(Side::Accepted, s(0));
    give(&mut c, full(ids(0, 16)), s(0)).unwrap();
    give(&mut c, full(ids(16, 2)), s(0)).unwrap();
    let mut answer = |now: Duration, length| match c.next(now) {
        Next::Answer(_) => {
            c.answer_started(length, now);
            c.frame_sent();
            Ok(())
        }
        Next::Wait(until) => Err(until.unwrap()),
        Next::Frame(_) => panic!(),
    };
    (0..15).for_each(|_| answer(s(0), BLOCK as u32).unwrap());
    answer(s(0), BLOCK as u32 - 1).unwrap();
    answer(s(0), BLOCK as u32 + 1).unwrap();
    // 2 MiB below zero: one second to reach it, and a moment for one byte.
    let open_again = s(1) + Duration::from_nanos(477);
    assert_eq!(answer(s(0), 1), Err(open_again));
    assert_eq!(answer(open_again - NS, 1), Err(open_again));
    assert_eq!(answer(open_again, 1), Ok(()));
}

#[test]
fn own_messages_waiting_to_be_sent() {
    // A `txinv` with 1,000 IDs is a frame of 32,016 bytes, and each frame counts 64 more.
    let mut c = open();
    let large = Message::TxInv(ids(0, 1_000));
    (0..8).for_each(|_| c.send(&large, s(0)).unwrap());
    assert_eq!(c.send(&large, s(0)), Err(CannotSend::QueueFull));
    // One more with 148 IDs is 4,752 bytes, and 8 times 22 fill the rest.
    c.send(&Message::TxInv(ids(0, 148)), s(0)).unwrap();
    assert_eq!(8 * 32_080 + 4_816 + 8 * 86, MAX_QUEUED_BYTES);
    let small = Message::FeeFilter(1);
    (0..8).for_each(|_| c.send(&small, s(0)).unwrap());
    let one_more = c.send(&Message::GetAddr, s(0));
    assert_eq!(one_more, Err(CannotSend::QueueFull));
    // A refused request leaves nothing behind that an answer could match.
    let refused = c.send(&full(ids(0, 1)), s(0));
    assert_eq!(refused, Err(CannotSend::QueueFull));
    assert!(c.is_idle());
    // One that leaves makes room for one of its size.
    assert!(matches!(c.next(s(0)), Next::Frame(_)));
    c.frame_sent();
    c.send(&large, s(0)).unwrap();
    let one_more = c.send(&Message::GetAddr, s(0));
    assert_eq!(one_more, Err(CannotSend::QueueFull));
    // They go before answers.
    give(&mut c, Message::Ping(1), s(0)).unwrap();
    assert_eq!(sent(&mut c, s(0)).len(), 17);
    assert!(matches!(c.next(s(0)), Next::Answer(Wanted::Pong(1))));
    // What has left makes room again.
    (0..8).for_each(|_| c.send(&large, s(0)).unwrap());
}

#[test]
fn only_own_messages_can_be_sent() {
    let mut c = open();
    let headers = |request_id| {
        let Message::Block(b) = numbered_block(1).1 else {
            unreachable!()
        };
        Message::Headers(Headers {
            request_id,
            headers: vec![b.header],
        })
    };
    for answer in [
        numbered_block(1).1,
        Message::Pong(1),
        Message::Ping(1),
        missing(ids(0, 1)),
        headers(1),
        Message::Ready,
    ] {
        assert_eq!(c.send(&answer, s(0)), Err(CannotSend::NotAllowed));
    }
    c.send(&headers(0), s(0)).unwrap();
    let mut young = Connection::new(Side::Opened, hello(), budgets(s(0)), s(0)).unwrap();
    let early = young.send(&Message::GetAddr, s(0));
    assert_eq!(early, Err(CannotSend::NotAllowed));
}

// ------------------------------------------------------- shared budgets (G29)

fn v4(n: u32) -> IpAddr {
    IpAddr::from(n.to_be_bytes())
}

#[test]
fn connections_of_one_address_share_a_budget() {
    let mut ledger = Ledger::default();
    let addresses = |b: &Arc<Mutex<Budgets>>, n, now| b.lock().unwrap().addresses(n, now);
    let first = ledger.connect(v4(1), s(0));
    let second = ledger.connect(v4(1), s(0));
    assert_eq!(addresses(&first, 600, s(0)), 600);
    assert_eq!(addresses(&second, 600, s(0)), 400);
    let other = ledger.connect(v4(2), s(0));
    assert_eq!(addresses(&other, 600, s(0)), 600);

    // It is remembered for an hour after the last of them left. By then 360 are back.
    ledger.disconnect(v4(1), s(0));
    ledger.disconnect(v4(1), s(100));
    let again = ledger.connect(v4(1), s(3_700));
    assert_eq!(addresses(&again, 1_000, s(3_700)), 370);
    ledger.disconnect(v4(1), s(3_700));
    let fresh = ledger.connect(v4(1), s(7_300) + NS);
    assert_eq!(addresses(&fresh, 1_000, s(7_300) + NS), 1_000);

    // An IPv6 /64 is one address, and so are both forms of an IPv4 address.
    for (a, b, same) in [
        ("2001:db8::1", "2001:db8::ffff:1", true),
        ("2001:db8:0:1::1", "2001:db8:0:2::1", false),
        ("9.9.9.9", "::ffff:9.9.9.9", true),
    ] {
        let a = ledger.connect(a.parse().unwrap(), s(0));
        let b = ledger.connect(b.parse().unwrap(), s(0));
        assert_eq!(Arc::ptr_eq(&a, &b), same);
    }
}

#[test]
fn addresses_remembered() {
    let mut ledger = Ledger::default();
    let connected = ledger.connect(v4(1_000_000), s(0));
    // Not in the order of the addresses, so that only the order of leaving can decide.
    for n in (0..20_000).rev() {
        let budget = ledger.connect(v4(n), s(0));
        budget.lock().unwrap().addresses(1_000, s(0));
        ledger.disconnect(v4(n), s(0));
    }
    assert_eq!((MAX_REMEMBERED, ledger.remembered()), (20_000, 20_000));
    let left = |l: &mut Ledger, n| {
        let budget = l.connect(v4(n), s(0));
        let left = budget.lock().unwrap().addresses(1, s(0));
        left
    };
    // One more pushes out the oldest, and only that.
    ledger.connect(v4(20_000), s(0));
    ledger.disconnect(v4(20_000), s(0));
    assert_eq!(ledger.remembered(), 20_000);
    assert_eq!(left(&mut ledger, 0), 0);
    assert_eq!(left(&mut ledger, 19_998), 0);
    assert_eq!(left(&mut ledger, 19_999), 1);
    // An address with a connection is never forgotten.
    assert!(Arc::ptr_eq(
        &connected,
        &ledger.connect(v4(1_000_000), s(0))
    ));
}

/// A flood of addresses makes the node forget only others from the same place.
#[test]
fn a_flood_of_addresses_is_forgotten_first() {
    let mut ledger = Ledger::default();
    let mut comes = |ip: IpAddr| {
        let budget = ledger.connect(ip, s(0));
        let left = budget.lock().unwrap().addresses(1_000, s(0));
        ledger.disconnect(ip, s(0));
        (left, ledger.remembered())
    };
    // One /48, whose owner has 65,536 /64s, and two other groups that came before it.
    let flood = |n: u32| {
        let [_, _, a, b] = n.to_be_bytes();
        IpAddr::from([0x20, 1, 4, 0x70, 0, 1, a, b, 0, 0, 0, 0, 0, 0, 0, 1])
    };
    for n in [1, 2, 3 << 16] {
        assert_eq!(comes(v4(n)).0, 1_000);
    }
    for n in 0..30_000 {
        assert_eq!(comes(flood(n)).0, 1_000);
    }
    assert_eq!(comes(v4(1)), (0, 20_000));
    assert_eq!(comes(v4(2)), (0, 20_000));
    assert_eq!(comes(v4(3 << 16)), (0, 20_000));
    // Of the flood, the newest 19,997 are left.
    assert_eq!(comes(flood(10_003)).0, 0);
    assert_eq!(comes(flood(10_002)).0, 1_000);

    // If all are in groups of their own, the oldest goes, whatever its number.
    let mut ledger = Ledger::default();
    let mut comes = |n: u32| {
        // An odd factor, so that no two are the same.
        let [a, b] = (n as u16).wrapping_mul(27_683).to_be_bytes();
        let budget = ledger.connect([a, b, 0, 1].into(), s(0));
        let left = budget.lock().unwrap().addresses(1_000, s(0));
        ledger.disconnect([a, b, 0, 1].into(), s(0));
        left
    };
    assert!((0..25_000).all(|n| comes(n) == 1_000));
    assert!((5_000..25_000).all(|n| comes(n) == 0));
    assert_eq!(comes(4_999), 1_000);
}

// --------------------------------------------------- who came lately (§11.3)

/// Connections of these addresses, one after the other. Returns the crowding of the last.
fn come(ledger: &mut Ledger, addresses: impl IntoIterator<Item = String>, now: Duration) -> u64 {
    let mut crowding = 0;
    for ip in addresses {
        let ip = ip.parse().unwrap();
        ledger.connect(ip, now);
        crowding = ledger.crowding(ip, now);
        ledger.disconnect(ip, now);
    }
    crowding
}

#[test]
fn connections_of_one_address_crowd_it() {
    let one = || ["9.9.9.9".to_string()];
    let mut ledger = Ledger::default();
    assert_eq!(ledger.crowding([9, 9, 9, 9].into(), s(0)), 1);
    for n in 1..=100 {
        assert_eq!(come(&mut ledger, one(), s(0)), n);
    }
    // 100 are 25 after 20 minutes, and 1 more.
    assert_eq!(come(&mut ledger, one(), s(1_200)), 26);
    // An hour later it is forgotten, not only faded to 0.4.
    assert_eq!(come(&mut ledger, one(), s(4_800) + NS), 1);
    // For the others in its site it is only one address, however often it comes.
    let mut ledger = Ledger::default();
    for n in 0..100 {
        come(&mut ledger, one(), s(n));
    }
    assert_eq!(come(&mut ledger, ["9.9.9.8".to_string()], s(100)), 2);
    // Every 16 minutes makes 1 / (1 - 2^-1.6) = 1.49, and every 15 minutes 1.55.
    for (minutes, crowding) in [(16, 1), (15, 2)] {
        let mut ledger = Ledger::default();
        let last = (0..50).map(|n| come(&mut ledger, one(), s(n * minutes * 60)));
        assert_eq!(last.last(), Some(crowding));
    }
    // So a node does not crowd itself when it tries the same address again and again.
    assert!(RETRY_AFTER >= s(16 * 60));
}

type Name = fn(u32) -> String;
/// Addresses of one site, and of different sites in one group.
const SITE: [Name; 2] = [|n| format!("9.9.9.{n}"), |n| format!("2001:db8:1:{n:x}::1")];
const GROUP: [Name; 2] = [|n| format!("9.9.{n}.9"), |n| format!("2001:db8:{n:x}::1")];

/// Each address in a site counts. In a group, up to 149 sites are normal: 1.49 is rounded to 1.
#[test]
fn addresses_of_one_network_crowd_it() {
    let at_once = |name: Name, count| come(&mut Ledger::default(), (1..=count).map(name), s(0));
    for name in SITE {
        for count in [1, 2, 3, 100] {
            assert_eq!(at_once(name, count), count.into(), "{}", name(1));
        }
    }
    for name in GROUP {
        for (count, crowding) in [(1, 1), (149, 1), (150, 2), (249, 2), (250, 3)] {
            assert_eq!(at_once(name, count), crowding, "{count} like {}", name(1));
        }
    }
    // 98 addresses fade to 49 in ten minutes, and one more makes 50. 250 sites fade to 177 in five
    // minutes and to 125 in ten.
    for (names, count, seconds, crowding) in [
        (SITE, 98, 600, 50),
        (GROUP, 250, 300, 2),
        (GROUP, 250, 600, 1),
    ] {
        for name in names {
            let mut ledger = Ledger::default();
            come(&mut ledger, (1..=count).map(name), s(0));
            assert_eq!(come(&mut ledger, [name(251)], s(seconds)), crowding);
        }
    }
    // Those who come all the time count as much as at their first time.
    for (names, count, crowding) in [(SITE, 19, 20), (GROUP, 148, 1), (GROUP, 149, 2)] {
        for name in names {
            let mut ledger = Ledger::default();
            for minute in 0..60 {
                come(&mut ledger, (1..=count).map(name), s(60 * minute));
            }
            assert_eq!(come(&mut ledger, [name(200)], s(60 * 59)), crowding);
        }
    }
    // Neighbours outside do not notice how many addresses are in a site, or sites in a group.
    for (inside, outside) in [
        (SITE[0], "9.9.8.1"),
        (SITE[1], "2001:db8:2::1"),
        (GROUP[0], "9.8.9.9"),
        (GROUP[1], "2001:db9:1::1"),
    ] {
        let mut ledger = Ledger::default();
        come(&mut ledger, (1..=250).map(inside), s(0));
        assert_eq!(come(&mut ledger, [outside.to_string()], s(0)), 1);
    }
    // All three together: the third connection, 20 addresses in the site, 200 sites in the group.
    let mut ledger = Ledger::default();
    come(&mut ledger, (1..=20).map(SITE[0]), s(0));
    come(&mut ledger, (10..209).map(GROUP[0]), s(0));
    let last = ["9.9.9.1", "9.9.9.1"].map(String::from);
    assert_eq!(come(&mut ledger, last, s(0)), 3 * 20 * 2);
}

/// Coming back again and again leaves one entry.
#[test]
fn one_address_many_times() {
    let mut ledger = Ledger::default();
    for n in 0..1_000 {
        ledger.connect(v4(1), s(n));
        ledger.disconnect(v4(1), s(n));
        assert_eq!(ledger.remembered(), 1);
    }
}

// ------------------------------------------------------------- memory

/// Asks for memory on another thread. The answer comes through the channel.
fn ask_pool(pool: &Arc<Pool>, bytes: usize, urgent: bool) -> mpsc::Receiver<impl Drop> {
    let (tell, told) = mpsc::channel();
    let pool = pool.clone();
    std::thread::spawn(move || {
        if let Some(permit) = pool.take(bytes, urgent, || false) {
            let _ = tell.send(permit);
        }
    });
    told
}

const SOON: Duration = Duration::from_secs(20);
const A_WHILE: Duration = Duration::from_millis(50);

#[test]
fn memory_at_the_limit() {
    let pool = Pool::new(100, 0);
    let most = pool.take(99, false, || false).unwrap();
    let last = pool.take(1, false, || false).unwrap();
    assert_eq!(pool.free(), 0);
    let waiting = ask_pool(&pool, 1, false);
    assert!(waiting.recv_timeout(A_WHILE).is_err());
    drop(last);
    let got = waiting.recv_timeout(SOON).unwrap();
    assert_eq!(pool.free(), 0);
    drop((most, got));
    assert_eq!(pool.free(), 100);
}

/// G4 and G5: 8 MiB and 64 MiB, the latter as 42 + 6 for payloads and 16 for decoding.
#[test]
fn which_frames_use_which_memory() {
    const MIB: usize = 1 << 20;
    let memory = Memory::new();
    assert_eq!(memory.free(), [8 * MIB, 48 * MIB, 16 * MIB]);
    let never = || false;
    let small = memory.payload(65_536, false, never);
    let large = memory.payload(65_537, false, never);
    let decoded = memory.decoded(BLOCK, never);
    // 1,024 + 5 × 2,097,152 + 1,048,576 for the block.
    let left = [8 * MIB - 65_536, 48 * MIB - 65_537, 16 * MIB - 11_535_360];
    assert_eq!(memory.free(), left);
    drop((small, large, decoded));
    // Every connection can hold a small frame at once: 112 + 11, and 16 that only say hello.
    const { assert!((112 + 11) * 65_536 + 16 * 1_024 <= 8 * MIB) };
}

#[test]
fn memory_goes_to_who_asked_first() {
    let pool = Pool::new(100, 0);
    let half = pool.take(50, false, || false).unwrap();
    let all = ask_pool(&pool, 100, false);
    assert!(all.recv_timeout(A_WHILE).is_err());
    // 50 are free, but the one who needs all of it came first.
    let small = ask_pool(&pool, 1, false);
    assert!(small.recv_timeout(A_WHILE).is_err());
    drop(half);
    let all = all.recv_timeout(SOON).unwrap();
    assert!(small.recv_timeout(A_WHILE).is_err());
    drop(all);
    small.recv_timeout(SOON).unwrap();
}

#[test]
fn reserve_is_for_urgent_requests() {
    let pool = Pool::new(100, 50);
    let all = pool.take(100, true, || false).unwrap();
    let normal = ask_pool(&pool, 10, false);
    assert!(normal.recv_timeout(A_WHILE).is_err());
    let urgent = pool.take(50, true, || false).unwrap();
    let too_much = ask_pool(&pool, 1, true);
    assert!(too_much.recv_timeout(A_WHILE).is_err());
    drop(urgent);
    let urgent = too_much.recv_timeout(SOON).unwrap();
    // What came from the reserve goes back there.
    assert!(normal.recv_timeout(A_WHILE).is_err());
    drop(all);
    drop((normal.recv_timeout(SOON).unwrap(), urgent));
    assert_eq!(pool.free(), 150);
}

#[test]
fn a_closed_connection_stops_waiting() {
    let pool = Pool::new(100, 0);
    let all = pool.take(100, false, || false).unwrap();
    let closed = Arc::new(AtomicBool::new(false));
    let waiting = {
        let (pool, closed) = (pool.clone(), closed.clone());
        std::thread::spawn(move || {
            pool.take(100, false, || closed.load(Ordering::SeqCst))
                .is_none()
        })
    };
    let next = ask_pool(&pool, 1, false);
    assert!(next.recv_timeout(A_WHILE).is_err());
    closed.store(true, Ordering::SeqCst);
    pool.wake();
    assert!(waiting.join().unwrap());
    // It leaves its place in the line too.
    drop(all);
    next.recv_timeout(SOON).unwrap();
}

// ------------------------------------------------------------- crossing messages

#[test]
fn relay_can_be_switched_on_while_a_full_block_is_open() {
    let mut c = open();
    ask(&mut c, full(ids(0, 1)), s(0));
    assert_eq!(c.send(&Message::SetRelay(true), s(0)), Ok(()));
    // From then on the peer may push, even if the message has not left.
    let compact = Message::GetBlock(GetBlock::Compact(id(1)));
    assert_eq!(c.send(&compact, s(0)), Err(CannotSend::NotAllowed));
}

/// The header of a push arrives in the last moment allowed, its payload while the same block is
/// already asked for in compact form. The push is not taken for the answer.
#[test]
fn a_push_that_crosses_with_a_request_for_the_same_block() {
    let (id, block) = numbered_block(1);
    let Message::Block(block) = block else {
        unreachable!()
    };
    let push = || {
        Message::CmpctBlock(CmpctBlock {
            header: block.header.clone(),
            nonce: 0,
            full: vec![(0, block.txs.as_slice()[0].clone())],
            short_ids: Vec::new(),
        })
    };
    let head = header(0x24, 200);
    let mut c = open();
    ask(&mut c, Message::SetRelay(true), s(0));
    ask(&mut c, Message::SetRelay(false), s(0));
    c.frame_started(s(60));
    c.check_header(&head, s(60)).unwrap();
    ask(&mut c, Message::GetBlock(GetBlock::Compact(id)), s(61));
    c.frame_read(s(62));
    let event = c.receive(push(), &head, &hash, false, s(60), s(62));
    assert!(matches!(event, Ok(Event::Message(_, Received::Push))));
    c.finish(s(62));
    assert!(!c.is_idle());
    let event = give(&mut c, push(), s(63)).unwrap();
    assert!(matches!(event, Event::Message(_, Received::Answer)));
    assert!(c.is_idle());
}

// ------------------------------------------------------------- honest peers

fn numbered_block(n: u32) -> (Hash32, Message) {
    let mut nonce = [0; 32];
    nonce[..4].copy_from_slice(&n.to_le_bytes());
    let mut raw = nonce.to_vec();
    raw.extend([6; 96]);
    raw.extend(1_800_000_000u64.to_le_bytes());
    raw.extend(0x2010_0000u32.to_le_bytes());
    raw.extend([1, 0, 0, 0, 1]);
    // The smallest transaction: a coinbase with no tag and no output.
    raw.extend([0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let message = Message::decode(Kind::Block, &raw, &hash).unwrap();
    let Message::Block(block) = &message else {
        unreachable!()
    };
    (block_id(&hash, &block.header), message)
}

/// One of two honest nodes, as the simulation sees it.
struct Node {
    connection: Connection,
    /// Frames on their way to this node: first byte, last byte, content, claimed length.
    arriving: std::collections::VecDeque<(Duration, Duration, Message, usize)>,
    /// When its line is free again.
    line_free: Duration,
    /// Blocks still to ask for, and outstanding.
    to_ask: Vec<u32>,
    asked: usize,
    got: usize,
    next_announcement: Duration,
    /// How often a limit made it wait.
    held: usize,
    waited: usize,
}

/// The first node downloads `blocks` full blocks from the second, and if `both` also the other way
/// round, over a line with `rate` bytes per
/// second in each direction and 100 ms of delay. Every 500 ms each announces a transaction. Says
/// why a connection ended, how often C6, C7 or C18 stopped the reading, and how often C23 made an
/// answer wait.
fn honest(rate: u64, blocks: u32, both: bool) -> (Option<String>, usize, usize) {
    let delay = ms(100);
    let node = |side| Node {
        connection: open_at(side, s(0)),
        arriving: Default::default(),
        line_free: s(0),
        to_ask: (0..blocks).rev().collect(),
        asked: 0,
        got: 0,
        next_announcement: s(0),
        held: 0,
        waited: 0,
    };
    let mut nodes = [node(Side::Opened), node(Side::Accepted)];
    if !both {
        nodes[1].to_ask.clear();
        nodes[1].got = blocks as usize;
    }
    let known: std::collections::HashMap<_, _> = (0..blocks).map(numbered_block).collect();
    let mut now = s(0);
    let step = ms(10);
    while nodes.iter().any(|n| n.got < blocks as usize) {
        assert!(now < s(500_000), "no end");
        for i in 0..2 {
            let mut outgoing = Vec::new();
            let n = &mut nodes[i];
            if now.as_millis().is_multiple_of(1_000) {
                if let Err(why) = n.connection.check_time(9, now) {
                    return (Some(format!("{why:?}")), n.held, n.waited);
                }
            }
            // Read. A frame that began while this node was busy starts now.
            if let Some((first, last, _, _)) = n.arriving.front() {
                let (first, last) = (*first, *last);
                if first <= now && first + step > now {
                    // Reading starts with the first byte, if nothing holds it back.
                    if n.connection.may_read(now).is_err() {
                        n.held += 1;
                        // Keep it simple: the whole frame moves back by one step.
                        for f in n.arriving.iter_mut() {
                            f.0 += step;
                            f.1 += step;
                        }
                    } else {
                        let (_, _, m, length) = n.arriving.front().unwrap();
                        n.connection.frame_started(now);
                        let h = header(m.kind().code(), *length);
                        n.connection.check_header(&h, now).unwrap();
                    }
                }
                if last <= now {
                    let (first, _, m, length) = n.arriving.pop_front().unwrap();
                    let h = header(m.kind().code(), length);
                    let is_block = matches!(m, Message::Block(_));
                    n.connection.frame_read(now);
                    n.connection
                        .receive(m, &h, &hash, false, first, now)
                        .unwrap();
                    n.connection.finish(now);
                    if is_block {
                        n.asked -= 1;
                        n.got += 1;
                    }
                }
            }
            // Ask for more, one block at a time.
            while n.asked < 16 {
                let Some(b) = n.to_ask.pop() else { break };
                let request = full(vec![numbered_block(b).0]);
                n.connection.send(&request, now).unwrap();
                n.asked += 1;
            }
            if now >= n.next_announcement {
                n.next_announcement += ms(500);
                let inv = Message::TxInv(ids((now.as_millis() % 60_000) as u16, 1));
                n.connection.send(&inv, now).unwrap();
            }
            // Write.
            'write: {
                if n.line_free > now {
                    break 'write;
                }
                n.connection.frame_sent();
                match n.connection.next(now) {
                    Next::Frame(frame) => {
                        let head = frame[..FRAME_HEADER].try_into().unwrap();
                        let h = FrameHeader::parse(&head, magic(&GENESIS)).unwrap();
                        let payload = &frame[FRAME_HEADER..];
                        let m = Message::decode(h.kind().unwrap(), payload, &hash).unwrap();
                        outgoing.push((m, payload.len()));
                    }
                    Next::Answer(wanted) => {
                        let (m, length) = match wanted {
                            Wanted::Pong(v) => (Message::Pong(v), 8),
                            Wanted::Block(id) => (known[&id].clone(), BLOCK),
                            other => panic!("{other:?}"),
                        };
                        n.connection.answer_started(length as u32, now);
                        outgoing.push((m, length));
                    }
                    Next::Wait(until) => {
                        n.waited += usize::from(until.is_some());
                        break 'write;
                    }
                }
                let (m, length) = outgoing.pop().unwrap();
                let time = Duration::from_nanos((length + 14) as u64 * 1_000_000_000 / rate);
                let (first, last) = (now + delay, now + delay + time);
                n.line_free = now + time;
                nodes[1 - i].arriving.push_back((first, last, m, length));
            }
        }
        now += step;
    }
    let [a, b] = nodes;
    (None, a.held + b.held, a.waited + b.waited)
}

/// Above the slowest speed that the document asks of a peer, 32,768 bytes per second, no limit ends
/// an honest connection or stops the reading. Below it, one has to act.
#[test]
fn honest_peers_at_realistic_speeds() {
    for both in [false, true] {
        for (rate, blocks) in [(36_000, 20), (125_000, 40), (1_250_000, 60)] {
            let result = honest(rate, blocks, both);
            assert_eq!(result, (None, 0, 0), "{rate} bytes/s, both ways: {both}");
        }
        assert!(honest(20_000, 20, both).0.is_some());
        // 100 Mbit/s to one peer: C23 slows it to 2 MiB/s once the burst is used up.
        let (end, held, waited) = honest(12_500_000, 60, both);
        assert_eq!((end, held), (None, 0));
        assert!(waited > 0);
    }
}
