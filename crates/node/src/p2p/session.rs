//! What a peer may send after the handshake (`docs/p2p-wire.md` §5).
//!
//! A peer answers the requests on a connection in the order they arrived. So the session keeps
//! one queue of expected answers, and an answer must match its front. It also keeps the time by
//! which each answer has to be complete (C13).

use super::frame::{self, FrameHeader, MAX_UNKNOWN_PAYLOAD};
use super::handshake::Side;
use super::message::{GetBlock, Kind, Message, NotFound, MAX_ANNOUNCEMENT_BYTES};
use super::Violation;
use core_types::codec::block_id;
use core_types::Hash32;
use std::collections::VecDeque;
use std::time::Duration;

/// Most blocks requested from one peer and not yet received, compact ones included (C12).
pub const MAX_BLOCKS_ASKED: usize = 16;
/// Most transactions requested from one peer and not yet received (C14).
pub const MAX_TXS_ASKED: usize = 16;
/// How long a push is still accepted after `setrelay` with mode `0`.
pub const PUSH_GRACE: Duration = Duration::from_secs(60);
/// How long a `pong` may take once the peer owes nothing before it.
pub const PONG_TIME: Duration = Duration::from_secs(60);

/// One answer the peer owes.
#[derive(Debug, PartialEq, Eq)]
enum Owed {
    Pong(u64),
    Headers {
        request_id: u32,
        locator: Vec<Hash32>,
    },
    Block(Hash32),
    /// May also be answered with a full block.
    Compact(Hash32),
    BlockTxn {
        block_id: Hash32,
        count: usize,
    },
    Tx(Hash32),
}

/// A request that has not been answered.
#[derive(Debug)]
struct Request {
    owed: Owed,
    /// Whether the request has left, so that its time runs.
    sent: bool,
    /// When the answer must be complete. `None` for a `pong` with another answer before it.
    due: Option<Duration>,
}

/// A message that [`Session::queue`] has recorded. Hand it to [`Session::sent`] when the message
/// goes out.
#[derive(Debug)]
#[must_use]
pub struct Queued(Effect);

#[derive(Debug, Clone, Copy)]
enum Effect {
    None,
    /// The peer owes this many more answers.
    Requests(usize),
    SetRelay(bool),
}

/// Whether the peer may push compact blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Push {
    Off,
    On,
    /// Switched off, but one that crossed with `setrelay` is accepted until then.
    Until(Duration),
}

/// How a message of the peer relates to what this node asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Received {
    /// The answer to a request. It counts in no budget for unasked data.
    Answer,
    /// A compact block from a peer selected to push them.
    Push,
    /// Something the peer may send by itself: a request, an announcement or a setting.
    Unasked,
    /// To be dropped and charged to the peer's budget.
    Ignore,
}

/// Why this node may not send a message now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CannotSend {
    /// Too many requests of this type are outstanding.
    TooManyOutstanding,
    /// The message is not allowed in this state or from this side.
    NotAllowed,
    /// Too much waits to be sent. The peer reads too slowly.
    QueueFull,
    /// The connection has ended.
    Gone,
}

/// The state of a connection after the handshake. Times are readings of one monotonic clock.
#[derive(Debug)]
pub struct Session {
    side: Side,
    owed: VecDeque<Request>,
    push: Push,
    /// `setrelay` messages with mode `1` that are queued and have not left.
    queued_pushes: usize,
    sent_getaddr: bool,
    got_getaddr: bool,
}

impl Session {
    pub(super) fn new(side: Side) -> Self {
        Session {
            side,
            owed: VecDeque::new(),
            push: Push::Off,
            queued_pushes: 0,
            sent_getaddr: false,
            got_getaddr: false,
        }
    }

    /// Records a message this node sends now. On an error, nothing changes and the message must
    /// not be sent.
    pub fn sending(&mut self, message: &Message, now: Duration) -> Result<(), CannotSend> {
        let queued = self.queue(message, now)?;
        self.sent(queued, now);
        Ok(())
    }

    /// Records a message that waits behind others. The order of these calls must be the order in
    /// which the messages leave. On an error, nothing changes and the message must not be sent.
    pub fn queue(&mut self, message: &Message, now: Duration) -> Result<Queued, CannotSend> {
        let before = self.owed.len();
        match message {
            Message::Hello(_) | Message::Feature(_) | Message::Ready => {
                return Err(CannotSend::NotAllowed)
            }
            Message::GetAddr => {
                if self.side != Side::Opened || self.sent_getaddr {
                    return Err(CannotSend::NotAllowed);
                }
                self.sent_getaddr = true;
            }
            Message::SetRelay(on) => {
                if *on {
                    // A push of the block asked for could not be told from the answer.
                    if self.owes(Owed::is_compact) {
                        return Err(CannotSend::NotAllowed);
                    }
                    self.queued_pushes += 1;
                }
                return Ok(Queued(Effect::SetRelay(*on)));
            }
            Message::Ping(nonce) => self.ask(Owed::Pong(*nonce)),
            Message::GetHeaders(g) => {
                self.room(Owed::is_headers, 1, 1)?;
                self.ask(Owed::Headers {
                    request_id: g.request_id,
                    locator: g.locator.clone(),
                });
            }
            Message::GetBlock(GetBlock::Full(ids)) => {
                self.room(Owed::is_block, ids.len(), MAX_BLOCKS_ASKED)?;
                ids.iter().for_each(|id| self.ask(Owed::Block(*id)));
            }
            Message::GetBlock(GetBlock::Compact(id)) => {
                if self.may_push(now) {
                    return Err(CannotSend::NotAllowed);
                }
                self.room(Owed::is_block, 1, MAX_BLOCKS_ASKED)?;
                self.ask(Owed::Compact(*id));
            }
            Message::GetBlockTxn(g) => self.ask(Owed::BlockTxn {
                block_id: g.block_id,
                count: g.indexes.len(),
            }),
            Message::GetTx(ids) => {
                self.room(Owed::is_tx, ids.len(), MAX_TXS_ASKED)?;
                ids.iter().for_each(|id| self.ask(Owed::Tx(*id)));
            }
            Message::Pong(_)
            | Message::Addr(_)
            | Message::Headers(_)
            | Message::Block(_)
            | Message::CmpctBlock(_)
            | Message::BlockTxn(_)
            | Message::TxInv(_)
            | Message::Tx(_)
            | Message::FeeFilter(_)
            | Message::NotFound(_) => {}
        }
        Ok(Queued(match self.owed.len() - before {
            0 => Effect::None,
            asked => Effect::Requests(asked),
        }))
    }

    /// Starts the clock of a queued message: it goes out now. Waiting behind a large answer to the
    /// peer is not the peer's delay.
    pub fn sent(&mut self, queued: Queued, now: Duration) {
        match queued.0 {
            Effect::None => {}
            Effect::SetRelay(true) => {
                self.queued_pushes -= 1;
                self.push = Push::On;
            }
            Effect::SetRelay(false) => {
                if self.push == Push::On {
                    self.push = Push::Until(now + PUSH_GRACE);
                }
            }
            Effect::Requests(asked) => {
                let first = self.owed.iter().filter(|r| r.sent).count();
                let set = self.owed.iter().take(first + asked);
                let bytes = set.map(|r| r.owed.largest_answer() as u64).sum();
                for request in self.owed.iter_mut().skip(first).take(asked) {
                    request.sent = true;
                    // A pong gets its time once it is the next answer.
                    if !matches!(request.owed, Owed::Pong(_)) {
                        request.due = Some(now + frame::deadline(bytes));
                    }
                }
                self.start_pong(now);
            }
        }
    }

    /// The node is ready for the next frame, after it spent `own` on its own work, such as waiting
    /// for memory. The peer gets that time back.
    pub fn ready(&mut self, own: Duration, now: Duration) {
        for due in self.owed.iter_mut().filter_map(|r| r.due.as_mut()) {
            *due += own;
        }
        self.start_pong(now);
    }

    /// Whether an answer is late (C13, and the time for a `pong`).
    pub fn overdue(&self, now: Duration) -> bool {
        self.owed.iter().any(|r| r.due.is_some_and(|due| now > due))
    }

    fn start_pong(&mut self, now: Duration) {
        if let Some(next) = self.owed.front_mut() {
            if next.sent && next.due.is_none() {
                next.due = Some(now + PONG_TIME);
            }
        }
    }

    /// Whether the peer may send a frame with this header, which arrived at `arrived`. Call it
    /// before reserving memory. `Ok` for an unknown type means: read the payload and drop it.
    pub fn check_frame(&self, header: &FrameHeader, arrived: Duration) -> Result<(), Violation> {
        let Some(kind) = header.kind() else {
            return header.fits(MAX_UNKNOWN_PAYLOAD);
        };
        let max = match kind {
            Kind::Hello | Kind::Feature | Kind::Ready => return Err(Violation::Unexpected),
            Kind::Headers if !self.front().is_some_and(Owed::is_headers) => MAX_ANNOUNCEMENT_BYTES,
            _ => kind.max_payload(),
        };
        // New requests join the back, so the front stays the same while the payload arrives.
        match kind {
            Kind::Block => self.check_front(Owed::is_block)?,
            Kind::CmpctBlock if !self.may_push(arrived) => self.check_front(Owed::is_compact)?,
            Kind::BlockTxn => self.check_front(|o| matches!(o, Owed::BlockTxn { .. }))?,
            Kind::Tx => self.check_front(Owed::is_tx)?,
            _ => {}
        }
        header.fits(max)
    }

    /// Whether a `block` with this ID is the next answer. The first 144 bytes of the payload are
    /// enough to know the ID, so a wrong block can be refused before the rest is read.
    pub fn check_block_id(&self, id: &Hash32) -> Result<(), Violation> {
        self.check_front(|o| matches!(o, Owed::Block(want) | Owed::Compact(want) if want == id))
    }

    /// Handles a message whose frame header arrived at `arrived` and passed
    /// [`Session::check_frame`]. `hash(tag, data)` must return `SHA3-256(tag ‖ data)`.
    pub fn receive<H: Fn(u8, &[u8]) -> Hash32>(
        &mut self,
        message: &Message,
        hash: &H,
        arrived: Duration,
    ) -> Result<Received, Violation> {
        match message {
            Message::Hello(_) | Message::Feature(_) | Message::Ready => Err(Violation::Unexpected),
            Message::GetAddr => {
                // Only the side that opened the connection may ask, and only once (C9).
                let answer = self.side == Side::Accepted && !self.got_getaddr;
                self.got_getaddr = true;
                Ok(if answer {
                    Received::Unasked
                } else {
                    Received::Ignore
                })
            }
            Message::Headers(h) if h.request_id != 0 => {
                self.check_front(
                    |o| matches!(o, Owed::Headers { request_id, .. } if *request_id == h.request_id),
                )?;
                let answered = self.owed.pop_front().map(|r| r.owed);
                let Some(Owed::Headers { locator, .. }) = answered else {
                    return Err(Violation::Unasked);
                };
                match h.headers.first() {
                    Some(first) if !locator.contains(&first.prev_hash) => {
                        Err(Violation::NotOnLocator)
                    }
                    _ => Ok(Received::Answer),
                }
            }
            Message::Block(b) => {
                self.check_block_id(&block_id(hash, &b.header))?;
                Ok(self.answered(1))
            }
            Message::CmpctBlock(c) => {
                // The same order as in `check_frame`. A request with form 1 leaves only when the
                // peer may no longer push, so what arrived before that is no answer to it.
                if self.may_push(arrived) {
                    return Ok(Received::Push);
                }
                let id = block_id(hash, &c.header);
                self.check_front(|o| matches!(o, Owed::Compact(want) if *want == id))?;
                Ok(self.answered(1))
            }
            Message::BlockTxn(b) => {
                self.check_front(
                    |o| matches!(o, Owed::BlockTxn { block_id, .. } if *block_id == b.block_id),
                )?;
                match self.front() {
                    Some(Owed::BlockTxn { count, .. }) if *count == b.txs.len() => {
                        Ok(self.answered(1))
                    }
                    _ => Err(Violation::WrongCount),
                }
            }
            Message::Tx(tx) => {
                let id = core_types::codec::wtxid(hash, tx);
                self.check_front(|o| *o == Owed::Tx(id))?;
                Ok(self.answered(1))
            }
            Message::Pong(nonce) => self.answered_if_owed(1, |_, o| *o == Owed::Pong(*nonce)),
            Message::NotFound(NotFound::Blocks(ids)) => self.answered_if_owed(
                ids.len(),
                |i, o| matches!(o, Owed::Block(id) | Owed::Compact(id) if ids.get(i) == Some(id)),
            ),
            Message::NotFound(NotFound::Transactions(ids)) => self.answered_if_owed(
                ids.len(),
                |i, o| matches!(o, Owed::Tx(id) if ids.get(i) == Some(id)),
            ),
            Message::NotFound(NotFound::BlockTxn(id)) => self.answered_if_owed(
                1,
                |_, o| matches!(o, Owed::BlockTxn { block_id, .. } if block_id == id),
            ),
            Message::Ping(_)
            | Message::Addr(_)
            | Message::GetHeaders(_)
            | Message::Headers(_)
            | Message::GetBlock(_)
            | Message::GetBlockTxn(_)
            | Message::SetRelay(_)
            | Message::TxInv(_)
            | Message::GetTx(_)
            | Message::FeeFilter(_) => Ok(Received::Unasked),
        }
    }

    /// Whether every request has been answered.
    pub fn is_idle(&self) -> bool {
        self.owed.is_empty()
    }

    fn may_push(&self, arrived: Duration) -> bool {
        if self.queued_pushes > 0 {
            return true;
        }
        match self.push {
            Push::Off => false,
            Push::On => true,
            Push::Until(end) => arrived <= end,
        }
    }

    fn owes(&self, is: impl Fn(&Owed) -> bool) -> bool {
        self.owed.iter().any(|r| is(&r.owed))
    }

    fn front(&self) -> Option<&Owed> {
        self.owed.front().map(|r| &r.owed)
    }

    fn ask(&mut self, owed: Owed) {
        self.owed.push_back(Request {
            owed,
            sent: false,
            due: None,
        });
    }

    /// Whether `more` further requests stay within `max` outstanding ones.
    fn room(&self, is: impl Fn(&Owed) -> bool, more: usize, max: usize) -> Result<(), CannotSend> {
        let outstanding = self.owed.iter().filter(|r| is(&r.owed)).count();
        if outstanding + more <= max {
            Ok(())
        } else {
            Err(CannotSend::TooManyOutstanding)
        }
    }

    /// Whether the oldest request is the one that `is` describes.
    fn check_front(&self, is: impl Fn(&Owed) -> bool) -> Result<(), Violation> {
        match self.front() {
            Some(front) if is(front) => Ok(()),
            _ if self.owes(is) => Err(Violation::OutOfOrder),
            _ => Err(Violation::Unasked),
        }
    }

    fn answered(&mut self, count: usize) -> Received {
        self.owed.drain(..count);
        Received::Answer
    }

    /// For the messages that are only dropped if they answer nothing. `is(i, owed)` tells whether
    /// element `i` of the message answers `owed`.
    fn answered_if_owed(
        &mut self,
        count: usize,
        is: impl Fn(usize, &Owed) -> bool,
    ) -> Result<Received, Violation> {
        let in_order = self.owed.len() >= count
            && self
                .owed
                .iter()
                .take(count)
                .enumerate()
                .all(|(i, r)| is(i, &r.owed));
        if in_order {
            Ok(self.answered(count))
        } else if self.owes(|o| (0..count).any(|i| is(i, o))) {
            Err(Violation::OutOfOrder)
        } else {
            Ok(Received::Ignore)
        }
    }
}

impl Owed {
    /// Payload bytes of the largest answer (C13).
    fn largest_answer(&self) -> usize {
        match self {
            Owed::Pong(_) => Kind::Pong,
            Owed::Headers { .. } => Kind::Headers,
            // A compact block may be answered with a full one.
            Owed::Block(_) | Owed::Compact(_) => Kind::Block,
            Owed::BlockTxn { .. } => Kind::BlockTxn,
            Owed::Tx(_) => Kind::Tx,
        }
        .max_payload()
    }

    fn is_headers(&self) -> bool {
        matches!(self, Owed::Headers { .. })
    }

    fn is_block(&self) -> bool {
        matches!(self, Owed::Block(_) | Owed::Compact(_))
    }

    fn is_compact(&self) -> bool {
        matches!(self, Owed::Compact(_))
    }

    fn is_tx(&self) -> bool {
        matches!(self, Owed::Tx(_))
    }
}
