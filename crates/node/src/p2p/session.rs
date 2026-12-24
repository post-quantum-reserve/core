//! What a peer may send after the handshake (`docs/p2p-wire.md` §5).
//!
//! A peer answers the requests on a connection in the order they arrived. So the session keeps
//! one queue of expected answers, and an answer must match its front.

use super::frame::{FrameHeader, MAX_UNKNOWN_PAYLOAD};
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
}

/// The state of a connection after the handshake. Times are readings of one monotonic clock.
#[derive(Debug)]
pub struct Session {
    side: Side,
    owed: VecDeque<Owed>,
    push: Push,
    sent_getaddr: bool,
    got_getaddr: bool,
}

impl Session {
    pub(super) fn new(side: Side) -> Self {
        Session {
            side,
            owed: VecDeque::new(),
            push: Push::Off,
            sent_getaddr: false,
            got_getaddr: false,
        }
    }

    /// Records a message this node is about to send. On an error, nothing changes and the
    /// message must not be sent.
    pub fn sending(&mut self, message: &Message, now: Duration) -> Result<(), CannotSend> {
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
            Message::SetRelay(true) => {
                // A push of the block asked for could not be told from the answer.
                if self.owes(Owed::is_compact) {
                    return Err(CannotSend::NotAllowed);
                }
                self.push = Push::On;
            }
            Message::SetRelay(false) => {
                if self.push == Push::On {
                    self.push = Push::Until(now + PUSH_GRACE);
                }
            }
            Message::Ping(nonce) => self.owed.push_back(Owed::Pong(*nonce)),
            Message::GetHeaders(g) => {
                self.room(Owed::is_headers, 1, 1)?;
                self.owed.push_back(Owed::Headers {
                    request_id: g.request_id,
                    locator: g.locator.clone(),
                });
            }
            Message::GetBlock(GetBlock::Full(ids)) => {
                self.room(Owed::is_block, ids.len(), MAX_BLOCKS_ASKED)?;
                self.owed.extend(ids.iter().copied().map(Owed::Block));
            }
            Message::GetBlock(GetBlock::Compact(id)) => {
                if self.may_push(now) {
                    return Err(CannotSend::NotAllowed);
                }
                self.room(Owed::is_block, 1, MAX_BLOCKS_ASKED)?;
                self.owed.push_back(Owed::Compact(*id));
            }
            Message::GetBlockTxn(g) => self.owed.push_back(Owed::BlockTxn {
                block_id: g.block_id,
                count: g.indexes.len(),
            }),
            Message::GetTx(ids) => {
                self.room(Owed::is_tx, ids.len(), MAX_TXS_ASKED)?;
                self.owed.extend(ids.iter().copied().map(Owed::Tx));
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
        Ok(())
    }

    /// Whether the peer may send a frame with this header, which arrived at `arrived`. Call it
    /// before reserving memory. `Ok` for an unknown type means: read the payload and drop it.
    pub fn check_frame(&self, header: &FrameHeader, arrived: Duration) -> Result<(), Violation> {
        let Some(kind) = header.kind() else {
            return header.fits(MAX_UNKNOWN_PAYLOAD);
        };
        let max = match kind {
            Kind::Hello | Kind::Feature | Kind::Ready => return Err(Violation::Unexpected),
            Kind::Headers if !self.owed.front().is_some_and(Owed::is_headers) => {
                MAX_ANNOUNCEMENT_BYTES
            }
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
                let Some(Owed::Headers { locator, .. }) = self.owed.pop_front() else {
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
                let id = block_id(hash, &c.header);
                match self.check_front(|o| matches!(o, Owed::Compact(want) if *want == id)) {
                    Ok(()) => Ok(self.answered(1)),
                    Err(_) if self.may_push(arrived) => Ok(Received::Push),
                    Err(e) => Err(e),
                }
            }
            Message::BlockTxn(b) => {
                self.check_front(
                    |o| matches!(o, Owed::BlockTxn { block_id, .. } if *block_id == b.block_id),
                )?;
                match self.owed.front() {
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
        match self.push {
            Push::Off => false,
            Push::On => true,
            Push::Until(end) => arrived <= end,
        }
    }

    fn owes(&self, is: impl Fn(&Owed) -> bool) -> bool {
        self.owed.iter().any(is)
    }

    /// Whether `more` further requests stay within `max` outstanding ones.
    fn room(&self, is: impl Fn(&Owed) -> bool, more: usize, max: usize) -> Result<(), CannotSend> {
        let outstanding = self.owed.iter().filter(|o| is(o)).count();
        if outstanding + more <= max {
            Ok(())
        } else {
            Err(CannotSend::TooManyOutstanding)
        }
    }

    /// Whether the oldest request is the one that `is` describes.
    fn check_front(&self, is: impl Fn(&Owed) -> bool) -> Result<(), Violation> {
        match self.owed.front() {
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
                .all(|(i, o)| is(i, o));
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
