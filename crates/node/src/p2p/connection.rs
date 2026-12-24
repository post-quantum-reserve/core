//! One connection as a state machine: what may be read or sent now, and which time limit has
//! passed (`docs/p2p-wire.md` §§4, 5 and 11.1). It opens no socket and reads no clock. The threads
//! in [`super::network`] drive it, and the tests can do so at any speed.
//!
//! For each frame that arrives, the reader calls in this order: [`Connection::may_read`],
//! [`Connection::frame_started`], [`Connection::check_header`], [`Connection::frame_read`],
//! [`Connection::receive`] and [`Connection::finish`]. The writer calls [`Connection::next`], then
//! [`Connection::answer_started`] for an answer, and [`Connection::frame_sent`].

use super::budget::{Bucket, Budgets};
use super::frame::{deadline, encode, FrameHeader};
use super::handshake::{Agreed, Handshake, Side, Step};
use super::message::{
    AddrEntry, GetBlock, GetBlockTxn, GetHeaders, Headers, Hello, Kind, Malformed, Message,
    MAX_ANNOUNCEMENT_BYTES,
};
use super::session::{CannotSend, Queued, Received, Session};
use super::Violation;
use core_types::Hash32;
use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// Time for the whole handshake, the opening of the connection included (C4).
pub const HANDSHAKE_TIME: Duration = Duration::from_secs(30);
/// Requests of a peer that wait for an answer (C18). An honest peer never has as many: C10, C12 and
/// C14 allow it 33, and a `ping`, a `getaddr` and three `getblocktxn` can come on top.
pub const MAX_WAITING: usize = 40;
/// Answer bytes of one connection held in memory (C19), and the same for this node's own messages
/// (C24).
pub const MAX_QUEUED_BYTES: usize = 262_144;
/// What a queued frame counts in addition to its bytes, for the memory around it.
const PER_QUEUED: usize = 64;
/// Answer bytes sent to a peer: burst, and bytes per 10 seconds (C23).
const ANSWERED_BYTES: (u64, u64) = (32 << 20, 20 << 20);
/// A `ping` goes out after this long without a frame.
pub const PING_AFTER: Duration = Duration::from_secs(120);

/// Why a connection ended.
#[derive(Debug)]
pub enum Closed {
    /// The peer broke a rule.
    Violation(Violation),
    /// The handshake took too long (C4).
    HandshakeTime,
    /// A frame took too long to arrive (C3).
    ReceiveTime,
    /// The peer took too long to read a frame (C3).
    SendTime,
    /// An answer took too long (C13, or the `pong`).
    AnswerTime,
    /// The peer closed the connection, or it could not be opened, or it failed.
    Io(std::io::Error),
    /// Another connection took its place, or there was none for it (G1, G3).
    NoRoom,
    /// This node chose to end it.
    Here,
    /// This node could not do its part, such as read a block from its disk.
    Failure,
}

impl From<Violation> for Closed {
    fn from(v: Violation) -> Self {
        Closed::Violation(v)
    }
}

impl fmt::Display for Closed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "connection ended: {self:?}")
    }
}

/// One thing a peer has asked for. A request for several blocks or transactions becomes several.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Wanted {
    Pong(u64),
    Addresses,
    Headers(GetHeaders),
    Block(Hash32),
    /// One of the last 10 blocks in compact form, or an older one in full.
    Compact(Hash32),
    BlockTxn(GetBlockTxn),
    Tx(Hash32),
}

/// What the reader has to pass on.
#[derive(Debug)]
pub enum Event {
    /// Nothing.
    Nothing,
    /// The handshake ended.
    Ready(Hello),
    /// Addresses within C8, and how many entries the message had.
    Addresses(Vec<AddrEntry>, usize),
    Message(Message, Received),
}

/// What the writer has to do.
#[derive(Debug)]
pub enum Next {
    /// Write this frame.
    Frame(Vec<u8>),
    /// Find the answer, then write it.
    Answer(Wanted),
    /// Nothing before this time. `None` if only a message or a request can bring work.
    Wait(Option<Duration>),
}

/// Why a frame may not be read yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    /// Too much arrived without being asked for (C6, C7). It may go on at this time, if no other
    /// connection of the same address uses the budget first.
    Until(Duration),
    /// Too many requests of the peer wait for an answer (C18).
    Answers,
}

#[derive(Debug)]
enum Phase {
    Handshake(Handshake),
    Open(Session),
}

/// A frame on its way.
#[derive(Debug, Clone, Copy)]
struct Moving {
    since: Duration,
    length: u32,
}

impl Moving {
    fn is_late(this: Option<Self>, now: Duration) -> bool {
        this.is_some_and(|m| now > m.since + deadline(m.length.into()))
    }
}

/// A frame of this node's own that waits to be sent.
#[derive(Debug)]
struct Own {
    /// What to tell the session when it leaves. `None` during the handshake.
    queued: Option<Queued>,
    is_ping: bool,
    frame: Vec<u8>,
}

const _: () = assert!(std::mem::size_of::<Own>() <= PER_QUEUED);

/// The state of one connection.
#[derive(Debug)]
pub struct Connection {
    phase: Phase,
    opened: Duration,
    budgets: Arc<Mutex<Budgets>>,
    reading: Option<Moving>,
    /// Length of the frame being read, if it is no answer or push and has not been charged.
    uncharged: Option<u32>,
    /// Since when the node, not the peer, has been the one that takes time.
    own_work: Option<Duration>,
    last_frame: Duration,
    queue: VecDeque<Own>,
    queued_bytes: usize,
    /// Requests of the peer, oldest first, and how many parts of the oldest are answered.
    requests: VecDeque<Message>,
    parts_done: usize,
    answering: bool,
    answered_bytes: Bucket,
    writing: Option<Moving>,
    ping_waits: bool,
    ping_sent: Duration,
    lowest_ping: Option<Duration>,
    magic: [u8; 4],
}

impl Connection {
    /// A connection that began to open at `now`.
    pub fn new(
        side: Side,
        local: Hello,
        budgets: Arc<Mutex<Budgets>>,
        now: Duration,
    ) -> Result<Self, Malformed> {
        let magic = super::frame::magic(&local.genesis_id);
        let (handshake, first) = Handshake::start(side, local);
        let mut new = Connection {
            phase: Phase::Handshake(handshake),
            opened: now,
            budgets,
            reading: None,
            uncharged: None,
            own_work: None,
            last_frame: now,
            queue: VecDeque::new(),
            queued_bytes: 0,
            requests: VecDeque::new(),
            parts_done: 0,
            answering: false,
            answered_bytes: Bucket::new(ANSWERED_BYTES.0, ANSWERED_BYTES.1, now),
            writing: None,
            ping_waits: false,
            ping_sent: now,
            lowest_ping: None,
            magic,
        };
        new.push_all(&first)?;
        Ok(new)
    }

    // ------------------------------------------------------------ reading

    /// Whether the next frame may be read now.
    pub fn may_read(&mut self, now: Duration) -> Result<(), Hold> {
        if self.requests.len() >= MAX_WAITING {
            return Err(Hold::Answers);
        }
        let open = self.with_budgets(|b| b.open_at(now));
        if open > now {
            return Err(Hold::Until(open));
        }
        Ok(())
    }

    /// The first byte of a frame has arrived.
    pub fn frame_started(&mut self, now: Duration) {
        self.reading = Some(Moving {
            since: now,
            length: 0,
        });
    }

    /// The header has arrived. Whether the peer may send such a frame now.
    pub fn check_header(&mut self, header: &FrameHeader, now: Duration) -> Result<(), Violation> {
        match &self.phase {
            Phase::Handshake(h) => h.check_frame(header)?,
            Phase::Open(s) => s.check_frame(header, now)?,
        }
        if let Some(reading) = &mut self.reading {
            reading.length = header.length;
        }
        // The session has let the first four through only as an answer or a push.
        let asked = match header.kind() {
            Some(Kind::Block | Kind::BlockTxn | Kind::CmpctBlock | Kind::Tx) => true,
            Some(Kind::Headers) => header.length as usize > MAX_ANNOUNCEMENT_BYTES,
            _ => false,
        };
        self.uncharged = (!asked).then_some(header.length);
        Ok(())
    }

    /// Whether a block with this ID is the next answer.
    pub fn check_block_id(&self, id: &Hash32) -> Result<(), Violation> {
        match &self.phase {
            Phase::Handshake(_) => Err(Violation::Unexpected),
            Phase::Open(s) => s.check_block_id(id),
        }
    }

    /// From now until [`Connection::finish`] or [`Connection::resume`], the peer's time stands
    /// still.
    pub fn pause(&mut self, now: Duration) {
        self.own_work.get_or_insert(now);
    }

    /// The payload can be read. The time since [`Connection::pause`] does not count.
    pub fn resume(&mut self, now: Duration) {
        let Some(since) = self.own_work.take() else {
            return;
        };
        let own = now.saturating_sub(since);
        if let Some(reading) = &mut self.reading {
            reading.since += own;
        }
        if let Phase::Open(session) = &mut self.phase {
            session.ready(own, now);
        }
    }

    /// The whole frame has arrived. What follows is the node's own work.
    pub fn frame_read(&mut self, now: Duration) {
        self.reading = None;
        self.last_frame = now;
        self.pause(now);
    }

    /// The frame broke a rule or did not arrive whole, and the connection ends. It is charged all
    /// the same, or a peer could connect again and repeat it for nothing.
    pub fn frame_failed(&mut self, now: Duration) {
        if let Some(length) = self.uncharged {
            self.charge(length, now);
        }
    }

    /// The node is done with the frame.
    pub fn finish(&mut self, now: Duration) {
        self.resume(now);
    }

    /// Charges a frame that nobody asked for, or whose content was of no use (C6, C7).
    pub fn charge(&mut self, payload: u32, now: Duration) {
        self.uncharged = None;
        self.with_budgets(|b| b.charge(payload, now));
    }

    /// Handles the message of the frame with this header, which arrived at `arrived`.
    /// `is_own_nonce` tells whether this node sent the nonce of a `hello` itself.
    pub fn receive<H: Fn(u8, &[u8]) -> Hash32>(
        &mut self,
        message: Message,
        header: &FrameHeader,
        hash: &H,
        is_own_nonce: bool,
        arrived: Duration,
        now: Duration,
    ) -> Result<Event, Closed> {
        let session = match &mut self.phase {
            Phase::Handshake(handshake) => {
                let step = handshake.receive(message, |_| is_own_nonce)?;
                self.charge(header.length, now);
                return match step {
                    Step::Continue(messages) => {
                        self.push_all(&messages).map_err(|_| Closed::Failure)?;
                        Ok(Event::Nothing)
                    }
                    Step::Done(Agreed { peer, session, .. }) => {
                        self.phase = Phase::Open(session);
                        Ok(Event::Ready(peer))
                    }
                };
            }
            Phase::Open(session) => session,
        };
        let received = session.receive(&message, hash, arrived)?;
        if matches!(received, Received::Unasked | Received::Ignore) {
            self.charge(header.length, now);
        }
        self.uncharged = None;
        if received == Received::Ignore {
            return Ok(Event::Nothing);
        }
        Ok(match message {
            Message::Ping(_)
            | Message::GetAddr
            | Message::GetHeaders(_)
            | Message::GetBlock(_)
            | Message::GetBlockTxn(_)
            | Message::GetTx(_) => {
                self.requests.push_back(message);
                Event::Nothing
            }
            Message::Pong(_) => {
                self.ping_waits = false;
                let time = arrived.saturating_sub(self.ping_sent);
                self.lowest_ping = Some(self.lowest_ping.map_or(time, |l| l.min(time)));
                Event::Nothing
            }
            Message::Addr(mut entries) => {
                let sent = entries.len();
                entries.truncate(self.with_budgets(|b| b.addresses(sent, now)));
                Event::Addresses(entries, sent)
            }
            message => Event::Message(message, received),
        })
    }

    /// A frame of a type this version does not know was read and dropped.
    pub fn receive_unknown(&mut self, header: &FrameHeader, now: Duration) {
        self.charge(header.length, now);
    }

    // ------------------------------------------------------------ writing

    /// Queues a message of this node's own: a request, an announcement, a push or a setting.
    /// Answers do not go this way, because they have an order.
    pub fn send(&mut self, message: &Message, now: Duration) -> Result<(), CannotSend> {
        let Phase::Open(session) = &mut self.phase else {
            return Err(CannotSend::NotAllowed);
        };
        let own = match message {
            Message::GetAddr
            | Message::Addr(_)
            | Message::GetHeaders(_)
            | Message::GetBlock(_)
            | Message::GetBlockTxn(_)
            | Message::GetTx(_)
            | Message::SetRelay(_)
            | Message::CmpctBlock(_)
            | Message::TxInv(_)
            | Message::FeeFilter(_) => true,
            Message::Headers(Headers { request_id, .. }) => *request_id == 0,
            _ => false,
        };
        if !own {
            return Err(CannotSend::NotAllowed);
        }
        let frame = encode(message, self.magic).map_err(|_| CannotSend::NotAllowed)?;
        if !self.queue.is_empty() && self.queued_bytes + frame.len() + PER_QUEUED > MAX_QUEUED_BYTES
        {
            return Err(CannotSend::QueueFull);
        }
        let queued = session.queue(message, now)?;
        self.push(Some(queued), false, frame);
        Ok(())
    }

    /// What to write next. This node's own messages go first, so that a slow answer does not hold
    /// up its requests.
    pub fn next(&mut self, now: Duration) -> Next {
        if let Some(own) = self.queue.pop_front() {
            let frame = own.frame;
            self.queued_bytes -= frame.len() + PER_QUEUED;
            if let (Some(queued), Phase::Open(session)) = (own.queued, &mut self.phase) {
                session.sent(queued, now);
            }
            if own.is_ping {
                self.ping_sent = now;
            }
            self.writing = Some(Moving {
                since: now,
                length: payload_length(frame.len()),
            });
            return Next::Frame(frame);
        }
        let Some(request) = self.requests.front() else {
            return Next::Wait(None);
        };
        let open = self.answered_bytes.open_at(now);
        if open > now {
            return Next::Wait(Some(open));
        }
        let part = self.parts_done;
        let wanted = match request {
            Message::Ping(nonce) => Some(Wanted::Pong(*nonce)),
            Message::GetHeaders(g) => Some(Wanted::Headers(g.clone())),
            Message::GetBlock(GetBlock::Full(ids)) => ids.get(part).copied().map(Wanted::Block),
            Message::GetBlock(GetBlock::Compact(id)) => Some(Wanted::Compact(*id)),
            Message::GetBlockTxn(g) => Some(Wanted::BlockTxn(g.clone())),
            Message::GetTx(ids) => ids.get(part).copied().map(Wanted::Tx),
            _ => Some(Wanted::Addresses),
        };
        let parts = match request {
            Message::GetBlock(GetBlock::Full(ids)) | Message::GetTx(ids) => ids.len(),
            _ => 1,
        };
        self.parts_done += 1;
        if self.parts_done >= parts {
            // It still waits for this answer, and counts in C18 until that has left.
            self.answering = true;
        }
        wanted.map_or(Next::Wait(None), Next::Answer)
    }

    /// An answer with a payload of this length starts to go out.
    pub fn answer_started(&mut self, length: u32, now: Duration) {
        self.answered_bytes.charge(length.into(), now);
        self.writing = Some(Moving { since: now, length });
    }

    /// The frame that [`Connection::next`] gave has left, or its request needs no answer.
    pub fn frame_sent(&mut self) {
        self.writing = None;
        if std::mem::take(&mut self.answering) {
            self.requests.pop_front();
            self.parts_done = 0;
        }
    }

    // ------------------------------------------------------------ time

    /// Whether a time limit has passed. A `ping` is queued here when the peer has been silent; it
    /// carries `nonce`.
    pub fn check_time(&mut self, nonce: u64, now: Duration) -> Result<(), Closed> {
        if Moving::is_late(self.writing, now) {
            return Err(Closed::SendTime);
        }
        let own_work = self.own_work.is_some();
        match &mut self.phase {
            Phase::Handshake(_) if now > self.opened + HANDSHAKE_TIME => {
                return Err(Closed::HandshakeTime)
            }
            _ if own_work => return Ok(()),
            _ if Moving::is_late(self.reading, now) => return Err(Closed::ReceiveTime),
            Phase::Open(session) if session.overdue(now) => return Err(Closed::AnswerTime),
            Phase::Open(session) => {
                let silent = self.reading.is_none() && now >= self.last_frame + PING_AFTER;
                if silent && !self.ping_waits {
                    let ping = Message::Ping(nonce);
                    let queued = session.queue(&ping, now);
                    if let (Ok(queued), Ok(frame)) = (queued, encode(&ping, self.magic)) {
                        self.ping_waits = true;
                        self.push(Some(queued), true, frame);
                    }
                }
            }
            Phase::Handshake(_) => {}
        }
        Ok(())
    }

    pub fn lowest_ping(&self) -> Option<Duration> {
        self.lowest_ping
    }

    /// Whether a frame is arriving or being handled, and whether one is leaving.
    pub fn moving(&self) -> (bool, bool) {
        let arriving = self.reading.is_some() || self.own_work.is_some();
        (arriving, self.writing.is_some())
    }

    /// Whether every request of this node has been answered.
    pub fn is_idle(&self) -> bool {
        match &self.phase {
            Phase::Handshake(_) => false,
            Phase::Open(session) => session.is_idle(),
        }
    }

    fn push_all(&mut self, messages: &[Message]) -> Result<(), Malformed> {
        for message in messages {
            let frame = encode(message, self.magic)?;
            self.push(None, false, frame);
        }
        Ok(())
    }

    fn push(&mut self, queued: Option<Queued>, is_ping: bool, frame: Vec<u8>) {
        self.queued_bytes += frame.len() + PER_QUEUED;
        self.queue.push_back(Own {
            queued,
            is_ping,
            frame,
        });
    }

    fn with_budgets<T>(&self, f: impl FnOnce(&mut Budgets) -> T) -> T {
        f(&mut self.budgets.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

fn payload_length(frame: usize) -> u32 {
    u32::try_from(frame.saturating_sub(super::frame::HEADER_BYTES)).unwrap_or(u32::MAX)
}
