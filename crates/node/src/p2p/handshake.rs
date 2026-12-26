//! The handshake (`docs/p2p-wire.md` §6): one `hello` each way, any `feature` frames, `ready`.

use super::frame::FrameHeader;
use super::message::{Hello, Kind, Message};
use super::session::Session;
use super::Violation;

/// Most `feature` frames one peer may send (C5).
pub const MAX_FEATURES: usize = 32;

/// Which side opened the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Opened,
    Accepted,
}

/// A connection on which the peer has not sent `ready` yet.
#[derive(Debug)]
pub struct Handshake {
    side: Side,
    local: Hello,
    peer: Option<Hello>,
    features: Vec<u16>,
}

/// What to do after a message of the handshake.
#[derive(Debug)]
pub enum Step {
    /// Send these messages, in order, then wait for the next one.
    Continue(Vec<Message>),
    /// Both sides are ready.
    Done(Agreed),
}

/// The result of a handshake.
#[derive(Debug)]
pub struct Agreed {
    pub version: u16,
    pub peer: Hello,
    pub session: Session,
}

impl Handshake {
    /// Starts a handshake, and returns what to send at once. The side that opened the connection
    /// speaks first.
    pub fn start(side: Side, local: Hello) -> (Self, Vec<Message>) {
        let first = match side {
            Side::Opened => vec![Message::Hello(local.clone())],
            Side::Accepted => Vec::new(),
        };
        let handshake = Handshake {
            side,
            local,
            peer: None,
            features: Vec::new(),
        };
        (handshake, first)
    }

    /// Whether the peer may send a frame with this header now. Call it before reserving memory.
    pub fn check_frame(&self, header: &FrameHeader) -> Result<(), Violation> {
        // An unknown type is refused too: only `feature` may carry something new at this point.
        let kind = header.kind().ok_or(Violation::Unexpected)?;
        self.check_kind(kind)?;
        header.fits(kind.max_payload())
    }

    fn check_kind(&self, kind: Kind) -> Result<(), Violation> {
        match (kind, &self.peer) {
            (Kind::Hello, None) | (Kind::Ready, Some(_)) => Ok(()),
            (Kind::Feature, Some(_)) if self.features.len() < MAX_FEATURES => Ok(()),
            (Kind::Feature, Some(_)) => Err(Violation::TooManyFeatures),
            _ => Err(Violation::Unexpected),
        }
    }

    /// Handles a message of the peer. `is_own_nonce` tells whether this node sent that nonce on
    /// any of its connections that are still open.
    pub fn receive(
        &mut self,
        message: Message,
        is_own_nonce: impl Fn(u64) -> bool,
    ) -> Result<Step, Violation> {
        self.check_kind(message.kind())?;
        match (message, &self.peer) {
            (Message::Hello(peer), None) => {
                if peer.genesis_id != self.local.genesis_id {
                    return Err(Violation::WrongNetwork);
                }
                if is_own_nonce(peer.nonce) {
                    return Err(Violation::SelfConnection);
                }
                common_version(&self.local, &peer)?;
                self.peer = Some(peer);
                Ok(Step::Continue(match self.side {
                    Side::Opened => vec![Message::Ready],
                    Side::Accepted => vec![Message::Hello(self.local.clone()), Message::Ready],
                }))
            }
            (Message::Feature(feature), Some(_)) => {
                if self.features.contains(&feature.id) {
                    return Err(Violation::RepeatedFeature);
                }
                // Version 1 defines no feature, so none can be active.
                self.features.push(feature.id);
                Ok(Step::Continue(Vec::new()))
            }
            (Message::Ready, Some(peer)) => Ok(Step::Done(Agreed {
                version: common_version(&self.local, peer)?,
                peer: peer.clone(),
                session: Session::new(self.side),
            })),
            _ => Err(Violation::Unexpected),
        }
    }
}

/// The highest version both sides speak, if both accept it.
fn common_version(a: &Hello, b: &Hello) -> Result<u16, Violation> {
    let version = a.max_version.min(b.max_version);
    if version >= a.min_version.max(b.min_version) {
        Ok(version)
    } else {
        Err(Violation::NoCommonVersion)
    }
}
