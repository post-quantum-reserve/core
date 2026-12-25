//! Trezor as a signer connected to the phone (`aegis/phone-verifier.md` §3.4):
//! Codec v1 framing, enrollment, address checks, the Bitcoin signing exchange
//! and the backup check, for the Safe 3, Safe 5, Model T and Model One.
//!
//! Written from `aegis/trezor/BRIEF.md` alone; "brief §n" in the comments is a
//! section of it. `aegis/trezor/PROVENANCE.md` records who wrote it and what
//! they had read.
//!
//! The crate has no USB code, no clock and no randomness. The caller moves
//! 64-byte packets: [`Session`] says what to write and reports [`Event`]s, and
//! the caller gives it each packet it reads.
//!
//! * [`Session::enroll`], [`Session::check_address`], [`Session::sign`] and
//!   [`Session::check_backup`] each start a session for one operation. There is
//!   no way to send any other message.
//! * [`Plan`] is what the signing exchange answers from. It needs a MATCH and
//!   the [`ShowQr`](aegis_check::state::ShowQr) permission, which the state
//!   layer makes only after the owner's Confirm is durably written.
//! * Every session ends in one final event. If it ends early, [`End::after`]
//!   says what may still exist or be open, such as a signature.
//!
//! What the caller must do: set a time limit on each wait for
//! [`Event::Connected`] (from the start, and from [`Event::WaitingForDevice`])
//! and on the wait after [`Event::Stopping`], and call
//! [`Session::disconnected`] when one runs out or the cable is unplugged. A
//! step can hold packets and no event, also during those waits: write them,
//! and let the time limit run on.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod device;
mod message;
mod packet;
mod plan;
mod session;
mod wire;

pub use device::{BackupRefusal, Device, DeviceRefusal, Firmware, Model};
pub use message::{plain, Failure, FailureKind, Pin};
pub use packet::{Packet, PacketError, MAX_BODY, PACKET_LEN};
pub use plan::{Plan, PlanError, RequestError};
pub use session::{After, BadAccount, ButtonRequest, End, Event, Misuse, Reason, Session, Step};
pub use wire::BodyError;
