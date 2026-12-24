//! Frames (`docs/p2p-wire.md` §4): a 14-byte header with a checksum, then the payload.

use super::message::{Kind, Malformed, Message};
use super::Violation;
use crate::crc32c::{crc32c, Crc32c};
use core_types::Hash32;
use std::time::Duration;

pub const HEADER_BYTES: usize = 14;

/// Longest payload of an unknown type that is skipped instead of refused (C2).
pub const MAX_UNKNOWN_PAYLOAD: usize = 65_536;

/// The first four bytes of a network's genesis ID.
pub fn magic(genesis_id: &Hash32) -> [u8; 4] {
    let [a, b, c, d, ..] = *genesis_id;
    [a, b, c, d]
}

/// `30 s + bytes / 32,768 s`: the time to receive or send that many payload bytes (C3).
pub fn deadline(bytes: u64) -> Duration {
    const BYTES_PER_SECOND: u64 = 32_768;
    let part = (bytes % BYTES_PER_SECOND) * 1_000_000_000 / BYTES_PER_SECOND;
    Duration::from_secs(30 + bytes / BYTES_PER_SECOND) + Duration::from_nanos(part)
}

/// A frame header with the right magic. Its length is only a claim until
/// [`FrameHeader::verify`] has seen the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub type_code: u16,
    pub length: u32,
    checksum: u32,
}

impl FrameHeader {
    pub fn parse(bytes: &[u8; HEADER_BYTES], magic: [u8; 4]) -> Result<Self, Violation> {
        let [m0, m1, m2, m3, t0, t1, l0, l1, l2, l3, c0, c1, c2, c3] = *bytes;
        if [m0, m1, m2, m3] != magic {
            return Err(Violation::WrongMagic);
        }
        Ok(FrameHeader {
            type_code: u16::from_le_bytes([t0, t1]),
            length: u32::from_le_bytes([l0, l1, l2, l3]),
            checksum: u32::from_le_bytes([c0, c1, c2, c3]),
        })
    }

    /// The message type, or `None` for one this version does not know.
    pub fn kind(&self) -> Option<Kind> {
        Kind::from_code(self.type_code)
    }

    /// Checks the length and the checksum of the payload.
    pub fn verify(&self, payload: &[u8]) -> Result<(), Violation> {
        let whole = u32::try_from(payload.len()) == Ok(self.length);
        if whole && checksum(self.type_code, self.length, payload) == self.checksum {
            Ok(())
        } else {
            Err(Violation::Checksum)
        }
    }

    pub(super) fn fits(&self, max: usize) -> Result<(), Violation> {
        match usize::try_from(self.length) {
            Ok(length) if length <= max => Ok(()),
            _ => Err(Violation::TooLong),
        }
    }
}

fn checksum(type_code: u16, length: u32, payload: &[u8]) -> u32 {
    crc32c(&[&type_code.to_le_bytes(), &length.to_le_bytes(), payload])
}

/// The whole frame of a message. Fails if the message breaks a rule of its type. It does
/// not notice headers that do not follow each other, nor whether the peer asked for the message.
pub fn encode(message: &Message, magic: [u8; 4]) -> Result<Vec<u8>, Malformed> {
    let payload = message.encode_payload()?;
    let type_code = message.kind().code();
    let length = u32::try_from(payload.len()).map_err(|_| Malformed::TooLong)?;
    let mut out = Vec::with_capacity(HEADER_BYTES + payload.len());
    out.extend_from_slice(&header(
        magic,
        type_code,
        length,
        checksum(type_code, length, &payload),
    ));
    out.extend_from_slice(&payload);
    Ok(out)
}

fn header(magic: [u8; 4], type_code: u16, length: u32, checksum: u32) -> [u8; HEADER_BYTES] {
    let [m0, m1, m2, m3] = magic;
    let [t0, t1] = type_code.to_le_bytes();
    let [l0, l1, l2, l3] = length.to_le_bytes();
    let [c0, c1, c2, c3] = checksum.to_le_bytes();
    [m0, m1, m2, m3, t0, t1, l0, l1, l2, l3, c0, c1, c2, c3]
}

/// Makes the header of a frame whose payload is too large to hold in memory (C19). The checksum
/// comes before the payload, so the payload has to be read twice.
#[derive(Debug)]
pub struct HeaderWriter {
    type_code: u16,
    length: u32,
    sum: Crc32c,
}

impl HeaderWriter {
    pub fn new(kind: Kind, length: u32) -> Self {
        let mut sum = Crc32c::new();
        sum.add(&kind.code().to_le_bytes());
        sum.add(&length.to_le_bytes());
        HeaderWriter {
            type_code: kind.code(),
            length,
            sum,
        }
    }

    pub fn add(&mut self, part: &[u8]) {
        self.sum.add(part);
    }

    pub fn finish(self, magic: [u8; 4]) -> [u8; HEADER_BYTES] {
        header(magic, self.type_code, self.length, self.sum.value())
    }
}
