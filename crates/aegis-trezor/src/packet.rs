//! Codec v1 packets (brief §3): 64 bytes each, zero padded.

use alloc::vec::Vec;
use zeroize::Zeroize;

pub const PACKET_LEN: usize = 64;
/// The longest message body accepted from the device.
pub const MAX_BODY: usize = 65_536;

const MARK: u8 = 0x3f;
const FIRST: [u8; 3] = [0x3f, 0x23, 0x23];
const FIRST_BODY: usize = PACKET_LEN - 9;
const NEXT_BODY: usize = PACKET_LEN - 1;

/// One packet to write to the device. It can hold a PIN entry, so it is
/// cleared when dropped and its `Debug` output shows no bytes.
#[derive(PartialEq, Eq)]
pub struct Packet([u8; PACKET_LEN]);

impl Packet {
    pub fn as_bytes(&self) -> &[u8; PACKET_LEN] {
        &self.0
    }
}

impl Drop for Packet {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl core::fmt::Debug for Packet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Packet(..)")
    }
}

/// Why a packet from the device was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketError {
    /// Not exactly 64 bytes.
    Size,
    /// Not the marker a first or a following packet must start with.
    Marker,
    /// A body longer than [`MAX_BODY`].
    TooLong,
}

pub(crate) fn frame(kind: u16, body: &[u8]) -> Vec<Packet> {
    let (head, rest) = body.split_at(body.len().min(FIRST_BODY));
    let mut out = Vec::with_capacity(1 + rest.len().div_ceil(NEXT_BODY));
    let mut p = Packet([0; PACKET_LEN]);
    p.0[..3].copy_from_slice(&FIRST);
    p.0[3..5].copy_from_slice(&kind.to_be_bytes());
    // Every body sent is far below 4 GiB: a transaction part or a short request.
    p.0[5..9].copy_from_slice(&(body.len() as u32).to_be_bytes());
    p.0[9..9 + head.len()].copy_from_slice(head);
    out.push(p);
    for part in rest.chunks(NEXT_BODY) {
        let mut p = Packet([0; PACKET_LEN]);
        p.0[0] = MARK;
        p.0[1..1 + part.len()].copy_from_slice(part);
        out.push(p);
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Message {
    pub kind: u16,
    pub body: Vec<u8>,
}

/// The message type a packet announces, if it has the form of a first packet.
pub(crate) fn announced(p: &[u8; PACKET_LEN]) -> Option<u16> {
    (p[..3] == FIRST).then(|| u16::from_be_bytes([p[3], p[4]]))
}

/// Puts the device's packets back together, one message at a time.
#[derive(Default)]
pub(crate) struct Assembler {
    partial: Option<(Message, usize)>,
}

impl Assembler {
    pub fn idle(&self) -> bool {
        self.partial.is_none()
    }

    /// The type of the message that has begun and is not whole yet.
    pub fn begun(&self) -> Option<u16> {
        self.partial.as_ref().map(|(m, _)| m.kind)
    }

    pub fn push(&mut self, p: &[u8; PACKET_LEN]) -> Result<Option<Message>, PacketError> {
        let (mut m, len, data) = match self.partial.take() {
            None => {
                let kind = announced(p).ok_or(PacketError::Marker)?;
                let len = u32::from_be_bytes([p[5], p[6], p[7], p[8]]) as usize;
                if len > MAX_BODY {
                    return Err(PacketError::TooLong);
                }
                let body = Vec::new();
                (Message { kind, body }, len, &p[9..])
            }
            Some(_) if p[0] != MARK => return Err(PacketError::Marker),
            Some((m, len)) => (m, len, &p[1..]),
        };
        let want = (len - m.body.len()).min(data.len());
        m.body.extend_from_slice(&data[..want]);
        if m.body.len() == len {
            return Ok(Some(m));
        }
        self.partial = Some((m, len));
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn raw(head: &[u8]) -> [u8; 64] {
        let mut p = [0u8; 64];
        p[..head.len()].copy_from_slice(head);
        p
    }

    /// Written by hand from the table in brief §3.
    #[test]
    fn frames_by_hand() {
        let p = frame(0x1234, &[]);
        assert_eq!(p.len(), 1);
        assert_eq!(p[0].0, raw(&[0x3f, 0x23, 0x23, 0x12, 0x34, 0, 0, 0, 0]));

        // 55 bytes fill the first packet, 56 need a second, 55 + 63 fill two.
        assert_eq!(frame(1, &[7; 55]).len(), 1);
        let p = frame(1, &[7; 56]);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].0[5..9], [0, 0, 0, 56]);
        assert_eq!(p[1].0, raw(&[0x3f, 7]));
        assert_eq!(frame(1, &[7; 118]).len(), 2);
        assert_eq!(frame(1, &[7; 119]).len(), 3);
    }

    #[test]
    fn assembles_what_was_framed_and_ignores_padding() {
        for n in [0usize, 1, 55, 56, 118, 119, 1000] {
            let body: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let mut a = Assembler::default();
            let packets = frame(21, &body);
            for (i, p) in packets.iter().enumerate() {
                let mut b = p.0;
                if i + 1 == packets.len() {
                    // Rubbish in the padding of the last packet.
                    let used = if i == 0 {
                        9 + n
                    } else {
                        1 + (n - 55) - 63 * (i - 1)
                    };
                    b[used..].fill(0xaa);
                }
                let got = a.push(&b).unwrap();
                if i + 1 == packets.len() {
                    let body = body.clone();
                    assert_eq!(got, Some(Message { kind: 21, body }));
                } else {
                    assert_eq!(got, None);
                }
            }
            assert!(a.idle());
        }
    }

    #[test]
    fn refuses_markers_and_lengths() {
        let mut a = Assembler::default();
        for bad in [
            raw(&[0x3e, 0x23, 0x23]),
            raw(&[0x3f, 0x22, 0x23]),
            raw(&[0x3f, 0x23, 0x24]),
        ] {
            assert_eq!(a.push(&bad), Err(PacketError::Marker));
        }
        // 65,536 = 0x10000 is accepted, one more is not.
        let long = raw(&[0x3f, 0x23, 0x23, 0, 17, 0, 1, 0, 1]);
        assert_eq!(a.push(&long), Err(PacketError::TooLong));
        let huge = raw(&[0x3f, 0x23, 0x23, 0, 17, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(a.push(&huge), Err(PacketError::TooLong));
        let most = raw(&[0x3f, 0x23, 0x23, 0, 17, 0, 1, 0, 0]);
        assert_eq!(a.push(&most), Ok(None));
        // Nothing is allocated ahead of the bytes that arrive.
        assert!(a.partial.as_ref().unwrap().0.body.capacity() < 1024);
        assert_eq!(a.push(&raw(&[0x3e])), Err(PacketError::Marker));
    }

    #[test]
    fn debug_shows_no_bytes() {
        assert_eq!(
            alloc::format!("{:?}", vec![Packet([9; 64])]),
            "[Packet(..)]"
        );
    }
}
