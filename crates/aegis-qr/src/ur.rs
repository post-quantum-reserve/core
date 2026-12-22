//! Uniform Resources (BCR-2020-005): `ur:<type>/<bytewords>` for one frame and
//! `ur:<type>/<seqNum>-<seqLen>/<bytewords of a fountain part>` for animated
//! QR codes.
//!
//! The message inside is CBOR. For the PSBT types it is one CBOR byte string
//! holding the PSBT. Two type names are in use: `crypto-psbt` (BCR-2020-006,
//! what current QR signers and Sparrow read and write) and `psbt` (the newer
//! registry name). The decoder accepts both; the encoder writes `crypto-psbt`
//! for the widest signer support.

use crate::bytewords::{self, BytewordsError};
use crate::cbor::{self, CborError};
use crate::fountain::{FountainDecoder, FountainEncoder, FountainError, Part, MAX_SEQ_LEN};
use crate::{MAX_FRAME_LEN, MAX_MESSAGE_LEN};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// The UR type this crate writes for PSBTs.
pub const PSBT_TYPE: &str = "crypto-psbt";

/// A decoded UR: its type and its CBOR message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ur {
    /// Lower-case type, such as `crypto-psbt`.
    pub ur_type: String,
    /// The CBOR message.
    pub cbor: Vec<u8>,
}

/// True for the UR types that carry a PSBT (`crypto-psbt`, or `psbt`),
/// case-insensitively, as a frame's type field may be upper case.
pub fn is_payload_type(ur_type: &str) -> bool {
    ur_type.eq_ignore_ascii_case(PSBT_TYPE) || ur_type.eq_ignore_ascii_case("psbt")
}

impl Ur {
    /// The PSBT bytes, when this UR is one of the PSBT types.
    pub fn psbt(&self) -> Result<Vec<u8>, UrError> {
        if !is_payload_type(&self.ur_type) {
            return Err(UrError::UnsupportedType);
        }
        Ok(cbor::decode_bytes(&self.cbor)
            .map_err(UrError::Cbor)?
            .to_vec())
    }
}

/// Why a UR frame was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UrError {
    /// Not of the form `ur:<type>/...`, or a bad type or sequence field.
    Syntax,
    /// A type this crate does not turn into a payload.
    UnsupportedType,
    /// Bytewords decoding or checksum failed.
    Bytewords(BytewordsError),
    /// The CBOR inside is malformed or not deterministic.
    Cbor(CborError),
    /// The fountain part is invalid or inconsistent with earlier parts.
    Fountain(FountainError),
    /// A frame's type or sequence differs from earlier frames, or from the
    /// fields inside its own part.
    Mismatch,
    /// More than [`MAX_MESSAGE_LEN`] bytes of CBOR, or a type longer than
    /// [`MAX_UR_TYPE_LEN`], given to the encoder; or more than
    /// [`MAX_MESSAGE_LEN`] bytes carried by a frame (or a frame longer than
    /// any such message needs).
    TooLarge,
    /// The encoder was given an invalid UR type, empty CBOR, or a maximum
    /// fragment length below 10.
    Argument,
}

fn valid_type(t: &str) -> bool {
    !t.is_empty()
        && t.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn parse_seq(s: &str) -> Option<(u32, usize)> {
    let (a, b) = s.split_once('-')?;
    let digits = |x: &str| {
        !x.is_empty()
            && x.len() <= 10
            && x.bytes().all(|c| c.is_ascii_digit())
            && !(x.len() > 1 && x.starts_with('0'))
    };
    if !digits(a) || !digits(b) {
        return None;
    }
    Some((a.parse().ok()?, b.parse().ok()?))
}

/// One parsed frame.
enum Frame {
    Single(Ur),
    Multi {
        ur_type: String,
        seq_len: usize,
        part: Part,
    },
}

fn parse_frame(text: &str) -> Result<Frame, UrError> {
    // Refuse before copying or decoding anything larger than a maximum
    // message can need.
    if text.len() > MAX_FRAME_LEN {
        return Err(UrError::TooLarge);
    }
    let lower = text.trim().to_ascii_lowercase();
    let rest = lower.strip_prefix("ur:").ok_or(UrError::Syntax)?;
    // At most three components; never collect an unbounded list.
    let mut it = rest.split('/');
    let comps = (it.next(), it.next(), it.next());
    if it.next().is_some() {
        return Err(UrError::Syntax);
    }
    match comps {
        (Some(t), Some(body), None) => {
            if !valid_type(t) {
                return Err(UrError::Syntax);
            }
            let cbor = bytewords::decode_minimal(body).map_err(UrError::Bytewords)?;
            if cbor.len() > MAX_MESSAGE_LEN {
                return Err(UrError::TooLarge);
            }
            Ok(Frame::Single(Ur {
                ur_type: t.to_string(),
                cbor,
            }))
        }
        (Some(t), Some(seq), Some(body)) => {
            if !valid_type(t) {
                return Err(UrError::Syntax);
            }
            let (seq_num, seq_len) = parse_seq(seq).ok_or(UrError::Syntax)?;
            let raw = bytewords::decode_minimal(body).map_err(UrError::Bytewords)?;
            let part = Part::from_cbor(&raw).map_err(UrError::Cbor)?;
            if part.seq_num != seq_num || part.seq_len != seq_len {
                return Err(UrError::Mismatch);
            }
            Ok(Frame::Multi {
                ur_type: t.to_string(),
                seq_len,
                part,
            })
        }
        _ => Err(UrError::Syntax),
    }
}

/// Accumulates UR frames until a whole UR is decoded.
#[derive(Default)]
pub struct UrDecoder {
    ur_type: Option<String>,
    fountain: FountainDecoder,
    result: Option<Ur>,
}

impl UrDecoder {
    /// Empty decoder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one frame. A refused frame leaves earlier progress intact,
    /// except a series that completes but fails its checksum: the decoder
    /// then starts over, so the next frame begins a fresh scan.
    pub fn receive(&mut self, text: &str) -> Result<(), UrError> {
        if self.result.is_some() {
            return Ok(());
        }
        match parse_frame(text)? {
            Frame::Single(ur) => {
                if self.ur_type.is_some() {
                    return Err(UrError::Mismatch);
                }
                self.result = Some(ur);
            }
            Frame::Multi { ur_type, part, .. } => {
                match &self.ur_type {
                    Some(t) if *t != ur_type => return Err(UrError::Mismatch),
                    _ => {}
                }
                self.fountain.receive(&part).map_err(UrError::Fountain)?;
                self.ur_type = Some(ur_type.clone());
                match self.fountain.result() {
                    Some(Ok(cbor)) => {
                        let cbor = cbor.clone();
                        self.result = Some(Ur { ur_type, cbor });
                    }
                    Some(Err(e)) => {
                        let e = *e;
                        *self = Self::default();
                        return Err(UrError::Fountain(e));
                    }
                    None => {}
                }
            }
        }
        Ok(())
    }

    /// The decoded UR, once complete.
    pub fn result(&self) -> Option<&Ur> {
        self.result.as_ref()
    }

    /// (fragments received, fragments expected) for a multipart UR.
    pub fn progress(&self) -> Option<(usize, usize)> {
        self.fountain.progress()
    }
}

/// Longest UR type the encoder accepts, so that its frames stay within the
/// decoder's frame bound. Registered types are far shorter.
pub const MAX_UR_TYPE_LEN: usize = 64;

/// Decode a single-frame UR.
pub fn decode_single(text: &str) -> Result<Ur, UrError> {
    match parse_frame(text)? {
        Frame::Single(ur) => Ok(ur),
        // With one fragment every part carries the whole message, whatever
        // its sequence number (BCR-2024-001 chooses fragment 0 for all).
        Frame::Multi {
            seq_len: 1,
            ur_type,
            part,
            ..
        } => {
            let mut d = FountainDecoder::new();
            d.receive(&part).map_err(UrError::Fountain)?;
            match d.result() {
                Some(Ok(cbor)) => Ok(Ur {
                    ur_type,
                    cbor: cbor.clone(),
                }),
                Some(Err(e)) => Err(UrError::Fountain(*e)),
                None => Err(UrError::Syntax),
            }
        }
        Frame::Multi { .. } => Err(UrError::Syntax),
    }
}

/// Encode a single-frame UR, lower case.
pub fn encode_single(ur_type: &str, cbor: &[u8]) -> String {
    format!("ur:{}/{}", ur_type, bytewords::encode_minimal(cbor))
}

/// Produces UR frames for one message: one frame if it fits in
/// `max_fragment_len` bytes, otherwise an endless fountain sequence.
pub struct UrEncoder {
    ur_type: String,
    cbor: Vec<u8>,
    fountain: Option<FountainEncoder>,
}

impl UrEncoder {
    /// Encoder for `cbor` under `ur_type` (fragments 10..=`max_fragment_len`
    /// bytes, as the reference encoder chooses them).
    pub fn new(ur_type: &str, cbor: &[u8], max_fragment_len: usize) -> Result<Self, UrError> {
        Self::with_first_seq_num(ur_type, cbor, max_fragment_len, 0)
    }

    /// As [`UrEncoder::new`], starting the sequence after `first_seq_num`.
    ///
    /// Refuses CBOR longer than [`MAX_MESSAGE_LEN`] (so a PSBT may be at
    /// most `MAX_MESSAGE_LEN` minus its 5-byte CBOR head). Fragments grow
    /// past `max_fragment_len` when needed to stay within
    /// [`MAX_SEQ_LEN`], and a type longer than [`MAX_UR_TYPE_LEN`] is
    /// refused, so every frame this encoder emits is one the decoder accepts
    /// (a single frame is at most `2 * MAX_MESSAGE_LEN + 76` characters).
    ///
    /// Refuses an invalid UR type, empty CBOR or a `max_fragment_len` below
    /// 10 with [`UrError::Argument`].
    pub fn with_first_seq_num(
        ur_type: &str,
        cbor: &[u8],
        max_fragment_len: usize,
        first_seq_num: u32,
    ) -> Result<Self, UrError> {
        if !valid_type(ur_type) || cbor.is_empty() || max_fragment_len < 10 {
            return Err(UrError::Argument);
        }
        if cbor.len() > MAX_MESSAGE_LEN || ur_type.len() > MAX_UR_TYPE_LEN {
            return Err(UrError::TooLarge);
        }
        let max_fragment_len = max_fragment_len.max(cbor.len().div_ceil(MAX_SEQ_LEN));
        let fountain = FountainEncoder::new(cbor, max_fragment_len, 10, first_seq_num);
        if fountain.seq_len() > MAX_SEQ_LEN {
            return Err(UrError::TooLarge);
        }
        let multi = fountain.seq_len() > 1;
        Ok(UrEncoder {
            ur_type: ur_type.to_string(),
            cbor: cbor.to_vec(),
            fountain: if multi { Some(fountain) } else { None },
        })
    }

    /// Encoder for a PSBT, as `crypto-psbt`.
    pub fn psbt(psbt: &[u8], max_fragment_len: usize) -> Result<Self, UrError> {
        Self::new(PSBT_TYPE, &cbor::encode_bytes(psbt), max_fragment_len)
    }

    /// True if the message fits in one frame.
    pub fn is_single_part(&self) -> bool {
        self.fountain.is_none()
    }

    /// Number of fixed-rate frames (1 for a single-frame UR).
    pub fn seq_len(&self) -> usize {
        self.fountain.as_ref().map_or(1, |f| f.seq_len())
    }

    /// The next frame, lower case. A single-frame UR repeats the same frame.
    pub fn next_part(&mut self) -> String {
        match &mut self.fountain {
            None => encode_single(&self.ur_type, &self.cbor),
            Some(f) => {
                let part = f.next_part();
                format!(
                    "ur:{}/{}-{}/{}",
                    self.ur_type,
                    part.seq_num,
                    part.seq_len,
                    bytewords::encode_minimal(&part.to_cbor())
                )
            }
        }
    }

    /// The next frame in upper case, for QR alphanumeric mode.
    pub fn next_part_qr(&mut self) -> String {
        self.next_part().to_ascii_uppercase()
    }
}
