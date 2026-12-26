//! One entry point for QR frames of any supported format.

use crate::bbqr::{self, BbqrDecoder, BbqrError, FileType};
use crate::text::{self, TextError};
use crate::ur::{self, UrDecoder, UrError};
use crate::{MAX_FRAME_LEN, MAX_MESSAGE_LEN};

use alloc::vec::Vec;

const PSBT_MAGIC: &[u8; 5] = b"psbt\xff";

/// What a completed scan carries. The kind is a transport label only: a
/// `Transaction` is a byte string that does not start with the PSBT magic, and
/// the checker parses and judges it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    /// Bytes that start with the PSBT magic `psbt\xff`.
    Psbt(Vec<u8>),
    /// Any other byte string, such as a raw signed transaction.
    Transaction(Vec<u8>),
}

impl Payload {
    fn classify(bytes: Vec<u8>) -> Payload {
        if bytes.starts_with(PSBT_MAGIC) {
            Payload::Psbt(bytes)
        } else {
            Payload::Transaction(bytes)
        }
    }

    /// The bytes, whatever the kind.
    pub fn bytes(&self) -> &[u8] {
        match self {
            Payload::Psbt(b) | Payload::Transaction(b) => b,
        }
    }
}

/// Scan state after a frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Progress {
    /// More frames are needed. `expected` is the series length once a frame
    /// of it has been accepted, and `None` while it is unknown.
    Incomplete {
        /// Fragments or frames received so far.
        received: usize,
        /// Fragments or frames needed, when known.
        expected: Option<usize>,
    },
    /// The scan is complete.
    Complete(Payload),
}

/// Why a frame was refused. A frame refused before its series completes
/// leaves the progress made so far, so the app can keep scanning, except
/// after `BbqrError::Mismatch`. A series
/// that completes but is then refused (bad checksum, unsupported UR type,
/// wrong kind, size) is dropped, and the next frame starts a fresh scan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanError {
    /// A UR frame was refused.
    Ur(UrError),
    /// A BBQr frame was refused.
    Bbqr(BbqrError),
    /// Bare text that is neither PSBT Base64 nor hex.
    Text(TextError),
    /// A frame in a different format from the scan in progress.
    FormatChanged,
    /// The UR or BBQr payload is a PSBT where a transaction was declared, or
    /// the reverse.
    KindMismatch,
    /// Empty, or longer than [`MAX_MESSAGE_LEN`].
    Size,
}

enum Mode {
    Ur(UrDecoder),
    Bbqr(BbqrDecoder),
}

/// Accumulates frames from the camera until one payload is complete.
///
/// Call [`Scanner::reset`] when a scan times out, loses its target or is
/// interrupted by the user. BC-UR binds every frame to the message's length
/// and CRC-32, but BBQr has no whole-file check, so frames of two different
/// BBQr files with the same header prefix and frame size can combine into one
/// payload. A frame that shows it belongs to another file
/// (`BbqrError::Mismatch`) drops the scan by itself.
#[derive(Default)]
pub struct Scanner {
    mode: Option<Mode>,
    done: Option<Payload>,
}

impl Scanner {
    /// Empty scanner.
    pub fn new() -> Self {
        Self::default()
    }

    /// Forget all frames.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Feed the text of one decoded QR frame.
    pub fn receive(&mut self, frame: &str) -> Result<Progress, ScanError> {
        if let Some(p) = &self.done {
            return Ok(Progress::Complete(p.clone()));
        }
        let frame = frame.trim();
        if frame.is_empty() || frame.len() > MAX_FRAME_LEN {
            return Err(ScanError::Size);
        }
        let is_ur = frame
            .as_bytes()
            .get(..3)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"ur:"));
        if is_ur {
            if matches!(self.mode, Some(Mode::Bbqr(_))) {
                return Err(ScanError::FormatChanged);
            }
            // Refuse a type that can never become a payload on its first
            // frame, so a stray multipart frame (an account export, say)
            // cannot start a series. The first three bytes are ASCII, so
            // index 3 is a character boundary.
            let ur_type = frame[3..].split('/').next().unwrap_or("");
            if !ur::is_payload_type(ur_type) {
                return Err(ScanError::Ur(UrError::UnsupportedType));
            }
            if self.mode.is_none() {
                self.mode = Some(Mode::Ur(UrDecoder::new()));
            }
            let Some(Mode::Ur(d)) = &mut self.mode else {
                return Err(ScanError::FormatChanged);
            };
            if let Err(e) = d.receive(frame) {
                if d.progress().is_none() {
                    // Nothing held: either nothing was accepted yet, or a
                    // complete series was corrupt and the decoder reset.
                    // Either way the next frame, in any format, starts a
                    // fresh scan.
                    self.mode = None;
                }
                return Err(ScanError::Ur(e));
            }
            if let Some(ur) = d.result() {
                let psbt = match ur.psbt() {
                    Ok(p) => p,
                    Err(e) => {
                        self.mode = None;
                        return Err(ScanError::Ur(e));
                    }
                };
                return self.complete(psbt, Some(true));
            }
            return Ok(incomplete(d.progress()));
        }
        if bbqr::is_bbqr(frame) {
            if matches!(self.mode, Some(Mode::Ur(_))) {
                return Err(ScanError::FormatChanged);
            }
            if self.mode.is_none() {
                self.mode = Some(Mode::Bbqr(BbqrDecoder::new()));
            }
            let Some(Mode::Bbqr(d)) = &mut self.mode else {
                return Err(ScanError::FormatChanged);
            };
            if let Err(e) = d.receive(frame) {
                if d.progress().is_none() || e == BbqrError::Mismatch {
                    // Nothing held: either this was the first frame, or a
                    // complete series failed to decode and the decoder reset.
                    // Or the camera moved to another file: BBQr has no check
                    // over the whole file, so frames of the two must not be
                    // put together. The next frame starts a fresh scan.
                    self.mode = None;
                }
                return Err(ScanError::Bbqr(e));
            }
            if let Some((ft, bytes)) = d.result().cloned() {
                return self.complete(bytes, Some(ft == FileType::Psbt));
            }
            return Ok(incomplete(d.progress()));
        }
        if self.mode.is_some() {
            return Err(ScanError::FormatChanged);
        }
        // A single frame of bare text: Base64 PSBT, or hex of a PSBT or a
        // transaction.
        let bytes = if frame.starts_with("cHNidP") {
            // Base64 of the PSBT magic: it must be a PSBT.
            let bytes = text::base64_decode(frame).map_err(ScanError::Text)?;
            return self.complete(bytes, Some(true));
        } else {
            text::hex_decode(frame).map_err(ScanError::Text)?
        };
        self.complete(bytes, None)
    }

    fn complete(
        &mut self,
        bytes: Vec<u8>,
        declared_psbt: Option<bool>,
    ) -> Result<Progress, ScanError> {
        // A completed series that is refused here must not wedge the
        // scanner: drop it so the next frame starts a fresh scan.
        if bytes.is_empty() || bytes.len() > MAX_MESSAGE_LEN {
            self.mode = None;
            return Err(ScanError::Size);
        }
        let payload = Payload::classify(bytes);
        if let Some(psbt) = declared_psbt {
            if psbt != matches!(payload, Payload::Psbt(_)) {
                self.mode = None;
                return Err(ScanError::KindMismatch);
            }
        }
        self.done = Some(payload.clone());
        Ok(Progress::Complete(payload))
    }
}

fn incomplete(progress: Option<(usize, usize)>) -> Progress {
    Progress::Incomplete {
        received: progress.map_or(0, |(r, _)| r),
        expected: progress.map(|(_, e)| e),
    }
}
