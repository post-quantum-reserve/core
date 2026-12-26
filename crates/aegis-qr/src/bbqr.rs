//! BBQr (Coinkite, public domain): an eight-character header on each QR
//! frame, then a slice of the encoded file.
//!
//! ```text
//! B$ <encoding> <file type> <total, 2 base-36 digits> <index, 2 base-36 digits> <data>
//! ```
//!
//! Encodings: `H` upper-case hex, `2` unpadded Base32, `Z` raw-deflate
//! (zlib with `wbits = 10`, no header) then Base32. Receivers must accept all
//! three. File types used here: `P` PSBT, `T` signed transaction and `U` UTF-8
//! text.
//!
//! Every frame of a series must share the first six header characters, every
//! frame but the last must have the same length, and each frame must decode to
//! whole bytes on its own. The `Z` decoder inflates with a size limit, so a
//! compressed bomb cannot exhaust memory. This encoder writes `H` or `2` only:
//! a raw-deflate stream from a general compressor may reference further back
//! than the 1 KiB window BBQr receivers allocate.

use crate::text::{self, TextError};
use crate::MAX_MESSAGE_LEN;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// Data encoding named in the header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    /// `H`: upper-case hex.
    Hex,
    /// `2`: unpadded Base32.
    Base32,
    /// `Z`: raw deflate, then unpadded Base32 (decode only).
    Zlib,
}

impl Encoding {
    fn code(self) -> char {
        match self {
            Encoding::Hex => 'H',
            Encoding::Base32 => '2',
            Encoding::Zlib => 'Z',
        }
    }

    /// Characters a non-final frame's data must be a multiple of.
    fn split_mod(self) -> usize {
        match self {
            Encoding::Hex => 2,
            _ => 8,
        }
    }
}

/// File type named in the header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileType {
    /// `P`: a PSBT.
    Psbt,
    /// `T`: a signed, ready-to-send transaction.
    Transaction,
    /// `U`: UTF-8 text.
    Text,
}

impl FileType {
    fn code(self) -> char {
        match self {
            FileType::Psbt => 'P',
            FileType::Transaction => 'T',
            FileType::Text => 'U',
        }
    }
}

/// Why a BBQr frame or series was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BbqrError {
    /// Missing or malformed header.
    Header,
    /// An encoding letter other than `H`, `2` or `Z`.
    UnsupportedEncoding,
    /// A file type other than the ones this decoder accepts (`P` and `T`, or
    /// `U`).
    UnsupportedFileType,
    /// Header, length or content disagrees with earlier frames.
    Mismatch,
    /// A frame's data is not valid in its encoding.
    Text(TextError),
    /// The series holds more than [`MAX_MESSAGE_LEN`] bytes of data, or the
    /// inflated data is invalid or larger than that.
    Inflate,
}

fn base36(c: u8) -> Option<usize> {
    match c {
        b'0'..=b'9' => Some((c - b'0') as usize),
        b'A'..=b'Z' => Some((c - b'A') as usize + 10),
        _ => None,
    }
}

fn to_base36(n: usize) -> [char; 2] {
    let d = |x: usize| {
        if x < 10 {
            (b'0' + x as u8) as char
        } else {
            (b'A' + (x - 10) as u8) as char
        }
    };
    [d(n / 36), d(n % 36)]
}

/// True if `text` starts with the BBQr fixed header.
pub fn is_bbqr(text: &str) -> bool {
    text.starts_with("B$")
}

struct Header {
    encoding: Encoding,
    file_type: FileType,
    total: usize,
    index: usize,
}

fn parse_header(t: &[u8], text_only: bool) -> Result<Header, BbqrError> {
    // A header with no data is never emitted by an encoder; refusing it
    // keeps an empty frame from starting (or ending) a series.
    if t.len() <= 8 || &t[..2] != b"B$" {
        return Err(BbqrError::Header);
    }
    let encoding = match t[2] {
        b'H' => Encoding::Hex,
        b'2' => Encoding::Base32,
        b'Z' => Encoding::Zlib,
        _ => return Err(BbqrError::UnsupportedEncoding),
    };
    let file_type = match t[3] {
        b'P' if !text_only => FileType::Psbt,
        b'T' if !text_only => FileType::Transaction,
        b'U' if text_only => FileType::Text,
        _ => return Err(BbqrError::UnsupportedFileType),
    };
    let num = |a: u8, b: u8| Some(base36(a)? * 36 + base36(b)?);
    let total = num(t[4], t[5]).ok_or(BbqrError::Header)?;
    let index = num(t[6], t[7]).ok_or(BbqrError::Header)?;
    if total == 0 || index >= total {
        return Err(BbqrError::Header);
    }
    Ok(Header {
        encoding,
        file_type,
        total,
        index,
    })
}

/// Most bytes the frames of a series may carry: [`MAX_MESSAGE_LEN`], or for
/// `Z` the stored-block deflate stream of such a file, with 5 bytes of
/// header per block and blocks as small as 1 KiB (BBQr deflates with a
/// 1 KiB window, `wbits = -10`, which caps zlib's stored blocks near that
/// size), plus a little slack. That is the most a zlib encoder emits; a longer, deliberately suboptimal stream
/// is refused even if it would inflate within the limit.
fn max_stream_bytes(encoding: Encoding) -> usize {
    const DEFLATE_SLACK: usize = 16;
    match encoding {
        Encoding::Hex | Encoding::Base32 => MAX_MESSAGE_LEN,
        Encoding::Zlib => MAX_MESSAGE_LEN + 5 * MAX_MESSAGE_LEN.div_ceil(1_024) + DEFLATE_SLACK,
    }
}

/// Most encoded characters a series may hold: [`max_stream_bytes`] in the
/// frame encoding.
fn max_encoded_chars(encoding: Encoding) -> usize {
    let bytes = max_stream_bytes(encoding);
    match encoding {
        Encoding::Hex => 2 * bytes,
        Encoding::Base32 | Encoding::Zlib => (8 * bytes).div_ceil(5),
    }
}

fn decode_part(encoding: Encoding, data: &str) -> Result<Vec<u8>, BbqrError> {
    match encoding {
        Encoding::Hex => text::hex_decode_upper(data),
        Encoding::Base32 | Encoding::Zlib => text::base32_decode(data),
    }
    .map_err(BbqrError::Text)
}

/// Inflate one raw deflate stream of at most [`MAX_MESSAGE_LEN`] bytes. The
/// stream must fill `data`: bytes after its end would be shown to nobody.
fn inflate(data: &[u8]) -> Option<Vec<u8>> {
    use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
    use miniz_oxide::inflate::TINFLStatus;
    let mut state = DecompressorOxide::new();
    let mut out = alloc::vec![0u8; data.len().saturating_mul(2).clamp(64, MAX_MESSAGE_LEN)];
    let (mut read, mut written) = (0usize, 0usize);
    loop {
        let (status, used, made) = decompress(
            &mut state,
            data.get(read..)?,
            &mut out,
            written,
            inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
        );
        read += used;
        written += made;
        match status {
            TINFLStatus::Done => {
                out.truncate(written);
                return (read == data.len()).then_some(out);
            }
            TINFLStatus::HasMoreOutput if out.len() < MAX_MESSAGE_LEN => {
                let len = out.len().saturating_mul(2).min(MAX_MESSAGE_LEN);
                out.resize(len, 0);
            }
            _ => return None,
        }
    }
}

/// Accumulates BBQr frames until the series is complete.
///
/// BBQr frames carry no series id and no checksum of the whole file: frames
/// are bound only by their shared header prefix and lengths. Frames of two
/// different files with the same prefix and frame size can therefore combine
/// into a third file. Start a new decoder when the scan is interrupted (see
/// [`crate::Scanner::reset`]); the checker still judges whatever comes out.
#[derive(Default)]
pub struct BbqrDecoder {
    text_only: bool,
    prefix: Option<[u8; 6]>,
    encoding: Option<Encoding>,
    file_type: Option<FileType>,
    total: usize,
    parts: BTreeMap<usize, String>,
    stored_chars: usize,
    result: Option<(FileType, Vec<u8>)>,
}

impl BbqrDecoder {
    /// Empty decoder for `P` and `T` series.
    pub fn new() -> Self {
        Self::default()
    }

    /// Empty decoder for `U` (UTF-8 text) series.
    pub fn for_text() -> Self {
        Self {
            text_only: true,
            ..Self::default()
        }
    }

    /// Feed one frame. A refused frame leaves earlier progress intact, except
    /// that a complete series which fails to decode resets the decoder.
    pub fn receive(&mut self, text: &str) -> Result<(), BbqrError> {
        if self.result.is_some() {
            return Ok(());
        }
        let t = text.trim().as_bytes();
        let h = parse_header(t, self.text_only)?;
        let mut prefix = [0u8; 6];
        prefix.copy_from_slice(&t[..6]);
        let data = core::str::from_utf8(&t[8..]).map_err(|_| BbqrError::Header)?;
        if self.prefix.is_some_and(|p| p != prefix) {
            return Err(BbqrError::Mismatch);
        }
        // A frame longer than a whole maximum-size series is refused before
        // anything is decoded or allocated.
        if data.len() > max_encoded_chars(h.encoding) {
            return Err(BbqrError::Inflate);
        }
        // Each frame must decode to whole bytes on its own.
        decode_part(h.encoding, data)?;
        if let Some(existing) = self.parts.get(&h.index) {
            if existing != data {
                return Err(BbqrError::Mismatch);
            }
            return Ok(());
        }
        self.check_lengths(h.encoding, h.total, h.index, data.len())?;
        // Bound what is held before the series completes: no more encoded
        // text than a MAX_MESSAGE_LEN file needs (for Z, its worst-case
        // deflate stream; inflating is bounded separately).
        let stored = self
            .stored_chars
            .checked_add(data.len())
            .ok_or(BbqrError::Inflate)?;
        if stored > max_encoded_chars(h.encoding) {
            return Err(BbqrError::Inflate);
        }
        self.stored_chars = stored;
        if self.prefix.is_none() {
            self.prefix = Some(prefix);
            self.encoding = Some(h.encoding);
            self.file_type = Some(h.file_type);
            self.total = h.total;
        }
        self.parts.insert(h.index, String::from(data));
        if self.parts.len() == self.total {
            if let Err(e) = self.finish() {
                // Start over: the stored frames cannot produce a valid file.
                *self = Self {
                    text_only: self.text_only,
                    ..Self::default()
                };
                return Err(e);
            }
        }
        Ok(())
    }

    fn check_lengths(
        &self,
        enc: Encoding,
        total: usize,
        index: usize,
        len: usize,
    ) -> Result<(), BbqrError> {
        let last = total - 1;
        if index != last && !len.is_multiple_of(enc.split_mod()) {
            return Err(BbqrError::Mismatch);
        }
        for (&i, p) in &self.parts {
            let ok = match (i == last, index == last) {
                (false, false) => p.len() == len,
                (true, false) => p.len() <= len,
                (false, true) => len <= p.len(),
                (true, true) => true,
            };
            if !ok {
                return Err(BbqrError::Mismatch);
            }
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), BbqrError> {
        let encoding = self.encoding.ok_or(BbqrError::Header)?;
        let file_type = self.file_type.ok_or(BbqrError::Header)?;
        let mut raw = Vec::new();
        for p in self.parts.values() {
            raw.extend(decode_part(encoding, p)?);
            if raw.len() > max_stream_bytes(encoding) {
                return Err(BbqrError::Inflate);
            }
        }
        if encoding == Encoding::Zlib {
            raw = inflate(&raw).ok_or(BbqrError::Inflate)?;
        }
        self.result = Some((file_type, raw));
        Ok(())
    }

    /// The file type and decoded bytes, once every frame has arrived.
    pub fn result(&self) -> Option<&(FileType, Vec<u8>)> {
        self.result.as_ref()
    }

    /// (frames received, frames expected), once the first frame is in.
    pub fn progress(&self) -> Option<(usize, usize)> {
        self.prefix.map(|_| (self.parts.len(), self.total))
    }
}

/// Split `data` into BBQr frames whose data part is at most
/// `max_data_chars` characters (header excluded). `encoding` must be
/// [`Encoding::Hex`] or [`Encoding::Base32`]. Returns `None` if the data needs
/// more than 1,295 frames or the limit is too small for one aligned slice.
pub fn split(
    data: &[u8],
    file_type: FileType,
    encoding: Encoding,
    max_data_chars: usize,
) -> Option<Vec<String>> {
    let encoded = match encoding {
        Encoding::Hex => text::hex_encode_upper(data),
        Encoding::Base32 => text::base32_encode(data),
        Encoding::Zlib => return None,
    };
    let per = max_data_chars - max_data_chars % encoding.split_mod();
    if per == 0 || encoded.is_empty() {
        return None;
    }
    let count = encoded.len().div_ceil(per);
    if count > 1295 {
        return None;
    }
    let total = to_base36(count);
    let mut frames = Vec::with_capacity(count);
    for (i, chunk) in encoded.as_bytes().chunks(per).enumerate() {
        let idx = to_base36(i);
        let mut f = String::with_capacity(8 + chunk.len());
        f.push_str("B$");
        f.push(encoding.code());
        f.push(file_type.code());
        f.push(total[0]);
        f.push(total[1]);
        f.push(idx[0]);
        f.push(idx[1]);
        f.push_str(core::str::from_utf8(chunk).ok()?);
        frames.push(f);
    }
    Some(frames)
}
