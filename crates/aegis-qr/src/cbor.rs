//! The small piece of CBOR (RFC 8949) that UR needs: unsigned integers, byte
//! strings and arrays, with definite lengths only.
//!
//! UR messages must be deterministic CBOR (dCBOR), so the reader refuses any
//! head that is not in its shortest form, indefinite lengths, and trailing
//! bytes. That keeps one byte string per message, which matters because the
//! checker hashes and compares exact bytes downstream.

use alloc::vec::Vec;

/// Why CBOR input was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CborError {
    /// Input ended inside an item.
    Truncated,
    /// A major type other than the one expected.
    UnexpectedType,
    /// A head not in shortest form, or an indefinite length.
    NonCanonical,
    /// Bytes left after the top-level item.
    TrailingData,
    /// A value larger than the field allows.
    Overflow,
}

const MAJOR_UNSIGNED: u8 = 0;
const MAJOR_BYTES: u8 = 2;
const MAJOR_ARRAY: u8 = 4;

/// Append a head for `major` with argument `value`, in shortest form.
pub fn write_head(out: &mut Vec<u8>, major: u8, value: u64) {
    let m = major << 5;
    if value < 24 {
        out.push(m | value as u8);
    } else if value <= 0xFF {
        out.push(m | 24);
        out.push(value as u8);
    } else if value <= 0xFFFF {
        out.push(m | 25);
        out.extend_from_slice(&(value as u16).to_be_bytes());
    } else if value <= 0xFFFF_FFFF {
        out.push(m | 26);
        out.extend_from_slice(&(value as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&value.to_be_bytes());
    }
}

/// Append an unsigned integer.
pub fn write_uint(out: &mut Vec<u8>, value: u64) {
    write_head(out, MAJOR_UNSIGNED, value);
}

/// Append a byte string.
pub fn write_bytes(out: &mut Vec<u8>, data: &[u8]) {
    write_head(out, MAJOR_BYTES, data.len() as u64);
    out.extend_from_slice(data);
}

/// Append an array head of `len` items.
pub fn write_array_head(out: &mut Vec<u8>, len: u64) {
    write_head(out, MAJOR_ARRAY, len);
}

/// A cursor over CBOR input.
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Start reading `data`.
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CborError> {
        let end = self.pos.checked_add(n).ok_or(CborError::Truncated)?;
        if end > self.data.len() {
            return Err(CborError::Truncated);
        }
        let s = &self.data[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn head(&mut self, major: u8) -> Result<u64, CborError> {
        let ib = self.take(1)?[0];
        if ib >> 5 != major {
            return Err(CborError::UnexpectedType);
        }
        let info = ib & 0x1F;
        let (value, min) = match info {
            0..=23 => return Ok(info as u64),
            24 => (self.take(1)?[0] as u64, 24u64),
            25 => {
                let b = self.take(2)?;
                (u16::from_be_bytes([b[0], b[1]]) as u64, 0x100)
            }
            26 => {
                let b = self.take(4)?;
                (
                    u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64,
                    0x1_0000,
                )
            }
            27 => {
                let b = self.take(8)?;
                let mut a = [0u8; 8];
                a.copy_from_slice(b);
                (u64::from_be_bytes(a), 0x1_0000_0000)
            }
            _ => return Err(CborError::NonCanonical),
        };
        if value < min {
            return Err(CborError::NonCanonical);
        }
        Ok(value)
    }

    /// Read an unsigned integer.
    pub fn uint(&mut self) -> Result<u64, CborError> {
        self.head(MAJOR_UNSIGNED)
    }

    /// Read an unsigned integer that must fit in 32 bits.
    pub fn uint32(&mut self) -> Result<u32, CborError> {
        u32::try_from(self.uint()?).map_err(|_| CborError::Overflow)
    }

    /// Read a byte string.
    pub fn bytes(&mut self) -> Result<&'a [u8], CborError> {
        let len = self.head(MAJOR_BYTES)?;
        let len = usize::try_from(len).map_err(|_| CborError::Overflow)?;
        self.take(len)
    }

    /// Read an array head; returns the item count.
    pub fn array_head(&mut self) -> Result<u64, CborError> {
        self.head(MAJOR_ARRAY)
    }

    /// Refuse trailing bytes.
    pub fn finish(&self) -> Result<(), CborError> {
        if self.pos == self.data.len() {
            Ok(())
        } else {
            Err(CborError::TrailingData)
        }
    }
}

/// Decode a whole input that is exactly one byte string.
pub fn decode_bytes(data: &[u8]) -> Result<&[u8], CborError> {
    let mut r = Reader::new(data);
    let b = r.bytes()?;
    r.finish()?;
    Ok(b)
}

/// Encode `data` as one CBOR byte string.
pub fn encode_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 9);
    write_bytes(&mut out, data);
    out
}
