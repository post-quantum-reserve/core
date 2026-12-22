//! Strict text codecs: hex, RFC 4648 Base32 (unpadded, as BBQr uses it) and
//! RFC 4648 Base64 (padded, as PSBT text uses it).
//!
//! Each decoder accepts exactly one spelling per byte string: no whitespace,
//! no stray characters, and no nonzero bits left over in the final symbol.

use alloc::string::String;
use alloc::vec::Vec;

/// Why text was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextError {
    /// A character outside the alphabet.
    Character,
    /// A length no byte string encodes to.
    Length,
    /// Leftover bits in the last symbol are not zero.
    NonCanonical,
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Decode hex (either case).
pub fn hex_decode(s: &str) -> Result<Vec<u8>, TextError> {
    let s = s.as_bytes();
    if !s.len().is_multiple_of(2) {
        return Err(TextError::Length);
    }
    s.chunks_exact(2)
        .map(|p| match (hex_val(p[0]), hex_val(p[1])) {
            (Some(a), Some(b)) => Ok(a << 4 | b),
            _ => Err(TextError::Character),
        })
        .collect()
}

/// Decode upper-case hex only (BBQr requires capitals).
pub fn hex_decode_upper(s: &str) -> Result<Vec<u8>, TextError> {
    if s.bytes().any(|c| c.is_ascii_lowercase()) {
        return Err(TextError::Character);
    }
    hex_decode(s)
}

/// Encode as upper-case hex.
pub fn hex_encode_upper(data: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789ABCDEF";
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push(D[(b >> 4) as usize] as char);
        s.push(D[(b & 15) as usize] as char);
    }
    s
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Encode as unpadded RFC 4648 Base32.
pub fn base32_encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len().div_ceil(5) * 8);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &b in data {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            s.push(B32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        s.push(B32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    s
}

/// Decode unpadded RFC 4648 Base32 (upper case).
pub fn base32_decode(s: &str) -> Result<Vec<u8>, TextError> {
    // Lengths mod 8 that unpadded Base32 can have: 0, 2, 4, 5, 7.
    if matches!(s.len() % 8, 1 | 3 | 6) {
        return Err(TextError::Length);
    }
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => return Err(TextError::Character),
        };
        acc = (acc << 5) | v as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    if acc != 0 {
        return Err(TextError::NonCanonical);
    }
    Ok(out)
}

fn b64_val(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a' + 26) as u32),
        b'0'..=b'9' => Some((c - b'0' + 52) as u32),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decode padded RFC 4648 Base64.
pub fn base64_decode(s: &str) -> Result<Vec<u8>, TextError> {
    let s = s.as_bytes();
    if s.is_empty() || !s.len().is_multiple_of(4) {
        return Err(TextError::Length);
    }
    let pad = s.iter().rev().take_while(|&&c| c == b'=').count();
    if pad > 2 {
        return Err(TextError::Length);
    }
    let body = &s[..s.len() - pad];
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &c in body {
        let v = b64_val(c).ok_or(TextError::Character)?;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    if acc != 0 {
        return Err(TextError::NonCanonical);
    }
    Ok(out)
}
