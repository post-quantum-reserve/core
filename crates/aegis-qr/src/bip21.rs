//! BIP 21 payment-request URI parsing (`aegis/phone-verifier.md` §5.2).
//!
//! When the owner scans a `bitcoin:<address>?amount=<btc>&...` QR code with the
//! phone camera, the checker binds both the request's address and its exact
//! satoshi amount as the intended payment (`Intended`).
//!
//! Parsing rules:
//! * Pure integer satoshi arithmetic (`1 BTC = 100_000_000 sats`), with zero
//!   floating-point operations (`L003`).
//! * Scheme `"bitcoin:"` and query parameter keys (`amount`, `label`,
//!   `message`, `req-*`, and optional keys) are matched and deduplicated
//!   ASCII-case-insensitively. BIP 321 makes keys case-insensitive; BIP 21
//!   itself calls them case-sensitive. `address` preserves exact case and must
//!   consist solely of Base58 or single-case Bech32 characters.
//! * Any unknown required parameter (`req-*`, matched case-insensitively) fails
//!   closed per BIP 21 Forward Compatibility.
//! * Duplicate query keys (regardless of ASCII capitalization) are refused so
//!   two parsers cannot disagree on which value wins (`L-261216-b35j`).
//! * Amounts must use `.` (never `,`, signs, exponents, or >8 fractional
//!   digits) and lie in `1 ..= 2_100_000_000_000_000` sats (`MAX_MONEY`).

use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// Maximum BIP 21 URI length accepted from a QR frame.
pub const MAX_BIP21_LEN: usize = 4096;

/// `21,000,000 BTC` in satoshis (`aegis/phone-verifier.md` §5.1#1).
pub const MAX_MONEY_SATS: u64 = 2_100_000_000_000_000;

const SATS_PER_BTC: u64 = 100_000_000;
const BASE58_CHARS: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH32_DATA_CHARS: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Parsed BIP 21 payment request.
///
/// Transport-level decoding only: the caller still decodes and checks `address`
/// against the enrolled account's network and payee book (`aegis-check`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bip21 {
    /// Raw address component before `?` (validated Base58 or single-case Bech32 charset).
    pub address: String,
    /// Optional payment amount in satoshis (`1 ..= MAX_MONEY_SATS`).
    pub amount_sats: Option<u64>,
    /// Optional percent-decoded UTF-8 `label`.
    pub label: Option<String>,
    /// Optional percent-decoded UTF-8 `message`.
    pub message: Option<String>,
}

/// Why a BIP 21 URI was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bip21Error {
    /// Empty or longer than [`MAX_BIP21_LEN`].
    Size,
    /// Does not start with `"bitcoin:"`, or uses `"bitcoin://"` authority syntax,
    /// whitespace, control characters, invalid query key characters, or a `#fragment`.
    Syntax,
    /// The address component before `?` is empty or contains invalid / mixed-case Bech32 characters.
    EmptyOrInvalidAddress,
    /// A required extension (`req-*`) is present and not supported.
    UnsupportedRequiredParam,
    /// A query parameter key appeared more than once (ASCII case-insensitively).
    DuplicateParam,
    /// `amount` is not a valid decimal BTC number with at most 8 fractional digits.
    InvalidAmount,
    /// `amount` parsed to 0 satoshis.
    ZeroAmount,
    /// `amount` exceeds `21,000,000 BTC` ([`MAX_MONEY_SATS`]).
    AmountOutOfRange,
    /// Invalid `%XX` escape, non-UTF-8 bytes, or control / BiDi-override code points.
    PercentEncoding,
}

/// True if `text` (after outer trim) starts with an ASCII case-insensitive
/// `"bitcoin:"` prefix.
pub fn is_bip21(text: &str) -> bool {
    text.trim()
        .as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"bitcoin:"))
}

fn bech32_data_after_hrp(addr: &str) -> Option<&str> {
    let bytes = addr.as_bytes();
    for prefix in [b"bcrt1".as_slice(), b"bc1".as_slice(), b"tb1".as_slice()] {
        if bytes
            .get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
        {
            return Some(&addr[prefix.len()..]);
        }
    }
    None
}

fn is_valid_address_chars(addr: &str) -> bool {
    if addr.is_empty() {
        return false;
    }
    if let Some(data) = bech32_data_after_hrp(addr) {
        if data.is_empty() {
            return false;
        }
        let has_lower = addr.bytes().any(|b| b.is_ascii_lowercase());
        let has_upper = addr.bytes().any(|b| b.is_ascii_uppercase());
        if has_lower && has_upper {
            return false;
        }
        data.bytes()
            .all(|b| BECH32_DATA_CHARS.contains(&b.to_ascii_lowercase()))
    } else {
        addr.bytes().all(|b| BASE58_CHARS.contains(&b))
    }
}

/// Parse a BIP 21 `bitcoin:` URI.
pub fn parse_bip21(text: &str) -> Result<Bip21, Bip21Error> {
    let s = text.trim();
    if s.is_empty() || s.len() > MAX_BIP21_LEN {
        return Err(Bip21Error::Size);
    }
    if !is_bip21(s) {
        return Err(Bip21Error::Syntax);
    }
    // Reject control characters, internal whitespace, and `#` fragments anywhere in the URI.
    if s.bytes()
        .any(|b| b <= 0x20 || b >= 0x7F || b == b'#')
    {
        return Err(Bip21Error::Syntax);
    }
    // First 8 bytes are ASCII `"bitcoin:"`, so index 8 is a UTF-8 boundary.
    let rest = &s[8..];
    if rest.starts_with('/') {
        return Err(Bip21Error::Syntax);
    }

    let (addr, query) = match rest.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (rest, None),
    };

    if !is_valid_address_chars(addr) {
        return Err(Bip21Error::EmptyOrInvalidAddress);
    }

    let mut amount_sats: Option<u64> = None;
    let mut label: Option<String> = None;
    let mut message: Option<String> = None;
    let mut seen_keys: Vec<String> = Vec::new();

    if let Some(q) = query {
        if q.is_empty() {
            return Err(Bip21Error::Syntax);
        }
        for part in q.split('&') {
            if part.is_empty() {
                return Err(Bip21Error::Syntax);
            }
            let (key, val) = match part.split_once('=') {
                Some((k, v)) => (k, v),
                None => (part, ""),
            };
            if key.is_empty()
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            {
                return Err(Bip21Error::Syntax);
            }
            let key_lower = key.to_ascii_lowercase();
            if key_lower.starts_with("req-") {
                return Err(Bip21Error::UnsupportedRequiredParam);
            }
            if seen_keys.iter().any(|k| k == &key_lower) {
                return Err(Bip21Error::DuplicateParam);
            }
            seen_keys.push(key_lower.clone());

            match key_lower.as_str() {
                "amount" => {
                    if !part.contains('=') {
                        return Err(Bip21Error::InvalidAmount);
                    }
                    amount_sats = Some(parse_btc_amount(val)?);
                }
                "label" => {
                    if !part.contains('=') {
                        return Err(Bip21Error::Syntax);
                    }
                    label = Some(percent_decode(val)?);
                }
                "message" => {
                    if !part.contains('=') {
                        return Err(Bip21Error::Syntax);
                    }
                    message = Some(percent_decode(val)?);
                }
                _ => {
                    // Validate percent-encoding on optional unknown values so malformed
                    // escapes never slip past unexamined.
                    let _ = percent_decode(val)?;
                }
            }
        }
    }

    Ok(Bip21 {
        address: addr.to_string(),
        amount_sats,
        label,
        message,
    })
}

/// Convert a BIP 21 decimal BTC string (such as `"20.3"` or `"0.00000001"`) to
/// integer satoshis without floating-point arithmetic.
pub fn parse_btc_amount(val: &str) -> Result<u64, Bip21Error> {
    if val.is_empty() {
        return Err(Bip21Error::InvalidAmount);
    }
    let (whole_str, frac_str) = match val.split_once('.') {
        Some((w, f)) => {
            if f.contains('.') {
                return Err(Bip21Error::InvalidAmount);
            }
            (w, f)
        }
        None => (val, ""),
    };

    if whole_str.is_empty() && frac_str.is_empty() {
        return Err(Bip21Error::InvalidAmount);
    }
    if !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
        || frac_str.len() > 8
    {
        return Err(Bip21Error::InvalidAmount);
    }

    let mut whole: u64 = 0;
    for b in whole_str.bytes() {
        whole = whole
            .checked_mul(10)
            .and_then(|v| v.checked_add((b - b'0') as u64))
            .ok_or(Bip21Error::AmountOutOfRange)?;
    }

    let mut frac: u64 = 0;
    for b in frac_str.bytes() {
        frac = frac * 10 + (b - b'0') as u64;
    }
    for _ in frac_str.len()..8 {
        frac *= 10;
    }

    let sats = whole
        .checked_mul(SATS_PER_BTC)
        .and_then(|v| v.checked_add(frac))
        .ok_or(Bip21Error::AmountOutOfRange)?;

    if sats == 0 {
        return Err(Bip21Error::ZeroAmount);
    }
    if sats > MAX_MONEY_SATS {
        return Err(Bip21Error::AmountOutOfRange);
    }
    Ok(sats)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_bidi_override_or_isolate(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// U+2028 LINE SEPARATOR and U+2029 PARAGRAPH SEPARATOR are not `Cc` controls,
/// but text views render them as line breaks, so a label could fake extra lines.
fn is_line_separator(ch: char) -> bool {
    matches!(ch, '\u{2028}' | '\u{2029}')
}

fn percent_decode(s: &str) -> Result<String, Bip21Error> {
    let raw = s.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%' {
            if i + 2 >= raw.len() {
                return Err(Bip21Error::PercentEncoding);
            }
            let hi = hex_nibble(raw[i + 1]).ok_or(Bip21Error::PercentEncoding)?;
            let lo = hex_nibble(raw[i + 2]).ok_or(Bip21Error::PercentEncoding)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).map_err(|_| Bip21Error::PercentEncoding)?;
    if decoded
        .chars()
        .any(|ch| ch.is_control() || is_bidi_override_or_isolate(ch) || is_line_separator(ch))
    {
        return Err(Bip21Error::PercentEncoding);
    }
    Ok(decoded)
}
