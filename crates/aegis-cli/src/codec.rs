//! Text, address, descriptor, JSON, and QR/PSBT payload codecs for `aegis-cli`.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use aegis_check::address::{decode_segwit, Network};
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::rules::{Chain, ScriptKind};
use aegis_check::tx::{self, sha256d};
use aegis_qr::{text, Progress, Scanner, MAX_MESSAGE_LEN};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::error::CliError;

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// BIP 380 output-descriptor checksum tables.
const DESC_INPUT_CHARSET: &[u8; 95] =
    b"0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
const DESC_CHECKSUM_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Encode bytes as lowercase hex.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode hex (either case) into bytes.
pub fn hex_decode(s: &str) -> Result<Vec<u8>, CliError> {
    text::hex_decode(s).map_err(|e| CliError::Config(format!("invalid hex '{s}': {e:?}")))
}

/// Encode bytes as padded RFC 4648 Base64.
pub fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i] as u32;
        let b1 = data.get(i + 1).copied().map(u32::from);
        let b2 = data.get(i + 2).copied().map(u32::from);
        let triple = (b0 << 16) | (b1.unwrap_or(0) << 8) | b2.unwrap_or(0);

        out.push(B64_ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        match b1 {
            Some(_) => out.push(B64_ALPHABET[((triple >> 6) & 0x3f) as usize] as char),
            None => out.push('='),
        }
        match b2 {
            Some(_) => out.push(B64_ALPHABET[(triple & 0x3f) as usize] as char),
            None => out.push('='),
        }
        i += 3;
    }
    out
}

/// Decode padded RFC 4648 Base64.
pub fn base64_decode(s: &str) -> Result<Vec<u8>, CliError> {
    text::base64_decode(s).map_err(|e| CliError::Config(format!("invalid base64: {e:?}")))
}

/// Parse a 64-character Bitcoin display txid (big-endian hash hex) into the
/// checker's internal little-endian 32-byte `Txid`.
pub fn parse_display_txid(s: &str) -> Result<[u8; 32], CliError> {
    let mut raw = hex_decode(s)?;
    if raw.len() != 32 {
        return Err(CliError::Config(format!(
            "txid must be 32 bytes (64 hex chars), got {} bytes",
            raw.len()
        )));
    }
    raw.reverse();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

/// Parse a 64-character internal-order 32-byte `Txid` (without byte reversal).
pub fn parse_internal_txid(s: &str) -> Result<[u8; 32], CliError> {
    let raw = hex_decode(s)?;
    if raw.len() != 32 {
        return Err(CliError::Config(format!(
            "txid_internal must be 32 bytes (64 hex chars), got {} bytes",
            raw.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

/// Format an internal 32-byte `Txid` as standard Bitcoin display hex.
pub fn format_display_txid(txid: &[u8; 32]) -> String {
    let mut rev = *txid;
    rev.reverse();
    hex_encode(&rev)
}

/// Parse a network name (`mainnet`, `testnet`, `signet`, `regtest`).
pub fn parse_network(s: &str) -> Result<Network, CliError> {
    match s {
        "mainnet" | "bitcoin" | "main" => Ok(Network::Mainnet),
        "testnet" | "test" | "testnet3" | "testnet4" => Ok(Network::Testnet),
        "signet" => Ok(Network::Signet),
        "regtest" => Ok(Network::Regtest),
        other => Err(CliError::Config(format!("unknown network '{other}'"))),
    }
}

/// Canonical lowercase network name.
pub fn network_name(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
    }
}

/// Decode a Base58Check legacy P2PKH or P2SH address for `network` into its
/// locking script.
pub fn decode_base58check_address(network: Network, addr: &str) -> Result<Vec<u8>, CliError> {
    if addr.is_empty() || addr.len() > 40 {
        return Err(CliError::Config(format!(
            "invalid Base58Check address length for '{addr}'"
        )));
    }
    let mut acc: Vec<u8> = Vec::new();
    for c in addr.bytes() {
        let digit = B58_ALPHABET
            .iter()
            .position(|&b| b == c)
            .ok_or_else(|| CliError::Config(format!("invalid Base58 character in '{addr}'")))?;
        let mut carry = digit as u32;
        for byte in &mut acc {
            carry += (*byte as u32) * 58;
            *byte = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            acc.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let leading_zeros = addr.bytes().take_while(|&b| b == b'1').count();
    let mut raw = vec![0u8; leading_zeros];
    raw.extend(acc.iter().rev().copied());
    if raw.len() != 25 {
        return Err(CliError::Config(format!(
            "Base58Check address '{addr}' decoded to {} bytes, expected 25",
            raw.len()
        )));
    }
    let check = sha256d(&raw[..21]);
    if check[..4] != raw[21..25] {
        return Err(CliError::Config(format!(
            "Base58Check checksum mismatch for '{addr}'"
        )));
    }
    let (p2pkh_ver, p2sh_ver) = match network {
        Network::Mainnet => (0x00u8, 0x05u8),
        Network::Testnet | Network::Signet | Network::Regtest => (0x6fu8, 0xc4u8),
    };
    let ver = raw[0];
    let payload = &raw[1..21];
    if ver == p2pkh_ver {
        let mut script = Vec::with_capacity(25);
        script.extend_from_slice(&[0x76, 0xa9, 0x14]);
        script.extend_from_slice(payload);
        script.extend_from_slice(&[0x88, 0xac]);
        Ok(script)
    } else if ver == p2sh_ver {
        let mut script = Vec::with_capacity(23);
        script.extend_from_slice(&[0xa9, 0x14]);
        script.extend_from_slice(payload);
        script.push(0x87);
        Ok(script)
    } else {
        Err(CliError::Config(format!(
            "Base58Check version 0x{ver:02x} not valid on {}",
            network_name(network)
        )))
    }
}

/// Decode a Bitcoin address (Bech32, Bech32m, or Base58Check P2PKH/P2SH) bound
/// to `network` into its locking script.
pub fn decode_address(network: Network, addr: &str) -> Result<Vec<u8>, CliError> {
    let has_lower = addr.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = addr.bytes().any(|b| b.is_ascii_uppercase());
    let lower = addr.to_ascii_lowercase();
    let looks_segwit =
        lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1");
    if looks_segwit {
        if has_lower && has_upper {
            return Err(CliError::Config(format!(
                "mixed-case segwit address '{addr}'"
            )));
        }
        let want_prefix = format!("{}1", network.hrp());
        if !lower.starts_with(&want_prefix) {
            return Err(CliError::Config(format!(
                "segwit address '{addr}' does not match network {}",
                network_name(network)
            )));
        }
        return decode_segwit(network.hrp(), &lower)
            .ok_or_else(|| CliError::Config(format!("invalid segwit address '{addr}'")));
    }
    decode_base58check_address(network, addr)
}

fn descsum_polymod(symbols: &[u8]) -> u64 {
    const GEN: [u64; 5] = [
        0xf5dee51989,
        0xa9fdca3312,
        0x1bab10e32d,
        0x3706b1677a,
        0x644d626ffd,
    ];
    let mut chk: u64 = 1;
    for &v in symbols {
        let top = chk >> 35;
        chk = ((chk & 0x07ff_ffff_ffff) << 5) ^ (v as u64);
        for (i, &g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

/// Compute the 8-character BIP 380 checksum for a descriptor body.
pub fn descriptor_checksum(body: &str) -> Option<String> {
    let mut symbols: Vec<u8> = Vec::with_capacity(body.len() * 2 + 8);
    let mut groups: u8 = 0;
    let mut group_count: u8 = 0;
    for b in body.bytes() {
        let pos = DESC_INPUT_CHARSET.iter().position(|&c| c == b)? as u8;
        symbols.push(pos & 31);
        groups = groups * 3 + (pos >> 5);
        group_count += 1;
        if group_count == 3 {
            symbols.push(groups);
            groups = 0;
            group_count = 0;
        }
    }
    if group_count > 0 {
        symbols.push(groups);
    }
    symbols.extend_from_slice(&[0u8; 8]);
    let pm = descsum_polymod(&symbols) ^ 1;
    let mut out = String::with_capacity(8);
    for i in 0..8 {
        let idx = ((pm >> (5 * (7 - i))) & 31) as usize;
        out.push(DESC_CHECKSUM_CHARSET[idx] as char);
    }
    Some(out)
}

/// Parse a BIP 32 derivation path such as `m/84'/1'/0'` or `86h/0h/0h`.
pub fn parse_bip32_path(s: &str) -> Result<Vec<u32>, CliError> {
    let trimmed = s.trim();
    let rest = match trimmed.strip_prefix("m/") {
        Some(r) => r,
        None if trimmed == "m" || trimmed.is_empty() => return Ok(Vec::new()),
        None => trimmed,
    };
    let mut path = Vec::new();
    for seg in rest.split('/') {
        if seg.is_empty() {
            return Err(CliError::Config(format!(
                "empty path segment in '{trimmed}'"
            )));
        }
        let (num_str, hardened) = if let Some(n) = seg
            .strip_suffix('\'')
            .or_else(|| seg.strip_suffix('h'))
            .or_else(|| seg.strip_suffix('H'))
        {
            (n, true)
        } else {
            (seg, false)
        };
        let idx: u32 = num_str
            .parse()
            .map_err(|_| CliError::Config(format!("invalid BIP32 index '{seg}'")))?;
        if idx >= 0x8000_0000 {
            return Err(CliError::Config(format!(
                "BIP32 index out of range '{seg}'"
            )));
        }
        path.push(if hardened { idx | 0x8000_0000 } else { idx });
    }
    Ok(path)
}

/// Parse an enrolled single-key account descriptor (`wpkh([fp/84'/...]xpub...)`
/// or `tr([fp/86'/...]xpub...)`) into an [`Enrollment`].
pub fn parse_descriptor(desc: &str) -> Result<Enrollment, CliError> {
    let trimmed = desc.trim();
    let body = if let Some((b, csum)) = trimmed.rsplit_once('#') {
        if csum.len() != 8 {
            return Err(CliError::Config(format!(
                "descriptor checksum '{csum}' must be 8 characters"
            )));
        }
        let expected = descriptor_checksum(b)
            .ok_or_else(|| CliError::Config("invalid character in descriptor".into()))?;
        if expected != csum {
            return Err(CliError::Config(format!(
                "descriptor checksum mismatch: expected #{expected}, got #{csum}"
            )));
        }
        b
    } else {
        trimmed
    };

    let (kind, inner) = if let Some(rest) = body
        .strip_prefix("wpkh(")
        .and_then(|s| s.strip_suffix(')'))
    {
        (ScriptKind::P2wpkh, rest)
    } else if let Some(rest) = body
        .strip_prefix("tr(")
        .and_then(|s| s.strip_suffix(')'))
    {
        (ScriptKind::P2tr, rest)
    } else {
        return Err(CliError::Config(
            "descriptor must be wpkh(...) or tr(...) single-key key-path".into(),
        ));
    };

    if inner.contains(',') {
        return Err(CliError::Config(
            "Taproot script-tree descriptors are not supported in v1 (key-path only)".into(),
        ));
    }

    let after_bracket = inner.strip_prefix('[').ok_or_else(|| {
        CliError::Config("descriptor must include [fingerprint/account_path] key origin".into())
    })?;
    let (origin_str, key_expr) = after_bracket.split_once(']').ok_or_else(|| {
        CliError::Config("unclosed '[' in descriptor key origin".into())
    })?;
    let (fp_hex, path_str) = match origin_str.split_once('/') {
        Some((fp, p)) => (fp, p),
        None => (origin_str, ""),
    };
    let fp_bytes = hex_decode(fp_hex)?;
    if fp_bytes.len() != 4 {
        return Err(CliError::Config(
            "descriptor master fingerprint must be 8 hex characters (4 bytes)".into(),
        ));
    }
    let mut fingerprint = [0u8; 4];
    fingerprint.copy_from_slice(&fp_bytes);
    let account_path = parse_bip32_path(path_str)?;

    let xpub_str = if let Some(x) = key_expr
        .strip_suffix("/0/*")
        .or_else(|| key_expr.strip_suffix("/1/*"))
        .or_else(|| key_expr.strip_suffix("/<0;1>/*"))
    {
        x
    } else if key_expr.contains('/') {
        return Err(CliError::Config(format!(
            "unsupported descriptor derivation suffix in '{key_expr}'"
        )));
    } else {
        key_expr
    };

    let xpub = Xpub::parse(xpub_str)
        .map_err(|e| CliError::Config(format!("invalid xpub in descriptor: {e:?}")))?;
    let enrollment = Enrollment {
        kind,
        xpub,
        fingerprint,
        account_path,
    };
    // Verify depth/child_number consistency immediately.
    enrollment
        .derive(Chain::External, 0)
        .map_err(|e| CliError::Config(format!("account origin inconsistent with xpub: {e:?}")))?;
    Ok(enrollment)
}

/// True when `xpub`'s 4-byte SLIP-132 public version prefix matches `network`.
pub(crate) fn xpub_matches_network(xpub: &Xpub, network: Network) -> bool {
    match network {
        Network::Mainnet => matches!(
            xpub.version,
            [0x04, 0x88, 0xB2, 0x1E]
                | [0x04, 0x9D, 0x7C, 0xB2]
                | [0x04, 0xB2, 0x47, 0x46]
                | [0x02, 0x95, 0xB4, 0x3F]
                | [0x02, 0xAA, 0x7E, 0xD3]
        ),
        Network::Testnet | Network::Signet | Network::Regtest => matches!(
            xpub.version,
            [0x04, 0x35, 0x87, 0xCF]
                | [0x04, 0x4A, 0x52, 0x62]
                | [0x04, 0x5F, 0x1C, 0xF6]
                | [0x02, 0x42, 0x89, 0xEF]
                | [0x02, 0x57, 0x54, 0x83]
        ),
    }
}

struct StrictJson(Value);

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictJson;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value without duplicate object keys or floats")
            }

            fn visit_bool<E>(self, v: bool) -> Result<StrictJson, E> {
                Ok(StrictJson(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<StrictJson, E> {
                Ok(StrictJson(Value::Number(Number::from(v))))
            }

            fn visit_u64<E>(self, v: u64) -> Result<StrictJson, E> {
                Ok(StrictJson(Value::Number(Number::from(v))))
            }

            fn visit_str<E>(self, v: &str) -> Result<StrictJson, E>
            where
                E: de::Error,
            {
                Ok(StrictJson(Value::String(v.to_string())))
            }

            fn visit_string<E>(self, v: String) -> Result<StrictJson, E> {
                Ok(StrictJson(Value::String(v)))
            }

            fn visit_none<E>(self, ) -> Result<StrictJson, E> {
                Ok(StrictJson(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<StrictJson, E> {
                Ok(StrictJson(Value::Null))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<StrictJson, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut vec = Vec::new();
                while let Some(StrictJson(elem)) = seq.next_element()? {
                    vec.push(elem);
                }
                Ok(StrictJson(Value::Array(vec)))
            }

            fn visit_map<A>(self, mut map: A) -> Result<StrictJson, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut seen = BTreeSet::new();
                let mut values = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom(format!("duplicate JSON key '{key}'")));
                    }
                    let StrictJson(val) = map.next_value()?;
                    values.insert(key, val);
                }
                Ok(StrictJson(Value::Object(values)))
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

/// Parse JSON while rejecting duplicate object keys (including `\uXXXX`-escaped
/// duplicates) and floating-point literals (`L-261216-7tvl`, `L003`).
pub(crate) fn parse_json_no_dup_keys(raw: &str, label: &str) -> Result<Value, CliError> {
    let StrictJson(val) = serde_json::from_str(raw)
        .map_err(|e| CliError::Config(format!("invalid {label}: {e}")))?;
    Ok(val)
}

fn is_qr_frame_line(line: &str) -> bool {
    line.as_bytes()
        .get(..3)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"ur:"))
        || line.starts_with("B$")
}

/// Load a PSBT or signed transaction payload from raw bytes, QR frame lines
/// (`ur:crypto-psbt`, `ur:psbt`, BBQr), Base64 (single-line or RFC 2045 wrapped),
/// or hex text (single-line or line-wrapped).
pub fn load_input_bytes(raw: &[u8]) -> Result<Vec<u8>, CliError> {
    if raw.is_empty() {
        return Err(CliError::UnreadableInput("empty input".into()));
    }
    if (raw.len() as u64) > MAX_INPUT_BYTES {
        return Err(CliError::UnreadableInput(format!(
            "input exceeds {MAX_INPUT_BYTES}-byte limit"
        )));
    }
    if raw.starts_with(b"psbt\xff") {
        if raw.len() > MAX_MESSAGE_LEN {
            return Err(CliError::UnreadableInput(format!(
                "PSBT exceeds {MAX_MESSAGE_LEN}-byte limit"
            )));
        }
        return Ok(raw.to_vec());
    }
    let Ok(utf8) = core::str::from_utf8(raw) else {
        if raw.len() <= MAX_MESSAGE_LEN && tx::parse_tx(raw, true).is_ok() {
            return Ok(raw.to_vec());
        }
        return Err(CliError::UnreadableInput(
            "binary input is neither a PSBT nor a Bitcoin transaction".into(),
        ));
    };

    let lines: Vec<&str> = utf8
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.is_empty() {
        return Err(CliError::UnreadableInput("whitespace-only input".into()));
    }

    if is_qr_frame_line(lines[0]) {
        let mut scanner = Scanner::new();
        for (idx, line) in lines.iter().enumerate() {
            match scanner.receive(line) {
                Ok(Progress::Complete(payload)) => {
                    if idx + 1 < lines.len() {
                        return Err(CliError::UnreadableInput(format!(
                            "unexpected trailing frame or text on line {} after completed QR payload",
                            idx + 2
                        )));
                    }
                    return Ok(payload.bytes().to_vec());
                }
                Ok(Progress::Incomplete { .. }) => {}
                Err(err) => {
                    return Err(CliError::UnreadableInput(format!(
                        "QR/frame error on line {}: {err:?}",
                        idx + 1
                    )));
                }
            }
        }
        return Err(CliError::UnreadableInput(
            "incomplete multipart QR frame sequence".into(),
        ));
    }

    if lines.iter().skip(1).any(|l| is_qr_frame_line(l)) {
        return Err(CliError::UnreadableInput(
            "mixed plain-text and QR frame lines".into(),
        ));
    }

    let mut joined = String::with_capacity(utf8.len());
    for line in &lines {
        if line.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(CliError::UnreadableInput(
                "unexpected internal whitespace inside encoded payload line".into(),
            ));
        }
        joined.push_str(line);
    }

    if let Ok(bytes) = text::hex_decode(&joined) {
        if !bytes.is_empty() {
            if bytes.len() > MAX_MESSAGE_LEN {
                return Err(CliError::UnreadableInput(format!(
                    "decoded hex payload exceeds {MAX_MESSAGE_LEN}-byte limit"
                )));
            }
            return Ok(bytes);
        }
    }
    if let Ok(bytes) = text::base64_decode(&joined) {
        if !bytes.is_empty() {
            if bytes.len() > MAX_MESSAGE_LEN {
                return Err(CliError::UnreadableInput(format!(
                    "decoded base64 payload exceeds {MAX_MESSAGE_LEN}-byte limit"
                )));
            }
            return Ok(bytes);
        }
    }
    Err(CliError::UnreadableInput(
        "unrecognized text encoding (expected QR frames, Base64, or hex PSBT/transaction)".into(),
    ))
}

/// Largest payload (PSBT, signed return or QR text) the CLI reads from a file
/// or stdin. A Relay PSBT is a few KiB; multipart UR text for the largest
/// PSBT `aegis-check` accepts stays well below this.
pub const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

/// Read at most [`MAX_INPUT_BYTES`] from `r`, refusing anything longer without
/// buffering it.
pub fn read_limited<R: std::io::Read>(r: R, what: &str) -> Result<Vec<u8>, CliError> {
    use std::io::Read as _;
    let mut buf = Vec::new();
    r.take(MAX_INPUT_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| CliError::Io(format!("failed to read {what}: {e}")))?;
    if buf.len() as u64 > MAX_INPUT_BYTES {
        return Err(CliError::Io(format!(
            "{what} exceeds the {MAX_INPUT_BYTES}-byte input limit"
        )));
    }
    Ok(buf)
}

/// Open `path`, read at most [`MAX_INPUT_BYTES`], and validate UTF-8.
pub(crate) fn read_utf8_file_limited(path: &Path, what: &str) -> Result<String, CliError> {
    let file = std::fs::File::open(path)
        .map_err(|e| CliError::Io(format!("failed to read {what} '{}': {e}", path.display())))?;
    let bytes = read_limited(file, &format!("{what} '{}'", path.display()))?;
    String::from_utf8(bytes).map_err(|e| {
        CliError::Config(format!("{what} '{}' is not valid UTF-8: {e}", path.display()))
    })
}

/// A temporary sibling path for an atomic write: `<path>.tmp.<pid>.<random>`.
/// The suffix comes from std's per-process random hash keys, so another local
/// user cannot predict it.
pub fn temp_name(path: &str) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let mut h = RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    format!("{path}.tmp.{}.{:016x}", std::process::id(), h.finish())
}

/// Create `path` only if nothing exists there (`O_CREAT | O_EXCL`) with
/// owner-only (`0o600` on Unix) permissions, so a pre-placed file or symlink is
/// never followed or truncated and sensitive state/evidence is not world-readable.
pub fn create_new_file(path: &std::path::Path) -> Result<std::fs::File, CliError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|e| CliError::Io(format!("failed to create '{}': {e}", path.display())))
}

/// Flush the directory entry for `path` after a rename, so a power loss
/// cannot bring back the old file (POSIX needs an fsync of the parent
/// directory). Platforms that cannot open a directory skip it.
pub fn sync_parent_dir(path: &std::path::Path) -> Result<(), CliError> {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => std::path::Path::new("."),
        };
        std::fs::File::open(parent)
            .and_then(|d| d.sync_all())
            .map_err(|e| CliError::Io(format!("failed to sync directory '{}': {e}", parent.display())))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn read_limited_refuses_input_over_the_limit() {
        use std::io::Read;
        let at_limit = std::io::repeat(0).take(MAX_INPUT_BYTES);
        assert_eq!(read_limited(at_limit, "x").map(|v| v.len() as u64), Ok(MAX_INPUT_BYTES));
        let over = std::io::repeat(0).take(MAX_INPUT_BYTES + 1);
        assert!(matches!(read_limited(over, "x"), Err(CliError::Io(_))));
    }

    #[test]
    fn temp_names_differ_and_create_new_never_follows_an_existing_path() {
        let dir = std::env::temp_dir().join(format!("aegis_cli_codec_{}", std::process::id()));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string()).ok();
        let base = dir.join("state.json");
        let base_s = base.to_string_lossy().to_string();
        assert_ne!(temp_name(&base_s), temp_name(&base_s));

        let victim = dir.join("victim");
        std::fs::write(&victim, b"keep").ok();
        let planted = dir.join("planted");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&victim, &planted).ok();
        #[cfg(not(unix))]
        std::fs::write(&planted, b"x").ok();
        assert!(create_new_file(&planted).is_err());
        assert_eq!(std::fs::read(&victim).ok().as_deref(), Some(&b"keep"[..]));
        std::fs::remove_dir_all(&dir).ok();
    }

    use super::*;
    use aegis_check::address::address;

    #[test]
    fn bip380_checksum_matches_core_recording_descriptors() {
        let d0 = "wpkh(tpubDDXEAqrspuUPMiptsD4yZx8zc3aKmWGkgQWTjhbZNauWfd5EBbhpKfy6DnqbCcSYpSv2cgSZjdhtg2696raYujTiijais7wTd8L86o2THCD/0/*)";
        let d1 = "wpkh(tpubDDXEAqrspuUPMiptsD4yZx8zc3aKmWGkgQWTjhbZNauWfd5EBbhpKfy6DnqbCcSYpSv2cgSZjdhtg2696raYujTiijais7wTd8L86o2THCD/1/*)";
        assert_eq!(descriptor_checksum(d0).as_deref(), Some("w044e9km"));
        assert_eq!(descriptor_checksum(d1).as_deref(), Some("lms5ysxr"));
    }

    #[test]
    fn base58check_and_segwit_addresses_round_trip() {
        let p2pkh = {
            let mut s = vec![0x76, 0xa9, 0x14];
            s.extend_from_slice(&[0x11; 20]);
            s.extend_from_slice(&[0x88, 0xac]);
            s
        };
        let p2sh = {
            let mut s = vec![0xa9, 0x14];
            s.extend_from_slice(&[0x22; 20]);
            s.push(0x87);
            s
        };
        let p2wpkh = {
            let mut s = vec![0x00, 0x14];
            s.extend_from_slice(&[0x33; 20]);
            s
        };
        let p2tr = {
            let mut s = vec![0x51, 0x20];
            s.extend_from_slice(&[0x44; 32]);
            s
        };
        for net in [Network::Mainnet, Network::Testnet, Network::Regtest] {
            for script in [&p2pkh, &p2sh, &p2wpkh, &p2tr] {
                let encoded = address(net, script).expect("encode");
                let decoded = decode_address(net, &encoded).expect("decode");
                assert_eq!(&decoded, script);
            }
        }
        // Uppercase Bech32/Bech32m is accepted; mixed case is rejected.
        let upper = address(Network::Regtest, &p2tr)
            .expect("addr")
            .to_ascii_uppercase();
        assert_eq!(decode_address(Network::Regtest, &upper).expect("upper"), p2tr);
        let mut mixed = upper.clone();
        mixed.replace_range(0..1, "b");
        assert!(decode_address(Network::Regtest, &mixed).is_err());
    }
}
