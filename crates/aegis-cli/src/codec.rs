//! Text, address, descriptor, JSON, and QR/PSBT payload codecs for `aegis-cli`.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use aegis_check::address::Network;
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::tx;
use aegis_qr::descriptor::{read_account, supported};
use aegis_qr::{text, Progress, Scanner, MAX_MESSAGE_LEN};
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};

use crate::error::CliError;

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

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

/// Map a network name to [`aegis_chain::Network`] for header/Merkle verification.
/// Returns `Ok(None)` for `"testnet3"` / `"test"` so legacy Testnet3 contexts
/// continue to work offline while live `aegis-chain` syncs fail closed rather
/// than misapplying Testnet4 BIP 94 header rules and checkpoints.
pub fn parse_chain_network(s: &str) -> Result<Option<aegis_chain::Network>, CliError> {
    match s {
        "mainnet" | "bitcoin" | "main" => Ok(Some(aegis_chain::Network::Mainnet)),
        "testnet" | "testnet4" => Ok(Some(aegis_chain::Network::Testnet4)),
        "testnet3" | "test" => Ok(None),
        "signet" => Ok(Some(aegis_chain::Network::Signet)),
        "regtest" => Ok(Some(aegis_chain::Network::Regtest)),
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
    aegis_check::address::decode_base58check(network, addr).ok_or_else(|| {
        CliError::Config(format!(
            "invalid Base58Check address '{addr}' for network {}",
            network_name(network)
        ))
    })
}

/// Decode a Bitcoin address (Bech32, Bech32m, or Base58Check P2PKH/P2SH) bound
/// to `network` into its locking script.
pub fn decode_address(network: Network, addr: &str) -> Result<Vec<u8>, CliError> {
    aegis_check::address::decode_address(network, addr).ok_or_else(|| {
        CliError::Config(format!(
            "invalid Bitcoin address '{addr}' for network {}",
            network_name(network)
        ))
    })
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

/// Read an account descriptor (`wpkh([fp/84'/...]xpub...)`,
/// `tr([fp/86'/...]xpub...)` or a bare key expression) for `network`, under the
/// same rules as the app.
pub fn parse_descriptor(desc: &str, network: Network) -> Result<Enrollment, CliError> {
    read_account(desc)
        .and_then(|e| supported(&e, network).map(|()| e))
        .map_err(|e| CliError::Config(format!("account descriptor: {e}")))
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

            fn visit_none<E>(self) -> Result<StrictJson, E> {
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
    let StrictJson(val) =
        serde_json::from_str(raw).map_err(|e| CliError::Config(format!("invalid {label}: {e}")))?;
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
        CliError::Config(format!(
            "{what} '{}' is not valid UTF-8: {e}",
            path.display()
        ))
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
            .map_err(|e| {
                CliError::Io(format!(
                    "failed to sync directory '{}': {e}",
                    parent.display()
                ))
            })?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    /// The cases of the shared reader (`aegis-qr/tests/descriptor.rs`), through
    /// the command line's own entry point (#686, F-13).
    #[test]
    fn the_command_line_accepts_the_same_accounts_as_the_app() {
        let v: Value =
            serde_json::from_str(include_str!("../../aegis-qr/tests/data/descriptors.json")).unwrap();
        for c in v["cases"].as_array().unwrap() {
            let network = match c["network"].as_str().unwrap() {
                "mainnet" => Network::Mainnet,
                "regtest" => Network::Regtest,
                other => panic!("{other}"),
            };
            let r = parse_descriptor(c["text"].as_str().unwrap(), network);
            assert_eq!(r.is_ok(), c["accepted"].as_bool().unwrap(), "{}: {r:?}", c["name"]);
        }
    }

    #[test]
    fn read_limited_refuses_input_over_the_limit() {
        use std::io::Read;
        let at_limit = std::io::repeat(0).take(MAX_INPUT_BYTES);
        assert_eq!(
            read_limited(at_limit, "x").map(|v| v.len() as u64),
            Ok(MAX_INPUT_BYTES)
        );
        let over = std::io::repeat(0).take(MAX_INPUT_BYTES + 1);
        assert!(matches!(read_limited(over, "x"), Err(CliError::Io(_))));
    }

    #[test]
    fn temp_names_differ_and_create_new_never_follows_an_existing_path() {
        let dir = std::env::temp_dir().join(format!("aegis_cli_codec_{}", std::process::id()));
        std::fs::create_dir_all(&dir)
            .map_err(|e| e.to_string())
            .ok();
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
    use aegis_qr::account::bip380_descriptor_checksum;

    #[test]
    fn bip380_checksum_matches_core_recording_descriptors() {
        let d0 = "wpkh(tpubDDXEAqrspuUPMiptsD4yZx8zc3aKmWGkgQWTjhbZNauWfd5EBbhpKfy6DnqbCcSYpSv2cgSZjdhtg2696raYujTiijais7wTd8L86o2THCD/0/*)";
        let d1 = "wpkh(tpubDDXEAqrspuUPMiptsD4yZx8zc3aKmWGkgQWTjhbZNauWfd5EBbhpKfy6DnqbCcSYpSv2cgSZjdhtg2696raYujTiijais7wTd8L86o2THCD/1/*)";
        assert_eq!(bip380_descriptor_checksum(d0), Some(*b"w044e9km"));
        assert_eq!(bip380_descriptor_checksum(d1), Some(*b"lms5ysxr"));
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
        assert_eq!(
            decode_address(Network::Regtest, &upper).expect("upper"),
            p2tr
        );
        let mut mixed = upper.clone();
        mixed.replace_range(0..1, "b");
        assert!(decode_address(Network::Regtest, &mixed).is_err());
    }
}
