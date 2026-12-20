//! Addresses: Bech32 (BIP 173), Bech32m (BIP 350) and Base58Check, as the
//! summary screen shows them (§6). Segwit addresses can also be decoded, as a
//! payee address typed or scanned on the phone is read (§4.2); Base58Check
//! decoding is not built yet.
//!
//! Output scripts carry no network, so every function here takes the
//! [`Network`] the account is bound to (§4.1).

use alloc::string::String;
use alloc::vec::Vec;

use crate::rules::{script_kind, ScriptKind};
use crate::tx::sha256d;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
}

impl Network {
    /// The segwit human-readable part.
    pub fn hrp(self) -> &'static str {
        match self {
            Network::Mainnet => "bc",
            Network::Testnet | Network::Signet => "tb",
            Network::Regtest => "bcrt",
        }
    }

    /// Base58Check version bytes for P2PKH and P2SH.
    fn base58_versions(self) -> (u8, u8) {
        match self {
            Network::Mainnet => (0x00, 0x05),
            _ => (0x6f, 0xc4),
        }
    }
}

// ---------------------------------------------------------------- Bech32 / Bech32m

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    Bech32,
    Bech32m,
}

impl Variant {
    fn constant(self) -> u32 {
        match self {
            Variant::Bech32 => 1,
            Variant::Bech32m => 0x2bc8_30a3,
        }
    }
}

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ v as u32;
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &[u8]) -> impl Iterator<Item = u8> + '_ {
    hrp.iter()
        .map(|c| c >> 5)
        .chain(core::iter::once(0))
        .chain(hrp.iter().map(|c| c & 31))
}

/// Encode 5-bit `data` under a lowercase `hrp`. `None` for an empty HRP, an
/// HRP character outside 33..=126 or uppercase, a value above 31, or a result
/// over BIP 173's 90 characters.
pub fn bech32_encode(hrp: &str, data: &[u8], variant: Variant) -> Option<String> {
    let h = hrp.as_bytes();
    if h.is_empty()
        || h.len() + 7 + data.len() > 90
        || h.iter()
            .any(|&c| !(33..=126).contains(&c) || c.is_ascii_uppercase())
        || data.iter().any(|&d| d > 31)
    {
        return None;
    }
    let pm =
        polymod(hrp_expand(h).chain(data.iter().copied()).chain([0u8; 6])) ^ variant.constant();
    let mut s = String::with_capacity(h.len() + 1 + data.len() + 6);
    s.push_str(hrp);
    s.push('1');
    for d in data {
        s.push(CHARSET[*d as usize] as char);
    }
    for i in 0..6 {
        s.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
    }
    Some(s)
}

/// Decode a Bech32 or Bech32m string into its lowercase HRP, 5-bit data and
/// variant. Rejects mixed case, characters outside 33..=126, an empty HRP, a
/// string over 90 characters and a bad checksum.
pub fn bech32_decode(s: &str) -> Option<(String, Vec<u8>, Variant)> {
    let b = s.as_bytes();
    if b.len() > 90 || b.iter().any(|&c| !(33..=126).contains(&c)) {
        return None;
    }
    let lower = b.iter().any(|c| c.is_ascii_lowercase());
    let upper = b.iter().any(|c| c.is_ascii_uppercase());
    if lower && upper {
        return None;
    }
    let b: Vec<u8> = b.iter().map(|c| c.to_ascii_lowercase()).collect();
    let sep = b.iter().rposition(|&c| c == b'1')?;
    if sep == 0 || sep + 7 > b.len() {
        return None;
    }
    let (hrp, rest) = (&b[..sep], &b[sep + 1..]);
    let mut data = Vec::with_capacity(rest.len());
    for c in rest {
        data.push(CHARSET.iter().position(|x| x == c)? as u8);
    }
    let variant = match polymod(hrp_expand(hrp).chain(data.iter().copied())) {
        1 => Variant::Bech32,
        0x2bc8_30a3 => Variant::Bech32m,
        _ => return None,
    };
    data.truncate(data.len() - 6);
    Some((String::from_utf8(hrp.to_vec()).ok()?, data, variant))
}

/// Regroup bits. Decoding (`pad = false`) rejects more than 4 bits of padding
/// and nonzero padding, as BIP 173 requires.
fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let (mut acc, mut bits) = (0u32, 0u32);
    let maxv = (1u32 << to) - 1;
    let mut out = Vec::new();
    for &v in data {
        if (v as u32) >> from != 0 {
            return None;
        }
        acc = (acc << from) | v as u32;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            out.push(((acc << (to - bits)) & maxv) as u8);
        }
    } else if bits >= from || (acc << (to - bits)) & maxv != 0 {
        return None;
    }
    Some(out)
}

fn witness_program(script: &[u8]) -> Option<(u8, &[u8])> {
    let op = *script.first()?;
    let version = match op {
        0x00 => 0,
        0x51..=0x60 => op - 0x50,
        _ => return None,
    };
    let len = *script.get(1)? as usize;
    if !(2..=40).contains(&len)
        || script.len() != 2 + len
        || (version == 0 && len != 20 && len != 32)
    {
        return None;
    }
    Some((version, &script[2..]))
}

fn segwit_address(hrp: &str, version: u8, program: &[u8]) -> Option<String> {
    let mut data = alloc::vec![version];
    data.extend(convert_bits(program, 8, 5, true)?);
    let variant = if version == 0 {
        Variant::Bech32
    } else {
        Variant::Bech32m
    };
    bech32_encode(hrp, &data, variant)
}

/// Decode a segwit address for `hrp` into its output script (BIP 173, BIP 350).
pub fn decode_segwit(hrp: &str, addr: &str) -> Option<Vec<u8>> {
    let (h, data, variant) = bech32_decode(addr)?;
    let (&version, rest) = data.split_first()?;
    // Addresses are case-insensitive (BIP 173), and so is the HRP given.
    if !h.eq_ignore_ascii_case(hrp) || version > 16 {
        return None;
    }
    let want = if version == 0 {
        Variant::Bech32
    } else {
        Variant::Bech32m
    };
    if variant != want {
        return None;
    }
    let program = convert_bits(rest, 5, 8, false)?;
    let mut script = alloc::vec![
        if version == 0 { 0 } else { 0x50 + version },
        program.len() as u8
    ];
    script.extend_from_slice(&program);
    witness_program(&script)?;
    Some(script)
}

// ---------------------------------------------------------------- Base58Check

const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58check(version: u8, payload: &[u8]) -> String {
    let mut raw = alloc::vec![version];
    raw.extend_from_slice(payload);
    let check = sha256d(&raw);
    raw.extend_from_slice(&check[..4]);
    // Little-endian base-58 accumulator.
    let mut digits: Vec<u8> = Vec::new();
    for &byte in &raw {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut s = String::new();
    for _ in raw.iter().take_while(|&&b| b == 0) {
        s.push('1');
    }
    for d in digits.iter().rev() {
        s.push(B58[*d as usize] as char);
    }
    s
}

// ---------------------------------------------------------------- Scripts to addresses

/// The address of an output script on `network`: P2PKH and P2SH in
/// Base58Check, and any valid witness program (BIP 141 version and length),
/// standard or not, in Bech32 or Bech32m. `None` for a script with no
/// address, such as OP_RETURN or a bare script, so the summary can still show
/// an unknown output's address where one exists (§6).
pub fn address(network: Network, script: &[u8]) -> Option<String> {
    let (pkh, sh) = network.base58_versions();
    match script_kind(script) {
        ScriptKind::P2pkh => Some(base58check(pkh, &script[3..23])),
        ScriptKind::P2sh => Some(base58check(sh, &script[2..22])),
        _ => witness_program(script).and_then(|(v, p)| segwit_address(network.hrp(), v, p)),
    }
}

/// The address in groups of four characters separated by spaces, as Trezor
/// and Ledger display it.
pub fn grouped(addr: &str) -> String {
    let mut s = String::with_capacity(addr.len() + addr.len() / 4);
    for (i, c) in addr.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            s.push(' ');
        }
        s.push(c);
    }
    s
}
