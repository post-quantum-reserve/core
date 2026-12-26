//! Addresses and seeds as text (`docs/wallet-format.md` §3): Bech32m over a version byte and 32
//! bytes.

use crate::keys::{Network, Seed};
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use core_types::Hash32;
use std::fmt;
use std::str::FromStr;
use zeroize::Zeroizing;

/// The only version so far, for addresses and for seeds.
const VERSION: u8 = 0x00;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextError {
    /// Not Bech32m, or a character is wrong.
    Damaged,
    /// The prefix is not one of an address, or of a seed.
    UnknownPrefix,
    /// The address belongs to another network.
    WrongNetwork,
    UnknownVersion,
    WrongLength,
}

impl fmt::Display for TextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TextError::Damaged => "it has a typing error or is incomplete",
            TextError::UnknownPrefix => "it does not start like one of this wallet's networks",
            TextError::WrongNetwork => "it belongs to another network",
            TextError::UnknownVersion => "its version is newer than this program",
            TextError::WrongLength => "it has the wrong length",
        })
    }
}

impl std::error::Error for TextError {}

/// Where to send coins: the locking digest of an output, on one network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Address {
    pub network: Network,
    pub locking_digest: Hash32,
}

fn address_prefix(network: Network) -> &'static str {
    match network {
        Network::Testnet => "tpqr",
        Network::Regtest => "rpqr",
    }
}

fn seed_prefix(network: Network) -> &'static str {
    match network {
        Network::Testnet => "tpqrseed",
        Network::Regtest => "rpqrseed",
    }
}

fn payload(data: &[u8; 32]) -> Zeroizing<[u8; 33]> {
    let mut payload = Zeroizing::new([VERSION; 33]);
    payload[1..].copy_from_slice(data);
    payload
}

/// Accepts the text in lower case or in upper case, as Bech32m does, but no mixture of both.
fn decode(
    text: &str,
    prefix: fn(Network) -> &'static str,
) -> Result<(Network, Zeroizing<[u8; 32]>), TextError> {
    let parsed = CheckedHrpstring::new::<Bech32m>(text).map_err(|_| TextError::Damaged)?;
    let hrp = parsed.hrp().to_lowercase();
    let network = Network::ALL
        .into_iter()
        .find(|&network| prefix(network) == hrp)
        .ok_or(TextError::UnknownPrefix)?;
    let mut bytes = parsed.byte_iter();
    match bytes.next() {
        Some(VERSION) => {}
        Some(_) => return Err(TextError::UnknownVersion),
        None => return Err(TextError::WrongLength),
    }
    let mut data = Zeroizing::new([0; 32]);
    if bytes.len() != data.len() {
        return Err(TextError::WrongLength);
    }
    for (to, from) in data.iter_mut().zip(bytes) {
        *to = from;
    }
    // 33 bytes leave one spare bit in the last character. Only 0 is allowed there, so that every
    // address has one text.
    if !encode(prefix(network), &data).is_some_and(|canonical| canonical.eq_ignore_ascii_case(text))
    {
        return Err(TextError::Damaged);
    }
    Ok((network, data))
}

/// `None` never happens: the prefixes are valid and the text is far below Bech32m's length limit.
fn encode(prefix: &str, data: &[u8; 32]) -> Option<Zeroizing<String>> {
    let hrp = Hrp::parse(prefix).ok()?;
    let text = bech32::encode::<Bech32m>(hrp, payload(data).as_slice()).ok()?;
    Some(Zeroizing::new(text))
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = encode(address_prefix(self.network), &self.locking_digest).ok_or(fmt::Error)?;
        f.pad(&text)
    }
}

impl FromStr for Address {
    type Err = TextError;

    fn from_str(text: &str) -> Result<Self, TextError> {
        let (network, digest) = decode(text, address_prefix)?;
        Ok(Address {
            network,
            locking_digest: *digest,
        })
    }
}

impl Address {
    /// Reads an address that must belong to `network`.
    pub fn parse_for(network: Network, text: &str) -> Result<Self, TextError> {
        let address: Address = text.parse()?;
        if address.network == network {
            Ok(address)
        } else {
            Err(TextError::WrongNetwork)
        }
    }
}

/// The recovery text of a seed. Whoever reads it can spend the coins.
pub fn seed_to_text(network: Network, seed: &Seed) -> Option<Zeroizing<String>> {
    encode(seed_prefix(network), seed.as_bytes())
}

pub fn seed_from_text(text: &str) -> Result<(Network, Seed), TextError> {
    let (network, seed) = decode(text, seed_prefix)?;
    Ok((network, Seed::from_bytes(&seed)))
}

const ATOMS_PER_COIN: u64 = 100_000_000;

/// An amount in whole coins with all eight decimals.
pub fn coins_text(atoms: u64) -> String {
    let (coins, rest) = (atoms / ATOMS_PER_COIN, atoms % ATOMS_PER_COIN);
    format!("{coins}.{rest:08} PQR")
}

/// Reads an amount in coins, such as `12` or `0.005`, and returns it in atoms. It takes digits and
/// one point only, so that nobody can read a comma or a space in two ways.
pub fn atoms_from_text(text: &str) -> Option<u64> {
    let (coins, rest) = text.split_once('.').unwrap_or((text, "0"));
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(coins) || !digits(rest) || rest.len() > 8 {
        return None;
    }
    let rest: u64 = format!("{rest:0<8}").parse().ok()?;
    coins
        .parse::<u64>()
        .ok()?
        .checked_mul(ATOMS_PER_COIN)?
        .checked_add(rest)
}
