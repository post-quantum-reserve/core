//! The wallet file: the seed and the network it is for.

use crate::keys::{Key, KeyPath, Network, Seed};
use crate::text::{seed_from_text, seed_to_text};
use core_types::Hash32;
use zeroize::Zeroizing;

const FIRST_LINE: &str = "pqr-wallet 1";

/// A seed and the one chain it signs for.
///
/// The genesis ID is part of every signature. It is fixed when the wallet is made, so that a
/// signing request cannot choose another chain.
#[derive(Clone)]
pub struct Wallet {
    pub network: Network,
    pub genesis_id: Hash32,
    pub seed: Seed,
}

impl Wallet {
    pub fn key(&self, path: &KeyPath) -> Key {
        self.seed.key(self.network, path)
    }

    /// The file's text, or `None` if the seed cannot be written, which never happens.
    pub fn to_text(&self) -> Option<Zeroizing<String>> {
        let seed = seed_to_text(self.network, &self.seed)?;
        let genesis = to_hex(&self.genesis_id);
        Some(Zeroizing::new(format!(
            "{FIRST_LINE}\nseed {}\ngenesis {genesis}\n",
            *seed
        )))
    }

    pub fn from_text(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        if lines.next() != Some(FIRST_LINE) {
            return Err("this is not a wallet file of version 1".into());
        }
        let seed = lines.next().and_then(|line| line.strip_prefix("seed "));
        let genesis = lines.next().and_then(|line| line.strip_prefix("genesis "));
        let (Some(seed), Some(genesis), None) = (seed, genesis, lines.next()) else {
            return Err("the wallet file must have three lines".into());
        };
        let (network, seed) =
            seed_from_text(seed).map_err(|e| format!("the seed in the wallet file: {e}"))?;
        Ok(Wallet {
            network,
            genesis_id: hash_from_hex(genesis)?,
            seed,
        })
    }
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<u8>> = text
        .chars()
        .map(|c| c.to_digit(16).map(|d| d as u8))
        .collect();
    let digits = digits.filter(|d| d.len() % 2 == 0)?;
    Some(digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect())
}

pub fn hash_from_hex(text: &str) -> Result<Hash32, String> {
    from_hex(text)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| "a genesis ID has 64 hexadecimal digits".into())
}
