//! The vectors that `scripts/wallet_reference.py` wrote.
#![allow(dead_code)] // No test file uses all of this.

use core_types::codec::{Amount, BoundedVec, Spendable, Wire};
use core_types::Hash32;
use wallet::file::{from_hex, Wallet};
use wallet::keys::{KeyPath, Network, Seed};

const VECTORS: &str = include_str!("../fixtures/wallet_vectors.txt");

/// The fields after `name` on each line that starts with it.
pub fn vectors(name: &str) -> Vec<Vec<&'static str>> {
    let lines = VECTORS.lines().map(|line| line.split(' '));
    lines
        .filter_map(|mut words| (words.next() == Some(name)).then(|| words.collect()))
        .collect()
}

pub fn hex<const N: usize>(text: &str) -> [u8; N] {
    from_hex(text).unwrap().try_into().unwrap()
}

pub fn network(name: &str) -> Network {
    let mut all = Network::ALL.into_iter();
    all.find(|network| network.name() == name).unwrap()
}

pub fn path(text: &str) -> KeyPath {
    KeyPath::decode(&from_hex(text).unwrap()).unwrap()
}

/// The wallet of the vectors' signing request.
pub fn test_wallet() -> Wallet {
    Wallet {
        network: Network::Testnet,
        genesis_id: hex(vectors("genesis")[0][0]),
        seed: Seed::from_bytes(&std::array::from_fn(|i| i as u8)),
    }
}

/// A regtest wallet for a chain that starts with `genesis_id`.
pub fn regtest_wallet(genesis_id: Hash32) -> Wallet {
    Wallet {
        network: Network::Regtest,
        genesis_id,
        seed: Seed::from_bytes(&[6; 32]),
    }
}

pub fn list<T, const LO: usize, const HI: usize>(items: Vec<T>) -> BoundedVec<T, LO, HI> {
    BoundedVec::new(items).unwrap()
}

pub fn spendable(atoms: u64, locking_digest: Hash32) -> Spendable {
    Spendable {
        amount: Amount::new(atoms).unwrap(),
        locking_digest,
    }
}
