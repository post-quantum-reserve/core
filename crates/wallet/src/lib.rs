//! Testnet v0 wallet prototype (#96, #162): keys from one seed, addresses, and a signer that
//! works out everything it signs from the transaction itself.
//!
//! `docs/wallet-format.md` specifies the formats. `scripts/wallet_reference.py` is a second
//! implementation of them that shares no code with this crate, and the tests compare the two.
//!
//! Off consensus: nothing here decides whether a transaction is valid. Pre-launch: no coin exists
//! yet, so there is no Mainnet network here, and the wallet file is not encrypted.
#![forbid(unsafe_code)]

pub mod cli;
pub mod file;
pub mod history;
pub mod keys;
pub mod pay;
pub mod request;
pub mod scan;
pub mod text;

use core_types::Hash32;
use sha3::{Digest, Sha3_256};

/// `SHA3-256(tag ‖ data)`, the hash that `core_types::codec` asks for.
pub fn tagged_sha3(tag: u8, data: &[u8]) -> Hash32 {
    Sha3_256::new()
        .chain_update([tag])
        .chain_update(data)
        .finalize()
        .into()
}
