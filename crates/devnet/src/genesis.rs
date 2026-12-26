//! The local test network. Its genesis block is fixture `G-0` of
//! `rfcs/specs/wave2-tier1-consensus.md` §8.

use core_types::Hash32;
use node::genesis::{GenesisError, NetworkConfig};

/// From the specification, not computed here.
pub const GENESIS_ID: Hash32 = [
    0x1c, 0xe1, 0xc3, 0x56, 0x93, 0x31, 0xb2, 0xe1, 0x8d, 0xc0, 0x2c, 0x15, 0xbc, 0x65, 0x16, 0x3e,
    0xdb, 0xa6, 0x04, 0x8f, 0x3d, 0x09, 0x5e, 0x78, 0x94, 0xcf, 0x93, 0x8d, 0x50, 0x56, 0x0a, 0xd3,
];

pub const REGTEST: NetworkConfig = NetworkConfig {
    genesis_time: 0,
    // The easiest target, `2^252`: about every 16th nonce meets it.
    genesis_n_bits: 0x2010_0000,
    beacon: None,
    expected_genesis_id: GENESIS_ID,
};

/// The encoded genesis block. An error is impossible, and a test makes sure of that.
pub fn genesis_block() -> Result<Vec<u8>, GenesisError> {
    REGTEST.genesis_block()
}
