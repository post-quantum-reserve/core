//! What a miner does with a template: only the first 32 bytes, the nonce, change.

use core_types::block::pow_hash;
use core_types::codec::{BlockHeader, Wire, HEADER_BYTES};
use core_types::u256::U256;
use node::rules::{blake3, sha3};

/// Tries at most `tries` nonces and leaves the first good one in `block`. Returns whether there
/// was one.
///
/// This is for the test network, whose target almost every 16th nonce meets. Real mining needs a
/// GPU, and a hosted computer must never do it (`AGENTS.md` §3 item 5).
pub fn solve(block: &mut [u8], target: &U256, tries: u64) -> bool {
    let Some(bytes) = block.get_mut(..HEADER_BYTES) else {
        return false;
    };
    let Ok(mut header) = BlockHeader::decode(bytes) else {
        return false;
    };
    for nonce in 0..tries {
        header.nonce[..8].copy_from_slice(&nonce.to_le_bytes());
        if U256::from_be_bytes(&pow_hash(&sha3, &blake3, &header)) <= *target {
            bytes.copy_from_slice(&header.encode());
            return true;
        }
    }
    false
}
