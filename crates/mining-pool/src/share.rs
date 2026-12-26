//! A share is a nonce whose hash is good, but not always good enough for a block. It proves work.
//!
//! The nonce itself says whose work it is and how good its hash must be, so nobody can claim the
//! work of another miner or choose the difficulty after seeing the hash:
//!
//! | Bytes | Meaning |
//! | --- | --- |
//! | 0..16 | [`miner_id`] |
//! | 16 | The level: the share target is `2^level` times easier than the block's |
//! | 17..24 | Free, for the miner's own machines |
//! | 24..32 | Counter, where the GPU kernel of `hardware/gpu` has it |

use core_types::u256::U256;
use core_types::Hash32;
use node::rules::sha3;

/// Tags of the pool's own hashes. No consensus rule uses these bytes.
pub(crate) const TAG_LOG: u8 = 0xf0;
const TAG_MINER: u8 = 0xf1;
pub(crate) const TAG_JOB: u8 = 0xf2;
pub(crate) const TAG_TRANSACTION: u8 = 0xf3;

/// The part of a nonce that the miner chooses: bytes 16..32.
pub type Tail = [u8; 16];

/// One block's worth of work. A share at level `n` is worth `2^-n` of it.
pub const BLOCK_UNITS: u64 = 1 << 32;

/// The start of every nonce of the miner who is paid at `payee`.
pub fn miner_id(payee: &Hash32) -> [u8; 16] {
    let hash = sha3(TAG_MINER, payee);
    std::array::from_fn(|i| hash[i])
}

pub fn nonce(payee: &Hash32, tail: &Tail) -> Hash32 {
    let mut nonce = [0; 32];
    nonce[..16].copy_from_slice(&miner_id(payee));
    nonce[16..].copy_from_slice(tail);
    nonce
}

/// The tail for a level, a machine and a counter.
pub fn tail(level: u8, machine: [u8; 7], counter: u64) -> Tail {
    let mut tail = [level; 16];
    tail[1..8].copy_from_slice(&machine);
    tail[8..].copy_from_slice(&counter.to_le_bytes());
    tail
}

pub fn level(tail: &Tail) -> u8 {
    tail[0]
}

/// What a share is worth at `level`, which is at most 32.
pub fn units(level: u8) -> u64 {
    BLOCK_UNITS >> level
}

/// The largest hash that counts at `level`: `(target + 1) * 2^level - 1`, so that exactly one in
/// `2^level` shares is a block. `None` if that is more than 256 bits.
pub fn share_target(target: &U256, level: u8) -> Option<U256> {
    let hashes = target.checked_add(&U256::ONE)?;
    let level = u32::from(level);
    if level > 255 || hashes > U256::MAX.shr(level) {
        return None;
    }
    hashes.shl(level).checked_sub(&U256::ONE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nonces_name_their_miner_and_level() {
        let tail = tail(5, [1, 2, 3, 4, 5, 6, 7], 0x0102_0304_0506_0708);
        let nonce = nonce(&[9; 32], &tail);
        assert_eq!(nonce[..16], miner_id(&[9; 32]));
        assert_ne!(miner_id(&[9; 32]), miner_id(&[8; 32]));
        assert_eq!(
            nonce[16..],
            [5, 1, 2, 3, 4, 5, 6, 7, 8, 7, 6, 5, 4, 3, 2, 1]
        );
        assert_eq!(level(&tail), 5);
    }

    /// By hand: at the easiest target, 2^252, there are 2^252 + 1 good hashes.
    #[test]
    fn share_targets() {
        // The highest target that a level can have, and one more.
        for level in [1, 8, 255] {
            let hashes = U256::MAX.shr(u32::from(level));
            let target = hashes.checked_sub(&U256::ONE).unwrap();
            assert!(share_target(&target, level).is_some());
            assert_eq!(share_target(&hashes, level), None);
        }
        let easiest = U256::ONE.shl(252);
        assert_eq!(share_target(&easiest, 0), Some(easiest));
        assert_eq!(
            share_target(&easiest, 3),
            Some(U256([7, 0, 0, 1 << 63])),
            "8 * (2^252 + 1) - 1"
        );
        assert_eq!(share_target(&easiest, 4), None);
        assert_eq!(share_target(&U256::ONE, 10), Some(U256([2047, 0, 0, 0])));
        // 2^255 hashes are good, and all 2^256 at one level more, which 256 bits cannot count.
        let half = U256::MAX.shr(1);
        assert_eq!(share_target(&half, 0), Some(half));
        assert_eq!(share_target(&half, 1), None);
        assert_eq!(share_target(&U256::MAX, 0), None);
    }

    #[test]
    fn a_level_halves_the_worth() {
        assert_eq!(units(0), 1 << 32);
        assert_eq!(units(10), 1 << 22);
    }
}
