//! Transaction inclusion proofs in the Electrum `get_merkle` form.

use aegis_check::tx::sha256d;

use crate::Hash;

/// The Merkle root a branch proves for `txid` at position `pos`, deepest
/// pairing first, all hashes in internal byte order. `None` when `pos` does
/// not fit the branch. The last transaction of a level with an odd count is
/// paired with itself, so its proof also holds at the next position; nothing
/// here reads the position beyond this check.
pub fn merkle_root(txid: &Hash, pos: u32, branch: &[Hash]) -> Option<Hash> {
    if branch.len() > 32 || (branch.len() < 32 && (pos as u64) >> branch.len() != 0) {
        return None;
    }
    let mut cur = *txid;
    let mut buf = [0u8; 64];
    for (i, sib) in branch.iter().enumerate() {
        if (pos >> i) & 1 == 1 {
            buf[..32].copy_from_slice(sib);
            buf[32..].copy_from_slice(&cur);
        } else {
            buf[..32].copy_from_slice(&cur);
            buf[32..].copy_from_slice(sib);
        }
        cur = sha256d(&buf);
    }
    Some(cur)
}
