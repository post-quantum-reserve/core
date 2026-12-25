//! The genesis block of the local test network: fixture `G-0` of
//! `rfcs/specs/wave2-tier1-consensus.md` §8.

use core_types::codec::{
    tx_merkle_root, txid, witness_commitment_root, wtxid, BaseTx, Block, BlockHeader, BoundedVec,
    CodecError, Coinbase, NBits, Timestamp, Transaction, Wire,
};
use core_types::Hash32;
use node::rules::sha3;

/// From the specification, not computed here.
pub const GENESIS_ID: Hash32 = [
    0x1c, 0xe1, 0xc3, 0x56, 0x93, 0x31, 0xb2, 0xe1, 0x8d, 0xc0, 0x2c, 0x15, 0xbc, 0x65, 0x16, 0x3e,
    0xdb, 0xa6, 0x04, 0x8f, 0x3d, 0x09, 0x5e, 0x78, 0x94, 0xcf, 0x93, 0x8d, 0x50, 0x56, 0x0a, 0xd3,
];

/// The easiest target, `2^252`: about every 16th nonce meets it.
const N_BITS: u32 = 0x2010_0000;

/// The encoded genesis block. An error is impossible, and a test makes sure of that.
pub fn genesis_block() -> Result<Vec<u8>, CodecError> {
    let coinbase = Coinbase::new(0, BoundedVec::new(vec![])?, BoundedVec::new(vec![])?)?;
    let tx = Transaction::new(BaseTx::Coinbase(coinbase), BoundedVec::new(vec![])?)?;
    let block = Block {
        header: BlockHeader {
            nonce: [0; 32],
            prev_hash: [0; 32],
            tx_merkle_root: tx_merkle_root(&sha3, &[txid(&sha3, tx.base())])?,
            witness_commitment_root: witness_commitment_root(&sha3, &[wtxid(&sha3, &tx)])?,
            timestamp: Timestamp::new(0)?,
            n_bits: NBits::new(N_BITS)?,
        },
        txs: BoundedVec::new(vec![tx])?,
    };
    Ok(block.encode())
}
