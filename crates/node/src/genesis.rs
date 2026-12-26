//! The genesis block of a network, derived from its launch inputs
//! (`rfcs/specs/wave2-tier1-consensus.md` §§3.1 and 6.1).
//!
//! A network pins its inputs and the ID that they must give. [`NetworkConfig::open`] derives the
//! block, compares the ID, and opens the block store only if they agree. So a wrong ID cannot
//! start a node, and neither can right-looking inputs with one wrong byte.
//!
//! The two launch hashes are plain bytes here. Whether the first is the right Bitcoin block and
//! the second a real drand round is checked before launch by `tools/genesis-beacon/launch.py`,
//! because this crate contains no Bitcoin or elliptic-curve code (§6.1 step 4). That tool has its
//! own encoder, and tests on both sides compare the two.

use crate::chain::ChainStore;
use crate::error::StoreError;
use crate::fs::ArchiveFs;
use crate::index::UtxoIndex;
use crate::rules::{sha3, Rules, SpendRules};
use core_types::codec::{
    block_id, tx_merkle_root, txid, witness_commitment_root, wtxid, BaseTx, Block, BlockHeader,
    BoundedVec, CodecError, Coinbase, NBits, Timestamp, Transaction, Wire,
};
use core_types::Hash32;
use std::fmt;

/// The start of the `miner_tag` of a launched network (§6.1 step 2).
pub const LAUNCH_TAG_PREFIX: &[u8; 15] = b"PQR-MAINNET-V1:";

/// The two public random values that nobody could know before the launch (§6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LaunchBeacon {
    /// Hash of the Bitcoin block `H_btc` in the order that Bitcoin software shows it, so with the
    /// zero bytes first (step 3).
    pub btc_hash: Hash32,
    /// `randomness` of the drand round `R_launch` (step 4).
    pub drand_randomness: Hash32,
}

/// What fixes the genesis block of a network, and with it the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkConfig {
    /// `GENESIS_TIMESTAMP`, in Unix seconds.
    pub genesis_time: u64,
    /// `GENESIS_NBITS`.
    pub genesis_n_bits: u32,
    /// `None` for a local test network, whose `miner_tag` is empty.
    pub beacon: Option<LaunchBeacon>,
    pub expected_genesis_id: Hash32,
}

/// Why a network has no genesis block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenesisError {
    /// The time or the difficulty is one that no header may have.
    Input(CodecError),
    /// The inputs give a block with another ID than the network expects.
    WrongId { expected: Hash32, derived: Hash32 },
}

/// Why a node does not start.
#[derive(Debug)]
pub enum OpenError {
    Genesis(GenesisError),
    Store(StoreError),
}

impl NetworkConfig {
    /// The encoded genesis block, derived from the inputs. Fails if it does not have the expected
    /// ID.
    pub fn genesis_block(&self) -> Result<Vec<u8>, GenesisError> {
        let block = self.derive().map_err(GenesisError::Input)?;
        let derived = block_id(&sha3, &block.header);
        if derived != self.expected_genesis_id {
            return Err(GenesisError::WrongId {
                expected: self.expected_genesis_id,
                derived,
            });
        }
        Ok(block.encode())
    }

    /// Opens the block store of this network, with its genesis block derived and checked. Nothing
    /// is read or written if that fails. `segment_bytes` is as for [`ChainStore::open`].
    pub fn open<F: ArchiveFs, I: UtxoIndex, S: SpendRules>(
        &self,
        fs: F,
        segment_bytes: u64,
        index: I,
        spending: S,
    ) -> Result<ChainStore<F, I, Rules<S>>, OpenError> {
        let genesis = self.genesis_block().map_err(OpenError::Genesis)?;
        let genesis_id = self.expected_genesis_id;
        let rules = Rules {
            genesis_id,
            spending,
        };
        ChainStore::open(fs, segment_bytes, index, rules, genesis_id, &genesis)
            .map_err(OpenError::Store)
    }

    fn derive(&self) -> Result<Block, CodecError> {
        let miner_tag = match &self.beacon {
            Some(beacon) => [
                LAUNCH_TAG_PREFIX.as_slice(),
                &beacon.btc_hash,
                &beacon.drand_randomness,
            ]
            .concat(),
            None => Vec::new(),
        };
        let coinbase = Coinbase::new(0, BoundedVec::new(miner_tag)?, BoundedVec::new(vec![])?)?;
        let tx = Transaction::new(BaseTx::Coinbase(coinbase), BoundedVec::new(vec![])?)?;
        Ok(Block {
            header: BlockHeader {
                nonce: [0; 32],
                prev_hash: [0; 32],
                tx_merkle_root: tx_merkle_root(&sha3, &[txid(&sha3, tx.base())])?,
                witness_commitment_root: witness_commitment_root(&sha3, &[wtxid(&sha3, &tx)])?,
                timestamp: Timestamp::new(self.genesis_time)?,
                n_bits: NBits::new(self.genesis_n_bits)?,
            },
            txs: BoundedVec::new(vec![tx])?,
        })
    }
}

impl fmt::Display for GenesisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GenesisError::Input(CodecError::TimestampOutOfRange) => {
                write!(f, "the genesis time is above 2^40")
            }
            GenesisError::Input(CodecError::NonCanonicalNBits) => {
                write!(f, "the genesis difficulty (n_bits) is not a canonical one")
            }
            GenesisError::Input(e) => write!(f, "the genesis block cannot be encoded: {e:?}"),
            GenesisError::WrongId { expected, derived } => {
                write!(f, "the launch inputs give the genesis ID ")?;
                write_hex(f, derived)?;
                write!(f, ", but the network expects ")?;
                write_hex(f, expected)
            }
        }
    }
}

impl std::error::Error for GenesisError {}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::Genesis(e) => e.fmt(f),
            OpenError::Store(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for OpenError {}

fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    bytes.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
}
