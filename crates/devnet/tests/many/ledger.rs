//! The coins of a chain, worked out from its blocks alone, to compare with what a node has.
//!
//! It shares only the encoding and the IDs with the node: no rule, no index and no amount.

use core_types::codec::{txid, BaseTx, Block, TxOut, Wire};
use core_types::Hash32;
use node::rules::sha3;
use std::collections::{BTreeMap, HashSet};

/// What a coin is worth, who owns it, the height it is from and whether a miner made it.
pub type Coin = (u64, Hash32, u64, bool);

#[derive(Default)]
pub struct Ledger {
    pub coins: BTreeMap<(Hash32, u32), Coin>,
    pub burned: u128,
    pub height: u64,
    /// Length of all its blocks.
    pub bytes: u64,
    pub txids: HashSet<Hash32>,
}

/// All atoms that blocks up to this height may make: `floor(C * h / (h + K))` with the numbers of
/// `rfcs/specs/wave2-tier1-consensus.md` §5.
fn supply(height: u64) -> u128 {
    let h = u128::from(height);
    2_100_000_000_000_000 * h / (h + 2_629_800)
}

impl Ledger {
    /// `blocks` are those of one chain, from genesis on. Panics if a coin is spent that is not
    /// there, or if there are more or fewer coins than the schedule and the burns leave.
    pub fn new(blocks: impl Iterator<Item = Vec<u8>>) -> Self {
        let mut ledger = Ledger::default();
        for (height, block) in (0..).zip(blocks) {
            ledger.add(height, &Block::decode(&block).unwrap());
            ledger.height = height;
            ledger.bytes += block.len() as u64;
        }
        let atoms = ledger.coins.values().map(|coin| u128::from(coin.0));
        let there: u128 = atoms.sum::<u128>() + ledger.burned;
        assert_eq!(there, supply(ledger.height), "height {}", ledger.height);
        ledger
    }

    fn add(&mut self, height: u64, block: &Block) {
        for (n, tx) in block.txs.as_slice().iter().enumerate() {
            let id = txid(&sha3, tx.base());
            assert!(self.txids.insert(id), "a transaction is there twice");
            let outputs = match tx.base() {
                BaseTx::Coinbase(coinbase) => {
                    assert_eq!((n, coinbase.block_height()), (0, height));
                    coinbase.outputs()
                }
                BaseTx::Spend(spend) => {
                    assert!(n > 0);
                    for input in spend.inputs.as_slice() {
                        let coin = (input.prevout.txid, input.prevout.vout);
                        assert!(self.coins.remove(&coin).is_some(), "no such coin");
                    }
                    spend.outputs.as_slice()
                }
            };
            for (vout, output) in (0..).zip(outputs) {
                match output {
                    TxOut::Spendable(o) => {
                        let coin = (o.amount.get(), o.locking_digest, height, n == 0);
                        assert!(self.coins.insert((id, vout), coin).is_none());
                    }
                    TxOut::BurnData(burn) => self.burned += u128::from(burn.amount.get()),
                }
            }
        }
    }
}
