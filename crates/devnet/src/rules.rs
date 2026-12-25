//! The rules of the local test network: the node's own, with the network's genesis block.

use crate::genesis::GENESIS_ID;
use node::rules::Rules;
use node::spending::Spending;

/// The rules of the local test network. A real node passes [`Spending::REAL`], and tests with many
/// payments use faster signatures.
pub fn regtest(spending: Spending) -> Rules<Spending> {
    Rules {
        genesis_id: GENESIS_ID,
        spending,
    }
}
