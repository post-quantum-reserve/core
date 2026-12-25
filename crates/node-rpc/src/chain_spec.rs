//! `getchainspec`: the constants of the rules, read from the code that applies them (item T10 of
//! the testnet work list). A test compares them with a list written by hand from the
//! specification.

use crate::hex::Hex;
use core_types::codec::{SchemeId, Wire};
use core_types::weight::{ExtraSigWeight, SchemeId as WeighedScheme};
use core_types::{asert, codec, emission, weight, Hash32};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct ChainSpec {
    pub network: &'static str,
    pub genesis_id: Hex<Hash32>,
    pub header_bytes: usize,
    pub target_spacing_seconds: i128,
    pub difficulty_half_life_seconds: i128,
    pub easiest_n_bits: u32,
    pub max_timestamp: u64,
    pub max_seconds_ahead: u64,
    pub max_block_weight: u64,
    pub weight_per_spendable_output: u64,
    pub max_block_transactions: usize,
    pub max_transaction_inputs: usize,
    pub max_transaction_outputs: usize,
    pub max_burn_payload_bytes: usize,
    pub max_miner_tag_bytes: usize,
    pub max_supply_atoms: u64,
    pub half_supply_height: u64,
    pub signature_bytes: usize,
    pub signature_schemes: Vec<Scheme>,
}

#[derive(Debug, Serialize)]
pub struct Scheme {
    pub id: u8,
    pub name: &'static str,
    pub extra_weight_per_input: u64,
}

impl ChainSpec {
    pub fn new(network: &'static str, genesis_id: Hash32) -> Self {
        ChainSpec {
            network,
            genesis_id: Hex(genesis_id),
            header_bytes: codec::HEADER_BYTES,
            target_spacing_seconds: asert::TARGET_SPACING_SECS,
            difficulty_half_life_seconds: asert::ASERT_HALF_LIFE_SECS,
            easiest_n_bits: asert::compress(&asert::MAX_TARGET),
            max_timestamp: codec::MAX_CONSENSUS_TIMESTAMP,
            max_seconds_ahead: node::p2p::sync::MAX_FUTURE,
            max_block_weight: weight::W_MAX,
            weight_per_spendable_output: weight::S_OUT_WEIGHT,
            max_block_transactions: codec::MAX_BLOCK_TXS,
            max_transaction_inputs: codec::MAX_TX_INPUTS,
            max_transaction_outputs: codec::MAX_TX_OUTPUTS,
            max_burn_payload_bytes: codec::MAX_BURN_PAYLOAD,
            max_miner_tag_bytes: codec::MAX_MINER_TAG,
            max_supply_atoms: emission::MAX_SUPPLY_CAP,
            half_supply_height: emission::FRONTIER_PERIOD_BLOCKS,
            signature_bytes: codec::SIGNATURE_BYTES,
            signature_schemes: schemes(),
        }
    }
}

/// Every scheme byte that the decoder accepts.
fn schemes() -> Vec<Scheme> {
    let accepted = (0..=u8::MAX).filter_map(|id| Some((id, SchemeId::decode(&[id]).ok()?)));
    accepted
        .map(|(id, scheme)| {
            let (name, weighed) = match scheme {
                SchemeId::Sha2_128s => ("SLH-DSA-SHA2-128s", WeighedScheme::SlhDsaSha2_128s),
                SchemeId::Shake128s => ("SLH-DSA-SHAKE-128s", WeighedScheme::SlhDsaShake128s),
            };
            Scheme {
                id,
                name,
                extra_weight_per_input: ExtraSigWeight::TESTNET_V0.get(weighed),
            }
        })
        .collect()
}
