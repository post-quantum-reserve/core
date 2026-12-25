//! Reads the answer of `tools/genesis-beacon/launch.py check`, to rehearse a launch with it.

use core_types::Hash32;
use node::genesis::{LaunchBeacon, NetworkConfig};
use node_rpc::hex::Hex;
use serde::Deserialize;

/// The parts of the answer that matter here. The rest explains them to the operator.
#[derive(Deserialize)]
struct Answer {
    status: String,
    genesis: Option<Genesis>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Genesis {
    genesis_time: u64,
    genesis_n_bits: u32,
    btc_hash: Hex<Hash32>,
    drand_randomness: Hex<Hash32>,
    expected_genesis_id: Hex<Hash32>,
}

/// The network that the tool's answer describes. Its genesis ID is not checked yet:
/// [`NetworkConfig::open`] does that.
pub fn read(answer: &str) -> Result<NetworkConfig, String> {
    let answer: Answer =
        serde_json::from_str(answer).map_err(|e| format!("not an answer of launch.py: {e}"))?;
    let genesis = match answer.genesis {
        Some(genesis) if answer.status == "ready" => genesis,
        _ => {
            return Err(format!(
                "the launch is not ready: the status is {:?}",
                answer.status
            ))
        }
    };
    Ok(NetworkConfig {
        genesis_time: genesis.genesis_time,
        genesis_n_bits: genesis.genesis_n_bits,
        beacon: Some(LaunchBeacon {
            btc_hash: genesis.btc_hash.0,
            drand_randomness: genesis.drand_randomness.0,
        }),
        expected_genesis_id: genesis.expected_genesis_id.0,
    })
}
