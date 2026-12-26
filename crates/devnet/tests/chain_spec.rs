//! `getchainspec` against values copied by hand from `rfcs/specs/wave2-tier1-consensus.md` v5.5
//! (item T10 of the testnet work list). Changing any constant of the rules fails this test.

mod common;

use common::TestNode;
use serde_json::json;

#[test]
fn the_constants_are_the_ones_of_the_specification() {
    let spec = TestNode::new("spec").call("getchainspec", json!({}));
    assert_eq!(
        spec,
        json!({
            "network": "regtest",
            // §8, G-0
            "genesis_id": "1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3",
            // §2.1
            "header_bytes": 144,
            // §3.3.1
            "target_spacing_seconds": 120,
            "difficulty_half_life_seconds": 172_800,
            // §3.3
            "easiest_n_bits": 0x2010_0000,
            // §3.2 and §3.4
            "max_timestamp": 1_099_511_627_776u64,
            "max_seconds_ahead": 900,
            // §4.5
            "max_block_weight": 2_097_152,
            "weight_per_spendable_output": 471,
            // §4.2
            "max_block_transactions": 4096,
            "max_transaction_inputs": 1024,
            "max_transaction_outputs": 1024,
            "max_miner_tag_bytes": 100,
            // §4.1
            "max_burn_payload_bytes": 80,
            // §5: 21 million coins, and half of them after ten years of blocks
            "max_supply_atoms": 2_100_000_000_000_000u64,
            "half_supply_height": 2_629_800,
            // §4.2 and §4.4
            "signature_bytes": 7856,
            "signature_schemes": [
                { "id": 1, "name": "SLH-DSA-SHA2-128s", "extra_weight_per_input": 0 },
                { "id": 2, "name": "SLH-DSA-SHAKE-128s", "extra_weight_per_input": 0 },
            ],
        })
    );
}
