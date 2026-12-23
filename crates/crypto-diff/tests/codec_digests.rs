//! Checks the hash table of `vectors/codec_vectors.json` against RustCrypto's `SHA3-256`.
//!
//! The Lean exporter computes those digests with its own small Keccak. With this check,
//! `crates/core-types/tests/codec_vectors.rs` can use the table as `SHA3-256`.

#[path = "../../core-types/tests/support/mod.rs"]
#[allow(dead_code)]
mod support;

use sha3::{Digest, Sha3_256};
use support::Json;

#[test]
fn lean_digests_are_sha3_256() {
    let vectors = Json::vectors();
    let rows = vectors.get("hashes").arr();
    assert_eq!(rows.len(), 120);
    for row in rows {
        let digest: [u8; 32] = Sha3_256::digest(row.get("input").bytes()).into();
        assert_eq!(digest, row.get("digest").hash());
    }
}

/// The values published in `rfcs/specs/wave2-tier1-consensus.md` §8 (G-0, G-2, byte order).
#[test]
fn published_genesis_values() {
    let vectors = Json::vectors();
    let block = |name: &str| {
        let mut rows = vectors.get("blocks").arr().iter();
        rows.find(|r| r.get("name").str() == name).unwrap()
    };
    let hex = |j: &Json| -> String { j.bytes().iter().map(|b| format!("{b:02x}")).collect() };
    let g0 = block("G-0");
    assert_eq!(
        hex(g0.get("block_id")),
        "1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3"
    );
    assert_eq!(
        hex(&g0.get("txids").arr()[0]),
        "04c201f85150b3b9c157fb4cc47738bee9c8703cbe1446bb4640344ab0c84d9c"
    );
    assert_eq!(
        hex(&g0.get("wtxids").arr()[0]),
        "4528fd00b40545848e92ca7a9e9ae482239cce618b6d5f878f2865643c7ce0db"
    );
    let g2 = block("G-2");
    assert_eq!(
        hex(g2.get("block_id")),
        "93db1391ff63342dc7c33da01df3e90c1eef2e74300713542fa6b9cd075f0200"
    );
    let block_bytes = hex(g2.get("block"));
    assert_eq!(
        &block_bytes[128..256],
        "0eafd6a945c3ca107586df861ffd3423d6963e27a39af26cd70f00c3409e7449\
         1ecbd7b226f61316060f9cf2748f441ee76fc325970fba3c763743e366b9bf64"
    );
    assert!(hex(block("btc_hash_be ascending").get("block_id")).starts_with("7c3c2c6b"));
    assert!(hex(block("btc_hash_be descending").get("block_id")).starts_with("45689bad"));
}
