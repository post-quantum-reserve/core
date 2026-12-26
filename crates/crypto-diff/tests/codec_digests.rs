//! Checks the hash table of `vectors/codec_vectors.json` against RustCrypto's `SHA3-256`, and its
//! `pow` rows against the `blake3` crate.
//!
//! The Lean exporter computes the digests with its own small Keccak, and holds two `BLAKE3` outputs
//! as constants. With this check, `crates/core-types/tests/codec_vectors.rs` can use the table as
//! `SHA3-256`, and the `pow` rows hold real `pow_hash` values.

#[path = "../../core-types/tests/support/mod.rs"]
#[allow(dead_code)]
mod support;

use core_types::block::pow_hash;
use core_types::codec::{BlockHeader, NBits, Timestamp, Wire};
use sha3::{Digest, Sha3_256};
use support::Json;

#[test]
fn lean_digests_are_sha3_256() {
    let vectors = Json::vectors();
    let rows = vectors.get("hashes").arr();
    assert_eq!(rows.len(), 123);
    for row in rows {
        let digest: [u8; 32] = Sha3_256::digest(row.get("input").bytes()).into();
        assert_eq!(digest, row.get("digest").hash());
    }
}

#[test]
fn pow_rows_are_real_pow_hashes() {
    let sha3 = |tag: u8, data: &[u8]| Sha3_256::digest([&[tag], data].concat()).into();
    let blake3 = |data: &[u8]| *blake3::hash(data).as_bytes();
    let vectors = Json::vectors();
    let rows = vectors.get("pow").arr();
    assert_eq!(rows.len(), 2);
    for row in rows {
        let h = row.get("header");
        let header = BlockHeader {
            nonce: h.get("nonce").hash(),
            prev_hash: h.get("prev_hash").hash(),
            tx_merkle_root: h.get("tx_merkle_root").hash(),
            witness_commitment_root: h.get("witness_commitment_root").hash(),
            timestamp: Timestamp::new(h.get("timestamp").str().parse().unwrap()).unwrap(),
            n_bits: NBits::new(h.get("n_bits").str().parse().unwrap()).unwrap(),
        };
        assert_eq!(blake3(&header.encode()), row.get("inner").hash());
        assert_eq!(pow_hash(&sha3, &blake3, &header), row.get("digest").hash());
    }
}

/// The values published in `rfcs/specs/wave2-tier1-consensus.md` §8 (G-0, G-1, G-2, byte order)
/// and §4.4.1 (S-1).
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
    assert_eq!(
        hex(block("G-1").get("block_id")),
        "e897aaa604754099809389f76229a130cdbd810e49a79e90b172481b39abf3b0"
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

    let mut signed = vectors.get("signed").arr().iter();
    let s1 = signed.find(|r| r.get("name").str() == "S-1").unwrap();
    // The five sub-digests follow the tag, the genesis id, tx_version and min_spend_height.
    assert_eq!(
        &hex(s1.get("preimage"))[90..410],
        "bf696494ea2da8b66705380c73e684aecb2ba744a2868e7addc614f16367d53c\
         1732e98c027c1ab3bbc4065a319cd7c309c33916aa9f48eefae1d1503c9f2b9c\
         8faa6342bb8b5962bcac62bf1b8d89df95a7fa14be5037551355ed4e6c6ebc6a\
         0701f2173be5948b201798c3f2c0cb3ed7ea2f0a5027b92607f561d6c191eec8\
         aad76dd42281c5f9352a12b0e4d0bc0d1db93caea70dd527d468078a00b62ce8"
    );
    assert_eq!(
        hex(s1.get("message")),
        "359b5ea82230ca8e58be341f4ef1255059bf0ba8c139824c90cb27c2bb549ae0"
    );
}
