//! Replays `vectors/spend_vectors.json`, which `lean/consensus-rules/ExportSpendVectors.lean`
//! computes from `SpendSpec.lean`, against `core_types::spend`.
//!
//! The rows use the toy hash and toy signature of `SpendVectors.lean`, so they test the rules
//! and never the primitives.

#[allow(dead_code)]
mod support;

use core_types::codec::*;
use core_types::spend::{connect_block, Env, SpendError, Utxo, UtxoEntry};
use core_types::Hash32;
use support::Json;

const SPEND_VECTORS: &str = include_str!("../../../vectors/spend_vectors.json");

/// Four 64-bit FNV-style lanes over `tag ‖ data`. Not a cryptographic hash.
fn toy_hash(tag: u8, data: &[u8]) -> Hash32 {
    let mut out = [0; 32];
    for (seed, lane) in (1u64..).zip(out.chunks_exact_mut(8)) {
        let x = std::iter::once(&tag).chain(data).fold(seed, |x, &b| {
            x.wrapping_add(u64::from(b) + 1)
                .wrapping_mul(0x100_0000_01b3)
        });
        lane.copy_from_slice(&x.to_le_bytes());
    }
    out
}

/// The first 32 signature bytes are the toy hash of `0xff ‖ scheme ‖ pubkey ‖ message`.
fn toy_verify(
    scheme: SchemeId,
    pubkey: &[u8; 32],
    message: &Hash32,
    signature: &[u8; SIGNATURE_BYTES],
) -> bool {
    let data = [&[scheme.byte()][..], pubkey, message].concat();
    signature[..32] == toy_hash(0xff, &data)
}

fn int<T: std::str::FromStr<Err: std::fmt::Debug>>(j: &Json) -> T {
    j.str().parse().unwrap()
}

fn utxo(j: &Json) -> Utxo {
    let entries = j.arr().iter().map(|e| {
        let prevout = OutPoint {
            txid: e.get("txid").hash(),
            vout: int(e.get("vout")),
        };
        let entry = UtxoEntry {
            output: Spendable {
                amount: Amount::new(int(e.get("amount"))).unwrap(),
                locking_digest: e.get("locking_digest").hash(),
            },
            create_height: int(e.get("create_height")),
            is_coinbase: e.get("coinbase").bool(),
        };
        (prevout, entry)
    });
    let set: Utxo = entries.collect();
    assert_eq!(set.len(), j.arr().len(), "an OutPoint is listed twice");
    set
}

fn witness(j: &Json) -> InputWitness {
    let mut signature = Box::new([0; SIGNATURE_BYTES]);
    signature[..32].copy_from_slice(&j.get("signature_head").hash());
    InputWitness {
        scheme: SchemeId::decode(&[int(j.get("scheme_id"))]).unwrap(),
        pubkey: j.get("pubkey").hash(),
        signature,
    }
}

fn transaction(j: &Json) -> Transaction {
    let base = BaseTx::decode(&j.get("base_tx").bytes()).unwrap();
    let witness = j.get("witness").arr().iter().map(witness).collect();
    Transaction::new(base, BoundedVec::new(witness).unwrap()).unwrap()
}

/// The rule each invalid row breaks, judged from its name and not from the code.
fn reason(name: &str) -> SpendError {
    use SpendError::*;
    match name {
        "claim one atom too many" | "claim above subsidy without spends" => CoinbaseAboveLimit,
        "coinbase height too low" | "coinbase height too high" => CoinbaseHeightMismatch,
        "height zero" => GenesisHeight,
        "no transactions" | "no coinbase" | "coinbase after a spend" => MissingCoinbase,
        "two coinbases" => ExtraCoinbase,
        "same input twice in one spend" | "same input in two spends" => DuplicateInput,
        "missing input" | "spend it before it is created" => MissingInput,
        "spend the coinbase of the same block" => MissingInput,
        "outputs exceed inputs by one" | "burn one atom too many" => OutputsExceedInputs,
        "inputs above the supply cap" => SupplyCapExceeded,
        "min_spend_height one above" | "min_spend_height u64 max" => AbsoluteLock,
        "spend it with a one-block relative lock"
        | "min_input_age_blocks one above"
        | "min_input_age_blocks u32 max" => RelativeLock,
        "coinbase output at 719 blocks" => ImmatureCoinbase,
        "negative vector: valid signature by another key"
        | "negative vector: scheme 0x02 over a 0x01 commitment" => KeyMismatch,
        "signatures of two inputs exchanged"
        | "signature for other outputs"
        | "signature for another input amount" => InvalidSignature,
        other => panic!("no reason for the invalid row {other}"),
    }
}

#[test]
fn spend_blocks_match_lean() {
    let vectors = Json::parse(SPEND_VECTORS);
    assert_eq!(toy_hash(b'a', b"bc"), vectors.get("toy_hash_abc").hash());
    assert_eq!(
        core_types::emission::subsidy_at_height(1000),
        int::<u64>(vectors.get("subsidy_at_1000"))
    );
    let env = Env {
        hash: toy_hash,
        verify: toy_verify,
        genesis_id: vectors.get("genesis_id").hash(),
    };
    let parent = utxo(vectors.get("spend_utxo"));

    let rows = vectors.get("spend_blocks").arr();
    assert_eq!(rows.len(), 37);
    for row in rows {
        let name = row.get("name").str();
        let txs: Vec<_> = row.get("txs").arr().iter().map(transaction).collect();
        let want = if row.get("valid").bool() {
            Ok(utxo(row.get("next")))
        } else {
            Err(reason(name))
        };
        let got = connect_block(&env, int(row.get("height")), &parent, &txs);
        assert_eq!(got, want, "{name}");

        // §4.2: a block is invalid if an `OutPoint` it creates is still unspent.
        for (created, entry) in want
            .iter()
            .flatten()
            .filter(|(k, _)| !parent.contains_key(k))
        {
            let mut occupied = parent.clone();
            occupied.insert(*created, *entry);
            let got = connect_block(&env, int(row.get("height")), &occupied, &txs);
            assert_eq!(got, Err(SpendError::OutPointExists), "{name}");
        }
    }
}
