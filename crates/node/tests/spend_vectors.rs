//! The spending rules on the coins of the block store.
//!
//! The first test replays `vectors/spend_vectors.json`, which Lean computes from `SpendSpec.lean`.
//! `crates/core-types/tests/spend_vectors.rs` replays it on a plain map and describes the rows. They
//! use a toy hash and toy signatures. `spending.rs` tests the real ones.

mod common;
#[allow(dead_code)]
#[path = "../../core-types/tests/support/mod.rs"]
mod support;

use common::{Fault, SimDisk};
use core_types::codec::*;
use core_types::spend::{connect_block, Env, Failure, UtxoEntry};
use core_types::Hash32;
use node::chain::{ChainStore, Coins};
use node::error::StoreError;
use node::index::{CoinChanges, MemoryIndex, OutPoint};
use node::rules::{sha3, Rules, SpendRules};
use node::spending::{decode_coin, encode_coin, Spending};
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

/// The coins of a row, as bytes that this test puts together itself.
fn coins(j: &Json) -> CoinChanges {
    let coins = j.arr().iter().map(|e| {
        let at = OutPoint {
            txid: e.get("txid").hash(),
            vout: int(e.get("vout")),
        };
        let [amount, height] = ["amount", "create_height"].map(|k| int::<u64>(e.get(k)));
        let bytes = [
            &amount.to_le_bytes()[..],
            &e.get("locking_digest").hash(),
            &height.to_le_bytes(),
            &[u8::from(e.get("coinbase").bool())],
        ];
        (at, Some(bytes.concat()))
    });
    coins.collect()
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

/// The rules with the toy functions. When asked for one transaction, whichever it is, they check a
/// whole block of a row instead.
struct Row {
    genesis_id: Hash32,
    height: u64,
    txs: Vec<Transaction>,
}

impl SpendRules for Row {
    fn spend(
        &self,
        _: &Hash32,
        _: u64,
        _: &Transaction,
        coins: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError> {
        let toy = Env {
            hash: toy_hash,
            verify: toy_verify,
            genesis_id: self.genesis_id,
        };
        match connect_block(&toy, self.height, coins, &self.txs) {
            Ok(()) => Ok(Some(0)),
            Err(Failure::Invalid(_)) => Ok(None),
            Err(Failure::Local(e)) => Err(e),
        }
    }

    fn connect(
        &self,
        genesis_id: &Hash32,
        height: u64,
        block: &[u8],
        coins: &mut Coins<'_>,
    ) -> Result<bool, StoreError> {
        assert_eq!(height, 0, "no block is added after genesis");
        Spending::REAL.connect(genesis_id, height, block, coins)
    }
}

/// A store that only has a genesis block.
fn store<S: SpendRules>(spending: S) -> ChainStore<SimDisk, MemoryIndex, Rules<S>> {
    let none = || BoundedVec::new(vec![]).unwrap();
    let coinbase = Coinbase::new(0, none(), BoundedVec::new(vec![]).unwrap()).unwrap();
    let witness = BoundedVec::new(vec![]).unwrap();
    let tx = Transaction::new(BaseTx::Coinbase(coinbase), witness).unwrap();
    let header = BlockHeader {
        nonce: [0; 32],
        prev_hash: [0; 32],
        tx_merkle_root: tx_merkle_root(&sha3, &[txid(&sha3, tx.base())]).unwrap(),
        witness_commitment_root: witness_commitment_root(&sha3, &[wtxid(&sha3, &tx)]).unwrap(),
        timestamp: Timestamp::new(0).unwrap(),
        n_bits: NBits::new(0x2010_0000).unwrap(),
    };
    let genesis_id = block_id(&sha3, &header);
    let txs = BoundedVec::new(vec![tx]).unwrap();
    let genesis = Block { header, txs }.encode();
    let rules = Rules {
        genesis_id,
        spending,
    };
    let disk = SimDisk::new(Fault::Never);
    let index = MemoryIndex::default();
    ChainStore::open(disk, 1 << 20, index, rules, genesis_id, &genesis).unwrap()
}

/// Asks the rules on top of `coins` and returns the coins afterwards, or `None` if they refuse.
fn ask<S: SpendRules>(
    spending: S,
    coins: &CoinChanges,
    tx: &Transaction,
) -> Result<Option<CoinChanges>, StoreError> {
    let store = store(spending);
    let mut next = store.resume_block(coins.clone())?;
    let accepted = next.add(tx)?.is_some();
    let mut after = next.into_changes();
    if !accepted {
        assert_eq!(&after, coins);
        return Ok(None);
    }
    // What was spent.
    after.retain(|_, coin| coin.is_some());
    Ok(Some(after))
}

#[test]
fn the_blocks_of_the_specification() {
    let vectors = Json::parse(SPEND_VECTORS);
    let parent = coins(vectors.get("spend_utxo"));
    let rows = vectors.get("spend_blocks").arr();
    assert!(rows.len() >= 88);
    let any = transaction(
        rows.iter()
            .find_map(|r| r.get("txs").arr().first())
            .unwrap(),
    );
    for row in rows {
        let name = row.get("name").str();
        let connect = |coins: &CoinChanges| {
            let block = Row {
                genesis_id: vectors.get("genesis_id").hash(),
                height: int(row.get("height")),
                txs: row.get("txs").arr().iter().map(transaction).collect(),
            };
            ask(block, coins, &any).unwrap()
        };
        let want = row.get("valid").bool().then(|| coins(row.get("next")));
        assert_eq!(connect(&parent), want, "{name}");
        // §4.2: a block is invalid if an `OutPoint` that it creates is still unspent.
        for (at, coin) in want.iter().flatten() {
            if !parent.contains_key(at) {
                let mut occupied = parent.clone();
                occupied.insert(*at, coin.clone());
                assert_eq!(connect(&occupied), None, "{name}");
            }
        }
    }
}

/// The transaction is refused for its signature, but only if its coins can be read.
#[test]
fn a_damaged_coin_is_a_local_failure() {
    let vectors = Json::parse(SPEND_VECTORS);
    let mut parent = coins(vectors.get("spend_utxo"));
    let rows = vectors.get("spend_blocks").arr();
    let row = rows
        .iter()
        .find(|r| r.get("valid").bool() && r.get("txs").arr().len() == 2);
    let tx = transaction(&row.unwrap().get("txs").arr()[1]);
    parent
        .values_mut()
        .flatten()
        .for_each(|coin| coin[40..48].fill(0));
    assert_eq!(ask(Spending::REAL, &parent, &tx).unwrap(), None);
    parent.values_mut().flatten().for_each(|coin| coin[48] = 2);
    let answer = ask(Spending::REAL, &parent, &tx);
    assert!(matches!(answer, Err(StoreError::IndexCorrupt(_))));
}

#[test]
fn only_the_bytes_of_a_coin_are_read_as_one() {
    let entry = |is_coinbase| UtxoEntry {
        output: Spendable {
            amount: Amount::new(0x0001_0203_0405_0607).unwrap(),
            locking_digest: std::array::from_fn(|i| 0x10 + i as u8),
        },
        create_height: 0x3132_3334_3536_3738,
        is_coinbase,
    };
    let mut bytes = vec![7, 6, 5, 4, 3, 2, 1, 0];
    bytes.extend(0x10..0x30);
    bytes.extend([0x38, 0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31, 0]);
    for is_coinbase in [false, true] {
        bytes[48] = u8::from(is_coinbase);
        assert_eq!(encode_coin(&entry(is_coinbase)), bytes);
        assert_eq!(decode_coin(&bytes).unwrap(), entry(is_coinbase));
    }
    let mut refused: Vec<_> = (0..49).map(|len| bytes[..len].to_vec()).collect();
    refused.push([&bytes[..], &[0]].concat());
    refused.push([&bytes[..48], &[2]].concat());
    // No output holds 0 atoms.
    refused.push([&[0; 8], &bytes[8..]].concat());
    for bytes in refused {
        let answer = decode_coin(&bytes);
        assert!(matches!(answer, Err(StoreError::IndexCorrupt(_))));
    }
}
