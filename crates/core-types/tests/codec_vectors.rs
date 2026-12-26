//! Replays `vectors/codec_vectors.json`, which `lean/wire-codec/ExportVectors.lean` computes
//! from `CodecSpec.lean`, against `core_types::codec`.
//!
//! The hash function here looks its input up in the `hashes` table of the vectors, so a wrong
//! hash input fails even where no digest is compared. `crates/crypto-diff/tests/codec_digests.rs`
//! checks that table against an independent `SHA3-256`.

mod support;

use core_types::block::{
    genesis_body_valid, genesis_header_valid, pow_hash, read_block, BodyError,
};
use core_types::codec::*;
use core_types::Hash32;
use std::collections::HashMap;
use std::fmt::Debug;
use support::Json;

fn int<T: std::str::FromStr<Err: Debug>>(j: &Json) -> T {
    j.str().parse().unwrap()
}

fn list<T, const LO: usize, const HI: usize>(
    j: &Json,
    item: impl Fn(&Json) -> T,
) -> BoundedVec<T, LO, HI> {
    BoundedVec::new(j.arr().iter().map(item).collect()).unwrap()
}

fn short_bytes<const HI: usize>(j: &Json) -> BoundedVec<u8, 0, HI> {
    BoundedVec::new(j.bytes()).unwrap()
}

fn scheme(j: &Json) -> SchemeId {
    match j.str() {
        "1" => SchemeId::Sha2_128s,
        "2" => SchemeId::Shake128s,
        other => panic!("scheme {other}"),
    }
}

fn header(j: &Json) -> BlockHeader {
    BlockHeader {
        nonce: j.get("nonce").hash(),
        prev_hash: j.get("prev_hash").hash(),
        tx_merkle_root: j.get("tx_merkle_root").hash(),
        witness_commitment_root: j.get("witness_commitment_root").hash(),
        timestamp: Timestamp::new(int(j.get("timestamp"))).unwrap(),
        n_bits: NBits::new(int(j.get("n_bits"))).unwrap(),
    }
}

fn spendable(j: &Json) -> Spendable {
    Spendable {
        amount: Amount::new(int(j.get("amount"))).unwrap(),
        locking_digest: j.get("locking_digest").hash(),
    }
}

fn tx_out(j: &Json) -> TxOut {
    match j.find("spendable") {
        Some(o) => TxOut::Spendable(spendable(o)),
        None => {
            let b = j.get("burn_data");
            TxOut::BurnData(Burn {
                amount: BurnAmount::new(int(b.get("amount"))).unwrap(),
                payload: short_bytes(b.get("payload")),
            })
        }
    }
}

fn tx_in(j: &Json) -> TxIn {
    TxIn {
        prevout: OutPoint {
            txid: j.get("prev_txid").hash(),
            vout: int(j.get("prev_vout")),
        },
        min_input_age_blocks: int(j.get("min_input_age_blocks")),
    }
}

fn base_tx(j: &Json) -> BaseTx {
    match j.find("coinbase") {
        Some(c) => {
            let (height, tag) = (int(c.get("block_height")), c.get("miner_tag"));
            let outputs = list(c.get("outputs"), tx_out);
            let coinbase = Coinbase::new(height, short_bytes(tag), outputs.clone()).unwrap();
            assert_eq!(coinbase.block_height(), height);
            assert_eq!(coinbase.miner_tag(), tag.bytes());
            assert_eq!(coinbase.outputs(), outputs.as_slice());
            BaseTx::Coinbase(coinbase)
        }
        None => {
            let s = j.get("spend");
            BaseTx::Spend(Spend {
                min_spend_height: int(s.get("min_spend_height")),
                inputs: list(s.get("inputs"), tx_in),
                outputs: list(s.get("outputs"), tx_out),
            })
        }
    }
}

fn tx_witness(j: &Json) -> TxWitness {
    list(j, |w| InputWitness {
        scheme: scheme(w.get("scheme_id")),
        pubkey: w.get("pubkey").hash(),
        signature: w.get("signature").bytes().try_into().unwrap(),
    })
}

fn transaction(j: &Json) -> Transaction {
    let (base, witness) = (base_tx(j.get("base")), tx_witness(j.get("witness")));
    let tx = Transaction::new(base.clone(), witness.clone()).unwrap();
    assert_eq!((tx.base(), tx.witness()), (&base, &witness));
    tx
}

fn block(j: &Json) -> Block {
    Block {
        header: header(j.get("header")),
        txs: list(j.get("txs"), transaction),
    }
}

fn preimage(j: &Json) -> SighashPreimage {
    SighashPreimage {
        genesis_id: j.get("genesis_id").hash(),
        min_spend_height: int(j.get("min_spend_height")),
        digests: SpendDigests {
            prevouts: j.get("prevouts").hash(),
            amounts: j.get("amounts").hash(),
            locking_digests: j.get("locking_digests").hash(),
            input_ages: j.get("input_ages").hash(),
            outputs: j.get("outputs").hash(),
        },
        total_input_atoms: int(j.get("total_input_atoms")),
        fee_atoms: int(j.get("fee_atoms")),
        input_index: int(j.get("input_index")),
        scheme: scheme(j.get("scheme_id")),
    }
}

/// Encoding and decoding agree with the vector. Every shorter input ends too early, and an extra
/// byte is a trailing byte: both follow from the prefix-free law in `CodecSpec.lean`.
fn check_valid<T: Wire + PartialEq + Debug>(value: T, bytes: &[u8]) {
    assert_eq!(value.encode(), bytes);
    assert_eq!(T::decode(bytes).as_ref(), Ok(&value));
    // Signatures make some rows long, so check their ends and a sample of the middle.
    for n in (0..bytes.len()).filter(|n| *n < 400 || bytes.len() - n < 400 || n % 97 == 0) {
        assert_eq!(
            T::decode(&bytes[..n]),
            Err(CodecError::UnexpectedEnd),
            "{n}"
        );
    }
    let longer = [bytes, &[0]].concat();
    assert_eq!(T::decode(&longer), Err(CodecError::TrailingBytes));
}

/// Whether `bytes` decode. An accepted input must encode back to itself.
fn accepts(kind: &str, bytes: &[u8]) -> Result<(), CodecError> {
    fn check<T: Wire>(bytes: &[u8]) -> Result<(), CodecError> {
        let value = T::decode(bytes)?;
        assert_eq!(value.encode(), bytes, "accepted a second encoding");
        Ok(())
    }
    match kind {
        "compact_size" => check::<CompactSize>(bytes),
        "header" => check::<BlockHeader>(bytes),
        "tx_out" => check::<TxOut>(bytes),
        "base_tx" => check::<BaseTx>(bytes),
        "tx_witness" => check::<TxWitness>(bytes),
        "transaction" => check::<Transaction>(bytes),
        "block" => check::<Block>(bytes),
        "sighash" => check::<SighashPreimage>(bytes),
        other => panic!("kind {other}"),
    }
}

/// `SHA3-256` restricted to the inputs that the Lean model hashes.
fn lean_hash(vectors: &Json) -> impl Fn(u8, &[u8]) -> Hash32 {
    let table: HashMap<Vec<u8>, Hash32> = vectors
        .get("hashes")
        .arr()
        .iter()
        .map(|r| (r.get("input").bytes(), r.get("digest").hash()))
        .collect();
    assert_eq!(table.len(), 123);
    move |tag, data| {
        let input = [&[tag], data].concat();
        *table
            .get(&input)
            .unwrap_or_else(|| panic!("the Lean model never hashes {input:02x?}"))
    }
}

#[test]
fn compact_sizes() {
    let vectors = Json::vectors();
    let rows = vectors.get("compact_size").arr();
    assert_eq!(rows.len(), 12);
    for row in rows {
        check_valid(
            CompactSize(int(row.get("value"))),
            &row.get("bytes").bytes(),
        );
    }
}

#[test]
fn valid_objects() {
    let vectors = Json::vectors();
    let rows = vectors.get("valid").arr();
    assert_eq!(rows.len(), 26);
    for row in rows {
        let (value, bytes) = (row.get("value"), row.get("bytes").bytes());
        match row.get("kind").str() {
            "header" => {
                assert_eq!(bytes.len(), HEADER_BYTES);
                check_valid(header(value), &bytes);
            }
            "tx_out" => check_valid(tx_out(value), &bytes),
            "tx_in" => check_valid(tx_in(value), &bytes),
            "base_tx" => check_valid(base_tx(value), &bytes),
            "tx_witness" => check_valid(tx_witness(value), &bytes),
            "transaction" => check_valid(transaction(value), &bytes),
            "block" => check_valid(block(value), &bytes),
            "sighash" => {
                assert_eq!(bytes.len(), SIGHASH_PREIMAGE_BYTES);
                check_valid(preimage(value), &bytes);
            }
            other => panic!("kind {other}"),
        }
    }
}

#[test]
fn boundary_inputs() {
    let vectors = Json::vectors();
    let rows = vectors.get("boundary").arr();
    assert_eq!(rows.len(), 70);
    for row in rows {
        let (kind, name) = (row.get("kind").str(), row.get("name").str());
        let result = accepts(kind, &row.get("bytes").bytes());
        assert_eq!(result.is_ok(), row.get("accept").bool(), "{kind}: {name}");
    }
}

#[test]
fn every_value_of_every_byte() {
    let vectors = Json::vectors();
    let valid = vectors.get("valid").arr();
    let mut positions = 0;
    for row in vectors.get("byte_sweep").arr() {
        let same = |key| move |r: &&Json| r.get(key) == row.get(key);
        let base = valid
            .iter()
            .filter(same("kind"))
            .find(same("name"))
            .unwrap();
        let mut bytes = base.get("bytes").bytes();
        let bitmap = row.get("accepts").bytes();
        for offset in int::<usize>(row.get("first"))..=int(row.get("last")) {
            positions += 1;
            let original = bytes[offset];
            for value in 0..=u8::MAX {
                bytes[offset] = value;
                let want = bitmap[usize::from(value / 8)] >> (value % 8) & 1 == 1;
                let got = accepts(row.get("kind").str(), &bytes).is_ok();
                assert_eq!(got, want, "{:?} byte {offset} = {value}", row.get("name"));
            }
            bytes[offset] = original;
        }
    }
    // header, spendable, burn, coinbase, spend and sighash: every byte of each.
    assert_eq!(positions, 144 + 41 + 13 + 98 + 109 + 228);
}

#[test]
fn block_identifiers() {
    let vectors = Json::vectors();
    let hash = lean_hash(&vectors);
    let rows = vectors.get("blocks").arr();
    assert_eq!(rows.len(), 6);
    for row in rows {
        let block = Block::decode(&row.get("block").bytes()).unwrap();
        let hashes =
            |key: &str| -> Vec<Hash32> { row.get(key).arr().iter().map(Json::hash).collect() };
        let txs = block.txs.as_slice();
        let txids: Vec<_> = txs.iter().map(|t| txid(&hash, t.base())).collect();
        let witnesses: Vec<_> = txs
            .iter()
            .map(|t| witness_hash(&hash, t.witness()))
            .collect();
        let wtxids: Vec<_> = txs.iter().map(|t| wtxid(&hash, t)).collect();
        assert_eq!(block_id(&hash, &block.header), row.get("block_id").hash());
        assert_eq!(txids, hashes("txids"));
        assert_eq!(witnesses, hashes("witness_hashes"));
        assert_eq!(wtxids, hashes("wtxids"));
        assert!(row.get("roots_match").bool());
        assert_eq!(
            tx_merkle_root(&hash, &txids),
            Ok(block.header.tx_merkle_root)
        );
        assert_eq!(
            witness_commitment_root(&hash, &wtxids),
            Ok(block.header.witness_commitment_root)
        );
    }
}

/// `core_types::block` accepts each block, notices a change to either root, and accepts only `G-0`
/// as the genesis block of a network that pins it (§8).
#[test]
fn blocks_match_their_headers() {
    let vectors = Json::vectors();
    let hash = lean_hash(&vectors);
    let rows = vectors.get("blocks").arr();
    let pinned = rows[0].get("block_id").hash();
    for row in rows {
        let (name, bytes) = (row.get("name").str(), row.get("block").bytes());
        let block = Block::decode(&bytes).unwrap();
        assert_eq!(read_block(&hash, &bytes), Ok(block.clone()), "{name}");
        for (offset, error) in [(64, BodyError::TxRoot), (96, BodyError::WitnessRoot)] {
            for byte in offset..offset + 32 {
                let mut other = bytes.clone();
                other[byte] ^= 0x80;
                assert_eq!(read_block(&hash, &other), Err(error), "{name}: {byte}");
            }
        }
        let is_genesis = genesis_header_valid(&hash, &pinned, &block.header);
        assert_eq!(is_genesis, name == "G-0", "{name}");
        // Every other block of the table is one coinbase of height 0 too.
        let one_coinbase = name != "three transactions";
        assert_eq!(genesis_body_valid(block.txs.as_slice()), one_coinbase);
    }
}

#[test]
fn header_roots() {
    let vectors = Json::vectors();
    let hash = lean_hash(&vectors);
    let rows = vectors.get("roots").arr();
    assert_eq!(rows.len(), 6);
    for row in rows {
        let ids: Vec<_> = row.get("ids").arr().iter().map(Json::hash).collect();
        assert_eq!(
            tx_merkle_root(&hash, &ids),
            Ok(row.get("tx_merkle_root").hash())
        );
        assert_eq!(
            witness_commitment_root(&hash, &ids),
            Ok(row.get("witness_commitment_root").hash())
        );
    }
}

#[test]
fn root_count_limits() {
    let hash = |_: u8, _: &[u8]| [0; 32];
    for root in [tx_merkle_root, witness_commitment_root] {
        assert_eq!(root(&hash, &[]), Err(CodecError::CountOutOfRange));
        assert_eq!(root(&hash, &[[1; 32]; MAX_BLOCK_TXS]), Ok([0; 32]));
        assert_eq!(
            root(&hash, &[[1; 32]; MAX_BLOCK_TXS + 1]),
            Err(CodecError::CountOutOfRange)
        );
    }
}

#[test]
fn signed_messages() {
    let vectors = Json::vectors();
    let hash = lean_hash(&vectors);
    let rows = vectors.get("signed").arr();
    assert_eq!(rows.len(), 2);
    for row in rows {
        let Ok(BaseTx::Spend(spend)) = BaseTx::decode(&row.get("spend").bytes()) else {
            panic!("not a spend")
        };
        let spent: Vec<_> = row.get("spent").arr().iter().map(spendable).collect();
        let preimage = SighashPreimage {
            genesis_id: row.get("genesis_id").hash(),
            min_spend_height: spend.min_spend_height,
            digests: SpendDigests::compute(&hash, &spend, &spent).unwrap(),
            total_input_atoms: int(row.get("total_input_atoms")),
            fee_atoms: int(row.get("fee_atoms")),
            input_index: int(row.get("input_index")),
            scheme: scheme(row.get("scheme_id")),
        };
        assert_eq!(preimage.encode(), row.get("preimage").bytes());
        assert_eq!(preimage.message(&hash), row.get("message").hash());
        assert_eq!(
            SpendDigests::compute(&hash, &spend, &spent[1..]),
            Err(CodecError::SpentCountMismatch)
        );
    }
}

#[test]
fn other_digests() {
    let vectors = Json::vectors();
    let hash = lean_hash(&vectors);
    let rows = vectors.get("locks").arr();
    assert_eq!(rows.len(), 2);
    for row in rows {
        let digest = single_sig_locking_digest(
            &hash,
            scheme(row.get("scheme_id")),
            &row.get("pubkey").hash(),
        );
        assert_eq!(digest, row.get("locking_digest").hash());
    }
    let rows = vectors.get("pow").arr();
    assert_eq!(rows.len(), 2);
    for row in rows {
        let header = header(row.get("header"));
        let inner = row.get("inner").hash();
        let context = pow_context(&hash, &header);
        assert_eq!(context, row.get("context").hash());
        let digest = row.get("digest").hash();
        assert_eq!(pow_outer(&hash, &inner, &header.nonce, &context), digest);
        // `inner` is BLAKE3(header), which `codec_digests.rs` checks with the `blake3` crate.
        assert_eq!(pow_hash(&hash, &|_: &[u8]| inner, &header), digest);
    }
}

/// The reason of a rejection is not a consensus rule, but callers rely on it to report errors.
#[test]
fn rejection_reasons() {
    use CodecError::*;
    let vectors = Json::vectors();
    let reason = |kind: &str, name: &str| {
        let row = vectors.get("boundary").arr().iter();
        let row = row
            .filter(|r| r.get("kind").str() == kind)
            .find(|r| r.get("name").str() == name)
            .unwrap();
        accepts(kind, &row.get("bytes").bytes()).unwrap_err()
    };
    for (kind, name, want) in [
        ("compact_size", "0xfc in three bytes", NonMinimalCompactSize),
        ("compact_size", "empty", UnexpectedEnd),
        ("compact_size", "trailing byte", TrailingBytes),
        ("header", "version 2", UnknownTag),
        ("header", "timestamp 2^40 + 1", TimestampOutOfRange),
        ("header", "target above 2^252", NonCanonicalNBits),
        ("tx_out", "spendable 0", AmountOutOfRange),
        ("tx_out", "burn above the cap", AmountOutOfRange),
        ("tx_out", "burn payload 81", CountOutOfRange),
        ("tx_out", "unknown output tag", UnknownTag),
        ("base_tx", "no inputs", CountOutOfRange),
        ("base_tx", "1025 outputs", CountOutOfRange),
        ("base_tx", "coinbase with a burn", InvalidCoinbaseOutputs),
        (
            "base_tx",
            "height 0 with a 1-atom output",
            InvalidCoinbaseOutputs,
        ),
        (
            "transaction",
            "coinbase with a witness",
            WitnessCountMismatch,
        ),
        (
            "transaction",
            "one input, two witnesses",
            WitnessCountMismatch,
        ),
        ("block", "4097 transactions", CountOutOfRange),
    ] {
        assert_eq!(reason(kind, name), want, "{kind}: {name}");
    }
}

/// A count is checked against its limit before any element is read, so a short input cannot
/// claim a huge list.
#[test]
fn count_limits_come_before_elements() {
    let huge = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(TxWitness::decode(&huge), Err(CodecError::CountOutOfRange));
    let too_many = [0xfd, 0x01, 0x04]; // 1,025
    assert_eq!(
        TxWitness::decode(&too_many),
        Err(CodecError::CountOutOfRange)
    );
    let limit = [0xfd, 0x00, 0x04]; // 1,024
    assert_eq!(TxWitness::decode(&limit), Err(CodecError::UnexpectedEnd));
}

#[test]
fn constructors_enforce_the_same_limits() {
    assert_eq!(Amount::new(0), Err(CodecError::AmountOutOfRange));
    assert_eq!(Amount::new(5).unwrap().get(), 5);
    assert_eq!(BurnAmount::new(0).unwrap().get(), 0);
    assert_eq!(BurnAmount::new(7).unwrap().get(), 7);
    assert_eq!(
        Amount::new(2_100_000_000_000_001),
        Err(CodecError::AmountOutOfRange)
    );
    assert_eq!(
        Timestamp::new(1_099_511_627_776).unwrap().get(),
        1_099_511_627_776
    );
    assert_eq!(
        Timestamp::new(1_099_511_627_777),
        Err(CodecError::TimestampOutOfRange)
    );
    assert_eq!(NBits::new(0x2010_0000).unwrap().get(), 0x2010_0000);
    assert_eq!(NBits::new(0x2010_0001), Err(CodecError::NonCanonicalNBits));
    assert!(BoundedVec::<u8, 1, 2>::new(vec![]).is_err());
    assert!(BoundedVec::<u8, 1, 2>::new(vec![1, 2]).is_ok());
    assert!(BoundedVec::<u8, 1, 2>::new(vec![1, 2, 3]).is_err());
}
