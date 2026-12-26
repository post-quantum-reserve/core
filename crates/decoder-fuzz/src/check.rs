//! The rules every decoder must keep, for any bytes.

use crate::input::Object;
use core_types::block::{body_weight_valid, read_block, BodyError};
use core_types::codec::{
    tx_merkle_root, txid, witness_commitment_root, wtxid, BaseTx, Block, BlockHeader, CodecError,
    CompactSize, SighashPreimage, Transaction, TxIn, TxOut, TxWitness, Wire,
};
use core_types::weight::ExtraSigWeight;
use core_types::Hash32;
use node::p2p::frame::{self, FrameHeader, HeaderWriter};
use node::p2p::message::{Kind, Message};
use sha3::{Digest, Sha3_256};

/// `SHA3-256(tag ‖ data)`.
pub fn sha3(tag: u8, data: &[u8]) -> Hash32 {
    let hash = Sha3_256::new().chain_update([tag]).chain_update(data);
    hash.finalize().into()
}

/// Calls `$f::<T>($args)` for the type `T` of a consensus object.
macro_rules! for_type {
    ($object:expr, $f:ident($($arg:expr),*), $message:pat => $other:expr) => {
        match $object {
            Object::CompactSize => $f::<CompactSize>($($arg),*),
            Object::Header => $f::<BlockHeader>($($arg),*),
            Object::TxOut => $f::<TxOut>($($arg),*),
            Object::TxIn => $f::<TxIn>($($arg),*),
            Object::BaseTx => $f::<BaseTx>($($arg),*),
            Object::TxWitness => $f::<TxWitness>($($arg),*),
            Object::Sighash => $f::<SighashPreimage>($($arg),*),
            Object::Transaction => $f::<Transaction>($($arg),*),
            Object::Block => $f::<Block>($($arg),*),
            $message => $other,
        }
    };
}

/// The bytes that the decoded object encodes to, or `None` if the decoder refuses the input. The
/// programs in `reference/` compute the same from the specifications.
pub fn canonical(object: Object, bytes: &[u8]) -> Option<Vec<u8>> {
    fn encoded<T: Wire>(bytes: &[u8]) -> Option<Vec<u8>> {
        T::decode(bytes).ok().map(|value| value.encode())
    }
    for_type!(object, encoded(bytes), Object::Message(kind) => {
        let message = Message::decode(kind, bytes, &sha3).ok()?;
        Some(message.encode_payload().expect("a decoded message encodes"))
    })
}

/// Panics if the decoder of `object` breaks a rule on `bytes`.
pub fn check(object: Object, bytes: &[u8]) {
    for_type!(object, one_encoding(bytes), Object::Message(kind) => message(kind, bytes));
    if object == Object::Block {
        block(bytes);
    }
}

/// Every object has exactly one encoding, and no encoding is the start of another one.
fn one_encoding<T: Wire + PartialEq + std::fmt::Debug>(bytes: &[u8]) {
    let Ok(value) = T::decode(bytes) else {
        return;
    };
    assert!(value.encode() == bytes, "accepted a second encoding");
    let shorter = bytes.split_last().map(|(_, rest)| T::decode(rest));
    assert_eq!(shorter, Some(Err(CodecError::UnexpectedEnd)));
    let longer = T::decode(&[bytes, &[0]].concat());
    assert_eq!(longer, Err(CodecError::TrailingBytes));
}

/// The root and weight rules of a block that decodes.
fn block(bytes: &[u8]) {
    /// `W_MAX` and the weight of a spendable output (wave 2 §4.5).
    const LIMIT: usize = 2_097_152;
    const OUTPUT_WEIGHT: usize = 471;

    let decoded = Block::decode(bytes);
    let read = read_block(&sha3, bytes);
    if let Ok(block) = &decoded {
        let outputs = block.txs.as_slice().iter().flat_map(|tx| match tx.base() {
            BaseTx::Coinbase(coinbase) => coinbase.outputs(),
            BaseTx::Spend(spend) => spend.outputs.as_slice(),
        });
        let spendable = outputs.filter(|o| matches!(o, TxOut::Spendable(_))).count();
        assert_eq!(
            body_weight_valid(&ExtraSigWeight::TESTNET_V0, block.txs.as_slice()),
            bytes.len() + OUTPUT_WEIGHT * spendable <= LIMIT,
            "wrong answer about the weight"
        );
    }
    if bytes.len() > LIMIT {
        assert_eq!(read, Err(BodyError::TooLong));
        return;
    }
    let mut block = match decoded {
        Ok(block) => block,
        Err(e) => return assert_eq!(read, Err(BodyError::Codec(e))),
    };
    let txs = block.txs.as_slice();
    let txids: Vec<_> = txs.iter().map(|tx| txid(&sha3, tx.base())).collect();
    let wtxids: Vec<_> = txs.iter().map(|tx| wtxid(&sha3, tx)).collect();
    let tx_root = tx_merkle_root(&sha3, &txids).expect("1 to 4,096 transactions");
    let witness_root = witness_commitment_root(&sha3, &wtxids).expect("1 to 4,096 transactions");

    let want = if block.header.tx_merkle_root != tx_root {
        Err(BodyError::TxRoot)
    } else if block.header.witness_commitment_root != witness_root {
        Err(BodyError::WitnessRoot)
    } else {
        Ok(block.clone())
    };
    assert!(read == want, "wrong answer about the roots");
    // No fuzzer finds the right roots, so put them in.
    block.header.tx_merkle_root = tx_root;
    block.header.witness_commitment_root = witness_root;
    block.header.witness_commitment_root[0] ^= 1;
    let read = read_block(&sha3, &block.encode());
    assert!(read == Err(BodyError::WitnessRoot), "accepted a wrong root");
    block.header.witness_commitment_root = witness_root;
    let read = read_block(&sha3, &block.encode());
    assert!(read.as_ref() == Ok(&block), "refused the right roots");
}

/// A payload in a frame, then its decoder.
fn message(kind: Kind, payload: &[u8]) {
    const MAGIC: [u8; 4] = [1, 2, 3, 4];

    let length = u32::try_from(payload.len()).expect("inputs are short");
    let mut writer = HeaderWriter::new(kind, length);
    writer.add(payload);
    let head = writer.finish(MAGIC);
    let header = FrameHeader::parse(&head, MAGIC).expect("the right magic");
    assert_eq!((header.kind(), header.length), (Some(kind), length));
    assert_eq!(header.verify(payload), Ok(()));
    let longer = [payload, &[0]].concat();
    assert!(header.verify(&longer).is_err(), "a longer payload passes");
    if let Some((_, rest)) = payload.split_last() {
        assert!(header.verify(rest).is_err(), "a cut payload passes");
        let mut changed = payload.to_vec();
        changed[0] ^= 1;
        assert!(header.verify(&changed).is_err(), "a changed payload passes");
    }

    let Ok(message) = Message::decode(kind, payload, &sha3) else {
        return;
    };
    assert_eq!(message.kind(), kind);
    let again = message.encode_payload().expect("a decoded message encodes");
    match kind {
        // A later version may append fields.
        Kind::Hello => assert!(payload.starts_with(&again), "accepted a second encoding"),
        // Entries of unknown networks are left out.
        Kind::Addr => assert!(again.len() <= payload.len()),
        _ => assert!(payload == again, "accepted a second encoding"),
    }
    let decoded = Message::decode(kind, &again, &sha3);
    assert!(decoded.as_ref() == Ok(&message), "lost a value");
    if payload == again {
        let whole = frame::encode(&message, MAGIC).expect("a decoded message encodes");
        assert!(whole == [&head[..], payload].concat(), "another frame");
    }
}
