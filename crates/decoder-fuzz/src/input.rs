//! The bytes a fuzzer changes, and the object bytes they stand for.
//!
//! A signature is 7,856 bytes that no decoder looks at. Written out, it would take almost every
//! change the fuzzer makes. So in an input the byte [`RUN`] and a value stand for 7,856 bytes of
//! that value, and [`RUN`] twice stands for the byte itself. Every byte string can be written.

use core_types::codec::{block_id, BlockHeader, Wire, HEADER_BYTES, SIGNATURE_BYTES};
use core_types::Hash32;
use node::p2p::message::Kind;
use std::collections::BTreeMap;

pub const RUN: u8 = 0xee;

/// Longest object that is built. It is more than a block may have, so the length limits are
/// reached, and it keeps a short input from filling the memory.
const MAX_OBJECT_BYTES: usize = 2_200_000;

/// What the fuzzer works on. Each target is a separate run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// The first byte selects one of [`Object::PARTS`].
    Parts,
    Transaction,
    Block,
    /// The first byte selects the message type.
    Message,
}

impl Target {
    pub const ALL: [(&'static str, Target); 4] = [
        ("parts", Target::Parts),
        ("transaction", Target::Transaction),
        ("block", Target::Block),
        ("message", Target::Message),
    ];

    pub fn from_name(name: &str) -> Option<Target> {
        Self::ALL.iter().find(|(n, _)| *n == name).map(|(_, t)| *t)
    }
}

/// Which decoder reads the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Object {
    CompactSize,
    Header,
    TxOut,
    TxIn,
    BaseTx,
    TxWitness,
    Sighash,
    Transaction,
    Block,
    Message(Kind),
}

impl Object {
    /// The objects of [`Target::Parts`]. Append only: the place is the first byte of an input.
    pub const PARTS: [Object; 7] = [
        Object::CompactSize,
        Object::Header,
        Object::TxOut,
        Object::TxIn,
        Object::BaseTx,
        Object::TxWitness,
        Object::Sighash,
    ];

    /// The name in `vectors/codec_vectors.json`, or `m` and the type code in hexadecimal.
    pub fn name(self) -> String {
        match self {
            Object::CompactSize => "compact_size".into(),
            Object::Header => "header".into(),
            Object::TxOut => "tx_out".into(),
            Object::TxIn => "tx_in".into(),
            Object::BaseTx => "base_tx".into(),
            Object::TxWitness => "tx_witness".into(),
            Object::Sighash => "sighash".into(),
            Object::Transaction => "transaction".into(),
            Object::Block => "block".into(),
            Object::Message(kind) => format!("m{:x}", kind.code()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    pub object: Object,
    pub bytes: Vec<u8>,
}

impl Input {
    /// `None` if the selector byte is missing or the object would be too long.
    pub fn parse(target: Target, data: &[u8]) -> Option<Input> {
        let (object, rest) = match target {
            Target::Transaction => (Object::Transaction, data),
            Target::Block => (Object::Block, data),
            Target::Parts => {
                let (first, rest) = data.split_first()?;
                let place = usize::from(*first) % Object::PARTS.len();
                (Object::PARTS[place], rest)
            }
            Target::Message => {
                let (first, rest) = data.split_first()?;
                let place = usize::from(first & 0x7f) % Kind::ALL.len();
                (Object::Message(Kind::ALL[place]), rest)
            }
        };
        let mut bytes = expand(rest)?;
        // No fuzzer finds the hash that links two headers, so the top bit asks for it.
        if object == Object::Message(Kind::Headers) && data[0] & 0x80 != 0 {
            link_headers(&mut bytes);
        }
        Some(Input { object, bytes })
    }

    /// The target and an input for it that [`Input::parse`] turns back into this one.
    pub fn write(&self) -> (Target, Vec<u8>) {
        let place = |found: Option<usize>| vec![found.expect("a listed object") as u8];
        let (target, mut data) = match self.object {
            Object::Transaction => (Target::Transaction, Vec::new()),
            Object::Block => (Target::Block, Vec::new()),
            Object::Message(kind) => (
                Target::Message,
                place(Kind::ALL.iter().position(|k| *k == kind)),
            ),
            part => (
                Target::Parts,
                place(Object::PARTS.iter().position(|p| *p == part)),
            ),
        };
        data.extend(compact(&self.bytes));
        (target, data)
    }
}

/// Groups the inputs of a target by the object they stand for, in a fixed order.
pub fn by_object(target: Target, inputs: Vec<Vec<u8>>) -> Vec<Vec<Vec<u8>>> {
    let mut groups = BTreeMap::new();
    for data in inputs {
        if let Some(input) = Input::parse(target, &data) {
            let group: &mut Vec<_> = groups.entry(input.object.name()).or_default();
            group.push(data);
        }
    }
    groups.into_values().collect()
}

fn expand(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = data.iter();
    while let Some(&byte) = rest.next() {
        match (byte, rest.as_slice().first()) {
            (RUN, Some(&value)) => {
                rest.next();
                let times = if value == RUN { 1 } else { SIGNATURE_BYTES };
                out.resize(out.len() + times, value);
            }
            _ => out.push(byte),
        }
        if out.len() > MAX_OBJECT_BYTES {
            return None;
        }
    }
    Some(out)
}

fn compact(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = bytes;
    while let Some(&byte) = rest.first() {
        let run = rest.len() >= SIGNATURE_BYTES
            && byte != RUN
            && rest[..SIGNATURE_BYTES].iter().all(|b| *b == byte);
        if run {
            out.extend([RUN, byte]);
            rest = &rest[SIGNATURE_BYTES..];
        } else {
            out.push(byte);
            if byte == RUN {
                out.push(RUN);
            }
            rest = &rest[1..];
        }
    }
    out
}

/// Makes each header of a `headers` payload name the one before it.
fn link_headers(payload: &mut [u8]) {
    let Some(headers) = payload.get_mut(6..) else {
        return;
    };
    let mut previous: Option<Hash32> = None;
    for bytes in headers.chunks_exact_mut(HEADER_BYTES) {
        if let Some(id) = previous {
            bytes[32..64].copy_from_slice(&id);
        }
        previous = BlockHeader::decode(bytes)
            .ok()
            .map(|header| block_id(&crate::sha3, &header));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inputs_stand_for_every_byte_string() {
        let long = [
            vec![0xaa; 2 * SIGNATURE_BYTES + 1],
            vec![RUN; 8000],
            vec![1],
        ]
        .concat();
        for bytes in [vec![], vec![RUN], vec![0, RUN, 0, RUN, RUN], long] {
            assert_eq!(expand(&compact(&bytes)), Some(bytes));
        }
        assert_eq!(compact(&[7; SIGNATURE_BYTES]), [RUN, 7]);
        // A marker at the end stands for itself.
        assert_eq!(expand(&[5, RUN]), Some(vec![5, RUN]));
    }

    #[test]
    fn a_short_input_cannot_fill_the_memory() {
        assert_eq!(expand(&[RUN, 0].repeat(281)), None);
        assert!(expand(&[RUN, 0].repeat(280)).is_some_and(|b| b.len() > 2_097_152));
    }
}
