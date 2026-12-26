//! The checks of the fuzzer on its seeds and on repeatable changes of them. These run with
//! `cargo test`, in debug and release, without a fuzzer.

use core_types::block::{body_weight_valid, read_block, BodyError};
use core_types::codec::{Block, Wire};
use core_types::weight::ExtraSigWeight;
use decoder_fuzz::input::by_object;
use decoder_fuzz::mutate::{mutated, Random};
use decoder_fuzz::{canonical, check, run, seeds, sha3, Input, Object, Target};
use node::p2p::frame::{FrameHeader, HeaderWriter};
use node::p2p::message::Kind;

#[test]
fn seeds_keep_every_rule() {
    let seeds = seeds::objects();
    for input in &seeds {
        check(input.object, &input.bytes);
        let (target, data) = input.write();
        assert_eq!(Input::parse(target, &data).as_ref(), Some(input));
    }
    // The fuzzer starts from at least one accepted input of each object.
    let mut objects = Object::PARTS.to_vec();
    objects.extend([Object::Transaction, Object::Block]);
    objects.extend(Kind::ALL.iter().map(|kind| Object::Message(*kind)));
    for object in objects {
        let accepted = |i: &&Input| i.object == object && canonical(object, &i.bytes).is_some();
        assert!(seeds.iter().any(|i| accepted(&i)), "{object:?}");
    }
}

fn changed_seeds_keep_every_rule(target: Target, count: usize) {
    let mut random = Random(1);
    for seeds in by_object(target, seeds::inputs(target)) {
        let mut accepted = 0;
        for _ in 0..count {
            let data = mutated(&mut random, &seeds);
            run(target, &data);
            if let Some(input) = Input::parse(target, &data) {
                accepted += usize::from(canonical(input.object, &input.bytes).is_some());
            }
        }
        // Both answers of a decoder are common, or the changes would test little.
        let object = Input::parse(target, &seeds[0]).map(|i| i.object);
        assert!(
            (count / 20..=count * 19 / 20).contains(&accepted),
            "{object:?}: {accepted}"
        );
    }
}

#[test]
fn changed_parts_keep_every_rule() {
    changed_seeds_keep_every_rule(Target::Parts, 1_000);
}

#[test]
fn changed_transactions_keep_every_rule() {
    changed_seeds_keep_every_rule(Target::Transaction, 2_000);
}

#[test]
fn changed_blocks_keep_every_rule() {
    changed_seeds_keep_every_rule(Target::Block, 1_000);
}

#[test]
fn changed_messages_keep_every_rule() {
    changed_seeds_keep_every_rule(Target::Message, 500);
}

/// The checks compare the limits with wave 2 §4.5, so they need blocks on both sides.
#[test]
fn blocks_at_the_limits_keep_every_rule() {
    let mut answers = Vec::new();
    for bytes in seeds::blocks_at_the_limits() {
        check(Object::Block, &bytes);
        let block = Block::decode(&bytes).expect("it decodes");
        let fits = body_weight_valid(&ExtraSigWeight::TESTNET_V0, block.txs.as_slice());
        let long = read_block(&sha3, &bytes) == Err(BodyError::TooLong);
        answers.push((bytes.len(), fits, long));
    }
    assert_eq!(
        answers,
        [
            (2_097_152, true, false),
            (2_097_153, false, true),
            (2_097_152 - 2 * 471, true, false),
            (2_097_153 - 2 * 471, false, false),
        ]
    );
}

/// A chain of headers passes only because the input asks for the hashes between them.
#[test]
fn headers_are_linked_on_request() {
    let seed = seeds::objects()
        .into_iter()
        .find(|i| i.object == Object::Message(Kind::Headers) && i.bytes.len() == 6 + 2 * 144)
        .expect("two headers");
    let (target, mut data) = seed.write();
    // The first byte of the first nonce. The input has a selector byte in front.
    data[1 + 6] ^= 1;
    let answer = |data: &[u8]| {
        let input = Input::parse(target, data).expect("an input");
        canonical(input.object, &input.bytes)
    };
    assert_eq!(answer(&data), None);
    data[0] |= 0x80;
    assert!(answer(&data).is_some());
}

/// The checksum covers the length in the header, not that of the payload. So for every payload there
/// is one with four more bytes and the same checksum, and only the length check refuses it. These
/// bytes come from solving the CRC-32C for them (review of #624), not from this code.
#[test]
fn a_longer_payload_with_the_same_checksum_is_refused() {
    let payload = [1, 2, 3, 4, 5, 6, 7, 8];
    let longer = [1, 2, 3, 4, 5, 6, 7, 8, 0x62, 0x2e, 0x82, 0x8c];
    let head = |payload: &[u8]| {
        let mut writer = HeaderWriter::new(Kind::Ping, 8);
        writer.add(payload);
        writer.finish([0; 4])
    };
    assert_eq!(head(&payload), head(&longer), "the checksums are the same");
    let header = FrameHeader::parse(&head(&payload), [0; 4]).expect("a header");
    assert_eq!(header.verify(&payload), Ok(()));
    assert!(header.verify(&longer).is_err());
}
