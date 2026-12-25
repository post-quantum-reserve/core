//! Tests of `core_types::block`, and of `core_types::chain_rules` but for its `connect`. Expected values are worked by hand from
//! `rfcs/specs/wave2-tier1-consensus.md`; a comment gives the working. `codec_vectors.rs` and
//! `chain_vectors.rs` check the same functions against Lean.

use core_types::block::*;
use core_types::chain_rules::{self, Ancestors, BlockLink};
use core_types::chainwork::ChainWork;
use core_types::codec::*;
use core_types::timestamps::MAX_CONSENSUS_TIMESTAMP;
use core_types::weight::{ExtraSigWeight, W_MAX};
use core_types::Hash32;

/// `n_bits` of `2^200`: 26 bytes long, starting `01 00 00`.
const T200: u32 = 0x1a01_0000;
const GENESIS_TIME: u64 = 1_000_000_000;
/// Three ASERT half-lives of 172,800 seconds.
const THREE_HALF_LIVES: u64 = 518_400;

/// Stands in for a hash, because this crate has none: four 64-bit FNV-1a lanes with different
/// starts. `crates/crypto-diff` has the real functions.
fn toy(tag: u8, data: &[u8]) -> Hash32 {
    let mut out = [0; 32];
    for (lane, slot) in out.chunks_exact_mut(8).enumerate() {
        let mut state = 0xcbf2_9ce4_8422_2325 ^ (lane as u64) << 32;
        for byte in [tag].iter().chain(data) {
            state = (state ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        slot.copy_from_slice(&state.to_le_bytes());
    }
    out
}

/// `2^bit + low`, big-endian.
fn number(bit: usize, low: u8) -> Hash32 {
    let mut out = [0; 32];
    out[31 - bit / 8] = 1 << (bit % 8);
    out[31] |= low;
    out
}

fn header(timestamp: u64, n_bits: u32) -> BlockHeader {
    BlockHeader {
        nonce: [1; 32],
        prev_hash: [2; 32],
        tx_merkle_root: [3; 32],
        witness_commitment_root: [4; 32],
        timestamp: Timestamp::new(timestamp).unwrap(),
        n_bits: NBits::new(n_bits).unwrap(),
    }
}

/// A chain on its 120-second schedule, so the next `n_bits` is the genesis one.
fn context(timestamps: &[u64]) -> HeaderContext<'_> {
    HeaderContext {
        parent_id: [2; 32],
        parent_work: ChainWork([1, 0, 0, 0, 0, 0]),
        height: timestamps.len() as u64,
        genesis_timestamp: GENESIS_TIME,
        genesis_n_bits: T200,
        timestamps,
    }
}

/// [`check_header`] for a header whose `pow_hash` is `digest`.
fn check(
    chain: &HeaderContext<'_>,
    header: &BlockHeader,
    digest: Hash32,
) -> Result<ChainWork, HeaderError> {
    let hash = |tag: u8, _: &[u8]| match tag {
        tag::POW_OUTER => digest,
        tag::POW_CONTEXT => [0; 32],
        other => panic!("tag {other:#x} is not part of a header check"),
    };
    check_header(&hash, &|_: &[u8]| [0; 32], chain, header)
}

/// Six headers, the last 600 seconds after genesis, as 5 intervals of 120 take.
const SIX: [u64; 6] = [
    GENESIS_TIME,
    GENESIS_TIME + 100,
    GENESIS_TIME + 200,
    GENESIS_TIME + 300,
    GENESIS_TIME + 400,
    GENESIS_TIME + 600,
];

#[test]
fn difficulty_follows_the_parent_and_the_height() {
    let next = |parent, height| expected_n_bits(T200, GENESIS_TIME, parent, height);
    // The hand-check anchors of §3.3.1: height difference 5, on schedule and 3 half-lives off.
    let on_time = GENESIS_TIME + 600;
    assert_eq!(next(on_time, 6), Some(T200));
    // 2^203 is 08 00 00 in 26 bytes. 2^197 is 20 00 00 in 25 bytes.
    assert_eq!(next(on_time + THREE_HALF_LIVES, 6), Some(0x1a08_0000));
    assert_eq!(next(on_time - THREE_HALF_LIVES, 6), Some(0x1920_0000));
    // The child of genesis keeps its difficulty.
    assert_eq!(next(GENESIS_TIME, 1), Some(T200));
    // One block fewer is 120 seconds late: frac = ⌊120 × 65,536 / 172,800⌋ = 45 and
    // poly = 65,536 + ⌊(195,766,423,245,049 × 45 + 971,821,376 × 45² + 5,127 × 45³ + 2^47) / 2^48⌋
    // = 65,536 + 31, so the target is 2^200 × (1 + 31 / 2^16).
    assert_eq!(next(on_time, 5), Some(T200 + 31));
}

#[test]
fn difficulty_needs_a_height_and_times_of_a_valid_chain() {
    const MAX: u64 = MAX_CONSENSUS_TIMESTAMP;
    assert_eq!(expected_n_bits(T200, GENESIS_TIME, GENESIS_TIME, 0), None);
    // The largest time is allowed. 2^40 seconds late gives the easiest target.
    assert_eq!(expected_n_bits(T200, 0, MAX, 1), Some(0x2010_0000));
    assert_eq!(expected_n_bits(T200, MAX, MAX, 1), Some(T200));
    assert_eq!(expected_n_bits(T200, 0, MAX + 1, 1), None);
    assert_eq!(expected_n_bits(T200, MAX + 1, MAX, 1), None);
    // Targets above 2^252, and 0.
    for n_bits in [0x2010_0001, 0] {
        assert_eq!(expected_n_bits(n_bits, 0, 0, 1), None);
    }
    // Far ahead of schedule: the hardest target, 1.
    assert_eq!(expected_n_bits(T200, 0, 0, u64::MAX), Some(0x0101_0000));
}

#[test]
fn proof_of_work_hashes_blake3_the_nonce_and_the_rest_of_the_header() {
    let header = header(GENESIS_TIME, T200);
    let blake3 = |data: &[u8]| toy(0xb3, data);
    // §2.2: SHA3-256(0x07 ‖ BLAKE3(header) ‖ nonce ‖ SHA3-256(0x08 ‖ header[32..144])).
    let bytes = header.encode();
    let mut outer = toy(0xb3, &bytes).to_vec();
    outer.extend_from_slice(&[1; 32]);
    outer.extend_from_slice(&toy(0x08, &bytes[32..]));
    assert_eq!(outer.len(), 96);
    assert_eq!(pow_hash(&toy, &blake3, &header), toy(0x07, &outer));
}

#[test]
fn the_context_covers_every_field_but_the_nonce() {
    let base = header(GENESIS_TIME, T200);
    let context = pow_context(&toy, &base);
    assert_eq!(
        pow_context(
            &toy,
            &BlockHeader {
                nonce: [9; 32],
                ..base.clone()
            }
        ),
        context
    );
    let others = [
        BlockHeader {
            prev_hash: [9; 32],
            ..base.clone()
        },
        BlockHeader {
            tx_merkle_root: [9; 32],
            ..base.clone()
        },
        BlockHeader {
            witness_commitment_root: [9; 32],
            ..base.clone()
        },
        BlockHeader {
            timestamp: Timestamp::new(GENESIS_TIME + 1).unwrap(),
            ..base.clone()
        },
        BlockHeader {
            n_bits: NBits::new(T200 + 1).unwrap(),
            ..base.clone()
        },
    ];
    for other in others {
        assert_ne!(pow_context(&toy, &other), context, "{other:?}");
    }
}

#[test]
fn proof_of_work_may_equal_the_target() {
    assert!(pow_valid(&number(200, 0), T200));
    assert!(!pow_valid(&number(200, 1), T200));
    // The first byte is the largest part of the number.
    let mut low = [0xff; 32];
    low[..7].fill(0);
    assert!(pow_valid(&low, T200));
    assert!(!pow_valid(&number(255, 0), T200));
    assert!(!pow_valid(&[0; 32], 0x2010_0001));
}

#[test]
fn a_header_on_schedule_adds_its_work() {
    let chain = context(&SIX);
    let next = header(GENESIS_TIME + 600, T200);
    // ⌊2^256 / (2^200 + 1)⌋ = 2^56 - 1, and the parent has 1.
    let total = ChainWork([1 << 56, 0, 0, 0, 0, 0]);
    assert_eq!(check(&chain, &next, number(200, 0)), Ok(total));
    // The largest total that fits.
    let mut before = [u64::MAX; 6];
    before[0] -= (1 << 56) - 1;
    let chain = HeaderContext {
        parent_work: ChainWork(before),
        ..chain
    };
    let total = ChainWork([u64::MAX; 6]);
    assert_eq!(check(&chain, &next, [0; 32]), Ok(total));
    let chain = HeaderContext {
        parent_work: total,
        ..chain
    };
    assert_eq!(
        check(&chain, &next, [0; 32]),
        Err(HeaderError::WorkOverflow)
    );
}

#[test]
fn difficulty_comes_from_the_parent_and_not_from_genesis_or_the_header() {
    // The parent is 3 half-lives late, so the target is 2^203 (08 00 00 in 26 bytes), 8 times
    // the genesis one. The header is 3 half-lives later still, which must change nothing.
    let mut times = SIX;
    times[5] += THREE_HALF_LIVES;
    let chain = context(&times);
    let next = header(times[5] + THREE_HALF_LIVES, 0x1a08_0000);
    // ⌊2^256 / (2^203 + 1)⌋ = 2^53 - 1, and the parent has 1.
    let total = ChainWork([1 << 53, 0, 0, 0, 0, 0]);
    assert_eq!(check(&chain, &next, number(203, 0)), Ok(total));
    let refused = check(&chain, &next, number(203, 1));
    assert_eq!(refused, Err(HeaderError::ProofOfWork));
}

#[test]
fn each_header_rule_refuses() {
    use HeaderError::*;
    let chain = context(&SIX);
    let good = header(GENESIS_TIME + 600, T200);
    let refused = |chain: &HeaderContext<'_>, header: &BlockHeader, digest, rule| {
        assert_eq!(check(chain, header, digest), Err(rule));
    };

    for index in 0..32 {
        let mut other = good.clone();
        other.prev_hash[index] ^= 1;
        refused(&chain, &other, [0; 32], WrongParent);
    }
    // One second before the parent.
    refused(
        &chain,
        &header(GENESIS_TIME + 599, T200),
        [0; 32],
        Timestamp,
    );
    refused(&chain, &good, number(200, 1), ProofOfWork);

    // Harder and easier than the parent asks for, by the smallest step.
    for n_bits in [0x1a00_ffff, T200 + 1] {
        let other = header(GENESIS_TIME + 600, n_bits);
        refused(&chain, &other, [0; 32], NBits);
    }
    // The same header after another history.
    let mut seven = [GENESIS_TIME; 7];
    seven[1..].copy_from_slice(&SIX);
    for other in [
        HeaderContext { height: 5, ..chain },
        context(&seven),
        HeaderContext {
            genesis_timestamp: GENESIS_TIME - THREE_HALF_LIVES,
            ..chain
        },
        HeaderContext {
            genesis_n_bits: T200 + 1,
            ..chain
        },
        // No valid chain has this genesis, so there is no right `n_bits`.
        HeaderContext {
            genesis_n_bits: 0,
            ..chain
        },
    ] {
        refused(&other, &good, [0; 32], NBits);
    }
}

#[test]
fn a_chain_with_too_few_timestamps_is_no_verdict_on_the_header() {
    let chain = |height, known| HeaderContext {
        height,
        ..context(&[GENESIS_TIME; 12][..known])
    };
    let incomplete = |height, known| {
        // A header that breaks every rule, so that this check comes first.
        let mut bad = header(0, T200 + 1);
        bad.prev_hash = [9; 32];
        let answer = check(&chain(height, known), &bad, [0xff; 32]);
        match answer.unwrap_err() {
            HeaderError::IncompleteContext => true,
            HeaderError::WrongParent => false,
            other => panic!("{other:?}"),
        }
    };
    // Genesis has no parent, whatever the caller passes.
    assert!(incomplete(0, 0) && incomplete(0, 12));
    // Up to height 11 every earlier header is needed, and from there on the last 11.
    for (height, needed) in [(1, 1), (2, 2), (10, 10), (11, 11), (12, 11), (u64::MAX, 11)] {
        assert!(incomplete(height, needed - 1), "{height}");
        assert!(!incomplete(height, needed), "{height}");
        assert!(!incomplete(height, 12), "{height}");
    }
}

#[test]
fn at_most_six_headers_share_a_second() {
    // The parent, 10 intervals after genesis, is on schedule at 1,200 seconds.
    let last = GENESIS_TIME + 1_200;
    let mut times: Vec<u64> = (0..11).map(|i| GENESIS_TIME + 100 * i).collect();
    times[6..].fill(last);
    // The five before share it, so the median (the sixth of 11) is earlier.
    assert!(check(&context(&times), &header(last, T200), [0; 32]).is_ok());
    // Six share it.
    times[5] = last;
    assert_eq!(
        check(&context(&times), &header(last, T200), [0; 32]),
        Err(HeaderError::Timestamp)
    );
    assert!(check(&context(&times), &header(last + 1, T200), [0; 32]).is_ok());
}

#[test]
fn a_genesis_header_has_no_nonce_or_parent_and_the_pinned_id() {
    let mut genesis = header(GENESIS_TIME, T200);
    let valid = |header: &BlockHeader| genesis_header_valid(&toy, &block_id(&toy, header), header);
    assert!(!valid(&genesis)); // nonce and prev_hash
    genesis.nonce = [0; 32];
    assert!(!valid(&genesis));
    genesis.prev_hash = [0; 32];
    assert!(valid(&genesis));
    let pinned = block_id(&toy, &genesis);
    for index in 0..32 {
        let mut other = genesis.clone();
        other.nonce[index] = 1;
        assert!(!valid(&other));
        let mut other = genesis.clone();
        other.prev_hash[index] = 1;
        assert!(!valid(&other));
        let mut other = pinned;
        other[index] ^= 1;
        assert!(!genesis_header_valid(&toy, &other, &genesis));
    }
}

/// `count` outputs of 1 atom.
fn outputs(count: usize) -> Vec<TxOut> {
    let output = Spendable {
        amount: Amount::new(1).unwrap(),
        locking_digest: [9; 32],
    };
    vec![TxOut::Spendable(output); count]
}

fn coinbase(height: u64, outputs: Vec<TxOut>) -> Transaction {
    let outputs = BoundedVec::new(outputs).unwrap();
    let tag = BoundedVec::new(vec![]).unwrap();
    let base = BaseTx::Coinbase(Coinbase::new(height, tag, outputs).unwrap());
    Transaction::new(base, BoundedVec::new(vec![]).unwrap()).unwrap()
}

/// A spend with one input for each of `schemes`.
fn spend(schemes: &[SchemeId], outputs: Vec<TxOut>) -> Transaction {
    let input = |i: usize| TxIn {
        prevout: OutPoint {
            txid: [7; 32],
            vout: i as u32,
        },
        min_input_age_blocks: 0,
    };
    let witness = |scheme: &SchemeId| InputWitness {
        scheme: *scheme,
        pubkey: [5; 32],
        signature: Box::new([6; SIGNATURE_BYTES]),
    };
    let base = BaseTx::Spend(Spend {
        min_spend_height: 0,
        inputs: BoundedVec::new((0..schemes.len()).map(input).collect()).unwrap(),
        outputs: BoundedVec::new(outputs).unwrap(),
    });
    let witness = schemes.iter().map(witness).collect();
    Transaction::new(base, BoundedVec::new(witness).unwrap()).unwrap()
}

/// A block whose header commits to `txs`.
fn block(txs: Vec<Transaction>) -> Block {
    let txids: Vec<_> = txs.iter().map(|tx| txid(&toy, tx.base())).collect();
    let wtxids: Vec<_> = txs.iter().map(|tx| wtxid(&toy, tx)).collect();
    Block {
        header: BlockHeader {
            tx_merkle_root: tx_merkle_root(&toy, &txids).unwrap(),
            witness_commitment_root: witness_commitment_root(&toy, &wtxids).unwrap(),
            ..header(GENESIS_TIME, T200)
        },
        txs: BoundedVec::new(txs).unwrap(),
    }
}

#[test]
fn a_genesis_body_is_one_coinbase_of_height_0() {
    let genesis = coinbase(0, vec![]);
    assert!(genesis_body_valid(std::slice::from_ref(&genesis)));
    assert!(!genesis_body_valid(&[]));
    assert!(!genesis_body_valid(&[genesis.clone(), genesis]));
    assert!(!genesis_body_valid(&[coinbase(1, vec![])]));
    let one_input = spend(&[SchemeId::Sha2_128s], outputs(1));
    assert!(!genesis_body_valid(&[one_input]));
}

#[test]
fn a_header_commits_to_its_transactions_and_witnesses() {
    let txs = vec![
        coinbase(3, outputs(1)),
        spend(&[SchemeId::Sha2_128s], outputs(1)),
        spend(&[SchemeId::Shake128s], outputs(2)),
    ];
    let good = block(txs.clone());
    assert_eq!(read_block(&toy, &good.encode()), Ok(good.clone()));

    let with = |txs: Vec<Transaction>| Block {
        header: good.header.clone(),
        txs: BoundedVec::new(txs).unwrap(),
    };
    let read = |block: Block| read_block(&toy, &block.encode());
    // Another order, one missing, one twice, another output.
    let [a, b, c] = [&txs[0], &txs[1], &txs[2]].map(Clone::clone);
    for other in [
        vec![a.clone(), c.clone(), b.clone()],
        vec![a.clone(), b.clone()],
        vec![a.clone(), b.clone(), c.clone(), c.clone()],
        vec![coinbase(3, outputs(2)), b.clone(), c.clone()],
    ] {
        assert_eq!(read(with(other)), Err(BodyError::TxRoot));
    }
    // The same transactions with another signature, which only the witness root covers.
    let mut witness = b.witness().as_slice().to_vec();
    witness[0].signature[SIGNATURE_BYTES - 1] ^= 1;
    let b = Transaction::new(b.base().clone(), BoundedVec::new(witness).unwrap()).unwrap();
    assert_eq!(read(with(vec![a, b, c])), Err(BodyError::WitnessRoot));
}

#[test]
fn a_block_has_no_other_bytes_and_a_largest_length() {
    let mut bytes = block(vec![coinbase(3, outputs(1))]).encode();
    bytes.push(0);
    let trailing = Err(BodyError::Codec(CodecError::TrailingBytes));
    assert_eq!(read_block(&toy, &bytes), trailing);
    // Zeros are not a header, but the length is checked first.
    let mut bytes = vec![0; W_MAX as usize];
    let not_a_header = Err(BodyError::Codec(CodecError::NonCanonicalNBits));
    assert_eq!(read_block(&toy, &bytes), not_a_header);
    bytes.push(0);
    assert_eq!(read_block(&toy, &bytes), Err(BodyError::TooLong));
}

const V0: ExtraSigWeight = ExtraSigWeight::TESTNET_V0;

/// Length and weight result of a block. The lengths are the `[computed]` ones of §4.5.
fn measured(txs: &[Transaction]) -> (usize, bool) {
    let length = block(txs.to_vec()).encode().len();
    (length, body_weight_valid(&V0, txs))
}

#[test]
fn weight_boundary_vectors_of_the_specification() {
    let one_to_one = spend(&[SchemeId::Sha2_128s], outputs(1));
    let mut txs = vec![coinbase(3, outputs(1))];
    txs.resize(248, one_to_one.clone());
    assert_eq!(measured(&txs), (1_972_987, true)); // W-1
    txs.push(one_to_one);
    assert_eq!(measured(&txs), (1_980_974, false)); // W-2
}

#[test]
fn weight_limit_is_inclusive_and_burns_have_no_surcharge() {
    const SHA2: [SchemeId; 1] = [SchemeId::Sha2_128s];
    // W-3 weighs 2,097,091. A burn output of 10 + n bytes takes the 61 that are left with n = 51.
    let w3 = |burns: Vec<usize>| {
        let burn = |n| {
            TxOut::BurnData(Burn {
                amount: BurnAmount::new(0).unwrap(),
                payload: BoundedVec::new(vec![0; n]).unwrap(),
            })
        };
        let mut last = outputs(977);
        last.extend(burns.into_iter().map(burn));
        vec![
            coinbase(3, outputs(1024)),
            spend(&SHA2, outputs(1024)),
            spend(&SHA2, outputs(1024)),
            spend(&SHA2, last),
        ]
    };
    assert_eq!(measured(&w3(vec![])), (190_012, true));
    assert_eq!(measured(&w3(vec![51])), (190_073, true));
    assert_eq!(measured(&w3(vec![52])), (190_074, false));

    // Each signature adds the weight of its own scheme: none is left here for even one unit.
    let extra = |sha2_128s, shake_128s| ExtraSigWeight {
        sha2_128s,
        shake_128s,
    };
    let full = w3(vec![51]);
    assert!(body_weight_valid(&extra(0, 1), &full));
    assert!(!body_weight_valid(&extra(1, 0), &full));
    // One signature of each scheme, which share what the rest of the block leaves.
    let two = [
        coinbase(3, vec![]),
        spend(&[SchemeId::Sha2_128s, SchemeId::Shake128s], outputs(1)),
    ];
    let rest = W_MAX - block(two.to_vec()).encode().len() as u64 - 471;
    assert!(body_weight_valid(&extra(rest - 4, 4), &two));
    assert!(!body_weight_valid(&extra(rest - 4, 5), &two));
    assert!(!body_weight_valid(&extra(rest - 3, 4), &two));
}

#[test]
fn a_link_holds_the_id_and_the_header_fields() {
    let good = block(vec![coinbase(3, outputs(1))]);
    let link = BlockLink {
        id: toy(0x06, &good.header.encode()),
        parent: [2; 32],
        timestamp: GENESIS_TIME,
        n_bits: T200,
    };
    let mut bytes = good.encode();
    assert_eq!(chain_rules::link(&toy, &bytes), Some(link));
    // A nonce is not in the body, so this is another block. Another root is none.
    bytes[0] ^= 1;
    assert_ne!(chain_rules::link(&toy, &bytes), Some(link));
    assert!(chain_rules::link(&toy, &bytes).is_some());
    bytes[64] ^= 1;
    assert_eq!(chain_rules::link(&toy, &bytes), None);
}

/// The blocks of [`context`], with different identifiers. The last one has the parent's, `[2; 32]`.
fn links(timestamps: &[u64]) -> Vec<BlockLink> {
    let link = |(i, &timestamp)| BlockLink {
        id: [(timestamps.len() - i) as u8 + 1; 32],
        parent: [9; 32],
        timestamp,
        n_bits: T200,
    };
    timestamps.iter().enumerate().map(link).collect()
}

#[test]
fn the_store_gives_the_genesis_block_and_the_last_ones() {
    // Fourteen blocks. The parent is 3 half-lives late, so the next target is 2^203 as above.
    let mut times = [0; 14];
    for (height, time) in times.iter_mut().enumerate() {
        *time = GENESIS_TIME + 120 * height as u64;
    }
    times[13] += THREE_HALF_LIVES;
    let all = links(&times);
    let chain = Ancestors {
        height: 14,
        parent_work: ChainWork([1, 0, 0, 0, 0, 0]),
        genesis: BlockLink {
            n_bits: T200,
            ..all[0]
        },
        recent: &all[3..],
    };
    let next = header(times[13], 0x1a08_0000);
    let run = |chain: &Ancestors<'_>, header: &BlockHeader, digest: Hash32| {
        let hash = |_: u8, _: &[u8]| digest;
        // What follows the header is not read here.
        let bytes = [header.encode(), vec![1, 2, 3]].concat();
        let blake3 = |_: &[u8]| [0; 32];
        let work = chain_rules::chain_work(&hash, &blake3, &[0; 32], Some(chain), &bytes);
        (work, chain_rules::unmined_header_valid(chain, &bytes))
    };
    let total = ChainWork([1 << 53, 0, 0, 0, 0, 0]);
    assert_eq!(run(&chain, &next, number(203, 0)), (Some(total), true));
    // Only the proof of work is missing.
    assert_eq!(run(&chain, &next, number(203, 1)), (None, true));

    let refused = |chain: &Ancestors<'_>, header: &BlockHeader| {
        assert_eq!(run(chain, header, [0; 32]), (None, false));
    };
    refused(&chain, &header(times[13] - 1, 0x1a08_0000));
    refused(&chain, &header(times[13], T200));
    // The parent is the last block and not the first.
    refused(
        &chain,
        &BlockHeader {
            prev_hash: all[3].id,
            ..next.clone()
        },
    );
    // One block too few, and none.
    for recent in [&all[4..], &[]] {
        refused(&Ancestors { recent, ..chain }, &next);
    }
    // More blocks than needed change nothing.
    let recent = &all[..];
    let more = Ancestors { recent, ..chain };
    assert_eq!(run(&more, &next, [0; 32]), (Some(total), true));
    // The genesis block sets the difficulty: 120 seconds later is one block more on schedule.
    let mut later = chain;
    later.genesis.timestamp += THREE_HALF_LIVES;
    refused(&later, &next);
    assert!(run(&later, &header(times[13], T200), [0; 32]).1);
}

#[test]
fn a_chain_starts_with_the_pinned_genesis_block() {
    let genesis = BlockHeader {
        nonce: [0; 32],
        prev_hash: [0; 32],
        ..header(GENESIS_TIME, T200)
    };
    let blake3 = |_: &[u8]| [0; 32];
    let run = |id: &Hash32, bytes: &[u8]| chain_rules::chain_work(&toy, &blake3, id, None, bytes);
    let bytes = genesis.encode();
    let id = toy(0x06, &bytes);
    assert_eq!(run(&id, &bytes), Some(ChainWork([0; 6])));
    assert_eq!(run(&[0; 32], &bytes), None);
    assert_eq!(run(&id, &bytes[..143]), None);
}

#[test]
fn only_more_work_is_better() {
    let small = ChainWork([u64::MAX, 0, 0, 0, 0, 0]);
    let large = ChainWork([0, 1, 0, 0, 0, 0]);
    assert!(chain_rules::outworks(&large, &small));
    assert!(!chain_rules::outworks(&small, &large));
    assert!(!chain_rules::outworks(&small, &small));
}
