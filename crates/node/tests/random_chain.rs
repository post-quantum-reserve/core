//! Replays the block trees of `lean/consensus-rules/RandomBlocks.lean` (#618) against
//! `core_types::block`, `core_types::spend` and the block store. The compiled Lean rules say which
//! blocks are valid, which coins each one leaves and which chain is the best.
//!
//! The hash functions and the proof of work are the real ones. The signatures are toys.
//! `scripts/random_blocks.sh` makes the blocks and runs this. The lines are described at `offer`
//! in the Lean file.

mod common;

use common::{Fault, SimDisk};
use core_types::block::{
    body_weight_valid, check_header, genesis_body_valid, genesis_header_valid, read_block,
    HeaderContext,
};
use core_types::chainwork::ChainWork;
use core_types::codec::{self, *};
use core_types::spend::{self, connect_block, Env, UtxoEntry};
use core_types::weight::ExtraSigWeight;
use core_types::Hash32;
use node::chain::{Added, ChainStore};
use node::index::{MemoryIndex, UtxoIndex};
use node::rules::{blake3, sha3, Rules};
use node::spending::{decode_coin, Spending};
use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::io::{BufRead, BufReader};

/// Hex parts joined by dots, where `<hex>*<n>` repeats a part `n` times.
fn bytes(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for part in text.split('.') {
        let (hex, times) = part.split_once('*').unwrap_or((part, "1"));
        assert_eq!(hex.len() % 2, 0, "odd hex length");
        let byte = |i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap();
        let part: Vec<u8> = (0..hex.len()).step_by(2).map(byte).collect();
        out.extend(part.repeat(times.parse().unwrap()));
    }
    out
}

fn id(text: &str) -> Hash32 {
    bytes(text).try_into().unwrap()
}

/// A hex number.
fn work(text: &str) -> ChainWork {
    let text = format!("{text:0>96}");
    let limb = |i: usize| u64::from_str_radix(&text[16 * i..16 * (i + 1)], 16).unwrap();
    ChainWork(std::array::from_fn(|i| limb(5 - i)))
}

/// `toyHash` of `SpendVectors.lean`.
fn toy_hash(data: &[u8]) -> Hash32 {
    let mut out = [0; 32];
    for (seed, lane) in (1u64..).zip(out.chunks_exact_mut(8)) {
        let x = data.iter().fold(seed, |x, &b| {
            x.wrapping_add(u64::from(b) + 1)
                .wrapping_mul(0x100_0000_01b3)
        });
        lane.copy_from_slice(&x.to_le_bytes());
    }
    out
}

/// `toyVerify` of `SpendVectors.lean`.
fn toy_verify(
    scheme: SchemeId,
    pubkey: &[u8; 32],
    message: &Hash32,
    signature: &[u8; SIGNATURE_BYTES],
) -> bool {
    signature[..32] == toy_hash(&[&[0xff, scheme.byte()][..], pubkey, message].concat())
}

type Utxo = HashMap<OutPoint, UtxoEntry>;

/// The rules on a plain map, without the block store.
#[derive(Clone, Default)]
struct Set(Utxo);

impl spend::Coins for Set {
    type Error = Infallible;

    fn take(&mut self, outpoint: &OutPoint) -> Result<Option<UtxoEntry>, Infallible> {
        Ok(self.0.remove(outpoint))
    }

    fn add(&mut self, outpoint: OutPoint, entry: UtxoEntry) -> Result<bool, Infallible> {
        Ok(self.0.insert(outpoint, entry).is_none())
    }
}

/// `digest` of the Lean file: count, total value and the sum of the coins' `FNV-1a` hashes.
fn digest(coins: impl Iterator<Item = (OutPoint, UtxoEntry)>) -> String {
    let (mut count, mut value, mut sum) = (0, 0u128, 0u64);
    for (at, coin) in coins {
        let mut data = at.txid.to_vec();
        data.extend(at.vout.to_le_bytes());
        data.extend(coin.output.amount.get().to_le_bytes());
        data.extend(coin.output.locking_digest);
        data.extend(coin.create_height.to_le_bytes());
        data.push(u8::from(coin.is_coinbase));
        let hash = data.iter().fold(0xcbf2_9ce4_8422_2325u64, |x, &b| {
            (x ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
        });
        count += 1;
        value += u128::from(coin.output.amount.get());
        sum = sum.wrapping_add(hash);
    }
    format!("{count}:{value}:{sum}")
}

/// A block that passed the header rules.
struct Known {
    height: u64,
    /// The last timestamps up to this block, at most 11, oldest first.
    timestamps: Vec<u64>,
    work: ChainWork,
    /// `None` if the block or an earlier one is invalid.
    coins: Option<Set>,
}

struct Chain {
    genesis_id: Hash32,
    genesis: BlockHeader,
    known: HashMap<Hash32, Known>,
    store: ChainStore<SimDisk, MemoryIndex, Rules<Spending>>,
}

type Hash = fn(u8, &[u8]) -> Hash32;
type Verify = fn(SchemeId, &[u8; 32], &Hash32, &[u8; SIGNATURE_BYTES]) -> bool;

fn env(genesis_id: Hash32) -> Env<Hash, Verify> {
    Env {
        hash: sha3,
        verify: toy_verify,
        genesis_id,
    }
}

/// What `core_types` says to a block, in the words of the Lean file, and its ID if it is known now.
fn judge(chain: &mut Chain, block: &[u8]) -> (&'static str, Option<Hash32>) {
    let Ok(block) = read_block(&sha3, block) else {
        return ("unlinked", None);
    };
    let header = &block.header;
    let Some(parent) = chain.known.get(&header.prev_hash) else {
        return ("unknown-parent", None);
    };
    let height = parent.height + 1;
    let context = HeaderContext {
        parent_id: header.prev_hash,
        parent_work: parent.work,
        height,
        genesis_timestamp: chain.genesis.timestamp.get(),
        genesis_n_bits: chain.genesis.n_bits.get(),
        timestamps: &parent.timestamps,
    };
    let Ok(work) = check_header(&sha3, &blake3, &context, header) else {
        return ("header", None);
    };
    let txs = block.txs.as_slice();
    let env = env(chain.genesis_id);
    let coins = parent
        .coins
        .clone()
        .filter(|_| body_weight_valid(&ExtraSigWeight::TESTNET_V0, txs));
    let coins = coins.and_then(|mut coins| {
        let answer = connect_block(&env, height, &mut coins, txs);
        answer.is_ok().then_some(coins)
    });
    let mut timestamps = parent.timestamps.clone();
    timestamps.push(header.timestamp.get());
    let timestamps = timestamps.split_off(timestamps.len().saturating_sub(11));
    let verdict = if coins.is_some() { "valid" } else { "invalid" };
    let id = codec::block_id(&sha3, header);
    let known = Known {
        height,
        timestamps,
        work,
        coins,
    };
    chain.known.insert(id, known);
    (verdict, Some(id))
}

fn start(genesis_id: Hash32, block: &[u8]) -> Chain {
    let genesis = read_block(&sha3, block).unwrap();
    assert!(genesis_header_valid(&sha3, &genesis_id, &genesis.header));
    assert!(genesis_body_valid(genesis.txs.as_slice()));
    let rules = Rules {
        genesis_id,
        spending: Spending::with_test_signatures(toy_verify),
    };
    let disk = SimDisk::new(Fault::Never);
    let index = MemoryIndex::default();
    let store = ChainStore::open(disk, 1 << 26, index, rules, genesis_id, block).unwrap();
    let first = Known {
        height: 0,
        timestamps: vec![genesis.header.timestamp.get()],
        work: ChainWork::ZERO,
        coins: Some(Set::default()),
    };
    Chain {
        genesis_id,
        genesis: genesis.header,
        known: HashMap::from([(genesis_id, first)]),
        store,
    }
}

/// Checks one line and returns whether the best chain moved to another branch.
fn replay(chain: &mut Chain, fields: &[&str]) -> bool {
    let &[name, verdict, template, block_id, height, total, coins, active, tip, block] = fields
    else {
        panic!("a line with {} fields", fields.len());
    };
    let block = bytes(block);
    let (template, active, tip) = (template == "true", active == "true", id(tip));

    // The rules on their own.
    let (got, known) = judge(chain, &block);
    assert_eq!(got, verdict);
    if let Some(at) = known {
        let known = &chain.known[&at];
        assert_eq!(at, id(block_id));
        assert_eq!(known.height.to_string(), height);
        assert_eq!(known.work, work(total));
        let left = known
            .coins
            .as_ref()
            .map(|set| digest(set.0.iter().map(|(k, v)| (*k, *v))));
        assert_eq!(left.as_deref().unwrap_or("-"), coins);
    }

    // The store, first as a miner asks it.
    let store = &mut chain.store;
    let decoded = Block::decode(&block).ok();
    let on_tip = decoded
        .as_ref()
        .is_some_and(|b| b.header.prev_hash == store.tip());
    assert_eq!(store.check_template(&block).unwrap(), on_tip && template);
    if let Some(block) = decoded.as_ref().filter(|_| on_tip) {
        let parent = &chain.known[&store.tip()];
        let mut coins = parent.coins.clone().unwrap();
        let env = env(chain.genesis_id);
        let mut next = store.next_block().unwrap();
        for tx in block.txs.as_slice() {
            let mut after = coins.clone();
            let fee = spend::apply_spend(&env, parent.height + 1, &mut after, tx).ok();
            assert_eq!(next.add(tx).unwrap(), fee, "the fee of one transaction");
            if fee.is_some() {
                coins = after;
            }
            assert!(!template || fee.is_some() || matches!(tx.base(), BaseTx::Coinbase(_)));
        }
    }
    let before = store.tip();
    // The store does not keep a child of a block that it knows to be invalid.
    let parent = decoded.as_ref().map(|b| b.header.prev_hash);
    let has_parent = parent.is_some_and(|id| store.block(&id).unwrap().is_some());
    let answer = store.add_block(&block).unwrap();
    assert_eq!(store.tip(), tip, "another best chain");
    match verdict {
        "unknown-parent" => assert_eq!(answer, Added::UnknownParent),
        "invalid" | "header" if !has_parent => assert_eq!(answer, Added::UnknownParent),
        "unlinked" | "header" => {
            assert_eq!(answer, Added::Invalid);
            assert_eq!(store.tip(), before);
        }
        "valid" if active => assert_eq!(answer, Added::Active),
        "valid" => assert_eq!(answer, Added::SideBranch),
        // The store checks the body of a block only when its chain would be the best.
        "invalid" if work(total) > chain.known[&tip].work => assert_eq!(answer, Added::Invalid),
        "invalid" => assert!(matches!(answer, Added::Invalid | Added::SideBranch)),
        other => panic!("unknown verdict {other}"),
    }
    if name == "quiet" {
        return false;
    }
    let best = &chain.known[&tip];
    assert_eq!(store.height(), best.height);
    let stored = store.index().contents().unwrap().coins;
    let stored = stored.iter().map(|(at, coin)| {
        let (txid, vout) = (at.txid, at.vout);
        (OutPoint { txid, vout }, decode_coin(coin).unwrap())
    });
    let expected: BTreeMap<_, _> = best
        .coins
        .as_ref()
        .unwrap()
        .0
        .iter()
        .map(|(k, v)| ((k.txid, k.vout), *v))
        .collect();
    let stored: BTreeMap<_, _> = stored.map(|(k, v)| ((k.txid, k.vout), v)).collect();
    assert_eq!(stored, expected, "the coins of the best chain");
    tip != before && parent != Some(before)
}

/// Prints where a comparison stopped.
struct Place<'a> {
    seed: &'a str,
    line: usize,
    text: &'a str,
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let Place { seed, line, text } = self;
            eprintln!("Lean and Rust differ: {seed}, line {line}:\n{text}");
        }
    }
}

#[test]
#[ignore = "needs blocks from Lean: scripts/random_blocks.sh"]
fn random_block_trees_match_lean() {
    let path = std::env::var("RANDOM_CHAINS").expect("RANDOM_CHAINS names the file to replay");
    let mut lines = BufReader::new(std::fs::File::open(path).unwrap()).lines();
    let seed = lines.next().unwrap().unwrap();
    assert!(seed.starts_with("seed "), "{seed}");
    let mut chain = None;
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for (line, text) in (2..).zip(lines) {
        let text = &text.unwrap();
        let _place = Place {
            seed: &seed,
            line,
            text,
        };
        match text.split(' ').collect::<Vec<_>>()[..] {
            ["genesis", name, block, _] => chain = Some(start(id(name), &bytes(block))),
            ["block", ref fields @ ..] => {
                let other_branch = replay(chain.as_mut().unwrap(), fields);
                *seen.entry(format!("is {}", fields[1])).or_default() += 1;
                *seen.entry(fields[..2].join(" ")).or_default() += 1;
                *seen.entry("reorganization".into()).or_default() += usize::from(other_branch);
            }
            _ => panic!("not a line of random-blocks"),
        }
    }
    println!("{seed}: {seen:?}");
    // A generator that stopped making one of these would prove nothing about it.
    for what in [
        "is valid",
        "is invalid",
        "is header",
        "is unlinked",
        "is unknown-parent",
        "reorganization",
    ] {
        assert!(seen[what] >= 20, "too few: {what}");
    }
    for what in [
        "heavy valid",
        "too-heavy invalid",
        "ceiling valid",
        "ceiling header",
    ] {
        assert!(seen.contains_key(what), "none: {what}");
    }
}
