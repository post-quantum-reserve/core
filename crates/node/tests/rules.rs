//! The block rules in the block store. `fixtures/rule_chain.py`, a separate program that shares no
//! code with this repository, made the blocks and says what the node must answer to each.

mod common;

use common::{open_index, Fault, SimDisk};
use core_types::block::{pow_hash, pow_valid};
use core_types::chainwork::ChainWork;
use core_types::codec::{self, *};
use core_types::spend::UtxoEntry;
use core_types::Hash32;
use crypto_diff::slh_dsa::{sha2_128s, shake_128s};
use node::chain::{Added, ChainStore, Coins};
use node::error::StoreError;
use node::header_rules::RealHeaders;
use node::index::{MemoryIndex, OutPoint, UtxoIndex};
use node::p2p::header_store::HeaderStore;
use node::p2p::headers::{HeaderRules, HeaderTree};
use node::rules::{blake3, sha3, signature_valid, Rules, SpendRules};
use node::spending::{encode_coin, Spending};
use std::cell::RefCell;

const CHAIN: &str = include_str!("fixtures/rule_chain.txt");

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

struct Offer {
    answer: &'static str,
    what: &'static str,
    id: Hash32,
    work: Option<ChainWork>,
    tip: Hash32,
    block: Vec<u8>,
}

/// The genesis ID and block, and the blocks that the fixture offers after it.
fn fixture() -> (Hash32, Vec<u8>, Vec<Offer>) {
    let mut genesis = None;
    let mut offers = Vec::new();
    for line in CHAIN.lines() {
        match line.split(' ').collect::<Vec<_>>()[..] {
            ["genesis", name, block] => genesis = Some((id(name), bytes(block))),
            ["refused-genesis", _, _] => {}
            [answer, what, name, total, tip, block] => offers.push(Offer {
                answer,
                what,
                id: id(name),
                work: (total != "-").then(|| work(total)),
                tip: id(tip),
                block: bytes(block),
            }),
            _ => panic!("{line}"),
        }
    }
    let (name, block) = genesis.unwrap();
    assert_eq!(offers.len(), 64);
    (name, block, offers)
}

/// The real rules, but every signature is valid and every output that a block spends exists: it holds
/// exactly the atoms that the transaction creates. The blocks of the fixture spend made-up outputs.
#[derive(Debug, Clone, Copy)]
struct AnySpend;

impl SpendRules for AnySpend {
    fn spend(
        &self,
        _: &Hash32,
        _: u64,
        _: &Transaction,
        _: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError> {
        unreachable!("no test chooses transactions with these rules")
    }

    fn connect(
        &self,
        genesis_id: &Hash32,
        height: u64,
        block: &[u8],
        coins: &mut Coins<'_>,
    ) -> Result<bool, StoreError> {
        for tx in Block::decode(block).unwrap().txs.as_slice() {
            let BaseTx::Spend(spend) = tx.base() else {
                continue;
            };
            let atoms = spend.outputs.as_slice().iter().map(|output| match output {
                TxOut::Spendable(output) => output.amount.get(),
                TxOut::BurnData(_) => panic!("the fixture has no burns"),
            });
            let [input] = spend.inputs.as_slice() else {
                panic!("every spend of the fixture has one input");
            };
            let key = &tx.witness().as_slice()[0];
            let coin = UtxoEntry {
                output: Spendable {
                    amount: Amount::new(atoms.sum()).unwrap(),
                    locking_digest: single_sig_locking_digest(&sha3, key.scheme, &key.pubkey),
                },
                create_height: 0,
                is_coinbase: false,
            };
            let outpoint = OutPoint {
                txid: input.prevout.txid,
                vout: input.prevout.vout,
            };
            coins.set(outpoint, Some(encode_coin(&coin)))?;
        }
        Spending::with_test_signatures(|_, _, _, _| true).connect(genesis_id, height, block, coins)
    }
}

type Store<I, S> = ChainStore<SimDisk, I, Rules<S>>;

fn open<I: UtxoIndex, S: SpendRules>(
    disk: &SimDisk,
    index: I,
    spending: S,
    genesis_id: Hash32,
    genesis: &[u8],
) -> Result<Store<I, S>, StoreError> {
    let rules = Rules {
        genesis_id,
        spending,
    };
    ChainStore::open(disk.clone(), 100_000, index, rules, genesis_id, genesis)
}

/// Follows the active chain from genesis to the tip.
fn check_active_chain<I: UtxoIndex>(store: &Store<I, AnySpend>) {
    let mut parent = [0; 32];
    for height in 0..=store.height() {
        let block = store.active_block(height).unwrap().unwrap();
        assert_eq!(block.parent, parent);
        assert_eq!(store.active_height(&block.id).unwrap(), Some(height));
        parent = block.id;
    }
    assert_eq!(parent, store.tip());
    for height in [store.height() + 1, 1 << 32, u64::MAX] {
        assert_eq!(store.active_block(height).unwrap(), None);
    }
    let next = store.tip_ancestors();
    let tip = store.active_block(store.height()).unwrap().unwrap();
    assert_eq!(next.height(), store.height() + 1);
    assert_eq!(next.recent().last(), Some(&tip.link()));
    assert_eq!(next.parent_work(), &tip.work);
}

/// Offers a block and checks everything that the fixture says about the answer.
fn check<I: UtxoIndex>(store: &mut Store<I, AnySpend>, offer: &Offer) {
    let what = offer.what;
    let (answer, stored) = match offer.answer {
        "active" => (Added::Active, true),
        "side" => (Added::SideBranch, true),
        "invalid" => (Added::Invalid, true),
        "refused" => (Added::Invalid, false),
        "unknown" => (Added::UnknownParent, false),
        other => panic!("{other}"),
    };
    // As a template, it needs the tip as its parent but no proof of work.
    let extends_tip = Block::decode(&offer.block).is_ok_and(|b| b.header.prev_hash == store.tip());
    let needs_only_work = ["no-proof-of-work", "enough-only-as-little-endian"].contains(&what);
    assert_eq!(
        store.check_template(&offer.block).unwrap(),
        extends_tip && (answer == Added::Active || needs_only_work),
        "{what}"
    );
    assert_eq!(store.add_block(&offer.block).unwrap(), answer, "{what}");
    assert_eq!(store.tip(), offer.tip, "{what}");
    check_active_chain(store);
    assert_eq!(
        store.active_height(&offer.id).unwrap().is_some(),
        answer == Added::Active,
        "{what}"
    );
    let block = store.block(&offer.id).unwrap();
    assert_eq!(block, stored.then(|| offer.block.clone()), "{what}");
    if let Some(work) = offer.work {
        let number = store.index().number(&offer.id).unwrap().unwrap();
        let entry = store.index().block(number).unwrap().unwrap();
        assert_eq!(entry.work, work, "{what}");
    }
}

#[test]
fn every_block_gets_the_answer_of_the_separate_program() {
    let (genesis_id, genesis, offers) = fixture();
    let disk = SimDisk::new(Fault::Never);
    let mut store = open(
        &disk,
        MemoryIndex::default(),
        AnySpend,
        genesis_id,
        &genesis,
    )
    .unwrap();
    for offer in &offers {
        check(&mut store, offer);
        // Asking again changes nothing.
        if offer.answer != "side" {
            check(&mut store, offer);
        }
    }
    // One coin from each of 32 coinbases and of the two spends of "the real body", whose coinbase
    // makes a second one.
    assert_eq!(store.index().contents().unwrap().coins.len(), 35);

    // Built from the archive alone, the index is the same.
    let index = MemoryIndex::default();
    let rebuilt = open(&disk, index, AnySpend, genesis_id, &genesis).unwrap();
    assert_eq!(rebuilt.tip(), store.tip());
    assert_eq!(rebuilt.height(), store.height());
    assert_eq!(
        rebuilt.index().contents().unwrap(),
        store.index().contents().unwrap()
    );
}

#[test]
fn the_answers_are_the_same_with_a_restart_before_every_block() {
    let (genesis_id, genesis, offers) = fixture();
    let mut disk = SimDisk::new(Fault::Never);
    for offer in &offers {
        disk = disk.after_kill(Fault::Never);
        let index = open_index(&disk, 1 << 20).unwrap();
        let mut store = open(&disk, index, AnySpend, genesis_id, &genesis).unwrap();
        check(&mut store, offer);
    }
}

#[test]
fn a_network_starts_only_with_its_own_valid_genesis_block() {
    let start = |rules_id, store_id, genesis: &[u8]| {
        let rules = Rules {
            genesis_id: rules_id,
            spending: Spending::REAL,
        };
        let disk = SimDisk::new(Fault::Never);
        ChainStore::open(
            disk,
            100_000,
            MemoryIndex::default(),
            rules,
            store_id,
            genesis,
        )
    };
    let (genesis_id, genesis, _) = fixture();
    assert_eq!(
        start(genesis_id, genesis_id, &genesis).unwrap().tip(),
        genesis_id
    );
    // The store and the rules must be told the same network.
    for (rules_id, store_id) in [(genesis_id, [0; 32]), ([0; 32], genesis_id)] {
        assert!(start(rules_id, store_id, &genesis).is_err());
    }
    let header = "the archived block's header is invalid";
    let body = "the rules refuse the genesis block";
    let mut refused = Vec::new();
    for line in CHAIN.lines() {
        if let ["refused-genesis", name, block] = line.split(' ').collect::<Vec<_>>()[..] {
            match start(id(name), id(name), &bytes(block)) {
                Err(StoreError::Corrupt { reason, .. }) => refused.push(reason),
                other => panic!("{:?}", other.map(|store| store.tip())),
            }
        }
    }
    // A nonce and a parent are in the header. The other four are wrong transactions.
    assert_eq!(refused, [header, header, body, body, body, body]);
}

/// The archive cannot store such a block and would report a local failure, but it is just invalid.
#[test]
fn a_block_longer_than_the_weight_limit_is_refused() {
    let (genesis_id, genesis, _) = fixture();
    let output = TxOut::Spendable(Spendable {
        amount: Amount::new(1).unwrap(),
        locking_digest: [0; 32],
    });
    let coinbase = Coinbase::new(
        1,
        BoundedVec::new(vec![]).unwrap(),
        BoundedVec::new(vec![]).unwrap(),
    );
    let coinbase = Transaction::new(
        BaseTx::Coinbase(coinbase.unwrap()),
        BoundedVec::new(vec![]).unwrap(),
    );
    let input = TxIn {
        prevout: codec::OutPoint {
            txid: [1; 32],
            vout: 0,
        },
        min_input_age_blocks: 0,
    };
    let spend = BaseTx::Spend(Spend {
        min_spend_height: 0,
        inputs: BoundedVec::new(vec![input]).unwrap(),
        outputs: BoundedVec::new(vec![output]).unwrap(),
    });
    let witness = InputWitness {
        scheme: SchemeId::Sha2_128s,
        pubkey: [2; 32],
        signature: Box::new([3; SIGNATURE_BYTES]),
    };
    let spend = Transaction::new(spend, BoundedVec::new(vec![witness]).unwrap()).unwrap();
    // 263 spends of 7,987 bytes are 2,100,581, over the limit of 2,097,152.
    let mut txs = vec![coinbase.unwrap()];
    txs.resize(264, spend);
    let txids: Vec<_> = txs.iter().map(|tx| txid(&sha3, tx.base())).collect();
    let wtxids: Vec<_> = txs.iter().map(|tx| wtxid(&sha3, tx)).collect();
    let first = Block::decode(&genesis).unwrap().header;
    let mut header = BlockHeader {
        prev_hash: genesis_id,
        tx_merkle_root: tx_merkle_root(&sha3, &txids).unwrap(),
        witness_commitment_root: witness_commitment_root(&sha3, &wtxids).unwrap(),
        timestamp: Timestamp::new(first.timestamp.get() + 1).unwrap(),
        ..first
    };
    // The first block has the difficulty of genesis: about 128 hashes.
    let mined = (0..u64::MAX).any(|nonce| {
        header.nonce[..8].copy_from_slice(&nonce.to_le_bytes());
        pow_valid(&pow_hash(&sha3, &blake3, &header), header.n_bits.get())
    });
    assert!(mined);
    let block = Block {
        header,
        txs: BoundedVec::new(txs).unwrap(),
    };
    let disk = SimDisk::new(Fault::Never);
    let index = MemoryIndex::default();
    let mut store = open(&disk, index, AnySpend, genesis_id, &genesis).unwrap();
    assert_eq!(store.add_block(&block.encode()).unwrap(), Added::Invalid);
}

/// Spending rules that give the next of a list of answers, and note what they were asked.
struct Scripted {
    answers: RefCell<Vec<Result<bool, StoreError>>>,
    asked: RefCell<Vec<(Hash32, u64, Vec<u8>)>>,
}

impl SpendRules for &Scripted {
    fn spend(
        &self,
        genesis_id: &Hash32,
        height: u64,
        tx: &Transaction,
        coins: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError> {
        AnySpend.spend(genesis_id, height, tx, coins)
    }

    fn connect(
        &self,
        genesis_id: &Hash32,
        height: u64,
        block: &[u8],
        coins: &mut Coins<'_>,
    ) -> Result<bool, StoreError> {
        assert!(AnySpend.connect(genesis_id, height, block, coins)?);
        self.asked
            .borrow_mut()
            .push((*genesis_id, height, block.to_vec()));
        self.answers.borrow_mut().pop().unwrap()
    }
}

#[test]
fn the_spending_rules_have_the_last_word() {
    let (genesis_id, genesis, offers) = fixture();
    let blocks: Vec<_> = offers.iter().filter(|o| o.answer == "active").collect();
    let failure = || Err(StoreError::Io(std::io::Error::other("the disk failed")));
    let spending = Scripted {
        answers: RefCell::new(vec![Ok(false), Ok(true), failure(), Ok(true)]),
        asked: RefCell::default(),
    };
    let disk = SimDisk::new(Fault::Never);
    let index = MemoryIndex::default();
    let mut store = open(&disk, index, &spending, genesis_id, &genesis).unwrap();

    // A local failure is not a verdict: the block is accepted when it is offered again.
    let (first, second) = (&blocks[0].block, &blocks[1].block);
    assert!(matches!(store.add_block(first), Err(StoreError::Io(_))));
    assert_eq!(store.tip(), genesis_id);
    assert_eq!(store.add_block(first).unwrap(), Added::Active);
    let before = store.index().contents().unwrap();
    // A refusal is one, and leaves no coins behind.
    assert_eq!(store.add_block(second).unwrap(), Added::Invalid);
    assert_eq!(store.tip(), blocks[0].id);
    assert_eq!(store.index().contents().unwrap().coins, before.coins);

    let asked = [(0, &genesis), (1, first), (1, first), (2, second)];
    let asked = asked.map(|(height, block)| (genesis_id, height, block.clone()));
    assert_eq!(*spending.asked.borrow(), asked);
}

/// Published values: the FIPS 202 example for `abc`, and the BLAKE3 authors' for no input. Then the
/// second implementations in `crypto-diff`.
#[test]
fn hashes_are_the_published_functions() {
    let sha3_abc = "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532";
    let blake3_empty = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
    assert_eq!(sha3(b'a', b"bc"), id(sha3_abc));
    assert_eq!(blake3(b""), id(blake3_empty));
    let data: Vec<u8> = (0..=255).cycle().take(300).collect();
    for end in 1..data.len() {
        let whole = crypto_diff::sha3_256_libcrux(&data[..end]);
        assert_eq!(sha3(data[0], &data[1..end]), whole, "{end}");
        let other = crypto_diff::blake3_clean_room(&data[..end]);
        assert_eq!(blake3(&data[..end]), other, "{end}");
    }
}

/// `crypto-diff` checks one version of each crate, so the node must use that one.
#[test]
fn the_node_uses_the_checked_versions() {
    let pin = |manifest: &'static str, name: &str| {
        let line = manifest
            .lines()
            .find(|line| line.starts_with(&format!("{name} = ")));
        line.unwrap()
    };
    for name in ["blake3", "sha3", "slh-dsa"] {
        let node = pin(include_str!("../Cargo.toml"), name);
        let checked = pin(include_str!("../../crypto-diff/Cargo.toml"), name);
        assert_eq!(node, checked);
        assert!(node.contains("\"="), "{node} is not an exact version");
    }
}

/// The signatures come from the second implementation in `crypto-diff`, not the one that checks.
#[test]
fn a_signature_is_valid_for_one_scheme_key_and_message() {
    use SchemeId::{Sha2_128s, Shake128s};
    let seeds = [[1; 16], [2; 16], [3; 16]];
    let message = [0x5a; 32];
    let signers = [
        (
            Sha2_128s,
            sha2_128s::keygen(&seeds[0], &seeds[1], &seeds[2]),
            sha2_128s::sign_fips as fn(&[u8], &[u8], &[u8], bool) -> Vec<u8>,
        ),
        (
            Shake128s,
            shake_128s::keygen(&seeds[0], &seeds[1], &seeds[2]),
            shake_128s::sign_fips,
        ),
    ];
    for (scheme, (public, secret), sign) in signers {
        let public: [u8; 32] = public.try_into().unwrap();
        let sign = |context: &[u8]| -> Box<[u8; 7856]> {
            sign(&secret, &message, context, false).try_into().unwrap()
        };
        let good = sign(b"");
        assert!(signature_valid(scheme, &public, &message, &good));

        let other_scheme = match scheme {
            Sha2_128s => Shake128s,
            Shake128s => Sha2_128s,
        };
        assert!(!signature_valid(other_scheme, &public, &message, &good));
        for byte in [0, 31] {
            let (mut key, mut other) = (public, message);
            key[byte] ^= 1;
            other[byte] ^= 1;
            assert!(!signature_valid(scheme, &key, &message, &good));
            assert!(!signature_valid(scheme, &public, &other, &good));
        }
        for byte in [0, 16, 7855] {
            let mut other = good.clone();
            other[byte] ^= 1;
            assert!(!signature_valid(scheme, &public, &message, &other));
        }
        // The rules sign with an empty context.
        assert!(!signature_valid(scheme, &public, &message, &sign(b"PQR")));
    }
}

/// Header sync applies the rules to headers alone, so it must agree with the block store. The fixture
/// says what work each block with a good header adds up to.
#[test]
fn headers_get_the_same_answers() {
    let (_, genesis, offers) = fixture();
    let header = |block: &[u8]| BlockHeader::read(&mut Reader::new(block)).ok();
    let store = HeaderStore::in_memory().unwrap();
    let mut tree = HeaderTree::open(store, header(&genesis).unwrap(), sha3).unwrap();
    let (mut good, mut bad, mut only_the_body_is_bad) = (0, 0, Vec::new());
    for offer in &offers {
        let Some(header) = header(&offer.block) else {
            continue;
        };
        let Some(parent) = tree.end(&header.prev_hash) else {
            continue;
        };
        let work = RealHeaders.chain_work(&parent, &header);
        match (offer.work, work) {
            (Some(expected), _) => {
                assert_eq!(work, Some(expected), "{}", offer.what);
                tree.insert((offer.id, expected, header), &RealHeaders);
                good += 1;
            }
            (None, Some(_)) => only_the_body_is_bad.push(offer.what),
            (None, None) => bad += 1,
        }
    }
    assert_eq!((good, bad), (35, 14));
    assert_eq!(
        only_the_body_is_bad,
        [
            "transactions-swapped",
            "last-transaction-missing",
            "last-transaction-twice",
            "another-miner-tag",
            "another-scheme",
            "another-signature",
            "a-byte-too-many",
            "a-byte-too-few",
            "too-heavy",
            "heavy-block-on-a-branch",
        ]
    );
}
