//! The spending rules in the block store, with real signatures. They come from the second
//! implementation in `crypto-diff`, not the one that checks. The amounts are worked by hand.

mod common;

use common::{Fault, SimDisk, TestIndex};
use core_types::block::{expected_n_bits, pow_hash, pow_valid};
use core_types::codec::{self, *};
use core_types::emission::subsidy_at_height;
use core_types::Hash32;
use crypto_diff::slh_dsa::{sha2_128s, shake_128s};
use node::chain::{Added, ChainStore};
use node::error::StoreError;
use node::index::{OutPoint, UtxoIndex};
use node::rules::{blake3, sha3, Rules};
use node::spending::Spending;
use std::collections::BTreeMap;

/// The easiest target, which about every 16th nonce meets.
const N_BITS: u32 = 0x2010_0000;

type Store = ChainStore<SimDisk, TestIndex, Rules<Spending>>;

struct Key {
    scheme: SchemeId,
    public: [u8; 32],
    secret: Vec<u8>,
}

impl Key {
    fn pair() -> [Key; 2] {
        let seeds = [[1; 16], [2; 16], [3; 16]];
        let sha2 = sha2_128s::keygen(&seeds[0], &seeds[1], &seeds[2]);
        let shake = shake_128s::keygen(&seeds[1], &seeds[2], &seeds[0]);
        [(SchemeId::Sha2_128s, sha2), (SchemeId::Shake128s, shake)].map(
            |(scheme, (public, secret))| {
                let public = public.try_into().unwrap();
                Key {
                    scheme,
                    public,
                    secret,
                }
            },
        )
    }

    fn digest(&self) -> Hash32 {
        single_sig_locking_digest(&sha3, self.scheme, &self.public)
    }

    fn sign(&self, message: &Hash32) -> Box<[u8; SIGNATURE_BYTES]> {
        let signature = match self.scheme {
            SchemeId::Sha2_128s => sha2_128s::sign_fips(&self.secret, message, b"", false),
            SchemeId::Shake128s => shake_128s::sign_fips(&self.secret, message, b"", false),
        };
        signature.try_into().unwrap()
    }
}

fn pay(atoms: u64, to: Hash32) -> TxOut {
    TxOut::Spendable(Spendable {
        amount: Amount::new(atoms).unwrap(),
        locking_digest: to,
    })
}

fn coinbase(height: u64, outputs: Vec<TxOut>) -> Transaction {
    let tag = BoundedVec::new(vec![]).unwrap();
    let coinbase = Coinbase::new(height, tag, BoundedVec::new(outputs).unwrap()).unwrap();
    Transaction::new(BaseTx::Coinbase(coinbase), BoundedVec::new(vec![]).unwrap()).unwrap()
}

fn block(prev_hash: Hash32, timestamp: u64, n_bits: u32, txs: Vec<Transaction>) -> Block {
    let txids: Vec<_> = txs.iter().map(|tx| txid(&sha3, tx.base())).collect();
    let wtxids: Vec<_> = txs.iter().map(|tx| wtxid(&sha3, tx)).collect();
    Block {
        header: BlockHeader {
            nonce: [0; 32],
            prev_hash,
            tx_merkle_root: tx_merkle_root(&sha3, &txids).unwrap(),
            witness_commitment_root: witness_commitment_root(&sha3, &wtxids).unwrap(),
            timestamp: Timestamp::new(timestamp).unwrap(),
            n_bits: NBits::new(n_bits).unwrap(),
        },
        txs: BoundedVec::new(txs).unwrap(),
    }
}

fn open() -> (Store, Hash32) {
    let genesis = block([0; 32], 0, N_BITS, vec![coinbase(0, vec![])]);
    let genesis_id = block_id(&sha3, &genesis.header);
    let rules = Rules {
        genesis_id,
        spending: Spending::REAL,
    };
    let disk = SimDisk::new(Fault::Never);
    let index = TestIndex::default();
    let bytes = genesis.encode();
    let store = ChainStore::open(disk, 1 << 20, index, rules, genesis_id, &bytes).unwrap();
    (store, genesis_id)
}

/// A mined block after the tip.
fn mine(store: &Store, txs: Vec<Transaction>) -> Vec<u8> {
    let next = store.tip_ancestors();
    let parent = next.recent().last().unwrap().timestamp;
    let n_bits = expected_n_bits(N_BITS, 0, parent, next.height()).unwrap();
    let mut block = block(store.tip(), parent + 120, n_bits, txs);
    let found = (0..u64::MAX).any(|nonce| {
        block.header.nonce[..8].copy_from_slice(&nonce.to_le_bytes());
        pow_valid(&pow_hash(&sha3, &blake3, &block.header), n_bits)
    });
    assert!(found);
    block.encode()
}

#[test]
fn real_signatures_spend_the_coins_of_a_coinbase() {
    let (mut store, genesis_id) = open();
    let keys = Key::pair();
    // As many outputs as a transaction can have. The payment takes the last two.
    let mut outputs: Vec<_> = (1..=1022).map(|atoms| pay(atoms, [0xee; 32])).collect();
    outputs.extend([pay(1000, keys[0].digest()), pay(500, keys[1].digest())]);
    let first = coinbase(1, outputs);
    let first_id = txid(&sha3, first.base());
    let mut txs = vec![first.clone()];
    for height in 1..720 {
        let block = mine(&store, txs);
        assert_eq!(store.add_block(&block).unwrap(), Added::Active);
        txs = vec![coinbase(height + 1, vec![])];
    }

    // Takes both coins, pays 1,300 atoms, burns 90 and leaves a fee of 110.
    let inputs = [1022, 1023].map(|vout| TxIn {
        prevout: codec::OutPoint {
            txid: first_id,
            vout,
        },
        min_input_age_blocks: 720,
    });
    let burn = TxOut::BurnData(Burn {
        amount: BurnAmount::new(90).unwrap(),
        payload: BoundedVec::new(b"note".to_vec()).unwrap(),
    });
    let body = Spend {
        min_spend_height: 721,
        inputs: BoundedVec::new(inputs.to_vec()).unwrap(),
        outputs: BoundedVec::new(vec![burn, pay(1300, [0xab; 32])]).unwrap(),
    };
    let spent = [(1000, &keys[0]), (500, &keys[1])].map(|(atoms, key)| Spendable {
        amount: Amount::new(atoms).unwrap(),
        locking_digest: key.digest(),
    });
    let signed = |genesis_id, signers: [&Key; 2]| {
        let digests = SpendDigests::compute(&sha3, &body, &spent).unwrap();
        let witness = (0..).zip(signers).map(|(input_index, key)| {
            let preimage = SighashPreimage {
                genesis_id,
                min_spend_height: 721,
                digests,
                total_input_atoms: 1500,
                fee_atoms: 110,
                input_index,
                scheme: key.scheme,
            };
            InputWitness {
                scheme: key.scheme,
                pubkey: key.public,
                signature: key.sign(&preimage.message(&sha3)),
            }
        });
        let witness = BoundedVec::new(witness.collect()).unwrap();
        Transaction::new(BaseTx::Spend(body.clone()), witness).unwrap()
    };
    let good = signed(genesis_id, [&keys[0], &keys[1]]);

    // The coins of block 1 are too young for block 720.
    assert_eq!(store.height(), 719);
    assert_eq!(store.next_block().unwrap().add(&good).unwrap(), None);
    assert_eq!(
        store.next_block().unwrap().add_unsigned(&good).unwrap(),
        None
    );
    let block = mine(&store, vec![coinbase(720, vec![]), good.clone()]);
    assert_eq!(store.add_block(&block).unwrap(), Added::Invalid);
    let block = mine(&store, txs);
    assert_eq!(store.add_block(&block).unwrap(), Added::Active);

    // One wrong bit in a signature.
    let forged = |input: usize| {
        let mut witness = good.witness().as_slice().to_vec();
        witness[input].signature[7855] ^= 1;
        Transaction::new(good.base().clone(), BoundedVec::new(witness).unwrap()).unwrap()
    };
    // Only the last one is wrong in more than a signature, so `add_unsigned` refuses it too.
    let swapped = signed(genesis_id, [&keys[1], &keys[0]]);
    let wrong = [
        ("first signature", forged(0), Some(110)),
        ("second signature", forged(1), Some(110)),
        (
            "another network",
            signed([9; 32], [&keys[0], &keys[1]]),
            Some(110),
        ),
        ("each other's keys", swapped, None),
    ];
    for (what, tx, again) in wrong {
        let mut next = store.next_block().unwrap();
        assert_eq!(next.add(&tx).unwrap(), None, "{what}");
        assert_eq!(next.add_unsigned(&tx).unwrap(), again, "{what}");
        // Its coins are spent now.
        assert_eq!(next.add_unsigned(&good).unwrap(), again.xor(Some(110)));
        // What a block says about it is another matter.
        let block = mine(&store, vec![coinbase(721, vec![]), tx]);
        assert!(!store.check_template(&block).unwrap(), "{what}");
        assert_eq!(store.add_block(&block).unwrap(), Added::Invalid, "{what}");
    }

    assert_eq!(store.next_block().unwrap().add(&good).unwrap(), Some(110));
    let most = subsidy_at_height(721) + 110;
    let with = |atoms| {
        let miner = coinbase(721, vec![pay(atoms, [0xcd; 32])]);
        (miner.clone(), mine(&store, vec![miner, good.clone()]))
    };
    let (_, greedy) = with(most + 1);
    let (miner, block) = with(most);
    assert!(!store.check_template(&greedy).unwrap());

    // Two coins to take, one to add for the payment and one for the miner.
    for reads in 0..4 {
        store.index().reads_until_failure.set(Some(reads));
        let answer = store.check_template(&block);
        assert!(matches!(answer, Err(StoreError::Io(_))), "{reads}");
    }
    assert_eq!(store.add_block(&greedy).unwrap(), Added::Invalid);
    assert_eq!(store.add_block(&block).unwrap(), Added::Active);

    // The burn takes a number but makes no coin.
    let coin = |tx: &Transaction, height: u64, vout, atoms: u64, to: u8, is_coinbase| {
        let txid = txid(&sha3, tx.base());
        let height = height.to_le_bytes();
        let coin = [&atoms.to_le_bytes()[..], &[to; 32], &height, &[is_coinbase]].concat();
        (OutPoint { txid, vout }, coin)
    };
    let mut expected: BTreeMap<_, _> = (0..1022)
        .map(|vout| coin(&first, 1, vout, u64::from(vout) + 1, 0xee, 1))
        .collect();
    expected.extend([
        coin(&good, 721, 1, 1300, 0xab, 0),
        coin(&miner, 721, 0, most, 0xcd, 1),
    ]);
    assert_eq!(store.index().contents().unwrap().coins, expected);
}
