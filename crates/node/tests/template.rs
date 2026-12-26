//! Choosing the transactions of the next block and checking a block before it is mined.
//!
//! The spending rules here are made up for these tests. The amounts are worked by hand.

mod common;

use common::{Fault, SimDisk, TestIndex};
use core_types::block::{expected_n_bits, pow_hash, pow_valid};
use core_types::codec::{self, *};
use core_types::Hash32;
use node::chain::{Added, ChainStore, Coins};
use node::error::StoreError;
use node::index::OutPoint;
use node::rules::{blake3, sha3, Rules, SpendRules};

const GENESIS_TIME: u64 = 1_800_000_000;
/// The target `2^249`, so that a block takes about 128 hashes.
const N_BITS: u32 = 0x2002_0000;

/// A coin is its amount. A block may make 50 besides its fees. A transaction can say from which
/// height on it is valid.
#[derive(Debug, Clone, Copy)]
struct ToySpend {
    /// A bug: takes a coin that could not be read for a missing one.
    careless: bool,
}

fn outpoint(txid: Hash32, vout: usize) -> OutPoint {
    OutPoint {
        txid,
        vout: vout as u32,
    }
}

/// Makes the outputs and returns their sum.
fn create(tx: &Transaction, coins: &mut Coins<'_>) -> Result<u64, StoreError> {
    let outputs = match tx.base() {
        BaseTx::Coinbase(coinbase) => coinbase.outputs(),
        BaseTx::Spend(spend) => spend.outputs.as_slice(),
    };
    let mut sum = 0;
    for (vout, output) in outputs.iter().enumerate() {
        let TxOut::Spendable(output) = output else {
            panic!("the tests make no burns");
        };
        sum += output.amount.get();
        let amount = output.amount.get().to_le_bytes().to_vec();
        coins.set(outpoint(txid(&sha3, tx.base()), vout), Some(amount))?;
    }
    Ok(sum)
}

impl SpendRules for ToySpend {
    fn spend(
        &self,
        genesis_id: &Hash32,
        height: u64,
        tx: &Transaction,
        coins: &mut Coins<'_>,
    ) -> Result<Option<u64>, StoreError> {
        assert_eq!(*genesis_id, genesis().0);
        let BaseTx::Spend(spend) = tx.base() else {
            return Ok(None);
        };
        if height < spend.min_spend_height {
            return Ok(None);
        }
        // The outputs come first, so that a refused transaction has changed something.
        let made = create(tx, coins)?;
        let mut spent = 0;
        for input in spend.inputs.as_slice() {
            let coin = coins.set(
                outpoint(input.prevout.txid, input.prevout.vout as usize),
                None,
            );
            let coin = if self.careless {
                coin.unwrap_or(None)
            } else {
                coin?
            };
            let Some(amount) = coin else {
                return Ok(None);
            };
            spent += u64::from_le_bytes(amount.try_into().unwrap());
        }
        Ok(spent.checked_sub(made))
    }

    fn connect(
        &self,
        genesis_id: &Hash32,
        height: u64,
        block: &[u8],
        coins: &mut Coins<'_>,
    ) -> Result<bool, StoreError> {
        let block = Block::decode(block).unwrap();
        let txs = block.txs.as_slice();
        let BaseTx::Coinbase(coinbase) = txs[0].base() else {
            return Ok(false);
        };
        if coinbase.block_height() != height {
            return Ok(false);
        }
        let mut allowed = 50;
        for tx in &txs[1..] {
            let Some(fee) = self.spend(genesis_id, height, tx, coins)? else {
                return Ok(false);
            };
            allowed += fee;
        }
        Ok(create(&txs[0], coins)? <= allowed)
    }
}

fn outputs<const MIN: usize>(amounts: &[u64]) -> BoundedVec<TxOut, MIN, MAX_TX_OUTPUTS> {
    let output = |&amount: &u64| {
        TxOut::Spendable(Spendable {
            amount: Amount::new(amount).unwrap(),
            locking_digest: [0; 32],
        })
    };
    BoundedVec::new(amounts.iter().map(output).collect()).unwrap()
}

fn coinbase(height: u64, amounts: &[u64]) -> Transaction {
    let tag = BoundedVec::new(vec![]).unwrap();
    let coinbase = Coinbase::new(height, tag, outputs(amounts)).unwrap();
    Transaction::new(BaseTx::Coinbase(coinbase), BoundedVec::new(vec![]).unwrap()).unwrap()
}

/// Spends outputs, each given by its transaction and position.
fn spend(coins: &[(&Transaction, u32)], amounts: &[u64]) -> Transaction {
    spend_from(0, coins, amounts)
}

fn spend_from(
    min_spend_height: u64,
    coins: &[(&Transaction, u32)],
    amounts: &[u64],
) -> Transaction {
    let input = |&(tx, vout): &(&Transaction, u32)| TxIn {
        prevout: codec::OutPoint {
            txid: txid(&sha3, tx.base()),
            vout,
        },
        min_input_age_blocks: 0,
    };
    let witness = InputWitness {
        scheme: SchemeId::Sha2_128s,
        pubkey: [2; 32],
        signature: Box::new([3; SIGNATURE_BYTES]),
    };
    let spend = Spend {
        min_spend_height,
        inputs: BoundedVec::new(coins.iter().map(input).collect()).unwrap(),
        outputs: outputs(amounts),
    };
    let witnesses = BoundedVec::new(vec![witness; coins.len()]).unwrap();
    Transaction::new(BaseTx::Spend(spend), witnesses).unwrap()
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

type Store = ChainStore<SimDisk, TestIndex, Rules<ToySpend>>;

/// The ID and the bytes of the genesis block.
fn genesis() -> (Hash32, Vec<u8>) {
    let genesis = block([0; 32], GENESIS_TIME, N_BITS, vec![coinbase(0, &[])]);
    (block_id(&sha3, &genesis.header), genesis.encode())
}

fn open(careless: bool) -> Store {
    open_on(SimDisk::new(Fault::Never), careless)
}

fn open_on(disk: SimDisk, careless: bool) -> Store {
    let (genesis_id, genesis) = genesis();
    let rules = Rules {
        genesis_id,
        spending: ToySpend { careless },
    };
    let index = TestIndex::default();
    ChainStore::open(disk, 100_000, index, rules, genesis_id, &genesis).unwrap()
}

/// A block after the tip that still has no proof of work.
fn template(store: &Store, txs: Vec<Transaction>) -> Block {
    let next = store.tip_ancestors();
    let parent = next.recent().last().unwrap().timestamp;
    let n_bits = expected_n_bits(N_BITS, GENESIS_TIME, parent, next.height()).unwrap();
    let mut block = block(store.tip(), parent + 120, n_bits, txs);
    while has_work(&block) {
        block.header.nonce[31] += 1;
    }
    block
}

fn has_work(block: &Block) -> bool {
    let digest = pow_hash(&sha3, &blake3, &block.header);
    pow_valid(&digest, block.header.n_bits.get())
}

fn mine(mut block: Block) -> Vec<u8> {
    let found = (0..u64::MAX).any(|nonce| {
        block.header.nonce[..8].copy_from_slice(&nonce.to_le_bytes());
        has_work(&block)
    });
    assert!(found);
    block.encode()
}

/// Checks a template, then mines and adds it.
fn extend(store: &mut Store, txs: Vec<Transaction>) {
    let template = template(store, txs);
    assert!(store.check_template(&template.encode()).unwrap());
    // Without proof of work it is no block.
    let unmined = store.add_block(&template.encode()).unwrap();
    assert_eq!(unmined, Added::Invalid);
    assert_eq!(store.add_block(&mine(template)).unwrap(), Added::Active);
}

#[test]
fn chosen_transactions_make_a_block_that_the_store_accepts() {
    let mut store = open(false);
    let first = coinbase(1, &[20, 20, 10]);
    extend(&mut store, vec![first.clone()]);

    let parent = spend(&[(&first, 0)], &[8, 9]);
    let child = spend(&[(&parent, 1), (&first, 1)], &[25]);
    let mut next = store.next_block().unwrap();
    let mut add = |tx: &Transaction| next.add(tx).unwrap();
    assert_eq!(add(&child), None, "before the coin that it spends");
    assert_eq!(add(&parent), Some(3));
    assert_eq!(add(&parent), None, "twice");
    assert_eq!(add(&spend(&[(&first, 0)], &[1])), None, "spent already");
    assert_eq!(add(&coinbase(2, &[1])), None);
    // Its first coin is there and its second is not. Then the first is still there.
    assert_eq!(add(&spend(&[(&first, 1), (&first, 3)], &[1])), None);
    assert_eq!(add(&spend(&[(&first, 1)], &[21])), None, "more than it has");
    assert_eq!(add(&child), Some(4));
    assert_eq!(add(&parent), None, "still spent");
    // Neither did a refused one leave its outputs behind.
    let refused = spend(&[(&first, 1)], &[21]);
    assert_eq!(add(&spend(&[(&refused, 0)], &[1])), None);

    // The fees are 7, so the coinbase may make 57.
    let with = |amount| vec![coinbase(2, &[amount]), parent.clone(), child.clone()];
    let greedy = template(&store, with(58)).encode();
    assert!(!store.check_template(&greedy).unwrap());
    extend(&mut store, with(57));

    // The next block starts from the coins that are left.
    let mut next = store.next_block().unwrap();
    assert_eq!(next.add(&spend(&[(&first, 1)], &[1])).unwrap(), None);
    let free = spend(&[(&child, 0)], &[25]);
    assert_eq!(next.add(&free).unwrap(), Some(0));
    assert_eq!(next.add(&free).unwrap(), None);
    // The choice can be put aside and resumed.
    let mut resumed = store.resume_block(next.into_changes()).unwrap();
    assert_eq!(resumed.add(&free).unwrap(), None);
    assert_eq!(resumed.add(&spend(&[(&free, 0)], &[24])).unwrap(), Some(1));
    // A new choice does not know of an earlier one.
    let mut other = store.next_block().unwrap();
    assert_eq!(other.add(&spend(&[(&child, 0)], &[24])).unwrap(), Some(1));
}

#[test]
fn both_checks_use_the_height_of_the_next_block() {
    let mut store = open(false);
    let first = coinbase(1, &[50]);
    extend(&mut store, vec![first.clone()]);
    for (height, valid) in [(2, true), (3, false)] {
        let tx = spend_from(height, &[(&first, 0)], &[50]);
        let fee = store.next_block().unwrap().add(&tx).unwrap();
        assert_eq!(fee, valid.then_some(0));
        let block = template(&store, vec![coinbase(2, &[50]), tx]);
        assert_eq!(store.check_template(&block.encode()).unwrap(), valid);
    }
    let block = template(&store, vec![coinbase(1, &[50])]);
    assert!(!store.check_template(&block.encode()).unwrap());
}

#[test]
fn a_template_must_be_the_next_block() {
    let mut store = open(false);
    let old = template(&store, vec![coinbase(1, &[50])]);
    extend(&mut store, vec![coinbase(1, &[49])]);
    // It was right before the tip moved.
    assert!(!store.check_template(&old.encode()).unwrap());

    let good = template(&store, vec![coinbase(2, &[50])]);
    assert!(store.check_template(&good.encode()).unwrap());
    let mut wrong = vec![vec![], good.encode()[1..].to_vec()];
    let mut change = |edit: fn(&mut Block)| {
        let mut block = good.clone();
        edit(&mut block);
        wrong.push(block.encode());
    };
    change(|b| b.header.timestamp = Timestamp::new(GENESIS_TIME).unwrap());
    change(|b| b.header.n_bits = NBits::new(N_BITS - 1).unwrap());
    change(|b| b.header.tx_merkle_root[0] ^= 1);
    change(|b| b.header.witness_commitment_root[0] ^= 1);
    for block in wrong {
        assert!(!store.check_template(&block).unwrap());
    }
}

/// A failed read can leave a stored block that is not active yet. The next block follows the tip.
#[test]
fn a_block_that_is_not_active_yet_is_not_the_tip() {
    let mut store = open(false);
    let first = coinbase(1, &[50]);
    extend(&mut store, vec![first.clone()]);
    let tx = spend(&[(&first, 0)], &[50]);
    let second = template(&store, vec![coinbase(2, &[50]), tx]);
    let other = template(&store, vec![coinbase(2, &[49])]).encode();
    store.index().reads_until_failure.set(Some(0));
    assert!(store.add_block(&mine(second)).is_err());

    assert!(store.check_template(&other).unwrap());
    let later = spend_from(3, &[(&first, 0)], &[50]);
    assert_eq!(store.next_block().unwrap().add(&later).unwrap(), None);
    store.activate_best().unwrap();
    assert!(!store.check_template(&other).unwrap());
}

/// A failed read says nothing about a transaction or a block, even under rules that take it for a
/// missing coin.
#[test]
fn a_failed_read_is_an_error_and_not_an_answer() {
    for careless in [false, true] {
        let mut store = open(careless);
        let first = coinbase(1, &[50]);
        extend(&mut store, vec![first.clone()]);
        let parent = spend(&[(&first, 0)], &[45]);
        let child = spend(&[(&parent, 0)], &[44]);

        // The index is asked for one new output and one input.
        for reads in 0..2 {
            let mut next = store.next_block().unwrap();
            store.index().reads_until_failure.set(Some(reads));
            assert!(matches!(next.add(&parent), Err(StoreError::Io(_))));
            assert_eq!(next.add(&child).unwrap(), None);
            assert_eq!(next.add(&parent).unwrap(), Some(5));
            assert_eq!(next.add(&child).unwrap(), Some(1));
        }
        let block = template(&store, vec![coinbase(2, &[56]), parent, child]).encode();
        // The same two, and the outputs of the child and the coinbase.
        for reads in 0..4 {
            store.index().reads_until_failure.set(Some(reads));
            let answer = store.check_template(&block);
            assert!(matches!(answer, Err(StoreError::Io(_))), "{reads}");
            assert!(store.check_template(&block).unwrap());
        }
    }
}

#[test]
fn a_store_that_must_be_reopened_answers_nothing() {
    let mut store = open(false);
    let block = template(&store, vec![coinbase(1, &[50])]);
    store.index().fail_commits.set(true);
    assert!(store.add_block(&mine(block.clone())).is_err());
    let next = store.next_block().map(|_| ());
    assert!(matches!(next, Err(StoreError::NeedsReopen)));
    let answer = store.check_template(&block.encode());
    assert!(matches!(answer, Err(StoreError::NeedsReopen)));
}

/// A full disk usually stops the archive first, because it grows with every block. It then refuses
/// all further blocks, so there is nothing to mine either, and `pqr-node` sees that it has to start
/// again.
#[test]
fn a_failed_write_of_a_block_asks_for_a_reopen() {
    let never = SimDisk::new(Fault::Never);
    open_on(never.clone(), false);
    for later in 0..2 {
        // The write of the next block, and its sync.
        let disk = SimDisk::new(Fault::Once(never.changes_made() + later));
        let mut store = open_on(disk, false);
        let block = template(&store, vec![coinbase(1, &[50])]);
        let mined = mine(block.clone());
        assert!(matches!(store.add_block(&mined), Err(StoreError::Io(_))));
        // The disk works again, but not this store.
        assert!(matches!(
            store.add_block(&mined),
            Err(StoreError::NeedsReopen)
        ));
        let next = store.next_block().map(|_| ());
        assert!(matches!(next, Err(StoreError::NeedsReopen)));
        let answer = store.check_template(&block.encode());
        assert!(matches!(answer, Err(StoreError::NeedsReopen)));
    }
}
