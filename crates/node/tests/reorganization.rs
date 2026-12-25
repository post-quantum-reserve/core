//! Random reorganizations under the real block rules (#528).
//!
//! `ReorgStmt` in `ValidBlockSpec.lean` says that undoing blocks and connecting others gives the
//! coins of the new branch alone. Here the block store must do the same, on both index backends.
//! `tests/chain.rs` tests the store the same way under toy rules. Here the locks, the maturity of a
//! coinbase and the age of a coin depend on the branch too.
//!
//! Expected results come from [`Model`], which undoes nothing: the coins of each block are those of
//! its parent, changed by its own transactions. It has its own copy of the spending rules. Only the
//! signature check is not the real one, because signing this many payments would take too long.
//! `tests/spending.rs` tests that one.

mod common;

use common::{open_index, Fault, SimDisk};
use core_types::asert::expand;
use core_types::block::{expected_n_bits, pow_hash, pow_valid};
use core_types::chainwork::{block_work, ChainWork};
use core_types::codec::{self, *};
use core_types::emission::subsidy_at_height;
use core_types::Hash32;
use node::chain::{Added, ChainStore};
use node::index::{IndexContents, MemoryIndex, OutPoint, UtxoIndex};
use node::rules::{blake3, sha3, Rules};
use node::spending::Spending;
use std::collections::BTreeMap;
use std::rc::Rc;

/// The target `2^249`, which about every 128th nonce meets. Slow blocks ease it up to `2^252`.
const N_BITS: u32 = 0x2002_0000;
const CACHE_BYTES: usize = 1 << 22;
const PUBKEY: [u8; 32] = [7; 32];
const SCHEME: SchemeId = SchemeId::Sha2_128s;
/// Blocks that every branch has, so that the first coinbases can be spent soon after.
const TRUNK: u64 = 725;

/// The first 32 bytes of a test signature. The rest is zero.
fn seal(scheme: SchemeId, pubkey: &[u8; 32], message: &Hash32) -> Hash32 {
    sha3(0xff, &[&[scheme.byte()][..], pubkey, message].concat())
}

fn seal_valid(
    scheme: SchemeId,
    pubkey: &[u8; 32],
    message: &Hash32,
    signature: &[u8; SIGNATURE_BYTES],
) -> bool {
    signature[..32] == seal(scheme, pubkey, message)
}

fn next(random: &mut u64, below: usize) -> usize {
    *random = random
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    ((*random >> 33) as usize) % below
}

#[derive(Debug, Clone, Copy)]
struct Coin {
    atoms: u64,
    height: u64,
    is_coinbase: bool,
}

type CoinMap = BTreeMap<OutPoint, Coin>;

/// What the index must hold: amount, locking digest, height and origin.
fn stored(coins: &CoinMap, owner: &Hash32) -> BTreeMap<OutPoint, Vec<u8>> {
    let bytes = |coin: &Coin| {
        let mut out = coin.atoms.to_le_bytes().to_vec();
        out.extend(owner);
        out.extend(coin.height.to_le_bytes());
        out.push(coin.is_coinbase.into());
        out
    };
    coins.iter().map(|(at, coin)| (*at, bytes(coin))).collect()
}

/// A payment, and whether its signature was spoiled.
#[derive(Debug, Clone)]
struct Payment {
    tx: Transaction,
    forged: bool,
}

/// Why the model refuses a transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Refusal {
    MissingCoin,
    Immature,
    TooYoung,
    TooEarly,
    TooMuch,
    Forged,
    Greedy,
}

fn add_outputs(coins: &mut CoinMap, tx: &Transaction, outputs: &[TxOut], height: u64) -> u64 {
    let id = txid(&sha3, tx.base());
    let mut total = 0;
    for (vout, output) in (0..).zip(outputs) {
        match output {
            TxOut::Spendable(output) => {
                let coin = Coin {
                    atoms: output.amount.get(),
                    height,
                    is_coinbase: matches!(tx.base(), BaseTx::Coinbase(_)),
                };
                total += coin.atoms;
                assert!(coins.insert(OutPoint { txid: id, vout }, coin).is_none());
            }
            TxOut::BurnData(burn) => total += burn.amount.get(),
        }
    }
    total
}

/// Applies a payment in a block at `height` and returns its fee.
fn pay(coins: &mut CoinMap, payment: &Payment, height: u64) -> Result<u64, Refusal> {
    let BaseTx::Spend(spend) = payment.tx.base() else {
        panic!("a payment is not a coinbase")
    };
    if height < spend.min_spend_height {
        return Err(Refusal::TooEarly);
    }
    let mut total_in = 0;
    for input in spend.inputs.as_slice() {
        let coin = coins.remove(&key(&input.prevout));
        let coin = coin.ok_or(Refusal::MissingCoin)?;
        let age = height - coin.height;
        if coin.is_coinbase && age < 720 {
            return Err(Refusal::Immature);
        }
        if age < u64::from(input.min_input_age_blocks) {
            return Err(Refusal::TooYoung);
        }
        total_in += coin.atoms;
    }
    let total_out = add_outputs(coins, &payment.tx, spend.outputs.as_slice(), height);
    if payment.forged {
        return Err(Refusal::Forged);
    }
    total_in.checked_sub(total_out).ok_or(Refusal::TooMuch)
}

fn key(outpoint: &codec::OutPoint) -> OutPoint {
    OutPoint {
        txid: outpoint.txid,
        vout: outpoint.vout,
    }
}

/// A block that was offered. The coins are those after it, or `None` if its chain is invalid.
struct Known {
    id: Hash32,
    parent: usize,
    height: u64,
    timestamp: u64,
    work: ChainWork,
    coins: Option<Rc<CoinMap>>,
}

struct Model {
    genesis: Vec<u8>,
    owner: Hash32,
    blocks: Vec<Known>,
    /// Payments of any branch, to be offered again on others.
    payments: Vec<Payment>,
    refusals: BTreeMap<Refusal, usize>,
    /// Payments that are in valid blocks of two branches, at different heights.
    moved: usize,
    mined_at: BTreeMap<Hash32, u64>,
}

fn output(atoms: u64, owner: Hash32) -> TxOut {
    TxOut::Spendable(Spendable {
        amount: Amount::new(atoms).unwrap(),
        locking_digest: owner,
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

impl Model {
    fn new() -> Model {
        let genesis = block([0; 32], 0, N_BITS, vec![coinbase(0, vec![])]);
        Model {
            genesis: genesis.encode(),
            owner: single_sig_locking_digest(&sha3, SCHEME, &PUBKEY),
            blocks: vec![Known {
                id: block_id(&sha3, &genesis.header),
                parent: 0,
                height: 0,
                timestamp: 0,
                work: ChainWork::ZERO,
                coins: Some(Rc::default()),
            }],
            payments: vec![],
            refusals: BTreeMap::new(),
            moved: 0,
            mined_at: BTreeMap::new(),
        }
    }

    fn open<I: UtxoIndex>(
        &self,
        disk: &SimDisk,
        index: I,
    ) -> ChainStore<SimDisk, I, Rules<Spending>> {
        let genesis_id = self.blocks[0].id;
        let rules = Rules {
            genesis_id,
            spending: Spending::with_test_signatures(seal_valid),
        };
        ChainStore::open(
            disk.clone(),
            1 << 20,
            index,
            rules,
            genesis_id,
            &self.genesis,
        )
        .unwrap()
    }

    /// The first offered of the valid blocks with the most work.
    fn best(&self) -> usize {
        let mut best = 0;
        for (i, block) in self.blocks.iter().enumerate() {
            if block.coins.is_some() && block.work > self.blocks[best].work {
                best = i;
            }
        }
        best
    }

    /// Blocks that a chain from `old` to `new` undoes.
    fn undone(&self, mut old: usize, mut new: usize) -> u64 {
        let height = self.blocks[old].height;
        while old != new {
            let deeper = self.blocks[old].height >= self.blocks[new].height;
            let node = if deeper { &mut old } else { &mut new };
            *node = self.blocks[*node].parent;
        }
        height - self.blocks[old].height
    }

    /// Spends one or two of `coins`, sometimes with a lock or a fault.
    fn new_payment(&self, random: &mut u64, coins: &CoinMap, height: u64) -> Option<Payment> {
        // Coins of the first coinbases, which are about to mature, and coins of payments. One time
        // in three, only coins that this block made.
        let same_block = next(random, 3) == 0;
        let near: Vec<_> = coins
            .iter()
            .filter(|(_, coin)| !coin.is_coinbase || coin.height + 717 < height)
            .filter(|(_, coin)| !same_block || coin.height == height)
            .collect();
        if near.is_empty() {
            return None;
        }
        let first = next(random, near.len());
        let inputs: Vec<_> = near[first..].iter().take(1 + next(random, 2)).collect();
        let total: u64 = inputs.iter().map(|(_, coin)| coin.atoms).sum();
        // Some age locks end with this block, and some only with the next one.
        let newest = inputs.iter().map(|(_, coin)| coin.height).max()?;
        let age = (height - newest) as u32;
        let min_input_age_blocks = [0, 0, 0, age, age + 1][next(random, 5)];
        let min_spend_height = [0, 0, 0, height, height + 1][next(random, 5)];
        // The fee, or one atom too much.
        let paid = match next(random, 12) {
            0 => total + 1,
            _ => total - next(random, 3) as u64,
        };
        let burned = next(random, 2) as u64;
        let half = paid / 2;
        let mut outputs = vec![
            output(half, self.owner),
            output(paid - half - burned, self.owner),
        ];
        if burned > 0 {
            let burn = Burn {
                amount: BurnAmount::new(burned).unwrap(),
                payload: BoundedVec::new(vec![]).unwrap(),
            };
            outputs.insert(1, TxOut::BurnData(burn));
        }
        let input = |outpoint: &OutPoint| TxIn {
            prevout: codec::OutPoint {
                txid: outpoint.txid,
                vout: outpoint.vout,
            },
            min_input_age_blocks,
        };
        let body = Spend {
            min_spend_height,
            inputs: BoundedVec::new(inputs.iter().map(|(at, _)| input(at)).collect()).unwrap(),
            outputs: BoundedVec::new(outputs).unwrap(),
        };
        let spent = inputs.iter().map(|(_, coin)| Spendable {
            amount: Amount::new(coin.atoms).unwrap(),
            locking_digest: self.owner,
        });
        let digests = SpendDigests::compute(&sha3, &body, &spent.collect::<Vec<_>>()).unwrap();
        let forged = next(random, 12) == 0;
        let witness = (0..inputs.len()).map(|input_index| {
            let preimage = SighashPreimage {
                genesis_id: self.blocks[0].id,
                min_spend_height,
                digests,
                total_input_atoms: total,
                fee_atoms: total.saturating_sub(paid),
                input_index: input_index as u32,
                scheme: SCHEME,
            };
            let mut signature = Box::new([0; SIGNATURE_BYTES]);
            signature[..32].copy_from_slice(&seal(SCHEME, &PUBKEY, &preimage.message(&sha3)));
            signature[0] ^= u8::from(forged);
            InputWitness {
                scheme: SCHEME,
                pubkey: PUBKEY,
                signature,
            }
        });
        let witness = BoundedVec::new(witness.collect()).unwrap();
        let tx = Transaction::new(BaseTx::Spend(body), witness).unwrap();
        Some(Payment { tx, forged })
    }

    /// Mines a block after `parent` and notes what it does. About one in eight is invalid.
    fn mine(&mut self, random: &mut u64, parent: usize, seconds: u64) -> Vec<u8> {
        let height = self.blocks[parent].height + 1;
        let chain_valid = self.blocks[parent].coins.is_some();
        let mut coins = self.blocks[parent].coins.as_deref().cloned();
        let mut state = coins.take().unwrap_or_default();
        let (mut txs, mut fees, mut refusal) = (vec![], 0, None);
        if height > TRUNK {
            for _ in 0..next(random, 6) {
                let old = self.payments.len();
                let payment = if old > 0 && next(random, 2) == 0 {
                    // One of the last payments, of whichever branch.
                    Some(self.payments[old - 1 - next(random, old.min(40))].clone())
                } else {
                    self.new_payment(random, &state, height)
                };
                let Some(payment) = payment else { continue };
                let mut after = state.clone();
                match pay(&mut after, &payment, height) {
                    Ok(fee) => {
                        state = after;
                        fees += fee;
                    }
                    // Most blocks leave out what is invalid. Coins that are one block too young
                    // are rare, so those stay in more often.
                    Err(why) => {
                        let young = matches!(why, Refusal::Immature | Refusal::TooYoung);
                        if next(random, if young { 3 } else { 12 }) > 0 {
                            continue;
                        }
                        refusal = refusal.or(Some(why));
                    }
                }
                self.payments.push(payment.clone());
                txs.push(payment);
            }
        }
        // The same coinbase is often on two branches.
        let mut claim = subsidy_at_height(height) + fees;
        if height > TRUNK && next(random, 40) == 0 {
            claim += 1;
            refusal = refusal.or(Some(Refusal::Greedy));
        }
        let outputs = [1000, 2000, claim - 3000].map(|atoms| output(atoms, self.owner));
        let miner = coinbase(height, outputs.to_vec());
        add_outputs(&mut state, &miner, &outputs, height);

        let valid = chain_valid && refusal.is_none();
        if chain_valid {
            if let Some(why) = refusal {
                *self.refusals.entry(why).or_default() += 1;
            }
        }
        if valid {
            for payment in &txs {
                let id = txid(&sha3, payment.tx.base());
                let before = self.mined_at.insert(id, height);
                self.moved += usize::from(before.is_some_and(|before| before != height));
            }
        }

        let before = &self.blocks[parent];
        let n_bits = expected_n_bits(N_BITS, 0, before.timestamp, height).unwrap();
        // Blocks mined after the same parent differ at least in their time.
        let twins = self.blocks.iter().filter(|b| b.parent == parent).count();
        let timestamp = before.timestamp + seconds + twins as u64;
        let txs = std::iter::once(miner).chain(txs.into_iter().map(|payment| payment.tx));
        let mut block = block(before.id, timestamp, n_bits, txs.collect());
        let found = (0..u64::MAX).any(|nonce| {
            block.header.nonce[..8].copy_from_slice(&nonce.to_le_bytes());
            pow_valid(&pow_hash(&sha3, &blake3, &block.header), n_bits)
        });
        assert!(found);
        let own_work = block_work(&expand(n_bits).unwrap()).unwrap();
        self.blocks.push(Known {
            id: block_id(&sha3, &block.header),
            parent,
            height,
            timestamp,
            work: before.work.checked_add(&own_work).unwrap(),
            coins: valid.then(|| Rc::new(state)),
        });
        block.encode()
    }

    /// The store must be at the best block, with exactly its coins.
    fn check(&self, tip: Hash32, contents: &IndexContents, what: &str) {
        let best = &self.blocks[self.best()];
        assert_eq!(tip, best.id, "{what}");
        let coins = stored(best.coins.as_ref().unwrap(), &self.owner);
        assert!(contents.coins == coins, "{what}: other coins");
        // One undo record for each block of the active chain.
        assert_eq!(contents.undo.len() as u64, best.height + 1, "{what}");
    }
}

#[test]
fn a_reorganized_store_has_the_coins_of_its_branch_alone() {
    let mut random = 64;
    let mut model = Model::new();
    let (disk_a, disk_b) = (SimDisk::new(Fault::Never), SimDisk::new(Fault::Never));
    let mut memory = model.open(&disk_a, MemoryIndex::default());
    let mut redb = model.open(&disk_b, open_index(&disk_b, CACHE_BYTES).unwrap());
    for parent in 0..TRUNK as usize {
        let block = model.mine(&mut random, parent, 120);
        assert_eq!(memory.add_block(&block).unwrap(), Added::Active);
        assert_eq!(redb.add_block(&block).unwrap(), Added::Active);
    }

    let (mut switches, mut shorter, mut deepest, mut failed_switches) = (0, 0, 0, 0);
    let mut parent = TRUNK as usize;
    for n in 0..400 {
        let known = model.blocks.len();
        // Goes on with the last block, or with another one of the last few. A block after an invalid
        // one is rare.
        let is_valid = |i: usize| model.blocks[i].coins.is_some();
        let range = [4, 4, 25][next(&mut random, 3)];
        let mut again = next(&mut random, 3) == 0;
        while again || !is_valid(parent) && next(&mut random, 8) > 0 {
            parent = known - 1 - next(&mut random, (known - TRUNK as usize).min(range));
            again = false;
        }
        // After a slow block the next ones are easier, so the longest branch may have less work.
        let seconds = match next(&mut random, 30) {
            0 => 100_000,
            1..=14 => 1,
            _ => 120,
        };
        let old = model.best();
        let block = model.mine(&mut random, parent, seconds);
        let new = model.best();
        parent = known;

        let what = format!("block {n}");
        let added = memory.add_block(&block).unwrap();
        assert_eq!(redb.add_block(&block).unwrap(), added, "{what}");
        assert_eq!(added == Added::Active, new == known, "{what}");
        let is_valid = |i: usize| model.blocks[i].coins.is_some();
        assert!(added != Added::Invalid || !is_valid(known), "{what}");
        let contents = memory.index().contents().unwrap();
        model.check(memory.tip(), &contents, &what);
        assert_eq!(redb.tip(), memory.tip(), "{what}");

        let undone = model.undone(old, new);
        // Reading this index is slow.
        if undone > 0 || n % 10 == 0 {
            assert!(redb.index().contents().unwrap() == contents, "{what}");
        }
        switches += usize::from(undone > 0);
        shorter += usize::from(model.blocks[new].height < model.blocks[old].height);
        deepest = deepest.max(undone);
        // The store refuses a block after an invalid one at once, without a switch.
        let on = model.blocks[known].parent;
        failed_switches += usize::from(added == Added::Invalid && on != old && is_valid(on));
        if n % 50 == 0 {
            // Both forget which blocks were refused. The first is also built again from its archive.
            memory = model.open(&disk_a, MemoryIndex::default());
            drop(redb);
            redb = model.open(&disk_b, open_index(&disk_b, CACHE_BYTES).unwrap());
        }
    }

    // Built again from the archive alone.
    let contents = redb.index().contents().unwrap();
    let rebuilt = model.open(&disk_b.after_kill(Fault::Never), MemoryIndex::default());
    assert!(rebuilt.index().contents().unwrap() == contents);

    // Enough of everything to mean something.
    let (moved, refusals) = (model.moved, &model.refusals);
    assert!(
        switches >= 25 && shorter >= 1 && deepest >= 10 && failed_switches >= 8 && moved >= 75,
        "{switches} switches, {shorter} to a shorter chain, {deepest} blocks undone at most, \
         {failed_switches} refused, {moved} payments in blocks of two heights"
    );
    // Every reason to refuse a block was met on a valid chain.
    assert_eq!(refusals.len(), 7, "{refusals:?}");
}
