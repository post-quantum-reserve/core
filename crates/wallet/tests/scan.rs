//! Finding a wallet's coins in small chains made by hand. Nothing checks proof of work or
//! signatures here, because the wallet leaves that to its node.

mod support;

use core_types::codec::{
    block_id, tx_merkle_root, txid, witness_commitment_root, wtxid, BaseTx, Block, BlockHeader,
    Burn, BurnAmount, Coinbase, InputWitness, NBits, OutPoint, SchemeId, Spend, Timestamp,
    Transaction, TxIn, TxOut, Wire, SIGNATURE_BYTES,
};
use core_types::Hash32;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use support::{list, regtest_wallet, spendable};
use wallet::file::Wallet;
use wallet::history::History;
use wallet::keys::{Branch, KeyPath, Network, Seed};
use wallet::scan::{fate, resume, scan, Coin, Fate, Found, ScanError, Unused, GAP};
use wallet::tagged_sha3;
use Branch::{Change, Receive};
use SchemeId::{Sha2_128s, Shake128s};

/// Blocks from genesis on, with their IDs.
#[derive(Clone)]
struct Chain(Vec<(Hash32, Vec<u8>)>);

impl Chain {
    fn new() -> Self {
        let mut chain = Chain(Vec::new());
        chain.add(&[], &[]);
        chain
    }

    /// Adds a block whose coinbase pays `mined`, and returns the coinbase's ID.
    fn add(&mut self, mined: &[(u64, Hash32)], spends: &[Transaction]) -> Hash32 {
        let coinbase = Coinbase::new(self.0.len() as u64, list(vec![]), outputs(mined)).unwrap();
        let coinbase = Transaction::new(BaseTx::Coinbase(coinbase), list(vec![])).unwrap();
        let mined = txid(&tagged_sha3, coinbase.base());
        let txs = [&[coinbase], spends].concat();
        let ids: Vec<_> = txs.iter().map(|t| txid(&tagged_sha3, t.base())).collect();
        let witnesses: Vec<_> = txs.iter().map(|t| wtxid(&tagged_sha3, t)).collect();
        let header = BlockHeader {
            nonce: [0; 32],
            prev_hash: self.0.last().map_or([0; 32], |(id, _)| *id),
            tx_merkle_root: tx_merkle_root(&tagged_sha3, &ids).unwrap(),
            witness_commitment_root: witness_commitment_root(&tagged_sha3, &witnesses).unwrap(),
            timestamp: Timestamp::new(0).unwrap(),
            n_bits: NBits::new(0x2010_0000).unwrap(),
        };
        let id = block_id(&tagged_sha3, &header);
        let txs = list(txs);
        self.0.push((id, Block { header, txs }.encode()));
        mined
    }

    fn at(&self, height: u64) -> Option<Vec<u8>> {
        self.0.get(height as usize).map(|(_, block)| block.clone())
    }

    fn genesis_id(&self) -> &Hash32 {
        &self.0[0].0
    }

    fn source(&self) -> impl FnMut(u64) -> Result<Option<Vec<u8>>, ()> + '_ {
        |height| Ok(self.at(height))
    }
}

fn outputs<const LO: usize, const HI: usize>(
    pays: &[(u64, Hash32)],
) -> core_types::codec::BoundedVec<TxOut, LO, HI> {
    let output = |&(atoms, to): &(u64, Hash32)| match to {
        BURN => TxOut::BurnData(Burn {
            amount: BurnAmount::new(atoms).unwrap(),
            payload: list(vec![]),
        }),
        to => TxOut::Spendable(spendable(atoms, to)),
    };
    list(pays.iter().map(output).collect())
}

fn spend(coins: &[(Hash32, u32)], pays: &[(u64, Hash32)]) -> Transaction {
    let input = |&(txid, vout): &(Hash32, u32)| TxIn {
        prevout: OutPoint { txid, vout },
        min_input_age_blocks: 0,
    };
    let witness = InputWitness {
        scheme: Sha2_128s,
        pubkey: [0; 32],
        signature: Box::new([0; SIGNATURE_BYTES]),
    };
    let base = BaseTx::Spend(Spend {
        min_spend_height: 0,
        inputs: list(coins.iter().map(input).collect()),
        outputs: outputs(pays),
    });
    Transaction::new(base, list(vec![witness; coins.len()])).unwrap()
}

const STRANGER: Hash32 = [0x33; 32];

/// Stands for no owner in the lists of outputs.
const BURN: Hash32 = [0xbb; 32];

fn path(scheme: SchemeId, branch: Branch, index: u32) -> KeyPath {
    KeyPath {
        scheme,
        branch,
        index,
    }
}

/// Stands for the locking digest of a real key, which takes a tenth of a second to make.
fn owner(path: &KeyPath) -> Hash32 {
    tagged_sha3(0xff, &path.encode())
}

/// Height, atoms and key of each coin.
fn summary(coins: &[Coin]) -> Vec<(u64, u64, KeyPath)> {
    let coins = coins.iter();
    coins
        .map(|coin| (coin.height, coin.output.amount.get(), coin.path))
        .collect()
}

#[test]
fn every_coin_up_to_the_gap_is_found() {
    let mut chain = Chain::new();
    // Index 39 is searched only after 19 was found, one block later, and 60 never.
    let mined = [
        path(Shake128s, Receive, 39),
        path(Shake128s, Receive, 19),
        path(Shake128s, Receive, 60),
        path(Shake128s, Change, 0),
        path(Sha2_128s, Receive, 19),
        path(Sha2_128s, Change, 20),
        path(Shake128s, Receive, 20),
    ];
    for (atoms, path) in (1..).zip(&mined) {
        let to = owner(path);
        chain.add(&[(1000, STRANGER), (atoms, to)], &[]);
    }
    let found = scan(chain.genesis_id(), GAP, owner, chain.source(), &[]).unwrap();
    assert_eq!(
        summary(&found.coins),
        [
            (1, 1, mined[0]),
            (2, 2, mined[1]),
            (4, 4, mined[3]),
            (5, 5, mined[4]),
            (7, 7, mined[6]),
        ]
    );
    assert_eq!(found.height, 7);
    assert_eq!(
        found.unused,
        Unused {
            shake_receive: 40,
            shake_change: 1,
            sha2_receive: 20,
            sha2_change: 0,
        }
    );
    assert_eq!(
        found.unused.next(Sha2_128s, Receive),
        path(Sha2_128s, Receive, 20)
    );
}

/// Each key is in reach only after the next one in the chain was found, so the chain is read
/// several times.
#[test]
fn keys_that_are_found_late_need_more_readings() {
    let mut chain = Chain::new();
    let paths = [79, 59, 39, 19].map(|index| path(Shake128s, Receive, index));
    for path in &paths {
        chain.add(&[(1, owner(path))], &[]);
    }
    let found = scan(chain.genesis_id(), GAP, owner, chain.source(), &[]).unwrap();
    let expected: Vec<_> = (1..)
        .zip(paths)
        .map(|(height, path)| (height, 1, path))
        .collect();
    assert_eq!(summary(&found.coins), expected);
}

#[test]
fn an_output_after_a_burn_is_found() {
    let mut chain = Chain::new();
    let mined = chain.add(&[(9, STRANGER)], &[]);
    let change = path(Sha2_128s, Change, 19);
    let spend = spend(&[(mined, 0)], &[(5, BURN), (4, owner(&change))]);
    let txid = txid(&tagged_sha3, spend.base());
    chain.add(&[], &[spend]);
    let found = scan(chain.genesis_id(), GAP, owner, chain.source(), &[]).unwrap();
    assert_eq!(summary(&found.coins), [(2, 4, change)]);
    assert_eq!(found.coins[0].at, OutPoint { txid, vout: 1 });
}

/// The case of `docs/wallet-format.md` §5: the blocks that used the keys 1 to 20 are gone.
#[test]
fn a_larger_gap_finds_more() {
    let mut chain = Chain::new();
    let paths = [
        path(Shake128s, Receive, 0),
        path(Shake128s, Receive, 21),
        path(Shake128s, Receive, 42),
        path(Sha2_128s, Change, 20),
    ];
    for path in &paths {
        chain.add(&[(1, owner(path))], &[]);
    }
    let search = |gap| scan(chain.genesis_id(), gap, owner, chain.source(), &[]).unwrap();
    assert_eq!(summary(&search(GAP).coins), [(1, 1, paths[0])]);
    let far = search(GAP + 1);
    assert_eq!(
        summary(&far.coins),
        [
            (1, 1, paths[0]),
            (2, 1, paths[1]),
            (3, 1, paths[2]),
            (4, 1, paths[3])
        ]
    );
    // The next addresses must be ones that the usual search reaches.
    assert_eq!((far.unused.shake_receive, far.unused.sha2_change), (1, 0));
}

#[test]
fn spent_coins_are_gone_but_their_keys_stay_used() {
    let mut chain = Chain::new();
    let paths = [0, 1, 2].map(|index| path(Shake128s, Receive, index));
    let to = paths.map(|path| owner(&path));
    let mined = chain.add(&[(10, to[0]), (20, to[0]), (30, STRANGER)], &[]);
    // The first transaction's coin for key 1 is spent again in the same block.
    let first = spend(&[(mined, 0), (mined, 2)], &[(25, STRANGER), (15, to[1])]);
    let first_id = txid(&tagged_sha3, first.base());
    let second = spend(&[(first_id, 1)], &[(5, STRANGER), (10, to[2])]);
    let second_id = txid(&tagged_sha3, second.base());
    chain.add(&[(7, STRANGER)], &[first, second]);

    let found = scan(chain.genesis_id(), GAP, owner, chain.source(), &[]).unwrap();
    let coin = |txid, height, output, path, is_coinbase| Coin {
        at: OutPoint { txid, vout: 1 },
        output,
        path,
        height,
        is_coinbase,
    };
    assert_eq!(
        found.coins,
        [
            coin(mined, 1, spendable(20, to[0]), paths[0], true),
            coin(second_id, 2, spendable(10, to[2]), paths[2], false),
        ]
    );
    assert_eq!(found.unused.shake_receive, 3);
}

/// A waiting payment of coin 0 with change, and another one that spends part of the first.
#[test]
fn waiting_transactions_count_as_the_next_block() {
    let mut chain = Chain::new();
    let paths = [0, 1, 2].map(|index| path(Shake128s, Change, index));
    let to = paths.map(|path| owner(&path));
    let mined = chain.add(&[(10, to[0]), (20, to[0])], &[]);
    let first = spend(&[(mined, 0)], &[(3, STRANGER), (7, to[1])]);
    let first_id = txid(&tagged_sha3, first.base());
    let second = spend(&[(first_id, 0)], &[(2, to[2])]);
    let own = spend(&[(first_id, 1)], &[(4, to[2])]);
    let chained = [first.clone(), second.clone(), own];
    let found = scan(chain.genesis_id(), GAP, owner, chain.source(), &chained).unwrap();
    let mut left = summary(&found.coins);
    left.sort_by_key(|coin| (coin.0, coin.1));
    assert_eq!(
        left,
        [(1, 20, paths[0]), (2, 2, paths[2]), (2, 4, paths[2])]
    );
    let waiting = [first, second];
    let found = scan(chain.genesis_id(), GAP, owner, chain.source(), &waiting).unwrap();
    assert_eq!(
        summary(&found.coins),
        [(1, 20, paths[0]), (2, 2, paths[2]), (2, 7, paths[1])]
    );
    assert_eq!((found.height, found.unused.shake_change), (1, 3));
    // The chain does not contain them, so they are not saved.
    let saved = [&waiting[..], &[]].map(|waiting| go_on(&chain, GAP, None, waiting).1);
    assert!(saved[0] == saved[1]);

    // They can be in a block by the time that the wallet reads it, and the change spent again.
    chain.add(&[], &waiting);
    chain.add(&[], &[spend(&[(first_id, 1)], &[(6, STRANGER)])]);
    let found = scan(chain.genesis_id(), GAP, owner, chain.source(), &waiting).unwrap();
    assert_eq!(summary(&found.coins), [(1, 20, paths[0]), (2, 2, paths[2])]);
}

#[test]
fn a_chain_that_changes_is_read_again() {
    let mut old = Chain::new();
    let genesis_id = *old.genesis_id();
    let paths = [0, 1].map(|index| path(Shake128s, Receive, index));
    let to = paths.map(|path| owner(&path));
    let mut new = old.clone();
    old.add(&[(1, to[0])], &[]);
    old.add(&[(2, to[0])], &[]);
    new.add(&[(3, to[1])], &[]);
    new.add(&[(4, STRANGER)], &[]);
    new.add(&[(5, to[0])], &[]);

    let mut calls = 0;
    let found = scan(
        &genesis_id,
        GAP,
        owner,
        |height| -> Result<_, ()> {
            calls += 1;
            // The first three calls get genesis and two blocks that are replaced then.
            Ok(if calls <= 3 { &old } else { &new }.at(height))
        },
        &[],
    );
    let found = found.unwrap();
    assert_eq!(summary(&found.coins), [(1, 3, paths[1]), (3, 5, paths[0])]);
    assert_eq!(found.height, 3);

    // This one never stops changing.
    let mut calls = 0;
    let never = scan(
        &genesis_id,
        GAP,
        owner,
        |height| -> Result<_, ()> {
            calls += 1;
            Ok(if height < 2 { &old } else { &new }.at(height))
        },
        &[],
    );
    assert_eq!(never, Err(ScanError::Unsteady));
    assert_eq!(calls, 1 + 10 * 2);
}

#[test]
fn a_wrong_source_is_refused() {
    let mut chain = Chain::new();
    chain.add(&[(1, STRANGER)], &[]);
    let mut damaged = chain.clone();
    // The last byte is the length of the witness, and the one before belongs to the payee.
    let block = &mut damaged.0[1].1;
    let at = block.len() - 2;
    block[at] ^= 1;
    assert_eq!(
        scan(chain.genesis_id(), GAP, owner, damaged.source(), &[]),
        Err(ScanError::BadBlock(1))
    );
    let fails = |height| {
        if height == 1 {
            Err("no")
        } else {
            Ok(chain.at(height))
        }
    };
    assert_eq!(
        scan(chain.genesis_id(), GAP, owner, fails, &[]),
        Err(ScanError::Source("no"))
    );
    let empty = |_| Ok::<_, ()>(None);
    assert_eq!(
        scan(chain.genesis_id(), GAP, owner, empty, &[]),
        Err(ScanError::OtherChain)
    );
    assert_eq!(
        scan(&[9; 32], GAP, owner, chain.source(), &[]),
        Err(ScanError::OtherChain)
    );
}

/// The case of `docs/wallet-format.md` §5: payments to the keys 0 to 19 waited when the next
/// address was made, and the node lost them.
#[test]
fn lost_waiting_payments_need_a_larger_gap() {
    let mut chain = Chain::new();
    let paths = [0, 19, 20].map(|index| path(Shake128s, Receive, index));
    let mined = chain.add(&[(9, STRANGER)], &[]);
    let waiting = [spend(
        &[(mined, 0)],
        &[(1, owner(&paths[0])), (1, owner(&paths[1]))],
    )];
    let search = |chain: &Chain, gap, waiting: &[_]| {
        scan(chain.genesis_id(), gap, owner, chain.source(), waiting).unwrap()
    };
    let next = search(&chain, GAP, &waiting).unused;
    assert_eq!(next.next(Shake128s, Receive), paths[2]);
    chain.add(&[(1, owner(&paths[2]))], &[]);
    assert_eq!(search(&chain, GAP, &[]).coins, []);
    let found = search(&chain, GAP + 1, &[]);
    assert_eq!(summary(&found.coins), [(2, 1, paths[2])]);
}

fn base(tx: &Transaction) -> &Spend {
    match tx.base() {
        BaseTx::Spend(spend) => spend,
        BaseTx::Coinbase(_) => panic!("a coinbase"),
    }
}

#[test]
fn a_payment_is_paid_replaced_or_open() {
    let mut chain = Chain::new();
    let mined = chain.add(&[(1, STRANGER), (2, STRANGER), (3, STRANGER)], &[]);
    let payment = spend(&[(mined, 0), (mined, 1)], &[(3, STRANGER)]);
    // The same coin of another transaction, and another coin of the same one.
    let others = [
        spend(&[([1; 32], 0)], &[(3, STRANGER)]),
        spend(&[(mined, 2)], &[(3, STRANGER)]),
    ];
    chain.add(&[], &others);
    let fate_in = |chain: &Chain| fate(base(&payment), chain.source()).unwrap();
    assert_eq!(fate_in(&chain), Fate::Open);

    let mut paid = chain.clone();
    paid.add(&[], &[others[0].clone(), payment.clone()]);
    paid.add(&[], &others);
    assert_eq!(fate_in(&paid), Fate::Paid { height: 3 });

    // The first one has the same coins, and the second one has only the last coin of both.
    for other in [
        spend(&[(mined, 0), (mined, 1)], &[(2, STRANGER)]),
        spend(&[([1; 32], 1), (mined, 1)], &[(1, STRANGER)]),
    ] {
        let by = txid(&tagged_sha3, other.base());
        let mut chain = chain.clone();
        chain.add(&[(1, STRANGER)], &[]);
        chain.add(&[], &[others[0].clone(), other, others[1].clone()]);
        chain.add(&[], &others);
        assert_eq!(fate_in(&chain), Fate::Replaced { height: 4, by });
    }
}

#[test]
fn a_payment_is_looked_for_in_one_sound_chain() {
    let mut old = Chain::new();
    let mined = old.add(&[(1, STRANGER)], &[]);
    let mut new = old.clone();
    let payment = spend(&[(mined, 0)], &[(1, STRANGER)]);
    old.add(&[], std::slice::from_ref(&payment));
    old.add(&[], &[]);
    new.add(&[(1, STRANGER)], &[]);
    new.add(&[], &[]);
    new.add(&[], &[]);
    let look = |block: &mut dyn FnMut(u64) -> Result<Option<Vec<u8>>, &'static str>| {
        fate(base(&payment), block)
    };

    // The block with the payment is replaced after the third call.
    let mut calls = 0;
    let found = look(&mut |height| {
        calls += 1;
        Ok(if calls <= 3 { &old } else { &new }.at(height))
    });
    assert_eq!(found, Ok(Fate::Open));
    let never = look(&mut |height| Ok(if height < 3 { &old } else { &new }.at(height)));
    assert_eq!(never, Err(ScanError::Unsteady));

    // A block with the payment that follows no other, and one that does not match its header.
    let far = look(&mut |height| Ok(old.at(if height == 0 { 0 } else { height + 1 })));
    assert_eq!(far, Err(ScanError::Unsteady));
    let mut damaged = old.clone();
    let block = &mut damaged.0[2].1;
    let at = block.len() - 2;
    block[at] ^= 1;
    let found = look(&mut |height| Ok(damaged.at(height)));
    assert_eq!(found, Err(ScanError::BadBlock(2)));
    assert_eq!(look(&mut |_| Ok(None)), Err(ScanError::BadBlock(0)));
    assert_eq!(look(&mut |_| Err("no")), Err(ScanError::Source("no")));
}

#[test]
fn coins_wait_for_their_blocks() {
    let coin = |is_coinbase| Coin {
        at: OutPoint {
            txid: [1; 32],
            vout: 0,
        },
        output: spendable(1, STRANGER),
        path: path(Shake128s, Receive, 0),
        height: 5,
        is_coinbase,
    };
    assert!(!coin(true).spendable_at(724));
    assert!(coin(true).spendable_at(725));
    assert!(!coin(false).spendable_at(5));
    assert!(coin(false).spendable_at(6));
}

/// Goes on from `saved` and also returns the heights that were asked for.
fn go_on(
    chain: &Chain,
    gap: u32,
    saved: Option<History>,
    waiting: &[Transaction],
) -> (Found, History, Vec<u64>) {
    let mut asked = Vec::new();
    let source = |height| {
        asked.push(height);
        Ok::<_, ()>(chain.at(height))
    };
    let (found, history) = resume(chain.genesis_id(), gap, saved, owner, source, waiting).unwrap();
    (found, history, asked)
}

/// The first keys of each branch, with the branch's place in the results. No test uses later ones.
static OWNERS: LazyLock<HashMap<Hash32, (KeyPath, u32)>> = LazyLock::new(|| {
    let mut owners = HashMap::new();
    for (branch, (scheme, half)) in (0..).zip([
        (Shake128s, Receive),
        (Shake128s, Change),
        (Sha2_128s, Receive),
        (Sha2_128s, Change),
    ]) {
        for index in 0..200 {
            let path = path(scheme, half, index);
            owners.insert(owner(&path), (path, branch));
        }
    }
    owners
});

/// What the document says about a search, worked out in the plainest way.
fn model(chain: &Chain, gap: u32, waiting: &[Transaction]) -> Found {
    // All outputs to the wallet's keys, with the place of their branch in the results.
    let mut outputs: Vec<(Coin, u32)> = Vec::new();
    let mut spent = HashSet::new();
    let mut all = Vec::new();
    for (height, (_, bytes)) in (0..).zip(&chain.0) {
        let block = Block::decode(bytes).unwrap();
        all.extend(block.txs.as_slice().iter().map(|tx| (height, tx.clone())));
    }
    let next = chain.0.len() as u64;
    all.extend(waiting.iter().map(|tx| (next, tx.clone())));
    let mut seen = HashSet::new();
    for (height, tx) in &all {
        let (pays, is_coinbase) = match tx.base() {
            BaseTx::Coinbase(coinbase) => (coinbase.outputs(), true),
            BaseTx::Spend(spend) => {
                spent.extend(spend.inputs.as_slice().iter().map(|input| input.prevout));
                (spend.outputs.as_slice(), false)
            }
        };
        for (vout, output) in (0..).zip(pays) {
            let txid = txid(&tagged_sha3, tx.base());
            let at = OutPoint { txid, vout };
            let TxOut::Spendable(output) = output else {
                continue;
            };
            let Some(&(path, branch)) = OWNERS.get(&output.locking_digest) else {
                continue;
            };
            if seen.insert(at) {
                let coin = Coin {
                    at,
                    output: *output,
                    path,
                    height: *height,
                    is_coinbase,
                };
                outputs.push((coin, branch));
            }
        }
    }
    let mut unused = [0; 4];
    for (branch, unused) in (0..).zip(&mut unused) {
        let is_used = |index| {
            outputs
                .iter()
                .any(|(coin, b)| *b == branch && coin.path.index == index)
        };
        // The search ends after `gap` unused indexes in a row, the next address after 20.
        let (mut end, mut next, mut index) = (gap, 0, 0);
        while index < end {
            if is_used(index) {
                end = index + 1 + gap;
                if index < next + 20 {
                    next = index + 1;
                }
            }
            index += 1;
        }
        outputs.retain(|(coin, b)| *b != branch || coin.path.index < end);
        *unused = next;
    }
    let coins = outputs.into_iter().map(|(coin, _)| coin);
    let mut coins: Vec<_> = coins.filter(|coin| !spent.contains(&coin.at)).collect();
    coins.sort_by_key(|coin| (coin.height, coin.at.txid, coin.at.vout));
    let [shake_receive, shake_change, sha2_receive, sha2_change] = unused;
    Found {
        coins,
        height: next - 1,
        unused: Unused {
            shake_receive,
            shake_change,
            sha2_receive,
            sha2_change,
        },
    }
}

/// Numbers that are the same in every run.
struct Dice(u64);

impl Dice {
    fn below(&mut self, n: u64) -> u64 {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % n
    }

    /// Mostly a key just after the ones that were used, sometimes one further away.
    fn payee(&mut self, chain: &Chain) -> Hash32 {
        let branch = if self.below(2) == 0 { Receive } else { Change };
        let scheme = if self.below(4) == 0 {
            Sha2_128s
        } else {
            Shake128s
        };
        let near = chain.0.len() as u64 / 3;
        let index = match self.below(10) {
            0 => return STRANGER,
            1 => near + self.below(60),
            _ => (near + 3).saturating_sub(self.below(8)),
        };
        owner(&path(scheme, branch, index as u32))
    }

    /// Spends some of the wallet's coins, and sometimes the change of that again.
    fn payments(&mut self, chain: &Chain) -> Vec<Transaction> {
        let mut coins = model(chain, 60, &[]).coins;
        let mut txs = Vec::new();
        while !coins.is_empty() && self.below(3) > 0 {
            let coin = coins.swap_remove(self.below(coins.len() as u64) as usize);
            let to = [self.payee(chain), self.payee(chain)];
            let tx = spend(&[(coin.at.txid, coin.at.vout)], &[(1, to[0]), (2, to[1])]);
            if self.below(3) == 0 {
                let id = txid(&tagged_sha3, tx.base());
                txs.push(tx);
                txs.push(spend(&[(id, 1)], &[(2, self.payee(chain))]));
            } else {
                txs.push(tx);
            }
        }
        txs
    }
}

/// After every change of the chain, going on from the last scan finds what the model finds.
#[test]
fn going_on_finds_the_same_as_starting_again() {
    let (mut went_on, mut rewound, mut read_all) = (0, 0, 0);
    for seed in 0..25 {
        let mut dice = Dice(seed);
        let mut chain = Chain::new();
        let wallet = regtest_wallet(*chain.genesis_id());
        let mut saved = None;
        let mut waiting = Vec::new();
        for _ in 0..20 {
            let replaced = if dice.below(3) == 0 { dice.below(8) } else { 0 };
            chain
                .0
                .truncate(1.max(chain.0.len() - replaced.min(chain.0.len() as u64) as usize));
            for _ in 0..dice.below(6) {
                // The same transactions can be waiting still when the wallet asks.
                if dice.below(2) == 0 || replaced > 0 {
                    waiting = dice.payments(&chain);
                }
                let mined = [(5, dice.payee(&chain)), (6, dice.payee(&chain))];
                chain.add(&mined, &waiting);
                if dice.below(2) == 0 {
                    waiting = Vec::new();
                }
            }
            if dice.below(3) == 0 {
                waiting = dice.payments(&chain);
            }
            let gap = [20, 20, 20, 21, 45][dice.below(5) as usize];
            let had_one = saved.is_some();
            let (found, history, asked) = go_on(&chain, gap, saved.take(), &waiting);
            assert_eq!(found, model(&chain, gap, &waiting), "chain {seed}");
            if had_one && !asked.contains(&1) {
                went_on += 1;
                rewound += u32::from(replaced > 0);
            } else {
                read_all += 1;
            }
            // Through the file each time.
            let bytes = history.to_bytes(&wallet);
            saved = History::from_bytes(&wallet, &bytes);
            assert!(saved.as_ref() == Some(&history));
        }
    }
    // All three happen often enough to mean something.
    assert!(
        went_on > 250 && rewound > 80 && read_all > 40,
        "{went_on} {rewound} {read_all}"
    );
}

/// A chain of `length` blocks after genesis. The first one pays key 0.
fn long_chain(length: usize) -> Chain {
    let mut chain = Chain::new();
    chain.add(&[(7, owner(&path(Shake128s, Receive, 0)))], &[]);
    while chain.0.len() <= length {
        chain.add(&[(1, STRANGER)], &[]);
    }
    chain
}

/// Replaces the last `depth` blocks by as many others and one more.
fn replace(chain: &Chain, depth: usize) -> Chain {
    let mut other = chain.clone();
    other.0.truncate(chain.0.len() - depth);
    while other.0.len() <= chain.0.len() {
        other.add(&[(2, STRANGER)], &[]);
    }
    other
}

#[test]
fn only_new_blocks_are_read() {
    let mut chain = long_chain(300);
    let (_, saved, asked) = go_on(&chain, GAP, None, &[]);
    assert_eq!(asked, (0..=301).collect::<Vec<_>>());
    let resume = |chain: &Chain| {
        let (found, _, asked) = go_on(chain, GAP, Some(saved.clone()), &[]);
        assert_eq!(found, model(chain, GAP, &[]));
        asked
    };
    assert_eq!(resume(&chain), [300, 301]);
    // The steps back get longer, so blocks 298 and 299 are read again.
    assert_eq!(
        resume(&replace(&chain, 2)),
        [300, 299, 297, 298, 299, 300, 301, 302]
    );
    // A node that is behind.
    let mut behind = chain.clone();
    behind.0.truncate(296);
    assert_eq!(resume(&behind), [300, 299, 297, 293, 294, 295, 296]);
    // The IDs of the blocks 201 to 300 are kept.
    let asked = resume(&replace(&chain, 99));
    assert_eq!(asked[..9], [300, 299, 297, 293, 285, 269, 237, 201, 202]);
    let asked = resume(&replace(&chain, 100));
    assert_eq!(asked[..10], [300, 299, 297, 293, 285, 269, 237, 201, 0, 1]);

    // Keys up to 39 are looked for from the start. Then new ones have to be looked for everywhere.
    chain.add(&[(1, owner(&path(Shake128s, Receive, 19)))], &[]);
    assert_eq!(resume(&chain), [300, 301, 302]);
    chain.add(&[(1, owner(&path(Shake128s, Receive, 20)))], &[]);
    let asked = resume(&chain);
    assert_eq!(asked[..5], [300, 301, 302, 303, 1]);
}

/// A coin of a key that nobody looked for when its block was read.
#[test]
fn a_coin_before_the_saved_height_is_found_when_its_key_comes_into_reach() {
    let mut chain = Chain::new();
    let paths = [45, 25, 6].map(|index| path(Shake128s, Change, index));
    chain.add(&[(1, owner(&paths[0]))], &[]);
    let (found, saved, _) = go_on(&chain, GAP, None, &[]);
    assert_eq!(found.coins, []);
    // A larger gap for one command.
    let (found, wide, _) = go_on(&chain, 46, Some(saved.clone()), &[]);
    assert_eq!(summary(&found.coins), [(1, 1, paths[0])]);
    // The next command without it must not go on with that.
    let (found, _, asked) = go_on(&chain, GAP, Some(wide), &[]);
    assert_eq!((found.coins, asked), (vec![], vec![1, 2]));
    // Waiting payments bring it into reach, too.
    let waiting = [spend(
        &[([1; 32], 0)],
        &[(2, owner(&paths[1])), (3, owner(&paths[2]))],
    )];
    let (found, after, _) = go_on(&chain, GAP, Some(saved.clone()), &waiting);
    assert_eq!(summary(&found.coins).len(), 3);
    // They got lost.
    let (found, _, _) = go_on(&chain, GAP, Some(after), &[]);
    assert_eq!(found.coins, []);
    chain.add(&[], &waiting);
    let (found, _, _) = go_on(&chain, GAP, Some(saved), &[]);
    assert_eq!(found, model(&chain, GAP, &[]));
    assert_eq!(found.coins.len(), 3);
}

/// All blocks whose IDs are kept have been replaced, and with them a payment and the coin that it
/// spent.
#[test]
fn nothing_of_a_replaced_chain_stays() {
    let start = Chain::new();
    let to = [0, 1].map(|index| owner(&path(Shake128s, Receive, index)));
    let mut old = start.clone();
    let mined = old.add(&[(5, to[0])], &[]);
    old.add(&[(6, to[1])], &[spend(&[(mined, 0)], &[(5, STRANGER)])]);
    let mut new = start;
    new.add(&[(5, to[0])], &[]);
    for chain in [&mut old, &mut new] {
        while chain.0.len() <= 150 {
            let atoms = chain.0.len() as u64;
            chain.add(&[(atoms, STRANGER)], &[]);
        }
    }
    new.add(&[], &[]);
    // The first block is the same in both, but too far back.
    assert_eq!(old.0[1], new.0[1]);
    let (found, saved, _) = go_on(&old, GAP, None, &[]);
    assert_eq!(found.coins.len(), 1);
    let (found, _, _) = go_on(&new, GAP, Some(saved.clone()), &[]);
    assert_eq!(found, model(&new, GAP, &[]));

    // The same if they are replaced after the first call.
    let mut calls = 0;
    let source = |height| {
        calls += 1;
        Ok::<_, ()>(if calls == 1 { &old } else { &new }.at(height))
    };
    let found = resume(old.genesis_id(), GAP, Some(saved), owner, source, &[]);
    assert_eq!(found.unwrap().0, model(&new, GAP, &[]));
}

/// The chain changes just after a block brought a key into reach that owns a coin further back.
#[test]
fn a_change_does_not_hide_that_a_key_is_new() {
    let mut chain = Chain::new();
    let paths = [45, 25, 6].map(|index| path(Shake128s, Change, index));
    chain.add(&[(1, owner(&paths[0]))], &[]);
    let (_, saved, _) = go_on(&chain, GAP, None, &[]);
    chain.add(&[(2, owner(&paths[1])), (3, owner(&paths[2]))], &[]);
    let mut old = chain.clone();
    old.add(&[(4, STRANGER)], &[]);
    chain.add(&[(5, STRANGER)], &[]);
    chain.add(&[(6, STRANGER)], &[]);
    let mut calls = 0;
    let source = |height| {
        calls += 1;
        // Blocks 1, 2 and 3 are read before the change.
        Ok::<_, ()>(if calls <= 3 { &old } else { &chain }.at(height))
    };
    let (found, _) = resume(chain.genesis_id(), GAP, Some(saved), owner, source, &[]).unwrap();
    assert_eq!(found, model(&chain, GAP, &[]));
    assert_eq!(found.coins.len(), 3);
}

#[test]
fn a_saved_scan_does_not_hide_another_chain_or_a_changing_one() {
    let chain = long_chain(5);
    let (_, saved, _) = go_on(&chain, GAP, None, &[]);
    // Its first block is another one.
    let mut other = Chain(Vec::new());
    other.add(&[], &[]);
    other.add(&[], &[]);
    other.0.remove(0);
    let go = |source: &mut dyn FnMut(u64) -> Result<Option<Vec<u8>>, &'static str>| {
        let saved = Some(saved.clone());
        resume(chain.genesis_id(), GAP, saved, owner, source, &[]).map(|(found, _)| found)
    };
    assert_eq!(go(&mut |h| Ok(other.at(h))), Err(ScanError::OtherChain));
    assert_eq!(go(&mut |_| Err("no")), Err(ScanError::Source("no")));
    assert_eq!(go(&mut |_| Ok(Some(vec![0]))), Err(ScanError::BadBlock(5)));

    // The last three blocks are replaced after the first two calls.
    let mut long = chain.clone();
    long.add(&[], &[]);
    let new = replace(&long, 4);
    let mut calls = 0;
    let found = go(&mut |height| {
        calls += 1;
        Ok(if calls <= 2 { &long } else { &new }.at(height))
    });
    assert_eq!(found, Ok(model(&new, GAP, &[])));
}

#[test]
fn a_damaged_or_foreign_file_is_not_used() {
    let mut chain = long_chain(3);
    let first = txid(
        &tagged_sha3,
        Block::decode(&chain.0[1].1).unwrap().txs.as_slice()[0].base(),
    );
    chain.add(
        &[],
        &[spend(
            &[(first, 0)],
            &[(7, owner(&path(Sha2_128s, Change, 3)))],
        )],
    );
    let wallet = regtest_wallet(*chain.genesis_id());
    let (_, history, _) = go_on(&chain, GAP, None, &[]);
    let good = history.to_bytes(&wallet);
    assert!(History::from_bytes(&wallet, &good) == Some(history));

    let refused = |wallet: &Wallet, bytes: &[u8]| History::from_bytes(wallet, bytes).is_none();
    let mut bytes = good.clone();
    for at in 0..bytes.len() {
        bytes[at] ^= 1 << (at % 8);
        assert!(refused(&wallet, &bytes), "byte {at}");
        bytes[at] = good[at];
        assert!(refused(&wallet, &good[..at]), "{at} bytes");
    }
    bytes.push(0);
    assert!(refused(&wallet, &bytes));

    let mut others = [wallet.clone(), wallet.clone(), wallet.clone()];
    others[0].seed = Seed::from_bytes(&[5; 32]);
    others[1].genesis_id[31] ^= 1;
    others[2].network = Network::Testnet;
    for other in &others {
        assert!(refused(other, &good));
    }
}

#[test]
fn the_saved_scan_does_not_contain_the_seed() {
    let chain = long_chain(1);
    let mut wallet = regtest_wallet(*chain.genesis_id());
    wallet.seed = Seed::from_bytes(&std::array::from_fn(|i| 0xa0 + i as u8));
    let key = |path: &KeyPath| wallet.key(path).locking_digest();
    let source = chain.source();
    let (_, history) = resume(chain.genesis_id(), GAP, None, key, source, &[]).unwrap();
    let bytes = history.to_bytes(&wallet);
    for part in wallet.seed.as_bytes().windows(4) {
        assert!(!bytes.windows(4).any(|window| window == part));
    }
}
