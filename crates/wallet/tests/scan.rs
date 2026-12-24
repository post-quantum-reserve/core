//! Finding a wallet's coins in small chains made by hand. Nothing checks proof of work or
//! signatures here, because the wallet leaves that to its node.

mod support;

use core_types::codec::{
    block_id, tx_merkle_root, txid, witness_commitment_root, wtxid, BaseTx, Block, BlockHeader,
    Burn, BurnAmount, Coinbase, InputWitness, NBits, OutPoint, SchemeId, Spend, Timestamp,
    Transaction, TxIn, TxOut, Wire, SIGNATURE_BYTES,
};
use core_types::Hash32;
use support::{list, spendable};
use wallet::keys::{Branch, KeyPath};
use wallet::scan::{scan, Coin, ScanError, Unused, GAP};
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
    let waiting = [first, second];
    let found = scan(chain.genesis_id(), GAP, owner, chain.source(), &waiting).unwrap();
    assert_eq!(
        summary(&found.coins),
        [(1, 20, paths[0]), (2, 2, paths[2]), (2, 7, paths[1])]
    );
    assert_eq!((found.height, found.unused.shake_change), (1, 3));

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
