//! Replays `vectors/spend_vectors.json`, which `lean/consensus-rules/ExportSpendVectors.lean`
//! computes from `SpendSpec.lean`, against `core_types::spend`. The ignored test replays random
//! blocks from the same rules.
//!
//! The rows use the toy hash and toy signature of `SpendVectors.lean`, so they test the rules
//! and never the primitives.

#[allow(dead_code)]
mod support;

use core_types::codec::*;
use core_types::spend::{self, Coins, Env, Failure, SpendError, UtxoEntry};
use core_types::Hash32;
use std::collections::HashMap;
use support::Json;

const SPEND_VECTORS: &str = include_str!("../../../vectors/spend_vectors.json");

type Utxo = HashMap<OutPoint, UtxoEntry>;

/// Every operation after the first `left` ones fails.
struct Set {
    coins: Utxo,
    left: usize,
}

#[derive(Debug, PartialEq, Eq)]
struct ReadError;

impl Set {
    fn count(&mut self) -> Result<(), ReadError> {
        self.left = self.left.checked_sub(1).ok_or(ReadError)?;
        Ok(())
    }
}

impl Coins for Set {
    type Error = ReadError;

    fn take(&mut self, outpoint: &OutPoint) -> Result<Option<UtxoEntry>, ReadError> {
        self.count()?;
        Ok(self.coins.remove(outpoint))
    }

    fn add(&mut self, outpoint: OutPoint, entry: UtxoEntry) -> Result<bool, ReadError> {
        self.count()?;
        Ok(self.coins.insert(outpoint, entry).is_none())
    }
}

/// The coins after the block. Also checks that a failing set of coins never gives a verdict.
fn connect_block<H, V>(
    env: &Env<H, V>,
    height: u64,
    parent: &Utxo,
    txs: &[Transaction],
) -> Result<Utxo, SpendError>
where
    H: Fn(u8, &[u8]) -> Hash32,
    V: Fn(SchemeId, &[u8; 32], &Hash32, &[u8; SIGNATURE_BYTES]) -> bool,
{
    let run = |left| {
        let coins = parent.clone();
        let mut set = Set { coins, left };
        let result = spend::connect_block(env, height, &mut set, txs);
        (result, set)
    };
    let (result, set) = run(usize::MAX);
    for left in 0..usize::MAX - set.left {
        assert_eq!(run(left).0, Err(Failure::Local(ReadError)));
    }
    match result {
        Ok(()) => Ok(set.coins),
        Err(Failure::Invalid(e)) => Err(e),
        Err(Failure::Local(ReadError)) => panic!("the set of coins did not fail"),
    }
}

/// Four 64-bit FNV-style lanes over `tag ‖ data`. Not a cryptographic hash.
fn toy_hash(tag: u8, data: &[u8]) -> Hash32 {
    let mut out = [0; 32];
    for (seed, lane) in (1u64..).zip(out.chunks_exact_mut(8)) {
        let x = std::iter::once(&tag).chain(data).fold(seed, |x, &b| {
            x.wrapping_add(u64::from(b) + 1)
                .wrapping_mul(0x100_0000_01b3)
        });
        lane.copy_from_slice(&x.to_le_bytes());
    }
    out
}

/// The first 32 signature bytes are the toy hash of `0xff ‖ scheme ‖ pubkey ‖ message`.
fn toy_verify(
    scheme: SchemeId,
    pubkey: &[u8; 32],
    message: &Hash32,
    signature: &[u8; SIGNATURE_BYTES],
) -> bool {
    let data = [&[scheme.byte()][..], pubkey, message].concat();
    signature[..32] == toy_hash(0xff, &data)
}

fn int<T: std::str::FromStr<Err: std::fmt::Debug>>(j: &Json) -> T {
    j.str().parse().unwrap()
}

fn utxo(j: &Json) -> Utxo {
    let entries = j.arr().iter().map(|e| {
        let prevout = OutPoint {
            txid: e.get("txid").hash(),
            vout: int(e.get("vout")),
        };
        let entry = UtxoEntry {
            output: Spendable {
                amount: Amount::new(int(e.get("amount"))).unwrap(),
                locking_digest: e.get("locking_digest").hash(),
            },
            create_height: int(e.get("create_height")),
            is_coinbase: e.get("coinbase").bool(),
        };
        (prevout, entry)
    });
    let set: Utxo = entries.collect();
    assert_eq!(set.len(), j.arr().len(), "an OutPoint is listed twice");
    set
}

fn witness(j: &Json) -> InputWitness {
    let mut signature = Box::new([0; SIGNATURE_BYTES]);
    signature[..32].copy_from_slice(&j.get("signature_head").hash());
    InputWitness {
        scheme: SchemeId::decode(&[int(j.get("scheme_id"))]).unwrap(),
        pubkey: j.get("pubkey").hash(),
        signature,
    }
}

fn transaction(j: &Json) -> Transaction {
    let base = BaseTx::decode(&j.get("base_tx").bytes()).unwrap();
    let witness = j.get("witness").arr().iter().map(witness).collect();
    Transaction::new(base, BoundedVec::new(witness).unwrap()).unwrap()
}

/// The rule each invalid row breaks, judged from its name and not from the code.
fn reason(name: &str) -> SpendError {
    use SpendError::*;
    match name {
        "claim one atom too many"
        | "claim above subsidy without spends"
        | "claim one atom above two fees" => CoinbaseAboveLimit,
        "coinbase height too low" | "coinbase height too high" => CoinbaseHeightMismatch,
        "height zero" => GenesisHeight,
        "no transactions" | "no coinbase" | "coinbase after a spend" => MissingCoinbase,
        "two coinbases" | "coinbase after a valid spend" | "coinbase before a valid spend" => {
            ExtraCoinbase
        }
        "same input twice in one spend"
        | "same input in two spends"
        | "output of the same block in two spends"
        | "output of the same block twice in one spend" => DuplicateInput,
        "missing input"
        | "input 0 missing"
        | "input 1 missing"
        | "spend it before it is created" => MissingInput,
        "spend the coinbase of the same block" | "spend the burn in output 0" => MissingInput,
        "outputs exceed inputs by one"
        | "burn one atom too many"
        | "first of two spends pays more than its input"
        | "second spend pays more than its input"
        | "output of the same block pays more than it holds" => OutputsExceedInputs,
        "two burns and a payment"
        | "two burns of zero atoms"
        | "first of two spends with two burns"
        | "second spend with two burns"
        | "output of the same block into two burns" => TooManyBurns,
        "inputs above the supply cap" | "outputs above the supply cap" => SupplyCapExceeded,
        "min_spend_height one above"
        | "min_spend_height u64 max"
        | "first of two spends below its min_spend_height"
        | "second spend below its min_spend_height"
        | "output of the same block below min_spend_height" => AbsoluteLock,
        "spend it with a one-block relative lock"
        | "min_input_age_blocks one above"
        | "min_input_age_blocks one above at u64 max"
        | "coinbase output with an unmet relative lock"
        | "min_input_age_blocks u32 max"
        | "output from a later height"
        | "relative lock of input 0 unmet"
        | "relative lock of input 1 unmet"
        | "first of two spends with an unmet relative lock"
        | "second spend with an unmet relative lock" => RelativeLock,
        "coinbase output at 719 blocks"
        | "immature coinbase output at u64 max"
        | "immature coinbase output at input 0"
        | "immature coinbase output at input 1"
        | "first of two spends of an immature coinbase output"
        | "second spend of an immature coinbase output" => ImmatureCoinbase,
        "negative vector: valid signature by another key"
        | "negative vector: scheme 0x02 over a 0x01 commitment"
        | "input 0 of two signed by another key"
        | "input 1 of two signed by another key"
        | "first of two spends signed by another key"
        | "second spend signed by another key"
        | "output of the same block signed by another key" => KeyMismatch,
        "signature for another input index"
        | "signature for other outputs"
        | "signature for another input amount"
        | "input 1 with the signature for input 0"
        | "first of two spends with a signature for other outputs"
        | "second spend with a signature for other outputs"
        | "output of the same block with a signature for other outputs" => InvalidSignature,
        other => panic!("no reason for the invalid row {other}"),
    }
}

#[test]
fn spend_blocks_match_lean() {
    let vectors = Json::parse(SPEND_VECTORS);
    assert_eq!(toy_hash(b'a', b"bc"), vectors.get("toy_hash_abc").hash());
    assert_eq!(
        core_types::emission::subsidy_at_height(1000),
        int::<u64>(vectors.get("subsidy_at_1000"))
    );
    let env = Env {
        hash: toy_hash,
        verify: toy_verify,
        genesis_id: vectors.get("genesis_id").hash(),
    };
    let parent = utxo(vectors.get("spend_utxo"));

    let rows = vectors.get("spend_blocks").arr();
    assert_eq!(rows.len(), 91);
    for row in rows {
        let name = row.get("name").str();
        let txs: Vec<_> = row.get("txs").arr().iter().map(transaction).collect();
        let want = if row.get("valid").bool() {
            Ok(utxo(row.get("next")))
        } else {
            Err(reason(name))
        };
        let got = connect_block(&env, int(row.get("height")), &parent, &txs);
        assert_eq!(got, want, "{name}");

        // §4.2: a block is invalid if an `OutPoint` it creates is still unspent.
        for (created, entry) in want
            .iter()
            .flatten()
            .filter(|(k, _)| !parent.contains_key(k))
        {
            let mut occupied = parent.clone();
            occupied.insert(*created, *entry);
            let got = connect_block(&env, int(row.get("height")), &occupied, &txs);
            assert_eq!(got, Err(SpendError::OutPointExists), "{name}");
        }
    }
}

/// Every hash is the same, and every signature is valid.
#[allow(clippy::type_complexity)]
fn colliding() -> Env<
    impl Fn(u8, &[u8]) -> Hash32,
    impl Fn(SchemeId, &[u8; 32], &Hash32, &[u8; SIGNATURE_BYTES]) -> bool,
> {
    Env {
        hash: |_: u8, _: &[u8]| [0; 32],
        verify: |_: SchemeId, _: &[u8; 32], _: &Hash32, _: &[u8; SIGNATURE_BYTES]| true,
        genesis_id: [0; 32],
    }
}

/// A coin from block 900, a coinbase for block 1000 and a transaction that burns the coin, all
/// valid with [`colliding`].
fn coin_coinbase_spend() -> (Utxo, Transaction, Transaction) {
    let output = |atoms| Spendable {
        amount: Amount::new(atoms).unwrap(),
        locking_digest: [0; 32],
    };
    let prevout = OutPoint {
        txid: [0; 32],
        vout: 0,
    };
    let entry = UtxoEntry {
        output: output(5),
        create_height: 900,
        is_coinbase: false,
    };
    let parent = Utxo::from([(prevout, entry)]);

    let outputs = BoundedVec::new(vec![TxOut::Spendable(output(1))]).unwrap();
    let coinbase = Coinbase::new(1000, BoundedVec::new(vec![]).unwrap(), outputs).unwrap();
    let coinbase =
        Transaction::new(BaseTx::Coinbase(coinbase), BoundedVec::new(vec![]).unwrap()).unwrap();
    let burn = Burn {
        amount: BurnAmount::new(5).unwrap(),
        payload: BoundedVec::new(vec![]).unwrap(),
    };
    let input = TxIn {
        prevout,
        min_input_age_blocks: 0,
    };
    let spend = Spend {
        min_spend_height: 0,
        inputs: BoundedVec::new(vec![input]).unwrap(),
        outputs: BoundedVec::new(vec![TxOut::BurnData(burn)]).unwrap(),
    };
    let witness = InputWitness {
        scheme: SchemeId::Sha2_128s,
        pubkey: [0; 32],
        signature: Box::new([0; SIGNATURE_BYTES]),
    };
    let witness = BoundedVec::new(vec![witness]).unwrap();
    let spend = Transaction::new(BaseTx::Spend(spend), witness).unwrap();
    (parent, coinbase, spend)
}

/// Lean `coinbase_checked_last`: with a hash that always collides, a coinbase may create the
/// `OutPoint` that a spend of the same block consumed, but not one that is still unspent.
#[test]
fn coinbase_outputs_are_checked_last() {
    let (parent, coinbase, spend) = coin_coinbase_spend();
    let alone = connect_block(&colliding(), 1000, &parent, std::slice::from_ref(&coinbase));
    assert_eq!(alone, Err(SpendError::OutPointExists));
    assert!(connect_block(&colliding(), 1000, &parent, &[coinbase, spend]).is_ok());
}

/// What `connect_block` never asks: a coinbase on its own, and a coin from a later block.
#[test]
fn one_transaction() {
    let (coins, coinbase, spend) = coin_coinbase_spend();
    let run = |height, tx| {
        let coins = coins.clone();
        let mut set = Set { coins, left: 9 };
        spend::apply_spend(&colliding(), height, &mut set, tx)
    };
    let invalid = |e| Err(Failure::Invalid(e));
    assert_eq!(run(900, &spend), Ok(0));
    assert_eq!(run(899, &spend), invalid(SpendError::RelativeLock));
    assert_eq!(run(900, &coinbase), invalid(SpendError::ExtraCoinbase));
}

/// Hex parts joined by dots, where `<hex>*<n>` repeats a part `n` times.
fn hex(text: &str) -> Vec<u8> {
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

/// The items of a list of the Lean file, where `-` is an empty one.
fn items(text: &str) -> impl Iterator<Item = Vec<u8>> + '_ {
    text.split(',').filter(|item| *item != "-").map(hex)
}

/// Coins as `coinBytes` of the Lean file writes them.
fn random_coins(text: &str) -> Utxo {
    let mut set = Utxo::new();
    for item in items(text) {
        let number = |from: usize| u64::from_le_bytes(item[from..from + 8].try_into().unwrap());
        let prevout = OutPoint::decode(&item[..36]).unwrap();
        let entry = UtxoEntry {
            output: Spendable::decode(&item[36..76]).unwrap(),
            create_height: number(76),
            is_coinbase: item[84] == 1,
        };
        assert_eq!(item.len(), 85);
        assert_eq!(
            set.insert(prevout, entry),
            None,
            "an OutPoint is listed twice"
        );
    }
    set
}

/// `weakHash` of the Lean file, which has four values.
fn weak_hash(tag: u8, data: &[u8]) -> Hash32 {
    [toy_hash(tag, data)[4] & 3; 32]
}

/// Checks one line of `random-blocks spend` and returns the error of an invalid block.
fn check_random_block(line: &str) -> Option<SpendError> {
    let fields: Vec<_> = line.split(' ').collect();
    let ["spend", _, hash, height, verdict, coins, txs, next] = fields[..] else {
        panic!("not a line of random-blocks");
    };
    let env = Env {
        hash: if hash == "weak" { weak_hash } else { toy_hash },
        verify: toy_verify,
        genesis_id: [0x99; 32],
    };
    let txs: Vec<_> = items(txs)
        .map(|tx| Transaction::decode(&tx).unwrap())
        .collect();
    let height = height.parse().unwrap();
    let got = connect_block(&env, height, &random_coins(coins), &txs);
    assert_eq!(got.is_ok(), verdict == "valid", "Rust says {got:?}");
    if let Ok(coins) = &got {
        assert_eq!(*coins, random_coins(next), "the coins after the block");
    }
    got.err()
}

/// Replays blocks of `lean/consensus-rules/RandomBlocks.lean` (#618).
#[test]
#[ignore = "needs blocks from Lean: scripts/random_blocks.sh"]
fn random_blocks_match_lean() {
    let path = std::env::var("RANDOM_SPENDS").expect("RANDOM_SPENDS names the file to replay");
    let text = std::fs::read_to_string(path).unwrap();
    let (seed, blocks) = text.split_once('\n').unwrap();
    assert!(seed.starts_with("seed "), "{seed}");
    let mut seen: HashMap<String, usize> = HashMap::new();
    for (line, block) in (2..).zip(blocks.lines()) {
        let answer = std::panic::catch_unwind(|| check_random_block(block));
        let answer = answer.unwrap_or_else(|_| {
            panic!("Lean and Rust differ: {seed}, line {line}:\n{block}");
        });
        *seen.entry(format!("{answer:?}")).or_default() += 1;
    }
    println!("{seed}: {seen:?}");
    // A generator that stopped breaking one of the rules would prove nothing about it. The only
    // error left out cannot happen: a decoded spend has one witness for each input.
    use SpendError::*;
    for error in [
        MissingCoinbase,
        ExtraCoinbase,
        GenesisHeight,
        CoinbaseHeightMismatch,
        CoinbaseAboveLimit,
        DuplicateInput,
        MissingInput,
        TooManyBurns,
        SupplyCapExceeded,
        OutputsExceedInputs,
        AbsoluteLock,
        RelativeLock,
        ImmatureCoinbase,
        KeyMismatch,
        InvalidSignature,
        OutPointExists,
    ] {
        assert!(
            seen.contains_key(&format!("{:?}", Some(error))),
            "no block breaks {error:?}"
        );
    }
    assert!(
        seen["None"] * 5 > blocks.lines().count(),
        "too few valid blocks"
    );
}
