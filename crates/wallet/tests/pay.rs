//! Choosing coins for a payment.

mod support;

use core_types::codec::{
    BaseTx, InputWitness, OutPoint, SchemeId, Spend, Transaction, TxOut, Wire, SIGNATURE_BYTES,
};
use core_types::Hash32;
use support::{list, regtest_wallet, spendable};
use wallet::file::Wallet;
use wallet::keys::{Branch, KeyPath, Network};
use wallet::pay::{pay, PayError};
use wallet::request::{ChangeClaim, Outcome, SigningRequest};
use wallet::scan::{Coin, Found, Unused};
use wallet::text::Address;
use SchemeId::{Sha2_128s, Shake128s};

const GENESIS: Hash32 = [5; 32];

fn to(locking_digest: Hash32) -> Address {
    Address {
        network: Network::Regtest,
        locking_digest,
    }
}

fn receive(index: u32) -> KeyPath {
    KeyPath {
        scheme: Shake128s,
        branch: Branch::Receive,
        index,
    }
}

/// Coins of these amounts, from the blocks 1, 2 and so on. Their transactions have the same
/// numbers. The locking digests are right if `wallet` is there.
fn found(wallet: Option<&Wallet>, amounts: &[u64]) -> Found {
    let coin = |(number, &atoms): (u8, &u64)| {
        let path = receive(number.into());
        let owner = wallet.map_or([0; 32], |wallet| wallet.key(&path).locking_digest());
        Coin {
            at: OutPoint {
                txid: [number; 32],
                vout: 0,
            },
            output: spendable(atoms, owner),
            path,
            height: number.into(),
            is_coinbase: false,
        }
    };
    Found {
        coins: (1..).zip(amounts).map(coin).collect(),
        height: 1000,
        unused: Unused {
            shake_change: 8,
            sha2_change: 3,
            ..Unused::default()
        },
    }
}

/// The numbers of the coins that the request spends.
fn spent(request: &SigningRequest) -> Vec<u8> {
    let inputs = request.spend.inputs.as_slice().iter();
    inputs.map(|input| input.prevout.txid[0]).collect()
}

fn amounts(request: &SigningRequest) -> Vec<u64> {
    let outputs = request.spend.outputs.as_slice().iter();
    outputs
        .map(|output| match output {
            TxOut::Spendable(output) => output.amount.get(),
            TxOut::BurnData(_) => panic!("a burn"),
        })
        .collect()
}

#[test]
fn a_payment_and_its_change() {
    let wallet = regtest_wallet(GENESIS);
    let found = found(Some(&wallet), &[10, 50, 30]);
    let change = |scheme, index| KeyPath {
        scheme,
        branch: Branch::Change,
        index,
    };
    // The outputs are sorted by their locking digests, so the change is once last and once first.
    for (payee, scheme, change, payment_first) in [
        (to([0; 32]), Shake128s, change(Shake128s, 8), true),
        (to([0xff; 32]), Sha2_128s, change(Sha2_128s, 3), false),
    ] {
        let request = pay(&wallet, &found, &payee, 60, 3, scheme).unwrap();
        assert_eq!(spent(&request), [2, 3]);
        assert_eq!(request.spend.min_spend_height, 1001);
        let mut inputs = request.spend.inputs.as_slice().iter();
        assert!(inputs.all(|input| input.min_input_age_blocks == 0));
        let vout = u32::from(payment_first);
        let claim = ChangeClaim { vout, path: change };
        assert_eq!(request.change.as_slice(), [claim]);
        let reviewed = request.review(&wallet).unwrap();
        let mut outcomes = [
            Outcome::Pays {
                to: payee,
                atoms: 60,
            },
            Outcome::Change {
                path: change,
                atoms: 17,
            },
        ];
        if !payment_first {
            outcomes.reverse();
        }
        assert_eq!(reviewed.outcomes(), outcomes);
        assert_eq!(reviewed.fee_atoms(), 3);
    }
}

#[test]
fn the_fewest_and_oldest_coins_are_spent() {
    let wallet = regtest_wallet(GENESIS);
    let mut found = found(None, &[10, 30, 30, 50]);
    let pay = |found: &Found, atoms, fee| pay(&wallet, found, &to([0; 32]), atoms, fee, Sha2_128s);
    assert_eq!(spent(&pay(&found, 50, 0).unwrap()), [4]);
    assert_eq!(spent(&pay(&found, 50, 1).unwrap()), [4, 2]);
    // Exactly everything leaves no change.
    let all = pay(&found, 115, 5).unwrap();
    assert_eq!(spent(&all), [4, 2, 3, 1]);
    assert_eq!(amounts(&all), [115]);
    assert!(all.change.as_slice().is_empty());
    let not_enough = |spendable_atoms| Err(PayError::NotEnough { spendable_atoms });
    assert_eq!(pay(&found, 115, 6), not_enough(120));
    assert_eq!(pay(&found, 1, u64::MAX), Err(PayError::BadAmount));

    // The newest coin was mined, so it waits until block 1,001 or 1,002.
    let coin = &mut found.coins[3];
    (coin.is_coinbase, coin.height) = (true, 281);
    assert_eq!(spent(&pay(&found, 50, 0).unwrap()), [4]);
    found.coins[3].height = 282;
    assert_eq!(spent(&pay(&found, 50, 0).unwrap()), [2, 3]);
    assert_eq!(pay(&found, 71, 0), not_enough(70));
}

#[test]
fn what_cannot_be_paid_is_refused() {
    let wallet = regtest_wallet(GENESIS);
    let one = found(None, &[10]);
    let refusal = |found: &Found, to: &Address, atoms| {
        let request = pay(&wallet, found, to, atoms, 0, Shake128s);
        request.err()
    };
    let testnet = Address {
        network: Network::Testnet,
        ..to([0; 32])
    };
    let nobody = to([0; 32]);
    assert_eq!(refusal(&one, &testnet, 1), Some(PayError::WrongNetwork));
    assert_eq!(refusal(&one, &nobody, 0), Some(PayError::BadAmount));
    assert_eq!(
        refusal(&found(None, &[]), &nobody, 1),
        Some(PayError::NotEnough { spendable_atoms: 0 })
    );

    let many = found(None, &[2; 34]);
    assert_eq!(refusal(&many, &nobody, 66), None);
    assert_eq!(
        refusal(&many, &nobody, 67),
        Some(PayError::TooManyCoins { payable_atoms: 66 })
    );
    // Joining coins would not help here.
    assert_eq!(
        refusal(&many, &nobody, 69),
        Some(PayError::NotEnough {
            spendable_atoms: 68
        })
    );

    let mut used = found(None, &[10]);
    used.unused.shake_change = 9_999;
    assert_eq!(refusal(&used, &nobody, 1), None);
    used.unused.shake_change = 10_000;
    assert_eq!(refusal(&used, &nobody, 1), Some(PayError::NoChangeKey));
    // Without change it does not matter.
    assert_eq!(refusal(&used, &nobody, 10), None);
}

/// `docs/p2p-wire.md` OPEN-6: nodes pass on transactions of up to 262,144 bytes.
#[test]
fn the_largest_payment_can_be_relayed() {
    let wallet = regtest_wallet(GENESIS);
    let request = pay(
        &wallet,
        &found(None, &[2; 34]),
        &to([0; 32]),
        65,
        0,
        Sha2_128s,
    );
    let spend = request.unwrap().spend;
    assert_eq!(spend.outputs.as_slice().len(), 2);
    let signed = |spend: Spend| {
        let witness = InputWitness {
            scheme: Sha2_128s,
            pubkey: [0; 32],
            signature: Box::new([0; SIGNATURE_BYTES]),
        };
        let witness = list(vec![witness; spend.inputs.as_slice().len()]);
        let signed = Transaction::new(BaseTx::Spend(spend), witness).unwrap();
        signed.encode().len()
    };
    assert_eq!(signed(spend.clone()), 261_788);
    // One more input would be too much.
    let mut inputs = spend.inputs.as_slice().to_vec();
    inputs.push(inputs[0]);
    let more = Spend {
        inputs: list(inputs),
        ..spend
    };
    assert!(signed(more) > 262_144);
}
