//! Choosing coins for a payment.

mod support;

use core_types::codec::{
    BaseTx, Burn, BurnAmount, InputWitness, OutPoint, SchemeId, Spend, Transaction, TxOut, Wire,
    SIGNATURE_BYTES,
};
use core_types::weight::{tx_weight, ExtraSigWeight, SchemeId::SlhDsaShake128s, TxMeasure};
use core_types::Hash32;
use support::{list, regtest_wallet, spendable};
use wallet::file::Wallet;
use wallet::keys::{Branch, KeyPath, Network};
use wallet::pay::{pay, Fee, PayError, MIN_OUTPUT, MIN_RATE};
use wallet::request::{ChangeClaim, Outcome, SigningRequest};
use wallet::scan::{Coin, Found, Unused};
use wallet::text::Address;
use SchemeId::{Sha2_128s, Shake128s};

const GENESIS: Hash32 = [5; 32];

/// Amounts in these tests are in this unit, so that none is too small to pass on.
const K: u64 = 10_000;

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

/// Coins of these amounts in [`K`], from the blocks 1, 2 and so on. Their transactions have the same
/// numbers. The locking digests are right if `wallet` is there.
fn found(wallet: Option<&Wallet>, amounts: &[u64]) -> Found {
    let atoms: Vec<_> = amounts.iter().map(|amount| amount * K).collect();
    found_atoms(wallet, &atoms)
}

fn found_atoms(wallet: Option<&Wallet>, amounts: &[u64]) -> Found {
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
        let request = pay(
            &wallet,
            &found,
            &payee,
            60 * K,
            Fee::Atoms(3 * K),
            scheme,
            None,
        )
        .unwrap();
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
                atoms: 60 * K,
            },
            Outcome::Change {
                path: change,
                atoms: 17 * K,
            },
        ];
        if !payment_first {
            outcomes.reverse();
        }
        assert_eq!(reviewed.outcomes(), outcomes);
        assert_eq!(reviewed.fee_atoms(), 3 * K);
    }
}

#[test]
fn the_fewest_and_oldest_coins_are_spent() {
    let wallet = regtest_wallet(GENESIS);
    let mut found = found(None, &[10, 30, 30, 50]);
    let nobody = to([0; 32]);
    let pay = |found: &Found, atoms: u64, fee: u64| {
        let fee = Fee::Atoms(fee * K);
        pay(&wallet, found, &nobody, atoms * K, fee, Sha2_128s, None)
    };
    assert_eq!(spent(&pay(&found, 50, 0).unwrap()), [4]);
    assert_eq!(spent(&pay(&found, 50, 1).unwrap()), [4, 2]);
    // Exactly everything leaves no change.
    let all = pay(&found, 115, 5).unwrap();
    assert_eq!(spent(&all), [4, 2, 3, 1]);
    assert_eq!(amounts(&all), [115 * K]);
    assert!(all.change.as_slice().is_empty());
    let not_enough = |coins| {
        let spendable_atoms = coins * K;
        Err(PayError::NotEnough { spendable_atoms })
    };
    assert_eq!(pay(&found, 115, 6), not_enough(120));
    assert_eq!(pay(&found, 1, u64::MAX / K), not_enough(120));

    // The newest coin was mined, so it waits until block 1,001 or 1,002.
    let coin = &mut found.coins[3];
    (coin.is_coinbase, coin.height) = (true, 281);
    assert_eq!(spent(&pay(&found, 50, 0).unwrap()), [4]);
    found.coins[3].height = 282;
    assert_eq!(spent(&pay(&found, 50, 0).unwrap()), [2, 3]);
    assert_eq!(pay(&found, 71, 0), not_enough(70));
}

#[test]
fn a_payment_instead_of_another_spends_all_of_its_coins() {
    let wallet = regtest_wallet(GENESIS);
    let nobody = to([0; 32]);
    let pay = |found: &Found, atoms: u64, old: Option<&Spend>| {
        let fee = Fee::Atoms(0);
        pay(&wallet, found, &nobody, atoms * K, fee, Sha2_128s, old)
    };
    // The coins 1 and 2 were the only ones, and others came later.
    let old = pay(&found(None, &[10, 30]), 35, None).unwrap();
    assert_eq!(spent(&old), [2, 1]);
    let old = Some(&old.spend);
    let mut now = found(None, &[10, 30, 20, 50]);
    // This one is of the same transaction as coin 1.
    let mut sibling = now.coins[0];
    (sibling.at.vout, sibling.output) = (1, spendable(5 * K, [0; 32]));
    now.coins.push(sibling);
    assert_eq!(spent(&pay(&now, 35, None).unwrap()), [4]);
    for (atoms, coins) in [
        (1, &[2, 1][..]),
        (40, &[2, 1]),
        (41, &[2, 1, 4]),
        (91, &[2, 1, 4, 3]),
    ] {
        assert_eq!(spent(&pay(&now, atoms, old).unwrap()), coins);
    }
    assert_eq!(
        pay(&now, 116, old),
        Err(PayError::NotEnough {
            spendable_atoms: 115 * K
        })
    );

    // One of them is gone, or cannot be spent yet.
    let coin = now.coins.remove(0);
    assert_eq!(pay(&now, 1, old), Err(PayError::CannotReplace));
    let height = now.height + 1;
    now.coins.push(Coin { height, ..coin });
    assert_eq!(pay(&now, 1, old), Err(PayError::CannotReplace));
    now.height = height;
    assert_eq!(spent(&pay(&now, 1, old).unwrap()), [2, 1]);

    // Its coins count for the largest number of coins, also if they are more than needed.
    let many = found(None, &[2; 35]);
    let most = pay(&many, 66, None).unwrap().spend;
    assert_eq!(spent(&pay(&many, 1, Some(&most)).unwrap()).len(), 33);
    let more = |spend: &Spend| {
        let mut inputs = spend.inputs.as_slice().to_vec();
        inputs[0].prevout.txid = [34; 32];
        inputs.push(most.inputs.as_slice()[0]);
        Spend {
            inputs: list(inputs),
            ..spend.clone()
        }
    };
    let too_many = Err(PayError::TooManyCoins {
        payable_atoms: 66 * K,
    });
    assert_eq!(pay(&many, 1, Some(&more(&most))), too_many);
}

#[test]
fn what_cannot_be_paid_is_refused() {
    let wallet = regtest_wallet(GENESIS);
    let one = found(None, &[10]);
    let refusal = |found: &Found, to: &Address, atoms: u64| {
        let request = pay(
            &wallet,
            found,
            to,
            atoms * K,
            Fee::Atoms(0),
            Shake128s,
            None,
        );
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
        Some(PayError::TooManyCoins {
            payable_atoms: 66 * K
        })
    );
    // Joining coins would not help here.
    assert_eq!(
        refusal(&many, &nobody, 69),
        Some(PayError::NotEnough {
            spendable_atoms: 68 * K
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
        &found(None, &[4; 34]),
        &to([0; 32]),
        104 * K,
        LOWEST,
        Sha2_128s,
        None,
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

/// Weight as the rules for blocks count it.
fn weight(spend: &Spend) -> u64 {
    let inputs = spend.inputs.as_slice().len();
    let witness = InputWitness {
        scheme: Shake128s,
        pubkey: [0; 32],
        signature: Box::new([0; SIGNATURE_BYTES]),
    };
    let signed = Transaction::new(BaseTx::Spend(spend.clone()), list(vec![witness; inputs]));
    let measure = TxMeasure {
        wire_bytes: signed.unwrap().encode().len() as u64,
        schemes: vec![SlhDsaShake128s; inputs],
        spendables: spend.outputs.as_slice().len() as u64,
    };
    tx_weight(&ExtraSigWeight::TESTNET_V0, &measure).unwrap()
}

const LOWEST: Fee = Fee::Rate(MIN_RATE);

/// The lowest fee is one atom for each unit of weight, and what is too small to be change is
/// added to it.
#[test]
fn the_lowest_fee_and_the_smallest_change() {
    let wallet = regtest_wallet(GENESIS);
    let nobody = to([0; 32]);
    let pay = |coins: &[u64], atoms, fee| {
        let found = found_atoms(None, coins);
        pay(&wallet, &found, &nobody, atoms, fee, Shake128s, None)
    };
    let paid = |coins: &[u64], atoms, fee| {
        let request = pay(coins, atoms, fee).unwrap();
        let outputs = amounts(&request);
        let held: u64 = spent(&request)
            .iter()
            .map(|&n| coins[usize::from(n) - 1])
            .sum();
        assert_eq!(request.change.as_slice().len(), outputs.len() - 1);
        if fee == LOWEST && outputs.len() == 2 {
            assert_eq!(held - outputs.iter().sum::<u64>(), weight(&request.spend));
        }
        (outputs, held)
    };
    // 8,458 with one output, 8,970 with two, and 7,930 more for each input.
    let change = |coins: &[u64], atoms| paid(coins, atoms, LOWEST);
    let payment = 100_000;
    assert_eq!(
        change(&[200_000], payment),
        (vec![100_000, 91_030], 200_000)
    );
    let two = [60_000, 61_000];
    let left = 121_000 - payment - 16_388;
    assert!(left < MIN_OUTPUT);
    assert_eq!(change(&two, payment), (vec![payment], 121_000));
    // The smallest change, and one atom less.
    assert_eq!(MIN_OUTPUT, 7_930);
    assert_eq!(change(&[116_900], payment), (vec![100_000, 7_930], 116_900));
    assert_eq!(change(&[116_899], payment), (vec![payment], 116_899));
    // The smallest coin that pays, and one atom less.
    assert_eq!(change(&[108_458], payment), (vec![payment], 108_458));
    let low = PayError::NotEnough {
        spendable_atoms: 108_457,
    };
    assert_eq!(pay(&[108_457], payment, LOWEST), Err(low));
    // The coin that would help costs all that it holds.
    let low = PayError::NotEnough {
        spendable_atoms: 108_457 + 7_930,
    };
    assert_eq!(pay(&[108_457, 7_930], payment, LOWEST), Err(low));
    assert_eq!(change(&[108_457, 7_931], payment).1, 116_388);

    // A fee that the user names is kept, but for change that is too small.
    let named = |coin| paid(&[coin], payment, Fee::Atoms(5)).0;
    assert_eq!(named(107_935), [100_000, 7_930]);
    assert_eq!(named(107_934), [payment]);
    // So is a payment of that size.
    assert_eq!(change(&[50_000], 7_930).0, [7_930, 33_100]);
    assert_eq!(pay(&[50_000], 7_929, LOWEST), Err(PayError::TooSmall));
}

/// A payment instead of another pays for both (`docs/mempool.md` §4 rule 1).
#[test]
fn a_replacement_adds_the_old_fee() {
    let wallet = regtest_wallet(GENESIS);
    let found = found_atoms(None, &[200_000, 90_000]);
    let pay = |atoms, fee, old: Option<&Spend>| {
        let request = pay(&wallet, &found, &to([0; 32]), atoms, fee, Shake128s, old);
        request.unwrap().spend
    };
    let fee = |spend: &Spend, held: u64| {
        let outputs = spend.outputs.as_slice().iter();
        let paid = outputs.map(|output| match output {
            TxOut::Spendable(output) => output.amount.get(),
            TxOut::BurnData(burn) => burn.amount.get(),
        });
        held - paid.sum::<u64>()
    };
    let mut old = pay(100_000, Fee::Atoms(1_234), None);
    let new = pay(100_000, LOWEST, Some(&old));
    assert_eq!(fee(&new, 200_000), 1_234 + 8_970);
    let named = pay(100_000, Fee::Atoms(50_000), Some(&old));
    assert_eq!(fee(&named, 200_000), 50_000);
    // It needs the second coin.
    let new = pay(195_000, LOWEST, Some(&old));
    assert_eq!(fee(&new, 290_000), 1_234 + 16_900);
    // A rate above both counts: 8,970 units at 5,000.
    let new = pay(100_000, Fee::Rate(5_000), Some(&old));
    assert_eq!(fee(&new, 200_000), 44_850);
    // An old one at this rate, and a new one with a second coin: 16,900 units must pay it too.
    let good = pay(100_000, Fee::Atoms(44_850), None);
    let new = pay(195_000, LOWEST, Some(&good));
    assert_eq!(fee(&new, 290_000), 84_500);
    // Both spend two coins, so the rate is the same and the lowest fee is added.
    let good = pay(150_000, Fee::Atoms(84_500), None);
    let new = pay(150_000, LOWEST, Some(&good));
    assert_eq!(fee(&new, 290_000), 84_500 + 16_900);
    // The product of this fee and the weight is above 2^64. The new one needs the second coin.
    let found = found_atoms(None, &[1_100_000_000_000_000, 1_000_000_000_000_000]);
    let huge = |atoms, fee, old: Option<&Spend>| {
        let to = to([0; 32]);
        let request = wallet::pay::pay(&wallet, &found, &to, atoms, fee, Shake128s, old);
        request.unwrap().spend
    };
    let good = huge(100_000, Fee::Atoms(1_095_000_000_000_000), None);
    let new = huge(10_000_000_000_000, LOWEST, Some(&good));
    // 1.095 * 10^15 * 16,900 / 8,970, rounded up.
    assert_eq!(fee(&new, 2_100_000_000_000_000), 2_063_043_478_260_870);
    // What the old one burns is no fee.
    let mut outputs = old.outputs.as_slice().to_vec();
    outputs.push(TxOut::BurnData(Burn {
        amount: BurnAmount::new(234).unwrap(),
        payload: list(vec![]),
    }));
    old.outputs = list(outputs);
    let new = pay(100_000, LOWEST, Some(&old));
    assert_eq!(fee(&new, 200_000), 1_000 + 8_970);
}

/// An output that burns, with 5 bytes, weighs 15 units instead of 512. This payment pays 100 for each
/// of its 8,473, so one with 8,970 has to pay that too.
#[test]
fn a_burn_weighs_less_than_a_payment() {
    let wallet = regtest_wallet(GENESIS);
    let found = found_atoms(None, &[2_000_000]);
    let pay = |fee, old: Option<&Spend>| {
        let request = pay(&wallet, &found, &to([0; 32]), 100_000, fee, Shake128s, old);
        request.unwrap()
    };
    let mut old = pay(Fee::Atoms(847_300), None).spend;
    let mut outputs = old.outputs.as_slice().to_vec();
    outputs[1] = TxOut::BurnData(Burn {
        amount: BurnAmount::new(2_000_000 - 100_000 - 847_300).unwrap(),
        payload: list(vec![7; 5]),
    });
    old.outputs = list(outputs);
    let new = pay(LOWEST, Some(&old));
    assert_eq!(2_000_000 - amounts(&new).iter().sum::<u64>(), 897_000);
}

/// A higher rate counts for the whole payment, rounded up.
#[test]
fn a_rate_is_for_1000_units_of_weight() {
    let wallet = regtest_wallet(GENESIS);
    let found = found_atoms(None, &[10_000_000]);
    let fee = |rate| {
        let rate = Fee::Rate(rate);
        let request = pay(
            &wallet,
            &found,
            &to([0; 32]),
            100_000,
            rate,
            Shake128s,
            None,
        );
        10_000_000 - amounts(&request.unwrap()).iter().sum::<u64>()
    };
    // 8,970 units: 22,425 and 8,978.97. No rate goes below the least that nodes pass on.
    assert_eq!(
        [2_500, 1_001, 1_000, 1].map(fee),
        [22_425, 8_979, 8_970, 8_970]
    );
    let too_much = Fee::Rate(u64::MAX);
    let refused = pay(
        &wallet,
        &found,
        &to([0; 32]),
        100_000,
        too_much,
        Shake128s,
        None,
    );
    let spendable_atoms = 10_000_000;
    assert_eq!(refused, Err(PayError::NotEnough { spendable_atoms }));
}
