//! The signer: its transactions against the Python reference and a second verifier, and every
//! reason to refuse a request.

mod support;

use core_types::codec::{
    Amount, BaseTx, BoundedVec, Burn, BurnAmount, CodecError, OutPoint, SchemeId, SighashPreimage,
    Spend, SpendDigests, Spendable, Transaction, TxIn, TxOut, Wire, MAX_SUPPLY_ATOMS,
};
use crypto_diff::slh_dsa::{sha2_128s, shake_128s};
use sha3::{Digest, Sha3_256};
use support::{hex, test_wallet, vectors};
use wallet::file::{from_hex, Wallet};
use wallet::keys::{Branch, KeyPath};
use wallet::request::{ChangeClaim, Outcome, Refusal, SigningRequest, Source, MAX_CHANGE_INDEX};
use wallet::tagged_sha3;

const RECEIVE: KeyPath = KeyPath {
    scheme: SchemeId::Shake128s,
    branch: Branch::Receive,
    index: 0,
};
const CHANGE: KeyPath = KeyPath {
    branch: Branch::Change,
    ..RECEIVE
};

/// The reference's request: two inputs, a payment, change and a burn.
fn sample() -> SigningRequest {
    let bytes = from_hex(vectors("request")[0][0]).unwrap();
    let request = SigningRequest::decode(&bytes).unwrap();
    assert_eq!(request.encode(), bytes);
    request
}

fn spendable(atoms: u64, locking_digest: [u8; 32]) -> Spendable {
    Spendable {
        amount: Amount::new(atoms).unwrap(),
        locking_digest,
    }
}

fn list<T, const LO: usize, const HI: usize>(items: Vec<T>) -> BoundedVec<T, LO, HI> {
    BoundedVec::new(items).unwrap()
}

/// A request with one input of the wallet's first key for each amount.
fn request(wallet: &Wallet, amounts: &[u64], outputs: Vec<TxOut>) -> SigningRequest {
    let digest = wallet.key(&RECEIVE).locking_digest();
    let inputs = (0u32..).zip(amounts).map(|(vout, _)| TxIn {
        prevout: OutPoint {
            txid: [0x11; 32],
            vout,
        },
        min_input_age_blocks: 0,
    });
    let sources = amounts.iter().map(|&atoms| Source {
        spent: spendable(atoms, digest),
        path: RECEIVE,
    });
    SigningRequest {
        genesis_id: wallet.genesis_id,
        spend: Spend {
            min_spend_height: 0,
            inputs: list(inputs.collect()),
            outputs: list(outputs),
        },
        sources: list(sources.collect()),
        change: list(vec![]),
    }
}

fn pay(atoms: u64) -> TxOut {
    TxOut::Spendable(spendable(atoms, [0x33; 32]))
}

fn burn(atoms: u64) -> TxOut {
    TxOut::BurnData(Burn {
        amount: BurnAmount::new(atoms).unwrap(),
        payload: list(vec![]),
    })
}

fn refusal(request: &SigningRequest, wallet: &Wallet) -> Option<Refusal> {
    request.review(wallet).err()
}

#[test]
fn the_signed_transaction_matches_the_reference() {
    let transaction = sample()
        .review(&test_wallet())
        .ok()
        .unwrap()
        .sign()
        .unwrap();
    let digest: [u8; 32] = Sha3_256::digest(transaction.encode()).into();
    assert_eq!(digest, hex(vectors("transaction_sha3")[0][0]));
}

/// Checks the witnesses the way a node will: from the transaction and the spent outputs alone.
#[test]
fn a_second_verifier_accepts_every_signature() {
    let wallet = test_wallet();
    let request = sample();
    let transaction = request.review(&wallet).ok().unwrap().sign().unwrap();
    let transaction = Transaction::decode(&transaction.encode()).unwrap();
    let BaseTx::Spend(spend) = transaction.base() else {
        panic!("a spend")
    };
    assert_eq!(spend, &request.spend);

    let spent: Vec<_> = request.sources.as_slice().iter().map(|s| s.spent).collect();
    let digests = SpendDigests::compute(&tagged_sha3, spend, &spent).unwrap();
    for (i, witness) in transaction.witness().as_slice().iter().enumerate() {
        let message = SighashPreimage {
            genesis_id: wallet.genesis_id,
            min_spend_height: 1000,
            digests,
            total_input_atoms: 5_250_000_001,
            fee_atoms: 1_000_000,
            input_index: i as u32,
            scheme: witness.scheme,
        }
        .message(&tagged_sha3);
        let verify = match witness.scheme {
            SchemeId::Sha2_128s => sha2_128s::verify_fips,
            SchemeId::Shake128s => shake_128s::verify_fips,
        };
        let signature = witness.signature.as_slice();
        assert!(verify(&witness.pubkey, &message, &[], signature));
        assert!(!verify(&witness.pubkey, &[0; 32], &[], signature));
    }
}

#[test]
fn the_review_says_what_each_output_does() {
    let reviewed = sample().review(&test_wallet()).ok().unwrap();
    assert_eq!(reviewed.total_input_atoms(), 5_250_000_001);
    assert_eq!(reviewed.fee_atoms(), 1_000_000);
    // 52.50000001 - 22.49000000
    assert_eq!(reviewed.leaving_atoms(), 3_001_000_001);
    let [Outcome::Pays {
        to,
        atoms: 3_000_000_000,
    }, change, burned] = reviewed.outcomes()
    else {
        panic!("a payment and two more outputs")
    };
    assert_eq!(to.locking_digest, [0x33; 32]);
    assert_eq!(
        change,
        &Outcome::Change {
            path: CHANGE,
            atoms: 2_249_000_000
        }
    );
    assert_eq!(
        burned,
        &Outcome::Burns {
            atoms: 1,
            payload: b"hi".to_vec()
        }
    );
}

/// A computer that prepares the request cannot pass its own address off as change.
#[test]
fn a_false_change_claim_is_shown_as_a_payment() {
    let wallet = test_wallet();
    let own = |path: &KeyPath| TxOut::Spendable(spendable(10, wallet.key(path).locking_digest()));
    let next = KeyPath { index: 1, ..CHANGE };
    let [last, too_high] = [9_999, 10_000].map(|index| KeyPath { index, ..CHANGE });
    assert_eq!(last.index, MAX_CHANGE_INDEX);
    let claim = |vout, path| ChangeClaim { vout, path };
    for (output, claims, is_change) in [
        (own(&CHANGE), vec![claim(0, CHANGE)], true),
        // A restore could not find a coin at any index.
        (own(&last), vec![claim(0, last)], true),
        (own(&too_high), vec![claim(0, too_high)], false),
        (own(&CHANGE), vec![], false),
        (own(&CHANGE), vec![claim(0, next)], false),
        // Somebody else's address.
        (pay(10), vec![claim(0, CHANGE)], false),
        // A claim about another output, or about one that does not exist.
        (own(&CHANGE), vec![claim(1, CHANGE)], false),
        // The wallet's receive addresses are known to others, so they are not change.
        (own(&RECEIVE), vec![claim(0, RECEIVE)], false),
        // Only the first claim counts.
        (own(&CHANGE), vec![claim(0, next), claim(0, CHANGE)], false),
    ] {
        let mut request = request(&wallet, &[10], vec![output]);
        request.change = list(claims.clone());
        let reviewed = request.review(&wallet).ok().unwrap();
        let shown = matches!(reviewed.outcomes(), [Outcome::Change { .. }]);
        assert_eq!(shown, is_change, "{claims:?}");
    }
}

#[test]
fn each_false_request_is_refused() {
    let wallet = test_wallet();
    let good = request(&wallet, &[10, 10], vec![pay(20)]);
    assert_eq!(refusal(&good, &wallet), None);

    let mut other_chain = good.clone();
    other_chain.genesis_id[31] ^= 1;
    assert_eq!(refusal(&other_chain, &wallet), Some(Refusal::WrongChain));

    let sources = good.sources.as_slice();
    for wrong in [sources[..1].to_vec(), [sources, sources].concat()] {
        let mut request = good.clone();
        request.sources = list(wrong);
        assert_eq!(refusal(&request, &wallet), Some(Refusal::SourceCount));
    }

    let mut twice = good.clone();
    twice.spend.inputs = list(vec![good.spend.inputs.as_slice()[0]; 2]);
    assert_eq!(refusal(&twice, &wallet), Some(Refusal::DuplicateInput));

    let too_much = request(&wallet, &[10, 10], vec![pay(21)]);
    assert_eq!(
        refusal(&too_much, &wallet),
        Some(Refusal::OutputsExceedInputs)
    );

    let one_burn = request(&wallet, &[10], vec![burn(0), pay(1)]);
    assert_eq!(refusal(&one_burn, &wallet), None);
    let two_burns = request(&wallet, &[10], vec![burn(0), burn(1)]);
    assert_eq!(refusal(&two_burns, &wallet), Some(Refusal::SeveralBurns));
}

#[test]
fn amounts_above_all_coins_are_refused() {
    let wallet = test_wallet();
    let all = MAX_SUPPLY_ATOMS;
    let exact = request(&wallet, &[all - 1, 1], vec![pay(all - 1), pay(1)]);
    assert_eq!(refusal(&exact, &wallet), None);
    for request in [
        request(&wallet, &[all, 1], vec![pay(1)]),
        request(&wallet, &[all], vec![pay(all), pay(1)]),
        request(&wallet, &[all], vec![pay(all), burn(1)]),
    ] {
        assert_eq!(refusal(&request, &wallet), Some(Refusal::AboveSupply));
    }
}

/// The signer derives each key again, so it never signs for an output that the key does not own.
#[test]
fn an_input_of_another_key_is_refused() {
    let wallet = test_wallet();
    let good = request(&wallet, &[10, 10], vec![pay(20)]);
    let [first, second] = good.sources.as_slice() else {
        panic!("two inputs")
    };
    let sha2 = SchemeId::Sha2_128s;
    let digest = [0x33; 32];
    for wrong in [
        Source {
            path: CHANGE,
            ..*second
        },
        Source {
            path: KeyPath {
                index: 1,
                ..RECEIVE
            },
            ..*second
        },
        Source {
            path: KeyPath {
                scheme: sha2,
                ..RECEIVE
            },
            ..*second
        },
        Source {
            spent: spendable(10, digest),
            ..*second
        },
    ] {
        let mut request = good.clone();
        request.sources = list(vec![*first, wrong]);
        assert_eq!(refusal(&request, &wallet), Some(Refusal::NotOurInput(1)));
    }
}

/// A false amount changes the message, so the signature is useless on the chain. The signer shows
/// the fee that follows from the claimed amounts, and it cannot be higher than that.
#[test]
fn a_false_amount_gives_an_invalid_signature() {
    let wallet = test_wallet();
    let message = |atoms| {
        let request = request(&wallet, &[atoms], vec![pay(10)]);
        let spent = [request.sources.as_slice()[0].spent];
        let digests = SpendDigests::compute(&tagged_sha3, &request.spend, &spent).unwrap();
        SighashPreimage {
            genesis_id: wallet.genesis_id,
            min_spend_height: 0,
            digests,
            total_input_atoms: atoms,
            fee_atoms: atoms - 10,
            input_index: 0,
            scheme: SchemeId::Shake128s,
        }
        .message(&tagged_sha3)
    };
    let claimed = request(&wallet, &[11], vec![pay(10)]);
    let signed = claimed.review(&wallet).ok().unwrap().sign().unwrap();
    let witness = &signed.witness().as_slice()[0];
    let accepts = |message: [u8; 32]| {
        shake_128s::verify_fips(&witness.pubkey, &message, &[], witness.signature.as_slice())
    };
    assert!(accepts(message(11)));
    assert!(!accepts(message(1_000_000)));
}

#[test]
fn damaged_requests_do_not_decode() {
    let bytes = sample().encode();
    for end in 0..bytes.len() {
        assert_eq!(
            SigningRequest::decode(&bytes[..end]).err(),
            Some(CodecError::UnexpectedEnd)
        );
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(
        SigningRequest::decode(&longer).err(),
        Some(CodecError::TrailingBytes)
    );
    let mut other_magic = bytes.clone();
    other_magic[7] = b'2';
    assert_eq!(
        SigningRequest::decode(&other_magic).err(),
        Some(CodecError::UnknownTag)
    );
    // Byte 40 is the transaction's kind. A coinbase has no inputs to sign.
    let mut coinbase = bytes;
    coinbase[40] = 0;
    assert!(SigningRequest::decode(&coinbase).is_err());
}
