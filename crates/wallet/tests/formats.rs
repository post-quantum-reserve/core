//! Keys, addresses and recovery texts against the Python reference, and what the reader refuses.

mod support;

use bech32::{Bech32, Bech32m, Hrp};
use support::{hex, network, path, vectors};
use wallet::keys::{Network, Seed};
use wallet::text::{atoms_from_text, coins_text, seed_from_text, seed_to_text, Address, TextError};

#[test]
fn keys_and_addresses_match_the_reference() {
    let keys = vectors("key");
    assert_eq!(keys.len(), 7);
    for fields in keys {
        let [net, seed, key_path, seeds, public, address] = fields[..] else {
            panic!("a key line has six fields")
        };
        let (net, key_path) = (network(net), path(key_path));
        let key = Seed::from_bytes(&hex(seed)).key(net, &key_path);
        assert_eq!(key.scheme(), key_path.scheme);
        assert_eq!(key.public(), hex(public));
        assert_eq!(public[..32], seeds[64..], "PK.seed is the last part");

        let expected = Address {
            network: net,
            locking_digest: key.locking_digest(),
        };
        assert_eq!(expected.to_string(), address);
        assert_eq!(address.parse(), Ok(expected));
        // QR codes hold upper case in less space.
        assert_eq!(address.to_uppercase().parse(), Ok(expected));
    }
}

#[test]
fn recovery_texts_match_the_reference() {
    let seeds = vectors("seed");
    assert_eq!(seeds.len(), 4);
    for fields in seeds {
        let [net, seed, text] = fields[..] else {
            panic!("a seed line has three fields")
        };
        let bytes = hex(seed);
        let written = seed_to_text(network(net), &Seed::from_bytes(&bytes)).unwrap();
        assert_eq!(*written, text);
        let (read_network, read_seed) = seed_from_text(text).ok().unwrap();
        assert_eq!((read_network, read_seed.as_bytes()), (network(net), &bytes));
    }
}

/// Each byte comes from the system's random numbers. Sixteen of them are equal by chance once in
/// 2^120 runs.
#[test]
fn every_byte_of_a_new_seed_is_random() {
    let seeds: Vec<_> = (0..16).map(|_| Seed::random().unwrap()).collect();
    for at in 0..32 {
        let first = seeds[0].as_bytes()[at];
        assert!(
            seeds.iter().any(|seed| seed.as_bytes()[at] != first),
            "{at}"
        );
    }
}

fn sample() -> &'static str {
    vectors("key")[0][5]
}

#[test]
fn every_single_wrong_character_is_found() {
    let text = sample();
    for at in 0..text.len() {
        for c in (b' '..=b'~').map(char::from) {
            if c == char::from(text.as_bytes()[at]) {
                continue;
            }
            let wrong = format!("{}{c}{}", &text[..at], &text[at + 1..]);
            assert!(wrong.parse::<Address>().is_err(), "{wrong}");
        }
    }
}

#[test]
fn swapped_missing_and_added_characters_are_found() {
    let text = sample();
    let bytes = text.as_bytes();
    for at in 1..text.len() {
        if bytes[at] != bytes[at - 1] {
            let mut swapped = bytes.to_vec();
            swapped.swap(at - 1, at);
            let swapped = String::from_utf8(swapped).unwrap();
            assert!(swapped.parse::<Address>().is_err(), "{swapped}");
        }
        assert!(text[..at].parse::<Address>().is_err());
        assert!(text[at..].parse::<Address>().is_err());
    }
    for wrong in [
        "",
        "1",
        " ",
        &format!("{text}q"),
        &format!(" {text}"),
        &format!("{text}\n"),
    ] {
        assert_eq!(
            wrong.parse::<Address>(),
            Err(TextError::Damaged),
            "{wrong:?}"
        );
    }
}

/// A text with a correct checksum over any prefix and payload.
fn checksummed(prefix: &str, payload: &[u8]) -> String {
    bech32::encode::<Bech32m>(Hrp::parse(prefix).unwrap(), payload).unwrap()
}

#[test]
fn a_correct_checksum_is_not_enough() {
    let good = [0u8; 33];
    let mut version_one = good;
    version_one[0] = 1;
    for (text, error) in [
        (checksummed("pqr", &good), TextError::UnknownPrefix),
        (checksummed("tpqrseed", &good), TextError::UnknownPrefix),
        (checksummed("tpqr", &version_one), TextError::UnknownVersion),
        (checksummed("tpqr", &[]), TextError::WrongLength),
        (checksummed("tpqr", &good[..32]), TextError::WrongLength),
        (checksummed("tpqr", &[0; 34]), TextError::WrongLength),
        // The older checksum of BIP-173.
        (
            bech32::encode::<Bech32>(Hrp::parse("tpqr").unwrap(), &good).unwrap(),
            TextError::Damaged,
        ),
    ] {
        assert_eq!(text.parse::<Address>(), Err(error), "{text}");
    }
    assert!(checksummed("tpqr", &good).parse::<Address>().is_ok());

    // An address is no recovery text, and upper and lower case do not mix.
    assert!(matches!(
        seed_from_text(sample()),
        Err(TextError::UnknownPrefix)
    ));
    let mixed = sample().replacen("tpqr", "TPQR", 1);
    assert_eq!(mixed.parse::<Address>(), Err(TextError::Damaged));
}

/// 33 bytes fill 52 characters and 4 bits of another one. Its last bit must be 0, or one address
/// would have two texts.
#[test]
fn the_spare_bit_must_be_zero() {
    use bech32::primitives::iter::{ByteIterExt, Fe32IterExt};
    use bech32::Fe32;
    let hrp = Hrp::parse("tpqr").unwrap();
    let mut values: Vec<Fe32> = [0u8; 33].into_iter().bytes_to_fes().collect();
    assert_eq!(values.len(), 53);
    let text = |values: &[Fe32]| -> String {
        let checked = values.iter().copied().with_checksum::<Bech32m>(&hrp);
        checked.chars().collect()
    };
    assert!(text(&values).parse::<Address>().is_ok());
    values[52] = Fe32::try_from(1u8).unwrap();
    assert_eq!(text(&values).parse::<Address>(), Err(TextError::Damaged));
}

#[test]
fn an_address_of_another_network_is_refused() {
    let testnet = sample();
    assert!(Address::parse_for(Network::Testnet, testnet).is_ok());
    assert_eq!(
        Address::parse_for(Network::Regtest, testnet),
        Err(TextError::WrongNetwork)
    );
}

#[test]
fn amounts_have_one_reading() {
    for (text, atoms) in [
        ("1", 100_000_000),
        ("0.00000001", 1),
        ("0.5", 50_000_000),
        ("010.10", 1_010_000_000),
        ("21000000", 2_100_000_000_000_000),
        ("0", 0),
        ("184467440737.09551615", u64::MAX),
    ] {
        assert_eq!(atoms_from_text(text), Some(atoms), "{text}");
    }
    for text in [
        "",
        ".",
        "1.",
        ".5",
        "1,5",
        "1.5.0",
        "1 000",
        " 1",
        "+1",
        "-1",
        "1e3",
        "1_0",
        "٣",
        "0.000000001",
        "184467440737.09551616",
        "18446744073709551616",
        "200000000000",
    ] {
        assert_eq!(atoms_from_text(text), None, "{text}");
    }
    assert_eq!(coins_text(1_050_000_007), "10.50000007 CTN");
    assert_eq!(coins_text(99), "0.00000099 CTN");
}
