//! Bech32 and Bech32m against every BIP 173 and BIP 350 test vector, and
//! Base58Check against published addresses.

mod support;

use aegis_check::address::*;
use support::hex;

/// BIP 173 valid Bech32 strings, then BIP 350 valid Bech32m strings.
const VALID: &[(&str, Variant)] = &[
    ("A12UEL5L", Variant::Bech32),
    ("a12uel5l", Variant::Bech32),
    ("an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs", Variant::Bech32),
    ("abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw", Variant::Bech32),
    ("11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j", Variant::Bech32),
    ("split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w", Variant::Bech32),
    ("?1ezyfcl", Variant::Bech32),
    ("A1LQFN3A", Variant::Bech32m),
    ("a1lqfn3a", Variant::Bech32m),
    ("an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6", Variant::Bech32m),
    ("abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx", Variant::Bech32m),
    ("11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8", Variant::Bech32m),
    ("split1checkupstagehandshakeupstreamerranterredcaperredlc445v", Variant::Bech32m),
    ("?1v759aa", Variant::Bech32m),
];

/// BIP 173 and BIP 350 invalid strings (each is invalid in both variants).
const INVALID: &[&str] = &[
    "\x201nwldj5",
    "\x7f1axkwrx",
    "\u{80}1eym55h",
    "an84characterslonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1569pvx",
    "pzry9x0s0muk",
    "1pzry9x0s0muk",
    "x1b4n0q5v",
    "li1dgmt3",
    "de1lg7wt\u{ff}",
    "A1G7SGD8",
    "10a06t8",
    "1qzzfhee",
    "\x201xj0phk",
    "\x7f1g6xzxy",
    "\u{80}1vctc34",
    "an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4",
    "qyrz8wqd2c9m",
    "1qyrz8wqd2c9m",
    "y1b0jsk6g",
    "lt1igcx5c0",
    "in1muywd",
    "mm1crxm3i",
    "au1s5cgom",
    "M1VUXWEZ",
    "16plkw9",
    "1p2gdwpf",
];

/// BIP 350's valid segwit addresses (which supersede BIP 173's for v1+).
const SEGWIT_VALID: &[(&str, &str)] = &[
    (
        "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        "0014751e76e8199196d454941c45d1b3a323f1433bd6",
    ),
    (
        "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7",
        "00201863143c14c5166804bd19203356da136c985678cd4d27a1b8c6329604903262",
    ),
    (
        "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y",
        "5128751e76e8199196d454941c45d1b3a323f1433bd6751e76e8199196d454941c45d1b3a323f1433bd6",
    ),
    ("BC1SW50QGDZ25J", "6002751e"),
    (
        "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
        "5210751e76e8199196d454941c45d1b3a323",
    ),
    (
        "tb1qqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesrxh6hy",
        "0020000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
    ),
    (
        "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
        "5120000000c4a5cad46221b2a187905e5266362b99d5e91c6ce24d165dab93e86433",
    ),
    (
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
        "512079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    ),
];

/// BIP 173 and BIP 350 invalid segwit addresses.
const SEGWIT_INVALID: &[&str] = &[
    "tc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty",
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",
    "BC13W508D6QEJXTDG4Y5R3ZARVARY0C5XW7KN40WF2",
    "bc1rw5uspcuh",
    "bc10w508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kw5rljs90",
    "BC1QR508D6QEJXTDG4Y5R3ZARVARYV98GJ9P",
    "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7",
    "bc1zw508d6qejxtdg4y5r3zarvaryvqyzf3du",
    "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3pjxtptv",
    "bc1gmk9yu",
    // BIP 173's v1+ vectors use Bech32, which BIP 350 makes invalid.
    "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx",
    "BC1SW50QA3JX3S",
    "bc1zw508d6qejxtdg4y5r3zarvaryvg6kdaj",
    "tc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq5zuyut",
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqh2y7hd",
    "tb1z0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqglt7rf",
    "BC1S0XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ54WELL",
    "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",
    "tb1q0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq24jc47",
    "bc1p38j9r5y49hruaue7wxjce0updqjuyyx0kh56v8s25huc6995vvpql3jow4",
    "BC130XLXVLHEMJA6C4DQV22UAPCTQUPFHLXM9H8Z3K2E72Q4K9HCZ7VQ7ZWS8R",
    "bc1pw5dgrnzv",
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v8n0nx0muaewav253zgeav",
    "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vq47Zagq",
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7v07qwwzcrf",
    "tb1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vpggkg4j",
    "bc1gmk9yu",
];

#[test]
fn bech32_valid_strings_round_trip() {
    for (s, variant) in VALID {
        let (hrp, data, v) = bech32_decode(s).unwrap_or_else(|| panic!("{s} should decode"));
        assert_eq!(v, *variant, "{s}");
        assert_eq!(
            bech32_encode(&hrp, &data, v).unwrap(),
            s.to_ascii_lowercase(),
            "{s}"
        );
        // Flipping a data character breaks the checksum.
        let mut b = s.as_bytes().to_vec();
        let last = b.len() - 1;
        b[last] = if b[last].eq_ignore_ascii_case(&b'q') {
            b'p'
        } else {
            b'q'
        };
        let flipped = String::from_utf8(b).unwrap();
        let flipped = if s.chars().any(|c| c.is_ascii_uppercase()) {
            flipped.to_ascii_uppercase()
        } else {
            flipped
        };
        assert!(bech32_decode(&flipped).is_none(), "{flipped}");
    }
}

#[test]
fn bech32_encode_refuses_values_above_31() {
    assert!(bech32_encode("bc", &[31], Variant::Bech32).is_some());
    assert_eq!(bech32_encode("bc", &[32], Variant::Bech32), None);
    assert_eq!(bech32_encode("bc", &[0, 255], Variant::Bech32m), None);
}

#[test]
fn bech32_encode_refuses_bad_hrps_and_overlong_results() {
    // 2 + 1 + 81 + 6 = 90 characters is the longest allowed.
    assert_eq!(
        bech32_encode("bc", &[0; 81], Variant::Bech32)
            .unwrap()
            .len(),
        90
    );
    assert_eq!(bech32_encode("bc", &[0; 82], Variant::Bech32), None);
    assert_eq!(bech32_encode("BC", &[0], Variant::Bech32), None);
    assert_eq!(bech32_encode("", &[0], Variant::Bech32), None);
    assert_eq!(bech32_encode("b c", &[0], Variant::Bech32), None);
    assert_eq!(bech32_encode("b\u{7f}", &[0], Variant::Bech32), None);
}

#[test]
fn bech32_invalid_strings_are_refused() {
    for s in INVALID {
        assert!(bech32_decode(s).is_none(), "{s:?} should not decode");
    }
}

fn hrp_of(addr: &str) -> String {
    addr[..addr.rfind(['1']).unwrap()].to_ascii_lowercase()
}

#[test]
fn segwit_addresses_decode_and_encode() {
    for (addr, script) in SEGWIT_VALID {
        let script = hex(script);
        let hrp = hrp_of(addr);
        assert_eq!(
            decode_segwit(&hrp, addr).as_deref(),
            Some(script.as_slice()),
            "{addr}"
        );
        let network = if hrp == "bc" {
            Network::Mainnet
        } else {
            Network::Testnet
        };
        assert_eq!(
            address(network, &script).unwrap(),
            addr.to_ascii_lowercase()
        );
    }
}

#[test]
fn invalid_segwit_addresses_are_refused() {
    for addr in SEGWIT_INVALID {
        for hrp in ["bc", "tb"] {
            assert!(decode_segwit(hrp, addr).is_none(), "{addr} under {hrp}");
        }
    }
}

#[test]
fn signet_and_regtest_prefixes() {
    let script = hex("00140102030405060708090a0b0c0d0e0f1011121314");
    // Checked with embit 0.8.0 (`Script.address(NETWORKS["regtest"])`).
    assert_eq!(
        address(Network::Regtest, &script).unwrap(),
        "bcrt1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5phstwt"
    );
    assert!(address(Network::Signet, &script)
        .unwrap()
        .starts_with("tb1q"));
    // The same script decoded under another network's prefix is refused.
    assert!(decode_segwit("bc", "bcrt1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5phstwt").is_none());
    // Case-insensitive, HRP included (BIP 173).
    assert_eq!(
        decode_segwit("BC", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4"),
        decode_segwit("bc", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
    );
    assert!(decode_segwit("BC", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4").is_some());
    // Case never lets one network's address decode under another's HRP.
    assert!(decode_segwit("TB", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4").is_none());
    assert!(decode_segwit("BC", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx").is_none());
    assert!(decode_segwit("TB", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx").is_some());
}

#[test]
fn base58check_addresses() {
    // The Bitcoin wiki's "Technical background of version 1 Bitcoin addresses" example.
    let p2pkh = hex("76a914010966776006953d5567439e5e39f86a0d273bee88ac");
    assert_eq!(
        address(Network::Mainnet, &p2pkh).unwrap(),
        "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM"
    );
    // Testnet prefix 0x6f, checked with embit 0.8.0.
    assert_eq!(
        address(Network::Testnet, &p2pkh).unwrap(),
        "mfcSEPR8EkJrpX91YkTJ9iscdAzppJrG9j"
    );
    let p2sh = hex("a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87");
    assert_eq!(
        address(Network::Mainnet, &p2sh).unwrap(),
        "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"
    );
}

/// A nonstandard but valid witness program (v1, 20 bytes) still has an
/// address, so an unknown output can be shown in full.
#[test]
fn nonstandard_witness_programs_have_addresses() {
    let script = hex("5114000102030405060708090a0b0c0d0e0f10111213");
    let addr = address(Network::Mainnet, &script).unwrap();
    assert!(addr.starts_with("bc1p"));
    assert_eq!(decode_segwit("bc", &addr), Some(script));
}

#[test]
fn scripts_without_an_address() {
    assert_eq!(address(Network::Mainnet, &hex("6a0401020304")), None);
    assert_eq!(address(Network::Mainnet, &hex("51")), None);
    // Witness v0 with a 21-byte program is not a valid output template.
    assert_eq!(
        address(
            Network::Mainnet,
            &hex("0015000102030405060708090a0b0c0d0e0f1011121314")
        ),
        None
    );
}

#[test]
fn groups_of_four() {
    assert_eq!(grouped("bc1qw508d6qe"), "bc1q w508 d6qe");
    assert_eq!(grouped("bc1qw508d6q"), "bc1q w508 d6q");
    assert_eq!(grouped(""), "");
}
