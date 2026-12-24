//! Boundary (`n - 1`, `n`, `n + 1`, and empty/zero) and malformed-input tests
//! for `aegis_check::address` and `aegis_check::sighash`.
//!
//! Sources of expected values (never `aegis-check`'s own output):
//! * BIP 173 (`bip-0173.mediawiki`, 2-clause BSD) and BIP 350
//!   (`bip-0350.mediawiki`, 2-clause BSD): official test vectors and reference
//!   Galois-field `polymod` / `convertbits` polynomials evaluated independently
//!   in Python.
//! * Base58Check: Bitcoin Wiki published vector
//!   (`16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM`) and raw `(version || payload ||
//!   sha256d(version || payload)[..4])` encodings computed independently with
//!   Python `hashlib.sha256`.
//! * BIP 143 (`bip-0143.mediawiki`, 2-clause BSD): official native P2WPKH,
//!   P2SH-P2WPKH and P2SH-P2WSH outpoints, keys and outputs, plus preimage
//!   `sha256d` digests computed independently in Python from the BIP 143
//!   specification (including `SIGHASH_SINGLE` with `index >= outputs.len()`,
//!   where BIP 143 specifies `hashOutputs = 0x0000...0000`).
//! * BIP 84 (`bip-0084.mediawiki`, 2-clause BSD): account 0 `m/84'/0'/0'/0/0`
//!   published WIF key `KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d`
//!   and compressed public key
//!   `0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c`.
//! * BIP 341 (`tests/data/bip341_wallet_test_vectors.json`, 2-clause BSD):
//!   official 9-input, 2-output `keyPathSpending` transaction and UTXOs, plus
//!   `TapSighash` digests computed independently in Python from the BIP 341
//!   specification.

mod support;

use aegis_check::address::{
    address, base58check_decode, bech32_decode, bech32_encode, decode_address, decode_base58check,
    decode_segwit, grouped, Network, Variant,
};
use aegis_check::bip32::p2wpkh_script;
use aegis_check::rules::{Decision, OutPoint, TxOut};
use aegis_check::sighash::{bip143, bip341, bip341_message, p2wpkh_script_code};
use aegis_check::signed::{
    check_signed_with_history, ecdsa_verify, Approved, EarlierTx, SignedFinding,
};
use aegis_check::tx::{parse_tx, Tx, TxIn};
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::point::AffineCoordinates;
use k256::elliptic_curve::scalar::IsHigh;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::PrimeField;
use k256::{FieldBytes, NonZeroScalar, ProjectivePoint, Scalar, U256};
use serde_json::Value;
use support::{hex, repo_file, to_hex};

const ALL_NETWORKS: [Network; 4] = [
    Network::Mainnet,
    Network::Testnet,
    Network::Signet,
    Network::Regtest,
];

#[test]
fn network_hrp_mappings() {
    // BIP 173 §Specification ("bc" for mainnet, "tb" for testnet/signet) and
    // Bitcoin Core chainparams ("bcrt" for regtest).
    assert_eq!(Network::Mainnet.hrp(), "bc");
    assert_eq!(Network::Testnet.hrp(), "tb");
    assert_eq!(Network::Signet.hrp(), "tb");
    assert_eq!(Network::Regtest.hrp(), "bcrt");
}

#[test]
fn bech32_encode_and_decode_length_ascii_and_value_limits() {
    // 1. 5-bit data value limit (0..=31): 0 (min), 30 (n-1), 31 (n), 32 (n+1).
    // Expected strings from independent evaluation of the BIP 173 / BIP 350 polymod.
    assert_eq!(
        bech32_encode("a", &[0], Variant::Bech32).as_deref(),
        Some("a1q3g6mn3")
    );
    assert!(bech32_encode("a", &[30], Variant::Bech32).is_some());
    assert_eq!(
        bech32_encode("a", &[31], Variant::Bech32m).as_deref(),
        Some("a1lwc3nuc")
    );
    assert_eq!(bech32_encode("a", &[32], Variant::Bech32), None);
    assert_eq!(bech32_encode("a", &[32], Variant::Bech32m), None);

    // 2. Minimum total length and separator '1' position boundaries:
    //    - empty string "" -> refused;
    //    - no '1' separator -> refused;
    //    - sep == 0 (empty HRP, total length 7 and 8) -> refused;
    //    - sep == 1 with 5 checksum chars (total length 7 = n - 1) -> refused;
    //    - sep == 1 with 6 checksum chars (total length 8 = n, BIP 173 "a12uel5l"
    //      and BIP 350 "a1lqfn3a") -> accepted with empty data;
    //    - sep == 1 with 1 data + 6 checksum chars (total length 9 = n + 1) -> accepted.
    assert_eq!(bech32_decode(""), None);
    assert_eq!(bech32_decode("abcdefqpzry9x8"), None);
    assert_eq!(bech32_decode("12uel5l"), None);
    assert_eq!(bech32_decode("1qqqqqqq"), None);
    assert_eq!(bech32_decode("a12uel5"), None);
    assert_eq!(
        bech32_decode("a12uel5l"),
        Some(("a".to_string(), Vec::new(), Variant::Bech32))
    );
    assert_eq!(
        bech32_decode("A1LQFN3A"),
        Some(("a".to_string(), Vec::new(), Variant::Bech32m))
    );
    assert_eq!(
        bech32_decode("a1q3g6mn3"),
        Some(("a".to_string(), vec![0], Variant::Bech32))
    );
    assert_eq!(
        bech32_decode("A1LWC3NUC"),
        Some(("a".to_string(), vec![31], Variant::Bech32m))
    );

    // 3. Maximum total length 90 (BIP 173) at n-1 = 89, n = 90, n+1 = 91,
    //    all carrying valid BIP 173 Bech32 polymod checksums computed in Python.
    let hrp82 = "a".repeat(82);
    let hrp83 = "a".repeat(83);
    let hrp84 = "a".repeat(84);
    let enc89_hrp = format!("{hrp82}1srwy4e");
    let enc90_hrp = format!("{hrp83}17vhfd0");
    let enc91_hrp = format!("{hrp84}1jsd6e5");
    assert_eq!(enc89_hrp.len(), 89);
    assert_eq!(enc90_hrp.len(), 90);
    assert_eq!(enc91_hrp.len(), 91);

    assert_eq!(
        bech32_encode(&hrp82, &[], Variant::Bech32).as_deref(),
        Some(enc89_hrp.as_str())
    );
    assert_eq!(
        bech32_encode(&hrp83, &[], Variant::Bech32).as_deref(),
        Some(enc90_hrp.as_str())
    );
    assert_eq!(bech32_encode(&hrp84, &[], Variant::Bech32), None);

    assert_eq!(
        bech32_decode(&enc89_hrp),
        Some((hrp82, Vec::new(), Variant::Bech32))
    );
    assert_eq!(
        bech32_decode(&enc90_hrp),
        Some((hrp83, Vec::new(), Variant::Bech32))
    );
    // 91 characters must be refused even though its polymod checksum equals 1.
    assert_eq!(bech32_decode(&enc91_hrp), None);

    // Same 89 / 90 / 91 boundary via data length (80 / 81 / 82 5-bit values under "bc").
    let d80 =
        "bc1llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllmgs7ye";
    let d81 = "bc1lllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllll86uzhm";
    let d82 = "bc1llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllll3fwr30";
    assert_eq!(d80.len(), 89);
    assert_eq!(d81.len(), 90);
    assert_eq!(d82.len(), 91);
    assert_eq!(
        bech32_encode("bc", &[31; 80], Variant::Bech32).as_deref(),
        Some(d80)
    );
    assert_eq!(
        bech32_encode("bc", &[31; 81], Variant::Bech32).as_deref(),
        Some(d81)
    );
    assert_eq!(bech32_encode("bc", &[31; 82], Variant::Bech32), None);
    assert_eq!(
        bech32_decode(d80),
        Some(("bc".to_string(), vec![31; 80], Variant::Bech32))
    );
    assert_eq!(
        bech32_decode(d81),
        Some(("bc".to_string(), vec![31; 81], Variant::Bech32))
    );
    assert_eq!(bech32_decode(d82), None);

    // 4. HRP ASCII character boundaries (BIP 173 requires 33..=126; encode also
    //    requires non-uppercase, so 64 '@', 65 'A', 90 'Z', 91 '[' are edges).
    assert_eq!(bech32_encode("", &[], Variant::Bech32), None);
    assert_eq!(bech32_encode(" ", &[], Variant::Bech32), None); // 32 = 33 - 1
    assert_eq!(bech32_decode(" 1nwldj5"), None); // 32 = 33 - 1 (BIP 173 invalid vector)
    for (hrp, b32, b32m) in [
        ("!", "!1wctc0x", "!1mym52y"),    // 33 = lower bound
        ("\"", "\"1qt7wpe", "\"14hwzym"), // 34 = lower bound + 1
        ("@", "@14gyas4", "@1q5534h"),    // 64 = 'A' - 1
        ("[", "[1swal4y", "[19jdnsx"),    // 91 = 'Z' + 1
        ("}", "}1wrhdst", "}1ml8p4f"),    // 125 = upper bound - 1
        ("~", "~1qszm75", "~14vjhmk"),    // 126 = upper bound
    ] {
        assert_eq!(
            bech32_encode(hrp, &[], Variant::Bech32).as_deref(),
            Some(b32)
        );
        assert_eq!(
            bech32_encode(hrp, &[], Variant::Bech32m).as_deref(),
            Some(b32m)
        );
        assert_eq!(
            bech32_decode(b32),
            Some((hrp.to_string(), Vec::new(), Variant::Bech32))
        );
        assert_eq!(
            bech32_decode(&b32m.to_ascii_uppercase()),
            Some((hrp.to_string(), Vec::new(), Variant::Bech32m))
        );
    }
    assert_eq!(bech32_encode("A", &[], Variant::Bech32), None); // 65 = 'A'
    assert_eq!(bech32_encode("Z", &[], Variant::Bech32), None); // 90 = 'Z'
    assert_eq!(bech32_encode("\x7f", &[], Variant::Bech32), None); // 127 = 126 + 1
    assert_eq!(bech32_decode("\x7f1axkwrx"), None); // 127 = 126 + 1 (BIP 173 invalid vector)
    assert_eq!(bech32_encode("\u{80}", &[], Variant::Bech32), None);

    // 5. Mixed case across the HRP / checksum boundary and excluded data chars.
    assert_eq!(bech32_decode("A12uel5l"), None);
    assert_eq!(bech32_decode("a12UEL5L"), None);
    assert_eq!(bech32_decode("a1b2uel5l"), None);
    assert_eq!(bech32_decode("a1i2uel5l"), None);
    assert_eq!(bech32_decode("a1o2uel5l"), None);
    assert_eq!(bech32_decode("a12uel1l"), None); // '1' inside final 6 chars makes sep + 7 > len
}

#[test]
fn segwit_version_program_length_opcode_and_padding_limits() {
    // 1. Witness version boundaries 0, 1, 15 (n-1), 16 (n), 17 (n+1) with the
    //    20-byte BIP 173 program 751e76e8199196d454941c45d1b3a323f1433bd6.
    let prog20 = hex("751e76e8199196d454941c45d1b3a323f1433bd6");
    let cases = [
        (
            0u8,
            0x00u8,
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh", // wrong variant (Bech32m)
        ),
        (
            1,
            0x51,
            "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kj9wkru",
            "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7k8e76x7", // wrong variant (Bech32)
        ),
        (
            15,
            0x5f,
            "bc10w508d6qejxtdg4y5r3zarvary0c5xw7kt4m0h9",
            "bc10w508d6qejxtdg4y5r3zarvary0c5xw7k7ftrj8", // wrong variant (Bech32)
        ),
        (
            16,
            0x60,
            "bc1sw508d6qejxtdg4y5r3zarvary0c5xw7kdhgfpr",
            "bc1sw508d6qejxtdg4y5r3zarvary0c5xw7kctc9yp", // wrong variant (Bech32)
        ),
    ];
    for (ver, op, valid_addr, wrong_variant_addr) in cases {
        let mut script = vec![op, 0x14];
        script.extend_from_slice(&prog20);
        assert_eq!(
            decode_segwit("bc", valid_addr).as_deref(),
            Some(script.as_slice()),
            "version {ver}"
        );
        assert_eq!(
            decode_address(Network::Mainnet, valid_addr).as_deref(),
            Some(script.as_slice()),
            "version {ver}"
        );
        assert_eq!(
            address(Network::Mainnet, &script).as_deref(),
            Some(valid_addr),
            "version {ver}"
        );
        // The checksum is valid, so only the variant rule can refuse it.
        assert!(bech32_decode(wrong_variant_addr).is_some());
        assert_eq!(decode_segwit("bc", wrong_variant_addr), None);
        assert_eq!(decode_address(Network::Mainnet, wrong_variant_addr), None);
    }
    // Version 17 (n + 1 above 16) with valid Bech32m checksum must be refused.
    let ver17 = "bc13w508d6qejxtdg4y5r3zarvary0c5xw7kxflzvg";
    assert_eq!(
        bech32_decode(ver17).map(|(_, d, v)| (d[0], v)),
        Some((17, Variant::Bech32m))
    );
    assert_eq!(decode_segwit("bc", ver17), None);
    assert_eq!(decode_address(Network::Mainnet, ver17), None);
    // Empty data payload after separator ("bc1gmk9yu" from BIP 173) has no version byte.
    assert_eq!(decode_segwit("bc", "bc1gmk9yu"), None);

    // 2. Script opcode limits in `address()` around 0x00 and 0x51..=0x60:
    //    0x01 (0x00 + 1), 0x50 (OP_RESERVED = 0x51 - 1), and 0x61 (OP_NOP = 0x60 + 1)
    //    must all return None even with a 20-byte payload.
    for bad_op in [0x01u8, 0x4f, 0x50, 0x61, 0xff] {
        let mut s = vec![bad_op, 0x14];
        s.extend_from_slice(&prog20);
        assert_eq!(
            address(Network::Mainnet, &s),
            None,
            "opcode {bad_op:#x} is not a witness version"
        );
    }
    assert_eq!(address(Network::Mainnet, &[]), None);
    assert_eq!(address(Network::Mainnet, &[0x00]), None);

    // 3. Witness v0 program-length limits around 20 (19 / 20 / 21) and 32 (31 / 32 / 33).
    //    Addresses and scripts computed independently from BIP 173 in Python.
    let pattern: Vec<u8> = (1u8..=42).collect();
    let v0_19 = "bc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc7yfh6w";
    let v0_20 = "bc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5fcj4z3";
    let v0_21 = "bc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z53mkjx4";
    let v0_31 = "bc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rukyqhxj";
    let v0_32 = "bc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rusqyp0mu0";
    let v0_33 = "bc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7ruszzrnxyy6";

    for (len, bad_addr) in [(19usize, v0_19), (21, v0_21), (31, v0_31), (33, v0_33)] {
        let mut s = vec![0x00, len as u8];
        s.extend_from_slice(&pattern[..len]);
        assert_eq!(address(Network::Mainnet, &s), None, "v0 len {len}");
        assert_eq!(decode_segwit("bc", bad_addr), None, "v0 len {len}");
        assert_eq!(
            decode_address(Network::Mainnet, bad_addr),
            None,
            "v0 len {len}"
        );
    }
    for (len, ok_addr) in [(20usize, v0_20), (32, v0_32)] {
        let mut s = vec![0x00, len as u8];
        s.extend_from_slice(&pattern[..len]);
        assert_eq!(
            address(Network::Mainnet, &s).as_deref(),
            Some(ok_addr),
            "v0 len {len}"
        );
        assert_eq!(
            decode_segwit("bc", ok_addr).as_deref(),
            Some(s.as_slice()),
            "v0 len {len}"
        );
        // Push-length mismatch: 2 + len - 1 and 2 + len + 1 must be refused.
        let mut short = s.clone();
        short.pop();
        assert_eq!(address(Network::Mainnet, &short), None);
        let mut long = s.clone();
        long.push(0x00);
        assert_eq!(address(Network::Mainnet, &long), None);
    }

    // 4. Witness v1 program-length limits around 2 (1 / 2 / 3) and 40 (39 / 40 / 41).
    let v1_1 = "bc1pqystr2wj";
    let v1_2 = "bc1pqypq8d3x5d";
    let v1_3 = "bc1pqypqx7ksr32";
    let v1_39 = "bc1pqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfcve78dc";
    let v1_40 = "bc1pqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeghcgnay";
    let v1_41 = "bc1pqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7ruszzg3rysjjvfeg9yfzvla3";

    for (len, bad_addr) in [(1usize, v1_1), (41, v1_41)] {
        let mut s = vec![0x51, len as u8];
        s.extend_from_slice(&pattern[..len]);
        assert_eq!(address(Network::Mainnet, &s), None, "v1 len {len}");
        assert_eq!(decode_segwit("bc", bad_addr), None, "v1 len {len}");
        assert_eq!(
            decode_address(Network::Mainnet, bad_addr),
            None,
            "v1 len {len}"
        );
    }
    for (len, ok_addr) in [(2usize, v1_2), (3, v1_3), (39, v1_39), (40, v1_40)] {
        let mut s = vec![0x51, len as u8];
        s.extend_from_slice(&pattern[..len]);
        assert_eq!(
            address(Network::Mainnet, &s).as_deref(),
            Some(ok_addr),
            "v1 len {len}"
        );
        assert_eq!(
            decode_segwit("bc", ok_addr).as_deref(),
            Some(s.as_slice()),
            "v1 len {len}"
        );
    }

    // 5. BIP 173 5-to-8 bit padding boundaries (at most 4 zero padding bits):
    //    - 0 pad bits (5B program, 8 groups): accepted;
    //    - 1 pad bit (3B program, 5 groups): 0 accepted, 1 refused;
    //    - 4 pad bits = n (2B program, 4 groups): 0 accepted, non-zero refused;
    //    - 5 pad bits = n + 1 (5B program + extra 0 group = 9 groups, bits == 5):
    //      valid Bech32m checksum and valid 5-byte program length, but MUST be
    //      refused because padding is 5 bits (> 4);
    //    - 6 pad bits (3B program + extra 0 group = 6 groups, bits == 6): refused.
    assert_eq!(
        decode_segwit("bc", "bc1pqypqxpq9pd6k8c"),
        Some(hex("51050102030405"))
    );
    assert_eq!(decode_segwit("bc", "bc1pqypq8rqykvc"), None); // nonzero 1-bit padding
    assert_eq!(decode_segwit("bc", "bc1pqypp6m9nfl"), None); // nonzero 4-bit padding
    assert!(bech32_decode("bc1pqypqxpq9q7aqsy2").is_some()); // valid Bech32m checksum
    assert_eq!(decode_segwit("bc", "bc1pqypqxpq9q7aqsy2"), None); // 5 zero pad bits refused
    assert!(bech32_decode("bc1pqypqxq0mwzup").is_some()); // valid Bech32m checksum
    assert_eq!(decode_segwit("bc", "bc1pqypqxq0mwzup"), None); // 6 zero pad bits refused
}

#[test]
fn base58check_and_grouped_display_limits() {
    // 1. General Base58Check length cap MAX_BASE58CHECK_LEN = 128 at
    //    0 (empty), 127 (n-1), 128 (n), and 129 (n+1), each with a valid sha256d checksum.
    let b58_127 = "15ksb5PkQ1konLMMN6dSKipyr5cTqt6b6JEmftiSUE9pEmHanpMaxkQbwKX89aK7r6H9Zmrn6PmZ8A2gL8qYojk5zxg6BdXKF6SsB1us9EDLLXZRxncng88MLgVASrK";
    let b58_128 = "22LGY4nmLZvT4VtN2Ai1t2m1cE2NLkPCm5XGj96RD8ZTFBvrW2DHduxvJb1mATYWQNLvqpZvzmWmiG8S7CG6kWBTrzz7A6b9Zow9MwNSUdpMD5hYNtXvFXQCCsyxYFLN";
    let b58_129 = "2B3qrAodKM3jQ4YEChBFqfgxZaqXnx6PhkaVQK1JuMaRABu97fBnjkdn56nF4DwPE6NzEEA3zqhsUkj9UhC87EzjdPis63TFnv21dwyKcNNmASGmWAFhDQtiXidwh5B31";
    assert_eq!(b58_127.len(), 127);
    assert_eq!(b58_128.len(), 128);
    assert_eq!(b58_129.len(), 129);
    assert_eq!(base58check_decode(""), None);
    assert_eq!(base58check_decode(b58_127), Some((0x00, vec![0x5a; 88])));
    assert_eq!(base58check_decode(b58_128), Some((0xff, vec![0x5a; 88])));
    assert_eq!(base58check_decode(b58_129), None);

    // 2. Minimum raw decoded byte length 5 (1 version + 0 payload + 4 checksum)
    //    at 4 (n-1), 5 (n), and 6 (n+1).
    assert_eq!(base58check_decode("2VfUX"), None); // 4 raw bytes [1, 2, 3, 4]
    assert_eq!(base58check_decode("1Wh4bh"), Some((0x00, Vec::new()))); // 5 raw bytes
    assert_eq!(base58check_decode("15m9A3DD"), Some((0x00, vec![0x2a]))); // 6 raw bytes

    // 3. Base58Check address string length limit 35 at 34 (n-1), 35 (n), 36 (n+1),
    //    and adjacent version bytes around Mainnet (0x00, 0x05) and Testnet (0x6f, 0xc4).
    let len34 = "1QLbz7JHiBTspS962RLKV8GndWFwi5j6Qr"; // Mainnet P2PKH, 20 x 0xff
    let len35 = "2NGapyPiksYHc7PU4pecnXhcyzNkq1wvz5p"; // Testnet P2SH, 20 x 0xff
    let len36 = "72snJjuHJe56HyCATsK2wxWHpYF2T6mJKkVz"; // version 0xc4, 21 x 0xff
    assert_eq!(len34.len(), 34);
    assert_eq!(len35.len(), 35);
    assert_eq!(len36.len(), 36);
    assert!(decode_base58check(Network::Mainnet, len34).is_some());
    assert!(decode_base58check(Network::Testnet, len35).is_some());
    assert_eq!(base58check_decode(len36), Some((0xc4, vec![0xff; 21])));
    for net in ALL_NETWORKS {
        assert_eq!(decode_base58check(net, len36), None);
        assert_eq!(decode_address(net, len36), None);
    }

    // 20-byte Bitcoin Wiki hash160 (010966776006953d5567439e5e39f86a0d273bee)
    // encoded with adjacent version bytes 0x01, 0x04, 0x06, 0x6e, 0x70, 0xc3, 0xc5:
    // each decodes cleanly at raw Base58Check layer but must be refused as an address.
    let wiki_h160 = hex("010966776006953d5567439e5e39f86a0d273bee");
    for (ver, adj_addr) in [
        (0x01u8, "QS5vSdS8uLUrqoUrbpEovw5Pgf4anKmGG"),
        (0x04, "2cStsmXJGSj7K9DjvrpCGJkSHCRtjyfKWh"),
        (0x06, "3R86qz7sgoerx1VuyhUqEZJ1YCwn8c44nw"),
        (0x6e, "mGGqFH7qXZqz15zvXL7yfbbpzfjt8F8mkf"),
        (0x70, "n4x3DViQwvmjdxH6aAncdr9QFgFmW2ZCaQ"),
        (0xc3, "2MU16wWTKsuETWvrHbzS4tFjhVYe4YLQEBg"),
        (0xc5, "2NGgJuj3uJGAD9o8Teq6hrWHGkZ9wwPF9AL"),
    ] {
        assert_eq!(
            base58check_decode(adj_addr),
            Some((ver, wiki_h160.clone())),
            "version {ver:#x}"
        );
        for net in ALL_NETWORKS {
            assert_eq!(decode_base58check(net, adj_addr), None);
            assert_eq!(decode_address(net, adj_addr), None);
        }
    }

    // The wiki address with one bit flipped in each of its four checksum bytes
    // (0xd61967f6), encoded in Python.
    for bad_check in [
        "16UwLL9Risc3QfPqBUvKofHmBQ7wPNjCh",
        "16UwLL9Risc3QfPqBUvKofHmBQ7wMtQSR",
        "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjqw",
        "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvN",
    ] {
        assert_eq!(base58check_decode(bad_check), None, "{bad_check}");
        assert_eq!(decode_address(Network::Mainnet, bad_check), None);
    }

    // 4. `grouped` 4-character spacing boundaries at lengths 0, 3, 4, 5, 7, 8, 9.
    assert_eq!(grouped(""), "");
    assert_eq!(grouped("bc1"), "bc1");
    assert_eq!(grouped("bc1q"), "bc1q");
    assert_eq!(grouped("bc1qw"), "bc1q w");
    assert_eq!(grouped("bc1qw50"), "bc1q w50");
    assert_eq!(grouped("bc1qw508"), "bc1q w508");
    assert_eq!(grouped("bc1qw508d"), "bc1q w508 d");
}

fn bip143_input(txid_hex: &str, vout: u32, sequence: u32) -> TxIn {
    TxIn {
        prevout: OutPoint {
            txid: hex(txid_hex).try_into().expect("32-byte txid"),
            vout,
        },
        script_sig: Vec::new(),
        sequence,
        witness: Vec::new(),
    }
}

#[test]
fn bip143_input_index_sighash_single_output_limit_and_hash_type_masks() {
    // Published BIP 143 native P2WPKH key hash, scriptCode, public key and signature.
    let key_hash = hex("1d0f172a0ecb48aee1be1f2687d2963ae33f71a1");
    let script_code = p2wpkh_script_code(&key_hash);
    assert_eq!(
        script_code,
        hex("76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac")
    );
    let pubkey = hex("025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357");
    let sig_no_ht = hex(
        "304402203609e17b84f6a7d30c80bfa610b5b4542f32a8a0d5447a12fb1366d7f01cc44a0220573a954c4518331561406f90300e8f3358f51928d43c212a8caed02de67eebee",
    );
    let amount = 600_000_000u64;

    let out0 = TxOut {
        value: 112_340_000,
        script: hex("76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac"),
    };
    let out1 = TxOut {
        value: 223_450_000,
        script: hex("76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac"),
    };

    // 1. Empty inputs (len == 0): index 0 must return None.
    let empty_tx = Tx {
        version: 1,
        inputs: Vec::new(),
        outputs: vec![out0.clone()],
        locktime: 0,
    };
    assert_eq!(bip143(&empty_tx, 0, &script_code, amount, 1), None);

    // 2. Published BIP 143 2-input native P2WPKH transaction: input index limit
    //    at 1 (n-1 = len-1), 2 (n = len), 3 (n+1 = len+1), and usize::MAX.
    let in0 = bip143_input(
        "fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f",
        0,
        0xffff_ffee,
    );
    let in1 = bip143_input(
        "ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a",
        1,
        0xffff_ffff,
    );
    let tx2 = Tx {
        version: 1,
        inputs: vec![in0.clone(), in1.clone()],
        outputs: vec![out0.clone(), out1.clone()],
        locktime: 0x11,
    };
    let d_in1 = bip143(&tx2, 1, &script_code, amount, 1).expect("index 1 in range");
    assert_eq!(
        to_hex(&d_in1),
        "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670"
    );
    assert!(ecdsa_verify(&pubkey, &d_in1, &sig_no_ht));
    assert_eq!(bip143(&tx2, 2, &script_code, amount, 1), None);
    assert_eq!(bip143(&tx2, 3, &script_code, amount, 1), None);
    assert_eq!(bip143(&tx2, usize::MAX, &script_code, amount, 1), None);

    // 3. `SIGHASH_SINGLE` output-index limit (`index < tx.outputs.len()`) and
    //    `hash_type` bitmask limits on a 4-input, 2-output transaction built
    //    from BIP 143's published outpoints:
    //    - `tx.outputs.len() == 2` (limit n = 2);
    //    - `index = 0` and `index = 1` (n - 1): `hashOutputs = sha256d(outputs[index])`;
    //    - `index = 2` (n) and `index = 3` (n + 1): BIP 143 specifies
    //      `hashOutputs = [0u8; 32]` (returning `Some`, unlike BIP 341);
    //    - `index = 4` (`tx.inputs.len()`): `None`.
    //    Every expected 32-byte digest below was computed independently in
    //    Python directly from the BIP 143 preimage specification.
    let in2 = bip143_input(
        "db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a5477",
        1,
        0xffff_fffe,
    );
    let in3 = bip143_input(
        "36641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e",
        1,
        0xffff_fffd,
    );
    let tx4 = Tx {
        version: 1,
        inputs: vec![in0, in1, in2, in3],
        outputs: vec![out0, out1],
        locktime: 0x11,
    };

    let expected: &[(usize, u32, &str)] = &[
        // index 0 (< outputs.len()): ALL, NONE, SINGLE, base=4 (SINGLE+1), masks & ACP
        (
            0,
            0x01,
            "0e805c52779b0139b5162252429149dd9b91082f33c1a5fd2fe5cde9e08cb51f",
        ),
        (
            0,
            0x02,
            "b89939df1d6b1b69328b98930ff36a9789b0d77618aa5f6cc894dff4a31056c7",
        ),
        (
            0,
            0x03,
            "78c2e9b3399ff71398e91b49e72484d682ba586a068917f1eb44e2ed0daafa30",
        ),
        (
            0,
            0x04,
            "547086c0ffd6af415114ad8f958c38e41be3608c045c50d1127efcde4d02f9d6",
        ),
        (
            0,
            0x22,
            "4e5fdfad93cf7df8ba70ba2bc2d35f9609780a099600dab65a1caf78d1ca4cb4",
        ),
        (
            0,
            0x23,
            "5f2ca86c9a15a74307d20028fece7286aa20b4b1f623d8292d1a8281ebfc6581",
        ),
        (
            0,
            0x41,
            "d441d480e3c5c6ae7c2a228964d75987f6dbf238669ac41bfe782c16d9f050a2",
        ),
        (
            0,
            0x81,
            "bf5cca3b825ebe7471d04cfd2d5f8b718520f5937258397a39fb9482b589a21f",
        ),
        (
            0,
            0x82,
            "f0f083eb848d916677bde1a0bf9fc57865bacbdd1817819037fb62d3cea98dcd",
        ),
        (
            0,
            0x83,
            "ff354a10a1fe9ae54c6bc99b189021bc3a4e5cde9d4f84fbd84d98f7d9291766",
        ),
        // Bits 2, 3 and 4 are inside the 0x1f mask, so none of these is SINGLE.
        (
            0,
            0x07,
            "350488a1ed2a332001aeb65da51a8470c6d89f9ec316acd1dc3a8daa2a213c74",
        ),
        (
            0,
            0x0b,
            "a5b61aaac133686ac0761df0c51e653ebb9c3b18fa8c7842ae55c644168867db",
        ),
        (
            0,
            0x13,
            "59d349f1613c0214cfe6fda456916d48d1fbb0fc9022ec627ce7aed7bd6185a1",
        ),
        // index 1 (n - 1 = outputs.len() - 1): last input with a matching output
        (
            1,
            0x01,
            "afbf98a7650145645801edd5c12145c170fdbcf559bb2913204d8bda072bb256",
        ),
        (
            1,
            0x02,
            "6cce3fd9e75e4619a037064eab11c91cdfe27f3a351ed73b579f292e458a5d49",
        ),
        (
            1,
            0x03,
            "8edc87327f7d331045492e6252615baa5bb84632235369d5ae3826628c66098e",
        ),
        (
            1,
            0x04,
            "3cbb6fb60ed2a31f16dcbe4cdccd49ade24dea2360ff8ac7f34000661fca38e9",
        ),
        (
            1,
            0x22,
            "0951b006a785d3c515bee257147ee6c9fe3eadc84cf07e57656fbfe087833f79",
        ),
        (
            1,
            0x23,
            "ee59f55976a2f64d43c5c5c33bfb3bed7bac0fa32eb410be210cfca6ffa0c764",
        ),
        (
            1,
            0x41,
            "4fe38906c0db582c8fcde2a53f1e70c68a4676e24635014b4b30072ed4462ce3",
        ),
        (
            1,
            0x81,
            "fc5b6bbc855883bcfdaefb77071740ccde4929f15e6a13286584e779b2529d91",
        ),
        (
            1,
            0x82,
            "4abb5ef58a968f8e1ab88a9fb72f2ce74b3022e65d334ac7b8aeda747515dc15",
        ),
        (
            1,
            0x83,
            "79ff9ff708f79ce8f7a4f90d62028533a99d7340b7fb3d819dfd9a599a78e39c",
        ),
        // index 2 (n = outputs.len()): first input with NO matching output (hashOutputs = [0; 32])
        (
            2,
            0x01,
            "7d8d7447aa2e6c34ce46cea6c5333fe2f1d8d080fffcfb44df46dbb3f3920f57",
        ),
        (
            2,
            0x02,
            "9348cb0b61e8e9c6872997a352676e11348aabf36d3afaca8b02439e5be2e2a8",
        ),
        (
            2,
            0x03,
            "24796d49ad03c1d7126d2ce0739eb1078a5aaf6975382a3d2cbd1e729ae8d9b6",
        ),
        (
            2,
            0x04,
            "d1cb54747414686ec96d9d8e7cbd3117c85dd291a79475efbcec1e80b3f7bf6e",
        ),
        (
            2,
            0x22,
            "bfab099c5ab905df5fb6ed68df932e75a59b926842db404c2ceb91afb2d88243",
        ),
        (
            2,
            0x23,
            "744feb5669a84dacbe524e4ab38cf93b22abe42b969c6dc9f9f4796e63fc1c66",
        ),
        (
            2,
            0x41,
            "4d31d622e53a3b575ca8cd7eeb55b30dff725f4fcbebb2f7eafec1cf040eb72a",
        ),
        (
            2,
            0x81,
            "93a6d11e4b61e2e4026e72b956266f184ea8425cac014837ef714ded0fe5292c",
        ),
        (
            2,
            0x82,
            "04b3d1ddc6fcb3d90caaa87629f62bf7031093890a0610df38561b0d9d25f6b1",
        ),
        (
            2,
            0x83,
            "a98800d2c0878746743c76fa53253e051bc299394d299badb60df2ec21b88a86",
        ),
        // index 3 (n + 1 = outputs.len() + 1): also no matching output (hashOutputs = [0; 32])
        (
            3,
            0x01,
            "39c169164b0d36b42c5b1c3239f1a412288f2f9fdf0fe7f17ecf47e22b1269aa",
        ),
        (
            3,
            0x02,
            "edbd8c7c2b376c87070820c25db6c659ca757db363aeb2f118f0ee7fac6b1a6d",
        ),
        (
            3,
            0x03,
            "c6cd53698a8f01e5dde147a003b7b33dd536441df14e98c13ffcc90ab3cf5122",
        ),
        (
            3,
            0x04,
            "501f204ffeba88ddb4e3b21ca0d04f39c1dfe5ecd87c75ca4b12970fa5a3fe54",
        ),
        (
            3,
            0x22,
            "c85ffb82ca06ec0e5293af4203d81ae5ea05fb0dbc9e1f8b9d23ee92bba84dda",
        ),
        (
            3,
            0x23,
            "8dd2ebcf91afa5a196b9531f8137ca0e67404cde02f2ab00a1a0ebac3f2012fe",
        ),
        (
            3,
            0x41,
            "7c09c797569224f40621614b8897e16b0b91a4790233989a84c76ce0c88b793c",
        ),
        (
            3,
            0x81,
            "ebbc800888fe22a85c229d53396fd1b4518283af73970370cb5d62ebbec2047f",
        ),
        (
            3,
            0x82,
            "7b949fe55a73a65e6cb474730bb0e46be8edff288fb8878e51593e4a318c1715",
        ),
        (
            3,
            0x83,
            "09095962e6e196185de6b6d2990cbbea017315e746069cb067a093cb9ddbbc9b",
        ),
    ];
    for &(idx, ht, want_hex) in expected {
        let got = bip143(&tx4, idx, &script_code, amount, ht)
            .unwrap_or_else(|| panic!("idx={idx} ht={ht:#x} should produce a digest"));
        assert_eq!(to_hex(&got), want_hex, "idx={idx} ht={ht:#x}");
    }
    for ht in [0x01u32, 0x02, 0x03, 0x81, 0x82, 0x83] {
        assert_eq!(bip143(&tx4, 4, &script_code, amount, ht), None);
        assert_eq!(bip143(&tx4, 5, &script_code, amount, ht), None);
    }
}

fn der_int(be32: &[u8]) -> Vec<u8> {
    let first = be32.iter().position(|&b| b != 0).expect("non-zero scalar");
    let trimmed = &be32[first..];
    let mut out = Vec::with_capacity(trimmed.len() + 3);
    out.push(0x02);
    if trimmed[0] & 0x80 != 0 {
        out.push((trimmed.len() + 1) as u8);
        out.push(0x00);
    } else {
        out.push(trimmed.len() as u8);
    }
    out.extend_from_slice(trimmed);
    out
}

fn sign_ecdsa_with_nonce(
    secret: &NonZeroScalar,
    pubkey: &[u8; 33],
    digest: &[u8; 32],
    k: u64,
    hash_type: u8,
) -> Vec<Vec<u8>> {
    let mut kb = [0u8; 32];
    kb[24..].copy_from_slice(&k.to_be_bytes());
    let ks = NonZeroScalar::from_repr(kb.into()).expect("non-zero nonce");
    let r_pt = (ProjectivePoint::GENERATOR * *ks).to_affine();
    let r = <Scalar as Reduce<U256>>::reduce_bytes(&r_pt.x());
    let z = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(*digest));
    let k_inv: Scalar = ks.invert().unwrap();
    let mut s = k_inv * (z + r * **secret);
    if bool::from(s.is_high()) {
        s = -s;
    }
    let r_der = der_int(&r.to_repr());
    let s_der = der_int(&s.to_repr());
    let mut der = Vec::with_capacity(3 + r_der.len() + s_der.len());
    der.push(0x30);
    der.push((r_der.len() + s_der.len()) as u8);
    der.extend_from_slice(&r_der);
    der.extend_from_slice(&s_der);
    assert!(ecdsa_verify(pubkey, digest, &der));
    der.push(hash_type);
    vec![der, pubkey.to_vec()]
}

#[test]
fn check_signed_history_verifies_bip143_sighash_single_past_outputs_len() {
    // End-to-end check through `check_signed_with_history`:
    // Use BIP 84 account 0 `m/84'/0'/0'/0/0` published WIF private key
    // `KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d` and compressed
    // public key `0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c`.
    let (ver, wif_payload) =
        base58check_decode("KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d")
            .expect("published BIP 84 WIF");
    assert_eq!(ver, 0x80);
    assert_eq!(wif_payload.len(), 33);
    assert_eq!(wif_payload[32], 0x01);
    let raw_sk: [u8; 32] = wif_payload[..32].try_into().unwrap();
    let secret = NonZeroScalar::from_repr(raw_sk.into()).expect("valid scalar");
    let pt = (ProjectivePoint::GENERATOR * *secret)
        .to_affine()
        .to_encoded_point(true);
    let pubkey: [u8; 33] = pt.as_bytes().try_into().unwrap();
    assert_eq!(
        to_hex(&pubkey),
        "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c"
    );
    let script = p2wpkh_script(&pubkey);
    // BIP 84 account 0 external 0/0 address from bip-0084.mediawiki.
    assert_eq!(
        decode_address(
            Network::Mainnet,
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        )
        .as_deref(),
        Some(script.as_slice())
    );
    let script_code = p2wpkh_script_code(&script[2..22]);
    let funding_utxo = TxOut {
        value: 100_000,
        script: script.clone(),
    };

    // Historical 3-input, 2-output transaction where input 2 (`index == 2 ==
    // outputs.len()`) is signed with `SIGHASH_SINGLE` (0x03) and nonce `k = 2`.
    // Because `index >= outputs.len()`, `bip143` must hash `[0u8; 32]` for
    // `hashOutputs` so `check_signed_with_history` verifies the signature and
    // records nonce `k = 2`.
    let mut past_tx = Tx {
        version: 2,
        inputs: vec![
            bip143_input(
                "fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f",
                0,
                0xffff_fffd,
            ),
            bip143_input(
                "ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a",
                1,
                0xffff_fffd,
            ),
            bip143_input(
                "db6b1b20aa0fd7b23880be2ecbd4a98130974cf4748fb66092ac4d3ceb1a5477",
                1,
                0xffff_fffd,
            ),
        ],
        outputs: vec![
            TxOut {
                value: 40_000,
                script: script.clone(),
            },
            TxOut {
                value: 50_000,
                script: script.clone(),
            },
        ],
        locktime: 0,
    };
    // The signatures below are made over these digests, so pin them to values
    // computed in Python from BIP 143.
    for (i, want) in [
        (
            1,
            "f9cbec2f60012f97a7a0dab19896b1ce9c70efd58e2af88fc59962b53a40a2d3",
        ),
        (
            2,
            "d4eba7c23c9f6a7a7533e92ac691850079012ec81947b9a4728b2b4bd32f5a97",
        ),
    ] {
        let d = bip143(&past_tx, i, &script_code, funding_utxo.value, 0x03).unwrap();
        assert_eq!(to_hex(&d), want, "input {i}");
    }
    let d_past_in1 = bip143(&past_tx, 1, &script_code, funding_utxo.value, 0x03).unwrap();
    let d_past_in2 = bip143(&past_tx, 2, &script_code, funding_utxo.value, 0x03).unwrap();
    past_tx.inputs[0].witness = vec![vec![0x00]];
    past_tx.inputs[1].witness = sign_ecdsa_with_nonce(&secret, &pubkey, &d_past_in1, 1, 0x03);
    past_tx.inputs[2].witness = sign_ecdsa_with_nonce(&secret, &pubkey, &d_past_in2, 2, 0x03);
    let past_funding = [None, Some(funding_utxo.clone()), Some(funding_utxo.clone())];

    // New approved 1-input payment signed with `SIGHASH_ALL` (0x01):
    // - fresh nonce `k = 3` -> `Decision::Matched`;
    // - reusing nonce `k = 2` from historical `SIGHASH_SINGLE` at `index == 2`
    //   -> `Decision::Reject` with `SignedFinding::RepeatedNonce(0)`.
    let unsigned_new = Tx {
        version: 2,
        inputs: vec![bip143_input(
            "36641869ca081e70f394c6948e8af409e18b619df2ed74aa106c1ca29787b96e",
            1,
            0xffff_fffd,
        )],
        outputs: vec![TxOut {
            value: 99_000,
            script: script.clone(),
        }],
        locktime: 0,
    };
    let approved =
        Approved::from_parts(unsigned_new.clone(), vec![funding_utxo.clone()], 5_000).unwrap();
    let d_new = bip143(&unsigned_new, 0, &script_code, funding_utxo.value, 0x01).unwrap();

    assert_eq!(
        to_hex(&d_new),
        "599854de0ad377938a5e9230b978e9437ee4b9da6fb84b2bc9c50b24252011d2"
    );
    let mut fresh_signed = unsigned_new.clone();
    fresh_signed.inputs[0].witness = sign_ecdsa_with_nonce(&secret, &pubkey, &d_new, 3, 0x01);
    let past = [EarlierTx {
        tx: &past_tx,
        funding: past_funding.iter().map(Option::as_ref).collect(),
        confirmed: true,
    }];
    let ok = check_signed_with_history(&approved, &fresh_signed.serialize(), &[], Some(&past));
    assert_eq!(ok.decision, Decision::Matched, "{:?}", ok.findings);

    let mut repeat_signed = unsigned_new;
    repeat_signed.inputs[0].witness = sign_ecdsa_with_nonce(&secret, &pubkey, &d_new, 2, 0x01);
    let bad = check_signed_with_history(&approved, &repeat_signed.serialize(), &[], Some(&past));
    assert_eq!(bad.decision, Decision::Reject);
    assert_eq!(bad.findings, vec![SignedFinding::RepeatedNonce(0)]);
}

#[test]
fn bip341_input_index_spent_len_sighash_single_and_hash_type_limits() {
    // Load the official published 9-input, 2-output transaction and UTXOs from
    // BIP 341 `wallet-test-vectors.json`.
    let doc: Value = serde_json::from_str(&repo_file(
        "crates/aegis-check/tests/data/bip341_wallet_test_vectors.json",
    ))
    .unwrap();
    let kp = &doc["keyPathSpending"][0];
    let tx = parse_tx(&hex(kp["given"]["rawUnsignedTx"].as_str().unwrap()), false).unwrap();
    let spent: Vec<TxOut> = kp["given"]["utxosSpent"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| TxOut {
            value: u["amountSats"].as_u64().unwrap(),
            script: hex(u["scriptPubKey"].as_str().unwrap()),
        })
        .collect();
    assert_eq!(tx.inputs.len(), 9);
    assert_eq!(tx.outputs.len(), 2);
    assert_eq!(spent.len(), 9);

    // 1. Empty inputs and empty `spent`: index 0 must return None.
    let empty_tx = Tx {
        version: 2,
        inputs: Vec::new(),
        outputs: tx.outputs.clone(),
        locktime: 0,
    };
    assert_eq!(bip341_message(&empty_tx, 0, &[], 0x00), None);
    assert_eq!(bip341(&empty_tx, 0, &[], 0x00), None);

    // 2. `spent.len()` limits around `tx.inputs.len() == 9`: 8 (n-1), 9 (n), 10 (n+1).
    assert_eq!(bip341_message(&tx, 0, &spent[..8], 0x00), None);
    assert_eq!(bip341(&tx, 0, &spent[..8], 0x00), None);
    assert!(bip341(&tx, 0, &spent, 0x00).is_some());
    let mut spent10 = spent.clone();
    spent10.push(spent[0].clone());
    assert_eq!(bip341_message(&tx, 0, &spent10, 0x00), None);
    assert_eq!(bip341(&tx, 0, &spent10, 0x00), None);

    // 3. Input `index` limits around `tx.inputs.len() == 9`:
    //    8 (n-1), 9 (n), 10 (n+1), and usize::MAX.
    //    - index 8, hashType 0x81 is published BIP 341 case 6;
    //    - index 8, hashType 0x00 computed independently in Python from BIP 341.
    assert_eq!(
        to_hex(&bip341(&tx, 8, &spent, 0x81).unwrap()),
        "cccb739eca6c13a8a89e6e5cd317ffe55669bbda23f2fd37b0f18755e008edd2"
    );
    assert_eq!(
        to_hex(&bip341(&tx, 8, &spent, 0x00).unwrap()),
        "32d9aca9936a4e015c50bdb75c6861d202ec92a4b0fd7c39e7086320e88ae4d9"
    );
    for out_of_range in [9usize, 10, usize::MAX] {
        for ht in [0x00u8, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83] {
            assert_eq!(bip341_message(&tx, out_of_range, &spent, ht), None);
            assert_eq!(bip341(&tx, out_of_range, &spent, ht), None);
        }
    }

    // 4. `SIGHASH_SINGLE` (0x03 and 0x83) output-index limits around
    //    `tx.outputs.len() == 2` (unlike BIP 143, BIP 341 refuses `index >= 2`):
    //    - index 1 (n - 1): Some(...) for both 0x03 and 0x83;
    //    - index 2 (n, valid input) and index 3 (n + 1, valid input): None for
    //      0x03 and 0x83, while non-SINGLE hash types remain Some(...).
    assert_eq!(
        to_hex(&bip341(&tx, 1, &spent, 0x03).unwrap()),
        "a254c3c74ae6f2bef569768f67513e238b8e4b70711b2e1fe3dbeaf91e7c303f"
    );
    assert_eq!(
        to_hex(&bip341(&tx, 1, &spent, 0x83).unwrap()),
        "325a644af47e8a5a2591cda0ab0723978537318f10e6a63d4eed783b96a71a4d"
    );
    for idx in [2usize, 3] {
        assert_eq!(bip341_message(&tx, idx, &spent, 0x03), None);
        assert_eq!(bip341(&tx, idx, &spent, 0x03), None);
        assert_eq!(bip341_message(&tx, idx, &spent, 0x83), None);
        assert_eq!(bip341(&tx, idx, &spent, 0x83), None);
        for non_single in [0x00u8, 0x01, 0x02, 0x81, 0x82] {
            assert!(
                bip341(&tx, idx, &spent, non_single).is_some(),
                "idx={idx} ht={non_single:#x}"
            );
        }
    }
    assert_eq!(
        to_hex(&bip341(&tx, 2, &spent, 0x00).unwrap()),
        "a9d8b6c412d4ee3716b2e8869753e500f96296561e3e9d8b4868aef5217a469a"
    );

    // 5. `hash_type` validity boundaries around `0x00..=0x03 | 0x81..=0x83`:
    //    0x03 (valid), 0x04 (n+1, refused), 0x7f (refused), 0x80 (n-1,
    //    ANYONECANPAY|DEFAULT, refused by BIP 341), 0x81 (valid), 0x83 (valid),
    //    0x84 (n+1, refused), 0xff (refused).
    for valid_ht in [0x00u8, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83] {
        assert!(bip341(&tx, 0, &spent, valid_ht).is_some());
    }
    for invalid_ht in [0x04u8, 0x05, 0x20, 0x41, 0x7f, 0x80, 0x84, 0x85, 0xc1, 0xff] {
        assert_eq!(bip341_message(&tx, 0, &spent, invalid_ht), None);
        assert_eq!(bip341(&tx, 0, &spent, invalid_ht), None);
    }
}
