//! Independent known-answer, network-isolation, and `n-1 / n / n+1` boundary
//! tests for `base58check_decode`, `decode_base58check`, and `decode_address`.

use aegis_check::address::{
    address, base58check_decode, decode_address, decode_base58check, Network,
};
use aegis_check::rules::script_kind;

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

const ALL_NETWORKS: [Network; 4] = [
    Network::Mainnet,
    Network::Testnet,
    Network::Signet,
    Network::Regtest,
];

/// Published and independently computed Base58Check P2PKH / P2SH vectors:
/// `(network, base58check_address, expected_locking_script_hex)`.
const PUBLISHED_BASE58_VECTORS: &[(Network, &str, &str)] = &[
    // Satoshi Genesis block coinbase P2PKH (block 0).
    (
        Network::Mainnet,
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        "76a91462e907b15cbf27d5425399ebf6f0fb50ebb88f1888ac",
    ),
    // Bitcoin Wiki "Technical background of version 1 Bitcoin addresses".
    (
        Network::Mainnet,
        "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM",
        "76a914010966776006953d5567439e5e39f86a0d273bee88ac",
    ),
    // Mainnet P2PKH with 20 zero hash bytes -> 21 leading '1's (27 chars).
    (
        Network::Mainnet,
        "1111111111111111111114oLvT2",
        "76a914000000000000000000000000000000000000000088ac",
    ),
    // Mainnet P2PKH with 20 0xff hash bytes (34 chars).
    (
        Network::Mainnet,
        "1QLbz7JHiBTspS962RLKV8GndWFwi5j6Qr",
        "76a914ffffffffffffffffffffffffffffffffffffffff88ac",
    ),
    // Published Mainnet P2SH (BIP 13 / Bitcoin Core key_io_valid).
    (
        Network::Mainnet,
        "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
        "a914b472a266d0bd89c13706a4132ccfb16f7c3b9fcb87",
    ),
    // Mainnet P2SH all-zero and all-0xff 20-byte script hashes.
    (
        Network::Mainnet,
        "31h1vYVSYuKP6AhS86fbRdMw9XHieotbST",
        "a914000000000000000000000000000000000000000087",
    ),
    (
        Network::Mainnet,
        "3R2cuenjG5nFubqX9Wzuukdin2YfBbQ6Kw",
        "a914ffffffffffffffffffffffffffffffffffffffff87",
    ),
    // Testnet / Signet / Regtest P2PKH (0x6f): leading 'm' and leading 'n'.
    (
        Network::Testnet,
        "mfcSEPR8EkJrpX91YkTJ9iscdAzppJrG9j",
        "76a914010966776006953d5567439e5e39f86a0d273bee88ac",
    ),
    (
        Network::Signet,
        "n4rZHAPGXCu8bYchjzJhK3V7VVreascJxe",
        "76a914ffffffffffffffffffffffffffffffffffffffff88ac",
    ),
    // Testnet / Signet / Regtest P2SH (0xc4): exact 35-char upper bound.
    (
        Network::Testnet,
        "2MsFDzHRUAMpjHxKyoEHU3aMCMsVtMqs1PV",
        "a914000000000000000000000000000000000000000087",
    ),
    (
        Network::Regtest,
        "2NGapyPiksYHc7PU4pecnXhcyzNkq1wvz5p",
        "a914ffffffffffffffffffffffffffffffffffffffff87",
    ),
];

#[test]
fn published_base58check_addresses_decode_and_round_trip() {
    for &(net, addr, script_hex) in PUBLISHED_BASE58_VECTORS {
        let expected = unhex(script_hex);
        assert!(script_kind(&expected).standard(), "{addr}");
        assert_eq!(
            decode_base58check(net, addr).as_deref(),
            Some(expected.as_slice()),
            "decode_base58check failed for {addr} on {net:?}"
        );
        assert_eq!(
            decode_address(net, addr).as_deref(),
            Some(expected.as_slice()),
            "decode_address failed for {addr} on {net:?}"
        );
        assert_eq!(
            address(net, &expected).as_deref(),
            Some(addr),
            "round-trip address() mismatch for {addr}"
        );
    }
}

#[test]
fn strict_network_isolation_across_all_four_networks() {
    // Mainnet Base58Check P2PKH and P2SH must be refused on Testnet, Signet, Regtest.
    for main_addr in [
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
    ] {
        assert!(decode_address(Network::Mainnet, main_addr).is_some());
        for test_net in [Network::Testnet, Network::Signet, Network::Regtest] {
            assert_eq!(
                decode_base58check(test_net, main_addr),
                None,
                "{main_addr} must fail on {test_net:?}"
            );
            assert_eq!(
                decode_address(test_net, main_addr),
                None,
                "{main_addr} must fail on {test_net:?}"
            );
        }
    }

    // Testnet/Signet/Regtest Base58Check (0x6f / 0xc4) must be refused on Mainnet
    // and accepted across the three test networks that share (0x6f, 0xc4).
    for test_b58 in [
        "mfcSEPR8EkJrpX91YkTJ9iscdAzppJrG9j",
        "n4rZHAPGXCu8bYchjzJhK3V7VVreascJxe",
        "2MsFDzHRUAMpjHxKyoEHU3aMCMsVtMqs1PV",
        "2NGapyPiksYHc7PU4pecnXhcyzNkq1wvz5p",
    ] {
        assert_eq!(decode_base58check(Network::Mainnet, test_b58), None);
        assert_eq!(decode_address(Network::Mainnet, test_b58), None);
        for test_net in [Network::Testnet, Network::Signet, Network::Regtest] {
            assert!(
                decode_address(test_net, test_b58).is_some(),
                "{test_b58} should decode on {test_net:?}"
            );
        }
    }

    // SegWit HRPs distinguish Testnet/Signet ("tb") from Regtest ("bcrt") and Mainnet ("bc").
    let tb_v0 = "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7";
    let tb_v1_upper = "TB1PQQQQP399ET2XYGDJ5XREQHJJVCMZHXW4AYWXECJDZEW6HYLGVSESF3HN0C";
    for tb in [tb_v0, tb_v1_upper] {
        assert!(decode_address(Network::Testnet, tb).is_some());
        assert!(decode_address(Network::Signet, tb).is_some());
        assert_eq!(decode_address(Network::Mainnet, tb), None);
        assert_eq!(decode_address(Network::Regtest, tb), None);
    }

    let bcrt = "bcrt1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5phstwt";
    let bcrt_upper = "BCRT1QQYPQXPQ9QCRSSZG2PVXQ6RS0ZQG3YYC5PHSTWT";
    for r in [bcrt, bcrt_upper] {
        assert_eq!(
            decode_address(Network::Regtest, r),
            Some(unhex("00140102030405060708090a0b0c0d0e0f1011121314"))
        );
        for other in [Network::Mainnet, Network::Testnet, Network::Signet] {
            assert_eq!(decode_address(other, r), None, "{r} on {other:?}");
        }
    }
}

#[test]
fn unified_decode_address_handles_bip173_and_bip350_vectors() {
    // Lowercase and all-uppercase (QR alphanumeric mode) BIP 173 / BIP 350 vectors.
    let p2wpkh = unhex("0014751e76e8199196d454941c45d1b3a323f1433bd6");
    assert_eq!(
        decode_address(
            Network::Mainnet,
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
        ),
        Some(p2wpkh.clone())
    );
    assert_eq!(
        decode_address(
            Network::Mainnet,
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4"
        ),
        Some(p2wpkh)
    );
    assert_eq!(
        decode_address(Network::Mainnet, "BC1SW50QGDZ25J"),
        Some(unhex("6002751e"))
    );

    // Mixed-case Bech32 / Bech32m must be rejected even when checksum matches.
    for mixed in [
        "Bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sL5k7",
        "bcrt1Qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5phstwt",
    ] {
        for net in ALL_NETWORKS {
            assert_eq!(decode_address(net, mixed), None, "mixed-case {mixed}");
        }
    }

    // Wrong Bech32/Bech32m variant (v1 encoded as Bech32, v0 encoded as Bech32m).
    for wrong_variant in [
        "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7k7grplx",
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kemeawh",
    ] {
        assert_eq!(decode_address(Network::Mainnet, wrong_variant), None);
    }
}

#[test]
fn base58check_checksum_alphabet_whitespace_and_length_boundaries() {
    // 1. Single-character mutations across first, middle, and final characters break sha256d.
    for &(_net, addr, _hex) in PUBLISHED_BASE58_VECTORS {
        for idx in [0, addr.len() / 2, addr.len() - 1] {
            let mut bytes = addr.as_bytes().to_vec();
            bytes[idx] = if bytes[idx] == b'2' { b'3' } else { b'2' };
            let mutated = String::from_utf8(bytes).unwrap();
            assert_eq!(
                base58check_decode(&mutated),
                None,
                "mutated {mutated} at {idx} should fail checksum"
            );
            for net in ALL_NETWORKS {
                assert_eq!(decode_address(net, &mutated), None);
            }
        }
    }

    // 2. Raw decoded byte length boundary: 4 raw bytes (< 5) vs 5 raw bytes (1 version + 4 check).
    assert_eq!(base58check_decode("2VfUX"), None); // 4 raw bytes [1, 2, 3, 4]
    assert_eq!(base58check_decode("11111"), None); // 5 zero bytes -> bad sha256d checksum
    assert_eq!(base58check_decode("1Wh4bh"), Some((0x00, Vec::new()))); // 5 raw bytes, valid check
    assert_eq!(decode_base58check(Network::Mainnet, "1Wh4bh"), None); // 0-byte payload != 20

    // 3. Address payload length n-1 / n / n+1 boundaries with valid sha256d checksums:
    //    19 zero bytes (n-1), 20 zero bytes (n), and 21 zero bytes (n+1, e.g. extra leading '1').
    let p19 = "111111111111111111117K4nzc";
    let p20 = "1111111111111111111114oLvT2";
    let p21 = "11111111111111111111116iowaD";
    assert_eq!(base58check_decode(p19), Some((0x00, vec![0u8; 19])));
    assert_eq!(base58check_decode(p20), Some((0x00, vec![0u8; 20])));
    assert_eq!(base58check_decode(p21), Some((0x00, vec![0u8; 21])));
    assert_eq!(decode_base58check(Network::Mainnet, p19), None);
    assert!(decode_base58check(Network::Mainnet, p20).is_some());
    assert_eq!(decode_base58check(Network::Mainnet, p21), None);
    assert_eq!(decode_address(Network::Mainnet, p19), None);
    assert_eq!(decode_address(Network::Mainnet, p21), None);

    // 4. Valid WIF private key (version 0x80, 33-byte payload, 52 chars) decodes at raw
    //    Base58Check layer but is strictly refused as an address on every network.
    let wif = "KwntMbt59tTsj8xqpqYqRRWufyjGunvhSyeMo3NTYpFYzZbXJ5Hp";
    let (wif_ver, wif_payload) = base58check_decode(wif).expect("valid WIF Base58Check");
    assert_eq!(wif_ver, 0x80);
    assert_eq!(wif_payload.len(), 33);
    for net in ALL_NETWORKS {
        assert_eq!(decode_base58check(net, wif), None);
        assert_eq!(decode_address(net, wif), None);
    }

    // 5. Address string length boundary: 35 chars accepted vs 36 chars refused.
    let len35 = "2NGapyPiksYHc7PU4pecnXhcyzNkq1wvz5p";
    let len36 = "21jAcBqGTR88EER9mnafczpNXefoZmKywUrK"; // valid check, ver 0x21, 21B payload
    assert_eq!(len35.len(), 35);
    assert_eq!(len36.len(), 36);
    assert!(decode_base58check(Network::Testnet, len35).is_some());
    assert_eq!(base58check_decode(len36), Some((0x21, vec![0x11; 21])));
    for net in ALL_NETWORKS {
        assert_eq!(decode_base58check(net, len36), None);
        assert_eq!(decode_address(net, len36), None);
    }

    // 6. General Base58Check length boundary: 128 chars accepted vs 129 chars refused.
    let len128_a = "22QYpbTX1dEXgoVBLVhHGpcFnnbX4JmzPZVPKYVm744gyhiWdESuZgLawq6q5HrtWXj5aL4ho9mToyNMpPgZ3XeLEu9cYAMcrEDeSVarrZd3JtGqxxLmrqDD2BcXof24";
    let len128_b = "1gtXEmSAwC8min5fmvbmMzyNXPfzuj74Vpkt1xHibL6X9DzTyE8SCvDjaw7Dk7AYR64pRqzSm2LdzcKURsXLXkFXj4hDGYVDzPsWZPqw6oQRxksmY39vSHy3ZdScFe1e";
    let len129 = "8ZbwNtvJd4LfE4JtwDogsAoCGcNV66XtDyH721TqRVdhCqHN3MhubLnbtSALbWkQiXUXKT4DpWMKVLEQThsdS6DrVoaPJMzW7RpKfirKLzEKWE5JVG3yV1K5FN4YiyEAT";
    assert_eq!(len128_a.len(), 128);
    assert_eq!(len128_b.len(), 128);
    assert_eq!(len129.len(), 129);
    assert_eq!(base58check_decode(len128_a), Some((0xff, vec![0xab; 88])));
    assert_eq!(base58check_decode(len128_b), Some((0x00, vec![0xab; 89])));
    assert_eq!(base58check_decode(len129), None);
    assert_eq!(base58check_decode(&"1".repeat(10_000)), None);

    // 7. Empty string, excluded Base58 lookalikes (0, O, I, l), whitespace, NUL, non-ASCII.
    for bad in [
        "",
        "06UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM",
        "O6UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM",
        "I6UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM",
        "l6UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM",
        " 16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM",
        "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM ",
        "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM\n",
        "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvM\t",
        "16Uw LL9Risc3QfPqBUvKofHmBQ7wMtjvM",
        "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjv\0",
        "16UwLL9Risc3QfPqBUvKofHmBQ7wMtjvµ",
    ] {
        assert_eq!(base58check_decode(bad), None, "{bad:?}");
        for net in ALL_NETWORKS {
            assert_eq!(decode_base58check(net, bad), None, "{bad:?} on {net:?}");
            assert_eq!(decode_address(net, bad), None, "{bad:?} on {net:?}");
        }
    }
}

#[test]
fn round_trip_identity_for_all_networks_and_script_templates() {
    let mut scripts: Vec<Vec<u8>> = Vec::new();
    for fill in [0x00u8, 0x01, 0x7f, 0x80, 0xfe, 0xff] {
        // P2PKH: 76 a9 14 <20B> 88 ac
        let mut p2pkh = vec![0x76, 0xa9, 0x14];
        p2pkh.extend([fill; 20]);
        p2pkh.extend_from_slice(&[0x88, 0xac]);
        scripts.push(p2pkh);

        // P2SH: a9 14 <20B> 87
        let mut p2sh = vec![0xa9, 0x14];
        p2sh.extend([fill; 20]);
        p2sh.push(0x87);
        scripts.push(p2sh);

        // P2WPKH: 00 14 <20B>
        let mut p2wpkh = vec![0x00, 0x14];
        p2wpkh.extend([fill; 20]);
        scripts.push(p2wpkh);

        // P2WSH: 00 20 <32B>
        let mut p2wsh = vec![0x00, 0x20];
        p2wsh.extend([fill; 32]);
        scripts.push(p2wsh);

        // P2TR: 51 20 <32B>
        let mut p2tr = vec![0x51, 0x20];
        p2tr.extend([fill; 32]);
        scripts.push(p2tr);
    }
    // Witness versions 1..=16 across valid BIP 141 program lengths 2..=40.
    for ver in 1u8..=16 {
        for len in [2usize, 16, 20, 32, 40] {
            let mut prog = vec![0x50 + ver, len as u8];
            prog.extend((0..len).map(|i| (i as u8).wrapping_mul(17).wrapping_add(ver)));
            scripts.push(prog);
        }
    }

    for net in ALL_NETWORKS {
        for script in &scripts {
            let encoded = address(net, script).expect("addressable script");
            assert_eq!(
                decode_address(net, &encoded).as_ref(),
                Some(script),
                "round-trip failed for {encoded} on {net:?}"
            );
            if encoded.starts_with("bc1")
                || encoded.starts_with("tb1")
                || encoded.starts_with("bcrt1")
            {
                let upper = encoded.to_ascii_uppercase();
                assert_eq!(
                    decode_address(net, &upper).as_ref(),
                    Some(script),
                    "uppercase QR round-trip failed for {upper} on {net:?}"
                );
            }
        }
    }
}
