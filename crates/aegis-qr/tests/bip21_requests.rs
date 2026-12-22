//! Behavioural and spec-boundary tests for `aegis_qr::bip21` (§5.2 payment
//! request scanning), derived from:
//! - `BIP 21` (`bitcoin:` URI scheme, query grammar, `req-*`)
//! - `BIP 173` / `BIP 350` (`bc1`, `tb1` single-case Bech32 charset; `bcrt1` is
//!   Bitcoin Core's regtest prefix, not in either BIP)
//! - `RFC 3986` / `RFC 3629` (percent-encoding and UTF-8 byte sequences)
//! - Unicode Bidirectional Algorithm (`UAX #9`) override/isolate controls
//!
//! Refusing those controls, and `/` or `:` in a query key, is this decoder's own
//! stricter rule: BIP 21 allows both.

use aegis_qr::bip21::{is_bip21, parse_bip21, Bip21Error};

#[test]
fn bip21_prefix_detection_is_case_insensitive_and_trimmed() {
    assert!(is_bip21("bitcoin:"));
    assert!(is_bip21(
        "  \t\nBiTcOiN:175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W\r\n"
    ));
    assert!(!is_bip21(""));
    assert!(!is_bip21("bitcoi:"));
    assert!(!is_bip21("bitcoin;175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W"));
    assert!(!is_bip21(
        "ethereum:0x0000000000000000000000000000000000000000"
    ));
}

#[test]
fn bip21_validates_mainnet_testnet_regtest_bech32_and_base58_charsets() {
    // The BIP 173 mainnet/testnet P2WPKH examples, and the same key hash under the regtest
    // prefix (checksum computed separately), containing '0' (forbidden in Base58).
    for valid_addr in [
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        "TB1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KXPJZSX",
        "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
        "BCRT1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KYGT080",
        "175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W",
        "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
    ] {
        let parsed = parse_bip21(&format!("bitcoin:{valid_addr}")).expect(valid_addr);
        assert_eq!(parsed.address, valid_addr);
    }

    // Bare Bech32 HRPs without data, Bech32 forbidden data characters ('1', 'b', 'i', 'o'),
    // HRP-vs-data mixed case, and Base58 forbidden characters ('0', 'O', 'I', 'l') are refused.
    for bad_addr in [
        "",
        "bc1",
        "BC1",
        "tb1",
        "TB1",
        "bcrt1",
        "BCRT1",
        "bc1q1",
        "tb1qb",
        "bcrt1qi",
        "bc1qo",
        "BC1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        "bc1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        "TB1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
        "BCRT1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
        "175tWpb8K1S7NmH4Zx6rewF9WQrcZv2450",
        "175tWpb8K1S7NmH4Zx6rewF9WQrcZv245O",
        "175tWpb8K1S7NmH4Zx6rewF9WQrcZv245I",
        "175tWpb8K1S7NmH4Zx6rewF9WQrcZv245l",
    ] {
        assert_eq!(
            parse_bip21(&format!("bitcoin:{bad_addr}")),
            Err(Bip21Error::EmptyOrInvalidAddress),
            "accepted invalid address {bad_addr:?}"
        );
    }
}

#[test]
fn bip21_query_syntax_enforces_ascii_bounds_key_charset_and_equals_rules() {
    let addr = "175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W";

    assert_eq!(parse_bip21(""), Err(Bip21Error::Size));
    assert_eq!(parse_bip21("   \t\n  "), Err(Bip21Error::Size));
    assert_eq!(parse_bip21("lightning:lnbc10u1p0"), Err(Bip21Error::Syntax));
    assert_eq!(
        parse_bip21(&format!("bitcoin:/{addr}")),
        Err(Bip21Error::Syntax)
    );

    // Raw URI ASCII byte boundaries: 0x20 (' ') and 0x7F (DEL) and raw UTF-8 >= 0x80 fail,
    // while 0x21 ('!') and 0x7E ('~') succeed.
    let printable_bounds = parse_bip21(&format!("bitcoin:{addr}?label=!~&x-1_2.3=ok1")).unwrap();
    assert_eq!(printable_bounds.label.as_deref(), Some("!~"));

    for bad_raw_uri in [
        format!("bitcoin:{addr}?label=a b"),
        format!("bitcoin:{addr}?label=a\x1fb"),
        format!("bitcoin:{addr}?label=a\x7fb"),
        format!("bitcoin:{addr}?label=caf\u{e9}"),
        format!("bitcoin:{addr}?amount=1&&label=a"),
        format!("bitcoin:{addr}?&amount=1"),
        format!("bitcoin:{addr}?=1"),
        format!("bitcoin:{addr}?bad/key=1"),
        format!("bitcoin:{addr}?bad:key=1"),
    ] {
        assert_eq!(
            parse_bip21(&bad_raw_uri),
            Err(Bip21Error::Syntax),
            "accepted {bad_raw_uri:?}"
        );
    }

    // Known value-bearing keys require `=`, whereas empty `label=` and `message=` values succeed.
    assert_eq!(
        parse_bip21(&format!("bitcoin:{addr}?amount")),
        Err(Bip21Error::InvalidAmount)
    );
    assert_eq!(
        parse_bip21(&format!("bitcoin:{addr}?label")),
        Err(Bip21Error::Syntax)
    );
    assert_eq!(
        parse_bip21(&format!("bitcoin:{addr}?message")),
        Err(Bip21Error::Syntax)
    );

    let empty_meta = parse_bip21(&format!("bitcoin:{addr}?label=&message=")).unwrap();
    assert_eq!(empty_meta.label.as_deref(), Some(""));
    assert_eq!(empty_meta.message.as_deref(), Some(""));

    // Optional unknown parameters still have their percent-encoding validated.
    assert_eq!(
        parse_bip21(&format!(
            "bitcoin:{addr}?pj=https%3A%2F%2Fexample.com&bad=%ZZ"
        )),
        Err(Bip21Error::PercentEncoding)
    );
    assert_eq!(
        parse_bip21(&format!("bitcoin:{addr}?pj=%E2%80%AE")),
        Err(Bip21Error::PercentEncoding)
    );
}

#[test]
fn bip21_percent_decoding_rejects_every_bidi_line_and_hex_escape_abuse() {
    let addr = "175tWpb8K1S7NmH4Zx6rewF9WQrcZv245W";

    // Both lowercase and uppercase hex nibbles across 0-9, a-f, A-F decode to exact UTF-8.
    // %c3%89 = U+00C9 ('É'), %c3%af = U+00EF ('ï'), %E2%82%AC = U+20AC ('€'), %30%39 = "09".
    let ok = parse_bip21(&format!(
        "bitcoin:{addr}?label=%c3%89%c3%af%20%E2%82%AC%30%39&message=%41%46%61%66"
    ))
    .unwrap();
    assert_eq!(ok.label.as_deref(), Some("\u{c9}\u{ef} \u{20ac}09"));
    assert_eq!(ok.message.as_deref(), Some("AFaf"));

    // Benign neighboring Unicode code points right next to the blocked ranges remain allowed:
    // U+061B (%D8%9B), U+200D (%E2%80%8D), U+2010 (%E2%80%90), U+2027 (%E2%80%A7),
    // U+202F (%E2%80%AF), and U+2060 (%E2%81%A0).
    let neighbors = parse_bip21(&format!(
        "bitcoin:{addr}?label=%D8%9B%E2%80%8D%E2%80%90%E2%80%A7%E2%80%AF%E2%81%A0"
    ))
    .unwrap();
    assert_eq!(
        neighbors.label.as_deref(),
        Some("\u{061b}\u{200d}\u{2010}\u{2027}\u{202f}\u{2060}")
    );

    // Truncated `%` escapes, out-of-range hex nibbles, and every UAX #9 BiDi / line-break code point.
    for bad_val in [
        "%",
        "%2",
        "trail%",
        "trail%A",
        "%G0",
        "%0G",
        "%g0",
        "%0g",
        "%/0",
        "%0/",
        "%:0",
        "%0:",
        "%@0",
        "%0@",
        "%`0",
        "%0`",
        "%7F",       // U+007F DELETE (ASCII control)
        "%D8%9C",    // U+061C ARABIC LETTER MARK
        "%E2%80%8E", // U+200E LEFT-TO-RIGHT MARK
        "%E2%80%8F", // U+200F RIGHT-TO-LEFT MARK
        "%E2%80%A8", // U+2028 LINE SEPARATOR
        "%E2%80%A9", // U+2029 PARAGRAPH SEPARATOR
        "%E2%80%AA", // U+202A LEFT-TO-RIGHT EMBEDDING
        "%E2%80%AB", // U+202B RIGHT-TO-LEFT EMBEDDING
        "%E2%80%AC", // U+202C POP DIRECTIONAL FORMATTING
        "%E2%80%AD", // U+202D LEFT-TO-RIGHT OVERRIDE
        "%E2%80%AE", // U+202E RIGHT-TO-LEFT OVERRIDE
        "%E2%81%A6", // U+2066 LEFT-TO-RIGHT ISOLATE
        "%E2%81%A7", // U+2067 RIGHT-TO-LEFT ISOLATE
        "%E2%81%A8", // U+2068 FIRST STRONG ISOLATE
        "%E2%81%A9", // U+2069 POP DIRECTIONAL ISOLATE
    ] {
        assert_eq!(
            parse_bip21(&format!("bitcoin:{addr}?message={bad_val}")),
            Err(Bip21Error::PercentEncoding),
            "accepted forbidden escape {bad_val}"
        );
    }
}
