//! Deterministic CBOR (`RFC 8949` §4.2.1) boundary and negative tests for
//! `aegis_qr::cbor`: canonical shortest-form integer heads across all five
//! integer widths, non-canonical and indefinite-length rejections, integer
//! width bounds, UTF-8 validation, and canonical boolean simple values.

use aegis_qr::cbor::{
    decode_bytes, encode_bytes, write_array_head, write_bool, write_bytes, write_head,
    write_map_head, write_tag, write_text, write_uint, CborError, Reader, MAJOR_ARRAY,
    MAJOR_BYTES, MAJOR_MAP, MAJOR_NEGATIVE, MAJOR_SIMPLE, MAJOR_TAG, MAJOR_TEXT, MAJOR_UNSIGNED,
};

#[test]
fn canonical_heads_round_trip_at_every_rfc8949_width_boundary() {
    // Exact RFC 8949 §3 / §4.2.1 canonical encodings for major type 0 (unsigned integers).
    let cases: &[(u64, &[u8])] = &[
        (0, &[0x00]),
        (23, &[0x17]),
        (24, &[0x18, 0x18]),
        (255, &[0x18, 0xFF]),
        (256, &[0x19, 0x01, 0x00]),
        (65_535, &[0x19, 0xFF, 0xFF]),
        (65_536, &[0x1A, 0x00, 0x01, 0x00, 0x00]),
        (0xFFFF_FFFF, &[0x1A, 0xFF, 0xFF, 0xFF, 0xFF]),
        (
            0x1_0000_0000,
            &[0x1B, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00],
        ),
        (
            u64::MAX,
            &[0x1B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        ),
    ];

    for &(val, expected_bytes) in cases {
        let mut buf = Vec::new();
        write_uint(&mut buf, val);
        assert_eq!(buf, expected_bytes, "write_uint({val})");

        let mut r = Reader::new(&buf);
        assert_eq!(r.peek_major(), Ok(MAJOR_UNSIGNED));
        assert_eq!(r.uint(), Ok(val));
        assert_eq!(r.finish(), Ok(()));
    }

    // Major-type placement (`major << 5`) across negative, bytes, text, array, map, tag, simple.
    assert_eq!(MAJOR_NEGATIVE, 1);
    let mut neg = Vec::new();
    write_head(&mut neg, MAJOR_NEGATIVE, 0);
    assert_eq!(neg, [0x20]);
    assert_eq!(Reader::new(&neg).peek_major(), Ok(MAJOR_NEGATIVE));

    let mut items = Vec::new();
    write_array_head(&mut items, 4);
    write_map_head(&mut items, 1);
    write_tag(&mut items, 40303);
    write_text(&mut items, "IETF");
    write_bytes(&mut items, &[1, 2, 3]);
    write_bool(&mut items, false);
    write_bool(&mut items, true);

    let mut r = Reader::new(&items);
    assert_eq!(r.peek_major(), Ok(MAJOR_ARRAY));
    assert_eq!(r.array_head(), Ok(4));
    assert_eq!(r.peek_major(), Ok(MAJOR_MAP));
    assert_eq!(r.map_head(), Ok(1));
    assert_eq!(r.peek_major(), Ok(MAJOR_TAG));
    assert_eq!(r.tag(), Ok(40303));
    assert_eq!(r.peek_major(), Ok(MAJOR_TEXT));
    assert_eq!(r.text(), Ok("IETF"));
    assert_eq!(r.peek_major(), Ok(MAJOR_BYTES));
    assert_eq!(r.bytes(), Ok(&[1, 2, 3][..]));
    assert_eq!(r.peek_major(), Ok(MAJOR_SIMPLE));
    assert_eq!(r.bool(), Ok(false));
    assert_eq!(r.bool(), Ok(true));
    assert_eq!(r.finish(), Ok(()));

    // `encode_bytes` / `decode_bytes` at 23 vs 24 bytes.
    for len in [0usize, 23, 24, 256] {
        let payload = vec![0x5au8; len];
        let encoded = encode_bytes(&payload);
        assert_eq!(decode_bytes(&encoded), Ok(payload.as_slice()));
    }
}

#[test]
fn non_canonical_overlong_and_indefinite_heads_are_refused() {
    let non_canonical_uints: &[&[u8]] = &[
        &[0x18, 0x00],                                           // 0 in 1-byte head
        &[0x18, 0x17],                                           // 23 in 1-byte head (min is 24)
        &[0x19, 0x00, 0x18],                                     // 24 in 2-byte head
        &[0x19, 0x00, 0xFF],                                     // 255 in 2-byte head (min is 256)
        &[0x1A, 0x00, 0x00, 0xFF, 0xFF],                         // 65535 in 4-byte head (min is 65536)
        &[0x1B, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF], // u32::MAX in 8-byte head
        &[0x1C],                                                 // reserved info 28
        &[0x1D],                                                 // reserved info 29
        &[0x1E],                                                 // reserved info 30
        &[0x1F],                                                 // indefinite / malformed info 31
    ];

    for &raw in non_canonical_uints {
        assert_eq!(
            Reader::new(raw).uint(),
            Err(CborError::NonCanonical),
            "{raw:02x?}"
        );
    }

    // Indefinite-length byte string (`0x5F ... 0xFF`) and indefinite array (`0x9F ... 0xFF`).
    assert_eq!(
        decode_bytes(&[0x5F, 0x41, 0x00, 0xFF]),
        Err(CborError::NonCanonical)
    );
    assert_eq!(
        Reader::new(&[0x9F, 0xFF]).array_head(),
        Err(CborError::NonCanonical)
    );
}

#[test]
fn integer_narrowing_truncation_type_mismatch_utf8_and_trailing_checks() {
    // `uint8` n / n+1 around 255, and `uint32` n / n+1 around u32::MAX.
    let mut b255 = Vec::new();
    write_uint(&mut b255, 255);
    assert_eq!(Reader::new(&b255).uint8(), Ok(255));

    let mut b256 = Vec::new();
    write_uint(&mut b256, 256);
    assert_eq!(Reader::new(&b256).uint8(), Err(CborError::Overflow));

    let mut u32_max = Vec::new();
    write_uint(&mut u32_max, u32::MAX as u64);
    assert_eq!(Reader::new(&u32_max).uint32(), Ok(u32::MAX));

    let mut u32_over = Vec::new();
    write_uint(&mut u32_over, u32::MAX as u64 + 1);
    assert_eq!(Reader::new(&u32_over).uint32(), Err(CborError::Overflow));

    // Truncated heads and truncated / `usize::MAX`-overflowing string bodies.
    assert_eq!(Reader::new(&[]).peek_major(), Err(CborError::Truncated));
    for truncated in [
        &[][..],
        &[0x18][..],
        &[0x19, 0x01][..],
        &[0x1A, 0x00, 0x01, 0x00][..],
        &[0x1B, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00][..],
    ] {
        assert_eq!(
            Reader::new(truncated).uint(),
            Err(CborError::Truncated),
            "{truncated:02x?}"
        );
    }
    assert_eq!(
        Reader::new(&[0x43, 0x01, 0x02]).bytes(),
        Err(CborError::Truncated)
    );
    assert_eq!(
        Reader::new(&[0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]).bytes(),
        Err(CborError::Truncated)
    );

    // Wrong major types across readers.
    assert_eq!(Reader::new(&[0x40]).uint(), Err(CborError::UnexpectedType));
    assert_eq!(Reader::new(&[0x60]).bytes(), Err(CborError::UnexpectedType));
    assert_eq!(Reader::new(&[0x40]).text(), Err(CborError::UnexpectedType));
    assert_eq!(
        Reader::new(&[0xA0]).array_head(),
        Err(CborError::UnexpectedType)
    );
    assert_eq!(
        Reader::new(&[0x80]).map_head(),
        Err(CborError::UnexpectedType)
    );
    assert_eq!(Reader::new(&[0x00]).tag(), Err(CborError::UnexpectedType));

    // Invalid UTF-8 in major-3 text string (`0x62` = 2-byte text string `[0xFF, 0xFE]`).
    assert_eq!(
        Reader::new(&[0x62, 0xFF, 0xFE]).text(),
        Err(CborError::InvalidUtf8)
    );

    // Trailing bytes after top-level item.
    assert_eq!(
        decode_bytes(&[0x41, 0xAA, 0x00]),
        Err(CborError::TrailingData)
    );
}

#[test]
fn cbor_boolean_reader_distinguishes_canonical_noncanonical_and_other_simple_values() {
    assert_eq!(Reader::new(&[0xF4]).bool(), Ok(false));
    assert_eq!(Reader::new(&[0xF5]).bool(), Ok(true));

    // Non-simple major type.
    assert_eq!(Reader::new(&[0x01]).bool(), Err(CborError::UnexpectedType));

    // Other 1-byte simple values: simple(0), simple(19), null (0xF6), undefined (0xF7).
    for b in [0xE0u8, 0xF3, 0xF6, 0xF7] {
        assert_eq!(
            Reader::new(&[b]).bool(),
            Err(CborError::UnexpectedType),
            "0x{b:02x}"
        );
    }

    // Two-byte simple value `0xF8 <val>`: truncated when missing `<val>`,
    // `NonCanonical` for `<val> < 32` (RFC 8949 §3.3), and `UnexpectedType` for `<val> >= 32`.
    assert_eq!(Reader::new(&[0xF8]).bool(), Err(CborError::Truncated));
    for v in [0u8, 20, 21, 31] {
        assert_eq!(
            Reader::new(&[0xF8, v]).bool(),
            Err(CborError::NonCanonical),
            "0xF8 {v}"
        );
    }
    for v in [32u8, 255] {
        assert_eq!(
            Reader::new(&[0xF8, v]).bool(),
            Err(CborError::UnexpectedType),
            "0xF8 {v}"
        );
    }

    // IEEE-754 floats (info 25..=27), reserved simple heads (28..=30), and break stop code (31).
    for head in [0xF9u8, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF] {
        assert_eq!(
            Reader::new(&[head]).bool(),
            Err(CborError::NonCanonical),
            "0x{head:02x}"
        );
    }
}
