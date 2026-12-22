//! Behavioural and spec-boundary tests for `ur`, `bbqr`, `fountain`, `scanner`,
//! `bytewords`, `text`, `crc32`, and `xoshiro`, derived from:
//! - `BCR-2020-005` (Uniform Resources) and `BCR-2020-012` (Bytewords)
//! - `BCR-2024-001` (Multipart UR fountain codes & Xoshiro256**)
//! - Coinkite `BBQr` specification (`H`, `2`, `Z` frame splitting & alignment)
//! - `RFC 4648` §10 (Base32 & Base64 canonical test vectors)
//! - `IEEE 802.3` / `ITU-T V.42` §8.1.1.6.2 (`CRC-32` standard check value)

use aegis_qr::bbqr::{self, BbqrDecoder, BbqrError, Encoding, FileType};
use aegis_qr::bytewords::{self, BytewordsError};
use aegis_qr::cbor::{self, CborError};
use aegis_qr::crc32::crc32;
use aegis_qr::fountain::{
    FountainDecoder, FountainEncoder, FountainError, FragmentChooser, Part, RandomSampler,
    MAX_SEQ_LEN,
};
use aegis_qr::text::{
    base32_decode, base32_encode, base64_decode, hex_decode, hex_decode_upper, hex_encode_upper,
    TextError,
};
use aegis_qr::ur::{self, is_payload_type, Ur, UrDecoder, UrEncoder, UrError};
use aegis_qr::xoshiro::{int_from_double, Xoshiro256};
use aegis_qr::{Payload, Progress, ScanError, Scanner, MAX_MESSAGE_LEN};

/// Maximum frame length accepted by `Scanner` (`2 * MAX_MESSAGE_LEN + 128`).
const MAX_FRAME_LEN: usize = 2 * MAX_MESSAGE_LEN + 128;

#[test]
fn ur_type_checks_sequence_bounds_and_decoder_state_transitions() {
    for valid in ["crypto-psbt", "CRYPTO-PSBT", "psbt", "PSBT"] {
        assert!(is_payload_type(valid));
    }
    for invalid in ["", "bytes", "crypto-account", "psbt2"] {
        assert!(!is_payload_type(invalid));
    }

    // `Ur::psbt()` directly rejects non-PSBT UR types with `UnsupportedType`.
    let non_psbt_ur = Ur {
        ur_type: "bytes".to_string(),
        cbor: cbor::encode_bytes(b"psbt\xff\x00"),
    };
    assert_eq!(non_psbt_ur.psbt(), Err(UrError::UnsupportedType));

    // Type character boundaries (`'a'-1`, `'z'+1`, `'0'-1`, `'9'+1`, `'_'`) are rejected.
    let valid_cbor = cbor::encode_bytes(b"psbt\xff");
    let valid_bw = bytewords::encode_minimal(&valid_cbor);
    assert!(ur::decode_single(&format!("ur:a0-9z/{valid_bw}")).is_ok());
    for bad_type in ["", "`a", "{a", "/a", ":a", "a_b"] {
        assert_eq!(
            ur::decode_single(&format!("ur:{bad_type}/{valid_bw}")),
            Err(UrError::Syntax),
            "type {bad_type:?}"
        );
    }

    // `parse_seq` and `decode_single` multipart edge cases:
    // - leading zeros (`1-01`), >10 digits, u32::MAX + 1 (`4294967296-1`), missing numbers -> Syntax
    // - `seq_len` mismatch between URI path and inner CBOR part -> Mismatch
    // - `seq_len == 1` with bad checksum -> Fountain(Checksum); `seq_num == 0` -> Fountain(InvalidPart)
    // - `seq_len == 2` passed to `decode_single` -> Syntax
    let p_one = Part {
        seq_num: 1,
        seq_len: 1,
        message_len: valid_cbor.len(),
        checksum: crc32(&valid_cbor),
        data: valid_cbor.clone(),
    };
    let bw_one = bytewords::encode_minimal(&p_one.to_cbor());
    for bad_seq in [
        "1",
        "1-",
        "-1",
        "01-1",
        "1-01",
        "1-2-3",
        "4294967296-1",
        "12345678901-1",
    ] {
        assert_eq!(
            ur::decode_single(&format!("ur:crypto-psbt/{bad_seq}/{bw_one}")),
            Err(UrError::Syntax),
            "seq {bad_seq:?}"
        );
    }

    // Path says `1-2`, inner part says `seq_num = 1, seq_len = 1` -> Mismatch.
    assert_eq!(
        UrDecoder::new().receive(&format!("ur:crypto-psbt/1-2/{bw_one}")),
        Err(UrError::Mismatch)
    );

    // `0-1` with `part.seq_num == 0` parses in `parse_seq` and is rejected by `FountainDecoder`.
    let mut p_zero = p_one.clone();
    p_zero.seq_num = 0;
    let bw_zero = bytewords::encode_minimal(&p_zero.to_cbor());
    assert_eq!(
        ur::decode_single(&format!("ur:crypto-psbt/0-1/{bw_zero}")),
        Err(UrError::Fountain(FountainError::InvalidPart))
    );

    let mut p_bad_crc = p_one;
    p_bad_crc.checksum ^= 1;
    let bw_bad_crc = bytewords::encode_minimal(&p_bad_crc.to_cbor());
    assert_eq!(
        ur::decode_single(&format!("ur:crypto-psbt/1-1/{bw_bad_crc}")),
        Err(UrError::Fountain(FountainError::Checksum))
    );

    let mut multi_enc =
        UrEncoder::psbt(&[b"psbt\xff".as_slice(), &[7u8; 25]].concat(), 10).unwrap();
    assert!(!multi_enc.is_single_part());
    let m1 = multi_enc.next_part();
    assert_eq!(ur::decode_single(&m1), Err(UrError::Syntax));

    // `UrDecoder`: a single-part frame arriving mid-multipart is refused (`Mismatch`),
    // a rejected first multipart frame does not lock `ur_type`, and post-completion `receive` is a no-op.
    let mut d = UrDecoder::new();
    assert_eq!(
        d.receive(&format!("ur:bytes/0-1/{bw_zero}")),
        Err(UrError::Fountain(FountainError::InvalidPart))
    );
    d.receive(&m1).unwrap();
    let single_psbt = ur::encode_single("crypto-psbt", &valid_cbor);
    assert_eq!(d.receive(&single_psbt), Err(UrError::Mismatch));
    while d.result().is_none() {
        d.receive(&multi_enc.next_part()).unwrap();
    }
    let finished = d.result().unwrap().clone();
    assert_eq!(d.receive("not even a ur"), Ok(()));
    assert_eq!(d.result(), Some(&finished));

    // Single-part `UrEncoder` reports `seq_len() == 1` and repeats the same frame in lower/upper case.
    let mut single_enc = UrEncoder::psbt(b"psbt\xff", 100).unwrap();
    assert!(single_enc.is_single_part());
    assert_eq!(single_enc.seq_len(), 1);
    let f_lower = single_enc.next_part();
    assert_eq!(single_enc.next_part(), f_lower);
    assert_eq!(single_enc.next_part_qr(), f_lower.to_ascii_uppercase());
}

#[test]
fn bbqr_enforces_base32_eight_char_frame_alignment_length_order_and_1295_frame_cap() {
    assert!(bbqr::is_bbqr("B$HP0100AB"));
    assert!(!bbqr::is_bbqr("b$HP0100AB"));
    assert!(!bbqr::is_bbqr("B"));

    // Lowercase base-36 digits in `total` or `index`, bad magic prefix, and `index == total` at ZZ.
    for bad_hdr in [
        "X$HP0100AB",
        "B#HP0100AB",
        "B$HP0a00AB",
        "B$HPa000AB",
        "B$HP020aAB",
        "B$HP02a0AB",
        "B$HPZZZZAB",
    ] {
        assert_eq!(
            BbqrDecoder::new().receive(bad_hdr),
            Err(BbqrError::Header),
            "{bad_hdr}"
        );
    }

    // Non-final Base32 (`2`) or Zlib (`Z`) frames must be a multiple of 8 characters (5 bytes),
    // even when a 2-character slice (`"MY"` = `b"f"`) decodes to whole bytes on its own.
    assert_eq!(
        BbqrDecoder::new().receive("B$2T0200MY"),
        Err(BbqrError::Mismatch)
    );
    assert_eq!(
        BbqrDecoder::new().receive("B$ZT0200MY"),
        Err(BbqrError::Mismatch)
    );

    // Final frame arriving AFTER frame 0 may be equal or shorter, never longer (`(false, true)`).
    let mut d = BbqrDecoder::new();
    d.receive("B$2T0200MZXW6YTB").unwrap(); // 8 chars = b"fooba"
    assert_eq!(
        d.receive("B$2T0201MZXW6YTBOI"), // 10 chars > 8 chars
        Err(BbqrError::Mismatch)
    );
    assert_eq!(d.progress(), Some((1, 2)));
    d.receive("B$2T0201MY").unwrap(); // 2 chars <= 8 chars
    assert_eq!(
        d.result(),
        Some(&(FileType::Transaction, b"foobaf".to_vec()))
    );
    // Once complete, further calls to `BbqrDecoder::receive` return `Ok(())` unchanged.
    assert_eq!(d.receive("garbage"), Ok(()));
    assert_eq!(
        d.result(),
        Some(&(FileType::Transaction, b"foobaf".to_vec()))
    );

    // Final frame arriving FIRST (out-of-order) requires earlier frames to be >= its length (`(true, false)`).
    let mut d_ooo = BbqrDecoder::new();
    d_ooo.receive("B$2T0201MZXW6YTBOI").unwrap(); // final frame: 10 chars
    assert_eq!(
        d_ooo.receive("B$2T0200MZXW6YTB"), // frame 0: 8 chars < 10 chars
        Err(BbqrError::Mismatch)
    );
    d_ooo.receive("B$2T0200MZXW6YTBMZXW6YTB").unwrap(); // frame 0: 16 chars >= 10 chars
    assert_eq!(
        d_ooo.result(),
        Some(&(FileType::Transaction, b"foobafoobafoobar".to_vec()))
    );

    // Corrupted Zlib stream fails `finish()` with `BbqrError::Inflate` and resets the decoder.
    let mut d_bad_z = BbqrDecoder::new();
    assert_eq!(d_bad_z.receive("B$ZT010077777777"), Err(BbqrError::Inflate));
    assert_eq!(d_bad_z.progress(), None);

    // `bbqr::split` exact boundaries: empty data, sub-alignment `max_data_chars`, and 1,295 vs 1,296 frames.
    assert!(bbqr::split(b"", FileType::Psbt, Encoding::Hex, 100).is_none());
    assert!(bbqr::split(b"x", FileType::Psbt, Encoding::Hex, 1).is_none());
    assert!(bbqr::split(b"x", FileType::Psbt, Encoding::Hex, 2).is_some());
    assert!(bbqr::split(b"fooba", FileType::Psbt, Encoding::Base32, 7).is_none());
    assert!(bbqr::split(b"fooba", FileType::Psbt, Encoding::Base32, 8).is_some());

    let data_1295: Vec<u8> = (0..1295).map(|i| (i % 251) as u8).collect();
    let frames_1295 =
        bbqr::split(&data_1295, FileType::Transaction, Encoding::Hex, 2).expect("1295 frames");
    assert_eq!(frames_1295.len(), 1295);
    assert!(frames_1295[0].starts_with("B$HTZZ00"));
    assert!(frames_1295[1294].starts_with("B$HTZZZY"));
    let mut d_1295 = BbqrDecoder::new();
    for f in &frames_1295 {
        d_1295.receive(f).unwrap();
    }
    assert_eq!(d_1295.result(), Some(&(FileType::Transaction, data_1295)));

    let data_1296 = vec![0xabu8; 1296];
    assert!(bbqr::split(&data_1296, FileType::Transaction, Encoding::Hex, 2).is_none());
}

#[test]
fn fountain_part_cbor_header_mismatches_duplicate_suppression_and_wrap_completion() {
    // `Part::from_cbor` rejects wrong array lengths, u32 overflows, and trailing bytes.
    let mut bad_len = Vec::new();
    cbor::write_array_head(&mut bad_len, 4);
    for _ in 0..4 {
        cbor::write_uint(&mut bad_len, 1);
    }
    assert_eq!(Part::from_cbor(&bad_len), Err(CborError::UnexpectedType));

    let mut overflow_seq = Vec::new();
    cbor::write_array_head(&mut overflow_seq, 5);
    cbor::write_uint(&mut overflow_seq, u32::MAX as u64 + 1);
    cbor::write_uint(&mut overflow_seq, 1);
    cbor::write_uint(&mut overflow_seq, 1);
    cbor::write_uint(&mut overflow_seq, 0);
    cbor::write_bytes(&mut overflow_seq, &[0]);
    assert_eq!(Part::from_cbor(&overflow_seq), Err(CborError::Overflow));

    let valid_part = Part {
        seq_num: 1,
        seq_len: 2,
        message_len: 5,
        checksum: 0x1234_5678,
        data: vec![1, 2, 3],
    };
    let mut trailing_part = valid_part.to_cbor();
    trailing_part.push(0);
    assert_eq!(
        Part::from_cbor(&trailing_part),
        Err(CborError::TrailingData)
    );

    // `FountainDecoder::validate` checks all 4 header tuple elements `(seq_len, message_len, checksum, data.len())`.
    // For `(seq_len = 2, message_len = 5)`, both `data.len() = 3` and `data.len() = 4` are individually valid!
    let mut d = FountainDecoder::new();
    d.receive(&valid_part).unwrap();
    for mismatched in [
        Part {
            seq_len: 3,
            message_len: 7,
            ..valid_part.clone()
        },
        Part {
            message_len: 6,
            ..valid_part.clone()
        },
        Part {
            checksum: 0x1234_5679,
            ..valid_part.clone()
        },
        Part {
            seq_num: 2,
            data: vec![1, 2, 3, 4],
            ..valid_part.clone()
        },
    ] {
        assert_eq!(d.receive(&mismatched), Err(FountainError::Mismatch));
    }

    // `MAX_SEQ_LEN` (2048) is accepted, 2049 is rejected; `message_len == 0` is rejected.
    let at_max_seq = Part {
        seq_num: 1,
        seq_len: MAX_SEQ_LEN,
        message_len: MAX_SEQ_LEN,
        checksum: 0,
        data: vec![0xaa],
    };
    assert_eq!(FountainDecoder::new().receive(&at_max_seq), Ok(()));
    assert_eq!(
        FountainDecoder::new().receive(&Part {
            seq_len: MAX_SEQ_LEN + 1,
            message_len: MAX_SEQ_LEN + 1,
            ..at_max_seq
        }),
        Err(FountainError::InvalidPart)
    );
    assert_eq!(
        FountainDecoder::new().receive(&Part {
            seq_num: 1,
            seq_len: 1,
            message_len: 0,
            checksum: 0,
            data: vec![0],
        }),
        Err(FountainError::InvalidPart)
    );

    // `FountainEncoder::is_complete` stays `true` after wrapping past `u32::MAX` back to `seq_num = 1`.
    // BCR-2024-001 wraps to 0, but parts are numbered from 1 and 0 names no fragment, so this
    // encoder skips it.
    let msg: Vec<u8> = (0u8..50).collect();
    let mut wrap_enc = FountainEncoder::new(&msg, 10, 5, u32::MAX - 1);
    assert_eq!(wrap_enc.seq_len(), 5);
    let p_max = wrap_enc.next_part();
    assert_eq!(p_max.seq_num, u32::MAX);
    assert!(wrap_enc.is_complete());
    let p_wrapped = wrap_enc.next_part();
    assert_eq!(p_wrapped.seq_num, 1);
    assert!(
        wrap_enc.is_complete(),
        "wrapped encoder must remain complete when seq_num < seq_len"
    );

    // Duplicate simple and duplicate mixed parts are ignored without overwriting stored bytes,
    // `mixed_held()` clears to `(0, 0)` on completion, and post-completion `receive` is a no-op.
    let checksum = crc32(&msg);
    let chooser = FragmentChooser::new(5, checksum);
    let mut real_enc = FountainEncoder::new(&msg, 10, 5, 0);
    let simple_parts: Vec<Part> = (0..5).map(|_| real_enc.next_part()).collect();
    let mixed_part = loop {
        let p = real_enc.next_part();
        if chooser.choose(p.seq_num).len() >= 2 {
            break p;
        }
    };

    let mut dec = FountainDecoder::new();
    // Feed mixed part first, then a corrupted duplicate with the same `seq_num`.
    dec.receive(&mixed_part).unwrap();
    assert_eq!(dec.mixed_held().0, 1);
    let mut bad_mixed = mixed_part.clone();
    bad_mixed.data[0] ^= 0xff;
    dec.receive(&bad_mixed).unwrap();

    // Feed simple parts 0..3, plus a corrupted duplicate of simple part 0, plus an extra mixed part,
    // then let the held mixed part or final simple part finish the message.
    dec.receive(&simple_parts[0]).unwrap();
    let mut bad_simple = simple_parts[0].clone();
    bad_simple.data[0] ^= 0xff;
    dec.receive(&bad_simple).unwrap();
    let extra_mixed = loop {
        let p = real_enc.next_part();
        if chooser.choose(p.seq_num).len() >= 2 && p.seq_num != mixed_part.seq_num {
            break p;
        }
    };
    dec.receive(&extra_mixed).unwrap();
    for sp in &simple_parts[1..] {
        dec.receive(sp).unwrap();
    }
    assert_eq!(dec.result(), Some(&Ok(msg.clone())));
    assert_eq!(
        dec.mixed_held(),
        (0, 0),
        "completed decoder must clear held mixed parts"
    );
    assert_eq!(dec.receive(&bad_simple), Ok(()));
    assert_eq!(dec.result(), Some(&Ok(msg)));
}

#[test]
fn scanner_enforces_exact_frame_and_message_bounds_and_recovers_across_modes() {
    // `Payload::bytes()` returns the underlying slice for both `Psbt` and `Transaction`.
    let p_psbt = Payload::Psbt(b"psbt\xff\x01".to_vec());
    let p_tx = Payload::Transaction(vec![0x02, 0x00, 0x00, 0x00]);
    assert_eq!(p_psbt.bytes(), b"psbt\xff\x01");
    assert_eq!(p_tx.bytes(), &[0x02, 0x00, 0x00, 0x00]);

    // Bare hex at exact `MAX_MESSAGE_LEN` (`2 * MAX_MESSAGE_LEN` chars <= `MAX_FRAME_LEN`) succeeds;
    // `MAX_MESSAGE_LEN + 1` bytes (`2 * MAX_MESSAGE_LEN + 2` chars <= `MAX_FRAME_LEN`) fails `complete()`
    // with `ScanError::Size`; and `MAX_FRAME_LEN + 2` chars fails the outer frame check with `ScanError::Size`.
    let hex_at_limit = "00".repeat(MAX_MESSAGE_LEN);
    let mut s = Scanner::new();
    match s.receive(&hex_at_limit).unwrap() {
        Progress::Complete(Payload::Transaction(b)) => assert_eq!(b.len(), MAX_MESSAGE_LEN),
        other => panic!("expected 4 MiB transaction, got {other:?}"),
    }

    let hex_msg_over = "00".repeat(MAX_MESSAGE_LEN + 1);
    assert!(hex_msg_over.len() <= MAX_FRAME_LEN);
    assert_eq!(Scanner::new().receive(&hex_msg_over), Err(ScanError::Size));

    let hex_frame_over = "0".repeat(MAX_FRAME_LEN + 1);
    assert_eq!(
        Scanner::new().receive(&hex_frame_over),
        Err(ScanError::Size)
    );

    // BBQr `FileType::Psbt` (`B$HP...`) carrying non-PSBT bytes fails with `KindMismatch` and resets.
    let mut s = Scanner::new();
    assert_eq!(s.receive("B$HP010002000000"), Err(ScanError::KindMismatch));
    assert_eq!(
        s.receive("02000000"),
        Ok(Progress::Complete(Payload::Transaction(vec![2, 0, 0, 0])))
    );

    // Active BBQr scan refuses bare hex (`FormatChanged`), keeps progress across a bad BBQr frame,
    // and completes when the remaining BBQr frame arrives.
    let mut s_bbqr = Scanner::new();
    assert_eq!(
        s_bbqr.receive("B$HP020070736274"),
        Ok(Progress::Incomplete {
            received: 1,
            expected: Some(2),
        })
    );
    assert_eq!(s_bbqr.receive("02000000"), Err(ScanError::FormatChanged));
    assert_eq!(
        s_bbqr.receive("B$HP0201zz"),
        Err(ScanError::Bbqr(BbqrError::Text(TextError::Character)))
    );
    assert_eq!(
        s_bbqr.receive("B$HP0201FF00"),
        Ok(Progress::Complete(Payload::Psbt(b"psbt\xff\x00".to_vec())))
    );

    // Active UR scan whose CBOR is not a byte string (e.g. unsigned int `0x00`) resets on completion failure.
    let bad_cbor_psbt = ur::encode_single("crypto-psbt", &[0x00]);
    let mut s_ur = Scanner::new();
    assert_eq!(
        s_ur.receive(&bad_cbor_psbt),
        Err(ScanError::Ur(UrError::Cbor(CborError::UnexpectedType)))
    );
    assert_eq!(
        s_ur.receive("02000000"),
        Ok(Progress::Complete(Payload::Transaction(vec![2, 0, 0, 0])))
    );
}

#[test]
fn bytewords_text_crc32_and_xoshiro_cover_published_vectors_and_edge_cases() {
    // IEEE 802.3 / ITU-T V.42 standard CRC-32 check value and empty slice.
    assert_eq!(crc32(b""), 0x0000_0000);
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);

    // BCR-2020-012 Bytewords: empty body encodes to 4 `"able"` CRC words (`"aeaeaeae"`),
    // all 256 byte values round-trip uniquely in both cases, and bad lengths/words/CRCs fail.
    assert_eq!(bytewords::encode_minimal(b""), "aeaeaeae");
    assert_eq!(bytewords::encode_standard(b""), "able able able able");
    assert_eq!(bytewords::decode_minimal("aeaeaeae"), Ok(Vec::new()));
    assert_eq!(bytewords::decode_minimal("AEAEAEAE"), Ok(Vec::new()));

    let all_bytes: Vec<u8> = (0u8..=255).collect();
    let bw_all = bytewords::encode_minimal(&all_bytes);
    assert_eq!(bytewords::decode_minimal(&bw_all), Ok(all_bytes.clone()));
    assert_eq!(
        bytewords::decode_minimal(&bw_all.to_ascii_uppercase()),
        Ok(all_bytes)
    );

    for bad_len in ["", "ae", "aeae", "aeaeae", "aeaeaea", "aeaeaeaea"] {
        assert_eq!(
            bytewords::decode_minimal(bad_len),
            Err(BytewordsError::Length),
            "{bad_len:?}"
        );
    }
    // Non-letters and unassigned letter pair `"ab"` -> `UnknownWord`; wrong CRC -> `Checksum`.
    for bad_word in [
        "1eaeaeae", "a1aeaeae", "`eaeaeae", "{eaeaeae", "@eaeaeae", "[eaeaeae", "abaeaeae",
    ] {
        assert_eq!(
            bytewords::decode_minimal(bad_word),
            Err(BytewordsError::UnknownWord),
            "{bad_word:?}"
        );
    }
    assert_eq!(
        bytewords::decode_minimal("aeaeaeaz"),
        Err(BytewordsError::UnknownWord)
    );
    assert_eq!(
        bytewords::decode_minimal("aeaeaezm"),
        Err(BytewordsError::Checksum)
    );

    // Hex codecs: empty slice, all 256 bytes, odd lengths, lowercase rejection in `hex_decode_upper`,
    // and ASCII boundary characters around '0'-'9', 'A'-'F', 'a'-'f'.
    assert_eq!(hex_decode(""), Ok(Vec::new()));
    assert_eq!(hex_decode_upper(""), Ok(Vec::new()));
    assert_eq!(hex_encode_upper(b""), "");
    let all_vec: Vec<u8> = (0u8..=255).collect();
    let upper_hex = hex_encode_upper(&all_vec);
    assert_eq!(hex_decode_upper(&upper_hex), Ok(all_vec.clone()));
    assert_eq!(hex_decode(&upper_hex.to_ascii_lowercase()), Ok(all_vec));
    assert_eq!(hex_decode("a"), Err(TextError::Length));
    assert_eq!(hex_decode_upper("0a"), Err(TextError::Character));
    assert_eq!(hex_decode_upper("A0f0"), Err(TextError::Character));
    for bad_hex in [
        "/0", "0/", ":0", "0:", "@0", "0@", "G0", "0G", "`0", "0`", "g0", "0g",
    ] {
        assert_eq!(hex_decode(bad_hex), Err(TextError::Character), "{bad_hex}");
    }

    // RFC 4648 §10 Base32 vectors across all valid `len % 8` residues `{0, 2, 4, 5, 7}`.
    let rfc4648_b32: &[(&[u8], &str)] = &[
        (b"", ""),
        (b"f", "MY"),
        (b"fo", "MZXQ"),
        (b"foo", "MZXW6"),
        (b"foob", "MZXW6YQ"),
        (b"fooba", "MZXW6YTB"),
        (b"foobar", "MZXW6YTBOI"),
    ];
    for &(raw, enc) in rfc4648_b32 {
        assert_eq!(base32_encode(raw), enc);
        assert_eq!(base32_decode(enc), Ok(raw.to_vec()));
    }
    // Invalid Base32 lengths `len % 8 in {1, 3, 6}`, bad chars, and non-zero trailing bits.
    for bad_b32_len in ["A", "AAA", "AAAAAA", "MZXW6YTBA"] {
        assert_eq!(base32_decode(bad_b32_len), Err(TextError::Length));
    }
    for bad_b32_char in ["my", "M0", "M1", "M8", "M9", "MY======"] {
        assert_eq!(
            base32_decode(bad_b32_char),
            Err(TextError::Character),
            "{bad_b32_char}"
        );
    }
    for noncanon_b32 in ["MZ", "MZXR", "MZXW7", "MZXW6YR"] {
        assert_eq!(
            base32_decode(noncanon_b32),
            Err(TextError::NonCanonical),
            "{noncanon_b32}"
        );
    }

    // RFC 4648 §10 Base64 vectors plus hand-worked alphabet boundary vectors `"AZaz"` and `"09+/"`.
    let rfc4648_b64: &[(&str, &[u8])] = &[
        ("Zg==", b"f"),
        ("Zm8=", b"fo"),
        ("Zm9v", b"foo"),
        ("Zm9vYg==", b"foob"),
        ("Zm9vYmE=", b"fooba"),
        ("Zm9vYmFy", b"foobar"),
        ("AZaz", &[0x01, 0x96, 0xB3]),
        ("09+/", &[0xD3, 0xDF, 0xBF]),
    ];
    for &(enc, raw) in rfc4648_b64 {
        assert_eq!(base64_decode(enc), Ok(raw.to_vec()), "{enc}");
    }
    // RFC 4648 encodes empty input as ""; this decoder refuses it because an empty scan is no payload.
    for bad_b64_len in ["", "Z", "Zg", "Zg=", "Z===", "===="] {
        assert_eq!(
            base64_decode(bad_b64_len),
            Err(TextError::Length),
            "{bad_b64_len:?}"
        );
    }
    for bad_b64_char in [
        "Zg=a", "Z=aa", "@AAA", "[AAA", "`AAA", "{AAA", "-AAA", "_AAA",
    ] {
        assert_eq!(
            base64_decode(bad_b64_char),
            Err(TextError::Character),
            "{bad_b64_char}"
        );
    }
    // Non-zero padding bits with 2 `=` (`"Zh=="`) and 1 `=` (`"Zm9="`).
    assert_eq!(base64_decode("Zh=="), Err(TextError::NonCanonical));
    assert_eq!(base64_decode("Zm9="), Err(TextError::NonCanonical));

    // `Xoshiro256::from_digest` with `s[1] = 0x3333_3333_3333_3333`:
    // `0x3333_3333_3333_3333 * 5 == 0xFFFF_FFFF_FFFF_FFFF`, `rotate_left(7)` is unchanged,
    // and `* 9 (mod 2^64) == 2^64 - 9 == 0xFFFF_FFFF_FFFF_FFF7`, which rounds to `2^64` in `f64`
    // so `next_double()` returns exact `1.0` on a live PRNG draw!
    let mut digest = [0u8; 32];
    digest[8..16].copy_from_slice(&0x3333_3333_3333_3333u64.to_be_bytes());
    let mut rng = Xoshiro256::from_digest(&digest);
    assert_eq!(rng.next_u64(), 0xFFFF_FFFF_FFFF_FFF7);

    let mut rng_d = Xoshiro256::from_digest(&digest);
    assert_eq!(rng_d.next_double(), 1.0);

    let mut rng_i = Xoshiro256::from_digest(&digest);
    assert_eq!(rng_i.next_int(0, 10), 9);

    let mut rng_s = Xoshiro256::from_digest(&digest);
    let sampler = RandomSampler::new(&[1.0, 3.0]);
    // The second draw is also 1.0: the first step leaves `s[1]` unchanged, because `s[0] = s[2] = 0`.
    // By hand from the BCR-2024-001 sampler: weights [1, 3] scale to [0.5, 1.5], so column 0 keeps
    // 0.5 with alias 1, and column 1 becomes full (1.0) with alias 0. The first draw clamps to column
    // 1, and `1.0 < 1.0` is false, so the published rule takes that column's alias, 0.
    assert_eq!(sampler.next(&mut rng_s), 0);

    // `int_from_double` with `count == 0` saturates cleanly to `low` without underflow.
    assert_eq!(int_from_double(0.0, 7, 0), 7);
    assert_eq!(int_from_double(1.0, 7, 0), 7);
}
