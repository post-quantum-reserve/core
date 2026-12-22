//! Behaviour the phone relies on: lossy and out-of-order scans, BBQr series
//! from an independent encoder, bare-text frames, and refusals.

use aegis_qr::bbqr::{self, BbqrDecoder, BbqrError, Encoding, FileType};
use aegis_qr::cbor;
use aegis_qr::fountain::{
    FountainDecoder, FountainEncoder, FountainError, FragmentChooser, Part, RandomSampler,
    MAX_MIXED_BYTES, MAX_MIXED_ENTRIES, MAX_SEQ_LEN,
};
use aegis_qr::text::{self, hex_decode, TextError};
use aegis_qr::ur::{self, UrDecoder, UrEncoder, UrError};
use aegis_qr::xoshiro::{int_from_double, Xoshiro256};
use aegis_qr::{Payload, Progress, ScanError, Scanner};

const BBQR_VECTORS: &str = include_str!("data/bbqr_vectors.txt");

/// (expected bytes, series of frames) from data/bbqr_vectors.txt.
fn bbqr_series() -> (Vec<u8>, Vec<Vec<String>>) {
    let mut expected = Vec::new();
    let mut series: Vec<Vec<String>> = Vec::new();
    for line in BBQR_VECTORS.lines() {
        if let Some(h) = line.strip_prefix("# expected ") {
            expected = hex_decode(h).unwrap();
        } else if line.starts_with("# series") {
            series.push(Vec::new());
        } else if !line.is_empty() {
            series.last_mut().unwrap().push(line.to_string());
        }
    }
    (expected, series)
}

fn psbt_bytes() -> Vec<u8> {
    bbqr_series().0
}

fn scan_all<'a>(frames: impl IntoIterator<Item = &'a String>) -> Result<Payload, ScanError> {
    let mut s = Scanner::new();
    for f in frames {
        if let Progress::Complete(p) = s.receive(f)? {
            return Ok(p);
        }
    }
    panic!("scan did not complete");
}

#[test]
fn bbqr_independent_vectors_decode_in_any_order() {
    let (expected, series) = bbqr_series();
    assert_eq!(series.len(), 4);
    assert!(expected.starts_with(b"psbt\xff"));
    for frames in &series {
        assert_eq!(scan_all(frames).unwrap(), Payload::Psbt(expected.clone()));
        assert_eq!(
            scan_all(frames.iter().rev()).unwrap(),
            Payload::Psbt(expected.clone())
        );
    }
    // The Z series really is compressed, and the last series is one frame.
    assert!(
        series[2].iter().map(|f| f.len()).sum::<usize>()
            < series[1].iter().map(|f| f.len()).sum::<usize>()
    );
    assert_eq!(series[3].len(), 1);
}

#[test]
fn bbqr_split_round_trips_and_matches_reference_layout() {
    let (expected, series) = bbqr_series();
    // Same parameters as the Python reference: identical frames.
    assert_eq!(
        bbqr::split(&expected, FileType::Psbt, Encoding::Hex, 400).unwrap(),
        series[0]
    );
    assert_eq!(
        bbqr::split(&expected, FileType::Psbt, Encoding::Base32, 400).unwrap(),
        series[1]
    );
    let frames = bbqr::split(&expected, FileType::Transaction, Encoding::Base32, 77).unwrap();
    let mut d = BbqrDecoder::new();
    for f in frames.iter().rev() {
        d.receive(f).unwrap();
    }
    assert_eq!(d.result().unwrap(), &(FileType::Transaction, expected));
    assert!(bbqr::split(b"x", FileType::Psbt, Encoding::Zlib, 100).is_none());
    assert!(
        bbqr::split(&[0u8; 5000], FileType::Psbt, Encoding::Hex, 2).is_none(),
        "over 1295 frames"
    );
}

#[test]
fn bbqr_refusals() {
    let (_, series) = bbqr_series();
    let hex = &series[0];
    let refuse = |frames: &[&str]| -> BbqrError {
        let mut d = BbqrDecoder::new();
        for f in frames {
            if let Err(e) = d.receive(f) {
                return e;
            }
        }
        panic!("accepted: {frames:?}");
    };
    // Header problems.
    assert_eq!(refuse(&["B$HP01"]), BbqrError::Header);
    assert_eq!(refuse(&["B$XP0100AB"]), BbqrError::UnsupportedEncoding);
    assert_eq!(refuse(&["B$HU0100AB"]), BbqrError::UnsupportedFileType);
    assert_eq!(
        refuse(&["B$HP0101AB"]),
        BbqrError::Header,
        "index past total"
    );
    assert_eq!(refuse(&["B$HP0000AB"]), BbqrError::Header, "zero parts");
    // Data problems.
    assert_eq!(
        refuse(&["B$HP0100ab"]),
        BbqrError::Text(TextError::Character),
        "lower-case hex"
    );
    assert_eq!(refuse(&["B$HP0100ABC"]), BbqrError::Text(TextError::Length));
    assert_eq!(refuse(&["B$2P0100A"]), BbqrError::Text(TextError::Length));
    assert_eq!(
        refuse(&["B$2P0100AB"]),
        BbqrError::Text(TextError::NonCanonical)
    );
    // Series problems: another encoding, a conflicting duplicate, unequal
    // non-final lengths.
    let other = hex[1].replacen("B$HP", "B$2P", 1);
    assert_eq!(refuse(&[&hex[0], &other]), BbqrError::Mismatch);
    let mut dup = hex[0].clone();
    dup.replace_range(10..12, if &dup[10..12] == "00" { "11" } else { "00" });
    assert_eq!(refuse(&[&hex[0], &dup]), BbqrError::Mismatch);
    let short = &hex[1][..hex[1].len() - 2];
    assert_eq!(refuse(&[&hex[0], short]), BbqrError::Mismatch);
    // An exact duplicate is fine.
    let mut d = BbqrDecoder::new();
    d.receive(&hex[0]).unwrap();
    d.receive(&hex[0]).unwrap();
    assert_eq!(d.progress(), Some((1, hex.len())));
}

#[test]
fn bbqr_zlib_bomb_is_bounded() {
    // 8 MiB of zeros deflates to a few KiB; the decoder must stop at 4 MiB.
    let zeros = vec![0u8; 8 * 1024 * 1024];
    let packed = miniz_oxide_compress(&zeros);
    let b32 = text::base32_encode(&packed);
    let frames: Vec<String> = {
        let per = 4000;
        let n = b32.len().div_ceil(per);
        let b36 = |x: usize| {
            format!(
                "{}",
                std::char::from_digit(x as u32, 36)
                    .unwrap()
                    .to_ascii_uppercase()
            )
        };
        assert!(n < 36);
        b32.as_bytes()
            .chunks(per)
            .enumerate()
            .map(|(i, c)| {
                format!(
                    "B$ZP0{}0{}{}",
                    b36(n),
                    b36(i),
                    std::str::from_utf8(c).unwrap()
                )
            })
            .collect()
    };
    let mut d = BbqrDecoder::new();
    let mut err = None;
    for f in &frames {
        if let Err(e) = d.receive(f) {
            err = Some(e);
        }
    }
    assert_eq!(err, Some(BbqrError::Inflate));

    // Through the Scanner, the failed series is dropped (Muse review of
    // 6cedcbc): a UR frame and a BBQr series both start fresh afterwards.
    let mut s = Scanner::new();
    let mut err = None;
    for f in &frames {
        if let Err(e) = s.receive(f) {
            err = Some(e);
        }
    }
    assert_eq!(err, Some(ScanError::Bbqr(BbqrError::Inflate)));
    let psbt = psbt_bytes();
    let good = ur::encode_single("crypto-psbt", &cbor::encode_bytes(&psbt));
    assert_eq!(
        s.receive(&good).unwrap(),
        Progress::Complete(Payload::Psbt(psbt.clone()))
    );
    let mut s = Scanner::new();
    for f in &frames {
        let _ = s.receive(f);
    }
    let (_, series) = bbqr_series();
    assert_eq!(scan_after(&mut s, &series[0]), Payload::Psbt(psbt));
}

/// Raw deflate of `data` with stored blocks is too big; build a minimal
/// fixed-Huffman stream by hand: literal 0, then repeated (length 258,
/// distance 1) matches.
fn miniz_oxide_compress(data: &[u8]) -> Vec<u8> {
    assert!(data.iter().all(|&b| b == 0));
    let mut w = BitWriter::default();
    w.bits(1, 1); // BFINAL
    w.bits(1, 2); // BTYPE = fixed Huffman
    w.huff(0b00110000, 8); // literal 0
    let mut left = data.len() - 1;
    while left >= 258 {
        w.huff(0b11000101, 8); // length code 285 = 258
        w.huff(0, 5); // distance code 0 = 1
        left -= 258;
    }
    for _ in 0..left {
        w.huff(0b00110000, 8);
    }
    w.huff(0, 7); // end of block (256)
    w.finish()
}

#[derive(Default)]
struct BitWriter {
    out: Vec<u8>,
    acc: u32,
    n: u32,
}

impl BitWriter {
    fn bits(&mut self, v: u32, n: u32) {
        for i in 0..n {
            self.push((v >> i) & 1);
        }
    }
    fn huff(&mut self, code: u32, n: u32) {
        for i in (0..n).rev() {
            self.push((code >> i) & 1);
        }
    }
    fn push(&mut self, bit: u32) {
        self.acc |= bit << self.n;
        self.n += 1;
        if self.n == 8 {
            self.out.push(self.acc as u8);
            self.acc = 0;
            self.n = 0;
        }
    }
    fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            self.out.push(self.acc as u8);
        }
        self.out
    }
}

#[test]
fn ur_psbt_round_trip_with_losses() {
    let psbt = psbt_bytes();
    for max in [60, 200, 2000] {
        let mut e = UrEncoder::psbt(&psbt, max).unwrap();
        let mut s = Scanner::new();
        let mut rng = Xoshiro256::from_seed(&[max as u8]);
        let mut sent = 0;
        let payload = loop {
            let f = e.next_part_qr();
            sent += 1;
            assert!(sent < 2000, "no convergence at max {max}");
            // Drop about a third of the frames, as a moving camera does.
            if e.seq_len() > 1 && rng.next_int(0, 3) == 0 {
                continue;
            }
            if let Progress::Complete(p) = s.receive(&f).unwrap() {
                break p;
            }
        };
        assert_eq!(payload, Payload::Psbt(psbt.clone()));
    }
}

#[test]
fn ur_accepts_psbt_type_name_and_refuses_others() {
    let psbt = psbt_bytes();
    let c = cbor::encode_bytes(&psbt);
    let mut s = Scanner::new();
    let f = ur::encode_single("psbt", &c);
    assert_eq!(
        s.receive(&f).unwrap(),
        Progress::Complete(Payload::Psbt(psbt.clone()))
    );
    let mut s = Scanner::new();
    assert_eq!(
        s.receive(&ur::encode_single("bytes", &c)),
        Err(ScanError::Ur(UrError::UnsupportedType))
    );
    // A crypto-psbt whose bytes are not a PSBT.
    let mut s = Scanner::new();
    assert_eq!(
        s.receive(&ur::encode_single(
            "crypto-psbt",
            &cbor::encode_bytes(b"\x02\x00\x00\x00")
        )),
        Err(ScanError::KindMismatch)
    );
}

#[test]
fn ur_refusals() {
    let good = ur::encode_single("crypto-psbt", &cbor::encode_bytes(b"psbt\xff\x00"));
    let e = |s: &str| ur::decode_single(s).unwrap_err();
    assert_eq!(e("crypto-psbt/abcd"), UrError::Syntax);
    assert_eq!(e("ur:crypto_psbt/abcd"), UrError::Syntax);
    assert_eq!(e("ur:crypto-psbt"), UrError::Syntax);
    assert_eq!(e("ur:a/b/c/d"), UrError::Syntax);
    // Flip one letter of the body: unknown word or bad checksum.
    let mut bad = good.clone();
    let last = bad.pop().unwrap();
    bad.push(if last == 'a' { 'e' } else { 'a' });
    assert!(matches!(e(&bad), UrError::Bytewords(_)));
    // Non-canonical CBOR inside: bytes length 5 written with a one-byte head.
    let noncanon = [0x58, 0x05, b'p', b's', b'b', b't', 0xff];
    let f = ur::encode_single("crypto-psbt", &noncanon);
    assert_eq!(
        ur::decode_single(&f).unwrap().psbt(),
        Err(UrError::Cbor(cbor::CborError::NonCanonical))
    );
    // Trailing bytes after the byte string.
    let mut trailing = cbor::encode_bytes(b"psbt\xff");
    trailing.push(0);
    let f = ur::encode_single("crypto-psbt", &trailing);
    assert_eq!(
        ur::decode_single(&f).unwrap().psbt(),
        Err(UrError::Cbor(cbor::CborError::TrailingData))
    );
}

#[test]
fn ur_multipart_refusals() {
    let psbt = psbt_bytes();
    let mut e = UrEncoder::psbt(&psbt, 100).unwrap();
    let p1 = e.next_part();
    let p2 = e.next_part();
    // Sequence in the path disagrees with the part inside.
    let lying = p2.replacen("/2-", "/3-", 1);
    let mut d = UrDecoder::new();
    assert_eq!(d.receive(&lying), Err(UrError::Mismatch));
    // Type changes mid-scan.
    let mut d = UrDecoder::new();
    d.receive(&p1).unwrap();
    assert_eq!(
        d.receive(&p2.replacen("crypto-psbt", "psbt", 1)),
        Err(UrError::Mismatch)
    );
    // A part from another message.
    let mut other = UrEncoder::psbt(&psbt[..psbt.len() - 1], 100).unwrap();
    other.next_part();
    assert_eq!(
        d.receive(&other.next_part()),
        Err(UrError::Fountain(FountainError::Mismatch))
    );
    // Leading zero in the sequence field.
    assert_eq!(
        ur::decode_single(&p1.replacen("/1-", "/01-", 1)).unwrap_err(),
        UrError::Syntax
    );
    // Progress survives the refusals.
    assert_eq!(d.progress().map(|p| p.0), Some(1));
}

#[test]
fn fountain_refuses_inconsistent_headers() {
    let base = Part {
        seq_num: 1,
        seq_len: 3,
        message_len: 10,
        checksum: 0,
        data: vec![0; 4],
    };
    let bad = |f: &dyn Fn(&mut Part)| {
        let mut p = base.clone();
        f(&mut p);
        FountainDecoder::new().receive(&p).unwrap_err()
    };
    assert_eq!(bad(&|p| p.seq_num = 0), FountainError::InvalidPart);
    assert_eq!(bad(&|p| p.seq_len = 0), FountainError::InvalidPart);
    assert_eq!(
        bad(&|p| p.seq_len = MAX_SEQ_LEN + 1),
        FountainError::InvalidPart
    );
    assert_eq!(
        bad(&|p| p.message_len = 13),
        FountainError::InvalidPart,
        "3 x 4 < 13"
    );
    assert_eq!(
        bad(&|p| p.message_len = 8),
        FountainError::InvalidPart,
        "last fragment empty"
    );
    assert_eq!(
        bad(&|p| p.message_len = 5 * 1024 * 1024),
        FountainError::InvalidPart
    );
    assert_eq!(bad(&|p| p.data.clear()), FountainError::InvalidPart);
    // A wrong checksum is caught once every fragment is in.
    let msg = b"0123456789";
    let mut enc = FountainEncoder::new(msg, 4, 1, 0);
    let mut d = FountainDecoder::new();
    for _ in 0..3 {
        let mut p = enc.next_part();
        p.checksum ^= 1;
        d.receive(&p).unwrap();
    }
    assert_eq!(d.result(), Some(&Err(FountainError::Checksum)));
}

#[test]
fn scanner_bare_text_and_format_switches() {
    let psbt = psbt_bytes();
    let hex: String = psbt.iter().map(|b| format!("{b:02X}")).collect();
    assert_eq!(scan_all([&hex]).unwrap(), Payload::Psbt(psbt.clone()));
    let tx = "0200000000010000000000";
    assert_eq!(
        scan_all([&tx.to_string()]).unwrap(),
        Payload::Transaction(hex_decode(tx).unwrap())
    );
    // Base64 PSBT text (BIP 174 "cHNidP8" prefix).
    let b64 = "cHNidP8BAAoCAAAAAAAAAAAAAAA=";
    assert_eq!(
        scan_all([&b64.to_string()]).unwrap(),
        Payload::Psbt(text::base64_decode(b64).unwrap())
    );
    assert_eq!(
        Scanner::new().receive("cHNidP8 garbage"),
        Err(ScanError::Text(TextError::Length))
    );
    assert_eq!(
        Scanner::new().receive("hello"),
        Err(ScanError::Text(TextError::Length))
    );
    assert_eq!(Scanner::new().receive("  "), Err(ScanError::Size));
    // A BBQr frame in the middle of a UR scan, and the reverse.
    let (_, series) = bbqr_series();
    let mut e = UrEncoder::psbt(&psbt, 100).unwrap();
    let mut s = Scanner::new();
    s.receive(&e.next_part()).unwrap();
    assert_eq!(s.receive(&series[0][0]), Err(ScanError::FormatChanged));
    assert_eq!(s.receive(&hex), Err(ScanError::FormatChanged));
    let mut s = Scanner::new();
    s.receive(&series[0][0]).unwrap();
    assert_eq!(s.receive(&e.next_part()), Err(ScanError::FormatChanged));
    // A BBQr series declared as a transaction but holding a PSBT.
    let frames = bbqr::split(&psbt, FileType::Transaction, Encoding::Hex, 4000).unwrap();
    let mut s = Scanner::new();
    // split() wrote T; that is a kind mismatch for PSBT bytes.
    assert_eq!(s.receive(&frames[0]), Err(ScanError::KindMismatch));
    // After completion the scanner keeps returning the payload; reset clears.
    let mut s = Scanner::new();
    s.receive(&hex).unwrap();
    assert!(matches!(s.receive("anything"), Ok(Progress::Complete(_))));
    s.reset();
    assert!(s.receive("anything").is_err());
}

#[test]
fn text_codecs_are_canonical() {
    assert_eq!(
        text::base32_decode(&text::base32_encode(b"foobar")).unwrap(),
        b"foobar"
    );
    assert_eq!(text::base32_encode(b"foobar"), "MZXW6YTBOI");
    assert_eq!(text::base32_encode(b"f"), "MY");
    assert_eq!(text::base32_decode("MZ"), Err(TextError::NonCanonical));
    assert_eq!(text::base64_decode("Zm9vYmFy").unwrap(), b"foobar");
    assert_eq!(text::base64_decode("Zg==").unwrap(), b"f");
    assert_eq!(text::base64_decode("Zh=="), Err(TextError::NonCanonical));
    assert_eq!(text::base64_decode("Zg="), Err(TextError::Length));
    assert_eq!(text::base64_decode("Z==="), Err(TextError::Length));
    assert_eq!(text::hex_decode("0g"), Err(TextError::Character));
}

#[test]
fn random_round_trips() {
    // Many sizes, both formats, frames shuffled.
    let mut rng = Xoshiro256::from_seed(b"aegis-qr round trips");
    for _ in 0..200 {
        // At least the 5-byte magic, so the payload really is a PSBT.
        let len = 5 + rng.next_int(0, 3000) as usize;
        let mut data = rng.next_data(len);
        data[..5].copy_from_slice(b"psbt\xff");
        let max = 10 + rng.next_int(0, 400) as usize;
        // UR: feed seq_len * 3 parts in shuffled order.
        let mut e = UrEncoder::psbt(&data, max).unwrap();
        let mut frames: Vec<String> = (0..e.seq_len() * 3).map(|_| e.next_part()).collect();
        for i in (1..frames.len()).rev() {
            frames.swap(i, rng.next_int(0, i as u64 + 1) as usize);
        }
        let mut s = Scanner::new();
        let mut done = None;
        for f in &frames {
            if let Progress::Complete(p) = s.receive(f).unwrap() {
                done = Some(p);
                break;
            }
        }
        assert_eq!(done.expect("UR completes").bytes(), &data[..]);
        // BBQr.
        let enc = if rng.next_int(0, 2) == 0 {
            Encoding::Hex
        } else {
            Encoding::Base32
        };
        let mut frames = bbqr::split(&data, FileType::Psbt, enc, 16 + max).unwrap();
        frames.reverse();
        if len >= 5 {
            assert_eq!(scan_all(&frames).unwrap().bytes(), &data[..]);
        }
    }
}

#[test]
fn hostile_frames_never_panic() {
    // Random frames with each format's prefix, and mutated valid frames: the
    // scanner may refuse them but must not panic or hang.
    let psbt = psbt_bytes();
    let mut e = UrEncoder::psbt(&psbt, 80).unwrap();
    let good: Vec<String> = (0..40).map(|_| e.next_part()).collect();
    let (_, series) = bbqr_series();
    let mut rng = Xoshiro256::from_seed(b"hostile");
    let alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789$-/:=+";
    let multibyte = ["\u{e9}", "\u{20ac}", "\u{1f512}", "\u{0}"];
    for i in 0..3000 {
        let mut s = Scanner::new();
        for _ in 0..8 {
            let frame = match rng.next_int(0, 5) {
                0 => {
                    let n = rng.next_int(0, 120) as usize;
                    let body: String = (0..n)
                        .map(|_| alphabet[rng.next_int(0, alphabet.len() as u64) as usize] as char)
                        .collect();
                    [&"ur:", &"UR:crypto-psbt/", &"B$", &"B$HP", &"", &"cHNidP"][i % 6].to_string()
                        + &body
                }
                1 => {
                    let mut f = good[rng.next_int(0, good.len() as u64) as usize]
                        .clone()
                        .into_bytes();
                    let k = rng.next_int(0, f.len() as u64) as usize;
                    f[k] = alphabet[rng.next_int(0, alphabet.len() as u64) as usize];
                    String::from_utf8(f).unwrap()
                }
                2 => {
                    let s = &series[rng.next_int(0, 3) as usize];
                    let mut f = s[rng.next_int(0, s.len() as u64) as usize]
                        .clone()
                        .into_bytes();
                    let k = rng.next_int(0, f.len() as u64) as usize;
                    f[k] = alphabet[rng.next_int(0, alphabet.len() as u64) as usize];
                    String::from_utf8(f).unwrap()
                }
                3 => {
                    // Multibyte UTF-8 at every short offset (Muse finding on 4fa2def).
                    let prefix = ["ur", "u", "B", "B$H", "", "cHN"][i % 6];
                    let m = multibyte[rng.next_int(0, multibyte.len() as u64) as usize];
                    format!("{prefix}{m}{m}abc")
                }
                _ => good[rng.next_int(0, good.len() as u64) as usize].clone(),
            };
            let _ = s.receive(&frame);
        }
    }
}

#[test]
fn multibyte_text_at_the_ur_prefix_is_refused_not_a_panic() {
    // Muse review of 4fa2def: "éé" made Scanner::receive slice inside a char.
    for f in [
        "\u{e9}\u{e9}",
        "u\u{e9}",
        "ur\u{e9}x",
        "\u{1f512}",
        "B$\u{e9}P0100",
    ] {
        assert!(Scanner::new().receive(f).is_err(), "{f:?}");
    }
}

#[test]
fn bbqr_series_storage_is_bounded_before_completion() {
    // Muse review of 4fa2def: distinct large frames must be refused once the
    // stored text exceeds what a 4 MiB file needs, before the series is whole.
    let chunk = "AB".repeat(1024 * 1024); // 1 MiB of data per frame, as hex
    let mut d = BbqrDecoder::new();
    let mut refused_at = None;
    for i in 0..10 {
        let idx = format!("{:02}", i);
        if let Err(e) = d.receive(&format!("B$HP0A{idx}{chunk}")) {
            refused_at = Some((i, e));
            break;
        }
    }
    assert_eq!(refused_at, Some((4, BbqrError::Inflate)));
    // Four frames (exactly 4 MiB) are still accepted.
    assert_eq!(d.progress(), Some((4, 10)));
}

#[test]
fn draws_of_one_never_index_past_the_end() {
    // DeepSeek and Muse reviews of 7c2c53d: next_double() can be exactly 1.0,
    // and d * count can round up to count for d just below 1.0.
    let below_one = 1.0 - f64::EPSILON / 2.0; // 1 - 2^-53, the largest double < 1
    for count in [
        1u64,
        2,
        3,
        7,
        10,
        255,
        256,
        1000,
        2048,
        1 << 40,
        (1 << 53) + 1,
        u64::MAX,
    ] {
        assert_eq!(int_from_double(1.0, 0, count), count - 1, "count {count}");
        assert!(
            int_from_double(below_one, 0, count) < count,
            "count {count}"
        );
        assert_eq!(
            int_from_double(1.0, 5, count.min(1 << 60)),
            5 + count.min(1 << 60) - 1
        );
        assert_eq!(int_from_double(0.0, 5, count), 5);
    }
    for n in [1usize, 2, 11, 2048] {
        let weights: Vec<f64> = (1..=n).map(|d| 1.0 / d as f64).collect();
        let s = RandomSampler::new(&weights);
        for (r1, r2) in [(1.0, 1.0), (1.0, 0.0), (below_one, below_one), (0.0, 1.0)] {
            assert!(s.sample(r1, r2) < n);
        }
    }
}

#[test]
fn completed_but_refused_series_does_not_wedge_the_scanner() {
    // DeepSeek review of 7c2c53d: a refused completed payload used to latch.
    let psbt = psbt_bytes();
    let good = ur::encode_single("crypto-psbt", &cbor::encode_bytes(&psbt));
    let mut s = Scanner::new();
    let account = ur::encode_single("crypto-account", &cbor::encode_bytes(b"x"));
    assert_eq!(
        s.receive(&account),
        Err(ScanError::Ur(UrError::UnsupportedType))
    );
    assert_eq!(
        s.receive(&good).unwrap(),
        Progress::Complete(Payload::Psbt(psbt.clone()))
    );

    let mut s = Scanner::new();
    let empty = ur::encode_single("crypto-psbt", &cbor::encode_bytes(b""));
    assert_eq!(s.receive(&empty), Err(ScanError::Size));
    assert_eq!(
        s.receive(&good).unwrap(),
        Progress::Complete(Payload::Psbt(psbt.clone()))
    );

    let mut s = Scanner::new();
    let frames = bbqr::split(&psbt, FileType::Transaction, Encoding::Hex, 4000).unwrap();
    assert_eq!(s.receive(&frames[0]), Err(ScanError::KindMismatch));
    let (_, series) = bbqr_series();
    assert_eq!(scan_after(&mut s, &series[3]), Payload::Psbt(psbt.clone()));
    // And a UR series whose checksum is wrong starts over too.
    let mut s = Scanner::new();
    let mut e = FountainEncoder::new(&cbor::encode_bytes(&psbt), 400, 10, 0);
    let mut err = None;
    for _ in 0..e.seq_len() {
        let mut p = e.next_part();
        p.checksum ^= 1;
        let f = format!(
            "ur:crypto-psbt/{}-{}/{}",
            p.seq_num,
            p.seq_len,
            aegis_qr::bytewords::encode_minimal(&p.to_cbor())
        );
        if let Err(x) = s.receive(&f) {
            err = Some(x);
        }
    }
    assert_eq!(
        err,
        Some(ScanError::Ur(UrError::Fountain(FountainError::Checksum)))
    );
    // The corrupt series no longer pins the format: BBQr is accepted next.
    assert_eq!(scan_after(&mut s, &series[3]), Payload::Psbt(psbt.clone()));

    // Nor does a first UR frame that was refused before anything was held.
    let mut s = Scanner::new();
    assert!(matches!(
        s.receive("ur:crypto-psbt/1-3/zzzz"),
        Err(ScanError::Ur(UrError::Bytewords(_)))
    ));
    assert_eq!(scan_after(&mut s, &series[3]), Payload::Psbt(psbt.clone()));

    // A bad frame in the middle of a UR series keeps the parts already held.
    let mut s = Scanner::new();
    let mut e = UrEncoder::psbt(&psbt, 60).unwrap();
    let expected = Some(e.seq_len());
    assert!(e.seq_len() > 2);
    s.receive(&e.next_part()).unwrap();
    assert!(s.receive("ur:crypto-psbt/2-99/aeaeaeae").is_err());
    assert_eq!(
        s.receive(&e.next_part()),
        Ok(Progress::Incomplete {
            received: 2,
            expected,
        })
    );
}

fn scan_after(s: &mut Scanner, frames: &[String]) -> Payload {
    for f in frames {
        if let Progress::Complete(p) = s.receive(f).unwrap() {
            return p;
        }
    }
    panic!("scan did not complete");
}

#[test]
fn mixed_parts_are_bounded_in_count_and_bytes() {
    // DeepSeek and Muse reviews of 7c2c53d: keys were not charged and the
    // entry count was unbounded. Feed many distinct mixed parts of the largest
    // allowed shape: seq_len = MAX_SEQ_LEN, one-byte fragments.
    let seq_len = MAX_SEQ_LEN;
    let checksum = 0xdead_beef;
    let chooser = FragmentChooser::new(seq_len, checksum);
    let mut d = FountainDecoder::new();
    let mut seq_num = seq_len as u32 + 1;
    let mut fed = 0;
    while fed < MAX_MIXED_ENTRIES + 256 {
        if chooser.choose(seq_num).len() > 1 {
            let p = Part {
                seq_num,
                seq_len,
                message_len: seq_len,
                checksum,
                data: vec![fed as u8],
            };
            d.receive(&p).unwrap();
            fed += 1;
        }
        seq_num += 1;
        let (n, bytes) = d.mixed_held();
        assert!(
            n <= MAX_MIXED_ENTRIES && bytes <= MAX_MIXED_BYTES,
            "{n} entries, {bytes} bytes"
        );
    }
    assert!(d.mixed_held().0 > 0);
}

#[test]
fn refused_first_frame_does_not_pick_the_format() {
    // A UR frame that is refused before anything is held must not lock the
    // scanner into UR mode.
    let mut s = Scanner::new();
    assert!(s.receive("ur:").is_err());
    assert_eq!(
        s.receive("B$HT0100AB").unwrap(),
        Progress::Complete(Payload::Transaction(vec![0xab]))
    );

    // And the other way round: a refused first BBQr frame leaves UR open.
    let mut s = Scanner::new();
    assert!(s.receive("B$ZP0100AA").is_err());
    let psbt = b"psbt\xff\x01\x02".to_vec();
    let frame = ur::encode_single("crypto-psbt", &cbor::encode_bytes(&psbt));
    assert_eq!(
        s.receive(&frame).unwrap(),
        Progress::Complete(Payload::Psbt(psbt))
    );
}

#[test]
fn near_maximum_single_frame_is_accepted() {
    let len = aegis_qr::MAX_MESSAGE_LEN - 3;
    let mut frame = String::with_capacity(2 * len + 8);
    frame.push_str("B$HT0100");
    frame.extend(core::iter::repeat_n('0', 2 * len));
    let mut s = Scanner::new();
    match s.receive(&frame).unwrap() {
        Progress::Complete(Payload::Transaction(b)) => assert_eq!(b.len(), len),
        other => panic!("unexpected {other:?}"),
    }
}

/// Raw deflate of `data` in stored blocks only: the largest stream an
/// encoder can produce for it (RFC 1951 §3.2.4, written by hand here).
fn deflate_stored(data: &[u8]) -> Vec<u8> {
    deflate_stored_blocks(data, 65_535)
}

/// As [`deflate_stored`], with stored blocks of at most `block` bytes.
fn deflate_stored_blocks(data: &[u8], block: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + data.len() / block * 5 + 5);
    let chunks: Vec<&[u8]> = data.chunks(block).collect();
    for (i, c) in chunks.iter().enumerate() {
        out.push(u8::from(i + 1 == chunks.len())); // BFINAL, BTYPE = 00
        let len = c.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(c);
    }
    out
}

fn z_frames(packed: &[u8]) -> Vec<String> {
    let b32 = text::base32_encode(packed);
    let per = 8_000;
    let n = b32.len().div_ceil(per);
    assert!(n < 36 * 36);
    let b36 = |x: usize| {
        let d = |v: usize| {
            std::char::from_digit(v as u32, 36)
                .unwrap()
                .to_ascii_uppercase()
        };
        format!("{}{}", d(x / 36), d(x % 36))
    };
    b32.as_bytes()
        .chunks(per)
        .enumerate()
        .map(|(i, c)| {
            format!(
                "B$ZT{}{}{}",
                b36(n),
                b36(i),
                std::str::from_utf8(c).unwrap()
            )
        })
        .collect()
}

#[test]
fn incompressible_z_series_at_the_size_limit() {
    // Muse review of cc770f1: a stored-block Z stream of a MAX_MESSAGE_LEN
    // file is longer than the file, and must still be held and inflated.
    let mut rng = Xoshiro256::from_seed(b"aegis-qr incompressible z");
    let max = aegis_qr::MAX_MESSAGE_LEN;
    for (len, ok) in [(max - 1, true), (max, true), (max + 1, false)] {
        let data: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        let mut d = BbqrDecoder::new();
        let mut last = Ok(());
        for f in z_frames(&deflate_stored(&data)) {
            last = d.receive(&f);
            if last.is_err() {
                break;
            }
        }
        if ok {
            assert_eq!(last, Ok(()), "len {len}");
            assert_eq!(d.result(), Some(&(FileType::Transaction, data)));
        } else {
            assert_eq!(last, Err(BbqrError::Inflate), "len {len}");
        }
    }
}

#[test]
fn sequence_number_wrap_never_emits_part_zero() {
    // DeepSeek review of 956973b: part u32::MAX + 1 used to index
    // fragment usize::MAX. The sequence restarts at 1 instead, and every
    // part still decodes.
    let msg = b"psbt\xff wrapping sequence numbers".repeat(4);
    let cbor = cbor::encode_bytes(&msg);
    let mut e = UrEncoder::with_first_seq_num("crypto-psbt", &cbor, 20, u32::MAX - 1).unwrap();
    assert!(!e.is_single_part());
    let mut d = UrDecoder::new();
    let mut seen = Vec::new();
    for _ in 0..e.seq_len() + 2 {
        let f = e.next_part();
        seen.push(f.clone());
        if d.receive(&f).is_ok() && d.result().is_some() {
            break;
        }
    }
    assert!(seen[0].contains(&format!("/{}-", u32::MAX)), "{}", seen[0]);
    assert!(seen[1].contains("/1-"), "{}", seen[1]);
    assert_eq!(d.result().unwrap().psbt().unwrap(), msg);

    let chooser = FragmentChooser::new(11, 0);
    assert!(chooser.choose(0).is_empty());
    let mut rng = Xoshiro256::from_seed(b"shuffle");
    assert_eq!(
        aegis_qr::fountain::shuffled(&[1, 2, 3], &mut rng, 9).len(),
        3
    );
}

#[test]
fn encoder_only_emits_series_the_decoder_accepts() {
    // DeepSeek review of 67be8f9: a 410,000-byte PSBT at 200-byte fragments
    // needed 2,051 fragments, past MAX_SEQ_LEN; and a PSBT of exactly
    // MAX_MESSAGE_LEN is 5 bytes too long once wrapped in CBOR.
    let max = aegis_qr::MAX_MESSAGE_LEN;
    let mut psbt = vec![0u8; 410_000];
    psbt[..5].copy_from_slice(b"psbt\xff");
    let e = UrEncoder::psbt(&psbt, 200).unwrap();
    assert!(e.seq_len() <= MAX_SEQ_LEN, "{}", e.seq_len());

    for (len, ok) in [
        (max - 6, true),
        (max - 5, true),
        (max - 4, false),
        (max, false),
    ] {
        let mut psbt = vec![0u8; len];
        psbt[..5].copy_from_slice(b"psbt\xff");
        match UrEncoder::psbt(&psbt, 200) {
            Ok(mut e) => {
                assert!(ok, "len {len} should be refused");
                assert_eq!(e.seq_len(), MAX_SEQ_LEN);
                let mut s = Scanner::new();
                let mut done = None;
                for _ in 0..e.seq_len() {
                    if let Progress::Complete(p) = s.receive(&e.next_part()).unwrap() {
                        done = Some(p);
                    }
                }
                assert_eq!(done.expect("completes").bytes().len(), len);
            }
            Err(err) => {
                assert!(!ok, "len {len} should be accepted");
                assert_eq!(err, UrError::TooLarge);
            }
        }
    }
}

#[test]
fn ur_frame_with_many_slashes_is_refused() {
    let frame = format!("ur:crypto-psbt{}", "/".repeat(100_000));
    assert_eq!(UrDecoder::new().receive(&frame), Err(UrError::Syntax));
    let mut s = Scanner::new();
    assert_eq!(s.receive(&frame), Err(ScanError::Ur(UrError::Syntax)));
}

#[test]
fn maximal_multipart_ur_frame_is_accepted() {
    // Muse review of 8b136b9: a one-fragment multipart UR carrying a
    // MAX_MESSAGE_LEN CBOR message at seq_num u32::MAX is 2 * MAX + 80
    // characters, past the old 64-character allowance.
    let max = aegis_qr::MAX_MESSAGE_LEN;
    let mut psbt = vec![0u8; max - 5];
    psbt[..5].copy_from_slice(b"psbt\xff");
    let message = cbor::encode_bytes(&psbt);
    assert_eq!(message.len(), max);
    let part = Part {
        seq_num: u32::MAX,
        seq_len: 1,
        message_len: max,
        checksum: aegis_qr::crc32::crc32(&message),
        data: message,
    };
    let frame = format!(
        "ur:crypto-psbt/{}-1/{}",
        u32::MAX,
        aegis_qr::bytewords::encode_minimal(&part.to_cbor())
    );
    assert_eq!(frame.len(), 2 * max + 80);
    let mut s = Scanner::new();
    assert_eq!(
        s.receive(&frame),
        Ok(Progress::Complete(Payload::Psbt(psbt)))
    );
}

#[test]
fn ur_decoder_bounds_single_frames_and_recovers_from_checksum_failure() {
    // DeepSeek review of 8b136b9: the public UR decoder enforces the same
    // size bound as Scanner, and starts over after a bad checksum.
    let max = aegis_qr::MAX_MESSAGE_LEN;
    let too_big = format!("ur:bytes/{}", "a".repeat(2 * max + 128));
    assert_eq!(ur::decode_single(&too_big), Err(UrError::TooLarge));
    assert_eq!(UrDecoder::new().receive(&too_big), Err(UrError::TooLarge));
    let over = ur::encode_single("bytes", &vec![0u8; max + 1]);
    assert_eq!(ur::decode_single(&over), Err(UrError::TooLarge));
    let at = ur::encode_single("bytes", &vec![0u8; max]);
    assert_eq!(ur::decode_single(&at).unwrap().cbor.len(), max);

    let psbt = psbt_bytes();
    let message = cbor::encode_bytes(&psbt);
    let mut e = FountainEncoder::new(&message, 400, 10, 0);
    let mut d = UrDecoder::new();
    let mut err = None;
    for _ in 0..e.seq_len() {
        let mut p = e.next_part();
        p.checksum ^= 1;
        let f = format!(
            "ur:crypto-psbt/{}-{}/{}",
            p.seq_num,
            p.seq_len,
            aegis_qr::bytewords::encode_minimal(&p.to_cbor())
        );
        if let Err(x) = d.receive(&f) {
            err = Some(x);
        }
    }
    assert_eq!(err, Some(UrError::Fountain(FountainError::Checksum)));
    assert_eq!(d.progress(), None);
    let good = ur::encode_single("crypto-psbt", &message);
    d.receive(&good).unwrap();
    assert_eq!(d.result().unwrap().psbt().unwrap(), psbt);
}

#[test]
fn oversized_bbqr_frame_is_refused_before_decoding() {
    // DeepSeek review of f9dcd63: an oversized frame used to be decoded (and
    // allocated) before the size bound refused it. Its content here is not
    // even valid hex, so a decode first would report a text error instead.
    let frame = format!("B$HP0100{}", "z".repeat(2 * aegis_qr::MAX_MESSAGE_LEN + 2));
    assert_eq!(BbqrDecoder::new().receive(&frame), Err(BbqrError::Inflate));
}

#[test]
fn encoder_refuses_types_whose_frames_the_decoder_would_refuse() {
    // DeepSeek review of 9a96728: a 117-character type made a maximum-size
    // single frame one character too long for the decoder.
    let max = aegis_qr::MAX_MESSAGE_LEN;
    let long = "a".repeat(ur::MAX_UR_TYPE_LEN + 1);
    assert_eq!(
        UrEncoder::new(&long, &[0], 100).err(),
        Some(UrError::TooLarge)
    );
    let longest = "a".repeat(ur::MAX_UR_TYPE_LEN);
    let mut e = UrEncoder::new(&longest, &vec![0u8; max], max).unwrap();
    assert!(e.is_single_part());
    let frame = e.next_part();
    assert_eq!(frame.len(), 2 * max + 76);
    let mut d = UrDecoder::new();
    d.receive(&frame).unwrap();
    assert_eq!(d.result().unwrap().cbor.len(), max);
}

#[test]
fn gemini_review_strictness_points() {
    // Gemini review of d297765 (four minors).

    // A stray multipart frame of an unsupported type is refused on frame 1
    // and does not start a series.
    let mut acct = UrEncoder::new("crypto-account", &cbor::encode_bytes(&[1u8; 100]), 20).unwrap();
    assert!(!acct.is_single_part());
    let mut s = Scanner::new();
    assert_eq!(
        s.receive(&acct.next_part()),
        Err(ScanError::Ur(UrError::UnsupportedType))
    );
    let psbt = psbt_bytes();
    assert_eq!(
        s.receive(&ur::encode_single(
            "crypto-psbt",
            &cbor::encode_bytes(&psbt)
        )),
        Ok(Progress::Complete(Payload::Psbt(psbt.clone())))
    );

    // A seq_len 1 part may not carry data past the message.
    let p = Part {
        seq_num: 1,
        seq_len: 1,
        message_len: 5,
        checksum: aegis_qr::crc32::crc32(b"psbt\xff"),
        data: [b"psbt\xff".as_slice(), &[0xaa; 1024]].concat(),
    };
    assert_eq!(
        FountainDecoder::new().receive(&p),
        Err(FountainError::InvalidPart)
    );

    // A header-only BBQr frame is refused and does not start a series.
    let mut s = Scanner::new();
    assert!(s.receive("B$HP0200").is_err());
    let mut d = BbqrDecoder::new();
    assert_eq!(d.receive("B$HP0201"), Err(BbqrError::Header));
    assert_eq!(d.progress(), None);
    assert_eq!(
        s.receive("B$HT0100AB").unwrap(),
        Progress::Complete(Payload::Transaction(vec![0xab]))
    );

    // Base64 that starts like the PSBT magic but is not a PSBT is refused.
    let mut s = Scanner::new();
    assert_eq!(s.receive("cHNidPA="), Err(ScanError::KindMismatch));
}

// Follow-ups to the review of PR 259 (DeepSeek on d297765 and 2196396,
// Gemini on 2196396).

#[test]
fn int_from_double_saturates_instead_of_wrapping() {
    assert_eq!(int_from_double(1.0, 5, u64::MAX), u64::MAX);
    assert_eq!(int_from_double(0.0, 5, u64::MAX), 5);
    assert_eq!(int_from_double(0.5, 0, 10), 5);
}

#[test]
fn encoder_refuses_bad_arguments_with_an_error() {
    let cbor = cbor::encode_bytes(b"psbt\xff");
    assert_eq!(
        UrEncoder::new("crypto-psbt", &cbor, 9).err(),
        Some(UrError::Argument)
    );
    assert_eq!(
        UrEncoder::new("crypto-psbt", &[], 100).err(),
        Some(UrError::Argument)
    );
    assert_eq!(
        UrEncoder::new("", &cbor, 100).err(),
        Some(UrError::Argument)
    );
    assert_eq!(
        UrEncoder::new("Bad_Type", &cbor, 100).err(),
        Some(UrError::Argument)
    );
    assert_eq!(
        UrEncoder::psbt(b"psbt\xff", 0).err(),
        Some(UrError::Argument)
    );
    assert!(UrEncoder::new("crypto-psbt", &cbor, 10).is_ok());
}

#[test]
fn progress_reports_the_series_length() {
    let mut e = UrEncoder::psbt(&psbt_bytes(), 100).unwrap();
    let n = e.seq_len();
    let mut s = Scanner::new();
    assert_eq!(
        s.receive(&e.next_part()).unwrap(),
        Progress::Incomplete {
            received: 1,
            expected: Some(n)
        }
    );
}

#[test]
fn single_fragment_part_decodes_at_any_sequence_number() {
    let message = cbor::encode_bytes(b"psbt\xff");
    let p = Part {
        seq_num: 2,
        seq_len: 1,
        message_len: message.len(),
        checksum: aegis_qr::crc32::crc32(&message),
        data: message.clone(),
    };
    let frame = format!(
        "ur:crypto-psbt/2-1/{}",
        aegis_qr::bytewords::encode_minimal(&p.to_cbor())
    );
    assert_eq!(ur::decode_single(&frame).unwrap().cbor, message);
    assert_eq!(
        Scanner::new().receive(&frame),
        Ok(Progress::Complete(Payload::Psbt(b"psbt\xff".to_vec())))
    );
}

#[test]
fn bbqr_frames_of_two_files_can_splice_so_callers_must_reset() {
    // Records the protocol limit the docs now state: BBQr has no whole-file
    // check, so frames of two files with the same prefix and frame size
    // combine. Reset prevents it.
    let mut s = Scanner::new();
    assert!(matches!(
        s.receive("B$HP020070736274FF00").unwrap(),
        Progress::Incomplete { .. }
    ));
    assert_eq!(
        s.receive("B$HP0201FFFF").unwrap(),
        Progress::Complete(Payload::Psbt(vec![
            0x70, 0x73, 0x62, 0x74, 0xff, 0x00, 0xff, 0xff
        ]))
    );
    let mut s = Scanner::new();
    s.receive("B$HP020070736274FF00").unwrap();
    s.reset();
    s.receive("B$HP0200707362").unwrap();
    assert_eq!(
        s.receive("B$HP020174FF01").unwrap(),
        Progress::Complete(Payload::Psbt(vec![0x70, 0x73, 0x62, 0x74, 0xff, 0x01]))
    );
}

#[test]
fn z_series_in_one_kib_stored_blocks_at_the_size_limit() {
    // BBQr deflates with a 1 KiB window, which caps zlib's stored blocks near
    // 1 KiB: a 4 MiB file then needs about 20 KB of block headers.
    let max = aegis_qr::MAX_MESSAGE_LEN;
    let mut rng = Xoshiro256::from_seed(b"aegis-qr 1 KiB stored blocks");
    let data: Vec<u8> = (0..max).map(|_| rng.next_u64() as u8).collect();
    let mut d = BbqrDecoder::new();
    for f in z_frames(&deflate_stored_blocks(&data, 1_024)) {
        d.receive(&f).unwrap();
    }
    assert_eq!(d.result(), Some(&(FileType::Transaction, data)));
}

#[test]
fn mixed_part_spanning_held_parts_does_not_replace_them() {
    // A mixed part whose fragments are exactly two held mixed parts used to
    // reduce to the second key and overwrite its entry. Find such a triple,
    // corrupt the spanning part, and check the message still decodes.
    let message: Vec<u8> = (0u8..60).collect();
    let checksum = aegis_qr::crc32::crc32(&message);
    let fragment_len = 10;
    let fragments = aegis_qr::fountain::partition_message(&message, fragment_len);
    let seq_len = fragments.len();
    let chooser = FragmentChooser::new(seq_len, checksum);
    let part = |seq_num: u32, corrupt: bool| {
        let mut data = vec![0u8; fragment_len];
        for i in chooser.choose(seq_num) {
            for (a, b) in data.iter_mut().zip(&fragments[i]) {
                *a ^= b;
            }
        }
        if corrupt {
            data[0] ^= 0xff;
        }
        Part {
            seq_num,
            seq_len,
            message_len: message.len(),
            checksum,
            data,
        }
    };
    let pairs: Vec<(u32, Vec<usize>)> = (seq_len as u32 + 1..5_000)
        .map(|n| (n, chooser.choose(n)))
        .filter(|(_, k)| k.len() == 2)
        .collect();
    let (a, b, c) = pairs
        .iter()
        .flat_map(|(na, ka)| pairs.iter().map(move |(nb, kb)| (na, ka, nb, kb)))
        .filter(|(_, ka, _, kb)| ka.iter().all(|i| !kb.contains(i)))
        .find_map(|(na, ka, nb, kb)| {
            let mut u: Vec<usize> = ka.iter().chain(kb).copied().collect();
            u.sort_unstable();
            (seq_len as u32 + 1..20_000)
                .find(|&n| chooser.choose(n) == u)
                .map(|nc| (*na, *nb, nc))
        })
        .expect("a spanning triple exists");
    let kb = chooser.choose(b);
    let mut d = FountainDecoder::new();
    d.receive(&part(a, false)).unwrap();
    d.receive(&part(b, false)).unwrap();
    d.receive(&part(c, true)).unwrap();
    // Every simple part except the second fragment of b's key, which must
    // then come from the held entry for b.
    for i in 0..seq_len {
        if i != kb[1] {
            d.receive(&part(i as u32 + 1, false)).unwrap();
        }
    }
    assert_eq!(d.result(), Some(&Ok(message)));
}
