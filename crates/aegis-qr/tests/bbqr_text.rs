//! BBQr `U` (UTF-8 text) decoding, isolation from payment scans, and reset
//! discipline (#388).
//!
//! Expected payloads are the single-key descriptor examples published in
//! Coldcard's descriptor-export documentation (fingerprint `0f056943`), with
//! separate `/0/*` and `/1/*` checksums recomputed independently from BIP 380's
//! reference Python `descsum_create`.
//!
//! The BBQr frames below were generated outside this crate with Python's
//! standard `zlib` (`wbits = -10`) and `base64.b32encode`:
//!
//! ```python
//! import zlib
//! from base64 import b32encode
//!
//! def b36(n):
//!     d = lambda x: chr(48 + x) if x < 10 else chr(55 + x)
//!     return d(n // 36) + d(n % 36)
//!
//! def frames(raw, enc, per, ftype="U"):
//!     if enc == "H":
//!         data, mod = raw.hex().upper(), 2
//!     else:
//!         if enc == "Z":
//!             z = zlib.compressobj(9, zlib.DEFLATED, -10)
//!             raw = z.compress(raw) + z.flush()
//!         data, mod = b32encode(raw).decode().rstrip("="), 8
//!     per -= per % mod
//!     chunks = [data[i:i + per] for i in range(0, len(data), per)]
//!     return [f"B${enc}{ftype}{b36(len(chunks))}{b36(i)}{c}" for i, c in enumerate(chunks)]
//! ```

use aegis_qr::bbqr::{self, BbqrDecoder, BbqrError, Encoding, FileType};
use aegis_qr::{Payload, Progress, ScanError, Scanner};

/// Coldcard documentation example: combined BIP 84 account 0 descriptor.
const WPKH_COMBINED: &str = "wpkh([0f056943/84h/0h/0h]xpub6CaWStGvcXqM8BH3Grg4Ae1SrRhXPN67Sr3HJoEZLmz51QaR9a7wSD5gRBVtTSH7mKsfoAEScB8jRPsWX1VBayBFYKUNwG7JqhWczbq4U99/<0;1>/*)#l07d6h6y";

/// Same account in separate receive (`/0/*`) and change (`/1/*`) lines;
/// checksums `zl0q84rp` and `nt2p6qne` recomputed with BIP 380's Python
/// reference `descsum_create`.
const WPKH_TWO_LINE: &str = "wpkh([0f056943/84h/0h/0h]xpub6CaWStGvcXqM8BH3Grg4Ae1SrRhXPN67Sr3HJoEZLmz51QaR9a7wSD5gRBVtTSH7mKsfoAEScB8jRPsWX1VBayBFYKUNwG7JqhWczbq4U99/0/*)#zl0q84rp\n\
wpkh([0f056943/84h/0h/0h]xpub6CaWStGvcXqM8BH3Grg4Ae1SrRhXPN67Sr3HJoEZLmz51QaR9a7wSD5gRBVtTSH7mKsfoAEScB8jRPsWX1VBayBFYKUNwG7JqhWczbq4U99/1/*)#nt2p6qne";

/// Coldcard documentation example: separate BIP 49 account 999 descriptors.
const SH_TWO_LINE: &str = "sh(wpkh([0f056943/49h/0h/999h]xpub6DDm8WzH5aAWChymztgky27UsxvetpdQaGRiPgt8crNFTuf8ZTUhKsugcTyYVWzHHrHUYp7pzD9zAbogN5k5ogPtmSuWyDSxTxQPxYUYHf1/0/*))#23qvw4f0\n\
sh(wpkh([0f056943/49h/0h/999h]xpub6DDm8WzH5aAWChymztgky27UsxvetpdQaGRiPgt8crNFTuf8ZTUhKsugcTyYVWzHHrHUYp7pzD9zAbogN5k5ogPtmSuWyDSxTxQPxYUYHf1/1/*))#vjgf4czm";

// Python: frames(WPKH_COMBINED.encode(), "H", 1000, "U")
const WPKH_COMBINED_H_1: &[&str] = &[
    "B$HU010077706B68285B30663035363934332F3834682F30682F30685D7870756236436157537447766358714D38424833477267344165315372526858504E3637537233484A6F455A4C6D7A3531516152396137775344356752425674545348376D4B73666F4145536342386A525073575831564261794246594B554E7747374A716857637A6271345539392F3C303B313E2F2A29236C30376436683679",
];

// Python: frames(WPKH_COMBINED.encode(), "2", 104, "U")
const WPKH_COMBINED_2_3: &[&str] = &[
    "B$2U0300O5YGW2BILMYGMMBVGY4TIMZPHA2GQLZQNAXTA2C5PBYHKYRWINQVOU3UI53GGWDRJU4EESBTI5ZGONCBMUYVG4SSNBMFATRWG5JXEM2I",
    "B$2U0301JJXUKWSMNV5DKMKRMFJDSYJXO5JUINLHKJBFM5CUKNEDO3KLONTG6QKFKNRUEODKKJIHGV2YGFLEEYLZIJDFSS2VJZ3UON2KOFUFOY32",
    "B$2U0302MJYTIVJZHEXTYMB3GE7C6KRJENWDAN3EGZUDM6I",
];

// Python: frames(WPKH_COMBINED.encode(), "Z", 1000, "U")
const WPKH_COMBINED_Z_1: &[&str] = &[
    "B$ZU0100CXBNWCUCGAAABUEP5GSXU4KD3UOELYGKCQW3CLJPCU62RJNDCKXWL6XV2HQ7JVKTJQXSAAZKEKFCY2MKSDAP75K3XUJ3JDSD32MZ6NFK64NLKZFTZEK72DTZYNCOJOII6NDLN3GSHDXYUUMFQ6MJCGHXPSR6NDAG3WIVXODQ3KWNIDM6KLW4DPBWRRQEBY4BNZHY537WE23GWENGMNJCWPRB2IJCZYCKTLHSML4AN5EKBYIH",
];

// Python: frames(WPKH_TWO_LINE.encode(), "H", 240, "U")
const WPKH_TWO_H_3: &[&str] = &[
    "B$HU030077706B68285B30663035363934332F3834682F30682F30685D7870756236436157537447766358714D38424833477267344165315372526858504E3637537233484A6F455A4C6D7A3531516152396137775344356752425674545348376D4B73666F4145536342386A525073575831564261794246594B55",
    "B$HU03014E7747374A716857637A6271345539392F302F2A29237A6C3071383472700A77706B68285B30663035363934332F3834682F30682F30685D7870756236436157537447766358714D38424833477267344165315372526858504E3637537233484A6F455A4C6D7A3531516152396137775344356752425674",
    "B$HU0302545348376D4B73666F4145536342386A525073575831564261794246594B554E7747374A716857637A6271345539392F312F2A29236E74327036716E65",
];

// Python: frames(WPKH_TWO_LINE.encode(), "2", 1000, "U")
const WPKH_TWO_2_1: &[&str] = &[
    "B$2U0100O5YGW2BILMYGMMBVGY4TIMZPHA2GQLZQNAXTA2C5PBYHKYRWINQVOU3UI53GGWDRJU4EESBTI5ZGONCBMUYVG4SSNBMFATRWG5JXEM2IJJXUKWSMNV5DKMKRMFJDSYJXO5JUINLHKJBFM5CUKNEDO3KLONTG6QKFKNRUEODKKJIHGV2YGFLEEYLZIJDFSS2VJZ3UON2KOFUFOY32MJYTIVJZHEXTALZKFERXU3BQOE4DI4TQBJ3XA23IFBNTAZRQGU3DSNBTF44DI2BPGBUC6MDILV4HA5LCGZBWCV2TORDXMY2YOFGTQQSIGNDXEZZUIFSTCU3SKJUFQUCOGY3VG4RTJBFG6RK2JRWXUNJRKFQVEOLBG53VGRBVM5JEEVTUKRJUQN3NJNZWM32BIVJWGQRYNJJFA42XLAYVMQTBPFBEMWKLKVHHORZXJJYWQV3DPJRHCNCVHE4S6MJPFIUSG3TUGJYDM4LOMU",
];

// Python: frames(WPKH_TWO_LINE.encode(), "Z", 96, "U")
const WPKH_TWO_Z_3: &[&str] = &[
    "B$ZU0300ZXHESDUCGAAABQF337YKEXTIUUWD2USFBAUMCVQWGUPIBMCEMUU2AKFPG76MEZA6GBB7GKAWK6IACSOGJAKFIVAIMBZPWNFP",
    "B$ZU0301LDPEIAPLRV3RF4UDJJGNC2DTUSSZBNNUBBOUOVSYFONFNLK763SSRQLDIRY2IDDMFPSZJ6H5RGMUU2LXLGW6SLBB5KO3UXIQ",
    "B$ZU0302IKPUIX5SHPNZ4MYYRLCYWIAZMOHDZDAFECWJN47RBG4IVWTGG36EWC2OVWVF6NZSV7JB6",
];

// Python: frames(SH_TWO_LINE.encode(), "Z", 160, "U")
const SH_TWO_Z_2: &[&str] = &[
    "B$ZU0200ZXHM2CUCGAAABYD3V7ISLO3M7252GJBFASROSEULBZVG2KYRS7ZWP3XJROPKEB7Y4AJWYM7TQZW25ECA3NAZMCJMYQAGIABBYRXJFD4VCMCK3F5L2AXP27GHSZLA3NCZBQLQWOJ5AZ7E7SWD5EM5HQNL7NUJ7DOE",
    "B$ZU0201XNSJQHOFJDVWYKOOL4L7MIJOXDFVLAEUL52TJMQ3XOR7DUFGMO7AJKOMMQJMWAQXEHIQCBC3JVNRXZT3TIWQEV7CV5ZPULZXXUULC2WVPYAA",
];

// Python: frames(b'{"xfp":"0F056943"}', "H", 200, "J")
const JSON_J_H_1: &str = "B$HJ01007B22786670223A223046303536393433227D";

fn decode_text_series<'a>(frames: impl IntoIterator<Item = &'a str>) -> Vec<u8> {
    let mut d = BbqrDecoder::for_text();
    for f in frames {
        d.receive(f).unwrap();
    }
    let (ft, bytes) = d.result().expect("series complete");
    assert_eq!(*ft, FileType::Text);
    bytes.clone()
}

#[test]
fn for_text_decodes_hex_base32_and_zlib_single_multi_and_out_of_order() {
    for series in [WPKH_COMBINED_H_1, WPKH_COMBINED_2_3, WPKH_COMBINED_Z_1] {
        assert_eq!(
            decode_text_series(series.iter().copied()),
            WPKH_COMBINED.as_bytes()
        );
    }
    for series in [WPKH_TWO_H_3, WPKH_TWO_2_1, WPKH_TWO_Z_3] {
        assert_eq!(
            decode_text_series(series.iter().copied()),
            WPKH_TWO_LINE.as_bytes()
        );
    }
    assert_eq!(
        decode_text_series(SH_TWO_Z_2.iter().copied()),
        SH_TWO_LINE.as_bytes()
    );

    // Out-of-order multi-frame reception (2, 0, 1) across H, 2 and Z.
    for series in [WPKH_COMBINED_2_3, WPKH_TWO_H_3, WPKH_TWO_Z_3] {
        let expected = if series == WPKH_COMBINED_2_3 {
            WPKH_COMBINED.as_bytes()
        } else {
            WPKH_TWO_LINE.as_bytes()
        };
        let mut d = BbqrDecoder::for_text();
        d.receive(series[2]).unwrap();
        assert_eq!(d.progress(), Some((1, 3)));
        assert!(d.result().is_none());
        d.receive(series[0]).unwrap();
        assert_eq!(d.progress(), Some((2, 3)));
        assert!(d.result().is_none());
        d.receive(series[1]).unwrap();
        assert_eq!(d.result().unwrap(), &(FileType::Text, expected.to_vec()));
    }

    // bbqr::split with FileType::Text matches the independent Python frames.
    assert_eq!(
        bbqr::split(
            WPKH_COMBINED.as_bytes(),
            FileType::Text,
            Encoding::Base32,
            104
        )
        .unwrap(),
        WPKH_COMBINED_2_3
    );
    assert_eq!(
        bbqr::split(WPKH_TWO_LINE.as_bytes(), FileType::Text, Encoding::Hex, 240).unwrap(),
        WPKH_TWO_H_3
    );
}

#[test]
fn payment_decoder_and_scanner_refuse_u_and_text_decoder_refuses_p_t_and_j() {
    for first_u in [
        WPKH_COMBINED_H_1[0],
        WPKH_COMBINED_2_3[0],
        WPKH_COMBINED_Z_1[0],
    ] {
        let mut d = BbqrDecoder::new();
        assert_eq!(d.receive(first_u), Err(BbqrError::UnsupportedFileType));
        assert_eq!(d.progress(), None);

        let mut d_def = BbqrDecoder::default();
        assert_eq!(d_def.receive(first_u), Err(BbqrError::UnsupportedFileType));

        let mut s = Scanner::new();
        assert_eq!(
            s.receive(first_u),
            Err(ScanError::Bbqr(BbqrError::UnsupportedFileType))
        );
    }

    let mut td = BbqrDecoder::for_text();
    for refused in ["B$HP010070736274FF", "B$HT010002000000", JSON_J_H_1] {
        assert_eq!(
            td.receive(refused),
            Err(BbqrError::UnsupportedFileType),
            "{refused}"
        );
        assert_eq!(td.progress(), None);
    }
    assert_eq!(
        BbqrDecoder::new().receive(JSON_J_H_1),
        Err(BbqrError::UnsupportedFileType)
    );
}

#[test]
fn text_decoder_keeps_its_kind_after_a_finished_series_fails_to_decode() {
    let mut td = BbqrDecoder::for_text();
    // Invalid raw-deflate stream (0xff, 0xff -> Base32 "777Q") across 2 frames:
    // Base32 decodes cleanly per frame, then finish() fails to inflate and resets.
    td.receive("B$ZU020077777777").unwrap();
    assert_eq!(td.progress(), Some((1, 2)));
    assert_eq!(td.receive("B$ZU0201777Q"), Err(BbqrError::Inflate));
    assert_eq!(td.progress(), None);
    assert!(td.result().is_none());

    // After resetting itself, it still refuses P and T and still accepts U.
    assert_eq!(
        td.receive("B$HP010070736274FF"),
        Err(BbqrError::UnsupportedFileType)
    );
    for f in WPKH_TWO_Z_3 {
        td.receive(f).unwrap();
    }
    assert_eq!(
        td.result().unwrap(),
        &(FileType::Text, WPKH_TWO_LINE.as_bytes().to_vec())
    );
}

/// Python: `z = zlib.compressobj(9, zlib.DEFLATED, -10)` over `b"psbt\xff" + bytes(3000)`,
/// then unpadded Base32: a stream that inflates to far more than twice its size.
const ZEROS_Z: &str = "5XAUCEIAAACAAMCZEVYEO73KPBWKXTWZAAAABXR3";

#[test]
fn a_compressed_file_ends_where_its_last_frame_ends() {
    // #686, F-34: bytes after the end of the deflate stream were dropped
    // without a word.
    let mut psbt = b"psbt\xff".to_vec();
    psbt.extend([0u8; 3000]);
    let mut d = BbqrDecoder::new();
    d.receive(&format!("B$ZP0100{ZEROS_Z}")).unwrap();
    assert_eq!(d.result(), Some(&(FileType::Psbt, psbt)));

    let raw = aegis_qr::text::base32_decode(ZEROS_Z).unwrap();
    for extra in [&b"\0"[..], b"more bytes"] {
        let text = aegis_qr::text::base32_encode(&[&raw[..], extra].concat());
        let r = BbqrDecoder::new().receive(&format!("B$ZP0100{text}"));
        assert_eq!(r, Err(BbqrError::Inflate), "{extra:?}");
    }
    let cut = aegis_qr::text::base32_encode(&raw[..raw.len() - 1]);
    let r = BbqrDecoder::new().receive(&format!("B$ZP0100{cut}"));
    assert_eq!(r, Err(BbqrError::Inflate));
}

#[test]
fn a_frame_of_another_file_starts_the_scan_again() {
    // #686, F-34: after a mismatch the scanner kept the first file's frame and
    // put the second file's next frame behind it.
    let file = |n: u8| [&b"psbt\xff"[..], &[n; 35]].concat();
    let (a, b) = (file(1), file(2));
    let split = |f: &[u8]| bbqr::split(f, FileType::Psbt, Encoding::Base32, 40).unwrap();
    let (fa, fb) = (split(&a), split(&b));
    assert_eq!((fa.len(), fb.len()), (2, 2));
    let mut s = Scanner::new();
    assert!(matches!(
        s.receive(&fa[0]),
        Ok(Progress::Incomplete { received: 1, .. })
    ));
    assert_eq!(s.receive(&fb[0]), Err(ScanError::Bbqr(BbqrError::Mismatch)));
    assert!(matches!(
        s.receive(&fb[1]),
        Ok(Progress::Incomplete { received: 1, .. })
    ));
    assert_eq!(s.receive(&fb[0]), Ok(Progress::Complete(Payload::Psbt(b))));
}
