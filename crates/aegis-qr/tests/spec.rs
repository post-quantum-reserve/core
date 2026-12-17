//! The crate against vectors published with BC-UR (see support/spec_vectors.rs).

mod support;

use aegis_qr::bytewords;
use aegis_qr::cbor;
use aegis_qr::crc32::crc32;
use aegis_qr::fountain::{
    find_nominal_fragment_length, partition_message, shuffled, FountainDecoder, FountainEncoder,
    FragmentChooser, Part, RandomSampler,
};
use aegis_qr::text::hex_decode;
use aegis_qr::ur::{self, UrDecoder, UrEncoder};
use aegis_qr::xoshiro::Xoshiro256;
use support::spec_vectors::*;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn make_message(len: usize) -> Vec<u8> {
    Xoshiro256::from_seed(b"Wolf").next_data(len)
}

#[test]
fn crc32_vectors() {
    assert_eq!(crc32(b"Wolf"), 0x598c84dc);
    assert_eq!(crc32(&hex_decode(MUR_CRC32_LONG_HEX).unwrap()), 0x2f19f3bb);
    // The long vector is also make_message(1024), tying the PRNG to it.
    assert_eq!(hex(&make_message(1024)), MUR_CRC32_LONG_HEX);
}

#[test]
fn xoshiro_vectors() {
    let mut r = Xoshiro256::from_seed(b"Wolf");
    let got: Vec<u64> = (0..100).map(|_| r.next_u64() % 100).collect();
    assert_eq!(got, MUR_RNG1);

    let mut r = Xoshiro256::from_seed(&crc32(b"Wolf").to_be_bytes());
    let got: Vec<u64> = (0..100).map(|_| r.next_u64() % 100).collect();
    assert_eq!(got, MUR_RNG2);

    let mut r = Xoshiro256::from_seed(b"Wolf");
    let got: Vec<u64> = (0..100).map(|_| r.next_int(1, 10)).collect();
    assert_eq!(got, MUR_RNG3);

    let mut r = Xoshiro256::from_seed(b"Wolf");
    assert_eq!(hex(&r.next_data(10)), "916ec65cf77cadf55cd7");
    assert_eq!(hex(&r.next_data(10)), "f9cda1a1030026ddd42e");
}

#[test]
fn sampler_vector() {
    let s = RandomSampler::new(&[1.0, 2.0, 4.0, 8.0]);
    let mut r = Xoshiro256::from_seed(b"Wolf");
    let got: Vec<usize> = (0..500).map(|_| s.next(&mut r)).collect();
    assert_eq!(got, MUR_SAMPLES);
    let mut totals = [0usize; 4];
    for g in got {
        totals[g] += 1;
    }
    assert_eq!(totals, [28, 68, 130, 274]);
}

#[test]
fn fragment_length_and_partition() {
    assert_eq!(find_nominal_fragment_length(12_345, 1_005, 1_955), 1_764);
    assert_eq!(find_nominal_fragment_length(12_345, 1_005, 30_000), 12_345);
    let m = make_message(1024);
    let len = find_nominal_fragment_length(m.len(), 10, 100);
    let frags = partition_message(&m, len);
    let got: Vec<String> = frags.iter().map(|f| hex(f)).collect();
    assert_eq!(got, MUR_FRAGMENTS);
}

#[test]
fn degree_chooser_vector() {
    // DegreeChooser(seqLen: 11) is RandomSampler over 1/1 .. 1/11, plus one.
    let weights: Vec<f64> = (1..=11).map(|d| 1.0 / d as f64).collect();
    let s = RandomSampler::new(&weights);
    let mut r = Xoshiro256::from_seed(b"Wolf");
    let got: Vec<usize> = (0..1000).map(|_| s.next(&mut r) + 1).collect();
    assert_eq!(got, MUR_DEGREES);
}

#[test]
fn shuffle_vector() {
    let values: Vec<usize> = (1..=10).collect();
    let expected_full = [6, 4, 9, 3, 10, 5, 7, 8, 1, 2];
    for count in 1..=10 {
        let mut r = Xoshiro256::from_seed(b"Wolf");
        assert_eq!(shuffled(&values, &mut r, count), expected_full[..count]);
    }
}

#[test]
fn fragment_chooser_vector() {
    let m = make_message(1024);
    let c = FragmentChooser::new(11, crc32(&m));
    let got: Vec<Vec<usize>> = (1..=50).map(|n| c.choose(n)).collect();
    let want: Vec<Vec<usize>> = MUR_FRAGMENT_INDEXES.iter().map(|x| x.to_vec()).collect();
    assert_eq!(got, want);
}

#[test]
fn part_cbor_vector() {
    let p = Part {
        seq_num: 12,
        seq_len: 8,
        message_len: 100,
        checksum: 0x12345678,
        data: vec![1, 5, 3, 3, 5],
    };
    let c = p.to_cbor();
    assert_eq!(hex(&c), "850c0818641a12345678450105030305");
    assert_eq!(Part::from_cbor(&c).unwrap(), p);
}

#[test]
fn encoder_vectors() {
    let m = make_message(256);
    let mut e = FountainEncoder::new(&m, 30, 10, 0);
    for (i, want) in MUR_ENCODER_PARTS.iter().enumerate() {
        let p = e.next_part();
        let desc = format!(
            "seqNum:{}, seqLen:{}, messageLen:{}, checksum:{}, data:{}",
            p.seq_num,
            p.seq_len,
            p.message_len,
            p.checksum,
            hex(&p.data)
        );
        assert_eq!(&desc, want, "part {}", i + 1);
        assert_eq!(
            hex(&p.to_cbor()),
            MUR_ENCODER_CBOR[i],
            "part {} cbor",
            i + 1
        );
    }
}

#[test]
fn encoder_is_complete_after_seq_len_parts() {
    let m = make_message(256);
    let mut e = FountainEncoder::new(&m, 30, 10, 0);
    let mut n = 0;
    while !e.is_complete() {
        e.next_part();
        n += 1;
    }
    assert_eq!(n, e.seq_len());
}

#[test]
fn decoder_round_trip_from_seq_100() {
    let m = make_message(32767);
    let mut e = FountainEncoder::new(&m, 1000, 10, 100);
    let mut d = FountainDecoder::new();
    let mut n = 0;
    while d.result().is_none() {
        d.receive(&e.next_part()).unwrap();
        n += 1;
        assert!(n < 1000, "decoder did not converge");
    }
    assert_eq!(d.result().unwrap().as_ref().unwrap(), &m);
}

#[test]
fn bytewords_vector() {
    let body = hex_decode("d99d6ca20150c7098580125e2ab0981253468b2dbc5202c11947da").unwrap();
    assert_eq!(crc32(&body), 0xc904f40b);
    assert_eq!(
        bytewords::encode_standard(&body),
        "tuna next jazz oboe acid good slot axis limp lava brag holy door puff monk brag guru frog luau drop \
         roof grim also safe chef fuel twin solo aqua work bald"
    );
    let minimal = "tantjzoeadgdstaslplabghydrpfmkbggufgludprfgmaosecffltnsoaawkbd";
    assert_eq!(bytewords::encode_minimal(&body), minimal);
    assert_eq!(bytewords::decode_minimal(minimal).unwrap(), body);
    assert_eq!(
        bytewords::decode_minimal(&minimal.to_ascii_uppercase()).unwrap(),
        body
    );
}

#[test]
fn ur_seed_example() {
    // BCR-2020-005: untagged seed CBOR as a single-part UR.
    let cbor = hex_decode("a10150c7098580125e2ab0981253468b2dbc52").unwrap();
    let s_ref = "ur:seed/oyadgdstaslplabghydrpfmkbggufgludprfgmamdpwmox";
    assert_eq!(ur::encode_single("seed", &cbor), s_ref);
    let u = ur::decode_single(s_ref).unwrap();
    assert_eq!(u.ur_type, "seed");
    assert_eq!(u.cbor, cbor);
}

#[test]
fn ur_single_part_vector() {
    let m = cbor::encode_bytes(&make_message(50));
    assert_eq!(ur::encode_single("bytes", &m), UR_SINGLE_50);
    assert_eq!(ur::decode_single(UR_SINGLE_50).unwrap().cbor, m);
}

#[test]
fn ur_encoder_vector() {
    let m = cbor::encode_bytes(&make_message(256));
    let mut e = UrEncoder::new("bytes", &m, 30).unwrap();
    for want in UR_ENCODER_256 {
        assert_eq!(&e.next_part(), want);
    }
}

#[test]
fn ur_decoder_from_vector_frames_any_order() {
    let m = cbor::encode_bytes(&make_message(256));
    // Parts 10..20 are all mixed, and none carries fragment 4 (their
    // fragment sets have GF(2) rank 8 of 9), so they cannot finish alone.
    // Feed them upper case, as a QR scanner returns them, then part 5
    // alone: completing then needs the mixed parts to be reduced.
    let mut d = UrDecoder::new();
    for f in UR_ENCODER_256[9..].iter().rev() {
        d.receive(&f.to_ascii_uppercase()).unwrap();
    }
    assert!(d.result().is_none());
    d.receive(UR_ENCODER_256[4]).unwrap();
    let u = d.result().expect("complete");
    assert_eq!(u.ur_type, "bytes");
    assert_eq!(u.cbor, m);
}
