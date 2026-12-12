//! Differential + known-answer tests for the hash admission gate (#79).
//!
//! Fixture provenance is split into two explicitly labelled groups; see
//! "Fixture provenance" in `crates/crypto-diff/README.md` for the pinned
//! upstream files, archive hashes and case IDs:
//!
//! 1. Official NIST vectors (`official_nist_vectors_all_implementations`):
//!    verbatim CAVP `.rsp` cases and ACVP `tgId`/`tcId` cases for SHA-256,
//!    SHA3-256 and SHAKE256 (32-byte output). These are the rows that count
//!    as official standardized-primitive coverage for section 8(b).
//! 2. Repo-specific fixtures (`known_answer_vectors_all_implementations`):
//!    the all-`a` header-length rows (136 / 144 / 176 bytes) and the
//!    SHA3-256 / SHAKE256 digests of the FIPS 180-4 example inputs are NOT
//!    official NIST cases. Their digests were computed and cross-checked
//!    across every implementation here plus an independent implementation
//!    before being pinned. Only the SHA-256 column of the `abc`, 56-byte
//!    and 1,000,000 x `a` rows is a published FIPS 180-4 example value.

use crypto_diff::*;

/// Deterministic xorshift64* corpus generator. Fixed seed: the corpus is
/// byte-identical on every run and platform, no RNG dependency needed.
struct Corpus(u64);

impl Corpus {
    fn fill(&mut self, buf: &mut [u8]) {
        for byte in buf.iter_mut() {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            *byte = (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
    }
}

fn unhex(s: &str) -> [u8; 32] {
    assert_eq!(s.len(), 64);
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// Repo-specific (input, sha256, sha3-256, shake256-32) fixture rows, NOT
/// official NIST cases except the SHA-256 column of the `abc`, 56-byte and
/// 1,000,000 x `a` rows (FIPS 180-4 examples). The all-`a` boundary rows
/// cover the 136-byte Keccak rate, the 144-byte baseline header and the
/// 176-byte MMR-header candidate from #72; they exist to pin header-length
/// behaviour, and are labelled repo fixtures so they are never mistaken
/// for CAVP/ACVP coverage. Official cases live in the `*_OFFICIAL` tables
/// below.
fn kat_rows() -> Vec<(Vec<u8>, &'static str, &'static str, &'static str)> {
    vec![
        (
            Vec::new(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
        ),
        (
            b"abc".to_vec(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".to_vec(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376",
            "4d8c2dd2435a0128eefbb8c36f6f87133a7911e18d979ee1ae6be5d4fd2e3329",
        ),
        (
            vec![b'a'; 136],
            "6f0e44b9ce4ea61d52a3479c10f60ef916937f799f11964b7f1c7771063905c4",
            "3fc5559f14db8e453a0a3091edbd2bc25e11528d81c66fa570a4efdcc2695ee1",
            "8fcc5a08f0a1f6827c9cf64ee8d16e0443106359ca6c8efd230759256f44996a",
        ),
        (
            vec![b'a'; 144],
            "b71df3b2ce77a2e2d78f7a7b91bf8868b61be0e8a12d300b1300b140d7fada13",
            "fe4206d88b37fb533f957c384ad50f2a7cb86a74eb53e4e591f1c07d5c719dcf",
            "6239d38a4a232cce693451d56723e63c7219ebe4aff434a8a694dd6f2a03b2c8",
        ),
        (
            vec![b'a'; 176],
            "4e85880044257f9b69a1368115d2f2d9940cc6d767f6dd68cecdf38c87ea3570",
            "58c544c4ef4ad593b2dad6560562a969ce0982be7e675b438abc526544c7d334",
            "9bb4e02bf3bf0e3a645bf145d60d6079b36d2ee5025e277e304752ed433c88a3",
        ),
        (
            vec![b'a'; 1_000_000],
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1",
            "3578a7a4ca9137569cdf76ed617d31bb994fca9c1bbf8b184013de8234dfd13a",
        ),
    ]
}

#[test]
fn known_answer_vectors_all_implementations() {
    for (input, sha256, sha3, shake) in kat_rows() {
        let len = input.len();
        assert_eq!(
            sha256_libcrux(&input),
            unhex(sha256),
            "libcrux sha256 len={len}"
        );
        assert_eq!(
            sha256_rustcrypto(&input),
            unhex(sha256),
            "rustcrypto sha256 len={len}"
        );
        assert_eq!(
            sha256_pq_bench(&input),
            unhex(sha256),
            "pq-bench sha256 len={len}"
        );
        assert_eq!(
            sha3_256_libcrux(&input),
            unhex(sha3),
            "libcrux sha3-256 len={len}"
        );
        assert_eq!(
            sha3_256_rustcrypto(&input),
            unhex(sha3),
            "rustcrypto sha3-256 len={len}"
        );
        assert_eq!(
            shake256_32_libcrux(&input),
            unhex(shake),
            "libcrux shake256 len={len}"
        );
        assert_eq!(
            shake256_32_rustcrypto(&input),
            unhex(shake),
            "rustcrypto shake256 len={len}"
        );
    }
}

fn unhex_vec(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Official NIST known-answer cases, copied verbatim (message hex and
/// expected digest) from the pinned upstream files documented in
/// `crates/crypto-diff/README.md` ("Fixture provenance"):
///
/// - CAVP byte-oriented response files inside `shabytetestvectors.zip`
///   (SHA-256), `sha-3bytetestvectors.zip` (SHA3-256) and
///   `shakebytetestvectors.zip` (SHAKE256, `[Outputlen = 256]` section,
///   matching this harness's 32-byte output), identified by file name
///   and `Len` (message length in bits; the `Len = 0` case has an empty
///   message, written `Msg = 00` in the `.rsp` file).
/// - ACVP demo vector sets in `usnistgov/ACVP-Server` at the pinned
///   commit, identified by algorithm directory, `tgId` and `tcId`
///   (`len` / `outLen` in bits).
///
/// (case ID, message hex, expected digest hex)
const SHA256_OFFICIAL: &[(&str, &str, &str)] = &[
    ("shabytetestvectors/SHA256ShortMsg.rsp Len = 0",
     concat!(""),
     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("shabytetestvectors/SHA256ShortMsg.rsp Len = 24",
     concat!("b4190e"),
     "dff2e73091f6c05e528896c4c831b9448653dc2ff043528f6769437bc7b975c2"),
    ("shabytetestvectors/SHA256ShortMsg.rsp Len = 448",
     concat!("2d52447d1244d2ebc28650e7b05654bad35b3a68eedc7f8515306b496d75f3e73385dd1b002625024b81a02f2fd6dffb",
             "6e6d561cb7d0bd7a"),
     "cfb88d6faf2de3a69d36195acec2e255e2af2b7d933997f348e09f6ce5758360"),
    ("shabytetestvectors/SHA256LongMsg.rsp Len = 1304",
     concat!("451101250ec6f26652249d59dc974b7361d571a8101cdfd36aba3b5854d3ae086b5fdd4597721b66e3c0dc5d8c606d96",
             "57d0e323283a5217d1f53f2f284f57b85c8a61ac8924711f895c5ed90ef17745ed2d728abd22a5f7a13479a462d71b56",
             "c19a74a40b655c58edfe0a188ad2cf46cbf30524f65d423c837dd1ff2bf462ac4198007345bb44dbb7b1c861298cdf61",
             "982a833afc728fae1eda2f87aa2c9480858bec"),
     "3c593aa539fdcdae516cdf2f15000f6634185c88f505b39775fb9ab137a10aa2"),
    ("ACVP SHA2-256-1.0 tgId=1 tcId=62 len=1720",
     concat!("68b503e0ee0ccdc55a72b3f98ae78759a4472d6d73c2112467bedf5407d0b4706640ac6aa3d8d6a4e106376d74887634",
             "b6ac143d2463ba1420a7b8c4b0afcb92e02781011b3d05b98452d02dd631cb20839003d2629598e842c8a8a8925af6b2",
             "330e9f3fa8fac4b97f77d2bc4bfcddc8504b1fa762ffa180672afbe0f78431570e1c2ab4f91b6ba23765d20416ff123d",
             "a89f2cc4b205cf5ec2995b149cfb1f517be9bc5e3a85677d0fd1ac315e6419c23e98dc16d5ad40cb7a643961987b74e3",
             "96306830c151d584b60271f3d04ac3fcfaf38f11dfb682"),
     "a6e096febe98044d9a502757b2a1aad1d33d3d5aab0593651bf27210db8b64bb"),
    ("ACVP SHA2-256-1.0 tgId=1 tcId=131 len=2048",
     concat!("5a2ad781d505d451b78b900b2a38ff03764d1d9f6fc9f4a9248f1309cb2f01f227f6f3d0ca3c924e86de09b937484ffb",
             "00d1b2cc24544b4dfaa2be67545b30c145c8537a33ffd5291941f4ba16ef4ce2f76765fbf046ba7a7026d0a065ac907b",
             "981fa8832a466365cda212dfcfbb74cb422313e4d6c9e0ed4c7ec19665a3cb2c21c4768bba8f050b4c3bc4d03307f931",
             "bd364331d8b2400faa62133051afa1927346e6c9ed32018654ec9616d88b505fae124607353f72088e63bdbb155af7e2",
             "529c5c8466a744033d79704abace72671e288a4892f32fd0ca4d7031353effc53650e54af36f87395bd8fa650f3c55fe",
             "95f2fa14202e3337e750f3eee09fdc38"),
     "e60655a52e72498c76a955a552925c9e0ad4886e50f020558e048d3c07d061d4"),
    ("ACVP SHA2-256-1.0 tgId=1 tcId=339 len=4096",
     concat!("6451d6ff77ab2eaead6cce2c805167088161873bcf3fca224b109b32f4cbb506273deba23a5663c1038dc2f47a0e6099",
             "a429b21ddcb91950f41055da6d313b6f61483be0eb0c32337f64f4e98fbf32a0ea08632f3a164f621dd6af6c8ae226f7",
             "7651b3adaf4ba10859ed332c1c3726a37ddfbd9329b2c114f6ea2b8c158c21b3901021b563b080a89c8de2fb2a454d49",
             "63c5f9ab96b6089707165d30f33d953be95e7269818a69768b534a314ac82a541b1fcaabc80a11027aa23fcc260cfce6",
             "be2cc4559968682e70c1b6a8b9823a47e2843cf0245468adb40bd2e9b8da3841fb03b3840f0dd8570fefff30b8c60e4c",
             "8cf8a65f4df8e971b0d36372c0781d70f26e6ec7cfc63f89e38ae80ec51981177e9361d54a2bb06acb824a4f96bce2f8",
             "fdc54a3ade8ce0edcef18afe62b5f4fb23fa2ea3701b363da84c54afb40d7a6e884bc3ba14a511ad36d1f0806859b71f",
             "32fe5d112b6a43c1805fdff03917bfbf72f3571ad527fa800b590eb3dcb69c873c8ec673cdec61e06598e10e251d0644",
             "85cd3604e1f4aef9722afe8c4ba959626e040d405c458ca9f7380e83206caa0ae6595c35180a8c4acf22b95995591873",
             "1c027bd027ed9ee2024f0e6d3e7d1c2b8394e6631d7564e9d5352efa278ff806a64c013c982e9eccbd7aab7cf36180fd",
             "1de1e88e5fbfc01d3e14fec6ba5b5caecc02cfbe7b390d6c224623de93a3fdd4"),
     "e7d1d8ea47d371aff510e62b8b70295b46d421e070df70a84563b1fd33871887"),
];

const SHA3_256_OFFICIAL: &[(&str, &str, &str)] = &[
    ("SHA3_256ShortMsg.rsp Len = 0",
     concat!(""),
     "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"),
    ("SHA3_256ShortMsg.rsp Len = 24",
     concat!("b053fa"),
     "9d0ff086cd0ec06a682c51c094dc73abdc492004292344bd41b82a60498ccfdb"),
    ("SHA3_256ShortMsg.rsp Len = 448",
     concat!("00ff6c96b7aa3cf27d036cf20af7031434113252574bda9cf9244d85aef2593d3a7a83bff6be904b75164a1766828042",
             "bc3f4f090d98a03d"),
     "d000eafca34815783bed9b050c6901c97f2e77d4771a0ed724dd8f6ff1448791"),
    ("SHA3_256ShortMsg.rsp Len = 1088",
     concat!("56ea14d7fcb0db748ff649aaa5d0afdc2357528a9aad6076d73b2805b53d89e73681abfad26bee6c0f3d20215295f354",
             "f538ae80990d2281be6de0f6919aa9eb048c26b524f4d91ca87b54c0c54aa9b54ad02171e8bf31e8d158a9f586e92ffc",
             "e994ecce9a5185cc80364d50a6f7b94849a914242fcb73f33a86ecc83c3403630d20650ddb8cd9c4"),
     "4beae3515ba35ec8cbd1d94567e22b0d7809c466abfbafe9610349597ba15b45"),
    ("ACVP SHA3-256-2.0 tgId=1 tcId=843 len=24",
     concat!("6779ed"),
     "4c24caf4fb1b3848e0ad71867db6f2abf73eb0a2da0a670e34db3fdf90ab3a6f"),
    ("ACVP SHA3-256-2.0 tgId=1 tcId=1191 len=1088",
     concat!("905f3567fe5c083e28b34e8f651681f639daefadc9027e9928fc2240966bdf9dce5ede7adfd08cc6339ec63be2df59c5",
             "3721c3705c09e86fd914388a233bddefee316ebedcb818fd4a4bb7b17258ae6186457c745acecf3c1dbb32f7ced612ea",
             "5039939140e00ab3961e3e2b45052a0c0c066035262e2982c2ae9ee76cae1b8977fcb79d64ba67e7"),
     "06054c18fcb8339d8b71cd028190ba878843f63f2b25e9a8d8d81e9424068aee"),
];

const SHAKE256_OFFICIAL: &[(&str, &str, &str)] = &[
    ("shakebytetestvectors/SHAKE256ShortMsg.rsp Len = 0",
     concat!(""),
     "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f"),
    ("shakebytetestvectors/SHAKE256ShortMsg.rsp Len = 24",
     concat!("21eda6"),
     "f7d02b4512be5ddcc25d148c71664dfd34e16abea26d6e7287f45e08ed6fcd87"),
    ("shakebytetestvectors/SHAKE256ShortMsg.rsp Len = 448",
     concat!("3576bcbb7499eaa88ee7700ac760d69ff359b3f08b376630007807664ff39ecfd660927d661a644599249cd8666a0430",
             "f24a152ea953af81"),
     "fb92e619de40ab1be9a9237f7ca19c6c3399437782c9b5037c71787aca864118"),
    ("shakebytetestvectors/SHAKE256ShortMsg.rsp Len = 1088",
     concat!("d8f12b97f81d47aebbfb7314ff04172cf2be71c3778e238bcccdeecb691fbd542b00e5b7b1a0abb507f107f781fea700",
             "ea7e375fdea9e029754a0ea62216774bda3c59e8783d022360fe9625621c0d93e27f7bc03632942150716f019d048a75",
             "2ccc0f93139c55df0f4aaa066a0550cf22e8c54e47d0475ba56b9842a392ffbc6bd98f1e4b64abd1"),
     "e2e1c432dd07c2ee89a78f31211c92eeb5306c4fa4db93c4e5cd43080d6079e4"),
    ("shakebytetestvectors/SHAKE256LongMsg.rsp Len = 2184",
     concat!("dc5a100fa16df1583c79722a0d72833d3bf22c109b8889dbd35213c6bfce205813edae3242695cfd9f59b9a1c203c1b7",
             "2ef1a5423147cb990b5316a85266675894e2644c3f9578cebe451a09e58c53788fe77a9e850943f8a275f830354b0593",
             "a762bac55e984db3e0661eca3cb83f67a6fb348e6177f7dee2df40c4322602f094953905681be3954fe44c4c902c8f6b",
             "ba565a788b38f13411ba76ce0f9f6756a2a2687424c5435a51e62df7a8934b6e141f74c6ccf539e3782d22b5955d3baf",
             "1ab2cf7b5c3f74ec2f9447344e937957fd7f0bdfec56d5d25f61cde18c0986e244ecf780d6307e313117256948d4230e",
             "bb9ea62bb302cfe80d7dfebabc4a51d7687967ed5b416a139e974c005fff507a96"),
     "2bac5716803a9cda8f9e84365ab0a681327b5ba34fdedfb1c12e6e807f45284b"),
];

#[test]
fn official_nist_vectors_all_implementations() {
    for (case, msg, md) in SHA256_OFFICIAL {
        let input = unhex_vec(msg);
        assert_eq!(sha256_libcrux(&input), unhex(md), "libcrux {case}");
        assert_eq!(sha256_rustcrypto(&input), unhex(md), "rustcrypto {case}");
        assert_eq!(sha256_pq_bench(&input), unhex(md), "pq-bench {case}");
    }
    for (case, msg, md) in SHA3_256_OFFICIAL {
        let input = unhex_vec(msg);
        assert_eq!(sha3_256_libcrux(&input), unhex(md), "libcrux {case}");
        assert_eq!(sha3_256_rustcrypto(&input), unhex(md), "rustcrypto {case}");
    }
    for (case, msg, md) in SHAKE256_OFFICIAL {
        let input = unhex_vec(msg);
        assert_eq!(shake256_32_libcrux(&input), unhex(md), "libcrux {case}");
        assert_eq!(
            shake256_32_rustcrypto(&input),
            unhex(md),
            "rustcrypto {case}"
        );
    }
}

#[test]
fn differential_corpus_every_length_0_to_4096() {
    let mut corpus = Corpus(0x9E37_79B9_7F4A_7C15);
    let mut buf = vec![0u8; 4096];
    corpus.fill(&mut buf);
    for len in 0..=4096usize {
        let input = &buf[..len];
        assert_eq!(
            sha3_256_libcrux(input),
            sha3_256_rustcrypto(input),
            "sha3-256 divergence at len={len}"
        );
        assert_eq!(
            shake256_32_libcrux(input),
            shake256_32_rustcrypto(input),
            "shake256 divergence at len={len}"
        );
        let expected = sha256_rustcrypto(input);
        assert_eq!(
            sha256_libcrux(input),
            expected,
            "libcrux sha256 divergence at len={len}"
        );
        assert_eq!(
            sha256_pq_bench(input),
            expected,
            "pq-bench sha256 divergence at len={len}"
        );
    }
}

/// Feed `input` to a chunked hasher in `chunk`-byte pieces, with an empty
/// update interleaved before every piece.
fn chunked<F: FnMut(&[u8])>(input: &[u8], chunk: usize, mut update: F) {
    update(&[]);
    for piece in input.chunks(chunk) {
        update(&[]);
        update(piece);
    }
    update(&[]);
}

#[test]
fn streaming_chunked_matches_one_shot() {
    use sha2::Digest as _;

    let mut corpus = Corpus(0xD1B5_4A32_D192_ED03);
    let mut buf = vec![0u8; 1024];
    corpus.fill(&mut buf);

    for chunk in [1usize, 3, 63, 64, 65, 135, 136, 137, 1024] {
        // libcrux SHA3-256 streaming
        let mut h = libcrux_sha3::Sha3_256Hasher::new();
        chunked(&buf, chunk, |p| h.update(p).unwrap());
        assert_eq!(
            h.finish_to_owned(),
            sha3_256_libcrux(&buf),
            "libcrux sha3 chunk={chunk}"
        );

        // RustCrypto SHA3-256 streaming
        let mut h = sha3::Sha3_256::new();
        chunked(&buf, chunk, |p| h.update(p));
        assert_eq!(
            <[u8; 32]>::from(h.finalize()),
            sha3_256_rustcrypto(&buf),
            "rustcrypto sha3 chunk={chunk}"
        );

        // libcrux SHA-256 streaming (finish is non-consuming; see reset test)
        let mut h = libcrux_sha2::Sha256::new();
        chunked(&buf, chunk, |p| {
            use libcrux_sha2::Digest as _;
            h.update(p)
        });
        let mut out = [0u8; 32];
        {
            use libcrux_sha2::Digest as _;
            h.finish(&mut out);
        }
        assert_eq!(out, sha256_libcrux(&buf), "libcrux sha256 chunk={chunk}");

        // RustCrypto SHA-256 streaming
        let mut h = sha2::Sha256::new();
        chunked(&buf, chunk, |p| h.update(p));
        assert_eq!(
            <[u8; 32]>::from(h.finalize()),
            sha256_rustcrypto(&buf),
            "rustcrypto sha256 chunk={chunk}"
        );

        // pq-bench SHA-256 streaming
        let mut h = pq_bench::sha256::Sha256::new();
        chunked(&buf, chunk, |p| h.update(p));
        assert_eq!(
            h.finalize(),
            sha256_pq_bench(&buf),
            "pq-bench sha256 chunk={chunk}"
        );
    }
}

#[test]
fn reset_and_repeated_finalize_cycles() {
    use sha2::Digest as _;

    let a = b"first message";
    let b = b"second, longer message that crosses a block boundary ------------------";

    // libcrux SHA3-256: reset discards absorbed input.
    let mut h = libcrux_sha3::Sha3_256Hasher::new();
    h.update(a).unwrap();
    h.reset();
    h.update(b).unwrap();
    assert_eq!(h.finish_to_owned(), sha3_256_libcrux(b));

    // RustCrypto SHA3-256: finalize_reset, then reuse.
    let mut h = sha3::Sha3_256::new();
    h.update(a);
    assert_eq!(<[u8; 32]>::from(h.finalize_reset()), sha3_256_rustcrypto(a));
    h.update(b);
    assert_eq!(<[u8; 32]>::from(h.finalize()), sha3_256_rustcrypto(b));

    // libcrux SHA-256: finish is non-consuming (state can be extended),
    // reset returns to the empty state.
    {
        use libcrux_sha2::Digest as _;
        let mut h = libcrux_sha2::Sha256::new();
        h.update(a);
        let mut out = [0u8; 32];
        h.finish(&mut out);
        assert_eq!(out, sha256_libcrux(a));
        h.finish(&mut out);
        assert_eq!(out, sha256_libcrux(a), "repeated finish must be stable");
        h.reset();
        h.update(b);
        h.finish(&mut out);
        assert_eq!(out, sha256_libcrux(b));
    }

    // RustCrypto SHA-256: finalize_reset, then reuse.
    let mut h = sha2::Sha256::new();
    h.update(a);
    assert_eq!(<[u8; 32]>::from(h.finalize_reset()), sha256_rustcrypto(a));
    h.update(b);
    assert_eq!(<[u8; 32]>::from(h.finalize()), sha256_rustcrypto(b));
}

#[test]
fn unaligned_subslices_agree() {
    let mut corpus = Corpus(0xA076_1D64_78BD_642F);
    let mut buf = vec![0u8; 512];
    corpus.fill(&mut buf);
    for offset in 1..16usize {
        for len in [0usize, 1, 55, 56, 64, 135, 136, 144, 176, 256] {
            let input = &buf[offset..offset + len];
            assert_eq!(
                sha3_256_libcrux(input),
                sha3_256_rustcrypto(input),
                "sha3 off={offset} len={len}"
            );
            assert_eq!(
                shake256_32_libcrux(input),
                shake256_32_rustcrypto(input),
                "shake off={offset} len={len}"
            );
            assert_eq!(
                sha256_libcrux(input),
                sha256_rustcrypto(input),
                "sha256 off={offset} len={len}"
            );
            assert_eq!(
                sha256_pq_bench(input),
                sha256_rustcrypto(input),
                "pq-bench off={offset} len={len}"
            );
        }
    }
}
