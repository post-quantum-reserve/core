//! SLH-DSA vectors aimed at single checks of the verifier (#85, item 7 of
//! the crypto-notes L1 study).
//!
//! A test that corrupts a valid signature misses a verifier that skips a
//! check, because the corrupted signature fails some other check too. Each
//! vector here is right in every way but one, so only the check it is aimed
//! at decides it. The valid ones sit at the edges of what a verifier must
//! accept. The idea is from note 000011, chapter 14, of anthropics/crypto-notes
//! (commit a9d52cd), which built such vectors for SHRINCS; these vectors are
//! built here for FIPS 205 and taken from no other source.
//!
//! FIPS 205 verification is mostly recomputation, so it makes few checks of
//! its own: the signature's length, the context's length, the two reductions
//! of Algorithm 20 steps 12 and 13 (`idx_tree mod 2^54`, `idx_leaf mod 2^9`)
//! and the final comparison with `PK.root`. A port that gets the recomputation
//! wrong rejects valid signatures, which every valid vector shows. The vectors
//! below cover the explicit checks and the edges of the recomputation.
//!
//! The vectors are built by `support/slh_model.rs`, a FIPS 205 model that
//! signs from the components, and stored in `fixtures/slh_dsa_one_check.vec`
//! in the line format of the Lean FIPS 205 runner of note 000014, so the same
//! file is the input of the third reference (#373). Here every vector must
//! get its expected verdict from both crates under test and from the model,
//! and the opposite verdict from the faulty verifier it is aimed at.

use crypto_diff::slh_dsa::{sha2_128s, shake_128s};

#[path = "support/slh_model.rs"]
mod model;
use model::{Fault, Set, Signer};

const FIXTURE: &str = include_str!("fixtures/slh_dsa_one_check.vec");
const FIXTURE_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/slh_dsa_one_check.vec"
);

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn verify_crates(set: Set, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> (bool, bool) {
    match set {
        Set::Sha2 => (
            sha2_128s::verify_slh(pk, msg, ctx, sig),
            sha2_128s::verify_fips(pk, msg, ctx, sig),
        ),
        Set::Shake => (
            shake_128s::verify_slh(pk, msg, ctx, sig),
            shake_128s::verify_fips(pk, msg, ctx, sig),
        ),
    }
}

/// The key of each set's vectors, from fixed seeds.
fn signer(set: Set) -> Signer {
    let b = set.scheme_id();
    Signer::new(set, [0x60 ^ b; 16], [0x90 ^ b; 16])
}

/// The pure-mode message M' of FIPS 205 Algorithms 22 and 24, with an empty context.
fn pure_mprime(msg: &[u8]) -> Vec<u8> {
    [&[0u8, 0][..], msg].concat()
}

/// The digest fields that a randomizer gives: the FORS indices, and
/// `idx_tree` and `idx_leaf` before and after the reductions.
struct Fields {
    fors: Vec<u32>,
    tree_raw: u64,
    leaf_raw: u64,
}

fn fields(s: &Signer, mprime: &[u8], r: &[u8; 16]) -> Fields {
    let digest = s.hashes.h_msg(r, &s.pk_root, mprime);
    let (md, tree_raw, _) = model::split(&digest, Fault::NoTreeMask);
    let (_, _, leaf_raw) = model::split(&digest, Fault::NoLeafMask);
    let mut fors = Vec::new();
    let mut acc = 0u64;
    let mut bits = 0;
    let mut bytes = md.iter();
    while fors.len() < model::K {
        while bits < model::A {
            acc = (acc << 8) | u64::from(*bytes.next().unwrap());
            bits += 8;
        }
        bits -= model::A;
        fors.push(((acc >> bits) & ((1 << model::A) - 1)) as u32);
        acc &= (1 << bits) - 1;
    }
    Fields {
        fors,
        tree_raw,
        leaf_raw,
    }
}

/// The first randomizer, counting up from `start`, whose digest meets `want`.
fn grind(s: &Signer, mprime: &[u8], start: u64, want: impl Fn(&Fields) -> bool) -> [u8; 16] {
    (start..)
        .map(|i| {
            let mut r = [0u8; 16];
            r[8..].copy_from_slice(&i.to_be_bytes());
            r
        })
        .find(|r| want(&fields(s, mprime, r)))
        .unwrap()
}

struct Vector {
    name: &'static str,
    /// What the vector breaks or reaches, for the fixture's comment line.
    about: &'static str,
    /// The faulty verifier that gives the opposite verdict, if one is modelled.
    catches: Fault,
    msg: Vec<u8>,
    ctx: Vec<u8>,
    sig: Vec<u8>,
    /// The key to verify under, when it is not the set's own.
    pk: Option<Vec<u8>>,
    valid: bool,
}

const LEAF_MASK: u64 = (1 << model::HP) - 1;
const TREE_MASK: u64 = (1 << (model::H - model::HP)) - 1;

fn build(set: Set) -> Vec<Vector> {
    let s = signer(set);
    let mut out = Vec::new();
    let valid = |name, about, catches, msg: &[u8], want: &dyn Fn(&Fields) -> bool| {
        let mprime = pure_mprime(msg);
        let r = grind(&s, &mprime, 0, want);
        Vector {
            name,
            about,
            catches,
            msg: msg.to_vec(),
            ctx: Vec::new(),
            sig: s.sign_with(&mprime, &r, None),
            pk: None,
            valid: true,
        }
    };
    // A tree index that needs more than 32 bits, as nearly all do.
    out.push(valid(
        "valid-tree-above-32-bits",
        "idx_tree needs more than 32 bits",
        Fault::Tree32,
        b"tree above 32 bits",
        &|f| f.tree_raw & TREE_MASK > u64::from(u32::MAX),
    ));
    // The bits that steps 12 and 13 drop are all ones, so a verifier that
    // keeps any of them signs for another tree or leaf.
    out.push(valid(
        "valid-dropped-bits-set",
        "the 2 bits that idx_tree mod 2^54 drops and the 7 that idx_leaf mod 2^9 drops are all 1",
        Fault::NoTreeMask,
        b"dropped bits set",
        &|f| f.tree_raw >> (model::H - model::HP) == 0b11 && f.leaf_raw >> model::HP == 0x7f,
    ));
    // The first and last leaves of the bottom XMSS tree.
    out.push(valid(
        "valid-leaf-first",
        "idx_leaf = 0: every step of the layer-0 climb goes left",
        Fault::None,
        b"leaf first",
        &|f| f.leaf_raw & LEAF_MASK == 0,
    ));
    out.push(valid(
        "valid-leaf-last",
        "idx_leaf = 511: every step of the layer-0 climb goes right",
        Fault::None,
        b"leaf last",
        &|f| f.leaf_raw & LEAF_MASK == LEAF_MASK,
    ));
    // The first leaf of the first FORS tree and the last of the last.
    out.push(valid(
        "valid-fors-first",
        "FORS tree 0 opens leaf 0",
        Fault::None,
        b"fors first",
        &|f| f.fors[0] == 0,
    ));
    out.push(valid(
        "valid-fors-last",
        "FORS tree 13 opens leaf 4095",
        Fault::None,
        b"fors last",
        &|f| f.fors[model::K - 1] == (1 << model::A) - 1,
    ));

    // Signed at the unreduced 16-bit leaf: right for a verifier that skips
    // `mod 2^9`, wrong only in that reduction for a correct one.
    let msg = b"leaf not reduced".to_vec();
    let mprime = pure_mprime(&msg);
    let r = grind(&s, &mprime, 0, |f| f.leaf_raw > LEAF_MASK);
    let leaf = fields(&s, &mprime, &r).leaf_raw as u32;
    out.push(Vector {
        name: "invalid-leaf-not-reduced",
        about: "the bottom XMSS signature is for the 16-bit idx_leaf before mod 2^9",
        catches: Fault::NoLeafMask,
        sig: s.sign_with(&mprime, &r, Some(leaf)),
        msg,
        ctx: Vec::new(),
        pk: None,
        valid: false,
    });

    // A valid signature with one byte more: only the length check refuses it.
    let first = &out[0];
    let mut long = first.sig.clone();
    long.push(0);
    out.push(Vector {
        name: "invalid-one-byte-long",
        about: "valid-tree-above-32-bits with a zero byte appended",
        catches: Fault::NoLengthCheck,
        msg: first.msg.clone(),
        ctx: Vec::new(),
        sig: long,
        pk: None,
        valid: false,
    });

    // A 256-byte context: the signature is valid for the framing that a
    // length byte of 256 mod 256 = 0 gives, so only the refusal of
    // contexts over 255 bytes rejects it.
    let msg = b"context of 256 bytes".to_vec();
    let ctx = vec![0xc7u8; 256];
    let wrapped = [&[0u8, 0][..], &ctx, &msg].concat();
    let r = grind(&s, &wrapped, 0, |_| true);
    out.push(Vector {
        name: "invalid-context-256",
        about: "a 256-byte context, signed under the framing whose length byte wrapped to 0",
        catches: Fault::CtxLengthWraps,
        sig: s.sign_with(&wrapped, &r, None),
        msg,
        ctx,
        pk: None,
        valid: false,
    });

    // Signed for a key whose PK.root differs from the real root in its last
    // bit. PK.root is also an input of H_msg, so the digest and every step of
    // the recomputation are right for that key, and only the final comparison,
    // on its last byte, rejects the signature.
    let msg = b"root off by one bit".to_vec();
    let mprime = pure_mprime(&msg);
    let mut other = signer(set);
    other.pk_root[15] ^= 1;
    let r = grind(&other, &mprime, 0, |_| true);
    out.push(Vector {
        name: "invalid-root-last-bit",
        about: "the recomputed root differs from PK.root in its last bit only",
        catches: Fault::RootPrefix,
        sig: other.sign_with(&mprime, &r, None),
        msg,
        ctx: Vec::new(),
        pk: Some(other.pk()),
        valid: false,
    });
    out
}

fn fault_name(f: Fault) -> &'static str {
    match f {
        Fault::None => "none",
        Fault::NoLeafMask => "no-leaf-mask",
        Fault::NoTreeMask => "no-tree-mask",
        Fault::Tree32 => "tree-32-bits",
        Fault::NoLengthCheck => "no-length-check",
        Fault::CtxLengthWraps => "ctx-length-wraps",
        Fault::RootPrefix => "root-prefix",
    }
}

fn fault_by_name(s: &str) -> Fault {
    [
        Fault::None,
        Fault::NoLeafMask,
        Fault::NoTreeMask,
        Fault::Tree32,
        Fault::NoLengthCheck,
        Fault::CtxLengthWraps,
        Fault::RootPrefix,
    ]
    .into_iter()
    .find(|f| fault_name(*f) == s)
    .unwrap_or_else(|| panic!("unknown fault {s}"))
}

const HEADER: &str = "\
# SLH-DSA one-check vectors for crates/crypto-diff (#85, #373). Generated by
# tests/slh_dsa_one_check.rs (SLH_DSA_ONE_CHECK_WRITE=1); do not edit by hand.
# Line format of the FIPS 205 runner in anthropics/crypto-notes note 000014
# (commit a9d52cd): OP xMSG xSIG xCTX xPK => 1 (accept) or fail (reject).
# The comment above each line gives its name, the faulty verifier it catches
# and what it reaches or breaks.
";

fn render() -> String {
    let mut text = HEADER.to_string();
    for set in [Set::Sha2, Set::Shake] {
        let pk = signer(set).pk();
        for v in build(set) {
            text += &format!(
                "# {} {} catches={}: {}\n{}.slh_verify x{} x{} x{} x{} => {}\n",
                set.lean_name(),
                v.name,
                fault_name(v.catches),
                v.about,
                set.lean_name(),
                hex(&v.msg),
                hex(&v.sig),
                hex(&v.ctx),
                hex(v.pk.as_ref().unwrap_or(&pk)),
                if v.valid { "1" } else { "fail" }
            );
        }
    }
    text
}

struct Parsed {
    set: Set,
    name: String,
    catches: Fault,
    msg: Vec<u8>,
    sig: Vec<u8>,
    ctx: Vec<u8>,
    pk: Vec<u8>,
    valid: bool,
}

fn parse(text: &str) -> Vec<Parsed> {
    let mut out = Vec::new();
    let mut comment = None;
    for line in text.lines() {
        if let Some(c) = line.strip_prefix("# SLH-DSA-") {
            comment = Some(c.to_string());
            continue;
        }
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let c = comment.take().expect("vector line without its comment");
        let (head, _) = c.split_once(':').unwrap();
        let mut words = head.split(' ');
        let (set_name, name, catches) = (
            words.next().unwrap(),
            words.next().unwrap(),
            words.next().unwrap(),
        );
        let fields: Vec<&str> = line.split(' ').collect();
        assert_eq!(fields.len(), 7, "{name}");
        let set = match fields[0] {
            "SLH-DSA-SHA2-128s.slh_verify" => Set::Sha2,
            "SLH-DSA-SHAKE-128s.slh_verify" => Set::Shake,
            op => panic!("unexpected operation {op}"),
        };
        assert_eq!(format!("SLH-DSA-{set_name}"), set.lean_name());
        assert_eq!(fields[5], "=>");
        let x = |s: &str| unhex(s.strip_prefix('x').unwrap());
        out.push(Parsed {
            set,
            name: name.to_string(),
            catches: fault_by_name(catches.strip_prefix("catches=").unwrap()),
            msg: x(fields[1]),
            sig: x(fields[2]),
            ctx: x(fields[3]),
            pk: x(fields[4]),
            valid: match fields[6] {
                "1" => true,
                "fail" => false,
                v => panic!("unexpected verdict {v}"),
            },
        });
    }
    out
}

#[test]
fn model_signs_like_both_crates() {
    // The model is trusted to build vectors only after its honest signatures
    // equal both crates' deterministic signatures byte for byte. The
    // randomizer comes from the crates' signature: the model has no PRF_msg.
    for set in [Set::Sha2, Set::Shake] {
        let s = signer(set);
        let b = set.scheme_id();
        let (sk_seed, sk_prf, pk_seed) = ([0x60 ^ b; 16], [0x30 ^ b; 16], [0x90 ^ b; 16]);
        let msg = b"model control";
        let (pk, sig) = match set {
            Set::Sha2 => {
                let (pk, sk) = sha2_128s::keygen(&sk_seed, &sk_prf, &pk_seed);
                (pk, sha2_128s::sign_slh(&sk, msg, b"", None))
            }
            Set::Shake => {
                let (pk, sk) = shake_128s::keygen(&sk_seed, &sk_prf, &pk_seed);
                (pk, shake_128s::sign_slh(&sk, msg, b"", None))
            }
        };
        assert_eq!(s.pk(), pk, "{set:?} public key");
        let r: [u8; 16] = sig[..16].try_into().unwrap();
        assert_eq!(
            s.sign_with(&pure_mprime(msg), &r, None),
            sig,
            "{set:?} signature"
        );
        assert!(model::verify(set, &pk, msg, b"", &sig, Fault::None));
    }
}

#[test]
fn fixture_matches_the_model() {
    let text = render();
    if std::env::var_os("SLH_DSA_ONE_CHECK_WRITE").is_some() {
        std::fs::write(FIXTURE_PATH, &text).unwrap();
    }
    assert!(
        text == FIXTURE,
        "fixtures/slh_dsa_one_check.vec is stale; rerun with SLH_DSA_ONE_CHECK_WRITE=1"
    );
}

#[test]
fn vectors_get_the_same_verdict_everywhere() {
    let vectors = parse(FIXTURE);
    assert_eq!(vectors.len(), 20);
    for v in &vectors {
        let (slh, fips) = verify_crates(v.set, &v.pk, &v.msg, &v.ctx, &v.sig);
        let model_ok = model::verify(v.set, &v.pk, &v.msg, &v.ctx, &v.sig, Fault::None);
        assert_eq!(
            (slh, fips, model_ok),
            (v.valid, v.valid, v.valid),
            "{:?} {}: (slh-dsa, fips205, model)",
            v.set,
            v.name
        );
        if v.catches != Fault::None {
            let faulty = model::verify(v.set, &v.pk, &v.msg, &v.ctx, &v.sig, v.catches);
            assert_eq!(
                faulty, !v.valid,
                "{:?} {} vs {:?}",
                v.set, v.name, v.catches
            );
        }
    }
}

#[test]
fn vectors_reach_the_edges_they_name() {
    // The grinding above chose the digests; check them again from the
    // stored signatures, so a stale or edited fixture cannot pass quietly.
    for v in parse(FIXTURE) {
        let mut s = signer(v.set);
        let real_root = s.pk_root;
        s.pk_root = v.pk[16..].try_into().unwrap();
        let mprime = [&[0u8, v.ctx.len() as u8][..], &v.ctx, &v.msg].concat();
        let f = fields(&s, &mprime, &v.sig[..16].try_into().unwrap());
        let ok = match v.name.as_str() {
            "valid-tree-above-32-bits" | "invalid-one-byte-long" => {
                f.tree_raw & TREE_MASK > u64::from(u32::MAX)
            }
            "valid-dropped-bits-set" => f.tree_raw >> 54 == 0b11 && f.leaf_raw >> 9 == 0x7f,
            "valid-leaf-first" => f.leaf_raw & LEAF_MASK == 0,
            "valid-leaf-last" => f.leaf_raw & LEAF_MASK == LEAF_MASK,
            "valid-fors-first" => f.fors[0] == 0,
            "valid-fors-last" => f.fors[model::K - 1] == 4095,
            "invalid-leaf-not-reduced" => f.leaf_raw > LEAF_MASK,
            "invalid-context-256" => v.ctx.len() == 256,
            "invalid-root-last-bit" => {
                s.pk_root[..15] == real_root[..15] && s.pk_root[15] == real_root[15] ^ 1
            }
            other => panic!("unexpected vector {other}"),
        };
        assert!(ok, "{:?} {}", v.set, v.name);
    }
    // The dropped-bits vector also catches a port that skips the idx_leaf
    // reduction or keeps idx_tree in 32 bits.
    for v in parse(FIXTURE)
        .iter()
        .filter(|v| v.name == "valid-dropped-bits-set")
    {
        for fault in [Fault::NoLeafMask, Fault::NoTreeMask, Fault::Tree32] {
            assert!(!model::verify(v.set, &v.pk, &v.msg, &v.ctx, &v.sig, fault));
        }
    }
}
