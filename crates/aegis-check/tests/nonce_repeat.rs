//! §5.4 repeated-nonce checks (`SignedFinding::RepeatedNonce`, `check_signed`
//! and `check_signed_with_history`), for both BIP 84 (ECDSA / P2WPKH) and
//! BIP 86 (BIP 340 Schnorr / P2TR).
//!
//! Sources of expected values:
//! * BIP 84 account 0 (`bip-0084.mediawiki`, 2-clause BSD): master fingerprint
//!   `73c5da0a`, `zpub6rFR7y4Q…`, and the published WIF keys and compressed
//!   public keys for `m/84'/0'/0'/0/0`, `0/1` and `1/0`.
//! * BIP 86 account 0 (`bip-0086.mediawiki`, 2-clause BSD): master fingerprint
//!   `73c5da0a`, `xpub6BgBgsesp…`, and the published `xprv`s, internal keys and
//!   output keys for `m/86'/0'/0'/0/0`, `0/1` and `1/0`.
//! * Foreign keys outside that seed: BIP 32 test vector 1 master `xprv` /
//!   public key (`bip-0032.mediawiki`) for ECDSA, and BIP 341
//!   `wallet-test-vectors.json` key-path input 0 `tweakedPrivkey` for BIP 340.
//! * Nonce points `k * G` on secp256k1: `k = 1` (`G.x` from SEC 2 §2.4.1,
//!   32-byte DER `r`), `k = 2` (`(2G).x`, 33-byte DER `r` with `0x00` sign
//!   padding), `k = 3` (`(3G).x`), and `k = 246` (`(246G).x`, leading `0x00`
//!   byte so strict DER encodes `r` in 31 bytes).
//!
//! Every signature built with a chosen nonce is verified with `ecdsa_verify` or
//! `schnorr_verify` before being placed in a transaction or PSBT.

mod support;

work_harness::count_allocations!();

use aegis_check::bip32::{hash160, p2wpkh_script, Enrollment, Xpub};
use aegis_check::rules::{Chain, Decision, OutPoint, ScriptKind, TxOut};
use aegis_check::sighash::{bip143, bip341, p2wpkh_script_code};
use aegis_check::signed::{
    check_signed, check_signed_with_history, ecdsa_verify, schnorr_verify, strict_der, Approved,
    Earlier, EarlierTx, SignedCheck, SignedFinding, SignedNonce,
};
use aegis_check::tx::{self, Tx, TxIn};
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::point::AffineCoordinates;
use k256::elliptic_curve::scalar::IsHigh;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::PrimeField;
use k256::{FieldBytes, NonZeroScalar, ProjectivePoint, Scalar, U256};
use serde_json::Value;
use sha2::{Digest, Sha256};
use support::{hex, repo_file, to_hex};

const H: u32 = 0x8000_0000;
const FINGERPRINT: [u8; 4] = [0x73, 0xc5, 0xda, 0x0a];

/// Published secp256k1 x-coordinates of `k * G` (SEC 2 §2.4.1 for `1 * G`;
/// group law on secp256k1 for `2 * G`, `3 * G` and `246 * G`).
const GX_1: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const GX_2: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
const GX_3: &str = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
const GX_246: &str = "00136933174bc388a74ebd6746e13afe0eef5d66580c8e23d33464c342dc0080";

fn base58check(s: &str) -> Vec<u8> {
    const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut n: Vec<u8> = Vec::new();
    for c in s.bytes() {
        let mut carry = B58.iter().position(|&b| b == c).expect("base58") as u32;
        for d in n.iter_mut().rev() {
            carry += *d as u32 * 58;
            *d = carry as u8;
            carry >>= 8;
        }
        while carry > 0 {
            n.insert(0, carry as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|&b| b == b'1').count();
    let mut out = vec![0u8; zeros];
    out.extend_from_slice(&n);
    assert!(out.len() >= 5, "base58check length");
    let body = &out[..out.len() - 4];
    let check = Sha256::digest(Sha256::digest(body));
    assert_eq!(&out[out.len() - 4..], &check[..4], "base58check checksum");
    body.to_vec()
}

fn wif_secret(wif: &str) -> NonZeroScalar {
    let b = base58check(wif);
    assert_eq!(b.len(), 34, "compressed WIF");
    assert_eq!(b[0], 0x80, "mainnet WIF prefix");
    assert_eq!(b[33], 0x01, "compressed WIF suffix");
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&b[1..33]);
    NonZeroScalar::from_repr(raw.into()).expect("valid secret key")
}

fn xprv_secret(xprv: &str) -> NonZeroScalar {
    let b = base58check(xprv);
    assert_eq!(b.len(), 78, "BIP32 xprv");
    assert_eq!(b[45], 0x00, "private key prefix");
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&b[46..78]);
    NonZeroScalar::from_repr(raw.into()).expect("valid secret key")
}

fn nonce_scalar(k: u64) -> NonZeroScalar {
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&k.to_be_bytes());
    NonZeroScalar::from_repr(b.into()).expect("non-zero nonce")
}

fn tagged(tag: &[u8], msg: &[u8]) -> [u8; 32] {
    let t = Sha256::digest(tag);
    Sha256::new()
        .chain_update(t)
        .chain_update(t)
        .chain_update(msg)
        .finalize()
        .into()
}

#[derive(Clone)]
struct EcdsaKey {
    secret: NonZeroScalar,
    pubkey: [u8; 33],
    script: Vec<u8>,
}

impl EcdsaKey {
    fn from_scalar(secret: NonZeroScalar) -> Self {
        let pt = (ProjectivePoint::GENERATOR * *secret)
            .to_affine()
            .to_encoded_point(true);
        let pubkey: [u8; 33] = pt.as_bytes().try_into().expect("compressed SEC1");
        let script = p2wpkh_script(&pubkey);
        Self {
            secret,
            pubkey,
            script,
        }
    }

    /// Sign input `idx` of `tx` (spending `funding`) with fixed nonce `k` and
    /// `hash_type`, verifying the strict-DER low-S signature with `ecdsa_verify`.
    fn sign(&self, tx: &Tx, idx: usize, funding: &TxOut, k: u64, hash_type: u8) -> Vec<Vec<u8>> {
        assert_eq!(funding.script, self.script);
        let digest = bip143(
            tx,
            idx,
            &p2wpkh_script_code(&funding.script[2..22]),
            funding.value,
            hash_type as u32,
        )
        .expect("bip143 digest");
        let ks = nonce_scalar(k);
        let r_pt = (ProjectivePoint::GENERATOR * *ks).to_affine();
        let r = <Scalar as Reduce<U256>>::reduce_bytes(&r_pt.x());
        let z = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(digest));
        let k_inv: Scalar = ks.invert().unwrap();
        let mut s = k_inv * (z + r * *self.secret);
        if bool::from(s.is_high()) {
            s = -s;
        }
        let r_der = der_integer(&r.to_repr());
        let s_der = der_integer(&s.to_repr());
        let mut der = Vec::with_capacity(2 + r_der.len() + s_der.len());
        der.push(0x30);
        der.push((r_der.len() + s_der.len()) as u8);
        der.extend_from_slice(&r_der);
        der.extend_from_slice(&s_der);
        assert!(
            ecdsa_verify(&self.pubkey, &digest, &der),
            "ecdsa_verify must accept signature before test uses it"
        );
        der.push(hash_type);
        vec![der, self.pubkey.to_vec()]
    }
}

fn der_integer(be32: &[u8]) -> Vec<u8> {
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

#[derive(Clone)]
struct SchnorrKey {
    tweaked: NonZeroScalar,
    output_key: [u8; 32],
    script: Vec<u8>,
}

impl SchnorrKey {
    fn from_tweaked(tweaked: NonZeroScalar) -> Self {
        let pt = (ProjectivePoint::GENERATOR * *tweaked).to_affine();
        let output_key: [u8; 32] = pt.x().into();
        let mut script = vec![0x51, 0x20];
        script.extend_from_slice(&output_key);
        Self {
            tweaked,
            output_key,
            script,
        }
    }

    fn from_bip86_xprv(xprv: &str) -> Self {
        let internal = xprv_secret(xprv);
        let internal_pt = (ProjectivePoint::GENERATOR * *internal).to_affine();
        let d: Scalar = if bool::from(internal_pt.y_is_odd()) {
            -*internal
        } else {
            *internal
        };
        let x: [u8; 32] = internal_pt.x().into();
        let t = Scalar::from_repr(tagged(b"TapTweak", &x).into()).expect("tweak scalar");
        let tweaked = NonZeroScalar::new(d + t).expect("non-zero tweaked key");
        Self::from_tweaked(tweaked)
    }

    /// Sign input `idx` of `tx` (spending `all_funding`) under BIP 340 with
    /// fixed nonce `k` and `hash_type`, verifying with `schnorr_verify`.
    fn sign(
        &self,
        tx: &Tx,
        idx: usize,
        all_funding: &[TxOut],
        k: u64,
        hash_type: u8,
    ) -> Vec<Vec<u8>> {
        assert_eq!(all_funding[idx].script, self.script);
        let digest = bip341(tx, idx, all_funding, hash_type).expect("bip341 digest");
        let p_pt = (ProjectivePoint::GENERATOR * *self.tweaked).to_affine();
        let d: Scalar = if bool::from(p_pt.y_is_odd()) {
            -*self.tweaked
        } else {
            *self.tweaked
        };
        let ks = nonce_scalar(k);
        let r_pt = (ProjectivePoint::GENERATOR * *ks).to_affine();
        let k_even: Scalar = if bool::from(r_pt.y_is_odd()) {
            -*ks
        } else {
            *ks
        };
        let r_x: [u8; 32] = r_pt.x().into();
        let mut msg = Vec::with_capacity(96);
        msg.extend_from_slice(&r_x);
        msg.extend_from_slice(&self.output_key);
        msg.extend_from_slice(&digest);
        let e = <Scalar as Reduce<U256>>::reduce_bytes(&FieldBytes::from(tagged(
            b"BIP0340/challenge",
            &msg,
        )));
        let s: [u8; 32] = (k_even + e * d).to_repr().into();
        let mut sig = Vec::with_capacity(65);
        sig.extend_from_slice(&r_x);
        sig.extend_from_slice(&s);
        assert!(
            schnorr_verify(&self.output_key, &digest, &sig),
            "schnorr_verify must accept signature before test uses it"
        );
        if hash_type != 0x00 {
            sig.push(hash_type);
        }
        vec![sig]
    }
}

fn bip84_keys() -> ([EcdsaKey; 3], EcdsaKey) {
    let enrollment = Enrollment {
        kind: ScriptKind::P2wpkh,
        xpub: Xpub::parse("zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs").unwrap(),
        fingerprint: FINGERPRINT,
        account_path: vec![84 + H, H, H],
    };
    let specs = [
        (
            Chain::External,
            0,
            "KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d",
            "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c",
        ),
        (
            Chain::External,
            1,
            "Kxpf5b8p3qX56DKEe5NqWbNUP9MnqoRFzZwHRtsFqhzuvUJsYZCy",
            "03e775fd51f0dfb8cd865d9ff1cca2a158cf651fe997fdc9fee9c1d3b5e995ea77",
        ),
        (
            Chain::Internal,
            0,
            "KxuoxufJL5csa1Wieb2kp29VNdn92Us8CoaUG3aGtPtcF3AzeXvF",
            "03025324888e429ab8e3dbaf1f7802648b9cd01e9b418485c5fa4c1b9b5700e1a6",
        ),
    ];
    let keys: [EcdsaKey; 3] = core::array::from_fn(|idx| {
        let (chain, i, wif, want_pub) = specs[idx];
        let k = EcdsaKey::from_scalar(wif_secret(wif));
        let derived = enrollment.derive(chain, i).unwrap();
        assert_eq!(to_hex(&k.pubkey), want_pub);
        assert_eq!(k.pubkey[..], derived.origin.key[..]);
        assert_eq!(k.script, derived.script);
        k
    });
    // Foreign key: BIP 32 test vector 1 master key (seed 000102…0f).
    let foreign = EcdsaKey::from_scalar(xprv_secret(
        "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
    ));
    assert_eq!(
        to_hex(&foreign.pubkey),
        "0339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2"
    );
    (keys, foreign)
}

fn bip86_keys() -> ([SchnorrKey; 3], SchnorrKey) {
    let enrollment = Enrollment {
        kind: ScriptKind::P2tr,
        xpub: Xpub::parse("xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ").unwrap(),
        fingerprint: FINGERPRINT,
        account_path: vec![86 + H, H, H],
    };
    let specs = [
        (
            Chain::External,
            0,
            "xprvA449goEeU9okwCzzZaxiy475EQGQzBkc65su82nXEvcwzfSskb2hAt2WymrjyRL6kpbVTGL3cKtp9herYXSjjQ1j4stsXXiRF7kXkCacK3T",
            "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c",
        ),
        (
            Chain::External,
            1,
            "xprvA449goEeU9okyiF1LmKiDaTgeXvmh87DVyRd35VPbsSop8n8uALpbtrUhUXByPFKK7C2yuqrB1FrhiDkEMC4RGmA5KTwsE1aB5jRu9zHsuQ",
            "a82f29944d65b86ae6b5e5cc75e294ead6c59391a1edc5e016e3498c67fc7bbb",
        ),
        (
            Chain::Internal,
            0,
            "xprvA3Ln3Gt3aphvUgzgEDT8vE2cYqb4PjFfpmbiFKphxLg1FjXQpkAk5M1ZKDY15bmCAHA35jTiawbFuwGtbDZogKF1WfjwxML4gK7WfYW5JRP",
            "882d74e5d0572d5a816cef0041a96b6c1de832f6f9676d9605c44d5e9a97d3dc",
        ),
    ];
    let keys: [SchnorrKey; 3] = core::array::from_fn(|idx| {
        let (chain, i, xprv, want_out) = specs[idx];
        let k = SchnorrKey::from_bip86_xprv(xprv);
        let derived = enrollment.derive(chain, i).unwrap();
        assert_eq!(to_hex(&k.output_key), want_out);
        assert_eq!(k.script, derived.script);
        k
    });
    // Foreign key: BIP 341 wallet-test-vectors.json keyPathSpending[0] input 0.
    let v: Value = serde_json::from_str(&repo_file(
        "crates/aegis-check/tests/data/bip341_wallet_test_vectors.json",
    ))
    .unwrap();
    let kp = &v["keyPathSpending"][0];
    let priv_bytes: [u8; 32] = hex(kp["inputSpending"][0]["intermediary"]["tweakedPrivkey"]
        .as_str()
        .unwrap())
    .try_into()
    .unwrap();
    let foreign = SchnorrKey::from_tweaked(NonZeroScalar::from_repr(priv_bytes.into()).unwrap());
    assert_eq!(
        foreign.script,
        hex(kp["given"]["utxosSpent"][0]["scriptPubKey"]
            .as_str()
            .unwrap())
    );
    (keys, foreign)
}

fn unsigned_spend(tag: u8, funding: &[TxOut], out_script: &[u8]) -> (Tx, Approved) {
    let total: u64 = funding.iter().map(|o| o.value).sum();
    let fee = 1_000u64;
    let tx = Tx {
        version: 2,
        inputs: (0..funding.len())
            .map(|i| TxIn {
                prevout: OutPoint {
                    txid: [tag.wrapping_add(i as u8); 32],
                    vout: i as u32,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffd,
                witness: Vec::new(),
            })
            .collect(),
        outputs: vec![TxOut {
            value: total - fee,
            script: out_script.to_vec(),
        }],
        locktime: 0,
    };
    let approved = Approved::from_parts(tx.clone(), funding.to_vec(), 5_000).unwrap();
    (tx, approved)
}

fn psbt_unfinalized_p2wpkh(unsigned: &Tx, signed: &Tx) -> Vec<u8> {
    let mut out = b"psbt\xff".to_vec();
    psbt_rec(&mut out, &[0x00], &unsigned.serialize_no_witness());
    out.push(0x00);
    for inp in &signed.inputs {
        let mut key = vec![0x02];
        key.extend_from_slice(&inp.witness[1]);
        psbt_rec(&mut out, &key, &inp.witness[0]);
        out.push(0x00);
    }
    out.resize(out.len() + unsigned.outputs.len(), 0x00);
    out
}

fn psbt_unfinalized_p2tr(unsigned: &Tx, signed: &Tx) -> Vec<u8> {
    let mut out = b"psbt\xff".to_vec();
    psbt_rec(&mut out, &[0x00], &unsigned.serialize_no_witness());
    out.push(0x00);
    for inp in &signed.inputs {
        psbt_rec(&mut out, &[0x13], &inp.witness[0]);
        out.push(0x00);
    }
    out.resize(out.len() + unsigned.outputs.len(), 0x00);
    out
}

fn psbt_finalized(unsigned: &Tx, signed: &Tx) -> Vec<u8> {
    let mut out = b"psbt\xff".to_vec();
    psbt_rec(&mut out, &[0x00], &unsigned.serialize_no_witness());
    out.push(0x00);
    for inp in &signed.inputs {
        let mut w = Vec::new();
        tx::write_compact(&mut w, inp.witness.len() as u64);
        for item in &inp.witness {
            tx::write_var_bytes(&mut w, item);
        }
        psbt_rec(&mut out, &[0x08], &w);
        out.push(0x00);
    }
    out.resize(out.len() + unsigned.outputs.len(), 0x00);
    out
}

fn psbt_rec(out: &mut Vec<u8>, k: &[u8], v: &[u8]) {
    tx::write_var_bytes(out, k);
    tx::write_var_bytes(out, v);
}

/// An earlier transaction and the account's coins that it spends.
type Past = (Tx, Vec<Option<TxOut>>);

fn earlier(history: &[Past], confirmed: bool) -> Vec<EarlierTx<'_>> {
    history
        .iter()
        .map(|(tx, f)| EarlierTx {
            tx,
            funding: f.iter().map(Option::as_ref).collect(),
            confirmed,
        })
        .collect()
}

/// The check with `history` in blocks. It must find the same when the history
/// is unconfirmed, except that nothing is then counted as compared.
fn with_history(a: &Approved, returned: &[u8], history: &[Past]) -> SignedCheck {
    let c = check_signed_with_history(a, returned, &[], Some(&earlier(history, true)));
    let u = check_signed_with_history(a, returned, &[], Some(&earlier(history, false)));
    assert_eq!(
        (&c.decision, &c.findings, &c.tx),
        (&u.decision, &u.findings, &u.tx)
    );
    assert_eq!(u.earlier.map(|e| e.compared), c.earlier.map(|_| 0));
    c
}

fn high_s_der(sig_with_type: &[u8]) -> Vec<u8> {
    let (r, s) = strict_der(sig_with_type).unwrap();
    let s = if s.len() == 33 { &s[1..] } else { s };
    let mut s32 = [0u8; 32];
    s32[32 - s.len()..].copy_from_slice(s);
    let neg = -Scalar::from_repr(s32.into()).unwrap();
    let s_der = der_integer(&neg.to_repr());
    let mut out = vec![0x30, (2 + r.len() + s_der.len()) as u8, 0x02, r.len() as u8];
    out.extend_from_slice(r);
    out.extend_from_slice(&s_der);
    out.push(*sig_with_type.last().unwrap());
    out
}

fn assert_matched(c: &SignedCheck, expected_tx: &Tx, label: &str) {
    assert_eq!(c.decision, Decision::Matched, "{label}: {:?}", c.findings);
    assert!(c.findings.is_empty(), "{label}: {:?}", c.findings);
    assert_eq!(
        c.tx.as_deref(),
        Some(expected_tx.serialize().as_slice()),
        "{label}"
    );
}

fn assert_repeated(c: &SignedCheck, expected_inputs: &[usize], label: &str) {
    assert_eq!(c.decision, Decision::Reject, "{label}: {:?}", c.findings);
    assert_eq!(c.tx, None, "{label}: tx must be withheld on RepeatedNonce");
    let want: Vec<SignedFinding> = expected_inputs
        .iter()
        .map(|&i| SignedFinding::RepeatedNonce(i))
        .collect();
    assert_eq!(c.findings, want, "{label}");
}

#[test]
fn finding_classification_and_nonce_point_anchors() {
    let f = SignedFinding::RepeatedNonce(2);
    assert_eq!(f.severity(), Decision::Reject);
    assert!(
        !f.is_tampering(),
        "RepeatedNonce points at the signer, not the host computer"
    );

    // Independent curve anchors for the four fixed test nonces (k = 1, 2, 3, 246).
    for (k, want_x, want_der_r_len) in [
        (1u64, GX_1, 32usize),
        (2, GX_2, 33),
        (3, GX_3, 33),
        (246, GX_246, 31),
    ] {
        let pt = (ProjectivePoint::GENERATOR * *nonce_scalar(k)).to_affine();
        let x: [u8; 32] = pt.x().into();
        assert_eq!(to_hex(&x), want_x, "k = {k}");
        let r_der = der_integer(&x);
        assert_eq!(r_der.len() - 2, want_der_r_len, "k = {k} DER r length");
    }
}

#[test]
fn ecdsa_repeats_within_transaction_and_normal_multi_input_payment() {
    let (keys, _) = bip84_keys();
    let funding = vec![
        TxOut {
            value: 100_000,
            script: keys[0].script.clone(),
        },
        TxOut {
            value: 80_000,
            script: keys[1].script.clone(),
        },
        TxOut {
            value: 60_000,
            script: keys[2].script.clone(),
        },
    ];
    let (unsigned, approved) = unsigned_spend(0x10, &funding, &keys[2].script);

    // Normal 3-input payment across three addresses with distinct nonces (1, 2, 246).
    let mut normal = unsigned.clone();
    normal.inputs[0].witness = keys[0].sign(&unsigned, 0, &funding[0], 1, 0x01);
    normal.inputs[1].witness = keys[1].sign(&unsigned, 1, &funding[1], 2, 0x01);
    normal.inputs[2].witness = keys[2].sign(&unsigned, 2, &funding[2], 246, 0x01);
    for (label, bytes) in [
        ("raw", normal.serialize()),
        ("partial_sig", psbt_unfinalized_p2wpkh(&unsigned, &normal)),
        ("finalized", psbt_finalized(&unsigned, &normal)),
    ] {
        assert_matched(&check_signed(&approved, &bytes), &normal, label);
    }

    // Repeat inside one transaction: same address on inputs 0 and 2 vs different
    // addresses on inputs 0 (`0/0`) and 2 (`1/0`), including the 31-byte DER `r`
    // nonce (`k = 246`) so padding to 32 bytes is exercised.
    for k in [1u64, 2, 246] {
        let mut repeated = normal.clone();
        repeated.inputs[0].witness = keys[0].sign(&unsigned, 0, &funding[0], k, 0x01);
        repeated.inputs[1].witness = keys[1].sign(&unsigned, 1, &funding[1], 3, 0x01);
        repeated.inputs[2].witness = keys[2].sign(&unsigned, 2, &funding[2], k, 0x01);
        for (label, bytes) in [
            ("raw", repeated.serialize()),
            ("partial_sig", psbt_unfinalized_p2wpkh(&unsigned, &repeated)),
            ("finalized", psbt_finalized(&unsigned, &repeated)),
        ] {
            assert_repeated(
                &check_signed(&approved, &bytes),
                &[0, 2],
                &format!("ecdsa intra-tx k={k} {label}"),
            );
        }
    }

    // Same address (`0/0`) spent twice in one transaction with the same nonce.
    let same_addr_funding = vec![
        TxOut {
            value: 70_000,
            script: keys[0].script.clone(),
        },
        TxOut {
            value: 50_000,
            script: keys[0].script.clone(),
        },
    ];
    let (u2, a2) = unsigned_spend(0x20, &same_addr_funding, &keys[2].script);
    let mut same_addr_repeat = u2.clone();
    same_addr_repeat.inputs[0].witness = keys[0].sign(&u2, 0, &same_addr_funding[0], 1, 0x01);
    same_addr_repeat.inputs[1].witness = keys[0].sign(&u2, 1, &same_addr_funding[1], 1, 0x01);
    assert_repeated(
        &check_signed(&a2, &same_addr_repeat.serialize()),
        &[0, 1],
        "ecdsa same-address intra-tx repeat",
    );

    // Only signatures that passed their own check are compared: input 1 carries
    // input 0's signature bytes (fails `BadSignature(1)`), so input 0 is not
    // accused of a repeated nonce.
    let mut bad_second = u2.clone();
    bad_second.inputs[0].witness = keys[0].sign(&u2, 0, &same_addr_funding[0], 1, 0x01);
    bad_second.inputs[1].witness = bad_second.inputs[0].witness.clone();
    let c = check_signed(&a2, &bad_second.serialize());
    assert_eq!(c.decision, Decision::Reject);
    assert_eq!(c.findings, vec![SignedFinding::BadSignature(1)]);
}

#[test]
fn ecdsa_repeats_across_transactions_addresses_rescan_and_history_filters() {
    let (keys, foreign) = bip84_keys();

    // Earlier transaction 1: spends `0/0` (nonce k = 246, 31-byte DER r) and a
    // foreign input (`None` in history) that happens to use nonce k = 3.
    let past_funding_0 = TxOut {
        value: 90_000,
        script: keys[0].script.clone(),
    };
    let foreign_funding = TxOut {
        value: 90_000,
        script: foreign.script.clone(),
    };
    let (past_u, _) = unsigned_spend(
        0x30,
        &[past_funding_0.clone(), foreign_funding.clone()],
        &keys[2].script,
    );
    let mut past_tx = past_u.clone();
    past_tx.inputs[0].witness = keys[0].sign(&past_u, 0, &past_funding_0, 246, 0x01);
    past_tx.inputs[1].witness = foreign.sign(&past_u, 1, &foreign_funding, 3, 0x01);
    let history_entry = (past_tx.clone(), vec![Some(past_funding_0.clone()), None]);

    // Current transaction: spends `0/0` (input 0) and `0/1` (input 1).
    let cur_funding = vec![
        TxOut {
            value: 110_000,
            script: keys[0].script.clone(),
        },
        TxOut {
            value: 95_000,
            script: keys[1].script.clone(),
        },
    ];
    let (cur_u, cur_a) = unsigned_spend(0x40, &cur_funding, &keys[2].script);

    // 1. Foreign input's nonce (k = 3) reused by our account: ignored because
    //    the foreign input has `None` funding.
    let mut uses_foreign_nonce = cur_u.clone();
    uses_foreign_nonce.inputs[0].witness = keys[0].sign(&cur_u, 0, &cur_funding[0], 1, 0x01);
    uses_foreign_nonce.inputs[1].witness = keys[1].sign(&cur_u, 1, &cur_funding[1], 3, 0x01);
    assert_matched(
        &with_history(
            &cur_a,
            &uses_foreign_nonce.serialize(),
            core::slice::from_ref(&history_entry),
        ),
        &uses_foreign_nonce,
        "foreign input with same nonce must be skipped",
    );

    // 2. Repeat across two transactions on the same address (`0/0` -> `0/0`).
    let mut same_addr_tx2 = cur_u.clone();
    same_addr_tx2.inputs[0].witness = keys[0].sign(&cur_u, 0, &cur_funding[0], 246, 0x01);
    same_addr_tx2.inputs[1].witness = keys[1].sign(&cur_u, 1, &cur_funding[1], 2, 0x01);
    assert_repeated(
        &with_history(
            &cur_a,
            &same_addr_tx2.serialize(),
            core::slice::from_ref(&history_entry),
        ),
        &[0],
        "ecdsa repeat across two transactions (same address)",
    );

    // 3. Repeat across two transactions AND two addresses of one account (`0/0` -> `0/1`).
    let mut cross_addr_tx2 = cur_u.clone();
    cross_addr_tx2.inputs[0].witness = keys[0].sign(&cur_u, 0, &cur_funding[0], 1, 0x01);
    cross_addr_tx2.inputs[1].witness = keys[1].sign(&cur_u, 1, &cur_funding[1], 246, 0x01);
    assert_repeated(
        &with_history(
            &cur_a,
            &cross_addr_tx2.serialize(),
            core::slice::from_ref(&history_entry),
        ),
        &[1],
        "ecdsa repeat across two transactions and two addresses",
    );

    // 4. Rescan of `uses_foreign_nonce` (raw, PARTIAL_SIG PSBT, finalized PSBT).
    let rescan_history = vec![
        history_entry.clone(),
        (
            uses_foreign_nonce.clone(),
            cur_funding.iter().cloned().map(Some).collect(),
        ),
    ];
    for (label, bytes) in [
        ("raw", uses_foreign_nonce.serialize()),
        (
            "partial_sig",
            psbt_unfinalized_p2wpkh(&cur_u, &uses_foreign_nonce),
        ),
        ("finalized", psbt_finalized(&cur_u, &uses_foreign_nonce)),
    ] {
        assert_matched(
            &with_history(&cur_a, &bytes, &rescan_history),
            &uses_foreign_nonce,
            &format!("ecdsa rescan {label}"),
        );
    }

    // 5. Rescan does not hide a real collision when history holds BOTH an older
    //    transaction with that nonce and a copy of the returned transaction.
    let both_in_history = vec![
        history_entry,
        (
            cross_addr_tx2.clone(),
            cur_funding.iter().cloned().map(Some).collect(),
        ),
    ];
    assert_repeated(
        &with_history(&cur_a, &cross_addr_tx2.serialize(), &both_in_history),
        &[1],
        "ecdsa rescan must not mask earlier collision",
    );

    // 6. Same txid and input index, same nonce, different signature bytes
    //    (earlier signed with SIGHASH_ALL|ANYONECANPAY 0x81, now with 0x01):
    //    not a rescan, must REJECT.
    let mut acp_same_tx = uses_foreign_nonce.clone();
    acp_same_tx.inputs[0].witness = keys[0].sign(&cur_u, 0, &cur_funding[0], 1, 0x81);
    let acp_history = vec![(acp_same_tx, cur_funding.iter().cloned().map(Some).collect())];
    assert_repeated(
        &with_history(&cur_a, &uses_foreign_nonce.serialize(), &acp_history),
        &[0],
        "ecdsa same txid and input with different sighash signature bytes",
    );

    // 7. Earlier signature that does not verify (bit flipped in S, wrong key,
    //    or server high-S malleation on the same txid): ignored.
    let mut flipped = past_tx.clone();
    let last_s = flipped.inputs[0].witness[0].len() - 2;
    flipped.inputs[0].witness[0][last_s] ^= 0x01;

    let mut wrong_key = past_tx.clone();
    wrong_key.inputs[0].witness[1] = keys[1].pubkey.to_vec();

    let mut malleated_rescan = uses_foreign_nonce.clone();
    malleated_rescan.inputs[0].witness[0] = high_s_der(&malleated_rescan.inputs[0].witness[0]);

    // 8. Earlier inputs with empty or odd witnesses, non-SegWit funding script,
    //    and mismatched funding vector lengths: skipped without panicking.
    let mut empty_w = past_tx.clone();
    empty_w.inputs[0].witness.clear();

    let mut one_item_w = past_tx.clone();
    one_item_w.inputs[0].witness.truncate(1);

    let mut three_item_w = past_tx.clone();
    three_item_w.inputs[0].witness.push(vec![0x00]);

    let mut short_sig_w = past_tx;
    short_sig_w.inputs[0].witness[0] = vec![0x30, 0x01];

    let non_segwit = TxOut {
        value: 90_000,
        script: hex("a9140102030405060708090a0b0c0d0e0f101112131487"),
    };

    let bad_history = vec![
        (flipped, vec![Some(past_funding_0.clone()), None]),
        (wrong_key, vec![Some(past_funding_0.clone()), None]),
        (
            malleated_rescan,
            cur_funding.iter().cloned().map(Some).collect(),
        ),
        (empty_w.clone(), vec![Some(past_funding_0.clone()), None]),
        (one_item_w, vec![Some(past_funding_0.clone()), None]),
        (three_item_w, vec![Some(past_funding_0.clone()), None]),
        (short_sig_w, vec![Some(past_funding_0), None]),
        (empty_w.clone(), vec![Some(non_segwit), None]),
        (empty_w, Vec::new()),
    ];
    assert_matched(
        &with_history(&cur_a, &same_addr_tx2.serialize(), &bad_history),
        &same_addr_tx2,
        "ecdsa invalid and malformed history witnesses must be ignored",
    );
    assert_matched(
        &with_history(&cur_a, &uses_foreign_nonce.serialize(), &bad_history),
        &uses_foreign_nonce,
        "ecdsa high-S server malleation on rescan must be ignored",
    );
}

#[test]
fn bip340_repeats_within_transaction_and_normal_multi_input_payment() {
    let (keys, _) = bip86_keys();
    let funding = vec![
        TxOut {
            value: 100_000,
            script: keys[0].script.clone(),
        },
        TxOut {
            value: 80_000,
            script: keys[1].script.clone(),
        },
        TxOut {
            value: 60_000,
            script: keys[2].script.clone(),
        },
    ];
    let (unsigned, approved) = unsigned_spend(0x50, &funding, &keys[2].script);

    // Normal 3-input P2TR payment mixing SIGHASH_DEFAULT (0x00) and SIGHASH_ALL (0x01).
    let mut normal = unsigned.clone();
    normal.inputs[0].witness = keys[0].sign(&unsigned, 0, &funding, 1, 0x00);
    normal.inputs[1].witness = keys[1].sign(&unsigned, 1, &funding, 2, 0x01);
    normal.inputs[2].witness = keys[2].sign(&unsigned, 2, &funding, 3, 0x00);
    for (label, bytes) in [
        ("raw", normal.serialize()),
        ("tap_key_sig", psbt_unfinalized_p2tr(&unsigned, &normal)),
        ("finalized", psbt_finalized(&unsigned, &normal)),
    ] {
        assert_matched(&check_signed(&approved, &bytes), &normal, label);
    }

    // Repeat inside one transaction across two addresses (`0/0` with DEFAULT
    // 64B and `0/1` with ALL 65B, both using nonce k = 2).
    let mut repeated = normal.clone();
    repeated.inputs[0].witness = keys[0].sign(&unsigned, 0, &funding, 2, 0x00);
    repeated.inputs[1].witness = keys[1].sign(&unsigned, 1, &funding, 2, 0x01);
    for (label, bytes) in [
        ("raw", repeated.serialize()),
        ("tap_key_sig", psbt_unfinalized_p2tr(&unsigned, &repeated)),
        ("finalized", psbt_finalized(&unsigned, &repeated)),
    ] {
        assert_repeated(
            &check_signed(&approved, &bytes),
            &[0, 1],
            &format!("bip340 intra-tx {label}"),
        );
    }

    // Only signatures that passed their own check are compared: input 1 has a
    // corrupted s byte (`BadSignature(1)`), so input 0 is not flagged.
    let mut bad_second = repeated;
    bad_second.inputs[1].witness[0][40] ^= 0x01;
    let c = check_signed(&approved, &bad_second.serialize());
    assert_eq!(c.decision, Decision::Reject);
    assert_eq!(c.findings, vec![SignedFinding::BadSignature(1)]);
}

#[test]
fn bip340_repeats_across_transactions_addresses_partial_funding_and_filters() {
    let (keys, foreign) = bip86_keys();

    // Earlier transaction A (all funding known): spends `0/0` (nonce k = 1) and
    // `0/1` (nonce k = 2). Because every funding output is known, signatures
    // are verified against BIP 341.
    let past_full_funding = vec![
        TxOut {
            value: 90_000,
            script: keys[0].script.clone(),
        },
        TxOut {
            value: 70_000,
            script: keys[1].script.clone(),
        },
    ];
    let (past_full_u, _) = unsigned_spend(0x60, &past_full_funding, &keys[2].script);
    let mut past_full_tx = past_full_u.clone();
    past_full_tx.inputs[0].witness = keys[0].sign(&past_full_u, 0, &past_full_funding, 1, 0x00);
    past_full_tx.inputs[1].witness = keys[1].sign(&past_full_u, 1, &past_full_funding, 2, 0x01);
    let full_entry = (
        past_full_tx.clone(),
        past_full_funding.iter().cloned().map(Some).collect(),
    );

    // Earlier transaction B (partial funding: input 0 is ours with nonce k = 246,
    // input 1 is foreign `None` with nonce k = 3): input 1 is skipped; input 0
    // cannot run BIP 341 verification without input 1's TxOut, so it is skipped
    // too, even though its signature is valid.
    let past_mixed_real = vec![
        TxOut {
            value: 85_000,
            script: keys[0].script.clone(),
        },
        TxOut {
            value: 85_000,
            script: foreign.script.clone(),
        },
    ];
    let (past_mixed_u, _) = unsigned_spend(0x70, &past_mixed_real, &keys[2].script);
    let mut past_mixed_tx = past_mixed_u.clone();
    past_mixed_tx.inputs[0].witness = keys[0].sign(&past_mixed_u, 0, &past_mixed_real, 246, 0x00);
    past_mixed_tx.inputs[1].witness = foreign.sign(&past_mixed_u, 1, &past_mixed_real, 3, 0x00);
    let partial_entry = (
        past_mixed_tx.clone(),
        vec![Some(past_mixed_real[0].clone()), None],
    );

    // Current transaction spending `0/0` (input 0) and `1/0` (input 1).
    let cur_funding = vec![
        TxOut {
            value: 120_000,
            script: keys[0].script.clone(),
        },
        TxOut {
            value: 95_000,
            script: keys[2].script.clone(),
        },
    ];
    let (cur_u, cur_a) = unsigned_spend(0x80, &cur_funding, &keys[1].script);

    // 1. Foreign input's nonce (k = 3) on `None` slot is skipped.
    let mut clean = cur_u.clone();
    clean.inputs[0].witness = keys[0].sign(&cur_u, 0, &cur_funding, 3, 0x00);
    clean.inputs[1].witness = keys[2].sign(&cur_u, 1, &cur_funding, 4, 0x00);
    assert_matched(
        &with_history(
            &cur_a,
            &clean.serialize(),
            &[full_entry.clone(), partial_entry.clone()],
        ),
        &clean,
        "bip340 foreign input with same nonce must be skipped",
    );

    // 2. Repeat across two transactions on the same address (`0/0` -> `0/0`, k = 1).
    let mut same_addr = clean.clone();
    same_addr.inputs[0].witness = keys[0].sign(&cur_u, 0, &cur_funding, 1, 0x00);
    assert_repeated(
        &with_history(
            &cur_a,
            &same_addr.serialize(),
            core::slice::from_ref(&full_entry),
        ),
        &[0],
        "bip340 repeat across two transactions (same address)",
    );

    // 3. Repeat across two transactions AND two addresses (`0/1` -> `1/0`, k = 2).
    let mut cross_addr = clean.clone();
    cross_addr.inputs[1].witness = keys[2].sign(&cur_u, 1, &cur_funding, 2, 0x00);
    assert_repeated(
        &with_history(
            &cur_a,
            &cross_addr.serialize(),
            core::slice::from_ref(&full_entry),
        ),
        &[1],
        "bip340 repeat across two transactions and two addresses",
    );

    // 4. The valid signature with k = 246 is skipped while input 1's funding is
    //    unknown, and is a repeat once every funding output is known. Input 1
    //    (k = 3) then counts as the account's too and matches input 0.
    let mut partial_repeat = clean.clone();
    partial_repeat.inputs[1].witness = keys[2].sign(&cur_u, 1, &cur_funding, 246, 0x00);
    assert_matched(
        &with_history(
            &cur_a,
            &partial_repeat.serialize(),
            core::slice::from_ref(&partial_entry),
        ),
        &partial_repeat,
        "bip340 history signature with an unknown funding output must be skipped",
    );
    let mixed_known: Vec<Option<TxOut>> = past_mixed_real.iter().cloned().map(Some).collect();
    assert_repeated(
        &with_history(
            &cur_a,
            &partial_repeat.serialize(),
            &[(past_mixed_tx.clone(), mixed_known.clone())],
        ),
        &[0, 1],
        "bip340 repeat once every funding output is known",
    );

    // 5. Rescan of `clean` (raw, TAP_KEY_SIG PSBT, finalized PSBT).
    let rescan_history = vec![
        full_entry,
        partial_entry,
        (
            clean.clone(),
            cur_funding.iter().cloned().map(Some).collect(),
        ),
    ];
    for (label, bytes) in [
        ("raw", clean.serialize()),
        ("tap_key_sig", psbt_unfinalized_p2tr(&cur_u, &clean)),
        ("finalized", psbt_finalized(&cur_u, &clean)),
    ] {
        assert_matched(
            &with_history(&cur_a, &bytes, &rescan_history),
            &clean,
            &format!("bip340 rescan {label}"),
        );
    }

    // 6. Same txid and input index, same nonce, different signature bytes
    //    (65-byte SIGHASH_ALL 0x01 in history vs 64-byte SIGHASH_DEFAULT 0x00):
    //    different BIP 341 message under the same nonce is a repeat, not a rescan.
    let mut all_on_same_tx = clean.clone();
    all_on_same_tx.inputs[0].witness = keys[0].sign(&cur_u, 0, &cur_funding, 3, 0x01);
    let diff_sig_history = vec![(
        all_on_same_tx,
        cur_funding.iter().cloned().map(Some).collect(),
    )];
    assert_repeated(
        &with_history(&cur_a, &clean.serialize(), &diff_sig_history),
        &[0],
        "bip340 same txid and input with DEFAULT vs ALL signature bytes",
    );

    // 7. When all funding outputs ARE known, a server-corrupted witness that
    //    fails `schnorr_verify` is ignored even if its first 32 bytes match.
    let mut corrupted_full = past_full_tx.clone();
    corrupted_full.inputs[0].witness[0][50] ^= 0x01;
    corrupted_full.inputs[1].witness[0][50] ^= 0x01;

    // 8. Empty and odd P2TR witnesses (0 items, 2 items/annex, 63 bytes,
    //    65 bytes with invalid sighash 0x00 or 0x04) never panic and are skipped.
    //    Input 1's witness is emptied so that only input 0 could match.
    past_mixed_tx.inputs[1].witness.clear();
    let mut empty_w = past_mixed_tx.clone();
    empty_w.inputs[0].witness.clear();

    let mut two_items_w = past_mixed_tx.clone();
    two_items_w.inputs[0].witness.push(vec![0x50]);

    let mut len63_w = past_mixed_tx.clone();
    len63_w.inputs[0].witness[0].truncate(63);

    let mut ht00_w = past_mixed_tx.clone();
    ht00_w.inputs[0].witness[0].push(0x00);

    let mut ht04_w = past_mixed_tx;
    ht04_w.inputs[0].witness[0].push(0x04);

    let bad_history = vec![
        (
            corrupted_full,
            past_full_funding.iter().cloned().map(Some).collect(),
        ),
        (empty_w.clone(), mixed_known.clone()),
        (two_items_w, mixed_known.clone()),
        (len63_w, mixed_known.clone()),
        (ht00_w, mixed_known.clone()),
        (ht04_w, mixed_known.clone()),
        (empty_w, Vec::new()),
    ];
    assert_matched(
        &with_history(&cur_a, &same_addr.serialize(), &bad_history),
        &same_addr,
        "bip340 corrupted verified signature in history must be ignored",
    );
    assert_matched(
        &with_history(&cur_a, &partial_repeat.serialize(), &bad_history),
        &partial_repeat,
        "bip340 malformed witnesses in history must be skipped",
    );
}

fn known(funding: &[TxOut]) -> Vec<Option<TxOut>> {
    funding.iter().cloned().map(Some).collect()
}

fn spend_of(keys: &[&[u8]]) -> Vec<TxOut> {
    keys.iter()
        .map(|k| TxOut {
            value: 100_000,
            script: k.to_vec(),
        })
        .collect()
}

/// No signature hash covers a scriptSig, so a server can add one to a copy of
/// the returned transaction: the txid changes and the signatures still verify.
/// The copy can't be mined (BIP 141), and it is the same signature, so it must
/// not be called a repeat.
#[test]
fn a_rescan_with_an_invented_script_sig_is_not_a_repeat() {
    let (ek, _) = bip84_keys();
    let f = spend_of(&[&ek[0].script, &ek[1].script]);
    let (u, a) = unsigned_spend(0x90, &f, &ek[2].script);
    let mut t = u.clone();
    t.inputs[0].witness = ek[0].sign(&u, 0, &f[0], 1, 0x01);
    t.inputs[1].witness = ek[1].sign(&u, 1, &f[1], 2, 0x01);
    let mut copy = t.clone();
    copy.inputs[1].script_sig = vec![0x51];
    assert_ne!(copy.txid(), t.txid());
    for funding in [known(&f), vec![Some(f[0].clone()), None]] {
        assert_matched(
            &with_history(&a, &t.serialize(), &[(copy.clone(), funding)]),
            &t,
            "ecdsa invented scriptSig",
        );
    }

    let (sk, _) = bip86_keys();
    let f = spend_of(&[&sk[0].script, &sk[1].script]);
    let (u, a) = unsigned_spend(0x90, &f, &sk[2].script);
    let mut t = u.clone();
    t.inputs[0].witness = sk[0].sign(&u, 0, &f, 1, 0x00);
    t.inputs[1].witness = sk[1].sign(&u, 1, &f, 2, 0x00);
    let mut copy = t.clone();
    copy.inputs[1].script_sig = vec![0x51];
    assert_matched(
        &with_history(&a, &t.serialize(), &[(copy, known(&f))]),
        &t,
        "bip340 invented scriptSig",
    );
}

/// Low S is relay policy (BIP 146), not consensus, so a mined high-S signature
/// is a real one and its nonce counts.
#[test]
fn an_earlier_high_s_signature_counts() {
    let (keys, _) = bip84_keys();
    let pf = spend_of(&[&keys[0].script]);
    let (pu, _) = unsigned_spend(0xa0, &pf, &keys[2].script);
    let mut past = pu.clone();
    past.inputs[0].witness = keys[0].sign(&pu, 0, &pf[0], 2, 0x01);
    past.inputs[0].witness[0] = high_s_der(&past.inputs[0].witness[0]);
    let f = spend_of(&[&keys[1].script]);
    let (u, a) = unsigned_spend(0xb0, &f, &keys[2].script);
    let mut t = u.clone();
    t.inputs[0].witness = keys[1].sign(&u, 0, &f[0], 2, 0x01);
    assert_repeated(
        &with_history(&a, &t.serialize(), &[(past, known(&pf))]),
        &[0],
        "high-S earlier signature",
    );
}

/// Anyone can find a public key under which a chosen `r` verifies for an
/// invented transaction. It isn't the account's key, so it must be ignored.
#[test]
fn an_invented_signature_under_another_key_is_ignored() {
    let (keys, _) = bip84_keys();
    let f = spend_of(&[&keys[0].script]);
    let (u, a) = unsigned_spend(0xb0, &f, &keys[2].script);
    let mut t = u.clone();
    t.inputs[0].witness = keys[0].sign(&u, 0, &f[0], 1, 0x01);

    let pf = spend_of(&[&keys[1].script]);
    let (mut past, _) = unsigned_spend(0xa0, &pf, &keys[2].script);
    let code = p2wpkh_script_code(&pf[0].script[2..22]);
    let digest = bip143(&past, 0, &code, pf[0].value, 1).unwrap();
    let r: [u8; 32] = hex(GX_1).try_into().unwrap();
    let mut s = [0u8; 32];
    s[31] = 9;
    let sig = k256::ecdsa::Signature::from_scalars(r, s).unwrap();
    let id = k256::ecdsa::RecoveryId::from_byte(0).unwrap();
    let key = k256::ecdsa::VerifyingKey::recover_from_prehash(&digest, &sig, id).unwrap();
    let key = key.to_encoded_point(true).as_bytes().to_vec();
    let mut der = sig.to_der().as_bytes().to_vec();
    assert!(ecdsa_verify(&key, &digest, &der));
    der.push(0x01);
    past.inputs[0].witness = vec![der, key];
    assert_matched(
        &with_history(&a, &t.serialize(), &[(past, known(&pf))]),
        &t,
        "signature under a recovered key",
    );
}

/// Earlier Taproot signatures count whatever they sign: all seven sighash
/// types of BIP 341. The same signature on a copy of the payment is a rescan.
#[test]
fn an_earlier_p2tr_signature_counts_with_every_sighash_type() {
    let (keys, _) = bip86_keys();
    let pf = spend_of(&[&keys[1].script, &keys[0].script]);
    let (past_u, _) = unsigned_spend(0xc0, &pf, &keys[2].script);
    let f = spend_of(&[&keys[0].script]);
    let (u, a) = unsigned_spend(0xd0, &f, &keys[2].script);
    let mut t = u.clone();
    t.inputs[0].witness = keys[0].sign(&u, 0, &f, 1, 0x00);
    for hash_type in [0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83] {
        // Input 0, because SIGHASH_SINGLE needs an output with its index.
        let mut past = past_u.clone();
        past.inputs[0].witness = keys[1].sign(&past_u, 0, &pf, 1, hash_type);
        past.inputs[1].witness = keys[0].sign(&past_u, 1, &pf, 2, 0x00);
        let c = with_history(&a, &t.serialize(), &[(past.clone(), known(&pf))]);
        assert_repeated(&c, &[0], &format!("sighash type {hash_type:#04x}"));

        // The type byte is signed, so another one leaves nothing to compare.
        let sig = &mut past.inputs[0].witness[0];
        sig.truncate(64);
        sig.push(if hash_type == 0x81 { 0x82 } else { 0x81 });
        let c = with_history(&a, &t.serialize(), &[(past, known(&pf))]);
        assert_matched(&c, &t, "changed sighash type");
        let want = Earlier {
            compared: 1,
            unverified: 1,
        };
        assert_eq!(c.earlier, Some(want));
    }
}

/// What was not compared is counted, never passed over in silence.
#[test]
fn the_result_says_what_was_compared() {
    let (keys, foreign) = bip84_keys();
    let f = spend_of(&[&keys[0].script]);
    let (u, a) = unsigned_spend(0xb0, &f, &keys[2].script);
    let mut t = u.clone();
    t.inputs[0].witness = keys[0].sign(&u, 0, &f[0], 1, 0x01);
    let count = |history: &[Past]| {
        let c = with_history(&a, &t.serialize(), history);
        assert_matched(&c, &t, "no repeat");
        let e = c.earlier.expect("compared");
        (e.compared, e.unverified)
    };
    assert_eq!(check_signed(&a, &t.serialize()).earlier, None);
    assert_eq!(count(&[]), (0, 0));

    // Two inputs of the account and one of someone else.
    let pf = spend_of(&[&keys[0].script, &keys[1].script, &foreign.script]);
    let (past_u, _) = unsigned_spend(0xa0, &pf, &keys[2].script);
    let mut past = past_u.clone();
    past.inputs[0].witness = keys[0].sign(&past_u, 0, &pf[0], 2, 0x01);
    past.inputs[1].witness = keys[1].sign(&past_u, 1, &pf[1], 3, 0x01);
    let mut mine = known(&pf);
    mine[2] = None;
    assert_eq!(count(&[(past.clone(), mine.clone())]), (2, 0));
    // A witness that the server changed or left out.
    past.inputs[1].witness[0][40] ^= 1;
    assert_eq!(count(&[(past.clone(), mine.clone())]), (1, 1));
    past.inputs[0].witness.clear();
    assert_eq!(count(&[(past, mine)]), (0, 2));

    // No block can hold a payment that spends one coin twice, whoever says so
    // and however well both inputs are signed.
    let pf = spend_of(&[&keys[0].script, &keys[0].script]);
    let (mut twice, _) = unsigned_spend(0xa0, &pf, &keys[2].script);
    twice.inputs[1].prevout = twice.inputs[0].prevout;
    let past_u = twice.clone();
    for (n, i) in twice.inputs.iter_mut().enumerate() {
        i.witness = keys[0].sign(&past_u, n, &pf[n], 2, 0x01);
    }
    assert_eq!(count(&[(twice, known(&pf))]), (0, 2));

    // Taproot signs every input's coin, so one unknown coin hides both, except
    // with ANYONECANPAY, which signs only its own (BIP 341; #686, F-28).
    let (tr, _) = bip86_keys();
    let pf = spend_of(&[&tr[0].script, &tr[1].script, &foreign.script]);
    let (past_u, _) = unsigned_spend(0xa0, &pf, &keys[2].script);
    let mut past = past_u.clone();
    past.inputs[0].witness = tr[0].sign(&past_u, 0, &pf, 2, 0x00);
    past.inputs[1].witness = tr[1].sign(&past_u, 1, &pf, 3, 0x00);
    let mut mine = known(&pf);
    mine[2] = None;
    assert_eq!(count(&[(past.clone(), mine.clone())]), (0, 2));
    past.inputs[1].witness = tr[1].sign(&past_u, 1, &pf, 3, 0x81);
    assert_eq!(count(&[(past, mine)]), (1, 1));
}

/// A repeat with an earlier Taproot signature that signs only its own coin is
/// found although another input's coin is unknown (#686, F-28).
#[test]
fn an_unknown_coin_does_not_hide_an_anyonecanpay_repeat() {
    let (keys, foreign) = bip86_keys();
    let pf = spend_of(&[&keys[1].script, &foreign.script]);
    let (past_u, _) = unsigned_spend(0xc0, &pf, &keys[2].script);
    let f = spend_of(&[&keys[0].script]);
    let (u, a) = unsigned_spend(0xd0, &f, &keys[2].script);
    let mut t = u.clone();
    t.inputs[0].witness = keys[0].sign(&u, 0, &f, 1, 0x00);
    for hash_type in [0x81, 0x82, 0x83] {
        let mut past = past_u.clone();
        past.inputs[0].witness = keys[1].sign(&past_u, 0, &pf, 1, hash_type);
        let c = with_history(
            &a,
            &t.serialize(),
            &[(past, vec![Some(pf[0].clone()), None])],
        );
        assert_repeated(&c, &[0], &format!("sighash type {hash_type:#04x}"));
    }
}

/// Consensus takes any sighash byte (BIP 143 signs it as it is) and an
/// uncompressed key in a P2WPKH input, although nodes relay neither
/// (#686, F-28).
#[test]
fn an_earlier_p2wpkh_signature_that_only_a_miner_takes_counts() {
    let (keys, _) = bip84_keys();
    let f = spend_of(&[&keys[0].script]);
    let (u, a) = unsigned_spend(0xb0, &f, &keys[2].script);
    let mut t = u.clone();
    t.inputs[0].witness = keys[0].sign(&u, 0, &f[0], 1, 0x01);
    let raw = t.serialize();
    for hash_type in [0x00, 0x04, 0x41, 0x80, 0xff] {
        let (mut past, _) = unsigned_spend(0xa0, &f, &keys[2].script);
        past.inputs[0].witness = keys[0].sign(&past, 0, &f[0], 1, hash_type);
        let c = with_history(&a, &raw, &[(past, known(&f))]);
        assert_repeated(&c, &[0], &format!("sighash byte {hash_type:#04x}"));
    }

    let point = (ProjectivePoint::GENERATOR * *keys[1].secret)
        .to_affine()
        .to_encoded_point(false);
    let mut long = keys[1].clone();
    long.script = [&[0x00, 0x14][..], &hash160(point.as_bytes())].concat();
    let pf = spend_of(&[&long.script]);
    let (mut past, _) = unsigned_spend(0xa0, &pf, &keys[2].script);
    past.inputs[0].witness = long.sign(&past, 0, &pf[0], 1, 0x01);
    past.inputs[0].witness[1] = point.as_bytes().to_vec();
    let c = with_history(&a, &raw, &[(past, known(&pf))]);
    assert_repeated(&c, &[0], "uncompressed key");
}

/// A server that knows the payment's nonce (it is public after a broadcast)
/// invents transactions whose inputs all carry the payment's own signature,
/// which verifies for none of them. Each check hashes the whole transaction,
/// so checking every input would be quadratic.
#[test]
fn invented_transactions_do_not_slow_the_check() {
    let (keys, _) = bip84_keys();
    let f = spend_of(&[&keys[0].script]);
    let (u, a) = unsigned_spend(0xb0, &f, &keys[2].script);
    let mut t = u.clone();
    t.inputs[0].witness = keys[0].sign(&u, 0, &f[0], 1, 0x01);
    let raw = t.serialize();
    let invented = |inputs: usize, distinct: bool| {
        let mut big = u.clone();
        big.inputs = (0..inputs as u32)
            .map(|n| {
                let mut i = t.inputs[0].clone();
                i.prevout = OutPoint {
                    txid: [0xee; 32],
                    vout: if distinct { n } else { 0 },
                };
                i
            })
            .collect();
        big
    };
    // One that a mempool could hold, and one that no block can.
    work_harness::assert_near_linear(
        "check_signed_with_history on invented transactions",
        300,
        |n| (invented(n, true), invented(n, false)),
        |(big, twice)| {
            let history = [(big, false), (twice, true)].map(|(tx, confirmed)| EarlierTx {
                tx,
                funding: vec![Some(&f[0]); tx.inputs.len()],
                confirmed,
            });
            let c = check_signed_with_history(&a, &raw, &[], Some(&history));
            assert_matched(&c, &t, "invented history");
            assert_eq!(
                c.earlier.unwrap().unverified,
                big.inputs.len() + twice.inputs.len()
            );
        },
    );
}

/// A payment with one signature has 17 unconfirmed signatures verified: its
/// own nonce count plus 16. Only signatures that claim its nonce are counted
/// against that, and one that is left out is reported.
#[test]
fn the_limit_on_unconfirmed_signatures_is_exact() {
    let (keys, _) = bip84_keys();
    let f = spend_of(&[&keys[0].script]);
    let (u, a) = unsigned_spend(0xb0, &f, &keys[2].script);
    let mut t = u.clone();
    t.inputs[0].witness = keys[0].sign(&u, 0, &f[0], 1, 0x01);
    let (mut repeat, _) = unsigned_spend(0xa0, &f, &keys[2].script);
    repeat.inputs[0].witness = keys[0].sign(&repeat, 0, &f[0], 1, 0x01);
    let run = |junk: usize, witness: &Vec<Vec<u8>>| {
        let mut big = u.clone();
        big.inputs = (0..junk as u32)
            .map(|vout| {
                let mut i = u.inputs[0].clone();
                i.prevout = OutPoint {
                    txid: [0xee; 32],
                    vout,
                };
                i.witness = witness.clone();
                i
            })
            .collect();
        let history = [&big, &repeat].map(|tx| EarlierTx {
            tx,
            funding: vec![Some(&f[0]); tx.inputs.len()],
            confirmed: false,
        });
        check_signed_with_history(&a, &t.serialize(), &[], Some(&history))
    };
    let own = &t.inputs[0].witness;
    assert_repeated(&run(16, own), &[0], "the 17th is verified");
    let c = run(17, own);
    assert_matched(&c, &t, "the 18th is not");
    let earlier = c.earlier.unwrap();
    assert_eq!((earlier.compared, earlier.unverified), (0, 18));
    let other = keys[0].sign(&u, 0, &f[0], 2, 0x01);
    assert_repeated(&run(1_000, &other), &[0], "other nonces are free");
}

/// The nonces of an earlier check stand in for a payment no server lists.
#[test]
fn the_callers_own_record_is_compared_without_a_history() {
    let (keys, _) = bip84_keys();
    let f = spend_of(&[&keys[0].script, &keys[1].script]);
    let (u, a) = unsigned_spend(0xb0, &f, &keys[2].script);
    let mut t = u.clone();
    t.inputs[0].witness = keys[0].sign(&u, 0, &f[0], 1, 0x01);
    t.inputs[1].witness = keys[1].sign(&u, 1, &f[1], 2, 0x01);
    let raw = t.serialize();
    let run = |own: &[SignedNonce]| check_signed_with_history(&a, &raw, own, None);

    let first = run(&[]);
    assert_matched(&first, &t, "no record");
    assert_eq!((first.earlier, first.nonces.len()), (None, 2));
    assert_eq!(check_signed(&a, &raw).nonces, first.nonces);
    // `r` of the nonces 1 and 2, and the digests BIP 143 gives.
    for (n, k) in [(0, 1u64), (1, 2)] {
        let r: [u8; 32] = (ProjectivePoint::GENERATOR * Scalar::from(k))
            .to_affine()
            .x()
            .into();
        let code = p2wpkh_script_code(&keys[n].script[2..22]);
        let digest = bip143(&u, n, &code, f[n].value, 1).unwrap();
        assert_eq!(first.nonces[n], SignedNonce { nonce: r, digest });
    }
    // The same return scanned again.
    assert_matched(&run(&first.nonces), &t, "a rescan");
    // One nonce, another message.
    let mut other = first.nonces[1];
    other.digest[0] ^= 1;
    let c = run(&[first.nonces[0], other]);
    assert_repeated(&c, &[1], "a repeat of a recorded nonce");
    assert!(c.nonces.is_empty(), "a refused return records nothing");
}
