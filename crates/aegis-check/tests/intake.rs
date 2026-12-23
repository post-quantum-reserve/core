//! Which `GLOBAL_XPUB` records leave a wallet's PSBT before the check (§5.1#7).
//!
//! The account is BIP 84's test wallet. `OWN` is the 78-byte payload of the
//! `zpub` that BIP 84 prints, Base58Check-decoded outside this crate.

use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::intake::without_account_xpub;
use aegis_check::psbt::{decode, DecodeResult, Malformed};
use aegis_check::rules::{GlobalKey, ScriptKind};
use aegis_check::tx;

mod support;
use support::hex;

const ZPUB: &str = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";
const OWN: &str = "04b24746037ef32bdb800000004a53a0ab21b9dc95869c4e92a161194e03c0ef3ff5014ac692f433c4765490fc02707a62fdacc26ea9b63b1c197906f56ee0180d0bcf1966e1a2da34f5f3a09a9b";
/// Fingerprint 73c5da0a, then 84h, 0h, 0h as little-endian u32s.
const ORIGIN: &str = "73c5da0a540000800000008000000080";

fn enrolled() -> Enrollment {
    Enrollment {
        kind: ScriptKind::P2wpkh,
        xpub: Xpub::parse(ZPUB).unwrap(),
        fingerprint: [0x73, 0xc5, 0xda, 0x0a],
        account_path: vec![84 | 0x8000_0000, 0x8000_0000, 0x8000_0000],
    }
}

/// One input, one output, with `records` in the global map before (`true`) or
/// after the unsigned transaction.
fn psbt(records: &[(bool, Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut utx = hex("0200000001");
    utx.extend([0x11; 32]);
    utx.extend(hex("0000000000ffffffff01e803000000000000016a00000000"));
    let mut b = b"psbt\xff".to_vec();
    let put = |b: &mut Vec<u8>, first: bool| {
        for (_, k, v) in records.iter().filter(|r| r.0 == first) {
            tx::write_var_bytes(b, k);
            tx::write_var_bytes(b, v);
        }
    };
    put(&mut b, true);
    tx::write_var_bytes(&mut b, &[0x00]);
    tx::write_var_bytes(&mut b, &utx);
    put(&mut b, false);
    b.extend([0, 0, 0]);
    b
}

fn xpub_key(x: &[u8]) -> Vec<u8> {
    [&[0x01], x].concat()
}

fn own(first: bool) -> (bool, Vec<u8>, Vec<u8>) {
    (first, xpub_key(&hex(OWN)), hex(ORIGIN))
}

fn keys(b: &[u8]) -> Vec<GlobalKey> {
    match decode(b) {
        DecodeResult::Ok(p) => p.global_keys,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_accounts_own_key_is_dropped_and_nothing_else_changes() {
    for first in [true, false] {
        let with = psbt(&[own(first)]);
        assert!(keys(&with).contains(&GlobalKey::Xpub));
        assert_eq!(*without_account_xpub(&enrolled(), &with), psbt(&[])[..]);
    }
    let plain = psbt(&[]);
    assert_eq!(*without_account_xpub(&enrolled(), &plain), plain[..]);
}

/// Version bytes differ between wallets (`zpub` and `xpub` name the same key),
/// and signers may leave out the parent fingerprint.
#[test]
fn another_spelling_of_the_same_key_is_dropped() {
    let mut x = hex(OWN);
    x[..4].copy_from_slice(&[0x04, 0x88, 0xb2, 0x1e]);
    x[5..9].copy_from_slice(&[0; 4]);
    let b = psbt(&[(false, xpub_key(&x), hex(ORIGIN))]);
    assert_eq!(*without_account_xpub(&enrolled(), &b), psbt(&[])[..]);
}

/// A record that differs from the enrollment anywhere stays, and the rules
/// hold on it (§5.1#7).
#[test]
fn any_other_xpub_stays() {
    let keep = |x: Vec<u8>, origin: Vec<u8>, what: &str| {
        let b = psbt(&[(false, xpub_key(&x), origin)]);
        assert_eq!(*without_account_xpub(&enrolled(), &b), b[..], "{what}");
        assert!(keys(&b).contains(&GlobalKey::Xpub), "{what}");
    };
    // (byte of the 78, what it belongs to)
    for (i, what) in [
        (4, "depth"),
        (9, "child number, hardened bit"),
        (12, "child number"),
        (13, "chain code, first byte"),
        (44, "chain code, last byte"),
        (45, "key, sign"),
        (77, "key, last byte"),
    ] {
        let mut x = hex(OWN);
        x[i] ^= 1;
        keep(x, hex(ORIGIN), what);
    }
    for (version, what) in [
        ([0x04, 0x35, 0x87, 0xcf], "test network"),
        ([0x02, 0xaa, 0x7e, 0xd3], "multisig version"),
    ] {
        let mut x = hex(OWN);
        x[..4].copy_from_slice(&version);
        keep(x, hex(ORIGIN), what);
    }
    for (origin, what) in [
        ("73c5da0b540000800000008000000080", "fingerprint"),
        ("73c5da0a540000800000008001000080", "account"),
        ("73c5da0a5400008000000080", "short path"),
        ("73c5da0a54000080000000800000008000000000", "long path"),
        ("73c5da0a", "no path"),
    ] {
        keep(hex(OWN), hex(origin), what);
    }
}

/// Dropping the own key never hides a foreign one beside it.
#[test]
fn a_second_xpub_beside_the_own_one_stays() {
    let mut other = hex(OWN);
    other[77] ^= 1;
    let foreign = (false, xpub_key(&other), hex(ORIGIN));
    for first in [true, false] {
        let b = psbt(&[own(first), foreign.clone()]);
        let left = without_account_xpub(&enrolled(), &b);
        assert_eq!(*left, psbt(std::slice::from_ref(&foreign))[..]);
        assert!(keys(&left).contains(&GlobalKey::Xpub));
    }
}

/// The same key under two spellings is more than any wallet writes: one is
/// dropped, the other stays and holds.
#[test]
fn a_second_spelling_beside_the_own_one_stays() {
    let mut x = hex(OWN);
    x[5..9].copy_from_slice(&[0; 4]);
    let b = psbt(&[own(true), (false, xpub_key(&x), hex(ORIGIN))]);
    assert!(keys(&without_account_xpub(&enrolled(), &b)).contains(&GlobalKey::Xpub));
}

/// The reader's refusals stay refusals: a repeated or misplaced record is
/// not tidied away.
#[test]
fn a_malformed_psbt_is_not_repaired() {
    let twice = psbt(&[own(true), own(false)]);
    let left = without_account_xpub(&enrolled(), &twice);
    assert_eq!(
        decode(&left),
        DecodeResult::Malformed(Malformed::DuplicateKey)
    );

    let whole = psbt(&[own(false)]);
    for n in 0..whole.len() {
        let left = without_account_xpub(&enrolled(), &whole[..n]);
        assert!(!matches!(decode(&left), DecodeResult::Ok(_)), "cut at {n}");
    }
    let trailing = [&whole[..], &[0]].concat();
    let left = without_account_xpub(&enrolled(), &trailing);
    assert!(matches!(decode(&left), DecodeResult::Malformed(_)));
}
