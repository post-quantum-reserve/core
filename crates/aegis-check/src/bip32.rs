//! The phone's own derivation of the owner's scripts (§4.1): BIP32 public
//! derivation from the enrolled account xpub, then BIP84 P2WPKH or BIP86 P2TR
//! key-path scripts. The result is the table `Account.keys` in the rules.

use alloc::vec::Vec;
use hmac::{Hmac, Mac};
use k256::elliptic_curve::group::prime::PrimeCurveAffine;
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::elliptic_curve::PrimeField;
use k256::{AffinePoint, EncodedPoint, ProjectivePoint, Scalar};
use ripemd::Ripemd160;
use sha2::{Digest, Sha256, Sha512};

use crate::rules::{Account, Chain, DerivedKey, KeyOrigin, PerChain, ScriptKind};
use crate::state::MAX_WINDOW;
use crate::tx::sha256d;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bip32Error {
    Base58,
    Checksum,
    Length,
    /// Not a public extended key, or a key that is not a curve point.
    BadKey,
    /// A hardened index cannot be derived from a public key.
    Hardened,
    /// The derived child is invalid (probability below 2^-127); BIP32 says skip it.
    InvalidChild,
}

/// An extended public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Xpub {
    pub version: [u8; 4],
    pub depth: u8,
    pub parent_fingerprint: [u8; 4],
    pub child_number: u32,
    pub chain_code: [u8; 32],
    /// Compressed SEC1 public key.
    pub key: [u8; 33],
}

const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_decode(s: &str) -> Result<Vec<u8>, Bip32Error> {
    // Little-endian base-256 accumulator.
    let mut acc: Vec<u8> = Vec::new();
    for c in s.bytes() {
        let mut carry = B58.iter().position(|&b| b == c).ok_or(Bip32Error::Base58)? as u32;
        for byte in acc.iter_mut() {
            carry += *byte as u32 * 58;
            *byte = carry as u8;
            carry >>= 8;
        }
        while carry > 0 {
            acc.push(carry as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|&b| b == b'1').count();
    let mut out = alloc::vec![0u8; zeros];
    out.extend(acc.iter().rev());
    Ok(out)
}

fn decompress(key: &[u8; 33]) -> Result<AffinePoint, Bip32Error> {
    // `from_bytes` also reads SEC 1's 0x05 ("compact"), which BIP 32 does not have.
    if !matches!(key[0], 0x02 | 0x03) {
        return Err(Bip32Error::BadKey);
    }
    let ep = EncodedPoint::from_bytes(key).map_err(|_| Bip32Error::BadKey)?;
    Option::from(AffinePoint::from_encoded_point(&ep)).ok_or(Bip32Error::BadKey)
}

fn compress(p: &AffinePoint) -> [u8; 33] {
    let ep = p.to_encoded_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(ep.as_bytes());
    out
}

pub fn hash160(b: &[u8]) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(b)).into()
}

/// BIP 340 tagged hash.
pub(crate) fn tagged_hash(tag: &[u8], msg: &[u8]) -> [u8; 32] {
    let t = Sha256::digest(tag);
    let mut h = Sha256::new();
    h.update(t);
    h.update(t);
    h.update(msg);
    h.finalize().into()
}

impl Xpub {
    /// The fields of a 78-byte BIP 32 serialization, as `GLOBAL_XPUB` carries
    /// it. Nothing is judged, not even that the key is a curve point.
    pub(crate) fn from_bytes(body: &[u8]) -> Option<Xpub> {
        let body: &[u8; 78] = body.try_into().ok()?;
        let mut x = Xpub {
            version: [0; 4],
            depth: body[4],
            parent_fingerprint: [0; 4],
            child_number: u32::from_be_bytes([body[9], body[10], body[11], body[12]]),
            chain_code: [0; 32],
            key: [0; 33],
        };
        x.version.copy_from_slice(&body[..4]);
        x.parent_fingerprint.copy_from_slice(&body[5..9]);
        x.chain_code.copy_from_slice(&body[13..45]);
        x.key.copy_from_slice(&body[45..78]);
        Some(x)
    }

    /// Parse a Base58Check extended public key (any network's version bytes:
    /// `xpub`, `tpub`, `zpub`, `vpub` and so on). The version is kept, not judged.
    pub fn parse(s: &str) -> Result<Xpub, Bip32Error> {
        // 82 bytes take at most 112 Base58 characters (82 · log 256 / log 58 <
        // 112). Refuse longer strings before the quadratic decode.
        if s.len() > 112 {
            return Err(Bip32Error::Length);
        }
        let raw = base58_decode(s)?;
        if raw.len() != 82 {
            return Err(Bip32Error::Length);
        }
        let (body, check) = raw.split_at(78);
        if sha256d(body)[..4] != *check {
            return Err(Bip32Error::Checksum);
        }
        let x = Xpub::from_bytes(body).ok_or(Bip32Error::Length)?;
        // BIP 32 test vector 5: a master key has no parent and no index.
        if x.depth == 0 && (x.parent_fingerprint != [0; 4] || x.child_number != 0) {
            return Err(Bip32Error::BadKey);
        }
        decompress(&x.key)?;
        Ok(x)
    }

    /// Whether the version bytes (BIP 32, or SLIP 132 for BIP 84) are for
    /// mainnet or a test network; `None` if they are neither.
    pub fn is_mainnet(&self) -> Option<bool> {
        match self.version {
            [0x04, 0x88, 0xb2, 0x1e] | [0x04, 0xb2, 0x47, 0x46] => Some(true),
            [0x04, 0x35, 0x87, 0xcf] | [0x04, 0x5f, 0x1c, 0xf6] => Some(false),
            _ => None,
        }
    }

    /// BIP32 `CKDpub` for a non-hardened index.
    pub fn child(&self, i: u32) -> Result<Xpub, Bip32Error> {
        if i >= 0x8000_0000 {
            return Err(Bip32Error::Hardened);
        }
        // Depth is one byte: a depth-255 key has no child.
        let depth = self.depth.checked_add(1).ok_or(Bip32Error::BadKey)?;
        let mut mac =
            Hmac::<Sha512>::new_from_slice(&self.chain_code).map_err(|_| Bip32Error::BadKey)?;
        mac.update(&self.key);
        mac.update(&i.to_be_bytes());
        let out: [u8; 64] = mac.finalize().into_bytes().into();
        let mut il = [0u8; 32];
        il.copy_from_slice(&out[..32]);
        let tweak: Scalar =
            Option::from(Scalar::from_repr(il.into())).ok_or(Bip32Error::InvalidChild)?;
        let child = (ProjectivePoint::GENERATOR * tweak
            + ProjectivePoint::from(decompress(&self.key)?))
        .to_affine();
        if bool::from(child.is_identity()) {
            return Err(Bip32Error::InvalidChild);
        }
        let mut chain_code = [0u8; 32];
        chain_code.copy_from_slice(&out[32..]);
        let fp = hash160(&self.key);
        Ok(Xpub {
            version: self.version,
            depth,
            parent_fingerprint: [fp[0], fp[1], fp[2], fp[3]],
            child_number: i,
            chain_code,
            key: compress(&child),
        })
    }
}

/// BIP84 output script of a compressed key.
pub fn p2wpkh_script(key: &[u8; 33]) -> Vec<u8> {
    let mut s = alloc::vec![0x00, 0x14];
    s.extend_from_slice(&hash160(key));
    s
}

/// BIP86 output key: the internal key tweaked by `TapTweak(internal)` with no
/// script tree, returned with the x-only internal key.
pub fn p2tr_keys(key: &[u8; 33]) -> Result<([u8; 32], [u8; 32]), Bip32Error> {
    let mut internal = [0u8; 32];
    internal.copy_from_slice(&key[1..]);
    // Lift x to the point with even y (BIP 340).
    let mut even = [0u8; 33];
    even[0] = 0x02;
    even[1..].copy_from_slice(&internal);
    let p = decompress(&even)?;
    let t: Scalar = Option::from(Scalar::from_repr(
        tagged_hash(b"TapTweak", &internal).into(),
    ))
    .ok_or(Bip32Error::InvalidChild)?;
    let q = (ProjectivePoint::from(p) + ProjectivePoint::GENERATOR * t).to_affine();
    if bool::from(q.is_identity()) {
        return Err(Bip32Error::InvalidChild);
    }
    let mut output = [0u8; 32];
    output.copy_from_slice(&compress(&q)[1..]);
    Ok((internal, output))
}

pub fn p2tr_script(key: &[u8; 33]) -> Result<Vec<u8>, Bip32Error> {
    let (_, output) = p2tr_keys(key)?;
    let mut s = alloc::vec![0x51, 0x20];
    s.extend_from_slice(&output);
    Ok(s)
}

/// The most keys [`Enrollment::account`] derives on one chain. A chain past
/// this contributes no keys (fail safe) instead of costing up to 2^32
/// derivations; the other chain is still derived.
pub const MAX_ACCOUNT_KEYS: u32 = 100_000;

/// The enrolled account: its xpub at `m/purpose'/coin'/account'`, the master
/// fingerprint and the account path, which the phone records at enrollment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrollment {
    pub kind: ScriptKind,
    pub xpub: Xpub,
    pub fingerprint: [u8; 4],
    pub account_path: Vec<u32>,
}

impl Enrollment {
    /// The xpub must sit at the end of the account path, or the origins the
    /// phone expects would not be the xpub's keys.
    pub(crate) fn key_at_path(&self) -> bool {
        let x = &self.xpub;
        x.depth as usize == self.account_path.len()
            && (x.depth == 0 || self.account_path.last() == Some(&x.child_number))
    }

    /// The key the phone derives for `account_path/c/i`, with its script and the
    /// origin a PSBT derivation entry must carry.
    pub fn derive(&self, c: Chain, i: u32) -> Result<DerivedKey, Bip32Error> {
        if !self.key_at_path() {
            return Err(Bip32Error::BadKey);
        }
        let cn = match c {
            Chain::External => 0,
            Chain::Internal => 1,
        };
        let child = self.xpub.child(cn)?.child(i)?;
        let mut path = self.account_path.clone();
        path.extend_from_slice(&[cn, i]);
        let (script, key) = match self.kind {
            ScriptKind::P2wpkh => (p2wpkh_script(&child.key), child.key.to_vec()),
            ScriptKind::P2tr => (p2tr_script(&child.key)?, child.key[1..].to_vec()),
            _ => return Err(Bip32Error::BadKey),
        };
        Ok(DerivedKey {
            chain: c,
            index: i,
            script,
            origin: KeyOrigin {
                key,
                fingerprint: self.fingerprint,
                path,
            },
        })
    }

    /// Whether `script` is the owner's own at any index the widest window
    /// (§5.3) reaches: 0 to the chain's highest used index plus [`MAX_WINDOW`],
    /// on both chains. Enrolling a payee asks this and not [`rules::locate`],
    /// which knows only the window in force: a later payment or a wider window
    /// would bring the address into it (§4.2).
    ///
    /// [`rules::locate`]: crate::rules::locate
    pub fn owns(&self, script: &[u8], highest_used: PerChain<Option<u32>>) -> bool {
        [Chain::External, Chain::Internal].into_iter().any(|c| {
            let used = highest_used.get(c).map_or(0, |h| h as u64 + 1);
            let end = (used + MAX_WINDOW as u64).min(MAX_ACCOUNT_KEYS as u64);
            (0..end as u32).any(|i| self.derive(c, i).is_ok_and(|k| k.script == script))
        })
    }

    /// `Account` with keys for indices `0 .. bound` on each chain, so the
    /// window rule, not the table, decides which indices count. An index whose
    /// child is invalid under BIP32 is left out, which fails safe.
    ///
    /// A window above 1,000 is still derived (within the bound below), so the
    /// rules report it as `WindowTooLarge` (HOLD) while still recognising the
    /// owner's own outputs. No keys at all are derived for an unsupported kind,
    /// which has no scripts to derive, and none on a chain whose bound exceeds
    /// [`MAX_ACCOUNT_KEYS`] (say, an inflated `highest_used` from a chain
    /// source); the other chain is still derived. A missing chain fails safe:
    /// none of its scripts is the owner's, so nothing paying them can MATCH.
    pub fn account(&self, highest_used: PerChain<Option<u32>>, window: PerChain<u32>) -> Account {
        let mut a = Account {
            kind: self.kind,
            fingerprint: self.fingerprint,
            keys: Vec::new(),
            highest_used,
            window,
        };
        let chains = [Chain::External, Chain::Internal];
        let supported = matches!(self.kind, ScriptKind::P2wpkh | ScriptKind::P2tr);
        if !supported {
            return a;
        }
        for c in chains {
            let n = crate::rules::bound(&a, c);
            // An oversized chain derives nothing; the other is still derived.
            if n > MAX_ACCOUNT_KEYS as u64 {
                continue;
            }
            let n = n as u32;
            for i in 0..n {
                if let Ok(k) = self.derive(c, i) {
                    a.keys.push(k);
                }
            }
        }
        a
    }
}
