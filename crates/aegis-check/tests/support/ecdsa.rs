//! ECDSA with a chosen nonce, for tests that need a signer which repeats one
//! (§5.4 step 6). Used by the `aegis-cli` and `aegis-jni` tests too. Only for
//! published test keys.

use aegis_check::rules::TxOut;
use aegis_check::sighash::{bip143, p2wpkh_script_code};
use aegis_check::signed::strict_der;
use aegis_check::tx::Tx;
use k256::ecdsa::{Signature, SigningKey};
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::point::AffineCoordinates;
pub use k256::Scalar;
use k256::{ProjectivePoint, U256};

/// BIP 84's private key for `m/84'/0'/0'/0/0`, published there as the WIF
/// `KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d`.
pub const BIP84_KEY0: [u8; 32] = [
    0x46, 0x04, 0xb4, 0xb7, 0x10, 0xfe, 0x91, 0xf5, 0x84, 0xff, 0xf0, 0x84, 0xe1, 0xa9, 0x15, 0x9f,
    0xe4, 0xf8, 0x40, 0x8f, 0xff, 0x38, 0x05, 0x96, 0xa6, 0x04, 0x94, 0x84, 0x74, 0xce, 0x4f, 0xa3,
];

fn digest(tx: &Tx, n: usize, coin: &TxOut) -> Scalar {
    let code = p2wpkh_script_code(&coin.script[2..22]);
    <Scalar as Reduce<U256>>::reduce_bytes(&bip143(tx, n, &code, coin.value, 1).unwrap().into())
}

fn scalar(der_int: &[u8]) -> Scalar {
    let mut b = [0u8; 32];
    let i = &der_int[der_int.len().saturating_sub(32)..];
    b[32 - i.len()..].copy_from_slice(i);
    <Scalar as Reduce<U256>>::reduce_bytes(&b.into())
}

/// The P2WPKH witness for input `n` of `tx`, which spends `coin`, signed with
/// `SIGHASH_ALL` and nonce `k`.
pub fn sign(key: &[u8; 32], tx: &Tx, n: usize, coin: &TxOut, k: Scalar) -> Vec<Vec<u8>> {
    let sk = SigningKey::from_slice(key).unwrap();
    let point = (ProjectivePoint::GENERATOR * k).to_affine();
    let r = <Scalar as Reduce<U256>>::reduce_bytes(&point.x());
    let s = k.invert().unwrap() * (digest(tx, n, coin) + r * **sk.as_nonzero_scalar());
    let sig = Signature::from_scalars(r, s).unwrap();
    let mut der = sig
        .normalize_s()
        .unwrap_or(sig)
        .to_der()
        .as_bytes()
        .to_vec();
    der.push(0x01);
    let public = sk.verifying_key().to_encoded_point(true);
    vec![der, public.as_bytes().to_vec()]
}

/// The nonce behind an existing signature, found with the private key.
pub fn nonce(key: &[u8; 32], tx: &Tx, n: usize, coin: &TxOut) -> Scalar {
    let sk = SigningKey::from_slice(key).unwrap();
    let (r, s) = strict_der(&tx.inputs[n].witness[0]).unwrap();
    let z = digest(tx, n, coin);
    scalar(s).invert().unwrap() * (z + scalar(r) * **sk.as_nonzero_scalar())
}
