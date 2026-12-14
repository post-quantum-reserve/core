//! Two-implementation SLH-DSA (FIPS 205) wrappers for the section 8(b)
//! admission gate (#85): RustCrypto `slh-dsa` against
//! `integritychain/fips205` for `SLH-DSA-SHA2-128s` (`scheme_id = 0x01`)
//! and `SLH-DSA-SHAKE-128s` (`scheme_id = 0x02`).
//!
//! These wrappers live in the library (not only in tests) so the
//! workspace dev profile can optimize this crate: SLH-DSA 128s signing
//! is prohibitively slow unoptimized, and the generic `slh-dsa` code is
//! monomorphized in the calling crate. See `tests/slh_dsa.rs` for the
//! ACVP known-answer and adversarial suites built on top.

use fips205::traits::{KeyGen, SerDes, Signer, Verifier};
use slh_dsa::signature::Keypair;

pub const SIG_LEN: usize = 7856;
pub const PK_LEN: usize = 32;
pub const SK_LEN: usize = 64;

/// Deterministic RNG for fips205 hedged signing; fixed seed, so hedged
/// signatures in this suite are reproducible byte-for-byte.
struct DetRng(u64);
impl fips205::RngCore for DetRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for b in dst {
            *b = self.next_u64() as u8;
        }
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), fips205::RngError> {
        self.fill_bytes(dst);
        Ok(())
    }
}
impl fips205::CryptoRng for DetRng {}

/// RNG that serves a fixed opt_rand byte string cyclically, so hedged
/// fips205 signing can be fed exactly the same opt_rand bytes as the
/// slh-dsa side and the two hedged signatures must match byte-for-byte.
struct FixedRng<'a> {
    bytes: &'a [u8],
    pos: usize,
}
impl fips205::RngCore for FixedRng<'_> {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for b in dst {
            *b = self.bytes[self.pos % self.bytes.len()];
            self.pos += 1;
        }
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), fips205::RngError> {
        self.fill_bytes(dst);
        Ok(())
    }
}
impl fips205::CryptoRng for FixedRng<'_> {}

macro_rules! scheme_ops {
    ($name:ident, $slh:ty, $fips:ident) => {
        pub mod $name {
            use super::*;

            pub fn keygen(sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
                let sk = slh_dsa::SigningKey::<$slh>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
                let (pk_a, sk_a) = (
                    sk.verifying_key().to_bytes().to_vec(),
                    sk.to_bytes().to_vec(),
                );
                let seed = |b: &[u8]| -> [u8; 16] { b.try_into().unwrap() };
                let (pk, sk) = fips205::$fips::KG::keygen_from_seed(
                    &seed(sk_seed),
                    &seed(sk_prf),
                    &seed(pk_seed),
                );
                assert_eq!(pk_a, pk.into_bytes(), "keygen pk divergence");
                assert_eq!(sk_a, sk.into_bytes(), "keygen sk divergence");
                (pk_a, sk_a)
            }

            pub fn sign_slh(sk: &[u8], msg: &[u8], ctx: &[u8], opt_rand: Option<&[u8]>) -> Vec<u8> {
                let sk = slh_dsa::SigningKey::<$slh>::try_from(sk).unwrap();
                sk.try_sign_with_context(msg, ctx, opt_rand)
                    .unwrap()
                    .to_bytes()
                    .to_vec()
            }

            pub fn sign_fips(sk: &[u8], msg: &[u8], ctx: &[u8], hedged: bool) -> Vec<u8> {
                sign_fips_seeded(sk, msg, ctx, hedged, 0x85)
            }

            pub fn sign_fips_seeded(
                sk: &[u8],
                msg: &[u8],
                ctx: &[u8],
                hedged: bool,
                seed: u64,
            ) -> Vec<u8> {
                let sk =
                    fips205::$fips::PrivateKey::try_from_bytes(sk.try_into().unwrap()).unwrap();
                sk.try_sign_with_rng(&mut DetRng(seed), msg, ctx, hedged)
                    .unwrap()
                    .to_vec()
            }

            /// Hedged fips205 signing fed exactly `opt_rand`, for
            /// byte-parity against slh-dsa hedged signing with the
            /// same opt_rand.
            pub fn sign_fips_hedged_opt_rand(
                sk: &[u8],
                msg: &[u8],
                ctx: &[u8],
                opt_rand: &[u8],
            ) -> Vec<u8> {
                let sk =
                    fips205::$fips::PrivateKey::try_from_bytes(sk.try_into().unwrap()).unwrap();
                sk.try_sign_with_rng(
                    &mut FixedRng {
                        bytes: opt_rand,
                        pos: 0,
                    },
                    msg,
                    ctx,
                    true,
                )
                .unwrap()
                .to_vec()
            }

            /// Sign a caller-built message representative directly.
            /// Test-only surface for isolating framing conditions
            /// (domain byte, wrapped context length) that the public
            /// pure/HashSLH-DSA interfaces cannot express.
            pub fn sign_internal(sk: &[u8], mprime: &[u8]) -> Vec<u8> {
                let sk = slh_dsa::SigningKey::<$slh>::try_from(sk).unwrap();
                sk.slh_sign_internal(&[mprime], None).to_bytes().to_vec()
            }

            pub fn verify_internal(pk: &[u8], mprime: &[u8], sig: &[u8]) -> bool {
                slh_dsa::VerifyingKey::<$slh>::try_from(pk)
                    .ok()
                    .zip(slh_dsa::Signature::<$slh>::try_from(sig).ok())
                    .is_some_and(|(vk, sig)| vk.slh_verify_internal(&[mprime], &sig).is_ok())
            }

            pub fn verify_slh(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
                let Ok(vk) = slh_dsa::VerifyingKey::<$slh>::try_from(pk) else {
                    return false;
                };
                let Ok(sig) = slh_dsa::Signature::<$slh>::try_from(sig) else {
                    return false;
                };
                vk.try_verify_with_context(msg, ctx, &sig).is_ok()
            }

            pub fn verify_fips(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
                if pk.len() != PK_LEN || sig.len() != SIG_LEN {
                    return false;
                }
                let pk = fips205::$fips::PublicKey::try_from_bytes(pk.try_into().unwrap()).unwrap();
                pk.verify(msg, sig.try_into().unwrap(), ctx)
            }

            /// HashSLH-DSA sign. fips205 exposes it natively; slh-dsa has
            /// no HashSLH-DSA API, so its side signs the FIPS 205
            /// section 10.2.2 pre-hash message representative
            /// `M' = 0x01 || len(ctx) || ctx || OID || PH(M)` through
            /// `slh_sign_internal`. Byte equality of the two signatures
            /// differentially pins that construction.
            pub fn hash_sign_both(sk: &[u8], digest: &[u8], ctx: &[u8], oid: &[u8]) -> Vec<u8> {
                // FIPS 205 section 10.3: reject |ctx| > 255 before
                // framing M'; never narrow the length with `as u8`.
                let ctx_len = u8::try_from(ctx.len()).expect("HashSLH-DSA ctx over 255 bytes");
                let fips_sk =
                    fips205::$fips::PrivateKey::try_from_bytes(sk.try_into().unwrap()).unwrap();
                let sig_fips = fips_sk
                    .try_hash_sign_with_rng(&mut DetRng(0x85), digest, ctx, oid, false)
                    .unwrap()
                    .to_vec();
                let mut mprime = vec![0x01, ctx_len];
                mprime.extend_from_slice(ctx);
                mprime.extend_from_slice(oid);
                mprime.extend_from_slice(digest);
                let slh_sk = slh_dsa::SigningKey::<$slh>::try_from(sk).unwrap();
                let sig_slh = slh_sk
                    .slh_sign_internal(&[&mprime], None)
                    .to_bytes()
                    .to_vec();
                assert_eq!(sig_slh, sig_fips, "HashSLH-DSA sign divergence");
                sig_fips
            }

            pub fn hash_verify_both(
                pk: &[u8],
                digest: &[u8],
                ctx: &[u8],
                oid: &[u8],
                sig: &[u8],
            ) -> bool {
                if pk.len() != PK_LEN || sig.len() != SIG_LEN {
                    return false;
                }
                let fips_pk =
                    fips205::$fips::PublicKey::try_from_bytes(pk.try_into().unwrap()).unwrap();
                let fips_ok = fips_pk.hash_verify(digest, sig.try_into().unwrap(), ctx, oid);
                // FIPS 205 section 10.3: |ctx| > 255 rejects outright.
                // A narrowing `as u8` cast would wrap 256 to 0 and let
                // a signature over the wrapped framing verify here
                // while fips205 rejects, so guard the length first.
                let slh_ok = u8::try_from(ctx.len()).ok().is_some_and(|ctx_len| {
                    let mut mprime = Vec::with_capacity(2 + ctx.len() + oid.len() + digest.len());
                    mprime.extend_from_slice(&[0x01, ctx_len]);
                    mprime.extend_from_slice(ctx);
                    mprime.extend_from_slice(oid);
                    mprime.extend_from_slice(digest);
                    slh_dsa::VerifyingKey::<$slh>::try_from(pk)
                        .ok()
                        .zip(slh_dsa::Signature::<$slh>::try_from(sig).ok())
                        .is_some_and(|(vk, sig)| vk.slh_verify_internal(&[&mprime], &sig).is_ok())
                });
                assert_eq!(slh_ok, fips_ok, "HashSLH-DSA verify divergence");
                fips_ok
            }

            // fips205 SerDes takes fixed-size arrays, so the length
            // boundary is enforced by the caller; the harness wrappers
            // above reject non-canonical lengths before any fips205
            // call. Each helper below varies exactly one length while
            // the other inputs stay canonical, so a rejection is
            // attributable to that one length.
            pub fn parse_pk_rejects(pk: &[u8]) {
                assert_ne!(pk.len(), PK_LEN);
                assert!(slh_dsa::VerifyingKey::<$slh>::try_from(pk).is_err());
            }

            pub fn parse_sk_accepts(sk: &[u8]) {
                assert_eq!(sk.len(), SK_LEN);
                assert!(slh_dsa::SigningKey::<$slh>::try_from(sk).is_ok());
            }

            pub fn parse_sk_rejects(sk: &[u8]) {
                assert_ne!(sk.len(), SK_LEN);
                assert!(slh_dsa::SigningKey::<$slh>::try_from(sk).is_err());
            }

            pub fn parse_sig_rejects(sig: &[u8]) {
                assert_ne!(sig.len(), SIG_LEN);
                assert!(slh_dsa::Signature::<$slh>::try_from(sig).is_err());
            }

            pub fn sign_ctx_too_long_rejected(sk: &[u8], ctx: &[u8]) {
                let slh_sk = slh_dsa::SigningKey::<$slh>::try_from(sk).unwrap();
                assert!(slh_sk.try_sign_with_context(b"m", ctx, None).is_err());
                let fips_sk =
                    fips205::$fips::PrivateKey::try_from_bytes(sk.try_into().unwrap()).unwrap();
                assert!(fips_sk
                    .try_sign_with_rng(&mut DetRng(0x85), b"m", ctx, false)
                    .is_err());
            }

            pub fn hash_sign_ctx_too_long_rejected(sk: &[u8], ctx: &[u8], oid: &[u8]) {
                assert!(u8::try_from(ctx.len()).is_err());
                let fips_sk =
                    fips205::$fips::PrivateKey::try_from_bytes(sk.try_into().unwrap()).unwrap();
                assert!(fips_sk
                    .try_hash_sign_with_rng(&mut DetRng(0x85), &[0u8; 32], ctx, oid, false)
                    .is_err());
            }
        }
    };
}

scheme_ops!(sha2_128s, slh_dsa::Sha2_128s, slh_dsa_sha2_128s);
scheme_ops!(shake_128s, slh_dsa::Shake128s, slh_dsa_shake_128s);
