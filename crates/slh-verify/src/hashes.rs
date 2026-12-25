//! The hash functions of FIPS 205 §11, built from SHA-256 (§11.2.1) and SHAKE256 (§11.1).
//!
//! The two primitives are traits, so that the proof covers everything around them.

use crate::{verify, Hashes, Node, FORS_TREES, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, WOTS_CHAINS};

/// SHA-256 (FIPS 180-4) of a message that arrives in pieces.
pub trait Sha256: Sized {
    fn new() -> Self;
    /// Reads the next piece of the message.
    fn update(&mut self, piece: &[u8]);
    /// The same state again, so that messages with a common start read it once.
    fn copy(&self) -> Self;
    fn finish(self) -> [u8; 32];
}

/// SHAKE256 (FIPS 202) of a message that arrives in pieces.
pub trait Shake256: Sized {
    fn new() -> Self;
    /// Reads the next piece of the message.
    fn update(&mut self, piece: &[u8]);
    /// The same state again, so that messages with a common start read it once.
    fn copy(&self) -> Self;
    /// Fills `out` with the first `8 * out.len()` bits of the output.
    fn finish(self, out: &mut [u8]);
}

/// The compressed address (§11.2): `ADRS[3] || ADRS[8 : 16] || ADRS[19] || ADRS[20 : 32]`.
fn compress(adrs: &[u8; 32]) -> [u8; 22] {
    let mut out = [0u8; 22];
    out[0] = adrs[3];
    out[1..9].copy_from_slice(&adrs[8..16]);
    out[9..22].copy_from_slice(&adrs[19..32]);
    out
}

/// §11.2.1, for `SLH-DSA-SHA2-128s`.
pub struct Sha2<S: Sha256> {
    /// Has read `PK.seed || toByte(0, 48)`, one block.
    seeded: S,
    pk_seed: Node,
}

impl<S: Sha256> Sha2<S> {
    /// `Trunc_16(SHA-256(PK.seed || toByte(0, 48) || ADRSc || parts))`.
    fn hash(&self, adrs: &[u8; 32], parts: &[Node]) -> Node {
        let mut state = self.seeded.copy();
        state.update(&compress(adrs));
        for part in parts {
            state.update(part);
        }
        let digest = state.finish();
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest[0..16]);
        out
    }
}

impl<S: Sha256> Hashes for Sha2<S> {
    fn new(pk_seed: &Node) -> Self {
        let mut seeded = S::new();
        seeded.update(pk_seed);
        seeded.update(&[0u8; 48]);
        Sha2 {
            seeded,
            pk_seed: *pk_seed,
        }
    }

    /// `MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), 30)`. The mask is
    /// shorter than one hash, so MGF1 (RFC 8017, B.2.1) stops after the counter 0.
    fn h_msg(&self, r: &Node, pk_root: &Node, m: &[u8]) -> [u8; 30] {
        let mut inner = S::new();
        inner.update(r);
        inner.update(&self.pk_seed);
        inner.update(pk_root);
        inner.update(m);
        let mut outer = S::new();
        outer.update(r);
        outer.update(&self.pk_seed);
        outer.update(&inner.finish());
        outer.update(&[0u8; 4]);
        let mask = outer.finish();
        let mut out = [0u8; 30];
        out.copy_from_slice(&mask[0..30]);
        out
    }

    fn f(&self, adrs: &[u8; 32], m: &Node) -> Node {
        self.hash(adrs, &[*m])
    }

    fn h(&self, adrs: &[u8; 32], left: &Node, right: &Node) -> Node {
        self.hash(adrs, &[*left, *right])
    }

    fn t_len(&self, adrs: &[u8; 32], m: &[Node; WOTS_CHAINS]) -> Node {
        self.hash(adrs, m)
    }

    fn t_k(&self, adrs: &[u8; 32], m: &[Node; FORS_TREES]) -> Node {
        self.hash(adrs, m)
    }
}

/// §11.1, for `SLH-DSA-SHAKE-128s`.
pub struct Shake<S: Shake256> {
    /// Has read `PK.seed`.
    seeded: S,
    pk_seed: Node,
}

impl<S: Shake256> Shake<S> {
    /// `SHAKE256(PK.seed || ADRS || parts, 128)`.
    fn hash(&self, adrs: &[u8; 32], parts: &[Node]) -> Node {
        let mut state = self.seeded.copy();
        state.update(adrs);
        for part in parts {
            state.update(part);
        }
        let mut out = [0u8; 16];
        state.finish(&mut out);
        out
    }
}

impl<S: Shake256> Hashes for Shake<S> {
    fn new(pk_seed: &Node) -> Self {
        let mut seeded = S::new();
        seeded.update(pk_seed);
        Shake {
            seeded,
            pk_seed: *pk_seed,
        }
    }

    /// `SHAKE256(R || PK.seed || PK.root || M, 240)`.
    fn h_msg(&self, r: &Node, pk_root: &Node, m: &[u8]) -> [u8; 30] {
        let mut state = S::new();
        state.update(r);
        state.update(&self.pk_seed);
        state.update(pk_root);
        state.update(m);
        let mut out = [0u8; 30];
        state.finish(&mut out);
        out
    }

    fn f(&self, adrs: &[u8; 32], m: &Node) -> Node {
        self.hash(adrs, &[*m])
    }

    fn h(&self, adrs: &[u8; 32], left: &Node, right: &Node) -> Node {
        self.hash(adrs, &[*left, *right])
    }

    fn t_len(&self, adrs: &[u8; 32], m: &[Node; WOTS_CHAINS]) -> Node {
        self.hash(adrs, m)
    }

    fn t_k(&self, adrs: &[u8; 32], m: &[Node; FORS_TREES]) -> Node {
        self.hash(adrs, m)
    }
}

/// `slh_verify` for `SLH-DSA-SHA2-128s`, a 32-byte message and an empty context.
pub fn verify_sha2_128s<S: Sha256>(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8; 32],
    signature: &[u8; SIGNATURE_BYTES],
) -> bool {
    verify::<Sha2<S>>(public_key, message, signature)
}

/// `slh_verify` for `SLH-DSA-SHAKE-128s`, a 32-byte message and an empty context.
pub fn verify_shake_128s<S: Shake256>(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message: &[u8; 32],
    signature: &[u8; SIGNATURE_BYTES],
) -> bool {
    verify::<Shake<S>>(public_key, message, signature)
}
