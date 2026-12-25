//! The five hash functions of FIPS 205 for the two parameter sets, on the hash crates that
//! `slh-dsa` uses: §11.1 for SHAKE and §11.2.1 for SHA2.

use sha2::{Digest, Sha256};
use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::Shake256;
use slh_verify::{Hashes, Node, FORS_TREES, WOTS_CHAINS};

pub struct Shake {
    seeded: Shake256,
    pk_seed: Node,
}

impl Shake {
    fn hash<const N: usize>(&self, adrs: &[u8; 32], parts: &[Node]) -> [u8; N] {
        let mut hasher = self.seeded.clone();
        hasher.update(adrs);
        for part in parts {
            hasher.update(part);
        }
        let mut out = [0; N];
        hasher.finalize_xof().read(&mut out);
        out
    }
}

impl Hashes for Shake {
    fn new(pk_seed: &Node) -> Self {
        let mut seeded = Shake256::default();
        seeded.update(pk_seed);
        Shake {
            seeded,
            pk_seed: *pk_seed,
        }
    }
    fn h_msg(&self, r: &Node, pk_root: &Node, m: &[u8]) -> [u8; 30] {
        let mut hasher = Shake256::default();
        for part in [r, &self.pk_seed, pk_root] {
            hasher.update(part);
        }
        hasher.update(m);
        let mut out = [0; 30];
        hasher.finalize_xof().read(&mut out);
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

pub struct Sha2 {
    seeded: Sha256,
    pk_seed: Node,
}

impl Sha2 {
    fn hash(&self, adrs: &[u8; 32], parts: &[Node]) -> Node {
        // ADRSc = ADRS[3] || ADRS[8 : 16] || ADRS[19] || ADRS[20 : 32]
        let mut compressed = [0; 22];
        compressed[0] = adrs[3];
        compressed[1..9].copy_from_slice(&adrs[8..16]);
        compressed[9..22].copy_from_slice(&adrs[19..32]);
        let mut hasher = self.seeded.clone();
        Digest::update(&mut hasher, compressed);
        for part in parts {
            Digest::update(&mut hasher, part);
        }
        let mut out = [0; 16];
        out.copy_from_slice(&hasher.finalize()[..16]);
        out
    }
}

impl Hashes for Sha2 {
    fn new(pk_seed: &Node) -> Self {
        let mut seeded = Sha256::new();
        Digest::update(&mut seeded, pk_seed);
        Digest::update(&mut seeded, [0; 48]);
        Sha2 {
            seeded,
            pk_seed: *pk_seed,
        }
    }
    fn h_msg(&self, r: &Node, pk_root: &Node, m: &[u8]) -> [u8; 30] {
        let mut inner = Sha256::new();
        for part in [&r[..], &self.pk_seed, pk_root, m] {
            Digest::update(&mut inner, part);
        }
        // MGF1 with a 30-byte mask is one hash with counter 0.
        let mut outer = Sha256::new();
        for part in [&r[..], &self.pk_seed, &inner.finalize(), &[0; 4]] {
            Digest::update(&mut outer, part);
        }
        let mut out = [0; 30];
        out.copy_from_slice(&outer.finalize()[..30]);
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
