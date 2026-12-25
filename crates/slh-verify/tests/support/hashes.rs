//! SHA-256 and SHAKE256 from the hash crates that `slh-dsa` uses.

use sha2::Digest;
use shake::digest::{ExtendableOutput, Update, XofReader};
use slh_verify::hashes::{Sha256, Shake256};

pub struct Sha256Crate(sha2::Sha256);

impl Sha256 for Sha256Crate {
    fn new() -> Self {
        Self(sha2::Sha256::new())
    }
    fn update(&mut self, piece: &[u8]) {
        Digest::update(&mut self.0, piece);
    }
    fn copy(&self) -> Self {
        Self(self.0.clone())
    }
    fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

pub struct Shake256Crate(shake::Shake256);

impl Shake256 for Shake256Crate {
    fn new() -> Self {
        Self(shake::Shake256::default())
    }
    fn update(&mut self, piece: &[u8]) {
        self.0.update(piece);
    }
    fn copy(&self) -> Self {
        Self(self.0.clone())
    }
    fn finish(self, out: &mut [u8]) {
        self.0.finalize_xof().read(out);
    }
}
