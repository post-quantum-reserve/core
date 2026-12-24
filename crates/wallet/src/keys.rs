//! Keys from one 32-byte seed (`docs/wallet-format.md` §2) and `SLH-DSA` signing.

use core_types::codec::{
    single_sig_locking_digest, CodecError, Reader, SchemeId, Wire, SIGNATURE_BYTES,
};
use core_types::Hash32;
use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::Shake256;
use slh_dsa::signature::Keypair;
use slh_dsa::{ParameterSet, Sha2_128s, Shake128s, Signature, SigningKey, SigningKeyLen};
use zeroize::Zeroizing;

const KEY_LABEL: &[u8] = b"PQR-WALLET-KEY-V1";

/// A test network. `0x00` stays reserved for Mainnet, which does not exist yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Testnet,
    Regtest,
}

impl Network {
    pub const ALL: [Network; 2] = [Network::Testnet, Network::Regtest];

    pub fn byte(self) -> u8 {
        match self {
            Network::Testnet => 0x01,
            Network::Regtest => 0x02,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Network::Testnet => "testnet",
            Network::Regtest => "regtest",
        }
    }
}

/// Which of a seed's keys: 6 bytes on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyPath {
    pub scheme: SchemeId,
    pub branch: Branch,
    pub index: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Branch {
    /// Addresses given to others.
    Receive,
    /// Addresses for the rest of a payment, which goes back to the wallet.
    Change,
}

impl Wire for Branch {
    fn write(&self, out: &mut Vec<u8>) {
        out.push(match self {
            Branch::Receive => 0x00,
            Branch::Change => 0x01,
        });
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        match u8::read(r)? {
            0x00 => Ok(Branch::Receive),
            0x01 => Ok(Branch::Change),
            _ => Err(CodecError::UnknownTag),
        }
    }
}

impl Wire for KeyPath {
    fn write(&self, out: &mut Vec<u8>) {
        self.scheme.write(out);
        self.branch.write(out);
        self.index.write(out);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(KeyPath {
            scheme: Wire::read(r)?,
            branch: Wire::read(r)?,
            index: Wire::read(r)?,
        })
    }
}

/// The secret that all keys of a wallet come from. It has no `Debug`, so that it cannot end up in
/// a log by accident.
#[derive(Clone)]
pub struct Seed(Zeroizing<[u8; 32]>);

impl Seed {
    pub fn random() -> Result<Self, getrandom::Error> {
        let mut seed = Zeroizing::new([0; 32]);
        getrandom::fill(seed.as_mut_slice())?;
        Ok(Seed(seed))
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Seed(Zeroizing::new(*bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// `SK.seed ‖ SK.prf ‖ PK.seed`.
    fn key_seeds(&self, network: Network, path: &KeyPath) -> Zeroizing<[u8; 48]> {
        let mut hasher = Shake256::default();
        hasher.update(KEY_LABEL);
        hasher.update(self.as_bytes());
        hasher.update(&[network.byte()]);
        hasher.update(&path.encode());
        let mut out = Zeroizing::new([0; 48]);
        hasher.finalize_xof().read(out.as_mut_slice());
        out
    }

    /// Derives a key pair. This hashes about 290,000 times.
    pub fn key(&self, network: Network, path: &KeyPath) -> Key {
        let seeds = self.key_seeds(network, path);
        match path.scheme {
            SchemeId::Sha2_128s => Key::Sha2(key_pair(&seeds)),
            SchemeId::Shake128s => Key::Shake(key_pair(&seeds)),
        }
    }
}

fn key_pair<P: ParameterSet>(seeds: &[u8; 48]) -> Box<SigningKey<P>> {
    let (sk_seed, rest) = seeds.split_at(16);
    let (sk_prf, pk_seed) = rest.split_at(16);
    Box::new(SigningKey::slh_keygen_internal(sk_seed, sk_prf, pk_seed))
}

/// A key pair. Its secret part is wiped from memory on drop.
pub enum Key {
    Sha2(Box<SigningKey<Sha2_128s>>),
    Shake(Box<SigningKey<Shake128s>>),
}

impl Key {
    pub fn scheme(&self) -> SchemeId {
        match self {
            Key::Sha2(_) => SchemeId::Sha2_128s,
            Key::Shake(_) => SchemeId::Shake128s,
        }
    }

    pub fn public(&self) -> [u8; 32] {
        match self {
            Key::Sha2(key) => key.verifying_key().to_bytes().into(),
            Key::Shake(key) => key.verifying_key().to_bytes().into(),
        }
    }

    pub fn locking_digest(&self) -> Hash32 {
        single_sig_locking_digest(&crate::tagged_sha3, self.scheme(), &self.public())
    }

    /// Signs with pure `SLH-DSA`, an empty context and no added randomness, and checks the result.
    ///
    /// Without randomness the signature can be computed again from the seed and compared, which
    /// shows that a signer hid nothing in it. `None` means that a check failed, so the computer
    /// made an error. Such a signature must not leave the program, because it can reveal the key.
    pub fn sign(&self, message: &Hash32) -> Option<Box<[u8; SIGNATURE_BYTES]>> {
        match self {
            Key::Sha2(key) => sign(key, message),
            Key::Shake(key) => sign(key, message),
        }
    }
}

fn sign<P: ParameterSet + SigningKeyLen>(
    key: &SigningKey<P>,
    message: &Hash32,
) -> Option<Box<[u8; SIGNATURE_BYTES]>> {
    // `black_box` keeps the compiler from computing the two signatures only once.
    checked(key, message, || {
        #[cfg(test)]
        tests::RUNS.with(|runs| runs.set(runs.get() + 1));
        std::hint::black_box(key)
            .try_sign_with_context(message, &[], None)
            .ok()
    })
}

/// Makes a signature twice and returns it if both are equal and valid.
///
/// Verifying alone misses most computing errors of `SLH-DSA`. A wrong tree node goes into the
/// signature, the next layer signs what follows from it, and the result is valid. But a one-time
/// key has then signed a wrong value, and whoever gets the right one from another run too may be
/// able to forge signatures (RFC 9814 section 5). A second run finds an error unless it happens
/// again in the same way. Verifying finds what is the same in both runs, such as a damaged public
/// key.
fn checked<P: ParameterSet + SigningKeyLen>(
    key: &SigningKey<P>,
    message: &Hash32,
    mut sign: impl FnMut() -> Option<Signature<P>>,
) -> Option<Box<[u8; SIGNATURE_BYTES]>> {
    let signature = sign()?;
    if sign()? != signature {
        return None;
    }
    key.verifying_key()
        .try_verify_with_context(message, &[], &signature)
        .ok()?;
    signature
        .to_bytes()
        .to_vec()
        .into_boxed_slice()
        .try_into()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        /// Signatures that [`sign`] computed on this thread.
        pub static RUNS: Cell<u32> = const { Cell::new(0) };
    }

    fn test_key() -> Box<SigningKey<Sha2_128s>> {
        let path = KeyPath {
            scheme: SchemeId::Sha2_128s,
            branch: Branch::Receive,
            index: 0,
        };
        match Seed::from_bytes(&[7; 32]).key(Network::Regtest, &path) {
            Key::Sha2(key) => key,
            Key::Shake(_) => panic!("the path names SHA2"),
        }
    }

    /// A bit that flips in the stored key gives signatures that do not verify.
    #[test]
    fn a_damaged_key_gives_no_signature() {
        let key = test_key();
        assert!(sign(&key, &[1; 32]).is_some());
        let mut bytes = key.to_bytes();
        // The last byte belongs to PK.root.
        bytes[63] ^= 1;
        let damaged = SigningKey::<Sha2_128s>::try_from(bytes.as_slice()).unwrap();
        assert!(sign(&damaged, &[1; 32]).is_none());
    }

    #[test]
    fn each_signature_is_computed_twice() {
        assert!(sign(&test_key(), &[1; 32]).is_some());
        assert_eq!(RUNS.get(), 2);
    }

    /// Added randomness stands for a computing error here: both signatures are valid.
    #[test]
    fn two_different_signatures_give_none() {
        let key = test_key();
        let run = |random: [u8; 2]| {
            let mut runs = random.into_iter();
            checked(&key, &[1; 32], || {
                let random = [runs.next()?; 16];
                let signature = key.try_sign_with_context(&[1; 32], &[], Some(&random));
                signature.ok()
            })
        };
        assert!(run([1, 1]).is_some());
        assert!(run([2, 2]).is_some());
        assert!(run([1, 2]).is_none());
    }
}
