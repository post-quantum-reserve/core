//! Who a pool is to miners on other computers. The first line of its log holds a public key, and the
//! digest of that line names the log. A miner who knows the name can check every job, whoever passes it
//! on. `docs/mining-pool-remote.md` says why.

use crate::ledger::{line_head, Entry, HeaderRest};
use crate::share::TAG_JOB;
use core_types::codec::{SchemeId, SIGNATURE_BYTES};
use core_types::Hash32;
use node::rules::{sha3, signature_valid};
use std::fs::OpenOptions;
use std::io::{self, ErrorKind, Write};
use std::path::Path;
use wallet::keys::{Branch, Key, KeyPath, Network, Seed};

const SCHEME: SchemeId = SchemeId::Sha2_128s;

/// The name of the secret's file in the pool's directory.
pub const KEY_NAME: &str = "pool-key";

/// What a pool signs: the log, the number of a job, and its header. The header fixes the payments, the
/// transactions and every line of the log before the job.
fn message(log: &Hash32, job: u32, header: &HeaderRest) -> Hash32 {
    sha3(TAG_JOB, &[&log[..], &job.to_le_bytes(), header].concat())
}

pub struct PoolKey(Key);

impl PoolKey {
    /// Reads the secret from the pool's directory, or makes one that only this user can read.
    pub fn open(directory: &Path) -> io::Result<PoolKey> {
        let path = directory.join(KEY_NAME);
        let seed = match std::fs::read(&path) {
            Ok(bytes) => {
                let bytes = <[u8; 32]>::try_from(bytes);
                let damaged = |_| io::Error::other("the pool's key file is damaged");
                Seed::from_bytes(&bytes.map_err(damaged)?)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let seed = Seed::random().map_err(io::Error::other)?;
                let mut options = OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
                let mut file = options.open(&path)?;
                file.write_all(seed.as_bytes())?;
                file.sync_all()?;
                seed
            }
            Err(e) => return Err(e),
        };
        let path = KeyPath {
            scheme: SCHEME,
            branch: Branch::Receive,
            index: 0,
        };
        // The network only separates a wallet's keys. This seed is no wallet's.
        Ok(PoolKey(seed.key(Network::Regtest, &path)))
    }

    pub fn public(&self) -> Hash32 {
        self.0.public()
    }

    /// `None` if the computer made an error.
    pub fn sign(&self, log: &Hash32, job: u32, header: &HeaderRest) -> Option<Vec<u8>> {
        let signature = self.0.sign(&message(log, job, header))?;
        Some(signature.to_vec())
    }
}

/// A pool as its miners know it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    pub log: Hash32,
    key: Hash32,
}

impl Identity {
    /// Reads the first line of a log, without its end. `None` if it has no key or another name.
    pub fn read(first_line: &str, log: &Hash32) -> Option<Identity> {
        if line_head(&[0; 32], first_line.as_bytes()) != *log {
            return None;
        }
        let entry: Entry = crate::journal::parse(first_line).ok()?;
        let Entry::Pool { key: Some(key), .. } = &entry else {
            return None;
        };
        Some(Identity {
            log: *log,
            key: key.0,
        })
    }

    pub fn signed(&self, job: u32, header: &HeaderRest, signature: &[u8]) -> bool {
        <&[u8; SIGNATURE_BYTES]>::try_from(signature).is_ok_and(|signature| {
            signature_valid(
                SCHEME,
                &self.key,
                &message(&self.log, job, header),
                signature,
            )
        })
    }
}
