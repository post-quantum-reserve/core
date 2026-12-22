//! The backup check by spare signer and the recovery card (§4.5).
//!
//! The owner restores the written backup on a second signer, and the phone
//! compares the account that signer exports with the enrolled one. Only public
//! account data is read: nothing here takes a recovery word, a passphrase or a
//! private key.
//!
//! An account export looks the same whichever device shows it: the original
//! signer or a computer wallet would pass too. That the scanned signer was
//! restored from the written backup is the owner's word, and the app must say
//! so next to a pass.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::address::{address, grouped, Network};
use crate::bip32::{Enrollment, Xpub};
use crate::rules::{Chain, ScriptKind};

/// One way the restored account differs from the enrolled one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Difference {
    /// Mainnet against a test network. Extended keys and coin types do not
    /// separate testnet, signet and regtest, so neither can this check.
    Network,
    ScriptType,
    AccountPath,
    MasterFingerprint,
    /// The public key or the chain code: either changes every address.
    AccountKey,
}

/// The result of a completed comparison. An interrupted or unreadable scan
/// never gets this far, so it is neither a pass nor a fail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail {
        /// Index of the restored account the differences are about: the one
        /// with the fewest, the first of them on a tie.
        closest: usize,
        /// Never empty.
        differences: Vec<Difference>,
    },
}

/// Why no comparison was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupError {
    /// The enrolled account is inconsistent: its key does not sit at its path
    /// or is for another network.
    Enrolled,
    /// The export holds no account, or one whose key does not sit at its path
    /// or has unknown version bytes.
    Restored,
}

/// Whether the key's version bytes (BIP 32, or SLIP 132 for BIP 84) are for
/// mainnet; `None` if they are unknown.
fn is_mainnet(x: &Xpub) -> Option<bool> {
    match x.version {
        [0x04, 0x88, 0xb2, 0x1e] | [0x04, 0xb2, 0x47, 0x46] => Some(true),
        [0x04, 0x35, 0x87, 0xcf] | [0x04, 0x5f, 0x1c, 0xf6] => Some(false),
        _ => None,
    }
}

fn enrolled_ok(network: Network, e: &Enrollment) -> bool {
    e.key_at_path() && is_mainnet(&e.xpub) == Some(network == Network::Mainnet)
}

/// Compare the accounts a restored signer exported with the enrolled one. It
/// passes only if one of them has the same network class, script type, path,
/// master fingerprint and account key. The parent fingerprint is not compared:
/// it changes no address.
pub fn compare(
    network: Network,
    enrolled: &Enrollment,
    restored: &[Enrollment],
) -> Result<Outcome, BackupError> {
    if !enrolled_ok(network, enrolled) {
        return Err(BackupError::Enrolled);
    }
    let mut best: Option<(usize, Vec<Difference>)> = None;
    for (i, r) in restored.iter().enumerate() {
        let mainnet = is_mainnet(&r.xpub).ok_or(BackupError::Restored)?;
        if !r.key_at_path() {
            return Err(BackupError::Restored);
        }
        let differences: Vec<Difference> = [
            (mainnet != (network == Network::Mainnet), Difference::Network),
            (r.kind != enrolled.kind, Difference::ScriptType),
            (r.account_path != enrolled.account_path, Difference::AccountPath),
            (r.fingerprint != enrolled.fingerprint, Difference::MasterFingerprint),
            (
                r.xpub.key != enrolled.xpub.key || r.xpub.chain_code != enrolled.xpub.chain_code,
                Difference::AccountKey,
            ),
        ]
        .into_iter()
        .filter_map(|(differs, d)| differs.then_some(d))
        .collect();
        if best.as_ref().is_none_or(|(_, b)| differences.len() < b.len()) {
            best = Some((i, differences));
        }
    }
    match best {
        None => Err(BackupError::Restored),
        Some((_, d)) if d.is_empty() => Ok(Outcome::Pass),
        Some((closest, differences)) => Ok(Outcome::Fail {
            closest,
            differences,
        }),
    }
}

/// An account path as wallets show it, such as `m/84'/0'/0'`.
pub fn path_text(path: &[u32]) -> String {
    let mut s = String::from("m");
    for step in path {
        let hardened = if step >> 31 == 1 { "'" } else { "" };
        s.push_str(&alloc::format!("/{}{hardened}", step & 0x7fff_ffff));
    }
    s
}

/// The recovery card (§4.5): what the owner compares after a restore. Its
/// fields are all it holds, and none is an extended key, a word or a
/// passphrase. [`Display`](fmt::Display) is the text to save or print.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryCard {
    network: Network,
    kind: ScriptKind,
    account_path: Vec<u32>,
    fingerprint: [u8; 4],
    first_receive: String,
}

impl RecoveryCard {
    /// `None` for an inconsistent account or a script type version 1 does not
    /// support.
    pub fn new(network: Network, e: &Enrollment) -> Option<RecoveryCard> {
        if !enrolled_ok(network, e) {
            return None;
        }
        let first = e.derive(Chain::External, 0).ok()?;
        Some(RecoveryCard {
            network,
            kind: e.kind,
            account_path: e.account_path.clone(),
            fingerprint: e.fingerprint,
            first_receive: address(network, &first.script)?,
        })
    }
}

impl fmt::Display for RecoveryCard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let network = match self.network {
            Network::Mainnet => "Bitcoin mainnet",
            Network::Testnet => "Bitcoin testnet",
            Network::Signet => "Bitcoin signet",
            Network::Regtest => "Bitcoin regtest",
        };
        // `new` derives a receive address, so the kind is one of these two.
        let kind = if self.kind == ScriptKind::P2tr {
            "Taproot, P2TR (BIP 86)"
        } else {
            "Native SegWit, P2WPKH (BIP 84)"
        };
        let [a, b, c, d] = self.fingerprint;
        writeln!(f, "Aegis recovery card")?;
        writeln!(f, "Network: {network}")?;
        writeln!(f, "Script type: {kind}")?;
        writeln!(f, "Account path: {}", path_text(&self.account_path))?;
        writeln!(f, "Master fingerprint: {a:02x}{b:02x}{c:02x}{d:02x}")?;
        writeln!(f, "First receive address: {}", grouped(&self.first_receive))
    }
}
