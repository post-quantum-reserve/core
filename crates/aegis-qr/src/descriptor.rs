//! The one reader of single-key account descriptors in text
//! (`aegis/phone-verifier.md` §4.1, promise 9 of `aegis/promises.md`).
//!
//! The app and the command line both read a typed, pasted or scanned account
//! here, so neither accepts what the other refuses. A UR export has its own
//! format and is read in [`crate::account`] under the same rules: a known
//! master fingerprint, hardened steps, and both address branches or neither.

use crate::account::{bare_key_script, bip380_descriptor_checksum, AccountScript};
use aegis_check::address::Network;
use aegis_check::bip32::{Enrollment, Xpub};
use aegis_check::rules::ScriptKind;
use alloc::vec::Vec;

const HARDENED: u32 = 0x8000_0000;

/// Why a descriptor was refused. No reason repeats any of the text, which
/// could be a private key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorError {
    /// A line break where one line is expected.
    Lines,
    /// The `#checksum` is wrong (BIP 380).
    Checksum,
    /// Not `wpkh`, `tr`, `sh(wpkh)`, `pkh` or a bare key expression.
    Script,
    /// A bracket is missing.
    Bracket,
    /// No `[fingerprint/path]` before the key.
    NoOrigin,
    /// The master fingerprint is not 4 bytes of hex.
    Fingerprint,
    /// The master fingerprint is `00000000`, which wallets write for one they
    /// do not know.
    UnknownFingerprint,
    /// A path step is not a hardened number.
    Path,
    /// The extended public key does not parse.
    Key,
    /// The key does not sit at the end of its path.
    NotAtPath,
    /// The key's prefix (SLIP 132) names another script type.
    KeyType,
    /// Only the receive addresses (`/0/*`) are named.
    ReceiveOnly,
    /// Only the change addresses (`/1/*`) are named.
    ChangeOnly,
    /// Two lines that are not one `/0/*` and one `/1/*`.
    NotAPair,
    /// Two lines that name different accounts.
    TwoAccounts,
    /// A script type that version 1 does not support.
    Unsupported,
    /// Not `purpose'/coin'/account'` for the script type and network, whose
    /// purpose and coin these are.
    WrongPath { purpose: u32, coin: u32 },
    /// The key is for another network.
    WrongNetwork,
}

impl core::fmt::Display for DescriptorError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use DescriptorError::*;
        f.write_str(match self {
            Lines => "A descriptor must be one line.",
            Checksum => "The descriptor checksum does not match; it may be mistyped or corrupted.",
            Script | Unsupported => "Only wpkh(...) and tr(...) descriptors are supported.",
            Bracket => "The descriptor is missing a bracket.",
            NoOrigin => "The descriptor needs its key origin: [fingerprint/path].",
            Fingerprint => "The fingerprint must be 4 bytes.",
            UnknownFingerprint => "The master fingerprint 00000000 means that the wallet does not know it. Read the account from the signer instead.",
            Path => "The account path must be hardened numbers, such as 84'/0'/0'.",
            Key => "The extended public key is not valid.",
            NotAtPath => "The extended key is not the account key at that path.",
            KeyType => "The extended key is for another script type.",
            ReceiveOnly => "This names only the receive addresses (/0/*). Use a descriptor with /<0;1>/* or without an ending, or scan the account from the signer.",
            ChangeOnly => "A change-only descriptor does not name the receive branch.",
            NotAPair => "Two-line export must have one /0/* line and one /1/* line.",
            TwoAccounts => "Receive and change lines do not name the same account.",
            WrongPath { purpose, coin } => {
                return write!(f, "Expected the path {purpose}'/{coin}'/account' for this script type and network.")
            }
            WrongNetwork => "The extended key is for another network.",
        })
    }
}

/// The address branches that the end of a descriptor names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Branches {
    /// No ending: the account key itself.
    Unnamed,
    /// `/<0;1>/*`.
    Both,
    /// `/0/*`.
    Receive,
    /// `/1/*`.
    Change,
}

fn fingerprint(s: &str) -> Option<[u8; 4]> {
    let b: &[u8; 8] = s.as_bytes().try_into().ok()?;
    let nibble = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = [0u8; 4];
    for (o, pair) in out.iter_mut().zip(b.chunks_exact(2)) {
        *o = nibble(pair[0])? << 4 | nibble(pair[1])?;
    }
    Some(out)
}

fn hardened_step(s: &str) -> Option<u32> {
    let n = s.strip_suffix('\'').or_else(|| s.strip_suffix('h'))?;
    // `parse` alone would also take a plus sign.
    if !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u32 = n.parse().ok()?;
    (n < HARDENED).then_some(n | HARDENED)
}

/// Read one descriptor line of any single-key script type, path and network.
/// This says what the line holds. [`read_account`] refuses an incomplete one.
pub fn read_line(d: &str) -> Result<(Enrollment, Branches), DescriptorError> {
    use DescriptorError as E;
    if d.contains(['\n', '\r']) {
        return Err(E::Lines);
    }
    // BIP 380: a `#checksum` is optional, but one that is present must match.
    let d = match d.rsplit_once('#') {
        Some((body, sum)) => {
            let want = bip380_descriptor_checksum(body).ok_or(E::Checksum)?;
            if sum.as_bytes() != want {
                return Err(E::Checksum);
            }
            body
        }
        None => d,
    };
    let (kind, inner, close) = if let Some(script) = bare_key_script(d) {
        // A bare key expression, as SeedSigner and Krux show an account.
        (kind_of(script), d, "")
    } else if let Some(r) = d.strip_prefix("wpkh(") {
        (ScriptKind::P2wpkh, r, ")")
    } else if let Some(r) = d.strip_prefix("tr(") {
        (ScriptKind::P2tr, r, ")")
    } else if let Some(r) = d.strip_prefix("sh(wpkh(") {
        (ScriptKind::P2sh, r, "))")
    } else if let Some(r) = d.strip_prefix("pkh(") {
        (ScriptKind::P2pkh, r, ")")
    } else {
        return Err(E::Script);
    };
    let inner = inner.strip_suffix(close).ok_or(E::Bracket)?;
    let inner = inner.strip_prefix('[').ok_or(E::NoOrigin)?;
    let (origin, key) = inner.split_once(']').ok_or(E::Bracket)?;
    let (key, branches) = if let Some(k) = key.strip_suffix("/<0;1>/*") {
        (k, Branches::Both)
    } else if let Some(k) = key.strip_suffix("/0/*") {
        (k, Branches::Receive)
    } else if let Some(k) = key.strip_suffix("/1/*") {
        (k, Branches::Change)
    } else {
        (key, Branches::Unnamed)
    };
    let mut parts = origin.split('/');
    let fingerprint = parts.next().and_then(fingerprint).ok_or(E::Fingerprint)?;
    let account_path = parts
        .map(|p| hardened_step(p).ok_or(E::Path))
        .collect::<Result<Vec<_>, _>>()?;
    let xpub = Xpub::parse(key).map_err(|_| E::Key)?;
    if account_path.len() != usize::from(xpub.depth)
        || account_path.last().copied().unwrap_or(0) != xpub.child_number
    {
        return Err(E::NotAtPath);
    }
    let e = Enrollment {
        kind,
        xpub,
        fingerprint,
        account_path,
    };
    Ok((e, branches))
}

/// Read a complete account: one line, or separate `/0/*` and `/1/*` lines
/// naming the same account (§4.1). Any single-key script type, path and
/// network, so that a restored signer's account can be named (§4.5);
/// [`supported`] judges those for enrollment.
pub fn read_account(text: &str) -> Result<Enrollment, DescriptorError> {
    use DescriptorError as E;
    let stripped = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    // Blank lines around one descriptor don't make it a two-line export.
    let two = stripped
        .split_once('\n')
        .filter(|_| text.trim().contains('\n'));
    let e = if let Some((first, second)) = two {
        let (a, ba) = read_line(first.strip_suffix('\r').unwrap_or(first))?;
        let (b, bb) = read_line(second)?;
        if !matches!(
            (ba, bb),
            (Branches::Receive, Branches::Change) | (Branches::Change, Branches::Receive)
        ) {
            return Err(E::NotAPair);
        }
        if a != b {
            return Err(E::TwoAccounts);
        }
        a
    } else {
        match read_line(text.trim())? {
            (_, Branches::Receive) => return Err(E::ReceiveOnly),
            (_, Branches::Change) => return Err(E::ChangeOnly),
            (e, Branches::Unnamed | Branches::Both) => e,
        }
    };
    consistent(&e)?;
    Ok(e)
}

/// Whether the parts of a new account fit each other (§4.1): a known master
/// fingerprint, and a key whose prefix does not name another script type.
pub fn consistent(e: &Enrollment) -> Result<(), DescriptorError> {
    use DescriptorError as E;
    if e.fingerprint == [0; 4] {
        return Err(E::UnknownFingerprint);
    }
    // SLIP 132: `zpub` and `vpub` name BIP 84 keys, `ypub` and `upub` BIP 49.
    let agrees = match e.xpub.version {
        [0x04, 0xb2, 0x47, 0x46] | [0x04, 0x5f, 0x1c, 0xf6] => e.kind == ScriptKind::P2wpkh,
        [0x04, 0x9d, 0x7c, 0xb2] | [0x04, 0x4a, 0x52, 0x62] => e.kind == ScriptKind::P2sh,
        [0x04, 0x88, 0xb2, 0x1e] | [0x04, 0x35, 0x87, 0xcf] => true,
        _ => false,
    };
    if !agrees {
        return Err(E::KeyType);
    }
    Ok(())
}

/// Whether version 1 supports the account on `network`: `wpkh` at
/// `84'/coin'/account'` or `tr` at `86'/coin'/account'`, with a key for that
/// network.
pub fn supported(e: &Enrollment, network: Network) -> Result<(), DescriptorError> {
    use DescriptorError as E;
    let purpose = match e.kind {
        ScriptKind::P2wpkh => 84,
        ScriptKind::P2tr => 86,
        _ => return Err(E::Unsupported),
    };
    let mainnet = network == Network::Mainnet;
    let coin = u32::from(!mainnet);
    match e.account_path.as_slice() {
        [p, c, _] if *p == purpose | HARDENED && *c == coin | HARDENED => {}
        _ => return Err(E::WrongPath { purpose, coin }),
    }
    if e.xpub.is_mainnet() != Some(mainnet) {
        return Err(E::WrongNetwork);
    }
    if e.xpub.depth != 3 || e.account_path.last() != Some(&e.xpub.child_number) {
        return Err(E::NotAtPath);
    }
    Ok(())
}

/// The checker's name for the script type of an export.
pub fn kind_of(s: AccountScript) -> ScriptKind {
    match s {
        AccountScript::P2wpkh => ScriptKind::P2wpkh,
        AccountScript::P2tr => ScriptKind::P2tr,
        AccountScript::P2shP2wpkh => ScriptKind::P2sh,
        AccountScript::P2pkh => ScriptKind::P2pkh,
    }
}
