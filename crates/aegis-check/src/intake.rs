//! What the phone drops from the wallet's PSBT before it checks it (§5.1#7).
//!
//! Sparrow adds the account's own extended public key (`GLOBAL_XPUB`, BIP 174)
//! to every PSBT it shows as a QR code. The rules hold on that field (§5.1#7),
//! so without this step no Sparrow payment could be approved.
//!
//! [`without_account_xpub`] removes the field only when it repeats what the
//! owner enrolled: same key, chain code, depth, child number and network, and
//! the same master fingerprint and path. Such a record says nothing the phone
//! did not already know. Nothing is read from it: every script and origin still
//! comes from the enrollment, and the signer's PSBT is rebuilt without it. Any
//! other `GLOBAL_XPUB` stays in the bytes and the rules hold on it as before.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use crate::bip32::{Enrollment, Xpub};
use crate::psbt::read_map;
use crate::tx::{ParseError, Reader};

const MAGIC: &[u8] = b"psbt\xff";
const GLOBAL_XPUB: u8 = 0x01;

/// `bytes` without the enrolled account's own `GLOBAL_XPUB`, or `bytes`
/// unchanged when it has none, or when its global map is malformed (so the
/// reader still refuses exactly what it refused before).
pub fn without_account_xpub<'a>(enrolled: &Enrollment, bytes: &'a [u8]) -> Cow<'a, [u8]> {
    match strip(enrolled, bytes) {
        Some(out) => Cow::Owned(out),
        None => Cow::Borrowed(bytes),
    }
}

fn strip(enrolled: &Enrollment, bytes: &[u8]) -> Option<Vec<u8>> {
    let body = bytes.strip_prefix(MAGIC)?;
    // Duplicate keys and bad lengths are the reader's to refuse, so the global
    // map must be well formed before anything is taken out of it.
    read_map(&mut Reader::new(body)).ok()?;
    let (start, end) = own_record(enrolled, body).ok()??;
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(body.get(..start)?);
    out.extend_from_slice(body.get(end..)?);
    Some(out)
}

/// Where the account's own record sits in the global map. There is at most
/// one that [`is_own`] accepts per spelling of the key; a second spelling
/// (another parent fingerprint, say) stays and holds.
fn own_record(enrolled: &Enrollment, body: &[u8]) -> Result<Option<(usize, usize)>, ParseError> {
    let mut r = Reader::new(body);
    loop {
        let start = body.len() - r.remaining();
        let key = r.var_bytes()?;
        if key.is_empty() {
            return Ok(None);
        }
        let value = r.var_bytes()?;
        if is_own(enrolled, key, value) {
            return Ok(Some((start, body.len() - r.remaining())));
        }
    }
}

/// The parent fingerprint is not compared: signers may leave it out of the
/// account they export, and nothing is derived from it.
fn is_own(enrolled: &Enrollment, key: &[u8], value: &[u8]) -> bool {
    let Some((&GLOBAL_XPUB, xpub)) = key.split_first() else {
        return false;
    };
    let Some(x) = Xpub::from_bytes(xpub) else {
        return false;
    };
    let own = &enrolled.xpub;
    let origin = enrolled
        .account_path
        .iter()
        .fold(enrolled.fingerprint.to_vec(), |mut v, step| {
            v.extend_from_slice(&step.to_le_bytes());
            v
        });
    x.key == own.key
        && x.chain_code == own.chain_code
        && x.depth == own.depth
        && x.child_number == own.child_number
        && x.is_mainnet().is_some()
        && x.is_mainnet() == own.is_mainnet()
        && value == origin
}
