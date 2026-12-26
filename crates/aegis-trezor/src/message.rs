//! The messages of brief §5. Host messages are built here and nowhere else,
//! and nothing in this module is public except what the app shows or enters.

use aegis_check::address::Network;
use aegis_check::bip32::Xpub;
use aegis_check::rules::ScriptKind;
use alloc::string::String;
use alloc::vec::Vec;
use zeroize::Zeroizing;

use crate::packet::{frame, Packet};
use crate::wire::{need, BodyError, Fields, Writer};

pub(crate) const SUCCESS: u16 = 2;
pub(crate) const FAILURE: u16 = 3;
pub(crate) const PUBLIC_KEY: u16 = 12;
pub(crate) const FEATURES: u16 = 17;
pub(crate) const PIN_REQUEST: u16 = 18;
pub(crate) const TX_REQUEST: u16 = 21;
pub(crate) const BUTTON_REQUEST: u16 = 26;
pub(crate) const ADDRESS: u16 = 30;
pub(crate) const PASSPHRASE_REQUEST: u16 = 41;
/// The device asks the host for a recovery word (§8). Always refused.
pub(crate) const WORD_REQUEST: u16 = 46;

/// The Failure code of a device that is making a wallet backup for another
/// program. It answers every Initialize with this (§5).
pub(crate) const BACKUP_UNDER_WAY: u32 = 19;

fn coin(n: Network) -> &'static [u8] {
    match n {
        Network::Mainnet => b"Bitcoin",
        Network::Testnet | Network::Signet => b"Testnet",
        Network::Regtest => b"Regtest",
    }
}

/// Input script type. Sessions and plans hold only the two kinds §5 lists.
pub(crate) fn spend_type(k: ScriptKind) -> u64 {
    if k == ScriptKind::P2tr {
        5
    } else {
        3
    }
}

/// Output script type of the owner's change.
pub(crate) fn change_type(k: ScriptKind) -> u64 {
    if k == ScriptKind::P2tr {
        6
    } else {
        4
    }
}

pub(crate) fn initialize() -> Vec<Packet> {
    frame(0, &[])
}

pub(crate) fn cancel() -> Vec<Packet> {
    frame(20, &[])
}

pub(crate) fn button_ack() -> Vec<Packet> {
    frame(27, &[])
}

/// The owner enters the passphrase on the device, never on the phone.
pub(crate) fn passphrase_on_device() -> Vec<Packet> {
    frame(42, &Writer::default().flag(3, true).done())
}

pub(crate) fn pin_ack(pin: &Pin) -> Vec<Packet> {
    let mut body = Zeroizing::new(Vec::with_capacity(2 + pin.0.len()));
    // Field 1, length-delimited. `Pin` keeps the length below 128.
    body.extend_from_slice(&[0x0a, pin.0.len() as u8]);
    body.extend_from_slice(&pin.0);
    frame(19, &body)
}

pub(crate) fn get_public_key(n: Network, k: ScriptKind, path: &[u32]) -> Vec<Packet> {
    let w = Writer::default()
        .path(1, path)
        .bytes(4, coin(n))
        .int(5, spend_type(k))
        .flag(6, true);
    frame(11, &w.done())
}

pub(crate) fn get_address(n: Network, k: ScriptKind, path: &[u32], show: bool) -> Vec<Packet> {
    let w = Writer::default()
        .path(1, path)
        .bytes(2, coin(n))
        .flag(3, show)
        .int(5, spend_type(k))
        .flag(7, true);
    frame(29, &w.done())
}

pub(crate) fn sign_tx(
    n: Network,
    outputs: usize,
    inputs: usize,
    version: u32,
    locktime: u32,
) -> Vec<Packet> {
    let w = Writer::default()
        .int(1, outputs as u64)
        .int(2, inputs as u64)
        .bytes(3, coin(n))
        .int(4, u64::from(version))
        .int(5, u64::from(locktime))
        .flag(15, true);
    frame(15, &w.done())
}

pub(crate) fn tx_ack(part: &[u8]) -> Vec<Packet> {
    frame(22, &Writer::default().bytes(1, part).done())
}

/// Start the backup check: the only type 45 message in the crate. The same
/// message with another field 10, or without it, starts a recovery that can
/// load a seed, so this takes no argument and its body is a constant (§8):
/// field 6 = 1 (standard words only), field 10 = 1 (check only).
pub(crate) fn check_backup() -> Vec<Packet> {
    frame(45, &[0x30, 0x01, 0x50, 0x01])
}

/// The positions the owner tapped on the blank PIN grid (Model One), encoded
/// like a keypad: `7 8 9` on top, `4 5 6`, then `1 2 3`. Cleared when dropped,
/// and never printed.
pub struct Pin(Zeroizing<Vec<u8>>);

impl Pin {
    /// The longest entry that fits in one packet with its two-byte key.
    pub const MAX: usize = 53;

    /// `None` unless there are 1 to [`Pin::MAX`] characters, each `1` to `9`.
    /// The caller clears its own copy.
    pub fn new(positions: &[u8]) -> Option<Pin> {
        let ok = (1..=Pin::MAX).contains(&positions.len())
            && positions.iter().all(|c| (b'1'..=b'9').contains(c));
        ok.then(|| Pin(Zeroizing::new(positions.to_vec())))
    }
}

impl core::fmt::Debug for Pin {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Pin(..)")
    }
}

/// The failures worth telling apart. The text is never interpreted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    /// Cancelled, usually by the owner on the device.
    Cancelled,
    PinCancelled,
    WrongPin,
    NotSetUp,
    /// The device is doing something else. With code 19 that is a wallet
    /// backup for another program: the owner should finish what the device
    /// shows and try again. Do not suggest unplugging, which would interrupt
    /// the backup.
    Busy,
    General,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub kind: FailureKind,
    /// The code the device sent, if any.
    pub code: Option<u32>,
    /// The device's own words, cleaned and cut short. Show it as plain text.
    pub text: String,
}

pub(crate) fn failure(body: &[u8]) -> Result<Failure, BodyError> {
    let f = Fields::parse(body)?;
    let code = f.int(1)?;
    Ok(Failure {
        kind: match code {
            Some(4) => FailureKind::Cancelled,
            Some(6) => FailureKind::PinCancelled,
            Some(7) => FailureKind::WrongPin,
            Some(11) => FailureKind::NotSetUp,
            Some(15 | BACKUP_UNDER_WAY) => FailureKind::Busy,
            _ => FailureKind::General,
        },
        code,
        text: plain(f.bytes(2)?.unwrap_or_default()),
    })
}

const MAX_TEXT: usize = 200;

/// Text from a device or a server that the app may show: at most [`MAX_TEXT`] characters, with control,
/// zero-width and direction-changing characters replaced.
pub fn plain(b: &[u8]) -> String {
    // Four bytes hold any character, so this cut loses none that are kept.
    let b = &b[..b.len().min(4 * MAX_TEXT)];
    String::from_utf8_lossy(b)
        .chars()
        .take(MAX_TEXT)
        .map(|c| match c {
            '\u{61c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}' => char::REPLACEMENT_CHARACTER,
            c if c.is_control() => char::REPLACEMENT_CHARACTER,
            c => c,
        })
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Button {
    pub code: Option<u32>,
    pub pages: Option<u32>,
    pub screen: String,
}

pub(crate) fn button(body: &[u8]) -> Result<Button, BodyError> {
    let f = Fields::parse(body)?;
    Ok(Button {
        code: f.int(1)?,
        pages: f.int(2)?,
        screen: plain(f.bytes(4)?.unwrap_or_default()),
    })
}

pub(crate) fn pin_kind(body: &[u8]) -> Result<u32, BodyError> {
    need(1, Fields::parse(body)?.int(1)?)
}

/// A body whose message has no field this crate uses, or only text it ignores.
pub(crate) fn success(body: &[u8]) -> Result<(), BodyError> {
    Fields::parse(body)?.bytes(1).map(|_| ())
}

pub(crate) fn passphrase_request(body: &[u8]) -> Result<(), BodyError> {
    Fields::parse(body).map(|_| ())
}

pub(crate) fn address(body: &[u8]) -> Result<Vec<u8>, BodyError> {
    Ok(need(1, Fields::parse(body)?.bytes(1)?)?.to_vec())
}

pub(crate) struct PublicKey {
    /// Rebuilt from the nested node, with the network's plain version bytes.
    pub node: Xpub,
    /// The device's own text form of it.
    pub text: String,
    pub fingerprint: [u8; 4],
}

pub(crate) fn public_key(n: Network, body: &[u8]) -> Result<PublicKey, BodyError> {
    let f = Fields::parse(body)?;
    let node = Fields::parse(need(1, f.bytes(1)?)?)?;
    let depth = need(1, node.int(1)?)?;
    let version = match n {
        Network::Mainnet => [0x04, 0x88, 0xb2, 0x1e], // xpub
        _ => [0x04, 0x35, 0x87, 0xcf],                // tpub
    };
    Ok(PublicKey {
        node: Xpub {
            version,
            depth: u8::try_from(depth).map_err(|_| BodyError::Range(1))?,
            parent_fingerprint: need(2, node.int(2)?)?.to_be_bytes(),
            child_number: need(3, node.int(3)?)?,
            chain_code: need(4, node.fixed(4)?)?,
            key: need(6, node.fixed(6)?)?,
        },
        text: String::from_utf8(need(2, f.bytes(2)?)?.to_vec()).map_err(|_| BodyError::Range(2))?,
        // Most significant byte first (§5), like the parent's above.
        fingerprint: need(3, f.int(3)?)?.to_be_bytes(),
    })
}

/// A TxRequest (§7).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TxRequest {
    pub kind: u32,
    pub index: Option<u32>,
    /// Displayed byte order, any length.
    pub prev_txid: Option<Vec<u8>>,
    /// The index of an input that has just been signed. The signature itself
    /// is not kept: the one that counts is in the transaction, where it is
    /// verified.
    pub signed: Option<u32>,
    pub chunk: Vec<u8>,
}

pub(crate) fn tx_request(body: &[u8]) -> Result<TxRequest, BodyError> {
    let f = Fields::parse(body)?;
    let kind = need(1, f.int(1)?)?;
    let details = Fields::parse(f.bytes(2)?.unwrap_or_default())?;
    let results = Fields::parse(f.bytes(3)?.unwrap_or_default())?;
    let (index, prev_txid) = (details.int(1)?, details.bytes(2)?);
    // The one field each kind of request cannot do without, and what brief §4
    // says it never has.
    match kind {
        0 | 1 => {
            need(1, index)?;
        }
        2 => {
            need(2, prev_txid)?;
            if index.is_some() {
                return Err(BodyError::Range(1));
            }
        }
        // A field that the brief does not list is skipped: newer firmware adds some.
        3 if index.is_some() || prev_txid.is_some() => return Err(BodyError::Range(2)),
        _ => {}
    }
    let signed = match (results.int(1)?, results.bytes(2)?) {
        (None, None) => None,
        (Some(i), Some(_)) => Some(i),
        (Some(_), None) => return Err(BodyError::Missing(2)),
        (None, Some(_)) => return Err(BodyError::Missing(1)),
    };
    Ok(TxRequest {
        kind,
        index,
        prev_txid: prev_txid.map(<[u8]>::to_vec),
        signed,
        chunk: results.bytes(3)?.unwrap_or_default().to_vec(),
    })
}
