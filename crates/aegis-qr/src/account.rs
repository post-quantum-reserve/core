//! Account-enrollment QR decoding (`aegis/phone-verifier.md` §4.1).
//!
//! QR signers (Keystone, Jade, SeedSigner, Passport, Sparrow) export an
//! owner's account public key with its master fingerprint and hardened origin
//! path in one of Blockchain Commons' Uniform Resource formats:
//!
//! * `ur:crypto-account` (BCR-2020-015, v1 tags `308`/`303`/`304`/`400`..`410`)
//!   and `ur:account-descriptor` (BCR-2023-019, v2 tags `40311`/`40308`/`40303`/`40304`),
//!   carrying a master fingerprint and one or more output descriptors;
//! * `ur:crypto-output` (BCR-2020-010) and `ur:output-descriptor` (BCR-2023-010),
//!   carrying a single output descriptor;
//! * `ur:crypto-hdkey` and `ur:hdkey` (BCR-2020-007), carrying a single BIP32
//!   public extended key with its origin metadata.
//!
//! In accordance with `aegis/phone-verifier.md` §2 and §4.1:
//! * Private and master keys (`is-master: true`, `is-private: true`, or
//!   `0x00`-prefixed secret key data) are unconditionally rejected.
//! * Non-Bitcoin coins (`use-info.type != 0`) and conflicting duplicate fields
//!   (such as a top-level `master-fingerprint` that disagrees with an inner
//!   `origin.source-fingerprint`, or a `use-info.network` that disagrees with a
//!   standard BIP44 coin-type step) are rejected (`L-261216-b35j`).
//! * Payment scanning ([`crate::Scanner`]) stays strictly isolated from account
//!   enrollment: [`AccountScanner`] only accepts account/key UR types and
//!   refuses PSBT frames.

use crate::cbor::{CborError, Reader, MAJOR_ARRAY, MAJOR_MAP, MAJOR_TAG, MAJOR_UNSIGNED};
use crate::ur::{self, Ur, UrDecoder, UrError};
use crate::MAX_FRAME_LEN;
use aegis_check::bip32::hash160;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

const HARDENED: u32 = 0x8000_0000;
const MAX_PATH_DEPTH: usize = 16;
const MAX_DESCRIPTORS: usize = 32;
const MAX_MULTI_KEYS: usize = 20;

const TAG_HDKEY_V1: u64 = 303;
const TAG_HDKEY_V2: u64 = 40303;
const TAG_KEYPATH_V1: u64 = 304;
const TAG_KEYPATH_V2: u64 = 40304;
const TAG_COININFO_V1: u64 = 305;
const TAG_COININFO_V2: u64 = 40305;
const TAG_ECKEY_V1: u64 = 306;
const TAG_ECKEY_V2: u64 = 40306;
const TAG_ADDRESS_V1: u64 = 307;
const TAG_ADDRESS_V2: u64 = 40307;
const TAG_OUTPUT_V1: u64 = 308;
const TAG_OUTPUT_V2: u64 = 40308;
const TAG_ACCOUNT_V1: u64 = 311;
const TAG_ACCOUNT_V2: u64 = 40311;

const TAG_SH: u64 = 400;
const TAG_WSH: u64 = 401;
const TAG_PK: u64 = 402;
const TAG_PKH: u64 = 403;
const TAG_WPKH: u64 = 404;
const TAG_COMBO: u64 = 405;
const TAG_MULTI: u64 = 406;
const TAG_SORTEDMULTI: u64 = 407;
const TAG_RAW: u64 = 408;
const TAG_TR: u64 = 409;
const TAG_COSIGNER: u64 = 410;

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Bitcoin coin network class encoded in BIP32 `xpub`/`tpub` and `coininfo`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoinNetwork {
    /// Bitcoin mainnet (`xpub`, SLIP-44 coin type `0`, `coininfo.network = 0`).
    Mainnet,
    /// Bitcoin test networks: testnet, signet and regtest (`tpub`, BIP44 coin
    /// type `1'`, `coininfo.network = 1`).
    Testnet,
}

impl CoinNetwork {
    fn xpub_version(self) -> [u8; 4] {
        match self {
            CoinNetwork::Mainnet => [0x04, 0x88, 0xB2, 0x1E],
            CoinNetwork::Testnet => [0x04, 0x35, 0x87, 0xCF],
        }
    }
}

/// Single-key script profiles listed in `aegis/phone-verifier.md` §4.1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountScript {
    /// BIP 84 native SegWit v0 (`wpkh(...)`). Supported in v1.
    P2wpkh,
    /// BIP 86 Taproot key-path (`tr(...)`). Supported in v1.
    P2tr,
    /// BIP 49 nested SegWit (`sh(wpkh(...))`). Listed in §4.1 for later profiles.
    P2shP2wpkh,
    /// BIP 44 legacy (`pkh(...)`). Listed in §4.1 for later profiles.
    P2pkh,
}

impl AccountScript {
    fn purpose(self) -> u32 {
        match self {
            AccountScript::P2pkh => 44,
            AccountScript::P2shP2wpkh => 49,
            AccountScript::P2wpkh => 84,
            AccountScript::P2tr => 86,
        }
    }
}

/// One component of a BCR-2020-007 `crypto-keypath`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathStep {
    /// Fixed child index (`0 .. 2^31`) and whether it is hardened.
    Index { index: u32, hardened: bool },
    /// Bounded child range `[low, high]` (`low < high`).
    Range {
        low: u32,
        high: u32,
        hardened: bool,
    },
    /// Unbounded wildcard `*` or `*'`.
    Wildcard { hardened: bool },
    /// BIP 389 `<external;internal>` multipath pair.
    Pair {
        external: (u32, bool),
        internal: (u32, bool),
    },
}

impl PathStep {
    /// BIP32 32-bit child number when this step is a fixed index.
    pub fn child_number(self) -> Option<u32> {
        match self {
            PathStep::Index { index, hardened } if index < HARDENED => {
                Some(if hardened { index | HARDENED } else { index })
            }
            _ => None,
        }
    }
}

/// Decoded BCR-2020-007 `crypto-keypath` (`#6.304` or `#6.40304`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPath {
    /// Ordered derivation components.
    pub components: Vec<PathStep>,
    /// 4-byte big-endian ancestor fingerprint (`source-fingerprint`), non-zero when present.
    pub source_fingerprint: Option<[u8; 4]>,
    /// Explicit BIP32 depth when present.
    pub depth: Option<u8>,
}

/// Decoded BCR-2020-007 public `crypto-hdkey` (`#6.303` or `#6.40303`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HdKey {
    /// Compressed secp256k1 public key (`33` bytes starting with `0x02` or `0x03`).
    pub key_data: [u8; 33],
    /// 32-byte BIP32 chain code, when derivation below this key is permitted.
    pub chain_code: Option<[u8; 32]>,
    /// Explicit `use-info` network when present, or inferred from the BIP44 coin-type step.
    pub network: CoinNetwork,
    /// Origin path from an ancestor (the master key for account enrollment).
    pub origin: Option<KeyPath>,
    /// Optional child derivation template; enrollment accepts only `<0;1>/*` or `[0,1]/*`.
    pub children: Option<KeyPath>,
    /// 4-byte big-endian direct parent fingerprint (`parent-fingerprint`), non-zero when present.
    pub parent_fingerprint: Option<[u8; 4]>,
}

impl HdKey {
    /// Decode a public `crypto-hdkey` / `hdkey` from untagged or tagged CBOR bytes.
    pub fn from_cbor(data: &[u8]) -> Result<Self, AccountError> {
        let mut r = Reader::new(data);
        let key = if r.peek_major().map_err(AccountError::Cbor)? == MAJOR_TAG {
            let t = r.tag().map_err(AccountError::Cbor)?;
            if t != TAG_HDKEY_V1 && t != TAG_HDKEY_V2 {
                return Err(AccountError::UnexpectedTag);
            }
            read_hdkey_map(&mut r)?
        } else {
            read_hdkey_map(&mut r)?
        };
        r.finish().map_err(AccountError::Cbor)?;
        Ok(key)
    }

    /// Serialize this key as a BIP32 Base58Check `xpub` (mainnet) or `tpub` (testnet).
    ///
    /// Refuses an origin whose `depth` is not its number of steps: Aegis reads
    /// every origin as starting at the master key, although BCR-2020-007 also
    /// allows partial paths. Requires `chain_code` and BIP32-isomorphic depth / parent-fingerprint /
    /// child-number metadata per BCR-2020-007.
    pub fn to_xpub(&self) -> Result<String, AccountError> {
        let chain_code = self.chain_code.ok_or(AccountError::MissingChainCode)?;
        let (depth, parent_fp, child_num) = match &self.origin {
            None => {
                // Depth-0 master public key without origin, only valid when no parent fingerprint exists.
                if self.parent_fingerprint.is_some() {
                    return Err(AccountError::IncompleteOrigin);
                }
                (0u8, [0u8; 4], 0u32)
            }
            Some(origin) => {
                if origin.components.is_empty() {
                    match origin.depth {
                        Some(0)
                            if self.parent_fingerprint.is_none()
                                && origin.source_fingerprint.is_none() =>
                        {
                            (0u8, [0u8; 4], 0u32)
                        }
                        _ => return Err(AccountError::IncompleteOrigin),
                    }
                } else {
                    let comp_len =
                        u8::try_from(origin.components.len()).map_err(|_| AccountError::InvalidPath)?;
                    let d = origin.depth.unwrap_or(comp_len);
                    if d != comp_len {
                        return Err(AccountError::IncompleteOrigin);
                    }
                    let last = origin
                        .components
                        .last()
                        .and_then(|s| s.child_number())
                        .ok_or(AccountError::InvalidPath)?;
                    let pfp = if origin.components.len() == 1 {
                        match (self.parent_fingerprint, origin.source_fingerprint) {
                            (Some(p), Some(s)) if p != s => {
                                return Err(AccountError::FingerprintMismatch);
                            }
                            (Some(p), _) => p,
                            (None, Some(s)) => s,
                            (None, None) => return Err(AccountError::MissingParentFingerprint),
                        }
                    } else {
                        self.parent_fingerprint
                            .ok_or(AccountError::MissingParentFingerprint)?
                    };
                    (d, pfp, last)
                }
            }
        };

        let mut payload = [0u8; 78];
        payload[0..4].copy_from_slice(&self.network.xpub_version());
        payload[4] = depth;
        payload[5..9].copy_from_slice(&parent_fp);
        payload[9..13].copy_from_slice(&child_num.to_be_bytes());
        payload[13..45].copy_from_slice(&chain_code);
        payload[45..78].copy_from_slice(&self.key_data);
        Ok(base58check_encode(&payload))
    }
}

/// One validated single-key account descriptor ready for Aegis §4.1 enrollment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrolledDescriptor {
    /// Single-key script profile (`wpkh`, `tr`, `sh(wpkh)`, or `pkh`).
    pub script: AccountScript,
    /// Coin network (`Mainnet` or `Testnet`).
    pub network: CoinNetwork,
    /// 4-byte master key fingerprint.
    pub master_fingerprint: [u8; 4],
    /// Full BIP32 child numbers from master to the account key (all hardened, e.g. `[84', 0', 0']`).
    pub account_path: Vec<u32>,
    /// BIP32 Base58Check `xpub` or `tpub` at `account_path`.
    pub xpub: String,
}

impl EnrolledDescriptor {
    /// Format as an account-level output descriptor with key origin, such as
    /// `wpkh([37b5eed4/84'/0'/0']xpub...)` or `tr([37b5eed4/86'/0'/0']xpub...)`,
    /// matching `aegis/phone-verifier.md` §4.1 and BCR-2020-015.
    pub fn to_descriptor_string(&self) -> String {
        let fp = hex_lower(&self.master_fingerprint);
        let mut origin = fp;
        for &step in &self.account_path {
            origin.push('/');
            let idx = step & !HARDENED;
            origin.push_str(&format!("{idx}"));
            if step & HARDENED != 0 {
                origin.push('\'');
            }
        }
        let key_expr = format!("[{origin}]{}", self.xpub);
        match self.script {
            AccountScript::P2wpkh => format!("wpkh({key_expr})"),
            AccountScript::P2tr => format!("tr({key_expr})"),
            AccountScript::P2shP2wpkh => format!("sh(wpkh({key_expr}))"),
            AccountScript::P2pkh => format!("pkh({key_expr})"),
        }
    }
}

/// Decoded account export from `ur:crypto-account`, `ur:account-descriptor`,
/// `ur:crypto-output`, `ur:output-descriptor`, `ur:crypto-hdkey`, or `ur:hdkey`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnrolledAccount {
    /// 4-byte master key fingerprint shared across all descriptors in this export.
    pub master_fingerprint: [u8; 4],
    /// Validated single-key account descriptors extracted from the export.
    pub descriptors: Vec<EnrolledDescriptor>,
}

impl EnrolledAccount {
    /// Look up the first descriptor matching `script` (for example `P2wpkh` or `P2tr`).
    pub fn descriptor(&self, script: AccountScript) -> Option<&EnrolledDescriptor> {
        self.descriptors.iter().find(|d| d.script == script)
    }
}

/// Why an account-enrollment QR or CBOR payload was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountError {
    /// UR framing, bytewords checksum, or fountain assembly failed.
    Ur(UrError),
    /// Deterministic CBOR decoding failed.
    Cbor(CborError),
    /// UR type is not an account, output-descriptor, or HD-key export.
    UnsupportedUrType,
    /// Unexpected CBOR semantic tag.
    UnexpectedTag,
    /// Map keys are duplicated, out of canonical dCBOR order, or unknown.
    InvalidMapKey,
    /// Required map field is missing.
    MissingField,
    /// A private or master key was supplied; Aegis never accepts private keys (§2).
    PrivateKey,
    /// Public key is not a 33-byte compressed secp256k1 point (`0x02` or `0x03`).
    InvalidPublicKey,
    /// Chain code is missing or not 32 bytes.
    MissingChainCode,
    /// Master or parent fingerprint is missing or zero (`00000000`).
    MissingMasterFingerprint,
    /// Parent fingerprint is missing or zero on a key of depth >= 2.
    MissingParentFingerprint,
    /// Two copies of a fingerprint disagree (`L-261216-b35j`).
    FingerprintMismatch,
    /// `use-info` names a non-Bitcoin SLIP-44 coin type.
    UnsupportedCoin,
    /// `use-info.network` disagrees with the BIP44 coin-type step (`L-261216-b35j`).
    NetworkMismatch,
    /// Origin path is missing, partial (`depth != components.len()`), or empty.
    IncompleteOrigin,
    /// Derivation path exceeds bounds, contains wildcards/ranges in origin, or is unhardened at account level.
    InvalidPath,
    /// Output descriptor is not a supported single-key account profile (`wpkh`, `tr`, `sh(wpkh)`, `pkh`).
    UnsupportedDescriptor,
    /// Frame is empty or exceeds [`MAX_FRAME_LEN`].
    Size,
}

/// True for UR types accepted during account enrollment (`crypto-account`,
/// `account-descriptor`, `crypto-output`, `output-descriptor`, `crypto-hdkey`,
/// and `hdkey`), case-insensitively.
pub fn is_account_ur_type(ur_type: &str) -> bool {
    ur_type.eq_ignore_ascii_case("crypto-account")
        || ur_type.eq_ignore_ascii_case("account-descriptor")
        || ur_type.eq_ignore_ascii_case("crypto-output")
        || ur_type.eq_ignore_ascii_case("output-descriptor")
        || ur_type.eq_ignore_ascii_case("crypto-hdkey")
        || ur_type.eq_ignore_ascii_case("hdkey")
}

/// Decode a completed [`Ur`] into a raw public [`HdKey`] when its type is
/// `crypto-hdkey` or `hdkey`.
pub fn decode_hdkey_ur(ur: &Ur) -> Result<HdKey, AccountError> {
    if !ur.ur_type.eq_ignore_ascii_case("crypto-hdkey")
        && !ur.ur_type.eq_ignore_ascii_case("hdkey")
    {
        return Err(AccountError::UnsupportedUrType);
    }
    HdKey::from_cbor(&ur.cbor)
}

/// Decode a completed [`Ur`] into an [`EnrolledAccount`] ready for §4.1 enrollment.
pub fn decode_account_ur(ur: &Ur) -> Result<EnrolledAccount, AccountError> {
    if ur.ur_type.eq_ignore_ascii_case("crypto-account") {
        decode_crypto_account_cbor(&ur.cbor, false)
    } else if ur.ur_type.eq_ignore_ascii_case("account-descriptor") {
        decode_crypto_account_cbor(&ur.cbor, true)
    } else if ur.ur_type.eq_ignore_ascii_case("crypto-output") {
        let mut r = Reader::new(&ur.cbor);
        let parsed = read_v1_output(&mut r)?;
        r.finish().map_err(AccountError::Cbor)?;
        let (script, hdkey) = parsed.ok_or(AccountError::UnsupportedDescriptor)?;
        let desc = build_enrolled_descriptor(script, &hdkey, None)?;
        Ok(EnrolledAccount {
            master_fingerprint: desc.master_fingerprint,
            descriptors: alloc::vec![desc],
        })
    } else if ur.ur_type.eq_ignore_ascii_case("output-descriptor") {
        let mut r = Reader::new(&ur.cbor);
        let parsed = read_v2_output_descriptor(&mut r, true)?;
        r.finish().map_err(AccountError::Cbor)?;
        let (script, hdkey) = parsed.ok_or(AccountError::UnsupportedDescriptor)?;
        let desc = build_enrolled_descriptor(script, &hdkey, None)?;
        Ok(EnrolledAccount {
            master_fingerprint: desc.master_fingerprint,
            descriptors: alloc::vec![desc],
        })
    } else if ur.ur_type.eq_ignore_ascii_case("crypto-hdkey")
        || ur.ur_type.eq_ignore_ascii_case("hdkey")
    {
        let hdkey = HdKey::from_cbor(&ur.cbor)?;
        let script = infer_script_from_origin(&hdkey)?;
        let desc = build_enrolled_descriptor(script, &hdkey, None)?;
        Ok(EnrolledAccount {
            master_fingerprint: desc.master_fingerprint,
            descriptors: alloc::vec![desc],
        })
    } else {
        Err(AccountError::UnsupportedUrType)
    }
}

/// Progress of an [`AccountScanner`] frame scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountProgress {
    /// More multipart fountain frames are needed.
    Incomplete {
        /// Fragments received so far.
        received: usize,
        /// Fragments expected, once known.
        expected: Option<usize>,
    },
    /// Account-enrollment UR decoded completely.
    Complete(EnrolledAccount),
}

/// Dedicated single- and multipart-UR scanner for the §4.1 Account Enrollment
/// screen. Isolated from [`crate::Scanner`] so PSBT scans never accept account
/// QRs and enrollment scans never accept PSBTs.
#[derive(Default)]
pub struct AccountScanner {
    decoder: Option<UrDecoder>,
    done: Option<EnrolledAccount>,
}

impl AccountScanner {
    /// Empty enrollment scanner.
    pub fn new() -> Self {
        Self::default()
    }

    /// Clear any partial multipart state.
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Feed one scanned QR text frame.
    pub fn receive(&mut self, frame: &str) -> Result<AccountProgress, AccountError> {
        if let Some(acc) = &self.done {
            return Ok(AccountProgress::Complete(acc.clone()));
        }
        let frame = frame.trim();
        if frame.is_empty() || frame.len() > MAX_FRAME_LEN {
            return Err(AccountError::Size);
        }
        let is_ur = frame
            .as_bytes()
            .get(..3)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"ur:"));
        if !is_ur {
            return Err(AccountError::Ur(UrError::Syntax));
        }
        let ur_type = frame[3..].split('/').next().unwrap_or("");
        if !is_account_ur_type(ur_type) {
            return Err(AccountError::UnsupportedUrType);
        }
        let d = self.decoder.get_or_insert_with(UrDecoder::new);
        // After an error the decoder either keeps its progress or, if nothing
        // was accepted or a complete series was corrupt, is empty again.
        d.receive(frame).map_err(AccountError::Ur)?;
        if let Some(ur) = d.result() {
            match decode_account_ur(ur) {
                Ok(acc) => {
                    self.done = Some(acc.clone());
                    return Ok(AccountProgress::Complete(acc));
                }
                Err(e) => {
                    self.decoder = None;
                    return Err(e);
                }
            }
        }
        let p = d.progress();
        Ok(AccountProgress::Incomplete {
            received: p.map_or(0, |(r, _)| r),
            expected: p.map(|(_, e)| e),
        })
    }
}

/// Convenience helper for a single-frame account UR.
pub fn decode_single_account(text: &str) -> Result<EnrolledAccount, AccountError> {
    let ur = ur::decode_single(text).map_err(AccountError::Ur)?;
    decode_account_ur(&ur)
}

/// Convenience helper for a single-frame `ur:crypto-hdkey` or `ur:hdkey`.
pub fn decode_single_hdkey(text: &str) -> Result<HdKey, AccountError> {
    let ur = ur::decode_single(text).map_err(AccountError::Ur)?;
    decode_hdkey_ur(&ur)
}

// ---------------------------------------------------------------- CBOR readers

fn next_map_key(r: &mut Reader<'_>, prev: &mut Option<u64>) -> Result<u64, AccountError> {
    let k = r.uint().map_err(AccountError::Cbor)?;
    if let Some(p) = *prev {
        // In dCBOR (RFC 8949 §4.2.1), canonical unsigned-integer map keys sort
        // strictly in numeric order because shorter canonical heads have smaller
        // initial bytes and equal-length big-endian integers sort numerically.
        if k <= p {
            return Err(AccountError::InvalidMapKey);
        }
    }
    *prev = Some(k);
    Ok(k)
}

fn read_nonzero_fp(r: &mut Reader<'_>) -> Result<[u8; 4], AccountError> {
    let v = r.uint32().map_err(AccountError::Cbor)?;
    if v == 0 {
        return Err(AccountError::MissingMasterFingerprint);
    }
    Ok(v.to_be_bytes())
}

fn read_coininfo(r: &mut Reader<'_>) -> Result<CoinNetwork, AccountError> {
    let t = r.tag().map_err(AccountError::Cbor)?;
    if t != TAG_COININFO_V1 && t != TAG_COININFO_V2 {
        return Err(AccountError::UnexpectedTag);
    }
    let count = r.map_head().map_err(AccountError::Cbor)?;
    if count > 2 {
        return Err(AccountError::InvalidMapKey);
    }
    let mut prev = None;
    let mut coin_type: Option<u32> = None;
    let mut network: Option<CoinNetwork> = None;
    for _ in 0..count {
        match next_map_key(r, &mut prev)? {
            1 => {
                let c = r.uint32().map_err(AccountError::Cbor)?;
                if c >= HARDENED {
                    return Err(AccountError::UnsupportedCoin);
                }
                coin_type = Some(c);
            }
            2 => {
                let n = r.uint().map_err(AccountError::Cbor)?;
                network = Some(match n {
                    0 => CoinNetwork::Mainnet,
                    1 => CoinNetwork::Testnet,
                    _ => return Err(AccountError::NetworkMismatch),
                });
            }
            _ => return Err(AccountError::InvalidMapKey),
        }
    }
    match (coin_type, network) {
        // BCR-2020-007 CDDL: `type` defaults to 0 (Bitcoin currency across all networks),
        // while `network` distinguishes `btc-mainnet = 0` from `btc-testnet = 1`.
        (None | Some(0), None | Some(CoinNetwork::Mainnet)) => Ok(CoinNetwork::Mainnet),
        (None | Some(0), Some(CoinNetwork::Testnet)) => Ok(CoinNetwork::Testnet),
        // Some exporters put SLIP-44 coin type 1 ("Testnet (all coins)") in `type`;
        // accept it for Testnet only and reject conflicting `network: 0`.
        (Some(1), None | Some(CoinNetwork::Testnet)) => Ok(CoinNetwork::Testnet),
        (Some(1), Some(CoinNetwork::Mainnet)) => Err(AccountError::NetworkMismatch),
        (Some(_), _) => Err(AccountError::UnsupportedCoin),
    }
}

fn read_keypath(r: &mut Reader<'_>) -> Result<KeyPath, AccountError> {
    let path = read_keypath_fields(r)?;
    // BCR-2020-007: if components is empty, source-fingerprint MUST be present,
    // except for an explicit depth-0 master public key (`{1: [], 3: 0}`).
    if path.components.is_empty() && path.source_fingerprint.is_none() && path.depth != Some(0) {
        return Err(AccountError::MissingMasterFingerprint);
    }
    Ok(path)
}

/// Reads an `hdkey` `children` template. An empty template names no address
/// branch, so it is refused as a path error rather than as a missing origin
/// fingerprint (the origin-only BCR-2020-007 rule does not apply here).
fn read_children(r: &mut Reader<'_>) -> Result<KeyPath, AccountError> {
    let path = read_keypath_fields(r)?;
    if path.components.is_empty() {
        return Err(AccountError::InvalidPath);
    }
    Ok(path)
}

fn read_keypath_fields(r: &mut Reader<'_>) -> Result<KeyPath, AccountError> {
    let t = r.tag().map_err(AccountError::Cbor)?;
    if t != TAG_KEYPATH_V1 && t != TAG_KEYPATH_V2 {
        return Err(AccountError::UnexpectedTag);
    }
    let count = r.map_head().map_err(AccountError::Cbor)?;
    if count == 0 || count > 3 {
        return Err(AccountError::InvalidMapKey);
    }
    let mut prev = None;
    let mut components: Option<Vec<PathStep>> = None;
    let mut source_fingerprint: Option<[u8; 4]> = None;
    let mut depth: Option<u8> = None;

    for _ in 0..count {
        match next_map_key(r, &mut prev)? {
            1 => {
                let item_len = r.array_head().map_err(AccountError::Cbor)?;
                let item_len =
                    usize::try_from(item_len).map_err(|_| AccountError::InvalidPath)?;
                // Each step consumes 1 array item (pair) or 2 items (index, range, wildcard).
                if item_len > MAX_PATH_DEPTH * 2 {
                    return Err(AccountError::InvalidPath);
                }
                let mut steps = Vec::new();
                let mut consumed = 0usize;
                while consumed < item_len {
                    if steps.len() >= MAX_PATH_DEPTH {
                        return Err(AccountError::InvalidPath);
                    }
                    match r.peek_major().map_err(AccountError::Cbor)? {
                        MAJOR_UNSIGNED => {
                            let idx = r.uint32().map_err(AccountError::Cbor)?;
                            if idx >= HARDENED || consumed + 1 >= item_len {
                                return Err(AccountError::InvalidPath);
                            }
                            let hardened = r.bool().map_err(AccountError::Cbor)?;
                            consumed += 2;
                            steps.push(PathStep::Index {
                                index: idx,
                                hardened,
                            });
                        }
                        MAJOR_ARRAY => {
                            let sub = r.array_head().map_err(AccountError::Cbor)?;
                            match sub {
                                0 => {
                                    if consumed + 1 >= item_len {
                                        return Err(AccountError::InvalidPath);
                                    }
                                    let hardened = r.bool().map_err(AccountError::Cbor)?;
                                    consumed += 2;
                                    steps.push(PathStep::Wildcard { hardened });
                                }
                                2 => {
                                    let low = r.uint32().map_err(AccountError::Cbor)?;
                                    let high = r.uint32().map_err(AccountError::Cbor)?;
                                    if low >= HARDENED
                                        || high >= HARDENED
                                        || low >= high
                                        || consumed + 1 >= item_len
                                    {
                                        return Err(AccountError::InvalidPath);
                                    }
                                    let hardened = r.bool().map_err(AccountError::Cbor)?;
                                    consumed += 2;
                                    steps.push(PathStep::Range {
                                        low,
                                        high,
                                        hardened,
                                    });
                                }
                                4 => {
                                    let ext_idx = r.uint32().map_err(AccountError::Cbor)?;
                                    let ext_hard = r.bool().map_err(AccountError::Cbor)?;
                                    let int_idx = r.uint32().map_err(AccountError::Cbor)?;
                                    let int_hard = r.bool().map_err(AccountError::Cbor)?;
                                    if ext_idx >= HARDENED || int_idx >= HARDENED {
                                        return Err(AccountError::InvalidPath);
                                    }
                                    consumed += 1;
                                    steps.push(PathStep::Pair {
                                        external: (ext_idx, ext_hard),
                                        internal: (int_idx, int_hard),
                                    });
                                }
                                _ => return Err(AccountError::InvalidPath),
                            }
                        }
                        _ => return Err(AccountError::InvalidPath),
                    }
                }
                components = Some(steps);
            }
            2 => {
                source_fingerprint = Some(read_nonzero_fp(r)?);
            }
            3 => {
                depth = Some(r.uint8().map_err(AccountError::Cbor)?);
            }
            _ => return Err(AccountError::InvalidMapKey),
        }
    }

    let components = components.ok_or(AccountError::MissingField)?;
    Ok(KeyPath {
        components,
        source_fingerprint,
        depth,
    })
}

fn read_hdkey_map(r: &mut Reader<'_>) -> Result<HdKey, AccountError> {
    let count = r.map_head().map_err(AccountError::Cbor)?;
    if count == 0 || count > 10 {
        return Err(AccountError::InvalidMapKey);
    }
    let mut prev = None;
    let mut is_master = false;
    let mut is_private = false;
    let mut key_data: Option<[u8; 33]> = None;
    let mut chain_code: Option<[u8; 32]> = None;
    let mut use_info: Option<CoinNetwork> = None;
    let mut origin: Option<KeyPath> = None;
    let mut children: Option<KeyPath> = None;
    let mut parent_fingerprint: Option<[u8; 4]> = None;

    for _ in 0..count {
        match next_map_key(r, &mut prev)? {
            1 => {
                is_master = r.bool().map_err(AccountError::Cbor)?;
            }
            2 => {
                is_private = r.bool().map_err(AccountError::Cbor)?;
            }
            3 => {
                let b = r.bytes().map_err(AccountError::Cbor)?;
                if b.len() != 33 {
                    return Err(AccountError::InvalidPublicKey);
                }
                let mut arr = [0u8; 33];
                arr.copy_from_slice(b);
                key_data = Some(arr);
            }
            4 => {
                let b = r.bytes().map_err(AccountError::Cbor)?;
                if b.len() != 32 {
                    return Err(AccountError::MissingChainCode);
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(b);
                chain_code = Some(arr);
            }
            5 => {
                use_info = Some(read_coininfo(r)?);
            }
            6 => {
                origin = Some(read_keypath(r)?);
            }
            7 => {
                children = Some(read_children(r)?);
            }
            8 => {
                let v = r.uint32().map_err(AccountError::Cbor)?;
                if v == 0 {
                    return Err(AccountError::MissingParentFingerprint);
                }
                parent_fingerprint = Some(v.to_be_bytes());
            }
            9 | 10 => {
                let s = r.text().map_err(AccountError::Cbor)?;
                if s.len() > 256 {
                    return Err(AccountError::Size);
                }
            }
            _ => return Err(AccountError::InvalidMapKey),
        }
    }

    if is_master || is_private {
        return Err(AccountError::PrivateKey);
    }
    let key_data = key_data.ok_or(AccountError::MissingField)?;
    if key_data[0] == 0x00 {
        return Err(AccountError::PrivateKey);
    }
    // A 0x02/0x03 prefix and an x on the curve. `from_sec1_bytes` alone also
    // takes 0x05, which is no BIP 32 key.
    if !matches!(key_data[0], 0x02 | 0x03) || k256::PublicKey::from_sec1_bytes(&key_data).is_err() {
        return Err(AccountError::InvalidPublicKey);
    }

    if let Some(orig) = &origin {
        let comp_len =
            u8::try_from(orig.components.len()).map_err(|_| AccountError::InvalidPath)?;
        if let Some(d) = orig.depth {
            if d < comp_len {
                return Err(AccountError::IncompleteOrigin);
            }
            if d == 0 && (parent_fingerprint.is_some() || orig.source_fingerprint.is_some()) {
                return Err(AccountError::IncompleteOrigin);
            }
        }
    }

    // Cross-check network against BIP44 coin_type step (`0'` mainnet vs `1'` testnet) when present,
    // and reject non-Bitcoin SLIP-44 coin types (`60'`, etc.) across all `HdKey` decoders.
    let path_coin_network = match &origin {
        Some(orig) => bip44_coin_network_from_path(orig)?,
        None => None,
    };
    let network = match (use_info, path_coin_network) {
        (Some(explicit_net), Some(path_net)) => {
            if explicit_net != path_net {
                return Err(AccountError::NetworkMismatch);
            }
            explicit_net
        }
        (Some(explicit_net), None) => explicit_net,
        (None, Some(path_net)) => path_net,
        (None, None) => CoinNetwork::Mainnet,
    };

    Ok(HdKey {
        key_data,
        chain_code,
        network,
        origin,
        children,
        parent_fingerprint,
    })
}

fn bip44_coin_network_from_path(origin: &KeyPath) -> Result<Option<CoinNetwork>, AccountError> {
    if origin.components.len() < 2 {
        return Ok(None);
    }
    let PathStep::Index {
        index: purpose,
        hardened: true,
    } = origin.components[0]
    else {
        return Ok(None);
    };
    if !matches!(purpose, 44 | 48 | 49 | 84 | 86) {
        return Ok(None);
    }
    let PathStep::Index {
        index: coin_type,
        hardened: true,
    } = origin.components[1]
    else {
        return Ok(None);
    };
    match coin_type {
        0 => Ok(Some(CoinNetwork::Mainnet)),
        1 => Ok(Some(CoinNetwork::Testnet)),
        _ => Err(AccountError::UnsupportedCoin),
    }
}

/// Skip a valid non-HD key expression (`crypto-eckey` or `crypto-address`) inside
/// a skipped BCR-2020-010 descriptor, still validating its CBOR framing.
fn consume_v1_key_exp(r: &mut Reader<'_>) -> Result<Option<HdKey>, AccountError> {
    let t = r.tag().map_err(AccountError::Cbor)?;
    match t {
        TAG_HDKEY_V1 | TAG_HDKEY_V2 => Ok(Some(read_hdkey_map(r)?)),
        TAG_ECKEY_V1 | TAG_ECKEY_V2 => {
            let count = r.map_head().map_err(AccountError::Cbor)?;
            if count == 0 || count > 3 {
                return Err(AccountError::InvalidMapKey);
            }
            let mut prev = None;
            let mut is_priv = false;
            let mut data: Option<&[u8]> = None;
            for _ in 0..count {
                match next_map_key(r, &mut prev)? {
                    1 => {
                        let _ = r.uint().map_err(AccountError::Cbor)?;
                    }
                    2 => {
                        is_priv = r.bool().map_err(AccountError::Cbor)?;
                    }
                    3 => {
                        data = Some(r.bytes().map_err(AccountError::Cbor)?);
                    }
                    _ => return Err(AccountError::InvalidMapKey),
                }
            }
            if is_priv {
                return Err(AccountError::PrivateKey);
            }
            let key = data.ok_or(AccountError::MissingField)?;
            if key.len() == 32 || (key.len() == 33 && key[0] == 0x00) {
                return Err(AccountError::PrivateKey);
            }
            let valid_pub = (key.len() == 33 && matches!(key[0], 0x02 | 0x03))
                || (key.len() == 65 && key[0] == 0x04);
            if !valid_pub {
                return Err(AccountError::InvalidPublicKey);
            }
            Ok(None)
        }
        TAG_ADDRESS_V1 | TAG_ADDRESS_V2 => {
            let count = r.map_head().map_err(AccountError::Cbor)?;
            if count == 0 || count > 3 {
                return Err(AccountError::InvalidMapKey);
            }
            let mut prev = None;
            for _ in 0..count {
                match next_map_key(r, &mut prev)? {
                    1 => {
                        let _ = read_coininfo(r)?;
                    }
                    2 => {
                        let _ = r.uint().map_err(AccountError::Cbor)?;
                    }
                    3 => {
                        let _ = r.bytes().map_err(AccountError::Cbor)?;
                    }
                    _ => return Err(AccountError::InvalidMapKey),
                }
            }
            Ok(None)
        }
        _ => Err(AccountError::UnexpectedTag),
    }
}

fn consume_v1_multikey(r: &mut Reader<'_>) -> Result<(), AccountError> {
    let count = r.map_head().map_err(AccountError::Cbor)?;
    if count != 2 {
        return Err(AccountError::InvalidMapKey);
    }
    let mut prev = None;
    for _ in 0..2 {
        match next_map_key(r, &mut prev)? {
            1 => {
                let _ = r.uint().map_err(AccountError::Cbor)?;
            }
            2 => {
                let klen = r.array_head().map_err(AccountError::Cbor)?;
                if klen == 0 || klen > MAX_MULTI_KEYS as u64 {
                    return Err(AccountError::UnsupportedDescriptor);
                }
                for _ in 0..klen {
                    let _ = consume_v1_key_exp(r)?;
                }
            }
            _ => return Err(AccountError::InvalidMapKey),
        }
    }
    Ok(())
}

/// Read one `crypto-output`, with or without its outer tag `308`. A UR of that
/// type leaves the tag out. BCR-2020-015 puts it around every output of a
/// `crypto-account`, but SeedSigner leaves it out there too. No script
/// expression starts with 308, so the two forms cannot be confused.
fn read_v1_output(r: &mut Reader<'_>) -> Result<Option<(AccountScript, HdKey)>, AccountError> {
    if r.peek_tag().map_err(AccountError::Cbor)? == TAG_OUTPUT_V1 {
        r.tag().map_err(AccountError::Cbor)?;
    }
    read_v1_output_expr(r)
}

/// Read one BCR-2020-010 `script_exp`, returning `Some((script, hdkey))` for
/// single-key HD descriptors (`pkh`, `wpkh`, `sh(wpkh)`, `tr`) and `None` for
/// valid non-single-key descriptors (such as `cosigner` / `multi` / `wsh`
/// entries bundled in a `crypto-account`).
fn read_v1_output_expr(
    r: &mut Reader<'_>,
) -> Result<Option<(AccountScript, HdKey)>, AccountError> {
    let outer = r.tag().map_err(AccountError::Cbor)?;
    match outer {
        TAG_PKH => Ok(consume_v1_key_exp(r)?.map(|k| (AccountScript::P2pkh, k))),
        TAG_WPKH => Ok(consume_v1_key_exp(r)?.map(|k| (AccountScript::P2wpkh, k))),
        TAG_TR => {
            // In BCR-2020-010 / BCR-2020-015, key-path Taproot is `409(303({...}))`.
            Ok(consume_v1_key_exp(r)?.map(|k| (AccountScript::P2tr, k)))
        }
        TAG_SH => {
            let inner = r.tag().map_err(AccountError::Cbor)?;
            match inner {
                TAG_WPKH => Ok(consume_v1_key_exp(r)?.map(|k| (AccountScript::P2shP2wpkh, k))),
                TAG_COSIGNER => {
                    let _ = consume_v1_key_exp(r)?;
                    Ok(None)
                }
                TAG_MULTI | TAG_SORTEDMULTI => {
                    consume_v1_multikey(r)?;
                    Ok(None)
                }
                TAG_WSH => {
                    let w = r.tag().map_err(AccountError::Cbor)?;
                    match w {
                        TAG_COSIGNER => {
                            let _ = consume_v1_key_exp(r)?;
                            Ok(None)
                        }
                        TAG_MULTI | TAG_SORTEDMULTI => {
                            consume_v1_multikey(r)?;
                            Ok(None)
                        }
                        _ => Err(AccountError::UnexpectedTag),
                    }
                }
                _ => Err(AccountError::UnexpectedTag),
            }
        }
        TAG_WSH => {
            let inner = r.tag().map_err(AccountError::Cbor)?;
            match inner {
                TAG_COSIGNER => {
                    let _ = consume_v1_key_exp(r)?;
                    Ok(None)
                }
                TAG_MULTI | TAG_SORTEDMULTI => {
                    consume_v1_multikey(r)?;
                    Ok(None)
                }
                _ => Err(AccountError::UnexpectedTag),
            }
        }
        TAG_PK | TAG_COMBO | TAG_COSIGNER => {
            let _ = consume_v1_key_exp(r)?;
            Ok(None)
        }
        TAG_MULTI | TAG_SORTEDMULTI => {
            consume_v1_multikey(r)?;
            Ok(None)
        }
        TAG_RAW => {
            let _ = r.bytes().map_err(AccountError::Cbor)?;
            Ok(None)
        }
        TAG_ADDRESS_V1 | TAG_ADDRESS_V2 => {
            // Re-consume address map body.
            let count = r.map_head().map_err(AccountError::Cbor)?;
            if count == 0 || count > 3 {
                return Err(AccountError::InvalidMapKey);
            }
            let mut prev = None;
            for _ in 0..count {
                match next_map_key(r, &mut prev)? {
                    1 => {
                        let _ = read_coininfo(r)?;
                    }
                    2 => {
                        let _ = r.uint().map_err(AccountError::Cbor)?;
                    }
                    3 => {
                        let _ = r.bytes().map_err(AccountError::Cbor)?;
                    }
                    _ => return Err(AccountError::InvalidMapKey),
                }
            }
            Ok(None)
        }
        _ => Err(AccountError::UnexpectedTag),
    }
}

/// Read one BCR-2023-010 v2 `output-descriptor` (`#6.40308({...})` or untagged top-level map).
fn read_v2_output_descriptor(
    r: &mut Reader<'_>,
    allow_untagged: bool,
) -> Result<Option<(AccountScript, HdKey)>, AccountError> {
    if r.peek_major().map_err(AccountError::Cbor)? == MAJOR_TAG {
        let t = r.tag().map_err(AccountError::Cbor)?;
        if t != TAG_OUTPUT_V2 {
            return Err(AccountError::UnexpectedTag);
        }
    } else if !allow_untagged {
        return Err(AccountError::UnexpectedTag);
    }

    let count = r.map_head().map_err(AccountError::Cbor)?;
    if count == 0 || count > 4 {
        return Err(AccountError::InvalidMapKey);
    }
    let mut prev = None;
    let mut source: Option<&str> = None;
    let mut keys: Vec<Option<HdKey>> = Vec::new();
    let mut has_keys = false;

    for _ in 0..count {
        match next_map_key(r, &mut prev)? {
            1 => {
                let s = r.text().map_err(AccountError::Cbor)?;
                if s.is_empty() || s.len() > 512 {
                    return Err(AccountError::Size);
                }
                source = Some(s);
            }
            2 => {
                has_keys = true;
                let klen = r.array_head().map_err(AccountError::Cbor)?;
                if klen == 0 || klen > MAX_MULTI_KEYS as u64 {
                    return Err(AccountError::UnsupportedDescriptor);
                }
                for _ in 0..klen {
                    keys.push(consume_v1_key_exp(r)?);
                }
            }
            3 | 4 => {
                let s = r.text().map_err(AccountError::Cbor)?;
                if s.len() > 256 {
                    return Err(AccountError::Size);
                }
            }
            _ => return Err(AccountError::InvalidMapKey),
        }
    }

    let source = source.ok_or(AccountError::MissingField)?;
    let body = if let Some((b, csum)) = source.split_once('#') {
        if csum.contains('#') || csum.len() != 8 {
            return Err(AccountError::UnsupportedDescriptor);
        }
        let expected =
            bip380_descriptor_checksum(b).ok_or(AccountError::UnsupportedDescriptor)?;
        if csum.as_bytes() != expected {
            return Err(AccountError::UnsupportedDescriptor);
        }
        b
    } else {
        source
    };

    let classify_single = |b: &str| -> Option<(AccountScript, bool)> {
        match b {
            "wpkh(@0)" => Some((AccountScript::P2wpkh, false)),
            "wpkh(@0/<0;1>/*)" => Some((AccountScript::P2wpkh, true)),
            "tr(@0)" => Some((AccountScript::P2tr, false)),
            "tr(@0/<0;1>/*)" => Some((AccountScript::P2tr, true)),
            "sh(wpkh(@0))" => Some((AccountScript::P2shP2wpkh, false)),
            "sh(wpkh(@0/<0;1>/*))" => Some((AccountScript::P2shP2wpkh, true)),
            "pkh(@0)" => Some((AccountScript::P2pkh, false)),
            "pkh(@0/<0;1>/*)" => Some((AccountScript::P2pkh, true)),
            _ => None,
        }
    };

    if let Some((script, template_has_children)) = classify_single(body) {
        if !has_keys || keys.len() != 1 {
            return Err(AccountError::UnsupportedDescriptor);
        }
        let hdkey = keys
            .into_iter()
            .next()
            .flatten()
            .ok_or(AccountError::UnsupportedDescriptor)?;
        if template_has_children
            && hdkey
                .children
                .as_ref()
                .is_some_and(|c| !c.components.is_empty())
        {
            return Err(AccountError::InvalidPath);
        }
        Ok(Some((script, hdkey)))
    } else if body.starts_with("sh(cosigner(")
        || body.starts_with("sh(wsh(cosigner(")
        || body.starts_with("wsh(cosigner(")
        || body.starts_with("wsh(multi(")
        || body.starts_with("wsh(sortedmulti(")
        || body.starts_with("sh(multi(")
        || body.starts_with("sh(sortedmulti(")
        || body.starts_with("sh(wsh(multi(")
        || body.starts_with("sh(wsh(sortedmulti(")
        || body.starts_with("pk(")
        || body.starts_with("combo(")
    {
        if !has_keys || keys.is_empty() || !is_well_formed_skipped_v2_expr(body) {
            return Err(AccountError::UnsupportedDescriptor);
        }
        Ok(None)
    } else {
        Err(AccountError::UnsupportedDescriptor)
    }
}

fn bip380_input_pos(b: u8) -> Option<u64> {
    const INPUT_CHARSET: &[u8; 95] =
        b"0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
    INPUT_CHARSET
        .iter()
        .position(|&c| c == b)
        .map(|i| i as u64)
}

fn bip380_polymod(mut c: u64, val: u64) -> u64 {
    let c0 = c >> 35;
    c = ((c & 0x07_ffff_ffff) << 5) ^ val;
    if c0 & 1 != 0 {
        c ^= 0xf5_dee5_1989;
    }
    if c0 & 2 != 0 {
        c ^= 0xa9_fdca_3312;
    }
    if c0 & 4 != 0 {
        c ^= 0x1b_ab10_e32d;
    }
    if c0 & 8 != 0 {
        c ^= 0x37_06b1_677a;
    }
    if c0 & 16 != 0 {
        c ^= 0x64_4d62_6ffd;
    }
    c
}

/// The 8-character BIP 380 checksum of a descriptor body (without `#`), or
/// `None` when the body has a character outside the BIP 380 input set.
pub fn bip380_descriptor_checksum(desc: &str) -> Option<[u8; 8]> {
    const CHECKSUM_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    let mut c: u64 = 1;
    let mut cls: u64 = 0;
    let mut clscount: u32 = 0;
    for b in desc.bytes() {
        let pos = bip380_input_pos(b)?;
        c = bip380_polymod(c, pos & 31);
        cls = cls * 3 + (pos >> 5);
        clscount += 1;
        if clscount == 3 {
            c = bip380_polymod(c, cls);
            cls = 0;
            clscount = 0;
        }
    }
    if clscount > 0 {
        c = bip380_polymod(c, cls);
    }
    for _ in 0..8 {
        c = bip380_polymod(c, 0);
    }
    c ^= 1;
    let mut out = [0u8; 8];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = CHECKSUM_CHARSET[((c >> (5 * (7 - i))) & 31) as usize];
    }
    Some(out)
}

fn is_well_formed_skipped_v2_expr(body: &str) -> bool {
    if !body.ends_with(')') || !body.contains("@0") {
        return false;
    }
    let mut depth: i32 = 0;
    for b in body.bytes() {
        if bip380_input_pos(b).is_none() || b == b'#' {
            return false;
        }
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    depth == 0
}

fn decode_crypto_account_cbor(data: &[u8], v2: bool) -> Result<EnrolledAccount, AccountError> {
    let mut r = Reader::new(data);
    if r.peek_major().map_err(AccountError::Cbor)? == MAJOR_TAG {
        let t = r.tag().map_err(AccountError::Cbor)?;
        let expected = if v2 { TAG_ACCOUNT_V2 } else { TAG_ACCOUNT_V1 };
        if t != expected {
            return Err(AccountError::UnexpectedTag);
        }
    }
    if r.peek_major().map_err(AccountError::Cbor)? != MAJOR_MAP {
        return Err(AccountError::Cbor(CborError::UnexpectedType));
    }
    let count = r.map_head().map_err(AccountError::Cbor)?;
    if count != 2 {
        return Err(AccountError::InvalidMapKey);
    }
    let mut prev = None;
    let mut top_fp: Option<[u8; 4]> = None;
    let mut descriptors: Vec<EnrolledDescriptor> = Vec::new();

    for _ in 0..2 {
        match next_map_key(&mut r, &mut prev)? {
            1 => {
                top_fp = Some(read_nonzero_fp(&mut r)?);
            }
            2 => {
                let dlen = r.array_head().map_err(AccountError::Cbor)?;
                if dlen == 0 || dlen > MAX_DESCRIPTORS as u64 {
                    return Err(AccountError::UnsupportedDescriptor);
                }
                let master_fp = top_fp.ok_or(AccountError::MissingMasterFingerprint)?;
                for _ in 0..dlen {
                    let parsed = if v2 {
                        read_v2_output_descriptor(&mut r, false)?
                    } else {
                        read_v1_output(&mut r)?
                    };
                    if let Some((script, hdkey)) = parsed {
                        let desc = build_enrolled_descriptor(script, &hdkey, Some(master_fp))?;
                        if let Some(first) = descriptors.first() {
                            if desc.network != first.network {
                                return Err(AccountError::NetworkMismatch);
                            }
                        }
                        if descriptors.iter().any(|d| d.script == desc.script) {
                            return Err(AccountError::UnsupportedDescriptor);
                        }
                        descriptors.push(desc);
                    }
                }
            }
            _ => return Err(AccountError::InvalidMapKey),
        }
    }
    r.finish().map_err(AccountError::Cbor)?;

    let master_fingerprint = top_fp.ok_or(AccountError::MissingMasterFingerprint)?;
    if descriptors.is_empty() {
        return Err(AccountError::UnsupportedDescriptor);
    }
    Ok(EnrolledAccount {
        master_fingerprint,
        descriptors,
    })
}

/// The script type of a bare BIP 380 key expression, `[fingerprint/84'/…]xpub…`,
/// from the BIP 44, 49, 84 or 86 purpose in its key origin, as for a
/// `crypto-hdkey`. SeedSigner and Krux show an account this way, with no
/// `wpkh(…)` or `tr(…)` around it. A SLIP 132 prefix (`zpub`, `ypub`, …) names
/// a script type too, and must agree. `None` for any other text or purpose.
pub fn bare_key_script(expr: &str) -> Option<AccountScript> {
    let (origin, key) = expr.strip_prefix('[')?.split_once(']')?;
    let purpose = origin.split('/').nth(1)?;
    let script = match purpose
        .strip_suffix('\'')
        .or_else(|| purpose.strip_suffix('h'))?
    {
        "84" => AccountScript::P2wpkh,
        "86" => AccountScript::P2tr,
        "49" => AccountScript::P2shP2wpkh,
        "44" => AccountScript::P2pkh,
        _ => return None,
    };
    let agrees = match key.get(..4)? {
        "xpub" | "tpub" => true,
        "zpub" | "vpub" => script == AccountScript::P2wpkh,
        "ypub" | "upub" => script == AccountScript::P2shP2wpkh,
        _ => false,
    };
    agrees.then_some(script)
}

fn infer_script_from_origin(hdkey: &HdKey) -> Result<AccountScript, AccountError> {
    let origin = hdkey.origin.as_ref().ok_or(AccountError::IncompleteOrigin)?;
    let Some(PathStep::Index {
        index: purpose,
        hardened: true,
    }) = origin.components.first().copied()
    else {
        return Err(AccountError::InvalidPath);
    };
    match purpose {
        84 => Ok(AccountScript::P2wpkh),
        86 => Ok(AccountScript::P2tr),
        49 => Ok(AccountScript::P2shP2wpkh),
        44 => Ok(AccountScript::P2pkh),
        _ => Err(AccountError::UnsupportedDescriptor),
    }
}

fn build_enrolled_descriptor(
    script: AccountScript,
    hdkey: &HdKey,
    top_master_fp: Option<[u8; 4]>,
) -> Result<EnrolledDescriptor, AccountError> {
    let origin = hdkey.origin.as_ref().ok_or(AccountError::IncompleteOrigin)?;
    if origin.components.is_empty() {
        return Err(AccountError::IncompleteOrigin);
    }
    let comp_len = u8::try_from(origin.components.len()).map_err(|_| AccountError::InvalidPath)?;
    if let Some(d) = origin.depth {
        if d != comp_len {
            return Err(AccountError::IncompleteOrigin);
        }
    }

    // Resolve and cross-check master fingerprint (`L-261216-b35j`).
    let master_fingerprint = match (top_master_fp, origin.source_fingerprint) {
        (Some(top), Some(inner)) => {
            if top != inner {
                return Err(AccountError::FingerprintMismatch);
            }
            top
        }
        (Some(top), None) => top,
        (None, Some(inner)) => inner,
        (None, None) => return Err(AccountError::MissingMasterFingerprint),
    };

    // Account-level key paths in §4.1 must be canonical 3-step hardened paths
    // `m/purpose'/coin'/account'` (never unhardened leaves or arbitrary depths).
    let mut account_path = Vec::with_capacity(origin.components.len());
    for step in &origin.components {
        match *step {
            PathStep::Index {
                index,
                hardened: true,
            } if index < HARDENED => {
                account_path.push(index | HARDENED);
            }
            _ => return Err(AccountError::InvalidPath),
        }
    }
    if account_path.len() != 3 {
        return Err(AccountError::InvalidPath);
    }

    let first_purpose = account_path[0] & !HARDENED;
    if first_purpose != script.purpose() {
        return Err(AccountError::UnsupportedDescriptor);
    }
    let coin_step = account_path[1] & !HARDENED;
    let coin_net = match coin_step {
        0 => CoinNetwork::Mainnet,
        1 => CoinNetwork::Testnet,
        _ => return Err(AccountError::UnsupportedCoin),
    };
    if coin_net != hdkey.network {
        return Err(AccountError::NetworkMismatch);
    }

    // `aegis-check` derives both the external (`0/*`) and internal (`1/*`) branch
    // of every enrolled account, and `EnrolledDescriptor` keeps no template. So when
    // `children` is present, accept only a template naming exactly those two branches
    // (`<0;1>/*` or `[0,1]/*`). A single-branch export such as `0/*` is refused:
    // enrolling it would make `1/*` outputs count as owner change although the
    // export never named that branch. Empty `children` is refused when decoded.
    if let Some(children) = &hdkey.children {
        let valid_children = matches!(
            children.components.as_slice(),
            [
                PathStep::Range {
                    low: 0,
                    high: 1,
                    hardened: false,
                },
                PathStep::Wildcard { hardened: false },
            ] | [
                PathStep::Pair {
                    external: (0, false),
                    internal: (1, false),
                },
                PathStep::Wildcard { hardened: false },
            ]
        );
        if !valid_children {
            return Err(AccountError::InvalidPath);
        }
        // The template starts at this key. BCR-2020-007 can also be read as
        // the master key's fingerprint and the depth counted from it. We take
        // only this reading, so that no other key's addresses get through; no
        // recorded export writes either field.
        let own = &hash160(&hdkey.key_data)[..4];
        if children.source_fingerprint.is_some_and(|fp| fp != own) {
            return Err(AccountError::FingerprintMismatch);
        }
        if children
            .depth
            .is_some_and(|d| usize::from(d) != children.components.len())
        {
            return Err(AccountError::InvalidPath);
        }
    }

    // Ensure `to_xpub` works even when `origin.source_fingerprint` was omitted on a
    // 1-step key inside `crypto-account` by supplying the resolved `master_fingerprint`.
    let mut key_for_xpub = hdkey.clone();
    if let Some(orig) = &mut key_for_xpub.origin {
        if orig.source_fingerprint.is_none() {
            orig.source_fingerprint = Some(master_fingerprint);
        }
    }
    let xpub = key_for_xpub.to_xpub()?;

    Ok(EnrolledDescriptor {
        script,
        network: hdkey.network,
        master_fingerprint,
        account_path,
        xpub,
    })
}

fn hex_lower(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(D[(b >> 4) as usize] as char);
        s.push(D[(b & 0x0F) as usize] as char);
    }
    s
}

/// Encode `payload` with a 4-byte double-SHA-256 Base58Check checksum.
pub fn base58check_encode(payload: &[u8]) -> String {
    let h1 = Sha256::digest(payload);
    let h2 = Sha256::digest(h1);
    let mut full = Vec::with_capacity(payload.len().saturating_add(4));
    full.extend_from_slice(payload);
    full.extend_from_slice(&h2[..4]);

    let leading_zeros = full.iter().take_while(|&&b| b == 0).count();
    let mut digits: Vec<u8> =
        Vec::with_capacity(full.len().saturating_mul(138) / 100 + 1);
    for &byte in &full[leading_zeros..] {
        let mut carry = byte as u32;
        for d in &mut digits {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }

    let mut out = String::with_capacity(leading_zeros + digits.len());
    for _ in 0..leading_zeros {
        out.push('1');
    }
    for &d in digits.iter().rev() {
        out.push(BASE58_ALPHABET[d as usize] as char);
    }
    out
}

#[cfg(test)]
mod bip380_tests {
    use super::bip380_descriptor_checksum;

    // Cases from the "Test Vectors" section of BIP 380
    // (https://github.com/bitcoin/bips/blob/master/bip-0380.mediawiki).
    #[test]
    fn bip380_published_checksum_vectors() {
        // Published valid checksum: raw(deadbeef)#89f8spxm
        assert_eq!(bip380_descriptor_checksum("raw(deadbeef)"), Some(*b"89f8spxm"));
        // Published "error in payload" case: raw(deedbeef)#89f8spxm must not verify.
        assert_ne!(bip380_descriptor_checksum("raw(deedbeef)"), Some(*b"89f8spxm"));
        // Published "invalid characters in payload" case: raw(Ü)
        assert_eq!(bip380_descriptor_checksum("raw(\u{dc})"), None);
    }

    // The published vectors use no `#`, `"` or `\`, whose INPUT_CHARSET positions
    // (91, 92, 93) were once mis-ordered here. Expected values come from an
    // independent Python implementation written from BIP 380's specification text,
    // which reproduces the published raw(deadbeef)#89f8spxm.
    #[test]
    fn bip380_checksum_charset_tail_order() {
        assert_eq!(bip380_descriptor_checksum("pk(@0\\)"), Some(*b"58pj26gp"));
        assert_eq!(bip380_descriptor_checksum("raw(a\"b)"), Some(*b"wswmaz8v"));
        assert_eq!(bip380_descriptor_checksum("raw(#)"), Some(*b"jpkdfz7q"));
    }
}
