//! QR transport for the Aegis phone verifier (`aegis/phone-verifier.md` §3.1).
//!
//! In Relay mode the phone scans the wallet's unsigned PSBT as an animated QR,
//! and later shows its own rebuilt PSBT to the signer and scans the signer's
//! signed result. This crate turns QR frame text into bytes and bytes into QR
//! frame text. It does not judge what the bytes mean: every payload it returns
//! still goes through the checker (`aegis-check`), which is where trust is
//! decided. A transport bug here can make a scan fail or return garbage that
//! the checker refuses; it cannot turn a bad payment into MATCH.
//!
//! Formats (spec open question 3, default chosen in the v1 build map):
//!
//! * [`ur`]: Blockchain Commons Uniform Resources, BCR-2020-005, with
//!   [`bytewords`] (BCR-2020-012) and multipart fountain codes
//!   ([`fountain`], BCR-2024-001). Types `crypto-psbt` and `psbt` carry a
//!   PSBT. Used by Sparrow, Keystone, Jade, SeedSigner, Passport, Nunchuk.
//! * [`bbqr`]: Coinkite's BBQr, hex, Base32 and zlib-compressed Base32. Used
//!   by Coldcard Q.
//! * Bare hex or Base64 text, which some signers show for a single-frame
//!   signed transaction or PSBT.
//!
//! [`Scanner`] accepts frames in any of these formats and reports progress.
//!
//! The crate is `no_std` with `alloc` and forbids `unsafe`, like `aegis-check`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod account;
pub mod bbqr;
pub mod bip21;
pub mod bytewords;
pub mod cbor;
pub mod crc32;
pub mod descriptor;
pub mod fountain;
mod scanner;
pub mod text;
pub mod ur;
pub mod xoshiro;

pub use scanner::{Payload, Progress, ScanError, Scanner};

/// Largest decoded message this crate will assemble, in bytes.
///
/// A phone verifier only needs PSBTs and transactions. 4 MiB is far above any
/// standard-size PSBT (a 100,000 vbyte transaction with full previous
/// transactions stays well under it) and bounds memory against a hostile QR.
pub const MAX_MESSAGE_LEN: usize = 4 * 1024 * 1024;

/// Longest frame text accepted: a hex- or bytewords-encoded maximum message
/// plus room for framing. The largest framing is a one-fragment multipart
/// UR: `ur:crypto-psbt/4294967295-1/` (28 characters) plus 26 bytes of part
/// CBOR and bytewords CRC, doubled, which is 80; 128 leaves slack.
pub(crate) const MAX_FRAME_LEN: usize = 2 * MAX_MESSAGE_LEN + 128;
