//! Reference checker for the Aegis phone verifier (`aegis/phone-verifier.md` §5).
//!
//! * [`rules`] is a line-by-line port of `Aegis.Checker.check` from
//!   `lean/aegis-checker/AegisChecker/RulesSpec.lean`. It reads a decoded PSBT and
//!   the owner's context and returns MATCH, WAIT, HOLD or REJECT with its findings.
//! * [`psbt`] is the byte-level reader: PSBT v0 (BIP 174) and v2 (BIP 370) into
//!   the decoded form [`rules`] reads, with the txids it hashed itself.
//! * [`intake`] drops the enrolled account's own `GLOBAL_XPUB` from a wallet's
//!   PSBT before it is read (§5.1#7).
//! * [`tx`] parses and serializes transactions and computes txids.
//! * [`signed`] checks what the signer returns against the approved
//!   transaction (§5.4), with the signature hashes of [`sighash`].
//! * [`bip32`] derives the owner's BIP84 (P2WPKH) and BIP86 (P2TR key-path)
//!   scripts from the enrolled account xpub, the table the rules call
//!   `Account.keys`.
//! * [`relay`] writes the canonical PSBT v0 the phone shows the signer in
//!   Relay mode (§3.1).
//! * [`summary`] is the summary screen (§6) as data.
//! * [`address`] encodes and decodes Bech32 and Bech32m addresses, and encodes
//!   Base58Check ones (decoding them is not built yet).
//! * [`backup`] compares a restored spare signer's account with the enrolled
//!   one and writes the recovery card (§4.5).
//! * [`time`] combines the phone clock and the synced tip's median time past
//!   in the only two ways the rules and the state may: the earlier clock for
//!   deadlines, the later (checked) clock for dating records.
//! * [`timer`] counts waits by the time since the phone started, which nobody
//!   can set (§3.1).
//! * [`state`] keeps the payee book, the rules with their pending loosenings,
//!   the approvals counted in the rolling caps, the change and self
//!   reservations and the timed hold, behind a storage trait that is written
//!   before anything is released (§4.2, §4.3, §5.2, §5.3, §5.6).
//!
//! The crate is `no_std` with `alloc`, so the same code can run in a phone app,
//! a command-line tool or a small dedicated device. It forbids `unsafe`.
#![no_std]
#![forbid(unsafe_code)]
// This crate reads bytes an attacker may have written, so nothing outside its tests may
// panic on them: read a slice with `get`, a slice pattern or a fixed-size array.
#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::string_slice,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::float_arithmetic
    )
)]

extern crate alloc;

pub mod address;
pub mod backup;
pub mod bip32;
pub mod intake;
pub mod psbt;
pub mod receive;
pub mod relay;
pub mod rules;
pub mod sighash;
pub mod signed;
pub mod state;
pub mod summary;
pub mod time;
pub mod timer;
pub mod tx;

pub use psbt::{check_bytes, decode, DecodeResult};
pub use rules::{check, findings, Context, Decision, Finding, Psbt};
pub use signed::{check_signed, Approved, SignedCheck, SignedFinding};
