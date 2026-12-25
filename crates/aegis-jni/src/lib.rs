//! JNI bridge from the Aegis Android debug app (`aegis/android/`) to the
//! checker (`aegis-check`), the QR transport (`aegis-qr`) and a Trezor on USB
//! (`aegis-trezor`).
//!
//! * [`app`] is the Rust layer the app drives: enrollment, check, confirm,
//!   timed hold, release, cancel, the signer's return, the payee book and the
//!   rules. It has no JNI types, so the host tests exercise it directly.
//! * [`codec`] encodes the persisted config and ledger and the chain input.
//! * [`sync`] runs one Electrum sync (`aegis-chain`) over the platform's
//!   connection and returns the chain input the checker reads.
//! * [`trezor`] runs one session with a Trezor on USB (`aegis-trezor`); the app
//!   moves the packets.
//! * [`describe`] turns findings into the text the screens show.
//! * [`java_time`] is the only way a time enters from Java.
//! * [`ffi`] is the hand-written JNI surface of `org.continuon.aegis.Native`.
//!
//! The checker decides; this crate only moves bytes and state between the app
//! and the checker, and never shows a QR the checker's state did not allow.

pub mod app;
pub mod codec;
pub mod describe;
pub mod ffi;
pub mod java_time;
pub mod sync;
pub mod trezor;
