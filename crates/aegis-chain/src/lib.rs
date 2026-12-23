//! Chain source for the Aegis phone verifier (`aegis/phone-verifier.md` §5.5).
//!
//! The phone needs chain state the computer cannot forge: the used address
//! indices that anchor the gap limit and change window (§5.3), the tip height
//! and median time past for the locktime and timed-hold rules, funding
//! outputs as full previous transactions, confirmations, and the age of all
//! of it. This crate gets them from an Electrum server the owner names and
//! trusts none of its answers:
//!
//! * [`chain`]: headers are anchored at a pinned [`chain::Checkpoint`] and
//!   every header above it must pass Bitcoin Core's header rules
//!   ([`header`]: proof of work, the required difficulty including retargets,
//!   median time past, BIP 94 on testnet4, at most two hours ahead). A reorg is
//!   adopted only if the new branch has more work.
//! * [`wallet`]: every transaction is checked against its txid, every
//!   confirmed one against its block's Merkle root ([`merkle`]). Only an
//!   address paid by a confirmed transaction moves the derivation bound, so a
//!   server cannot stretch the window with invented payments.
//! * [`wallet::Snapshot`] records when the last complete sync finished and
//!   converts to the checker's [`aegis_check::rules::ChainState`]. A failed
//!   sync keeps the old snapshot, whose age makes the checker HOLD after one
//!   hour (locks) or 24 hours (everything else).
//! * [`exposure`] computes read-only coin totals behind exposed vs. unexposed
//!   keys and warns when a planned payment leaves coins behind on an address
//!   it spends from (§4.6).
//! * [`payment`] builds the unsigned PSBT of a payment created on the phone:
//!   coin selection, fee and change (§3.5). The checker judges it like any
//!   other PSBT.
//!
//! What a single server can still do: omit transactions (inclusion proofs show
//! a transaction is real, not that the list is complete) and withhold new
//! blocks within the tip-age limit. Omission can make a coin unknown (the
//! checker HOLDs), make a used address look unused, or understate exposed
//! coins. The phone's reservations cover change and self addresses of its own
//! approvals while they are kept; older or outside reuse of an address is
//! caught only with the owner's own server or by comparing servers. See the
//! crate README.
//!
//! The crate is `no_std` with `alloc`; the `std` feature adds a TCP transport.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

pub mod chain;
pub mod electrum;
pub mod exposure;
pub mod header;
pub mod merkle;
pub mod payment;
pub mod source;
#[cfg(feature = "std")]
pub mod tcp;
pub mod u256;
pub mod wallet;

pub use chain::{Checkpoint, HeaderChain};
pub use electrum::{Electrum, Transport};
pub use header::{Header, Network};
pub use source::{Error, Invalid, Source};
pub use wallet::{ChainSource, Config, Snapshot};

/// A block hash or txid in internal byte order (displayed reversed).
pub type Hash = [u8; 32];

pub fn to_hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let v = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    s.as_bytes()
        .chunks(2)
        .map(|p| Some(v(p[0])? << 4 | v(p[1])?))
        .collect()
}

/// A hash from display (reversed) hex.
pub fn hash_from_display_hex(s: &str) -> Option<Hash> {
    let mut b: Hash = from_hex(s)?.try_into().ok()?;
    b.reverse();
    Some(b)
}

pub fn hash_to_display_hex(h: &Hash) -> String {
    let mut b = *h;
    b.reverse();
    to_hex(&b)
}
