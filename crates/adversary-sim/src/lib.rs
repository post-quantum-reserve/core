//! Executable adversary simulation harnesses (`A1`, `A2`, `A3`) for [`ARCHITECTURE.md`](../../ARCHITECTURE.md).
//!
//! **Non-consensus prototype / measurement crate:** This crate produces deterministic,
//! reproducible quantitative evidence for `ARCHITECTURE.md` §2 and §5. It is NOT consensus code.

#![forbid(unsafe_code)]

pub mod a1_rental;
pub mod a2_partition;
pub mod a3_starlink;
pub mod report;
