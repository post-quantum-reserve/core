//! Host side of the FPGA design in `rtl/`: jobs to the card, hits back, and the CPU check of every
//! hit. The messages are described in `rtl/pow_uart.v` and in `README.md`.
//!
//! Nothing here decides consensus. The card is never trusted: [`Job::hash_at`] is computed with the
//! CPU reference of `hardware/gpu`.
#![forbid(unsafe_code)]

mod link;
mod run;
#[cfg(unix)]
mod serial;

pub use link::{Hit, Job, Link, Port, JOB_BYTES, QUIET};
pub use run::{bench, check, mine, BenchReport};
#[cfg(unix)]
pub use serial::Serial;

/// Errors from the serial port, or a wrong answer from the card or the node.
pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
