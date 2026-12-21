//! Error types for the Aegis command-line checker.

use core::fmt;

/// Errors returned while parsing CLI flags, loading JSON context, or reading
/// input payloads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CliError {
    /// Invalid command-line arguments or unknown subcommand.
    Usage(String),
    /// File or standard-stream I/O error.
    Io(String),
    /// Malformed JSON or invalid context schema value.
    Config(String),
    /// Input payload (QR frames, Base64, or hex) could not be reassembled.
    /// Mapped to `HOLD` (`EXIT_HOLD`) by `check` per `phone-verifier.md` §5.6.
    UnreadableInput(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Usage(msg) => write!(f, "usage error: {msg}"),
            CliError::Io(msg) => write!(f, "i/o error: {msg}"),
            CliError::Config(msg) => write!(f, "config error: {msg}"),
            CliError::UnreadableInput(msg) => write!(f, "unreadable input: {msg}"),
        }
    }
}
