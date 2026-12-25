//! The limits of the interface (`docs/node-rpc.md` §2, item T9 of the testnet work list). The
//! tests check each at its value and one past it.

use std::time::Duration;

/// Bytes of a request's body: a full block as hexadecimal text, and the call around it.
pub const MAX_REQUEST_BYTES: usize = 2 * core_types::weight::W_MAX as usize + 4096;

/// Bytes of a request's first line and headers together.
pub const MAX_HEAD_BYTES: usize = 8192;

/// Calls in one batch.
pub const MAX_BATCH_CALLS: usize = 16;

/// Bytes of a response's body: two full blocks fit. A result that does not fit any more is
/// replaced by an error.
pub const MAX_RESPONSE_BYTES: usize = 2 * MAX_REQUEST_BYTES;

/// Connections that are served at the same time. Each has one request, so this is the limit on
/// concurrent requests too.
pub const MAX_CONNECTIONS: usize = 8;

/// Characters of a call's `id`.
pub const MAX_ID_CHARS: usize = 64;

/// Time to receive a whole request, and again to send the whole response.
pub const TRANSFER_TIMEOUT: Duration = Duration::from_secs(30);
