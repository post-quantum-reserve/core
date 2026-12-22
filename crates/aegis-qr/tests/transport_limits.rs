//! Boundary tests (`n - 1`, `n`, `n + 1`) for the QR transport decoders,
//! fountain memory budgets, and PRNG floating-point conversions in `aegis-qr`.
//!
//! Sources of expected values (none derived from the crate's own output):
//! - `BCR-2020-005` (Uniform Resources) and `BCR-2020-006` (`crypto-psbt`,
//!   encoding a PSBT as a single RFC 8949 deterministic CBOR byte string)
//! - `BCR-2024-001` (Multipart UR fountain codes referenced by `BCR-2020-005`:
//!   §4 SHA-256-seeded `Xoshiro256**` degree/fragment selection and §5.2
//!   `find_nominal_fragment_length`)
//! - Coinkite `BBQr` specification (`B$<enc><type><total><index><data>`, `H`
//!   uppercase hex, `2` unpadded RFC 4648 Base32, `Z` raw RFC 1951 deflate
//!   with `wbits = -10` + unpadded Base32)
//! - Blackman & Vigna's published `xoshiro256**` 1.0 reference (`rotl(s1 * 5,
//!   7) * 9`, state step, and IEEE-754 binary64 conversion)
//! - Crate-specific resource bounds documented in `aegis-qr` (`README.md`,
//!   `lib.rs`, `bbqr.rs`, `fountain.rs`), where the decoder is intentionally
//!   stricter than the unbounded wire specifications:
//!   - `MAX_MESSAGE_LEN = 4 * 1024 * 1024 = 4,194,304` bytes
//!   - `MAX_FRAME_LEN = 2 * MAX_MESSAGE_LEN + 128 = 8,388,736` trimmed chars
//!   - BBQr `Z` raw-deflate stream cap `MAX_MESSAGE_LEN + 5 *
//!     ceil(MAX_MESSAGE_LEN / 1024) + 16 = 4,214,800` bytes (`6,743,680`
//!     Base32 characters)
//!   - `MAX_SEQ_LEN = 2,048` fragments
//!   - `MAX_MIXED_ENTRIES = 2,048` unsolved mixed parts
//!   - `MAX_MIXED_BYTES = 16 * 1024 * 1024 = 16,777,216` bytes, charging
//!     `data.len() + 8 * idx.len()` bytes per held mixed part

use aegis_qr::bbqr::{BbqrDecoder, BbqrError, FileType};
use aegis_qr::fountain::{
    find_nominal_fragment_length, FountainDecoder, FountainError, Part, MAX_MIXED_BYTES,
    MAX_MIXED_ENTRIES, MAX_SEQ_LEN,
};
use aegis_qr::text::TextError;
use aegis_qr::ur::{UrEncoder, UrError};
use aegis_qr::xoshiro::Xoshiro256;
use aegis_qr::{Payload, Progress, ScanError, Scanner, MAX_MESSAGE_LEN};

/// Hand-worked crate limits documented in `lib.rs`, `bbqr.rs`, `fountain.rs`, and `README.md`.
const DOC_MAX_MESSAGE_LEN: usize = 4_194_304;
const DOC_MAX_FRAME_LEN: usize = 2 * DOC_MAX_MESSAGE_LEN + 128; // 8,388,736
const DOC_BBQR_HEX_MAX_CHARS: usize = 2 * DOC_MAX_MESSAGE_LEN; // 8,388,608
const DOC_BBQR_B32_MAX_CHARS: usize = 6_710_887; // ceil(8 * 4,194,304 / 5)
const DOC_BBQR_Z_MAX_STREAM_BYTES: usize = 4_214_800; // 4,194,304 + 5 * 4,096 + 16
const DOC_BBQR_Z_MAX_CHARS: usize = 6_743_680; // 8 * 4,214,800 / 5
const DOC_MAX_SEQ_LEN: usize = 2_048;
const DOC_MAX_MIXED_ENTRIES: usize = 2_048;
const DOC_MAX_MIXED_BYTES: usize = 16_777_216; // 16 * 1024 * 1024

/// 36 sequence numbers (`seq_num > 9`) that produce all `C(9, 2) = 36` distinct
/// 2-fragment pairs under BCR-2024-001 (`seq_len = 9`, `checksum = 0`), derived
/// offline from an independent Python implementation of BCR-2024-001 §4.
const PAIR_SEQ_NUMS_LEN_9: [u32; 36] = [
    25, 29, 30, 36, 59, 60, 74, 79, 90, 99, 101, 112, 125, 154, 168, 181, 203, 208, 240, 246, 248,
    269, 284, 337, 369, 380, 436, 457, 472, 541, 594, 639, 659, 870, 1168, 1772,
];

/// 97 sequence numbers (`seq_num > 15`) that produce 97 distinct 2-fragment
/// pairs under BCR-2024-001 (`seq_len = 15`, `checksum = 0`), derived offline
/// from an independent Python implementation of BCR-2024-001 §4.
const PAIR_SEQ_NUMS_LEN_15: [u32; 97] = [
    25, 29, 31, 36, 57, 59, 63, 68, 78, 80, 86, 99, 101, 112, 117, 123, 124, 129, 130, 145, 154,
    167, 181, 191, 208, 214, 217, 223, 240, 246, 247, 252, 272, 284, 327, 369, 379, 444, 455, 456,
    462, 466, 508, 521, 544, 553, 559, 572, 593, 594, 596, 606, 614, 618, 659, 681, 698, 719, 720,
    736, 745, 750, 830, 832, 850, 852, 853, 870, 880, 924, 939, 972, 1052, 1076, 1081, 1093, 1119,
    1143, 1197, 1261, 1277, 1279, 1327, 1350, 1368, 1419, 1522, 1549, 1584, 1585, 1592, 1601, 1616,
    1700, 1722, 1769, 1779,
];

/// First sequence number (`132`) and 2,048 positive deltas giving 2,049
/// distinct 2-fragment pairs under BCR-2024-001 (`seq_len = 128`,
/// `checksum = 0`), derived offline from an independent Python implementation
/// of BCR-2024-001 §4.
const PAIR_SEQ_FIRST_LEN_128: u32 = 132;
const PAIR_SEQ_DELTAS_LEN_128: [u8; 2_048] = [
    2, 21, 7, 10, 2, 3, 6, 9, 4, 14, 2, 18, 5, 7, 14, 12, 12, 7, 27, 9, 28, 6, 7, 3, 9, 2, 3, 5, 1,
    6, 20, 2, 8, 2, 3, 3, 18, 15, 11, 4, 7, 8, 16, 3, 7, 3, 11, 5, 12, 17, 9, 15, 3, 5, 1, 6, 15,
    7, 1, 17, 23, 3, 2, 5, 3, 6, 4, 1, 10, 15, 7, 2, 14, 6, 7, 21, 20, 15, 8, 1, 31, 1, 10, 11, 20,
    14, 3, 4, 2, 7, 10, 1, 12, 1, 9, 2, 8, 2, 4, 3, 24, 18, 10, 6, 7, 7, 4, 17, 3, 2, 13, 13, 18,
    16, 20, 2, 3, 8, 10, 51, 14, 13, 12, 26, 8, 6, 17, 19, 15, 26, 15, 1, 35, 18, 4, 9, 24, 18, 3,
    44, 51, 15, 3, 5, 16, 1, 14, 17, 21, 3, 14, 12, 19, 1, 10, 35, 4, 8, 41, 13, 14, 13, 15, 4, 1,
    11, 24, 19, 33, 2, 28, 11, 9, 15, 18, 1, 11, 24, 7, 5, 13, 15, 6, 33, 7, 7, 9, 4, 5, 14, 1, 19,
    3, 22, 1, 24, 7, 4, 2, 3, 1, 13, 23, 4, 12, 4, 2, 32, 1, 6, 3, 16, 25, 23, 14, 1, 33, 27, 19,
    14, 23, 2, 3, 4, 12, 11, 10, 19, 4, 5, 3, 4, 18, 3, 12, 16, 3, 21, 21, 3, 2, 10, 23, 16, 3, 9,
    9, 10, 23, 3, 6, 11, 47, 17, 8, 27, 19, 5, 5, 8, 38, 24, 22, 2, 7, 4, 2, 4, 12, 2, 3, 20, 6, 2,
    12, 5, 4, 5, 2, 5, 3, 17, 7, 6, 7, 15, 5, 1, 4, 7, 6, 4, 1, 3, 23, 2, 10, 12, 18, 5, 6, 5, 1,
    19, 24, 1, 33, 27, 8, 2, 25, 1, 29, 13, 5, 1, 4, 18, 27, 20, 2, 1, 19, 27, 1, 15, 69, 13, 30,
    3, 20, 1, 33, 5, 3, 14, 4, 6, 2, 17, 7, 2, 2, 5, 11, 4, 34, 7, 59, 5, 2, 15, 12, 8, 19, 9, 1,
    21, 11, 6, 30, 14, 5, 6, 23, 3, 19, 24, 9, 5, 16, 10, 3, 4, 1, 4, 4, 6, 8, 4, 3, 19, 4, 8, 8,
    30, 30, 9, 14, 5, 5, 8, 1, 7, 12, 2, 13, 3, 8, 52, 8, 9, 15, 33, 8, 17, 1, 9, 2, 3, 6, 22, 11,
    10, 3, 12, 3, 7, 13, 3, 4, 9, 16, 5, 2, 5, 11, 4, 2, 19, 1, 15, 11, 4, 7, 1, 3, 21, 1, 7, 9,
    13, 30, 11, 11, 8, 7, 15, 3, 2, 4, 5, 5, 11, 6, 6, 40, 2, 7, 17, 8, 6, 19, 30, 2, 8, 16, 23,
    17, 3, 5, 3, 16, 22, 20, 15, 2, 4, 21, 5, 17, 24, 7, 26, 4, 6, 2, 2, 32, 3, 2, 23, 21, 4, 13,
    38, 7, 19, 3, 2, 3, 19, 27, 26, 7, 2, 6, 6, 13, 2, 18, 3, 10, 5, 9, 15, 8, 3, 18, 19, 9, 3, 4,
    20, 2, 42, 1, 1, 11, 16, 9, 14, 12, 3, 2, 8, 20, 12, 7, 9, 20, 12, 3, 5, 11, 2, 16, 18, 16, 31,
    2, 6, 73, 1, 28, 27, 12, 1, 18, 2, 6, 3, 2, 7, 5, 22, 3, 2, 7, 11, 11, 7, 22, 4, 2, 5, 20, 3,
    27, 43, 3, 11, 14, 7, 5, 2, 2, 10, 1, 24, 4, 32, 1, 27, 6, 6, 48, 2, 8, 26, 1, 22, 30, 2, 3,
    48, 12, 5, 6, 4, 31, 8, 1, 4, 7, 8, 17, 13, 6, 11, 7, 8, 10, 1, 5, 24, 8, 2, 15, 2, 1, 1, 2, 2,
    21, 6, 4, 5, 17, 10, 3, 5, 9, 17, 1, 1, 1, 3, 8, 36, 6, 8, 2, 9, 37, 13, 9, 3, 1, 7, 4, 7, 4,
    6, 10, 22, 1, 12, 20, 1, 7, 10, 9, 17, 6, 1, 28, 12, 8, 15, 4, 19, 1, 2, 3, 44, 1, 2, 24, 6,
    57, 34, 20, 11, 8, 2, 10, 3, 8, 8, 2, 1, 2, 8, 12, 11, 1, 4, 4, 2, 33, 2, 19, 8, 16, 7, 15, 23,
    6, 15, 5, 2, 1, 1, 2, 6, 16, 10, 11, 8, 1, 50, 3, 18, 7, 38, 9, 4, 4, 2, 6, 26, 14, 23, 2, 5,
    10, 1, 4, 32, 34, 11, 27, 3, 5, 4, 20, 7, 4, 4, 8, 1, 8, 15, 3, 1, 2, 9, 19, 14, 24, 10, 11, 2,
    7, 2, 17, 31, 10, 9, 25, 21, 2, 2, 11, 19, 15, 28, 20, 18, 8, 9, 32, 4, 22, 28, 1, 50, 10, 1,
    6, 55, 27, 17, 29, 2, 28, 5, 4, 12, 3, 5, 15, 11, 38, 23, 34, 14, 29, 1, 25, 8, 3, 7, 11, 1,
    24, 69, 1, 3, 4, 2, 1, 4, 4, 5, 10, 5, 6, 6, 9, 4, 2, 5, 5, 3, 14, 12, 12, 20, 30, 8, 8, 3, 3,
    2, 18, 3, 1, 4, 6, 34, 12, 13, 8, 9, 2, 22, 19, 4, 30, 1, 5, 11, 24, 3, 1, 1, 6, 3, 8, 30, 18,
    24, 13, 15, 12, 19, 3, 6, 10, 2, 6, 11, 7, 7, 4, 3, 20, 6, 5, 16, 27, 8, 60, 9, 7, 7, 39, 15,
    9, 11, 4, 11, 9, 14, 5, 6, 20, 14, 8, 10, 29, 2, 32, 3, 1, 2, 2, 23, 11, 11, 6, 15, 14, 20, 17,
    9, 13, 13, 37, 14, 12, 14, 1, 7, 16, 5, 3, 7, 6, 4, 8, 10, 13, 9, 5, 2, 5, 11, 10, 33, 2, 6,
    51, 6, 8, 7, 19, 16, 4, 8, 13, 1, 4, 11, 9, 24, 1, 2, 3, 7, 2, 5, 18, 8, 26, 2, 2, 3, 1, 1, 1,
    1, 12, 5, 10, 8, 1, 8, 2, 5, 15, 6, 4, 14, 12, 2, 5, 3, 4, 4, 11, 2, 1, 14, 5, 3, 12, 7, 7, 12,
    2, 15, 2, 4, 5, 1, 4, 3, 9, 3, 17, 1, 12, 9, 4, 5, 11, 22, 37, 10, 11, 33, 29, 7, 24, 28, 6,
    17, 22, 2, 6, 30, 5, 27, 16, 4, 18, 6, 2, 5, 1, 20, 5, 2, 8, 20, 6, 53, 9, 2, 26, 41, 27, 37,
    42, 1, 33, 23, 5, 6, 53, 26, 1, 9, 5, 20, 19, 7, 19, 3, 6, 15, 12, 3, 7, 1, 2, 1, 11, 16, 27,
    15, 2, 4, 4, 42, 23, 1, 16, 27, 14, 25, 50, 34, 3, 28, 22, 6, 14, 15, 49, 2, 9, 5, 3, 4, 2, 5,
    13, 2, 18, 3, 23, 6, 3, 19, 6, 7, 12, 3, 15, 2, 2, 1, 5, 18, 32, 26, 23, 8, 23, 28, 33, 5, 1,
    16, 16, 8, 11, 4, 11, 18, 1, 19, 12, 21, 5, 25, 20, 8, 40, 2, 5, 2, 55, 11, 7, 2, 4, 12, 6, 25,
    14, 22, 7, 11, 28, 29, 12, 4, 20, 3, 7, 7, 12, 20, 3, 40, 2, 9, 11, 10, 33, 3, 22, 3, 17, 5,
    12, 8, 27, 4, 1, 26, 5, 11, 6, 7, 8, 27, 6, 1, 6, 13, 5, 3, 8, 6, 7, 1, 31, 3, 19, 10, 8, 15,
    19, 1, 9, 14, 9, 4, 3, 2, 17, 2, 5, 17, 8, 9, 7, 13, 57, 2, 6, 38, 11, 1, 30, 3, 9, 16, 19, 3,
    3, 1, 7, 3, 19, 2, 3, 31, 2, 3, 4, 44, 14, 19, 19, 17, 19, 11, 10, 1, 10, 17, 10, 14, 25, 4,
    19, 6, 21, 30, 30, 10, 2, 23, 19, 23, 22, 61, 13, 12, 18, 1, 3, 14, 6, 12, 15, 2, 5, 1, 12, 23,
    1, 31, 3, 18, 8, 22, 11, 1, 13, 4, 36, 6, 7, 2, 28, 23, 8, 1, 29, 14, 2, 4, 9, 4, 2, 1, 17, 1,
    6, 29, 2, 34, 10, 2, 8, 7, 16, 7, 10, 1, 9, 24, 4, 8, 13, 19, 13, 22, 1, 1, 4, 1, 11, 12, 12,
    18, 4, 11, 31, 5, 27, 1, 34, 3, 1, 13, 15, 6, 1, 2, 12, 2, 8, 1, 19, 32, 6, 1, 8, 91, 20, 2,
    21, 55, 30, 5, 18, 7, 4, 35, 12, 10, 61, 19, 1, 14, 2, 18, 15, 1, 7, 15, 10, 24, 3, 4, 44, 6,
    6, 3, 4, 2, 24, 56, 1, 3, 11, 3, 1, 19, 9, 5, 21, 2, 11, 8, 2, 4, 6, 14, 15, 1, 9, 60, 26, 3,
    11, 36, 12, 5, 4, 5, 10, 4, 4, 6, 21, 1, 6, 1, 22, 10, 10, 3, 11, 16, 4, 10, 5, 23, 7, 12, 2,
    7, 11, 72, 7, 13, 13, 4, 1, 16, 5, 45, 6, 1, 1, 10, 4, 41, 23, 3, 24, 1, 6, 10, 42, 2, 23, 4,
    6, 4, 21, 25, 37, 12, 10, 6, 6, 5, 6, 1, 31, 36, 68, 14, 46, 24, 4, 3, 11, 4, 13, 3, 13, 9, 13,
    20, 43, 26, 2, 28, 9, 5, 41, 16, 20, 10, 13, 29, 22, 24, 16, 22, 6, 4, 55, 21, 17, 14, 10, 14,
    37, 27, 3, 9, 3, 3, 31, 11, 23, 1, 10, 4, 4, 1, 4, 8, 1, 6, 11, 8, 13, 7, 9, 5, 1, 26, 29, 12,
    17, 1, 23, 29, 5, 5, 16, 6, 9, 15, 49, 3, 1, 6, 2, 13, 12, 25, 28, 7, 11, 3, 12, 19, 5, 5, 10,
    26, 15, 14, 2, 8, 4, 3, 5, 111, 27, 16, 3, 9, 1, 28, 14, 11, 7, 46, 11, 16, 2, 8, 26, 4, 5, 1,
    5, 3, 8, 9, 19, 1, 9, 12, 1, 8, 2, 14, 12, 2, 16, 4, 15, 20, 9, 23, 18, 29, 25, 7, 1, 31, 21,
    13, 5, 38, 4, 32, 31, 10, 11, 2, 7, 19, 14, 2, 3, 3, 22, 6, 12, 30, 14, 13, 18, 3, 8, 1, 9, 30,
    3, 6, 11, 6, 1, 8, 18, 14, 8, 1, 6, 1, 8, 22, 29, 2, 1, 2, 8, 7, 15, 10, 22, 22, 26, 26, 3, 22,
    13, 7, 15, 5, 14, 6, 13, 2, 6, 1, 15, 7, 7, 1, 71, 19, 9, 32, 14, 2, 30, 42, 9, 8, 14, 32, 10,
    2, 24, 6, 14, 7, 14, 20, 11, 19, 27, 8, 27, 51, 20, 11, 16, 12, 38, 18, 58, 5, 18, 13, 9, 22,
    5, 6, 30, 13, 1, 5, 5, 7, 5, 7, 2, 5, 19, 6, 26, 37, 11, 9, 17, 19, 10, 15, 14, 31, 16, 1, 40,
    15, 9, 18, 6, 20, 20, 13, 4, 12, 7, 2, 8, 34, 16, 15, 7, 2, 31, 10, 1, 8, 4, 16, 15, 7, 2, 9,
    7, 8, 1, 5, 39, 36, 52, 21, 3, 33, 5, 1, 19, 3, 8, 20, 20, 11, 3, 6, 8, 8, 42, 13, 2, 8, 2, 13,
    20, 7, 16, 16, 7, 10, 15, 16, 23, 27, 18, 12, 12, 17, 2, 11, 2, 3, 7, 5, 17, 23, 1, 8, 24, 33,
    3, 47, 18, 13, 1, 6, 48, 33, 3, 35, 8, 6, 19, 5, 2, 1, 44, 28, 1, 3, 3, 23, 18, 7, 16, 18, 2,
    19, 22, 18, 8, 1, 6, 16, 9, 3, 9, 46, 72, 8, 21, 8, 12, 10, 11, 6, 24, 37, 4, 5, 23, 11, 1, 12,
    9, 11, 14, 4, 32, 10, 20, 13, 13, 8, 2, 7, 16, 5, 8, 24, 8, 4, 36, 30, 17, 8, 1, 3, 68, 2, 17,
    21, 11, 22, 1, 10, 11, 40, 33, 7, 20, 28, 3, 5, 4, 19, 1, 7, 2, 21, 17, 18, 10, 2, 14, 3, 6,
    51, 2, 34, 23, 7, 74, 36, 1, 11, 15, 5, 24, 3, 14, 12, 10, 4, 6, 14, 3, 14, 10, 3, 18, 8, 23,
    12, 10, 7, 5, 22, 1, 14, 5, 48, 31, 13, 15, 15, 7, 6, 6, 5, 6, 5, 1, 43, 5, 15, 16, 66, 9, 37,
    7, 25, 9, 32,
];

fn ascii_frame(prefix: &str, fill: u8, total_len: usize) -> String {
    assert!(total_len >= prefix.len());
    let mut buf = vec![fill; total_len];
    buf[..prefix.len()].copy_from_slice(prefix.as_bytes());
    String::from_utf8(buf).expect("ASCII frame")
}

#[test]
fn scanner_frame_length_limit_at_n_minus_1_n_and_n_plus_1() {
    // Source: crate-specific frame-length bound documented in
    // `crates/aegis-qr/src/lib.rs` lines 49–55 (stricter than BCR-2020-005 and BBQr,
    // which do not fix a maximum QR text length):
    //   `MAX_MESSAGE_LEN = 4 * 1024 * 1024 = 4,194,304`,
    //   `MAX_FRAME_LEN = 2 * MAX_MESSAGE_LEN + 128 = 8,388,736` trimmed characters.
    assert_eq!(MAX_MESSAGE_LEN, DOC_MAX_MESSAGE_LEN);

    // BBQr-prefixed frames of trimmed length `MAX_FRAME_LEN - 1` (`8,388,735`) and
    // `MAX_FRAME_LEN` (`8,388,736`) pass `Scanner`'s outer frame-length check and
    // reach `BbqrDecoder`, which refuses their `> 8,388,608`-character payload with
    // `BbqrError::Inflate`. At `MAX_FRAME_LEN + 1` (`8,388,737`), `Scanner`'s outer
    // guard refuses the frame directly with `ScanError::Size`.
    let bbqr_n_minus_1 = ascii_frame("B$HT0100", b'0', DOC_MAX_FRAME_LEN - 1);
    let bbqr_n = ascii_frame("B$HT0100", b'0', DOC_MAX_FRAME_LEN);
    let bbqr_n_padded = format!("  {bbqr_n}\n");
    let bbqr_n_plus_1 = ascii_frame("B$HT0100", b'0', DOC_MAX_FRAME_LEN + 1);

    assert_eq!(
        Scanner::new().receive(&bbqr_n_minus_1),
        Err(ScanError::Bbqr(BbqrError::Inflate))
    );
    assert_eq!(
        Scanner::new().receive(&bbqr_n),
        Err(ScanError::Bbqr(BbqrError::Inflate))
    );
    assert_eq!(
        Scanner::new().receive(&bbqr_n_padded),
        Err(ScanError::Bbqr(BbqrError::Inflate))
    );
    assert_eq!(Scanner::new().receive(&bbqr_n_plus_1), Err(ScanError::Size));

    // Likewise for a BCR-2020-005 UR with non-payload type `bytes` (outside
    // BCR-2020-006 `crypto-psbt` / `psbt`): `n - 1` and `n` reach the UR type
    // check (`UnsupportedType`), while `n + 1` fails the outer `Size` guard.
    let ur_n_minus_1 = ascii_frame("ur:bytes/", b'a', DOC_MAX_FRAME_LEN - 1);
    let ur_n = ascii_frame("ur:bytes/", b'a', DOC_MAX_FRAME_LEN);
    let ur_n_plus_1 = ascii_frame("ur:bytes/", b'a', DOC_MAX_FRAME_LEN + 1);

    assert_eq!(
        Scanner::new().receive(&ur_n_minus_1),
        Err(ScanError::Ur(UrError::UnsupportedType))
    );
    assert_eq!(
        Scanner::new().receive(&ur_n),
        Err(ScanError::Ur(UrError::UnsupportedType))
    );
    assert_eq!(Scanner::new().receive(&ur_n_plus_1), Err(ScanError::Size));
}

#[test]
fn bbqr_hex_and_base32_limits_at_n_minus_1_n_and_n_plus_1() {
    // Source: BBQr frame encoding (`B$<enc><type><total><index><data>`, uppercase
    // hex `H` and unpadded RFC 4648 Base32 `2`) combined with the crate's
    // documented 4 MiB (`4,194,304` B) message cap (`README.md` "Bounds"; the
    // BBQr specification itself does not cap decoded file size at 4 MiB).
    //
    // 1. Hex (`H`): 2 uppercase hex characters per byte (`"00"` -> `0x00`), so
    //    `max_stream_bytes = 4,194,304` and `max_encoded_chars = 8,388,608`.
    //    - `4,194,303` bytes (`8,388,606` chars, `n - 1` bytes): accepted.
    //    - `8,388,607` chars (`n - 1` chars, odd): passes char cap, fails `TextError::Length`.
    //    - `4,194,304` bytes (`8,388,608` chars, `n` bytes & chars): accepted (`finish` at exact `n`).
    //    - `8,388,609` chars (`n + 1` chars, odd): refused before hex decode (`BbqrError::Inflate`).
    //    - `4,194,305` bytes across two frames (`4,194,306 + 4,194,304` chars): refused (`Inflate`).
    let hex_bytes_n_minus_1 = ascii_frame("B$HT0100", b'0', 8 + DOC_BBQR_HEX_MAX_CHARS - 2);
    let hex_char_n_minus_1 = ascii_frame("B$HT0100", b'0', 8 + DOC_BBQR_HEX_MAX_CHARS - 1);
    let hex_char_n = ascii_frame("B$HT0100", b'0', 8 + DOC_BBQR_HEX_MAX_CHARS);
    let hex_char_n_plus_1 = ascii_frame("B$HT0100", b'0', 8 + DOC_BBQR_HEX_MAX_CHARS + 1);

    let mut d_hex_minus_1 = BbqrDecoder::new();
    d_hex_minus_1.receive(&hex_bytes_n_minus_1).unwrap();
    assert_eq!(
        d_hex_minus_1.result().unwrap().1.len(),
        DOC_MAX_MESSAGE_LEN - 1
    );

    assert_eq!(
        BbqrDecoder::new().receive(&hex_char_n_minus_1),
        Err(BbqrError::Text(TextError::Length))
    );

    let mut d_hex_n = BbqrDecoder::new();
    d_hex_n.receive(&hex_char_n).unwrap();
    let (ft, raw) = d_hex_n.result().expect("4 MiB single-frame hex completes");
    assert_eq!(*ft, FileType::Transaction);
    assert_eq!(raw.len(), DOC_MAX_MESSAGE_LEN);
    assert!(raw.iter().all(|&b| b == 0));

    assert_eq!(
        BbqrDecoder::new().receive(&hex_char_n_plus_1),
        Err(BbqrError::Inflate)
    );

    let hex_part0_over = ascii_frame("B$HT0200", b'0', 8 + 4_194_306);
    let hex_part1_over = ascii_frame("B$HT0201", b'0', 8 + 4_194_304);
    let mut d_hex_over = BbqrDecoder::new();
    d_hex_over.receive(&hex_part0_over).unwrap();
    assert_eq!(d_hex_over.receive(&hex_part1_over), Err(BbqrError::Inflate));

    // 2. Base32 (`2`, RFC 4648 §6 unpadded, `'A'` = `0b00000`):
    //    `4,194,304 = 838,860 * 5 + 4` bytes -> `838,860 * 8 + 7 = 6,710,887` `'A'` chars.
    //    - `6,710,885` `'A'` chars (`4,194,303` zero bytes, `n - 1` bytes): accepted.
    //    - `6,710,886` `'A'` chars (`n - 1` chars, `len % 8 == 6`): passes char cap, fails RFC 4648 length.
    //    - `6,710,887` `'A'` chars (`n` chars = `4,194,304` zero bytes): accepted.
    //    - `6,710,888` `'A'` chars (`n + 1` chars = `4,194,305` zero bytes): refused (1-frame & 2-frame).
    let b32_bytes_n_minus_1 = ascii_frame("B$2T0100", b'A', 8 + DOC_BBQR_B32_MAX_CHARS - 2);
    let b32_chars_n_minus_1 = ascii_frame("B$2T0100", b'A', 8 + DOC_BBQR_B32_MAX_CHARS - 1);
    let b32_n = ascii_frame("B$2T0100", b'A', 8 + DOC_BBQR_B32_MAX_CHARS);
    let b32_n_plus_1 = ascii_frame("B$2T0100", b'A', 8 + DOC_BBQR_B32_MAX_CHARS + 1);

    let mut d_b32_minus_1 = BbqrDecoder::new();
    d_b32_minus_1.receive(&b32_bytes_n_minus_1).unwrap();
    assert_eq!(
        d_b32_minus_1.result().unwrap().1.len(),
        DOC_MAX_MESSAGE_LEN - 1
    );

    assert_eq!(
        BbqrDecoder::new().receive(&b32_chars_n_minus_1),
        Err(BbqrError::Text(TextError::Length))
    );

    let mut d_b32_n = BbqrDecoder::new();
    d_b32_n.receive(&b32_n).unwrap();
    let (ft_b32, raw_b32) = d_b32_n.result().expect("4 MiB single-frame Base32");
    assert_eq!(*ft_b32, FileType::Transaction);
    assert_eq!(raw_b32.len(), DOC_MAX_MESSAGE_LEN);
    assert!(raw_b32.iter().all(|&b| b == 0));

    assert_eq!(
        BbqrDecoder::new().receive(&b32_n_plus_1),
        Err(BbqrError::Inflate)
    );

    let b32_2_p0 = ascii_frame("B$2T0200", b'A', 8 + 3_355_448); // multiple of 8
    let b32_2_p1_over = ascii_frame("B$2T0201", b'A', 8 + 3_355_440);
    let mut d_b32_two_over = BbqrDecoder::new();
    d_b32_two_over.receive(&b32_2_p0).unwrap();
    assert_eq!(
        d_b32_two_over.receive(&b32_2_p1_over),
        Err(BbqrError::Inflate)
    );
}

#[test]
fn bbqr_zlib_stream_and_char_limits_at_n_minus_1_n_and_n_plus_1() {
    // Source: RFC 1951 §3.2.4 stored deflate blocks + RFC 4648 §6 unpadded Base32 +
    // the crate's documented BBQr `Z` stream limit (`crates/aegis-qr/src/bbqr.rs`
    // lines 152–174 and `README.md` "Bounds"; stricter than BBQr itself):
    //   `max_stream_bytes(Zlib) = 4,194,304 + 5 * 4,096 + 16 = 4,214,800` bytes,
    //   `max_encoded_chars(Zlib) = 8 * 4,214,800 / 5 = 6,743,680` Base32 chars.
    //
    // Hand-worked RFC 1951 + RFC 4648 building blocks (each non-final chunk is a
    // multiple of 5 deflate bytes = 8 Base32 chars, so blocks concatenate directly):
    // 1. Non-final stored block carrying `b"psbt\xff"` (`LEN=5, NLEN=0xFFFA`):
    //    `[0x00, 0x05, 0x00, 0xFA, 0xFF, b'p', b's', b'b', b't', 0xFF]` (10 B ->
    //    16 Base32 chars `"AACQB6X7OBZWE5H7"`).
    // 2. 64 non-final stored blocks each carrying `65,530` zero bytes (`LEN=0xFFFA,
    //    NLEN=0x0005`, `5 + 65,530 = 65,535 = 13,107 * 5` B -> `"AD5P6BIA"` + `104,848`
    //    `'A'` chars), adding `4,194,240` stream bytes (`4,193,920` inflated zero bytes).
    // 3. `4,108` non-final empty stored blocks (`[0x00, 0x00, 0x00, 0xFF, 0xFF]`, 5 B ->
    //    8 Base32 chars `"AAAAB777"`), adding `20,540` stream bytes (`0` inflated bytes).
    //    Prefix subtotal: `10 + 4,194,240 + 20,540 = 4,214,790` stream bytes
    //    (`6,743,664` Base32 chars, `4,193,925` inflated bytes).
    // 4. One final stored block (`BFINAL=1, BTYPE=00`) of 4, 5, or 6 zero bytes:
    //    - `n - 1 = 4,214,799` stream bytes (`6,743,679` chars, tail `"AECAB677AAAAAAA"`),
    //      inflating to `4,193,929` bytes starting with `b"psbt\xff"`.
    //    - `n     = 4,214,800` stream bytes (`6,743,680` chars, tail `"AECQB6X7AAAAAAAA"`),
    //      inflating to `4,193,930` bytes starting with `b"psbt\xff"`.
    //    - `n + 1 = 4,214,801` stream bytes (`6,743,682` chars, tail `"AEDAB6P7AAAAAAAAAA"`),
    //      a valid deflate stream inflating to `4,193,931 <= 4,194,304` bytes, so only
    //      the stream-size cap refuses it.
    const PSBT_BLK_B32: &[u8; 16] = b"AACQB6X7OBZWE5H7";
    const ZERO_65530_HDR_B32: &[u8; 8] = b"AD5P6BIA";
    const ZERO_65530_BODY_CHARS: usize = 13_106 * 8;
    const ZERO_BLOCKS: usize = 64;
    const EMPTY_BLOCKS: usize = 4_108;
    const EMPTY_B32: &[u8; 8] = b"AAAAB777";
    const TAIL_N_MINUS_1: &str = "AECAB677AAAAAAA";
    const TAIL_N: &str = "AECQB6X7AAAAAAAA";
    const TAIL_N_PLUS_1: &str = "AEDAB6P7AAAAAAAAAA";

    assert_eq!(
        10 + ZERO_BLOCKS * 65_535 + EMPTY_BLOCKS * 5 + 10,
        DOC_BBQR_Z_MAX_STREAM_BYTES
    );

    let mut prefix_b32 = Vec::with_capacity(DOC_BBQR_Z_MAX_CHARS);
    prefix_b32.extend_from_slice(PSBT_BLK_B32);
    for _ in 0..ZERO_BLOCKS {
        prefix_b32.extend_from_slice(ZERO_65530_HDR_B32);
        prefix_b32.resize(prefix_b32.len() + ZERO_65530_BODY_CHARS, b'A');
    }
    for _ in 0..EMPTY_BLOCKS {
        prefix_b32.extend_from_slice(EMPTY_B32);
    }
    let prefix_str = core::str::from_utf8(&prefix_b32).unwrap();

    // `n - 1` (`4,214,799` stream bytes, `6,743,679` chars): accepted.
    let frame_n_minus_1 = format!("B$ZP0100{prefix_str}{TAIL_N_MINUS_1}");
    assert_eq!(frame_n_minus_1.len() - 8, DOC_BBQR_Z_MAX_CHARS - 1);
    match Scanner::new().receive(&frame_n_minus_1).unwrap() {
        Progress::Complete(Payload::Psbt(b)) => {
            assert_eq!(b.len(), 4_193_929);
            assert_eq!(&b[..5], b"psbt\xff");
        }
        other => panic!("expected 4,193,929-byte PSBT, got {other:?}"),
    }

    // `n` (`4,214,800` stream bytes, `6,743,680` chars): accepted (`receive` & `finish` at exact `n`).
    let frame_n = format!("B$ZP0100{prefix_str}{TAIL_N}");
    assert_eq!(frame_n.len() - 8, DOC_BBQR_Z_MAX_CHARS);
    match Scanner::new().receive(&frame_n).unwrap() {
        Progress::Complete(Payload::Psbt(b)) => {
            assert_eq!(b.len(), 4_193_930);
            assert_eq!(&b[..5], b"psbt\xff");
        }
        other => panic!("expected 4,193,930-byte PSBT, got {other:?}"),
    }

    // `n + 1` in encoded chars (`6,743,681` chars, `len % 8 == 1`): refused before Base32 decode.
    let frame_char_n_plus_1 = ascii_frame("B$ZP0100", b'A', 8 + DOC_BBQR_Z_MAX_CHARS + 1);
    assert_eq!(
        BbqrDecoder::new().receive(&frame_char_n_plus_1),
        Err(BbqrError::Inflate)
    );

    // `n + 1` in deflate stream bytes (`4,214,801` bytes, `6,743,682` chars): refused in both
    // 1-frame and 2-frame forms even though the deflate stream inflates within `MAX_MESSAGE_LEN`.
    let z_body_n_plus_1 = format!("{prefix_str}{TAIL_N_PLUS_1}");
    assert_eq!(z_body_n_plus_1.len(), DOC_BBQR_Z_MAX_CHARS + 2);
    let frame_stream_n_plus_1 = format!("B$ZP0100{z_body_n_plus_1}");
    assert_eq!(
        Scanner::new().receive(&frame_stream_n_plus_1),
        Err(ScanError::Bbqr(BbqrError::Inflate))
    );

    let split_over = DOC_BBQR_Z_MAX_CHARS / 2 + 8; // 3,371,848 (multiple of 8)
    let z2_over_0 = format!("B$ZP0200{}", &z_body_n_plus_1[..split_over]);
    let z2_over_1 = format!("B$ZP0201{}", &z_body_n_plus_1[split_over..]);
    let mut s_z2_over = Scanner::new();
    assert_eq!(
        s_z2_over.receive(&z2_over_0),
        Ok(Progress::Incomplete {
            received: 1,
            expected: Some(2),
        })
    );
    assert_eq!(
        s_z2_over.receive(&z2_over_1),
        Err(ScanError::Bbqr(BbqrError::Inflate))
    );
}

#[test]
fn fountain_mixed_cost_and_byte_budget_at_n_minus_1_n_and_n_plus_1() {
    // Source: crate-specific memory budget documented in
    // `crates/aegis-qr/src/fountain.rs` lines 27–39 and `README.md` "Bounds"
    // (stricter than BCR-2024-001, which does not cap mixed-part storage):
    //   `MAX_MIXED_BYTES = 16 * 1024 * 1024 = 16,777,216`,
    //   `mixed_cost(idx, data) = data.len() + 8 * idx.len()`.
    assert_eq!(MAX_MIXED_BYTES, DOC_MAX_MIXED_BYTES);

    // 1. Hand-worked `mixed_held()` byte accounting on BCR-2024-001 sequence numbers
    //    at `(seq_len = 9, checksum = 0)`:
    //    - `seq_num = 25` chooses a 2-fragment pair (`idx.len() = 2`):
    //      * `data.len() = 1` -> cost `1 + 8 * 2 = 17`.
    //      * `data.len() = 7` -> cost `7 + 8 * 2 = 23`; two distinct pairs (`25`, `29`) -> `46`.
    //    - `seq_num = 24` chooses a 3-fragment triple `{1, 6, 7}` (`idx.len() = 3`):
    //      * `data.len() = 10` -> cost `10 + 8 * 3 = 34`.
    let mut d_cost1 = FountainDecoder::new();
    d_cost1
        .receive(&Part {
            seq_num: 25,
            seq_len: 9,
            message_len: 9,
            checksum: 0,
            data: vec![0x11],
        })
        .unwrap();
    assert_eq!(d_cost1.mixed_held(), (1, 17));

    let mut d_cost2 = FountainDecoder::new();
    for sn in [25, 29] {
        d_cost2
            .receive(&Part {
                seq_num: sn,
                seq_len: 9,
                message_len: 63,
                checksum: 0,
                data: vec![0x22; 7],
            })
            .unwrap();
    }
    assert_eq!(d_cost2.mixed_held(), (2, 46));

    let mut d_cost3 = FountainDecoder::new();
    d_cost3
        .receive(&Part {
            seq_num: 24,
            seq_len: 9,
            message_len: 90,
            checksum: 0,
            data: vec![0x33; 10],
        })
        .unwrap();
    assert_eq!(d_cost3.mixed_held(), (1, 34));

    // 2. Exact 1-byte boundaries `MAX_MIXED_BYTES - 1` (`16,777,215`),
    //    `MAX_MIXED_BYTES` (`16,777,216`), and `MAX_MIXED_BYTES + 1` (`16,777,217`)
    //    using distinct 2-fragment pairs (an antichain: no distinct pair is a
    //    subset of another, so no held entry reduces any other):
    //
    //    - `n - 1`: `35 * (479,333 + 8 * 2) = 35 * 479,349 = 16,777,215`.
    //      At `seq_len = 9`, `message_len = 8 * 479,333 + 1 = 3,834,665 <= 4,194,304`.
    let frag_minus_1 = vec![0xAAu8; 479_333];
    let mut d_minus_1 = FountainDecoder::new();
    for &sn in &PAIR_SEQ_NUMS_LEN_9[..35] {
        d_minus_1
            .receive(&Part {
                seq_num: sn,
                seq_len: 9,
                message_len: 3_834_665,
                checksum: 0,
                data: frag_minus_1.clone(),
            })
            .unwrap();
    }
    assert_eq!(d_minus_1.mixed_held(), (35, DOC_MAX_MIXED_BYTES - 1));
    d_minus_1
        .receive(&Part {
            seq_num: PAIR_SEQ_NUMS_LEN_9[35],
            seq_len: 9,
            message_len: 3_834_665,
            checksum: 0,
            data: frag_minus_1,
        })
        .unwrap();
    assert_eq!(d_minus_1.mixed_held(), (35, DOC_MAX_MIXED_BYTES - 1));

    //    - `n`: `32 * (524,272 + 8 * 2) = 32 * 524,288 = 16,777,216`.
    //      At `seq_len = 9`, `message_len = 8 * 524,272 + 1 = 4,194,177 <= 4,194,304`.
    let frag_exact = vec![0xBBu8; 524_272];
    let mut d_exact = FountainDecoder::new();
    for &sn in &PAIR_SEQ_NUMS_LEN_9[..32] {
        d_exact
            .receive(&Part {
                seq_num: sn,
                seq_len: 9,
                message_len: 4_194_177,
                checksum: 0,
                data: frag_exact.clone(),
            })
            .unwrap();
    }
    assert_eq!(d_exact.mixed_held(), (32, DOC_MAX_MIXED_BYTES));
    d_exact
        .receive(&Part {
            seq_num: PAIR_SEQ_NUMS_LEN_9[32],
            seq_len: 9,
            message_len: 4_194_177,
            checksum: 0,
            data: frag_exact,
        })
        .unwrap();
    assert_eq!(d_exact.mixed_held(), (32, DOC_MAX_MIXED_BYTES));

    //    - `n + 1`: `97 * (172,945 + 8 * 2) = 97 * 172,961 = 16,777,217 = MAX_MIXED_BYTES + 1`.
    //      At `seq_len = 15`, `message_len = 14 * 172,945 + 1 = 2,421,231 <= 4,194,304`.
    //      The first 96 pairs (`96 * 172,961 = 16,604,256`) fit; the 97th pair brings
    //      `held + mixed_cost` to `16,777,217` (`MAX_MIXED_BYTES + 1`) and must be dropped.
    let frag_plus_1 = vec![0xCCu8; 172_945];
    let mut d_plus_1 = FountainDecoder::new();
    for &sn in &PAIR_SEQ_NUMS_LEN_15[..96] {
        d_plus_1
            .receive(&Part {
                seq_num: sn,
                seq_len: 15,
                message_len: 2_421_231,
                checksum: 0,
                data: frag_plus_1.clone(),
            })
            .unwrap();
    }
    assert_eq!(d_plus_1.mixed_held(), (96, 16_604_256));
    d_plus_1
        .receive(&Part {
            seq_num: PAIR_SEQ_NUMS_LEN_15[96],
            seq_len: 15,
            message_len: 2_421_231,
            checksum: 0,
            data: frag_plus_1,
        })
        .unwrap();
    assert_eq!(d_plus_1.mixed_held(), (96, 16_604_256));
}

#[test]
fn fountain_mixed_entry_cap_and_header_limits_at_n_minus_1_n_and_n_plus_1() {
    // Source: crate-specific bounds documented in `crates/aegis-qr/src/fountain.rs`
    // lines 27–36, 379–399 and `README.md` "Bounds" (stricter than BCR-2024-001):
    //   `MAX_SEQ_LEN = 2,048`, `MAX_MIXED_ENTRIES = 2,048`, `MAX_MESSAGE_LEN = 4,194,304`.
    assert_eq!(MAX_SEQ_LEN, DOC_MAX_SEQ_LEN);
    assert_eq!(MAX_MIXED_ENTRIES, DOC_MAX_MIXED_ENTRIES);

    // 1. `MAX_MIXED_ENTRIES` at `2,047` (`n - 1`), `2,048` (`n`), and `2,049` (`n + 1`)
    //    distinct 2-fragment parts (`seq_len = 128`, `fragment_len = 1`, each costing
    //    `1 + 8 * 2 = 17` bytes, total `34,816 << MAX_MIXED_BYTES`).
    let mut d = FountainDecoder::new();
    let mut sn = PAIR_SEQ_FIRST_LEN_128;
    d.receive(&Part {
        seq_num: sn,
        seq_len: 128,
        message_len: 128,
        checksum: 0,
        data: vec![0x55],
    })
    .unwrap();
    for (idx, &delta) in PAIR_SEQ_DELTAS_LEN_128.iter().enumerate() {
        sn += u32::from(delta);
        d.receive(&Part {
            seq_num: sn,
            seq_len: 128,
            message_len: 128,
            checksum: 0,
            data: vec![idx as u8],
        })
        .unwrap();
        let fed = idx + 2;
        if fed == DOC_MAX_MIXED_ENTRIES - 1 {
            assert_eq!(d.mixed_held(), (2_047, 34_799));
        } else if fed == DOC_MAX_MIXED_ENTRIES {
            assert_eq!(d.mixed_held(), (2_048, 34_816));
        } else if fed == DOC_MAX_MIXED_ENTRIES + 1 {
            assert_eq!(d.mixed_held(), (2_048, 34_816));
        }
    }

    // 2. `FountainDecoder` part header limits at `n - 1`, `n`, `n + 1`:
    //    - `seq_len` at `2,047`, `2,048`, `2,049`
    for (seq_len, ok) in [
        (DOC_MAX_SEQ_LEN - 1, true),
        (DOC_MAX_SEQ_LEN, true),
        (DOC_MAX_SEQ_LEN + 1, false),
    ] {
        let res = FountainDecoder::new().receive(&Part {
            seq_num: 1,
            seq_len,
            message_len: seq_len,
            checksum: 0,
            data: vec![0x01],
        });
        assert_eq!(res.is_ok(), ok, "seq_len {seq_len}");
        if !ok {
            assert_eq!(res, Err(FountainError::InvalidPart));
        }
    }

    //    - `message_len` at `4,194,303`, `4,194,304`, `4,194,305`
    assert_eq!(
        FountainDecoder::new().receive(&Part {
            seq_num: 1,
            seq_len: 2_048,
            message_len: DOC_MAX_MESSAGE_LEN - 1,
            checksum: 0,
            data: vec![0u8; 2_048],
        }),
        Ok(())
    );
    assert_eq!(
        FountainDecoder::new().receive(&Part {
            seq_num: 1,
            seq_len: 2_048,
            message_len: DOC_MAX_MESSAGE_LEN,
            checksum: 0,
            data: vec![0u8; 2_049],
        }),
        Ok(())
    );
    assert_eq!(
        FountainDecoder::new().receive(&Part {
            seq_num: 1,
            seq_len: 2_048,
            message_len: DOC_MAX_MESSAGE_LEN + 1,
            checksum: 0,
            data: vec![0u8; 2_049],
        }),
        Err(FountainError::InvalidPart)
    );
}

#[test]
fn fountain_nominal_fragment_length_min_bound_at_n_minus_1_n_and_n_plus_1() {
    // Source: BCR-2024-001 §5.2 (`find_nominal_fragment_length`) + BCR-2020-005 /
    // BCR-2020-006 (`ur:crypto-psbt` carrying a deterministic RFC 8949 CBOR byte
    // string, where lengths `18..=20` use the 1-byte CBOR head `0x40 + len`):
    //   `max_fragment_count = max(1, message_len / min_fragment_len)`, searching
    //   `fragment_count` in `1..=max_fragment_count` for the first
    //   `ceil(message_len / fragment_count) <= max_fragment_len`.
    //
    // Hand arithmetic with `min_fragment_len = 10`, `max_fragment_len = 10`
    // (the minimum `UrEncoder` accepts, `ur.rs` line 284):
    // - Around `min_fragment_len = 10`: `(9, 10, 10) -> 9`, `(10, 10, 10) -> 10`,
    //   `(11, 10, 10) -> 11` (a 2-way split is forbidden because `11 / 10 == 1`).
    assert_eq!(find_nominal_fragment_length(9, 10, 10), 9);
    assert_eq!(find_nominal_fragment_length(10, 10, 10), 10);
    assert_eq!(find_nominal_fragment_length(11, 10, 10), 11);

    // - Around `2 * min_fragment_len = 20`:
    //   * `cbor_len = 19` (`n - 1`, 18-byte PSBT + `0x52` head): `19 / 10 = 1` -> `19` (`seq_len = 1`).
    //   * `cbor_len = 20` (`n`,     19-byte PSBT + `0x53` head): `20 / 10 = 2` -> `10` (`seq_len = 2`).
    //   * `cbor_len = 21` (`n + 1`, 20-byte PSBT + `0x54` head): `21 / 10 = 2` -> `11` (`seq_len = 2`).
    assert_eq!(find_nominal_fragment_length(19, 10, 10), 19);
    assert_eq!(find_nominal_fragment_length(20, 10, 10), 10);
    assert_eq!(find_nominal_fragment_length(21, 10, 10), 11);

    assert_eq!(
        UrEncoder::new("crypto-psbt", &[0x45, b'p', b's', b'b', b't', 0xff], 9).err(),
        Some(UrError::Argument)
    );

    for (psbt_len, want_single, want_seq_len) in
        [(18usize, true, 1usize), (19, false, 2), (20, false, 2)]
    {
        let mut psbt = vec![0u8; psbt_len];
        psbt[..5].copy_from_slice(b"psbt\xff");
        // Deterministic RFC 8949 CBOR head for 0..=23-byte byte string: `0x40 + len`.
        let mut cbor = Vec::with_capacity(1 + psbt_len);
        cbor.push(0x40 + psbt_len as u8);
        cbor.extend_from_slice(&psbt);

        let mut enc = UrEncoder::new("crypto-psbt", &cbor, 10).unwrap();
        assert_eq!(enc.is_single_part(), want_single, "psbt_len {psbt_len}");
        assert_eq!(enc.seq_len(), want_seq_len, "psbt_len {psbt_len}");

        let mut s = Scanner::new();
        let mut got = None;
        for _ in 0..want_seq_len {
            if let Progress::Complete(p) = s.receive(&enc.next_part()).unwrap() {
                got = Some(p);
            }
        }
        assert_eq!(got, Some(Payload::Psbt(psbt)));
    }
}

#[test]
fn xoshiro_published_reference_and_next_double_rounding_at_n_minus_1_n_and_n_plus_1() {
    // 1. Source: Blackman & Vigna's published `xoshiro256**` 1.0 C reference
    //    (`result = rotl(s[1] * 5, 7) * 9`, `t = s[1] << 17`, XOR/rotl(45) state update)
    //    evaluated independently from initial state `s = [1, 2, 3, 4]`.
    let mut digest = [0u8; 32];
    for (i, word) in [1u64, 2, 3, 4].into_iter().enumerate() {
        digest[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
    }
    let mut rng = Xoshiro256::from_digest(&digest);
    let expected_ref: [u64; 6] = [
        0x0000_0000_0000_2d00,
        0x0000_0000_0000_0000,
        0x0000_0000_5a00_7080,
        0x10e0_0000_0000_9d80,
        0x10e0_b61c_e100_9d80,
        0x0870_021c_e143_ad00,
    ];
    for (step, want) in expected_ref.into_iter().enumerate() {
        assert_eq!(rng.next_u64(), want, "step {step}");
    }

    // 2. Source: BCR-2024-001 §4 (`next_double = Double(next()) / (Double(UInt64.max) + 1)`)
    //    and IEEE-754 binary64 round-to-nearest-even arithmetic documented in
    //    `crates/aegis-qr/src/xoshiro.rs` lines 47–55:
    //    Adjacent binary64 values below `2^64` are `2^64 - 2048` (odd significand LSB)
    //    and `2^64` (even significand LSB), with exact midpoint `n = 2^64 - 1024`:
    //    - `n - 1 = 2^64 - 1025` (`0xFFFF_FFFF_FFFF_FBFF`) -> `1.0 - 2^-53` (`0x3fef_ffff_ffff_ffff`).
    //    - `n     = 2^64 - 1024` (`0xFFFF_FFFF_FFFF_FC00`) -> `1.0` (`0x3ff0_0000_0000_0000`).
    //    - `n + 1 = 2^64 - 1023` (`0xFFFF_FFFF_FFFF_FC01`) -> `1.0` (`0x3ff0_0000_0000_0000`).
    //    Each `s[1]` below is `rotr(target * 9^-1 mod 2^64, 7) * 5^-1 mod 2^64`.
    let cases: &[(u64, u64, u64)] = &[
        (
            0x0000_0000_0000_0000,
            0x0000_0000_0000_0000,
            0x0000_0000_0000_0000,
        ),
        (
            0x7d6c_16c1_6c16_c16c,
            0x0000_0000_0000_0001,
            0x3bf0_0000_0000_0000,
        ),
        (
            0x1c9f_49f4_9f49_f49f,
            0xffff_ffff_ffff_fbff,
            0x3fef_ffff_ffff_ffff,
        ),
        (
            0xccd8_2d82_d82d_82d8,
            0xffff_ffff_ffff_fc00,
            0x3ff0_0000_0000_0000,
        ),
        (
            0x4a44_4444_4444_4444,
            0xffff_ffff_ffff_fc01,
            0x3ff0_0000_0000_0000,
        ),
        (
            0x4fc7_1c71_c71c_71c7,
            0xffff_ffff_ffff_ffff,
            0x3ff0_0000_0000_0000,
        ),
    ];
    for &(s1, want_u64, want_f64_bits) in cases {
        let mut d = [0u8; 32];
        d[8..16].copy_from_slice(&s1.to_be_bytes());
        assert_eq!(Xoshiro256::from_digest(&d).next_u64(), want_u64);
        assert_eq!(
            Xoshiro256::from_digest(&d).next_double().to_bits(),
            want_f64_bits,
            "target {want_u64:#018x}"
        );
    }
}
