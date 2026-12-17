//! Bytewords (BCR-2020-012): one four-letter word per byte, with a CRC-32 of
//! the body appended as four more words.
//!
//! UR uses the *minimal* style: only each word's first and last letter, run
//! together. Decoding is case-insensitive, since QR alphanumeric mode carries
//! upper case only.

use crate::crc32::crc32;
use alloc::string::String;
use alloc::vec::Vec;

/// The 256 words in byte order, as listed in BCR-2020-012.
const WORDS: [&str; 256] = [
    "able", "acid", "also", "apex", "aqua", "arch", "atom", "aunt", "away", "axis", "back", "bald",
    "barn", "belt", "beta", "bias", "blue", "body", "brag", "brew", "bulb", "buzz", "calm", "cash",
    "cats", "chef", "city", "claw", "code", "cola", "cook", "cost", "crux", "curl", "cusp", "cyan",
    "dark", "data", "days", "deli", "dice", "diet", "door", "down", "draw", "drop", "drum", "dull",
    "duty", "each", "easy", "echo", "edge", "epic", "even", "exam", "exit", "eyes", "fact", "fair",
    "fern", "figs", "film", "fish", "fizz", "flap", "flew", "flux", "foxy", "free", "frog", "fuel",
    "fund", "gala", "game", "gear", "gems", "gift", "girl", "glow", "good", "gray", "grim", "guru",
    "gush", "gyro", "half", "hang", "hard", "hawk", "heat", "help", "high", "hill", "holy", "hope",
    "horn", "huts", "iced", "idea", "idle", "inch", "inky", "into", "iris", "iron", "item", "jade",
    "jazz", "join", "jolt", "jowl", "judo", "jugs", "jump", "junk", "jury", "keep", "keno", "kept",
    "keys", "kick", "kiln", "king", "kite", "kiwi", "knob", "lamb", "lava", "lazy", "leaf", "legs",
    "liar", "limp", "lion", "list", "logo", "loud", "love", "luau", "luck", "lung", "main", "many",
    "math", "maze", "memo", "menu", "meow", "mild", "mint", "miss", "monk", "nail", "navy", "need",
    "news", "next", "noon", "note", "numb", "obey", "oboe", "omit", "onyx", "open", "oval", "owls",
    "paid", "part", "peck", "play", "plus", "poem", "pool", "pose", "puff", "puma", "purr", "quad",
    "quiz", "race", "ramp", "real", "redo", "rich", "road", "rock", "roof", "ruby", "ruin", "runs",
    "rust", "safe", "saga", "scar", "sets", "silk", "skew", "slot", "soap", "solo", "song", "stub",
    "surf", "swan", "taco", "task", "taxi", "tent", "tied", "time", "tiny", "toil", "tomb", "toys",
    "trip", "tuna", "twin", "ugly", "undo", "unit", "urge", "user", "vast", "very", "veto", "vial",
    "vibe", "view", "visa", "void", "vows", "wall", "wand", "warm", "wasp", "wave", "waxy", "webs",
    "what", "when", "whiz", "wolf", "work", "yank", "yawn", "yell", "yoga", "yurt", "zaps", "zero",
    "zest", "zinc", "zone", "zoom",
];

/// Why a bytewords string was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BytewordsError {
    /// Odd length, or shorter than the four checksum words.
    Length,
    /// A letter pair that names no word.
    UnknownWord,
    /// The trailing CRC-32 does not match the body.
    Checksum,
}

fn letter_index(c: u8) -> Option<usize> {
    match c {
        b'a'..=b'z' => Some((c - b'a') as usize),
        b'A'..=b'Z' => Some((c - b'A') as usize),
        _ => None,
    }
}

/// Byte for each (first letter, last letter) pair; 0xFFFF where no word.
fn minimal_table() -> [u16; 26 * 26] {
    let mut t = [0xFFFFu16; 26 * 26];
    for (b, w) in WORDS.iter().enumerate() {
        let w = w.as_bytes();
        let i = (w[0] - b'a') as usize * 26 + (w[3] - b'a') as usize;
        t[i] = b as u16;
    }
    t
}

/// Minimal bytewords of `data` followed by its CRC-32, lower case.
pub fn encode_minimal(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 4) * 2);
    let crc = crc32(data).to_be_bytes();
    for &b in data.iter().chain(crc.iter()) {
        let w = WORDS[b as usize].as_bytes();
        out.push(w[0] as char);
        out.push(w[3] as char);
    }
    out
}

/// Decode minimal bytewords and check the trailing CRC-32; returns the body.
pub fn decode_minimal(s: &str) -> Result<Vec<u8>, BytewordsError> {
    let s = s.as_bytes();
    if !s.len().is_multiple_of(2) || s.len() < 8 {
        return Err(BytewordsError::Length);
    }
    let table = minimal_table();
    let mut bytes = Vec::with_capacity(s.len() / 2);
    for pair in s.chunks_exact(2) {
        let (Some(a), Some(b)) = (letter_index(pair[0]), letter_index(pair[1])) else {
            return Err(BytewordsError::UnknownWord);
        };
        let v = table[a * 26 + b];
        if v == 0xFFFF {
            return Err(BytewordsError::UnknownWord);
        }
        bytes.push(v as u8);
    }
    let body_len = bytes.len() - 4;
    let mut crc = [0u8; 4];
    crc.copy_from_slice(&bytes[body_len..]);
    if crc32(&bytes[..body_len]) != u32::from_be_bytes(crc) {
        return Err(BytewordsError::Checksum);
    }
    bytes.truncate(body_len);
    Ok(bytes)
}

/// The standard (space-separated, full-word) encoding with checksum. Used only
/// in tests against the BCR-2020-012 example.
pub fn encode_standard(data: &[u8]) -> String {
    let crc = crc32(data).to_be_bytes();
    let words: Vec<&str> = data
        .iter()
        .chain(crc.iter())
        .map(|&b| WORDS[b as usize])
        .collect();
    words.join(" ")
}
