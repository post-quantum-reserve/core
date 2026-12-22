//! BLAKE3 `hash` mode with the default 32-byte output, written from the paper.
//!
//! Source: O'Connor, Aumasson, Neves and Wilcox-O'Hearn, "BLAKE3: one
//! function, fast everywhere". Sections used: 2.1 (tree structure), 2.2
//! (compression function, Tables 1 to 3), 2.3 (the `hash` mode's key words),
//! 2.4 (chunk chaining values) and 2.5 (parent node chaining values).
//!
//! Provenance: written by Claude (Anthropic) with only the paper open. The
//! `blake3` crate's source, the designers' reference implementation and the
//! earlier draft of this file were not consulted. The model may have seen
//! BLAKE3 code in training, so this is not a clean room in the legal sense.
//!
//! The structure is chosen for cross-checking, not speed:
//!
//! - Every tree node is held as its 32-byte encoded chaining value, so chunk
//!   blocks and parent nodes go through one byte-oriented function.
//! - The message words stay in place. Each round reads them through an index
//!   order derived from Table 2.
//! - The tree is built one level at a time, with neither recursion nor a stack.
//!
//! Keyed hashing, key derivation and extended output are left out.

/// Bytes per chunk (section 2.1).
const CHUNK_BYTES: usize = 1024;
/// Bytes per compression block (section 2.4).
const BLOCK_BYTES: usize = 64;
/// Rounds of the keyed permutation (section 2.2).
const ROUNDS: usize = 7;

/// `IV0 ... IV7` (Table 1). In `hash` mode these are also the key words
/// `k0 ... k7` (section 2.3).
const IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Second row of Table 2: after a round, position `i` holds the word that was
/// at position `TABLE_2[i]`.
const TABLE_2: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

/// State positions `(a, b, c, d)` of `G0 ... G7` (section 2.2): the four
/// columns, then the four diagonals.
const G_POSITIONS: [[usize; 4]; 8] = [
    [0, 4, 8, 12],
    [1, 5, 9, 13],
    [2, 6, 10, 14],
    [3, 7, 11, 15],
    [0, 5, 10, 15],
    [1, 6, 11, 12],
    [2, 7, 8, 13],
    [3, 4, 9, 14],
];

// Domain separation flags (Table 3).
const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

/// A 256-bit chaining value, encoded as little-endian words (section 2.1).
type Value = [u8; 32];

/// BLAKE3 of `input` in `hash` mode, 32-byte output.
pub fn hash(input: &[u8]) -> [u8; 32] {
    // Section 2.1: up to 1024 bytes, the only chunk is the root. This covers
    // the empty input, which is one empty chunk.
    if input.len() <= CHUNK_BYTES {
        return chunk_value(input, 0, ROOT);
    }
    let mut level: Vec<Value> = (0u64..)
        .zip(input.chunks(CHUNK_BYTES))
        .map(|(index, chunk)| chunk_value(chunk, index, 0))
        .collect();

    // Join neighbours until two nodes are left, moving an unpaired last node up
    // unchanged. After k passes, node j covers chunks j * 2^k up to
    // (j + 1) * 2^k, cut off at the end of the input. A left child is never the
    // last node, so it covers exactly 2^k chunks, and its sibling covers at most
    // 2^k. Those are the two rules of section 2.1, which fix the tree.
    while level.len() > 2 {
        level = level
            .chunks(2)
            .map(|nodes| match nodes {
                [left, right] => parent_value(left, right, 0),
                unpaired => unpaired[0],
            })
            .collect();
    }
    parent_value(&level[0], &level[1], ROOT)
}

/// Chaining value of the chunk at `index` (section 2.4). `root` is `ROOT` if
/// the chunk is the whole tree, otherwise 0. It applies to the last block only.
fn chunk_value(chunk: &[u8], index: u64, root: u32) -> Value {
    // The last block is never empty, unless the entire input is.
    let last_start = chunk.len().saturating_sub(1) / BLOCK_BYTES * BLOCK_BYTES;
    let (full_blocks, last_block) = chunk.split_at(last_start);

    let mut value = key();
    let mut start = CHUNK_START;
    for block in full_blocks.chunks(BLOCK_BYTES) {
        value = compress(&value, block, index, start);
        start = 0;
    }
    compress(&value, last_block, index, start | CHUNK_END | root)
}

/// Chaining value of a parent node (section 2.5): the message is the left
/// child's value then the right child's, with counter 0 and length 64.
fn parent_value(left: &Value, right: &Value, root: u32) -> Value {
    compress(&key(), &[*left, *right].concat(), 0, PARENT | root)
}

/// The `hash` mode key words (section 2.3).
fn key() -> Value {
    encode(IV)
}

/// The compression function, truncated to 256 bits (section 2.2). `block` has
/// at most 64 bytes. Its length is the input `b`, and it is padded with zeros
/// to a full message block (section 2.4). `t` is the counter, `d` the flags.
fn compress(h: &Value, block: &[u8], t: u64, d: u32) -> Value {
    let mut padded = [0u8; BLOCK_BYTES];
    padded[..block.len()].copy_from_slice(block);
    let m: [u32; 16] = decode(&padded);

    // Initial state, row by row: h0..h3, h4..h7, IV0..IV3, then t0, t1, b, d.
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(&decode::<8>(h));
    v[8..12].copy_from_slice(&IV[..4]);
    v[12..].copy_from_slice(&[t as u32, (t >> 32) as u32, block.len() as u32, d]);

    // order[x] is the original index of the word that this round calls m_x.
    // Permuting it once more after the last round has no effect.
    let mut order: [usize; 16] = std::array::from_fn(|x| x);
    for _ in 0..ROUNDS {
        for (i, positions) in G_POSITIONS.iter().enumerate() {
            let words = [m[order[2 * i]], m[order[2 * i + 1]]];
            quarter_round(&mut v, positions, words);
        }
        order = TABLE_2.map(|from| order[from]);
    }

    // First half of the output: h'_i = v'_i xor v'_(i+8).
    encode(std::array::from_fn(|i| v[i] ^ v[i + 8]))
}

/// `G_i(a, b, c, d)` (section 2.2). Its second four steps repeat the first four
/// with the other message word and other rotation distances.
fn quarter_round(v: &mut [u32; 16], &[a, b, c, d]: &[usize; 4], words: [u32; 2]) {
    for (word, (rotate_d, rotate_b)) in words.into_iter().zip([(16, 12), (8, 7)]) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(word);
        v[d] = (v[d] ^ v[a]).rotate_right(rotate_d);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(rotate_b);
    }
}

/// Parses little-endian words (section 2.4). `bytes` holds `4 * N` bytes.
fn decode<const N: usize>(bytes: &[u8]) -> [u32; N] {
    std::array::from_fn(|i| {
        let at = 4 * i;
        u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    })
}

/// Encodes eight words as 32 little-endian bytes (section 2.1).
fn encode(words: [u32; 8]) -> Value {
    std::array::from_fn(|i| words[i / 4].to_le_bytes()[i % 4])
}

#[cfg(test)]
mod tests {
    use super::*;
    use blake3::hazmat::HasherExt;

    /// No practical input reaches a chunk index of 2^32, so `hash` alone never
    /// tests the high counter word. Expected values come from the `blake3` crate.
    #[test]
    fn chunk_counter_uses_both_words() {
        let chunk: Vec<u8> = (0..CHUNK_BYTES).map(|i| (i % 251) as u8).collect();
        // Inputs are shorter than 2^64 bytes, so chunk indexes stay below 2^54.
        let indexes = [
            0,
            1,
            (1 << 32) - 1,
            1 << 32,
            (1 << 32) + 1,
            0x12_3456_789a,
            0x3f_fedc_ba98_7654,
            (1 << 54) - 2,
        ];
        for index in indexes {
            for len in [144, CHUNK_BYTES] {
                let mut official = blake3::Hasher::new();
                official.set_input_offset(index * CHUNK_BYTES as u64);
                official.update(&chunk[..len]);
                assert_eq!(
                    chunk_value(&chunk[..len], index, 0),
                    official.finalize_non_root(),
                    "chunk index {index}, length {len}"
                );
            }
        }
    }
}
