//! Clean-room implementation of unkeyed BLAKE3 (32-byte default output).
//!
//! Written directly from the published BLAKE3 specification:
//! Jack O'Connor, Jean-Philippe Aumasson, Samuel Neves, and Zooko
//! Wilcox-O'Hearn, "BLAKE3: one function, fast everywhere" (2020),
//! sections 2.1 through 2.4 and 2.6:
//! - Section 2.1 and Table 1: 8-word initialization vector (`IV`), 64-byte
//!   block size, 1024-byte chunk size, and domain-separation flags
//!   (`CHUNK_START`, `CHUNK_END`, `PARENT`, `ROOT`).
//! - Section 2.2 and Table 2: 16-word compression state setup, 7 rounds of
//!   column and diagonal quarter-rounds (`g`) with 32-bit right rotations
//!   `(16, 12, 8, 7)`, the single 16-word message permutation applied between
//!   rounds, and feed-forward `v[i] ^ v[i + 8]` yielding an 8-word chaining
//!   value or 32-byte root digest.
//! - Sections 2.3 and 2.4: sequential 64-byte block chaining within each
//!   1024-byte chunk under its 64-bit chunk index, and the recursive
//!   left-complete binary Merkle tree split (`2^k` chunks on the left where
//!   `2^k < N <= 2^(k + 1)`, `N - 2^k` chunks on the right) for multi-chunk
//!   inputs.
//!
//! Scope: plain unkeyed BLAKE3 with 32-byte output (`hash`) only. Keyed
//! hashing, key derivation, extended output (XOF), and any domain-separated
//! proof-of-work outer wrapper are intentionally omitted. Written in safe Rust
//! with zero dependencies; not copied or ported from the `blake3` crate or the
//! designers' `reference_impl`.

const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const MSG_PERMUTATION: [usize; 16] = [
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8,
];

#[inline]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    // Column quarter-rounds.
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    // Diagonal quarter-rounds.
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn permute(m: &mut [u32; 16]) {
    let prev = *m;
    for (dst, &src_idx) in m.iter_mut().zip(&MSG_PERMUTATION) {
        *dst = prev[src_idx];
    }
}

fn compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 8] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut msg = *block_words;

    for r in 0..7 {
        round(&mut state, &msg);
        if r < 6 {
            permute(&mut msg);
        }
    }

    [
        state[0] ^ state[8],
        state[1] ^ state[9],
        state[2] ^ state[10],
        state[3] ^ state[11],
        state[4] ^ state[12],
        state[5] ^ state[13],
        state[6] ^ state[14],
        state[7] ^ state[15],
    ]
}

fn decode_block(block: &[u8]) -> [u32; 16] {
    let mut padded = [0u8; BLOCK_LEN];
    padded[..block.len()].copy_from_slice(block);
    let mut words = [0u32; 16];
    for (dst, bytes) in words.iter_mut().zip(padded.chunks_exact(4)) {
        *dst = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    }
    words
}

fn chunk_cv(chunk: &[u8], chunk_index: u64, is_root: bool) -> [u32; 8] {
    if chunk.is_empty() {
        let mut flags = CHUNK_START | CHUNK_END;
        if is_root {
            flags |= ROOT;
        }
        return compress(&IV, &[0u32; 16], chunk_index, 0, flags);
    }

    let mut cv = IV;
    let blocks = chunk.chunks(BLOCK_LEN);
    let num_blocks = blocks.len();
    for (block_idx, block) in blocks.enumerate() {
        let mut flags = 0u32;
        if block_idx == 0 {
            flags |= CHUNK_START;
        }
        if block_idx + 1 == num_blocks {
            flags |= CHUNK_END;
            if is_root {
                flags |= ROOT;
            }
        }
        let words = decode_block(block);
        cv = compress(&cv, &words, chunk_index, block.len() as u32, flags);
    }
    cv
}

fn parent_cv(left: &[u32; 8], right: &[u32; 8], is_root: bool) -> [u32; 8] {
    let mut words = [0u32; 16];
    words[..8].copy_from_slice(left);
    words[8..].copy_from_slice(right);
    let flags = if is_root { PARENT | ROOT } else { PARENT };
    compress(&IV, &words, 0, BLOCK_LEN as u32, flags)
}

fn subtree_cv(slice: &[u8], start_chunk: u64, is_root: bool) -> [u32; 8] {
    if slice.len() <= CHUNK_LEN {
        return chunk_cv(slice, start_chunk, is_root);
    }

    let num_chunks = slice.len().div_ceil(CHUNK_LEN);
    let left_chunks = 1usize << (num_chunks - 1).ilog2();
    let split_byte = left_chunks * CHUNK_LEN;

    let left = subtree_cv(&slice[..split_byte], start_chunk, false);
    let right = subtree_cv(
        &slice[split_byte..],
        start_chunk + left_chunks as u64,
        false,
    );
    parent_cv(&left, &right, is_root)
}

/// Unkeyed BLAKE3 hash with a 32-byte output.
pub fn hash(input: &[u8]) -> [u8; 32] {
    let words = subtree_cv(input, 0, true);
    let mut out = [0u8; 32];
    for (dst, word) in out.chunks_exact_mut(4).zip(words.iter()) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    out
}
