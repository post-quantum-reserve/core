// SPDX-License-Identifier: MIT OR Apache-2.0
//
// Reference OpenCL C 1.2 kernel for the proof of work (rfcs/specs/wave2-tier1-consensus.md, 2.2):
//
//     context          = SHA3-256(0x08 || header[32..])                  once per template, on the host
//     pow_hash(header) = SHA3-256(0x07 || BLAKE3(header) || header[0..32] || context)
//     valid            = pow_hash(header) <= target, both read as big-endian 256-bit integers
//
// Written from the BLAKE3 paper (2.2 to 2.4, Tables 1 to 3) and FIPS 202 (3.2, 3.3, 6.1).
// No code was copied from another miner or hash library.
//
// The host passes the header and the context as little-endian 32-bit words. The kernel
// overwrites nonce bytes 24..32 (words 6 and 7) with a 64-bit little-endian counter and leaves
// nonce bytes 0..24 to the host, so separate miners can be given separate ranges. The context
// does not cover the nonce, so one context serves every counter.

// 144 is the header of wave 2. Any length that needs three BLAKE3 blocks works without another
// change, which includes the 176 bytes considered in #72.
#ifndef HEADER_BYTES
#define HEADER_BYTES 144
#endif

#if HEADER_BYTES <= 128 || HEADER_BYTES > 192 || HEADER_BYTES % 4 != 0
#error "HEADER_BYTES must be a multiple of 4 in 132..=192"
#endif

#define HEADER_WORDS (HEADER_BYTES / 4)
#define LAST_BLOCK_BYTES (HEADER_BYTES - 128)

// ---------------------------------------------------------------- BLAKE3

#define IV0 0x6a09e667u
#define IV1 0xbb67ae85u
#define IV2 0x3c6ef372u
#define IV3 0xa54ff53au
#define IV4 0x510e527fu
#define IV5 0x9b05688cu
#define IV6 0x1f83d9abu
#define IV7 0x5be0cd19u

#define CHUNK_START 1u
#define CHUNK_END 2u
#define ROOT 8u

#define ROTR32(x, n) rotate((x), (uint)(32 - (n)))

#define G(a, b, c, d, x, y)       \
    a += b + (x);                 \
    d = ROTR32(d ^ a, 16);        \
    c += d;                       \
    b = ROTR32(b ^ c, 12);        \
    a += b + (y);                 \
    d = ROTR32(d ^ a, 8);         \
    c += d;                       \
    b = ROTR32(b ^ c, 7);

// One round. The arguments are the message word indices in the order the round reads them.
#define ROUND(i0, i1, i2, i3, i4, i5, i6, i7, i8, i9, i10, i11, i12, i13, i14, i15) \
    G(v0, v4, v8, v12, m[i0], m[i1])                                                \
    G(v1, v5, v9, v13, m[i2], m[i3])                                                \
    G(v2, v6, v10, v14, m[i4], m[i5])                                               \
    G(v3, v7, v11, v15, m[i6], m[i7])                                               \
    G(v0, v5, v10, v15, m[i8], m[i9])                                               \
    G(v1, v6, v11, v12, m[i10], m[i11])                                             \
    G(v2, v7, v8, v13, m[i12], m[i13])                                              \
    G(v3, v4, v9, v14, m[i14], m[i15])

// Replaces the chaining value with the truncated output of one compression. The chunk counter is
// always 0, because the header fits in one chunk.
static void blake3_compress(uint cv[8], const uint m[16], uint block_bytes, uint flags)
{
    uint v0 = cv[0], v1 = cv[1], v2 = cv[2], v3 = cv[3];
    uint v4 = cv[4], v5 = cv[5], v6 = cv[6], v7 = cv[7];
    uint v8 = IV0, v9 = IV1, v10 = IV2, v11 = IV3;
    uint v12 = 0, v13 = 0, v14 = block_bytes, v15 = flags;

    // Each line is the one above it, read through the permutation of Table 2.
    ROUND(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15)
    ROUND(2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
    ROUND(3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1)
    ROUND(10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6)
    ROUND(12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4)
    ROUND(9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7)
    ROUND(11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13)

    cv[0] = v0 ^ v8;
    cv[1] = v1 ^ v9;
    cv[2] = v2 ^ v10;
    cv[3] = v3 ^ v11;
    cv[4] = v4 ^ v12;
    cv[5] = v5 ^ v13;
    cv[6] = v6 ^ v14;
    cv[7] = v7 ^ v15;
}

// BLAKE3 of the header with the counter in place, as eight little-endian words.
static void blake3_header(uint cv[8], __constant const uint *header, ulong counter)
{
    uint m[16];

    cv[0] = IV0;
    cv[1] = IV1;
    cv[2] = IV2;
    cv[3] = IV3;
    cv[4] = IV4;
    cv[5] = IV5;
    cv[6] = IV6;
    cv[7] = IV7;

    for (int i = 0; i < 16; i++)
        m[i] = header[i];
    m[6] = (uint)counter;
    m[7] = (uint)(counter >> 32);
    blake3_compress(cv, m, 64, CHUNK_START);

    for (int i = 0; i < 16; i++)
        m[i] = header[16 + i];
    blake3_compress(cv, m, 64, 0);

    for (int i = 0; i < 16; i++)
        m[i] = 32 + i < HEADER_WORDS ? header[32 + i] : 0;
    blake3_compress(cv, m, LAST_BLOCK_BYTES, CHUNK_END | ROOT);
}

// ---------------------------------------------------------------- SHA3-256

__constant const ulong ROUND_CONSTANTS[24] = {
    0x0000000000000001ul, 0x0000000000008082ul, 0x800000000000808aul,
    0x8000000080008000ul, 0x000000000000808bul, 0x0000000080000001ul,
    0x8000000080008081ul, 0x8000000000008009ul, 0x000000000000008aul,
    0x0000000000000088ul, 0x0000000080008009ul, 0x000000008000000aul,
    0x000000008000808bul, 0x800000000000008bul, 0x8000000000008089ul,
    0x8000000000008003ul, 0x8000000000008002ul, 0x8000000000000080ul,
    0x000000000000800aul, 0x800000008000000aul, 0x8000000080008081ul,
    0x8000000000008080ul, 0x0000000080000001ul, 0x8000000080008008ul,
};

#define ROTL64(x, n) rotate((x), (ulong)(n))

// Keccak-f[1600]. Lane (x, y) of FIPS 202 is a[x + 5 * y].
static void keccak_f1600(ulong a[25])
{
    for (int r = 0; r < 24; r++) {
        // theta
        const ulong c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20];
        const ulong c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        const ulong c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22];
        const ulong c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        const ulong c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
        const ulong d0 = c4 ^ ROTL64(c1, 1);
        const ulong d1 = c0 ^ ROTL64(c2, 1);
        const ulong d2 = c1 ^ ROTL64(c3, 1);
        const ulong d3 = c2 ^ ROTL64(c4, 1);
        const ulong d4 = c3 ^ ROTL64(c0, 1);

        // rho and pi: b[y + 5 * ((2x + 3y) mod 5)] = rotl(a[x + 5y] ^ d[x], offset(x, y))
        const ulong b0 = a[0] ^ d0;
        const ulong b1 = ROTL64(a[6] ^ d1, 44);
        const ulong b2 = ROTL64(a[12] ^ d2, 43);
        const ulong b3 = ROTL64(a[18] ^ d3, 21);
        const ulong b4 = ROTL64(a[24] ^ d4, 14);
        const ulong b5 = ROTL64(a[3] ^ d3, 28);
        const ulong b6 = ROTL64(a[9] ^ d4, 20);
        const ulong b7 = ROTL64(a[10] ^ d0, 3);
        const ulong b8 = ROTL64(a[16] ^ d1, 45);
        const ulong b9 = ROTL64(a[22] ^ d2, 61);
        const ulong b10 = ROTL64(a[1] ^ d1, 1);
        const ulong b11 = ROTL64(a[7] ^ d2, 6);
        const ulong b12 = ROTL64(a[13] ^ d3, 25);
        const ulong b13 = ROTL64(a[19] ^ d4, 8);
        const ulong b14 = ROTL64(a[20] ^ d0, 18);
        const ulong b15 = ROTL64(a[4] ^ d4, 27);
        const ulong b16 = ROTL64(a[5] ^ d0, 36);
        const ulong b17 = ROTL64(a[11] ^ d1, 10);
        const ulong b18 = ROTL64(a[17] ^ d2, 15);
        const ulong b19 = ROTL64(a[23] ^ d3, 56);
        const ulong b20 = ROTL64(a[2] ^ d2, 62);
        const ulong b21 = ROTL64(a[8] ^ d3, 55);
        const ulong b22 = ROTL64(a[14] ^ d4, 39);
        const ulong b23 = ROTL64(a[15] ^ d0, 41);
        const ulong b24 = ROTL64(a[21] ^ d1, 2);

        // chi
        a[0] = b0 ^ (~b1 & b2);
        a[1] = b1 ^ (~b2 & b3);
        a[2] = b2 ^ (~b3 & b4);
        a[3] = b3 ^ (~b4 & b0);
        a[4] = b4 ^ (~b0 & b1);
        a[5] = b5 ^ (~b6 & b7);
        a[6] = b6 ^ (~b7 & b8);
        a[7] = b7 ^ (~b8 & b9);
        a[8] = b8 ^ (~b9 & b5);
        a[9] = b9 ^ (~b5 & b6);
        a[10] = b10 ^ (~b11 & b12);
        a[11] = b11 ^ (~b12 & b13);
        a[12] = b12 ^ (~b13 & b14);
        a[13] = b13 ^ (~b14 & b10);
        a[14] = b14 ^ (~b10 & b11);
        a[15] = b15 ^ (~b16 & b17);
        a[16] = b16 ^ (~b17 & b18);
        a[17] = b17 ^ (~b18 & b19);
        a[18] = b18 ^ (~b19 & b15);
        a[19] = b19 ^ (~b15 & b16);
        a[20] = b20 ^ (~b21 & b22);
        a[21] = b21 ^ (~b22 & b23);
        a[22] = b22 ^ (~b23 & b24);
        a[23] = b23 ^ (~b24 & b20);
        a[24] = b24 ^ (~b20 & b21);

        // iota
        a[0] ^= ROUND_CONSTANTS[r];
    }
}

// SHA3-256(0x07 || words), where words holds BLAKE3(header), the nonce and the context. The
// digest is returned as four 64-bit words, most significant first, so that they compare like the
// 256-bit number.
static void sha3_outer(ulong digest[4], const uint words[24])
{
    ulong a[25];

    for (int i = 0; i < 25; i++)
        a[i] = 0;

    // 97 message bytes: the 0x07 tag, then 96 bytes that sit one byte off the lane boundaries.
    // Lane j holds the last byte of word 2j - 1, word 2j and the first three bytes of word 2j + 1.
    a[0] = 0x07ul | ((ulong)words[0] << 8) | ((ulong)words[1] << 40);
    for (int j = 1; j < 12; j++)
        a[j] = (ulong)(words[2 * j - 1] >> 24) | ((ulong)words[2 * j] << 8) |
               ((ulong)words[2 * j + 1] << 40);
    a[12] = (ulong)(words[23] >> 24);

    // SHA3 suffix and padding: 0x06 in byte 97 and 0x80 in byte 135, the last of the 136-byte rate.
    a[12] ^= 0x06ul << 8;
    a[16] ^= 0x80ul << 56;

    keccak_f1600(a);

    for (int i = 0; i < 4; i++)
        digest[i] = as_ulong(as_uchar8(a[i]).s76543210);
}

// ---------------------------------------------------------------- proof of work

static void pow_hash(ulong digest[4], __constant const uint *header,
                     __constant const uint *context, ulong counter)
{
    uint words[24];

    blake3_header(words, header, counter);
    for (int i = 0; i < 6; i++)
        words[8 + i] = header[i];
    words[14] = (uint)counter;
    words[15] = (uint)(counter >> 32);
    for (int i = 0; i < 8; i++)
        words[16 + i] = context[i];
    sha3_outer(digest, words);
}

// digest <= target, both most significant word first.
static int meets_target(const ulong digest[4], const ulong target[4])
{
    for (int i = 0; i < 4; i++) {
        if (digest[i] != target[i])
            return digest[i] < target[i];
    }
    return 1;
}

// Tries one counter per work item. hits[0] counts every hit, also those that no longer fit.
// hits[1 .. 1 + capacity] receive the hits' offsets from first_counter, in no fixed order.
__kernel void search(__constant const uint *header, __constant const uint *context,
                     const ulong first_counter, __constant const ulong *target,
                     __global uint *hits, const uint capacity)
{
    const uint offset = (uint)get_global_id(0);
    const ulong limit[4] = {target[0], target[1], target[2], target[3]};
    ulong digest[4];

    pow_hash(digest, header, context, first_counter + offset);
    if (meets_target(digest, limit)) {
        const uint slot = atomic_inc(&hits[0]);
        if (slot < capacity)
            hits[1 + slot] = offset;
    }
}

// The two kernels below exist for checking: they expose the hash and the comparison that
// search uses.

__kernel void digests(__constant const uint *header, __constant const uint *context,
                      const ulong first_counter, __global ulong *out)
{
    const size_t i = get_global_id(0);
    ulong digest[4];

    pow_hash(digest, header, context, first_counter + i);
    for (int j = 0; j < 4; j++)
        out[4 * i + j] = digest[j];
}

// pairs holds a digest and then a target for each work item.
__kernel void compare(__global const ulong *pairs, __global uint *out)
{
    const size_t i = get_global_id(0);
    ulong digest[4];
    ulong target[4];

    for (int j = 0; j < 4; j++) {
        digest[j] = pairs[8 * i + j];
        target[j] = pairs[8 * i + 4 + j];
    }
    out[i] = meets_target(digest, target);
}
