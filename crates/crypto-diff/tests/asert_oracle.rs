//! Differential test of `core_types::asert` (`asert_next_target`, `compress`, `expand`) against
//! an independent `ruint` oracle implemented directly from
//! `rfcs/specs/wave2-tier1-consensus.md` §§3.3 and 3.3.1 (#86 section 3).
//!
//! Every expected value is computed by `ruint` and integer arithmetic from the specification,
//! never by calling `core_types`.

use core_types::asert::{asert_next_target, compress, expand};
use core_types::u256::U256;
use ruint::Uint;

type U256Ruint = Uint<256, 4>;
type U512Ruint = Uint<512, 8>;

const TARGET_SPACING_SECS: i128 = 120;
const HALF_LIFE_SECS: i128 = 172_800;
const RADIX: u128 = 1 << 16;

const FIXED_SEED_ASERT_CASES: usize = 250_000;
const FIXED_SEED_CODEC_CASES: usize = 100_000;

const EDGES: [u64; 3] = [0, 1, u64::MAX];

fn to_ruint256(v: &U256) -> U256Ruint {
    U256Ruint::from_limbs(v.0)
}

fn to_ruint512(v: &U256) -> U512Ruint {
    let [l0, l1, l2, l3] = v.0;
    U512Ruint::from_limbs([l0, l1, l2, l3, 0, 0, 0, 0])
}

fn from_ruint256(v: U256Ruint) -> U256 {
    U256(*v.as_limbs())
}

fn from_ruint512_low256(v: U512Ruint) -> U256 {
    let limbs = v.as_limbs();
    assert!(
        limbs[4..].iter().all(|&hi| hi == 0),
        "oracle result exceeded 256 bits: {v:?}"
    );
    U256([limbs[0], limbs[1], limbs[2], limbs[3]])
}

/// Oracle `asert_next_target_u256` written directly from
/// `rfcs/specs/wave2-tier1-consensus.md` §3.3.1 steps 1–7 using `ruint::Uint<512, 8>`.
fn oracle_asert_next_target(anchor: &U256, height_delta: u64, time_delta: i64) -> Option<U256> {
    let min_target = U512Ruint::from(1u64);
    let max_target = U512Ruint::from(1u64) << 252usize;
    let anchor_u512 = to_ruint512(anchor);

    if anchor_u512 < min_target || anchor_u512 > max_target {
        return None;
    }

    // Step 1: drift = time_delta - T * height_delta in signed >= 128-bit arithmetic.
    let drift: i128 = i128::from(time_delta) - TARGET_SPACING_SECS * i128::from(height_delta);

    // Step 2: q = floor(drift / H) and r = drift - q * H (Euclidean, 0 <= r < H).
    let q: i128 = drift.div_euclid(HALF_LIFE_SECS);
    let r: u128 = (drift - q * HALF_LIFE_SECS) as u128;

    // Step 3: frac = floor(r * 2^16 / H), 0 <= frac <= 65,535.
    let frac: u128 = (r * RADIX) / (HALF_LIFE_SECS as u128);

    // Step 4: poly = 2^16 + floor((195,766,423,245,049 * frac + 971,821,376 * frac^2
    //                              + 5,127 * frac^3 + 2^47) / 2^48).
    let f = U512Ruint::from(frac);
    let c1 = U512Ruint::from(195_766_423_245_049u128);
    let c2 = U512Ruint::from(971_821_376u128);
    let c3 = U512Ruint::from(5_127u128);
    let bias = U512Ruint::from(1u128 << 47);
    let poly_num = c1 * f + c2 * f * f + c3 * f * f * f + bias;
    let poly = U512Ruint::from(RADIX) + (poly_num >> 48usize);

    // Step 5: scaled = floor(anchor * poly / 2^16) in 512-bit arithmetic (product < 2^269).
    let scaled: U512Ruint = (anchor_u512 * poly) >> 16usize;

    // Step 6: shifted = scaled * 2^q for q >= 0 (saturating above MAX_TARGET),
    //         else floor(scaled / 2^(-q)).
    // Note: since anchor >= 1 and poly >= 2^16, scaled >= 1, so for q >= 253
    // scaled * 2^q >= 2^253 > MAX_TARGET = 2^252, and for q <= 252
    // scaled * 2^q < 2^253 * 2^252 = 2^505 < 2^512 (exact in Uint<512, 8>).
    let shifted: U512Ruint = if q >= 0 {
        if q > 252 {
            max_target
        } else {
            scaled << (q as usize)
        }
    } else {
        let neg_q: u128 = (-q) as u128;
        if neg_q >= 512 {
            U512Ruint::ZERO
        } else {
            scaled >> (neg_q as usize)
        }
    };

    // Step 7: expected_target_256 = min(MAX_TARGET, max(MIN_TARGET, shifted)).
    let clamped = shifted.max(min_target).min(max_target);
    Some(from_ruint512_low256(clamped))
}

/// Minimal big-endian byte length of a 256-bit integer (`0` for `0`, `1..=32` otherwise),
/// matching `AsertSpec.lean::byteLen` via `ruint::Uint::bit_len`.
fn oracle_byte_len(t: U256Ruint) -> usize {
    t.bit_len().div_ceil(8)
}

/// Oracle `compress(t)` from `rfcs/specs/wave2-tier1-consensus.md` §3.3 and `AsertSpec.lean`:
/// canonical compact 23-bit-mantissa encoding using `ruint` arithmetic.
fn oracle_compress_ruint(t: U256Ruint) -> u32 {
    let s = oracle_byte_len(t);
    let c_u256 = if s <= 3 {
        t << (8 * (3 - s))
    } else {
        t >> (8 * (s - 3))
    };
    let c = c_u256.as_limbs()[0] as u32;
    if c < (1 << 23) {
        c + ((s as u32) << 24)
    } else {
        (c >> 8) + (((s + 1) as u32) << 24)
    }
}

fn oracle_compress(target: &U256) -> u32 {
    oracle_compress_ruint(to_ruint256(target))
}

/// Unchecked raw expansion `mant * 256^(exp - 3)` in 512-bit `ruint` (so `exp` up to `34`
/// does not wrap 256 bits before the `MAX_TARGET` cap check).
fn oracle_expand_raw_u512(n_bits: u32) -> U512Ruint {
    let exp = (n_bits >> 24) as usize;
    let mant = U512Ruint::from(n_bits & 0x007f_ffff);
    if exp <= 3 {
        mant >> (8 * (3 - exp))
    } else if exp <= 64 {
        mant << (8 * (exp - 3))
    } else {
        U512Ruint::MAX
    }
}

/// Oracle `expand(n_bits)` enforcing `canonicalNBits(n_bits)` from
/// `rfcs/specs/wave2-tier1-consensus.md` §3.3:
/// `1 <= exp <= 32`, `mant != 0`, `(mant & 0x0080_0000) == 0`,
/// `compress(expand(n_bits)) == n_bits`, and `expand(n_bits) <= MAX_TARGET = 2^252`.
fn oracle_expand(n_bits: u32) -> Option<U256> {
    let exp = n_bits >> 24;
    let mant24 = n_bits & 0x00ff_ffff;
    if !(1..=32).contains(&exp) || mant24 == 0 || (mant24 & 0x0080_0000) != 0 {
        return None;
    }
    let expanded_u512 = oracle_expand_raw_u512(n_bits);
    let max_target_u512 = U512Ruint::from(1u64) << 252usize;
    if expanded_u512 == U512Ruint::ZERO || expanded_u512 > max_target_u512 {
        return None;
    }
    let limbs = expanded_u512.as_limbs();
    let expanded_u256 = U256Ruint::from_limbs([limbs[0], limbs[1], limbs[2], limbs[3]]);
    if oracle_compress_ruint(expanded_u256) != n_bits {
        return None;
    }
    Some(from_ruint256(expanded_u256))
}

/// SplitMix64: fixed, deterministic PRNG matching the style of `u256_oracle.rs`.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn limb(&mut self) -> u64 {
        let any = self.next();
        match self.next() % 4 {
            3 => any,
            edge => EDGES[edge as usize],
        }
    }

    /// Generates an unsigned 256-bit value of exact bit length `bits` (`0..=256`).
    fn u256_with_bit_len(&mut self, bits: usize) -> U256 {
        if bits == 0 {
            return U256::ZERO;
        }
        assert!(bits <= 256);
        let top_bit = bits - 1;
        let top_limb = top_bit / 64;
        let bit_in_limb = top_bit % 64;
        let mut limbs = [0u64; 4];
        for slot in limbs.iter_mut().take(top_limb) {
            *slot = self.limb();
        }
        let low_mask = if bit_in_limb == 0 {
            0
        } else {
            (1u64 << bit_in_limb) - 1
        };
        limbs[top_limb] = (1u64 << bit_in_limb) | (self.limb() & low_mask);
        U256(limbs)
    }

    /// Generates anchors across every bit length (`0..=256`), with emphasis on valid `[1, 2^252]`
    /// anchors of every bit length (`1..=253`) as well as out-of-range values (`0` and `> 2^252`).
    fn anchor(&mut self) -> U256 {
        match self.next() % 16 {
            0 => U256::ZERO,
            1 => U256([0, 0, 0, 1 << 60]), // exact MAX_TARGET = 2^252
            2 => U256([1, 0, 0, 1 << 60]), // MAX_TARGET + 1 (out of range)
            3 => {
                // Out-of-range bit lengths 253..=256 (> 2^252)
                let bits = 253 + (self.next() % 4) as usize;
                let v = self.u256_with_bit_len(bits);
                if bits == 253 && v == U256([0, 0, 0, 1 << 60]) {
                    U256([1, 0, 0, 1 << 60])
                } else {
                    v
                }
            }
            _ => {
                // Valid bit lengths 1..=252, or exact 2^252 (bit length 253)
                let bits = 1 + (self.next() % 253) as usize;
                if bits == 253 {
                    U256([0, 0, 0, 1 << 60])
                } else {
                    self.u256_with_bit_len(bits)
                }
            }
        }
    }
}

#[test]
fn asert_every_frac_0_to_65535_matches_ruint() {
    // Anchor = 2^200 + 0x1234_5678_9abc_def1: well above 2^16 (and well below 2^252 so q = 0
    // never clamps), so changing `poly` by even 1 changes `floor(anchor * poly / 2^16)` by at
    // least `2^184`. Also test `anchor = 2^64` where `scaled = poly * 2^48` directly.
    let anchors = [
        U256([0, 1, 0, 0]),
        U256([0x1234_5678_9abc_def1, 0, 0, 1 << 8]),
        U256([u64::MAX, u64::MAX, u64::MAX, (1 << 59) - 1]),
    ];

    for frac in 0u128..=65_535 {
        // Choose remainder r = ceil(frac * H / 2^16) so floor(r * 2^16 / H) == frac.
        let r = (frac * (HALF_LIFE_SECS as u128)).div_ceil(RADIX);
        assert!(r < HALF_LIFE_SECS as u128);
        assert_eq!(
            (r * RADIX) / (HALF_LIFE_SECS as u128),
            frac,
            "remainder {r} did not map back to frac {frac}"
        );

        let r_i64 = r as i64;
        // Positive drift (q = 0, height_delta = 0, time_delta = r) and negative drift
        // (q = -1, height_delta = 1_440 where 120 * 1_440 = H, time_delta = r) both hit `frac`.
        for (height_delta, time_delta) in [(0u64, r_i64), (1_440u64, r_i64)] {
            for anchor in &anchors {
                let expected = oracle_asert_next_target(anchor, height_delta, time_delta);
                let actual = asert_next_target(anchor, height_delta, time_delta);
                assert_eq!(
                    actual, expected,
                    "frac={frac}, r={r}, anchor={anchor:?}, hd={height_delta}, td={time_delta}"
                );
            }
        }
    }
}

#[test]
fn asert_fixed_seed_and_extremes_match_ruint() {
    let mut rng = Rng(0x517c_c1b7_2722_0a95);
    let mut total_cases = 0usize;

    let check = |total: &mut usize, anchor: U256, height_delta: u64, time_delta: i64| {
        let expected = oracle_asert_next_target(&anchor, height_delta, time_delta);
        let actual = asert_next_target(&anchor, height_delta, time_delta);
        assert_eq!(
            actual, expected,
            "anchor={anchor:?}, height_delta={height_delta}, time_delta={time_delta}"
        );
        *total += 1;
    };

    // 1. Anchors of every bit length 0..=256 (including 0, 1, 2^252, 2^252 + 1, 2^256 - 1).
    let mut bit_len_anchors = Vec::with_capacity(265);
    for bits in 0..=256 {
        bit_len_anchors.push(rng.u256_with_bit_len(bits));
    }
    bit_len_anchors.extend([
        U256::ZERO,
        U256::ONE,
        U256([0, 0, 0, 1 << 60]),
        U256([1, 0, 0, 1 << 60]),
        U256([u64::MAX, u64::MAX, u64::MAX, (1 << 60) - 1]),
        U256::MAX,
    ]);

    // Extremes of height_delta and time_delta across every bit-length anchor.
    let height_extremes: [u64; 7] = [
        0,
        1,
        1_440,
        (i64::MAX as u64) / 120,
        (i64::MAX as u64) / 120 + 1,
        u64::MAX - 1,
        u64::MAX,
    ];
    let time_extremes: [i64; 7] = [i64::MIN, i64::MIN + 1, -172_800, -1, 0, 1, i64::MAX];
    for &anchor in &bit_len_anchors {
        for &hd in &height_extremes {
            for &td in &time_extremes {
                check(&mut total_cases, anchor, hd, td);
            }
        }
    }

    // 2. Drift on both sides of every whole half-life k in -260..=260.
    //    For k >= 0: height_delta = 0, drift = k * H + offset.
    //    For k < 0: height_delta = (-k) * 1_440 (so -120 * hd = k * H), time_delta = offset.
    let offsets: [i64; 7] = [-3, -1, 0, 1, 3, 86_400, 172_799];
    let half_life_anchors = [
        U256::ZERO,
        U256::ONE,
        U256([3, 0, 0, 0]),
        U256([0, 1, 0, 0]),
        U256([0xfeed_face_cafe_beef, 0x0123_4567_89ab_cdef, 1, 0]),
        U256([u64::MAX, u64::MAX, u64::MAX, (1 << 60) - 1]),
        U256([0, 0, 0, 1 << 60]),
        U256([1, 0, 0, 1 << 60]),
    ];
    for k in -260i64..=260 {
        let (base_hd, base_td) = if k >= 0 {
            (0u64, k * 172_800)
        } else {
            ((-k as u64) * 1_440, 0i64)
        };
        for &off in &offsets {
            let td = base_td + off;
            for &anchor in &half_life_anchors {
                check(&mut total_cases, anchor, base_hd, td);
            }
            // Also pair each half-life boundary with a fresh random bit-length anchor and height_delta.
            let rand_anchor = rng.anchor();
            let extra_hd = rng.next() % 10_000;
            let adjusted_td = td.saturating_add((extra_hd as i64) * 120);
            check(
                &mut total_cases,
                rand_anchor,
                base_hd + extra_hd,
                adjusted_td,
            );
        }
    }

    // 3. At least 200,000 fixed-seed cases spanning all anchor bit lengths + out-of-range,
    //    half-lives -260..=+260, and height_delta / time_delta extremes.
    for _ in 0..FIXED_SEED_ASERT_CASES {
        let anchor = rng.anchor();
        let (hd, td) = match rng.next() % 8 {
            0 => {
                // Drift right around a half-life in [-260, +260]
                let k = (rng.next() % 521) as i64 - 260;
                let jitter = (rng.next() % 17) as i64 - 8;
                let hd = rng.next() % 1_000_000;
                let td = (hd as i64) * 120 + k * 172_800 + jitter;
                (hd, td)
            }
            1 => {
                // Random drift across [-260 * H, +260 * H]
                let k = (rng.next() % 521) as i64 - 260;
                let r = (rng.next() % 172_800) as i64;
                let hd = rng.next() % 5_000_000;
                let td = (hd as i64) * 120 + k * 172_800 + r;
                (hd, td)
            }
            2 => {
                // Large u64 height_delta values testing 128-bit drift product and wide negative q
                let hd = match rng.next() % 4 {
                    0 => u64::MAX - (rng.next() % 1024),
                    1 => (i64::MAX as u64) / 120 + (rng.next() % 2048) - 1024,
                    2 => 1_440u64.wrapping_mul(1u64 << 32) + (rng.next() % 4096) - 2048,
                    _ => rng.next(),
                };
                let td = rng.next() as i64;
                (hd, td)
            }
            3 => {
                // Extreme i64 time_delta values
                let hd = match rng.next() % 4 {
                    0 => 0,
                    1 => u64::MAX,
                    _ => rng.next() % 10_000,
                };
                let td = match rng.next() % 4 {
                    0 => i64::MIN + (rng.next() % 1024) as i64,
                    1 => i64::MAX - (rng.next() % 1024) as i64,
                    2 => 172_800i64 * (1i64 << 32) + (rng.next() % 2048) as i64 - 1024,
                    _ => -(172_800i64 * (1i64 << 32)) + (rng.next() % 2048) as i64 - 1024,
                };
                (hd, td)
            }
            _ => {
                // Consensus-scale heights and timestamps plus negative drifts
                let hd = rng.next() & ((1u64 << 43) - 1);
                let td = (rng.next() as i64) >> 20;
                (hd, td)
            }
        };
        check(&mut total_cases, anchor, hd, td);
    }

    assert!(
        total_cases >= 200_000,
        "expected at least 200,000 cases, ran {total_cases}"
    );
}

#[test]
fn compress_and_expand_match_ruint_at_exponents_0_to_34_and_fixed_seed() {
    let mut rng = Rng(0x243f_6a88_85a3_08d3);

    // 1. Every exponent from 0 to 34 for `expand`: boundary mantissas, sign-bit traps,
    //    non-minimal mantissas, low-byte round-trip failures, MAX_TARGET cap at exp = 32,
    //    and random 24-bit mantissas at each exponent.
    let edge_mantissas: [u32; 22] = [
        0x00_0000, 0x00_0001, 0x00_00ff, 0x00_0100, 0x00_7f00, 0x00_7fff, 0x00_8000, 0x00_8001,
        0x00_ff00, 0x00_ffff, 0x01_0000, 0x01_0001, 0x01_2345, 0x0f_ffff, 0x10_0000, 0x10_0001,
        0x7f_0000, 0x7f_0001, 0x7f_ff00, 0x7f_ffff, 0x80_0000, 0xff_ffff,
    ];

    for exp in 0u32..=34 {
        for &mant in &edge_mantissas {
            let n_bits = (exp << 24) | mant;
            let expected = oracle_expand(n_bits);
            assert_eq!(
                expand(n_bits),
                expected,
                "expand mismatch for exp={exp}, mant={mant:#08x} (n_bits={n_bits:#010x})"
            );
            if let Some(target) = expected {
                assert_eq!(
                    compress(&target),
                    n_bits,
                    "round-trip compress(expand({n_bits:#010x})) failed"
                );
                assert_eq!(
                    oracle_compress(&target),
                    n_bits,
                    "oracle round-trip failed for {n_bits:#010x}"
                );
            }
        }

        // 1,000 fixed-seed mantissas per exponent 0..=34
        for _ in 0..1_000 {
            let mant = (rng.next() as u32) & 0x00ff_ffff;
            let n_bits = (exp << 24) | mant;
            let expected = oracle_expand(n_bits);
            assert_eq!(
                expand(n_bits),
                expected,
                "random expand mismatch at exp={exp}, n_bits={n_bits:#010x}"
            );
        }
    }

    // 2. Every `compress` output exponent reachable across 256-bit inputs (`0..=33`, since
    //    `U256::ZERO` -> exp 0 and `[2^255, 2^256 - 1]` -> exp 33; exp 34 requires >= 2^263,
    //    which cannot fit in `U256` and is covered on `expand` above) and every bit length 0..=256.
    let mut seen_compress_exps = [false; 34];
    for bits in 0..=256 {
        for _ in 0..64 {
            let target = rng.u256_with_bit_len(bits);
            let expected_nbits = oracle_compress(&target);
            let actual_nbits = compress(&target);
            assert_eq!(
                actual_nbits, expected_nbits,
                "compress mismatch at bits={bits} for {target:?}"
            );
            let out_exp = (expected_nbits >> 24) as usize;
            assert!(out_exp <= 33);
            seen_compress_exps[out_exp] = true;

            assert_eq!(
                expand(actual_nbits),
                oracle_expand(expected_nbits),
                "expand(compress) mismatch for {target:?}"
            );
        }
    }
    assert!(
        seen_compress_exps.iter().all(|&seen| seen),
        "expected compress to exercise every output exponent 0..=33: {seen_compress_exps:?}"
    );

    // 3. Fixed-seed values for both `compress(U256)` and `expand(u32)` across the full u32 / U256 space.
    for _ in 0..FIXED_SEED_CODEC_CASES {
        let bits = (rng.next() % 257) as usize;
        let target = rng.u256_with_bit_len(bits);
        let expected_nbits = oracle_compress(&target);
        assert_eq!(
            compress(&target),
            expected_nbits,
            "fixed-seed compress mismatch for {target:?}"
        );
        assert_eq!(
            expand(expected_nbits),
            oracle_expand(expected_nbits),
            "fixed-seed expand(compress) mismatch for {target:?}"
        );

        let raw_nbits = rng.next() as u32;
        assert_eq!(
            expand(raw_nbits),
            oracle_expand(raw_nbits),
            "fixed-seed expand mismatch for {raw_nbits:#010x}"
        );
    }
}
