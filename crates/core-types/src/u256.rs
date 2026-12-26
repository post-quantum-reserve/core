//! Fixed-width 256-bit unsigned integer for difficulty targets, proof-of-work comparison and
//! chainwork (#86 section 3).
//!
//! Every operation is total: it never panics and never wraps silently, and it gives the same
//! result in debug and release builds. Overflow, underflow and division by zero return `None`.
//!
//! The loops are deliberately plain (schoolbook multiplication, one-bit-at-a-time division) so
//! the code stays easy to translate to Lean.
//!
//! Status: admitted only as the arithmetic inside rules that have a Lean spec and vectors, such as
//! `asert` and `chainwork` (`ARCHITECTURE.md` §8(a)). It has no spec of its own.

use core::cmp::Ordering;

/// 256-bit unsigned integer.
///
/// Limbs are **little-endian**: the value is
/// `limbs[0] + limbs[1]·2^64 + limbs[2]·2^128 + limbs[3]·2^192`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct U256(pub [u64; 4]);

/// Numeric order of two equally long little-endian limb arrays (most significant limb first).
pub(crate) fn cmp_limbs<const N: usize>(a: &[u64; N], b: &[u64; N]) -> Ordering {
    for i in (0..N).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    Ordering::Equal
}

/// Sum of two equally long little-endian limb arrays, or `None` if it needs more than `N` limbs.
pub(crate) fn checked_add_limbs<const N: usize>(a: &[u64; N], b: &[u64; N]) -> Option<[u64; N]> {
    let mut out = [0u64; N];
    let mut carry = 0u128;
    for i in 0..N {
        // At most 2·(2^64 - 1) + 1, so the carry is 0 or 1.
        let sum = a[i] as u128 + b[i] as u128 + carry;
        out[i] = sum as u64;
        carry = sum >> 64;
    }
    if carry == 0 {
        Some(out)
    } else {
        None
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_limbs(&self.0, &other.0)
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl U256 {
    pub const ZERO: U256 = U256([0; 4]);
    pub const ONE: U256 = U256([1, 0, 0, 0]);
    /// `2^256 - 1`.
    pub const MAX: U256 = U256([u64::MAX; 4]);

    /// Reads 32 big-endian bytes (`bytes[0]` is the most significant).
    pub fn from_be_bytes(bytes: &[u8; 32]) -> U256 {
        let mut out = [0u64; 4];
        for i in 0..4 {
            let mut limb = [0u8; 8];
            for j in 0..8 {
                limb[j] = bytes[8 * i + j];
            }
            out[3 - i] = u64::from_be_bytes(limb);
        }
        U256(out)
    }

    /// Writes 32 big-endian bytes (`bytes[0]` is the most significant).
    pub fn to_be_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let limb = self.0[3 - i].to_be_bytes();
            for j in 0..8 {
                out[8 * i + j] = limb[j];
            }
        }
        out
    }

    /// `self + other`, or `None` if it is `2^256` or more.
    pub fn checked_add(&self, other: &U256) -> Option<U256> {
        checked_add_limbs(&self.0, &other.0).map(U256)
    }

    /// `self - other`, or `None` if `other > self`.
    pub fn checked_sub(&self, other: &U256) -> Option<U256> {
        let mut out = [0u64; 4];
        let mut borrow = 0u128;
        for i in 0..4 {
            // Lend 2^64 to every limb; bit 64 of the result is still set iff it was not needed.
            let diff = (1u128 << 64) + self.0[i] as u128 - other.0[i] as u128 - borrow;
            out[i] = diff as u64;
            borrow = 1 - (diff >> 64);
        }
        if borrow == 0 {
            Some(U256(out))
        } else {
            None
        }
    }

    /// Full 512-bit product as `(high, low)`: `self · other = high·2^256 + low`.
    pub fn mul_wide(&self, other: &U256) -> (U256, U256) {
        let mut out = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                // At most (2^64 - 1)^2 + 2·(2^64 - 1) = 2^128 - 1, so this cannot overflow.
                let t = self.0[i] as u128 * other.0[j] as u128 + out[i + j] as u128 + carry;
                out[i + j] = t as u64;
                carry = t >> 64;
            }
            out[i + 4] = carry as u64;
        }
        (
            U256([out[4], out[5], out[6], out[7]]),
            U256([out[0], out[1], out[2], out[3]]),
        )
    }

    /// `(self / divisor, self mod divisor)`, or `None` if `divisor` is zero.
    ///
    /// Binary long division. The running remainder never exceeds the bits of `self` read so far,
    /// so shifting it left by one cannot lose a bit, even for divisors above `2^255`.
    pub fn div_rem(&self, divisor: &U256) -> Option<(U256, U256)> {
        if *divisor == U256::ZERO {
            return None;
        }
        let mut quotient = U256::ZERO;
        let mut remainder = U256::ZERO;
        for k in (0..256).rev() {
            (quotient, remainder) = self.div_step(divisor, k, quotient, remainder);
        }
        Some((quotient, remainder))
    }

    /// One pass of the long division in [`U256::div_rem`], for bit `k < 256` of `self`: appends
    /// that bit to the remainder, and subtracts the divisor and sets quotient bit `k` if it fits.
    ///
    /// A function of its own so that Kani can prove it for every input (`div_step_is_exact`).
    fn div_step(
        &self,
        divisor: &U256,
        k: usize,
        mut quotient: U256,
        mut remainder: U256,
    ) -> (U256, U256) {
        let (limb, bit) = (k / 64, k % 64);
        remainder = remainder.shl(1);
        remainder.0[0] += (self.0[limb] >> bit) & 1;
        if let Some(reduced) = remainder.checked_sub(divisor) {
            remainder = reduced;
            quotient.0[limb] += 1u64 << bit;
        }
        (quotient, remainder)
    }

    /// `self · 2^n mod 2^256`: bits shifted past the top are dropped, and `n >= 256` gives zero.
    pub fn shl(&self, n: u32) -> U256 {
        let limbs = (n / 64) as usize;
        let bits = n % 64;
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        for i in limbs..4 {
            let wide = (self.0[i - limbs] as u128) << bits;
            // The low `bits` bits of `wide` are zero and `carry < 2^bits`: no overflow.
            out[i] = wide as u64 + carry;
            carry = (wide >> 64) as u64;
        }
        U256(out)
    }

    /// `floor(self / 2^n)`; `n >= 256` gives zero.
    pub fn shr(&self, n: u32) -> U256 {
        let limbs = (n / 64) as usize;
        let bits = n % 64;
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        for i in (limbs..4).rev() {
            let wide = ((self.0[i] as u128) << 64) >> bits;
            // The high `bits` bits of `wide` are zero and `carry` uses only those: no overflow.
            out[i - limbs] = (wide >> 64) as u64 + carry;
            carry = wide as u64;
        }
        U256(out)
    }
}

/// Kani harnesses (Gate G3b). A harness is for every input unless its comment says "Bounded".
#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

    fn any_u256() -> U256 {
        U256(kani::any())
    }

    /// `(high, low)` 128-bit halves, so the checks use the compiler's own 128-bit arithmetic.
    fn halves(x: &U256) -> (u128, u128) {
        let [a, b, c, d] = x.0;
        ((d as u128) << 64 | c as u128, (b as u128) << 64 | a as u128)
    }

    /// Bit `k` of `x`, with bit 0 the least significant.
    fn bit(x: &U256, k: u32) -> bool {
        (x.0[(k / 64) as usize] >> (k % 64)) & 1 == 1
    }

    #[kani::proof]
    fn be_bytes_round_trip_and_position() {
        let bytes: [u8; 32] = kani::any();
        let value = U256::from_be_bytes(&bytes);
        assert_eq!(value.to_be_bytes(), bytes);
        // `bytes[31 - i]` holds bits 8i to 8i + 7.
        let i: usize = kani::any();
        kani::assume(i < 32);
        assert_eq!((value.0[i / 8] >> (8 * (i % 8))) as u8, bytes[31 - i]);

        let x = any_u256();
        assert_eq!(U256::from_be_bytes(&x.to_be_bytes()), x);
    }

    #[kani::proof]
    fn order_is_numeric() {
        let (a, b) = (any_u256(), any_u256());
        assert_eq!(a.cmp(&b), halves(&a).cmp(&halves(&b)));
        assert_eq!(a.partial_cmp(&b), Some(a.cmp(&b)));
    }

    #[kani::proof]
    fn checked_add_is_exact_and_sub_undoes_it() {
        let (a, b) = (any_u256(), any_u256());
        let ((ah, al), (bh, bl)) = (halves(&a), halves(&b));
        let (low, carry) = al.overflowing_add(bl);
        let high = ah
            .checked_add(bh)
            .and_then(|h| h.checked_add(carry as u128));
        let sum = a.checked_add(&b);
        assert_eq!(sum.map(|s| halves(&s)), high.map(|h| (h, low)));
        if let Some(s) = sum {
            assert_eq!(s.checked_sub(&b), Some(a));
        }
    }

    #[kani::proof]
    fn checked_sub_is_exact_and_add_undoes_it() {
        let (a, b) = (any_u256(), any_u256());
        let ((ah, al), (bh, bl)) = (halves(&a), halves(&b));
        let (low, borrow) = al.overflowing_sub(bl);
        let high = ah
            .checked_sub(bh)
            .and_then(|h| h.checked_sub(borrow as u128));
        let difference = a.checked_sub(&b);
        assert_eq!(difference.map(|d| halves(&d)), high.map(|h| (h, low)));
        if let Some(d) = difference {
            assert_eq!(d.checked_add(&b), Some(a));
        }
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn shl_moves_every_bit() {
        let x = any_u256();
        let n: u32 = kani::any();
        let k: u32 = kani::any();
        kani::assume(k < 256);
        assert_eq!(bit(&x.shl(n), k), k >= n && bit(&x, k - n));
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn shr_moves_every_bit() {
        let x = any_u256();
        let n: u32 = kani::any();
        let k: u32 = kani::any();
        kani::assume(k < 256);
        assert_eq!(bit(&x.shr(n), k), n < 256 - k && bit(&x, k + n));
    }

    #[kani::proof]
    #[kani::solver(kissat)]
    fn mul_wide_never_overflows() {
        let _ = any_u256().mul_wide(&any_u256());
    }

    /// The exact product by any factor below `2^17`. The ASERT factor is always below that
    /// (`asert_next_target`, step 4).
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(kissat)]
    fn mul_wide_by_an_asert_factor_is_exact() {
        let x = any_u256();
        let factor: u64 = kani::any();
        kani::assume(factor < 1 << 17);
        let (high, low) = x.mul_wide(&U256([factor, 0, 0, 0]));
        // x·factor = even + odd·2^64, from limbs 0 and 2 and from limbs 1 and 3 of `x`. Each
        // limb product is below 2^81, so the two inside `even`, and those inside `odd`, are apart.
        let product = |limb: usize| x.0[limb] as u128 * factor as u128;
        let (even_low, even_high) = (product(0), product(2));
        let (odd_low, odd_high) = (product(1), product(3));
        let (expected_low, carry) = even_low.overflowing_add(odd_low << 64);
        let (expected_high, over) =
            (even_high + (odd_low >> 64) + carry as u128).overflowing_add(odd_high << 64);
        let expected_top = (odd_high >> 64) + over as u128;
        assert!(halves(&low) == (expected_high, expected_low));
        assert!(halves(&high) == (0, expected_top));
    }

    /// Bounded: exact 512-bit products for any `x`, but only for the listed powers of two, which
    /// put a factor bit at the bottom, inside and at the top of every limb. For two arbitrary
    /// factors Kani proves only that nothing overflows: the exact product takes too long.
    #[kani::proof]
    #[kani::unwind(33)]
    fn mul_wide_by_power_of_two_is_a_shift() {
        let x = any_u256();
        for i in 0..4 {
            for bit in [0, 1, 37, 63] {
                let mut factor = U256::ZERO;
                factor.0[i] = 1 << bit;
                let shift = 64 * i as u32 + bit;
                let (high, low) = x.mul_wide(&factor);
                assert_eq!(low, x.shl(shift));
                assert_eq!(high, x.shr(256 - shift));
            }
        }
    }

    /// One pass of the division loop is exact, for every input the loop can give it.
    ///
    /// Before the pass for bit `k`, with `m = k + 1` and `c` the quotient bit the pass sets:
    /// - `read = floor(n / 2^m)` is the part of `n` read so far, and `read = P + r` with `r < d`;
    /// - bits `k` and below of the quotient are zero, so it is `Q·2^m`.
    ///
    /// Proved here: the pass changes only bit `k` of the quotient, and afterwards
    /// `2·read + (bit k of n) = (2P + c·d) + r'` with `r' < d`, and nothing overflows.
    ///
    /// The Lean proof in `verification/rules-aeneas` covers the whole loop. Here,
    /// `div_rem_runs_every_pass_in_order` proves that `div_rem` starts with `Q = r = 0` and runs
    /// the pass for `k = 255` down to 0, each on the last one's output. The rest is an argument
    /// that Kani does not check: with `read = P = 0` at the start, `P = Q·d` stays true, because
    /// `2Q·d + c·d = (2Q + c)·d`, and `2·read + (bit k of n)` is `floor(n / 2^k)`. So it ends
    /// with `n = q·d + r` and `r < d`, which only the true quotient and remainder satisfy.
    #[kani::proof]
    #[kani::unwind(33)]
    fn div_step_is_exact() {
        let (n, d, q, r) = (any_u256(), any_u256(), any_u256(), any_u256());
        let k: u32 = kani::any();
        kani::assume(k < 256 && !bit(&q, k));
        // `read` stands for `floor(n / 2^m)`. It is below 2^255, because `m >= 1`.
        let (read, p) = (any_u256(), any_u256());
        kani::assume(!bit(&read, 255) && r < d && p.checked_add(&r) == Some(read));

        let (q_next, r_next) = n.div_step(&d, k as usize, q, r);

        let c = bit(&q_next, k);
        let p_next = p.shl(1).checked_add(if c { &d } else { &U256::ZERO });
        let sum = p_next.and_then(|p_next| p_next.checked_add(&r_next));
        let mut read_next = read.shl(1);
        read_next.0[0] |= bit(&n, k) as u64;
        let mut q_expected = q;
        q_expected.0[(k / 64) as usize] |= (c as u64) << (k % 64);
        assert!(sum == Some(read_next) && r_next < d && q_next == q_expected);
    }

    /// The next pass that `div_rem` must run, plus one, and what it must be given: `n`, `d`, and
    /// the last pass's quotient and remainder.
    static NEXT_PASS: AtomicU64 = AtomicU64::new(256);
    static GIVEN: [[AtomicU64; 4]; 4] = [const { [const { AtomicU64::new(0) }; 4] }; 4];

    fn store(to: &[AtomicU64; 4], x: &U256) {
        to[0].store(x.0[0], Relaxed);
        to[1].store(x.0[1], Relaxed);
        to[2].store(x.0[2], Relaxed);
        to[3].store(x.0[3], Relaxed);
    }

    /// Limb by limb, because `==` on arrays costs the solver a loop over 32 bytes.
    fn holds(from: &[AtomicU64; 4], x: &U256) -> bool {
        from[0].load(Relaxed) == x.0[0]
            && from[1].load(Relaxed) == x.0[1]
            && from[2].load(Relaxed) == x.0[2]
            && from[3].load(Relaxed) == x.0[3]
    }

    /// Stands in for `div_step`: checks what it is given and answers anything at all.
    fn any_pass(n: &U256, d: &U256, k: usize, q: U256, r: U256) -> (U256, U256) {
        assert!(NEXT_PASS.load(Relaxed) == k as u64 + 1);
        assert!(holds(&GIVEN[0], n) && holds(&GIVEN[1], d));
        assert!(holds(&GIVEN[2], &q) && holds(&GIVEN[3], &r));
        let (q, r) = (any_u256(), any_u256());
        store(&GIVEN[2], &q);
        store(&GIVEN[3], &r);
        NEXT_PASS.store(k as u64, Relaxed);
        (q, r)
    }

    /// `div_rem` runs `div_step` once per bit, from bit 255 down to bit 0, on the same `n` and `d`.
    /// The first pass gets zeros, each later one gets what the last one gave, and the last one's
    /// output is the answer. This holds whatever a pass answers, so nothing here depends on
    /// `div_step`.
    #[kani::proof]
    #[kani::unwind(257)]
    #[kani::stub(U256::div_step, any_pass)]
    fn div_rem_runs_every_pass_in_order() {
        let (n, d) = (any_u256(), any_u256());
        store(&GIVEN[0], &n);
        store(&GIVEN[1], &d);
        assert!(match n.div_rem(&d) {
            None => d == U256::ZERO,
            Some((q, r)) =>
                NEXT_PASS.load(Relaxed) == 0 && holds(&GIVEN[2], &q) && holds(&GIVEN[3], &r),
        });
    }

    /// No panic or overflow in the whole division for any input, and `None` only for a zero
    /// divisor. For the result, see `div_step_is_exact`.
    #[kani::proof]
    #[kani::unwind(257)]
    #[kani::solver(kissat)]
    fn div_rem_never_panics() {
        let (a, b) = (any_u256(), any_u256());
        assert_eq!(a.div_rem(&b).is_none(), b == U256::ZERO);
    }
}

/// Expected values below are worked by hand from powers of two. `crates/crypto-diff` compares
/// the same operations with the independent `ruint` crate.
#[cfg(test)]
mod tests {
    use super::*;

    const M: u64 = u64::MAX;
    const TOP: u64 = 1 << 63;

    /// `2^n`, built without `shl`.
    fn pow2(n: usize) -> U256 {
        let mut limbs = [0u64; 4];
        limbs[n / 64] = 1 << (n % 64);
        U256(limbs)
    }

    #[test]
    fn big_endian_bytes_round_trip() {
        // 0x0001..1f: byte i holds i, so the top limb is 0x0001020304050607.
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = i as u8;
        }
        let value = U256([
            0x1819_1a1b_1c1d_1e1f,
            0x1011_1213_1415_1617,
            0x0809_0a0b_0c0d_0e0f,
            0x0001_0203_0405_0607,
        ]);
        assert_eq!(U256::from_be_bytes(&bytes), value);
        assert_eq!(value.to_be_bytes(), bytes);

        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(U256::from_be_bytes(&one), U256::ONE);
        assert_eq!(U256::ONE.to_be_bytes(), one);
    }

    #[test]
    fn order_is_numeric_not_limb_lexicographic() {
        // Ascending; a derived Ord on little-endian limbs would misplace most of these.
        let ascending = [
            U256::ZERO,
            U256::ONE,
            U256([M, 0, 0, 0]),
            U256([0, 1, 0, 0]),
            U256([1, 1, 0, 0]),
            U256([M, M, 0, 0]),
            U256([0, 0, 1, 0]),
            U256([M, M, M, 0]),
            U256([0, 0, 0, 1]),
            U256([M, M, M, M - 1]),
            U256([0, 0, 0, M]),
            U256::MAX,
        ];
        for (i, a) in ascending.iter().enumerate() {
            for (j, b) in ascending.iter().enumerate() {
                assert_eq!(a.cmp(b), i.cmp(&j), "{a:?} vs {b:?}");
                assert_eq!(a.partial_cmp(b), Some(i.cmp(&j)));
            }
        }
    }

    #[test]
    fn add_and_sub_cross_every_limb_boundary() {
        // (2^64k - 1) + 1 = 2^64k, and back.
        let cases = [
            (U256([M, 0, 0, 0]), U256([0, 1, 0, 0])),
            (U256([M, M, 0, 0]), U256([0, 0, 1, 0])),
            (U256([M, M, M, 0]), U256([0, 0, 0, 1])),
        ];
        for (below, power) in cases {
            assert_eq!(below.checked_add(&U256::ONE), Some(power));
            assert_eq!(U256::ONE.checked_add(&below), Some(power));
            assert_eq!(power.checked_sub(&U256::ONE), Some(below));
            assert_eq!(power.checked_sub(&below), Some(U256::ONE));
            assert_eq!(below.checked_sub(&power), None);
        }
        // Limbs with no carry stay independent.
        let a = U256([1, 2, 3, 4]);
        let b = U256([10, 20, 30, 40]);
        assert_eq!(a.checked_add(&b), Some(U256([11, 22, 33, 44])));
        assert_eq!(b.checked_sub(&a), Some(U256([9, 18, 27, 36])));
        // A limb that is full and also receives a carry: (2^128 - 1)·2 = 2^129 - 2.
        let full = U256([M, M, 0, 0]);
        assert_eq!(full.checked_add(&full), Some(U256([M - 1, M, 1, 0])));
        assert_eq!(U256([M - 1, M, 1, 0]).checked_sub(&full), Some(full));
    }

    #[test]
    fn add_and_sub_limits() {
        let max_less_one = U256([M - 1, M, M, M]);
        assert_eq!(max_less_one.checked_add(&U256::ONE), Some(U256::MAX));
        assert_eq!(U256::MAX.checked_add(&U256::ZERO), Some(U256::MAX));
        assert_eq!(U256::MAX.checked_add(&U256::ONE), None);
        assert_eq!(pow2(255).checked_add(&pow2(255)), None);
        assert_eq!(U256::ZERO.checked_sub(&U256::ZERO), Some(U256::ZERO));
        assert_eq!(U256::MAX.checked_sub(&U256::MAX), Some(U256::ZERO));
        assert_eq!(U256::ZERO.checked_sub(&U256::ONE), None);
        assert_eq!(max_less_one.checked_sub(&U256::MAX), None);
    }

    #[test]
    fn mul_wide_places_every_limb_product() {
        // 2^64i · 2^64j = 2^64(i + j).
        for i in 0..4 {
            for j in 0..4 {
                let (high, low) = pow2(64 * i).mul_wide(&pow2(64 * j));
                let expected = if i + j < 4 {
                    (U256::ZERO, pow2(64 * (i + j)))
                } else {
                    (pow2(64 * (i + j - 4)), U256::ZERO)
                };
                assert_eq!((high, low), expected, "i={i} j={j}");
            }
        }
    }

    #[test]
    fn mul_wide_carries() {
        // (2^64 - 1)^2 = 2^128 - 2^65 + 1.
        let m = U256([M, 0, 0, 0]);
        assert_eq!(m.mul_wide(&m), (U256::ZERO, U256([1, M - 1, 0, 0])));
        // (2^256 - 1)^2 = (2^256 - 2)·2^256 + 1.
        let expected = (U256([M - 1, M, M, M]), U256::ONE);
        assert_eq!(U256::MAX.mul_wide(&U256::MAX), expected);
        // (2^256 - 1)·2 = 1·2^256 + (2^256 - 2).
        let expected = (U256::ONE, U256([M - 1, M, M, M]));
        assert_eq!(U256::MAX.mul_wide(&U256([2, 0, 0, 0])), expected);
        // (1 + 2·2^64)(3 + 5·2^64) = 3 + 11·2^64 + 10·2^128.
        let (high, low) = U256([1, 2, 0, 0]).mul_wide(&U256([3, 5, 0, 0]));
        assert_eq!((high, low), (U256::ZERO, U256([3, 11, 10, 0])));
        assert_eq!(U256::MAX.mul_wide(&U256::ZERO), (U256::ZERO, U256::ZERO));
    }

    #[test]
    fn div_rem_by_zero_is_none() {
        assert_eq!(U256::MAX.div_rem(&U256::ZERO), None);
        assert_eq!(U256::ZERO.div_rem(&U256::ZERO), None);
    }

    #[test]
    fn div_rem_hand_worked() {
        let small = |v| U256([v, 0, 0, 0]);
        let cases = [
            // 100 = 7·14 + 2
            (small(100), small(7), small(14), small(2)),
            // Divisor one below, equal to and one above the dividend.
            (small(100), small(99), small(1), small(1)),
            (small(100), small(100), small(1), small(0)),
            (small(100), small(101), small(0), small(100)),
            (U256::ZERO, U256::MAX, U256::ZERO, U256::ZERO),
            (U256::MAX, U256::ONE, U256::MAX, U256::ZERO),
            (U256::MAX, U256::MAX, U256::ONE, U256::ZERO),
            // 2^256 - 1 = 3·0x5555...
            (
                U256::MAX,
                small(3),
                U256([0x5555_5555_5555_5555; 4]),
                small(0),
            ),
            // Divisor above 2^255: 2^256 - 1 = 1·(2^255 + 1) + (2^255 - 2)
            (
                U256::MAX,
                U256([1, 0, 0, TOP]),
                small(1),
                U256([M - 1, M, M, TOP - 1]),
            ),
            // 2^192 = 2^64·(2^128 - 1) + 2^64
            (pow2(192), U256([M, M, 0, 0]), pow2(64), pow2(64)),
            // 2^255 = (2^64 - 1)·(2^191 + 1) + (2^191 - 2^64 + 1). Estimating the quotient
            // from the leading limbs gives 2^64, one too many.
            (
                pow2(255),
                U256([1, 0, TOP, 0]),
                small(M),
                U256([1, M, TOP - 1, 0]),
            ),
        ];
        for (n, d, q, r) in cases {
            assert_eq!(n.div_rem(&d), Some((q, r)), "{n:?} / {d:?}");
        }
    }

    #[test]
    fn shifts_at_every_boundary() {
        // Bits 0, 63, 192 and 255 are set; each row is where they land.
        let x = U256([TOP + 1, 0, 0, TOP + 1]);
        let rows = [
            (0, x, x),
            (1, U256([2, 1, 0, 2]), U256([1 << 62, 0, TOP, 1 << 62])),
            (63, U256([TOP, 1 << 62, 0, TOP]), U256([1, 0, 2, 1])),
            (64, U256([0, TOP + 1, 0, 0]), U256([0, 0, TOP + 1, 0])),
            (65, U256([0, 2, 1, 0]), U256([0, TOP, 1 << 62, 0])),
            (255, U256([0, 0, 0, TOP]), U256::ONE),
            (256, U256::ZERO, U256::ZERO),
            (257, U256::ZERO, U256::ZERO),
            (u32::MAX, U256::ZERO, U256::ZERO),
        ];
        for (n, left, right) in rows {
            assert_eq!(x.shl(n), left, "shl {n}");
            assert_eq!(x.shr(n), right, "shr {n}");
        }
    }

    #[test]
    fn shifts_combine_neighbouring_limbs() {
        // Every limb is non-zero, so a shifted limb and the bits carried into it are both
        // non-zero in many rows. Each limb is worked by hand, e.g. 3·2^64 >> 1 = 2^64 + 2^63.
        let x = U256([1, 3, 5, 7]);
        let rows = [
            (1, [2, 6, 10, 14], [TOP, TOP + 1, TOP + 2, 3]),
            (63, [TOP, TOP, TOP + 1, TOP + 2], [6, 10, 14, 0]),
            (64, [0, 1, 3, 5], [3, 5, 7, 0]),
            (65, [0, 2, 6, 10], [TOP + 1, TOP + 2, 3, 0]),
            (127, [0, TOP, TOP, TOP + 1], [10, 14, 0, 0]),
            (128, [0, 0, 1, 3], [5, 7, 0, 0]),
            (129, [0, 0, 2, 6], [TOP + 2, 3, 0, 0]),
            (191, [0, 0, TOP, TOP], [14, 0, 0, 0]),
            (192, [0, 0, 0, 1], [7, 0, 0, 0]),
            (193, [0, 0, 0, 2], [3, 0, 0, 0]),
        ];
        for (n, left, right) in rows {
            assert_eq!(x.shl(n), U256(left), "shl {n}");
            assert_eq!(x.shr(n), U256(right), "shr {n}");
        }
    }

    #[test]
    fn default_is_zero() {
        assert_eq!(U256::default(), U256::ZERO);
    }

    #[test]
    fn shifts_move_a_single_bit_to_every_position() {
        for n in 0..256 {
            assert_eq!(U256::ONE.shl(n as u32), pow2(n));
            assert_eq!(pow2(255).shr(n as u32), pow2(255 - n));
        }
    }
}
