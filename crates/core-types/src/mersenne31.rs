//! Division-free Mersenne31 (`p = 2^31 - 1`) prime field arithmetic matching `lean/mersenne31`.
//!
//! All operations avoid hardware integer division/modulo instructions and are differentially
//! tested against deterministic vectors exported from `lean/mersenne31` (`lake exe export-vectors`).
//!
//! # Canonical encodings (decoding boundary)
//!
//! Arithmetic functions in this module accept any `u32` and silently [`canonicalize`] it, so
//! release builds never corrupt field state. That leniency is **only** for internal arithmetic.
//! Every serialization, network, or consensus decoding boundary MUST use [`from_canonical`] and
//! reject `a >= P`. Otherwise distinct encodings (`0` / `P`, or `1` / `2^31` / `u32::MAX`)
//! would decode to the same field element, a malleability vector forbidden by
//! `ARCHITECTURE.md` (A5, canonical encodings).

/// Mersenne31 prime modulus `p = 2^31 - 1 = 2_147_483_647`.
pub const P: u32 = (1u32 << 31) - 1;

/// 64-bit representation of `P` for 62-bit product folding.
pub const P_U64: u64 = P as u64;

/// Exact division-free canonicalization of any `u32` modulo `P = 2^31 - 1`.
///
/// Always returns a canonical representative in `[0, P - 1]` in both debug and release builds.
#[inline]
pub const fn canonicalize(a: u32) -> u32 {
    let r = (a & P) + (a >> 31);
    if r >= P {
        r - P
    } else {
        r
    }
}

/// Returns `true` iff `a` is already a canonical field representative (`a < P`).
#[inline]
pub const fn is_canonical(a: u32) -> bool {
    a < P
}

/// Strict decoder for serialization / consensus boundaries: returns `Some(a)` iff `a < P`.
///
/// Unlike [`canonicalize`], this **rejects** non-canonical encodings so that every field element
/// has exactly one valid wire representation (see module docs, "Canonical encodings").
#[inline]
pub const fn from_canonical(a: u32) -> Option<u32> {
    if a < P {
        Some(a)
    } else {
        None
    }
}

/// Single bit-shift fold `(x & P) + (x >> 31)` (formally proven residue-preserving in `Mersenne31.reduceStep_mod`).
#[inline]
pub const fn reduce_step(x: u64) -> u64 {
    (x & P_U64) + (x >> 31)
}

/// Exact division-free reduction for any `x: u64` (Lean model `Mersenne31.fastReduce3` proven
/// equal to `x % P` for all `x < 2^64` in `Mersenne31.fastReduce3_eq_mod` and equal to 2-fold
/// `fastReduce` on `x < 2^62` in `Mersenne31.fastReduce3_eq_fastReduce`; Rust correspondence
/// `[tested]`).
#[inline]
pub const fn fast_reduce(x: u64) -> u32 {
    let s1 = reduce_step(x);
    let s2 = reduce_step(s1);
    let s3 = reduce_step(s2);
    if s3 >= P_U64 {
        (s3 - P_U64) as u32
    } else {
        s3 as u32
    }
}

/// Canonical Mersenne31 addition (inputs are canonicalized mod `P` in both debug and release builds).
#[inline]
pub const fn add(a: u32, b: u32) -> u32 {
    let a = canonicalize(a);
    let b = canonicalize(b);
    let s = (a as u64) + (b as u64);
    if s >= P_U64 {
        (s - P_U64) as u32
    } else {
        s as u32
    }
}

/// Canonical Mersenne31 negation (input is canonicalized mod `P` in both debug and release builds).
#[inline]
pub const fn neg(a: u32) -> u32 {
    let a = canonicalize(a);
    if a == 0 {
        0
    } else {
        P - a
    }
}

/// Canonical Mersenne31 subtraction (inputs are canonicalized mod `P` in both debug and release builds).
#[inline]
pub const fn sub(a: u32, b: u32) -> u32 {
    let a = canonicalize(a);
    let b = canonicalize(b);
    if b <= a {
        a - b
    } else {
        ((a as u64) + P_U64 - (b as u64)) as u32
    }
}

/// Canonical Mersenne31 multiplication via fast bit-shift reduction (release-safe for all `u32`).
#[inline]
pub const fn mul(a: u32, b: u32) -> u32 {
    let a = canonicalize(a);
    let b = canonicalize(b);
    fast_reduce((a as u64) * (b as u64))
}

/// Square-and-multiply exponentiation in `GF(2^31 - 1)` (release-safe for all `u32`).
///
/// Status: Rust-only prototype (tested in Rust; no Lean theorem or differential vectors yet —
/// do not call from consensus code until formalized under `ARCHITECTURE.md` §8).
pub const fn pow(base: u32, mut exp: u32) -> u32 {
    let mut base = canonicalize(base);
    let mut acc: u32 = 1;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = mul(acc, base);
        }
        base = mul(base, base);
        exp >>= 1;
    }
    acc
}

/// Multiplicative inverse `a^(P - 2) mod P` via Fermat's Little Theorem (`None` iff `a ≡ 0 mod P`).
///
/// Status: Rust-only prototype (tested in Rust; no Lean theorem or differential vectors yet —
/// do not call from consensus code until formalized under `ARCHITECTURE.md` §8).
pub const fn inv(a: u32) -> Option<u32> {
    let a = canonicalize(a);
    if a == 0 {
        None
    } else {
        Some(pow(a, P - 2))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_u64_field(line: &str, key: &str) -> u64 {
        let needle = format!("\"{key}\": ");
        let start = line
            .find(&needle)
            .unwrap_or_else(|| panic!("missing key {key} in line: {line}"))
            + needle.len();
        let rest = &line[start..];
        let end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        rest[..end]
            .parse::<u64>()
            .unwrap_or_else(|e| panic!("failed parsing {key} in {line}: {e}"))
    }

    #[test]
    fn rust_matches_lean4_verified_mersenne31_vectors() {
        let raw = include_str!("../../../vectors/mersenne31_vectors.json");

        let mut field_ops_checked = 0usize;
        let mut reductions_checked = 0usize;

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("\"modulus\":") {
                assert_eq!(extract_u64_field(trimmed, "modulus"), P_U64);
            } else if trimmed.starts_with("{\"label\":") && trimmed.contains("\"field_op") == false && trimmed.contains("\"add\":") {
                let a = extract_u64_field(trimmed, "a") as u32;
                let b = extract_u64_field(trimmed, "b") as u32;
                let exp_add = extract_u64_field(trimmed, "add") as u32;
                let exp_sub = extract_u64_field(trimmed, "sub") as u32;
                let exp_neg = extract_u64_field(trimmed, "neg_a") as u32;
                let exp_mul = extract_u64_field(trimmed, "mul") as u32;

                assert_eq!(add(a, b), exp_add, "add mismatch on {trimmed}");
                assert_eq!(sub(a, b), exp_sub, "sub mismatch on {trimmed}");
                assert_eq!(neg(a), exp_neg, "neg mismatch on {trimmed}");
                assert_eq!(mul(a, b), exp_mul, "mul mismatch on {trimmed}");
                assert_eq!(add(sub(a, b), b), a, "sub/add cancel failed on {trimmed}");
                if a != 0 {
                    let inv_a = inv(a).expect("non-zero element must invert");
                    assert_eq!(mul(a, inv_a), 1, "multiplicative inverse failed for a={a}");
                }
                field_ops_checked += 1;
            } else if trimmed.starts_with("{\"label\":") && trimmed.contains("\"fast_reduce\":") {
                let x = extract_u64_field(trimmed, "x");
                let exp_step = extract_u64_field(trimmed, "reduce_step");
                let exp_fast = extract_u64_field(trimmed, "fast_reduce") as u32;

                assert_eq!(reduce_step(x), exp_step, "reduce_step mismatch on {trimmed}");
                assert_eq!(fast_reduce(x), exp_fast, "fast_reduce mismatch on {trimmed}");
                assert_eq!(exp_fast as u64, x % P_U64, "mod equivalence failed on {trimmed}");
                reductions_checked += 1;
            }
        }

        assert_eq!(field_ops_checked, 10, "expected 10 Lean-verified field operation vectors");
        assert_eq!(reductions_checked, 8, "expected 8 Lean-verified reduction vectors");
    }

    #[test]
    fn non_canonical_inputs_never_corrupt_in_debug_or_release() {
        // Regression tests for PR #46 (@lihaoxi): non-canonical u32/u64 inputs
        // must produce exact canonical mod-P results in both debug and --release.
        assert_eq!(canonicalize(P), 0);
        assert_eq!(canonicalize(u32::MAX), 1);
        assert!(!is_canonical(P));
        assert!(is_canonical(P - 1));

        assert_eq!(inv(0), None);
        assert_eq!(inv(P), None);
        assert_eq!(inv(u32::MAX), Some(1));

        assert_eq!(add(u32::MAX, u32::MAX), 2);
        assert_eq!(neg(u32::MAX), P - 1);
        assert_eq!(sub(0, u32::MAX), P - 1);
        assert_eq!(mul(P, 12345), 0);
        assert_eq!(pow(P, 5), 0);

        for x in [0u64, P_U64, (1u64 << 62) - 1, 1u64 << 62, u64::MAX - 1, u64::MAX] {
            let r = fast_reduce(x);
            assert!(r < P, "fast_reduce({x}) = {r} is not canonical");
            assert_eq!(r as u64, x % P_U64, "fast_reduce({x}) mismatch");
        }
    }

    #[test]
    fn from_canonical_rejects_every_non_canonical_encoding() {
        assert_eq!(from_canonical(0), Some(0));
        assert_eq!(from_canonical(P - 1), Some(P - 1));
        for a in [P, P + 1, 1u32 << 31, u32::MAX - 1, u32::MAX] {
            assert_eq!(from_canonical(a), None, "non-canonical {a} must be rejected");
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn canonicalize_is_canonical_and_congruent() {
        let a: u32 = kani::any();
        let r = canonicalize(a);
        assert!(r < P);
        assert_eq!(r as u64, (a as u64) % P_U64);
    }

    #[kani::proof]
    fn from_canonical_accepts_iff_canonical() {
        let a: u32 = kani::any();
        assert_eq!(from_canonical(a).is_some(), a < P);
        if let Some(v) = from_canonical(a) {
            assert_eq!(v, a);
        }
    }

    #[kani::proof]
    fn reduce_step_preserves_residue() {
        let x: u64 = kani::any();
        assert_eq!(reduce_step(x) % P_U64, x % P_U64);
    }

    #[kani::proof]
    fn fast_reduce_full_u64_equals_mod() {
        let x: u64 = kani::any();
        let r = fast_reduce(x);
        assert!(r < P);
        assert_eq!(r as u64, x % P_U64);
    }

    #[kani::proof]
    fn add_canonical_and_exact() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        let (x, y) = (canonicalize(a) as u64, canonicalize(b) as u64);
        assert!(add(a, b) < P);
        assert_eq!(add(a, b) as u64, (x + y) % P_U64);
    }

    #[kani::proof]
    fn sub_canonical_and_exact() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        let (x, y) = (canonicalize(a) as u64, canonicalize(b) as u64);
        assert!(sub(a, b) < P);
        assert_eq!(sub(a, b) as u64, (x + P_U64 - y) % P_U64);
    }

    #[kani::proof]
    fn neg_canonical_and_exact() {
        let a: u32 = kani::any();
        let x = canonicalize(a) as u64;
        assert!(neg(a) < P);
        assert_eq!(neg(a) as u64, (P_U64 - x) % P_U64);
    }

    // Full-width exactness of `mul` against `(x * y) % P` did not finish
    // within the CI job budget: it needs a symbolic 62-bit multiplier
    // equivalence in one SAT instance. This harness proves exactness for a
    // full-width left operand and a bounded right operand. The remaining
    // pieces are covered separately: `canonicalize` is proven exact for
    // every `u32`, and `fast_reduce` is proven equal to `% P` for every
    // `u64`, which is the reduction `mul` applies to the product.
    #[kani::proof]
    fn mul_canonical_and_exact_small_operand() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        kani::assume(b < 256);
        let (x, y) = (canonicalize(a) as u64, canonicalize(b) as u64);
        assert!(mul(a, b) < P);
        assert_eq!(mul(a, b) as u64, (x * y) % P_U64);
    }

    // Companion to the small-operand harness above: the second operand is
    // drawn from 9-bit windows at the canonical boundary and at the top of
    // the `u32` range, so `canonicalize(b)` on non-canonical `b >= P` and
    // 62-bit products are exercised while `b` keeps only 9 free bits.
    #[kani::proof]
    fn mul_canonical_and_exact_boundary_operand() {
        let a: u32 = kani::any();
        let offset: u8 = kani::any();
        let high: bool = kani::any();
        let b = if high {
            u32::MAX - 255 + offset as u32
        } else {
            P - 128 + offset as u32
        };
        let (x, y) = (canonicalize(a) as u64, canonicalize(b) as u64);
        assert!(mul(a, b) < P);
        assert_eq!(mul(a, b) as u64, (x * y) % P_U64);
    }
}
