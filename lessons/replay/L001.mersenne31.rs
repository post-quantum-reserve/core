//! Division-free Mersenne31 (`p = 2^31 - 1`) prime field arithmetic matching `lean/mersenne31`.
//!
//! All operations avoid hardware integer division/modulo instructions and are differentially
//! tested against deterministic vectors exported from `lean/mersenne31` (`lake exe export-vectors`).

/// Mersenne31 prime modulus `p = 2^31 - 1 = 2_147_483_647`.
pub const P: u32 = (1u32 << 31) - 1;

/// 64-bit representation of `P` for 62-bit product folding.
pub const P_U64: u64 = P as u64;

/// Single bit-shift fold `(x & P) + (x >> 31)` (formally proven residue-preserving in `Mersenne31.reduceStep_mod`).
#[inline]
pub const fn reduce_step(x: u64) -> u64 {
    (x & P_U64) + (x >> 31)
}

/// Exact division-free reduction for any `x < 2^62` (proven equal to `x % P` in `Mersenne31.fastReduce_eq_mod`).
#[inline]
pub const fn fast_reduce(x: u64) -> u32 {
    debug_assert!(x < (1u64 << 62), "fast_reduce requires x < 2^62");
    let s1 = reduce_step(x);
    let s2 = reduce_step(s1);
    if s2 >= P_U64 {
        (s2 - P_U64) as u32
    } else {
        s2 as u32
    }
}

/// Canonical Mersenne31 addition for `a, b < P`.
#[inline]
pub const fn add(a: u32, b: u32) -> u32 {
    debug_assert!(a < P && b < P);
    let s = (a as u64) + (b as u64);
    if s >= P_U64 {
        (s - P_U64) as u32
    } else {
        s as u32
    }
}

/// Canonical Mersenne31 negation for `a < P`.
#[inline]
pub const fn neg(a: u32) -> u32 {
    debug_assert!(a < P);
    if a == 0 {
        0
    } else {
        P - a
    }
}

/// Canonical Mersenne31 subtraction for `a, b < P`.
#[inline]
pub const fn sub(a: u32, b: u32) -> u32 {
    debug_assert!(a < P && b < P);
    if b <= a {
        a - b
    } else {
        ((a as u64) + P_U64 - (b as u64)) as u32
    }
}

/// Canonical Mersenne31 multiplication for `a, b < P` via fast bit-shift reduction.
#[inline]
pub const fn mul(a: u32, b: u32) -> u32 {
    debug_assert!(a < P && b < P);
    fast_reduce((a as u64) * (b as u64))
}

/// Square-and-multiply exponentiation in `GF(2^31 - 1)`.
pub const fn pow(mut base: u32, mut exp: u32) -> u32 {
    debug_assert!(base < P);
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

/// Multiplicative inverse `a^(P - 2) mod P` via Fermat's Little Theorem (`None` for `a == 0`).
pub const fn inv(a: u32) -> Option<u32> {
    debug_assert!(a < P);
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
}
