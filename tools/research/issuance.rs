// Standalone research probe for #190. It is outside the workspace.
// No node or wallet consumes its answers.
use std::io::{self, BufRead};

const CAP: u64 = 2_100_000_000_000_000;
const K: u128 = 2_629_800;

#[inline(never)]
pub fn accepts(h: u64, q: u64) -> bool {
    if q >= CAP {
        return false;
    }
    let d = u128::from(h) + K;
    let n = u128::from(CAP) * u128::from(h);
    u128::from(q) * d <= n && n < (u128::from(q) + 1) * d
}

#[inline(never)]
pub fn compute(h: u64) -> u64 {
    let n = u128::from(CAP) * u128::from(h);
    (n / (u128::from(h) + K)) as u64
}

fn check(h: u64) -> u64 {
    let q = compute(h);
    let gap = (u128::from(CAP) * K).div_ceil(u128::from(h) + K);
    assert_eq!(u128::from(q), u128::from(CAP) - gap);
    assert!(accepts(h, q));
    if q > 0 {
        assert!(!accepts(h, q - 1));
    }
    assert!(!accepts(h, q + 1));
    assert!(!accepts(h, CAP));
    assert!(!accepts(h, u64::MAX));
    q
}

fn main() {
    // Only the test runner supplies these decimal heights.
    for line in io::stdin().lock().lines() {
        let h: u64 = line.expect("read fixture").parse().expect("decimal height");
        let q = check(h);
        let subsidy = q - check(h.saturating_sub(1));
        println!("{h} {subsidy} {q}");
    }
    for i in 0..100_000u64 {
        check(i);
        check(u64::MAX - i);
        check(i.wrapping_mul(0x9e3779b97f4a7c15));
    }
    // #142, one atom early at height 6,253.
    let wrong = (u128::from(CAP) * 6253 + 128) / (6253 + K);
    assert_eq!(wrong, u128::from(compute(6253)) + 1);
    assert!(!accepts(6253, wrong as u64));
}
