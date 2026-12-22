//! Differential test of the zero-dependency `core_types` 256-bit kernel and chainwork against
//! the independent `ruint` crate (#86 section 3).
//!
//! Every expected value is computed by `ruint`, never by `core_types`. Inputs are every pair of
//! values whose limbs are all 0, 1 or `u64::MAX` (81² = 6,561 pairs), then 100,000 fixed-seed
//! pairs weighted towards those limbs.

use core_types::chainwork::{block_work, ChainWork};
use core_types::u256::U256;
use ruint::Uint;

type Oracle = Uint<256, 4>;

const RANDOM_PAIRS: usize = 100_000;
const EDGES: [u64; 3] = [0, 1, u64::MAX];

fn oracle(v: &U256) -> Oracle {
    Oracle::from_limbs(v.0)
}

fn kernel(v: Oracle) -> U256 {
    U256(*v.as_limbs())
}

/// SplitMix64: a fixed, seeded sequence, so every run sees the same cases.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Three limbs in four are 0, 1 or `u64::MAX`.
    fn limb(&mut self) -> u64 {
        let any = self.next();
        match self.next() % 4 {
            3 => any,
            edge => EDGES[edge as usize],
        }
    }

    /// Clears 0 to 3 top limbs, so sums, quotients and divisors of every size occur.
    fn u256(&mut self) -> U256 {
        let mut limbs = [self.limb(), self.limb(), self.limb(), self.limb()];
        let keep = 1 + (self.next() % 4) as usize;
        limbs[keep..].fill(0);
        U256(limbs)
    }
}

/// Calls `check` on every pair, with an rng for any further inputs.
fn for_each_pair(seed: u64, mut check: impl FnMut(&mut Rng, U256, U256)) {
    let mut rng = Rng(seed);
    let edge = |n: usize| {
        U256([
            EDGES[n % 3],
            EDGES[n / 3 % 3],
            EDGES[n / 9 % 3],
            EDGES[n / 27],
        ])
    };
    for i in 0..81 {
        for j in 0..81 {
            check(&mut rng, edge(i), edge(j));
        }
    }
    for _ in 0..RANDOM_PAIRS {
        let (a, b) = (rng.u256(), rng.u256());
        check(&mut rng, a, b);
    }
}

#[test]
fn bytes_and_order_match_ruint() {
    for_each_pair(1, |_, a, b| {
        let bytes = oracle(&a).to_be_bytes::<32>();
        assert_eq!(a.to_be_bytes(), bytes, "{a:?}");
        assert_eq!(U256::from_be_bytes(&bytes), a);
        assert_eq!(a.cmp(&b), oracle(&a).cmp(&oracle(&b)), "{a:?} {b:?}");
    });
}

#[test]
fn add_and_sub_match_ruint() {
    let (mut overflows, mut underflows) = (0, 0);
    for_each_pair(2, |_, a, b| {
        let sum = oracle(&a).checked_add(oracle(&b));
        let diff = oracle(&a).checked_sub(oracle(&b));
        overflows += sum.is_none() as usize;
        underflows += diff.is_none() as usize;
        assert_eq!(a.checked_add(&b), sum.map(kernel), "{a:?} + {b:?}");
        assert_eq!(a.checked_sub(&b), diff.map(kernel), "{a:?} - {b:?}");
    });
    assert!(overflows > 1_000 && underflows > 1_000);
}

#[test]
fn mul_wide_matches_ruint() {
    for_each_pair(3, |_, a, b| {
        let product: Uint<512, 8> = oracle(&a).widening_mul(oracle(&b));
        let (high, low) = a.mul_wide(&b);
        let mut limbs = [0u64; 8];
        limbs[..4].copy_from_slice(&low.0);
        limbs[4..].copy_from_slice(&high.0);
        assert_eq!(&limbs, product.as_limbs(), "{a:?} * {b:?}");
    });
}

#[test]
fn div_rem_matches_ruint() {
    for_each_pair(4, |_, a, b| {
        let expected = if b == U256::ZERO {
            None
        } else {
            let (q, r) = oracle(&a).div_rem(oracle(&b));
            Some((kernel(q), kernel(r)))
        };
        assert_eq!(a.div_rem(&b), expected, "{a:?} / {b:?}");
    });
}

#[test]
fn shifts_match_ruint() {
    for_each_pair(5, |rng, a, _| {
        // Mostly around the 256-bit range, sometimes any u32, sometimes the largest.
        let n = match rng.next() % 16 {
            0 => u32::MAX,
            1 => rng.next() as u32,
            _ => (rng.next() % 321) as u32,
        };
        assert_eq!(a.shl(n), kernel(oracle(&a) << n as usize), "{a:?} << {n}");
        assert_eq!(a.shr(n), kernel(oracle(&a) >> n as usize), "{a:?} >> {n}");
    });
}

#[test]
fn block_work_matches_direct_320_bit_division() {
    // The oracle divides 2^256 itself, not the rearranged form the kernel uses.
    let numerator = Uint::<320, 5>::from_limbs([0, 0, 0, 0, 1]);
    for_each_pair(6, |_, target, _| {
        let [a, b, c, d] = target.0;
        let divisor = Uint::<320, 5>::from_limbs([a, b, c, d, 0]) + Uint::from(1u64);
        let [w0, w1, w2, w3, over] = *(numerator / divisor).as_limbs();
        let expected = (over == 0).then_some(U256([w0, w1, w2, w3]));
        assert_eq!(expected.is_none(), target == U256::ZERO);
        assert_eq!(block_work(&target), expected, "{target:?}");
    });
}

#[test]
fn chainwork_matches_ruint() {
    let mut overflows = 0;
    for_each_pair(7, |rng, a, b| {
        let [l0, l1, l2, l3] = a.0;
        // Half the cases sit just below 2^384, so that overflow is common.
        let (h0, h1) = match rng.next() % 2 {
            0 => (u64::MAX, u64::MAX),
            _ => (rng.limb(), rng.limb()),
        };
        let start = [l0, l1, l2, l3, h0, h1];
        let [w0, w1, w2, w3] = b.0;
        // Half the pairs share their high limbs, so the low four decide the order.
        let (o0, o1) = match rng.next() % 2 {
            0 => (h0, h1),
            _ => (rng.limb(), rng.limb()),
        };
        let other = [w0, w1, w2, w3, o0, o1];
        let big = Uint::<384, 6>::from_limbs(start);
        let sum = big.checked_add(Uint::from_limbs([w0, w1, w2, w3, 0, 0]));
        overflows += sum.is_none() as usize;
        let expected = sum.map(|s| ChainWork(*s.as_limbs()));
        assert_eq!(
            ChainWork(start).checked_add(&b),
            expected,
            "{start:?} + {b:?}"
        );
        assert_eq!(
            ChainWork(start).cmp(&ChainWork(other)),
            big.cmp(&Uint::from_limbs(other))
        );
    });
    assert!(overflows > 1_000, "only {overflows} overflows");
}
