#![no_std]

#[no_mangle]
pub extern "C" fn guard(i: u64, p: u64, c: u64, f: u64, d: u64) -> u64 {
    if c > i || p > i - c {
        return 4;
    }
    let debit = i - c;
    let fee = debit - p;
    (fee > f) as u64 + 2 * (debit > d) as u64
}

#[test]
fn compare_with_wide_sums() {
    let values = [0, 1, 2, 999, 1_000, 50_000, 51_000, 149_000, 200_000, 1 << 63, u64::MAX - 1, u64::MAX];
    for i in values {
        for p in values {
            for c in values {
                let cost = u128::from(i).checked_sub(u128::from(p) + u128::from(c));
                for f in values {
                    for d in values {
                        let expected = cost.map(|fee| {
                            let debit = fee + u128::from(p);
                            u64::from(fee > u128::from(f)) + 2 * u64::from(debit > u128::from(d))
                        });
                        assert_eq!(guard(i, p, c, f, d), expected.unwrap_or(4));
                    }
                }
            }
        }
    }
}
