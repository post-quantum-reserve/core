#![no_std]

// Returning two words in x0 and x1 is part of the pinned AArch64 ABI.
#[repr(C)]
#[derive(PartialEq, Debug)]
pub struct Amounts {
    pub debit: u64,
    pub fee: u64,
}

// Internal arithmetic leaf. Its caller must establish change + payment <= input.
#[no_mangle]
#[inline(never)]
extern "C" fn amounts(input: u64, payment: u64, change: u64) -> Amounts {
    let debit = input.wrapping_sub(change);
    Amounts { debit, fee: debit.wrapping_sub(payment) }
}

pub fn report(i: u64, p: u64, c: u64, f: u64, d: u64) -> Option<(Amounts, bool, bool)> {
    if c > i || p > i - c {
        return None;
    }
    let a = amounts(i, p, c);
    let within = (a.fee <= f, a.debit <= d);
    Some((a, within.0, within.1))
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
                            (Amounts { fee: fee as u64, debit: debit as u64 },
                             fee <= u128::from(f), debit <= u128::from(d))
                        });
                        assert_eq!(report(i, p, c, f, d), expected);
                    }
                }
            }
        }
    }
}
