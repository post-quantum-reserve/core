//! Emission schedule of `rfcs/specs/wave2-tier1-consensus.md` §5, following
//! `lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean`.
//!
//! Prototype until its `ARCHITECTURE.md` §8(a) admission PR registers the spec in
//! `lean/consensus-registry.yaml`: no consensus code may call it before then. For every `u64`
//! height, `verification/rules-aeneas` proves that the Lean translation of this module computes the
//! schedule. CI also compares the compiled code with it on `vectors/emission_vectors.json`.

use crate::{Amount, BlockHeight};

/// `C`: hard supply cap in atoms (21,000,000 * 10^8).
pub const MAX_SUPPLY_CAP: Amount = 2_100_000_000_000_000;

/// `K`: ten nominal years of blocks at 120 s. Half the cap is scheduled by this height.
pub const FRONTIER_PERIOD_BLOCKS: u64 = 2_629_800;

/// Total atoms scheduled by blocks `0..=height`: `floor(C * h / (h + K))`.
///
/// Every operand is widened before the arithmetic: `C * h` needs 115 bits and `h + K` needs 65
/// (Lean `IntermediateWidthStmt`). The quotient is below `C`, so the final cast is lossless.
pub const fn scheduled_supply_after(height: BlockHeight) -> Amount {
    let h = height as u128;
    (MAX_SUPPLY_CAP as u128 * h / (h + FRONTIER_PERIOD_BLOCKS as u128)) as Amount
}

/// Atoms block `height` may create. Genesis pays nothing.
///
/// The subtraction cannot underflow because the scheduled supply never decreases
/// (Lean `SupplyMonotoneStmt`).
pub const fn subsidy_at_height(height: BlockHeight) -> Amount {
    match height.checked_sub(1) {
        None => 0,
        Some(parent) => scheduled_supply_after(height) - scheduled_supply_after(parent),
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn intermediates_fit_u128_for_every_height() {
        let h = kani::any::<u64>() as u128;
        let product = (MAX_SUPPLY_CAP as u128).checked_mul(h);
        let divisor = h.checked_add(FRONTIER_PERIOD_BLOCKS as u128);
        assert!(matches!(product, Some(p) if p < 1 << 115));
        assert!(matches!(divisor, Some(d) if d > 0 && d < 1 << 65));
    }

    /// Checks the quotient without dividing, plus the cap and the subsidy subtraction, at every
    /// height within 10 blocks of `center`. A symbolic 128-bit division over all of `u64` is out
    /// of CBMC's reach; `EmissionProofs.lean` proves these properties of the model for all heights.
    fn check_window(center: u64) {
        let mut h = center.saturating_sub(10);
        let end = center.saturating_add(10);
        loop {
            let q = scheduled_supply_after(h) as u128;
            let divisor = h as u128 + FRONTIER_PERIOD_BLOCKS as u128;
            let product = MAX_SUPPLY_CAP as u128 * h as u128;
            assert!(q * divisor <= product && product < (q + 1) * divisor);
            assert!(q < MAX_SUPPLY_CAP as u128);
            let parent = if h == 0 { 0 } else { scheduled_supply_after(h - 1) };
            assert_eq!(parent + subsidy_at_height(h), q as u64);
            if h == end {
                break;
            }
            h += 1;
        }
    }

    #[kani::proof]
    #[kani::unwind(22)]
    fn schedule_holds_around_boundaries() {
        check_window(0);
        check_window(FRONTIER_PERIOD_BLOCKS);
        check_window(19_736_007);
        check_window(74_311_696_405);
        check_window(18_408_599_999_997_370_200);
        check_window(u64::MAX);
    }
}
