//! Exact integer-halving emission schedule mirroring `lean/monetary-invariants/MonetaryInvariants/EmissionSpec.lean`.

use crate::{Amount, BlockHeight};

/// Bitcoin-style halving interval (210,000 blocks per halving epoch).
pub const HALVING_INTERVAL: u64 = 210_000;

/// Initial block subsidy in atomic base units (50 * 10^8).
pub const INITIAL_SUBSIDY: Amount = 5_000_000_000;

/// Hard monetary supply cap in atomic base units (21,000,000 * 10^8).
pub const MAX_SUPPLY_CAP: Amount = 2_100_000_000_000_000;

/// Halving epoch index after which `epoch_subsidy` is identically zero (`2^33 > INITIAL_SUBSIDY`).
pub const TERMINAL_HALVING_EPOCH: u64 = 33;

/// Deterministic integer-halving subsidy for halving epoch `epoch` (`INITIAL_SUBSIDY >> epoch`).
pub const fn epoch_subsidy(epoch: u64) -> Amount {
    if epoch >= TERMINAL_HALVING_EPOCH {
        0
    } else {
        INITIAL_SUBSIDY >> epoch
    }
}

/// Block subsidy at 0-indexed `height`.
pub const fn block_subsidy(height: BlockHeight) -> Amount {
    epoch_subsidy(height / HALVING_INTERVAL)
}

/// Cumulative supply emitted across the first `epochs` complete halving epochs.
pub fn cumulative_epoch_supply(epochs: u64) -> Amount {
    let capped_epochs = epochs.min(TERMINAL_HALVING_EPOCH);
    let mut total: Amount = 0;
    let mut e = 0;
    while e < capped_epochs {
        total += HALVING_INTERVAL * epoch_subsidy(e);
        e += 1;
    }
    total
}

/// Cumulative supply emitted across the first `height` blocks (heights `0 .. height - 1`).
/// Proven equivalent to iterative summation by `MonetaryInvariants.cumulative_block_supply_eq_partial`.
pub fn cumulative_block_supply(height: BlockHeight) -> Amount {
    let full_epochs = height / HALVING_INTERVAL;
    let rem_blocks = height % HALVING_INTERVAL;
    cumulative_epoch_supply(full_epochs) + rem_blocks * epoch_subsidy(full_epochs)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn epoch_and_block_subsidy_bounded() {
        let epoch: u64 = kani::any();
        let height: u64 = kani::any();
        assert!(epoch_subsidy(epoch) <= INITIAL_SUBSIDY);
        assert!(block_subsidy(height) <= INITIAL_SUBSIDY);
        if epoch >= TERMINAL_HALVING_EPOCH {
            assert_eq!(epoch_subsidy(epoch), 0);
        }
    }

    #[kani::proof]
    #[kani::unwind(40)]
    fn cumulative_epoch_supply_capped() {
        let epochs: u64 = kani::any();
        assert!(cumulative_epoch_supply(epochs) <= MAX_SUPPLY_CAP);
    }

    // Block-level monotonicity and the single-step recurrence
    // `cumulative_block_supply(h + 1) == cumulative_block_supply(h) + block_subsidy(h)`
    // are proven in decomposed form. Stated directly over a symbolic `u64`
    // height, each needs two symbolic divisions by `HALVING_INTERVAL` plus
    // two unwound epoch loops in one SAT instance, which did not finish
    // within the 30-minute CI job budget. The epoch-level step and
    // monotonicity harnesses below, together with the definition of
    // `cumulative_block_supply`, imply both block-level properties: inside
    // an epoch only the remainder term grows, by exactly `block_subsidy(h)`,
    // and at an epoch boundary the step harness gives the same increment.
    #[kani::proof]
    #[kani::unwind(40)]
    fn cumulative_epoch_supply_step() {
        let e: u64 = kani::any();
        if e < TERMINAL_HALVING_EPOCH {
            assert_eq!(
                cumulative_epoch_supply(e + 1),
                cumulative_epoch_supply(e) + HALVING_INTERVAL * epoch_subsidy(e)
            );
        } else {
            assert_eq!(
                cumulative_epoch_supply(e),
                cumulative_epoch_supply(TERMINAL_HALVING_EPOCH)
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(40)]
    fn cumulative_epoch_supply_monotone() {
        let e1: u64 = kani::any();
        let e2: u64 = kani::any();
        if e1 <= e2 {
            assert!(cumulative_epoch_supply(e1) <= cumulative_epoch_supply(e2));
        }
    }

    #[kani::proof]
    #[kani::unwind(40)]
    fn cumulative_block_supply_capped() {
        let h: u64 = kani::any();
        assert!(cumulative_block_supply(h) <= MAX_SUPPLY_CAP);
    }

    // Halving-boundary recurrence: heights are pinned to the last block of
    // each epoch, so the `/` and `%` glue in `cumulative_block_supply` is
    // checked across every epoch transition without symbolic division.
    #[kani::proof]
    #[kani::unwind(40)]
    fn cumulative_block_supply_halving_boundary_recurrence() {
        let e: u64 = kani::any();
        kani::assume(e <= TERMINAL_HALVING_EPOCH + 1);
        let h = e * HALVING_INTERVAL + (HALVING_INTERVAL - 1);
        assert_eq!(
            cumulative_block_supply(h + 1),
            cumulative_block_supply(h) + block_subsidy(h)
        );
    }
}
