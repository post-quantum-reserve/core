//! Hand-worked ASERT polynomial constant-pinning vectors
//! (`#86` section 3, `rfcs/specs/wave2-tier1-consensus.md` §3.3.1).
//!
//! With `anchor = 2^64` and `height_delta = 0`, `q = 0` for `0 <= time_delta < 172_800`, so
//! `scaled = floor(2^64 * poly / 2^16) = poly * 2^48` and a change of `1` in `poly` shifts the
//! output by `2^48`. The two `frac` points below sit close enough to a `2^48` rounding boundary
//! (`rem = 443_207_280` above a floor boundary and `2_687_238_596` below the next one) to catch
//! digit-swap typos in the `aserti3-2d` cubic coefficients (`195_766_423_245_049`, `971_821_376`,
//! `5_127`), such as `971_812_376` for `971_821_376`.

use core_types::asert::asert_next_target;
use core_types::u256::U256;

/// `anchor = 2^64` constructed directly in little-endian limbs (`[0, 1, 0, 0]`).
const ANCHOR_2_64: U256 = U256([0, 1, 0, 0]);

#[test]
fn asert_polynomial_constants_pinned_at_42375_and_49372() {
    // Source: hand-worked arithmetic from `rfcs/specs/wave2-tier1-consensus.md` §3.3.1
    // (verified independently with Python exact integer arithmetic).
    //
    // Row 1: anchor = 2^64, height_delta = 0, time_delta = 111_731.
    //   1. drift = 111_731 - 120 * 0 = 111_731.
    //   2. q = floor(111_731 / 172_800) = 0, r = 111_731.
    //   3. frac = floor(111_731 * 65_536 / 172_800) = floor(7_322_402_816 / 172_800) = 42_375
    //      (7_322_402_816 = 42_375 * 172_800 + 2_816).
    //   4. frac^2 = 1_795_640_625; frac^3 = 76_090_271_484_375.
    //      num = 195_766_423_245_049 * 42_375
    //          + 971_821_376 * 1_795_640_625
    //          + 5_127 * 76_090_271_484_375
    //          + 2^47
    //          = 8_295_602_185_008_951_375
    //          + 1_745_041_942_989_000_000
    //          +   390_114_821_900_390_625
    //          +       140_737_488_355_328
    //          = 10_430_899_687_386_697_328
    //          = 37_058 * 2^48 + 443_207_280.
    //      poly = 65_536 + 37_058 = 102_594 (0x1_90c2).
    //   5. scaled = floor(2^64 * 102_594 / 2^16) = 102_594 * 2^48 = 0x1_90c2_0000_0000_0000
    //      = 2^64 + 37_058 * 2^48 -> limbs [37_058 << 48, 1, 0, 0].
    assert_eq!(
        asert_next_target(&ANCHOR_2_64, 0, 111_731),
        Some(U256([37_058 << 48, 1, 0, 0]))
    );

    // Row 2: anchor = 2^64, height_delta = 0, time_delta = 130_181.
    //   1. drift = 130_181 - 120 * 0 = 130_181.
    //   2. q = floor(130_181 / 172_800) = 0, r = 130_181.
    //   3. frac = floor(130_181 * 65_536 / 172_800) = floor(8_531_542_016 / 172_800) = 49_372
    //      (8_531_542_016 = 49_372 * 172_800 + 60_416).
    //   4. frac^2 = 2_437_594_384; frac^3 = 120_348_909_926_848.
    //      num = 195_766_423_245_049 * 49_372
    //          + 971_821_376 * 2_437_594_384
    //          + 5_127 * 120_348_909_926_848
    //          + 2^47
    //          = 9_665_379_848_454_559_228
    //          + 2_368_906_328_388_752_384
    //          +   617_028_861_194_949_696
    //          +       140_737_488_355_328
    //          = 12_651_455_775_526_616_636
    //          = 44_946 * 2^48 + 281_472_289_472_060  (2_687_238_596 below 44_947 * 2^48).
    //      poly = 65_536 + 44_946 = 110_482 (0x1_af92).
    //   5. scaled = floor(2^64 * 110_482 / 2^16) = 110_482 * 2^48 = 0x1_af92_0000_0000_0000
    //      = 2^64 + 44_946 * 2^48 -> limbs [44_946 << 48, 1, 0, 0].
    assert_eq!(
        asert_next_target(&ANCHOR_2_64, 0, 130_181),
        Some(U256([44_946 << 48, 1, 0, 0]))
    );
}
