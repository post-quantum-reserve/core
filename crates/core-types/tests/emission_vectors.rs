//! Replays `vectors/emission_vectors.json` (exported from `EmissionSpec.lean`) against
//! `core_types::emission`, and applies the division-free quotient check of #142.
//!
//! The 21 anchors alone accept `floor((C*h + a) / (h + K))` for every `a` from 0 to 299, so the
//! division-free check covers far more heights. Neither is a proof about the Rust code (#113).

use core_types::emission::{
    scheduled_supply_after, subsidy_at_height, FRONTIER_PERIOD_BLOCKS, MAX_SUPPLY_CAP,
};

const VECTORS_JSON: &str = include_str!("../../../vectors/emission_vectors.json");

/// Written out here rather than imported, so that a changed constant fails this check.
const CAP: u128 = 2_100_000_000_000_000;
const PERIOD: u128 = 2_629_800;
const BLOCKS_PER_YEAR: u64 = 262_980;

/// The value of `"key": "<decimal digits>"` in `line`. Any other encoding fails.
fn decimal(line: &str, key: &str) -> u64 {
    let needle = format!("\"{key}\": \"");
    let (_, rest) = line
        .split_once(&needle)
        .unwrap_or_else(|| panic!("missing decimal string {key} in {line}"));
    let (digits, _) = rest.split_once('"').expect("unterminated string");
    assert!(digits.bytes().all(|b| b.is_ascii_digit()), "{line}");
    digits.parse().unwrap_or_else(|e| panic!("{key} in {line}: {e}"))
}

/// Accepts exactly `supply = floor(C * h / (h + K))`, without dividing (`QuotientCheckStmt`).
fn is_scheduled_supply(height: u64, supply: u128) -> bool {
    let divisor = height as u128 + PERIOD;
    let product = CAP * height as u128;
    // Checking the cap first keeps `(supply + 1) * divisor` inside `u128`.
    supply < CAP && supply * divisor <= product && product < (supply + 1) * divisor
}

fn check_height(height: u64) {
    let supply = scheduled_supply_after(height);
    assert!(
        is_scheduled_supply(height, supply as u128),
        "supply {supply} at height {height}"
    );
    let before = match height {
        0 => 0,
        _ => scheduled_supply_after(height - 1),
    };
    assert_eq!(before + subsidy_at_height(height), supply, "height {height}");
}

#[test]
fn rust_matches_every_lean_emission_anchor() {
    let constant = |key: &str| {
        let line = VECTORS_JSON
            .lines()
            .find(|line| line.contains(&format!("\"{key}\":")))
            .unwrap_or_else(|| panic!("missing {key}"));
        decimal(line, key)
    };
    assert_eq!(constant("max_supply_cap"), MAX_SUPPLY_CAP);
    assert_eq!(constant("frontier_period_blocks"), FRONTIER_PERIOD_BLOCKS);

    let mut heights = Vec::new();
    for line in VECTORS_JSON.lines().filter(|line| line.contains("\"h\":")) {
        let height = decimal(line, "h");
        assert_eq!(
            subsidy_at_height(height),
            decimal(line, "subsidyAtHeight"),
            "subsidy at height {height}"
        );
        assert_eq!(
            scheduled_supply_after(height),
            decimal(line, "scheduledSupplyAfter"),
            "supply after height {height}"
        );
        heights.push(height);
    }
    assert_eq!(heights.len(), 21);
    assert!(heights.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!((heights[0], heights[20]), (0, u64::MAX));
}

#[test]
fn quotient_check_holds_through_year_one_and_across_u64() {
    (0..=BLOCKS_PER_YEAR).for_each(check_height);

    // SplitMix64. Shifting by the counter spreads the samples over every magnitude of height.
    let mut state = 142u64;
    for i in 0..20_000u32 {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        check_height((z ^ (z >> 31)) >> (i % 64));
    }

    // `h + K` divides `C * K - 1` here, so the remainder is one below the divisor and adding even
    // 1 to the numerator gives a wrong supply. No other `u64` height exposes an offset of 1.
    check_height(94_333_737_591_958_793);
    assert_eq!(scheduled_supply_after(94_333_737_591_958_793), 2_099_999_999_941_456);
}

/// The +128 variant from #142 agrees with all 21 anchors and pays one atom a block early at 6,253.
/// The expected subsidies are the ones computed independently in that issue.
#[test]
fn quotient_check_rejects_the_one_atom_timing_change() {
    let variant = |h: u64| (CAP * h as u128 + 128) / (h as u128 + PERIOD);
    for line in VECTORS_JSON.lines().filter(|line| line.contains("\"h\":")) {
        let height = decimal(line, "h");
        assert_eq!(variant(height), decimal(line, "scheduledSupplyAfter") as u128);
    }
    assert!(is_scheduled_supply(6_252, variant(6_252)));
    assert!(!is_scheduled_supply(6_253, variant(6_253)));
    assert_eq!(variant(6_253) - variant(6_252), 794_756_164);
    assert_eq!(
        [6_252, 6_253, 6_254].map(subsidy_at_height),
        [794_756_767, 794_756_163, 794_755_561]
    );
}
