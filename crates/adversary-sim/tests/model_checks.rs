//! Independent hand-arithmetic and `fractions`/`decimal` checks for the A1
//! 51% attack-cost model (`a1_rental.rs`) and A3 differential orphan-rate
//! model (`a3_starlink.rs`) cited by `ARCHITECTURE.md` §2, §5, and §8.
//!
//! Every expected value below was computed outside Rust from the prose formulas
//! documented in each module using Python's `fractions.Fraction` (for exact
//! rational outputs) and 50-digit `decimal.Decimal` (`getcontext().prec = 50`,
//! for `exp()` in the Poisson orphan-rate formula), never from the crate's own
//! output. Floating-point comparisons enforce a relative tolerance of `1e-12`
//! (tighter than the `1e-9` ceiling).

use adversary_sim::{
    a1_rental::{
        evaluate_attack_cost, evaluate_combined_rental, reference_profiles, run_a1_matrices,
        run_algorithm_sharing_scenarios, run_combined_rental, AlgoSharingRow, AttackCostRow,
        HardwareProfile, SpotFeasibility,
    },
    a3_starlink::{
        evaluate_differential_orphan, publish_delay_secs, reference_links, run_a3_matrix,
        run_a3_overlap_sweep, DifferentialOrphanRow, LinkProfile,
    },
};

/// Stated relative tolerance for all finite non-zero `f64` comparisons (`<= 1e-9`).
const REL_TOL: f64 = 1e-12;

fn assert_rel_close(actual: f64, expected: f64, label: &str) {
    assert!(
        expected.is_finite(),
        "{label}: expected value must be finite in assert_rel_close (got {expected})"
    );
    assert!(
        actual.is_finite(),
        "{label}: expected finite {expected:.17e}, got non-finite {actual}"
    );
    if expected == 0.0 {
        assert!(
            actual == 0.0 && !actual.is_sign_negative(),
            "{label}: expected exact +0.0, got {actual:.17e}"
        );
    } else {
        let rel_err = (actual - expected).abs() / expected.abs();
        assert!(
            rel_err <= REL_TOL,
            "{label}: actual={actual:.17e}, expected={expected:.17e}, rel_err={rel_err:.3e} > {REL_TOL:.1e}"
        );
    }
}

fn assert_pos_infinity(actual: f64, label: &str) {
    assert!(
        actual.is_infinite() && actual.is_sign_positive(),
        "{label}: expected +inf, got {actual}"
    );
}

#[allow(clippy::too_many_arguments)]
fn assert_attack_cost_row(
    row: &AttackCostRow,
    ctx: &str,
    expected_regime: &str,
    expected_mw: f64,
    expected_honest_name: &str,
    expected_honest_ph: f64,
    expected_attacker_name: &str,
    expected_attacker_units: f64,
    expected_feasibility: SpotFeasibility,
    expected_six_block_opex: f64,
    expected_one_hour_opex: f64,
    expected_day_opex: f64,
    expected_sunk_capex: f64,
    expected_total_1h: f64,
) {
    assert_eq!(row.regime, expected_regime, "{ctx}: regime");
    assert_rel_close(row.network_mw, expected_mw, &format!("{ctx}: network_mw"));
    assert_eq!(
        row.honest_profile, expected_honest_name,
        "{ctx}: honest_profile"
    );
    assert_rel_close(
        row.honest_ph_per_sec,
        expected_honest_ph,
        &format!("{ctx}: honest_ph_per_sec"),
    );
    assert_eq!(
        row.attacker_profile, expected_attacker_name,
        "{ctx}: attacker_profile"
    );
    assert_rel_close(
        row.attacker_units,
        expected_attacker_units,
        &format!("{ctx}: attacker_units"),
    );
    assert_eq!(row.feasibility, expected_feasibility, "{ctx}: feasibility");
    assert_rel_close(
        row.six_block_opex_usd,
        expected_six_block_opex,
        &format!("{ctx}: six_block_opex_usd"),
    );
    assert_rel_close(
        row.one_hour_opex_usd,
        expected_one_hour_opex,
        &format!("{ctx}: one_hour_opex_usd"),
    );
    assert_rel_close(
        row.day_opex_usd,
        expected_day_opex,
        &format!("{ctx}: day_opex_usd"),
    );
    assert_rel_close(
        row.sunk_capex_usd,
        expected_sunk_capex,
        &format!("{ctx}: sunk_capex_usd"),
    );
    assert_rel_close(
        row.total_1h_at_risk_usd,
        expected_total_1h,
        &format!("{ctx}: total_1h_at_risk_usd"),
    );
}

#[allow(clippy::too_many_arguments)]
fn assert_orphan_row(
    row: &DifferentialOrphanRow,
    ctx: &str,
    expected_link: &str,
    expected_relay_mode: &str,
    expected_overlap_pct: f64,
    expected_block_time_secs: u64,
    expected_block_size_kib: u64,
    expected_header_mb_per_year: f64,
    expected_publish_delay_secs: f64,
    expected_majority_delay_secs: f64,
    expected_miner_orphan_pct: f64,
    expected_majority_orphan_pct: f64,
    expected_differential_orphan_pct: f64,
) {
    assert_eq!(row.link, expected_link, "{ctx}: link");
    assert_eq!(row.relay_mode, expected_relay_mode, "{ctx}: relay_mode");
    assert_rel_close(
        row.mempool_overlap_pct,
        expected_overlap_pct,
        &format!("{ctx}: mempool_overlap_pct"),
    );
    assert_eq!(
        row.block_time_secs, expected_block_time_secs,
        "{ctx}: block_time_secs"
    );
    assert_eq!(
        row.block_size_kib, expected_block_size_kib,
        "{ctx}: block_size_kib"
    );
    assert_rel_close(
        row.header_mb_per_year,
        expected_header_mb_per_year,
        &format!("{ctx}: header_mb_per_year"),
    );
    assert_rel_close(
        row.publish_delay_secs,
        expected_publish_delay_secs,
        &format!("{ctx}: publish_delay_secs"),
    );
    assert_rel_close(
        row.majority_delay_secs,
        expected_majority_delay_secs,
        &format!("{ctx}: majority_delay_secs"),
    );
    assert_rel_close(
        row.miner_orphan_pct,
        expected_miner_orphan_pct,
        &format!("{ctx}: miner_orphan_pct"),
    );
    assert_rel_close(
        row.majority_orphan_pct,
        expected_majority_orphan_pct,
        &format!("{ctx}: majority_orphan_pct"),
    );
    assert_rel_close(
        row.differential_orphan_pct,
        expected_differential_orphan_pct,
        &format!("{ctx}: differential_orphan_pct"),
    );
}

/// `docs/threat-model.md` quotes two ratios of these rows. A change of the rows must reach it.
#[test]
fn threat_model_quotes_the_efficiency_leads_of_the_chip_row() {
    let doc = include_str!("../../../docs/threat-model.md");
    let p = reference_profiles();
    let per_watt = |i: usize| p[i].gh_per_sec / p[i].watts;
    let lead = |i: usize| (per_watt(3) / per_watt(i)).round();
    for text in [
        format!(
            "about {} times the hashes per watt of an RTX 4090 GPU",
            lead(0)
        ),
        format!("about {} times those of a tuned FPGA miner", lead(2)),
    ] {
        assert!(doc.contains(&text), "docs/threat-model.md must say: {text}");
    }
}

#[test]
fn reference_profiles_match_documented_estimates() {
    // Source: documented `[estimate]` input table in `a1_rental::reference_profiles`:
    //   [0] RTX 4090 spot:  2.5 GH/s, 350 W, Some($0.40/hr), Some(150_000), $1_800, sunk=false
    //   [1] H100/B200 spot: 4.5 GH/s, 700 W, Some($2.00/hr), Some(100_000), $30_000, sunk=false
    //   [2] VU13P FPGA:    12.0 GH/s, 300 W, Some($1.50/hr), Some(25_000),  $5_000, sunk=false
    //   [3] ASIC:         900.0 GH/s, 400 W, None,           None,          $1_431, sunk=true
    // The ASIC row, recomputed by hand from the vendor figures it cites. Energy per PoW hash
    // (3 BLAKE3 compressions + 1 Keccak-f[1600]) in nJ:
    //   BLAKE3: 180 W / (360 GH/s * 7) = 1/14 per compression, so 3/14
    //   Keccak: 400 W / (580 GH/s * 3) = 20/87 per permutation
    //   3/14 + 20/87 = 541/1218, so 400 W gives 400 * 1218/541 = 900.55 GH/s, rounded to 900
    // The FPGA row, in the same way:
    //   BLAKE3: 644 W / (19.1 GH/s * 7) = 4.8168 per compression, so 14.450
    //   Keccak: 420 W / (13.92 GH/s * 3) = 10.0575 per permutation, so 24.508 per hash
    //   One VU13P: 13.92 * 3 / 2 = 20.88 G permutations/s, 19.1 * 7 / 3 * 1728/872 = 88.316 G
    //   compressions/s, so 1 / (1/20.88 + 3/88.316) = 12.215 GH/s at 299.4 W, rounded to 12 and 300
    let p = reference_profiles();
    assert_eq!(p.len(), 4);

    assert_eq!(p[0].name, "Consumer GPU (RTX 4090 spot) [est]");
    assert_rel_close(p[0].gh_per_sec, 2.5, "p[0].gh_per_sec");
    assert_rel_close(p[0].watts, 350.0, "p[0].watts");
    assert_rel_close(
        p[0].spot_rental_usd_per_hr.expect("p[0] rental"),
        0.4,
        "p[0].spot_rental_usd_per_hr",
    );
    assert_rel_close(
        p[0].max_rentable_units.expect("p[0] cap"),
        150000.0,
        "p[0].max_rentable_units",
    );
    assert_rel_close(p[0].unit_capex_usd, 1800.0, "p[0].unit_capex_usd");
    assert!(!p[0].sunk_capex);

    assert_eq!(p[1].name, "AI Datacenter GPU (H100/B200 spot) [est]");
    assert_rel_close(p[1].gh_per_sec, 4.5, "p[1].gh_per_sec");
    assert_rel_close(p[1].watts, 700.0, "p[1].watts");
    assert_rel_close(
        p[1].spot_rental_usd_per_hr.expect("p[1] rental"),
        2.0,
        "p[1].spot_rental_usd_per_hr",
    );
    assert_rel_close(
        p[1].max_rentable_units.expect("p[1] cap"),
        100000.0,
        "p[1].max_rentable_units",
    );
    assert_rel_close(p[1].unit_capex_usd, 30000.0, "p[1].unit_capex_usd");
    assert!(!p[1].sunk_capex);

    assert_eq!(p[2].name, "FPGA (VU13P-class spot) [est]");
    assert_rel_close(p[2].gh_per_sec, 12.0, "p[2].gh_per_sec");
    assert_rel_close(p[2].watts, 300.0, "p[2].watts");
    assert_rel_close(
        p[2].spot_rental_usd_per_hr.expect("p[2] rental"),
        1.5,
        "p[2].spot_rental_usd_per_hr",
    );
    assert_rel_close(
        p[2].max_rentable_units.expect("p[2] cap"),
        25000.0,
        "p[2].max_rentable_units",
    );
    assert_rel_close(p[2].unit_capex_usd, 5000.0, "p[2].unit_capex_usd");
    assert!(!p[2].sunk_capex);

    assert_eq!(p[3].name, "Dedicated SHA3-256(BLAKE3) ASIC [est]");
    assert_rel_close(p[3].gh_per_sec, 900.0, "p[3].gh_per_sec");
    assert_rel_close(p[3].watts, 400.0, "p[3].watts");
    assert_eq!(p[3].spot_rental_usd_per_hr, None);
    assert_eq!(p[3].max_rentable_units, None);
    assert_rel_close(p[3].unit_capex_usd, 1431.0, "p[3].unit_capex_usd");
    assert!(p[3].sunk_capex);
}

#[test]
fn evaluate_attack_cost_spot_liquidity_boundary_and_hardware_modes() {
    // Source: hand / Python `fractions.Fraction` arithmetic from the `a1_rental.rs`
    // specification:
    //   honest_units         = (network_mw * 1_000_000) / honest.watts
    //   honest_gh_per_sec    = honest_units * honest.gh_per_sec
    //   honest_ph_per_sec    = honest_gh_per_sec / 1_000_000
    //   attacker_units       = honest_gh_per_sec / attacker.gh_per_sec
    //   feasibility          = ExceedsSpotLiquidity iff attacker_units > cap
    //   hourly_opex_per_unit = rental (if Some) else (attacker.watts / 1_000) * usd_per_kwh
    //   one_hour_opex_usd    = attacker_units * hourly_opex_per_unit
    //   six_block_opex_usd   = one_hour_opex_usd * ((6 * block_time_secs) / 3_600)
    //   day_opex_usd         = one_hour_opex_usd * 24
    //   sunk_capex_usd       = attacker_units * unit_capex_usd (if sunk_capex) else 0
    //   total_1h_at_risk_usd = sunk_capex_usd + one_hour_opex_usd
    //
    // Choose exact binary/decimal ratios to sit at n-1, n, and n+1 around `cap = 5_000`:
    //   honest:   gh_per_sec = 4.0, watts = 500.0
    //   attacker: gh_per_sec = 8.0, watts = 250.0, rental = Some(5/4 = $1.25/hr),
    //             cap = Some(5_000.0), unit_capex_usd = 4_000.0, sunk_capex = false
    //   block_time_secs = 300.0 => six_block_hours = 1800 / 3600 = 1/2 = 0.5 hr
    //   industrial_usd_per_kwh = 0.08 (ignored when rental is Some)
    //
    // 1) n - 1 (network_mw = 4.999):
    //    honest_units = 4_999_000 / 500 = 9_998
    //    honest_gh    = 9_998 * 4 = 39_992 => honest_ph = 39_992 / 1_000_000 = 0.039992
    //    attacker_u   = 39_992 / 8 = 4_999 <= 5_000 => Feasible
    //    1h_opex      = 4_999 * (5/4) = 24_995/4 = 6_248.75
    //    6b_opex      = (24_995/4) * (1/2) = 24_995/8 = 3_124.375
    //    day_opex     = (24_995/4) * 24 = 149_970.0
    //    sunk_capex   = 0.0, total_1h = 6_248.75
    //
    // 2) Exact n (network_mw = 5.000):
    //    honest_units = 5_000_000 / 500 = 10_000
    //    honest_gh    = 10_000 * 4 = 40_000 => honest_ph = 0.04
    //    attacker_u   = 40_000 / 8 = 5_000 == cap => Feasible (strict `>` required to exceed)
    //    1h_opex      = 5_000 * 1.25 = 6_250.0
    //    6b_opex      = 6_250.0 * 0.5 = 3_125.0
    //    day_opex     = 6_250.0 * 24 = 150_000.0
    //    sunk_capex   = 0.0, total_1h = 6_250.0
    //
    // 3) n + 1 (network_mw = 5.001):
    //    honest_units = 5_001_000 / 500 = 10_002
    //    honest_gh    = 10_002 * 4 = 40_008 => honest_ph = 0.040008
    //    attacker_u   = 40_008 / 8 = 5_001 > 5_000 => ExceedsSpotLiquidity
    //    1h_opex      = 5_001 * 1.25 = 6_251.25
    //    6b_opex      = 6_251.25 * 0.5 = 3_125.625
    //    day_opex     = 6_251.25 * 24 = 150_030.0
    //    sunk_capex   = 0.0, total_1h = 6_251.25
    let honest = HardwareProfile {
        name: "Honest Reference Fleet",
        gh_per_sec: 4.0,
        watts: 500.0,
        spot_rental_usd_per_hr: None,
        max_rentable_units: None,
        unit_capex_usd: 2000.0,
        sunk_capex: false,
    };
    let rented = HardwareProfile {
        name: "Rented Spot Fleet",
        gh_per_sec: 8.0,
        watts: 250.0,
        spot_rental_usd_per_hr: Some(1.25),
        max_rentable_units: Some(5000.0),
        unit_capex_usd: 4000.0,
        sunk_capex: false,
    };

    let r_below = evaluate_attack_cost("Cap-1", 4.999, honest, rented, 300.0, 0.08);
    assert_attack_cost_row(
        &r_below,
        "spot cap n-1",
        "Cap-1",
        4.999,
        "Honest Reference Fleet",
        0.039992,
        "Rented Spot Fleet",
        4999.0,
        SpotFeasibility::Feasible,
        3124.375,
        6248.75,
        149970.0,
        0.0,
        6248.75,
    );

    let r_exact = evaluate_attack_cost("CapExact", 5.0, honest, rented, 300.0, 0.08);
    assert_attack_cost_row(
        &r_exact,
        "spot cap n",
        "CapExact",
        5.0,
        "Honest Reference Fleet",
        0.04,
        "Rented Spot Fleet",
        5000.0,
        SpotFeasibility::Feasible,
        3125.0,
        6250.0,
        150000.0,
        0.0,
        6250.0,
    );

    let r_above = evaluate_attack_cost("Cap+1", 5.001, honest, rented, 300.0, 0.08);
    assert_attack_cost_row(
        &r_above,
        "spot cap n+1",
        "Cap+1",
        5.001,
        "Honest Reference Fleet",
        0.040008,
        "Rented Spot Fleet",
        5001.0,
        SpotFeasibility::ExceedsSpotLiquidity,
        3125.625,
        6251.25,
        150030.0,
        0.0,
        6251.25,
    );

    // 4) Owned single-purpose hardware (`spot_rental_usd_per_hr = None`,
    //    `max_rentable_units = None`, `sunk_capex = true`):
    //    network_mw = 20.0, honest = (4 GH/s, 500 W), block_time_secs = 150.0,
    //    industrial_usd_per_kwh = 0.07:
    //      honest_units         = 20_000_000 / 500 = 40_000
    //      honest_gh            = 40_000 * 4 = 160_000 => honest_ph = 0.16
    //      attacker (80 GH/s, 400 W, $2_500, sunk=true):
    //      attacker_units       = 160_000 / 80 = 2_000 (Feasible, no rental cap)
    //      hourly_opex_per_unit = (400 / 1_000) * 0.07 = 2/5 * 7/100 = 7/250 = $0.028/hr
    //      one_hour_opex_usd    = 2_000 * (7/250) = $56.0
    //      six_block_hours      = (6 * 150) / 3_600 = 900 / 3_600 = 1/4 = 0.25 hr
    //      six_block_opex_usd   = 56.0 * 0.25 = $14.0
    //      day_opex_usd         = 56.0 * 24 = $1_344.0
    //      sunk_capex_usd       = 2_000 * 2_500 = $5_000_000.0
    //      total_1h_at_risk_usd = 5_000_000.0 + 56.0 = $5_000_056.0
    let owned_sunk = HardwareProfile {
        name: "Owned Single-Purpose ASIC",
        gh_per_sec: 80.0,
        watts: 400.0,
        spot_rental_usd_per_hr: None,
        max_rentable_units: None,
        unit_capex_usd: 2500.0,
        sunk_capex: true,
    };
    let r_owned_sunk = evaluate_attack_cost("OwnedSunk", 20.0, honest, owned_sunk, 150.0, 0.07);
    assert_attack_cost_row(
        &r_owned_sunk,
        "owned sunk hardware",
        "OwnedSunk",
        20.0,
        "Honest Reference Fleet",
        0.16,
        "Owned Single-Purpose ASIC",
        2000.0,
        SpotFeasibility::Feasible,
        14.0,
        56.0,
        1344.0,
        5000000.0,
        5000056.0,
    );

    // 5) Owned repurposable hardware (`spot_rental_usd_per_hr = None`,
    //    `max_rentable_units = None`, `sunk_capex = false`, `unit_capex_usd > 0`):
    //    Same OPEX ($14 / $56 / $1,344), but `sunk_capex_usd = 0.0` and
    //    `total_1h_at_risk_usd = $56.0`.
    let owned_repurposable = HardwareProfile {
        name: "Owned Repurposable GPU Cluster",
        sunk_capex: false,
        ..owned_sunk
    };
    let r_owned_repurp =
        evaluate_attack_cost("OwnedRepurp", 20.0, honest, owned_repurposable, 150.0, 0.07);
    assert_attack_cost_row(
        &r_owned_repurp,
        "owned repurposable hardware",
        "OwnedRepurp",
        20.0,
        "Honest Reference Fleet",
        0.16,
        "Owned Repurposable GPU Cluster",
        2000.0,
        SpotFeasibility::Feasible,
        14.0,
        56.0,
        1344.0,
        0.0,
        56.0,
    );

    // 6) Equal-size / equal-hardware peer fleet (`honest == attacker`, 10 MW):
    //    honest_units = 10_000_000 / 500 = 20_000 = attacker_units
    //    honest_ph    = (20_000 * 4) / 1_000_000 = 0.08
    //    hourly_unit  = (500 / 1_000) * 0.05 = $0.025/hr => 1h_opex = $500.0
    //    six_block_hr = (6 * 120) / 3_600 = 0.2 hr => 6b_opex = $100.0, day_opex = $12_000.0
    let r_equal_peer = evaluate_attack_cost("EqualPeer", 10.0, honest, honest, 120.0, 0.05);
    assert_attack_cost_row(
        &r_equal_peer,
        "equal-size peer fleet",
        "EqualPeer",
        10.0,
        "Honest Reference Fleet",
        0.08,
        "Honest Reference Fleet",
        20000.0,
        SpotFeasibility::Feasible,
        100.0,
        500.0,
        12000.0,
        0.0,
        500.0,
    );
}

#[test]
fn combined_rental_fills_cheapest_class_first() {
    // Source: hand arithmetic on the documented rental inputs.
    // Pool: 150_000*2.5 + 100_000*4.5 + 25_000*12 = 375_000 + 450_000 + 300_000
    //     = 1_125_000 GH/s = 1.125 PH/s.
    // USD per GH/s-hour: FPGA 1.50/12 = 1/8, RTX 4090 0.40/2.5 = 4/25, H100 2.00/4.5 = 4/9.
    // The pool matches 1.125 / (1/140) = 157.5 MW of GPUs and 1.125 / (9/4) = 1/2 MW of ASICs.
    let rows = run_combined_rental(&reference_profiles(), 120.0);
    assert_eq!(rows.len(), 6);
    for (i, r) in rows.iter().enumerate() {
        assert_rel_close(r.pool_ph_per_sec, 1.125, &format!("combined[{i}].pool"));
        let matches_mw = if i < 3 { 157.5 } else { 0.5 };
        assert_rel_close(
            r.pool_matches_mw,
            matches_mw,
            &format!("combined[{i}].matches"),
        );
        assert_eq!(
            r.rented_units.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            [
                "FPGA (VU13P-class spot) [est]",
                "Consumer GPU (RTX 4090 spot) [est]",
                "AI Datacenter GPU (H100/B200 spot) [est]",
            ]
        );
    }

    // Cold-start 1 MW: 50_000/7 GH/s fits in FPGAs alone: 12_500/21 units, 6_250/7 USD/h.
    assert_rel_close(rows[0].rented_units[0].1, 12500.0 / 21.0, "1 MW FPGAs");
    assert_eq!(rows[0].rented_units[1].1, 0.0);
    assert_rel_close(rows[0].one_hour_opex_usd, 6250.0 / 7.0, "1 MW 1h");

    // Cold-start 100 MW: 5_000_000/7 GH/s. No single class is large enough, but together they are:
    //   all 25_000 FPGAs (300_000 GH/s, 37_500 USD/h), all 150_000 RTX 4090s (375_000 GH/s,
    //   60_000 USD/h), then 5_000_000/7 - 675_000 = 275_000/7 GH/s from 550_000/63 H100s
    //   (1_100_000/63 USD/h).
    //   1h = 97_500 + 1_100_000/63 = 7_242_500/63, 6b = 1_448_500/63, 24h = 57_940_000/21.
    let big = &rows[2];
    assert_eq!(big.feasibility, SpotFeasibility::Feasible);
    assert_rel_close(big.rented_units[0].1, 25000.0, "100 MW FPGAs");
    assert_rel_close(big.rented_units[1].1, 150000.0, "100 MW RTX 4090s");
    assert_rel_close(big.rented_units[2].1, 550000.0 / 63.0, "100 MW H100s");
    assert_rel_close(big.one_hour_opex_usd, 7242500.0 / 63.0, "100 MW 1h");
    assert_rel_close(big.six_block_opex_usd, 1448500.0 / 63.0, "100 MW 6b");
    assert_rel_close(big.day_opex_usd, 57940000.0 / 21.0, "100 MW 24h");
    assert!(run_a1_matrices(120.0, 0.05)[6..9]
        .iter()
        .all(|r| r.feasibility == SpotFeasibility::ExceedsSpotLiquidity));

    // Mature: 2.25 PH/s per MW exceeds the pool already at 1 MW.
    for r in &rows[3..] {
        assert_eq!(r.feasibility, SpotFeasibility::ExceedsSpotLiquidity);
        assert!(r.one_hour_opex_usd.is_infinite());
        assert!(r.six_block_opex_usd.is_infinite());
        assert!(r.day_opex_usd.is_infinite());
        assert_eq!(
            r.rented_units.iter().map(|(_, u)| *u).collect::<Vec<_>>(),
            [25000.0, 150000.0, 100000.0]
        );
    }
}

#[test]
fn combined_rental_boundary_skipped_and_uncapped_classes() {
    let unit = |gh, usd, cap| HardwareProfile {
        name: "test",
        gh_per_sec: gh,
        watts: 1_000.0,
        spot_rental_usd_per_hr: usd,
        max_rentable_units: cap,
        unit_capex_usd: 0.0,
        sunk_capex: false,
    };
    // 1 MW of 1 GH/s, 1_000 W units is 1_000 GH/s. Classes: 100 units of 4 GH/s at $2 ($0.50 per
    // GH/s) and 300 units of 2 GH/s at $3 ($1.50) are 400 + 600 = 1_000 GH/s: exactly enough.
    // 1h = 100*2 + 300*3 = 1_100, and six 300 s blocks are half an hour: 550.
    let honest = unit(1.0, None, None);
    let dear = unit(2.0, Some(3.0), Some(300.0));
    let cheap = unit(4.0, Some(2.0), Some(100.0));
    let r = evaluate_combined_rental("edge", 1.0, honest, &[dear, honest, cheap], 300.0);
    assert_eq!(r.feasibility, SpotFeasibility::Feasible);
    assert_eq!(
        r.rented_units.len(),
        2,
        "a class without a price is skipped"
    );
    assert_rel_close(r.rented_units[0].1, 100.0, "cheap units");
    assert_rel_close(r.rented_units[1].1, 300.0, "dear units");
    assert_rel_close(r.one_hour_opex_usd, 1100.0, "edge 1h");
    assert_rel_close(r.six_block_opex_usd, 550.0, "edge 6b");
    assert_rel_close(r.pool_matches_mw, 1.0, "edge matches");

    // One unit fewer is 998 GH/s: not enough.
    let fewer = unit(2.0, Some(3.0), Some(299.0));
    let r = evaluate_combined_rental("edge", 1.0, honest, &[fewer, cheap], 300.0);
    assert_eq!(r.feasibility, SpotFeasibility::ExceedsSpotLiquidity);

    // No cap: 1_000 / 4 = 250 cheap units at $2.
    let uncapped = unit(4.0, Some(2.0), None);
    let r = evaluate_combined_rental("edge", 1.0, honest, &[dear, uncapped], 300.0);
    assert_eq!(r.feasibility, SpotFeasibility::Feasible);
    assert_rel_close(r.rented_units[0].1, 250.0, "uncapped units");
    assert_rel_close(r.one_hour_opex_usd, 500.0, "uncapped 1h");
    assert_eq!(r.rented_units[1].1, 0.0);
}

#[test]
fn run_a1_matrices_matches_exact_fraction_table() {
    // Source: Python `fractions.Fraction` evaluation of all 21 rows at
    // `block_time_secs = 120` (`six_block_hours = 720 / 3600 = 1/5`) and
    // `industrial_usd_per_kwh = 1/20` ($0.05/kWh):
    //
    // Cold-Start (`Honest = RTX 4090`: 5/2 GH/s, 350 W => 5/700 = 1/140 PH/s per MW):
    //   [0]  1 MW vs RTX 4090: ph=1/140, units=20_000/7 <= 150_000 (Feasible),
    //        6b=1_600/7, 1h=8_000/7, 24h=192_000/7, sunk=0, tot1h=8_000/7
    //   [1]  1 MW vs H100:     ph=1/140, units=100_000/63 <= 100_000 (Feasible),
    //        6b=40_000/63, 1h=200_000/63, 24h=1_600_000/21, sunk=0, tot1h=200_000/63
    //   [2]  1 MW vs VU13P:    ph=1/140, units=12_500/21 <= 25_000 (Feasible),
    //        6b=1_250/7, 1h=6_250/7, 24h=150_000/7, sunk=0, tot1h=6_250/7
    //   [3..5]   10 MW: 10x units & OPEX (all Feasible: 28_571.4 < 150k, 15_873.0 < 100k, 5_952.4 < 25k)
    //   [6..8]  100 MW: 100x units & OPEX (all ExceedsSpotLiquidity: 285_714.3 > 150k, 158_730.2 > 100k, 59_523.8 > 25k)
    //
    // Mature (`Honest = ASIC`: 900 GH/s, 400 W => 900/400 = 9/4 PH/s per MW):
    //   [9]  1 MW vs RTX 4090: ph=9/4, units=900_000 > 150_000 (ExceedsSpotLiquidity),
    //        6b=72_000, 1h=360_000, 24h=8_640_000, sunk=0, tot1h=360_000
    //   [10] 1 MW vs H100:     ph=9/4, units=500_000 > 100_000 (ExceedsSpotLiquidity),
    //        6b=200_000, 1h=1_000_000, 24h=24_000_000, sunk=0, tot1h=1_000_000
    //   [11] 1 MW vs VU13P:    ph=9/4, units=187_500 > 25_000 (ExceedsSpotLiquidity),
    //        6b=56_250, 1h=281_250, 24h=6_750_000, sunk=0, tot1h=281_250
    //   [12] 1 MW vs ASIC:     ph=9/4, units=2_500 (Feasible, owned),
    //        hourly_unit=(400/1000)*(1/20)=1/50 => 1h=50, 6b=10, 24h=1_200,
    //        sunk=2_500*1_431=3_577_500, tot1h=3_577_550
    //   [13..16]  10 MW: 10x of [9..12]
    //   [17..20] 100 MW: 100x of [9..12]
    let rows = run_a1_matrices(120.0, 0.05);
    assert_eq!(rows.len(), 21);

    const COLD: &str = "Cold-Start (Honest=GPU)";
    const MATURE: &str = "Mature (Honest=ASIC)";
    const GPU: &str = "Consumer GPU (RTX 4090 spot) [est]";
    const H100: &str = "AI Datacenter GPU (H100/B200 spot) [est]";
    const FPGA: &str = "FPGA (VU13P-class spot) [est]";
    const ASIC: &str = "Dedicated SHA3-256(BLAKE3) ASIC [est]";

    #[allow(clippy::type_complexity)]
    let expected: [(
        &str,
        f64,
        &str,
        f64,
        &str,
        f64,
        SpotFeasibility,
        f64,
        f64,
        f64,
        f64,
        f64,
    ); 21] = [
        (
            COLD,
            1.0,
            GPU,
            1.0 / 140.0,
            GPU,
            20000.0 / 7.0,
            SpotFeasibility::Feasible,
            1600.0 / 7.0,
            8000.0 / 7.0,
            192000.0 / 7.0,
            0.0,
            8000.0 / 7.0,
        ),
        (
            COLD,
            1.0,
            GPU,
            1.0 / 140.0,
            H100,
            100000.0 / 63.0,
            SpotFeasibility::Feasible,
            40000.0 / 63.0,
            200000.0 / 63.0,
            1600000.0 / 21.0,
            0.0,
            200000.0 / 63.0,
        ),
        (
            COLD,
            1.0,
            GPU,
            1.0 / 140.0,
            FPGA,
            12500.0 / 21.0,
            SpotFeasibility::Feasible,
            1250.0 / 7.0,
            6250.0 / 7.0,
            150000.0 / 7.0,
            0.0,
            6250.0 / 7.0,
        ),
        (
            COLD,
            10.0,
            GPU,
            1.0 / 14.0,
            GPU,
            200000.0 / 7.0,
            SpotFeasibility::Feasible,
            16000.0 / 7.0,
            80000.0 / 7.0,
            1920000.0 / 7.0,
            0.0,
            80000.0 / 7.0,
        ),
        (
            COLD,
            10.0,
            GPU,
            1.0 / 14.0,
            H100,
            1000000.0 / 63.0,
            SpotFeasibility::Feasible,
            400000.0 / 63.0,
            2000000.0 / 63.0,
            16000000.0 / 21.0,
            0.0,
            2000000.0 / 63.0,
        ),
        (
            COLD,
            10.0,
            GPU,
            1.0 / 14.0,
            FPGA,
            125000.0 / 21.0,
            SpotFeasibility::Feasible,
            12500.0 / 7.0,
            62500.0 / 7.0,
            1500000.0 / 7.0,
            0.0,
            62500.0 / 7.0,
        ),
        (
            COLD,
            100.0,
            GPU,
            5.0 / 7.0,
            GPU,
            2000000.0 / 7.0,
            SpotFeasibility::ExceedsSpotLiquidity,
            160000.0 / 7.0,
            800000.0 / 7.0,
            19200000.0 / 7.0,
            0.0,
            800000.0 / 7.0,
        ),
        (
            COLD,
            100.0,
            GPU,
            5.0 / 7.0,
            H100,
            10000000.0 / 63.0,
            SpotFeasibility::ExceedsSpotLiquidity,
            4000000.0 / 63.0,
            20000000.0 / 63.0,
            160000000.0 / 21.0,
            0.0,
            20000000.0 / 63.0,
        ),
        (
            COLD,
            100.0,
            GPU,
            5.0 / 7.0,
            FPGA,
            1250000.0 / 21.0,
            SpotFeasibility::ExceedsSpotLiquidity,
            125000.0 / 7.0,
            625000.0 / 7.0,
            15000000.0 / 7.0,
            0.0,
            625000.0 / 7.0,
        ),
        (
            MATURE,
            1.0,
            ASIC,
            2.25,
            GPU,
            900000.0,
            SpotFeasibility::ExceedsSpotLiquidity,
            72000.0,
            360000.0,
            8640000.0,
            0.0,
            360000.0,
        ),
        (
            MATURE,
            1.0,
            ASIC,
            2.25,
            H100,
            500000.0,
            SpotFeasibility::ExceedsSpotLiquidity,
            200000.0,
            1000000.0,
            24000000.0,
            0.0,
            1000000.0,
        ),
        (
            MATURE,
            1.0,
            ASIC,
            2.25,
            FPGA,
            187500.0,
            SpotFeasibility::ExceedsSpotLiquidity,
            56250.0,
            281250.0,
            6750000.0,
            0.0,
            281250.0,
        ),
        (
            MATURE,
            1.0,
            ASIC,
            2.25,
            ASIC,
            2500.0,
            SpotFeasibility::Feasible,
            10.0,
            50.0,
            1200.0,
            3577500.0,
            3577550.0,
        ),
        (
            MATURE,
            10.0,
            ASIC,
            22.5,
            GPU,
            9000000.0,
            SpotFeasibility::ExceedsSpotLiquidity,
            720000.0,
            3600000.0,
            86400000.0,
            0.0,
            3600000.0,
        ),
        (
            MATURE,
            10.0,
            ASIC,
            22.5,
            H100,
            5000000.0,
            SpotFeasibility::ExceedsSpotLiquidity,
            2000000.0,
            10000000.0,
            240000000.0,
            0.0,
            10000000.0,
        ),
        (
            MATURE,
            10.0,
            ASIC,
            22.5,
            FPGA,
            1875000.0,
            SpotFeasibility::ExceedsSpotLiquidity,
            562500.0,
            2812500.0,
            67500000.0,
            0.0,
            2812500.0,
        ),
        (
            MATURE,
            10.0,
            ASIC,
            22.5,
            ASIC,
            25000.0,
            SpotFeasibility::Feasible,
            100.0,
            500.0,
            12000.0,
            35775000.0,
            35775500.0,
        ),
        (
            MATURE,
            100.0,
            ASIC,
            225.0,
            GPU,
            90000000.0,
            SpotFeasibility::ExceedsSpotLiquidity,
            7200000.0,
            36000000.0,
            864000000.0,
            0.0,
            36000000.0,
        ),
        (
            MATURE,
            100.0,
            ASIC,
            225.0,
            H100,
            50000000.0,
            SpotFeasibility::ExceedsSpotLiquidity,
            20000000.0,
            100000000.0,
            2400000000.0,
            0.0,
            100000000.0,
        ),
        (
            MATURE,
            100.0,
            ASIC,
            225.0,
            FPGA,
            18750000.0,
            SpotFeasibility::ExceedsSpotLiquidity,
            5625000.0,
            28125000.0,
            675000000.0,
            0.0,
            28125000.0,
        ),
        (
            MATURE,
            100.0,
            ASIC,
            225.0,
            ASIC,
            250000.0,
            SpotFeasibility::Feasible,
            1000.0,
            5000.0,
            120000.0,
            357750000.0,
            357755000.0,
        ),
    ];

    for (i, (row, exp)) in rows.iter().zip(expected.iter()).enumerate() {
        assert_attack_cost_row(
            row,
            &format!("a1_matrix[{i}]"),
            exp.0,
            exp.1,
            exp.2,
            exp.3,
            exp.4,
            exp.5,
            exp.6,
            exp.7,
            exp.8,
            exp.9,
            exp.10,
            exp.11,
        );
    }

    // Parameter-forwarding check at `block_time_secs = 300` (`six_block_hours = 0.5`)
    // and `industrial_usd_per_kwh = 0.08`:
    //   Row 12 (Mature 1 MW ASIC vs ASIC):
    //     units = 2_500, hourly_unit = (400/1000)*0.08 = 0.032
    //     1h_opex = 2_500*(32/1000) = 80.0
    //     6b_opex = 80.0 * 0.5 = 40.0
    //     day_opex = 80.0 * 24 = 1_920.0
    //     sunk_capex = 3_577_500.0, total_1h = 3_577_580.0
    let custom_rows = run_a1_matrices(300.0, 0.08);
    // Row 0 (Cold-Start 1 MW GPU vs GPU, rented): 1h = 8_000/7, 6b = (8_000/7) * 1/2 = 4_000/7.
    assert_rel_close(
        custom_rows[0].six_block_opex_usd,
        4000.0 / 7.0,
        "a1_matrix custom (300s, $0.08/kWh)[0]: six_block_opex_usd",
    );
    assert_attack_cost_row(
        &custom_rows[12],
        "a1_matrix custom (300s, $0.08/kWh)[12]",
        MATURE,
        1.0,
        ASIC,
        2.25,
        ASIC,
        2500.0,
        SpotFeasibility::Feasible,
        40.0,
        80.0,
        1920.0,
        3577500.0,
        3577580.0,
    );
}

#[test]
fn run_algorithm_sharing_scenarios_matches_hand_arithmetic() {
    // Source: Python `fractions.Fraction` arithmetic from `a1_rental.rs`:
    //   feasible        = ext_mw > target_mw  (strictly > 50% capacity needed to out-hash)
    //   share_pct       = (target_mw / ext_mw) * 100 if ext_mw > 0 else +inf
    //   six_block_hours = (6 * block_time_secs) / 3_600
    //   bribe_opex      = (target_mw * 1_000 kW/MW) * (2 * industrial_usd_per_kwh) * six_block_hours
    //                     if feasible else +inf
    //
    // Note on equal-size peer chains (`ext_mw == target_mw`):
    // `run_algorithm_sharing_scenarios` fixes its three internal scenarios to
    // `(target_mw, ext_mw) in {(10, 500), (10, 100), (10, 0)}`, so an equal-size
    // `10 MW` external peer chain cannot be injected through its public signature
    // (equal-size 10 MW fleet matching is covered via `evaluate_attack_cost` above).
    //
    // Case A: `block_time_secs = 120`, `industrial_usd_per_kwh = 0.05`:
    //   six_block_hours = 720 / 3_600 = 1/5 = 0.2 hr
    //   hashprice_per_kwh = 2 * 0.05 = $0.10/kWh
    //   bribe (when feasible) = 10_000 kW * $0.10/kWh * 0.2 hr = $200.0
    //   [0] 500 MW peer: feasible = true,  share = (10 / 500) * 100 = 2.0%,  bribe = $200.0
    //   [1] 100 MW peer: feasible = true,  share = (10 / 100) * 100 = 10.0%, bribe = $200.0
    //   [2]   0 MW peer: feasible = false, share = +inf,                     bribe = +inf
    let rows_default = run_algorithm_sharing_scenarios(120.0, 0.05);
    assert_eq!(rows_default.len(), 3);

    let check_algo_finite = |r: &AlgoSharingRow,
                             ctx: &str,
                             pow: &str,
                             target: f64,
                             ext: f64,
                             share: f64,
                             bribe: f64,
                             feas: bool| {
        assert_eq!(r.pow_choice, pow, "{ctx}: pow_choice");
        assert_rel_close(
            r.target_network_mw,
            target,
            &format!("{ctx}: target_network_mw"),
        );
        assert_rel_close(
            r.external_same_algo_mw,
            ext,
            &format!("{ctx}: external_same_algo_mw"),
        );
        assert_rel_close(
            r.external_share_needed_pct,
            share,
            &format!("{ctx}: external_share_needed_pct"),
        );
        assert_rel_close(
            r.six_block_bribe_opex_usd,
            bribe,
            &format!("{ctx}: six_block_bribe_opex_usd"),
        );
        assert_eq!(r.feasible_from_external_chain, feas, "{ctx}: feasible");
    };

    check_algo_finite(
        &rows_default[0],
        "algo_default[0]",
        "Single SHA3-256 (if 500 MW equal-eff. peer exists)",
        10.0,
        500.0,
        2.0,
        200.0,
        true,
    );
    check_algo_finite(
        &rows_default[1],
        "algo_default[1]",
        "Single SHA3-256 (if 100 MW equal-eff. peer exists)",
        10.0,
        100.0,
        10.0,
        200.0,
        true,
    );

    assert_eq!(
        rows_default[2].pow_choice,
        "Two-family SHA3-256(BLAKE3) (0 MW peer at launch)"
    );
    assert_rel_close(rows_default[2].target_network_mw, 10.0, "algo[2].target");
    assert_rel_close(rows_default[2].external_same_algo_mw, 0.0, "algo[2].ext");
    assert_pos_infinity(
        rows_default[2].external_share_needed_pct,
        "algo[2].external_share_needed_pct",
    );
    assert_pos_infinity(
        rows_default[2].six_block_bribe_opex_usd,
        "algo[2].six_block_bribe_opex_usd",
    );
    assert!(!rows_default[2].feasible_from_external_chain);

    // Case B: `block_time_secs = 90`, `industrial_usd_per_kwh = 0.08`:
    //   six_block_hours = 540 / 3_600 = 3/20 = 0.15 hr
    //   bribe = 10_000 * (2 * 0.08) * 0.15 = 10_000 * 0.16 * 0.15 = $240.0
    let rows_scaled = run_algorithm_sharing_scenarios(90.0, 0.08);
    assert_eq!(rows_scaled.len(), 3);
    check_algo_finite(
        &rows_scaled[0],
        "algo_scaled[0]",
        "Single SHA3-256 (if 500 MW equal-eff. peer exists)",
        10.0,
        500.0,
        2.0,
        240.0,
        true,
    );
    check_algo_finite(
        &rows_scaled[1],
        "algo_scaled[1]",
        "Single SHA3-256 (if 100 MW equal-eff. peer exists)",
        10.0,
        100.0,
        10.0,
        240.0,
        true,
    );
    assert_pos_infinity(
        rows_scaled[2].external_share_needed_pct,
        "algo_scaled[2].share",
    );
    assert_pos_infinity(
        rows_scaled[2].six_block_bribe_opex_usd,
        "algo_scaled[2].bribe",
    );
    assert!(!rows_scaled[2].feasible_from_external_chain);
}

#[test]
fn reference_links_match_documented_estimates() {
    // Source: documented `[estimate]` link profiles in `a3_starlink::reference_links`
    // and `crates/adversary-sim/README.md`:
    //   [0] Terrestrial Fiber:     rtt=0.05s, up=500 Mbps, down=500 Mbps, cold=0.15s, cached=0.01s
    //   [1] Starlink LEO:          rtt=0.15s, up=15 Mbps,  down=50 Mbps,  cold=0.15s, cached=0.01s
    //   [2] Constrained / Orbital: rtt=0.60s, up=5 Mbps,   down=10 Mbps,  cold=0.15s, cached=0.01s
    let links = reference_links();
    assert_eq!(links.len(), 3);

    let check_link = |l: &LinkProfile,
                      ctx: &str,
                      name: &str,
                      rtt: f64,
                      up: f64,
                      down: f64,
                      cold: f64,
                      cached: f64| {
        assert_eq!(l.name, name, "{ctx}: name");
        assert_rel_close(l.rtt_secs, rtt, &format!("{ctx}: rtt_secs"));
        assert_rel_close(l.uplink_mbps, up, &format!("{ctx}: uplink_mbps"));
        assert_rel_close(l.downlink_mbps, down, &format!("{ctx}: downlink_mbps"));
        assert_rel_close(
            l.cold_verify_secs,
            cold,
            &format!("{ctx}: cold_verify_secs"),
        );
        assert_rel_close(
            l.cached_verify_secs,
            cached,
            &format!("{ctx}: cached_verify_secs"),
        );
    };

    check_link(
        &links[0],
        "links[0]",
        "Terrestrial Fiber (500/500 Mbps, 50ms RTT) [est]",
        0.05,
        500.0,
        500.0,
        0.15,
        0.01,
    );
    check_link(
        &links[1],
        "links[1]",
        "Starlink LEO (15 up / 50 down Mbps, 150ms RTT) [est]",
        0.15,
        15.0,
        50.0,
        0.15,
        0.01,
    );
    check_link(
        &links[2],
        "links[2]",
        "Constrained / Orbital (5 up / 10 down Mbps, 600ms RTT) [est]",
        0.6,
        5.0,
        10.0,
        0.15,
        0.01,
    );
}

#[test]
fn publish_delay_secs_smallest_compact_block_sketch_floor_and_overlap_clamps() {
    // Source: Python `fractions.Fraction` arithmetic from `a3_starlink::publish_delay_secs`:
    //   block_bytes = block_size_kib * 1024
    //   size_scale  = block_size_kib / 2048
    //   cold_verify = cold_verify_secs * size_scale
    //   miss_frac   = clamp(100 - mempool_overlap_pct, 0, 100) / 100
    //   Compact relay:
    //     sketch_bytes  = max(10 * 1024 * size_scale, 2 * 1024)
    //                   = max(5 * block_size_kib, 2048)
    //     miss_bytes    = miss_frac * block_bytes
    //     payload_bytes = sketch_bytes + miss_bytes
    //     verify_secs   = cached_verify_secs + miss_frac * cold_verify
    //   Raw relay:
    //     payload_bytes = block_bytes
    //     verify_secs   = cold_verify
    //   wire_secs = (payload_bytes * 8) / (uplink_mbps * 1_000_000)
    //   d_pub     = 1.5 * rtt_secs + wire_secs + verify_secs
    //
    // Notice the exact `2 KiB` (`2_048 B`) compact-sketch floor crossover:
    //   `5 * block_size_kib == 2048` at `block_size_kib = 409.6`.
    //   - For `block_size_kib = 0` (smallest `u64` block), `1`, and `409` (`n - 1` below 410):
    //     `5 * 409 = 2_045 < 2_048`, so `sketch_bytes = 2_048 B`.
    //   - For `block_size_kib = 410`:
    //     `5 * 410 = 2_050 > 2_048`, so `sketch_bytes = 2_050 B`.
    //
    // Starlink (`rtt = 3/20`, `up = 15`, `cold = 3/20`, `cached = 1/100`):
    //   `1.5 * rtt = 9/40 = 0.225 s`
    //   - `b = 0 KiB`:
    //     * Compact (0% or 100% overlap): payload = 2048 B, wire = 16384 / 15_000_000 = 2048/1_875_000,
    //       verify = 1/100 => d = 9/40 + 2048/1_875_000 + 1/100 = 442_673 / 1_875_000
    //     * Raw (0% or 100% overlap): payload = 0, verify = 0 => d = 9/40 = 0.225
    //   - `b = 1 KiB`:
    //     * Compact, 100% overlap: payload = 2048 B, verify = 1/100 => d = 442_673 / 1_875_000
    //     * Compact,   0% overlap: payload = 2048 + 1024 = 3072 B, wire = 24576 / 15_000_000,
    //       verify = 1/100 + (3/20)*(1/2048) => d = 151_495_451 / 640_000_000
    //     * Raw: payload = 1024 B, verify = 3/40960 => d = 433_189_201 / 1_920_000_000
    //   - `b = 409 KiB`:
    //     * Compact, 100% overlap: sketch = max(2045, 2048) = 2048 B => d = 442_673 / 1_875_000
    //     * Compact,   0% overlap: payload = 2048 + 418_816 = 420_864 B,
    //       verify = 1/100 + (3/20)*(409/2048) => d = 313_226_787 / 640_000_000
    //   - `b = 410 KiB`:
    //     * Compact, 100% overlap: sketch = max(2050, 2048) = 2050 B,
    //       wire = 16_400 / 15_000_000 = 41/37_500 => d = 9/40 + 41/37_500 + 1/100 = 17_707 / 75_000
    //     * Compact,   0% overlap: payload = 2050 + 419_840 = 421_890 B,
    //       verify = 1/100 + (3/20)*(410/2048) => d = 31_362_387 / 64_000_000
    //   - `b = 2048 KiB`:
    //     * Compact, 100% overlap: sketch = 10_240 B => d = 90_173 / 375_000
    //     * Compact,   0% overlap: payload = 10_240 + 2_097_152 = 2_107_392 B,
    //       verify = 0.01 + 0.15 = 0.16 => d = 943_089 / 625_000
    //     * Raw (any overlap): payload = 2_097_152 B, verify = 0.15 => d = 2_800_277 / 1_875_000
    let links = reference_links();
    let starlink = links[1];
    let orbital = links[2];

    assert_rel_close(
        publish_delay_secs(starlink, 0, true, 0.0),
        442673.0 / 1875000.0,
        "starlink 0 KiB compact 0%",
    );
    assert_rel_close(
        publish_delay_secs(starlink, 0, true, 100.0),
        442673.0 / 1875000.0,
        "starlink 0 KiB compact 100%",
    );
    assert_rel_close(
        publish_delay_secs(starlink, 0, false, 0.0),
        9.0 / 40.0,
        "starlink 0 KiB raw 0%",
    );
    assert_rel_close(
        publish_delay_secs(starlink, 0, false, 100.0),
        9.0 / 40.0,
        "starlink 0 KiB raw 100%",
    );

    assert_rel_close(
        publish_delay_secs(starlink, 1, true, 100.0),
        442673.0 / 1875000.0,
        "starlink 1 KiB compact 100%",
    );
    assert_rel_close(
        publish_delay_secs(starlink, 1, true, 0.0),
        151495451.0 / 640000000.0,
        "starlink 1 KiB compact 0%",
    );
    assert_rel_close(
        publish_delay_secs(starlink, 1, false, 0.0),
        433189201.0 / 1920000000.0,
        "starlink 1 KiB raw",
    );

    assert_rel_close(
        publish_delay_secs(starlink, 409, true, 100.0),
        442673.0 / 1875000.0,
        "starlink 409 KiB compact 100% (at 2 KiB sketch floor)",
    );
    assert_rel_close(
        publish_delay_secs(starlink, 409, true, 0.0),
        313226787.0 / 640000000.0,
        "starlink 409 KiB compact 0%",
    );
    assert_rel_close(
        publish_delay_secs(starlink, 410, true, 100.0),
        17707.0 / 75000.0,
        "starlink 410 KiB compact 100% (above 2 KiB sketch floor)",
    );
    assert_rel_close(
        publish_delay_secs(starlink, 410, true, 0.0),
        31362387.0 / 64000000.0,
        "starlink 410 KiB compact 0%",
    );

    assert_rel_close(
        publish_delay_secs(starlink, 2_048, true, 100.0),
        90173.0 / 375000.0,
        "starlink 2048 KiB compact 100%",
    );
    assert_rel_close(
        publish_delay_secs(starlink, 2_048, true, 0.0),
        943089.0 / 625000.0,
        "starlink 2048 KiB compact 0%",
    );
    assert_rel_close(
        publish_delay_secs(starlink, 2_048, false, 0.0),
        2800277.0 / 1875000.0,
        "starlink 2048 KiB raw 0%",
    );
    assert_rel_close(
        publish_delay_secs(starlink, 2_048, false, 100.0),
        2800277.0 / 1875000.0,
        "starlink 2048 KiB raw 100%",
    );

    // Clamp boundaries on Orbital (`rtt = 3/5`, `up = 5`, `cold = 3/20`, `cached = 1/100`)
    // at `2_048 KiB` (`size_scale = 1`, `sketch = 10_240 B`, `block_bytes = 2_097_152 B`):
    //   - `ov = -20%` and `ov = 0%`: `100 - ov` clamped to `100` => `miss_frac = 1`:
    //     payload = 2_107_392 B, wire = 16_859_136 / 5_000_000 = 3.3718272,
    //     verify = 0.01 + 0.15 = 0.16, 1.5 * rtt = 0.90 => d = 692_473 / 156_250 = 4.4318272
    //   - `ov = 75%` (`miss_frac = 1/4`):
    //     payload = 10_240 + 524_288 = 534_528 B, wire = 4_276_224 / 5_000_000 = 0.8552448,
    //     verify = 0.01 + 0.0375 = 0.0475 => d = 2_253_431 / 1_250_000 = 1.8027448
    //   - `ov = 100%` and `ov = 120%`: `100 - ov` clamped to `0` => `miss_frac = 0`:
    //     payload = 10_240 B, wire = 81_920 / 5_000_000 = 0.016384,
    //     verify = 0.01 => d = 57_899 / 62_500 = 0.926384
    assert_rel_close(
        publish_delay_secs(orbital, 2_048, true, -20.0),
        692473.0 / 156250.0,
        "orbital 2048 KiB compact -20% (upper miss clamp)",
    );
    assert_rel_close(
        publish_delay_secs(orbital, 2_048, true, 0.0),
        692473.0 / 156250.0,
        "orbital 2048 KiB compact 0%",
    );
    assert_rel_close(
        publish_delay_secs(orbital, 2_048, true, 75.0),
        2253431.0 / 1250000.0,
        "orbital 2048 KiB compact 75%",
    );
    assert_rel_close(
        publish_delay_secs(orbital, 2_048, true, 100.0),
        57899.0 / 62500.0,
        "orbital 2048 KiB compact 100%",
    );
    assert_rel_close(
        publish_delay_secs(orbital, 2_048, true, 120.0),
        57899.0 / 62500.0,
        "orbital 2048 KiB compact 120% (lower miss clamp)",
    );
}

#[test]
fn evaluate_differential_orphan_all_fields_and_boundaries() {
    // Source: Python `fractions.Fraction` + 50-digit `decimal.Decimal.exp()` from
    // `a3_starlink::evaluate_differential_orphan`:
    //   header_mb_per_year = (144 * (365.25 * 86_400 / T)) / (1_024 * 1_024)
    //                      = 4_544_294_400 / (1_048_576 * T) = 8_875_575 / (2_048 * T)
    //   miner_orphan_pct   = (1 - exp(-(1 - alpha) * d_miner / T)) * 100
    //   maj_orphan_pct     = (1 - exp(-(1 - alpha) * d_maj   / T)) * 100
    //   diff_orphan_pct    = (miner_orphan - maj_orphan) * 100
    let links = reference_links();
    let fiber = links[0];
    let starlink = links[1];
    let orbital = links[2];

    // 1) Zero mempool overlap (0%), Compact, Orbital vs Fiber, alpha=0.01, T=120, B=2048:
    //    hdr   = 591_705 / 16_384 = 36.11480712890625
    //    d_min = 692_473 / 156_250 = 4.4318272
    //    d_maj = 4_198_723 / 15_625_000 = 0.268718272
    //    min%  = 3.59022358303388038
    //    maj%  = 0.221447017905969265
    //    diff% = 3.36877656512791111
    let r_zero_ov = evaluate_differential_orphan(orbital, fiber, 0.01, true, 0.0, 120, 2_048);
    assert_orphan_row(
        &r_zero_ov,
        "zero_overlap_compact",
        orbital.name,
        "Compact",
        0.0,
        120,
        2_048,
        591705.0 / 16384.0,
        692473.0 / 156250.0,
        4198723.0 / 15625000.0,
        3.5902235830338802,
        0.22144701790596927,
        3.368776565127911,
    );

    // 2) Full mempool overlap (100%), Compact, Orbital vs Fiber, alpha=0.01, T=120, B=2048:
    //    hdr   = 591_705 / 16_384
    //    d_min = 57_899 / 62_500 = 0.926384
    //    d_maj = 266_137 / 3_125_000 = 0.08516384
    //    min%  = 0.761353707283031931
    //    maj%  = 0.0702354913235928548
    //    diff% = 0.691118215959439076
    let r_full_ov = evaluate_differential_orphan(orbital, fiber, 0.01, true, 100.0, 120, 2_048);
    assert_orphan_row(
        &r_full_ov,
        "full_overlap_compact",
        orbital.name,
        "Compact",
        100.0,
        120,
        2_048,
        591705.0 / 16384.0,
        57899.0 / 62500.0,
        266137.0 / 3125000.0,
        0.7613537072830319,
        0.07023549132359284,
        0.6911182159594391,
    );

    // 3) Smallest compact block (`0 KiB` and `1 KiB` at 0% overlap), Starlink vs Fiber, alpha=0.01, T=15:
    //    0 KiB:
    //      hdr   = 591_705 / 2_048 = 288.91845703125
    //      d_min = 442_673 / 1_875_000
    //      d_maj = 1_328_637 / 15_625_000 = 0.085032768
    //      min%  = 1.54613169522903127, maj% = 0.559644392215262772, diff% = 0.986487303013768495
    //    1 KiB (0% overlap):
    //      d_min = 151_495_451 / 640_000_000
    //      d_maj = 1_361_958_307 / 16_000_000_000 = 0.0851223941875
    //      min%  = 1.55015628742156798, maj% = 0.560232612832648821, diff% = 0.989923674588919157
    let r_0kib = evaluate_differential_orphan(starlink, fiber, 0.01, true, 98.0, 15, 0);
    assert_orphan_row(
        &r_0kib,
        "smallest_0kib_compact",
        starlink.name,
        "Compact",
        98.0,
        15,
        0,
        591705.0 / 2048.0,
        442673.0 / 1875000.0,
        1328637.0 / 15625000.0,
        1.5461316952290314,
        0.5596443922152629,
        0.9864873030137685,
    );

    let r_1kib = evaluate_differential_orphan(starlink, fiber, 0.01, true, 0.0, 15, 1);
    assert_orphan_row(
        &r_1kib,
        "smallest_1kib_compact_0ov",
        starlink.name,
        "Compact",
        0.0,
        15,
        1,
        591705.0 / 2048.0,
        151495451.0 / 640000000.0,
        1361958307.0 / 16000000000.0,
        1.550156287421568,
        0.5602326128326488,
        0.9899236745889192,
    );

    // 4) Raw relay resets `mempool_overlap_pct` output field to `0.0` even when `98.0` is passed,
    //    and `alpha = 0.25` scales exponent by `1 - 0.25 = 0.75`:
    //    Starlink vs Fiber, Raw, alpha=0.25, T=60, B=1024:
    //      hdr   = 591_705 / 8_192 = 72.2296142578125
    //      d_min = 402_769 / 468_750, d_maj = 1_302_947 / 7_812_500
    //      min%  = 1.06830333730715496, maj% = 0.208254369052249798, diff% = 0.860048968254905166
    let r_raw_q = evaluate_differential_orphan(starlink, fiber, 0.25, false, 98.0, 60, 1_024);
    assert_orphan_row(
        &r_raw_q,
        "raw_ignores_overlap_field",
        starlink.name,
        "Raw",
        0.0,
        60,
        1_024,
        591705.0 / 8192.0,
        402769.0 / 468750.0,
        1302947.0 / 7812500.0,
        1.068303337307155,
        0.2082543690522498,
        0.8600489682549052,
    );

    // 5) Quarter share (`alpha = 0.25`), Compact, 75% overlap, Orbital vs Fiber, T=60, B=1024:
    //    d_min = 3_390_931 / 2_500_000 = 1.3563724
    //    d_maj = 6_751_639 / 62_500_000 = 0.108026224
    //    min%  = 1.68117337039405217, maj% = 0.134941651763906071, diff% = 1.54623171863014610
    let r_comp_q = evaluate_differential_orphan(orbital, fiber, 0.25, true, 75.0, 60, 1_024);
    assert_orphan_row(
        &r_comp_q,
        "quarter_share_compact",
        orbital.name,
        "Compact",
        75.0,
        60,
        1_024,
        591705.0 / 8192.0,
        3390931.0 / 2500000.0,
        6751639.0 / 62500000.0,
        1.6811733703940521,
        0.13494165176390607,
        1.546231718630146,
    );

    // 6) `alpha = 0.0` (infinitesimal miner, `1 - alpha = 1.0`), Compact, 100% overlap,
    //    Starlink vs Fiber, T=120, B=410 (`sketch_bytes = 2_050 B` just above floor):
    //    d_min = 17_707 / 75_000, d_maj = 106_291 / 1_250_000 = 0.0850328
    //    min%  = 0.196551029427573037, maj% = 0.0708355664253473008, diff% = 0.125715463002225737
    let r_zero_alpha = evaluate_differential_orphan(starlink, fiber, 0.0, true, 100.0, 120, 410);
    assert_orphan_row(
        &r_zero_alpha,
        "zero_share_compact",
        starlink.name,
        "Compact",
        100.0,
        120,
        410,
        591705.0 / 16384.0,
        17707.0 / 75000.0,
        106291.0 / 1250000.0,
        0.19655102942757305,
        0.0708355664253473,
        0.12571546300222575,
    );

    // The majority delay follows `majority_link`: Orbital vs Starlink, Compact, 100% overlap, 2_048 KiB.
    let r_maj = evaluate_differential_orphan(orbital, starlink, 0.01, true, 100.0, 120, 2_048);
    assert_rel_close(
        r_maj.majority_delay_secs,
        90173.0 / 375000.0,
        "starlink majority: majority_delay_secs",
    );

    // 7) `alpha = 1.0` (100% hashrate miner: `1 - alpha = 0` => zero competing blocks):
    //    all three orphan percentages are exact `0.0`.
    let r_full_alpha = evaluate_differential_orphan(orbital, fiber, 1.0, true, 90.0, 120, 2_048);
    assert_orphan_row(
        &r_full_alpha,
        "full_share_100pct",
        orbital.name,
        "Compact",
        90.0,
        120,
        2_048,
        591705.0 / 16384.0,
        3990401.0 / 3125000.0,
        2021861.0 / 19531250.0,
        0.0,
        0.0,
        0.0,
    );
}

#[test]
fn run_a3_matrix_matches_exact_fraction_and_decimal_table() {
    // Source: Python `fractions.Fraction` (for `header_mb_per_year`, `publish_delay_secs`,
    // `majority_delay_secs`) + 50-digit `decimal.Decimal.exp()` (for `miner_orphan_pct`,
    // `majority_orphan_pct`, `differential_orphan_pct`) across all 24 rows of
    // `run_a3_matrix()` (`alpha = 1/100`, `majority = Terrestrial Fiber`,
    // `mempool_overlap_pct = 98` for Compact / `0` for Raw,
    // `(T, B_kib) in {(15,256), (30,512), (60,1024), (120,2048), (180,3072), (300,5120)}`):
    //   - Header growth: `(144 * (365.25 * 86_400 / T)) / 2^20 = 8_875_575 / (2_048 * T)`
    //     => T=15: 591_705/2_048, T=30: 591_705/4_096, T=60: 591_705/8_192,
    //        T=120: 591_705/16_384, T=180: 197_235/8_192, T=300: 118_341/8_192.
    //   - Sample Raw row [0] (Starlink, T=15, B=256 KiB = 262_144 B, scale = 1/8):
    //     d_min = 3/2 * 3/20 + (262_144 * 8)/15_000_000 + (3/20)*(1/8)
    //           = 9/40 + 262_144/1_875_000 + 3/160 = 2_876_701 / 7_500_000 s
    //     d_maj = 3/2 * 1/20 + (262_144 * 8)/500_000_000 + 3/160 = 6_121_519 / 62_500_000 s
    //     min%  = 100 * (1 - exp(-(99/100) * (2_876_701 / 7_500_000) / 15)) = 2.4997231791387646%
    //     maj%  = 100 * (1 - exp(-(99/100) * (6_121_519 / 62_500_000) / 15)) = 0.6443475269841807%
    //   - Sample Compact row [6] (Starlink, T=15, B=256 KiB, overlap=98% => miss_frac = 1/50):
    //     sketch = max(10_240 * 1/8, 2_048) = 2_048 B (2 KiB floor active!),
    //     payload = 2_048 + 262_144/50 = 364_544/50 = 182_272/25 B,
    //     verify  = 1/100 + (1/50)*(3/160) = 83/8_000 s
    //     d_min = 9/40 + (182_272/25 * 8)/15_000_000 + 83/8_000 = 89_723_801 / 375_000_000 s
    //     d_maj = 3/40 + (182_272/25 * 8)/500_000_000 + 83/8_000 = 267_161_419 / 3_125_000_000 s
    let rows = run_a3_matrix();
    assert_eq!(rows.len(), 24);

    const SL: &str = "Starlink LEO (15 up / 50 down Mbps, 150ms RTT) [est]";
    const ORB: &str = "Constrained / Orbital (5 up / 10 down Mbps, 600ms RTT) [est]";

    #[allow(clippy::type_complexity)]
    let expected: [(&str, &str, f64, u64, u64, f64, f64, f64, f64, f64, f64); 24] = [
        // Starlink LEO — Raw (`mempool_overlap_pct = 0.0`)
        (
            SL,
            "Raw",
            0.0,
            15,
            256,
            591705.0 / 2048.0,
            2876701.0 / 7500000.0,
            6121519.0 / 62500000.0,
            2.4997231791387646,
            0.6443475269841807,
            1.855375652154584,
        ),
        (
            SL,
            "Raw",
            0.0,
            30,
            512,
            591705.0 / 4096.0,
            2032951.0 / 3750000.0,
            3777769.0 / 31250000.0,
            1.7730893339052092,
            0.3981377281698292,
            1.37495160573538,
        ),
        (
            SL,
            "Raw",
            0.0,
            60,
            1_024,
            591705.0 / 8192.0,
            402769.0 / 468750.0,
            1302947.0 / 7812500.0,
            1.40774417572626,
            0.2748041266820057,
            1.1329400490442545,
        ),
        (
            SL,
            "Raw",
            0.0,
            120,
            2_048,
            591705.0 / 16384.0,
            2800277.0 / 1875000.0,
            4039913.0 / 15625000.0,
            1.2245623378077204,
            0.21308006782394365,
            1.0114822699837769,
        ),
        (
            SL,
            "Raw",
            0.0,
            180,
            3_072,
            197235.0 / 8192.0,
            664913.0 / 312500.0,
            1368483.0 / 3906250.0,
            1.1634261236885037,
            0.19249689302099654,
            0.9709292306675072,
        ),
        (
            SL,
            "Raw",
            0.0,
            300,
            5_120,
            118341.0 / 8192.0,
            159197.0 / 46875.0,
            834197.0 / 1562500.0,
            1.1144899089057871,
            0.17602729630398123,
            0.938462612601806,
        ),
        // Starlink LEO — Compact (`mempool_overlap_pct = 98.0`)
        (
            SL,
            "Compact",
            98.0,
            15,
            256,
            591705.0 / 2048.0,
            89723801.0 / 375000000.0,
            267161419.0 / 3125000000.0,
            1.5667358721341056,
            0.5626560450774403,
            1.004079827056665,
        ),
        (
            SL,
            "Compact",
            98.0,
            30,
            512,
            591705.0 / 4096.0,
            45507701.0 / 187500000.0,
            134310519.0 / 1562500000.0,
            0.7977365951093971,
            0.28326187047305,
            0.5144747246363471,
        ),
        (
            SL,
            "Compact",
            98.0,
            60,
            1_024,
            591705.0 / 8192.0,
            23476451.0 / 93750000.0,
            67904269.0 / 781250000.0,
            0.4123331006105155,
            0.14331102765821233,
            0.2690220729523032,
        ),
        (
            SL,
            "Compact",
            98.0,
            120,
            2_048,
            591705.0 / 16384.0,
            6230413.0 / 23437500.0,
            4337643.0 / 48828125.0,
            0.21907022774753257,
            0.07326196643482745,
            0.1458082613127051,
        ),
        (
            SL,
            "Compact",
            98.0,
            180,
            3_072,
            197235.0 / 8192.0,
            8788951.0 / 31250000.0,
            70900307.0 / 781250000.0,
            0.15456596118604016,
            0.04990136125511801,
            0.10466459993092214,
        ),
        (
            SL,
            "Compact",
            98.0,
            300,
            5_120,
            118341.0 / 8192.0,
            5851451.0 / 18750000.0,
            14779269.0 / 156250000.0,
            0.10293252569498634,
            0.031208945123235642,
            0.0717235805717507,
        ),
        // Constrained / Orbital — Raw (`mempool_overlap_pct = 0.0`)
        (
            ORB,
            "Raw",
            0.0,
            15,
            256,
            591705.0 / 2048.0,
            3345451.0 / 2500000.0,
            6121519.0 / 62500000.0,
            8.453203418747224,
            0.6443475269841807,
            7.808855891763042,
        ),
        (
            ORB,
            "Raw",
            0.0,
            30,
            512,
            591705.0 / 4096.0,
            2220451.0 / 1250000.0,
            3777769.0 / 31250000.0,
            5.693484592767534,
            0.3981377281698292,
            5.295346864597705,
        ),
        (
            ORB,
            "Raw",
            0.0,
            60,
            1_024,
            591705.0 / 8192.0,
            1657951.0 / 625000.0,
            1302947.0 / 7812500.0,
            4.282582821186341,
            0.2748041266820057,
            4.007778694504335,
        ),
        (
            ORB,
            "Raw",
            0.0,
            120,
            2_048,
            591705.0 / 16384.0,
            1376701.0 / 312500.0,
            4039913.0 / 15625000.0,
            3.5692359757383647,
            0.21308006782394365,
            3.356155907914421,
        ),
        (
            ORB,
            "Raw",
            0.0,
            180,
            3_072,
            197235.0 / 8192.0,
            3848853.0 / 625000.0,
            1368483.0 / 3906250.0,
            3.3302742416148248,
            0.19249689302099654,
            3.137777348593828,
        ),
        (
            ORB,
            "Raw",
            0.0,
            300,
            5_120,
            118341.0 / 8192.0,
            1207951.0 / 125000.0,
            834197.0 / 1562500.0,
            3.138678567490141,
            0.17602729630398123,
            2.96265127118616,
        ),
        // Constrained / Orbital — Compact (`mempool_overlap_pct = 98.0`)
        (
            ORB,
            "Compact",
            98.0,
            15,
            256,
            591705.0 / 2048.0,
            115255051.0 / 125000000.0,
            267161419.0 / 3125000000.0,
            5.904001755596931,
            0.5626560450774403,
            5.341345710519491,
        ),
        (
            ORB,
            "Compact",
            98.0,
            30,
            512,
            591705.0 / 4096.0,
            58226451.0 / 62500000.0,
            134310519.0 / 1562500000.0,
            3.027578867068824,
            0.28326187047305,
            2.744316996595774,
        ),
        (
            ORB,
            "Compact",
            98.0,
            60,
            1_024,
            591705.0 / 8192.0,
            29788951.0 / 31250000.0,
            67904269.0 / 781250000.0,
            1.5605518198958037,
            0.14331102765821233,
            1.4172407922375914,
        ),
        (
            ORB,
            "Compact",
            98.0,
            120,
            2_048,
            591705.0 / 16384.0,
            15570201.0 / 15625000.0,
            4337643.0 / 48828125.0,
            0.8187365578575585,
            0.07326196643482745,
            0.7454745914227311,
        ),
        (
            ORB,
            "Compact",
            98.0,
            180,
            3_072,
            197235.0 / 8192.0,
            32491853.0 / 31250000.0,
            70900307.0 / 781250000.0,
            0.5702246252301778,
            0.04990136125511801,
            0.5203232639750598,
        ),
        (
            ORB,
            "Compact",
            98.0,
            300,
            5_120,
            118341.0 / 8192.0,
            7038951.0 / 6250000.0,
            14779269.0 / 156250000.0,
            0.3709668244234485,
            0.031208945123235642,
            0.3397578793002129,
        ),
    ];

    for (i, (row, exp)) in rows.iter().zip(expected.iter()).enumerate() {
        assert_orphan_row(
            row,
            &format!("a3_matrix[{i}]"),
            exp.0,
            exp.1,
            exp.2,
            exp.3,
            exp.4,
            exp.5,
            exp.6,
            exp.7,
            exp.8,
            exp.9,
            exp.10,
        );
    }
}

#[test]
fn run_a3_overlap_sweep_matches_exact_fraction_and_decimal_table() {
    // Source: Python `fractions.Fraction` + 50-digit `decimal.Decimal.exp()` across
    // all 16 rows of `run_a3_overlap_sweep()` (`alpha = 1/100`, `compact = true`,
    // `(T, B_kib) in {(15, 256), (120, 2048)}`, `links in {Starlink, Orbital}`,
    // `overlap in {90.0, 95.0, 98.0, 99.5}` => `miss_frac in {1/10, 1/20, 1/50, 1/200}`):
    //   - At T=15, B=256 (`block_bytes = 262_144`, `sketch = 2_048`, `cold = 3/160`):
    //     `payload = 2_048 + 262_144 * miss_frac`, `verify = 1/100 + (3/160) * miss_frac`.
    //     e.g. row [0] (Starlink, 90% => miss=1/10): payload = 141_312/5 B, verify = 19/1_600 s
    //          => d_min = 9/40 + (141_312/5 * 8)/15_000_000 + 19/1_600 = 6_298_707 / 25_000_000 s.
    //   - At T=120, B=2048 (`block_bytes = 2_097_152`, `sketch = 10_240`, `cold = 3/20`):
    //     `payload = 10_240 + 2_097_152 * miss_frac`, `verify = 1/100 + (3/20) * miss_frac`.
    //     e.g. row [12] (Orbital, 90% => miss=1/10): payload = 1_099_776/5 B, verify = 1/40 s
    //          => d_min = 9/10 + (1_099_776/5 * 8)/5_000_000 + 1/40 = 3_990_401 / 3_125_000 s.
    let rows = run_a3_overlap_sweep();
    assert_eq!(rows.len(), 16);

    const SL: &str = "Starlink LEO (15 up / 50 down Mbps, 150ms RTT) [est]";
    const ORB: &str = "Constrained / Orbital (5 up / 10 down Mbps, 600ms RTT) [est]";

    #[allow(clippy::type_complexity)]
    let expected: [(&str, f64, u64, u64, f64, f64, f64, f64, f64, f64); 16] = [
        // T = 15 s, B = 256 KiB — Starlink LEO
        (
            SL,
            90.0,
            15,
            256,
            591705.0 / 2048.0,
            6298707.0 / 25000000.0,
            54579499.0 / 625000000.0,
            1.6491094688764314,
            0.574701744443906,
            1.0744077244325252,
        ),
        (
            SL,
            95.0,
            15,
            256,
            591705.0 / 2048.0,
            36603041.0 / 150000000.0,
            107724979.0 / 1250000000.0,
            1.597634052792278,
            0.5671733533509695,
            1.0304606994413084,
        ),
        (
            SL,
            98.0,
            15,
            256,
            591705.0 / 2048.0,
            89723801.0 / 375000000.0,
            267161419.0 / 3125000000.0,
            1.5667358721341056,
            0.5626560450774403,
            1.004079827056665,
        ),
        (
            SL,
            99.5,
            15,
            256,
            591705.0 / 2048.0,
            355327601.0 / 1500000000.0,
            1064343619.0 / 12500000000.0,
            1.5512831437537293,
            0.5603973139819882,
            0.9908858297717412,
        ),
        // T = 15 s, B = 256 KiB — Constrained / Orbital
        (
            ORB,
            90.0,
            15,
            256,
            591705.0 / 2048.0,
            23927371.0 / 25000000.0,
            54579499.0 / 625000000.0,
            6.121449912336017,
            0.574701744443906,
            5.54674816789211,
        ),
        (
            ORB,
            95.0,
            15,
            256,
            591705.0 / 2048.0,
            46759291.0 / 50000000.0,
            107724979.0 / 1250000000.0,
            5.985603775491895,
            0.5671733533509695,
            5.418430422140925,
        ),
        (
            ORB,
            98.0,
            15,
            256,
            591705.0 / 2048.0,
            115255051.0 / 125000000.0,
            267161419.0 / 3125000000.0,
            5.904001755596931,
            0.5626560450774403,
            5.341345710519491,
        ),
        (
            ORB,
            99.5,
            15,
            256,
            591705.0 / 2048.0,
            457733851.0 / 500000000.0,
            1064343619.0 / 12500000000.0,
            5.86317418883897,
            0.5603973139819882,
            5.302776874856982,
        ),
        // T = 120 s, B = 2048 KiB — Starlink LEO
        (
            SL,
            90.0,
            120,
            2_048,
            591705.0 / 16384.0,
            573921.0 / 1562500.0,
            2021861.0 / 19531250.0,
            0.3025716146461412,
            0.08536695030858787,
            0.21720466433755328,
        ),
        (
            SL,
            95.0,
            120,
            2_048,
            591705.0 / 16384.0,
            5697851.0 / 18750000.0,
            14740869.0 / 156250000.0,
            0.2503914403646267,
            0.07780150724024604,
            0.17258993312438062,
        ),
        (
            SL,
            98.0,
            120,
            2_048,
            591705.0 / 16384.0,
            6230413.0 / 23437500.0,
            4337643.0 / 48828125.0,
            0.21907022774753257,
            0.07326196643482745,
            0.1458082613127051,
        ),
        (
            SL,
            99.5,
            120,
            2_048,
            591705.0 / 16384.0,
            46275701.0 / 187500000.0,
            134502519.0 / 1562500000.0,
            0.20340593357855055,
            0.07099211869466836,
            0.13241381488388218,
        ),
        // T = 120 s, B = 2048 KiB — Constrained / Orbital
        (
            ORB,
            90.0,
            120,
            2_048,
            591705.0 / 16384.0,
            3990401.0 / 3125000.0,
            2021861.0 / 19531250.0,
            1.047936346593849,
            0.08536695030858787,
            0.962569396285261,
        ),
        (
            ORB,
            95.0,
            120,
            2_048,
            591705.0 / 16384.0,
            6885351.0 / 6250000.0,
            14740869.0 / 156250000.0,
            0.9047486262091983,
            0.07780150724024604,
            0.8269471189689522,
        ),
        (
            ORB,
            98.0,
            120,
            2_048,
            591705.0 / 16384.0,
            15570201.0 / 15625000.0,
            4337643.0 / 48828125.0,
            0.8187365578575585,
            0.07326196643482745,
            0.7454745914227311,
        ),
        (
            ORB,
            99.5,
            120,
            2_048,
            591705.0 / 16384.0,
            58994451.0 / 62500000.0,
            134502519.0 / 1562500000.0,
            0.7757025316516265,
            0.07099211869466836,
            0.7047104129569581,
        ),
    ];

    for (i, (row, exp)) in rows.iter().zip(expected.iter()).enumerate() {
        assert_orphan_row(
            row,
            &format!("a3_overlap_sweep[{i}]"),
            exp.0,
            "Compact",
            exp.1,
            exp.2,
            exp.3,
            exp.4,
            exp.5,
            exp.6,
            exp.7,
            exp.8,
            exp.9,
        );
    }
}
