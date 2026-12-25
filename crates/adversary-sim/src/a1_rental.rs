//! Adversary A1: Hashrate-Matched Rented Compute vs. Dedicated-ASIC 51% Attack Cost Model.
//!
//! Models an attacker matching the **honest network's hashrate** (`GH/s`), NOT its wattage,
//! separating:
//! 1. **Cold-start matrix** (honest fleet = GPU/FPGA, before dedicated ASICs exist)
//! 2. **Mature matrix** (honest fleet = dedicated `SHA3-256(BLAKE3)` ASICs)
//! 3. **Combined rental** (one attacker renting GPUs, H100s and FPGAs together, cheapest hash first)
//! 4. **Algorithm-sharing scenario** (borrowing hashrate from a larger chain sharing single `SHA3-256`
//!    vs. a unique two-family hash `SHA3-256(BLAKE3)` with zero external ASIC overhang)
//!
//! All hardware figures below are explicitly tagged `[estimate]`. The ASIC row and the speed and power
//! of the FPGA row are derived from published figures for other coins (see [`reference_profiles`]).
//! The speed and power of the GPU rows, and all rental prices, unit counts and rental card prices,
//! are not sourced yet.

/// Hardware class parameters for mining `pow_hash` (`wave2` §2.2: `BLAKE3` of the header inside
/// `0x07`-tagged `SHA3-256`, with a `0x08` context digest computed once per template) (`[estimate]`).
#[derive(Debug, Clone, Copy)]
pub struct HardwareProfile {
    pub name: &'static str,
    /// Sustained rate of full PoW hashes per unit in GH/s (`[estimate]`): 3 BLAKE3 compressions and
    /// 1 Keccak-f\[1600\] each (the once-per-template context permutation is left out).
    pub gh_per_sec: f64,
    /// Wall power draw per unit in Watts (`[estimate]`).
    pub watts: f64,
    /// Cloud / marketplace spot rental price in USD/hour (`None` if non-rentable dedicated ASIC).
    pub spot_rental_usd_per_hr: Option<f64>,
    /// Upper bound on globally rentable spot units (`None` if purchased/owned hardware).
    pub max_rentable_units: Option<f64>,
    /// Purchase price per unit in USD (`[estimate]`).
    pub unit_capex_usd: f64,
    /// True if single-purpose hardware (CAPEX becomes stranded if attack destroys coin value).
    pub sunk_capex: bool,
}

/// Whether the required attacker fleet fits within realistic spot-market liquidity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpotFeasibility {
    Feasible,
    ExceedsSpotLiquidity,
}

/// Hashrate-matched 51% attack cost output row.
#[derive(Debug, Clone)]
pub struct AttackCostRow {
    pub regime: &'static str,
    pub network_mw: f64,
    pub honest_profile: &'static str,
    pub honest_ph_per_sec: f64,
    pub attacker_profile: &'static str,
    pub attacker_units: f64,
    pub feasibility: SpotFeasibility,
    pub six_block_opex_usd: f64,
    pub one_hour_opex_usd: f64,
    pub day_opex_usd: f64,
    pub sunk_capex_usd: f64,
    pub total_1h_at_risk_usd: f64,
}

/// Outcome for one attacker renting from every rentable class at once.
///
/// [`AttackCostRow`] tests one class at a time, so it can report every class as too small although
/// the classes together are large enough.
#[derive(Debug, Clone)]
pub struct CombinedRentalRow {
    pub regime: &'static str,
    pub network_mw: f64,
    pub honest_ph_per_sec: f64,
    /// Hashrate of all rentable units of all classes together.
    pub pool_ph_per_sec: f64,
    /// Largest honest network (MW, same honest hardware) that the whole pool can match.
    pub pool_matches_mw: f64,
    /// Units rented per class, cheapest hash first. The whole pool if it is too small.
    pub rented_units: Vec<(&'static str, f64)>,
    pub feasibility: SpotFeasibility,
    /// Rental costs; infinite when the pool is too small.
    pub six_block_opex_usd: f64,
    pub one_hour_opex_usd: f64,
    pub day_opex_usd: f64,
}

/// Algorithm-sharing attack scenario (borrowing hashrate from a larger chain sharing the same PoW).
#[derive(Debug, Clone)]
pub struct AlgoSharingRow {
    pub pow_choice: &'static str,
    pub target_network_mw: f64,
    pub external_same_algo_mw: f64,
    pub external_share_needed_pct: f64,
    pub six_block_bribe_opex_usd: f64,
    pub feasible_from_external_chain: bool,
}

/// Reference 2026 hardware profiles (`[estimate]` — unverified parameter inputs for modeling).
///
/// **ASIC row.** No chip for `pow_hash` exists. The row adds up the
/// energy of its two parts, taken from vendor figures for miners of other coins (read 2026-12-23).
/// The boxes take 12 V, so these are probably ratings without power supply losses:
/// - Keccak-f\[1600\]: Goldshell XT-BOX, 580 GH/s at 400 W. Tari's SHA3x is three chained `SHA3-256`
///   calls, so this is `580 * 3 / 400 = 4.35` G permutations per joule.
/// - BLAKE3: Goldshell AL-BOX, 360 GH/s at 180 W. Alephium hashes a 326-byte header twice
///   (6 + 1 compressions), so this is `360 * 7 / 180 = 14` G compressions per joule.
///
/// Both boxes: <https://goldshellhelp.zendesk.com/hc/en-us/articles/17466093334809-BOX-Series-Miner-Specifications>
///
/// One PoW hash is 3 BLAKE3 compressions and 1 permutation: `1 / (3/14 + 1/4.35) = 2.25` GH/J, or
/// 900 GH/s in a 400 W box. The box is priced like the XT-BOX, which has the same power: the
/// vendor's lowest list price is $1,431, probably without a power supply ($1,639 with one)
/// (<https://www.goldshell.com/product/goldshell-xt-box>). Resellers now ask about $800 to $1,000.
///
/// Both boxes are the vendor's first miner for that hash. With the later Bitmain AL1 (15.6 TH/s at
/// 3,510 W) for the BLAKE3 part the result is 3.06 GH/J, so 2.25 is the low end of this method.
/// Adding two whole machines ignores any saving from sharing one chip.
///
/// **FPGA row.** Derived in the same way from published rates of FPGA miners for other coins (read
/// 2026-12-25), not measured on `pow_hash`:
/// - Keccak-f\[1600\]: Osprey E200 (VU13P), 13.92 GH/s at 420 W on Tari's SHA3x, so 41.76 G
///   permutations per second and 10.06 nJ each (<https://minerstat.com/hardware/osprey-e200-vu13p>).
/// - BLAKE3: Osprey E300 (three VU35P), 19.1 GH/s at 644 W on Alephium, so 133.7 G compressions per
///   second and 4.82 nJ each
///   (<https://www.nicehash.com/profitability-calculator/osprey-electronics-e300-vu35p>).
///
/// One PoW hash takes `3 * 4.82 + 10.06 = 24.5` nJ, or 0.041 GH/J. An E200 holds two VU13P (vendor's
/// product page, as quoted in the review of #653). A VU13P (1,728K LUTs) then does 20.88 G
/// permutations or, scaled from the VU35P (872K LUTs), 88.3 G compressions per second, and
/// `1 / (1/20.88 + 3/88.3) = 12.2` GH/s at 299 W. The row rounds this.
///
/// The row describes a tuned mining box and is near the top of the published range, which gives 14 to
/// 80 nJ per hash (0.070 to 0.013 GH/J):
/// - Low end: one developer claims 9 GH/s at 90 to 100 W on Alephium for a VU13P card at 0.615 V
///   (<https://github.com/asof/ALPH-FPGA>). With the E200 for Keccak that is 14.3 to 14.8 nJ. It is
///   self-reported without a method, so the row does not use it.
/// - High end: post-layout figures at normal voltage give 59 to 80 nJ, dynamic power only (Sugier,
///   IJET 72(3), 2026, <https://doi.org/10.24425/ijet.2026.1716>).
///
/// For a rented class this model reads the speed and never the watts. 12 GH/s is a deliberate upper
/// figure, which favours the attacker. A rented cloud card is probably nearer 3 to 5 GH/s
/// `[estimate]`. Below
/// 9.375 GH/s (at these prices) the RTX 4090 row becomes the cheapest class.
pub fn reference_profiles() -> [HardwareProfile; 4] {
    [
        HardwareProfile {
            name: "Consumer GPU (RTX 4090 spot) [est]",
            gh_per_sec: 2.5,
            watts: 350.0,
            spot_rental_usd_per_hr: Some(0.40),
            max_rentable_units: Some(150_000.0),
            unit_capex_usd: 1_800.0,
            sunk_capex: false,
        },
        HardwareProfile {
            name: "AI Datacenter GPU (H100/B200 spot) [est]",
            gh_per_sec: 4.5,
            watts: 700.0,
            spot_rental_usd_per_hr: Some(2.00),
            max_rentable_units: Some(100_000.0),
            unit_capex_usd: 30_000.0,
            sunk_capex: false,
        },
        HardwareProfile {
            name: "FPGA (VU13P-class spot) [est]",
            gh_per_sec: 12.0,
            watts: 300.0,
            spot_rental_usd_per_hr: Some(1.50),
            max_rentable_units: Some(25_000.0),
            unit_capex_usd: 5_000.0,
            sunk_capex: false,
        },
        HardwareProfile {
            name: "Dedicated SHA3-256(BLAKE3) ASIC [est]",
            gh_per_sec: 900.0,
            watts: 400.0,
            spot_rental_usd_per_hr: None,
            max_rentable_units: None,
            unit_capex_usd: 1_431.0,
            sunk_capex: true,
        },
    ]
}

/// Evaluates a hashrate-matched 51% attack where `honest` consumes `network_mw` and
/// `attacker` matches 100% of `honest`'s total `GH/s`.
pub fn evaluate_attack_cost(
    regime: &'static str,
    network_mw: f64,
    honest: HardwareProfile,
    attacker: HardwareProfile,
    block_time_secs: f64,
    industrial_usd_per_kwh: f64,
) -> AttackCostRow {
    let honest_units = (network_mw * 1_000_000.0) / honest.watts;
    let honest_gh_per_sec = honest_units * honest.gh_per_sec;
    let attacker_units = honest_gh_per_sec / attacker.gh_per_sec;

    let feasibility = match attacker.max_rentable_units {
        Some(cap) if attacker_units > cap => SpotFeasibility::ExceedsSpotLiquidity,
        _ => SpotFeasibility::Feasible,
    };

    let hourly_opex_per_unit = match attacker.spot_rental_usd_per_hr {
        Some(rental) => rental,
        None => (attacker.watts / 1_000.0) * industrial_usd_per_kwh,
    };

    let one_hour_opex_usd = attacker_units * hourly_opex_per_unit;
    let six_block_hours = (6.0 * block_time_secs) / 3_600.0;
    let six_block_opex_usd = one_hour_opex_usd * six_block_hours;
    let day_opex_usd = one_hour_opex_usd * 24.0;
    let sunk_capex_usd = if attacker.sunk_capex {
        attacker_units * attacker.unit_capex_usd
    } else {
        0.0
    };
    let total_1h_at_risk_usd = sunk_capex_usd + one_hour_opex_usd;

    AttackCostRow {
        regime,
        network_mw,
        honest_profile: honest.name,
        honest_ph_per_sec: honest_gh_per_sec / 1_000_000.0,
        attacker_profile: attacker.name,
        attacker_units,
        feasibility,
        six_block_opex_usd,
        one_hour_opex_usd,
        day_opex_usd,
        sunk_capex_usd,
        total_1h_at_risk_usd,
    }
}

/// Runs both Cold-Start (honest = GPU) and Mature (honest = ASIC) matrices across 1, 10, 100 MW.
pub fn run_a1_matrices(block_time_secs: f64, industrial_usd_per_kwh: f64) -> Vec<AttackCostRow> {
    let profiles = reference_profiles();
    let gpu = profiles[0];
    let asic = profiles[3];
    let mut rows = Vec::new();

    for mw in [1.0, 10.0, 100.0] {
        // Cold-start assumes dedicated ASICs do not exist yet (GPU/FPGA attackers only).
        for attacker in &profiles[0..3] {
            rows.push(evaluate_attack_cost(
                "Cold-Start (Honest=GPU)",
                mw,
                gpu,
                *attacker,
                block_time_secs,
                industrial_usd_per_kwh,
            ));
        }
    }
    for mw in [1.0, 10.0, 100.0] {
        for attacker in profiles {
            rows.push(evaluate_attack_cost(
                "Mature (Honest=ASIC)",
                mw,
                asic,
                attacker,
                block_time_secs,
                industrial_usd_per_kwh,
            ));
        }
    }
    rows
}

/// Evaluates an attacker who matches `honest` by renting from all `rentable` classes together,
/// taking the cheapest hashrate first. Classes without a rental price are skipped; a class without
/// a unit cap is unlimited.
pub fn evaluate_combined_rental(
    regime: &'static str,
    network_mw: f64,
    honest: HardwareProfile,
    rentable: &[HardwareProfile],
    block_time_secs: f64,
) -> CombinedRentalRow {
    let honest_gh_per_sec = (network_mw * 1_000_000.0) / honest.watts * honest.gh_per_sec;

    let mut classes: Vec<(HardwareProfile, f64, f64)> = rentable
        .iter()
        .filter_map(|p| {
            p.spot_rental_usd_per_hr
                .map(|usd| (*p, usd, p.max_rentable_units.unwrap_or(f64::INFINITY)))
        })
        .collect();
    classes.sort_by(|(a, a_usd, _), (b, b_usd, _)| {
        (a_usd / a.gh_per_sec).total_cmp(&(b_usd / b.gh_per_sec))
    });

    let pool_gh_per_sec: f64 = classes.iter().map(|(p, _, cap)| p.gh_per_sec * cap).sum();
    let feasible = honest_gh_per_sec <= pool_gh_per_sec;

    let mut missing_gh_per_sec = honest_gh_per_sec;
    let mut one_hour_opex_usd = 0.0;
    let mut rented_units = Vec::with_capacity(classes.len());
    for (p, usd_per_hr, cap) in &classes {
        let units = (missing_gh_per_sec / p.gh_per_sec).min(*cap);
        missing_gh_per_sec = (missing_gh_per_sec - units * p.gh_per_sec).max(0.0);
        one_hour_opex_usd += units * usd_per_hr;
        rented_units.push((p.name, units));
    }
    if !feasible {
        one_hour_opex_usd = f64::INFINITY;
    }

    CombinedRentalRow {
        regime,
        network_mw,
        honest_ph_per_sec: honest_gh_per_sec / 1_000_000.0,
        pool_ph_per_sec: pool_gh_per_sec / 1_000_000.0,
        pool_matches_mw: network_mw * pool_gh_per_sec / honest_gh_per_sec,
        rented_units,
        feasibility: if feasible {
            SpotFeasibility::Feasible
        } else {
            SpotFeasibility::ExceedsSpotLiquidity
        },
        six_block_opex_usd: one_hour_opex_usd * (6.0 * block_time_secs) / 3_600.0,
        one_hour_opex_usd,
        day_opex_usd: one_hour_opex_usd * 24.0,
    }
}

/// Runs [`evaluate_combined_rental`] over both regimes at 1, 10 and 100 MW. `profiles` is in
/// [`reference_profiles`] order: honest GPU first, honest ASIC last.
pub fn run_combined_rental(
    profiles: &[HardwareProfile; 4],
    block_time_secs: f64,
) -> Vec<CombinedRentalRow> {
    let mut rows = Vec::new();
    for (regime, honest) in [
        ("Cold-Start (Honest=GPU)", profiles[0]),
        ("Mature (Honest=ASIC)", profiles[3]),
    ] {
        for mw in [1.0, 10.0, 100.0] {
            rows.push(evaluate_combined_rental(
                regime,
                mw,
                honest,
                &profiles[0..3],
                block_time_secs,
            ));
        }
    }
    rows
}

/// Models borrowing hashrate from a larger chain sharing the same PoW (RFC-002 question).
/// Assumes equal hardware efficiency between peer and target chains; `0 MW peer` is a launch-time assumption.
pub fn run_algorithm_sharing_scenarios(
    block_time_secs: f64,
    industrial_usd_per_kwh: f64,
) -> Vec<AlgoSharingRow> {
    let six_block_hours = (6.0 * block_time_secs) / 3_600.0;
    let cases = [
        ("Single SHA3-256 (if 500 MW equal-eff. peer exists)", 10.0, 500.0),
        ("Single SHA3-256 (if 100 MW equal-eff. peer exists)", 10.0, 100.0),
        ("Two-family SHA3-256(BLAKE3) (0 MW peer at launch)", 10.0, 0.0),
    ];
    cases
        .into_iter()
        .map(|(pow_choice, target_mw, ext_mw)| {
            // Strictly greater external capacity required to out-hash the honest chain (>50%).
            let feasible = ext_mw > target_mw;
            let share_pct = if ext_mw > 0.0 {
                (target_mw / ext_mw) * 100.0
            } else {
                f64::INFINITY
            };
            // Hashprice proxy: 2x industrial electricity (~$0.10/kWh) to compensate peer miners' foregone rewards.
            let bribe_opex = if feasible {
                (target_mw * 1_000.0) * (industrial_usd_per_kwh * 2.0) * six_block_hours
            } else {
                f64::INFINITY
            };
            AlgoSharingRow {
                pow_choice,
                target_network_mw: target_mw,
                external_same_algo_mw: ext_mw,
                external_share_needed_pct: share_pct,
                six_block_bribe_opex_usd: bribe_opex,
                feasible_from_external_chain: feasible,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_consistency_and_monotonicity_invariants() {
        let profiles = reference_profiles();

        // Invariant 1: When attacker == honest, required units == network_watts / watts.
        for p in profiles {
            let r = evaluate_attack_cost("Same", 10.0, p, p, 120.0, 0.05);
            let expected_units = (10.0 * 1_000_000.0) / p.watts;
            assert!((r.attacker_units - expected_units).abs() < 1e-6);
        }

        // Invariant 2: Hashrate conservation — attacker_units * attacker.gh_per_sec == honest_gh_per_sec.
        let asic = profiles[3];
        let gpu = profiles[0];
        let r = evaluate_attack_cost("Mature", 10.0, asic, gpu, 120.0, 0.05);
        assert!((r.attacker_units * gpu.gh_per_sec - r.honest_ph_per_sec * 1_000_000.0).abs() < 1e-3);
        // Matching 10 MW of ASICs with RTX 4090s exceeds spot liquidity.
        assert_eq!(r.feasibility, SpotFeasibility::ExceedsSpotLiquidity);

        // Invariant 3: Linear scaling in network_mw.
        let r1 = evaluate_attack_cost("Cold", 1.0, gpu, gpu, 120.0, 0.05);
        let r10 = evaluate_attack_cost("Cold", 10.0, gpu, gpu, 120.0, 0.05);
        assert!((r10.one_hour_opex_usd - 10.0 * r1.one_hour_opex_usd).abs() < 1e-6);
        assert!((r10.attacker_units - 10.0 * r1.attacker_units).abs() < 1e-6);

        // Invariant 4: Rentable profiles have zero sunk CAPEX; single-purpose ASIC has positive sunk CAPEX.
        assert_eq!(r1.sunk_capex_usd, 0.0);
        let r_asic = evaluate_attack_cost("Mature", 10.0, asic, asic, 120.0, 0.05);
        assert!(r_asic.sunk_capex_usd > 0.0);

        // Invariant 5: Unique two-family PoW has zero external same-algo chain overhang.
        let algos = run_algorithm_sharing_scenarios(120.0, 0.05);
        assert!(!algos.last().unwrap().feasible_from_external_chain);
    }
}
