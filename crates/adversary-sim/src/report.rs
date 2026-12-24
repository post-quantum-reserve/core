//! CLI argument parsing, simulation runner with input overrides, and Markdown/JSON report rendering.
//!
//! All hardware, energy, timing, and network inputs remain explicitly tagged `[estimate]` pending
//! sourced telemetry (`ARCHITECTURE.md` §2, §5, and §8).

use core::fmt::Write as _;

use crate::{
    a1_rental::{
        self, AlgoSharingRow, AttackCostRow, CombinedRentalRow, HardwareProfile, SpotFeasibility,
    },
    a2_partition::{self, PartitionRejoinRow, SingleSideLivenessRow},
    a3_starlink::{self, DifferentialOrphanRow, LinkProfile},
};

/// JSON output schema version.
pub const JSON_SCHEMA_VERSION: u32 = 1;

/// Default block interval (`120 s`) for A1 attack-cost calculations (`[estimate]`).
pub const DEFAULT_BLOCK_TIME_SECS: f64 = 120.0;

/// Default industrial electricity price (`$0.05/kWh`) for A1 calculations (`[estimate]`).
pub const DEFAULT_USD_PER_KWH: f64 = 0.05;

/// Evidence status banner shared by Markdown and JSON outputs.
pub const EVIDENCE_STATUS: &str =
    "Model outputs on [estimate] hardware and link inputs (not yet independently sourced).";

/// Selected output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Markdown,
    Json,
}

/// Named rentable GPU hardware profile selectable by `--gpu-usd-per-hr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuProfileSelector {
    /// `Consumer GPU (RTX 4090 spot) [est]` (`reference_profiles()[0]`).
    Rtx4090,
    /// `AI Datacenter GPU (H100/B200 spot) [est]` (`reference_profiles()[1]`).
    H100,
}

impl GpuProfileSelector {
    /// Parses a named GPU profile identifier.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "rtx4090" | "consumer-gpu" | "Consumer GPU (RTX 4090 spot) [est]" => Ok(Self::Rtx4090),
            "h100" | "datacenter-gpu" | "AI Datacenter GPU (H100/B200 spot) [est]" => {
                Ok(Self::H100)
            }
            _ => Err(format!(
                "unknown GPU hardware profile `{raw}` (expected `rtx4090`, `h100`, or the exact profile name)"
            )),
        }
    }

    /// Index into [`a1_rental::reference_profiles`].
    pub const fn profile_index(self) -> usize {
        match self {
            Self::Rtx4090 => 0,
            Self::H100 => 1,
        }
    }
}

/// Named rentable FPGA hardware profile selectable by `--fpga-usd-per-hr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FpgaProfileSelector {
    /// `FPGA (VU13P-class spot) [est]` (`reference_profiles()[2]`).
    Vu13p,
}

impl FpgaProfileSelector {
    /// Parses a named FPGA profile identifier.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "vu13p" | "fpga" | "FPGA (VU13P-class spot) [est]" => Ok(Self::Vu13p),
            _ => Err(format!(
                "unknown FPGA hardware profile `{raw}` (expected `vu13p` or `FPGA (VU13P-class spot) [est]`)"
            )),
        }
    }

    /// Index into [`a1_rental::reference_profiles`].
    pub const fn profile_index(self) -> usize {
        match self {
            Self::Vu13p => 2,
        }
    }
}

/// Validated simulation configuration and CLI overrides.
#[derive(Debug, Clone, PartialEq)]
pub struct SimConfig {
    pub format: OutputFormat,
    pub block_time_secs: f64,
    pub block_time_overridden: bool,
    pub industrial_usd_per_kwh: f64,
    pub usd_per_kwh_overridden: bool,
    pub rtx4090_usd_per_hr: Option<f64>,
    pub h100_usd_per_hr: Option<f64>,
    pub vu13p_usd_per_hr: Option<f64>,
}

impl Default for SimConfig {
    fn default() -> Self {
        Self {
            format: OutputFormat::Markdown,
            block_time_secs: DEFAULT_BLOCK_TIME_SECS,
            block_time_overridden: false,
            industrial_usd_per_kwh: DEFAULT_USD_PER_KWH,
            usd_per_kwh_overridden: false,
            rtx4090_usd_per_hr: None,
            h100_usd_per_hr: None,
            vu13p_usd_per_hr: None,
        }
    }
}

impl SimConfig {
    /// Returns true if every numeric input matches `main`'s defaults without overrides.
    pub fn is_default_inputs(&self) -> bool {
        !self.block_time_overridden
            && !self.usd_per_kwh_overridden
            && self.rtx4090_usd_per_hr.is_none()
            && self.h100_usd_per_hr.is_none()
            && self.vu13p_usd_per_hr.is_none()
    }

    /// Applies any spot-rental overrides to [`a1_rental::reference_profiles`].
    pub fn effective_hardware_profiles(&self) -> [HardwareProfile; 4] {
        let mut profiles = a1_rental::reference_profiles();
        if let Some(price) = self.rtx4090_usd_per_hr {
            profiles[GpuProfileSelector::Rtx4090.profile_index()].spot_rental_usd_per_hr =
                Some(price);
        }
        if let Some(price) = self.h100_usd_per_hr {
            profiles[GpuProfileSelector::H100.profile_index()].spot_rental_usd_per_hr = Some(price);
        }
        if let Some(price) = self.vu13p_usd_per_hr {
            profiles[FpgaProfileSelector::Vu13p.profile_index()].spot_rental_usd_per_hr =
                Some(price);
        }
        profiles
    }
}

/// Complete simulation data across all seven tables (`A1`, `A1b`, `A1c`, `A2a`, `A2b`, `A3a`, `A3b`).
#[derive(Debug, Clone)]
pub struct SimulationReport {
    pub block_time_secs: f64,
    pub industrial_usd_per_kwh: f64,
    pub default_inputs: bool,
    pub hardware_profiles: [HardwareProfile; 4],
    pub link_profiles: [LinkProfile; 3],
    pub a1_attack_cost: Vec<AttackCostRow>,
    pub a1b_algorithm_sharing: Vec<AlgoSharingRow>,
    pub a1c_combined_rental: Vec<CombinedRentalRow>,
    pub a2a_single_side_liveness: Vec<SingleSideLivenessRow>,
    pub a2b_partition_rejoin: Vec<PartitionRejoinRow>,
    pub a3a_differential_orphan: Vec<DifferentialOrphanRow>,
    pub a3b_mempool_overlap_sweep: Vec<DifferentialOrphanRow>,
}

fn parse_positive_finite_f64(flag: &str, raw: &str) -> Result<f64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        return Err(format!(
            "invalid value `{raw}` for `{flag}`: expected a finite number greater than 0"
        ));
    }
    let val: f64 = raw.parse().map_err(|_| {
        format!("invalid value `{raw}` for `{flag}`: could not parse as a floating-point number")
    })?;
    if !val.is_finite() {
        return Err(format!(
            "invalid value `{raw}` for `{flag}`: value must be finite (not NaN or infinity)"
        ));
    }
    if val <= 0.0 {
        return Err(format!(
            "invalid value `{raw}` for `{flag}`: value must be strictly greater than 0"
        ));
    }
    Ok(val)
}

fn parse_named_or_single_price<T, F>(
    flag: &str,
    first: &str,
    next_if_profile: Option<&str>,
    parse_profile: F,
    default_profile: T,
) -> Result<(T, f64, bool), String>
where
    F: FnOnce(&str) -> Result<T, String>,
{
    if let Some((name, price_str)) = first.split_once('=') {
        let selector = parse_profile(name)?;
        let price = parse_positive_finite_f64(flag, price_str)?;
        return Ok((selector, price, false));
    }

    // If `first` starts with an ASCII digit, `+`, `-`, or `.`, or matches `nan`/`inf`/`infinity`,
    // treat it directly as a numeric value for the default profile so malformed numbers like `-1`,
    // `0`, `NaN`, or `inf` produce a numeric validation error rather than an "unknown profile" error.
    let lower = first.to_ascii_lowercase();
    let looks_numeric = first
        .as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_digit() || matches!(*b, b'+' | b'-' | b'.'))
        || matches!(
            lower.as_str(),
            "nan"
                | "+nan"
                | "-nan"
                | "inf"
                | "+inf"
                | "-inf"
                | "infinity"
                | "+infinity"
                | "-infinity"
        );

    if looks_numeric {
        let price = parse_positive_finite_f64(flag, first)?;
        return Ok((default_profile, price, false));
    }

    // Otherwise `first` is a named hardware profile and requires a following price token
    // (unless `next_if_profile` is absent or itself looks like an unknown value when `first` is garbage).
    match parse_profile(first) {
        Ok(selector) => {
            let price_raw = next_if_profile.ok_or_else(|| {
                format!("missing hourly USD price after hardware profile `{first}` for `{flag}`")
            })?;
            let price = parse_positive_finite_f64(flag, price_raw)?;
            Ok((selector, price, true))
        }
        Err(profile_err) => {
            // If there is no second non-flag token, report both unparsable number / unknown profile clearly.
            if next_if_profile.is_none_or(|n| n.starts_with('-')) {
                Err(format!(
                    "invalid argument `{first}` for `{flag}`: neither `<PROFILE>=<USD_PER_HR>` nor a finite positive number ({profile_err})"
                ))
            } else {
                Err(format!("invalid profile in `{flag}`: {profile_err}"))
            }
        }
    }
}

/// Parses command-line arguments (excluding `argv[0]`) into a validated [`SimConfig`].
///
/// Supported flags:
/// - `--json`
/// - `--block-time-secs <SECS>` (or `--block-time-secs=<SECS>`)
/// - `--usd-per-kwh <USD>` (or `--usd-per-kwh=<USD>`)
/// - `--gpu-usd-per-hr <PROFILE>=<USD>` / `--gpu-usd-per-hr <PROFILE> <USD>` / `--gpu-usd-per-hr <USD>`
///   where `<PROFILE>` is `rtx4090` (default when omitted) or `h100` (or the exact profile name)
/// - `--fpga-usd-per-hr <PROFILE>=<USD>` / `--fpga-usd-per-hr <PROFILE> <USD>` / `--fpga-usd-per-hr <USD>`
///   where `<PROFILE>` is `vu13p` (default when omitted, or the exact profile name)
pub fn parse_cli_args<I, S>(args: I) -> Result<SimConfig, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let raw_args: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    let mut cfg = SimConfig::default();
    let mut i = 0;

    while i < raw_args.len() {
        let arg = raw_args[i].as_str();
        if arg == "--json" {
            cfg.format = OutputFormat::Json;
            i += 1;
            continue;
        }

        if let Some(val_str) = arg.strip_prefix("--block-time-secs=") {
            cfg.block_time_secs = parse_positive_finite_f64("--block-time-secs", val_str)?;
            cfg.block_time_overridden = true;
            i += 1;
            continue;
        }
        if arg == "--block-time-secs" {
            let val_str = raw_args
                .get(i + 1)
                .ok_or_else(|| "missing value for `--block-time-secs`".to_string())?;
            cfg.block_time_secs = parse_positive_finite_f64("--block-time-secs", val_str)?;
            cfg.block_time_overridden = true;
            i += 2;
            continue;
        }

        if let Some(val_str) = arg.strip_prefix("--usd-per-kwh=") {
            cfg.industrial_usd_per_kwh = parse_positive_finite_f64("--usd-per-kwh", val_str)?;
            cfg.usd_per_kwh_overridden = true;
            i += 1;
            continue;
        }
        if arg == "--usd-per-kwh" {
            let val_str = raw_args
                .get(i + 1)
                .ok_or_else(|| "missing value for `--usd-per-kwh`".to_string())?;
            cfg.industrial_usd_per_kwh = parse_positive_finite_f64("--usd-per-kwh", val_str)?;
            cfg.usd_per_kwh_overridden = true;
            i += 2;
            continue;
        }

        if let Some(val_str) = arg.strip_prefix("--gpu-usd-per-hr=") {
            let (selector, price, _) = parse_named_or_single_price(
                "--gpu-usd-per-hr",
                val_str,
                None,
                GpuProfileSelector::parse,
                GpuProfileSelector::Rtx4090,
            )?;
            match selector {
                GpuProfileSelector::Rtx4090 => cfg.rtx4090_usd_per_hr = Some(price),
                GpuProfileSelector::H100 => cfg.h100_usd_per_hr = Some(price),
            }
            i += 1;
            continue;
        }
        if arg == "--gpu-usd-per-hr" {
            let first = raw_args
                .get(i + 1)
                .ok_or_else(|| "missing value for `--gpu-usd-per-hr`".to_string())?;
            let second = raw_args.get(i + 2).map(String::as_str);
            let (selector, price, consumed_second) = parse_named_or_single_price(
                "--gpu-usd-per-hr",
                first,
                second,
                GpuProfileSelector::parse,
                GpuProfileSelector::Rtx4090,
            )?;
            match selector {
                GpuProfileSelector::Rtx4090 => cfg.rtx4090_usd_per_hr = Some(price),
                GpuProfileSelector::H100 => cfg.h100_usd_per_hr = Some(price),
            }
            i += if consumed_second { 3 } else { 2 };
            continue;
        }

        if let Some(val_str) = arg.strip_prefix("--fpga-usd-per-hr=") {
            let (selector, price, _) = parse_named_or_single_price(
                "--fpga-usd-per-hr",
                val_str,
                None,
                FpgaProfileSelector::parse,
                FpgaProfileSelector::Vu13p,
            )?;
            match selector {
                FpgaProfileSelector::Vu13p => cfg.vu13p_usd_per_hr = Some(price),
            }
            i += 1;
            continue;
        }
        if arg == "--fpga-usd-per-hr" {
            let first = raw_args
                .get(i + 1)
                .ok_or_else(|| "missing value for `--fpga-usd-per-hr`".to_string())?;
            let second = raw_args.get(i + 2).map(String::as_str);
            let (selector, price, consumed_second) = parse_named_or_single_price(
                "--fpga-usd-per-hr",
                first,
                second,
                FpgaProfileSelector::parse,
                FpgaProfileSelector::Vu13p,
            )?;
            match selector {
                FpgaProfileSelector::Vu13p => cfg.vu13p_usd_per_hr = Some(price),
            }
            i += if consumed_second { 3 } else { 2 };
            continue;
        }

        return Err(format!("unknown flag or argument `{arg}`"));
    }

    Ok(cfg)
}

/// Runs all adversary simulation models using `config`, calling the existing public functions
/// in `a1_rental`, `a2_partition`, and `a3_starlink` without altering any model formula.
pub fn run_simulation(config: &SimConfig) -> SimulationReport {
    let hardware_profiles = config.effective_hardware_profiles();
    let link_profiles = a3_starlink::reference_links();

    let a1_attack_cost = if config.rtx4090_usd_per_hr.is_none()
        && config.h100_usd_per_hr.is_none()
        && config.vu13p_usd_per_hr.is_none()
    {
        a1_rental::run_a1_matrices(config.block_time_secs, config.industrial_usd_per_kwh)
    } else {
        let gpu = hardware_profiles[0];
        let asic = hardware_profiles[3];
        let mut rows = Vec::with_capacity(21);
        for mw in [1.0, 10.0, 100.0] {
            for attacker in &hardware_profiles[0..3] {
                rows.push(a1_rental::evaluate_attack_cost(
                    "Cold-Start (Honest=GPU)",
                    mw,
                    gpu,
                    *attacker,
                    config.block_time_secs,
                    config.industrial_usd_per_kwh,
                ));
            }
        }
        for mw in [1.0, 10.0, 100.0] {
            for attacker in hardware_profiles {
                rows.push(a1_rental::evaluate_attack_cost(
                    "Mature (Honest=ASIC)",
                    mw,
                    asic,
                    attacker,
                    config.block_time_secs,
                    config.industrial_usd_per_kwh,
                ));
            }
        }
        rows
    };

    let a1b_algorithm_sharing = a1_rental::run_algorithm_sharing_scenarios(
        config.block_time_secs,
        config.industrial_usd_per_kwh,
    );

    let a1c_combined_rental =
        a1_rental::run_combined_rental(&hardware_profiles, config.block_time_secs);

    let a2a_single_side_liveness = a2_partition::run_a2_liveness_matrix();
    let a2b_partition_rejoin = a2_partition::run_a2_rejoin_matrix();

    // `a3_starlink::run_a3_matrix()` and `run_a3_overlap_sweep()` evaluate the fixed sweep
    // over `T in {15, 30, 60, 120, 180, 300}` and `T in {15, 120}` respectively.
    let a3a_differential_orphan = a3_starlink::run_a3_matrix();
    let a3b_mempool_overlap_sweep = a3_starlink::run_a3_overlap_sweep();

    SimulationReport {
        block_time_secs: config.block_time_secs,
        industrial_usd_per_kwh: config.industrial_usd_per_kwh,
        default_inputs: config.is_default_inputs(),
        hardware_profiles,
        link_profiles,
        a1_attack_cost,
        a1b_algorithm_sharing,
        a1c_combined_rental,
        a2a_single_side_liveness,
        a2b_partition_rejoin,
        a3a_differential_orphan,
        a3b_mempool_overlap_sweep,
    }
}

/// Renders the Markdown simulation report.
pub fn render_markdown(report: &SimulationReport) -> String {
    let mut out = String::with_capacity(11_000);

    let _ = writeln!(
        out,
        "# Post-Quantum Reserve — Adversary Simulation Report (`crates/adversary-sim`)"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "> **Evidence Status:** Model outputs on `[estimate]` hardware and link inputs (not yet independently sourced)."
    );
    let _ = writeln!(out);

    if report.default_inputs {
        let _ = writeln!(
            out,
            "## A1: Hashrate-Matched 51% Attack Cost (`T = 120 s`, `$0.05/kWh`)"
        );
    } else {
        let _ = writeln!(
            out,
            "## A1: Hashrate-Matched 51% Attack Cost (`T = {} s` [estimate], `${}/kWh` [estimate])",
            report.block_time_secs, report.industrial_usd_per_kwh
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Regime | Network | Honest PH/s | Attacker Profile | Units Needed | Feasibility | 6-Block OPEX | 1h OPEX | Sunk CAPEX | Total 1h At-Risk |"
    );
    let _ = writeln!(
        out,
        "| --- | ---: | ---: | --- | ---: | --- | ---: | ---: | ---: | ---: |"
    );
    for r in &report.a1_attack_cost {
        match r.feasibility {
            SpotFeasibility::Feasible => {
                let _ = writeln!(
                    out,
                    "| {} | {:.0} MW | {:.3} | {} | {:.0} | Feasible | ${:.0} | ${:.0} | ${:.0} | ${:.0} |",
                    r.regime,
                    r.network_mw,
                    r.honest_ph_per_sec,
                    r.attacker_profile,
                    r.attacker_units,
                    r.six_block_opex_usd,
                    r.one_hour_opex_usd,
                    r.sunk_capex_usd,
                    r.total_1h_at_risk_usd
                );
            }
            SpotFeasibility::ExceedsSpotLiquidity => {
                let _ = writeln!(
                    out,
                    "| {} | {:.0} MW | {:.3} | {} | {:.0} | INFEASIBLE (exceeds spot) | — | — | — | — |",
                    r.regime,
                    r.network_mw,
                    r.honest_ph_per_sec,
                    r.attacker_profile,
                    r.attacker_units,
                );
            }
        }
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "### A1b: Algorithm-Sharing Overhang (Borrowing Hashrate from a Larger Equal-Efficiency Same-PoW Chain)"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| PoW Choice | Target MW | External Peer MW | Peer Share Needed | 6-Block Hashprice Proxy | Feasible? |"
    );
    let _ = writeln!(out, "| --- | ---: | ---: | ---: | ---: | --- |");
    for r in &report.a1b_algorithm_sharing {
        let share = if r.external_share_needed_pct.is_finite() {
            format!("{:.1}%", r.external_share_needed_pct)
        } else {
            "N/A".to_string()
        };
        let bribe = if r.six_block_bribe_opex_usd.is_finite() {
            format!("${:.0}", r.six_block_bribe_opex_usd)
        } else {
            "N/A".to_string()
        };
        let _ = writeln!(
            out,
            "| {} | {:.0} MW | {:.0} MW | {} | {} | {} |",
            r.pow_choice,
            r.target_network_mw,
            r.external_same_algo_mw,
            share,
            bribe,
            if r.feasible_from_external_chain {
                "YES (vulnerable)"
            } else {
                "NO"
            }
        );
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "### A1c: Combined Rental (One Attacker Renting All Classes, Cheapest Hash First)"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Regime | Network | Honest PH/s | All Rentals PH/s | Rentals Match Up To | Units Rented | Feasibility | 6-Block OPEX | 1h OPEX |"
    );
    let _ = writeln!(
        out,
        "| --- | ---: | ---: | ---: | ---: | --- | --- | ---: | ---: |"
    );
    for r in &report.a1c_combined_rental {
        let (units, feasibility, six_block, one_hour) = match r.feasibility {
            SpotFeasibility::Feasible => (
                r.rented_units
                    .iter()
                    .filter(|(_, units)| *units > 0.0)
                    .map(|(name, units)| format!("{units:.0} × {name}"))
                    .collect::<Vec<_>>()
                    .join(" + "),
                "Feasible",
                format!("${:.0}", r.six_block_opex_usd),
                format!("${:.0}", r.one_hour_opex_usd),
            ),
            SpotFeasibility::ExceedsSpotLiquidity => (
                "—".to_string(),
                "INFEASIBLE (exceeds all rentals)",
                "—".to_string(),
                "—".to_string(),
            ),
        };
        let _ = writeln!(
            out,
            "| {} | {:.0} MW | {:.3} | {:.3} | {:.2} MW | {} | {} | {} | {} |",
            r.regime,
            r.network_mw,
            r.honest_ph_per_sec,
            r.pool_ph_per_sec,
            r.pool_matches_mw,
            units,
            feasibility,
            six_block,
            one_hour
        );
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "## A2a: Single-Side Liveness Under Sudden Hashrate Loss (ASERT-2d vs. Exact Window-Based 2,016-Epoch)"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Drop | Algorithm | 7-Day Blocks | Initial Stall (s) | Hours to <=1.1x T |"
    );
    let _ = writeln!(out, "| ---: | --- | ---: | ---: | ---: |");
    for r in &report.a2a_single_side_liveness {
        let _ = writeln!(
            out,
            "| {}% | {} | **{}** | {:.1} | {:.1} |",
            r.drop_pct,
            r.algorithm,
            r.blocks_produced_in_7_days,
            r.initial_stall_block_secs,
            r.hours_to_within_10pct_of_target
        );
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "## A2b: Two-Sided Network Partition & Rejoin Under ASERT-2d"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Split (Maj/Min) | Duration | Maj Blocks | Min Blocks | Maj Work | Min Work | Minority Reorg Depth | Heaviest Wins? |"
    );
    let _ = writeln!(
        out,
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |"
    );
    for r in &report.a2b_partition_rejoin {
        let _ = writeln!(
            out,
            "| {}% / {}% | {}h | {} | {} | {:.1} | {:.1} | {} blks | {} |",
            r.majority_pct,
            r.minority_pct,
            r.partition_hours,
            r.majority_blocks,
            r.minority_blocks,
            r.majority_work_units,
            r.minority_work_units,
            r.minority_reorg_depth,
            if r.majority_wins_heaviest_work {
                "Majority"
            } else {
                "Minority"
            }
        );
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "## A3a: Differential Orphan Rate (1% Miner Behind Slow Link vs. Terrestrial Fiber Majority, Proportional `B_max`)"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Slow Link Profile | Relay | T (s) | B_max (KiB) | Headers (MB/yr) | Publish Delay (s) | Miner Orphan % | Diff. Orphan % |"
    );
    let _ = writeln!(
        out,
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    for r in &report.a3a_differential_orphan {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {:.1} | {:.3} | {:.3}% | +{:.3}% |",
            r.link,
            r.relay_mode,
            r.block_time_secs,
            r.block_size_kib,
            r.header_mb_per_year,
            r.publish_delay_secs,
            r.miner_orphan_pct,
            r.differential_orphan_pct
        );
    }

    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "## A3b: Compact-Block Mempool Overlap Sensitivity Sweep (`T = 15s / 256 KiB` & `T = 120s / 2 MiB`)"
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Slow Link Profile | T (s) | Mempool Overlap | Publish Delay (s) | Miner Orphan % | Diff. Orphan % |"
    );
    let _ = writeln!(out, "| --- | ---: | ---: | ---: | ---: | ---: |");
    for r in &report.a3b_mempool_overlap_sweep {
        let _ = writeln!(
            out,
            "| {} | {} | {:.1}% | {:.3} | {:.3}% | +{:.3}% |",
            r.link,
            r.block_time_secs,
            r.mempool_overlap_pct,
            r.publish_delay_secs,
            r.miner_orphan_pct,
            r.differential_orphan_pct
        );
    }

    out
}

/// Escapes a UTF-8 string as a RFC 8259 JSON string literal (including surrounding double quotes).
pub fn push_json_str(buf: &mut String, s: &str) {
    buf.push('"');
    for ch in s.chars() {
        match ch {
            '"' => buf.push_str("\\\""),
            '\\' => buf.push_str("\\\\"),
            '\u{0008}' => buf.push_str("\\b"),
            '\u{000c}' => buf.push_str("\\f"),
            '\n' => buf.push_str("\\n"),
            '\r' => buf.push_str("\\r"),
            '\t' => buf.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(buf, "\\u{:04x}", c as u32);
            }
            c => buf.push(c),
        }
    }
    buf.push('"');
}

/// Formats an `f64` as a valid JSON number, or `null` when non-finite (`Infinity`, `-Infinity`, `NaN`).
/// Never emits `Infinity` or `NaN`.
pub fn push_json_f64(buf: &mut String, v: f64) {
    if !v.is_finite() {
        buf.push_str("null");
        return;
    }
    // Canonicalize -0.0 to 0.0 in JSON output.
    let clean = if v == 0.0 { 0.0 } else { v };
    let start = buf.len();
    let _ = write!(buf, "{clean}");
    // Ensure numbers without decimal point or exponent remain valid JSON numbers;
    // Rust's Display for finite f64 emits standard ASCII decimal or scientific notation.
    debug_assert!(!buf[start..].contains("inf") && !buf[start..].contains("NaN"));
}

fn push_json_opt_f64(buf: &mut String, v: Option<f64>) {
    match v {
        Some(x) => push_json_f64(buf, x),
        None => buf.push_str("null"),
    }
}

fn push_estimated_f64(buf: &mut String, indent: &str, key: &str, value: f64, trailing_comma: bool) {
    buf.push_str(indent);
    push_json_str(buf, key);
    buf.push_str(": { \"value\": ");
    push_json_f64(buf, value);
    buf.push_str(", \"status\": \"estimate\" }");
    if trailing_comma {
        buf.push(',');
    }
    buf.push('\n');
}

fn push_estimated_opt_f64(
    buf: &mut String,
    indent: &str,
    key: &str,
    value: Option<f64>,
    trailing_comma: bool,
) {
    buf.push_str(indent);
    push_json_str(buf, key);
    buf.push_str(": { \"value\": ");
    push_json_opt_f64(buf, value);
    buf.push_str(", \"status\": \"estimate\" }");
    if trailing_comma {
        buf.push(',');
    }
    buf.push('\n');
}

fn push_estimated_i64(buf: &mut String, indent: &str, key: &str, value: i64, trailing_comma: bool) {
    buf.push_str(indent);
    push_json_str(buf, key);
    let _ = write!(buf, ": {{ \"value\": {value}, \"status\": \"estimate\" }}");
    if trailing_comma {
        buf.push(',');
    }
    buf.push('\n');
}

fn push_estimated_bool(
    buf: &mut String,
    indent: &str,
    key: &str,
    value: bool,
    trailing_comma: bool,
) {
    buf.push_str(indent);
    push_json_str(buf, key);
    let _ = write!(buf, ": {{ \"value\": {value}, \"status\": \"estimate\" }}");
    if trailing_comma {
        buf.push(',');
    }
    buf.push('\n');
}

fn push_estimated_f64_slice(
    buf: &mut String,
    indent: &str,
    key: &str,
    values: &[f64],
    trailing_comma: bool,
) {
    buf.push_str(indent);
    push_json_str(buf, key);
    buf.push_str(": { \"value\": [");
    for (idx, v) in values.iter().enumerate() {
        if idx > 0 {
            buf.push_str(", ");
        }
        push_json_f64(buf, *v);
    }
    buf.push_str("], \"status\": \"estimate\" }");
    if trailing_comma {
        buf.push(',');
    }
    buf.push('\n');
}

fn push_estimated_u32_slice(
    buf: &mut String,
    indent: &str,
    key: &str,
    values: &[u32],
    trailing_comma: bool,
) {
    buf.push_str(indent);
    push_json_str(buf, key);
    buf.push_str(": { \"value\": [");
    for (idx, v) in values.iter().enumerate() {
        if idx > 0 {
            buf.push_str(", ");
        }
        let _ = write!(buf, "{v}");
    }
    buf.push_str("], \"status\": \"estimate\" }");
    if trailing_comma {
        buf.push(',');
    }
    buf.push('\n');
}

fn push_estimated_usize_slice(
    buf: &mut String,
    indent: &str,
    key: &str,
    values: &[usize],
    trailing_comma: bool,
) {
    buf.push_str(indent);
    push_json_str(buf, key);
    buf.push_str(": { \"value\": [");
    for (idx, v) in values.iter().enumerate() {
        if idx > 0 {
            buf.push_str(", ");
        }
        let _ = write!(buf, "{v}");
    }
    buf.push_str("], \"status\": \"estimate\" }");
    if trailing_comma {
        buf.push(',');
    }
    buf.push('\n');
}

fn push_orphan_row_json(buf: &mut String, r: &DifferentialOrphanRow, is_last: bool) {
    buf.push_str("    {\n");
    buf.push_str("      \"link\": ");
    push_json_str(buf, r.link);
    buf.push_str(",\n");
    buf.push_str("      \"relay_mode\": ");
    push_json_str(buf, r.relay_mode);
    buf.push_str(",\n");
    buf.push_str("      \"mempool_overlap_pct\": ");
    push_json_f64(buf, r.mempool_overlap_pct);
    buf.push_str(",\n");
    let _ = writeln!(buf, "      \"block_time_secs\": {},", r.block_time_secs);
    let _ = writeln!(buf, "      \"block_size_kib\": {},", r.block_size_kib);
    buf.push_str("      \"header_mb_per_year\": ");
    push_json_f64(buf, r.header_mb_per_year);
    buf.push_str(",\n");
    buf.push_str("      \"publish_delay_secs\": ");
    push_json_f64(buf, r.publish_delay_secs);
    buf.push_str(",\n");
    buf.push_str("      \"majority_delay_secs\": ");
    push_json_f64(buf, r.majority_delay_secs);
    buf.push_str(",\n");
    buf.push_str("      \"miner_orphan_pct\": ");
    push_json_f64(buf, r.miner_orphan_pct);
    buf.push_str(",\n");
    buf.push_str("      \"majority_orphan_pct\": ");
    push_json_f64(buf, r.majority_orphan_pct);
    buf.push_str(",\n");
    buf.push_str("      \"differential_orphan_pct\": ");
    push_json_f64(buf, r.differential_orphan_pct);
    buf.push('\n');
    if is_last {
        buf.push_str("    }\n");
    } else {
        buf.push_str("    },\n");
    }
}

/// Renders the entire simulation report as a single RFC 8259 JSON document:
/// - `schema`: integer schema version (`1`)
/// - `evidence_status`: string noting `[estimate]` inputs
/// - `inputs`: every input parameter used, each explicitly tagged with `"status": "estimate"`
/// - one array per table: `a1_attack_cost`, `a1b_algorithm_sharing`,
///   `a1c_combined_rental`, `a2a_single_side_liveness`, `a2b_partition_rejoin`,
///   `a3a_differential_orphan`, and `a3b_mempool_overlap_sweep`.
pub fn render_json(report: &SimulationReport) -> String {
    let mut out = String::with_capacity(48_000);
    out.push_str("{\n");
    let _ = writeln!(out, "  \"schema\": {JSON_SCHEMA_VERSION},");
    out.push_str("  \"evidence_status\": ");
    push_json_str(&mut out, EVIDENCE_STATUS);
    out.push_str(",\n");

    // Inputs section: every input is explicitly tagged `"status": "estimate"`.
    out.push_str("  \"inputs\": {\n");
    out.push_str("    \"status\": \"estimate\",\n");
    push_estimated_f64(
        &mut out,
        "    ",
        "block_time_secs",
        report.block_time_secs,
        true,
    );
    push_estimated_f64(
        &mut out,
        "    ",
        "industrial_usd_per_kwh",
        report.industrial_usd_per_kwh,
        true,
    );
    push_estimated_f64_slice(&mut out, "    ", "a1_network_mw", &[1.0, 10.0, 100.0], true);

    out.push_str("    \"a1b_algorithm_sharing_cases\": {\n");
    out.push_str("      \"status\": \"estimate\",\n");
    out.push_str("      \"value\": [\n");
    let a1b_inputs = [
        (
            "Single SHA3-256 (if 500 MW equal-eff. peer exists)",
            10.0_f64,
            500.0_f64,
        ),
        (
            "Single SHA3-256 (if 100 MW equal-eff. peer exists)",
            10.0_f64,
            100.0_f64,
        ),
        (
            "Two-family SHA3-256(BLAKE3) (0 MW peer at launch)",
            10.0_f64,
            0.0_f64,
        ),
    ];
    for (idx, (pow_choice, target_mw, ext_mw)) in a1b_inputs.iter().enumerate() {
        out.push_str("        {\n");
        out.push_str("          \"status\": \"estimate\",\n");
        out.push_str("          \"pow_choice\": ");
        push_json_str(&mut out, pow_choice);
        out.push_str(",\n");
        push_estimated_f64(
            &mut out,
            "          ",
            "target_network_mw",
            *target_mw,
            true,
        );
        push_estimated_f64(
            &mut out,
            "          ",
            "external_same_algo_mw",
            *ext_mw,
            false,
        );
        if idx + 1 == a1b_inputs.len() {
            out.push_str("        }\n");
        } else {
            out.push_str("        },\n");
        }
    }
    out.push_str("      ]\n");
    out.push_str("    },\n");

    out.push_str("    \"hardware_profiles\": [\n");
    for (idx, p) in report.hardware_profiles.iter().enumerate() {
        out.push_str("      {\n");
        out.push_str("        \"name\": ");
        push_json_str(&mut out, p.name);
        out.push_str(",\n");
        out.push_str("        \"status\": \"estimate\",\n");
        push_estimated_f64(&mut out, "        ", "gh_per_sec", p.gh_per_sec, true);
        push_estimated_f64(&mut out, "        ", "watts", p.watts, true);
        push_estimated_opt_f64(
            &mut out,
            "        ",
            "spot_rental_usd_per_hr",
            p.spot_rental_usd_per_hr,
            true,
        );
        push_estimated_opt_f64(
            &mut out,
            "        ",
            "max_rentable_units",
            p.max_rentable_units,
            true,
        );
        push_estimated_f64(
            &mut out,
            "        ",
            "unit_capex_usd",
            p.unit_capex_usd,
            true,
        );
        push_estimated_bool(&mut out, "        ", "sunk_capex", p.sunk_capex, false);
        if idx + 1 == report.hardware_profiles.len() {
            out.push_str("      }\n");
        } else {
            out.push_str("      },\n");
        }
    }
    out.push_str("    ],\n");

    out.push_str("    \"a2_parameters\": {\n");
    out.push_str("      \"status\": \"estimate\",\n");
    push_estimated_i64(
        &mut out,
        "      ",
        "target_spacing_secs",
        a2_partition::TARGET_SPACING_SECS,
        true,
    );
    push_estimated_i64(
        &mut out,
        "      ",
        "asert_half_life_secs",
        a2_partition::ASERT_HALF_LIFE_SECS,
        true,
    );
    push_estimated_u32_slice(
        &mut out,
        "      ",
        "liveness_drop_pcts",
        &[40, 50, 60],
        true,
    );
    push_estimated_usize_slice(
        &mut out,
        "      ",
        "epoch_2016_blocks_remaining",
        &[1, 1_008, 2_016],
        true,
    );
    push_estimated_u32_slice(&mut out, "      ", "rejoin_majority_pcts", &[60, 55], true);
    push_estimated_u32_slice(
        &mut out,
        "      ",
        "rejoin_partition_hours",
        &[24, 72],
        false,
    );
    out.push_str("    },\n");

    out.push_str("    \"link_profiles\": [\n");
    for (idx, l) in report.link_profiles.iter().enumerate() {
        out.push_str("      {\n");
        out.push_str("        \"name\": ");
        push_json_str(&mut out, l.name);
        out.push_str(",\n");
        out.push_str("        \"status\": \"estimate\",\n");
        push_estimated_f64(&mut out, "        ", "rtt_secs", l.rtt_secs, true);
        push_estimated_f64(&mut out, "        ", "uplink_mbps", l.uplink_mbps, true);
        push_estimated_f64(&mut out, "        ", "downlink_mbps", l.downlink_mbps, true);
        push_estimated_f64(
            &mut out,
            "        ",
            "cold_verify_secs",
            l.cold_verify_secs,
            true,
        );
        push_estimated_f64(
            &mut out,
            "        ",
            "cached_verify_secs",
            l.cached_verify_secs,
            false,
        );
        if idx + 1 == report.link_profiles.len() {
            out.push_str("      }\n");
        } else {
            out.push_str("      },\n");
        }
    }
    out.push_str("    ],\n");

    out.push_str("    \"a3_parameters\": {\n");
    out.push_str("      \"status\": \"estimate\",\n");
    push_estimated_f64(&mut out, "      ", "miner_share_alpha", 0.01, true);
    push_estimated_f64(
        &mut out,
        "      ",
        "matrix_compact_mempool_overlap_pct",
        98.0,
        true,
    );
    push_estimated_f64_slice(
        &mut out,
        "      ",
        "sweep_mempool_overlap_pcts",
        &[90.0, 95.0, 98.0, 99.5],
        true,
    );
    out.push_str("      \"proportional_envelopes\": {\n");
    out.push_str("        \"status\": \"estimate\",\n");
    out.push_str("        \"value\": [\n");
    let envelopes = [
        (15_u64, 256_u64),
        (30, 512),
        (60, 1_024),
        (120, 2_048),
        (180, 3_072),
        (300, 5_120),
    ];
    for (idx, (t, b_kib)) in envelopes.iter().enumerate() {
        let _ = write!(
            out,
            "          {{ \"block_time_secs\": {t}, \"block_size_kib\": {b_kib}, \"status\": \"estimate\" }}"
        );
        if idx + 1 == envelopes.len() {
            out.push('\n');
        } else {
            out.push_str(",\n");
        }
    }
    out.push_str("        ]\n");
    out.push_str("      }\n");
    out.push_str("    }\n");
    out.push_str("  },\n");

    // Table 1: A1
    out.push_str("  \"a1_attack_cost\": [\n");
    for (idx, r) in report.a1_attack_cost.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str("      \"regime\": ");
        push_json_str(&mut out, r.regime);
        out.push_str(",\n");
        out.push_str("      \"network_mw\": ");
        push_json_f64(&mut out, r.network_mw);
        out.push_str(",\n");
        out.push_str("      \"honest_profile\": ");
        push_json_str(&mut out, r.honest_profile);
        out.push_str(",\n");
        out.push_str("      \"honest_ph_per_sec\": ");
        push_json_f64(&mut out, r.honest_ph_per_sec);
        out.push_str(",\n");
        out.push_str("      \"attacker_profile\": ");
        push_json_str(&mut out, r.attacker_profile);
        out.push_str(",\n");
        out.push_str("      \"attacker_units\": ");
        push_json_f64(&mut out, r.attacker_units);
        out.push_str(",\n");
        let feas_str = match r.feasibility {
            SpotFeasibility::Feasible => "Feasible",
            SpotFeasibility::ExceedsSpotLiquidity => "ExceedsSpotLiquidity",
        };
        out.push_str("      \"feasibility\": ");
        push_json_str(&mut out, feas_str);
        out.push_str(",\n");
        out.push_str("      \"six_block_opex_usd\": ");
        push_json_f64(&mut out, r.six_block_opex_usd);
        out.push_str(",\n");
        out.push_str("      \"one_hour_opex_usd\": ");
        push_json_f64(&mut out, r.one_hour_opex_usd);
        out.push_str(",\n");
        out.push_str("      \"day_opex_usd\": ");
        push_json_f64(&mut out, r.day_opex_usd);
        out.push_str(",\n");
        out.push_str("      \"sunk_capex_usd\": ");
        push_json_f64(&mut out, r.sunk_capex_usd);
        out.push_str(",\n");
        out.push_str("      \"total_1h_at_risk_usd\": ");
        push_json_f64(&mut out, r.total_1h_at_risk_usd);
        out.push('\n');
        if idx + 1 == report.a1_attack_cost.len() {
            out.push_str("    }\n");
        } else {
            out.push_str("    },\n");
        }
    }
    out.push_str("  ],\n");

    // Table 2: A1b
    out.push_str("  \"a1b_algorithm_sharing\": [\n");
    for (idx, r) in report.a1b_algorithm_sharing.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str("      \"pow_choice\": ");
        push_json_str(&mut out, r.pow_choice);
        out.push_str(",\n");
        out.push_str("      \"target_network_mw\": ");
        push_json_f64(&mut out, r.target_network_mw);
        out.push_str(",\n");
        out.push_str("      \"external_same_algo_mw\": ");
        push_json_f64(&mut out, r.external_same_algo_mw);
        out.push_str(",\n");
        out.push_str("      \"external_share_needed_pct\": ");
        push_json_f64(&mut out, r.external_share_needed_pct);
        out.push_str(",\n");
        out.push_str("      \"six_block_bribe_opex_usd\": ");
        push_json_f64(&mut out, r.six_block_bribe_opex_usd);
        out.push_str(",\n");
        let _ = writeln!(
            out,
            "      \"feasible_from_external_chain\": {}",
            r.feasible_from_external_chain
        );
        if idx + 1 == report.a1b_algorithm_sharing.len() {
            out.push_str("    }\n");
        } else {
            out.push_str("    },\n");
        }
    }
    out.push_str("  ],\n");

    // Table 3: A1c (costs are `null` when the rental pool is too small)
    out.push_str("  \"a1c_combined_rental\": [\n");
    for (idx, r) in report.a1c_combined_rental.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str("      \"regime\": ");
        push_json_str(&mut out, r.regime);
        out.push_str(",\n");
        for (key, value) in [
            ("network_mw", r.network_mw),
            ("honest_ph_per_sec", r.honest_ph_per_sec),
            ("pool_ph_per_sec", r.pool_ph_per_sec),
            ("pool_matches_mw", r.pool_matches_mw),
            ("six_block_opex_usd", r.six_block_opex_usd),
            ("one_hour_opex_usd", r.one_hour_opex_usd),
            ("day_opex_usd", r.day_opex_usd),
        ] {
            let _ = write!(out, "      \"{key}\": ");
            push_json_f64(&mut out, value);
            out.push_str(",\n");
        }
        let _ = writeln!(
            out,
            "      \"feasibility\": \"{}\",",
            match r.feasibility {
                SpotFeasibility::Feasible => "Feasible",
                SpotFeasibility::ExceedsSpotLiquidity => "ExceedsSpotLiquidity",
            }
        );
        out.push_str("      \"rented_units\": [\n");
        for (i, (name, units)) in r.rented_units.iter().enumerate() {
            out.push_str("        { \"profile\": ");
            push_json_str(&mut out, name);
            out.push_str(", \"units\": ");
            push_json_f64(&mut out, *units);
            out.push_str(if i + 1 == r.rented_units.len() {
                " }\n"
            } else {
                " },\n"
            });
        }
        out.push_str("      ]\n");
        out.push_str(if idx + 1 == report.a1c_combined_rental.len() {
            "    }\n"
        } else {
            "    },\n"
        });
    }
    out.push_str("  ],\n");

    // Table 4: A2a
    out.push_str("  \"a2a_single_side_liveness\": [\n");
    for (idx, r) in report.a2a_single_side_liveness.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str("      \"algorithm\": ");
        push_json_str(&mut out, r.algorithm);
        out.push_str(",\n");
        let _ = writeln!(out, "      \"drop_pct\": {},", r.drop_pct);
        let _ = writeln!(
            out,
            "      \"blocks_produced_in_7_days\": {},",
            r.blocks_produced_in_7_days
        );
        out.push_str("      \"initial_stall_block_secs\": ");
        push_json_f64(&mut out, r.initial_stall_block_secs);
        out.push_str(",\n");
        out.push_str("      \"hours_to_within_10pct_of_target\": ");
        push_json_f64(&mut out, r.hours_to_within_10pct_of_target);
        out.push('\n');
        if idx + 1 == report.a2a_single_side_liveness.len() {
            out.push_str("    }\n");
        } else {
            out.push_str("    },\n");
        }
    }
    out.push_str("  ],\n");

    // Table 5: A2b
    out.push_str("  \"a2b_partition_rejoin\": [\n");
    for (idx, r) in report.a2b_partition_rejoin.iter().enumerate() {
        out.push_str("    {\n");
        let _ = writeln!(out, "      \"majority_pct\": {},", r.majority_pct);
        let _ = writeln!(out, "      \"minority_pct\": {},", r.minority_pct);
        let _ = writeln!(out, "      \"partition_hours\": {},", r.partition_hours);
        let _ = writeln!(out, "      \"majority_blocks\": {},", r.majority_blocks);
        let _ = writeln!(out, "      \"minority_blocks\": {},", r.minority_blocks);
        out.push_str("      \"majority_work_units\": ");
        push_json_f64(&mut out, r.majority_work_units);
        out.push_str(",\n");
        out.push_str("      \"minority_work_units\": ");
        push_json_f64(&mut out, r.minority_work_units);
        out.push_str(",\n");
        let _ = writeln!(
            out,
            "      \"minority_reorg_depth\": {},",
            r.minority_reorg_depth
        );
        let _ = writeln!(
            out,
            "      \"majority_wins_heaviest_work\": {}",
            r.majority_wins_heaviest_work
        );
        if idx + 1 == report.a2b_partition_rejoin.len() {
            out.push_str("    }\n");
        } else {
            out.push_str("    },\n");
        }
    }
    out.push_str("  ],\n");

    // Table 6: A3a
    out.push_str("  \"a3a_differential_orphan\": [\n");
    for (idx, r) in report.a3a_differential_orphan.iter().enumerate() {
        push_orphan_row_json(&mut out, r, idx + 1 == report.a3a_differential_orphan.len());
    }
    out.push_str("  ],\n");

    // Table 7: A3b
    out.push_str("  \"a3b_mempool_overlap_sweep\": [\n");
    for (idx, r) in report.a3b_mempool_overlap_sweep.iter().enumerate() {
        push_orphan_row_json(
            &mut out,
            r,
            idx + 1 == report.a3b_mempool_overlap_sweep.len(),
        );
    }
    out.push_str("  ]\n");

    out.push_str("}\n");
    out
}
