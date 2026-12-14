//! Reproducible CLI runner for Adversary Harnesses A1, A2, and A3 (`ARCHITECTURE.md` §2 & §5).
//! All hardware/network inputs are explicitly tagged `[estimate]` pending sourced telemetry.

#![forbid(unsafe_code)]

use adversary_sim::{
    a1_rental::{self, SpotFeasibility},
    a2_partition, a3_starlink,
};

fn main() {
    println!("# Continuum — Adversary Simulation Report (`crates/adversary-sim`)");
    println!();
    println!("> **Evidence Status:** Model outputs on `[estimate]` hardware and link inputs (not yet independently sourced).");
    println!();

    println!("## A1: Hashrate-Matched 51% Attack Cost (`T = 120 s`, `$0.05/kWh`)");
    println!();
    println!("| Regime | Network | Honest PH/s | Attacker Profile | Units Needed | Feasibility | 6-Block OPEX | 1h OPEX | Sunk CAPEX | Total 1h At-Risk |");
    println!("| --- | ---: | ---: | --- | ---: | --- | ---: | ---: | ---: | ---: |");
    for r in a1_rental::run_a1_matrices(120.0, 0.05) {
        match r.feasibility {
            SpotFeasibility::Feasible => println!(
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
            ),
            SpotFeasibility::ExceedsSpotLiquidity => println!(
                "| {} | {:.0} MW | {:.3} | {} | {:.0} | INFEASIBLE (exceeds spot) | — | — | — | — |",
                r.regime,
                r.network_mw,
                r.honest_ph_per_sec,
                r.attacker_profile,
                r.attacker_units,
            ),
        }
    }

    println!();
    println!("### A1b: Algorithm-Sharing Overhang (Borrowing Hashrate from a Larger Equal-Efficiency Same-PoW Chain)");
    println!();
    println!("| PoW Choice | Target MW | External Peer MW | Peer Share Needed | 6-Block Hashprice Proxy | Feasible? |");
    println!("| --- | ---: | ---: | ---: | ---: | --- |");
    for r in a1_rental::run_algorithm_sharing_scenarios(120.0, 0.05) {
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
        println!(
            "| {} | {:.0} MW | {:.0} MW | {} | {} | {} |",
            r.pow_choice,
            r.target_network_mw,
            r.external_same_algo_mw,
            share,
            bribe,
            if r.feasible_from_external_chain { "YES (vulnerable)" } else { "NO" }
        );
    }

    println!();
    println!("## A2a: Single-Side Liveness Under Sudden Hashrate Loss (ASERT-2d vs. Exact Window-Based 2,016-Epoch)");
    println!();
    println!("| Drop | Algorithm | 7-Day Blocks | Initial Stall (s) | Hours to <=1.1x T |");
    println!("| ---: | --- | ---: | ---: | ---: |");
    for r in a2_partition::run_a2_liveness_matrix() {
        println!(
            "| {}% | {} | **{}** | {:.1} | {:.1} |",
            r.drop_pct,
            r.algorithm,
            r.blocks_produced_in_7_days,
            r.initial_stall_block_secs,
            r.hours_to_within_10pct_of_target
        );
    }

    println!();
    println!("## A2b: Two-Sided Network Partition & Rejoin Under ASERT-2d");
    println!();
    println!("| Split (Maj/Min) | Duration | Maj Blocks | Min Blocks | Maj Work | Min Work | Minority Reorg Depth | Heaviest Wins? |");
    println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |");
    for r in a2_partition::run_a2_rejoin_matrix() {
        println!(
            "| {}% / {}% | {}h | {} | {} | {:.1} | {:.1} | {} blks | {} |",
            r.majority_pct,
            r.minority_pct,
            r.partition_hours,
            r.majority_blocks,
            r.minority_blocks,
            r.majority_work_units,
            r.minority_work_units,
            r.minority_reorg_depth,
            if r.majority_wins_heaviest_work { "Majority" } else { "Minority" }
        );
    }

    println!();
    println!("## A3a: Differential Orphan Rate (1% Miner Behind Slow Link vs. Terrestrial Fiber Majority, Proportional `B_max`)");
    println!();
    println!("| Slow Link Profile | Relay | T (s) | B_max (KiB) | Headers (MB/yr) | Publish Delay (s) | Miner Orphan % | Diff. Orphan % |");
    println!("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |");
    for r in a3_starlink::run_a3_matrix() {
        println!(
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

    println!();
    println!("## A3b: Compact-Block Mempool Overlap Sensitivity Sweep (`T = 15s / 256 KiB` & `T = 120s / 2 MiB`)");
    println!();
    println!("| Slow Link Profile | T (s) | Mempool Overlap | Publish Delay (s) | Miner Orphan % | Diff. Orphan % |");
    println!("| --- | ---: | ---: | ---: | ---: | ---: |");
    for r in a3_starlink::run_a3_overlap_sweep() {
        println!(
            "| {} | {} | {:.1}% | {:.3} | {:.3}% | +{:.3}% |",
            r.link,
            r.block_time_secs,
            r.mempool_overlap_pct,
            r.publish_delay_secs,
            r.miner_orphan_pct,
            r.differential_orphan_pct
        );
    }
}
