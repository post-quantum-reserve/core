#!/usr/bin/env python3
"""Deterministic unit tests for tools/hopping-sim/hopping_sim.py.

Every expected value cites an independent source rather than the tool's own output:
  1. Lean-generated consensus vectors in vectors/asert_vectors.json (AsertSpec.lean).
  2. Consensus specification constants and emission anchors in
     rfcs/specs/wave2-tier1-consensus.md sections 3.2, 3.3, 3.3.1, 5, and 6.2.
  3. Hand-worked ODE, renewal-theory, and integer arithmetic derived in comments.
"""

from __future__ import annotations

from dataclasses import replace
from fractions import Fraction
import json
import math
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


TOOL_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOL_DIR.parent.parent
SCRIPT_PATH = TOOL_DIR / "hopping_sim.py"
ASERT_VECTORS_PATH = REPO_ROOT / "vectors" / "asert_vectors.json"

sys.path.insert(0, str(TOOL_DIR))
import hopping_sim as hs  # noqa: E402


# Verbatim 21 anchor rows from rfcs/specs/wave2-tier1-consensus.md section 5 table.
SECTION_5_EMISSION_ANCHORS: tuple[tuple[int, int, int], ...] = (
    (0, 0, 0),
    (1, 798_539_509, 798_539_509),
    (2, 798_538_902, 1_597_078_411),
    (1_314_900, 354_906_674, 700_000_000_000_000),
    (2_629_800, 199_634_992, 1_050_000_000_000_000),
    (2_629_801, 199_634_915, 1_050_000_199_634_915),
    (7_889_400, 49_908_744, 1_575_000_000_000_000),
    (18_408_600, 12_477_186, 1_837_500_000_000_000),
    (19_736_006, 11_040_097, 1_853_079_321_174_474),
    (19_736_007, 11_040_098, 1_853_079_332_214_572),
    (39_447_000, 3_119_297, 1_968_750_000_000_000),
    (81_523_800, 779_825, 2_034_375_000_000_000),
    (165_677_400, 194_957, 2_067_187_500_000_000),
    (43_084_013_400, 3, 2_099_871_826_171_875),
    (74_311_696_404, 1, 2_099_925_686_199_659),
    (74_311_696_405, 0, 2_099_925_686_199_659),
    (74_311_696_406, 1, 2_099_925_686_199_660),
    (18_408_599_999_997_370_199, 0, 2_099_999_999_999_699),
    (18_408_599_999_997_370_200, 1, 2_099_999_999_999_700),
    (18_408_599_999_997_370_201, 0, 2_099_999_999_999_700),
    (18_446_744_073_709_551_615, 0, 2_099_999_999_999_700),
)


class TestAsertAndConsensusRules(unittest.TestCase):
    """Verify consensus rules against Lean vectors and wave2 spec anchors."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.vectors = json.loads(ASERT_VECTORS_PATH.read_text(encoding="utf-8"))

    def test_all_lean_asert_rows(self) -> None:
        # Source: vectors/asert_vectors.json ("asert" array, 560 rows exported from AsertSpec.lean).
        rows = self.vectors["asert"]
        self.assertEqual(len(rows), 560)
        for idx, row in enumerate(rows):
            anchor = int(row["anchor"], 16)
            expected = int(row["expected"], 16)
            got = hs.asert_next_target_u256(anchor, row["height_delta"], row["time_delta"])
            self.assertEqual(got, expected, f"asert[{idx}] mismatch for {row}")

    def test_all_lean_nbits_compress_and_timestamp_rows(self) -> None:
        # Source: vectors/asert_vectors.json ("nbits", "compress", and "timestamps" arrays).
        for idx, row in enumerate(self.vectors["nbits"]):
            nb = row["n_bits"]
            self.assertEqual(hs.canonical_nbits(nb), row["canonical"], f"nbits[{idx}] canonical")
            self.assertEqual(hs.expand_nbits(nb), int(row["expand"], 16), f"nbits[{idx}] expand")
        for idx, row in enumerate(self.vectors["compress"]):
            target = int(row["target"], 16)
            nb = hs.compress_target(target)
            self.assertEqual(nb, row["n_bits"], f"compress[{idx}] n_bits")
            self.assertEqual(hs.expand_nbits(nb), int(row["expand"], 16), f"compress[{idx}] expand")
        for idx, row in enumerate(self.vectors["timestamps"]):
            ancestors = row["ancestors"]
            self.assertEqual(hs.mtp11(ancestors), row["mtp11"], f"timestamps[{idx}] mtp11")
            self.assertEqual(
                hs.valid_timestamp(ancestors, row["candidate"]),
                row["valid"],
                f"timestamps[{idx}] valid",
            )

    def test_spec_hand_check_anchors_and_comparison_half_lives(self) -> None:
        # Source: rfcs/specs/wave2-tier1-consensus.md section 3.3.1 hand-check anchors:
        #   (2^200, height_delta = 5, time_delta = 600 +/- 3*H) -> 2^203 / 2^197
        #   (2^252, 0, H) -> 2^252 (clamped).
        anchor = 1 << 200
        h_spec = 172_800
        self.assertEqual(hs.asert_next_target_u256(anchor, 5, 600 + 3 * h_spec), 1 << 203)
        self.assertEqual(hs.asert_next_target_u256(anchor, 5, 600 - 3 * h_spec), 1 << 197)
        self.assertEqual(hs.asert_next_target_u256(1 << 252, 0, h_spec), 1 << 252)

        # Hand arithmetic for custom half-lives (1 h = 3600 s, 12 h = 43200 s, 4 d = 345600 s):
        # at drift = 0 (r = 0, q = 0), poly(0) = 65536 -> target == anchor;
        # at drift = +H (r = 0, q = 1), target == 2 * anchor;
        # at drift = -H (r = 0, q = -1), target == anchor / 2.
        for hl in (3_600, 43_200, 345_600):
            self.assertEqual(hs.asert_next_target_u256(anchor, 10, 1_200, half_life_secs=hl), anchor)
            self.assertEqual(
                hs.asert_next_target_u256(anchor, 10, 1_200 + hl, half_life_secs=hl),
                anchor << 1,
            )
            self.assertEqual(
                hs.asert_next_target_u256(anchor, 10, 1_200 - hl, half_life_secs=hl),
                anchor >> 1,
            )

    def test_section_5_emission_anchors_and_90_day_plan(self) -> None:
        # Source: rfcs/specs/wave2-tier1-consensus.md section 5 mandatory table (21 anchors).
        for height, expected_sub, expected_sup in SECTION_5_EMISSION_ANCHORS:
            self.assertEqual(hs.subsidy_at_height(height), expected_sub, f"subsidy({height})")
            self.assertEqual(hs.scheduled_supply_after(height), expected_sup, f"supply({height})")

        # Hand arithmetic for 90-day planned schedule at T = 120 s:
        #   N_plan = (90 * 86,400) / 120 = 7,776,000 / 120 = 64,800 blocks.
        #   S(64,800) = floor(2,100,000,000,000,000 * 64,800 / (64,800 + 2,629,800))
        #             = floor(136,080,000,000,000,000,000 / 2,694,600)
        #             = 50,501,002,004,008 atoms = "505010.02004008" PQR.
        self.assertEqual(hs.scheduled_supply_after(64_800), 50_501_002_004_008)
        self.assertEqual(hs.format_atoms_as_pqr(50_501_002_004_008), "505010.02004008")


class TestHandWorkedModelCases(unittest.TestCase):
    """Check model against closed-form hand arithmetic (issue #481 item 5)."""

    def test_analytical_formulas_against_hand_values(self) -> None:
        # Hand arithmetic from ODE D(t) = M - (M - D_0) * 2^(-t / H) for D_0 = 1, M = 10, H = 172800:
        #   t = 0        -> 10 - 9 * 1    = 1.0
        #   t = 172800   -> 10 - 9 * 1/2  = 5.5
        #   t = 345600   -> 10 - 9 * 1/4  = 7.75
        #   t = 691200   -> 10 - 9 * 1/16 = 9.4375
        #   t = H*log2(9)  -> 10 - 9 * 1/9  = 9.0
        #   t = H*log2(90) -> 10 - 9 * 1/90 = 9.9
        h_spec = 172_800
        self.assertAlmostEqual(hs.analytical_asert_step_difficulty(1.0, 10.0, 0.0, h_spec), 1.0, places=12)
        self.assertAlmostEqual(hs.analytical_asert_step_difficulty(1.0, 10.0, 172_800.0, h_spec), 5.5, places=12)
        self.assertAlmostEqual(hs.analytical_asert_step_difficulty(1.0, 10.0, 345_600.0, h_spec), 7.75, places=12)
        self.assertAlmostEqual(hs.analytical_asert_step_difficulty(1.0, 10.0, 691_200.0, h_spec), 9.4375, places=12)
        self.assertAlmostEqual(
            hs.analytical_asert_step_difficulty(1.0, 10.0, h_spec * math.log2(9.0), h_spec),
            9.0,
            places=12,
        )
        self.assertAlmostEqual(
            hs.analytical_asert_step_difficulty(1.0, 10.0, h_spec * math.log2(90.0), h_spec),
            9.9,
            places=12,
        )

        # Renewal-reward integral for Exp(1/120) waits exceeding 600 s (5 mean intervals):
        #   (1 + 5) * exp(-5) = 6 * exp(-5) = 0.040427681994512805.
        self.assertAlmostEqual(
            hs.analytical_poisson_slow_time_share(120.0, 600.0),
            6.0 * math.exp(-5.0),
            places=15,
        )

    def test_no_switching_group_gives_120s_blocks_and_renewal_slow_share(self) -> None:
        # Hand expectation over 90 days (64,800 blocks) with no switching group:
        #   - switches == 0
        #   - avg_wait_secs == 120.0 s (wave2 section 3.3.1 target spacing, +/- 0.5 s over 3 seeds)
        #   - slow_time_share_pct == 100 * 6 * exp(-5) = 4.0428% (+/- 0.5 percentage points)
        #   - issued_delta_pct == 0.0% (+/- 0.3%)
        spec = hs.ScenarioSpec(
            key="test_steady_only",
            label="Steady only",
            horizon_days=90,
            half_life_secs=hs.SPEC_HALF_LIFE_SECS,
            steady_anchor_target=hs.DEFAULT_ANCHOR_TARGET,
            initial_difficulty_mult=Fraction(1, 1),
            parity_difficulty_mult=Fraction(1, 1),
            steady_hashrate_mult=Fraction(1, 1),
            switching_size_mult=Fraction(0, 1),
            join_margin=Fraction(5, 100),
            reaction_delay_secs=600,
        )
        summary = hs.run_scenario(spec, base_seed=1001, num_runs=3)
        self.assertEqual(summary.switches.mean, 0.0)
        self.assertIsNone(summary.steady_vs_other_per_work)
        self.assertAlmostEqual(summary.avg_wait_secs.mean, 120.0, delta=0.5)
        self.assertAlmostEqual(
            summary.slow_time_share_pct.mean,
            100.0 * 6.0 * math.exp(-5.0),
            delta=0.5,
        )
        self.assertAlmostEqual(summary.issued_delta_pct.mean, 0.0, delta=0.3)

    def test_permanent_tenfold_increase_settles_at_half_life_schedule(self) -> None:
        # Hand arithmetic for permanent 10x step at t = 0 under H = 172,800 s (2 days):
        #   - D(2 d)  = 5.5
        #   - D(4 d)  = 7.75
        #   - D(8 d)  = 9.4375
        #   - D(20 d) = 10 - 9 / 1024 = 9.9912109375
        #   - Post-20d block spacing settles to 120.0 s (+/- 0.6 s across 3 seeds over days 20..90)
        #   - Total excess blocks over 90 days = (172,800 / 120) * log2(10) = 1,440 * log2(10) = 4,783.6
        #     (wave2 section 6.2 formula), so blocks_mined == 64,800 + 4,783.6 = 69,583.6 (+/- 150).
        checkpoints = (172_800, 345_600, 691_200, 1_728_000)
        spec = hs.ScenarioSpec(
            key="test_perm_10x",
            label="Permanent 10x",
            horizon_days=90,
            half_life_secs=hs.SPEC_HALF_LIFE_SECS,
            steady_anchor_target=hs.DEFAULT_ANCHOR_TARGET,
            initial_difficulty_mult=Fraction(1, 1),
            parity_difficulty_mult=Fraction(1, 1),
            steady_hashrate_mult=Fraction(10, 1),
            switching_size_mult=Fraction(0, 1),
            join_margin=Fraction(5, 100),
            reaction_delay_secs=600,
            checkpoints_secs=checkpoints,
        )
        summary = hs.run_scenario(spec, base_seed=2002, num_runs=3)
        expected_cp = {
            172_800: 5.5,
            345_600: 7.75,
            691_200: 9.4375,
            1_728_000: 10.0 - 9.0 / 1024.0,
        }
        for cp_secs, hand_d in expected_cp.items():
            sim_d = summary.checkpoint_difficulties[cp_secs].mean
            self.assertAlmostEqual(sim_d, hand_d, delta=0.05 * hand_d)

        self.assertIsNotNone(summary.post_20d_avg_wait_secs)
        assert summary.post_20d_avg_wait_secs is not None
        self.assertAlmostEqual(summary.post_20d_avg_wait_secs.mean, 120.0, delta=0.6)
        hand_total_blocks = 64_800.0 + 1_440.0 * math.log2(10.0)
        self.assertAlmostEqual(summary.blocks_mined.mean, hand_total_blocks, delta=150.0)


class TestHoppingDynamics(unittest.TestCase):
    """Verify reaction-delay, shock, and half-life invariants on fast 30-day trajectories."""

    def test_delay_and_half_life_shape_swings_as_predicted(self) -> None:
        # Under 10x switching group at D_parity = 1.5 over 30 days:
        #   1. A 6 h exit/entry lag overshoots further than a 10 min lag -> larger swing, fewer switches.
        #   2. Longer half-lives damp peak-to-trough swings monotonically:
        #      swing(1 h) > swing(12 h) > swing(2 d) > swing(4 d).
        fast_spec = hs.ScenarioSpec(
            key="s10_fast",
            label="10x 10m",
            horizon_days=30,
            half_life_secs=hs.SPEC_HALF_LIFE_SECS,
            steady_anchor_target=hs.DEFAULT_ANCHOR_TARGET,
            initial_difficulty_mult=Fraction(3, 2),
            parity_difficulty_mult=Fraction(3, 2),
            steady_hashrate_mult=Fraction(1, 1),
            switching_size_mult=Fraction(10, 1),
            join_margin=Fraction(5, 100),
            reaction_delay_secs=600,
        )
        slow_spec = hs.ScenarioSpec(
            key="s10_slow",
            label="10x 6h",
            horizon_days=30,
            half_life_secs=hs.SPEC_HALF_LIFE_SECS,
            steady_anchor_target=hs.DEFAULT_ANCHOR_TARGET,
            initial_difficulty_mult=Fraction(3, 2),
            parity_difficulty_mult=Fraction(3, 2),
            steady_hashrate_mult=Fraction(1, 1),
            switching_size_mult=Fraction(10, 1),
            join_margin=Fraction(5, 100),
            reaction_delay_secs=21_600,
        )
        fast_res = hs.simulate_single_run(fast_spec, seed=3001)
        slow_res = hs.simulate_single_run(slow_spec, seed=3001)
        self.assertGreater(fast_res.switches, slow_res.switches)
        self.assertGreater(slow_res.difficulty_swing_ratio, fast_res.difficulty_swing_ratio)

        swings_by_hl: list[float] = []
        for hl in (3_600, 43_200, 172_800, 345_600):
            hl_spec = hs.ScenarioSpec(
                key=f"hl_{hl}",
                label=f"hl {hl}",
                horizon_days=30,
                half_life_secs=hl,
                steady_anchor_target=hs.DEFAULT_ANCHOR_TARGET,
                initial_difficulty_mult=Fraction(3, 2),
                parity_difficulty_mult=Fraction(3, 2),
                steady_hashrate_mult=Fraction(1, 1),
                switching_size_mult=Fraction(10, 1),
                join_margin=Fraction(5, 100),
                reaction_delay_secs=21_600,
            )
            swings_by_hl.append(hs.simulate_single_run(hl_spec, seed=3002).difficulty_swing_ratio)
        self.assertGreater(swings_by_hl[0], swings_by_hl[1])
        self.assertGreater(swings_by_hl[1], swings_by_hl[2])
        self.assertGreater(swings_by_hl[2], swings_by_hl[3])

    def test_price_jumps_and_one_day_visitor_match_hand_bounds(self) -> None:
        # 1. Price +50% at day 10 raises parity difficulty 1.5 -> 2.25, requiring +1440*log2(1.5)
        #    = +842.4 extra blocks; price -50% drops parity to 0.75 < 1.0, driving hoppers out and
        #    costing -1440*log2(1.5) = -842.4 blocks while D relaxes from ~1.5 to 1.0.
        up_spec = hs.ScenarioSpec(
            key="p_up",
            label="Price up",
            horizon_days=30,
            half_life_secs=hs.SPEC_HALF_LIFE_SECS,
            steady_anchor_target=hs.DEFAULT_ANCHOR_TARGET,
            initial_difficulty_mult=Fraction(3, 2),
            parity_difficulty_mult=Fraction(3, 2),
            steady_hashrate_mult=Fraction(1, 1),
            switching_size_mult=Fraction(3, 1),
            join_margin=Fraction(5, 100),
            reaction_delay_secs=3_600,
            price_jump_at_secs=10 * 86_400,
            price_after_jump=Fraction(3, 2),
        )
        down_spec = hs.ScenarioSpec(
            key="p_down",
            label="Price down",
            horizon_days=30,
            half_life_secs=hs.SPEC_HALF_LIFE_SECS,
            steady_anchor_target=hs.DEFAULT_ANCHOR_TARGET,
            initial_difficulty_mult=Fraction(3, 2),
            parity_difficulty_mult=Fraction(3, 2),
            steady_hashrate_mult=Fraction(1, 1),
            switching_size_mult=Fraction(3, 1),
            join_margin=Fraction(5, 100),
            reaction_delay_secs=3_600,
            price_jump_at_secs=10 * 86_400,
            price_after_jump=Fraction(1, 2),
        )
        up_res = hs.simulate_single_run(up_spec, seed=4001)
        down_res = hs.simulate_single_run(down_spec, seed=4001)
        self.assertGreater(up_res.issued_delta_pqr, 0.0)
        self.assertLess(down_res.issued_delta_pqr, 0.0)

        # 2. 1-day 10x visitor (M = 11 for 86,400 s = 0.5 H starting from D = 1.0):
        #    Hand ODE peak at end of day: D_peak = 11 - 10 * 2^(-0.5) = 3.928932.
        #    After leaving forever at day 6, D decays back to 1.0 by day 30 (12 half-lives),
        #    so net 30-day block count returns to 21,600 (+/- 1.0%), and steady miners earn >1.5x
        #    as many coins per unit of work as the self-diluted 1-day visitor.
        vis_spec = hs.ScenarioSpec(
            key="vis_10x",
            label="1-day 10x visitor",
            horizon_days=30,
            half_life_secs=hs.SPEC_HALF_LIFE_SECS,
            steady_anchor_target=hs.DEFAULT_ANCHOR_TARGET,
            initial_difficulty_mult=Fraction(1, 1),
            parity_difficulty_mult=Fraction(1, 1),
            steady_hashrate_mult=Fraction(1, 1),
            switching_size_mult=Fraction(0, 1),
            join_margin=Fraction(5, 100),
            reaction_delay_secs=600,
            visitor_size_mult=Fraction(10, 1),
            visitor_start_secs=5 * 86_400,
            visitor_end_secs=6 * 86_400,
            checkpoints_secs=(6 * 86_400,),
        )
        vis_res = hs.simulate_single_run(vis_spec, seed=4002)
        hand_peak = 11.0 - 10.0 * (2.0 ** -0.5)
        self.assertAlmostEqual(vis_res.checkpoint_difficulties[6 * 86_400], hand_peak, delta=0.35)
        self.assertAlmostEqual(vis_res.issued_delta_pct, 0.0, delta=1.0)
        self.assertIsNotNone(vis_res.steady_vs_other_per_work)
        assert vis_res.steady_vs_other_per_work is not None
        self.assertGreater(vis_res.steady_vs_other_per_work, 1.5)


    def _spec(self, **changes: object) -> "hs.ScenarioSpec":
        fields: dict[str, object] = {
            "key": "t",
            "label": "t",
            "horizon_days": 30,
            "half_life_secs": 172_800,
            "steady_anchor_target": 1 << 200,
            "initial_difficulty_mult": Fraction(1),
            "parity_difficulty_mult": Fraction(1),
            "steady_hashrate_mult": Fraction(1),
            "switching_size_mult": Fraction(0),
            "join_margin": Fraction(5, 100),
            "reaction_delay_secs": 600,
        }
        fields.update(changes)
        return hs.ScenarioSpec(**fields)  # type: ignore[arg-type]

    def test_join_margin_and_both_delays_match_hand_turning_points(self) -> None:
        # 10x group, D_parity = 3, join margin 50%, delay 1 day = 0.5 H. Same ODE as above:
        #   leaves 1 day after D = 3 while M = 11:       peak   = 11 - (11 - 3) * 2^-0.5 = 5.343
        #   joins 1 day after D = 3 / 1.5 = 2, M = 1:    trough = 1 + (2 - 1) * 2^-0.5   = 1.707
        spec = self._spec(
            initial_difficulty_mult=Fraction(3),
            parity_difficulty_mult=Fraction(3),
            switching_size_mult=Fraction(10),
            join_margin=Fraction(1, 2),
            reaction_delay_secs=86_400,
        )
        res = hs.run_scenario(spec, base_seed=5001, num_runs=3)
        self.assertAlmostEqual(res.max_difficulty.mean, 11 - 8 * 2**-0.5, delta=0.3)
        self.assertAlmostEqual(res.min_difficulty.mean, 1 + 2**-0.5, delta=0.1)

    def test_one_day_visitor_coins_per_work_match_hand_block_count(self) -> None:
        # 10x visitor for 1 day from D = 1: D_peak = 3.928932, so the day has
        #   (86,400 + 172,800 * log2(3.928932)) / 120 = 3,562.8 blocks, 10/11 of them = 3,238.9
        #   for the visitor's 10 units of work-days: 323.9 blocks per unit.
        # The other 21,600 - 3,238.9 = 18,361.1 blocks of the 30 days pay the steady miners for
        #   30 units: 612.0 blocks per unit. Ratio 612.0 / 323.9 = 1.890.
        spec = self._spec(
            visitor_size_mult=Fraction(10),
            visitor_start_secs=5 * 86_400,
            visitor_end_secs=6 * 86_400,
        )
        res = hs.run_scenario(spec, base_seed=6001, num_runs=5)
        assert res.steady_vs_other_per_work is not None
        self.assertAlmostEqual(res.steady_vs_other_per_work.mean, 1.890, delta=0.08)

    def test_longest_wait_matches_extreme_value_of_exponential_waits(self) -> None:
        # The longest of N = 64,800 waits with mean 120 s averages 120 * (ln N + 0.5772) = 1,399 s
        # with standard deviation 120 * pi / sqrt(6) = 154 s, so 5 runs average within 4 * 69 s.
        res = hs.run_scenario(self._spec(horizon_days=90), base_seed=7001, num_runs=5)
        self.assertAlmostEqual(res.max_wait_secs.mean, 1_399.0, delta=276.0)
        self.assertEqual(len({run.blocks_mined for run in res.runs}), 5)

    def test_slow_time_share_when_group_holds_difficulty_at_parity(self) -> None:
        # D_parity = 5, 10x group: present (5 - 1) / 10 = 40% of the time. Away, blocks average
        # 600 s, so (1 + 1) * e^-1 = 73.576% of that time is slow; present, they average
        # 600 / 11 s, so (1 + 11) * e^-11 = 0.020%. Total 0.6 * 73.576 + 0.4 * 0.020 = 44.15%.
        self.assertAlmostEqual(100 * hs.analytical_hover_slow_time_share(5.0, 10.0), 44.15, places=2)
        spec = self._spec(
            initial_difficulty_mult=Fraction(5),
            parity_difficulty_mult=Fraction(5),
            switching_size_mult=Fraction(10),
        )
        res = hs.run_scenario(spec, base_seed=8001, num_runs=3)
        self.assertAlmostEqual(res.slow_time_share_pct.mean, 44.15, delta=3.0)

    def test_steady_miners_collect_the_emission_over_difficulty(self) -> None:
        # A unit of work earns 1 / D. Alone from D = 1, steady miners collect the whole plan. With
        # a 10x group that joins below 5 / 1.05 and leaves above 5, D stays near 4.9 and they
        # collect 1 / 4.9 = 20.4% of it (30 days, so about 1 point of start-up and noise).
        alone = hs.run_scenario(self._spec(), base_seed=9001, num_runs=3)
        group = hs.run_scenario(
            self._spec(
                initial_difficulty_mult=Fraction(5),
                parity_difficulty_mult=Fraction(5),
                switching_size_mult=Fraction(10),
            ),
            base_seed=9001,
            num_runs=3,
        )
        for res, share in ((alone, 100.0), (group, 20.4)):
            got = [100 * run.steady_atoms / run.planned_issued_atoms for run in res.runs]
            self.assertAlmostEqual(sum(got) / len(got), share, delta=2.0)


class TestReportWiring(unittest.TestCase):
    """The printed rows use the inputs that their labels and issue #481 name."""

    def test_suite_rows_use_the_inputs_of_issue_481(self) -> None:
        suite = hs.build_full_suite()
        grid = [(s, d) for s in (1, 3, 10) for d in (600, 3_600, 21_600)]
        for name, half_life in (
            ("main_2d", 172_800),
            ("half_life_3600", 3_600),
            ("half_life_43200", 43_200),
            ("half_life_345600", 345_600),
        ):
            rows = suite[name]
            self.assertEqual([(r.switching_size_mult, r.reaction_delay_secs) for r in rows], grid)
            self.assertEqual({r.half_life_secs for r in rows}, {half_life})
            self.assertEqual({r.parity_difficulty_mult for r in rows}, {Fraction(3, 2)})
        self.assertEqual(
            [(r.switching_size_mult, r.price_after_jump, r.visitor_size_mult) for r in suite["shocks_2d"]],
            [(s, Fraction(3, 2), 0) for s in (1, 3, 10)]
            + [(s, Fraction(1, 2), 0) for s in (1, 3, 10)]
            + [(0, 1, s) for s in (1, 3, 10)],
        )
        self.assertEqual(
            [(r.parity_difficulty_mult, r.initial_difficulty_mult, r.switching_size_mult) for r in suite["parity_2d"]],
            [(p, p, s) for p in (2, 3, 5, 8) for s in (1, 3, 10)],
        )
        for rows in suite.values():
            self.assertEqual({r.horizon_days for r in rows}, {90})
            self.assertEqual({r.join_margin for r in rows}, {Fraction(1, 20)})
        # The labels say "1 h delay", "day 30" and "day 10..11"; the headings say 2 days.
        day = 86_400
        price_rows, visitor_rows = suite["shocks_2d"][:6], suite["shocks_2d"][6:]
        self.assertEqual({r.reaction_delay_secs for r in price_rows + suite["parity_2d"]}, {3_600})
        self.assertEqual({r.half_life_secs for r in suite["shocks_2d"] + suite["parity_2d"]}, {2 * day})
        self.assertEqual({r.price_jump_at_secs for r in price_rows}, {30 * day})
        self.assertEqual({(r.visitor_start_secs, r.visitor_end_secs) for r in visitor_rows}, {(10 * day, 11 * day)})

    def test_report_prints_each_table_under_its_heading(self) -> None:
        results = {
            name: [hs.run_scenario(replace(row, label=f"{name} row"), 1, 1) for row in rows[:1]]
            for name, rows in hs.build_full_suite(horizon_days=1).items()
        }
        manifest = hs.build_assumptions_manifest(
            horizon_days=1,
            num_runs=1,
            base_seed=1,
            anchor_target=1 << 200,
            parity_difficulty=Fraction(3, 2),
            join_margin=Fraction(1, 20),
        )
        sections = hs.render_full_markdown_report(manifest, results).split("\n## ")
        self.assertEqual(
            [
                (part.split(" ", 1)[0], line.split(" ")[1])
                for part in sections
                for line in part.splitlines()
                if " row | " in line
            ],
            [
                ("1.", "hand_checks"),
                ("2.", "main_2d"),
                ("3.", "shocks_2d"),
                ("4.", "half_life_3600"),
                ("4.", "half_life_43200"),
                ("4.", "half_life_345600"),
                ("5.", "parity_2d"),
            ],
        )

    def test_table_columns_hold_the_metric_of_their_header(self) -> None:
        self.assertEqual(hs._spread([1.0, 2.0, 6.0]), hs.MetricSpread(3.0, 1.0, 6.0))
        run = hs.run_scenario(hs.build_full_suite(horizon_days=1)["main_2d"][0], 1, 1)
        made_up = {
            name: hs.MetricSpread(float(i), float(i), float(i))
            for i, name in enumerate(
                (
                    "switches",
                    "avg_wait_secs",
                    "max_wait_secs",
                    "slow_time_share_pct",
                    "difficulty_swing_ratio",
                    "issued_delta_pqr",
                    "issued_delta_pct",
                    "steady_vs_other_per_work",
                ),
                start=1,
            )
        }
        row = hs.render_markdown_table([replace(run, **made_up)]).splitlines()[-1]
        self.assertEqual(
            row,
            "| 1x switcher, 10 min delay | 1.0 (1.0..1.0) | 2.0 (2.0..2.0) | 3 (3..3) "
            "| 4.00% (4.00..4.00) | 5.00x (5.00..5.00) | +6 PQR / +7.00% (+7.00..+7.00%) "
            "| 8.000x (8.000..8.000) |",
        )


class TestDeterminismAndInputValidation(unittest.TestCase):
    """Verify byte-identical deterministic runs and strict untrusted-input refusal."""

    def test_two_cli_runs_print_identical_bytes_markdown_and_json(self) -> None:
        cmd_md = [
            sys.executable,
            str(SCRIPT_PATH),
            "--days",
            "3",
            "--runs",
            "2",
            "--seed",
            "777",
        ]
        r1 = subprocess.run(cmd_md, capture_output=True, check=True)
        r2 = subprocess.run(cmd_md, capture_output=True, check=True)
        self.assertEqual(r1.stdout, r2.stdout)
        self.assertIn(b"Inputs and Labelled Assumptions", r1.stdout)

        cmd_json = [*cmd_md, "--json"]
        j1 = subprocess.run(cmd_json, capture_output=True, check=True)
        j2 = subprocess.run(cmd_json, capture_output=True, check=True)
        self.assertEqual(j1.stdout, j2.stdout)
        payload = json.loads(j1.stdout.decode("utf-8"))
        self.assertEqual(payload["schema"], "hopping_sim/v1")
        for entry in payload["assumptions"].values():
            self.assertEqual(entry["tag"], "assumption")

    def test_bad_cli_and_untrusted_config_inputs_fail_cleanly_without_traceback(self) -> None:
        bad_cli_cases = [
            ["--days", "0"],
            ["--days", "-5"],
            ["--days", "3651"],
            ["--days", "abc"],
            ["--runs", "0"],
            ["--runs", "101"],
            ["--seed", "-1"],
            ["--seed", str(1 << 80)],
            ["--parity-difficulty", "0"],
            ["--parity-difficulty", "-1.5"],
            ["--parity-difficulty", "2000"],
            ["--parity-difficulty", "nan"],
            ["--join-margin", "-0.01"],
            ["--join-margin", "20"],
            ["--anchor", "0"],
            ["--anchor", hex((1 << 252) + 1)],
            ["--anchor", "0xZZZ"],
            ["--parity-difficulty", "1e999999999"],
            ["--join-margin", "1e-300000000"],
        ]
        for args in bad_cli_cases:
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), *args],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
            self.assertNotEqual(proc.returncode, 0, f"expected failure for {args}")
            self.assertIn("error:", proc.stderr, f"missing error prefix for {args}")
            self.assertNotIn("Traceback", proc.stderr, f"traceback leaked for {args}")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # Directory passed as --config
            proc_dir = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--config", str(tmp_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_dir.returncode, 0)
            self.assertNotIn("Traceback", proc_dir.stderr)

            # Missing file
            proc_missing = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--config", str(tmp_dir / "missing.json")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_missing.returncode, 0)
            self.assertNotIn("Traceback", proc_missing.stderr)

            # Oversized file (> 1 MiB)
            huge_cfg = tmp_dir / "huge.json"
            huge_cfg.write_bytes(b"{" + b" " * (hs.MAX_CONFIG_BYTES + 10) + b"}")
            proc_huge = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--config", str(huge_cfg)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_huge.returncode, 0)
            self.assertNotIn("Traceback", proc_huge.stderr)

            # Invalid UTF-8
            bad_utf8 = tmp_dir / "bad_utf8.json"
            bad_utf8.write_bytes(b"\xff\xfe\xfd")
            proc_utf8 = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--config", str(bad_utf8)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc_utf8.returncode, 0)
            self.assertNotIn("Traceback", proc_utf8.stderr)

            bad_json_payloads = [
                "{broken",
                "[1, 2, 3]",
                '{"days": 10, "days": 20}',
                '{"days": true}',
                '{"runs": false}',
                '{"parity_difficulty": NaN}',
                '{"parity_difficulty": Infinity}',
                '{"parity_difficulty": true}',
                '{"unknown_key": 1}',
                '{"anchor_target": 0}',
                '{"days": ' + "9" * 5_000 + "}",
                '{"days": ' + "[" * 100_000 + "]" * 100_000 + "}",
                '{"parity_difficulty": "1e5000000000"}',
            ]
            for idx, text in enumerate(bad_json_payloads):
                cfg_file = tmp_dir / f"bad_{idx}.json"
                cfg_file.write_text(text, encoding="utf-8")
                proc = subprocess.run(
                    [sys.executable, str(SCRIPT_PATH), "--config", str(cfg_file)],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=30,
                )
                self.assertNotEqual(proc.returncode, 0, f"expected failure for {text}")
                self.assertIn("error:", proc.stderr)
                self.assertNotIn("Traceback", proc.stderr)

            # Valid config file succeeds cleanly
            good_cfg = tmp_dir / "good.json"
            good_cfg.write_text(
                json.dumps(
                    {
                        "days": 2,
                        "runs": 1,
                        "seed": 42,
                        "parity_difficulty": "1.5",
                        "join_margin": "0.05",
                        "anchor_target": hex(1 << 200),
                    }
                ),
                encoding="utf-8",
            )
            proc_good = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--config", str(good_cfg), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_good.returncode, 0, proc_good.stderr)
            self.assertEqual(json.loads(proc_good.stdout)["assumptions"]["horizon_days"]["value"], 2)


if __name__ == "__main__":
    unittest.main()
