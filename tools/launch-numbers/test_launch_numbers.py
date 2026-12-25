#!/usr/bin/env python3
"""Deterministic unit tests for tools/launch-numbers/launch_numbers.py.

Every expected value comes from an independent source cited at the assertion:
  1. Lean-exported consensus vectors in vectors/asert_vectors.json (sections 3.2 & 3.3).
  2. Mandatory emission anchor table and dyadic milestones in
     rfcs/specs/wave2-tier1-consensus.md section 5.
  3. Hand-worked integer, rational, Poisson, normal, and differential-equation
     arithmetic from rfcs/specs/wave2-tier1-consensus.md sections 6.1 and 6.2.
  4. Primary Bitcoin mainnet 80-byte PoW headers recorded in bitcoin_periods_2026.csv.
"""

from __future__ import annotations

from decimal import Decimal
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
SCRIPT_PATH = TOOL_DIR / "launch_numbers.py"
CSV_PATH = TOOL_DIR / "bitcoin_periods_2026.csv"
ASERT_VECTORS_PATH = REPO_ROOT / "vectors" / "asert_vectors.json"

sys.path.insert(0, str(TOOL_DIR))
import launch_numbers as ln  # noqa: E402


# Verbatim 21 anchor rows from rfcs/specs/wave2-tier1-consensus.md section 5 table (lines 216-236).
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


class TestAsertAndNBitsAgainstLeanVectors(unittest.TestCase):
    """Test section 3.2 and 3.3 rules against Lean-generated vectors/asert_vectors.json."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.vectors = json.loads(ASERT_VECTORS_PATH.read_text(encoding="utf-8"))

    def test_all_asert_lean_vectors(self) -> None:
        # Source: vectors/asert_vectors.json ("asert" array, 560 rows from AsertSpec.lean).
        rows = self.vectors["asert"]
        self.assertGreaterEqual(len(rows), 560)
        for idx, row in enumerate(rows):
            anchor = int(row["anchor"], 16)
            expected = int(row["expected"], 16)
            got = ln.asert_next_target_u256(anchor, row["height_delta"], row["time_delta"])
            self.assertEqual(got, expected, f"asert[{idx}] mismatch for {row}")

    def test_all_nbits_and_compress_lean_vectors(self) -> None:
        # Source: vectors/asert_vectors.json ("nbits" and "compress" arrays from AsertSpec.lean).
        for idx, row in enumerate(self.vectors["nbits"]):
            nb = row["n_bits"]
            self.assertEqual(ln.canonical_nbits(nb), row["canonical"], f"nbits[{idx}] canonical")
            self.assertEqual(
                ln.expand_nbits(nb), int(row["expand"], 16), f"nbits[{idx}] expand"
            )
        for idx, row in enumerate(self.vectors["compress"]):
            target = int(row["target"], 16)
            nb = ln.compress_target(target)
            self.assertEqual(nb, row["n_bits"], f"compress[{idx}] n_bits")
            self.assertEqual(
                ln.expand_nbits(nb), int(row["expand"], 16), f"compress[{idx}] expand"
            )

    def test_all_timestamp_lean_vectors(self) -> None:
        # Source: vectors/asert_vectors.json ("timestamps" array, 15 rows from AsertSpec.lean).
        for idx, row in enumerate(self.vectors["timestamps"]):
            ancestors = row["ancestors"]
            self.assertEqual(ln.mtp11(ancestors), row["mtp11"], f"timestamps[{idx}] mtp11")
            self.assertEqual(
                ln.is_timestamp_valid(ancestors, row["candidate"]),
                row["valid"],
                f"timestamps[{idx}] valid",
            )

    def test_spec_section_3_3_hand_anchors(self) -> None:
        # Source: rfcs/specs/wave2-tier1-consensus.md §3.3 lines 85-86 & §3.3.1 line 102.
        self.assertEqual(ln.expand_nbits(0x0101_0000), 1)
        self.assertEqual(ln.expand_nbits(0x2010_0000), 1 << 252)
        for bad_nbits in (0x2010_0001, 0x207F_FFFF, 0x0101_2345):
            self.assertFalse(ln.canonical_nbits(bad_nbits))
        self.assertEqual(
            ln.asert_next_target_u256(1 << 200, 5, 600 + 3 * 172_800),
            1 << 203,
        )
        self.assertEqual(
            ln.asert_next_target_u256(1 << 200, 5, 600 - 3 * 172_800),
            1 << 197,
        )
        self.assertEqual(
            ln.asert_next_target_u256(1 << 252, 0, 172_800),
            1 << 252,
        )


class TestSection5EmissionTable(unittest.TestCase):
    """Test section 5 emission formulas against the spec table and dyadic milestones."""

    def test_all_21_spec_anchor_rows(self) -> None:
        # Source: rfcs/specs/wave2-tier1-consensus.md §5 table (lines 216-236).
        for h, expected_subsidy, expected_supply in SECTION_5_EMISSION_ANCHORS:
            with self.subTest(h=h):
                self.assertEqual(ln.subsidy_at_height(h), expected_subsidy)
                self.assertEqual(ln.scheduled_supply_after(h), expected_supply)

    def test_exact_dyadic_milestones_and_n15_flooring(self) -> None:
        # Source: rfcs/specs/wave2-tier1-consensus.md §5 line 205:
        # C = 21 * 10^14 = 21 * 2^14 * 5^14, so C / 2^n is an exact integer for n = 1..14.
        # At n = 15, C / 2^14 is odd, so C / 2^15 = (C >> 15) + 0.5 and
        # floor(C - C / 2^15) = C - (C >> 15) - 1.
        cap = 2_100_000_000_000_000
        k = 2_629_800
        for n in range(1, 15):
            h = k * ((1 << n) - 1)
            self.assertEqual(cap % (1 << n), 0)
            self.assertEqual(ln.scheduled_supply_after(h), cap - (cap >> n))
        h15 = k * ((1 << 15) - 1)
        self.assertEqual((cap >> 14) % 2, 1)
        self.assertEqual(ln.scheduled_supply_after(h15), cap - (cap >> 15) - 1)


class TestSection61LaunchBeaconMath(unittest.TestCase):
    """Test section 6.1 block deltas, exact Poisson / normal abort shares, and MTP rules."""

    def test_block_deltas_and_exact_sigmas(self) -> None:
        # Source: hand arithmetic from §6.1 line 259:
        # 7 d = 604,800 s => (604,800 - 43,200) / 600 = 936 blocks; sigma = sqrt(936)/6 h = sqrt(26) h.
        # 14 d = 1,209,600 s => (1,209,600 - 43,200) / 600 = 1,944 blocks; sigma = sqrt(1944)/6 h = 3*sqrt(6) h.
        # 1,008 blocks => sigma = sqrt(1008)/6 h = 2*sqrt(7) h.
        r7 = ln.height_rule_abort_poisson(Fraction(1, 600), freeze_lead_secs=7 * 86_400)
        self.assertEqual(r7["block_delta"], 936)
        self.assertEqual(r7["confirm_block_delta"], 941)
        self.assertAlmostEqual(r7["sigma_hours"], math.sqrt(26.0), places=12)

        r14 = ln.height_rule_abort_poisson(Fraction(1, 600), freeze_lead_secs=14 * 86_400)
        self.assertEqual(r14["block_delta"], 1_944)
        self.assertEqual(r14["confirm_block_delta"], 1_949)
        self.assertAlmostEqual(r14["sigma_hours"], 3.0 * math.sqrt(6.0), places=12)

        r1008 = ln.height_rule_abort_poisson(
            Fraction(1, 600),
            freeze_lead_secs=1_008 * 600 + 43_200,
            block_delta_override=1_008,
        )
        self.assertAlmostEqual(r1008["sigma_hours"], 2.0 * math.sqrt(7.0), places=12)

    def test_exact_small_n_poisson_closed_form_by_hand(self) -> None:
        # Source: hand-worked closed-form Poisson probabilities for dh = 2, k_btc = 2,
        # rate = 1/600 s^-1, freeze_lead_secs = 1,200, max_btc_lead_secs = 600 (t_open = 600, mu1 = 1),
        # max_beacon_wait_secs = 600 (t_close = 1,800, mu_close = 3, mu_win = 2):
        #   P(early)        = P(N(600) >= 2) = 1 - 2 * e^-1
        #   P(unmined)      = P(N(1800) <= 1) = (1 + 3) * e^-3 = 4 * e^-3
        #   P(1 conf only)  = P(N(1800) == 2) = (9 / 2) * e^-3
        #   P(late_<2c)     = 8.5 * e^-3
        #   P(overlap)      = P(N(600) == 2) * P(N(1200) == 0) = 0.5 * e^-1 * e^-2 = 0.5 * e^-3
        #   P(total_abort)  = 1 - 2 * e^-1 + 8 * e^-3
        res = ln.height_rule_abort_poisson(
            Fraction(1, 600),
            freeze_lead_secs=1_200,
            k_btc=2,
            max_btc_lead_secs=600,
            max_beacon_wait_secs=600,
            block_delta_override=2,
        )
        e1 = math.exp(-1.0)
        e3 = math.exp(-3.0)
        self.assertAlmostEqual(res["too_early"], 1.0 - 2.0 * e1, places=15)
        self.assertAlmostEqual(res["unmined_at_deadline"], 4.0 * e3, places=15)
        self.assertAlmostEqual(res["mined_few_confirmations"], 4.5 * e3, places=15)
        self.assertAlmostEqual(res["too_late_or_few_confirmations"], 8.5 * e3, places=15)
        self.assertAlmostEqual(res["overlap"], 0.5 * e3, places=15)
        self.assertAlmostEqual(res["total_abort"], 1.0 - 2.0 * e1 + 8.0 * e3, places=15)

    def test_normal_cdf_exact_identities(self) -> None:
        # Source: standard normal symmetry Phi(0) = 0.5, Phi(1) + Phi(-1) = 1,
        # Phi(1) = 0.5 * erfc(-1 / sqrt(2)) = 0.8413447460685429.
        self.assertAlmostEqual(ln.normal_cdf(0.0), 0.5, places=15)
        self.assertAlmostEqual(ln.normal_cdf(1.0) + ln.normal_cdf(-1.0), 1.0, places=15)
        self.assertAlmostEqual(ln.normal_cdf(1.0), 0.8413447460685429, places=15)

    def test_mtp_rule_exact_poisson_and_zero_early_theorem(self) -> None:
        # Source: hand-worked 11-term Poisson sum for mu = (1/600) * 18,000 = 30:
        #   unchosen (< 6 blocks in 5 h) = e^-30 * sum_{k=0}^5 30^k / k! = 241,231 * e^-30
        #   total (< 11 blocks in 5 h)   = e^-30 * sum_{k=0}^10 30^k / k!
        res = ln.mtp_rule_abort_poisson(Fraction(1, 600))
        self.assertEqual(res["too_early"], 0.0)
        self.assertFalse(res["too_early_possible"])
        e30 = math.exp(-30.0)
        self.assertAlmostEqual(res["unchosen_at_deadline"], 241_231.0 * e30, places=22)
        expected_11 = e30 * sum((30**k) / math.factorial(k) for k in range(11))
        self.assertAlmostEqual(res["total_abort"], expected_11, places=18)
        self.assertAlmostEqual(
            res["unchosen_at_deadline"] + res["chosen_few_confirmations"],
            res["total_abort"],
            places=18,
        )

        # Combinatorial check on non-monotonic integer timestamps (BIP 113 allows t_h < t_{h-1}):
        # whenever h* >= 11 is the first index whose 11-element median >= T, t_{h*} >= T must hold.
        threshold = 1_000_000
        non_monotonic = [
            990_000, 995_000, 991_000, 1_000_500, 992_000, 1_000_400,
            993_000, 1_000_300, 994_000, 1_000_200, 990_500,
            1_000_100,  # 5 of last 11 >= threshold -> median < threshold
            980_000,    # timestamp < threshold cannot push median >= threshold
            1_000_000,  # 6th of last 11 >= threshold -> first MTP >= threshold
        ]
        first_idx = None
        for idx in range(10, len(non_monotonic)):
            window = sorted(non_monotonic[idx - 10 : idx + 1])
            if window[5] >= threshold:
                first_idx = idx
                break
        self.assertEqual(first_idx, 13)
        self.assertGreaterEqual(non_monotonic[first_idx], threshold)

    def test_lead_times_and_bitcoin_2026_periods_csv(self) -> None:
        # Source: hand arithmetic from §6.1 lines 259 & 279 (12 h mean, 24 h / 26 h worst;
        # MTP: 4 h - 6*10 min = 3 h mean, 4 h / 6 h worst) and primary PoW-verified 2026 headers.
        leads = ln.beacon_disclosure_lead_times()
        self.assertEqual(leads["height_rule"]["typical_mined_mean_hours"], 12.0)
        self.assertAlmostEqual(
            leads["height_rule"]["typical_6conf_mean_hours"], 11.0 + 1.0 / 6.0, places=12
        )
        self.assertEqual(leads["height_rule"]["worst_case_honest_clock_hours"], 24.0)
        self.assertEqual(
            leads["height_rule"]["worst_case_with_btc_timestamp_slack_hours"], 26.0
        )
        self.assertEqual(leads["mtp_rule"]["typical_mined_mean_hours"], 3.0)
        self.assertAlmostEqual(
            leads["mtp_rule"]["typical_6conf_mean_hours"], 2.0 + 1.0 / 6.0, places=12
        )
        self.assertEqual(leads["mtp_rule"]["worst_case_honest_clock_hours"], 4.0)
        self.assertEqual(leads["mtp_rule"]["worst_case_with_btc_timestamp_slack_hours"], 6.0)

        periods = ln.load_bitcoin_periods_csv(CSV_PATH)
        # 25 completed 2,016-block periods in 2026: 929,375 -> 979,775 (50,400 blocks, 30,425,813 s).
        self.assertEqual(len(periods), 25)
        self.assertEqual(periods[0]["start_height"], 929_375)
        self.assertEqual(periods[-1]["end_height"], 979_775)
        for idx, p in enumerate(periods):
            self.assertEqual(p["blocks"], 2_016)
            if idx > 0:
                self.assertEqual(p["start_height"], periods[idx - 1]["end_height"])
                self.assertEqual(p["start_timestamp"], periods[idx - 1]["end_timestamp"])

        summary = ln.analyze_bitcoin_periods(periods)
        self.assertAlmostEqual(
            summary["mean_block_secs"], 30_425_813 / 50_400, places=10
        )
        self.assertAlmostEqual(
            summary["poisson_chance_sd_at_600_secs"], 600.0 * math.sqrt(2.0 / 2_016.0), places=12
        )
        self.assertLess(summary["mtp_mean_abort"], 1e-4)
        self.assertGreater(summary["height_7d_mean_abort"], 0.20)


class TestSection62CalibrationAndColdStart(unittest.TestCase):
    """Test section 6.2 GENESIS_NBITS, fast-block excess supply, and cold-start ASERT curves."""

    def test_genesis_nbits_exact_integers_and_clamps(self) -> None:
        # Source: hand arithmetic from §6.2 line 284 & §3.3 line 85:
        #   1) Tiny hashrate*safety*120 < 16 => 2^256 / (H*F*120) > 2^252, clamping to
        #      MAX_NBITS = 0x2010_0000 (537,919,488) with expanded target 2^252.
        #      E.g. H = 1/100 H/s, F = 1 => denom = 120/100 = 1.2 < 16.
        #   2) Huge hashrate clamps below 1 to MIN_NBITS = 0x0101_0000 (16,842,752).
        #   3) H = 10^9, F = 10 => floor(2^256 / 1.2e12) - 1 has 28 bytes with top 3 bytes
        #      0x00ea8f (bit 23 clear) => n_bits = 0x1c00ea8f = 469,822,095.
        hi = ln.genesis_nbits(Fraction(1, 100), 1)
        self.assertEqual(hi["genesis_nbits"], 0x2010_0000)
        self.assertEqual(hi["expanded_target"], 1 << 252)

        lo = ln.genesis_nbits(1 << 256, 10)
        self.assertEqual(lo["genesis_nbits"], 0x0101_0000)
        self.assertEqual(lo["expanded_target"], 1)

        mid = ln.genesis_nbits(1_000_000_000, 10)
        self.assertEqual(mid["genesis_nbits"], 0x1C00_EA8F)
        self.assertEqual(mid["expanded_target"], 0x00EA8F << (8 * (0x1C - 3)))

    def test_underestimated_hashrate_excess_by_hand(self) -> None:
        # Source: hand arithmetic + §6.2 line 285:
        #   F = 2 => 1440 * log2(2) = 1,440 exact; F = 8 => 1440 * 3 = 4,320 exact.
        #   F = 10 => ceil(1440 * log2(10)) = 4,784;
        #     S(4,784) = (2,100,000,000,000,000 * 4,784) // (4,784 + 2,629,800) = 3,813,277,542,109 atoms.
        #   F = 1,000 => ceil(1440 * log2(1000)) = 14,351;
        #     S(14,351) = (2,100,000,000,000,000 * 14,351) // (14,351 + 2,629,800) = 11,397,647,108,656 atoms.
        self.assertEqual(ln.ceil_fast_blocks(2), 1_440)
        self.assertEqual(ln.ceil_fast_blocks(8), 4_320)

        ex10 = ln.underestimated_hashrate_excess(10)
        self.assertEqual(ex10["fast_blocks_ceil"], 4_784)
        self.assertEqual(ex10["scheduled_supply_at_fast_blocks_atoms"], 3_813_277_542_109)
        self.assertEqual(ex10["scheduled_supply_at_fast_blocks_k_coins"], "38.1")
        self.assertEqual(ex10["share_of_max_supply_pct_2dp"], "0.18")

        ex1000 = ln.underestimated_hashrate_excess(1_000)
        self.assertEqual(ex1000["fast_blocks_ceil"], 14_351)
        self.assertEqual(ex1000["scheduled_supply_at_fast_blocks_atoms"], 11_397_647_108_656)
        self.assertEqual(ex1000["scheduled_supply_at_fast_blocks_k_coins"], "114.0")
        self.assertEqual(ex1000["share_of_max_supply_pct_2dp"], "0.54")

    def test_cold_start_two_block_hand_trace_and_ode_parity(self) -> None:
        # Source 1 (hand trace of blocks 1 and 2 at 10x hard, anchor = 2^200, horizon = 2,400 s):
        #   Block 1: drift = 0 => target = 2^200 => wait_1 = 1,200 s (ts_1 = 1,200).
        #   Block 2: drift = 1,200 - 120 = 1,080; frac = (1080 * 65536) // 172800 = 409;
        #     linear    = 195,766,423,245,049 * 409 = 80,068,467,107,225,041
        #     quadratic = 971,821,376 * 409^2       =    162,567,251,954,816
        #     cubic     = 5,127 * 409^3             =        350,803,562,643
        #     + 2^47    =                            140,737,488,355,328
        #     sum >> 48 = 80,372,122,651,097,828 // 281,474,976,710,656 = 285
        #     => poly = 65,536 + 285 = 65,821;
        #     target_2 = 65,821 * 2^184 (already 23-bit canonical: 0x1a01011d);
        #     wait_2 = 1200 * (2^200 + 1) / (65821 * 2^184 + 1) = 1194.80409... s;
        #     cum_2 = 2394.80409... s <= 2,400 s, while block 3 finishes at ~3584.4 s > 2,400 s.
        short_hard = ln.simulate_cold_start(Fraction(10, 1), anchor=1 << 200, horizon_secs=2_400)
        self.assertEqual(short_hard["first_block_wait_secs"], "1200.00")
        self.assertEqual(short_hard["horizon_completed_height"], 2)
        expected_cum2 = Decimal(1200) + (
            Decimal(1200 * ((1 << 200) + 1)) / Decimal((65_821 << 184) + 1)
        )
        self.assertEqual(
            short_hard["horizon_last_block_secs"],
            f"{expected_cum2:.2f}",
        )

        # Source 2: rfcs/specs/wave2-tier1-consensus.md §6.2 items 1-2 (20.0 min, 12.98 d / height 4,762)
        # and exact closed-form continuous ASERT differential equation:
        #   10x hard: t(132 s) = 2 * log2(90) = 12.9837 d; delta_h(14 d) = -1440 * log2(1 / (0.1 + 0.9 * 2^-7)) = -4642.41
        #   10x easy: t(108 s) = 2 * log2(9)  = 6.3399 d;  delta_h(14 d) = -1440 * log2(1 / (10 - 9 * 2^-7))   = +4768.92
        hard_14d = ln.simulate_cold_start(Fraction(10, 1), anchor=1 << 200, horizon_secs=14 * 86_400)
        self.assertEqual(hard_14d["first_block_wait_mins"], "20.0")
        self.assertEqual(hard_14d["within_10pct_height"], 4_762)
        self.assertEqual(hard_14d["within_10pct_days_2dp"], "12.98")
        self.assertEqual(hard_14d["horizon_excess_atoms"], 0)
        ode_hard_delta = -1_440.0 * math.log2(1.0 / (0.1 + 0.9 * (2.0**-7)))
        self.assertLess(abs(hard_14d["horizon_block_delta"] - ode_hard_delta), 1.0)

        easy_14d = ln.simulate_cold_start(Fraction(1, 10), anchor=1 << 200, horizon_secs=14 * 86_400)
        self.assertEqual(easy_14d["first_block_wait_secs"], "12.00")
        ode_easy_t108 = 2.0 * math.log2(9.0)
        self.assertLess(abs(float(easy_14d["within_10pct_start_days"]) - ode_easy_t108), 0.01)
        ode_easy_delta = -1_440.0 * math.log2(1.0 / (10.0 - 9.0 * (2.0**-7)))
        self.assertLess(abs(easy_14d["horizon_block_delta"] - ode_easy_delta), 1.0)
        # Hand arithmetic for net atoms: S(14,849) - S(10,080)
        expected_net_easy = (
            (2_100_000_000_000_000 * 14_849) // (14_849 + 2_629_800)
            - (2_100_000_000_000_000 * 10_080) // (10_080 + 2_629_800)
        )
        self.assertEqual(easy_14d["horizon_net_delta_atoms"], expected_net_easy)


class TestCliAndUntrustedInputHandling(unittest.TestCase):
    """Verify CLI output modes and that bad/untrusted inputs exit non-zero without tracebacks."""

    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT_PATH), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_default_and_json_modes(self) -> None:
        text_res = self._run_cli()
        self.assertEqual(text_res.returncode, 0, text_res.stderr)
        self.assertIn("Spec Comparison Table", text_res.stdout)
        self.assertNotIn("Traceback", text_res.stderr)

        json_res = self._run_cli("--json")
        self.assertEqual(json_res.returncode, 0, json_res.stderr)
        parsed = json.loads(json_res.stdout)
        self.assertEqual(len(parsed["spec_comparison"]), 14)
        self.assertEqual(parsed["section_6_1"]["bitcoin_2026_periods"]["period_count"], 25)

    def test_bad_cli_flags_and_untrusted_csv_never_traceback(self) -> None:
        bad_cli_cases = (
            ("--unknown-flag",),
            ("--lead-days", "0"),
            ("--lead-days", "7.5"),
            ("--horizon-days", "-1"),
            ("--hashrate", "0"),
            ("--hashrate", "-5"),
            ("--hashrate", "nan"),
            ("--safety-factor", "0"),
            ("--anchor", "0"),
            ("--anchor", hex((1 << 252) + 1)),
            ("--periods-csv", "/nonexistent/path/periods.csv"),
        )
        for cli_args in bad_cli_cases:
            with self.subTest(cli_args=cli_args):
                res = self._run_cli(*cli_args)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("error:", res.stderr)
                self.assertNotIn("Traceback", res.stderr)
                self.assertNotIn("Traceback", res.stdout)

        bad_csv_payloads: tuple[tuple[str, bytes], ...] = (
            ("empty", b""),
            ("nul_byte", b"start_height,start_timestamp,end_height,end_timestamp,source\n1\x00,0,2,10,s\n"),
            ("bad_utf8", b"\xff\xfe\xfd"),
            ("missing_col", b"start_height,end_height\n0,2016\n"),
            ("header_only", b"start_height,start_timestamp,end_height,end_timestamp,source\n"),
            ("float_height", b"start_height,start_timestamp,end_height,end_timestamp,source\n1.5,100,2016,200,src\n"),
            ("non_increasing_h", b"start_height,start_timestamp,end_height,end_timestamp,source\n2016,100,2016,200,src\n"),
            ("non_increasing_ts", b"start_height,start_timestamp,end_height,end_timestamp,source\n0,200,2016,200,src\n"),
            ("empty_source", b"start_height,start_timestamp,end_height,end_timestamp,source\n0,100,2016,200,   \n"),
            ("extra_field", b"start_height,start_timestamp,end_height,end_timestamp,source\n0,100,2016,200,src,extra\n"),
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            for name, payload in bad_csv_payloads:
                with self.subTest(csv_case=name):
                    p = Path(tmpdir) / f"{name}.csv"
                    p.write_bytes(payload)
                    res = self._run_cli("--periods-csv", str(p))
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn("error:", res.stderr)
                    self.assertNotIn("Traceback", res.stderr)

    def test_boolean_rejected_where_int_expected(self) -> None:
        with self.assertRaises(ln.InputValidationError):
            ln.scheduled_supply_after(True)  # type: ignore[arg-type]
        with self.assertRaises(ln.InputValidationError):
            ln.expand_nbits(False)  # type: ignore[arg-type]
        with self.assertRaises(ln.InputValidationError):
            ln.genesis_nbits(True, 10)  # type: ignore[arg-type]


class TestDecisionTables(unittest.TestCase):
    """Pin the tables the launch-rule decision rests on.

    Expected values come from an independent recomputation of wave2 section 6.1 in the
    Opus review of #507 (pullrequestreview-6476640756), not from this script, and from
    hand arithmetic where noted.
    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.report = ln.build_report()
        cls.rows = {r["drift_pct"]: r for r in cls.report["section_6_1"]["drift_sweep"]}
        cls.p26 = cls.report["section_6_1"]["bitcoin_2026_periods"]
        cls.text = ln.format_report_text(cls.report)

    def _pct(self, got: float, want_pct: float, places: int = 5) -> None:
        self.assertAlmostEqual(got * 100, want_pct, places=places)

    def test_drift_rows_7d(self) -> None:
        minus5 = self.rows[-5.0]["height_7d"]
        self._pct(minus5["too_early"], 0.00441)
        self._pct(minus5["unmined_at_deadline"], 18.54825)
        self._pct(minus5["mined_few_confirmations"], 4.65590)
        plus5 = self.rows[5.0]["height_7d"]
        self._pct(plus5["too_early"], 17.35407)
        self._pct(plus5["unmined_at_deadline"], 0.00269)
        self._pct(plus5["mined_few_confirmations"], 0.00256)
        # Faster blocks raise "too early", slower blocks raise "too late".
        self.assertGreater(self.rows[10.0]["height_7d"]["too_early"], plus5["too_early"])
        self.assertGreater(
            self.rows[-10.0]["height_7d"]["unmined_at_deadline"], minus5["unmined_at_deadline"]
        )

    def test_drift_row_14d_uses_14_days(self) -> None:
        zero14 = self.rows[0.0]["height_14d"]
        self.assertEqual(zero14["block_delta"], 1_944)  # (14 d - 12 h) / 600 s
        self._pct(zero14["too_early"], 4.98801)
        self._pct(zero14["unmined_at_deadline"], 3.97590)
        self._pct(zero14["mined_few_confirmations"], 1.06531)

    def test_2026_means(self) -> None:
        self._pct(self.p26["height_7d_mean_abort"], 26.74391)
        self._pct(self.p26["height_7d_mean_early"], 10.34494)
        self._pct(self.p26["height_14d_mean_abort"], 54.52301)
        self._pct(self.p26["height_14d_mean_early"], 25.71597)
        self.assertAlmostEqual(self.p26["mtp_mean_abort"] / 4.5223e-5, 1.0, places=4)
        # Speed changing at each retarget: 22.0 % and 43.3 % in the review.
        self.assertAlmostEqual(self.p26["height_7d_retarget_mean_abort"] * 100, 22.0, delta=0.05)
        self.assertAlmostEqual(self.p26["height_14d_retarget_mean_abort"] * 100, 43.3, delta=0.05)

    def test_chance_share_counts_the_copied_luck(self) -> None:
        # Hand arithmetic: chance variance 2 * 600^2 / 2,016 = 357.142857 s^2; against the
        # observed 1,383.75 s^2 that is 25.8 % (the review's simulation gives SD 18.9 s).
        self.assertAlmostEqual(
            self.p26["poisson_chance_var_at_600_secs2"], 2 * 600**2 / 2_016, places=6
        )
        self.assertAlmostEqual(self.p26["chance_share_of_variance_at_600"] * 100, 25.8, delta=0.05)

    def test_printed_cells(self) -> None:
        self.assertIn("| 17.354 %          | 0.003 %            | 0.003 %", self.text)
        self.assertIn("| 4.988 %            | 3.976 %             | 1.065 %", self.text)
        self.assertIn("26.744 %", self.text)
        self.assertIn("54.523 %", self.text)
        self.assertIn("| 0.00223 %", self.text)
        self.assertIn("about 22.0 % (7d) and 43.3 % (14d)", self.text)
        self.assertIn("25.8 % of the variance", self.text)

    def test_agrees_flags(self) -> None:
        flags = {c["figure"]: c["agrees"] for c in self.report["spec_comparison"]}
        self.assertFalse(flags["Launch abort share (7d freeze, no drift)"])
        # Coins agree, but the excess is not all issued within 3 days.
        self.assertFalse(flags["10x underestimated hashrate: fast blocks & excess coins"])
        self.assertFalse(flags["1,000x underestimated hashrate: fast blocks & excess coins"])
        self.assertTrue(flags["Schedule lag H * log2(10) at 10x"])


class TestInputLimits(unittest.TestCase):
    def test_huge_numbers_are_refused_without_traceback(self) -> None:
        for flag in ("--lead-days", "--hashrate"):
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), flag, "9" * 5_000],
                capture_output=True,
                text=True,
            )
            with self.subTest(flag=flag):
                self.assertNotEqual(proc.returncode, 0)
                self.assertNotIn("Traceback", proc.stderr)
                self.assertIn("error:", proc.stderr)

    def test_anchor_that_never_settles_stops(self) -> None:
        with self.assertRaises(ln.InputValidationError):
            ln.simulate_cold_start(Fraction(10, 1), anchor=1, horizon_secs=14 * 86_400)


if __name__ == "__main__":
    unittest.main()
