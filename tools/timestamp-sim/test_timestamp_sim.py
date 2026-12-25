"""Unit tests for tools/timestamp-sim/timestamp_sim.py (Python 3 stdlib only)."""

from __future__ import annotations

import json
import math
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import timestamp_sim as ts  # noqa: E402


class TestSpecConsensusRules(unittest.TestCase):
    """Verify ASERT-2d, n_bits, timestamp, and emission rules against Lean vectors and spec anchors."""

    def test_lean_asert_vectors(self) -> None:
        # Source: vectors/asert_vectors.json (exported from Lean AsertSpec.lean).
        vec_path = REPO_ROOT / "vectors" / "asert_vectors.json"
        data = json.loads(vec_path.read_text(encoding="utf-8"))

        asert_rows = data["asert"]
        self.assertGreaterEqual(len(asert_rows), 560)
        for idx, row in enumerate(asert_rows):
            anchor = int(row["anchor"], 16)
            got = ts.asert_next_target_u256(anchor, row["height_delta"], row["time_delta"])
            expected = int(row["expected"], 16)
            self.assertEqual(got, expected, f"asert row {idx} mismatch")

        for idx, row in enumerate(data["nbits"]):
            self.assertEqual(
                ts.is_canonical_nbits(row["n_bits"]),
                row["canonical"],
                f"nbits canonical row {idx} mismatch",
            )
            self.assertEqual(
                ts.expand_nbits(row["n_bits"]),
                int(row["expand"], 16),
                f"nbits expand row {idx} mismatch",
            )

        for idx, row in enumerate(data["compress"]):
            target = int(row["target"], 16)
            nb = ts.compress_target(target)
            self.assertEqual(nb, row["n_bits"], f"compress n_bits row {idx} mismatch")
            self.assertEqual(
                ts.expand_nbits(nb),
                int(row["expand"], 16),
                f"compress expand row {idx} mismatch",
            )

        for idx, row in enumerate(data["timestamps"]):
            self.assertEqual(
                ts.mtp11(row["ancestors"]),
                row["mtp11"],
                f"timestamps mtp11 row {idx} mismatch",
            )
            self.assertEqual(
                ts.is_valid_timestamp(row["ancestors"], row["candidate"]),
                row["valid"],
                f"timestamps valid row {idx} mismatch",
            )

    def test_wave2_spec_explicit_anchors(self) -> None:
        # Source: rfcs/specs/wave2-tier1-consensus.md §3.3 and §3.3.1 explicit prose anchors.
        self.assertTrue(ts.is_canonical_nbits(0x0101_0000))
        self.assertEqual(ts.expand_nbits(0x0101_0000), 1)
        self.assertTrue(ts.is_canonical_nbits(0x2010_0000))
        self.assertEqual(ts.expand_nbits(0x2010_0000), 1 << 252)

        # Rejected examples named in §3.3 line 87.
        for bad_nbits in (0x2010_0001, 0x207F_FFFF, 0x0101_2345):
            self.assertFalse(ts.is_canonical_nbits(bad_nbits), hex(bad_nbits))

        # Hand-check anchors named in §3.3.1 line 103:
        # (2^200, height_delta = 5, time_delta = 600 +- 3*172800) -> 2^203 / 2^197
        # and (2^252, 0, 172800) -> 2^252 (clamped).
        self.assertEqual(
            ts.asert_next_target_u256(1 << 200, 5, 600 + 3 * 172_800),
            1 << 203,
        )
        self.assertEqual(
            ts.asert_next_target_u256(1 << 200, 5, 600 - 3 * 172_800),
            1 << 197,
        )
        self.assertEqual(
            ts.asert_next_target_u256(1 << 252, 0, 172_800),
            1 << 252,
        )

    def test_wave2_section5_emission_anchors_and_hand_90d_supply(self) -> None:
        # Source: rfcs/specs/wave2-tier1-consensus.md §5 mandatory anchor table.
        anchors = [
            (0, 0, 0),
            (1, 798_539_509, 798_539_509),
            (2, 798_538_902, 1_597_078_411),
            (1_314_900, 354_906_674, 700_000_000_000_000),
            (2_629_800, 199_634_992, 1_050_000_000_000_000),
            (19_736_006, 11_040_097, 1_853_079_321_174_474),
            (19_736_007, 11_040_098, 1_853_079_332_214_572),
            (18_446_744_073_709_551_615, 0, 2_099_999_999_999_700),
        ]
        for h, exp_subsidy, exp_supply in anchors:
            self.assertEqual(ts.subsidy_at_height(h), exp_subsidy, f"subsidy({h})")
            self.assertEqual(ts.scheduled_supply_after(h), exp_supply, f"supply({h})")

        # Hand long-division for 90 nominal days = 64,800 blocks:
        # C * 64,800 = 2,100,000,000,000,000 * 64,800 = 136,080,000,000,000,000,000
        # 64,800 + K = 64,800 + 2,629,800 = 2,694,600
        # 50,501,002,004,008 * 2,694,600 + 43,200 == 136,080,000,000,000,000,000 (0 <= 43,200 < 2,694,600).
        self.assertEqual(ts.scheduled_supply_after(64_800), 50_501_002_004_008)


class TestHandWorkedBoundsAndSimulations(unittest.TestCase):
    """Verify hand-derived +-900 s bounds, minority simulations, and 60% majority bounds."""

    def test_hand_worked_900s_constant_offset_bounds(self) -> None:
        # Hand arithmetic from MAX_FUTURE_DRIFT_SECS = 900 and HALF_LIFE_SECS = 172,800:
        # 1. Continuous power-of-two factor: 900 / 172,800 = 1 / 192.
        #    2^(1/192) and 2^(-1/192).
        # 2. At drift = +900 from r = 0 (anchor = 2^200):
        #    frac = floor(900 * 65,536 / 172,800) = 341.
        #    poly(341) = 65,536 + floor(67,010,295,470,225,960 / 281,474,976,710,656)
        #              = 65,536 + 238 = 65,774.
        #    scaled = 65,774 * 2^184 (exact 23-bit mantissa 0x0100ee), ratio = 65,774 / 65,536.
        # 3. At drift = -900 from r = 0 (anchor = 2^200):
        #    q = -1, r = 171,900, frac = floor(171,900 * 65,536 / 172,800) = 65,194.
        #    poly(65,194) = 65,536 + 65,064 = 130,600; shifted (>> 1) = 65,300 * 2^184;
        #    ratio = 65,300 / 65,536 = 16,325 / 16,384.
        # 4. Worst-case discrete +900 s step across all r in [0, 172,799] occurs at r = 867:
        #    frac(867) = 328 -> poly(328) = 65,764;
        #    frac(1,767) = 670 -> poly(670) = 66,004;
        #    exact ratio = 66,004 / 65,764 = 16,501 / 16,441.
        b = ts.constant_offset_bounds()
        self.assertAlmostEqual(b["continuous_plus_target_ratio"], 2.0 ** (1.0 / 192.0), places=15)
        self.assertAlmostEqual(b["continuous_minus_target_ratio"], 2.0 ** (-1.0 / 192.0), places=15)
        self.assertAlmostEqual(b["discrete_zero_plus_target_ratio"], 65_774 / 65_536, places=15)
        self.assertAlmostEqual(b["discrete_zero_minus_target_ratio"], 65_300 / 65_536, places=15)
        self.assertAlmostEqual(b["discrete_max_plus_target_ratio"], 16_501 / 16_441, places=15)
        self.assertAlmostEqual(b["steady_state_extra_blocks_limit"], 7.5, places=15)

        det_plus = ts.simulate_deterministic_constant_offset(900, days=90)
        self.assertLessEqual(det_plus["max_target_pct"], (16_501 / 16_441 - 1.0) * 100.0)
        self.assertIn(det_plus["extra_blocks"], (7, 8))
        self.assertLess(abs(det_plus["final_target_pct"]), 0.01)

        det_minus = ts.simulate_deterministic_constant_offset(-900, days=90)
        self.assertGreaterEqual(
            det_minus["min_target_pct"], (b["discrete_min_minus_target_ratio"] - 1.0) * 100.0
        )
        self.assertIn(det_minus["extra_blocks"], (-8, -7))
        self.assertLess(abs(det_minus["final_target_pct"]), 0.01)

    def test_minority_90d_suite_respects_bounds_and_ordering(self) -> None:
        cfg = ts.SimConfig(runs=3, base_seed=424242)
        res = ts.run_minority_suite(cfg)
        rows = res["rows"]
        self.assertEqual(len(rows), 12)

        hand_plus_target_bound_pct = (16_501 / 16_441 - 1.0 + 2.0 ** -21) * 100.0

        by_share: dict[float, dict[str, dict[str, object]]] = {}
        for r in rows:
            by_share.setdefault(r["dishonest_share"], {})[r["plan"]] = r

        for share in (0.10, 0.25, 0.40, 0.49):
            latest = by_share[share]["latest"]
            earliest = by_share[share]["earliest"]
            switching = by_share[share]["switching"]

            self.assertLessEqual(
                float(latest["overall_max_target_pct"]),  # type: ignore[arg-type]
                hand_plus_target_bound_pct,
                f"share={share} latest exceeded +900 s target bound",
            )

            lat_coins = latest["extra_coins_pqr"]["mean"]  # type: ignore[index]
            sw_coins = switching["extra_coins_pqr"]["mean"]  # type: ignore[index]
            ear_coins = earliest["extra_coins_pqr"]["mean"]  # type: ignore[index]
            self.assertGreaterEqual(lat_coins, sw_coins - 1e-9)
            self.assertGreater(lat_coins, ear_coins)
            self.assertLessEqual(ear_coins, 0.0)

            for plan_row in (latest, earliest, switching):
                diff_pp = abs(plan_row["dishonest_share_diff_pp"]["mean"])  # type: ignore[index]
                self.assertLess(diff_pp, 0.60)

            # In units of 120 s, a block's age is exponential with mean 1/share for the miner's
            # last block and 1/(1 - share) for the honest one. The mean reported offset of the tip
            # is then -1 when all are honest, -1/(1 - share) for `earliest`, and for `latest`
            # 7.5 - (1 - e)/share - e with e = exp(-7.5 * share). Extra blocks are the difference
            # from -1. One run scatters by about 2.5 blocks, so three runs stay within 5 of it.
            e = math.exp(-7.5 * share)
            hand_latest = 8.5 - (1.0 - e) / share - e
            hand_earliest = 1.0 - 1.0 / (1.0 - share)
            self.assertAlmostEqual(latest["extra_blocks"]["mean"], hand_latest, delta=5.0)
            self.assertAlmostEqual(earliest["extra_blocks"]["mean"], hand_earliest, delta=2.0)
            self.assertLess(latest["delta_block_time_s"]["mean"], 0.0)

            # 900 s ahead moves difficulty by -0.3604% (continuous) and at most -0.3636% (discrete).
            self.assertLess(latest["overall_min_diff_pct"], -0.355)
            self.assertGreater(latest["overall_min_diff_pct"], -0.3637)

            # Subsidy at height 64,800 by hand: C*K/(h+K)^2 = 7.606 PQR per extra block.
            per_block = lat_coins / latest["extra_blocks"]["mean"]
            self.assertAlmostEqual(per_block, 7.606, delta=0.03)
            miner = latest["dishonest_miner_extra_coins_pqr"]["mean"]
            self.assertLess(miner, lat_coins)
            self.assertGreaterEqual(miner, 0.0)

        # 90 days are 64,800 blocks; the difficulty rule holds one run within sqrt(1440/(2 ln 2)) = 32.
        self.assertAlmostEqual(res["honest_baseline"]["blocks"]["mean"], 64_800, delta=100)

        # By hand 2.75 extra blocks at 10% and 6.49 at 49%.
        self.assertGreater(
            by_share[0.49]["latest"]["extra_blocks"]["mean"],
            by_share[0.10]["latest"]["extra_blocks"]["mean"] + 1.0,
        )
        at_49 = by_share[0.49]
        # With 51% honest, honest gaps past 900 s are common (e^-3.8 = 2% of them), and `earliest`
        # holds the clock still through each: difficulty rises by more than 900 s are worth.
        self.assertGreater(at_49["earliest"]["overall_max_diff_pct"], 0.3617)
        # Switching gains less than `latest` and more than `earliest`, and drops further than both.
        self.assertLess(
            at_49["switching"]["extra_coins_pqr"]["mean"], at_49["latest"]["extra_coins_pqr"]["mean"]
        )
        self.assertGreater(
            at_49["switching"]["extra_coins_pqr"]["mean"],
            at_49["earliest"]["extra_coins_pqr"]["mean"],
        )
        self.assertLess(at_49["switching"]["overall_min_diff_pct"], at_49["latest"]["overall_min_diff_pct"])

    def test_summary_by_hand(self) -> None:
        # Mean 9/3; squared distances 4 + 1 + 9 = 14, over n - 1 = 2.
        self.assertEqual(
            ts._summarize([1.0, 2.0, 6.0]), {"mean": 3.0, "sd": math.sqrt(7.0), "min": 1.0, "max": 6.0}
        )

    def test_majority_60pct_30d_matches_hand_ode_bounds(self) -> None:
        # Hand ODE derivations for 60% majority over L = 30 d = 15 H (see README):
        # - Backward freeze (ts ~ 0, rate 0.60 / 120):
        #   D(30d)/D0 = 1 + 0.60 * 15 * ln(2) = 1 + 9*ln(2) ~= 7.2383
        #   blocks(30d) = 1,440 * log2(1 + 9*ln(2)) ~= 4,112.2
        # - Forward pre-date (jump +2,586,900 s ~= 14.9705 H, plus ~4,230 s mtp creep):
        #   initial difficulty drop ~= 2^(-2,586,900 / 172,800) ~= 3.11e-5
        #   blocks(30d) ~= 1,440 * (2,591,130 / 172,800 + log2(9*ln(2))) ~= 25,396
        # - Stateless §3.2/§3.3 limits from anchor = 2^200 at block 2 (height_delta = 1):
        #   log2(2^252 / 2^200) = 52 half-lives -> time_delta = 52 * 172,800 + 120 = 8,985,720 s
        #   clamps block 2 to MAX_TARGET = 2^252.
        cfg = ts.SimConfig(runs=3, base_seed=424242)
        maj = ts.run_majority_suite(cfg)

        bf = maj["backward_freeze"]
        expected_bf_diff = 1.0 + 9.0 * math.log(2.0)
        expected_bf_blocks = 1_440.0 * math.log2(expected_bf_diff)
        self.assertAlmostEqual(
            bf["peak_difficulty_multiplier"]["mean"], expected_bf_diff, delta=0.45
        )
        self.assertAlmostEqual(bf["blocks"]["mean"], expected_bf_blocks, delta=200.0)
        self.assertGreater(bf["clock_lag_days"]["mean"], 29.95)

        fp = maj["forward_predated_30d"]
        self.assertLess(fp["min_difficulty_multiplier"]["mean"], 4.0e-5)
        self.assertAlmostEqual(fp["blocks"]["mean"], 25_396.0, delta=250.0)
        self.assertLessEqual(fp["reported_time_advance_s"]["max"], 30 * 86_400 + 900)

        sc = maj["stateless_consensus_limits"]
        self.assertEqual(sc["half_lives_to_max_target"], 52)
        self.assertEqual(sc["jump_secs_to_max_target"], 52 * 172_800 + 120)
        self.assertEqual(int(sc["clamped_target_hex"], 16), 1 << 252)
        # §3.2 at h = 2: k = 2, so mtp11 = ts[1]. A block 1 at 2^40 leaves no valid time for block 2.
        self.assertEqual(sc["blocks_at_ceiling_from_genesis"], 1)
        # With 11 earlier times mtp11 = ts[h - 6], which is 2^40 once six blocks are there.
        self.assertEqual(sc["blocks_at_ceiling_after_10_blocks"], 6)


class TestDeterminismAndInputValidation(unittest.TestCase):
    """Verify deterministic byte-identical CLI output and clean non-traceback error exits."""

    def test_cli_fixed_seed_prints_identical_bytes(self) -> None:
        cmd = [
            sys.executable,
            str(HERE / "timestamp_sim.py"),
            "--runs",
            "1",
            "--seed",
            "77",
        ]
        first = subprocess.run(cmd, capture_output=True, check=True)
        second = subprocess.run(cmd, capture_output=True, check=True)
        self.assertEqual(first.stdout, second.stdout)
        self.assertEqual(first.stderr, b"")

        json_cmd = cmd + ["--json"]
        j1 = subprocess.run(json_cmd, capture_output=True, check=True)
        j2 = subprocess.run(json_cmd, capture_output=True, check=True)
        self.assertEqual(j1.stdout, j2.stdout)
        parsed = json.loads(j1.stdout.decode("utf-8"))
        self.assertIn("assumptions", parsed)
        self.assertEqual(parsed["assumptions"]["monte_carlo_runs_assumption"], 1)

    def test_report_names_the_configured_values(self) -> None:
        cfg = ts.SimConfig(
            minority_shares=(0.25,), majority_share=0.8, majority_days=10, runs=1, anchor_nbits=0x1B01_0000
        )
        report = ts.run_all(cfg)
        text = ts.render_markdown_report(report)
        self.assertIn("80% Dishonest Majority Without Honest Acceptance (10 Days, 1 Runs)", text)
        self.assertIn("(`7,200` nominal)", text)  # 10 days of 120 s blocks
        self.assertIn("(`anchor = 2^208`)", text)  # 0x010000 * 256^(27 - 3)
        for stale in ("60%", "30 d", "2^200"):
            self.assertNotIn(stale, text)
        for row in report["minority_90d"]["rows"]:
            line = next(x for x in text.splitlines() if x.startswith(f"| `25%` | `{row['plan']}` |"))
            self.assertIn(f"`{row['extra_coins_pqr']['mean']:+.2f}`", line)

    def test_bad_cli_and_untrusted_files_exit_nonzero_without_traceback(self) -> None:
        script = str(HERE / "timestamp_sim.py")

        bad_cli_cases = [
            ["--days", "89"],
            ["--days", "-5"],
            ["--days", "999999"],
            ["--runs", "0"],
            ["--runs", "10000"],
            ["--seed", "-1"],
            ["--anchor-nbits", "0x207fffff"],
            ["--anchor-nbits", "0x01012345"],
            ["--unknown-flag"],
            ["--config", "/nonexistent/path/to/config.json"],
            ["--config", str(HERE)],
        ]
        for args in bad_cli_cases:
            proc = subprocess.run([sys.executable, script] + args, capture_output=True, text=True)
            self.assertNotEqual(proc.returncode, 0, f"expected failure for {args}")
            self.assertIn("error:", proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            bad_files: dict[str, bytes] = {
                "invalid_utf8.json": b"\xff\xfe\xfd",
                "malformed.json": b"{not valid json",
                "not_object.json": b"[1, 2, 3]",
                "dup_key.json": b'{"runs": 1, "runs": 2}',
                "unknown_key.json": b'{"unexpected": 1}',
                "bool_runs.json": b'{"runs": true}',
                "float_days.json": b'{"horizon_days": 90.5}',
                "nan_const.json": b'{"majority_share": NaN}',
                "bad_min_share_zero.json": b'{"minority_shares": [0.0]}',
                "bad_min_share_half.json": b'{"minority_shares": [0.5]}',
                "bad_maj_share_low.json": b'{"majority_share": 0.5}',
                "bad_maj_share_high.json": b'{"majority_share": 1.01}',
                "digits_4301.json": b'{"runs": ' + b"9" * 4_301 + b"}",
                "share_400_digits.json": b'{"majority_share": ' + b"9" * 400 + b"}",
                "deep.json": b'{"runs": ' + b"[" * 200_000 + b"]" * 200_000 + b"}",
                "oversized.json": b'{"runs": 1' + (b" " * (ts.MAX_CONFIG_BYTES + 10)) + b"}",
            }
            for name, payload in bad_files.items():
                fpath = tmp_dir / name
                fpath.write_bytes(payload)
                proc = subprocess.run(
                    [sys.executable, script, "--config", str(fpath)],
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(proc.returncode, 0, f"expected failure for {name}")
                self.assertIn("error:", proc.stderr, f"missing error message for {name}")
                self.assertNotIn("Traceback", proc.stderr, f"traceback leaked for {name}")


if __name__ == "__main__":
    unittest.main()
