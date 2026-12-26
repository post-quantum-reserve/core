#!/usr/bin/env python3
"""Deterministic unit tests for tools/hash-margins/hash_margins.py.

Every expected value is derived independently from:
1. Published specification constants and vectors in `rfcs/specs/wave2-tier1-consensus.md` (v5.4),
2. Published theorems and tables in `anthropics/crypto-notes` Notes 000094 and 000095,
3. Published BLAKE3 (2020) and FIPS 202 / FIPS 205 specifications, or
4. Explicit hand arithmetic recorded inline above each assertion.
"""

from __future__ import annotations

from decimal import Decimal
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hash_margins as hm  # noqa: E402


SCRIPT_PATH = Path(__file__).resolve().parent / "hash_margins.py"


class TestHashMargins(unittest.TestCase):
    def test_genesis_vector_g0_matches_8_sha3_256_digests(self) -> None:
        """Verify our 8-digest Genesis inventory against wave2 section 8 Vector G-0."""
        # Source: rfcs/specs/wave2-tier1-consensus.md section 8 (Vector G-0):
        # Coinbase BaseTx: tag 0x00 (1 B) + block_height 0 (8 B) + miner_tag "" (1 B) + outputs [] (1 B) = 11 zero bytes.
        base_tx_g0 = bytes(11)
        tx_witness_g0 = b"\x00"

        # 1. txid = SHA3-256(0x10 || encode(BaseTx))
        txid = hashlib.sha3_256(b"\x10" + base_tx_g0).digest()
        self.assertEqual(
            txid.hex(),
            "04c201f85150b3b9c157fb4cc47738bee9c8703cbe1446bb4640344ab0c84d9c",
        )
        # 2. witness_hash = SHA3-256(0x11 || encode(TxWitness))
        witness_hash = hashlib.sha3_256(b"\x11" + tx_witness_g0).digest()
        self.assertEqual(
            witness_hash.hex(),
            "fc7db002e53e3950727d62e261d9b6ad0eb6c39071b82f43c94b699f29b91b81",
        )
        # 3. wtxid = SHA3-256(0x12 || txid || witness_hash)
        wtxid = hashlib.sha3_256(b"\x12" + txid + witness_hash).digest()
        self.assertEqual(
            wtxid.hex(),
            "4528fd00b40545848e92ca7a9e9ae482239cce618b6d5f878f2865643c7ce0db",
        )
        # 4 & 5. Single-leaf domain_merkle_root (DomainMerkleSpec.lean: depth 1 = 0 => leafDigest 0x00)
        tx_leaf_root = hashlib.sha3_256(b"\x00" + txid).digest()
        wtx_leaf_root = hashlib.sha3_256(b"\x00" + wtxid).digest()
        # 6 & 7. Header root wrappers (0x03 and 0x04 with tx_count_u64le = 1)
        tx_count_le = (1).to_bytes(8, "little")
        tx_merkle_root = hashlib.sha3_256(b"\x03" + tx_count_le + tx_leaf_root).digest()
        witness_commitment_root = hashlib.sha3_256(b"\x04" + tx_count_le + wtx_leaf_root).digest()
        # 8. block_id = SHA3-256(0x06 || header_144B) (no height-0 PoW in wave2 section 3.1)
        header_g0 = (
            bytes(32)  # nonce = [0u8; 32]
            + bytes(32)  # prev_hash = [0u8; 32]
            + tx_merkle_root
            + witness_commitment_root
            + (0).to_bytes(8, "little")  # timestamp = 0
            + (0x2010_0000).to_bytes(4, "little")  # n_bits = 0x2010_0000
            + (1).to_bytes(4, "little")  # version = 1
        )
        self.assertEqual(len(header_g0), 144)
        block_id_g0 = hashlib.sha3_256(b"\x06" + header_g0).digest()
        self.assertEqual(
            block_id_g0.hex(),
            "1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3",
        )
        # Exactly 8 SHA3-256 digests constructed above for Genesis.
        self.assertEqual(hm.block_l1_digest_counts(1, 0, 0, is_genesis=True), (8, 8))

    def test_lifetime_blocks_transactions_and_digests_hand_arithmetic(self) -> None:
        """Check 500-year block, transaction, and digest counts against hand arithmetic."""
        # Hand arithmetic from wave2 sections 3.3.1, 4.2, 4.5, and 5:
        # 1 Julian year = 365.25 * 86,400 = 31,557,600 s; at T = 120 s, 31,557,600 / 120 = 262,980 blocks/year
        # (matching FRONTIER_PERIOD_BLOCKS K = 2,629,800 for 10 years in wave2 section 5).
        # 500 years * 262,980 blocks/year = 131,490,000 mined blocks (+ 1 genesis = 131,490,001).
        q1 = hm.compute_lifetime_targets(hm.Config())
        self.assertEqual(q1["blocks_per_julian_year"], Fraction(262_980, 1))
        self.assertEqual(q1["mined_blocks"], 131_490_000)
        self.assertEqual(q1["total_blocks_with_genesis"], 131_490_001)

        # Hand arithmetic for max consensus-valid txs/block (wave2 sections 4.2 & 4.5):
        # Header = 144 B, compactSize(264) = 3 B, 0-output empty-tag Coinbase = 12 B (11 B BaseTx + 1 B [0x00]).
        # Minimal Spend = BaseTx(1 + 4 + 8 + 1 + 40 + 1 + 10 = 65 B) + TxWitness(1 + 7,890 = 7,891 B) = 7,956 B/weight.
        # 144 + 3 + 12 + 263 * 7,956 = 159 + 2,092,428 = 2,092,587 <= 2,097,152,
        # whereas 264 Spends (265 txs) weigh 2,092,587 + 7,956 = 2,100,543 > 2,097,152.
        self.assertEqual(q1["max_consensus_txs_per_block"], 264)
        self.assertEqual(q1["max_consensus_txs_block_weight"], 2_092_587)
        # 131,490,000 * 264 + 1 = 34,713,360,001; wire ceiling: 131,490,000 * 4,096 + 1 = 538,583,040,001.
        self.assertEqual(q1["txs_consensus_total"], 34_713_360_001)
        self.assertEqual(q1["txs_wire_total"], 538_583_040_001)

        # Hand arithmetic for wave2 section 4.5 Vector W-3 (4 txs = 1 Coinbase + 3 1-in Spends, 4,049 Spendable outs):
        # 4 (block_id + BLAKE3 + 0x08 context + 0x07 pow_hash) + 2 (0x03, 0x04) + 2*(4 leaves + 3 internal)
        # + 3*4 (txid/whash/wtxid) + 5*3 (0x21..0x25) + 3 (0x20) + 4,049 (0x30 created) = 4,099 distinct (+3 rechecks = 4,102).
        self.assertEqual(hm.block_l1_digest_counts(4, 3, 4_049), (4_099, 4_102))

        # Hand arithmetic for 5-tx optimum (1 Coinbase + 4 1-in Spends with 1,024 + 1,024 + 1,024 + 960 + 1 = 4,033 outs):
        # Weight = 144 + 1 + (11 + 3 + 1024*512) + 3*(7945 + 3 + 1024*512) + (7945 + 3 + 960*512) + (3 - 2 + ...):
        # Better: 4 Spends pack 1024, 1024, 1024, 961 (= 4,033 Spendable outputs) and Coinbase has 0 outputs!
        # Check weight by hand:
        #   144 (header) + 1 (cs(5)) + 12 (0-out Coinbase)
        #   + 3 * (7,945 + 3 + 1,024 * 512) + 1 * (7,945 + 3 + 961 * 512)
        #   = 157 + 3 * 532,236 + 499,980 = 157 + 1,596,708 + 499,980 = 2,096,845 <= 2,097,152 (307 spare < 512).
        # Distinct digests at n_tx = 5 (depth = 3):
        #   unique Merkle nodes per tree = 5 + ceil(5/2) + ceil(3/2) + ceil(2/2) = 5 + 3 + 2 + 1 = 11.
        #   Total = 4 + 2 + 2*11 + 3*5 + 5*4 + 4 + 4,033 = 6 + 22 + 15 + 20 + 4 + 4,033 = 4,100!
        self.assertEqual(q1["per_block_l1_hashes"]["max_distinct_per_block"], 4_100)
        self.assertEqual(q1["per_block_l1_hashes"]["max_distinct_shape"]["block_weight"], 2_096_845)
        # 500-year total distinct digests = 131,490,000 * 4,100 + 8 (genesis) + 12 (padding constants) = 539,109,000,020.
        self.assertEqual(q1["l1_distinct_digests_total"], 539_109_000_020)

        # Hand arithmetic for 257-tx evaluation optimum (1 Coinbase + 256 1-in Spends, 120 Spendable outputs):
        # At n_tx = 257, depth jumps to ceil(log2(257)) = 9 (padded width 512 => 511 internal 0x01 nodes + 1 0x02 sentinel).
        # Weight: 120 Spendable outputs pack into 1 Spend (120 < 253 => cs = 1), remaining 255 Spends carry 1 empty BurnData (10 B), Coinbase 0 outs:
        #   144 + 3 (cs(257)) + 12 (Coinbase) + 1 * (7,945 + 1 + 120 * 512) + 255 * (7,945 + 1 + 10)
        #   = 159 + 69,386 + 2,027,590 = 2,097,135 <= 2,097,152 (17 spare).
        # Evaluations = 4 + 2 + 2*(257 + 511 + 1) + 3*257 + 5*256 + 256 + 120 + 256
        #             = 6 + 1,538 + 771 + 1,280 + 256 + 120 + 256 = 4,227!
        self.assertEqual(q1["per_block_l1_hashes"]["max_evals_per_block"], 4_227)
        self.assertEqual(q1["per_block_l1_hashes"]["max_evals_shape"]["block_weight"], 2_097_135)
        # 131,490,000 * 4,227 + 8 = 555,808,230,008.
        self.assertEqual(q1["l1_hash_evaluations_total"], 555_808_230_008)

        # Safe round upper bound M = 2^50 = 1,125,899,906,842,624 strictly exceeds consensus, wire, and SLH-DSA totals.
        self.assertEqual(q1["safe_upper_bound"], 1_125_899_906_842_624)
        self.assertGreater(q1["safe_upper_bound"], q1["l1_distinct_digests_total"] * 2_000)
        self.assertGreater(q1["safe_upper_bound"], q1["l1_wire_ceiling_distinct_total"] * 150)
        self.assertGreater(q1["safe_upper_bound"], q1["l1_plus_slh_internal_total"] * 8)

    def test_multitarget_second_preimage_costs_hand_arithmetic(self) -> None:
        """Check classical, Grover, and MAXDEPTH=2^64 second-preimage costs against hand powers of 2."""
        # Hand arithmetic for N = 2^256, M = 2^50, D = 2^64:
        # - Classical expected queries: 2^256 / 2^50 = 2^206.
        # - Grover scale: sqrt(2^256 / 2^50) = 2^103; log2((pi/4) * 2^103) = 103 - 0.3485... -> 102.7.
        # - MAXDEPTH = 2^64 parallel query ceiling: 2^256 / (2^50 * 2^64) = 2^142 across 2^(142 - 64) = 2^78 runs;
        #   partitioned Grover (pi^2 / 16) * 2^142: log2 = 142 - 0.6970... -> 141.3.
        # - Single-target parallel Grover floor (NIST 4.A.5): 2^256 / 2^64 = 2^192.
        q2 = hm.compute_multitarget_costs(50, 64)
        self.assertEqual(q2["classical_expected_queries"], Fraction(1 << 206, 1))
        self.assertEqual(q2["classical_expected_bits"], 206)
        self.assertEqual(hm.format_1dp(q2["classical_p50_log2"]), "205.5")
        self.assertEqual(hm.format_1dp(q2["grover_scale_log2"]), "103.0")
        self.assertEqual(hm.format_1dp(q2["grover_optimal_rotation_log2"]), "102.7")
        self.assertEqual(hm.format_1dp(q2["grover_zalka_p50_lb_log2"]), "101.7")
        self.assertTrue(q2["maxdepth_binds"])
        self.assertEqual(q2["maxdepth_query_model_queries"], Fraction(1 << 142, 1))
        self.assertEqual(hm.format_1dp(q2["maxdepth_query_model_log2"]), "142.0")
        self.assertEqual(hm.format_1dp(q2["maxdepth_partition_expected_log2"]), "141.3")
        self.assertEqual(hm.format_1dp(q2["maxdepth_parallel_instances_log2"]), "78.0")
        self.assertEqual(q2["maxdepth_single_target_floor_queries"], Fraction(1 << 192, 1))
        self.assertEqual(hm.format_1dp(q2["maxdepth_single_target_floor_log2"]), "192.0")

        # Boundary check: when MAXDEPTH >= serial Grover depth (e.g. D = 2^103), cap does not bind.
        q2_unbind = hm.compute_multitarget_costs(50, 103)
        self.assertFalse(q2_unbind["maxdepth_binds"])
        self.assertEqual(hm.format_1dp(q2_unbind["maxdepth_query_model_log2"]), "103.0")

    def test_note_000094_sha3_joint_quantum_bounds_match_published_table_1(self) -> None:
        """Check Note 000094 Theorem 1.1 / Table 1 across all 5 standardized sponge capacities."""
        # Source: anthropics/crypto-notes Note 000094, Table 1 (`intro.tex` lines 38-43 & Lean `Statements.lean` `Table`):
        # For advantage <= 1/2 (rounded down to 0.1 bit):
        #   c = 256 (SHAKE128, Ascon)     -> 82.0  (inner collision c/3 = 85.3)
        #   c = 448 (SHA3-224)            -> 146.0 (inner collision c/3 = 149.3)
        #   c = 512 (SHA3-256, SHAKE256)  -> 167.3 (inner collision c/3 = 170.7)
        #   c = 768 (SHA3-384)            -> 252.7 (inner collision c/3 = 256.0)
        #   c = 1024 (SHA3-512)           -> 338.0 (inner collision c/3 = 341.3)
        published_table_1 = [
            (256, "82.0", "82.1", "85.3"),
            (448, "146.0", "146.1", "149.3"),
            (512, "167.3", "167.4", "170.7"),
            (768, "252.7", "252.7", "256.0"),
            (1024, "338.0", "338.1", "341.3"),
        ]
        for cap, expected_floor, expected_nearest, expected_attack in published_table_1:
            res = hm.solve_note_000094_max_queries(cap, Fraction(1, 2))
            self.assertEqual(res["log2_floor_1dp"], expected_floor, f"c={cap} floor mismatch")
            self.assertEqual(res["log2_nearest_1dp"], expected_nearest, f"c={cap} nearest mismatch")
            self.assertEqual(res["inner_collision_attack_log2_1dp"], expected_attack)

            # Direct algebraic certificate: 15*q*sqrt((q+4)/2^c) <= 1/2 <=> 900 * q^2 * (q + 4) <= 2^c.
            q_max = res["max_queries_int"]
            self.assertLessEqual(900 * q_max * q_max * (q_max + 4), 1 << cap)
            self.assertGreater(900 * (q_max + 1) * (q_max + 1) * (q_max + 5), 1 << cap)

    def test_note_000095_quantum_collision_memory_bounds_match_published_tables(self) -> None:
        """Check Note 000095 Tables 2 & 3 for N = 2^256 at S = 2^20 and S = 2^40."""
        # Source: anthropics/crypto-notes Note 000095, Table 2 (`limits.tex` lines 8-9)
        # and Table 3 (`explicit.tex` lines 43, 45) & Lean `Statements.lean` (`MillionBits`, `RealSizes`, `AboveCubeRoot`):
        # - Cube root: 256 / 3 = 85.3
        # - S = 2^20: Theorem 10.3 proves > 2^91.1 (Theorem 10.1 proves > 2^89.2; sqrt(N/S) = 2^118.0; gain = 91.1 - 85.333... = 5.8)
        # - S = 2^40: Theorem 10.3 proves > 2^87.3 (Theorem 10.1 proves > 2^86.8; sqrt(N/S) = 2^108.0; gain = 87.3 - 85.333... = 2.0)
        # - S = 2^53: Theorem 10.1 still strictly exceeds 256 / 3 = 85.3333...
        q4 = hm.verify_note_000095_explicit_bounds()
        self.assertEqual(q4["cube_root_log2_1dp"], "85.3")
        self.assertEqual(q4["s_2_20"]["proved_queries_log2_1dp"], "91.1")
        self.assertEqual(q4["s_2_20"]["thm_10_1_closed_log2_1dp"], "89.2")
        self.assertEqual(q4["s_2_20"]["bht_curve_sqrt_n_over_s_log2_1dp"], "118.0")
        self.assertEqual(q4["s_2_20"]["gain_over_cube_root_bits_1dp"], "5.8")
        self.assertLess(Decimal(q4["s_2_20"]["verified_p_col_any_domain_upper"]), Decimal("0.49"))

        self.assertEqual(q4["s_2_40"]["proved_queries_log2_1dp"], "87.3")
        self.assertEqual(q4["s_2_40"]["thm_10_1_closed_log2_1dp"], "86.8")
        self.assertEqual(q4["s_2_40"]["bht_curve_sqrt_n_over_s_log2_1dp"], "108.0")
        self.assertEqual(q4["s_2_40"]["gain_over_cube_root_bits_1dp"], "2.0")
        self.assertLess(Decimal(q4["s_2_40"]["verified_p_col_any_domain_upper"]), Decimal("0.49"))

        self.assertGreater(Decimal(q4["s_2_53_thm_10_1_log2"]), Decimal(256) / Decimal(3))

    def test_note_000095_probabilities_match_published_bounds(self) -> None:
        # Note 000095 code/bounds.out (commit a9d52cd): Theorem 10.3 gives p <= 0.453 at
        # S = 2^20 (T = 2^91.1) and p <= 0.472 at S = 2^40 (T = 2^87.3); Theorem 10.1's
        # closed formula gives 0.431 at S = 2^20, T = 2^89.2.
        q4 = hm.verify_note_000095_explicit_bounds()
        p20 = Decimal(q4["s_2_20"]["verified_p_col_any_domain_upper"])
        p40 = Decimal(q4["s_2_40"]["verified_p_col_any_domain_upper"])
        self.assertEqual(p20.quantize(Decimal("0.001")), Decimal("0.453"))
        self.assertEqual(p40.quantize(Decimal("0.001")), Decimal("0.472"))
        self.assertEqual(q4["s_2_20"]["thm_10_1_p_at_closed_log2"], "0.431")

    def test_note_000095_scope_is_stated_where_used(self) -> None:
        report = hm.build_report(hm.Config())
        text = hm.format_markdown_report(report)
        self.assertIn("not proved for SHA3-256 or BLAKE3 as built", text)
        paths = {p["id"]: p for p in report["_raw"]["q5"]["failure_paths"]}
        cost_1 = paths["path_1_parent_block_id_collision"]["generic_cost"]
        self.assertNotIn("> 2^91.1", cost_1["quantum_unfiltered_0x06"])
        # Path 2a: BHT with a Grover-filtered table of K = 2^85.3 * W^(-1/3) entries costs
        # K * sqrt(W) + sqrt(2^256 / K) = 2 * 2^85.3 * W^(1/6) ~ 2^86.3 * W^(1/6) (hand arithmetic).
        cost_2a = paths["path_2a_outer_sha3_filtered_collision"]["generic_cost"]
        self.assertTrue(cost_2a["classical"].startswith("2^128 * sqrt(W_max) "))
        self.assertIn("~2^86.3 * W_max^(1/6)", cost_2a["quantum_bht_unlimited_mem"])
        self.assertNotIn(">=", cost_2a["quantum_bht_unlimited_mem"])
        self.assertIn("not proved for SHA3-256 as built", cost_2a["quantum_bht_unlimited_mem"])
        # A constant BLAKE3 (CodecProofs pow_needs_collision uses one): a 0x08 birthday collision
        # (2^128) between headers on any two parents makes the outer inputs equal for every shared
        # nonce, then one PoW grind against the smaller target (W_max). No equal n_bits or height.
        floor = cost_2a["classical_if_blake3_constant"]
        self.assertTrue(floor.startswith("2^128 + W_max "))
        self.assertIn("no equal n_bits or heights needed", floor)
        self.assertNotIn("needs equal", floor)
        self.assertTrue(cost_2a["quantum_if_blake3_constant"].startswith("2^85.3 + (pi/4) * sqrt(W_max) "))
        self.assertIn("2^128 + W_max", report["_raw"]["q5"]["iff_summary"])

    def test_no_blake3_failure_alone_shares_a_proof_of_work(self) -> None:
        """wave2 v5.7: the outer 0x07 input fixes the nonce and a 0x08 digest of the rest of the header,
        so every path to one proof of work for two headers names a SHA3-256 property (PowBindsStmt)."""
        q5 = hm.analyze_two_parent_pow()
        ids = [p["id"] for p in q5["failure_paths"]]
        self.assertEqual(
            ids,
            [
                "path_2a_outer_sha3_filtered_collision",
                "path_2b_second_preimage_on_mined_block",
                "path_1_parent_block_id_collision",
            ],
        )
        for path in q5["failure_paths"]:
            self.assertIn("SHA3-256", path["failing_function_and_property"], path["id"])
            self.assertNotIn("BLAKE3", path["failing_function_and_property"], path["id"])
        self.assertNotIn("BLAKE3 or SHA3-256 fails", q5["iff_summary"])

    def test_labels_follow_the_config(self) -> None:
        text = hm.format_markdown_report(hm.build_report(hm.Config(years=1000)))
        self.assertIn("(1000-Year Horizon)", text)
        self.assertIn("(1000 Nominal Julian Years)", text)
        self.assertNotIn("500-Year", text)
        self.assertNotIn("500-year", text)
        self.assertIn("over the 1000-year consensus-valid", text)
        self.assertNotIn(">2,088x", text)

    def test_blake3_header_block_layout_and_two_parent_pow(self) -> None:
        """Check exact byte-to-block layout of header_144B in BLAKE3 sections 2.1-2.4 & wave2 section 2.1."""
        q5 = hm.analyze_two_parent_pow()
        self.assertTrue(q5["can_single_pow_validate_two_different_parents"])
        self.assertEqual(q5["blake3_chunks"], 1)
        blocks = q5["blake3_compression_blocks"]
        self.assertEqual(len(blocks), 3)

        # Block 0: bytes [0..64], b = 64, flags = CHUNK_START (1), fields = nonce[0..32], prev_hash[32..64]
        self.assertEqual(blocks[0]["header_byte_range"], [0, 64])
        self.assertEqual(blocks[0]["block_len_b"], 64)
        self.assertEqual(blocks[0]["zero_pad_bytes"], 0)
        self.assertEqual(blocks[0]["domain_flags_int"], 1)
        self.assertEqual([f["name"] for f in blocks[0]["fields"]], ["nonce", "prev_hash"])

        # Block 1: bytes [64..128], b = 64, flags = 0, fields = tx_merkle_root[64..96], witness_commitment_root[96..128]
        self.assertEqual(blocks[1]["header_byte_range"], [64, 128])
        self.assertEqual(blocks[1]["block_len_b"], 64)
        self.assertEqual(blocks[1]["zero_pad_bytes"], 0)
        self.assertEqual(blocks[1]["domain_flags_int"], 0)
        self.assertEqual(
            [f["name"] for f in blocks[1]["fields"]],
            ["tx_merkle_root", "witness_commitment_root"],
        )

        # Block 2: bytes [128..144], b = 16, zero_pad = 48, flags = CHUNK_END | ROOT (2 | 8 = 10)
        self.assertEqual(blocks[2]["header_byte_range"], [128, 144])
        self.assertEqual(blocks[2]["block_len_b"], 16)
        self.assertEqual(blocks[2]["zero_pad_bytes"], 48)
        self.assertEqual(blocks[2]["domain_flags_int"], 10)
        self.assertEqual(
            [f["name"] for f in blocks[2]["fields"]],
            ["timestamp_u64le", "n_bits_u32le", "version_u32le"],
        )

        # Outer SHA3-256(0x07 || BLAKE3(header_144B) || nonce || context): 1 + 32 + 32 + 32 = 97 B < 136 B rate
        # => 1 Keccak-f[1600] permutation; context SHA3-256(0x08 || header[32..144]): 1 + 112 = 113 B => 1;
        # block_id = SHA3-256(0x06 || header_144B): 145 B > 136 B rate => 2 permutations.
        self.assertEqual(q5["outer_sha3_256_input_bytes"], 97)
        self.assertEqual(q5["outer_sha3_256_permutations"], 1)
        self.assertEqual(q5["context_sha3_256_input_bytes"], 113)
        self.assertEqual(q5["context_sha3_256_permutations"], 1)
        self.assertEqual(q5["block_id_sha3_256_input_bytes"], 145)
        self.assertEqual(q5["block_id_sha3_256_permutations"], 2)

    def test_cli_json_and_untrusted_inputs_never_emit_traceback(self) -> None:
        """Verify --json output and clean non-zero rejection of malformed untrusted files/flags."""
        ok_proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        parsed = json.loads(ok_proc.stdout)
        self.assertEqual(parsed["section_1_lifetime_targets"]["mined_blocks"], "131490000")
        self.assertEqual(parsed["section_3_sha3_joint_quantum_bound"]["capacity_512"]["log2_floor_1dp"], "167.3")
        self.assertEqual(parsed["section_3_sha3_joint_quantum_bound"]["capacity_256"]["log2_floor_1dp"], "82.0")

        with tempfile.TemporaryDirectory() as tmp:
            tmpdir = Path(tmp)

            bad_cases: list[tuple[str, list[str]]] = [
                ("unknown_flag", ["--not-a-flag"]),
                ("missing_config_arg", ["--config"]),
                ("nonexistent_file", ["--config", str(tmpdir / "missing.json")]),
                ("directory_as_config", ["--config", str(tmpdir)]),
            ]

            payload_cases = {
                "invalid_json.json": b"{bad json",
                "bad_utf8.json": b"\xff\xfe\x00",
                "non_object.json": b"[1, 2, 3]",
                "duplicate_keys.json": b'{"years": 500, "years": 600}',
                "bool_as_int.json": b'{"years": true}',
                "float_as_int.json": b'{"years": 500.0}',
                "zero_years.json": b'{"years": 0}',
                "unknown_field.json": b'{"unexpected": 1}',
                "unsafe_target_bound.json": b'{"target_bound_bits": 30}',
            }
            for fname, content in payload_cases.items():
                fpath = tmpdir / fname
                fpath.write_bytes(content)
                bad_cases.append((fname, ["--config", str(fpath)]))

            for label, args in bad_cases:
                with self.subTest(case=label):
                    proc = subprocess.run(
                        [sys.executable, str(SCRIPT_PATH), *args],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertTrue(proc.stderr.strip().startswith("error:"), proc.stderr)
                    self.assertNotIn("Traceback", proc.stderr)
                    self.assertNotIn("Traceback", proc.stdout)


if __name__ == "__main__":
    unittest.main()
