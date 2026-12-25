"""Deterministic unit tests for tools/node-costs/node_costs.py.

Every expected value is derived independently from:
- rfcs/specs/wave2-tier1-consensus.md (v5.7) sections 2, 3, 4, 5, and 8
- ARCHITECTURE.md section 4.3
- crates/node/src/{archive.rs,index.rs,redb_index.rs,chain.rs,spending.rs}
- crates/node/examples/storage_bench.rs
- Explicit hand arithmetic documented beside each assertion.
"""

from __future__ import annotations

from fractions import Fraction
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import node_costs as nc  # noqa: E402


def simulate_archive_append_loop(
    post_genesis_blocks: int,
    block_wire_bytes: int,
    genesis_wire_bytes: int,
    segment_limit: int,
) -> tuple[int, int]:
    """Literal step-by-step model of BlockArchive::append in crates/node/src/archive.rs."""
    limit = min(segment_limit, (1 << 32) - 1)
    # Open fresh archive: creates segment 0 with 60-byte header and appends genesis record.
    segments = 1
    end_offset = 60 + (genesis_wire_bytes + 20)

    record_bytes = block_wire_bytes + 20
    for _ in range(post_genesis_blocks):
        is_first = (end_offset == 60)
        if not is_first and end_offset + record_bytes > limit:
            segments += 1
            end_offset = 60
        end_offset += record_bytes

    # Total bytes across all segments: every closed/open segment paid 60B header + all records.
    total_bytes = segments * 60 + (genesis_wire_bytes + 20) + post_genesis_blocks * record_bytes
    return segments, total_bytes


class TestSpecWireAndWeightFormulas(unittest.TestCase):
    """Checks wire sizes and weights against wave2-tier1-consensus.md §§3-5, §8 and ARCHITECTURE.md."""

    def test_block_cadence_constants_from_spec(self) -> None:
        # wave2 §3.3.1: T = 120 s -> 86,400 / 120 = 720 blocks/day (§4.3 COINBASE_MATURITY = 720).
        self.assertEqual(nc.BLOCKS_PER_DAY, 720)
        # wave2 §5: nominal Julian year = 365.25 * 86,400 / 120 = 31,557,600 / 120 = 262,980 blocks.
        self.assertEqual(nc.BLOCKS_PER_YEAR, 262_980)
        self.assertEqual(10 * nc.BLOCKS_PER_YEAR, 2_629_800)  # wave2 §5 K = 2,629,800
        # 1/12 nominal Julian year = 262,980 / 12 = 21,915 exact integer blocks/month.
        self.assertEqual(nc.BLOCKS_PER_MONTH, 21_915)
        self.assertEqual(12 * nc.BLOCKS_PER_MONTH, 262_980)

    def test_compact_size_boundaries(self) -> None:
        # Bitcoin / wave2 §4.2 compactSize boundaries worked out by hand:
        self.assertEqual(nc.compact_size_len(0), 1)
        self.assertEqual(nc.compact_size_len(252), 1)
        self.assertEqual(nc.compact_size_len(253), 3)
        self.assertEqual(nc.compact_size_len(65_535), 3)
        self.assertEqual(nc.compact_size_len(65_536), 5)
        self.assertEqual(nc.compact_size_len((1 << 32) - 1), 5)
        self.assertEqual(nc.compact_size_len(1 << 32), 9)
        self.assertEqual(nc.compact_size_len((1 << 64) - 1), 9)
        with self.assertRaises(nc.InputError):
            nc.compact_size_len(-1)
        with self.assertRaises(nc.InputError):
            nc.compact_size_len(1 << 64)

    def test_genesis_g0_and_g2_blocks(self) -> None:
        # wave2 §8 G-0: 0-output empty-tag coinbase -> 11 B BaseTx + 1 B [0x00] witness = 12 B;
        # block = 144 B header + 1 B compactSize(1) + 12 B = 157 B wire & weight.
        cb_g0 = nc.coinbase_wire_and_weight(0, 0)
        self.assertEqual(cb_g0, (12, 12))
        self.assertEqual(nc.block_wire_and_weight([cb_g0]), (157, 157))

        # wave2 §6.1 step 2 & §8 G-2: 79 B miner_tag -> 12 + 79 = 91 B tx; 145 + 91 = 236 B block.
        cb_g2 = nc.coinbase_wire_and_weight(0, 79)
        self.assertEqual(cb_g2, (91, 91))
        self.assertEqual(nc.block_wire_and_weight([cb_g2]), (236, 236))

    def test_section_4_5_vectors_w1_w2_w3_and_max_264_inputs(self) -> None:
        # wave2 §4.5 W-1: 1-output empty-tag coinbase (1+8+1+1+41+1 = 53 B, 53+471 = 524 wt)
        # + 247 1-in/1-Spendable-out SingleSig spends (13+1+40+1+41 + 1+7890 = 7,987 B,
        # 7,987+471 = 8,458 wt), tx_count = 248 (compactSize = 1 B):
        # wire = 144 + 1 + 53 + 247 * 7,987 = 1,972,987 B
        # weight = 144 + 1 + 524 + 247 * 8,458 = 2,089,795 (valid <= 2,097,152)
        cb_1 = nc.coinbase_wire_and_weight(1, 0)
        self.assertEqual(cb_1, (53, 524))
        sp_1_1 = nc.spend_wire_and_weight(1, 1)
        self.assertEqual(sp_1_1, (7_987, 8_458))

        w1_wire, w1_weight = nc.block_wire_and_weight([cb_1] + [sp_1_1] * 247)
        self.assertEqual(w1_wire, 1_972_987)
        self.assertEqual(w1_weight, 2_089_795)
        self.assertLessEqual(w1_weight, nc.W_MAX)

        # wave2 §4.5 W-2: same with 248 spends (tx_count = 249, compactSize = 1 B):
        # wire = 1,972,987 + 7,987 = 1,980,974 B; weight = 2,089,795 + 8,458 = 2,098,253 (> W_MAX)
        w2_wire, w2_weight = nc.block_wire_and_weight([cb_1] + [sp_1_1] * 248)
        self.assertEqual(w2_wire, 1_980_974)
        self.assertEqual(w2_weight, 2_098_253)
        self.assertGreater(w2_weight, nc.W_MAX)

        # wave2 §4.5 W-3: 1,024-output coinbase + 3 one-input spends with 1,024 / 1,024 / 977 outputs
        # (4,049 total outputs):
        # cb_1024: 1+8+1+3 + 41*1024 + 1 = 41,998 B; weight = 41,998 + 471*1024 = 524,302
        # sp_1024: 13+1+40+3 + 41*1024 + 1+7890 = 49,932 B; weight = 49,932 + 471*1024 = 532,236
        # sp_977:  13+1+40+3 + 41*977  + 1+7890 = 48,005 B; weight = 48,005 + 471*977  = 508,172
        # block wire = 144 + 1 + 41,998 + 2*49,932 + 48,005 = 190,012 B
        # block weight = 144 + 1 + 524,302 + 2*532,236 + 508,172 = 2,097,091 (61 spare)
        cb_1024 = nc.coinbase_wire_and_weight(1_024, 0)
        self.assertEqual(cb_1024, (41_998, 524_302))
        sp_1024 = nc.spend_wire_and_weight(1, 1_024)
        self.assertEqual(sp_1024, (49_932, 532_236))
        sp_977 = nc.spend_wire_and_weight(1, 977)
        self.assertEqual(sp_977, (48_005, 508_172))
        w3_wire, w3_weight = nc.block_wire_and_weight([cb_1024, sp_1024, sp_1024, sp_977])
        self.assertEqual(w3_wire, 190_012)
        self.assertEqual(w3_weight, 2_097_091)
        self.assertEqual(nc.W_MAX - w3_weight, 61)
        # 4,050 outputs requires >= 2,097,091 + 512 = 2,097,603 > W_MAX (wave2 §4.5 W-3):
        _, w3_plus_1_weight = nc.block_wire_and_weight(
            [cb_1024, sp_1024, sp_1024, nc.spend_wire_and_weight(1, 978)]
        )
        self.assertEqual(w3_plus_1_weight, 2_097_603)

        # wave2 §4.5 line 183: max 264 SingleSig inputs per block = 2,093,707 B
        # (0-out coinbase 12 B + 1 Spend with 264 inputs & 1 empty 0-byte BurnData 10 B):
        # Spend = (13 + 3 + 264*40 + 1 + 10) + (3 + 264*7890) = 10,587 + 2,082,963 = 2,093,550 B
        # Block = 144 + 1 + 12 + 2,093,550 = 2,093,707 B.
        cb_0 = nc.coinbase_wire_and_weight(0, 0)
        sp_264 = nc.spend_wire_and_weight(264, 0, burn_payload_lengths=(0,))
        self.assertEqual(sp_264, (2_093_550, 2_093_550))
        self.assertEqual(nc.block_wire_and_weight([cb_0, sp_264]), (2_093_707, 2_093_707))


class TestBlockPackingAndRates(unittest.TestCase):
    """Checks Step 1 shapes at 10%, 50%, and 100% fullness against hand arithmetic."""

    def test_one_in_two_out_at_10_50_100_percent(self) -> None:
        # ARCHITECTURE.md §4.3: 1-in/2-Spendable-out Spend is 8,028 B wire, 8,970 weight.
        self.assertEqual(nc.spend_wire_and_weight(1, 2), (8_028, 8_970))

        # 100% (budget = 2,097,152): floor((2,097,152 - 669) / 8,970) = 233 spends
        # wire = 198 + 233 * 8,028 = 1,870,722 B; weight = 669 + 233 * 8,970 = 2,090,679
        # created = 1 + 466 = 467; spent = 233; net_new = 234.
        b100 = nc.pack_one_in_two_out_block(100)
        self.assertEqual(b100.spend_payments, 233)
        self.assertEqual(b100.tx_count, 234)
        self.assertEqual(b100.block_wire_bytes, 1_870_722)
        self.assertEqual(b100.block_weight, 2_090_679)
        self.assertEqual((b100.coins_created, b100.coins_spent, b100.net_new_coins), (467, 233, 234))

        # 50% (budget = 1,048,576): floor((1,048,576 - 669) / 8,970) = 116 spends
        # wire = 198 + 116 * 8,028 = 931,446 B; weight = 669 + 116 * 8,970 = 1,041,189
        b50 = nc.pack_one_in_two_out_block(50)
        self.assertEqual(b50.spend_payments, 116)
        self.assertEqual(b50.block_wire_bytes, 931_446)
        self.assertEqual(b50.block_weight, 1_041_189)
        self.assertEqual((b50.coins_created, b50.coins_spent, b50.net_new_coins), (233, 116, 117))

        # 10% (budget = 209,715): floor((209,715 - 669) / 8,970) = 23 spends
        # wire = 198 + 23 * 8,028 = 184,842 B; weight = 669 + 23 * 8,970 = 669 + 206,310 = 206,979
        b10 = nc.pack_one_in_two_out_block(10)
        self.assertEqual(b10.spend_payments, 23)
        self.assertEqual(b10.block_wire_bytes, 184_842)
        self.assertEqual(b10.block_weight, 206_979)
        self.assertEqual((b10.coins_created, b10.coins_spent, b10.net_new_coins), (47, 23, 24))

        # Day (x720) and Julian year (x262,980) scaling at 100%:
        # 233 * 720 = 167,760 spends/day; 233 * 262,980 = 61,274,340 spends/year
        # 1,870,722 * 720 = 1,346,919,840 B/day; 1,870,722 * 262,980 = 491,962,471,560 B/year
        # 234 * 720 = 168,480 net coins/day; 234 * 262,980 = 61,537,320 net coins/year
        r100 = nc.compute_rate_row(b100)
        self.assertEqual(r100["per_day"]["spend_payments"], 167_760)
        self.assertEqual(r100["per_day"]["block_wire_bytes"], 1_346_919_840)
        self.assertEqual(r100["per_day"]["net_new_coins"], 168_480)
        self.assertEqual(r100["per_year"]["spend_payments"], 61_274_340)
        self.assertEqual(r100["per_year"]["block_wire_bytes"], 491_962_471_560)
        self.assertEqual(r100["per_year"]["net_new_coins"], 61_537_320)

    def test_max_new_coins_w3_and_spend_only_fanout(self) -> None:
        # 100% W-3: Coinbase(1024) + Spends(1024, 1024, 977) -> 4,049 created, 3 spent, 4,046 net
        m100 = nc.pack_max_new_coins_block(100)
        self.assertEqual(m100.coinbase_outputs, 1_024)
        self.assertEqual(m100.spend_outputs_breakdown, (1_024, 1_024, 977))
        self.assertEqual(m100.block_wire_bytes, 190_012)
        self.assertEqual(m100.block_weight, 2_097_091)
        self.assertEqual((m100.coins_created, m100.coins_spent, m100.net_new_coins), (4_049, 3, 4_046))

        # 50% (budget = 1,048,576): Coinbase(1024) [524,302 wt] + 1 Spend:
        # remaining = 1,048,576 - 145 - 524,302 = 524,129;
        # Spend fixed prefix with compactSize>=253 = 13 + 1 + 40 + 3 + 1 + 7,890 = 7,948;
        # outputs = floor((524,129 - 7,948) / 512) = floor(516,181 / 512) = 1,008.
        # wire = 145 + 41,998 + (7,948 + 41 * 1,008) = 91,419 B; weight = 524,447 + 524,044 = 1,048,491.
        m50 = nc.pack_max_new_coins_block(50)
        self.assertEqual(m50.coinbase_outputs, 1_024)
        self.assertEqual(m50.spend_outputs_breakdown, (1_008,))
        self.assertEqual(m50.block_wire_bytes, 91_419)
        self.assertEqual(m50.block_weight, 1_048_491)
        self.assertEqual((m50.coins_created, m50.coins_spent, m50.net_new_coins), (2_032, 1, 2_031))

        # 10% (budget = 209,715): Coinbase only:
        # outputs = floor((209,715 - 145 - 14) / 512) = floor(209,556 / 512) = 409.
        # wire = 145 + 14 + 41 * 409 = 16,928 B; weight = 159 + 512 * 409 = 209,567.
        m10 = nc.pack_max_new_coins_block(10)
        self.assertEqual(m10.coinbase_outputs, 409)
        self.assertEqual(m10.spend_outputs_breakdown, ())
        self.assertEqual(m10.block_wire_bytes, 16_928)
        self.assertEqual(m10.block_weight, 209_567)
        self.assertEqual((m10.coins_created, m10.coins_spent, m10.net_new_coins), (409, 0, 409))

        # Spend-only fan-out (1-out coinbase + 1-in Spends) at 100%:
        # remaining after 1-out coinbase = 2,097,152 - 669 = 2,096,483;
        # 3 full Spends = 3 * 532,236 = 1,596,708 -> rem = 499,775;
        # 4th Spend outputs = floor((499,775 - 7,948) / 512) = 960.
        # Total created = 1 + 3*1024 + 960 = 4,033; spent = 4; net = 4,029;
        # wire = 198 + 3*49,932 + (7,948 + 41*960) = 197,302 B.
        s100 = nc.pack_max_new_coins_block(100, coinbase_fanout=False)
        self.assertEqual(s100.coinbase_outputs, 1)
        self.assertEqual(s100.spend_outputs_breakdown, (1_024, 1_024, 1_024, 960))
        self.assertEqual(s100.block_wire_bytes, 197_302)
        self.assertEqual(s100.block_weight, 2_096_845)
        self.assertEqual((s100.coins_created, s100.coins_spent, s100.net_new_coins), (4_033, 4, 4_029))


class TestNodeStorageAndSyncFormulas(unittest.TestCase):
    """Checks Step 2 & Step 3 formulas against crates/node/src, storage_bench.rs, and hand math."""

    def test_archive_segment_rollover_matches_step_by_step_loop(self) -> None:
        # Test exact segment boundary: limit = 1,000 B, genesis = 157 B (record 177 B -> offset 237),
        # block = 361 B (record 381 B):
        # Seg 0: 237 + 381 = 618 (1st block), 618 + 381 = 999 (2nd block), 3rd rolls to seg 1!
        # Seg 1: 60 + 381 = 441 (3rd), 441 + 381 = 822 (4th), 5th rolls to seg 2!
        for n_blocks in range(0, 15):
            expected = simulate_archive_append_loop(n_blocks, 361, 157, 1_000)
            actual = nc.compute_archive_segments_and_bytes(
                n_blocks, 361, genesis_wire_bytes=157, segment_limit_bytes=1_000
            )
            self.assertEqual(actual, expected, f"mismatch at n_blocks={n_blocks}")

        # Exact boundary hit (offset + record == limit stays in current segment):
        # Seg 0 after genesis: 60 + 177 = 237. If record = 763 (block = 743), 237 + 763 == 1,000 -> 1 seg!
        self.assertEqual(
            nc.compute_archive_segments_and_bytes(
                1, 743, genesis_wire_bytes=157, segment_limit_bytes=1_000
            ),
            (1, 1_000),
        )
        # +1 byte (block = 744, record = 764): 237 + 764 = 1,001 > 1,000 -> rolls to segment 2!
        self.assertEqual(
            nc.compute_archive_segments_and_bytes(
                1, 744, genesis_wire_bytes=157, segment_limit_bytes=1_000
            ),
            (2, 60 * 2 + 177 + 764),
        )

    def test_record_sizes_are_those_of_the_node_source(self) -> None:
        # The node's own constants. If a format version or a size changes here, check which tables
        # and fields changed and update node_costs.py and the README before this test.
        src = THIS_DIR.parents[1] / "crates" / "node" / "src"
        for name, wanted in (
            ("redb_index.rs", {"FORMAT_VERSION": 4, "OUTPOINT_BYTES": 36, "STATE_BYTES": 92, "BLOCK_BYTES": 152}),
            ("archive.rs", {"FORMAT_VERSION": 2, "SEGMENT_HEADER": 60, "RECORD_HEADER": 16, "CHECKSUM": 4}),
        ):
            text = (src / name).read_text(encoding="utf-8")
            found = {k: int(v) for k, v in re.findall(r"^const (\w+): (?:u32|usize) = (\d+);", text, re.M)}
            self.assertEqual({key: found.get(key) for key in wanted}, wanted, name)
        self.assertEqual(
            (nc.REDB_OUTPOINT_BYTES, nc.REDB_STATE_ROW_BYTES, nc.REDB_BLOCK_VALUE_BYTES), (36, 92, 152)
        )
        self.assertEqual((nc.ARCHIVE_SEGMENT_HEADER_BYTES, nc.ARCHIVE_RECORD_OVERHEAD_BYTES), (60, 16 + 4))

    def test_redb_record_widths_match_storage_bench_exact_bytes(self) -> None:
        # Reproduce crates/node/examples/storage_bench.rs (300 blocks + 10-block reorg):
        # - Active chain: genesis (1,000,000 coins) + 301 blocks each spending 233 & creating 466
        #   -> unspent coins = 1,000,000 + 301 * 233 = 1,070,133;
        #   at 36 + 41 = 77 B/coin -> 1,070,133 * 77 = 82,400,241 B (prints "82.4 coins").
        # - Undo value bytes: genesis (1,000,000 * 37 = 37,000,000 B) +
        #   301 * (466 * 37 + 233 * 86) = 37,000,000 + 301 * 37,280 = 48,221,280 B ("48.2 undo").
        # - Blocks table: 1 + 300 + 11 = 312 archived blocks * 136 B = 42,432 B. The benchmark still
        #   counts the 136 B of index format 3.
        # - Total raw data = 82,400,241 + 48,221,280 + 42,432 = 130,663,953 B ("130.7 MB of data").
        bench_coin = 41  # storage_bench.rs: COIN_BYTES
        per_coin = nc.REDB_OUTPOINT_BYTES + bench_coin
        self.assertEqual(per_coin, 77)
        coins_bytes = (1_000_000 + 301 * 233) * per_coin
        self.assertEqual(coins_bytes, 82_400_241)

        undo_per_bench_block = 466 * nc.REDB_UNDO_CREATED_BYTES + 233 * (
            nc.REDB_UNDO_SPENT_FIXED_BYTES + bench_coin
        )
        self.assertEqual(undo_per_bench_block, 37_280)
        undo_bytes = 1_000_000 * nc.REDB_UNDO_CREATED_BYTES + 301 * undo_per_bench_block
        self.assertEqual(undo_bytes, 48_221_280)

        blocks_bytes = 312 * 136
        self.assertEqual(blocks_bytes, 42_432)
        self.assertEqual(coins_bytes + undo_bytes + blocks_bytes, 130_663_953)

    def test_ten_year_full_payment_storage_and_sync_by_hand(self) -> None:
        # Hand-worked 10-year (N = 2,629,800 post-genesis blocks) 100% 1-in/2-out:
        # - Block wire bytes = 1,870,722 -> record = 1,870,742 B.
        #   Seg 0 holds genesis (60 + 177 = 237) + floor((134,217,728 - 237) / 1,870,742) = 71 blocks.
        #   Each fresh segment holds floor((134,217,728 - 60) / 1,870,742) = 71 blocks.
        #   Remaining = 2,629,800 - 71 = 2,629,729 = 71 * 37,038 + 31 -> 37,039 fresh segments.
        #   Total segments = 1 + 37,039 = 37,040.
        #   Archive file bytes = 37,040 * 60 + 177 + 2,629,800 * 1,870,742 = 4,919,679,534,177 B.
        # - Unspent coins = 2,629,800 * 234 = 615,373,200; raw COINS = 615,373,200 * 77 = 47,383,736,400 B.
        # - Undo per block = 467 * 37 + 233 * 86 = 37,317 B;
        #   raw UNDO values = 2,629,800 * 37,317 = 98,136,246,600 B;
        #   raw UNDO keys = 2,629,801 * 12 = 31,557,612 B;
        #   raw UNDO total = 98,167,804,212 B.
        # - A block has 8 + 152 B in BLOCKS, 32 + 8 B in NUMBERS and 8 + 8 B in ACTIVE (redb_index.rs):
        #   2,629,801 * 216 = 568,037,016 B; STATE = 92 B.
        b100 = nc.pack_one_in_two_out_block(100)
        st10 = nc.compute_storage_horizon(
            b100,
            10,
            coin_bytes=41,
            coin_bytes_source="computed",
            genesis_tag_bytes=0,
            redb_compacted_factor=Fraction("1.54"),
            redb_uncompacted_factor=Fraction("2.18"),
            redb_factor_source="computed_from_measured",
        )
        self.assertEqual(st10["block_files"]["segment_files_128mib"], 37_040)
        self.assertEqual(st10["block_files"]["raw_wire_bytes"], 4_919_624_715_757)
        self.assertEqual(st10["block_files"]["archive_file_bytes"], 4_919_679_534_177)
        self.assertEqual(st10["coin_index"]["unspent_coins"], 615_373_200)
        self.assertEqual(st10["coin_index"]["raw_record_bytes"], 47_383_736_400)
        self.assertEqual(st10["undo_data"]["undo_value_bytes_per_block"], 37_317)
        self.assertEqual(st10["undo_data"]["raw_value_bytes"], 98_136_246_600)
        self.assertEqual(st10["undo_data"]["raw_key_bytes"], 31_557_612)
        self.assertEqual(st10["undo_data"]["raw_total_bytes"], 98_167_804_212)
        self.assertEqual(st10["other_index_tables"]["blocks_table_raw_bytes"], 568_037_016)
        self.assertEqual(st10["other_index_tables"]["state_table_raw_bytes"], 92)

        expected_raw_total = 47_383_736_400 + 98_167_804_212 + 568_037_016 + 92
        self.assertEqual(st10["index_redb_total"]["raw_total_bytes"], expected_raw_total)
        # ceil(146,119,577,720 * 154 / 100) = 225,024,149,689 B
        self.assertEqual(st10["index_redb_total"]["redb_compacted_est_bytes"], 225_024_149_689)

        # Step 3 sync check on same 10-year horizon:
        # bits = 8 * 4,919,624,715,757 = 39,356,997,726,056;
        # at 100 Mbit/s (10^8 bit/s) -> 39,356,997,726,056 / 100,000,000 = 4,919,624,715,757 / 12,500,000 s.
        # signatures = 2,629,800 * 233 = 612,743,400; at 6,982/s -> 306,371,700 / 3,491 s.
        sy10 = nc.compute_sync_horizon(
            b100,
            10,
            bandwidths_mbps=(20, 100, 1_000),
            checks_per_sec=Fraction(6_982, 1),
            checks_per_sec_label="6982",
            checks_per_sec_source="measured",
            genesis_tag_bytes=0,
        )
        dl_100 = sy10["downloads"][1]
        self.assertEqual(
            Fraction(dl_100["seconds_exact_num"], dl_100["seconds_exact_den"]),
            Fraction(4_919_624_715_757, 12_500_000),
        )
        sv = sy10["signature_verification"]
        self.assertEqual(sv["total_signatures"], 612_743_400)
        self.assertEqual(
            Fraction(sv["seconds_exact_num"], sv["seconds_exact_den"]),
            Fraction(306_371_700, 3_491),
        )


class TestMonthlyTrafficModel(unittest.TestCase):
    """Checks Step 4 monthly traffic arithmetic and peer/overlap monotonicity."""

    def test_compact_sketch_and_monthly_traffic_hand_arithmetic(self) -> None:
        # 100% 1-in/2-out block (233 spends, 1-out empty-tag coinbase = 53 B):
        # sketch = 24 (msg hdr) + 144 (blk hdr) + 8 (nonce) + (1 + 2 + 53 = 56 prefilled cb)
        #          + (1 + 233 * 6 = 1,399 short wtxids) = 1,631 B.
        b100 = nc.pack_one_in_two_out_block(100)
        self.assertEqual(nc.compact_block_sketch_bytes(b100, 0), 1_631)

        # At 8 peers, outbound_degree = 8, 100% mempool overlap (miss_pct = 0) worked out by hand:
        # M = 21,915 blocks; S = 21,915 * 233 = 5,106,195 spends; spend_wire = 5,106,195 * 8,028 = 40,992,533,460 B.
        # other_peers = 7 -> in_flight_rx = 3, announce_tx = 4.
        # - mempool_inv_rx = 5,106,195 * (1 + 3) * 61 = 1,245,911,580 B
        # - mempool_inv_tx = 5,106,195 * 4 * 61 = 1,245,911,580 B
        # - mempool_getdata_tx = 5,106,195 * 61 = 311,477,895 B
        # - mempool_tx_rx = 5,106,195 * 24 + 40,992,533,460 = 41,115,082,140 B
        # - served = 1x (8 / 8): mempool_getdata_rx = 311,477,895 B, mempool_tx_tx = 41,115,082,140 B
        # - cmpct_rx = 21,915 * 1,631 = 35,743,365 B; cmpct_tx = 35,743,365 B
        # - hdr_rx = 21,915 * 3 * 169 = 11,110,905 B; hdr_tx = 21,915 * 4 * 169 = 14,814,540 B
        # - misses = 0 -> blocktxn/getblocktxn = 0
        # - keepalive rx = tx = 21,915 * 8 * 64 = 11,220,480 B
        # download = 1,245,911,580 + 41,115,082,140 + 311,477,895 + 35,743,365 + 11,110,905 + 11,220,480
        #          = 42,730,546,365 B
        # upload   = 1,245,911,580 + 311,477,895 + 41,115,082,140 + 35,743,365 + 14,814,540 + 11,220,480
        #          = 42,734,250,000 B
        tr8_hit100 = nc.compute_monthly_traffic(
            b100, 8, miner_tag_bytes=0, mempool_overlap_pct=100, outbound_degree=8
        )
        self.assertEqual(tr8_hit100["download_bytes"], 42_730_546_365)
        self.assertEqual(tr8_hit100["upload_bytes"], 42_734_250_000)
        self.assertEqual(tr8_hit100["total_bytes"], 85_464_796_365)

        # Monotonicity across peer count (32 > 8) and mempool miss rate (90% overlap > 98% > 100%):
        tr8_hit98 = nc.compute_monthly_traffic(b100, 8, mempool_overlap_pct=98)
        tr8_hit90 = nc.compute_monthly_traffic(b100, 8, mempool_overlap_pct=90)
        tr32_hit98 = nc.compute_monthly_traffic(b100, 32, mempool_overlap_pct=98)
        self.assertGreater(tr8_hit98["total_bytes"], tr8_hit100["total_bytes"])
        self.assertGreater(tr8_hit90["total_bytes"], tr8_hit98["total_bytes"])
        self.assertGreater(tr32_hit98["upload_bytes"], 3 * tr8_hit98["upload_bytes"])


class TestCliJsonAndUntrustedInputSafety(unittest.TestCase):
    """Checks CLI, --json parity, provenance updates, and untrusted input rejection without tracebacks."""

    def run_cli(self, args: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with patch("sys.stdout", out), patch("sys.stderr", err):
            code = nc.main(args)
        return code, out.getvalue(), err.getvalue()

    def test_default_text_and_json_modes_succeed(self) -> None:
        code_txt, out_txt, err_txt = self.run_cli([])
        self.assertEqual(code_txt, 0)
        self.assertEqual(err_txt, "")
        self.assertIn("1,870,722 B", out_txt)
        self.assertIn("190,012 B", out_txt)
        self.assertIn("[measured]", out_txt)

        # The tables in the README are a copy of this output.
        readme = (THIS_DIR / "README.md").read_text(encoding="utf-8")
        for line in out_txt.splitlines():
            if line.startswith("|"):
                self.assertTrue(line in readme, line)

        code_js, out_js, err_js = self.run_cli(["--json"])
        self.assertEqual(code_js, 0)
        self.assertEqual(err_js, "")
        parsed = json.loads(out_js)
        self.assertEqual(
            parsed["parameters"]["measurements"]["checks_per_sec"]["source"],
            "measured",
        )
        self.assertEqual(len(parsed["rates"]), 6)
        self.assertEqual(len(parsed["storage"]), 18)
        self.assertEqual(len(parsed["initial_sync"]), 18)
        self.assertEqual(len(parsed["monthly_traffic"]), 12)

    def rows(self, out: str, table: int, shape: str) -> list[list[str]]:
        section = out.split("\n## ")[table + 1]
        lines = [line for line in section.splitlines() if line.startswith(f"| {shape}")]
        return [[cell.strip() for cell in line.strip("|").split("|")] for line in lines]

    def test_default_rows_by_hand(self) -> None:
        # Coin value: amount 8 + digest 32 + height 8 + coinbase flag 1 = 49 B (spending.rs).
        _, out, _ = self.run_cli([])
        # Full payment blocks, year 1 (262,980 blocks of 1,870,722 B, 71 per segment file):
        #   files = 3,704 * 60 + 177 + 262,980 * 1,870,742 = 491,967,953,577 B
        #   coins = 61,537,320 * (36 + 49) = 5,230,672,200 B
        #   undo  = 262,980 * (467 * 37 + 233 * 94) + 262,981 * 12 = 10,306,975,152 B
        #   index = coins + undo + 262,981 * 216 + 92 = 15,594,451,340 B
        #   * 1.54 = 24,015,455,064 B and * 2.18 = 33,995,903,922 B, rounded up
        #   total = 515,983,408,641 B or 525,963,857,499 B
        self.assertEqual(
            self.rows(out, 2, "1-in / 2-out")[6],
            ["1-in / 2-out", "100%", "1", "491.97 GB (3,704)", "61,537,320", "5.23 GB (8.06 GB)",
             "10.31 GB (15.87 GB)", "24.02 GB / 34.00 GB", "515.98 GB / 525.96 GB"],
        )
        # 10% full, year 1: 157 + 262,980 * 184,842 = 48,609,749,317 B = 388.88 s at 1,000 Mbit/s;
        # 6,048,540 signatures / 6,982 = 866.3 s.
        self.assertEqual(
            self.rows(out, 3, "1-in / 2-out")[0][3:],
            ["48.61 GB", "5.40 h", "1.08 h", "6.5 min", "6,048,540", "14.4 min"],
        )
        # 100% full, year 10: 39,356,997,726,056 bits; 612,743,400 / 6,982 = 87,760 s.
        self.assertEqual(
            self.rows(out, 3, "1-in / 2-out")[8][3:],
            ["4.92 TB", "22.78 d", "4.56 d", "10.93 h", "612,743,400", "1.02 d"],
        )
        # 8 peers, full payment blocks. To the hand sum for 100% overlap below, 98% adds in each
        # direction, with 2% of 5,106,195 spends = 102,124 and of 40,992,533,460 B = 819,850,670 B:
        #   getblocktxn = 21,915 * 59 + 102,124 * 2 = 1,497,233 B
        #   blocktxn    = 21,915 * 59 + 819,850,670 = 821,143,655 B
        # download = 43,553,187,253 B, upload = 43,556,890,888 B, over 21,915 * 120 s = 265.0 kbit/s
        self.assertEqual(
            self.rows(out, 4, "1-in / 2-out")[4][4:],
            ["43.55 GB", "43.56 GB", "87.11 GB", "87,110,078,141 B", "265.0 kbit/s"],
        )

    def test_cli_values_reach_the_report(self) -> None:
        code, out, err = self.run_cli(
            ["--peers", "8", "16", "--years=2", "--fullness", "25,100", "--bandwidths", "50",
             "--coin-bytes", "60", "--mempool-overlap-pct=90", "--outbound-degree", "4", "--json"]
        )
        self.assertEqual((code, err), (0, ""))
        used = json.loads(out)["parameters"]["assumptions"]
        self.assertEqual(
            [used["peers"], used["years"], used["fullness_pcts"], used["bandwidths_mbps_goodput"],
             used["coin_value_bytes"]["value"], used["mempool_overlap_pct"], used["outbound_degree"]],
            [[8, 16], [2], [25, 100], [50], 60, 90, 4],
        )

    def test_sync_table_names_the_limit_of_the_peers(self) -> None:
        # Ten peers at 2 MiB/s: 10 * 2 * 1,048,576 * 8 = 167,772,160 bit/s.
        _, out, _ = self.run_cli([])
        self.assertIn("give 168 Mbit/s", out.split("## 3.")[1].split("## 4.")[0])

    def test_speed_and_redb_factors_are_used(self) -> None:
        # 100% full, year 10: 612,743,400 signatures / 1,407 = 435,496 s = 5.04 d; / 250 = 28.37 d.
        for rate, days in (("1407", "5.04 d"), ("2.5e2", "28.37 d")):
            _, out, _ = self.run_cli(["--checks-per-sec", rate])
            self.assertEqual(self.rows(out, 3, "1-in / 2-out")[8][-1], days)
        # 100% full, year 1: 15,594,451,340 B * 1.65 = 25.73 GB and * 2.57 = 40.08 GB.
        _, out, _ = self.run_cli(["--redb-compacted-factor", "1.65", "--redb-uncompacted-factor", "2.57"])
        self.assertEqual(self.rows(out, 2, "1-in / 2-out")[6][7], "25.73 GB / 40.08 GB")

    def test_override_flips_provenance_from_measured_to_assumed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "custom.json"
            cfg_path.write_text(
                json.dumps(
                    {
                        "fullness_pcts": [50],
                        "years": [1],
                        "bandwidths_mbps": [100],
                        "peers": [8],
                        "checks_per_sec": "1407",
                        "coin_bytes": 50,
                        "redb_compacted_factor": "1.60",
                        "redb_uncompacted_factor": "2.25",
                    }
                ),
                encoding="utf-8",
            )
            code, out_js, err = self.run_cli(["--config", str(cfg_path), "--json"])
            self.assertEqual(code, 0, err)
            parsed = json.loads(out_js)
            self.assertEqual(
                parsed["parameters"]["measurements"]["checks_per_sec"]["source"],
                "assumed",
            )
            self.assertEqual(
                parsed["parameters"]["measurements"]["redb_space_amplification"]["source"],
                "assumed",
            )
            self.assertEqual(
                parsed["parameters"]["assumptions"]["coin_value_bytes"]["source"],
                "assumed",
            )
            # 1 year (262,980 blocks) at 50% 1-in/2-out (117 net new coins/block) * (36 + 50 = 86 B):
            # 262,980 * 117 * 86 = 2,646,104,760 B
            self.assertEqual(
                parsed["storage"][0]["coin_index"]["raw_record_bytes"],
                2_646_104_760,
            )

    def test_bad_cli_and_untrusted_files_fail_cleanly_without_traceback(self) -> None:
        bad_cli_cases = [
            ["--unknown-flag"],
            ["--fullness", "0"],
            ["--fullness", "101"],
            ["--fullness", "-10"],
            ["--fullness", "10,,50"],
            ["--years", "0"],
            ["--bandwidths", "0"],
            ["--peers", "0"],
            ["--checks-per-sec", "0"],
            ["--checks-per-sec", "-100"],
            ["--checks-per-sec", "1e5000"],
            ["--checks-per-sec", "1e-5000"],
            ["--checks-per-sec", "9" * 100],
            ["--checks-per-sec", "1e\u00b2"],
            ["--years", "\u00b2"],  # superscript two: str.isdigit() accepts it, int() does not
            ["--checks-per-sec", "nan"],
            ["--checks-per-sec", "inf"],
            ["--coinbase-tag-bytes", "101"],
            ["--mempool-overlap-pct", "101"],
            ["--redb-compacted-factor", "2.50", "--redb-uncompacted-factor", "2.00"],
            ["--config"],
            ["--config", "/nonexistent/path/for/node_costs.json"],
        ]
        for argv in bad_cli_cases:
            code, _out, err = self.run_cli(argv)
            self.assertNotEqual(code, 0, f"expected failure for {argv}")
            self.assertTrue(err.startswith("error: "), f"unexpected stderr for {argv}: {err!r}")
            self.assertNotIn("Traceback", err)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            # Directory passed as --config
            code, _, err = self.run_cli(["--config", str(tmp_path)])
            self.assertNotEqual(code, 0)
            self.assertNotIn("Traceback", err)

            # Invalid UTF-8 file
            bad_utf8 = tmp_path / "bad_utf8.json"
            bad_utf8.write_bytes(b"\xff\xfe\x00\x01")
            code, _, err = self.run_cli(["--config", str(bad_utf8)])
            self.assertNotEqual(code, 0)
            self.assertNotIn("Traceback", err)

            # Malformed JSON, non-object JSON, boolean disguised as int, float, unknown key, oversized
            bad_payloads = [
                b"{not json",
                b"[1, 2, 3]",
                b'{"peers": [true]}',
                b'{"coin_bytes": true}',
                b'{"checks_per_sec": 1.5}',
                b'{"checks_per_sec": "1e999999"}',
                b'{"extra_unknown": 1}',
                b'{"years": []}',
                b'{"years": [' + b"9" * 5_000 + b"]}",  # past Python's 4,300-digit limit
                b'{"years": ' + b"[" * 200_000 + b"]" * 200_000 + b"}",
                b'{"years": [1], "years": [10]}',
                b"{" + b" " * (nc.MAX_CONFIG_FILE_BYTES + 10) + b"}",
            ]
            for idx, raw in enumerate(bad_payloads):
                f = tmp_path / f"bad_{idx}.json"
                f.write_bytes(raw)
                code, _, err = self.run_cli(["--config", str(f)])
                self.assertNotEqual(code, 0, f"payload {idx} should fail")
                self.assertTrue(err.startswith("error: "), f"payload {idx} stderr: {err!r}")
                self.assertNotIn("Traceback", err)

            # Duplicate --config rejected
            ok_cfg = tmp_path / "ok.json"
            ok_cfg.write_text("{}", encoding="utf-8")
            code, _, err = self.run_cli(["--config", str(ok_cfg), "--config", str(ok_cfg)])
            self.assertNotEqual(code, 0)
            self.assertNotIn("Traceback", err)


if __name__ == "__main__":
    unittest.main()
