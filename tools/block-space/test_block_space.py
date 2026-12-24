"""Unit tests for tools/block-space/block_space.py.

Every expected value below is derived independently from:
1. Published `[computed]` vectors in `rfcs/specs/wave2-tier1-consensus.md` (§4.4.1, §4.5, §8),
2. Locked layout/length/n_bits definitions in `lean/wire-codec/WireCodec/CodecSpec.lean` (PR #427), or
3. Explicit hand arithmetic stated next to each assertion.
"""

from __future__ import annotations

from fractions import Fraction
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import block_space as bs  # noqa: E402


class TestPrimitivesAndVectors(unittest.TestCase):
    def test_compact_size_canonical_boundaries_and_rejections(self) -> None:
        # Hand arithmetic from CodecSpec.lean `compactSizeBytes` / `compactSizeLength`:
        # < 0xfd (253) -> 1 B; 253..=65535 -> 3 B; 65536..=2^32-1 -> 5 B; 2^32..=2^64-1 -> 9 B.
        cases = [
            (0, b"\x00", 1),
            (252, b"\xfc", 1),
            (253, b"\xfd\xfd\x00", 3),
            (1024, b"\xfd\x00\x04", 3),
            (65535, b"\xfd\xff\xff", 3),
            (65536, b"\xfe\x00\x00\x01\x00", 5),
            ((1 << 32) - 1, b"\xfe\xff\xff\xff\xff", 5),
            (1 << 32, b"\xff\x00\x00\x00\x00\x01\x00\x00\x00", 9),
            ((1 << 64) - 1, b"\xff" + b"\xff" * 8, 9),
        ]
        for value, expected_bytes, expected_len in cases:
            encoded = bs.encode_compact_size(value)
            self.assertEqual(encoded, expected_bytes)
            self.assertEqual(len(encoded), expected_len)
            self.assertEqual(bs.compact_size_len(value), expected_len)
            decoded, next_off = bs.decode_compact_size(encoded, 0)
            self.assertEqual(decoded, value)
            self.assertEqual(next_off, expected_len)

        # Non-shortest forms forbidden by CodecSpec.lean `compactSizeTail`:
        non_canonical = [
            b"\xfd\x00\x00",  # 0 in 3 bytes
            b"\xfd\xfc\x00",  # 252 in 3 bytes
            b"\xfe\xff\xff\x00\x00",  # 65535 in 5 bytes
            b"\xff\xff\xff\xff\xff\x00\x00\x00\x00",  # 2^32 - 1 in 9 bytes
        ]
        for bad in non_canonical:
            with self.assertRaises(bs.CodecError):
                bs.decode_compact_size(bad, 0)

    def test_canonical_nbits_from_codecspec_nbits_stmt(self) -> None:
        # Source: CodecSpec.lean `NBitsStmt` and wave2 §3.3.
        self.assertTrue(bs.is_canonical_nbits(0x0101_0000))
        self.assertEqual(bs.nbits_expand(0x0101_0000), 1)
        self.assertTrue(bs.is_canonical_nbits(0x2010_0000))
        self.assertEqual(bs.nbits_expand(0x2010_0000), 1 << 252)

        # Exact rejected examples listed in CodecSpec.lean `NBitsStmt`:
        rejected = [
            0x2010_0001,
            0x207F_FFFF,
            0x0101_2345,
            0x0100_0001,
            0x2000_0000,
            0x2080_0000,
            0x0010_0000,
            0x2101_0000,
        ]
        for n in rejected:
            self.assertFalse(bs.is_canonical_nbits(n), f"expected {n:#010x} to be rejected")

    def test_section_8_published_genesis_vectors_and_byte_order(self) -> None:
        # Source: published `[computed]` vectors in wave2-tier1-consensus.md §8.
        # G-0: miner_tag = b"", 11 zero bytes in BaseTx::Coinbase + 1 byte [0x00] witness = 12 B tx,
        # 144 B header + 1 B compactSize(1) + 12 B = 157 B block.
        g0_cb = bs.make_coinbase_tx(block_height=0, spendable_count=0, miner_tag=b"")
        self.assertEqual(bs.encode_base_tx(g0_cb.base), b"\x00" * 11)
        self.assertEqual(bs.encode_tx_witness(g0_cb.witness), b"\x00")
        self.assertEqual(
            bs.compute_txid(g0_cb.base).hex(),
            "04c201f85150b3b9c157fb4cc47738bee9c8703cbe1446bb4640344ab0c84d9c",
        )
        self.assertEqual(
            bs.compute_witness_hash(g0_cb.witness).hex(),
            "fc7db002e53e3950727d62e261d9b6ad0eb6c39071b82f43c94b699f29b91b81",
        )
        self.assertEqual(
            bs.compute_wtxid(g0_cb).hex(),
            "4528fd00b40545848e92ca7a9e9ae482239cce618b6d5f878f2865643c7ce0db",
        )
        g0_blk = bs.make_block_with_roots((g0_cb,), timestamp=0, n_bits=0x2010_0000, compute_merkle=True)
        self.assertEqual(bs.block_wire_bytes(g0_blk), 157)
        self.assertEqual(
            bs.compute_block_id(g0_blk.header).hex(),
            "1ce1c3569331b2e18dc02c15bc65163edba6048f3d095e7894cf938d50560ad3",
        )

        # G-1: miner_tag = b"alt"
        g1_cb = bs.make_coinbase_tx(block_height=0, spendable_count=0, miner_tag=b"alt")
        g1_blk = bs.make_block_with_roots((g1_cb,), timestamp=0, n_bits=0x2010_0000, compute_merkle=True)
        self.assertEqual(
            bs.compute_block_id(g1_blk.header).hex(),
            "e897aaa604754099809389f76229a130cdbd810e49a79e90b172481b39abf3b0",
        )

        # G-2: 79 B Mainnet miner_tag template: 157 + 79 = 236 B
        g2_tag = b"PQR-MAINNET-V1:" + bytes(range(0x00, 0x20)) + bytes(range(0xA0, 0xC0))
        self.assertEqual(len(g2_tag), 79)
        g2_cb = bs.make_coinbase_tx(block_height=0, spendable_count=0, miner_tag=g2_tag)
        g2_blk = bs.make_block_with_roots((g2_cb,), timestamp=0, n_bits=0x2010_0000, compute_merkle=True)
        self.assertEqual(bs.block_wire_bytes(g2_blk), 236)
        self.assertEqual(
            bs.compute_txid(g2_cb.base).hex(),
            "886d01e6051c83db1d26a95d126a72d7b315b862aaefb725991aa5bcf83a91c4",
        )
        self.assertEqual(
            bs.compute_wtxid(g2_cb).hex(),
            "e1a09d5adc9f3b8623b137550a583e19edc6b28a0fc949abd4549d12e74c0dd6",
        )
        self.assertEqual(
            g2_blk.header.tx_merkle_root.hex(),
            "0eafd6a945c3ca107586df861ffd3423d6963e27a39af26cd70f00c3409e7449",
        )
        self.assertEqual(
            g2_blk.header.witness_commitment_root.hex(),
            "1ecbd7b226f61316060f9cf2748f441ee76fc325970fba3c763743e366b9bf64",
        )
        self.assertEqual(
            bs.compute_block_id(g2_blk.header).hex(),
            "93db1391ff63342dc7c33da01df3e90c1eef2e74300713542fa6b9cd075f0200",
        )

        # §8 byte-order sensitivity check:
        be_tag = b"PQR-MAINNET-V1:" + bytes(range(0x00, 0x20)) + (b"\x00" * 32)
        le_tag = b"PQR-MAINNET-V1:" + bytes(reversed(range(0x00, 0x20))) + (b"\x00" * 32)
        be_blk = bs.make_block_with_roots(
            (bs.make_coinbase_tx(0, 0, be_tag),), timestamp=0, n_bits=0x2010_0000, compute_merkle=True
        )
        le_blk = bs.make_block_with_roots(
            (bs.make_coinbase_tx(0, 0, le_tag),), timestamp=0, n_bits=0x2010_0000, compute_merkle=True
        )
        self.assertTrue(bs.compute_block_id(be_blk.header).hex().startswith("7c3c2c6b"))
        self.assertTrue(bs.compute_block_id(le_blk.header).hex().startswith("45689bad"))

    def test_sighash_preimage_228b_lean_vs_227b_wave2_v54(self) -> None:
        # Source: wave2-tier1-consensus.md §4.4.1 Vector `S-1` (227 B) vs PR #427 CodecSpec.lean (228 B).
        # Hand sum of field widths:
        # 1 (tag 0x20) + 32 (genesis_id) + 4 (tx_version) + 8 (min_spend_height)
        # + 5 * 32 (sub-digests) + 8 (total_input_atoms) + 8 (fee_atoms) + 4 (input_index)
        # + 1 (scheme_id) + 1 (spend_branch_tag) = 227 B; + 1 (witness_form = 0x00) = 228 B.
        sc = bs.compute_source_differences()
        self.assertEqual(sc["sighash_preimage_bytes_wave2_v54_main"], 227)
        self.assertEqual(sc["sighash_preimage_bytes_lean_pr427"], 228)
        self.assertEqual(
            sc["s1_message_wave2_v54_227b_hex"],
            "381e9c52663f7459979e2ebf52f0690cdc267375a5b364bd2e8a61e67015e02f",
        )
        self.assertNotEqual(sc["s1_message_lean_228b_hex"], sc["s1_message_wave2_v54_227b_hex"])
        # Published 228 B value: rfcs/specs/wave2-tier1-consensus.md §4.4.1 on PR #427.
        self.assertEqual(
            sc["s1_message_lean_228b_hex"],
            "359b5ea82230ca8e58be341f4ef1255059bf0ba8c139824c90cb27c2bb549ae0",
        )

    def test_wire_codec_rejections(self) -> None:
        # Spend with 0 inputs: tag 0x01 + version(1) + min_spend_height(0) + cs(0) + cs(1) + BurnData(0B)
        bad_0_in = b"\x01" + (1).to_bytes(4, "little") + (0).to_bytes(8, "little") + b"\x00\x01" + b"\x01" + (0).to_bytes(8, "little") + b"\x00"
        with self.assertRaises(bs.CodecError):
            bs.decode_base_tx(bad_0_in, 0)

        # Spend with 0 outputs: tag 0x01 + version(1) + min_spend_height(0) + cs(1) + TxIn(40B) + cs(0)
        bad_0_out = b"\x01" + (1).to_bytes(4, "little") + (0).to_bytes(8, "little") + b"\x01" + (b"\x00" * 40) + b"\x00"
        with self.assertRaises(bs.CodecError):
            bs.decode_base_tx(bad_0_out, 0)

        # Coinbase with BurnData output must fail `coinbaseOutputsOk`
        with self.assertRaises(bs.CodecError):
            bs.CoinbaseTx(0, b"", (bs.BurnDataOut(0, b""),)).validate()
        with self.assertRaises(bs.CodecError):
            bs.CoinbaseTx(1, b"", (bs.BurnDataOut(0, b""),)).validate()

        # Height-0 Coinbase with Spendable output must fail `coinbaseOutputsOk`
        with self.assertRaises(bs.CodecError):
            bs.CoinbaseTx(0, b"", (bs.SpendableOut(1, b"\x00" * 32),)).validate()

        # Zero-value Spendable output forbidden (§4.1 / CodecSpec.lean `Amount`)
        with self.assertRaises(bs.CodecError):
            bs.SpendableOut(0, b"\x00" * 32).validate()

        # Trailing bytes on Block forbidden (`Codec.decodeAll`)
        min_blk = bs.make_block_with_roots((bs.make_coinbase_tx(0, 0, b""),))
        with self.assertRaises(bs.CodecError):
            bs.decode_block_all(bs.encode_block(min_blk) + b"\x00")


class TestBlockSpaceQuestions(unittest.TestCase):
    def test_question_1_hand_derived_minimums(self) -> None:
        q1 = bs.solve_question_1()
        # Hand arithmetic:
        # Smallest Coinbase: 1 (tag 0x00) + 8 (height) + 1 (tag len 0) + 1 (outputs len 0) + 1 (witness len 0) = 12 B, 12 weight.
        self.assertEqual(q1["smallest_coinbase_tx"]["bytes"], 12)
        self.assertEqual(q1["smallest_coinbase_tx"]["weight"], 12)
        # 1-Spendable Coinbase: 12 + 41 = 53 B; weight = 53 + 471 = 524.
        self.assertEqual(q1["smallest_coinbase_with_output_tx"]["bytes"], 53)
        self.assertEqual(q1["smallest_coinbase_with_output_tx"]["weight"], 524)
        # Smallest Spend:
        # BaseTx = 1 (tag 0x01) + 4 (version) + 8 (min_spend_height) + 1 (cs(1)) + 40 (TxIn) + 1 (cs(1)) + 10 (BurnData 0 B) = 65 B.
        # TxWitness = 1 (cs(1)) + 7890 (1 + 1 + 32 + 7856) = 7891 B.
        # Total = 65 + 7891 = 7,956 B and 7,956 weight (0 Spendable outputs, 0 extra_sig_weight).
        self.assertEqual(q1["smallest_spend_tx"]["bytes"], 7956)
        self.assertEqual(q1["smallest_spend_tx"]["weight"], 7956)
        # Smallest Spend with Spendable output: 7956 - 10 + 41 = 7,987 B; weight = 7987 + 471 = 8,458 (ARCHITECTURE.md §4.3).
        self.assertEqual(q1["smallest_spend_with_spendable_output_tx"]["bytes"], 7987)
        self.assertEqual(q1["smallest_spend_with_spendable_output_tx"]["weight"], 8458)
        # Smallest Block: 144 (header) + 1 (cs(1)) + 12 (Coinbase) = 157 B, 157 weight (corroborated by wave2 §4.5 `2,097,152 - 157`).
        self.assertEqual(q1["smallest_block"]["bytes"], 157)
        self.assertEqual(q1["smallest_block"]["weight"], 157)

        self.assertFalse(q1["can_spend_have_no_inputs"]["answer"])
        self.assertFalse(q1["can_spend_have_no_outputs"]["answer"])
        lt = q1["can_valid_tx_weigh_less_than_one_signed_input"]
        self.assertTrue(lt["answer_any_transaction"])
        self.assertFalse(lt["answer_spend_transaction"])
        # 40 (TxIn) + 7890 (InputWitness) = 7930
        self.assertEqual(lt["one_signed_input_weight"], 7930)
        self.assertEqual(lt["input_witness_only_bytes_and_weight"], 7890)

    def test_question_2_hand_derived_maxima(self) -> None:
        q2 = bs.solve_question_2()
        # 2a. Max transactions in one consensus-valid block:
        # Header (144) + cs(tx_count >= 253 -> 3) + 0-out Coinbase (12) = 159.
        # Floor((2,097,152 - 159) / 7,956) = Floor(2,096,993 / 7,956) = 263 Spends -> 1 + 263 = 264 txs.
        # Exact bytes & weight = 159 + 263 * 7,956 = 159 + 2,092,428 = 2,092,587 (spare 4,565).
        self.assertEqual(q2["max_transactions"]["count"], 264)
        self.assertEqual(q2["max_transactions"]["bytes"], 2_092_587)
        self.assertEqual(q2["max_transactions"]["weight"], 2_092_587)
        self.assertGreater(159 + 264 * 7956, 2_097_152)

        # 2b. Max inputs in one block (wave2 §4.5 states 264 inputs, 2,093,707 B):
        # Header (144) + cs(2) (1) + 0-out Coinbase (12) + Spend(13 + 3 + 264*40 + 1 + 10 + 3 + 264*7890)
        # = 157 + 30 + 264 * 7,930 = 187 + 2,093,520 = 2,093,707.
        self.assertEqual(q2["max_inputs"]["count"], 264)
        self.assertEqual(q2["max_inputs"]["bytes"], 2_093_707)
        self.assertEqual(q2["max_inputs"]["weight"], 2_093_707)
        self.assertGreater(265 * 7930, 2_097_152)

        # 2c. Max outputs (any TxOut kind) in one block:
        # 1 Spend with 1 input and 1,024 empty BurnData outputs weighs:
        # 13 + 1 + 40 + 3 + 1024*10 + 1 + 7890 = 18,188 B & weight.
        # Floor((2,097,152 - 145 - 12) / 18,188) = Floor(2,096,995 / 18,188) = 115 Spends -> 115 * 1,024 = 117,760 BurnData outputs.
        # Weight used by header(144) + cs(116)(1) + 115 Spends(2,091,620) = 2,091,765, leaving 5,387 weight for Coinbase.
        # Floor((5,387 - 12) / 512) = Floor(5,375 / 512) = 10 Spendable outputs in Coinbase (12 + 5,120 = 5,132 weight, 422 B).
        # Total outputs = 117,760 + 10 = 117,770; wire bytes = 145 + 422 + 2,091,620 = 2,092,187;
        # weight = 145 + 5,132 + 2,091,620 = 2,096,897 (spare 255 < 512).
        self.assertEqual(q2["max_outputs_any_kind"]["count"], 117_770)
        self.assertEqual(q2["max_outputs_any_kind"]["coinbase_spendable_outputs"], 10)
        self.assertEqual(q2["max_outputs_any_kind"]["spend_burn_outputs"], 117_760)
        self.assertEqual(q2["max_outputs_any_kind"]["bytes"], 2_092_187)
        self.assertEqual(q2["max_outputs_any_kind"]["weight"], 2_096_897)

        # 2d. Max new coins (Spendable outputs) in one block (wave2 §4.5 Vector W-3):
        # 1,024 + 1,024 + 1,024 + 977 = 4,049 outputs; 190,012 B; 2,097,091 weight (61 spare).
        self.assertEqual(q2["max_new_coins_spendable_outputs"]["count"], 4049)
        self.assertEqual(q2["max_new_coins_spendable_outputs"]["loose_structure_free_bound"], 4095)
        self.assertEqual(q2["max_new_coins_spendable_outputs"]["bytes"], 190_012)
        self.assertEqual(q2["max_new_coins_spendable_outputs"]["weight"], 2_097_091)
        self.assertEqual(q2["max_new_coins_spendable_outputs"]["min_weight_for_one_more"], 2_097_603)

    def test_question_3_hand_derived_burndata_limits(self) -> None:
        q3 = bs.solve_question_3()
        # 3a. Unrestricted BurnData per Spend (<= 1,024 per Spend, 0 in Coinbase):
        # With k = 20 Spends, slot cap is 20 * 1,024 * 80 = 1,638,400 B.
        # With k = 21 Spends (tx_count = 22, cs = 1), all 21 output counts >= 253 (cs = 3 each):
        # Fixed non-output cost = 144 + 1 + 12 + 21 * (7,945 + 3) = 157 + 166,908 = 167,065 B.
        # Remaining budget for BurnData outputs = 2,097,152 - 167,065 = 1,930,087 B.
        # Each full 80 B BurnData output takes 90 B: divmod(1,930,087, 90) = (21,445, 37).
        # 37 B left holds 1 more BurnData output with 37 - 10 = 27 B payload (total 21,446 outputs <= 21 * 1,024 = 21,504).
        # Total payload = 21,445 * 80 + 27 = 1,715,627 B; block bytes = weight = 2,097,152.
        # TxWitness bytes = 1 (Coinbase) + 21 * 7,891 = 165,712 B -> non-witness bytes = 2,097,152 - 165,712 = 1,931,440 B.
        un = q3["unrestricted"]
        self.assertEqual(un["payload_bytes"], 1_715_627)
        self.assertEqual(un["burn_output_count"], 21_446)
        self.assertEqual(un["bytes"], 2_097_152)
        self.assertEqual(un["weight"], 2_097_152)
        self.assertEqual(un["witness_bytes"], 165_712)
        self.assertEqual(un["non_witness_bytes"], 1_931_440)
        self.assertEqual(
            Fraction(
                un["payload_share_of_non_witness"]["numerator"],
                un["payload_share_of_non_witness"]["denominator"],
            ),
            Fraction(1_715_627, 1_931_440),
        )

        # 3b. At most 1 BurnData output per transaction (0 in Coinbase, <= 1 per Spend):
        # Each full 80 B-payload 1-in Spend weighs 7,956 + 80 = 8,036 B.
        # For k = 260 (tx_count = 261, cs = 3): 144 + 3 + 12 + 260 * 8,036 = 159 + 2,089,360 = 2,089,519 <= 2,097,152;
        # payload = 260 * 80 = 20,800 B.
        # For k = 261: 2,097,152 - (159 + 261 * 7,956) = 20,477 < 20,800.
        # TxWitness bytes = 1 + 260 * 7,891 = 2,051,661 B -> non-witness bytes = 2,089,519 - 2,051,661 = 37,858 B.
        # Share = 20,800 / 37,858 = 10,400 / 18,929.
        one = q3["at_most_one_burn_per_tx"]
        self.assertEqual(one["payload_bytes"], 20_800)
        self.assertEqual(one["spend_tx_count"], 260)
        self.assertEqual(one["bytes"], 2_089_519)
        self.assertEqual(one["weight"], 2_089_519)
        self.assertEqual(one["witness_bytes"], 2_051_661)
        self.assertEqual(one["non_witness_bytes"], 37_858)
        self.assertEqual(
            Fraction(
                one["payload_share_of_non_witness"]["numerator"],
                one["payload_share_of_non_witness"]["denominator"],
            ),
            Fraction(10_400, 18_929),
        )

    def test_question_4_hand_derived_ordinary_payments(self) -> None:
        q4 = bs.solve_question_4()
        # Hand arithmetic (corroborated by ARCHITECTURE.md §4.3):
        # 1-in/2-Spendable-out Spend:
        # BaseTx = 13 + 1 + 40 + 1 + 2*41 = 137 B; TxWitness = 1 + 7890 = 7891 B -> 8,028 B;
        # Weight = 8,028 + 2 * 471 = 8,970.
        # Floor((2,097,152 - 144 - 1 - 524) / 8,970) = Floor(2,096,483 / 8,970) = 233 payments.
        # With 1-out empty-tag Coinbase (53 B, 524 weight):
        # Block bytes = 144 + 1 + 53 + 233 * 8,028 = 198 + 1,870,524 = 1,870,722 B.
        # Block weight = 144 + 1 + 524 + 233 * 8,970 = 669 + 2,089,010 = 2,090,679.
        # TxWitness bytes = 1 + 233 * 7,891 = 1,838,604 B; gcd(1838604, 1870722) = 606 -> 3,034 / 3,087.
        self.assertEqual(q4["payment_tx_bytes"], 8028)
        self.assertEqual(q4["payment_tx_weight"], 8970)
        self.assertEqual(q4["payments_fit"], 233)
        p1 = q4["with_1out_empty_tag_coinbase"]
        self.assertEqual(p1["bytes"], 1_870_722)
        self.assertEqual(p1["weight"], 2_090_679)
        self.assertEqual(p1["tx_witness_bytes"], 1_838_604)
        self.assertEqual(
            Fraction(
                p1["witness_share_tx_witness"]["numerator"],
                p1["witness_share_tx_witness"]["denominator"],
            ),
            Fraction(3034, 3087),
        )

    def test_question_5_hand_derived_spend_vs_create_weight(self) -> None:
        q5 = bs.solve_question_5()
        # Spending 1 coin: 40 (TxIn) + 7,890 (InputWitness) + 0 = 7,930 B and 7,930 weight.
        # Creating 1 coin: 41 (SpendableOut) + 471 (S_OUT_WEIGHT) = 512 weight (41 B).
        # Difference: 7,930 - 512 = 7,418 weight; 7,930 - 41 = 7,889 B.
        # Ratio: 7,930 / 512 = 3,965 / 256 = 15.48828125.
        self.assertEqual(q5["spending_one_coin"]["marginal_weight"], 7930)
        self.assertEqual(q5["creating_one_coin"]["marginal_weight"], 512)
        cmp_c = q5["comparison"]
        self.assertEqual(cmp_c["weight_difference"], 7418)
        self.assertEqual(cmp_c["bytes_difference"], 7889)
        self.assertEqual(
            Fraction(cmp_c["weight_ratio"]["numerator"], cmp_c["weight_ratio"]["denominator"]),
            Fraction(3965, 256),
        )
        self.assertEqual(cmp_c["weight_ratio"]["decimal"], "15.48828125")
        self.assertEqual(
            Fraction(cmp_c["wire_bytes_ratio"]["numerator"], cmp_c["wire_bytes_ratio"]["denominator"]),
            Fraction(7930, 41),
        )

    def test_question_6_section_4_5_concrete_blocks(self) -> None:
        # Source: published `[computed]` table in wave2-tier1-consensus.md §4.5.
        rows = {r["vector"]: r for r in bs.solve_question_6()}
        self.assertEqual(rows["W-1"]["bytes"], 1_972_987)
        self.assertEqual(rows["W-1"]["weight"], 2_089_795)
        self.assertTrue(rows["W-1"]["valid"])
        self.assertTrue(rows["W-1"]["matches_spec"])

        self.assertEqual(rows["W-2"]["bytes"], 1_980_974)
        self.assertEqual(rows["W-2"]["weight"], 2_098_253)
        self.assertFalse(rows["W-2"]["valid"])
        self.assertTrue(rows["W-2"]["matches_spec"])

        self.assertEqual(rows["W-3"]["bytes"], 190_012)
        self.assertEqual(rows["W-3"]["weight"], 2_097_091)
        self.assertEqual(rows["W-3"]["spare_or_excess_weight"], 61)
        self.assertTrue(rows["W-3"]["valid"])
        self.assertTrue(rows["W-3"]["matches_spec"])

        self.assertEqual(rows["W-3+1 (4,050 outputs)"]["weight"], 2_097_603)
        self.assertFalse(rows["W-3+1 (4,050 outputs)"]["valid"])


class TestUntrustedCliInputs(unittest.TestCase):
    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            try:
                rc = bs.main(argv)
            except SystemExit as exc:
                rc = int(exc.code) if isinstance(exc.code, int) else 1
        return rc, out.getvalue(), err.getvalue()

    def test_cli_default_and_json_modes(self) -> None:
        rc, out, err = self._run_cli([])
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertIn("1,715,627", out)

        rc_j, out_j, err_j = self._run_cli(["--json"])
        self.assertEqual(rc_j, 0)
        self.assertEqual(err_j, "")
        parsed = json.loads(out_j)
        self.assertEqual(parsed["question_2"]["max_outputs_any_kind"]["count"], 117_770)

    def test_untrusted_files_reject_cleanly_without_traceback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # Valid hex block file (G-0 = 157 B)
            g0 = bs.make_block_with_roots((bs.make_coinbase_tx(0, 0, b""),), compute_merkle=True)
            good_hex = tmp_path / "good.hex"
            good_hex.write_text(bs.encode_block(g0).hex() + "\n", encoding="utf-8")
            rc, out, err = self._run_cli(["--check-block-hex", str(good_hex)])
            self.assertEqual(rc, 0)
            self.assertEqual(err, "")
            self.assertEqual(json.loads(out)["wire_bytes"], 157)

            # Valid JSON spec file reproducing W-1 (1-out coinbase + 247 1-in/1-out spends)
            good_json = tmp_path / "w1.json"
            good_json.write_text(
                json.dumps(
                    {
                        "coinbase_outputs": 1,
                        "coinbase_tag_bytes": 0,
                        "spends": [{"inputs": 1, "spendable_outputs": 1}] * 247,
                    }
                ),
                encoding="utf-8",
            )
            rc, out, err = self._run_cli(["--check-json", str(good_json)])
            self.assertEqual(rc, 0)
            res_w1 = json.loads(out)
            self.assertEqual(res_w1["wire_bytes"], 1_972_987)
            self.assertEqual(res_w1["block_weight"], 2_089_795)

            # Malformed / hostile inputs must exit non-zero and never emit a traceback
            bad_cases: list[list[str]] = [
                ["--unknown-flag"],
                ["--check-block-hex", str(tmp_path / "missing.hex")],
                ["--check-block-hex", str(tmp_path)],  # directory, not file
            ]

            invalid_files = {
                "empty.hex": ("--check-block-hex", b"   \n"),
                "bad_utf8.hex": ("--check-block-hex", b"\xff\xfe\x00"),
                "not_hex.hex": ("--check-block-hex", b"zzzz"),
                "truncated.hex": ("--check-block-hex", b"00" * 20),
                "dup_key.json": ("--check-json", b'{"coinbase_outputs": 1, "coinbase_outputs": 2}'),
                "float_val.json": ("--check-json", b'{"coinbase_outputs": 1.5}'),
                "bool_val.json": ("--check-json", b'{"coinbase_outputs": true}'),
                "unknown_key.json": ("--check-json", b'{"extra": 1}'),
                "bad_syntax.json": ("--check-json", b"{not json"),
            }
            for fname, (flag, content) in invalid_files.items():
                fpath = tmp_path / fname
                fpath.write_bytes(content)
                bad_cases.append([flag, str(fpath)])

            for argv in bad_cases:
                rc, _out, err = self._run_cli(argv)
                self.assertNotEqual(rc, 0, f"expected non-zero exit for {argv}")
                self.assertTrue(err.startswith("error:"), f"expected 'error:' prefix for {argv}, got {err!r}")
                self.assertNotIn("Traceback", err)


class TestUntrustedVerdicts(unittest.TestCase):
    def _json(self, tmp: str, name: str, data: dict) -> str:
        path = Path(tmp) / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    def test_counts_out_of_range_are_refused(self) -> None:
        # wave2 4.1-4.2: inputs 1..=1024, outputs at most 1024, payload 0..=80.
        bad = [
            {"inputs": 0, "spendable_outputs": 1},
            {"inputs": 1025, "spendable_outputs": 1},
            {"inputs": 1, "spendable_outputs": -5, "burn_payloads": [0]},
            {"inputs": 1, "spendable_outputs": -1, "burn_payloads": [0, 0]},
            {"inputs": 1, "spendable_outputs": 1025},
            {"inputs": 1, "burn_payloads": [-3]},
            {"inputs": 1, "burn_payloads": [81]},
            {"inputs": 1},
            {"inputs": 1000000000000},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for i, spend in enumerate(bad):
                path = self._json(tmp, f"{i}.json", {"spends": [spend]})
                with self.subTest(spend=spend), self.assertRaises(bs.CodecError):
                    bs.check_untrusted_json_spec_file(path)
            # 266 one-input spends: more signed inputs than any block can hold (264).
            many = self._json(
                tmp, "many.json", {"spends": [{"inputs": 1, "spendable_outputs": 1}] * 266}
            )
            with self.assertRaises(bs.CodecError):
                bs.check_untrusted_json_spec_file(many)

    def test_json_verdicts_for_w1_and_w2(self) -> None:
        # wave2 4.5: W-1 (1-output coinbase + 247 one-in/one-out spends) weighs
        # 2,089,795 and is valid; W-2 (one more spend) weighs 2,098,253 and is not.
        with tempfile.TemporaryDirectory() as tmp:
            for n, weight, ok in ((247, 2_089_795, True), (248, 2_098_253, False)):
                path = self._json(
                    tmp,
                    f"w{n}.json",
                    {
                        "coinbase_outputs": 1,
                        "spends": [{"inputs": 1, "spendable_outputs": 1}] * n,
                    },
                )
                got = bs.check_untrusted_json_spec_file(path)
                self.assertEqual(got["block_weight"], weight)
                self.assertIs(got["within_weight_limit"], ok)

    def test_hex_verdicts_and_coinbase_first_rule(self) -> None:
        # wave2 4.2: txs[0] is a Coinbase and every later transaction is a Spend.
        cb = bs.make_coinbase_tx(1, 1, b"")
        sp = bs.make_spend_tx(input_count=1, spendable_outputs=1, tx_seed=1)
        cases = [
            ((cb, sp), True),
            ((sp,), False),
            ((sp, cb), False),
            ((cb, cb), False),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for i, (txs, ok) in enumerate(cases):
                # Built without make_block_with_roots, which itself refuses bad framing.
                hdr = bs.make_block_with_roots((cb,)).header
                blk = bs.Block(header=hdr, txs=txs)
                path = Path(tmp) / f"{i}.hex"
                path.write_text(bs.encode_block(blk).hex(), encoding="utf-8")
                got = bs.check_untrusted_block_hex_file(str(path))
                with self.subTest(case=i):
                    self.assertIs(got["consensus_framing_ok"], ok)
                    self.assertIs(got["within_weight_limit"], True)
            w2 = bs.build_section_4_5_examples()["W-2"]
            path = Path(tmp) / "w2.hex"
            path.write_text(bs.encode_block(w2).hex(), encoding="utf-8")
            got = bs.check_untrusted_block_hex_file(str(path))
            self.assertEqual(got["block_weight"], 2_098_253)
            self.assertIs(got["within_weight_limit"], False)


if __name__ == "__main__":
    unittest.main()
