"""Unit tests for tools/codec-check/codec_check.py (#87).

Every expected value cites its independent source:
- `vectors/codec_vectors.json` (exported from `lean/wire-codec/WireCodec/CodecSpec.lean`)
- `rfcs/specs/wave2-tier1-consensus.md` (`v5.7`, sections 2, 3, 4, and 8)
- `crates/crypto-diff/tests/fixtures/blake3_official.rs` (official BLAKE3 designers' `test_vectors.json`, tag `1.8.9`)
- Hand arithmetic and Python stdlib `hashlib.sha3_256`
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import codec_check as cc  # noqa: E402


class TestBlake3OfficialVectors(unittest.TestCase):
    """Verify clean-room `blake3_hash32` against all 35 official BLAKE3 designer vectors."""

    def test_official_blake3_fixture(self) -> None:
        fixture_path = (
            REPO_ROOT / "crates" / "crypto-diff" / "tests" / "fixtures" / "blake3_official.rs"
        )
        text = fixture_path.read_text(encoding="utf-8")
        # Source: BLAKE3-team/BLAKE3 tag 1.8.9 `test_vectors.json` via `blake3_official.rs`.
        pairs = re.findall(r"\(\s*(\d+)\s*,\s*\"([0-9a-f]{64})\"\s*,?\s*\)", text)
        self.assertEqual(len(pairs), 35)
        for len_str, expected_hex in pairs:
            input_len = int(len_str)
            # Spec of official BLAKE3 test input: repeating 0, 1, ..., 250.
            msg = bytes(i % 251 for i in range(input_len))
            got_hex = cc.blake3_hash32(msg).hex()
            self.assertEqual(
                got_hex,
                expected_hex,
                f"BLAKE3 mismatch for official vector input_len={input_len}",
            )

    def test_pow_hash_matches_hand_composed_blake3_and_sha3_256(self) -> None:
        # Source: wave2-tier1-consensus.md §2.2 (v5.7):
        # pow_hash(header) = SHA3-256(0x07 || BLAKE3(header_144B) || header[0..32] || context)
        # context = SHA3-256(0x08 || header[32..144])
        # The two roots are those of G-0 in `vectors/codec_vectors.json`.
        g0_tx_root = bytes.fromhex(
            "5854c79a558c3516893988f6c6a68c445184a09bdf8645b7860bb416196a4400"
        )
        g0_wit_root = bytes.fromhex(
            "0a74c2057bb362d0d88055eb596d9d6fd5741b8c962a5ecf87ce1f0eea3e609c"
        )
        nonce = bytes(range(32))  # not zero, so that a missing or misplaced nonce shows
        hdr = cc.BlockHeader(
            nonce=nonce,
            prev_hash=b"\x00" * 32,
            tx_merkle_root=g0_tx_root,
            witness_commitment_root=g0_wit_root,
            timestamp=0,
            n_bits=0x2010_0000,
            version=1,
        )
        hdr_bytes = (
            nonce
            + b"\x00" * 32
            + g0_tx_root
            + g0_wit_root
            + (0).to_bytes(8, "little")
            + (0x2010_0000).to_bytes(4, "little")
            + (1).to_bytes(4, "little")
        )
        self.assertEqual(len(hdr_bytes), 144)
        context = hashlib.sha3_256(b"\x08" + hdr_bytes[32:]).digest()
        outer = b"\x07" + cc.blake3_hash32(hdr_bytes) + nonce + context
        self.assertEqual(len(outer), 97)
        self.assertEqual(cc.compute_pow_hash(hdr), hashlib.sha3_256(outer).digest())


class TestVectorSuiteAndSpecComputedValues(unittest.TestCase):
    """Run full verification over `vectors/codec_vectors.json` and §§4 & 8 `[computed]` values."""

    def test_all_codec_vectors_and_spec_computed_values_pass(self) -> None:
        vectors_path = REPO_ROOT / "vectors" / "codec_vectors.json"
        data = cc.load_strict_json(vectors_path)
        vec_lines, vec_failures = cc.verify_codec_vectors_dict(data)
        self.assertEqual(vec_failures, [])
        # Expected row count from vectors/codec_vectors.json by section:
        # 12 compact_size + 26 valid + 70 boundary + 58 byte_sweep + 6 blocks
        # + 6 roots + 2 signed + 2 locks + 2 pow + 123 hashes = 307 rows.
        self.assertEqual(len(vec_lines), 307)

        spec_lines, spec_failures = cc.verify_spec_computed_values()
        self.assertEqual(spec_failures, [])
        # 28 `[computed]` values across §§4.4.1, 4.5, and 8.
        self.assertEqual(len(spec_lines), 28)

    def test_cli_prints_one_line_per_value_and_exits_zero(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            rc = cc.run_cli([])
        self.assertEqual(rc, 0)
        self.assertEqual(stderr.getvalue(), "")
        out_lines = stdout.getvalue().strip().splitlines()
        # 307 vector lines + 28 spec lines + 1 SUMMARY line = 336 lines.
        self.assertEqual(len(out_lines), 336)
        self.assertTrue(all(line.startswith("[PASS] ") for line in out_lines[:-1]))
        self.assertEqual(out_lines[-1], "SUMMARY: all 335 checks passed")

    def test_cli_fails_with_exit_1_on_any_vector_difference(self) -> None:
        vectors_path = REPO_ROOT / "vectors" / "codec_vectors.json"
        raw_obj = json.loads(vectors_path.read_text(encoding="utf-8"))
        # Flip the last hex nibble of G-0 block_id (from ...0ad3 to ...0ad4).
        orig_id = raw_obj["blocks"][0]["block_id"]
        self.assertTrue(orig_id.endswith("d3"))
        raw_obj["blocks"][0]["block_id"] = orig_id[:-2] + "d4"

        with tempfile.TemporaryDirectory() as tmp:
            bad_path = Path(tmp) / "bad_vectors.json"
            bad_path.write_text(json.dumps(raw_obj), encoding="utf-8")
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = cc.run_cli(["--vectors", str(bad_path)])
        self.assertEqual(rc, 1)
        self.assertIn("[FAIL] vectors.blocks[0] G-0", stdout.getvalue())
        self.assertIn("FAILED: 1 of 335 checks differed", stderr.getvalue())

    def test_each_expected_field_is_compared(self) -> None:
        # One row per section is enough: spoil one published value at a time and
        # require that section to fail.
        full = json.loads(
            (REPO_ROOT / "vectors" / "codec_vectors.json").read_text(encoding="utf-8")
        )
        small = {section: rows[:1] for section, rows in full.items()}
        self.assertEqual(small["byte_sweep"][0]["name"], small["valid"][0]["name"])
        self.assertEqual(cc.verify_codec_vectors_dict(small)[1], [])
        wrong = "ab*32"
        spoiled = [
            ("compact_size", "bytes", "01"),
            ("valid", "bytes", full["valid"][1]["bytes"]),
            ("boundary", "accept", not small["boundary"][0]["accept"]),
            ("boundary", "bytes", "fc"),  # valid bytes in a row that expects a refusal
            ("byte_sweep", "accepts", "00*32"),
            ("blocks", "block_id", wrong),
            ("blocks", "txids", [wrong]),
            ("blocks", "witness_hashes", [wrong]),
            ("blocks", "wtxids", [wrong]),
            ("blocks", "roots_match", not small["blocks"][0]["roots_match"]),
            ("roots", "tx_merkle_root", wrong),
            ("roots", "witness_commitment_root", wrong),
            ("signed", "preimage", full["signed"][1]["preimage"]),
            ("signed", "message", wrong),
            ("locks", "locking_digest", wrong),
            ("pow", "inner", wrong),
            ("pow", "context", wrong),
            ("pow", "digest", wrong),
            ("hashes", "digest", wrong),
        ]
        for section, field, value in spoiled:
            with self.subTest(section=section, field=field):
                data = {**small, section: [{**small[section][0], field: value}]}
                lines, failures = cc.verify_codec_vectors_dict(data)
                self.assertTrue(
                    any(line.startswith(f"[FAIL] vectors.{section}[0]") for line in failures),
                    failures,
                )


class TestHandWorkedCodecsAndLimits(unittest.TestCase):
    """Independent hand-worked encoding, strict decoding, and refusal boundary tests."""

    def test_compact_size_boundaries_and_non_minimal_refusals(self) -> None:
        # Hand arithmetic for Bitcoin-style CompactSize boundaries:
        # 0..=252 -> 1 B; 253..=65535 -> 0xfd + u16le; 65536..=2^32-1 -> 0xfe + u32le;
        # 2^32..=2^64-1 -> 0xff + u64le.
        cases = [
            (0, bytes.fromhex("00")),
            (252, bytes.fromhex("fc")),
            (253, bytes.fromhex("fdfd00")),
            (65535, bytes.fromhex("fdffff")),
            (65536, bytes.fromhex("fe00000100")),
            (4294967295, bytes.fromhex("feffffffff")),
            (4294967296, bytes.fromhex("ff0000000001000000")),
            (18446744073709551615, bytes.fromhex("ffffffffffffffffff")),
        ]
        for val, raw in cases:
            self.assertEqual(cc.encode_compact_size(val), raw)
            self.assertEqual(cc.decode_compact_size(raw), val)

        # Non-shortest forms, truncated forms, and trailing bytes must all fail:
        bad_hexes = [
            "",  # empty
            "fd0000",  # 0 in 3 bytes
            "fdfc00",  # 252 in 3 bytes
            "fe00000000",  # 0 in 5 bytes
            "feffff0000",  # 65535 in 5 bytes
            "ff0000000000000000",  # 0 in 9 bytes
            "ffffffffff00000000",  # 2^32 - 1 in 9 bytes
            "fd01",  # truncated u16
            "fe010203",  # truncated u32
            "ff01020304050607",  # truncated u64
            "0000",  # trailing byte
        ]
        for h in bad_hexes:
            with self.assertRaises(cc.CodecError, msg=f"should reject {h!r}"):
                cc.decode_compact_size(bytes.fromhex(h))

        # Reject booleans, negative ints, and >= 2^64 on encode
        for bad_int in (True, False, -1, 1 << 64):
            with self.assertRaises(cc.CodecError):
                cc.encode_compact_size(bad_int)  # type: ignore[arg-type]

    def test_canonical_nbits_boundaries(self) -> None:
        # Source: wave2-tier1-consensus.md §3.3:
        # MIN_NBITS = 0x0101_0000 <-> 1
        # MAX_NBITS = 0x2010_0000 <-> 2^252
        # Rejected examples explicitly named in §3.3:
        # 0x2010_0001 (> 2^252), 0x207f_ffff (>> 2^252), 0x0101_2345 (round-trip failure).
        self.assertTrue(cc.is_canonical_nbits(0x0101_0000))
        self.assertEqual(cc.expand_nbits(0x0101_0000), 1)
        self.assertEqual(cc.compress_target(1), 0x0101_0000)

        self.assertTrue(cc.is_canonical_nbits(0x2010_0000))
        self.assertEqual(cc.expand_nbits(0x2010_0000), 1 << 252)
        self.assertEqual(cc.compress_target(1 << 252), 0x2010_0000)

        # Just below 2^252 with 23-bit mantissa: exp = 32 (0x20), mant = 0x0f_ffff -> 0x0fffff * 256^29
        self.assertTrue(cc.is_canonical_nbits(0x200F_FFFF))
        self.assertEqual(cc.expand_nbits(0x200F_FFFF), 0x0FFFFF << (8 * 29))

        for bad in (
            0x0000_0000,  # exp 0, mant 0
            0x0010_0000,  # exp 0
            0x2101_0000,  # exp 33
            0x2000_0000,  # mant 0
            0x1C80_0000,  # sign bit 0x0080_0000 set
            0x1D00_7FFF,  # non-minimal leading zero byte (should be exp=0x1c, mant=0x7fff00)
            0x0100_8000,  # expands to 0 (0x008000 >> 16 == 0)
            0x0101_2345,  # low bytes dropped by right-shift -> fails compress(expand(n)) == n
            0x0201_0203,  # low byte 0x03 dropped when exp=2
            0x2010_0001,  # 2^252 + 2^232 > MAX_TARGET
            0x207F_FFFF,  # > MAX_TARGET
        ):
            self.assertFalse(cc.is_canonical_nbits(bad), f"0x{bad:08x} must fail")

    def test_header_tx_witness_block_and_sighash_refusals(self) -> None:
        # Valid baseline header: 144 B (wave2 §2.1)
        valid_hdr = cc.BlockHeader(
            nonce=b"\x01" * 32,
            prev_hash=b"\x02" * 32,
            tx_merkle_root=b"\x03" * 32,
            witness_commitment_root=b"\x04" * 32,
            timestamp=1 << 40,  # exact MAX_CONSENSUS_TIMESTAMP
            n_bits=0x2010_0000,  # exact MAX_NBITS
            version=1,
        )
        hdr_raw = cc.encode_header(valid_hdr)
        self.assertEqual(len(hdr_raw), 144)
        self.assertEqual(cc.decode_header(hdr_raw), valid_hdr)

        # Header timestamp = 2^40 + 1 refused
        bad_ts = bytearray(hdr_raw)
        bad_ts[128:136] = ((1 << 40) + 1).to_bytes(8, "little")
        with self.assertRaises(cc.CodecError):
            cc.decode_header(bytes(bad_ts))

        # Header version = 0 and version = 2 refused
        for bad_ver in (0, 2):
            bad_v = bytearray(hdr_raw)
            bad_v[140:144] = bad_ver.to_bytes(4, "little")
            with self.assertRaises(cc.CodecError):
                cc.decode_header(bytes(bad_v))

        # TxOut refusals: Spendable amount 0, Spendable amount MAX+1, Burn amount MAX+1,
        # Burn payload 81 B, unknown tag 0x02, trailing byte.
        with self.assertRaises(cc.CodecError):
            cc.decode_tx_out(b"\x00" + (0).to_bytes(8, "little") + b"\xaa" * 32)
        with self.assertRaises(cc.CodecError):
            cc.decode_tx_out(
                b"\x00" + (cc.MAX_SUPPLY_ATOMS + 1).to_bytes(8, "little") + b"\xaa" * 32
            )
        with self.assertRaises(cc.CodecError):
            cc.decode_tx_out(
                b"\x01" + (cc.MAX_SUPPLY_ATOMS + 1).to_bytes(8, "little") + b"\x00"
            )
        with self.assertRaises(cc.CodecError):
            cc.decode_tx_out(b"\x01" + (0).to_bytes(8, "little") + bytes([81]) + b"x" * 81)
        with self.assertRaises(cc.CodecError):
            cc.decode_tx_out(b"\x02" + (1).to_bytes(8, "little") + b"\xaa" * 32)

        # InputWitness refusals: template_tag != 0, scheme_id not in {1, 2}, short/long sig.
        good_wit = cc.SingleSigWitness(
            scheme_id=0x01, pubkey=b"\x11" * 32, signature=b"\x22" * 7856
        )
        wit_raw = cc.encode_input_witness(good_wit)
        self.assertEqual(len(wit_raw), 7890)
        self.assertEqual(cc.decode_input_witness(wit_raw), good_wit)
        with self.assertRaises(cc.CodecError):
            cc.decode_input_witness(b"\x01" + wit_raw[1:])  # template_tag = 1
        with self.assertRaises(cc.CodecError):
            cc.decode_input_witness(b"\x00\x00" + wit_raw[2:])  # scheme_id = 0
        with self.assertRaises(cc.CodecError):
            cc.decode_input_witness(b"\x00\x03" + wit_raw[2:])  # scheme_id = 3
        with self.assertRaises(cc.CodecError):
            cc.decode_input_witness(wit_raw[:-1])  # 7855 B sig
        with self.assertRaises(cc.CodecError):
            cc.decode_input_witness(wit_raw + b"\x00")  # trailing byte

        # Huge claimed count on short buffer rejected by count limit without OOM:
        with self.assertRaises(cc.CodecError):
            cc.decode_tx_witness(bytes.fromhex("ffffffffffffffffff"))

        # Sighash preimage refusals: wrong leading tag, wrong tx_version, wrong scheme_id,
        # non-zero spend_branch_tag, non-zero witness_form, wrong length.
        good_pre = cc.SighashPreimage(
            genesis_id=b"\x01" * 32,
            tx_version=1,
            min_spend_height=0,
            prevouts_digest=b"\x02" * 32,
            amounts_digest=b"\x03" * 32,
            locking_digests_digest=b"\x04" * 32,
            input_ages_digest=b"\x05" * 32,
            outputs_digest=b"\x06" * 32,
            total_input_atoms=100,
            fee_atoms=10,
            input_index=0,
            scheme_id=0x02,
            spend_branch_tag=0x00,
            witness_form=0x00,
        )
        pre_raw = cc.encode_sighash_preimage(good_pre)
        self.assertEqual(len(pre_raw), 228)
        self.assertEqual(cc.decode_sighash_preimage(pre_raw), good_pre)

        for offset, bad_byte in (
            (0, 0x21),  # wrong tag (0x21 instead of 0x20)
            (33, 0x02),  # tx_version = 2
            (225, 0x00),  # scheme_id = 0
            (225, 0x03),  # scheme_id = 3
            (226, 0x01),  # spend_branch_tag = 1
            (227, 0x01),  # witness_form = 1
        ):
            mutated = bytearray(pre_raw)
            mutated[offset] = bad_byte
            with self.assertRaises(
                cc.CodecError, msg=f"offset {offset} = 0x{bad_byte:02x} must fail"
            ):
                cc.decode_sighash_preimage(bytes(mutated))

    def test_merkle_root_hand_worked_3_leaf_tree_and_count_limits(self) -> None:
        # Source: wave2-tier1-consensus.md §2.1 & §2.3:
        # For 3 leaves [L0, L1, L2], width pads to 4 with sentinel P = SHA3-256([0x02]):
        #   d0 = SHA3-256(0x00 || L0)
        #   d1 = SHA3-256(0x00 || L1)
        #   d2 = SHA3-256(0x00 || L2)
        #   p  = SHA3-256(0x02)
        #   n0 = SHA3-256(0x01 || d0 || d1)
        #   n1 = SHA3-256(0x01 || d2 || p)    <-- sentinel, NEVER duplicate d2!
        #   r  = SHA3-256(0x01 || n0 || n1)
        #   tx_merkle_root = SHA3-256(0x03 || u64le(3) || r)
        #   witness_commitment_root = SHA3-256(0x04 || u64le(3) || r)
        l0 = b"\x10" * 32
        l1 = b"\x20" * 32
        l2 = b"\x30" * 32
        d0 = hashlib.sha3_256(b"\x00" + l0).digest()
        d1 = hashlib.sha3_256(b"\x00" + l1).digest()
        d2 = hashlib.sha3_256(b"\x00" + l2).digest()
        p = hashlib.sha3_256(b"\x02").digest()
        n0 = hashlib.sha3_256(b"\x01" + d0 + d1).digest()
        n1 = hashlib.sha3_256(b"\x01" + d2 + p).digest()
        r = hashlib.sha3_256(b"\x01" + n0 + n1).digest()
        exp_tx_root = hashlib.sha3_256(b"\x03" + (3).to_bytes(8, "little") + r).digest()
        exp_wit_root = hashlib.sha3_256(b"\x04" + (3).to_bytes(8, "little") + r).digest()

        self.assertEqual(cc.domain_merkle_root([l0, l1, l2]), r)
        self.assertEqual(cc.compute_tx_merkle_root([l0, l1, l2]), exp_tx_root)
        self.assertEqual(cc.compute_witness_commitment_root([l0, l1, l2]), exp_wit_root)

        # Count bounds: 0 and 4,097 leaves refused; 4,096 accepted.
        with self.assertRaises(cc.CodecError):
            cc.compute_tx_merkle_root([])
        with self.assertRaises(cc.CodecError):
            cc.compute_witness_commitment_root([])
        self.assertEqual(
            len(cc.compute_tx_merkle_root([l0] * cc.MAX_BLOCK_TXS)), 32
        )
        with self.assertRaises(cc.CodecError):
            cc.compute_tx_merkle_root([l0] * (cc.MAX_BLOCK_TXS + 1))
        with self.assertRaises(cc.CodecError):
            cc.compute_witness_commitment_root([l0] * (cc.MAX_BLOCK_TXS + 1))


class TestUntrustedInputValidation(unittest.TestCase):
    """Ensure untrusted CLI / JSON files fail cleanly with non-zero exit and zero tracebacks."""

    def test_malformed_json_and_shorthand_inputs_rejected_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # 1. Duplicate JSON keys
            dup_file = tmp_dir / "dup.json"
            dup_file.write_text('{"a": 1, "a": 2}', encoding="utf-8")
            with self.assertRaises(cc.InputError):
                cc.load_strict_json(dup_file)

            # 2. Floating-point numbers in JSON
            float_file = tmp_dir / "float.json"
            float_file.write_text('{"a": 1.5}', encoding="utf-8")
            with self.assertRaises(cc.InputError):
                cc.load_strict_json(float_file)

            # 3. Missing file via CLI returns exit code 2 without traceback
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = cc.run_cli(["--vectors", str(tmp_dir / "missing.json")])
            self.assertEqual(rc, 2)
            self.assertIn("error:", stderr.getvalue())
            self.assertNotIn("Traceback", stderr.getvalue())

        # 4. Malformed shorthand hex strings
        for bad_hex in (
            "0",
            "GG",
            "00..00",
            "00*-1",
            "00*01",
            "00*1\n",
            "00*4194305",  # 4 MiB + 1
            "00*4194304.00",  # 4 MiB + 1 over two segments
            "00*" + "9" * 5000,  # past Python's 4,300-digit limit for int()
        ):
            with self.assertRaises(cc.InputError, msg=f"should reject {bad_hex[:20]!r}"):
                cc.parse_shorthand_hex(bad_hex)
        self.assertEqual(len(cc.parse_shorthand_hex("00*4194304")), 4_194_304)

    def test_cli_refuses_hostile_files_without_a_traceback(self) -> None:
        good = json.loads(
            (REPO_ROOT / "vectors" / "codec_vectors.json").read_text(encoding="utf-8")
        )

        def with_value(value: str) -> str:
            rows = [dict(good["compact_size"][0], value=value)]
            return json.dumps(dict(good, compact_size=rows))

        cases = {
            "nested too deeply": "[" * 200_000,
            "bare JSON number forbidden": '{"a": ' + "9" * 5000 + "}",
            "more than any u64": with_value("9" * 5000),
            "canonical non-negative decimal": with_value("0\n"),
        }
        for section in good:
            cases[f"section {section!r} must be a non-empty list"] = json.dumps(
                {**good, section: []}
            )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "vectors.json"
            for reason, text in cases.items():
                path.write_text(text, encoding="utf-8")
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    rc = cc.run_cli(["--vectors", str(path)])
                self.assertEqual(rc, 2, reason)
                self.assertIn(reason, stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
