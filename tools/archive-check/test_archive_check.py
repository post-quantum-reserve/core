"""Unit tests for tools/archive-check/archive_check.py (stdlib only)."""

from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import tracemalloc
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import archive_check  # noqa: E402


# Published fixed archive bytes copied from `format_matches_fixed_bytes` in
# `crates/node/tests/archive.rs` (lines 251..262):
# - genesis_id = bytes(range(32))
# - blocks = [b"first block", b"\x00", b"next segment"]
# - blk00000.dat holds records at offsets 60 (11-byte block) and 91 (1-byte block), total 112 bytes
# - blk00001.dat holds record at offset 60 (12-byte block), total 92 bytes
FIXED_BLK00000 = bytes.fromhex(
    "505152424c4f434b0200000000000000000102030405060708090a0b0c0d0e0f"
    "101112131415161718191a1b1c1d1e1f0000000000000000b3ea1fa1"
    "50515242020000000b000000acb86db5666972737420626c6f636bc5ce17d3"
    "505152420200000001000000830a51610002ea105c"
)
FIXED_BLK00001 = bytes.fromhex(
    "505152424c4f434b0200000001000000000102030405060708090a0b0c0d0e0f"
    "101112131415161718191a1b1c1d1e1f7000000002ea105cd6cec414"
    "50515242020000000c000000e8c222166e657874207365676d656e7461d03e6e"
)


def _ref_crc32c_bit_by_bit(data: bytes) -> int:
    """Independent bit-by-bit GF(2) CRC-32C from the Castagnoli spec (RFC 3720).

    Uses no lookup table and never calls `archive_check.crc32c`, so test
    fixtures and expected checksums are independent of the reader under test.
    """
    # Reflected Castagnoli polynomial (bit-reversal of 0x1EDC6F41).
    poly = 0x82F6_3B78
    crc = 0xFFFF_FFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ poly
            else:
                crc >>= 1
    return (crc ^ 0xFFFF_FFFF) & 0xFFFF_FFFF


def _build_segment_header(
    *,
    magic: bytes = b"PQRBLOCK",
    version: int = 2,
    segment: int = 0,
    genesis_id: bytes = bytes(range(32)),
    prev_len: int = 0,
    prev_crc: int = 0,
    crc_override: int | None = None,
) -> bytes:
    """Construct a 60-byte segment header from the format specification using `_ref_crc32c_bit_by_bit`."""
    assert len(magic) == 8
    assert len(genesis_id) == 32
    prefix = (
        magic
        + struct.pack("<II", version, segment)
        + genesis_id
        + struct.pack("<II", prev_len, prev_crc)
    )
    assert len(prefix) == 56
    crc = _ref_crc32c_bit_by_bit(prefix) if crc_override is None else crc_override
    return prefix + struct.pack("<I", crc)


def _build_record(
    *,
    segment: int,
    offset: int,
    prev_crc_bytes: bytes,
    block: bytes,
    magic: bytes = b"PQRB",
    version: int = 2,
    length_override: int | None = None,
    hdr_crc_override: int | None = None,
    rec_crc_override: int | None = None,
) -> bytes:
    """Construct a format-v2 record using `_ref_crc32c_bit_by_bit`."""
    assert len(magic) == 4
    assert len(prev_crc_bytes) == 4
    length_field = len(block) if length_override is None else length_override
    hdr_prefix = magic + struct.pack("<II", version, length_field)
    hdr_crc = (
        _ref_crc32c_bit_by_bit(struct.pack("<IQ", segment, offset) + hdr_prefix)
        if hdr_crc_override is None
        else hdr_crc_override
    )
    hdr = hdr_prefix + struct.pack("<I", hdr_crc)
    rec_crc = (
        _ref_crc32c_bit_by_bit(prev_crc_bytes + hdr + block)
        if rec_crc_override is None
        else rec_crc_override
    )
    return hdr + block + struct.pack("<I", rec_crc)


class Crc32cTests(unittest.TestCase):
    """Verify CRC-32C against published RFC 3720 / Rocksoft vectors."""

    def test_published_check_value_and_rfc3720_vectors(self) -> None:
        # Published check value for CRC-32C (Castagnoli) over ASCII "123456789"
        # and test vectors from RFC 3720 Appendix B.4.
        vectors = [
            (b"", 0x0000_0000),
            (b"123456789", 0xE306_9283),
            (bytes(32), 0x8A91_36AA),
            (b"\xff" * 32, 0x62A8_AB43),
            (bytes(range(32)), 0x46DD_794E),
            (bytes(range(31, -1, -1)), 0x113F_DB5C),
        ]
        for payload, expected in vectors:
            with self.subTest(payload_len=len(payload), expected=hex(expected)):
                self.assertEqual(archive_check.crc32c(payload), expected)
                self.assertEqual(_ref_crc32c_bit_by_bit(payload), expected)

    def test_streaming_crc32c_matches_published_check_value(self) -> None:
        # Hand split of "123456789" -> published check value 0xE3069283.
        state = archive_check.crc32c_init()
        for part in (b"12", b"", b"34567", b"89"):
            state = archive_check.crc32c_update(state, part)
        self.assertEqual(archive_check.crc32c_finalize(state), 0xE306_9283)


class FixedBytesAndByteFlipTests(unittest.TestCase):
    """Verify against `format_matches_fixed_bytes` from `crates/node/tests/archive.rs`."""

    def test_fixed_bytes_summary_and_list(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "blk00000.dat").write_bytes(FIXED_BLK00000)
            (root / "blk00001.dat").write_bytes(FIXED_BLK00001)

            summary = archive_check.check_archive(root, include_blocks=False)
            # Expected values from `crates/node/tests/archive.rs:250..271` and hand arithmetic:
            # - 2 segments, 3 blocks of lengths 11 + 1 + 12 = 24 bytes
            # - blk00001.dat ends at 60 + (16 + 12 + 4) = 92, last 4 bytes 61 d0 3e 6e -> 0x6e3ed061
            self.assertEqual(
                summary,
                {
                    "genesis_id": (
                        "000102030405060708090a0b0c0d0e0f"
                        "101112131415161718191a1b1c1d1e1f"
                    ),
                    "segment_count": 2,
                    "block_count": 3,
                    "total_block_bytes": 24,
                    "end": {
                        "file": "blk00001.dat",
                        "segment": 1,
                        "offset": 92,
                        "last_checksum": "6e3ed061",
                    },
                },
            )

            listed = archive_check.check_archive(root, include_blocks=True)
            # Expected SHA3-256 digests computed via Python's stdlib OpenSSL hashlib.sha3_256
            # on the three literal payloads from `crates/node/tests/archive.rs:262`.
            self.assertEqual(
                listed["blocks"],
                [
                    {
                        "index": 0,
                        "file": "blk00000.dat",
                        "segment": 0,
                        "offset": 60,
                        "block_offset": 76,
                        "length": 11,
                        "sha3_256": hashlib.sha3_256(b"first block").hexdigest(),
                    },
                    {
                        "index": 1,
                        "file": "blk00000.dat",
                        "segment": 0,
                        "offset": 91,
                        "block_offset": 107,
                        "length": 1,
                        "sha3_256": hashlib.sha3_256(b"\x00").hexdigest(),
                    },
                    {
                        "index": 2,
                        "file": "blk00001.dat",
                        "segment": 1,
                        "offset": 60,
                        "block_offset": 76,
                        "length": 12,
                        "sha3_256": hashlib.sha3_256(b"next segment").hexdigest(),
                    },
                ],
            )

    def test_flip_every_byte_of_fixed_two_segment_archive(self) -> None:
        """Flip every byte of `format_matches_fixed_bytes` in turn and verify detection."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p0 = root / "blk00000.dat"
            p1 = root / "blk00001.dat"

            for mask in (0x01, 0x10, 0x80):
                # Every byte of blk00000.dat (0..112) must be reported as damage (exit 1).
                for idx in range(len(FIXED_BLK00000)):
                    mutated0 = bytearray(FIXED_BLK00000)
                    mutated0[idx] ^= mask
                    p0.write_bytes(mutated0)
                    p1.write_bytes(FIXED_BLK00001)

                    with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                        archive_check.check_archive(root)
                    prob = ctx.exception.problem
                    self.assertEqual(prob.file, "blk00000.dat", f"byte {idx} mask {mask}")
                    self.assertFalse(prob.interrupted_last_write, f"byte {idx} mask {mask}")
                    self.assertEqual(prob.exit_code, 1, f"byte {idx} mask {mask}")
                    # Read-only guarantee: files untouched.
                    self.assertEqual(p0.read_bytes(), bytes(mutated0))
                    self.assertEqual(p1.read_bytes(), FIXED_BLK00001)

                # In blk00001.dat (0..92):
                # - Bytes 0..60 (segment header, followed by a record) -> must be damage (exit 1).
                # - Bytes 60..92 (the last record in the last segment) -> interrupted last write (exit 2).
                for idx in range(len(FIXED_BLK00001)):
                    mutated1 = bytearray(FIXED_BLK00001)
                    mutated1[idx] ^= mask
                    p0.write_bytes(FIXED_BLK00000)
                    p1.write_bytes(mutated1)

                    with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                        archive_check.check_archive(root)
                    prob = ctx.exception.problem
                    self.assertEqual(prob.file, "blk00001.dat", f"byte {idx} mask {mask}")
                    if idx < 60:
                        self.assertFalse(prob.interrupted_last_write, f"byte {idx} mask {mask}")
                        self.assertEqual(prob.exit_code, 1)
                        self.assertLess(prob.offset, 60)
                    else:
                        self.assertTrue(prob.interrupted_last_write, f"byte {idx} mask {mask}")
                        self.assertEqual(prob.exit_code, 2)
                        self.assertGreaterEqual(prob.offset, 60)
                        self.assertLess(prob.offset, 92)
                    self.assertEqual(p0.read_bytes(), FIXED_BLK00000)
                    self.assertEqual(p1.read_bytes(), bytes(mutated1))

    def test_flip_every_byte_of_single_segment_two_record_archive(self) -> None:
        """In a 1-segment archive with 2 records, damage in record 0 (even its header) is exit 1."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p0 = root / "blk00000.dat"
            # FIXED_BLK00000 has segment header 0..60, record 0 at 60..91, record 1 at 91..112.
            for idx in range(len(FIXED_BLK00000)):
                mutated = bytearray(FIXED_BLK00000)
                mutated[idx] ^= 0x01
                p0.write_bytes(mutated)

                with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                    archive_check.check_archive(root)
                prob = ctx.exception.problem
                self.assertEqual(prob.file, "blk00000.dat")
                if idx < 91:
                    self.assertFalse(prob.interrupted_last_write, f"idx={idx}: {prob}")
                    self.assertEqual(prob.exit_code, 1)
                else:
                    self.assertTrue(prob.interrupted_last_write, f"idx={idx}: {prob}")
                    self.assertEqual(prob.exit_code, 2)


class FormatRulesAndEdgeCasesTests(unittest.TestCase):
    """Test every check required by the format comment and issue rules."""

    def test_empty_segment_and_chaining_across_empty_segment(self) -> None:
        genesis = b"\x07" * 32
        seg0 = _build_segment_header(segment=0, genesis_id=genesis, prev_len=0, prev_crc=0)
        seg0_crc = int.from_bytes(seg0[56:60], "little")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "blk00000.dat").write_bytes(seg0)
            (root / "LOCK").write_bytes(b"")

            # 1 segment, 0 blocks -> offset 60 (hand arithmetic: 60-byte header only).
            res = archive_check.check_archive(root, include_blocks=True)
            self.assertEqual(res["genesis_id"], genesis.hex())
            self.assertEqual(res["segment_count"], 1)
            self.assertEqual(res["block_count"], 0)
            self.assertEqual(res["total_block_bytes"], 0)
            self.assertEqual(res["end"]["offset"], 60)
            self.assertEqual(res["blocks"], [])

            # Segment 1 chaining directly off empty 60-byte segment 0.
            seg1_hdr = _build_segment_header(
                segment=1, genesis_id=genesis, prev_len=60, prev_crc=seg0_crc
            )
            rec = _build_record(
                segment=1, offset=60, prev_crc_bytes=seg1_hdr[56:60], block=b"abc"
            )
            (root / "blk00001.dat").write_bytes(seg1_hdr + rec)
            res2 = archive_check.check_archive(root)
            self.assertEqual(res2["segment_count"], 2)
            self.assertEqual(res2["block_count"], 1)
            self.assertEqual(res2["total_block_bytes"], 3)
            self.assertEqual(res2["end"]["offset"], 60 + 16 + 3 + 4)

    def test_directory_and_segment_name_validation(self) -> None:
        # Empty directory -> missing blk00000.dat (damage, exit 1).
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                archive_check.check_archive(Path(tmp))
            self.assertEqual(ctx.exception.problem.file, "blk00000.dat")
            self.assertEqual(ctx.exception.problem.exit_code, 1)

        # Starts at blk00001.dat without blk00000.dat -> missing blk00000.dat.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "blk00001.dat").write_bytes(FIXED_BLK00001)
            with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                archive_check.check_archive(root)
            self.assertEqual(ctx.exception.problem.file, "blk00000.dat")
            self.assertEqual(ctx.exception.problem.exit_code, 1)

        # Gap: blk00000.dat and blk00002.dat without blk00001.dat.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "blk00000.dat").write_bytes(FIXED_BLK00000)
            (root / "blk00002.dat").write_bytes(FIXED_BLK00001)
            with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                archive_check.check_archive(root)
            self.assertEqual(ctx.exception.problem.file, "blk00001.dat")
            self.assertEqual(ctx.exception.problem.exit_code, 1)

        # Malformed or unexpected filenames in directory.
        for bad_name in ("blk0001.dat", "blk000000.dat", "blk00001.dat.tmp", "stray.txt",
                         "blk00001.dat\n", "blk0000\uff11.dat", "blk4294967296.dat"):
            with self.subTest(bad_name=bad_name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "blk00000.dat").write_bytes(FIXED_BLK00000)
                # Good content, so that the name is the only fault.
                (root / bad_name).write_bytes(FIXED_BLK00001)
                with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                    archive_check.check_archive(root)
                self.assertEqual(ctx.exception.problem.file, bad_name)
                self.assertEqual(ctx.exception.problem.exit_code, 1)

        # Non-regular file (subdirectory named LOCK or symlink named blk00001.dat).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "blk00000.dat").write_bytes(FIXED_BLK00000)
            (root / "LOCK").mkdir()
            with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                archive_check.check_archive(root)
            self.assertEqual(ctx.exception.problem.file, "LOCK")
            self.assertEqual(ctx.exception.problem.exit_code, 1)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "blk00000.dat").write_bytes(FIXED_BLK00000)
            target = Path(tmp).parent / f"symlink-target-{os.getpid()}.tmp"
            try:
                target.write_bytes(FIXED_BLK00001)
                os.symlink(target, root / "blk00001.dat")
                with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                    archive_check.check_archive(root)
                self.assertEqual(ctx.exception.problem.file, "blk00001.dat")
                self.assertEqual(ctx.exception.problem.exit_code, 1)
            finally:
                target.unlink(missing_ok=True)

    def test_segment_header_checks_with_valid_checksums(self) -> None:
        genesis = bytes(range(32))
        cases = [
            ("version_1_refused", _build_segment_header(version=1), 8),
            ("version_3_refused", _build_segment_header(version=3), 8),
            ("wrong_seg_num", _build_segment_header(segment=1), 12),
            ("nonzero_prev_len_in_seg0", _build_segment_header(prev_len=60), 48),
            ("nonzero_prev_crc_in_seg0", _build_segment_header(prev_crc=1), 52),
        ]
        for label, hdr_bytes, expected_offset in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "blk00000.dat").write_bytes(hdr_bytes)
                with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                    archive_check.check_archive(root)
                prob = ctx.exception.problem
                self.assertEqual(prob.file, "blk00000.dat")
                self.assertEqual(prob.offset, expected_offset)
                self.assertEqual(prob.exit_code, 1)

        # Second segment header mismatches: wrong genesis ID, wrong prev_len, wrong prev_crc.
        seg0_last_crc = int.from_bytes(FIXED_BLK00000[-4:], "little")
        seg1_cases = [
            (
                "mismatched_genesis",
                _build_segment_header(
                    segment=1,
                    genesis_id=b"\xff" * 32,
                    prev_len=len(FIXED_BLK00000),
                    prev_crc=seg0_last_crc,
                ),
                16,
            ),
            (
                "wrong_prev_len",
                _build_segment_header(
                    segment=1,
                    genesis_id=genesis,
                    prev_len=len(FIXED_BLK00000) - 1,
                    prev_crc=seg0_last_crc,
                ),
                48,
            ),
            (
                "wrong_prev_crc",
                _build_segment_header(
                    segment=1,
                    genesis_id=genesis,
                    prev_len=len(FIXED_BLK00000),
                    prev_crc=seg0_last_crc ^ 1,
                ),
                52,
            ),
        ]
        for label, seg1_bytes, expected_offset in seg1_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "blk00000.dat").write_bytes(FIXED_BLK00000)
                (root / "blk00001.dat").write_bytes(seg1_bytes)
                with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                    archive_check.check_archive(root)
                prob = ctx.exception.problem
                self.assertEqual(prob.file, "blk00001.dat")
                self.assertEqual(prob.offset, expected_offset)
                self.assertEqual(prob.exit_code, 1)

    def test_block_size_limits_and_authenticated_bad_record_headers(self) -> None:
        seg0 = _build_segment_header(segment=0)
        # Validly checksummed record headers with illegal version or block length
        # must be classified as damage (exit 1), even when at the end of the last segment,
        # because an interrupted write cannot produce a valid CRC-32C over illegal fields.
        for label, kwargs, expected_offset in (
            ("record_version_1", {"version": 1, "block": b"x"}, 64),
            ("record_version_3", {"version": 3, "block": b"x"}, 64),
            ("zero_block_len", {"length_override": 0, "block": b""}, 68),
            (
                "over_max_block_len",
                {"length_override": archive_check.MAX_BLOCK_LEN + 1, "block": b"x"},
                68,
            ),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                rec = _build_record(
                    segment=0, offset=60, prev_crc_bytes=seg0[56:60], **kwargs
                )
                (root / "blk00000.dat").write_bytes(seg0 + rec)
                with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                    archive_check.check_archive(root)
                prob = ctx.exception.problem
                self.assertEqual(prob.offset, expected_offset)
                self.assertFalse(prob.interrupted_last_write)
                self.assertEqual(prob.exit_code, 1)

        # Maximum allowed block size (2,097,152 bytes) is accepted.
        max_block = b"\x5a" * archive_check.MAX_BLOCK_LEN
        rec_max = _build_record(
            segment=0, offset=60, prev_crc_bytes=seg0[56:60], block=max_block
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "blk00000.dat").write_bytes(seg0 + rec_max)
            res = archive_check.check_archive(root)
            self.assertEqual(res["block_count"], 1)
            self.assertEqual(res["total_block_bytes"], archive_check.MAX_BLOCK_LEN)
            self.assertEqual(res["end"]["offset"], 60 + 16 + archive_check.MAX_BLOCK_LEN + 4)

    def test_truncation_and_embedded_record_copy_classification(self) -> None:
        # 1. A last segment without records or a good header: an interrupted write can leave it,
        # because the header is written before the first record -> exit 2. The same header with
        # a record after it, or in an earlier segment -> exit 1.
        header, record = FIXED_BLK00001[:60], FIXED_BLK00001[60:]
        unfinished = [header[:n] for n in (0, 1, 7, 59)]
        unfinished += [bytes(60), header[:32] + bytes(28), b"X" + header[1:]]
        for bad in unfinished:
            for last, blk1 in ((True, bad), (False, bad.ljust(60, b"\0") + record)):
                with self.subTest(bad=bad, last=last), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    (root / "blk00000.dat").write_bytes(FIXED_BLK00000)
                    (root / "blk00001.dat").write_bytes(blk1)
                    with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                        archive_check.check_archive(root)
                    self.assertEqual(ctx.exception.problem.file, "blk00001.dat")
                    self.assertEqual(ctx.exception.problem.exit_code, 2 if last else 1)
            with self.subTest(bad=bad, earlier=True), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "blk00000.dat").write_bytes(bad)
                (root / "blk00001.dat").write_bytes(FIXED_BLK00001)
                with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                    archive_check.check_archive(root)
                self.assertEqual(ctx.exception.problem.file, "blk00000.dat")
                self.assertEqual(ctx.exception.problem.exit_code, 1)

        # 2. Truncated last record at every prefix length 61..91 of blk00001.dat -> exit 2.
        for cut_len in (61, 64, 75, 76, 85, 88, 91):
            with self.subTest(last_rec_cut=cut_len), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "blk00000.dat").write_bytes(FIXED_BLK00000)
                (root / "blk00001.dat").write_bytes(FIXED_BLK00001[:cut_len])
                with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                    archive_check.check_archive(root)
                prob = ctx.exception.problem
                self.assertEqual(prob.file, "blk00001.dat")
                self.assertTrue(prob.interrupted_last_write)
                self.assertEqual(prob.exit_code, 2)

        # 3. Same truncation inside non-last segment blk00000.dat -> must be damage (exit 1).
        for cut_len in (61, 75, 80, 90, 95, 111):
            with self.subTest(early_seg_cut=cut_len), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "blk00000.dat").write_bytes(FIXED_BLK00000[:cut_len])
                (root / "blk00001.dat").write_bytes(FIXED_BLK00001)
                with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                    archive_check.check_archive(root)
                prob = ctx.exception.problem
                self.assertEqual(prob.file, "blk00000.dat")
                self.assertFalse(prob.interrupted_last_write)
                self.assertEqual(prob.exit_code, 1)

        # 4. A block containing a verbatim copy of an earlier record whose own outer
        # header is zeroed (interrupted write): the embedded record is at a different
        # offset so its position-bound header CRC does not match, keeping exit 2.
        embedded_record = FIXED_BLK00000[60:91]
        seg0 = _build_segment_header(segment=0)
        rec0 = _build_record(
            segment=0, offset=60, prev_crc_bytes=seg0[56:60], block=b"kept"
        )
        rec1_offset = 60 + len(rec0)
        rec1 = bytearray(
            _build_record(
                segment=0,
                offset=rec1_offset,
                prev_crc_bytes=rec0[-4:],
                block=embedded_record,
            )
        )
        rec1[0:16] = b"\x00" * 16
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "blk00000.dat").write_bytes(seg0 + rec0 + bytes(rec1))
            with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                archive_check.check_archive(root)
            prob = ctx.exception.problem
            self.assertEqual(prob.offset, rec1_offset)
            self.assertTrue(prob.interrupted_last_write)
            self.assertEqual(prob.exit_code, 2)

        # 5. Trailing garbage longer than MAX_RECORD_LEN (2,097,172 bytes) after a
        # broken header cannot be a single interrupted record write -> exit 1.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            oversize_tail = b"\x00" * (archive_check.MAX_RECORD_LEN + 1)
            (root / "blk00000.dat").write_bytes(seg0 + rec0 + oversize_tail)
            with self.assertRaises(archive_check.ArchiveCheckFailure) as ctx:
                archive_check.check_archive(root)
            prob = ctx.exception.problem
            self.assertEqual(prob.offset, rec1_offset)
            self.assertFalse(prob.interrupted_last_write)
            self.assertEqual(prob.exit_code, 1)

    def _verdict(self, blk0: bytes) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "blk00000.dat").write_bytes(blk0)
            try:
                archive_check.check_archive(Path(tmp))
            except archive_check.ArchiveCheckFailure as exc:
                return exc.problem.exit_code, exc.problem.reason
        return 0, ""

    def test_limits_are_the_numbers_in_the_format_comment(self) -> None:
        # Longest block 2,097,152 bytes, so longest record 16 + 2,097,152 + 4 = 2,097,172.
        seg0 = _build_segment_header(segment=0)
        for size, exit_code in ((2_097_152, 0), (2_097_153, 1)):
            rec = _build_record(
                segment=0, offset=60, prev_crc_bytes=seg0[56:60], block=b"\x5a" * size
            )
            self.assertEqual(self._verdict(seg0 + rec)[0], exit_code, size)
        for tail, exit_code in ((2_097_172, 2), (2_097_173, 1)):
            self.assertEqual(self._verdict(seg0 + bytes(tail))[0], exit_code, tail)

    def test_later_header_is_found_anywhere(self) -> None:
        # The search reads 65,536 bytes at a time, so put the later header on both sides of the
        # first two joints. Its version and length do not matter: no block holds a header for
        # its own offset.
        seg0 = _build_segment_header(segment=0)
        for joint in (65_536, 131_072):
            for gap in range(joint - 18, joint + 3):
                offset = 60 + gap
                later = _build_record(
                    segment=0, offset=offset, prev_crc_bytes=bytes(4), block=b"", version=3
                )[:16]
                tail = b"\0PQRBPQRB".ljust(gap, b"\x5a")
                self.assertEqual(self._verdict(seg0 + tail + later)[0], 1, gap)
                self.assertEqual(self._verdict(seg0 + tail + later[:15] + b"\0")[0], 2, gap)

    def test_holds_at_most_one_block_in_memory(self) -> None:
        """Peak memory across three 2 MiB blocks stays well below a single 2 MiB block."""
        seg0 = _build_segment_header(segment=0)
        # Precompute one 2 MiB record payload CRC via streaming bit-by-bit / chunking,
        # then write 3 records (6 MiB total) to disk before starting tracemalloc.
        block_2mib = b"\xa5" * archive_check.MAX_BLOCK_LEN
        rec0 = _build_record(
            segment=0, offset=60, prev_crc_bytes=seg0[56:60], block=block_2mib
        )
        off1 = 60 + len(rec0)
        rec1 = _build_record(
            segment=0, offset=off1, prev_crc_bytes=rec0[-4:], block=block_2mib
        )
        off2 = off1 + len(rec1)
        rec2 = _build_record(
            segment=0, offset=off2, prev_crc_bytes=rec1[-4:], block=block_2mib
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "blk00000.dat").write_bytes(seg0 + rec0 + rec1 + rec2)
            del block_2mib, rec0, rec1, rec2

            tracemalloc.start()
            try:
                summary = archive_check.check_archive(root, include_blocks=True)
                _, peak_bytes = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()

            self.assertEqual(summary["block_count"], 3)
            self.assertEqual(summary["total_block_bytes"], 3 * archive_check.MAX_BLOCK_LEN)
            # Peak Python memory during verification must be strictly below one 2 MiB block.
            self.assertLess(peak_bytes, archive_check.MAX_BLOCK_LEN // 2)

    def test_cli_exit_codes_and_no_tracebacks(self) -> None:
        script = Path(__file__).resolve().parent / "archive_check.py"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p0 = root / "blk00000.dat"
            p1 = root / "blk00001.dat"
            p0.write_bytes(FIXED_BLK00000)
            p1.write_bytes(FIXED_BLK00001)

            # Good archive -> exit 0, valid JSON on stdout, empty stderr.
            proc = subprocess.run(
                [sys.executable, str(script), str(root), "--list"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, "")
            parsed = json.loads(proc.stdout)
            self.assertEqual(parsed["block_count"], 3)
            self.assertEqual(len(parsed["blocks"]), 3)

            # Interrupted last write -> exit 2, message names file, offset, and classification.
            p1.write_bytes(FIXED_BLK00001[:-2])
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with patch("sys.stdout", out_buf), patch("sys.stderr", err_buf):
                rc = archive_check.main([str(root)])
            self.assertEqual(rc, 2)
            self.assertEqual(out_buf.getvalue(), "")
            self.assertIn("blk00001.dat at byte offset 90", err_buf.getvalue())
            self.assertIn("could be an interrupted last write", err_buf.getvalue())
            self.assertNotIn("Traceback", err_buf.getvalue())

            # Hard damage in earlier segment -> exit 1.
            damaged0 = bytearray(FIXED_BLK00000)
            damaged0[76] ^= 0xFF
            p0.write_bytes(damaged0)
            p1.write_bytes(FIXED_BLK00001)
            err_buf = io.StringIO()
            with patch("sys.stdout", io.StringIO()), patch("sys.stderr", err_buf):
                rc = archive_check.main([str(root)])
            self.assertEqual(rc, 1)
            self.assertIn("blk00000.dat at byte offset 87", err_buf.getvalue())
            self.assertIn("must be damage", err_buf.getvalue())
            self.assertNotIn("Traceback", err_buf.getvalue())

            # Bad CLI inputs (missing path, file instead of directory, unknown flag) -> exit 1, no traceback.
            for bad_args in (
                [str(root / "does-not-exist")],
                [str(p0)],
                ["--unknown-flag", str(root)],
            ):
                err_buf = io.StringIO()
                with patch("sys.stdout", io.StringIO()), patch("sys.stderr", err_buf):
                    rc = archive_check.main(bad_args)
                self.assertEqual(rc, 1, f"args={bad_args}")
                self.assertIn("Error:", err_buf.getvalue())
                self.assertNotIn("Traceback", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
