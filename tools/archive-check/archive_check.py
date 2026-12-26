#!/usr/bin/env python3
"""Independent block archive reader and verifier (format version 2, stdlib only).

Written from the top-of-file format specification comment in
`crates/node/src/archive.rs` (lines 1..54) before inspecting the Rust
implementation, then compared against `crates/node/src/archive.rs` and
`crates/node/src/fs.rs`. The only post-comparison addition is permitting the
empty `LOCK` regular file that `DirFs::open` creates inside on-disk archive
directories.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
from typing import BinaryIO, NoReturn


SEGMENT_MAGIC = b"PQRBLOCK"
RECORD_MAGIC = b"PQRB"
FORMAT_VERSION = 2

SEGMENT_HEADER_LEN = 60
RECORD_HEADER_LEN = 16
CHECKSUM_LEN = 4

MIN_BLOCK_LEN = 1
MAX_BLOCK_LEN = 2_097_152
MAX_RECORD_LEN = RECORD_HEADER_LEN + MAX_BLOCK_LEN + CHECKSUM_LEN
MAX_U32 = 0xFFFF_FFFF

STREAM_CHUNK_LEN = 65_536

# `DirFs::open` (`crates/node/src/fs.rs`) creates an advisory `LOCK` file inside
# real archive directories; the format header comment in `archive.rs` omits this.
LOCK_FILE_NAME = "LOCK"

# Canonical segment names: blk00000.dat .. blk99999.dat (and blk100000.dat+ if >= 100,000).
_SEGMENT_NAME_RE = re.compile(r"blk([0-9]{5}|[1-9][0-9]{5,9})\.dat")

# Reflected CRC-32C (Castagnoli) polynomial: bit-reversal of 0x1EDC6F41.
_CRC32C_POLY_REFLECTED = 0x82F6_3B78


def _build_crc32c_table() -> tuple[int, ...]:
    table: list[int] = []
    for byte in range(256):
        crc = byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ _CRC32C_POLY_REFLECTED
            else:
                crc >>= 1
        table.append(crc)
    return tuple(table)


_CRC32C_TABLE = _build_crc32c_table()


def crc32c_init() -> int:
    """Return initial CRC-32C state."""
    return 0xFFFF_FFFF


def crc32c_update(state: int, data: bytes | bytearray | memoryview) -> int:
    """Update running CRC-32C state with `data`."""
    table = _CRC32C_TABLE
    crc = state & 0xFFFF_FFFF
    for b in data:
        crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc


def crc32c_finalize(state: int) -> int:
    """Finalize running CRC-32C state into an unsigned 32-bit integer."""
    return (state ^ 0xFFFF_FFFF) & 0xFFFF_FFFF


def crc32c(data: bytes | bytearray | memoryview) -> int:
    """Compute standard CRC-32C (Castagnoli) over `data`."""
    return crc32c_finalize(crc32c_update(crc32c_init(), data))


class CliUsageError(Exception):
    """Raised on invalid command-line arguments or unreadable directory input."""


@dataclass(frozen=True)
class ArchiveProblem:
    """First problem detected in an archive."""

    file: str
    offset: int
    reason: str
    interrupted_last_write: bool

    @property
    def classification(self) -> str:
        if self.interrupted_last_write:
            return "could be an interrupted last write"
        return "must be damage"

    @property
    def exit_code(self) -> int:
        return 2 if self.interrupted_last_write else 1

    def format_message(self) -> str:
        return (
            f"{self.file} at byte offset {self.offset}: {self.reason} "
            f"({self.classification})"
        )


class ArchiveCheckFailure(Exception):
    """Wrapper exception carrying an `ArchiveProblem`."""

    def __init__(self, problem: ArchiveProblem) -> None:
        super().__init__(problem.format_message())
        self.problem = problem


def _read_exact(fh: BinaryIO, count: int) -> bytes:
    """Read up to `count` bytes from `fh`, looping across short reads until EOF."""
    if count <= 0:
        return b""
    parts: list[bytes] = []
    remaining = count
    while remaining > 0:
        chunk = fh.read(remaining)
        if not chunk:
            break
        parts.append(chunk)
        remaining -= len(chunk)
    return b"".join(parts)


def _record_header_crc(segment_number: int, record_offset: int, hdr_first_12: bytes) -> int:
    """Compute record header CRC-32C over (segment_number u32, record_offset u64, hdr[0..12])."""
    prefix = struct.pack("<IQ", segment_number, record_offset)
    state = crc32c_init()
    state = crc32c_update(state, prefix)
    state = crc32c_update(state, hdr_first_12)
    return crc32c_finalize(state)


def _is_authenticated_record_header(
    segment_number: int, record_offset: int, hdr: bytes
) -> bool:
    """Return True iff `hdr` has `"PQRB"` magic and a valid position-bound header CRC-32C."""
    if len(hdr) != RECORD_HEADER_LEN or hdr[0:4] != RECORD_MAGIC:
        return False
    stored_crc = int.from_bytes(hdr[12:16], "little")
    return stored_crc == _record_header_crc(segment_number, record_offset, hdr[0:12])


def _is_valid_record_header(segment_number: int, record_offset: int, hdr: bytes) -> bool:
    """Return True iff `hdr` (16 bytes) is a valid version-2 record header for `(segment_number, record_offset)`."""
    if not _is_authenticated_record_header(segment_number, record_offset, hdr):
        return False
    version, block_len = struct.unpack_from("<II", hdr, 4)
    return version == FORMAT_VERSION and (MIN_BLOCK_LEN <= block_len <= MAX_BLOCK_LEN)


def _has_subsequent_record_header(
    fh: BinaryIO,
    segment_number: int,
    scan_start: int,
    file_len: int,
) -> bool:
    """Scan `scan_start .. file_len` in bounded chunks for any position-bound record header.

    Uses at most `STREAM_CHUNK_LEN + 15` bytes of memory. Because a record header's
    CRC-32C covers `(segment_number, record_offset, hdr[0..12])`, bytes inside a
    block payload cannot pass for a record header unless crafted for that exact offset.
    """
    if file_len - scan_start < RECORD_HEADER_LEN:
        return False
    fh.seek(scan_start)
    carry = b""
    base_offset = scan_start
    while True:
        chunk = _read_exact(fh, STREAM_CHUNK_LEN)
        if not chunk:
            return False
        buf = carry + chunk
        search_from = 0
        max_start = len(buf) - RECORD_HEADER_LEN
        while search_from <= max_start:
            idx = buf.find(RECORD_MAGIC, search_from)
            if idx == -1 or idx > max_start:
                break
            cand_offset = base_offset + idx
            if _is_authenticated_record_header(
                segment_number, cand_offset, buf[idx : idx + RECORD_HEADER_LEN]
            ):
                return True
            search_from = idx + 1
        if len(buf) >= RECORD_HEADER_LEN - 1:
            keep = RECORD_HEADER_LEN - 1
            carry = buf[-keep:]
            base_offset = base_offset + len(buf) - keep
        else:
            carry = buf


def _discover_segments(directory: Path) -> list[tuple[int, str, Path]]:
    """Validate directory entries and return ordered `(segment_number, filename, path)` tuples."""
    try:
        if not directory.exists():
            raise CliUsageError(f"directory does not exist: {directory}")
        if not directory.is_dir():
            raise CliUsageError(f"path is not a directory: {directory}")
        entries = sorted(os.listdir(directory))
    except OSError as exc:
        raise CliUsageError(f"cannot read directory {directory}: {exc}") from exc

    parsed_segments: list[tuple[int, str, Path]] = []
    for name in entries:
        full_path = directory / name
        try:
            st = os.lstat(full_path)
        except OSError as exc:
            raise CliUsageError(f"cannot stat {full_path}: {exc}") from exc

        if name == LOCK_FILE_NAME:
            if not stat.S_ISREG(st.st_mode):
                raise ArchiveCheckFailure(
                    ArchiveProblem(
                        file=name,
                        offset=0,
                        reason=f"lock entry {name!r} is not a regular file",
                        interrupted_last_write=False,
                    )
                )
            continue

        match = _SEGMENT_NAME_RE.fullmatch(name)
        if match is None:
            raise ArchiveCheckFailure(
                ArchiveProblem(
                    file=name,
                    offset=0,
                    reason=f"unexpected or malformed file name {name!r} in archive directory",
                    interrupted_last_write=False,
                )
            )
        seg_num = int(match.group(1), 10)
        if seg_num > MAX_U32:
            raise ArchiveCheckFailure(
                ArchiveProblem(
                    file=name,
                    offset=0,
                    reason=f"segment number {seg_num} exceeds u32 maximum",
                    interrupted_last_write=False,
                )
            )
        if not stat.S_ISREG(st.st_mode):
            raise ArchiveCheckFailure(
                ArchiveProblem(
                    file=name,
                    offset=0,
                    reason=f"segment entry {name!r} is not a regular file",
                    interrupted_last_write=False,
                )
            )
        parsed_segments.append((seg_num, name, full_path))

    if not parsed_segments:
        raise ArchiveCheckFailure(
            ArchiveProblem(
                file="blk00000.dat",
                offset=0,
                reason="archive directory contains no segment files (missing blk00000.dat)",
                interrupted_last_write=False,
            )
        )

    parsed_segments.sort(key=lambda item: item[0])
    for expected_idx, (seg_num, name, _) in enumerate(parsed_segments):
        if seg_num != expected_idx:
            expected_name = f"blk{expected_idx:05d}.dat"
            raise ArchiveCheckFailure(
                ArchiveProblem(
                    file=expected_name,
                    offset=0,
                    reason=(
                        f"missing segment {expected_name} before {name} "
                        f"(expected contiguous segments starting at 0)"
                    ),
                    interrupted_last_write=False,
                )
            )

    return parsed_segments


def _check_segment_header(
    seg_hdr: bytes,
    seg_name: str,
    expected_seg_num: int,
    expected_genesis_id: bytes | None,
    prev_seg_len: int,
    prev_seg_last_crc: int,
    could_be_unfinished: bool,
) -> tuple[bytes, int]:
    """Validate 60-byte segment header; return `(genesis_id, header_crc_u32)`."""
    if len(seg_hdr) < SEGMENT_HEADER_LEN:
        raise ArchiveCheckFailure(
            ArchiveProblem(
                file=seg_name,
                offset=len(seg_hdr),
                reason=(
                    f"truncated segment header: expected {SEGMENT_HEADER_LEN} bytes, "
                    f"got {len(seg_hdr)} bytes"
                ),
                interrupted_last_write=could_be_unfinished,
            )
        )

    if seg_hdr[0:8] != SEGMENT_MAGIC:
        raise ArchiveCheckFailure(
            ArchiveProblem(
                file=seg_name,
                offset=0,
                reason=f"bad segment magic {seg_hdr[0:8]!r} (expected {SEGMENT_MAGIC!r})",
                interrupted_last_write=could_be_unfinished,
            )
        )

    version = int.from_bytes(seg_hdr[8:12], "little")
    if version != FORMAT_VERSION:
        note = " (version 1 archives are refused)" if version == 1 else ""
        raise ArchiveCheckFailure(
            ArchiveProblem(
                file=seg_name,
                offset=8,
                reason=f"unsupported segment format version {version}; expected {FORMAT_VERSION}{note}",
                interrupted_last_write=could_be_unfinished,
            )
        )

    seg_num = int.from_bytes(seg_hdr[12:16], "little")
    if seg_num != expected_seg_num:
        raise ArchiveCheckFailure(
            ArchiveProblem(
                file=seg_name,
                offset=12,
                reason=(
                    f"segment header number {seg_num} does not match file segment "
                    f"number {expected_seg_num}"
                ),
                interrupted_last_write=could_be_unfinished,
            )
        )

    genesis_id = seg_hdr[16:48]
    if expected_genesis_id is not None and genesis_id != expected_genesis_id:
        raise ArchiveCheckFailure(
            ArchiveProblem(
                file=seg_name,
                offset=16,
                reason=(
                    f"segment genesis ID {genesis_id.hex()} does not match "
                    f"blk00000.dat genesis ID {expected_genesis_id.hex()}"
                ),
                interrupted_last_write=could_be_unfinished,
            )
        )

    stored_prev_len = int.from_bytes(seg_hdr[48:52], "little")
    expected_prev_len = 0 if expected_seg_num == 0 else prev_seg_len
    if stored_prev_len != expected_prev_len:
        raise ArchiveCheckFailure(
            ArchiveProblem(
                file=seg_name,
                offset=48,
                reason=(
                    f"previous segment length {stored_prev_len} does not match "
                    f"expected {expected_prev_len}"
                ),
                interrupted_last_write=could_be_unfinished,
            )
        )

    stored_prev_crc = int.from_bytes(seg_hdr[52:56], "little")
    expected_prev_crc = 0 if expected_seg_num == 0 else prev_seg_last_crc
    if stored_prev_crc != expected_prev_crc:
        raise ArchiveCheckFailure(
            ArchiveProblem(
                file=seg_name,
                offset=52,
                reason=(
                    f"previous segment last checksum 0x{stored_prev_crc:08x} does not match "
                    f"expected 0x{expected_prev_crc:08x}"
                ),
                interrupted_last_write=could_be_unfinished,
            )
        )

    stored_hdr_crc = int.from_bytes(seg_hdr[56:60], "little")
    computed_hdr_crc = crc32c(seg_hdr[0:56])
    if stored_hdr_crc != computed_hdr_crc:
        raise ArchiveCheckFailure(
            ArchiveProblem(
                file=seg_name,
                offset=56,
                reason=(
                    f"segment header checksum mismatch: stored 0x{stored_hdr_crc:08x}, "
                    f"computed 0x{computed_hdr_crc:08x}"
                ),
                interrupted_last_write=could_be_unfinished,
            )
        )

    return genesis_id, stored_hdr_crc


def _classify_bad_record_header(
    fh: BinaryIO,
    seg_name: str,
    seg_num: int,
    pos: int,
    file_len: int,
    rec_hdr: bytes,
    is_last_segment: bool,
) -> ArchiveProblem:
    """Identify the first failing field in an invalid 16-byte record header and classify it."""
    expected_hdr_crc = _record_header_crc(seg_num, pos, rec_hdr[0:12])
    stored_hdr_crc = int.from_bytes(rec_hdr[12:16], "little")
    crc_matches = stored_hdr_crc == expected_hdr_crc

    version = int.from_bytes(rec_hdr[4:8], "little")
    block_len = int.from_bytes(rec_hdr[8:12], "little")

    if rec_hdr[0:4] != RECORD_MAGIC:
        err_offset = pos
        reason = f"bad record magic {rec_hdr[0:4]!r} (expected {RECORD_MAGIC!r})"
    elif version != FORMAT_VERSION:
        err_offset = pos + 4
        note = " (version 1 archives are refused)" if version == 1 else ""
        if crc_matches:
            reason = (
                f"unsupported record format version {version}; "
                f"expected {FORMAT_VERSION}{note}"
            )
        else:
            reason = (
                f"damaged record header version {version} (expected {FORMAT_VERSION}; "
                f"header checksum also mismatches)"
            )
    elif not (MIN_BLOCK_LEN <= block_len <= MAX_BLOCK_LEN):
        err_offset = pos + 8
        if crc_matches:
            reason = (
                f"record block length {block_len} out of allowed range "
                f"{MIN_BLOCK_LEN}..={MAX_BLOCK_LEN}"
            )
        else:
            reason = (
                f"damaged record header block length {block_len} (outside "
                f"{MIN_BLOCK_LEN}..={MAX_BLOCK_LEN}; header checksum also mismatches)"
            )
    else:
        err_offset = pos + 12
        reason = (
            f"record header checksum mismatch at record offset {pos}: "
            f"stored 0x{stored_hdr_crc:08x}, computed 0x{expected_hdr_crc:08x}"
        )

    # A header whose CRC-32C validly authenticates illegal magic/version/length was
    # intentionally constructed rather than left by an interrupted write.
    could_be_interrupted = (
        is_last_segment
        and (not (rec_hdr[0:4] == RECORD_MAGIC and crc_matches))
        and (file_len - pos) <= MAX_RECORD_LEN
        and not _has_subsequent_record_header(fh, seg_num, pos + 1, file_len)
    )
    return ArchiveProblem(
        file=seg_name,
        offset=err_offset,
        reason=reason,
        interrupted_last_write=could_be_interrupted,
    )


def check_archive(directory: Path, include_blocks: bool = False) -> dict[str, object]:
    """Read and verify every segment in `directory`, returning the JSON-ready summary dict.

    Holds at most `STREAM_CHUNK_LEN` (64 KiB) of block bytes in memory at a time.
    Raises `ArchiveCheckFailure` on damage or interrupted last write, and `CliUsageError`
    on bad directory arguments or OS read failures.
    """
    segments = _discover_segments(directory)
    total_segments = len(segments)

    genesis_id: bytes | None = None
    prev_seg_len = 0
    prev_seg_last_crc = 0

    block_count = 0
    total_block_bytes = 0
    blocks_list: list[dict[str, object]] = []

    end_file = ""
    end_segment = 0
    end_offset = 0
    end_last_crc = 0

    for idx, (seg_num, seg_name, seg_path) in enumerate(segments):
        is_last_segment = idx == (total_segments - 1)
        try:
            fh = open(seg_path, "rb")
        except OSError as exc:
            raise CliUsageError(f"cannot open {seg_path}: {exc}") from exc

        with fh:
            try:
                st = os.fstat(fh.fileno())
                if not stat.S_ISREG(st.st_mode):
                    raise ArchiveCheckFailure(
                        ArchiveProblem(
                            file=seg_name,
                            offset=0,
                            reason=f"segment entry {seg_name!r} is not a regular file",
                            interrupted_last_write=False,
                        )
                    )
                file_len = st.st_size
                if file_len > MAX_U32:
                    raise ArchiveCheckFailure(
                        ArchiveProblem(
                            file=seg_name,
                            offset=MAX_U32 + 1,
                            reason=(
                                f"segment {seg_name} length {file_len} exceeds u32 "
                                f"maximum ({MAX_U32})"
                            ),
                            interrupted_last_write=False,
                        )
                    )

                seg_hdr = _read_exact(fh, SEGMENT_HEADER_LEN)
                # A new segment's header is written before its first record, so an interrupted
                # write can also leave a last segment without records or a good header.
                could_be_unfinished = (
                    is_last_segment
                    and file_len <= SEGMENT_HEADER_LEN
                    and (
                        len(seg_hdr) < SEGMENT_HEADER_LEN
                        or seg_hdr[0:8] != SEGMENT_MAGIC
                        or crc32c(seg_hdr[0:56]) != int.from_bytes(seg_hdr[56:60], "little")
                    )
                )
                seg_genesis, seg_hdr_crc = _check_segment_header(
                    seg_hdr=seg_hdr,
                    seg_name=seg_name,
                    expected_seg_num=seg_num,
                    expected_genesis_id=genesis_id,
                    prev_seg_len=prev_seg_len,
                    prev_seg_last_crc=prev_seg_last_crc,
                    could_be_unfinished=could_be_unfinished,
                )
                if genesis_id is None:
                    genesis_id = seg_genesis

                pos = SEGMENT_HEADER_LEN
                prev_4_bytes = seg_hdr[56:60]
                last_crc_u32 = seg_hdr_crc

                while pos < file_len:
                    rem = file_len - pos
                    if rem < RECORD_HEADER_LEN:
                        partial_hdr = _read_exact(fh, rem)
                        if len(partial_hdr) >= 4 and partial_hdr[0:4] != RECORD_MAGIC:
                            err_offset = pos
                            reason = (
                                f"truncated record header ({rem} bytes) with bad magic "
                                f"{partial_hdr[0:4]!r}"
                            )
                        else:
                            err_offset = pos + len(partial_hdr)
                            reason = (
                                f"truncated record header starting at offset {pos}: "
                                f"expected {RECORD_HEADER_LEN} bytes, got {len(partial_hdr)} bytes"
                            )
                        raise ArchiveCheckFailure(
                            ArchiveProblem(
                                file=seg_name,
                                offset=err_offset,
                                reason=reason,
                                interrupted_last_write=is_last_segment,
                            )
                        )

                    rec_hdr = _read_exact(fh, RECORD_HEADER_LEN)
                    if not _is_valid_record_header(seg_num, pos, rec_hdr):
                        raise ArchiveCheckFailure(
                            _classify_bad_record_header(
                                fh=fh,
                                seg_name=seg_name,
                                seg_num=seg_num,
                                pos=pos,
                                file_len=file_len,
                                rec_hdr=rec_hdr,
                                is_last_segment=is_last_segment,
                            )
                        )

                    block_len = int.from_bytes(rec_hdr[8:12], "little")
                    record_end = pos + RECORD_HEADER_LEN + block_len + CHECKSUM_LEN
                    if record_end > file_len:
                        raise ArchiveCheckFailure(
                            ArchiveProblem(
                                file=seg_name,
                                offset=file_len,
                                reason=(
                                    f"truncated record starting at offset {pos}: "
                                    f"need {RECORD_HEADER_LEN + block_len + CHECKSUM_LEN} bytes "
                                    f"(up to offset {record_end}), file ends at {file_len}"
                                ),
                                interrupted_last_write=is_last_segment,
                            )
                        )

                    # Stream the single block in <= 64 KiB chunks for CRC-32C (and SHA3-256 if --list).
                    crc_state = crc32c_init()
                    crc_state = crc32c_update(crc_state, prev_4_bytes)
                    crc_state = crc32c_update(crc_state, rec_hdr)
                    hasher = hashlib.sha3_256() if include_blocks else None

                    bytes_left = block_len
                    while bytes_left > 0:
                        to_read = min(STREAM_CHUNK_LEN, bytes_left)
                        chunk = _read_exact(fh, to_read)
                        if len(chunk) != to_read:
                            raise ArchiveCheckFailure(
                                ArchiveProblem(
                                    file=seg_name,
                                    offset=pos + RECORD_HEADER_LEN + (block_len - bytes_left) + len(chunk),
                                    reason="unexpected end of file while reading block payload",
                                    interrupted_last_write=is_last_segment,
                                )
                            )
                        crc_state = crc32c_update(crc_state, chunk)
                        if hasher is not None:
                            hasher.update(chunk)
                        bytes_left -= len(chunk)

                    rec_crc_bytes = _read_exact(fh, CHECKSUM_LEN)
                    if len(rec_crc_bytes) != CHECKSUM_LEN:
                        raise ArchiveCheckFailure(
                            ArchiveProblem(
                                file=seg_name,
                                offset=pos + RECORD_HEADER_LEN + block_len + len(rec_crc_bytes),
                                reason="unexpected end of file while reading record checksum",
                                interrupted_last_write=is_last_segment,
                            )
                        )

                    stored_rec_crc = int.from_bytes(rec_crc_bytes, "little")
                    computed_rec_crc = crc32c_finalize(crc_state)
                    if stored_rec_crc != computed_rec_crc:
                        at_archive_tail = is_last_segment and (record_end == file_len)
                        raise ArchiveCheckFailure(
                            ArchiveProblem(
                                file=seg_name,
                                offset=pos + RECORD_HEADER_LEN + block_len,
                                reason=(
                                    f"record checksum mismatch for record at offset {pos}: "
                                    f"stored 0x{stored_rec_crc:08x}, computed 0x{computed_rec_crc:08x}"
                                ),
                                interrupted_last_write=at_archive_tail,
                            )
                        )

                    if include_blocks and hasher is not None:
                        blocks_list.append(
                            {
                                "index": block_count,
                                "file": seg_name,
                                "segment": seg_num,
                                "offset": pos,
                                "block_offset": pos + RECORD_HEADER_LEN,
                                "length": block_len,
                                "sha3_256": hasher.hexdigest(),
                            }
                        )

                    block_count += 1
                    total_block_bytes += block_len
                    prev_4_bytes = rec_crc_bytes
                    last_crc_u32 = stored_rec_crc
                    pos = record_end

                prev_seg_len = file_len
                prev_seg_last_crc = last_crc_u32
                end_file = seg_name
                end_segment = seg_num
                end_offset = file_len
                end_last_crc = last_crc_u32
            except OSError as exc:
                if exc.errno == errno.EISDIR:
                    raise CliUsageError(f"{seg_path} is a directory") from exc
                raise CliUsageError(f"I/O error while reading {seg_path}: {exc}") from exc

    assert genesis_id is not None
    result: dict[str, object] = {
        "genesis_id": genesis_id.hex(),
        "segment_count": total_segments,
        "block_count": block_count,
        "total_block_bytes": total_block_bytes,
        "end": {
            "file": end_file,
            "segment": end_segment,
            "offset": end_offset,
            "last_checksum": f"{end_last_crc:08x}",
        },
    }
    if include_blocks:
        result["blocks"] = blocks_list
    return result


class _CleanArgumentParser(argparse.ArgumentParser):
    """ArgumentParser that raises CliUsageError instead of exiting with code 2."""

    def error(self, message: str) -> NoReturn:
        raise CliUsageError(message)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point: `archive_check.py <directory> [--list]`."""
    parser = _CleanArgumentParser(
        prog="archive_check.py",
        description=(
            "Check a Continuon format-v2 append-only block archive offline with an "
            "independent stdlib-only reader."
        ),
    )
    parser.add_argument(
        "directory",
        help="Path to the block archive directory containing blk00000.dat, ...",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        dest="list_blocks",
        help="Include each block's position, byte length, and SHA3-256 hash in the JSON output.",
    )

    try:
        args = parser.parse_args(argv)
        summary = check_archive(Path(args.directory), include_blocks=args.list_blocks)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 0
        return 0 if code == 0 else 1
    except ArchiveCheckFailure as exc:
        print(f"Error: {exc.problem.format_message()}", file=sys.stderr)
        return exc.problem.exit_code
    except CliUsageError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
