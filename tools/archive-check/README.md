# `archive_check.py` — Independent Block Archive Reader

`archive_check.py` checks a node's append-only block archive (format version 2) from plain files on disk without using the Rust node crate, a database, or any third-party package.

It was written from the format comment at the top of [`crates/node/src/archive.rs`](../../crates/node/src/archive.rs) alone before reading the rest of `archive.rs`, then compared against the Rust implementation.

## Usage

```bash
python3 tools/archive-check/archive_check.py <directory>
python3 tools/archive-check/archive_check.py <directory> --list
```

- `<directory>` is the folder holding `blk00000.dat`, `blk00001.dat`, and so on (for example `<data-dir>/blocks`).
- The tool only reads files; it never creates, truncates, or repairs anything, never opens a network connection, and streams block payloads in 64 KiB chunks (well below one block in memory).

### Exit codes

| Exit code | Meaning |
| --- | --- |
| `0` | Every segment and record passed all format and checksum checks; summary JSON is printed to `stdout`. |
| `1` | Must be archive damage (or invalid CLI / directory input); the first problem's file and byte offset are printed to `stderr`. |
| `2` | The first problem is at the tail of the last segment and could have been left by an interrupted last write; its file and byte offset are printed to `stderr`. |

### JSON output

Without `--list`:

```json
{
  "genesis_id": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
  "segment_count": 2,
  "block_count": 3,
  "total_block_bytes": 24,
  "end": {
    "file": "blk00001.dat",
    "segment": 1,
    "offset": 92,
    "last_checksum": "6e3ed061"
  }
}
```

With `--list`, a `"blocks"` array is added with each block's 0-based `index`, `file`, `segment`, record `offset`, payload `block_offset` (`offset + 16`), byte `length`, and lowercase hex `sha3_256` digest.

## Checks performed

1. **Directory and segment names:** requires contiguous regular files `blk00000.dat`, `blk00001.dat`, ... with canonical zero-padded 5-digit names (widening without extra leading zeros past `99999`, up to `u32::MAX`) and rejects unexpected files, directories, or symlinks (aside from the regular `LOCK` file created by `DirFs`).
2. **Segment headers (60 bytes):** `"PQRBLOCK"` magic, little-endian format version `2` (version 1 is explicitly refused), segment number matching the filename, identical 32-byte network genesis ID across all segments, previous segment byte length (`0` in segment 0), previous segment final CRC-32C (`0` in segment 0), and CRC-32C over bytes `0..56`.
3. **Records (`16 + n + 4` bytes):** `"PQRB"` magic, format version `2`, block byte length `1 <= n <= 2,097,152`, position-bound header CRC-32C over `(segment_number u32, record_offset u64, header[0..12])`, and chained record CRC-32C over `(previous_4_bytes, record[0..16+n])`.
4. **Interrupted last write vs. damage:** truncations or unauthenticated record-header/record-checksum failures at the end of the final segment (with `<= 2,097,172` remaining bytes and no valid position-bound record header further on) report exit `2`. A last segment of at most 60 bytes whose header is short or fails its magic or checksum is an unfinished new segment, which the node rewrites on open, so it also reports exit `2`. Validly checksummed illegal headers, oversized trailing data, or any problem followed by more records or segments report exit `1`.

### What this tool does not check

- Consensus validity of the block bytes inside records or which competing branch has the most work.
- Whether a damaged last record was already durable before an external index recorded it (without an external durable `RecordMark`, damage to the very last record is indistinguishable from an interrupted write).

## Comparison of the format comment with `archive.rs`

Writing the reader from lines 1–54 of `crates/node/src/archive.rs` before opening the rest of `archive.rs` and `fs.rs` surfaced these points where the header comment is incomplete, implicit, or differs from the Rust implementation:

1. **Undocumented `LOCK` file and ignored non-segment filenames (`fs.rs:27, 67–71`, `archive.rs:278–284, 560–567`):** The comment says *"The archive is a directory of segments `blk00000.dat`, `blk00001.dat` and so on."* In practice, `DirFs::open` creates an empty `LOCK` file in that directory, and `BlockArchive::count_segments` silently ignores every filename that does not parse as `blk{segment:05}.dat` (including malformed names like `blk01.dat`, `blk000000.dat`, or stray files). `archive_check.py` permits a regular `LOCK` file for `DirFs` compatibility while still rejecting other non-segment entries.
2. **Interrupted segment creation (`archive.rs:354–360, 442–455`):** The comment describes recovery solely in terms of records at the end of the last segment (*"`BlockArchive::open` cuts such a tail off"* and *"Damage to the last record looks the same as an interrupted write"*). In code, `recover_last_segment` also treats a last segment of `<= 60` bytes whose `"PQRBLOCK"` magic or header CRC fails (even `blk00000.dat`, when no durable mark is inside that segment) as an interrupted `create_segment` and rewrites its 60-byte header.
3. **Exact heuristic distinguishing a torn record header from earlier-record corruption (`archive.rs:504–517, 543–549, 601–604`):** The comment explains *why* the record header CRC covers `(segment, offset)` (*"Bytes inside a block therefore cannot pass for a record header unless they were made for the exact offset where they landed"*), without specifying the three-part recovery rule `parse_record` uses when a record header fails: (a) remaining bytes in the segment must be `<= 2,097,172` (`16 + 2,097,152 + 4`), (b) a 1-byte sliding-window scan across the remaining bytes must find no later 16-byte window matching `"PQRB"` plus a valid position-bound header CRC (`is_record_header`, which does not check `version` or `block_len` during that scan), and (c) a header whose magic and CRC *are* valid but whose `version != 2` or `block_len` is outside `1..=2,097,152` is never treated as torn.
4. **Lazy validation of earlier segments on `open` (`archive.rs:159–164, 194–196, 420–439`):** The top comment implies `open` validates the archive up to the tail, whereas `BlockArchive::open` checks only the 60-byte segment headers and final 4 bytes (`end_before`) of segments `0..last` (plus the single caller-supplied `durable` record, and records in `last` from `durable.end` onward). Corruption inside an earlier record of an earlier segment is only detected later when `BlockArchive::read` visits that offset.
5. **Empty directories, empty 60-byte segments, and segment size limits (`archive.rs:65, 139–141, 181–188, 221–232`):** The comment does not state whether an archive on disk can have zero files (`BlockArchive::open` immediately creates a 60-byte `blk00000.dat` with zero records), when segments rotate (`DEFAULT_SEGMENT_BYTES = 128 MiB`, clamped to `u32::MAX`, except the first record at offset `60` may exceed `segment_bytes`), why `record offset` in the header CRC is `u64` while `final length of the segment before this one` is `u32` (capping non-final segments at `u32::MAX`), or how segment filenames format past `99,999` (`format!("blk{segment:05}.dat")` widens to 6–10 digits without leading zeros).
6. **Implicit genesis ID equality and CRC-32C variant (`archive.rs:7, 14, 469–473`, `crc32c.rs:16, 30–35`):** The comment lists `genesis ID of the network, 32 bytes` per segment header without explicitly stating all segments must carry identical genesis IDs (`open` checks each against a caller-supplied `genesis_id`), and says *"every checksum is CRC-32C"* without naming the unmasked reflected iSCSI / RFC 3720 parameters (`poly = 0x1EDC6F41` / reflected `0x82F63B78`, `init = 0xFFFFFFFF`, `xorout = 0xFFFFFFFF`).

## Running tests

```bash
python3 -m unittest discover -s tools/archive-check -p 'test_*.py' -v
```
