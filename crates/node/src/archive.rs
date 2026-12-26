//! The append-only block archive: the lasting copy of every block, in plain files that need no
//! database to read (#86 §2, RFC-006 §6.1).
//!
//! # Format, version 2
//!
//! The archive is a directory of segments `blk00000.dat`, `blk00001.dat` and so on. All integers
//! are little-endian and every checksum is CRC-32C.
//!
//! ```text
//! segment = segment header (60 bytes), then records back to back
//!   0  magic "PQRBLOCK"
//!   8  format version, u32
//!  12  segment number, u32
//!  16  genesis ID of the network, 32 bytes
//!  48  final length in bytes of the segment before this one, u32, 0 in the first segment
//!  52  last checksum in the segment before this one, u32, 0 in the first segment
//!  56  checksum of bytes 0..56
//!
//! record = record header (16 bytes), block, checksum (4 bytes)
//!   0  magic "PQRB"
//!   4  format version, u32
//!   8  block length n in bytes, u32, 1 to 2,097,152
//!  12  header checksum, of: segment number u32, record offset u64, header bytes 0..12
//!  16  the block, n bytes
//!  16+n  checksum of: the 4 bytes before the record, bytes 0..16+n
//! ```
//!
//! The header checksum covers the record's own position, which is not stored. Bytes inside a
//! block therefore cannot pass for a record header unless they were made for the exact offset
//! where they landed.
//!
//! # One checksum for the whole archive so far
//!
//! The 4 bytes before a record are themselves a checksum: that of the record before it, or of the
//! segment header, which holds the last one of the previous segment. Each record's checksum thus
//! depends on every record before it. Whoever keeps a [`RecordMark`] can tell later, from that one
//! record, that all records up to it are still the same ones in the same order. Two archives that
//! differ have the same checksum only by chance, about once in billions. It guards against mixed-up
//! files, not against files changed on purpose.
//!
//! Version 1 had no such link. It was never deployed, and its archives are refused.
//!
//! # Interrupted writes and corruption
//!
//! [`BlockArchive::append`] syncs each record before it returns, so an interrupted write can only
//! damage the very end of the last segment. [`BlockArchive::open`] cuts such a tail off. Damage
//! anywhere else is a hard error and the files are left alone.
//!
//! Damage to the last record looks the same as an interrupted write. The caller can rule that
//! out by telling `open` which record it last knew to be durable.
//!
//! The records are in arrival order and may belong to competing branches. The order says nothing
//! about which chain is best.

use crate::crc32c::crc32c;
use crate::error::StoreError;
use crate::fs::ArchiveFs;
use std::fmt;

/// Longest block the archive stores: the Testnet v0 `B_MAX`, which bounds a valid block's wire
/// bytes (`rfcs/specs/wave2-tier1-consensus.md` §4.5).
pub const MAX_BLOCK_BYTES: usize = 2_097_152;

/// Segment size at which the archive starts a new file: 128 MiB.
pub const DEFAULT_SEGMENT_BYTES: u64 = 128 * 1024 * 1024;

const FORMAT_VERSION: u32 = 2;
const SEGMENT_MAGIC: &[u8; 8] = b"PQRBLOCK";
const SEGMENT_HEADER: usize = 60;
const RECORD_MAGIC: &[u8; 4] = b"PQRB";
const RECORD_HEADER: usize = 16;
const CHECKSUM: usize = 4;
const MAX_RECORD_BYTES: usize = RECORD_HEADER + MAX_BLOCK_BYTES + CHECKSUM;

/// A byte position in the archive. Positions order by where they are, earliest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Position {
    pub segment: u32,
    pub offset: u64,
}

impl Position {
    /// Where the first record of any archive starts.
    pub const START: Position = Position::first_in(0);

    const fn first_in(segment: u32) -> Position {
        Position {
            segment,
            offset: SEGMENT_HEADER as u64,
        }
    }
}

impl fmt::Display for Position {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", segment_name(self.segment), self.offset)
    }
}

/// Names a record and, through its checksum, everything in the archive before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordMark {
    pub start: Position,
    /// Where the record after this one starts, or will start.
    pub end: Position,
    pub checksum: u32,
}

/// A block read back from the archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Its start differs from the position asked for when that was the end of a segment.
    pub mark: RecordMark,
    pub block: Vec<u8>,
}

/// Why the bytes at some offset are not a complete record.
struct Damage {
    reason: &'static str,
    /// An interrupted write could have left this, if nothing was written after it.
    could_be_torn: bool,
}

/// What a segment's header repeats of the segment before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SegmentEnd {
    len: u32,
    /// The last 4 bytes.
    checksum: u32,
}

impl SegmentEnd {
    /// For the first segment.
    const NONE: SegmentEnd = SegmentEnd {
        len: 0,
        checksum: 0,
    };

    fn new(end: Position, checksum: u32) -> Result<SegmentEnd, StoreError> {
        let len = u32::try_from(end.offset).map_err(|_| corrupt(end, "the segment is too long"))?;
        Ok(SegmentEnd { len, checksum })
    }
}

/// The block archive in one directory.
#[derive(Debug)]
pub struct BlockArchive<F> {
    fs: F,
    genesis_id: [u8; 32],
    segment_bytes: u64,
    end: Position,
    /// The checksum in the 4 bytes before `end`.
    last_checksum: u32,
    needs_reopen: bool,
}

impl<F: ArchiveFs> BlockArchive<F> {
    /// Opens the archive of the network with this genesis ID, creating it if `fs` holds none.
    ///
    /// `durable` is the last record that the caller relies on, if it knows one. Opening fails and
    /// changes nothing unless that record is here with the same records before it, so whatever
    /// the caller knows about another archive is never applied to this one. The last segment is
    /// only checked from there, and everything else is checked as it is read.
    ///
    /// Everything before the returned archive's `end` is on disk, including a record that an
    /// earlier process wrote but did not live to sync.
    pub fn open(
        fs: F,
        genesis_id: [u8; 32],
        segment_bytes: u64,
        durable: Option<RecordMark>,
    ) -> Result<Self, StoreError> {
        let mut archive = BlockArchive {
            fs,
            genesis_id,
            segment_bytes,
            end: Position::START,
            last_checksum: 0,
            needs_reopen: false,
        };
        let count = archive.count_segments()?;
        let Some(last) = count.checked_sub(1) else {
            if let Some(record) = durable {
                return Err(corrupt(record.start, "the archive is missing"));
            }
            archive.create_segment(0, SegmentEnd::NONE)?;
            return Ok(archive);
        };
        // This check comes first, so that nothing is changed if it fails.
        if let Some(record) = &durable {
            archive.check_durable(record, last)?;
        }
        let durable_end = durable.map(|record| record.end);
        for segment in 0..last {
            archive.check_segment_header(segment)?;
        }
        // A durable position in the last segment proves that its creation finished.
        let created = durable_end.is_some_and(|end| end.segment == last);
        archive.recover_last_segment(last, created, durable_end.unwrap_or(Position::START))?;
        Ok(archive)
    }

    /// Where the next record goes. Everything before it is durable.
    pub fn end(&self) -> Position {
        self.end
    }

    /// Whether an earlier error makes this archive refuse every block until it is reopened.
    pub fn needs_reopen(&self) -> bool {
        self.needs_reopen
    }

    /// Adds a block and returns the mark of its record.
    ///
    /// The record is durable when this returns, so an index may refer to it from then on. After
    /// an I/O error the archive refuses more blocks until reopened, and may then turn out to hold
    /// this one after all.
    pub fn append(&mut self, block: &[u8]) -> Result<RecordMark, StoreError> {
        if self.needs_reopen {
            return Err(StoreError::NeedsReopen);
        }
        if block.is_empty() || block.len() > MAX_BLOCK_BYTES {
            return Err(StoreError::BlockSize { bytes: block.len() });
        }
        let bytes = (RECORD_HEADER + block.len() + CHECKSUM) as u64;
        let is_first = self.end.offset == SEGMENT_HEADER as u64;
        // The next segment's header has 32 bits for the length of this one.
        let limit = self.segment_bytes.min(u32::MAX.into());
        if !is_first && self.end.offset + bytes > limit {
            let segment = self.end.segment.checked_add(1).ok_or_else(|| {
                StoreError::Io(std::io::Error::other(
                    "the archive has no segment numbers left",
                ))
            })?;
            let previous = SegmentEnd::new(self.end, self.last_checksum)?;
            self.create_segment(segment, previous)?;
        }
        let start = self.end;
        let (record, checksum) = encode_record(start, self.last_checksum, block);
        self.write_durably(start, &record)?;
        self.end.offset += bytes;
        self.last_checksum = checksum;
        Ok(RecordMark {
            start,
            end: self.end,
            checksum,
        })
    }

    /// Reads the record at `at`, or returns `None` at the end of the archive.
    ///
    /// Start at [`Position::START`] and follow [`RecordMark::end`] to visit every block. `at` must be
    /// a position this archive gave out.
    pub fn read(&self, at: Position) -> Result<Option<Record>, StoreError> {
        let mut at = at;
        while at < self.end {
            let len = self.segment_len(at.segment)?;
            if at.offset == len && at.segment < self.end.segment {
                at = Position::first_in(at.segment + 1);
                continue;
            }
            return match self.parse_record(at, len)? {
                Ok(record) => Ok(Some(record)),
                Err(damage) => Err(corrupt(at, damage.reason)),
            };
        }
        if at == self.end {
            Ok(None)
        } else {
            Err(corrupt(at, "position is past the end of the archive"))
        }
    }

    /// Fills `part` with the bytes of a block from `offset` on. `start` must be the start of its
    /// record, and [`BlockArchive::read`] must have checked that record. This does not check it
    /// again.
    pub fn read_part(
        &self,
        start: Position,
        offset: u64,
        part: &mut [u8],
    ) -> Result<(), StoreError> {
        let from = start.offset + RECORD_HEADER as u64 + offset;
        let name = segment_name(start.segment);
        Ok(self.fs.read_at(&name, from, part)?)
    }

    /// Length of a segment, ignoring anything a failed append left behind the end.
    fn segment_len(&self, segment: u32) -> Result<u64, StoreError> {
        if segment == self.end.segment {
            Ok(self.end.offset)
        } else {
            Ok(self.fs.len(&segment_name(segment))?)
        }
    }

    fn count_segments(&self) -> Result<u32, StoreError> {
        let mut found: Vec<u32> = self
            .fs
            .list()?
            .iter()
            .filter_map(|name| parse_segment_name(name))
            .collect();
        found.sort_unstable();
        let mut count = 0;
        for segment in found {
            if segment != count {
                return Err(corrupt(
                    Position::first_in(count),
                    "the segment file is missing",
                ));
            }
            count += 1;
        }
        Ok(count)
    }

    /// Creates or resets a segment without records and makes it the last one. `previous` is
    /// the end of the segment before it.
    fn create_segment(&mut self, segment: u32, previous: SegmentEnd) -> Result<(), StoreError> {
        let name = segment_name(segment);
        if !self.fs.list()?.contains(&name) {
            if let Err(e) = self.fs.create(&name) {
                self.needs_reopen = true;
                return Err(e.into());
            }
        }
        let start = Position { segment, offset: 0 };
        let (header, checksum) = encode_segment_header(segment, &self.genesis_id, previous);
        self.write_durably(start, &header)?;
        // The file's name must be durable before any index refers to a record in it.
        if let Err(e) = self.fs.sync_dir() {
            self.needs_reopen = true;
            return Err(e.into());
        }
        self.end = Position::first_in(segment);
        self.last_checksum = checksum;
        Ok(())
    }

    /// Writes and syncs `data`. On failure it tries to remove the data again.
    ///
    /// Removing matters after a failed sync: the kernel may drop the data yet keep showing it to
    /// readers, so the next `open` could otherwise take a record for durable that is not.
    fn write_durably(&mut self, at: Position, data: &[u8]) -> Result<(), StoreError> {
        let name = segment_name(at.segment);
        let written = self
            .fs
            .write_at(&name, at.offset, data)
            .and_then(|()| self.fs.sync_file(&name));
        if let Err(e) = written {
            self.needs_reopen = true;
            // Best effort, since the disk is already failing. The caller gets the first error.
            let _ = self
                .fs
                .set_len(&name, at.offset)
                .and_then(|()| self.fs.sync_file(&name));
            return Err(e.into());
        }
        Ok(())
    }

    /// Checks the last segment from `floor` on, cuts off an interrupted write and makes the rest
    /// durable.
    fn recover_last_segment(
        &mut self,
        segment: u32,
        created: bool,
        floor: Position,
    ) -> Result<(), StoreError> {
        let name = segment_name(segment);
        let len = self.fs.len(&name)?;
        // The header is synced before the first record is written, so only a file without records
        // can be a segment whose creation was interrupted.
        if !created && len <= SEGMENT_HEADER as u64 && self.read_segment_header(segment)?.is_none()
        {
            return self.create_segment(segment, self.end_before(segment)?);
        }
        self.check_segment_header(segment)?;

        self.end = floor.max(Position::first_in(segment));
        self.last_checksum = self.checksum_before(self.end)?;
        let mut newest = None;
        while self.end.offset < len {
            match self.parse_record(self.end, len)? {
                Ok(Record { mark, block }) => {
                    let (data, _) = encode_record(mark.start, self.last_checksum, &block);
                    newest = Some((mark.start, data));
                    self.end = mark.end;
                    self.last_checksum = mark.checksum;
                }
                Err(damage) if damage.could_be_torn => break,
                Err(damage) => return Err(corrupt(self.end, damage.reason)),
            }
        }
        if self.end == Position::first_in(segment) {
            let previous = self.end_before(segment)?;
            let (header, _) = encode_segment_header(segment, &self.genesis_id, previous);
            newest = Some((Position { segment, offset: 0 }, header));
        }
        // An earlier process may have stopped before it synced its newest write. A sync alone
        // would not do: if one failed before, the kernel may have dropped the data while it still
        // shows it to us, and would not try again. So make the same changes once more.
        if let Some((at, data)) = newest {
            self.fs.write_at(&name, at.offset, &data)?;
        }
        self.fs.set_len(&name, self.end.offset)?;
        self.fs.sync_file(&name)?;
        self.fs.sync_dir()?;
        Ok(())
    }

    /// Fails unless an archive whose last segment is `last` holds exactly this record.
    fn check_durable(&self, mark: &RecordMark, last: u32) -> Result<(), StoreError> {
        let RecordMark { start, end, .. } = *mark;
        let in_range = start.segment == end.segment
            && end.segment <= last
            && self.fs.len(&segment_name(end.segment))? >= end.offset;
        let found = if in_range {
            self.parse_record(start, end.offset)?.ok()
        } else {
            None
        };
        match found {
            Some(record) if record.mark == *mark => Ok(()),
            // A good record in the same place, so nothing is damaged here.
            Some(record) if record.mark.end == end => {
                Err(StoreError::IndexCorrupt("it belongs to another archive"))
            }
            _ => Err(corrupt(
                start,
                "no good record fills the range known to be durable: \
                 it is damaged, or the range is from another archive",
            )),
        }
    }

    /// The end of the segment before this one.
    fn end_before(&self, segment: u32) -> Result<SegmentEnd, StoreError> {
        let Some(segment) = segment.checked_sub(1) else {
            return Ok(SegmentEnd::NONE);
        };
        let offset = self.fs.len(&segment_name(segment))?;
        let end = Position { segment, offset };
        SegmentEnd::new(end, self.checksum_before(end)?)
    }

    /// The checksum that ends at `at`, which is where a record starts or a segment ends.
    fn checksum_before(&self, at: Position) -> Result<u32, StoreError> {
        if at.offset < SEGMENT_HEADER as u64 {
            return Err(corrupt(at, "the segment header is cut short"));
        }
        let mut checksum = [0; CHECKSUM];
        let offset = at.offset - CHECKSUM as u64;
        self.fs
            .read_at(&segment_name(at.segment), offset, &mut checksum)?;
        Ok(u32::from_le_bytes(checksum))
    }

    /// The segment's header, or `None` if it is cut short or damaged.
    fn read_segment_header(
        &self,
        segment: u32,
    ) -> Result<Option<[u8; SEGMENT_HEADER]>, StoreError> {
        let name = segment_name(segment);
        if self.fs.len(&name)? < SEGMENT_HEADER as u64 {
            return Ok(None);
        }
        let mut header = [0; SEGMENT_HEADER];
        self.fs.read_at(&name, 0, &mut header)?;
        let good =
            &header[..8] == SEGMENT_MAGIC && read_u32(&header, 56) == crc32c(&[&header[..56]]);
        Ok(good.then_some(header))
    }

    fn check_segment_header(&self, segment: u32) -> Result<(), StoreError> {
        let at = Position { segment, offset: 0 };
        let header = self
            .read_segment_header(segment)?
            .ok_or(corrupt(at, "the segment header is damaged"))?;
        let version = read_u32(&header, 8);
        if version != FORMAT_VERSION {
            return Err(StoreError::UnsupportedVersion { at, version });
        }
        if read_u32(&header, 12) != segment {
            return Err(corrupt(at, "the file holds another segment"));
        }
        if header[16..48] != self.genesis_id {
            let mut found = [0; 32];
            found.copy_from_slice(&header[16..48]);
            return Err(StoreError::WrongNetwork { found });
        }
        let previous = SegmentEnd {
            len: read_u32(&header, 48),
            checksum: read_u32(&header, 52),
        };
        if previous != self.end_before(segment)? {
            return Err(corrupt(at, "the segment before this one has changed"));
        }
        Ok(())
    }

    /// Reads the record at `at` in a segment of `len` bytes, or says what is wrong with it.
    fn parse_record(&self, at: Position, len: u64) -> Result<Result<Record, Damage>, StoreError> {
        let damage = |reason, could_be_torn| {
            Ok(Err(Damage {
                reason,
                could_be_torn,
            }))
        };
        let name = segment_name(at.segment);
        let Some(left) = len.checked_sub(at.offset) else {
            return damage("position is past the end of the segment", false);
        };
        if at.offset < SEGMENT_HEADER as u64 {
            return damage("position is inside the segment header", false);
        }
        if left < RECORD_HEADER as u64 {
            return damage("the record header is cut short", true);
        }
        let mut header = [0; RECORD_HEADER];
        self.fs.read_at(&name, at.offset, &mut header)?;
        if !is_record_header(at, &header) {
            // The write that broke this header, if any, was the last one. So a good header
            // further on, or more bytes than one record has, means something else broke it.
            let torn = left <= MAX_RECORD_BYTES as u64 && !self.has_later_header(at, left)?;
            return damage("the record header is damaged", torn);
        }
        let version = read_u32(&header, 4);
        if version != FORMAT_VERSION {
            return Err(StoreError::UnsupportedVersion { at, version });
        }
        let block_len = read_u32(&header, 8) as usize;
        if block_len == 0 || block_len > MAX_BLOCK_BYTES {
            return damage("the record has an impossible length", false);
        }
        let record_len = (RECORD_HEADER + block_len + CHECKSUM) as u64;
        if record_len > left {
            return damage("the record is cut short", true);
        }
        let mut block = vec![0; block_len + CHECKSUM];
        self.fs
            .read_at(&name, at.offset + RECORD_HEADER as u64, &mut block)?;
        let checksum = read_u32(&block, block_len);
        block.truncate(block_len);
        if checksum != record_checksum(self.checksum_before(at)?, &header, &block) {
            return damage("the record does not match its checksum", record_len == left);
        }
        let end = Position {
            offset: at.offset + record_len,
            ..at
        };
        let mark = RecordMark {
            start: at,
            end,
            checksum,
        };
        Ok(Ok(Record { mark, block }))
    }

    /// Whether a good record header starts anywhere in the `left` bytes after `at`.
    fn has_later_header(&self, at: Position, left: u64) -> Result<bool, StoreError> {
        let mut bytes = vec![0; left as usize];
        self.fs
            .read_at(&segment_name(at.segment), at.offset, &mut bytes)?;
        let mut windows = (at.offset..).zip(bytes.windows(RECORD_HEADER)).skip(1);
        Ok(windows.any(|(offset, header)| is_record_header(Position { offset, ..at }, header)))
    }
}

fn corrupt(at: Position, reason: &'static str) -> StoreError {
    StoreError::Corrupt { at, reason }
}

fn segment_name(segment: u32) -> String {
    format!("blk{segment:05}.dat")
}

fn parse_segment_name(name: &str) -> Option<u32> {
    let segment = name
        .strip_prefix("blk")?
        .strip_suffix(".dat")?
        .parse()
        .ok()?;
    (segment_name(segment) == name).then_some(segment)
}

fn read_u32(bytes: &[u8], at: usize) -> u32 {
    let mut value = [0; 4];
    value.copy_from_slice(&bytes[at..at + 4]);
    u32::from_le_bytes(value)
}

/// Returns the header and its checksum, which is also its last 4 bytes.
fn encode_segment_header(
    segment: u32,
    genesis_id: &[u8; 32],
    previous: SegmentEnd,
) -> (Vec<u8>, u32) {
    let mut out = Vec::with_capacity(SEGMENT_HEADER);
    out.extend_from_slice(SEGMENT_MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&segment.to_le_bytes());
    out.extend_from_slice(genesis_id);
    out.extend_from_slice(&previous.len.to_le_bytes());
    out.extend_from_slice(&previous.checksum.to_le_bytes());
    let checksum = crc32c(&[&out]);
    out.extend_from_slice(&checksum.to_le_bytes());
    (out, checksum)
}

fn record_header_checksum(at: Position, first_12_bytes: &[u8]) -> u32 {
    crc32c(&[
        &at.segment.to_le_bytes(),
        &at.offset.to_le_bytes(),
        first_12_bytes,
    ])
}

fn is_record_header(at: Position, header: &[u8]) -> bool {
    &header[..4] == RECORD_MAGIC
        && read_u32(header, 12) == record_header_checksum(at, &header[..12])
}

/// `previous` is the checksum just before the record.
fn record_checksum(previous: u32, header: &[u8], block: &[u8]) -> u32 {
    crc32c(&[&previous.to_le_bytes(), header, block])
}

/// Returns the record and its checksum. The caller has checked the block's length.
fn encode_record(at: Position, previous: u32, block: &[u8]) -> (Vec<u8>, u32) {
    let mut out = Vec::with_capacity(RECORD_HEADER + block.len() + CHECKSUM);
    out.extend_from_slice(RECORD_MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&(block.len() as u32).to_le_bytes());
    out.extend_from_slice(&record_header_checksum(at, &out).to_le_bytes());
    out.extend_from_slice(block);
    let checksum = record_checksum(previous, &out[..RECORD_HEADER], block);
    out.extend_from_slice(&checksum.to_le_bytes());
    (out, checksum)
}
